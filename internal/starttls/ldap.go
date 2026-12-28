package starttls

import (
	"bufio"
	"bytes"
	"fmt"
	"io"

	"github.com/NullEgress/PQCMap/internal/wireguard"
)

// LDAPStartTLSOID is the canonical RFC 4511/4513 StartTLS Extended Operation OID.
const LDAPStartTLSOID = "1.3.6.1.4.1.1466.20037"

// ldapStartTLSRequest is the exact RFC 4511/4513 LDAPv3 ExtendedRequest DER payload:
//
//	SEQUENCE (0x30, len 0x1d) {
//	    messageID   INTEGER 1 (0x02 0x01 0x01)
//	    extendedReq [APPLICATION 23] (0x77, len 0x18) {
//	        requestName [0] OCTET STRING "1.3.6.1.4.1.1466.20037" (0x80, len 0x16)
//	    }
//	}
//
// Zero BIND, search, or authentication payloads are ever transmitted.
var ldapStartTLSRequest = []byte{
	0x30, 0x1d,
	0x02, 0x01, 0x01,
	0x77, 0x18,
	0x80, 0x16,
	'1', '.', '3', '.', '6', '.', '1', '.', '4', '.', '1', '.',
	'1', '4', '6', '6', '.', '2', '0', '0', '3', '7',
}

// LDAPStartTLSRequest returns a fresh copy of the canonical RFC 4511/4513 LDAPv3 StartTLS
// ExtendedRequest DER bytes (OID 1.3.6.1.4.1.1466.20037, messageID 1).
func LDAPStartTLSRequest() []byte {
	out := make([]byte, len(ldapStartTLSRequest))
	copy(out, ldapStartTLSRequest)
	return out
}

func upgradeLDAP(bc *wireguard.BoundedConn) error {
	if err := writeAll(bc, ldapStartTLSRequest); err != nil {
		return err
	}

	br := bufio.NewReaderSize(bc, MaxLDAPBERBytes+64)

	// 1. Read outer LDAPMessage SEQUENCE tag (0x30) and strict bounded BER length.
	outerTag, err := br.ReadByte()
	if err != nil {
		return wrapIOErr("read LDAP outer tag", err)
	}
	if outerTag != 0x30 {
		return fmt.Errorf("%w: LDAP response outer tag 0x%02x != 0x30", ErrProtocol, outerTag)
	}
	valLen, lenBytes, err := ReadStrictBERLength(br, MaxLDAPBERBytes-2)
	if err != nil {
		return err
	}
	if 1+lenBytes+valLen > MaxLDAPBERBytes {
		return fmt.Errorf("%w: LDAP TLV length (%d + %d) exceeds %d-byte limit", ErrProtocol, 1+lenBytes, valLen, MaxLDAPBERBytes)
	}

	body := make([]byte, valLen)
	if _, err := io.ReadFull(br, body); err != nil {
		return wrapIOErr("read LDAP response body", err)
	}
	// CVE-2011-0411 guard: fail closed immediately if any pipelined trailing bytes remain in br,
	// regardless of resultCode or inner response fields.
	if br.Buffered() != 0 {
		return fmt.Errorf("%w: pipelined trailing bytes (%d) after LDAP StartTLS ExtendedResponse", ErrProtocol, br.Buffered())
	}

	bodyR := bufio.NewReader(bytes.NewReader(body))
	bodyRem := len(body)

	// 2. Parse messageID: INTEGER (0x02) with exact minimal value 1.
	tag, msgIDVal, n, err := ReadBERElement(bodyR, bodyRem)
	if err != nil {
		return fmt.Errorf("%w: invalid LDAP messageID: %w", ErrProtocol, err)
	}
	bodyRem -= n
	if tag != 0x02 {
		return fmt.Errorf("%w: LDAP messageID tag 0x%02x != 0x02", ErrProtocol, tag)
	}
	if len(msgIDVal) != 1 || msgIDVal[0] != 0x01 {
		return fmt.Errorf("%w: LDAP response messageID != 1", ErrProtocol)
	}

	// 3. Parse protocolOp: ExtendedResponse ([APPLICATION 24] = 0x78).
	tag, extBody, n, err := ReadBERElement(bodyR, bodyRem)
	if err != nil {
		return fmt.Errorf("%w: invalid LDAP ExtendedResponse: %w", ErrProtocol, err)
	}
	bodyRem -= n
	if tag != 0x78 {
		return fmt.Errorf("%w: LDAP protocolOp tag 0x%02x != 0x78 (ExtendedResponse)", ErrProtocol, tag)
	}

	// Optional LDAPMessage controls [0] (0xA0) may follow protocolOp; reject anything else.
	if bodyRem > 0 {
		ctrlTag, _, cn, cerr := ReadBERElement(bodyR, bodyRem)
		if cerr != nil {
			return fmt.Errorf("%w: invalid LDAP trailing controls: %w", ErrProtocol, cerr)
		}
		bodyRem -= cn
		if ctrlTag != 0xa0 || bodyRem != 0 {
			return fmt.Errorf("%w: unexpected trailing bytes in LDAPMessage", ErrProtocol)
		}
	}

	extR := bufio.NewReader(bytes.NewReader(extBody))
	extRem := len(extBody)

	// 4. Parse ExtendedResponse fields: resultCode (ENUMERATED 0x0A, strict 1-byte minimal),
	// matchedDN (OCTET STRING 0x04), diagnosticMessage (OCTET STRING 0x04), and optional fields.
	tag, rcVal, en, err := ReadBERElement(extR, extRem)
	if err != nil {
		return fmt.Errorf("%w: invalid LDAP resultCode: %w", ErrProtocol, err)
	}
	extRem -= en
	if tag != 0x0a {
		return fmt.Errorf("%w: LDAP resultCode tag 0x%02x != 0x0a", ErrProtocol, tag)
	}
	if len(rcVal) != 1 || rcVal[0]&0x80 != 0 {
		return fmt.Errorf("%w: invalid LDAP resultCode encoding (len=%d)", ErrProtocol, len(rcVal))
	}

	// Validate mandatory matchedDN and diagnosticMessage OCTET STRINGs.
	for _, fieldName := range []string{"matchedDN", "diagnosticMessage"} {
		ftag, _, fn, ferr := ReadBERElement(extR, extRem)
		if ferr != nil {
			return fmt.Errorf("%w: invalid LDAP %s: %w", ErrProtocol, fieldName, ferr)
		}
		extRem -= fn
		if ftag != 0x04 {
			return fmt.Errorf("%w: LDAP %s tag 0x%02x != 0x04", ErrProtocol, fieldName, ftag)
		}
	}

	// Validate optional ExtendedResponse fields in strictly monotonic RFC 4511 order:
	// referral (0xA3) -> responseName (0x8A, must match LDAPStartTLSOID) -> responseValue (0x8B),
	// allowing at most one occurrence of each tag.
	lastRank := 0
	for extRem > 0 {
		optTag, optVal, on, oerr := ReadBERElement(extR, extRem)
		if oerr != nil {
			return fmt.Errorf("%w: invalid LDAP ExtendedResponse optional field: %w", ErrProtocol, oerr)
		}
		extRem -= on

		var rank int
		switch optTag {
		case 0xa3:
			rank = 1
		case 0x8a:
			rank = 2
			if string(optVal) != LDAPStartTLSOID {
				return fmt.Errorf("%w: LDAP StartTLS responseName OID mismatch", ErrProtocol)
			}
		case 0x8b:
			rank = 3
		default:
			return fmt.Errorf("%w: unexpected LDAP ExtendedResponse optional tag 0x%02x", ErrProtocol, optTag)
		}
		if rank <= lastRank {
			return fmt.Errorf("%w: out-of-order or duplicate LDAP ExtendedResponse optional tag 0x%02x", ErrProtocol, optTag)
		}
		lastRank = rank
	}

	resultCode := rcVal[0]
	if resultCode == 0 {
		return nil
	}

	return fmt.Errorf("%w: LDAP StartTLS rejected (resultCode=%d)", ErrUnsupported, resultCode)
}

// ReadStrictBERLength decodes a definite-form BER length field from r, rejecting nil readers,
// negative maxLen, indefinite length (0x80), reserved 0xFF, >4 length-of-length octets, or
// value lengths exceeding maxLen. It returns (valLen, lenBytesConsumed, nil).
func ReadStrictBERLength(r *bufio.Reader, maxLen int) (int, int, error) {
	if r == nil {
		return 0, 0, fmt.Errorf("%w: nil BER reader", ErrProtocol)
	}
	if maxLen < 0 {
		return 0, 0, fmt.Errorf("%w: invalid BER maxLen %d", ErrProtocol, maxLen)
	}
	first, err := r.ReadByte()
	if err != nil {
		return 0, 0, wrapIOErr("read LDAP BER length", err)
	}
	if first == 0x80 {
		return 0, 0, fmt.Errorf("%w: LDAP BER indefinite length 0x80 rejected", ErrProtocol)
	}
	if first == 0xff {
		return 0, 0, fmt.Errorf("%w: LDAP BER reserved length octet 0xff rejected", ErrProtocol)
	}
	if first < 0x80 {
		valLen := int(first)
		if valLen > maxLen {
			return 0, 0, fmt.Errorf("%w: BER value length %d exceeds %d-byte limit", ErrProtocol, valLen, maxLen)
		}
		return valLen, 1, nil
	}
	numOctets := int(first & 0x7f)
	if numOctets == 0 || numOctets > 4 {
		return 0, 0, fmt.Errorf("%w: LDAP BER length-of-length %d octets exceeds max 4", ErrProtocol, numOctets)
	}
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:numOctets]); err != nil {
		return 0, 0, wrapIOErr("read LDAP BER multi-byte length", err)
	}
	var valLen uint64
	for i := range numOctets {
		valLen = (valLen << 8) | uint64(lenBuf[i])
	}
	if valLen > uint64(maxLen) {
		return 0, 0, fmt.Errorf("%w: BER value length %d exceeds %d-byte limit", ErrProtocol, valLen, maxLen)
	}
	return int(valLen), 1 + numOctets, nil
}

// ReadBERElement reads one definite-length BER TLV from r bounded strictly to maxTotal bytes
// (tag + length octets + value <= maxTotal), rejecting indefinite length (0x80), reserved 0xFF,
// >4 length-of-length octets, and truncated or oversized elements. It returns
// (tag, value, totalBytesRead, nil).
func ReadBERElement(r *bufio.Reader, maxTotal int) (byte, []byte, int, error) {
	if r == nil {
		return 0, nil, 0, fmt.Errorf("%w: nil BER reader", ErrProtocol)
	}
	if maxTotal < 2 {
		return 0, nil, 0, fmt.Errorf("%w: BER maxTotal %d below minimum 2-byte TLV", ErrProtocol, maxTotal)
	}
	tag, err := r.ReadByte()
	if err != nil {
		return 0, nil, 0, wrapIOErr("read BER tag", err)
	}
	valLen, lenBytes, err := ReadStrictBERLength(r, maxTotal-2)
	if err != nil {
		return 0, nil, 0, err
	}
	if lenBytes >= maxTotal || valLen > maxTotal-1-lenBytes {
		return 0, nil, 0, fmt.Errorf("%w: BER TLV length (%d + %d) exceeds %d-byte limit", ErrProtocol, 1+lenBytes, valLen, maxTotal)
	}
	total := 1 + lenBytes + valLen
	val := make([]byte, valLen)
	if valLen > 0 {
		if _, err := io.ReadFull(r, val); err != nil {
			return 0, nil, 0, wrapIOErr("read BER value", err)
		}
	}
	return tag, val, total, nil
}
