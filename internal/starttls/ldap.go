package starttls

import (
	"bufio"
	"fmt"
	"io"

	"github.com/NullEgress/PQCMap/internal/wireguard"
)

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
	valLen, err := readStrictBERLength(br, MaxLDAPBERBytes)
	if err != nil {
		return err
	}

	body := make([]byte, valLen)
	if _, err := io.ReadFull(br, body); err != nil {
		return wrapIOErr("read LDAP response body", err)
	}

	// 2. Parse messageID: INTEGER (0x02) with exact minimal value 1.
	tag, msgIDVal, rest, err := readBERElement(body)
	if err != nil {
		return fmt.Errorf("%w: invalid LDAP messageID: %w", ErrProtocol, err)
	}
	if tag != 0x02 {
		return fmt.Errorf("%w: LDAP messageID tag 0x%02x != 0x02", ErrProtocol, tag)
	}
	if len(msgIDVal) != 1 || msgIDVal[0] != 0x01 {
		return fmt.Errorf("%w: LDAP response messageID != 1", ErrProtocol)
	}

	// 3. Parse protocolOp: ExtendedResponse ([APPLICATION 24] = 0x78).
	tag, extBody, trailing, err := readBERElement(rest)
	if err != nil {
		return fmt.Errorf("%w: invalid LDAP ExtendedResponse: %w", ErrProtocol, err)
	}
	if tag != 0x78 {
		return fmt.Errorf("%w: LDAP protocolOp tag 0x%02x != 0x78 (ExtendedResponse)", ErrProtocol, tag)
	}

	// Optional LDAPMessage controls [0] (0xA0) may follow protocolOp; reject anything else.
	if len(trailing) > 0 {
		ctrlTag, _, afterCtrl, cerr := readBERElement(trailing)
		if cerr != nil {
			return fmt.Errorf("%w: invalid LDAP trailing controls: %w", ErrProtocol, cerr)
		}
		if ctrlTag != 0xa0 || len(afterCtrl) != 0 {
			return fmt.Errorf("%w: unexpected trailing bytes in LDAPMessage", ErrProtocol)
		}
	}

	// 4. Parse ExtendedResponse fields: resultCode (ENUMERATED 0x0A, strict 1-byte minimal),
	// matchedDN (OCTET STRING 0x04), diagnosticMessage (OCTET STRING 0x04), and optional fields.
	tag, rcVal, extRest, err := readBERElement(extBody)
	if err != nil {
		return fmt.Errorf("%w: invalid LDAP resultCode: %w", ErrProtocol, err)
	}
	if tag != 0x0a {
		return fmt.Errorf("%w: LDAP resultCode tag 0x%02x != 0x0a", ErrProtocol, tag)
	}
	if len(rcVal) != 1 || rcVal[0]&0x80 != 0 {
		return fmt.Errorf("%w: invalid LDAP resultCode encoding (len=%d)", ErrProtocol, len(rcVal))
	}

	// Validate mandatory matchedDN and diagnosticMessage OCTET STRINGs.
	for _, fieldName := range []string{"matchedDN", "diagnosticMessage"} {
		ftag, _, next, ferr := readBERElement(extRest)
		if ferr != nil {
			return fmt.Errorf("%w: invalid LDAP %s: %w", ErrProtocol, fieldName, ferr)
		}
		if ftag != 0x04 {
			return fmt.Errorf("%w: LDAP %s tag 0x%02x != 0x04", ErrProtocol, fieldName, ftag)
		}
		extRest = next
	}

	// Validate any optional ExtendedResponse fields (referral 0xA3, responseName 0x8A, responseValue 0x8B).
	for len(extRest) > 0 {
		optTag, _, next, oerr := readBERElement(extRest)
		if oerr != nil {
			return fmt.Errorf("%w: invalid LDAP ExtendedResponse optional field: %w", ErrProtocol, oerr)
		}
		switch optTag {
		case 0xa3, 0x8a, 0x8b:
		default:
			return fmt.Errorf("%w: unexpected LDAP ExtendedResponse optional tag 0x%02x", ErrProtocol, optTag)
		}
		extRest = next
	}

	resultCode := rcVal[0]
	if resultCode == 0 {
		// CVE-2011-0411 guard: fail closed if any pipelined bytes remain in the read buffer.
		if br.Buffered() != 0 {
			return fmt.Errorf("%w: pipelined trailing bytes (%d) after LDAP StartTLS ExtendedResponse", ErrProtocol, br.Buffered())
		}
		return nil
	}

	return fmt.Errorf("%w: LDAP StartTLS rejected (resultCode=%d)", ErrUnsupported, resultCode)
}

// readStrictBERLength decodes a definite-form BER length from br, rejecting indefinite length
// (0x80), reserved 0xFF, >4 length-of-length octets, or total TLV size > maxTLVBytes.
func readStrictBERLength(br *bufio.Reader, maxTLVBytes int) (int, error) {
	first, err := br.ReadByte()
	if err != nil {
		return 0, wrapIOErr("read LDAP BER length", err)
	}
	if first == 0x80 {
		return 0, fmt.Errorf("%w: LDAP BER indefinite length 0x80 rejected", ErrProtocol)
	}
	if first == 0xff {
		return 0, fmt.Errorf("%w: LDAP BER reserved length octet 0xff rejected", ErrProtocol)
	}
	if first < 0x80 {
		valLen := int(first)
		if 2+valLen > maxTLVBytes {
			return 0, fmt.Errorf("%w: LDAP TLV exceeds %d-byte limit", ErrProtocol, maxTLVBytes)
		}
		return valLen, nil
	}
	numOctets := int(first & 0x7f)
	if numOctets == 0 || numOctets > 4 {
		return 0, fmt.Errorf("%w: LDAP BER length-of-length %d octets exceeds max 4", ErrProtocol, numOctets)
	}
	var lenBuf [4]byte
	if _, err := io.ReadFull(br, lenBuf[:numOctets]); err != nil {
		return 0, wrapIOErr("read LDAP BER multi-byte length", err)
	}
	var valLen uint64
	for i := 0; i < numOctets; i++ {
		valLen = (valLen << 8) | uint64(lenBuf[i])
	}
	hdrLen := 2 + numOctets
	if hdrLen > maxTLVBytes || valLen > uint64(maxTLVBytes-hdrLen) {
		return 0, fmt.Errorf("%w: LDAP TLV length (%d + %d) exceeds %d-byte limit", ErrProtocol, hdrLen, valLen, maxTLVBytes)
	}
	return int(valLen), nil
}

// readBERElement parses one definite-length BER TLV from buf, rejecting indefinite length
// (0x80), reserved 0xFF, >4 length-of-length octets, and out-of-bounds lengths.
func readBERElement(buf []byte) (tag byte, val []byte, rest []byte, err error) {
	if len(buf) < 2 {
		return 0, nil, nil, fmt.Errorf("%w: truncated BER element", ErrProtocol)
	}
	tag = buf[0]
	lenByte := buf[1]
	if lenByte == 0x80 {
		return 0, nil, nil, fmt.Errorf("%w: BER indefinite length 0x80 rejected", ErrProtocol)
	}
	if lenByte == 0xff {
		return 0, nil, nil, fmt.Errorf("%w: BER reserved length octet 0xff rejected", ErrProtocol)
	}

	var (
		offset int
		valLen uint64
	)
	if lenByte < 0x80 {
		offset = 2
		valLen = uint64(lenByte)
	} else {
		numOctets := int(lenByte & 0x7f)
		if numOctets == 0 || numOctets > 4 {
			return 0, nil, nil, fmt.Errorf("%w: BER length-of-length %d exceeds max 4", ErrProtocol, numOctets)
		}
		if len(buf) < 2+numOctets {
			return 0, nil, nil, fmt.Errorf("%w: truncated BER length octets", ErrProtocol)
		}
		for i := 0; i < numOctets; i++ {
			valLen = (valLen << 8) | uint64(buf[2+i])
		}
		offset = 2 + numOctets
	}

	remaining := uint64(len(buf) - offset)
	if valLen > remaining {
		return 0, nil, nil, fmt.Errorf("%w: BER element length %d exceeds remaining %d bytes", ErrProtocol, valLen, remaining)
	}
	end := offset + int(valLen)
	return tag, buf[offset:end], buf[end:], nil
}
