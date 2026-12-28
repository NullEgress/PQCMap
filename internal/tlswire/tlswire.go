// Package tlswire provides canonical, zero-dependency TLS handshake wire parsers and
// formatting helpers shared by TCP TLS (tlsprobe) and QUIC TLS (quicprobe).
package tlswire

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
)

// MaxTLSPlaintextRecordLen is the RFC 8446 §5.1 maximum TLSPlaintext fragment length (2^14 bytes).
const MaxTLSPlaintextRecordLen = 16384

// MaxServerHelloLen caps an accepted ServerHello / HelloRetryRequest handshake message.
const MaxServerHelloLen = 256 * 1024

// MaxClientHelloRecords caps the maximum number of TLS Handshake records allowed while
// reassembling a single ClientHello handshake message (mitigating 1-byte record fragmentation DoS).
const MaxClientHelloRecords = 64

// ParseServerHelloCipher parses a TLS ServerHello or HelloRetryRequest handshake message
// (starting at the 4-byte Handshake header) and returns (cipherSuite, isTLS13, complete, err).
//
// When buf holds a valid prefix shorter than the declared handshake message length,
// complete is false and err is nil so streaming callers (e.g., QUIC CRYPTO reassembly)
// can wait for additional bytes. Strict wire invariants are enforced:
//   - handshake type must be 0x02 (ServerHello / HelloRetryRequest)
//   - legacy_version must be 0x0300..0x0303 (and strictly 0x0303 when TLS 1.3 is negotiated per RFC 8446 §4.1.3)
//   - legacy_compression_method must be 0x00
//   - extensions vector must match the exact remaining message length (no trailing garbage)
//   - every extension header and payload must be well-formed and exact-length
//   - supported_versions (0x002b) must be exactly 2 bytes when present
func ParseServerHelloCipher(buf []byte) (suite uint16, isTLS13 bool, complete bool, err error) {
	if len(buf) < 4 {
		return 0, false, false, nil
	}
	if buf[0] != 0x02 {
		return 0, false, false, fmt.Errorf("tlswire: unexpected TLS handshake type 0x%02x", buf[0])
	}
	hsLen := int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3])
	if hsLen < 38 || hsLen > MaxServerHelloLen {
		return 0, false, false, fmt.Errorf("tlswire: invalid ServerHello length %d", hsLen)
	}
	if len(buf) < 4+hsLen {
		return 0, false, false, nil
	}

	msg := buf[4 : 4+hsLen]
	// legacy_version (2) + random (32) + legacy_session_id_len (1)
	legacyVer := binary.BigEndian.Uint16(msg[0:2])
	if msg[0] != 0x03 || msg[1] > 0x03 {
		return 0, false, false, fmt.Errorf("tlswire: invalid ServerHello legacy_version 0x%04x", legacyVer)
	}
	sidLen := int(msg[34])
	if sidLen > 32 || 35+sidLen+3 > len(msg) {
		return 0, false, false, fmt.Errorf("tlswire: invalid ServerHello session_id length %d", sidLen)
	}
	cipherSuite := binary.BigEndian.Uint16(msg[35+sidLen : 37+sidLen])
	compMethod := msg[37+sidLen]
	if compMethod != 0x00 {
		return 0, false, false, fmt.Errorf("tlswire: invalid ServerHello compression_method 0x%02x", compMethod)
	}

	extOff := 38 + sidLen
	if extOff == len(msg) {
		// No extensions present => TLS 1.2 or earlier ServerHello.
		return cipherSuite, false, true, nil
	}
	if extOff+2 > len(msg) {
		return 0, false, false, errors.New("tlswire: truncated ServerHello extensions length")
	}
	extTotal := int(binary.BigEndian.Uint16(msg[extOff : extOff+2]))
	extOff += 2
	if extOff+extTotal != len(msg) {
		return 0, false, false, fmt.Errorf(
			"tlswire: ServerHello extensions length mismatch (ext=%d, remaining=%d)",
			extTotal,
			len(msg)-extOff,
		)
	}

	end := extOff + extTotal
	seenSupportedVersions := false
	for extOff < end {
		if extOff+4 > end {
			return 0, false, false, errors.New("tlswire: truncated ServerHello extension header")
		}
		extType := binary.BigEndian.Uint16(msg[extOff : extOff+2])
		extLen := int(binary.BigEndian.Uint16(msg[extOff+2 : extOff+4]))
		extOff += 4
		if extOff+extLen > end {
			return 0, false, false, errors.New("tlswire: truncated ServerHello extension payload")
		}
		if extType == 0x002b {
			if seenSupportedVersions {
				return 0, false, false, errors.New("tlswire: duplicate supported_versions extension")
			}
			if extLen != 2 {
				return 0, false, false, fmt.Errorf("tlswire: invalid supported_versions extension length %d", extLen)
			}
			seenSupportedVersions = true
			ver := binary.BigEndian.Uint16(msg[extOff : extOff+2])
			isTLS13 = ver == tls.VersionTLS13
		}
		extOff += extLen
	}
	if isTLS13 && legacyVer != tls.VersionTLS12 {
		return 0, false, false, fmt.Errorf("tlswire: TLS 1.3 ServerHello invalid legacy_version 0x%04x", legacyVer)
	}
	return cipherSuite, isTLS13, true, nil
}

// TLSVersionName returns the canonical display label for a TLS wire version.
func TLSVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	case 0:
		return ""
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// CurveName returns the canonical display label for a TLS key-exchange CurveID.
func CurveName(id tls.CurveID) string {
	if id == 0 {
		return "NONE"
	}
	return id.String()
}

// IsIPLiteral reports whether host (optionally bracketed) parses as an IPv4 or IPv6 literal.
func IsIPLiteral(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if h == "" {
		return false
	}
	_, err := netip.ParseAddr(h)
	return err == nil
}

// IsPQCGroupCodepoint reports whether grp is in the closed positive set of IANA / NIST
// post-quantum or hybrid ML-KEM TLS NamedGroup codepoints:
//   - 0x0200 (MLKEM512)
//   - 0x0201 (MLKEM768)
//   - 0x0202 (MLKEM1024)
//   - 0x11eb (SecP256r1MLKEM768)
//   - 0x11ec (X25519MLKEM768)
//   - 0x11ed (SecP384r1MLKEM1024)
func IsPQCGroupCodepoint(grp uint16) bool {
	switch grp {
	case 0x0200, 0x0201, 0x0202, 0x11eb, 0x11ec, 0x11ed:
		return true
	default:
		return false
	}
}

// IsCNSA2GroupCodepoint reports whether grp is a CNSA 2.0 Level-5 ML-KEM-1024 TLS NamedGroup:
//   - 0x0202 (MLKEM1024)
//   - 0x11ed (SecP384r1MLKEM1024)
func IsCNSA2GroupCodepoint(grp uint16) bool {
	switch grp {
	case 0x0202, 0x11ed:
		return true
	default:
		return false
	}
}

type parsedClientHello struct {
	csLenOffset   int
	csStart       int
	csEnd         int
	hasExtensions bool
	extLenOffset  int
	extStart      int
	sgExtOffset   int
	sgExtEnd      int
}

// parseClientHello strictly validates a single ClientHello handshake message (ch[0] == 0x01)
// with exact 24-bit Handshake body length (4 + hsLen == len(ch)), legacy_version in 0x0300..0x0303,
// exact sub-vector bounds (never clamping via min()), and no duplicate supported_groups (0x000a)
// or key_share (0x0033) extensions. On malformed or truncated input it returns ok == false.
func parseClientHello(ch []byte) (parsedClientHello, bool) {
	if len(ch) < 4 || ch[0] != 0x01 {
		return parsedClientHello{}, false
	}
	hsLen := int(ch[1])<<16 | int(ch[2])<<8 | int(ch[3])
	if 4+hsLen != len(ch) || hsLen < 38 {
		return parsedClientHello{}, false
	}
	// legacy_version must be 0x0300..0x0303 (SSL 3.0 .. TLS 1.2/1.3 legacy_version).
	if ch[4] != 0x03 || ch[5] > 0x03 {
		return parsedClientHello{}, false
	}

	// Skip Handshake header (4) + legacy_version (2) + random (32).
	pos := 4 + 2 + 32

	// legacy_session_id<0..32>
	sidLen := int(ch[pos])
	pos++
	if sidLen > 32 || pos+sidLen > len(ch) {
		return parsedClientHello{}, false
	}
	pos += sidLen

	// cipher_suites<2..2^16-2>
	if pos+2 > len(ch) {
		return parsedClientHello{}, false
	}
	csLenOffset := pos
	csLen := int(binary.BigEndian.Uint16(ch[pos : pos+2]))
	pos += 2
	if csLen < 2 || csLen%2 != 0 || pos+csLen > len(ch) {
		return parsedClientHello{}, false
	}
	csStart := pos
	csEnd := pos + csLen
	pos = csEnd

	// legacy_compression_methods<1..2^8-1>
	if pos+1 > len(ch) {
		return parsedClientHello{}, false
	}
	compLen := int(ch[pos])
	pos++
	if compLen < 1 || pos+compLen > len(ch) {
		return parsedClientHello{}, false
	}
	pos += compLen

	res := parsedClientHello{
		csLenOffset: csLenOffset,
		csStart:     csStart,
		csEnd:       csEnd,
		sgExtOffset: -1,
	}

	// TLS 1.2 permits omitting extensions altogether when pos == len(ch);
	// when present, 2 + extTotal must match len(ch) exactly.
	if pos == len(ch) {
		return res, true
	}
	if pos+2 > len(ch) {
		return parsedClientHello{}, false
	}
	extLenOffset := pos
	extTotal := int(binary.BigEndian.Uint16(ch[pos : pos+2]))
	pos += 2
	if pos+extTotal != len(ch) {
		return parsedClientHello{}, false
	}
	res.hasExtensions = true
	res.extLenOffset = extLenOffset
	res.extStart = pos

	// Validate every extension header and supported_groups / key_share sub-length strictly.
	seenKeyShare := false
	for epos := pos; epos < len(ch); {
		if epos+4 > len(ch) {
			return parsedClientHello{}, false
		}
		extHdrStart := epos
		extType := binary.BigEndian.Uint16(ch[epos : epos+2])
		extLen := int(binary.BigEndian.Uint16(ch[epos+2 : epos+4]))
		epos += 4
		if epos+extLen > len(ch) {
			return parsedClientHello{}, false
		}
		extData := ch[epos : epos+extLen]
		epos += extLen

		switch extType {
		case 0x000a: // supported_groups: NamedGroup named_group_list<2..2^16-1>
			if res.sgExtOffset >= 0 {
				return parsedClientHello{}, false
			}
			if len(extData) < 2 {
				return parsedClientHello{}, false
			}
			listLen := int(binary.BigEndian.Uint16(extData[0:2]))
			if listLen < 2 || listLen%2 != 0 || 2+listLen != len(extData) {
				return parsedClientHello{}, false
			}
			res.sgExtOffset = extHdrStart
			res.sgExtEnd = epos
		case 0x0033: // key_share (ClientHello): KeyShareEntry client_shares<0..2^16-1>
			if seenKeyShare {
				return parsedClientHello{}, false
			}
			seenKeyShare = true
			if len(extData) < 2 {
				return parsedClientHello{}, false
			}
			entriesLen := int(binary.BigEndian.Uint16(extData[0:2]))
			if 2+entriesLen != len(extData) {
				return parsedClientHello{}, false
			}
			kpos := 2
			for kpos < len(extData) {
				if kpos+4 > len(extData) {
					return parsedClientHello{}, false
				}
				kLen := int(binary.BigEndian.Uint16(extData[kpos+2 : kpos+4]))
				if kLen < 1 || kpos+4+kLen > len(extData) {
					return parsedClientHello{}, false
				}
				kpos += 4 + kLen
			}
		}
	}

	return res, true
}

// IsValidClientHello reports whether ch is a structurally valid TLS ClientHello handshake
// message (type 0x01, exact 24-bit body length, legacy_version 0x0300..0x0303, sidLen <= 32,
// valid cipher_suites & compression_methods, and well-formed extensions with no duplicate
// supported_groups or key_share extensions).
func IsValidClientHello(ch []byte) bool {
	_, ok := parseClientHello(ch)
	return ok
}

// ClientHelloHasNamedGroup parses a single RFC 8446 ClientHello handshake message (ch[0] == 0x01)
// strictly and reports whether any group in supported_groups (0x000a) or key_share (0x0033)
// satisfies match. Any malformed or truncated ClientHello fails closed and returns false.
func ClientHelloHasNamedGroup(ch []byte, match func(uint16) bool) bool {
	if match == nil {
		return false
	}
	parsed, ok := parseClientHello(ch)
	if !ok || !parsed.hasExtensions {
		return false
	}

	extensions := ch[parsed.extStart:]
	epos := 0
	for epos < len(extensions) {
		extType := binary.BigEndian.Uint16(extensions[epos : epos+2])
		extLen := int(binary.BigEndian.Uint16(extensions[epos+2 : epos+4]))
		epos += 4
		extData := extensions[epos : epos+extLen]
		epos += extLen

		switch extType {
		case 0x000a:
			for i := 2; i < len(extData); i += 2 {
				if match(binary.BigEndian.Uint16(extData[i : i+2])) {
					return true
				}
			}
		case 0x0033:
			for kpos := 2; kpos < len(extData); {
				grp := binary.BigEndian.Uint16(extData[kpos : kpos+2])
				kLen := int(binary.BigEndian.Uint16(extData[kpos+2 : kpos+4]))
				if match(grp) {
					return true
				}
				kpos += 4 + kLen
			}
		}
	}
	return false
}

// ClientHelloHasPQCGroup reports whether ch is a well-formed ClientHello offering any PQC or
// hybrid ML-KEM group in supported_groups (0x000a) or key_share (0x0033).
func ClientHelloHasPQCGroup(ch []byte) bool {
	return ClientHelloHasNamedGroup(ch, IsPQCGroupCodepoint)
}

// ClientHelloHasCNSA2Group reports whether ch is a well-formed ClientHello offering any CNSA 2.0
// Level-5 ML-KEM-1024 group in supported_groups (0x000a) or key_share (0x0033).
func ClientHelloHasCNSA2Group(ch []byte) bool {
	return ClientHelloHasNamedGroup(ch, IsCNSA2GroupCodepoint)
}

// ClientHelloOffersOnlyCipher reports whether ch is a well-formed ClientHello offering target
// as its sole cipher suite.
func ClientHelloOffersOnlyCipher(ch []byte, target uint16) bool {
	parsed, ok := parseClientHello(ch)
	if !ok || parsed.csEnd-parsed.csStart != 2 {
		return false
	}
	return binary.BigEndian.Uint16(ch[parsed.csStart:parsed.csEnd]) == target
}

// RewriteClientHelloCipherSuites replaces the cipher_suites vector in a structurally valid
// ClientHello handshake message (no 5-byte TLS record header) with ciphers, updating the
// 24-bit Handshake length and 16-bit cipher_suites length without uint16 overflow.
func RewriteClientHelloCipherSuites(ch []byte, ciphers []uint16) ([]byte, error) {
	if len(ciphers) == 0 {
		return nil, errors.New("tlswire: cipher suites list must not be empty")
	}
	if len(ciphers) >= 32768 {
		return nil, fmt.Errorf("tlswire: cipher suites count %d overflows uint16 wire length", len(ciphers))
	}
	parsed, ok := parseClientHello(ch)
	if !ok {
		return nil, errors.New("tlswire: invalid TLS ClientHello message")
	}
	oldCSLen := parsed.csEnd - parsed.csStart
	newCSLen := 2 * len(ciphers)
	newBodyLen := (len(ch) - 4) - oldCSLen + newCSLen
	if newBodyLen <= 0 || newBodyLen > 0xffffff {
		return nil, errors.New("tlswire: rewritten ClientHello length out of range")
	}

	out := make([]byte, 0, 4+newBodyLen)
	out = append(out, 0x01, byte(newBodyLen>>16), byte(newBodyLen>>8), byte(newBodyLen))
	out = append(out, ch[4:parsed.csLenOffset]...)
	out = binary.BigEndian.AppendUint16(out, uint16(newCSLen))
	for _, c := range ciphers {
		out = binary.BigEndian.AppendUint16(out, c)
	}
	out = append(out, ch[parsed.csEnd:]...)
	return out, nil
}

// RewriteClientHelloSupportedGroups replaces the supported_groups (0x000a) extension in a
// structurally valid ClientHello handshake message (no 5-byte TLS record header) with groups,
// enforcing single-occurrence 0x000a and guarding all uint16 extension lengths against overflow.
func RewriteClientHelloSupportedGroups(ch []byte, groups []uint16) ([]byte, error) {
	if len(groups) == 0 {
		return nil, errors.New("tlswire: supported groups list must not be empty")
	}
	// A supported_groups extension occupies 4 (ext hdr) + 2 (list len) + 2*len(groups) bytes
	// inside the uint16 extensions vector (max 65535), so len(groups) > 32764 always overflows.
	const maxSupportedGroups = (0xffff - 6) / 2
	if len(groups) > maxSupportedGroups {
		return nil, fmt.Errorf("tlswire: supported groups count %d overflows uint16 wire length", len(groups))
	}
	parsed, ok := parseClientHello(ch)
	if !ok {
		return nil, errors.New("tlswire: invalid TLS ClientHello message")
	}
	if !parsed.hasExtensions || parsed.sgExtOffset < 0 {
		return nil, errors.New("tlswire: ClientHello missing supported_groups extension")
	}

	listLen := 2 * len(groups)
	payloadLen := 2 + listLen
	newSGTotal := 4 + payloadLen
	oldSGTotal := parsed.sgExtEnd - parsed.sgExtOffset
	oldExtTotal := len(ch) - parsed.extStart
	newExtTotal := oldExtTotal - oldSGTotal + newSGTotal
	if newExtTotal <= 0 || newExtTotal > 0xffff {
		return nil, errors.New("tlswire: rewritten ClientHello extensions exceed 65535 bytes")
	}
	newBodyLen := (parsed.extLenOffset - 4) + 2 + newExtTotal
	if newBodyLen <= 0 || newBodyLen > 0xffffff {
		return nil, errors.New("tlswire: rewritten ClientHello length out of range")
	}

	out := make([]byte, 0, 4+newBodyLen)
	out = append(out, 0x01, byte(newBodyLen>>16), byte(newBodyLen>>8), byte(newBodyLen))
	out = append(out, ch[4:parsed.extLenOffset]...)
	out = binary.BigEndian.AppendUint16(out, uint16(newExtTotal))
	out = append(out, ch[parsed.extStart:parsed.sgExtOffset]...)
	out = binary.BigEndian.AppendUint16(out, 0x000a)
	out = binary.BigEndian.AppendUint16(out, uint16(payloadLen))
	out = binary.BigEndian.AppendUint16(out, uint16(listLen))
	for _, g := range groups {
		out = binary.BigEndian.AppendUint16(out, g)
	}
	out = append(out, ch[parsed.sgExtEnd:]...)
	return out, nil
}

// ReadClientHelloRecords reads and reassembles up to MaxClientHelloRecords consecutive TLS
// Handshake records (content_type == 0x16, legacy_record_version in 0x0300..0x0303,
// 1 <= recLen <= MaxTLSPlaintextRecordLen) from r until a complete, structurally valid
// ClientHello handshake message (4 + hsLen, clientHello[0] == 0x01) is assembled within
// maxHandshakeBytes (4..65536). Any trailing bytes past 4 + hsLen on any record (including
// record 1) and any malformed ClientHello fail closed.
//
// It returns rawRecords (the exact concatenated 5-byte record headers + payloads read from r
// for verbatim upstream forwarding), clientHello (exact 4+hsLen handshake message), and
// firstRecordLen (the payload length of the first TLS record).
func ReadClientHelloRecords(r io.Reader, maxHandshakeBytes int) (rawRecords []byte, clientHello []byte, firstRecordLen int, err error) {
	if r == nil {
		return nil, nil, 0, errors.New("tlswire: nil reader")
	}
	if maxHandshakeBytes < 4 || maxHandshakeBytes > 65536 {
		return nil, nil, 0, fmt.Errorf("tlswire: invalid maxHandshakeBytes %d (must be in 4..65536)", maxHandshakeBytes)
	}

	var (
		hsBuf       []byte
		recordCount int
		targetLen   int
		hdr         [5]byte
	)

	for {
		if recordCount >= MaxClientHelloRecords {
			return nil, nil, 0, fmt.Errorf("tlswire: ClientHello exceeded maximum %d TLS records", MaxClientHelloRecords)
		}
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, nil, 0, fmt.Errorf("tlswire: read TLS record header: %w", err)
		}
		if hdr[0] != 0x16 {
			return nil, nil, 0, fmt.Errorf("tlswire: unexpected TLS record content_type 0x%02x (expected 0x16 Handshake)", hdr[0])
		}
		if hdr[1] != 0x03 || hdr[2] > 0x03 {
			return nil, nil, 0, fmt.Errorf("tlswire: invalid TLS record legacy_record_version 0x%02x%02x (expected 0x0300..0x0303)", hdr[1], hdr[2])
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen < 1 || recLen > MaxTLSPlaintextRecordLen {
			return nil, nil, 0, fmt.Errorf("tlswire: invalid TLS record length %d (must be in 1..%d)", recLen, MaxTLSPlaintextRecordLen)
		}
		if len(hsBuf)+recLen > maxHandshakeBytes {
			return nil, nil, 0, fmt.Errorf("tlswire: cumulative handshake bytes %d exceed maxHandshakeBytes %d", len(hsBuf)+recLen, maxHandshakeBytes)
		}
		if targetLen > 0 && len(hsBuf)+recLen > targetLen {
			return nil, nil, 0, fmt.Errorf("tlswire: unexpected trailing bytes (%d) past ClientHello boundary (%d)", len(hsBuf)+recLen-targetLen, targetLen)
		}

		recordCount++
		if recordCount == 1 {
			firstRecordLen = recLen
		}

		rawOff := len(rawRecords)
		rawRecords = slices.Grow(rawRecords, 5+recLen)
		rawRecords = append(rawRecords, hdr[:]...)
		rawRecords = rawRecords[:rawOff+5+recLen]
		payload := rawRecords[rawOff+5 : rawOff+5+recLen]
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, nil, 0, fmt.Errorf("tlswire: read TLS record payload: %w", err)
		}

		hsBuf = slices.Grow(hsBuf, recLen)
		hsBuf = append(hsBuf, payload...)
		if hsBuf[0] != 0x01 {
			return nil, nil, 0, fmt.Errorf("tlswire: unexpected TLS handshake type 0x%02x (expected 0x01 ClientHello)", hsBuf[0])
		}
		if len(hsBuf) < 4 {
			continue
		}

		if targetLen == 0 {
			hsLen := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
			targetLen = 4 + hsLen
			if targetLen > maxHandshakeBytes {
				return nil, nil, 0, fmt.Errorf("tlswire: ClientHello message length %d exceeds maxHandshakeBytes %d", targetLen, maxHandshakeBytes)
			}
			if hsLen < 41 {
				return nil, nil, 0, fmt.Errorf("tlswire: ClientHello handshake length %d below minimum valid size", hsLen)
			}
			if rem := targetLen - len(hsBuf); rem > 0 {
				hsBuf = slices.Grow(hsBuf, rem)
				rawRecords = slices.Grow(rawRecords, rem)
			}
		}

		if len(hsBuf) > targetLen {
			return nil, nil, 0, fmt.Errorf("tlswire: unexpected trailing bytes (%d) past ClientHello boundary (%d)", len(hsBuf)-targetLen, targetLen)
		}
		if len(hsBuf) < targetLen {
			continue
		}
		if !IsValidClientHello(hsBuf) {
			return nil, nil, 0, errors.New("tlswire: malformed ClientHello handshake message")
		}

		return rawRecords, hsBuf[:targetLen:targetLen], firstRecordLen, nil
	}
}
