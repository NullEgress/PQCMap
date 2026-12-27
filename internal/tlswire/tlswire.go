// Package tlswire provides canonical, zero-dependency TLS handshake wire parsers and
// formatting helpers shared by TCP TLS (tlsprobe) and QUIC TLS (quicprobe).
package tlswire

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// MaxServerHelloLen caps an accepted ServerHello / HelloRetryRequest handshake message.
const MaxServerHelloLen = 256 * 1024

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
