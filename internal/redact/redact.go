// Package redact implements the stateless, keyed HMAC-SHA256 pseudonymization contract
// shared bit-for-bit between the Go pqcmap scanner and Python pqcmap-cbom analyzer.
package redact

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/NullEgress/PQCMap/internal/safefile"
	"github.com/NullEgress/PQCMap/internal/schema"
)

// MaxKeyFileBytes caps redaction key file reads.
const MaxKeyFileBytes = 4096

var (
	reSentinelHost        = regexp.MustCompile(`^host-([0-9a-f]{10})([0-9a-f]{4})\.redacted\.local$`)
	reSentinelToken       = regexp.MustCompile(`^redacted-([0-9a-f]{8})([0-9a-f]{4})$`)
	reSentinelPath        = regexp.MustCompile(`^/redacted/([0-9a-f]{8})([0-9a-f]{4})$`)
	reSentinelAtToken     = regexp.MustCompile(`^redacted-([0-9a-f]{8})([0-9a-f]{4})@(?:host-([0-9a-f]{10})([0-9a-f]{4})\.)?redacted\.local$`)
	reSchemePrefix        = regexp.MustCompile(`^([a-zA-Z][a-zA-Z0-9+.-]*)://(.*)$`)
	reURIInText           = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>` + "`" + `]+)`)
	reIPv4InText          = regexp.MustCompile(`(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})`)
	reStrictVerKW         = regexp.MustCompile(`(?i)(?:^|[\s(\[{,;"'-])(?:openssl|openssh|libressl|boringssl|wolfssl|gnutls|mbedtls|rustls|nss|liboqs|python|golang|openjdk|linux|alpine|debian|ubuntu|glibc|version|ver|release)[\s/=:_+-]+$`)
	reSemverTail          = regexp.MustCompile(`(?i)^\.(?:alpha|beta|rc|pre|post|dev|patch|final)(?:[^a-zA-Z0-9]|$)`)
	reSemverTag           = regexp.MustCompile(`(?i)^v?\d+(?:\.\d+)+\.(?:alpha|beta|rc|pre|post|dev|patch|final)$`)
	reNonWSAtToken        = regexp.MustCompile(`[^\s@]*@\S*`)
	reHexGroupBeforeColon = regexp.MustCompile(`(?:^|[^0-9a-zA-Z])[0-9a-fA-F]{1,4}$`)

	rfc2544Prefix = netip.MustParsePrefix("198.18.0.0/15")
	rfc3849Prefix = netip.MustParsePrefix("2001:db8::/32")
)

func isDocRedactedIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	if addr.Is4() {
		return rfc2544Prefix.Contains(addr)
	}
	if addr.Is4In6() {
		return false
	}
	return rfc3849Prefix.Contains(addr)
}

// preservedOIDPrefixes lists standard cryptographic/PKI OID arcs preserved verbatim.
// 1.3.6.1.4.1.32473. is the RFC 5612 documentation PEN arc used for redacted PEN OIDs
// (ensuring idempotency).
var preservedOIDPrefixes = []string{
	"2.16.840.1.101.",
	"1.2.840.",
	"1.3.101.",
	"1.3.132.",
	"1.3.6.1.5.5.7.",
	"2.5.",
	"1.3.14.",
	"1.3.36.",
	"0.4.0.",
	"1.2.643.",
	"1.2.156.",
	"1.3.6.1.4.1.32473.",
}

var privateOrSpecialV4Prefixes = func() []netip.Prefix {
	cidrs := []string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.2.0/24",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"224.0.0.0/4",
		"240.0.0.0/4",
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}()

// knownSSHAlgos is the closed positive allowlist of standard IANA / RFC / OpenSSH /
// Go x/crypto/ssh algorithm identifiers (matching Python crypto_norm.KNOWN_SSH_ALGOS).
var knownSSHAlgos = map[string]struct{}{
	// KEX
	"mlkem1024nistp384-sha384":             {},
	"mlkem768x25519-sha256":                {},
	"mlkem768nistp256-sha256":              {},
	"sntrup761x25519-sha512":               {},
	"sntrup761x25519-sha512@openssh.com":   {},
	"curve25519-sha256":                    {},
	"curve25519-sha256@libssh.org":         {},
	"curve448-sha512":                      {},
	"ecdh-sha2-nistp256":                   {},
	"ecdh-sha2-nistp384":                   {},
	"ecdh-sha2-nistp521":                   {},
	"diffie-hellman-group1-sha1":           {},
	"diffie-hellman-group14-sha1":          {},
	"diffie-hellman-group14-sha256":        {},
	"diffie-hellman-group15-sha512":        {},
	"diffie-hellman-group16-sha512":        {},
	"diffie-hellman-group17-sha512":        {},
	"diffie-hellman-group18-sha512":        {},
	"diffie-hellman-group-exchange-sha1":   {},
	"diffie-hellman-group-exchange-sha256": {},
	"ext-info-c":                           {},
	"ext-info-s":                           {},
	"kex-strict-c-v00@openssh.com":         {},
	"kex-strict-s-v00@openssh.com":         {},
	// Host keys, certificates, and signature algorithms
	"ssh-mldsa-87":                                   {},
	"ssh-mldsa-65":                                   {},
	"ssh-mldsa-44":                                   {},
	"ssh-mldsa-87-cert-v01@golang.org":               {},
	"ssh-mldsa-65-cert-v01@golang.org":               {},
	"ssh-mldsa-44-cert-v01@golang.org":               {},
	"ssh-mldsa44-ed25519":                            {},
	"ssh-mldsa44-ed25519-cert":                       {},
	"ssh-mldsa87-p384":                               {},
	"ssh-ed25519":                                    {},
	"ssh-ed25519-cert-v01@openssh.com":               {},
	"ssh-ed448":                                      {},
	"sk-ssh-ed25519@openssh.com":                     {},
	"sk-ssh-ed25519-cert-v01@openssh.com":            {},
	"ecdsa-sha2-nistp256":                            {},
	"ecdsa-sha2-nistp256-cert-v01@openssh.com":       {},
	"ecdsa-sha2-nistp384":                            {},
	"ecdsa-sha2-nistp384-cert-v01@openssh.com":       {},
	"ecdsa-sha2-nistp521":                            {},
	"ecdsa-sha2-nistp521-cert-v01@openssh.com":       {},
	"sk-ecdsa-sha2-nistp256@openssh.com":             {},
	"sk-ecdsa-sha2-nistp256-cert-v01@openssh.com":    {},
	"webauthn-sk-ecdsa-sha2-nistp256@openssh.com":    {},
	"rsa-sha2-256":                                   {},
	"rsa-sha2-256-cert-v01@openssh.com":              {},
	"rsa-sha2-512":                                   {},
	"rsa-sha2-512-cert-v01@openssh.com":              {},
	"ssh-rsa":                                        {},
	"ssh-rsa-cert-v01@openssh.com":                   {},
	"ssh-dss":                                        {},
	"ssh-dss-cert-v01@openssh.com":                   {},
	"ssh-rsa+rsa-sha2-256":                           {},
	"ssh-rsa+rsa-sha2-512":                           {},
	"ssh-rsa+ssh-rsa":                                {},
	// Ciphers
	"AEAD_AES_128_GCM":                {},
	"AEAD_AES_256_GCM":                {},
	"aes128-gcm@openssh.com":          {},
	"aes256-gcm@openssh.com":          {},
	"chacha20-poly1305@openssh.com":   {},
	"aes128-ctr":                      {},
	"aes192-ctr":                      {},
	"aes256-ctr":                      {},
	"aes128-cbc":                      {},
	"aes192-cbc":                      {},
	"aes256-cbc":                      {},
	"3des-cbc":                        {},
	"3des-ctr":                        {},
	"blowfish-cbc":                    {},
	"cast128-cbc":                     {},
	"twofish128-cbc":                  {},
	"twofish192-cbc":                  {},
	"twofish256-cbc":                  {},
	"twofish-cbc":                     {},
	"twofish128-ctr":                  {},
	"twofish192-ctr":                  {},
	"twofish256-ctr":                  {},
	"arcfour":                         {},
	"arcfour128":                      {},
	"arcfour256":                      {},
	"none":                            {},
	// MACs
	"hmac-sha2-512":                   {},
	"hmac-sha2-512-etm@openssh.com":   {},
	"hmac-sha2-384":                   {},
	"hmac-sha2-384-etm@openssh.com":   {},
	"hmac-sha2-256":                   {},
	"hmac-sha2-256-etm@openssh.com":   {},
	"hmac-sha1":                       {},
	"hmac-sha1-96":                    {},
	"hmac-sha1-etm@openssh.com":       {},
	"hmac-sha1-96-etm@openssh.com":    {},
	"hmac-md5":                        {},
	"hmac-md5-96":                     {},
	"hmac-md5-etm@openssh.com":        {},
	"hmac-md5-96-etm@openssh.com":     {},
	"umac-64@openssh.com":             {},
	"umac-64-etm@openssh.com":         {},
	"umac-128@openssh.com":            {},
	"umac-128-etm@openssh.com":        {},
	"hmac-ripemd160":                  {},
	"hmac-ripemd160@openssh.com":      {},
	"hmac-ripemd160-etm@openssh.com":  {},
	// Compression
	"zlib":                            {},
	"zlib@openssh.com":                {},
}

var reservedGenericHostTokens = map[string]struct{}{
	"tls": {}, "ssh": {}, "quic": {}, "smtp": {}, "imap": {}, "ldap": {}, "postgres": {},
	"tcp": {}, "udp": {}, "err": {}, "error": {}, "none": {}, "timeout": {}, "reset": {},
	"eof": {}, "cnsa": {}, "pqc": {}, "rsa": {}, "ecdsa": {}, "ed25519": {}, "host": {},
	"key": {}, "cert": {}, "chain": {}, "pass": {}, "probe": {}, "server": {}, "client": {},
}

// ResolveKeyWithPresence resolves the redaction key from CLI flags (preserving explicit
// empty-flag presence so --redact-key= and --redact-key-file= fail closed instead of falling
// back to PQCMAP_REDACT_KEY or CSPRNG), key file, or environment variable.
func ResolveKeyWithPresence(redact bool, keyVal string, keySet bool, keyFile string, keyFileSet bool, envVal string) (string, error) {
	hasKey := keySet || keyVal != ""
	hasKeyFile := keyFileSet || keyFile != ""
	if !redact {
		if hasKey || hasKeyFile {
			return "", errors.New("--redact-key / --redact-key-file require --redact")
		}
		return "", nil
	}
	if hasKey && hasKeyFile {
		return "", errors.New("--redact-key and --redact-key-file are mutually exclusive")
	}
	if hasKeyFile {
		if strings.TrimSpace(keyFile) == "" {
			return "", errors.New("--redact-key-file must not be empty or whitespace-only")
		}
		f, err := safefile.OpenRegularReadOnly(keyFile)
		if err != nil {
			return "", fmt.Errorf("open redact key file: %w", err)
		}
		data, rerr := io.ReadAll(io.LimitReader(f, MaxKeyFileBytes+1))
		cerr := f.Close()
		if rerr != nil {
			return "", fmt.Errorf("read redact key file: %w", rerr)
		}
		if cerr != nil {
			return "", fmt.Errorf("close redact key file: %w", cerr)
		}
		if len(data) > MaxKeyFileBytes {
			return "", fmt.Errorf("redact key file %q exceeds %d-byte limit", keyFile, MaxKeyFileBytes)
		}
		if !utf8.Valid(data) {
			return "", fmt.Errorf("redact key file %q must be valid UTF-8", keyFile)
		}
		key := strings.TrimRight(string(data), "\r\n")
		if strings.TrimSpace(key) == "" {
			return "", fmt.Errorf("redact key file %q must not be empty", keyFile)
		}
		return key, nil
	}
	if hasKey {
		if strings.TrimSpace(keyVal) == "" {
			return "", errors.New("--redact-key must not be empty or whitespace-only")
		}
		return keyVal, nil
	}
	if envVal != "" {
		key := strings.TrimRight(envVal, "\r\n")
		if strings.TrimSpace(key) == "" {
			return "", errors.New("redaction key environment variable must not be empty or whitespace-only")
		}
		return key, nil
	}
	var rnd [32]byte
	if _, err := io.ReadFull(rand.Reader, rnd[:]); err != nil {
		return "", fmt.Errorf("generate random redact key: %w", err)
	}
	return hex.EncodeToString(rnd[:]), nil
}

// ResolveKey resolves the redaction key from CLI flags, key file, or environment variable,
// failing closed on invalid combinations or unsafe key files.
func ResolveKey(redact bool, keyFlag, keyFileFlag, envVal string) (string, error) {
	return ResolveKeyWithPresence(redact, keyFlag, keyFlag != "", keyFileFlag, keyFileFlag != "", envVal)
}

// Redactor performs stateless, concurrency-safe HMAC-SHA256 pseudonymization.
type Redactor struct {
	key []byte
}

// New constructs a stateless Redactor with the supplied non-empty key string.
func New(key string) (*Redactor, error) {
	if strings.TrimSpace(key) == "" {
		return nil, errors.New("redact key must not be empty or whitespace-only")
	}
	k := make([]byte, len(key))
	copy(k, key)
	return &Redactor{key: k}, nil
}

// mac computes HMAC-SHA256(key, ASCII(domain) || 0x00 || data).
func (r *Redactor) mac(domain string, data []byte) []byte {
	h := hmac.New(sha256.New, r.key)
	_, _ = h.Write([]byte(domain))
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(data)
	return h.Sum(nil)
}

func (r *Redactor) expandMAC(domain string, raw []byte, outLen int) []byte {
	out := make([]byte, 0, outLen)
	input := make([]byte, 1+len(raw))
	copy(input[1:], raw)
	for counter := byte(0); len(out) < outLen; counter++ {
		input[0] = counter
		block := r.mac(domain, input)
		need := min(len(block), outLen-len(out))
		out = append(out, block[:need]...)
	}
	return out
}

// Host deterministically pseudonymizes a DNS hostname (preserving leading "*." wildcards)
// or delegates IP literals to IPv4/IPv6. Keyed sentinel MAC verification ensures idempotency
// without allowing forged "*.redacted.local" hostnames to bypass redaction.
func (r *Redactor) Host(h string) string {
	return r.redactHost(h, false)
}

func (r *Redactor) redactHost(h string, alreadyRedacted bool) string {
	if h == "" {
		return ""
	}
	raw := strings.TrimSpace(h)
	if raw == "" {
		return r.Token(h)
	}
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		inner := strings.TrimSpace(raw[1 : len(raw)-1])
		if inner == "" {
			return r.Token(h)
		}
		if addr, ok := parseIPString(inner); ok {
			return r.redactParsedAddrForScan(addr, alreadyRedacted)
		}
		raw = inner
	}

	norm := strings.TrimRight(strings.ToLower(raw), ".")
	if norm == "" {
		return r.Token(h)
	}
	prefix := ""
	for strings.HasPrefix(norm, "*.") {
		prefix += "*."
		norm = norm[2:]
	}
	if norm == "" {
		return r.Token(h)
	}
	if prefix == "" {
		if addr, ok := parseIPString(norm); ok {
			return r.redactParsedAddrForScan(addr, alreadyRedacted)
		}
	}

	if m := reSentinelHost.FindStringSubmatch(norm); m != nil {
		payload, tag := m[1], m[2]
		wantTag := hex.EncodeToString(r.mac("sentinel-host", []byte(payload))[:2])
		if subtle.ConstantTimeCompare([]byte(tag), []byte(wantTag)) == 1 {
			return prefix + norm
		}
	}

	payload := hex.EncodeToString(r.mac("host", []byte(norm))[:5])
	tag := hex.EncodeToString(r.mac("sentinel-host", []byte(payload))[:2])
	return prefix + "host-" + payload + tag + ".redacted.local"
}

// IPv4 deterministically maps a canonical IPv4 address into RFC 2544 198.18.0.0/15
// using 198.(18 + d[0]&1).d[1].(1 + d[2]%254).
func (r *Redactor) IPv4(ip string) string {
	if ip == "" {
		return ""
	}
	raw := strings.TrimSpace(ip)
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		raw = strings.TrimSpace(raw[1 : len(raw)-1])
	}
	addr, ok := parseIPString(raw)
	if !ok {
		return r.Token(ip)
	}
	if addr.Is4() {
		return r.redactIPv4Addr(addr)
	}
	return r.redactIPv6Addr(addr)
}

func (r *Redactor) redactIPv4Addr(addr netip.Addr) string {
	canon := addr.Unmap().WithZone("").String()
	d := r.mac("ipv4", []byte(canon))
	b1 := 18 + int(d[0]&1)
	b2 := int(d[1])
	b3 := 1 + int(d[2]%254)
	return fmt.Sprintf("198.%d.%d.%d", b1, b2, b3)
}

// IPv6 deterministically maps a canonical RFC 5952 IPv6 address (zone stripped) into
// RFC 3849 documentation prefix 2001:db8::/32.
func (r *Redactor) IPv6(ip string) string {
	if ip == "" {
		return ""
	}
	raw := strings.TrimSpace(ip)
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		raw = strings.TrimSpace(raw[1 : len(raw)-1])
	}
	addr, ok := parseIPString(raw)
	if !ok {
		return r.Token(ip)
	}
	if addr.Is4() {
		return r.redactIPv4Addr(addr)
	}
	return r.redactIPv6Addr(addr)
}

func (r *Redactor) redactIPv6Addr(addr netip.Addr) string {
	canon := addr.WithZone("").String()
	d := r.mac("ipv6", []byte(canon))
	var out [16]byte
	out[0] = 0x20
	out[1] = 0x01
	out[2] = 0x0d
	out[3] = 0xb8
	copy(out[4:], d[:12])
	return netip.AddrFrom16(out).String()
}

// IP dispatches IPv4 or IPv6 literals to IPv4/IPv6 and falls back to Host/Token for non-IPs.
func (r *Redactor) IP(ip string) string {
	return r.redactIP(ip, false)
}

func (r *Redactor) redactIP(ip string, alreadyRedacted bool) string {
	if ip == "" {
		return ""
	}
	raw := strings.TrimSpace(ip)
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		raw = strings.TrimSpace(raw[1 : len(raw)-1])
	}
	if addr, ok := parseIPString(raw); ok {
		return r.redactParsedAddrForScan(addr, alreadyRedacted)
	}
	if raw == "" {
		return r.Token(ip)
	}
	return r.redactHost(raw, alreadyRedacted)
}

func (r *Redactor) redactParsedAddr(addr netip.Addr) string {
	if addr.Is4() {
		return r.redactIPv4Addr(addr)
	}
	return r.redactIPv6Addr(addr)
}

func (r *Redactor) redactParsedAddrForScan(addr netip.Addr, alreadyRedacted bool) string {
	if alreadyRedacted && isDocRedactedIP(addr) {
		return addr.String()
	}
	return r.redactParsedAddr(addr)
}

func (r *Redactor) redactIPv6AddrForScan(addr netip.Addr, alreadyRedacted bool) string {
	if alreadyRedacted && isDocRedactedIP(addr) {
		return addr.String()
	}
	return r.redactIPv6Addr(addr)
}

// Token deterministically pseudonymizes an opaque identifier with a keyed sentinel MAC
// so re-redaction is idempotent while forged "redacted-*" values are still pseudonymized.
func (r *Redactor) Token(v string) string {
	if v == "" {
		return ""
	}
	if m := reSentinelToken.FindStringSubmatch(v); m != nil {
		payload, tag := m[1], m[2]
		wantTag := hex.EncodeToString(r.mac("sentinel-tok", []byte(payload))[:2])
		if subtle.ConstantTimeCompare([]byte(tag), []byte(wantTag)) == 1 {
			return v
		}
	}
	payload := hex.EncodeToString(r.mac("tok", []byte(v))[:4])
	tag := hex.EncodeToString(r.mac("sentinel-tok", []byte(payload))[:2])
	return "redacted-" + payload + tag
}

// Path deterministically pseudonymizes a path string into "/redacted/<8hex><4hex>" with
// keyed sentinel MAC idempotency.
func (r *Redactor) Path(v string) string {
	if v == "" {
		return ""
	}
	if m := reSentinelPath.FindStringSubmatch(v); m != nil {
		payload, tag := m[1], m[2]
		wantTag := hex.EncodeToString(r.mac("sentinel-path", []byte(payload))[:2])
		if subtle.ConstantTimeCompare([]byte(tag), []byte(wantTag)) == 1 {
			return v
		}
	}
	payload := hex.EncodeToString(r.mac("path", []byte(v))[:4])
	tag := hex.EncodeToString(r.mac("sentinel-path", []byte(payload))[:2])
	return "/redacted/" + payload + tag
}

// DigestBytes pseudonymizes fixed-size cryptographic digest bytes (N in {16, 20, 32, 48, 64})
// preserving exact byte length N with keyed 4-byte sentinel MAC idempotency. Non-standard
// non-empty lengths fail closed to a 32-byte MAC rather than returning raw bytes.
func (r *Redactor) DigestBytes(raw []byte) []byte {
	n := len(raw)
	if n == 0 {
		return nil
	}
	switch n {
	case 16, 20, 32, 48, 64:
		nStr := strconv.Itoa(n)
		sentinelDomain := "sentinel-digest" + nStr
		wantTag := r.mac(sentinelDomain, raw[:n-4])
		if subtle.ConstantTimeCompare(raw[n-4:], wantTag[:4]) == 1 {
			out := make([]byte, n)
			copy(out, raw)
			return out
		}
		body := r.expandMAC("digest"+nStr, raw, n-4)
		tag := r.mac(sentinelDomain, body)
		out := make([]byte, n)
		copy(out[:n-4], body)
		copy(out[n-4:], tag[:4])
		return out
	default:
		sum := r.mac("digest-raw", raw)
		out := make([]byte, len(sum))
		copy(out, sum[:])
		return out
	}
}

// SHA256Digest pseudonymizes canonical "sha256:<64hex>" digests via DigestBytes(raw32).
// Non-canonical strings fail closed via Token.
func (r *Redactor) SHA256Digest(s string) string {
	if s == "" {
		return ""
	}
	const prefix = "sha256:"
	if !strings.HasPrefix(s, prefix) || len(s) != len(prefix)+64 {
		return r.Token(s)
	}
	raw, err := hex.DecodeString(s[len(prefix):])
	if err != nil || len(raw) != 32 {
		return r.Token(s)
	}
	return prefix + hex.EncodeToString(r.DigestBytes(raw))
}

// SSHFingerprint pseudonymizes canonical OpenSSH "SHA256:<43-raw-b64>" fingerprints using
// the exact same DigestBytes(raw32) transform as SHA256Digest for cross-source correlation.
// Non-canonical strings fail closed via Token.
func (r *Redactor) SSHFingerprint(s string) string {
	if s == "" {
		return ""
	}
	const prefix = "SHA256:"
	if !strings.HasPrefix(s, prefix) {
		return r.Token(s)
	}
	b64Part := s[len(prefix):]
	if len(b64Part) != 43 {
		return r.Token(s)
	}
	raw, err := base64.RawStdEncoding.Strict().DecodeString(b64Part)
	if err != nil || len(raw) != 32 || base64.RawStdEncoding.EncodeToString(raw) != b64Part {
		return r.Token(s)
	}
	return prefix + base64.RawStdEncoding.EncodeToString(r.DigestBytes(raw))
}

// SerialHex canonicalizes a hex certificate serial and pseudonymizes it into a 32-hex-char
// keyed-sentinel serial (24-hex body + 8-hex sentinel-serial tag).
func (r *Redactor) SerialHex(s string) string {
	if s == "" {
		return ""
	}
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return r.Token(s)
	}
	rawHex, ok := parseSerialHex(trimmed)
	if !ok {
		return r.Token(s)
	}
	canon := strings.TrimLeft(rawHex, "0")
	if canon == "" {
		canon = "0"
	}
	// Verify keyed 32-hex sentinel after zero-padding canonical hex to 32 chars so
	// redacted serials starting with '0' remain 100% idempotent even after upstream
	// canonicalization trims leading zeros.
	if len(canon) >= 1 && len(canon) <= 32 {
		cand := strings.Repeat("0", 32-len(canon)) + canon
		candBody := cand[:24]
		candTag := cand[24:]
		wantTag := hex.EncodeToString(r.mac("sentinel-serial", []byte(candBody))[:4])
		if subtle.ConstantTimeCompare([]byte(candTag), []byte(wantTag)) == 1 {
			return cand
		}
	}
	body := hex.EncodeToString(r.mac("serial", []byte(canon))[:12])
	tag := hex.EncodeToString(r.mac("sentinel-serial", []byte(body))[:4])
	return body + tag
}

// OID preserves standard cryptographic/PKI OID prefixes and maps private enterprise OIDs
// (and any non-allowlisted OID arcs) into RFC 5612 documentation PEN 1.3.6.1.4.1.32473.<a>.<b>.
func (r *Redactor) OID(oid string) string {
	if oid == "" {
		return ""
	}
	s := strings.TrimSpace(oid)
	if !isDottedOID(s) {
		return r.Token(oid)
	}
	if s == "1.3.6.1.4.1.32473" {
		return s
	}
	for _, pfx := range preservedOIDPrefixes {
		if strings.HasPrefix(s, pfx) {
			return s
		}
	}
	d := r.mac("pen-oid", []byte(s))
	a := binary.BigEndian.Uint32(d[0:4])
	b := binary.BigEndian.Uint32(d[4:8])
	return fmt.Sprintf("1.3.6.1.4.1.32473.%d.%d", a, b)
}

// CoarsenRFC3339 parses an RFC 3339 timestamp, converts to UTC, and truncates to the first
// instant of the month ("YYYY-MM-01T00:00:00Z"). Unparseable values fail closed via Token.
func (r *Redactor) CoarsenRFC3339(ts string) string {
	if ts == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(ts))
	if err != nil {
		return r.Token(ts)
	}
	u := t.UTC()
	return fmt.Sprintf("%04d-%02d-01T00:00:00Z", u.Year(), int(u.Month()))
}

// Endpoint redacts host/IP, userinfo, path, query (preserving ?sni= key with redacted host),
// and fragment while preserving protocol scheme and numeric port.
func (r *Redactor) Endpoint(ep string) string {
	return r.redactEndpoint(ep, false)
}

func (r *Redactor) redactEndpoint(ep string, alreadyRedacted bool) string {
	if ep == "" {
		return ""
	}
	var scheme, schemePrefix, rest string
	hasScheme := false
	if m := reSchemePrefix.FindStringSubmatch(ep); m != nil {
		scheme = m[1]
		schemePrefix = scheme + "://"
		rest = m[2]
		hasScheme = true
	} else {
		rest = ep
	}

	var hasFrag bool
	var frag string
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		frag = rest[idx+1:]
		rest = rest[:idx]
		hasFrag = true
	}

	var hasQuery bool
	var query string
	if idx := strings.IndexByte(rest, '?'); idx >= 0 {
		query = rest[idx+1:]
		rest = rest[:idx]
		hasQuery = true
	}

	authority := rest
	rawPath := ""
	if idx := strings.IndexByte(rest, '/'); idx >= 0 {
		authority = rest[:idx]
		rawPath = rest[idx:]
	}

	var redAuth string
	if idx := strings.LastIndexByte(authority, '@'); idx >= 0 {
		left := authority[:idx]
		right := authority[idx+1:]
		if looksLikeTargetBeforeSNI(left, right, scheme) {
			redLeft := r.redactHostPort(left, hasScheme, alreadyRedacted)
			redRight := ""
			if right != "" {
				redRight = r.redactHost(right, alreadyRedacted)
			}
			if redRight != "" {
				redAuth = redLeft + "@" + redRight
			} else {
				redAuth = redLeft
			}
		} else {
			redUser := ""
			if left != "" {
				redUser = r.Token(left)
			}
			redHP := r.redactHostPort(right, hasScheme, alreadyRedacted)
			if redUser != "" {
				redAuth = redUser + "@" + redHP
			} else {
				redAuth = redHP
			}
		}
	} else {
		redAuth = r.redactHostPort(authority, hasScheme, alreadyRedacted)
	}

	redPath := rawPath
	if rawPath != "" && rawPath != "/" {
		redPath = r.Path(rawPath)
	}

	redQuery := ""
	if hasQuery {
		if query == "" {
			redQuery = "?"
		} else {
			redQuery = "?" + r.redactQuery(query, alreadyRedacted)
		}
	}

	redFrag := ""
	if hasFrag {
		if frag == "" {
			redFrag = "#"
		} else {
			redFrag = "#" + r.Token(frag)
		}
	}

	return schemePrefix + redAuth + redPath + redQuery + redFrag
}

func (r *Redactor) redactQuery(query string, alreadyRedacted bool) string {
	var b strings.Builder
	start := 0
	for i := 0; i <= len(query); i++ {
		if i < len(query) && query[i] != '&' && query[i] != ';' {
			continue
		}
		seg := query[start:i]
		if seg != "" {
			if eq := strings.IndexByte(seg, '='); eq >= 0 {
				rawK := seg[:eq]
				rawV := seg[eq+1:]
				k, kerr := url.QueryUnescape(rawK)
				if kerr != nil {
					k = rawK
				}
				v, verr := url.QueryUnescape(rawV)
				if verr != nil {
					v = rawV
				}
				if strings.EqualFold(k, "sni") {
					if v != "" {
						b.WriteString("sni=")
						b.WriteString(url.QueryEscape(r.redactHost(v, alreadyRedacted)))
					} else {
						b.WriteString("sni=")
					}
				} else {
					if k != "" {
						b.WriteString(url.QueryEscape(r.Token(k)))
					}
					b.WriteByte('=')
					if v != "" {
						b.WriteString(url.QueryEscape(r.Token(v)))
					}
				}
			} else {
				k, kerr := url.QueryUnescape(seg)
				if kerr != nil {
					k = seg
				}
				if k != "" {
					b.WriteString(url.QueryEscape(r.Token(k)))
				}
			}
		}
		if i < len(query) {
			b.WriteByte(query[i])
		}
		start = i + 1
	}
	return b.String()
}

func (r *Redactor) redactHostPort(hp string, bracketBareV6 bool, alreadyRedacted bool) string {
	if hp == "" {
		return ""
	}
	if strings.HasPrefix(hp, "[") {
		closeIdx := strings.IndexByte(hp, ']')
		if closeIdx < 0 {
			inner := strings.TrimSpace(hp[1:])
			if inner == "" {
				return r.Token(hp)
			}
			return r.redactHost(inner, alreadyRedacted)
		}
		inner := strings.TrimSpace(hp[1:closeIdx])
		tail := hp[closeIdx+1:]
		var redHost string
		if inner == "" {
			redHost = r.Token(hp[:closeIdx+1])
		} else if addr, ok := parseIPString(inner); ok {
			redIP := r.redactParsedAddrForScan(addr, alreadyRedacted)
			if addr.Is6() {
				redHost = "[" + redIP + "]"
			} else {
				redHost = redIP
			}
		} else {
			redHost = r.redactHost(inner, alreadyRedacted)
		}
		if tail == "" {
			return redHost
		}
		if strings.HasPrefix(tail, ":") {
			pStr := tail[1:]
			if pStr == "" {
				return redHost
			}
			if isValidPort(pStr) {
				return redHost + ":" + pStr
			}
			return redHost + ":" + r.Token(pStr)
		}
		return redHost + "-" + r.Token(tail)
	}

	colonCount := strings.Count(hp, ":")
	if colonCount >= 2 {
		if addr, ok := parseIPString(hp); ok {
			redIP := r.redactParsedAddrForScan(addr, alreadyRedacted)
			if addr.Is6() && bracketBareV6 {
				return "[" + redIP + "]"
			}
			return redIP
		}
		if last := strings.LastIndexByte(hp, ':'); last > 0 && last < len(hp)-1 {
			hCand := hp[:last]
			pCand := hp[last+1:]
			if addr, ok := parseIPString(hCand); ok {
				redIP := r.redactParsedAddrForScan(addr, alreadyRedacted)
				redP := pCand
				if !isValidPort(pCand) {
					redP = r.Token(pCand)
				}
				if addr.Is6() {
					return "[" + redIP + "]:" + redP
				}
				return redIP + ":" + redP
			}
		}
		return r.redactHost(hp, alreadyRedacted)
	}

	if colonCount == 1 {
		idx := strings.IndexByte(hp, ':')
		hPart := hp[:idx]
		pPart := hp[idx+1:]
		redH := ""
		if hPart != "" {
			redH = r.redactHost(hPart, alreadyRedacted)
		}
		if pPart == "" {
			return redH
		}
		redP := pPart
		if !isValidPort(pPart) {
			redP = r.Token(pPart)
		}
		if redH == "" {
			return ":" + redP
		}
		return redH + ":" + redP
	}

	return r.redactHost(hp, alreadyRedacted)
}

// RedactSSHAlgo preserves closed-allowlist standard SSH algorithm identifiers and
// pseudonymizes non-standard (including custom @domain) algorithms via Token.
func (r *Redactor) RedactSSHAlgo(algo string) string {
	if algo == "" {
		return ""
	}
	if _, ok := knownSSHAlgos[algo]; ok {
		return algo
	}
	return r.Token(algo)
}

// Text scrubs embedded URIs, IPv6/IPv4 literals, hostnames, and non-standard @-tokens
// from free-text error messages and grading notes in linear time while preserving
// standard TLS/SSH algorithm identifiers and numeric versions.
func (r *Redactor) Text(value string) string {
	return r.redactText(value, false)
}

func (r *Redactor) redactText(value string, alreadyRedacted bool) string {
	if value == "" {
		return ""
	}
	if !strings.Contains(value, "://") {
		return r.redactNonURISegment(value, alreadyRedacted)
	}
	var b strings.Builder
	pos := 0
	for _, loc := range reURIInText.FindAllStringIndex(value, -1) {
		if loc[0] > pos {
			b.WriteString(r.redactNonURISegment(value[pos:loc[0]], alreadyRedacted))
		}
		rawURI := value[loc[0]:loc[1]]
		uri, tail := trimURIToken(rawURI)
		b.WriteString(r.redactEndpoint(uri, alreadyRedacted))
		if tail != "" {
			b.WriteString(r.redactNonURISegment(tail, alreadyRedacted))
		}
		pos = loc[1]
	}
	if pos < len(value) {
		b.WriteString(r.redactNonURISegment(value[pos:], alreadyRedacted))
	}
	return b.String()
}

func (r *Redactor) redactNonURISegment(seg string, alreadyRedacted bool) string {
	if seg == "" {
		return ""
	}
	if !strings.ContainsRune(seg, '@') {
		return r.redactPlainChunk(seg, alreadyRedacted)
	}
	var b strings.Builder
	pos := 0
	for _, loc := range reNonWSAtToken.FindAllStringIndex(seg, -1) {
		if loc[0] > pos {
			b.WriteString(r.redactPlainChunk(seg[pos:loc[0]], alreadyRedacted))
		}
		b.WriteString(r.redactAtToken(seg[loc[0]:loc[1]]))
		pos = loc[1]
	}
	if pos < len(seg) {
		b.WriteString(r.redactPlainChunk(seg[pos:], alreadyRedacted))
	}
	return b.String()
}

func (r *Redactor) isValidHostSentinel(v string) bool {
	m := reSentinelHost.FindStringSubmatch(v)
	if m == nil {
		return false
	}
	wantTag := hex.EncodeToString(r.mac("sentinel-host", []byte(m[1]))[:2])
	return subtle.ConstantTimeCompare([]byte(m[2]), []byte(wantTag)) == 1
}

func (r *Redactor) isValidTokenSentinel(v string) bool {
	m := reSentinelToken.FindStringSubmatch(v)
	if m == nil {
		return false
	}
	wantTag := hex.EncodeToString(r.mac("sentinel-tok", []byte(m[1]))[:2])
	return subtle.ConstantTimeCompare([]byte(m[2]), []byte(wantTag)) == 1
}

func (r *Redactor) isValidPathSentinel(v string) bool {
	m := reSentinelPath.FindStringSubmatch(v)
	if m == nil {
		return false
	}
	wantTag := hex.EncodeToString(r.mac("sentinel-path", []byte(m[1]))[:2])
	return subtle.ConstantTimeCompare([]byte(m[2]), []byte(wantTag)) == 1
}

func (r *Redactor) isValidAtTokenSentinel(tok string) bool {
	m := reSentinelAtToken.FindStringSubmatch(tok)
	if m == nil {
		return false
	}
	expTok := hex.EncodeToString(r.mac("sentinel-tok", []byte(m[1]))[:2])
	if subtle.ConstantTimeCompare([]byte(m[2]), []byte(expTok)) != 1 {
		return false
	}
	if m[3] != "" {
		expHost := hex.EncodeToString(r.mac("sentinel-host", []byte(m[3]))[:2])
		if subtle.ConstantTimeCompare([]byte(m[4]), []byte(expHost)) != 1 {
			return false
		}
	}
	return true
}

func (r *Redactor) isSafeAtToken(tok string) bool {
	if isSafeSSHAtToken(tok) {
		return true
	}
	return r.isValidAtTokenSentinel(tok)
}

func (r *Redactor) redactAtToken(raw string) string {
	lead, core, trail := stripOuterAtTokenPunct(raw)
	if core == "" || core == "@" {
		return raw
	}
	if r.isSafeAtToken(core) {
		return lead + core + trail
	}
	if strings.ContainsRune(core, ',') && !strings.ContainsAny(core, `"'`) {
		items := strings.Split(core, ",")
		allKnownOrAt := true
		for _, item := range items {
			if item == "" || (!strings.ContainsRune(item, '@') && !isSafeSSHListItem(item)) {
				allKnownOrAt = false
				break
			}
		}
		if allKnownOrAt {
			out := make([]string, len(items))
			for i, item := range items {
				if strings.ContainsRune(item, '@') {
					if r.isSafeAtToken(item) {
						out[i] = item
					} else {
						out[i] = r.Token(item)
					}
				} else {
					out[i] = item
				}
			}
			return lead + strings.Join(out, ",") + trail
		}
	}
	return lead + r.Token(core) + trail
}

func (r *Redactor) redactPlainChunk(chunk string, alreadyRedacted bool) string {
	if chunk == "" {
		return ""
	}
	out := chunk
	if strings.ContainsRune(out, ':') {
		out = r.redactIPv6InChunk(out, alreadyRedacted)
	}
	if strings.ContainsRune(out, '.') {
		out = r.redactHostsInChunk(out)
		out = r.redactIPv4InChunk(out, alreadyRedacted)
	}
	return out
}

func (r *Redactor) redactIPv6InChunk(s string, alreadyRedacted bool) string {
	var b strings.Builder
	pos := 0
	searchPos := 0
	for searchPos < len(s) {
		addrStart, coreEnd, ok := findNextIPv6Core(s, searchPos)
		if !ok {
			break
		}
		addrEnd := scanV6Zone(s, coreEnd)

		// Bracketed branch: [b_addr](:b_port)?
		if addrStart > searchPos && s[addrStart-1] == '[' && addrEnd < len(s) && s[addrEnd] == ']' {
			bStart := addrStart - 1
			cand := s[addrStart:addrEnd]
			if hasZoneEmbeddedV4Range(cand, s, addrStart) {
				searchPos = addrStart
				continue
			}
			end := addrEnd + 1
			port := ""
			if portStart, portEnd, ok := scanV6Port(s, end); ok {
				port = s[portStart:portEnd]
				end = portEnd
				port, end = trimPortRangeContinuation(port, s, portStart, end)
				if port != "" && hasDotDigitFollowAt(s, end) && (isValidPort(port) || hasLeadingV4Tail(s[portStart:])) {
					// Keep sentence/version dot-digit tail or ":<ipv4>" outside port token.
					port = ""
					end = addrEnd + 1
				} else if port != "" && hasColonFollowAt(s, end) && !hasLeadingV4Tail(s[end+1:]) &&
					hasLeadingIPv6PrefixAt(s, portStart) &&
					!(isValidPort(port) && hasOverlongColonHexGroups(s, portStart) && hasLeadingIPv6PrefixAt(s, end+1)) {
					// Rewind bracketed ":<ipv6>" when the colon starts another IPv6 address,
					// unless port is a valid port before an IPv6 that makes port:<ipv6> overlong.
					port = ""
					end = addrEnd + 1
				}
			}
			addr, ok := parseIPString(cand)
			if !ok || !addr.Is6() {
				searchPos = addrStart
				continue
			}
			red := "[" + r.redactIPv6AddrForScan(addr, alreadyRedacted) + "]"
			if port != "" {
				if isValidPort(port) {
					red += ":" + port
				} else {
					red += ":" + r.Token(port)
				}
			}
			b.WriteString(s[pos:bStart])
			b.WriteString(red)
			pos = end
			searchPos = end
			continue
		}

		// Unbracketed branch: u_addr(:u_port)?
		start := addrStart
		uAddrStart, uAddrEnd := addrStart, addrEnd
		uPortStart, uPortEnd, hasUPort := scanV6Port(s, uAddrEnd)
		end := uAddrEnd
		if hasUPort {
			end = uPortEnd
		}
		if start > 0 && isASCIIAlnum(s[start-1]) {
			// Advance past only the contiguous ASCII-alnum run at start (or start+1
			// when s[start] is non-alnum like "std::") so colon-prefixed IPv6 addresses
			// after hex-ending labels ("ipv6:2001:...", "node:2001:...") are still
			// scanned on the next iteration in O(N) total time.
			next := start
			for next < len(s) && isASCIIAlnum(s[next]) {
				next++
			}
			if next == start {
				next = start + 1
			}
			searchPos = next
			continue
		}
		if pos > 0 && start == pos && start+2 < len(s) &&
			s[start] == ':' && s[start+1] == ':' && s[start+2] == ':' &&
			(start+3 >= len(s) || s[start+3] != ':') {
			searchPos = start + 1
			continue
		}
		prefix := s[:start]
		if strings.HasSuffix(prefix, "::") {
			searchPos = end
			continue
		}
		if strings.HasSuffix(prefix, ":") {
			endIdx := start - 1
			winStart := max(pos, endIdx-5)
			// Align winStart backward (up to 3 bytes for a 4-byte UTF-8 rune) so a
			// multi-byte rune immediately preceding a 4-hex group is never split or dropped.
			for steps := 0; steps < 3 && winStart > pos && !utf8.RuneStart(s[winStart]); steps++ {
				winStart--
			}
			for winStart < endIdx && !utf8.RuneStart(s[winStart]) {
				winStart++
			}
			hexWin := s[winStart:endIdx]
			if winStart > pos {
				hexWin = "x" + hexWin
			}
			if reHexGroupBeforeColon.MatchString(hexWin) {
				searchPos = end
				continue
			}
		}
		cand := s[uAddrStart:uAddrEnd]
		if strings.HasPrefix(cand, "::") && strings.HasSuffix(prefix, ":") && !(pos > 0 && start == pos+1) {
			searchPos = end
			continue
		}
		port := ""
		portStart := -1
		if hasUPort {
			if hasDotDigitFollowAt(s, end) && hasLeadingV4Tail(s[uAddrEnd+1:]) {
				// Rewind greedy port capture when ":<ipv4>" immediately follows an
				// IPv6 address (matching Python's :_V4_TAIL boundary).
				end = uAddrEnd
			} else {
				if strings.HasSuffix(cand, ":") {
					searchPos = end
					continue
				}
				portStart = uPortStart
				port = s[uPortStart:uPortEnd]
			}
		} else if hasDotDigitFollowAt(s, end) {
			// When v6Core greedily consumed the first IPv4 octet as an extra trailing
			// hex group (e.g. fe80::1:2:3:4:5:10.20.30.40), rewind before ":<ipv4>"
			// if the prefix before the last colon is a valid IPv6 address.
			if lastColon := strings.LastIndexByte(cand, ':'); lastColon > 0 && lastColon < len(cand)-1 &&
				!strings.HasSuffix(cand[:lastColon], ":") &&
				hasLeadingV4Tail(s[uAddrStart+lastColon+1:]) {
				if baseAddr, ok := parseIPString(cand[:lastColon]); ok && baseAddr.Is6() {
					cand = cand[:lastColon]
					end = uAddrStart + lastColon
				}
			}
		}
		if end < len(s) && (isASCIIAlnum(s[end]) || s[end] == '_' || s[end] == '-') {
			nextIsAlnum := isASCIIAlnum(s[end])
			if port != "" {
				if nextIsAlnum {
					searchPos = end
					continue
				}
			} else {
				tailEnd := end
				for tailEnd < len(s) && (isASCIIAlnum(s[tailEnd]) || s[tailEnd] == '_' || s[tailEnd] == '-') {
					tailEnd++
				}
				tailHasFollow := hasColonFollowAt(s, tailEnd) ||
					hasDotDigitFollowAt(s, tailEnd) ||
					startsWithBracketedV6Prefix(s, tailEnd)
				fullTok := s[start:tailEnd]
				lastColon := strings.LastIndexByte(cand, ':')
				splitOK := false
				if (nextIsAlnum || !tailHasFollow) &&
					lastColon > 0 && lastColon < len(cand)-1 &&
					!strings.HasSuffix(cand[:lastColon], ":") &&
					isASCIIHex(cand[lastColon+1:]) {
					if baseAddr, ok := parseIPString(cand[:lastColon]); ok && baseAddr.Is6() {
						cand = fullTok[:lastColon]
						port = fullTok[lastColon+1:]
						portStart = uAddrStart + lastColon + 1
						end = tailEnd
						splitOK = true
					}
				}
				if !splitOK && nextIsAlnum {
					alnumEnd := end
					for alnumEnd < len(s) && isASCIIAlnum(s[alnumEnd]) {
						alnumEnd++
					}
					searchPos = alnumEnd
					continue
				}
			}
		}
		if port != "" {
			port, end = trimPortRangeContinuation(port, s, portStart, end)
		}
		zoneDotTrimmed := false
		cand, port, end, zoneDotTrimmed = trimZoneRangeContinuation(cand, port, s, uAddrStart, end)
		unambigCand := strings.ContainsAny(cand, "%.")
		if !zoneDotTrimmed && hasDotDigitFollowAt(s, end) {
			if unambigCand && port != "" {
				if isValidPort(port) || hasLeadingV4Tail(s[portStart:]) {
					port = ""
					end = portStart - 1
				}
			} else {
				searchPos = end
				continue
			}
		}
		if hasColonFollowAt(s, end) && !hasLeadingV4Tail(s[end+1:]) {
			if unambigCand {
				if port != "" && hasLeadingIPv6PrefixAt(s, portStart) &&
					!(isValidPort(port) && hasOverlongColonHexGroups(s, portStart) && hasLeadingIPv6PrefixAt(s, end+1)) {
					port = ""
					end = portStart - 1
				}
			} else if !(port != "" && isValidPort(port) && len(port) == 5) {
				searchPos = end
				continue
			}
		}
		addr, ok := parseIPString(cand)
		if !ok || !addr.Is6() {
			searchPos = end
			continue
		}
		redIP := r.redactIPv6AddrForScan(addr, alreadyRedacted)
		b.WriteString(s[pos:start])
		if port != "" {
			redPort := port
			if !isValidPort(port) {
				redPort = r.Token(port)
			}
			b.WriteString("[" + redIP + "]:" + redPort)
		} else {
			b.WriteString(redIP)
		}
		pos = end
		searchPos = end
	}
	if pos == 0 {
		return s
	}
	b.WriteString(s[pos:])
	return b.String()
}

func (r *Redactor) redactIPv4InChunk(s string, alreadyRedacted bool) string {
	var b strings.Builder
	pos := 0
	for _, loc := range reIPv4InText.FindAllStringIndex(s, -1) {
		start, end := loc[0], loc[1]
		if start > 0 && (isASCIIAlnum(s[start-1]) || s[start-1] == '.') {
			continue
		}
		if end < len(s) && (isASCIIAlnum(s[end]) || (s[end] == '.' && end+1 < len(s) && s[end+1] >= '0' && s[end+1] <= '9')) {
			continue
		}
		cand := s[start:end]
		addr, err := netip.ParseAddr(cand)
		if err != nil || !addr.Is4() {
			continue
		}
		if alreadyRedacted && isDocRedactedIP(addr) {
			continue
		}
		if !isPrivateOrSpecialV4(addr) {
			winStart := max(0, start-48)
			for winStart < start && !utf8.RuneStart(s[winStart]) {
				winStart++
			}
			verWin := s[winStart:start]
			if winStart > 0 {
				verWin = "x" + verWin
			}
			winEnd := min(len(s), end+16)
			for winEnd > end && winEnd < len(s) && !utf8.RuneStart(s[winEnd]) {
				winEnd--
			}
			if reStrictVerKW.MatchString(verWin) || reSemverTail.MatchString(s[end:winEnd]) {
				continue
			}
		}
		b.WriteString(s[pos:start])
		b.WriteString(r.redactIPv4Addr(addr))
		pos = end
	}
	if pos == 0 {
		return s
	}
	b.WriteString(s[pos:])
	return b.String()
}

func (r *Redactor) redactHostsInChunk(text string) string {
	runes := []rune(text)
	n := len(runes)
	var b strings.Builder
	i := 0
	for i < n {
		ch := runes[i]
		if ch == '.' && i+1 < n && runes[i+1] == '.' {
			for i < n && runes[i] == '.' {
				b.WriteRune(runes[i])
				i++
			}
			continue
		}
		isWildcard := ch == '*' && i+2 < n && runes[i+1] == '.' && runes[i+2] != '.'
		isLeadDot := ch == '.' && i+1 < n && isHostLabelRune(runes[i+1])
		if !isWildcard && !isLeadDot && !isHostLabelRune(ch) {
			b.WriteRune(ch)
			i++
			continue
		}
		start := i
		for i+2 < n && runes[i] == '*' && runes[i+1] == '.' && runes[i+2] != '.' {
			i += 2
		}
		for i < n {
			cur := runes[i]
			if cur == '.' {
				if i+1 < n && runes[i+1] == '.' {
					break
				}
				i++
			} else if isHostLabelRune(cur) {
				i++
			} else {
				break
			}
		}

		raw := string(runes[start:i])
		core := raw
		trail := ""
		for len(core) > 0 && (core[len(core)-1] == '.' || core[len(core)-1] == '-') {
			trail = core[len(core)-1:] + trail
			core = core[:len(core)-1]
		}
		if core == "" || !strings.ContainsRune(core, '.') {
			b.WriteString(raw)
			continue
		}
		body := core
		for strings.HasPrefix(body, "*.") {
			body = body[2:]
		}
		body = strings.TrimPrefix(body, ".")
		labels := strings.Split(body, ".")
		if len(labels) < 2 || !isValidTLD(labels[len(labels)-1]) {
			b.WriteString(raw)
			continue
		}
		badLabel := false
		for _, lbl := range labels {
			if lbl == "" || len(lbl) > 128 {
				badLabel = true
				break
			}
		}
		if badLabel || strings.EqualFold(core, "redacted.local") || reSemverTag.MatchString(core) {
			b.WriteString(raw)
			continue
		}
		b.WriteString(r.Host(core))
		b.WriteString(trail)
	}
	return b.String()
}

// RedactRecord pseudonymizes every identifying field on rec in place, sets rec.Redacted = true,
// clears raw PEM bytes, preserves closed-enum ChainDiagnostics and standard crypto identifiers,
// and scrubs free-text errors and grading notes. When rec.Redacted is already true, zone-free
// documentation-range redacted IPs (RFC 2544 / RFC 3849) are preserved so re-redaction is
// byte-identical while unredacted scans of those ranges are still pseudonymized.
func (r *Redactor) RedactRecord(rec *schema.ScanRecord) {
	if rec == nil {
		return
	}
	alreadyRedacted := rec.Redacted
	rawHost := strings.TrimSpace(rec.Target.Host)
	rawSNI := strings.TrimSpace(rec.Target.SNI)

	rec.Redacted = true
	if rec.ScanID != "" {
		rec.ScanID = r.Token(rec.ScanID)
	}
	if rec.EndpointKey != "" {
		rec.EndpointKey = r.redactEndpoint(rec.EndpointKey, alreadyRedacted)
	}

	if rec.Target.Host != "" {
		rec.Target.Host = r.redactHost(rec.Target.Host, alreadyRedacted)
	}
	if rec.Target.ResolvedIP != "" {
		rec.Target.ResolvedIP = r.redactIP(rec.Target.ResolvedIP, alreadyRedacted)
	}
	if rec.Target.SNI != "" {
		rec.Target.SNI = r.redactHost(rec.Target.SNI, alreadyRedacted)
	}

	scrubFreeText := func(s string) string {
		if s == "" {
			return ""
		}
		out := r.redactText(s, alreadyRedacted)
		out = r.scrubSingleLabelHost(out, rawHost)
		out = r.scrubSingleLabelHost(out, rawSNI)
		return out
	}

	rec.Pass1Classical.Error = scrubFreeText(rec.Pass1Classical.Error)
	if rec.Pass1Classical.TLS != nil {
		rec.Pass1Classical.TLS.VerifyError = scrubFreeText(rec.Pass1Classical.TLS.VerifyError)
		// ChainDiagnostics are closed enum codes and preserved verbatim.
	}
	if rec.Pass1Classical.SSH != nil {
		s := rec.Pass1Classical.SSH
		if s.Banner != "" {
			s.Banner = r.Token(s.Banner)
		}
		if s.HostKeyFingerprintSHA256 != "" {
			s.HostKeyFingerprintSHA256 = r.SSHFingerprint(s.HostKeyFingerprintSHA256)
		}
		if s.HostKeyCAFingerprintSHA256 != "" {
			s.HostKeyCAFingerprintSHA256 = r.SSHFingerprint(s.HostKeyCAFingerprintSHA256)
		}
		s.NegotiatedKEX = r.RedactSSHAlgo(s.NegotiatedKEX)
		s.NegotiatedHostKeyAlgo = r.RedactSSHAlgo(s.NegotiatedHostKeyAlgo)
		s.HostKeyCAAlgo = r.RedactSSHAlgo(s.HostKeyCAAlgo)
		for i, v := range s.ServerKEXAdvertised {
			s.ServerKEXAdvertised[i] = r.RedactSSHAlgo(v)
		}
		for i, v := range s.ServerHostKeyAlgos {
			s.ServerHostKeyAlgos[i] = r.RedactSSHAlgo(v)
		}
		for i, v := range s.ServerCiphers {
			s.ServerCiphers[i] = r.RedactSSHAlgo(v)
		}
		for i, v := range s.ServerMACs {
			s.ServerMACs[i] = r.RedactSSHAlgo(v)
		}
	}

	if rec.Pass2PQC != nil {
		rec.Pass2PQC.Error = scrubFreeText(rec.Pass2PQC.Error)
		if rec.Pass2PQC.NegotiatedSSHKEX != "" {
			rec.Pass2PQC.NegotiatedSSHKEX = r.RedactSSHAlgo(rec.Pass2PQC.NegotiatedSSHKEX)
		}
		if rec.Pass2PQC.ControlProbe != nil {
			rec.Pass2PQC.ControlProbe.Error = scrubFreeText(rec.Pass2PQC.ControlProbe.Error)
		}
	}

	for i := range rec.Certificates {
		c := &rec.Certificates[i]
		c.SHA256 = r.SHA256Digest(c.SHA256)
		c.SPKISHA256 = r.SHA256Digest(c.SPKISHA256)
		if c.Subject != "" {
			c.Subject = r.Token(c.Subject)
		}
		if c.Issuer != "" {
			c.Issuer = r.Token(c.Issuer)
		}
		for j, san := range c.SANs {
			c.SANs[j] = r.redactSAN(san, alreadyRedacted)
		}
		c.SerialHex = r.SerialHex(c.SerialHex)
		c.NotBefore = r.CoarsenRFC3339(c.NotBefore)
		c.NotAfter = r.CoarsenRFC3339(c.NotAfter)
		c.PublicKeyOID = r.OID(c.PublicKeyOID)
		c.SignatureOID = r.OID(c.SignatureOID)
		if len(c.ExtKeyUsage) > 0 {
			for j, eku := range c.ExtKeyUsage {
				if isDottedOID(strings.TrimSpace(eku)) {
					c.ExtKeyUsage[j] = r.OID(eku)
				}
			}
			slices.Sort(c.ExtKeyUsage)
			c.ExtKeyUsage = slices.Compact(c.ExtKeyUsage)
		}
		c.PEM = ""
	}

	for i, gap := range rec.Grading.CNSA2Gaps {
		rec.Grading.CNSA2Gaps[i] = scrubFreeText(gap)
	}
	for i, note := range rec.Grading.Notes {
		rec.Grading.Notes[i] = scrubFreeText(note)
	}
}

func (r *Redactor) redactSAN(san string, alreadyRedacted bool) string {
	if san == "" {
		return ""
	}
	if r.isValidTokenSentinel(san) || r.isValidPathSentinel(san) {
		return san
	}
	trimmed := strings.TrimSpace(san)
	normHost := strings.TrimRight(strings.ToLower(trimmed), ".")
	baseHost := normHost
	for strings.HasPrefix(baseHost, "*.") {
		baseHost = baseHost[2:]
	}
	if r.isValidHostSentinel(baseHost) {
		return normHost
	}
	if strings.Contains(san, "://") {
		return r.redactEndpoint(san, alreadyRedacted)
	}
	if strings.ContainsRune(san, '@') {
		if r.isValidAtTokenSentinel(san) {
			return san
		}
		return r.Token(san)
	}
	if addr, ok := parseIPString(strings.Trim(trimmed, "[]")); ok {
		return r.redactParsedAddrForScan(addr, alreadyRedacted)
	}
	return r.redactHost(san, alreadyRedacted)
}

func (r *Redactor) scrubSingleLabelHost(text, rawHost string) string {
	if text == "" || rawHost == "" || strings.ContainsAny(rawHost, ".:/") {
		return text
	}
	low := strings.ToLower(rawHost)
	needle := []rune(low)
	if len(needle) < 3 {
		return text
	}
	if _, reserved := reservedGenericHostTokens[low]; reserved {
		return text
	}
	if len(text) < len(needle) {
		return text
	}

	// Decode original text rune-by-rune with exact UTF-8 byte spans so case-folding
	// byte-length changes (e.g. U+023A 'Ⱥ' 2->3 bytes, U+0130 'İ' 2->1 byte, or raw
	// invalid UTF-8 bytes) can never panic or corrupt byte offsets.
	lowRunes := make([]rune, 0, len(text))
	byteOffsets := make([]int, 0, len(text)+1)
	for i := 0; i < len(text); {
		ch, w := utf8.DecodeRuneInString(text[i:])
		lowRunes = append(lowRunes, unicode.ToLower(ch))
		byteOffsets = append(byteOffsets, i)
		i += w
	}
	byteOffsets = append(byteOffsets, len(text))

	m := len(needle)
	n := len(lowRunes)
	if n < m {
		return text
	}

	lps := make([]int, m)
	for i, j := 1, 0; i < m; {
		if needle[i] == needle[j] {
			j++
			lps[i] = j
			i++
		} else if j > 0 {
			j = lps[j-1]
		} else {
			i++
		}
	}

	var replacement string
	var b strings.Builder
	lastBytePos := 0
	matched := false

	for i, j := 0, 0; i < n; {
		if lowRunes[i] == needle[j] {
			i++
			j++
			if j == m {
				matchStart := i - m
				matchEnd := i
				leftOK := matchStart == 0 || !isHostTokenBoundaryRune(lowRunes[matchStart-1])
				rightOK := matchEnd == n || !isHostTokenBoundaryRune(lowRunes[matchEnd])
				if leftOK && rightOK {
					if !matched {
						replacement = r.Host(rawHost)
						b.Grow(len(text))
						matched = true
					}
					b.WriteString(text[lastBytePos:byteOffsets[matchStart]])
					b.WriteString(replacement)
					lastBytePos = byteOffsets[matchEnd]
					j = 0
				} else {
					j = lps[j-1]
				}
			}
		} else if j > 0 {
			j = lps[j-1]
		} else {
			i++
		}
	}
	if !matched {
		return text
	}
	b.WriteString(text[lastBytePos:])
	return b.String()
}

func isHostTokenBoundaryRune(r rune) bool {
	return isHostLabelRune(r) || r == '.'
}

// normalizeIPv6Zone decodes a single RFC 6874 URI-encoded "%25" zone delimiter
// to "%" at the first "%" only when a non-empty zone follows "%25". Bare "%25"
// (valid RFC 4007 numeric interface index 25) is preserved verbatim.
func normalizeIPv6Zone(raw string) string {
	if !strings.ContainsRune(raw, ':') {
		return raw
	}
	pct := strings.IndexByte(raw, '%')
	if pct >= 0 && strings.HasPrefix(raw[pct:], "%25") && len(raw) > pct+3 {
		return raw[:pct+1] + raw[pct+3:]
	}
	return raw
}

func parseIPString(raw string) (netip.Addr, bool) {
	if raw == "" {
		return netip.Addr{}, false
	}
	norm := normalizeIPv6Zone(raw)
	addr, err := netip.ParseAddr(norm)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr, true
}

func parseSerialHex(s string) (string, bool) {
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		s = s[2:]
	}
	if s == "" {
		return "", false
	}
	if strings.ContainsRune(s, ':') {
		parts := strings.Split(s, ":")
		var b strings.Builder
		for _, p := range parts {
			if len(p) == 0 || len(p) > 2 || !isASCIIHex(p) {
				return "", false
			}
			if len(p) == 1 {
				b.WriteByte('0')
			}
			b.WriteString(strings.ToLower(p))
		}
		return b.String(), b.Len() > 0
	}
	if !isASCIIHex(s) {
		return "", false
	}
	return strings.ToLower(s), true
}

func isASCIIHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isDottedOID(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return false
	}
	if parts[0] != "0" && parts[0] != "1" && parts[0] != "2" {
		return false
	}
	for _, p := range parts[1:] {
		if p == "" {
			return false
		}
		if len(p) > 1 && p[0] == '0' {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

func isValidPort(val string) bool {
	if val == "" || len(val) > 5 {
		return false
	}
	for i := 0; i < len(val); i++ {
		if val[i] < '0' || val[i] > '9' {
			return false
		}
	}
	p, err := strconv.Atoi(val)
	return err == nil && p >= 1 && p <= 65535
}

func hasTrailingPortOrBrackets(val string) bool {
	if strings.HasPrefix(val, "[") {
		return true
	}
	if strings.Count(val, ":") == 1 {
		idx := strings.IndexByte(val, ':')
		return isValidPort(val[idx+1:])
	}
	return false
}

func looksLikeTargetBeforeSNI(left, right, scheme string) bool {
	if hasTrailingPortOrBrackets(right) {
		return false
	}
	if strings.HasPrefix(left, "[") {
		return true
	}
	candHost := left
	hasValidPort := false
	if idx := strings.LastIndexByte(left, ':'); idx > 0 {
		if isValidPort(left[idx+1:]) {
			candHost = left[:idx]
			hasValidPort = true
		}
	}
	if _, ok := parseIPString(candHost); ok {
		return true
	}
	lowScheme := strings.ToLower(scheme)
	return (lowScheme == "" || lowScheme == "tls" || lowScheme == "auto" ||
		lowScheme == "h3" || lowScheme == "postgresql" || schema.IsTLSBearingProtocol(lowScheme)) &&
		hasValidPort &&
		strings.ContainsRune(candHost, '.') &&
		!strings.ContainsRune(right, ':')
}

func isPrivateOrSpecialV4(addr netip.Addr) bool {
	for _, pfx := range privateOrSpecialV4Prefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isHostLabelRune(r rune) bool {
	if r < 128 {
		return isASCIIAlnum(byte(r)) || r == '_' || r == '-'
	}
	return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r)
}

func isValidTLD(label string) bool {
	if label == "" || len(label) > 63 {
		return false
	}
	allASCII := true
	allAlpha := true
	for _, r := range label {
		if r >= 128 {
			allASCII = false
			break
		}
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			allAlpha = false
		}
	}
	if allASCII {
		if allAlpha && len(label) >= 2 && len(label) <= 63 {
			return true
		}
		low := strings.ToLower(label)
		if strings.HasPrefix(low, "xn--") && len(low) >= 6 && isASCIIAlnum(low[len(low)-1]) {
			for i := 4; i < len(low); i++ {
				if !isASCIIAlnum(low[i]) && low[i] != '-' {
					return false
				}
			}
			return true
		}
		return false
	}
	runes := []rune(label)
	if len(runes) < 2 {
		return false
	}
	hasLetter := false
	for _, r := range runes {
		if r < 128 {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
				return false
			}
			hasLetter = true
		} else {
			if unicode.IsLetter(r) {
				hasLetter = true
			} else if !unicode.Is(unicode.Mn, r) && !unicode.Is(unicode.Mc, r) {
				return false
			}
		}
	}
	return hasLetter
}

func isSafeSSHAtToken(tok string) bool {
	if _, ok := knownSSHAlgos[tok]; ok && strings.ContainsRune(tok, '@') {
		return true
	}
	if len(tok) > 1 && (tok[0] == '+' || tok[0] == '-') {
		if _, ok := knownSSHAlgos[tok[1:]]; ok && strings.ContainsRune(tok[1:], '@') {
			return true
		}
	}
	return false
}

func isSafeSSHListItem(tok string) bool {
	if _, ok := knownSSHAlgos[tok]; ok {
		return true
	}
	if len(tok) > 1 && (tok[0] == '+' || tok[0] == '-') {
		_, ok := knownSSHAlgos[tok[1:]]
		return ok
	}
	return false
}

// hasLeadingV4Tail reports whether s begins with a 4-octet dotted quad
// (?:\d{1,3}\.){3}\d{1,3} not immediately followed by [0-9] or \.[0-9].
func hasLeadingV4Tail(s string) bool {
	i := 0
	for oct := range 4 {
		if oct > 0 {
			if i >= len(s) || s[i] != '.' {
				return false
			}
			i++
		}
		dStart := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' && i-dStart < 3 {
			i++
		}
		if i == dStart {
			return false
		}
	}
	if i < len(s) {
		if s[i] >= '0' && s[i] <= '9' {
			return false
		}
		if s[i] == '.' && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9' {
			return false
		}
	}
	return true
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

// matchV4TailEnd matches (?:\d{1,3}\.){3}\d{1,3} starting at idx, returning the end offset or -1.
func matchV4TailEnd(s string, idx int) int {
	n := len(s)
	p := idx
	for oct := range 4 {
		if oct > 0 {
			if p >= n || s[p] != '.' {
				return -1
			}
			p++
		}
		dStart := p
		for p < n && p-dStart < 3 && isASCIIDigit(s[p]) {
			p++
		}
		if p == dStart {
			return -1
		}
	}
	return p
}

// matchH4End matches [0-9a-fA-F]{1,4} starting at idx, returning the end offset or -1.
func matchH4End(s string, idx int) int {
	n := len(s)
	p := idx
	for p < n && p-idx < 4 && isASCIIHexByte(s[p]) {
		p++
	}
	if p == idx {
		return -1
	}
	return p
}

// matchV6TailEnd matches (?:(?:h4:){0,maxV4Groups}v4 | h4(?::h4){0,maxH4Extra})? starting at idx.
func matchV6TailEnd(s string, idx, maxV4Groups, maxH4Extra int) int {
	n := len(s)
	// Alternative 1: (?:h4:){0,maxV4Groups}v4
	p := idx
	for g := 0; g <= maxV4Groups; g++ {
		if v4End := matchV4TailEnd(s, p); v4End >= 0 {
			return v4End
		}
		if g == maxV4Groups {
			break
		}
		hEnd := matchH4End(s, p)
		if hEnd < 0 || hEnd >= n || s[hEnd] != ':' {
			break
		}
		p = hEnd + 1
	}
	// Alternative 2: h4(?::h4){0,maxH4Extra}
	hEnd := matchH4End(s, idx)
	if hEnd < 0 {
		return idx
	}
	p = hEnd
	for range maxH4Extra {
		if p >= n || s[p] != ':' {
			break
		}
		nextEnd := matchH4End(s, p+1)
		if nextEnd < 0 {
			break
		}
		p = nextEnd
	}
	return p
}

// matchIPv6CoreAt matches the exact v6Addr grammar at start.
// Returns (end, ok, failPos).
func matchIPv6CoreAt(s string, start int) (int, bool, int) {
	n := len(s)
	// Branch 1: ::(?:(?:h4:){0,5}v4|h4(?::h4){0,6})?
	if start+1 < n && s[start] == ':' && s[start+1] == ':' {
		return matchV6TailEnd(s, start+2, 5, 6), true, start
	}
	// Branch 2 & Branch 3: starts with h4:
	p := start
	groups := 0
	for groups < 7 {
		hEnd := matchH4End(s, p)
		if hEnd < 0 || hEnd >= n || s[hEnd] != ':' {
			return 0, false, p
		}
		p = hEnd + 1
		groups++
		// Branch 2: (?:h4:){6}(?:v4|h4:h4)
		if groups == 6 {
			if v4End := matchV4TailEnd(s, p); v4End >= 0 {
				return v4End, true, start
			}
			if h7 := matchH4End(s, p); h7 >= 0 && h7 < n && s[h7] == ':' {
				if h8 := matchH4End(s, h7+1); h8 >= 0 {
					return h8, true, start
				}
			}
		}
		// Branch 3: (?:h4:){1,7}:(?:(?:h4:){0,4}v4|h4(?::h4){0,5})?
		if p < n && s[p] == ':' {
			return matchV6TailEnd(s, p+1, 4, 5), true, start
		}
	}
	return 0, false, p
}

// findNextIPv6Core finds the leftmost v6Addr match at or after from in strict O(N) time
// with zero heap allocations using SIMD IndexByte(':').
func findNextIPv6Core(s string, from int) (int, int, bool) {
	n := len(s)
	scan := from
	for scan < n {
		rel := strings.IndexByte(s[scan:], ':')
		if rel < 0 {
			return 0, 0, false
		}
		c := scan + rel
		cand := c
		for c-cand < 4 && cand > from && isASCIIHexByte(s[cand-1]) {
			cand--
		}
		if end, ok, failPos := matchIPv6CoreAt(s, cand); ok {
			return cand, end, true
		} else {
			if failPos > c+1 {
				scan = failPos
			} else {
				scan = c + 1
			}
		}
	}
	return 0, 0, false
}

// scanV6Zone scans an optional RFC 4007/6874 %zone matching
// (?:%+[0-9a-zA-Z_]+(?:(?:[.-]|%+)[0-9a-zA-Z_]+)*) starting at idx and returns
// the end offset.
func scanV6Zone(s string, idx int) int {
	n := len(s)
	if idx >= n || s[idx] != '%' {
		return idx
	}
	p := idx
	for p < n && s[p] == '%' {
		p++
	}
	if p >= n || (!isASCIIAlnum(s[p]) && s[p] != '_') {
		return idx
	}
	p++
	for p < n && (isASCIIAlnum(s[p]) || s[p] == '_') {
		p++
	}
	for p < n {
		q := p
		if s[q] == '.' || s[q] == '-' {
			q++
		} else if s[q] == '%' {
			for q < n && s[q] == '%' {
				q++
			}
		} else {
			break
		}
		if q >= n || (!isASCIIAlnum(s[q]) && s[q] != '_') {
			break
		}
		p = q + 1
		for p < n && (isASCIIAlnum(s[p]) || s[p] == '_') {
			p++
		}
	}
	return p
}

// scanV6Port scans an optional :[0-9a-zA-Z_-]+ starting at idx.
func scanV6Port(s string, idx int) (int, int, bool) {
	n := len(s)
	if idx+1 >= n || s[idx] != ':' {
		return -1, idx, false
	}
	p := idx + 1
	if !isASCIIAlnum(s[p]) && s[p] != '_' && s[p] != '-' {
		return -1, idx, false
	}
	p++
	for p < n && (isASCIIAlnum(s[p]) || s[p] == '_' || s[p] == '-') {
		p++
	}
	return idx + 1, p, true
}

func isASCIIHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func hasColonFollowAt(s string, idx int) bool {
	return idx+1 < len(s) && s[idx] == ':' && (isASCIIAlnum(s[idx+1]) || s[idx+1] == ':')
}

func hasDotDigitFollowAt(s string, idx int) bool {
	return idx+1 < len(s) && s[idx] == '.' && isASCIIDigit(s[idx+1])
}

// startsWithBracketedV6Prefix reports in O(1) (<= 6 bytes) whether s[idx:]
// begins with a bracketed IPv6 literal prefix ("[::" or "[<1..4 hex>:").
func startsWithBracketedV6Prefix(s string, idx int) bool {
	if idx+2 >= len(s) || s[idx] != '[' {
		return false
	}
	p := idx + 1
	if s[p] == ':' && s[p+1] == ':' {
		return true
	}
	hexCount := 0
	for p < len(s) && hexCount < 4 && isASCIIHexByte(s[p]) {
		p++
		hexCount++
	}
	return hexCount > 0 && p < len(s) && s[p] == ':'
}

// hasLeadingV4EndAt reports whether s[idx:] begins with a 4-octet dotted quad
// matching redactIPv4InChunk's trailing boundary (?![a-zA-Z0-9])(?!\.[0-9]).
func hasLeadingV4EndAt(s string, idx int) bool {
	i := idx
	for oct := range 4 {
		if oct > 0 {
			if i >= len(s) || s[i] != '.' {
				return false
			}
			i++
		}
		dStart := i
		for i < len(s) && isASCIIDigit(s[i]) && i-dStart < 3 {
			i++
		}
		if i == dStart {
			return false
		}
	}
	if i < len(s) {
		if isASCIIAlnum(s[i]) {
			return false
		}
		if s[i] == '.' && i+1 < len(s) && isASCIIDigit(s[i+1]) {
			return false
		}
	}
	return true
}

// hasLeadingIPv6PrefixAt reports in O(1) (<= 8 groups) whether s[idx:] begins
// with an unbracketed IPv6 address structure.
func hasLeadingIPv6PrefixAt(s string, idx int) bool {
	n := len(s)
	if idx+1 >= n {
		return false
	}
	if s[idx] == ':' && s[idx+1] == ':' {
		return idx+2 >= n || s[idx+2] != ':'
	}
	p := idx
	groups := 0
	for groups < 8 {
		if groups == 6 && hasLeadingV4Tail(s[p:]) {
			return true
		}
		hStart := p
		for p < n && p-hStart < 4 && isASCIIHexByte(s[p]) {
			p++
		}
		if p == hStart {
			return false
		}
		if p < n && isASCIIAlnum(s[p]) {
			return false
		}
		groups++
		if groups == 8 {
			return true
		}
		if p >= n || s[p] != ':' {
			return false
		}
		p++
		if p < n && s[p] == ':' {
			return p+1 >= n || s[p+1] != ':'
		}
	}
	return false
}

// hasOverlongColonHexGroups reports in O(1) (<= 9 groups) whether s[idx:]
// begins with a colon-hex sequence exceeding the 8-group (128-bit) IPv6
// maximum (>= 9 16-bit groups, counting an embedded IPv4 tail as 2 groups
// and "::" as >= 1 group).
func hasOverlongColonHexGroups(s string, idx int) bool {
	n := len(s)
	p := idx
	groups := 0
	hasDoubleColon := false
	for groups < 9 {
		if p+1 < n && s[p] == ':' && s[p+1] == ':' {
			if hasDoubleColon {
				return false
			}
			hasDoubleColon = true
			groups++
			p += 2
			if p >= n || !isASCIIHexByte(s[p]) {
				return false
			}
			continue
		}
		if hasLeadingV4Tail(s[p:]) {
			groups += 2
			return groups >= 9
		}
		hStart := p
		for p < n && p-hStart < 4 && isASCIIHexByte(s[p]) {
			p++
		}
		if p == hStart {
			return false
		}
		if p < n && isASCIIAlnum(s[p]) {
			return false
		}
		groups++
		if groups >= 9 {
			return true
		}
		if p >= n || s[p] != ':' {
			return false
		}
		if p+1 < n && s[p+1] == ':' {
			if hasDoubleColon {
				return false
			}
			hasDoubleColon = true
			groups++
			p += 2
			if groups >= 9 {
				return true
			}
			if p >= n || !isASCIIHexByte(s[p]) {
				return false
			}
			continue
		}
		p++
	}
	return groups >= 9
}

// hasLeadingUncompressedV6PortAt reports in O(1) (8 hex groups + :port) whether
// s[idx:] begins with an 8-group uncompressed IPv6 address immediately followed
// by :<valid_port> (not followed by another colon- or dot-digit continuation).
func hasLeadingUncompressedV6PortAt(s string, idx int) bool {
	n := len(s)
	p := idx
	for g := range 8 {
		if g > 0 {
			if p >= n || s[p] != ':' {
				return false
			}
			p++
		}
		hStart := p
		for p < n && p-hStart < 4 && isASCIIHexByte(s[p]) {
			p++
		}
		if p == hStart || (p < n && isASCIIAlnum(s[p])) {
			return false
		}
	}
	if p >= n || s[p] != ':' {
		return false
	}
	p++
	dStart := p
	for p < n && isASCIIDigit(s[p]) && p-dStart < 6 {
		p++
	}
	if p == dStart || p-dStart > 5 || (p < n && isASCIIAlnum(s[p])) {
		return false
	}
	if !isValidPort(s[dStart:p]) {
		return false
	}
	return !hasColonFollowAt(s, p) && !hasDotDigitFollowAt(s, p)
}

// trimPortRangeContinuation trims a range-continuation suffix after [-_] from
// an IPv6 :port token when s[end:] begins an IPv6, IPv4, or bracketed IPv6
// continuation. It returns the trimmed port and rewound end index.
func trimPortRangeContinuation(port, s string, portStart, end int) (string, int) {
	if port == "" {
		return port, end
	}
	if hasColonFollowAt(s, end) && !hasLeadingV4Tail(s[end+1:]) {
		sep := strings.LastIndexAny(port, "-_")
		if sep >= 0 && hasLeadingIPv6PrefixAt(s, portStart+sep+1) {
			trimSep := sep
			for trimSep > 0 && (port[trimSep-1] == '-' || port[trimSep-1] == '_') {
				trimSep--
			}
			if !hasOverlongColonHexGroups(s, portStart+sep+1) ||
				(trimSep > 0 && isValidPort(port[:trimSep]) && hasLeadingUncompressedV6PortAt(s, portStart+sep+1)) {
				if trimSep > 0 {
					return port[:trimSep], portStart + trimSep
				}
				return "", portStart - 1
			}
		}
	} else if hasDotDigitFollowAt(s, end) {
		sep := strings.LastIndexAny(port, "-_")
		if sep >= 0 && hasLeadingV4EndAt(s, portStart+sep+1) {
			for sep > 0 && (port[sep-1] == '-' || port[sep-1] == '_') {
				sep--
			}
			if sep > 0 {
				return port[:sep], portStart + sep
			}
			return "", portStart - 1
		}
	} else if startsWithBracketedV6Prefix(s, end) {
		sep := len(port)
		for sep > 0 && (port[sep-1] == '-' || port[sep-1] == '_') {
			sep--
		}
		if sep < len(port) {
			if sep > 0 {
				return port[:sep], portStart + sep
			}
			return "", portStart - 1
		}
	}
	return port, end
}

// hasZoneEmbeddedV4Range reports whether a zoned IPv6 candidate contains a
// [-_] separator inside its %zone immediately followed by a complete IPv4 quad.
func hasZoneEmbeddedV4Range(cand, s string, candStart int) bool {
	pctIdx := strings.IndexByte(cand, '%')
	if pctIdx < 0 {
		return false
	}
	zone := cand[pctIdx+1:]
	zoneStart := candStart + pctIdx + 1
	for i := 0; i < len(zone); i++ {
		if (zone[i] == '-' || zone[i] == '_') && hasLeadingV4EndAt(s, zoneStart+i+1) {
			return true
		}
	}
	return false
}

// trimZoneRangeContinuation trims a range-continuation suffix from an unbracketed
// zoned IPv6 candidate (dropping any stolen :port when a continuation spans into it).
// Returns (cand, port, end, zoneDotTrimmed).
func trimZoneRangeContinuation(cand, port, s string, candStart, end int) (string, string, int, bool) {
	pctIdx := strings.IndexByte(cand, '%')
	if pctIdx < 0 {
		return cand, port, end, false
	}
	zone := cand[pctIdx+1:]
	zoneStart := candStart + pctIdx + 1

	// 1. Embedded IPv4 quad after [-_] inside %zone (e.g., fe80::1%eth0-10.20.30.40[:8080]).
	for i := 0; i < len(zone); i++ {
		if (zone[i] == '-' || zone[i] == '_') && hasLeadingV4EndAt(s, zoneStart+i+1) {
			sep := i
			for sep > 0 && (zone[sep-1] == '-' || zone[sep-1] == '_') {
				sep--
			}
			if sep > 0 {
				return cand[:pctIdx+1+sep], "", zoneStart + sep, false
			}
			return cand[:pctIdx], "", candStart + pctIdx, false
		}
	}

	// 2. IPv6 continuation following %zone (directly or across a stolen u_port,
	// e.g., fe80::1%eth0-fe80::2, fe80::1%eth0-2001:4860:4860::8888, fe80::1%eth0.fe80::2).
	if hasColonFollowAt(s, end) && !hasLeadingV4Tail(s[end+1:]) {
		portStart := candStart + len(cand) + 1
		if port != "" && isValidPort(port) &&
			hasOverlongColonHexGroups(s, portStart) &&
			hasLeadingIPv6PrefixAt(s, end+1) {
			return cand, port, end, false
		}
		sep := strings.LastIndexAny(zone, "-_.%")
		if sep >= 0 && hasLeadingIPv6PrefixAt(s, zoneStart+sep+1) {
			if hasOverlongColonHexGroups(s, zoneStart+sep+1) {
				return cand, port, end, false
			}
			isDot := zone[sep] == '.'
			if !isDot {
				for sep > 0 && (zone[sep-1] == '-' || zone[sep-1] == '_' || zone[sep-1] == '%') {
					sep--
				}
			}
			if sep > 0 {
				return cand[:pctIdx+1+sep], "", zoneStart + sep, isDot
			}
			return cand[:pctIdx], "", candStart + pctIdx, false
		}
		if !(port != "" && hasLeadingIPv6PrefixAt(s, portStart)) &&
			hasLeadingIPv6PrefixAt(s, zoneStart) &&
			!hasOverlongColonHexGroups(s, zoneStart) {
			return cand[:pctIdx], "", candStart + pctIdx, false
		}
	}

	// 3. Trailing [-_] in %zone immediately before bracketed IPv6 (e.g., fe80::1%eth0_[fe80::2]).
	if port == "" && startsWithBracketedV6Prefix(s, end) {
		sep := len(zone)
		for sep > 0 && (zone[sep-1] == '-' || zone[sep-1] == '_') {
			sep--
		}
		if sep < len(zone) {
			if sep > 0 {
				return cand[:pctIdx+1+sep], "", zoneStart + sep, false
			}
			return cand[:pctIdx], "", candStart + pctIdx, false
		}
	}

	return cand, port, end, false
}

func trimURIToken(raw string) (string, string) {
	openP := strings.Count(raw, "(")
	closeP := strings.Count(raw, ")")
	openB := strings.Count(raw, "[")
	closeB := strings.Count(raw, "]")
	openC := strings.Count(raw, "{")
	closeC := strings.Count(raw, "}")
	hi := len(raw)
	for hi > 0 {
		switch raw[hi-1] {
		case '.', ',', ';', ':', '!', '?':
			hi--
		case ')':
			if closeP > openP {
				closeP--
				hi--
			} else {
				return raw[:hi], raw[hi:]
			}
		case ']':
			if closeB > openB {
				closeB--
				hi--
			} else {
				return raw[:hi], raw[hi:]
			}
		case '}':
			if closeC > openC {
				closeC--
				hi--
			} else {
				return raw[:hi], raw[hi:]
			}
		default:
			return raw[:hi], raw[hi:]
		}
	}
	return raw[:hi], raw[hi:]
}

func stripOuterAtTokenPunct(raw string) (string, string, string) {
	if raw == "" || !strings.ContainsRune(raw, '@') {
		return "", raw, ""
	}
	openToClose := func(b byte) byte {
		switch b {
		case '(':
			return ')'
		case '[':
			return ']'
		case '{':
			return '}'
		case '<':
			return '>'
		default:
			return 0
		}
	}
	closeToOpen := func(b byte) byte {
		switch b {
		case ')':
			return '('
		case ']':
			return '['
		case '}':
			return '{'
		case '>':
			return '<'
		default:
			return 0
		}
	}
	isQuote := func(b byte) bool {
		return b == '"' || b == '\'' || b == '`'
	}

	var counts [128]int
	for i := 0; i < len(raw); i++ {
		if raw[i] < 128 {
			counts[raw[i]]++
		}
	}

	var matchClose []int
	if (counts['('] > 0 && counts[')'] > 0) ||
		(counts['['] > 0 && counts[']'] > 0) ||
		(counts['{'] > 0 && counts['}'] > 0) ||
		(counts['<'] > 0 && counts['>'] > 0) {
		matchClose = make([]int, len(raw))
		for i := range matchClose {
			matchClose[i] = -1
		}
		var stacks [4][]int
		stackIdx := func(open byte) int {
			switch open {
			case '(':
				return 0
			case '[':
				return 1
			case '{':
				return 2
			default:
				return 3
			}
		}
		for i := 0; i < len(raw); i++ {
			b := raw[i]
			if openToClose(b) != 0 {
				idx := stackIdx(b)
				stacks[idx] = append(stacks[idx], i)
			} else if op := closeToOpen(b); op != 0 {
				idx := stackIdx(op)
				if n := len(stacks[idx]); n > 0 {
					openPos := stacks[idx][n-1]
					stacks[idx] = stacks[idx][:n-1]
					matchClose[openPos] = i
				}
			}
		}
	}

	lo, hi := 0, len(raw)
	for lo < hi {
		first := raw[lo]
		last := raw[hi-1]
		if hi-lo >= 2 {
			if matchClose != nil && openToClose(first) == last && matchClose[lo] == hi-1 {
				counts[first]--
				counts[last]--
				lo++
				hi--
				continue
			}
			if isQuote(first) && last == first && counts[first] == 2 {
				counts[first] -= 2
				lo++
				hi--
				continue
			}
		}

		if last == '.' || last == ',' || last == ';' || last == ':' || last == '!' || last == '?' {
			hi--
			continue
		}
		if isQuote(last) && counts[last] == 1 {
			counts[last]--
			hi--
			continue
		}
		if op := closeToOpen(last); op != 0 && counts[last] > counts[op] {
			counts[last]--
			hi--
			continue
		}

		if first == ',' || first == ';' || first == ':' {
			lo++
			continue
		}
		if isQuote(first) && counts[first] == 1 {
			counts[first]--
			lo++
			continue
		}
		if cl := openToClose(first); cl != 0 && counts[first] > counts[cl] {
			counts[first]--
			lo++
			continue
		}

		break
	}
	return raw[:lo], raw[lo:hi], raw[hi:]
}
