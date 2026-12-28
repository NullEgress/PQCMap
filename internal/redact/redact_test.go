package redact

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/NullEgress/PQCMap/internal/schema"
)

const testKey = "test-key-v020"

func independentMAC(key, domain string, data []byte) []byte {
	h := hmac.New(sha256.New, []byte(key))
	_, _ = h.Write([]byte(domain))
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(data)
	return h.Sum(nil)
}

func TestResolveKeyFailClosedAndPrecedence(t *testing.T) {
	t.Run("NoRedactWithFlags", func(t *testing.T) {
		if _, err := ResolveKey(false, "k", "", ""); err == nil {
			t.Fatal("expected error for --redact-key without --redact")
		}
		if _, err := ResolveKey(false, "", "f", ""); err == nil {
			t.Fatal("expected error for --redact-key-file without --redact")
		}
		// Env var alone with !redact is ignored cleanly.
		if k, err := ResolveKey(false, "", "", "env-ignored"); err != nil || k != "" {
			t.Fatalf("expected empty key and nil err, got %q, %v", k, err)
		}
	})
	t.Run("MutuallyExclusive", func(t *testing.T) {
		if _, err := ResolveKey(true, "k", "f", ""); err == nil {
			t.Fatal("expected error when both keyFlag and keyFileFlag set")
		}
	})
	t.Run("OversizedKeyFile", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "key")
		if err := os.WriteFile(path, bytes.Repeat([]byte("x"), MaxKeyFileBytes+1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveKey(true, "", path, ""); err == nil {
			t.Fatal("expected error for >4096-byte key file")
		}
	})
	t.Run("EmptyKeyFile", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "key")
		if err := os.WriteFile(path, []byte("  \r\n  "), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveKey(true, "", path, ""); err == nil {
			t.Fatal("expected error for whitespace-only key file")
		}
	})
	t.Run("InvalidUTF8KeyFileRejected", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "bad-utf8.key")
		if err := os.WriteFile(path, []byte{0xff, 0xfe, 0x80, 0x81, '\n'}, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveKey(true, "", path, ""); err == nil {
			t.Fatal("expected invalid UTF-8 key file rejected")
		}
	})
	t.Run("ValidKeyFilePreservesSpacesStripsOnlyCRLF", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "key")
		if err := os.WriteFile(path, []byte("  padded-secret \t\r\n\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		k, err := ResolveKey(true, "", path, "ignored-env")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if k != "  padded-secret \t" {
			t.Fatalf("got %q, want %q", k, "  padded-secret \t")
		}
	})
	t.Run("SymlinkKeyFileRejected", func(t *testing.T) {
		dir := t.TempDir()
		realPath := filepath.Join(dir, "real")
		linkPath := filepath.Join(dir, "link")
		if err := os.WriteFile(realPath, []byte("secret-key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realPath, linkPath); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveKey(true, "", linkPath, ""); err == nil {
			t.Fatal("expected symlink key file rejected")
		}
	})
	t.Run("KeyFlagAndEnvTrimAndRandomFallback", func(t *testing.T) {
		if _, err := ResolveKey(true, "   ", "", ""); err == nil {
			t.Fatal("expected whitespace-only keyFlag rejected")
		}
		kFlag, err := ResolveKey(true, " literal-key ", "", "env-ignored")
		if err != nil || kFlag != " literal-key " {
			t.Fatalf("got %q, err=%v", kFlag, err)
		}
		kEnv, err := ResolveKey(true, "", "", "env-secret\r\n")
		if err != nil || kEnv != "env-secret" {
			t.Fatalf("got %q, err=%v", kEnv, err)
		}
		kRand1, err := ResolveKey(true, "", "", "")
		if err != nil || len(kRand1) != 64 {
			t.Fatalf("expected 64-hex random key, got len=%d err=%v", len(kRand1), err)
		}
		kRand2, err := ResolveKey(true, "", "", "")
		if err != nil || kRand1 == kRand2 {
			t.Fatalf("expected distinct random keys, got %q vs %q err=%v", kRand1, kRand2, err)
		}
	})
}

func TestIndependentHMACParityAndGoldenVectors(t *testing.T) {
	r, err := New(testKey)
	if err != nil {
		t.Fatal(err)
	}

	// Host: lowercase, trailing-dot strip, wildcard *. preservation.
	hostPayload := hex.EncodeToString(independentMAC(testKey, "host", []byte("api.corp.internal"))[:5])
	hostTag := hex.EncodeToString(independentMAC(testKey, "sentinel-host", []byte(hostPayload))[:2])
	wantHost := "host-" + hostPayload + hostTag + ".redacted.local"
	for _, in := range []string{"api.corp.internal", "API.CORP.INTERNAL", "api.corp.internal."} {
		if got := r.Host(in); got != wantHost {
			t.Errorf("Host(%q) = %q, want %q", in, got, wantHost)
		}
	}
	if got := r.Host("*.API.Corp.Internal."); got != "*."+wantHost {
		t.Errorf("Host wildcard = %q, want %q", got, "*."+wantHost)
	}

	// IPv4: 198.(18 + d[0]&1).d[1].(1 + d[2]%254)
	v4d := independentMAC(testKey, "ipv4", []byte("10.20.30.40"))
	wantV4 := fmt.Sprintf("198.%d.%d.%d", 18+int(v4d[0]&1), int(v4d[1]), 1+int(v4d[2]%254))
	if got := r.IPv4("10.20.30.40"); got != wantV4 {
		t.Errorf("IPv4 = %q, want %q", got, wantV4)
	}

	// IPv6: RFC 5952 compressed, zone stripped -> 2001:0db8 + d[0..11]
	v6d := independentMAC(testKey, "ipv6", []byte("2001:db8:1::5"))
	var v6Bytes [16]byte
	v6Bytes[0], v6Bytes[1], v6Bytes[2], v6Bytes[3] = 0x20, 0x01, 0x0d, 0xb8
	copy(v6Bytes[4:], v6d[:12])
	wantV6 := netip.AddrFrom16(v6Bytes).String()
	for _, in := range []string{"2001:db8:1::5", "2001:0db8:0001:0000:0000:0000:0000:0005%eth0", "[2001:db8:1::5%25eth0]"} {
		if got := r.IPv6(in); got != wantV6 {
			t.Errorf("IPv6(%q) = %q, want %q", in, got, wantV6)
		}
	}

	// Token & Path
	tokP := hex.EncodeToString(independentMAC(testKey, "tok", []byte("scan-2026-prod"))[:4])
	tokT := hex.EncodeToString(independentMAC(testKey, "sentinel-tok", []byte(tokP))[:2])
	if got, want := r.Token("scan-2026-prod"), "redacted-"+tokP+tokT; got != want {
		t.Errorf("Token = %q, want %q", got, want)
	}
	pathP := hex.EncodeToString(independentMAC(testKey, "path", []byte("/etc/ssl/private/app.pem"))[:4])
	pathT := hex.EncodeToString(independentMAC(testKey, "sentinel-path", []byte(pathP))[:2])
	if got, want := r.Path("/etc/ssl/private/app.pem"), "/redacted/"+pathP+pathT; got != want {
		t.Errorf("Path = %q, want %q", got, want)
	}

	// DigestBytes for all supported lengths N in {16, 20, 32, 48, 64}
	for _, n := range []int{16, 20, 32, 48, 64} {
		raw := bytes.Repeat([]byte{byte(n)}, n)
		got := r.DigestBytes(raw)
		if len(got) != n {
			t.Fatalf("DigestBytes(%d) len = %d, want %d", n, len(got), n)
		}
		if bytes.Equal(got, raw) {
			t.Fatalf("DigestBytes(%d) returned raw input unchanged", n)
		}
		// Idempotent on second call
		got2 := r.DigestBytes(got)
		if !bytes.Equal(got, got2) {
			t.Fatalf("DigestBytes(%d) not idempotent", n)
		}
	}

	// SHA256Digest and SSHFingerprint MUST transform identical 32-byte digests bit-for-bit identically.
	raw32 := sha256.Sum256([]byte("pqcmap-host-key-v020"))
	gotSHA := r.SHA256Digest("sha256:" + hex.EncodeToString(raw32[:]))
	gotSSH := r.SSHFingerprint("SHA256:" + base64.RawStdEncoding.EncodeToString(raw32[:]))
	decSHA, err := hex.DecodeString(strings.TrimPrefix(gotSHA, "sha256:"))
	if err != nil {
		t.Fatalf("decode redacted sha256: %v", err)
	}
	decSSH, err := base64.RawStdEncoding.Strict().DecodeString(strings.TrimPrefix(gotSSH, "SHA256:"))
	if err != nil {
		t.Fatalf("decode redacted ssh fp: %v", err)
	}
	if !bytes.Equal(decSHA, decSSH) {
		t.Fatalf("SHA256Digest and SSHFingerprint diverged: %x vs %x", decSHA, decSSH)
	}
	if r.SHA256Digest(gotSHA) != gotSHA || r.SSHFingerprint(gotSSH) != gotSSH {
		t.Fatal("SHA256Digest / SSHFingerprint must be idempotent")
	}
	if !strings.HasPrefix(r.SHA256Digest("sha256:not-canonical"), "redacted-") {
		t.Fatal("non-canonical SHA256Digest must fall back to Token")
	}
	if !strings.HasPrefix(r.SSHFingerprint("SHA256:not-valid-b64="), "redacted-") {
		t.Fatal("non-canonical SSHFingerprint must fall back to Token")
	}

	// SerialHex: canonical lowercase without leading zeros + 32-hex keyed sentinel
	serBody := hex.EncodeToString(independentMAC(testKey, "serial", []byte("1a2b"))[:12])
	serTag := hex.EncodeToString(independentMAC(testKey, "sentinel-serial", []byte(serBody))[:4])
	wantSer := serBody + serTag
	for _, in := range []string{"00001A2B", "0x001a2b", "00:1a:2b", "1a2b"} {
		if got := r.SerialHex(in); got != wantSer {
			t.Errorf("SerialHex(%q) = %q, want %q", in, got, wantSer)
		}
	}
	if got := r.SerialHex("0000"); len(got) != 32 || r.SerialHex(got) != got {
		t.Fatalf("SerialHex(all-zeros) failed: %q", got)
	}

	// OID: standard prefixes preserved, custom PEN mapped to 1.3.6.1.4.1.32473.<u32be>.<u32be>
	for _, std := range []string{
		"2.16.840.1.101.3.4.3.19", // ML-DSA-87
		"1.2.840.113549.1.1.11",   // sha256WithRSA
		"1.3.101.112",             // Ed25519
		"1.3.132.0.34",            // P-384
		"1.3.6.1.5.5.7.3.1",       // serverAuth
		"2.5.4.3",                 // CN
		"1.3.6.1.4.1.32473.1.2",   // RFC 5612 documentation PEN
	} {
		if got := r.OID(std); got != std {
			t.Errorf("OID(%q) = %q, want preserved", std, got)
		}
	}
	penD := independentMAC(testKey, "pen-oid", []byte("1.3.6.1.4.1.99999.4.2"))
	wantPEN := fmt.Sprintf("1.3.6.1.4.1.32473.%d.%d", binary.BigEndian.Uint32(penD[0:4]), binary.BigEndian.Uint32(penD[4:8]))
	if got := r.OID("1.3.6.1.4.1.99999.4.2"); got != wantPEN {
		t.Errorf("OID custom PEN = %q, want %q", got, wantPEN)
	}
	if r.OID(wantPEN) != wantPEN {
		t.Fatal("redacted PEN OID must be idempotent")
	}
	if !strings.HasPrefix(r.OID("2.5.evil.corp.internal"), "redacted-") {
		t.Fatal("malformed OID with standard prefix must fail closed via Token")
	}

	// CoarsenRFC3339
	if got := r.CoarsenRFC3339("2026-04-15T23:45:12.123456+05:30"); got != "2026-04-01T00:00:00Z" {
		t.Errorf("CoarsenRFC3339 = %q", got)
	}
	if got := r.CoarsenRFC3339("2026-05-01T01:30:00+05:00"); got != "2026-04-01T00:00:00Z" {
		t.Errorf("CoarsenRFC3339 UTC boundary = %q", got)
	}

	// Endpoint across all 7 canonical schemes + ?sni=
	for _, scheme := range []string{"tls", "ssh", "quic", "smtp", "imap", "ldap", "postgres"} {
		ep := fmt.Sprintf("%s://api.corp.internal:8443?sni=edge.corp.internal", scheme)
		got := r.Endpoint(ep)
		want := fmt.Sprintf("%s://%s:8443?sni=%s", scheme, wantHost, r.Host("edge.corp.internal"))
		if got != want {
			t.Errorf("Endpoint(%q) = %q, want %q", ep, got, want)
		}
		if r.Endpoint(got) != got {
			t.Errorf("Endpoint(%q) not idempotent", ep)
		}
	}
}

func TestCrossLanguageGoldenHMACVectors(t *testing.T) {
	r, err := New(testKey)
	if err != nil {
		t.Fatal(err)
	}
	raw32 := sha256.Sum256([]byte("pqcmap-host-key-v020"))
	cases := []struct {
		name string
		got  string
		want string
	}{
		{"host_plain", r.Host("api.corp.internal"), "host-f6486ae3aa77a7.redacted.local"},
		{"host_upper_dot", r.Host("API.CORP.INTERNAL."), "host-f6486ae3aa77a7.redacted.local"},
		{"host_wildcard", r.Host("*.API.Corp.Internal."), "*.host-f6486ae3aa77a7.redacted.local"},
		{"host_trailing_dot_ipv4", r.Host("10.20.30.40."), "198.18.91.235"},
		{"ipv4", r.IPv4("10.20.30.40"), "198.18.91.235"},
		{"ipv6_zone", r.IPv6("2001:0db8:0001:0000:0000:0000:0000:0005%eth0"), "2001:db8:de76:f833:6b55:605a:159a:53f9"},
		{"token", r.Token("scan-2026-prod"), "redacted-b6f03ea629d7"},
		{"path", r.Path("/etc/ssl/private/app.pem"), "/redacted/2b0c6a650b2a"},
		{"digest16", hex.EncodeToString(r.DigestBytes(bytes.Repeat([]byte{16}, 16))), "3634c4eab88ef7006efdec652097b043"},
		{"digest20", hex.EncodeToString(r.DigestBytes(bytes.Repeat([]byte{20}, 20))), "af594dfdcd93e57b9889a9360aedc4d9f01ceac8"},
		{"digest32", hex.EncodeToString(r.DigestBytes(raw32[:])), "e3527c50f0d9f65511b0646a8f25dcdf25637ec615bfa70c67a5945b5fd2c7e7"},
		{"digest48", hex.EncodeToString(r.DigestBytes(bytes.Repeat([]byte{48}, 48))), "be75cd3efe977852c4e5a39bf7f549be7e4e401bcd37e3d8cc3ff944b9f07b198621c3dc7c4a6aa13debc54ea4ab051d"},
		{"digest64", hex.EncodeToString(r.DigestBytes(bytes.Repeat([]byte{64}, 64))), "1a43a1c99e7ad03c8efc2b8e9dc014559d415f2b016c07e8d2a41844452d8820ba65395d402d8e7fc07a3da554edee9504a2ac1f5bb279c2295ed0a08b82d967"},
		{"sha256_digest", r.SHA256Digest("sha256:" + hex.EncodeToString(raw32[:])), "sha256:e3527c50f0d9f65511b0646a8f25dcdf25637ec615bfa70c67a5945b5fd2c7e7"},
		{"ssh_fp", r.SSHFingerprint("SHA256:" + base64.RawStdEncoding.EncodeToString(raw32[:])), "SHA256:41J8UPDZ9lURsGRqjyXc3yVjfsYVv6cMZ6WUW1/Sx+c"},
		{"serial_hex", r.SerialHex("00001A2B"), "a296ae3601755296285e6b0e7cfed749"},
		{"serial_zero", r.SerialHex("0000"), "75390931e264634b7f8b5af84f58ce76"},
		{"oid_std", r.OID("2.16.840.1.101.3.4.3.19"), "2.16.840.1.101.3.4.3.19"},
		{"oid_pen", r.OID("1.3.6.1.4.1.99999.4.2"), "1.3.6.1.4.1.32473.2940980338.2272393639"},
		{"coarsen", r.CoarsenRFC3339("2026-04-15T23:45:12.123456+05:30"), "2026-04-01T00:00:00Z"},
		{"ep_quic", r.Endpoint("quic://api.corp.internal:443?sni=edge.corp.internal"), "quic://host-f6486ae3aa77a7.redacted.local:443?sni=host-b22f8d3137a715.redacted.local"},
		{"ep_path", r.Endpoint("tls://api.corp.internal:443/v1/secret"), "tls://host-f6486ae3aa77a7.redacted.local:443/redacted/e1b81f5d0039"},
		{"ep_ipv6", r.Endpoint("tls://[2001:db8:1::5]:8443?sni=edge.corp.internal"), "tls://[2001:db8:de76:f833:6b55:605a:159a:53f9]:8443?sni=host-b22f8d3137a715.redacted.local"},
		{"ep_smtp", r.Endpoint("smtp://mail.corp.internal:587"), "smtp://host-7994a71101213f.redacted.local:587"},
		// BL-03 Go <-> Python parity edge cases
		{"text_colon_v6", r.Text("peer:2001:4860:4860::8888"), "peer:2001:db8:e412:66cc:d45a:695:421:75de"},
		{"text_dot_v6", r.Text("2001:4860:4860::8888."), "2001:db8:e412:66cc:d45a:695:421:75de."},
		{"text_colon_dot_v6", r.Text("peer:2001:4860:4860::8888."), "peer:2001:db8:e412:66cc:d45a:695:421:75de."},
		{"text_hexprefix_ipv6", r.Text("ipv6:2001:4860:4860::8888"), "ipv6:2001:db8:e412:66cc:d45a:695:421:75de"},
		{"text_hexprefix_node", r.Text("node:2001:4860:4860::8888"), "node:2001:db8:e412:66cc:d45a:695:421:75de"},
		{"text_hexprefix_remote", r.Text("remote:2001:4860:4860::8888"), "remote:2001:db8:e412:66cc:d45a:695:421:75de"},
		{"text_hexprefix_source", r.Text("source:2001:4860:4860::8888"), "source:2001:db8:e412:66cc:d45a:695:421:75de"},
		{"text_hexprefix_src", r.Text("src:2001:4860:4860::8888"), "src:2001:db8:e412:66cc:d45a:695:421:75de"},
		{"text_hexprefix_peer1", r.Text("peer1:2001:4860:4860::8888"), "peer1:2001:db8:e412:66cc:d45a:695:421:75de"},
		{"text_hexprefix_failed", r.Text("failed:2001:4860:4860::8888"), "failed:2001:db8:e412:66cc:d45a:695:421:75de"},
		{"text_hexprefix_deadbeef", r.Text("deadbeef:2001:4860:4860::8888"), "deadbeef:2001:db8:e412:66cc:d45a:695:421:75de"},
		{"text_neg_deadbeef_doublecolon", r.Text("deadbeef::1"), "deadbeef::1"},
		{"text_neg_std_v6", r.Text("std::2001:4860:4860::8888"), "std::2001:4860:4860::8888"},
		{"ep_h3_sni", r.Endpoint("h3://api.corp.internal:443@edge.corp.internal"), "h3://host-f6486ae3aa77a7.redacted.local:443@host-b22f8d3137a715.redacted.local"},
		{"ep_pg_sni", r.Endpoint("postgresql://db.corp.internal:5432@pg.corp.internal"), "postgresql://host-8168334a908a94.redacted.local:5432@host-56ac69da92e420.redacted.local"},
		{"text_user_v6_bracket", r.Text("user@[2001:4860:4860::8888]"), "redacted-6a1079b159d3"},
		{"text_user_v6_parens", r.Text("(user@[2001:4860:4860::8888])."), "(redacted-6a1079b159d3)."},
		{"text_at_sentinel_host", r.Text(r.Token("user") + "@" + r.Host("corp.internal")), "redacted-6f6e682c846e@host-fc7ed30dcf5322.redacted.local"},
		{"text_at_sentinel_plain", r.Text(r.Token("user") + "@redacted.local"), "redacted-6f6e682c846e@redacted.local"},
		{"text_at_sentinel_forged", r.Text("redacted-01234567ffff@host-0123456789ffff.redacted.local"), "redacted-71c0ee0b691a"},
		{"text_std_cpp", r.Text("std::runtime_error"), "std::runtime_error"},
		{"text_timestamp", r.Text("at 12:34:56 failed"), "at 12:34:56 failed"},
		// R2B-02 Go <-> Python IPv4-mapped IPv6 & [-_] tail-token parity vectors
		{"r2b02_v4mapped_ffff", r.Text("dial ::ffff:10.20.30.40"), "dial 2001:db8:2b38:bb6f:ec8a:7fa9:1e7e:cfc4"},
		{"r2b02_v4compat_bare", r.Text("dial ::10.20.30.40"), "dial 2001:db8:96ac:84fc:8832:c733:463a:c5d6"},
		{"r2b02_v4embed_h4", r.Text("dial ::1:10.20.30.40"), "dial 2001:db8:c33b:ebbd:8fd9:ef2a:c3e9:ebe4"},
		{"r2b02_v4mapped_alpha", r.Text("dial ::ffff:8.8.8.8.alpha"), "dial 2001:db8:dfb:f14e:77d2:7a2a:2749:host-56fae74f28f01b.redacted.local"},
		{"r2b02_v6_hyphen_port", r.Text("2001:4860:4860::8888:dead-secretcorp"), "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-c310bf4043d7"},
		{"r2b02_v6_underscore_port", r.Text("2001:4860:4860::8888:cafe_secret"), "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-276b9d0df1ee"},
		{"r2b02_v6_underscore_bare_node", r.Text("node_2001:db8:cafe::1_prod"), "node_2001:db8:ef2:9e49:eb46:117c:e3ab:b8a3_prod"},
		{"r2b02_v6_underscore_bare_gw", r.Text("ip6-fe80::1_gw"), "ip6-2001:db8:6565:32d4:e733:8872:7ca9:7082_gw"},
		{"r2b02_v4mapped_underscore_wrap", r.Text("src_::ffff:10.20.30.40_dst"), "src_2001:db8:2b38:bb6f:ec8a:7fa9:1e7e:cfc4_dst"},
		{"r2b02_v6_zone_trailing_dash", r.Text("fe80::1:2%eth0-"), "2001:db8:80c6:6f07:1ebd:780d:b60f:e0f0-"},
		{"r2b02_v6_range_dash", r.Text("2001:4860:4860::8888-2001:4860:4860::8844"), "2001:db8:e412:66cc:d45a:695:421:75de-2001:db8:bbdd:3b52:da21:8827:9f1b:40e1"},
		{"r2b02_v4mapped_num_port", r.Text("::ffff:10.0.0.5:54321"), "[2001:db8:6190:8058:1ef2:2fe3:6898:fe90]:54321"},
		{"r2b02_v4mapped_bad_port", r.Text("::ffff:10.0.0.5:dead-secretcorp"), "[2001:db8:6190:8058:1ef2:2fe3:6898:fe90]:redacted-c310bf4043d7"},
		// R2B-03 Go <-> Python newline before colon IPv6 parity vectors
		{"r2b03_newline_colon_404", r.Text("status 404\n:2001:4860:4860::8888"), "status 404\n:2001:db8:e412:66cc:d45a:695:421:75de"},
		{"r2b03_newline_colon_cafe", r.Text("cafe\n:2001:4860:4860::8888"), "cafe\n:2001:db8:e412:66cc:d45a:695:421:75de"},
		// R2B-04 Go <-> Python lookbehind synthetic ^ & UTF-8 boundary parity vectors
		{"r2b04_corpopenssl_48", r.Text("corpopenssl" + strings.Repeat(" ", 41) + "8.8.4.4"), "corpopenssl" + strings.Repeat(" ", 41) + "198.18.208.45"},
		{"r2b04_myversion_48", r.Text("myversion" + strings.Repeat("/", 41) + "203.0.114.5"), "myversion" + strings.Repeat("/", 41) + "198.19.67.231"},
		{"r2b04_genuine_openssl_0", r.Text("openssl" + strings.Repeat(" ", 41) + "8.8.4.4"), "openssl" + strings.Repeat(" ", 41) + "8.8.4.4"},
		{"r2b04_utf8_midrune_nonkw", r.Text("中openssl" + strings.Repeat(" ", 40) + "8.8.4.4"), "中openssl" + strings.Repeat(" ", 40) + "198.18.208.45"},
		{"r2b04_utf8_midrune_kw", r.Text("中 openssl" + strings.Repeat(" ", 39) + "8.8.4.4"), "中 openssl" + strings.Repeat(" ", 39) + "8.8.4.4"},
		{"r2b04_utf8_2byte_midrune", r.Text("éopenssl" + strings.Repeat(" ", 40) + "8.8.4.4"), "éopenssl" + strings.Repeat(" ", 40) + "198.18.208.45"},
		{"r2b04_utf8_hexgroup_3b", r.Text("a中1234:2001:4860:4860:0:0:0:0:beef:cafe"), "a中1234:2001:4860:4860:0:0:0:0:beef:cafe"},
		{"r2b04_utf8_hexgroup_4b", r.Text("a😀1234:2001:4860:4860:0:0:0:0:beef:cafe"), "a😀1234:2001:4860:4860:0:0:0:0:beef:cafe"},
		{"r2b04_utf8_hexgroup_5hex", r.Text("a中12345:2001:4860:4860:0:0:0:0:8888"), "a中12345:2001:db8:e412:66cc:d45a:695:421:75de"},
		// R2B-05 Go <-> Python IPv4/IPv6 fail-closed to Token parity vectors
		{"r2b05_ipv4_not_ip", r.IPv4("not-an-ip.corp"), "redacted-ebcb4a80dad3"},
		{"r2b05_ipv6_not_ip", r.IPv6("not-an-ip.corp"), "redacted-ebcb4a80dad3"},
		{"r2b05_ipv4_trailing_dot", r.IPv4("10.20.30.40."), "redacted-ad898248aa3c"},
		{"r2b05_ipv6_trailing_dot", r.IPv6("10.20.30.40."), "redacted-ad898248aa3c"},
		{"r2b05_ipv4_overflow", r.IPv4("999.999.999.999"), "redacted-fa8b147531ee"},
		{"r2b05_ipv6_overflow", r.IPv6("999.999.999.999"), "redacted-fa8b147531ee"},
		{"r2b05_ipv4_zone", r.IPv4("10.0.0.1%eth0"), "redacted-032e9efad07e"},
		{"r2b05_ipv6_zone", r.IPv6("10.0.0.1%eth0"), "redacted-032e9efad07e"},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s: Go=%q != Python=%q", tc.name, tc.got, tc.want)
		}
	}
}

func TestSentinelIdempotencyAndForgedTagRejection(t *testing.T) {
	r, err := New(testKey)
	if err != nil {
		t.Fatal(err)
	}

	// Valid host sentinel -> idempotent; forged tag -> re-redacted
	redHost := r.Host("secret.corp.local")
	if r.Host(redHost) != redHost {
		t.Fatalf("Host not idempotent: %q vs %q", redHost, r.Host(redHost))
	}
	forgedHost := "host-0123456789ffff.redacted.local"
	if r.Host(forgedHost) == forgedHost {
		t.Fatal("forged host sentinel bypassed redaction")
	}

	// Valid token sentinel -> idempotent; forged tag -> re-redacted
	redTok := r.Token("secret-token")
	if r.Token(redTok) != redTok {
		t.Fatal("Token not idempotent")
	}
	forgedTok := "redacted-01234567ffff"
	if r.Token(forgedTok) == forgedTok {
		t.Fatal("forged token sentinel bypassed redaction")
	}

	// Valid path sentinel -> idempotent; forged tag -> re-redacted
	redPath := r.Path("/var/secret/key.pem")
	if r.Path(redPath) != redPath {
		t.Fatal("Path not idempotent")
	}
	forgedPath := "/redacted/01234567ffff"
	if r.Path(forgedPath) == forgedPath {
		t.Fatal("forged path sentinel bypassed redaction")
	}

	// Valid leading-zero 32-hex serial sentinel MUST remain idempotent both padded and
	// after canonical_serial strips leading zeros; forged -> re-redacted.
	zeroBody := "00001234567890abcdef1234"
	zeroTag := hex.EncodeToString(independentMAC(testKey, "sentinel-serial", []byte(zeroBody))[:4])
	validZeroSerial := zeroBody + zeroTag
	if got := r.SerialHex(validZeroSerial); got != validZeroSerial {
		t.Fatalf("leading-zero serial sentinel not idempotent: got %q, want %q", got, validZeroSerial)
	}
	trimmedZeroSerial := strings.TrimLeft(validZeroSerial, "0")
	if got := r.SerialHex(trimmedZeroSerial); got != validZeroSerial {
		t.Fatalf("canonicalized leading-zero serial sentinel not idempotent: got %q, want %q", got, validZeroSerial)
	}
	forgedSerial := zeroBody + "ffffffff"
	if r.SerialHex(forgedSerial) == forgedSerial {
		t.Fatal("forged serial sentinel bypassed redaction")
	}
	forgedTrimmedSerial := strings.TrimLeft(forgedSerial, "0")
	if r.SerialHex(forgedTrimmedSerial) == forgedSerial || r.SerialHex(forgedTrimmedSerial) == forgedTrimmedSerial {
		t.Fatal("forged trimmed serial sentinel bypassed redaction")
	}

	// Valid digest sentinel -> idempotent; forged -> re-redacted
	body28 := bytes.Repeat([]byte{0x42}, 28)
	tag4 := independentMAC(testKey, "sentinel-digest32", body28)[:4]
	validDig := append(append([]byte{}, body28...), tag4...)
	if !bytes.Equal(r.DigestBytes(validDig), validDig) {
		t.Fatal("DigestBytes valid sentinel not idempotent")
	}
	forgedDig := append(append([]byte{}, body28...), 0x00, 0x00, 0x00, 0x00)
	if bytes.Equal(r.DigestBytes(forgedDig), forgedDig) {
		t.Fatal("forged DigestBytes sentinel bypassed redaction")
	}
}

func TestRedactRecordFullLeakFreeAndPreservations(t *testing.T) {
	r, err := New(testKey)
	if err != nil {
		t.Fatal(err)
	}
	rawLeaf := sha256.Sum256([]byte("leaf-cert"))
	rawSPKI := sha256.Sum256([]byte("leaf-spki"))
	rawSSH := sha256.Sum256([]byte("ssh-host-key"))
	rawSSHCA := sha256.Sum256([]byte("ssh-ca-key"))

	rec := &schema.ScanRecord{
		SchemaVersion: schema.SchemaVersion,
		ScanID:        "scan-prod-east-01",
		EndpointKey:   "tls://secret-api.corp.internal:443?sni=edge.corp.internal",
		Target: schema.TargetInfo{
			Host:               "secret-api.corp.internal",
			ResolvedIP:         "10.42.100.7",
			Port:               443,
			SNI:                "edge.corp.internal",
			Protocol:           schema.ProtocolTLS,
			ProtocolDetectedBy: "explicit_scheme",
		},
		Pass1Classical: schema.Pass1Result{
			Status: "ok",
			Error:  "warning dialing tls://secret-api.corp.internal:443 (10.42.100.7) for admin@corp.internal",
			TLS: &schema.TLSInfo{
				Version:          "TLS 1.3",
				CipherSuite:      "TLS_AES_256_GCM_SHA384",
				CurveID:          "X25519",
				ChainVerified:    false,
				VerifyError:      "x509: certificate is valid for other.corp.internal, not edge.corp.internal",
				ChainDiagnostics: []string{"expired", "hostname_mismatch", "weak_leaf_signature"},
				PeerCertCount:    1,
			},
			SSH: &schema.SSHInfo{
				Banner:                     "SSH-2.0-OpenSSH_9.9p2 CorpBastion-Prod",
				NegotiatedKEX:              "mlkem768x25519-sha256",
				NegotiatedHostKeyAlgo:      "corp-custom-key@corp.internal",
				ServerKEXAdvertised:        []string{"curve25519-sha256", "corp-kex@corp.internal"},
				ServerHostKeyAlgos:         []string{"ssh-ed25519", "corp-custom-key@corp.internal"},
				ServerCiphers:              []string{"aes256-gcm@openssh.com", "corp-cipher@corp.internal"},
				ServerMACs:                 []string{"hmac-sha2-512-etm@openssh.com", "corp-mac@corp.internal"},
				HostKeyFingerprintSHA256:   "SHA256:" + base64.RawStdEncoding.EncodeToString(rawSSH[:]),
				HostKeyCAFingerprintSHA256: "SHA256:" + base64.RawStdEncoding.EncodeToString(rawSSHCA[:]),
				HostKeyCAAlgo:              "rsa-sha2-512",
			},
		},
		Pass2PQC: &schema.Pass2Result{
			Status:           "timeout",
			Error:            "dial tcp 10.42.100.7:443: i/o timeout contacting secret-api.corp.internal",
			NegotiatedSSHKEX: "corp-pqc@corp.internal",
			ControlProbe: &schema.ControlProbeInfo{
				Executed: true,
				Error:    "reset from [2001:db8:cafe::99]:443",
			},
			MiddleboxVerdict: "middlebox_mtu_intolerance",
		},
		Certificates: []schema.CertRecord{
			{
				Position:           0,
				SHA256:             "sha256:" + hex.EncodeToString(rawLeaf[:]),
				SPKISHA256:         "sha256:" + hex.EncodeToString(rawSPKI[:]),
				Subject:            "CN=edge.corp.internal,O=SecretCorp",
				Issuer:             "CN=SecretCorp Root CA",
				SANs:               []string{"edge.corp.internal", "*.corp.internal", "10.42.100.7", "secops@corp.internal", "https://edge.corp.internal/ocsp"},
				SerialHex:          "00abcdef1234",
				NotBefore:          "2026-03-14T15:09:26Z",
				NotAfter:           "2027-03-14T15:09:26Z",
				PublicKeyAlgorithm: "RSA",
				PublicKeyBits:      2048,
				PublicKeyOID:       "1.2.840.113549.1.1.1",
				SignatureAlgorithm: "SHA256-RSA",
				SignatureOID:       "1.3.6.1.4.1.54321.1.9",
				KeyUsage:           []string{"digitalSignature"},
				ExtKeyUsage:        []string{"serverAuth", "1.3.6.1.5.5.7.3.1", "1.3.6.1.4.1.99999.1.42"},
				PEM:                "-----BEGIN CERTIFICATE-----\nSENSITIVE\n-----END CERTIFICATE-----\n",
			},
		},
		Grading: schema.GradingResult{
			CNSA2Gaps: []string{"requires CNSA 2.0 KEX on secret-api.corp.internal (10.42.100.7)"},
			Notes:     []string{"contact admin@corp.internal for TLS 1.3 cert rotation"},
		},
	}

	r.RedactRecord(rec)

	if !rec.Redacted {
		t.Fatal("expected rec.Redacted == true")
	}
	// Closed-enum ChainDiagnostics must be preserved verbatim.
	wantDiags := []string{"expired", "hostname_mismatch", "weak_leaf_signature"}
	if strings.Join(rec.Pass1Classical.TLS.ChainDiagnostics, ",") != strings.Join(wantDiags, ",") {
		t.Fatalf("ChainDiagnostics mutated: %v", rec.Pass1Classical.TLS.ChainDiagnostics)
	}
	// Standard SSH algos preserved; custom @corp algos redacted.
	if rec.Pass1Classical.SSH.NegotiatedKEX != "mlkem768x25519-sha256" {
		t.Fatalf("standard NegotiatedKEX mutated: %q", rec.Pass1Classical.SSH.NegotiatedKEX)
	}
	if rec.Pass1Classical.SSH.ServerKEXAdvertised[0] != "curve25519-sha256" ||
		rec.Pass1Classical.SSH.ServerCiphers[0] != "aes256-gcm@openssh.com" ||
		rec.Pass1Classical.SSH.ServerMACs[0] != "hmac-sha2-512-etm@openssh.com" {
		t.Fatalf("standard SSH lists mutated: %+v", rec.Pass1Classical.SSH)
	}
	if !strings.HasPrefix(rec.Pass1Classical.SSH.NegotiatedHostKeyAlgo, "redacted-") ||
		!strings.HasPrefix(rec.Pass1Classical.SSH.ServerKEXAdvertised[1], "redacted-") ||
		!strings.HasPrefix(rec.Pass2PQC.NegotiatedSSHKEX, "redacted-") {
		t.Fatalf("custom SSH algos leaked: %q %q %q", rec.Pass1Classical.SSH.NegotiatedHostKeyAlgo, rec.Pass1Classical.SSH.ServerKEXAdvertised[1], rec.Pass2PQC.NegotiatedSSHKEX)
	}
	// PEM cleared, standard OID preserved, custom PEN OID mapped (including in ExtKeyUsage), timestamps coarsened.
	c := rec.Certificates[0]
	if c.PEM != "" {
		t.Fatal("expected CertRecord.PEM cleared")
	}
	if c.PublicKeyOID != "1.2.840.113549.1.1.1" {
		t.Fatalf("standard PublicKeyOID mutated: %q", c.PublicKeyOID)
	}
	if !strings.HasPrefix(c.SignatureOID, "1.3.6.1.4.1.32473.") {
		t.Fatalf("custom SignatureOID not mapped to RFC 5612 PEN: %q", c.SignatureOID)
	}
	// BL-02: ExtKeyUsage preserves standard names & PKIX OIDs, maps custom PEN OID to 1.3.6.1.4.1.32473.*
	wantRedPEN := r.OID("1.3.6.1.4.1.99999.1.42")
	if !strings.HasPrefix(wantRedPEN, "1.3.6.1.4.1.32473.") {
		t.Fatalf("unexpected mapped PEN OID: %q", wantRedPEN)
	}
	ekuJoined := strings.Join(c.ExtKeyUsage, ",")
	if !strings.Contains(ekuJoined, "serverAuth") ||
		!strings.Contains(ekuJoined, "1.3.6.1.5.5.7.3.1") ||
		!strings.Contains(ekuJoined, wantRedPEN) ||
		strings.Contains(ekuJoined, "99999") {
		t.Fatalf("unexpected redacted ExtKeyUsage: %v", c.ExtKeyUsage)
	}
	if c.NotBefore != "2026-03-01T00:00:00Z" || c.NotAfter != "2027-03-01T00:00:00Z" {
		t.Fatalf("cert timestamps not coarsened: %q / %q", c.NotBefore, c.NotAfter)
	}

	// Zero raw sensitive substrings anywhere in serialized output.
	combined := strings.Join([]string{
		rec.ScanID, rec.EndpointKey, rec.Target.Host, rec.Target.ResolvedIP, rec.Target.SNI,
		rec.Pass1Classical.Error, rec.Pass1Classical.TLS.VerifyError, rec.Pass1Classical.SSH.Banner,
		rec.Pass1Classical.SSH.HostKeyFingerprintSHA256, rec.Pass1Classical.SSH.HostKeyCAFingerprintSHA256,
		rec.Pass2PQC.Error, rec.Pass2PQC.ControlProbe.Error,
		c.SHA256, c.SPKISHA256, c.Subject, c.Issuer, strings.Join(c.SANs, " "), c.SerialHex,
		strings.Join(c.ExtKeyUsage, " "),
		strings.Join(rec.Grading.CNSA2Gaps, " "), strings.Join(rec.Grading.Notes, " "),
	}, "\n")
	for _, secret := range []string{
		"scan-prod-east-01", "secret-api.corp.internal", "edge.corp.internal", "other.corp.internal",
		"10.42.100.7", "2001:db8:cafe::99", "CorpBastion-Prod", "SecretCorp", "admin@corp.internal",
		"secops@corp.internal", "SENSITIVE", "54321", "99999",
	} {
		if strings.Contains(combined, secret) {
			t.Fatalf("raw secret %q leaked into redacted record:\n%s", secret, combined)
		}
	}

	// B-03: 2nd RedactRecord pass MUST produce byte-identical JSON across all fields
	// (including IPv4/IPv6 SANs, ResolvedIP, EndpointKey, and IP-bearing errors).
	pass1JSON, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal pass 1: %v", err)
	}
	r.RedactRecord(rec)
	pass2JSON, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal pass 2: %v", err)
	}
	if !bytes.Equal(pass1JSON, pass2JSON) {
		t.Fatalf("pass-2 RedactRecord drifted:\npass1: %s\npass2: %s", pass1JSON, pass2JSON)
	}
	// Forged token sentinel in SAN must NOT pass through unredacted.
	forgedTokenSAN := "redacted-01234567ffff"
	if got := r.redactSAN(forgedTokenSAN, false); got == forgedTokenSAN {
		t.Fatal("forged token sentinel in SAN bypassed redaction")
	}
}

func TestRedactRecordIPTargetByteIdenticalIdempotencyAndUnredactedDocRemap(t *testing.T) {
	r, err := New(testKey)
	if err != nil {
		t.Fatal(err)
	}

	// 1. IP-target record with IPv4+IPv6 SANs and IP-bearing errors: pass 1 == pass 2 byte-for-byte.
	ipRec := &schema.ScanRecord{
		SchemaVersion: schema.SchemaVersion,
		ScanID:        "ip-scan-01",
		EndpointKey:   "tls://10.42.100.7:443",
		Target: schema.TargetInfo{
			Host:       "10.42.100.7",
			ResolvedIP: "10.42.100.7",
			Port:       443,
			Protocol:   schema.ProtocolTLS,
		},
		Pass1Classical: schema.Pass1Result{
			Status: "ok",
			Error:  "dial tcp 10.42.100.7:443 and [2001:4860:4860::8888]:443",
			TLS: &schema.TLSInfo{
				VerifyError: "x509: IP SAN 10.42.100.7 not matched",
			},
		},
		Pass2PQC: &schema.Pass2Result{
			Status: "timeout",
			Error:  "timeout from tls://10.42.100.7:443 and 2001:4860:4860::8888",
			ControlProbe: &schema.ControlProbeInfo{
				Executed: true,
				Error:    "reset from [2001:4860:4860::8888]:443",
			},
		},
		Certificates: []schema.CertRecord{
			{
				Position: 0,
				SANs:     []string{"10.42.100.7", "2001:4860:4860::8888", "https://10.42.100.7:8443/health"},
			},
		},
	}
	r.RedactRecord(ipRec)
	pass1Bytes, err := json.Marshal(ipRec)
	if err != nil {
		t.Fatal(err)
	}
	r.RedactRecord(ipRec)
	pass2Bytes, err := json.Marshal(ipRec)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pass1Bytes, pass2Bytes) {
		t.Fatalf("IP-target 2-pass RedactRecord not byte-identical:\npass1: %s\npass2: %s", pass1Bytes, pass2Bytes)
	}

	// 2. Unredacted scan (Redacted == false) of RFC 2544 (198.18.1.2) and RFC 3849 (2001:db8::1)
	// MUST still remap those documentation-range IPs on pass 1, and stay stable on pass 2.
	docRec := &schema.ScanRecord{
		Redacted:    false,
		EndpointKey: "tls://198.18.1.2:443",
		Target: schema.TargetInfo{
			Host:       "198.18.1.2",
			ResolvedIP: "198.18.1.2",
			Port:       443,
			Protocol:   schema.ProtocolTLS,
		},
		Pass1Classical: schema.Pass1Result{
			Error: "dial 198.18.1.2 and 2001:db8::1",
		},
		Certificates: []schema.CertRecord{
			{SANs: []string{"198.18.1.2", "2001:db8::1"}},
		},
	}
	r.RedactRecord(docRec)
	wantV4 := r.IPv4("198.18.1.2")
	wantV6 := r.IPv6("2001:db8::1")
	if docRec.Target.Host != wantV4 || docRec.Target.ResolvedIP != wantV4 || docRec.EndpointKey != "tls://"+wantV4+":443" {
		t.Fatalf("unredacted RFC 2544 scan was not remapped: %+v (want %s)", docRec.Target, wantV4)
	}
	if docRec.Certificates[0].SANs[0] != wantV4 || docRec.Certificates[0].SANs[1] != wantV6 {
		t.Fatalf("unredacted doc-range SANs not remapped: %v (want %s, %s)", docRec.Certificates[0].SANs, wantV4, wantV6)
	}
	if !strings.Contains(docRec.Pass1Classical.Error, wantV4) || !strings.Contains(docRec.Pass1Classical.Error, wantV6) {
		t.Fatalf("unredacted doc-range text IPs not remapped: %q", docRec.Pass1Classical.Error)
	}
	docPass1, _ := json.Marshal(docRec)
	r.RedactRecord(docRec)
	docPass2, _ := json.Marshal(docRec)
	if !bytes.Equal(docPass1, docPass2) {
		t.Fatalf("doc-range pass 2 drifted:\npass1: %s\npass2: %s", docPass1, docPass2)
	}
}

func TestTextLinearScalingAndResolveKeyWithPresence(t *testing.T) {
	r, err := New(testKey)
	if err != nil {
		t.Fatal(err)
	}

	// B-07: 60 KiB adversarial repeated hex-colon tokens MUST run in O(N) linear time (< 2s).
	payload := strings.Repeat("a:0:: ", 10000)
	wantToken := r.IPv6("a:0::") + " "
	start := time.Now()
	out := r.Text(payload)
	elapsed := time.Since(start)
	if out != strings.Repeat(wantToken, 10000) {
		t.Fatalf("unexpected redacted output len=%d for repeated a:0:: payload", len(out))
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Text() on 60 KiB a:0:: payload took %v (non-linear regression)", elapsed)
	}

	// Also stress reHexGroupBeforeColon (9-group non-IPv6 tokens) and reStrictVerKW in O(N).
	nonIPv6 := strings.Repeat("dead:beef:1:2:3:4:5:6:0:: ", 2500)
	start2 := time.Now()
	out2 := r.Text(nonIPv6)
	if out2 != nonIPv6 {
		t.Fatalf("expected 9-group non-IPv6 payload preserved unchanged (len %d vs %d)", len(out2), len(nonIPv6))
	}
	if d2 := time.Since(start2); d2 > 2*time.Second {
		t.Fatalf("Text() on 65 KiB 9-group payload took %v (non-linear regression)", d2)
	}
	verPayload := strings.Repeat("openssl/1.2.3.4 ", 4000)
	start3 := time.Now()
	out3 := r.Text(verPayload)
	if out3 != verPayload {
		t.Fatalf("expected version-prefixed payload preserved unchanged (len %d vs %d)", len(out3), len(verPayload))
	}
	if d3 := time.Since(start3); d3 > 2*time.Second {
		t.Fatalf("Text() on 64 KiB version payload took %v (non-linear regression)", d3)
	}

	// C-02 / B-04(3): ResolveKeyWithPresence fail-closed on explicit empty flags even with env set.
	if _, err := ResolveKeyWithPresence(true, "", true, "", false, "env-secret"); err == nil {
		t.Fatal("expected empty explicit --redact-key to fail closed despite env")
	}
	if _, err := ResolveKeyWithPresence(true, "", false, "", true, "env-secret"); err == nil {
		t.Fatal("expected empty explicit --redact-key-file to fail closed despite env")
	}
	if _, err := ResolveKeyWithPresence(true, "", true, "/tmp/some.key", true, "env-secret"); err == nil {
		t.Fatal("expected explicit empty --redact-key + --redact-key-file mutual exclusion to fail closed")
	}
}

// TestResolveKeyWithPresenceZeroizesKeyBuffer proves via AST inspection that
// ResolveKeyWithPresence schedules defer clear(data) immediately after reading the key file
// so all exit paths (read error, invalid UTF-8, empty/whitespace, and success) zeroize data.
func TestResolveKeyWithPresenceZeroizesKeyBuffer(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "redact.go", nil, 0)
	if err != nil {
		t.Fatalf("parse redact.go: %v", err)
	}
	var fn *ast.FuncDecl
	for _, decl := range f.Decls {
		if d, ok := decl.(*ast.FuncDecl); ok && d.Name != nil && d.Name.Name == "ResolveKeyWithPresence" {
			fn = d
			break
		}
	}
	if fn == nil || fn.Body == nil {
		t.Fatal("ResolveKeyWithPresence not found in redact.go")
	}

	foundImmediateDefer := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		block, ok := n.(*ast.BlockStmt)
		if !ok {
			return true
		}
		for i, stmt := range block.List {
			assign, ok := stmt.(*ast.AssignStmt)
			if !ok || len(assign.Rhs) != 1 {
				continue
			}
			call, ok := assign.Rhs[0].(*ast.CallExpr)
			if !ok {
				continue
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel == nil || sel.Sel.Name != "ReadRegularFileBounded" {
				continue
			}
			if i+1 < len(block.List) {
				if ds, ok := block.List[i+1].(*ast.DeferStmt); ok && ds.Call != nil {
					if ident, ok := ds.Call.Fun.(*ast.Ident); ok && ident.Name == "clear" && len(ds.Call.Args) == 1 {
						if arg, ok := ds.Call.Args[0].(*ast.Ident); ok && arg.Name == "data" {
							foundImmediateDefer = true
						}
					}
				}
			}
		}
		return true
	})
	if !foundImmediateDefer {
		t.Fatal("ResolveKeyWithPresence must schedule defer clear(data) immediately after safefile.ReadRegularFileBounded")
	}

	// Runtime smoke across every post-read exit path of ResolveKeyWithPresence.
	tmpDir := t.TempDir()
	validPath := filepath.Join(tmpDir, "valid.key")
	if err := os.WriteFile(validPath, []byte("top-secret-key\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if k, err := ResolveKeyWithPresence(true, "", false, validPath, true, ""); err != nil || k != "top-secret-key" {
		t.Fatalf("valid key file = (%q, %v), want (top-secret-key, nil)", k, err)
	}
	badUTF8Path := filepath.Join(tmpDir, "badutf8.key")
	if err := os.WriteFile(badUTF8Path, []byte{0xff, 0xfe, 0xfd}, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveKeyWithPresence(true, "", false, badUTF8Path, true, ""); err == nil {
		t.Fatal("expected invalid UTF-8 key file rejected")
	}
	wsPath := filepath.Join(tmpDir, "ws.key")
	if err := os.WriteFile(wsPath, []byte("   \r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveKeyWithPresence(true, "", false, wsPath, true, ""); err == nil {
		t.Fatal("expected whitespace-only key file rejected")
	}
	bigPath := filepath.Join(tmpDir, "big.key")
	if err := os.WriteFile(bigPath, bytes.Repeat([]byte{'a'}, MaxKeyFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveKeyWithPresence(true, "", false, bigPath, true, ""); err == nil {
		t.Fatal("expected oversized key file rejected")
	}
}

func TestStatelessConcurrencySafety(t *testing.T) {
	r, err := New(testKey)
	if err != nil {
		t.Fatal(err)
	}
	wantHost := r.Host("concurrent.corp.internal")
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				if got := r.Host("concurrent.corp.internal"); got != wantHost {
					t.Errorf("concurrent Host mismatch: %q != %q", got, wantHost)
				}
				rec := &schema.ScanRecord{
					ScanID: "s-1",
					Target: schema.TargetInfo{Host: "concurrent.corp.internal", ResolvedIP: "10.0.0.1"},
				}
				r.RedactRecord(rec)
				if !rec.Redacted || rec.Target.Host != wantHost {
					t.Errorf("unexpected concurrent record redaction: %+v", rec)
				}
			}
		}()
	}
	wg.Wait()
}

func TestRound2ScrubSingleLabelHostUTF8SafetyAndParity(t *testing.T) {
	r, err := New(testKey)
	if err != nil {
		t.Fatal(err)
	}
	wantHost := r.Host("intranet")

	// R2B-01: Case-folding byte-length expansion (U+023A 'Ⱥ', U+023E 'Ⱦ': 2->3 bytes)
	// and contraction (U+0130 'İ': 2->1 byte) MUST NOT panic, corrupt UTF-8, or leak rawHost/rawSNI.
	cases := []struct {
		name        string
		verifyError string
		wantPrefix  string
		wantExact   string
		checkUTF8   bool
	}{
		{
			name:        "expanding_U023A",
			verifyError: "x509: certificate is valid for ȺȺ, not intranet",
			wantPrefix:  "x509: certificate is valid for ȺȺ, not ",
			wantExact:   "x509: certificate is valid for ȺȺ, not " + wantHost,
			checkUTF8:   true,
		},
		{
			name:        "expanding_U023E",
			verifyError: "x509: certificate is valid for ȾȾ, not intranet",
			wantPrefix:  "x509: certificate is valid for ȾȾ, not ",
			wantExact:   "x509: certificate is valid for ȾȾ, not " + wantHost,
			checkUTF8:   true,
		},
		{
			name:        "shrinking_U0130",
			verifyError: "x509: certificate is valid for İİ, not intranet",
			wantPrefix:  "x509: certificate is valid for İİ, not ",
			wantExact:   "x509: certificate is valid for İİ, not " + wantHost,
			checkUTF8:   true,
		},
		{
			name:        "mixed_expand_and_uppercase_dotted_target",
			verifyError: "x509: certificate is valid for ȺȺ, not İNTRANET",
			wantPrefix:  "x509: certificate is valid for ȺȺ, not ",
			wantExact:   "x509: certificate is valid for ȺȺ, not " + wantHost,
			checkUTF8:   true,
		},
		{
			name:        "boundary_preservation_with_unicode_letters",
			verifyError: "x509: valid for Ⱥintranet and intranet-prod, not intranet",
			wantPrefix:  "x509: valid for Ⱥintranet and intranet-prod, not ",
			wantExact:   "x509: valid for Ⱥintranet and intranet-prod, not " + wantHost,
			checkUTF8:   true,
		},
		{
			name:        "invalid_utf8_prefix_no_panic",
			verifyError: "x509: valid for \xff\xfe, not intranet",
			wantPrefix:  "x509: valid for \xff\xfe, not ",
			wantExact:   "x509: valid for \xff\xfe, not " + wantHost,
			checkUTF8:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &schema.ScanRecord{
				SchemaVersion: schema.SchemaVersion,
				ScanID:        "r2b01-scan",
				EndpointKey:   "tls://intranet:443",
				Target: schema.TargetInfo{
					Host:     "intranet",
					SNI:      "intranet",
					Port:     443,
					Protocol: schema.ProtocolTLS,
				},
				Pass1Classical: schema.Pass1Result{
					Status: "ok",
					TLS: &schema.TLSInfo{
						VerifyError: tc.verifyError,
					},
				},
			}
			r.RedactRecord(rec)
			out := rec.Pass1Classical.TLS.VerifyError
			if tc.checkUTF8 && !utf8.ValidString(out) {
				t.Fatalf("VerifyError output is not valid UTF-8: %q", out)
			}
			if out != tc.wantExact {
				t.Fatalf("VerifyError mismatch:\ngot:  %q\nwant: %q", out, tc.wantExact)
			}
			if !strings.Contains(out, wantHost) {
				t.Fatalf("expected redacted host %q in %q", wantHost, out)
			}
			if !strings.HasPrefix(out, tc.wantPrefix) {
				t.Fatalf("expected prefix %q in %q", tc.wantPrefix, out)
			}
			if tc.name != "boundary_preservation_with_unicode_letters" && strings.Contains(strings.ToLower(out), "intranet") {
				t.Fatalf("raw single-label host leaked in %q", out)
			}

			// Re-redacting an already-redacted record must remain byte-identical.
			pass1, err := json.Marshal(rec)
			if err != nil {
				t.Fatal(err)
			}
			r.RedactRecord(rec)
			pass2, err := json.Marshal(rec)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pass1, pass2) {
				t.Fatalf("2-pass RedactRecord drifted:\npass1: %s\npass2: %s", pass1, pass2)
			}
		})
	}

	// R2B-02 leak checks: zero raw suffix leaks on IPv6 hex-group + [-_] port tokens.
	for _, tc := range []struct {
		raw  string
		leak string
	}{
		{"2001:4860:4860::8888:dead-secretcorp", "secretcorp"},
		{"2001:4860:4860::8888:cafe_secret", "secret"},
		{"dial ::ffff:10.20.30.40", "10.20.30.40"},
		{"dial ::10.20.30.40", "10.20.30.40"},
		{"dial ::1:10.20.30.40", "10.20.30.40"},
		{"dial ::ffff:8.8.8.8.alpha", "8.8.8.8"},
	} {
		got := r.Text(tc.raw)
		if strings.Contains(got, tc.leak) {
			t.Fatalf("Text(%q) leaked %q in %q", tc.raw, tc.leak, got)
		}
	}

	// R2B-05: IPv4/IPv6 invalid inputs must match Token(v) exactly.
	for _, raw := range []string{"not-an-ip.corp", "10.20.30.40.", "999.999.999.999", "10.0.0.1%eth0"} {
		wantTok := r.Token(raw)
		if got := r.IPv4(raw); got != wantTok {
			t.Fatalf("IPv4(%q) = %q, want Token %q", raw, got, wantTok)
		}
		if got := r.IPv6(raw); got != wantTok {
			t.Fatalf("IPv6(%q) = %q, want Token %q", raw, got, wantTok)
		}
	}

	// R2B-04: Semver lookahead window with multibyte UTF-8 near end+16 stays valid UTF-8.
	semOut1 := r.Text("8.8.4.4.alpha   😀")
	if !utf8.ValidString(semOut1) || semOut1 != "8.8.4.4.alpha   😀" {
		t.Fatalf("unexpected semver UTF-8 output: %q", semOut1)
	}
	semOut2 := r.Text("8.8.4.4" + strings.Repeat(" ", 15) + "😀")
	wantSem2 := r.IPv4("8.8.4.4") + strings.Repeat(" ", 15) + "😀"
	if !utf8.ValidString(semOut2) || semOut2 != wantSem2 {
		t.Fatalf("unexpected IPv4 UTF-8 tail output: got %q, want %q", semOut2, wantSem2)
	}
}

func TestRound3GoPythonParityAndScaling(t *testing.T) {
	r, err := New(testKey)
	if err != nil {
		t.Fatal(err)
	}

	// Exact bit-for-bit Go <-> Python parity vectors for R3B-01, R3B-02, and R3B-03.
	cases := []struct {
		name string
		in   string
		want string
	}{
		// R3B-01: <ipv6>:<ipv4> (zone-ID, IPv4-mapped, trailing groups, negative controls)
		{"r3b01_v6_full_colon_v4", "2001:4860:4860:0:0:0:0:8888:10.20.30.40", "2001:db8:e412:66cc:d45a:695:421:75de:198.18.91.235"},
		{"r3b01_v6_zone_colon_v4", "fe80::1%eth0:10.20.30.40", "2001:db8:6565:32d4:e733:8872:7ca9:7082:198.18.91.235"},
		{"r3b01_v6_pct25zone_colon_v4", "fe80::1%25eth0:10.20.30.40", "2001:db8:6565:32d4:e733:8872:7ca9:7082:198.18.91.235"},
		{"r3b01_v4mapped_colon_v4", "::ffff:10.20.30.40:192.168.1.1", "2001:db8:2b38:bb6f:ec8a:7fa9:1e7e:cfc4:198.18.118.40"},
		{"r3b01_v6_colon_v4_port", "2001:4860:4860:0:0:0:0:8888:10.20.30.40:8080", "2001:db8:e412:66cc:d45a:695:421:75de:198.18.91.235:8080"},
		{"r3b01_v6_colon_v4_dot", "peer 2001:4860:4860:0:0:0:0:8888:10.20.30.40.", "peer 2001:db8:e412:66cc:d45a:695:421:75de:198.18.91.235."},
		{"r3b01_v6_embed_colon_v4", "2001:4860:4860:1:2:3:10.20.30.40:192.168.1.1", "2001:db8:b44c:1555:7bd9:8b6d:abe3:7304:198.18.118.40"},
		{"r3b01_v6_trailcolon_v4", "fe80:::10.20.30.40", "2001:db8:725a:4d2:8a72:9e30:f797:1890:198.18.91.235"},
		{"r3b01_v6_triplecolon_v4", ":::10.20.30.40", "2001:db8:c0eb:33f7:2fbc:f2c7:defd:b810:198.18.91.235"},
		{"r3b01_v6_quadcolon_v4", "fe80::::10.20.30.40", "fe80::::198.18.91.235"},
		{"r3b01_v6_5after_colon_v4", "fe80::1:2:3:4:5:10.20.30.40", "2001:db8:5605:1201:537f:2e82:6182:c417:198.18.91.235"},
		{"r3b01_v6_6after_colon_v4", "::1:2:3:4:5:6:10.20.30.40", "2001:db8:e6c5:75c:c148:2a59:2d1d:a964:198.18.91.235"},
		{"r3b01_v6_7after_colon_v4", "::1:2:3:4:5:6:7:10.20.30.40", "2001:db8:d2ea:abd5:fa4b:b58b:8ab8:53d3:198.18.91.235"},
		{"r3b01_v6_fe80_6after_v4", "fe80::1:2:3:4:5:6:10.20.30.40", "2001:db8:d201:f983:d186:bca5:467b:ac0c:198.18.91.235"},
		{"r3b01_v6_7grp_nov6_v4", "2001:4860:4860:1:2:3:4:10.20.30.40", "2001:4860:4860:1:2:3:4:198.18.91.235"},
		{"r3b01_neg_ver_tail_12345", "2001:4860:4860::8888:12345.1", "2001:4860:4860::8888:12345.1"},
		{"r3b01_neg_ver_tail_123", "fe80::1:2:123.1", "fe80::1:2:123.1"},
		{"r3b01_neg_5octet", "2001:4860:4860:0:0:0:0:8888:10.20.30.40.50", "2001:4860:4860:0:0:0:0:8888:10.20.30.40.50"},
		{"r3b01_neg_4digit_oct", "2001:4860:4860:0:0:0:0:8888:1000.20.30.40", "2001:4860:4860:0:0:0:0:8888:1000.20.30.40"},
		{"r3b01_v6_invalid_oct_v4", "2001:4860:4860:0:0:0:0:8888:999.999.999.999", "2001:db8:e412:66cc:d45a:695:421:75de:999.999.999.999"},
		{"r3b01_bracket_colon_v4", "[2001:4860:4860:0:0:0:0:8888]:10.20.30.40", "[2001:db8:e412:66cc:d45a:695:421:75de]:198.18.91.235"},
		{"r3b01_v6_alnum_port_colon_v4", "fe80::1:8888g:10.20.30.40", "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:redacted-394e78aa6e6e:198.18.91.235"},
		{"r3b01_neg_alnum_port_colon_443", "fe80::1:8888g:443", "fe80::1:8888g:443"},
		{"r3b01_neg_alnum_port_dot", "fe80::1:8888g.1", "fe80::1:8888g.1"},
		// R3B-02: dash/underscore IPv6 ranges with >=2 trailing groups after ::
		{"r3b02_dash_range_2001", "2001:4860:4860::1:8888-2001:4860:4860::1:8844", "2001:db8:83d:3b63:c1eb:99d9:4fd:8ea4-2001:db8:d729:a98e:1658:e355:ded6:ba27"},
		{"r3b02_dash_range_fe80", "fe80::1:1-fe80::1:2", "2001:db8:b966:58f7:44dc:a72b:42db:6f65-2001:db8:80c6:6f07:1ebd:780d:b60f:e0f0"},
		{"r3b02_dash_range_dcolon", "::1:2-::1:3", "2001:db8:b613:91b0:9b66:73f7:d4ed:6530-2001:db8:6c53:e3cc:feac:e471:db:138c"},
		{"r3b02_under_range_2001", "2001:4860:4860::1:8888_2001:4860:4860::1:8844", "2001:db8:83d:3b63:c1eb:99d9:4fd:8ea4_2001:db8:d729:a98e:1658:e355:ded6:ba27"},
		{"r3b02_under_range_fe80", "fe80::1:1_fe80::1:2", "2001:db8:b966:58f7:44dc:a72b:42db:6f65_2001:db8:80c6:6f07:1ebd:780d:b60f:e0f0"},
		{"r3b02_under_range_dcolon", "::1:2_::1:3", "2001:db8:b613:91b0:9b66:73f7:d4ed:6530_2001:db8:6c53:e3cc:feac:e471:db:138c"},
		{"r3b02_dash_to_dcolon", "2001:4860:4860::1:8888-::1:3", "2001:db8:83d:3b63:c1eb:99d9:4fd:8ea4-2001:db8:6c53:e3cc:feac:e471:db:138c"},
		{"r3b02_dash_to_v4mapped", "2001:4860:4860::1:8888-::ffff:10.20.30.40", "2001:db8:83d:3b63:c1eb:99d9:4fd:8ea4-2001:db8:2b38:bb6f:ec8a:7fa9:1e7e:cfc4"},
		{"r3b02_dash_to_v4", "2001:4860:4860::1:8888-10.20.30.40", "2001:db8:83d:3b63:c1eb:99d9:4fd:8ea4-198.18.91.235"},
		{"r3b02_under_to_v4", "2001:4860:4860::1:8888_10.20.30.40", "2001:db8:83d:3b63:c1eb:99d9:4fd:8ea4_198.18.91.235"},
		{"r3b02_triple_dash_range", "2001:4860:4860::1:8888-2001:4860:4860::1:8844-2001:4860:4860::1:8800", "2001:db8:83d:3b63:c1eb:99d9:4fd:8ea4-2001:db8:d729:a98e:1658:e355:ded6:ba27-2001:db8:54cd:4bb7:4545:9bae:7b42:7e2c"},
		{"r3b02_double_dash_range", "2001:4860:4860::1:8888--2001:4860:4860::1:8844", "2001:db8:83d:3b63:c1eb:99d9:4fd:8ea4--2001:db8:d729:a98e:1658:e355:ded6:ba27"},
		{"r3b02_3trail_dash_range", "2001:4860:4860::1:2:3-2001:4860:4860::1:2:4", "2001:db8:1e6c:596a:5f62:7cfa:f230:5ae4-2001:db8:251e:1161:4ca4:c6a8:612d:95a9"},
		{"r3b02_6trail_dash_range", "fe80::1:2:3:4:5:6-fe80::1:2:3:4:5:7", "2001:db8:d201:f983:d186:bca5:467b:ac0c-2001:db8:7bc4:7a5a:cd73:2a24:7e1d:b885"},
		{"r3b02_dash_ver_tail", "fe80::1:2-12345.1", "2001:db8:80c6:6f07:1ebd:780d:b60f:e0f0-12345.1"},
		{"r3b02_dash_colon_port", "fe80::1:2-secretcorp:443", "2001:db8:80c6:6f07:1ebd:780d:b60f:e0f0-secretcorp:443"},
		{"r3b02_dash_foo_colon_v4", "fe80::1:2-foo:10.20.30.40", "2001:db8:80c6:6f07:1ebd:780d:b60f:e0f0-foo:198.18.91.235"},
		{"r3b02_dash_foo_eof_colon", "fe80::1:2-foo:", "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:redacted-faabb0a6db9a:"},
		{"r3b02_dash_foo_colon_sp", "fe80::1:2-foo: bar", "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:redacted-faabb0a6db9a: bar"},
		{"r3b02_keep_dead_secretcorp", "2001:4860:4860::8888:dead-secretcorp", "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-c310bf4043d7"},
		{"r3b02_keep_cafe_secret", "2001:4860:4860::8888:cafe_secret", "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-276b9d0df1ee"},
		{"r3b02_dcolon_dead_secret", "::1:2:dead-secretcorp", "[2001:db8:b613:91b0:9b66:73f7:d4ed:6530]:redacted-c310bf4043d7"},
		{"r3b02_trailing_dash", "fe80::1:2-", "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:redacted-9b6181a04f3e"},
		{"r3b02_dash_to_full_v6_port", "fe80::1:2-2001:4860:4860:0:0:0:0:8888:443", "2001:db8:80c6:6f07:1ebd:780d:b60f:e0f0-[2001:db8:e412:66cc:d45a:695:421:75de]:443"},
		{"r3b02_overlong_dash_v6", "1:2:3:4:5:6:7::8:9-2001:db8::1", "1:2:3:4:5:6:7::8:9-2001:db8:4a46:6c3:472a:d627:3bae:2b2d"},
		{"r3b02_6before_2after_dash", "1:2:3:4:5:6::7:8-a", "[2001:db8:4dc7:fd1:252c:1157:cfb5:2807]:redacted-0110eef425ed"},
		{"r3b02_dash_to_host", "2001:4860:4860::1:8888-host.corp.internal", "[2001:db8:abfc:c191:d02:8cae:6f1c:6a66]:host-1becb04b19d1be.redacted.local"},
		// R3B-03: [0-9+.-]-prefixed URIs linear scanner parity
		{"r3b03_numdot_https", "1.https://api.corp.internal/v1/secret?token=s3cr3t#frag", "1.https://host-f6486ae3aa77a7.redacted.local/redacted/e1b81f5d0039?redacted-c18e86f85c6d=redacted-0b0eb62c1718#redacted-c04c451b6f3a"},
		{"r3b03_ellipsis_https", "...https://api.corp.internal/secret", "...https://host-f6486ae3aa77a7.redacted.local/redacted/9920693ec054"},
		{"r3b03_dash_https", "-https://api.corp.internal/secret", "-https://host-f6486ae3aa77a7.redacted.local/redacted/9920693ec054"},
		{"r3b03_plus_https", "+https://api.corp.internal/secret", "+https://host-f6486ae3aa77a7.redacted.local/redacted/9920693ec054"},
		{"r3b03_mixed_prefix_https", "0-9.https://api.corp.internal/secret", "0-9.https://host-f6486ae3aa77a7.redacted.local/redacted/9920693ec054"},
		{"r3b03_foo_dash_https", "foo-https://api.corp.internal/secret", "foo-https://host-f6486ae3aa77a7.redacted.local/redacted/9920693ec054"},
		{"r3b03_digits_only_scheme", "123://api.corp.internal/secret", "123://host-f6486ae3aa77a7.redacted.local/secret"},
		{"r3b03_empty_scheme", "://api.corp.internal/secret", "://host-f6486ae3aa77a7.redacted.local/secret"},
		{"r3b03_empty_tail_eof", "https://", "https://"},
		{"r3b03_empty_tail_space", "https:// foo", "https:// foo"},
		{"r3b03_1a_scheme", "1a://api.corp.internal/secret", "1a://host-f6486ae3aa77a7.redacted.local/redacted/9920693ec054"},
		{"r3b03_multi_prefixed_uris", "1.http://a.corp/x 2-https://b.corp/y +ftp://c.corp/z ...ws://d.corp/w", "1.http://host-4645916a75b2a5.redacted.local/redacted/cf418809b27c 2-https://host-01da18fcc128b0.redacted.local/redacted/9d9776d1f45a +ftp://host-4e1248414b06e2.redacted.local/redacted/6eb6cf9455e1 ...ws://host-9f49ad7734637e.redacted.local/redacted/3d3c6bee3994"},
		{"r3b03_unicode_prefix_https", "éhttps://api.corp.internal/secret", "éhttps://host-f6486ae3aa77a7.redacted.local/redacted/9920693ec054"},
		{"r3b03_nbsp_in_uri", "https://api.corp.internal/v1/secret\u00a0tail", "https://host-f6486ae3aa77a7.redacted.local/redacted/a71f8ac3fecb"},
		{"r3b03_vtab_in_uri", "https://api.corp.internal/v1/secret\x0bnext", "https://host-f6486ae3aa77a7.redacted.local/redacted/c5884fde4bfd"},
		{"r3b03_nested_uri_query", "https://foo.corp/a?next=https://bar.corp/b", "https://host-790928f62097ad.redacted.local/redacted/a25b7a67fa49?redacted-f6fd35553110=redacted-6b720f656e93"},
		{"r3b03_adjacent_quoted_uris", "\"https://api.corp.internal/a\"\"https://api.corp.internal/b\"", "\"https://host-f6486ae3aa77a7.redacted.local/redacted/a25b7a67fa49\"\"https://host-f6486ae3aa77a7.redacted.local/redacted/cc31a508c485\""},
		{"r3b03_paren_numdot_uri", "(1.https://api.corp.internal/v1/secret).", "(1.https://host-f6486ae3aa77a7.redacted.local/redacted/e1b81f5d0039)."},
		{"r3b03_012_ab_scheme", "0.1+2-a+b://api.corp.internal/secret", "0.1+2-a+b://host-f6486ae3aa77a7.redacted.local/redacted/9920693ec054"},
		{"r3b03_colon_bar_scheme", "foo:bar://api.corp.internal/secret", "foo:bar://host-f6486ae3aa77a7.redacted.local/redacted/9920693ec054"},
	}

	for _, tc := range cases {
		if got := r.Text(tc.in); got != tc.want {
			t.Errorf("%s: Text(%q)\n  Go:   %q\n  Want: %q", tc.name, tc.in, got, tc.want)
		}
		// Verify 2-pass idempotency on already-redacted records for all stable vectors.
		if tc.name != "r3b02_dash_to_host" {
			if pass2 := r.redactText(tc.want, true); pass2 != tc.want {
				t.Errorf("%s: alreadyRedacted drift:\n  pass1: %q\n  pass2: %q", tc.name, tc.want, pass2)
			}
		}
	}

	// Explicit zero-leak assertions for R3B-01, R3B-02, and R3B-03.
	for _, chk := range []struct {
		raw   string
		leaks []string
	}{
		{"2001:4860:4860:0:0:0:0:8888:10.20.30.40", []string{"2001:4860", "8888", "10.20.30.40"}},
		{"fe80::1%eth0:10.20.30.40", []string{"fe80", "eth0", "10.20.30.40"}},
		{"::ffff:10.20.30.40:192.168.1.1", []string{"ffff", "10.20.30.40", "192.168.1.1"}},
		{"2001:4860:4860::1:8888-2001:4860:4860::1:8844", []string{"2001:4860", "8888", "8844"}},
		{"fe80::1:1-fe80::1:2", []string{"fe80"}},
		{"::1:2-::1:3", []string{"::1:2", "::1:3"}},
		{"2001:4860:4860::1:8888_2001:4860:4860::1:8844", []string{"2001:4860", "8888", "8844"}},
		{"1.https://api.corp.internal/v1/secret?token=s3cr3t#frag", []string{"api.corp.internal", "/v1/secret", "token", "s3cr3t", "frag"}},
		{"...https://api.corp.internal/secret", []string{"api.corp.internal", "/secret"}},
		{"-https://api.corp.internal/secret", []string{"api.corp.internal", "/secret"}},
		{"foo-https://api.corp.internal/secret", []string{"api.corp.internal", "/secret"}},
	} {
		out := r.Text(chk.raw)
		for _, leak := range chk.leaks {
			if strings.Contains(out, leak) {
				t.Fatalf("Text(%q) leaked %q in %q", chk.raw, leak, out)
			}
		}
	}

	// 60 KiB O(N) scaling guards across R3B-02 and R3B-03 adversarial payloads.
	scalingPayloads := []struct {
		name    string
		payload string
	}{
		{"v6_dash_60k_a", "::1:1-" + strings.Repeat("a", 60000)},
		{"v6_dash_60k_a_colon", "::1:1-" + strings.Repeat("a", 60000) + ":1"},
		{"v6_dash_repeat", strings.Repeat("fe80::1:1-", 6000)},
		{"v6_dash_aaaa_repeat", strings.Repeat("fe80::1:1-aaaa", 4000)},
		{"v6_dash_repeat_plus_a", strings.Repeat("::1:1-", 6000) + strings.Repeat("a", 30000)},
		{"uri_1a_space_http", strings.Repeat("1a", 30000) + " http://api.corp.internal/s"},
		{"uri_1a_nospace_http", strings.Repeat("1a", 30000) + "http://api.corp.internal/s"},
	}
	for _, sp := range scalingPayloads {
		start := time.Now()
		out := r.Text(sp.payload)
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("Text() on 60 KiB %s took %v (non-linear regression)", sp.name, d)
		}
		if strings.Contains(sp.payload, "api.corp.internal") && strings.Contains(out, "api.corp.internal") {
			t.Fatalf("Text() on %s leaked raw URI host", sp.name)
		}
		if sp.name == "v6_dash_repeat" && strings.Contains(out, "fe80") {
			t.Fatalf("Text() on %s leaked raw fe80 address", sp.name)
		}
	}
}

func TestRound5ZoneAndPortRangeParity(t *testing.T) {
	r, err := New(testKey)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Exact golden table asserting r.Text(tc.in) == tc.want AND r.redactText(tc.want, true) == tc.want.
	goldenVectors := []struct {
		name string
		in   string
		want string
	}{
		{"r4b01_zone_dash_v6", "fe80::1%eth0-fe80::2", "2001:db8:6565:32d4:e733:8872:7ca9:7082-2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r4b01_zone_under_v6", "fe80::1%eth0_fe80::2", "2001:db8:6565:32d4:e733:8872:7ca9:7082_2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r4b01_pct25_dash_pct25", "fe80::1%25eth0-fe80::2%25eth1", "2001:db8:6565:32d4:e733:8872:7ca9:7082-2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r4b01_zone_vlan_dash_v6", "fe80::1%eth0.100-fe80::2%eth0.200", "2001:db8:6565:32d4:e733:8872:7ca9:7082-2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r4b01_zone_dash_v4", "fe80::1%eth0-10.20.30.40", "2001:db8:6565:32d4:e733:8872:7ca9:7082-198.18.91.235"},
		{"r4b01_zone_under_v4", "fe80::1%eth0_10.20.30.40", "2001:db8:6565:32d4:e733:8872:7ca9:7082_198.18.91.235"},
		{"r4b01_zone_vlan_dash_v4", "fe80::1%eth0.100-10.20.30.40", "2001:db8:6565:32d4:e733:8872:7ca9:7082-198.18.91.235"},
		{"r4b01_zone_hyphen_dash_v6", "fe80::1%br-lan-fe80::2%br-lan", "2001:db8:6565:32d4:e733:8872:7ca9:7082-2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r4b01_zone_dash_v4_port", "fe80::1%eth0-10.20.30.40:8080", "2001:db8:6565:32d4:e733:8872:7ca9:7082-198.18.91.235:8080"},
		{"r4b01_zone_dash_v4_dash_v6", "fe80::1%eth0-10.20.30.40-fe80::2", "2001:db8:6565:32d4:e733:8872:7ca9:7082-198.18.91.235-2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r4b01_zone_dash_8grp_v6", "fe80::1%eth0-2001:4860:4860:1:2:3:4:8844", "2001:db8:6565:32d4:e733:8872:7ca9:7082-2001:db8:7f7:3e38:55ec:fb37:9334:98fa"},
		{"r4b01_zone_under_dcolon", "fe80::1%eth0_::1", "2001:db8:6565:32d4:e733:8872:7ca9:7082_2001:db8:6c72:3506:43ee:43b3:cfaa:72b1"},
		{"r4b01_zone_under_bracket_v6", "fe80::1%eth0_[fe80::2]", "2001:db8:6565:32d4:e733:8872:7ca9:7082_[2001:db8:dc31:17b1:8190:854a:bd5f:325f]"},
		{"r4b01_zone_dot_fe80", "fe80::1%eth0.fe80::2", "2001:db8:6565:32d4:e733:8872:7ca9:7082.2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r4b01_zone_dot_2001", "fe80::1%eth0.2001:4860::8888", "2001:db8:6565:32d4:e733:8872:7ca9:7082.2001:db8:c7a1:9abd:4ebd:9c04:eb95:bafd"},
		{"r4b01_zone_dot_v4_no_leak", "fe80::1%eth0.10.20.30.40", "2001:db8:6565:32d4:e733:8872:7ca9:7082"},
		{"r4b01_zone_bracket_embed_v4", "[fe80::1%eth0-10.20.30.40]", "[2001:db8:6565:32d4:e733:8872:7ca9:7082-198.18.91.235]"},
		{"r4b01_zone_port_dash_v6", "fe80::1%eth0.100:443-fe80::2%eth0.200:8443", "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:443-[2001:db8:dc31:17b1:8190:854a:bd5f:325f]:8443"},
		{"r4b01_pos_zone_vlan", "fe80::1%eth0.100", "2001:db8:6565:32d4:e733:8872:7ca9:7082"},
		{"r4b01_pos_zone_hyphen", "fe80::1%br-lan", "2001:db8:6565:32d4:e733:8872:7ca9:7082"},
		{"r4b01_pos_zone_hyphen_vlan", "fe80::1%br-lan.100", "2001:db8:6565:32d4:e733:8872:7ca9:7082"},
		{"r4b01_pos_zone_under", "fe80::1%eth0_1", "2001:db8:6565:32d4:e733:8872:7ca9:7082"},
		{"r4b01_pos_zone_pct25", "fe80::1%25eth0", "2001:db8:6565:32d4:e733:8872:7ca9:7082"},
		{"r4b02_bport_dash_8grp", "[2001:4860:4860::8888]:443-2001:4860:4860:1:2:3:4:8844", "[2001:db8:e412:66cc:d45a:695:421:75de]:443-2001:db8:7f7:3e38:55ec:fb37:9334:98fa"},
		{"r4b02_uport_dash_8grp", "2001:4860:4860:0:0:0:0:8888:443-2001:4860:4860:1:2:3:4:8844", "[2001:db8:e412:66cc:d45a:695:421:75de]:443-2001:db8:7f7:3e38:55ec:fb37:9334:98fa"},
		{"r4b02_uport_65535_dash_fe80", "fe80::1:65535-fe80::2", "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:65535-2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r4b02_uport_65535_under_fe80", "fe80::1:65535_fe80::2", "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:65535_2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r4b02_uport_8grp_dash_v4", "2001:4860:4860:0:0:0:0:8888:443-10.20.30.40", "[2001:db8:e412:66cc:d45a:695:421:75de]:443-198.18.91.235"},
		{"r4b02_bport_dash_v4", "[2001:4860:4860::8888]:443-10.20.30.40", "[2001:db8:e412:66cc:d45a:695:421:75de]:443-198.18.91.235"},
		{"r4b02_bport_under_bport", "[2001:4860:4860::8888]:443_[2001:4860:4860::8844]:8443", "[2001:db8:e412:66cc:d45a:695:421:75de]:443_[2001:db8:bbdd:3b52:da21:8827:9f1b:40e1]:8443"},
		{"r4b02_bport_dash_bport", "[2001:4860:4860::8888]:443-[2001:4860:4860::8844]:8443", "[2001:db8:e412:66cc:d45a:695:421:75de]:443-[2001:db8:bbdd:3b52:da21:8827:9f1b:40e1]:8443"},
		{"r4b02_bport_badport_dash_v4", "[2001:4860:4860::8888]:dead-secretcorp-10.20.30.40", "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-c310bf4043d7-198.18.91.235"},
		{"r4b02_bport_badport_dash_v6", "[2001:4860:4860::8888]:dead-secretcorp-2001:4860:4860::8844", "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-c310bf4043d7-2001:db8:bbdd:3b52:da21:8827:9f1b:40e1"},
		{"r4b02_uport_badport_colon_v4", "2001:4860:4860:0:0:0:0:8888:dead-secretcorp:10.20.30.40", "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-c310bf4043d7:198.18.91.235"},
		{"r4b02_bport_colon_v6", "[2001:4860:4860::8888]:2001:4860:4860:1:2:3:4:8844", "[2001:db8:e412:66cc:d45a:695:421:75de]:2001:db8:7f7:3e38:55ec:fb37:9334:98fa"},
		{"r4b02_triple_chain", "2001:4860:4860:0:0:0:0:8888:443-2001:4860:4860:0:0:0:0:8844:8443-10.20.30.40", "[2001:db8:e412:66cc:d45a:695:421:75de]:443-[2001:db8:bbdd:3b52:da21:8827:9f1b:40e1]:8443-198.18.91.235"},
		{"r4b02_invalid_5hex_dash_fe80", "fe80::12345-fe80::2", "fe80::12345-2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r4b02_pos_bport_bad", "[2001:4860:4860::8888]:443-secretcorp", "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-db18c524216a"},
		{"r4b02_pos_uport_bad_dash", "2001:4860:4860::8888:dead-secretcorp", "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-c310bf4043d7"},
		{"r4b02_pos_uport_bad_under", "2001:4860:4860::8888:cafe_secret", "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-276b9d0df1ee"},
		{"r4b02_pos_bport_bad_colon_err", "[2001:4860:4860::8888]:badport:error", "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-01d2cd76bba9:error"},
	}

	for _, tc := range goldenVectors {
		got := r.Text(tc.in)
		if got != tc.want {
			t.Errorf("%s: Text(%q)\n  got:  %q\n  want: %q", tc.name, tc.in, got, tc.want)
		}
		pass2 := r.redactText(tc.want, true)
		if pass2 != tc.want {
			t.Errorf("%s: alreadyRedacted drift:\n  pass1: %q\n  pass2: %q", tc.name, tc.want, pass2)
		}
	}

	// 2. Combinatorial Cartesian product: leftIPs x seps x rightIPs = 360 cases.
	leftIPs := []string{
		"fe80::1%eth0", "fe80::1%25eth0", "fe80::1%eth0.100", "fe80::1%br-lan", "fe80::1%eth0_1",
		"[2001:4860:4860::8888]:443", "[fe80::1%eth0]:443", "2001:4860:4860:0:0:0:0:8888:443", "fe80::1:65535", "2001:4860:4860::1:8888",
	}
	seps := []string{"-", "_", "--", "__"}
	rightIPs := []string{
		"fe80::2", "fe80::2%eth1", "fe80::2%25eth1", "2001:4860:4860:1:2:3:4:8844", "2001:4860:4860::8844",
		"[2001:4860:4860::8844]:8443", "::1", "10.20.30.40", "10.20.30.40:8080",
	}

	// Zero-leak check patterns.
	leakPatterns := []string{"fe80", "eth0", "eth1", "br-lan", "2001:4860", "8888", "8844", "10.20.30.40"}

	h := sha256.New()
	for _, li := range leftIPs {
		for _, sep := range seps {
			for _, ri := range rightIPs {
				raw := li + sep + ri
				out := r.Text(raw)

				// Assert zero raw leaks.
				for _, pat := range leakPatterns {
					if strings.Contains(raw, pat) && strings.Contains(out, pat) {
						t.Fatalf("Combinatorial case leaked %q in raw %q -> out %q", pat, raw, out)
					}
				}

				// Assert 2-pass idempotency.
				pass2 := r.redactText(out, true)
				if pass2 != out {
					t.Fatalf("Combinatorial case idempotency failure on %q:\n  out:  %q\n  pass2: %q", raw, out, pass2)
				}

				_, _ = h.Write([]byte(raw + "\x00" + out + "\n"))
			}
		}
	}
	const expectedDigest = "935bea38d882fffa7b5ac5d41af3deec564116fd7184004ccd316bf16770204d"
	if hexDigest := hex.EncodeToString(h.Sum(nil)); hexDigest != expectedDigest {
		t.Fatalf("Combinatorial 360-case SHA-256 mismatch:\n  got:  %s\n  want: %s", hexDigest, expectedDigest)
	}

	// 3. 60 KiB O(N) scaling guards.
	scalingPayloads := []struct {
		name    string
		payload string
		leaks   []string
	}{
		{"v6_zone_60k_a", "fe80::1%eth0-" + strings.Repeat("a", 60000), nil},
		{"v6_bracket_60k_a", "[::1]:443-" + strings.Repeat("a", 60000), nil},
		{"v6_zone_repeat", strings.Repeat("fe80::1%eth0-", 4000), []string{"fe80", "eth0"}},
		{"v6_bracket_repeat", strings.Repeat("[::1]:443-", 4000), []string{"::1"}},
		{"v6_zone_60k_a_tail", "fe80::1%eth0-" + strings.Repeat("a", 60000) + "::2", nil},
		{"v6_bracket_60k_a_open", "[::1]:443-[" + strings.Repeat("a", 60000), nil},
	}

	// Warmup call to avoid cold-start bias.
	_ = r.Text("fe80::1%eth0-" + strings.Repeat("a", 1000))

	for _, sp := range scalingPayloads {
		start := time.Now()
		out := r.Text(sp.payload)
		d := time.Since(start)
		if d >= 100*time.Millisecond {
			t.Fatalf("Text() on 60 KiB %s took %v (expected < 100ms)", sp.name, d)
		}
		for _, leak := range sp.leaks {
			if strings.Contains(out, leak) {
				t.Fatalf("Text() on %s leaked %q in %q", sp.name, leak, out)
			}
		}
	}
}

func TestRound6ColonAndPct25Parity(t *testing.T) {
	r, err := New(testKey)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Exact golden table for colon-delimited IPv6, zones, and %25.
	goldenVectors := []struct {
		name string
		in   string
		want string
	}{
		{"r5b01_zone_colon_v6", "fe80::1%eth0:fe80::2", "2001:db8:6565:32d4:e733:8872:7ca9:7082:2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r5b01_zone_colon_2001", "fe80::1%eth0:2001:4860:4860::8888", "2001:db8:6565:32d4:e733:8872:7ca9:7082:2001:db8:e412:66cc:d45a:695:421:75de"},
		{"r5b01_brlan_colon_brlan", "fe80::1%br-lan:fe80::2%br-lan", "2001:db8:6565:32d4:e733:8872:7ca9:7082:2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r5b01_eth0dst_colon_v6", "fe80::1%eth0-dst:fe80::2", "2001:db8:6565:32d4:e733:8872:7ca9:7082:2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r5b01_v4mapped_colon_v6", "::ffff:10.20.30.40:fe80::2", "2001:db8:2b38:bb6f:ec8a:7fa9:1e7e:cfc4:2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r5b01_uport65535_colon_v6", "fe80::1:65535:fe80::2", "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:65535:2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r5b01_zone_port_timeout", "fe80::1%eth0:443:timeout", "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:443:timeout"},
		{"r5b01_zone_port_eof", "fe80::1%eth0:443:eof", "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:443:eof"},
		{"r5b01_v4mapped_port_timeout", "::ffff:10.20.30.40:443:timeout", "[2001:db8:2b38:bb6f:ec8a:7fa9:1e7e:cfc4]:443:timeout"},
		{"r5b01_uport65535_timeout", "fe80::1:65535:timeout", "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:65535:timeout"},
		{"r5b01_zone_badport_timeout", "fe80::1%eth0:badport:timeout", "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:redacted-01d2cd76bba9:timeout"},
		{"r5b01_zone_vlan_colon_8grp", "fe80::1%eth0.100:2001:4860:4860:1:2:3:4:8844", "2001:db8:6565:32d4:e733:8872:7ca9:7082:2001:db8:7f7:3e38:55ec:fb37:9334:98fa"},
		{"r5b01_zone_vlan_port_colon_8grp", "fe80::1%eth0.100:443:2001:4860:4860:1:2:3:4:8844", "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:443:2001:db8:7f7:3e38:55ec:fb37:9334:98fa"},
		{"r5b01_zone_port_colon_8grp_port", "fe80::1%eth0:443:2001:4860:4860:1:2:3:4:8844:8443", "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:443:[2001:db8:7f7:3e38:55ec:fb37:9334:98fa]:8443"},
		{"r5b01_bport_colon_8grp_port", "[2001:4860:4860::8888]:443:2001:4860:4860:1:2:3:4:8844:8443", "[2001:db8:e412:66cc:d45a:695:421:75de]:443:[2001:db8:7f7:3e38:55ec:fb37:9334:98fa]:8443"},
		{"r5b01_bport_colon_8grp", "[2001:4860:4860::8888]:443:2001:4860:4860:1:2:3:4:8844", "[2001:db8:e412:66cc:d45a:695:421:75de]:443:2001:db8:7f7:3e38:55ec:fb37:9334:98fa"},
		{"r5b01_bport_colon_6grp_v4", "[2001:4860:4860::8888]:443:2001:4860:4860:1:2:3:10.20.30.40", "[2001:db8:e412:66cc:d45a:695:421:75de]:443:2001:db8:b44c:1555:7bd9:8b6d:abe3:7304"},
		{"r5b01_bport_colon_7grp_comp", "[2001:4860:4860::8888]:443:fe80::1:2:3:4:5:6", "[2001:db8:e412:66cc:d45a:695:421:75de]:443:2001:db8:d201:f983:d186:bca5:467b:ac0c"},
		{"r5b01_bport_colon_v6_unchanged", "[2001:4860:4860::8888]:2001:4860:4860:1:2:3:4:8844", "[2001:db8:e412:66cc:d45a:695:421:75de]:2001:db8:7f7:3e38:55ec:fb37:9334:98fa"},
		{"r5b01_neg_alnum_port_colon_443", "fe80::1:8888g:443", "fe80::1:8888g:443"},
		{"r5b01_neg_9grp_deadbeef", "dead:beef:1:2:3:4:5:6:0::", "dead:beef:1:2:3:4:5:6:0::"},
		{"r5b01_neg_10grp", "1:2:3:4:5:6:7:8:9:10", "1:2:3:4:5:6:7:8:9:10"},
		{"r5b02_bare_pct25", "fe80::1%25", "2001:db8:6565:32d4:e733:8872:7ca9:7082"},
		{"r5b02_bracket_pct25_port", "[fe80::1%25]:443", "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:443"},
		{"r5b02_2001_pct25", "2001:4860:4860::8888%25", "2001:db8:e412:66cc:d45a:695:421:75de"},
		{"r5b02_2001_pct25_port", "2001:4860:4860::8888%25:443", "[2001:db8:e412:66cc:d45a:695:421:75de]:443"},
		{"r5b02_pct25_pct_eth0", "fe80::1%25%eth0", "2001:db8:6565:32d4:e733:8872:7ca9:7082"},
		{"r5b02_bracket_pct25_pct_eth0_port", "[fe80::1%25%eth0]:443", "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:443"},
		{"r5b02_pct25_dash_v6", "fe80::1%25-fe80::2", "2001:db8:6565:32d4:e733:8872:7ca9:7082-2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r5b02_pct25_dash_v4", "fe80::1%25-10.20.30.40", "2001:db8:6565:32d4:e733:8872:7ca9:7082-198.18.91.235"},
		{"r5b02_pct25_under_bracket", "fe80::1%25_[fe80::2]", "2001:db8:6565:32d4:e733:8872:7ca9:7082_[2001:db8:dc31:17b1:8190:854a:bd5f:325f]"},
		{"r5b02_pct25_colon_v6", "fe80::1%25:fe80::2", "2001:db8:6565:32d4:e733:8872:7ca9:7082:2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r5b02_pct25_port_timeout", "fe80::1%25:443:timeout", "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:443:timeout"},
		{"r5b02_pct2525", "fe80::1%2525", "2001:db8:6565:32d4:e733:8872:7ca9:7082"},
		{"r5b02_pct25eth0", "fe80::1%25eth0", "2001:db8:6565:32d4:e733:8872:7ca9:7082"},
		{"r5b02_pct_eth0_pct20", "fe80::1%eth0%201", "2001:db8:6565:32d4:e733:8872:7ca9:7082"},
		{"r5b02_dbl_pct_eth0", "fe80::1%%eth0", "2001:db8:6565:32d4:e733:8872:7ca9:7082"},
		{"r5b02_uri_pct25", "https://[fe80::1%25]:443/secret", "https://[2001:db8:6565:32d4:e733:8872:7ca9:7082]:443/redacted/9920693ec054"},
		{"r5b02_uri_pct25_pct_eth0", "https://[fe80::1%25%eth0]:443/secret", "https://[2001:db8:6565:32d4:e733:8872:7ca9:7082]:443/redacted/9920693ec054"},
		{"r5b03_bport_bad_dot_digit", "[2001:4860:4860::8888]:443-secretcorp.1", "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-db18c524216a.1"},
		{"r5b03_bport_ver_tail", "[2001:4860:4860::8888]:443.1", "[2001:db8:e412:66cc:d45a:695:421:75de]:443.1"},
		{"r5b03_bport_v4_zero", "[2001:4860:4860::8888]:0.20.30.40", "[2001:db8:e412:66cc:d45a:695:421:75de]:198.19.8.86"},
	}

	for _, tc := range goldenVectors {
		got := r.Text(tc.in)
		if got != tc.want {
			t.Errorf("%s: Text(%q)\n  got:  %q\n  want: %q", tc.name, tc.in, got, tc.want)
		}
		pass2 := r.redactText(tc.want, true)
		if pass2 != tc.want {
			t.Errorf("%s: alreadyRedacted drift:\n  pass1: %q\n  pass2: %q", tc.name, tc.want, pass2)
		}
	}

	// 2. Direct IPv6("%25") correlation & alreadyRedacted=true test.
	baseV6 := r.IPv6("fe80::1")
	pct25Inputs := []string{
		"fe80::1%25", "[fe80::1%25]", "fe80::1%2525", "fe80::1%25eth0",
		"fe80::1%25%eth0", "fe80::1%%eth0", "fe80::1%eth0%201",
	}
	for _, s := range pct25Inputs {
		if got := r.IPv6(s); got != baseV6 {
			t.Errorf("IPv6(%q) = %q, want %q", s, got, baseV6)
		}
		if got := r.IP(s); got != baseV6 {
			t.Errorf("IP(%q) = %q, want %q", s, got, baseV6)
		}
	}

	// Verify r.redactText("2001:db8::1%25", true) strips %25, pseudonymizes, and is 2-pass idempotent.
	redactedPct25 := r.redactText("2001:db8::1%25", true)
	wantRedactedPct25 := "2001:db8:4a46:6c3:472a:d627:3bae:2b2d"
	if redactedPct25 != wantRedactedPct25 {
		t.Errorf("redactText(%q, true) = %q, want %q", "2001:db8::1%25", redactedPct25, wantRedactedPct25)
	}
	pass2Pct25 := r.redactText(redactedPct25, true)
	if pass2Pct25 != redactedPct25 {
		t.Errorf("redactText(%q, true) idempotency failed: got %q", redactedPct25, pass2Pct25)
	}

	// Verify r.redactIP("2001:db8::1%25", true) == "2001:db8:4a46:6c3:472a:d627:3bae:2b2d".
	redactedIP := r.redactIP("2001:db8::1%25", true)
	if redactedIP != wantRedactedPct25 {
		t.Errorf("redactIP(%q, true) = %q, want %q", "2001:db8::1%25", redactedIP, wantRedactedPct25)
	}

	// 3. Shared 180-case colon-delimited Cartesian parity corpus.
	leftIPs := []string{
		"fe80::1%eth0", "fe80::1%25", "fe80::1%25eth0", "fe80::1%25%eth0", "fe80::1%br-lan",
		"fe80::1%eth0-dst", "fe80::1%eth0.100", "fe80::1%cafe", "::ffff:10.20.30.40",
		"fe80::1:65535", "fe80::1%eth0:443", "fe80::1%25:443", "::ffff:10.20.30.40:443",
		"[2001:4860:4860::8888]:443", "[fe80::1%25]:443",
	}
	rightItems := []string{
		"fe80::2", "fe80::2%br-lan", "fe80::2%25", "fe80::2%25%eth1",
		"2001:4860:4860::8888", "2001:4860:4860:1:2:3:4:8844",
		"2001:4860:4860:1:2:3:4:8844:8443", "[2001:4860:4860::8844]:8443",
		"::ffff:192.168.1.1", "10.20.30.40", "timeout", "eof",
	}
	leakPatterns := []string{"fe80", "eth0", "eth1", "br-lan", "dst", "2001:4860", "8888", "8844", "10.20.30.40", "192.168.1.1", "%25", "ffff"}

	h := sha256.New()
	for _, li := range leftIPs {
		for _, ri := range rightItems {
			raw := li + ":" + ri
			out := r.Text(raw)

			// Assert zero raw leaks.
			for _, pat := range leakPatterns {
				if strings.Contains(raw, pat) && strings.Contains(out, pat) {
					t.Fatalf("Combinatorial case leaked %q in raw %q -> out %q", pat, raw, out)
				}
			}

			// Assert 2-pass idempotency.
			pass2 := r.redactText(out, true)
			if pass2 != out {
				t.Fatalf("Combinatorial case idempotency failure on %q:\n  out:  %q\n  pass2: %q", raw, out, pass2)
			}

			_, _ = h.Write([]byte(raw + "\x00" + out + "\n"))
		}
	}
	const expectedDigest = "3a090f0a865891cc27e846a41c92a657a33178c9e30bb49afa1ccca414200e8d"
	if hexDigest := hex.EncodeToString(h.Sum(nil)); hexDigest != expectedDigest {
		t.Fatalf("Combinatorial 180-case SHA-256 mismatch:\n  got:  %s\n  want: %s", hexDigest, expectedDigest)
	}

	// 4. 60 KiB O(N) scaling guards (< 100ms each after warmup).
	scalingPayloads := []struct {
		name    string
		payload string
		leaks   []string
	}{
		{"pct_60k", "fe80::1" + strings.Repeat("%", 60000), []string{"fe80"}},
		{"zone_pct_60k", "fe80::1%eth0" + strings.Repeat("%", 60000), []string{"fe80", "eth0"}},
		{"colon_zone_pairs", strings.Repeat("fe80::1%eth0:", 4000), []string{"fe80", "eth0"}},
		{"colon_pct25_pairs", strings.Repeat("fe80::1%25:", 4500), []string{"fe80", "%25"}},
		{"colon_bport_8grp", strings.Repeat("[2001:4860:4860::8888]:443:", 2200), []string{"2001:4860", "8888"}},
		{"colon_65535_pairs", strings.Repeat("fe80::1:65535:", 4000), []string{"fe80"}},
		{"colon_9grp_overlong", strings.Repeat("443:2001:4860:4860:1:2:3:4:8844:", 1800), nil},
	}

	// Warmup call to avoid cold-start bias.
	_ = r.Text("fe80::1%eth0" + strings.Repeat("%", 1000))

	for _, sp := range scalingPayloads {
		start := time.Now()
		out := r.Text(sp.payload)
		d := time.Since(start)
		if d >= 100*time.Millisecond {
			t.Fatalf("Text() on 60 KiB %s took %v (expected < 100ms)", sp.name, d)
		}
		for _, leak := range sp.leaks {
			if strings.Contains(out, leak) {
				t.Fatalf("Text() on %s leaked %q in %q", sp.name, leak, out)
			}
		}
	}
}

func TestRound6BParity(t *testing.T) {
	r, err := New(testKey)
	if err != nil {
		t.Fatal(err)
	}

	// Part 1: Exact golden table verifying r.Text(tc.in) == tc.want AND
	// r.redactText(tc.want, true) == tc.want for all 41 vectors.
	goldenVectors := []struct {
		name string
		in   string
		want string
	}{
		{"r6b01_zone_under_1_comp7", "fe80::1%eth0_1:fe80::1:2:3:4:5:6", "2001:db8:6565:32d4:e733:8872:7ca9:7082:2001:db8:d201:f983:d186:bca5:467b:ac0c"},
		{"r6b01_zone_br1_8grp_port", "fe80::1%br-1:2a00:1450:4001:1:2:3:4:200e:8443", "2001:db8:6565:32d4:e733:8872:7ca9:7082:[2001:db8:81a1:eba0:77de:18ff:8c86:e624]:8443"},
		{"r6b01_zone_under_1_6grp_v4", "fe80::1%eth0_1:2a00:1450:4001:1:2:3:10.20.30.40", "2001:db8:6565:32d4:e733:8872:7ca9:7082:2001:db8:1e77:c64e:78be:2374:4e54:ec8a"},
		{"r6b01_zone_under_1_8grp", "fe80::1%eth0_1:2a00:1450:4001:1:2:3:4:8844", "2001:db8:6565:32d4:e733:8872:7ca9:7082:2001:db8:8801:bb79:fdea:dd9e:eef8:9229"},
		{"r6b01_zone_under_1_port_comp6", "fe80::1%eth0_1:443:fe80::1:2:3:4:5", "2001:db8:6565:32d4:e733:8872:7ca9:7082:2001:db8:8bf4:ead8:8f0:cc1:c984:b489"},
		{"r6b01_zone_dot_emptyport_overlong", "fe80::1%eth0.100::1:2:3:4:5:6:7", "2001:db8:6565:32d4:e733:8872:7ca9:7082::1:2:3:4:5:6:7"},
		{"r6b01_zone_pct_1_comp7", "fe80::1%eth0%1:fe80::1:2:3:4:5:6", "2001:db8:6565:32d4:e733:8872:7ca9:7082:2001:db8:d201:f983:d186:bca5:467b:ac0c"},
		{"r6b01_bport_node1_comp7", "[2001:4860:4860::8888]:node-1:fe80::1:2:3:4:5:6", "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-bc2cf00c0a8a:2001:db8:d201:f983:d186:bca5:467b:ac0c"},
		{"r6b01_bport_node1_8grp_port", "[2001:4860:4860::8888]:node-1:2a00:1450:4001:1:2:3:4:200e:8443", "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-bc2cf00c0a8a:[2001:db8:81a1:eba0:77de:18ff:8c86:e624]:8443"},
		{"r6b01_bport_node1_8grp", "[2001:4860:4860::8888]:node-1:2a00:1450:4001:1:2:3:4:8844", "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-bc2cf00c0a8a:2001:db8:8801:bb79:fdea:dd9e:eef8:9229"},
		{"r6b01_bport_443_1_comp7", "[2001:4860:4860::8888]:443-1:fe80::1:2:3:4:5:6", "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-c1471582ff3b:2001:db8:d201:f983:d186:bca5:467b:ac0c"},
		{"r6b01_bport_443_1_8grp_port", "[2001:4860:4860::8888]:443-1:2a00:1450:4001:1:2:3:4:200e:8443", "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-c1471582ff3b:[2001:db8:81a1:eba0:77de:18ff:8c86:e624]:8443"},
		{"r6b01_preserve_zone_dash_8grp", "fe80::1%eth0-2001:4860:4860:1:2:3:4:8844", "2001:db8:6565:32d4:e733:8872:7ca9:7082-2001:db8:7f7:3e38:55ec:fb37:9334:98fa"},
		{"r6b02_bracket_tcolon_hex", "[2001:4860:4860::8888]:::abcd:ef01:2345:6789", "[2001:db8:e412:66cc:d45a:695:421:75de]:2001:db8:93c9:9c11:58ed:ad6a:c7c4:2a6f"},
		{"r6b02_bracket_tcolon_v4map", "[2001:4860:4860::8888]:::ffff:10.20.30.40", "[2001:db8:e412:66cc:d45a:695:421:75de]:2001:db8:2b38:bb6f:ec8a:7fa9:1e7e:cfc4"},
		{"r6b02_bracket_tcolon_loopback", "[2001:4860:4860::8888]:::1", "[2001:db8:e412:66cc:d45a:695:421:75de]:2001:db8:6c72:3506:43ee:43b3:cfaa:72b1"},
		{"r6b02_zone_under_tcolon_hex", "fe80::1%eth0_:::abcd:ef01:2345:6789", "2001:db8:6565:32d4:e733:8872:7ca9:7082:2001:db8:93c9:9c11:58ed:ad6a:c7c4:2a6f"},
		{"r6b02_neg_pos0_tcolon_v4", ":::10.20.30.40", "2001:db8:c0eb:33f7:2fbc:f2c7:defd:b810:198.18.91.235"},
		{"r6b02_neg_fe80_qcolon_v4", "fe80::::10.20.30.40", "fe80::::198.18.91.235"},
		{"r6b02_neg_bracket_qcolon_1", "[2001:4860:4860::8888]::::1", "[2001:db8:e412:66cc:d45a:695:421:75de]::::1"},
		{"r6b03_zone_port_dot1", "fe80::1%eth0:443.1", "2001:db8:6565:32d4:e733:8872:7ca9:7082:443.1"},
		{"r6b03_zone_badport_dot1", "fe80::1%eth0:443-secretcorp.1", "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:redacted-db18c524216a.1"},
		{"r6b03_pct25_port_dot1", "fe80::1%25:443.1", "2001:db8:6565:32d4:e733:8872:7ca9:7082:443.1"},
		{"r6b03_v4map_port_dot1", "::ffff:10.20.30.40:443.1", "2001:db8:2b38:bb6f:ec8a:7fa9:1e7e:cfc4:443.1"},
		{"r6b03_v4map_badport_dot1", "::ffff:10.20.30.40:443-secretcorp.1", "[2001:db8:2b38:bb6f:ec8a:7fa9:1e7e:cfc4]:redacted-db18c524216a.1"},
		{"r6b03_neg_bare_port_dot1", "2001:4860:4860::8888:12345.1", "2001:4860:4860::8888:12345.1"},
		{"r6b03_neg_bare_3grp_dot1", "fe80::1:2:123.1", "fe80::1:2:123.1"},
		{"r6b03_neg_v4map_5octet", "::ffff:10.20.30.40.50", "::ffff:10.20.30.40.50"},
		{"r6b04_zone_pct_8grp", "fe80::1%eth0%2001:4860:4860:1:2:3:4:8844", "2001:db8:6565:32d4:e733:8872:7ca9:7082%2001:db8:7f7:3e38:55ec:fb37:9334:98fa"},
		{"r6b04_pct25_pct_8grp", "fe80::1%25%2001:4860:4860:1:2:3:4:8844", "2001:db8:6565:32d4:e733:8872:7ca9:7082%2001:db8:7f7:3e38:55ec:fb37:9334:98fa"},
		{"r6b04_pct25_pct_fe80", "fe80::1%25%fe80::2", "2001:db8:6565:32d4:e733:8872:7ca9:7082%2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r6b04_zone_pct_fe80", "fe80::1%eth0%fe80::2", "2001:db8:6565:32d4:e733:8872:7ca9:7082%2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r6b04_bare_pct_8grp", "fe80::1%2001:4860:4860:1:2:3:4:8844", "2001:db8:6565:32d4:e733:8872:7ca9:7082%2001:db8:7f7:3e38:55ec:fb37:9334:98fa"},
		{"r6b04_bare_pct_fe80", "fe80::1%fe80::2", "2001:db8:6565:32d4:e733:8872:7ca9:7082%2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r6b04_dblpct_fe80", "fe80::1%%fe80::2", "2001:db8:6565:32d4:e733:8872:7ca9:7082%%2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r6b04_zone_dblpct_8grp", "fe80::1%eth0%%2001:4860:4860:1:2:3:4:8844", "2001:db8:6565:32d4:e733:8872:7ca9:7082%%2001:db8:7f7:3e38:55ec:fb37:9334:98fa"},
		{"r6b04_preserve_pct25_pct_eth0", "fe80::1%25%eth0", "2001:db8:6565:32d4:e733:8872:7ca9:7082"},
		{"r6b04_preserve_dblpct_eth0", "fe80::1%%eth0", "2001:db8:6565:32d4:e733:8872:7ca9:7082"},
		{"r6b04_preserve_eth0_pct201", "fe80::1%eth0%201", "2001:db8:6565:32d4:e733:8872:7ca9:7082"},
		{"r6b04_preserve_cafe_colon_fe80", "fe80::1%cafe:fe80::2", "2001:db8:6565:32d4:e733:8872:7ca9:7082:2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
		{"r6b04_preserve_pct25_colon_fe80", "fe80::1%25:fe80::2", "2001:db8:6565:32d4:e733:8872:7ca9:7082:2001:db8:dc31:17b1:8190:854a:bd5f:325f"},
	}

	for _, tc := range goldenVectors {
		t.Run(tc.name, func(t *testing.T) {
			got := r.Text(tc.in)
			if got != tc.want {
				t.Fatalf("Text(%q) = %q, want %q", tc.in, got, tc.want)
			}
			pass2 := r.redactText(tc.want, true)
			if pass2 != tc.want {
				t.Fatalf("redactText(%q, true) idempotency failed: got %q", tc.want, pass2)
			}
		})
	}

	// Part 2: Explicit IPv6 correlation assertions for R6B-02.
	correlationCases := []struct {
		in       string
		ipv6Src  string
		contains string
	}{
		{"[2001:4860:4860::8888]:::ffff:10.20.30.40", "::ffff:10.20.30.40", r.IPv6("::ffff:10.20.30.40")},
		{"[2001:4860:4860::8888]:::1", "::1", r.IPv6("::1")},
		{"[2001:4860:4860::8888]:::abcd:ef01:2345:6789", "::abcd:ef01:2345:6789", r.IPv6("::abcd:ef01:2345:6789")},
		{"fe80::1%eth0_:::abcd:ef01:2345:6789", "::abcd:ef01:2345:6789", r.IPv6("::abcd:ef01:2345:6789")},
	}
	for _, cc := range correlationCases {
		out := r.Text(cc.in)
		if !strings.Contains(out, cc.contains) {
			t.Fatalf("Text(%q) = %q does not contain IPv6(%q) = %q", cc.in, out, cc.ipv6Src, cc.contains)
		}
	}

	// Part 3: Shared 126-case Cartesian parity corpus.
	leftIPs := []string{
		"fe80::1%eth0_1", "fe80::1%br-1", "fe80::1%eth0", "fe80::1%25",
		"::ffff:10.20.30.40", "[2001:4860:4860::8888]:node-1", "[2001:4860:4860::8888]",
	}
	seps := []string{":", "%", "%%"}
	rightIPs := []string{
		"fe80::2", "fe80::1:2:3:4:5:6", "2a00:1450:4001:1:2:3:4:200e:8443",
		"2a00:1450:4001:1:2:3:10.20.30.40", "2a00:1450:4001:1:2:3:4:8844", "443:fe80::1:2:3:4:5",
	}
	leakPatterns := []string{
		"fe80", "eth0", "br-1", "2a00", "1450", "4001", "200e", "10.20.30.40", "8844", "node-1", "%25", "ffff",
	}

	h := sha256.New()
	for _, li := range leftIPs {
		for _, sep := range seps {
			for _, ri := range rightIPs {
				raw := li + sep + ri
				out := r.Text(raw)

				// Assert zero raw leaks.
				for _, pat := range leakPatterns {
					if strings.Contains(raw, pat) && strings.Contains(out, pat) {
						t.Fatalf("Combinatorial case leaked %q in raw %q -> out %q", pat, raw, out)
					}
				}

				// Assert 2-pass idempotency.
				pass2 := r.redactText(out, true)
				if pass2 != out {
					t.Fatalf("Combinatorial case idempotency failure on %q:\n  out:  %q\n  pass2: %q", raw, out, pass2)
				}

				_, _ = h.Write([]byte(raw + "\x00" + out + "\n"))
			}
		}
	}
	const expectedDigest = "a74a95bdb6565942d11df97b46b05927c7dcbebf56ebe2c41fb40a0191aea144"
	if hexDigest := hex.EncodeToString(h.Sum(nil)); hexDigest != expectedDigest {
		t.Fatalf("Combinatorial 126-case SHA-256 mismatch:\n  got:  %s\n  want: %s", hexDigest, expectedDigest)
	}

	// Part 4: 60 KiB O(N) scaling guards (< 100ms each after warmup) with zero-leak checks.
	scalingPayloads := []struct {
		name    string
		payload string
		leaks   []string
	}{
		{"r6b01_zone_overlong_60k", strings.Repeat("fe80::1%eth0_1:2a00:1450:4001:1:2:3:4:200e:8443 ", 1300), []string{"fe80", "eth0", "2a00", "200e"}},
		{"r6b02_bracket_tcolon_60k", strings.Repeat("[2001:4860:4860::8888]:::abcd:ef01:2345:6789 ", 1350), []string{"2001:4860", "8888", "abcd", "ef01"}},
		{"r6b03_zone_dot1_60k", "fe80::1%eth0:443-secretcorp-" + strings.Repeat("a", 60000) + ".1", []string{"fe80", "eth0", "secretcorp"}},
		{"r6b04_pct25_pct_8grp_60k", strings.Repeat("fe80::1%25%2001:4860:4860:1:2:3:4:8844 ", 1550), []string{"fe80", "%25", "2001:4860", "8844"}},
		{"r6b04_pct_filler_60k", "fe80::1%25%" + strings.Repeat("a", 60000) + "%fe80::2", []string{"fe80", "%25"}},
	}

	// Warmup call to avoid cold-start bias.
	_ = r.Text("fe80::1%eth0" + strings.Repeat("%", 1000))

	for _, sp := range scalingPayloads {
		start := time.Now()
		out := r.Text(sp.payload)
		d := time.Since(start)
		if d >= 100*time.Millisecond {
			t.Fatalf("Text() on 60 KiB %s took %v (expected < 100ms)", sp.name, d)
		}
		for _, leak := range sp.leaks {
			if strings.Contains(out, leak) {
				t.Fatalf("Text() on %s leaked %q in %q", sp.name, leak, out)
			}
		}
	}
}
