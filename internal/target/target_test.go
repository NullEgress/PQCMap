package target

import (
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestParseErgonomicsAndCanonicalOrdering(t *testing.T) {
	specs, err := Parse([]string{
		"example.com",
		"tls://api.example.com:8443@vhost.example.com",
		"ssh://[2001:db8::1]:2222",
		"example.com:443",
		"# comment line",
		"   ",
	}, Options{Ports: []int{443, 22}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(specs) != 4 {
		t.Fatalf("expected 4 deduplicated specs, got %d: %+v", len(specs), specs)
	}
	// Deterministic sorted order.
	for i := 1; i < len(specs); i++ {
		if specs[i-1].EndpointKey() > specs[i].EndpointKey() {
			t.Fatalf("specs not sorted: %s > %s", specs[i-1].EndpointKey(), specs[i].EndpointKey())
		}
	}
	if specs[3].SNI != "vhost.example.com" {
		t.Fatalf("expected SNI override preserved, got %+v", specs[3])
	}
}

func TestParseCIDRExclusionAndMaxTargets(t *testing.T) {
	// /30 yields 2 usable hosts (.1, .2) x 1 port = 2 targets.
	specs, err := Parse([]string{"10.0.0.0/30"}, Options{
		Ports:      []int{443},
		Exclude:    []string{"10.0.0.1"},
		MaxTargets: 2,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(specs) != 1 || specs[0].Host != "10.0.0.2" {
		t.Fatalf("expected only 10.0.0.2 after exclusion, got %+v", specs)
	}

	// Exceeding max-targets must fail closed.
	if _, err := Parse([]string{"10.0.0.0/29"}, Options{Ports: []int{443, 22}, MaxTargets: 5}); err == nil {
		t.Fatalf("expected max-targets error, got nil")
	}

	// Huge CIDR (/0) must fail closed immediately without looping.
	if _, err := Parse([]string{"0.0.0.0/0"}, Options{Ports: []int{443}, MaxTargets: 4096}); err == nil {
		t.Fatalf("expected huge CIDR rejection, got nil")
	}

	// IPv4-mapped IPv6 CIDRs must NOT panic and must normalize cleanly (C-02).
	specs4in6, err := Parse([]string{"::ffff:10.0.0.0/126"}, Options{Ports: []int{443}, Exclude: []string{"::ffff:10.0.0.1"}})
	if err != nil {
		t.Fatalf("unexpected error for ::ffff:10.0.0.0/126: %v", err)
	}
	if len(specs4in6) != 1 || specs4in6[0].Host != "10.0.0.2" {
		t.Fatalf("expected only 10.0.0.2 for excluded 4-in-6 CIDR, got %+v", specs4in6)
	}
	if _, err := Parse([]string{"::ffff:127.0.0.1/128"}, Options{Ports: []int{443}}); err != nil {
		t.Fatalf("unexpected error for ::ffff:127.0.0.1/128: %v", err)
	}

	// Fully excluded /8 must short-circuit immediately without iterating 16.7M IPs (C-05).
	exclAll, err := Parse([]string{"10.0.0.0/8"}, Options{Ports: []int{443}, Exclude: []string{"10.0.0.0/8"}, MaxTargets: 10})
	if err != nil || len(exclAll) != 0 {
		t.Fatalf("expected instant empty result for fully excluded /8, got len=%d err=%v", len(exclAll), err)
	}
	// Negative MaxTargets must fail closed.
	if _, err := Parse([]string{"127.0.0.1:443"}, Options{MaxTargets: -1}); err == nil {
		t.Fatal("expected error for negative MaxTargets")
	}
	// Auto vs explicit scheme deduplication (C-04).
	dedup, err := Parse([]string{"127.0.0.1:443", "tls://127.0.0.1:443"}, Options{})
	if err != nil || len(dedup) != 1 || dedup[0].Scheme != "tls" {
		t.Fatalf("expected single upgraded tls spec, got %+v err=%v", dedup, err)
	}
}

func TestParseAdversarialInputs(t *testing.T) {
	bad := []string{
		"example.com\r\nX-Injected: 1",
		"example.com\x00:443",
		"http://example.com:443",
		"tls://example.com:443/path",
		"tls://example.com:443?q=1",
		"example.com:0",
		"example.com:99999",
		"example.com@127.0.0.1",
		"example.com@",
		"ssh://127.0.0.1:22@foo.example",
		"0177.0.0.1:443",
		"2130706433:443",
		"127.1:443",
		"0x7f000001:443",
		"0x7f.0x0.0x0.0x1",
		"127.0.0.0x1",
		"0177.0.0.0x1",
		"127.0x1",
		"0x7f.0x1",
		"0xa9.0xfe.0xa9.0xfe",
		"0X7F.0X0.0X0.0X1:443",
		"foo.0x1:443",
		"foo.123:443",
		"-badhost.example.com",
		"[::1",
		"[fe80::1%eth0]:443",
	}
	for _, inp := range bad {
		if _, err := Parse([]string{inp}, Options{}); err == nil {
			t.Errorf("expected error for adversarial target %q, got nil", inp)
		}
	}

	// C2-03: non-canonical numeric/hex hostnames must also be rejected in CompileExclusions.
	badExcludes := []string{
		"0x7f.0x0.0x0.0x1",
		"127.0.0.0x1",
		"0177.0.0.0x1",
		"127.0x1",
		"0x7f.0x1",
		"0xa9.0xfe.0xa9.0xfe",
		"fe80::1%eth0",
		"::1%lo",
	}
	for _, inp := range badExcludes {
		if _, err := CompileExclusions([]string{inp}); err == nil {
			t.Errorf("expected CompileExclusions error for %q, got nil", inp)
		}
	}

	// Legitimate hostnames with hex/numeric non-final labels remain allowed.
	for _, okHost := range []string{"0x1.example.com", "127.example.com", "localhost", "pqc-cnsa2"} {
		if _, err := Parse([]string{okHost + ":443"}, Options{}); err != nil {
			t.Errorf("expected valid hostname %q accepted by Parse, got %v", okHost, err)
		}
		if _, err := CompileExclusions([]string{okHost}); err != nil {
			t.Errorf("expected valid hostname %q accepted by CompileExclusions, got %v", okHost, err)
		}
	}

	// C2-02: MatchesAddr must normalize IPv4-mapped IPv6 and strip zones before prefix matching.
	excl, err := CompileExclusions([]string{"fe80::/10", "127.0.0.0/8"})
	if err != nil {
		t.Fatalf("CompileExclusions failed: %v", err)
	}
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"fe80::1%eth0", true},
		{"fe80::1", true},
		{"::ffff:127.0.0.1", true},
		{"::ffff:127.0.0.1%eth0", true},
		{"127.0.0.1", true},
		{"2001:db8::1%eth0", false},
	} {
		addr, perr := netip.ParseAddr(tc.raw)
		if perr != nil {
			t.Fatalf("ParseAddr(%q): %v", tc.raw, perr)
		}
		if got := excl.MatchesAddr(addr); got != tc.want {
			t.Errorf("MatchesAddr(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}

	// R8C-P2-03: Broad IPv6 exclusions (::/0, ::/64, ::ffff:0:0/95) must match 4-in-6
	// addresses (with or without zones) without falsely excluding pure IPv4 addresses.
	for _, cidr := range []string{"::/0", "::/64", "::ffff:0:0/95"} {
		ex6, cerr := CompileExclusions([]string{cidr})
		if cerr != nil {
			t.Fatalf("CompileExclusions(%q) failed: %v", cidr, cerr)
		}
		for _, mapped := range []string{"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:10.0.0.1%eth0"} {
			if !ex6.MatchesAddr(netip.MustParseAddr(mapped)) {
				t.Errorf("CompileExclusions(%q).MatchesAddr(%q) = false, want true", cidr, mapped)
			}
		}
		if !ex6.MatchesHost("::ffff:127.0.0.1") {
			t.Errorf("CompileExclusions(%q).MatchesHost(::ffff:127.0.0.1) = false, want true", cidr)
		}
		for _, pureV4 := range []string{"10.0.0.1", "127.0.0.1"} {
			if ex6.MatchesAddr(netip.MustParseAddr(pureV4)) {
				t.Errorf("CompileExclusions(%q).MatchesAddr(%q) = true, pure IPv4 must not be excluded", cidr, pureV4)
			}
			if ex6.MatchesHost(pureV4) {
				t.Errorf("CompileExclusions(%q).MatchesHost(%q) = true, pure IPv4 must not be excluded", cidr, pureV4)
			}
		}
	}

	if _, err := ParsePorts("443,abc"); err == nil {
		t.Error("expected error for invalid port string")
	}
	lines, err := ReadLines(strings.NewReader("# hdr\n10.0.0.1\n\n10.0.0.2\n"))
	if err != nil || len(lines) != 2 {
		t.Fatalf("unexpected ReadLines result: %v %v", lines, err)
	}
}

func TestReadFileHardeningRejectsSymlinkDirAndFIFO(t *testing.T) {
	dir := t.TempDir()
	regPath := filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(regPath, []byte("# comment\nexample.com:443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lines, err := ReadFile(regPath)
	if err != nil || len(lines) != 1 || lines[0] != "example.com:443" {
		t.Fatalf("expected valid regular targets file accepted, got lines=%v err=%v", lines, err)
	}

	linkPath := filepath.Join(dir, "targets-link.txt")
	if err := os.Symlink(regPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(linkPath); err == nil {
		t.Fatal("expected symlink targets file rejected")
	}
	if _, err := ReadFile(dir); err == nil {
		t.Fatal("expected directory targets path rejected")
	}

	// R8C-P1-01: Ancestor symlinks, link/.., and trailing slash must be rejected; physical real/.. accepted.
	victimSub := filepath.Join(dir, "victim", "sub")
	if err := os.MkdirAll(victimSub, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "victim", "targets.txt"), []byte("10.0.0.1:443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(victimSub, "targets.txt"), []byte("10.0.0.2:443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	workDir := filepath.Join(dir, "work")
	if err := os.MkdirAll(filepath.Join(workDir, "real"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "sibling.txt"), []byte("sibling.example:443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "victim"), filepath.Join(workDir, "link")); err != nil {
		t.Fatal(err)
	}
	sep := string(os.PathSeparator)
	for _, bad := range []string{
		regPath + sep,
		workDir + sep + "link" + sep + "targets.txt",
		workDir + sep + "link" + sep + "sub" + sep + "targets.txt",
		workDir + sep + "link" + sep + ".." + sep + "sibling.txt",
	} {
		if _, err := ReadFile(bad); err == nil {
			t.Fatalf("expected ReadFile(%q) rejected, got nil", bad)
		}
	}
	sibLines, err := ReadFile(workDir + sep + "real" + sep + ".." + sep + "sibling.txt")
	if err != nil || len(sibLines) != 1 || sibLines[0] != "sibling.example:443" {
		t.Fatalf("expected physical work/real/../sibling.txt accepted, got lines=%v err=%v", sibLines, err)
	}

	if runtime.GOOS != "windows" {
		fifoPath := filepath.Join(dir, "targets.fifo")
		if out, merr := exec.Command("mkfifo", fifoPath).CombinedOutput(); merr != nil {
			t.Fatalf("mkfifo failed: %v (%s)", merr, string(out))
		}
		type readRes struct {
			err     error
			elapsed time.Duration
		}
		resCh := make(chan readRes, 1)
		go func() {
			start := time.Now()
			_, rerr := ReadFile(fifoPath)
			resCh <- readRes{err: rerr, elapsed: time.Since(start)}
		}()
		select {
		case res := <-resCh:
			if res.err == nil {
				t.Fatal("expected FIFO targets file rejected")
			}
			if res.elapsed >= 500*time.Millisecond {
				t.Fatalf("expected FIFO rejection in <500ms, took %v", res.elapsed)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("ReadFile blocked on FIFO (>=500ms)")
		}
	}
}

func TestParseRedundantSNIDedup(t *testing.T) {
	// R3-C-04: host:443@host + tls://host:443 must normalize redundant SNI before byTuple dedup.
	for _, inputs := range [][]string{
		{"example.com:443@example.com", "tls://example.com:443"},
		{"tls://example.com:443", "EXAMPLE.COM.:443@example.com."},
		{"tls://example.com:443@example.com", "tls://example.com:443"},
	} {
		specs, err := Parse(inputs, Options{})
		if err != nil {
			t.Fatalf("Parse(%v) unexpected error: %v", inputs, err)
		}
		if len(specs) != 1 {
			t.Fatalf("Parse(%v) expected 1 deduplicated spec, got %d: %+v", inputs, len(specs), specs)
		}
		if specs[0].Scheme != "tls" || specs[0].Host != "example.com" || specs[0].Port != 443 || specs[0].SNI != "" {
			t.Fatalf("Parse(%v) unexpected spec: %+v", inputs, specs[0])
		}
	}

	// Non-redundant SNI override remains distinct from bare host target.
	distinct, err := Parse([]string{"example.com:443@vhost.example.com", "tls://example.com:443"}, Options{})
	if err != nil || len(distinct) != 2 {
		t.Fatalf("expected 2 distinct specs for non-redundant SNI, got %+v err=%v", distinct, err)
	}

	// Direct EndpointKey normalization for mixed-case / trailing-dot redundant SNI.
	if got := (Spec{Scheme: "tls", Host: "Example.COM.", Port: 443, SNI: "example.com"}).EndpointKey(); got != "tls://Example.COM.:443" {
		t.Fatalf("expected redundant SNI omitted from EndpointKey, got %q", got)
	}
}
func TestV020ExplicitURISchemesAndDefaultPorts(t *testing.T) {
	tests := []struct {
		input    string
		wantScheme string
		wantPort   int
		wantTransport string
	}{
		{"tls://example.com", "tls", 443, "tcp"},
		{"ssh://example.com", "ssh", 22, "tcp"},
		{"quic://example.com", "quic", 443, "udp"},
		{"h3://example.com", "h3", 443, "udp"},
		{"smtp://example.com", "smtp", 25, "tcp"},
		{"imap://example.com", "imap", 143, "tcp"},
		{"ldap://example.com", "ldap", 389, "tcp"},
		{"postgres://example.com", "postgres", 5432, "tcp"},
		{"postgresql://example.com", "postgres", 5432, "tcp"},
		// Uppercase schemes should be normalized.
		{"POSTGRESQL://example.com", "postgres", 5432, "tcp"},
		{"QUIC://example.com", "quic", 443, "udp"},
		// Bracketed IPv6 literals.
		{"quic://[::1]:443", "quic", 443, "udp"},
		{"ssh://[2001:db8::1]:22", "ssh", 22, "tcp"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			specs, err := Parse([]string{tt.input}, Options{})
			if err != nil {
				t.Fatalf("Parse(%q) unexpected error: %v", tt.input, err)
			}
			if len(specs) != 1 {
				t.Fatalf("Parse(%q) expected 1 spec, got %d: %+v", tt.input, len(specs), specs)
			}
			s := specs[0]
			if s.Scheme != tt.wantScheme {
				t.Errorf("Scheme = %q; want %q", s.Scheme, tt.wantScheme)
			}
			if s.Port != tt.wantPort {
				t.Errorf("Port = %d; want %d", s.Port, tt.wantPort)
			}
			if s.Transport() != tt.wantTransport {
				t.Errorf("Transport() = %q; want %q", s.Transport(), tt.wantTransport)
			}
		})
	}
}

func TestV020SNIOverrides(t *testing.T) {
	// SNI overrides accepted on all non-SSH schemes.
	acceptedSchemes := []string{"", "tls", "quic", "h3", "smtp", "imap", "ldap", "postgres", "postgresql"}
	for _, scheme := range acceptedSchemes {
		var input string
		if scheme == "" {
			input = "example.com:443@override.example.com"
		} else {
			input = scheme + "://example.com:443@override.example.com"
		}
		t.Run(scheme+"_sni_accepted", func(t *testing.T) {
			specs, err := Parse([]string{input}, Options{})
			if err != nil {
				t.Fatalf("Parse(%q) unexpected error: %v", input, err)
			}
			if len(specs) != 1 {
				t.Fatalf("expected 1 spec, got %d: %+v", len(specs), specs)
			}
			if specs[0].SNI != "override.example.com" {
				t.Errorf("SNI = %q; want %q", specs[0].SNI, "override.example.com")
			}
		})
	}

	// SNI on ssh:// must be rejected.
	_, err := Parse([]string{"ssh://example.com:22@override.example.com"}, Options{})
	if err == nil {
		t.Fatal("expected error for SNI on ssh://, got nil")
	}

	// Redundant SNI equal to host normalizes to empty SNI.
	redundantTests := []string{
		"tls://example.com:443@example.com",
		"tls://example.com:443@example.com.",
		"example.com:443@example.com",
		"QUIC://EXAMPLE.COM:443@Example.Com",
	}
	for _, input := range redundantTests {
		t.Run("redundant_sni_"+input, func(t *testing.T) {
			specs, err := Parse([]string{input}, Options{})
			if err != nil {
				t.Fatalf("Parse(%q) unexpected error: %v", input, err)
			}
			if len(specs) != 1 {
				t.Fatalf("expected 1 spec, got %d: %+v", len(specs), specs)
			}
			if specs[0].SNI != "" {
				t.Errorf("SNI = %q; want empty", specs[0].SNI)
			}
		})
	}
}

func TestV020SEC11CrossTransportDeduplication(t *testing.T) {
	// tls://example.com:443 and quic://example.com:443 MUST coexist (2 specs).
	t.Run("tls_quic_coexist", func(t *testing.T) {
		specs, err := Parse([]string{"tls://example.com:443", "quic://example.com:443"}, Options{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(specs) != 2 {
			t.Fatalf("expected 2 specs, got %d: %+v", len(specs), specs)
		}
	})

	// bare example.com:443 (auto tcp) and quic://example.com:443 (udp) MUST coexist (2 specs).
	t.Run("auto_tcp_quic_coexist", func(t *testing.T) {
		specs, err := Parse([]string{"example.com:443", "quic://example.com:443"}, Options{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(specs) != 2 {
			t.Fatalf("expected 2 specs, got %d: %+v", len(specs), specs)
		}
	})

	// h3://example.com:443 and quic://example.com:443 MUST coexist (2 specs).
	t.Run("h3_quic_coexist", func(t *testing.T) {
		specs, err := Parse([]string{"h3://example.com:443", "quic://example.com:443"}, Options{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(specs) != 2 {
			t.Fatalf("expected 2 specs, got %d: %+v", len(specs), specs)
		}
	})

	// duplicate quic://example.com and quic://example.com:443 deduped to 1 spec.
	t.Run("quic_dedup", func(t *testing.T) {
		specs, err := Parse([]string{"quic://example.com", "quic://example.com:443"}, Options{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(specs) != 1 {
			t.Fatalf("expected 1 spec, got %d: %+v", len(specs), specs)
		}
	})

	// postgres://db.example and postgresql://db.example:5432 deduped to 1 spec with Scheme == "postgres".
	t.Run("postgres_postgresql_dedup", func(t *testing.T) {
		specs, err := Parse([]string{"postgres://db.example", "postgresql://db.example:5432"}, Options{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(specs) != 1 {
			t.Fatalf("expected 1 spec, got %d: %+v", len(specs), specs)
		}
		if specs[0].Scheme != "postgres" {
			t.Errorf("Scheme = %q; want postgres", specs[0].Scheme)
		}
	})

	// auto + explicit TCP scheme on same host:port (e.g. mail.example:25 + smtp://mail.example) upgrades auto to explicit smtp (1 spec).
	t.Run("auto_smtp_upgrade", func(t *testing.T) {
		specs, err := Parse([]string{"mail.example:25", "smtp://mail.example"}, Options{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(specs) != 1 {
			t.Fatalf("expected 1 spec, got %d: %+v", len(specs), specs)
		}
		if specs[0].Scheme != "smtp" {
			t.Errorf("Scheme = %q; want smtp", specs[0].Scheme)
		}
	})
}

func TestV020AdversarialRejections(t *testing.T) {
	// Unsupported schemes still rejected.
	unsupportedSchemes := []string{"http://example.com", "ftps://example.com", "ldaps://example.com", "smtps://example.com"}
	for _, input := range unsupportedSchemes {
		t.Run("unsupported_scheme_"+input, func(t *testing.T) {
			_, err := Parse([]string{input}, Options{})
			if err == nil {
				t.Fatalf("expected error for unsupported scheme %q, got nil", input)
			}
		})
	}

	// Path/query/fragment/control chars rejected on new schemes.
	badInputs := []string{
		"quic://host/path",
		"smtp://host?x=1",
		"ldap://host\r\nX-Injected: 1",
		"ldap://host\x00",
		"tls://host#frag",
		"ssh://host?q=1",
		"postgres://host/path",
	}
	for _, input := range badInputs {
		t.Run("bad_input_"+input, func(t *testing.T) {
			_, err := Parse([]string{input}, Options{})
			if err == nil {
				t.Fatalf("expected error for bad input %q, got nil", input)
			}
		})
	}
}
