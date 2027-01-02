package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/NullEgress/PQCMap/internal/scanner"
	"github.com/NullEgress/PQCMap/internal/schema"
)

func TestEffectiveVersionFrom(t *testing.T) {
	makeBI := func(v string) func() (*debug.BuildInfo, bool) {
		return func() (*debug.BuildInfo, bool) {
			return &debug.BuildInfo{Main: debug.Module{Version: v}}, true
		}
	}
	tests := []struct {
		name     string
		base     string
		readInfo func() (*debug.BuildInfo, bool)
		want     string
	}{
		{"nil_readInfo_returns_base", "9.8.7", nil, "9.8.7"},
		{"nil_readInfo_empty_base_returns_dev", "", nil, "dev"},
		{"go_install_exact_semver", "9.8.7", makeBI("v9.8.7"), "9.8.7"},
		{"go_install_rc1_overrides_base_prefix", "9.8.7", makeBI("v9.8.7-rc1"), "9.8.7-rc1"},
		{"go_install_from_dev_base", "dev", makeBI("v9.8.7"), "9.8.7"},
		{"devel_preserves_ldflags_base", "9.8.7-custom", makeBI("(devel)"), "9.8.7-custom"},
		{"empty_main_version_preserves_base", "9.8.7", makeBI(""), "9.8.7"},
		{"false_readInfo_preserves_base", "9.8.7", func() (*debug.BuildInfo, bool) { return nil, false }, "9.8.7"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := effectiveVersionFrom(tc.base, tc.readInfo); got != tc.want {
				t.Fatalf("effectiveVersionFrom(%q) = %q, want %q", tc.base, got, tc.want)
			}
		})
	}
}

func TestShouldFailGateNISTModes(t *testing.T) {
	tests := []struct {
		name string
		mode string
		sum  scanner.Summary
		want bool
	}{
		{"deprecated_triggers_on_deprecated", "NIST_DEPRECATED", scanner.Summary{NISTDeprecated: 1}, true},
		{"deprecated_triggers_on_disallowed", "NIST_DEPRECATED", scanner.Summary{NISTDisallowed: 1}, true},
		{"deprecated_triggers_on_errors", "NIST_DEPRECATED", scanner.Summary{Errors: 1}, true},
		{"deprecated_clean_passes", "NIST_DEPRECATED", scanner.Summary{Total: 2, CNSA2Ready: 2}, false},
		{"disallowed_ignores_deprecated_only", "NIST_DISALLOWED", scanner.Summary{NISTDeprecated: 3}, false},
		{"disallowed_triggers_on_disallowed", "NIST_DISALLOWED", scanner.Summary{NISTDisallowed: 1}, true},
		{"disallowed_triggers_on_errors", "NIST_DISALLOWED", scanner.Summary{Errors: 1}, true},
		{"off_never_fails", "OFF", scanner.Summary{NISTDisallowed: 5, Errors: 2}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldFailGate(tc.mode, tc.sum); got != tc.want {
				t.Fatalf("shouldFailGate(%q, %+v) = %v, want %v", tc.mode, tc.sum, got, tc.want)
			}
		})
	}
}

func TestScanCLINISTValidationErrors(t *testing.T) {
	tmpDir := t.TempDir()
	badPolicy := filepath.Join(tmpDir, "bad_policy.json")
	if err := os.WriteFile(badPolicy, []byte(`{"schema_version":"wrong"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"malformed_as_of", []string{"scan", "--as-of", "2028/01/01", "example.com"}, "invalid --as-of"},
		{"impossible_as_of", []string{"scan", "--as-of", "2028-02-30", "example.com"}, "invalid --as-of"},
		{"bad_nist_policy", []string{"scan", "--nist-policy", badPolicy, "example.com"}, "loading --nist-policy"},
		{"fail_on_deprecated_requires_probe_pqc", []string{"scan", "--fail-on", "NIST_DEPRECATED", "example.com"}, "requires --probe-pqc"},
		{"fail_on_disallowed_requires_probe_pqc", []string{"scan", "--fail-on", "NIST_DISALLOWED", "example.com"}, "requires --probe-pqc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := runCLI(tc.args, &stdout, &stderr); code != 1 {
				t.Fatalf("exit=%d, want 1 (stderr=%q)", code, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.wantErr) {
				t.Fatalf("stderr=%q, want substring %q", stderr.String(), tc.wantErr)
			}
		})
	}
	if runtime.GOOS != "windows" {
		linkPath := filepath.Join(tmpDir, "policy_link.json")
		if err := os.Symlink(badPolicy, linkPath); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		if code := runCLI([]string{"scan", "--nist-policy", linkPath, "example.com"}, &stdout, &stderr); code != 1 {
			t.Fatalf("symlink policy exit=%d, want 1", code)
		}
	}
}

func TestScanCLIEndToEndNISTGatesAndRedactNoPathLeak(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(101),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	tmpDir := t.TempDir()
	caFile := filepath.Join(tmpDir, "ca.pem")
	if err := os.WriteFile(caFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	policyFile := filepath.Join(tmpDir, "secret-local-nist-policy-name.json")
	policyJSON := `{
		"schema_version": "pqcmap.nist-policy.v1",
		"policy_source": "custom_override",
		"effective_publication": "2026-12-31",
		"cutoffs": {
			"ecc_sub384": {"deprecated_after": "2026-12-31", "disallow_after": "2027-12-31"},
			"classical_transitional": {"deprecated_after": "2028-12-31", "disallow_after": "2032-12-31"}
		},
		"hybrid_exception": {
			"enabled": true,
			"standards": ["SP 800-56C", "SP 800-135", "RFC 10042"],
			"tls_curves": ["X25519MLKEM768", "SecP256r1MLKEM768"],
			"ssh_kex": ["mlkem768x25519-sha256", "mlkem768nistp256-sha256"]
		}
	}`
	if err := os.WriteFile(policyFile, []byte(policyJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tlsCfg := &tls.Config{
		Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				sc := tls.Server(conn, tlsCfg)
				_ = sc.SetDeadline(time.Now().Add(2 * time.Second))
				_ = sc.Handshake()
			}(c)
		}
	}()

	targetURL := fmt.Sprintf("tls://%s", ln.Addr().String())

	// 1) As of 2027-06-01: X25519MLKEM768 is acceptable_hybrid, P-256 cert is deprecated (not disallowed).
	var out1, err1 bytes.Buffer
	code := runScan([]string{
		"--probe-pqc", "--as-of", "2027-06-01", "--fail-on", "NIST_DEPRECATED",
		"--ca-bundle", caFile, "--format", "ndjson", targetURL,
	}, &out1, &err1)
	if code != 2 {
		t.Fatalf("2027-06-01 NIST_DEPRECATED exit=%d, want 2 (stderr=%s)", code, err1.String())
	}

	var out2, err2 bytes.Buffer
	code = runScan([]string{
		"--probe-pqc", "--as-of", "2027-06-01", "--fail-on", "NIST_DISALLOWED",
		"--ca-bundle", caFile, "--format", "ndjson", targetURL,
	}, &out2, &err2)
	if code != 0 {
		t.Fatalf("2027-06-01 NIST_DISALLOWED exit=%d, want 0 (stderr=%s)", code, err2.String())
	}

	// 2) As of 2028-01-01: P-256 cert flips to disallowed -> exit 2!
	var out3, err3 bytes.Buffer
	code = runScan([]string{
		"--probe-pqc", "--as-of", "2028-01-01", "--fail-on", "NIST_DISALLOWED",
		"--ca-bundle", caFile, "--format", "ndjson", targetURL,
	}, &out3, &err3)
	if code != 2 {
		t.Fatalf("2028-01-01 NIST_DISALLOWED exit=%d, want 2 (stderr=%s)", code, err3.String())
	}

	// 3) --redact with --nist-policy: emits policy_source="custom_override" and never leaks local path.
	outFile := filepath.Join(tmpDir, "redacted.ndjson")
	var out4, err4 bytes.Buffer
	code = runScan([]string{
		"--probe-pqc", "--as-of", "2027-06-01", "--nist-policy", policyFile,
		"--ca-bundle", caFile, "--redact", "-o", outFile, targetURL,
	}, &out4, &err4)
	if code != 0 {
		t.Fatalf("redacted scan exit=%d, want 0 (stderr=%s)", code, err4.String())
	}
	rawBytes, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	rawStr := string(rawBytes)
	if strings.Contains(rawStr, "secret-local-nist-policy-name") || strings.Contains(rawStr, tmpDir) {
		t.Fatalf("redacted NDJSON leaked local --nist-policy path: %s", rawStr)
	}
	var rec schema.ScanRecord
	if err := json.Unmarshal(bytes.TrimSpace(rawBytes), &rec); err != nil {
		t.Fatalf("unmarshal redacted record: %v", err)
	}
	if rec.Grading.NISTTransition == nil {
		t.Fatal("expected NISTTransition populated")
	}
	nt := rec.Grading.NISTTransition
	if nt.PolicySource != "custom_override" || nt.KEXStatus != "acceptable_hybrid" ||
		!nt.HybridExceptionApplied || nt.AuthStatus != "deprecated" ||
		nt.OverallStatus != "deprecated" || nt.EarliestDisallowAfter != "2027-12-31" {
		t.Fatalf("unexpected NISTTransition: %+v", nt)
	}
}

func TestBuildTableRowIncludesNISTDeprecatedNote(t *testing.T) {
	rec := &schema.ScanRecord{
		EndpointKey:    "tls://example.com:443",
		Pass1Classical: schema.Pass1Result{Status: "ok"},
		Grading: schema.GradingResult{
			PQCReadiness: "PARTIAL_KEX_ONLY",
			NISTTransition: &schema.NISTTransitionResult{
				OverallStatus:         "deprecated",
				EarliestDisallowAfter: "2027-12-31",
			},
		},
	}
	row := buildTableRow(rec)
	if !strings.Contains(row.note, "nist=deprecated (disallow_after=2027-12-31)") {
		t.Fatalf("expected nist=deprecated note, got %q", row.note)
	}
}
