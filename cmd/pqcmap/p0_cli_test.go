package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/NullEgress/PQCMap/internal/redact"
	"github.com/NullEgress/PQCMap/internal/schema"
	"github.com/NullEgress/PQCMap/internal/target"
)

func p0CLIStartTLSServer(t *testing.T, dnsNames []string) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		DNSNames:              dnsNames,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{certDER},
			PrivateKey:  priv,
		}},
		MinVersion: tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestP0CLIRedactAndDurationFlagValidation(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{
			name: "redact_and_include_pem_mutually_exclusive",
			args: []string{"scan", "--redact", "--include-pem", "tls://127.0.0.1:1"},
		},
		{
			name: "redact_key_without_redact_flag",
			args: []string{"scan", "--redact-key", "secret", "tls://127.0.0.1:1"},
		},
		{
			name: "redact_key_empty_without_redact_flag",
			args: []string{"scan", "--redact-key=", "tls://127.0.0.1:1"},
		},
		{
			name: "redact_key_file_without_redact_flag",
			args: []string{"scan", "--redact-key-file", "/tmp/x", "tls://127.0.0.1:1"},
		},
		{
			name: "redact_key_and_key_file_mutually_exclusive",
			args: []string{"scan", "--redact", "--redact-key", "a", "--redact-key-file", "/tmp/x", "tls://127.0.0.1:1"},
		},
		{
			name: "negative_target_timeout",
			args: []string{"scan", "--target-timeout", "-1s", "tls://127.0.0.1:1"},
		},
		{
			name: "negative_verify_cooldown",
			args: []string{"scan", "--verify-cooldown", "-10ms", "tls://127.0.0.1:1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout := &bytes.Buffer{}
			stderr := &bytes.Buffer{}
			got := runCLI(tt.args, stdout, stderr)
			if got != 1 {
				t.Errorf("runCLI(%v) = %d, want 1; stderr=%q", tt.args, got, stderr.String())
			}
		})
	}
}

func TestP0CLIRedactKeyFileMatchesHMACContract(t *testing.T) {
	addr := p0CLIStartTLSServer(t, []string{"secret.corp.internal"})

	const keyContent = "shared-test-key-01"
	expRedactor, err := redact.New(keyContent)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "redact.key")
	if err := os.WriteFile(keyFile, []byte(keyContent+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	exitCode := runCLI([]string{
		"scan", "--redact", "--redact-key-file", keyFile,
		"--scan-id", "prod-scan-42",
		"--rate", "0", "--timeout-min", "200ms", "--timeout", "2s",
		"tls://" + addr,
	}, stdout, stderr)
	if exitCode != 0 {
		t.Fatalf("runCLI() = %d, want 0; stderr=%q", exitCode, stderr.String())
	}

	var rec schema.ScanRecord
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &rec); err != nil {
		t.Fatalf("failed to parse NDJSON: %v; output=%q", err, stdout.String())
	}
	if !rec.Redacted {
		t.Error("expected Redacted==true")
	}
	// Cross-check independently against the Go/Python shared HMAC-SHA256 contract:
	// MAC(key, domain || 0x00 || data) for ipv4, host, and token sentinels.
	indMAC := func(domain, data string) []byte {
		h := hmac.New(sha256.New, []byte(keyContent))
		h.Write([]byte(domain))
		h.Write([]byte{0x00})
		h.Write([]byte(data))
		return h.Sum(nil)
	}
	v4d := indMAC("ipv4", "127.0.0.1")
	wantIP := fmt.Sprintf("198.%d.%d.%d", 18+int(v4d[0]&1), int(v4d[1]), 1+int(v4d[2]%254))
	tokPayload := hex.EncodeToString(indMAC("tok", "prod-scan-42")[:4])
	tokTag := hex.EncodeToString(indMAC("sentinel-tok", tokPayload)[:2])
	wantScanID := "redacted-" + tokPayload + tokTag
	hostPayload := hex.EncodeToString(indMAC("host", "secret.corp.internal")[:5])
	hostTag := hex.EncodeToString(indMAC("sentinel-host", hostPayload)[:2])
	wantSAN := "host-" + hostPayload + hostTag + ".redacted.local"

	if rec.Target.Host != wantIP || rec.Target.Host != expRedactor.Host("127.0.0.1") {
		t.Errorf("Target.Host = %q, want %q", rec.Target.Host, wantIP)
	}
	if rec.ScanID != wantScanID || rec.ScanID != expRedactor.Token("prod-scan-42") {
		t.Errorf("ScanID = %q, want %q", rec.ScanID, wantScanID)
	}
	if len(rec.Certificates) == 0 || len(rec.Certificates[0].SANs) == 0 || rec.Certificates[0].SANs[0] != wantSAN {
		t.Errorf("expected redacted SAN %q, got %+v", wantSAN, rec.Certificates)
	}
	if !strings.Contains(stderr.String(), "scan_id="+wantScanID) {
		t.Errorf("expected redacted scan_id on stderr, got %q", stderr.String())
	}

	combined := stdout.String() + stderr.String()
	if strings.Contains(combined, "secret.corp.internal") {
		t.Errorf("stdout/stderr leaked 'secret.corp.internal': %s", combined)
	}
	if strings.Contains(combined, "prod-scan-42") {
		t.Errorf("stdout/stderr leaked 'prod-scan-42': %s", combined)
	}
	if len(rec.Certificates) > 0 && rec.Certificates[0].PEM != "" {
		t.Errorf("Certificates[0].PEM = %q, want empty", rec.Certificates[0].PEM)
	}
}

func TestP0CLISanitizeBiDiAndControlCharsInTableAndStderr(t *testing.T) {
	badInputs := []string{
		"\u202E", // RLO
		"\u202D", // LRO
		"\u202C", // PDF
		"\u202A", // LRE
		"\u202B", // RLE
		"\u2066", // LRI
		"\u2067", // RLI
		"\u2068", // FSI
		"\u2069", // PDI
		"\uFEFF", // BOM
		"\u200D", // ZWJ
		"\u200C", // ZWNJ
		"\u2028", // Line Separator
		"\u2029", // Paragraph Separator
		"\x1B",   // ESC
		"\x00",   // C0 NUL
		"\u0080", // C1 PAD
		"\u009B", // C1 CSI
		"\xff",   // invalid UTF-8
		"\ufffd", // literal RuneError
	}
	for _, ch := range badInputs {
		if cleaned := sanitizeTerminalCell(ch); cleaned != "" {
			t.Errorf("sanitizeTerminalCell(%q) = %q, want empty", ch, cleaned)
		}
	}
	if got := sanitizeTerminalCell("safe\u202Eevil\uFEFF\u2028next"); got != "safeevil next" {
		t.Errorf("sanitizeTerminalCell mixed = %q, want %q", got, "safeevil next")
	}

	// Verify --format table strips BiDi RLO from untrusted record fields.
	tc := &tableCollector{}
	hostileRec := schema.ScanRecord{
		EndpointKey: "tls://host\u202Egpj.exe:443",
		Target:      schema.TargetInfo{Protocol: schema.ProtocolTLS, Host: "host.example", Port: 443},
		Pass1Classical: schema.Pass1Result{
			Status: "connect_error",
			Error:  "dial failed \u202E\uFEFF\x1b[31mboom",
		},
		Grading: schema.GradingResult{PQCReadiness: "ERROR", MiddleboxStatus: "none"},
	}
	raw, _ := json.Marshal(hostileRec)
	if _, err := tc.Write(append(raw, '\n')); err != nil {
		t.Fatal(err)
	}
	tableBuf := &bytes.Buffer{}
	if err := tc.Flush(tableBuf, false); err != nil {
		t.Fatal(err)
	}
	for _, r := range tableBuf.String() {
		if unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' || r == '\x1b' {
			t.Fatalf("table output leaked forbidden rune U+%04X: %q", r, tableBuf.String())
		}
	}

	// Verify runCLI strips BiDi RLO from --scan-id on stderr AND --format table stdout.
	addr := p0CLIStartTLSServer(t, []string{"example.com"})
	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	code := runCLI([]string{
		"scan", "--format", "table",
		"--scan-id", "audit-\u202Eevil-scan",
		"--rate", "0", "--timeout-min", "200ms", "--timeout", "2s",
		"tls://" + addr,
	}, stdout, stderr)
	if code != 0 {
		t.Fatalf("runCLI() = %d, want 0; stderr=%q", code, stderr.String())
	}
	combined := stdout.String() + stderr.String()
	for _, r := range combined {
		if unicode.Is(unicode.Cf, r) {
			t.Fatalf("stdout/stderr leaked Unicode Cf rune U+%04X: %q", r, combined)
		}
	}
	if !strings.Contains(stderr.String(), "scan_id=audit-evil-scan") {
		t.Errorf("expected sanitized scan_id on stderr, got %q", stderr.String())
	}
}

func TestP0CLITableDisplaysChainDiagnosticsAndTLSBearingProtocols(t *testing.T) {
	tc := &tableCollector{}
	recWithDiag := schema.ScanRecord{
		SchemaVersion: schema.SchemaVersion,
		ScanID:        "test-scan",
		EndpointKey:   "tls://127.0.0.1:443",
		Target: schema.TargetInfo{
			Host:     "127.0.0.1",
			Port:     443,
			Protocol: schema.ProtocolTLS,
		},
		Pass1Classical: schema.Pass1Result{
			Status: "ok",
			TLS: &schema.TLSInfo{
				Version:          "TLS 1.3",
				CurveID:          "X25519",
				ChainDiagnostics: []string{"expired", "self_signed"},
				ChainVerified:    false,
			},
		},
		Certificates: []schema.CertRecord{
			{PublicKeyAlgorithm: "ECDSA", PublicKeyBits: 256},
		},
		Grading: schema.GradingResult{
			PQCReadiness: "NONE",
		},
	}
	recJSON, err := json.Marshal(recWithDiag)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tc.Write(append(recJSON, '\n')); err != nil {
		t.Fatal(err)
	}

	buf := &bytes.Buffer{}
	if err := tc.Flush(buf, false); err != nil {
		t.Fatal(err)
	}
	output := buf.String()
	if !strings.Contains(output, "expired") || !strings.Contains(output, "self_signed") {
		t.Errorf("table output missing chain diagnostics: %q", output)
	}

	tlsProtocols := []string{
		schema.ProtocolTLS, schema.ProtocolQUIC, schema.ProtocolSMTP,
		schema.ProtocolIMAP, schema.ProtocolLDAP, schema.ProtocolPostgres,
	}
	for _, proto := range tlsProtocols {
		rec := schema.ScanRecord{
			Target: schema.TargetInfo{Protocol: proto},
			Pass1Classical: schema.Pass1Result{
				Status: "ok",
				TLS: &schema.TLSInfo{
					Version:       "TLS 1.3",
					CurveID:       "X25519",
					ChainVerified: true,
				},
			},
			Certificates: []schema.CertRecord{
				{PublicKeyAlgorithm: "ECDSA", PublicKeyBits: 256},
			},
		}
		kex := formatKEXCell(&rec)
		auth := formatAuthCell(&rec)
		if kex != "X25519 (TLS 1.3)" {
			t.Errorf("formatKEXCell(%s) = %q, want %q", proto, kex, "X25519 (TLS 1.3)")
		}
		if !strings.Contains(auth, "ECDSA-256") || !strings.Contains(auth, "verified") {
			t.Errorf("formatAuthCell(%s) = %q, want ECDSA-256 (verified)", proto, auth)
		}
	}
}

func TestP0CLIDefaultPortsRemain443And22(t *testing.T) {
	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	if code := runCLI([]string{"scan", "-h"}, stdout, stderr); code != 0 {
		t.Fatalf("expected exit 0 for 'scan -h', got %d (stderr=%q)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `(default "443,22")`) {
		t.Fatalf("expected --ports default to remain 443,22 in scan help stdout, got:\n%s", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr for 'scan -h', got:\n%s", stderr.String())
	}
	ports, err := target.ParsePorts("443,22")
	if err != nil || len(ports) != 2 || ports[0] != 443 || ports[1] != 22 {
		t.Fatalf("unexpected ParsePorts('443,22'): ports=%v err=%v", ports, err)
	}
}
func encodePEMCert(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestP0CLIRepeatableCABundleFileAndDirAndSystemRoots(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	ca1File := filepath.Join(tmpDir, "ca1.pem")
	caDir := filepath.Join(tmpDir, "cadir")
	if err := os.Mkdir(caDir, 0o750); err != nil {
		t.Fatal(err)
	}
	ca2File := filepath.Join(caDir, "ca2.crt")

	genCA := func(cn string, serial int64) (*ecdsa.PrivateKey, *x509.Certificate, []byte) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return priv, parsed, der
	}

	ca1Priv, ca1Cert, ca1DER := genCA("Test CA 1", 101)
	ca2Priv, ca2Cert, ca2DER := genCA("Test CA 2", 202)

	writePEM := func(path string, der []byte) {
		if err := os.WriteFile(path, []byte(encodePEMCert(der)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writePEM(ca1File, ca1DER)
	writePEM(ca2File, ca2DER)

	genLeaf := func(caPriv *ecdsa.PrivateKey, caCert *x509.Certificate, caDER []byte, serial int64) string {
		leafPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leafTmpl := x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: "127.0.0.1"},
			IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, &leafTmpl, caCert, &leafPriv.PublicKey, caPriv)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			Certificates: []tls.Certificate{{
				Certificate: [][]byte{leafDER, caDER},
				PrivateKey:  leafPriv,
			}},
			MinVersion: tls.VersionTLS13,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				conn, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_ = c.(*tls.Conn).Handshake()
				}(conn)
			}
		}()
		return ln.Addr().String()
	}

	addr1 := genLeaf(ca1Priv, ca1Cert, ca1DER, 1001)
	addr2 := genLeaf(ca2Priv, ca2Cert, ca2DER, 2002)

	assertScan := func(t *testing.T, args []string, expectCount int, expectVerified bool, expectDiag string) {
		t.Helper()
		stdout := &bytes.Buffer{}
		stderr := &bytes.Buffer{}
		code := runCLI(args, stdout, stderr)
		if code != 0 {
			t.Fatalf("runCLI(%v) = %d, want 0; stderr=%q", args, code, stderr.String())
		}
		lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
		if len(lines) != expectCount {
			t.Fatalf("expected %d NDJSON records, got %d: %q", expectCount, len(lines), stdout.String())
		}
		for _, line := range lines {
			var rec schema.ScanRecord
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				t.Fatalf("unmarshal: %v; output=%q", err, stdout.String())
			}
			if rec.Pass1Classical.Status != "ok" || rec.Pass1Classical.TLS == nil {
				t.Fatalf("unexpected Pass1: %+v", rec.Pass1Classical)
			}
			if rec.Pass1Classical.TLS.ChainVerified != expectVerified {
				t.Errorf("%s ChainVerified = %v, want %v (verify_error=%q diags=%v)",
					rec.EndpointKey, rec.Pass1Classical.TLS.ChainVerified, expectVerified,
					rec.Pass1Classical.TLS.VerifyError, rec.Pass1Classical.TLS.ChainDiagnostics)
			}
			if expectDiag != "" {
				diagFound := false
				for _, d := range rec.Pass1Classical.TLS.ChainDiagnostics {
					if d == expectDiag {
						diagFound = true
						break
					}
				}
				if !diagFound {
					t.Errorf("%s ChainDiagnostics missing %q, got %v", rec.EndpointKey, expectDiag, rec.Pass1Classical.TLS.ChainDiagnostics)
				}
			}
		}
	}

	// 1. Repeatable --ca-bundle (file + directory) verifies BOTH servers in a single scan.
	assertScan(t, []string{
		"scan", "--quiet", "--rate", "0", "--timeout-min", "200ms", "--timeout", "2s",
		"--ca-bundle", ca1File, "--ca-bundle", caDir,
		"tls://" + addr1, "tls://" + addr2,
	}, 2, true, "")

	// 2. Only CA1 (strict private-PKI replacement, no --system-roots) rejects addr2 with untrusted_root.
	assertScan(t, []string{
		"scan", "--quiet", "--rate", "0", "--timeout-min", "200ms", "--timeout", "2s",
		"--ca-bundle", ca1File,
		"tls://" + addr2,
	}, 1, false, "untrusted_root")

	// 3. CA1 + --system-roots merges both and verifies addr1.
	assertScan(t, []string{
		"scan", "--quiet", "--rate", "0", "--timeout-min", "200ms", "--timeout", "2s",
		"--ca-bundle", ca1File, "--system-roots",
		"tls://" + addr1,
	}, 1, true, "")

	// 4. --system-roots alone succeeds cleanly (uses default OS trust roots).
	assertScan(t, []string{
		"scan", "--quiet", "--rate", "0", "--timeout-min", "200ms", "--timeout", "2s",
		"--system-roots",
		"tls://" + addr1,
	}, 1, false, "untrusted_root")

	// 5. Invalid repeatable --ca-bundle fails closed with exit 1 before writing -o.
	symlink := filepath.Join(tmpDir, "symlink_ca.pem")
	if err := os.Symlink(ca1File, symlink); err != nil {
		t.Fatal(err)
	}
	badOutPath := filepath.Join(tmpDir, "should-not-exist.jsonl")
	invalidTests := []struct {
		name string
		args []string
	}{
		{"nonexistent_path", []string{"scan", "--ca-bundle", ca1File, "--ca-bundle", filepath.Join(tmpDir, "missing.pem"), "-o", badOutPath, "tls://" + addr1}},
		{"symlink_to_ca1", []string{"scan", "--ca-bundle", symlink, "-o", badOutPath, "tls://" + addr1}},
		{"empty_value", []string{"scan", "--ca-bundle=", "-o", badOutPath, "tls://" + addr1}},
	}
	for _, tt := range invalidTests {
		t.Run(tt.name, func(t *testing.T) {
			stdout := &bytes.Buffer{}
			stderr := &bytes.Buffer{}
			code := runCLI(tt.args, stdout, stderr)
			if code != 1 {
				t.Errorf("runCLI(%v) = %d, want 1; stderr=%q", tt.args, code, stderr.String())
			}
			if _, serr := os.Stat(badOutPath); !os.IsNotExist(serr) {
				t.Errorf("expected -o file not created on --ca-bundle error, stat err=%v", serr)
			}
		})
	}
}

func TestP0CLITableFormatsQUICInitialTelemetryAndSTARTTLSStatuses(t *testing.T) {
	t.Parallel()
	tc := &tableCollector{}

	// 1. QUIC ScanRecord
	quicRec := schema.ScanRecord{
		SchemaVersion: schema.SchemaVersion,
		ScanID:        "quic-test",
		EndpointKey:   "quic://127.0.0.1:443",
		Target: schema.TargetInfo{
			Host:     "127.0.0.1",
			Port:     443,
			Protocol: schema.ProtocolQUIC,
		},
		Pass1Classical: schema.Pass1Result{
			Status: "ok",
			TLS: &schema.TLSInfo{
				Version:          "TLS 1.3",
				CurveID:          "X25519",
				ChainDiagnostics: []string{"expired"},
				ChainVerified:    false,
			},
		},
		Pass2PQC: &schema.Pass2Result{
			QUICInitialDatagrams: 2,
			QUICInitialBytes:     2400,
			QUICRetryCount:       1,
		},
		Certificates: []schema.CertRecord{
			{PublicKeyAlgorithm: "ECDSA", PublicKeyBits: 256},
		},
		Grading: schema.GradingResult{
			PQCReadiness: "NONE",
		},
	}
	quicJSON, err := json.Marshal(quicRec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tc.Write(append(quicJSON, '\n')); err != nil {
		t.Fatal(err)
	}

	// 2. STARTTLS records
	starttlsProtocols := []struct {
		proto  string
		status string
		verified bool
	}{
		{schema.ProtocolSMTP, "starttls_unsupported", false},
		{schema.ProtocolIMAP, "starttls_protocol_error", false},
		{schema.ProtocolLDAP, "ok", true},
		{schema.ProtocolPostgres, "ok", true},
	}
	for _, p := range starttlsProtocols {
		rec := schema.ScanRecord{
			SchemaVersion: schema.SchemaVersion,
			ScanID:        "starttls-test",
			EndpointKey:   p.proto + "://127.0.0.1:0",
			Target: schema.TargetInfo{
				Host:     "127.0.0.1",
				Port:     0,
				Protocol: p.proto,
			},
			Pass1Classical: schema.Pass1Result{
				Status: p.status,
				TLS: &schema.TLSInfo{
					Version:       "TLS 1.3",
					CurveID:       "X25519",
					ChainVerified: p.verified,
				},
			},
			Certificates: []schema.CertRecord{
				{PublicKeyAlgorithm: "ECDSA", PublicKeyBits: 256},
			},
			Grading: schema.GradingResult{
				PQCReadiness: "NONE",
			},
		}
		recJSON, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tc.Write(append(recJSON, '\n')); err != nil {
			t.Fatal(err)
		}
	}

	buf := &bytes.Buffer{}
	if err := tc.Flush(buf, false); err != nil {
		t.Fatal(err)
	}
	output := buf.String()

	// Assert QUIC telemetry
	if !strings.Contains(output, "quic://") {
		t.Errorf("output missing 'quic://': %q", output)
	}
	if !strings.Contains(output, "2dgram/2400B") {
		t.Errorf("output missing '2dgram/2400B': %q", output)
	}
	if !strings.Contains(output, "retry=1") {
		t.Errorf("output missing 'retry=1': %q", output)
	}
	if !strings.Contains(output, "expired") {
		t.Errorf("output missing 'expired': %q", output)
	}

	// Assert STARTTLS protocols
	for _, p := range starttlsProtocols {
		if !strings.Contains(output, p.proto+"://") {
			t.Errorf("output missing protocol %q in:\n%s", p.proto, output)
		}
		if p.status != "ok" && !strings.Contains(output, p.status) {
			t.Errorf("output missing status %q in:\n%s", p.status, output)
		}
		if p.verified && !strings.Contains(output, "ECDSA-256 (verified)") {
			t.Errorf("output missing verified auth cell in:\n%s", output)
		}
	}

	// Assert no control/BiDi chars
	for _, r := range output {
		if unicode.Is(unicode.Cf, r) {
			t.Fatalf("output leaked Unicode Cf rune U+%04X: %q", r, output)
		}
		if unicode.IsControl(r) && r != '\t' && r != '\n' && r != '\r' {
			t.Fatalf("output leaked control char %q: %q", r, output)
		}
	}
}

func TestP0CLIEmptyRedactKeyFlagsFailClosedEvenWithEnv(t *testing.T) {
	t.Setenv("PQCMAP_REDACT_KEY", "env-secret-should-not-rescue-empty-flag")
	validKeyFile := filepath.Join(t.TempDir(), "valid.key")
	if err := os.WriteFile(validKeyFile, []byte("file-secret-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		args []string
	}{
		{
			name: "empty_redact_key_with_env",
			args: []string{"scan", "--redact", "--redact-key=", "tls://127.0.0.1:1"},
		},
		{
			name: "empty_redact_key_file_with_env",
			args: []string{"scan", "--redact", "--redact-key-file=", "tls://127.0.0.1:1"},
		},
		{
			name: "empty_redact_key_and_valid_key_file_mutually_exclusive",
			args: []string{"scan", "--redact", "--redact-key=", "--redact-key-file", validKeyFile, "tls://127.0.0.1:1"},
		},
		{
			name: "valid_redact_key_and_empty_key_file_mutually_exclusive",
			args: []string{"scan", "--redact", "--redact-key", "abc", "--redact-key-file=", "tls://127.0.0.1:1"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stdout := &bytes.Buffer{}
			stderr := &bytes.Buffer{}
			code := runCLI(tc.args, stdout, stderr)
			if code != 1 {
				t.Fatalf("runCLI(%v) = %d, want 1; stderr=%q", tc.args, code, stderr.String())
			}
		})
	}
}

func TestP0CLISanitizedStderrOnAllErrorPaths(t *testing.T) {
	hostile := "bad\x1b[31m\u202Eevil"
	cases := []struct {
		name string
		args []string
	}{
		{
			name: "unknown_subcommand",
			args: []string{hostile},
		},
		{
			name: "unknown_flag",
			args: []string{"scan", "--" + hostile},
		},
		{
			name: "invalid_fail_on",
			args: []string{"scan", "--fail-on", hostile, "tls://127.0.0.1:1"},
		},
		{
			name: "missing_targets_file",
			args: []string{"scan", "--targets-file", filepath.Join(t.TempDir(), hostile)},
		},
		{
			name: "invalid_positional_target",
			args: []string{"scan", "tls://" + hostile + ":443"},
		},
		{
			name: "invalid_ports_spec",
			args: []string{"scan", "--ports", hostile, "127.0.0.1"},
		},
		{
			name: "invalid_exclude",
			args: []string{"scan", "--exclude", "10.0.0.1/" + hostile, "127.0.0.1:443"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stdout := &bytes.Buffer{}
			stderr := &bytes.Buffer{}
			code := runCLI(tc.args, stdout, stderr)
			if code != 1 {
				t.Fatalf("runCLI(%v) = %d, want 1; stderr=%q", tc.args, code, stderr.String())
			}
			errStr := stderr.String()
			for _, r := range errStr {
				if r == '\x1b' || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
					t.Fatalf("%s: stderr leaked forbidden rune U+%04X: %q", tc.name, r, errStr)
				}
			}
		})
	}
}
