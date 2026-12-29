package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NullEgress/PQCMap/internal/schema"
)

func makeTestRSACert(t *testing.T) tls.Certificate {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func startTestTLSServer(t *testing.T, minVer, maxVer uint16, curves []tls.CurveID) (string, func()) {
	t.Helper()
	cert := makeTestRSACert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       minVer,
		MaxVersion:       maxVer,
		CurvePreferences: curves,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func startTestMTUMiddlebox(t *testing.T, backendAddr string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				_ = client.SetDeadline(time.Now().Add(4 * time.Second))
				var hdr [5]byte
				if _, rerr := io.ReadFull(client, hdr[:]); rerr != nil {
					return
				}
				recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
				if recLen > 1200 {
					_, _ = io.CopyN(io.Discard, client, int64(recLen))
					var sink [64]byte
					for {
						if _, rerr := client.Read(sink[:]); rerr != nil {
							return
						}
					}
				}
				body := make([]byte, recLen)
				if _, rerr := io.ReadFull(client, body); rerr != nil {
					return
				}
				up, derr := net.DialTimeout("tcp", backendAddr, time.Second)
				if derr != nil {
					return
				}
				defer up.Close()
				_, _ = up.Write(hdr[:])
				_, _ = up.Write(body)
				go io.Copy(up, client)
				_, _ = io.Copy(client, up)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestCLIVersionAndErrors(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"version"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0, got %d (%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "pqcmap") {
		t.Fatalf("unexpected version output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"unknown"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 for unknown subcommand, got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"scan", "--fail-on", "INVALID", "127.0.0.1:443"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 for invalid --fail-on, got %d", code)
	}

	// P1-01/C2-01: ALL active policy gates require --probe-pqc (including NONE) and invalid rates/caps fail closed.
	for _, badArgs := range [][]string{
		{"scan", "--fail-on", "NONE", "127.0.0.1:443"},
		{"scan", "--fail-on", "PARTIAL", "127.0.0.1:443"},
		{"scan", "--fail-on", "BLOCKED_MIDDLEBOX", "127.0.0.1:443"},
		{"scan", "--fail-on", "NON_CNSA2", "127.0.0.1:443"},
		{"scan", "--rate", "NaN", "127.0.0.1:443"},
		{"scan", "--rate", "+Inf", "127.0.0.1:443"},
		{"scan", "--max-targets", "0", "127.0.0.1:443"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := runCLI(badArgs, &out, &errBuf); code != 1 {
			t.Fatalf("expected exit 1 for %v, got %d (%s)", badArgs, code, errBuf.String())
		}
	}
}

func TestCLIFailOnGatesOutputExcludeAndTargetsFile(t *testing.T) {
	classicalAddr, closeClassical := startTestTLSServer(t, tls.VersionTLS12, tls.VersionTLS12, []tls.CurveID{tls.X25519})
	defer closeClassical()

	hybridAddr, closeHybrid := startTestTLSServer(t, tls.VersionTLS13, tls.VersionTLS13, []tls.CurveID{tls.X25519MLKEM768, tls.X25519})
	defer closeHybrid()

	mbAddr, closeMB := startTestMTUMiddlebox(t, classicalAddr)
	defer closeMB()

	// Classical TLS 1.2 endpoint (NONE readiness): NONE, PARTIAL, NON_CNSA2 exit 2; OFF exits 0.
	for _, tc := range []struct {
		mode     string
		target   string
		wantCode int
	}{
		{"OFF", "tls://" + classicalAddr, 0},
		{"NONE", "tls://" + classicalAddr, 2},
		{"PARTIAL", "tls://" + classicalAddr, 2},
		{"NON_CNSA2", "tls://" + classicalAddr, 2},
		{"BLOCKED_MIDDLEBOX", "tls://" + classicalAddr, 0},
		// Hybrid KEX + RSA cert (PARTIAL_KEX_ONLY): NONE passes (0), PARTIAL and NON_CNSA2 fail (2).
		{"NONE", "tls://" + hybridAddr, 0},
		{"PARTIAL", "tls://" + hybridAddr, 2},
		{"NON_CNSA2", "tls://" + hybridAddr, 2},
		// MTU middlebox (BLOCKED_MIDDLEBOX): BLOCKED_MIDDLEBOX, NONE, PARTIAL, NON_CNSA2 all fail (2).
		{"BLOCKED_MIDDLEBOX", "tls://" + mbAddr, 2},
		{"NONE", "tls://" + mbAddr, 2},
	} {
		t.Run(tc.mode+"_"+tc.target, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			args := []string{
				"scan", "--probe-pqc", "--quiet", "--rate", "0",
				"--timeout-min", "200ms", "--timeout", "600ms", "--verify-cooldown", "50ms",
				"--fail-on", tc.mode, tc.target,
			}
			code := runCLI(args, &out, &errBuf)
			if code != tc.wantCode {
				t.Fatalf("runCLI(%v) = %d, want %d (stderr=%s stdout=%s)", args, code, tc.wantCode, errBuf.String(), out.String())
			}
		})
	}

	// -o atomic output + --targets-file + --exclude.
	dir := t.TempDir()
	targetsPath := filepath.Join(dir, "targets.txt")
	outPath := filepath.Join(dir, "scan.jsonl")
	content := "# comment\n\ntls://" + hybridAddr + "\ntls://excluded.example:443\n"
	if err := os.WriteFile(targetsPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := runCLI([]string{
		"scan", "--probe-pqc", "--quiet", "--rate", "0",
		"--timeout-min", "200ms", "--timeout", "2s",
		"--targets-file", targetsPath,
		"--exclude", "excluded.example",
		"-o", outPath,
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 for -o/--targets-file/--exclude, got %d (stderr=%s)", code, errBuf.String())
	}
	if out.Len() != 0 {
		t.Fatalf("expected empty stdout when -o is used, got %q", out.String())
	}
	fi, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("expected output file %s: %v", outPath, err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected atomic output mode 0600, got %o", fi.Mode().Perm())
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 record (excluded.example skipped), got %d: %s", len(lines), string(raw))
	}
	var rec schema.ScanRecord
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
		t.Fatalf("invalid NDJSON output: %v", err)
	}
	if rec.EndpointKey != "tls://"+hybridAddr {
		t.Fatalf("unexpected endpoint_key %q, want %q", rec.EndpointKey, "tls://"+hybridAddr)
	}
}

func TestCLIOutputAndLabPKISymlinkTraversalFailClosed(t *testing.T) {
	base := t.TempDir()
	victimDir := filepath.Join(base, "victim")
	existingSub := filepath.Join(victimDir, "existing_sub")
	if err := os.MkdirAll(existingSub, 0o750); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(existingSub, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("KEEP"), 0o600); err != nil {
		t.Fatal(err)
	}

	workDir := filepath.Join(base, "work")
	if err := os.Mkdir(workDir, 0o750); err != nil {
		t.Fatal(err)
	}
	siblingPath := filepath.Join(workDir, "sibling.txt")
	if err := os.WriteFile(siblingPath, []byte("SIBLING_KEEP"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimDir, filepath.Join(workDir, "link")); err != nil {
		t.Fatal(err)
	}

	// Listener verifies writeFn (scanner.Run) is NEVER invoked on rejected -o paths.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int32
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	targetSpec := "tls://" + ln.Addr().String()

	for _, tc := range []struct {
		name string
		out  string
	}{
		{"link_new_sub", workDir + "/link/new_sub/out.jsonl"},
		{"link_existing_sub", workDir + "/link/existing_sub/secret.txt"},
		{"link_dotdot_sibling", workDir + "/link/../sibling.txt"},
		{"trailing_slash_dir", workDir + "/trailing_slash_dir/"},
	} {
		var outBuf, errBuf bytes.Buffer
		code := runCLI([]string{
			"scan", "--quiet", "--rate", "0",
			"--timeout-min", "100ms", "--timeout", "200ms",
			"-o", tc.out,
			targetSpec,
		}, &outBuf, &errBuf)
		if code != 1 {
			t.Fatalf("%s: expected exit 1 for -o %q, got %d (stderr=%s)", tc.name, tc.out, code, errBuf.String())
		}
	}
	if got := accepted.Load(); got != 0 {
		t.Fatalf("expected zero probe connections (writeFn never called) for rejected -o paths, got %d", got)
	}

	// Build and run labpki against symlinked output directories.
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	labpkiBin := filepath.Join(t.TempDir(), "labpki")
	if runtime.GOOS == "windows" {
		labpkiBin += ".exe"
	}
	buildCmd := exec.Command(goBin, "build", "-o", labpkiBin, "github.com/NullEgress/PQCMap/lab/simulators/cmd/labpki")
	if buildOut, berr := buildCmd.CombinedOutput(); berr != nil {
		t.Fatalf("failed to build labpki: %v\n%s", berr, string(buildOut))
	}

	for _, badOut := range []string{
		workDir + "/link",
		workDir + "/link/sub_pki",
		workDir + "/link/..",
	} {
		cmd := exec.Command(labpkiBin, "--out", badOut)
		if runOut, rerr := cmd.CombinedOutput(); rerr == nil {
			t.Fatalf("expected labpki --out %q to fail closed, but it succeeded:\n%s", badOut, string(runOut))
		}
	}

	// Verify victim and work directories have ZERO created subdirectories or mutated files.
	for _, absent := range []string{
		filepath.Join(victimDir, "new_sub"),
		filepath.Join(victimDir, "sub_pki"),
		filepath.Join(victimDir, "dormant"),
		filepath.Join(workDir, "trailing_slash_dir"),
		filepath.Join(workDir, "dormant"),
	} {
		if _, lerr := os.Lstat(absent); !errors.Is(lerr, os.ErrNotExist) {
			t.Fatalf("expected %q to remain absent, got err=%v", absent, lerr)
		}
	}
	if data, rerr := os.ReadFile(secretPath); rerr != nil || string(data) != "KEEP" {
		t.Fatalf("victim secret.txt mutated: got %q err=%v", string(data), rerr)
	}
	if data, rerr := os.ReadFile(siblingPath); rerr != nil || string(data) != "SIBLING_KEEP" {
		t.Fatalf("work sibling.txt mutated: got %q err=%v", string(data), rerr)
	}
	victimEntries, err := os.ReadDir(victimDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(victimEntries) != 1 || victimEntries[0].Name() != "existing_sub" {
		t.Fatalf("expected only existing_sub in victimDir, got %d entries", len(victimEntries))
	}

	// Positive control: labpki succeeds cleanly on a real non-symlink directory.
	validOut := filepath.Join(workDir, "valid_pki")
	okCmd := exec.Command(labpkiBin, "--out", validOut)
	if runOut, rerr := okCmd.CombinedOutput(); rerr != nil {
		t.Fatalf("expected labpki --out %q to succeed, got %v\n%s", validOut, rerr, string(runOut))
	}
	for _, wantFile := range []string{
		filepath.Join(validOut, "certs", "mldsa87-root.pem"),
		filepath.Join(validOut, "certs", "lab-ca-bundle.pem"),
		filepath.Join(validOut, "certs", "dormant", "legacy-rsa-1024.pem"),
		filepath.Join(validOut, "private", "mldsa87-server-key.pem"),
		filepath.Join(validOut, "ssh", "openssh-pqc-ed25519.key"),
	} {
		if _, serr := os.Stat(wantFile); serr != nil {
			t.Fatalf("expected labpki output %q to exist: %v", wantFile, serr)
		}
	}
}

func TestCLIOutputFormatsAndTerminalSanitization(t *testing.T) {
	hybridAddr, closeHybrid := startTestTLSServer(t, tls.VersionTLS13, tls.VersionTLS13, []tls.CurveID{tls.X25519MLKEM768, tls.X25519})
	defer closeHybrid()

	// Invalid --format fails closed with exit 1.
	{
		var out, errBuf bytes.Buffer
		if code := runCLI([]string{"scan", "--format", "xml", "tls://" + hybridAddr}, &out, &errBuf); code != 1 {
			t.Fatalf("expected exit 1 for invalid --format, got %d", code)
		}
	}

	// --format table renders aligned columns with readiness, KEX, auth, middlebox, latency.
	{
		var out, errBuf bytes.Buffer
		code := runCLI([]string{
			"scan", "--probe-pqc", "--quiet", "--rate", "0",
			"--timeout-min", "200ms", "--timeout", "2s",
			"--format", "table", "tls://" + hybridAddr,
		}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("expected exit 0 for --format table, got %d (stderr=%s)", code, errBuf.String())
		}
		got := out.String()
		for _, want := range []string{"ENDPOINT", "READINESS", "KEX", "AUTH (CHAIN)", "MIDDLEBOX", "LATENCY", "PARTIAL_KEX_ONLY", "X25519MLKEM768 (TLS 1.3)", "RSA-2048"} {
			if !strings.Contains(got, want) {
				t.Fatalf("--format table missing %q:\n%s", want, got)
			}
		}
	}

	// --format json renders pretty-printed indented JSON parseable back to ScanRecord.
	{
		var out, errBuf bytes.Buffer
		code := runCLI([]string{
			"scan", "--probe-pqc", "--quiet", "--rate", "0",
			"--timeout-min", "200ms", "--timeout", "2s",
			"--format", "json", "tls://" + hybridAddr,
		}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("expected exit 0 for --format json, got %d (stderr=%s)", code, errBuf.String())
		}
		got := out.String()
		if !strings.Contains(got, "\n  \"schema_version\":") {
			t.Fatalf("expected 2-space indented JSON, got:\n%s", got)
		}
		var rec schema.ScanRecord
		if err := json.Unmarshal([]byte(got), &rec); err != nil {
			t.Fatalf("pretty JSON failed unmarshal: %v", err)
		}
		if rec.Grading.PQCReadiness != "PARTIAL_KEX_ONLY" {
			t.Fatalf("unexpected readiness %q", rec.Grading.PQCReadiness)
		}
	}

	// --format auto on non-TTY bytes.Buffer stays compact 1-line NDJSON for pipeline compatibility.
	{
		var out, errBuf bytes.Buffer
		code := runCLI([]string{
			"scan", "--probe-pqc", "--quiet", "--rate", "0",
			"--timeout-min", "200ms", "--timeout", "2s",
			"tls://" + hybridAddr,
		}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("expected exit 0 for --format auto (non-TTY), got %d", code)
		}
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		if len(lines) != 1 {
			t.Fatalf("expected 1 compact NDJSON line on non-TTY, got %d lines", len(lines))
		}
	}

	// sanitizeTerminalCell strips ANSI escapes, C0/C1 control characters, and invalid UTF-8 bytes.
	if got := sanitizeTerminalCell("ok\x1b[31mred\x07\nline\u009b\x9b"); strings.ContainsAny(got, "\x1b\x07\n\u009b\ufffd") {
		t.Fatalf("control chars leaked in sanitizeTerminalCell: %q", got)
	}
}
