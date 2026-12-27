package scanner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NullEgress/PQCMap/internal/redact"
	"github.com/NullEgress/PQCMap/internal/schema"
	"github.com/NullEgress/PQCMap/internal/target"
)

func p0ScanMakeTLSServer(t *testing.T, dnsNames []string, handshakeDelay time.Duration) (int, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(11),
		Subject:               pkix.Name{CommonName: "p0-scanner-test"},
		DNSNames:              dnsNames,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{certDER},
			PrivateKey:  priv,
		}},
		MinVersion: tls.VersionTLS13,
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if handshakeDelay > 0 {
					timer := time.NewTimer(handshakeDelay)
					<-timer.C
					timer.Stop()
				}
				tc := tls.Server(conn, tlsCfg)
				_ = tc.Handshake()
			}(c)
		}
	}()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return port, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
}

func TestP0ScannerQueueWaitNotChargedAgainstTargetTimeout(t *testing.T) {
	// 3 targets on the same IP with PerHostConcurrency=1: each server sleeps 150ms.
	// Target #3 waits ~300ms in HostGate BEFORE running; with TargetTimeout=320ms,
	// if queue wait were charged against TargetTimeout, target #3 would time out.
	p1, _ := p0ScanMakeTLSServer(t, []string{"t1.example"}, 150*time.Millisecond)
	p2, _ := p0ScanMakeTLSServer(t, []string{"t2.example"}, 150*time.Millisecond)
	p3, _ := p0ScanMakeTLSServer(t, []string{"t3.example"}, 150*time.Millisecond)

	specs := []target.Spec{
		{Scheme: "tls", Host: "127.0.0.1", Port: p1},
		{Scheme: "tls", Host: "127.0.0.1", Port: p2},
		{Scheme: "tls", Host: "127.0.0.1", Port: p3},
	}

	var buf bytes.Buffer
	summary, err := Run(context.Background(), specs, Config{
		ScanID:             "queue-pause-test",
		Concurrency:        3,
		PerHostConcurrency: 1,
		Rate:               0,
		TimeoutMin:         300 * time.Millisecond,
		TimeoutMax:         2 * time.Second,
		TargetTimeout:      350 * time.Millisecond,
	}, &buf)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if summary.Total != 3 || summary.Errors != 0 {
		t.Fatalf("expected all 3 targets to succeed without queue starvation, got summary=%+v output=%s", summary, buf.String())
	}

	sc := bufio.NewScanner(&buf)
	for sc.Scan() {
		var rec schema.ScanRecord
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatal(err)
		}
		if rec.Pass1Classical.Status != "ok" {
			t.Fatalf("expected Pass1 ok for %s, got %+v", rec.EndpointKey, rec.Pass1Classical)
		}
	}
}

func TestP0ScannerTarpitBoundedByTargetTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				<-done
			}(c)
		}
	}()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	var buf bytes.Buffer
	start := time.Now()
	summary, err := Run(context.Background(), []target.Spec{{Scheme: "tls", Host: "127.0.0.1", Port: port}}, Config{
		ScanID:             "tarpit-test",
		ProbePQC:           true,
		Concurrency:        1,
		PerHostConcurrency: 1,
		Rate:               0,
		TimeoutMin:         2 * time.Second,
		TimeoutMax:         5 * time.Second,
		TargetTimeout:      250 * time.Millisecond,
	}, &buf)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if summary.Total != 1 {
		t.Fatalf("expected Total=1, got %+v", summary)
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("tarpit took %v, exceeding TargetTimeout=250ms guard", elapsed)
	}
	var rec schema.ScanRecord
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if rec.Pass1Classical.Status != "timeout" {
		t.Fatalf("expected Pass1Classical.Status=='timeout', got %+v", rec.Pass1Classical)
	}
}

func TestP0ScannerEmitRecordRedactsSuccessAndPreProbeErrors(t *testing.T) {
	r, err := redact.New("scanner-test-key")
	if err != nil {
		t.Fatal(err)
	}

	// Mutual exclusion of Redactor and IncludePEM must fail closed.
	if _, err := Run(context.Background(), nil, Config{
		Redactor:   r,
		IncludePEM: true,
	}, &bytes.Buffer{}); err == nil {
		t.Fatal("expected fail-closed error when both Redactor and IncludePEM are set")
	}

	port, _ := p0ScanMakeTLSServer(t, []string{"hidden.corp.local"}, 0)
	excl, err := target.CompileExclusions([]string{"192.0.2.99"})
	if err != nil {
		t.Fatal(err)
	}

	specs := []target.Spec{
		{Scheme: "tls", Host: "127.0.0.1", Port: port},
		{Scheme: "tls", Host: "192.0.2.99", Port: 443},
	}
	var buf bytes.Buffer
	summary, err := Run(context.Background(), specs, Config{
		ScanID:             "secret-scan-1",
		Concurrency:        2,
		PerHostConcurrency: 1,
		Rate:               0,
		TimeoutMin:         200 * time.Millisecond,
		TimeoutMax:         2 * time.Second,
		Redactor:           r,
		Exclusions:         excl,
	}, &buf)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if summary.Total != 2 {
		t.Fatalf("expected Total=2, got %+v", summary)
	}

	output := buf.String()
	for _, secret := range []string{"hidden.corp.local", "secret-scan-1", "192.0.2.99", "p0-scanner-test"} {
		if strings.Contains(output, secret) {
			t.Fatalf("redacted NDJSON output leaked %q:\n%s", secret, output)
		}
	}

	var count int
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		var rec schema.ScanRecord
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatalf("decode record: %v", err)
		}
		count++
		if !rec.Redacted {
			t.Errorf("record %d: expected Redacted=true", count)
		}
		if rec.ScanID != r.Token("secret-scan-1") {
			t.Errorf("record %d: ScanID=%q, want %q", count, rec.ScanID, r.Token("secret-scan-1"))
		}
		for _, c := range rec.Certificates {
			if c.PEM != "" {
				t.Errorf("record %d: expected PEM cleared on redacted cert", count)
			}
		}
	}
	if count != 2 {
		t.Fatalf("expected 2 NDJSON records, got %d", count)
	}
}

func TestP0ScannerCABundlesAndConfigValidation(t *testing.T) {
	if _, err := Run(context.Background(), nil, Config{TargetTimeout: -1 * time.Second}, &bytes.Buffer{}); err == nil {
		t.Fatal("expected error for negative TargetTimeout")
	}
	if _, err := Run(context.Background(), nil, Config{VerifyCooldown: -1 * time.Second}, &bytes.Buffer{}); err == nil {
		t.Fatal("expected error for negative VerifyCooldown")
	}

	// Verify CABundles directory loading verifies a self-signed test CA cleanly.
	port, caPEM := p0ScanMakeTLSServer(t, []string{"ca-dir.example"}, 0)
	caDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(caDir, "root.pem"), caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	_, err := Run(context.Background(), []target.Spec{{Scheme: "tls", Host: "127.0.0.1", Port: port}}, Config{
		ScanID:             "ca-bundles-test",
		Concurrency:        1,
		PerHostConcurrency: 1,
		Rate:               0,
		TimeoutMin:         200 * time.Millisecond,
		TimeoutMax:         2 * time.Second,
		CABundles:          []string{caDir},
		IncludeSystemRoots: false,
	}, &buf)
	if err != nil {
		t.Fatalf("Run with CABundles failed: %v", err)
	}
	var rec schema.ScanRecord
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Pass1Classical.TLS == nil || !rec.Pass1Classical.TLS.ChainVerified {
		t.Fatalf("expected ChainVerified==true via Config.CABundles dir, got %+v", rec.Pass1Classical.TLS)
	}
}

func TestP0ScannerRedactedEndpointKeyCollisionFailsClosed(t *testing.T) {
	r, err := redact.New("collision-gate-test-key-v020")
	if err != nil {
		t.Fatal(err)
	}

	// Dynamically locate two distinct IPv4 addresses that collide in RFC 2544 space under r.
	seen := make(map[string]string, 1024)
	var ipA, ipB, collidingRedacted string
	for i := 1; i < 65535 && ipA == ""; i++ {
		cand := "10.99." + strconv.Itoa(i/256) + "." + strconv.Itoa(i%256)
		red := r.IPv4(cand)
		if prev, ok := seen[red]; ok && prev != cand {
			ipA = prev
			ipB = cand
			collidingRedacted = red
			break
		}
		seen[red] = cand
	}
	if ipA == "" || ipB == "" {
		t.Fatal("failed to locate colliding RFC 2544 IPv4 pair")
	}

	// Exclude both IPs so Run deterministically exercises emitRecord without external network I/O.
	excl, err := target.CompileExclusions([]string{ipA, ipB})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Two distinct targets colliding post-redaction MUST fail closed (never silently drop).
	var buf bytes.Buffer
	summary, runErr := Run(context.Background(), []target.Spec{
		{Scheme: "tls", Host: ipA, Port: 443},
		{Scheme: "tls", Host: ipB, Port: 443},
	}, Config{
		ScanID:             "collision-scan",
		Concurrency:        1,
		PerHostConcurrency: 1,
		Rate:               0,
		TimeoutMin:         100 * time.Millisecond,
		TimeoutMax:         time.Second,
		Redactor:           r,
		Exclusions:         excl,
	}, &buf)
	if runErr == nil {
		t.Fatalf("expected fail-closed collision error for %s and %s (-> %s), got nil (summary=%+v)", ipA, ipB, collidingRedacted, summary)
	}
	if !strings.Contains(runErr.Error(), "redacted endpoint key collision") {
		t.Fatalf("unexpected error: %v", runErr)
	}
	if strings.Contains(runErr.Error(), ipA) || strings.Contains(runErr.Error(), ipB) {
		t.Fatalf("collision error leaked raw target IP: %v", runErr)
	}

	// 2. Genuine duplicate of the same raw target MUST still deduplicate cleanly.
	buf.Reset()
	summary, runErr = Run(context.Background(), []target.Spec{
		{Scheme: "tls", Host: ipA, Port: 443},
		{Scheme: "tls", Host: ipA, Port: 443},
	}, Config{
		ScanID:             "dup-scan",
		Concurrency:        1,
		PerHostConcurrency: 1,
		Rate:               0,
		TimeoutMin:         100 * time.Millisecond,
		TimeoutMax:         time.Second,
		Redactor:           r,
		Exclusions:         excl,
	}, &buf)
	if runErr != nil {
		t.Fatalf("expected duplicate raw target to deduplicate without collision error, got: %v", runErr)
	}
	if summary.Total != 1 {
		t.Fatalf("expected summary.Total == 1 for duplicate raw target, got %+v", summary)
	}
}
