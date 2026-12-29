package scanner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/NullEgress/PQCMap/internal/grade"
	"github.com/NullEgress/PQCMap/internal/ratelimit"
	"github.com/NullEgress/PQCMap/internal/schema"
	"github.com/NullEgress/PQCMap/internal/target"
)

func startCNSA2Server(t *testing.T) (int, *x509.CertPool, func()) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm:    x509.MLDSA87,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.PublicKey(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519},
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
	_, pStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(pStr)
	return p, pool, func() { _ = ln.Close() }
}

func startSSHServer(t *testing.T) (int, func()) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		NoClientAuth:  true,
		ServerVersion: "SSH-2.0-TestSSH_1.0",
		Config:        ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519}},
	}
	cfg.AddHostKey(signer)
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
			go func(conn net.Conn) {
				defer conn.Close()
				_, _, _, _ = ssh.NewServerConn(conn, cfg)
			}(c)
		}
	}()
	_, pStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(pStr)
	return p, func() { _ = ln.Close() }
}

func TestRunConcurrentWorkerPoolAndSSHFallback(t *testing.T) {
	tlsPort, roots, closeTLS := startCNSA2Server(t)
	defer closeTLS()
	sshPort, closeSSH := startSSHServer(t)
	defer closeSSH()

	specs := []target.Spec{
		{Scheme: "tls", Host: "127.0.0.1", Port: tlsPort, SNI: "localhost"},
		// Unspecified scheme on non-default port must fall back to SSH after TLS mismatch.
		{Scheme: "", Host: "127.0.0.1", Port: sshPort},
	}

	var buf bytes.Buffer
	summary, err := Run(context.Background(), specs, Config{
		ScanID:             "unit-scan-1",
		ScannerVersion:     "0.0.0-test",
		ProbePQC:           true,
		Rate:               50,
		Concurrency:        4,
		PerHostConcurrency: 1,
		TimeoutMin:         500 * time.Millisecond,
		TimeoutMax:         2 * time.Second,
		RootCAs:            roots,
	}, &buf)
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if summary.Total != 2 || summary.HybridNISTFull != 1 || summary.PartialKEXOnly != 1 {
		t.Fatalf("unexpected summary (Go TLS 1.3 prefers AES-128 so CNSA2 gap expected): %+v\noutput:\n%s", summary, buf.String())
	}

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 NDJSON lines, got %d", len(lines))
	}
	var gotTLS, gotSSH bool
	for _, line := range lines {
		var rec schema.ScanRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid JSON line: %v", err)
		}
		if rec.Target.Protocol == "tls" {
			gotTLS = true
			if rec.Grading.PQCReadiness != grade.ReadinessHybridFull || rec.Grading.KEXGrade != grade.KEXCNSA20 || rec.Grading.ChainAuthGrade != grade.AuthCNSA20 || len(rec.Certificates) != 1 || rec.Certificates[0].DERBytes <= 0 {
				t.Fatalf("unexpected TLS record: %+v", rec)
			}
		} else if rec.Target.Protocol == "ssh" {
			gotSSH = true
			if rec.Target.ProtocolDetectedBy != "ssh_banner_fallback" || rec.Grading.PQCReadiness != grade.ReadinessPartialKEX {
				t.Fatalf("unexpected SSH fallback record: %+v", rec)
			}
		}
	}
	if !gotTLS || !gotSSH {
		t.Fatalf("missing expected protocol record: gotTLS=%v gotSSH=%v", gotTLS, gotSSH)
	}
}

func TestWriteAtomicFileAndCancellation(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "scan.jsonl")
	err := WriteAtomicFile(out, func(w io.Writer) error {
		_, e := w.Write([]byte("{\"ok\":true}\n"))
		return e
	})
	if err != nil {
		t.Fatalf("WriteAtomicFile failed: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil || string(data) != "{\"ok\":true}\n" {
		t.Fatalf("unexpected file content: %q err=%v", string(data), err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var buf bytes.Buffer
	_, rerr := Run(ctx, []target.Spec{{Scheme: "tls", Host: "127.0.0.1", Port: 443}}, Config{Concurrency: 2}, &buf)
	if !errors.Is(rerr, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", rerr)
	}
}

type failingWriter struct {
	limit int
	count int
}

func (f *failingWriter) Write(p []byte) (int, error) {
	if f.count >= f.limit {
		return 0, io.ErrShortWrite
	}
	f.count++
	return len(p), nil
}

func TestWriteErrorDoesNotDeadlockAndExclusionBlocksDial(t *testing.T) {
	// C-01: Write failure with len(targets) > workers must unwind cleanly without deadlock.
	specs := make([]target.Spec, 8)
	for i := range specs {
		specs[i] = target.Spec{Scheme: "tls", Host: "127.0.0.1", Port: 1 + i}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := Run(ctx, specs, Config{Concurrency: 2, Rate: 0, TimeoutMin: 50 * time.Millisecond, TimeoutMax: 100 * time.Millisecond}, &failingWriter{limit: 1})
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("expected io.ErrShortWrite to propagate cleanly, got %v", err)
	}

	// C-03 / C2-11: Post-DNS exclusion blocks connection to excluded IP even via hostname.
	ln, lerr := net.Listen("tcp", "127.0.0.1:0")
	if lerr != nil {
		t.Fatal(lerr)
	}
	accepted := make(chan struct{}, 1)
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		if c, aerr := ln.Accept(); aerr == nil {
			accepted <- struct{}{}
			_ = c.Close()
		}
	}()
	_, pStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(pStr)
	excl, eerr := target.CompileExclusions([]string{"127.0.0.0/8", "::1/128"})
	if eerr != nil {
		t.Fatal(eerr)
	}
	var buf bytes.Buffer
	_, runErr := Run(context.Background(), []target.Spec{{Scheme: "tls", Host: "localhost", Port: p}}, Config{
		Concurrency: 1, Rate: 0, TimeoutMin: 100 * time.Millisecond, TimeoutMax: 200 * time.Millisecond, Exclusions: excl,
	}, &buf)
	if runErr != nil {
		t.Fatalf("expected Run to return nil on excluded target, got %v", runErr)
	}
	_ = ln.Close()
	<-acceptDone
	select {
	case <-accepted:
		t.Fatal("excluded IP 127.0.0.1 must never receive a connection via hostname localhost")
	default:
	}

	line := strings.TrimSpace(buf.String())
	var rec schema.ScanRecord
	if uerr := json.Unmarshal([]byte(line), &rec); uerr != nil {
		t.Fatalf("expected valid NDJSON record for excluded target, got %q (%v)", line, uerr)
	}
	if !strings.Contains(rec.Pass1Classical.Error, "excluded by --exclude") {
		t.Fatalf("expected Pass1Classical.Error to contain 'excluded by --exclude', got %q", rec.Pass1Classical.Error)
	}
}

func pinLocalhostForTest(t *testing.T) netip.Addr {
	t.Helper()
	addr, err := resolveTargetIP(context.Background(), "localhost", target.Exclusions{}, 2*time.Second)
	if err != nil {
		t.Fatalf("resolve localhost for test: %v", err)
	}
	return addr
}

func TestPerIPAliasConcurrencyLimit(t *testing.T) {
	// C2-04 / C2-11: pinned literal loopback IP and tls://localhost:p share one pinned IP slot -> maxActive == 1.
	pinned := pinLocalhostForTest(t)
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: x509.MLDSA87,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.PublicKey(), key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", net.JoinHostPort(pinned.String(), "0"), &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var active, maxActive, total atomic.Int32
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				cur := active.Add(1)
				total.Add(1)
				for {
					prev := maxActive.Load()
					if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
						break
					}
				}
				time.Sleep(60 * time.Millisecond)
				active.Add(-1)
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	_, pStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(pStr)
	specs := []target.Spec{
		{Scheme: "tls", Host: pinned.String(), Port: p},
		{Scheme: "tls", Host: "localhost", Port: p},
		{Scheme: "tls", Host: pinned.String(), Port: p, SNI: "vhost.example"},
	}
	var buf bytes.Buffer
	summary, err := Run(context.Background(), specs, Config{
		ScanID: "alias-concurrency", Concurrency: 4, PerHostConcurrency: 1, Rate: 0,
		TimeoutMin: 500 * time.Millisecond, TimeoutMax: 2 * time.Second,
	}, &buf)
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if summary.Total != 3 {
		t.Fatalf("expected 3 records, got %+v", summary)
	}
	if total.Load() < 3 {
		t.Fatalf("expected at least 3 connections handled, got %d", total.Load())
	}
	if got := maxActive.Load(); got != 1 {
		t.Fatalf("expected maxActive == 1 across 127.0.0.1 and localhost aliases, got %d", got)
	}

	// Deterministic rendezvous-barrier positive control: PerHostConcurrency == 2 MUST reach maxActive == 2,
	// proving the concurrency detector actively observes overlapping in-flight probes across aliases.
	t.Run("positive_control_per_host_2_reaches_2", func(t *testing.T) {
		ln2, lerr := tls.Listen("tcp", net.JoinHostPort(pinned.String(), "0"), &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
			MinVersion:   tls.VersionTLS13,
		})
		if lerr != nil {
			t.Fatal(lerr)
		}
		defer ln2.Close()

		var active2, maxActive2 atomic.Int32
		var closeOnce atomic.Bool
		bothArrived := make(chan struct{})
		go func() {
			for {
				c, aerr := ln2.Accept()
				if aerr != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					cur := active2.Add(1)
					for {
						prev := maxActive2.Load()
						if cur <= prev || maxActive2.CompareAndSwap(prev, cur) {
							break
						}
					}
					if cur >= 2 && closeOnce.CompareAndSwap(false, true) {
						close(bothArrived)
					}
					waitTimer := time.NewTimer(1500 * time.Millisecond)
					select {
					case <-bothArrived:
					case <-waitTimer.C:
					}
					waitTimer.Stop()
					active2.Add(-1)
					_ = conn.(*tls.Conn).Handshake()
				}(c)
			}
		}()

		_, p2Str, _ := net.SplitHostPort(ln2.Addr().String())
		p2, _ := strconv.Atoi(p2Str)
		var buf2 bytes.Buffer
		sum2, rerr := Run(context.Background(), []target.Spec{
			{Scheme: "tls", Host: pinned.String(), Port: p2},
			{Scheme: "tls", Host: "localhost", Port: p2},
		}, Config{
			ScanID:             "alias-concurrency-pos-ctrl",
			Concurrency:        4,
			PerHostConcurrency: 2,
			Rate:               0,
			TimeoutMin:         500 * time.Millisecond,
			TimeoutMax:         2 * time.Second,
		}, &buf2)
		if rerr != nil {
			t.Fatalf("positive control Run error: %v", rerr)
		}
		if sum2.Total != 2 {
			t.Fatalf("expected 2 records in positive control, got %+v", sum2)
		}
		if got := maxActive2.Load(); got != 2 {
			t.Fatalf("expected positive control PerHostConcurrency=2 to achieve maxActive == 2, got %d", got)
		}
	})
}

func TestMidProbeCancellationDoesNotEmitOrUpdateSummary(t *testing.T) {
	// C2-07 / C2-11: canceling ctx mid-probe must stop cleanly without emitting bogus records.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	doneSrv := make(chan struct{})
	defer close(doneSrv)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		accepted <- struct{}{}
		<-doneSrv
	}()

	_, pStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(pStr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var buf bytes.Buffer
	type runRes struct {
		sum Summary
		err error
	}
	resCh := make(chan runRes, 1)
	go func() {
		sum, rerr := Run(ctx, []target.Spec{{Scheme: "tls", Host: "127.0.0.1", Port: p}}, Config{
			ScanID: "mid-cancel", Concurrency: 2, PerHostConcurrency: 1, Rate: 0,
			TimeoutMin: 5 * time.Second, TimeoutMax: 5 * time.Second,
		}, &buf)
		resCh <- runRes{sum: sum, err: rerr}
	}()

	select {
	case <-accepted:
		cancel()
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for probe connection")
	}

	select {
	case res := <-resCh:
		if !errors.Is(res.err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", res.err)
		}
		if res.sum.Total != 0 || buf.Len() != 0 {
			t.Fatalf("canceled probe must not emit records or increment summary: sum=%+v buf=%q", res.sum, buf.String())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not unwind promptly after mid-probe cancellation")
	}
}

func TestDialerControlFailClosedAndLoadCABundleHardening(t *testing.T) {
	// C2-02: dialer.Control must fail closed on parse error, IPv6 zone, or excluded IP/4-in-6.
	excl, err := target.CompileExclusions([]string{"127.0.0.0/8", "fe80::/10"})
	if err != nil {
		t.Fatal(err)
	}
	d := newScanDialer(excl)
	for _, badAddr := range []string{
		"not-host-port",
		"not-an-ip:443",
		"[fe80::1%eth0]:443",
		"[2001:db8::1%eth0]:443",
		"127.0.0.1:443",
		"[::ffff:127.0.0.1]:443",
	} {
		if cerr := d.Control("tcp", badAddr, nil); cerr == nil {
			t.Errorf("expected dialer.Control to reject %q, got nil", badAddr)
		}
	}
	if cerr := d.Control("tcp", "198.51.100.10:443", nil); cerr != nil {
		t.Fatalf("expected non-excluded IP accepted, got %v", cerr)
	}

	// C2-04: LoadCABundle must reject symlinks and non-regular files (directories), accepting valid regular PEM.
	dir := t.TempDir()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		SignatureAlgorithm: x509.MLDSA87,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.PublicKey(), key)
	if err != nil {
		t.Fatal(err)
	}
	pemPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(pemPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCABundle(pemPath); err != nil {
		t.Fatalf("expected valid regular CA bundle accepted, got %v", err)
	}
	linkPath := filepath.Join(dir, "ca-link.pem")
	if err := os.Symlink(pemPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCABundle(linkPath); err == nil {
		t.Fatal("expected symlink CA bundle rejected by O_NOFOLLOW")
	}
	if _, err := LoadCABundle(dir); err == nil {
		t.Fatal("expected directory CA bundle rejected as non-regular file")
	}

	// R8C-P1-01: LoadCABundle must reject ancestor symlinks, link/.., and trailing slash while accepting physical real/..
	caPEMBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	victimSub := filepath.Join(dir, "victim", "sub")
	if err := os.MkdirAll(victimSub, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "victim", "ca.pem"), caPEMBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(victimSub, "ca.pem"), caPEMBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	workDir := filepath.Join(dir, "work")
	if err := os.MkdirAll(filepath.Join(workDir, "real"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "sibling.pem"), caPEMBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "victim"), filepath.Join(workDir, "link")); err != nil {
		t.Fatal(err)
	}
	sep := string(os.PathSeparator)
	for _, badCA := range []string{
		pemPath + sep,
		workDir + sep + "link" + sep + "ca.pem",
		workDir + sep + "link" + sep + "sub" + sep + "ca.pem",
		workDir + sep + "link" + sep + ".." + sep + "sibling.pem",
	} {
		if _, err := LoadCABundle(badCA); err == nil {
			t.Fatalf("expected LoadCABundle(%q) rejected, got nil", badCA)
		}
	}
	if _, err := LoadCABundle(workDir + sep + "real" + sep + ".." + sep + "sibling.pem"); err != nil {
		t.Fatalf("expected physical work/real/../sibling.pem accepted by LoadCABundle, got %v", err)
	}
	if runtime.GOOS != "windows" {
		fifoPath := filepath.Join(dir, "ca.fifo")
		if out, merr := exec.Command("mkfifo", fifoPath).CombinedOutput(); merr != nil {
			t.Fatalf("mkfifo failed: %v (%s)", merr, string(out))
		}
		done := make(chan error, 1)
		go func() {
			_, lerr := LoadCABundle(fifoPath)
			done <- lerr
		}()
		select {
		case lerr := <-done:
			if lerr == nil {
				t.Fatal("expected FIFO CA bundle rejected as non-regular file")
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("LoadCABundle blocked on FIFO (>=500ms)")
		}
	}
}

func TestDirectRunHostExclusionAndNormalizedHostGate(t *testing.T) {
	// R3-C-04 Part 1: Direct scanner.Run with hostname exclusion "localhost" must block
	// Spec{Scheme: "tls", Host: "LOCALHOST.", Port: p} with zero TCP accepts.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan struct{}, 1)
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		if c, aerr := ln.Accept(); aerr == nil {
			accepted <- struct{}{}
			_ = c.Close()
		}
	}()
	_, pStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(pStr)

	excl, err := target.CompileExclusions([]string{"localhost"})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	sum, runErr := Run(context.Background(), []target.Spec{
		{Scheme: "tls", Host: "LOCALHOST.", Port: p},
	}, Config{
		ScanID:             "host-excl-test",
		Concurrency:        2,
		PerHostConcurrency: 1,
		Rate:               0,
		TimeoutMin:         100 * time.Millisecond,
		TimeoutMax:         200 * time.Millisecond,
		Exclusions:         excl,
	}, &buf)
	if runErr != nil {
		t.Fatalf("expected Run to succeed with error record, got %v", runErr)
	}
	_ = ln.Close()
	<-acceptDone
	select {
	case <-accepted:
		t.Fatal("excluded host LOCALHOST. must never trigger a TCP connection")
	default:
	}
	if sum.Total != 1 || sum.Errors != 1 {
		t.Fatalf("expected 1 error record, got %+v", sum)
	}
	var rec schema.ScanRecord
	if uerr := json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &rec); uerr != nil {
		t.Fatalf("invalid NDJSON record: %v (%q)", uerr, buf.String())
	}
	if !strings.Contains(rec.Pass1Classical.Error, "excluded by --exclude") {
		t.Fatalf("expected Pass1Classical.Error to contain 'excluded by --exclude', got %q", rec.Pass1Classical.Error)
	}

	// R3-C-04 Part 2: Normalized HostGate and AdaptiveTimeout keys unify case and trailing dots.
	if got := normalizeHostKey("LOCALHOST."); got != "localhost" {
		t.Fatalf("expected normalizeHostKey('LOCALHOST.') == 'localhost', got %q", got)
	}
	if got := normalizeHostKey("[2001:DB8::1]"); got != "2001:db8::1" {
		t.Fatalf("expected normalizeHostKey('[2001:DB8::1]') == '2001:db8::1', got %q", got)
	}
	gate := ratelimit.NewHostGate(1)
	rel1, aerr := gate.Acquire(context.Background(), "host:"+normalizeHostKey("LOCALHOST."))
	if aerr != nil {
		t.Fatalf("first Acquire failed: %v", aerr)
	}
	acquiredSecond := make(chan struct{})
	go func() {
		rel2, berr := gate.Acquire(context.Background(), "host:"+normalizeHostKey("localhost"))
		if berr == nil {
			close(acquiredSecond)
			rel2()
		}
	}()
	select {
	case <-acquiredSecond:
		t.Fatal("normalized HostGate allowed concurrent acquisition for LOCALHOST. and localhost")
	case <-time.After(40 * time.Millisecond):
	}
	rel1()
	select {
	case <-acquiredSecond:
	case <-time.After(time.Second):
		t.Fatal("second HostGate Acquire did not proceed after release")
	}

	// Live Run concurrency enforcement across LOCALHOST. and localhost.
	pinned := pinLocalhostForTest(t)
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(19), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: x509.MLDSA87,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.PublicKey(), key)
	if err != nil {
		t.Fatal(err)
	}
	tlsLn, err := tls.Listen("tcp", net.JoinHostPort(pinned.String(), "0"), &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsLn.Close()
	var active, maxActive atomic.Int32
	go func() {
		for {
			c, aerr := tlsLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				cur := active.Add(1)
				for {
					prev := maxActive.Load()
					if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
						break
					}
				}
				time.Sleep(50 * time.Millisecond)
				active.Add(-1)
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()
	_, tlsPortStr, _ := net.SplitHostPort(tlsLn.Addr().String())
	tlsPort, _ := strconv.Atoi(tlsPortStr)
	var concBuf bytes.Buffer
	concSum, concErr := Run(context.Background(), []target.Spec{
		{Scheme: "tls", Host: "LOCALHOST.", Port: tlsPort},
		{Scheme: "tls", Host: "localhost", Port: tlsPort},
	}, Config{
		ScanID:             "norm-hostgate",
		Concurrency:        4,
		PerHostConcurrency: 1,
		Rate:               0,
		TimeoutMin:         500 * time.Millisecond,
		TimeoutMax:         2 * time.Second,
	}, &concBuf)
	if concErr != nil {
		t.Fatalf("Run error: %v", concErr)
	}
	if concSum.Total != 2 {
		t.Fatalf("expected 2 records for LOCALHOST. and localhost, got %+v", concSum)
	}
	if got := maxActive.Load(); got != 1 {
		t.Fatalf("expected maxActive == 1 for LOCALHOST. + localhost, got %d", got)
	}
}

func TestSelectPinnedIPFailClosedAndSSHSNICleared(t *testing.T) {
	// R5-C-P2-02: dual-stack/multi-homed excluded hosts must fail closed immediately across ALL
	// resolved addresses, including zoned IPv6 checked BEFORE rejecting zones.
	exclLoopback, err := target.CompileExclusions([]string{"127.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		addrs []string
		excl  target.Exclusions
	}{
		{
			name:  "dual_stack_ipv4_first_excluded_never_skips_to_ipv6",
			addrs: []string{"127.0.0.1", "::1"},
			excl:  exclLoopback,
		},
		{
			name:  "dual_stack_ipv6_first_still_blocked_by_secondary_excluded_ipv4",
			addrs: []string{"::1", "127.0.0.1"},
			excl:  exclLoopback,
		},
		{
			name:  "ipv4_mapped_ipv6_excluded_never_skips",
			addrs: []string{"::ffff:127.0.0.1", "198.51.100.5"},
			excl:  exclLoopback,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parsed := make([]netip.Addr, 0, len(tc.addrs))
			for _, raw := range tc.addrs {
				parsed = append(parsed, netip.MustParseAddr(raw))
			}
			got, serr := selectPinnedIP("dualstack.example", parsed, tc.excl)
			if serr == nil {
				t.Fatalf("expected fail-closed exclusion error, got pinned IP %s", got)
			}
			if !strings.Contains(serr.Error(), "excluded by --exclude") {
				t.Fatalf("expected exclusion error message, got %v", serr)
			}
		})
	}

	exclLinkLocal, err := target.CompileExclusions([]string{"fe80::/10"})
	if err != nil {
		t.Fatal(err)
	}
	zonedAndPublic := []netip.Addr{
		netip.MustParseAddr("fe80::1%eth0"),
		netip.MustParseAddr("198.51.100.5"),
	}
	if got, serr := selectPinnedIP("zoned.example", zonedAndPublic, exclLinkLocal); serr == nil || !strings.Contains(serr.Error(), "excluded by --exclude") {
		t.Fatalf("expected zoned excluded IPv6 to fail closed before zone rejection, got ip=%v err=%v", got, serr)
	}

	// Without fe80::/10 exclusion, non-zoned valid address is selected; zoned-only is rejected cleanly.
	if got, serr := selectPinnedIP("zoned.example", zonedAndPublic, target.Exclusions{}); serr != nil || got != netip.MustParseAddr("198.51.100.5") {
		t.Fatalf("expected 198.51.100.5 when fe80::/10 not excluded, got ip=%v err=%v", got, serr)
	}
	if got, serr := selectPinnedIP("zoned-only.example", []netip.Addr{netip.MustParseAddr("fe80::1%eth0")}, target.Exclusions{}); serr == nil || !strings.Contains(serr.Error(), "zone identifier") {
		t.Fatalf("expected zoned-only rejected with zone error, got ip=%v err=%v", got, serr)
	}

	// R8C-P2-03: Broad IPv6 exclusions (::/0, ::ffff:0:0/95) must block 4-in-6 records in
	// selectPinnedIP and newScanDialer without falsely blocking pure IPv4 addresses.
	for _, cidr := range []string{"::/0", "::ffff:0:0/95"} {
		excl6, cerr := target.CompileExclusions([]string{cidr})
		if cerr != nil {
			t.Fatalf("CompileExclusions(%q): %v", cidr, cerr)
		}
		for _, mapped := range []string{"::ffff:127.0.0.1", "::ffff:10.0.0.1%eth0"} {
			if got, serr := selectPinnedIP("mapped.example", []netip.Addr{
				netip.MustParseAddr(mapped),
				netip.MustParseAddr("198.51.100.10"),
			}, excl6); serr == nil || !strings.Contains(serr.Error(), "excluded by --exclude") {
				t.Fatalf("CompileExclusions(%q): expected %q rejected by selectPinnedIP, got ip=%v err=%v", cidr, mapped, got, serr)
			}
		}
		if got, serr := selectPinnedIP("purev4.example", []netip.Addr{netip.MustParseAddr("10.0.0.1")}, excl6); serr != nil || got != netip.MustParseAddr("10.0.0.1") {
			t.Fatalf("CompileExclusions(%q): expected pure IPv4 10.0.0.1 accepted, got ip=%v err=%v", cidr, got, serr)
		}
		d6 := newScanDialer(excl6)
		if derr := d6.Control("tcp", "[::ffff:127.0.0.1]:443", nil); derr == nil || !strings.Contains(derr.Error(), "excluded by --exclude") {
			t.Fatalf("CompileExclusions(%q): expected dialer.Control to reject [::ffff:127.0.0.1]:443, got %v", cidr, derr)
		}
		if derr := d6.Control("tcp", "10.0.0.1:443", nil); derr != nil {
			t.Fatalf("CompileExclusions(%q): expected dialer.Control to accept pure IPv4 10.0.0.1:443, got %v", cidr, derr)
		}
	}

	// Folded P3: auto-scheme @sni must be cleared on SSH records and EndpointKey.
	sshPort, closeSSH := startSSHServer(t)
	defer closeSSH()
	var buf bytes.Buffer
	sum, runErr := Run(context.Background(), []target.Spec{
		{Scheme: "", Host: "127.0.0.1", Port: sshPort, SNI: "vhost.example"},
	}, Config{
		ScanID:             "ssh-sni-clear",
		ScannerVersion:     "0.0.0-test",
		ProbePQC:           true,
		Concurrency:        2,
		PerHostConcurrency: 1,
		TimeoutMin:         500 * time.Millisecond,
		TimeoutMax:         2 * time.Second,
	}, &buf)
	if runErr != nil {
		t.Fatalf("Run error: %v", runErr)
	}
	if sum.Total != 1 {
		t.Fatalf("expected 1 record, got %+v", sum)
	}
	var rec schema.ScanRecord
	if uerr := json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &rec); uerr != nil {
		t.Fatalf("invalid NDJSON: %v (%q)", uerr, buf.String())
	}
	if rec.Target.Protocol != "ssh" {
		t.Fatalf("expected detected protocol ssh, got %q", rec.Target.Protocol)
	}
	if rec.Target.SNI != "" {
		t.Fatalf("expected rec.Target.SNI cleared on SSH target, got %q", rec.Target.SNI)
	}
	wantKey := fmt.Sprintf("ssh://127.0.0.1:%d", sshPort)
	if rec.EndpointKey != wantKey {
		t.Fatalf("expected SSH EndpointKey %q without ?sni=, got %q", wantKey, rec.EndpointKey)
	}

	// Pre-probe error record for explicit ssh scheme must also clear SNI.
	errRec := buildPreProbeErrorRecord(target.Spec{Scheme: "ssh", Host: "127.0.0.1", Port: 22, SNI: "vhost.example"}, Config{ScanID: "s1"}, errors.New("excluded"))
	if errRec.Target.SNI != "" || errRec.EndpointKey != "ssh://127.0.0.1:22" {
		t.Fatalf("expected pre-probe SSH error record SNI cleared, got sni=%q key=%q", errRec.Target.SNI, errRec.EndpointKey)
	}
}

func TestScannerWriteAtomicFileSymlinkTraversalHardening(t *testing.T) {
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

	for _, tc := range []struct {
		name   string
		target string
	}{
		{"link_new_sub", workDir + "/link/new_sub/out.jsonl"},
		{"link_existing_sub", workDir + "/link/existing_sub/secret.txt"},
		{"link_dotdot_sibling", workDir + "/link/../sibling.txt"},
		{"trailing_slash_dir", workDir + "/trailing_slash_dir/"},
		{"nonexistent_dotdot_sibling", workDir + "/nonexistent/../sibling.txt"},
	} {
		called := false
		err := WriteAtomicFile(tc.target, func(w io.Writer) error {
			called = true
			_, werr := w.Write([]byte("PWNED"))
			return werr
		})
		if err == nil {
			t.Fatalf("%s: expected scanner.WriteAtomicFile(%q) to fail, got nil", tc.name, tc.target)
		}
		if called {
			t.Fatalf("%s: writeFn must not be invoked when %q is rejected", tc.name, tc.target)
		}
	}

	for _, absent := range []string{
		filepath.Join(victimDir, "new_sub"),
		filepath.Join(workDir, "trailing_slash_dir"),
		filepath.Join(workDir, "nonexistent"),
	} {
		if _, err := os.Lstat(absent); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %q to remain absent, got err=%v", absent, err)
		}
	}
	if data, err := os.ReadFile(secretPath); err != nil || string(data) != "KEEP" {
		t.Fatalf("victim secret.txt mutated: got %q err=%v", string(data), err)
	}
	if data, err := os.ReadFile(siblingPath); err != nil || string(data) != "SIBLING_KEEP" {
		t.Fatalf("work sibling.txt mutated: got %q err=%v", string(data), err)
	}

	// Legitimate nested non-symlink parent creation succeeds with 0600 permissions.
	validOut := filepath.Join(workDir, "nested", "scan.jsonl")
	if err := WriteAtomicFile(validOut, func(w io.Writer) error {
		_, werr := w.Write([]byte("{\"ok\":true}\n"))
		return werr
	}); err != nil {
		t.Fatalf("expected scanner.WriteAtomicFile into real nested dir to succeed, got %v", err)
	}
	fi, err := os.Stat(validOut)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected mode 0600, got %#o", fi.Mode().Perm())
	}
}
func TestSelectPinnedIPPermutationInvarianceAndNonMutation(t *testing.T) {
	// 1. Dual-stack permutation invariance (IPv4-first)
	t.Run("dualStackIPv4FirstInvariance", func(t *testing.T) {
		want := netip.MustParseAddr("127.0.0.1")
		for _, addrs := range [][]string{
			{"::1", "127.0.0.1"},
			{"127.0.0.1", "::1"},
		} {
			parsed := make([]netip.Addr, 0, len(addrs))
			for _, raw := range addrs {
				parsed = append(parsed, netip.MustParseAddr(raw))
			}
			// Snapshot for non-mutation check
			before := make([]netip.Addr, len(parsed))
			copy(before, parsed)
			got, err := selectPinnedIP("dualstack.example", parsed, target.Exclusions{})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != want {
				t.Fatalf("expected %s, got %s", want, got)
			}
			// Non-mutation assertion
			for i, a := range parsed {
				if a != before[i] {
					t.Fatalf("input mutated at index %d: before=%s after=%s", i, before[i], a)
				}
			}
		}
	})

	// 2. Multi-homed dual-stack permutations
	t.Run("multiHomedDualStackInvariance", func(t *testing.T) {
		want := netip.MustParseAddr("198.51.100.5")
		for _, addrs := range [][]string{
			{"2001:db8::9", "198.51.100.20", "2001:db8::1", "198.51.100.5"},
			{"198.51.100.20", "198.51.100.5", "2001:db8::1", "2001:db8::9"},
			{"198.51.100.5", "2001:db8::9", "198.51.100.20", "2001:db8::1"},
		} {
			parsed := make([]netip.Addr, 0, len(addrs))
			for _, raw := range addrs {
				parsed = append(parsed, netip.MustParseAddr(raw))
			}
			before := make([]netip.Addr, len(parsed))
			copy(before, parsed)
			got, err := selectPinnedIP("multi.example", parsed, target.Exclusions{})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != want {
				t.Fatalf("expected %s, got %s", want, got)
			}
			for i, a := range parsed {
				if a != before[i] {
					t.Fatalf("input mutated at index %d: before=%s after=%s", i, before[i], a)
				}
			}
		}
	})

	// 3. 4-in-6 mapped IPv4 unmapping & dual-stack ordering
	t.Run("fourInSixUnmappingInvariance", func(t *testing.T) {
		want := netip.MustParseAddr("198.51.100.5")
		for _, addrs := range [][]string{
			{"2001:db8::1", "::ffff:198.51.100.5"},
			{"::ffff:198.51.100.5", "2001:db8::1"},
		} {
			parsed := make([]netip.Addr, 0, len(addrs))
			for _, raw := range addrs {
				parsed = append(parsed, netip.MustParseAddr(raw))
			}
			before := make([]netip.Addr, len(parsed))
			copy(before, parsed)
			got, err := selectPinnedIP("mapped.example", parsed, target.Exclusions{})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != want {
				t.Fatalf("expected %s, got %s", want, got)
			}
			if !got.Is4() || got.Is4In6() {
				t.Fatalf("expected pure IPv4, got Is4=%v Is4In6=%v", got.Is4(), got.Is4In6())
			}
			for i, a := range parsed {
				if a != before[i] {
					t.Fatalf("input mutated at index %d: before=%s after=%s", i, before[i], a)
				}
			}
		}
	})

	// 4. IPv6-only deterministic canonical ordering
	t.Run("ipv6OnlyCanonicalInvariance", func(t *testing.T) {
		want := netip.MustParseAddr("2001:db8::2")
		for _, addrs := range [][]string{
			{"2001:db8::b", "2001:db8::2", "2001:db8::a"},
			{"2001:db8::a", "2001:db8::b", "2001:db8::2"},
			{"2001:db8::2", "2001:db8::a", "2001:db8::b"},
		} {
			parsed := make([]netip.Addr, 0, len(addrs))
			for _, raw := range addrs {
				parsed = append(parsed, netip.MustParseAddr(raw))
			}
			before := make([]netip.Addr, len(parsed))
			copy(before, parsed)
			got, err := selectPinnedIP("ipv6only.example", parsed, target.Exclusions{})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != want {
				t.Fatalf("expected %s, got %s", want, got)
			}
			for i, a := range parsed {
				if a != before[i] {
					t.Fatalf("input mutated at index %d: before=%s after=%s", i, before[i], a)
				}
			}
		}
	})

	// 5. Non-zoned selection when zoned IPv6 is present without exclusion
	t.Run("zonedIPv6NonMutation", func(t *testing.T) {
		want := netip.MustParseAddr("2001:db8::5")
		for _, addrs := range [][]string{
			{"fe80::1%eth0", "2001:db8::5"},
			{"2001:db8::5", "fe80::1%eth0"},
		} {
			parsed := make([]netip.Addr, 0, len(addrs))
			for _, raw := range addrs {
				parsed = append(parsed, netip.MustParseAddr(raw))
			}
			before := make([]netip.Addr, len(parsed))
			copy(before, parsed)
			got, err := selectPinnedIP("zoned.example", parsed, target.Exclusions{})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != want {
				t.Fatalf("expected %s, got %s", want, got)
			}
			for i, a := range parsed {
				if a != before[i] {
					t.Fatalf("input mutated at index %d: before=%s after=%s", i, before[i], a)
				}
			}
		}
	})

	// 6. Fail-closed permutation tests
	t.Run("failClosedPermutations", func(t *testing.T) {
		excl4In6, err := target.CompileExclusions([]string{"::ffff:0:0/95"})
		if err != nil {
			t.Fatal(err)
		}
		for _, addrs := range [][]string{
			{"198.51.100.5", "::ffff:127.0.0.1"},
			{"::ffff:127.0.0.1", "198.51.100.5"},
		} {
			parsed := make([]netip.Addr, 0, len(addrs))
			for _, raw := range addrs {
				parsed = append(parsed, netip.MustParseAddr(raw))
			}
			_, serr := selectPinnedIP("mappedexcl.example", parsed, excl4In6)
			if serr == nil {
				t.Fatalf("expected fail-closed error for %v, got nil", addrs)
			}
			if !strings.Contains(serr.Error(), "excluded by --exclude") {
				t.Fatalf("expected 'excluded by --exclude' in %v, got %v", addrs, serr)
			}
		}

		exclLinkLocal, err := target.CompileExclusions([]string{"fe80::/10"})
		if err != nil {
			t.Fatal(err)
		}
		zonedAddrs := []netip.Addr{
			netip.MustParseAddr("198.51.100.5"),
			netip.MustParseAddr("fe80::1%eth0"),
		}
		_, serr := selectPinnedIP("zonedexcl.example", zonedAddrs, exclLinkLocal)
		if serr == nil {
			t.Fatalf("expected fail-closed error for zoned link-local, got nil")
		}
		if !strings.Contains(serr.Error(), "excluded by --exclude") {
			t.Fatalf("expected 'excluded by --exclude' for zoned link-local, got %v", serr)
		}
	})
}
