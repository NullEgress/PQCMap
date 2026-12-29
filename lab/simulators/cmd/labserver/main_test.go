package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NullEgress/PQCMap/internal/quicprobe"
	"github.com/NullEgress/PQCMap/internal/quicwire"
	"github.com/NullEgress/PQCMap/internal/schema"
	"github.com/NullEgress/PQCMap/internal/starttls"
	"github.com/NullEgress/PQCMap/internal/tlsprobe"
	"github.com/NullEgress/PQCMap/internal/tlswire"
)

func generateTestCertKeyPEM(t *testing.T) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "labserver.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestLoadX509KeyPairSafeHardening(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM := generateTestCertKeyPEM(t)

	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := loadX509KeyPairSafe(certPath, keyPath); err != nil {
		t.Fatalf("expected valid regular cert/key pair accepted, got %v", err)
	}

	// Setup victim, work/link, and work/real for ancestor-symlink and physical ".." checks.
	victimSub := filepath.Join(dir, "victim", "sub")
	if err := os.MkdirAll(victimSub, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{filepath.Join(dir, "victim"), victimSub} {
		if err := os.WriteFile(filepath.Join(d, "cert.pem"), certPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "key.pem"), keyPEM, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	workDir := filepath.Join(dir, "work")
	if err := os.MkdirAll(filepath.Join(workDir, "real"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "sibling-cert.pem"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "sibling-key.pem"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "victim"), filepath.Join(workDir, "link")); err != nil {
		t.Fatal(err)
	}
	leafCertLink := filepath.Join(workDir, "cert-link.pem")
	if err := os.Symlink(certPath, leafCertLink); err != nil {
		t.Fatal(err)
	}
	leafKeyLink := filepath.Join(workDir, "key-link.pem")
	if err := os.Symlink(keyPath, leafKeyLink); err != nil {
		t.Fatal(err)
	}

	sep := string(os.PathSeparator)
	for _, tc := range []struct {
		name string
		cert string
		key  string
	}{
		{"leaf_cert_symlink", leafCertLink, keyPath},
		{"leaf_key_symlink", certPath, leafKeyLink},
		{"cert_trailing_slash", certPath + sep, keyPath},
		{"key_trailing_slash", certPath, keyPath + sep},
		{"cert_directory", workDir, keyPath},
		{"ancestor_link_cert", workDir + sep + "link" + sep + "cert.pem", keyPath},
		{"ancestor_link_sub_cert", workDir + sep + "link" + sep + "sub" + sep + "cert.pem", keyPath},
		{"ancestor_link_dotdot_cert", workDir + sep + "link" + sep + ".." + sep + "sibling-cert.pem", keyPath},
		{"ancestor_link_key", certPath, workDir + sep + "link" + sep + "key.pem"},
		{"ancestor_link_sub_key", certPath, workDir + sep + "link" + sep + "sub" + sep + "key.pem"},
		{"ancestor_link_dotdot_key", certPath, workDir + sep + "link" + sep + ".." + sep + "sibling-key.pem"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := loadX509KeyPairSafe(tc.cert, tc.key); err == nil {
				t.Fatalf("expected loadX509KeyPairSafe(%q, %q) rejected, got nil", tc.cert, tc.key)
			}
		})
	}

	// Real physical work/real/../sibling-{cert,key}.pem must succeed.
	if _, err := loadX509KeyPairSafe(
		workDir+sep+"real"+sep+".."+sep+"sibling-cert.pem",
		workDir+sep+"real"+sep+".."+sep+"sibling-key.pem",
	); err != nil {
		t.Fatalf("expected physical work/real/../sibling cert/key accepted, got %v", err)
	}

	// Oversized (> maxKeyPairFileBytes) file must be rejected cleanly.
	hugeCert := filepath.Join(dir, "huge-cert.pem")
	padded := append(bytes.Repeat([]byte("# comment\n"), (maxKeyPairFileBytes/10)+16), certPEM...)
	if err := os.WriteFile(hugeCert, padded, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadX509KeyPairSafe(hugeCert, keyPath); err == nil {
		t.Fatal("expected oversized cert file (>1 MiB) rejected")
	}

	// FIFO (named pipe) with no writer must reject immediately (<500ms) without blocking.
	if runtime.GOOS != "windows" {
		fifoPath := filepath.Join(dir, "cert.fifo")
		if out, merr := exec.Command("mkfifo", fifoPath).CombinedOutput(); merr != nil {
			t.Fatalf("mkfifo failed: %v (%s)", merr, string(out))
		}
		for _, pair := range [][2]string{{fifoPath, keyPath}, {certPath, fifoPath}} {
			done := make(chan error, 1)
			start := time.Now()
			go func(c, k string) {
				_, lerr := loadX509KeyPairSafe(c, k)
				done <- lerr
			}(pair[0], pair[1])
			select {
			case lerr := <-done:
				if lerr == nil {
					t.Fatalf("expected FIFO rejected for pair %v", pair)
				}
				if elapsed := time.Since(start); elapsed >= 500*time.Millisecond {
					t.Fatalf("expected FIFO rejection in <500ms, took %v", elapsed)
				}
			case <-time.After(500 * time.Millisecond):
				t.Fatalf("loadX509KeyPairSafe(%q, %q) blocked on FIFO (>=500ms)", pair[0], pair[1])
			}
		}
	}
}

func generateTestRSACertKeyPEM(t *testing.T) ([]byte, []byte) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "labserver-rsa.test"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestValidateMTULimit(t *testing.T) {
	t.Parallel()
	invalid := []int{0, -1, 63, 16385, -99999, 65536}
	for _, v := range invalid {
		if err := validateMTULimit(v); err == nil {
			t.Fatalf("expected validateMTULimit(%d) to reject, got nil", v)
		}
		if err := validateMiddleboxConfig("mtu-mb", "127.0.0.1:18444", "127.0.0.1:18443", v); err == nil {
			t.Fatalf("expected validateMiddleboxConfig with mtuLimit=%d to reject, got nil", v)
		}
	}
	valid := []int{64, 1200, 16384}
	for _, v := range valid {
		if err := validateMTULimit(v); err != nil {
			t.Fatalf("expected validateMTULimit(%d) to accept, got %v", v, err)
		}
		if err := validateMiddleboxConfig("mtu-mb", "127.0.0.1:18444", "127.0.0.1:18443", v); err != nil {
			t.Fatalf("expected validateMiddleboxConfig with mtuLimit=%d to accept, got %v", v, err)
		}
	}
}

func TestMiddleboxSelfLoopRejection(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		listen   string
		upstream string
		wantErr  bool
	}{
		{"exact_match_ipv4", "127.0.0.1:18443", "127.0.0.1:18443", true},
		{"exact_match_hostname", "pqc-cnsa2-proxy:8443", "pqc-cnsa2-proxy:8443", true},
		{"wildcard_to_loopback", ":18443", "127.0.0.1:18443", true},
		{"wildcard_to_localhost", "0.0.0.0:18443", "localhost:18443", true},
		{"loopback_to_localhost", "127.0.0.1:18443", "localhost:18443", true},
		{"ipv6_wildcard_to_loopback", "[::]:18443", "[::1]:18443", true},
		{"empty_upstream", "127.0.0.1:18443", "", true},
		{"empty_listen", "", "127.0.0.1:18443", true},
		{"zero_upstream_port", "127.0.0.1:18444", "127.0.0.1:0", true},
		{"distinct_ports", "127.0.0.1:18444", "127.0.0.1:18443", false},
		{"wildcard_listen_remote_host", ":8443", "pqc-cnsa2-proxy:8443", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateMiddleboxConfig("mtu-mb", tc.listen, tc.upstream, 1200)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for %s: %v", tc.name, err)
			}
		})
	}

	// Verify startMiddleboxListener also fails closed on self-loop before serving.
	if ln, err := startMiddleboxListener("dpi-mb", "127.0.0.1:28443", "localhost:28443", 1200); err == nil {
		_ = ln.Close()
		t.Fatal("expected startMiddleboxListener to reject self-looping upstream")
	}
}

func buildTestClientHelloRecords(t *testing.T, totalHandshakeBytes int, groupCodepoint uint16, recordChunkSizes []int) ([]byte, []byte) {
	t.Helper()
	// Minimum valid ClientHello with supported_groups(8 B) + key_share(42 B) + padding(>=4 B):
	// 4 (hs hdr) + 2 (ver) + 32 (random) + 1 (sid=0) + 4 (cipher_suites) + 2 (comp) + 2 (ext_len) + 54 = 101 B.
	if totalHandshakeBytes < 104 {
		t.Fatalf("totalHandshakeBytes %d must be >= 104", totalHandshakeBytes)
	}
	bodyLen := totalHandshakeBytes - 4

	// Fixed prefix before extensions_length:
	// legacy_version(2) + random(32) + sid_len(1) + cs_len(2)+cs(2) + comp_len(1)+comp(1) = 41 bytes.
	const fixedPrefixLen = 41
	extTotalLen := bodyLen - fixedPrefixLen - 2

	// 1. supported_groups (0x000a): ext_hdr(4) + list_len(2) + group(2) = 8 bytes.
	supportedGroups := make([]byte, 8)
	binary.BigEndian.PutUint16(supportedGroups[0:2], 0x000a)
	binary.BigEndian.PutUint16(supportedGroups[2:4], 4)
	binary.BigEndian.PutUint16(supportedGroups[4:6], 2)
	binary.BigEndian.PutUint16(supportedGroups[6:8], groupCodepoint)

	// 2. key_share (0x0033): ext_hdr(4) + entries_len(2) + group(2) + klen(2) + key(32) = 42 bytes.
	keyShare := make([]byte, 42)
	binary.BigEndian.PutUint16(keyShare[0:2], 0x0033)
	binary.BigEndian.PutUint16(keyShare[2:4], 38)
	binary.BigEndian.PutUint16(keyShare[4:6], 36)
	binary.BigEndian.PutUint16(keyShare[6:8], groupCodepoint)
	binary.BigEndian.PutUint16(keyShare[8:10], 32)
	for i := range 32 {
		keyShare[10+i] = byte(i + 1)
	}

	// 3. RFC 7685 padding (0x0015): ext_hdr(4) + zeros(paddingDataLen).
	paddingDataLen := extTotalLen - len(supportedGroups) - len(keyShare) - 4
	if paddingDataLen < 0 {
		t.Fatalf("negative paddingDataLen %d for totalHandshakeBytes=%d", paddingDataLen, totalHandshakeBytes)
	}
	padding := make([]byte, 4+paddingDataLen)
	binary.BigEndian.PutUint16(padding[0:2], 0x0015)
	binary.BigEndian.PutUint16(padding[2:4], uint16(paddingDataLen))

	extensions := make([]byte, 0, extTotalLen)
	extensions = append(extensions, supportedGroups...)
	extensions = append(extensions, keyShare...)
	extensions = append(extensions, padding...)
	if len(extensions) != extTotalLen {
		t.Fatalf("extensions length %d != want %d", len(extensions), extTotalLen)
	}

	fullMsg := make([]byte, totalHandshakeBytes)
	fullMsg[0] = 0x01 // HandshakeType client_hello
	fullMsg[1] = byte(bodyLen >> 16)
	fullMsg[2] = byte(bodyLen >> 8)
	fullMsg[3] = byte(bodyLen)

	pos := 4
	binary.BigEndian.PutUint16(fullMsg[pos:pos+2], 0x0303)
	pos += 2
	for i := range 32 {
		fullMsg[pos+i] = byte(i)
	}
	pos += 32
	fullMsg[pos] = 0 // legacy_session_id len = 0
	pos++
	binary.BigEndian.PutUint16(fullMsg[pos:pos+2], 2)
	pos += 2
	fullMsg[pos] = 0x13
	fullMsg[pos+1] = 0x02 // TLS_AES_256_GCM_SHA384
	pos += 2
	fullMsg[pos] = 1
	pos++
	fullMsg[pos] = 0x00
	pos++
	binary.BigEndian.PutUint16(fullMsg[pos:pos+2], uint16(len(extensions)))
	pos += 2
	copy(fullMsg[pos:], extensions)

	var records []byte
	off := 0
	sumChunks := 0
	for _, chunkSize := range recordChunkSizes {
		sumChunks += chunkSize
		if off+chunkSize > len(fullMsg) {
			t.Fatalf("recordChunkSizes sum exceeds ClientHello length %d", len(fullMsg))
		}
		chunk := fullMsg[off : off+chunkSize]
		records = append(records, 0x16, 0x03, 0x03, byte(len(chunk)>>8), byte(len(chunk)))
		records = append(records, chunk...)
		off += chunkSize
	}
	if sumChunks != len(fullMsg) {
		t.Fatalf("recordChunkSizes sum %d != totalHandshakeBytes %d", sumChunks, len(fullMsg))
	}
	return fullMsg, records
}

func TestMiddleboxAdversarialFragmentationAndFlood(t *testing.T) {
	t.Parallel()

	pqcCH, pqcFragRecords := buildTestClientHelloRecords(t, 1600, 0x11ec, []int{500, 500, 600})
	if !tlswire.ClientHelloHasPQCGroup(pqcCH) {
		t.Fatal("expected 1600 B X25519MLKEM768 ClientHello recognized by tlswire.ClientHelloHasPQCGroup")
	}
	classicalCH, classicalRecords := buildTestClientHelloRecords(t, 200, 0x001d, []int{200})
	if tlswire.ClientHelloHasPQCGroup(classicalCH) {
		t.Fatal("expected 200 B classical X25519 ClientHello not flagged as PQC")
	}

	upstreamLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var upstreamAccepted atomic.Int64
	var upstreamReadBytes atomic.Int64
	upstreamDone := make(chan struct{})
	go func() {
		defer close(upstreamDone)
		for {
			conn, aerr := upstreamLn.Accept()
			if aerr != nil {
				return
			}
			upstreamAccepted.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(500 * time.Millisecond))
				// Read initial forwarded ClientHello, reply with marker, then drain bounded bytes.
				hdr := make([]byte, 5)
				if _, rerr := io.ReadFull(c, hdr); rerr != nil {
					return
				}
				recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
				body := make([]byte, recLen)
				if _, rerr := io.ReadFull(c, body); rerr != nil {
					return
				}
				upstreamReadBytes.Add(int64(5 + recLen))
				_, _ = io.WriteString(c, "UPSTREAM_OK")
				n, _ := io.Copy(io.Discard, c)
				upstreamReadBytes.Add(n)
			}(conn)
		}
	}()

	mtuLn, err := startMiddleboxListener("mtu-mb", "127.0.0.1:0", upstreamLn.Addr().String(), 1200)
	if err != nil {
		_ = upstreamLn.Close()
		t.Fatal(err)
	}
	mtuDone := make(chan error, 1)
	go func() {
		mtuDone <- serveMiddleboxListener(mtuLn, "mtu-mb", upstreamLn.Addr().String(), 1200, 450*time.Millisecond, 400*time.Millisecond)
	}()

	dpiLn, err := startMiddleboxListener("dpi-mb", "127.0.0.1:0", upstreamLn.Addr().String(), 1200)
	if err != nil {
		_ = mtuLn.Close()
		_ = upstreamLn.Close()
		t.Fatal(err)
	}
	dpiDone := make(chan error, 1)
	go func() {
		dpiDone <- serveMiddleboxListener(dpiLn, "dpi-mb", upstreamLn.Addr().String(), 1200, 450*time.Millisecond, 400*time.Millisecond)
	}()

	t.Cleanup(func() {
		_ = dpiLn.Close()
		_ = mtuLn.Close()
		_ = upstreamLn.Close()
		<-dpiDone
		<-mtuDone
		<-upstreamDone
	})

	t.Run("fragmented_1600B_pqc_blackholed_by_mtu_and_reset_by_dpi", func(t *testing.T) {
		before := upstreamAccepted.Load()

		// 1. mtu-mb MUST silently blackhole 3-record (500+500+600 B) 1600 B ClientHello (strict read timeout, NOT immediate RST/EOF).
		mtuClient, err := net.Dial("tcp", mtuLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer mtuClient.Close()

		if err := mtuClient.SetWriteDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, err := mtuClient.Write(pqcFragRecords); err != nil {
			t.Fatalf("write fragmented ClientHello to mtu-mb: %v", err)
		}
		if err := mtuClient.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		n, rerr := mtuClient.Read(buf)
		if n != 0 {
			t.Fatalf("expected 0 bytes from mtu-mb blackhole, got %d", n)
		}
		netErr, ok := rerr.(net.Error)
		if !ok || !netErr.Timeout() {
			t.Fatalf("expected silent blackhole read timeout on mtu-mb, got %T: %v", rerr, rerr)
		}
		_ = mtuClient.Close()
		if got := upstreamAccepted.Load() - before; got != 0 {
			t.Fatalf("expected 0 upstream connections from mtu-mb blackhole, got %d", got)
		}

		// 2. dpi-mb MUST reassemble the 3 records, detect X25519MLKEM768, and immediately close/RST (non-timeout).
		dpiClient, err := net.Dial("tcp", dpiLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer dpiClient.Close()

		if err := dpiClient.SetDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, err := dpiClient.Write(pqcFragRecords); err != nil {
			t.Fatalf("write fragmented ClientHello to dpi-mb: %v", err)
		}
		n2, rerr2 := dpiClient.Read(buf)
		if rerr2 == nil {
			t.Fatalf("expected RST/EOF from dpi-mb, got %d bytes without error", n2)
		}
		if ne, isNet := rerr2.(net.Error); isNet && ne.Timeout() {
			t.Fatalf("expected immediate RST/close from dpi-mb, got timeout: %v", rerr2)
		}
		if n2 != 0 {
			t.Fatalf("expected 0 bytes from dpi-mb reset, got %d", n2)
		}
		if got := upstreamAccepted.Load() - before; got != 0 {
			t.Fatalf("expected 0 upstream connections from dpi-mb reset, got %d", got)
		}
	})

	t.Run("classical_200B_clienthello_passes_through_both", func(t *testing.T) {
		before := upstreamAccepted.Load()
		for _, target := range []struct {
			name string
			addr string
		}{
			{"mtu-mb", mtuLn.Addr().String()},
			{"dpi-mb", dpiLn.Addr().String()},
		} {
			client, err := net.Dial("tcp", target.addr)
			if err != nil {
				t.Fatalf("dial %s: %v", target.name, err)
			}
			_ = client.SetDeadline(time.Now().Add(time.Second))
			if _, err := client.Write(classicalRecords); err != nil {
				_ = client.Close()
				t.Fatalf("write classical ClientHello to %s: %v", target.name, err)
			}
			if tc, ok := client.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			resp, err := io.ReadAll(client)
			_ = client.Close()
			if err != nil {
				t.Fatalf("read upstream reply via %s: %v", target.name, err)
			}
			if string(resp) != "UPSTREAM_OK" {
				t.Fatalf("via %s: got %q, want %q", target.name, string(resp), "UPSTREAM_OK")
			}
		}
		if got := upstreamAccepted.Load() - before; got != 2 {
			t.Fatalf("expected 2 upstream connections for classical passthrough, got %d", got)
		}
	})

	t.Run("non_tls_http_request_immediately_closed_without_stalling", func(t *testing.T) {
		before := upstreamAccepted.Load()
		for _, addr := range []string{mtuLn.Addr().String(), dpiLn.Addr().String()} {
			start := time.Now()
			client, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			_ = client.SetDeadline(time.Now().Add(300 * time.Millisecond))
			if _, err := client.Write([]byte("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")); err != nil {
				_ = client.Close()
				t.Fatalf("write HTTP payload: %v", err)
			}
			buf := make([]byte, 64)
			n, rerr := client.Read(buf)
			_ = client.Close()
			if rerr == nil {
				t.Fatalf("expected immediate close on non-TLS payload, got %d bytes", n)
			}
			if ne, isNet := rerr.(net.Error); isNet && ne.Timeout() {
				t.Fatalf("non-TLS payload stalled until read timeout (%v)", rerr)
			}
			if elapsed := time.Since(start); elapsed >= 150*time.Millisecond {
				t.Fatalf("non-TLS rejection stalled for %v (want <150ms)", elapsed)
			}
		}
		if got := upstreamAccepted.Load() - before; got != 0 {
			t.Fatalf("expected 0 upstream connections on non-TLS HTTP traffic, got %d", got)
		}
	})

	t.Run("hostile_10MiB_flood_terminates_under_bounded_cap", func(t *testing.T) {
		// Vector 1: 1600 B PQC ClientHello + 10 MiB flood into mtu-mb blackhole drain.
		before := upstreamAccepted.Load()
		client, err := net.Dial("tcp", mtuLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := client.Write(pqcFragRecords); err != nil {
			_ = client.Close()
			t.Fatalf("write initial PQC records: %v", err)
		}
		chunk := make([]byte, 32*1024)
		const tenMiB = 10 * 1024 * 1024
		var written int
		var writeErr error
		for written < tenMiB {
			n, werr := client.Write(chunk)
			written += n
			if werr != nil {
				writeErr = werr
				break
			}
		}
		_ = client.Close()
		if writeErr == nil {
			t.Fatalf("expected 10 MiB flood write into mtu-mb to terminate early on bounded close, wrote all %d bytes", written)
		}
		if got := upstreamAccepted.Load() - before; got != 0 {
			t.Fatalf("expected 0 upstream connections during PQC blackhole flood, got %d", got)
		}

		// Vector 2: 200 B classical ClientHello + 10 MiB passthrough flood capped by wireguard.BoundedConn.
		beforeBytes := upstreamReadBytes.Load()
		relayClient, err := net.Dial("tcp", mtuLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = relayClient.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := relayClient.Write(classicalRecords); err != nil {
			_ = relayClient.Close()
			t.Fatalf("write classical records: %v", err)
		}
		written = 0
		writeErr = nil
		for written < tenMiB {
			n, werr := relayClient.Write(chunk)
			written += n
			if werr != nil {
				writeErr = werr
				break
			}
		}
		_ = relayClient.Close()
		if writeErr == nil {
			t.Fatalf("expected 10 MiB passthrough flood to be cut off by BoundedConn, wrote all %d bytes", written)
		}
		if forwarded := upstreamReadBytes.Load() - beforeBytes; forwarded > maxMiddleboxConnBytes {
			t.Fatalf("upstream received %d bytes during passthrough flood, exceeding maxMiddleboxConnBytes (%d)", forwarded, maxMiddleboxConnBytes)
		}
	})
}

func TestTLSServerModesEphemeral(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	ecdsaCertPEM, ecdsaKeyPEM := generateTestCertKeyPEM(t)
	ecdsaCertPath := filepath.Join(dir, "ecdsa-cert.pem")
	ecdsaKeyPath := filepath.Join(dir, "ecdsa-key.pem")
	if err := os.WriteFile(ecdsaCertPath, ecdsaCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ecdsaKeyPath, ecdsaKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	rsaCertPEM, rsaKeyPEM := generateTestRSACertKeyPEM(t)
	rsaCertPath := filepath.Join(dir, "rsa-cert.pem")
	rsaKeyPath := filepath.Join(dir, "rsa-key.pem")
	if err := os.WriteFile(rsaCertPath, rsaCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rsaKeyPath, rsaKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		mode     string
		certPath string
		keyPath  string
		wantVer  uint16
	}{
		{"cnsa2", ecdsaCertPath, ecdsaKeyPath, tls.VersionTLS13},
		{"hybrid-partial", rsaCertPath, rsaKeyPath, tls.VersionTLS13},
		{"legacy", rsaCertPath, rsaKeyPath, tls.VersionTLS12},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			ln, err := newTLSServerListener(tc.mode, "127.0.0.1:0", tc.certPath, tc.keyPath)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				done <- serveTLSListener(ln, 2*time.Second)
			}()
			t.Cleanup(func() {
				_ = ln.Close()
				<-done
			})

			roots := x509.NewCertPool()
			if tc.certPath == ecdsaCertPath {
				roots.AppendCertsFromPEM(ecdsaCertPEM)
			} else {
				roots.AppendCertsFromPEM(rsaCertPEM)
			}

			dialer := &net.Dialer{Timeout: 2 * time.Second}
			client, err := tls.DialWithDialer(dialer, "tcp", ln.Addr().String(), &tls.Config{
				RootCAs:    roots,
				ServerName: "localhost",
				// Verify certificate chain manually for ECDSA CN-only fixture while verifying RSA SANs directly.
				InsecureSkipVerify: tc.certPath == ecdsaCertPath,
				NextProtos:         []string{"http/1.1"},
			})
			if err != nil {
				t.Fatalf("tls.DialWithDialer(%s) failed: %v", tc.mode, err)
			}
			if gotVer := client.ConnectionState().Version; gotVer != tc.wantVer {
				_ = client.Close()
				t.Fatalf("mode %s negotiated TLS version 0x%04x, want 0x%04x", tc.mode, gotVer, tc.wantVer)
			}
			resp, err := io.ReadAll(client)
			_ = client.Close()
			if err != nil {
				t.Fatalf("read response (%s): %v", tc.mode, err)
			}
			if !strings.Contains(string(resp), "HTTP/1.1 200 OK") {
				t.Fatalf("expected HTTP/1.1 200 OK in %s, got %q", tc.mode, string(resp))
			}
		})
	}
}
func waitTimer(d time.Duration) {
	timer := time.NewTimer(d)
	<-timer.C
}

func generateTestMLDSA87ChainPEM(t *testing.T) (certPEM, keyPEM []byte, roots *x509.CertPool, totalDER int) {
	t.Helper()
	now := time.Now().UTC()
	roots = x509.NewCertPool()

	rootPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(101),
		Subject:               pkix.Name{CommonName: "PQCMap Test ML-DSA-87 Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
		SignatureAlgorithm:    x509.MLDSA87,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootPriv.PublicKey(), rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(rootCert)
	totalDER += len(rootDER)

	interPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(102),
		Subject:               pkix.Name{CommonName: "PQCMap Test ML-DSA-87 Intermediate CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
		SignatureAlgorithm:    x509.MLDSA87,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, interPriv.PublicKey(), rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	interCert, err := x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatal(err)
	}
	totalDER += len(interDER)

	leafPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(103),
		Subject:            pkix.Name{CommonName: "localhost"},
		NotBefore:          now.Add(-time.Hour),
		NotAfter:           now.Add(24 * time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:           []string{"localhost"},
		IPAddresses:        []net.IP{net.IPv4(127, 0, 0, 1)},
		SignatureAlgorithm: x509.MLDSA87,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, interCert, leafPriv.PublicKey(), interPriv)
	if err != nil {
		t.Fatal(err)
	}
	totalDER += len(leafDER)

	certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})...)
	certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: interDER})...)
	certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})...)

	keyDER, err := x509.MarshalPKCS8PrivateKey(leafPriv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	if totalDER < 20*1024 {
		t.Fatalf("expected ~22 KB ML-DSA-87 3-cert chain (>= %d B), got %d B", 20*1024, totalDER)
	}
	return certPEM, keyPEM, roots, totalDER
}

func TestLAB12IPSRateLimitAndMTUMiddlebox(t *testing.T) {
	t.Run("validateIPSWindow", func(t *testing.T) {
		invalid := []time.Duration{0, -time.Second, 49 * time.Millisecond, 10*time.Second + time.Nanosecond, 11 * time.Second}
		for _, d := range invalid {
			if err := validateIPSWindow(d); err == nil {
				t.Fatalf("expected error for window %v, got nil", d)
			}
		}
		valid := []time.Duration{50 * time.Millisecond, 600 * time.Millisecond, 10 * time.Second}
		for _, d := range valid {
			if err := validateIPSWindow(d); err != nil {
				t.Fatalf("expected nil for window %v, got %v", d, err)
			}
		}
	})

	t.Run("validateIPSMiddleboxConfigSelfLoop", func(t *testing.T) {
		cases := []struct {
			listen, upstream string
			wantErr          bool
		}{
			{"127.0.0.1:18443", "127.0.0.1:18443", true},
			{"127.0.0.1:18443", "localhost:18443", true},
			{":18443", "localhost:18443", true},
			{"0.0.0.0:18443", "127.0.0.1:18443", true},
			{"[::]:18443", "[::1]:18443", true},
			{"127.0.0.1:18444", "127.0.0.1:18443", false},
		}
		for _, c := range cases {
			err := validateIPSMiddleboxConfig(c.listen, c.upstream, 600*time.Millisecond)
			if c.wantErr && err == nil {
				t.Fatalf("expected self-loop rejection for listen=%s upstream=%s", c.listen, c.upstream)
			}
			if !c.wantErr && err != nil {
				t.Fatalf("unexpected error for listen=%s upstream=%s: %v", c.listen, c.upstream, err)
			}
		}
	})

	t.Run("ipsRateTrackerCardinalityAndConcurrency", func(t *testing.T) {
		// Deterministic 10,000 synthetic source IPs cardinality & TTL eviction verification.
		baseTime := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
		tracker := newIPSRateTracker(600*time.Millisecond, maxTrackedIPs)
		for i := range 10000 {
			ip := fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
			if !tracker.allowAt(ip, baseTime.Add(time.Duration(i)*time.Microsecond)) {
				t.Fatalf("expected first request for synthetic IP %s allowed", ip)
			}
			if c := tracker.count(); c > maxTrackedIPs {
				t.Fatalf("tracker count %d exceeded maxTrackedIPs (%d) at ip #%d", c, maxTrackedIPs, i)
			}
		}
		if c := tracker.count(); c != maxTrackedIPs {
			t.Fatalf("expected saturated tracker count %d, got %d", maxTrackedIPs, c)
		}
		// Advance past TTL: one new allow must evict all expired entries.
		if !tracker.allowAt("192.0.2.1", baseTime.Add(2*time.Second)) {
			t.Fatal("expected allow after TTL expiry")
		}
		if c := tracker.count(); c != 1 {
			t.Fatalf("expected count 1 after TTL eviction, got %d", c)
		}

		// Concurrent -race stress test across goroutines.
		raceTracker := newIPSRateTracker(50*time.Millisecond, maxTrackedIPs)
		var wg sync.WaitGroup
		for g := range 16 {
			wg.Add(1)
			go func(worker int) {
				defer wg.Done()
				for j := range 200 {
					ip := fmt.Sprintf("172.16.%d.%d", worker, j)
					_ = raceTracker.allow(ip)
					if c := raceTracker.count(); c > maxTrackedIPs {
						t.Errorf("concurrent count %d exceeded maxTrackedIPs (%d)", c, maxTrackedIPs)
					}
				}
			}(g)
		}
		wg.Wait()
	})

	dir := t.TempDir()
	rsaCertPEM, rsaKeyPEM := generateTestRSACertKeyPEM(t)
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, rsaCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, rsaKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	upstreamLn, err := newTLSServerListener("cnsa2", "127.0.0.1:0", certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	upstreamDone := make(chan error, 1)
	go func() {
		upstreamDone <- serveTLSListener(upstreamLn, 2*time.Second)
	}()
	t.Cleanup(func() {
		_ = upstreamLn.Close()
		<-upstreamDone
	})

	t.Run("ipsmbReadinessIsolation", func(t *testing.T) {
		ipsLn, err := startIPSMiddleboxListener("127.0.0.1:0", upstreamLn.Addr().String(), 600*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		ipsDone := make(chan error, 1)
		tracker := newIPSRateTracker(600*time.Millisecond, maxTrackedIPs)
		go func() {
			ipsDone <- serveIPSMiddleboxListener(ipsLn, upstreamLn.Addr().String(), 600*time.Millisecond, 2*time.Second, 2*time.Second, tracker)
		}()
		t.Cleanup(func() {
			_ = ipsLn.Close()
			<-ipsDone
		})

		ipsPort := ipsLn.Addr().(*net.TCPAddr).Port

		// Raw TCP nc -z style readiness probes must NOT burn a burst token.
		for range 5 {
			c, derr := net.Dial("tcp", ipsLn.Addr().String())
			if derr != nil {
				t.Fatal(derr)
			}
			_ = c.Close()
		}

		// Non-TLS HTTP requests must NOT burn a burst token either.
		for range 2 {
			httpC, derr := net.Dial("tcp", ipsLn.Addr().String())
			if derr != nil {
				t.Fatal(derr)
			}
			_ = httpC.SetDeadline(time.Now().Add(500 * time.Millisecond))
			_, _ = io.WriteString(httpC, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
			buf := make([]byte, 32)
			_, _ = httpC.Read(buf)
			_ = httpC.Close()
		}

		if c := tracker.count(); c != 0 {
			t.Fatalf("expected 0 tracked IPs after non-ClientHello probes, got %d", c)
		}

		probeCtx, probeCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer probeCancel()
		res := tlsprobe.Probe(probeCtx, "127.0.0.1", ipsPort, "localhost", tlsprobe.Options{
			ProbePQC: false,
			Timeout:  2 * time.Second,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("expected first real TLS ClientHello Pass1 ok after readiness checks, got %s (%s)", res.Pass1.Status, res.Pass1.Error)
		}
	})

	t.Run("ipsmb20ConsecutiveScans", func(t *testing.T) {
		ipsWindow := 150 * time.Millisecond
		ipsLn, err := startIPSMiddleboxListener("127.0.0.1:0", upstreamLn.Addr().String(), ipsWindow)
		if err != nil {
			t.Fatal(err)
		}
		ipsDone := make(chan error, 1)
		go func() {
			ipsDone <- serveIPSMiddleboxListener(ipsLn, upstreamLn.Addr().String(), ipsWindow, 2*time.Second, 2*time.Second, nil)
		}()
		t.Cleanup(func() {
			_ = ipsLn.Close()
			<-ipsDone
		})

		ipsPort := ipsLn.Addr().(*net.TCPAddr).Port

		for i := range 20 {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			res := tlsprobe.Probe(ctx, "127.0.0.1", ipsPort, "localhost", tlsprobe.Options{
				ProbePQC:       true,
				Timeout:        2 * time.Second,
				VerifyCooldown: 300 * time.Millisecond,
			})
			cancel()
			if res.Pass1.Status != "ok" {
				t.Fatalf("scan %d Pass1 = %s (%s), want ok", i, res.Pass1.Status, res.Pass1.Error)
			}
			if res.Pass2 == nil {
				t.Fatalf("scan %d Pass2 nil", i)
			}
			if res.Pass2.MiddleboxVerdict != "stateful_ips_rate_limit" {
				t.Fatalf("scan %d verdict = %s, want stateful_ips_rate_limit", i, res.Pass2.MiddleboxVerdict)
			}
			if !res.Pass2.ReverseOrderVerified {
				t.Fatalf("scan %d ReverseOrderVerified = false, want true", i)
			}
			if !res.Pass2.ControlProbeFirst {
				t.Fatalf("scan %d ControlProbeFirst = false, want true", i)
			}
			// Let the reverse-order probe's burst window expire before launching the next scan.
			waitTimer(200 * time.Millisecond)
		}
	})

	t.Run("mtumb20ConsecutiveScans", func(t *testing.T) {
		mtuLn, err := startMiddleboxListener("mtu-mb", "127.0.0.1:0", upstreamLn.Addr().String(), 1200)
		if err != nil {
			t.Fatal(err)
		}
		mtuDone := make(chan error, 1)
		go func() {
			mtuDone <- serveMiddleboxListener(mtuLn, "mtu-mb", upstreamLn.Addr().String(), 1200, 750*time.Millisecond, 2*time.Second)
		}()
		t.Cleanup(func() {
			_ = mtuLn.Close()
			<-mtuDone
		})

		mtuPort := mtuLn.Addr().(*net.TCPAddr).Port

		for i := range 20 {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			res := tlsprobe.Probe(ctx, "127.0.0.1", mtuPort, "localhost", tlsprobe.Options{
				ProbePQC:       true,
				Timeout:        250 * time.Millisecond,
				VerifyCooldown: 50 * time.Millisecond,
			})
			cancel()
			if res.Pass1.Status != "ok" {
				t.Fatalf("scan %d Pass1 = %s (%s), want ok", i, res.Pass1.Status, res.Pass1.Error)
			}
			if res.Pass2 == nil {
				t.Fatalf("scan %d Pass2 nil", i)
			}
			if res.Pass2.MiddleboxVerdict != "middlebox_mtu_intolerance" {
				t.Fatalf("scan %d verdict = %s, want middlebox_mtu_intolerance", i, res.Pass2.MiddleboxVerdict)
			}
			if !res.Pass2.ReverseOrderVerified {
				t.Fatalf("scan %d ReverseOrderVerified = false, want true", i)
			}
			if !res.Pass2.ControlProbeFirst {
				t.Fatalf("scan %d ControlProbeFirst = false, want true", i)
			}
		}
	})
}

func TestLAB13QUICSimulatorsAndAntiAmplification(t *testing.T) {
	certPEM, keyPEM, roots, _ := generateTestMLDSA87ChainPEM(t)
	dir := t.TempDir()
	certPath := filepath.Join(dir, "mldsa87-chain.pem")
	keyPath := filepath.Join(dir, "mldsa87-key.pem")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("initialUnder1200BIgnored", func(t *testing.T) {
		pqcSrv, err := newQUICLabServer("quic-pqc", "127.0.0.1:0", certPath, keyPath)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			done <- pqcSrv.serve()
		}()
		t.Cleanup(func() {
			_ = pqcSrv.close()
			<-done
		})

		conn, err := net.Dial("udp", pqcSrv.addr())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })

		dcid := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
		scid := []byte{0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18}
		secrets, err := quicwire.DeriveInitialSecrets(dcid)
		if err != nil {
			t.Fatal(err)
		}
		frame, err := quicwire.AppendCryptoFrame(nil, 0, []byte("short-initial-payload"))
		if err != nil {
			t.Fatal(err)
		}
		pkt, err := quicwire.BuildInitialPacket(secrets.Client, dcid, scid, nil, 0, 2, frame, 1199)
		if err != nil {
			t.Fatal(err)
		}
		if len(pkt) != 1199 {
			t.Fatalf("expected 1199-byte packet, got %d", len(pkt))
		}
		if _, err := conn.Write(pkt); err != nil {
			t.Fatal(err)
		}

		_ = conn.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
		buf := make([]byte, 2048)
		n, rerr := conn.Read(buf)
		if rerr == nil || n != 0 {
			t.Fatalf("expected 0 bytes / timeout for <1200 B Initial, got n=%d err=%v", n, rerr)
		}
		if got := pqcSrv.activePeers.Load(); got != 0 {
			t.Fatalf("expected 0 activePeers after <1200 B Initial, got %d", got)
		}
	})

	t.Run("unacked1200BInitial3xAntiAmplification", func(t *testing.T) {
		pqcSrv, err := newQUICLabServer("quic-pqc", "127.0.0.1:0", certPath, keyPath)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			done <- pqcSrv.serve()
		}()
		t.Cleanup(func() {
			_ = pqcSrv.close()
			<-done
		})

		dcid := []byte{0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28}
		scid := []byte{0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38}
		qc := tls.QUICClient(&tls.QUICConfig{
			TLSConfig: &tls.Config{
				ServerName:         "localhost",
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS13,
				MaxVersion:         tls.VersionTLS13,
				CurvePreferences:   []tls.CurveID{tls.X25519},
				NextProtos:         []string{"h3"},
			},
		})
		defer qc.Close()
		qc.SetTransportParameters(quicwire.EncodeClientTransportParameters(scid))
		if err := qc.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		var chBytes []byte
		for {
			ev := qc.NextEvent()
			if ev.Kind == tls.QUICNoEvent {
				break
			}
			if ev.Kind == tls.QUICWriteData && ev.Level == tls.QUICEncryptionLevelInitial {
				chBytes = append(chBytes, ev.Data...)
			}
		}
		if len(chBytes) == 0 {
			t.Fatal("QUICClient produced empty ClientHello")
		}

		secrets, err := quicwire.DeriveInitialSecrets(dcid)
		if err != nil {
			t.Fatal(err)
		}
		dgrams, _, totalTx, err := quicwire.BuildInitialFlight(secrets.Client, dcid, scid, nil, 0, 0, chBytes)
		if err != nil {
			t.Fatal(err)
		}
		if len(dgrams) != 1 || totalTx != 1200 {
			t.Fatalf("expected single 1200 B classical Initial datagram, got %d datagrams (%d B)", len(dgrams), totalTx)
		}

		conn, err := net.Dial("udp", pqcSrv.addr())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })

		if _, err := conn.Write(dgrams[0]); err != nil {
			t.Fatal(err)
		}

		// Do NOT send Handshake ACK: server serving ~22 KB ML-DSA-87 chain must strictly stop at <= 3600 B.
		_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		buf := make([]byte, 4096)
		totalRx := 0
		for {
			n, rerr := conn.Read(buf)
			if rerr != nil {
				break
			}
			totalRx += n
		}
		if totalRx <= 0 || totalRx > 3600 {
			t.Fatalf("expected 0 < un-ACKed response <= 3600 B (RFC 9000 §8.1 3x cap), got %d B", totalRx)
		}
	})

	t.Run("liveQuicPQCMLDSA87", func(t *testing.T) {
		pqcSrv, err := newQUICLabServer("quic-pqc", "127.0.0.1:0", certPath, keyPath)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			done <- pqcSrv.serve()
		}()
		t.Cleanup(func() {
			_ = pqcSrv.close()
			<-done
		})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		res := quicprobe.Probe(ctx, quicprobe.Options{
			DialAddr:   pqcSrv.addr(),
			ServerName: "localhost",
			VerifyHost: "localhost",
			ProbePQC:   true,
			Timeout:    2 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 = %s (%s), want ok", res.Pass1.Status, res.Pass1.Error)
		}
		if res.Pass1.TLS == nil || res.Pass1.TLS.ALPN != "h3" {
			t.Fatalf("Pass1 ALPN = %v, want h3", res.Pass1.TLS)
		}
		if !res.Pass1.TLS.ChainVerified {
			t.Fatalf("Pass1 ChainVerified = false (%s), want true", res.Pass1.TLS.VerifyError)
		}
		if len(res.Certs) != 3 {
			t.Fatalf("len(Certs) = %d, want 3 (3-tier ML-DSA-87 chain)", len(res.Certs))
		}
		if res.Pass2 == nil {
			t.Fatal("Pass2 nil")
		}
		if res.Pass2.Status != "ok" {
			t.Fatalf("Pass2 = %s (%s), want ok", res.Pass2.Status, res.Pass2.Error)
		}
		if res.Pass2.NegotiatedCurveID != "SecP384r1MLKEM1024" {
			t.Fatalf("Pass2 CurveID = %s, want SecP384r1MLKEM1024", res.Pass2.NegotiatedCurveID)
		}
		if !res.Pass2.CNSA2KEXSupported {
			t.Fatal("CNSA2KEXSupported = false, want true")
		}
		if res.Pass2.MiddleboxVerdict != "none" {
			t.Fatalf("MiddleboxVerdict = %s, want none", res.Pass2.MiddleboxVerdict)
		}
		// Allow UDP CONNECTION_CLOSE frames to process on loopback and verify peer cleanup.
		for range 10 {
			if pqcSrv.activePeers.Load() == 0 {
				break
			}
			waitTimer(15 * time.Millisecond)
		}
		if got := pqcSrv.activePeers.Load(); got != 0 {
			t.Fatalf("expected 0 activePeers after clean CONNECTION_CLOSE, got %d", got)
		}
	})

	t.Run("liveQuicClassical", func(t *testing.T) {
		classicalSrv, err := newQUICLabServer("quic-classical", "127.0.0.1:0", certPath, keyPath)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			done <- classicalSrv.serve()
		}()
		t.Cleanup(func() {
			_ = classicalSrv.close()
			<-done
		})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		res := quicprobe.Probe(ctx, quicprobe.Options{
			DialAddr:   classicalSrv.addr(),
			ServerName: "localhost",
			VerifyHost: "localhost",
			ProbePQC:   true,
			Timeout:    2 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 = %s (%s), want ok", res.Pass1.Status, res.Pass1.Error)
		}
		if res.Pass1.TLS == nil || res.Pass1.TLS.ALPN != "h3" {
			t.Fatalf("Pass1 ALPN = %v, want h3", res.Pass1.TLS)
		}
		if res.Pass2 == nil {
			t.Fatal("Pass2 nil")
		}
		if res.Pass2.Status != "ok" {
			t.Fatalf("Pass2 = %s (%s), want ok", res.Pass2.Status, res.Pass2.Error)
		}
		if res.Pass2.NegotiatedCurveID != "X25519" {
			t.Fatalf("Pass2 CurveID = %s, want X25519", res.Pass2.NegotiatedCurveID)
		}
		if res.Pass2.CNSA2KEXSupported {
			t.Fatal("CNSA2KEXSupported = true, want false")
		}
		if res.Pass2.MiddleboxVerdict != "none" {
			t.Fatalf("MiddleboxVerdict = %s, want none", res.Pass2.MiddleboxVerdict)
		}
	})

	t.Run("quicUdpMb100ConsecutiveProbes", func(t *testing.T) {
		cert, err := loadX509KeyPairSafe(certPath, keyPath)
		if err != nil {
			t.Fatal(err)
		}
		tlsCfg, err := buildQUICServerConfig("quic-udp-mb", cert)
		if err != nil {
			t.Fatal(err)
		}
		udpMBSrv, err := newQUICLabServerWithTLSConfig("quic-udp-mb", "127.0.0.1:0", tlsCfg, 500*time.Millisecond, maxQUICPeers)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			done <- udpMBSrv.serve()
		}()
		t.Cleanup(func() {
			_ = udpMBSrv.close()
			<-done
		})

		for i := range 100 {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			res := quicprobe.Probe(ctx, quicprobe.Options{
				DialAddr:   udpMBSrv.addr(),
				ServerName: "localhost",
				VerifyHost: "localhost",
				ProbePQC:   true,
				Timeout:    150 * time.Millisecond,
				RootCAs:    roots,
			})
			cancel()
			if res.Pass1.Status != "ok" {
				t.Fatalf("probe %d Pass1 = %s (%s), want ok", i, res.Pass1.Status, res.Pass1.Error)
			}
			if res.Pass2 == nil {
				t.Fatalf("probe %d Pass2 nil", i)
			}
			if res.MiddleboxVerdict != "quic_udp_fragmentation_drop" || res.Pass2.MiddleboxVerdict != "quic_udp_fragmentation_drop" {
				t.Fatalf("probe %d verdict = (%s, %s), want quic_udp_fragmentation_drop", i, res.MiddleboxVerdict, res.Pass2.MiddleboxVerdict)
			}
		}
		if peak := udpMBSrv.peakPeers.Load(); peak > maxQUICPeers {
			t.Fatalf("peakPeers %d exceeded maxQUICPeers (%d)", peak, maxQUICPeers)
		}
		if active := udpMBSrv.activePeers.Load(); active > maxQUICPeers {
			t.Fatalf("activePeers %d exceeded maxQUICPeers (%d)", active, maxQUICPeers)
		}
	})
}

func TestLAB14STARTTLSSimulators(t *testing.T) {
	rsaCertPEM, rsaKeyPEM := generateTestRSACertKeyPEM(t)
	dir := t.TempDir()
	rsaCertPath := filepath.Join(dir, "rsa-cert.pem")
	rsaKeyPath := filepath.Join(dir, "rsa-key.pem")
	if err := os.WriteFile(rsaCertPath, rsaCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rsaKeyPath, rsaKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	modes := []string{
		"starttls-smtp-hybrid",
		"starttls-smtp-legacy",
		"starttls-imap",
		"starttls-ldap",
		"starttls-postgres",
	}
	listeners := make([]net.Listener, len(modes))
	dones := make([]chan error, len(modes))
	for i, mode := range modes {
		ln, tlsCfg, err := newSTARTTLSListener(mode, "127.0.0.1:0", rsaCertPath, rsaKeyPath)
		if err != nil {
			t.Fatal(err)
		}
		listeners[i] = ln
		dones[i] = make(chan error, 1)
		go func(idx int, m string, l net.Listener, cfg *tls.Config) {
			dones[idx] <- serveSTARTTLSListener(l, m, cfg, 2*time.Second)
		}(i, mode, ln, tlsCfg)
	}
	t.Cleanup(func() {
		for i, ln := range listeners {
			_ = ln.Close()
			<-dones[i]
		}
	})

	assertClosedWithNoPositiveReply := func(t *testing.T, label string, r io.Reader, c net.Conn) {
		t.Helper()
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 256)
		n, rerr := r.Read(buf)
		if n != 0 {
			t.Fatalf("%s: expected 0 bytes before close, got %d bytes (%q)", label, n, string(buf[:n]))
		}
		if rerr == nil {
			t.Fatalf("%s: expected EOF/close error, got nil", label)
		}
		if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
			t.Fatalf("%s: expected immediate close, got timeout: %v", label, rerr)
		}
	}

	t.Run("cve20110411PipelinedBytesAborted", func(t *testing.T) {
		// 1. SMTP (starttls-smtp-hybrid)
		smtpC, err := net.Dial("tcp", listeners[0].Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = smtpC.Close() })
		br := bufio.NewReader(smtpC)
		line, err := br.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "220 ") {
			t.Fatalf("smtp greeting: %q err=%v", line, err)
		}
		if _, err := io.WriteString(smtpC, "EHLO pqcmap.invalid\r\n"); err != nil {
			t.Fatal(err)
		}
		if line, err = br.ReadString('\n'); err != nil || !strings.HasPrefix(line, "250-") {
			t.Fatalf("smtp ehlo line1: %q err=%v", line, err)
		}
		if line, err = br.ReadString('\n'); err != nil || !strings.HasPrefix(line, "250 ") {
			t.Fatalf("smtp ehlo line2: %q err=%v", line, err)
		}
		if _, err := io.WriteString(smtpC, "STARTTLS\r\nMAIL FROM:<evil@test>\r\n"); err != nil {
			t.Fatal(err)
		}
		assertClosedWithNoPositiveReply(t, "smtp-pipelined", br, smtpC)

		// 2. IMAP (starttls-imap)
		imapC, err := net.Dial("tcp", listeners[2].Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = imapC.Close() })
		br2 := bufio.NewReader(imapC)
		if line, err = br2.ReadString('\n'); err != nil || !strings.HasPrefix(line, "* OK ") {
			t.Fatalf("imap greeting: %q err=%v", line, err)
		}
		if _, err := io.WriteString(imapC, "a001 STARTTLS\r\na002 LOGOUT\r\n"); err != nil {
			t.Fatal(err)
		}
		assertClosedWithNoPositiveReply(t, "imap-pipelined", br2, imapC)

		// 3. LDAP (starttls-ldap)
		ldapC, err := net.Dial("tcp", listeners[3].Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ldapC.Close() })
		if _, err := ldapC.Write(append(starttls.LDAPStartTLSRequest(), []byte("INJECTED")...)); err != nil {
			t.Fatal(err)
		}
		assertClosedWithNoPositiveReply(t, "ldap-pipelined", ldapC, ldapC)

		// 4. PostgreSQL (starttls-postgres)
		pgC, err := net.Dial("tcp", listeners[4].Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pgC.Close() })
		if _, err := pgC.Write(append(starttls.PostgresSSLRequest(), []byte("INJECTED")...)); err != nil {
			t.Fatal(err)
		}
		assertClosedWithNoPositiveReply(t, "postgres-pipelined", pgC, pgC)
	})

	t.Run("32KiBNewlinelessFloodRejected", func(t *testing.T) {
		flood := bytes.Repeat([]byte("A"), 32*1024)
		for i, mode := range modes {
			t.Run(mode, func(t *testing.T) {
				c, err := net.Dial("tcp", listeners[i].Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = c.Close() })

				var r io.Reader = c
				if strings.HasPrefix(mode, "starttls-smtp") || mode == "starttls-imap" {
					br := bufio.NewReader(c)
					if _, err := br.ReadString('\n'); err != nil {
						t.Fatalf("%s read banner: %v", mode, err)
					}
					r = br
				}
				_ = c.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
				_, _ = c.Write(flood)
				assertClosedWithNoPositiveReply(t, mode+"-32KiB-flood", r, c)
			})
		}
	})

	t.Run("fullStartTLSUpgradeAndTLSProbeAllModes", func(t *testing.T) {
		rsaRoots := x509.NewCertPool()
		rsaRoots.AppendCertsFromPEM(rsaCertPEM)

		for i, mode := range modes {
			t.Run(mode, func(t *testing.T) {
				addr := listeners[i].Addr().String()
				port := listeners[i].Addr().(*net.TCPAddr).Port
				var proto string
				switch mode {
				case "starttls-smtp-hybrid", "starttls-smtp-legacy":
					proto = schema.ProtocolSMTP
				case "starttls-imap":
					proto = schema.ProtocolIMAP
				case "starttls-ldap":
					proto = schema.ProtocolLDAP
				case "starttls-postgres":
					proto = schema.ProtocolPostgres
				}
				baseDial := func(ctx context.Context) (net.Conn, error) {
					return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", addr)
				}
				dialFn := starttls.NewDialFn(baseDial, proto)

				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				res := tlsprobe.Probe(ctx, "127.0.0.1", port, "localhost", tlsprobe.Options{
					ProbePQC:        true,
					Timeout:         2 * time.Second,
					RootCAs:         rsaRoots,
					DialFn:          dialFn,
					NextProtos:      []string{},
					ClassifyDialErr: starttls.ClassifyErr,
				})
				cancel()

				if res.Pass1.Status != "ok" {
					t.Fatalf("%s Pass1 = %s (%s), want ok", mode, res.Pass1.Status, res.Pass1.Error)
				}
				if res.Pass1.TLS == nil || !res.Pass1.TLS.ChainVerified {
					t.Fatalf("%s Pass1 ChainVerified = false, want true", mode)
				}
				if res.Pass2 == nil || res.Pass2.Status != "ok" {
					t.Fatalf("%s Pass2 = %+v, want ok", mode, res.Pass2)
				}

				switch mode {
				case "starttls-smtp-hybrid", "starttls-imap", "starttls-postgres":
					if res.Pass1.TLS.Version != "TLS 1.3" {
						t.Fatalf("%s Pass1.Version = %s, want TLS 1.3", mode, res.Pass1.TLS.Version)
					}
					if res.Pass2.NegotiatedVersion != "TLS 1.3" {
						t.Fatalf("%s Pass2.Version = %s, want TLS 1.3", mode, res.Pass2.NegotiatedVersion)
					}
					if res.Pass2.NegotiatedCurveID != "X25519MLKEM768" {
						t.Fatalf("%s Pass2.CurveID = %s, want X25519MLKEM768", mode, res.Pass2.NegotiatedCurveID)
					}
				case "starttls-smtp-legacy", "starttls-ldap":
					if res.Pass1.TLS.Version != "TLS 1.2" {
						t.Fatalf("%s Pass1.Version = %s, want TLS 1.2", mode, res.Pass1.TLS.Version)
					}
					if res.Pass2.NegotiatedVersion != "TLS 1.2" {
						t.Fatalf("%s Pass2.Version = %s, want TLS 1.2", mode, res.Pass2.NegotiatedVersion)
					}
					if strings.Contains(res.Pass2.NegotiatedCurveID, "MLKEM") {
						t.Fatalf("%s unexpected PQC CurveID %s on TLS 1.2 legacy mode", mode, res.Pass2.NegotiatedCurveID)
					}
				}
			})
		}
	})
}
func TestLENS_A02_MalformedClientHelloMiddleboxFailClosed(t *testing.T) {
	var upstreamAccepts atomic.Int64
	upstreamLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstreamDone := make(chan struct{})
	go func() {
		defer close(upstreamDone)
		for {
			c, aerr := upstreamLn.Accept()
			if aerr != nil {
				return
			}
			upstreamAccepts.Add(1)
			_ = c.Close()
		}
	}()
	t.Cleanup(func() {
		_ = upstreamLn.Close()
		<-upstreamDone
	})

	dpiLn, err := startMiddleboxListener("dpi-mb", "127.0.0.1:0", upstreamLn.Addr().String(), 1200)
	if err != nil {
		t.Fatal(err)
	}
	mtuLn, err := startMiddleboxListener("mtu-mb", "127.0.0.1:0", upstreamLn.Addr().String(), 1200)
	if err != nil {
		t.Fatal(err)
	}
	ipsLn, err := startIPSMiddleboxListener("127.0.0.1:0", upstreamLn.Addr().String(), 600*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}

	tracker := newIPSRateTracker(600*time.Millisecond, maxTrackedIPs)

	dpiDone := make(chan error, 1)
	mtuDone := make(chan error, 1)
	ipsDone := make(chan error, 1)
	go func() {
		dpiDone <- serveMiddleboxListener(dpiLn, "dpi-mb", upstreamLn.Addr().String(), 1200, 2*time.Second, 2*time.Second)
	}()
	go func() {
		mtuDone <- serveMiddleboxListener(mtuLn, "mtu-mb", upstreamLn.Addr().String(), 1200, 2*time.Second, 2*time.Second)
	}()
	go func() {
		ipsDone <- serveIPSMiddleboxListener(ipsLn, upstreamLn.Addr().String(), 600*time.Millisecond, 2*time.Second, 2*time.Second, tracker)
	}()

	var closedOnce sync.Once
	stopMiddleboxes := func() {
		closedOnce.Do(func() {
			_ = dpiLn.Close()
			_ = mtuLn.Close()
			_ = ipsLn.Close()
			<-dpiDone
			<-mtuDone
			<-ipsDone
		})
	}
	t.Cleanup(stopMiddleboxes)

	// (a) 9-byte minimal-header ClientHello stub.
	stub := []byte{0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00}

	// (b) Malformed-extension PQC ClientHello wrapped in an exact 5-byte TLS record header.
	pqcCH, _ := buildTestClientHelloRecords(t, 1600, 0x11ec, []int{1600})
	badCH := append([]byte(nil), pqcCH...)
	// Corrupt supported_groups extension length (offset 49..50) so extension overflows message length.
	binary.BigEndian.PutUint16(badCH[49:51], 0xffff)
	if tlswire.IsValidClientHello(badCH) {
		t.Fatal("expected corrupted-extension PQC ClientHello to fail tlswire.IsValidClientHello")
	}
	badPQCRecord := make([]byte, 5+len(badCH))
	badPQCRecord[0] = 0x16
	badPQCRecord[1] = 0x03
	badPQCRecord[2] = 0x03
	binary.BigEndian.PutUint16(badPQCRecord[3:5], uint16(len(badCH)))
	copy(badPQCRecord[5:], badCH)

	// (c) Record-1 coalesced trailing bytes inside a single TLS Handshake record.
	validCH, _ := buildTestClientHelloRecords(t, 200, 0x001d, []int{200})
	coalescedRecord := make([]byte, 5+len(validCH)+4)
	coalescedRecord[0] = 0x16
	coalescedRecord[1] = 0x03
	coalescedRecord[2] = 0x03
	binary.BigEndian.PutUint16(coalescedRecord[3:5], uint16(len(validCH)+4))
	copy(coalescedRecord[5:], validCH)
	copy(coalescedRecord[5+len(validCH):], []byte{0xde, 0xad, 0xbe, 0xef})

	payloads := []struct {
		name string
		wire []byte
	}{
		{name: "9B_stub", wire: stub},
		{name: "malformed_pqc_ext", wire: badPQCRecord},
		{name: "record1_trailing_bytes", wire: coalescedRecord},
	}
	targets := []struct {
		mode string
		addr string
	}{
		{mode: "dpi-mb", addr: dpiLn.Addr().String()},
		{mode: "mtu-mb", addr: mtuLn.Addr().String()},
		{mode: "ips-mb", addr: ipsLn.Addr().String()},
	}

	for _, target := range targets {
		for _, p := range payloads {
			t.Run(target.mode+"/"+p.name, func(t *testing.T) {
				c, derr := net.DialTimeout("tcp", target.addr, 500*time.Millisecond)
				if derr != nil {
					t.Fatalf("dial %s: %v", target.mode, derr)
				}
				t.Cleanup(func() { _ = c.Close() })

				_ = c.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
				if _, werr := c.Write(p.wire); werr != nil {
					t.Fatalf("write %s/%s: %v", target.mode, p.name, werr)
				}

				_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				buf := make([]byte, 32)
				n, rerr := c.Read(buf)
				if n != 0 || rerr == nil {
					t.Fatalf("%s/%s expected immediate close with 0 bytes, got n=%d err=%v", target.mode, p.name, n, rerr)
				}
				if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
					t.Fatalf("%s/%s expected immediate close, got timeout: %v", target.mode, p.name, rerr)
				}
			})
		}
	}

	// Wait for all middlebox handler goroutines to exit cleanly before asserting counters.
	stopMiddleboxes()

	if got := upstreamAccepts.Load(); got != 0 {
		t.Fatalf("expected 0 upstream accepts for malformed ClientHellos, got %d", got)
	}
	if got := tracker.count(); got != 0 {
		t.Fatalf("expected 0 ipsRateTracker entries for malformed ClientHellos, got %d", got)
	}
}

func TestLENS_A03_ZeroFrameHandshakeDoesNotValidateAddress(t *testing.T) {
	certPEM, keyPEM, _, _ := generateTestMLDSA87ChainPEM(t)
	dir := t.TempDir()
	certPath := filepath.Join(dir, "mldsa87-cert.pem")
	keyPath := filepath.Join(dir, "mldsa87-key.pem")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	srv, err := newQUICLabServer("quic-pqc", "127.0.0.1:0", certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		srv.cleanupAllPeers()
		_ = srv.close()
	})

	recvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = recvConn.Close() })
	raddr := recvConn.LocalAddr().(*net.UDPAddr)

	dcid := []byte{0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48}
	scid := []byte{0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58}
	qc := tls.QUICClient(&tls.QUICConfig{
		TLSConfig: &tls.Config{
			ServerName:         "localhost",
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
			CurvePreferences:   []tls.CurveID{tls.X25519},
			NextProtos:         []string{"h3"},
		},
	})
	t.Cleanup(func() { _ = qc.Close() })
	qc.SetTransportParameters(quicwire.EncodeClientTransportParameters(scid))
	if err := qc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	var chBytes []byte
	for {
		ev := qc.NextEvent()
		if ev.Kind == tls.QUICNoEvent {
			break
		}
		if ev.Kind == tls.QUICWriteData && ev.Level == tls.QUICEncryptionLevelInitial {
			chBytes = append(chBytes, ev.Data...)
		}
	}
	if len(chBytes) == 0 {
		t.Fatal("QUICClient produced empty ClientHello")
	}

	secrets, err := quicwire.DeriveInitialSecrets(dcid)
	if err != nil {
		t.Fatal(err)
	}
	dgrams, _, totalTx, err := quicwire.BuildInitialFlight(secrets.Client, dcid, scid, nil, 0, 0, chBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(dgrams) != 1 || totalTx != 1200 {
		t.Fatalf("expected 1x1200 B Initial datagram, got %d (%d B)", len(dgrams), totalTx)
	}

	now := time.Now()
	srv.handleDatagram(raddr, dgrams[0], now)

	_ = recvConn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	initReasm := quicwire.NewCryptoReassembler(quicwire.MaxCryptoReassemblyBytes)
	var (
		clientHSProt *quicwire.PacketProtector
		serverSCID   []byte
		initialRx    int
	)
	buf := make([]byte, 4096)
	for {
		n, _, rerr := recvConn.ReadFromUDP(buf)
		if rerr != nil {
			break
		}
		initialRx += n
		rem := append([]byte(nil), buf[:n]...)
		for len(rem) > 0 {
			pkt, next, perr := quicwire.ParseNextPacket(rem)
			if perr != nil {
				break
			}
			rem = next
			if pkt.Type != quicwire.PacketTypeInitial {
				continue
			}
			serverSCID = append([]byte(nil), pkt.SCID...)
			plain, _, _, uerr := secrets.Server.UnprotectPacket(pkt.Raw, pkt.PNOffset, -1)
			if uerr != nil {
				continue
			}
			frames, ferr := quicwire.ParseFramesForPacketType(pkt.Type, plain)
			if ferr != nil {
				continue
			}
			for _, cf := range frames.Crypto {
				chunk, cerr := initReasm.Add(cf.Offset, cf.Data)
				if cerr != nil {
					t.Fatal(cerr)
				}
				if len(chunk) == 0 {
					continue
				}
				if herr := qc.HandleData(tls.QUICEncryptionLevelInitial, chunk); herr != nil {
					t.Fatal(herr)
				}
				for {
					ev := qc.NextEvent()
					if ev.Kind == tls.QUICNoEvent {
						break
					}
					if ev.Kind == tls.QUICSetWriteSecret && ev.Level == tls.QUICEncryptionLevelHandshake {
						p, perr := quicwire.NewPacketProtector(ev.Suite, append([]byte(nil), ev.Data...))
						if perr != nil {
							t.Fatal(perr)
						}
						clientHSProt = p
					}
				}
			}
		}
	}

	if initialRx <= 0 || initialRx > 3600 {
		t.Fatalf("expected 0 < initialRx <= 3600 (3x cap), got %d", initialRx)
	}
	if clientHSProt == nil || len(serverSCID) == 0 {
		t.Fatalf("failed to derive clientHSProt (%v) or serverSCID (%x)", clientHSProt != nil, serverSCID)
	}

	elem := srv.peers[raddr.String()]
	if elem == nil {
		t.Fatal("expected active peer state after Initial")
	}
	st := elem.Value.(*quicPeerState)
	if st.addressValidated {
		t.Fatal("expected st.addressValidated == false prior to valid Handshake packet")
	}
	if len(st.pendingQueue) == 0 {
		t.Fatal("expected remaining buffered Handshake packets held by 3x anti-amplification cap")
	}
	txBefore := st.txBytes

	// 1. Valid encrypted 0-frame Handshake packet (4-byte PN + 0-byte payload so no PADDING is added).
	zeroFrameHSPkt, err := quicwire.BuildHandshakePacket(clientHSProt, serverSCID, scid, 0, 4, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.handleDatagram(raddr, zeroFrameHSPkt, now)

	if st.addressValidated {
		t.Fatal("LENS-A-03 violation: 0-frame Handshake packet validated peer address and lifted 3x cap")
	}
	if st.txBytes != txBefore {
		t.Fatalf("expected txBytes unchanged (%d), got %d after 0-frame Handshake", txBefore, st.txBytes)
	}
	_ = recvConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, _, rerr := recvConn.ReadFromUDP(buf); n != 0 || rerr == nil {
		t.Fatalf("expected 0 extra bytes / timeout after 0-frame Handshake, got n=%d err=%v", n, rerr)
	}

	// 2. Valid encrypted Handshake packet containing a disallowed 1-RTT frame (0x1e HANDSHAKE_DONE).
	disallowedHSPkt, err := quicwire.BuildHandshakePacket(clientHSProt, serverSCID, scid, 1, 4, []byte{0x1e})
	if err != nil {
		t.Fatal(err)
	}
	srv.handleDatagram(raddr, disallowedHSPkt, now)

	if st.addressValidated {
		t.Fatal("LENS-A-03 violation: Handshake packet with disallowed 1-RTT frame validated peer address")
	}
	if st.txBytes != txBefore {
		t.Fatalf("expected txBytes unchanged (%d), got %d after disallowed-frame Handshake", txBefore, st.txBytes)
	}
	_ = recvConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, _, rerr := recvConn.ReadFromUDP(buf); n != 0 || rerr == nil {
		t.Fatalf("expected 0 extra bytes / timeout after disallowed-frame Handshake, got n=%d err=%v", n, rerr)
	}

	// 2b. LENS-A-R2-01: Valid encrypted Handshake packet with non-minimal 2-byte PING (0x40 0x01).
	t.Run("NonMinimalHandshakePingRejected", func(t *testing.T) {
		nonMinimalHSPkt, err := quicwire.BuildHandshakePacket(clientHSProt, serverSCID, scid, 2, 4, []byte{0x40, 0x01})
		if err != nil {
			t.Fatal(err)
		}
		srv.handleDatagram(raddr, nonMinimalHSPkt, now)

		if st.addressValidated {
			t.Fatal("LENS-A-R2-01 violation: non-minimal Handshake PING (0x40 0x01) validated peer address")
		}
		if st.txBytes != txBefore || st.txBytes > 3*st.rxBytes {
			t.Fatalf("expected txBytes unchanged (%d) and <= 3*rxBytes (%d), got %d after non-minimal Handshake PING", txBefore, 3*st.rxBytes, st.txBytes)
		}
		_ = recvConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if n, _, rerr := recvConn.ReadFromUDP(buf); n != 0 || rerr == nil {
			t.Fatalf("expected 0 extra bytes / timeout after non-minimal Handshake PING, got n=%d err=%v", n, rerr)
		}
	})

	// 3. Control proof: a legitimate Handshake PING (0x01) with the exact same keys DOES validate address.
	validPingHSPkt, err := quicwire.BuildHandshakePacket(clientHSProt, serverSCID, scid, 3, 4, []byte{0x01})
	if err != nil {
		t.Fatal(err)
	}
	srv.handleDatagram(raddr, validPingHSPkt, now)
	if !st.addressValidated {
		t.Fatal("control check failed: valid Handshake PING packet did not validate peer address")
	}
	if st.txBytes <= 3600 {
		t.Fatalf("control check failed: expected txBytes > 3600 after valid Handshake PING, got %d", st.txBytes)
	}
}

func TestLENS_A04_QUICUDPMBOversizedCoalescedAndHRR(t *testing.T) {
	certPEM, keyPEM, _, _ := generateTestMLDSA87ChainPEM(t)
	dir := t.TempDir()
	certPath := filepath.Join(dir, "mldsa87-cert.pem")
	keyPath := filepath.Join(dir, "mldsa87-key.pem")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	buildClientHello := func(t *testing.T, scid []byte, curves []tls.CurveID) (*tls.QUICConn, []byte) {
		t.Helper()
		qc := tls.QUICClient(&tls.QUICConfig{
			TLSConfig: &tls.Config{
				ServerName:         "localhost",
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS13,
				MaxVersion:         tls.VersionTLS13,
				CurvePreferences:   curves,
				NextProtos:         []string{"h3"},
			},
		})
		t.Cleanup(func() { _ = qc.Close() })
		qc.SetTransportParameters(quicwire.EncodeClientTransportParameters(scid))
		if err := qc.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		var chBytes []byte
		for {
			ev := qc.NextEvent()
			if ev.Kind == tls.QUICNoEvent {
				break
			}
			if ev.Kind == tls.QUICWriteData && ev.Level == tls.QUICEncryptionLevelInitial {
				chBytes = append(chBytes, ev.Data...)
			}
		}
		if len(chBytes) == 0 {
			t.Fatal("QUICClient produced empty ClientHello")
		}
		return qc, chBytes
	}

	t.Run("oversizedSingleAndCoalesced2400BInitialDropped", func(t *testing.T) {
		srv, err := newQUICLabServer("quic-udp-mb", "127.0.0.1:0", certPath, keyPath)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- srv.serve() }()
		t.Cleanup(func() {
			_ = srv.close()
			<-done
		})

		// (a1) Single 2,400 B PQC Initial datagram -> 0 bytes replied, read timeout, 0 peers allocated.
		dcid1 := []byte{0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68}
		scid1 := []byte{0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78}
		_, pqcCH1 := buildClientHello(t, scid1, []tls.CurveID{tls.SecP384r1MLKEM1024})
		sec1, err := quicwire.DeriveInitialSecrets(dcid1)
		if err != nil {
			t.Fatal(err)
		}
		frame1, err := quicwire.AppendCryptoFrame(nil, 0, pqcCH1)
		if err != nil {
			t.Fatal(err)
		}
		singlePkt, err := quicwire.BuildInitialPacket(sec1.Client, dcid1, scid1, nil, 0, 2, frame1, 2400)
		if err != nil {
			t.Fatal(err)
		}
		if len(singlePkt) != 2400 {
			t.Fatalf("expected 2400 B single Initial datagram, got %d", len(singlePkt))
		}

		c1, err := net.Dial("udp", srv.addr())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c1.Close() })
		if _, err := c1.Write(singlePkt); err != nil {
			t.Fatal(err)
		}
		_ = c1.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		buf := make([]byte, 4096)
		n, rerr := c1.Read(buf)
		if n != 0 || rerr == nil {
			t.Fatalf("single 2400 B Initial: expected 0 bytes & timeout, got n=%d err=%v", n, rerr)
		}
		if ne, ok := rerr.(net.Error); !ok || !ne.Timeout() {
			t.Fatalf("single 2400 B Initial: expected read timeout, got %v", rerr)
		}
		if got := srv.activePeers.Load(); got != 0 {
			t.Fatalf("single 2400 B Initial: expected 0 activePeers, got %d", got)
		}
		if got := srv.peakPeers.Load(); got != 0 {
			t.Fatalf("single 2400 B Initial: expected 0 peakPeers, got %d", got)
		}

		// (a2) Two coalesced 1,200 B Initials in one 2,400 B UDP datagram -> 0 bytes replied, read timeout, 0 peers allocated.
		dcid2 := []byte{0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88}
		scid2 := []byte{0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98}
		_, pqcCH2 := buildClientHello(t, scid2, []tls.CurveID{tls.SecP384r1MLKEM1024})
		sec2, err := quicwire.DeriveInitialSecrets(dcid2)
		if err != nil {
			t.Fatal(err)
		}
		dgrams, _, _, err := quicwire.BuildInitialFlight(sec2.Client, dcid2, scid2, nil, 0, 0, pqcCH2)
		if err != nil {
			t.Fatal(err)
		}
		if len(dgrams) < 2 {
			t.Fatalf("expected >= 2 Initial datagrams for PQC ClientHello, got %d", len(dgrams))
		}
		coalesced := make([]byte, 0, len(dgrams[0])+len(dgrams[1]))
		coalesced = append(coalesced, dgrams[0]...)
		coalesced = append(coalesced, dgrams[1]...)
		if len(coalesced) != 2400 {
			t.Fatalf("expected 2400 B coalesced datagram, got %d", len(coalesced))
		}

		c2, err := net.Dial("udp", srv.addr())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c2.Close() })
		if _, err := c2.Write(coalesced); err != nil {
			t.Fatal(err)
		}
		_ = c2.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		n, rerr = c2.Read(buf)
		if n != 0 || rerr == nil {
			t.Fatalf("coalesced 2400 B Initial: expected 0 bytes & timeout, got n=%d err=%v", n, rerr)
		}
		if ne, ok := rerr.(net.Error); !ok || !ne.Timeout() {
			t.Fatalf("coalesced 2400 B Initial: expected read timeout, got %v", rerr)
		}
		if got := srv.activePeers.Load(); got != 0 {
			t.Fatalf("coalesced 2400 B Initial: expected 0 activePeers, got %d", got)
		}
		if got := srv.peakPeers.Load(); got != 0 {
			t.Fatalf("coalesced 2400 B Initial: expected 0 peakPeers, got %d", got)
		}
	})

	t.Run("hrrDoesNotDisarmSecondDatagramDropGate", func(t *testing.T) {
		// Build a genuine TLS 1.3 QUIC ClientHello (CH2) with SecP384r1MLKEM1024 key_share and
		// supported_groups [SecP384r1MLKEM1024, CurveP256], then derive a 1-datagram CH1 identical
		// to CH2 except replacing key_share (0x0033) with a CurveP256 key_share so the server
		// deterministically responds with a TLS 1.3 HelloRetryRequest requesting SecP384r1MLKEM1024.
		replaceClientHelloKeyShare := func(t *testing.T, ch []byte, group uint16, keyBytes []byte) []byte {
			t.Helper()
			if len(ch) < 4+38 || ch[0] != 0x01 {
				t.Fatalf("invalid ClientHello prefix len=%d", len(ch))
			}
			pos := 4 + 2 + 32
			sidLen := int(ch[pos])
			pos += 1 + sidLen
			csLen := int(binary.BigEndian.Uint16(ch[pos : pos+2]))
			pos += 2 + csLen
			compLen := int(ch[pos])
			pos += 1 + compLen
			extLenOffset := pos
			extTotal := int(binary.BigEndian.Uint16(ch[pos : pos+2]))
			pos += 2
			extStart := pos
			extEnd := pos + extTotal
			if extEnd != len(ch) {
				t.Fatalf("ClientHello extensions mismatch: %d != %d", extEnd, len(ch))
			}
			ksStart, ksEnd := -1, -1
			for epos := extStart; epos < extEnd; {
				etype := binary.BigEndian.Uint16(ch[epos : epos+2])
				elen := int(binary.BigEndian.Uint16(ch[epos+2 : epos+4]))
				if etype == 0x0033 {
					ksStart = epos
					ksEnd = epos + 4 + elen
					break
				}
				epos += 4 + elen
			}
			if ksStart < 0 {
				t.Fatal("ClientHello missing key_share (0x0033) extension")
			}

			entriesLen := 4 + len(keyBytes)
			newKSPayloadLen := 2 + entriesLen
			newKS := make([]byte, 0, 4+newKSPayloadLen)
			newKS = binary.BigEndian.AppendUint16(newKS, 0x0033)
			newKS = binary.BigEndian.AppendUint16(newKS, uint16(newKSPayloadLen))
			newKS = binary.BigEndian.AppendUint16(newKS, uint16(entriesLen))
			newKS = binary.BigEndian.AppendUint16(newKS, group)
			newKS = binary.BigEndian.AppendUint16(newKS, uint16(len(keyBytes)))
			newKS = append(newKS, keyBytes...)

			newExtTotal := extTotal - (ksEnd - ksStart) + len(newKS)
			newBodyLen := (extLenOffset - 4) + 2 + newExtTotal
			out := make([]byte, 0, 4+newBodyLen)
			out = append(out, 0x01, byte(newBodyLen>>16), byte(newBodyLen>>8), byte(newBodyLen))
			out = append(out, ch[4:extLenOffset]...)
			out = binary.BigEndian.AppendUint16(out, uint16(newExtTotal))
			out = append(out, ch[extStart:ksStart]...)
			out = append(out, newKS...)
			out = append(out, ch[ksEnd:]...)
			if !tlswire.IsValidClientHello(out) {
				t.Fatal("derived HRR CH1 failed tlswire.IsValidClientHello")
			}
			return out
		}

		p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		p256ECDH, err := p256Key.ECDH()
		if err != nil {
			t.Fatal(err)
		}
		p256Pub := p256ECDH.PublicKey().Bytes()

		hrrRandomMagic := []byte{
			0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
			0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
			0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
			0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
		}

		runHRRSequence := func(t *testing.T, mode string) (hrrSeen bool, ch1HS int, postCH2Bytes int, postCH2HS int) {
			t.Helper()
			srv, err := newQUICLabServer(mode, "127.0.0.1:0", certPath, keyPath)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- srv.serve() }()
			t.Cleanup(func() {
				_ = srv.close()
				<-done
			})

			dcid := []byte{0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8}
			scid := []byte{0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8}
			_, ch2Bytes := buildClientHello(t, scid, []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP256})
			ch1Bytes := replaceClientHelloKeyShare(t, ch2Bytes, uint16(tls.CurveP256), p256Pub)

			sec, err := quicwire.DeriveInitialSecrets(dcid)
			if err != nil {
				t.Fatal(err)
			}
			ch1Dgrams, nextPN, _, err := quicwire.BuildInitialFlight(sec.Client, dcid, scid, nil, 0, 0, ch1Bytes)
			if err != nil {
				t.Fatal(err)
			}
			if len(ch1Dgrams) != 1 {
				t.Fatalf("%s: expected 1-datagram HRR-triggering CH1, got %d datagrams", mode, len(ch1Dgrams))
			}

			conn, err := net.Dial("udp", srv.addr())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			if _, err := conn.Write(ch1Dgrams[0]); err != nil {
				t.Fatal(err)
			}

			_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			initReasm := quicwire.NewCryptoReassembler(quicwire.MaxCryptoReassemblyBytes)
			var (
				serverSCID []byte
				hrrCrypto  []byte
			)
			buf := make([]byte, 4096)
			for {
				n, rerr := conn.Read(buf)
				if rerr != nil {
					break
				}
				rem := append([]byte(nil), buf[:n]...)
				for len(rem) > 0 {
					pkt, next, perr := quicwire.ParseNextPacket(rem)
					if perr != nil {
						break
					}
					rem = next
					switch pkt.Type {
					case quicwire.PacketTypeHandshake:
						ch1HS++
					case quicwire.PacketTypeInitial:
						serverSCID = append([]byte(nil), pkt.SCID...)
						plain, _, _, uerr := sec.Server.UnprotectPacket(pkt.Raw, pkt.PNOffset, -1)
						if uerr != nil {
							t.Fatalf("%s: unprotect HRR Initial: %v", mode, uerr)
						}
						frames, ferr := quicwire.ParseFramesForPacketType(pkt.Type, plain)
						if ferr != nil {
							t.Fatalf("%s: parse HRR frames: %v", mode, ferr)
						}
						for _, cf := range frames.Crypto {
							chunk, cerr := initReasm.Add(cf.Offset, cf.Data)
							if cerr != nil {
								t.Fatal(cerr)
							}
							hrrCrypto = append(hrrCrypto, chunk...)
						}
					}
				}
			}

			if len(hrrCrypto) >= 38 && hrrCrypto[0] == 0x02 && bytes.Equal(hrrCrypto[6:38], hrrRandomMagic) {
				hrrSeen = true
			}
			if len(serverSCID) == 0 {
				t.Fatalf("%s: missing serverSCID in HRR Initial response", mode)
			}

			ch2Dgrams, _, _, err := quicwire.BuildInitialFlight(sec.Client, serverSCID, scid, nil, nextPN, uint64(len(ch1Bytes)), ch2Bytes)
			if err != nil {
				t.Fatal(err)
			}
			if len(ch2Dgrams) < 2 {
				t.Fatalf("%s: expected >= 2 Initial datagrams for ML-KEM-1024 CH2, got %d", mode, len(ch2Dgrams))
			}
			for _, dg := range ch2Dgrams {
				if _, err := conn.Write(dg); err != nil {
					t.Fatal(err)
				}
			}

			_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			for {
				n, rerr := conn.Read(buf)
				if rerr != nil {
					break
				}
				postCH2Bytes += n
				rem := append([]byte(nil), buf[:n]...)
				for len(rem) > 0 {
					pkt, next, perr := quicwire.ParseNextPacket(rem)
					if perr != nil {
						break
					}
					rem = next
					if pkt.Type == quicwire.PacketTypeHandshake {
						postCH2HS++
					}
				}
			}
			return hrrSeen, ch1HS, postCH2Bytes, postCH2HS
		}

		// Control: against quic-pqc (no middlebox), the exact same HRR + 2-datagram CH2 MUST
		// trigger HRR and then produce ServerHello + Handshake packets.
		ctrlHRR, ctrlCH1HS, _, ctrlPostHS := runHRRSequence(t, "quic-pqc")
		if !ctrlHRR || ctrlCH1HS != 0 || ctrlPostHS == 0 {
			t.Fatalf("control quic-pqc HRR check failed: hrrSeen=%v ch1HS=%d postCH2HS=%d", ctrlHRR, ctrlCH1HS, ctrlPostHS)
		}

		// Gate assertion: against quic-udp-mb, HRR must NOT set serverHelloSent, so the
		// 2-datagram CH2 is dropped with 0 bytes and 0 Handshake packets sent.
		mbHRR, mbCH1HS, mbPostBytes, mbPostHS := runHRRSequence(t, "quic-udp-mb")
		if !mbHRR {
			t.Fatal("expected quic-udp-mb to send TLS 1.3 HelloRetryRequest after 1-datagram CH1")
		}
		if mbCH1HS != 0 {
			t.Fatalf("expected 0 Handshake packets after HRR CH1 on quic-udp-mb, got %d", mbCH1HS)
		}
		if mbPostHS != 0 || mbPostBytes != 0 {
			t.Fatalf("LENS-A-04 violation: expected 0 bytes and 0 Handshake packets after HRR CH2 on quic-udp-mb, got %d bytes (%d Handshake packets)", mbPostBytes, mbPostHS)
		}
	})
}

func TestLENS_A06_BareLFRejectedInSMTPAndIMAP(t *testing.T) {
	rsaCertPEM, rsaKeyPEM := generateTestRSACertKeyPEM(t)
	dir := t.TempDir()
	certPath := filepath.Join(dir, "rsa-cert.pem")
	keyPath := filepath.Join(dir, "rsa-key.pem")
	if err := os.WriteFile(certPath, rsaCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, rsaKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	modes := []string{"starttls-smtp-hybrid", "starttls-smtp-legacy", "starttls-imap"}
	listeners := make([]net.Listener, len(modes))
	dones := make([]chan error, len(modes))
	for i, mode := range modes {
		ln, tlsCfg, err := newSTARTTLSListener(mode, "127.0.0.1:0", certPath, keyPath)
		if err != nil {
			t.Fatal(err)
		}
		listeners[i] = ln
		dones[i] = make(chan error, 1)
		go func(idx int, m string, l net.Listener, cfg *tls.Config) {
			dones[idx] <- serveSTARTTLSListener(l, m, cfg, 2*time.Second)
		}(i, mode, ln, tlsCfg)
	}
	t.Cleanup(func() {
		for i, ln := range listeners {
			_ = ln.Close()
			<-dones[i]
		}
	})

	assertImmediateCloseNoReply := func(t *testing.T, label string, br *bufio.Reader, c net.Conn) {
		t.Helper()
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 256)
		n, rerr := br.Read(buf)
		if n != 0 {
			t.Fatalf("%s: expected 0 positive reply bytes before close, got %d (%q)", label, n, string(buf[:n]))
		}
		if rerr == nil {
			t.Fatalf("%s: expected close error, got nil", label)
		}
		if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
			t.Fatalf("%s: expected immediate close, got timeout: %v", label, rerr)
		}
	}

	t.Run("smtpBareLFEHLO", func(t *testing.T) {
		for i, mode := range modes[:2] {
			c, err := net.Dial("tcp", listeners[i].Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			br := bufio.NewReader(c)
			if line, err := br.ReadString('\n'); err != nil || !strings.HasPrefix(line, "220 ") {
				t.Fatalf("%s greeting: %q err=%v", mode, line, err)
			}
			if _, err := io.WriteString(c, "EHLO pqcmap.invalid\n"); err != nil {
				t.Fatal(err)
			}
			assertImmediateCloseNoReply(t, mode+"-bare-lf-ehlo", br, c)
		}
	})

	t.Run("smtpBareLFSTARTTLS", func(t *testing.T) {
		for i, mode := range modes[:2] {
			c, err := net.Dial("tcp", listeners[i].Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			br := bufio.NewReader(c)
			if line, err := br.ReadString('\n'); err != nil || !strings.HasPrefix(line, "220 ") {
				t.Fatalf("%s greeting: %q err=%v", mode, line, err)
			}
			if _, err := io.WriteString(c, "EHLO pqcmap.invalid\r\n"); err != nil {
				t.Fatal(err)
			}
			if line, err := br.ReadString('\n'); err != nil || !strings.HasPrefix(line, "250-") {
				t.Fatalf("%s ehlo line1: %q err=%v", mode, line, err)
			}
			if line, err := br.ReadString('\n'); err != nil || !strings.HasPrefix(line, "250 ") {
				t.Fatalf("%s ehlo line2: %q err=%v", mode, line, err)
			}
			if _, err := io.WriteString(c, "STARTTLS\n"); err != nil {
				t.Fatal(err)
			}
			assertImmediateCloseNoReply(t, mode+"-bare-lf-starttls", br, c)
		}
	})

	t.Run("imapBareLFSTARTTLS", func(t *testing.T) {
		c, err := net.Dial("tcp", listeners[2].Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		br := bufio.NewReader(c)
		if line, err := br.ReadString('\n'); err != nil || !strings.HasPrefix(line, "* OK ") {
			t.Fatalf("imap greeting: %q err=%v", line, err)
		}
		if _, err := io.WriteString(c, "a001 STARTTLS\n"); err != nil {
			t.Fatal(err)
		}
		assertImmediateCloseNoReply(t, "imap-bare-lf-starttls", br, c)
	})
}

func TestLENS_C05_QUICEnqueueHandshakeFailClosedAndFlushPendingNil(t *testing.T) {
	srv, err := newQUICLabServerWithTLSConfig("quic-pqc", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
	}, defaultQUICPeerIdleTTL, maxQUICPeers)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.close() })

	st := &quicPeerState{
		key:              "test-peer",
		serverHSProt:     nil,
		rxBytes:          100, // 3x anti-amplification budget = 300 B
		addressValidated: false,
	}

	if srv.enqueueServerHandshake(st, []byte("handshake-crypto-data")) {
		t.Fatal("expected enqueueServerHandshake to return false when serverHSProt == nil and len(data) > 0")
	}
	if srv.enqueueServerHandshake(nil, []byte("handshake-crypto-data")) {
		t.Fatal("expected enqueueServerHandshake to return false when st == nil and len(data) > 0")
	}
	if !srv.enqueueServerHandshake(st, nil) {
		t.Fatal("expected enqueueServerHandshake to return true on empty data")
	}

	p0 := bytes.Repeat([]byte{0x01}, 200)
	p1 := bytes.Repeat([]byte{0x02}, 200)
	p2 := bytes.Repeat([]byte{0x03}, 200)
	if !srv.enqueuePending(st, p0) || !srv.enqueuePending(st, p1) || !srv.enqueuePending(st, p2) {
		t.Fatal("enqueuePending unexpectedly failed")
	}
	backing := st.pendingQueue[:len(st.pendingQueue)]

	recvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = recvConn.Close() })
	raddr := recvConn.LocalAddr().(*net.UDPAddr)

	// Partial flush: only p0 (200 B) fits in 3*100 = 300 B budget.
	srv.flushPending(raddr, st)
	if len(st.pendingQueue) != 2 {
		t.Fatalf("expected 2 remaining packets after partial flush, got %d", len(st.pendingQueue))
	}
	if backing[0] != nil {
		t.Fatal("expected popped element backing[0] to be nil'd")
	}
	if backing[1] == nil || backing[2] == nil {
		t.Fatal("expected unpopped elements backing[1] and backing[2] to remain non-nil")
	}
	if st.pendingBytes != 400 {
		t.Fatalf("expected pendingBytes == 400, got %d", st.pendingBytes)
	}

	// Full flush once addressValidated lifts 3x cap.
	st.addressValidated = true
	srv.flushPending(raddr, st)
	if st.pendingQueue != nil {
		t.Fatalf("expected pendingQueue == nil after full flush, got len=%d cap=%d", len(st.pendingQueue), cap(st.pendingQueue))
	}
	if backing[1] != nil || backing[2] != nil {
		t.Fatal("expected popped elements backing[1] and backing[2] to be nil'd")
	}
	if st.pendingBytes != 0 {
		t.Fatalf("expected pendingBytes == 0 after full flush, got %d", st.pendingBytes)
	}
}

func TestLENS_C06_IPSRateTrackerOrderMonotonicUnderConcurrency(t *testing.T) {
	assertMonotonicLocked := func(t *testing.T, tr *ipsRateTracker, label string) {
		t.Helper()
		var prev time.Time
		for elem := tr.order.Front(); elem != nil; elem = elem.Next() {
			entry := elem.Value.(*ipsEntry)
			if !prev.IsZero() && entry.lastAllowed.Before(prev) {
				t.Errorf("%s: t.order not monotonically non-decreasing: %v < %v", label, entry.lastAllowed, prev)
				return
			}
			prev = entry.lastAllowed
		}
	}

	t.Run("realClockConcurrentMonotonicity", func(t *testing.T) {
		tracker := newIPSRateTracker(50*time.Millisecond, maxTrackedIPs)
		stopCheck := make(chan struct{})
		var checkerWG sync.WaitGroup
		checkerWG.Add(1)
		go func() {
			defer checkerWG.Done()
			for {
				select {
				case <-stopCheck:
					return
				default:
					tracker.mu.Lock()
					assertMonotonicLocked(t, tracker, "live")
					tracker.mu.Unlock()
					runtime.Gosched()
				}
			}
		}()

		var wg sync.WaitGroup
		for worker := range 16 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for j := range 200 {
					ip := fmt.Sprintf("10.0.%d.%d", id, j%64)
					tracker.allow(ip)
				}
			}(worker)
		}
		wg.Wait()
		close(stopCheck)
		checkerWG.Wait()

		tracker.mu.Lock()
		assertMonotonicLocked(t, tracker, "final")
		tracker.mu.Unlock()
	})

	t.Run("nonAtomicNowFnSerializedUnderMutex", func(t *testing.T) {
		// Plain non-atomic counter proves t.mu is held before reading and invoking t.nowFn under -race.
		base := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
		var step int64
		tracker := newIPSRateTracker(50*time.Millisecond, maxTrackedIPs)
		tracker.nowFn = func() time.Time {
			step++
			return base.Add(time.Duration(step) * time.Microsecond)
		}

		var wg sync.WaitGroup
		for worker := range 16 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for j := range 100 {
					tracker.allow(fmt.Sprintf("192.168.%d.%d", id, j))
				}
			}(worker)
		}
		wg.Wait()

		tracker.mu.Lock()
		assertMonotonicLocked(t, tracker, "customNowFn")
		if tracker.order.Len() == 0 {
			t.Error("expected non-empty tracker.order")
		}
		tracker.mu.Unlock()
	})
}
