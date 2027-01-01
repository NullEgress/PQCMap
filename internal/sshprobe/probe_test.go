package sshprobe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/NullEgress/PQCMap/internal/detect"
	"github.com/NullEgress/PQCMap/internal/grade"
	"github.com/NullEgress/PQCMap/internal/schema"
	"github.com/NullEgress/PQCMap/internal/wireguard"
)

func closeWriteAndDrainSSH(conn net.Conn, r io.Reader) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	if r == nil {
		r = conn
	}
	_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	_, _ = io.Copy(io.Discard, io.LimitReader(r, 64*1024))
}

func buildRawKEXInitPacket(kex, hostKeys string) []byte {
	var payload []byte
	payload = append(payload, msgKexInit)
	payload = append(payload, make([]byte, 16)...)
	lists := []string{
		kex,
		hostKeys,
		"aes256-gcm@openssh.com", "aes256-gcm@openssh.com",
		"hmac-sha2-256", "hmac-sha2-256", "none", "none", "", "",
	}
	for _, l := range lists {
		payload = appendSSHString(payload, l)
	}
	payload = append(payload, 0, 0, 0, 0, 0)
	padLen := 8 - ((5 + len(payload)) % 8)
	if padLen < 4 {
		padLen += 8
	}
	pktLen := 1 + len(payload) + padLen
	pkt := make([]byte, 4+pktLen)
	binary.BigEndian.PutUint32(pkt[0:4], uint32(pktLen))
	pkt[4] = byte(padLen)
	copy(pkt[5:], payload)
	return pkt
}

func TestParseKEXInitPayloadAdversarial(t *testing.T) {
	// Short payload
	var info KEXInitInfo
	if err := ParseKEXInitPayload([]byte{20, 1, 2}, &info); err == nil {
		t.Fatal("expected error for short payload")
	}
	// Wrong message type
	buf := make([]byte, 64)
	buf[0] = 21
	if err := ParseKEXInitPayload(buf, &info); err == nil {
		t.Fatal("expected error for wrong message type")
	}
	// Length overflow bomb
	buf = make([]byte, 64)
	buf[0] = msgKexInit
	binary.BigEndian.PutUint32(buf[17:21], 0xffffffff)
	if err := ParseKEXInitPayload(buf, &info); err == nil {
		t.Fatal("expected error for overflowing name-list length")
	}
	// RFC 4253 name-list exceeding 256 elements must fail closed (A-07).
	many := make([]byte, 0, 600)
	for i := range 257 {
		if i > 0 {
			many = append(many, ',')
		}
		many = append(many, 'a')
	}
	buf = make([]byte, 0, 17+4+len(many)+45)
	buf = append(buf, msgKexInit)
	buf = append(buf, make([]byte, 16)...)
	buf = appendSSHString(buf, string(many))
	for range 9 {
		buf = appendSSHString(buf, "")
	}
	buf = append(buf, 0, 0, 0, 0, 0)
	if err := ParseKEXInitPayload(buf, &info); err == nil {
		t.Fatal("expected error for >256 name-list entries")
	}
}

func TestSSHSntrupDoesNotMaskMLKEMMiddlebox(t *testing.T) {
	// Conn #1 advertises mlkem768x25519-sha256 + sntrup761 + curve25519-sha256.
	// Conn #2 (Pass 1 classical) succeeds via real ssh.NewServerConn.
	// Conn #3 (Pass 2 ML-KEM) resets after reading client SSH_MSG_KEX_HYBRID_INIT -> middlebox_mtu_intolerance (A-05).
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := &ssh.ServerConfig{
		NoClientAuth:  true,
		ServerVersion: "SSH-2.0-OpenSSH_10.0",
		Config:        ssh.Config{KeyExchanges: []string{ssh.KeyExchangeCurve25519}},
	}
	srvCfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var connCount atomic.Int32
	var sawHybridInit atomic.Bool
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			n := connCount.Add(1)
			go func(conn net.Conn, idx int32) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				if idx == 2 {
					_, _, _, _ = ssh.NewServerConn(conn, srvCfg)
					return
				}
				_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_10.0\r\n"))
				pkt := buildRawKEXInitPacket(
					"mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
					"ssh-ed25519",
				)
				_, _ = conn.Write(pkt)
				br := bufio.NewReader(conn)
				if _, berr := detect.ReadSSHBanner(br); berr != nil {
					return
				}
				if _, perr := readUnencryptedPacket(br); perr != nil {
					return
				}
				if idx >= 3 {
					hybPkt, herr := readUnencryptedPacket(br)
					if herr == nil && len(hybPkt) > 0 && hybPkt[0] == msgKexHybridInit {
						sawHybridInit.Store(true)
					}
					if tc, ok := conn.(*net.TCPConn); ok {
						_ = tc.SetLinger(0)
					}
					return
				}
				closeWriteAndDrainSSH(conn, br)
			}(c, n)
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	out := Probe(context.Background(), host, port, Options{ProbePQC: true, Timeout: time.Second})
	if out.Pass1.Status != "ok" {
		t.Fatalf("expected Pass1 ok, got %+v", out.Pass1)
	}
	if !sawHybridInit.Load() {
		t.Fatal("expected Conn #3 mock server to receive client SSH_MSG_KEX_HYBRID_INIT before reset")
	}
	if out.Pass2 == nil || out.Pass2.MiddleboxVerdict != "middlebox_mtu_intolerance" {
		t.Fatalf("expected middlebox_mtu_intolerance (not masked by sntrup761), got %+v", out.Pass2)
	}
}

func TestProbeSSHMLKEMNoAuthSent(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	var authAttempted atomic.Bool
	srvCfg := &ssh.ServerConfig{
		Config: ssh.Config{
			KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519},
		},
		PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
			authAttempted.Store(true)
			return nil, nil
		},
	}
	srvCfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _, _, _ = ssh.NewServerConn(conn, srvCfg)
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	out := Probe(context.Background(), host, port, Options{
		ProbePQC: true,
		Timeout:  3 * time.Second,
	})
	if out.Pass1.Status != "ok" || out.Pass1.SSH == nil {
		t.Fatalf("expected SSH pass1 ok, got %+v", out.Pass1)
	}
	if out.Pass2 == nil || out.Pass2.Status != "ok" || out.Pass2.NegotiatedSSHKEX != ssh.KeyExchangeMLKEM768X25519 {
		t.Fatalf("expected mlkem768x25519-sha256 negotiated, got %+v", out.Pass2)
	}
	if out.Pass1.SSH.HostKeyFingerprintSHA256 == "" {
		t.Fatal("expected captured host key fingerprint")
	}
	if authAttempted.Load() {
		t.Fatal("scanner must never attempt SSH authentication")
	}
}

func TestSSHUnnegotiatedSpoofAndRSABitsZero(t *testing.T) {
	// P1-02: mock SSH server advertises mlkem768x25519-sha256 + mldsa87-spoof with NO classical KEX.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = conn.Write([]byte("SSH-2.0-SpoofSSH_1.0\r\n"))
				br := bufio.NewReader(conn)
				if _, berr := detect.ReadSSHBanner(br); berr != nil {
					return
				}
				pkt := buildRawKEXInitPacket("mlkem768x25519-sha256", "mldsa87-spoof")
				_, _ = conn.Write(pkt)
				closeWriteAndDrainSSH(conn, br)
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	out := Probe(context.Background(), host, port, Options{ProbePQC: true, Timeout: time.Second})
	rec := &schema.ScanRecord{
		Target:         schema.TargetInfo{Protocol: detect.ProtocolSSH, Host: host, Port: port},
		Pass1Classical: out.Pass1,
		Pass2PQC:       out.Pass2,
	}
	g := grade.Evaluate(rec)
	if g.PQCReadiness == grade.ReadinessHybridFull {
		t.Fatalf("spoofed unnegotiated SSH must NEVER grade HYBRID_NIST_FULL: %+v", g)
	}
	if g.AuthGrade != grade.AuthUnknown {
		t.Fatalf("expected AuthGrade == UNKNOWN for spoofed/uncaptured host key, got %s (%+v)", g.AuthGrade, g)
	}
	if g.KEXGrade != grade.KEXUnknown {
		t.Fatalf("expected KEXGrade == UNKNOWN when active KEX failed, got %s (%+v)", g.KEXGrade, g)
	}

	// RSA host keys with bits == 0 must grade AuthUnknown.
	for _, algo := range []string{"ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"} {
		rg := grade.Evaluate(&schema.ScanRecord{
			Target: schema.TargetInfo{Protocol: detect.ProtocolSSH},
			Pass1Classical: schema.Pass1Result{
				Status: "ok",
				SSH:    &schema.SSHInfo{NegotiatedKEX: "curve25519-sha256", NegotiatedHostKeyAlgo: algo, HostKeyBits: 0},
			},
		})
		if rg.AuthGrade != grade.AuthUnknown {
			t.Fatalf("expected %s with bits==0 -> AuthUnknown, got %s", algo, rg.AuthGrade)
		}
	}
}

func TestSSHPass2ClosePass1FailAndExpiredCtxNotMiddlebox(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := &ssh.ServerConfig{
		NoClientAuth:  true,
		ServerVersion: "SSH-2.0-OpenSSH_10.0",
		Config:        ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519}},
	}
	srvCfg.AddHostKey(signer)

	// Subtest 1: listener closes right after Pass 1 (Conn #2) before Pass 2 accept.
	t.Run("listener_closed_before_pass2", func(t *testing.T) {
		ln, lerr := net.Listen("tcp", "127.0.0.1:0")
		if lerr != nil {
			t.Fatal(lerr)
		}
		var count atomic.Int32
		go func() {
			for {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				n := count.Add(1)
				if n == 2 {
					// Handle Pass 1 classical then close listener so Pass 2 cannot connect.
					_, _, _, _ = ssh.NewServerConn(c, srvCfg)
					_ = c.Close()
					_ = ln.Close()
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_, _, _, _ = ssh.NewServerConn(conn, srvCfg)
				}(c)
			}
		}()

		host, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portStr)
		out := Probe(context.Background(), host, port, Options{ProbePQC: true, Timeout: time.Second})
		if out.Pass2 == nil {
			t.Fatal("expected Pass2 result")
		}
		if out.Pass2.MiddleboxVerdict == "middlebox_mtu_intolerance" {
			t.Fatalf("closed listener before Pass-2 must not be middlebox_mtu_intolerance: %+v", out.Pass2)
		}
		g := grade.Evaluate(&schema.ScanRecord{
			Target:         schema.TargetInfo{Protocol: detect.ProtocolSSH},
			Pass1Classical: out.Pass1,
			Pass2PQC:       out.Pass2,
		})
		if g.PQCReadiness == grade.ReadinessBlockedMB {
			t.Fatalf("closed listener before Pass-2 must not be BLOCKED_MIDDLEBOX: %+v", g)
		}
	})

	// Subtest 2: Pass 1 fails with reset (outside errNoCommonKEX) -> Pass 2 skipped.
	t.Run("skip_pass2_when_pass1_failed", func(t *testing.T) {
		ln, lerr := net.Listen("tcp", "127.0.0.1:0")
		if lerr != nil {
			t.Fatal(lerr)
		}
		defer ln.Close()
		var count atomic.Int32
		go func() {
			for {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				n := count.Add(1)
				go func(conn net.Conn, idx int32) {
					defer conn.Close()
					if idx == 1 {
						_, _, _, _ = ssh.NewServerConn(conn, srvCfg)
						return
					}
					if tc, ok := conn.(*net.TCPConn); ok {
						_ = tc.SetLinger(0)
					}
				}(c, n)
			}
		}()
		host, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portStr)
		out := Probe(context.Background(), host, port, Options{ProbePQC: true, Timeout: time.Second})
		if out.Pass2 == nil || out.Pass2.Status != "skipped_pass1_failed" || out.Pass2.MiddleboxVerdict != "none" {
			t.Fatalf("expected skipped_pass1_failed with none verdict, got %+v", out.Pass2)
		}
	})

	// Subtest 3: expired context during Pass 2 -> never middlebox_mtu_intolerance / BLOCKED_MIDDLEBOX.
	t.Run("expired_ctx_during_pass2", func(t *testing.T) {
		ln, lerr := net.Listen("tcp", "127.0.0.1:0")
		if lerr != nil {
			t.Fatal(lerr)
		}
		defer ln.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var count atomic.Int32
		go func() {
			for {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				n := count.Add(1)
				go func(conn net.Conn, idx int32) {
					defer conn.Close()
					if idx <= 2 {
						_, _, _, _ = ssh.NewServerConn(conn, srvCfg)
						return
					}
					// Cancel parent ctx once Pass 2 connects and block.
					cancel()
					_, _ = conn.Read(make([]byte, 256))
				}(c, n)
			}
		}()
		host, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portStr)
		out := Probe(ctx, host, port, Options{ProbePQC: true, Timeout: 2 * time.Second})
		if out.Pass2 != nil && out.Pass2.MiddleboxVerdict == "middlebox_mtu_intolerance" {
			t.Fatalf("expired ctx must not trigger middlebox_mtu_intolerance: %+v", out.Pass2)
		}
		g := grade.Evaluate(&schema.ScanRecord{
			Target:         schema.TargetInfo{Protocol: detect.ProtocolSSH},
			Pass1Classical: out.Pass1,
			Pass2PQC:       out.Pass2,
		})
		if g.PQCReadiness == grade.ReadinessBlockedMB {
			t.Fatalf("expired ctx must not trigger BLOCKED_MIDDLEBOX: %+v", g)
		}
	})
}

func TestSSHDualBackendAndCertHostKey(t *testing.T) {
	// P2-04: Conn #1 hits Backend A (Ed25519), Conn #2 hits Backend B (ECDSA P-256).
	// NegotiatedHostKeyAlgo must reflect actual capturedKey.Type() from Conn #2, not Conn #1.
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edSigner, err := ssh.NewSignerFromKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecSigner, err := ssh.NewSignerFromKey(ecPriv)
	if err != nil {
		t.Fatal(err)
	}

	cfgA := &ssh.ServerConfig{NoClientAuth: true, Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeCurve25519}}}
	cfgA.AddHostKey(edSigner)
	cfgB := &ssh.ServerConfig{NoClientAuth: true, Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeCurve25519}}}
	cfgB.AddHostKey(ecSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var count atomic.Int32
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			n := count.Add(1)
			go func(conn net.Conn, idx int32) {
				defer conn.Close()
				if idx == 1 {
					_, _, _, _ = ssh.NewServerConn(conn, cfgA)
				} else {
					_, _, _, _ = ssh.NewServerConn(conn, cfgB)
				}
			}(c, n)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	out := Probe(context.Background(), host, port, Options{ProbePQC: false, Timeout: 2 * time.Second})
	if out.Pass1.Status != "ok" || out.Pass1.SSH == nil {
		t.Fatalf("expected Pass1 ok, got %+v", out.Pass1)
	}
	if out.Pass1.SSH.NegotiatedHostKeyAlgo != ssh.KeyAlgoECDSA256 {
		t.Fatalf("expected actual Conn #2 key type %q, got %q", ssh.KeyAlgoECDSA256, out.Pass1.SSH.NegotiatedHostKeyAlgo)
	}
	if out.Pass1.SSH.HostKeyBits != 256 {
		t.Fatalf("expected 256 bits for ECDSA P-256 host key, got %d", out.Pass1.SSH.HostKeyBits)
	}

	// OpenSSH host certificate (ssh-ed25519-cert-v01@openssh.com) capture and grading.
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatal(err)
	}
	hostCert := &ssh.Certificate{
		Key:             edSigner.PublicKey(),
		Serial:          1,
		CertType:        ssh.HostCert,
		KeyId:           "lab-host",
		ValidPrincipals: []string{"127.0.0.1"},
		ValidAfter:      uint64(time.Now().Add(-time.Hour).Unix()),
		ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
	}
	if err := hostCert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatal(err)
	}
	certSigner, err := ssh.NewCertSigner(hostCert, edSigner)
	if err != nil {
		t.Fatal(err)
	}
	certCfg := &ssh.ServerConfig{NoClientAuth: true, Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeCurve25519}}}
	certCfg.AddHostKey(certSigner)

	lnCert, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnCert.Close()
	go func() {
		for {
			c, aerr := lnCert.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _, _, _ = ssh.NewServerConn(conn, certCfg)
			}(c)
		}
	}()

	cHost, cPortStr, _ := net.SplitHostPort(lnCert.Addr().String())
	cPort, _ := strconv.Atoi(cPortStr)
	certOut := Probe(context.Background(), cHost, cPort, Options{ProbePQC: false, Timeout: 2 * time.Second})
	if certOut.Pass1.Status != "ok" || certOut.Pass1.SSH == nil {
		t.Fatalf("expected SSH cert Pass1 ok, got %+v", certOut.Pass1)
	}
	if certOut.Pass1.SSH.NegotiatedHostKeyAlgo != ssh.CertAlgoED25519v01 {
		t.Fatalf("expected %q, got %q", ssh.CertAlgoED25519v01, certOut.Pass1.SSH.NegotiatedHostKeyAlgo)
	}
	if certOut.Pass1.SSH.HostKeyBits != 255 {
		t.Fatalf("expected 255 bits for Ed25519 cert host key, got %d", certOut.Pass1.SSH.HostKeyBits)
	}
	if certOut.Pass1.SSH.HostKeyCAAlgo != ssh.KeyAlgoED25519 || certOut.Pass1.SSH.HostKeyCABits != 255 {
		t.Fatalf("expected Ed25519 CA metadata (algo=%q bits=%d)", certOut.Pass1.SSH.HostKeyCAAlgo, certOut.Pass1.SSH.HostKeyCABits)
	}
	cg := grade.Evaluate(&schema.ScanRecord{
		Target:         schema.TargetInfo{Protocol: detect.ProtocolSSH},
		Pass1Classical: certOut.Pass1,
	})
	if cg.AuthGrade != grade.AuthClassicalDeprecated || cg.ChainAuthGrade != grade.AuthClassicalDeprecated {
		t.Fatalf("expected CLASSICAL_DEPRECATED leaf and chain for Ed25519 CA host cert, got %+v", cg)
	}
}

func TestSSHHostCertWeakRSA1024CADowngradesChainAuth(t *testing.T) {
	// R3-P2-05: Ed25519 OpenSSH host certificate signed by an RSA-1024 CA must capture
	// HostKeyCAAlgo/HostKeyCABits and downgrade ChainAuthGrade to CLASSICAL_WEAK.
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edSigner, err := ssh.NewSignerFromKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	rsaCAPriv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	rsaCASigner, err := ssh.NewSignerFromKey(rsaCAPriv)
	if err != nil {
		t.Fatal(err)
	}
	hostCert := &ssh.Certificate{
		Key:             edSigner.PublicKey(),
		Serial:          42,
		CertType:        ssh.HostCert,
		KeyId:           "weak-ca-host",
		ValidPrincipals: []string{"127.0.0.1"},
		ValidAfter:      uint64(time.Now().Add(-time.Hour).Unix()),
		ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
	}
	if err := hostCert.SignCert(rand.Reader, rsaCASigner); err != nil {
		t.Fatal(err)
	}
	certSigner, err := ssh.NewCertSigner(hostCert, edSigner)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := &ssh.ServerConfig{
		NoClientAuth: true,
		Config:       ssh.Config{KeyExchanges: []string{ssh.KeyExchangeCurve25519}},
	}
	srvCfg.AddHostKey(certSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _, _, _ = ssh.NewServerConn(conn, srvCfg)
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	out := Probe(context.Background(), host, port, Options{ProbePQC: false, Timeout: 2 * time.Second})
	if out.Pass1.Status != "ok" || out.Pass1.SSH == nil {
		t.Fatalf("expected SSH cert Pass1 ok, got %+v", out.Pass1)
	}
	if out.Pass1.SSH.NegotiatedHostKeyAlgo != ssh.CertAlgoED25519v01 {
		t.Fatalf("expected %q, got %q", ssh.CertAlgoED25519v01, out.Pass1.SSH.NegotiatedHostKeyAlgo)
	}
	if out.Pass1.SSH.HostKeyCAAlgo != hostCert.Signature.Format {
		t.Fatalf("expected HostKeyCAAlgo %q, got %q", hostCert.Signature.Format, out.Pass1.SSH.HostKeyCAAlgo)
	}
	if out.Pass1.SSH.HostKeyCAAlgo != ssh.KeyAlgoRSASHA256 && out.Pass1.SSH.HostKeyCAAlgo != ssh.KeyAlgoRSASHA512 {
		t.Fatalf("expected RFC 8332 RSA-SHA2 CA algo, got %q", out.Pass1.SSH.HostKeyCAAlgo)
	}
	if out.Pass1.SSH.HostKeyCABits != 1024 {
		t.Fatalf("expected HostKeyCABits == 1024, got %d", out.Pass1.SSH.HostKeyCABits)
	}
	g := grade.Evaluate(&schema.ScanRecord{
		Target:         schema.TargetInfo{Protocol: detect.ProtocolSSH},
		Pass1Classical: out.Pass1,
	})
	if g.AuthGrade != grade.AuthClassicalDeprecated {
		t.Fatalf("expected leaf AuthGrade == CLASSICAL_DEPRECATED, got %s (%+v)", g.AuthGrade, g)
	}
	if g.ChainAuthGrade != grade.AuthClassicalWeak {
		t.Fatalf("expected RSA-1024 CA to downgrade ChainAuthGrade to CLASSICAL_WEAK, got %s (%+v)", g.ChainAuthGrade, g)
	}
}

func TestSSHHostCertVerificationAdversarial(t *testing.T) {
	// R4-P2-01: Host certificate CA metadata must only be populated after verifying
	// CertType == ssh.HostCert, non-certificate SignatureKey, and cryptographic CA signature.
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edLeafSigner, err := ssh.NewSignerFromKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	mldsaLeafPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	mldsaLeafSigner, err := ssh.NewSignerFromKey(mldsaLeafPriv)
	if err != nil {
		t.Fatal(err)
	}
	mldsaCAPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	mldsaCASigner, err := ssh.NewSignerFromKey(mldsaCAPriv)
	if err != nil {
		t.Fatal(err)
	}

	makeSignedCert := func(key ssh.PublicKey, certType uint32, ca ssh.Signer) *ssh.Certificate {
		t.Helper()
		c := &ssh.Certificate{
			Key:             key,
			Serial:          7,
			CertType:        certType,
			KeyId:           "adv-host",
			ValidPrincipals: []string{"127.0.0.1"},
			ValidAfter:      uint64(time.Now().Add(-time.Hour).Unix()),
			ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
		}
		if serr := c.SignCert(rand.Reader, ca); serr != nil {
			t.Fatalf("SignCert: %v", serr)
		}
		return c
	}

	probeWithHostKey := func(t *testing.T, hostKey ssh.Signer) (Output, schema.GradingResult) {
		t.Helper()
		srvCfg := &ssh.ServerConfig{
			NoClientAuth: true,
			Config:       ssh.Config{KeyExchanges: []string{ssh.KeyExchangeCurve25519}},
		}
		srvCfg.AddHostKey(hostKey)
		ln, lerr := net.Listen("tcp", "127.0.0.1:0")
		if lerr != nil {
			t.Fatal(lerr)
		}
		defer ln.Close()
		go func() {
			for {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_, _, _, _ = ssh.NewServerConn(conn, srvCfg)
				}(c)
			}
		}()
		host, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portStr)
		out := Probe(context.Background(), host, port, Options{ProbePQC: false, Timeout: 2 * time.Second})
		g := grade.Evaluate(&schema.ScanRecord{
			Target:         schema.TargetInfo{Protocol: detect.ProtocolSSH},
			Pass1Classical: out.Pass1,
		})
		return out, g
	}

	t.Run("valid_ed25519_host_cert_mldsa87_ca", func(t *testing.T) {
		cert := makeSignedCert(edLeafSigner.PublicKey(), ssh.HostCert, mldsaCASigner)
		cs, cerr := ssh.NewCertSigner(cert, edLeafSigner)
		if cerr != nil {
			t.Fatal(cerr)
		}
		out, g := probeWithHostKey(t, cs)
		if out.Pass1.Status != "ok" || out.Pass1.SSH == nil {
			t.Fatalf("expected Pass1 ok, got %+v", out.Pass1)
		}
		if out.Pass1.SSH.HostKeyCAAlgo != ssh.KeyAlgoMLDSA87 {
			t.Fatalf("expected HostKeyCAAlgo %q, got %q", ssh.KeyAlgoMLDSA87, out.Pass1.SSH.HostKeyCAAlgo)
		}
		wantCABits := mldsa.MLDSA87().PublicKeySize() * 8
		if out.Pass1.SSH.HostKeyCABits != wantCABits {
			t.Fatalf("expected HostKeyCABits %d, got %d", wantCABits, out.Pass1.SSH.HostKeyCABits)
		}
		if g.AuthGrade != grade.AuthClassicalDeprecated || g.ChainAuthGrade != grade.AuthClassicalDeprecated {
			t.Fatalf("expected CLASSICAL_DEPRECATED leaf and chain, got %+v", g)
		}
	})

	t.Run("valid_mldsa87_host_cert_mldsa87_ca", func(t *testing.T) {
		cert := makeSignedCert(mldsaLeafSigner.PublicKey(), ssh.HostCert, mldsaCASigner)
		cs, cerr := ssh.NewCertSigner(cert, mldsaLeafSigner)
		if cerr != nil {
			t.Fatal(cerr)
		}
		out, g := probeWithHostKey(t, cs)
		if out.Pass1.Status != "ok" || out.Pass1.SSH == nil {
			t.Fatalf("expected Pass1 ok, got %+v", out.Pass1)
		}
		if out.Pass1.SSH.NegotiatedHostKeyAlgo != ssh.CertAlgoMLDSA87v01Go {
			t.Fatalf("expected %q, got %q", ssh.CertAlgoMLDSA87v01Go, out.Pass1.SSH.NegotiatedHostKeyAlgo)
		}
		if out.Pass1.SSH.HostKeyCAAlgo != ssh.KeyAlgoMLDSA87 {
			t.Fatalf("expected HostKeyCAAlgo %q, got %q", ssh.KeyAlgoMLDSA87, out.Pass1.SSH.HostKeyCAAlgo)
		}
		if g.AuthGrade != grade.AuthCNSA20 || g.ChainAuthGrade != grade.AuthCNSA20 {
			t.Fatalf("expected CNSA_2_0 leaf and chain for valid ML-DSA-87 HostCert, got %+v", g)
		}
	})

	t.Run("tampered_signature_ed25519_cert_fails_closed", func(t *testing.T) {
		cert := makeSignedCert(edLeafSigner.PublicKey(), ssh.HostCert, mldsaCASigner)
		cert.Signature.Blob[0] ^= 0xff
		cs, cerr := ssh.NewCertSigner(cert, edLeafSigner)
		if cerr != nil {
			t.Fatal(cerr)
		}
		out, g := probeWithHostKey(t, cs)
		if out.Pass1.Status != "ok" || out.Pass1.SSH == nil {
			t.Fatalf("expected Pass1 ok (key exchange itself completed), got %+v", out.Pass1)
		}
		if out.Pass1.SSH.HostKeyCAAlgo != "" || out.Pass1.SSH.HostKeyCABits != 0 {
			t.Fatalf("tampered cert must clear CA metadata, got algo=%q bits=%d", out.Pass1.SSH.HostKeyCAAlgo, out.Pass1.SSH.HostKeyCABits)
		}
		if g.ChainAuthGrade != grade.AuthUnknown {
			t.Fatalf("tampered cert must grade ChainAuthGrade==UNKNOWN, got %+v", g)
		}
	})

	t.Run("tampered_signature_mldsa87_cert_fails_closed", func(t *testing.T) {
		cert := makeSignedCert(mldsaLeafSigner.PublicKey(), ssh.HostCert, mldsaCASigner)
		cert.Signature.Blob[0] ^= 0xff
		cs, cerr := ssh.NewCertSigner(cert, mldsaLeafSigner)
		if cerr != nil {
			t.Fatal(cerr)
		}
		out, g := probeWithHostKey(t, cs)
		if out.Pass1.Status != "ok" || out.Pass1.SSH == nil {
			t.Fatalf("expected Pass1 ok, got %+v", out.Pass1)
		}
		if out.Pass1.SSH.HostKeyCAAlgo != "" || out.Pass1.SSH.HostKeyCABits != 0 {
			t.Fatalf("tampered ML-DSA-87 cert must clear CA metadata, got algo=%q bits=%d", out.Pass1.SSH.HostKeyCAAlgo, out.Pass1.SSH.HostKeyCABits)
		}
		if g.ChainAuthGrade != grade.AuthUnknown {
			t.Fatalf("tampered ML-DSA-87 cert must grade ChainAuthGrade==UNKNOWN, got %+v", g)
		}
	})

	t.Run("user_cert_rejected_ed25519", func(t *testing.T) {
		cert := makeSignedCert(edLeafSigner.PublicKey(), ssh.UserCert, mldsaCASigner)
		cs, cerr := ssh.NewCertSigner(cert, edLeafSigner)
		if cerr != nil {
			t.Fatal(cerr)
		}
		out, g := probeWithHostKey(t, cs)
		if out.Pass1.Status != "ok" || out.Pass1.SSH == nil {
			t.Fatalf("expected Pass1 ok, got %+v", out.Pass1)
		}
		if out.Pass1.SSH.HostKeyCAAlgo != "" || out.Pass1.SSH.HostKeyCABits != 0 {
			t.Fatalf("UserCert must not populate host CA metadata, got algo=%q bits=%d", out.Pass1.SSH.HostKeyCAAlgo, out.Pass1.SSH.HostKeyCABits)
		}
		if g.ChainAuthGrade != grade.AuthUnknown {
			t.Fatalf("UserCert must grade ChainAuthGrade==UNKNOWN, got %+v", g)
		}
	})

	t.Run("user_cert_rejected_mldsa87", func(t *testing.T) {
		cert := makeSignedCert(mldsaLeafSigner.PublicKey(), ssh.UserCert, mldsaCASigner)
		cs, cerr := ssh.NewCertSigner(cert, mldsaLeafSigner)
		if cerr != nil {
			t.Fatal(cerr)
		}
		out, g := probeWithHostKey(t, cs)
		if out.Pass1.Status != "ok" || out.Pass1.SSH == nil {
			t.Fatalf("expected Pass1 ok, got %+v", out.Pass1)
		}
		if out.Pass1.SSH.HostKeyCAAlgo != "" || out.Pass1.SSH.HostKeyCABits != 0 {
			t.Fatalf("ML-DSA-87 UserCert must not populate host CA metadata, got algo=%q bits=%d", out.Pass1.SSH.HostKeyCAAlgo, out.Pass1.SSH.HostKeyCABits)
		}
		if g.ChainAuthGrade != grade.AuthUnknown {
			t.Fatalf("ML-DSA-87 UserCert must grade ChainAuthGrade==UNKNOWN, got %+v", g)
		}
	})

	t.Run("nested_certificate_as_signature_key_fails_closed", func(t *testing.T) {
		innerCert := makeSignedCert(edLeafSigner.PublicKey(), ssh.HostCert, mldsaCASigner)
		outerCert := &ssh.Certificate{
			Nonce:           make([]byte, 32),
			Key:             edLeafSigner.PublicKey(),
			Serial:          9,
			CertType:        ssh.HostCert,
			KeyId:           "nested-ca-host",
			ValidPrincipals: []string{"127.0.0.1"},
			ValidAfter:      uint64(time.Now().Add(-time.Hour).Unix()),
			ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
			SignatureKey:    innerCert,
		}
		raw := outerCert.Marshal()
		sig, serr := edLeafSigner.Sign(rand.Reader, raw[:len(raw)-4])
		if serr != nil {
			t.Fatal(serr)
		}
		outerCert.Signature = sig

		// Direct populateSSHHostKey check (defense-in-depth independent of wire parser).
		info := &schema.SSHInfo{NegotiatedKEX: ssh.KeyExchangeCurve25519}
		populateSSHHostKey(info, outerCert, ssh.CertAlgoED25519v01, "127.0.0.1")
		if info.HostKeyCAAlgo != "" || info.HostKeyCABits != 0 {
			t.Fatalf("nested *ssh.Certificate SignatureKey must clear CA metadata, got algo=%q bits=%d", info.HostKeyCAAlgo, info.HostKeyCABits)
		}
		g := grade.Evaluate(&schema.ScanRecord{
			Target:         schema.TargetInfo{Protocol: detect.ProtocolSSH},
			Pass1Classical: schema.Pass1Result{Status: "ok", SSH: info},
		})
		if g.ChainAuthGrade != grade.AuthUnknown {
			t.Fatalf("nested *ssh.Certificate SignatureKey must grade ChainAuthGrade==UNKNOWN, got %+v", g)
		}

		// Live server check: wire parser also rejects nested certificate authority.
		cs, cerr := ssh.NewCertSigner(outerCert, edLeafSigner)
		if cerr != nil {
			t.Fatal(cerr)
		}
		out, liveGrade := probeWithHostKey(t, cs)
		if out.Pass1.SSH != nil && (out.Pass1.SSH.HostKeyCAAlgo != "" || out.Pass1.SSH.HostKeyCABits != 0) {
			t.Fatalf("live nested cert must not populate CA metadata, got %+v", out.Pass1.SSH)
		}
		if liveGrade.ChainAuthGrade != grade.AuthUnknown {
			t.Fatalf("live nested cert must grade ChainAuthGrade==UNKNOWN, got %+v", liveGrade)
		}
	})

	t.Run("composite_mldsa44_ed25519_key_and_cert_discovery", func(t *testing.T) {
		compPriv, cerr := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
		if cerr != nil {
			t.Fatal(cerr)
		}
		compSigner, serr := ssh.NewSignerFromKey(compPriv)
		if serr != nil {
			t.Fatal(serr)
		}
		wantBits := (mldsa.MLDSA44().PublicKeySize() + ed25519.PublicKeySize) * 8

		outKey, gKey := probeWithHostKey(t, compSigner)
		if outKey.Pass1.Status != "ok" || outKey.Pass1.SSH == nil {
			t.Fatalf("expected composite host key Pass1 ok, got %+v", outKey.Pass1)
		}
		if outKey.Pass1.SSH.NegotiatedHostKeyAlgo != ssh.KeyAlgoMLDSA44Ed25519 || outKey.Pass1.SSH.HostKeyBits != wantBits {
			t.Fatalf("unexpected composite host key metadata: %+v", outKey.Pass1.SSH)
		}
		if gKey.AuthGrade != grade.AuthPQCNIST || gKey.ChainAuthGrade != grade.AuthPQCNIST {
			t.Fatalf("expected PQC_NIST for composite host key, got %+v", gKey)
		}

		compCert := makeSignedCert(compSigner.PublicKey(), ssh.HostCert, mldsaCASigner)
		compCertSigner, cerr := ssh.NewCertSigner(compCert, compSigner)
		if cerr != nil {
			t.Fatal(cerr)
		}
		outCert, gCert := probeWithHostKey(t, compCertSigner)
		if outCert.Pass1.Status != "ok" || outCert.Pass1.SSH == nil {
			t.Fatalf("expected composite host cert Pass1 ok, got %+v", outCert.Pass1)
		}
		if outCert.Pass1.SSH.NegotiatedHostKeyAlgo != ssh.CertAlgoMLDSA44Ed25519 || outCert.Pass1.SSH.HostKeyCAAlgo != ssh.KeyAlgoMLDSA87 {
			t.Fatalf("unexpected composite host cert metadata: %+v", outCert.Pass1.SSH)
		}
		if gCert.AuthGrade != grade.AuthPQCNIST || gCert.ChainAuthGrade != grade.AuthPQCNIST {
			t.Fatalf("expected PQC_NIST for composite host cert, got %+v", gCert)
		}
	})

	// R5A-P1-03: live adversarial tests for expired, not-yet-valid, wrong-principal, and
	// unknown-critical-option ML-DSA-87 host certs.
	makeCustomHostCert := func(t *testing.T, principals []string, validAfter, validBefore uint64, critOpts map[string]string) ssh.Signer {
		t.Helper()
		c := &ssh.Certificate{
			Key:             mldsaLeafSigner.PublicKey(),
			Serial:          77,
			CertType:        ssh.HostCert,
			KeyId:           "adv-mldsa87-host",
			ValidPrincipals: principals,
			ValidAfter:      validAfter,
			ValidBefore:     validBefore,
			Permissions:     ssh.Permissions{CriticalOptions: critOpts},
		}
		if serr := c.SignCert(rand.Reader, mldsaCASigner); serr != nil {
			t.Fatalf("SignCert: %v", serr)
		}
		cs, cerr := ssh.NewCertSigner(c, mldsaLeafSigner)
		if cerr != nil {
			t.Fatalf("NewCertSigner: %v", cerr)
		}
		return cs
	}

	now := time.Now().UTC()
	for _, tc := range []struct {
		name        string
		principals  []string
		validAfter  uint64
		validBefore uint64
		critOpts    map[string]string
	}{
		{
			name:        "expired_mldsa87_host_cert_rejected",
			principals:  []string{"127.0.0.1"},
			validAfter:  uint64(now.Add(-2 * time.Hour).Unix()),
			validBefore: uint64(now.Add(-time.Minute).Unix()),
		},
		{
			name:        "not_yet_valid_mldsa87_host_cert_rejected",
			principals:  []string{"127.0.0.1"},
			validAfter:  uint64(now.Add(time.Hour).Unix()),
			validBefore: uint64(now.Add(2 * time.Hour).Unix()),
		},
		{
			name:        "wrong_principal_mldsa87_host_cert_rejected",
			principals:  []string{"wrong.example.internal"},
			validAfter:  uint64(now.Add(-time.Hour).Unix()),
			validBefore: uint64(now.Add(time.Hour).Unix()),
		},
		{
			name:        "unknown_critical_option_mldsa87_host_cert_rejected",
			principals:  []string{"127.0.0.1"},
			validAfter:  uint64(now.Add(-time.Hour).Unix()),
			validBefore: uint64(now.Add(time.Hour).Unix()),
			critOpts:    map[string]string{"force-command": "/bin/false"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := makeCustomHostCert(t, tc.principals, tc.validAfter, tc.validBefore, tc.critOpts)
			out, g := probeWithHostKey(t, cs)
			if out.Pass1.Status != "ok" || out.Pass1.SSH == nil {
				t.Fatalf("expected Pass1 ok, got %+v", out.Pass1)
			}
			if out.Pass1.SSH.HostKeyCAAlgo != "" || out.Pass1.SSH.HostKeyCABits != 0 {
				t.Fatalf("%s: expected cleared CA metadata, got algo=%q bits=%d", tc.name, out.Pass1.SSH.HostKeyCAAlgo, out.Pass1.SSH.HostKeyCABits)
			}
			if g.ChainAuthGrade != grade.AuthUnknown {
				t.Fatalf("%s: expected ChainAuthGrade==UNKNOWN, got %+v", tc.name, g)
			}
		})
	}

	t.Run("verify_host_cert_canonical_host_infinity_and_negative_time", func(t *testing.T) {
		cert := &ssh.Certificate{
			Key:             mldsaLeafSigner.PublicKey(),
			Serial:          88,
			CertType:        ssh.HostCert,
			KeyId:           "canon-host",
			ValidPrincipals: []string{"Example.COM."},
			ValidAfter:      uint64(now.Add(-time.Hour).Unix()),
			ValidBefore:     ssh.CertTimeInfinity,
		}
		if serr := cert.SignCert(rand.Reader, mldsaCASigner); serr != nil {
			t.Fatal(serr)
		}
		if !verifySSHHostCert(cert, "  [example.com.]  ", now) {
			t.Fatal("expected canonicalized targetHost and CertTimeInfinity to verify")
		}
		if verifySSHHostCert(cert, "example.com", time.Unix(-1, 0)) {
			t.Fatal("expected negative Unix timestamp to fail closed")
		}
		for _, emptyHost := range []string{"", "   ", "[.]"} {
			if verifySSHHostCert(cert, emptyHost, now) {
				t.Fatalf("expected empty canonicalized targetHost %q to fail closed", emptyHost)
			}
		}
	})

	// R7A-P2-03: HostCert with nil/empty ValidPrincipals or any "" principal entry must fail
	// closed strictly matching (*ssh.CertChecker).CheckCert in both unit and live handshakes.
	signRawHostCert := func(t *testing.T, principals []string) *ssh.Certificate {
		t.Helper()
		nonce := make([]byte, 32)
		if _, rerr := rand.Read(nonce); rerr != nil {
			t.Fatal(rerr)
		}
		c := &ssh.Certificate{
			Nonce:           nonce,
			Key:             mldsaLeafSigner.PublicKey(),
			Serial:          99,
			CertType:        ssh.HostCert,
			KeyId:           "empty-principal-host",
			ValidPrincipals: principals,
			ValidAfter:      uint64(now.Add(-time.Hour).Unix()),
			ValidBefore:     uint64(now.Add(time.Hour).Unix()),
			SignatureKey:    mldsaCASigner.PublicKey(),
		}
		raw := c.Marshal()
		sig, serr := mldsaCASigner.Sign(rand.Reader, raw[:len(raw)-4])
		if serr != nil {
			t.Fatalf("raw CA Sign: %v", serr)
		}
		c.Signature = sig
		if verr := c.SignatureKey.Verify(raw[:len(raw)-4], c.Signature); verr != nil {
			t.Fatalf("sanity check: raw CA signature failed verification: %v", verr)
		}
		return c
	}

	for _, tc := range []struct {
		name       string
		principals []string
	}{
		{"nil_valid_principals_mldsa87_host_cert_rejected", nil},
		{"empty_string_principal_mldsa87_host_cert_rejected", []string{""}},
		{"mixed_valid_and_empty_principal_mldsa87_host_cert_rejected", []string{"127.0.0.1", ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := signRawHostCert(t, tc.principals)
			if verifySSHHostCert(cert, "127.0.0.1", now) {
				t.Fatalf("%s: expected verifySSHHostCert(..., 127.0.0.1) == false", tc.name)
			}
			if verifySSHHostCert(cert, "", now) {
				t.Fatalf("%s: expected verifySSHHostCert(..., \"\") == false", tc.name)
			}
			cs, cerr := ssh.NewCertSigner(cert, mldsaLeafSigner)
			if cerr != nil {
				t.Fatal(cerr)
			}
			out, g := probeWithHostKey(t, cs)
			if out.Pass1.Status != "ok" || out.Pass1.SSH == nil {
				t.Fatalf("%s: expected Pass1 ok, got %+v", tc.name, out.Pass1)
			}
			if out.Pass1.SSH.HostKeyCAAlgo != "" || out.Pass1.SSH.HostKeyCABits != 0 {
				t.Fatalf("%s: expected cleared CA metadata, got algo=%q bits=%d", tc.name, out.Pass1.SSH.HostKeyCAAlgo, out.Pass1.SSH.HostKeyCABits)
			}
			if g.ChainAuthGrade != grade.AuthUnknown {
				t.Fatalf("%s: expected ChainAuthGrade==UNKNOWN, got %+v", tc.name, g)
			}
		})
	}
}

func TestSSHPQCOnlyUnsupportedKEXAndBannerOnlyDropNotMiddlebox(t *testing.T) {
	// R5A-P2-03(a): mlkem1024nistp384-sha384-only server where neither Pass 1 nor Pass 2 can
	// negotiate KEX must NOT emit Pass2.Status=="ok" with empty NegotiatedSSHKEX.
	t.Run("mlkem1024_only_server_pass2_not_ok", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
					_, _ = conn.Write([]byte("SSH-2.0-CNSA2Only_1.0\r\n"))
					br := bufio.NewReader(conn)
					if _, berr := detect.ReadSSHBanner(br); berr != nil {
						return
					}
					pkt := buildRawKEXInitPacket("mlkem1024nistp384-sha384", "ssh-mldsa-87")
					_, _ = conn.Write(pkt)
					closeWriteAndDrainSSH(conn, br)
				}(c)
			}
		}()

		host, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portStr)
		out := Probe(context.Background(), host, port, Options{ProbePQC: true, Timeout: time.Second})
		if out.Pass1.Status != "ok" || out.Pass1.SSH == nil {
			t.Fatalf("expected Pass1 ok with advertised capabilities, got %+v", out.Pass1)
		}
		if out.Pass2 == nil {
			t.Fatal("expected non-nil Pass2 result")
		}
		if out.Pass2.Status == "ok" {
			t.Fatalf("Pass2.Status must never be 'ok' when NegotiatedSSHKEX is empty: %+v", out.Pass2)
		}
		if out.Pass2.NegotiatedSSHKEX != "" {
			t.Fatalf("expected empty NegotiatedSSHKEX, got %q", out.Pass2.NegotiatedSSHKEX)
		}
		if out.Pass2.MiddleboxVerdict != "none" {
			t.Fatalf("expected MiddleboxVerdict=='none', got %q", out.Pass2.MiddleboxVerdict)
		}
		g := grade.Evaluate(&schema.ScanRecord{
			Target:         schema.TargetInfo{Protocol: detect.ProtocolSSH, Host: host, Port: port},
			Pass1Classical: out.Pass1,
			Pass2PQC:       out.Pass2,
		})
		if g.CNSA2Compliant || g.KEXGrade != grade.KEXUnknown || g.PQCReadiness != grade.ReadinessError {
			t.Fatalf("unexpected grading for unnegotiated mlkem1024-only server: %+v", g)
		}
	})

	// R5A-P2-03(b): Conn #3 EOF or TCP RST after reading <=255 B (banner-only MaxStartups drop)
	// must NOT classify as middlebox_mtu_intolerance or BLOCKED_MIDDLEBOX.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := &ssh.ServerConfig{
		NoClientAuth:  true,
		ServerVersion: "SSH-2.0-OpenSSH_10.0",
		Config:        ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519}},
	}
	srvCfg.AddHostKey(signer)

	for _, useReset := range []bool{false, true} {
		name := "conn3_banner_only_eof_not_middlebox"
		if useReset {
			name = "conn3_banner_only_reset_not_middlebox"
		}
		t.Run(name, func(t *testing.T) {
			ln, lerr := net.Listen("tcp", "127.0.0.1:0")
			if lerr != nil {
				t.Fatal(lerr)
			}
			defer ln.Close()
			var count atomic.Int32
			go func() {
				for {
					c, aerr := ln.Accept()
					if aerr != nil {
						return
					}
					n := count.Add(1)
					go func(conn net.Conn, idx int32) {
						defer conn.Close()
						if idx <= 2 {
							_, _, _, _ = ssh.NewServerConn(conn, srvCfg)
							return
						}
						// Simulate MaxStartups drop immediately after reading <=255B client banner
						// (no server banner sent, so client never writes KEXINIT).
						_, _ = conn.Read(make([]byte, 255))
						if useReset {
							if tc, ok := conn.(*net.TCPConn); ok {
								_ = tc.SetLinger(0)
							}
							return
						}
						closeWriteAndDrainSSH(conn, conn)
					}(c, n)
				}
			}()

			host, portStr, _ := net.SplitHostPort(ln.Addr().String())
			port, _ := strconv.Atoi(portStr)
			out := Probe(context.Background(), host, port, Options{ProbePQC: true, Timeout: time.Second})
			if out.Pass1.Status != "ok" {
				t.Fatalf("expected Pass1 ok, got %+v", out.Pass1)
			}
			if out.Pass2 == nil {
				t.Fatal("expected non-nil Pass2")
			}
			if out.Pass2.MiddleboxVerdict == "middlebox_mtu_intolerance" {
				t.Fatalf("banner-only Conn #3 drop (<=255B written) must not trigger middlebox_mtu_intolerance: %+v", out.Pass2)
			}
			g := grade.Evaluate(&schema.ScanRecord{
				Target:         schema.TargetInfo{Protocol: detect.ProtocolSSH, Host: host, Port: port},
				Pass1Classical: out.Pass1,
				Pass2PQC:       out.Pass2,
			})
			if g.PQCReadiness == grade.ReadinessBlockedMB {
				t.Fatalf("banner-only Conn #3 drop must not grade BLOCKED_MIDDLEBOX: %+v", g)
			}
		})
	}
}

func buildRawSSHPacket(msgType byte, body []byte) []byte {
	payload := make([]byte, 1+len(body))
	payload[0] = msgType
	copy(payload[1:], body)
	padLen := 8 - ((5 + len(payload)) % 8)
	if padLen < 4 {
		padLen += 8
	}
	pktLen := 1 + len(payload) + padLen
	pkt := make([]byte, 4+pktLen)
	binary.BigEndian.PutUint32(pkt[0:4], uint32(pktLen))
	pkt[4] = byte(padLen)
	copy(pkt[5:], payload)
	return pkt
}

type sinkConn struct {
	net.Conn
	buf bytes.Buffer
}

func (s *sinkConn) Write(p []byte) (int, error) {
	return s.buf.Write(p)
}

func TestSSHPass2BannerAndKEXInitDropWithoutServerKEXInitNotMiddlebox(t *testing.T) {
	// R6A-P2-01: Conn #1 & #2 succeed with mlkem768x25519-sha256,curve25519-sha256.
	// Conn #3 sends ONLY the server banner (no server SSH_MSG_KEXINIT), reads the client
	// banner + full >255B client SSH_MSG_KEXINIT, and closes (EOF) or resets (RST).
	// Must NOT classify as middlebox_mtu_intolerance or BLOCKED_MIDDLEBOX because
	// SSH_MSG_KEX_HYBRID_INIT (msgType 30) was never sent.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := &ssh.ServerConfig{
		NoClientAuth:  true,
		ServerVersion: "SSH-2.0-OpenSSH_10.0",
		Config:        ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519}},
	}
	srvCfg.AddHostKey(signer)

	for _, useReset := range []bool{false, true} {
		name := "conn3_banner_plus_client_kexinit_eof_not_middlebox"
		if useReset {
			name = "conn3_banner_plus_client_kexinit_reset_not_middlebox"
		}
		t.Run(name, func(t *testing.T) {
			ln, lerr := net.Listen("tcp", "127.0.0.1:0")
			if lerr != nil {
				t.Fatal(lerr)
			}
			defer ln.Close()
			var count atomic.Int32
			var sawClientKEXInit atomic.Bool
			go func() {
				for {
					c, aerr := ln.Accept()
					if aerr != nil {
						return
					}
					n := count.Add(1)
					go func(conn net.Conn, idx int32) {
						defer conn.Close()
						_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
						if idx <= 2 {
							_, _, _, _ = ssh.NewServerConn(conn, srvCfg)
							return
						}
						// Send ONLY banner (no server SSH_MSG_KEXINIT).
						_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_10.0\r\n"))
						br := bufio.NewReader(conn)
						if _, berr := detect.ReadSSHBanner(br); berr != nil {
							return
						}
						kexPkt, kerr := readUnencryptedPacket(br)
						if kerr == nil && len(kexPkt) > 255 && kexPkt[0] == msgKexInit {
							sawClientKEXInit.Store(true)
						}
						if useReset {
							if tc, ok := conn.(*net.TCPConn); ok {
								_ = tc.SetLinger(0)
							}
							return
						}
						closeWriteAndDrainSSH(conn, br)
					}(c, n)
				}
			}()

			host, portStr, _ := net.SplitHostPort(ln.Addr().String())
			port, _ := strconv.Atoi(portStr)
			out := Probe(context.Background(), host, port, Options{ProbePQC: true, Timeout: 2 * time.Second})
			if out.Pass1.Status != "ok" {
				t.Fatalf("expected Pass1 ok, got %+v", out.Pass1)
			}
			if !sawClientKEXInit.Load() {
				t.Fatal("expected Conn #3 mock server to receive >255B client SSH_MSG_KEXINIT")
			}
			if out.Pass2 == nil {
				t.Fatal("expected non-nil Pass2")
			}
			if out.Pass2.MiddleboxVerdict == "middlebox_mtu_intolerance" {
				t.Fatalf("Conn #3 drop after client KEXINIT (no SSH_MSG_KEX_HYBRID_INIT) must not trigger middlebox_mtu_intolerance: %+v", out.Pass2)
			}
			if out.Pass2.MiddleboxVerdict != "none" {
				t.Fatalf("expected MiddleboxVerdict=='none', got %q (%+v)", out.Pass2.MiddleboxVerdict, out.Pass2)
			}
			g := grade.Evaluate(&schema.ScanRecord{
				Target:         schema.TargetInfo{Protocol: detect.ProtocolSSH, Host: host, Port: port},
				Pass1Classical: out.Pass1,
				Pass2PQC:       out.Pass2,
			})
			if g.PQCReadiness == grade.ReadinessBlockedMB {
				t.Fatalf("Conn #3 drop without SSH_MSG_KEX_HYBRID_INIT must not grade BLOCKED_MIDDLEBOX: %+v", g)
			}
		})
	}
}

func TestSSHTrackConnOutgoingParser(t *testing.T) {
	banner := []byte("SSH-2.0-pqcmap-0.1.0\r\n")
	kexInit := buildRawKEXInitPacket(ssh.KeyExchangeMLKEM768X25519, ssh.KeyAlgoED25519)
	ignorePkt := buildRawSSHPacket(msgIgnore, []byte("ignore-me"))
	hybridInit := buildRawSSHPacket(msgKexHybridInit, make([]byte, 1220))
	newKeys := buildRawSSHPacket(msgNewKeys, nil)

	feedChunked := func(stream []byte, chunkSize int) bool {
		tc := &sshTrackConn{Conn: &sinkConn{}}
		if chunkSize <= 0 {
			_, _ = tc.Write(stream)
		} else {
			for i := 0; i < len(stream); i += chunkSize {
				end := min(i+chunkSize, len(stream))
				_, _ = tc.Write(stream[i:end])
			}
		}
		got, _ := tc.snapshot()
		return got
	}

	fullStream := slices.Concat(banner, kexInit, hybridInit)
	for _, chunk := range []int{0, 1, 2, 3, 5, 7, 13, 64} {
		if !feedChunked(fullStream, chunk) {
			t.Fatalf("chunk=%d: expected hybridInitSent==true for banner+KEXINIT+HYBRID_INIT", chunk)
		}
	}

	withIgnore := slices.Concat(banner, kexInit, ignorePkt, hybridInit)
	if !feedChunked(withIgnore, 3) {
		t.Fatal("expected hybridInitSent==true when SSH_MSG_IGNORE precedes SSH_MSG_KEX_HYBRID_INIT")
	}

	kexOnly := slices.Concat(banner, kexInit)
	if feedChunked(kexOnly, 0) {
		t.Fatal("expected hybridInitSent==false when only banner+KEXINIT was written")
	}

	hybridBeforeKex := slices.Concat(banner, hybridInit)
	if feedChunked(hybridBeforeKex, 0) {
		t.Fatal("expected hybridInitSent==false when SSH_MSG_KEX_HYBRID_INIT precedes SSH_MSG_KEXINIT")
	}

	truncatedHybrid := slices.Concat(banner, kexInit, hybridInit[:len(hybridInit)-1])
	if feedChunked(truncatedHybrid, 5) {
		t.Fatal("expected hybridInitSent==false for incomplete SSH_MSG_KEX_HYBRID_INIT packet")
	}

	afterNewKeys := slices.Concat(banner, kexInit, newKeys, hybridInit)
	if feedChunked(afterNewKeys, 7) {
		t.Fatal("expected parser to stop after SSH_MSG_NEWKEYS and not parse subsequent bytes")
	}

	badBanner := slices.Concat([]byte("NOTSSH-2.0\r\n"), kexInit, hybridInit)
	if feedChunked(badBanner, 0) {
		t.Fatal("expected bad banner to fail closed")
	}

	overlongBanner := slices.Concat(bytes.Repeat([]byte("A"), 300), []byte("\r\n"), kexInit, hybridInit)
	if feedChunked(overlongBanner, 0) {
		t.Fatal("expected overlong banner to fail closed")
	}

	badFrame := append([]byte(nil), kexInit...)
	binary.BigEndian.PutUint32(badFrame[0:4], 13) // misaligned packet length
	if feedChunked(slices.Concat(banner, badFrame, hybridInit), 0) {
		t.Fatal("expected misaligned packet header to fail closed")
	}
}

func TestSSHClientVersionUserAgent(t *testing.T) {
	if got := ClientVersion("pqcmap-0.1.0"); got != "SSH-2.0-pqcmap-0.1.0" {
		t.Fatalf("ClientVersion(pqcmap-0.1.0) = %q, want %q", got, "SSH-2.0-pqcmap-0.1.0")
	}
	if got := ClientVersion(""); got != "SSH-2.0-pqcmap-dev" {
		t.Fatalf("ClientVersion(\"\") = %q, want %q", got, "SSH-2.0-pqcmap-dev")
	}
	if got := ClientVersion("pqcmap-0.1.0\r\nInjected: bad"); got != "SSH-2.0-pqcmap-0.1.0Injected:bad" {
		t.Fatalf("ClientVersion must strip CR/LF/spaces, got %q", got)
	}
	if got := ClientVersion(strings.Repeat("a", 300)); len(got) != 253 {
		t.Fatalf("ClientVersion must cap at 253 bytes (255 with CRLF), got len=%d", len(got))
	}

	// Verify live Probe sends "SSH-2.0-pqcmap-0.1.0" on both CaptureKEXInit and negotiateSSH.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var (
		mu      sync.Mutex
		banners []string
	)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 2 {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = io.WriteString(c, "SSH-2.0-OpenSSH_10.6\r\n")
			r := bufio.NewReader(c)
			line, rerr := r.ReadString('\n')
			if rerr == nil {
				mu.Lock()
				banners = append(banners, strings.TrimRight(line, "\r\n"))
				mu.Unlock()
			}
			_, _ = c.Write(buildRawKEXInitPacket(ssh.KeyExchangeCurve25519, ssh.KeyAlgoED25519))
			closeWriteAndDrainSSH(c, r)
			_ = c.Close()
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	_ = Probe(context.Background(), host, port, Options{
		Timeout:   2 * time.Second,
		UserAgent: "pqcmap-0.1.0",
	})
	_ = ln.Close()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if len(banners) != 2 {
		t.Fatalf("expected 2 SSH connections capturing client banner, got %d (%v)", len(banners), banners)
	}
	for i, got := range banners {
		if got != "SSH-2.0-pqcmap-0.1.0" {
			t.Fatalf("conn %d client banner = %q, want %q", i, got, "SSH-2.0-pqcmap-0.1.0")
		}
	}
}

func TestClassifySSHNetErrWindowsForciblyClosed(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "WSAECONNRESET_msg",
			err:  errors.New("ssh: handshake failed: read tcp 127.0.0.1:49429->127.0.0.1:49426: wsarecv: An existing connection was forcibly closed by the remote host."),
			want: "reset",
		},
		{
			name: "WSAECONNRESET_errno_10054",
			err:  &net.OpError{Op: "read", Net: "tcp", Err: &os.SyscallError{Syscall: "wsarecv", Err: syscall.Errno(10054)}},
			want: "reset",
		},
		{
			name: "WSAECONNABORTED_msg",
			err:  errors.New("ssh: handshake failed: write tcp 127.0.0.1:49429->127.0.0.1:49426: wsasend: An established connection was aborted by the software in your host machine."),
			want: "reset",
		},
		{
			name: "WSAECONNABORTED_errno_10053",
			err:  &net.OpError{Op: "read", Net: "tcp", Err: &os.SyscallError{Syscall: "wsarecv", Err: syscall.Errno(10053)}},
			want: "reset",
		},
	}
	for _, tc := range cases {
		if got := wireguard.ClassifyNetErr(tc.err, "connect_error"); got != tc.want {
			t.Fatalf("%s: wireguard.ClassifyNetErr = %q, want %q", tc.name, got, tc.want)
		}
		if got := classifySSHErr(tc.err); got != tc.want {
			t.Fatalf("%s: classifySSHErr = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestSSHRFC10042AdvertisedOnlyNotPromoted(t *testing.T) {
	// Verify writeClientKEXInit advertises all 3 RFC 10042 hybrids and Probe truthfully reports
	// advertised_only when a server advertises mlkem1024nistp384-sha384 without mlkem768x25519-sha256.
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edSigner, err := ssh.NewSignerFromKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := &ssh.ServerConfig{
		NoClientAuth: true,
		Config:       ssh.Config{KeyExchanges: []string{ssh.KeyExchangeCurve25519}},
	}
	srvCfg.AddHostKey(edSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var connNum int
	var mu sync.Mutex
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			mu.Lock()
			connNum++
			n := connNum
			mu.Unlock()
			go func(conn net.Conn, idx int) {
				defer conn.Close()
				if idx == 1 {
					// KEXINIT peek connection: advertise RFC 10042 mlkem1024nistp384-sha384 only.
					_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_10.2_RFC10042Test\r\n"))
					buf := make([]byte, 256)
					_, _ = conn.Read(buf)
					var payload bytes.Buffer
					payload.WriteByte(20) // SSH_MSG_KEXINIT
					payload.Write(make([]byte, 16))
					writeNL := func(list []string) {
						s := strings.Join(list, ",")
						var l [4]byte
						l[0] = byte(len(s) >> 24)
						l[1] = byte(len(s) >> 16)
						l[2] = byte(len(s) >> 8)
						l[3] = byte(len(s))
						payload.Write(l[:])
						payload.WriteString(s)
					}
					writeNL([]string{"mlkem1024nistp384-sha384", "curve25519-sha256"})
					writeNL([]string{"ssh-ed25519"})
					writeNL([]string{"aes256-gcm@openssh.com"})
					writeNL([]string{"aes256-gcm@openssh.com"})
					writeNL([]string{"hmac-sha2-512-etm@openssh.com"})
					writeNL([]string{"hmac-sha2-512-etm@openssh.com"})
					writeNL([]string{"none"})
					writeNL([]string{"none"})
					writeNL(nil)
					writeNL(nil)
					payload.WriteByte(0)
					payload.Write([]byte{0, 0, 0, 0})
					pkt := makeRawSSHPacket(payload.Bytes())
					_, _ = conn.Write(pkt)
					closeWriteAndDrainSSH(conn, conn)
					return
				}
				_, _, _, _ = ssh.NewServerConn(conn, srvCfg)
			}(c, n)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	out := Probe(context.Background(), host, port, Options{ProbePQC: true, Timeout: 2 * time.Second})
	if out.Pass1.Status != "ok" || out.Pass1.SSH == nil {
		t.Fatalf("Pass1 = %+v, want ok", out.Pass1)
	}
	if out.Pass2 == nil || out.Pass2.Status != "advertised_only" {
		t.Fatalf("Pass2 = %+v, want status=advertised_only", out.Pass2)
	}
	g := grade.Evaluate(&schema.ScanRecord{
		Target:         schema.TargetInfo{Protocol: detect.ProtocolSSH},
		Pass1Classical: out.Pass1,
		Pass2PQC:       out.Pass2,
	})
	if g.KEXGrade != grade.KEXClassicalDeprecated || g.PQCReadiness != grade.ReadinessNone {
		t.Fatalf("advertised_only RFC 10042 must not promote KEXGrade: %+v", g)
	}
}

func makeRawSSHPacket(payload []byte) []byte {
	padLen := 8 - ((len(payload) + 5) % 8)
	if padLen < 4 {
		padLen += 8
	}
	pktLen := len(payload) + 1 + padLen
	out := make([]byte, 4+pktLen)
	out[0] = byte(pktLen >> 24)
	out[1] = byte(pktLen >> 16)
	out[2] = byte(pktLen >> 8)
	out[3] = byte(pktLen)
	out[4] = byte(padLen)
	copy(out[5:], payload)
	return out
}
