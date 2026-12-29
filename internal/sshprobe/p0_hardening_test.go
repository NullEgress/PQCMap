package sshprobe

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/NullEgress/PQCMap/internal/detect"
	"github.com/NullEgress/PQCMap/internal/grade"
	"github.com/NullEgress/PQCMap/internal/schema"
	"github.com/NullEgress/PQCMap/internal/wireguard"
)

func p0SSHBuildPacket(payload []byte) []byte {
	const blockSize = 8
	padLen := blockSize - ((5 + len(payload)) % blockSize)
	if padLen < 4 {
		padLen += blockSize
	}
	pktLen := 1 + len(payload) + padLen
	pkt := make([]byte, 4+pktLen)
	binary.BigEndian.PutUint32(pkt[0:4], uint32(pktLen))
	pkt[4] = byte(padLen)
	copy(pkt[5:], payload)
	return pkt
}

func p0SSHBuildKEXInitPacket(kexList, hostKeyList string) []byte {
	var payload []byte
	payload = append(payload, msgKexInit)
	var cookie [16]byte
	_, _ = io.ReadFull(rand.Reader, cookie[:])
	payload = append(payload, cookie[:]...)
	lists := []string{
		kexList,
		hostKeyList,
		"aes256-gcm@openssh.com",
		"aes256-gcm@openssh.com",
		"hmac-sha2-256",
		"hmac-sha2-256",
		"none",
		"none",
		"",
		"",
	}
	for _, item := range lists {
		payload = appendSSHString(payload, item)
	}
	payload = append(payload, 0, 0, 0, 0, 0)
	return p0SSHBuildPacket(payload)
}

func p0SSHBuildIgnorePacket(dataLen int) []byte {
	payload := make([]byte, 1+4+dataLen)
	payload[0] = msgIgnore
	binary.BigEndian.PutUint32(payload[1:5], uint32(dataLen))
	return p0SSHBuildPacket(payload)
}

func TestP0SSHIgnoreFloodPass1WireLimitExceeded(t *testing.T) {
	kexPkt := p0SSHBuildKEXInitPacket(
		"curve25519-sha256,mlkem768x25519-sha256",
		"ssh-ed25519",
	)
	ignorePkt := p0SSHBuildIgnorePacket(32 * 1024)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var connNum atomic.Int32
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			n := connNum.Add(1)
			go func(conn net.Conn, idx int32) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				if _, werr := conn.Write([]byte("SSH-2.0-p0flood\r\n")); werr != nil {
					return
				}
				r := bufio.NewReader(conn)
				if _, berr := detect.ReadSSHBanner(r); berr != nil {
					return
				}
				if _, werr := conn.Write(kexPkt); werr != nil {
					return
				}
				if idx == 1 {
					// Drain until client closes so Windows loopback does not emit a premature RST
					// wiping unread kexPkt bytes from the client receive buffer.
					closeWriteAndDrainSSH(conn, r)
					return
				}
				// Read client KEXINIT and ECDH init so closing doesn't RST unread client bytes.
				if _, perr := readUnencryptedPacket(r); perr != nil {
					return
				}
				if _, perr := readUnencryptedPacket(r); perr != nil {
					return
				}
				// Pass 1 flood: attempt to send 2 MiB+ of valid SSH_MSG_IGNORE packets.
				for range 70 {
					if _, werr := conn.Write(ignorePkt); werr != nil {
						return
					}
				}
				closeWriteAndDrainSSH(conn, r)
			}(c, n)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	out := Probe(context.Background(), host, port, Options{
		ProbePQC: true,
		Timeout:  3 * time.Second,
	})
	if out.Pass1.Status != "wire_limit_exceeded" {
		t.Fatalf("expected Pass1.Status==wire_limit_exceeded, got %+v", out.Pass1)
	}
	if out.Pass2 == nil || out.Pass2.Status != "skipped_pass1_failed" || out.Pass2.MiddleboxVerdict != "none" {
		t.Fatalf("expected Pass2 skipped_pass1_failed with verdict=none, got %+v", out.Pass2)
	}
	g := grade.Evaluate(&schema.ScanRecord{
		Target:         schema.TargetInfo{Protocol: detect.ProtocolSSH, Host: host, Port: port},
		Pass1Classical: out.Pass1,
		Pass2PQC:       out.Pass2,
	})
	if g.PQCReadiness == grade.ReadinessBlockedMB || g.MiddleboxStatus != "none" {
		t.Fatalf("wire limit flood must never grade BLOCKED_MIDDLEBOX: %+v", g)
	}
}

func TestP0SSHIgnoreFloodPass2WireLimitExceeded(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := &ssh.ServerConfig{
		NoClientAuth: true,
		Config: ssh.Config{
			KeyExchanges: []string{ssh.KeyExchangeCurve25519},
		},
	}
	srvCfg.AddHostKey(signer)

	kexPkt := p0SSHBuildKEXInitPacket(
		"curve25519-sha256,mlkem768x25519-sha256",
		"ssh-ed25519",
	)
	ignorePkt := p0SSHBuildIgnorePacket(32 * 1024)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var connNum atomic.Int32
	var sawHybridInit atomic.Bool
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			n := connNum.Add(1)
			go func(conn net.Conn, idx int32) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				switch idx {
				case 1:
					_, _ = conn.Write([]byte("SSH-2.0-p0flood\r\n"))
					r := bufio.NewReader(conn)
					_, _ = detect.ReadSSHBanner(r)
					_, _ = conn.Write(kexPkt)
					closeWriteAndDrainSSH(conn, r)
				case 2:
					sc, _, _, serr := ssh.NewServerConn(conn, srvCfg)
					if serr == nil {
						_ = sc.Close()
					}
				default:
					// Pass 2: accept banner, KEXINIT, and SSH_MSG_KEX_HYBRID_INIT (30),
					// then flood 2 MiB of SSH_MSG_IGNORE packets.
					if _, werr := conn.Write([]byte("SSH-2.0-p0flood\r\n")); werr != nil {
						return
					}
					r := bufio.NewReader(conn)
					if _, berr := detect.ReadSSHBanner(r); berr != nil {
						return
					}
					if _, werr := conn.Write(kexPkt); werr != nil {
						return
					}
					if _, perr := readUnencryptedPacket(r); perr != nil {
						return
					}
					if p, perr := readUnencryptedPacket(r); perr == nil && len(p) > 0 && p[0] == msgKexHybridInit {
						sawHybridInit.Store(true)
					}
					for range 70 {
						if _, werr := conn.Write(ignorePkt); werr != nil {
							return
						}
					}
					closeWriteAndDrainSSH(conn, r)
				}
			}(c, n)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	out := Probe(context.Background(), host, port, Options{
		ProbePQC: true,
		Timeout:  3 * time.Second,
	})
	if out.Pass1.Status != "ok" {
		t.Fatalf("expected Pass1 ok, got %+v", out.Pass1)
	}
	if !sawHybridInit.Load() {
		t.Fatal("expected Pass 2 server mock to observe SSH_MSG_KEX_HYBRID_INIT before flooding")
	}
	if out.Pass2 == nil {
		t.Fatal("expected Pass2 result")
	}
	if out.Pass2.Status != "wire_limit_exceeded" {
		t.Fatalf("expected Pass2.Status==wire_limit_exceeded, got %+v", out.Pass2)
	}
	if out.Pass2.MiddleboxVerdict != "none" {
		t.Fatalf("expected Pass2.MiddleboxVerdict=='none' on wire limit (never middlebox_mtu_intolerance), got %+v", out.Pass2)
	}
	g := grade.Evaluate(&schema.ScanRecord{
		Target:         schema.TargetInfo{Protocol: detect.ProtocolSSH, Host: host, Port: port},
		Pass1Classical: out.Pass1,
		Pass2PQC:       out.Pass2,
	})
	if g.PQCReadiness == grade.ReadinessBlockedMB || g.MiddleboxStatus != "none" || g.CNSA2Compliant {
		t.Fatalf("Pass2 wire limit must never grade BLOCKED_MIDDLEBOX or CNSA2: %+v", g)
	}
}

func TestP0SSHTarpitObeysTargetBudget(t *testing.T) {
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

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	budget := wireguard.NewTargetBudget(context.Background(), 250*time.Millisecond)
	defer budget.Cancel()
	budget.Start()

	start := time.Now()
	out := Probe(context.Background(), host, port, Options{
		ProbePQC: true,
		Timeout:  5 * time.Second,
		Budget:   budget,
	})
	elapsed := time.Since(start)
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("SSH tarpit exceeded TargetBudget: elapsed=%v (budget=250ms, per-probe=5s)", elapsed)
	}
	if out.Pass1.Status != "timeout" {
		t.Fatalf("expected Pass1.Status=='timeout', got %+v", out.Pass1)
	}
	if out.Pass2 == nil || out.Pass2.MiddleboxVerdict != "none" {
		t.Fatalf("expected Pass2 MiddleboxVerdict=='none', got %+v", out.Pass2)
	}
}

func TestP0SSHHostCertCAFingerprintSHA256(t *testing.T) {
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatal(err)
	}
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}

	serveCert := func(t *testing.T, principal string) Output {
		t.Helper()
		cert := &ssh.Certificate{
			Key:             hostSigner.PublicKey(),
			Serial:          42,
			CertType:        ssh.HostCert,
			KeyId:           "host-cert-" + principal,
			ValidPrincipals: []string{principal},
			ValidAfter:      0,
			ValidBefore:     ssh.CertTimeInfinity,
		}
		if serr := cert.SignCert(rand.Reader, caSigner); serr != nil {
			t.Fatal(serr)
		}
		certSigner, cerr := ssh.NewCertSigner(cert, hostSigner)
		if cerr != nil {
			t.Fatal(cerr)
		}
		srvCfg := &ssh.ServerConfig{NoClientAuth: true}
		srvCfg.AddHostKey(certSigner)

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
					sc, _, _, serr := ssh.NewServerConn(conn, srvCfg)
					if serr == nil {
						_ = sc.Close()
					}
				}(c)
			}
		}()

		host, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portStr)
		return Probe(context.Background(), host, port, Options{Timeout: 3 * time.Second})
	}

	t.Run("valid_host_cert_populates_ca_fingerprint", func(t *testing.T) {
		out := serveCert(t, "127.0.0.1")
		if out.Pass1.Status != "ok" || out.Pass1.SSH == nil {
			t.Fatalf("expected Pass1 ok, got %+v", out.Pass1)
		}
		wantFP := ssh.FingerprintSHA256(caSigner.PublicKey())
		if out.Pass1.SSH.HostKeyCAFingerprintSHA256 != wantFP {
			t.Fatalf("HostKeyCAFingerprintSHA256 = %q, want %q", out.Pass1.SSH.HostKeyCAFingerprintSHA256, wantFP)
		}
		if out.Pass1.SSH.HostKeyCAAlgo != ssh.KeyAlgoED25519 {
			t.Fatalf("HostKeyCAAlgo = %q, want %q", out.Pass1.SSH.HostKeyCAAlgo, ssh.KeyAlgoED25519)
		}
	})

	t.Run("wrong_principal_clears_ca_fingerprint", func(t *testing.T) {
		out := serveCert(t, "other.example")
		if out.Pass1.Status != "ok" || out.Pass1.SSH == nil {
			t.Fatalf("expected Pass1 ok, got %+v", out.Pass1)
		}
		if out.Pass1.SSH.HostKeyCAFingerprintSHA256 != "" || out.Pass1.SSH.HostKeyCAAlgo != "" || out.Pass1.SSH.HostKeyCABits != 0 {
			t.Fatalf("expected unverified cert CA fields cleared, got fp=%q algo=%q bits=%d",
				out.Pass1.SSH.HostKeyCAFingerprintSHA256, out.Pass1.SSH.HostKeyCAAlgo, out.Pass1.SSH.HostKeyCABits)
		}
	})
}
