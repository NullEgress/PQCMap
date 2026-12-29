package starttls_test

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
	"encoding/binary"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/NullEgress/PQCMap/internal/schema"
	"github.com/NullEgress/PQCMap/internal/starttls"
	"github.com/NullEgress/PQCMap/internal/tlsprobe"
	"github.com/NullEgress/PQCMap/internal/wireguard"
)

var expectedLDAPStartTLSReq = []byte{
	0x30, 0x1d,
	0x02, 0x01, 0x01,
	0x77, 0x18,
	0x80, 0x16,
	'1', '.', '3', '.', '6', '.', '1', '.', '4', '.', '1', '.',
	'1', '4', '6', '6', '.', '2', '0', '0', '3', '7',
}

var expectedPGSSLRequest = [8]byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}

func mustGenECDSACert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, pool
}

func startMockTCPServer(t *testing.T, handler func(conn net.Conn)) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				handler(conn)
			}(c)
		}
	}()
	tcpAddr := ln.Addr().(*net.TCPAddr)
	return ln.Addr().String(), tcpAddr.Port
}

func buildLDAPExtendedResponse(resultCode byte, use4ByteBERLen bool, withResponseName bool) []byte {
	extInner := []byte{
		0x0a, 0x01, resultCode, // resultCode
		0x04, 0x00, // matchedDN
		0x04, 0x00, // diagnosticMessage
	}
	if withResponseName {
		oid := "1.3.6.1.4.1.1466.20037"
		extInner = append(extInner, 0x8a, byte(len(oid)))
		extInner = append(extInner, oid...)
	}
	var extResp []byte
	if use4ByteBERLen {
		extResp = append([]byte{0x78, 0x84, 0x00, 0x00, 0x00, byte(len(extInner))}, extInner...)
	} else {
		extResp = append([]byte{0x78, byte(len(extInner))}, extInner...)
	}
	msgBody := append([]byte{0x02, 0x01, 0x01}, extResp...)
	if use4ByteBERLen {
		return append([]byte{0x30, 0x84, 0x00, 0x00, 0x00, byte(len(msgBody))}, msgBody...)
	}
	return append([]byte{0x30, byte(len(msgBody))}, msgBody...)
}

// --- 1. End-to-End Happy Path via tlsprobe.Probe (All 4 Protocols) ---

func TestProbeHappyPathAllProtocols(t *testing.T) {
	cert, certPool := mustGenECDSACert(t)

	cases := []struct {
		name      string
		protocol  string
		handshake func(conn net.Conn) bool
	}{
		{
			name:     "smtp_multiline_greeting_and_ehlo",
			protocol: schema.ProtocolSMTP,
			handshake: func(conn net.Conn) bool {
				_, _ = conn.Write([]byte("220-mail.example ESMTP Ready\r\n220 Welcome\r\n"))
				br := bufio.NewReader(conn)
				ehlo, err := br.ReadString('\n')
				if err != nil || ehlo != "EHLO pqcmap.invalid\r\n" {
					return false
				}
				_, _ = conn.Write([]byte("250-mail.example\r\n250-SIZE 35882577\r\n250-STARTTLS\r\n250 8BITMIME\r\n"))
				cmd, err := br.ReadString('\n')
				if err != nil || cmd != "STARTTLS\r\n" {
					return false
				}
				_, _ = conn.Write([]byte("220 2.0.0 Ready to start TLS\r\n"))
				return true
			},
		},
		{
			name:     "imap_with_untagged_capability",
			protocol: schema.ProtocolIMAP,
			handshake: func(conn net.Conn) bool {
				_, _ = conn.Write([]byte("* OK [CAPABILITY IMAP4rev1 STARTTLS] Ready\r\n"))
				br := bufio.NewReader(conn)
				cmd, err := br.ReadString('\n')
				if err != nil || cmd != "a001 STARTTLS\r\n" {
					return false
				}
				_, _ = conn.Write([]byte("* CAPABILITY IMAP4rev1 STARTTLS\r\na001 OK Begin TLS negotiation now\r\n"))
				return true
			},
		},
		{
			name:     "ldap_standard_der",
			protocol: schema.ProtocolLDAP,
			handshake: func(conn net.Conn) bool {
				req := make([]byte, len(expectedLDAPStartTLSReq))
				if _, err := io.ReadFull(conn, req); err != nil {
					return false
				}
				if !bytes.Equal(req, expectedLDAPStartTLSReq) {
					return false
				}
				_, _ = conn.Write(buildLDAPExtendedResponse(0, false, true))
				return true
			},
		},
		{
			name:     "ldap_ad_4byte_ber_length",
			protocol: schema.ProtocolLDAP,
			handshake: func(conn net.Conn) bool {
				req := make([]byte, len(expectedLDAPStartTLSReq))
				if _, err := io.ReadFull(conn, req); err != nil {
					return false
				}
				if !bytes.Equal(req, expectedLDAPStartTLSReq) {
					return false
				}
				_, _ = conn.Write(buildLDAPExtendedResponse(0, true, false))
				return true
			},
		},
		{
			name:     "postgres_sslrequest",
			protocol: schema.ProtocolPostgres,
			handshake: func(conn net.Conn) bool {
				var req [8]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return false
				}
				if req != expectedPGSSLRequest {
					return false
				}
				_, _ = conn.Write([]byte{'S'})
				return true
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var sawNonEmptyALPN atomic.Bool
			var tlsHandshakes atomic.Int32

			addr, port := startMockTCPServer(t, func(conn net.Conn) {
				if !tc.handshake(conn) {
					return
				}
				srv := tls.Server(conn, &tls.Config{
					Certificates: []tls.Certificate{cert},
					MinVersion:   tls.VersionTLS13,
					GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
						if len(chi.SupportedProtos) > 0 {
							sawNonEmptyALPN.Store(true)
						}
						return nil, nil
					},
				})
				if err := srv.Handshake(); err == nil {
					tlsHandshakes.Add(1)
				}
			})

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			dialer := &net.Dialer{}
			dialFn := starttls.NewDialFn(func(dctx context.Context) (net.Conn, error) {
				return dialer.DialContext(dctx, "tcp", addr)
			}, tc.protocol)

			out := tlsprobe.Probe(ctx, "127.0.0.1", port, "", tlsprobe.Options{
				ProbePQC:        true,
				RootCAs:         certPool,
				Timeout:         5 * time.Second,
				DialFn:          dialFn,
				NextProtos:      []string{},
				ClassifyDialErr: starttls.ClassifyErr,
			})

			if out.Pass1.Status != "ok" {
				t.Fatalf("Pass1.Status = %q (err=%q), want ok", out.Pass1.Status, out.Pass1.Error)
			}
			if out.Pass2 == nil || out.Pass2.Status != "ok" {
				t.Fatalf("Pass2 = %+v, want status ok", out.Pass2)
			}
			if len(out.Certs) == 0 {
				t.Fatal("expected peer certificates captured after STARTTLS")
			}
			if out.Pass1.TLS == nil || out.Pass1.TLS.ALPN != "" {
				t.Fatalf("expected empty ALPN, got %+v", out.Pass1.TLS)
			}
			if !out.Pass1.TLS.ChainVerified {
				t.Fatalf("expected ChainVerified=true against test CA pool, verify_error=%q diags=%v",
					out.Pass1.TLS.VerifyError, out.Pass1.TLS.ChainDiagnostics)
			}
			if sawNonEmptyALPN.Load() {
				t.Fatal("server observed non-empty ALPN extension despite NextProtos: []string{}")
			}
			if tlsHandshakes.Load() < 2 {
				t.Fatalf("expected >= 2 completed TLS handshakes (Pass1 + Pass2), got %d", tlsHandshakes.Load())
			}
		})
	}
}

// --- 2. Neutral EHLO & Strict Zero-Auth / Zero-Mutation Wire Transcripts ---

func TestZeroAuthAndNeutralWireTranscripts(t *testing.T) {
	localHost, _ := os.Hostname()

	t.Run("smtp_neutral_ehlo_no_auth", func(t *testing.T) {
		transcriptCh := make(chan string, 1)
		c1, c2 := net.Pipe()
		defer c1.Close()

		go func() {
			defer c2.Close()
			_, _ = c2.Write([]byte("220 mx.example ESMTP\r\n"))
			br := bufio.NewReader(c2)
			l1, _ := br.ReadString('\n')
			_, _ = c2.Write([]byte("250-mx.example\r\n250 STARTTLS\r\n"))
			l2, _ := br.ReadString('\n')
			_, _ = c2.Write([]byte("220 Go ahead\r\n"))
			transcriptCh <- l1 + l2
		}()

		upgraded, err := starttls.Upgrade(context.Background(), c1, schema.ProtocolSMTP)
		if err != nil {
			t.Fatalf("Upgrade SMTP failed: %v", err)
		}
		unwrapped := wireguard.NewBoundedConn(upgraded, 1024*1024, 128*1024)
		if unwrapped.Unwrap() != c1 {
			t.Fatal("expected upgraded conn to unwrap to rawConn")
		}
		if unwrapped.BytesRead() <= 0 || unwrapped.BytesWritten() <= 0 {
			t.Fatalf("expected pre-TLS bytes carried over: read=%d write=%d", unwrapped.BytesRead(), unwrapped.BytesWritten())
		}
		if unwrapped.MaxWriteSize() != 0 {
			t.Fatalf("expected MaxWriteSize()==0 before TLS writes, got %d", unwrapped.MaxWriteSize())
		}
		got := <-transcriptCh
		want := "EHLO pqcmap.invalid\r\nSTARTTLS\r\n"
		if got != want {
			t.Fatalf("SMTP transcript = %q, want %q", got, want)
		}
		if localHost != "" && localHost != "pqcmap.invalid" && strings.Contains(strings.ToLower(got), strings.ToLower(localHost)) {
			t.Fatalf("SMTP transcript leaked local hostname %q: %q", localHost, got)
		}
		for _, forbidden := range []string{"AUTH", "MAIL", "RCPT", "DATA"} {
			if strings.Contains(strings.ToUpper(got), forbidden) {
				t.Fatalf("SMTP transcript contained forbidden command %q: %q", forbidden, got)
			}
		}
	})

	t.Run("imap_zero_login_or_authenticate", func(t *testing.T) {
		transcriptCh := make(chan string, 1)
		c1, c2 := net.Pipe()
		defer c1.Close()

		go func() {
			defer c2.Close()
			_, _ = c2.Write([]byte("* OK IMAP4rev1 ready\r\n"))
			br := bufio.NewReader(c2)
			cmd, _ := br.ReadString('\n')
			_, _ = c2.Write([]byte("a001 OK Begin TLS\r\n"))
			transcriptCh <- cmd
		}()

		if _, err := starttls.Upgrade(context.Background(), c1, schema.ProtocolIMAP); err != nil {
			t.Fatalf("Upgrade IMAP failed: %v", err)
		}
		got := <-transcriptCh
		if got != "a001 STARTTLS\r\n" {
			t.Fatalf("IMAP transcript = %q, want %q", got, "a001 STARTTLS\r\n")
		}
	})

	t.Run("ldap_exact_extended_request_no_bind", func(t *testing.T) {
		reqCh := make(chan []byte, 1)
		c1, c2 := net.Pipe()
		defer c1.Close()

		go func() {
			defer c2.Close()
			buf := make([]byte, len(expectedLDAPStartTLSReq))
			_, _ = io.ReadFull(c2, buf)
			_, _ = c2.Write(buildLDAPExtendedResponse(0, false, false))
			reqCh <- buf
		}()

		if _, err := starttls.Upgrade(context.Background(), c1, schema.ProtocolLDAP); err != nil {
			t.Fatalf("Upgrade LDAP failed: %v", err)
		}
		got := <-reqCh
		if !bytes.Equal(got, expectedLDAPStartTLSReq) {
			t.Fatalf("LDAP request = %x, want %x", got, expectedLDAPStartTLSReq)
		}
	})

	t.Run("postgres_exact_8byte_sslrequest", func(t *testing.T) {
		reqCh := make(chan []byte, 1)
		c1, c2 := net.Pipe()
		defer c1.Close()

		go func() {
			defer c2.Close()
			buf := make([]byte, 8)
			_, _ = io.ReadFull(c2, buf)
			_, _ = c2.Write([]byte{'S'})
			reqCh <- buf
		}()

		if _, err := starttls.Upgrade(context.Background(), c1, schema.ProtocolPostgres); err != nil {
			t.Fatalf("Upgrade Postgres failed: %v", err)
		}
		got := <-reqCh
		if !bytes.Equal(got, expectedPGSSLRequest[:]) {
			t.Fatalf("Postgres request = %x, want %x", got, expectedPGSSLRequest[:])
		}
	})
}

// --- 3. CVE-2011-0411 Pipelined Trailing Bytes Fail-Closed Guard ---

func TestCVE20110411PipelinedTrailingBytesRejected(t *testing.T) {
	cases := []struct {
		name     string
		protocol string
		server   func(conn net.Conn)
	}{
		{
			name:     "smtp_pipelined_after_220",
			protocol: schema.ProtocolSMTP,
			server: func(conn net.Conn) {
				_, _ = conn.Write([]byte("220 mx.example\r\n"))
				br := bufio.NewReader(conn)
				_, _ = br.ReadString('\n')
				_, _ = conn.Write([]byte("250 STARTTLS\r\n"))
				_, _ = br.ReadString('\n')
				_, _ = conn.Write([]byte("220 Ready\r\nRSET\r\n"))
			},
		},
		{
			name:     "imap_pipelined_after_ok",
			protocol: schema.ProtocolIMAP,
			server: func(conn net.Conn) {
				_, _ = conn.Write([]byte("* OK Ready\r\n"))
				br := bufio.NewReader(conn)
				_, _ = br.ReadString('\n')
				_, _ = conn.Write([]byte("a001 OK Begin TLS\r\n* BYE injected\r\n"))
			},
		},
		{
			name:     "ldap_pipelined_after_success_tlv",
			protocol: schema.ProtocolLDAP,
			server: func(conn net.Conn) {
				req := make([]byte, len(expectedLDAPStartTLSReq))
				_, _ = io.ReadFull(conn, req)
				smuggled := append(buildLDAPExtendedResponse(0, false, false), []byte("EXTRA")...)
				_, _ = conn.Write(smuggled)
			},
		},
		{
			name:     "postgres_pipelined_after_S",
			protocol: schema.ProtocolPostgres,
			server: func(conn net.Conn) {
				var req [8]byte
				_, _ = io.ReadFull(conn, req[:])
				_, _ = conn.Write([]byte{'S', 'X'})
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c1, c2 := net.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer c2.Close()
				tc.server(c2)
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			_, err := starttls.Upgrade(ctx, c1, tc.protocol)
			_ = c1.Close()
			<-done

			if !errors.Is(err, starttls.ErrProtocol) {
				t.Fatalf("expected ErrProtocol for CVE-2011-0411 pipelined bytes, got %v", err)
			}
			status, skip := starttls.ClassifyErr(err)
			if status != "starttls_protocol_error" || !skip {
				t.Fatalf("ClassifyErr = (%q, %v), want (starttls_protocol_error, true)", status, skip)
			}
		})
	}

	// Verify end-to-end tlsprobe.Probe classification on CVE-2011-0411 smuggling.
	addr, port := startMockTCPServer(t, func(conn net.Conn) {
		var req [8]byte
		_, _ = io.ReadFull(conn, req[:])
		_, _ = conn.Write([]byte{'S', '!'})
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out := tlsprobe.Probe(ctx, "127.0.0.1", port, "", tlsprobe.Options{
		ProbePQC: true,
		DialFn: starttls.NewDialFn(func(dctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(dctx, "tcp", addr)
		}, schema.ProtocolPostgres),
		NextProtos:      []string{},
		ClassifyDialErr: starttls.ClassifyErr,
	})
	if out.Pass1.Status != "starttls_protocol_error" {
		t.Fatalf("Pass1.Status = %q, want starttls_protocol_error", out.Pass1.Status)
	}
	if out.Pass2 == nil || out.Pass2.Status != "skipped_pass1_failed" {
		t.Fatalf("Pass2 = %+v, want skipped_pass1_failed", out.Pass2)
	}
}

// --- 4. LDAP BER Adversarial & Unsupported ResultCode Tests ---

func TestLDAPBERAdversarialAndUnsupported(t *testing.T) {
	protocolErrCases := []struct {
		name string
		resp []byte
	}{
		{
			name: "outer_indefinite_length_0x80",
			resp: []byte{0x30, 0x80, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00, 0x00, 0x00},
		},
		{
			name: "inner_extended_resp_indefinite_length_0x80",
			resp: []byte{0x30, 0x0e, 0x02, 0x01, 0x01, 0x78, 0x80, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00, 0x00, 0x00},
		},
		{
			name: "reserved_length_0xff",
			resp: []byte{0x30, 0xff, 0x02, 0x01, 0x01},
		},
		{
			name: "length_bomb_0x7fffffff",
			resp: []byte{0x30, 0x84, 0x7f, 0xff, 0xff, 0xff},
		},
		{
			name: "length_of_length_gt_4_octets",
			resp: []byte{0x30, 0x85, 0x00, 0x00, 0x00, 0x00, 0x0c},
		},
		{
			name: "total_tlv_exceeds_4096_bytes",
			// 4-byte header (0x30 0x82 0x0f 0xfd) + 4093 body = 4097 bytes > MaxLDAPBERBytes(4096).
			resp: []byte{0x30, 0x82, 0x0f, 0xfd},
		},
		{
			name: "wrong_outer_tag",
			resp: []byte{0x31, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00},
		},
		{
			name: "mismatched_message_id_0",
			resp: []byte{0x30, 0x0c, 0x02, 0x01, 0x00, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00},
		},
		{
			name: "mismatched_message_id_2",
			resp: []byte{0x30, 0x0c, 0x02, 0x01, 0x02, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00},
		},
		{
			name: "wrong_protocol_op_bind_resp_0x61",
			resp: []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00},
		},
		{
			name: "non_minimal_2byte_result_code",
			resp: []byte{0x30, 0x0d, 0x02, 0x01, 0x01, 0x78, 0x08, 0x0a, 0x02, 0x00, 0x00, 0x04, 0x00, 0x04, 0x00},
		},
		{
			name: "negative_result_code_0xff",
			resp: []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0xff, 0x04, 0x00, 0x04, 0x00},
		},
		{
			name: "missing_diagnostic_message",
			resp: []byte{0x30, 0x0a, 0x02, 0x01, 0x01, 0x78, 0x05, 0x0a, 0x01, 0x00, 0x04, 0x00},
		},
		{
			name: "immediate_eof",
			resp: nil,
		},
	}

	for _, tc := range protocolErrCases {
		t.Run(tc.name, func(t *testing.T) {
			c1, c2 := net.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer c2.Close()
				req := make([]byte, len(expectedLDAPStartTLSReq))
				_, _ = io.ReadFull(c2, req)
				if len(tc.resp) > 0 {
					_, _ = c2.Write(tc.resp)
				}
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := starttls.Upgrade(ctx, c1, schema.ProtocolLDAP)
			_ = c1.Close()
			<-done

			if !errors.Is(err, starttls.ErrProtocol) {
				t.Fatalf("%s: got err=%v, want ErrProtocol", tc.name, err)
			}
		})
	}

	// Verify LDAP unsupported resultCodes (1, 2, 7, 52, 53, 80) -> ErrUnsupported & tlsprobe starttls_unsupported.
	for _, rc := range []byte{1, 2, 7, 52, 53, 80} {
		code := rc
		addr, port := startMockTCPServer(t, func(conn net.Conn) {
			req := make([]byte, len(expectedLDAPStartTLSReq))
			_, _ = io.ReadFull(conn, req)
			_, _ = conn.Write(buildLDAPExtendedResponse(code, false, false))
		})
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		out := tlsprobe.Probe(ctx, "127.0.0.1", port, "", tlsprobe.Options{
			ProbePQC: true,
			DialFn: starttls.NewDialFn(func(dctx context.Context) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(dctx, "tcp", addr)
			}, schema.ProtocolLDAP),
			NextProtos:      []string{},
			ClassifyDialErr: starttls.ClassifyErr,
		})
		cancel()
		if out.Pass1.Status != "starttls_unsupported" {
			t.Fatalf("LDAP resultCode=%d: Pass1.Status=%q, want starttls_unsupported", code, out.Pass1.Status)
		}
		if out.Pass2 == nil || out.Pass2.Status != "skipped_pass1_failed" {
			t.Fatalf("LDAP resultCode=%d: Pass2=%+v, want skipped_pass1_failed", code, out.Pass2)
		}
	}
}

// --- 5. IMAP Adversarial Tests ---

func TestIMAPAdversarial(t *testing.T) {
	t.Run("preauth_greeting_rejects_and_sends_zero_bytes", func(t *testing.T) {
		bytesReadCh := make(chan int, 1)
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			_, _ = c2.Write([]byte("* PREAUTH [CAPABILITY IMAP4rev1] logged in\r\n"))
			var buf [64]byte
			n, _ := c2.Read(buf[:])
			bytesReadCh <- n
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := starttls.Upgrade(ctx, c1, schema.ProtocolIMAP)
		_ = c1.Close()
		if !errors.Is(err, starttls.ErrProtocol) {
			t.Fatalf("PREAUTH greeting: err=%v, want ErrProtocol", err)
		}
		if n := <-bytesReadCh; n != 0 {
			t.Fatalf("expected 0 bytes written by client on PREAUTH greeting, got %d", n)
		}
	})

	t.Run("untagged_preauth_during_starttls", func(t *testing.T) {
		c1, c2 := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer c2.Close()
			_, _ = c2.Write([]byte("* OK Ready\r\n"))
			br := bufio.NewReader(c2)
			_, _ = br.ReadString('\n')
			_, _ = c2.Write([]byte("* PREAUTH sneaky\r\na001 OK Begin\r\n"))
		}()

		_, err := starttls.Upgrade(context.Background(), c1, schema.ProtocolIMAP)
		_ = c1.Close()
		<-done
		if !errors.Is(err, starttls.ErrProtocol) {
			t.Fatalf("untagged PREAUTH: err=%v, want ErrProtocol", err)
		}
	})

	t.Run("bye_greeting_unsupported", func(t *testing.T) {
		c1, c2 := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer c2.Close()
			_, _ = c2.Write([]byte("* BYE Server shutting down\r\n"))
		}()

		_, err := starttls.Upgrade(context.Background(), c1, schema.ProtocolIMAP)
		_ = c1.Close()
		<-done
		if !errors.Is(err, starttls.ErrUnsupported) {
			t.Fatalf("BYE greeting: err=%v, want ErrUnsupported", err)
		}
	})

	for _, badResp := range []string{"a002 OK Begin TLS\r\n", "A001 OK Begin TLS\r\n", "+ continue\r\n", "a001 UNKNOWN\r\n"} {
		resp := badResp
		t.Run("mismatched_tag_or_status_"+strings.TrimSpace(resp), func(t *testing.T) {
			c1, c2 := net.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer c2.Close()
				_, _ = c2.Write([]byte("* OK Ready\r\n"))
				br := bufio.NewReader(c2)
				_, _ = br.ReadString('\n')
				_, _ = c2.Write([]byte(resp))
			}()

			_, err := starttls.Upgrade(context.Background(), c1, schema.ProtocolIMAP)
			_ = c1.Close()
			<-done
			if !errors.Is(err, starttls.ErrProtocol) {
				t.Fatalf("resp %q: err=%v, want ErrProtocol", resp, err)
			}
		})
	}

	for _, rejectResp := range []string{"a001 NO TLS unavailable\r\n", "a001 BAD command unknown\r\n"} {
		resp := rejectResp
		t.Run("probe_unsupported_"+strings.Fields(resp)[1], func(t *testing.T) {
			addr, port := startMockTCPServer(t, func(conn net.Conn) {
				_, _ = conn.Write([]byte("* OK Ready\r\n"))
				br := bufio.NewReader(conn)
				_, _ = br.ReadString('\n')
				_, _ = conn.Write([]byte(resp))
			})
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			out := tlsprobe.Probe(ctx, "127.0.0.1", port, "", tlsprobe.Options{
				ProbePQC: true,
				DialFn: starttls.NewDialFn(func(dctx context.Context) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(dctx, "tcp", addr)
				}, schema.ProtocolIMAP),
				NextProtos:      []string{},
				ClassifyDialErr: starttls.ClassifyErr,
			})
			if out.Pass1.Status != "starttls_unsupported" {
				t.Fatalf("Pass1.Status=%q, want starttls_unsupported", out.Pass1.Status)
			}
			if out.Pass2 == nil || out.Pass2.Status != "skipped_pass1_failed" {
				t.Fatalf("Pass2=%+v, want skipped_pass1_failed", out.Pass2)
			}
		})
	}
}

// --- 6. SMTP Adversarial Tests ---

func TestSMTPAdversarial(t *testing.T) {
	unsupportedCases := []struct {
		name   string
		server func(conn net.Conn)
	}{
		{
			name: "ehlo_without_starttls",
			server: func(conn net.Conn) {
				_, _ = conn.Write([]byte("220 mx.example\r\n"))
				br := bufio.NewReader(conn)
				_, _ = br.ReadString('\n')
				_, _ = conn.Write([]byte("250-mx.example\r\n250 PIPELINING\r\n"))
			},
		},
		{
			name: "ehlo_deceptive_tokens_not_standalone_starttls",
			server: func(conn net.Conn) {
				_, _ = conn.Write([]byte("220 mx.example\r\n"))
				br := bufio.NewReader(conn)
				_, _ = br.ReadString('\n')
				_, _ = conn.Write([]byte("250-mx.example STARTTLS\r\n250-XSTARTTLS\r\n250 STARTTLS-EXT\r\n"))
			},
		},
		{
			name: "greeting_421_service_unavailable",
			server: func(conn net.Conn) {
				_, _ = conn.Write([]byte("421 Try again later\r\n"))
			},
		},
		{
			name: "greeting_554_rejected",
			server: func(conn net.Conn) {
				_, _ = conn.Write([]byte("554 No SMTP service here\r\n"))
			},
		},
		{
			name: "ehlo_502_not_implemented",
			server: func(conn net.Conn) {
				_, _ = conn.Write([]byte("220 mx.example\r\n"))
				br := bufio.NewReader(conn)
				_, _ = br.ReadString('\n')
				_, _ = conn.Write([]byte("502 Command not implemented\r\n"))
			},
		},
		{
			name: "starttls_454_temp_unavailable",
			server: func(conn net.Conn) {
				_, _ = conn.Write([]byte("220 mx.example\r\n"))
				br := bufio.NewReader(conn)
				_, _ = br.ReadString('\n')
				_, _ = conn.Write([]byte("250-mx.example\r\n250 STARTTLS\r\n"))
				_, _ = br.ReadString('\n')
				_, _ = conn.Write([]byte("454 TLS not available due to temporary reason\r\n"))
			},
		},
	}

	for _, tc := range unsupportedCases {
		t.Run(tc.name, func(t *testing.T) {
			c1, c2 := net.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer c2.Close()
				tc.server(c2)
			}()
			_, err := starttls.Upgrade(context.Background(), c1, schema.ProtocolSMTP)
			_ = c1.Close()
			<-done
			if !errors.Is(err, starttls.ErrUnsupported) {
				t.Fatalf("%s: err=%v, want ErrUnsupported", tc.name, err)
			}
		})
	}

	protocolCases := []struct {
		name string
		raw  []byte
	}{
		{"non_220_greeting_500", []byte("500 Syntax error\r\n")},
		{"mismatched_multiline_codes", []byte("220-first\r\n250 second\r\n")},
		{"nul_byte_in_greeting", []byte("220 mx\x00.example\r\n")},
		{"bare_cr_in_greeting", []byte("220 mx\rexample\r\n")},
		{"oversized_single_line", append([]byte("220 "), append(bytes.Repeat([]byte("A"), 4200), '\r', '\n')...)},
	}

	for _, tc := range protocolCases {
		t.Run(tc.name, func(t *testing.T) {
			c1, c2 := net.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer c2.Close()
				_, _ = c2.Write(tc.raw)
			}()
			_, err := starttls.Upgrade(context.Background(), c1, schema.ProtocolSMTP)
			_ = c1.Close()
			<-done
			if !errors.Is(err, starttls.ErrProtocol) {
				t.Fatalf("%s: err=%v, want ErrProtocol", tc.name, err)
			}
		})
	}
}

// --- 7. PostgreSQL Adversarial Tests ---

func TestPostgreSQLAdversarial(t *testing.T) {
	t.Run("declined_N_via_tlsprobe", func(t *testing.T) {
		addr, port := startMockTCPServer(t, func(conn net.Conn) {
			var req [8]byte
			_, _ = io.ReadFull(conn, req[:])
			_, _ = conn.Write([]byte{'N'})
		})
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		out := tlsprobe.Probe(ctx, "127.0.0.1", port, "", tlsprobe.Options{
			ProbePQC: true,
			DialFn: starttls.NewDialFn(func(dctx context.Context) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(dctx, "tcp", addr)
			}, schema.ProtocolPostgres),
			NextProtos:      []string{},
			ClassifyDialErr: starttls.ClassifyErr,
		})
		if out.Pass1.Status != "starttls_unsupported" {
			t.Fatalf("Pass1.Status=%q, want starttls_unsupported", out.Pass1.Status)
		}
		if out.Pass2 == nil || out.Pass2.Status != "skipped_pass1_failed" {
			t.Fatalf("Pass2=%+v, want skipped_pass1_failed", out.Pass2)
		}
	})

	for _, tc := range []struct {
		name string
		resp []byte
	}{
		{"unexpected_byte_E", []byte{'E'}},
		{"unexpected_nul_byte", []byte{0x00}},
		{"immediate_eof", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c1, c2 := net.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer c2.Close()
				var req [8]byte
				_, _ = io.ReadFull(c2, req[:])
				if len(tc.resp) > 0 {
					_, _ = c2.Write(tc.resp)
				}
			}()
			_, err := starttls.Upgrade(context.Background(), c1, schema.ProtocolPostgres)
			_ = c1.Close()
			<-done
			if !errors.Is(err, starttls.ErrProtocol) {
				t.Fatalf("%s: err=%v, want ErrProtocol", tc.name, err)
			}
		})
	}
}

// --- 8. Wire-Limit (>64 KiB) Plaintext Banner Flood ---

func TestWireLimitPlaintextBannerFlood(t *testing.T) {
	t.Run("smtp_64kib_greeting_flood_via_tlsprobe", func(t *testing.T) {
		floodLine := []byte("220-" + strings.Repeat("A", 2048) + "\r\n")
		addr, port := startMockTCPServer(t, func(conn net.Conn) {
			for range 40 {
				if _, err := conn.Write(floodLine); err != nil {
					return
				}
			}
		})

		// Direct Upgrade check: must return exact wireguard error.
		rawConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_, uerr := starttls.Upgrade(context.Background(), rawConn, schema.ProtocolSMTP)
		_ = rawConn.Close()
		if !wireguard.IsWireLimitErr(uerr) {
			t.Fatalf("direct Upgrade SMTP flood: err=%v, want wireguard limit error", uerr)
		}

		// End-to-end tlsprobe.Probe check: must classify as wire_limit_exceeded, MiddleboxVerdict == "none".
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		out := tlsprobe.Probe(ctx, "127.0.0.1", port, "", tlsprobe.Options{
			ProbePQC: true,
			DialFn: starttls.NewDialFn(func(dctx context.Context) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(dctx, "tcp", addr)
			}, schema.ProtocolSMTP),
			NextProtos:      []string{},
			ClassifyDialErr: starttls.ClassifyErr,
		})
		if out.Pass1.Status != "wire_limit_exceeded" {
			t.Fatalf("Pass1.Status=%q, want wire_limit_exceeded", out.Pass1.Status)
		}
		if out.Pass2 == nil || out.Pass2.MiddleboxVerdict != "none" {
			t.Fatalf("Pass2=%+v, want MiddleboxVerdict == none", out.Pass2)
		}
	})

	t.Run("imap_64kib_untagged_flood", func(t *testing.T) {
		floodLine := []byte("* CAPABILITY " + strings.Repeat("B", 2048) + "\r\n")
		c1, c2 := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer c2.Close()
			_, _ = c2.Write([]byte("* OK Ready\r\n"))
			br := bufio.NewReader(c2)
			_, _ = br.ReadString('\n')
			for range 40 {
				if _, err := c2.Write(floodLine); err != nil {
					return
				}
			}
		}()

		_, err := starttls.Upgrade(context.Background(), c1, schema.ProtocolIMAP)
		_ = c1.Close()
		<-done
		if !wireguard.IsWireLimitErr(err) {
			t.Fatalf("IMAP flood: err=%v, want wireguard limit error", err)
		}
	})
}

// --- 9. Context Cancellation, Deadline Restoration, Plumbing & Edge Cases ---

type trackingConn struct {
	net.Conn
	mu        sync.Mutex
	deadlines []time.Time
	closed    atomic.Bool
}

func (c *trackingConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadlines = append(c.deadlines, t)
	c.mu.Unlock()
	return c.Conn.SetDeadline(t)
}

func (c *trackingConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func TestLifecycleCancellationDeadlineAndClose(t *testing.T) {
	t.Run("context_cancellation_unblocks_and_returns_canceled", func(t *testing.T) {
		accepted := make(chan struct{}, 1)
		release := make(chan struct{})
		addr, _ := startMockTCPServer(t, func(conn net.Conn) {
			select {
			case accepted <- struct{}{}:
			default:
			}
			<-release
		})
		defer close(release)

		raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, uerr := starttls.Upgrade(ctx, raw, schema.ProtocolSMTP)
			errCh <- uerr
		}()

		<-accepted
		cancel()

		select {
		case uerr := <-errCh:
			if !errors.Is(uerr, context.Canceled) {
				t.Fatalf("Upgrade after cancel: err=%v, want context.Canceled", uerr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Upgrade did not unblock on context cancellation")
		}
	})

	t.Run("deadline_restored_to_zero_after_success", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		release := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer c2.Close()
			var req [8]byte
			_, _ = io.ReadFull(c2, req[:])
			_, _ = c2.Write([]byte{'S'})
			<-release
		}()

		tc := &trackingConn{Conn: c1}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		got, err := starttls.Upgrade(ctx, tc, schema.ProtocolPostgres)
		close(release)
		<-done
		if err != nil {
			t.Fatalf("Upgrade failed: %v", err)
		}
		if wireguard.NewBoundedConn(got, 1024*1024, 128*1024).Unwrap() != tc {
			t.Fatal("expected exact underlying net.Conn returned via Unwrap")
		}
		tc.mu.Lock()
		dls := append([]time.Time(nil), tc.deadlines...)
		tc.mu.Unlock()
		if len(dls) < 2 {
			t.Fatalf("expected >= 2 SetDeadline calls (set + clear), got %d", len(dls))
		}
		if dls[0].IsZero() {
			t.Fatal("first SetDeadline call should set non-zero context deadline")
		}
		if !dls[len(dls)-1].IsZero() {
			t.Fatalf("final SetDeadline call = %v, want zero time (cleared)", dls[len(dls)-1])
		}
	})

	t.Run("new_dial_fn_closes_conn_on_upgrade_failure", func(t *testing.T) {
		c1, c2 := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer c2.Close()
			var req [8]byte
			_, _ = io.ReadFull(c2, req[:])
			_, _ = c2.Write([]byte{'N'})
		}()

		tc := &trackingConn{Conn: c1}
		dialFn := starttls.NewDialFn(func(context.Context) (net.Conn, error) {
			return tc, nil
		}, schema.ProtocolPostgres)

		_, err := dialFn(context.Background())
		<-done
		if !errors.Is(err, starttls.ErrUnsupported) {
			t.Fatalf("NewDialFn err=%v, want ErrUnsupported", err)
		}
		if !tc.closed.Load() {
			t.Fatal("expected NewDialFn to close underlying net.Conn on Upgrade failure")
		}
	})

	t.Run("nil_conn_unsupported_proto_and_classify_err", func(t *testing.T) {
		if _, err := starttls.Upgrade(context.Background(), nil, schema.ProtocolSMTP); !errors.Is(err, starttls.ErrProtocol) {
			t.Fatalf("nil conn err=%v, want ErrProtocol", err)
		}
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		if _, err := starttls.Upgrade(context.Background(), c1, "gopher"); !errors.Is(err, starttls.ErrProtocol) {
			t.Fatalf("unsupported proto err=%v, want ErrProtocol", err)
		}
		if st, skip := starttls.ClassifyErr(nil); st != "" || skip {
			t.Fatalf("ClassifyErr(nil) = (%q, %v), want (\"\", false)", st, skip)
		}
		if st, skip := starttls.ClassifyErr(wireguard.ErrReadLimitExceeded); st != "" || skip {
			t.Fatalf("ClassifyErr(wire limit) = (%q, %v), want (\"\", false)", st, skip)
		}
		if st, skip := starttls.ClassifyErr(starttls.ErrUnsupported); st != "starttls_unsupported" || !skip {
			t.Fatalf("ClassifyErr(ErrUnsupported) = (%q, %v)", st, skip)
		}
		if st, skip := starttls.ClassifyErr(starttls.ErrProtocol); st != "starttls_protocol_error" || !skip {
			t.Fatalf("ClassifyErr(ErrProtocol) = (%q, %v)", st, skip)
		}
	})
}

// --- 10. A1-09 Exact 4,096-Byte CVE-2011-0411 Boundary Guard ---

func TestA109Exact4096ByteCVE20110411Boundary(t *testing.T) {
	// 7-byte TLS fatal handshake_failure alert smuggled immediately after an exact 4,096-byte reply.
	smuggledTLSAlert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}

	t.Run("smtp_exact_4096_byte_220_plus_smuggled_alert", func(t *testing.T) {
		exact4096 := append([]byte("220 "), append(bytes.Repeat([]byte("A"), 4096-6), '\r', '\n')...)
		if len(exact4096) != 4096 {
			t.Fatalf("test setup bug: len=%d, want 4096", len(exact4096))
		}
		combined := append(append([]byte(nil), exact4096...), smuggledTLSAlert...)

		addr, _ := startMockTCPServer(t, func(conn net.Conn) {
			_, _ = conn.Write([]byte("220 mx.example ESMTP\r\n"))
			br := bufio.NewReader(conn)
			if _, err := br.ReadString('\n'); err != nil {
				return
			}
			_, _ = conn.Write([]byte("250-mx.example\r\n250 STARTTLS\r\n"))
			if _, err := br.ReadString('\n'); err != nil {
				return
			}
			// Single TCP Write: exact 4,096-byte 220 line concatenated with 7-byte TLS alert.
			_, _ = conn.Write(combined)
		})

		raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial tcp: %v", err)
		}
		defer raw.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err = starttls.Upgrade(ctx, raw, schema.ProtocolSMTP)
		if !errors.Is(err, starttls.ErrProtocol) {
			t.Fatalf("expected ErrProtocol for exact 4096B SMTP + smuggled alert, got %v", err)
		}
		if st, skip := starttls.ClassifyErr(err); st != "starttls_protocol_error" || !skip {
			t.Fatalf("ClassifyErr = (%q, %v), want (starttls_protocol_error, true)", st, skip)
		}
	})

	t.Run("imap_exact_4096_byte_ok_plus_smuggled_alert", func(t *testing.T) {
		exact4096 := append([]byte("a001 OK "), append(bytes.Repeat([]byte("B"), 4096-10), '\r', '\n')...)
		if len(exact4096) != 4096 {
			t.Fatalf("test setup bug: len=%d, want 4096", len(exact4096))
		}
		combined := append(append([]byte(nil), exact4096...), smuggledTLSAlert...)

		addr, _ := startMockTCPServer(t, func(conn net.Conn) {
			_, _ = conn.Write([]byte("* OK IMAP4rev1 Ready\r\n"))
			br := bufio.NewReader(conn)
			if _, err := br.ReadString('\n'); err != nil {
				return
			}
			// Single TCP Write: exact 4,096-byte a001 OK line concatenated with 7-byte TLS alert.
			_, _ = conn.Write(combined)
		})

		raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial tcp: %v", err)
		}
		defer raw.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err = starttls.Upgrade(ctx, raw, schema.ProtocolIMAP)
		if !errors.Is(err, starttls.ErrProtocol) {
			t.Fatalf("expected ErrProtocol for exact 4096B IMAP + smuggled alert, got %v", err)
		}
		if st, skip := starttls.ClassifyErr(err); st != "starttls_protocol_error" || !skip {
			t.Fatalf("ClassifyErr = (%q, %v), want (starttls_protocol_error, true)", st, skip)
		}
	})
}

// --- 11. R2-C-02: Cumulative Pre-TLS + TLS 1 MiB Cap & Clean ClientHelloBytes ---

type failWriteAfterFlagConn struct {
	net.Conn
	failWrite atomic.Bool
}

func (c *failWriteAfterFlagConn) Write(p []byte) (int, error) {
	if c.failWrite.Load() {
		return 0, syscall.ECONNRESET
	}
	return c.Conn.Write(p)
}

func writeValid990KiBTLSStream(conn net.Conn) {
	// Read ClientHello record before responding so TLS client finishes Write.
	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen > 0 {
		body := make([]byte, recLen)
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
	}

	// Valid TLS record stream totaling 990.1 KiB (< 1 MiB alone) that Go 1.27 crypto/tls reads
	// cleanly on the wire: 4-byte ServerHello header declaring 61,440 B, followed by 13,340
	// iterations of (10 TLS warning alerts [70 B] + 1 one-byte handshake record [6 B] = 76 B).
	// Total TLS bytes = 9 + 13340*76 = 1,013,849 B (~990.09 KiB < 1,048,576 B).
	if _, err := conn.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0xf0, 0x00}); err != nil {
		return
	}
	var chunk []byte
	for range 10 {
		chunk = append(chunk, 0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x64)
	}
	chunk = append(chunk, 0x16, 0x03, 0x03, 0x00, 0x01, 0x00)
	// Batch 200 chunks (15,200 B) per Write for fast loopback delivery.
	batch := bytes.Repeat(chunk, 200)
	remaining := 13340
	for remaining >= 200 {
		if _, err := conn.Write(batch); err != nil {
			return
		}
		remaining -= 200
	}
	if remaining > 0 {
		_, _ = conn.Write(bytes.Repeat(chunk, remaining))
	}
}

func TestR2C02CumulativePreTLSPlusTLSWireCap(t *testing.T) {
	t.Run("smtp_48kib_ehlo_plus_990kib_tls_trips_1mib_wire_limit", func(t *testing.T) {
		ehloLine := "250-" + strings.Repeat("X", 2042) + "\r\n"        // exact 2,048 B
		ehloBlock := strings.Repeat(ehloLine, 24) + "250 STARTTLS\r\n" // 48 KiB + 14 B (< 64 KiB)

		addr, port := startMockTCPServer(t, func(conn net.Conn) {
			if _, err := conn.Write([]byte("220 mx.example ESMTP\r\n")); err != nil {
				return
			}
			br := bufio.NewReader(conn)
			if _, err := br.ReadString('\n'); err != nil {
				return
			}
			if _, err := conn.Write([]byte(ehloBlock)); err != nil {
				return
			}
			if _, err := br.ReadString('\n'); err != nil {
				return
			}
			if _, err := conn.Write([]byte("220 Ready\r\n")); err != nil {
				return
			}
			writeValid990KiBTLSStream(conn)
		})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out := tlsprobe.Probe(ctx, "127.0.0.1", port, "", tlsprobe.Options{
			ProbePQC: true,
			Timeout:  4 * time.Second,
			DialFn: starttls.NewDialFn(func(dctx context.Context) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(dctx, "tcp", addr)
			}, schema.ProtocolSMTP),
			NextProtos:      []string{},
			ClassifyDialErr: starttls.ClassifyErr,
		})
		if out.Pass1.Status != "wire_limit_exceeded" {
			t.Fatalf("Pass1.Status = %q (err=%s), want wire_limit_exceeded", out.Pass1.Status, out.Pass1.Error)
		}
		if out.Pass2 == nil || out.Pass2.MiddleboxVerdict != "none" {
			t.Fatalf("Pass2 = %+v, want MiddleboxVerdict == none", out.Pass2)
		}
	})

	t.Run("smtp_small_ehlo_plus_same_990kib_tls_stays_under_1mib", func(t *testing.T) {
		addr, port := startMockTCPServer(t, func(conn net.Conn) {
			if _, err := conn.Write([]byte("220 mx.example ESMTP\r\n")); err != nil {
				return
			}
			br := bufio.NewReader(conn)
			if _, err := br.ReadString('\n'); err != nil {
				return
			}
			if _, err := conn.Write([]byte("250-mx.example\r\n250 STARTTLS\r\n")); err != nil {
				return
			}
			if _, err := br.ReadString('\n'); err != nil {
				return
			}
			if _, err := conn.Write([]byte("220 Ready\r\n")); err != nil {
				return
			}
			writeValid990KiBTLSStream(conn)
		})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out := tlsprobe.Probe(ctx, "127.0.0.1", port, "", tlsprobe.Options{
			ProbePQC: false,
			Timeout:  4 * time.Second,
			DialFn: starttls.NewDialFn(func(dctx context.Context) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(dctx, "tcp", addr)
			}, schema.ProtocolSMTP),
			NextProtos:      []string{},
			ClassifyDialErr: starttls.ClassifyErr,
		})
		if out.Pass1.Status == "wire_limit_exceeded" {
			t.Fatalf("expected <1 MiB cumulative stream NOT to trip wire_limit_exceeded, got %+v", out.Pass1)
		}
	})

	t.Run("pre_tls_writes_never_pollute_client_hello_bytes", func(t *testing.T) {
		cert, roots := mustGenECDSACert(t)
		var connCount atomic.Int32
		addr, port := startMockTCPServer(t, func(conn net.Conn) {
			n := connCount.Add(1)
			if _, err := conn.Write([]byte("220 mx.example ESMTP\r\n")); err != nil {
				return
			}
			br := bufio.NewReader(conn)
			if _, err := br.ReadString('\n'); err != nil {
				return
			}
			if _, err := conn.Write([]byte("250-mx.example\r\n250 STARTTLS\r\n")); err != nil {
				return
			}
			if _, err := br.ReadString('\n'); err != nil {
				return
			}
			if _, err := conn.Write([]byte("220 Ready\r\n")); err != nil {
				return
			}
			if n == 1 {
				tConn := tls.Server(conn, &tls.Config{
					Certificates: []tls.Certificate{cert},
					MinVersion:   tls.VersionTLS13,
				})
				_ = tConn.Handshake()
			}
		})

		var dialCount atomic.Int32
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		out := tlsprobe.Probe(ctx, "127.0.0.1", port, "", tlsprobe.Options{
			ProbePQC: true,
			RootCAs:  roots,
			Timeout:  3 * time.Second,
			DialFn: func(dctx context.Context) (net.Conn, error) {
				raw, err := (&net.Dialer{}).DialContext(dctx, "tcp", addr)
				if err != nil {
					return nil, err
				}
				fc := &failWriteAfterFlagConn{Conn: raw}
				upgraded, err := starttls.Upgrade(dctx, fc, schema.ProtocolSMTP)
				if err != nil {
					_ = raw.Close()
					return nil, err
				}
				if dialCount.Add(1) >= 2 {
					// Arm write failure on the underlying conn AFTER Upgrade returns priorUsageConn,
					// so NewBoundedConn genuinely unwraps priorUsageConn with BytesWritten > 0 while
					// TLS ClientHello Write fails immediately and ClientHelloBytes MUST stay 0.
					fc.failWrite.Store(true)
				}
				return upgraded, nil
			},
			NextProtos:      []string{},
			ClassifyDialErr: starttls.ClassifyErr,
		})
		if out.Pass1.Status != "ok" {
			t.Fatalf("Pass1.Status = %q (%s), want ok", out.Pass1.Status, out.Pass1.Error)
		}
		if out.Pass2 == nil {
			t.Fatal("expected Pass2 populated")
		}
		if out.Pass2.ClientHelloBytes != 0 {
			t.Fatalf("Pass2.ClientHelloBytes = %d, want 0 (pre-TLS EHLO/STARTTLS writes must not pollute ClientHelloBytes)", out.Pass2.ClientHelloBytes)
		}
	})
}

// --- 12. A2-03: Multi-Line 4,160-Byte Alignment CVE-2011-0411 Guard ---

func TestCVE20110411MultiLine4160ByteAlignmentRejected(t *testing.T) {
	smuggledTLSAlert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}

	t.Run("smtp_2x2080B_4160B_plus_smuggled_alert", func(t *testing.T) {
		line1 := append([]byte("220-"), append(bytes.Repeat([]byte("A"), 2080-6), '\r', '\n')...)
		line2 := append([]byte("220 "), append(bytes.Repeat([]byte("B"), 2080-6), '\r', '\n')...)
		if len(line1) != 2080 || len(line2) != 2080 {
			t.Fatalf("test setup bug: len1=%d len2=%d, want 2080 each", len(line1), len(line2))
		}
		combined := make([]byte, 0, 4160+len(smuggledTLSAlert))
		combined = append(combined, line1...)
		combined = append(combined, line2...)
		combined = append(combined, smuggledTLSAlert...)

		addr, _ := startMockTCPServer(t, func(conn net.Conn) {
			_, _ = conn.Write([]byte("220 mx.example ESMTP\r\n"))
			br := bufio.NewReader(conn)
			if _, err := br.ReadString('\n'); err != nil {
				return
			}
			_, _ = conn.Write([]byte("250-mx.example\r\n250 STARTTLS\r\n"))
			if _, err := br.ReadString('\n'); err != nil {
				return
			}
			// Single TCP Write: 2080+2080=4160 B SMTP reply concatenated with 7-byte TLS alert.
			_, _ = conn.Write(combined)
		})

		raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial tcp: %v", err)
		}
		defer raw.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err = starttls.Upgrade(ctx, raw, schema.ProtocolSMTP)
		if !errors.Is(err, starttls.ErrProtocol) {
			t.Fatalf("expected ErrProtocol for 4160B 2-line SMTP + smuggled alert, got %v", err)
		}
		if st, skip := starttls.ClassifyErr(err); st != "starttls_protocol_error" || !skip {
			t.Fatalf("ClassifyErr = (%q, %v), want (starttls_protocol_error, true)", st, skip)
		}
	})

	t.Run("imap_2x2080B_4160B_plus_smuggled_alert", func(t *testing.T) {
		line1 := append([]byte("* CAPABILITY "), append(bytes.Repeat([]byte("A"), 2080-15), '\r', '\n')...)
		line2 := append([]byte("a001 OK "), append(bytes.Repeat([]byte("B"), 2080-10), '\r', '\n')...)
		if len(line1) != 2080 || len(line2) != 2080 {
			t.Fatalf("test setup bug: len1=%d len2=%d, want 2080 each", len(line1), len(line2))
		}
		combined := make([]byte, 0, 4160+len(smuggledTLSAlert))
		combined = append(combined, line1...)
		combined = append(combined, line2...)
		combined = append(combined, smuggledTLSAlert...)

		addr, _ := startMockTCPServer(t, func(conn net.Conn) {
			_, _ = conn.Write([]byte("* OK IMAP4rev1 Ready\r\n"))
			br := bufio.NewReader(conn)
			if _, err := br.ReadString('\n'); err != nil {
				return
			}
			// Single TCP Write: 2080+2080=4160 B IMAP reply concatenated with 7-byte TLS alert.
			_, _ = conn.Write(combined)
		})

		raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial tcp: %v", err)
		}
		defer raw.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err = starttls.Upgrade(ctx, raw, schema.ProtocolIMAP)
		if !errors.Is(err, starttls.ErrProtocol) {
			t.Fatalf("expected ErrProtocol for 4160B 2-line IMAP + smuggled alert, got %v", err)
		}
		if st, skip := starttls.ClassifyErr(err); st != "starttls_protocol_error" || !skip {
			t.Fatalf("ClassifyErr = (%q, %v), want (starttls_protocol_error, true)", st, skip)
		}
	})
}

// TestNoShadowClonesOutsideStartTLS is a permanent AST anti-clone gate verifying zero duplicate
// BER or strict CRLF helper declarations exist across cmd/, internal/ (outside internal/starttls),
// and lab/, and that the deleted readBoundedLine helper never reappears anywhere in cmd/,
// internal/ (including internal/starttls itself), or lab/.
func TestNoShadowClonesOutsideStartTLS(t *testing.T) {
	cmdDir := filepath.Clean(filepath.Join("..", "..", "cmd"))
	internalDir := filepath.Clean(filepath.Join("..", "..", "internal"))
	labDir := filepath.Clean(filepath.Join("..", "..", "lab"))
	starttlsDir := filepath.Clean(filepath.Join(internalDir, "starttls"))

	isForbiddenDecl := func(name string) bool {
		switch strings.ToLower(name) {
		case "readstrictberlength",
			"readldapdefiniteberlength",
			"readberelement",
			"readldapberelement",
			"readstrictcrlfline",
			"readstarttlsline",
			"readboundedline":
			return true
		}
		return false
	}

	pkgs := make(map[string]struct{})
	starttlsFiles := 0
	fset := token.NewFileSet()

	for _, root := range []string{cmdDir, internalDir, labDir} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			clean := filepath.Clean(path)
			if d.IsDir() {
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") {
				return nil
			}
			inStartTLS := filepath.Dir(clean) == starttlsDir ||
				strings.HasPrefix(clean, starttlsDir+string(filepath.Separator))
			f, perr := parser.ParseFile(fset, clean, nil, 0)
			if perr != nil {
				t.Errorf("failed to parse %s: %v", clean, perr)
				return nil
			}
			if inStartTLS {
				starttlsFiles++
			} else {
				pkgs[filepath.Dir(clean)] = struct{}{}
			}
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Name == nil {
					continue
				}
				if inStartTLS {
					if strings.EqualFold(fn.Name.Name, "readboundedline") {
						pos := fset.Position(fn.Pos())
						t.Errorf("forbidden deleted helper declaration %q inside internal/starttls at %s:%d",
							fn.Name.Name, pos.Filename, pos.Line)
					}
					continue
				}
				if isForbiddenDecl(fn.Name.Name) {
					pos := fset.Position(fn.Pos())
					t.Errorf("forbidden shadow clone declaration %q outside internal/starttls at %s:%d",
						fn.Name.Name, pos.Filename, pos.Line)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
	if len(pkgs) < 9 {
		t.Fatalf("AST anti-clone gate scanned only %d packages across cmd/+internal/+lab/; expected >= 9", len(pkgs))
	}
	if starttlsFiles == 0 {
		t.Fatal("AST anti-clone gate scanned 0 Go files inside internal/starttls")
	}
}
func TestReadStrictBERLengthAndReadBERElement_LENS_A01(t *testing.T) {
	t.Run("ValidShortFormDefiniteLengths", func(t *testing.T) {
		for _, valLen := range []int{0, 1, 126, 127} {
			br := bufio.NewReader(bytes.NewReader([]byte{byte(valLen)}))
			gotVal, gotLen, err := starttls.ReadStrictBERLength(br, 256)
			if err != nil {
				t.Fatalf("valLen=%d: unexpected error: %v", valLen, err)
			}
			if gotVal != valLen || gotLen != 1 {
				t.Fatalf("valLen=%d: got (%d, %d), want (%d, 1)", valLen, gotVal, gotLen, valLen)
			}
		}
	})

	t.Run("ValidLongFormDefiniteLengths", func(t *testing.T) {
		cases := []struct {
			name    string
			wire    []byte
			wantVal int
			wantLen int
		}{
			{"1_octet_0x81_0x05", []byte{0x81, 0x05}, 5, 2},
			{"2_octets_0x82_0x01_0x00", []byte{0x82, 0x01, 0x00}, 256, 3},
			{"3_octets_0x83_0x00_0x02_0x00", []byte{0x83, 0x00, 0x02, 0x00}, 512, 4},
			{"4_octets_ad_style", []byte{0x84, 0x00, 0x00, 0x01, 0x00}, 256, 5},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				br := bufio.NewReader(bytes.NewReader(tc.wire))
				gotVal, gotLen, err := starttls.ReadStrictBERLength(br, tc.wantVal)
				if err != nil {
					t.Fatalf("%s: unexpected error: %v", tc.name, err)
				}
				if gotVal != tc.wantVal || gotLen != tc.wantLen {
					t.Fatalf("%s: got (%d, %d), want (%d, %d)", tc.name, gotVal, gotLen, tc.wantVal, tc.wantLen)
				}
			})
		}
	})

	t.Run("ExactBoundaryMaxLDAPBERBytes", func(t *testing.T) {
		// 1-byte tag (0x30) + 3-byte len (0x82 0x0f 0xfc) + 4092-byte value = exact 4096 bytes.
		valLen := starttls.MaxLDAPBERBytes - 4
		wire := make([]byte, 0, starttls.MaxLDAPBERBytes)
		wire = append(wire, 0x30, 0x82, byte(valLen>>8), byte(valLen&0xff))
		wire = append(wire, make([]byte, valLen)...)
		tag, val, total, err := starttls.ReadBERElement(bufio.NewReader(bytes.NewReader(wire)), starttls.MaxLDAPBERBytes)
		if err != nil {
			t.Fatalf("exact 4096-byte TLV failed: %v", err)
		}
		if tag != 0x30 || len(val) != valLen || total != starttls.MaxLDAPBERBytes {
			t.Fatalf("exact 4096-byte TLV: got (0x%02x, %d, %d), want (0x30, %d, %d)", tag, len(val), total, valLen, starttls.MaxLDAPBERBytes)
		}
	})

	t.Run("Empty2ByteTLVMaxTotal", func(t *testing.T) {
		tag, val, total, err := starttls.ReadBERElement(bufio.NewReader(bytes.NewReader([]byte{0x30, 0x00})), 2)
		if err != nil {
			t.Fatalf("empty TLV: unexpected error: %v", err)
		}
		if tag != 0x30 || len(val) != 0 || total != 2 {
			t.Fatalf("empty TLV: got (0x%02x, len=%d, total=%d), want (0x30, 0, 2)", tag, len(val), total)
		}
	})

	t.Run("FailClosedErrProtocolRejections", func(t *testing.T) {
		if _, _, err := starttls.ReadStrictBERLength(nil, 10); !errors.Is(err, starttls.ErrProtocol) {
			t.Fatalf("nil reader: expected ErrProtocol, got %v", err)
		}
		if _, _, _, err := starttls.ReadBERElement(nil, 10); !errors.Is(err, starttls.ErrProtocol) {
			t.Fatalf("nil reader BER: expected ErrProtocol, got %v", err)
		}
		if _, _, err := starttls.ReadStrictBERLength(bufio.NewReader(bytes.NewReader([]byte{0x00})), -1); !errors.Is(err, starttls.ErrProtocol) {
			t.Fatalf("negative maxLen: expected ErrProtocol, got %v", err)
		}
		if _, _, _, err := starttls.ReadBERElement(bufio.NewReader(bytes.NewReader([]byte{0x02, 0x01, 0x01})), 1); !errors.Is(err, starttls.ErrProtocol) {
			t.Fatalf("maxTotal<2: expected ErrProtocol, got %v", err)
		}
		for _, tc := range []struct {
			name   string
			wire   []byte
			maxLen int
		}{
			{"indefinite_0x80", []byte{0x80}, 10},
			{"reserved_0xff", []byte{0xff}, 10},
			{"five_len_octets_0x85", []byte{0x85, 0x00, 0x00, 0x00, 0x00, 0x01}, 10},
			{"truncated_len_octets", []byte{0x82, 0x01}, 10},
			{"valLen_exceeds_maxLen", []byte{0x05}, 4},
		} {
			if _, _, err := starttls.ReadStrictBERLength(bufio.NewReader(bytes.NewReader(tc.wire)), tc.maxLen); !errors.Is(err, starttls.ErrProtocol) {
				t.Fatalf("%s: expected ErrProtocol, got %v", tc.name, err)
			}
		}
		if _, _, _, err := starttls.ReadBERElement(bufio.NewReader(bytes.NewReader([]byte{0x04, 0x03, 0x01, 0x02})), 10); !errors.Is(err, starttls.ErrProtocol) {
			t.Fatalf("truncated value: expected ErrProtocol, got %v", err)
		}
		// 1-byte tag + 3-byte len + 4093-byte val = 4097 > 4096 -> rejected BEFORE reading value bytes.
		if _, _, _, err := starttls.ReadBERElement(bufio.NewReader(bytes.NewReader([]byte{0x30, 0x82, 0x0f, 0xfd})), starttls.MaxLDAPBERBytes); !errors.Is(err, starttls.ErrProtocol) {
			t.Fatalf("4097-byte TLV: expected ErrProtocol, got %v", err)
		}
	})

	t.Run("SequentialReadBERElementPreservesBuffer", func(t *testing.T) {
		br := bufio.NewReader(bytes.NewReader([]byte{0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0xaa}))
		tag1, val1, total1, err := starttls.ReadBERElement(br, 10)
		if err != nil || tag1 != 0x02 || !bytes.Equal(val1, []byte{0x01}) || total1 != 3 {
			t.Fatalf("first element = (0x%02x, %x, %d, %v)", tag1, val1, total1, err)
		}
		tag2, val2, total2, err := starttls.ReadBERElement(br, 10)
		if err != nil || tag2 != 0x02 || !bytes.Equal(val2, []byte{0x02}) || total2 != 3 {
			t.Fatalf("second element = (0x%02x, %x, %d, %v)", tag2, val2, total2, err)
		}
		if br.Buffered() != 1 {
			t.Fatalf("expected 1 trailing buffered byte preserved, got %d", br.Buffered())
		}
	})
}

func TestReadStrictCRLFLine_LENS_A01(t *testing.T) {
	t.Run("ValidCRLFLines", func(t *testing.T) {
		tests := []struct {
			name   string
			data   string
			want   string
			maxLen int
		}{
			{"EHLO", "EHLO example.com\r\n", "EHLO example.com", 100},
			{"STARTTLS", "STARTTLS\r\n", "STARTTLS", 100},
			{"MaxLenBoundary", "ABCD\r\n", "ABCD", 6},
			{"EmptyLine", "\r\n", "", 2},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				br := bufio.NewReader(strings.NewReader(tt.data))
				got, err := starttls.ReadStrictCRLFLine(br, tt.maxLen)
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got != tt.want {
					t.Fatalf("got %q, want %q", got, tt.want)
				}
				if br.Buffered() != 0 {
					t.Fatalf("expected 0 buffered bytes, got %d", br.Buffered())
				}
			})
		}
	})

	t.Run("FailClosedErrProtocolRejections", func(t *testing.T) {
		if _, err := starttls.ReadStrictCRLFLine(nil, 10); !errors.Is(err, starttls.ErrProtocol) {
			t.Fatalf("nil reader: expected ErrProtocol, got %v", err)
		}
		for _, badMax := range []int{-1, 0, 1} {
			if _, err := starttls.ReadStrictCRLFLine(bufio.NewReader(strings.NewReader("A\r\n")), badMax); !errors.Is(err, starttls.ErrProtocol) {
				t.Fatalf("maxLen=%d: expected ErrProtocol, got %v", badMax, err)
			}
		}
		badCases := []struct {
			name   string
			wire   string
			maxLen int
		}{
			{"bare_lf", "STARTTLS\n", 100},
			{"embedded_cr", "START\rTLS\r\n", 100},
			{"double_cr", "STARTTLS\r\r\n", 100},
			{"trailing_cr_eof", "STARTTLS\r", 100},
			{"nul_byte", "A\x00B\r\n", 100},
			{"tab_control", "EHLO\texample\r\n", 100},
			{"esc_control", "\x1b[31m\r\n", 100},
			{"del_0x7f", "a\x7fb\r\n", 100},
			{"exceeds_maxLen_by_1", "ABCDE\r\n", 6},
			{"unterminated_eof", "STARTTLS", 100},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := starttls.ReadStrictCRLFLine(bufio.NewReader(strings.NewReader(tc.wire)), tc.maxLen); !errors.Is(err, starttls.ErrProtocol) {
					t.Fatalf("%s: expected ErrProtocol, got %v", tc.name, err)
				}
			})
		}
	})

	t.Run("TrailingBytesPreserved", func(t *testing.T) {
		br := bufio.NewReader(strings.NewReader("STARTTLS\r\nTRAILING"))
		line, err := starttls.ReadStrictCRLFLine(br, 100)
		if err != nil || line != "STARTTLS" {
			t.Fatalf("got (%q, %v), want (STARTTLS, nil)", line, err)
		}
		if br.Buffered() != len("TRAILING") {
			t.Fatalf("expected %d buffered trailing bytes, got %d", len("TRAILING"), br.Buffered())
		}
	})
}

func TestLDAPExtendedResponseStrictOptionalFieldsAndPipelining_LENS_A06(t *testing.T) {
	makeTLV := func(tag byte, val []byte) []byte {
		out := []byte{tag, byte(len(val))}
		return append(out, val...)
	}
	buildLDAPMsg := func(resultCode byte, optFields ...[]byte) []byte {
		extInner := []byte{
			0x0a, 0x01, resultCode,
			0x04, 0x00,
			0x04, 0x00,
		}
		for _, f := range optFields {
			extInner = append(extInner, f...)
		}
		extResp := makeTLV(0x78, extInner)
		msgBody := append([]byte{0x02, 0x01, 0x01}, extResp...)
		return makeTLV(0x30, msgBody)
	}
	runLDAPExchange := func(t *testing.T, resp []byte) error {
		t.Helper()
		c1, c2 := net.Pipe()
		release := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer c2.Close()
			req := make([]byte, len(expectedLDAPStartTLSReq))
			if _, err := io.ReadFull(c2, req); err != nil {
				return
			}
			if _, err := c2.Write(resp); err != nil {
				return
			}
			// Keep the peer side open until Upgrade finishes (like a real StartTLS server
			// waiting for the client TLS ClientHello), avoiding a net.Pipe SetDeadline race.
			<-release
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := starttls.Upgrade(ctx, c1, schema.ProtocolLDAP)
		close(release)
		_ = c1.Close()
		<-done
		return err
	}

	oidTLV := makeTLV(0x8a, []byte(starttls.LDAPStartTLSOID))
	refTLV := makeTLV(0xa3, []byte{0x04, 0x00})
	valTLV := makeTLV(0x8b, []byte("ok"))

	t.Run("ValidMonotonicOptionalFields", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			resp []byte
		}{
			{"0xa3_0x8a_0x8b", buildLDAPMsg(0, refTLV, oidTLV, valTLV)},
			{"0xa3_0x8b", buildLDAPMsg(0, refTLV, valTLV)},
			{"0x8a_0x8b", buildLDAPMsg(0, oidTLV, valTLV)},
			{"0x8a_only", buildLDAPMsg(0, oidTLV)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if err := runLDAPExchange(t, tc.resp); err != nil {
					t.Fatalf("%s: expected nil error, got %v", tc.name, err)
				}
			})
		}
	})

	t.Run("InvalidOptionalFieldsRejected", func(t *testing.T) {
		badCases := []struct {
			name string
			resp []byte
		}{
			{"wrong_0x8a_oid_1.2.3.4", buildLDAPMsg(0, makeTLV(0x8a, []byte("1.2.3.4")))},
			{"empty_0x8a_oid", buildLDAPMsg(0, makeTLV(0x8a, nil))},
			{"duplicate_0x8a", buildLDAPMsg(0, oidTLV, oidTLV)},
			{"duplicate_0xa3", buildLDAPMsg(0, refTLV, refTLV)},
			{"duplicate_0x8b", buildLDAPMsg(0, valTLV, valTLV)},
			{"reversed_0x8b_before_0x8a", buildLDAPMsg(0, valTLV, oidTLV)},
			{"reversed_0x8a_before_0xa3", buildLDAPMsg(0, oidTLV, refTLV)},
			{"reversed_0x8b_before_0xa3", buildLDAPMsg(0, valTLV, refTLV)},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				if err := runLDAPExchange(t, tc.resp); !errors.Is(err, starttls.ErrProtocol) {
					t.Fatalf("%s: expected ErrProtocol, got %v", tc.name, err)
				}
			})
		}
	})

	t.Run("PipelinedTrailingBytesAfterNonZeroResultCodeRejectedAsErrProtocol", func(t *testing.T) {
		smuggled := append(buildLDAPMsg(52), []byte("TRAILING")...)
		err := runLDAPExchange(t, smuggled)
		if !errors.Is(err, starttls.ErrProtocol) {
			t.Fatalf("expected ErrProtocol (not ErrUnsupported) on pipelined trailing bytes with resultCode=52, got %v", err)
		}
		if errors.Is(err, starttls.ErrUnsupported) {
			t.Fatalf("pipelined trailing bytes must not classify as ErrUnsupported: %v", err)
		}
	})
}

func TestStartTLSStrictCRLFAndBEROverflow_LENS_A_R2_02(t *testing.T) {
	t.Run("SMTPAndIMAPBareLFRejected", func(t *testing.T) {
		t.Run("SMTPBareLFGreeting", func(t *testing.T) {
			c1, c2 := net.Pipe()
			release := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer c2.Close()
				if _, err := c2.Write([]byte("220 mx\n")); err != nil {
					return
				}
				<-release
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := starttls.Upgrade(ctx, c1, schema.ProtocolSMTP)
			close(release)
			_ = c1.Close()
			<-done
			if !errors.Is(err, starttls.ErrProtocol) {
				t.Fatalf("expected ErrProtocol on bare-LF greeting, got %v", err)
			}
		})

		t.Run("SMTPBareLFEHLO", func(t *testing.T) {
			c1, c2 := net.Pipe()
			release := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer c2.Close()
				if _, err := c2.Write([]byte("220 mx\r\n")); err != nil {
					return
				}
				br := bufio.NewReader(c2)
				if _, err := br.ReadString('\n'); err != nil {
					return
				}
				if _, err := c2.Write([]byte("250 STARTTLS\n")); err != nil {
					return
				}
				<-release
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := starttls.Upgrade(ctx, c1, schema.ProtocolSMTP)
			close(release)
			_ = c1.Close()
			<-done
			if !errors.Is(err, starttls.ErrProtocol) {
				t.Fatalf("expected ErrProtocol on bare-LF EHLO reply, got %v", err)
			}
		})

		t.Run("SMTPBareLFSTARTTLSReply", func(t *testing.T) {
			c1, c2 := net.Pipe()
			release := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer c2.Close()
				if _, err := c2.Write([]byte("220 mx\r\n")); err != nil {
					return
				}
				br := bufio.NewReader(c2)
				if _, err := br.ReadString('\n'); err != nil {
					return
				}
				if _, err := c2.Write([]byte("250 STARTTLS\r\n")); err != nil {
					return
				}
				if _, err := br.ReadString('\n'); err != nil {
					return
				}
				if _, err := c2.Write([]byte("220 Ready\n")); err != nil {
					return
				}
				<-release
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := starttls.Upgrade(ctx, c1, schema.ProtocolSMTP)
			close(release)
			_ = c1.Close()
			<-done
			if !errors.Is(err, starttls.ErrProtocol) {
				t.Fatalf("expected ErrProtocol on bare-LF STARTTLS reply, got %v", err)
			}
		})

		t.Run("IMAPBareLFGreeting", func(t *testing.T) {
			c1, c2 := net.Pipe()
			release := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer c2.Close()
				if _, err := c2.Write([]byte("* OK Ready\n")); err != nil {
					return
				}
				<-release
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := starttls.Upgrade(ctx, c1, schema.ProtocolIMAP)
			close(release)
			_ = c1.Close()
			<-done
			if !errors.Is(err, starttls.ErrProtocol) {
				t.Fatalf("expected ErrProtocol on bare-LF IMAP greeting, got %v", err)
			}
		})

		t.Run("IMAPBareLFTaggedOK", func(t *testing.T) {
			c1, c2 := net.Pipe()
			release := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer c2.Close()
				if _, err := c2.Write([]byte("* OK Ready\r\n")); err != nil {
					return
				}
				br := bufio.NewReader(c2)
				if _, err := br.ReadString('\n'); err != nil {
					return
				}
				if _, err := c2.Write([]byte("a001 OK\n")); err != nil {
					return
				}
				<-release
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := starttls.Upgrade(ctx, c1, schema.ProtocolIMAP)
			close(release)
			_ = c1.Close()
			<-done
			if !errors.Is(err, starttls.ErrProtocol) {
				t.Fatalf("expected ErrProtocol on bare-LF IMAP tagged OK, got %v", err)
			}
		})
	})

	t.Run("SMTPAndIMAPC0AndDELControlsRejected", func(t *testing.T) {
		t.Run("SMTPESCInGreeting", func(t *testing.T) {
			c1, c2 := net.Pipe()
			release := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer c2.Close()
				if _, err := c2.Write([]byte("220 \x1b[31mReady\r\n")); err != nil {
					return
				}
				<-release
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := starttls.Upgrade(ctx, c1, schema.ProtocolSMTP)
			close(release)
			_ = c1.Close()
			<-done
			if !errors.Is(err, starttls.ErrProtocol) {
				t.Fatalf("expected ErrProtocol on ESC in greeting, got %v", err)
			}
		})

		t.Run("SMTPVerticalTabInEHLO", func(t *testing.T) {
			c1, c2 := net.Pipe()
			release := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer c2.Close()
				if _, err := c2.Write([]byte("220 mx\r\n")); err != nil {
					return
				}
				br := bufio.NewReader(c2)
				if _, err := br.ReadString('\n'); err != nil {
					return
				}
				if _, err := c2.Write([]byte("250 \x0bSTARTTLS\r\n")); err != nil {
					return
				}
				<-release
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := starttls.Upgrade(ctx, c1, schema.ProtocolSMTP)
			close(release)
			_ = c1.Close()
			<-done
			if !errors.Is(err, starttls.ErrProtocol) {
				t.Fatalf("expected ErrProtocol on VT in EHLO, got %v", err)
			}
		})

		t.Run("SMTPFormFeedInEHLO", func(t *testing.T) {
			c1, c2 := net.Pipe()
			release := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer c2.Close()
				if _, err := c2.Write([]byte("220 mx\r\n")); err != nil {
					return
				}
				br := bufio.NewReader(c2)
				if _, err := br.ReadString('\n'); err != nil {
					return
				}
				if _, err := c2.Write([]byte("250 \x0cSTARTTLS\r\n")); err != nil {
					return
				}
				<-release
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := starttls.Upgrade(ctx, c1, schema.ProtocolSMTP)
			close(release)
			_ = c1.Close()
			<-done
			if !errors.Is(err, starttls.ErrProtocol) {
				t.Fatalf("expected ErrProtocol on FF in EHLO, got %v", err)
			}
		})

		t.Run("IMAPDELInGreeting", func(t *testing.T) {
			c1, c2 := net.Pipe()
			release := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer c2.Close()
				if _, err := c2.Write([]byte("* OK \x7fReady\r\n")); err != nil {
					return
				}
				<-release
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := starttls.Upgrade(ctx, c1, schema.ProtocolIMAP)
			close(release)
			_ = c1.Close()
			<-done
			if !errors.Is(err, starttls.ErrProtocol) {
				t.Fatalf("expected ErrProtocol on DEL in greeting, got %v", err)
			}
		})

		t.Run("IMAPESCInTaggedOK", func(t *testing.T) {
			c1, c2 := net.Pipe()
			release := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer c2.Close()
				if _, err := c2.Write([]byte("* OK Ready\r\n")); err != nil {
					return
				}
				br := bufio.NewReader(c2)
				if _, err := br.ReadString('\n'); err != nil {
					return
				}
				if _, err := c2.Write([]byte("a001 OK \x1b[31mBegin\r\n")); err != nil {
					return
				}
				<-release
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := starttls.Upgrade(ctx, c1, schema.ProtocolIMAP)
			close(release)
			_ = c1.Close()
			<-done
			if !errors.Is(err, starttls.ErrProtocol) {
				t.Fatalf("expected ErrProtocol on ESC in tagged OK, got %v", err)
			}
		})

		t.Run("IMAPStrictSPSeparatorRejected", func(t *testing.T) {
			c1, c2 := net.Pipe()
			release := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer c2.Close()
				if _, err := c2.Write([]byte("* OK\tReady\r\n")); err != nil {
					return
				}
				<-release
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := starttls.Upgrade(ctx, c1, schema.ProtocolIMAP)
			close(release)
			_ = c1.Close()
			<-done
			if !errors.Is(err, starttls.ErrProtocol) {
				t.Fatalf("expected ErrProtocol on tab separator in greeting, got %v", err)
			}
		})
	})

	t.Run("SMTPAndIMAPHorizontalTabInTextSucceeds", func(t *testing.T) {
		t.Run("SMTPHTABSucceeds", func(t *testing.T) {
			c1, c2 := net.Pipe()
			release := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer c2.Close()
				if _, err := c2.Write([]byte("220 mx\tESMTP\r\n")); err != nil {
					return
				}
				br := bufio.NewReader(c2)
				if _, err := br.ReadString('\n'); err != nil {
					return
				}
				if _, err := c2.Write([]byte("250-mx\tESMTP\r\n250 STARTTLS\t\r\n")); err != nil {
					return
				}
				if _, err := br.ReadString('\n'); err != nil {
					return
				}
				if _, err := c2.Write([]byte("220 Ready\tTLS\r\n")); err != nil {
					return
				}
				<-release
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := starttls.Upgrade(ctx, c1, schema.ProtocolSMTP)
			close(release)
			_ = c1.Close()
			<-done
			if err != nil {
				t.Fatalf("expected nil error on SMTP HTAB, got %v", err)
			}
		})

		t.Run("IMAPHTABSucceeds", func(t *testing.T) {
			c1, c2 := net.Pipe()
			release := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer c2.Close()
				if _, err := c2.Write([]byte("* OK Ready\tnow\r\n")); err != nil {
					return
				}
				br := bufio.NewReader(c2)
				if _, err := br.ReadString('\n'); err != nil {
					return
				}
				if _, err := c2.Write([]byte("a001 OK Begin\tTLS\r\n")); err != nil {
					return
				}
				<-release
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := starttls.Upgrade(ctx, c1, schema.ProtocolIMAP)
			close(release)
			_ = c1.Close()
			<-done
			if err != nil {
				t.Fatalf("expected nil error on IMAP HTAB, got %v", err)
			}
		})
	})

	t.Run("ReadBERElementLenBytesOverflowGuard", func(t *testing.T) {
		t.Run("LenBytes3ExceedsMaxTotal3", func(t *testing.T) {
			data := []byte{0x30, 0x82, 0x00, 0x00}
			r := bufio.NewReader(bytes.NewReader(data))
			_, _, _, err := starttls.ReadBERElement(r, 3)
			if !errors.Is(err, starttls.ErrProtocol) {
				t.Fatalf("expected ErrProtocol for lenBytes=3 >= maxTotal=3, got %v", err)
			}
		})

		t.Run("LenBytes2ExceedsMaxTotal2", func(t *testing.T) {
			data := []byte{0x30, 0x81, 0x00}
			r := bufio.NewReader(bytes.NewReader(data))
			_, _, _, err := starttls.ReadBERElement(r, 2)
			if !errors.Is(err, starttls.ErrProtocol) {
				t.Fatalf("expected ErrProtocol for lenBytes=2 >= maxTotal=2, got %v", err)
			}
		})

		t.Run("ExactBoundarySucceeds", func(t *testing.T) {
			data := []byte{0x30, 0x81, 0x00}
			r := bufio.NewReader(bytes.NewReader(data))
			tag, val, total, err := starttls.ReadBERElement(r, 3)
			if err != nil {
				t.Fatalf("expected nil error at exact boundary, got %v", err)
			}
			if tag != 0x30 {
				t.Fatalf("expected tag 0x30, got 0x%02x", tag)
			}
			if len(val) != 0 {
				t.Fatalf("expected empty value, got %v", val)
			}
			if total != 3 {
				t.Fatalf("expected total=3, got %d", total)
			}
		})
	})
}

type staticIOErrConn struct {
	readErr  error
	writeErr error
}

func (c *staticIOErrConn) Read([]byte) (int, error) {
	if c.readErr != nil {
		return 0, c.readErr
	}
	return 0, io.EOF
}

func (c *staticIOErrConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return len(p), nil
}

func (c *staticIOErrConn) Close() error                       { return nil }
func (c *staticIOErrConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *staticIOErrConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *staticIOErrConn) SetDeadline(time.Time) error        { return nil }
func (c *staticIOErrConn) SetReadDeadline(time.Time) error    { return nil }
func (c *staticIOErrConn) SetWriteDeadline(time.Time) error   { return nil }

func TestUpgradeWindowsConnAbortedPassthroughNotErrProtocol(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	t.Run("WSAECONNABORTED_Errno10053_ReadPassthrough", func(t *testing.T) {
		wsaErr := &net.OpError{
			Op:  "read",
			Net: "tcp",
			Err: &os.SyscallError{Syscall: "wsarecv", Err: syscall.Errno(10053)},
		}
		_, err := starttls.Upgrade(ctx, &staticIOErrConn{readErr: wsaErr}, schema.ProtocolSMTP)
		if err == nil {
			t.Fatal("expected non-nil error")
		}
		if errors.Is(err, starttls.ErrProtocol) {
			t.Fatalf("WSAECONNABORTED (10053) must not wrap in ErrProtocol: %v", err)
		}
		if st, ok := starttls.ClassifyErr(err); ok || st != "" {
			t.Fatalf("ClassifyErr(WSAECONNABORTED) = (%q, %v), want (\"\", false)", st, ok)
		}
	})

	t.Run("WSAECONNABORTED_Message_WritePassthrough", func(t *testing.T) {
		wsaMsgErr := errors.New("wsasend: An established connection was aborted by the software in your host machine.")
		// PostgreSQL Upgrade writes the 8-byte SSLRequest first, exercising writeAll -> wrapIOErr.
		_, err := starttls.Upgrade(ctx, &staticIOErrConn{writeErr: wsaMsgErr}, schema.ProtocolPostgres)
		if err == nil {
			t.Fatal("expected non-nil error")
		}
		if errors.Is(err, starttls.ErrProtocol) {
			t.Fatalf("Windows software-aborted write error must not wrap in ErrProtocol: %v", err)
		}
		if st, ok := starttls.ClassifyErr(err); ok || st != "" {
			t.Fatalf("ClassifyErr(wsasend aborted) = (%q, %v), want (\"\", false)", st, ok)
		}
	})

	t.Run("JoinedOsErrDeadlineExceeded_ReadPassthrough", func(t *testing.T) {
		joinedTimeout := errors.Join(
			&net.OpError{Op: "read", Net: "tcp", Err: syscall.EINVAL},
			os.ErrDeadlineExceeded,
		)
		_, err := starttls.Upgrade(ctx, &staticIOErrConn{readErr: joinedTimeout}, schema.ProtocolSMTP)
		if err == nil {
			t.Fatal("expected non-nil error")
		}
		if errors.Is(err, starttls.ErrProtocol) {
			t.Fatalf("joined os.ErrDeadlineExceeded must not wrap in ErrProtocol: %v", err)
		}
		if st, ok := starttls.ClassifyErr(err); ok || st != "" {
			t.Fatalf("ClassifyErr(joined os.ErrDeadlineExceeded) = (%q, %v), want (\"\", false)", st, ok)
		}
	})

	t.Run("RawEOF_And_TimeoutSubstring_StillWrapErrProtocol", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{name: "raw_io_EOF", err: io.EOF},
			{name: "non_net_timeout_substring", err: errors.New("unexpected transport driver state: idle timeout word")},
		} {
			_, err := starttls.Upgrade(ctx, &staticIOErrConn{readErr: tc.err}, schema.ProtocolSMTP)
			if !errors.Is(err, starttls.ErrProtocol) {
				t.Fatalf("%s: expected ErrProtocol wrapping, got %v", tc.name, err)
			}
		}
	})
}
