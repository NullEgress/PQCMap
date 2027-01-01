package tlsprobe

import (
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
	"io"
	"math/big"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/NullEgress/PQCMap/internal/detect"
	"github.com/NullEgress/PQCMap/internal/grade"
	"github.com/NullEgress/PQCMap/internal/schema"
	"github.com/NullEgress/PQCMap/internal/wireguard"
)

func p0TLSStartBackend(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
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
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()
	return ln.Addr().String()
}

func p0TLSGrade(out Output) schema.GradingResult {
	return grade.Evaluate(&schema.ScanRecord{
		Target:         schema.TargetInfo{Protocol: detect.ProtocolTLS},
		Pass1Classical: out.Pass1,
		Pass2PQC:       out.Pass2,
		Certificates:   out.Certs,
	})
}

func p0TLSHasALPNExt(clientHelloRecord []byte) bool {
	if len(clientHelloRecord) < 5 || clientHelloRecord[0] != 0x16 {
		return false
	}
	hs := clientHelloRecord[5:]
	if len(hs) < 4 || hs[0] != 0x01 {
		return false
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if 4+hsLen > len(hs) {
		return false
	}
	body := hs[4 : 4+hsLen]
	if len(body) < 35 {
		return false
	}
	pos := 34
	sidLen := int(body[pos])
	pos += 1 + sidLen
	if pos+2 > len(body) {
		return false
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(body) {
		return false
	}
	compLen := int(body[pos])
	pos += 1 + compLen
	if pos+2 > len(body) {
		return false
	}
	extTotal := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extTotal > len(body) {
		return false
	}
	end := pos + extTotal
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			return false
		}
		if extType == 0x0010 {
			return true
		}
		pos += extLen
	}
	return false
}

type p0CaptureConn struct {
	net.Conn
	mu    sync.Mutex
	first []byte
	done  bool
	onCap func([]byte)
}

func (c *p0CaptureConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if !c.done {
		c.first = append(c.first, p...)
		if len(c.first) >= 5 {
			need := 5 + int(binary.BigEndian.Uint16(c.first[3:5]))
			if len(c.first) >= need {
				c.done = true
				rec := append([]byte(nil), c.first[:need]...)
				cb := c.onCap
				c.mu.Unlock()
				if cb != nil {
					cb(rec)
				}
				return c.Conn.Write(p)
			}
		}
	}
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func TestP0TLSWireLimitExceededFlood(t *testing.T) {
	// (a) Direct dialRawConn wraps rawConn in 1 MiB / 128 KiB BoundedConn and aborts a 2 MiB flood.
	t.Run("dialRawConn_2MiB_flood_aborts_at_1MiB", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			defer c.Close()
			chunk := bytes.Repeat([]byte{0x16}, 32*1024)
			for range 64 {
				if _, werr := c.Write(chunk); werr != nil {
					return
				}
			}
		}()

		bc, _, err := dialRawConn(context.Background(), rawDialConfig{
			dialer: &net.Dialer{},
			addr:   ln.Addr().String(),
		})
		if err != nil {
			t.Fatalf("dialRawConn: %v", err)
		}
		defer bc.Close()

		buf := make([]byte, 32*1024)
		var total int64
		var rerr error
		for {
			n, err := bc.Read(buf)
			total += int64(n)
			if err != nil {
				rerr = err
				break
			}
		}
		if !wireguard.IsWireLimitErr(rerr) {
			t.Fatalf("expected wireguard.IsWireLimitErr, got %v", rerr)
		}
		if total > tlsMaxReadBytes {
			t.Fatalf("read %d bytes exceeding 1 MiB cap (%d)", total, tlsMaxReadBytes)
		}
	})

	// (b) Pass 1 hitting wire limit during DialFn/pre-TLS read -> Status=='wire_limit_exceeded', verdict=='none'.
	t.Run("Pass1_wire_limit_never_eof_or_middlebox", func(t *testing.T) {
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
					chunk := bytes.Repeat([]byte("A"), 32*1024)
					for range 64 {
						if _, werr := conn.Write(chunk); werr != nil {
							return
						}
					}
				}(c)
			}
		}()

		out := Probe(context.Background(), "127.0.0.1", ln.Addr().(*net.TCPAddr).Port, "", Options{
			ProbePQC: true,
			Timeout:  3 * time.Second,
			DialFn: func(ctx context.Context) (net.Conn, error) {
				raw, derr := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
				if derr != nil {
					return nil, derr
				}
				bc := wireguard.NewBoundedConn(raw, tlsMaxReadBytes, tlsMaxWriteBytes)
				buf := make([]byte, 32*1024)
				for {
					if _, rerr := bc.Read(buf); rerr != nil {
						_ = bc.Close()
						return nil, rerr
					}
				}
			},
		})
		if out.Pass1.Status != "wire_limit_exceeded" {
			t.Fatalf("Pass1.Status = %q, want wire_limit_exceeded", out.Pass1.Status)
		}
		if out.Pass2 == nil || out.Pass2.Status != "skipped_pass1_failed" || out.Pass2.MiddleboxVerdict != "none" {
			t.Fatalf("expected Pass2 skipped_pass1_failed + verdict none, got %+v", out.Pass2)
		}
		if g := p0TLSGrade(out); g.PQCReadiness == grade.ReadinessBlockedMB || g.MiddleboxStatus != "none" {
			t.Fatalf("wire limit must never grade BLOCKED_MIDDLEBOX: %+v", g)
		}
	})

	// (c) Pass 1 succeeds via real TLS server while Pass 2 hits wire limit -> Status=='wire_limit_exceeded', verdict=='none'.
	t.Run("Pass2_wire_limit_never_eof_or_middlebox", func(t *testing.T) {
		cert := makeECDSACert(t)
		backendAddr := p0TLSStartBackend(t, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
		})
		var calls atomic.Int32
		host, portStr, _ := net.SplitHostPort(backendAddr)
		port, _ := strconv.Atoi(portStr)
		out := Probe(context.Background(), host, port, "", Options{
			ProbePQC: true,
			Timeout:  3 * time.Second,
			DialFn: func(ctx context.Context) (net.Conn, error) {
				if calls.Add(1) == 1 {
					return (&net.Dialer{}).DialContext(ctx, "tcp", backendAddr)
				}
				return nil, wireguard.ErrReadLimitExceeded
			},
		})
		if out.Pass1.Status != "ok" {
			t.Fatalf("Pass1.Status = %q, want ok", out.Pass1.Status)
		}
		if out.Pass2 == nil || out.Pass2.Status != "wire_limit_exceeded" || out.Pass2.MiddleboxVerdict != "none" {
			t.Fatalf("expected Pass2 wire_limit_exceeded + verdict none, got %+v", out.Pass2)
		}
		if g := p0TLSGrade(out); g.PQCReadiness == grade.ReadinessBlockedMB || g.MiddleboxStatus != "none" || g.CNSA2Compliant {
			t.Fatalf("Pass2 wire limit must never grade BLOCKED_MIDDLEBOX or CNSA2: %+v", g)
		}
	})
}

func TestP0TLSTargetBudgetTarpitAndMTUBlackhole(t *testing.T) {
	t.Run("tarpit_bounded_by_target_budget", func(t *testing.T) {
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

		budget := wireguard.NewTargetBudget(context.Background(), 300*time.Millisecond)
		defer budget.Cancel()
		budget.Start()

		start := time.Now()
		out := Probe(context.Background(), "127.0.0.1", ln.Addr().(*net.TCPAddr).Port, "", Options{
			ProbePQC: true,
			Timeout:  5 * time.Second,
			Budget:   budget,
		})
		elapsed := time.Since(start)
		if elapsed > 1200*time.Millisecond {
			t.Fatalf("tarpit took %v (budget=300ms, per-probe=5s)", elapsed)
		}
		if out.Pass1.Status != "timeout" {
			t.Fatalf("expected Pass1.Status=='timeout', got %+v", out.Pass1)
		}
	})

	t.Run("mtu_blackhole_inside_target_budget_runs_control_and_reverse_order", func(t *testing.T) {
		cert := makeECDSACert(t)
		backendAddr := p0TLSStartBackend(t, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
		})

		proxy, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer proxy.Close()
		done := make(chan struct{})
		defer close(done)
		go func() {
			for {
				c, aerr := proxy.Accept()
				if aerr != nil {
					return
				}
				go func(client net.Conn) {
					defer client.Close()
					var hdr [5]byte
					if _, rerr := io.ReadFull(client, hdr[:]); rerr != nil {
						return
					}
					recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
					body := make([]byte, recLen)
					if _, rerr := io.ReadFull(client, body); rerr != nil {
						return
					}
					if 5+recLen > 1200 {
						<-done
						return
					}
					up, derr := net.Dial("tcp", backendAddr)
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

		budget := wireguard.NewTargetBudget(context.Background(), 1800*time.Millisecond)
		defer budget.Cancel()
		budget.Start()

		out := Probe(context.Background(), "127.0.0.1", proxy.Addr().(*net.TCPAddr).Port, "", Options{
			ProbePQC:       true,
			Timeout:        1500 * time.Millisecond,
			Budget:         budget,
			VerifyCooldown: 20 * time.Millisecond,
		})
		if out.Pass1.Status != "ok" {
			t.Fatalf("expected Pass1 ok, got %+v", out.Pass1)
		}
		if out.Pass2 == nil || out.Pass2.ControlProbe == nil || !out.Pass2.ControlProbe.Executed {
			t.Fatalf("expected ControlProbe executed inside budget, got %+v", out.Pass2)
		}
		if out.Pass2.MiddleboxVerdict != "middlebox_mtu_intolerance" {
			t.Fatalf("MiddleboxVerdict = %q, want middlebox_mtu_intolerance", out.Pass2.MiddleboxVerdict)
		}
		if !out.Pass2.ReverseOrderVerified || !out.Pass2.ControlProbeFirst {
			t.Fatalf("expected ReverseOrderVerified=true & ControlProbeFirst=true, got %+v", out.Pass2)
		}
		if g := p0TLSGrade(out); g.PQCReadiness != grade.ReadinessBlockedMB {
			t.Fatalf("expected BLOCKED_MIDDLEBOX, got %+v", g)
		}
	})
}

func TestP0TLSReverseOrderIPSVsMTUAndDPI(t *testing.T) {
	cert := makeECDSACert(t)
	backendAddr := p0TLSStartBackend(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})

	t.Run("stateful_1_conn_per_window_ips", func(t *testing.T) {
		ipsLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ipsLn.Close()

		var (
			mu         sync.Mutex
			lastAllow  time.Time
			windowDur  = 150 * time.Millisecond
		)
		go func() {
			for {
				c, aerr := ipsLn.Accept()
				if aerr != nil {
					return
				}
				go func(client net.Conn) {
					defer client.Close()
					var hdr [5]byte
					if _, rerr := io.ReadFull(client, hdr[:]); rerr != nil {
						return
					}
					recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
					body := make([]byte, recLen)
					if _, rerr := io.ReadFull(client, body); rerr != nil {
						return
					}
					mu.Lock()
					now := time.Now()
					allowed := lastAllow.IsZero() || now.Sub(lastAllow) >= windowDur
					if allowed {
						lastAllow = now
					}
					mu.Unlock()
					if !allowed {
						return
					}
					up, derr := net.Dial("tcp", backendAddr)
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

		budget := wireguard.NewTargetBudget(context.Background(), 5*time.Second)
		defer budget.Cancel()
		budget.Start()

		out := Probe(context.Background(), "127.0.0.1", ipsLn.Addr().(*net.TCPAddr).Port, "", Options{
			ProbePQC:       true,
			Timeout:        time.Second,
			Budget:         budget,
			VerifyCooldown: 300 * time.Millisecond,
		})
		if out.Pass1.Status != "ok" {
			t.Fatalf("expected Pass1 ok, got %+v", out.Pass1)
		}
		if out.Pass2 == nil {
			t.Fatal("expected Pass2 result")
		}
		if out.Pass2.MiddleboxVerdict != "stateful_ips_rate_limit" {
			t.Fatalf("MiddleboxVerdict = %q, want stateful_ips_rate_limit (%+v)", out.Pass2.MiddleboxVerdict, out.Pass2)
		}
		if !out.Pass2.ReverseOrderVerified || !out.Pass2.ControlProbeFirst {
			t.Fatalf("expected ReverseOrderVerified=true & ControlProbeFirst=true, got %+v", out.Pass2)
		}
		g := p0TLSGrade(out)
		if g.PQCReadiness == grade.ReadinessBlockedMB {
			t.Fatalf("stateful_ips_rate_limit must be non-blocking, got %+v", g)
		}
		if g.KEXGrade != grade.KEXClassicalDeprecated || g.CNSA2Compliant {
			t.Fatalf("expected preserved classical grade & CNSA2Compliant=false, got %+v", g)
		}
	})

	t.Run("stateful_permanent_ban_ips", func(t *testing.T) {
		ipsLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ipsLn.Close()

		var connCount atomic.Int32
		go func() {
			for {
				c, aerr := ipsLn.Accept()
				if aerr != nil {
					return
				}
				n := connCount.Add(1)
				go func(client net.Conn, idx int32) {
					defer client.Close()
					var hdr [5]byte
					if _, rerr := io.ReadFull(client, hdr[:]); rerr != nil {
						return
					}
					recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
					body := make([]byte, recLen)
					if _, rerr := io.ReadFull(client, body); rerr != nil {
						return
					}
					if idx > 1 {
						return
					}
					up, derr := net.Dial("tcp", backendAddr)
					if derr != nil {
						return
					}
					defer up.Close()
					_, _ = up.Write(hdr[:])
					_, _ = up.Write(body)
					go io.Copy(up, client)
					_, _ = io.Copy(client, up)
				}(c, n)
			}
		}()

		out := Probe(context.Background(), "127.0.0.1", ipsLn.Addr().(*net.TCPAddr).Port, "", Options{
			ProbePQC:       true,
			Timeout:        time.Second,
			VerifyCooldown: 20 * time.Millisecond,
		})
		if out.Pass2 == nil || out.Pass2.MiddleboxVerdict != "stateful_ips_rate_limit" ||
			!out.Pass2.ReverseOrderVerified || !out.Pass2.ControlProbeFirst {
			t.Fatalf("expected verified stateful_ips_rate_limit, got %+v", out.Pass2)
		}
	})

	t.Run("stateless_mtu_blackhole", func(t *testing.T) {
		proxy, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer proxy.Close()
		go func() {
			for {
				c, aerr := proxy.Accept()
				if aerr != nil {
					return
				}
				go func(client net.Conn) {
					defer client.Close()
					var hdr [5]byte
					if _, rerr := io.ReadFull(client, hdr[:]); rerr != nil {
						return
					}
					recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
					body := make([]byte, recLen)
					if _, rerr := io.ReadFull(client, body); rerr != nil {
						return
					}
					if 5+recLen > 1200 {
						return
					}
					up, derr := net.Dial("tcp", backendAddr)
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

		out := Probe(context.Background(), "127.0.0.1", proxy.Addr().(*net.TCPAddr).Port, "", Options{
			ProbePQC:       true,
			Timeout:        time.Second,
			VerifyCooldown: 20 * time.Millisecond,
		})
		if out.Pass2 == nil || out.Pass2.MiddleboxVerdict != "middlebox_mtu_intolerance" ||
			!out.Pass2.ReverseOrderVerified || !out.Pass2.ControlProbeFirst {
			t.Fatalf("expected verified middlebox_mtu_intolerance, got %+v", out.Pass2)
		}
	})

	t.Run("dpi_pqc_codepoint_intolerance", func(t *testing.T) {
		dpiLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer dpiLn.Close()
		go func() {
			for {
				c, aerr := dpiLn.Accept()
				if aerr != nil {
					return
				}
				go func(client net.Conn) {
					defer client.Close()
					var hdr [5]byte
					if _, rerr := io.ReadFull(client, hdr[:]); rerr != nil {
						return
					}
					recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
					body := make([]byte, recLen)
					if _, rerr := io.ReadFull(client, body); rerr != nil {
						return
					}
					if bytes.Contains(body, []byte{0x11, 0xec}) {
						return
					}
					up, derr := net.Dial("tcp", backendAddr)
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

		out := Probe(context.Background(), "127.0.0.1", dpiLn.Addr().(*net.TCPAddr).Port, "", Options{
			ProbePQC:       true,
			Timeout:        time.Second,
			VerifyCooldown: 20 * time.Millisecond,
		})
		if out.Pass2 == nil || out.Pass2.MiddleboxVerdict != "pqc_codepoint_intolerance" {
			t.Fatalf("expected pqc_codepoint_intolerance, got %+v", out.Pass2)
		}
	})
}

func TestP0TLSDialFnEmptyNextProtosAndClassifyDialErr(t *testing.T) {
	cert := makeECDSACert(t)
	backendAddr := p0TLSStartBackend(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})

	t.Run("DialFn_and_empty_NextProtos_omits_ALPN_across_all_dials", func(t *testing.T) {
		// DPI proxy triggers Pass 1, Pass 2, AND rawhello.go RunControlProbe through DialFn.
		dpiLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer dpiLn.Close()
		go func() {
			for {
				c, aerr := dpiLn.Accept()
				if aerr != nil {
					return
				}
				go func(client net.Conn) {
					defer client.Close()
					var hdr [5]byte
					if _, rerr := io.ReadFull(client, hdr[:]); rerr != nil {
						return
					}
					recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
					body := make([]byte, recLen)
					if _, rerr := io.ReadFull(client, body); rerr != nil {
						return
					}
					if bytes.Contains(body, []byte{0x11, 0xec}) {
						return
					}
					up, derr := net.Dial("tcp", backendAddr)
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

		var (
			mu       sync.Mutex
			captured [][]byte
			dials    int
		)
		dialFn := func(ctx context.Context) (net.Conn, error) {
			raw, derr := (&net.Dialer{}).DialContext(ctx, "tcp", dpiLn.Addr().String())
			if derr != nil {
				return nil, derr
			}
			mu.Lock()
			dials++
			mu.Unlock()
			return &p0CaptureConn{
				Conn: raw,
				onCap: func(rec []byte) {
					mu.Lock()
					captured = append(captured, rec)
					mu.Unlock()
				},
			}, nil
		}

		// Pass unreachable port 1 to prove DialFn is used exclusively (zero raw TCP dials to port 1).
		out := Probe(context.Background(), "127.0.0.1", 1, "", Options{
			ProbePQC:   true,
			Timeout:    2 * time.Second,
			DialFn:     dialFn,
			NextProtos: []string{},
		})
		if out.Pass1.Status != "ok" || out.Pass2 == nil || out.Pass2.MiddleboxVerdict != "pqc_codepoint_intolerance" {
			t.Fatalf("unexpected probe outcome via DialFn: pass1=%+v pass2=%+v", out.Pass1, out.Pass2)
		}
		mu.Lock()
		gotDials := dials
		hellos := append([][]byte(nil), captured...)
		mu.Unlock()
		if gotDials < 3 || len(hellos) < 3 {
			t.Fatalf("expected >=3 dials (Pass1 + Pass2 + ControlProbe) via DialFn, got dials=%d hellos=%d", gotDials, len(hellos))
		}
		for i, ch := range hellos {
			if p0TLSHasALPNExt(ch) {
				t.Fatalf("ClientHello #%d unexpectedly contained ALPN ext 0x0010 when NextProtos=[]string{}", i)
			}
		}

		// Also verify healthy TLS 1.3 server (Pass 1 + Pass 2 + secondary CNSA2 + ProbeAES256Capability)
		// invokes DialFn for every dial and omits ALPN ext 0x0010 on every ClientHello when NextProtos==[]string{}.
		var (
			hMu       sync.Mutex
			hCaptured [][]byte
		)
		healthyOut := Probe(context.Background(), "127.0.0.1", 1, "", Options{
			ProbePQC:   true,
			Timeout:    2 * time.Second,
			NextProtos: []string{},
			DialFn: func(ctx context.Context) (net.Conn, error) {
				raw, derr := (&net.Dialer{}).DialContext(ctx, "tcp", backendAddr)
				if derr != nil {
					return nil, derr
				}
				return &p0CaptureConn{
					Conn: raw,
					onCap: func(rec []byte) {
						hMu.Lock()
						hCaptured = append(hCaptured, rec)
						hMu.Unlock()
					},
				}, nil
			},
		})
		if healthyOut.Pass1.Status != "ok" || healthyOut.Pass2 == nil || healthyOut.Pass2.Status != "ok" {
			t.Fatalf("healthy DialFn probe failed: pass1=%+v pass2=%+v", healthyOut.Pass1, healthyOut.Pass2)
		}
		hMu.Lock()
		hHellos := append([][]byte(nil), hCaptured...)
		hMu.Unlock()
		if len(hHellos) < 3 {
			t.Fatalf("expected >=3 dials on healthy DialFn probe (Pass1 + Pass2 + CNSA2/AES256), got %d", len(hHellos))
		}
		for i, ch := range hHellos {
			if p0TLSHasALPNExt(ch) {
				t.Fatalf("healthy ClientHello #%d unexpectedly contained ALPN ext 0x0010 when NextProtos=[]string{}", i)
			}
		}

		// Also verify ProbeAES256Capability path omits ALPN when NextProtos==[]string{} and includes ALPN when nil.
		rawEmpty, err := buildAES256ClientHelloWithALPN("mail.example", []string{})
		if err != nil || p0TLSHasALPNExt(rawEmpty) {
			t.Fatalf("buildAES256ClientHelloWithALPN(empty) must omit ALPN: err=%v hasALPN=%v", err, p0TLSHasALPNExt(rawEmpty))
		}
		rawDefault, err := buildAES256ClientHelloWithALPN("mail.example", nil)
		if err != nil || !p0TLSHasALPNExt(rawDefault) {
			t.Fatalf("buildAES256ClientHelloWithALPN(nil) must include default ALPN: err=%v hasALPN=%v", err, p0TLSHasALPNExt(rawDefault))
		}
	})

	t.Run("ClassifyDialErr_maps_starttls_unsupported_and_skips_pass2", func(t *testing.T) {
		errUnsupported := errors.New("server did not advertise STARTTLS")
		out := Probe(context.Background(), "127.0.0.1", 25, "", Options{
			ProbePQC: true,
			Timeout:  time.Second,
			DialFn: func(ctx context.Context) (net.Conn, error) {
				return nil, errUnsupported
			},
			ClassifyDialErr: func(err error) (string, bool) {
				if errors.Is(err, errUnsupported) {
					return "starttls_unsupported", true
				}
				return "", false
			},
		})
		if out.Pass1.Status != "starttls_unsupported" {
			t.Fatalf("Pass1.Status = %q, want starttls_unsupported", out.Pass1.Status)
		}
		if out.Pass2 == nil || out.Pass2.Status != "skipped_pass1_failed" || out.Pass2.MiddleboxVerdict != "none" {
			t.Fatalf("expected Pass2 skipped_pass1_failed + verdict none, got %+v", out.Pass2)
		}
	})
}

func TestP0TLSChainDiagnosticsAndExtendedCertFields(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: "expired.example"},
		EmailAddresses:        []string{"ops@example.test"},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().Add(-24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	addr := p0TLSStartBackend(t, &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{certDER},
			PrivateKey:  priv,
		}},
		MinVersion: tls.VersionTLS13,
	})
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	out := Probe(context.Background(), host, port, "", Options{Timeout: 3 * time.Second})
	if out.Pass1.TLS == nil {
		t.Fatal("Pass1.TLS is nil")
	}
	if out.Pass1.TLS.ChainVerified {
		t.Fatal("expected ChainVerified==false for expired self-signed cert")
	}
	if !slices.Contains(out.Pass1.TLS.ChainDiagnostics, "expired") ||
		!slices.Contains(out.Pass1.TLS.ChainDiagnostics, "self_signed") {
		t.Fatalf("expected expired & self_signed in ChainDiagnostics, got %v", out.Pass1.TLS.ChainDiagnostics)
	}
	if len(out.Certs) == 0 {
		t.Fatal("expected leaf cert extracted")
	}
	if !slices.Contains(out.Certs[0].SANs, "ops@example.test") {
		t.Fatalf("expected Email SAN ops@example.test in Certs[0].SANs, got %v", out.Certs[0].SANs)
	}
	if len(out.Certs[0].KeyUsage) == 0 || len(out.Certs[0].ExtKeyUsage) == 0 {
		t.Fatalf("expected KeyUsage & ExtKeyUsage populated, got ku=%v eku=%v", out.Certs[0].KeyUsage, out.Certs[0].ExtKeyUsage)
	}
}

// --- A1-03: PQC-Only wire_limit_exceeded Must Never Promote Pass 1 ---

func TestA103PQCOnlyWireLimitNeverPromotesPass1(t *testing.T) {
	mlCert, mlRoots := makeMLDSAChain(t)
	backendAddr := p0TLSStartBackend(t, &tls.Config{
		Certificates:     []tls.Certificate{mlCert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
	})

	// Flood listener emitting >1 MiB (1.28 MiB) on any accepted connection.
	floodLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = floodLn.Close() })
	go func() {
		chunk := bytes.Repeat([]byte{0x16}, 32*1024)
		for {
			c, aerr := floodLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				for range 40 {
					if _, werr := conn.Write(chunk); werr != nil {
						return
					}
				}
			}(c)
		}
	}()

	var calls atomic.Int32
	host, portStr, _ := net.SplitHostPort(backendAddr)
	port, _ := strconv.Atoi(portStr)

	out := Probe(context.Background(), host, port, "localhost", Options{
		ProbePQC: true,
		RootCAs:  mlRoots,
		Timeout:  3 * time.Second,
		DialFn: func(ctx context.Context) (net.Conn, error) {
			n := calls.Add(1)
			if n <= 2 {
				// Call 1: classical Pass 1 -> tls_alert from PQC-only backend.
				// Call 2: PQC-only SecP384r1MLKEM1024 -> succeeds with ML-DSA-87 cert + AES-128-GCM.
				return (&net.Dialer{}).DialContext(ctx, "tcp", backendAddr)
			}
			// Call 3: secondary AES-256 probe hits >1 MiB flood via BoundedConn.
			raw, derr := (&net.Dialer{}).DialContext(ctx, "tcp", floodLn.Addr().String())
			if derr != nil {
				return nil, derr
			}
			bc := wireguard.NewBoundedConn(raw, tlsMaxReadBytes, tlsMaxWriteBytes)
			buf := make([]byte, 32*1024)
			for {
				if _, rerr := bc.Read(buf); rerr != nil {
					_ = bc.Close()
					return nil, rerr
				}
			}
		},
	})

	if calls.Load() < 3 {
		t.Fatalf("expected >= 3 dial calls (Pass1 + PQC + AES256), got %d", calls.Load())
	}
	if out.Pass1.Status != "tls_alert" {
		t.Fatalf("Pass1.Status = %q, want tls_alert (must never promote Pass1 on wire_limit_exceeded)", out.Pass1.Status)
	}
	if out.Pass1.TLS != nil {
		t.Fatalf("Pass1.TLS = %+v, want nil", out.Pass1.TLS)
	}
	if len(out.Certs) != 0 {
		t.Fatalf("expected 0 certs when Pass1 promotion aborted, got %d", len(out.Certs))
	}
	if out.Pass2 == nil || out.Pass2.Status != "wire_limit_exceeded" {
		t.Fatalf("Pass2 = %+v, want Status=wire_limit_exceeded", out.Pass2)
	}
	if out.Pass2.MiddleboxVerdict != "none" {
		t.Fatalf("MiddleboxVerdict = %q, want none", out.Pass2.MiddleboxVerdict)
	}
	if out.Pass2.NegotiatedVersion != "" || out.Pass2.NegotiatedCipherSuite != "" ||
		out.Pass2.NegotiatedCurveID != "" || out.Pass2.CNSA2KEXProbeCurveID != "" ||
		out.Pass2.CNSA2KEXSupported || out.Pass2.AES256GCMSupported != nil {
		t.Fatalf("expected all Pass2 negotiated fields cleared on wire_limit_exceeded, got %+v", out.Pass2)
	}
	g := p0TLSGrade(out)
	if g.PQCReadiness != grade.ReadinessError || g.MiddleboxStatus != "none" || g.CNSA2Compliant {
		t.Fatalf("grade.Evaluate = %+v, want ReadinessError + MiddleboxStatus=none + CNSA2Compliant=false", g)
	}
}

// --- A1-04: Reverse-Order Parent Cancellation & Budget Expiry Must Emit Inconclusive ---

type onCloseConn struct {
	net.Conn
	onClose func()
	once    sync.Once
}

func (c *onCloseConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

func serveOneRecordThen(action func(c net.Conn)) net.Conn {
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		var hdr [5]byte
		if _, err := io.ReadFull(c2, hdr[:]); err != nil {
			return
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen > 0 {
			body := make([]byte, recLen)
			if _, err := io.ReadFull(c2, body); err != nil {
				return
			}
		}
		if action != nil {
			action(c2)
		}
	}()
	return c1
}

func TestA104ReverseOrderCancelAndBudgetAbortInconclusive(t *testing.T) {
	cert := makeECDSACert(t)
	backendAddr := p0TLSStartBackend(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	host, portStr, _ := net.SplitHostPort(backendAddr)
	port, _ := strconv.Atoi(portStr)

	t.Run("cancel_during_cooldown", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var calls atomic.Int32
		var timerMu sync.Mutex
		var cancelTimer *time.Timer
		t.Cleanup(func() {
			timerMu.Lock()
			if cancelTimer != nil {
				cancelTimer.Stop()
			}
			timerMu.Unlock()
		})

		start := time.Now()
		out := Probe(ctx, host, port, "", Options{
			ProbePQC:       true,
			Timeout:        2 * time.Second,
			VerifyCooldown: 5 * time.Second,
			DialFn: func(dctx context.Context) (net.Conn, error) {
				switch calls.Add(1) {
				case 1:
					return (&net.Dialer{}).DialContext(dctx, "tcp", backendAddr)
				case 2:
					return serveOneRecordThen(nil), nil
				case 3:
					// ControlProbe #1 closes with EOF; arm cancellation 25ms after Close so
					// runReverseOrderVerification is parked inside the 5s cooldown select.
					c := serveOneRecordThen(nil)
					return &onCloseConn{
						Conn: c,
						onClose: func() {
							timerMu.Lock()
							cancelTimer = time.AfterFunc(25*time.Millisecond, cancel)
							timerMu.Unlock()
						},
					}, nil
				default:
					return nil, errors.New("unexpected dial after cooldown cancel")
				}
			},
		})
		if elapsed := time.Since(start); elapsed >= 2*time.Second {
			t.Fatalf("cooldown cancel took %v, expected fast abort well below 5s cooldown", elapsed)
		}
		if out.Pass2 == nil || out.Pass2.MiddleboxVerdict != "inconclusive" || out.Pass2.ReverseOrderVerified {
			t.Fatalf("cancel_during_cooldown: got Pass2=%+v, want MiddleboxVerdict=inconclusive & ReverseOrderVerified=false", out.Pass2)
		}
	})

	t.Run("cancel_mid_padded_probe", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var calls atomic.Int32
		out := Probe(ctx, host, port, "", Options{
			ProbePQC:       true,
			Timeout:        2 * time.Second,
			VerifyCooldown: time.Millisecond,
			DialFn: func(dctx context.Context) (net.Conn, error) {
				switch calls.Add(1) {
				case 1:
					return (&net.Dialer{}).DialContext(dctx, "tcp", backendAddr)
				case 2, 3:
					return serveOneRecordThen(nil), nil
				case 4:
					// Reverse-order paddedRes: cancel parent ctx mid-probe after reading ClientHello.
					return serveOneRecordThen(func(net.Conn) { cancel() }), nil
				default:
					return nil, errors.New("unexpected dial after mid-padded cancel")
				}
			},
		})
		if out.Pass2 == nil || !out.Pass2.ControlProbeFirst ||
			out.Pass2.MiddleboxVerdict != "inconclusive" || out.Pass2.ReverseOrderVerified {
			t.Fatalf("cancel_mid_padded_probe: got Pass2=%+v, want ControlProbeFirst=true, MiddleboxVerdict=inconclusive, ReverseOrderVerified=false", out.Pass2)
		}
	})

	t.Run("cancel_mid_sanity_probe", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var calls atomic.Int32
		out := Probe(ctx, host, port, "", Options{
			ProbePQC:       true,
			Timeout:        2 * time.Second,
			VerifyCooldown: time.Millisecond,
			DialFn: func(dctx context.Context) (net.Conn, error) {
				switch calls.Add(1) {
				case 1:
					return (&net.Dialer{}).DialContext(dctx, "tcp", backendAddr)
				case 2, 3, 4:
					return serveOneRecordThen(nil), nil
				case 5:
					// Reverse-order sanityRes: cancel parent ctx mid-probe after reading ClientHello.
					return serveOneRecordThen(func(net.Conn) { cancel() }), nil
				default:
					return nil, errors.New("unexpected dial after mid-sanity cancel")
				}
			},
		})
		if out.Pass2 == nil || !out.Pass2.ControlProbeFirst ||
			out.Pass2.MiddleboxVerdict != "inconclusive" || out.Pass2.ReverseOrderVerified {
			t.Fatalf("cancel_mid_sanity_probe: got Pass2=%+v, want ControlProbeFirst=true, MiddleboxVerdict=inconclusive, ReverseOrderVerified=false", out.Pass2)
		}
	})

	t.Run("budget_expired_between_padded_and_sanity", func(t *testing.T) {
		ctx := context.Background()
		budget := wireguard.NewTargetBudget(ctx, 5*time.Second)
		defer budget.Cancel()
		budget.Start()

		var calls atomic.Int32
		out := Probe(ctx, host, port, "", Options{
			ProbePQC:       true,
			Timeout:        2 * time.Second,
			Budget:         budget,
			VerifyCooldown: time.Millisecond,
			DialFn: func(dctx context.Context) (net.Conn, error) {
				switch calls.Add(1) {
				case 1:
					return (&net.Dialer{}).DialContext(dctx, "tcp", backendAddr)
				case 2, 3:
					return serveOneRecordThen(nil), nil
				case 4:
					// Reverse-order paddedRes fails with EOF, and budget expires before sanityRes starts.
					return serveOneRecordThen(func(net.Conn) {
						budget.Deduct(10 * time.Hour)
					}), nil
				default:
					return nil, errors.New("sanityRes must not dial once TargetBudget is expired")
				}
			},
		})
		if calls.Load() != 4 {
			t.Fatalf("expected exactly 4 dial calls (sanityRes aborted by budget expiry), got %d", calls.Load())
		}
		if out.Pass2 == nil || !out.Pass2.ControlProbeFirst ||
			out.Pass2.MiddleboxVerdict != "inconclusive" || out.Pass2.ReverseOrderVerified {
			t.Fatalf("budget_expired_between_padded_and_sanity: got Pass2=%+v, want ControlProbeFirst=true, MiddleboxVerdict=inconclusive, ReverseOrderVerified=false", out.Pass2)
		}
	})

	t.Run("A201_budget_expired_mid_sanity_probe_never_fabricates_ips", func(t *testing.T) {
		ctx := context.Background()
		budget := wireguard.NewTargetBudget(ctx, 5*time.Second)
		defer budget.Cancel()
		budget.Start()

		var calls atomic.Int32
		out := Probe(ctx, host, port, "", Options{
			ProbePQC:       true,
			Timeout:        2 * time.Second,
			Budget:         budget,
			VerifyCooldown: time.Millisecond,
			DialFn: func(dctx context.Context) (net.Conn, error) {
				switch calls.Add(1) {
				case 1:
					return (&net.Dialer{}).DialContext(dctx, "tcp", backendAddr)
				case 2, 3, 4:
					// Stateless MTU blackhole: Pass 2, ControlProbe #1, and reverse paddedRes fail.
					return serveOneRecordThen(nil), nil
				case 5:
					// Step 3 sanityRes: expire TargetBudget mid-probe while peer stalls until client closes.
					return serveOneRecordThen(func(c net.Conn) {
						budget.Deduct(10 * time.Hour)
						var tmp [64]byte
						_, _ = c.Read(tmp[:])
					}), nil
				default:
					return nil, errors.New("unexpected dial after mid-sanity budget expiry")
				}
			},
		})
		if calls.Load() != 5 {
			t.Fatalf("expected exactly 5 dial calls (Pass1, Pass2, Ctrl1, Padded, Sanity), got %d", calls.Load())
		}
		if out.Pass2 == nil || !out.Pass2.ControlProbeFirst ||
			out.Pass2.MiddleboxVerdict != "inconclusive" || out.Pass2.ReverseOrderVerified {
			t.Fatalf("A201_budget_expired_mid_sanity: got Pass2=%+v, want ControlProbeFirst=true, MiddleboxVerdict=inconclusive, ReverseOrderVerified=false", out.Pass2)
		}
	})
}

// --- A2-02: Normal Pass 2 Secondary wire_limit_exceeded Must Zero All Negotiated Fields ---

func TestNormalPass2SecondaryWireLimitClearsNegotiatedFields(t *testing.T) {
	mlCert, mlRoots := makeMLDSAChain(t)
	floodLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = floodLn.Close() })
	go func() {
		chunk := bytes.Repeat([]byte{0x16}, 32*1024)
		for {
			c, aerr := floodLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				for range 40 {
					if _, werr := conn.Write(chunk); werr != nil {
						return
					}
				}
			}(c)
		}
	}()

	dialFloodErr := func(ctx context.Context) (net.Conn, error) {
		raw, derr := (&net.Dialer{}).DialContext(ctx, "tcp", floodLn.Addr().String())
		if derr != nil {
			return nil, derr
		}
		bc := wireguard.NewBoundedConn(raw, tlsMaxReadBytes, tlsMaxWriteBytes)
		buf := make([]byte, 32*1024)
		for {
			if _, rerr := bc.Read(buf); rerr != nil {
				_ = bc.Close()
				return nil, rerr
			}
		}
	}

	t.Run("secondary_aes256_flood_clears_negotiated_fields", func(t *testing.T) {
		backendAddr := p0TLSStartBackend(t, &tls.Config{
			Certificates:     []tls.Certificate{mlCert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519},
		})
		host, portStr, _ := net.SplitHostPort(backendAddr)
		port, _ := strconv.Atoi(portStr)

		var calls atomic.Int32
		out := Probe(context.Background(), host, port, "localhost", Options{
			ProbePQC: true,
			RootCAs:  mlRoots,
			Timeout:  3 * time.Second,
			DialFn: func(ctx context.Context) (net.Conn, error) {
				switch calls.Add(1) {
				case 1, 2:
					// Call 1: Pass 1 classical X25519 OK.
					// Call 2: Pass 2 negotiates SecP384r1MLKEM1024 + TLS_AES_128_GCM_SHA256.
					return (&net.Dialer{}).DialContext(ctx, "tcp", backendAddr)
				default:
					// Call 3: secondary AES-256 probe floods >1 MiB.
					return dialFloodErr(ctx)
				}
			},
		})

		if calls.Load() < 3 {
			t.Fatalf("expected >= 3 dial calls (Pass1 + Pass2 + AES256), got %d", calls.Load())
		}
		if out.Pass1.Status != "ok" {
			t.Fatalf("Pass1.Status = %q, want ok", out.Pass1.Status)
		}
		if out.Pass2 == nil || out.Pass2.Status != "wire_limit_exceeded" {
			t.Fatalf("Pass2 = %+v, want Status=wire_limit_exceeded", out.Pass2)
		}
		if out.Pass2.MiddleboxVerdict != "none" {
			t.Fatalf("MiddleboxVerdict = %q, want none", out.Pass2.MiddleboxVerdict)
		}
		if out.Pass2.NegotiatedVersion != "" || out.Pass2.NegotiatedCipherSuite != "" ||
			out.Pass2.NegotiatedCurveID != "" || out.Pass2.CNSA2KEXProbeCurveID != "" ||
			out.Pass2.CNSA2KEXSupported || out.Pass2.AES256GCMSupported != nil ||
			out.Pass2.DowngradeDetected {
			t.Fatalf("expected ALL Pass2 negotiated fields zeroed on wire_limit_exceeded, got %+v", out.Pass2)
		}
		if g := p0TLSGrade(out); g.KEXGrade != grade.KEXClassicalDeprecated || g.MiddleboxStatus != "none" ||
			g.CNSA2Compliant || g.PQCReadiness == grade.ReadinessCNSA20 ||
			g.PQCReadiness == grade.ReadinessHybridFull || g.PQCReadiness == grade.ReadinessBlockedMB {
			t.Fatalf("grade.Evaluate = %+v, want KEXGrade=CLASSICAL_DEPRECATED + MiddleboxStatus=none + CNSA2Compliant=false", g)
		}
	})

	t.Run("secondary_cnsa2_flood_clears_negotiated_fields", func(t *testing.T) {
		backendAddr := p0TLSStartBackend(t, &tls.Config{
			Certificates:     []tls.Certificate{mlCert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		})
		host, portStr, _ := net.SplitHostPort(backendAddr)
		port, _ := strconv.Atoi(portStr)

		var calls atomic.Int32
		out := Probe(context.Background(), host, port, "localhost", Options{
			ProbePQC: true,
			RootCAs:  mlRoots,
			Timeout:  3 * time.Second,
			DialFn: func(ctx context.Context) (net.Conn, error) {
				switch calls.Add(1) {
				case 1, 2:
					return (&net.Dialer{}).DialContext(ctx, "tcp", backendAddr)
				default:
					return dialFloodErr(ctx)
				}
			},
		})

		if out.Pass1.Status != "ok" {
			t.Fatalf("Pass1.Status = %q, want ok", out.Pass1.Status)
		}
		if out.Pass2 == nil || out.Pass2.Status != "wire_limit_exceeded" || out.Pass2.MiddleboxVerdict != "none" {
			t.Fatalf("Pass2 = %+v, want wire_limit_exceeded + none", out.Pass2)
		}
		if out.Pass2.NegotiatedVersion != "" || out.Pass2.NegotiatedCipherSuite != "" ||
			out.Pass2.NegotiatedCurveID != "" || out.Pass2.CNSA2KEXProbeCurveID != "" ||
			out.Pass2.CNSA2KEXSupported || out.Pass2.AES256GCMSupported != nil ||
			out.Pass2.DowngradeDetected {
			t.Fatalf("expected ALL Pass2 negotiated fields zeroed on CNSA2 wire_limit_exceeded, got %+v", out.Pass2)
		}
	})

	t.Run("secondary_control_probe_flood_clears_negotiated_fields", func(t *testing.T) {
		backendAddr := p0TLSStartBackend(t, &tls.Config{
			Certificates:     []tls.Certificate{mlCert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		})
		host, portStr, _ := net.SplitHostPort(backendAddr)
		port, _ := strconv.Atoi(portStr)

		var calls atomic.Int32
		out := Probe(context.Background(), host, port, "localhost", Options{
			ProbePQC: true,
			RootCAs:  mlRoots,
			Timeout:  3 * time.Second,
			DialFn: func(ctx context.Context) (net.Conn, error) {
				switch calls.Add(1) {
				case 1, 2:
					// Call 1: classical OK; Call 2: X25519MLKEM768 OK.
					return (&net.Dialer{}).DialContext(ctx, "tcp", backendAddr)
				case 3, 4:
					// Secondary CNSA2 attempts (SecP384r1MLKEM1024, MLKEM1024) drop -> triggers runMiddleboxControl.
					return serveOneRecordThen(nil), nil
				default:
					// ControlProbe hits >1 MiB wire limit.
					return dialFloodErr(ctx)
				}
			},
		})

		if out.Pass1.Status != "ok" {
			t.Fatalf("Pass1.Status = %q, want ok", out.Pass1.Status)
		}
		if out.Pass2 == nil || out.Pass2.Status != "wire_limit_exceeded" || out.Pass2.MiddleboxVerdict != "none" {
			t.Fatalf("Pass2 = %+v, want wire_limit_exceeded + none", out.Pass2)
		}
		if out.Pass2.NegotiatedVersion != "" || out.Pass2.NegotiatedCipherSuite != "" ||
			out.Pass2.NegotiatedCurveID != "" || out.Pass2.CNSA2KEXProbeCurveID != "" ||
			out.Pass2.CNSA2KEXSupported || out.Pass2.AES256GCMSupported != nil ||
			out.Pass2.DowngradeDetected {
			t.Fatalf("expected ALL Pass2 negotiated fields zeroed on ControlProbe wire_limit_exceeded, got %+v", out.Pass2)
		}
	})
}

// --- R3-A-01: Pre-Write Dial Drops & connect_error Must Never Fabricate MTU/IPS Verdicts ---

func TestR3A01PreWriteDialFailAndConnectErrorNeverFabricateVerdict(t *testing.T) {
	cert := makeECDSACert(t)
	backendAddr := p0TLSStartBackend(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	host, portStr, _ := net.SplitHostPort(backendAddr)
	port, _ := strconv.Atoi(portStr)

	// (a) Reverse-order paddedRes fails pre-write during DialFn (dial_timeout or dial_reset)
	// while sanityRes succeeds -> must emit inconclusive & ReverseOrderVerified=false, NEVER
	// middlebox_mtu_intolerance / BLOCKED_MIDDLEBOX.
	preWriteCases := []struct {
		name       string
		dialErr    error
		wantStatus string
	}{
		{
			name:       "padded_dial_timeout_sanity_ok_inconclusive",
			dialErr:    context.DeadlineExceeded,
			wantStatus: "dial_timeout",
		},
		{
			name:       "padded_dial_reset_sanity_ok_inconclusive",
			dialErr:    syscall.ECONNRESET,
			wantStatus: "dial_reset",
		},
	}
	for _, tc := range preWriteCases {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			out := Probe(context.Background(), host, port, "", Options{
				ProbePQC:       true,
				Timeout:        2 * time.Second,
				VerifyCooldown: time.Millisecond,
				DialFn: func(dctx context.Context) (net.Conn, error) {
					switch calls.Add(1) {
					case 1:
						// Pass 1 classical TLS succeeds.
						return (&net.Dialer{}).DialContext(dctx, "tcp", backendAddr)
					case 2, 3:
						// Pass 2 & ControlProbe #1 EOF after reading ClientHello.
						return serveOneRecordThen(nil), nil
					case 4:
						// Reverse-order paddedRes fails pre-write before returning net.Conn.
						return nil, tc.dialErr
					case 5:
						// Reverse-order unpadded sanityRes succeeds.
						return (&net.Dialer{}).DialContext(dctx, "tcp", backendAddr)
					default:
						return nil, errors.New("unexpected extra dial")
					}
				},
			})

			if calls.Load() != 5 {
				t.Fatalf("calls = %d, want 5 (Pass1, Pass2, Ctrl1, Padded, Sanity)", calls.Load())
			}
			if out.Pass1.Status != "ok" {
				t.Fatalf("Pass1.Status = %q, want ok", out.Pass1.Status)
			}
			if out.Pass2 == nil || out.Pass2.ControlProbe == nil {
				t.Fatalf("expected Pass2 and ControlProbe populated, got %+v", out.Pass2)
			}
			if out.Pass2.ControlProbe.Status != tc.wantStatus {
				t.Fatalf("ControlProbe.Status = %q, want %q", out.Pass2.ControlProbe.Status, tc.wantStatus)
			}
			if !out.Pass2.ControlProbeFirst {
				t.Fatalf("expected ControlProbeFirst=true, got %+v", out.Pass2)
			}
			if out.Pass2.MiddleboxVerdict != "inconclusive" || out.Pass2.ReverseOrderVerified {
				t.Fatalf("got MiddleboxVerdict=%q ReverseOrderVerified=%v, want inconclusive & false",
					out.Pass2.MiddleboxVerdict, out.Pass2.ReverseOrderVerified)
			}
			g := p0TLSGrade(out)
			if g.PQCReadiness == grade.ReadinessBlockedMB || g.MiddleboxStatus != "inconclusive" {
				t.Fatalf("grade.Evaluate = %+v, must never classify pre-write dial drop as BLOCKED_MIDDLEBOX", g)
			}
		})
	}

	// (b) Pass 1 succeeds, Pass 2 EOFs mid-handshake, and subsequent dials fail with
	// ECONNREFUSED (connect_error) under BOTH ReverseOrderProbe: false and true -> must
	// emit inconclusive & ReverseOrderVerified=false without running reverse-order probes
	// or fabricating stateful_ips_rate_limit.
	for _, revProbe := range []bool{false, true} {
		name := "connect_error_after_pass2_eof_reverse_order_false"
		if revProbe {
			name = "connect_error_after_pass2_eof_reverse_order_true"
		}
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			out := Probe(context.Background(), host, port, "", Options{
				ProbePQC:          true,
				Timeout:           2 * time.Second,
				ReverseOrderProbe: revProbe,
				VerifyCooldown:    time.Millisecond,
				DialFn: func(dctx context.Context) (net.Conn, error) {
					switch calls.Add(1) {
					case 1:
						return (&net.Dialer{}).DialContext(dctx, "tcp", backendAddr)
					case 2:
						return serveOneRecordThen(nil), nil
					default:
						return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
					}
				},
			})

			if calls.Load() != 3 {
				t.Fatalf("calls = %d, want 3 (must not invoke runReverseOrderVerification on connect_error)", calls.Load())
			}
			if out.Pass1.Status != "ok" {
				t.Fatalf("Pass1.Status = %q, want ok", out.Pass1.Status)
			}
			if out.Pass2 == nil || out.Pass2.ControlProbe == nil {
				t.Fatalf("expected Pass2 and ControlProbe populated, got %+v", out.Pass2)
			}
			if out.Pass2.ControlProbe.Status != "connect_error" {
				t.Fatalf("ControlProbe.Status = %q, want connect_error", out.Pass2.ControlProbe.Status)
			}
			if out.Pass2.MiddleboxVerdict != "inconclusive" || out.Pass2.ReverseOrderVerified || out.Pass2.ControlProbeFirst {
				t.Fatalf("got Pass2=%+v, want MiddleboxVerdict=inconclusive, ReverseOrderVerified=false, ControlProbeFirst=false", out.Pass2)
			}
			g := p0TLSGrade(out)
			if g.MiddleboxStatus != "inconclusive" || g.PQCReadiness == grade.ReadinessBlockedMB {
				t.Fatalf("grade.Evaluate = %+v, want MiddleboxStatus=inconclusive and non-blocking readiness", g)
			}
		})
	}

	// (c) Direct connect_error inside runReverseOrderVerification Step 2 (paddedRes) and
	// Step 3 (sanityRes) must emit inconclusive & ReverseOrderVerified=false (never
	// stateful_ips_rate_limit).
	t.Run("reverse_order_padded_connect_error_inconclusive", func(t *testing.T) {
		var calls atomic.Int32
		out := Probe(context.Background(), host, port, "", Options{
			ProbePQC:       true,
			Timeout:        2 * time.Second,
			VerifyCooldown: time.Millisecond,
			DialFn: func(dctx context.Context) (net.Conn, error) {
				switch calls.Add(1) {
				case 1:
					return (&net.Dialer{}).DialContext(dctx, "tcp", backendAddr)
				case 2, 3:
					return serveOneRecordThen(nil), nil
				default:
					return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
				}
			},
		})
		if calls.Load() != 4 {
			t.Fatalf("calls = %d, want 4 (Step 3 sanity probe must not run after Step 2 connect_error)", calls.Load())
		}
		if out.Pass2 == nil || !out.Pass2.ControlProbeFirst ||
			out.Pass2.ControlProbe == nil || out.Pass2.ControlProbe.Status != "connect_error" ||
			out.Pass2.MiddleboxVerdict != "inconclusive" || out.Pass2.ReverseOrderVerified {
			t.Fatalf("got Pass2=%+v, want connect_error + inconclusive + ReverseOrderVerified=false", out.Pass2)
		}
	})

	t.Run("reverse_order_sanity_connect_error_inconclusive", func(t *testing.T) {
		var calls atomic.Int32
		out := Probe(context.Background(), host, port, "", Options{
			ProbePQC:       true,
			Timeout:        2 * time.Second,
			VerifyCooldown: time.Millisecond,
			DialFn: func(dctx context.Context) (net.Conn, error) {
				switch calls.Add(1) {
				case 1:
					return (&net.Dialer{}).DialContext(dctx, "tcp", backendAddr)
				case 2, 3, 4:
					return serveOneRecordThen(nil), nil
				default:
					return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
				}
			},
		})
		if calls.Load() != 5 {
			t.Fatalf("calls = %d, want 5", calls.Load())
		}
		if out.Pass2 == nil || !out.Pass2.ControlProbeFirst ||
			out.Pass2.MiddleboxVerdict != "inconclusive" || out.Pass2.ReverseOrderVerified {
			t.Fatalf("got Pass2=%+v, want inconclusive + ReverseOrderVerified=false (never stateful_ips_rate_limit)", out.Pass2)
		}
	})
}

// --- R4-A-01: Zero-Byte Write Deadline Expiry Must Never Fabricate Middlebox MTU Intolerance ---

type zeroByteWriteConn struct {
	waitCtx context.Context
	retErr  error
}

func (c *zeroByteWriteConn) Read([]byte) (int, error) { return 0, io.EOF }

func (c *zeroByteWriteConn) Write([]byte) (int, error) {
	if c.waitCtx != nil {
		<-c.waitCtx.Done()
	}
	return 0, c.retErr
}

func (c *zeroByteWriteConn) Close() error { return nil }
func (c *zeroByteWriteConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}
func (c *zeroByteWriteConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
}
func (c *zeroByteWriteConn) SetDeadline(time.Time) error      { return nil }
func (c *zeroByteWriteConn) SetReadDeadline(time.Time) error  { return nil }
func (c *zeroByteWriteConn) SetWriteDeadline(time.Time) error { return nil }

func TestR4A01ZeroByteWriteDeadlineNeverFabricatesMiddlebox(t *testing.T) {
	cert := makeECDSACert(t)
	roots := x509.NewCertPool()
	if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
		roots.AddCert(leaf)
	}
	backendAddr := p0TLSStartBackend(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	host, portStr, _ := net.SplitHostPort(backendAddr)
	port, _ := strconv.Atoi(portStr)

	deadlineCases := []struct {
		name     string
		writeErr error
	}{
		{
			name:     "zero_byte_write_context_deadline_exceeded",
			writeErr: context.DeadlineExceeded,
		},
		{
			name:     "zero_byte_write_net_err_closed_after_dctx_deadline",
			writeErr: net.ErrClosed,
		},
	}

	for _, tc := range deadlineCases {
		t.Run(tc.name, func(t *testing.T) {
			budget := wireguard.NewTargetBudget(context.Background(), 1000*time.Millisecond)
			defer budget.Cancel()
			budget.Start()

			var calls atomic.Int32
			out := Probe(context.Background(), host, port, "", Options{
				ProbePQC:       true,
				RootCAs:        roots,
				Timeout:        1500 * time.Millisecond,
				Budget:         budget,
				VerifyCooldown: time.Millisecond,
				DialFn: func(dctx context.Context) (net.Conn, error) {
					switch calls.Add(1) {
					case 1:
						// Pass 1 classical TLS succeeds.
						return (&net.Dialer{}).DialContext(dctx, "tcp", backendAddr)
					case 2, 3:
						// Pass 2 & ControlProbe #1 EOF post-write after reading ClientHello.
						return serveOneRecordThen(nil), nil
					case 4:
						// Step 2 (paddedRes): dial returns a conn whose Write blocks until
						// paddedCtx expires and writes 0 bytes on the wire.
						return &zeroByteWriteConn{waitCtx: dctx, retErr: tc.writeErr}, nil
					case 5:
						// Step 3 (sanityRes): unpadded classical probe succeeds (server_hello).
						return (&net.Dialer{}).DialContext(dctx, "tcp", backendAddr)
					default:
						return nil, errors.New("unexpected extra dial")
					}
				},
			})

			if calls.Load() != 5 {
				t.Fatalf("calls = %d, want 5 (Pass1, Pass2, Ctrl1, Padded, Sanity)", calls.Load())
			}
			if out.Pass1.Status != "ok" {
				t.Fatalf("Pass1.Status = %q, want ok", out.Pass1.Status)
			}
			if out.Pass2 == nil || out.Pass2.ControlProbe == nil {
				t.Fatalf("expected Pass2 and ControlProbe populated, got %+v", out.Pass2)
			}
			if out.Pass2.ControlProbe.Status != "dial_timeout" {
				t.Fatalf("ControlProbe.Status = %q, want dial_timeout", out.Pass2.ControlProbe.Status)
			}
			if !out.Pass2.ControlProbeFirst {
				t.Fatalf("expected ControlProbeFirst=true, got %+v", out.Pass2)
			}
			if out.Pass2.MiddleboxVerdict != "inconclusive" || out.Pass2.ReverseOrderVerified {
				t.Fatalf("got MiddleboxVerdict=%q ReverseOrderVerified=%v, want inconclusive & false",
					out.Pass2.MiddleboxVerdict, out.Pass2.ReverseOrderVerified)
			}
			g := p0TLSGrade(out)
			if g.PQCReadiness == grade.ReadinessBlockedMB || g.MiddleboxStatus != "inconclusive" {
				t.Fatalf("grade.Evaluate = %+v, must never classify 0-byte write deadline as BLOCKED_MIDDLEBOX", g)
			}
		})
	}

	t.Run("dial_net_err_closed_after_dctx_deadline_classifies_dial_timeout", func(t *testing.T) {
		budget := wireguard.NewTargetBudget(context.Background(), 1000*time.Millisecond)
		defer budget.Cancel()
		budget.Start()

		var calls atomic.Int32
		out := Probe(context.Background(), host, port, "", Options{
			ProbePQC:       true,
			RootCAs:        roots,
			Timeout:        1500 * time.Millisecond,
			Budget:         budget,
			VerifyCooldown: time.Millisecond,
			ClassifyDialErr: func(err error) (string, bool) {
				// Mimic starttls.ClassifyErr returning empty on network close/timeout.
				return "", false
			},
			DialFn: func(dctx context.Context) (net.Conn, error) {
				switch calls.Add(1) {
				case 1:
					return (&net.Dialer{}).DialContext(dctx, "tcp", backendAddr)
				case 2, 3:
					return serveOneRecordThen(nil), nil
				case 4:
					<-dctx.Done()
					return nil, net.ErrClosed
				case 5:
					return (&net.Dialer{}).DialContext(dctx, "tcp", backendAddr)
				default:
					return nil, errors.New("unexpected extra dial")
				}
			},
		})

		if calls.Load() != 5 {
			t.Fatalf("calls = %d, want 5", calls.Load())
		}
		if out.Pass2 == nil || out.Pass2.ControlProbe == nil {
			t.Fatalf("expected Pass2 and ControlProbe populated, got %+v", out.Pass2)
		}
		if out.Pass2.ControlProbe.Status != "dial_timeout" {
			t.Fatalf("ControlProbe.Status = %q, want dial_timeout", out.Pass2.ControlProbe.Status)
		}
		if out.Pass2.MiddleboxVerdict != "inconclusive" || out.Pass2.ReverseOrderVerified {
			t.Fatalf("got MiddleboxVerdict=%q ReverseOrderVerified=%v, want inconclusive & false",
				out.Pass2.MiddleboxVerdict, out.Pass2.ReverseOrderVerified)
		}
		g := p0TLSGrade(out)
		if g.PQCReadiness == grade.ReadinessBlockedMB || g.MiddleboxStatus != "inconclusive" {
			t.Fatalf("grade.Evaluate = %+v, must never classify dial deadline as BLOCKED_MIDDLEBOX", g)
		}
	})

	t.Run("zero_byte_write_eof_and_reset_never_post_write_drop", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			writeErr   error
			wantStatus string
			wantCalls  int32
		}{
			{
				name:       "zero_byte_write_reset",
				writeErr:   syscall.ECONNRESET,
				wantStatus: "dial_reset",
				wantCalls:  5,
			},
			{
				name:       "zero_byte_write_eof",
				writeErr:   io.EOF,
				wantStatus: "connect_error",
				wantCalls:  4,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var calls atomic.Int32
				out := Probe(context.Background(), host, port, "", Options{
					ProbePQC:       true,
					RootCAs:        roots,
					Timeout:        2 * time.Second,
					VerifyCooldown: time.Millisecond,
					DialFn: func(dctx context.Context) (net.Conn, error) {
						switch calls.Add(1) {
						case 1:
							return (&net.Dialer{}).DialContext(dctx, "tcp", backendAddr)
						case 2, 3:
							return serveOneRecordThen(nil), nil
						case 4:
							return &zeroByteWriteConn{retErr: tc.writeErr}, nil
						case 5:
							return (&net.Dialer{}).DialContext(dctx, "tcp", backendAddr)
						default:
							return nil, errors.New("unexpected extra dial")
						}
					},
				})

				if calls.Load() != tc.wantCalls {
					t.Fatalf("calls = %d, want %d", calls.Load(), tc.wantCalls)
				}
				if out.Pass2 == nil || out.Pass2.ControlProbe == nil {
					t.Fatalf("expected Pass2 and ControlProbe populated, got %+v", out.Pass2)
				}
				if out.Pass2.ControlProbe.Status != tc.wantStatus {
					t.Fatalf("ControlProbe.Status = %q, want %q", out.Pass2.ControlProbe.Status, tc.wantStatus)
				}
				if out.Pass2.MiddleboxVerdict != "inconclusive" || out.Pass2.ReverseOrderVerified {
					t.Fatalf("got MiddleboxVerdict=%q ReverseOrderVerified=%v, want inconclusive & false",
						out.Pass2.MiddleboxVerdict, out.Pass2.ReverseOrderVerified)
				}
				g := p0TLSGrade(out)
				if g.PQCReadiness == grade.ReadinessBlockedMB || g.MiddleboxStatus != "inconclusive" {
					t.Fatalf("grade.Evaluate = %+v, must never classify 0-byte write error as BLOCKED_MIDDLEBOX", g)
				}
			})
		}
	})

	t.Run("dial_parent_canceled_takes_precedence_over_classify_dial_err", func(t *testing.T) {
		pctx, cancel := context.WithCancel(context.Background())
		dctx, dcancel := context.WithTimeout(pctx, 2*time.Second)
		defer dcancel()

		errCustom := errors.New("starttls error during cancel")
		res := runControlProbeWithConfig(dctx, pctx, rawDialConfig{
			dialFn: func(context.Context) (net.Conn, error) {
				cancel()
				return nil, errCustom
			},
			classifyDialErr: func(err error) (string, bool) {
				if errors.Is(err, errCustom) {
					return "starttls_protocol_error", true
				}
				return "", false
			},
		}, "", minControlHelloSize)
		if res.Status != "canceled" {
			t.Fatalf("Status = %q, want canceled", res.Status)
		}
	})
}
