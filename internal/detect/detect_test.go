package detect

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NullEgress/PQCMap/internal/schema"
	"github.com/NullEgress/PQCMap/internal/wireguard"
)

func TestDetectExplicitScheme(t *testing.T) {
	dialer := &net.Dialer{}
	for _, proto := range []string{
		ProtocolTLS, ProtocolSSH, ProtocolQUIC,
		ProtocolSMTP, ProtocolIMAP, ProtocolLDAP, ProtocolPostgres,
	} {
		res := Detect(context.Background(), dialer, "127.0.0.1", 443, proto, 200*time.Millisecond)
		if res.Protocol != proto || res.DetectedBy != "explicit_scheme" {
			t.Fatalf("expected explicit %s, got %+v", proto, res)
		}
	}
	if ProtocolTLS != schema.ProtocolTLS || ProtocolSSH != schema.ProtocolSSH ||
		ProtocolQUIC != schema.ProtocolQUIC || ProtocolSMTP != schema.ProtocolSMTP ||
		ProtocolIMAP != schema.ProtocolIMAP || ProtocolLDAP != schema.ProtocolLDAP ||
		ProtocolPostgres != schema.ProtocolPostgres {
		t.Fatal("protocol constants drifted from internal/schema")
	}
}

func TestInferProtocolByPort(t *testing.T) {
	cases := []struct {
		port int
		want string
	}{
		{25, ProtocolSMTP},
		{587, ProtocolSMTP},
		{143, ProtocolIMAP},
		{389, ProtocolLDAP},
		{5432, ProtocolPostgres},
		{22, ProtocolSSH},
		{443, ProtocolTLS},
		{8443, ProtocolTLS},
		{993, ProtocolTLS},
	}
	for _, tc := range cases {
		if got := InferProtocolByPort(tc.port); got != tc.want {
			t.Fatalf("InferProtocolByPort(%d) = %q, want %q", tc.port, got, tc.want)
		}
	}
	res := Detect(context.Background(), &net.Dialer{}, "127.0.0.1", 587, "", 200*time.Millisecond)
	if res.Protocol != ProtocolSMTP || res.DetectedBy != "default_port" {
		t.Fatalf("expected port 587 inferred as smtp, got %+v", res)
	}
}

func TestPeekSSHBannerAndNonSSHPort(t *testing.T) {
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
			_, _ = c.Write([]byte("SSH-2.0-OpenSSH_10.0\r\n"))
			_ = c.Close()
		}
	}()

	ok, ip, perr := PeekSSHBanner(context.Background(), &net.Dialer{}, ln.Addr().String(), time.Second)
	if !ok || ip == "" || perr != nil {
		t.Fatalf("expected SSH banner detected, got ok=%v ip=%q err=%v", ok, ip, perr)
	}

	_, pStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(pStr)
	res := Detect(context.Background(), &net.Dialer{}, "127.0.0.1", p, "", time.Second)
	if res.Protocol != ProtocolTLS || res.DetectedBy != "default_tls" {
		t.Fatalf("expected default_tls on non-22/2222 port, got %+v", res)
	}
}

func TestPeekSSHBannerRejectsNonSSHAndTimeout(t *testing.T) {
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
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			_ = c.Close()
		}
	}()

	if ok, _, _ := PeekSSHBanner(context.Background(), &net.Dialer{}, ln.Addr().String(), time.Second); ok {
		t.Fatal("expected HTTP banner rejected as non-SSH")
	}

	if !IsDefaultSSHPort(22) || !IsDefaultSSHPort(2222) || IsDefaultSSHPort(443) {
		t.Fatal("unexpected IsDefaultSSHPort classification")
	}
}

func TestPeekSSHBannerPropagatesWireLimitErr(t *testing.T) {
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
				// Send 25 legal pre-banner lines of 200 bytes each (5000 B > 4096 B BoundedConn cap
				// while staying under MaxBannerLines=32 and MaxPreBannerSize=8192).
				line := strings.Repeat("X", 198) + "\r\n"
				for range 25 {
					if _, werr := conn.Write([]byte(line)); werr != nil {
						return
					}
				}
			}(c)
		}
	}()

	ok, ip, perr := PeekSSHBanner(context.Background(), &net.Dialer{}, ln.Addr().String(), time.Second)
	if ok {
		t.Fatal("expected wire-limited pre-banner flood to return ok=false")
	}
	if ip == "" {
		t.Fatal("expected resolved IP captured before read limit trip")
	}
	if !wireguard.IsWireLimitErr(perr) {
		t.Fatalf("expected wireguard.IsWireLimitErr(perr)==true, got %v", perr)
	}
}
