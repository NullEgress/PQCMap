package detect

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestDetectExplicitScheme(t *testing.T) {
	dialer := &net.Dialer{}
	resTLS := Detect(context.Background(), dialer, "127.0.0.1", 22, "tls", 200*time.Millisecond)
	if resTLS.Protocol != ProtocolTLS || resTLS.DetectedBy != "explicit_scheme" {
		t.Fatalf("expected explicit tls, got %+v", resTLS)
	}
	resSSH := Detect(context.Background(), dialer, "127.0.0.1", 443, "ssh", 200*time.Millisecond)
	if resSSH.Protocol != ProtocolSSH || resSSH.DetectedBy != "explicit_scheme" {
		t.Fatalf("expected explicit ssh, got %+v", resSSH)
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

	ok, ip := PeekSSHBanner(context.Background(), &net.Dialer{}, ln.Addr().String(), time.Second)
	if !ok || ip == "" {
		t.Fatalf("expected SSH banner detected, got ok=%v ip=%q", ok, ip)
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

	if ok, _ := PeekSSHBanner(context.Background(), &net.Dialer{}, ln.Addr().String(), time.Second); ok {
		t.Fatal("expected HTTP banner rejected as non-SSH")
	}

	if !IsDefaultSSHPort(22) || !IsDefaultSSHPort(2222) || IsDefaultSSHPort(443) {
		t.Fatal("unexpected IsDefaultSSHPort classification")
	}
}
