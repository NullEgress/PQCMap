package main

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/NullEgress/PQCMap/internal/safefile"
)

const (
	maxConcurrentConns  = 64
	maxTLSRecordLen     = 18432
	maxKeyPairFileBytes = 1 << 20
)

func main() {
	mode := flag.String("mode", "cnsa2", "Mode: cnsa2|hybrid-partial|legacy|mtu-mb|dpi-mb")
	listen := flag.String("listen", ":443", "Listen address")
	certFile := flag.String("cert", "", "PEM certificate chain path")
	keyFile := flag.String("key", "", "PEM private key path")
	upstream := flag.String("upstream", "", "Upstream target for middlebox proxy modes")
	mtuLimit := flag.Int("mtu-limit", 1200, "Record byte cutoff for mtu-mb mode")
	flag.Parse()

	switch *mode {
	case "cnsa2", "hybrid-partial", "legacy":
		runTLSServer(*mode, *listen, *certFile, *keyFile)
	case "mtu-mb", "dpi-mb":
		runMiddlebox(*mode, *listen, *upstream, *mtuLimit)
	default:
		fatalf("unknown mode %q", *mode)
	}
}

func readRegularFileBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := safefile.OpenRegularReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds %d-byte limit", path, maxBytes)
	}
	return data, nil
}

func loadX509KeyPairSafe(certPath, keyPath string) (tls.Certificate, error) {
	certPEM, err := readRegularFileBounded(certPath, maxKeyPairFileBytes)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read cert %q: %w", certPath, err)
	}
	keyPEM, err := readRegularFileBounded(keyPath, maxKeyPairFileBytes)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read key %q: %w", keyPath, err)
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

func runTLSServer(mode, listen, certFile, keyFile string) {
	cert, err := loadX509KeyPairSafe(certFile, keyFile)
	if err != nil {
		fatalf("load cert/key: %v", err)
	}
	var cfg *tls.Config
	switch mode {
	case "cnsa2":
		// Go 1.27 crypto/tls ignores tls.Config.CipherSuites for TLS 1.3 and prefers
		// TLS_AES_128_GCM_SHA256 on AES-NI hardware when the client offers it (supporting
		// TLS_AES_256_GCM_SHA384 when offered exclusively). Strict TLS_AES_256_GCM_SHA384
		// server enforcement is provided by OpenSSL (Dockerfile.openssl-cnsa2).
		cfg = &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.X25519},
			NextProtos:       []string{"h2", "http/1.1"},
		}
	case "hybrid-partial":
		cfg = &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
			NextProtos:       []string{"h2", "http/1.1"},
		}
	case "legacy":
		cfg = &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS12,
			MaxVersion:       tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519},
			CipherSuites:     []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
		}
	}

	ln, err := tls.Listen("tcp", listen, cfg)
	if err != nil {
		fatalf("tls listen %s: %v", listen, err)
	}
	fmt.Printf("labserver[%s] listening on %s\n", mode, listen)
	sem := make(chan struct{}, maxConcurrentConns)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		go func(c net.Conn) {
			defer func() {
				<-sem
				_ = c.Close()
			}()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			if err := c.(*tls.Conn).Handshake(); err == nil {
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}
		}(conn)
	}
}

func runMiddlebox(mode, listen, upstream string, mtuLimit int) {
	if upstream == "" {
		fatalf("--upstream is required for %s mode", mode)
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		fatalf("tcp listen %s: %v", listen, err)
	}
	fmt.Printf("labserver[%s] proxying %s -> %s (mtuLimit=%d)\n", mode, listen, upstream, mtuLimit)
	sem := make(chan struct{}, maxConcurrentConns)
	for {
		client, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = client.Close()
			continue
		}
		go func(c net.Conn) {
			defer func() {
				<-sem
				_ = c.Close()
			}()
			handleMiddleboxConn(mode, c, upstream, mtuLimit)
		}(client)
	}
}

func handleMiddleboxConn(mode string, c net.Conn, upstream string, mtuLimit int) {
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	var hdr [5]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen < 1 || recLen > maxTLSRecordLen {
		return
	}
	if mode == "mtu-mb" && recLen > mtuLimit {
		// Drain the buffered oversized record so close does not synthesize a TCP RST,
		// then block on reads until client EOF or deadline (true blackhole).
		_, _ = io.CopyN(io.Discard, c, int64(recLen))
		var sink [256]byte
		for {
			if _, err := c.Read(sink[:]); err != nil {
				return
			}
		}
	}
	body := make([]byte, recLen)
	if _, err := io.ReadFull(c, body); err != nil {
		return
	}
	if mode == "dpi-mb" && clientHelloHasPQCGroup(body) {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		return
	}
	up, err := net.DialTimeout("tcp", upstream, 5*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	_ = up.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := up.Write(hdr[:]); err != nil {
		return
	}
	if _, err := up.Write(body); err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, c)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		} else {
			_ = up.Close()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(c, up)
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		} else {
			_ = c.Close()
		}
	}()
	wg.Wait()
}

// clientHelloHasPQCGroup parses past the TLS handshake header, random, session ID, cipher suites,
// and compression methods to inspect supported_groups (0x000a) and key_share (0x0033) only.
func clientHelloHasPQCGroup(body []byte) bool {
	if len(body) < 38 || body[0] != 0x01 {
		return false
	}
	pos := 4 + 2 + 32 // hs header + legacy_version + random
	if pos+1 > len(body) {
		return false
	}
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
	end := min(pos+extTotal, len(body))
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			return false
		}
		extData := body[pos : pos+extLen]
		pos += extLen
		if extType == 0x000a && len(extData) >= 2 {
			listLen := int(binary.BigEndian.Uint16(extData[0:2]))
			for i := 2; i+1 < min(2+listLen, len(extData)); i += 2 {
				grp := binary.BigEndian.Uint16(extData[i : i+2])
				if isPQCGroupCodepoint(grp) {
					return true
				}
			}
		} else if extType == 0x0033 && len(extData) >= 2 {
			listLen := int(binary.BigEndian.Uint16(extData[0:2]))
			p := 2
			lim := min(2+listLen, len(extData))
			for p+4 <= lim {
				grp := binary.BigEndian.Uint16(extData[p : p+2])
				kLen := int(binary.BigEndian.Uint16(extData[p+2 : p+4]))
				if isPQCGroupCodepoint(grp) {
					return true
				}
				p += 4 + kLen
			}
		}
	}
	return false
}

func isPQCGroupCodepoint(grp uint16) bool {
	switch grp {
	case 0x0200, 0x0201, 0x0202, // MLKEM512, MLKEM768, MLKEM1024
		0x11eb, 0x11ec, 0x11ed: // SecP256r1MLKEM768, X25519MLKEM768, SecP384r1MLKEM1024
		return true
	default:
		return false
	}
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "labserver error: "+format+"\n", args...)
	os.Exit(1)
}
