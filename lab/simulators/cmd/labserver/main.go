package main

import (
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NullEgress/PQCMap/internal/safefile"
	"github.com/NullEgress/PQCMap/internal/tlswire"
	"github.com/NullEgress/PQCMap/internal/wireguard"
)

const (
	maxConcurrentConns           = 64
	maxKeyPairFileBytes          = 1 << 20
	minMTULimit                  = 64
	maxMTULimit                  = tlswire.MaxTLSPlaintextRecordLen
	maxMiddleboxClientHelloBytes = 65536
	maxMiddleboxConnBytes        = 256 * 1024
	maxBlackholeDrainBytes       = 64 * 1024
	defaultConnTimeout           = 10 * time.Second
	defaultUpstreamDialTimeout   = 5 * time.Second
	acceptErrorBackoff           = 10 * time.Millisecond
)

func main() {
	mode := flag.String("mode", "cnsa2", "Mode: cnsa2|hybrid-partial|legacy|mtu-mb|dpi-mb|ips-mb|starttls-smtp-hybrid|starttls-smtp-legacy|starttls-imap|starttls-ldap|starttls-postgres|quic-pqc|quic-classical|quic-udp-mb")
	listen := flag.String("listen", ":443", "Listen address")
	certFile := flag.String("cert", "", "PEM certificate chain path")
	keyFile := flag.String("key", "", "PEM private key path")
	upstream := flag.String("upstream", "", "Upstream target for middlebox proxy modes")
	mtuLimit := flag.Int("mtu-limit", 1200, "Record/ClientHello byte cutoff for mtu-mb mode (64..16384)")
	ipsWindow := flag.Duration("ips-window", defaultIPSWindow, "Per-IP rate-limit window for ips-mb mode (50ms..10s)")
	flag.Parse()

	switch *mode {
	case "cnsa2", "hybrid-partial", "legacy":
		runTLSServer(*mode, *listen, *certFile, *keyFile)
	case "mtu-mb", "dpi-mb":
		runMiddlebox(*mode, *listen, *upstream, *mtuLimit)
	case "ips-mb":
		runIPSMiddlebox(*listen, *upstream, *ipsWindow)
	case "starttls-smtp-hybrid", "starttls-smtp-legacy", "starttls-imap", "starttls-ldap", "starttls-postgres":
		runSTARTTLSServer(*mode, *listen, *certFile, *keyFile)
	case "quic-pqc", "quic-classical", "quic-udp-mb":
		runQUICServer(*mode, *listen, *certFile, *keyFile)
	default:
		fatalf("unknown mode %q", *mode)
	}
}

func loadX509KeyPairSafe(certPath, keyPath string) (tls.Certificate, error) {
	certPEM, err := safefile.ReadRegularFileBounded(certPath, maxKeyPairFileBytes)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read cert %q: %w", certPath, err)
	}
	defer clear(certPEM)

	keyPEM, err := safefile.ReadRegularFileBounded(keyPath, maxKeyPairFileBytes)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read key %q: %w", keyPath, err)
	}
	defer clear(keyPEM)

	return tls.X509KeyPair(certPEM, keyPEM)
}

func buildTLSServerConfig(mode string, cert tls.Certificate) (*tls.Config, error) {
	switch mode {
	case "cnsa2":
		// Go 1.27 crypto/tls ignores tls.Config.CipherSuites for TLS 1.3 and prefers
		// TLS_AES_128_GCM_SHA256 on AES-NI hardware when the client offers it (supporting
		// TLS_AES_256_GCM_SHA384 when offered exclusively). Strict TLS_AES_256_GCM_SHA384
		// server enforcement is provided by OpenSSL (Dockerfile.openssl-cnsa2).
		return &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.X25519},
			NextProtos:       []string{"h2", "http/1.1"},
		}, nil
	case "hybrid-partial":
		return &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
			NextProtos:       []string{"h2", "http/1.1"},
		}, nil
	case "legacy":
		return &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS12,
			MaxVersion:       tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519},
			CipherSuites:     []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
		}, nil
	default:
		return nil, fmt.Errorf("unknown TLS server mode %q", mode)
	}
}

func newTLSServerListener(mode, listen, certFile, keyFile string) (net.Listener, error) {
	if strings.TrimSpace(listen) == "" {
		return nil, errors.New("--listen is required")
	}
	cert, err := loadX509KeyPairSafe(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load cert/key: %w", err)
	}
	cfg, err := buildTLSServerConfig(mode, cert)
	if err != nil {
		return nil, err
	}
	ln, err := tls.Listen("tcp", listen, cfg)
	if err != nil {
		return nil, fmt.Errorf("tls listen %s: %w", listen, err)
	}
	return ln, nil
}

func serveTLSListener(ln net.Listener, connTimeout time.Duration) error {
	if ln == nil {
		return errors.New("nil TLS listener")
	}
	if connTimeout <= 0 {
		connTimeout = defaultConnTimeout
	}
	sem := make(chan struct{}, maxConcurrentConns)
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			waitTransientAcceptBackoff(acceptErrorBackoff)
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer func() {
				<-sem
				_ = c.Close()
				wg.Done()
			}()
			_ = c.SetDeadline(time.Now().Add(connTimeout))
			tc, ok := c.(*tls.Conn)
			if !ok {
				return
			}
			if err := tc.Handshake(); err == nil {
				_, _ = io.WriteString(tc, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}
		}(conn)
	}
}

func runTLSServer(mode, listen, certFile, keyFile string) {
	ln, err := newTLSServerListener(mode, listen, certFile, keyFile)
	if err != nil {
		fatalf("%v", err)
	}
	fmt.Printf("labserver[%s] listening on %s\n", mode, ln.Addr().String())
	if err := serveTLSListener(ln, defaultConnTimeout); err != nil {
		fatalf("serve tls %s: %v", mode, err)
	}
}

func validateMTULimit(mtuLimit int) error {
	if mtuLimit < minMTULimit || mtuLimit > maxMTULimit {
		return fmt.Errorf("--mtu-limit must be between %d and %d bytes (got %d)", minMTULimit, maxMTULimit, mtuLimit)
	}
	return nil
}

func parseHostPortChecked(raw, flagName string, allowZeroPort bool) (string, int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", 0, fmt.Errorf("%s is required", flagName)
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", 0, fmt.Errorf("invalid %s %q: %w", flagName, raw, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		p, lerr := net.LookupPort("tcp", portStr)
		if lerr != nil {
			return "", 0, fmt.Errorf("invalid port %q in %s %q", portStr, flagName, raw)
		}
		port = p
	}
	minPort := 1
	if allowZeroPort {
		minPort = 0
	}
	if port < minPort || port > 65535 {
		return "", 0, fmt.Errorf("port %d out of range in %s %q", port, flagName, raw)
	}
	return strings.TrimSpace(host), port, nil
}

func stripIPv6Zone(host string) string {
	if idx := strings.IndexByte(host, '%'); idx >= 0 {
		return host[:idx]
	}
	return host
}

func canonicalHostKey(host string) string {
	h := strings.TrimSpace(host)
	if addr, err := netip.ParseAddr(stripIPv6Zone(h)); err == nil {
		return addr.Unmap().String()
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

func isLocalOrUnspecifiedHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(stripIPv6Zone(h)); err == nil {
		unmapped := addr.Unmap()
		return unmapped.IsLoopback() || unmapped.IsUnspecified()
	}
	return false
}

func checkNoMiddleboxSelfLoop(listenHost string, listenPort int, upstreamHost string, upstreamPort int) error {
	if listenPort == 0 || listenPort != upstreamPort {
		return nil
	}
	if canonicalHostKey(listenHost) == canonicalHostKey(upstreamHost) {
		return fmt.Errorf("self-looping middlebox target: --listen and --upstream resolve to same host:port (%s:%d)", listenHost, listenPort)
	}
	if isLocalOrUnspecifiedHost(listenHost) && isLocalOrUnspecifiedHost(upstreamHost) {
		return fmt.Errorf("self-looping middlebox target: local/wildcard --listen (%s:%d) loops into local --upstream (%s:%d)", listenHost, listenPort, upstreamHost, upstreamPort)
	}
	return nil
}

func validateMiddleboxConfig(mode, listen, upstream string, mtuLimit int) error {
	switch mode {
	case "mtu-mb", "dpi-mb":
		if err := validateMTULimit(mtuLimit); err != nil {
			return err
		}
	case "ips-mb":
	default:
		return fmt.Errorf("unknown middlebox mode %q", mode)
	}
	lHost, lPort, err := parseHostPortChecked(listen, "--listen", true)
	if err != nil {
		return err
	}
	uHost, uPort, err := parseHostPortChecked(upstream, "--upstream", false)
	if err != nil {
		return err
	}
	if strings.TrimSpace(listen) == strings.TrimSpace(upstream) {
		return fmt.Errorf("self-looping middlebox target: --listen %q equals --upstream %q", listen, upstream)
	}
	return checkNoMiddleboxSelfLoop(lHost, lPort, uHost, uPort)
}

func startMiddleboxListener(mode, listen, upstream string, mtuLimit int) (net.Listener, error) {
	if err := validateMiddleboxConfig(mode, listen, upstream, mtuLimit); err != nil {
		return nil, err
	}
	lHost, _, err := parseHostPortChecked(listen, "--listen", true)
	if err != nil {
		return nil, err
	}
	uHost, uPort, err := parseHostPortChecked(upstream, "--upstream", false)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, fmt.Errorf("tcp listen %s: %w", listen, err)
	}
	boundHost, boundPort, berr := parseHostPortChecked(ln.Addr().String(), "bound listener", false)
	if berr == nil {
		if err := checkNoMiddleboxSelfLoop(boundHost, boundPort, uHost, uPort); err != nil {
			_ = ln.Close()
			return nil, err
		}
		if err := checkNoMiddleboxSelfLoop(lHost, boundPort, uHost, uPort); err != nil {
			_ = ln.Close()
			return nil, err
		}
	}
	return ln, nil
}

func serveMiddleboxListener(
	ln net.Listener,
	mode string,
	upstream string,
	mtuLimit int,
	connTimeout time.Duration,
	dialTimeout time.Duration,
) error {
	if ln == nil {
		return errors.New("nil middlebox listener")
	}
	if err := validateMTULimit(mtuLimit); err != nil {
		return err
	}
	if connTimeout <= 0 {
		connTimeout = defaultConnTimeout
	}
	if dialTimeout <= 0 {
		dialTimeout = defaultUpstreamDialTimeout
	}

	sem := make(chan struct{}, maxConcurrentConns)
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		client, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			waitTransientAcceptBackoff(acceptErrorBackoff)
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = client.Close()
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer func() {
				<-sem
				_ = c.Close()
				wg.Done()
			}()
			handleMiddleboxConnWithTimeout(mode, c, upstream, mtuLimit, connTimeout, dialTimeout)
		}(client)
	}
}

func runMiddlebox(mode, listen, upstream string, mtuLimit int) {
	ln, err := startMiddleboxListener(mode, listen, upstream, mtuLimit)
	if err != nil {
		fatalf("%v", err)
	}
	fmt.Printf("labserver[%s] proxying %s -> %s (mtuLimit=%d)\n", mode, ln.Addr().String(), upstream, mtuLimit)
	if err := serveMiddleboxListener(ln, mode, upstream, mtuLimit, defaultConnTimeout, defaultUpstreamDialTimeout); err != nil {
		fatalf("serve middlebox %s: %v", mode, err)
	}
}

func handleMiddleboxConn(mode string, c net.Conn, upstream string, mtuLimit int) {
	handleMiddleboxConnWithTimeout(mode, c, upstream, mtuLimit, defaultConnTimeout, defaultUpstreamDialTimeout)
}

func handleMiddleboxConnWithTimeout(
	mode string,
	c net.Conn,
	upstream string,
	mtuLimit int,
	connTimeout time.Duration,
	dialTimeout time.Duration,
) {
	if c == nil || validateMTULimit(mtuLimit) != nil {
		return
	}
	if connTimeout <= 0 {
		connTimeout = defaultConnTimeout
	}
	if dialTimeout <= 0 {
		dialTimeout = defaultUpstreamDialTimeout
	}
	_ = c.SetDeadline(time.Now().Add(connTimeout))

	bcClient := wireguard.NewBoundedConn(c, maxMiddleboxConnBytes, maxMiddleboxConnBytes)

	rawRecords, clientHello, firstRecordLen, err := tlswire.ReadClientHelloRecords(bcClient, maxMiddleboxClientHelloBytes)
	if err != nil || !tlswire.IsValidClientHello(clientHello) {
		return
	}

	if mode == "mtu-mb" && (firstRecordLen > mtuLimit || len(clientHello) > mtuLimit) {
		// Drain at most maxBlackholeDrainBytes (consuming any trailing TLS 1.3 compatibility
		// CCS bytes so close after client timeout does not synthesize a TCP RST), blocking
		// silently until client EOF, connection deadline, or flood drain cap.
		_, _ = io.Copy(io.Discard, io.LimitReader(bcClient, maxBlackholeDrainBytes))
		return
	}

	if mode == "dpi-mb" && tlswire.ClientHelloHasPQCGroup(clientHello) {
		setTCPNoLinger(bcClient)
		return
	}

	relayMiddleboxUpstream(bcClient, rawRecords, upstream, connTimeout, dialTimeout)
}

func relayMiddleboxUpstream(
	bcClient *wireguard.BoundedConn,
	rawRecords []byte,
	upstream string,
	connTimeout time.Duration,
	dialTimeout time.Duration,
) {
	up, err := net.DialTimeout("tcp", upstream, dialTimeout)
	if err != nil {
		return
	}
	defer up.Close()
	_ = up.SetDeadline(time.Now().Add(connTimeout))

	bcUp := wireguard.NewBoundedConn(up, maxMiddleboxConnBytes, maxMiddleboxConnBytes)
	if _, err := bcUp.Write(rawRecords); err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if _, err := io.Copy(bcUp, bcClient); err != nil {
			_ = bcUp.Close()
			_ = bcClient.Close()
			return
		}
		closeWriteOrConn(bcUp)
	}()
	go func() {
		defer wg.Done()
		if _, err := io.Copy(bcClient, bcUp); err != nil {
			_ = bcClient.Close()
			_ = bcUp.Close()
			return
		}
		closeWriteOrConn(bcClient)
	}()
	wg.Wait()
}

func unwrapTCPConn(c net.Conn) (*net.TCPConn, bool) {
	for c != nil {
		if tc, ok := c.(*net.TCPConn); ok {
			return tc, true
		}
		u, ok := c.(interface{ Unwrap() net.Conn })
		if !ok {
			return nil, false
		}
		c = u.Unwrap()
	}
	return nil, false
}

func setTCPNoLinger(c net.Conn) {
	if tc, ok := unwrapTCPConn(c); ok {
		_ = tc.SetLinger(0)
	}
}

func closeWriteOrConn(c net.Conn) {
	if tc, ok := unwrapTCPConn(c); ok {
		_ = tc.CloseWrite()
		return
	}
	if c != nil {
		_ = c.Close()
	}
}

func waitTransientAcceptBackoff(d time.Duration) {
	timer := time.NewTimer(d)
	<-timer.C
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "labserver error: "+format+"\n", args...)
	os.Exit(1)
}
