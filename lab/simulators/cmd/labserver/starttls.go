package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/NullEgress/PQCMap/internal/starttls"
	"github.com/NullEgress/PQCMap/internal/wireguard"
)

const (
	maxSTARTTLSLineBytes        = 4096
	maxSTARTTLSPreTLSReadBytes  = 16 * 1024
	maxSTARTTLSPreTLSWriteBytes = 16 * 1024
	maxSTARTTLSTLSBytes         = 256 * 1024
	maxIMAPTagLen               = 64
)

func buildSTARTTLSTLSConfig(mode string, cert tls.Certificate) (*tls.Config, error) {
	switch mode {
	case "starttls-smtp-hybrid", "starttls-imap", "starttls-postgres":
		return &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		}, nil
	case "starttls-smtp-legacy", "starttls-ldap":
		return buildTLSServerConfig("legacy", cert)
	default:
		return nil, fmt.Errorf("unknown STARTTLS server mode %q", mode)
	}
}

func newSTARTTLSListener(mode, listen, certFile, keyFile string) (net.Listener, *tls.Config, error) {
	if strings.TrimSpace(listen) == "" {
		return nil, nil, errors.New("--listen is required")
	}
	cert, err := loadX509KeyPairSafe(certFile, keyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("load cert/key: %w", err)
	}
	tlsCfg, err := buildSTARTTLSTLSConfig(mode, cert)
	if err != nil {
		return nil, nil, err
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, nil, fmt.Errorf("tcp listen %s: %w", listen, err)
	}
	return ln, tlsCfg, nil
}

func serveSTARTTLSListener(ln net.Listener, mode string, tlsCfg *tls.Config, connTimeout time.Duration) error {
	if ln == nil {
		return errors.New("nil STARTTLS listener")
	}
	if tlsCfg == nil {
		return errors.New("nil STARTTLS tls.Config")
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
			handleSTARTTLSConn(mode, c, tlsCfg, connTimeout)
		}(conn)
	}
}

func handleSTARTTLSConn(mode string, c net.Conn, tlsCfg *tls.Config, connTimeout time.Duration) {
	if c == nil || tlsCfg == nil {
		return
	}
	if connTimeout <= 0 {
		connTimeout = defaultConnTimeout
	}
	_ = c.SetDeadline(time.Now().Add(connTimeout))

	bcPre := wireguard.NewBoundedConn(c, maxSTARTTLSPreTLSReadBytes, maxSTARTTLSPreTLSWriteBytes)
	if err := negotiateSTARTTLSServer(mode, bcPre); err != nil {
		return
	}

	bcTLS := wireguard.NewBoundedConn(c, maxSTARTTLSTLSBytes, maxSTARTTLSTLSBytes)
	tc := tls.Server(bcTLS, tlsCfg)
	if err := tc.Handshake(); err == nil {
		_ = tc.Close()
	}
}

func negotiateSTARTTLSServer(mode string, bc *wireguard.BoundedConn) error {
	switch mode {
	case "starttls-smtp-hybrid", "starttls-smtp-legacy":
		return negotiateSMTPServer(bc)
	case "starttls-imap":
		return negotiateIMAPServer(bc)
	case "starttls-ldap":
		return negotiateLDAPServer(bc)
	case "starttls-postgres":
		return negotiatePostgresServer(bc)
	default:
		return fmt.Errorf("unknown STARTTLS mode %q", mode)
	}
}

func negotiateSMTPServer(bc *wireguard.BoundedConn) error {
	if err := writeAllBytes(bc, []byte("220 starttls-smtp ESMTP pqcmap-lab\r\n")); err != nil {
		return err
	}

	br := bufio.NewReaderSize(bc, maxSTARTTLSLineBytes+64)
	ehlo, err := starttls.ReadStrictCRLFLine(br, maxSTARTTLSLineBytes)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(strings.ToUpper(ehlo), "EHLO ") || strings.TrimSpace(ehlo[5:]) == "" {
		return errors.New("smtp: expected EHLO command")
	}
	if br.Buffered() != 0 {
		return fmt.Errorf("smtp: pipelined trailing bytes (%d) after EHLO", br.Buffered())
	}

	if err := writeAllBytes(bc, []byte("250-starttls-smtp\r\n250 STARTTLS\r\n")); err != nil {
		return err
	}

	cmd, err := starttls.ReadStrictCRLFLine(br, maxSTARTTLSLineBytes)
	if err != nil {
		return err
	}
	if !strings.EqualFold(cmd, "STARTTLS") {
		return errors.New("smtp: expected STARTTLS command")
	}
	// CVE-2011-0411: fail closed on any pipelined plaintext bytes buffered after STARTTLS.
	if br.Buffered() != 0 {
		return fmt.Errorf("smtp: pipelined trailing bytes (%d) after STARTTLS", br.Buffered())
	}

	return writeAllBytes(bc, []byte("220 Ready to start TLS\r\n"))
}

func negotiateIMAPServer(bc *wireguard.BoundedConn) error {
	if err := writeAllBytes(bc, []byte("* OK pqcmap-lab IMAP4rev1 ready\r\n")); err != nil {
		return err
	}

	br := bufio.NewReaderSize(bc, maxSTARTTLSLineBytes+64)
	line, err := starttls.ReadStrictCRLFLine(br, maxSTARTTLSLineBytes)
	if err != nil {
		return err
	}
	tag, cmd, ok := strings.Cut(line, " ")
	if !ok || !isValidIMAPTag(tag) || !strings.EqualFold(cmd, "STARTTLS") {
		return errors.New("imap: expected valid '<tag> STARTTLS' command")
	}
	// CVE-2011-0411: fail closed on any pipelined plaintext bytes buffered after STARTTLS.
	if br.Buffered() != 0 {
		return fmt.Errorf("imap: pipelined trailing bytes (%d) after STARTTLS", br.Buffered())
	}

	return writeAllBytes(bc, []byte(tag+" OK Begin TLS negotiation\r\n"))
}

func isValidIMAPTag(tag string) bool {
	if len(tag) == 0 || len(tag) > maxIMAPTagLen {
		return false
	}
	for i := range len(tag) {
		b := tag[i]
		if b <= 0x20 || b >= 0x7f {
			return false
		}
		switch b {
		case '(', ')', '{', '%', '*', '"', '\\', ']', '+':
			return false
		}
	}
	return true
}

func negotiateLDAPServer(bc *wireguard.BoundedConn) error {
	wantOID := []byte(starttls.LDAPStartTLSOID)

	br := bufio.NewReaderSize(bc, starttls.MaxLDAPBERBytes+64)

	outerTag, err := br.ReadByte()
	if err != nil {
		return err
	}
	if outerTag != 0x30 {
		return fmt.Errorf("ldap: unexpected outer tag 0x%02x", outerTag)
	}
	valLen, lenBytes, err := starttls.ReadStrictBERLength(br, starttls.MaxLDAPBERBytes-2)
	if err != nil {
		return err
	}
	if 1+lenBytes+valLen > starttls.MaxLDAPBERBytes {
		return fmt.Errorf("ldap: TLV length (%d + %d) exceeds %d-byte limit", 1+lenBytes, valLen, starttls.MaxLDAPBERBytes)
	}
	body := make([]byte, valLen)
	if _, err := io.ReadFull(br, body); err != nil {
		return err
	}
	// CVE-2011-0411: fail closed on any pipelined trailing bytes after the LDAPMessage TLV.
	if br.Buffered() != 0 {
		return fmt.Errorf("ldap: pipelined trailing bytes (%d) after StartTLS request", br.Buffered())
	}

	bodyR := bufio.NewReader(bytes.NewReader(body))
	bodyRem := len(body)

	// 1. messageID INTEGER (0x02), minimal positive integer (1..4 bytes).
	tag, msgIDVal, n, err := starttls.ReadBERElement(bodyR, bodyRem)
	if err != nil {
		return err
	}
	bodyRem -= n
	if tag != 0x02 || !isValidMinimalPositiveBERInt(msgIDVal) {
		return errors.New("ldap: invalid messageID")
	}

	// 2. protocolOp ExtendedRequest ([APPLICATION 23] = 0x77), with no trailing garbage.
	tag, extBody, n, err := starttls.ReadBERElement(bodyR, bodyRem)
	if err != nil {
		return err
	}
	bodyRem -= n
	if tag != 0x77 || bodyRem != 0 {
		return errors.New("ldap: expected ExtendedRequest with no trailing fields")
	}

	// 3. requestName [0] OCTET STRING (0x80) matching canonical OID 1.3.6.1.4.1.1466.20037.
	extR := bufio.NewReader(bytes.NewReader(extBody))
	extRem := len(extBody)
	tag, oidVal, en, err := starttls.ReadBERElement(extR, extRem)
	if err != nil {
		return err
	}
	extRem -= en
	if tag != 0x80 || string(oidVal) != starttls.LDAPStartTLSOID || extRem != 0 {
		return errors.New("ldap: ExtendedRequest OID mismatch")
	}

	// Build definite-length BER ExtendedResponse (0x78, resultCode=0, empty matchedDN & diagnosticMessage,
	// optional responseName [10] 0x8a echoing StartTLS OID), echoing minimal messageID.
	extInner := make([]byte, 0, 9+len(wantOID))
	extInner = append(extInner,
		0x0a, 0x01, 0x00, // resultCode: success (0)
		0x04, 0x00, // matchedDN: ""
		0x04, 0x00, // diagnosticMessage: ""
		0x8a, byte(len(wantOID)),
	)
	extInner = append(extInner, wantOID...)

	msgBody := make([]byte, 0, 2+len(msgIDVal)+2+len(extInner))
	msgBody = append(msgBody, 0x02, byte(len(msgIDVal)))
	msgBody = append(msgBody, msgIDVal...)
	msgBody = append(msgBody, 0x78, byte(len(extInner)))
	msgBody = append(msgBody, extInner...)

	resp := make([]byte, 0, 2+len(msgBody))
	resp = append(resp, 0x30, byte(len(msgBody)))
	resp = append(resp, msgBody...)

	return writeAllBytes(bc, resp)
}

func isValidMinimalPositiveBERInt(val []byte) bool {
	if len(val) == 0 || len(val) > 4 {
		return false
	}
	if val[0]&0x80 != 0 {
		return false
	}
	if len(val) == 1 && val[0] == 0 {
		return false
	}
	if len(val) > 1 && val[0] == 0x00 && val[1]&0x80 == 0 {
		return false
	}
	return true
}

func negotiatePostgresServer(bc *wireguard.BoundedConn) error {
	wantReq := starttls.PostgresSSLRequest()
	br := bufio.NewReaderSize(bc, maxSTARTTLSLineBytes)
	req := make([]byte, len(wantReq))
	if _, err := io.ReadFull(br, req); err != nil {
		return err
	}
	if !bytes.Equal(req, wantReq) {
		return errors.New("postgres: invalid SSLRequest payload")
	}
	// CVE-2011-0411: fail closed on any pipelined trailing bytes buffered after SSLRequest.
	if br.Buffered() != 0 {
		return fmt.Errorf("postgres: pipelined trailing bytes (%d) after SSLRequest", br.Buffered())
	}
	return writeAllBytes(bc, []byte{'S'})
}

func writeAllBytes(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func runSTARTTLSServer(mode, listen, certFile, keyFile string) {
	ln, tlsCfg, err := newSTARTTLSListener(mode, listen, certFile, keyFile)
	if err != nil {
		fatalf("%v", err)
	}
	fmt.Printf("labserver[%s] listening on %s\n", mode, ln.Addr().String())
	if err := serveSTARTTLSListener(ln, mode, tlsCfg, defaultConnTimeout); err != nil {
		fatalf("serve starttls %s: %v", mode, err)
	}
}
