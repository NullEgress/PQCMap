package scanner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/NullEgress/PQCMap/internal/detect"
	"github.com/NullEgress/PQCMap/internal/quicprobe"
	"github.com/NullEgress/PQCMap/internal/ratelimit"
	"github.com/NullEgress/PQCMap/internal/redact"
	"github.com/NullEgress/PQCMap/internal/schema"
	"github.com/NullEgress/PQCMap/internal/target"
)

// -----------------------------------------------------------------------------
// Test Certificate & STARTTLS Server Helpers
// -----------------------------------------------------------------------------

type p1CertBundle struct {
	tlsCert    tls.Certificate
	roots      *x509.CertPool
	certSHA256 string
	spkiSHA256 string
	serialHex  string
}

func p1MakeCertBundle(t *testing.T, cn string, dnsNames []string, serialHex string, extraEKUOid asn1.ObjectIdentifier) p1CertBundle {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	serial := big.NewInt(1)
	if serialHex != "" {
		var ok bool
		serial, ok = new(big.Int).SetString(serialHex, 16)
		if !ok {
			t.Fatalf("invalid serialHex %q", serialHex)
		}
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dnsNames,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if len(extraEKUOid) > 0 {
		tmpl.UnknownExtKeyUsage = []asn1.ObjectIdentifier{extraEKUOid}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)

	certSum := sha256.Sum256(der)
	spkiSum := sha256.Sum256(parsed.RawSubjectPublicKeyInfo)

	return p1CertBundle{
		tlsCert: tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		},
		roots:      roots,
		certSHA256: hex.EncodeToString(certSum[:]),
		spkiSHA256: hex.EncodeToString(spkiSum[:]),
		serialHex:  strings.ToLower(serial.Text(16)),
	}
}

type p1STARTTLSServer struct {
	port              int
	connCount         atomic.Int64
	tlsHandshakeCount atomic.Int64

	mu       sync.Mutex
	seenALPN [][]string
}

func (s *p1STARTTLSServer) recordALPN(protos []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := append([]string(nil), protos...)
	s.seenALPN = append(s.seenALPN, copied)
}

func (s *p1STARTTLSServer) capturedALPNs() [][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]string, len(s.seenALPN))
	for i, p := range s.seenALPN {
		out[i] = append([]string(nil), p...)
	}
	return out
}

func startP1SMTPServer(t *testing.T, mode string, cert tls.Certificate) *p1STARTTLSServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("smtp listen: %v", err)
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	srv := &p1STARTTLSServer{port: port}
	tlsCfg := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.X25519},
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			srv.recordALPN(chi.SupportedProtos)
			return nil, nil
		},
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
			srv.connCount.Add(1)
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(conn)

				if _, werr := conn.Write([]byte("220 mail.test ESMTP ready\r\n")); werr != nil {
					return
				}
				line, rerr := br.ReadString('\n')
				if rerr != nil || !strings.HasPrefix(strings.ToUpper(line), "EHLO ") {
					return
				}
				if mode == "unsupported" {
					_, _ = conn.Write([]byte("250-mail.test\r\n250 PIPELINING\r\n"))
					return
				}
				if _, werr := conn.Write([]byte("250-mail.test\r\n250 STARTTLS\r\n")); werr != nil {
					return
				}
				line, rerr = br.ReadString('\n')
				if rerr != nil || strings.ToUpper(strings.TrimSpace(line)) != "STARTTLS" {
					return
				}
				if mode == "pipelined" {
					// CVE-2011-0411: trailing bytes pipelined in the same write as 220 Ready.
					_, _ = conn.Write([]byte("220 Ready to start TLS\r\nEXTRA-INJECTED\r\n"))
					// Wait briefly so client fails closed without attempting TLS.
					var sink [16]byte
					_, _ = conn.Read(sink[:])
					return
				}
				if _, werr := conn.Write([]byte("220 Ready to start TLS\r\n")); werr != nil {
					return
				}
				srv.tlsHandshakeCount.Add(1)
				tc := tls.Server(conn, tlsCfg)
				_ = tc.Handshake()
			}(c)
		}
	}()
	return srv
}

func startP1PostgresServer(t *testing.T, mode string, cert tls.Certificate) *p1STARTTLSServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("postgres listen: %v", err)
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	srv := &p1STARTTLSServer{port: port}
	tlsCfg := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.X25519},
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			srv.recordALPN(chi.SupportedProtos)
			return nil, nil
		},
	}

	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})

	wantSSLReq := [8]byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			srv.connCount.Add(1)
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

				var req [8]byte
				if _, rerr := io.ReadFull(conn, req[:]); rerr != nil {
					return
				}
				if req != wantSSLReq {
					_, _ = conn.Write([]byte("E"))
					return
				}
				switch mode {
				case "unsupported":
					_, _ = conn.Write([]byte("N"))
					return
				case "pipelined":
					// CVE-2011-0411: trailing byte pipelined after 'S'.
					_, _ = conn.Write([]byte{'S', 0x16})
					var sink [16]byte
					_, _ = conn.Read(sink[:])
					return
				default:
					if _, werr := conn.Write([]byte{'S'}); werr != nil {
						return
					}
					srv.tlsHandshakeCount.Add(1)
					tc := tls.Server(conn, tlsCfg)
					_ = tc.Handshake()
				}
			}(c)
		}
	}()
	return srv
}

// -----------------------------------------------------------------------------
// Minimal Self-Contained RFC 9000 / RFC 9001 QUIC v1 Loopback Server
// -----------------------------------------------------------------------------

var p1InitialSaltV1 = [20]byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

type p1Protector struct {
	aead  cipher.AEAD
	iv    [12]byte
	hpKey []byte
	hpAES cipher.Block
}

func p1HKDFExpandLabel(hashFn func() hash.Hash, secret []byte, label string, length int) ([]byte, error) {
	full := "tls13 " + label
	info := make([]byte, 0, 2+1+len(full)+1)
	info = append(info, byte(length>>8), byte(length), byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)
	return hkdf.Expand(hashFn, secret, string(info), length)
}

func p1NewProtector(suite uint16, secret []byte) (*p1Protector, error) {
	var (
		hashFn        func() hash.Hash
		keyLen, hpLen int
		isAES         bool
	)
	switch suite {
	case tls.TLS_AES_128_GCM_SHA256:
		hashFn, keyLen, hpLen, isAES = sha256.New, 16, 16, true
	case tls.TLS_AES_256_GCM_SHA384:
		hashFn, keyLen, hpLen, isAES = sha512.New384, 32, 32, true
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		hashFn, keyLen, hpLen, isAES = sha256.New, chacha20poly1305.KeySize, chacha20.KeySize, false
	default:
		return nil, fmt.Errorf("unsupported suite 0x%04x", suite)
	}
	key, err := p1HKDFExpandLabel(hashFn, secret, "quic key", keyLen)
	if err != nil {
		return nil, err
	}
	iv, err := p1HKDFExpandLabel(hashFn, secret, "quic iv", 12)
	if err != nil {
		return nil, err
	}
	hpKey, err := p1HKDFExpandLabel(hashFn, secret, "quic hp", hpLen)
	if err != nil {
		return nil, err
	}
	p := &p1Protector{hpKey: hpKey}
	copy(p.iv[:], iv)
	if isAES {
		blk, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCM(blk)
		if err != nil {
			return nil, err
		}
		hpBlk, err := aes.NewCipher(hpKey)
		if err != nil {
			return nil, err
		}
		p.aead = aead
		p.hpAES = hpBlk
	} else {
		aead, err := chacha20poly1305.New(key)
		if err != nil {
			return nil, err
		}
		p.aead = aead
	}
	return p, nil
}

func p1DeriveInitial(dcid []byte) (clientProt, serverProt *p1Protector, err error) {
	initSec, err := hkdf.Extract(sha256.New, dcid, p1InitialSaltV1[:])
	if err != nil {
		return nil, nil, err
	}
	cSec, err := p1HKDFExpandLabel(sha256.New, initSec, "client in", sha256.Size)
	if err != nil {
		return nil, nil, err
	}
	sSec, err := p1HKDFExpandLabel(sha256.New, initSec, "server in", sha256.Size)
	if err != nil {
		return nil, nil, err
	}
	clientProt, err = p1NewProtector(tls.TLS_AES_128_GCM_SHA256, cSec)
	if err != nil {
		return nil, nil, err
	}
	serverProt, err = p1NewProtector(tls.TLS_AES_128_GCM_SHA256, sSec)
	if err != nil {
		return nil, nil, err
	}
	return clientProt, serverProt, nil
}

func (p *p1Protector) nonce(pn uint64) [12]byte {
	var n [12]byte
	copy(n[:], p.iv[:])
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], pn)
	for i := range 8 {
		n[4+i] ^= b[i]
	}
	return n
}

func (p *p1Protector) hpMask(sample []byte) ([5]byte, error) {
	var mask [5]byte
	if p.hpAES != nil {
		var out [aes.BlockSize]byte
		p.hpAES.Encrypt(out[:], sample)
		copy(mask[:], out[:5])
		return mask, nil
	}
	stream, err := chacha20.NewUnauthenticatedCipher(p.hpKey, sample[4:16])
	if err != nil {
		return mask, err
	}
	stream.SetCounter(binary.LittleEndian.Uint32(sample[0:4]))
	stream.XORKeyStream(mask[:], mask[:])
	return mask, nil
}

func (p *p1Protector) unprotect(pkt []byte, pnOffset int) ([]byte, uint64, error) {
	if pnOffset+4+16 > len(pkt) {
		return nil, 0, errors.New("short packet")
	}
	mask, err := p.hpMask(pkt[pnOffset+4 : pnOffset+20])
	if err != nil {
		return nil, 0, err
	}
	first := pkt[0] ^ (mask[0] & 0x0f)
	pnLen := int(first&0x03) + 1
	payloadOff := pnOffset + pnLen
	if payloadOff+16 > len(pkt) {
		return nil, 0, errors.New("truncated payload")
	}
	hdr := make([]byte, payloadOff)
	copy(hdr, pkt[:payloadOff])
	hdr[0] = first
	var pn uint64
	for i := range pnLen {
		b := hdr[pnOffset+i] ^ mask[1+i]
		hdr[pnOffset+i] = b
		pn = (pn << 8) | uint64(b)
	}
	n := p.nonce(pn)
	plain, err := p.aead.Open(nil, n[:], pkt[payloadOff:], hdr)
	return plain, pn, err
}

func (p *p1Protector) protectLong(longType byte, dcid, scid []byte, includeToken bool, pn uint64, plain []byte) ([]byte, error) {
	// Pad plaintext if needed so 2-byte PN + ciphertext >= 20 bytes for HP sample.
	if 2+len(plain)+16 < 20 {
		pad := 20 - (2 + len(plain) + 16)
		plain = append(append([]byte(nil), plain...), make([]byte, pad)...)
	}
	var hdr []byte
	hdr = append(hdr, 0xc0|(longType<<4)|0x01) // 2-byte PN
	hdr = binary.BigEndian.AppendUint32(hdr, 0x00000001)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, byte(len(scid)))
	hdr = append(hdr, scid...)
	if includeToken {
		hdr = append(hdr, 0x00) // empty token
	}
	pktLen := uint64(2 + len(plain) + 16)
	hdr = p1AppendVarint(hdr, pktLen)
	pnOffset := len(hdr)
	hdr = append(hdr, byte(pn>>8), byte(pn))

	n := p.nonce(pn)
	out := make([]byte, len(hdr), len(hdr)+len(plain)+16)
	copy(out, hdr)
	out = p.aead.Seal(out, n[:], plain, hdr)

	mask, err := p.hpMask(out[pnOffset+4 : pnOffset+20])
	if err != nil {
		return nil, err
	}
	out[0] ^= mask[0] & 0x0f
	out[pnOffset] ^= mask[1]
	out[pnOffset+1] ^= mask[2]
	return out, nil
}

func p1AppendVarint(dst []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(dst, byte(v))
	case v < 1<<14:
		return append(dst, byte(0x40|(v>>8)), byte(v))
	case v < 1<<30:
		return append(dst, byte(0x80|(v>>24)), byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(dst,
			byte(0xc0|(v>>56)), byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
}

func p1ReadVarint(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, errors.New("empty varint")
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, errors.New("short varint")
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, n, nil
}

func p1AppendCryptoFrame(dst []byte, offset uint64, data []byte) []byte {
	dst = append(dst, 0x06)
	dst = p1AppendVarint(dst, offset)
	dst = p1AppendVarint(dst, uint64(len(data)))
	return append(dst, data...)
}

func p1AppendAckFrame(dst []byte, largestPN uint64) []byte {
	dst = append(dst, 0x02)
	dst = p1AppendVarint(dst, largestPN)
	dst = p1AppendVarint(dst, 0)         // ack delay
	dst = p1AppendVarint(dst, 0)         // range count
	dst = p1AppendVarint(dst, largestPN) // acknowledge 0..largestPN
	return dst
}

func p1EncodeServerTP(origDCID, scid []byte) []byte {
	var out []byte
	addBytes := func(id uint64, val []byte) {
		out = p1AppendVarint(out, id)
		out = p1AppendVarint(out, uint64(len(val)))
		out = append(out, val...)
	}
	addVarint := func(id, val uint64) {
		vb := p1AppendVarint(nil, val)
		out = p1AppendVarint(out, id)
		out = p1AppendVarint(out, uint64(len(vb)))
		out = append(out, vb...)
	}
	addBytes(0x00, origDCID)
	addVarint(0x01, 10000)
	addVarint(0x03, quicprobe.MaxInitialDatagramSize)
	addVarint(0x04, 65536)
	addBytes(0x0f, scid)
	return out
}

type p1CryptoStream struct {
	nextOffset uint64
	segs       map[uint64][]byte
}

func (c *p1CryptoStream) add(off uint64, data []byte) []byte {
	if c.segs == nil {
		c.segs = make(map[uint64][]byte)
	}
	if off+uint64(len(data)) <= c.nextOffset {
		return nil
	}
	if off < c.nextOffset {
		data = data[c.nextOffset-off:]
		off = c.nextOffset
	}
	c.segs[off] = append([]byte(nil), data...)
	var out []byte
	for {
		seg, ok := c.segs[c.nextOffset]
		if !ok {
			break
		}
		delete(c.segs, c.nextOffset)
		out = append(out, seg...)
		c.nextOffset += uint64(len(seg))
	}
	return out
}

type p1QUICPeer struct {
	origDCID      []byte
	clientSCID    []byte
	serverSCID    []byte
	clientInit    *p1Protector
	serverInit    *p1Protector
	clientHS      *p1Protector
	serverHS      *p1Protector
	srv           *tls.QUICConn
	initStream    p1CryptoStream
	hsStream      p1CryptoStream
	initBuf       []byte
	initFed       int
	srvInitPN     uint64
	srvHSPN       uint64
	srvInitOffset uint64
	srvHSOffset   uint64
	largestInitPN uint64
	closed        bool
}

type p1QUICServer struct {
	pc              *net.UDPConn
	port            int
	tlsCfg          *tls.Config
	done            chan struct{}
	closeOnce       sync.Once
	shortHeaderPkts atomic.Int64
	totalRxPkts     atomic.Int64

	mu       sync.Mutex
	seenALPN [][]string
}

func (s *p1QUICServer) capturedALPNs() [][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]string, len(s.seenALPN))
	for i, p := range s.seenALPN {
		out[i] = append([]string(nil), p...)
	}
	return out
}

func startP1QUICServerOnConn(t *testing.T, pc *net.UDPConn, cert tls.Certificate) *p1QUICServer {
	t.Helper()
	_, portStr, _ := net.SplitHostPort(pc.LocalAddr().String())
	port, _ := strconv.Atoi(portStr)

	srv := &p1QUICServer{
		pc:   pc,
		port: port,
		done: make(chan struct{}),
	}
	srv.tlsCfg = &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		NextProtos:       []string{"h3", "hq-29"},
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.X25519},
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			srv.mu.Lock()
			srv.seenALPN = append(srv.seenALPN, append([]string(nil), chi.SupportedProtos...))
			srv.mu.Unlock()
			return nil, nil
		},
	}

	go srv.serve()
	t.Cleanup(func() { srv.Close() })
	return srv
}

func startP1QUICServer(t *testing.T, cert tls.Certificate) *p1QUICServer {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	return startP1QUICServerOnConn(t, pc, cert)
}

func (s *p1QUICServer) Close() {
	s.closeOnce.Do(func() {
		_ = s.pc.Close()
		<-s.done
	})
}

func (s *p1QUICServer) serve() {
	defer close(s.done)
	peers := make(map[string]*p1QUICPeer)
	defer func() {
		for _, p := range peers {
			if p.srv != nil {
				_ = p.srv.Close()
			}
		}
	}()

	buf := make([]byte, 65536)
	for {
		n, raddr, err := s.pc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		s.totalRxPkts.Add(1)
		dgram := append([]byte(nil), buf[:n]...)
		key := raddr.String()
		st := peers[key]
		if st == nil {
			scid := make([]byte, 8)
			_, _ = io.ReadFull(rand.Reader, scid)
			st = &p1QUICPeer{serverSCID: scid}
			peers[key] = st
		}
		if st.closed {
			continue
		}
		s.handleDatagram(raddr, st, dgram)
	}
}

func (s *p1QUICServer) handleDatagram(raddr *net.UDPAddr, st *p1QUICPeer, rem []byte) {
	for len(rem) > 0 && !st.closed {
		first := rem[0]
		if (first & 0x80) == 0 {
			s.shortHeaderPkts.Add(1)
			return
		}
		if len(rem) < 7 {
			return
		}
		ver := binary.BigEndian.Uint32(rem[1:5])
		if ver != 0x00000001 {
			return
		}
		off := 5
		dcidLen := int(rem[off])
		off++
		if off+dcidLen >= len(rem) {
			return
		}
		dcid := rem[off : off+dcidLen]
		off += dcidLen
		scidLen := int(rem[off])
		off++
		if off+scidLen > len(rem) {
			return
		}
		scid := rem[off : off+scidLen]
		off += scidLen

		longType := (first >> 4) & 0x03
		if longType == 0 {
			tokLen, n, err := p1ReadVarint(rem[off:])
			if err != nil || uint64(len(rem)-off-n) < tokLen {
				return
			}
			off += n + int(tokLen)
		} else if longType != 2 {
			return
		}
		pktLen, n, err := p1ReadVarint(rem[off:])
		if err != nil || uint64(len(rem)-off-n) < pktLen {
			return
		}
		pnOffset := off + n
		pktEnd := pnOffset + int(pktLen)
		pkt := rem[:pktEnd]
		rem = rem[pktEnd:]

		if longType == 0 {
			if st.clientInit == nil {
				st.origDCID = append([]byte(nil), dcid...)
				st.clientSCID = append([]byte(nil), scid...)
				cp, sp, derr := p1DeriveInitial(dcid)
				if derr != nil {
					return
				}
				st.clientInit, st.serverInit = cp, sp
			}
			plain, pn, uerr := st.clientInit.unprotect(pkt, pnOffset)
			if uerr != nil {
				return
			}
			if pn > st.largestInitPN {
				st.largestInitPN = pn
			}
			closed, cryptos := p1ParseCryptoFrames(plain)
			if closed {
				st.closed = true
				return
			}
			for _, cf := range cryptos {
				if chunk := st.initStream.add(cf.off, cf.data); len(chunk) > 0 {
					st.initBuf = append(st.initBuf, chunk...)
				}
			}
			if st.initFed == 0 {
				if len(st.initBuf) < 4 {
					continue
				}
				chLen := int(st.initBuf[1])<<16 | int(st.initBuf[2])<<8 | int(st.initBuf[3])
				if len(st.initBuf) < 4+chLen {
					continue
				}
			}
			if st.initFed < len(st.initBuf) {
				chunk := st.initBuf[st.initFed:]
				st.initFed = len(st.initBuf)
				if st.srv == nil {
					st.srv = tls.QUICServer(&tls.QUICConfig{TLSConfig: s.tlsCfg})
					st.srv.SetTransportParameters(p1EncodeServerTP(st.origDCID, st.serverSCID))
					if err := st.srv.Start(context.Background()); err != nil {
						return
					}
				}
				if err := st.srv.HandleData(tls.QUICEncryptionLevelInitial, chunk); err != nil {
					st.closed = true
					return
				}
				s.drainEvents(raddr, st)
			}
		} else if longType == 2 {
			if st.clientHS == nil {
				return
			}
			plain, _, uerr := st.clientHS.unprotect(pkt, pnOffset)
			if uerr != nil {
				return
			}
			closed, cryptos := p1ParseCryptoFrames(plain)
			if closed {
				st.closed = true
				return
			}
			for _, cf := range cryptos {
				if chunk := st.hsStream.add(cf.off, cf.data); len(chunk) > 0 && st.srv != nil {
					if err := st.srv.HandleData(tls.QUICEncryptionLevelHandshake, chunk); err != nil {
						st.closed = true
						return
					}
					s.drainEvents(raddr, st)
				}
			}
		}
	}
}

type p1CryptoFrag struct {
	off  uint64
	data []byte
}

func p1ParseCryptoFrames(plain []byte) (closed bool, out []p1CryptoFrag) {
	off := 0
	for off < len(plain) {
		ft, n, err := p1ReadVarint(plain[off:])
		if err != nil {
			return false, out
		}
		off += n
		switch ft {
		case 0x00:
			for off < len(plain) && plain[off] == 0 {
				off++
			}
		case 0x01:
		case 0x02, 0x03:
			for range 2 {
				_, n, err = p1ReadVarint(plain[off:])
				if err != nil {
					return false, out
				}
				off += n
			}
			rc, n, err := p1ReadVarint(plain[off:])
			if err != nil {
				return false, out
			}
			off += n
			_, n, err = p1ReadVarint(plain[off:])
			if err != nil {
				return false, out
			}
			off += n
			for range rc * 2 {
				_, n, err = p1ReadVarint(plain[off:])
				if err != nil {
					return false, out
				}
				off += n
			}
			if ft == 0x03 {
				for range 3 {
					_, n, err = p1ReadVarint(plain[off:])
					if err != nil {
						return false, out
					}
					off += n
				}
			}
		case 0x06:
			cOff, n, err := p1ReadVarint(plain[off:])
			if err != nil {
				return false, out
			}
			off += n
			cLen, n, err := p1ReadVarint(plain[off:])
			if err != nil || uint64(len(plain)-off-n) < cLen {
				return false, out
			}
			off += n
			out = append(out, p1CryptoFrag{off: cOff, data: plain[off : off+int(cLen)]})
			off += int(cLen)
		case 0x1c, 0x1d:
			return true, out
		default:
			return false, out
		}
	}
	return false, out
}

func (s *p1QUICServer) drainEvents(raddr *net.UDPAddr, st *p1QUICPeer) {
	if st.srv == nil {
		return
	}
	for {
		ev := st.srv.NextEvent()
		switch ev.Kind {
		case tls.QUICNoEvent:
			return
		case tls.QUICSetWriteSecret:
			if ev.Level == tls.QUICEncryptionLevelHandshake {
				p, err := p1NewProtector(ev.Suite, append([]byte(nil), ev.Data...))
				if err == nil {
					st.serverHS = p
				}
			}
		case tls.QUICSetReadSecret:
			if ev.Level == tls.QUICEncryptionLevelHandshake {
				p, err := p1NewProtector(ev.Suite, append([]byte(nil), ev.Data...))
				if err == nil {
					st.clientHS = p
				}
			}
		case tls.QUICWriteData:
			data := append([]byte(nil), ev.Data...)
			switch ev.Level {
			case tls.QUICEncryptionLevelInitial:
				const maxChunk = 1050
				for pos := 0; pos < len(data); {
					end := min(pos+maxChunk, len(data))
					var plain []byte
					if pos == 0 {
						plain = p1AppendAckFrame(plain, st.largestInitPN)
					}
					plain = p1AppendCryptoFrame(plain, st.srvInitOffset, data[pos:end])
					pkt, err := st.serverInit.protectLong(0, st.clientSCID, st.serverSCID, true, st.srvInitPN, plain)
					if err != nil {
						return
					}
					st.srvInitPN++
					st.srvInitOffset += uint64(end - pos)
					_, _ = s.pc.WriteToUDP(pkt, raddr)
					pos = end
				}
			case tls.QUICEncryptionLevelHandshake:
				if st.serverHS == nil {
					return
				}
				const maxChunk = 1100
				for pos := 0; pos < len(data); {
					end := min(pos+maxChunk, len(data))
					plain := p1AppendCryptoFrame(nil, st.srvHSOffset, data[pos:end])
					pkt, err := st.serverHS.protectLong(2, st.clientSCID, st.serverSCID, false, st.srvHSPN, plain)
					if err != nil {
						return
					}
					st.srvHSPN++
					st.srvHSOffset += uint64(end - pos)
					_, _ = s.pc.WriteToUDP(pkt, raddr)
					pos = end
				}
			}
		case tls.QUICErrorEvent:
			st.closed = true
			return
		}
	}
}

func bindSamePortTCPAndUDP(t *testing.T) (net.Listener, *net.UDPConn, int) {
	t.Helper()
	for range 25 {
		tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen tcp4: %v", err)
		}
		_, portStr, _ := net.SplitHostPort(tcpLn.Addr().String())
		port, _ := strconv.Atoi(portStr)
		udpConn, uerr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if uerr == nil {
			return tcpLn, udpConn, port
		}
		_ = tcpLn.Close()
	}
	t.Fatal("failed to bind matching TCP and UDP loopback port after 25 attempts")
	return nil, nil, 0
}

// -----------------------------------------------------------------------------
// Invariant 1: Live Loopback SMTP + PostgreSQL STARTTLS (Zero ALPN + ChainVerified)
// -----------------------------------------------------------------------------

func TestP1IntegrationSTARTTLSSMTPLiveAndPostgresLive(t *testing.T) {
	bundle := p1MakeCertBundle(t, "starttls.test", []string{"smtp.test", "postgres.test"}, "11223344", nil)
	smtpSrv := startP1SMTPServer(t, "valid", bundle.tlsCert)
	pgSrv := startP1PostgresServer(t, "valid", bundle.tlsCert)

	specs := []target.Spec{
		{Scheme: "smtp", Host: "127.0.0.1", Port: smtpSrv.port, SNI: "smtp.test"},
		// Direct caller passing "postgresql" (unnormalized) exercises defensive normalization.
		{Scheme: "postgresql", Host: "127.0.0.1", Port: pgSrv.port, SNI: "postgres.test"},
	}

	var buf bytes.Buffer
	summary, err := Run(context.Background(), specs, Config{
		ScanID:             "p1-starttls-live",
		ScannerVersion:     "test-ver",
		ProbePQC:           true,
		Concurrency:        4,
		PerHostConcurrency: 2,
		TimeoutMin:         500 * time.Millisecond,
		TimeoutMax:         3 * time.Second,
		RootCAs:            bundle.roots,
	}, &buf)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if summary.Total != 2 || summary.Errors != 0 {
		t.Fatalf("unexpected summary: %+v\noutput:\n%s", summary, buf.String())
	}

	seen := make(map[string]schema.ScanRecord)
	sc := bufio.NewScanner(&buf)
	for sc.Scan() {
		var rec schema.ScanRecord
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatalf("unmarshal record: %v", err)
		}
		seen[rec.Target.Protocol] = rec
	}
	if len(seen) != 2 {
		t.Fatalf("expected 2 protocol records (smtp, postgres), got %d", len(seen))
	}

	for _, proto := range []string{schema.ProtocolSMTP, schema.ProtocolPostgres} {
		rec, ok := seen[proto]
		if !ok {
			t.Fatalf("missing record for protocol %q", proto)
		}
		if rec.Target.ProtocolDetectedBy != "explicit_scheme" {
			t.Errorf("%s: ProtocolDetectedBy=%q, want explicit_scheme", proto, rec.Target.ProtocolDetectedBy)
		}
		if rec.Pass1Classical.Status != "ok" || rec.Pass1Classical.TLS == nil {
			t.Fatalf("%s: expected Pass1 ok with TLSInfo, got %+v", proto, rec.Pass1Classical)
		}
		if !rec.Pass1Classical.TLS.ChainVerified {
			t.Errorf("%s: expected ChainVerified==true, verifyErr=%q", proto, rec.Pass1Classical.TLS.VerifyError)
		}
		if rec.Pass1Classical.TLS.ALPN != "" {
			t.Errorf("%s: expected empty ALPN on STARTTLS, got %q", proto, rec.Pass1Classical.TLS.ALPN)
		}
		if rec.Pass2PQC == nil || rec.Pass2PQC.Status != "ok" {
			t.Fatalf("%s: expected Pass2 ok, got %+v", proto, rec.Pass2PQC)
		}
		if !rec.Pass2PQC.CNSA2KEXSupported {
			t.Errorf("%s: expected CNSA2KEXSupported==true, got %+v", proto, rec.Pass2PQC)
		}
		wantPrefix := proto + "://127.0.0.1:"
		if !strings.HasPrefix(rec.EndpointKey, wantPrefix) {
			t.Errorf("%s: EndpointKey=%q, want prefix %q", proto, rec.EndpointKey, wantPrefix)
		}
	}

	// Verify server-side ClientHello inspection saw strictly zero ALPN tokens across every probe.
	for name, srv := range map[string]*p1STARTTLSServer{"smtp": smtpSrv, "postgres": pgSrv} {
		alpns := srv.capturedALPNs()
		if len(alpns) < 2 {
			t.Fatalf("%s: expected >= 2 TLS handshakes (Pass1 + Pass2), got %d", name, len(alpns))
		}
		for i, offered := range alpns {
			if len(offered) != 0 {
				t.Errorf("%s handshake #%d: advertised ALPN %v on STARTTLS; expected zero ALPN", name, i, offered)
			}
		}
	}
}

// -----------------------------------------------------------------------------
// Invariant 2: Unsupported STARTTLS + Zero SSH Fallback + Default Port Detection
// -----------------------------------------------------------------------------

func TestP1IntegrationSTARTTLSUnsupportedAndNoSSHFallback(t *testing.T) {
	bundle := p1MakeCertBundle(t, "unused.test", []string{"unused.test"}, "22", nil)
	smtpSrv := startP1SMTPServer(t, "unsupported", bundle.tlsCert)
	pgSrv := startP1PostgresServer(t, "unsupported", bundle.tlsCert)

	specs := []target.Spec{
		{Scheme: "smtp", Host: "127.0.0.1", Port: smtpSrv.port},
		{Scheme: "postgres", Host: "127.0.0.1", Port: pgSrv.port},
	}

	var buf bytes.Buffer
	summary, err := Run(context.Background(), specs, Config{
		ScanID:             "p1-starttls-unsupported",
		ProbePQC:           true,
		Concurrency:        2,
		PerHostConcurrency: 2,
		TimeoutMin:         500 * time.Millisecond,
		TimeoutMax:         2 * time.Second,
	}, &buf)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if summary.Total != 2 {
		t.Fatalf("expected Total=2, got %+v", summary)
	}

	sc := bufio.NewScanner(&buf)
	for sc.Scan() {
		var rec schema.ScanRecord
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if rec.Pass1Classical.Status != "starttls_unsupported" {
			t.Errorf("%s: Pass1.Status=%q, want starttls_unsupported", rec.EndpointKey, rec.Pass1Classical.Status)
		}
		if rec.Pass2PQC == nil || rec.Pass2PQC.Status != "skipped_pass1_failed" || rec.Pass2PQC.MiddleboxVerdict != "none" {
			t.Errorf("%s: expected Pass2 skipped_pass1_failed with middlebox_verdict=none, got %+v", rec.EndpointKey, rec.Pass2PQC)
		}
		if rec.Target.Protocol == schema.ProtocolSSH {
			t.Errorf("%s: STARTTLS target must never fall back to SSH", rec.EndpointKey)
		}
	}

	if got := smtpSrv.connCount.Load(); got != 1 {
		t.Errorf("unsupported SMTP server received %d TCP connections, want 1 (no Pass2, no SSH fallback)", got)
	}
	if got := pgSrv.connCount.Load(); got != 1 {
		t.Errorf("unsupported Postgres server received %d TCP connections, want 1 (no Pass2, no SSH fallback)", got)
	}

	// Verify detect.Detect maps explicit "h3" -> "quic", "postgresql" -> "postgres",
	// and bare STARTTLS default ports 25/587/143/389/5432 with ZERO TCP dial attempts.
	noDial := &net.Dialer{
		Control: func(network, address string, _ syscall.RawConn) error {
			t.Errorf("detect.Detect unexpectedly attempted dial to %s %s", network, address)
			return errors.New("dial forbidden")
		},
	}
	if res := detect.Detect(context.Background(), noDial, "127.0.0.1", 443, "h3", time.Second); res.Protocol != schema.ProtocolQUIC || res.DetectedBy != "explicit_scheme" {
		t.Fatalf("detect(h3) = %+v, want Protocol=quic explicit_scheme", res)
	}
	if res := detect.Detect(context.Background(), noDial, "127.0.0.1", 5432, "postgresql", time.Second); res.Protocol != schema.ProtocolPostgres || res.DetectedBy != "explicit_scheme" {
		t.Fatalf("detect(postgresql) = %+v, want Protocol=postgres explicit_scheme", res)
	}
	for _, tc := range []struct {
		port int
		want string
	}{
		{25, schema.ProtocolSMTP},
		{587, schema.ProtocolSMTP},
		{143, schema.ProtocolIMAP},
		{389, schema.ProtocolLDAP},
		{5432, schema.ProtocolPostgres},
	} {
		res := detect.Detect(context.Background(), noDial, "127.0.0.1", tc.port, "", time.Second)
		if res.Protocol != tc.want || res.DetectedBy != "default_port" {
			t.Errorf("detect(port=%d) = %+v, want Protocol=%s default_port", tc.port, res, tc.want)
		}
	}

	// Verify bare-port STARTTLS auto-detection (sp.Scheme == "") on port 587 never triggers
	// SSH fallback even when Pass 1 fails with a connection reset.
	var dialAttempts atomic.Int64
	resetDialer := &net.Dialer{
		Control: func(_, _ string, _ syscall.RawConn) error {
			dialAttempts.Add(1)
			return syscall.ECONNRESET
		},
	}
	adapt := ratelimit.NewAdaptiveTimeout(200*time.Millisecond, time.Second)
	rec := scanOne(
		context.Background(),
		target.Spec{Scheme: "", Host: "127.0.0.1", Port: 587},
		"127.0.0.1",
		Config{ScanID: "bare-587", ProbePQC: true},
		resetDialer,
		adapt,
		nil,
	)
	if rec.Target.Protocol != schema.ProtocolSMTP || rec.Target.ProtocolDetectedBy != "default_port" {
		t.Fatalf("bare port 587 record: Protocol=%q DetectedBy=%q, want smtp/default_port", rec.Target.Protocol, rec.Target.ProtocolDetectedBy)
	}
	if got := dialAttempts.Load(); got != 1 {
		t.Fatalf("bare port 587 made %d dial attempts, want 1 (zero SSH banner peek fallback)", got)
	}
}

// -----------------------------------------------------------------------------
// Invariant 3: CVE-2011-0411 Pipelined STARTTLS Fail-Closed
// -----------------------------------------------------------------------------

func TestP1IntegrationSTARTTLSCVE20110411Pipelined(t *testing.T) {
	bundle := p1MakeCertBundle(t, "pipelined.test", []string{"pipelined.test"}, "33", nil)
	smtpSrv := startP1SMTPServer(t, "pipelined", bundle.tlsCert)
	pgSrv := startP1PostgresServer(t, "pipelined", bundle.tlsCert)

	specs := []target.Spec{
		{Scheme: "smtp", Host: "127.0.0.1", Port: smtpSrv.port},
		{Scheme: "postgres", Host: "127.0.0.1", Port: pgSrv.port},
	}

	var buf bytes.Buffer
	summary, err := Run(context.Background(), specs, Config{
		ScanID:             "p1-cve-2011-0411",
		ProbePQC:           true,
		Concurrency:        2,
		PerHostConcurrency: 2,
		TimeoutMin:         500 * time.Millisecond,
		TimeoutMax:         2 * time.Second,
	}, &buf)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if summary.Total != 2 {
		t.Fatalf("expected Total=2, got %+v", summary)
	}

	sc := bufio.NewScanner(&buf)
	for sc.Scan() {
		var rec schema.ScanRecord
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if rec.Pass1Classical.Status != "starttls_protocol_error" {
			t.Errorf("%s: Pass1.Status=%q, want starttls_protocol_error", rec.EndpointKey, rec.Pass1Classical.Status)
		}
		if rec.Pass2PQC == nil || rec.Pass2PQC.Status != "skipped_pass1_failed" || rec.Pass2PQC.MiddleboxVerdict != "none" {
			t.Errorf("%s: expected Pass2 skipped_pass1_failed with middlebox_verdict=none, got %+v", rec.EndpointKey, rec.Pass2PQC)
		}
	}
	if smtpSrv.tlsHandshakeCount.Load() != 0 || pgSrv.tlsHandshakeCount.Load() != 0 {
		t.Fatalf("pipelined STARTTLS server must not progress to TLS handshake (smtp=%d pg=%d)",
			smtpSrv.tlsHandshakeCount.Load(), pgSrv.tlsHandshakeCount.Load())
	}
}

// -----------------------------------------------------------------------------
// Invariant 4: Live Loopback QUIC + HTTP/3 + TCP TLS on the SAME Port Concurrently
// -----------------------------------------------------------------------------

func TestP1IntegrationQUICHTTP3AndTLSSamePortConcurrent(t *testing.T) {
	bundle := p1MakeCertBundle(t, "coexist.test", []string{"coexist.test"}, "44", nil)
	tcpLn, udpConn, sharedPort := bindSamePortTCPAndUDP(t)

	// Start TCP TLS server on sharedPort.
	tcpTLSCfg := &tls.Config{
		Certificates:     []tls.Certificate{bundle.tlsCert},
		MinVersion:       tls.VersionTLS13,
		NextProtos:       []string{"h2", "http/1.1"},
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.X25519},
	}
	var tcpWG sync.WaitGroup
	t.Cleanup(func() {
		_ = tcpLn.Close()
		tcpWG.Wait()
	})
	tcpWG.Add(1)
	go func() {
		defer tcpWG.Done()
		for {
			c, aerr := tcpLn.Accept()
			if aerr != nil {
				return
			}
			tcpWG.Add(1)
			go func(conn net.Conn) {
				defer tcpWG.Done()
				defer conn.Close()
				tc := tls.Server(conn, tcpTLSCfg)
				_ = tc.Handshake()
			}(c)
		}
	}()

	// Start UDP QUIC v1 server on the EXACT SAME port.
	quicSrv := startP1QUICServerOnConn(t, udpConn, bundle.tlsCert)

	rawTargets := []string{
		fmt.Sprintf("tls://127.0.0.1:%d", sharedPort),
		fmt.Sprintf("quic://127.0.0.1:%d", sharedPort),
		fmt.Sprintf("h3://127.0.0.1:%d", sharedPort),
	}
	specs, err := target.Parse(rawTargets, target.Options{})
	if err != nil {
		t.Fatalf("target.Parse failed: %v", err)
	}
	if len(specs) != 3 {
		t.Fatalf("expected 3 distinct specs (tls, quic, h3 on port %d), got %d: %+v", sharedPort, len(specs), specs)
	}

	var buf bytes.Buffer
	summary, err := Run(context.Background(), specs, Config{
		ScanID:             "p1-coexist",
		ScannerVersion:     "test-ver",
		ProbePQC:           true,
		Concurrency:        6,
		PerHostConcurrency: 3,
		TimeoutMin:         500 * time.Millisecond,
		TimeoutMax:         3 * time.Second,
		RootCAs:            bundle.roots,
	}, &buf)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if summary.Total != 3 || summary.Errors != 0 {
		t.Fatalf("expected Total=3 Errors=0, got summary=%+v\noutput:\n%s", summary, buf.String())
	}

	byKey := make(map[string]schema.ScanRecord)
	sc := bufio.NewScanner(&buf)
	for sc.Scan() {
		var rec schema.ScanRecord
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		byKey[rec.EndpointKey] = rec
	}

	tlsKey := fmt.Sprintf("tls://127.0.0.1:%d", sharedPort)
	quicKey := fmt.Sprintf("quic://127.0.0.1:%d", sharedPort)
	h3Key := fmt.Sprintf("h3://127.0.0.1:%d", sharedPort)

	for _, key := range []string{tlsKey, quicKey, h3Key} {
		rec, ok := byKey[key]
		if !ok {
			t.Fatalf("missing expected EndpointKey %q in output keys %v", key, byKey)
		}
		if rec.Pass1Classical.Status != "ok" || rec.Pass1Classical.TLS == nil {
			t.Fatalf("%s: Pass1 failed: %+v", key, rec.Pass1Classical)
		}
		if !rec.Pass1Classical.TLS.ChainVerified {
			t.Errorf("%s: expected ChainVerified==true, verifyErr=%q", key, rec.Pass1Classical.TLS.VerifyError)
		}
		if rec.Pass2PQC == nil || rec.Pass2PQC.Status != "ok" {
			t.Fatalf("%s: Pass2 failed: %+v", key, rec.Pass2PQC)
		}
		if !rec.Pass2PQC.CNSA2KEXSupported {
			t.Errorf("%s: expected CNSA2KEXSupported==true", key)
		}
		if rec.Target.ProtocolDetectedBy != "explicit_scheme" {
			t.Errorf("%s: ProtocolDetectedBy=%q, want explicit_scheme", key, rec.Target.ProtocolDetectedBy)
		}
	}

	if byKey[tlsKey].Target.Protocol != schema.ProtocolTLS {
		t.Errorf("tls:// Protocol=%q, want tls", byKey[tlsKey].Target.Protocol)
	}
	if byKey[quicKey].Target.Protocol != schema.ProtocolQUIC {
		t.Errorf("quic:// Protocol=%q, want quic", byKey[quicKey].Target.Protocol)
	}
	if byKey[h3Key].Target.Protocol != schema.ProtocolQUIC {
		t.Errorf("h3:// Protocol=%q, want quic", byKey[h3Key].Target.Protocol)
	}
	if byKey[h3Key].Pass1Classical.TLS.ALPN != "h3" {
		t.Errorf("h3:// negotiated ALPN=%q, want h3", byKey[h3Key].Pass1Classical.TLS.ALPN)
	}
	if byKey[quicKey].Pass2PQC.QUICInitialDatagrams < 2 {
		t.Errorf("quic:// expected >= 2 PQC Initial datagrams, got %d", byKey[quicKey].Pass2PQC.QUICInitialDatagrams)
	}

	// Verify QUIC server saw both ["h3"] (from h3://) and ["h3", "hq-29"] (from quic://),
	// and received strictly 0 short-header (1-RTT / HTTP/3) packets.
	var sawH3Only, sawQuicDefault bool
	for _, offered := range quicSrv.capturedALPNs() {
		if slices.Equal(offered, []string{"h3"}) {
			sawH3Only = true
		}
		if slices.Equal(offered, []string{"h3", "hq-29"}) {
			sawQuicDefault = true
		}
	}
	if !sawH3Only || !sawQuicDefault {
		t.Errorf("expected QUIC server to observe both [h3] and [h3 hq-29] ALPNs; saw %v", quicSrv.capturedALPNs())
	}
	if got := quicSrv.shortHeaderPkts.Load(); got != 0 {
		t.Errorf("expected 0 short-header (HTTP/3 1-RTT) packets sent by QUIC prober, got %d", got)
	}
}

// -----------------------------------------------------------------------------
// Invariant 5: SEC-11 --exclude 127.0.0.1 => 0 UDP Packets Sent
// -----------------------------------------------------------------------------

func TestP1IntegrationQUICExcludeZeroUDPPackets(t *testing.T) {
	udpLn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	_, portStr, _ := net.SplitHostPort(udpLn.LocalAddr().String())
	port, _ := strconv.Atoi(portStr)

	var rxPackets atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, _, rerr := udpLn.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			if n > 0 {
				rxPackets.Add(1)
			}
		}
	}()
	t.Cleanup(func() {
		_ = udpLn.Close()
		<-done
	})

	excl, err := target.CompileExclusions([]string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("CompileExclusions: %v", err)
	}

	specs := []target.Spec{
		{Scheme: "quic", Host: "127.0.0.1", Port: port},
		{Scheme: "h3", Host: "127.0.0.1", Port: port},
	}

	var buf bytes.Buffer
	summary, err := Run(context.Background(), specs, Config{
		ScanID:             "p1-sec11-exclude",
		ProbePQC:           true,
		Concurrency:        2,
		PerHostConcurrency: 2,
		TimeoutMin:         300 * time.Millisecond,
		TimeoutMax:         2 * time.Second,
		Exclusions:         excl,
	}, &buf)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if summary.Total != 2 {
		t.Fatalf("expected Total=2, got %+v", summary)
	}

	keys := make(map[string]schema.ScanRecord)
	sc := bufio.NewScanner(&buf)
	for sc.Scan() {
		var rec schema.ScanRecord
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		keys[rec.EndpointKey] = rec
		if rec.Target.Protocol != schema.ProtocolQUIC {
			t.Errorf("%s: Protocol=%q, want quic", rec.EndpointKey, rec.Target.Protocol)
		}
		if rec.Pass1Classical.Status != "connect_error" {
			t.Errorf("%s: Pass1.Status=%q, want connect_error", rec.EndpointKey, rec.Pass1Classical.Status)
		}
		if rec.Pass2PQC == nil || rec.Pass2PQC.Status != "skipped_pass1_failed" {
			t.Errorf("%s: Pass2=%+v, want skipped_pass1_failed", rec.EndpointKey, rec.Pass2PQC)
		}
	}
	if _, ok := keys[fmt.Sprintf("quic://127.0.0.1:%d", port)]; !ok {
		t.Errorf("missing quic:// excluded record")
	}
	if _, ok := keys[fmt.Sprintf("h3://127.0.0.1:%d", port)]; !ok {
		t.Errorf("missing h3:// excluded record")
	}

	// Defense-in-depth check: dialer.Control must also block UDP before socket connect().
	d := newScanDialer(excl)
	qres := quicprobe.Probe(context.Background(), quicprobe.Options{
		DialAddr: fmt.Sprintf("127.0.0.1:%d", port),
		Dialer:   d,
		ProbePQC: true,
		Timeout:  300 * time.Millisecond,
	})
	if qres.Pass1.Status != "connect_error" {
		t.Errorf("direct quicprobe with excluding dialer: status=%q, want connect_error", qres.Pass1.Status)
	}

	// Deterministically drain the UDP listener goroutine before asserting 0 received packets.
	_ = udpLn.Close()
	<-done
	if got := rxPackets.Load(); got != 0 {
		t.Fatalf("SEC-11 violation: excluded UDP target received %d packet(s), want 0", got)
	}
}

// -----------------------------------------------------------------------------
// Invariant 6: Redactor Over STARTTLS + QUIC (Zero Leaked Hosts/IPs/Digests/Serials/PEN OIDs)
// -----------------------------------------------------------------------------

func TestP1IntegrationRedactorSTARTTLSAndQUIC(t *testing.T) {
	penOID := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 42, 1}
	penOIDStr := "1.3.6.1.4.1.99999.42.1"
	serialHex := "deadbeefcafebabe12345678"

	bundle := p1MakeCertBundle(
		t,
		"secret-cn.corp.internal",
		[]string{"secret-mail.corp.internal", "secret-quic.corp.internal"},
		serialHex,
		penOID,
	)

	smtpSrv := startP1SMTPServer(t, "valid", bundle.tlsCert)
	quicSrv := startP1QUICServer(t, bundle.tlsCert)

	red, err := redact.New("p1-integration-secret-redaction-key")
	if err != nil {
		t.Fatalf("redact.New: %v", err)
	}

	specs := []target.Spec{
		{Scheme: "smtp", Host: "127.0.0.1", Port: smtpSrv.port, SNI: "secret-mail.corp.internal"},
		{Scheme: "quic", Host: "127.0.0.1", Port: quicSrv.port, SNI: "secret-quic.corp.internal"},
		{Scheme: "h3", Host: "127.0.0.1", Port: quicSrv.port, SNI: "secret-quic.corp.internal"},
	}

	var buf bytes.Buffer
	summary, err := Run(context.Background(), specs, Config{
		ScanID:             "secret-p1-scan-id",
		ScannerVersion:     "test-ver",
		ProbePQC:           true,
		Concurrency:        3,
		PerHostConcurrency: 3,
		TimeoutMin:         500 * time.Millisecond,
		TimeoutMax:         3 * time.Second,
		RootCAs:            bundle.roots,
		Redactor:           red,
	}, &buf)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if summary.Total != 3 || summary.Errors != 0 {
		t.Fatalf("expected Total=3 Errors=0, got summary=%+v\noutput:\n%s", summary, buf.String())
	}

	rawNDJSON := buf.String()
	forbidden := []string{
		"secret-p1-scan-id",
		"secret-cn.corp.internal",
		"secret-mail.corp.internal",
		"secret-quic.corp.internal",
		"127.0.0.1",
		bundle.certSHA256,
		strings.ToUpper(bundle.certSHA256),
		bundle.spkiSHA256,
		strings.ToUpper(bundle.spkiSHA256),
		bundle.serialHex,
		strings.ToUpper(bundle.serialHex),
		penOIDStr,
		"BEGIN CERTIFICATE",
	}
	for _, secret := range forbidden {
		if strings.Contains(rawNDJSON, secret) {
			t.Fatalf("redacted NDJSON leaked %q:\n%s", secret, rawNDJSON)
		}
	}
	if !strings.Contains(rawNDJSON, "1.3.6.1.4.1.32473.") {
		t.Fatalf("expected RFC 5612 documentation PEN replacement (1.3.6.1.4.1.32473.) in redacted output:\n%s", rawNDJSON)
	}

	var count int
	seenPrefixes := make(map[string]bool)
	sc := bufio.NewScanner(strings.NewReader(rawNDJSON))
	for sc.Scan() {
		var rec schema.ScanRecord
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatalf("unmarshal redacted record: %v", err)
		}
		count++
		if !rec.Redacted {
			t.Errorf("record %d (%s): expected Redacted==true", count, rec.EndpointKey)
		}
		if rec.Pass1Classical.Status != "ok" || rec.Pass2PQC == nil || rec.Pass2PQC.Status != "ok" {
			t.Errorf("record %d (%s): expected Pass1/Pass2 ok, got p1=%+v p2=%+v", count, rec.EndpointKey, rec.Pass1Classical, rec.Pass2PQC)
		}
		if len(rec.Certificates) == 0 {
			t.Errorf("record %d (%s): expected captured certificate", count, rec.EndpointKey)
		}
		for _, c := range rec.Certificates {
			if c.PEM != "" {
				t.Errorf("record %d: expected PEM cleared on redacted certificate", count)
			}
		}
		schemePrefix, _, ok := strings.Cut(rec.EndpointKey, "://")
		if !ok {
			t.Errorf("record %d: unexpected EndpointKey %q", count, rec.EndpointKey)
		}
		seenPrefixes[schemePrefix] = true
	}
	if count != 3 {
		t.Fatalf("expected 3 redacted NDJSON records, got %d", count)
	}
	for _, want := range []string{"smtp", "quic", "h3"} {
		if !seenPrefixes[want] {
			t.Errorf("missing redacted record with scheme %q; got %v", want, seenPrefixes)
		}
	}
}
