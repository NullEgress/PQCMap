package quicprobe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/NullEgress/PQCMap/internal/grade"
	"github.com/NullEgress/PQCMap/internal/quicwire"
	"github.com/NullEgress/PQCMap/internal/schema"
	"github.com/NullEgress/PQCMap/internal/tlswire"
	"github.com/NullEgress/PQCMap/internal/wireguard"
)

// makeMLDSA87ThreeCertChain generates a real ~22 KB 3-certificate ML-DSA-87 chain
// (Root CA -> Intermediate CA -> Leaf) using Go 1.27 crypto/mldsa and crypto/x509.
func makeMLDSA87ThreeCertChain(t *testing.T) (tls.Certificate, *x509.CertPool, int) {
	t.Helper()
	now := time.Now().UTC()

	rootKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("GenerateKey MLDSA87 root: %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(101),
		Subject:               pkix.Name{CommonName: "PQCMap QUIC ML-DSA-87 Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SignatureAlgorithm:    x509.MLDSA87,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootKey.PublicKey(), rootKey)
	if err != nil {
		t.Fatalf("CreateCertificate root: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("ParseCertificate root: %v", err)
	}

	interKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("GenerateKey MLDSA87 intermediate: %v", err)
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(102),
		Subject:               pkix.Name{CommonName: "PQCMap QUIC ML-DSA-87 Intermediate CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SignatureAlgorithm:    x509.MLDSA87,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, interKey.PublicKey(), rootKey)
	if err != nil {
		t.Fatalf("CreateCertificate intermediate: %v", err)
	}
	interCert, err := x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatalf("ParseCertificate intermediate: %v", err)
	}

	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("GenerateKey MLDSA87 leaf: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(103),
		Subject:            pkix.Name{CommonName: "quic.localhost"},
		DNSNames:           []string{"quic.localhost", "localhost"},
		IPAddresses:        []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:          now.Add(-time.Hour),
		NotAfter:           now.Add(24 * time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: x509.MLDSA87,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, interCert, leafKey.PublicKey(), interKey)
	if err != nil {
		t.Fatalf("CreateCertificate leaf: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(rootCert)
	totalDER := len(leafDER) + len(interDER) + len(rootDER)
	return tls.Certificate{
		Certificate: [][]byte{leafDER, interDER, rootDER},
		PrivateKey:  leafKey,
	}, pool, totalDER
}

type mockQUICServerConfig struct {
	tlsConfig                              *tls.Config
	enforceInitialSize                     bool
	enforceAntiAmplification               bool
	requireRetry                           bool
	retryTokenLen                          int
	badRetryTag                            bool
	infiniteRetry                          bool
	dropSecondInitialDatagram              bool
	sendAckOnlyOnFirstInitial              bool
	dropPQCInitial                         bool
	sendJunkUDPOnPQC                       bool
	dropCNSA2Initial                       bool
	stallAfterServerInitial                bool
	rejectPQCWithAlert                     uint8
	floodUDPOnPQC                          bool
	floodUDPOnAES256                       bool
	cryptoGapBombOnPQC                     bool
	sendVersionNegotiationOnly             bool
	sendTLS12ServerHello                   bool
	sendLateRetryAfterInitialFragment      bool
	sendMalformedInitialBeforeServerHello  bool
	sendInvalidPacketsBeforeServerHello    bool
	sendHandshakeBeforeServerHello         bool
	sendLateVNAfterInitialFragment         bool
	sendWrongCIDVNBeforeServerHello           bool
	sendVNWithV1BeforeServerHello             bool
	sendVNAfterRetry                          bool
	sendEmptyPayloadInitialBeforeServerHello  bool
	sendIllegalFramesInitialBeforeServerHello bool
	sendIllegalFramesHandshakeBeforeServer    bool
	floodUDPOnCNSA2                           bool
	onDropSecondInitialDatagram               func()
	onPass2AfterServerHello                   func()
}

type mockQUICServer struct {
	pc   *net.UDPConn
	addr string
	cfg  mockQUICServerConfig

	closeOnce sync.Once
	done      chan struct{}
	floodStop chan struct{}
	floodWG   sync.WaitGroup

	initialSizeViolations  atomic.Int64
	antiAmpBlocks          atomic.Int64
	handshakeAcksReceived  atomic.Int64
	shortHeaderPacketsRecv atomic.Int64
	retriesSent            atomic.Int64
	totalRxDatagrams       atomic.Int64
	bogusDCIDPacketsRecv   atomic.Int64
}

type mockPeerState struct {
	origDCID         []byte
	curDCID          []byte
	clientSCID       []byte
	serverSCID       []byte
	retrySCID        []byte
	retrySent        bool
	secrets          *quicwire.InitialSecretPair
	serverHSProt     *quicwire.PacketProtector
	clientHSProt     *quicwire.PacketProtector
	srv              *tls.QUICConn
	initReasm        *quicwire.CryptoReassembler
	hsReasm          *quicwire.CryptoReassembler
	initAck          *quicwire.AckTracker
	hsAck            *quicwire.AckTracker
	initBuf          []byte
	initDispatched   int
	srvInitPN        uint64
	srvHSPN          uint64
	srvInitOffset    uint64
	srvHSOffset      uint64
	rxBytes          int64
	txBytes          int64
	initDatagrams    int
	addressValidated bool
	pendingQueue     [][]byte
	stalled          bool
	closed           bool
}

func startMockQUICServer(t *testing.T, cfg mockQUICServerConfig) *mockQUICServer {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	s := &mockQUICServer{
		pc:        pc,
		addr:      pc.LocalAddr().String(),
		cfg:       cfg,
		done:      make(chan struct{}),
		floodStop: make(chan struct{}),
	}
	go s.serve()
	t.Cleanup(func() { s.Close() })
	return s
}

func (s *mockQUICServer) Close() {
	s.closeOnce.Do(func() {
		close(s.floodStop)
		_ = s.pc.Close()
		<-s.done
		s.floodWG.Wait()
	})
}

func (s *mockQUICServer) startUDPFlood(raddr *net.UDPAddr) {
	dst := *raddr
	s.floodWG.Add(1)
	go func() {
		defer s.floodWG.Done()
		junk := make([]byte, 1200)
		ticker := time.NewTicker(2 * time.Millisecond)
		defer ticker.Stop()
		// Paced 16-datagram bursts (~19 KiB each) stay well under Windows' 64 KiB UDP
		// loopback SO_RCVBUF so the client actually receives > maxUDPReadDatagrams (128).
		for range 40 {
			for range 16 {
				if _, err := s.pc.WriteToUDP(junk, &dst); err != nil {
					return
				}
			}
			select {
			case <-s.floodStop:
				return
			case <-ticker.C:
			}
		}
	}()
}

func (s *mockQUICServer) serve() {
	defer close(s.done)
	peers := make(map[string]*mockPeerState)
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
		s.totalRxDatagrams.Add(1)
		datagram := append([]byte(nil), buf[:n]...)
		key := raddr.String()
		st := peers[key]
		if st == nil {
			scid := make([]byte, 8)
			_, _ = io.ReadFull(rand.Reader, scid)
			st = &mockPeerState{
				serverSCID: scid,
				initReasm:  quicwire.NewCryptoReassembler(MaxCryptoReassemblyBytes),
				hsReasm:    quicwire.NewCryptoReassembler(MaxCryptoReassemblyBytes),
				initAck:    quicwire.NewAckTracker(),
				hsAck:      quicwire.NewAckTracker(),
			}
			peers[key] = st
		}
		if st.closed {
			continue
		}
		st.rxBytes += int64(len(datagram))
		s.handleDatagram(raddr, st, datagram)
	}
}

func (s *mockQUICServer) handleDatagram(raddr *net.UDPAddr, st *mockPeerState, datagram []byte) {
	rem := datagram
	for len(rem) > 0 && !st.closed {
		pkt, next, err := quicwire.ParseNextPacket(rem)
		if err != nil {
			return
		}
		rem = next

		switch pkt.Type {
		case quicwire.PacketTypeShort:
			s.shortHeaderPacketsRecv.Add(1)
			return

		case quicwire.PacketTypeInitial:
			if s.cfg.sendVersionNegotiationOnly {
				if vn, err := quicwire.BuildVersionNegotiationPacket(pkt.SCID, pkt.DCID, []uint32{0x6b3343cf}); err == nil { // QUIC v2 only
					_, _ = s.pc.WriteToUDP(vn, raddr)
				}
				return
			}
			if s.cfg.enforceInitialSize && len(datagram) != MaxInitialDatagramSize {
				s.initialSizeViolations.Add(1)
				return
			}

			// Handle Retry modes before decrypting.
			if s.cfg.infiniteRetry {
				s.sendRetry(raddr, st, pkt.DCID, pkt.SCID, false)
				return
			}
			if (s.cfg.requireRetry || s.cfg.badRetryTag) && len(pkt.Token) == 0 {
				if !st.retrySent {
					st.origDCID = append([]byte(nil), pkt.DCID...)
					st.clientSCID = append([]byte(nil), pkt.SCID...)
					st.retrySent = true
					s.sendRetry(raddr, st, pkt.DCID, pkt.SCID, s.cfg.badRetryTag)
				}
				return
			}
			if len(pkt.Token) > 0 && s.cfg.requireRetry {
				// Valid retried Initial: reset server Initial state for the Retry DCID.
				if !bytes.Equal(st.curDCID, pkt.DCID) {
					st.curDCID = append([]byte(nil), pkt.DCID...)
					sec, serr := quicwire.DeriveInitialSecrets(pkt.DCID)
					if serr != nil {
						return
					}
					st.secrets = sec
					st.initReasm = quicwire.NewCryptoReassembler(MaxCryptoReassemblyBytes)
					st.initAck = quicwire.NewAckTracker()
					st.initBuf = nil
					st.initDispatched = 0
					st.initDatagrams = 0
					st.addressValidated = true // Retry token validates peer address per RFC 9000 §8.1.
				}
			}

			st.initDatagrams++
			if s.cfg.dropSecondInitialDatagram && st.initDatagrams >= 2 {
				if st.initDispatched == 0 && s.cfg.onDropSecondInitialDatagram != nil {
					s.cfg.onDropSecondInitialDatagram()
				}
				return
			}

			if st.secrets == nil {
				st.origDCID = append([]byte(nil), pkt.DCID...)
				st.curDCID = append([]byte(nil), pkt.DCID...)
				st.clientSCID = append([]byte(nil), pkt.SCID...)
				sec, serr := quicwire.DeriveInitialSecrets(pkt.DCID)
				if serr != nil {
					return
				}
				st.secrets = sec
			}

			plain, pn, _, uerr := st.secrets.Client.UnprotectPacket(pkt.Raw, pkt.PNOffset, st.initAck.LargestPN())
			if uerr != nil {
				return
			}
			st.initAck.Record(pn)
			frames, ferr := quicwire.ParseFramesForPacketType(pkt.Type, plain)
			if ferr != nil {
				return
			}
			if frames.Close != nil {
				st.closed = true
				return
			}

			for _, cf := range frames.Crypto {
				chunk, cerr := st.initReasm.Add(cf.Offset, cf.Data)
				if cerr != nil || len(chunk) == 0 {
					continue
				}
				st.initBuf = append(st.initBuf, chunk...)
			}
			if s.cfg.sendAckOnlyOnFirstInitial && st.initDatagrams == 1 && st.initDispatched == 0 {
				ackOnly, aerr := st.initAck.AppendAckFrame(nil)
				if aerr == nil {
					ackPkt, perr := quicwire.BuildServerInitialPacket(st.secrets.Server, st.clientSCID, st.serverSCID, st.srvInitPN, 2, ackOnly)
					if perr == nil {
						st.srvInitPN++
						_, _ = s.pc.WriteToUDP(ackPkt, raddr)
						st.txBytes += int64(len(ackPkt))
					}
				}
			}
			// Wait until at least one complete ClientHello handshake message is reassembled before
			// inspecting PQC markers or handing off to tls.QUICServer.
			if st.initDispatched == 0 {
				if len(st.initBuf) < 4 {
					return
				}
				chLen := int(st.initBuf[1])<<16 | int(st.initBuf[2])<<8 | int(st.initBuf[3])
				if len(st.initBuf) < 4+chLen {
					return
				}
				fullCH := st.initBuf[:4+chLen]
				if s.cfg.sendTLS12ServerHello {
					// Minimal valid TLS 1.2 ServerHello without supported_versions extension.
					var body []byte
					body = append(body, 0x03, 0x03) // legacy_version TLS 1.2
					body = append(body, make([]byte, 32)...)
					body = append(body, 0x00)       // sid len 0
					body = append(body, 0xc0, 0x2f) // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
					body = append(body, 0x00)       // compression 0
					sh := make([]byte, 4+len(body))
					sh[0] = 0x02
					sh[1] = byte(len(body) >> 16)
					sh[2] = byte(len(body) >> 8)
					sh[3] = byte(len(body))
					copy(sh[4:], body)
					cf, _ := quicwire.AppendCryptoFrame(nil, 0, sh)
					p, perr := quicwire.BuildServerInitialPacket(st.secrets.Server, st.clientSCID, st.serverSCID, st.srvInitPN, 2, cf)
					if perr == nil {
						st.srvInitPN++
						_, _ = s.pc.WriteToUDP(p, raddr)
					}
					st.closed = true
					return
				}
				if s.cfg.dropPQCInitial && tlswire.ClientHelloHasPQCGroup(fullCH) {
					if s.cfg.sendJunkUDPOnPQC {
						_, _ = s.pc.WriteToUDP([]byte("unauthenticated-junk-udp-datagram"), raddr)
					}
					return
				}
				if s.cfg.dropCNSA2Initial && !tlswire.ClientHelloOffersOnlyCipher(fullCH, tls.TLS_AES_256_GCM_SHA384) && tlswire.ClientHelloHasCNSA2Group(fullCH) {
					return
				}
				if s.cfg.rejectPQCWithAlert != 0 && tlswire.ClientHelloHasPQCGroup(fullCH) {
					s.sendInitialClose(raddr, st, 0x100+uint64(s.cfg.rejectPQCWithAlert))
					st.closed = true
					return
				}
				if s.cfg.floodUDPOnPQC && tlswire.ClientHelloHasPQCGroup(fullCH) {
					s.startUDPFlood(raddr)
					st.closed = true
					return
				}
				if s.cfg.floodUDPOnCNSA2 && !tlswire.ClientHelloOffersOnlyCipher(fullCH, tls.TLS_AES_256_GCM_SHA384) && tlswire.ClientHelloHasCNSA2Group(fullCH) {
					s.startUDPFlood(raddr)
					st.closed = true
					return
				}
				if s.cfg.floodUDPOnAES256 && tlswire.ClientHelloOffersOnlyCipher(fullCH, tls.TLS_AES_256_GCM_SHA384) {
					s.startUDPFlood(raddr)
					st.closed = true
					return
				}
				if s.cfg.cryptoGapBombOnPQC && tlswire.ClientHelloHasPQCGroup(fullCH) {
					bomb, _ := quicwire.AppendCryptoFrame(nil, 300*1024, []byte("gap-bomb"))
					p, perr := quicwire.BuildServerInitialPacket(st.secrets.Server, st.clientSCID, st.serverSCID, st.srvInitPN, 2, bomb)
					if perr == nil {
						st.srvInitPN++
						_, _ = s.pc.WriteToUDP(p, raddr)
					}
					st.closed = true
					return
				}
			}
			if st.initDispatched < len(st.initBuf) {
				toFeed := st.initBuf[st.initDispatched:]
				st.initDispatched = len(st.initBuf)
				if st.srv == nil {
					st.srv = tls.QUICServer(&tls.QUICConfig{TLSConfig: s.cfg.tlsConfig})
					st.srv.SetTransportParameters(quicwire.EncodeServerTransportParameters(st.origDCID, st.serverSCID, st.retrySCID))
					if err := st.srv.Start(context.Background()); err != nil {
						return
					}
				}
				if err := st.srv.HandleData(tls.QUICEncryptionLevelInitial, toFeed); err != nil {
					s.handleServerTLSErr(raddr, st, err)
					return
				}
				s.drainServerEvents(raddr, st)
			}
			s.flushPending(raddr, st)

		case quicwire.PacketTypeHandshake:
			if bytes.Equal(pkt.DCID, []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x01}) {
				s.bogusDCIDPacketsRecv.Add(1)
				return
			}
			if st.clientHSProt == nil {
				return
			}
			plain, pn, _, uerr := st.clientHSProt.UnprotectPacket(pkt.Raw, pkt.PNOffset, st.hsAck.LargestPN())
			if uerr != nil {
				return
			}
			st.hsAck.Record(pn)
			// RFC 9000 §8.1: authenticated Handshake packet validates client address, lifting 3x limit!
			st.addressValidated = true
			s.handshakeAcksReceived.Add(1)

			frames, ferr := quicwire.ParseFramesForPacketType(pkt.Type, plain)
			if ferr != nil {
				return
			}
			if frames.Close != nil {
				st.closed = true
				return
			}
			for _, cf := range frames.Crypto {
				chunk, cerr := st.hsReasm.Add(cf.Offset, cf.Data)
				if cerr != nil || len(chunk) == 0 {
					continue
				}
				if st.srv != nil {
					if err := st.srv.HandleData(tls.QUICEncryptionLevelHandshake, chunk); err != nil {
						s.handleServerTLSErr(raddr, st, err)
						return
					}
					s.drainServerEvents(raddr, st)
				}
			}
			s.flushPending(raddr, st)
		}
	}
}

func (s *mockQUICServer) drainServerEvents(raddr *net.UDPAddr, st *mockPeerState) {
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
				p, err := quicwire.NewPacketProtector(ev.Suite, append([]byte(nil), ev.Data...))
				if err == nil {
					st.serverHSProt = p
				}
			}
		case tls.QUICSetReadSecret:
			if ev.Level == tls.QUICEncryptionLevelHandshake {
				p, err := quicwire.NewPacketProtector(ev.Suite, append([]byte(nil), ev.Data...))
				if err == nil {
					st.clientHSProt = p
				}
			}
		case tls.QUICWriteData:
			data := append([]byte(nil), ev.Data...)
			switch ev.Level {
			case tls.QUICEncryptionLevelInitial:
				s.enqueueServerInitial(st, data)
				if s.cfg.stallAfterServerInitial && st.initDatagrams >= 2 {
					st.stalled = true
					if s.cfg.onPass2AfterServerHello != nil {
						s.cfg.onPass2AfterServerHello()
					}
					return
				}
			case tls.QUICEncryptionLevelHandshake:
				if st.stalled {
					return
				}
				s.enqueueServerHandshake(st, data)
			}
		case tls.QUICErrorEvent:
			s.handleServerTLSErr(raddr, st, ev.Err)
			return
		}
	}
}

func (s *mockQUICServer) enqueueServerInitial(st *mockPeerState, data []byte) {
	if s.cfg.sendMalformedInitialBeforeServerHello && st.srvInitPN == 0 {
		// Send an authenticated Initial packet with PN 99, bogus SCID, and unsupported frame 0x3f.
		bogusSCID := []byte{0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99}
		if badPkt, err := quicwire.BuildServerInitialPacket(st.secrets.Server, st.clientSCID, bogusSCID, 99, 2, []byte{0x3f, 0x00, 0x00, 0x00}); err == nil {
			st.pendingQueue = append(st.pendingQueue, badPkt)
		}
	}
	if s.cfg.sendEmptyPayloadInitialBeforeServerHello && st.srvInitPN == 0 {
		// pnLen=4 with empty plaintext satisfies RFC 9001 §5.4.2 (4 + 0 + 16 == 20) while
		// decrypting to an exact 0-byte (0-frame) payload forbidden by RFC 9000 §12.4.
		bogusSCID := []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x01}
		if emptyPkt, err := quicwire.BuildServerInitialPacket(st.secrets.Server, st.clientSCID, bogusSCID, 99, 4, nil); err == nil {
			st.pendingQueue = append(st.pendingQueue, emptyPkt)
		}
	}
	if s.cfg.sendIllegalFramesInitialBeforeServerHello && st.srvInitPN == 0 {
		bogusSCID := []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x01}
		// (a) Application CONNECTION_CLOSE (0x1d) is forbidden in Initial packets (RFC 9000 Table 3).
		appClose := []byte{0x1d, 0x01, 0x04, 'b', 'a', 'd', '1'}
		if p1, err := quicwire.BuildServerInitialPacket(st.secrets.Server, st.clientSCID, bogusSCID, 97, 2, appClose); err == nil {
			st.pendingQueue = append(st.pendingQueue, p1)
		}
		// (b) HANDSHAKE_DONE (0x1e) is forbidden in Initial packets (RFC 9000 Table 3).
		if p2, err := quicwire.BuildServerInitialPacket(st.secrets.Server, st.clientSCID, bogusSCID, 98, 2, []byte{0x1e, 0x00, 0x00, 0x00}); err == nil {
			st.pendingQueue = append(st.pendingQueue, p2)
		}
		// (c) NEW_TOKEN (0x07) is forbidden in Initial packets (RFC 9000 Table 3).
		if p3, err := quicwire.BuildServerInitialPacket(st.secrets.Server, st.clientSCID, bogusSCID, 99, 2, []byte{0x07, 0x02, 'a', 'b'}); err == nil {
			st.pendingQueue = append(st.pendingQueue, p3)
		}
	}
	if s.cfg.sendInvalidPacketsBeforeServerHello && st.srvInitPN == 0 {
		closeFrame, _ := quicwire.AppendConnectionCloseFrame(nil, 0x128, 0x06, "injected-should-be-discarded")
		// (a) Server Initial with non-empty Token (forbidden by RFC 9000 §17.2.2).
		if tokPkt, err := quicwire.BuildInitialPacket(st.secrets.Server, st.clientSCID, st.serverSCID, []byte("server-token"), 50, 2, closeFrame, 0); err == nil {
			st.pendingQueue = append(st.pendingQueue, tokPkt)
		}
		// (b) Server Initial with wrong DCID (!= client SCID).
		wrongDCID := append([]byte(nil), st.clientSCID...)
		wrongDCID[0] ^= 0xff
		if badDCIDPkt, err := quicwire.BuildServerInitialPacket(st.secrets.Server, wrongDCID, st.serverSCID, 51, 2, closeFrame); err == nil {
			st.pendingQueue = append(st.pendingQueue, badDCIDPkt)
		}
	}
	if s.cfg.sendWrongCIDVNBeforeServerHello && st.srvInitPN == 0 {
		badDCID := append([]byte(nil), st.clientSCID...)
		badDCID[0] ^= 0xff
		badSCID := append([]byte(nil), st.origDCID...)
		badSCID[0] ^= 0xff
		if vn1, err := quicwire.BuildVersionNegotiationPacket(badDCID, st.origDCID, []uint32{0x6b3343cf}); err == nil {
			st.pendingQueue = append(st.pendingQueue, vn1)
		}
		if vn2, err := quicwire.BuildVersionNegotiationPacket(st.clientSCID, badSCID, []uint32{0x6b3343cf}); err == nil {
			st.pendingQueue = append(st.pendingQueue, vn2)
		}
	}
	if s.cfg.sendVNWithV1BeforeServerHello && st.srvInitPN == 0 {
		if vn, err := quicwire.BuildVersionNegotiationPacket(st.clientSCID, st.origDCID, []uint32{quicwire.Version1, 0x6b3343cf}); err == nil {
			st.pendingQueue = append(st.pendingQueue, vn)
		}
	}
	if s.cfg.sendVNAfterRetry && st.retrySent && st.srvInitPN == 0 {
		if vn, err := quicwire.BuildVersionNegotiationPacket(st.clientSCID, st.origDCID, []uint32{0x6b3343cf}); err == nil {
			st.pendingQueue = append(st.pendingQueue, vn)
		}
	}
	if s.cfg.sendLateVNAfterInitialFragment && len(data) >= 8 {
		half := len(data) / 2
		f1, _ := quicwire.AppendCryptoFrame(nil, st.srvInitOffset, data[:half])
		p1, err1 := quicwire.BuildServerInitialPacket(st.secrets.Server, st.clientSCID, st.serverSCID, st.srvInitPN, 2, f1)
		st.srvInitPN++
		st.srvInitOffset += uint64(half)

		lateVN, errVN := quicwire.BuildVersionNegotiationPacket(st.clientSCID, st.origDCID, []uint32{0x6b3343cf})

		f2, _ := quicwire.AppendCryptoFrame(nil, st.srvInitOffset, data[half:])
		p2, err2 := quicwire.BuildServerInitialPacket(st.secrets.Server, st.clientSCID, st.serverSCID, st.srvInitPN, 2, f2)
		st.srvInitPN++
		st.srvInitOffset += uint64(len(data) - half)
		if err1 == nil && errVN == nil && err2 == nil {
			st.pendingQueue = append(st.pendingQueue, p1, lateVN, p2)
		}
		return
	}
	if s.cfg.sendLateRetryAfterInitialFragment && len(data) >= 8 {
		// Split ServerHello into two Initial packets with a valid Retry packet injected between them.
		half := len(data) / 2
		f1, _ := quicwire.AppendCryptoFrame(nil, st.srvInitOffset, data[:half])
		p1, err1 := quicwire.BuildServerInitialPacket(st.secrets.Server, st.clientSCID, st.serverSCID, st.srvInitPN, 2, f1)
		st.srvInitPN++
		st.srvInitOffset += uint64(half)

		retrySCID := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22}
		lateRetry, errR := quicwire.BuildRetryPacket(st.origDCID, st.clientSCID, retrySCID, []byte("late-retry-token"))

		f2, _ := quicwire.AppendCryptoFrame(nil, st.srvInitOffset, data[half:])
		p2, err2 := quicwire.BuildServerInitialPacket(st.secrets.Server, st.clientSCID, st.serverSCID, st.srvInitPN, 2, f2)
		st.srvInitPN++
		st.srvInitOffset += uint64(len(data) - half)
		if err1 == nil && errR == nil && err2 == nil {
			st.pendingQueue = append(st.pendingQueue, p1, lateRetry, p2)
		}
		return
	}

	const maxChunk = 1050
	for pos := 0; pos < len(data); {
		end := min(pos+maxChunk, len(data))
		var plain []byte
		if pos == 0 && st.initAck.HasPackets() {
			plain, _ = st.initAck.AppendAckFrame(plain)
		}
		plain, _ = quicwire.AppendCryptoFrame(plain, st.srvInitOffset, data[pos:end])
		pkt, err := quicwire.BuildServerInitialPacket(st.secrets.Server, st.clientSCID, st.serverSCID, st.srvInitPN, 2, plain)
		if err != nil {
			return
		}
		st.srvInitPN++
		st.srvInitOffset += uint64(end - pos)
		st.pendingQueue = append(st.pendingQueue, pkt)
		pos = end
	}
}

func (s *mockQUICServer) enqueueServerHandshake(st *mockPeerState, data []byte) {
	if st.serverHSProt == nil {
		return
	}
	if s.cfg.sendInvalidPacketsBeforeServerHello && st.srvHSPN == 0 {
		closeFrame, _ := quicwire.AppendConnectionCloseFrame(nil, 0x128, 0x06, "wrong-dcid-hs")
		wrongDCID := append([]byte(nil), st.clientSCID...)
		wrongDCID[0] ^= 0xff
		if badHSPkt, err := quicwire.BuildHandshakePacket(st.serverHSProt, wrongDCID, st.serverSCID, 52, 2, closeFrame); err == nil {
			st.pendingQueue = append(st.pendingQueue, badHSPkt)
		}
	}
	if s.cfg.sendIllegalFramesHandshakeBeforeServer && st.srvHSPN == 0 {
		// Application CONNECTION_CLOSE (0x1d) and HANDSHAKE_DONE (0x1e) are forbidden in Handshake packets.
		appClose := []byte{0x1d, 0x01, 0x04, 'b', 'a', 'd', '2'}
		if p1, err := quicwire.BuildHandshakePacket(st.serverHSProt, st.clientSCID, st.serverSCID, 97, 2, appClose); err == nil {
			st.pendingQueue = append(st.pendingQueue, p1)
		}
		if p2, err := quicwire.BuildHandshakePacket(st.serverHSProt, st.clientSCID, st.serverSCID, 98, 2, []byte{0x1e, 0x00, 0x00, 0x00}); err == nil {
			st.pendingQueue = append(st.pendingQueue, p2)
		}
	}
	const maxChunk = 1100
	for pos := 0; pos < len(data); {
		end := min(pos+maxChunk, len(data))
		plain, _ := quicwire.AppendCryptoFrame(nil, st.srvHSOffset, data[pos:end])
		pkt, err := quicwire.BuildHandshakePacket(st.serverHSProt, st.clientSCID, st.serverSCID, st.srvHSPN, 2, plain)
		if err != nil {
			return
		}
		st.srvHSPN++
		st.srvHSOffset += uint64(end - pos)
		st.pendingQueue = append(st.pendingQueue, pkt)
		pos = end
	}
}

func (s *mockQUICServer) flushPending(raddr *net.UDPAddr, st *mockPeerState) {
	if s.cfg.sendHandshakeBeforeServerHello && len(st.pendingQueue) >= 2 {
		// Reorder: deliver Handshake packets FIRST, then an unauthenticated overwrite datagram
		// (so client's reused UDP read buffer is overwritten), then Initial ServerHello last.
		var inits, handshakes [][]byte
		for _, pkt := range st.pendingQueue {
			if len(pkt) > 0 && ((pkt[0]>>4)&0x03) == 2 {
				handshakes = append(handshakes, pkt)
			} else {
				inits = append(inits, pkt)
			}
		}
		if len(handshakes) > 0 && len(inits) > 0 {
			overwrite := bytes.Repeat([]byte{0xfe}, 96)
			reordered := make([][]byte, 0, len(handshakes)+1+len(inits))
			reordered = append(reordered, handshakes...)
			reordered = append(reordered, overwrite)
			reordered = append(reordered, inits...)
			st.pendingQueue = reordered
		}
	}
	for len(st.pendingQueue) > 0 {
		pkt := st.pendingQueue[0]
		if s.cfg.enforceAntiAmplification && !st.addressValidated {
			if st.txBytes+int64(len(pkt)) > 3*st.rxBytes {
				s.antiAmpBlocks.Add(1)
				return
			}
		}
		_, err := s.pc.WriteToUDP(pkt, raddr)
		if err != nil {
			return
		}
		st.txBytes += int64(len(pkt))
		st.pendingQueue = st.pendingQueue[1:]
	}
}

func (s *mockQUICServer) sendRetry(raddr *net.UDPAddr, st *mockPeerState, origDCID, clientSCID []byte, corruptTag bool) {
	retrySCID := make([]byte, 8)
	_, _ = io.ReadFull(rand.Reader, retrySCID)
	st.retrySCID = retrySCID
	token := []byte("pqcmap-retry-token")
	if s.cfg.retryTokenLen > 0 {
		token = bytes.Repeat([]byte{'T'}, s.cfg.retryTokenLen)
	}

	pkt, err := quicwire.BuildRetryPacket(origDCID, clientSCID, retrySCID, token)
	if err != nil {
		return
	}
	if corruptTag {
		pkt[len(pkt)-quicwire.RetryTagSize] ^= 0xff
	}
	s.retriesSent.Add(1)
	_, _ = s.pc.WriteToUDP(pkt, raddr)
}

func (s *mockQUICServer) sendInitialClose(raddr *net.UDPAddr, st *mockPeerState, errCode uint64) {
	if st.secrets == nil {
		return
	}
	frame, err := quicwire.AppendConnectionCloseFrame(nil, errCode, 0x06, "tls alert")
	if err != nil {
		return
	}
	pkt, err := quicwire.BuildServerInitialPacket(st.secrets.Server, st.clientSCID, st.serverSCID, st.srvInitPN, 2, frame)
	if err != nil {
		return
	}
	st.srvInitPN++
	_, _ = s.pc.WriteToUDP(pkt, raddr)
}

func (s *mockQUICServer) handleServerTLSErr(raddr *net.UDPAddr, st *mockPeerState, err error) {
	var alertErr tls.AlertError
	code := uint64(0x128) // handshake_failure default
	if errors.As(err, &alertErr) {
		code = 0x100 + uint64(alertErr)
	}
	s.sendInitialClose(raddr, st, code)
	st.closed = true
}

// TestLiveQUICServerMLDSA87And3xAntiAmplification exercises a real Go 1.27 crypto/tls.QUICServer
// serving a ~22 KB 3-cert ML-DSA-87 chain with strict 1,200 B Initial enforcement and strict
// RFC 9000 §8.1 3x anti-amplification gating.
func TestLiveQUICServerMLDSA87And3xAntiAmplification(t *testing.T) {
	cert, roots, totalDER := makeMLDSA87ThreeCertChain(t)
	if totalDER < 20*1024 {
		t.Fatalf("expected ~22 KB ML-DSA-87 3-cert chain, got %d bytes", totalDER)
	}

	srv := startMockQUICServer(t, mockQUICServerConfig{
		tlsConfig: &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.X25519},
			NextProtos:       []string{"h3"},
		},
		enforceInitialSize:       true,
		enforceAntiAmplification: true,
	})

	res := Probe(context.Background(), Options{
		DialAddr:   srv.addr,
		ServerName: "quic.localhost",
		VerifyHost: "quic.localhost",
		ALPN:       []string{"h3"},
		ProbePQC:   true,
		IncludePEM: true,
		Timeout:    5 * time.Second,
		RootCAs:    roots,
	})

	if res.Pass1.Status != "ok" || res.Pass1.TLS == nil {
		t.Fatalf("Pass1 failed: %+v", res.Pass1)
	}
	if res.TLS.Version != "TLS 1.3" || res.TLS.ALPN != "h3" {
		t.Fatalf("unexpected Pass1 TLS info: %+v", res.TLS)
	}
	if !res.TLS.ChainVerified || res.TLS.VerifyError != "" {
		t.Fatalf("expected ML-DSA-87 chain verified, got err=%q diags=%v", res.TLS.VerifyError, res.TLS.ChainDiagnostics)
	}
	if len(res.Certs) != 3 {
		t.Fatalf("expected 3 ML-DSA-87 certs, got %d", len(res.Certs))
	}
	for i, c := range res.Certs {
		if c.PublicKeyAlgorithm != "ML-DSA-87" || c.SignatureAlgorithm != "ML-DSA-87" {
			t.Fatalf("cert[%d] unexpected algos: pk=%q sig=%q", i, c.PublicKeyAlgorithm, c.SignatureAlgorithm)
		}
		if c.PEM == "" {
			t.Fatalf("cert[%d] missing PEM when IncludePEM=true", i)
		}
	}
	if res.Pass2 == nil || res.Pass2.Status != "ok" {
		t.Fatalf("Pass2 failed: %+v", res.Pass2)
	}
	if res.Pass2.QUICInitialDatagrams < 2 || res.Pass2.QUICInitialBytes < 2400 {
		t.Fatalf("expected multi-datagram PQC Initial (>=2 datagrams, >=2400 B), got %d datagrams / %d B",
			res.Pass2.QUICInitialDatagrams, res.Pass2.QUICInitialBytes)
	}
	if !res.Pass2.CNSA2KEXSupported || res.Pass2.NegotiatedCurveID != "SecP384r1MLKEM1024" {
		t.Fatalf("expected CNSA2 SecP384r1MLKEM1024, got supported=%v curve=%q",
			res.Pass2.CNSA2KEXSupported, res.Pass2.NegotiatedCurveID)
	}
	if res.Pass2.AES256GCMSupported == nil || !*res.Pass2.AES256GCMSupported {
		t.Fatalf("expected AES256GCMSupported == true, got %+v", res.Pass2.AES256GCMSupported)
	}
	if res.MiddleboxVerdict != "none" || res.Pass2.MiddleboxVerdict != "none" {
		t.Fatalf("expected MiddleboxVerdict == none, got res=%q p2=%q", res.MiddleboxVerdict, res.Pass2.MiddleboxVerdict)
	}
	if v := srv.initialSizeViolations.Load(); v != 0 {
		t.Fatalf("client sent %d Initial datagrams violating exact 1,200 B size", v)
	}
	if b := srv.antiAmpBlocks.Load(); b == 0 {
		t.Fatalf("expected server 3x anti-amplification gate to engage on ~22 KB ML-DSA-87 chain, got 0 blocks")
	}
	if acks := srv.handshakeAcksReceived.Load(); acks == 0 {
		t.Fatalf("expected encrypted client Handshake ACKs to lift 3x anti-amplification limit, got 0")
	}
	if sh := srv.shortHeaderPacketsRecv.Load(); sh != 0 {
		t.Fatalf("zero-mutation invariant violated: client sent %d 1-RTT/HTTP3 packets", sh)
	}

	// Verify grading pipeline compatibility on emitted record.
	g := grade.Evaluate(&schema.ScanRecord{
		Target:         schema.TargetInfo{Protocol: schema.ProtocolQUIC},
		Pass1Classical: res.Pass1,
		Pass2PQC:       res.Pass2,
		Certificates:   res.Certs,
	})
	if g.KEXGrade != grade.KEXCNSA20 || g.ChainAuthGrade != grade.AuthCNSA20 || g.MiddleboxStatus != "none" {
		t.Fatalf("unexpected QUIC grading result: %+v", g)
	}
	if g.PQCReadiness != grade.ReadinessHybridFull && g.PQCReadiness != grade.ReadinessCNSA20 {
		t.Fatalf("unexpected QUIC readiness: %+v", g)
	}
	_ = fmt.Sprintf("verified %d B ML-DSA-87 chain across %d Initial datagrams", totalDER, res.Pass2.QUICInitialDatagrams)
}

func makeECDSATestCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(201),
		Subject:               pkix.Name{CommonName: "quic.localhost"},
		DNSNames:              []string{"quic.localhost", "localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate ECDSA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate ECDSA: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pool
}

func newExcludingDialer(excludedIP string) *net.Dialer {
	blocked := netip.MustParseAddr(excludedIP)
	return &net.Dialer{
		Control: func(_ string, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return err
			}
			if addr.Unmap() == blocked.Unmap() {
				return fmt.Errorf("target IP %s excluded by --exclude", addr)
			}
			return nil
		},
	}
}

func newTestBudget(parent context.Context, d time.Duration) *wireguard.TargetBudget {
	b := wireguard.NewTargetBudget(parent, d)
	b.Start()
	return b
}
func makeMockTLSConfig(cert tls.Certificate, curves []tls.CurveID) *tls.Config {
	if len(curves) == 0 {
		curves = []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.X25519}
	}
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
		NextProtos:       []string{"h3"},
	}
}

func TestQUICRetryHandling(t *testing.T) {
	t.Run("valid_1_retry", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:          makeMockTLSConfig(cert, nil),
			enforceInitialSize: true,
			requireRetry:       true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    2 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %s: %s", res.Pass1.Status, res.Pass1.Error)
		}
		if res.Pass2 == nil || res.Pass2.Status != "ok" {
			t.Fatalf("Pass2 expected ok, got %+v", res.Pass2)
		}
		if res.Pass2.QUICRetryCount != 1 {
			t.Fatalf("expected QUICRetryCount==1, got %d", res.Pass2.QUICRetryCount)
		}
		if res.Pass2.QUICInitialDatagrams < 2 {
			t.Fatalf("expected QUICInitialDatagrams>=2, got %d", res.Pass2.QUICInitialDatagrams)
		}
		if v := srv.initialSizeViolations.Load(); v != 0 {
			t.Fatalf("expected 0 initialSizeViolations, got %d", v)
		}
		if sh := srv.shortHeaderPacketsRecv.Load(); sh != 0 {
			t.Fatalf("expected 0 short-header/HTTP3 packets, got %d", sh)
		}
	})

	t.Run("bad_retry_tag", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:   makeMockTLSConfig(cert, nil),
			badRetryTag: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			ProbePQC:   true,
			Timeout:    1 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "protocol_mismatch" {
			t.Fatalf("Pass1 expected protocol_mismatch, got %s: %s", res.Pass1.Status, res.Pass1.Error)
		}
		if res.Pass2 == nil || res.Pass2.Status != "skipped_pass1_failed" {
			t.Fatalf("Pass2 expected skipped_pass1_failed, got %+v", res.Pass2)
		}
	})

	t.Run("infinite_retry_loop", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:     makeMockTLSConfig(cert, nil),
			infiniteRetry: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			ProbePQC:   true,
			Timeout:    1 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "protocol_mismatch" {
			t.Fatalf("Pass1 expected protocol_mismatch, got %s: %s", res.Pass1.Status, res.Pass1.Error)
		}
		if res.Pass2 == nil || res.Pass2.Status != "skipped_pass1_failed" {
			t.Fatalf("Pass2 expected skipped_pass1_failed, got %+v", res.Pass2)
		}
		if got := srv.retriesSent.Load(); got != 2 {
			t.Fatalf("expected exactly 2 retries before fail-closed halt (zero amplification loop), got %d", got)
		}
	})
}

func TestQUICMiddleboxVerdicts(t *testing.T) {
	t.Run("drop_second_initial_datagram", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                 makeMockTLSConfig(cert, nil),
			enforceInitialSize:        true,
			dropSecondInitialDatagram: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    300 * time.Millisecond,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil {
			t.Fatal("Pass2 is nil")
		}
		if res.Pass2.MiddleboxVerdict != "quic_udp_fragmentation_drop" {
			t.Fatalf("expected MiddleboxVerdict quic_udp_fragmentation_drop, got %q (status=%s err=%s ctrl=%+v)",
				res.Pass2.MiddleboxVerdict, res.Pass2.Status, res.Pass2.Error, res.Pass2.ControlProbe)
		}
		if res.MiddleboxVerdict != "quic_udp_fragmentation_drop" {
			t.Fatalf("expected Result.MiddleboxVerdict quic_udp_fragmentation_drop, got %q", res.MiddleboxVerdict)
		}
		if res.Pass2.ControlProbe == nil || !res.Pass2.ControlProbe.Executed {
			t.Fatalf("expected ControlProbe.Executed==true, got %+v", res.Pass2.ControlProbe)
		}
		if res.Pass2.ControlProbe.PaddedBytes != 2400 {
			t.Fatalf("expected ControlProbe.PaddedBytes==2400, got %d", res.Pass2.ControlProbe.PaddedBytes)
		}
		g := grade.Evaluate(&schema.ScanRecord{
			Target:         schema.TargetInfo{Protocol: schema.ProtocolQUIC},
			Pass1Classical: res.Pass1,
			Pass2PQC:       res.Pass2,
			Certificates:   res.Certs,
		})
		if g.PQCReadiness != grade.ReadinessBlockedMB {
			t.Fatalf("expected grade.ReadinessBlockedMB, got %+v", g)
		}
	})

	t.Run("drop_pqc_initial", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:          makeMockTLSConfig(cert, nil),
			enforceInitialSize: true,
			dropPQCInitial:     true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    300 * time.Millisecond,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil {
			t.Fatal("Pass2 is nil")
		}
		if res.Pass2.MiddleboxVerdict != "pqc_codepoint_intolerance" || res.MiddleboxVerdict != "pqc_codepoint_intolerance" {
			t.Fatalf("expected MiddleboxVerdict pqc_codepoint_intolerance, got p2=%q res=%q (ctrl=%+v)",
				res.Pass2.MiddleboxVerdict, res.MiddleboxVerdict, res.Pass2.ControlProbe)
		}
		if res.Pass2.ControlProbe == nil || res.Pass2.ControlProbe.Status != "server_hello" {
			t.Fatalf("expected ControlProbe.Status server_hello, got %+v", res.Pass2.ControlProbe)
		}
		g := grade.Evaluate(&schema.ScanRecord{
			Target:         schema.TargetInfo{Protocol: schema.ProtocolQUIC},
			Pass1Classical: res.Pass1,
			Pass2PQC:       res.Pass2,
			Certificates:   res.Certs,
		})
		if g.PQCReadiness != grade.ReadinessBlockedMB {
			t.Fatalf("expected grade.ReadinessBlockedMB, got %+v", g)
		}
	})

	t.Run("stall_after_server_initial", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:               makeMockTLSConfig(cert, nil),
			enforceInitialSize:      true,
			stallAfterServerInitial: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    300 * time.Millisecond,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil {
			t.Fatal("Pass2 is nil")
		}
		if res.Pass2.MiddleboxVerdict != "quic_anti_amplification_stall" || res.MiddleboxVerdict != "quic_anti_amplification_stall" {
			t.Fatalf("expected MiddleboxVerdict quic_anti_amplification_stall, got p2=%q res=%q (status=%s)",
				res.Pass2.MiddleboxVerdict, res.MiddleboxVerdict, res.Pass2.Status)
		}
		g := grade.Evaluate(&schema.ScanRecord{
			Target:         schema.TargetInfo{Protocol: schema.ProtocolQUIC},
			Pass1Classical: res.Pass1,
			Pass2PQC:       res.Pass2,
			Certificates:   res.Certs,
		})
		if g.PQCReadiness != grade.ReadinessBlockedMB {
			t.Fatalf("expected grade.ReadinessBlockedMB, got %+v", g)
		}
	})

	t.Run("reject_pqc_with_alert_40", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:          makeMockTLSConfig(cert, nil),
			rejectPQCWithAlert: 40,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    1 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil {
			t.Fatal("Pass2 is nil")
		}
		if res.Pass2.Status != "tls_alert" {
			t.Fatalf("expected Pass2.Status tls_alert, got %q (%s)", res.Pass2.Status, res.Pass2.Error)
		}
		if res.Pass2.TLSAlertCode == nil || *res.Pass2.TLSAlertCode != 40 {
			t.Fatalf("expected TLSAlertCode 40, got %v", res.Pass2.TLSAlertCode)
		}
		if res.Pass2.MiddleboxVerdict != "pqc_rejected_tls_alert" || res.MiddleboxVerdict != "pqc_rejected_tls_alert" {
			t.Fatalf("expected MiddleboxVerdict pqc_rejected_tls_alert, got p2=%q res=%q",
				res.Pass2.MiddleboxVerdict, res.MiddleboxVerdict)
		}
	})

	t.Run("classical_only_server", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig: makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    1 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil || res.Pass2.Status != "ok" {
			t.Fatalf("expected Pass2.Status ok, got %+v", res.Pass2)
		}
		if res.Pass2.CNSA2KEXSupported {
			t.Fatalf("expected CNSA2KEXSupported false")
		}
		if res.Pass2.MiddleboxVerdict != "none" || res.MiddleboxVerdict != "none" {
			t.Fatalf("classical-only server must not be middlebox: p2=%q res=%q",
				res.Pass2.MiddleboxVerdict, res.MiddleboxVerdict)
		}
	})

	t.Run("version_negotiation_only", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                  makeMockTLSConfig(cert, nil),
			sendVersionNegotiationOnly: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			ProbePQC:   true,
			Timeout:    1 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "protocol_mismatch" {
			t.Fatalf("expected Pass1.Status protocol_mismatch, got %q (%s)", res.Pass1.Status, res.Pass1.Error)
		}
		if res.Pass2 == nil || res.Pass2.Status != "skipped_pass1_failed" {
			t.Fatalf("expected Pass2.Status skipped_pass1_failed, got %+v", res.Pass2)
		}
	})
}

func TestQUICWireLimitPrecedence(t *testing.T) {
	t.Run("flood_udp_on_pqc", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:     makeMockTLSConfig(cert, nil),
			floodUDPOnPQC: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    2 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil || res.Pass2.Status != "wire_limit_exceeded" {
			t.Fatalf("expected Pass2.Status wire_limit_exceeded, got %+v", res.Pass2)
		}
		if res.Pass2.MiddleboxVerdict != "none" || res.MiddleboxVerdict != "none" {
			t.Fatalf("wire_limit_exceeded must never set middlebox verdict: p2=%q res=%q",
				res.Pass2.MiddleboxVerdict, res.MiddleboxVerdict)
		}
	})

	t.Run("crypto_gap_bomb_on_pqc", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:          makeMockTLSConfig(cert, nil),
			cryptoGapBombOnPQC: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    2 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil || res.Pass2.Status != "wire_limit_exceeded" {
			t.Fatalf("expected Pass2.Status wire_limit_exceeded, got %+v", res.Pass2)
		}
		if res.Pass2.MiddleboxVerdict != "none" || res.MiddleboxVerdict != "none" {
			t.Fatalf("wire_limit_exceeded must never set middlebox verdict: p2=%q res=%q",
				res.Pass2.MiddleboxVerdict, res.MiddleboxVerdict)
		}
	})
}

func TestCryptoReassemblerBoundsAndOrdering(t *testing.T) {
	t.Run("out_of_order_reassembly", func(t *testing.T) {
		r := quicwire.NewCryptoReassembler(MaxCryptoReassemblyBytes)
		ready, err := r.Add(3, []byte{1, 2, 3})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(ready) != 0 {
			t.Fatalf("expected empty ready before offset 0 arrives, got %d bytes", len(ready))
		}
		ready, err = r.Add(0, []byte{4, 5, 6})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []byte{4, 5, 6, 1, 2, 3}
		if !bytes.Equal(ready, want) {
			t.Fatalf("reassembled = %v, want %v", ready, want)
		}
	})

	t.Run("overlapping_duplicate_segments", func(t *testing.T) {
		r := quicwire.NewCryptoReassembler(MaxCryptoReassemblyBytes)
		ready, err := r.Add(0, []byte{1, 2, 3, 4, 5})
		if err != nil || !bytes.Equal(ready, []byte{1, 2, 3, 4, 5}) {
			t.Fatalf("initial add failed: ready=%v err=%v", ready, err)
		}
		// Partial overlap with already-delivered bytes (offsets 3..5 trimmed; offset 5..6 emitted).
		ready, err = r.Add(3, []byte{6, 7, 8})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !bytes.Equal(ready, []byte{8}) {
			t.Fatalf("expected only non-duplicate suffix [8], got %v", ready)
		}
		// Fully duplicate segment at offset 0.
		ready, err = r.Add(0, []byte{9, 9, 9})
		if err != nil || len(ready) != 0 {
			t.Fatalf("expected 0 bytes on duplicate, got len=%d err=%v", len(ready), err)
		}
	})

	t.Run("exact_max_boundary", func(t *testing.T) {
		r := quicwire.NewCryptoReassembler(MaxCryptoReassemblyBytes)
		data := make([]byte, MaxCryptoReassemblyBytes)
		ready, err := r.Add(0, data)
		if err != nil || len(ready) != MaxCryptoReassemblyBytes {
			t.Fatalf("exact boundary failed: len=%d err=%v", len(ready), err)
		}
	})

	t.Run("offset_len_exceeds_max", func(t *testing.T) {
		r := quicwire.NewCryptoReassembler(MaxCryptoReassemblyBytes)
		_, err := r.Add(MaxCryptoReassemblyBytes, []byte{1})
		if !errors.Is(err, wireguard.ErrReadLimitExceeded) {
			t.Fatalf("expected wireguard.ErrReadLimitExceeded, got %v", err)
		}
	})

	t.Run("uint64_overflow_offset", func(t *testing.T) {
		r := quicwire.NewCryptoReassembler(MaxCryptoReassemblyBytes)
		_, err := r.Add(^uint64(0), []byte{1})
		if !errors.Is(err, wireguard.ErrReadLimitExceeded) {
			t.Fatalf("expected wireguard.ErrReadLimitExceeded, got %v", err)
		}
	})

	t.Run("too_many_sparse_fragments", func(t *testing.T) {
		r := quicwire.NewCryptoReassembler(MaxCryptoReassemblyBytes)
		// Start at offset 10 so none are contiguous with offset 0.
		for i := 1; i <= quicwire.MaxCryptoSegments; i++ {
			off := uint64(i) * 10
			if _, err := r.Add(off, []byte{byte(i)}); err != nil {
				t.Fatalf("unexpected error at segment %d: %v", i, err)
			}
		}
		_, err := r.Add(uint64(quicwire.MaxCryptoSegments+1)*10, []byte{99})
		if !errors.Is(err, wireguard.ErrReadLimitExceeded) {
			t.Fatalf("expected wireguard.ErrReadLimitExceeded for >MaxCryptoSegments, got %v", err)
		}
	})
}

func TestMalformedPacketsZeroPanics(t *testing.T) {
	pair, err := quicwire.DeriveInitialSecrets([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	if err != nil {
		t.Fatalf("DeriveInitialSecrets: %v", err)
	}

	tests := []struct {
		name string
		fn   func() error
	}{
		{"empty_datagram", func() error { _, _, err := quicwire.ParseNextPacket(nil); return err }},
		{"truncated_long_header", func() error { _, _, err := quicwire.ParseNextPacket([]byte{0xc0, 0x00}); return err }},
		{"bad_varint_empty", func() error { _, _, err := quicwire.ReadVarint(nil); return err }},
		{"bad_varint_truncated_8byte", func() error { _, _, err := quicwire.ReadVarint([]byte{0xc0, 0x01, 0x02}); return err }},
		{"initial_length_below_hp_sample", func() error {
			pkt := []byte{
				0xc0, 0x00, 0x00, 0x00, 0x01, // Initial v1
				0x04, 1, 2, 3, 4,             // DCID
				0x04, 5, 6, 7, 8,             // SCID
				0x00,                         // Token len 0
				0x0a,                         // Length = 10 (< 20 HP sample minimum)
				0, 1, 2, 3, 4, 5, 6, 7, 8, 9,
			}
			_, _, err := quicwire.ParseNextPacket(pkt)
			return err
		}},
		{"unprotect_truncated_hp_sample", func() error {
			_, _, _, err := pair.Server.UnprotectPacket([]byte{0xc0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00}, 5, -1)
			return err
		}},
		{"unprotect_invalid_reserved_bits", func() error {
			// Build a valid Initial packet, then mutate reserved bits in the unprotected header
			// before protecting via manual HP mask so UnprotectPacket catches reserved bits != 0.
			hdr := []byte{
				0xcc, 0x00, 0x00, 0x00, 0x01, // Reserved bits 0x0c set!
				0x04, 1, 2, 3, 4,
				0x04, 5, 6, 7, 8,
				0x00,
				0x16, // len = 22 (2 PN + 4 pay + 16 tag)
				0x00, 0x01,
			}
			wire, perr := pair.Server.ProtectPacket(hdr, []byte{0x01, 0x00, 0x00, 0x00}, len(hdr)-2, 1)
			if perr != nil {
				return perr
			}
			_, _, _, err := pair.Server.UnprotectPacket(wire, len(hdr)-2, -1)
			return err
		}},
		{"huge_ack_range_count", func() error {
			var b []byte
			b = append(b, 0x02) // ACK
			b, _ = quicwire.AppendVarint(b, 10)
			b, _ = quicwire.AppendVarint(b, 0)
			b, _ = quicwire.AppendVarint(b, quicwire.MaxAckRanges+1)
			b, _ = quicwire.AppendVarint(b, 0)
			_, err := quicwire.ParseFrames(b)
			return err
		}},
		{"truncated_crypto_frame", func() error {
			_, err := quicwire.ParseFrames([]byte{0x06, 0x00, 0x10, 0xaa, 0xbb})
			return err
		}},
		{"truncated_connection_close", func() error {
			_, err := quicwire.ParseFrames([]byte{0x1c, 0x00, 0x00, 0x08, 'a', 'b'})
			return err
		}},
		{"truncated_new_connection_id", func() error {
			_, err := quicwire.ParseFrames([]byte{0x18, 0x01, 0x00, 0x08, 1, 2, 3})
			return err
		}},
		{"unknown_frame_type", func() error {
			_, err := quicwire.ParseFrames([]byte{0x3f})
			return err
		}},
		{"bogus_packet_number_bits", func() error {
			_, err := quicwire.DecodePacketNumber(0, 0, 10)
			return err
		}},
		{"malformed_client_hello", func() error {
			_, err := tlswire.RewriteClientHelloCipherSuites([]byte{0x01, 0x00, 0x00, 0x01}, []uint16{tls.TLS_AES_256_GCM_SHA384})
			return err
		}},
		{"malformed_server_hello", func() error {
			_, _, _, err := tlswire.ParseServerHelloCipher([]byte{0x02, 0x00, 0x00, 0x01, 0x00})
			return err
		}},
		{"truncated_retry_packet", func() error {
			return quicwire.VerifyRetryIntegrityTag([]byte{1, 2, 3, 4, 5, 6, 7, 8}, []byte{0xf0, 0x00})
		}},
		{"oversized_dcid_packet", func() error {
			pkt := make([]byte, 64)
			pkt[0] = 0xc0
			binary.BigEndian.PutUint32(pkt[1:5], quicwire.Version1)
			pkt[5] = 21 // > MaxCIDLen (20)
			_, _, err := quicwire.ParseNextPacket(pkt)
			return err
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panic in %s: %v", tc.name, r)
				}
			}()
			if err := tc.fn(); err == nil {
				t.Fatalf("expected non-nil error for malformed input %s", tc.name)
			}
		})
	}
}

func TestExcludeDialerControlZeroUDPPackets(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cert, roots := makeECDSATestCert(t)
	srv := startMockQUICServer(t, mockQUICServerConfig{
		tlsConfig: makeMockTLSConfig(cert, nil),
	})
	dialer := newExcludingDialer("127.0.0.1")
	res := Probe(ctx, Options{
		DialAddr:   srv.addr,
		Dialer:     dialer,
		ServerName: "quic.localhost",
		ProbePQC:   true,
		Timeout:    1 * time.Second,
		RootCAs:    roots,
	})
	if res.Pass1.Status != "connect_error" {
		t.Fatalf("Pass1 expected connect_error, got %q (%s)", res.Pass1.Status, res.Pass1.Error)
	}
	if res.Pass2 == nil || res.Pass2.Status != "skipped_pass1_failed" {
		t.Fatalf("Pass2 expected skipped_pass1_failed, got %+v", res.Pass2)
	}
	if rx := srv.totalRxDatagrams.Load(); rx != 0 {
		t.Fatalf("SEC-11 violation: expected 0 UDP packets sent to excluded IP, got %d", rx)
	}
}

func TestTargetBudgetSubPhaseCarving(t *testing.T) {
	ctx := context.Background()
	budget := newTestBudget(ctx, 1200*time.Millisecond)
	defer budget.Cancel()
	cert, roots := makeECDSATestCert(t)
	srv := startMockQUICServer(t, mockQUICServerConfig{
		tlsConfig:                 makeMockTLSConfig(cert, nil),
		enforceInitialSize:        true,
		dropSecondInitialDatagram: true,
	})
	res := Probe(ctx, Options{
		DialAddr:   srv.addr,
		ServerName: "quic.localhost",
		VerifyHost: "quic.localhost",
		ProbePQC:   true,
		Timeout:    350 * time.Millisecond,
		Budget:     budget,
		RootCAs:    roots,
	})
	if res.Pass1.Status != "ok" {
		t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
	}
	if res.Pass2 == nil {
		t.Fatal("Pass2 is nil")
	}
	if res.Pass2.MiddleboxVerdict != "quic_udp_fragmentation_drop" {
		t.Fatalf("expected MiddleboxVerdict quic_udp_fragmentation_drop, got %q (ctrl=%+v)",
			res.Pass2.MiddleboxVerdict, res.Pass2.ControlProbe)
	}
	if res.Pass2.ControlProbe == nil || !res.Pass2.ControlProbe.Executed {
		t.Fatalf("expected ControlProbe.Executed==true under TargetBudget carving, got %+v", res.Pass2.ControlProbe)
	}
}

// --- A1-01: O(N^2) CRYPTO Reassembly DoS & Per-Packet CRYPTO Frame Cap ---

func TestA101CryptoReassemblerNoQuadraticDoS(t *testing.T) {
	t.Run("256KiB_segment_plus_10000_overlapping_1byte_frames", func(t *testing.T) {
		r := quicwire.NewCryptoReassembler(MaxCryptoReassemblyBytes)
		big := bytes.Repeat([]byte{0xab}, MaxCryptoReassemblyBytes-1)
		if ready, err := r.Add(1, big); err != nil || len(ready) != 0 {
			t.Fatalf("initial 256KiB-1 segment: len=%d err=%v", len(ready), err)
		}

		one := []byte{0xcd}
		start := time.Now()
		for range 10000 {
			ready, err := r.Add(1, one)
			if err != nil || len(ready) != 0 {
				t.Fatalf("overlapping 1-byte frame failed: len=%d err=%v", len(ready), err)
			}
		}
		if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
			t.Fatalf("10,000 overlapping 1-byte CRYPTO frames took %v (want < 100ms)", elapsed)
		}

		// Verify O(1) zero-allocation short-circuit on fully covered sub-range.
		rAlloc := quicwire.NewCryptoReassembler(MaxCryptoReassemblyBytes)
		if _, err := rAlloc.Add(1, big); err != nil {
			t.Fatal(err)
		}
		allocs := testing.AllocsPerRun(100, func() {
			if _, err := rAlloc.Add(1, one); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
		if allocs != 0 {
			t.Fatalf("expected 0 allocs on fully covered sub-range, got %v", allocs)
		}

		// Delivering offset 0 drains the exact 256 KiB stream with original bytes preserved.
		ready, err := r.Add(0, []byte{0x01})
		if err != nil || len(ready) != MaxCryptoReassemblyBytes {
			t.Fatalf("final drain: len=%d err=%v", len(ready), err)
		}
		if ready[0] != 0x01 || ready[1] != 0xab || ready[len(ready)-1] != 0xab {
			t.Fatalf("corrupted reassembled bytes: [0]=0x%02x [1]=0x%02x [last]=0x%02x",
				ready[0], ready[1], ready[len(ready)-1])
		}
	})

	t.Run("reverse_ordered_4096_single_byte_segments", func(t *testing.T) {
		r := quicwire.NewCryptoReassembler(MaxCryptoReassemblyBytes)
		start := time.Now()
		for off := uint64(4096); off >= 1; off-- {
			ready, err := r.Add(off, []byte{byte(off & 0xff)})
			if err != nil || len(ready) != 0 {
				t.Fatalf("reverse segment offset %d: len=%d err=%v", off, len(ready), err)
			}
		}
		if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
			t.Fatalf("4,096 reverse-ordered 1-byte segments took %v (want < 100ms)", elapsed)
		}
		ready, err := r.Add(0, []byte{0x00})
		if err != nil || len(ready) != 4097 {
			t.Fatalf("final drain: len=%d err=%v", len(ready), err)
		}
		for i := range 4097 {
			if ready[i] != byte(i&0xff) {
				t.Fatalf("byte mismatch at offset %d: got 0x%02x, want 0x%02x", i, ready[i], byte(i&0xff))
			}
		}
	})

	t.Run("cumulative_input_exceeding_2x_cap_fails_closed", func(t *testing.T) {
		r := quicwire.NewCryptoReassembler(MaxCryptoReassemblyBytes)
		chunk := make([]byte, 4096)
		var lastErr error
		for range 200 {
			if _, err := r.Add(1, chunk); err != nil {
				lastErr = err
				break
			}
		}
		if !errors.Is(lastErr, wireguard.ErrReadLimitExceeded) {
			t.Fatalf("expected wireguard.ErrReadLimitExceeded on >2x cumulative CRYPTO input, got %v", lastErr)
		}
	})

	t.Run("per_packet_crypto_frame_cap_fails_closed", func(t *testing.T) {
		var payload []byte
		for i := range quicwire.MaxCryptoFramesPerPacket + 1 {
			var err error
			payload, err = quicwire.AppendCryptoFrame(payload, uint64(i), []byte{'x'})
			if err != nil {
				t.Fatal(err)
			}
		}
		_, err := quicwire.ParseFrames(payload)
		if !errors.Is(err, wireguard.ErrReadLimitExceeded) {
			t.Fatalf("expected wireguard.ErrReadLimitExceeded on >%d CRYPTO frames in one packet, got %v",
				quicwire.MaxCryptoFramesPerPacket, err)
		}
	})
}

// --- A1-02: False quic_anti_amplification_stall on Retry / Initial ACK / Junk UDP ---

func TestA102NoFalseAntiAmplificationStallOnRetryAckOrJunk(t *testing.T) {
	t.Run("retry_plus_drop_second_initial_datagram", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                 makeMockTLSConfig(cert, nil),
			enforceInitialSize:        true,
			requireRetry:              true,
			dropSecondInitialDatagram: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    300 * time.Millisecond,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil || res.Pass2.MiddleboxVerdict != "quic_udp_fragmentation_drop" {
			t.Fatalf("expected quic_udp_fragmentation_drop (never quic_anti_amplification_stall), got Pass2=%+v", res.Pass2)
		}
		if res.Pass2.ControlProbe == nil || !res.Pass2.ControlProbe.Executed {
			t.Fatalf("expected ControlProbe executed after Retry-only drop, got %+v", res.Pass2.ControlProbe)
		}
	})

	t.Run("retry_plus_drop_pqc_initial", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:          makeMockTLSConfig(cert, nil),
			enforceInitialSize: true,
			requireRetry:       true,
			dropPQCInitial:     true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    300 * time.Millisecond,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil || res.Pass2.MiddleboxVerdict != "pqc_codepoint_intolerance" {
			t.Fatalf("expected pqc_codepoint_intolerance (never quic_anti_amplification_stall), got Pass2=%+v", res.Pass2)
		}
		if res.Pass2.ControlProbe == nil || res.Pass2.ControlProbe.Status != "server_hello" {
			t.Fatalf("expected ControlProbe server_hello, got %+v", res.Pass2.ControlProbe)
		}
	})

	t.Run("initial_ack_only_on_datagram1_while_datagram2_dropped", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                 makeMockTLSConfig(cert, nil),
			enforceInitialSize:        true,
			dropSecondInitialDatagram: true,
			sendAckOnlyOnFirstInitial: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    300 * time.Millisecond,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil || res.Pass2.MiddleboxVerdict != "quic_udp_fragmentation_drop" {
			t.Fatalf("expected quic_udp_fragmentation_drop (never quic_anti_amplification_stall), got Pass2=%+v", res.Pass2)
		}
		if res.Pass2.ControlProbe == nil || !res.Pass2.ControlProbe.Executed {
			t.Fatalf("expected ControlProbe executed on Initial ACK-only drop, got %+v", res.Pass2.ControlProbe)
		}
	})

	t.Run("junk_udp_on_pqc_drop_runs_control_probe", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:        makeMockTLSConfig(cert, nil),
			dropPQCInitial:   true,
			sendJunkUDPOnPQC: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    300 * time.Millisecond,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil || res.Pass2.MiddleboxVerdict != "pqc_codepoint_intolerance" {
			t.Fatalf("expected pqc_codepoint_intolerance despite junk UDP, got Pass2=%+v", res.Pass2)
		}
	})
}

// --- A1-03: PQC-Only QUIC wire_limit_exceeded Must Never Promote Pass 1 ---

func TestA103PQCOnlyQUICWireLimitNeverPromotesPass1(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	mlCert, mlRoots, _ := makeMLDSA87ThreeCertChain(t)
	srv := startMockQUICServer(t, mockQUICServerConfig{
		tlsConfig:        makeMockTLSConfig(mlCert, []tls.CurveID{tls.SecP384r1MLKEM1024}),
		floodUDPOnAES256: true,
	})

	res := Probe(ctx, Options{
		DialAddr:   srv.addr,
		ServerName: "quic.localhost",
		VerifyHost: "quic.localhost",
		ProbePQC:   true,
		Timeout:    2 * time.Second,
		RootCAs:    mlRoots,
	})
	if res.Pass1.Status != "tls_alert" {
		t.Fatalf("Pass1.Status = %q, want tls_alert (must never promote Pass1 on wire_limit_exceeded)", res.Pass1.Status)
	}
	if res.Pass1.TLS != nil {
		t.Fatalf("Pass1.TLS = %+v, want nil", res.Pass1.TLS)
	}
	if len(res.Certs) != 0 {
		t.Fatalf("expected 0 certs when Pass1 promotion aborted, got %d", len(res.Certs))
	}
	if res.Pass2 == nil || res.Pass2.Status != "wire_limit_exceeded" {
		t.Fatalf("Pass2 = %+v, want wire_limit_exceeded", res.Pass2)
	}
	if res.Pass2.MiddleboxVerdict != "none" || res.MiddleboxVerdict != "none" {
		t.Fatalf("MiddleboxVerdict must be none on wire_limit_exceeded: p2=%q res=%q",
			res.Pass2.MiddleboxVerdict, res.MiddleboxVerdict)
	}
	if res.Pass2.NegotiatedVersion != "" || res.Pass2.NegotiatedCipherSuite != "" ||
		res.Pass2.NegotiatedCurveID != "" || res.Pass2.CNSA2KEXProbeCurveID != "" ||
		res.Pass2.CNSA2KEXSupported || res.Pass2.AES256GCMSupported != nil {
		t.Fatalf("expected all Pass2 negotiated fields cleared, got %+v", res.Pass2)
	}
	g := grade.Evaluate(&schema.ScanRecord{
		Target:         schema.TargetInfo{Protocol: schema.ProtocolQUIC},
		Pass1Classical: res.Pass1,
		Pass2PQC:       res.Pass2,
		Certificates:   res.Certs,
	})
	if g.PQCReadiness != grade.ReadinessError || g.MiddleboxStatus != "none" || g.CNSA2Compliant {
		t.Fatalf("grade.Evaluate = %+v, want ReadinessError + MiddleboxStatus=none + CNSA2Compliant=false", g)
	}
}

// --- A1-05: PQC-Only QUIC AES256GCMSupported, CurveP521, VersionNegotiation ---

func TestA105PQCOnlyAES256CurveP521AndVersionNegotiation(t *testing.T) {
	t.Run("pqc_only_secp384r1mlkem1024_aes256_hrr", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		mlCert, mlRoots, _ := makeMLDSA87ThreeCertChain(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:          makeMockTLSConfig(mlCert, []tls.CurveID{tls.SecP384r1MLKEM1024}),
			enforceInitialSize: true,
		})

		// Direct probeQUICAES256Support exercises the single-datagram X25519 key_share + all-8
		// supported_groups ClientHello triggering TLS 1.3 HRR with 0x1302 from the PQC-only server.
		subCtx, subCancel := context.WithTimeout(ctx, 2*time.Second)
		supported, err := probeQUICAES256Support(subCtx, ctx, &net.Dialer{}, srv.addr, "quic.localhost", []string{"h3"})
		subCancel()
		if err != nil || !supported {
			t.Fatalf("probeQUICAES256Support on PQC-only server = (%v, %v), want (true, nil)", supported, err)
		}

		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    2 * time.Second,
			RootCAs:    mlRoots,
		})
		if res.Pass1.Status != "ok" || res.Pass2 == nil || res.Pass2.Status != "ok" {
			t.Fatalf("expected PQC-only Probe success, got p1=%+v p2=%+v", res.Pass1, res.Pass2)
		}
		if res.Pass2.AES256GCMSupported == nil || !*res.Pass2.AES256GCMSupported {
			t.Fatalf("expected AES256GCMSupported == true for PQC-only SecP384r1MLKEM1024 server, got %v", res.Pass2.AES256GCMSupported)
		}
	})

	t.Run("curve_p521_only_server", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:          makeMockTLSConfig(cert, []tls.CurveID{tls.CurveP521}),
			enforceInitialSize: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    2 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" || res.Pass1.TLS == nil || res.Pass1.TLS.CurveID != tls.CurveP521.String() {
			t.Fatalf("Pass1 CurveP521-only failed: %+v", res.Pass1)
		}
		if res.Pass2 == nil || res.Pass2.Status != "ok" || res.Pass2.NegotiatedCurveID != tls.CurveP521.String() {
			t.Fatalf("Pass2 CurveP521-only failed: %+v", res.Pass2)
		}
		if res.Pass2.AES256GCMSupported == nil || !*res.Pass2.AES256GCMSupported {
			t.Fatalf("expected AES256GCMSupported == true for CurveP521-only server, got %v", res.Pass2.AES256GCMSupported)
		}
	})

	t.Run("version_negotiation_on_aes256_probe_returns_protocol_mismatch", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cert, _ := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                  makeMockTLSConfig(cert, nil),
			sendVersionNegotiationOnly: true,
		})
		start := time.Now()
		subCtx, subCancel := context.WithTimeout(ctx, 2*time.Second)
		supported, err := probeQUICAES256Support(subCtx, ctx, &net.Dialer{}, srv.addr, "quic.localhost", []string{"h3"})
		subCancel()
		if time.Since(start) >= time.Second {
			t.Fatalf("probeQUICAES256Support did not fail immediately on VersionNegotiation (%v)", time.Since(start))
		}
		if supported || !errors.Is(err, quicwire.ErrProtocolMismatch) {
			t.Fatalf("probeQUICAES256Support on VersionNegotiation = (%v, %v), want (false, ErrProtocolMismatch)", supported, err)
		}
	})
}

// --- A1-06: Retry Token Cap (<= 512 B) & Bounded ACK Frame Encoding (<= 256 B) ---

func TestA106RetryTokenCapAndBoundedAckEncoding(t *testing.T) {
	for _, tokLen := range []int{513, 1110, 1120} {
		t.Run(fmt.Sprintf("oversized_retry_token_%dB", tokLen), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			cert, roots := makeECDSATestCert(t)
			srv := startMockQUICServer(t, mockQUICServerConfig{
				tlsConfig:     makeMockTLSConfig(cert, nil),
				requireRetry:  true,
				retryTokenLen: tokLen,
			})
			res := Probe(ctx, Options{
				DialAddr:   srv.addr,
				ServerName: "quic.localhost",
				VerifyHost: "quic.localhost",
				ProbePQC:   true,
				Timeout:    1 * time.Second,
				RootCAs:    roots,
			})
			if res.Pass1.Status != "protocol_mismatch" {
				t.Fatalf("token=%dB: Pass1.Status=%q (%s), want protocol_mismatch", tokLen, res.Pass1.Status, res.Pass1.Error)
			}
			if rx := srv.totalRxDatagrams.Load(); rx > 2 {
				t.Fatalf("token=%dB: amplification violation: server received %d datagrams (want <= 2)", tokLen, rx)
			}
		})
	}

	t.Run("ack_tracker_256_sparse_pns_bounded_to_256B_and_1200B_packets", func(t *testing.T) {
		at := quicwire.NewAckTracker()
		for i := range 256 {
			at.Record(uint64(i) * (1 << 20))
		}
		ackBytes, err := at.AppendAckFrame(nil)
		if err != nil {
			t.Fatalf("AppendAckFrame: %v", err)
		}
		if len(ackBytes) > quicwire.MaxAckFrameBytes {
			t.Fatalf("ACK frame len=%d exceeds %d B cap", len(ackBytes), quicwire.MaxAckFrameBytes)
		}
		if _, err := quicwire.ParseFrames(ackBytes); err != nil {
			t.Fatalf("encoded bounded ACK frame failed ParseFrames: %v", err)
		}

		// Verify bounded ACK fits in a 1,200 B Initial packet with max 512 B Retry token + 20 B CIDs.
		dcid := bytes.Repeat([]byte{0x11}, quicwire.MaxCIDLen)
		scid := bytes.Repeat([]byte{0x22}, quicwire.MaxCIDLen)
		token := bytes.Repeat([]byte{0x33}, maxRetryTokenLen)
		secrets, err := quicwire.DeriveInitialSecrets(dcid)
		if err != nil {
			t.Fatal(err)
		}
		initPkt, err := quicwire.BuildInitialPacket(secrets.Client, dcid, scid, token, 1, 2, ackBytes, MaxInitialDatagramSize)
		if err != nil {
			t.Fatalf("BuildInitialPacket with 512B token + bounded ACK: %v", err)
		}
		if len(initPkt) != MaxInitialDatagramSize {
			t.Fatalf("Initial packet len=%d, want %d", len(initPkt), MaxInitialDatagramSize)
		}

		// Verify bounded ACK + Handshake packet fits strictly within 1,200 B.
		hsPkt, err := quicwire.BuildHandshakePacket(secrets.Client, dcid, scid, 1, 2, ackBytes)
		if err != nil {
			t.Fatalf("BuildHandshakePacket with bounded ACK: %v", err)
		}
		if len(hsPkt) > MaxInitialDatagramSize {
			t.Fatalf("Handshake packet len=%d exceeds %d B", len(hsPkt), MaxInitialDatagramSize)
		}
	})
}

// --- A1-07 (+ P3 adoptedServerCID): Strict Server Packet Validation, Deep-Copy, TLS 1.3 & PQC-Only Drop Parity ---

func TestA107StrictPacketValidationDeepCopyLateRetryAndPQCOnlyDrop(t *testing.T) {
	t.Run("malformed_initial_frame_does_not_poison_ack_or_scid", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                             makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
			sendMalformedInitialBeforeServerHello: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   false,
			Timeout:    2 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("expected handshake to ignore malformed Initial packet and succeed, got %+v", res.Pass1)
		}
	})

	t.Run("discard_server_initial_with_token_or_wrong_dcid_and_wrong_dcid_hs", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                           makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
			sendInvalidPacketsBeforeServerHello: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   false,
			Timeout:    2 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("expected invalid token/wrong-DCID server packets discarded cleanly, got %+v", res.Pass1)
		}
	})

	t.Run("pending_hs_pkts_deep_copy_survives_udp_buf_overwrite", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                      makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
			sendHandshakeBeforeServerHello: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   false,
			Timeout:    2 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("expected queued out-of-order Handshake packets to survive UDP buffer overwrite, got %+v", res.Pass1)
		}
	})

	t.Run("control_probe_rejects_tls12_server_hello", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cert, _ := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:            makeMockTLSConfig(cert, nil),
			sendTLS12ServerHello: true,
		})
		subCtx, subCancel := context.WithTimeout(ctx, 2*time.Second)
		ctrl := runQUICControlProbe(subCtx, ctx, &net.Dialer{}, srv.addr, "quic.localhost", []string{"h3"})
		subCancel()
		if ctrl.Status != "protocol_mismatch" {
			t.Fatalf("runQUICControlProbe on TLS 1.2 ServerHello: status=%q (%s), want protocol_mismatch",
				ctrl.Status, ctrl.Error)
		}
	})

	t.Run("late_retry_after_initial_fragment_ignored_in_control_and_aes256", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, _ := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                         makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
			sendLateRetryAfterInitialFragment: true,
		})

		cCtx, cCancel := context.WithTimeout(ctx, 2*time.Second)
		ctrl := runQUICControlProbe(cCtx, ctx, &net.Dialer{}, srv.addr, "quic.localhost", []string{"h3"})
		cCancel()
		if ctrl.Status != "server_hello" {
			t.Fatalf("runQUICControlProbe with late Retry after Initial fragment: status=%q (%s), want server_hello",
				ctrl.Status, ctrl.Error)
		}

		aCtx, aCancel := context.WithTimeout(ctx, 2*time.Second)
		supported, err := probeQUICAES256Support(aCtx, ctx, &net.Dialer{}, srv.addr, "quic.localhost", []string{"h3"})
		aCancel()
		if err != nil || !supported {
			t.Fatalf("probeQUICAES256Support with late Retry after Initial fragment = (%v, %v), want (true, nil)",
				supported, err)
		}
	})

	t.Run("pqc_only_cnsa2_drop_invokes_classify_pass2_drop", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:        makeMockTLSConfig(cert, []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768}),
			dropCNSA2Initial: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    300 * time.Millisecond,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" || res.Pass2 == nil || res.Pass2.Status != "ok" {
			t.Fatalf("expected PQC-only fallback to succeed on X25519MLKEM768, got p1=%+v p2=%+v", res.Pass1, res.Pass2)
		}
		if res.Pass2.CNSA2KEXSupported {
			t.Fatalf("expected CNSA2KEXSupported=false when CNSA2 Initial dropped")
		}
		if res.Pass2.ControlProbe == nil || !res.Pass2.ControlProbe.Executed {
			t.Fatalf("expected classifyQUICPass2Drop to execute ControlProbe in probePQCOnlyQUIC, got %+v", res.Pass2.ControlProbe)
		}
		if res.Pass2.MiddleboxVerdict != "pqc_codepoint_intolerance" || res.MiddleboxVerdict != "pqc_codepoint_intolerance" {
			t.Fatalf("expected pqc_codepoint_intolerance from probePQCOnlyQUIC drop classification, got p2=%q res=%q",
				res.Pass2.MiddleboxVerdict, res.MiddleboxVerdict)
		}
	})
}

// --- A2-01: QUIC TargetBudget Expiry & Non-Timeout Drop Never Fabricate Verdicts ---

func TestA201QUICBudgetExpiryAndNonTimeoutNeverFabricateVerdicts(t *testing.T) {
	t.Run("budget_expires_mid_control_probe_emits_inconclusive", func(t *testing.T) {
		ctx := context.Background()
		budget := wireguard.NewTargetBudget(ctx, 5*time.Second)
		defer budget.Cancel()
		budget.Start()

		cert, roots := makeECDSATestCert(t)
		var dropCalls atomic.Int32
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                 makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
			enforceInitialSize:        true,
			dropSecondInitialDatagram: true,
			onDropSecondInitialDatagram: func() {
				// 1st drop = Pass 2 PQC multi-datagram flight; 2nd drop = ControlProbe 2-datagram flight.
				// Expire TargetBudget while ControlProbe is awaiting a reply.
				if dropCalls.Add(1) >= 2 {
					budget.Deduct(10 * time.Hour)
				}
			},
		})

		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    250 * time.Millisecond,
			Budget:     budget,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil || res.Pass2.ControlProbe == nil || !res.Pass2.ControlProbe.Executed {
			t.Fatalf("expected ControlProbe executed, got Pass2=%+v", res.Pass2)
		}
		if res.Pass2.MiddleboxVerdict != "inconclusive" || res.MiddleboxVerdict != "inconclusive" {
			t.Fatalf("expected inconclusive when TargetBudget expires mid-ControlProbe, got p2=%q res=%q",
				res.Pass2.MiddleboxVerdict, res.MiddleboxVerdict)
		}
	})

	t.Run("budget_expires_mid_pass2_after_server_hello_emits_inconclusive", func(t *testing.T) {
		ctx := context.Background()
		budget := wireguard.NewTargetBudget(ctx, 5*time.Second)
		defer budget.Cancel()
		budget.Start()

		cert, roots := makeECDSATestCert(t)
		var once sync.Once
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:               makeMockTLSConfig(cert, nil),
			enforceInitialSize:      true,
			stallAfterServerInitial: true,
			onPass2AfterServerHello: func() {
				// Expire TargetBudget right after ServerHello is queued on Pass 2.
				once.Do(func() {
					budget.Deduct(10 * time.Hour)
				})
			},
		})

		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    300 * time.Millisecond,
			Budget:     budget,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil || res.Pass2.MiddleboxVerdict != "inconclusive" || res.MiddleboxVerdict != "inconclusive" {
			t.Fatalf("expected inconclusive when TargetBudget expires mid-Pass2 after ServerHello, got Pass2=%+v res=%q",
				res.Pass2, res.MiddleboxVerdict)
		}
	})

	t.Run("reset_after_server_hello_never_fabricates_anti_amp_stall", func(t *testing.T) {
		p2 := &schema.Pass2Result{MiddleboxVerdict: "none"}
		dropRes := handshakeOutcome{
			serverHelloReceived: true,
			serverCryptoBytes:   128,
			txBytes:             2400,
			rxBytes:             1200,
			retryCount:          0,
			err:                 syscall.ECONNRESET,
		}
		classifyQUICPass2Drop(
			context.Background(),
			Options{},
			&net.Dialer{},
			"127.0.0.1:443",
			"quic.localhost",
			[]string{"h3"},
			200*time.Millisecond,
			func(d time.Duration, _ float64) (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), d)
			},
			dropRes,
			p2,
		)
		if p2.MiddleboxVerdict != "inconclusive" {
			t.Fatalf("reset after ServerHello got verdict %q, want inconclusive (never quic_anti_amplification_stall)", p2.MiddleboxVerdict)
		}
	})
}

// --- A2-02: Normal Pass 2 Secondary wire_limit_exceeded Must Zero All Negotiated Fields ---

func TestNormalPass2SecondaryWireLimitClearsNegotiatedFields(t *testing.T) {
	t.Run("secondary_aes256_flood_clears_negotiated_fields", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()

		mlCert, mlRoots, _ := makeMLDSA87ThreeCertChain(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:        makeMockTLSConfig(mlCert, []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519}),
			floodUDPOnAES256: true,
		})

		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    2 * time.Second,
			RootCAs:    mlRoots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1.Status = %q, want ok", res.Pass1.Status)
		}
		if res.Pass2 == nil || res.Pass2.Status != "wire_limit_exceeded" {
			t.Fatalf("Pass2 = %+v, want Status=wire_limit_exceeded", res.Pass2)
		}
		if res.Pass2.MiddleboxVerdict != "none" || res.MiddleboxVerdict != "none" {
			t.Fatalf("MiddleboxVerdict must be none: p2=%q res=%q", res.Pass2.MiddleboxVerdict, res.MiddleboxVerdict)
		}
		if res.Pass2.NegotiatedVersion != "" || res.Pass2.NegotiatedCipherSuite != "" ||
			res.Pass2.NegotiatedCurveID != "" || res.Pass2.CNSA2KEXProbeCurveID != "" ||
			res.Pass2.CNSA2KEXSupported || res.Pass2.AES256GCMSupported != nil ||
			res.Pass2.DowngradeDetected {
			t.Fatalf("expected ALL Pass2 negotiated fields zeroed on wire_limit_exceeded, got %+v", res.Pass2)
		}
		g := grade.Evaluate(&schema.ScanRecord{
			Target:         schema.TargetInfo{Protocol: schema.ProtocolQUIC},
			Pass1Classical: res.Pass1,
			Pass2PQC:       res.Pass2,
			Certificates:   res.Certs,
		})
		if g.KEXGrade != grade.KEXClassicalDeprecated || g.MiddleboxStatus != "none" ||
			g.CNSA2Compliant || g.PQCReadiness == grade.ReadinessCNSA20 ||
			g.PQCReadiness == grade.ReadinessHybridFull || g.PQCReadiness == grade.ReadinessBlockedMB {
			t.Fatalf("grade.Evaluate = %+v, want KEXGrade=CLASSICAL_DEPRECATED + MiddleboxStatus=none + CNSA2Compliant=false", g)
		}
	})

	t.Run("secondary_cnsa2_flood_clears_negotiated_fields", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()

		mlCert, mlRoots, _ := makeMLDSA87ThreeCertChain(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:       makeMockTLSConfig(mlCert, []tls.CurveID{tls.X25519MLKEM768, tls.X25519}),
			floodUDPOnCNSA2: true,
		})

		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    2 * time.Second,
			RootCAs:    mlRoots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1.Status = %q, want ok", res.Pass1.Status)
		}
		if res.Pass2 == nil || res.Pass2.Status != "wire_limit_exceeded" ||
			res.Pass2.MiddleboxVerdict != "none" || res.MiddleboxVerdict != "none" {
			t.Fatalf("Pass2 = %+v res.MiddleboxVerdict=%q, want wire_limit_exceeded + none", res.Pass2, res.MiddleboxVerdict)
		}
		if res.Pass2.NegotiatedVersion != "" || res.Pass2.NegotiatedCipherSuite != "" ||
			res.Pass2.NegotiatedCurveID != "" || res.Pass2.CNSA2KEXProbeCurveID != "" ||
			res.Pass2.CNSA2KEXSupported || res.Pass2.AES256GCMSupported != nil ||
			res.Pass2.DowngradeDetected {
			t.Fatalf("expected ALL Pass2 negotiated fields zeroed on CNSA2 wire_limit_exceeded, got %+v", res.Pass2)
		}
	})
}

// --- A2-04: RFC 9000 §6.2 Version Negotiation Validation ---

func TestQUICVersionNegotiationRFC9000Validation(t *testing.T) {
	discardCases := []struct {
		name string
		cfg  func(cert tls.Certificate) mockQUICServerConfig
	}{
		{
			name: "late_vn_after_initial_fragment_discarded",
			cfg: func(cert tls.Certificate) mockQUICServerConfig {
				return mockQUICServerConfig{
					tlsConfig:                      makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
					sendLateVNAfterInitialFragment: true,
				}
			},
		},
		{
			name: "wrong_cid_vn_discarded",
			cfg: func(cert tls.Certificate) mockQUICServerConfig {
				return mockQUICServerConfig{
					tlsConfig:                       makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
					sendWrongCIDVNBeforeServerHello: true,
				}
			},
		},
		{
			name: "vn_listing_quic_v1_discarded",
			cfg: func(cert tls.Certificate) mockQUICServerConfig {
				return mockQUICServerConfig{
					tlsConfig:                     makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
					sendVNWithV1BeforeServerHello: true,
				}
			},
		},
		{
			name: "late_vn_after_retry_discarded",
			cfg: func(cert tls.Certificate) mockQUICServerConfig {
				return mockQUICServerConfig{
					tlsConfig:        makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
					requireRetry:     true,
					sendVNAfterRetry: true,
				}
			},
		},
	}

	for _, tc := range discardCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			cert, roots := makeECDSATestCert(t)
			srv := startMockQUICServer(t, tc.cfg(cert))

			// 1. Handshake probe (runQUICHandshake) must discard invalid/late VN and succeed.
			res := Probe(ctx, Options{
				DialAddr:   srv.addr,
				ServerName: "quic.localhost",
				VerifyHost: "quic.localhost",
				ProbePQC:   false,
				Timeout:    2 * time.Second,
				RootCAs:    roots,
			})
			if res.Pass1.Status != "ok" {
				t.Fatalf("Probe Pass1 expected ok, got %+v", res.Pass1)
			}

			// 2. ControlProbe (runQUICControlProbe) must discard invalid/late VN and succeed.
			cCtx, cCancel := context.WithTimeout(ctx, 2*time.Second)
			ctrl := runQUICControlProbe(cCtx, ctx, &net.Dialer{}, srv.addr, "quic.localhost", []string{"h3"})
			cCancel()
			if ctrl.Status != "server_hello" {
				t.Fatalf("runQUICControlProbe expected server_hello, got %+v", ctrl)
			}

			// 3. AES-256 probe (probeQUICAES256Support) must discard invalid/late VN and succeed.
			aCtx, aCancel := context.WithTimeout(ctx, 2*time.Second)
			supported, err := probeQUICAES256Support(aCtx, ctx, &net.Dialer{}, srv.addr, "quic.localhost", []string{"h3"})
			aCancel()
			if err != nil || !supported {
				t.Fatalf("probeQUICAES256Support = (%v, %v), want (true, nil)", supported, err)
			}
		})
	}

	t.Run("genuine_pre_initial_vn_without_v1_fails_fast", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                  makeMockTLSConfig(cert, nil),
			sendVersionNegotiationOnly: true,
		})

		start := time.Now()
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   false,
			Timeout:    2 * time.Second,
			RootCAs:    roots,
		})
		if time.Since(start) >= time.Second {
			t.Fatalf("Probe did not fail fast on genuine VN (%v)", time.Since(start))
		}
		if res.Pass1.Status != "protocol_mismatch" {
			t.Fatalf("Probe Pass1 expected protocol_mismatch, got %+v", res.Pass1)
		}

		cCtx, cCancel := context.WithTimeout(ctx, 2*time.Second)
		ctrl := runQUICControlProbe(cCtx, ctx, &net.Dialer{}, srv.addr, "quic.localhost", []string{"h3"})
		cCancel()
		if ctrl.Status != "protocol_mismatch" {
			t.Fatalf("runQUICControlProbe expected protocol_mismatch, got %+v", ctrl)
		}

		aCtx, aCancel := context.WithTimeout(ctx, 2*time.Second)
		supported, err := probeQUICAES256Support(aCtx, ctx, &net.Dialer{}, srv.addr, "quic.localhost", []string{"h3"})
		aCancel()
		if supported || !errors.Is(err, quicwire.ErrProtocolMismatch) {
			t.Fatalf("probeQUICAES256Support = (%v, %v), want (false, ErrProtocolMismatch)", supported, err)
		}
	})
}

// --- LENS-A-03: Live 0-Frame Initial & Packet-Type Disallowed Frame Discard ---

func TestLENS_A03_QUICFrameAllowanceAndEmptyPayloadDiscard(t *testing.T) {
	cases := []struct {
		name string
		cfg  func(cert tls.Certificate) mockQUICServerConfig
	}{
		{
			name: "zero_frame_empty_initial_discarded_without_adopting_scid",
			cfg: func(cert tls.Certificate) mockQUICServerConfig {
				return mockQUICServerConfig{
					tlsConfig:                                makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
					sendEmptyPayloadInitialBeforeServerHello: true,
				}
			},
		},
		{
			name: "illegal_0x1d_0x1e_0x07_in_initial_discarded_and_handshake_completes",
			cfg: func(cert tls.Certificate) mockQUICServerConfig {
				return mockQUICServerConfig{
					tlsConfig:                                 makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
					sendIllegalFramesInitialBeforeServerHello: true,
				}
			},
		},
		{
			name: "illegal_0x1d_0x1e_in_handshake_discarded_and_handshake_completes",
			cfg: func(cert tls.Certificate) mockQUICServerConfig {
				return mockQUICServerConfig{
					tlsConfig:                              makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
					sendIllegalFramesHandshakeBeforeServer: true,
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			cert, roots := makeECDSATestCert(t)
			srv := startMockQUICServer(t, tc.cfg(cert))

			// 1. Handshake probe (runQUICHandshake) must discard empty/illegal-frame packets
			// without adopting bogus SCID and complete handshake cleanly.
			res := Probe(ctx, Options{
				DialAddr:   srv.addr,
				ServerName: "quic.localhost",
				VerifyHost: "quic.localhost",
				ProbePQC:   false,
				Timeout:    2 * time.Second,
				RootCAs:    roots,
			})
			if res.Pass1.Status != "ok" {
				t.Fatalf("Probe Pass1 expected ok, got %+v", res.Pass1)
			}
			if got := srv.bogusDCIDPacketsRecv.Load(); got != 0 {
				t.Fatalf("client adopted bogus SCID from discarded Initial packet (%d packets sent with bogus DCID)", got)
			}

			// 2. ControlProbe (runQUICControlProbe) must discard empty/illegal Initials and receive ServerHello.
			cCtx, cCancel := context.WithTimeout(ctx, 2*time.Second)
			ctrl := runQUICControlProbe(cCtx, ctx, &net.Dialer{}, srv.addr, "quic.localhost", []string{"h3"})
			cCancel()
			if ctrl.Status != "server_hello" {
				t.Fatalf("runQUICControlProbe expected server_hello, got %+v", ctrl)
			}

			// 3. AES-256 probe (probeQUICAES256Support) must discard empty/illegal Initials and detect AES-256 support.
			aCtx, aCancel := context.WithTimeout(ctx, 2*time.Second)
			supported, err := probeQUICAES256Support(aCtx, ctx, &net.Dialer{}, srv.addr, "quic.localhost", []string{"h3"})
			aCancel()
			if err != nil || !supported {
				t.Fatalf("probeQUICAES256Support = (%v, %v), want (true, nil)", supported, err)
			}
		})
	}
}


// --- LENS-A-R2-01: QUIC Dial Error Classification & SubCtx Expiry Normalization ---

type stubDialNetErr struct {
	msg     string
	timeout bool
}

func (e *stubDialNetErr) Error() string   { return e.msg }
func (e *stubDialNetErr) Timeout() bool   { return e.timeout }
func (e *stubDialNetErr) Temporary() bool { return false }

func TestLENS_AR2_01_ClassifyDialQUICErr(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "nil_ok",
			err:  nil,
			want: "ok",
		},
		{
			name: "wire_limit_exceeded",
			err:  wireguard.ErrReadLimitExceeded,
			want: "wire_limit_exceeded",
		},
		{
			name: "context_deadline_exceeded",
			err:  context.DeadlineExceeded,
			want: "dial_timeout",
		},
		{
			name: "joined_operror_einval_and_os_deadline_exceeded",
			err: errors.Join(
				&net.OpError{Op: "dial", Net: "udp", Err: syscall.EINVAL},
				os.ErrDeadlineExceeded,
			),
			want: "dial_timeout",
		},
		{
			name: "joined_non_timeout_net_err_and_timeout_net_err",
			err: errors.Join(
				&stubDialNetErr{msg: "non-timeout net.Error", timeout: false},
				&stubDialNetErr{msg: "timeout net.Error", timeout: true},
			),
			want: "dial_timeout",
		},
		{
			name: "econnrefused_connect_error",
			err:  &net.OpError{Op: "dial", Net: "udp", Err: syscall.ECONNREFUSED},
			want: "connect_error",
		},
		{
			name: "net_err_closed_connect_error",
			err:  net.ErrClosed,
			want: "connect_error",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyDialQUICErr(tc.err); got != tc.want {
				t.Fatalf("classifyDialQUICErr(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

func TestLENS_AR2_01_DialSubCtxExpiryAndParentCancel(t *testing.T) {
	const dummyAddr = "127.0.0.1:4433"

	t.Run("ControlContext_SubCtxExpiry_ReturnsErrClosed_MapsToDialTimeout", func(t *testing.T) {
		parentCtx, parentCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer parentCancel()

		dialer := &net.Dialer{
			ControlContext: func(dctx context.Context, _, _ string, _ syscall.RawConn) error {
				<-dctx.Done()
				return net.ErrClosed
			},
		}

		res := Probe(parentCtx, Options{
			DialAddr:   dummyAddr,
			ServerName: "quic.localhost",
			ProbePQC:   false,
			Timeout:    60 * time.Millisecond,
			Dialer:     dialer,
		})
		if res.Pass1.Status != "dial_timeout" {
			t.Fatalf("Probe Pass1.Status = %q (%s), want dial_timeout", res.Pass1.Status, res.Pass1.Error)
		}

		subCtx, subCancel := context.WithTimeout(parentCtx, 60*time.Millisecond)
		defer subCancel()
		ctrl := runQUICControlProbe(subCtx, parentCtx, dialer, dummyAddr, "quic.localhost", []string{"h3"})
		if ctrl.Status != "dial_timeout" {
			t.Fatalf("runQUICControlProbe Status = %q (%s), want dial_timeout", ctrl.Status, ctrl.Error)
		}
	})

	t.Run("Control_BlocksPastSubCtxDeadline_ReturnsErrClosed_MapsToDialTimeout", func(t *testing.T) {
		parentCtx, parentCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer parentCancel()

		probeDialer := &net.Dialer{
			Control: func(_, _ string, _ syscall.RawConn) error {
				waitCtx, waitCancel := context.WithTimeout(parentCtx, 90*time.Millisecond)
				defer waitCancel()
				<-waitCtx.Done()
				return net.ErrClosed
			},
		}
		res := Probe(parentCtx, Options{
			DialAddr:   dummyAddr,
			ServerName: "quic.localhost",
			ProbePQC:   false,
			Timeout:    50 * time.Millisecond,
			Dialer:     probeDialer,
		})
		if res.Pass1.Status != "dial_timeout" {
			t.Fatalf("Probe (Dialer.Control) Pass1.Status = %q (%s), want dial_timeout", res.Pass1.Status, res.Pass1.Error)
		}

		subCtx, subCancel := context.WithTimeout(parentCtx, 50*time.Millisecond)
		defer subCancel()
		ctrlDialer := &net.Dialer{
			Control: func(_, _ string, _ syscall.RawConn) error {
				<-subCtx.Done()
				return net.ErrClosed
			},
		}
		ctrl := runQUICControlProbe(subCtx, parentCtx, ctrlDialer, dummyAddr, "quic.localhost", []string{"h3"})
		if ctrl.Status != "dial_timeout" {
			t.Fatalf("runQUICControlProbe (Dialer.Control) Status = %q (%s), want dial_timeout", ctrl.Status, ctrl.Error)
		}
	})

	t.Run("ParentCtxCanceled_DuringDialControl_MapsToCanceled", func(t *testing.T) {
		parentCtx1, parentCancel1 := context.WithCancel(context.Background())
		defer parentCancel1()

		dialer1 := &net.Dialer{
			Control: func(_, _ string, _ syscall.RawConn) error {
				parentCancel1()
				return net.ErrClosed
			},
		}
		res := Probe(parentCtx1, Options{
			DialAddr:   dummyAddr,
			ServerName: "quic.localhost",
			ProbePQC:   false,
			Timeout:    2 * time.Second,
			Dialer:     dialer1,
		})
		if res.Pass1.Status != "canceled" {
			t.Fatalf("Probe Pass1.Status = %q (%s), want canceled", res.Pass1.Status, res.Pass1.Error)
		}

		parentCtx2, parentCancel2 := context.WithCancel(context.Background())
		defer parentCancel2()
		subCtx2, subCancel2 := context.WithTimeout(parentCtx2, 2*time.Second)
		defer subCancel2()

		dialer2 := &net.Dialer{
			Control: func(_, _ string, _ syscall.RawConn) error {
				parentCancel2()
				return net.ErrClosed
			},
		}
		ctrl := runQUICControlProbe(subCtx2, parentCtx2, dialer2, dummyAddr, "quic.localhost", []string{"h3"})
		if ctrl.Status != "canceled" {
			t.Fatalf("runQUICControlProbe Status = %q (%s), want canceled", ctrl.Status, ctrl.Error)
		}
	})
}
