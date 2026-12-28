package main

import (
	"bytes"
	"container/list"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/NullEgress/PQCMap/internal/quicwire"
)

const (
	maxQUICPeers             = 128
	defaultQUICPeerIdleTTL   = 10 * time.Second
	maxQUICPendingPackets    = 128
	maxQUICPendingBytes      = 256 * 1024
	maxQUICServerPayloadSize = 1100
	quicIdleSweepMaxTick     = time.Second
)

type quicPeerState struct {
	key                   string
	origDCID              []byte
	clientSCID            []byte
	serverSCID            []byte
	secrets               *quicwire.InitialSecretPair
	serverHSProt          *quicwire.PacketProtector
	clientHSProt          *quicwire.PacketProtector
	srv                   *tls.QUICConn
	initReasm             *quicwire.CryptoReassembler
	hsReasm               *quicwire.CryptoReassembler
	initAck               *quicwire.AckTracker
	hsAck                 *quicwire.AckTracker
	initBuf               []byte
	clientHelloDispatched bool
	serverHelloSent       bool
	srvInitPN             uint64
	srvHSPN               uint64
	srvInitOffset         uint64
	srvHSOffset           uint64
	rxBytes               int64
	txBytes               int64
	initDatagrams         int
	addressValidated      bool
	pendingQueue          [][]byte
	pendingBytes          int
	lastSeen              time.Time
	closed                bool
}

type quicLabServer struct {
	mode        string
	pc          *net.UDPConn
	tlsCfg      *tls.Config
	peerIdleTTL time.Duration
	maxPeers    int
	nowFn       func() time.Time

	peers map[string]*list.Element
	order *list.List

	activePeers atomic.Int64
	peakPeers   atomic.Int64
}

func buildQUICServerConfig(mode string, cert tls.Certificate) (*tls.Config, error) {
	switch mode {
	case "quic-pqc", "quic-udp-mb":
		return &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.X25519},
			NextProtos:       []string{"h3"},
		}, nil
	case "quic-classical":
		return &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
			NextProtos:       []string{"h3"},
		}, nil
	default:
		return nil, fmt.Errorf("unknown QUIC server mode %q", mode)
	}
}

func newQUICLabServer(mode, listen, certFile, keyFile string) (*quicLabServer, error) {
	if strings.TrimSpace(listen) == "" {
		return nil, errors.New("--listen is required")
	}
	cert, err := loadX509KeyPairSafe(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load cert/key: %w", err)
	}
	tlsCfg, err := buildQUICServerConfig(mode, cert)
	if err != nil {
		return nil, err
	}
	return newQUICLabServerWithTLSConfig(mode, listen, tlsCfg, defaultQUICPeerIdleTTL, maxQUICPeers)
}

func newQUICLabServerWithTLSConfig(
	mode, listen string,
	tlsCfg *tls.Config,
	peerIdleTTL time.Duration,
	maxPeers int,
) (*quicLabServer, error) {
	switch mode {
	case "quic-pqc", "quic-classical", "quic-udp-mb":
	default:
		return nil, fmt.Errorf("unknown QUIC server mode %q", mode)
	}
	if strings.TrimSpace(listen) == "" {
		return nil, errors.New("--listen is required")
	}
	if tlsCfg == nil {
		return nil, errors.New("nil QUIC tls.Config")
	}
	if peerIdleTTL <= 0 {
		peerIdleTTL = defaultQUICPeerIdleTTL
	}
	if maxPeers <= 0 {
		maxPeers = maxQUICPeers
	}
	udpAddr, err := net.ResolveUDPAddr("udp", listen)
	if err != nil {
		return nil, fmt.Errorf("resolve udp %q: %w", listen, err)
	}
	pc, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("udp listen %s: %w", listen, err)
	}
	return &quicLabServer{
		mode:        mode,
		pc:          pc,
		tlsCfg:      tlsCfg,
		peerIdleTTL: peerIdleTTL,
		maxPeers:    maxPeers,
		nowFn:       time.Now,
		peers:       make(map[string]*list.Element, min(maxPeers, 32)),
		order:       list.New(),
	}, nil
}

func (s *quicLabServer) addr() string {
	if s == nil || s.pc == nil {
		return ""
	}
	return s.pc.LocalAddr().String()
}

func (s *quicLabServer) close() error {
	if s == nil || s.pc == nil {
		return nil
	}
	return s.pc.Close()
}

func (s *quicLabServer) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

func (s *quicLabServer) serve() error {
	if s == nil || s.pc == nil {
		return errors.New("nil QUIC UDP socket")
	}
	defer s.cleanupAllPeers()

	sweepTick := min(s.peerIdleTTL/2, quicIdleSweepMaxTick)
	if sweepTick < 50*time.Millisecond {
		sweepTick = 50 * time.Millisecond
	}

	buf := make([]byte, 65536)
	for {
		now := s.now()
		s.evictExpiredPeers(now)

		_ = s.pc.SetReadDeadline(time.Now().Add(sweepTick))
		n, raddr, err := s.pc.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			waitTransientAcceptBackoff(acceptErrorBackoff)
			continue
		}
		if n == 0 || raddr == nil {
			continue
		}
		datagram := append([]byte(nil), buf[:n]...)
		s.handleDatagram(raddr, datagram, s.now())
	}
}

func (s *quicLabServer) cleanupAllPeers() {
	for front := s.order.Front(); front != nil; {
		next := front.Next()
		st := front.Value.(*quicPeerState)
		if st.srv != nil {
			_ = st.srv.Close()
		}
		delete(s.peers, st.key)
		s.order.Remove(front)
		front = next
	}
	s.activePeers.Store(0)
}

func (s *quicLabServer) evictExpiredPeers(now time.Time) {
	for front := s.order.Front(); front != nil; {
		next := front.Next()
		st := front.Value.(*quicPeerState)
		if now.Sub(st.lastSeen) < s.peerIdleTTL {
			break
		}
		s.removePeerElement(front)
		front = next
	}
}

func (s *quicLabServer) removePeer(key string) {
	if elem, ok := s.peers[key]; ok {
		s.removePeerElement(elem)
	}
}

func (s *quicLabServer) removePeerElement(elem *list.Element) {
	if elem == nil {
		return
	}
	st := elem.Value.(*quicPeerState)
	st.closed = true
	if st.srv != nil {
		_ = st.srv.Close()
		st.srv = nil
	}
	delete(s.peers, st.key)
	s.order.Remove(elem)
	s.activePeers.Store(int64(len(s.peers)))
}

func (s *quicLabServer) touchPeer(elem *list.Element, now time.Time) {
	if elem == nil {
		return
	}
	st := elem.Value.(*quicPeerState)
	st.lastSeen = now
	s.order.MoveToBack(elem)
}

func (s *quicLabServer) insertPeer(st *quicPeerState, now time.Time) *list.Element {
	if existing, ok := s.peers[st.key]; ok {
		s.removePeerElement(existing)
	}
	s.evictExpiredPeers(now)
	for len(s.peers) >= s.maxPeers {
		front := s.order.Front()
		if front == nil {
			break
		}
		s.removePeerElement(front)
	}
	st.lastSeen = now
	elem := s.order.PushBack(st)
	s.peers[st.key] = elem
	cur := int64(len(s.peers))
	s.activePeers.Store(cur)
	for {
		peak := s.peakPeers.Load()
		if cur <= peak || s.peakPeers.CompareAndSwap(peak, cur) {
			break
		}
	}
	return elem
}

func newQUICPeerState(key string, origDCID, clientSCID []byte, secrets *quicwire.InitialSecretPair) (*quicPeerState, error) {
	serverSCID := make([]byte, 8)
	if _, err := io.ReadFull(rand.Reader, serverSCID); err != nil {
		return nil, err
	}
	return &quicPeerState{
		key:        key,
		origDCID:   append([]byte(nil), origDCID...),
		clientSCID: append([]byte(nil), clientSCID...),
		serverSCID: serverSCID,
		secrets:    secrets,
		initReasm:  quicwire.NewCryptoReassembler(quicwire.MaxCryptoReassemblyBytes),
		hsReasm:    quicwire.NewCryptoReassembler(quicwire.MaxCryptoReassemblyBytes),
		initAck:    quicwire.NewAckTracker(),
		hsAck:      quicwire.NewAckTracker(),
	}, nil
}

func (s *quicLabServer) handleDatagram(raddr *net.UDPAddr, datagram []byte, now time.Time) {
	key := raddr.String()
	elem := s.peers[key]
	var st *quicPeerState
	if elem != nil {
		st = elem.Value.(*quicPeerState)
	}

	var (
		rem                 = datagram
		datagramCounted     bool
		initDatagramCounted bool
	)

	for len(rem) > 0 {
		pkt, next, err := quicwire.ParseNextPacket(rem)
		if err != nil {
			return
		}
		rem = next

		switch pkt.Type {
		case quicwire.PacketTypeInitial:
			// RFC 9000 §14.1: silently ignore Initial packets in UDP datagrams < 1,200 bytes.
			if len(datagram) < quicwire.MinInitialDatagramSize {
				return
			}
			if pkt.Version != quicwire.Version1 {
				return
			}
			// quic-udp-mb: drop oversized (> 1,200 B) client Initial datagrams before peer
			// allocation so a single 2,400 B Initial or 2 coalesced 1,200 B Initials in one
			// datagram allocates 0 peers and replies with 0 bytes.
			if s.mode == "quic-udp-mb" && (st == nil || !st.serverHelloSent) && len(datagram) > quicwire.MaxInitialDatagramSize {
				return
			}

			var (
				plain  []byte
				pn     uint64
				frames quicwire.ParsedFrames
			)

			if st == nil {
				sec, serr := quicwire.DeriveInitialSecrets(pkt.DCID)
				if serr != nil {
					return
				}
				var uerr error
				plain, pn, _, uerr = sec.Client.UnprotectPacket(pkt.Raw, pkt.PNOffset, -1)
				if uerr != nil {
					return
				}
				var ferr error
				frames, ferr = quicwire.ParseFramesForPacketType(pkt.Type, plain)
				if ferr != nil || frames.Close != nil {
					return
				}
				created, cerr := newQUICPeerState(key, pkt.DCID, pkt.SCID, sec)
				if cerr != nil {
					return
				}
				st = created
				elem = s.insertPeer(st, now)
			} else {
				var uerr error
				plain, pn, _, uerr = st.secrets.Client.UnprotectPacket(pkt.Raw, pkt.PNOffset, st.initAck.LargestPN())
				if uerr != nil {
					// Support clean ephemeral port reuse when a brand-new DCID arrives from the same UDP 4-tuple.
					if bytes.Equal(pkt.DCID, st.origDCID) || bytes.Equal(pkt.DCID, st.serverSCID) {
						return
					}
					if s.mode == "quic-udp-mb" && len(datagram) > quicwire.MaxInitialDatagramSize {
						return
					}
					sec, serr := quicwire.DeriveInitialSecrets(pkt.DCID)
					if serr != nil {
						return
					}
					plain, pn, _, uerr = sec.Client.UnprotectPacket(pkt.Raw, pkt.PNOffset, -1)
					if uerr != nil {
						return
					}
					var ferr error
					frames, ferr = quicwire.ParseFramesForPacketType(pkt.Type, plain)
					if ferr != nil || frames.Close != nil {
						return
					}
					created, cerr := newQUICPeerState(key, pkt.DCID, pkt.SCID, sec)
					if cerr != nil {
						return
					}
					st = created
					elem = s.insertPeer(st, now)
					datagramCounted = false
					initDatagramCounted = false
				} else {
					var ferr error
					frames, ferr = quicwire.ParseFramesForPacketType(pkt.Type, plain)
					if ferr != nil {
						return
					}
				}
			}

			if !initDatagramCounted {
				st.initDatagrams++
				initDatagramCounted = true
			}
			// quic-udp-mb: deterministically drop oversized (> 1,200 B) or 2nd+ client Initial
			// datagram before ServerHello (QUICSetWriteSecret Handshake) so single-datagram
			// classical Pass 1 succeeds while multi-datagram hybrid Pass 2, oversized Initials,
			// HRR CH2 flights, and 2x1200 B padded classical probes all time out with 0 reply bytes.
			if s.mode == "quic-udp-mb" && !st.serverHelloSent && (len(datagram) > quicwire.MaxInitialDatagramSize || st.initDatagrams >= 2) {
				return
			}

			if !datagramCounted {
				st.rxBytes += int64(len(datagram))
				datagramCounted = true
			}
			s.touchPeer(elem, now)
			st.initAck.Record(pn)

			if frames.Close != nil {
				s.removePeer(key)
				return
			}

			for _, cf := range frames.Crypto {
				chunk, cerr := st.initReasm.Add(cf.Offset, cf.Data)
				if cerr != nil {
					s.removePeer(key)
					return
				}
				if len(chunk) == 0 {
					continue
				}
				if !st.clientHelloDispatched {
					st.initBuf = append(st.initBuf, chunk...)
					continue
				}
				if st.srv != nil {
					if herr := st.srv.HandleData(tls.QUICEncryptionLevelInitial, chunk); herr != nil {
						s.handleServerTLSErr(raddr, key, st, herr)
						return
					}
					s.drainServerEvents(raddr, key, st)
					if st.closed {
						return
					}
				}
			}

			if !st.clientHelloDispatched && len(st.initBuf) >= 4 {
				if st.initBuf[0] != 0x01 {
					s.sendInitialClose(raddr, st, 0x10a) // unexpected_message
					s.removePeer(key)
					return
				}
				chLen := int(st.initBuf[1])<<16 | int(st.initBuf[2])<<8 | int(st.initBuf[3])
				if chLen < 38 || 4+chLen > quicwire.MaxCryptoReassemblyBytes {
					s.sendInitialClose(raddr, st, 0x132) // decode_error
					s.removePeer(key)
					return
				}
				if len(st.initBuf) >= 4+chLen {
					toFeed := st.initBuf
					st.initBuf = nil
					st.clientHelloDispatched = true
					st.srv = tls.QUICServer(&tls.QUICConfig{TLSConfig: s.tlsCfg})
					st.srv.SetTransportParameters(quicwire.EncodeServerTransportParameters(st.origDCID, st.serverSCID, nil))
					if err := st.srv.Start(context.Background()); err != nil {
						s.removePeer(key)
						return
					}
					if err := st.srv.HandleData(tls.QUICEncryptionLevelInitial, toFeed); err != nil {
						s.handleServerTLSErr(raddr, key, st, err)
						return
					}
					s.drainServerEvents(raddr, key, st)
					if st.closed {
						return
					}
				}
			}

			s.flushPending(raddr, st)

		case quicwire.PacketTypeHandshake:
			if st == nil || st.clientHSProt == nil {
				return
			}
			plain, pn, _, uerr := st.clientHSProt.UnprotectPacket(pkt.Raw, pkt.PNOffset, st.hsAck.LargestPN())
			if uerr != nil {
				return
			}
			frames, ferr := quicwire.ParseFramesForPacketType(pkt.Type, plain)
			if ferr != nil {
				return
			}
			if !datagramCounted {
				st.rxBytes += int64(len(datagram))
				datagramCounted = true
			}
			s.touchPeer(elem, now)
			st.hsAck.Record(pn)
			// RFC 9000 §8.1: authenticated Handshake packet validates peer address and lifts 3x limit.
			st.addressValidated = true

			if frames.Close != nil {
				s.removePeer(key)
				return
			}

			for _, cf := range frames.Crypto {
				chunk, cerr := st.hsReasm.Add(cf.Offset, cf.Data)
				if cerr != nil {
					s.removePeer(key)
					return
				}
				if len(chunk) == 0 || st.srv == nil {
					continue
				}
				if herr := st.srv.HandleData(tls.QUICEncryptionLevelHandshake, chunk); herr != nil {
					s.handleServerTLSErr(raddr, key, st, herr)
					return
				}
				s.drainServerEvents(raddr, key, st)
				if st.closed {
					return
				}
			}

			s.flushPending(raddr, st)

		default:
			// Ignore 0-RTT, Retry, Version Negotiation, and Short Header packets silently.
			return
		}
	}
}

func (s *quicLabServer) drainServerEvents(raddr *net.UDPAddr, key string, st *quicPeerState) {
	if st == nil || st.srv == nil || st.closed {
		return
	}
	for {
		ev := st.srv.NextEvent()
		switch ev.Kind {
		case tls.QUICNoEvent:
			return
		case tls.QUICTransportParametersRequired:
			st.srv.SetTransportParameters(quicwire.EncodeServerTransportParameters(st.origDCID, st.serverSCID, nil))
		case tls.QUICSetWriteSecret:
			if ev.Level == tls.QUICEncryptionLevelHandshake {
				secret := append([]byte(nil), ev.Data...)
				p, err := quicwire.NewPacketProtector(ev.Suite, secret)
				clear(secret)
				if err != nil {
					s.removePeer(key)
					return
				}
				st.serverHSProt = p
				st.serverHelloSent = true
			}
		case tls.QUICSetReadSecret:
			if ev.Level == tls.QUICEncryptionLevelHandshake {
				secret := append([]byte(nil), ev.Data...)
				p, err := quicwire.NewPacketProtector(ev.Suite, secret)
				clear(secret)
				if err != nil {
					s.removePeer(key)
					return
				}
				st.clientHSProt = p
			}
		case tls.QUICWriteData:
			data := append([]byte(nil), ev.Data...)
			switch ev.Level {
			case tls.QUICEncryptionLevelInitial:
				if !s.enqueueServerInitial(st, data) {
					s.removePeer(key)
					return
				}
			case tls.QUICEncryptionLevelHandshake:
				if !s.enqueueServerHandshake(st, data) {
					s.removePeer(key)
					return
				}
			}
		case tls.QUICErrorEvent:
			s.handleServerTLSErr(raddr, key, st, ev.Err)
			return
		}
	}
}

func (s *quicLabServer) enqueuePending(st *quicPeerState, pkt []byte) bool {
	if len(st.pendingQueue) >= maxQUICPendingPackets || st.pendingBytes+len(pkt) > maxQUICPendingBytes {
		return false
	}
	st.pendingQueue = append(st.pendingQueue, pkt)
	st.pendingBytes += len(pkt)
	return true
}

func (s *quicLabServer) enqueueServerInitial(st *quicPeerState, data []byte) bool {
	if len(data) == 0 {
		return true
	}
	if st == nil || st.secrets == nil {
		return false
	}
	for pos := 0; pos < len(data); {
		var plain []byte
		if pos == 0 && st.initAck.HasPackets() {
			var aerr error
			plain, aerr = st.initAck.AppendAckFrame(plain)
			if aerr != nil {
				plain = nil
			}
		}
		avail := maxQUICServerPayloadSize - len(plain)
		if avail < 64 {
			avail = 64
		}
		end := min(pos+avail, len(data))
		var cerr error
		plain, cerr = quicwire.AppendCryptoFrame(plain, st.srvInitOffset, data[pos:end])
		if cerr != nil {
			return false
		}
		pkt, perr := quicwire.BuildServerInitialPacket(st.secrets.Server, st.clientSCID, st.serverSCID, st.srvInitPN, 2, plain)
		if perr != nil {
			return false
		}
		st.srvInitPN++
		st.srvInitOffset += uint64(end - pos)
		if !s.enqueuePending(st, pkt) {
			return false
		}
		pos = end
	}
	return true
}

func (s *quicLabServer) enqueueServerHandshake(st *quicPeerState, data []byte) bool {
	if len(data) == 0 {
		return true
	}
	if st == nil || st.serverHSProt == nil {
		return false
	}
	for pos := 0; pos < len(data); {
		end := min(pos+maxQUICServerPayloadSize, len(data))
		plain, cerr := quicwire.AppendCryptoFrame(nil, st.srvHSOffset, data[pos:end])
		if cerr != nil {
			return false
		}
		pkt, perr := quicwire.BuildHandshakePacket(st.serverHSProt, st.clientSCID, st.serverSCID, st.srvHSPN, 2, plain)
		if perr != nil {
			return false
		}
		st.srvHSPN++
		st.srvHSOffset += uint64(end - pos)
		if !s.enqueuePending(st, pkt) {
			return false
		}
		pos = end
	}
	return true
}

func (s *quicLabServer) flushPending(raddr *net.UDPAddr, st *quicPeerState) {
	if st == nil || st.closed {
		return
	}
	for len(st.pendingQueue) > 0 {
		pkt := st.pendingQueue[0]
		// RFC 9000 §8.1: strictly enforce 3x anti-amplification budget until peer address is validated.
		if !st.addressValidated && st.txBytes+int64(len(pkt)) > 3*st.rxBytes {
			return
		}
		if _, err := s.pc.WriteToUDP(pkt, raddr); err != nil {
			return
		}
		st.txBytes += int64(len(pkt))
		st.pendingBytes -= len(pkt)
		st.pendingQueue[0] = nil
		st.pendingQueue = st.pendingQueue[1:]
	}
	st.pendingQueue = nil
}

func (s *quicLabServer) sendInitialClose(raddr *net.UDPAddr, st *quicPeerState, errCode uint64) {
	if st == nil || st.secrets == nil {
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
	if !st.addressValidated && st.txBytes+int64(len(pkt)) > 3*st.rxBytes {
		return
	}
	st.srvInitPN++
	if _, err := s.pc.WriteToUDP(pkt, raddr); err == nil {
		st.txBytes += int64(len(pkt))
	}
}

func (s *quicLabServer) handleServerTLSErr(raddr *net.UDPAddr, key string, st *quicPeerState, err error) {
	var alertErr tls.AlertError
	code := uint64(0x128) // handshake_failure default
	if errors.As(err, &alertErr) {
		code = 0x100 + uint64(alertErr)
	}
	s.sendInitialClose(raddr, st, code)
	s.removePeer(key)
}

func runQUICServer(mode, listen, certFile, keyFile string) {
	srv, err := newQUICLabServer(mode, listen, certFile, keyFile)
	if err != nil {
		fatalf("%v", err)
	}
	fmt.Printf("labserver[%s] listening on udp %s\n", mode, srv.addr())
	if err := srv.serve(); err != nil {
		fatalf("serve quic %s: %v", mode, err)
	}
}
