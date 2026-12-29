package quicprobe

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/NullEgress/PQCMap/internal/quicwire"
	"github.com/NullEgress/PQCMap/internal/schema"
	"github.com/NullEgress/PQCMap/internal/tlswire"
	"github.com/NullEgress/PQCMap/internal/wireguard"
)

// controlProbeResult summarizes the 2-datagram padded classical QUIC Initial control probe.
type controlProbeResult struct {
	Executed     bool
	PaddedBytes  int
	Status       string
	DurationMS   int64
	Error        string
	TLSAlertCode *uint8
	RxDatagrams  int64
}

func toControlProbeInfo(c controlProbeResult) *schema.ControlProbeInfo {
	return &schema.ControlProbeInfo{
		Executed:     c.Executed,
		PaddedBytes:  c.PaddedBytes,
		Status:       c.Status,
		DurationMS:   c.DurationMS,
		Error:        c.Error,
		TLSAlertCode: c.TLSAlertCode,
	}
}

// buildClassicalQUICClientHello invokes Go 1.27 crypto/tls.QUICClient in-memory with
// classical curves only (zero PQC codepoints) and returns its raw TLS 1.3 ClientHello
// handshake message bytes along with the generated SCID.
func buildClassicalQUICClientHello(ctx context.Context, serverName string, alpn []string, scid []byte) ([]byte, error) {
	qc := tls.QUICClient(&tls.QUICConfig{
		TLSConfig: &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true, // In-memory ClientHello generator; no handshake completes here.
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
			CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
			NextProtos:         alpn,
		},
	})
	defer qc.Close()
	qc.SetTransportParameters(quicwire.EncodeClientTransportParameters(scid))
	if err := qc.Start(ctx); err != nil {
		return nil, fmt.Errorf("start classical QUIC ClientHello: %w", err)
	}
	var ch []byte
	for {
		ev := qc.NextEvent()
		switch ev.Kind {
		case tls.QUICNoEvent:
			if len(ch) == 0 {
				return nil, errors.New("quicprobe: classical QUICClient produced empty ClientHello")
			}
			return ch, nil
		case tls.QUICWriteData:
			if ev.Level == tls.QUICEncryptionLevelInitial {
				ch = append(ch, ev.Data...)
			}
		case tls.QUICErrorEvent:
			return nil, ev.Err
		}
	}
}

// buildTwoDatagramInitialSplit splits a classical ClientHello CRYPTO payload across exactly
// two 1,200-byte padded QUIC v1 Initial datagrams (2,400 B total), replicating the exact UDP
// datagram footprint of a multi-datagram PQC Initial flight without any PQC codepoints.
func buildTwoDatagramInitialSplit(
	prot *quicwire.PacketProtector,
	dcid, scid, token []byte,
	startPN uint64,
	clientHello []byte,
) ([][]byte, uint64, int, error) {
	if len(clientHello) < 2 {
		return nil, startPN, 0, errors.New("quicprobe: classical ClientHello too short to split")
	}
	split := len(clientHello) / 2
	const pnLen = 2

	f1, err := quicwire.AppendCryptoFrame(nil, 0, clientHello[:split])
	if err != nil {
		return nil, startPN, 0, err
	}
	p1, err := quicwire.BuildInitialPacket(prot, dcid, scid, token, startPN, pnLen, f1, MaxInitialDatagramSize)
	if err != nil {
		return nil, startPN, 0, err
	}

	f2, err := quicwire.AppendCryptoFrame(nil, uint64(split), clientHello[split:])
	if err != nil {
		return nil, startPN, 0, err
	}
	p2, err := quicwire.BuildInitialPacket(prot, dcid, scid, token, startPN+1, pnLen, f2, MaxInitialDatagramSize)
	if err != nil {
		return nil, startPN, 0, err
	}
	return [][]byte{p1, p2}, startPN + 2, len(p1) + len(p2), nil
}

// runQUICControlProbe executes the 2-datagram padded classical QUIC Initial control probe
// (2 × 1,200 B = 2,400 B) to distinguish UDP multi-datagram fragmentation drops
// ("quic_udp_fragmentation_drop") from PQC codepoint DPI filtering ("pqc_codepoint_intolerance").
func runQUICControlProbe(
	subCtx, parentCtx context.Context,
	dialer *net.Dialer,
	dialAddr, serverName string,
	alpn []string,
) (res controlProbeResult) {
	res = controlProbeResult{
		Executed:    true,
		PaddedBytes: 2 * MaxInitialDatagramSize,
	}
	start := time.Now()
	defer func() {
		res.DurationMS = time.Since(start).Milliseconds()
	}()

	if parentCtx.Err() != nil {
		res.Status = "canceled"
		res.Error = parentCtx.Err().Error()
		return res
	}

	dcid, scid, err := randomQUICIDs()
	if err != nil {
		res.Status = "error"
		res.Error = err.Error()
		return res
	}
	origDCID := append([]byte(nil), dcid...)

	ch, err := buildClassicalQUICClientHello(subCtx, serverName, alpn, scid)
	if err != nil {
		res.Status = "error"
		res.Error = err.Error()
		return res
	}

	secrets, err := quicwire.DeriveInitialSecrets(dcid)
	if err != nil {
		res.Status = "error"
		res.Error = err.Error()
		return res
	}

	conn, _, err := dialBoundedUDP(subCtx, dialer, dialAddr)
	if err != nil {
		if wireguard.IsWireLimitErr(err) {
			res.Status = "wire_limit_exceeded"
		} else if parentCtx.Err() != nil {
			res.Status = "canceled"
		} else if errors.Is(subCtx.Err(), context.DeadlineExceeded) {
			res.Status = "dial_timeout"
		} else {
			res.Status = classifyDialQUICErr(err)
		}
		res.Error = err.Error()
		return res
	}
	stop := context.AfterFunc(subCtx, func() { _ = conn.Close() })
	defer func() {
		stop()
		_ = conn.Close()
	}()
	if dl, ok := subCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	sendSplit := func(curDCID, token []byte, curSecrets *quicwire.InitialSecretPair) error {
		dgrams, _, total, serr := buildTwoDatagramInitialSplit(curSecrets.Client, curDCID, scid, token, 0, ch)
		if serr != nil {
			return serr
		}
		res.PaddedBytes = total
		for _, dg := range dgrams {
			if _, werr := conn.Write(dg); werr != nil {
				return werr
			}
		}
		return nil
	}

	if err := sendSplit(dcid, nil, secrets); err != nil {
		res.Status = classifyControlIOErr(err, subCtx, parentCtx)
		res.Error = err.Error()
		return res
	}

	var (
		retryCount       int
		adoptedServerCID bool
		largestPN        int64 = -1
		reassembler            = quicwire.NewCryptoReassembler(MaxCryptoReassemblyBytes)
		shBuf            []byte
		buf              = make([]byte, 65536)
	)

	for {
		n, rerr := conn.Read(buf)
		res.RxDatagrams = conn.DatagramsRead()
		if rerr != nil {
			res.Status = classifyControlIOErr(rerr, subCtx, parentCtx)
			res.Error = rerr.Error()
			return res
		}
		rem := buf[:n]
		for len(rem) > 0 {
			pkt, next, perr := quicwire.ParseNextPacket(rem)
			if perr != nil {
				break
			}
			rem = next

			switch pkt.Type {
			case quicwire.PacketTypeVersionNegotiation:
				if !isValidVersionNegotiation(origDCID, scid, adoptedServerCID, retryCount, pkt) {
					continue
				}
				res.Status = "protocol_mismatch"
				res.Error = "server sent Version Negotiation without QUIC v1"
				return res

			case quicwire.PacketTypeRetry:
				// RFC 9000 §17.2.5.2: discard late Retry packets after an authenticated server Initial.
				if adoptedServerCID {
					continue
				}
				if retryCount >= 1 {
					res.Status = "protocol_mismatch"
					res.Error = "server sent more than one QUIC Retry packet"
					return res
				}
				if err := validateRetryPacket(origDCID, dcid, scid, pkt); err != nil {
					res.Status = "protocol_mismatch"
					res.Error = err.Error()
					return res
				}
				retryCount++
				dcid = append([]byte(nil), pkt.SCID...)
				secrets, err = quicwire.DeriveInitialSecrets(dcid)
				if err != nil {
					res.Status = "error"
					res.Error = err.Error()
					return res
				}
				largestPN = -1
				reassembler = quicwire.NewCryptoReassembler(MaxCryptoReassemblyBytes)
				shBuf = nil
				if werr := sendSplit(dcid, pkt.Token, secrets); werr != nil {
					res.Status = classifyControlIOErr(werr, subCtx, parentCtx)
					res.Error = werr.Error()
					return res
				}

			case quicwire.PacketTypeInitial:
				// RFC 9000 §17.2.2: server Initials MUST have empty Token and matching client SCID.
				if len(pkt.Token) != 0 || !bytes.Equal(pkt.DCID, scid) {
					continue
				}
				plain, pn, _, uerr := secrets.Server.UnprotectPacket(pkt.Raw, pkt.PNOffset, largestPN)
				if uerr != nil {
					continue
				}
				frames, ferr := quicwire.ParseFramesForPacketType(pkt.Type, plain)
				if ferr != nil {
					if wireguard.IsWireLimitErr(ferr) {
						res.Status = "wire_limit_exceeded"
						res.Error = ferr.Error()
						return res
					}
					continue
				}
				if !adoptedServerCID {
					dcid = append([]byte(nil), pkt.SCID...)
					adoptedServerCID = true
				}
				if int64(pn) > largestPN {
					largestPN = int64(pn)
				}
				if frames.Close != nil {
					if !frames.Close.IsApplication && frames.Close.ErrorCode >= 0x100 && frames.Close.ErrorCode <= 0x1ff {
						alert := uint8(frames.Close.ErrorCode - 0x100)
						res.Status = "tls_alert"
						res.TLSAlertCode = &alert
						res.Error = fmt.Sprintf("QUIC CRYPTO_ERROR TLS alert %d (%s)", alert, tls.AlertError(alert).Error())
						return res
					}
					res.Status = "protocol_mismatch"
					res.Error = fmt.Sprintf("QUIC CONNECTION_CLOSE code=0x%x reason=%q", frames.Close.ErrorCode, frames.Close.Reason)
					return res
				}
				for _, cf := range frames.Crypto {
					chunk, cerr := reassembler.Add(cf.Offset, cf.Data)
					if cerr != nil {
						if wireguard.IsWireLimitErr(cerr) {
							res.Status = "wire_limit_exceeded"
						} else {
							res.Status = "error"
						}
						res.Error = cerr.Error()
						return res
					}
					if len(chunk) > 0 {
						shBuf = append(shBuf, chunk...)
						_, isTLS13, complete, shErr := tlswire.ParseServerHelloCipher(shBuf)
						if shErr != nil {
							res.Status = "protocol_mismatch"
							res.Error = shErr.Error()
							return res
						}
						if complete {
							if !isTLS13 {
								res.Status = "protocol_mismatch"
								res.Error = "QUIC server returned non-TLS-1.3 ServerHello"
								return res
							}
							// Valid TLS 1.3 ServerHello / HelloRetryRequest proves the server received
							// both padded classical Initial datagrams cleanly.
							sendBestEffortInitialClose(conn, secrets.Client, dcid, scid, 2)
							res.Status = "server_hello"
							return res
						}
					}
				}
			}
		}
	}
}

var aes256QUICSupportedGroups = []uint16{
	uint16(tls.X25519),
	uint16(tls.CurveP256),
	uint16(tls.CurveP384),
	uint16(tls.CurveP521),
	uint16(tls.SecP384r1MLKEM1024),
	uint16(tls.MLKEM1024),
	uint16(tls.X25519MLKEM768),
	uint16(tls.SecP256r1MLKEM768),
}

// probeQUICAES256Support sends a single QUIC v1 Initial flight offering ONLY
// TLS_AES_256_GCM_SHA384 (0x1302) with all 8 classical+PQC supported_groups and a single-datagram
// X25519 key share to determine whether the server supports CNSA 2.0 AES-256-GCM even when it
// prefers TLS_AES_128_GCM_SHA256 by default (including PQC-only servers replying with HRR).
func probeQUICAES256Support(
	subCtx, parentCtx context.Context,
	dialer *net.Dialer,
	dialAddr, serverName string,
	alpn []string,
) (bool, error) {
	if parentCtx.Err() != nil {
		return false, parentCtx.Err()
	}
	dcid, scid, err := randomQUICIDs()
	if err != nil {
		return false, err
	}
	origDCID := append([]byte(nil), dcid...)

	ch, err := buildClassicalQUICClientHello(subCtx, serverName, alpn, scid)
	if err != nil {
		return false, err
	}
	aes256CH, err := tlswire.RewriteClientHelloCipherSuites(ch, []uint16{tls.TLS_AES_256_GCM_SHA384})
	if err != nil {
		return false, err
	}
	aes256CH, err = tlswire.RewriteClientHelloSupportedGroups(aes256CH, aes256QUICSupportedGroups)
	if err != nil {
		return false, err
	}

	secrets, err := quicwire.DeriveInitialSecrets(dcid)
	if err != nil {
		return false, err
	}

	conn, _, err := dialBoundedUDP(subCtx, dialer, dialAddr)
	if err != nil {
		return false, err
	}
	stop := context.AfterFunc(subCtx, func() { _ = conn.Close() })
	defer func() {
		stop()
		_ = conn.Close()
	}()
	if dl, ok := subCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	sendFlight := func(curDCID, token []byte, curSecrets *quicwire.InitialSecretPair) (uint64, error) {
		dgrams, nextPN, _, ferr := quicwire.BuildInitialFlight(curSecrets.Client, curDCID, scid, token, 0, 0, aes256CH)
		if ferr != nil {
			return 0, ferr
		}
		for _, dg := range dgrams {
			if _, werr := conn.Write(dg); werr != nil {
				return nextPN, werr
			}
		}
		return nextPN, nil
	}

	nextPN, err := sendFlight(dcid, nil, secrets)
	if err != nil {
		return false, err
	}

	var (
		retryCount       int
		adoptedServerCID bool
		largestPN        int64 = -1
		reassembler            = quicwire.NewCryptoReassembler(MaxCryptoReassemblyBytes)
		shBuf            []byte
		buf              = make([]byte, 65536)
	)

	for {
		n, rerr := conn.Read(buf)
		if rerr != nil {
			if wireguard.IsWireLimitErr(rerr) {
				return false, rerr
			}
			if parentCtx.Err() != nil {
				return false, parentCtx.Err()
			}
			if errors.Is(subCtx.Err(), context.DeadlineExceeded) {
				return false, context.DeadlineExceeded
			}
			return false, rerr
		}
		rem := buf[:n]
		for len(rem) > 0 {
			pkt, next, perr := quicwire.ParseNextPacket(rem)
			if perr != nil {
				break
			}
			rem = next

			switch pkt.Type {
			case quicwire.PacketTypeVersionNegotiation:
				if !isValidVersionNegotiation(origDCID, scid, adoptedServerCID, retryCount, pkt) {
					continue
				}
				return false, fmt.Errorf("%w: server sent Version Negotiation without QUIC v1", quicwire.ErrProtocolMismatch)

			case quicwire.PacketTypeRetry:
				// RFC 9000 §17.2.5.2: discard late Retry packets after an authenticated server Initial.
				if adoptedServerCID {
					continue
				}
				if retryCount >= 1 {
					return false, quicwire.ErrProtocolMismatch
				}
				if err := validateRetryPacket(origDCID, dcid, scid, pkt); err != nil {
					return false, err
				}
				retryCount++
				dcid = append([]byte(nil), pkt.SCID...)
				secrets, err = quicwire.DeriveInitialSecrets(dcid)
				if err != nil {
					return false, err
				}
				largestPN = -1
				reassembler = quicwire.NewCryptoReassembler(MaxCryptoReassemblyBytes)
				shBuf = nil
				nextPN, err = sendFlight(dcid, pkt.Token, secrets)
				if err != nil {
					return false, err
				}

			case quicwire.PacketTypeInitial:
				// RFC 9000 §17.2.2: server Initials MUST have empty Token and matching client SCID.
				if len(pkt.Token) != 0 || !bytes.Equal(pkt.DCID, scid) {
					continue
				}
				plain, pn, _, uerr := secrets.Server.UnprotectPacket(pkt.Raw, pkt.PNOffset, largestPN)
				if uerr != nil {
					continue
				}
				frames, ferr := quicwire.ParseFramesForPacketType(pkt.Type, plain)
				if ferr != nil {
					if wireguard.IsWireLimitErr(ferr) {
						return false, ferr
					}
					continue
				}
				if !adoptedServerCID {
					dcid = append([]byte(nil), pkt.SCID...)
					adoptedServerCID = true
				}
				if int64(pn) > largestPN {
					largestPN = int64(pn)
				}
				if frames.Close != nil {
					if !frames.Close.IsApplication && frames.Close.ErrorCode >= 0x100 && frames.Close.ErrorCode <= 0x1ff {
						// Server rejected AES-256-only ClientHello with a TLS alert (e.g., handshake_failure).
						return false, nil
					}
					return false, quicwire.ErrProtocolMismatch
				}
				for _, cf := range frames.Crypto {
					chunk, cerr := reassembler.Add(cf.Offset, cf.Data)
					if cerr != nil {
						return false, cerr
					}
					if len(chunk) > 0 {
						shBuf = append(shBuf, chunk...)
						suite, isTLS13, complete, shErr := tlswire.ParseServerHelloCipher(shBuf)
						if shErr != nil {
							return false, shErr
						}
						if complete {
							sendBestEffortInitialClose(conn, secrets.Client, dcid, scid, nextPN)
							return isTLS13 && suite == tls.TLS_AES_256_GCM_SHA384, nil
						}
					}
				}
			}
		}
	}
}

func randomQUICIDs() (dcid, scid []byte, err error) {
	dcid = make([]byte, 8)
	scid = make([]byte, 8)
	if _, err = io.ReadFull(rand.Reader, dcid); err != nil {
		return nil, nil, fmt.Errorf("generate QUIC DCID: %w", err)
	}
	if _, err = io.ReadFull(rand.Reader, scid); err != nil {
		return nil, nil, fmt.Errorf("generate QUIC SCID: %w", err)
	}
	return dcid, scid, nil
}

func sendBestEffortInitialClose(conn *wireguard.BoundedPacketConn, prot *quicwire.PacketProtector, dcid, scid []byte, pn uint64) {
	if conn == nil || prot == nil {
		return
	}
	frame, err := quicwire.AppendConnectionCloseFrame(nil, 0x00, 0x00, "")
	if err != nil {
		return
	}
	pkt, err := quicwire.BuildInitialPacket(prot, dcid, scid, nil, pn, 2, frame, MaxInitialDatagramSize)
	if err != nil {
		return
	}
	_, _ = conn.Write(pkt)
}

func classifyControlIOErr(err error, subCtx, parentCtx context.Context) string {
	if wireguard.IsWireLimitErr(err) {
		return "wire_limit_exceeded"
	}
	if parentCtx.Err() != nil {
		return "canceled"
	}
	if errors.Is(subCtx.Err(), context.DeadlineExceeded) {
		return "timeout"
	}
	return wireguard.ClassifyNetErr(err, "error")
}
