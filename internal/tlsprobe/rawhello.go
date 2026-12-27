package tlsprobe

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/NullEgress/PQCMap/internal/tlswire"
	"github.com/NullEgress/PQCMap/internal/wireguard"
)

// ControlResult captures the outcome of an RFC 7685 padded classical TLS 1.3 ClientHello probe.
type ControlResult struct {
	Executed     bool
	PaddedBytes  int
	Status       string
	DurationMS   int64
	Error        string
	TLSAlertCode *uint8
}

const (
	minControlHelloSize = 1600
	maxControlHelloSize = 8192
	// RFC 8446 §5.1 TLSPlaintext record fragment maximum is 2^14 bytes.
	maxTLSRecordBody = 16384
	tlsMaxReadBytes  = 1024 * 1024
	tlsMaxWriteBytes = 128 * 1024
)

type rawDialConfig struct {
	dialer          *net.Dialer
	addr            string
	dialFn          func(ctx context.Context) (net.Conn, error)
	nextProtos      []string
	classifyDialErr func(error) (status string, skipPass2 bool)
}

func effectiveTLSNextProtos(nextProtos []string) []string {
	if nextProtos == nil {
		return []string{"h2", "http/1.1"}
	}
	if len(nextProtos) == 0 {
		return nil
	}
	out := make([]string, len(nextProtos))
	copy(out, nextProtos)
	return out
}

func dialRawConn(dctx context.Context, cfg rawDialConfig) (*wireguard.BoundedConn, string, error) {
	var (
		rawConn net.Conn
		err     error
	)
	if cfg.dialFn != nil {
		rawConn, err = cfg.dialFn(dctx)
	} else {
		d := cfg.dialer
		if d == nil {
			d = &net.Dialer{}
		}
		rawConn, err = d.DialContext(dctx, "tcp", cfg.addr)
	}
	if err != nil {
		if wireguard.IsWireLimitErr(err) {
			return nil, "", err
		}
		return nil, "", &dialError{err: err}
	}
	if rawConn == nil {
		return nil, "", &dialError{err: errors.New("dial function returned nil connection")}
	}
	ip := ""
	if ra := rawConn.RemoteAddr(); ra != nil {
		if h, _, serr := net.SplitHostPort(ra.String()); serr == nil {
			ip = h
		}
	}
	return wireguard.NewBoundedConn(rawConn, tlsMaxReadBytes, tlsMaxWriteBytes), ip, nil
}

func normalizeTLSWireLimitErr(err error, bc *wireguard.BoundedConn) error {
	if err == nil {
		return nil
	}
	if wireguard.IsWireLimitErr(err) {
		return err
	}
	if bc != nil && bc.BytesRead() > tlsMaxReadBytes {
		return wireguard.ErrReadLimitExceeded
	}
	if bc != nil && bc.BytesWritten() > tlsMaxWriteBytes {
		return wireguard.ErrWriteLimitExceeded
	}
	return err
}

func appendALPNExt(exts []byte, nextProtos []string) ([]byte, error) {
	protos := effectiveTLSNextProtos(nextProtos)
	if len(protos) == 0 {
		return exts, nil
	}
	var list []byte
	for _, p := range protos {
		if len(p) == 0 || len(p) > 255 {
			return nil, fmt.Errorf("invalid ALPN protocol length (%d)", len(p))
		}
		list = append(list, byte(len(p)))
		list = append(list, p...)
	}
	if len(list) > 65535 {
		return nil, errors.New("ALPN extension exceeds 65535 bytes")
	}
	payload := make([]byte, 2+len(list))
	binary.BigEndian.PutUint16(payload[0:2], uint16(len(list)))
	copy(payload[2:], list)
	return appendExt(exts, 0x0010, payload), nil
}

// BuildPaddedClientHello builds a valid RFC 8446 TLS 1.3 ClientHello using a real ephemeral
// X25519 key share and RFC 7685 padding (ext 0x0015) matching Pass-2 ALPN/TLS 1.2 suites
// without any PQC codepoints.
func BuildPaddedClientHello(sni string, targetSize int) ([]byte, error) {
	if targetSize < minControlHelloSize {
		targetSize = minControlHelloSize
	}
	return buildClassicalClientHello(sni, targetSize, nil)
}

func buildClassicalClientHello(sni string, targetSize int, nextProtos []string) ([]byte, error) {
	if targetSize > 0 {
		if targetSize < minControlHelloSize {
			targetSize = minControlHelloSize
		}
		if targetSize > maxControlHelloSize {
			targetSize = maxControlHelloSize
		}
	}

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating ephemeral X25519 key: %w", err)
	}
	pub := priv.PublicKey().Bytes()

	var randomBytes [32]byte
	if _, err := io.ReadFull(rand.Reader, randomBytes[:]); err != nil {
		return nil, fmt.Errorf("generating ClientHello random: %w", err)
	}
	var sessionID [32]byte
	if _, err := io.ReadFull(rand.Reader, sessionID[:]); err != nil {
		return nil, fmt.Errorf("generating ClientHello session id: %w", err)
	}

	var exts []byte
	exts, err = appendSNIExt(exts, sni)
	if err != nil {
		return nil, err
	}

	// supported_groups (0x000a): classical only (X25519, P-256, P-384, P-521).
	exts = appendExt(exts, 0x000a, []byte{
		0x00, 0x08,
		0x00, 0x1d, // X25519
		0x00, 0x17, // secp256r1
		0x00, 0x18, // secp384r1
		0x00, 0x19, // secp521r1
	})

	// ec_point_formats (0x000b): uncompressed.
	exts = appendExt(exts, 0x000b, []byte{0x01, 0x00})

	// application_layer_protocol_negotiation (0x0010): mirror Pass-2 ALPN or omit when empty.
	exts, err = appendALPNExt(exts, nextProtos)
	if err != nil {
		return nil, err
	}

	// signature_algorithms (0x000d): classical only.
	exts = appendExt(exts, 0x000d, []byte{
		0x00, 0x10,
		0x04, 0x03, // ecdsa_secp256r1_sha256
		0x05, 0x03, // ecdsa_secp384r1_sha384
		0x06, 0x03, // ecdsa_secp521r1_sha512
		0x08, 0x04, // rsa_pss_rsae_sha256
		0x08, 0x05, // rsa_pss_rsae_sha384
		0x08, 0x06, // rsa_pss_rsae_sha512
		0x08, 0x07, // ed25519
		0x04, 0x01, // rsa_pkcs1_sha256
	})

	// supported_versions (0x002b): TLS 1.3 and TLS 1.2.
	exts = appendExt(exts, 0x002b, []byte{0x04, 0x03, 0x04, 0x03, 0x03})

	// psk_key_exchange_modes (0x002d): psk_dhe_ke.
	exts = appendExt(exts, 0x002d, []byte{0x01, 0x01})

	// key_share (0x0033): real X25519 share.
	ks := make([]byte, 2+2+2+len(pub))
	binary.BigEndian.PutUint16(ks[0:2], uint16(4+len(pub)))
	binary.BigEndian.PutUint16(ks[2:4], 0x001d)
	binary.BigEndian.PutUint16(ks[4:6], uint16(len(pub)))
	copy(ks[6:], pub)
	exts = appendExt(exts, 0x0033, ks)

	// Mirror Pass-2 TLS 1.3 + classical TLS 1.2 AES-128/256-GCM suites.
	cipherSuites := []byte{
		0x00, 0x0e,
		0x13, 0x01, // TLS_AES_128_GCM_SHA256
		0x13, 0x02, // TLS_AES_256_GCM_SHA384
		0x13, 0x03, // TLS_CHACHA20_POLY1305_SHA256
		0xc0, 0x2f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
		0xc0, 0x30, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
		0xc0, 0x2b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
		0xc0, 0x2c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
	}
	baseBodyLen := 2 + len(randomBytes) + 1 + len(sessionID) + len(cipherSuites) + 2 + 2 + len(exts)
	baseWireLen := 5 + 4 + baseBodyLen
	if targetSize > 0 && baseWireLen+4 < targetSize {
		padLen := targetSize - baseWireLen - 4
		exts = appendExt(exts, 0x0015, make([]byte, padLen))
	}

	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, randomBytes[:]...)
	body = append(body, byte(len(sessionID)))
	body = append(body, sessionID[:]...)
	body = append(body, cipherSuites...)
	body = append(body, 0x01, 0x00)
	extLen := make([]byte, 2)
	binary.BigEndian.PutUint16(extLen, uint16(len(exts)))
	body = append(body, extLen...)
	body = append(body, exts...)

	hsLen := len(body)
	hs := make([]byte, 4+hsLen)
	hs[0] = 0x01
	hs[1] = byte(hsLen >> 16)
	hs[2] = byte(hsLen >> 8)
	hs[3] = byte(hsLen)
	copy(hs[4:], body)

	if len(hs) > maxTLSRecordBody {
		return nil, fmt.Errorf("padded ClientHello exceeds TLS record limit (%d > %d)", len(hs), maxTLSRecordBody)
	}
	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec, nil
}

// BuildAES256ClientHello constructs a minimal TLS 1.3 ClientHello offering only
// TLS_AES_256_GCM_SHA384 (0x1302), the full PQC + classical supported_groups set
// [SecP384r1MLKEM1024, MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768, X25519, P-256, P-384, P-521],
// and an ephemeral X25519 key share to probe server AES-256-GCM support without altering
// Pass-2 server-preference enforcement semantics.
func BuildAES256ClientHello(sni string) ([]byte, error) {
	return buildAES256ClientHelloWithALPN(sni, nil)
}

func buildAES256ClientHelloWithALPN(sni string, nextProtos []string) ([]byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating ephemeral X25519 key: %w", err)
	}
	pub := priv.PublicKey().Bytes()

	var randomBytes [32]byte
	if _, err := io.ReadFull(rand.Reader, randomBytes[:]); err != nil {
		return nil, fmt.Errorf("generating ClientHello random: %w", err)
	}
	var sessionID [32]byte
	if _, err := io.ReadFull(rand.Reader, sessionID[:]); err != nil {
		return nil, fmt.Errorf("generating ClientHello session id: %w", err)
	}

	var exts []byte
	exts, err = appendSNIExt(exts, sni)
	if err != nil {
		return nil, err
	}

	// supported_groups (0x000a): full PQC + classical group set so CurveP384/P521/P256
	// and PQC-only servers reply with ServerHello or HelloRetryRequest.
	exts = appendExt(exts, 0x000a, []byte{
		0x00, 0x10,
		0x11, 0xed, // SecP384r1MLKEM1024
		0x02, 0x02, // MLKEM1024
		0x11, 0xec, // X25519MLKEM768
		0x11, 0xeb, // SecP256r1MLKEM768
		0x00, 0x1d, // X25519
		0x00, 0x17, // secp256r1
		0x00, 0x18, // secp384r1
		0x00, 0x19, // secp521r1
	})

	// application_layer_protocol_negotiation (0x0010): mirror Pass-2 ALPN or omit when empty.
	exts, err = appendALPNExt(exts, nextProtos)
	if err != nil {
		return nil, err
	}

	// signature_algorithms (0x000d): include ML-DSA-87/65/44 and standard classical schemes
	// so servers with ML-DSA or classical certificates accept the ClientHello.
	exts = appendExt(exts, 0x000d, []byte{
		0x00, 0x16,
		0x09, 0x06, // mldsa87
		0x09, 0x05, // mldsa65
		0x09, 0x04, // mldsa44
		0x04, 0x03, // ecdsa_secp256r1_sha256
		0x05, 0x03, // ecdsa_secp384r1_sha384
		0x06, 0x03, // ecdsa_secp521r1_sha512
		0x08, 0x04, // rsa_pss_rsae_sha256
		0x08, 0x05, // rsa_pss_rsae_sha384
		0x08, 0x06, // rsa_pss_rsae_sha512
		0x08, 0x07, // ed25519
		0x04, 0x01, // rsa_pkcs1_sha256
	})

	// supported_versions (0x002b): TLS 1.3 only.
	exts = appendExt(exts, 0x002b, []byte{0x02, 0x03, 0x04})

	// psk_key_exchange_modes (0x002d): psk_dhe_ke.
	exts = appendExt(exts, 0x002d, []byte{0x01, 0x01})

	// key_share (0x0033): ephemeral X25519 share.
	ks := make([]byte, 2+2+2+len(pub))
	binary.BigEndian.PutUint16(ks[0:2], uint16(4+len(pub)))
	binary.BigEndian.PutUint16(ks[2:4], 0x001d)
	binary.BigEndian.PutUint16(ks[4:6], uint16(len(pub)))
	copy(ks[6:], pub)
	exts = appendExt(exts, 0x0033, ks)

	// Offer TLS_AES_256_GCM_SHA384 (0x1302) exclusively.
	cipherSuites := []byte{0x00, 0x02, 0x13, 0x02}

	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, randomBytes[:]...)
	body = append(body, byte(len(sessionID)))
	body = append(body, sessionID[:]...)
	body = append(body, cipherSuites...)
	body = append(body, 0x01, 0x00)
	extLen := make([]byte, 2)
	binary.BigEndian.PutUint16(extLen, uint16(len(exts)))
	body = append(body, extLen...)
	body = append(body, exts...)

	hsLen := len(body)
	hs := make([]byte, 4+hsLen)
	hs[0] = 0x01
	hs[1] = byte(hsLen >> 16)
	hs[2] = byte(hsLen >> 8)
	hs[3] = byte(hsLen)
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec, nil
}

// ProbeAES256Capability sends a minimal TLS 1.3 ClientHello offering only TLS_AES_256_GCM_SHA384 (0x1302).
// Returns (true, nil) if ServerHello or HelloRetryRequest selects cipher 0x1302 (TLS 1.3),
// (false, nil) on a valid TLS alert or selection of a different cipher/version, and (false, err)
// on transport or malformed-record errors.
func ProbeAES256Capability(ctx context.Context, dialer *net.Dialer, addr, sni string, timeout time.Duration) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return probeAES256CapabilityWithConfig(dctx, ctx, rawDialConfig{dialer: dialer, addr: addr}, sni)
}

func probeAES256CapabilityWithConfig(dctx, parentCtx context.Context, dialCfg rawDialConfig, sni string) (bool, error) {
	if err := parentCtx.Err(); err != nil {
		return false, err
	}
	hello, err := buildAES256ClientHelloWithALPN(sni, dialCfg.nextProtos)
	if err != nil {
		return false, err
	}

	bc, _, err := dialRawConn(dctx, dialCfg)
	if err != nil {
		return false, err
	}
	stop := context.AfterFunc(dctx, func() { _ = bc.Close() })
	defer func() {
		stop()
		_ = bc.Close()
	}()

	if dl, ok := dctx.Deadline(); ok {
		_ = bc.SetDeadline(dl)
	}
	if _, err := bc.Write(hello); err != nil {
		err = normalizeTLSWireLimitErr(err, bc)
		if wireguard.IsWireLimitErr(err) {
			return false, err
		}
		if parentCtx.Err() == nil && errors.Is(dctx.Err(), context.DeadlineExceeded) {
			return false, context.DeadlineExceeded
		}
		return false, err
	}

	var hdr [5]byte
	if _, err := io.ReadFull(bc, hdr[:]); err != nil {
		err = normalizeTLSWireLimitErr(err, bc)
		if wireguard.IsWireLimitErr(err) {
			return false, err
		}
		if parentCtx.Err() == nil && errors.Is(dctx.Err(), context.DeadlineExceeded) {
			return false, context.DeadlineExceeded
		}
		return false, err
	}
	if hdr[1] != 0x03 || hdr[2] > 0x04 {
		return false, fmt.Errorf("invalid TLS record version 0x%02x%02x", hdr[1], hdr[2])
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen < 1 || recLen > maxTLSRecordBody {
		return false, fmt.Errorf("invalid TLS record length %d", recLen)
	}
	payload := make([]byte, recLen)
	if _, err := io.ReadFull(bc, payload); err != nil {
		err = normalizeTLSWireLimitErr(err, bc)
		if wireguard.IsWireLimitErr(err) {
			return false, err
		}
		if parentCtx.Err() == nil && errors.Is(dctx.Err(), context.DeadlineExceeded) {
			return false, context.DeadlineExceeded
		}
		return false, err
	}

	switch hdr[0] {
	case 0x15: // TLS Alert
		if len(payload) != 2 || (payload[0] != 1 && payload[0] != 2) {
			return false, fmt.Errorf("malformed TLS alert record (len=%d)", len(payload))
		}
		return false, nil
	case 0x16: // Handshake (ServerHello or HelloRetryRequest; both have HandshakeType 0x02)
		cipherSuite, tls13, complete, perr := tlswire.ParseServerHelloCipher(payload)
		if perr != nil {
			return false, perr
		}
		if !complete {
			return false, fmt.Errorf("truncated TLS ServerHello record (%d bytes)", len(payload))
		}
		return tls13 && cipherSuite == 0x1302, nil
	default:
		return false, fmt.Errorf("unexpected TLS content type 0x%02x", hdr[0])
	}
}

// RunControlProbe sends the RFC 7685 padded classical ClientHello and classifies the response.
func RunControlProbe(ctx context.Context, dialer *net.Dialer, addr, sni string, targetSize int, timeout time.Duration) ControlResult {
	if err := ctx.Err(); err != nil {
		return ControlResult{Executed: true, Status: "canceled", Error: err.Error()}
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return runControlProbeWithConfig(dctx, ctx, rawDialConfig{dialer: dialer, addr: addr}, sni, targetSize)
}

func runControlProbeWithConfig(dctx, parentCtx context.Context, dialCfg rawDialConfig, sni string, targetSize int) ControlResult {
	if targetSize < minControlHelloSize {
		targetSize = minControlHelloSize
	}
	hello, err := buildClassicalClientHello(sni, targetSize, dialCfg.nextProtos)
	if err != nil {
		return ControlResult{Executed: true, Status: "error", Error: err.Error()}
	}
	return runRawClientHelloProbe(dctx, parentCtx, dialCfg, hello)
}

func runUnpaddedSanityProbe(dctx, parentCtx context.Context, dialCfg rawDialConfig, sni string) ControlResult {
	hello, err := buildClassicalClientHello(sni, 0, dialCfg.nextProtos)
	if err != nil {
		return ControlResult{Executed: true, Status: "error", Error: err.Error()}
	}
	return runRawClientHelloProbe(dctx, parentCtx, dialCfg, hello)
}

func runRawClientHelloProbe(dctx, parentCtx context.Context, dialCfg rawDialConfig, hello []byte) ControlResult {
	res := ControlResult{Executed: true, PaddedBytes: len(hello)}
	if err := parentCtx.Err(); err != nil {
		res.Status = "canceled"
		res.Error = err.Error()
		return res
	}

	start := time.Now()
	bc, _, err := dialRawConn(dctx, dialCfg)
	if err != nil {
		res.DurationMS = time.Since(start).Milliseconds()
		if wireguard.IsWireLimitErr(err) {
			res.Status = "wire_limit_exceeded"
		} else if parentCtx.Err() != nil {
			res.Status = "canceled"
		} else {
			if dialCfg.classifyDialErr != nil {
				if custom, _ := dialCfg.classifyDialErr(err); custom != "" {
					res.Status = custom
				}
			}
			if res.Status == "" {
				if errors.Is(dctx.Err(), context.DeadlineExceeded) {
					res.Status = "dial_timeout"
				} else {
					res.Status = classifyDialErr(err)
				}
			}
		}
		res.Error = err.Error()
		return res
	}
	stop := context.AfterFunc(dctx, func() { _ = bc.Close() })
	defer func() {
		stop()
		_ = bc.Close()
	}()

	if dl, ok := dctx.Deadline(); ok {
		_ = bc.SetDeadline(dl)
	}
	nWritten, err := bc.Write(hello)
	if err != nil {
		err = normalizeTLSWireLimitErr(err, bc)
		res.DurationMS = time.Since(start).Milliseconds()
		if wireguard.IsWireLimitErr(err) {
			res.Status = "wire_limit_exceeded"
		} else if parentCtx.Err() != nil {
			res.Status = "canceled"
		} else if nWritten <= 0 {
			if errors.Is(dctx.Err(), context.DeadlineExceeded) {
				res.Status = "dial_timeout"
			} else {
				res.Status = classifyDialErr(err)
			}
		} else if errors.Is(dctx.Err(), context.DeadlineExceeded) {
			res.Status = "timeout"
		} else {
			res.Status = classifyNetErr(err)
		}
		res.Error = err.Error()
		return res
	}

	var hdr [5]byte
	if _, err := io.ReadFull(bc, hdr[:]); err != nil {
		err = normalizeTLSWireLimitErr(err, bc)
		res.DurationMS = time.Since(start).Milliseconds()
		if wireguard.IsWireLimitErr(err) {
			res.Status = "wire_limit_exceeded"
		} else if parentCtx.Err() != nil {
			res.Status = "canceled"
		} else if errors.Is(dctx.Err(), context.DeadlineExceeded) {
			res.Status = "timeout"
		} else {
			res.Status = classifyNetErr(err)
		}
		res.Error = err.Error()
		return res
	}
	if hdr[1] != 0x03 || hdr[2] > 0x04 {
		res.DurationMS = time.Since(start).Milliseconds()
		res.Status = "invalid_record"
		res.Error = fmt.Sprintf("invalid TLS record version 0x%02x%02x", hdr[1], hdr[2])
		return res
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen < 1 || recLen > maxTLSRecordBody {
		res.DurationMS = time.Since(start).Milliseconds()
		res.Status = "invalid_record"
		res.Error = fmt.Sprintf("invalid TLS record length %d", recLen)
		return res
	}
	payload := make([]byte, recLen)
	if _, err := io.ReadFull(bc, payload); err != nil {
		err = normalizeTLSWireLimitErr(err, bc)
		res.DurationMS = time.Since(start).Milliseconds()
		if wireguard.IsWireLimitErr(err) {
			res.Status = "wire_limit_exceeded"
		} else if parentCtx.Err() != nil {
			res.Status = "canceled"
		} else if errors.Is(dctx.Err(), context.DeadlineExceeded) {
			res.Status = "timeout"
		} else {
			res.Status = classifyNetErr(err)
		}
		res.Error = err.Error()
		return res
	}
	res.DurationMS = time.Since(start).Milliseconds()

	switch hdr[0] {
	case 0x16: // Handshake
		if len(payload) < 4 {
			res.Status = "invalid_record"
			res.Error = fmt.Sprintf("truncated TLS handshake record (%d bytes)", len(payload))
			return res
		}
		if payload[0] == 0x02 {
			res.Status = "server_hello"
			return res
		}
		res.Status = "handshake_other"
		return res
	case 0x15: // Alert (RFC 8446 §6: strictly 2 bytes, level 1=warning or 2=fatal)
		if len(payload) != 2 || (payload[0] != 1 && payload[0] != 2) {
			res.Status = "invalid_record"
			res.Error = fmt.Sprintf("malformed TLS alert record (len=%d)", len(payload))
			return res
		}
		res.Status = "tls_alert"
		code := payload[1]
		res.TLSAlertCode = &code
		res.Error = fmt.Sprintf("TLS alert level=%d code=%d", payload[0], payload[1])
		return res
	default:
		res.Status = "unexpected_record"
		res.Error = fmt.Sprintf("unexpected TLS content type 0x%02x", hdr[0])
		return res
	}
}

func appendSNIExt(exts []byte, sni string) ([]byte, error) {
	cleanSNI := strings.TrimSuffix(strings.TrimSpace(sni), ".")
	// RFC 6066 §3: omit SNI for IP literals and forbid control chars / trailing dot.
	if cleanSNI == "" || tlswire.IsIPLiteral(cleanSNI) {
		return exts, nil
	}
	for i := 0; i < len(cleanSNI); i++ {
		if cleanSNI[i] <= 0x20 || cleanSNI[i] >= 0x7f {
			return nil, fmt.Errorf("SNI contains forbidden character")
		}
	}
	nameBytes := []byte(cleanSNI)
	if len(nameBytes) > 253 {
		return nil, fmt.Errorf("SNI exceeds 253 bytes")
	}
	serverNameEntry := make([]byte, 3+len(nameBytes))
	serverNameEntry[0] = 0x00
	binary.BigEndian.PutUint16(serverNameEntry[1:3], uint16(len(nameBytes)))
	copy(serverNameEntry[3:], nameBytes)

	serverNameList := make([]byte, 2+len(serverNameEntry))
	binary.BigEndian.PutUint16(serverNameList[0:2], uint16(len(serverNameEntry)))
	copy(serverNameList[2:], serverNameEntry)

	return appendExt(exts, 0x0000, serverNameList), nil
}

func appendExt(dst []byte, extType uint16, payload []byte) []byte {
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], extType)
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(payload)))
	dst = append(dst, hdr[:]...)
	return append(dst, payload...)
}

type dialError struct {
	err error
}

func (e *dialError) Error() string { return e.err.Error() }
func (e *dialError) Unwrap() error { return e.err }

func isDialErr(err error) bool {
	if err == nil {
		return false
	}
	var de *dialError
	if errors.As(err, &de) {
		return true
	}
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "dial"
}

func classifyDialErr(err error) string {
	switch classifyNetErr(err) {
	case "timeout":
		return "dial_timeout"
	case "reset":
		return "dial_reset"
	default:
		return "connect_error"
	}
}

func classifyNetErr(err error) string {
	if err == nil {
		return "ok"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return "reset"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "eof"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "reset by peer"), strings.Contains(msg, "forcibly closed"):
		return "reset"
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "deadline exceeded"):
		return "timeout"
	case strings.Contains(msg, "eof"):
		return "eof"
	default:
		return "connect_error"
	}
}
