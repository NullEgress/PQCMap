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
	"net/netip"
	"strings"
	"syscall"
	"time"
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
)

// BuildPaddedClientHello builds a valid RFC 8446 TLS 1.3 ClientHello using a real ephemeral
// X25519 key share and RFC 7685 padding (ext 0x0015) matching Pass-2 ALPN/TLS 1.2 suites
// without any PQC codepoints.
func BuildPaddedClientHello(sni string, targetSize int) ([]byte, error) {
	if targetSize < minControlHelloSize {
		targetSize = minControlHelloSize
	}
	if targetSize > maxControlHelloSize {
		targetSize = maxControlHelloSize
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

	// application_layer_protocol_negotiation (0x0010): mirror Pass-2 h2/http/1.1.
	// Protocol list bytes: 1+2 ("h2") + 1+8 ("http/1.1") = 12 (0x000c).
	exts = appendExt(exts, 0x0010, []byte{
		0x00, 0x0c,
		0x02, 'h', '2',
		0x08, 'h', 't', 't', 'p', '/', '1', '.', '1',
	})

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
	if baseWireLen+4 < targetSize {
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

	// application_layer_protocol_negotiation (0x0010): mirror Pass-2 h2/http/1.1.
	exts = appendExt(exts, 0x0010, []byte{
		0x00, 0x0c,
		0x02, 'h', '2',
		0x08, 'h', 't', 't', 'p', '/', '1', '.', '1',
	})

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
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	hello, err := BuildAES256ClientHello(sni)
	if err != nil {
		return false, err
	}

	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := dialer.DialContext(dctx, "tcp", addr)
	if err != nil {
		return false, &dialError{err: err}
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer func() {
		stop()
		_ = conn.Close()
	}()

	if dl, ok := dctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(hello); err != nil {
		if ctx.Err() == nil && errors.Is(dctx.Err(), context.DeadlineExceeded) {
			return false, context.DeadlineExceeded
		}
		return false, err
	}

	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		if ctx.Err() == nil && errors.Is(dctx.Err(), context.DeadlineExceeded) {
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
	if _, err := io.ReadFull(conn, payload); err != nil {
		if ctx.Err() == nil && errors.Is(dctx.Err(), context.DeadlineExceeded) {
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
		cipherSuite, tls13, perr := parseServerHelloCipher(payload)
		if perr != nil {
			return false, perr
		}
		return tls13 && cipherSuite == 0x1302, nil
	default:
		return false, fmt.Errorf("unexpected TLS content type 0x%02x", hdr[0])
	}
}

func parseServerHelloCipher(payload []byte) (uint16, bool, error) {
	if len(payload) < 4 {
		return 0, false, fmt.Errorf("truncated TLS handshake record (%d bytes)", len(payload))
	}
	if payload[0] != 0x02 {
		return 0, false, fmt.Errorf("unexpected handshake message type 0x%02x", payload[0])
	}
	hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if hsLen < 38 || 4+hsLen > len(payload) {
		return 0, false, fmt.Errorf("invalid ServerHello length %d (record=%d)", hsLen, len(payload))
	}
	msg := payload[4 : 4+hsLen]
	// legacy_version (2) + random (32) + session_id_len (1)
	sidLen := int(msg[34])
	if sidLen > 32 || 35+sidLen+3 > len(msg) {
		return 0, false, fmt.Errorf("invalid ServerHello session_id length %d", sidLen)
	}
	cipherSuite := binary.BigEndian.Uint16(msg[35+sidLen : 37+sidLen])
	// Check supported_versions (0x002b) extension for TLS 1.3 (0x0304).
	extOff := 38 + sidLen
	if extOff == len(msg) {
		// No extensions => TLS 1.2 ServerHello.
		return cipherSuite, false, nil
	}
	if extOff+2 > len(msg) {
		return 0, false, errors.New("truncated ServerHello extensions length")
	}
	extTotal := int(binary.BigEndian.Uint16(msg[extOff : extOff+2]))
	extOff += 2
	if extOff+extTotal > len(msg) {
		return 0, false, errors.New("ServerHello extensions overflow message")
	}
	end := extOff + extTotal
	for extOff+4 <= end {
		extType := binary.BigEndian.Uint16(msg[extOff : extOff+2])
		extLen := int(binary.BigEndian.Uint16(msg[extOff+2 : extOff+4]))
		extOff += 4
		if extOff+extLen > end {
			return 0, false, errors.New("truncated ServerHello extension")
		}
		if extType == 0x002b && extLen == 2 {
			ver := binary.BigEndian.Uint16(msg[extOff : extOff+2])
			return cipherSuite, ver == 0x0304, nil
		}
		extOff += extLen
	}
	return cipherSuite, false, nil
}

// RunControlProbe sends the RFC 7685 padded classical ClientHello and classifies the response.
func RunControlProbe(ctx context.Context, dialer *net.Dialer, addr, sni string, targetSize int, timeout time.Duration) ControlResult {
	res := ControlResult{Executed: true}
	if err := ctx.Err(); err != nil {
		res.Status = "canceled"
		res.Error = err.Error()
		return res
	}
	hello, err := BuildPaddedClientHello(sni, targetSize)
	if err != nil {
		res.Status = "error"
		res.Error = err.Error()
		return res
	}
	res.PaddedBytes = len(hello)

	start := time.Now()
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := dialer.DialContext(dctx, "tcp", addr)
	if err != nil {
		res.DurationMS = time.Since(start).Milliseconds()
		if ctx.Err() != nil {
			res.Status = "canceled"
		} else {
			res.Status = classifyDialErr(err)
		}
		res.Error = err.Error()
		return res
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer func() {
		stop()
		_ = conn.Close()
	}()

	if dl, ok := dctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	nWritten, err := conn.Write(hello)
	if err != nil {
		res.DurationMS = time.Since(start).Milliseconds()
		if ctx.Err() != nil {
			res.Status = "canceled"
		} else if nWritten == 0 {
			res.Status = classifyDialErr(err)
		} else if errors.Is(dctx.Err(), context.DeadlineExceeded) {
			res.Status = "timeout"
		} else {
			res.Status = classifyNetErr(err)
		}
		res.Error = err.Error()
		return res
	}

	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		res.DurationMS = time.Since(start).Milliseconds()
		if ctx.Err() != nil {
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
	if _, err := io.ReadFull(conn, payload); err != nil {
		res.DurationMS = time.Since(start).Milliseconds()
		if ctx.Err() != nil {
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
	if cleanSNI == "" || isIPLiteral(cleanSNI) {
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

func isIPLiteral(host string) bool {
	h := strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	_, err := netip.ParseAddr(h)
	return err == nil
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
