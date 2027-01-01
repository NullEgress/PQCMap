package sshprobe

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/NullEgress/PQCMap/internal/detect"
	"github.com/NullEgress/PQCMap/internal/wireguard"
)

const (
	defaultUserAgent    = "pqcmap-dev"
	defaultClientBanner = "SSH-2.0-" + defaultUserAgent
	maxSSHPacketBytes   = 65536
	maxPreKexPackets    = 8
	msgIgnore           = 2
	msgDebug            = 4
	msgKexInit          = 20
	maxNameListElements = 256
	sshMaxReadBytes     = 512 * 1024
	sshMaxWriteBytes    = 64 * 1024
)

// ClientVersion builds a sanitized RFC 4253 SSH client identification string
// ("SSH-2.0-pqcmap-<version>") from userAgent (defaulting to "pqcmap-dev").
func ClientVersion(userAgent string) string {
	trimmed := strings.TrimSpace(userAgent)
	trimmed = strings.TrimPrefix(trimmed, "SSH-2.0-")
	var b strings.Builder
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c >= 0x21 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	ua := b.String()
	if ua == "" {
		ua = defaultUserAgent
	}
	banner := "SSH-2.0-" + ua
	// RFC 4253 §4.2 caps the identification string at 255 bytes including CRLF (253 payload bytes).
	if len(banner) > 253 {
		banner = banner[:253]
	}
	return banner
}

// KEXInitInfo holds parsed RFC 4253 SSH_MSG_KEXINIT server capabilities.
type KEXInitInfo struct {
	Banner     string
	KEX        []string
	HostKeys   []string
	CiphersC2S []string
	CiphersS2C []string
	MACsC2S    []string
	MACsS2C    []string
	ResolvedIP string
}

// CaptureKEXInit connects, exchanges SSH banners and a minimal client KEXINIT, and parses
// the server's SSH_MSG_KEXINIT without attempting authentication or completing KEX.
func CaptureKEXInit(ctx context.Context, dialer *net.Dialer, addr string, timeout time.Duration) (KEXInitInfo, error) {
	return captureKEXInitWithBanner(ctx, dialer, addr, timeout, defaultClientBanner)
}

func captureKEXInitWithBanner(ctx context.Context, dialer *net.Dialer, addr string, timeout time.Duration, bannerStr string) (KEXInitInfo, error) {
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return captureKEXInit(dctx, ctx, dialer, addr, bannerStr)
}

func captureKEXInit(dctx, parentCtx context.Context, dialer *net.Dialer, addr string, bannerStr string) (KEXInitInfo, error) {
	if dialer == nil {
		dialer = &net.Dialer{}
	}

	rawConn, err := dialer.DialContext(dctx, "tcp", addr)
	if err != nil {
		if wireguard.IsWireLimitErr(err) {
			return KEXInitInfo{}, err
		}
		return KEXInitInfo{}, &sshDialError{err: err}
	}
	bc := wireguard.NewBoundedConn(rawConn, sshMaxReadBytes, sshMaxWriteBytes)
	stop := context.AfterFunc(dctx, func() { _ = bc.Close() })
	defer func() {
		stop()
		_ = bc.Close()
	}()

	info := KEXInitInfo{}
	if ra := bc.RemoteAddr(); ra != nil {
		if h, _, serr := net.SplitHostPort(ra.String()); serr == nil {
			info.ResolvedIP = h
		}
	}

	if dl, ok := dctx.Deadline(); ok {
		_ = bc.SetDeadline(dl)
	}
	r := bufio.NewReaderSize(bc, 4096)

	normalizeIOErr := func(stage string, ioErr error) error {
		if wireguard.IsWireLimitErr(ioErr) {
			return fmt.Errorf("%s: %w", stage, ioErr)
		}
		if bc.BytesRead() > sshMaxReadBytes {
			return fmt.Errorf("%s: %w", stage, wireguard.ErrReadLimitExceeded)
		}
		if parentCtx.Err() == nil && errors.Is(dctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("%s: %w: %v", stage, context.DeadlineExceeded, ioErr)
		}
		return fmt.Errorf("%s: %w", stage, ioErr)
	}

	banner, err := detect.ReadSSHBanner(r)
	if err != nil {
		return info, normalizeIOErr("reading SSH banner", err)
	}
	info.Banner = banner

	if _, err := io.WriteString(bc, bannerStr+"\r\n"); err != nil {
		return info, normalizeIOErr("sending SSH banner", err)
	}
	if err := writeClientKEXInit(bc); err != nil {
		return info, normalizeIOErr("sending SSH_MSG_KEXINIT", err)
	}

	var payload []byte
	for range maxPreKexPackets + 1 {
		payload, err = readUnencryptedPacket(r)
		if err != nil {
			return info, normalizeIOErr("reading server SSH_MSG_KEXINIT", err)
		}
		if payload[0] == msgIgnore || payload[0] == msgDebug {
			continue
		}
		break
	}
	if err := parseKEXInitPayload(payload, &info); err != nil {
		return info, err
	}
	return info, nil
}

func writeClientKEXInit(w io.Writer) error {
	var payload []byte
	payload = append(payload, msgKexInit)
	var cookie [16]byte
	if _, err := io.ReadFull(rand.Reader, cookie[:]); err != nil {
		return err
	}
	payload = append(payload, cookie[:]...)

	lists := []string{
		"mlkem1024nistp384-sha384,mlkem768x25519-sha256,mlkem768nistp256-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp384,ecdh-sha2-nistp256,diffie-hellman-group14-sha256",
		"ssh-ed25519,ecdsa-sha2-nistp384,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256,ssh-rsa",
		"aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-gcm@openssh.com",
		"aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-gcm@openssh.com",
		"hmac-sha2-256-etm@openssh.com,hmac-sha2-256",
		"hmac-sha2-256-etm@openssh.com,hmac-sha2-256",
		"none",
		"none",
		"",
		"",
	}
	for _, item := range lists {
		payload = appendSSHString(payload, item)
	}
	payload = append(payload, 0, 0, 0, 0, 0)

	const blockSize = 8
	padLen := blockSize - ((5 + len(payload)) % blockSize)
	if padLen < 4 {
		padLen += blockSize
	}
	pktLen := 1 + len(payload) + padLen
	pkt := make([]byte, 4+pktLen)
	binary.BigEndian.PutUint32(pkt[0:4], uint32(pktLen))
	pkt[4] = byte(padLen)
	copy(pkt[5:], payload)
	_, err := w.Write(pkt)
	return err
}

func readUnencryptedPacket(r io.Reader) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	pktLen := binary.BigEndian.Uint32(lenBuf[:])
	// RFC 4253 §6: minimum packet length 12, aligned to 8-byte block, bounded max 65536.
	if pktLen < 12 || pktLen > maxSSHPacketBytes || (4+uint64(pktLen))%8 != 0 {
		return nil, fmt.Errorf("SSH packet length %d violates RFC 4253 bounds/alignment", pktLen)
	}
	body := make([]byte, pktLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	padLen := int(body[0])
	if padLen < 4 || padLen >= len(body)-1 {
		return nil, fmt.Errorf("invalid SSH packet padding length %d (packet=%d)", padLen, pktLen)
	}
	payload := body[1 : len(body)-padLen]
	if len(payload) == 0 {
		return nil, errors.New("empty SSH packet payload")
	}
	return payload, nil
}

// ParseKEXInitPayload parses an RFC 4253 SSH_MSG_KEXINIT payload into info.
// Exported for direct adversarial boundary unit tests.
func ParseKEXInitPayload(payload []byte, info *KEXInitInfo) error {
	return parseKEXInitPayload(payload, info)
}

func parseKEXInitPayload(payload []byte, info *KEXInitInfo) error {
	if len(payload) < 62 {
		return fmt.Errorf("SSH_MSG_KEXINIT payload too short (%d bytes)", len(payload))
	}
	if payload[0] != msgKexInit {
		return fmt.Errorf("expected SSH_MSG_KEXINIT (20), got message type %d", payload[0])
	}
	pos := 17
	lists := make([][]string, 10)
	for i := range 10 {
		if pos+4 > len(payload) {
			return fmt.Errorf("truncated name-list header at index %d", i)
		}
		n := binary.BigEndian.Uint32(payload[pos : pos+4])
		pos += 4
		if uint64(pos)+uint64(n) > uint64(len(payload)) {
			return fmt.Errorf("name-list %d length %d overflows payload (%d remaining)", i, n, len(payload)-pos)
		}
		raw := string(payload[pos : pos+int(n)])
		pos += int(n)
		parsed, err := splitNameList(raw)
		if err != nil {
			return fmt.Errorf("name-list %d: %w", i, err)
		}
		lists[i] = parsed
	}
	if pos+5 > len(payload) {
		return errors.New("truncated trailing fields in SSH_MSG_KEXINIT")
	}
	info.KEX = lists[0]
	info.HostKeys = lists[1]
	info.CiphersC2S = lists[2]
	info.CiphersS2C = lists[3]
	info.MACsC2S = lists[4]
	info.MACsS2C = lists[5]
	return nil
}

func splitNameList(s string) ([]string, error) {
	if s == "" {
		return nil, nil
	}
	parts := strings.SplitN(s, ",", maxNameListElements+1)
	if len(parts) > maxNameListElements {
		return nil, fmt.Errorf("exceeds maximum of %d elements", maxNameListElements)
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			return nil, errors.New("empty element in SSH name-list")
		}
		for i := 0; i < len(p); i++ {
			c := p[i]
			// RFC 4251 §6: US-ASCII printable chars (0x21..0x7E) excluding comma (0x2C).
			if c < 0x21 || c > 0x7e || c == ',' {
				return nil, fmt.Errorf("invalid byte 0x%02x in SSH algorithm name", c)
			}
		}
		out = append(out, p)
	}
	return out, nil
}

func appendSSHString(dst []byte, s string) []byte {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	dst = append(dst, lenBuf[:]...)
	return append(dst, s...)
}
