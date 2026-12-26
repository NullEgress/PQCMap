package detect

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	ProtocolTLS = "tls"
	ProtocolSSH = "ssh"

	MaxBannerLines   = 32
	MaxBannerLineLen = 255
	MaxPreBannerSize = 8192
)

// Result holds the detected protocol and detection basis.
type Result struct {
	Protocol   string
	DetectedBy string
	ResolvedIP string
}

// IsDefaultSSHPort identifies common SSH ports where banner peeking happens first.
func IsDefaultSSHPort(port int) bool {
	return port == 22 || port == 2222
}

// ReadSSHBanner reads up to MaxBannerLines RFC 4253 pre-banner lines until an "SSH-" banner appears.
// Returns the sanitized banner string (without CRLF) or an error on timeout/malformed/oversized input.
func ReadSSHBanner(r *bufio.Reader) (string, error) {
	total := 0
	for range MaxBannerLines {
		line, err := readBoundedLine(r, MaxBannerLineLen+2) // allow \r\n
		if err != nil {
			return "", err
		}
		total += len(line)
		if total > MaxPreBannerSize {
			return "", errors.New("SSH pre-banner exceeds 8 KiB limit")
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(trimmed, "SSH-") {
			if len(trimmed) > MaxBannerLineLen {
				return "", errors.New("SSH banner exceeds RFC 4253 255-byte limit")
			}
			for i := 0; i < len(trimmed); i++ {
				if trimmed[i] < 0x20 || trimmed[i] > 0x7e {
					return "", errors.New("SSH banner contains forbidden control or non-ASCII byte")
				}
			}
			if !strings.HasPrefix(trimmed, "SSH-2.0-") && !strings.HasPrefix(trimmed, "SSH-1.99-") {
				return trimmed, errors.New("unsupported SSH protocol banner")
			}
			return trimmed, nil
		}
	}
	return "", errors.New("SSH server did not emit banner within 32 lines")
}

func readBoundedLine(r *bufio.Reader, maxBytes int) (string, error) {
	var buf []byte
	for len(buf) < maxBytes {
		b, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		buf = append(buf, b)
		if b == '\n' {
			return string(buf), nil
		}
	}
	return "", errors.New("banner line exceeds maximum length")
}

// Detect resolves the target protocol without sending destructive or auth payloads.
// dialHost may be a pinned IP literal (preferred to avoid redundant DNS resolution) or a hostname.
func Detect(ctx context.Context, dialer *net.Dialer, dialHost string, port int, explicitScheme string, timeout time.Duration) Result {
	scheme := strings.ToLower(strings.TrimSpace(explicitScheme))
	if scheme == ProtocolTLS || scheme == ProtocolSSH {
		return Result{Protocol: scheme, DetectedBy: "explicit_scheme"}
	}
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	addr := net.JoinHostPort(dialHost, strconv.Itoa(port))

	if IsDefaultSSHPort(port) {
		if ok, ip := PeekSSHBanner(ctx, dialer, addr, timeout); ok {
			return Result{Protocol: ProtocolSSH, DetectedBy: "ssh_banner", ResolvedIP: ip}
		}
		return Result{Protocol: ProtocolTLS, DetectedBy: "default_tls_after_ssh_miss"}
	}

	return Result{Protocol: ProtocolTLS, DetectedBy: "default_tls"}
}

// PeekSSHBanner checks whether the endpoint emits an RFC 4253 "SSH-" identification string
// (allowing legal/MOTD pre-banner lines).
func PeekSSHBanner(ctx context.Context, dialer *net.Dialer, addr string, timeout time.Duration) (bool, string) {
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	pctx, cancel := context.WithTimeout(ctx, minDuration(timeout, 2*time.Second))
	defer cancel()

	conn, err := dialer.DialContext(pctx, "tcp", addr)
	if err != nil {
		return false, ""
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer func() {
		stop()
		_ = conn.Close()
	}()

	ip := remoteIP(conn)
	if dl, ok := pctx.Deadline(); ok {
		_ = conn.SetReadDeadline(dl)
	}
	r := bufio.NewReaderSize(conn, 512)
	banner, berr := ReadSSHBanner(r)
	if strings.HasPrefix(banner, "SSH-") && berr == nil {
		return true, ip
	}
	return false, ip
}

func remoteIP(conn net.Conn) string {
	if conn == nil || conn.RemoteAddr() == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return conn.RemoteAddr().String()
	}
	return host
}

func minDuration(a, b time.Duration) time.Duration {
	if a <= 0 || b < a {
		return b
	}
	return a
}
