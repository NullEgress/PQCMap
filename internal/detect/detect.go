package detect

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/NullEgress/PQCMap/internal/schema"
	"github.com/NullEgress/PQCMap/internal/wireguard"
)

const (
	ProtocolTLS      = schema.ProtocolTLS
	ProtocolSSH      = schema.ProtocolSSH
	ProtocolQUIC     = schema.ProtocolQUIC
	ProtocolSMTP     = schema.ProtocolSMTP
	ProtocolIMAP     = schema.ProtocolIMAP
	ProtocolLDAP     = schema.ProtocolLDAP
	ProtocolPostgres = schema.ProtocolPostgres

	MaxBannerLines   = 32
	MaxBannerLineLen = 255
	MaxPreBannerSize = 8192

	peekBannerMaxRead  = 4096
	peekBannerMaxWrite = 1024
)

// Result holds the detected protocol, detection basis, and any terminal wire-limit error.
type Result struct {
	Protocol   string
	DetectedBy string
	ResolvedIP string
	Err        error
}

// IsDefaultSSHPort identifies common SSH ports where banner peeking happens first.
func IsDefaultSSHPort(port int) bool {
	return port == 22 || port == 2222
}

// InferProtocolByPort maps well-known default ports to their canonical protocol identifier.
func InferProtocolByPort(port int) string {
	switch port {
	case 25, 587:
		return ProtocolSMTP
	case 143:
		return ProtocolIMAP
	case 389:
		return ProtocolLDAP
	case 5432:
		return ProtocolPostgres
	case 22:
		return ProtocolSSH
	default:
		return ProtocolTLS
	}
}

// ReadSSHBanner reads up to MaxBannerLines RFC 4253 pre-banner lines until an "SSH-" banner appears.
// Returns the sanitized banner string (without CRLF) or an error on timeout/malformed/oversized input.
func ReadSSHBanner(r *bufio.Reader) (string, error) {
	total := 0
	for range MaxBannerLines {
		line, err := readSSHPreBannerLine(r, MaxBannerLineLen+2) // allow \r\n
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

func readSSHPreBannerLine(r *bufio.Reader, maxBytes int) (string, error) {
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
	switch scheme {
	case ProtocolTLS, ProtocolSSH, ProtocolQUIC, ProtocolSMTP, ProtocolIMAP, ProtocolLDAP, ProtocolPostgres:
		return Result{Protocol: scheme, DetectedBy: "explicit_scheme"}
	case "h3":
		return Result{Protocol: ProtocolQUIC, DetectedBy: "explicit_scheme"}
	case "postgresql":
		return Result{Protocol: ProtocolPostgres, DetectedBy: "explicit_scheme"}
	}
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	addr := net.JoinHostPort(dialHost, strconv.Itoa(port))

	if IsDefaultSSHPort(port) {
		ok, ip, err := PeekSSHBanner(ctx, dialer, addr, timeout)
		if wireguard.IsWireLimitErr(err) {
			return Result{
				Protocol:   ProtocolSSH,
				DetectedBy: "ssh_banner_wire_limit",
				ResolvedIP: ip,
				Err:        err,
			}
		}
		if ok {
			return Result{Protocol: ProtocolSSH, DetectedBy: "ssh_banner", ResolvedIP: ip}
		}
		return Result{Protocol: ProtocolTLS, DetectedBy: "default_tls_after_ssh_miss", ResolvedIP: ip}
	}

	if inferred := InferProtocolByPort(port); inferred != ProtocolTLS && inferred != ProtocolSSH {
		return Result{Protocol: inferred, DetectedBy: "default_port"}
	}

	return Result{Protocol: ProtocolTLS, DetectedBy: "default_tls"}
}

// PeekSSHBanner checks whether the endpoint emits an RFC 4253 "SSH-" identification string
// (allowing legal/MOTD pre-banner lines) over a 4 KiB-bounded connection. Any wireguard
// byte-limit error is propagated to callers without being swallowed.
func PeekSSHBanner(ctx context.Context, dialer *net.Dialer, addr string, timeout time.Duration) (bool, string, error) {
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	pctx, cancel := context.WithTimeout(ctx, minDuration(timeout, 2*time.Second))
	defer cancel()

	rawConn, err := dialer.DialContext(pctx, "tcp", addr)
	if err != nil {
		return false, "", err
	}
	bc := wireguard.NewBoundedConn(rawConn, peekBannerMaxRead, peekBannerMaxWrite)
	stop := context.AfterFunc(pctx, func() { _ = bc.Close() })
	defer func() {
		stop()
		_ = bc.Close()
	}()

	ip := remoteIP(bc)
	if dl, ok := pctx.Deadline(); ok {
		_ = bc.SetReadDeadline(dl)
	}
	r := bufio.NewReaderSize(bc, 512)
	banner, berr := ReadSSHBanner(r)
	if wireguard.IsWireLimitErr(berr) {
		return false, ip, berr
	}
	if bc.BytesRead() > peekBannerMaxRead {
		return false, ip, wireguard.ErrReadLimitExceeded
	}
	if strings.HasPrefix(banner, "SSH-") && berr == nil {
		return true, ip, nil
	}
	return false, ip, berr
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
