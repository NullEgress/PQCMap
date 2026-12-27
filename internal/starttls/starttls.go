// Package starttls implements strict, zero-authentication plaintext STARTTLS / SSLRequest
// protocol upgrades (SMTP, IMAP, LDAP, PostgreSQL) with CVE-2011-0411 read-ahead guards
// and bounded pre-TLS wire budgets.
package starttls

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/NullEgress/PQCMap/internal/schema"
	"github.com/NullEgress/PQCMap/internal/wireguard"
)

// Sentinel errors returned by Upgrade and classified by ClassifyErr.
var (
	// ErrUnsupported indicates the remote endpoint does not advertise or accept STARTTLS/TLS.
	ErrUnsupported = errors.New("starttls not supported by server")

	// ErrProtocol indicates a malformed response, unexpected state, BER violation, or
	// CVE-2011-0411 pipelined trailing bytes during plaintext STARTTLS negotiation.
	ErrProtocol = errors.New("starttls protocol error")
)

const (
	// MaxPreTLSReadBytes caps cumulative plaintext bytes read before TLS handoff.
	MaxPreTLSReadBytes int64 = 64 * 1024

	// MaxPreTLSWriteBytes caps cumulative plaintext bytes written before TLS handoff.
	MaxPreTLSWriteBytes int64 = 16 * 1024

	// MaxLDAPBERBytes caps the total outer TLV length of an LDAP ExtendedResponse.
	MaxLDAPBERBytes = 4096
)

// Upgrade executes a strict, zero-auth plaintext STARTTLS upgrade for protocol on rawConn.
// Plaintext traffic is bounded by wireguard.NewBoundedConn(rawConn, MaxPreTLSReadBytes, MaxPreTLSWriteBytes),
// and rawConn is returned wrapped with wireguard.WrapWithPriorUsage on success so the caller's
// outer TLS BoundedConn unwraps to rawConn with zero buffered bytes lost while enforcing the
// cumulative pre-TLS + TLS byte budget.
func Upgrade(ctx context.Context, rawConn net.Conn, protocol string) (net.Conn, error) {
	if rawConn == nil {
		return nil, fmt.Errorf("%w: nil connection", ErrProtocol)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	proto := strings.ToLower(strings.TrimSpace(protocol))
	switch proto {
	case schema.ProtocolSMTP, schema.ProtocolIMAP, schema.ProtocolLDAP, schema.ProtocolPostgres:
	default:
		return nil, fmt.Errorf("%w: unsupported starttls protocol %q", ErrProtocol, protocol)
	}

	var aborted atomic.Bool
	stop := context.AfterFunc(ctx, func() {
		aborted.Store(true)
		_ = rawConn.Close()
	})

	dl, hasDeadline := ctx.Deadline()
	if hasDeadline {
		if err := rawConn.SetDeadline(dl); err != nil {
			stop()
			if cerr := ctx.Err(); cerr != nil {
				return nil, cerr
			}
			return nil, err
		}
	}

	bc := wireguard.NewBoundedConn(rawConn, MaxPreTLSReadBytes, MaxPreTLSWriteBytes)

	var err error
	switch proto {
	case schema.ProtocolSMTP:
		err = upgradeSMTP(bc)
	case schema.ProtocolIMAP:
		err = upgradeIMAP(bc)
	case schema.ProtocolLDAP:
		err = upgradeLDAP(bc)
	case schema.ProtocolPostgres:
		err = upgradePostgres(bc)
	}

	stopped := stop()
	if err != nil {
		if wireguard.IsWireLimitErr(err) {
			return nil, err
		}
		if bc.BytesRead() > MaxPreTLSReadBytes {
			return nil, wireguard.ErrReadLimitExceeded
		}
		if bc.BytesWritten() > MaxPreTLSWriteBytes {
			return nil, wireguard.ErrWriteLimitExceeded
		}
		if errors.Is(err, ErrUnsupported) || errors.Is(err, ErrProtocol) {
			return nil, err
		}
		if !stopped || aborted.Load() || ctx.Err() != nil {
			if cerr := ctx.Err(); cerr != nil {
				return nil, cerr
			}
		}
		return nil, err
	}

	if !stopped || aborted.Load() || ctx.Err() != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		return nil, context.Canceled
	}

	if hasDeadline {
		if derr := rawConn.SetDeadline(time.Time{}); derr != nil {
			return nil, derr
		}
	}

	return wireguard.WrapWithPriorUsage(rawConn, bc.BytesRead(), bc.BytesWritten()), nil
}

// NewDialFn wraps baseDial with a plaintext STARTTLS Upgrade for protocol.
// If Upgrade fails, the underlying connection is closed before returning the error.
func NewDialFn(baseDial func(ctx context.Context) (net.Conn, error), protocol string) func(ctx context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		if baseDial == nil {
			return nil, fmt.Errorf("%w: nil base dialer", ErrProtocol)
		}
		conn, err := baseDial(ctx)
		if err != nil {
			return nil, err
		}
		if conn == nil {
			return nil, fmt.Errorf("%w: base dialer returned nil connection", ErrProtocol)
		}
		upgraded, err := Upgrade(ctx, conn, protocol)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		return upgraded, nil
	}
}

// ClassifyErr maps STARTTLS sentinel errors into tlsprobe statuses and signals that Pass 2
// should be skipped when Pass 1 fails pre-TLS negotiation. Wire-limit errors are left to
// tlsprobe's upstream wireguard.IsWireLimitErr check.
func ClassifyErr(err error) (status string, skipPass2 bool) {
	if err == nil {
		return "", false
	}
	if errors.Is(err, ErrUnsupported) {
		return "starttls_unsupported", true
	}
	if errors.Is(err, ErrProtocol) {
		return "starttls_protocol_error", true
	}
	return "", false
}

func wrapIOErr(op string, err error) error {
	if err == nil {
		return nil
	}
	if wireguard.IsWireLimitErr(err) {
		return err
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
		return err
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return err
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return err
	}
	return fmt.Errorf("%w: %s: %w", ErrProtocol, op, err)
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return wrapIOErr("write", err)
		}
		if n <= 0 {
			return fmt.Errorf("%w: short write (0 bytes)", ErrProtocol)
		}
		data = data[n:]
	}
	return nil
}

func readBoundedLine(br *bufio.Reader, maxBytes int) (string, error) {
	buf := make([]byte, 0, min(maxBytes, 256))
	for len(buf) < maxBytes {
		b, err := br.ReadByte()
		if err != nil {
			return "", wrapIOErr("read line", err)
		}
		if b == 0x00 {
			return "", fmt.Errorf("%w: NUL byte in plaintext response line", ErrProtocol)
		}
		buf = append(buf, b)
		if b == '\n' {
			line := strings.TrimSuffix(string(buf), "\n")
			line = strings.TrimSuffix(line, "\r")
			if strings.ContainsRune(line, '\r') {
				return "", fmt.Errorf("%w: bare CR in plaintext response line", ErrProtocol)
			}
			return line, nil
		}
	}
	return "", fmt.Errorf("%w: response line exceeds %d bytes", ErrProtocol, maxBytes)
}
