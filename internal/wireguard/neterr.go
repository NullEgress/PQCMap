package wireguard

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
)

const (
	// Windows Winsock error codes (numeric syscall.Errno values returned by
	// wsarecv / wsasend / connectex on GOOS=windows, distinct from Go's synthetic
	// POSIX ECONN* constants in syscall/types_windows.go).
	winWSAECONNABORTED syscall.Errno = 10053
	winWSAECONNRESET   syscall.Errno = 10054
	winWSAECONNREFUSED syscall.Errno = 10061
)

func isNetResetErrno(err error) bool {
	if err == nil {
		return false
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && (errno == syscall.ECONNRESET ||
		errno == syscall.EPIPE ||
		errno == syscall.ECONNABORTED ||
		errno == winWSAECONNABORTED ||
		errno == winWSAECONNRESET) {
		return true
	}
	return errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, winWSAECONNABORTED) ||
		errors.Is(err, winWSAECONNRESET)
}

func isNetResetMsg(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "reset by peer") ||
		strings.Contains(msg, "forcibly closed") ||
		strings.Contains(msg, "aborted by the software")
}

// IsNetResetErr reports whether err indicates an OS/transport connection reset,
// broken pipe, or local software-aborted connection across Unix and Windows
// (ECONNRESET, EPIPE, ECONNABORTED, WSAECONNABORTED 10053, WSAECONNRESET 10054,
// or case-insensitive diagnostic message substrings).
func IsNetResetErr(err error) bool {
	return isNetResetErrno(err) || isNetResetMsg(err)
}

func isNetRefusedErrno(err error) bool {
	if err == nil {
		return false
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && (errno == syscall.ECONNREFUSED || errno == winWSAECONNREFUSED) {
		return true
	}
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, winWSAECONNREFUSED)
}

func isNetRefusedMsg(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "actively refused")
}

// IsNetRefusedErr reports whether err indicates a connection-refused condition
// across Unix and Windows (ECONNREFUSED, WSAECONNREFUSED 10061, or
// case-insensitive diagnostic message substrings).
func IsNetRefusedErr(err error) bool {
	return isNetRefusedErrno(err) || isNetRefusedMsg(err)
}

// HasTimeoutNetErr reports whether err or any error in its single/multi-error
// unwrap tree implements net.Error with Timeout() == true.
func HasTimeoutNetErr(err error) bool {
	return hasTimeoutNetErr(err)
}

// hasTimeoutNetErr recursively inspects err across single (Unwrap() error) and
// multi-error (Unwrap() []error) trees so errors.Join(nonTimeoutNetErr, timeoutNetErr)
// is not masked when errors.As stops at the first non-timeout net.Error.
func hasTimeoutNetErr(err error) bool {
	if err == nil {
		return false
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return true
	}
	if as, ok := err.(interface{ As(any) bool }); ok {
		var ne net.Error
		if as.As(&ne) && ne != nil && ne.Timeout() {
			return true
		}
	}
	switch u := err.(type) {
	case interface{ Unwrap() error }:
		return hasTimeoutNetErr(u.Unwrap())
	case interface{ Unwrap() []error }:
		for _, sub := range u.Unwrap() {
			if hasTimeoutNetErr(sub) {
				return true
			}
		}
	}
	return false
}

// ClassifyNetErr classifies transport/network I/O errors into canonical status
// tokens ("ok", "wire_limit_exceeded", "timeout", "reset", "eof", "connect_error"),
// evaluating all typed error checks before any untyped string fallback and
// returning fallback when err does not match any known transport category.
func ClassifyNetErr(err error, fallback string) string {
	if err == nil {
		return "ok"
	}
	if IsWireLimitErr(err) {
		return "wire_limit_exceeded"
	}
	if errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, os.ErrDeadlineExceeded) ||
		hasTimeoutNetErr(err) {
		return "timeout"
	}
	if isNetResetErrno(err) {
		return "reset"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "eof"
	}
	if isNetRefusedErrno(err) {
		return "connect_error"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "deadline exceeded"):
		return "timeout"
	case isNetResetMsg(err):
		return "reset"
	case isNetRefusedMsg(err):
		return "connect_error"
	case strings.Contains(msg, "eof"):
		return "eof"
	default:
		return fallback
	}
}
