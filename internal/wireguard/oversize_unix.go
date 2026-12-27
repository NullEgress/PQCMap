//go:build unix

package wireguard

import (
	"errors"
	"syscall"
)

const (
	winWSAEMSGSIZE   syscall.Errno = 10040
	winErrorMoreData syscall.Errno = 234
)

// isDatagramOversizeErr reports whether err indicates an OS datagram truncation error
// (Unix EMSGSIZE or Windows WSAEMSGSIZE / ERROR_MORE_DATA).
func isDatagramOversizeErr(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, syscall.EMSGSIZE) ||
		errors.Is(err, winWSAEMSGSIZE) ||
		errors.Is(err, winErrorMoreData)
}
