//go:build !unix

package wireguard

import (
	"errors"
	"syscall"
)

const (
	winWSAEMSGSIZE   syscall.Errno = 10040
	winErrorMoreData syscall.Errno = 234
)

// isDatagramOversizeErr reports whether err indicates a Windows Winsock datagram
// truncation error (WSAEMSGSIZE / ERROR_MORE_DATA).
func isDatagramOversizeErr(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, winWSAEMSGSIZE) ||
		errors.Is(err, winErrorMoreData)
}
