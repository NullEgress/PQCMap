package starttls

import (
	"fmt"

	"github.com/NullEgress/PQCMap/internal/wireguard"
)

// pgSSLRequest is the exact 8-byte PostgreSQL SSLRequest message (length=8, code=80877103).
// Zero StartupMessage, authentication, or SQL packets are ever sent.
var pgSSLRequest = [8]byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}

// PostgresSSLRequest returns a fresh copy of the canonical 8-byte PostgreSQL SSLRequest
// packet (length=8, request code=80877103).
func PostgresSSLRequest() []byte {
	out := make([]byte, len(pgSSLRequest))
	copy(out, pgSSLRequest[:])
	return out
}

func upgradePostgres(bc *wireguard.BoundedConn) error {
	if err := writeAll(bc, pgSSLRequest[:]); err != nil {
		return err
	}

	// Read into a 2-byte stack buffer to detect CVE-2011-0411 pipelined trailing bytes.
	var buf [2]byte
	n, err := bc.Read(buf[:])
	if wireguard.IsWireLimitErr(err) {
		return err
	}
	if n == 0 {
		if err != nil {
			return wrapIOErr("read PostgreSQL SSLRequest response", err)
		}
		return fmt.Errorf("%w: empty PostgreSQL SSLRequest response", ErrProtocol)
	}
	if n > 1 {
		return fmt.Errorf("%w: pipelined trailing bytes (%d) after PostgreSQL SSLRequest response", ErrProtocol, n-1)
	}

	switch buf[0] {
	case 'S':
		if err != nil {
			return wrapIOErr("read PostgreSQL SSLRequest response", err)
		}
		return nil
	case 'N':
		return fmt.Errorf("%w: PostgreSQL server declined TLS (SSLRequest returned 'N')", ErrUnsupported)
	default:
		return fmt.Errorf("%w: unexpected PostgreSQL SSLRequest response byte 0x%02x", ErrProtocol, buf[0])
	}
}
