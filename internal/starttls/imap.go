package starttls

import (
	"bufio"
	"fmt"
	"strings"

	"github.com/NullEgress/PQCMap/internal/wireguard"
)

const (
	imapMaxLines   = 64
	imapMaxLineLen = 4096
	imapTagPrefix  = "a001 "
	imapSTARTTLS   = "a001 STARTTLS\r\n"
)

func upgradeIMAP(bc *wireguard.BoundedConn) error {
	br := bufio.NewReaderSize(bc, int(MaxPreTLSReadBytes)+64)

	// 1. Read untagged greeting line.
	greeting, err := readCRLFLine(br, imapMaxLineLen, true)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(greeting, "* ") {
		return fmt.Errorf("%w: IMAP greeting missing untagged '* ' prefix", ErrProtocol)
	}
	greetStatus := imapFirstToken(greeting[2:])
	switch strings.ToUpper(greetStatus) {
	case "PREAUTH":
		return fmt.Errorf("%w: IMAP server returned PREAUTH greeting (refusing pre-authenticated session)", ErrProtocol)
	case "BYE":
		return fmt.Errorf("%w: IMAP server rejected connection with BYE", ErrUnsupported)
	case "OK":
		// Proceed to STARTTLS.
	default:
		return fmt.Errorf("%w: unexpected IMAP greeting status %q", ErrProtocol, greetStatus)
	}

	// 2. Send STARTTLS command (zero LOGIN/AUTHENTICATE ever sent).
	if err := writeAll(bc, []byte(imapSTARTTLS)); err != nil {
		return err
	}

	// 3. Read tagged response lines, skipping untagged '*' lines (while rejecting PREAUTH).
	for range imapMaxLines {
		line, err := readCRLFLine(br, imapMaxLineLen, true)
		if err != nil {
			return err
		}
		if strings.HasPrefix(line, "* ") {
			untagged := imapFirstToken(line[2:])
			if strings.EqualFold(untagged, "PREAUTH") {
				return fmt.Errorf("%w: IMAP server sent untagged PREAUTH during STARTTLS", ErrProtocol)
			}
			continue
		}
		if !strings.HasPrefix(line, imapTagPrefix) {
			return fmt.Errorf("%w: unexpected IMAP response tag", ErrProtocol)
		}
		status := strings.ToUpper(imapFirstToken(line[len(imapTagPrefix):]))
		switch status {
		case "OK":
			// CVE-2011-0411 guard: fail closed if any pipelined bytes remain in the read buffer.
			if br.Buffered() != 0 {
				return fmt.Errorf("%w: pipelined trailing bytes (%d) after IMAP STARTTLS OK", ErrProtocol, br.Buffered())
			}
			return nil
		case "NO", "BAD":
			return fmt.Errorf("%w: IMAP STARTTLS rejected (%s)", ErrUnsupported, status)
		default:
			return fmt.Errorf("%w: unexpected IMAP STARTTLS status %q", ErrProtocol, status)
		}
	}
	return fmt.Errorf("%w: IMAP STARTTLS response exceeded %d lines", ErrProtocol, imapMaxLines)
}

func imapFirstToken(s string) string {
	if idx := strings.IndexByte(s, ' '); idx >= 0 {
		return s[:idx]
	}
	return s
}
