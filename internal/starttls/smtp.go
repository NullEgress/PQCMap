package starttls

import (
	"bufio"
	"fmt"
	"strconv"
	"strings"

	"github.com/NullEgress/PQCMap/internal/wireguard"
)

const (
	smtpMaxLines   = 64
	smtpMaxLineLen = 4096
	smtpEHLO       = "EHLO pqcmap.invalid\r\n"
	smtpSTARTTLS   = "STARTTLS\r\n"
)

func upgradeSMTP(bc *wireguard.BoundedConn) error {
	br := bufio.NewReaderSize(bc, int(MaxPreTLSReadBytes)+64)

	// 1. Read initial SMTP server greeting (220).
	code, _, err := readSMTPReply(br)
	if err != nil {
		return err
	}
	if code == 421 || code == 554 {
		return fmt.Errorf("%w: SMTP greeting rejected (%d)", ErrUnsupported, code)
	}
	if code != 220 {
		return fmt.Errorf("%w: unexpected SMTP greeting code %d", ErrProtocol, code)
	}

	// 2. Send neutral EHLO without leaking local hostname.
	if err := writeAll(bc, []byte(smtpEHLO)); err != nil {
		return err
	}

	// 3. Read EHLO capabilities and require standalone STARTTLS capability token.
	code, lines, err := readSMTPReply(br)
	if err != nil {
		return err
	}
	if code >= 400 && code <= 599 {
		return fmt.Errorf("%w: SMTP EHLO rejected (%d)", ErrUnsupported, code)
	}
	if code != 250 {
		return fmt.Errorf("%w: unexpected SMTP EHLO reply code %d", ErrProtocol, code)
	}
	hasSTARTTLS := false
	for _, line := range lines {
		if strings.EqualFold(strings.Trim(line, " \t"), "STARTTLS") {
			hasSTARTTLS = true
			break
		}
	}
	if !hasSTARTTLS {
		return fmt.Errorf("%w: SMTP server did not advertise STARTTLS", ErrUnsupported)
	}

	// 4. Request STARTTLS upgrade (zero AUTH/MAIL commands ever sent).
	if err := writeAll(bc, []byte(smtpSTARTTLS)); err != nil {
		return err
	}

	code, _, err = readSMTPReply(br)
	if err != nil {
		return err
	}
	if code >= 400 && code <= 599 {
		return fmt.Errorf("%w: SMTP STARTTLS rejected (%d)", ErrUnsupported, code)
	}
	if code != 220 {
		return fmt.Errorf("%w: unexpected SMTP STARTTLS reply code %d", ErrProtocol, code)
	}

	// CVE-2011-0411 guard: fail closed if any pipelined bytes remain in the read buffer.
	if br.Buffered() != 0 {
		return fmt.Errorf("%w: pipelined trailing bytes (%d) after SMTP STARTTLS 220", ErrProtocol, br.Buffered())
	}
	return nil
}

func readSMTPReply(br *bufio.Reader) (int, []string, error) {
	firstCode := -1
	var lines []string
	for range smtpMaxLines {
		line, err := readCRLFLine(br, smtpMaxLineLen, true)
		if err != nil {
			return 0, nil, err
		}
		if len(line) < 3 || !isASCIIDigit(line[0]) || !isASCIIDigit(line[1]) || !isASCIIDigit(line[2]) {
			return 0, nil, fmt.Errorf("%w: malformed SMTP reply line", ErrProtocol)
		}
		code, err := strconv.Atoi(line[:3])
		if err != nil {
			return 0, nil, fmt.Errorf("%w: invalid SMTP reply code", ErrProtocol)
		}
		if firstCode == -1 {
			firstCode = code
		} else if code != firstCode {
			return 0, nil, fmt.Errorf("%w: mismatched SMTP multi-line reply codes (%d vs %d)", ErrProtocol, firstCode, code)
		}
		if len(line) == 3 {
			lines = append(lines, "")
			return code, lines, nil
		}
		switch line[3] {
		case '-':
			lines = append(lines, line[4:])
		case ' ':
			lines = append(lines, line[4:])
			return code, lines, nil
		default:
			return 0, nil, fmt.Errorf("%w: invalid SMTP reply separator %q", ErrProtocol, line[3])
		}
	}
	return 0, nil, fmt.Errorf("%w: SMTP reply exceeded %d lines", ErrProtocol, smtpMaxLines)
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}
