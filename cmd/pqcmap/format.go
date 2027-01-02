package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"unicode"
	"unicode/utf8"

	"github.com/NullEgress/PQCMap/internal/schema"
)

const (
	formatAuto   = "auto"
	formatTable  = "table"
	formatJSON   = "json"
	formatNDJSON = "ndjson"
)

func parseFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", formatAuto:
		return formatAuto, nil
	case formatTable:
		return formatTable, nil
	case formatJSON:
		return formatJSON, nil
	case formatNDJSON, "jsonl":
		return formatNDJSON, nil
	default:
		return "", fmt.Errorf("invalid --format value %q (allowed: auto|table|json|ndjson)", raw)
	}
}

func resolveFormat(requested string, outputPath string, stdout io.Writer) string {
	if requested != formatAuto {
		return requested
	}
	if outputPath != "" {
		return formatNDJSON
	}
	if isTerminalWriter(stdout) {
		return formatTable
	}
	return formatNDJSON
}

func isTerminalWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// prettyJSONWriter accepts NDJSON lines emitted by scanner.Run and writes
// pretty-printed 2-space-indented JSON objects separated by newlines.
type prettyJSONWriter struct {
	dst io.Writer
	buf bytes.Buffer
}

func (w *prettyJSONWriter) Write(p []byte) (int, error) {
	w.buf.Write(p)
	for {
		data := w.buf.Bytes()
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			break
		}
		line := bytes.TrimSpace(data[:idx])
		w.buf.Next(idx + 1)
		if len(line) == 0 {
			continue
		}
		var indented bytes.Buffer
		if err := json.Indent(&indented, line, "", "  "); err != nil {
			return 0, err
		}
		indented.WriteByte('\n')
		if _, err := w.dst.Write(indented.Bytes()); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// tableRow holds sanitized display fields extracted from each streamed ScanRecord.
type tableRow struct {
	endpoint  string
	readiness string
	kex       string
	auth      string
	middlebox string
	latency   string
	note      string
}

// tableCollector parses streamed NDJSON lines into compact table rows and renders
// a terminal-safe aligned summary table via Flush.
type tableCollector struct {
	buf  bytes.Buffer
	rows []tableRow
}

func (c *tableCollector) Write(p []byte) (int, error) {
	c.buf.Write(p)
	for {
		data := c.buf.Bytes()
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			break
		}
		line := bytes.TrimSpace(data[:idx])
		c.buf.Next(idx + 1)
		if len(line) == 0 {
			continue
		}
		var rec schema.ScanRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			return 0, err
		}
		c.rows = append(c.rows, buildTableRow(&rec))
	}
	return len(p), nil
}

func (c *tableCollector) Flush(w io.Writer, showHint bool) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "ENDPOINT\tREADINESS\tKEX\tAUTH (CHAIN)\tMIDDLEBOX\tLATENCY"); err != nil {
		return err
	}
	for _, r := range c.rows {
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			r.endpoint, r.readiness, r.kex, r.auth, r.middlebox, r.latency); err != nil {
			return err
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	// Print concise gap/error highlights for small interactive scans.
	if len(c.rows) > 0 && len(c.rows) <= 10 {
		printedHeader := false
		for _, r := range c.rows {
			if r.note == "" {
				continue
			}
			if !printedHeader {
				if _, err := fmt.Fprintln(w); err != nil {
					return err
				}
				printedHeader = true
			}
			if _, err := fmt.Fprintf(w, "  %s: %s\n", r.endpoint, r.note); err != nil {
				return err
			}
		}
	}
	if showHint {
		if _, err := fmt.Fprintln(w, "\nTip: pass --format json for full details, or -o scan.jsonl to save NDJSON for pqcmap-cbom."); err != nil {
			return err
		}
	}
	return nil
}

func buildTableRow(rec *schema.ScanRecord) tableRow {
	kex := formatKEXCell(rec)
	auth := formatAuthCell(rec)
	mb := rec.Grading.MiddleboxStatus
	if mb == "" {
		mb = "none"
	}
	latency := fmt.Sprintf("%dms", rec.Pass1Classical.DurationMS)
	if rec.Pass2PQC != nil {
		latency = fmt.Sprintf("%dms -> %dms", rec.Pass1Classical.DurationMS, rec.Pass2PQC.DurationMS)
	}

	var noteParts []string
	if rec.Pass1Classical.Status != "ok" && rec.Pass1Classical.Error != "" {
		noteParts = append(noteParts, rec.Pass1Classical.Error)
		if rec.Target.Protocol == schema.ProtocolQUIC {
			if q := formatQUICInitialSummary(rec.Pass2PQC); q != "" {
				noteParts = append(noteParts, "quic_initial="+q)
			}
		}
	} else {
		if rec.Pass1Classical.TLS != nil && len(rec.Pass1Classical.TLS.ChainDiagnostics) > 0 {
			noteParts = append(noteParts, "chain_diagnostics=["+strings.Join(rec.Pass1Classical.TLS.ChainDiagnostics, ", ")+"]")
		}
		if rec.Target.Protocol == schema.ProtocolQUIC {
			if q := formatQUICInitialSummary(rec.Pass2PQC); q != "" {
				noteParts = append(noteParts, "quic_initial="+q)
			}
		}
		if nt := rec.Grading.NISTTransition; nt != nil && (nt.OverallStatus == "deprecated" || nt.OverallStatus == "disallowed") {
			if nt.EarliestDisallowAfter != "" {
				noteParts = append(noteParts, fmt.Sprintf("nist=%s (disallow_after=%s)", nt.OverallStatus, nt.EarliestDisallowAfter))
			} else {
				noteParts = append(noteParts, "nist="+nt.OverallStatus)
			}
		}
		if len(rec.Grading.CNSA2Gaps) > 0 {
			noteParts = append(noteParts, strings.Join(rec.Grading.CNSA2Gaps, "; "))
		}
	}
	note := strings.Join(noteParts, "; ")

	return tableRow{
		endpoint:  sanitizeTerminalCell(rec.EndpointKey),
		readiness: sanitizeTerminalCell(rec.Grading.PQCReadiness),
		kex:       sanitizeTerminalCell(kex),
		auth:      sanitizeTerminalCell(auth),
		middlebox: sanitizeTerminalCell(mb),
		latency:   sanitizeTerminalCell(latency),
		note:      sanitizeTerminalCell(note),
	}
}

func formatKEXCell(rec *schema.ScanRecord) string {
	if rec.Pass1Classical.Status != "ok" {
		return rec.Pass1Classical.Status
	}
	if rec.Target.Protocol == schema.ProtocolSSH {
		kex := ""
		if rec.Pass2PQC != nil && rec.Pass2PQC.Status == "ok" && rec.Pass2PQC.NegotiatedSSHKEX != "" {
			kex = rec.Pass2PQC.NegotiatedSSHKEX
		}
		if kex == "" && rec.Pass1Classical.SSH != nil {
			kex = rec.Pass1Classical.SSH.NegotiatedKEX
		}
		if kex == "" {
			return "unknown"
		}
		return kex
	}
	if !schema.IsTLSBearingProtocol(rec.Target.Protocol) {
		return "unknown"
	}

	ver, curve := "", ""
	if rec.Pass1Classical.TLS != nil {
		ver = rec.Pass1Classical.TLS.Version
		curve = rec.Pass1Classical.TLS.CurveID
	}
	if rec.Pass2PQC != nil && rec.Pass2PQC.Status == "ok" && !rec.Pass2PQC.DowngradeDetected {
		if rec.Pass2PQC.NegotiatedVersion != "" {
			ver = rec.Pass2PQC.NegotiatedVersion
		}
		if rec.Pass2PQC.NegotiatedCurveID != "" {
			curve = rec.Pass2PQC.NegotiatedCurveID
		}
	}
	if curve == "" {
		curve = "unknown"
	}
	if rec.Target.Protocol == schema.ProtocolQUIC {
		if quicInfo := formatQUICInitialSummary(rec.Pass2PQC); quicInfo != "" {
			if ver != "" {
				return fmt.Sprintf("%s (%s, quic:%s)", curve, ver, quicInfo)
			}
			return fmt.Sprintf("%s (quic:%s)", curve, quicInfo)
		}
	}
	if ver != "" {
		return fmt.Sprintf("%s (%s)", curve, ver)
	}
	return curve
}

func formatQUICInitialSummary(p2 *schema.Pass2Result) string {
	if p2 == nil || (p2.QUICInitialDatagrams <= 0 && p2.QUICInitialBytes <= 0 && p2.QUICRetryCount <= 0) {
		return ""
	}
	var parts []string
	switch {
	case p2.QUICInitialDatagrams > 0 && p2.QUICInitialBytes > 0:
		parts = append(parts, fmt.Sprintf("%ddgram/%dB", p2.QUICInitialDatagrams, p2.QUICInitialBytes))
	case p2.QUICInitialDatagrams > 0:
		parts = append(parts, fmt.Sprintf("%ddgram", p2.QUICInitialDatagrams))
	case p2.QUICInitialBytes > 0:
		parts = append(parts, fmt.Sprintf("%dB", p2.QUICInitialBytes))
	}
	if p2.QUICRetryCount > 0 {
		parts = append(parts, fmt.Sprintf("retry=%d", p2.QUICRetryCount))
	}
	return strings.Join(parts, ",")
}

func formatAuthCell(rec *schema.ScanRecord) string {
	if rec.Pass1Classical.Status != "ok" {
		return "-"
	}
	if rec.Target.Protocol == schema.ProtocolSSH {
		if rec.Pass1Classical.SSH == nil || rec.Pass1Classical.SSH.NegotiatedHostKeyAlgo == "" {
			return "unknown"
		}
		algo := rec.Pass1Classical.SSH.NegotiatedHostKeyAlgo
		if rec.Pass1Classical.SSH.HostKeyBits > 0 {
			return fmt.Sprintf("%s (%db)", algo, rec.Pass1Classical.SSH.HostKeyBits)
		}
		return algo
	}
	if !schema.IsTLSBearingProtocol(rec.Target.Protocol) {
		return "-"
	}

	if len(rec.Certificates) == 0 {
		return "none"
	}
	leaf := rec.Certificates[0]
	label := leaf.PublicKeyAlgorithm
	switch {
	case leaf.PublicKeyParam != "" && !strings.EqualFold(leaf.PublicKeyParam, label):
		label = fmt.Sprintf("%s %s", label, leaf.PublicKeyParam)
	case leaf.PublicKeyBits > 0 && !strings.HasPrefix(strings.ToUpper(label), "ML-DSA") && !strings.HasPrefix(strings.ToUpper(label), "SLH-DSA"):
		label = fmt.Sprintf("%s-%d", label, leaf.PublicKeyBits)
	}
	verified := "unverified"
	if rec.Pass1Classical.TLS != nil && rec.Pass1Classical.TLS.ChainVerified {
		verified = "verified"
	}
	diagSuffix := ""
	if rec.Pass1Classical.TLS != nil && len(rec.Pass1Classical.TLS.ChainDiagnostics) > 0 {
		diagSuffix = ": " + strings.Join(rec.Pass1Classical.TLS.ChainDiagnostics, ",")
	}
	if len(rec.Certificates) > 1 {
		return fmt.Sprintf("%s (%d certs, %s%s)", label, len(rec.Certificates), verified, diagSuffix)
	}
	return fmt.Sprintf("%s (%s%s)", label, verified, diagSuffix)
}

// sanitizeTerminalCell strips ASCII C0/C1 control characters, Unicode format characters (Cf:
// BiDi overrides RLO/LRO/PDF/LRI/RLI/FSI/PDI, BOM U+FEFF, zero-width joiners), Unicode
// line/paragraph separators (U+2028, U+2029), and invalid UTF-8 bytes from untrusted
// server/certificate/CLI fields before printing to interactive terminals.
func sanitizeTerminalCell(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if r == utf8.RuneError {
			continue
		}
		if unicode.Is(unicode.Cf, r) {
			continue
		}
		if r == '\u2028' || r == '\u2029' {
			b.WriteByte(' ')
			continue
		}
		if unicode.IsControl(r) {
			if r == '\n' || r == '\r' || r == '\t' {
				b.WriteByte(' ')
			}
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
