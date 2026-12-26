package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/shade/pqcmap/internal/schema"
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

	note := ""
	switch {
	case rec.Pass1Classical.Status != "ok" && rec.Pass1Classical.Error != "":
		note = rec.Pass1Classical.Error
	case len(rec.Grading.CNSA2Gaps) > 0:
		note = strings.Join(rec.Grading.CNSA2Gaps, "; ")
	}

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
	if rec.Target.Protocol == "ssh" {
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
	if ver != "" {
		return fmt.Sprintf("%s (%s)", curve, ver)
	}
	return curve
}

func formatAuthCell(rec *schema.ScanRecord) string {
	if rec.Pass1Classical.Status != "ok" {
		return "-"
	}
	if rec.Target.Protocol == "ssh" {
		if rec.Pass1Classical.SSH == nil || rec.Pass1Classical.SSH.NegotiatedHostKeyAlgo == "" {
			return "unknown"
		}
		algo := rec.Pass1Classical.SSH.NegotiatedHostKeyAlgo
		if rec.Pass1Classical.SSH.HostKeyBits > 0 {
			return fmt.Sprintf("%s (%db)", algo, rec.Pass1Classical.SSH.HostKeyBits)
		}
		return algo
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
	if len(rec.Certificates) > 1 {
		return fmt.Sprintf("%s (%d certs, %s)", label, len(rec.Certificates), verified)
	}
	return fmt.Sprintf("%s (%s)", label, verified)
}

// sanitizeTerminalCell strips ASCII control chars, C1 controls, ANSI escape bytes,
// and invalid UTF-8 bytes from untrusted server/certificate fields before printing
// to interactive terminals.
func sanitizeTerminalCell(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\ufffd' || r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
