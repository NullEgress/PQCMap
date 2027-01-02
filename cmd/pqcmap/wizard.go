package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

func isTerminalReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// shellQuoteArg renders a single CLI argument cleanly for copy-pasteable shell preview.
// It is used purely for display; the wizard never executes commands through a shell.
func shellQuoteArg(arg string) string {
	if arg == "" {
		return "''"
	}
	safe := true
	for i := 0; i < len(arg); i++ {
		c := arg[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '/' || c == ':' || c == '@') {
			safe = false
			break
		}
	}
	if safe {
		return arg
	}
	return "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
}

func formatScanCommandPreview(args []string) string {
	parts := make([]string, 0, len(args)+2)
	parts = append(parts, "pqcmap", "scan")
	for _, a := range args {
		parts = append(parts, shellQuoteArg(sanitizeTerminalCell(a)))
	}
	return strings.Join(parts, " ")
}

func readWizardLine(r *bufio.Reader, w io.Writer, prompt string) (string, error) {
	fmt.Fprint(w, prompt)
	line, err := r.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func runWizard(args []string, stdin io.Reader, stdout, stderr io.Writer, isTTY bool) int {
	if len(args) > 0 {
		switch strings.ToLower(strings.TrimSpace(args[0])) {
		case "-h", "--help", "help":
			printWizardUsage(stdout)
			return 0
		default:
			printStderrError(stderr, "wizard does not take positional arguments (got %q); run 'pqcmap wizard --help'", args[0])
			return 1
		}
	}
	if !isTTY {
		printStderrError(stderr, "pqcmap wizard requires an interactive terminal (TTY); run 'pqcmap help scan' for CLI flags")
		return 1
	}

	br := bufio.NewReader(stdin)
	fmt.Fprintf(stdout, "pqcmap %s — Interactive Guided Scan Builder\n", effectiveVersion())
	fmt.Fprintln(stdout, "Press Enter to accept defaults shown in [brackets]. Press Ctrl-C to cancel.")
	fmt.Fprintln(stdout)

	// 1. Targets or @targets-file
	targetInput, err := readWizardLine(
		br,
		stdout,
		"1) Target(s) (space-separated, e.g. 'example.com quic://edge.example.com') or '@targets.txt': ",
	)
	if err != nil {
		fmt.Fprintln(stderr, "\nwizard cancelled.")
		return 1
	}
	if targetInput == "" {
		printStderrError(stderr, "at least one target or @targets-file is required")
		return 1
	}

	var scanArgs []string
	var positionalTargets []string
	if strings.HasPrefix(targetInput, "@") {
		tf := strings.TrimSpace(strings.TrimPrefix(targetInput, "@"))
		if tf == "" {
			printStderrError(stderr, "targets file path after '@' cannot be empty")
			return 1
		}
		scanArgs = append(scanArgs, "--targets-file", tf)
	} else {
		positionalTargets = strings.Fields(targetInput)
		if len(positionalTargets) == 0 {
			printStderrError(stderr, "at least one target is required")
			return 1
		}
		for _, tok := range positionalTargets {
			if strings.HasPrefix(tok, "-") {
				printStderrError(stderr, "invalid target %q (targets cannot start with '-'; enter hostnames, IPs, CIDRs, or scheme://host)", tok)
				return 1
			}
		}
	}

	// 2. Probe mode
	fmt.Fprintln(stdout, "\n2) Probe mode:")
	fmt.Fprintln(stdout, "   [1] Full PQC + RFC 7685 middlebox disambiguation (--probe-pqc) [default]")
	fmt.Fprintln(stdout, "   [2] Full PQC + reverse-order IPS verification (--probe-pqc --reverse-order-probe)")
	fmt.Fprintln(stdout, "   [3] Fast classical Pass-1 fingerprint only")
	probeChoice, err := readWizardLine(br, stdout, "   Choice [1]: ")
	if err != nil {
		fmt.Fprintln(stderr, "\nwizard cancelled.")
		return 1
	}
	switch probeChoice {
	case "", "1":
		scanArgs = append(scanArgs, "--probe-pqc")
	case "2":
		scanArgs = append(scanArgs, "--probe-pqc", "--reverse-order-probe")
	case "3":
		// Classical Pass-1 only.
	default:
		printStderrError(stderr, "invalid probe mode %q (choose 1, 2, or 3)", probeChoice)
		return 1
	}

	// 3. Rate / concurrency profile
	fmt.Fprintln(stdout, "\n3) Pacing profile:")
	fmt.Fprintln(stdout, "   [1] Balanced (10 targets/s, 16 workers) [default]")
	fmt.Fprintln(stdout, "   [2] Gentle / OT-safe (2 targets/s, 4 workers)")
	fmt.Fprintln(stdout, "   [3] Fast LAN (50 targets/s, 32 workers)")
	rateChoice, err := readWizardLine(br, stdout, "   Choice [1]: ")
	if err != nil {
		fmt.Fprintln(stderr, "\nwizard cancelled.")
		return 1
	}
	switch rateChoice {
	case "", "1":
		// Built-in defaults (--rate 10 --concurrency 16).
	case "2":
		scanArgs = append(scanArgs, "--rate", "2", "--concurrency", "4")
	case "3":
		scanArgs = append(scanArgs, "--rate", "50", "--concurrency", "32")
	default:
		printStderrError(stderr, "invalid pacing profile %q (choose 1, 2, or 3)", rateChoice)
		return 1
	}

	// 4. Optional private CA bundle
	caPath, err := readWizardLine(br, stdout, "\n4) Custom private CA bundle PEM path (Enter to use OS system roots): ")
	if err != nil {
		fmt.Fprintln(stderr, "\nwizard cancelled.")
		return 1
	}
	if caPath != "" {
		scanArgs = append(scanArgs, "--ca-bundle", caPath)
		mergeRoots, merr := readWizardLine(br, stdout, "   Also trust OS system roots alongside this CA bundle? [y/N]: ")
		if merr != nil {
			fmt.Fprintln(stderr, "\nwizard cancelled.")
			return 1
		}
		if strings.EqualFold(mergeRoots, "y") || strings.EqualFold(mergeRoots, "yes") {
			scanArgs = append(scanArgs, "--system-roots")
		}
	}

	// 5. Optional CT-log-safe redaction
	redactChoice, err := readWizardLine(br, stdout, "\n5) Pseudonymize hosts, IPs & cert fields (--redact)? [y/N]: ")
	if err != nil {
		fmt.Fprintln(stderr, "\nwizard cancelled.")
		return 1
	}
	if strings.EqualFold(redactChoice, "y") || strings.EqualFold(redactChoice, "yes") {
		scanArgs = append(scanArgs, "--redact")
		keyFile, kerr := readWizardLine(br, stdout, "   Optional --redact-key-file path (Enter for ephemeral random key): ")
		if kerr != nil {
			fmt.Fprintln(stderr, "\nwizard cancelled.")
			return 1
		}
		if keyFile != "" {
			scanArgs = append(scanArgs, "--redact-key-file", keyFile)
		}
	}

	// 6. Output format & destination
	fmt.Fprintln(stdout, "\n6) Output:")
	fmt.Fprintln(stdout, "   [1] Pretty terminal table on screen [default]")
	fmt.Fprintln(stdout, "   [2] Save NDJSON file for pqcmap-cbom (-o scan.ndjson)")
	fmt.Fprintln(stdout, "   [3] Pretty-printed JSON on screen (--format json)")
	outChoice, err := readWizardLine(br, stdout, "   Choice [1]: ")
	if err != nil {
		fmt.Fprintln(stderr, "\nwizard cancelled.")
		return 1
	}
	switch outChoice {
	case "", "1":
		// Default auto format renders pretty table on TTY.
	case "2":
		outPath, oerr := readWizardLine(br, stdout, "   Output file path [scan.ndjson]: ")
		if oerr != nil {
			fmt.Fprintln(stderr, "\nwizard cancelled.")
			return 1
		}
		if outPath == "" {
			outPath = "scan.ndjson"
		}
		scanArgs = append(scanArgs, "-o", outPath)
	case "3":
		scanArgs = append(scanArgs, "--format", "json")
	default:
		printStderrError(stderr, "invalid output choice %q (choose 1, 2, or 3)", outChoice)
		return 1
	}

	// Append positional targets after "--" if any could start with "-".
	if len(positionalTargets) > 0 {
		scanArgs = append(scanArgs, positionalTargets...)
	}

	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "Equivalent CLI command:")
	fmt.Fprintf(stdout, "  %s\n\n", formatScanCommandPreview(scanArgs))

	confirm, err := readWizardLine(br, stdout, "Run this scan now? [Y/n]: ")
	if err != nil {
		fmt.Fprintln(stderr, "\nwizard cancelled.")
		return 1
	}
	if strings.EqualFold(confirm, "n") || strings.EqualFold(confirm, "no") {
		fmt.Fprintln(stdout, "Scan skipped. Copy the command above whenever you're ready.")
		return 0
	}

	return runScan(scanArgs, stdout, stderr)
}
