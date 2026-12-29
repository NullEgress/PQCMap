package main

import (
	"bytes"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/NullEgress/PQCMap/internal/target"
)

// --- Pillar 1: Ergonomics & Invalid Inputs (Flag Parity & Help Topics) ---

func TestScanHelpCoversEveryRegisteredFlag(t *testing.T) {
	// Ensure printScanUsage never drifts from the actual flag definitions.
	var v scanFlagValues
	var buf bytes.Buffer
	fs := newScanFlagSet(&v, &buf)

	// Collect every registered flag name (single-char -f/-o and long --name).
	registered := make(map[string]bool)
	fs.VisitAll(func(f *flag.Flag) {
		if len(f.Name) == 1 {
			registered["-"+f.Name] = true
		} else {
			registered["--"+f.Name] = true
		}
	})

	// Capture the help text.
	var helpBuf bytes.Buffer
	printScanUsage(&helpBuf)
	helpText := helpBuf.String()

	// Assert every registered flag appears in the help text.
	for name := range registered {
		if !strings.Contains(helpText, name) {
			t.Errorf("scan help text missing registered flag %q", name)
		}
	}
	wantMaxTargets := fmt.Sprintf("(default %d)", target.DefaultMaxTargets)
	if !strings.Contains(helpText, wantMaxTargets) {
		t.Errorf("scan help text missing canonical --max-targets default %q", wantMaxTargets)
	}
}

func TestRunHelp_AllTopics(t *testing.T) {
	topics := []string{
		"help", "--help", "-h",
		"scan", "wizard", "interactive",
		"schemes", "targets", "protocols",
		"grades", "verdicts", "middlebox", "glossary",
		"examples", "recipes",
		"version",
	}
	for _, topic := range topics {
		t.Run(topic, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			exit := runHelp([]string{topic}, &stdout, &stderr)
			if exit != 0 {
				t.Errorf("runHelp(%q) exit=%d; want 0", topic, exit)
			}
			if stderr.Len() > 0 {
				t.Errorf("runHelp(%q) stderr=%q; want empty", topic, stderr.String())
			}
			if stdout.Len() == 0 {
				t.Errorf("runHelp(%q) stdout empty; want non-empty", topic)
			}
		})
	}
}

func TestRunHelp_UnknownTopic(t *testing.T) {
	var stdout, stderr bytes.Buffer
	exit := runHelp([]string{"unknown"}, &stdout, &stderr)
	if exit != 1 {
		t.Errorf("runHelp(unknown) exit=%d; want 1", exit)
	}
	if stdout.Len() > 0 {
		t.Errorf("runHelp(unknown) stdout=%q; want empty", stdout.String())
	}
	if !strings.Contains(stderr.String(), "unknown help topic") {
		t.Errorf("runHelp(unknown) stderr=%q; want 'unknown help topic'", stderr.String())
	}
}

func TestRunHelp_ZeroArgs(t *testing.T) {
	var stdout, stderr bytes.Buffer
	exit := runHelp([]string{}, &stdout, &stderr)
	if exit != 0 {
		t.Errorf("runHelp([]) exit=%d; want 0", exit)
	}
	if stdout.Len() == 0 {
		t.Error("runHelp([]) stdout empty; want usage")
	}
	if stderr.Len() > 0 {
		t.Errorf("runHelp([]) stderr=%q; want empty", stderr.String())
	}
}

// --- Pillar 2: Operational Edge Cases (Exit Codes & Streams) ---

func TestRunCLI_HelpAndVersion(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		wantExit int
	}{
		{"help", []string{"help"}, 0},
		{"--help", []string{"--help"}, 0},
		{"-h", []string{"-h"}, 0},
		{"help scan", []string{"help", "scan"}, 0},
		{"help wizard", []string{"help", "wizard"}, 0},
		{"help interactive", []string{"help", "interactive"}, 0},
		{"help schemes", []string{"help", "schemes"}, 0},
		{"help grades", []string{"help", "grades"}, 0},
		{"help examples", []string{"help", "examples"}, 0},
		{"help version", []string{"help", "version"}, 0},
		{"scan --help", []string{"scan", "--help"}, 0},
		{"scan -h", []string{"scan", "-h"}, 0},
		{"wizard --help", []string{"wizard", "--help"}, 0},
		{"version", []string{"version"}, 0},
		{"--version", []string{"--version"}, 0},
		{"-v", []string{"-v"}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			exit := runCLIWithInput(tc.args, nil, &stdout, &stderr, false)
			if exit != tc.wantExit {
				t.Errorf("runCLI(%v) exit=%d; want %d", tc.args, exit, tc.wantExit)
			}
			if tc.wantExit == 0 {
				if stdout.Len() == 0 {
					t.Errorf("runCLI(%v) stdout empty; want non-empty", tc.args)
				}
				if stderr.Len() > 0 {
					t.Errorf("runCLI(%v) stderr=%q; want empty", tc.args, stderr.String())
				}
			}
		})
	}
}

func TestRunCLI_ErrorCases(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		wantExit int
	}{
		{"0 args", []string{}, 1},
		{"unknown subcommand", []string{"unknown"}, 1},
		{"help unknown-topic", []string{"help", "unknown-topic"}, 1},
		{"wizard extra-arg", []string{"wizard", "extra"}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			exit := runCLIWithInput(tc.args, nil, &stdout, &stderr, false)
			if exit != tc.wantExit {
				t.Errorf("runCLI(%v) exit=%d; want %d", tc.args, exit, tc.wantExit)
			}
			if stderr.Len() == 0 {
				t.Errorf("runCLI(%v) stderr empty; want error", tc.args)
			}
		})
	}
}

// --- Pillar 3: Cross-Component Boundaries (Wizard Presets & Sanitization) ---

func TestWizard_NonTTY_FailClosed(t *testing.T) {
	var stdout, stderr bytes.Buffer
	exit := runWizard([]string{}, strings.NewReader(""), &stdout, &stderr, false)
	if exit != 1 {
		t.Errorf("runWizard non-TTY exit=%d; want 1", exit)
	}
	if !strings.Contains(stderr.String(), "interactive terminal") {
		t.Errorf("runWizard non-TTY stderr=%q; want 'interactive terminal'", stderr.String())
	}
	if stdout.Len() > 0 {
		t.Errorf("runWizard non-TTY stdout=%q; want empty", stdout.String())
	}
}

func TestWizard_DenyDefault(t *testing.T) {
	// 1) target, 2) probe [default], 3) pacing [default], 4) ca-bundle [empty],
	// 5) redact [default n], 6) output [default 1], confirm [n].
	input := "example.com\n\n\n\n\n\nn\n"
	var stdout, stderr bytes.Buffer
	exit := runWizard([]string{}, strings.NewReader(input), &stdout, &stderr, true)
	if exit != 0 {
		t.Errorf("runWizard deny default exit=%d; want 0", exit)
	}
	if stderr.Len() > 0 {
		t.Errorf("runWizard deny default stderr=%q; want empty", stderr.String())
	}
	preview := stdout.String()
	if !strings.Contains(preview, "pqcmap scan") {
		t.Errorf("runWizard deny default preview missing 'pqcmap scan': %s", preview)
	}
	if !strings.Contains(preview, "example.com") {
		t.Errorf("runWizard deny default preview missing 'example.com': %s", preview)
	}
	if !strings.Contains(preview, "--probe-pqc") {
		t.Errorf("runWizard deny default preview missing '--probe-pqc': %s", preview)
	}
	if !strings.Contains(preview, "Scan skipped") {
		t.Errorf("runWizard deny default preview missing 'Scan skipped': %s", preview)
	}
}

func TestWizard_PresetReverseOrderGentle(t *testing.T) {
	// 1) target, 2) probe=2, 3) pacing=2, 4) ca=ca.pem + system-roots=y,
	// 5) redact=y + key-file="", 6) output=2 + path="", confirm=n.
	input := "example.com\n2\n2\nca.pem\ny\ny\n\n2\n\nn\n"
	var stdout, stderr bytes.Buffer
	exit := runWizard([]string{}, strings.NewReader(input), &stdout, &stderr, true)
	if exit != 0 {
		t.Errorf("runWizard preset exit=%d; want 0", exit)
	}
	preview := stdout.String()
	if !strings.Contains(preview, "--reverse-order-probe") {
		t.Errorf("runWizard preset missing '--reverse-order-probe': %s", preview)
	}
	if !strings.Contains(preview, "--rate 2") {
		t.Errorf("runWizard preset missing '--rate 2': %s", preview)
	}
	if !strings.Contains(preview, "--concurrency 4") {
		t.Errorf("runWizard preset missing '--concurrency 4': %s", preview)
	}
	if !strings.Contains(preview, "--ca-bundle") {
		t.Errorf("runWizard preset missing '--ca-bundle': %s", preview)
	}
	if !strings.Contains(preview, "--system-roots") {
		t.Errorf("runWizard preset missing '--system-roots': %s", preview)
	}
	if !strings.Contains(preview, "--redact") {
		t.Errorf("runWizard preset missing '--redact': %s", preview)
	}
	if !strings.Contains(preview, "-o scan.ndjson") {
		t.Errorf("runWizard preset missing '-o scan.ndjson': %s", preview)
	}
}

func TestWizard_PresetTargetsFileJSONFast(t *testing.T) {
	// 1) @targets.txt, 2) probe=1, 3) pacing=3, 4) ca="", 5) redact="", 6) output=3, confirm=n.
	input := "@targets.txt\n1\n3\n\n\n3\nn\n"
	var stdout, stderr bytes.Buffer
	exit := runWizard([]string{}, strings.NewReader(input), &stdout, &stderr, true)
	if exit != 0 {
		t.Errorf("runWizard preset exit=%d; want 0", exit)
	}
	preview := stdout.String()
	if !strings.Contains(preview, "--targets-file targets.txt") {
		t.Errorf("runWizard preset missing '--targets-file targets.txt': %s", preview)
	}
	if !strings.Contains(preview, "--rate 50") {
		t.Errorf("runWizard preset missing '--rate 50': %s", preview)
	}
	if !strings.Contains(preview, "--concurrency 32") {
		t.Errorf("runWizard preset missing '--concurrency 32': %s", preview)
	}
	if !strings.Contains(preview, "--format json") {
		t.Errorf("runWizard preset missing '--format json': %s", preview)
	}
}

func TestWizard_EOFAbort(t *testing.T) {
	var stdout, stderr bytes.Buffer
	exit := runWizard([]string{}, io.LimitReader(strings.NewReader(""), 0), &stdout, &stderr, true)
	if exit != 1 {
		t.Errorf("runWizard EOF exit=%d; want 1", exit)
	}
	if !strings.Contains(stderr.String(), "wizard cancelled") {
		t.Errorf("runWizard EOF stderr=%q; want 'wizard cancelled'", stderr.String())
	}
}

func TestWizard_InvalidChoice(t *testing.T) {
	input := "example.com\n9\n"
	var stdout, stderr bytes.Buffer
	exit := runWizard([]string{}, strings.NewReader(input), &stdout, &stderr, true)
	if exit != 1 {
		t.Errorf("runWizard invalid choice exit=%d; want 1", exit)
	}
	if !strings.Contains(stderr.String(), "invalid probe mode") {
		t.Errorf("runWizard invalid choice stderr=%q; want 'invalid probe mode'", stderr.String())
	}
}

func TestWizard_InvalidTarget(t *testing.T) {
	input := "--fail-on\n"
	var stdout, stderr bytes.Buffer
	exit := runWizard([]string{}, strings.NewReader(input), &stdout, &stderr, true)
	if exit != 1 {
		t.Errorf("runWizard invalid target exit=%d; want 1", exit)
	}
	if !strings.Contains(stderr.String(), "invalid target") {
		t.Errorf("runWizard invalid target stderr=%q; want 'invalid target'", stderr.String())
	}
}

func TestWizard_ANSISanitization(t *testing.T) {
	// Inject ANSI escape sequences in target and output path.
	input := "\x1b[31mexample.com\x1b[0m\n\n\n\n\n2\n\x1b[31mscan\x1b[0m.ndjson\nn\n"
	var stdout, stderr bytes.Buffer
	exit := runWizard([]string{}, strings.NewReader(input), &stdout, &stderr, true)
	if exit != 0 {
		t.Errorf("runWizard ANSI sanitization exit=%d; want 0", exit)
	}
	preview := stdout.String()
	// The preview should contain the sanitized version, not the raw escapes.
	if strings.Contains(preview, "\x1b") {
		t.Errorf("runWizard ANSI sanitization preview contains raw escapes: %s", preview)
	}
	if !strings.Contains(preview, "example.com") {
		t.Errorf("runWizard ANSI sanitization preview missing 'example.com': %s", preview)
	}
	if !strings.Contains(preview, "scan.ndjson") {
		t.Errorf("runWizard ANSI sanitization preview missing 'scan.ndjson': %s", preview)
	}
}

func TestWizard_RedactKeyFile(t *testing.T) {
	// 1) target, 2) probe="", 3) pacing="", 4) ca="", 5) redact=y + key-file=redact.key, 6) output=2 + path="", confirm=n.
	input := "example.com\n\n\n\ny\nredact.key\n2\n\nn\n"
	var stdout, stderr bytes.Buffer
	exit := runWizard([]string{}, strings.NewReader(input), &stdout, &stderr, true)
	if exit != 0 {
		t.Errorf("runWizard redact key file exit=%d; want 0", exit)
	}
	preview := stdout.String()
	if !strings.Contains(preview, "--redact") {
		t.Errorf("runWizard redact key file preview missing '--redact': %s", preview)
	}
	if !strings.Contains(preview, "--redact-key-file redact.key") {
		t.Errorf("runWizard redact key file preview missing '--redact-key-file redact.key': %s", preview)
	}
}

// --- Pillar 4: Adversarial Fail-Closed Gate Tests (Live Loopback) ---

func TestWizard_LiveLoopback(t *testing.T) {
	// Reuse startTestTLSServer from main_test.go for a real TLS 1.3 hybrid loopback handshake.
	addr, stopSrv := startTestTLSServer(t, tls.VersionTLS13, tls.VersionTLS13, []tls.CurveID{tls.X25519MLKEM768, tls.X25519})
	defer stopSrv()

	// Wizard prompts:
	// 1) target, 2) probe [1], 3) pacing [3 fast], 4) ca-bundle [empty],
	// 5) redact [n], 6) output [3 json], confirm [y].
	input := "tls://" + addr + "\n1\n3\n\nn\n3\ny\n"
	var stdout, stderr bytes.Buffer
	exit := runWizard([]string{}, strings.NewReader(input), &stdout, &stderr, true)
	if exit != 0 {
		t.Fatalf("runWizard live loopback exit=%d; want 0 (stderr=%q stdout=%q)", exit, stderr.String(), stdout.String())
	}
	if !strings.Contains(stdout.String(), "Equivalent CLI command:") {
		t.Errorf("runWizard missing command preview: %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), `"schema_version": "pqcmap.scan.v1"`) {
		t.Errorf("runWizard missing scan JSON output: %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "total=1") {
		t.Errorf("runWizard missing scan summary on stderr: %q", stderr.String())
	}
}
