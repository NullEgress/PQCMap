package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/shade/pqcmap/internal/scanner"
	"github.com/shade/pqcmap/internal/target"
)

var version = "0.1.0"

type stringSlice []string

func (s *stringSlice) String() string { return strings.Join(*s, ",") }
func (s *stringSlice) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 1
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "pqcmap %s (%s %s/%s)\n", version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	case "scan":
		return runScan(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return 1
	}
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		probePQC    bool
		includePEM  bool
		quiet       bool
		rate        float64
		concurrency int
		perHost     int
		timeout     time.Duration
		timeoutMin  time.Duration
		portsSpec   string
		targetsFile string
		maxTargets  int
		caBundle    string
		scanID      string
		outputPath  string
		formatSpec  string
		failOn      string
		excludes    stringSlice
	)

	fs.BoolVar(&probePQC, "probe-pqc", false, "Run Pass-2 hybrid PQC probe and RFC 7685 middlebox disambiguation")
	fs.BoolVar(&includePEM, "include-pem", false, "Include raw PEM certificate chains in NDJSON output (default false)")
	fs.BoolVar(&quiet, "quiet", false, "Suppress summary diagnostics on stderr")
	fs.Float64Var(&rate, "rate", 10.0, "Global probe rate limit in targets/sec (0 disables pacing)")
	fs.IntVar(&concurrency, "concurrency", 16, "Maximum concurrent scan workers")
	fs.IntVar(&perHost, "per-host-concurrency", 1, "Maximum concurrent probes per target host")
	fs.DurationVar(&timeout, "timeout", 6*time.Second, "Maximum adaptive timeout per probe")
	fs.DurationVar(&timeoutMin, "timeout-min", 2*time.Second, "Minimum adaptive timeout per probe")
	fs.StringVar(&portsSpec, "ports", "443,22", "Comma-separated default ports for bare hosts/CIDRs")
	fs.StringVar(&targetsFile, "targets-file", "", "File containing targets (one per line, '-' for stdin)")
	fs.StringVar(&targetsFile, "f", "", "Shorthand for --targets-file")
	fs.Var(&excludes, "exclude", "Repeatable IP, CIDR, or host to exclude before expansion")
	fs.IntVar(&maxTargets, "max-targets", target.DefaultMaxTargets, "Maximum expanded target count before failing closed")
	fs.StringVar(&caBundle, "ca-bundle", "", "Custom PEM CA bundle for certificate chain verification")
	fs.StringVar(&scanID, "scan-id", "", "Explicit scan identifier (default: timestamp + random hex)")
	fs.StringVar(&outputPath, "output", "", "Write scan output atomically to file instead of stdout (default NDJSON)")
	fs.StringVar(&outputPath, "o", "", "Shorthand for --output")
	fs.StringVar(&formatSpec, "format", formatAuto, "Output format: auto|table|json|ndjson (auto: table on TTY, ndjson when piped or -o)")
	fs.StringVar(&failOn, "fail-on", "OFF", "Policy gate exit 2 trigger: OFF|NONE|BLOCKED_MIDDLEBOX|PARTIAL|NON_CNSA2")

	if err := fs.Parse(args); err != nil {
		return 1
	}
	if math.IsNaN(rate) || math.IsInf(rate, 0) || rate < 0 || (rate > 0 && rate < 1e-3) {
		fmt.Fprintln(stderr, "error: --rate must be 0 (disabled) or finite >= 0.001")
		return 1
	}
	if concurrency < 1 {
		fmt.Fprintln(stderr, "error: --concurrency must be >= 1")
		return 1
	}
	if perHost < 1 {
		fmt.Fprintln(stderr, "error: --per-host-concurrency must be >= 1")
		return 1
	}
	if maxTargets < 1 {
		fmt.Fprintln(stderr, "error: --max-targets must be >= 1")
		return 1
	}
	if timeout <= 0 || timeoutMin <= 0 || timeoutMin > timeout {
		fmt.Fprintln(stderr, "error: require 0 < --timeout-min <= --timeout")
		return 1
	}
	requestedFormat, err := parseFormat(formatSpec)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	effectiveFormat := resolveFormat(requestedFormat, outputPath, stdout)

	failMode := strings.ToUpper(strings.TrimSpace(failOn))
	switch failMode {
	case "OFF", "NONE", "BLOCKED_MIDDLEBOX", "PARTIAL", "NON_CNSA2":
	default:
		fmt.Fprintf(stderr, "error: invalid --fail-on value %q (allowed: OFF|NONE|BLOCKED_MIDDLEBOX|PARTIAL|NON_CNSA2)\n", failOn)
		return 1
	}
	// Active policy gates require Pass-2 PQC probing to avoid fail-open exits.
	if failMode != "OFF" && !probePQC {
		fmt.Fprintf(stderr, "error: --fail-on %s requires --probe-pqc\n", failMode)
		return 1
	}

	ports, err := target.ParsePorts(portsSpec)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	rawTargets := append([]string(nil), fs.Args()...)
	if targetsFile != "" {
		lines, ferr := target.ReadFile(targetsFile)
		if ferr != nil {
			fmt.Fprintf(stderr, "error: %v\n", ferr)
			return 1
		}
		rawTargets = append(rawTargets, lines...)
	}
	if len(rawTargets) == 0 {
		fmt.Fprintln(stderr, "error: no targets supplied (pass positional targets or --targets-file)")
		return 1
	}

	excl, err := target.CompileExclusions(excludes)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	specs, err := target.Parse(rawTargets, target.Options{
		Ports:      ports,
		Exclude:    excludes,
		MaxTargets: maxTargets,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if len(specs) == 0 {
		fmt.Fprintln(stderr, "error: all targets excluded or empty after parsing")
		return 1
	}

	var roots *x509.CertPool
	if caBundle != "" {
		roots, err = scanner.LoadCABundle(caBundle)
		if err != nil {
			fmt.Fprintf(stderr, "error: loading --ca-bundle %q: %v\n", caBundle, err)
			return 1
		}
	}

	if scanID == "" {
		var rnd [4]byte
		_, _ = rand.Read(rnd[:])
		scanID = fmt.Sprintf("scan-%s-%s", time.Now().UTC().Format("20060102T150405Z"), hex.EncodeToString(rnd[:]))
	}

	cfg := scanner.Config{
		ScanID:             scanID,
		ScannerVersion:     version,
		UserAgent:          scanner.DefaultUserAgent(version),
		ProbePQC:           probePQC,
		IncludePEM:         includePEM,
		Rate:               rate,
		Concurrency:        concurrency,
		PerHostConcurrency: perHost,
		TimeoutMin:         timeoutMin,
		TimeoutMax:         timeout,
		RootCAs:            roots,
		Exclusions:         excl,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var summary scanner.Summary
	var runErr error
	runFormatted := func(dst io.Writer, showHint bool) error {
		switch effectiveFormat {
		case formatJSON:
			pw := &prettyJSONWriter{dst: dst}
			summary, runErr = scanner.Run(ctx, specs, cfg, pw)
			return runErr
		case formatTable:
			tc := &tableCollector{}
			summary, runErr = scanner.Run(ctx, specs, cfg, tc)
			if runErr != nil {
				return runErr
			}
			return tc.Flush(dst, showHint)
		default:
			summary, runErr = scanner.Run(ctx, specs, cfg, dst)
			return runErr
		}
	}

	if outputPath != "" {
		err = scanner.WriteAtomicFile(outputPath, func(w io.Writer) error {
			return runFormatted(w, false)
		})
		if err != nil {
			fmt.Fprintf(stderr, "error: scan output failed: %v\n", err)
			return 1
		}
	} else {
		showHint := requestedFormat == formatAuto && effectiveFormat == formatTable && !quiet
		if err := runFormatted(stdout, showHint); err != nil {
			fmt.Fprintf(stderr, "error: scan interrupted: %v\n", err)
			return 1
		}
	}

	if !quiet {
		fmt.Fprintf(stderr, "pqcmap scan_id=%s total=%d cnsa2_ready=%d hybrid_full=%d partial_kex=%d partial_auth=%d none=%d blocked_mb=%d errors=%d\n",
			scanID, summary.Total, summary.CNSA2Ready, summary.HybridNISTFull,
			summary.PartialKEXOnly, summary.PartialAuthOnly, summary.None, summary.BlockedMiddlebox, summary.Errors)
	}

	if shouldFailGate(failMode, summary) {
		return 2
	}
	return 0
}

func shouldFailGate(mode string, s scanner.Summary) bool {
	switch mode {
	case "NONE":
		return s.None > 0 || s.BlockedMiddlebox > 0 || s.Errors > 0
	case "BLOCKED_MIDDLEBOX":
		return s.BlockedMiddlebox > 0 || s.Errors > 0
	case "PARTIAL":
		return s.PartialOrNone > 0 || s.Errors > 0
	case "NON_CNSA2":
		return s.NonCNSA2 > 0 || s.Errors > 0
	default:
		return false
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "pqcmap — CNSA 2.0 Network TLS/SSH Discovery & PQC Readiness Scanner")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  pqcmap scan [flags] [targets...]")
	fmt.Fprintln(w, "  pqcmap version")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Exit codes: 0=pass  2=policy gate violation (--fail-on)  1=runtime error")
}
