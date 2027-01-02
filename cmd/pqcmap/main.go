package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/NullEgress/PQCMap/internal/nistpolicy"
	"github.com/NullEgress/PQCMap/internal/redact"
	"github.com/NullEgress/PQCMap/internal/scanner"
	"github.com/NullEgress/PQCMap/internal/target"
	"github.com/NullEgress/PQCMap/internal/x509diag"
)

var version = "0.2.0"

func effectiveVersion() string {
	return effectiveVersionFrom(version, debug.ReadBuildInfo)
}

func effectiveVersionFrom(baseVersion string, readInfo func() (*debug.BuildInfo, bool)) string {
	base := strings.TrimSpace(baseVersion)
	if readInfo != nil {
		if bi, ok := readInfo(); ok && bi != nil {
			mv := strings.TrimPrefix(strings.TrimSpace(bi.Main.Version), "v")
			if mv != "" && mv != "(devel)" {
				if base == "" || base == "dev" || strings.HasPrefix(mv, base) {
					return mv
				}
			}
		}
	}
	if base != "" {
		return base
	}
	return "dev"
}

type stringSlice []string

func (s *stringSlice) String() string { return strings.Join(*s, ",") }
func (s *stringSlice) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func printStderrError(stderr io.Writer, format string, args ...any) {
	msg := sanitizeTerminalCell(fmt.Sprintf(format, args...))
	fmt.Fprintf(stderr, "error: %s\n", msg)
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	return runCLIWithInput(args, os.Stdin, stdout, stderr, isTerminalReader(os.Stdin))
}

func runCLIWithInput(args []string, stdin io.Reader, stdout, stderr io.Writer, isTTY bool) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 1
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "pqcmap %s (%s %s/%s)\n", effectiveVersion(), runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return 0
	case "help", "--help", "-h":
		return runHelp(args[1:], stdout, stderr)
	case "wizard", "interactive":
		return runWizard(args[1:], stdin, stdout, stderr, isTTY)
	case "scan":
		return runScan(args[1:], stdout, stderr)
	default:
		printStderrError(stderr, "unknown subcommand %q (run 'pqcmap help' for available commands)", args[0])
		return 1
	}
}

type scanFlagValues struct {
	probePQC           bool
	includePEM         bool
	quiet              bool
	rate               float64
	concurrency        int
	perHost            int
	timeout            time.Duration
	timeoutMin         time.Duration
	targetTimeout      time.Duration
	redactFlag         bool
	redactKey          string
	redactKeyFile      string
	reverseOrderProbe  bool
	verifyCooldown     time.Duration
	portsSpec          string
	targetsFile        string
	maxTargets         int
	caBundles          stringSlice
	includeSystemRoots bool
	scanID             string
	outputPath         string
	formatSpec         string
	failOn             string
	asOf               string
	nistPolicyPath     string
	excludes           stringSlice
}

func newScanFlagSet(v *scanFlagValues, out io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(out)

	fs.BoolVar(&v.probePQC, "probe-pqc", false, "Run Pass-2 hybrid PQC probe and RFC 7685 middlebox disambiguation")
	fs.BoolVar(&v.includePEM, "include-pem", false, "Include raw PEM certificate chains in NDJSON output (default false)")
	fs.BoolVar(&v.quiet, "quiet", false, "Suppress summary diagnostics on stderr")
	fs.Float64Var(&v.rate, "rate", 10.0, "Global probe rate limit in targets/sec (0 disables pacing)")
	fs.IntVar(&v.concurrency, "concurrency", 16, "Maximum concurrent scan workers")
	fs.IntVar(&v.perHost, "per-host-concurrency", 1, "Maximum concurrent probes per target host")
	fs.DurationVar(&v.timeout, "timeout", 6*time.Second, "Maximum adaptive timeout per probe")
	fs.DurationVar(&v.timeoutMin, "timeout-min", 2*time.Second, "Minimum adaptive timeout per probe")
	fs.DurationVar(&v.targetTimeout, "target-timeout", 0, "Hard per-target wall-clock timeout across all passes (default 0: auto 3x --timeout with --probe-pqc, 2x without)")
	fs.BoolVar(&v.redactFlag, "redact", false, "Deterministically pseudonymize identifying fields via keyed HMAC-SHA256 and strip PEM")
	fs.StringVar(&v.redactKey, "redact-key", "", "Explicit HMAC-SHA256 redaction key (requires --redact)")
	fs.StringVar(&v.redactKeyFile, "redact-key-file", "", "Regular file containing HMAC-SHA256 redaction key (requires --redact)")
	fs.BoolVar(&v.reverseOrderProbe, "reverse-order-probe", false, "Run reverse-order RFC 7685 verification on Pass-2 transport drops")
	fs.DurationVar(&v.verifyCooldown, "verify-cooldown", time.Second, "Cooldown before reverse-order RFC 7685 middlebox verification")
	fs.StringVar(&v.portsSpec, "ports", "443,22", "Comma-separated default ports for bare hosts/CIDRs")
	fs.StringVar(&v.targetsFile, "targets-file", "", "File containing targets (one per line, '-' for stdin)")
	fs.StringVar(&v.targetsFile, "f", "", "Shorthand for --targets-file")
	fs.Var(&v.excludes, "exclude", "Repeatable IP, CIDR, or host to exclude before expansion")
	fs.IntVar(&v.maxTargets, "max-targets", target.DefaultMaxTargets, "Maximum expanded target count before failing closed")
	fs.Var(&v.caBundles, "ca-bundle", "Repeatable custom PEM CA bundle file or directory for certificate chain verification (replaces system roots unless --system-roots is set)")
	fs.BoolVar(&v.includeSystemRoots, "system-roots", false, "Merge OS system trust roots with --ca-bundle (default false: --ca-bundle strictly replaces system roots)")
	fs.StringVar(&v.scanID, "scan-id", "", "Explicit scan identifier (default: timestamp + random hex)")
	fs.StringVar(&v.outputPath, "output", "", "Write scan output atomically to file instead of stdout (default NDJSON)")
	fs.StringVar(&v.outputPath, "o", "", "Shorthand for --output")
	fs.StringVar(&v.formatSpec, "format", formatAuto, "Output format: auto|table|json|ndjson (auto: table on TTY, ndjson when piped or -o)")
	fs.StringVar(&v.asOf, "as-of", "", "Evaluation UTC date YYYY-MM-DD for NIST transition cutoffs (default: current UTC date)")
	fs.StringVar(&v.nistPolicyPath, "nist-policy", "", "Optional local JSON file overriding embedded NIST transition cutoffs (O_NOFOLLOW, <=256 KiB)")
	fs.StringVar(&v.failOn, "fail-on", "OFF", "Policy gate exit 2 trigger: OFF|NONE|BLOCKED_MIDDLEBOX|PARTIAL|NON_CNSA2|NIST_DEPRECATED|NIST_DISALLOWED")
	return fs
}

func runScan(args []string, stdout, stderr io.Writer) int {
	var flagBuf bytes.Buffer
	var v scanFlagValues
	fs := newScanFlagSet(&v, &flagBuf)

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printScanUsage(stdout)
			return 0
		}
		printStderrError(stderr, "%s (run 'pqcmap scan --help' for all flags)", err.Error())
		return 1
	}

	probePQC := v.probePQC
	includePEM := v.includePEM
	quiet := v.quiet
	rate := v.rate
	concurrency := v.concurrency
	perHost := v.perHost
	timeout := v.timeout
	timeoutMin := v.timeoutMin
	targetTimeout := v.targetTimeout
	redactFlag := v.redactFlag
	redactKey := v.redactKey
	redactKeyFile := v.redactKeyFile
	reverseOrderProbe := v.reverseOrderProbe
	verifyCooldown := v.verifyCooldown
	portsSpec := v.portsSpec
	targetsFile := v.targetsFile
	maxTargets := v.maxTargets
	caBundles := v.caBundles
	includeSystemRoots := v.includeSystemRoots
	scanID := v.scanID
	outputPath := v.outputPath
	formatSpec := v.formatSpec
	failOn := v.failOn
	asOfRaw := v.asOf
	nistPolicyPath := v.nistPolicyPath
	excludes := v.excludes
	var redactKeySet, redactKeyFileSet bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "redact-key":
			redactKeySet = true
		case "redact-key-file":
			redactKeyFileSet = true
		}
	})
	if math.IsNaN(rate) || math.IsInf(rate, 0) || rate < 0 || (rate > 0 && rate < 1e-3) {
		printStderrError(stderr, "--rate must be 0 (disabled) or finite >= 0.001")
		return 1
	}
	if concurrency < 1 {
		printStderrError(stderr, "--concurrency must be >= 1")
		return 1
	}
	if perHost < 1 {
		printStderrError(stderr, "--per-host-concurrency must be >= 1")
		return 1
	}
	if maxTargets < 1 {
		printStderrError(stderr, "--max-targets must be >= 1")
		return 1
	}
	if timeout <= 0 || timeoutMin <= 0 || timeoutMin > timeout {
		printStderrError(stderr, "require 0 < --timeout-min <= --timeout")
		return 1
	}
	if targetTimeout < 0 {
		printStderrError(stderr, "--target-timeout must be >= 0")
		return 1
	}
	if verifyCooldown < 0 {
		printStderrError(stderr, "--verify-cooldown must be >= 0")
		return 1
	}
	if redactFlag && includePEM {
		printStderrError(stderr, "--redact and --include-pem are mutually exclusive")
		return 1
	}
	if !redactFlag && (redactKeySet || redactKeyFileSet || redactKey != "" || redactKeyFile != "") {
		printStderrError(stderr, "--redact-key / --redact-key-file require --redact")
		return 1
	}
	resolvedKey, err := redact.ResolveKeyWithPresence(redactFlag, redactKey, redactKeySet, redactKeyFile, redactKeyFileSet, os.Getenv("PQCMAP_REDACT_KEY"))
	if err != nil {
		printStderrError(stderr, "%s", err.Error())
		return 1
	}
	var redactor *redact.Redactor
	if redactFlag {
		redactor, err = redact.New(resolvedKey)
		if err != nil {
			printStderrError(stderr, "%s", err.Error())
			return 1
		}
	}
	requestedFormat, err := parseFormat(formatSpec)
	if err != nil {
		printStderrError(stderr, "%s", err.Error())
		return 1
	}
	effectiveFormat := resolveFormat(requestedFormat, outputPath, stdout)

	var asOfTime time.Time
	if strings.TrimSpace(asOfRaw) != "" {
		asOfTime, err = nistpolicy.ParseAsOf(asOfRaw)
		if err != nil {
			printStderrError(stderr, "%s", err.Error())
			return 1
		}
	}
	var customNISTPolicy *nistpolicy.Policy
	if strings.TrimSpace(nistPolicyPath) != "" {
		customNISTPolicy, err = nistpolicy.LoadFile(nistPolicyPath)
		if err != nil {
			printStderrError(stderr, "loading --nist-policy: %s", err.Error())
			return 1
		}
	}

	failMode := strings.ToUpper(strings.TrimSpace(failOn))
	switch failMode {
	case "OFF", "NONE", "BLOCKED_MIDDLEBOX", "PARTIAL", "NON_CNSA2", "NIST_DEPRECATED", "NIST_DISALLOWED":
	default:
		printStderrError(stderr, "invalid --fail-on value %q (allowed: OFF|NONE|BLOCKED_MIDDLEBOX|PARTIAL|NON_CNSA2|NIST_DEPRECATED|NIST_DISALLOWED)", failOn)
		return 1
	}
	// Active policy gates require Pass-2 PQC probing to avoid fail-open exits.
	if failMode != "OFF" && !probePQC {
		printStderrError(stderr, "--fail-on %s requires --probe-pqc", failMode)
		return 1
	}

	ports, err := target.ParsePorts(portsSpec)
	if err != nil {
		printStderrError(stderr, "%v", err)
		return 1
	}

	rawTargets := append([]string(nil), fs.Args()...)
	if targetsFile != "" {
		lines, ferr := target.ReadFile(targetsFile)
		if ferr != nil {
			printStderrError(stderr, "%v", ferr)
			return 1
		}
		rawTargets = append(rawTargets, lines...)
	}
	if len(rawTargets) == 0 {
		printStderrError(stderr, "no targets supplied (pass targets like 'pqcmap scan --probe-pqc example.com' or '-f targets.txt'; run 'pqcmap help examples' for recipes)")
		return 1
	}

	excl, err := target.CompileExclusions(excludes)
	if err != nil {
		printStderrError(stderr, "%v", err)
		return 1
	}

	specs, err := target.Parse(rawTargets, target.Options{
		Ports:      ports,
		Exclude:    excludes,
		MaxTargets: maxTargets,
	})
	if err != nil {
		printStderrError(stderr, "%v", err)
		return 1
	}
	if len(specs) == 0 {
		printStderrError(stderr, "all targets excluded or empty after parsing")
		return 1
	}

	var roots *x509.CertPool
	if len(caBundles) > 0 || includeSystemRoots {
		roots, err = x509diag.LoadCABundles(caBundles, includeSystemRoots)
		if err != nil {
			printStderrError(stderr, "loading --ca-bundle: %s", err.Error())
			return 1
		}
	}

	if scanID == "" {
		var rnd [4]byte
		_, _ = rand.Read(rnd[:])
		scanID = fmt.Sprintf("scan-%s-%s", time.Now().UTC().Format("20060102T150405Z"), hex.EncodeToString(rnd[:]))
	}

	ver := effectiveVersion()
	cfg := scanner.Config{
		ScanID:             scanID,
		ScannerVersion:     ver,
		UserAgent:          scanner.DefaultUserAgent(ver),
		ProbePQC:           probePQC,
		IncludePEM:         includePEM,
		Rate:               rate,
		Concurrency:        concurrency,
		PerHostConcurrency: perHost,
		TimeoutMin:         timeoutMin,
		TimeoutMax:         timeout,
		TargetTimeout:      targetTimeout,
		ReverseOrderProbe:  reverseOrderProbe,
		VerifyCooldown:     verifyCooldown,
		Redactor:           redactor,
		CABundles:          append([]string(nil), caBundles...),
		IncludeSystemRoots: includeSystemRoots,
		RootCAs:            roots,
		Exclusions:         excl,
		AsOf:               asOfTime,
		NISTPolicy:         customNISTPolicy,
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
			printStderrError(stderr, "scan output failed: %s", err.Error())
			return 1
		}
	} else {
		showHint := requestedFormat == formatAuto && effectiveFormat == formatTable && !quiet
		if err := runFormatted(stdout, showHint); err != nil {
			printStderrError(stderr, "scan interrupted: %s", err.Error())
			return 1
		}
	}

	if !quiet {
		displayScanID := scanID
		if redactor != nil {
			displayScanID = redactor.Token(scanID)
		}
		fmt.Fprintf(stderr, "pqcmap scan_id=%s total=%d cnsa2_ready=%d hybrid_full=%d partial_kex=%d partial_auth=%d none=%d blocked_mb=%d nist_deprecated=%d nist_disallowed=%d errors=%d\n",
			sanitizeTerminalCell(displayScanID), summary.Total, summary.CNSA2Ready, summary.HybridNISTFull,
			summary.PartialKEXOnly, summary.PartialAuthOnly, summary.None, summary.BlockedMiddlebox,
			summary.NISTDeprecated, summary.NISTDisallowed, summary.Errors)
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
	case "NIST_DEPRECATED":
		return s.NISTDeprecated > 0 || s.NISTDisallowed > 0 || s.Errors > 0
	case "NIST_DISALLOWED":
		return s.NISTDisallowed > 0 || s.Errors > 0
	default:
		return false
	}
}
