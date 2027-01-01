package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/NullEgress/PQCMap/internal/target"
)

func runHelp(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}
	topic := strings.ToLower(strings.TrimSpace(args[0]))
	switch topic {
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	case "scan":
		printScanUsage(stdout)
		return 0
	case "wizard", "interactive":
		printWizardUsage(stdout)
		return 0
	case "schemes", "targets", "protocols":
		printSchemesHelp(stdout)
		return 0
	case "grades", "verdicts", "middlebox", "glossary":
		printGradesHelp(stdout)
		return 0
	case "examples", "recipes":
		printExamplesHelp(stdout)
		return 0
	case "version":
		printVersionUsage(stdout)
		return 0
	default:
		printStderrError(stderr, "unknown help topic %q (available: scan, wizard, schemes, grades, examples, version)", args[0])
		return 1
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, "pqcmap %s — CNSA 2.0 Network Post-Quantum Readiness Scanner\n", effectiveVersion())
	fmt.Fprintln(w, "Discover TLS, QUIC/HTTP3, SSH, and STARTTLS cryptography and middlebox drops.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  pqcmap scan [flags] [targets...]")
	fmt.Fprintln(w, "  pqcmap wizard")
	fmt.Fprintln(w, "  pqcmap help [topic]")
	fmt.Fprintln(w, "  pqcmap version")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  scan        Probe live network endpoints for classical & hybrid PQC readiness")
	fmt.Fprintln(w, "  wizard      Interactive guided scan builder (TTY-only; previews & runs command)")
	fmt.Fprintln(w, "  help        Show detailed help for a topic (scan, wizard, schemes, grades, examples, version)")
	fmt.Fprintln(w, "  version     Print binary version, Go toolchain, and OS/architecture")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Quick Start:")
	fmt.Fprintln(w, "  pqcmap scan --probe-pqc example.com")
	fmt.Fprintln(w, "  pqcmap scan --probe-pqc quic://edge.example.com smtp://mail.example.com:587")
	fmt.Fprintln(w, "  pqcmap scan --probe-pqc -f targets.txt -o scan.ndjson")
	fmt.Fprintln(w, "  pqcmap wizard")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Help Topics:")
	fmt.Fprintln(w, "  pqcmap scan --help          All scan flags grouped by category")
	fmt.Fprintln(w, "  pqcmap help schemes         Supported target URL schemes, ports, CIDRs & exclusions")
	fmt.Fprintln(w, "  pqcmap help grades          Readiness grades & RFC 7685 / QUIC middlebox verdicts")
	fmt.Fprintln(w, "  pqcmap help examples        End-to-end recipes (private PKI, redaction, CI gates, CBOM)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Exit Codes:")
	fmt.Fprintln(w, "  0   Completed cleanly (and passed --fail-on policy gate if enabled)")
	fmt.Fprintln(w, "  2   Policy gate violation triggered by --fail-on")
	fmt.Fprintln(w, "  1   Usage, validation, or runtime error")
}

func printScanUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  pqcmap scan [flags] [targets...]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Probing & Middlebox Disambiguation:")
	fmt.Fprintln(w, "  --probe-pqc                  Run Pass-2 hybrid PQC probe and RFC 7685 middlebox disambiguation")
	fmt.Fprintln(w, "  --reverse-order-probe        Run reverse-order RFC 7685 verification on Pass-2 transport drops")
	fmt.Fprintln(w, "  --verify-cooldown duration   Cooldown before reverse-order verification (default 1s)")
	fmt.Fprintln(w, "  --include-pem                Include raw PEM certificate chains in NDJSON output (incompatible with --redact)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Targets & Safety Guardrails:")
	fmt.Fprintln(w, "  -f, --targets-file path      File containing targets (one per line, '-' for stdin)")
	fmt.Fprintln(w, "  --ports list                 Comma-separated default ports for bare hosts/CIDRs (default \"443,22\")")
	fmt.Fprintln(w, "  --exclude value              Repeatable IP, CIDR, or host to exclude before expansion")
	fmt.Fprintf(w, "  --max-targets int            Maximum expanded target count before failing closed (default %d)\n", target.DefaultMaxTargets)
	fmt.Fprintln(w, "  --rate float                 Global probe rate limit in targets/sec; 0 disables pacing (default 10)")
	fmt.Fprintln(w, "  --concurrency int            Maximum concurrent scan workers (default 16)")
	fmt.Fprintln(w, "  --per-host-concurrency int   Maximum concurrent probes per target IP/host (default 1)")
	fmt.Fprintln(w, "  --timeout duration           Maximum adaptive timeout per probe (default 6s)")
	fmt.Fprintln(w, "  --timeout-min duration       Minimum adaptive timeout per probe (default 2s)")
	fmt.Fprintln(w, "  --target-timeout duration    Hard per-target wall-clock deadline across all passes (default 0: auto)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Trust & Chain Verification:")
	fmt.Fprintln(w, "  --ca-bundle path             Repeatable custom PEM CA file/dir (replaces system roots by default)")
	fmt.Fprintln(w, "  --system-roots               Merge OS system trust roots alongside --ca-bundle")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Redaction & Privacy:")
	fmt.Fprintln(w, "  --redact                     Deterministically pseudonymize identifying fields via HMAC-SHA256")
	fmt.Fprintln(w, "  --redact-key string          Explicit HMAC-SHA256 redaction key (requires --redact)")
	fmt.Fprintln(w, "  --redact-key-file path       Regular file containing HMAC-SHA256 redaction key (requires --redact)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Output, NIST Policy & CI Gate:")
	fmt.Fprintln(w, "  -o, --output path            Write output atomically (0600) to file instead of stdout")
	fmt.Fprintln(w, "  --format mode                Output format: auto|table|json|ndjson (default \"auto\")")
	fmt.Fprintln(w, "  --scan-id string             Explicit scan identifier (default: timestamp + random hex)")
	fmt.Fprintln(w, "  --quiet                      Suppress summary diagnostics on stderr")
	fmt.Fprintln(w, "  --as-of YYYY-MM-DD           Evaluation UTC date for NIST transition cutoffs (default: today UTC)")
	fmt.Fprintln(w, "  --nist-policy path           Optional offline JSON file overriding embedded NIST cutoffs (<=256 KiB)")
	fmt.Fprintln(w, "  --fail-on level              Exit 2 on violation: OFF|NONE|BLOCKED_MIDDLEBOX|PARTIAL|NON_CNSA2|NIST_DEPRECATED|NIST_DISALLOWED")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Examples:")
	fmt.Fprintln(w, "  pqcmap scan --probe-pqc example.com")
	fmt.Fprintln(w, "  pqcmap scan --probe-pqc --reverse-order-probe tls://api.example.com quic://edge.example.com")
	fmt.Fprintln(w, "  pqcmap scan --probe-pqc --as-of 2028-01-01 --fail-on NIST_DISALLOWED -f prod.txt")
	fmt.Fprintln(w, "  pqcmap scan --probe-pqc --ca-bundle internal-ca.pem -f targets.txt -o scan.ndjson")
	fmt.Fprintln(w, "  pqcmap scan --probe-pqc --redact --redact-key-file key.txt -f targets.txt -o redacted.ndjson")
	fmt.Fprintln(w, "  pqcmap scan --probe-pqc --fail-on BLOCKED_MIDDLEBOX -f prod.txt")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "See also: 'pqcmap help schemes', 'pqcmap help grades', 'pqcmap help examples'")
}

func printWizardUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  pqcmap wizard")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Launch an interactive step-by-step scan builder for terminal sessions.")
	fmt.Fprintln(w, "The wizard prompts for targets, PQC/middlebox probing, rate profile, optional")
	fmt.Fprintln(w, "private CA bundle, redaction, and output format, prints the exact equivalent")
	fmt.Fprintln(w, "'pqcmap scan ...' command, and asks for confirmation before running.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Notes:")
	fmt.Fprintln(w, "  - Requires an interactive terminal (TTY) on stdin; fails closed in non-TTY pipes/CI.")
	fmt.Fprintln(w, "  - Alias: 'pqcmap interactive'")
}

func printVersionUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  pqcmap version")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Print the PQCMap binary version, Go runtime version, and OS/architecture.")
	fmt.Fprintln(w, "Aliases: --version, -v")
}

func printSchemesHelp(w io.Writer) {
	fmt.Fprintln(w, "pqcmap — Supported Target Schemes & Input Syntax")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Explicit Schemes (default port used when omitted):")
	fmt.Fprintln(w, "  tls://host[:443]           Raw TLS 1.2/1.3 + hybrid ML-KEM/ML-DSA + RFC 7685 probe")
	fmt.Fprintln(w, "  https://host[:443]         Alias for tls:// (no HTTP payload is sent)")
	fmt.Fprintln(w, "  quic://host[:443]          QUIC v1 UDP hybrid PQC probe (1,200 B padded Initials + ACKs)")
	fmt.Fprintln(w, "  h3://host[:443]            Alias for quic:// (zero HTTP/3 frames transmitted)")
	fmt.Fprintln(w, "  ssh://host[:22]            Zero-auth SSH KEX/host-key discovery (aborts before userauth)")
	fmt.Fprintln(w, "  smtp://host[:25]           Zero-auth SMTP STARTTLS upgrade (also common on :587)")
	fmt.Fprintln(w, "  imap://host[:143]          Zero-auth IMAP STARTTLS upgrade")
	fmt.Fprintln(w, "  ldap://host[:389]          Zero-auth LDAP StartTLS extended request")
	fmt.Fprintln(w, "  postgres://host[:5432]     Zero-auth PostgreSQL SSLRequest upgrade (alias: postgresql://)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Bare Hosts, CIDRs & Target Files:")
	fmt.Fprintln(w, "  example.com                Expands using --ports (default 443,22 -> tls://:443, ssh://:22)")
	fmt.Fprintln(w, "  192.0.2.0/28               Expands host IPs across --ports (capped by --max-targets)")
	fmt.Fprintln(w, "  -f targets.txt             One target per line; '#' comments and blank lines are ignored")
	fmt.Fprintln(w, "  -f -                       Read target lines from stdin")
	fmt.Fprintln(w, "  --exclude 192.0.2.10       Fail-closed exclusion applied before expansion and after DNS lookup")
}

func printGradesHelp(w io.Writer) {
	fmt.Fprintln(w, "pqcmap — Readiness Grades & Middlebox Verdicts")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Endpoint Readiness Grades (pqc_readiness):")
	fmt.Fprintln(w, "  CNSA_2_0_READY      CNSA 2.0 KEX (MLKEM1024) + verified ML-DSA-87 chain + AES-256-GCM/SHA-384")
	fmt.Fprintln(w, "  HYBRID_NIST_FULL    FIPS 203 hybrid ML-KEM KEX + verified FIPS 204 ML-DSA certificate chain")
	fmt.Fprintln(w, "  PARTIAL_KEX_ONLY    Hybrid/PQC KEX negotiated (mitigates HNDL), but classical RSA/ECDSA/Ed25519 auth")
	fmt.Fprintln(w, "  PARTIAL_AUTH_ONLY   Verified PQC certificate chain, but classical KEX only (still HNDL-exposed)")
	fmt.Fprintln(w, "  BLOCKED_MIDDLEBOX   Classical Pass 1 succeeded, but an inline middlebox broke Pass-2 PQC")
	fmt.Fprintln(w, "  NONE                Classical KEX and classical authentication only")
	fmt.Fprintln(w, "  ERROR               Classical Pass 1 failed (timeout, DNS failure, wire cap, or STARTTLS error)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Middlebox Disambiguation Verdicts (middlebox_verdict):")
	fmt.Fprintln(w, "  middlebox_mtu_intolerance      Blocking: >1,500 B ClientHello + padded RFC 7685 control both dropped")
	fmt.Fprintln(w, "  pqc_codepoint_intolerance      Blocking: PQC ClientHello dropped, but padded classical control succeeded")
	fmt.Fprintln(w, "  downgrade_detected             Blocking: Pass 2 negotiated weaker TLS or stripped PQC extensions")
	fmt.Fprintln(w, "  pqc_rejected_tls_alert         Blocking: Explicit TLS alert rejected PQC extensions on Pass 2")
	fmt.Fprintln(w, "  quic_udp_fragmentation_drop    Blocking: Multi-datagram PQC QUIC Initial dropped on UDP path")
	fmt.Fprintln(w, "  quic_anti_amplification_stall  Blocking: Server stalled under RFC 9000 3x anti-amplification limit")
	fmt.Fprintln(w, "  stateful_ips_rate_limit        Non-blocking: Reverse-order probe proved IPS throttling, not PQC drop")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "NIST Algorithm Transition Grades & Hybrid Exceptions (kex_grade / auth_grade):")
	fmt.Fprintln(w, "  CLASSICAL_DEPRECATED           Standalone <384-bit ECC (P-256, Ed25519, X25519) deprecated now and")
	fmt.Fprintln(w, "                                 disallowed after 2027-12-31 (legacy verify only); RSA>=2048 & ECC>=384")
	fmt.Fprintln(w, "                                 deprecate after 2028-12-31 and disallow after 2032-12-31.")
	fmt.Fprintln(w, "  HYBRID_NIST / CNSA_2_0         Approved PQ/T hybrids (X25519MLKEM768, SecP256r1MLKEM768,")
	fmt.Fprintln(w, "                                 SecP384r1MLKEM1024, RFC 10042 mlkem768x25519-sha256) remain")
	fmt.Fprintln(w, "                                 acceptable_hybrid past 2027-12-31 under SP 800-56C / SP 800-135.")
}

func printExamplesHelp(w io.Writer) {
	fmt.Fprintln(w, "pqcmap — Common Recipes & End-to-End Workflows")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "1. Quick interactive check (human-readable table on terminal):")
	fmt.Fprintln(w, "   pqcmap scan --probe-pqc example.com")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "2. Multi-protocol sweep (TLS, QUIC/HTTP3, SSH, STARTTLS) with IPS verification:")
	fmt.Fprintln(w, "   pqcmap scan --probe-pqc --reverse-order-probe \\")
	fmt.Fprintln(w, "     tls://app.example.com quic://edge.example.com ssh://bastion.example.com smtp://mail.example.com:587 \\")
	fmt.Fprintln(w, "     -o scan.ndjson")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "3. Private enterprise PKI + OT-safe pacing + exclusions:")
	fmt.Fprintln(w, "   pqcmap scan --probe-pqc --ca-bundle internal-root.pem --system-roots \\")
	fmt.Fprintln(w, "     --rate 2 --concurrency 4 --exclude 192.0.2.10 -f targets.txt -o scan.ndjson")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "4. CT-log-safe redacted scan for sharing outside your enclave:")
	fmt.Fprintln(w, "   pqcmap scan --probe-pqc --redact --redact-key-file redact.key -f targets.txt -o redacted.ndjson")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "5. Offline correlation, HTML dashboard & CI policy gate with pqcmap-cbom:")
	fmt.Fprintln(w, "   pqcmap-cbom --db pqcmap.duckdb ingest-wire scan.ndjson")
	fmt.Fprintln(w, "   pqcmap-cbom --db pqcmap.duckdb correlate")
	fmt.Fprintln(w, "   pqcmap-cbom --db pqcmap.duckdb report --format html -o dashboard.html")
	fmt.Fprintln(w, "   pqcmap-cbom --db pqcmap.duckdb gate --fail-on CRITICAL")
}
