# PQCMap CLI Reference

All flags, subcommands, defaults, and exit codes below match the shipped binaries (`pqcmap` v0.2.0 and `pqcmap-cbom` v0.2.0).

## Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Success (or CI policy gate passed) |
| `2` | Policy gate violation (`pqcmap scan --fail-on` or `pqcmap-cbom gate --fail-on`) |
| `1` | Runtime, input validation, or CLI usage error |

---

## `pqcmap` (Go 1.27 Static Scanner)

```text
pqcmap scan [flags] [targets...]
pqcmap wizard
pqcmap help [scan|schemes|grades|examples|wizard|version]
pqcmap version
```

- `pqcmap help [topic]` (or `--help` / `-h`): Prints the categorized top-level menu or a focused reference (`scan`, `schemes`, `grades`, `examples`, `wizard`, `version`) to `stdout` and exits `0`. `pqcmap scan --help` prints the 5-section scan flag reference to `stdout` and exits `0`.
- `pqcmap wizard` (alias: `pqcmap interactive`): Interactive TTY-only guided scan builder that prompts for targets, PQC/middlebox probe mode, rate profile, optional `--ca-bundle`, optional CT-log-safe `--redact` / `--redact-key-file`, and output format, previews the exact shell-quoted `pqcmap scan ...` command, and optionally runs it directly (fails closed with exit `1` on non-interactive stdin).

### Target Formats

- Explicit schemes (default port used when omitted):
  - `tls://host` (`:443`/TCP)
  - `ssh://host` (`:22`/TCP)
  - `quic://host` (`:443`/UDP) and `h3://host` (`:443`/UDP; maps to `quic`)
  - `smtp://host` (`:25`/TCP; zero-auth STARTTLS)
  - `imap://host` (`:143`/TCP; zero-auth STARTTLS)
  - `ldap://host` (`:389`/TCP; zero-auth STARTTLS)
  - `postgres://host` / `postgresql://host` (`:5432`/TCP; SSLRequest; `postgresql` normalizes to `postgres`)
- Default port auto-detection (bare `host:port` or CIDR): `25`/`587` → `smtp`, `143` → `imap`, `389` → `ldap`, `5432` → `postgres`, `22`/`2222` → SSH banner peek (falls back to `tls` on non-SSH response), all other ports → `tls`.
- SNI override (allowed on all non-SSH schemes): `tls://192.0.2.10:8443@api.internal.example`
- IPv6: `ssh://[2001:db8::1]:2222`, `quic://[2001:db8::1]:443`
- Bare host/IP or CIDR: `192.0.2.0/28` (expanded across `--ports`, capped at `--max-targets`)
- File or stdin: `-f targets.txt` or `-f -` (blank lines and `#` comments ignored)

### `pqcmap scan` Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--probe-pqc` | `false` | Run Pass-2 hybrid PQC probe and RFC 7685 middlebox disambiguation |
| `--include-pem` | `false` | Include raw PEM certificate chains in NDJSON output (mutually exclusive with `--redact`) |
| `--rate` | `10` | Global probe rate limit in targets/sec (`0` disables pacing) |
| `--concurrency` | `16` | Maximum concurrent scan workers |
| `--per-host-concurrency` | `1` | Maximum concurrent probes per target host |
| `--timeout` | `6s` | Maximum adaptive timeout per probe |
| `--timeout-min` | `2s` | Minimum adaptive timeout per probe |
| `--target-timeout` | `0` | Hard per-target wall-clock timeout across all passes (`0` = auto: `3× --timeout` with `--probe-pqc`, `2×` without) |
| `--redact` | `false` | Deterministically pseudonymize identifying fields via keyed HMAC-SHA256 and strip PEM (mutually exclusive with `--include-pem`) |
| `--redact-key` | `""` | Explicit HMAC-SHA256 redaction key (requires `--redact`; mutually exclusive with `--redact-key-file`) |
| `--redact-key-file` | `""` | Regular file (`<= 4 KiB`, UTF-8) containing HMAC-SHA256 redaction key (requires `--redact`; mutually exclusive with `--redact-key`) |
| `--reverse-order-probe` | `false` | Run reverse-order RFC 7685 verification on Pass-2 transport drops |
| `--verify-cooldown` | `1s` | Cooldown before reverse-order RFC 7685 middlebox verification |
| `--ports` | `"443,22"` | Comma-separated default ports for bare hosts/CIDRs |
| `-f`, `--targets-file` | `""` | File containing targets (one per line, `'-'` for stdin) |
| `--exclude` | *(none)* | Repeatable IP, CIDR, or host excluded before expansion and at dial time |
| `--max-targets` | `4096` | Maximum expanded target count before failing closed |
| `--ca-bundle` | *(none)* | Repeatable custom PEM CA bundle file or directory (`.pem`/`.crt`/`.cer`, `<= 16 MiB` / `256` files cumulative) for certificate chain verification; strictly replaces OS system roots unless `--system-roots` is set |
| `--system-roots` | `false` | Merge OS system trust roots with `--ca-bundle` (default `false`: `--ca-bundle` strictly replaces system roots) |
| `--scan-id` | *(auto)* | Explicit scan identifier (default: timestamp + random hex) |
| `-o`, `--output` | `""` | Write scan output atomically to file instead of stdout (default NDJSON) |
| `--format` | `"auto"` | Output format: `auto`, `table`, `json` (pretty-printed), or `ndjson`/`jsonl` (`auto` renders a readable table on interactive TTYs and NDJSON when piped or writing to `-o`) |
| `--as-of` | *(today UTC)* | Evaluation UTC date (`YYYY-MM-DD`) for NIST Cryptographic Algorithm Transition cutoffs |
| `--nist-policy` | *(embedded)* | Optional local JSON file (`O_NOFOLLOW`, `<= 256 KiB`) overriding embedded NIST transition cutoffs (emits closed-enum `policy_source: "custom_override"`, never leaks local paths under `--redact`) |
| `--fail-on` | `"OFF"` | Exit `2` trigger (requires `--probe-pqc` for any value other than `OFF`): `OFF`, `NONE`, `BLOCKED_MIDDLEBOX`, `PARTIAL`, `NON_CNSA2`, `NIST_DEPRECATED`, or `NIST_DISALLOWED` |
| `--quiet` | `false` | Suppress summary diagnostics on stderr |

**Environment variable (`pqcmap scan`):** `PQCMAP_REDACT_KEY` supplies the HMAC-SHA256 key when `--redact` is set and neither `--redact-key` nor `--redact-key-file` is passed (if none are set, a fresh 32-byte CSPRNG key is generated per run). Passing an empty `--redact-key=` or `--redact-key-file=` fails closed rather than falling back to `PQCMAP_REDACT_KEY`.

---

## `pqcmap-cbom` (Python / DuckDB Analyzer)

Global options: `--db <path>` (default: `pqcmap.duckdb`; use `:memory:` in ephemeral CI jobs), `-V` / `--version` (print `pqcmap-cbom <version>` and exit `0`), `-h` / `--help`.

| Subcommand | Required Args & Options | Purpose |
| :--- | :--- | :--- |
| `help` | `[command]` | Print top-level workflow help or detailed help and examples for a specific subcommand (`stdout`, exit `0`) |
| `ingest-wire` | `<input\|-> [--replace]` | Validate and store `pqcmap.scan.v1` NDJSON snapshot |
| `ingest-cbom` | `<input> [--import-id ID] [--replace]` | Ingest CycloneDX 1.6/1.7 CBOM (e.g., `cbomkit-theia`) |
| `load-inventory` | `<input>` | Validate and replace YAML service inventory metadata (clears stale correlations/risks) |
| `correlate` | `[--scan-id ID] [--crqc-horizon-year 2030] [--min-dormant-scans 2] [--as-of YYYY-MM-DD] [--nist-policy PATH]` | Run tiered wire-to-disk correlation, EKU/CA-aware + multi-scan dormancy gating, and Mosca HNDL + NIST transition scoring |
| `ast-scan` | `<repo> [--service NAME]` | Scan Python (`ast`) + Go/JS/TS/Java/C (`py-tree-sitter`) for weak crypto, NIST-deprecated `<384`-bit ECC, & call chains |
| `diff` | `--base ID --new ID [--redact] [--redact-key KEY] [--redact-key-file FILE] [-o PATH]` | Compare two scan snapshots for upgrades, regressions (including `CLASSICAL_STRONG -> CLASSICAL_DEPRECATED`), cert rotations, and middlebox changes |
| `export` | `[--scan-id ID] [--spec-version 1.7\|1.6] [--redact] [--redact-key KEY] [--redact-key-file FILE] [-o PATH]` | Emit schema-validated unified CycloneDX CBOM with `pqcmap:nist_*` transition properties |
| `report` | `[--scan-id ID] [--base-scan-id ID] [--format md\|html\|json] [--redact] [--redact-key KEY] [--redact-key-file FILE] [-o PATH]` | Render Markdown, standalone dual-SHA-256-CSP HTML dashboard (includes offline `? Help` modal, NIST 2027 glossary, and keyboard shortcuts `?`, `/`, `1`–`3`, `r`, `Esc`), or JSON payload |
| `gate` | `[--scan-id ID] [--base-scan-id ID] [--as-of YYYY-MM-DD] [--nist-policy PATH] --fail-on CRITICAL\|HIGH\|NON_CNSA2\|REGRESSION\|MIDDLEBOX\|SHADOW_CRYPTO\|NIST_DEPRECATED\|NIST_DISALLOWED` | Exit `2` when policy threshold is violated |

**Redaction key rules (`diff`, `export`, `report`):** `--redact-key` and `--redact-key-file` require `--redact` and are mutually exclusive. When neither flag is passed with `--redact`, `pqcmap-cbom` reads `PQCMAP_REDACT_KEY` (or generates a fresh random 32-byte hex key if unset). Passing the same key to `pqcmap scan --redact` and `pqcmap-cbom` produces byte-for-bit matching HMAC-SHA256 tokens.

---

## Lab Dispatcher (`scripts/run-pqcmap-lab.sh`)

```bash
./scripts/run-pqcmap-lab.sh telemetry                                          # Runs on local Docker daemon by default
./scripts/run-pqcmap-lab.sh telemetry --local                                  # Forces local Docker daemon even if PQCMAP_REMOTE_HOST is set
PQCMAP_REMOTE_HOST=user@lab-host.example ./scripts/run-pqcmap-lab.sh telemetry # Runs ephemerally on an optional remote Docker host over SSH
./scripts/run-pqcmap-lab.sh up --local                                         # Keeps air-gapped lab running for manual inspection
```

Optional environment variables: `PQCMAP_REMOTE_HOST` (`user@host` for remote SSH Docker execution), `PQCMAP_REMOTE_WORK_ROOT` (remote staging base directory, default `$HOME/.cache/pqcmap-lab`), and `GO_BIN` (explicit Go 1.27 binary path).

---

## Offline Release Rehearsal (`scripts/nas-pqcmap-rehearsal.sh` / `make rehearsal-nas`)

Runs all 10 CI and release verification stages offline inside an `@sha256`-pinned container (`lab/Dockerfile.rehearsal`) with `--network none`, `--read-only`, `--cap-drop ALL`, and non-root `65534:65534`. The script fails closed unless you pass `--local`, `--remote <user@host>`, or set an explicit remote host environment variable.

```bash
PQCMAP_NAS_HOST=user@lab-host.example make rehearsal-nas                  # Remote Docker host via SSH
./scripts/nas-pqcmap-rehearsal.sh --remote user@lab-host.example        # Explicit remote flag (or --remote=user@host)
./scripts/nas-pqcmap-rehearsal.sh --local                               # Local Docker daemon
KEEP_IMAGE=1 ./scripts/nas-pqcmap-rehearsal.sh --local                  # Retain ephemeral Stage-1 image after run
```

CLI flags: `--local`, `--remote <user@host>` (mutually exclusive with `--local`), and `-h` / `--help`.

Environment variables: `PQCMAP_NAS_HOST` (preferred remote SSH Docker host), `PQCMAP_REMOTE_HOST` (fallback remote host if `PQCMAP_NAS_HOST` is unset), `PQCMAP_REMOTE_WORK_ROOT` (remote staging parent directory, default `$HOME/.cache/pqcmap-rehearsal`), and `KEEP_IMAGE` (set to `1` to keep the ephemeral Stage-1 Docker image after cleanup; default `0`).
