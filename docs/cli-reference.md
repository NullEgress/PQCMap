# PQCMap CLI Reference

All flags, subcommands, defaults, and exit codes below match the shipped binaries (`pqcmap` v0.1.0 and `pqcmap-cbom` v0.1.0).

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
pqcmap version
```

### Target Formats

- Explicit scheme: `tls://host:port`, `ssh://host:port`
- SNI override: `tls://192.0.2.10:8443@api.internal.example`
- IPv6: `ssh://[2001:db8::1]:2222`
- Bare host/IP or CIDR: `192.0.2.0/28` (expanded across `--ports`, capped at `--max-targets`)
- File or stdin: `-f targets.txt` or `-f -` (blank lines and `#` comments ignored)

### `pqcmap scan` Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--probe-pqc` | `false` | Run Pass-2 hybrid PQC probe and RFC 7685 middlebox disambiguation |
| `--include-pem` | `false` | Include raw PEM certificate chains in NDJSON output |
| `--rate` | `10` | Global probe rate limit in targets/sec (`0` disables pacing) |
| `--concurrency` | `16` | Maximum concurrent scan workers |
| `--per-host-concurrency` | `1` | Maximum concurrent probes per target host |
| `--timeout` | `6s` | Maximum adaptive timeout per probe |
| `--timeout-min` | `2s` | Minimum adaptive timeout per probe |
| `--ports` | `"443,22"` | Comma-separated default ports for bare hosts/CIDRs |
| `-f`, `--targets-file` | `""` | File containing targets (one per line, `'-'` for stdin) |
| `--exclude` | *(none)* | Repeatable IP, CIDR, or host excluded before expansion |
| `--max-targets` | `4096` | Maximum expanded target count before failing closed |
| `--ca-bundle` | `""` | Custom PEM CA bundle for certificate chain verification |
| `--scan-id` | *(auto)* | Explicit scan identifier (default: timestamp + random hex) |
| `-o`, `--output` | `""` | Write scan output atomically to file instead of stdout (default NDJSON) |
| `--format` | `"auto"` | Output format: `auto`, `table`, `json` (pretty-printed), or `ndjson`/`jsonl` (`auto` renders a readable table on interactive TTYs and NDJSON when piped or writing to `-o`) |
| `--fail-on` | `"OFF"` | Exit `2` trigger (requires `--probe-pqc` for any value other than `OFF`): `OFF`, `NONE`, `BLOCKED_MIDDLEBOX`, `PARTIAL`, or `NON_CNSA2` (`NONE` fails if any endpoint grades `NONE`, `BLOCKED_MIDDLEBOX`, or `ERROR`) |
| `--quiet` | `false` | Suppress summary diagnostics on stderr |

---

## `pqcmap-cbom` (Python / DuckDB Analyzer)

Global option: `--db <path>` (default: `pqcmap.duckdb`; use `:memory:` in ephemeral CI jobs).

| Subcommand | Required Args & Options | Purpose |
| :--- | :--- | :--- |
| `ingest-wire` | `<input\|-> [--replace]` | Validate and store `pqcmap.scan.v1` NDJSON snapshot |
| `ingest-cbom` | `<input> [--import-id ID] [--replace]` | Ingest CycloneDX 1.6/1.7 CBOM (e.g., `cbomkit-theia`) |
| `load-inventory` | `<input>` | Validate and replace YAML service inventory metadata (clears stale correlations/risks) |
| `correlate` | `[--scan-id ID] [--crqc-horizon-year 2030]` | Run tiered wire-to-disk correlation and Mosca HNDL scoring |
| `ast-scan` | `<repo> [--service NAME]` | Scan Python (`ast`) + Go/JS/TS/Java/C (`py-tree-sitter`) for weak crypto & call chains |
| `diff` | `--base ID --new ID [-o PATH]` | Compare two scan snapshots for upgrades, regressions, cert rotations, and middlebox changes |
| `export` | `[--scan-id ID] [--spec-version 1.7\|1.6] [--redact] [--redact-key KEY] [-o PATH]` | Emit schema-validated unified CycloneDX CBOM (`--redact-key` requires `--redact`) |
| `report` | `[--scan-id ID] [--base-scan-id ID] [--format md\|html\|json] [--redact] [--redact-key KEY] [-o PATH]` | Render Markdown, standalone HTML dashboard, or JSON payload (`--redact-key` requires `--redact`) |
| `gate` | `[--scan-id ID] [--base-scan-id ID] --fail-on CRITICAL\|HIGH\|NON_CNSA2\|REGRESSION\|MIDDLEBOX\|SHADOW_CRYPTO` | Exit `2` when policy threshold is violated |

---

## Lab Dispatcher (`scripts/run-pqcmap-lab.sh`)

```bash
./scripts/run-pqcmap-lab.sh telemetry                                          # Runs on local Docker daemon by default
./scripts/run-pqcmap-lab.sh telemetry --local                                  # Forces local Docker daemon even if PQCMAP_REMOTE_HOST is set
PQCMAP_REMOTE_HOST=user@lab-host.example ./scripts/run-pqcmap-lab.sh telemetry # Runs ephemerally on an optional remote Docker host over SSH
./scripts/run-pqcmap-lab.sh up --local                                         # Keeps air-gapped lab running for manual inspection
```

Optional environment variables: `PQCMAP_REMOTE_HOST` (`user@host` for remote SSH Docker execution), `PQCMAP_REMOTE_WORK_ROOT` (remote staging base directory, default `/tmp/pqcmap-lab`), and `GO_BIN` (explicit Go 1.27 binary path).
