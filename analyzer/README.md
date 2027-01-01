# pqcmap-cbom

Offline DuckDB CBOM correlation, Mosca HNDL risk tiering, NIST Cryptographic Algorithm Transition policy gating, CycloneDX 1.6/1.7 export, AST source-to-sink crypto analysis, and standalone CSP-hardened HTML reporting for **[PQCMap](https://github.com/NullEgress/PQCMap)**.

[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](https://github.com/NullEgress/PQCMap/blob/main/LICENSE)

## Installation

### Standard (`pipx` — Recommended)

Install with the optional multi-language Tree-sitter AST engine (`Go`, `JS/TS`, `Java`, `C` alongside built-in `Python` AST):

```bash
pipx install "pqcmap-cbom[ast]"
```

Or install the core offline DuckDB + CycloneDX + HTML report engine without Tree-sitter grammars:

```bash
pipx install pqcmap-cbom
```

### Air-Gapped / Offline Wheelhouse

On an internet-connected staging host:

```bash
pip download "pqcmap-cbom[ast]" -d ./wheelhouse
```

On the air-gapped enclave:

```bash
python3 -m venv .venv
.venv/bin/pip install --no-index --find-links ./wheelhouse "pqcmap-cbom[ast]"
```

### Pair With the `pqcmap` Network Scanner

`pqcmap-cbom` consumes `pqcmap.scan.v1` NDJSON streams produced by the static Go `pqcmap` wire scanner:

- **Homebrew (macOS / Linux):** `brew install NullEgress/tap-pqcmap/pqcmap`
- **Go toolchain:** `go install github.com/NullEgress/PQCMap/cmd/pqcmap@v0.2.0`
- **Static release archives:** [GitHub Releases](https://github.com/NullEgress/PQCMap/releases)

## Quick Start

```bash
# 1. Ingest live wire telemetry from pqcmap
pqcmap-cbom --db pqcmap.duckdb ingest-wire scan.ndjson

# 2. Ingest optional disk/container CycloneDX CBOMs (e.g. cbomkit-theia)
pqcmap-cbom --db pqcmap.duckdb ingest-cbom theia.cdx.json

# 3. Correlate wire vs. disk and score Mosca HNDL + NIST 2027 transition risk
pqcmap-cbom --db pqcmap.duckdb correlate

# 4. Generate a standalone zero-CDN HTML dashboard (locked by dual SHA-256 CSP)
pqcmap-cbom --db pqcmap.duckdb report --format html -o dashboard.html

# 5. Export schema-validated CycloneDX 1.7 CBOM
pqcmap-cbom --db pqcmap.duckdb export --spec-version 1.7 -o unified.cdx.json

# 6. Enforce CI policy gates (exit 2 on violation, exit 0 on pass)
pqcmap-cbom --db pqcmap.duckdb gate --fail-on CRITICAL
pqcmap-cbom --db pqcmap.duckdb gate --as-of 2028-01-01 --fail-on NIST_DISALLOWED
```

## Key Capabilities

- **Zero Network I/O:** Runs 100% offline with bundled CycloneDX 1.6/1.7 JSON schemas, embedded NIST transition policy fixture, and self-contained HTML dashboard template.
- **NIST Transition & RFC 10042 Alignment:** Tracks NIST's Dec 31, 2027 disallowance for standalone `<384`-bit ECC (`P-256`, `Ed25519`, `X25519`) while preserving SP 800-56C / SP 800-135 hybrid exceptions (`X25519MLKEM768`, `SecP256r1MLKEM768`, `mlkem768x25519-sha256`), with `--as-of YYYY-MM-DD` what-if simulation and optional offline `--nist-policy` overrides.
- **Wire-to-Disk-to-Code Correlation:** Detects `shadow_wire_crypto` (live network crypto absent from CBOMs), EKU-aware multi-scan `dormant_disk_crypto`, and source-to-sink AST call chains.
- **Defensive Containment:** Symlink/FIFO-safe `O_NOFOLLOW` file reads, atomic `0600` writes, HMAC-SHA256 deterministic redaction (`--redact`), and strict `default-src 'none'` SHA-256 CSP HTML output with `textContent`-only DOM rendering.

## Documentation & Links

- **Documentation Site:** [https://nullegress.github.io/PQCMap/](https://nullegress.github.io/PQCMap/)
- **Source Repository:** [https://github.com/NullEgress/PQCMap](https://github.com/NullEgress/PQCMap)
- **CLI Reference:** [https://github.com/NullEgress/PQCMap/blob/main/docs/cli-reference.md](https://github.com/NullEgress/PQCMap/blob/main/docs/cli-reference.md)
- **Changelog:** [https://github.com/NullEgress/PQCMap/blob/main/CHANGELOG.md](https://github.com/NullEgress/PQCMap/blob/main/CHANGELOG.md)
- **Issue Tracker:** [https://github.com/NullEgress/PQCMap/issues](https://github.com/NullEgress/PQCMap/issues)

## License

Apache License 2.0 — Copyright 2026 Quashawn Ashley. See [LICENSE](https://github.com/NullEgress/PQCMap/blob/main/LICENSE).
