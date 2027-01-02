# Security Policy

## Supported Versions

Security fixes are provided for the latest release line on `main`:

| Version | Supported |
| :--- | :--- |
| `0.2.x` | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

Instead, report vulnerabilities privately through GitHub Security Advisories:

- **GitHub Private Vulnerability Reporting:** https://github.com/NullEgress/PQCMap/security/advisories/new

Please include:
1. Affected component (`pqcmap` Go scanner, `pqcmap-cbom` Python analyzer, `ast_plugin`, HTML report template, or CI/lab tooling) and version/commit SHA.
2. Clear reproduction steps or a minimal proof-of-concept payload (redacted if referencing real infrastructure).
3. Expected security invariant vs. observed behavior.

We aim to acknowledge reports within **3 business days** and provide an initial triage assessment or remediation timeline within **7 business days**.

## Scope & Security Model

PQCMap is a read-only cryptographic discovery and offline CBOM analysis toolkit. Key security invariants documented in [docs/security-threat-model.md](docs/security-threat-model.md) are in scope for vulnerability reports, including:

- Untrusted network parser crashes, memory exhaustion, or infinite loops (`internal/tlswire`, `internal/quicwire`, `internal/starttls`, `internal/sshprobe`, `internal/tlsprobe`, `internal/quicprobe`).
- Host filesystem containment bypasses (symlink/junction/`O_NOFOLLOW` traversal, arbitrary file overwrite, or unbounded regular-file reads in `internal/safefile` and `analyzer/src/pqcmap_cbom/fs.py`).
- HTML dashboard CSP or XSS/JSON-breakout bypasses (`analyzer/src/pqcmap_cbom/templates/dashboard.html.j2`).
- Redaction bypasses leaking raw hostnames, private IPs, or certificate identifiers when `--redact` is enabled (`internal/redact`, `analyzer/src/pqcmap_cbom/redact.py`).
- DuckDB path/URI ingestion safety or supply-chain/workflow integrity defects.

Only scan endpoints you own or have explicit written authorization to test.
