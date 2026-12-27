# Changelog

All notable changes to PQCMap are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and PQCMap adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-26

### Added
- **Protocol STARTTLS, QUIC/HTTP3, custom CA bundles & deterministic redaction (P1):** Explicit URI schemes (`smtp://`, `imap://`, `ldap://`, `postgres://` / `postgresql://`, `quic://`, `h3://`) with default port auto-detection (`25`/`587`, `143`, `389`, `5432`), repeatable custom PEM CA bundle trust loading (`--ca-bundle` plus `--system-roots`), per-target wall-clock budgets (`--target-timeout`), reverse-order RFC 7685 middlebox verification (`--reverse-order-probe` / `--verify-cooldown`), deterministic keyed HMAC-SHA256 pseudonymization (`--redact` / `--redact-key` / `--redact-key-file` / `PQCMAP_REDACT_KEY`), and `pqcmap-cbom` multi-scan dormancy gating (`--min-dormant-scans`, default `2`) plus `diff --redact`.
- **Hash-locked Python packaging & YAML-AST zero-drift gate (`SEC-08`, `SEC-09`, `SEC-10`):** Multi-OS/ABI SHA-256 wheel closures (`packaging/requirements-{build,runtime,ast,ci}.txt`) enforced across CI, rehearsal, and release pipelines (`--require-hashes --only-binary=:all:` and `python -m build --no-isolation`), plus strict PyYAML `_NoAliasSafeLoader` workflow, lockfile zero-split, and org/version drift checks (`scripts/check_release_drift.py`).

### Security
- **Scanner & CBOM boundary hardening (P0):** Dial-time IP policy and DNS-rebinding SSRF enforcement, strict target/CIDR/SNI validation, bounded wire/stream/certificate-chain readers, symlink-safe (`O_NOFOLLOW`) filesystem and DuckDB ingestion guards, and strict CycloneDX/HTML CSP output sanitization.
- **Fail-closed release signing & provenance (`SEC-08`):** Tag-triggered stable releases fail closed if `RELEASE_GPG_PRIVATE_KEY` or `SHA256SUMS.asc` is absent, pass GPG passphrases exclusively via stdin (`--passphrase-fd 0`), verify positive and negative tamper checks on `SHA256SUMS.asc`, and include `SHA256SUMS` in SLSA build provenance subjects.

## [0.1.0] - 2026-12-25

### Added
- **Go 1.27 static TLS/SSH PQC scanner (`pqcmap`):** Zero-CGO cross-platform single binary (`linux/{amd64,arm64}`, `darwin/{amd64,arm64}`, `windows/amd64`) with rate-limited concurrent scanning (`--rate`, `--concurrency`, `--per-host-concurrency`, `--exclude`, `--max-targets`), two-pass hybrid PQC probing (`--probe-pqc`), RFC 7685 padded ClientHello middlebox MTU vs. DPI disambiguation, zero-auth SSH probing (`SSH-2.0-pqcmap-<version>`), independent KEX vs. verified certificate-chain grading, `--format auto|table|json|ndjson` output modes, and CI policy gates (`--fail-on`).
- **Offline Python 3.12 + DuckDB CBOM analyzer (`pqcmap-cbom`):** Ingests `pqcmap.scan.v1` NDJSON, CycloneDX `1.6`/`1.7` CBOMs (`cbomkit-theia`), and YAML service inventories; runs Tier-1 SPKI/serial & Tier-2 correlation (`shadow_wire_crypto`, `dormant_disk_crypto`), monotonic Mosca HNDL risk tiering, scan-to-scan drift diffing, deterministic HMAC `--redact`, schema-validated CycloneDX `1.7`/`1.6` export with `dependencies[]` preservation, Markdown/JSON reports, standalone SHA-256-CSP HTML dashboard, and CI policy gates.
- **Optional AST call-graph plugin (`[ast]`):** Inspects Python (`ast`), Go, JavaScript/TypeScript, Java, and C (`py-tree-sitter` prebuilt wheels, zero Rust toolchain) for pinned ciphers and legacy crypto usage.
- **Air-gapped hybrid PQC lab & documentation:** Reproducible non-root (`:8443`) Docker Compose 7-endpoint benchmark (`scripts/run-pqcmap-lab.sh`), reference configs (`lab/configs/`), plain-English tutorial (`docs/tutorial.md`), CLI reference, migration playbook, architecture & threat model docs, and executive/vendor reference templates.
- **CI/CD & supply-chain release pipeline:** SHA-pinned GitHub Actions workflows for PR CI, non-prod release rehearsal (`release-rehearsal.yml`), tag-triggered release publishing with CycloneDX/SPDX SBOMs, SLSA build provenance & SBOM attestations (`release.yml`), CodeQL (`codeql.yml`), and OpenSSF Scorecard (`scorecard.yml`).

[Unreleased]: https://github.com/NullEgress/PQCMap/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/NullEgress/PQCMap/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/NullEgress/PQCMap/releases/tag/v0.1.0
