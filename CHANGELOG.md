# Changelog

All notable changes to PQCMap are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and PQCMap adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-25

### Added
- **Go 1.27 static TLS/SSH PQC scanner (`pqcmap`):** Zero-CGO cross-platform single binary (`linux/{amd64,arm64}`, `darwin/{amd64,arm64}`, `windows/amd64`) with rate-limited concurrent scanning (`--rate`, `--concurrency`, `--per-host-concurrency`, `--exclude`, `--max-targets`), two-pass hybrid PQC probing (`--probe-pqc`), RFC 7685 padded ClientHello middlebox MTU vs. DPI disambiguation, zero-auth SSH probing (`SSH-2.0-pqcmap-<version>`), independent KEX vs. verified certificate-chain grading, `--format auto|table|json|ndjson` output modes, and CI policy gates (`--fail-on`).
- **Offline Python 3.12 + DuckDB CBOM analyzer (`pqcmap-cbom`):** Ingests `pqcmap.scan.v1` NDJSON, CycloneDX `1.6`/`1.7` CBOMs (`cbomkit-theia`), and YAML service inventories; runs Tier-1 SPKI/serial & Tier-2 correlation (`shadow_wire_crypto`, `dormant_disk_crypto`), monotonic Mosca HNDL risk tiering, scan-to-scan drift diffing, deterministic HMAC `--redact`, schema-validated CycloneDX `1.7`/`1.6` export with `dependencies[]` preservation, Markdown/JSON reports, standalone SHA-256-CSP HTML dashboard, and CI policy gates.
- **Optional AST call-graph plugin (`[ast]`):** Inspects Python (`ast`), Go, JavaScript/TypeScript, Java, and C (`py-tree-sitter` prebuilt wheels, zero Rust toolchain) for pinned ciphers and legacy crypto usage.
- **Air-gapped hybrid PQC lab & documentation:** Reproducible non-root (`:8443`) Docker Compose 7-endpoint benchmark (`scripts/run-pqcmap-lab.sh`), reference configs (`lab/configs/`), plain-English tutorial (`docs/tutorial.md`), CLI reference, migration playbook, architecture & threat model docs, and executive/vendor reference templates.
- **CI/CD & supply-chain release pipeline:** SHA-pinned GitHub Actions workflows for PR CI, non-prod release rehearsal (`release-rehearsal.yml`), tag-triggered release publishing with CycloneDX/SPDX SBOMs, SLSA build provenance & SBOM attestations (`release.yml`), CodeQL (`codeql.yml`), and OpenSSF Scorecard (`scorecard.yml`).

[Unreleased]: https://github.com/shade/pqcmap/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/shade/pqcmap/releases/tag/v0.1.0
