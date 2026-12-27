# Changelog

All notable changes to PQCMap are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and PQCMap adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added
- **Go 1.27 static multi-protocol PQC scanner (`pqcmap`):** Zero-CGO cross-platform single binary (`linux/{amd64,arm64}`, `darwin/{amd64,arm64}`, `windows/amd64`) with rate-limited concurrent scanning (`--rate`, `--concurrency`, `--per-host-concurrency`, `--exclude`, `--max-targets`, `--target-timeout`), two-pass hybrid PQC probing (`--probe-pqc`), independent KEX vs. verified certificate-chain grading, `--format auto|table|json|ndjson` output modes, and CI policy gates (`--fail-on`).
- **Pure Go 1.27 QUIC / HTTP3 PQC probing:** Explicit `quic://` and `h3://` (`:443`/UDP) probing using `crypto/tls.QUICClient` with multi-packet 1,200-byte RFC 9000 §14.1 padded Initials, encrypted Initial and Handshake ACKs that lift RFC 9000 §8.1 3× anti-amplification limits for ~22 KB ML-DSA-87 chains, at most one verified RFC 9001 §5.8 Retry, and dedicated `quic_udp_fragmentation_drop` and `quic_anti_amplification_stall` verdicts (zero HTTP/3 frames transmitted; CycloneDX `1.7` maps `"quic"`, `1.6` maps `"other"`).
- **Zero-auth SSH & STARTTLS probing:** Zero-auth SSH banner/KEX/host-key discovery (`SSH-2.0-pqcmap-<version>`) alongside explicit `smtp://` (`:25`/`587`), `imap://` (`:143`), `ldap://` (`:389`), and `postgres://` / `postgresql://` (`:5432`) STARTTLS upgrades with default port auto-detection, CVE-2011-0411 pipelined trailing-byte rejection, and cumulative pre-TLS + TLS byte budgets.
- **RFC 7685 middlebox disambiguation & reverse-order verification:** Automatic padded classical ClientHello probes plus `--reverse-order-probe` and `--verify-cooldown` (default `1s`) distinguishing `middlebox_mtu_intolerance`, `pqc_codepoint_intolerance`, and `stateful_ips_rate_limit` (preserving Pass-1 classical readiness on IPS throttling).
- **Repeatable CA bundles, system-root merge & chain diagnostics:** Repeatable `--ca-bundle` (regular PEM file or directory, replacing OS roots by default) paired with `--system-roots`, plus 10 closed-enum `chain_diagnostics` failure codes.
- **Offline Python 3.12 + DuckDB CBOM analyzer (`pqcmap-cbom`):** Ingests `pqcmap.scan.v1` NDJSON, CycloneDX `1.6`/`1.7` CBOMs (`cbomkit-theia`), and YAML service inventories; runs Tier-1 SPKI/serial & Tier-2 correlation (`shadow_wire_crypto`, EKU/CA-aware multi-scan `dormant_disk_crypto` with `--min-dormant-scans` default `2` and `unverified_single_scan`), monotonic Mosca HNDL risk tiering, scan-to-scan drift diffing, schema-validated CycloneDX `1.7`/`1.6` export with `dependencies[]` preservation, Markdown/JSON reports, standalone dual SHA-256-CSP HTML dashboard, and CI policy gates.
- **CT-log-safe deterministic redaction (`pqcmap` + `pqcmap-cbom`):** Direct `--redact` on `pqcmap scan` and `pqcmap-cbom diff` (plus `export`/`report`) with byte-for-bit Go↔Python HMAC-SHA256 parity covering Subject/Issuer/SANs (including email SANs), serial numbers, certificate/SPKI/SSH host-key 32-byte digests, month-coarsened `YYYY-MM-01T00:00:00Z` dates, private PEN OIDs mapped to RFC 5612 `1.3.6.1.4.1.32473.*`, and error/banner scrubbing. Supports `--redact-key-file` and `PQCMAP_REDACT_KEY`, and enforces mutual exclusion between `--redact` and `--include-pem`.
- **Optional AST call-graph plugin (`[ast]`):** Inspects Python (`ast`), Go, JavaScript/TypeScript, Java, and C (`py-tree-sitter` prebuilt wheels, zero Rust toolchain) for pinned ciphers and legacy crypto usage.
- **Air-gapped hybrid PQC lab & documentation:** Reproducible non-root (`:8443`) Docker Compose 7-endpoint benchmark (`scripts/run-pqcmap-lab.sh`), reference configs (`lab/configs/`), plain-English tutorial (`docs/tutorial.md`), CLI reference, migration playbook, architecture & threat model docs, and executive/vendor reference templates.
- **CI/CD & supply-chain release pipeline:** 40-hex SHA-pinned GitHub Actions workflows for PR CI, non-prod release rehearsal (`release-rehearsal.yml`), tag-triggered release publishing with CycloneDX/SPDX SBOMs, SLSA build provenance & SBOM attestations (`release.yml`), CodeQL (`codeql.yml`), OpenSSF Scorecard (`scorecard.yml`), multi-OS/ABI SHA-256 wheel closures (`packaging/requirements-{build,runtime,ast,ci}.txt`), and strict YAML/shell/version drift gates (`scripts/check_release_drift.py`).

### Security
- **Per-connection wire caps & boundary hardening:** `internal/wireguard` stream and UDP packet/datagram caps (returning `wire_limit_exceeded` instead of false EOF/middlebox verdicts), dial-time IP policy and DNS-rebinding SSRF enforcement (across TCP and connected UDP), strict target/CIDR/SNI validation, bounded certificate-chain loading (`16 MiB` / `256` files), and symlink-safe (`O_NOFOLLOW`) filesystem and DuckDB ingestion guards.
- **Dual SHA-256 HTML dashboard CSP & CycloneDX format checkers:** Locked both `<style>` and `<script>` blocks in `pqcmap-cbom report --format html` with runtime SHA-256 digests (`0` `'unsafe-inline'`), and enforced closed RFC 3986 `uri`, RFC 3339 `date`/`date-time`, RFC 3987 `iri-reference`, and IDNA2008 RFC 6531/5890–5893 `idn-email` format checkers during CBOM export.
- **Fail-closed release signing & provenance:** Tag-triggered stable releases fail closed if `RELEASE_GPG_PRIVATE_KEY` or `SHA256SUMS.asc` is absent, pass GPG passphrases exclusively via stdin (`--passphrase-fd 0`), verify positive and negative tamper checks on `SHA256SUMS.asc`, and include `SHA256SUMS` in SLSA build provenance subjects.

[Unreleased]: https://github.com/NullEgress/PQCMap/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/NullEgress/PQCMap/releases/tag/v0.1.0
