<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/pqcmap-logo.png" />
    <source media="(prefers-color-scheme: light)" srcset="assets/pqcmap-logo-light.png" />
    <img alt="PQCMap logo" src="assets/pqcmap-logo-light.png" width="220" />
  </picture>
</p>

<h1 align="center">PQCMap</h1>

<p align="center">
  <strong>Discover which TLS, SSH, QUIC/HTTP3, and STARTTLS services are ready for post-quantum cryptography (PQC), which firewalls break when you turn it on, and where legacy keys are hiding.</strong>
</p>

<p align="center">
  <a href="https://nullegress.github.io/PQCMap/"><strong>Documentation Site</strong></a> ·
  <a href="docs/tutorial.md">Plain-English Tutorial</a> ·
  <a href="docs/glossary.md">Glossary</a> ·
  <a href="docs/cli-reference.md">CLI Reference</a> ·
  <a href="docs/migration-playbook.md">Migration Playbook</a>
</p>

PQCMap pairs a zero-dependency Go network scanner (`pqcmap`) with an optional offline Python + DuckDB analyzer (`pqcmap-cbom`) that correlates live network scans with filesystem/container CBOMs (`cbomkit-theia`) and source-code AST scans.

**New to PQCMap?** Start with the **[Plain-English Guide & Step-by-Step Tutorial](docs/tutorial.md)** for a jargon-free walkthrough of what problem this solves and how to run your first scan.

![PQCMap end-to-end scan, DuckDB CBOM correlation, and interactive report demo](docs/demo/pqcmap-demo.gif)

<sub>Recorded live against local Go 1.27 TLS &amp; middlebox simulators via <a href="docs/demo/pqcmap-demo.tape"><code>docs/demo/pqcmap-demo.tape</code></a> (<a href="docs/demo/demo-env.sh"><code>demo-env.sh</code></a>).</sub>

### Interactive HTML Dashboard Preview

`pqcmap-cbom report --format html` generates a single self-contained, SHA-256-CSP-hardened HTML dashboard (zero external network calls, built-in `? Help` modal with keyboard shortcuts, dark/light theme toggle, interactive filters, SVG breakdowns, wire-to-disk drift, and AST call chains):

![PQCMap standalone HTML dashboard preview](docs/demo/lab-dashboard-preview.png)

<sub>Captured directly from the live 14-endpoint air-gapped lab report (<a href="lab/telemetry/lab_dashboard.html"><code>lab/telemetry/lab_dashboard.html</code></a> — TLS 1.3 CNSA 2.0, Go 1.27 QUIC/HTTP3, zero-auth STARTTLS, non-root OpenSSH 10.6p2 PQC, MTU/DPI/IPS/QUIC-UDP middleboxes, <code>cbomkit-theia</code> + mTLS EKU correlation, baseline-to-migrated diff, and Go AST findings).</sub>

> **Disclaimer:** PQCMap is an independent open-source engineering and discovery toolkit informed by public NSA CNSA 2.0, NIST PQC, OMB M-26-15, and EO 14412 guidance. It is **not** legal advice, an official government endorsement, or an accredited compliance audit/certification. Only scan endpoints you own or have explicit authorization to test.

---

## Who Is This For?

- **Infrastructure & Platform Engineers** rolling out hybrid TLS 1.3 (`X25519MLKEM768` / `SecP384r1MLKEM1024`) or OpenSSH PQC key exchange (`mlkem768x25519-sha256`) who want to know which firewalls, load balancers, or middleboxes will drop larger post-quantum handshakes *before* enabling them in production.
- **Security, DevSecOps & AppSec Engineers** who need a single inventory showing what cryptography is actually negotiated on the wire vs. what is sitting unused on disk or pinned in source code—plus CI gates to catch regressions.
- **Architects & Technical Leads** prioritizing which internet-facing or long-retention systems to migrate first based on Harvest-Now-Decrypt-Later (HNDL) risk and tracking progress across releases.

---

## How to Use & Common Use Cases

### 1. Check a Single Endpoint's PQC Status (30 Seconds)

Point `pqcmap` at any authorized TLS, SSH, QUIC/HTTP3, or STARTTLS service to see its negotiated version, cipher, hybrid PQC key exchange, certificate chain algorithms, and middlebox behavior:

```bash
pqcmap scan --probe-pqc \
  tls://api.internal.example:443 \
  ssh://bastion.internal.example:22 \
  quic://edge.internal.example:443 \
  smtp://mail.internal.example:587
```

- **Built-in help menu & guided wizard:** Run `pqcmap help` (or `pqcmap help scan|schemes|grades|examples`) for grouped flags and scheme tables, or launch `pqcmap wizard` in an interactive terminal to build and run a scan step by step.
- **Broad zero-auth protocol coverage:** Probes TLS (`tls://`), OpenSSH (`ssh://`), pure Go 1.27 QUIC/HTTP3 (`quic://`, `h3://`), and plaintext-to-TLS STARTTLS upgrades (`smtp://`, `imap://`, `ldap://`, `postgres://` / `postgresql://`).
- **Clean terminal output by default:** Interactive terminals get a readable summary table automatically (`--format auto`); pass `--format json` for pretty-printed JSON, or pipe / pass `-o scan.jsonl` for streaming NDJSON.
- **Zero logins attempted:** `pqcmap` captures SSH KEX/host-key offers and upgrades STARTTLS without sending any usernames, passwords, keys, or auth packets (preventing lockout alerts).
- **Independent KEX vs. Certificate grading:** Distinguishes endpoints that negotiate hybrid PQC key exchange while still using classical RSA/ECDSA certificates (`PARTIAL_KEX_ONLY`) from full end-to-end PQC (`CNSA_2_0_READY` / `HYBRID_NIST_FULL`).

### 2. Catch Firewall & Middlebox Breakage Before Rollout

Post-quantum `ClientHello` packets exceed the standard 1,500-byte Ethernet MTU. When `--probe-pqc` sees a timeout or reset, `pqcmap` automatically sends a classical RFC 7685 padded `ClientHello` of matching size—and follows up with reverse-order verification (`--reverse-order-probe`, `--verify-cooldown`)—to tell you *why* it failed:

- `middlebox_mtu_intolerance` — a firewall, VPN, or router is genuinely dropping >1,500 B / fragmented packets.
- `pqc_codepoint_intolerance` — a DPI/IPS box allows large classical packets but resets PQC key-share group IDs.
- `stateful_ips_rate_limit` — a stateful IPS throttled the back-to-back probes rather than blocking packet size (Pass-1 classical readiness is preserved).
- `quic_udp_fragmentation_drop` / `quic_anti_amplification_stall` — UDP multi-datagram Initial drops or RFC 9000 anti-amplification stalls during QUIC/HTTP3 PQC handshakes.

### 3. Audit an Internal Fleet Safely (Rate-Limited Discovery)

```bash
pqcmap scan --probe-pqc \
  --rate 10 --concurrency 8 --per-host-concurrency 1 \
  --exclude 198.51.100.0/24 \
  --ca-bundle /path/to/internal-ca.pem --system-roots \
  --redact -f targets.txt \
  -o scan.jsonl
```

- **Custom + system trust roots:** Repeat `--ca-bundle` (PEM file or directory) to verify private PKI chains; add `--system-roots` to keep OS public roots trusted alongside it, and review structured `chain_diagnostics` codes on any verification failure.
- **CT-log-safe redaction straight from the scanner:** Pass `--redact` directly on `pqcmap scan` (as well as `pqcmap-cbom diff`, `export`, and `report`) to pseudonymize hostnames, IPs, certificate subjects/SANs/serials/digests, dates, and private OIDs with byte-for-bit Go↔Python HMAC-SHA256 parity.

### 4. Correlate Wire Scans with Disk CBOMs, Source Code & HTML Dashboards

Combine live `pqcmap` NDJSON with `cbomkit-theia` CycloneDX CBOMs, service metadata, and optional AST source scanning into a local DuckDB database:

```bash
pqcmap-cbom --db pqcmap.duckdb ingest-wire scan.jsonl
pqcmap-cbom --db pqcmap.duckdb ingest-cbom theia.cbom.json --import-id edge-theia
pqcmap-cbom --db pqcmap.duckdb load-inventory lab/inventory.yaml
pqcmap-cbom --db pqcmap.duckdb ast-scan ./my-service --service edge-api
pqcmap-cbom --db pqcmap.duckdb correlate --crqc-horizon-year 2030
pqcmap-cbom --db pqcmap.duckdb export --spec-version 1.7 -o unified.cdx-1.7.cbom.json
pqcmap-cbom --db pqcmap.duckdb report --format html --redact -o dashboard.html
```

### 5. Gate Regressions & NIST 2027 Cutoffs in CI/CD

```bash
pqcmap scan --probe-pqc --as-of 2028-01-01 --fail-on NIST_DISALLOWED -f prod.txt
pqcmap-cbom --db pqcmap.duckdb gate --base-scan-id baseline --fail-on REGRESSION
pqcmap-cbom --db pqcmap.duckdb gate --fail-on CRITICAL
pqcmap-cbom --db pqcmap.duckdb gate --as-of 2028-01-01 --fail-on NIST_DISALLOWED
```

- **NIST Dec 31, 2027 Alignment (`CLASSICAL_DEPRECATED`):** Standalone `<384`-bit ECC (`P-256`, `Ed25519`, `X25519`, `curve25519-sha256`, `ssh-ed25519`) grades `CLASSICAL_DEPRECATED` (deprecated now, disallowed after `2027-12-31`), while approved PQ/T hybrids (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, RFC 10042 `mlkem768x25519-sha256`) stay `acceptable_hybrid` past 2027 under **SP 800-56C** and **SP 800-135**. Use `--as-of YYYY-MM-DD` for what-if cutoff testing and optional offline `--nist-policy <path.json>` for custom org timelines.

Exit codes: `0` = passed, `2` = policy violation, `1` = operational/input error.

---

## Installation

### Quick Install Matrix (`v0.2.0`)

| Component | Recommended Package Manager | Air-Gap / Direct Alternative |
| :--- | :--- | :--- |
| **`pqcmap`** (Go 1.27 static binary) | `brew install NullEgress/tap-pqcmap/pqcmap` | `go install github.com/NullEgress/PQCMap/cmd/pqcmap@v0.2.0` or static archive from [GitHub Releases](https://github.com/NullEgress/PQCMap/releases) |
| **`pqcmap-cbom`** (Python 3.12 + DuckDB + AST) | `pipx install "pqcmap-cbom[ast]"` *(or `pipx install pqcmap-cbom`)* | Offline wheelhouse (`pip download` + `--no-index --find-links`) |

### Prebuilt Static Binaries & Verification

Download the prebuilt static `pqcmap` release archives (with `SHA256SUMS`, `SHA256SUMS.asc`, `pqcmap.rb`, CycloneDX/SPDX SBOMs, GitHub SLSA Build Provenance, and PyPI PEP 740 attestations) from the [GitHub Releases](https://github.com/NullEgress/PQCMap/releases) page:

| Platform | Release Archive |
| :--- | :--- |
| Linux (`x86_64` / `arm64`) | `pqcmap-0.2.0-linux-amd64.tar.gz` / `pqcmap-0.2.0-linux-arm64.tar.gz` |
| macOS (`Intel` / `Apple Silicon`) | `pqcmap-0.2.0-darwin-amd64.tar.gz` / `pqcmap-0.2.0-darwin-arm64.tar.gz` |
| Windows (`x86_64`) | `pqcmap-0.2.0-windows-amd64.zip` |

```bash
# Homebrew (macOS / Linux)
brew install NullEgress/tap-pqcmap/pqcmap
pqcmap version

# Or direct archive install (Linux amd64) with checksum + SLSA verification
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify pqcmap-0.2.0-linux-amd64.tar.gz --repo NullEgress/PQCMap
tar -xzf pqcmap-0.2.0-linux-amd64.tar.gz
sudo install -m 0755 pqcmap /usr/local/bin/pqcmap
pqcmap version && pqcmap help
```

For the optional offline DuckDB CBOM analyzer & dashboard generator (Python 3.12+):

```bash
pipx install "pqcmap-cbom[ast]"  # Core CBOM engine + optional multi-language Tree-sitter AST (no Rust needed)
pipx install pqcmap-cbom         # Core CBOM engine only (DuckDB, CycloneDX 1.6/1.7, HTML/MD reports)
```

<details>
<summary><strong>Build from source (Go 1.27 &amp; Python 3.12)</strong></summary>

Requires **Go 1.27+** (for native `crypto/mlkem`, `crypto/mldsa`, and TLS 1.3 ML-KEM/ML-DSA support) and **Python 3.12+**.

```bash
# Build static zero-CGO cross-platform binaries into dist/
make build-all
./dist/pqcmap-linux-amd64 version

# Set up local Python analyzer virtualenv (editable dev install)
python3.12 -m venv .venv
.venv/bin/pip install -e './analyzer[ast,dev]'

# Or install reproducibly from hash-locked wheel closures (add requirements-ci.txt for pytest/ruff)
.venv/bin/pip install --no-cache-dir --require-hashes --only-binary=:all: \
  -r packaging/requirements-build.txt \
  -r packaging/requirements-runtime.txt \
  -r packaging/requirements-ast.txt
.venv/bin/pip install --no-cache-dir --no-deps --no-build-isolation -e ./analyzer

# Run test and lint suites (Makefile defaults GOTOOLCHAIN ?= local; pass GOTOOLCHAIN=auto if needed)
make test-go       # Go 1.27 race-detector suite across all packages
make test-py       # Python 3.12 pytest suite (-W error::DeprecationWarning; CycloneDX 1.6/1.7, XSS & symlink checks)
make lint          # 3-OS go vet (linux/amd64, windows/amd64, darwin/arm64) + go mod tidy -diff + ruff + shellcheck --norc + check_release_drift.py

# Run the offline 10-stage release rehearsal (remote Docker host or local Docker)
PQCMAP_NAS_HOST=user@lab-host.example make rehearsal-nas
./scripts/nas-pqcmap-rehearsal.sh --local
```

</details>

---

## Components Overview

| Component | Stack | Purpose |
| :--- | :--- | :--- |
| **`pqcmap`** | Go 1.27 (`CGO_ENABLED=0`) | Single static cross-platform TLS, SSH, QUIC/HTTP3 (`quic://`, `h3://`), and zero-auth STARTTLS (`smtp://`, `imap://`, `ldap://`, `postgres://`) scanner with two-pass hybrid PQC probing, reverse-order RFC 7685 middlebox verification, repeatable `--ca-bundle` + `--system-roots` chain diagnostics, CT-log-safe `--redact`, and independent KEX vs. cert-chain grading (`pqcmap.scan.v1` NDJSON). |
| **`pqcmap-cbom`** | Python 3.12 + DuckDB | Offline analyzer correlating wire scans with CycloneDX 1.6/1.7 CBOMs (`cbomkit-theia`), filtering non-server/CA certs with multi-scan dormancy gating, scoring HNDL risk, diffing scans (with `--redact`), exporting unified CycloneDX CBOMs, and rendering standalone dual-SHA-256-CSP HTML dashboards. |
| **`ast_plugin`** | stdlib `ast` + optional `py-tree-sitter` | Traces entrypoints to pinned TLS cipher lists and legacy crypto calls across Python, Go, JS/TS, Java, and C without requiring a Rust toolchain. |
| **Air-Gapped Lab** | Docker Compose (`internal: true`) + Go 1.27 + OpenSSL 3.5.10 + OpenSSH 10.6p2 | Reproducible 14-endpoint testbed with TLS 1.3, QUIC/HTTP3, zero-auth STARTTLS, non-root OpenSSH (`:2222`), MTU/DPI/IPS/QUIC-UDP middlebox simulators, pre-to-post migration diff, live `cbomkit-theia` + mTLS EKU exclusion, 20-iteration latency telemetry, and reference configs for Nginx, HAProxy, Caddy, GitLab, OpenSSH, and a test ML-DSA-87 CA. |

---

## Reproducible Air-Gapped Lab & Measured Telemetry

Run the self-contained 14-endpoint Docker lab locally (or on an optional remote Docker host over SSH) to observe real PQC handshakes, middlebox failures, baseline-to-migrated diffs, and `cbomkit-theia` correlation:

```bash
./scripts/run-pqcmap-lab.sh telemetry                                          # Runs on local Docker by default
PQCMAP_REMOTE_HOST=user@lab-host.example ./scripts/run-pqcmap-lab.sh telemetry # Optional remote Docker host via SSH
```

### Measured Lab Snapshot (20 Iterations per Endpoint — 280/280 Deterministic Samples)

| Endpoint | Readiness | Negotiated KEX / Auth (or Middlebox Verdict) | p50 Pass 1 → Pass 2 | ClientHello / Cert DER | HNDL | Correlation |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `tls://pqc-cnsa2-proxy:8443` | `CNSA_2_0_READY` | `SecP384r1MLKEM1024` + `ML-DSA-87` + `AES-256` | `4 ms → 3 ms` | `1,539 B` / `15,185 B` wire (`22,697 B`, 3 graded) | `LOW (13)` | `matched` |
| `quic://quic-pqc-proxy:8443` | `HYBRID_NIST_FULL` | `SecP384r1MLKEM1024` + `ML-DSA-87` (ALPN `h3`) | `3 ms → 3 ms` | `1,923 B` (`2,400 B` / 2 UDP) / `15,185 B` wire (`22,697 B`, 3 graded) | `LOW (25)` | `matched` |
| `tls://hybrid-partial-proxy:8443` | `PARTIAL_KEX_ONLY` | `X25519MLKEM768` + `RSA-2048` (`aes256_gcm_supported: true`) | `2 ms → 2 ms` | `1,544 B` / `1,817 B` (2 certs) | `MEDIUM (58)` | `matched` |
| `smtp://starttls-smtp:587` | `PARTIAL_KEX_ONLY` | `X25519MLKEM768` + `RSA-2048` (zero-auth STARTTLS) | `3 ms → 3 ms` | `1,519 B` / `1,817 B` (2 certs) | `MEDIUM (45)` | `matched` |
| `imap://starttls-imap:143` | `PARTIAL_KEX_ONLY` | `X25519MLKEM768` + `RSA-2048` (zero-auth STARTTLS) | `5 ms → 5 ms` | `1,519 B` / `1,817 B` (2 certs) | `MEDIUM (42)` | `matched` |
| `postgres://starttls-postgres:5432` | `PARTIAL_KEX_ONLY` | `X25519MLKEM768` + `RSA-2048` (zero-auth `SSLRequest`) | `5 ms → 5 ms` | `1,523 B` / `1,817 B` (2 certs) | `MEDIUM (42)` | `matched` |
| `ldap://starttls-ldap:389` | `NONE` | `X25519` + `RSA-2048` (zero-auth `StartTLS`) | `5 ms → 5 ms` | `1,519 B` / `1,817 B` (2 certs) | `CRITICAL (90)` | `matched` |
| `tls://legacy-tls-server:8443` | `NONE` | `X25519` + `RSA-2048` (TLS 1.2) | `2 ms → 2 ms` | `1,541 B` / `1,817 B` (2 certs) | `CRITICAL (93)` | `matched` |
| `tls://middlebox-ips-sim:8443` | `NONE` | `stateful_ips_rate_limit` (rev-order ctrl: `server_hello`) | `3 ms → 0 ms` | `1,541 B` (ctrl `1,600 B`) / `1,817 B` (2 certs) | `CRITICAL (93)` | `matched` |
| `tls://middlebox-mtu-sim:8443` | `BLOCKED_MIDDLEBOX` | `middlebox_mtu_intolerance` (rev-order ctrl: `timeout`) | `4 ms → 1,000 ms` | `1,541 B` (ctrl `1,600 B`) / `22,697 B` (3 certs) | `CRITICAL (93)` | `matched` |
| `tls://middlebox-dpi-sim:8443` | `BLOCKED_MIDDLEBOX` | `pqc_codepoint_intolerance` (ctrl: `tls_alert`) | `3 ms → 0 ms` | `1,541 B` (ctrl `1,600 B`) / `22,697 B` (3 certs) | `CRITICAL (93)` | `matched` |
| `h3://h3-udp-mb-sim:8443` | `BLOCKED_MIDDLEBOX` | `quic_udp_fragmentation_drop` (ctrl: `timeout`) | `5 ms → 2,000 ms` | `1,517 B` (`2,400 B` / 2 UDP) / `22,697 B` (3 certs) | `CRITICAL (93)` | `matched` |
| `ssh://openssh-pqc:2222` | `PARTIAL_KEX_ONLY` | `mlkem768x25519-sha256` + `ssh-ed25519` | `19 ms → 13 ms` | zero auth sent | `MEDIUM (56)` | `shadow_wire_crypto` |
| `ssh://openssh-legacy:2222` | `NONE` | `curve25519-sha256` + `ssh-ed25519` | `20 ms → 0 ms` | zero auth sent | `HIGH (70)` | `shadow_wire_crypto` |

<sub><strong>Summary:</strong> 0 Pass-1 errors and 20/20 deterministic verdicts across all 14 endpoints (`nist_deprecated=8`, `nist_disallowed=0` at `2027-01-01`); <code>ML-DSA-87</code> 2-cert wire chain (<code>15,185 B</code>) is <strong>8.4×</strong> larger than <code>RSA-2048</code> (<code>1,817 B</code>) and <strong>12.5×</strong> when including the verified root (<code>22,697 B</code>). Pre-to-post migration diff (<code>lab-baseline-v1</code> → <code>lab-migrated-v1</code> via <code>lab/docker-compose.baseline.yml</code>): <strong>+3 KEX upgrades</strong>, <strong>0 regressions</strong> (<code>pqcmap-cbom gate --fail-on REGRESSION</code> exits <code>0</code>). Correlation: <code>matched_tier1=63</code>, <code>shadow_wire_crypto=2</code>, <code>dormant_disk_crypto=2</code> (2-scan confirmed), <code>excluded_non_server=4</code> (2 CA + 2 mTLS <code>clientAuth</code> EKU); <code>14</code> AST findings; unified CycloneDX 1.6/1.7 CBOMs (<code>117</code> components, <code>81</code> dependency edges). Committed JSONL bridge IPs are deterministically sanitized to RFC 5737 <code>192.0.2.x</code>.</sub>

---

## Documentation & Reference Templates

- **Getting Started Tutorial (Plain English):** [docs/tutorial.md](docs/tutorial.md)
- **Glossary & Classification Guide:** [docs/glossary.md](docs/glossary.md)
- **CLI Reference:** [docs/cli-reference.md](docs/cli-reference.md)
- **Migration Playbook (Engineering Guide):** [docs/migration-playbook.md](docs/migration-playbook.md)
- **Executive Brief Template:** [docs/executive-brief.md](docs/executive-brief.md)
- **Sample Vendor PQC Evaluation Template:** [docs/vendor-procurement-rubric.md](docs/vendor-procurement-rubric.md) · [docs/vendor-procurement-rubric.csv](docs/vendor-procurement-rubric.csv)
- **Architecture & Wire Specs:** [docs/architecture.md](docs/architecture.md)
- **Security & Threat Model:** [docs/security-threat-model.md](docs/security-threat-model.md)
- **Security Policy:** [SECURITY.md](SECURITY.md)
- **Changelog:** [CHANGELOG.md](CHANGELOG.md)
- **CI/CD & Release Pipelines:** `.github/workflows/ci.yml`, `.github/workflows/release-rehearsal.yml`, `.github/workflows/release.yml`, `.github/workflows/pages.yml`, `.github/workflows/codeql.yml`, `.github/workflows/scorecard.yml`
- **Lab Telemetry Artifacts:** `lab/telemetry/lab_report.md`, `lab/telemetry/lab_report.json`, `lab/telemetry/latency_mtu_summary.json`, `lab/telemetry/correlation_summary.json`, `lab/telemetry/lab_diff.json`, `lab/telemetry/lab_baseline.jsonl`, `lab/telemetry/lab_migrated.jsonl`, `lab/telemetry/lab_dashboard.html`, `lab/telemetry/unified_lab.cdx-1.7.cbom.json`, `lab/telemetry/unified_lab.cdx-1.6.cbom.json`, `lab/telemetry/theia_lab.cbom.json`, `lab/telemetry/lab_mtls.cdx.json`
- **Reference Configs:** [init-mldsa-ca.sh](lab/configs/mldsa-ca/init-mldsa-ca.sh), [nginx-pqc.conf](lab/configs/reverse-proxy/nginx-pqc.conf), [haproxy-pqc.cfg](lab/configs/reverse-proxy/haproxy-pqc.cfg), [Caddyfile.pqc](lab/configs/reverse-proxy/Caddyfile.pqc), [gitlab-pqc.rb.snippet](lab/configs/gitlab/gitlab-pqc.rb.snippet), [10-pqc-hybrid.conf](lab/configs/openssh/10-pqc-hybrid.conf)

## License

Copyright 2026 Quashawn Ashley. Licensed under the Apache License 2.0 — see [LICENSE](LICENSE).
