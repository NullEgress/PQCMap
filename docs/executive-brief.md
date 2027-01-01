# Executive Brief Template: CNSA 2.0 Readiness & PQC Transition Playbook

**Date:** January 1, 2027  
**Audience:** Engineering Leadership, Security Teams, Program Owners  
**Reference Guidance:** NSA Advisory PP-26-4956 (Dec 2, 2026) · CNSA 2.0 · NIST Cryptographic Algorithm Transition Timelines (SP 800-56C / SP 800-135 / RFC 10042) · EO 14412 (Jun 22, 2026) · OMB M-26-15 (Jun 24, 2026)

> **Informational Reference Template:** This brief is an independent engineering planning template informed by public NSA CNSA 2.0, NIST, and OMB guidance. It is **not** legal advice, official government endorsement, or an accredited third-party compliance audit or certification. Adapt targets, timelines, and criteria with your security, legal, and acquisition teams.

---

## 1. Strategic Urgency & Public Regulatory Milestones

Post-quantum cryptography is moving from research into operational planning. Adversaries capturing encrypted traffic today can store it until a cryptographically relevant quantum computer (CRQC) arrives (*Harvest-Now, Decrypt-Later*, or HNDL).

| Public Milestone | Scope | Published Target |
| :--- | :--- | :--- |
| **Jan 1, 2027** | New National Security System (NSS) acquisitions | CNSA 2.0 preference (`ML-KEM-1024`, `ML-DSA-87`, `AES-256`, `SHA-384/512`, `LMS`/`XMSS`) |
| **Dec 31, 2027** | NIST Cryptographic Algorithm Transition Timelines | Standalone `<384`-bit ECC (`P-256`, `Ed25519`, `X25519`) transitions from `deprecated` to `disallowed` (approved SP 800-56C / SP 800-135 / RFC 10042 PQ/T hybrids remain `acceptable_hybrid`) |
| **2030 (CNSA 2.0)** | Existing NSS software/firmware signing & networking | Transition to quantum-resistant signing and networking equipment |
| **Dec 31, 2030** | Federal Civilian (OMB M-26-15) | Migrate prioritized High-Impact Systems / HVAs to post-quantum **key establishment** |
| **Dec 31, 2031** | Federal Civilian (OMB M-26-15) | Migrate digital **signatures and authentication** frameworks |

**Primary Hidden Risk — Hardware & Firmware Lock-In:** Software TLS upgrades can roll out in weeks, but hardware appliances, TPMs, and firmware roots of trust deployed in 2027 often remain in service past 2035. Buying immutable classical-only roots of trust today can create expensive rip-and-replace debt ahead of 2030 signing timelines.

---

## 2. Empirical Evidence from the PQCMap Air-Gapped Lab

To ground rollout planning in measured data rather than assumptions, PQCMap executed a 20-iteration air-gapped benchmark across 14 representative topologies (`280/280` samples, `0` Pass-1 errors, `20/20` deterministic verdicts on every endpoint) using Go 1.27, OpenSSL 3.5.10, OpenSSH 10.6p2, and live `cbomkit-theia` + mTLS client-auth CBOM correlation:

| Endpoint Topology | Readiness Grade | Negotiated KEX / Auth (or Middlebox Verdict) | p50 Pass 1 → Pass 2 | ClientHello / Cert Wire | Finding |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `tls://pqc-cnsa2-proxy:8443` (OpenSSL 3.5.10) | `CNSA_2_0_READY` | `SecP384r1MLKEM1024` + `ML-DSA-87` + `AES-256-GCM-SHA384` | `4 ms → 3 ms` | `1,539 B` / `15,185 B` wire (`22,697 B`, 3 graded) | **LOW (13)** — full CNSA 2.0 achieved with negligible LAN overhead |
| `quic://quic-pqc-proxy:8443` (Go 1.27 `tls.QUICServer`, ALPN `h3`) | `HYBRID_NIST_FULL` | `SecP384r1MLKEM1024` + `ML-DSA-87` | `3 ms → 3 ms` | `1,923 B` (`2,400 B` / 2 UDP) / `15,185 B` wire (`22,697 B`, 3 graded) | **LOW (25)** — full hybrid QUIC handshake across 2 Initial UDP datagrams |
| `tls://hybrid-partial-proxy:8443` | `PARTIAL_KEX_ONLY` | `X25519MLKEM768` + `RSA-2048` (`aes256_gcm_supported: true`) | `2 ms → 2 ms` | `1,544 B` / `1,817 B` (2 certs) | **MEDIUM (58)** — mitigates passive HNDL (`acceptable_hybrid`); cert auth still classical |
| `smtp://starttls-smtp:587` (zero-auth STARTTLS) | `PARTIAL_KEX_ONLY` | `X25519MLKEM768` + `RSA-2048` | `3 ms → 3 ms` | `1,519 B` / `1,817 B` (2 certs) | **MEDIUM (45)** — mail relay upgraded from classical baseline (`NONE` → `PARTIAL_KEX_ONLY`) |
| `imap://starttls-imap:143` (zero-auth STARTTLS) | `PARTIAL_KEX_ONLY` | `X25519MLKEM768` + `RSA-2048` | `5 ms → 5 ms` | `1,519 B` / `1,817 B` (2 certs) | **MEDIUM (42)** — hybrid KEX active; classical RSA-2048 chain |
| `postgres://starttls-postgres:5432` (zero-auth `SSLRequest`) | `PARTIAL_KEX_ONLY` | `X25519MLKEM768` + `RSA-2048` | `5 ms → 5 ms` | `1,523 B` / `1,817 B` (2 certs) | **MEDIUM (42)** — hybrid KEX active; classical RSA-2048 chain |
| `ldap://starttls-ldap:389` (zero-auth `StartTLS`) | `NONE` | `X25519` (`CLASSICAL_DEPRECATED`) + `RSA-2048` | `5 ms → 5 ms` | `1,519 B` / `1,817 B` (2 certs) | **CRITICAL (90)** — classical directory service priority (NIST 2027 deprecated) |
| `tls://legacy-tls-server:8443` (TLS 1.2) | `NONE` | `X25519` (`CLASSICAL_DEPRECATED`) + `RSA-2048` | `2 ms → 2 ms` | `1,541 B` / `1,817 B` (2 certs) | **CRITICAL (93)** — HNDL priority on internet/NSS exposure (NIST 2027 deprecated) |
| `tls://middlebox-ips-sim:8443` | `NONE` | `stateful_ips_rate_limit` (rev-order ctrl: `server_hello`) | `3 ms → 0 ms` | `1,541 B` (ctrl `1,600 B`) / `1,817 B` (2 certs) | **CRITICAL (93)** — IPS throttling separated from MTU blockage; Pass-1 preserved |
| `tls://middlebox-mtu-sim:8443` | `BLOCKED_MIDDLEBOX` | `middlebox_mtu_intolerance` (rev-order ctrl: `timeout`) | `4 ms → 1,000 ms` (timeout) | `1,541 B` (ctrl `1,600 B`) / `22,697 B` (3 certs) | **CRITICAL (93)** — firewall blackholes oversized ClientHello (>1,200 B) |
| `tls://middlebox-dpi-sim:8443` | `BLOCKED_MIDDLEBOX` | `pqc_codepoint_intolerance` (ctrl: `tls_alert`) | `3 ms → 0 ms` (RST) | `1,541 B` (ctrl `1,600 B`) / `22,697 B` (3 certs) | **CRITICAL (93)** — DPI resets PQC group IDs while permitting padded classical |
| `h3://h3-udp-mb-sim:8443` | `BLOCKED_MIDDLEBOX` | `quic_udp_fragmentation_drop` (ctrl: `timeout`) | `5 ms → 2,000 ms` (timeout) | `1,517 B` (`2,400 B` / 2 UDP) / `22,697 B` (3 certs) | **CRITICAL (93)** — UDP firewall drops multi-datagram QUIC Initials |
| `ssh://openssh-pqc:2222` (non-root OpenSSH 10.6p2) | `PARTIAL_KEX_ONLY` | `mlkem768x25519-sha256` (`acceptable_hybrid`) + `ssh-ed25519` (`CLASSICAL_DEPRECATED`) | `19 ms → 13 ms` | SSH packet (zero auth sent) | **MEDIUM (56)** — RFC 10042 hybrid KEX stays acceptable past 2027; `ssh-ed25519` host key flagged for NIST 2027 transition |
| `ssh://openssh-legacy:2222` (non-root OpenSSH) | `NONE` | `curve25519-sha256` + `ssh-ed25519` (`CLASSICAL_DEPRECATED`) | `20 ms → 0 ms` | SSH packet (zero auth sent) | **HIGH (70)** — HNDL + NIST 2027 upgrade candidate |

**Key Operational Takeaways:**
1. **Latency is not the blocker—middleboxes are:** Hybrid `ML-KEM` and full CNSA 2.0 `ML-DSA-87` add negligible LAN handshake latency (`4 → 3 ms` median for TLS; `3 → 3 ms` for QUIC/HTTP3). However, **both** oversized ClientHellos (`1,539–1,544 B` on TLS vs. `1,500 B` Ethernet MTU; `2,400 B` across `2` QUIC Initial UDP datagrams) and the `ML-DSA-87` certificate chain (`15,185 B` DER across the 2 certs sent on the wire: `7,629 + 7,556 B`—**8.4×** larger than the 2-cert `1,817 B` `RSA-2048` chain of `984 + 833 B`; `22,697 B` / **12.5×** when including the `7,512 B` verified root CA) make pre-rollout MTU/DPI/IPS/QUIC-UDP discovery essential.
2. **Don't conflate KEX, Auth, and NIST 2027 hybrid rules:** Dashboards that report "PQC Enabled" hide `PARTIAL_KEX_ONLY` systems that pass hybrid ML-KEM but still authenticate with RSA/ECDSA certificates. PQCMap grades KEX, weakest-link verified certificate chains (including matched trust-anchor roots), and NIST Transition Timelines independently (`8` endpoints flagged `nist_deprecated` on standalone `<384`-bit ECC at `2027-01-01`, `0` `nist_disallowed`, while RFC 10042 `mlkem768x25519-sha256` and `X25519MLKEM768` remain `acceptable_hybrid` past `2027-12-31`).
3. **Wire-to-disk blind spots and false-positive filtering matter:** Live Tier-1 DER SPKI correlation against `cbomkit-theia` (`64` components) plus an ingested mTLS client-auth CBOM (`lab/telemetry/lab_mtls.cdx.json`, `3` components) matched all 12 TLS/QUIC/STARTTLS endpoints cryptographically (`matched_tier1=63`, `matched_tier2=0`), flagged both SSH endpoints as `shadow_wire_crypto=2` (no disk CBOM match), confirmed `dormant_disk_crypto=2` (`dormant/legacy-rsa-1024.pem` cert + pubkey across 2 distinct scans under `--min-dormant-scans 2`; `unverified_single_scan=0`), and cleanly suppressed `excluded_non_server=4` (`2` CA cert/pubkey entries via `excluded_ca_cert` + `2` mTLS `clientAuth` entries via `excluded_non_server_eku`).
4. **Continuous regression gating works end-to-end:** Comparing the pre-migration classical baseline (`lab-baseline-v1` via `lab/docker-compose.baseline.yml`) against the migrated lab (`lab-migrated-v1`) verified **+3 KEX upgrades** (`quic://quic-pqc-proxy:8443` `CLASSICAL_DEPRECATED` → `CNSA_2_0`, `smtp://starttls-smtp:587` `CLASSICAL_DEPRECATED` → `HYBRID_NIST`, `tls://hybrid-partial-proxy:8443` `CLASSICAL_DEPRECATED` → `HYBRID_NIST`) and **0 regressions**, passing `pqcmap-cbom gate --fail-on REGRESSION` with exit code `0`. Overall HNDL risk tiers: `CRITICAL=6`, `HIGH=1`, `MEDIUM=5`, `LOW=2`.

---

## 3. Execution Roadmap: NSA Six Priority Actions (PP-26-4956)

| NSA Priority Action | Engineering Objective | PQCMap Capability | 90-Day Target |
| :--- | :--- | :--- | :--- |
| **1. Inventory cryptography** | Discover live wire + disk/image + source crypto | `pqcmap` + `cbomkit-theia` + AST plugin | Complete initial baseline scan & CycloneDX 1.7 CBOM across DMZ/critical segments |
| **2. Upgrade TLS 1.3 hybrid** | Reduce passive HNDL exposure quickly | `--probe-pqc` + Nginx/HAProxy/Caddy configs | Enable `X25519MLKEM768` / `SecP384r1MLKEM1024` on priority external TLS proxies |
| **3. Establish PQC CAs / roots** | Avoid immutable classical PKI lock-in | Test `ML-DSA-87` CA (`labpki` & `init-mldsa-ca.sh`) | Stand up isolated pilot `ML-DSA-87` internal CA and trust-store validation |
| **4. Reissue certs & re-sign** | Close `PARTIAL_KEX_ONLY` auth & firmware gaps | Chain-weakest-link grading + `diff` tracking | Request vendor `ML-DSA-87`/`LMS`/`XMSS` signing roadmaps during evaluations |
| **5. Apply vendor PQC updates** | Patch firewalls, proxies, and SSH fleets | RFC 7685 MTU vs. DPI disambiguation | Remediate middleboxes blocking >1,500 B ClientHellos or PQC group IDs |
| **6. Isolate & monitor legacy** | Contain unupgradable OT/legacy hardware | Mosca HNDL queue + CI `gate --fail-on` | Segment `CRITICAL`/`HIGH` unpatchable assets; track drift continuously |

---

## 4. Suggested Starting Actions

1. **Adapt the Sample Vendor Questionnaire for Upcoming RFPs:** Use [vendor-procurement-rubric.csv](vendor-procurement-rubric.csv) as a starting engineering checklist for hardware/software evaluations (in coordination with procurement, legal, and compliance teams), paying particular attention to root-of-trust agility and `ML-KEM-1024` roadmaps.
2. **Run Read-Only Discovery Wave 1:** Execute rate-limited `pqcmap scan --probe-pqc` (`--rate 10 --per-host-concurrency 1`) across authorized internet-facing and DMZ TLS/SSH endpoints to identify `BLOCKED_MIDDLEBOX` firewalls before enabling hybrid KEX in production.
3. **Start Collecting CycloneDX CBOMs in CI:** Pair wire scans with `cbomkit-theia`-generated CycloneDX 1.6/1.7 CBOMs in CI, catching regressions early via `pqcmap-cbom gate --fail-on REGRESSION`.

*Artifacts accompanying this template: interactive dashboard (`lab/telemetry/lab_dashboard.html`), unified schema-validated CycloneDX 1.7 CBOM (`lab/telemetry/unified_lab.cdx-1.7.cbom.json` — `117` components, `81` dependency edges), baseline-to-migrated diff (`lab/telemetry/lab_diff.json`), and full [Migration Playbook](migration-playbook.md).*
