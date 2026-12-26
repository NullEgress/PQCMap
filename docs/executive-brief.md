# Executive Brief Template: CNSA 2.0 Readiness & PQC Transition Playbook

**Date:** December 22, 2026  
**Audience:** Engineering Leadership, Security Teams, Program Owners  
**Reference Guidance:** NSA Advisory PP-26-4956 (Dec 2, 2026) · CNSA 2.0 · EO 14412 (Jun 22, 2026) · OMB M-26-15 (Jun 24, 2026)

> **Informational Reference Template:** This brief is an independent engineering planning template informed by public NSA CNSA 2.0, NIST, and OMB guidance. It is **not** legal advice, official government endorsement, or an accredited third-party compliance audit or certification. Adapt targets, timelines, and criteria with your security, legal, and acquisition teams.

---

## 1. Strategic Urgency & Public Regulatory Milestones

Post-quantum cryptography is moving from research into operational planning. Adversaries capturing encrypted traffic today can store it until a cryptographically relevant quantum computer (CRQC) arrives (*Harvest-Now, Decrypt-Later*, or HNDL).

| Public Milestone | Scope | Published Target |
| :--- | :--- | :--- |
| **Jan 1, 2027** | New National Security System (NSS) acquisitions | CNSA 2.0 preference (`ML-KEM-1024`, `ML-DSA-87`, `AES-256`, `SHA-384/512`, `LMS`/`XMSS`) |
| **2030 (CNSA 2.0)** | Existing NSS software/firmware signing & networking | Transition to quantum-resistant signing and networking equipment |
| **Dec 31, 2030** | Federal Civilian (OMB M-26-15) | Migrate prioritized High-Impact Systems / HVAs to post-quantum **key establishment** |
| **Dec 31, 2031** | Federal Civilian (OMB M-26-15) | Migrate digital **signatures and authentication** frameworks |

**Primary Hidden Risk — Hardware & Firmware Lock-In:** Software TLS upgrades can roll out in weeks, but hardware appliances, TPMs, and firmware roots of trust deployed in 2027 often remain in service past 2035. Buying immutable classical-only roots of trust today can create expensive rip-and-replace debt ahead of 2030 signing timelines.

---

## 2. Empirical Evidence from the PQCMap Air-Gapped Lab

To ground rollout planning in measured data rather than assumptions, PQCMap executed a 20-iteration air-gapped benchmark across seven representative topologies using Go 1.27, OpenSSL 3.5.10, OpenSSH 10.6p2, and live `cbomkit-theia` CBOM correlation:

| Endpoint Topology | Readiness Grade | Negotiated KEX / Auth | p50 Pass 1 → Pass 2 | ClientHello / Cert Wire | Finding |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `pqc-cnsa2-proxy` (`:8443`, OpenSSL 3.5.10) | `CNSA_2_0_READY` | `SecP384r1MLKEM1024` + `ML-DSA-87` + `AES-256-GCM-SHA384` | `2 ms → 3 ms` | `1,539 B` / `22,666 B` (3 graded; 2 sent) | Full CNSA 2.0 achieved with negligible LAN overhead |
| `hybrid-partial-proxy` (`:8443`) | `PARTIAL_KEX_ONLY` | `X25519MLKEM768` + `RSA-2048` (`aes256_gcm_supported: true`) | `5 ms → 3 ms` | `1,544 B` / `1,731 B` (2 certs) | Mitigates passive HNDL immediately; cert auth still classical |
| `legacy-tls-server` (`:8443`, TLS 1.2) | `NONE` | `X25519` + `RSA-2048` | `5 ms → 4 ms` | `1,541 B` / `1,731 B` (2 certs) | **CRITICAL (93)** HNDL priority on internet/NSS exposure |
| `middlebox-mtu-sim` (`:8443`) | `BLOCKED_MIDDLEBOX` | Blocked (`middlebox_mtu_intolerance`) | `3 ms → 1,001 ms (timeout)` | `1,541 B` (ctrl: `1,600 B` timeout) | **CRITICAL (93)** — firewall blackholes oversized ClientHello (> 1,200 B) |
| `middlebox-dpi-sim` (`:8443`) | `BLOCKED_MIDDLEBOX` | Blocked (`pqc_codepoint_intolerance`) | `4 ms → 0 ms` (RST) | `1,541 B` (ctrl: `1,600 B` alert) | **CRITICAL (93)** — DPI resets PQC group IDs while permitting padded classical |
| `openssh-pqc` (`:22`, OpenSSH 10.6p2) | `PARTIAL_KEX_ONLY` | `mlkem768x25519-sha256` + `ssh-ed25519` | `26 ms → 12 ms` | SSH packet (zero auth sent) | Hybrid KEX active; ML-DSA SSH auth standardization pending |
| `openssh-legacy` (`:22`) | `NONE` | `curve25519-sha256` + `ssh-ed25519` | `26 ms → 0 ms` | SSH packet (zero auth sent) | **HIGH (70)** HNDL upgrade candidate |

**Key Operational Takeaways:**
1. **Latency is not the blocker—middleboxes are:** Hybrid `ML-KEM` and full CNSA 2.0 `ML-DSA-87` add negligible LAN handshake latency (`2–3 ms` median). However, **both** oversized ClientHellos (`1,539–1,544 B` vs. `1,500 B` Ethernet MTU) and the `ML-DSA-87` certificate chain (`15,154 B` DER across the 2 certs sent on the wire—**8.8×** larger than the 2-cert `1,731 B` RSA-2048 chain; `22,666 B` when including the verified trust-anchor root CA) make pre-rollout MTU/DPI discovery essential.
2. **Don't conflate KEX with Auth:** Dashboards that report "PQC Enabled" hide `PARTIAL_KEX_ONLY` systems that pass hybrid ML-KEM but still authenticate with RSA/ECDSA certificates. PQCMap grades KEX and weakest-link verified certificate chains (including matched trust-anchor roots) independently.
3. **Wire-to-disk blind spots are real:** Live Tier-1 DER SPKI correlation against `cbomkit-theia` (60 discovered assets) matched all 5 TLS endpoints cryptographically (`matched_tier1=29`, `matched_tier2=0`), flagged both SSH endpoints as `shadow_wire_crypto` (no disk CBOM match), and narrowed `dormant_disk_crypto` to 3 genuinely unmatched classical artifacts—including the unused `RSA-1024` certificate and public key—for safe retirement.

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

*Artifacts accompanying this template: interactive dashboard (`lab/telemetry/lab_dashboard.html`), unified schema-validated CycloneDX 1.7 CBOM (`lab/telemetry/unified_lab.cdx-1.7.cbom.json`), and full [Migration Playbook](migration-playbook.md).*
