# PQCMap Glossary & Classification Guide

This guide translates every plain-English label shown in the PQCMap standalone HTML dashboard (`pqcmap-cbom report --format html`) and terminal summaries back to its exact machine enum (`pqcmap.scan.v1` JSONL / DuckDB schema), classification rule, and recommended next step.

Use the **Show Raw Enums** button in the HTML dashboard header anytime you want to toggle badges and charts between the plain-English labels below and raw machine tokens.

---

## 1. Triage KPI Cards (Dashboard Header)

| Dashboard KPI Card | Underlying Classification | Plain-English Meaning | What to Do Next |
| :--- | :--- | :--- | :--- |
| **Middlebox Blockers** | `pqc_readiness == BLOCKED_MIDDLEBOX` | An inline network device (firewall, VPN, load balancer, or DPI/IPS appliance) broke the Pass-2 PQC handshake even though classical Pass 1 succeeded. | Expand each flagged row to check whether the root cause is an MTU/fragmentation drop or a DPI codepoint block, then remediate the network path before enabling PQC in production. |
| **Shadow Endpoints** | `correlation_status == shadow_wire_crypto` | A live TLS, SSH, QUIC/HTTP3, or STARTTLS endpoint answered on the network, but its certificate/host-key material and host context did not match any ingested disk or container CBOM (`cbomkit-theia`). | Identify who owns the service (often an unmanaged appliance, reverse proxy, or forgotten SSH bastion) and add its host or container image to CBOM scanning. |
| **Dormant Artifacts** | `correlation_status == dormant_disk_crypto` *(falls back to `unverified_single_scan` when `dormant_disk_crypto == 0` and single-scan misses exist)* | A quantum-vulnerable server-auth key or certificate exists on disk or in a container image, but was not observed serving live traffic on the wire. | Deprioritize migration work—verify the key is genuinely unused and schedule safe retirement instead of upgrading dead artifacts. |
| **CNSA 2.0 Ready** | `pqc_readiness == CNSA_2_0_READY` (`cnsa2_compliant == true`) | The endpoint passed full end-to-end CNSA 2.0 checks: `CNSA_2_0` key exchange, verified weakest-link `CNSA_2_0` certificate/host-key chain, required TLS 1.3 + `TLS_AES_256_GCM_SHA384` (or CNSA 2.0 SSH cipher/MAC) profile, and zero middlebox blockers. | Maintain posture and lock regressions out in CI using `pqcmap-cbom gate --fail-on REGRESSION`. |

---

## 2. Middlebox Verdicts (`middlebox_verdict` / `middlebox_status`)

A **middlebox** is any inline network device between the scanner and the target endpoint—such as a next-generation firewall (NGFW), VPN gateway, load balancer, reverse proxy, or DPI/IPS sensor. Because hybrid post-quantum `ClientHello` messages (`~1,539–1,544+ B`) exceed the standard `1,500 B` Ethernet MTU (and hybrid QUIC Initials span multiple UDP datagrams), legacy middleboxes often drop, reset, or downgrade Pass-2 PQC probes.

PQCMap separates **6 blocking verdicts** (which classify the endpoint as `BLOCKED_MIDDLEBOX`) from **4 non-blocking statuses** (which preserve the Pass-1 classical readiness grade):

| Dashboard Label | Raw Enum | Blocks Readiness? | Exact Classification Rule | Recommended Action |
| :--- | :--- | :---: | :--- | :--- |
| **MTU Drop (over 1,500 B)** | `middlebox_mtu_intolerance` | **Yes** (`BLOCKED_MIDDLEBOX`) | Classical Pass 1 succeeded, Pass-2 PQC dropped/timed out/reset, a matched-size RFC 7685 padded classical `ClientHello` also dropped, and reverse-order verification (`--reverse-order-probe`) confirmed a tiny `~200 B` unpadded classical probe still succeeds. | Allow ICMP/ICMPv6 PMTUD or clamp TCP MSS along the firewall/VPN path so `>1,500 B` hybrid ClientHello packets are not dropped. |
| **PQC Extension Rejected** | `pqc_codepoint_intolerance` | **Yes** (`BLOCKED_MIDDLEBOX`) | Classical Pass 1 succeeded and the matched-size RFC 7685 padded classical `ClientHello` succeeded (or returned a normal TLS alert), proving packet size was fine—an inline DPI/IPS rule specifically rejected PQC key-share group IDs. | Update inline DPI/IPS signatures or bypass TLS inspection for hybrid ML-KEM key-share group IDs (`0x11EC` / `0x11EB`). |
| **Downgrade Detected** | `downgrade_detected` | **Yes** (`BLOCKED_MIDDLEBOX`) | Pass 2 negotiated a weaker TLS version or stripped PQC extensions compared to the Pass-1 baseline. | Audit reverse proxies and TLS termination policies stripping or rejecting hybrid PQC extensions during Pass-2 negotiation. |
| **PQC TLS Alert** | `pqc_rejected_tls_alert` | **Yes** (`BLOCKED_MIDDLEBOX`) | Pass 1 succeeded, but Pass 2 was explicitly rejected with a TLS alert when PQC extensions were offered. | Audit reverse proxies and TLS termination policies stripping or rejecting hybrid PQC extensions during Pass-2 negotiation. |
| **QUIC UDP Fragment Drop** | `quic_udp_fragmentation_drop` | **Yes** (`BLOCKED_MIDDLEBOX`) | Classical QUIC Pass 1 succeeded, but Pass-2 multi-datagram hybrid QUIC Initial packets were dropped on the UDP path. | Inspect UDP path MTU and firewall fragmentation policies so multi-datagram QUIC hybrid Initial flights reach the server. |
| **QUIC Anti-Amp Stall** | `quic_anti_amplification_stall` | **Yes** (`BLOCKED_MIDDLEBOX`) | During a hybrid QUIC handshake (often carrying large `ML-DSA` certificate chains), the peer stalled mid-chain delivery against RFC 9000 §8.1's `3×` anti-amplification limit. | Enable QUIC Retry address validation or shorten the PQC certificate chain to avoid RFC 9000 `3×` anti-amplification stalls. |
| **IPS Rate Limited** | `stateful_ips_rate_limit` | **No** (preserves Pass 1) | Reverse-order verification waited `--verify-cooldown` (default `1s`), sent the padded control probe first, and observed either that the padded probe succeeded or that a tiny unpadded probe was also throttled—proving rate-limiting rather than MTU intolerance. *(Recorded as a CNSA 2.0 gap because Pass 2 could not verify PQC.)* | Allowlist the scanner IP or lower `--rate` / `--per-host-concurrency`; the IPS throttled rapid probes rather than blocking PQC. |
| **Inconclusive** | `inconclusive` | **No** (preserves Pass 1) | Pass 2 did not complete cleanly and the follow-up control probe could not isolate a deterministic MTU or DPI verdict. | Re-run with `--probe-pqc --reverse-order-probe` and inspect packet captures or server logs. |
| **Unknown Interference** | `unknown_interference` | **No** (preserves Pass 1) | An unexpected mid-probe transport anomaly occurred outside the known blocking middlebox classes. | Inspect target and network device logs for transient resets or proxy errors. |
| *(none)* | `none` | **No** | No middlebox interference detected (also reported when `wire_limit_exceeded` aborts a tarpit endpoint, so tarpits never fabricate false middlebox verdicts). | Proceed normally based on the endpoint's readiness grade. |

---

## 3. Wire Readiness Grades (`pqc_readiness`) & Independent KEX / Auth Grades

PQCMap grades key exchange (`kex_grade`), leaf authentication (`auth_grade`), and weakest-link verified certificate chain authentication (`chain_auth_grade`) independently before rolling them up into `pqc_readiness`:

### Overall Readiness (`pqc_readiness`)

| Dashboard Label | Raw Enum | Exact Classification Rule |
| :--- | :--- | :--- |
| **CNSA 2.0 Ready** | `CNSA_2_0_READY` | `kex_grade == CNSA_2_0` **and** `chain_auth_grade == CNSA_2_0` **and** `chain_verified == true` (or SSH host key verified) **and** `cnsa2_compliant == true` (zero CNSA 2.0 gaps: TLS 1.3 + `SecP384r1MLKEM1024`/`MLKEM1024` + `TLS_AES_256_GCM_SHA384` + full-chain `ML-DSA-87`, or full CNSA 2.0 SSH KEX/cipher/MAC/host-key profile). |
| **Hybrid NIST Ready** | `HYBRID_NIST_FULL` | NIST PQC/hybrid KEX (`CNSA_2_0` or `HYBRID_NIST`) **and** verified NIST PQC chain authentication (`CNSA_2_0` or `PQC_NIST`), while one or more strict CNSA 2.0 profile requirements are not yet met (for example, `X25519MLKEM768` + `ML-DSA-65`, or AES-128 cipher). |
| **Hybrid KEX Only (Legacy Cert)** | `PARTIAL_KEX_ONLY` | Hybrid or PQC KEX is active (`CNSA_2_0`, `HYBRID_NIST`, or `HYBRID_NON_NIST`)—mitigating passive Harvest-Now-Decrypt-Later interception—while certificates or SSH host keys remain classical, or a PQC TLS chain failed verification (`chain_verified == false`). |
| **PQC Cert Only (Classical KEX)** | `PARTIAL_AUTH_ONLY` | Verified PQC certificate chain (`CNSA_2_0` or `PQC_NIST` with `chain_verified == true`) or verified PQC SSH host key is active, while key exchange remains classical. |
| **Blocked by Network** | `BLOCKED_MIDDLEBOX` | Any of the 6 blocking middlebox verdicts above occurred during Pass-2 probing. |
| **Classical Only** | `NONE` | Both key exchange and authentication are classical (also applies when a TLS endpoint presents an unverified PQC certificate without PQC key exchange). |
| **Scan Error** | `ERROR` | Classical Pass 1 failed (`kex_grade == UNKNOWN` and `chain_auth_grade == UNKNOWN`) due to dial timeout, DNS failure, `wire_limit_exceeded`, `starttls_unsupported`, or `starttls_protocol_error`. |

### Component Grades (`kex_grade`, `auth_grade`, `chain_auth_grade`)

- **Key Exchange (`kex_grade`):**
  - `CNSA_2_0`: TLS 1.3 `SecP384r1MLKEM1024` / `MLKEM1024`; SSH `mlkem1024nistp384-sha384` (RFC 10042).
  - `HYBRID_NIST`: TLS 1.3 `X25519MLKEM768` / `SecP256r1MLKEM768` / `MLKEM768`; SSH `mlkem768x25519-sha256` / `mlkem768nistp256-sha256` (RFC 10042). Remain **NIST-acceptable (`acceptable_hybrid`) past Dec 31, 2027** under SP 800-56C / SP 800-135.
  - `HYBRID_NON_NIST`: Draft or non-NIST hybrids (such as `X25519Kyber768Draft00`, `MLKEM512`, or OpenSSH `sntrup761x25519-sha512`).
  - `CLASSICAL_STRONG`: Transitional classical `>= 384`-bit ECC (`P-384`, `P-521`, `X448`, `ecdh-sha2-nistp384/521`, `curve448-sha512`) and safe-prime DH `>= 2048` (`diffie-hellman-group14-sha256`+) through `2028-12-31`.
  - `CLASSICAL_DEPRECATED`: Standalone `< 384`-bit ECC (`X25519`, `CurveP256`/`secp256r1`, `curve25519-sha256*`, `ecdh-sha2-nistp256`) — **deprecated now, disallowed after Dec 31, 2027** (or transitional classical algorithms after `2028-12-31` under `--as-of`).
  - `CLASSICAL_WEAK`: TLS `< 1.2`, legacy RSA key transport, weak DH groups (`group1-sha1`, `group14-sha1`, `group-exchange-sha1`), or downgraded groups (`disallowed` immediately).
  - `UNKNOWN`: Key exchange could not be observed (Pass 1 failed).
- **Authentication (`auth_grade` & `chain_auth_grade`):**
  - `CNSA_2_0`: `ML-DSA-87` (or SSH `ssh-mldsa-87` / `ssh-mldsa-87-cert-v01@golang.org`).
  - `PQC_NIST`: Other NIST PQC signatures graded by PQCMap's closed allowlist (`ML-DSA-65`, `ML-DSA-44`, and SSH `ssh-mldsa-65`, `ssh-mldsa-44`, `ssh-mldsa-65-cert-v01@golang.org`, `ssh-mldsa-44-cert-v01@golang.org`, `ssh-mldsa44-ed25519`, `ssh-mldsa44-ed25519-cert`, `ssh-mldsa87-p384`).
  - `CLASSICAL_STRONG`: `RSA >= 2048` (SHA-256/384/512 or RSA-PSS), `ECDSA >= 384` (`P-384`, `P-521`), `Ed448`, and SSH `ecdsa-sha2-nistp384`/`521` or `rsa-sha2-256`/`512` `>= 2048` through `2028-12-31`.
  - `CLASSICAL_DEPRECATED`: Standalone `< 384`-bit ECC (`ECDSA P-256`, `Ed25519`, and SSH `ssh-ed25519*`, `sk-ssh-ed25519*`, `ecdsa-sha2-nistp256*`, `sk-ecdsa-sha2-nistp256*`) — **deprecated now, disallowed after Dec 31, 2027** (legacy verification only).
  - `CLASSICAL_WEAK`: `RSA < 2048`, `ECDSA < 256` (`P-224`), `DSA` / `ssh-dss`, `ssh-rsa` (SHA-1), or SHA-1 / MD2 / MD5 signatures (`disallowed` immediately).
  - `UNKNOWN`: No certificate or SSH host key captured, or an algorithm outside PQCMap's closed positive allowlist (such as `SLH-DSA-*`).
  - **Weakest-link rule (`chain_auth_grade`):** PQCMap evaluates the leaf certificate *and* every verified intermediate and trust-anchor root. An `ML-DSA-87` leaf signed by an `RSA-2048` intermediate grades `chain_auth_grade: CLASSICAL_STRONG`; signed by a `P-256` intermediate grades `chain_auth_grade: CLASSICAL_DEPRECATED`.

### NIST Cryptographic Algorithm Transition Statuses (`nist_transition`)

| Dashboard Label | Raw Enum | Exact Meaning & Cutoff Rule (`packaging/nist-transition-policy.json`) |
| :--- | :--- | :--- |
| **NIST Acceptable** | `acceptable` | Approved PQC (`ML-KEM`, `ML-DSA`) or transitional classical `RSA >= 2048` / `ECC >= 384` through `2028-12-31`. |
| **NIST Acceptable Hybrid** | `acceptable_hybrid` | Approved PQ/T hybrid KEX (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, RFC 10042 `mlkem768x25519-sha256` / `mlkem768nistp256-sha256` / `mlkem1024nistp384-sha384`). Stays acceptable past `2027-12-31` under **SP 800-56C** and **SP 800-135** (`hybrid_exception_applied: true` when paired with `< 384`-bit ECC). |
| **NIST Deprecated** | `deprecated` | Active algorithm inside its deprecation window (`< 384`-bit ECC `2027-01-01` through `2027-12-31`; `RSA >= 2048` / `ECC >= 384` `2029-01-01` through `2032-12-31`). Triggers `--fail-on NIST_DEPRECATED` and adds `NIST_2027_SUB384_ECC_DISALLOW` gate tag. |
| **NIST Disallowed** | `disallowed` | Immediately disallowed legacy algorithms (`CLASSICAL_WEAK`) or algorithms evaluated past their disallowance date under `--as-of` (e.g., standalone `P-256` / `Ed25519` / `X25519` on `2028-01-01+`). Auto-escalates HNDL risk to at least `HIGH` (`>= 74`) and triggers `--fail-on NIST_DISALLOWED`. |
| **Non-NIST Hybrid** | `non_nist_hybrid` | Draft Kyber or OpenSSH `sntrup761x25519-sha512`; migrate to FIPS 203 ML-KEM hybrids. |

---

## 4. Wire-to-Disk Correlation (`correlation_status` & `match_reason`)

`pqcmap-cbom correlate` links live wire scan records (`pqcmap`) against disk and container CycloneDX CBOMs (`cbomkit-theia`) using two match tiers:

- **Tier-1 (Cryptographic Proof):** Exact match on certificate DER SHA-256 (`exact_cert_sha256`), SubjectPublicKeyInfo SHA-256 (`exact_spki_sha256`), normalized issuer + serial number on a verified TLS chain (`exact_issuer_serial` when `chain_verified == true`), or SSH host-key SHA-256 fingerprint (`exact_ssh_host_key`; `exact_ssh_host_key_sha256` is also reserved in schema validation).
- **Tier-2 (Contextual Match):** Hostname or inventory correlation (`cert_cn_hostname_match`, `cert_subject_name_match`, `cert_name_hostname_match`, `location_hostname_match`, `inventory_image_ref`, `inventory_repo_path`, `ssh_asset_hostname_match`) when cryptographic hashes aren't directly available.

### Correlation Statuses (`correlation_status`)

| Dashboard Label | Raw Enum | Scope | Exact Classification Rule |
| :--- | :--- | :--- | :--- |
| **Matched in CBOM** | `matched` | Wire Endpoint | Live endpoint matched at least one CBOM asset via Tier-1 cryptographic proof or Tier-2 contextual correlation. |
| **Shadow Endpoint (Unmapped)** | `shadow_wire_crypto` | Wire Endpoint | Live endpoint answered on the network but had zero matching assets in any ingested CBOM (Reason: **Not tracked in disk CBOM** / `no_matching_cbom_asset`). |
| **Dormant on Disk** | `dormant_disk_crypto` | Disk / Image CBOM Asset | Quantum-vulnerable server-auth key or certificate in a CBOM that passed the EKU/CA filter and remained unobserved on the wire across at least `--min-dormant-scans` consecutive scans (default `2`) sharing the same `redacted` state (Reason: **Unused on live network** / `vulnerable_asset_not_observed_on_wire`). |
| **Unverified (1 Scan)** | `unverified_single_scan` | Disk / Image CBOM Asset | Quantum-vulnerable server-auth key or certificate absent in fewer than `--min-dormant-scans` consecutive scans (Reason: **Unverified (1 Scan)** / `unverified_single_scan`). Run another baseline scan before treating it as safe to retire. |
| **Excluded (Non-Server)** | `excluded_non_server` | Disk / Image CBOM Asset | Automatically excluded from dormancy alerts so non-server keys aren't falsely retired: either a CA certificate / CA-only key (Reason: **Excluded CA certificate** / `excluded_ca_cert`) or a certificate/key carrying only non-server EKUs (Reason: **Excluded non-server EKU** / `excluded_non_server_eku`: `clientAuth`, `codeSigning`, `emailProtection`, `timeStamping`, `ocspSigning`). |
| **Uncorrelated** | `uncorrelated` | Wire Endpoint | Displayed on endpoints before `pqcmap-cbom correlate` has been executed for the scan. |

> **Why Dormant Artifacts Have Two Safeguards:** On a single network sweep, a healthy backup node or temporarily unreachable service might be missed, and container filesystems routinely contain trust-store CA roots and mTLS `clientAuth` certificates that never appear as TLS server leaf certs. Requiring both **server-auth EKU eligibility** and **`--min-dormant-scans 2` consecutive unobserved scans** prevents false retirement alerts. In the reproducible 14-endpoint air-gapped lab (`scripts/run-pqcmap-lab.sh`), `pqcmap-cbom` ingests two consecutive scans (`lab_baseline.jsonl` and `lab_migrated.jsonl`) plus `cbomkit-theia` and `lab_mtls.cdx.json` so dormant keys (`dormant_disk_crypto=2`) are confirmed under the default `--min-dormant-scans 2` while `2` CA and `2` mTLS `clientAuth` entries are cleanly excluded (`excluded_non_server=4`).

---

## 5. Mosca HNDL Risk Tiers (`hndl_tier` & `hndl_score`)

`pqcmap-cbom correlate` scores every endpoint against **Mosca's Inequality (`X + Y > Z`)**, where:

- **`X`** = `data_retention_years` (how long intercepted traffic must stay secret; default `5` if not listed in `inventory.yaml`).
- **`Y`** = `migration_years` (estimated time to migrate the service; default `2`).
- **`Z`** = `crqc_horizon_year - current_year` (`--crqc-horizon-year`, default `2030`). When `crqc_horizon_year <= current_year` or `X + Y > Z`, Mosca's horizon is exceeded.

| Dashboard Label | Raw Enum | Typical Score Range | Exact Classification Rule (`risk.py`) |
| :--- | :--- | :---: | :--- |
| **Critical** | `CRITICAL` | `90–98` | Classical KEX (`not kex_quantum_safe`) **and** Mosca horizon exceeded **and** (`exposure` is `internet`/`dmz` **or** `system_type` is `nss`/`hva`). Base `90` (`95` if weak KEX or weak auth), plus `+3` for `internet`/`dmz` exposure (capped at `100`). |
| **High** | `HIGH` | `70–81` | Classical KEX with Mosca horizon exceeded or weak KEX on non-internet/standard systems (base `70` / `75`), **or** a `BLOCKED_MIDDLEBOX` endpoint on `internet`/`dmz`/`nss`/`hva` escalated to at least `HIGH` (base `78`, `+3` on `internet`/`dmz`). |
| **Medium** | `MEDIUM` | `40–67` | Hybrid/PQC KEX with classical or unverified auth (`PARTIAL_KEX_ONLY`: base `42`–`57`), classical KEX still within Mosca horizon (base `46`–`64`), non-NIST hybrid KEX (`HYBRID_NON_NIST`: base `46`–`60`), internal `BLOCKED_MIDDLEBOX` (base `58`), or `ERROR` probe failure (`40`), plus `+3` for `internet`/`dmz`. |
| **Low** | `LOW` | `10–25` | Verified full NIST PQC posture: `CNSA_2_0_READY` (base `10`) or `HYBRID_NIST_FULL` (base `22`), plus `+3` for `internet`/`dmz` exposure. *(Note: `HYBRID_NON_NIST` KEX grades as `PARTIAL_KEX_ONLY` and stays in `MEDIUM` until migrated to FIPS 203 ML-KEM.)* |

> **Monotonicity Guarantee:** Upgrading key exchange (`NONE` → `PARTIAL_KEX_ONLY`) or completing PQC authentication (`PARTIAL_KEX_ONLY` → `HYBRID_NIST_FULL` → `CNSA_2_0_READY`) is strictly monotonic—improving your cryptography never increases your HNDL risk score.

---

## 6. Certificate Chain Diagnostics (`chain_diagnostics`)

Whenever `chain_verified` is `false` on a TLS-bearing endpoint (`tls`, `quic`, `smtp`, `imap`, `ldap`, `postgres`), `internal/x509diag` reports sorted closed-enum failure codes so operators can distinguish missing trust bundles from expired or weak certificates:

| Dashboard Label | Raw Enum | Meaning |
| :--- | :--- | :--- |
| **Expired cert** | `expired` | A certificate in the chain is past its `NotAfter` timestamp. |
| **Not yet valid** | `not_yet_valid` | A certificate's `NotBefore` timestamp is in the future (or host clock skew). |
| **Untrusted root** | `untrusted_root` | The issuer chain does not terminate in a trusted root—supply your internal PKI root via `--ca-bundle` (optionally with `--system-roots`). |
| **Missing intermediate** | `missing_intermediate` | The server omitted one or more intermediate CA certificates needed to link the leaf to a trusted root. |
| **Hostname mismatch** | `hostname_mismatch` | The leaf certificate SANs/CN do not match the probed target hostname or IP. |
| **Self-signed cert** | `self_signed` | The leaf certificate is self-signed and not trusted by the active root store. |
| **Weak leaf sig** | `weak_leaf_signature` | The leaf certificate uses a cryptographically weak signature algorithm (such as SHA-1 or MD5). |
| **Weak intermediate sig** | `weak_intermediate_signature` | An intermediate CA certificate in the chain uses a weak signature algorithm. |
| **Weak root sig** | `weak_root_signature` | The trust-anchor root certificate uses a weak signature algorithm. |
| **EKU/policy mismatch** | `policy_or_eku_mismatch` | The certificate lacks `serverAuth` Extended Key Usage or violates certificate path/policy constraints. |
