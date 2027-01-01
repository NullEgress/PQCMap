# Vendor PQC Readiness Questionnaire & Evaluation Template

> **Disclaimer:** This rubric is an independent engineering reference template informed by publicly published **NSA CNSA 2.0**, **EO 14412**, and **OMB M-26-15** guidance. It is **not** legal or acquisition advice, an official government specification, or an accredited third-party audit/certification framework. Organizations should review and customize these questions, weights, and thresholds with their legal, procurement, and compliance teams before using them in formal solicitations.

Use this template as a practical starting point for technical RFI/RFP discussions, vendor architecture reviews, and renewal conversations around post-quantum cryptography readiness.

A machine-readable companion spreadsheet is available at [vendor-procurement-rubric.csv](vendor-procurement-rubric.csv).

## Sample Scoring Scale & Suggested Review Thresholds

- **0 — Not Supported / No Roadmap:** No PQC support, no committed delivery date, or locked classical-only hardware root of trust.
- **1 — Roadmap Only:** Vendor publishes intent but lacks GA software, testable builds, or FIPS-aligned parameter sets.
- **2 — Transitional / Hybrid Only:** Supports hybrid NIST PQC (e.g., `X25519MLKEM768` or `ML-DSA-65`) or key exchange only without full-chain PQC authentication.
- **3 — CNSA 2.0 Capable (Conditional):** Supports CNSA 2.0 algorithms with minor deployment caveats (e.g., manual config or pending FIPS 140-3 re-validation).
- **4 — CNSA 2.0 Production-Ready:** GA default support with verified wire interoperability, crypto-agility, automated CBOM delivery, and documented upgrade paths.

**Suggested Technical Review Flags (Customize per Organization):**
1. A **score of 0** in **Hardware/Firmware Root-of-Trust Agility** or **CNSA 2.0 Key Establishment (`ML-KEM-1024`)** is worth flagging for risk review and a compensating network isolation plan.
2. Requesting a CycloneDX 1.6 or 1.7 CBOM (or equivalent machine-readable cryptographic inventory) helps teams track cryptographic dependencies across releases.
3. Example composite bands: **Preferred (`>= 75%` / `3.0+` of `4.0`)**, **Conditional (`50%–74%`)**, **Needs Risk Review (`< 50%`)**.

## Evaluation Matrix (Total Weight: 100%)

| ID | Category | Weight | Requirement | Evidence Required | Pass/Fail Gate |
| :--- | :--- | :---: | :--- | :--- | :---: |
| PQC-01 | Algorithm Suite | 15% | TLS 1.3 with `SecP384r1MLKEM1024` / `ML-KEM-1024` and `TLS_AES_256_GCM_SHA384` | `pqcmap scan --probe-pqc` output + vendor spec | Yes (NSS 2027) |
| PQC-02 | Algorithm Suite | 15% | `ML-DSA-87` (FIPS 204) certificate/signing support across full trust chain (leaf, intermediate, root) | Test CA chain + `openssl verify` / `pqcmap` log | Yes (NSS 2027) |
| PQC-03 | Hardware/Firmware | 15% | Crypto-agile hardware/firmware root of trust supporting `LMS`/`XMSS` or `ML-DSA-87` secure boot & signed firmware updates | Hardware revision sheet, HSM/TPM firmware update spec | Yes (Lock-In Risk) |
| PQC-04 | Transport Interop | 10% | Hybrid TLS 1.3 (`X25519MLKEM768`, `SecP256r1MLKEM768`, acceptable past 2027 under SP 800-56C/135) and graceful fallback without silent drops or downgrade; roadmap off standalone `<384`-bit ECC (`P-256`/`Ed25519`) before Dec 31, 2027 | Lab interop capture + middlebox/PMTU test report | No |
| PQC-05 | SSH / Mgmt Plane | 10% | OpenSSH 9.9+/10.x RFC 10042 hybrid KEX (`mlkem768x25519-sha256`, `mlkem1024nistp384-sha384`, acceptable under SP 800-56C/135); plan to rotate standalone `ssh-ed25519` / `nistp256` host keys before Dec 31, 2027 and adopt PQC host/user auth | `ssh -Q kex` + `pqcmap` SSH scan output | No |
| PQC-06 | Transparency / CBOM | 10% | Delivers CycloneDX 1.6/1.7 CBOM (e.g., `cbomkit-theia` or equivalent) for delivered binaries/containers per release | Schema-validated `.cbom.json` sample artifact | Yes (Contract) |
| PQC-07 | Crypto-Agility | 10% | Policy-driven cipher/group/CA rotation without firmware replacement, downtime, or hardcoded legacy TLS pins | Admin guide + rollback procedure + API/IaC config | No |
| PQC-08 | Compliance & FIPS | 10% | FIPS 140-3 CMVP validation status/roadmap covering FIPS 203/204; EO 14412 & OMB M-26-15 readiness attestation | CMVP cert/MIP ID + written attestation letter | No |
| PQC-09 | Telemetry & Ops | 5% | Exposes negotiated TLS group/cipher and SSH KEX metrics; documents ClientHello/cert MTU sizing and PMTU requirements | SIEM/metrics schema + sizing guide | No |

## Sample Discussion Topics for Vendor Reviews (Adapt with Legal/Procurement)

- **No Silent Downgrade Clause:** Vendor products shall negotiate the strongest mutually supported approved profile and log/alert on fallback from hybrid PQC to classical algorithms.
- **CBOM Update SLA:** Vendor shall deliver updated CycloneDX 1.6/1.7 CBOMs within 30 days of any cryptographic library, root CA, or firmware update.
- **End-of-Support & Replacement Guarantee:** If a hardware SKU cannot support CNSA 2.0 via firmware update before January 1, 2030, vendor shall define a trade-in, software-gateway, or compensating-control path at contract pricing.
- **Vulnerability & Crypto Advisory Notification:** Vendor shall notify buyers within 15 business days of newly discovered cryptographic downgrade, side-channel, or middlebox interoperability defects.
