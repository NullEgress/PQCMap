# PQCMap Readiness Report (`lab-migrated-v1`)

- **Generated:** 2026-12-25T22:42:31.756330Z
- **Redacted:** No
- **Total Endpoints:** 7
- **CNSA 2.0 Ready:** 1 | **Partial (KEX-Only):** 2 | **Middlebox Blocked:** 2
- **HNDL Risk Tiers:** CRITICAL=3, HIGH=1, MEDIUM=2, LOW=1
- **Wire-to-Disk Drift:** shadow_wire_crypto=2, dormant_disk_crypto=3

## Endpoint Posture

| Endpoint | Proto | KEX Grade | Chain Auth | Readiness | Middlebox | HNDL | Correlation |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `ssh://openssh-legacy:22` | SSH | CLASSICAL\_STRONG (curve25519-sha256) | CLASSICAL\_STRONG | NONE | none | HIGH (70) | shadow\_wire\_crypto |
| `ssh://openssh-pqc:22` | SSH | HYBRID\_NIST (mlkem768x25519-sha256) | CLASSICAL\_STRONG | PARTIAL\_KEX\_ONLY | none | MEDIUM (55) | shadow\_wire\_crypto |
| `tls://hybrid-partial-proxy:8443` | TLS | HYBRID\_NIST (X25519MLKEM768) | CLASSICAL\_STRONG | PARTIAL\_KEX\_ONLY | none | MEDIUM (58) | matched |
| `tls://legacy-tls-server:8443` | TLS | CLASSICAL\_STRONG (X25519) | CLASSICAL\_STRONG | NONE | none | CRITICAL (93) | matched |
| `tls://middlebox-dpi-sim:8443` | TLS | CLASSICAL\_STRONG (X25519) | CNSA\_2\_0 | BLOCKED\_MIDDLEBOX | pqc\_codepoint\_intolerance | CRITICAL (93) | matched |
| `tls://middlebox-mtu-sim:8443` | TLS | CLASSICAL\_STRONG (X25519) | CNSA\_2\_0 | BLOCKED\_MIDDLEBOX | middlebox\_mtu\_intolerance | CRITICAL (93) | matched |
| `tls://pqc-cnsa2-proxy:8443` | TLS | CNSA\_2\_0 (SecP384r1MLKEM1024) | CNSA\_2\_0 | CNSA\_2\_0\_READY | none | LOW (13) | matched |

## Shadow Wire & Dormant Disk Crypto

- **dormant\_disk\_crypto**: `lab-theia:48fa0d7b-6d34-41b8-a313-2a2f72010598` (vulnerable\_asset\_not\_observed\_on\_wire)
- **dormant\_disk\_crypto**: `lab-theia:58ee6fa1-3a69-4024-9926-5fc82971e8c9` (vulnerable\_asset\_not\_observed\_on\_wire)
- **dormant\_disk\_crypto**: `lab-theia:94ea2da7-def5-4abf-88ba-cba025bca427` (vulnerable\_asset\_not\_observed\_on\_wire)
- **shadow\_wire\_crypto**: `ssh://openssh-legacy:22` (no\_matching\_cbom\_asset)
- **shadow\_wire\_crypto**: `ssh://openssh-pqc:22` (no\_matching\_cbom\_asset)

## AST Source-to-Sink Findings (6)

- `cmd/labpki/main.go:115` **GO-KEYGEN-RSA** (MEDIUM): RSA (`main -> rsa.GenerateKey`)
- `cmd/labpki/main.go:137` **GO-KEYGEN-RSA** (MEDIUM): RSA (`main -> rsa.GenerateKey`)
- `cmd/labpki/main.go:173` **GO-KEYGEN-RSA** (MEDIUM): RSA (`main -> rsa.GenerateKey`)
- `cmd/labserver/main.go:102` **GO-TLS-WEAK-VER** (MEDIUM): tls.VersionTLS12 (`main -> runTLSServer -> MaxVersion: tls.VersionTLS12`)
- `cmd/labserver/main.go:104` **GO-TLS-PINNED-CIPHERS** (MEDIUM): TLS\_CIPHER\_PIN (`main -> runTLSServer -> CipherSuites:`)
- `cmd/labserver/main_test.go:22` **GO-KEYGEN-ECDSA** (MEDIUM): ECDSA (`TestLoadX509KeyPairSafeHardening -> generateTestCertKeyPEM -> ecdsa.GenerateKey`)

## Scan-to-Scan Drift

- Base `lab-baseline-v1` -> New `lab-migrated-v1`
- KEX: +3 upgrades / -0 regressions
- Auth: +0 upgrades / -0 regressions
- Readiness regressions: 2 | CNSA 2.0 regressions: 0
- Cert rotations: 0 | Middlebox changes: 2
