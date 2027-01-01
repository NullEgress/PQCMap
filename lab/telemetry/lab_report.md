# PQCMap Readiness Report (`lab-migrated-v1`)

- **Generated:** 2027-01-01T20:46:59.027111Z
- **Redacted:** No
- **Total Endpoints:** 14
- **CNSA 2.0 Ready:** 1 | **Partial (KEX-Only):** 5 | **Middlebox Blocked:** 3
- **HNDL Risk Tiers:** CRITICAL=6, HIGH=1, MEDIUM=5, LOW=2
- **Wire-to-Disk Drift:** shadow_wire_crypto=2, dormant_disk_crypto=2, unverified_single_scan=0, excluded_non_server=4

## Endpoint Posture

| Endpoint | Proto | KEX Grade | Chain Auth | Readiness | Middlebox | Chain Diagnostics | HNDL | Correlation |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `h3://h3-udp-mb-sim:8443` | QUIC | CLASSICAL\_DEPRECATED (X25519) | CNSA\_2\_0 | BLOCKED\_MIDDLEBOX | quic\_udp\_fragmentation\_drop | quic\_initial\_bytes=2400; quic\_initial\_datagrams=2 | CRITICAL (93) | matched |
| `imap://starttls-imap:143` | IMAP | HYBRID\_NIST (X25519MLKEM768) | CLASSICAL\_STRONG | PARTIAL\_KEX\_ONLY | none | - | MEDIUM (42) | matched |
| `ldap://starttls-ldap:389` | LDAP | CLASSICAL\_DEPRECATED (X25519) | CLASSICAL\_STRONG | NONE | none | - | CRITICAL (90) | matched |
| `postgres://starttls-postgres:5432` | POSTGRES | HYBRID\_NIST (X25519MLKEM768) | CLASSICAL\_STRONG | PARTIAL\_KEX\_ONLY | none | - | MEDIUM (42) | matched |
| `quic://quic-pqc-proxy:8443` | QUIC | CNSA\_2\_0 (SecP384r1MLKEM1024) | CNSA\_2\_0 | HYBRID\_NIST\_FULL | none | quic\_initial\_bytes=2400; quic\_initial\_datagrams=2 | LOW (25) | matched |
| `smtp://starttls-smtp:587` | SMTP | HYBRID\_NIST (X25519MLKEM768) | CLASSICAL\_STRONG | PARTIAL\_KEX\_ONLY | none | - | MEDIUM (45) | matched |
| `ssh://openssh-legacy:2222` | SSH | CLASSICAL\_DEPRECATED (curve25519-sha256) | CLASSICAL\_DEPRECATED | NONE | none | - | HIGH (70) | shadow\_wire\_crypto |
| `ssh://openssh-pqc:2222` | SSH | HYBRID\_NIST (mlkem768x25519-sha256) | CLASSICAL\_DEPRECATED | PARTIAL\_KEX\_ONLY | none | - | MEDIUM (56) | shadow\_wire\_crypto |
| `tls://hybrid-partial-proxy:8443` | TLS | HYBRID\_NIST (X25519MLKEM768) | CLASSICAL\_STRONG | PARTIAL\_KEX\_ONLY | none | - | MEDIUM (58) | matched |
| `tls://legacy-tls-server:8443` | TLS | CLASSICAL\_DEPRECATED (X25519) | CLASSICAL\_STRONG | NONE | none | - | CRITICAL (93) | matched |
| `tls://middlebox-dpi-sim:8443` | TLS | CLASSICAL\_DEPRECATED (X25519) | CNSA\_2\_0 | BLOCKED\_MIDDLEBOX | pqc\_codepoint\_intolerance | - | CRITICAL (93) | matched |
| `tls://middlebox-ips-sim:8443` | TLS | CLASSICAL\_DEPRECATED (X25519) | CLASSICAL\_STRONG | NONE | stateful\_ips\_rate\_limit | control\_probe\_first=True; reverse\_order\_verified=True | CRITICAL (93) | matched |
| `tls://middlebox-mtu-sim:8443` | TLS | CLASSICAL\_DEPRECATED (X25519) | CNSA\_2\_0 | BLOCKED\_MIDDLEBOX | middlebox\_mtu\_intolerance | control\_probe\_first=True; reverse\_order\_verified=True | CRITICAL (93) | matched |
| `tls://pqc-cnsa2-proxy:8443` | TLS | CNSA\_2\_0 (SecP384r1MLKEM1024) | CNSA\_2\_0 | CNSA\_2\_0\_READY | none | - | LOW (13) | matched |

## Shadow Wire & Dormant Disk Crypto

- **dormant\_disk\_crypto**: `lab-theia:86696133-bd5e-4f02-87fd-e1a12d333dbc` (vulnerable\_asset\_not\_observed\_on\_wire)
- **dormant\_disk\_crypto**: `lab-theia:cf3cc7a3-700e-4ae0-a452-979ff74697d2` (vulnerable\_asset\_not\_observed\_on\_wire)
- **shadow\_wire\_crypto**: `ssh://openssh-legacy:2222` (no\_matching\_cbom\_asset)
- **shadow\_wire\_crypto**: `ssh://openssh-pqc:2222` (no\_matching\_cbom\_asset)

## AST Source-to-Sink Findings (14)

- `cmd/labpki/main.go:602` **GO-ECC-SUB384-DEPRECATED** (HIGH): Ed25519 (`run -> generateAndWriteOpenSSHEd25519Key -> ed25519.GenerateKey`)
- `cmd/labserver/main_test.go:41` **GO-ECC-SUB384-DEPRECATED** (HIGH): ECDSA-P256 (`TestLoadX509KeyPairSafeHardening -> generateTestCertKeyPEM -> ecdsa.GenerateKey`)
- `cmd/labserver/main_test.go:1152` **GO-TLS-SKIP-VERIFY** (HIGH): TLS\_NO\_VERIFY (`TestLAB13QUICSimulatorsAndAntiAmplification -> InsecureSkipVerify: true`)
- `cmd/labserver/main_test.go:1773` **GO-TLS-SKIP-VERIFY** (HIGH): TLS\_NO\_VERIFY (`TestLENS_A03_ZeroFrameHandshakeDoesNotValidateAddress -> InsecureSkipVerify: true`)
- `cmd/labserver/main_test.go:1982` **GO-TLS-SKIP-VERIFY** (HIGH): TLS\_NO\_VERIFY (`TestLENS_A04_QUICUDPMBOversizedCoalescedAndHRR -> InsecureSkipVerify: true`)
- `cmd/labserver/main_test.go:2177` **GO-ECC-SUB384-DEPRECATED** (HIGH): ECDSA-P256 (`TestLENS_A04_QUICUDPMBOversizedCoalescedAndHRR -> ecdsa.GenerateKey`)
- `cmd/labpki/main.go:176` **GO-KEYGEN-RSA** (MEDIUM): RSA (`run -> rsa.GenerateKey`)
- `cmd/labpki/main.go:200` **GO-KEYGEN-RSA** (MEDIUM): RSA (`run -> rsa.GenerateKey`)
- `cmd/labpki/main.go:255` **GO-KEYGEN-RSA** (MEDIUM): RSA (`run -> rsa.GenerateKey`)
- `cmd/labpki/main.go:279` **GO-KEYGEN-RSA** (MEDIUM): RSA (`run -> rsa.GenerateKey`)
- `cmd/labpki/main.go:434` **GO-KEYGEN-RSA** (MEDIUM): RSA (`run -> generateAndWriteMTLSClientCBOM -> rsa.GenerateKey`)
- `cmd/labserver/main.go:103` **GO-TLS-WEAK-VER** (MEDIUM): tls.VersionTLS12 (`main -> runTLSServer -> newTLSServerListener -> buildTLSServerConfig -> MaxVersion: tls.VersionTLS12`)
- `cmd/labserver/main.go:105` **GO-TLS-PINNED-CIPHERS** (MEDIUM): TLS\_CIPHER\_PIN (`main -> runTLSServer -> newTLSServerListener -> buildTLSServerConfig -> CipherSuites:`)
- `cmd/labserver/main_test.go:192` **GO-KEYGEN-RSA** (MEDIUM): RSA (`TestLAB12IPSRateLimitAndMTUMiddlebox -> generateTestRSACertKeyPEM -> rsa.GenerateKey`)

## Scan-to-Scan Drift

- Base `lab-baseline-v1` -> New `lab-migrated-v1`
- KEX: +3 upgrades / -0 regressions
- Auth: +0 upgrades / -0 regressions
- Readiness regressions: 0 | CNSA 2.0 regressions: 0
- Cert rotations: 0 | Middlebox changes: 0
