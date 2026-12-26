# PQCMap Architecture & Wire Specifications

This document captures the technical design, wire protocol probes, schemas, and scoring formulas behind PQCMap. For day-to-day operator guidance, see [migration-playbook.md](migration-playbook.md) and [cli-reference.md](cli-reference.md).

## System Overview

```mermaid
flowchart LR
    Targets["Targets / CIDR / File / Stdin"] --> Scanner["pqcmap (Go 1.27, CGO_ENABLED=0)"]
    Scanner -->|"Pass 1: Classical TLS / SSH"| Wire["Target Endpoints"]
    Scanner -->|"Pass 2: Hybrid ML-KEM + ML-DSA"| Wire
    Scanner -->|"Pass 2b: RFC 7685 Padded Classical"| Wire
    Scanner -->|"pqcmap.scan.v1 NDJSON"| DuckDB["DuckDB Snapshot Store"]
    Theia["cbomkit-theia (CycloneDX 1.6/1.7)"] --> DuckDB
    Inv["Service Inventory YAML"] --> DuckDB
    AST["Optional AST / py-tree-sitter Plugin"] --> DuckDB
    DuckDB --> Correlate["Tiered Wire-to-Disk Correlation"]
    DuckDB --> Risk["Mosca HNDL Risk Engine"]
    DuckDB --> Diff["Scan-to-Scan Drift Diff"]
    Correlate --> Export["CycloneDX 1.7 / 1.6 CBOM"]
    Risk --> Report["Markdown + Standalone HTML Dashboard"]
    Diff --> Gate["CI Policy Gate (exit 0 / 2)"]
```

## Two-Pass Probe & RFC 7685 Middlebox Disambiguation

```mermaid
flowchart TD
    P1["Pass 1: Classical TLS / SSH"] -->|"status == ok"| P2["Pass 2: Hybrid PQC Probe"]
    P1 -->|"tls_alert + --probe-pqc"| P2Only["Direct CNSA 2.0 Probe (PQC-only server)"]
    P1 -->|"connect/timeout/reset"| Err["ERROR"]
    P2 -->|"TLS 1.3 non-CNSA-2.0 group"| Check1024["Secondary SecP384r1MLKEM1024 / MLKEM1024 Check"]
    P2 -->|"TLS 1.3 SecP384r1MLKEM1024 / MLKEM1024"| Grade["Independent KEX + Chain Auth Grading"]
    P2 -->|"TLS Alert"| Alert["pqc_rejected_tls_alert"]
    P2 -->|"timeout / reset / eof"| Ctrl["Pass 2b: RFC 7685 Padded Classical ClientHello"]
    Ctrl -->|"timeout / reset / eof"| MTU["middlebox_mtu_intolerance"]
    Ctrl -->|"server_hello / tls_alert / handshake_other"| DPI["pqc_codepoint_intolerance"]
    Ctrl -->|"other"| Inc["inconclusive"]
```

### Why RFC 7685 Padded Classical Control Probes Matter

A hybrid `X25519MLKEM768` TLS 1.3 ClientHello spans ~1,529 bytes (exceeding a single standard 1,500-byte Ethernet MTU frame). When Pass 2 stalls or resets after a classical Pass 1 succeeded, teams cannot tell from a naive probe whether a firewall is dropping oversized/fragmented packets or actively resetting unrecognized PQC `key_share` group IDs (`0x11eb`, `0x11ec`, `0x11ed`).

`internal/tlsprobe/rawhello.go` constructs a valid RFC 8446 TLS 1.3 ClientHello containing:
- A fresh ephemeral X25519 key share (`crypto/ecdh.X25519()`)
- Classical-only `supported_groups` and `signature_algorithms` (zero PQC codepoints)
- SNI omitted automatically when the target is an IP literal (RFC 6066)
- RFC 7685 `padding` extension (`0x0015`) sized to `max(pass2_client_hello_bytes, 1600)` bytes (capped at `8192`)

### Go 1.27 `crypto/tls` Notes

- `crypto/tls.CurveID` includes `SecP256r1MLKEM768` (`4587`), `X25519MLKEM768` (`4588`), `SecP384r1MLKEM1024` (`4589`), and `MLKEM1024` (`514`).
- `crypto/tls.SignatureScheme` includes `MLDSA44` (`0x0904`), `MLDSA65` (`0x0905`), and `MLDSA87` (`0x0906`).
- Go 1.27 uses a fixed internal `curvePreferenceOrder()` that ranks `X25519MLKEM768` ahead of `SecP384r1MLKEM1024`. To test CNSA 2.0 `ML-KEM-1024` support reliably, `pqcmap` runs secondary handshakes probing `SecP384r1MLKEM1024` and then `MLKEM1024` individually whenever TLS 1.3 negotiates any non-CNSA-2.0 group (classical or ML-KEM-768 hybrid).
- Go 1.27 `crypto/tls` ignores `Config.CipherSuites` for TLS 1.3 and prefers `TLS_AES_128_GCM_SHA256` on hardware with AES-NI. When Pass 2 negotiates TLS 1.3 with a non-AES-256 cipher, `ProbeAES256Capability` sends a minimal raw TLS 1.3 ClientHello offering only `TLS_AES_256_GCM_SHA384` (`0x1302`) and records `pass2_pqc.aes256_gcm_supported`. Strict CNSA 2.0 server enforcement still requires negotiating `TLS_AES_256_GCM_SHA384` directly (as demonstrated by `pqc-cnsa2-proxy` running OpenSSL 3.5.10).

### SSH Zero-Auth Probing

`internal/sshprobe` uses a two-layer exchange:
1. `CaptureKEXInit` exchanges banners (identifying as `SSH-2.0-pqcmap-<version>`) and a minimal client `SSH_MSG_KEXINIT` (type 20) with strict framing caps (max 32 pre-banner lines, 255-byte line cap (257 bytes incl. CRLF), 8 KiB pre-banner cap, 65,536-byte packet cap) to record all advertised RFC 4253 name-lists.
2. `golang.org/x/crypto/ssh.NewClientConn` completes Pass 1 (classical KEX) and Pass 2 (`mlkem768x25519-sha256`), returning sentinel `errHostKeyCaptured` inside `HostKeyCallback` immediately after recording host-key type, bit size, and SHA-256 fingerprint. **Zero user authentication requests are ever transmitted.**

## `pqcmap.scan.v1` NDJSON Schema

Each line emitted by `pqcmap scan` is a self-contained JSON object (`schema_version: "pqcmap.scan.v1"`). All slice fields (`sans`, advertised SSH algorithm lists, `cnsa2_gaps`, `notes`) are sorted and deduplicated by `Normalize()`. Raw PEM chains are omitted unless `--include-pem` is passed.

Top-level fields: `schema_version`, `scan_id`, `scanned_at`, `scanner_version`, `endpoint_key`, `target`, `pass1_classical`, `pass2_pqc` (when `--probe-pqc`), `certificates[]` (includes `der_bytes`, `sha256`, `spki_sha256`, OIDs), and `grading` (`kex_grade`, `auth_grade`, `chain_auth_grade`, `pqc_readiness`, `cnsa2_compliant`, `cnsa2_gaps`, `middlebox_status`, `notes`).

## Grading Invariants

| `pqc_readiness` | Condition |
| :--- | :--- |
| `BLOCKED_MIDDLEBOX` | `middlebox_mtu_intolerance`, `pqc_codepoint_intolerance`, `downgrade_detected`, or `pqc_rejected_tls_alert` |
| `CNSA_2_0_READY` | `kex_grade == CNSA_2_0` AND `chain_auth_grade == CNSA_2_0` AND `chain_verified == true` (or verified SSH host key) AND `cnsa2_compliant == true` (TLS 1.3 + `SecP384r1MLKEM1024` + `TLS_AES_256_GCM_SHA384` + full-chain `ML-DSA-87`) |
| `HYBRID_NIST_FULL` | Both KEX and weakest-link chain authentication are NIST PQC/hybrid, with `chain_verified == true` (or verified SSH host key), without meeting every strict CNSA 2.0 requirement |
| `PARTIAL_KEX_ONLY` | Hybrid/PQC KEX active, while leaf or any intermediate/root cert remains classical (or PQC TLS chain is unverified) |
| `PARTIAL_AUTH_ONLY` | PQC certificate chain active with `chain_verified == true` (or verified SSH host key) without hybrid/PQC KEX (unverified PQC TLS chains fall through to `NONE`) |
| `NONE` | Both KEX and authentication remain classical |
| `ERROR` | Pass 1 discovery failed or protocol unsupported |

## DuckDB Schema

Immutable snapshot tables in `analyzer/src/pqcmap_cbom/db.py`:
- `scans`, `wire_observations`, `cert_chain_entries` (including `der_bytes`)
- `cbom_imports`, `cbom_assets`
- `service_inventory`
- `ast_findings`
- `correlations` (`matched`, `shadow_wire_crypto`, `dormant_disk_crypto`)
- `risk_assessments`
- Analytical views: `v_latest_wire`, `v_shadow_wire_crypto`, `v_dormant_disk_crypto`, `v_hndl_priority_queue`

## Mosca HNDL Risk Formula

PQCMap evaluates Mosca's inequality using service inventory inputs (or defaults `X=5`, `Y=2`, horizon `2030`):

$$X + Y > Z$$

where $X$ is data retention lifetime (years), $Y$ is migration lead time (years), and $Z = \max(0, \text{crqc\_horizon\_year} - \text{current\_year})$.

- Classical KEX with $X + Y > Z$ (or `crqc_horizon_year <= current_year`) on `internet`/`dmz` exposure or `nss`/`hva` systems scores `CRITICAL`.
- `BLOCKED_MIDDLEBOX` is evaluated **after** underlying cryptographic HNDL risk and may only **escalate** severity (floor of `HIGH` on `internet`/`dmz`/`nss`/`hva`, `MEDIUM` otherwise)—it never downgrades a `CRITICAL` classical KEX endpoint.
- `PARTIAL_KEX_ONLY` scores `MEDIUM` because hybrid KEX already mitigates passive Harvest-Now-Decrypt-Later confidentiality capture; authentication migrates on CNSA 2.0 (`2027`/`2030`) and OMB M-26-15 (`Dec 31, 2031`) schedules.
- Full CNSA 2.0 and hybrid NIST full endpoints score `LOW`.

## CycloneDX 1.6 & 1.7 Export

`export_cbom.py` merges wire protocol/algorithm/certificate components, ingested `cbomkit-theia` assets, and linked AST source-to-sink `evidence.occurrences`, attaching `pqcmap:*` metadata properties and dependency edges. Down-level `1.6` exports apply a `$ref`-resolved positive allowlist projection from `bom-1.6.schema.json` (including `licenses`, `pedigree`, `modelCard`, `externalReferences`, `hashes`, and mapping 1.7 `relatedCryptographicAssets` back to 1.6 ref fields). Every export is validated offline against the bundled official CycloneDX JSON Schema (`bom-1.7.schema.json` or `bom-1.6.schema.json`, plus `cryptography-defs.schema.json`, `spdx.schema.json`, and `jsf-0.82.schema.json`) with closed RFC 3339 `date-time` (valid offset bounds) and RFC 3987 §2.2 `iri-reference` format checkers before writing to disk.
