# PQCMap Architecture & Wire Specifications

This document captures the technical design, wire protocol probes, schemas, and scoring formulas behind PQCMap. For day-to-day operator guidance, see [migration-playbook.md](migration-playbook.md) and [cli-reference.md](cli-reference.md).

## System Overview

```mermaid
flowchart LR
    Targets["Targets / CIDR / File / Stdin"] --> Scanner["pqcmap (Go 1.27, CGO_ENABLED=0)"]
    Scanner -->|"Pass 1: TLS / SSH / QUIC / STARTTLS"| Wire["Target Endpoints"]
    Scanner -->|"Pass 2: Hybrid ML-KEM + ML-DSA"| Wire
    Scanner -->|"Pass 2b: RFC 7685 / Reverse-Order"| Wire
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
    Ctrl -->|"timeout / reset / eof"| Rev["Reverse-Order Verification (cooldown -> padded first -> ~200 B sanity)"]
    Rev -->|"padded ok OR sanity fail"| IPS["stateful_ips_rate_limit (preserves Pass 1)"]
    Rev -->|"padded drop + sanity ok"| MTU["middlebox_mtu_intolerance"]
    Ctrl -->|"server_hello / tls_alert / handshake_other"| DPI["pqc_codepoint_intolerance"]
    Ctrl -->|"other"| Inc["inconclusive"]
```

### Why RFC 7685 Padded Classical Control Probes & Reverse-Order Verification Matter

A hybrid `X25519MLKEM768` or `SecP384r1MLKEM1024` TLS 1.3 ClientHello spans ~1,539–1,544 bytes in the lab (exceeding a single standard 1,500-byte Ethernet MTU frame). When Pass 2 stalls or resets after a classical Pass 1 succeeded, teams cannot tell from a naive probe whether a firewall is dropping oversized/fragmented packets, actively resetting unrecognized PQC `key_share` group IDs (`0x11eb`, `0x11ec`, `0x11ed`), or simply throttling repeated handshakes.

`internal/tlsprobe/rawhello.go` constructs a valid RFC 8446 TLS 1.3 ClientHello containing:
- A fresh ephemeral X25519 key share (`crypto/ecdh.X25519()`)
- Classical-only `supported_groups` and `signature_algorithms` (zero PQC codepoints)
- SNI omitted automatically when the target is an IP literal (RFC 6066)
- RFC 7685 `padding` extension (`0x0015`) sized to `max(pass2_client_hello_bytes, 1600)` bytes (capped at `8192`)

On Pass-2/control-probe drops (`timeout`/`reset`/`eof`, `dial_timeout`/`dial_reset`, or when `--reverse-order-probe` is enabled), `runReverseOrderVerification` in `internal/tlsprobe/probe.go` eliminates false MTU verdicts from stateful IPS rate-limiting:
1. Waits `--verify-cooldown` (default `1s`, clamped to at most `remaining / 3` of the target budget).
2. Sends the padded-classical RFC 7685 `ControlProbe` **first** (`control_probe_first: true`). If it succeeds (`server_hello`, `tls_alert`, or `handshake_other`), the earlier failure was transient throttling → `stateful_ips_rate_limit` (`reverse_order_verified: true`).
3. If the padded probe fails transport, sends a fast unpadded classical sanity probe (~200 B). If the unpadded probe succeeds after a padded post-write drop, MTU intolerance is confirmed → `middlebox_mtu_intolerance` (`reverse_order_verified: true`); if the unpadded probe also fails transport, classifies `stateful_ips_rate_limit` (`reverse_order_verified: true`).
4. `stateful_ips_rate_limit` is non-blocking: grading preserves Pass-1 classical readiness while recording a CNSA 2.0 gap because Pass 2 could not complete.

### Pure Go 1.27 QUIC v1 / HTTP/3 Probing (`internal/quicprobe`)

`quic://` and `h3://` (`:443`/UDP) execute a pure Go 1.27 QUIC v1 TLS 1.3 handshake built on `crypto/tls.QUICClient` over a connected UDP socket (`internal/quicprobe/{probe,control}.go` and `internal/quicwire/{crypto,framer}.go`) with zero HTTP/3 frames transmitted:
- **Multi-packet RFC 9000 §14.1 Initials:** Client Initial datagrams are segmented and padded to exactly `MaxInitialDatagramSize` (`1200` B).
- **Encrypted ACKs lifting 3× anti-amplification:** `quicwire.AckTracker` (`MaxTrackedAckPNs = 256`, `MaxAckEncodedRanges = 32`, `MaxAckFrameBytes = 256`) emits encrypted Initial and Handshake ACKs so servers validate the client address and lift RFC 9000 §8.1 3× anti-amplification limits—allowing ~22 KB `ML-DSA-87` certificate chains to finish cleanly.
- **Retry & Version Negotiation:** Accepts at most `1` verified RFC 9001 §5.8 Retry (`maxRetryTokenLen = 512`) and validates Version Negotiation CIDs before any authenticated server Initial/Retry.
- **QUIC middlebox verdicts:**
  - `quic_anti_amplification_stall` — timeout after the server sent `ServerHello` or server `CRYPTO` data with `retryCount == 0` and `rxBytes <= 3 * txBytes + 1200`.
  - `quic_udp_fragmentation_drop` — zero received datagrams and a 2-datagram padded classical QUIC Initial control probe (`2 × 1,200 B = 2,400 B`) hits `timeout`/`reset`/`eof` (if the classical control probe succeeds, classifies `pqc_codepoint_intolerance`).
- **Secondary probes:** Mirrors TLS 1.3 secondary `SecP384r1MLKEM1024`/`MLKEM1024` and `TLS_AES_256_GCM_SHA384` capability checks.

### Zero-Auth STARTTLS Probing (`internal/starttls`)

`smtp://` (`:25`/`587`), `imap://` (`:143`), `ldap://` (`:389`), and `postgres://` / `postgresql://` (`:5432`) execute plaintext negotiation before handing the live socket to `tlsprobe`:
- **Zero authentication:** Issues only protocol greeting/capability/STARTTLS (or PostgreSQL `SSLRequest`) frames; never transmits credentials.
- **CVE-2011-0411 trailing-byte rejection:** Fails closed with `ErrProtocol` (`starttls_protocol_error`) if pipelined bytes remain buffered after the server's upgrade acceptance (`br.Buffered() != 0` on SMTP/IMAP/LDAP; 2-byte stack read on PostgreSQL).
- **Cumulative wire budgets:** Pre-TLS plaintext bytes are capped at `64 KiB` read / `16 KiB` write (`MaxLDAPBERBytes = 4096` definite-length BER outer TLV cap) and carried into the outer TLS `BoundedConn` via `wireguard.WrapWithPriorUsage`. Pass-1 `starttls_unsupported` / `starttls_protocol_error` statuses skip Pass 2 and grade `ERROR`.

### Go 1.27 `crypto/tls` Notes

- `crypto/tls.CurveID` includes `SecP256r1MLKEM768` (`4587`), `X25519MLKEM768` (`4588`), `SecP384r1MLKEM1024` (`4589`), and `MLKEM1024` (`514`).
- `crypto/tls.SignatureScheme` includes `MLDSA44` (`0x0904`), `MLDSA65` (`0x0905`), and `MLDSA87` (`0x0906`).
- Go 1.27 uses a fixed internal `curvePreferenceOrder()` that ranks `X25519MLKEM768` ahead of `SecP384r1MLKEM1024`. To test CNSA 2.0 `ML-KEM-1024` support reliably, `pqcmap` runs secondary handshakes probing `SecP384r1MLKEM1024` and then `MLKEM1024` individually whenever TLS 1.3 negotiates any non-CNSA-2.0 group (classical or ML-KEM-768 hybrid).
- Go 1.27 `crypto/tls` ignores `Config.CipherSuites` for TLS 1.3 and prefers `TLS_AES_128_GCM_SHA256` on hardware with AES-NI. When Pass 2 negotiates TLS 1.3 with a non-AES-256 cipher, `ProbeAES256Capability` sends a minimal raw TLS 1.3 ClientHello offering only `TLS_AES_256_GCM_SHA384` (`0x1302`) and records `pass2_pqc.aes256_gcm_supported`. Strict CNSA 2.0 server enforcement still requires negotiating `TLS_AES_256_GCM_SHA384` directly (as demonstrated by `pqc-cnsa2-proxy` running OpenSSL 3.5.10).

### SSH Zero-Auth Probing

`internal/sshprobe` uses a two-layer exchange:
1. `CaptureKEXInit` exchanges banners (identifying as `SSH-2.0-pqcmap-<version>`) and a minimal client `SSH_MSG_KEXINIT` (type 20) with strict framing caps (max 32 pre-banner lines, 255-byte line cap (257 bytes incl. CRLF), 8 KiB pre-banner cap, 65,536-byte packet cap) to record all advertised RFC 4253 name-lists—including NIST-curve RFC 10042 hybrids (`mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`) in `pass1_classical.ssh.server_kex_advertised`, which record `pass2_pqc.status: "advertised_only"` without falsely promoting `kex_grade` above the negotiated KEX.
2. `golang.org/x/crypto/ssh.NewClientConn` completes Pass 1 (classical KEX) and Pass 2 (`mlkem768x25519-sha256`), returning sentinel `errHostKeyCaptured` inside `HostKeyCallback` immediately after recording host-key type, bit size, and SHA-256 fingerprint. **Zero user authentication requests are ever transmitted.**

## Shared Wire, Policy & Safe-File Primitives

To avoid parallel protocol parsers, duplicated error classifiers, policy drift, or divergent OS containment logic across probes and lab simulators, PQCMap consolidates six shared internal packages:

- **`internal/nistpolicy`** (mirrored byte-identically by `analyzer/src/pqcmap_cbom/nist_policy.py` and `packaging/nist-transition-policy.json`) — Air-gapped, date-aware NIST Cryptographic Algorithm Transition Timelines evaluator (`--as-of YYYY-MM-DD`, optional bounded `<= 256 KiB` `O_NOFOLLOW` `--nist-policy <path>`). Enforces the Dec 31, 2027 disallowance deadline on standalone `<384`-bit ECC (`CLASSICAL_DEPRECATED` for `P-256`, `Ed25519`, `X25519`, `curve25519-sha256*`, `ecdh-sha2-nistp256`, `ssh-ed25519*`, `ecdsa-sha2-nistp256*`) while preserving SP 800-56C / SP 800-135 / RFC 10042 PQ/T hybrids (`acceptable_hybrid`, `hybrid_exception_applied: true`) past `2027-12-31`.

- **`internal/wireguard`** — Tier-0 per-connection wire bounds and cross-OS error classification (`BoundedConn`, `BoundedPacketConn` via `NewBoundedUDPConn` / `NewBoundedPacketConn`, `WrapWithPriorUsage`, `IsWireLimitErr`, `TargetBudget`, and `neterr.go`: `ClassifyNetErr`, `IsNetResetErr`, `IsNetRefusedErr`, `HasTimeoutNetErr`). Normalizes Unix errnos (`ECONNRESET`, `EPIPE`, `ECONNABORTED`, `ECONNREFUSED`) and Windows Winsock codes (`WSAECONNABORTED` `10053`, `WSAECONNRESET` `10054`, `WSAECONNREFUSED` `10061`) plus recursive single/multi-error timeout unwrapping across `internal/tlsprobe`, `internal/quicprobe`, `internal/sshprobe`, and `internal/starttls`.
- **`internal/tlswire`** — TLS record/ClientHello/ServerHello parsing, PQC/CNSA 2.0 group-codepoint predicates, ClientHello cipher/group rewriters, and bounded record reading (`MaxTLSPlaintextRecordLen = 16384`, `MaxServerHelloLen = 256 KiB`, `MaxClientHelloRecords = 64`), shared by `internal/tlsprobe`, `internal/quicprobe`, and `lab/simulators/cmd/labserver`.
- **`internal/quicwire`** — QUIC v1 varint, packet header, `CRYPTO`/`ACK`/`Retry`/Version-Negotiation framing, and RFC 9001 Initial packet protection, shared by `internal/quicprobe` and `lab/simulators/cmd/labserver/quic.go`.
- **`internal/safefile`** — Cross-platform symlink-safe, regular-file-only helpers (`OpenRegularReadOnly`, `ReadRegularDirFiles`, `ReadRegularFileBounded`, `WriteAtomicFile`, `MkdirAllNoFollow`, `MkdirAllNoFollowExactMode`, `SyncDir`), shared by `internal/x509diag`, `internal/redact`, `internal/target`, `lab/simulators/cmd/labpki`, and `lab/simulators/cmd/labserver`.
- **`internal/starttls`** — Zero-auth plaintext-to-TLS upgrade and framing helpers (`Upgrade`, `NewDialFn`, `ClassifyErr`, `ReadStrictCRLFLine`) enforcing CVE-2011-0411 trailing-byte rejection across SMTP, IMAP, LDAP, and PostgreSQL, shared with `lab/simulators/cmd/labserver/starttls.go`.

## `pqcmap.scan.v1` NDJSON Schema

Each line emitted by `pqcmap scan` is a self-contained JSON object (`schema_version: "pqcmap.scan.v1"`). All slice fields (`sans`, advertised SSH algorithm lists, `cnsa2_gaps`, `notes`) are sorted and deduplicated by `Normalize()`. Raw PEM chains are omitted unless `--include-pem` is passed.

Top-level fields (`internal/schema/record.go`): `schema_version`, `scan_id`, `scanned_at`, `scanner_version`, `redacted` (`omitempty`), `endpoint_key`, `target`, `pass1_classical`, `pass2_pqc` (when `--probe-pqc`), `certificates[]`, and `grading` (`kex_grade`, `auth_grade`, `chain_auth_grade`, `pqc_readiness`, `cnsa2_compliant`, `cnsa2_gaps`, `middlebox_status`, `nist_transition` (`omitempty`), `notes`).

Structured chain, probe, and certificate fields:
- `pass1_classical.tls.chain_diagnostics[]` — sorted closed-enum codes from `internal/x509diag`: `expired`, `not_yet_valid`, `untrusted_root`, `missing_intermediate`, `hostname_mismatch`, `self_signed`, `weak_leaf_signature`, `weak_intermediate_signature`, `weak_root_signature`, `policy_or_eku_mismatch`.
- `pass2_pqc.{status, reverse_order_verified, control_probe_first, quic_initial_datagrams, quic_initial_bytes, quic_retry_count}` (`omitempty`; `status: "advertised_only"` when a server advertises NIST-curve RFC 10042 SSH hybrids in `pass1_classical.ssh.server_kex_advertised` without active negotiation).
- `grading.nist_transition.{effective_as_of, policy_source, kex_status, auth_status, chain_auth_status, overall_status, earliest_disallow_after, hybrid_exception_applied}` (`omitempty`; `policy_source` is a closed enum `"embedded_nist_csrc_2026_12"` or `"custom_override"` so local file paths never leak into NDJSON, CBOMs, or dashboards).
- `certificates[].{der_bytes, sha256, spki_sha256, public_key_oid, signature_oid, key_usage, ext_key_usage, is_ca, is_self_signed}`.

## Grading Invariants

| `pqc_readiness` | Condition |
| :--- | :--- |
| `BLOCKED_MIDDLEBOX` | `middlebox_mtu_intolerance`, `pqc_codepoint_intolerance`, `downgrade_detected`, `pqc_rejected_tls_alert`, `quic_udp_fragmentation_drop`, or `quic_anti_amplification_stall` |
| `CNSA_2_0_READY` | `kex_grade == CNSA_2_0` AND `chain_auth_grade == CNSA_2_0` AND `chain_verified == true` (or verified SSH host key) AND `cnsa2_compliant == true` (TLS 1.3 + `SecP384r1MLKEM1024` + `TLS_AES_256_GCM_SHA384` + full-chain `ML-DSA-87`) |
| `HYBRID_NIST_FULL` | Both KEX and weakest-link chain authentication are NIST PQC/hybrid, with `chain_verified == true` (or verified SSH host key), without meeting every strict CNSA 2.0 requirement |
| `PARTIAL_KEX_ONLY` | Hybrid/PQC KEX active, while leaf or any intermediate/root cert remains classical (or PQC TLS chain is unverified) |
| `PARTIAL_AUTH_ONLY` | PQC certificate chain active with `chain_verified == true` (or verified SSH host key) without hybrid/PQC KEX (unverified PQC TLS chains fall through to `NONE`) |
| `NONE` | Both KEX and authentication remain classical |
| `ERROR` | Pass 1 discovery failed, `wire_limit_exceeded`, `starttls_unsupported`, `starttls_protocol_error`, or protocol unsupported |

*Note:* `stateful_ips_rate_limit` is non-blocking—it preserves Pass-1 classical readiness while adding a CNSA 2.0 gap so readiness cannot be overstated. Defensive `wire_limit_exceeded` aborts never emit `BLOCKED_MIDDLEBOX`.

## DuckDB Schema

Immutable snapshot tables in `analyzer/src/pqcmap_cbom/db.py`:
- `scans`, `wire_observations`, `cert_chain_entries` (including `der_bytes`)
- `cbom_imports`, `cbom_assets`
- `service_inventory`
- `ast_findings`
- `correlations` (`matched`, `shadow_wire_crypto`, `dormant_disk_crypto`, `unverified_single_scan`, `excluded_non_server`)
- `risk_assessments`
- Analytical views: `v_latest_wire`, `v_shadow_wire_crypto`, `v_dormant_disk_crypto`, `v_hndl_priority_queue`

### Dormancy Filtering & Stateless Redaction Parity

`correlate.py` applies two false-positive safeguards before marking an unmatched CBOM key/certificate as `dormant_disk_crypto`:
- **EKU-aware & CA-aware exclusion:** Certificates with `is_ca == true` or CA-only key usage (`keyCertSign`/`cRLSign`) emit `excluded_non_server` (`excluded_ca_cert`), and certificates carrying EKUs without `serverAuth`/`anyExtendedKeyUsage` (e.g., `clientAuth`, `codeSigning`, `emailProtection`, `timeStamping`, `ocspSigning`) emit `excluded_non_server` (`excluded_non_server_eku`). Directly linked `related-crypto-material` inherits the exclusion only when *all* directly linked certs are excluded.
- **Multi-scan absence (`--min-dormant-scans`, default `2`):** Quantum-vulnerable unmatched assets are only promoted to `dormant_disk_crypto` after remaining absent across `N` consecutive scans sharing the same `redacted` state; otherwise they record `unverified_single_scan`.

Both Go (`internal/redact`) and Python (`pqcmap_cbom.redact`) share a stateless, domain-separated HMAC-SHA256 (`HMAC-SHA256(key, domain || 0x00 || data)`) contract producing byte-for-bit identical tokens, RFC 2544/3849 IPs, 32-byte digest pseudonyms (`DigestBytes` with 4-byte keyed sentinels), 32-hex serials, month-coarsened dates, and RFC 5612 documentation PEN OIDs (`1.3.6.1.4.1.32473.*`).

## Mosca HNDL Risk Formula

PQCMap evaluates Mosca's inequality using service inventory inputs (or defaults `X=5`, `Y=2`, horizon `2030`):

$$X + Y > Z$$

where $X$ is data retention lifetime (years), $Y$ is migration lead time (years), and $Z = \max(0, \text{crqc\_horizon\_year} - \text{current\_year})$.

- Classical KEX with $X + Y > Z$ (or `crqc_horizon_year <= current_year`) on `internet`/`dmz` exposure or `nss`/`hva` systems scores `CRITICAL`.
- `BLOCKED_MIDDLEBOX` is evaluated **after** underlying cryptographic HNDL risk and may only **escalate** severity (floor of `HIGH` on `internet`/`dmz`/`nss`/`hva`, `MEDIUM` otherwise)—it never downgrades a `CRITICAL` classical KEX endpoint.
- `PARTIAL_KEX_ONLY` scores `MEDIUM` because hybrid KEX already mitigates passive Harvest-Now-Decrypt-Later confidentiality capture; endpoints carrying standalone `<384`-bit ECC leaf/host keys add `NIST_2027_SUB384_ECC_DISALLOW` (`MEDIUM` `48`/`56` through `2027-12-31`), and any endpoint evaluated as `nist_status == disallowed` (including standalone `<384`-bit ECC on/after `2028-01-01`) automatically escalates to a floor of **`HIGH` (`>= 74`)**.
- Full CNSA 2.0 and hybrid NIST full endpoints score `LOW`.

## CycloneDX 1.6 & 1.7 Export

`export_cbom.py` merges wire protocol/algorithm/certificate components (including RFC 10042 SSH hybrid OIDs for `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, and `mlkem1024nistp384-sha384`), ingested `cbomkit-theia` assets, and linked AST source-to-sink `evidence.occurrences`, attaching `pqcmap:*` metadata properties (including `pqcmap:nist_overall_status`, `pqcmap:nist_kex_status`, `pqcmap:nist_auth_status`, `pqcmap:nist_chain_auth_status`, `pqcmap:nist_disallow_after`, `pqcmap:nist_hybrid_exception`, `pqcmap:nist_as_of`, and `pqcmap:nist_policy_source`) and dependency edges. Protocol types map via `_cdx_protocol_type`: `"quic"` exports as `"quic"` in CycloneDX `1.7` and `"other"` in `1.6`; `"ssh"` exports as `"ssh"`; and TLS-bearing TCP protocols (`tls`, `smtp`, `imap`, `ldap`, `postgres`) export as `"tls"`. Down-level `1.6` exports apply a `$ref`-resolved positive allowlist projection from `bom-1.6.schema.json` (including `licenses`, `pedigree`, `modelCard`, `externalReferences`, `hashes`, and mapping 1.7 `relatedCryptographicAssets` back to 1.6 ref fields). Every export is validated offline against the bundled official CycloneDX JSON Schema (`bom-1.7.schema.json` or `bom-1.6.schema.json`, plus `cryptography-defs.schema.json`, `spdx.schema.json`, and `jsf-0.82.schema.json`) with closed format checkers before writing to disk: RFC 3339 `date` and `date-time` (valid offset bounds), RFC 3987 §2.2 `iri-reference`, RFC 3986 ASCII `uri`, and RFC 6531 / 5322 / 5890–5893 IDNA2008 `idn-email` (including U-label/A-label normalization, disallowed ranges, and RFC 5893 BiDi rules).
