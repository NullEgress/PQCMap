# PQCMap Migration Playbook (NSA PP-26-4956 Six Priority Actions)

This reusable operator and engineering playbook translates public guidance from the **NSA December 2, 2026 Advisory (`PP-26-4956`)**, **CNSA 2.0**, **OMB M-26-15**, and **EO 14412** into practical discovery, migration, troubleshooting, and CI verification steps using `pqcmap` and `pqcmap-cbom`. *(Engineering reference guide only — not legal advice or formal compliance certification.)*

---

## Action 1 — Inventory Where Cryptography Is Currently Used

Combine active wire observation, disk/container CBOM scanning, and source-code AST analysis so nothing hides on the wire or in unused images.

```bash
# 1. Safe rate-limited wire discovery (zero SSH auth attempts, default SHA-256 hashes only)
pqcmap scan --probe-pqc \
  --rate 10 --concurrency 8 --per-host-concurrency 1 \
  --exclude 198.51.100.0/24 \
  -f targets.txt \
  --scan-id baseline-$(date +%Y%m%d) \
  -o scans/baseline.jsonl

# 2. Filesystem / container image CBOM via cbomkit-theia
docker run --rm --network none \
  -v "$PWD/etc-ssl:/scan:ro" \
  ghcr.io/cbomkit/cbomkit-theia:latest dir /scan > scans/theia.cbom.json

# 3. Correlate wire + disk + service inventory + optional AST source scan in DuckDB
pqcmap-cbom --db pqcmap.duckdb ingest-wire scans/baseline.jsonl
pqcmap-cbom --db pqcmap.duckdb ingest-cbom scans/theia.cbom.json --import-id prod-theia
pqcmap-cbom --db pqcmap.duckdb load-inventory inventory.yaml
pqcmap-cbom --db pqcmap.duckdb ast-scan ./app-repo --service edge-gateway
pqcmap-cbom --db pqcmap.duckdb correlate --crqc-horizon-year 2030

# 4. Generate redacted executive dashboard & unified CycloneDX 1.7 CBOM
pqcmap-cbom --db pqcmap.duckdb export --spec-version 1.7 --redact -o out/unified.cdx-1.7.cbom.json
pqcmap-cbom --db pqcmap.duckdb report --format html --redact -o out/dashboard.html
```

**What to review first:** Filter the dashboard for `CRITICAL` / `HIGH` HNDL tiers, `shadow_wire_crypto` (live endpoints missing from disk/image CBOMs), and `dormant_disk_crypto` (legacy keys/certs on disk such as `RSA-1024` that can be retired rather than migrated).

---

## Action 2 — Upgrade TLS Services to TLS 1.3 with Approved Hybrid Profiles

TLS gives the broadest immediate HNDL risk reduction without re-architecting application authentication:

1. **Pre-flight middlebox check:** Verify targets return `middlebox_verdict: "none"` (not `middlebox_mtu_intolerance` or `pqc_codepoint_intolerance`) before enabling hybrid KEX behind legacy firewalls.
2. **Apply reference reverse-proxy configs:**
   - **Nginx (OpenSSL 3.5+/4.x):** [nginx-pqc.conf](../lab/configs/reverse-proxy/nginx-pqc.conf) — notice TLS 1.3 cipher selection requires `ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;`, because `ssl_ciphers` applies only to TLS 1.2 and earlier.
   - **HAProxy 3.1+:** [haproxy-pqc.cfg](../lab/configs/reverse-proxy/haproxy-pqc.cfg)
   - **Caddy (Go 1.24+/1.27):** [Caddyfile.pqc](../lab/configs/reverse-proxy/Caddyfile.pqc)
   - **GitLab Omnibus:** [gitlab-pqc.rb.snippet](../lab/configs/gitlab/gitlab-pqc.rb.snippet)
3. **Go 1.27 Server Caveat:** Go's `crypto/tls` ignores `Config.CipherSuites` for TLS 1.3 and prefers `TLS_AES_128_GCM_SHA256` on AES-NI CPUs. For strict CNSA 2.0 `TLS_AES_256_GCM_SHA384` enforcement, terminate TLS at an OpenSSL 3.5+/4.x proxy (as demonstrated by `pqc-cnsa2-proxy` in the air-gapped lab).
4. **Rollback:** Restore the previous classical TLS 1.3 group list (`X25519:secp384r1`) if client handshake error rates spike, and re-run `pqcmap scan --probe-pqc`.

---

## Action 3 — Establish PQC-Capable Certificate Authorities & Roots of Trust

Do not wait until 2030 to test internal PKI issuance, verification, and wire sizing:

1. Deploy an isolated test `ML-DSA-87` internal CA on any Linux VM or container with OpenSSL 3.5+/4.x using [init-mldsa-ca.sh](../lab/configs/mldsa-ca/init-mldsa-ca.sh).
2. Test full 3-tier chain verification (`Root -> Intermediate -> Leaf`) with `pqcmap scan --probe-pqc --ca-bundle mldsa87-root.pem`. Because `--ca-bundle` replaces OS default roots by default, add `--system-roots` (`--ca-bundle mldsa87-root.pem --system-roots`) when scanning mixed public and private PKI fleets.
3. Measure actual wire sizes: in the 14-endpoint PQCMap lab, the 2 `ML-DSA-87` certs sent on the wire (leaf + intermediate: `7,629 + 7,556 B`) totaled `15,185 B` DER (**8.4× larger** than the 2-cert `1,817 B` `RSA-2048` chain of `984 + 833 B`), and the full 3-tier graded chain including the `7,512 B` verified root CA totaled `22,697 B` (**12.5×** vs. 2-cert `RSA-2048`). Hybrid QUIC Initials also spanned `2` UDP datagrams totaling `2,400 B` (`ClientHello` `1,923 B`). Expect larger TLS `Certificate` flights and size proxy send buffers and load-balancer limits accordingly.

---

## Action 4 — Reissue Certificates & Re-Sign Software and Firmware

- **Prioritize NIST Dec 31, 2027 `< 384`-bit ECC Deprecation:** Standalone `P-256` (`ECDSA-256`) and `Ed25519` certificates and SSH host keys now grade `CLASSICAL_DEPRECATED` (disallowed after `2027-12-31` except for legacy verification). Approved PQ/T hybrid KEX (`X25519MLKEM768`, `SecP256r1MLKEM768`, RFC 10042 `mlkem768x25519-sha256`) stays NIST-acceptable past 2027 under **SP 800-56C / SP 800-135**—focus auth remediation on rotating standalone `P-256` / `Ed25519` certs and host keys to `ML-DSA-87` (or interim `P-384` / `RSA-3072+`) before `2027-12-31`.
- Prioritize migrating `PARTIAL_KEX_ONLY` endpoints with weakest-link classical intermediates or leaves (`chain_auth_grade` highlights any classical link in the chain, even if the leaf is `ML-DSA-87`).
- Simulate the post-2027 cutoff today in CI or analyst runs:
  ```bash
  pqcmap-cbom --db pqcmap.duckdb gate --as-of 2028-01-01 --fail-on NIST_DISALLOWED
  ```
- Track certificate rotations and upgrades across releases:
  ```bash
  pqcmap-cbom --db pqcmap.duckdb diff --base baseline-20261222 --new post-pki-20270301 -o diff.json
  ```
- For firmware, containers, and OS bootloaders, review `LMS`/`XMSS` or `ML-DSA-87` signing roadmaps with vendors using the sample checklist in [vendor-procurement-rubric.md](vendor-procurement-rubric.md) (`PQC-03`).

---

## Action 5 — Apply Vendor PQC Updates & Remediate Middleboxes

### OpenSSH Management Plane

Upgrade to OpenSSH 9.9+ (10.x recommended; `OpenSSH_10.6p2` verified in the lab) and deploy [10-pqc-hybrid.conf](../lab/configs/openssh/10-pqc-hybrid.conf) and [ssh_config.pqc](../lab/configs/openssh/ssh_config.pqc). Under NIST's **SP 800-56C / SP 800-135** clarification and **RFC 10042**, `mlkem768x25519-sha256` (as well as `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384`) remains NIST-acceptable (`acceptable_hybrid`) past `2027-12-31`. Meanwhile, standalone `ssh-ed25519` and `ecdsa-sha2-nistp256` host keys grade `CLASSICAL_DEPRECATED` (disallowed after `2027-12-31`)—rotate standalone SSH host keys to `ecdsa-sha2-nistp384` or `rsa-sha2-512` (`>= 3072`-bit) while tracking standardized `ML-DSA-87` SSH host-key auth (`OpenSSH 10.6p2` already exposes transitional `ssh-mldsa44-ed25519`).

> **Operational Note (`PerSourcePenalties` / `MaxStartups`):** OpenSSH 10.x enforces `PerSourcePenalties` by default against repeated unauthenticated disconnects from the same source IP (which `pqcmap`'s zero-auth `KEXINIT` probe triggers during rapid back-to-back sweeps). Keep `--rate` and `--per-host-concurrency 1` conservative against production bastions; only the air-gapped lab benchmark configs (`sshd-lab-*.conf`) set `PerSourcePenalties no` and `MaxStartups 100:30:200` for 20-iteration latency sampling.

### Middlebox Troubleshooting Runbook

| `middlebox_verdict` | Control Probe Status | Root Cause | Remediation |
| :--- | :--- | :--- | :--- |
| `middlebox_mtu_intolerance` | `timeout` / `reset` / `eof` (confirmed after unpadded sanity probe) | Firewall or VPN drops >1,500 B / fragmented ClientHello packets | Run [pmtu-check.sh](../lab/configs/reverse-proxy/pmtu-check.sh), verify ICMP Fragmentation Needed isn't dropped, enable `net.ipv4.tcp_mtu_probing=1`, upgrade tunnel MTU/MSS clamping |
| `pqc_codepoint_intolerance` | `server_hello` / `tls_alert` | DPI / IPS / TLS inspection appliance resets or rejects `0x11eb`/`0x11ec`/`0x11ed` group IDs | Upgrade DPI firmware to RFC/ML-KEM-aware release; bypass inspection temporarily only under compensating controls |
| `stateful_ips_rate_limit` | `server_hello` / `tls_alert` on reverse-order padded probe, or unpadded sanity also fails | Stateful IPS / rate-limiter throttled rapid back-to-back handshakes rather than dropping large packets (Pass-1 classical readiness is preserved) | Lower `--rate`, keep `--per-host-concurrency 1`, raise `--verify-cooldown`, and re-scan with `--reverse-order-probe` to confirm |
| `quic_udp_fragmentation_drop` | `timeout` / `reset` / `eof` on 2-datagram (`2,400 B`) classical QUIC Initial | Firewall or NAT drops multi-datagram UDP Initial flights (>1,200 B) for QUIC/HTTP3 PQC handshakes | Permit multi-datagram UDP `:443` Initial flows, check UDP PMTU/ICMPv6 Packet Too Big handling, and inspect stateful NAT session timers |
| `quic_anti_amplification_stall` | *(server sent ServerHello / CRYPTO, then stalled)* | Server stayed within RFC 9000 §8.1 3× anti-amplification budget (e.g., dropped encrypted ACKs) while transmitting a large PQC cert chain (such as ~22 KB ML-DSA-87) | Verify bidirectional UDP path does not drop client Handshake/Initial ACK packets, consider RFC 9001 Retry address validation, or reduce intermediate chain size |
| `pqc_rejected_tls_alert` | *(not needed)* | Server or terminator actively returned a TLS alert | Upgrade server TLS library (OpenSSL 3.5+/4.x or Go 1.24+/1.27) |
| `downgrade_detected` | *(not needed)* | Pass 2 negotiated a lower TLS version than Pass 1 | Investigate inline TLS terminator or load-balancer policy forcing TLS 1.2 |

---

## Action 6 — Isolate & Monitor What Cannot Yet Be Upgraded

1. Segment legacy/OT assets that cannot support hybrid KEX or PQC updates into restricted VLANs with allowlisted proxies terminating hybrid TLS 1.3 externally.
2. Add continuous regression gates in CI/CD so migrated services never silently regress:
   ```bash
   # Fail build (exit 2) on any KEX/auth regression or new middlebox block
   pqcmap-cbom --db pqcmap.duckdb gate --base-scan-id approved-baseline --fail-on REGRESSION
   pqcmap-cbom --db pqcmap.duckdb gate --fail-on MIDDLEBOX
   ```
3. Run scheduled read-only `pqcmap` sweeps and alert on `middlebox_changes`, `kex_regressions`, `auth_regressions`, and new `shadow_wire_crypto` endpoints.
