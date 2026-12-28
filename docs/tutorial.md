# PQCMap Plain-English Guide & Tutorial

New to post-quantum cryptography (PQC) or PQCMap? This guide explains **what problem PQCMap solves**, **why it matters today**, and walks through **how to use it step by step**—without burying you in jargon.

---

## 1. What Problem Does PQCMap Solve (and Why Does It Matter Now)?

Almost all encrypted web traffic (**HTTPS / TLS**) and remote server logins (**SSH**) rely on classical math (RSA and Elliptic Curves) that today's computers cannot break, but a future large-scale quantum computer will.

Even though that quantum computer is not here yet, there is an immediate threat called **Harvest-Now, Decrypt-Later (HNDL)**: an attacker can quietly record encrypted traffic *today*, store it until quantum computers arrive, and decrypt secrets that are still sensitive years from now (financial records, healthcare data, intellectual property, long-lived credentials, or defense communications).

When engineering teams start migrating to **Post-Quantum Cryptography (PQC)**, they usually run into four very practical headaches:

1. **Config files don't always match reality.** Load balancers, reverse proxies, CDNs, and forgotten servers often negotiate older TLS or SSH algorithms than what the team thought was configured.
2. **Turning on PQC can silently break firewalls and VPNs.** Post-quantum key shares are much larger than classical ones, pushing the first TLS handshake packet (`ClientHello`) past the standard `1,500`-byte Ethernet packet limit (MTU). Older firewalls and inspection appliances often drop or reset those packets—and standard error logs don't tell you whether the failure was caused by **packet size (MTU)** or a **DPI box blocking the new PQC algorithm code**.
3. **Half-finished upgrades look "done" on simple checklists.** Many servers enable post-quantum *key exchange* (protecting recorded traffic from HNDL) while still using classical RSA/ECDSA *certificates* for identity. Simple scanners just print "PQC: Yes" and hide the remaining certificate migration work.
4. **Live crypto vs. dormant keys on disk are disconnected.** Organizations often waste time planning migrations for old RSA-1024 keys sitting unused on disk (which should simply be deleted), while missing live network endpoints nobody documented ("shadow crypto").

**PQCMap solves all four in one workflow:**
- **`pqcmap`** (a single, zero-dependency Go binary) safely probes authorized **TLS**, **SSH**, **QUIC/HTTP3** (`quic://`, `h3://`), and zero-auth **STARTTLS** (`smtp://`, `imap://`, `ldap://`, `postgres://`) endpoints, grades **key exchange** and **verified certificate chains** independently, and automatically tests whether failures are **MTU packet-size drops**, **DPI algorithm resets**, or **IPS rate-limiting**.
- **`pqcmap-cbom`** (an optional offline Python + DuckDB analyzer) combines those live network scans with filesystem/container CBOMs (`cbomkit-theia`) and optional source-code AST scans to prioritize what to fix first, track progress over time, and generate a standalone HTML dashboard you can share safely with `--redact`.

---

## 2. Step-by-Step Tutorial

### Step 1: Run Your First Scan (30 Seconds)

Download a prebuilt `pqcmap` binary from GitHub Releases (or build with `make build-all`) and point it at any authorized TLS, SSH, QUIC/HTTP3, or STARTTLS endpoint:

```bash
pqcmap scan --probe-pqc tls://example.com:443
```

You can also probe UDP QUIC/HTTP3 (`quic://edge.example:443`, `h3://edge.example:443`) and plaintext-to-TLS STARTTLS services (`smtp://mail.example:587`, `imap://mail.example:143`, `ldap://dir.example:389`, `postgres://db.example:5432`) without sending any login credentials.

When run directly in a terminal, `pqcmap` displays a clean summary table automatically:

```text
ENDPOINT                READINESS         KEX                      AUTH (CHAIN)               MIDDLEBOX  LATENCY
tls://example.com:443   PARTIAL_KEX_ONLY  X25519MLKEM768 (TLS 1.3) ECDSA-256 (3 certs, verified)  none    18ms -> 22ms

  tls://example.com:443: requires CNSA 2.0 KEX (SecP384r1MLKEM1024/ML-KEM-1024; observed X25519MLKEM768); ...

Tip: pass --format json for full details, or -o scan.jsonl to save NDJSON for pqcmap-cbom.
```

Want to inspect every certificate fingerprint, negotiated cipher, ClientHello byte count, and control-probe field? Add `--format json` for pretty-printed JSON:

```bash
pqcmap scan --probe-pqc --format json tls://example.com:443
```

Need machine-readable streaming NDJSON (for `jq`, scripts, or `pqcmap-cbom`)? Piping stdout or passing `-o scan.jsonl` automatically emits compact NDJSON (or force it anytime with `--format ndjson`).

> **Note on SSH scans:** When you scan `ssh://your-server:22`, `pqcmap` reads only the server's public key-exchange advertisement and host key, then disconnects *before* any authentication step—no usernames, passwords, keys, or login lockout alerts are ever triggered.

---

### Step 2: How to Read the Readiness Grades

`pqcmap` never lumps everything into a vague "PQC: Yes/No" badge. Each endpoint receives three independent ratings:

| Field | What It Answers |
| :--- | :--- |
| **`KEX`** | Is the *key exchange* (which protects recorded traffic against HNDL) classical, NIST hybrid (`X25519MLKEM768`), or CNSA 2.0 (`SecP384r1MLKEM1024` / `ML-KEM-1024`)? |
| **`AUTH (CHAIN)`** | Is the *entire verified certificate chain* (leaf + intermediate + root) classical or post-quantum? Weakest link wins—a PQC leaf signed by a classical intermediate still flags the gap. |
| **`MIDDLEBOX`** | Did a firewall/VPN/DPI device interfere with the larger PQC handshake (`middlebox_mtu_intolerance`, `pqc_codepoint_intolerance`, `downgrade_detected`, `quic_udp_fragmentation_drop`, `quic_anti_amplification_stall`, `stateful_ips_rate_limit`, or `none`)? |

Those combine into one clear **`READINESS`** label:

- **`CNSA_2_0_READY`** — Full CNSA 2.0 profile verified end-to-end (`SecP384r1MLKEM1024`/`ML-KEM-1024` + verified `ML-DSA-87` chain + `TLS_AES_256_GCM_SHA384`).
- **`HYBRID_NIST_FULL`** — Both NIST hybrid/PQC key exchange and verified PQC certificates are active.
- **`PARTIAL_KEX_ONLY`** — Hybrid PQC key exchange is active (strong HNDL mitigation today!), while certificates/host keys are still classical. *This is the most common transitional state on modern TLS 1.3 and OpenSSH 9.9+/10.x servers.*
- **`PARTIAL_AUTH_ONLY`** — Verified PQC certificates are served, but key exchange is still classical.
- **`NONE`** — All classical (no PQC key exchange or verified PQC auth).
- **`BLOCKED_MIDDLEBOX`** — Classical Pass 1 worked, but Pass 2 PQC was dropped, reset, or downgraded by an inline network device. Check the `MIDDLEBOX` column to see whether to fix MTU/fragmentation or DPI policy.
- **`ERROR`** — Endpoint could not be reached or failed even the classical handshake.

> **What about `stateful_ips_rate_limit`?** Sometimes a firewall or IPS isn't choking on packet size at all—it just temporarily throttled back-to-back probes. When `pqcmap` sees a Pass-2 drop, reverse-order verification (`--reverse-order-probe` / `--verify-cooldown`) waits briefly and re-tests the large padded classical packet first. If that packet succeeds (or a tiny unpadded packet also gets throttled), it labels the result `stateful_ips_rate_limit` instead of `middlebox_mtu_intolerance` and keeps the Pass-1 classical readiness grade.

---

### Step 3: Safely Scan a Fleet You Own

Create a plain text file `targets.txt` listing authorized endpoints (blank lines and `#` comments are ignored):

```text
# Edge web proxies and SSH bastions
tls://app.internal.example:443
tls://api.internal.example:8443
ssh://bastion.internal.example:22
```

Run a gentle, rate-limited scan and save the results to disk:

```bash
pqcmap scan --probe-pqc \
  --rate 10 --concurrency 8 --per-host-concurrency 1 \
  --exclude 198.51.100.0/24 \
  --scan-id baseline-day1 \
  -f targets.txt \
  -o baseline.jsonl
```

**Good operational habits:**
- Keep `--per-host-concurrency 1` and a conservative `--rate` on production proxies, bastions, and sensitive OT segments.
- Use `--exclude` to hard-block fragile subnets or out-of-scope hosts before CIDR expansion.
- If your servers use a private internal CA, pass `--ca-bundle /path/to/internal-roots.pem` (a file or directory; repeatable). Note that `--ca-bundle` **replaces** your OS default roots by default—add `--system-roots` when scanning a mix of private internal and public CA certificates.
- If you plan to share raw scan output outside your team, add `--redact` right on `pqcmap scan` (for example, `pqcmap scan --probe-pqc --redact -f targets.txt -o baseline.jsonl`) to pseudonymize hostnames, IPs, certificate subjects/SANs/serials/digests, exact validity days, and private OIDs cleanly before the file ever hits disk. (Pass `--redact-key-file` or `PQCMAP_REDACT_KEY` to keep tokens consistent with `pqcmap-cbom`.)

---

### Step 4: Prioritize Risk & Build a Shareable Dashboard (`pqcmap-cbom`)

Once you have `baseline.jsonl`, load it into the offline Python + DuckDB analyzer to score HNDL risk, correlate against disk/container CBOMs and source code, and generate a standalone HTML dashboard:

```bash
# 1. Load your live network scan into a local DuckDB file
pqcmap-cbom --db my-audit.duckdb ingest-wire baseline.jsonl

# 2. (Optional) Add service metadata (internet-facing vs internal, data retention years)
pqcmap-cbom --db my-audit.duckdb load-inventory lab/inventory.yaml

# 3. (Optional) Correlate with a cbomkit-theia disk/container CBOM to spot shadow & dormant keys
pqcmap-cbom --db my-audit.duckdb ingest-cbom theia.cbom.json --import-id prod-disk

# 4. (Optional) Scan an application repo for pinned TLS 1.2 / hardcoded RSA calls
pqcmap-cbom --db my-audit.duckdb ast-scan ./my-app-repo --service edge-api

# 5. Run wire-to-disk correlation & Mosca HNDL risk tiering (CRITICAL / HIGH / MEDIUM / LOW)
pqcmap-cbom --db my-audit.duckdb correlate --crqc-horizon-year 2030

# 6. Export a unified schema-validated CycloneDX 1.7 CBOM and an HTML dashboard
#    Add --redact to deterministically replace real hostnames, IPs, and file paths before sharing!
pqcmap-cbom --db my-audit.duckdb export --spec-version 1.7 --redact -o unified.cdx-1.7.cbom.json
pqcmap-cbom --db my-audit.duckdb report --format html --redact -o dashboard.html
```

Open `dashboard.html` in any browser (it has zero external network dependencies and strict SHA-256 CSP protection). Look at three views first:
1. **`CRITICAL` / `HIGH` endpoints** — e.g., internet-facing classical TLS 1.2 or middleboxes blocking PQC handshakes.
2. **`shadow_wire_crypto`** — live endpoints seen on the network that had no matching artifact in your disk/container CBOM.
3. **`dormant_disk_crypto` (and `unverified_single_scan`)** — legacy keys/certs (such as unused `RSA-1024`) on disk that aren't serving live traffic and can be safely retired instead of migrated. On your very first scan, unmatched legacy keys appear as **`unverified_single_scan`** instead of `dormant_disk_crypto`: by default `pqcmap-cbom correlate` waits until a key is absent across **2 or more consecutive scans** (`--min-dormant-scans 2`) so a single missed target never causes a false retirement alert, and it automatically ignores CA certificates and non-server certificates (such as client-auth and code-signing certs).

---

### Step 5: Verify Your Migration & Prevent Regressions in CI

After upgrading a reverse proxy (see [nginx-pqc.conf](../lab/configs/reverse-proxy/nginx-pqc.conf), [haproxy-pqc.cfg](../lab/configs/reverse-proxy/haproxy-pqc.cfg), or [Caddyfile.pqc](../lab/configs/reverse-proxy/Caddyfile.pqc)) or OpenSSH server ([10-pqc-hybrid.conf](../lab/configs/openssh/10-pqc-hybrid.conf)), scan again and diff the two snapshots:

```bash
pqcmap scan --probe-pqc --scan-id after-upgrade -f targets.txt -o after.jsonl
pqcmap-cbom --db my-audit.duckdb ingest-wire after.jsonl
pqcmap-cbom --db my-audit.duckdb diff --base baseline-day1 --new after-upgrade -o diff.json
```

Need to share that before-and-after diff with another team or vendor? Add `--redact` (`pqcmap-cbom --db my-audit.duckdb diff --base baseline-day1 --new after-upgrade --redact -o diff.json`).

Add a CI/CD policy gate so a future config rollback never silently drops you back to classical crypto (exits `0` on pass, `2` on policy violation, `1` on runtime error):

```bash
pqcmap-cbom --db my-audit.duckdb gate \
  --base-scan-id baseline-day1 --scan-id after-upgrade \
  --fail-on REGRESSION
```

---

### Step 6: Try Everything Risk-Free in the Local Air-Gapped Lab

Want to see `CNSA_2_0_READY`, `HYBRID_NIST_FULL` (QUIC/HTTP3), zero-auth STARTTLS (`smtp`, `imap`, `ldap`, `postgres`), `PARTIAL_KEX_ONLY`, `BLOCKED_MIDDLEBOX` (MTU, DPI, and QUIC UDP fragmentation drops), `stateful_ips_rate_limit`, non-root OpenSSH hybrid KEX (`:2222`), baseline-to-migrated diffs, and live `cbomkit-theia` + mTLS EKU-exclusion correlation without touching any real infrastructure? Run the self-contained 14-endpoint Docker lab:

```bash
./scripts/run-pqcmap-lab.sh telemetry
```

Then open `lab/telemetry/lab_dashboard.html` in your browser to explore the complete measured results.

---

### Next Steps

- Dashboard badges & classification rules: [Glossary & Classification Guide](glossary.md)
- Full flag & subcommand reference: [CLI Reference](cli-reference.md)
- Step-by-step rollout & middlebox troubleshooting: [Migration Playbook](migration-playbook.md)
- Under-the-hood protocol & wire details: [Architecture](architecture.md)
