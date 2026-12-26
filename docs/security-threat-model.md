# PQCMap Security & Threat Model

## Purpose & Trust Boundaries

PQCMap is a read-only cryptographic discovery and risk-analysis toolkit designed for jump hosts, CI pipelines, and air-gapped National Security System (NSS) or enterprise enclaves. It separates active network probing (`pqcmap`) from offline correlation and reporting (`pqcmap-cbom`).

## Core Security Controls

1. **Zero-Authentication SSH Probing:** `internal/sshprobe` terminates every handshake inside `HostKeyCallback` using sentinel error `errHostKeyCaptured`. No username credentials, keys, passwords, or auth packets are ever transmitted, preventing lockouts, IDS auth-failure alerts, and unintended logins.
2. **OT & Sensitive-Segment Safety Guardrails:**
   - Global token-bucket rate limit (`--rate`, default `10`/sec).
   - Per-host concurrency cap (`--per-host-concurrency`, default `1`).
   - Hard target expansion cap (`--max-targets`, default `4096`), failing closed on oversized CIDRs (such as `/0`).
   - Pre-expansion `--exclude` list (IPs, CIDRs, hostnames).
   - Control-character, whitespace, URL-path/query, and IPv6 zone-ID rejection during target parsing.
   - Bounded adaptive timeouts (`--timeout-min`..`--timeout`).
3. **Hostile-Server DoS Bounds:**
   - SSH banner reads cap at `32` pre-banner lines, `255` bytes/line (`257` bytes incl. CRLF), and `8 KiB` total.
   - SSH unencrypted binary packets cap at `65,536` bytes with bounds-checked padding and name-list lengths (`<= 256` entries).
   - RFC 7685 control probe caps ClientHello at `8,192` bytes and server record reads at `16 KiB` (`16,384` bytes).
   - Python NDJSON ingestion caps lines at `4 MiB`; CBOM ingestion caps files at `64 MiB`; AST scanning caps source files at `2 MiB`.
4. **Minimal Data Retention & Redaction:**
   - Default NDJSON stores SHA-256 and SPKI SHA-256 fingerprints rather than raw PEM chains (`--include-pem` is opt-in).
   - `--redact` (with optional HMAC `--redact-key`) deterministically replaces hosts, IPs, and file paths with RFC 2544 (`198.18.0.0/15`), RFC 3849 (`2001:db8::/32`), and `.redacted.local` tokens before sharing CBOMs, Markdown briefs, or HTML dashboards externally.
5. **Parameterized DuckDB SQL:** Every insert, update, delete, and lookup passes bound parameters; untrusted input strings are never interpolated into SQL statements.
6. **AST & Regular-File Containment:** `ast_plugin/scanner.py` traverses strictly via `O_DIRECTORY | O_NOFOLLOW` `dir_fd` descriptors keeping only `O(depth)` open FDs, with `O_NONBLOCK` and `S_ISREG` checks, in-memory scanning (zero `/tmp` plaintext spills), skips symlinks/FIFOs/binary files containing NUL bytes, and ignores `.git`, `node_modules`, `vendor`, `.venv`, and build directories. All Python file readers (`ingest_wire_file`, `ingest_cbom_file`, `load_inventory_file`, `scan_python_file`, `scan_treesitter_file`) share `fs.open_regular_file_nofollow()` / `fs.read_bounded_regular_file()`. On Go, both `scanner.LoadCABundle` and `target.ReadFile` share `internal/safefile.OpenRegularReadOnly()` (Unix `O_NOFOLLOW | O_NONBLOCK`; Windows `CreateFile` with `FILE_FLAG_OPEN_REPARSE_POINT` plus handle `GetFileType`/`GetFileInformationByHandle`).
7. **Standalone HTML Dashboard XSS & CSP Hardening:**
   - Content Security Policy `default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-...'; img-src data:; base-uri 'none'; object-src 'none'; form-action 'none';` locks the single static script block by SHA-256 digest (no `'unsafe-inline'` in `script-src`) and blocks external network calls or data exfiltration.
   - Embedded JSON escapes `&`, `<`, `>`, U+2028, and U+2029.
   - All dynamic DOM nodes are populated via `textContent` / `createElement` without `innerHTML`, and badge classes are checked against a closed allowlist.
8. **Air-Gapped Lab Isolation:** `lab/docker-compose.yml` uses `internal: true` networking with zero egress, pinned SHA-256 base digests, non-root `user: "${LAB_UID}:${LAB_GID}"` on port `8443` with `cap_drop: [ALL]` and zero `cap_add` across all 5 non-SSH services, `openssh-*` without `CHOWN` or `DAC_READ_SEARCH`, `no-new-privileges:true`, `read_only: true`, `noexec,nosuid,nodev,size=`-bounded `tmpfs` mounts, memory/PID caps, unique ephemeral project names, `COMPOSE_PARALLEL_LIMIT=4`, and idempotent local/remote `EXIT`/`HUP`/`INT`/`TERM` cleanup traps so host services are never mutated.

## Known Limitations & Residual Risks

- `pqcmap` uses `InsecureSkipVerify: true` intentionally on discovery dials so self-signed, expired, and private-CA certificates are captured for inventory. It separately runs `x509.Verify` against system roots or `--ca-bundle` to report `chain_verified` and `verify_error`.
- Active scanning sends TLS ClientHellos and SSH `KEXINIT` frames, which IDS sensors may log; always obtain authorization and tune `--rate` and `--exclude` for fragile OT equipment.
- AST findings are static hints rather than runtime proof; always confirm reachability alongside live `pqcmap` wire telemetry.
- Generated lab keys in `lab/.generated/certs/` are ephemeral test fixtures and gitignored—never reuse them in production.
