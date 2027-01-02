"""Generate Markdown and standalone CSP/XSS-hardened interactive HTML executive reports."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path

import duckdb
from jinja2 import Environment, FileSystemLoader, select_autoescape

from pqcmap_cbom.crypto_norm import (
    ALLOWED_AUTH_GRADES,
    ALLOWED_CHAIN_DIAGNOSTICS,
    ALLOWED_KEX_GRADES,
    ALLOWED_MATCH_REASONS,
    ALLOWED_MIDDLEBOX_VERDICTS,
    ALLOWED_READINESS,
    KNOWN_TLS_KEX_GROUPS,
    MIDDLEBOX_RECOMMENDED_ACTIONS,
    TLS_BEARING_PROTOCOLS,
    redact_ssh_algo,
    sanitize_nist_date,
    sanitize_nist_status,
)
from pqcmap_cbom.diff import diff_scans

TEMPLATE_DIR = Path(__file__).parent / "templates"
_STYLE_RE = re.compile(r"<style>(.*?)</style>", re.DOTALL)
_EXEC_SCRIPT_RE = re.compile(r'<script id="pqcmap-exec">(.*?)</script>', re.DOTALL)
_ALLOWED_QUIC_INT_KEYS: frozenset[str] = frozenset(
    {"quic_initial_datagrams", "quic_initial_bytes", "quic_retry_count"}
)
_ALLOWED_QUIC_BOOL_KEYS: frozenset[str] = frozenset(
    {"reverse_order_verified", "control_probe_first"}
)
_ALLOWED_KEX_GRADES = ALLOWED_KEX_GRADES
_ALLOWED_AUTH_GRADES = ALLOWED_AUTH_GRADES
_ALLOWED_READINESS = ALLOWED_READINESS
_ALLOWED_TIERS: frozenset[str] = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW"})
_ALLOWED_CORR_STATUSES: frozenset[str] = frozenset(
    {
        "matched",
        "shadow_wire_crypto",
        "dormant_disk_crypto",
        "unverified_single_scan",
        "excluded_non_server",
        "uncorrelated",
    }
)
_ALLOWED_TLS_VERSIONS: frozenset[str] = frozenset(
    {"TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0", "SSL 3.0", "QUIC v1"}
)
_KNOWN_LEAF_AUTH_RE = re.compile(
    r"^(?:RSA-(?:512|1024|1536|2048|3072|4096|8192)|"
    r"ECDSA-(?:224|256|384|521)|Ed25519|Ed448|"
    r"ML-DSA-(?:44|65|87)|SLH-DSA-[A-Za-z0-9-]+|"
    r"DSA-(?:1024|2048|3072)|RSA|ECDSA|DSA|ML-DSA)$"
)


def _format_leaf_auth_detail(
    proto_norm: str,
    cert_row: tuple[str | None, int | None, str | None] | None,
    ssh_algo: str | None,
    redactor=None,
) -> str:
    """Format a safe, concise leaf key/auth algorithm label for drawer display."""
    if proto_norm == "ssh":
        raw = (ssh_algo or "").strip()
        if not raw:
            return ""
        return redact_ssh_algo(raw, redactor) if redactor else raw

    if not cert_row:
        return ""
    algo, bits, param = cert_row
    algo_s = (algo or "").strip()
    param_s = (param or "").strip()
    label = ""
    if param_s.upper().startswith(("ML-DSA", "SLH-DSA")):
        label = param_s
    elif algo_s.upper().startswith(("ML-DSA", "SLH-DSA")):
        label = algo_s
    elif algo_s.upper() in ("RSA", "DSA") and bits:
        label = f"{algo_s.upper()}-{int(bits)}"
    elif algo_s.upper() == "ECDSA" and bits:
        label = f"ECDSA-{int(bits)}"
    elif algo_s:
        label = algo_s
    elif param_s:
        label = param_s

    if not label:
        return ""
    if redactor and not _KNOWN_LEAF_AUTH_RE.match(label):
        return redactor.token(label)
    return label


def _recommended_action(
    *,
    proto_norm: str,
    ready: str,
    mb: str,
    chain_diags: list[str],
    corr_status: str,
    nist_status: str = "",
    nist_disallow_after: str = "",
    nist_hybrid_exception: bool = False,
) -> str:
    """Return a deterministic, closed plain-English action with zero raw user text."""
    mb_action = MIDDLEBOX_RECOMMENDED_ACTIONS.get(mb)
    if mb_action is not None:
        return mb_action
    if ready == "CNSA_2_0_READY":
        if corr_status == "shadow_wire_crypto":
            return (
                "Endpoint is CNSA 2.0 ready; ingest its host/container CBOM so this "
                "live asset is tracked in inventory."
            )
        return (
            "Maintain CNSA 2.0 posture and enforce pqcmap-cbom gate --fail-on REGRESSION in CI."
        )
    if ready == "HYBRID_NIST_FULL":
        return (
            "Upgrade hybrid key exchange to SecP384r1MLKEM1024 + AES-256-GCM-SHA384 "
            "and ML-DSA-87 chain if targeting strict CNSA 2.0."
        )
    if ready == "PARTIAL_KEX_ONLY":
        if proto_norm == "ssh":
            if nist_status in {"deprecated", "disallowed"} and nist_disallow_after == "2027-12-31":
                return (
                    "RFC 10042 hybrid SSH KEX stays NIST-acceptable past 2027 (SP 800-56C/135); "
                    "migrate standalone Ed25519/P-256 host keys to ECDSA P-384 or RSA-3072+ "
                    "before Dec 31, 2027 while tracking ML-DSA SSH host-key standardization."
                )
            return (
                "Hybrid SSH KEX mitigates HNDL today; track OpenSSH post-quantum host-key "
                "standardization and register this host in inventory."
            )
        if chain_diags:
            return (
                "Fix certificate chain verification issues (see diagnostics) and plan "
                "migration from classical certs to an ML-DSA-87 PKI."
            )
        if nist_status in {"deprecated", "disallowed"} and nist_disallow_after == "2027-12-31":
            return (
                "Hybrid ML-KEM KEX stays NIST-acceptable past 2027 (SP 800-56C/135), but "
                "standalone <384-bit ECC certificates (P-256/Ed25519) are disallowed after "
                "Dec 31, 2027; migrate certs to ML-DSA-87 or interim P-384/RSA-3072."
            )
        return (
            "Hybrid KEX mitigates passive HNDL today; schedule certificate authority "
            "and leaf migration to ML-DSA-87 to close classical auth risk."
        )
    if ready == "PARTIAL_AUTH_ONLY":
        return (
            "Enable TLS 1.3 hybrid ML-KEM key exchange (X25519MLKEM768 or "
            "SecP384r1MLKEM1024) on the server/proxy to close HNDL exposure."
        )
    if ready == "NONE":
        if proto_norm == "ssh":
            return (
                "Upgrade OpenSSH to 9.9+/10.x and enable mlkem768x25519-sha256 (RFC 10042, "
                "NIST-acceptable under SP 800-56C/135) and rotate <384-bit ECC host keys."
            )
        if nist_status in {"deprecated", "disallowed"} and nist_disallow_after == "2027-12-31":
            return (
                "Replace NIST-deprecated standalone <384-bit ECC (X25519/P-256/Ed25519, "
                "disallowed after Dec 31, 2027) with TLS 1.3 X25519MLKEM768/SecP384r1MLKEM1024 "
                "and migrate certificates to ML-DSA-87 or interim P-384/RSA-3072."
            )
        return (
            "Enable TLS 1.3 with hybrid ML-KEM key exchange first to stop HNDL "
            "recording, then migrate classical certificates to ML-DSA-87."
        )
    return "Verify endpoint reachability, firewall rules, and protocol configuration, then re-scan."


def _extract_asset_display(
    name: str | None,
    locations_json: str | None,
    redactor=None,
) -> tuple[str, str]:
    """Return (asset_name, asset_location) safely redacted when redactor is active."""
    loc_str = ""
    try:
        locs = json.loads(locations_json or "[]")
        if isinstance(locs, list) and locs:
            first = locs[0]
            if isinstance(first, str):
                loc_str = first.strip()
            elif isinstance(first, dict):
                for key in ("path", "filePath", "location", "value"):
                    val = first.get(key)
                    if isinstance(val, str) and val.strip():
                        loc_str = val.strip()
                        break
    except (json.JSONDecodeError, TypeError):
        loc_str = ""

    raw_name = (name or "").strip()
    base_loc = loc_str.rsplit("/", 1)[-1].rsplit("\\", 1)[-1] if loc_str else ""
    chosen_name = base_loc or raw_name

    if redactor:
        red_loc = redactor.path(loc_str) if loc_str else ""
        if chosen_name:
            red_name = (
                redactor.path(chosen_name)
                if ("/" in chosen_name or "\\" in chosen_name or "." in chosen_name)
                else redactor.token(chosen_name)
            )
        else:
            red_name = ""
        return red_name, red_loc
    return chosen_name, loc_str
_MD_LINE_BREAK_RE = re.compile(r"[\r\n\t\u0085\u2028\u2029]")
_MD_STRIP_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)
_MD_METACHAR_RE = re.compile(r"([\\\[\]()!*_|~])")


def _safe_script_json(payload: dict) -> str:
    """Serialize JSON safely for inline <script type='application/json'> embedding."""
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _md_escape(value: object) -> str:
    """Sanitize controls/line-breaks, replace backticks, and escape Markdown/HTML metacharacters."""
    if value is None:
        return ""
    s = _MD_LINE_BREAK_RE.sub(" ", str(value))
    s = _MD_STRIP_CTRL_RE.sub("", s)
    s = s.replace("`", "'")
    s = _MD_METACHAR_RE.sub(r"\\\1", s)
    s = s.replace("<", "&lt;").replace(">", "&gt;")
    return s


def _md_code(value: object) -> str:
    """Format an inline Markdown code span without corrupting []_\\<> or emitting empty ``."""
    if value is None:
        return ""
    s = _MD_LINE_BREAK_RE.sub(" ", str(value))
    s = _MD_STRIP_CTRL_RE.sub("", s)
    if not s.strip():
        return ""
    s = s.replace("`", "'").replace("|", "\\|")
    return f"`{s}`"


def build_report_payload(
    con: duckdb.DuckDBPyConnection,
    scan_id: str,
    *,
    base_scan_id: str | None = None,
    redactor=None,
) -> dict:
    """Aggregate DuckDB wire observations, correlations, HNDL risks, AST, and drift data."""

    scan_cols = {row[1] for row in con.execute("PRAGMA table_info('scans')").fetchall()}
    scan_already_redacted = False
    if "redacted" in scan_cols:
        srow = con.execute("SELECT redacted FROM scans WHERE scan_id = ?", [scan_id]).fetchone()
        if srow is not None:
            scan_already_redacted = bool(srow[0])

    def r_ep(v: str) -> str:
        return (
            redactor.endpoint_for_scan(v, scan_already_redacted=scan_already_redacted)
            if redactor
            else v
        )

    def r_path(v: str) -> str:
        return redactor.path(v) if redactor else v

    def r_tok(v: str) -> str:
        return redactor.token(v) if redactor else v

    def r_reason(v: str | None) -> str:
        raw = v or ""
        if not redactor or not raw:
            return raw
        return raw if raw in ALLOWED_MATCH_REASONS else redactor.token(raw)

    def r_enum(v: str | None, allowed: frozenset[str]) -> str:
        raw = v or ""
        if not redactor or not raw:
            return raw
        return raw if raw in allowed else redactor.token(raw)

    risk_cols = {row[1] for row in con.execute("PRAGMA table_info('risk_assessments')").fetchall()}
    has_risk_nist = {"nist_status", "nist_disallow_after"}.issubset(risk_cols)
    risks: dict[str, tuple[str, int, str, str]] = {}
    if has_risk_nist:
        for ep, tier, score, r_nist_st, r_nist_dis in con.execute(
            "SELECT endpoint_key, hndl_tier, hndl_score, nist_status, nist_disallow_after "
            "FROM risk_assessments WHERE scan_id = ? ORDER BY assessed_at ASC",
            [scan_id],
        ).fetchall():
            risks[ep] = (tier, int(score), str(r_nist_st or ""), str(r_nist_dis or ""))
    else:
        for ep, tier, score in con.execute(
            "SELECT endpoint_key, hndl_tier, hndl_score FROM risk_assessments "
            "WHERE scan_id = ? ORDER BY assessed_at ASC",
            [scan_id],
        ).fetchall():
            risks[ep] = (tier, int(score), "", "")

    cbom_meta: dict[tuple[str, str], tuple[str | None, str | None]] = {}
    for c_imp, c_ref, c_name, c_locs in con.execute(
        "SELECT import_id, bom_ref, name, locations_json FROM cbom_assets"
    ).fetchall():
        cbom_meta[(c_imp, c_ref)] = (c_name, c_locs)

    ep_corr: dict[str, str] = {}
    drift_assets: list[dict] = []
    excluded_assets: list[dict] = []
    shadow_count = 0
    dormant_count = 0
    unverified_count = 0
    excluded_count = 0
    for ep, imp_id, bref, status, reason in con.execute(
        """
        SELECT endpoint_key, import_id, cbom_bom_ref, status, match_reason
        FROM correlations
        WHERE scan_id = ?
        ORDER BY status ASC, endpoint_key ASC, cbom_bom_ref ASC
        """,
        [scan_id],
    ).fetchall():
        if ep and ep_corr.get(ep) != "matched":
            ep_corr[ep] = status
        safe_reason = r_reason(reason)
        if status == "shadow_wire_crypto":
            shadow_count += 1
            drift_assets.append(
                {
                    "status": status,
                    "target": r_ep(ep or ""),
                    "asset_name": "",
                    "asset_location": "",
                    "reason": safe_reason,
                }
            )
        elif status in ("dormant_disk_crypto", "unverified_single_scan", "excluded_non_server"):
            label = f"{r_tok(imp_id or '')}:{r_tok(bref or '')}" if redactor else f"{imp_id}:{bref}"
            raw_cname, raw_clocs = cbom_meta.get((imp_id or "", bref or ""), (None, None))
            a_name, a_loc = _extract_asset_display(raw_cname, raw_clocs, redactor=redactor)
            entry = {
                "status": status,
                "target": label,
                "asset_name": a_name,
                "asset_location": a_loc,
                "reason": safe_reason,
            }
            if status == "dormant_disk_crypto":
                dormant_count += 1
                drift_assets.append(entry)
            elif status == "unverified_single_scan":
                unverified_count += 1
                drift_assets.append(entry)
            else:
                excluded_count += 1
                excluded_assets.append(entry)

    leaf_certs: dict[str, tuple[str | None, int | None, str | None, str | None]] = {}
    for c_ep, c_algo, c_bits, c_param, c_spki in con.execute(
        """
        SELECT endpoint_key, pubkey_algo, pubkey_bits, pubkey_param, spki_sha256
        FROM cert_chain_entries
        WHERE scan_id = ? AND position = 0
        """,
        [scan_id],
    ).fetchall():
        leaf_certs[c_ep] = (c_algo, c_bits, c_param, c_spki)

    wire_cols = {row[1] for row in con.execute("PRAGMA table_info('wire_observations')").fetchall()}
    has_diag = {"chain_diagnostics_json", "quic_info_json"}.issubset(wire_cols)
    has_ssh = {"ssh_host_key_algo", "ssh_host_key_sha256"}.issubset(wire_cols)
    has_nist = "nist_overall_status" in wire_cols
    wire_base_rows = con.execute(
        """
        SELECT endpoint_key, protocol, tls_version, pass1_kex, pass2_kex, kex_grade,
               auth_grade, chain_auth_grade, pqc_readiness, cnsa2_compliant, middlebox_verdict
        FROM wire_observations
        WHERE scan_id = ?
        ORDER BY endpoint_key ASC
        """,
        [scan_id],
    ).fetchall()
    diag_map: dict[str, tuple[str | None, str | None]] = {}
    if has_diag:
        for ep, dj, qj in con.execute(
            "SELECT endpoint_key, chain_diagnostics_json, quic_info_json "
            "FROM wire_observations WHERE scan_id = ?",
            [scan_id],
        ).fetchall():
            diag_map[ep] = (dj, qj)
    ssh_map: dict[str, tuple[str | None, str | None]] = {}
    if has_ssh:
        for ep, hk_a, hk_s in con.execute(
            "SELECT endpoint_key, ssh_host_key_algo, ssh_host_key_sha256 "
            "FROM wire_observations WHERE scan_id = ?",
            [scan_id],
        ).fetchall():
            ssh_map[ep] = (hk_a, hk_s)
    nist_map: dict[str, tuple[str | None, str | None, str | None, str | None, bool | None]] = {}
    if has_nist:
        for ep, nk, nc, no, nd, nh in con.execute(
            "SELECT endpoint_key, nist_kex_status, nist_chain_auth_status, "
            "nist_overall_status, nist_disallow_after, nist_hybrid_exception "
            "FROM wire_observations WHERE scan_id = ?",
            [scan_id],
        ).fetchall():
            nist_map[ep] = (nk, nc, no, nd, nh)
    wire_rows = [
        (
            *base,
            *(diag_map.get(base[0], ("[]", "{}"))),
            *(ssh_map.get(base[0], (None, None))),
            *(nist_map.get(base[0], (None, None, None, None, None))),
        )
        for base in wire_base_rows
    ]

    readiness_counts: dict[str, int] = {}
    risk_counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    endpoints: list[dict] = []
    cnsa2_ready = 0
    partial_kex = 0
    blocked_mb = 0
    tls13_hybrid = 0
    cnsa2_auth = 0
    nist_deprecated = 0
    nist_disallowed = 0

    if wire_rows:
        missing = [r[0] for r in wire_rows if r[0] not in risks]
        if missing:
            raise ValueError(
                f"risk_assessments missing for {len(missing)} endpoint(s) in scan {scan_id!r}; "
                "run 'pqcmap-cbom correlate' before generating reports"
            )
        missing_corr = [r[0] for r in wire_rows if r[0] not in ep_corr]
        if missing_corr:
            raise ValueError(
                f"correlations missing for {len(missing_corr)} endpoint(s) in scan {scan_id!r}; "
                "run 'pqcmap-cbom correlate' before generating reports"
            )

    for (
        ep,
        proto,
        tls_ver,
        p1_kex,
        p2_kex,
        kex_g,
        auth_g,
        chain_g,
        ready,
        cnsa2_ok,
        mb,
        diag_json,
        quic_json,
        ssh_hk_algo,
        ssh_hk_sha,
        w_nist_kex,
        w_nist_chain,
        w_nist_overall,
        w_nist_disallow,
        w_nist_hyb_exc,
    ) in wire_rows:
        tier, score, r_nist_st, r_nist_dis = risks[ep]
        eff_nist_status = r_nist_st or str(w_nist_overall or "")
        eff_nist_disallow = r_nist_dis or str(w_nist_disallow or "")
        if eff_nist_status == "deprecated":
            nist_deprecated += 1
        elif eff_nist_status == "disallowed":
            nist_disallowed += 1
        proto_norm = (proto or "").strip().lower()
        tier_out = r_enum(tier, _ALLOWED_TIERS)
        ready_out = r_enum(ready, _ALLOWED_READINESS)
        risk_counts[tier_out] = risk_counts.get(tier_out, 0) + 1
        readiness_counts[ready_out] = readiness_counts.get(ready_out, 0) + 1
        if ready == "CNSA_2_0_READY":
            cnsa2_ready += 1
        if ready == "PARTIAL_KEX_ONLY":
            partial_kex += 1
        if ready == "BLOCKED_MIDDLEBOX":
            blocked_mb += 1
        if (
            proto_norm in TLS_BEARING_PROTOCOLS
            and tls_ver == "TLS 1.3"
            and kex_g in {"CNSA_2_0", "HYBRID_NIST"}
        ):
            tls13_hybrid += 1
        if auth_g == "CNSA_2_0" and chain_g == "CNSA_2_0":
            cnsa2_auth += 1
        raw_kex_detail = p2_kex or p1_kex or "unknown"
        if redactor:
            if proto_norm == "ssh":
                kex_detail = redact_ssh_algo(raw_kex_detail, redactor)
            elif proto_norm in TLS_BEARING_PROTOCOLS:
                stripped_kex = raw_kex_detail.strip()
                kex_detail = (
                    stripped_kex
                    if stripped_kex in KNOWN_TLS_KEX_GROUPS
                    else redactor.token(raw_kex_detail)
                )
            else:
                kex_detail = redactor.token(raw_kex_detail)
        else:
            kex_detail = raw_kex_detail

        try:
            raw_diags = json.loads(diag_json or "[]")
            if not isinstance(raw_diags, list):
                raw_diags = []
        except (json.JSONDecodeError, TypeError):
            raw_diags = []
        if redactor:
            chain_diags = [
                d if (isinstance(d, str) and d in ALLOWED_CHAIN_DIAGNOSTICS) else r_tok(str(d))
                for d in raw_diags
            ]
        else:
            chain_diags = [str(d) for d in raw_diags if isinstance(d, str)]

        try:
            raw_quic = json.loads(quic_json or "{}")
            if not isinstance(raw_quic, dict):
                raw_quic = {}
        except (json.JSONDecodeError, TypeError):
            raw_quic = {}
        quic_info: dict[str, int | bool] = {}
        for qk, qv in raw_quic.items():
            if (
                (qk in _ALLOWED_QUIC_INT_KEYS and isinstance(qv, int) and not isinstance(qv, bool))
                or (qk in _ALLOWED_QUIC_BOOL_KEYS and isinstance(qv, bool))
            ):
                quic_info[qk] = qv

        cert_info = leaf_certs.get(ep)
        leaf_auth_detail = _format_leaf_auth_detail(
            proto_norm,
            (cert_info[0], cert_info[1], cert_info[2]) if cert_info else None,
            ssh_hk_algo,
            redactor=redactor,
        )
        raw_spki = ""
        if proto_norm == "ssh":
            raw_spki = (ssh_hk_sha or "").strip()
            spki_out = (
                raw_spki
                if (not raw_spki or not redactor or scan_already_redacted)
                else redactor.ssh_fingerprint(raw_spki)
            )
        else:
            raw_spki = (cert_info[3] or "").strip() if cert_info else ""
            spki_out = (
                raw_spki
                if (not raw_spki or not redactor or scan_already_redacted)
                else redactor.sha256_digest(raw_spki)
            )

        tls_ver_out = r_enum(tls_ver, _ALLOWED_TLS_VERSIONS)
        corr_out = r_enum(ep_corr.get(ep, "uncorrelated"), _ALLOWED_CORR_STATUSES)
        mb_out = r_enum(mb or "none", ALLOWED_MIDDLEBOX_VERDICTS)
        nist_st_out = sanitize_nist_status(eff_nist_status, redactor)
        nist_kex_out = sanitize_nist_status(w_nist_kex, redactor)
        nist_chain_out = sanitize_nist_status(w_nist_chain, redactor)
        nist_dis_out = sanitize_nist_date(eff_nist_disallow, redactor, allow_immediate=True)
        nist_hyb_bool = bool(w_nist_hyb_exc)

        endpoints.append(
            {
                "endpoint_key": r_ep(ep),
                "protocol": proto,
                "tls_version": tls_ver_out,
                "kex_grade": r_enum(kex_g, _ALLOWED_KEX_GRADES),
                "kex_detail": kex_detail,
                "leaf_auth_detail": leaf_auth_detail,
                "chain_auth_grade": r_enum(chain_g, _ALLOWED_AUTH_GRADES),
                "pqc_readiness": ready_out,
                "cnsa2_compliant": bool(cnsa2_ok),
                "middlebox_verdict": mb_out,
                "hndl_tier": tier_out,
                "hndl_score": score,
                "correlation_status": corr_out,
                "chain_diagnostics": chain_diags,
                "quic_info": quic_info,
                "spki_sha256": spki_out,
                "nist_status": nist_st_out,
                "nist_kex_status": nist_kex_out,
                "nist_chain_auth_status": nist_chain_out,
                "nist_disallow_after": nist_dis_out,
                "nist_hybrid_exception": nist_hyb_bool,
                "recommended_action": _recommended_action(
                    proto_norm=proto_norm,
                    ready=ready_out,
                    mb=mb_out,
                    chain_diags=chain_diags,
                    corr_status=corr_out,
                    nist_status=nist_st_out,
                    nist_disallow_after=nist_dis_out,
                    nist_hybrid_exception=nist_hyb_bool,
                ),
            }
        )

    ast_findings = []
    for r in con.execute(
        """
        SELECT rule_id, severity, file_path, line_number, crypto_primitive, call_chain_json
        FROM ast_findings
        ORDER BY CASE UPPER(severity)
            WHEN 'CRITICAL' THEN 1
            WHEN 'HIGH' THEN 2
            WHEN 'MEDIUM' THEN 3
            WHEN 'LOW' THEN 4
            ELSE 5
        END ASC,
        file_path ASC,
        line_number ASC,
        rule_id ASC
        LIMIT 200
        """
    ).fetchall():
        chain = json.loads(r[5] or "[]")
        if redactor:
            chain = [r_tok(str(c)) for c in chain]
        ast_findings.append(
            {
                "rule_id": r[0],
                "severity": r[1],
                "file_path": r_path(r[2]),
                "line_number": int(r[3]),
                "crypto_primitive": r[4],
                "call_chain": chain,
            }
        )

    diff_data = (
        diff_scans(con, base_scan_id, scan_id, redactor=redactor)
        if base_scan_id is not None
        else None
    )

    total = len(endpoints)
    nsa_actions = [
        {
            "title": "1. Inventory Cryptography",
            "status": f"{total} live endpoints + {len(ast_findings)} AST findings tracked",
        },
        {
            "title": "2. Upgrade TLS 1.3 Hybrid",
            "status": f"{tls13_hybrid} TLS 1.3 hybrid endpoints active",
        },
        {
            "title": "3. Establish PQC CAs / Roots",
            "status": f"{cnsa2_auth} endpoints chained to ML-DSA-87",
        },
        {
            "title": "4. Reissue Certs & Re-sign",
            "status": f"{partial_kex} endpoints still classical-signed (KEX-only)",
        },
        {
            "title": "5. Apply Vendor PQC Updates",
            "status": f"{blocked_mb} endpoints blocked by middlebox/MTU issues",
        },
        {
            "title": "6. Isolate & Monitor Legacy",
            "status": (
                f"{risk_counts.get('CRITICAL', 0)} CRITICAL / "
                f"{risk_counts.get('HIGH', 0)} HIGH HNDL queued"
            ),
        },
    ]

    now_ts = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    return {
        "scan_id": r_tok(scan_id),
        "generated_at": redactor.coarsen_date(now_ts) if redactor else now_ts,
        "redacted": redactor is not None,
        "summary": {
            "total_endpoints": total,
            "cnsa2_ready": cnsa2_ready,
            "partial_kex_only": partial_kex,
            "blocked_middlebox": blocked_mb,
            "shadow_wire_crypto": shadow_count,
            "dormant_disk_crypto": dormant_count,
            "unverified_single_scan": unverified_count,
            "excluded_non_server": excluded_count,
            "nist_deprecated": nist_deprecated,
            "nist_disallowed": nist_disallowed,
            "readiness_counts": readiness_counts,
            "risk_counts": risk_counts,
        },
        "nsa_actions": nsa_actions,
        "endpoints": endpoints,
        "drift_assets": drift_assets,
        "excluded_assets": excluded_assets,
        "ast_findings": ast_findings,
        "diff": diff_data,
    }


def render_markdown(payload: dict) -> str:
    """Render concise XSS/injection-escaped Markdown report."""
    s = payload["summary"]
    rc = s["risk_counts"]
    lines = [
        f"# PQCMap Readiness Report ({_md_code(payload['scan_id'])})",
        "",
        f"- **Generated:** {_md_escape(payload['generated_at'])}",
        f"- **Redacted:** {'Yes' if payload['redacted'] else 'No'}",
        f"- **Total Endpoints:** {s['total_endpoints']}",
        (
            f"- **CNSA 2.0 Ready:** {s['cnsa2_ready']} | "
            f"**Partial (KEX-Only):** {s['partial_kex_only']} | "
            f"**Middlebox Blocked:** {s['blocked_middlebox']}"
        ),
        (
            f"- **HNDL Risk Tiers:** CRITICAL={rc.get('CRITICAL', 0)}, "
            f"HIGH={rc.get('HIGH', 0)}, MEDIUM={rc.get('MEDIUM', 0)}, "
            f"LOW={rc.get('LOW', 0)}"
        ),
        (
            f"- **Wire-to-Disk Drift:** shadow_wire_crypto={s['shadow_wire_crypto']}, "
            f"dormant_disk_crypto={s['dormant_disk_crypto']}, "
            f"unverified_single_scan={s.get('unverified_single_scan', 0)}, "
            f"excluded_non_server={s.get('excluded_non_server', 0)}"
        ),
        "",
        "## Endpoint Posture",
        "",
        "| Endpoint | Proto | KEX Grade | Chain Auth | Readiness | "
        "Middlebox | Chain Diagnostics | HNDL | Correlation |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for ep in payload["endpoints"]:
        diags = ep.get("chain_diagnostics") or []
        diag_str = ", ".join(_md_escape(d) for d in diags) if diags else "-"
        quic_info = ep.get("quic_info") or {}
        if quic_info:
            quic_parts = [f"{_md_escape(k)}={_md_escape(v)}" for k, v in sorted(quic_info.items())]
            diag_str = (
                f"{diag_str} ({'; '.join(quic_parts)})"
                if diags
                else "; ".join(quic_parts)
            )
        lines.append(
            f"| {_md_code(ep['endpoint_key'])} | {_md_escape(ep['protocol'].upper())} | "
            f"{_md_escape(ep['kex_grade'])} ({_md_escape(ep['kex_detail'])}) | "
            f"{_md_escape(ep['chain_auth_grade'])} | {_md_escape(ep['pqc_readiness'])} | "
            f"{_md_escape(ep['middlebox_verdict'])} | "
            f"{diag_str} | "
            f"{_md_escape(ep['hndl_tier'])} ({ep['hndl_score']}) | "
            f"{_md_escape(ep['correlation_status'])} |"
        )
    if payload["drift_assets"]:
        lines.extend(["", "## Shadow Wire & Dormant Disk Crypto", ""])
        for d in payload["drift_assets"]:
            lines.append(
                f"- **{_md_escape(d['status'])}**: {_md_code(d['target'])} "
                f"({_md_escape(d['reason'])})"
            )
    if payload["ast_findings"]:
        lines.extend(["", f"## AST Source-to-Sink Findings ({len(payload['ast_findings'])})", ""])
        for a in payload["ast_findings"][:25]:
            raw_chain = [
                _MD_STRIP_CTRL_RE.sub("", _MD_LINE_BREAK_RE.sub(" ", str(c))).strip()
                for c in (a["call_chain"] or [])
            ]
            clean_chain = [c for c in raw_chain if c]
            chain_code = _md_code(" -> ".join(clean_chain) if clean_chain else "direct")
            loc_code = _md_code(f"{a['file_path']}:{a['line_number']}")
            lines.append(
                f"- {loc_code} "
                f"**{_md_escape(a['rule_id'])}** ({_md_escape(a['severity'])}): "
                f"{_md_escape(a['crypto_primitive'])} ({chain_code})"
            )
    if payload["diff"]:
        sc = payload["diff"]["summary_counts"]
        lines.extend(
            [
                "",
                "## Scan-to-Scan Drift",
                "",
                (
                    f"- Base {_md_code(payload['diff']['base_scan_id'])} -> "
                    f"New {_md_code(payload['diff']['new_scan_id'])}"
                ),
                f"- KEX: +{sc['kex_upgrades']} upgrades / -{sc['kex_regressions']} regressions",
                f"- Auth: +{sc['auth_upgrades']} upgrades / -{sc['auth_regressions']} regressions",
                (
                    f"- Readiness regressions: {sc.get('readiness_regressions', 0)} | "
                    f"CNSA 2.0 regressions: {sc.get('cnsa2_regressions', 0)}"
                ),
                (
                    f"- Cert rotations: {sc['cert_rotations']} | "
                    f"Middlebox changes: {sc['middlebox_changes']}"
                ),
            ]
        )
    return "\n".join(lines) + "\n"


def render_html(payload: dict) -> str:
    """Render standalone single-file HTML dashboard with SHA-256 CSP locked style & script."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(["html", "j2"]),
    )
    tmpl = env.get_template("dashboard.html.j2")
    raw_html = tmpl.render(payload_json=_safe_script_json(payload), script_csp_hash="PLACEHOLDER")
    sm = _STYLE_RE.search(raw_html)
    if sm is None:
        raise ValueError("dashboard template missing style block")
    style_digest = base64.b64encode(
        hashlib.sha256(sm.group(1).encode("utf-8")).digest()
    ).decode("ascii")
    m = _EXEC_SCRIPT_RE.search(raw_html)
    if m is None:
        raise ValueError("dashboard template missing executable script block")
    script_digest = base64.b64encode(
        hashlib.sha256(m.group(1).encode("utf-8")).digest()
    ).decode("ascii")
    out_html = raw_html.replace("'sha256-STYLE_PLACEHOLDER'", f"'sha256-{style_digest}'", 1)
    return out_html.replace("'sha256-PLACEHOLDER'", f"'sha256-{script_digest}'", 1)
