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
    KNOWN_TLS_KEX_GROUPS,
    is_canonical_sha256_digest,
    is_canonical_ssh_fp,
    redact_ssh_algo,
)
from pqcmap_cbom.diff import diff_scans

TEMPLATE_DIR = Path(__file__).parent / "templates"
_EXEC_SCRIPT_RE = re.compile(r'<script id="pqcmap-exec">(.*?)</script>', re.DOTALL)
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

    def r_ep(v: str) -> str:
        return redactor.endpoint(v) if redactor else v

    def r_path(v: str) -> str:
        return redactor.path(v) if redactor else v

    def r_tok(v: str) -> str:
        return redactor.token(v) if redactor else v

    risks: dict[str, tuple[str, int]] = {}
    for ep, tier, score in con.execute(
        "SELECT endpoint_key, hndl_tier, hndl_score FROM risk_assessments "
        "WHERE scan_id = ? ORDER BY assessed_at ASC",
        [scan_id],
    ).fetchall():
        risks[ep] = (tier, int(score))

    ep_corr: dict[str, str] = {}
    drift_assets: list[dict] = []
    shadow_count = 0
    dormant_count = 0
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
        if status == "shadow_wire_crypto":
            shadow_count += 1
            drift_assets.append({"status": status, "target": r_ep(ep or ""), "reason": reason})
        elif status == "dormant_disk_crypto":
            dormant_count += 1
            label = f"{r_tok(imp_id or '')}:{r_tok(bref or '')}" if redactor else f"{imp_id}:{bref}"
            drift_assets.append({"status": status, "target": label, "reason": reason})

    wire_rows = con.execute(
        """
        SELECT endpoint_key, protocol, tls_version, pass1_kex, pass2_kex, kex_grade,
               auth_grade, chain_auth_grade, pqc_readiness, cnsa2_compliant, middlebox_verdict
        FROM wire_observations
        WHERE scan_id = ?
        ORDER BY endpoint_key ASC
        """,
        [scan_id],
    ).fetchall()

    readiness_counts: dict[str, int] = {}
    risk_counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    endpoints: list[dict] = []
    cnsa2_ready = 0
    partial_kex = 0
    blocked_mb = 0
    tls13_hybrid = 0
    cnsa2_auth = 0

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
    ) in wire_rows:
        tier, score = risks[ep]
        risk_counts[tier] = risk_counts.get(tier, 0) + 1
        readiness_counts[ready] = readiness_counts.get(ready, 0) + 1
        if ready == "CNSA_2_0_READY":
            cnsa2_ready += 1
        if ready == "PARTIAL_KEX_ONLY":
            partial_kex += 1
        if ready == "BLOCKED_MIDDLEBOX":
            blocked_mb += 1
        if proto == "tls" and tls_ver == "TLS 1.3" and kex_g in {"CNSA_2_0", "HYBRID_NIST"}:
            tls13_hybrid += 1
        if auth_g == "CNSA_2_0" and chain_g == "CNSA_2_0":
            cnsa2_auth += 1
        raw_kex_detail = p2_kex or p1_kex or "unknown"
        if redactor:
            proto_norm = (proto or "").strip().lower()
            if proto_norm == "ssh":
                kex_detail = redact_ssh_algo(raw_kex_detail, redactor)
            elif proto_norm == "tls":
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
        endpoints.append(
            {
                "endpoint_key": r_ep(ep),
                "protocol": proto,
                "kex_grade": kex_g,
                "kex_detail": kex_detail,
                "chain_auth_grade": chain_g,
                "pqc_readiness": ready,
                "cnsa2_compliant": bool(cnsa2_ok),
                "middlebox_verdict": mb or "none",
                "hndl_tier": tier,
                "hndl_score": score,
                "correlation_status": ep_corr.get(ep, "uncorrelated"),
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

    diff_data = diff_scans(con, base_scan_id, scan_id) if base_scan_id is not None else None
    if diff_data and redactor:
        diff_data["base_scan_id"] = r_tok(diff_data["base_scan_id"])
        diff_data["new_scan_id"] = r_tok(diff_data["new_scan_id"])
        diff_data["new_endpoints"] = [r_ep(e) for e in diff_data["new_endpoints"]]
        diff_data["removed_endpoints"] = [r_ep(e) for e in diff_data["removed_endpoints"]]
        for k in (
            "kex_regressions",
            "kex_upgrades",
            "auth_regressions",
            "auth_upgrades",
            "readiness_regressions",
            "cnsa2_regressions",
            "cert_rotations",
            "ssh_host_key_rotations",
            "middlebox_changes",
            "probe_recoveries",
        ):
            for item in diff_data.get(k, ()):
                item["endpoint_key"] = r_ep(item["endpoint_key"])
        for item in diff_data.get("cert_rotations", ()):
            for field in ("from", "to"):
                val = item.get(field)
                if isinstance(val, str) and val and not is_canonical_sha256_digest(val):
                    item[field] = r_tok(val)
        for item in diff_data.get("ssh_host_key_rotations", ()):
            for field in ("from", "to"):
                val = item.get(field)
                if isinstance(val, str) and val and not is_canonical_ssh_fp(val):
                    item[field] = r_tok(val)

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

    return {
        "scan_id": r_tok(scan_id),
        "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "redacted": redactor is not None,
        "summary": {
            "total_endpoints": total,
            "cnsa2_ready": cnsa2_ready,
            "partial_kex_only": partial_kex,
            "blocked_middlebox": blocked_mb,
            "shadow_wire_crypto": shadow_count,
            "dormant_disk_crypto": dormant_count,
            "readiness_counts": readiness_counts,
            "risk_counts": risk_counts,
        },
        "nsa_actions": nsa_actions,
        "endpoints": endpoints,
        "drift_assets": drift_assets,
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
            f"dormant_disk_crypto={s['dormant_disk_crypto']}"
        ),
        "",
        "## Endpoint Posture",
        "",
        "| Endpoint | Proto | KEX Grade | Chain Auth | Readiness | "
        "Middlebox | HNDL | Correlation |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for ep in payload["endpoints"]:
        lines.append(
            f"| {_md_code(ep['endpoint_key'])} | {_md_escape(ep['protocol'].upper())} | "
            f"{_md_escape(ep['kex_grade'])} ({_md_escape(ep['kex_detail'])}) | "
            f"{_md_escape(ep['chain_auth_grade'])} | {_md_escape(ep['pqc_readiness'])} | "
            f"{_md_escape(ep['middlebox_verdict'])} | "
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
    """Render standalone single-file HTML dashboard with SHA-256 CSP locked static script."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(["html", "j2"]),
    )
    tmpl = env.get_template("dashboard.html.j2")
    raw_html = tmpl.render(payload_json=_safe_script_json(payload), script_csp_hash="PLACEHOLDER")
    m = _EXEC_SCRIPT_RE.search(raw_html)
    if m is None:
        raise ValueError("dashboard template missing executable script block")
    digest = base64.b64encode(hashlib.sha256(m.group(1).encode("utf-8")).digest()).decode("ascii")
    return raw_html.replace("'sha256-PLACEHOLDER'", f"'sha256-{digest}'", 1)
