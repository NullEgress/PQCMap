"""Wave 2 NIST transition tests: ingest, diff, risk, CLI gates, AST, CBOM, and HTML UI."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
from pathlib import Path

import pytest

import pqcmap_cbom
from pqcmap_cbom.ast_plugin.python_ast import scan_python_file
from pqcmap_cbom.ast_plugin.treesitter_ast import scan_treesitter_file, treesitter_available
from pqcmap_cbom.cli import main as cli_main
from pqcmap_cbom.correlate import correlate_scan
from pqcmap_cbom.db import connect
from pqcmap_cbom.diff import diff_scans
from pqcmap_cbom.export_cbom import export_cyclonedx
from pqcmap_cbom.ingest_wire import ingest_wire_stream
from pqcmap_cbom.redact import Redactor
from pqcmap_cbom.report import build_report_payload, render_html, render_markdown
from pqcmap_cbom.risk import assess_risks


def _tls_record(
    scan_id: str,
    endpoint_key: str,
    *,
    p1_curve: str = "X25519",
    p2_curve: str | None = "X25519MLKEM768",
    kex_grade: str = "HYBRID_NIST",
    auth_grade: str = "CLASSICAL_DEPRECATED",
    chain_auth_grade: str = "CLASSICAL_DEPRECATED",
    readiness: str = "PARTIAL_KEX_ONLY",
    pk_algo: str = "ECDSA",
    pk_bits: int = 256,
    pk_param: str = "P-256",
    sig_algo: str = "ECDSA-SHA256",
    nist_transition: dict | None = None,
    cnsa2_gaps: list[str] | None = None,
) -> dict:
    rec: dict = {
        "schema_version": "pqcmap.scan.v1",
        "scan_id": scan_id,
        "scanned_at": "2027-06-01T12:00:00Z",
        "scanner_version": pqcmap_cbom.__version__,
        "endpoint_key": endpoint_key,
        "target": {
            "host": "edge.example.com",
            "resolved_ip": "192.0.2.10",
            "port": 443,
            "sni": "edge.example.com",
            "protocol": "tls",
        },
        "pass1_classical": {
            "status": "ok",
            "duration_ms": 4,
            "tls": {
                "version": "TLS 1.3",
                "cipher_suite": "TLS_AES_256_GCM_SHA384",
                "curve_id": p1_curve,
                "chain_verified": True,
            },
        },
        "certificates": [
            {
                "position": 0,
                "der_bytes": 800,
                "sha256": "sha256:" + ("a" * 64),
                "spki_sha256": "sha256:" + ("b" * 64),
                "subject": "CN=edge.example.com",
                "issuer": "CN=Example CA",
                "sans": ["edge.example.com"],
                "serial_hex": "01ab",
                "not_before": "2026-01-01T00:00:00Z",
                "not_after": "2028-01-01T00:00:00Z",
                "public_key_algorithm": pk_algo,
                "public_key_bits": pk_bits,
                "public_key_param": pk_param,
                "signature_algorithm": sig_algo,
                "is_ca": False,
                "is_self_signed": False,
            }
        ],
        "grading": {
            "kex_grade": kex_grade,
            "auth_grade": auth_grade,
            "chain_auth_grade": chain_auth_grade,
            "pqc_readiness": readiness,
            "cnsa2_compliant": False,
            "cnsa2_gaps": cnsa2_gaps or ["requires full-chain ML-DSA-87 authentication"],
            "middlebox_status": "none",
        },
    }
    if p2_curve is not None:
        rec["pass2_pqc"] = {
            "status": "ok",
            "duration_ms": 5,
            "negotiated_version": "TLS 1.3",
            "negotiated_cipher_suite": "TLS_AES_256_GCM_SHA384",
            "negotiated_curve_id": p2_curve,
            "cnsa2_kex_supported": p2_curve == "SecP384r1MLKEM1024",
            "middlebox_verdict": "none",
            "downgrade_detected": False,
        }
    if nist_transition is not None:
        rec["grading"]["nist_transition"] = nist_transition
    return rec


def test_ingest_nist_transition_legacy_compat_and_fail_closed() -> None:
    con = connect(":memory:")
    try:
        # 1) v0.2.0 record with CLASSICAL_DEPRECATED and additive nist_transition
        v020 = _tls_record(
            "scan-v020",
            "tls://edge.example.com:443",
            nist_transition={
                "effective_as_of": "2027-06-01",
                "policy_source": "embedded_nist_csrc_2026_12",
                "kex_status": "acceptable_hybrid",
                "auth_status": "deprecated",
                "chain_auth_status": "deprecated",
                "overall_status": "deprecated",
                "earliest_disallow_after": "2027-12-31",
                "hybrid_exception_applied": True,
            },
        )
        sid, cnt = ingest_wire_stream(con, io.StringIO(json.dumps(v020) + "\n"), "v020.ndjson")
        assert (sid, cnt) == ("scan-v020", 1)
        row = con.execute(
            "SELECT nist_kex_status, nist_overall_status, nist_disallow_after, "
            "nist_hybrid_exception, nist_policy_source FROM wire_observations WHERE scan_id = ?",
            ["scan-v020"],
        ).fetchone()
        assert row == (
            "acceptable_hybrid",
            "deprecated",
            "2027-12-31",
            True,
            "embedded_nist_csrc_2026_12",
        )

        # 2) Legacy v0.1.x record omitting nist_transition ingests cleanly
        v011 = _tls_record(
            "scan-v011",
            "tls://edge.example.com:443",
            auth_grade="CLASSICAL_STRONG",
            chain_auth_grade="CLASSICAL_STRONG",
            nist_transition=None,
        )
        sid2, cnt2 = ingest_wire_stream(con, io.StringIO(json.dumps(v011) + "\n"), "v011.ndjson")
        assert (sid2, cnt2) == ("scan-v011", 1)

        # 3) Diff flags CLASSICAL_STRONG -> CLASSICAL_DEPRECATED as auth regression
        d = diff_scans(con, "scan-v011", "scan-v020")
        assert d["summary_counts"]["auth_regressions"] == 1
        assert d["auth_regressions"][0]["to"] == "CLASSICAL_DEPRECATED/CLASSICAL_DEPRECATED"

        # 4) Fail-closed on invalid nist_transition status or policy_source
        bad_status = _tls_record(
            "scan-bad1",
            "tls://bad.example.com:443",
            nist_transition={"overall_status": "bogus_status"},
        )
        with pytest.raises(ValueError, match="overall_status"):
            ingest_wire_stream(con, io.StringIO(json.dumps(bad_status) + "\n"), "bad1.ndjson")

        bad_src = _tls_record(
            "scan-bad2",
            "tls://bad.example.com:443",
            nist_transition={"policy_source": "/etc/passwd"},
        )
        with pytest.raises(ValueError, match="policy_source"):
            ingest_wire_stream(con, io.StringIO(json.dumps(bad_src) + "\n"), "bad2.ndjson")
    finally:
        con.close()


def test_graduated_risk_and_cli_nist_gates(tmp_path: Path) -> None:
    db_path = tmp_path / "nist_gates.duckdb"
    p256_ndjson = tmp_path / "p256.ndjson"
    p384_ndjson = tmp_path / "p384.ndjson"

    # Legacy v0.1.x style NDJSON without nist_transition to test dynamic --as-of evaluation too
    p256_rec = _tls_record(
        "scan-p256",
        "tls://p256.example.com:443",
        p2_curve="X25519MLKEM768",
        auth_grade="CLASSICAL_DEPRECATED",
        chain_auth_grade="CLASSICAL_DEPRECATED",
        pk_algo="ECDSA",
        pk_bits=256,
        pk_param="P-256",
        sig_algo="ECDSA-SHA256",
    )
    p256_ndjson.write_text(json.dumps(p256_rec) + "\n", encoding="utf-8")

    # Hybrid X25519MLKEM768 + P-384 cert: acceptable past 2027-12-31 under SP 800-56C/135!
    p384_rec = _tls_record(
        "scan-p384",
        "tls://p384.example.com:443",
        p2_curve="X25519MLKEM768",
        auth_grade="CLASSICAL_STRONG",
        chain_auth_grade="CLASSICAL_STRONG",
        pk_algo="ECDSA",
        pk_bits=384,
        pk_param="P-384",
        sig_algo="ECDSA-SHA384",
        nist_transition={
            "effective_as_of": "2028-01-01",
            "policy_source": "embedded_nist_csrc_2026_12",
            "kex_status": "acceptable_hybrid",
            "auth_status": "acceptable",
            "chain_auth_status": "acceptable",
            "overall_status": "acceptable_hybrid",
            "earliest_disallow_after": "2032-12-31",
            "hybrid_exception_applied": True,
        },
    )
    p384_ndjson.write_text(json.dumps(p384_rec) + "\n", encoding="utf-8")

    assert cli_main(["--db", str(db_path), "ingest-wire", str(p256_ndjson)]) == 0
    # Gate must fail closed (exit 1) before correlate runs!
    assert (
        cli_main(
            [
                "--db",
                str(db_path),
                "gate",
                "--scan-id",
                "scan-p256",
                "--fail-on",
                "NIST_DISALLOWED",
            ]
        )
        == 1
    )

    # Correlate as of 2027-06-01: MEDIUM (score 48) + NIST_2027_SUB384_ECC_DISALLOW
    assert (
        cli_main(
            [
                "--db",
                str(db_path),
                "correlate",
                "--scan-id",
                "scan-p256",
                "--as-of",
                "2027-06-01",
            ]
        )
        == 0
    )
    con = connect(db_path)
    try:
        tier, score, gates_j, nist_st, nist_dis = con.execute(
            "SELECT hndl_tier, hndl_score, regulatory_gates_json, nist_status, "
            "nist_disallow_after FROM risk_assessments WHERE scan_id = 'scan-p256'"
        ).fetchone()
        assert tier == "MEDIUM"
        assert score == 48
        assert "NIST_2027_SUB384_ECC_DISALLOW" in json.loads(gates_j)
        assert nist_st == "deprecated"
        assert nist_dis == "2027-12-31"
    finally:
        con.close()

    # In 2027: NIST_DEPRECATED -> exit 2; NIST_DISALLOWED -> exit 0
    assert (
        cli_main(
            [
                "--db",
                str(db_path),
                "gate",
                "--scan-id",
                "scan-p256",
                "--fail-on",
                "NIST_DEPRECATED",
            ]
        )
        == 2
    )
    assert (
        cli_main(
            [
                "--db",
                str(db_path),
                "gate",
                "--scan-id",
                "scan-p256",
                "--fail-on",
                "NIST_DISALLOWED",
            ]
        )
        == 0
    )
    # What-if --as-of 2028-01-01 on gate flips NIST_DISALLOWED -> exit 2
    assert (
        cli_main(
            [
                "--db",
                str(db_path),
                "gate",
                "--scan-id",
                "scan-p256",
                "--as-of",
                "2028-01-01",
                "--fail-on",
                "NIST_DISALLOWED",
            ]
        )
        == 2
    )

    # Re-correlate as of 2028-01-01: auto-escalates to HIGH (score >= 74)
    assert (
        cli_main(
            [
                "--db",
                str(db_path),
                "correlate",
                "--scan-id",
                "scan-p256",
                "--as-of",
                "2028-01-01",
            ]
        )
        == 0
    )
    con = connect(db_path)
    try:
        tier2, score2, nist_st2 = con.execute(
            "SELECT hndl_tier, hndl_score, nist_status "
            "FROM risk_assessments WHERE scan_id = 'scan-p256'"
        ).fetchone()
        assert tier2 == "HIGH"
        assert score2 >= 74
        assert nist_st2 == "disallowed"
    finally:
        con.close()

    # Approved hybrid X25519MLKEM768 + P-384 passes NIST_DISALLOWED & NIST_DEPRECATED in 2028!
    assert cli_main(["--db", str(db_path), "ingest-wire", str(p384_ndjson)]) == 0
    assert (
        cli_main(
            [
                "--db",
                str(db_path),
                "correlate",
                "--scan-id",
                "scan-p384",
                "--as-of",
                "2028-01-01",
            ]
        )
        == 0
    )
    assert (
        cli_main(
            [
                "--db",
                str(db_path),
                "gate",
                "--scan-id",
                "scan-p384",
                "--as-of",
                "2028-01-01",
                "--fail-on",
                "NIST_DISALLOWED",
            ]
        )
        == 0
    )
    assert (
        cli_main(
            [
                "--db",
                str(db_path),
                "gate",
                "--scan-id",
                "scan-p384",
                "--as-of",
                "2028-01-01",
                "--fail-on",
                "NIST_DEPRECATED",
            ]
        )
        == 0
    )


def test_ast_sub384_ecc_high_and_zero_hybrid_false_positives(tmp_path: Path) -> None:
    py_file = tmp_path / "crypto_sample.py"
    py_file.write_text(
        "\n".join(
            [
                "from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519",
                "k256 = ec.generate_private_key(ec.SECP256R1())",
                "k384 = ec.generate_private_key(ec.SECP384R1())",
                "ked = ed25519.Ed25519PrivateKey.generate()",
                "kx = x25519.X25519PrivateKey.generate()",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    py_findings, _, _ = scan_python_file(py_file, "crypto_sample.py")
    by_line = {f["line_number"]: (f["rule_id"], f["severity"]) for f in py_findings}
    assert by_line[2] == ("PY-ECC-SUB384-DEPRECATED", "HIGH")
    assert by_line[3] == ("PY-KEYGEN-CLASSICAL", "MEDIUM")
    assert by_line[4] == ("PY-ECC-SUB384-DEPRECATED", "HIGH")
    assert by_line[5] == ("PY-ECC-SUB384-DEPRECATED", "HIGH")

    assert treesitter_available(), "tree-sitter optional extra must be installed in CI/dev"

    go_file = tmp_path / "crypto_sample.go"
    go_file.write_text(
        "\n".join(
            [
                "package sample",
                "import (",
                '  "crypto/ecdh"',
                '  "crypto/ecdsa"',
                '  "crypto/ed25519"',
                '  "crypto/elliptic"',
                '  "crypto/rand"',
                '  "crypto/tls"',
                ")",
                "func f() {",
                "  _, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)",
                "  _, _ = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)",
                "  _, _, _ = ed25519.GenerateKey(rand.Reader)",
                "  _ = ecdh.X25519()",
                "  _ = tls.Config{CurvePreferences: []tls.CurveID{",
                "    tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,",
                "  }}",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    go_res = scan_treesitter_file(go_file, "crypto_sample.go")
    assert go_res is not None
    go_findings, _, _ = go_res
    go_by_line = {f["line_number"]: (f["rule_id"], f["severity"]) for f in go_findings}
    assert go_by_line[11] == ("GO-ECC-SUB384-DEPRECATED", "HIGH")
    assert go_by_line[12] == ("GO-KEYGEN-ECDSA", "MEDIUM")
    assert go_by_line[13] == ("GO-ECC-SUB384-DEPRECATED", "HIGH")
    assert go_by_line[14] == ("GO-ECC-SUB384-DEPRECATED", "HIGH")
    # Approved hybrid constants must produce zero findings
    assert 15 not in go_by_line and 16 not in go_by_line and 17 not in go_by_line


def test_cyclonedx_17_and_html_dashboard_nist_csp_invariants() -> None:
    con = connect(":memory:")
    try:
        rec = _tls_record(
            "scan-ui",
            "tls://edge.example.com:443",
            p2_curve="X25519MLKEM768",
            auth_grade="CLASSICAL_DEPRECATED",
            chain_auth_grade="CLASSICAL_DEPRECATED",
            nist_transition={
                "effective_as_of": "2027-06-01",
                "policy_source": "custom_override",
                "kex_status": "acceptable_hybrid",
                "auth_status": "deprecated",
                "chain_auth_status": "deprecated",
                "overall_status": "deprecated",
                "earliest_disallow_after": "2027-12-31",
                "hybrid_exception_applied": True,
            },
        )
        ingest_wire_stream(con, io.StringIO(json.dumps(rec) + "\n"), "ui.ndjson")
        correlate_scan(con, "scan-ui")
        assess_risks(con, "scan-ui", as_of="2027-06-01")

        # CycloneDX 1.7 schema-validated export with NIST properties + redaction safety
        doc = export_cyclonedx(
            con, "scan-ui", spec_version="1.7", redactor=Redactor("test-secret-key")
        )
        wire_comp = next(c for c in doc["components"] if c["bom-ref"].startswith("wire:"))
        props = {p["name"]: p["value"] for p in wire_comp["properties"]}
        assert props["pqcmap:nist_overall_status"] == "deprecated"
        assert props["pqcmap:nist_kex_status"] == "acceptable_hybrid"
        assert props["pqcmap:nist_disallow_after"] == "2027-12-31"
        assert props["pqcmap:nist_hybrid_exception"] == "true"
        assert props["pqcmap:nist_policy_source"] == "custom_override"

        # HTML & Markdown dashboard invariants
        payload = build_report_payload(con, "scan-ui")
        assert payload["summary"]["nist_deprecated"] == 1
        assert payload["endpoints"][0]["nist_status"] == "deprecated"
        assert payload["endpoints"][0]["nist_hybrid_exception"] is True
        assert "Dec 31, 2027" in payload["endpoints"][0]["recommended_action"]

        md = render_markdown(payload)
        assert "CLASSICAL\\_DEPRECATED" in md

        html = render_html(payload)
        assert "innerHTML" not in html
        assert "insertAdjacentHTML" not in html
        assert "NIST Cryptographic Algorithm Transition Timelines" in html
        assert "SP 800-56C" in html

        # Verify exact dual SHA-256 CSP matches embedded <style> and <script id="pqcmap-exec">
        sm = re.search(r"<style>(.*?)</style>", html, re.DOTALL)
        xm = re.search(r'<script id="pqcmap-exec">(.*?)</script>', html, re.DOTALL)
        assert sm is not None and xm is not None
        style_hash = base64.b64encode(hashlib.sha256(sm.group(1).encode()).digest()).decode()
        script_hash = base64.b64encode(hashlib.sha256(xm.group(1).encode()).digest()).decode()
        assert f"style-src 'sha256-{style_hash}'" in html
        assert f"script-src 'sha256-{script_hash}'" in html
        assert "default-src 'none'" in html
    finally:
        con.close()


def test_hndl_monotonicity_mixed_weak_and_post_2027_cutoffs() -> None:
    """Lock P1-1: mixed P-256 + RSA-1024/SHA-1 & P-224 stay >= P-256 post-2027 and preserve gate."""
    import itertools

    tier_rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

    # 1. Exact mixed-chain repro: P-256+P-384 vs P-256+RSA-1024/SHA-1 vs P-224 at 2028-01-01.
    con = connect(":memory:")
    try:
        r_p256 = _tls_record(
            "s-mix",
            "tls://p256.lab:443",
            p2_curve="X25519MLKEM768",
            kex_grade="HYBRID_NIST",
            auth_grade="CLASSICAL_DEPRECATED",
            chain_auth_grade="CLASSICAL_DEPRECATED",
            readiness="PARTIAL_KEX_ONLY",
            pk_algo="ECDSA",
            pk_bits=256,
            pk_param="P-256",
            sig_algo="ECDSA-SHA256",
        )
        r_mixed = _tls_record(
            "s-mix",
            "tls://mixed.lab:443",
            p2_curve="X25519MLKEM768",
            kex_grade="HYBRID_NIST",
            auth_grade="CLASSICAL_DEPRECATED",
            chain_auth_grade="CLASSICAL_WEAK",
            readiness="PARTIAL_KEX_ONLY",
            pk_algo="ECDSA",
            pk_bits=256,
            pk_param="P-256",
            sig_algo="ECDSA-SHA256",
        )
        r_mixed["certificates"].append(
            {
                "position": 1,
                "subject": "CN=Weak CA",
                "issuer": "CN=Weak CA",
                "not_before": "2026-01-01T00:00:00Z",
                "not_after": "2030-01-01T00:00:00Z",
                "public_key_algorithm": "RSA",
                "public_key_bits": 1024,
                "signature_algorithm": "SHA1WithRSA",
                "sha256": "b" * 64,
                "spki_sha256": "c" * 64,
                "is_ca": True,
                "is_self_signed": True,
            }
        )
        r_p224 = _tls_record(
            "s-mix",
            "tls://p224.lab:443",
            p2_curve="X25519MLKEM768",
            kex_grade="HYBRID_NIST",
            auth_grade="CLASSICAL_WEAK",
            chain_auth_grade="CLASSICAL_WEAK",
            readiness="PARTIAL_KEX_ONLY",
            pk_algo="ECDSA",
            pk_bits=224,
            pk_param="P-224",
            sig_algo="ECDSA-SHA256",
        )
        ingest_wire_stream(
            con,
            io.StringIO("\n".join(json.dumps(r) for r in (r_p256, r_mixed, r_p224)) + "\n"),
            "mix.ndjson",
        )
        assess_risks(con, "s-mix", as_of="2028-01-01", crqc_horizon_year=2045)
        rows = {
            ep: (tier, int(sc), json.loads(gj))
            for ep, tier, sc, gj in con.execute(
                "SELECT endpoint_key, hndl_tier, hndl_score, regulatory_gates_json "
                "FROM risk_assessments WHERE scan_id='s-mix'"
            ).fetchall()
        }
        assert rows["tls://p256.lab:443"][0] == "HIGH"
        assert rows["tls://p256.lab:443"][1] == 74
        assert "NIST_2027_SUB384_ECC_DISALLOW" in rows["tls://p256.lab:443"][2]

        assert rows["tls://mixed.lab:443"][0] == "HIGH"
        assert rows["tls://mixed.lab:443"][1] >= rows["tls://p256.lab:443"][1]
        assert "NIST_2027_SUB384_ECC_DISALLOW" in rows["tls://mixed.lab:443"][2]

        assert rows["tls://p224.lab:443"][0] == "HIGH"
        assert rows["tls://p224.lab:443"][1] >= rows["tls://p256.lab:443"][1]
    finally:
        con.close()

    # 2. Full 2D monotonicity matrix including CLASSICAL_DEPRECATED across 2026/2027/2028/2033.
    kex_order = [
        "UNKNOWN",
        "CLASSICAL_WEAK",
        "CLASSICAL_DEPRECATED",
        "CLASSICAL_STRONG",
        "HYBRID_NON_NIST",
        "HYBRID_NIST",
        "CNSA_2_0",
    ]
    auth_order = [
        "UNKNOWN",
        "CLASSICAL_WEAK",
        "CLASSICAL_DEPRECATED",
        "CLASSICAL_STRONG",
        "PQC_NIST",
        "CNSA_2_0",
    ]
    kex_curves = {
        "UNKNOWN": ("NONE", None),
        "CLASSICAL_WEAK": ("NONE", None),
        "CLASSICAL_DEPRECATED": ("X25519", None),
        "CLASSICAL_STRONG": ("CurveP384", None),
        "HYBRID_NON_NIST": ("X25519", "X25519Kyber768Draft00"),
        "HYBRID_NIST": ("X25519", "X25519MLKEM768"),
        "CNSA_2_0": ("CurveP384", "SecP384r1MLKEM1024"),
    }
    auth_certs = {
        "UNKNOWN": ("Unknown", 0, "", "Unknown"),
        "CLASSICAL_WEAK": ("ECDSA", 224, "P-224", "ECDSA-SHA256"),
        "CLASSICAL_DEPRECATED": ("ECDSA", 256, "P-256", "ECDSA-SHA256"),
        "CLASSICAL_STRONG": ("RSA", 2048, "", "SHA256WithRSA"),
        "PQC_NIST": ("ML-DSA-65", 0, "", "ML-DSA-65"),
        "CNSA_2_0": ("ML-DSA-87", 0, "", "ML-DSA-87"),
    }
    for as_of_str, z_yr in itertools.product(
        ["2026-06-01", "2027-06-01", "2028-01-01", "2033-01-01"], [2026, 2045]
    ):
        mcon = connect(":memory:")
        try:
            recs = []
            for k, a in itertools.product(kex_order, auth_order):
                p1_c, p2_c = kex_curves[k]
                pk_a, pk_b, pk_p, sig_a = auth_certs[a]
                if k == "CNSA_2_0" and a == "CNSA_2_0":
                    ready = "CNSA_2_0_READY"
                elif k in {"CNSA_2_0", "HYBRID_NIST"} and a in {"CNSA_2_0", "PQC_NIST"}:
                    ready = "HYBRID_NIST_FULL"
                elif k in {"CNSA_2_0", "HYBRID_NIST", "HYBRID_NON_NIST"}:
                    ready = "PARTIAL_KEX_ONLY"
                elif a in {"CNSA_2_0", "PQC_NIST"}:
                    ready = "PARTIAL_AUTH_ONLY"
                else:
                    ready = "NONE"
                rec = _tls_record(
                    "m-scan",
                    f"tls://{k.lower()}--{a.lower()}.lab:443",
                    p1_curve=p1_c,
                    p2_curve=p2_c,
                    kex_grade=k,
                    auth_grade=a,
                    chain_auth_grade=a,
                    readiness=ready,
                    pk_algo=pk_a,
                    pk_bits=pk_b,
                    pk_param=pk_p,
                    sig_algo=sig_a,
                )
                if ready == "CNSA_2_0_READY":
                    rec["grading"]["cnsa2_compliant"] = True
                    rec["grading"]["cnsa2_gaps"] = []
                recs.append(rec)
            ingest_wire_stream(
                mcon, io.StringIO("\n".join(json.dumps(r) for r in recs) + "\n"), "m.ndjson"
            )
            assess_risks(
                mcon,
                "m-scan",
                crqc_horizon_year=z_yr,
                current_year=int(as_of_str[:4]),
                as_of=as_of_str,
            )
            grid: dict[tuple[str, str], tuple[int, int]] = {}
            for ep, t, sc in mcon.execute(
                "SELECT endpoint_key, hndl_tier, hndl_score FROM risk_assessments"
            ).fetchall():
                kp, ap = ep.removeprefix("tls://").removesuffix(".lab:443").split("--", 1)
                grid[(kp.upper(), ap.upper())] = (tier_rank[t], int(sc))
            for i in range(len(kex_order) - 1):
                for a in auth_order:
                    assert grid[(kex_order[i], a)] >= grid[(kex_order[i + 1], a)], (
                        f"KEX inversion at as_of={as_of_str} z={z_yr} auth={a}: "
                        f"{kex_order[i]}={grid[(kex_order[i], a)]} < "
                        f"{kex_order[i + 1]}={grid[(kex_order[i + 1], a)]}"
                    )
            for k in kex_order:
                for j in range(len(auth_order) - 1):
                    assert grid[(k, auth_order[j])] >= grid[(k, auth_order[j + 1])], (
                        f"Auth inversion at as_of={as_of_str} z={z_yr} kex={k}: "
                        f"{auth_order[j]}={grid[(k, auth_order[j])]} < "
                        f"{auth_order[j + 1]}={grid[(k, auth_order[j + 1])]}"
                    )
        finally:
            mcon.close()


def test_cyclonedx_redacts_tampered_nist_db_columns() -> None:
    """Lock P1-2: tampered DB nist_* strings must never bypass Redactor in CycloneDX 1.6/1.7."""
    con = connect(":memory:")
    try:
        rec = _tls_record(
            "scan-tamper",
            "tls://secret.corp.internal:443",
            p2_curve="X25519MLKEM768",
            kex_grade="HYBRID_NIST",
            auth_grade="CLASSICAL_DEPRECATED",
            chain_auth_grade="CLASSICAL_DEPRECATED",
            readiness="PARTIAL_KEX_ONLY",
        )
        ingest_wire_stream(con, io.StringIO(json.dumps(rec) + "\n"), "tamper.ndjson")
        correlate_scan(con, "scan-tamper")
        assess_risks(con, "scan-tamper", as_of="2027-06-01")
        secrets = {
            "nist_policy_source": "/secret/corp/policy.json",
            "nist_overall_status": "SECRET_OVERALL_STATUS",
            "nist_kex_status": "SECRET_KEX_STATUS",
            "nist_auth_status": "SECRET_AUTH_STATUS",
            "nist_chain_auth_status": "SECRET_CHAIN_STATUS",
            "nist_disallow_after": "SECRET_HOST.corp.internal",
            "nist_as_of": "SECRET_DATE_VALUE",
        }
        con.execute(
            """
            UPDATE wire_observations
               SET nist_policy_source = ?,
                   nist_overall_status = ?,
                   nist_kex_status = ?,
                   nist_auth_status = ?,
                   nist_chain_auth_status = ?,
                   nist_disallow_after = ?,
                   nist_as_of = ?
             WHERE scan_id = 'scan-tamper'
            """,
            [
                secrets["nist_policy_source"],
                secrets["nist_overall_status"],
                secrets["nist_kex_status"],
                secrets["nist_auth_status"],
                secrets["nist_chain_auth_status"],
                secrets["nist_disallow_after"],
                secrets["nist_as_of"],
            ],
        )
        red = Redactor("tamper-redact-key")
        for spec_ver in ("1.6", "1.7"):
            doc = export_cyclonedx(con, "scan-tamper", spec_version=spec_ver, redactor=red)
            raw_json = json.dumps(doc)
            for col_name, secret_val in secrets.items():
                assert secret_val not in raw_json, (
                    f"CycloneDX {spec_ver} leaked raw {col_name}={secret_val!r} under --redact"
                )
    finally:
        con.close()
