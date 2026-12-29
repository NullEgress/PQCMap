"""4-pillar unit and adversarial tests for pqcmap-cbom and AST plugin."""

from __future__ import annotations

import base64
import errno
import hashlib
import io
import json
import multiprocessing
import os
import re
import stat
import tempfile
import time
from pathlib import Path

import pytest
import yaml

import pqcmap_cbom
from pqcmap_cbom.ast_plugin.callgraph import attach_call_chains
from pqcmap_cbom.ast_plugin.python_ast import scan_python_bytes
from pqcmap_cbom.ast_plugin.scanner import _walk_dir_fds, scan_repository
from pqcmap_cbom.ast_plugin.treesitter_ast import scan_treesitter_bytes
from pqcmap_cbom.cli import _write_output
from pqcmap_cbom.cli import main as cli_main
from pqcmap_cbom.correlate import _is_quantum_vulnerable_asset, correlate_scan
from pqcmap_cbom.crypto_norm import canonical_serial, hash_public_key_spki
from pqcmap_cbom.db import connect, resolve_scan_id, transaction
from pqcmap_cbom.diff import diff_scans
from pqcmap_cbom.export_cbom import (
    _check_idn_email,
    _check_iri_reference,
    _check_rfc3339_datetime,
    _project_component_to_16,
    export_cyclonedx,
    validate_cyclonedx,
)
from pqcmap_cbom.fs import read_bounded_regular_file, sync_dir, write_atomic_text
from pqcmap_cbom.ingest_cbom import ingest_cbom_file
from pqcmap_cbom.ingest_wire import MAX_LINE_BYTES, ingest_wire_file, ingest_wire_stream
from pqcmap_cbom.inventory import load_inventory_file, match_service
from pqcmap_cbom.redact import Redactor
from pqcmap_cbom.report import _md_escape, build_report_payload, render_html, render_markdown
from pqcmap_cbom.risk import assess_risks


def _walk_dir_fds_worker(wide_str: str, q: multiprocessing.Queue) -> None:
    import resource

    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    files, sk, _warns = _walk_dir_fds(Path(wide_str))
    q.put(f"{len(files)} {sk}")


def _sample_record(
    scan_id: str,
    endpoint_key: str,
    *,
    host: str = "gw.internal.local",
    proto: str = "tls",
    kex_grade: str = "CLASSICAL_STRONG",
    auth_grade: str = "CLASSICAL_STRONG",
    chain_grade: str = "CLASSICAL_STRONG",
    readiness: str = "NONE",
    cnsa2_ok: bool = False,
    mb: str = "none",
    cert_sha: str = "sha256:" + "a" * 64,
    spki_sha: str = "sha256:" + "b" * 64,
    pubkey_algo: str = "RSA",
    sig_algo: str = "SHA256WithRSA",
) -> dict:
    return {
        "schema_version": "pqcmap.scan.v1",
        "scan_id": scan_id,
        "scanned_at": "2026-12-22T20:00:00Z",
        "scanner_version": pqcmap_cbom.__version__,
        "endpoint_key": endpoint_key,
        "target": {
            "host": host,
            "resolved_ip": "10.0.0.5",
            "port": 443,
            "protocol": proto,
            "protocol_detected_by": "explicit_scheme",
        },
        "pass1_classical": {
            "status": "ok",
            "duration_ms": 12,
            "tls": {
                "version": "TLS 1.3",
                "cipher_suite": "TLS_AES_256_GCM_SHA384",
                "curve_id": "X25519",
                "chain_verified": True,
                "peer_cert_count": 1,
            },
        },
        "pass2_pqc": {
            "status": "ok",
            "duration_ms": 18,
            "client_hello_bytes": 1650,
            "negotiated_version": "TLS 1.3",
            "negotiated_cipher_suite": "TLS_AES_256_GCM_SHA384",
            "negotiated_curve_id": "SecP384r1MLKEM1024"
            if kex_grade == "CNSA_2_0"
            else ("X25519MLKEM768" if kex_grade == "HYBRID_NIST" else "X25519"),
            "cnsa2_kex_supported": kex_grade == "CNSA_2_0",
            "middlebox_verdict": mb,
            "downgrade_detected": False,
        },
        "certificates": [
            {
                "position": 0,
                "sha256": cert_sha,
                "spki_sha256": spki_sha,
                "subject": f"CN={host}",
                "issuer": "CN=Test CA",
                "sans": [host],
                "serial_hex": "deadbeef",
                "not_before": "2026-01-01T00:00:00Z",
                "not_after": "2027-01-01T00:00:00Z",
                "public_key_algorithm": pubkey_algo,
                "public_key_bits": 2048 if pubkey_algo == "RSA" else 20736,
                "signature_algorithm": sig_algo,
                "is_ca": False,
                "is_self_signed": False,
            }
        ],
        "grading": {
            "kex_grade": kex_grade,
            "auth_grade": auth_grade,
            "chain_auth_grade": chain_grade,
            "pqc_readiness": readiness,
            "cnsa2_compliant": cnsa2_ok,
            "cnsa2_gaps": [] if cnsa2_ok else ["gap"],
            "middlebox_status": mb,
        },
    }


def test_ingest_wire_validation_and_adversarial_rejection() -> None:
    con = connect(":memory:")
    with pytest.raises(ValueError, match="unsupported schema_version"):
        ingest_wire_stream(
            con, io.StringIO(json.dumps({"schema_version": "evil.v99"}) + "\n"), "bad"
        )
    with pytest.raises(ValueError, match="invalid JSON"):
        ingest_wire_stream(con, io.StringIO("{not-json\n"), "bad")
    with pytest.raises(ValueError, match="zero records"):
        ingest_wire_stream(con, io.StringIO("\n  \n"), "empty")

    # Duplicate scan_id rejected unless replace=True.
    rec = _sample_record("s1", "tls://a.local:443")
    sid, cnt = ingest_wire_stream(con, io.StringIO(json.dumps(rec) + "\n"), "mem")
    assert sid == "s1" and cnt == 1
    with pytest.raises(ValueError, match="already exists"):
        ingest_wire_stream(con, io.StringIO(json.dumps(rec) + "\n"), "mem")
    sid2, _ = ingest_wire_stream(con, io.StringIO(json.dumps(rec) + "\n"), "mem", replace=True)
    assert sid2 == "s1"


def test_full_pipeline_cyclonedx_16_17_schema_validation(tmp_path: Path) -> None:
    con = connect(":memory:")
    r_cnsa = _sample_record(
        "s-main",
        "tls://pqc.lab:443",
        host="pqc.lab",
        kex_grade="CNSA_2_0",
        auth_grade="CNSA_2_0",
        chain_grade="CNSA_2_0",
        readiness="CNSA_2_0_READY",
        cnsa2_ok=True,
        cert_sha="sha256:" + "1" * 64,
        spki_sha="sha256:" + "2" * 64,
        pubkey_algo="ML-DSA-87",
        sig_algo="ML-DSA-87",
    )
    r_shadow = _sample_record(
        "s-main",
        "tls://shadow.lab:443",
        host="shadow.lab",
        cert_sha="sha256:" + "9" * 64,
        spki_sha="sha256:" + "8" * 64,
    )
    r_partial = _sample_record(
        "s-main",
        "tls://partial.lab:443",
        host="partial.lab",
        kex_grade="HYBRID_NIST",
        readiness="PARTIAL_KEX_ONLY",
        cert_sha="sha256:" + "3" * 64,
        spki_sha="sha256:" + "4" * 64,
    )
    ingest_wire_stream(
        con,
        io.StringIO("\n".join(json.dumps(r) for r in [r_cnsa, r_shadow, r_partial]) + "\n"),
        "wire.jsonl",
    )

    # CBOM with one Tier-1 matched cert and one dormant legacy RSA-1024 cert.
    cbom_file = tmp_path / "theia.cbom.json"
    cbom_file.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "metadata": {
                    "tools": {"components": [{"type": "application", "name": "cbomkit-theia"}]}
                },
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "matched-cert",
                        "name": "pqc.lab ML-DSA-87 cert",
                        "hashes": [{"alg": "SHA-256", "content": "1" * 64}],
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {"subjectName": "CN=pqc.lab"},
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "dormant-rsa1024",
                        "name": "legacy-rsa-1024.pem",
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {"subjectName": "CN=old.lab"},
                        },
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    ingest_cbom_file(con, cbom_file)

    inv_file = tmp_path / "inv.yaml"
    inv_file.write_text(
        """
services:
  - name: pqc-core
    endpoint_pattern: "tls://pqc.lab:*"
    exposure: dmz
    system_type: nss
    data_retention_years: 10
    migration_years: 2
    criticality: critical
  - name: shadow-gw
    endpoint_pattern: "tls://shadow.lab:*"
    exposure: internet
    system_type: nss
    data_retention_years: 10
    migration_years: 3
    criticality: critical
""",
        encoding="utf-8",
    )
    assert load_inventory_file(con, inv_file) == 2

    # SQL-injection-like service name must be safely parameterized.
    bad_inv = tmp_path / "bad_inv.yaml"
    bad_inv.write_text("services:\n  - name: x\n    exposure: public_wifi\n", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid exposure"):
        load_inventory_file(con, bad_inv)

    corr = correlate_scan(con, "s-main", min_dormant_scans=1)
    assert corr["matched_tier1"] == 1
    assert corr["shadow_wire_crypto"] == 2
    assert corr["dormant_disk_crypto"] == 1

    risk = assess_risks(con, "s-main", crqc_horizon_year=2030, current_year=2026)
    assert risk["CRITICAL"] == 1  # shadow-gw classical KEX internet NSS
    assert risk["MEDIUM"] == 1  # partial KEX-only (passive HNDL mitigated)
    assert risk["LOW"] == 1  # pqc-core CNSA 2.0 ready

    # Schema-validate BOTH CycloneDX 1.7 and 1.6 exports against official schemas.
    doc17 = export_cyclonedx(con, "s-main", spec_version="1.7")
    validate_cyclonedx(doc17, "1.7")
    doc16 = export_cyclonedx(con, "s-main", spec_version="1.6", redactor=Redactor("fixed-test-key"))
    validate_cyclonedx(doc16, "1.6")
    assert "shadow.lab" not in json.dumps(doc16)
    assert ".redacted.local" in json.dumps(doc16)

    # Scan-to-scan diff detects regression.
    r_reg = _sample_record(
        "s-next",
        "tls://pqc.lab:443",
        host="pqc.lab",
        kex_grade="CLASSICAL_STRONG",
        readiness="NONE",
    )
    ingest_wire_stream(con, io.StringIO(json.dumps(r_reg) + "\n"), "next.jsonl")
    d = diff_scans(con, "s-main", "s-next")
    assert d["summary_counts"]["kex_regressions"] == 1


def test_html_dashboard_xss_hardening_and_markdown() -> None:
    con = connect(":memory:")
    xss_host = "evil</script><script>alert(1)</script>.local"
    rec = _sample_record("s-xss", f"tls://{xss_host}:443", host=xss_host)
    ingest_wire_stream(con, io.StringIO(json.dumps(rec) + "\n"), "xss.jsonl")
    correlate_scan(con, "s-xss")
    assess_risks(con, "s-xss")

    payload = build_report_payload(con, "s-xss")
    html = render_html(payload)
    assert "</script><script>alert(1)" not in html
    assert "\\u003c/script\\u003e" in html
    assert "Content-Security-Policy" in html
    md = render_markdown(payload)
    assert "PQCMap Readiness Report" in md


def test_ast_plugin_multilang_and_symlink_containment(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        """
import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa

def create_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

def main():
    create_key()
    return hashlib.md5(b"abc").hexdigest()
""",
        encoding="utf-8",
    )
    (repo / "srv.go").write_text(
        """package main
import "crypto/tls"
// rsa.GenerateKey(nil, 1024) and InsecureSkipVerify: true in a comment must NOT trigger.
func start() {
    msg := "InsecureSkipVerify: true"
    _ = msg
    _ = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}
}
""",
        encoding="utf-8",
    )
    (repo / "client.js").write_text(
        "function connect() { return crypto.createHash('sha1').update('x'); }\n",
        encoding="utf-8",
    )
    (repo / "Legacy.java").write_text(
        "class Legacy {\n"
        "  void run() throws Exception {\n"
        '    java.security.KeyPairGenerator.getInstance("RSA");\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "tls.c").write_text(
        'void init_tls(void *ctx) { SSL_CTX_set_cipher_list(ctx, "HIGH"); }\n',
        encoding="utf-8",
    )
    # Symlink escaping repo root must be skipped safely.
    secret = tmp_path / "outside.py"
    secret.write_text("import hashlib\nhashlib.md5(b'secret')\n", encoding="utf-8")
    os.symlink(secret, repo / "escape.py")

    con = connect(":memory:")
    res = scan_repository(con, repo, service_name="demo-svc")
    assert res["skipped_symlinks"] == 1
    assert res["treesitter_enabled"] is True
    rows = con.execute(
        "SELECT rule_id, file_path, call_chain_json FROM ast_findings ORDER BY file_path, rule_id"
    ).fetchall()
    rules = {r[0] for r in rows}
    assert "PY-HASH-MD5" in rules
    assert "PY-RSA-SMALL-KEY" in rules
    assert "GO-TLS-SKIP-VERIFY" in rules
    assert "JS-HASH-WEAK" in rules
    assert "JAVA-KEYGEN-CLASSICAL" in rules
    assert "C-TLS-PINNED-CIPHERS" in rules
    assert all("escape.py" not in r[1] for r in rows)
    # Comments and string literals must NOT trigger structural AST rules.
    assert "GO-KEYGEN-RSA" not in rules
    go_skip_lines = con.execute(
        "SELECT line_number FROM ast_findings "
        "WHERE file_path = 'srv.go' AND rule_id = 'GO-TLS-SKIP-VERIFY'"
    ).fetchall()
    assert go_skip_lines == [(7,)]
    # Verify call-chain resolution main -> create_key -> rsa.generate_private_key
    rsa_chains = [json.loads(r[2]) for r in rows if r[0] == "PY-KEYGEN-CLASSICAL"]
    assert any("main" in c and "create_key" in c for c in rsa_chains)


def test_cli_gate_exit_codes(tmp_path: Path) -> None:
    db = tmp_path / "gate.duckdb"
    wire = tmp_path / "wire.jsonl"
    wire.write_text(
        json.dumps(
            _sample_record(
                "g1",
                "tls://mb.local:443",
                mb="middlebox_mtu_intolerance",
                readiness="BLOCKED_MIDDLEBOX",
            )
        )
        + "\n",
        encoding="utf-8",
    )
    assert cli_main(["--db", str(db), "ingest-wire", str(wire)]) == 0
    assert cli_main(["--db", str(db), "correlate"]) == 0
    assert cli_main(["--db", str(db), "gate", "--fail-on", "MIDDLEBOX"]) == 2
    assert cli_main(["--db", str(db), "gate", "--fail-on", "NON_CNSA2"]) == 2


def test_cbomkit_theia_17_plain_subject_and_16_downlevel(tmp_path: Path) -> None:
    con = connect(":memory:")
    rec = _sample_record(
        "t1",
        "tls://edge-gw.lab:443",
        host="edge-gw.lab",
        kex_grade="CNSA_2_0",
        auth_grade="CNSA_2_0",
        chain_grade="CNSA_2_0",
        readiness="CNSA_2_0_READY",
        cnsa2_ok=True,
        pubkey_algo="ML-DSA-87",
        sig_algo="ML-DSA-87",
    )
    ingest_wire_stream(con, io.StringIO(json.dumps(rec) + "\n"), "wire.jsonl")

    theia_17 = tmp_path / "theia_17.cbom.json"
    theia_17.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "version": 1,
                "metadata": {
                    "tools": {"components": [{"type": "application", "name": "cbomkit-theia"}]}
                },
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "theia-cert-1",
                        "name": "edge-gw.lab",
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {
                                "subjectName": "edge-gw.lab",
                                "issuerName": "PQCMap Lab ML-DSA-87 Root CA",
                                "certificateFormat": "X.509",
                                "certificateFileExtension": "pem",
                                "relatedCryptographicAssets": [
                                    {"ref": "theia-alg-1", "type": "algorithm"}
                                ],
                            },
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "theia-alg-1",
                        "name": "ML-DSA-87",
                        "cryptoProperties": {
                            "assetType": "algorithm",
                            "algorithmProperties": {
                                "primitive": "signature",
                                "algorithmFamily": "ML-DSA",
                            },
                        },
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    ingest_cbom_file(con, theia_17, import_id="theia-17")
    corr = correlate_scan(con, "t1")
    assert corr["matched_tier2"] == 1
    assert corr["shadow_wire_crypto"] == 0

    doc17 = export_cyclonedx(con, "t1", spec_version="1.7")
    validate_cyclonedx(doc17, "1.7")
    doc16 = export_cyclonedx(con, "t1", spec_version="1.6")
    validate_cyclonedx(doc16, "1.6")


def test_b01_gate_fail_closed_and_replace_clears_stale(tmp_path: Path) -> None:
    db = tmp_path / "b01.duckdb"
    wire = tmp_path / "wire.jsonl"
    rec = _sample_record("s-b01", "tls://edge.local:443", host="edge.local")
    wire.write_text(json.dumps(rec) + "\n", encoding="utf-8")

    assert cli_main(["--db", str(db), "ingest-wire", str(wire)]) == 0
    # Gate requiring risk_assessments or correlations must fail closed (exit 1) before correlate.
    assert cli_main(["--db", str(db), "gate", "--fail-on", "CRITICAL"]) == 1
    assert cli_main(["--db", str(db), "gate", "--fail-on", "SHADOW_CRYPTO"]) == 1

    assert cli_main(["--db", str(db), "correlate"]) == 0
    assert cli_main(["--db", str(db), "gate", "--fail-on", "SHADOW_CRYPTO"]) == 2

    # Replacing scan must delete stale correlations and risk_assessments.
    assert cli_main(["--db", str(db), "ingest-wire", "--replace", str(wire)]) == 0
    con = connect(db)
    try:
        assert con.execute("SELECT COUNT(*) FROM correlations").fetchone()[0] == 0
        assert con.execute("SELECT COUNT(*) FROM risk_assessments").fetchone()[0] == 0
    finally:
        con.close()
    assert cli_main(["--db", str(db), "gate", "--fail-on", "CRITICAL"]) == 1
    assert cli_main(["--db", str(db), "gate", "--fail-on", "SHADOW_CRYPTO"]) == 1


def test_b02_b09_middlebox_never_downgrades_hndl_and_mosca_boundary(tmp_path: Path) -> None:
    con = connect(":memory:")
    r_mb = _sample_record(
        "s-risk",
        "tls://mb-crit.local:443",
        host="mb-crit.local",
        kex_grade="CLASSICAL_STRONG",
        readiness="BLOCKED_MIDDLEBOX",
        mb="middlebox_mtu_intolerance",
    )
    r_zero = _sample_record(
        "s-risk",
        "tls://zero-z.local:443",
        host="zero-z.local",
        kex_grade="CLASSICAL_STRONG",
        readiness="NONE",
    )
    r_non_nist = _sample_record(
        "s-risk",
        "tls://hyb-nn.local:443",
        host="hyb-nn.local",
        kex_grade="HYBRID_NON_NIST",
        readiness="NONE",
    )
    ingest_wire_stream(
        con,
        io.StringIO("\n".join(json.dumps(r) for r in [r_mb, r_zero, r_non_nist]) + "\n"),
        "risk.jsonl",
    )
    inv = tmp_path / "inv.yaml"
    inv.write_text(
        """
services:
  - name: mb-crit
    endpoint_pattern: "tls://mb-crit.local:*"
    exposure: internet
    system_type: nss
    data_retention_years: 10
    migration_years: 2
    criticality: critical
  - name: zero-z
    endpoint_pattern: "tls://zero-z.local:*"
    exposure: internal
    system_type: standard
    data_retention_years: 0
    migration_years: 1
    criticality: low
  - name: hyb-nn
    endpoint_pattern: "tls://hyb-nn.local:*"
    exposure: internal
    system_type: nss
    data_retention_years: 5
    migration_years: 2
    criticality: medium
""",
        encoding="utf-8",
    )
    load_inventory_file(con, inv)
    assess_risks(con, "s-risk", crqc_horizon_year=2026, current_year=2026)

    rows = {
        r[0]: r[1:]
        for r in con.execute(
            "SELECT endpoint_key, hndl_tier, mosca_z_years, mosca_exceeded FROM risk_assessments"
        ).fetchall()
    }
    assert rows["tls://mb-crit.local:443"] == ("CRITICAL", 0, True)
    assert rows["tls://zero-z.local:443"] == ("HIGH", 0, True)
    assert rows["tls://hyb-nn.local:443"][0] == "MEDIUM"


def test_b06_c09_correlate_idempotent_ssh_fp_hostname_and_vuln_regex(tmp_path: Path) -> None:
    con = connect(":memory:")
    raw_digest = bytes.fromhex("ab" * 32)
    ssh_b64 = "SHA256:" + base64.b64encode(raw_digest).decode("ascii").rstrip("=")
    ssh_hex = raw_digest.hex()

    r_ssh = _sample_record("s-corr", "ssh://bastion.lab:22", host="bastion.lab", proto="ssh")
    r_ssh["target"]["port"] = 22
    r_ssh["pass1_classical"]["ssh"] = {
        "host_key_fingerprint_sha256": ssh_b64,
        "banner": "OpenSSH_10.6",
    }
    r_ssh["certificates"] = []

    r_cert_host = _sample_record("s-corr", "tls://cert:443", host="cert")
    ingest_wire_stream(
        con, io.StringIO(json.dumps(r_ssh) + "\n" + json.dumps(r_cert_host) + "\n"), "corr.jsonl"
    )

    cbom = tmp_path / "ssh_cbom.json"
    cbom.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "ssh-hostkey",
                        "name": "ssh_host_ed25519_key.pub",
                        "hashes": [{"alg": "SHA-256", "content": ssh_hex}],
                        "cryptoProperties": {"assetType": "related-crypto-material"},
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "generic-cert",
                        "name": "cert-rsa.pem",
                        "evidence": {"occurrences": [{"location": "/etc/ssl/certs/cert-rsa.pem"}]},
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {"subjectName": "CN=other.internal"},
                        },
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    ingest_cbom_file(con, cbom, import_id="imp-ssh")

    c1 = correlate_scan(con, "s-corr")
    c2 = correlate_scan(con, "s-corr")
    assert c1 == c2
    total_rows = con.execute("SELECT COUNT(*) FROM correlations WHERE scan_id='s-corr'").fetchone()[
        0
    ]
    assert total_rows == 3  # 1 ssh match + 1 shadow wire (cert) + 1 dormant disk (cert.pem)
    statuses = dict(
        con.execute(
            "SELECT endpoint_key, status FROM correlations WHERE endpoint_key IS NOT NULL"
        ).fetchall()
    )
    ssh_meta = con.execute(
        "SELECT match_tier, match_reason FROM correlations WHERE endpoint_key = ?",
        ["ssh://bastion.lab:22"],
    ).fetchone()
    assert statuses["ssh://bastion.lab:22"] == "matched"
    assert ssh_meta == ("tier1", "exact_ssh_host_key")
    assert statuses["tls://cert:443"] == "shadow_wire_crypto"

    assert (
        _is_quantum_vulnerable_asset("SLH-DSA-SHA2-128s", "algorithm", "signature", None) is False
    )
    assert _is_quantum_vulnerable_asset("ML-DSA-87", "algorithm", "signature", None) is False
    assert _is_quantum_vulnerable_asset("ML-DSA-65", "algorithm", "signature", None) is False
    assert _is_quantum_vulnerable_asset("ML-DSA-87-RSA", "algorithm", "signature", None) is True
    assert (
        _is_quantum_vulnerable_asset(
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "algorithm", "ae", None
        )
        is True
    )


def test_b07_a12_redaction_leak_free_and_collision_free(tmp_path: Path) -> None:
    con = connect(":memory:")
    recs = []
    for i in range(55):
        ip = f"10.10.{i // 10}.{i % 250 + 1}"
        host = f"svc-{i}.secret.corp"
        r = _sample_record(
            "s-red",
            f"tls://{host}:443",
            host=host,
            cert_sha=f"sha256:{i:064x}",
            spki_sha=f"sha256:{i + 1000:064x}",
        )
        r["target"]["resolved_ip"] = ip
        r["certificates"][0]["issuer"] = "CN=Corp Secret Issuing CA,O=AcmeInternal"
        recs.append(r)
    r_ssh_red = _sample_record(
        "s-red", "ssh://bastion.secret.corp:22", host="bastion.secret.corp", proto="ssh"
    )
    r_ssh_red["target"]["port"] = 22
    r_ssh_red["target"]["resolved_ip"] = "10.20.0.9"
    r_ssh_red["pass1_classical"]["ssh"] = {"banner": "SSH-2.0-OpenSSH_9.9 secret-host.corp"}
    r_ssh_red["certificates"] = []
    recs.append(r_ssh_red)
    r_v6 = _sample_record("s-red", "tls://[fd00::42]:443", host="fd00::42")
    r_v6["target"]["resolved_ip"] = "fd00::42"
    recs.append(r_v6)
    ingest_wire_stream(con, io.StringIO("\n".join(json.dumps(r) for r in recs) + "\n"), "red.jsonl")

    cbom = tmp_path / "red_cbom.json"
    cbom.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "version": 1,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "asset-pay",
                        "name": "payments.internal.corp.pem",
                        "evidence": {
                            "occurrences": [{"location": "/etc/ssl/payments.internal.corp.pem"}]
                        },
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {
                                "subjectName": "CN=payments.internal.corp",
                                "issuerName": "CN=Corp Secret Root CA",
                            },
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    ingest_cbom_file(con, cbom, import_id="imp-red")
    correlate_scan(con, "s-red")
    assess_risks(con, "s-red")

    red = Redactor("unit-test-hmac-key")
    doc = export_cyclonedx(con, "s-red", spec_version="1.7", redactor=red)
    validate_cyclonedx(doc, "1.7")
    blob = json.dumps(doc)
    for leak in (
        "secret.corp",
        "secret-host.corp",
        "payments.internal.corp",
        "Corp Secret",
        "fd00::42",
        "10.10.0.1",
        "10.10.5.51",
    ):
        assert leak not in blob
    # Unique bom-refs and redacted IPs.
    refs = [c["bom-ref"] for c in doc["components"]]
    assert len(refs) == len(set(refs))
    assert "TLS_AES_256_GCM_SHA384" in blob
    oid_out = red.text("OID 1.2.840.113549.1.1.11 TLS 1.3 10.0.0.1")
    assert "1.2.840.113549.1.1.11" in oid_out
    assert "1.3" in oid_out
    assert "10.0.0.1" not in oid_out


def test_b08_regression_gate_and_invalid_flag_exit_codes(tmp_path: Path) -> None:
    db = tmp_path / "b08.duckdb"
    base = tmp_path / "base.jsonl"
    curr = tmp_path / "curr.jsonl"
    r_base_a = _sample_record(
        "b1",
        "tls://a.local:443",
        host="a.local",
        kex_grade="CNSA_2_0",
        auth_grade="CNSA_2_0",
        chain_grade="CNSA_2_0",
        readiness="CNSA_2_0_READY",
        cnsa2_ok=True,
        pubkey_algo="ML-DSA-87",
        sig_algo="ML-DSA-87",
    )
    r_base_b = _sample_record(
        "b1",
        "tls://b.local:443",
        host="b.local",
        kex_grade="CLASSICAL_STRONG",
        readiness="NONE",
    )
    base.write_text(json.dumps(r_base_a) + "\n" + json.dumps(r_base_b) + "\n", encoding="utf-8")

    # 1) CNSA_2_0_READY -> HYBRID_NIST_FULL + leaf ML-DSA-87 -> ML-DSA-65
    r_curr_a = _sample_record(
        "c1",
        "tls://a.local:443",
        host="a.local",
        kex_grade="HYBRID_NIST",
        auth_grade="PQC_NIST",
        chain_grade="PQC_NIST",
        readiness="HYBRID_NIST_FULL",
        cnsa2_ok=False,
    )
    # 2) NONE -> BLOCKED_MIDDLEBOX
    r_curr_b = _sample_record(
        "c1",
        "tls://b.local:443",
        host="b.local",
        kex_grade="CLASSICAL_STRONG",
        readiness="BLOCKED_MIDDLEBOX",
        mb="middlebox_mtu_intolerance",
    )
    curr.write_text(json.dumps(r_curr_a) + "\n" + json.dumps(r_curr_b) + "\n", encoding="utf-8")

    assert cli_main(["--db", str(db), "ingest-wire", str(base)]) == 0
    assert cli_main(["--db", str(db), "ingest-wire", str(curr)]) == 0
    assert (
        cli_main(
            [
                "--db",
                str(db),
                "gate",
                "--scan-id",
                "c1",
                "--base-scan-id",
                "b1",
                "--fail-on",
                "REGRESSION",
            ]
        )
        == 2
    )
    # Invalid CLI choice must exit 1 (reserved exit 2 is policy violations only).
    assert cli_main(["--db", str(db), "gate", "--fail-on", "INVALID"]) == 1


def test_b10_markdown_escape_csp_hash_and_ast_idempotence(tmp_path: Path) -> None:
    con = connect(":memory:")
    bad_host = "evil`|x<script>alert(1)</script>\n.local"
    rec = _sample_record("s-b10", f"tls://{bad_host}:443", host=bad_host)
    ingest_wire_stream(con, io.StringIO(json.dumps(rec) + "\n"), "b10.jsonl")
    correlate_scan(con, "s-b10")
    assess_risks(con, "s-b10")
    payload = build_report_payload(con, "s-b10")

    md = render_markdown(payload)
    # Inside CommonMark backtick code spans, literal angle brackets render as <code> text;
    # line breaks are stripped, backticks neutralized, and '|' escaped for GFM tables.
    assert "`tls://evil'\\|x<script>alert(1)</script> .local:443`" in md
    assert "\nevil" not in md
    # Outside code spans, _md_escape HTML-escapes angle brackets and Markdown metacharacters.
    assert _md_escape("<script>alert(1)</script>") == "&lt;script&gt;alert\\(1\\)&lt;/script&gt;"

    html = render_html(payload)
    csp_m = re.search(r"script-src 'sha256-([^']+)'", html)
    assert csp_m is not None
    assert "script-src 'unsafe-inline'" not in html
    script_m = re.search(r'<script id="pqcmap-exec">(.*?)</script>', html, re.DOTALL)
    assert script_m is not None
    expected_b64 = base64.b64encode(
        hashlib.sha256(script_m.group(1).encode("utf-8")).digest()
    ).decode("ascii")
    assert csp_m.group(1) == expected_b64

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("import hashlib\nhashlib.md5(b'1')\n", encoding="utf-8")
    scan_repository(con, repo, service_name="svc")
    c1 = con.execute("SELECT COUNT(*) FROM ast_findings").fetchone()[0]
    scan_repository(con, repo, service_name="svc")
    c2 = con.execute("SELECT COUNT(*) FROM ast_findings").fetchone()[0]
    assert c1 == c2 == 1


def test_a09_a10_a11_a13_stream_bounds_nested_cbom_and_16_projection(tmp_path: Path) -> None:
    con = connect(":memory:")
    with pytest.raises(ValueError, match="exceeds maximum size"):
        ingest_wire_stream(con, io.StringIO("x" * (MAX_LINE_BYTES + 100)), "giant")

    cbom = tmp_path / "v17_rich.cbom.json"
    cbom.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "version": 1,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "dup-ref",
                        "name": "outer-cert",
                        "hashes": [{"alg": "Streebog-256", "content": "ab" * 32}],
                        "externalReferences": [
                            {
                                "type": "citation",
                                "url": "https://example.org/spec",
                                "properties": [{"name": "p", "value": "v"}],
                            }
                        ],
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {
                                "subjectName": "CN=outer.lab",
                                "serialNumber": "00:aa:bb",
                                "fingerprint": {
                                    "alg": "SHA-256",
                                    "content": "ab" * 32,
                                },
                                "certificateFormat": "X.509",
                                "certificateFileExtension": "pem",
                                "subjectPublicKeyRef": "dup-ref",
                            },
                        },
                        "components": [
                            {
                                "type": "cryptographic-asset",
                                "bom-ref": "dup-ref",
                                "name": "nested-alg",
                                "cryptoProperties": {
                                    "assetType": "algorithm",
                                    "algorithmProperties": {
                                        "primitive": "key-wrap",
                                        "ellipticCurve": "nist/P-384",
                                    },
                                },
                            },
                            {
                                "type": "cryptographic-asset",
                                "bom-ref": "quic-proto",
                                "name": "quic-edge",
                                "cryptoProperties": {
                                    "assetType": "protocol",
                                    "protocolProperties": {
                                        "type": "quic",
                                        "cipherSuites": [
                                            {
                                                "name": "TLS_AES_256_GCM_SHA384",
                                                "tlsGroups": ["X25519MLKEM768"],
                                            }
                                        ],
                                    },
                                },
                            },
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    _, count = ingest_cbom_file(con, cbom, import_id="rich17")
    assert count == 3
    refs = [
        r[0]
        for r in con.execute(
            "SELECT bom_ref FROM cbom_assets WHERE import_id='rich17' ORDER BY bom_ref"
        ).fetchall()
    ]
    assert len(set(refs)) == 3

    fifo = tmp_path / "pipe.json"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="regular file"):
        ingest_cbom_file(con, fifo)

    r_ok = _sample_record("s-proj", "tls://outer.lab:443", host="outer.lab")
    ingest_wire_stream(con, io.StringIO(json.dumps(r_ok) + "\n"), "proj.jsonl")
    correlate_scan(con, "s-proj")
    doc16 = export_cyclonedx(con, "s-proj", spec_version="1.6")
    validate_cyclonedx(doc16, "1.6")
    # Internal subjectPublicKeyRef should be rewritten to exported bom-ref prefix.
    certs = [
        c
        for c in doc16["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "certificate"
        and "subjectPublicKeyRef" in c["cryptoProperties"].get("certificateProperties", {})
    ]
    assert len(certs) >= 1
    assert all(
        c["cryptoProperties"]["certificateProperties"]["subjectPublicKeyRef"].startswith(
            "cbom:rich17:"
        )
        for c in certs
    )

    # Invalid certificate timestamp must fail closed at ingestion.
    con_bad = connect(":memory:")
    r_bad = _sample_record("s-bad-dt", "tls://bad-dt.lab:443", host="bad-dt.lab")
    r_bad["certificates"][0]["not_before"] = "bad-date"
    with pytest.raises(ValueError, match=r"not_before|RFC 3339|bad-date"):
        ingest_wire_stream(con_bad, io.StringIO(json.dumps(r_bad) + "\n"), "baddt.jsonl")


def test_a14_a15_a16_ast_precision_depth_binary_and_callgraph(tmp_path: Path) -> None:
    repo = tmp_path / "astrepo"
    repo.mkdir()
    # False positives must stay 0; subtle true positives must fire.
    (repo / "check.py").write_text(
        """
import hashlib as h
import ssl
from cryptography.hazmat.primitives.asymmetric import rsa

def benign(ctx):
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    my_fn(verify=False)
    pqc_sec.generate_private_key()

def risky():
    h.md5(b"x")
    h.new("sha1", b"y")
    rsa.generate_private_key(65537, 1024)
    return ssl._create_unverified_context()
""",
        encoding="utf-8",
    )
    (repo / "clean.js").write_text(
        '// crypto.createHash("md5")\nconst s = "crypto.createHash(\'sha1\')";\n',
        encoding="utf-8",
    )
    (repo / "Clean.java").write_text(
        '// KeyPairGenerator.getInstance("RSA")\nclass Clean { String s = "MD5"; }\n',
        encoding="utf-8",
    )
    # Deeply nested files must not crash with RecursionError.
    (repo / "deep.py").write_text("(" * 1500 + "1" + ")" * 1500 + "\n", encoding="utf-8")
    (repo / "deep.c").write_text("void f(){" + "{" * 1500 + "}" * 1500 + "}\n", encoding="utf-8")
    # Binary NUL file and FIFO must be skipped cleanly.
    (repo / "bin.c").write_bytes(b"int x;\x00\x01\x02void main(){}")
    os.mkfifo(repo / "pipe.py")

    con = connect(":memory:")
    scan_repository(con, repo, service_name="ast-svc")
    rules = {
        (r[0], r[1]) for r in con.execute("SELECT file_path, rule_id FROM ast_findings").fetchall()
    }
    assert ("check.py", "PY-HASH-MD5") in rules
    assert ("check.py", "PY-HASH-SHA1") in rules
    assert ("check.py", "PY-RSA-SMALL-KEY") in rules
    assert ("check.py", "PY-TLS-UNVERIFIED-CTX") in rules
    assert ("check.py", "PY-TLS-12-PIN") not in rules
    assert ("check.py", "PY-TLS-VERIFY-FALSE") not in rules
    assert not any(f in {"clean.js", "Clean.java", "bin.c", "pipe.py"} for f, _ in rules)

    # Call-graph cycle safety, entrypoint stop, and language isolation.
    chains = attach_call_chains(
        findings=[
            {"enclosing_key": "py::mod.a", "symbol": "sink"},
            {"enclosing_key": "go::pkg.run", "symbol": "sink_go"},
        ],
        call_edges={
            "py::mod.a": {"py::mod.b"},
            "py::mod.b": {"py::mod.a"},
            "py::mod.main": {"go::pkg.run"},
        },
        entrypoints={"py::mod.main"},
    )
    assert "mod.a" in chains[0]["call_chain"]
    # Colliding bare function names must stay isolated by language prefix.
    iso = attach_call_chains(
        findings=[{"enclosing_key": "go::app.run", "symbol": "rsa.GenerateKey"}],
        call_edges={"py::app.main": {"py::app.run"}},
        entrypoints={"py::app.main"},
    )
    assert "app.main" not in iso[0]["call_chain"]


def test_c08_c10_c15_c16_atomic_write_inventory_timestamps_and_txn(tmp_path: Path) -> None:
    # _write_output ignores pre-planted <out>.tmp symlink.
    victim = tmp_path / "victim.txt"
    victim.write_text("KEEP", encoding="utf-8")
    out = tmp_path / "out.json"
    os.symlink(victim, tmp_path / "out.json.tmp")
    _write_output(str(out), '{"ok":true}\n')
    assert victim.read_text(encoding="utf-8") == "KEEP"
    assert out.read_text(encoding="utf-8") == '{"ok":true}\n'

    # Inventory strict rejection cases.
    bad_cases = [
        "services:\n  - name: s\n    data_retention_years: true\n",
        'services:\n  - name: s\n    exposure: ""\n',
        "services:\n  - name: s\n    exposure: null\n",
        "services:\n  - name: s\n    expousre: internal\n",
        "services:\n  - name: dup\n  - name: dup\n",
        "a: &x [1, 2]\nservices:\n  - name: *x\n",
    ]
    con = connect(":memory:")
    for idx, content in enumerate(bad_cases):
        p = tmp_path / f"bad_{idx}.yaml"
        p.write_text(content, encoding="utf-8")
        with pytest.raises(ValueError):
            load_inventory_file(con, p)

    inv_fifo = tmp_path / "inv.fifo"
    os.mkfifo(inv_fifo)
    with pytest.raises(ValueError, match="regular file"):
        load_inventory_file(con, inv_fifo)

    # Timestamp ordering picks ...00.500Z over ...00Z.
    r1 = _sample_record("s-old", "tls://t.local:443", host="t.local")
    r1["scanned_at"] = "2026-12-22T20:00:00Z"
    r2 = _sample_record("s-new", "tls://t.local:443", host="t.local")
    r2["scanned_at"] = "2026-12-22T20:00:00.500Z"
    ingest_wire_stream(con, io.StringIO(json.dumps(r1) + "\n"), "1.jsonl")
    ingest_wire_stream(con, io.StringIO(json.dumps(r2) + "\n"), "2.jsonl")
    assert resolve_scan_id(con, None) == "s-new"

    # transaction() never swallows BaseException (KeyboardInterrupt).
    with pytest.raises(KeyboardInterrupt), transaction(con):
        raise KeyboardInterrupt("stop")


def test_r2_ingest_wire_file_nofollow_fifo_strict_bool_and_pass2_tls(tmp_path: Path) -> None:
    con = connect(":memory:")
    target_f = tmp_path / "real.jsonl"
    rec = _sample_record("s-r2w", "tls://p2.lab:443", host="p2.lab")
    rec["pass1_classical"]["tls"]["version"] = "TLS 1.2"
    rec["pass1_classical"]["tls"]["cipher_suite"] = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    rec["pass2_pqc"]["negotiated_version"] = "TLS 1.3"
    rec["pass2_pqc"]["negotiated_cipher_suite"] = "TLS_AES_256_GCM_SHA384"
    target_f.write_text(json.dumps(rec) + "\n", encoding="utf-8")

    sym = tmp_path / "link.jsonl"
    os.symlink(target_f, sym)
    with pytest.raises((OSError, ValueError)):
        ingest_wire_file(con, sym)

    fifo = tmp_path / "wire.fifo"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="regular file"):
        ingest_wire_file(con, fifo)

    ingest_wire_file(con, target_f)
    ver, cipher = con.execute(
        "SELECT tls_version, tls_cipher FROM wire_observations WHERE scan_id='s-r2w'"
    ).fetchone()
    assert (ver, cipher) == ("TLS 1.3", "TLS_AES_256_GCM_SHA384")

    # Reject string bool, inconsistent CNSA 2.0 flag, bad lists/certs, and >4MiB UTF-8 line.
    bad_mutations = []
    r1 = _sample_record("sb1", "tls://a.lab:443")
    r1["grading"]["cnsa2_compliant"] = "false"
    bad_mutations.append(r1)
    r2 = _sample_record("sb2", "tls://a.lab:443", readiness="NONE", cnsa2_ok=True)
    bad_mutations.append(r2)
    r3 = _sample_record("sb3", "tls://a.lab:443")
    r3["grading"]["cnsa2_gaps"] = "not-a-list"
    bad_mutations.append(r3)
    r4 = _sample_record("sb4", "tls://a.lab:443")
    r4["certificates"] = ["not-a-dict"]
    bad_mutations.append(r4)
    for bad in bad_mutations:
        with pytest.raises(ValueError):
            ingest_wire_stream(con, io.StringIO(json.dumps(bad) + "\n"), "bad.jsonl")

    utf8_giant = ("\u00e9" * (MAX_LINE_BYTES // 2 + 100)) + "\n"
    with pytest.raises(ValueError, match="exceeds maximum size"):
        ingest_wire_stream(con, io.StringIO(utf8_giant), "utf8.jsonl")


def test_r2_b201_b202_blank_scan_ids_partial_correlations_and_inventory_clear(
    tmp_path: Path,
) -> None:
    db = tmp_path / "r2_gate.duckdb"
    wire = tmp_path / "w.jsonl"
    wire.write_text(
        json.dumps(_sample_record("s1", "tls://a.lab:443", host="a.lab")) + "\n", encoding="utf-8"
    )
    assert cli_main(["--db", str(db), "ingest-wire", str(wire)]) == 0
    assert cli_main(["--db", str(db), "gate", "--scan-id", "", "--fail-on", "NON_CNSA2"]) == 1
    assert cli_main(["--db", str(db), "diff", "--base", "", "--new", "s1"]) == 1

    cb1 = tmp_path / "cb1.json"
    cb1.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "c-a",
                        "name": "a.lab",
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {"subjectName": "CN=a.lab"},
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    cb2 = tmp_path / "cb2.json"
    cb2.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "c-dormant",
                        "name": "legacy-rsa-1024.pem",
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {"subjectName": "CN=old.lab"},
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    assert cli_main(["--db", str(db), "ingest-cbom", str(cb1), "--import-id", "i1"]) == 0
    assert cli_main(["--db", str(db), "ingest-cbom", str(cb2), "--import-id", "i2"]) == 0
    assert cli_main(["--db", str(db), "correlate"]) == 0
    assert cli_main(["--db", str(db), "gate", "--fail-on", "SHADOW_CRYPTO"]) == 0

    # Replacing i1 clears correlations; partial correlation table must fail closed (exit 1).
    assert (
        cli_main(["--db", str(db), "ingest-cbom", str(cb1), "--import-id", "i1", "--replace"]) == 0
    )
    assert cli_main(["--db", str(db), "gate", "--fail-on", "SHADOW_CRYPTO"]) == 1

    # Re-correlate, then load-inventory clears stale risk_assessments so gate fails closed (exit 1).
    assert cli_main(["--db", str(db), "correlate"]) == 0
    inv = tmp_path / "inv.yaml"
    inv.write_text(
        "services:\n  - name: a\n    endpoint_pattern: 'tls://a.lab:*'\n    exposure: internet\n",
        encoding="utf-8",
    )
    assert cli_main(["--db", str(db), "load-inventory", str(inv)]) == 0
    assert cli_main(["--db", str(db), "gate", "--fail-on", "CRITICAL"]) == 1

    con = connect(db)
    try:
        with pytest.raises(ValueError):
            diff_scans(con, "missing-scan", "s1")
        with pytest.raises(ValueError):
            resolve_scan_id(con, "")
    finally:
        con.close()


def test_r2_b203_b204_correlation_graph_boundaries_and_vuln_regex(tmp_path: Path) -> None:
    con = connect(":memory:")
    r_parent = _sample_record("s-g", "tls://corp.com:443", host="corp.com")
    r_nginx = _sample_record("s-g", "tls://nginx:443", host="nginx")
    r_active = _sample_record("s-g", "tls://api.lab:443", host="api.lab")
    ingest_wire_stream(
        con,
        io.StringIO("\n".join(json.dumps(r) for r in [r_parent, r_nginx, r_active]) + "\n"),
        "g.jsonl",
    )
    cbom = tmp_path / "graph17.json"
    cbom.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "version": 1,
                "metadata": {
                    "component": {"type": "container", "name": "ghcr.io/org/api-legacy:v1"}
                },
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "active-cert",
                        "name": "api.lab",
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {
                                "subjectName": "api.lab",
                                "relatedCryptographicAssets": [
                                    {"ref": "active-alg", "type": "algorithm"}
                                ],
                            },
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "active-alg",
                        "name": "RSA-2048",
                        "cryptoProperties": {
                            "assetType": "algorithm",
                            "algorithmProperties": {"primitive": "signature"},
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "dormant-cert",
                        "name": "dormant.sub.corp.com",
                        "evidence": {
                            "occurrences": [{"location": "/etc/nginx/dormant.sub.corp.com.pem"}]
                        },
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {
                                "subjectName": "CN=dormant.sub.corp.com",
                                "relatedCryptographicAssets": [
                                    {"ref": "dormant-alg", "type": "algorithm"}
                                ],
                            },
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "dormant-alg",
                        "name": "RSA-1024",
                        "cryptoProperties": {
                            "assetType": "algorithm",
                            "algorithmProperties": {"primitive": "signature"},
                        },
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    ingest_cbom_file(con, cbom, import_id="g17")
    inv = tmp_path / "inv.yaml"
    inv.write_text(
        """
services:
  - name: parent-api
    endpoint_pattern: "tls://corp.com:*"
    image_ref: "ghcr.io/org/api"
    exposure: internal
""",
        encoding="utf-8",
    )
    load_inventory_file(con, inv)
    correlate_scan(con, "s-g", min_dormant_scans=1)

    by_ep = dict(
        con.execute(
            "SELECT endpoint_key, status FROM correlations WHERE endpoint_key IS NOT NULL"
        ).fetchall()
    )
    assert by_ep["tls://corp.com:443"] == "shadow_wire_crypto"
    assert by_ep["tls://nginx:443"] == "shadow_wire_crypto"
    assert by_ep["tls://api.lab:443"] == "matched"
    dormants = {
        r[0]
        for r in con.execute(
            "SELECT cbom_bom_ref FROM correlations WHERE status='dormant_disk_crypto'"
        ).fetchall()
    }
    assert "active-alg" not in dormants
    assert "dormant-cert" in dormants

    for safe in (
        "ML_DSA_65",
        "SLH_DSA_SHA2_128S",
        "HashML-DSA-87",
        "x25519_mlkem768",
        "secp384r1_mlkem1024",
        "X25519-ML-KEM-768",
    ):
        assert _is_quantum_vulnerable_asset(safe, "algorithm", "signature", None) is False
    for vuln in ("Ed448", "X448", "ffdhe2048", "ML-DSA-87-RSA"):
        assert _is_quantum_vulnerable_asset(vuln, "algorithm", "signature", None) is True


def test_r2_b205_b206_b207_b208_sni_risk_redact_md_and_yaml_dups(tmp_path: Path) -> None:
    con = connect(":memory:")
    r_sni = _sample_record("s-r2", "tls://10.0.0.10:8443?sni=api.nss.gov", host="10.0.0.10")
    r_sni["target"]["port"] = 8443
    r_sni["target"]["sni"] = "api.nss.gov"
    r_nn = _sample_record(
        "s-r2",
        "tls://nn.lab:443",
        host="nn.lab",
        kex_grade="HYBRID_NON_NIST",
        auth_grade="CLASSICAL_WEAK",
        chain_grade="CLASSICAL_WEAK",
        readiness="PARTIAL_KEX_ONLY",
    )
    r_hn = _sample_record(
        "s-r2",
        "tls://hn.lab:443",
        host="hn.lab",
        kex_grade="HYBRID_NIST",
        auth_grade="CLASSICAL_STRONG",
        chain_grade="CLASSICAL_STRONG",
        readiness="PARTIAL_KEX_ONLY",
    )
    r_nn_std = _sample_record(
        "s-r2",
        "tls://nn-std.lab:443",
        host="nn-std.lab",
        kex_grade="HYBRID_NON_NIST",
        auth_grade="PQC_NIST",
        chain_grade="PQC_NIST",
        readiness="PARTIAL_KEX_ONLY",
    )
    r_bad_leaf = _sample_record(
        "s-r2",
        "tls://leaf.lab:443",
        host="leaf.lab",
        kex_grade="HYBRID_NIST",
        auth_grade="PQC_NIST",
        chain_grade="CLASSICAL_WEAK",
        readiness="PARTIAL_KEX_ONLY",
    )
    ingest_wire_stream(
        con,
        io.StringIO(
            "\n".join(json.dumps(r) for r in [r_sni, r_nn, r_hn, r_nn_std, r_bad_leaf]) + "\n"
        ),
        "r2.jsonl",
    )
    inv = tmp_path / "r2inv.yaml"
    inv.write_text(
        """
services:
  - name: nss-sni
    host_pattern: "*.nss.gov"
    exposure: internet
    system_type: nss
    data_retention_years: 15
    migration_years: 3
  - name: nn
    endpoint_pattern: "tls://nn.lab:*"
    system_type: nss
  - name: hn
    endpoint_pattern: "tls://hn.lab:*"
    system_type: nss
""",
        encoding="utf-8",
    )
    load_inventory_file(con, inv)
    # build_report_payload must fail closed before assess_risks runs.
    with pytest.raises(ValueError, match="risk_assessments"):
        build_report_payload(con, "s-r2")

    assess_risks(con, "s-r2", crqc_horizon_year=2030, current_year=2026)
    risks = {
        r[0]: r[1:]
        for r in con.execute(
            "SELECT endpoint_key, hndl_tier, hndl_score, rationale_json FROM risk_assessments"
        ).fetchall()
    }
    assert risks["tls://10.0.0.10:8443?sni=api.nss.gov"][0] == "CRITICAL"
    assert risks["tls://nn.lab:443"][1] >= risks["tls://hn.lab:443"][1]
    assert "hybrid NIST PQC active" not in risks["tls://nn-std.lab:443"][2]
    assert risks["tls://leaf.lab:443"][0] != "LOW"

    # Redaction edge cases.
    red = Redactor("r2-key")
    for raw_ep in ("tls://10.0.0.1:8443@api.secret.corp", "tls://[db.secret.corp]:443"):
        assert "secret.corp" not in red.endpoint(raw_ep)
    txt = red.text(
        "Host db.secret.corp. at addr:2001:4860:4860::8888 schema pqcmap.scan.v1 OpenSSL 3.5.10.0"
    )
    assert "secret.corp" not in txt
    assert "2001:4860" not in txt
    assert "pqcmap.scan.v1" in txt
    assert "3.5.10.0" in txt
    assert red.token("Cert-A") != red.token("cert-a")

    # Duplicate YAML mapping keys & mixed-type unknown keys must raise ValueError.
    dup = tmp_path / "dup.yaml"
    dup.write_text(
        "services:\n  - name: x\n    exposure: internet\n    exposure: airgap\n", encoding="utf-8"
    )
    with pytest.raises(ValueError):
        load_inventory_file(con, dup)
    mixed = tmp_path / "mixed.yaml"
    mixed.write_text("services:\n  - name: x\n    1: a\n    foo: b\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_inventory_file(con, mixed)

    # Markdown injection hardening (correlate first per P2-1 fail-closed parity).
    correlate_scan(con, "s-r2")
    payload = build_report_payload(con, "s-r2")
    payload["endpoints"][0]["kex_detail"] = "a`![beacon](https://evil.test)"
    md = render_markdown(payload)
    assert "![beacon](https://evil.test)" not in md
    assert "https://evil.test)" not in md


def test_r2_p108_p109_p208_nested_redact_deep_proj_and_iri_rfc3339(tmp_path: Path) -> None:
    con = connect(":memory:")
    cbom = tmp_path / "nested_secret.json"
    cbom.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "version": 1,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "Cert-A",
                        "name": "outer.internal.corp",
                        "components": [
                            {
                                "type": "cryptographic-asset",
                                "bom-ref": "cert-a",
                                "name": "nested.internal.corp",
                                "cryptoProperties": {
                                    "assetType": "certificate",
                                    "certificateProperties": {
                                        "subjectName": "CN=topsecret.internal.corp"
                                    },
                                },
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    ingest_cbom_file(con, cbom, import_id="nest")
    ingest_wire_stream(
        con,
        io.StringIO(json.dumps(_sample_record("sn", "tls://x.lab:443", host="x.lab")) + "\n"),
        "sn.jsonl",
    )
    doc = export_cyclonedx(con, "sn", spec_version="1.7", redactor=Redactor("k-nest"))
    validate_cyclonedx(doc, "1.7")
    blob = json.dumps(doc)
    assert "topsecret.internal.corp" not in blob
    assert "nested.internal.corp" not in blob
    cbom_refs = [c["bom-ref"] for c in doc["components"] if c["bom-ref"].startswith("cbom:")]
    assert len(cbom_refs) == 2

    # Depth-1200 projection must fail with ValueError (not RecursionError).
    deep: dict = {"type": "cryptographic-asset", "bom-ref": "leaf", "name": "leaf"}
    for i in range(1200):
        deep = {
            "type": "cryptographic-asset",
            "bom-ref": f"n-{i}",
            "name": f"n-{i}",
            "components": [deep],
        }
    with pytest.raises(ValueError, match="depth"):
        _project_component_to_16(deep)

    for bad_iri in (
        "http://example.com/%ZZ",
        "://broken",
        "http://example.com:notaport",
        "http://example.com/\u202e",
    ):
        assert _check_iri_reference(bad_iri) is False
    assert _check_rfc3339_datetime("2026-12-22T20:00:00Z\n") is False


def test_r2_p110_p111_p112_p209_p210_ast_and_fd_limits(tmp_path: Path) -> None:
    repo = tmp_path / "r2ast"
    repo.mkdir()
    (repo / "dotted.py").write_text(
        "import cryptography.hazmat.primitives.asymmetric.rsa\n"
        "from cryptography.hazmat.primitives.hashes import MD5\n"
        "import hashlib, ssl\n"
        "def f(ctx):\n"
        "    cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key(65537, 1024)\n"
        "    MD5()\n"
        "    hashlib.new(name='md5')\n"
        "    ctx.options |= ssl.OP_NO_TLSv1_3\n"
        "    return MyEnum.TLSv1\n",
        encoding="utf-8",
    )
    (repo / "deep_expr.py").write_text(
        "import hashlib\nx = a" + ".b" * 500 + "\nhashlib.md5(b'ok')\n", encoding="utf-8"
    )
    (repo / "edge.js").write_text(
        'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";\n'
        'const handleReq = (req) => crypto.createHash("md5").update(req);\n'
        'opts.maxVersion = "TLSv1.2";\n',
        encoding="utf-8",
    )
    (repo / "edge.go").write_text(
        "package p\n"
        'import "crypto/tls"\n'
        "type Custom struct { CipherSuites []uint16 }\n"
        "func g(cfg *tls.Config) {\n"
        "    cfg.MaxVersion = tls.VersionTLS12\n"
        "    _ = Custom{CipherSuites: nil}\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "Edge.java").write_text(
        "class Edge {\n"
        "  void f() throws Exception {\n"
        '    javax.net.ssl.SSLContext.getInstance("SSLv3");\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "edge.c").write_text(
        "void f(void *ctx) {\n"
        "  SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);\n"
        "  SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);\n"
        "}\n",
        encoding="utf-8",
    )

    con = connect(":memory:")
    orig_ntf = tempfile.NamedTemporaryFile

    def forbid_ntf(*args, **kwargs):
        raise AssertionError(f"tempfile created during scan_repository: {args} {kwargs}")

    tempfile.NamedTemporaryFile = forbid_ntf
    try:
        scan_repository(con, repo, service_name="r2-ast")
    finally:
        tempfile.NamedTemporaryFile = orig_ntf

    rows = {
        (r[0], r[1]) for r in con.execute("SELECT file_path, rule_id FROM ast_findings").fetchall()
    }
    assert ("dotted.py", "PY-RSA-SMALL-KEY") in rows
    assert ("dotted.py", "PY-KEYGEN-CLASSICAL") in rows
    assert ("dotted.py", "PY-HASH-MD5") in rows
    assert ("dotted.py", "PY-TLS-NO-13") in rows
    assert ("deep_expr.py", "PY-HASH-MD5") in rows
    assert any(f == "edge.js" and "TLS" in r for f, r in rows)
    assert any(f == "edge.js" and "HASH" in r for f, r in rows)
    assert any(f == "edge.go" and "TLS" in r for f, r in rows)
    assert not any(f == "edge.go" and "CIPHER" in r for f, r in rows)
    assert any(f == "Edge.java" for f, _ in rows)
    c_lines = [
        r[0]
        for r in con.execute(
            "SELECT line_number FROM ast_findings WHERE file_path='edge.c'"
        ).fetchall()
    ]
    assert c_lines == [3]

    js_chains = [
        json.loads(r[0])
        for r in con.execute(
            "SELECT call_chain_json FROM ast_findings WHERE file_path='edge.js'"
        ).fetchall()
    ]
    assert any("handleReq" in c for c in js_chains)

    # 150-subdir walk under RLIMIT_NOFILE=64 in a spawned child process (no fork in pytest).
    wide = tmp_path / "wide"
    for i in range(150):
        d = wide / f"d{i:03d}"
        d.mkdir(parents=True)
        (d / "m.py").write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    ctx = multiprocessing.get_context("spawn")
    q: multiprocessing.Queue = ctx.Queue()
    proc = ctx.Process(target=_walk_dir_fds_worker, args=(str(wide), q))
    proc.start()
    proc.join(timeout=30)
    assert proc.exitcode == 0
    assert q.get(timeout=5) == "150 0"


def test_r2_c206_c208_compose_hardening_invariants() -> None:
    compose = yaml.safe_load(
        (Path(__file__).resolve().parents[2] / "lab" / "docker-compose.yml").read_text(
            encoding="utf-8"
        )
    )
    assert compose["networks"]["pqcmap_internal"]["internal"] is True
    for name, svc in compose["services"].items():
        caps = svc.get("cap_add") or []
        assert "DAC_READ_SEARCH" not in caps
        assert svc.get("cap_drop") == ["ALL"]
        assert svc.get("read_only") is True
        assert "no-new-privileges:true" in (svc.get("security_opt") or [])
        if "build" not in svc and not str(svc.get("image", "")).startswith("${"):
            assert "@sha256:" in str(svc["image"])
        if not name.startswith("openssh-"):
            usr = str(svc.get("user") or "").strip()
            assert usr and usr not in {"0", "0:0", "root", "root:root"}
            assert not caps, f"{name} must have zero cap_add"
        else:
            assert "CHOWN" not in caps
            if name == "openssh-legacy":
                assert svc.get("pull_policy") == "never"
        for t in svc.get("tmpfs") or []:
            assert "noexec" in t and "nosuid" in t and "nodev" in t and "size=" in t


def test_r3_p11_p12_p21_p22_inventory_precedence_spki_and_report_parity(tmp_path: Path) -> None:
    con = connect(":memory:")
    inv1 = tmp_path / "inv1.yaml"
    inv1.write_text(
        "services:\n"
        "  - name: aaa-old-catchall\n"
        '    host_pattern: "*.corp.internal"\n'
        "    exposure: internal\n"
        "    system_type: standard\n",
        encoding="utf-8",
    )
    load_inventory_file(con, inv1)

    inv2 = tmp_path / "inv2.yaml"
    inv2.write_text(
        "services:\n"
        "  - name: payments-nss\n"
        '    host_pattern: "pay.corp.internal"\n'
        "    exposure: internet\n"
        "    system_type: nss\n"
        "    data_retention_years: 15\n"
        "    migration_years: 2\n"
        "  - name: corp-catchall\n"
        '    host_pattern: "*.corp.internal"\n'
        "    exposure: internal\n"
        "    system_type: standard\n"
        "    data_retention_years: 1\n"
        "    migration_years: 1\n",
        encoding="utf-8",
    )
    load_inventory_file(con, inv2)
    names = {r[0] for r in con.execute("SELECT service_name FROM service_inventory").fetchall()}
    assert names == {"payments-nss", "corp-catchall"}

    rec = _sample_record(
        "s-r3",
        "tls://pay.corp.internal:443",
        host="pay.corp.internal",
        auth_grade="CNSA_2_0",
        chain_grade="CLASSICAL_STRONG",
    )
    ingest_wire_stream(con, io.StringIO(json.dumps(rec) + "\n"), "r3.jsonl")
    assess_risks(con, "s-r3", crqc_horizon_year=2030, current_year=2026)
    tier, svc = con.execute(
        "SELECT hndl_tier, service_name FROM risk_assessments WHERE scan_id='s-r3'"
    ).fetchone()
    assert (tier, svc) == ("CRITICAL", "payments-nss")

    # P2-1: build_report_payload fails closed when correlations are missing.
    with pytest.raises(ValueError, match="correlations"):
        build_report_payload(con, "s-r3")
    correlate_scan(con, "s-r3")
    rep = build_report_payload(con, "s-r3")
    assert rep["nsa_actions"][2]["status"].startswith("0 endpoints ")

    # P2-2: unhyphenated key sizes and dsa-with-sha3-* OIDs.
    for v in ("RSA2048", "DSA1024", "DH2048", "id-MLDSA65-RSA3072-PSS-SHA512"):
        assert _is_quantum_vulnerable_asset(v, "algorithm", "signature", None) is True
    assert _is_quantum_vulnerable_asset("MLDSA87", "algorithm", "signature", None) is False
    assert (
        _is_quantum_vulnerable_asset("SLH-DSA-SHA2-128s", "algorithm", "signature", None) is False
    )

    # P1-2: DER SPKI matching on real lab_migrated.jsonl + theia_lab.cbom.json if present.
    tel = Path(__file__).resolve().parents[2] / "lab" / "telemetry"
    if (tel / "theia_lab.cbom.json").is_file() and (tel / "lab_migrated.jsonl").is_file():
        lcon = connect(":memory:")
        ingest_wire_stream(
            lcon,
            io.StringIO((tel / "lab_migrated.jsonl").read_text(encoding="utf-8")),
            "lab_migrated.jsonl",
        )
        ingest_cbom_file(lcon, tel / "theia_lab.cbom.json", import_id="theia")
        corr = correlate_scan(lcon, "lab-migrated-v1")
        assert corr["matched_tier1"] > 0
        dormants = [
            r[0]
            for r in lcon.execute(
                "SELECT cbom_bom_ref FROM correlations WHERE status='dormant_disk_crypto'"
            ).fetchall()
        ]
        assert len(dormants) <= 5
        doc16 = export_cyclonedx(lcon, "lab-migrated-v1", spec_version="1.6")
        validate_cyclonedx(doc16, "1.6")


def test_r3_p13_p14_p23_risk_monotonicity_redact_and_middlebox_gate(tmp_path: Path) -> None:
    import itertools

    con = connect(":memory:")
    # P1-3: UNKNOWN KEX and HYBRID_NON_NIST monotonicity check.
    r_unk = _sample_record(
        "s-mono",
        "tls://unk.lab:443",
        host="unk.lab",
        kex_grade="UNKNOWN",
        auth_grade="CLASSICAL_STRONG",
        chain_grade="CLASSICAL_STRONG",
        readiness="NONE",
    )
    ingest_wire_stream(con, io.StringIO(json.dumps(r_unk) + "\n"), "unk.jsonl")
    assess_risks(con, "s-mono", crqc_horizon_year=2040, current_year=2026)
    unk_tier = con.execute(
        "SELECT hndl_tier FROM risk_assessments WHERE scan_id='s-mono'"
    ).fetchone()[0]
    assert unk_tier in {"HIGH", "CRITICAL"}

    kex_order = [
        "UNKNOWN",
        "CLASSICAL_WEAK",
        "CLASSICAL_STRONG",
        "HYBRID_NON_NIST",
        "HYBRID_NIST",
        "CNSA_2_0",
    ]
    auth_order = ["UNKNOWN", "CLASSICAL_WEAK", "CLASSICAL_STRONG", "PQC_NIST", "CNSA_2_0"]
    tier_rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    for sys_t, exp, z_yr in itertools.product(
        ["standard", "fce", "hva", "nss"], ["internal", "internet"], [2026, 2045]
    ):
        scores: dict[tuple[str, str], tuple[int, int]] = {}
        recs = []
        for k, a in itertools.product(kex_order, auth_order):
            ep = f"tls://{k.lower()}-{a.lower()}.lab:443"
            is_cnsa = k == "CNSA_2_0" and a == "CNSA_2_0"
            recs.append(
                _sample_record(
                    f"m-{sys_t}-{exp}-{z_yr}",
                    ep,
                    host=f"{k.lower()}-{a.lower()}.lab",
                    kex_grade=k,
                    auth_grade=a,
                    chain_grade=a,
                    readiness="CNSA_2_0_READY" if is_cnsa else "NONE",
                    cnsa2_ok=is_cnsa,
                    pubkey_algo="ML-DSA-87" if is_cnsa else "RSA",
                    sig_algo="ML-DSA-87" if is_cnsa else "SHA256WithRSA",
                )
            )
        mcon = connect(":memory:")
        ingest_wire_stream(
            mcon, io.StringIO("\n".join(json.dumps(r) for r in recs) + "\n"), "m.jsonl"
        )
        inv = tmp_path / f"i_{sys_t}_{exp}_{z_yr}.yaml"
        inv.write_text(
            "services:\n  - name: s\n    host_pattern: '*.lab'\n"
            f"    system_type: {sys_t}\n    exposure: {exp}\n",
            encoding="utf-8",
        )
        load_inventory_file(mcon, inv)
        assess_risks(mcon, f"m-{sys_t}-{exp}-{z_yr}", crqc_horizon_year=z_yr, current_year=2026)
        for ep, t, sc in mcon.execute(
            "SELECT endpoint_key, hndl_tier, hndl_score FROM risk_assessments"
        ).fetchall():
            k_part, a_part = ep.removeprefix("tls://").removesuffix(".lab:443").split("-", 1)
            scores[(k_part.upper(), a_part.upper())] = (tier_rank[t], int(sc))
        for i in range(len(kex_order) - 1):
            for a in auth_order:
                assert scores[(kex_order[i], a)] >= scores[(kex_order[i + 1], a)]
        for k in kex_order:
            for j in range(len(auth_order) - 1):
                assert scores[(k, auth_order[j])] >= scores[(k, auth_order[j + 1])]

    # P1-4: valueless query, wildcard SAN, IPs, version preservation, and 8-hextet bad port.
    red = Redactor("r3-hmac-key")
    assert "prod-db-secret" not in red.endpoint("tls://api.corp.internal:443?v=1&prod-db-secret")
    assert "payments.corp.internal" not in red.text("SAN=*.payments.corp.internal")
    ip_txt = red.text("curl 203.0.113.42; nginx: 10.240.15.88; build: 192.168.1.50")
    for leak in ("203.0.113.42", "10.240.15.88", "192.168.1.50"):
        assert leak not in ip_txt
    assert "3.5.10.0" in red.text("OpenSSL 3.5.10.0")
    assert "2001:4860" not in red.text("peer 2001:4860:4860:0:0:0:0:8888:99999")

    # P2-3: inconsistent middlebox_verdict / readiness rejected on ingest-wire.
    bad_mb = _sample_record(
        "s-bad-mb",
        "tls://mb.lab:443",
        readiness="NONE",
        mb="pqc_codepoint_intolerance",
    )
    with pytest.raises(ValueError, match="BLOCKED_MIDDLEBOX"):
        ingest_wire_stream(con, io.StringIO(json.dumps(bad_mb) + "\n"), "bad_mb.jsonl")

    # P3-3: --redact-key without --redact fails closed (exit 1).
    db = tmp_path / "r3_cli.duckdb"
    w = tmp_path / "w.jsonl"
    w.write_text(json.dumps(r_unk) + "\n", encoding="utf-8")
    assert cli_main(["--db", str(db), "ingest-wire", str(w)]) == 0
    assert cli_main(["--db", str(db), "export", "--redact-key", "secret"]) == 1
    assert cli_main(["--db", str(db), "report", "--redact-key", "secret"]) == 1


def test_r3_p101_p102_p103_p201_cbom_redaction_16_pedigree_and_rfc3987(tmp_path: Path) -> None:
    con = connect(":memory:")
    rich = tmp_path / "r3_v17.json"
    rich.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "version": 1,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "parent-asset",
                        "name": "secret-parent.corp",
                        "supplier": {"name": "SecretCorp", "url": ["https://secret.corp"]},
                        "cpe": "cpe:2.3:a:secretcorp:gw:1.0:*:*:*:*:*:*:*",
                        "tags": ["internal-secret-tag"],
                        "licenses": [
                            {"expression": "Apache-2.0", "expressionDetails": []},
                            {"license": {"id": "MIT"}},
                        ],
                        "pedigree": {
                            "ancestors": [
                                {
                                    "type": "library",
                                    "bom-ref": "cbom:secret.corp",
                                    "name": "ancestor.secret.corp",
                                    "externalReferences": [
                                        {
                                            "type": "citation",
                                            "url": "https://ancestor.secret.corp/doc",
                                            "properties": [{"name": "k", "value": "v"}],
                                        }
                                    ],
                                }
                            ]
                        },
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {
                                "type": "private-key",
                                "id": "arn:aws:kms:us-gov-west-1:123456789012:key/secret",
                                "value": "SECRETKEYMATERIALBASE64==",
                            },
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    ingest_cbom_file(con, rich, import_id="r3rich")
    rec = _sample_record("s-r3c", "tls://ok.lab:443", host="ok.lab")
    ingest_wire_stream(con, io.StringIO(json.dumps(rec) + "\n"), "ok.jsonl")

    doc17 = export_cyclonedx(con, "s-r3c", spec_version="1.7", redactor=Redactor("r3-red"))
    validate_cyclonedx(doc17, "1.7")
    blob17 = json.dumps(doc17)
    for leak in (
        "secret.corp",
        "SecretCorp",
        "internal-secret-tag",
        "SECRETKEYMATERIALBASE64",
        "123456789012",
    ):
        assert leak not in blob17

    doc16 = export_cyclonedx(con, "s-r3c", spec_version="1.6")
    validate_cyclonedx(doc16, "1.6")

    # Deep 45-level pedigree must fail closed at ingest (JSON depth > 64).
    deep_ped: dict = {"type": "library", "bom-ref": "leaf", "name": "leaf"}
    for i in range(45):
        deep_ped = {
            "type": "library",
            "bom-ref": f"p-{i}",
            "name": f"p-{i}",
            "pedigree": {"ancestors": [deep_ped]},
        }
    bad_ped = tmp_path / "deep_ped.json"
    bad_ped.write_text(
        json.dumps(
            {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1, "components": [deep_ped]}
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="depth"):
        ingest_cbom_file(con, bad_ped, import_id="deep-ped")

    # RFC 3339 invalid offsets and RFC 3987 §2.2 checks.
    for bad_ts in (
        "2026-12-22T20:00:00+00:60",
        "2026-12-22T20:00:00-22:99",
        "2026-12-22T20:00:00+24:00",
    ):
        assert _check_rfc3339_datetime(bad_ts) is False
    for bad_iri in (
        "https://example.com/a#b#c",
        "https://[::1%dead]/",
        "https://example.com/\ufeff",
        "https://example.com/\ufffe",
        "https://example.com/\U000e0001",
        "https://example.com/\ue000",
    ):
        assert _check_iri_reference(bad_iri) is False
    assert _check_iri_reference("https://example.com/search?q=\ue000") is True


def test_r3_p202_p203_p204_ast_readers_scope_and_go_aliases(tmp_path: Path) -> None:
    from pqcmap_cbom.ast_plugin.python_ast import scan_python_file
    from pqcmap_cbom.ast_plugin.treesitter_ast import scan_treesitter_file

    real_py = tmp_path / "real.py"
    real_py.write_text("x = 1\n", encoding="utf-8")
    sym_py = tmp_path / "sym.py"
    os.symlink(real_py, sym_py)
    fifo_py = tmp_path / "fifo.py"
    os.mkfifo(fifo_py)
    with pytest.raises((OSError, ValueError)):
        scan_python_file(sym_py, "sym.py")
    with pytest.raises(ValueError, match="regular file"):
        scan_python_file(fifo_py, "fifo.py")
    with pytest.raises(ValueError, match="regular file"):
        scan_treesitter_file(fifo_py, "fifo.c")

    repo = tmp_path / "r3ast"
    repo.mkdir()
    (repo / "scope.py").write_text(
        "import hashlib, hmac, requests, ssl\n"
        "def f1():\n"
        "    from ssl import CERT_NONE as x\n"
        "    return x\n"
        "def f2(ctx):\n"
        "    x = 42\n"
        "    ctx.maximum_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_2\n"
        "    ctx.check_hostname: bool = False\n"
        "    hmac.new(b'k', b'm', hashlib.md5)\n"
        "    requests.Session().get('https://x', verify=False)\n"
        "    return my_hashes.MD5()\n",
        encoding="utf-8",
    )
    (repo / "aliased.go").write_text(
        "package p\n"
        "import (\n"
        '  myrsa "crypto/rsa"\n'
        '  mytls "crypto/tls"\n'
        '  mymd5 "crypto/md5"\n'
        ")\n"
        "type Foo struct { CipherSuites []uint16 }\n"
        "func g(cfg *mytls.Config) {\n"
        "  _, _ = myrsa.GenerateKey(nil, 2048)\n"
        "  _ = mymd5.New()\n"
        "  cfg.CipherSuites = nil\n"
        "  _ = Foo{CipherSuites: nil}\n"
        "}\n",
        encoding="utf-8",
    )
    con = connect(":memory:")
    scan_repository(con, repo, service_name="r3-ast")
    f1_f2 = con.execute(
        "SELECT rule_id, line_number FROM ast_findings WHERE file_path='scope.py'"
    ).fetchall()
    # Local CERT_NONE alias must NOT fire on `x = 42` at line 6.
    assert not any(ln == 6 for _r, ln in f1_f2)
    # `my_hashes.MD5()` at line 11 must NOT trigger PY-HASH-MD5.
    assert not any(ln == 11 for _r, ln in f1_f2)
    assert any(ln == 7 for _r, ln in f1_f2)
    assert any(ln == 8 for _r, ln in f1_f2)
    assert any(ln == 9 for _r, ln in f1_f2)
    assert any(ln == 10 for _r, ln in f1_f2)

    go_rules = {
        r[0]
        for r in con.execute(
            "SELECT rule_id FROM ast_findings WHERE file_path='aliased.go'"
        ).fetchall()
    }
    assert "GO-KEYGEN-RSA" in go_rules
    assert "GO-HASH-WEAK" in go_rules
    assert "GO-TLS-PINNED-CIPHERS" in go_rules
    assert (
        con.execute(
            "SELECT COUNT(*) FROM ast_findings WHERE file_path='aliased.go' AND line_number=12"
        ).fetchone()[0]
        == 0
    )


def test_r5_b401_b403_b404_ssh_isolation_serial_and_crypto_defs_oracle(tmp_path: Path) -> None:
    # B4-01: SSH host-key miss must NOT Tier-2 match dormant X.509 cert or inventory.
    con = connect(":memory:")
    ssh_rec = _sample_record(
        "s-b401",
        "ssh://api.corp.lab:22",
        host="api.corp.lab",
        proto="ssh",
        cert_sha="",
        spki_sha="sha256:" + "1" * 64,
        pubkey_algo="Ed25519",
        sig_algo="ssh-ed25519",
    )
    ssh_rec["target"]["port"] = 22
    ssh_rec["certificates"] = []
    ssh_rec["pass1_classical"] = {
        "status": "ok",
        "duration_ms": 5,
        "ssh": {
            "banner": "SSH-2.0-OpenSSH_9.9",
            "host_key_algo": "ssh-ed25519",
            "host_key_bits": 256,
            "host_key_sha256": "SHA256:"
            + base64.b64encode(bytes.fromhex("22" * 32)).decode("ascii").rstrip("="),
        },
    }
    ssh_rec["pass2_pqc"] = {
        "status": "ok",
        "duration_ms": 7,
        "client_hello_bytes": 0,
        "negotiated_kex": "curve25519-sha256",
        "middlebox_verdict": "none",
        "downgrade_detected": False,
    }
    cbom_path = tmp_path / "b401.cbom.json"
    cbom_path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "version": 1,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "x509-api-dormant",
                        "name": "CN=api.corp.lab",
                        "evidence": {
                            "occurrences": [{"location": "/etc/tls/api.corp.lab.pem"}]
                        },
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {
                                "subjectName": "CN=api.corp.lab",
                                "issuerName": "CN=Corp CA",
                                "serialNumber": "00",
                            },
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "x509-api-key",
                        "name": "api.corp.lab.crt",
                        "evidence": {
                            "occurrences": [{"location": "/etc/tls/api.corp.lab.crt"}]
                        },
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {
                                "type": "public-key",
                                "algorithmRef": "rsa-1024",
                            },
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "rsa-1024",
                        "name": "RSA-1024",
                        "cryptoProperties": {
                            "assetType": "algorithm",
                            "algorithmProperties": {
                                "primitive": "signature",
                                "algorithmFamily": "RSASSA-PSS",
                            },
                        },
                    },
                ],
                "dependencies": [
                    {"ref": "x509-api-dormant", "dependsOn": ["x509-api-key"]}
                ],
            }
        ),
        encoding="utf-8",
    )
    inv_path = tmp_path / "b401_inv.yaml"
    inv_path.write_text(
        "services:\n"
        "  - name: api\n"
        "    host_pattern: api.corp.lab\n"
        "    exposure: internal\n"
        "    system_type: standard\n"
        "    image_ref: registry.corp.lab/api:1\n",
        encoding="utf-8",
    )
    ingest_wire_stream(con, io.StringIO(json.dumps(ssh_rec) + "\n"), "b401.jsonl")
    ingest_cbom_file(con, cbom_path, import_id="b401")
    load_inventory_file(con, inv_path)
    corr = correlate_scan(con, "s-b401", min_dormant_scans=1)
    assert corr["shadow_wire_crypto"] == 1
    assert corr["dormant_disk_crypto"] >= 1
    db_b401 = tmp_path / "b401.duckdb"
    w_b401 = tmp_path / "b401.jsonl"
    w_b401.write_text(json.dumps(ssh_rec) + "\n", encoding="utf-8")
    assert cli_main(["--db", str(db_b401), "ingest-wire", str(w_b401)]) == 0
    assert cli_main(["--db", str(db_b401), "ingest-cbom", str(cbom_path)]) == 0
    assert cli_main(["--db", str(db_b401), "load-inventory", str(inv_path)]) == 0
    assert cli_main(["--db", str(db_b401), "correlate", "--scan-id", "s-b401"]) == 0
    assert cli_main(["--db", str(db_b401), "gate", "--fail-on", "SHADOW_CRYPTO"]) == 2

    # B4-03: Empty wire serial_hex must NOT match CBOM serialNumber="00"; 0x00:aa:bb MUST match.
    con_ser = connect(":memory:")
    rec_empty = _sample_record(
        "s-b403",
        "tls://empty.corp.lab:443",
        host="empty.corp.lab",
        cert_sha="sha256:" + "3" * 64,
        spki_sha="sha256:" + "4" * 64,
    )
    rec_empty["certificates"][0]["issuer"] = "CN=Corp CA"
    rec_empty["certificates"][0]["serial_hex"] = ""
    rec_hex = _sample_record(
        "s-b403",
        "tls://hex.corp.lab:443",
        host="hex.corp.lab",
        cert_sha="sha256:" + "5" * 64,
        spki_sha="sha256:" + "6" * 64,
    )
    rec_hex["certificates"][0]["issuer"] = "CN=Hex CA"
    rec_hex["certificates"][0]["serial_hex"] = "0x00:aa:bb"
    cbom_ser = tmp_path / "b403.cbom.json"
    cbom_ser.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "version": 1,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "cert-zero",
                        "name": "zero-serial-rsa",
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {
                                "subjectName": "CN=other.corp.lab",
                                "issuerName": "CN=Corp CA",
                                "serialNumber": "00",
                            },
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "cert-hex",
                        "name": "hex-serial-rsa",
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {
                                "subjectName": "CN=unrelated.lab",
                                "issuerName": "CN=Hex CA",
                                "serialNumber": "00:aa:bb",
                            },
                        },
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    ingest_wire_stream(
        con_ser,
        io.StringIO(json.dumps(rec_empty) + "\n" + json.dumps(rec_hex) + "\n"),
        "b403.jsonl",
    )
    ingest_cbom_file(con_ser, cbom_ser, import_id="b403")
    c_ser = correlate_scan(con_ser, "s-b403", min_dormant_scans=1)
    assert c_ser["matched_tier1"] == 1
    assert c_ser["shadow_wire_crypto"] == 1
    assert c_ser["dormant_disk_crypto"] == 1

    # B4-04: Exhaustive bundled schemas/cryptography-defs.schema.json oracle check.
    defs_path = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "pqcmap_cbom"
        / "schemas"
        / "cryptography-defs.schema.json"
    )
    defs = json.loads(defs_path.read_text(encoding="utf-8"))["definitions"]
    for curve in defs["ellipticCurvesEnum"]["enum"]:
        assert _is_quantum_vulnerable_asset(curve, "algorithm", "key-agree", None) is True, curve
        short = curve.split("/", 1)[1] if "/" in curve else curve
        assert _is_quantum_vulnerable_asset(short, "algorithm", "key-agree", None) is True, short
    for tok in (
        "RSASSA-PSS",
        "RSASSA-PKCS1",
        "RSAES-OAEP",
        "RSAES-PKCS1",
        "id-MLDSA65-RSASSA-PSS-SHA512",
        "Composite-ML-DSA",
        "EdDSA",
        "FFDH",
        "ECDHE",
        "DHE",
        "DHE-2048",
        "DHE2048",
        "ECIES",
        "MQV",
        "X3DH",
    ):
        assert _is_quantum_vulnerable_asset(tok, "algorithm", "signature", None) is True, tok
    for safe in (
        "ML-KEM-768",
        "ML-KEM-1024",
        "ML-DSA-65",
        "ML-DSA-87",
        "SLH-DSA-SHA2-128s",
        "FN-DSA-512",
        "Falcon-1024",
        "LMS",
        "XMSS",
        "HQC-128",
        "BIKE-L1",
        "FrodoKEM-976",
        "Classic-McEliece-348864",
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
    ):
        assert _is_quantum_vulnerable_asset(safe, "algorithm", "kem", None) is False, safe


def test_r5_b402_b405_r4p203_ipv6_redact_cnsa2_gate_and_middlebox(tmp_path: Path) -> None:
    # B4-02: IPv6 compressed/full/v4-mapped valid 5-digit ports and bad ports.
    red = Redactor("r5-hmac-key")
    cases = [
        ("peer fd00:1234:5678::1:54321", ("fd00:", "1234:5678"), ":54321"),
        ("::1:65535", ("::1",), ":65535"),
        ("2001:4860:4860::8888:99999", ("2001:4860", "99999"), "]:"),
        ("fd00:1234::1:badport", ("fd00:", "badport"), "]:"),
        ("2001:4860:4860:0:0:0:0:8888:badport", ("2001:4860", "badport"), "]:"),
        ("::ffff:10.0.0.5:54321", ("10.0.0.5",), ":54321"),
    ]
    for raw, forbidden, expected_sub in cases:
        out = red.text(raw)
        for bad in forbidden:
            assert bad not in out, f"{bad!r} leaked in {out!r}"
        assert expected_sub in out, f"{expected_sub!r} missing in {out!r}"

    # Verify B4-02 round-trip through export_cyclonedx component properties.
    con = connect(":memory:")
    cbom_ip = tmp_path / "b402.cbom.json"
    cbom_ip.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "version": 1,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "ip-prop",
                        "name": "gw",
                        "properties": [
                            {"name": "peer", "value": "fd00:1234:5678::1:54321"},
                            {"name": "bad", "value": "2001:4860:4860:0:0:0:0:8888:badport"},
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    ingest_cbom_file(con, cbom_ip, import_id="b402")
    wire = _sample_record("s-b402", "tls://ok.lab:443", host="ok.lab")
    ingest_wire_stream(con, io.StringIO(json.dumps(wire) + "\n"), "b402.jsonl")
    doc_red = export_cyclonedx(con, "s-b402", spec_version="1.7", redactor=red)
    validate_cyclonedx(doc_red, "1.7")
    blob_red = json.dumps(doc_red)
    for leak in ("fd00:1234", "2001:4860", "badport"):
        assert leak not in blob_red

    # B4-05: CNSA_2_0_READY / cnsa2_compliant requires ALL 3 grades == CNSA_2_0.
    for field in ("kex_grade", "auth_grade", "chain_auth_grade"):
        bad_cnsa = _sample_record(
            "s-b405",
            f"tls://bad-{field}.lab:443",
            kex_grade="CNSA_2_0",
            auth_grade="CNSA_2_0",
            chain_grade="CNSA_2_0",
            readiness="CNSA_2_0_READY",
            cnsa2_ok=True,
        )
        bad_cnsa["grading"][field] = "CLASSICAL_WEAK"
        with pytest.raises(ValueError, match="CNSA_2_0"):
            ingest_wire_stream(con, io.StringIO(json.dumps(bad_cnsa) + "\n"), "bad.jsonl")

    # Verify CLI gate --fail-on NON_CNSA2 checks all 5 columns directly in DB.
    db_b405 = tmp_path / "b405.duckdb"
    good = _sample_record(
        "s-b405-ok",
        "tls://ok.lab:443",
        kex_grade="CNSA_2_0",
        auth_grade="CNSA_2_0",
        chain_grade="CNSA_2_0",
        readiness="CNSA_2_0_READY",
        cnsa2_ok=True,
        pubkey_algo="ML-DSA-87",
        sig_algo="ML-DSA-87",
    )
    w_ok = tmp_path / "ok.jsonl"
    w_ok.write_text(json.dumps(good) + "\n", encoding="utf-8")
    assert cli_main(["--db", str(db_b405), "ingest-wire", str(w_ok)]) == 0
    assert cli_main(["--db", str(db_b405), "gate", "--fail-on", "NON_CNSA2"]) == 0
    dcon = connect(db_b405)
    dcon.execute("UPDATE wire_observations SET kex_grade = 'CLASSICAL_WEAK'")
    dcon.close()
    assert cli_main(["--db", str(db_b405), "gate", "--fail-on", "NON_CNSA2"]) == 2

    # R4-P2-03: contradictory pass2="none" vs grading="middlebox_mtu_intolerance" fails closed;
    # Go-emitted downgrade_detected=True + pass2="none" + grading="downgrade_detected" persists.
    bad_mb = _sample_record(
        "s-mb-bad", "tls://mb.lab:443", readiness="BLOCKED_MIDDLEBOX", mb="none"
    )
    bad_mb["grading"]["middlebox_status"] = "middlebox_mtu_intolerance"
    with pytest.raises(ValueError, match="middlebox"):
        ingest_wire_stream(con, io.StringIO(json.dumps(bad_mb) + "\n"), "mb_bad.jsonl")

    dg_mb = _sample_record("s-mb-dg", "tls://dg.lab:443", readiness="BLOCKED_MIDDLEBOX", mb="none")
    dg_mb["pass2_pqc"]["downgrade_detected"] = True
    dg_mb["grading"]["middlebox_status"] = "downgrade_detected"
    ingest_wire_stream(con, io.StringIO(json.dumps(dg_mb) + "\n"), "mb_dg.jsonl")
    assert (
        con.execute(
            "SELECT middlebox_verdict FROM wire_observations WHERE scan_id='s-mb-dg'"
        ).fetchone()[0]
        == "downgrade_detected"
    )

    # P3: _write_output expands "~" and dashboard.html.j2 styles light-mode .b-matched.
    fake_home = tmp_path / "fakehome"
    fake_home.mkdir()
    orig_home = os.environ.get("HOME")
    os.environ["HOME"] = str(fake_home)
    try:
        _write_output("~/nested/out.txt", "ok")
    finally:
        if orig_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = orig_home
    assert (fake_home / "nested" / "out.txt").read_text(encoding="utf-8") == "ok"
    tpl = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "pqcmap_cbom"
        / "templates"
        / "dashboard.html.j2"
    ).read_text(encoding="utf-8")
    assert '[data-theme="light"] .b-matched' in tpl


def test_r5_r4p101_r4p102_9family_redact_jsf_uri_and_format_oracle(tmp_path: Path) -> None:
    from pqcmap_cbom.export_cbom import _FORMAT_CHECKER

    # Verify 100% of "format" keywords across all 5 bundled schemas are registered.
    schemas_dir = Path(__file__).resolve().parents[1] / "src" / "pqcmap_cbom" / "schemas"
    found_formats: set[str] = set()
    for sp in schemas_dir.glob("*.json"):
        stack = [json.loads(sp.read_text(encoding="utf-8"))]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                fmt = node.get("format")
                if isinstance(fmt, str):
                    found_formats.add(fmt)
                stack.extend(node.values())
            elif isinstance(node, list):
                stack.extend(node)
    assert found_formats <= set(_FORMAT_CHECKER.checkers)
    assert _check_iri_reference("https://example.com/\u061c") is False

    # R4-P1-02: JSF-signed CycloneDX 1.6 & 1.7 CBOMs must pass for RS256/Ed25519 and reject bad URI.
    for ver in ("1.6", "1.7"):
        for alg in ("RS256", "Ed25519"):
            validate_cyclonedx(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": ver,
                    "version": 1,
                    "signature": {"algorithm": alg, "value": "c2lnbmF0dXJl"},
                },
                ver,
            )
        for bad_alg in ("not a uri", "relative/path"):
            with pytest.raises(ValueError, match="schema"):
                validate_cyclonedx(
                    {
                        "bomFormat": "CycloneDX",
                        "specVersion": ver,
                        "version": 1,
                        "signature": {"algorithm": bad_alg, "value": "c2lnbmF0dXJl"},
                    },
                    ver,
                )

    # R4-P1-01: 9-family CycloneDX 1.7 CBOM redaction across both 1.7 & 1.6 exports.
    sentinels = [
        "SENT_DATA_NAME",
        "SENT_CUSTODIAN",
        "SENT_MODEL_USER",
        "SENT_SWID_TAG",
        "SENT_RELNOTE_TITLE",
        "SENT_SIG_KEYID",
        "SENT_PATENT_ASSERTER",
        "SENT_LIC_NAME",
        "SENT_LIC_ALTID",
        "SENT_EXT_NAME",
        "c2VudGluZWwtY2VydC1iNjQ=",
    ]
    raw_b64_data = base64.b64encode(b"SENT_DATA_ATTACHMENT_BODY").decode("ascii")
    rich = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "signature": {"algorithm": "Ed25519", "keyId": "SENT_SIG_KEYID", "value": "c2ln"},
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "r5-comp-1",
                "name": "svc.secret.corp",
                "omniborId": ["gitoid:blob:sha1:1111111111111111111111111111111111111111"],
                "swhid": ["swh:1:cnt:2222222222222222222222222222222222222222"],
                "data": [
                    {
                        "bom-ref": "data-ref-1",
                        "type": "dataset",
                        "name": "SENT_DATA_NAME",
                        "description": "desc SENT_DATA_NAME",
                        "sensitiveData": ["SENT_DATA_NAME"],
                        "contents": {
                            "attachment": {
                                "contentType": "text/plain",
                                "encoding": "base64",
                                "content": raw_b64_data,
                            },
                            "url": "https://secret.corp/SENT_DATA_NAME",
                            "properties": [{"name": "k", "value": "SENT_DATA_NAME"}],
                        },
                        "governance": {
                            "custodians": [{"organization": {"name": "SENT_CUSTODIAN"}}]
                        },
                    }
                ],
                "modelCard": {
                    "modelParameters": {
                        "datasets": [{"ref": "data-ref-1"}],
                    },
                    "considerations": {"users": ["SENT_MODEL_USER"]},
                    "properties": [{"name": "mc", "value": "SENT_MODEL_USER"}],
                },
                "swid": {
                    "tagId": "SENT_SWID_TAG",
                    "name": "SENT_SWID_TAG",
                    "url": "https://secret.corp/swid/SENT_SWID_TAG",
                    "text": {"content": "SENT_SWID_TAG"},
                },
                "releaseNotes": {
                    "type": "major",
                    "title": "SENT_RELNOTE_TITLE",
                    "description": "SENT_RELNOTE_TITLE",
                    "tags": ["SENT_RELNOTE_TITLE"],
                    "aliases": ["SENT_RELNOTE_TITLE"],
                    "notes": [{"text": {"content": "SENT_RELNOTE_TITLE"}}],
                    "properties": [{"name": "rn", "value": "SENT_RELNOTE_TITLE"}],
                },
                "signature": {
                    "algorithm": "RS256",
                    "keyId": "SENT_SIG_KEYID",
                    "value": "c2lnbmF0dXJl",
                    "certificatePath": ["c2VudGluZWwtY2VydC1iNjQ="],
                },
                "patentAssertions": [
                    {
                        "bom-ref": "pat-1",
                        "assertionType": "ownership",
                        "patentRefs": ["https://secret.corp/pat/SENT_PATENT_ASSERTER"],
                        "asserter": {
                            "name": "SENT_PATENT_ASSERTER",
                            "email": "SENT_PATENT_ASSERTER@secret.corp",
                        },
                        "notes": "SENT_PATENT_ASSERTER",
                    }
                ],
                "licenses": [
                    {
                        "license": {
                            "name": "SENT_LIC_NAME",
                            "licensing": {"altIds": ["SENT_LIC_ALTID"]},
                        }
                    }
                ],
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "subjectName": "CN=svc.secret.corp",
                        "certificateExtensions": [
                            {"customExtensionName": "SENT_EXT_NAME", "customExtensionValue": "v"}
                        ],
                    },
                },
            }
        ],
    }
    validate_cyclonedx(rich, "1.7")
    cbom_p = tmp_path / "r4p101.json"
    cbom_p.write_text(json.dumps(rich), encoding="utf-8")
    con = connect(":memory:")
    ingest_cbom_file(con, cbom_p, import_id="r4p101")
    ingest_wire_stream(
        con,
        io.StringIO(json.dumps(_sample_record("s-r4p101", "tls://ok.lab:443")) + "\n"),
        "w.jsonl",
    )
    red = Redactor("r4p101-hmac-key")
    for spec in ("1.7", "1.6"):
        doc = export_cyclonedx(con, "s-r4p101", spec_version=spec, redactor=red)
        validate_cyclonedx(doc, spec)
        assert "signature" not in doc
        dumped = json.dumps(doc)
        for s in sentinels:
            assert s not in dumped, f"{s} leaked in spec {spec}"
        assert raw_b64_data not in dumped
        assert "1111111111111111111111111111111111111111" not in dumped
        assert "2222222222222222222222222222222222222222" not in dumped


def test_r5_r4p202_r4p205_r4p206_ast_shadow_with_verify_and_spki(tmp_path: Path) -> None:
    # R4-P2-02: shadowed non-stdlib Go imports must produce 0 findings; aliased stdlib fires.
    shadow_go = (
        b"package p\n"
        b"import (\n"
        b'  tls "example.com/custom/tls"\n'
        b'  rsa "example.com/custom/rsa"\n'
        b'  md5 "example.com/custom/md5"\n'
        b")\n"
        b"func f() {\n"
        b"  _ = &tls.Config{CipherSuites: nil, MaxVersion: tls.VersionTLS12}\n"
        b"  _, _ = rsa.GenerateKey(nil, 2048)\n"
        b"  _ = md5.New()\n"
        b"}\n"
    )
    f_shadow, _, _, _ = scan_treesitter_bytes(shadow_go, ".go", "shadow.go")
    assert f_shadow == []
    real_go = (
        b"package p\n"
        b'import mytls "crypto/tls"\n'
        b"func f() { _ = &mytls.Config{CipherSuites: nil, MaxVersion: mytls.VersionTLS12} }\n"
    )
    f_real, _, _, _ = scan_treesitter_bytes(real_go, ".go", "real.go")
    real_rules = {f["rule_id"] for f in f_real}
    assert {"GO-TLS-PINNED-CIPHERS", "GO-TLS-WEAK-VER"} <= real_rules

    # R4-P2-05: with/async with HTTP clients and <client>.verify = False.
    py_src = (
        b"import httpx, requests\n"
        b"def f(u, custom):\n"
        b"    with httpx.Client() as c:\n"
        b"        c.get(u, verify=False)\n"
        b"    s = requests.Session()\n"
        b"    s.verify = False\n"
        b"    s.get(u)\n"
        b"    custom.verify = False\n"
        b"async def g(u):\n"
        b"    async with httpx.AsyncClient() as ac:\n"
        b"        await ac.get(u, verify=False)\n"
    )
    py_findings, _, _, _ = scan_python_bytes(py_src, "clients.py")
    vf_lines = sorted(
        f["line_number"] for f in py_findings if f["rule_id"] == "PY-TLS-VERIFY-FALSE"
    )
    assert vf_lines == [4, 6, 11]

    # R4-P2-06: JWK / non-ASN.1 public-key -> spki_sha256 NULL; unpadded DER & PEM -> exact hash.
    der = bytes.fromhex("302a300506032b6570032100") + bytes(range(32))
    der_unpadded = base64.b64encode(der).decode("ascii").rstrip("=")
    pem = (
        "-----BEGIN PUBLIC KEY-----\n"
        + base64.b64encode(der).decode("ascii")
        + "\n-----END PUBLIC KEY-----"
    )
    expected = "sha256:" + hashlib.sha256(der).hexdigest()
    cbom_spki = tmp_path / "r4p206.cbom.json"
    cbom_spki.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "version": 1,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "bad-jwk",
                        "name": "bad-jwk",
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {
                                "type": "public-key",
                                "format": "JWK",
                                "value": "deadbeef",
                            },
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "bad-non-asn1",
                        "name": "bad-non-asn1",
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {
                                "type": "public-key",
                                "format": "DER",
                                "value": base64.b64encode(b"hello world!").decode("ascii"),
                            },
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "good-unpadded",
                        "name": "good-unpadded",
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {
                                "type": "public-key",
                                "format": "DER",
                                "value": der_unpadded,
                            },
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "good-pem",
                        "name": "good-pem",
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {
                                "type": "public-key",
                                "format": "PEM",
                                "value": pem,
                            },
                        },
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    con_spki = connect(":memory:")
    ingest_cbom_file(con_spki, cbom_spki, import_id="r4p206")
    got = dict(
        con_spki.execute("SELECT bom_ref, spki_sha256 FROM cbom_assets").fetchall()
    )
    assert got["bad-jwk"] is None
    assert got["bad-non-asn1"] is None
    assert got["good-unpadded"] == expected
    assert got["good-pem"] == expected


def test_r6_c_findings_symlink_root_atomic_fsync_and_lab_script(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # R5-C-P1-01: top-level symlinked repo_path must fail closed before traversal.
    real_repo = tmp_path / "real_repo"
    real_repo.mkdir()
    (real_repo / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    repo_link = tmp_path / "repo_link"
    os.symlink(real_repo, repo_link)
    con = connect(":memory:")
    with pytest.raises((OSError, ValueError)):
        scan_repository(con, repo_link, service_name="sym")
    res = scan_repository(con, real_repo, service_name="real")
    assert res["files_scanned"] == 1

    # R5-C-P2-01: write_atomic_text single-close on EIO, unlinks temp, and calls sync_dir.
    real_dir = tmp_path / "atomic_dir"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym_dir"
    os.symlink(real_dir, sym_dir)
    with pytest.raises(OSError):
        sync_dir(sym_dir)

    real_close = os.close
    reg_closed_fds: list[int] = []
    target_out = real_dir / "out.txt"

    def flaky_close(fd: int) -> None:
        is_reg = stat.S_ISREG(os.fstat(fd).st_mode)
        real_close(fd)
        if is_reg:
            reg_closed_fds.append(fd)
            raise OSError(errno.EIO, "simulated EIO")

    monkeypatch.setattr(os, "close", flaky_close)
    with pytest.raises(OSError) as exc_info:
        write_atomic_text(target_out, "hello")
    assert exc_info.value.errno == errno.EIO
    assert len(reg_closed_fds) == 1
    assert not target_out.exists()
    assert list(real_dir.glob("*.tmp")) == []
    monkeypatch.setattr(os, "close", real_close)

    real_fsync = os.fsync
    synced_dirs: list[int] = []

    def spy_fsync(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            synced_dirs.append(fd)
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", spy_fsync)
    _write_output(str(target_out), "ok")
    monkeypatch.setattr(os, "fsync", real_fsync)
    assert target_out.read_text(encoding="utf-8") == "ok"
    assert len(synced_dirs) == 1

    # R5-C-P2-03 & R5-C-P2-04: run-pqcmap-lab.sh contract + symlink/FIFO rejection < 500ms.
    lab_sh = (Path(__file__).resolve().parents[2] / "scripts" / "run-pqcmap-lab.sh").read_text(
        encoding="utf-8"
    )
    assert "--rmi all" not in lab_sh
    assert (
        lab_sh.count('docker images -q --filter "reference=${PROJECT_NAME}-*:ephemeral"') >= 3
    )
    assert lab_sh.count("docker image rm -f") >= 3
    assert "rsync -az -e" not in lab_sh
    assert "rsync -az " not in lab_sh
    assert (
        "rsync -rtz --executability --delete --no-links --no-devices "
        "--no-specials --no-owner --no-group"
        in lab_sh
    )
    inbound_idx = lab_sh.index('"$REMOTE_HOST:$REMOTE_WORK/lab/telemetry/" "$RUN_TEL_DIR/"')
    inbound_block = lab_sh[max(0, inbound_idx - 420) : inbound_idx + 80]
    assert "rsync -dtz" in inbound_block
    assert "--no-links --no-devices --no-specials --no-owner --no-group" in inbound_block
    assert "--max-size=64m" in inbound_block
    assert 'cp -a "$RUN_TEL_DIR/."' not in lab_sh
    assert "read_bounded_regular_file(" in lab_sh
    assert "write_atomic_text(" in lab_sh
    assert "up -d --no-build" in lab_sh

    fifo = tmp_path / "lab_sweep_20x.jsonl"
    os.mkfifo(fifo)
    sym_sw = tmp_path / "sym_sweep.jsonl"
    os.symlink(real_repo / "app.py", sym_sw)
    t0 = time.monotonic()
    with pytest.raises(ValueError, match="regular file"):
        read_bounded_regular_file(fifo, 1024, "sweep")
    assert (time.monotonic() - t0) < 0.5
    with pytest.raises((OSError, ValueError)):
        read_bounded_regular_file(sym_sw, 1024, "sweep")


def test_r6_b01_to_b04_spoof_proto_closure_and_classifier(tmp_path: Path) -> None:
    # P1-B01: unverified self-signed cert SAN spoofing stays shadow_wire_crypto.
    con = connect(":memory:")
    spoof = _sample_record(
        "s-b01",
        "tls://10.66.77.88:9443",
        host="10.66.77.88",
        cert_sha="sha256:" + "1" * 64,
        spki_sha="sha256:" + "2" * 64,
    )
    spoof["pass1_classical"]["tls"]["chain_verified"] = False
    spoof["certificates"][0]["is_self_signed"] = True
    spoof["certificates"][0]["subject"] = "CN=dormant-legacy.internal.lab"
    spoof["certificates"][0]["sans"] = ["dormant-legacy.internal.lab"]
    cbom_b01 = tmp_path / "b01.cbom.json"
    cbom_b01.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "version": 1,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "dormant-x509",
                        "name": "CN=dormant-legacy.internal.lab",
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {
                                "subjectName": "CN=dormant-legacy.internal.lab",
                                "issuerName": "CN=Old CA",
                                "serialNumber": "01",
                                "relatedCryptographicAssets": [
                                    {"type": "algorithm", "ref": "rsa-b01"}
                                ],
                            },
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "rsa-b01",
                        "name": "RSASSA-PSS-2048",
                        "cryptoProperties": {
                            "assetType": "algorithm",
                            "algorithmProperties": {
                                "primitive": "signature",
                                "algorithmFamily": "RSASSA-PSS",
                            },
                        },
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    ingest_wire_stream(con, io.StringIO(json.dumps(spoof) + "\n"), "b01.jsonl")
    ingest_cbom_file(con, cbom_b01, import_id="b01")
    corr1 = correlate_scan(con, "s-b01", min_dormant_scans=1)
    assert corr1["shadow_wire_crypto"] == 1
    assert corr1["dormant_disk_crypto"] == 1

    # P1-B02: bidirectional TLS <-> SSH isolation in Tier-1 and Tier-2.
    con2 = connect(":memory:")
    ssh_web = _sample_record(
        "s-b02", "ssh://web.corp.example:22", host="web.corp.example", proto="ssh"
    )
    ssh_web["target"]["port"] = 22
    ssh_web["certificates"] = []
    ssh_web["pass1_classical"] = {
        "status": "ok",
        "duration_ms": 5,
        "ssh": {
            "banner": "SSH-2.0-OpenSSH_9.9",
            "host_key_algo": "ssh-ed25519",
            "host_key_sha256": "SHA256:"
            + base64.b64encode(bytes.fromhex("ab" * 32)).decode("ascii").rstrip("="),
        },
    }
    ssh_web["pass2_pqc"] = {
        "status": "ok",
        "duration_ms": 5,
        "negotiated_kex": "curve25519-sha256",
        "middlebox_verdict": "none",
        "downgrade_detected": False,
    }
    tls_bastion = _sample_record(
        "s-b02",
        "tls://bastion.corp.example:443",
        host="bastion.corp.example",
        cert_sha="sha256:" + "7" * 64,
        spki_sha="sha256:" + "8" * 64,
    )
    cbom_b02 = tmp_path / "b02.cbom.json"
    cbom_b02.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "version": 1,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "tls-privkey",
                        "name": "rsa-privkey.pem",
                        "evidence": {
                            "occurrences": [
                                {"location": "/etc/letsencrypt/live/web.corp.example/privkey.pem"}
                            ]
                        },
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {
                                "type": "private-key",
                                "format": "PEM",
                            },
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "ssh-hostpub",
                        "name": "ssh-ed25519",
                        "evidence": {
                            "occurrences": [
                                {
                                    "location": (
                                        "/etc/ssh/bastion.corp.example/ssh_host_ed25519_key.pub"
                                    )
                                }
                            ]
                        },
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {
                                "type": "public-key",
                                "format": "SSH",
                            },
                        },
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    ingest_wire_stream(
        con2,
        io.StringIO(json.dumps(ssh_web) + "\n" + json.dumps(tls_bastion) + "\n"),
        "b02.jsonl",
    )
    ingest_cbom_file(con2, cbom_b02, import_id="b02")
    corr2 = correlate_scan(con2, "s-b02", min_dormant_scans=1)
    assert corr2["matched_tier1"] == 0
    assert corr2["matched_tier2"] == 0
    assert corr2["shadow_wire_crypto"] == 2
    assert corr2["dormant_disk_crypto"] == 2

    # P1-B03: inward relatedCryptographicAssets closure + 1.7 public-key fingerprint SPKI Tier-1.
    spki_hex = "9" * 64
    con3 = connect(":memory:")
    rec3 = _sample_record(
        "s-b03",
        "tls://svc.corp.example:443",
        host="svc.corp.example",
        cert_sha="sha256:" + "c" * 64,
        spki_sha="sha256:" + spki_hex,
    )
    cbom_b03 = tmp_path / "b03.cbom.json"
    cbom_b03.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "version": 1,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "cert-1",
                        "name": "cert-1",
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {
                                "subjectName": "CN=svc.corp.example",
                                "issuerName": "CN=Test CA",
                                "serialNumber": "deadbeef",
                            },
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "privkey-1",
                        "name": "privkey-1",
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {
                                "type": "private-key",
                                "relatedCryptographicAssets": [
                                    {"type": "certificate", "ref": "cert-1"}
                                ],
                            },
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "pubkey-fp",
                        "name": "pubkey-fp",
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {
                                "type": "public-key",
                                "fingerprint": {"alg": "SHA-256", "content": spki_hex},
                            },
                        },
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    ingest_wire_stream(con3, io.StringIO(json.dumps(rec3) + "\n"), "b03.jsonl")
    ingest_cbom_file(con3, cbom_b03, import_id="b03")
    corr3 = correlate_scan(con3, "s-b03")
    assert corr3["matched_tier1"] >= 1
    assert corr3["shadow_wire_crypto"] == 0
    assert corr3["dormant_disk_crypto"] == 0

    # P1-B04: classical/composite true positives & hybrid KEX false-positive prevention.
    for vuln in (
        "rsaEncryption",
        "sha256WithRSAEncryption",
        "id-ecPublicKey",
        "ssh-dss",
        "DHKEM",
        "Composite ML-DSA",
        "Composite-Hash-ML-DSA",
    ):
        assert _is_quantum_vulnerable_asset(vuln, "algorithm", "signature", None) is True, vuln
    assert _is_quantum_vulnerable_asset("GOST", "algorithm", "signature", None) is True
    for safe in (
        "curve25519-mlkem768",
        "ECDHE-X25519MLKEM768",
        "sntrup761x25519-sha512",
        "sntrup761-x25519-sha512",
        "X25519-Kyber768Draft00",
    ):
        assert _is_quantum_vulnerable_asset(safe, "algorithm", "key-agree", None) is False, safe


def test_r6_b05_to_b09_redact_tilde_norm_inv_and_md(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # P1-B05 / R5A-P1-07 / R5A-P2-06: Redactor URIs, -/_ IPv4, XN--*, scan_id, @domain SSH.
    red = Redactor("r6-hmac-key")
    t1 = red.text("ssh://openssh-legacy:22")
    assert "openssh-legacy" not in t1
    t2 = red.text("https://admin:SuperSecret@10.20.30.40:8443/v1/keys?sni=b.corp.com;tok=mysec#f")
    for leak in ("admin", "SuperSecret", "10.20.30.40", "b.corp.com", "mysec", "#f"):
        assert leak not in t2
    for ip_raw in ("db-10.20.30.40", "10.20.30.40-prod", "ip_10.20.30.40"):
        assert "10.20.30.40" not in red.text(ip_raw)
    assert "3.5.10.0" in red.text("OpenSSL 3.5.10.0")
    assert "XN--P1AI" not in red.text("secret.XN--P1AI")
    assert "secretcorp" not in red.text("custom-kex@payments.secretcorp.com")

    con = connect(":memory:")
    base_rec = _sample_record(
        "prod-LEAK_CUSTOMER_SCAN-base-secretcorp",
        "ssh://openssh-legacy:22",
        host="openssh-legacy",
        proto="ssh",
    )
    base_rec["target"]["port"] = 22
    base_rec["certificates"] = []
    base_rec["pass1_classical"] = {
        "status": "ok",
        "duration_ms": 5,
        "ssh": {
            "banner": "SSH-2.0-OpenSSH_9.9",
            "host_key_algo": "ssh-ed25519-cert-v01@ca.secretcorp.com",
            "host_key_sha256": "SHA256:"
            + base64.b64encode(bytes.fromhex("cd" * 32)).decode("ascii").rstrip("="),
        },
    }
    base_rec["pass2_pqc"] = {
        "status": "ok",
        "duration_ms": 5,
        "negotiated_kex": "custom-kex@payments.secretcorp.com",
        "middlebox_verdict": "none",
        "downgrade_detected": False,
    }
    curr_rec = json.loads(json.dumps(base_rec))
    curr_rec["scan_id"] = "prod-LEAK_CUSTOMER_SCAN-2026"
    ingest_wire_stream(con, io.StringIO(json.dumps(base_rec) + "\n"), "r6_base.jsonl")
    ingest_wire_stream(con, io.StringIO(json.dumps(curr_rec) + "\n"), "r6_curr.jsonl")
    correlate_scan(con, curr_rec["scan_id"])
    assess_risks(con, curr_rec["scan_id"])
    payload = build_report_payload(
        con, curr_rec["scan_id"], base_scan_id=base_rec["scan_id"], redactor=red
    )
    for out in (
        json.dumps(payload),
        render_markdown(payload),
        render_html(payload),
        json.dumps(export_cyclonedx(con, curr_rec["scan_id"], spec_version="1.7", redactor=red)),
        json.dumps(export_cyclonedx(con, curr_rec["scan_id"], spec_version="1.6", redactor=red)),
    ):
        for leak in ("LEAK_CUSTOMER_SCAN", "secretcorp", "payments"):
            assert leak not in out

    # P1-B06: '~' expansion across all 6 CLI input/output subcommands + symlink ast-scan exit 1.
    fake_home = tmp_path / "r6home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    (fake_home / "w.jsonl").write_text(
        json.dumps(_sample_record("s-tilde", "tls://ok.lab:443", host="ok.lab")) + "\n",
        encoding="utf-8",
    )
    (fake_home / "c.json").write_text(
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1}),
        encoding="utf-8",
    )
    (fake_home / "i.yaml").write_text(
        "services:\n  - name: s\n    host_pattern: ok.lab\n", encoding="utf-8"
    )
    repo_dir = fake_home / "repo"
    repo_dir.mkdir()
    (repo_dir / "x.py").write_text("import hashlib\nhashlib.md5(b'1')\n", encoding="utf-8")
    os.symlink(repo_dir, fake_home / "sym_repo")
    for argv in (
        ["--db", "~/t.duckdb", "ingest-wire", "~/w.jsonl"],
        ["--db", "~/t.duckdb", "ingest-cbom", "~/c.json"],
        ["--db", "~/t.duckdb", "load-inventory", "~/i.yaml"],
        ["--db", "~/t.duckdb", "ast-scan", "~/repo"],
        ["--db", "~/t.duckdb", "correlate", "--scan-id", "s-tilde"],
        ["--db", "~/t.duckdb", "export", "--scan-id", "s-tilde", "-o", "~/out.json"],
        ["--db", "~/t.duckdb", "report", "--scan-id", "s-tilde", "-o", "~/out.html"],
    ):
        assert cli_main(argv) == 0, argv
    assert cli_main(["--db", "~/t.duckdb", "ast-scan", "~/sym_repo"]) == 1

    # P2-B07: strict X.690 SPKI DER validation & serial negative/edge rejection.
    ed_spki = bytes.fromhex("302a300506032b6570032100") + bytes(range(32))
    assert (
        hash_public_key_spki(
            {"type": "public-key", "format": "DER", "value": base64.b64encode(ed_spki).decode()}
        )
        == "sha256:" + hashlib.sha256(ed_spki).hexdigest()
    )
    for bad_der in (
        ed_spki + b"\x00",
        ed_spki[:-1],
        bytes.fromhex("30050203010001"),
        b"0123456789abcdef",
    ):
        assert (
            hash_public_key_spki(
                {"type": "public-key", "format": "DER", "value": base64.b64encode(bad_der).decode()}
            )
            is None
        )
    for bad_ser in ("-01", "01:", ":01", "0x-01", "", None):
        assert canonical_serial(bad_ser) is None

    # P2-B08: bracketed IPv6 %zone inventory pattern matches CRITICAL tier.
    con_inv = connect(":memory:")
    inv_v6 = tmp_path / "inv_v6.yaml"
    inv_v6.write_text(
        "services:\n"
        "  - name: nss-v6\n"
        '    endpoint_pattern: "tls://[fe80::1%eth0]:443"\n'
        "    exposure: dmz\n"
        "    system_type: nss\n"
        "    data_retention_years: 15\n"
        "    migration_years: 3\n",
        encoding="utf-8",
    )
    rec_v6 = _sample_record(
        "s-v6", "tls://[fe80::1%eth0]:443", host="[fe80::1%eth0]"
    )
    db_v6 = tmp_path / "v6.duckdb"
    w_v6 = tmp_path / "v6.jsonl"
    w_v6.write_text(json.dumps(rec_v6) + "\n", encoding="utf-8")
    assert cli_main(["--db", str(db_v6), "ingest-wire", str(w_v6)]) == 0
    assert cli_main(["--db", str(db_v6), "load-inventory", str(inv_v6)]) == 0
    assert cli_main(["--db", str(db_v6), "correlate", "--scan-id", "s-v6"]) == 0
    assert cli_main(["--db", str(db_v6), "gate", "--fail-on", "CRITICAL"]) == 2
    con_inv.close()

    # P2-B09: CommonMark code spans uncorrupted, zero empty ``, U+061C/U+FEFF stripped, ~ escaped.
    con_md = connect(":memory:")
    rec_md = _sample_record(
        "s-md", "tls://[2001:db8::1]:8443", host="[2001:db8::1]"
    )
    rec_md["target"]["port"] = 8443
    rec_md["pass2_pqc"]["negotiated_curve_id"] = "~~spoof~~\u061c\ufeff"
    ingest_wire_stream(con_md, io.StringIO(json.dumps(rec_md) + "\n"), "md.jsonl")
    correlate_scan(con_md, "s-md")
    assess_risks(con_md, "s-md")
    con_md.execute(
        "INSERT INTO ast_findings "
        "(ast_scan_id, repo_path, service_name, language, file_path, line_number, "
        "rule_id, severity, cwe, crypto_primitive, symbol, snippet, call_chain_json, "
        "pqc_impact, scanned_at) VALUES "
        "('a1','/r','svc','go','pkg/my_tls/probe.go',1,'PY-HASH-MD5','HIGH','CWE-328',"
        "'hash','md5','s','[\"\\u0000\"]','weak','2026-12-23T00:00:00Z')"
    )
    md_out = render_markdown(build_report_payload(con_md, "s-md"))
    assert "`tls://[2001:db8::1]:8443`" in md_out
    assert "`pkg/my_tls/probe.go:1`" in md_out
    assert "``" not in md_out
    assert "\u061c" not in md_out and "\ufeff" not in md_out
    assert "\\~\\~spoof\\~\\~" in md_out


def test_r6_a_findings_ingest_idn_risk_ast_and_cbom_depth(tmp_path: Path) -> None:
    con = connect(":memory:")
    # R5A-P1-01: 10 forged pqcmap.scan.v1 invariant violations must raise ValueError.
    forged_cases = []
    # 1. chain_verified=False + CNSA_2_0_READY
    f1 = _sample_record(
        "f1", "tls://f1.lab:443", kex_grade="CNSA_2_0", auth_grade="CNSA_2_0",
        chain_grade="CNSA_2_0", readiness="CNSA_2_0_READY", cnsa2_ok=True,
    )
    f1["pass1_classical"]["tls"]["chain_verified"] = False
    f1["grading"]["cnsa2_gaps"] = []
    forged_cases.append(f1)
    # 2. non-empty cnsa2_gaps + cnsa2_compliant=True
    f2 = _sample_record(
        "f2", "tls://f2.lab:443", kex_grade="CNSA_2_0", auth_grade="CNSA_2_0",
        chain_grade="CNSA_2_0", readiness="CNSA_2_0_READY", cnsa2_ok=True,
    )
    f2["grading"]["cnsa2_gaps"] = ["leftover gap"]
    forged_cases.append(f2)
    # 3. pass2_pqc=None + CNSA_2_0_READY
    f3 = _sample_record(
        "f3", "tls://f3.lab:443", kex_grade="CNSA_2_0", auth_grade="CNSA_2_0",
        chain_grade="CNSA_2_0", readiness="CNSA_2_0_READY", cnsa2_ok=True,
    )
    f3["pass2_pqc"] = None
    forged_cases.append(f3)
    # 4. pass1 status != ok + CNSA_2_0_READY
    f4 = _sample_record(
        "f4", "tls://f4.lab:443", kex_grade="CNSA_2_0", auth_grade="CNSA_2_0",
        chain_grade="CNSA_2_0", readiness="CNSA_2_0_READY", cnsa2_ok=True,
    )
    f4["pass1_classical"]["status"] = "error"
    forged_cases.append(f4)
    # 5. pass2 status != ok + CNSA_2_0_READY
    f5 = _sample_record(
        "f5", "tls://f5.lab:443", kex_grade="CNSA_2_0", auth_grade="CNSA_2_0",
        chain_grade="CNSA_2_0", readiness="CNSA_2_0_READY", cnsa2_ok=True,
    )
    f5["pass2_pqc"]["status"] = "error"
    forged_cases.append(f5)
    # 6. TLS_AES_128_GCM_SHA256 + CNSA_2_0_READY
    f6 = _sample_record(
        "f6", "tls://f6.lab:443", kex_grade="CNSA_2_0", auth_grade="CNSA_2_0",
        chain_grade="CNSA_2_0", readiness="CNSA_2_0_READY", cnsa2_ok=True,
    )
    f6["pass2_pqc"]["negotiated_cipher_suite"] = "TLS_AES_128_GCM_SHA256"
    forged_cases.append(f6)
    # 7. chain_auth_grade > auth_grade
    f7 = _sample_record(
        "f7", "tls://f7.lab:443", auth_grade="CLASSICAL_STRONG", chain_grade="CNSA_2_0"
    )
    forged_cases.append(f7)
    # 8. HYBRID_NIST_FULL with weak/unverified chain
    f8 = _sample_record(
        "f8", "tls://f8.lab:443", kex_grade="HYBRID_NIST", auth_grade="PQC_NIST",
        chain_grade="PQC_NIST", readiness="HYBRID_NIST_FULL",
    )
    f8["pass1_classical"]["tls"]["chain_verified"] = False
    forged_cases.append(f8)
    # 9. arbitrary target.protocol
    f9 = _sample_record("f9", "tls://f9.lab:443")
    f9["target"]["protocol"] = "ftp"
    forged_cases.append(f9)
    # 10. bogus middlebox_verdict
    f10 = _sample_record("f10", "tls://f10.lab:443", mb="bogus_verdict")
    forged_cases.append(f10)
    for idx, forged in enumerate(forged_cases, 1):
        with pytest.raises(ValueError):
            ingest_wire_stream(
                con, io.StringIO(json.dumps(forged) + "\n"), f"forged_{idx}.jsonl"
            )

    # R5A-P1-05: 18+ hostile idn-email payloads rejected; ASCII & üser@münchen.de pass.
    hostile_emails = [
        "user@evil<script>.com",
        "user@evil/path.com",
        'user@evil"quote.com',
        "user@evil:8080",
        "user@[invalid]",
        "a<script>@example.com",
        'a"b@example.com',
        "user@exam_ple.com",
        "user\u00a0@example.com",
        "user@example.com\u2028",
        "user@example.com\u2029",
        "user\u3000@example.com",
        "user\u200b@example.com",
        "user@example.com\uffff",
        "user@example.com\u061c",
        "user@example.com\ufeff",
        "user@evil\\path.com",
        "user@evil;path.com",
    ]
    for bad_em in hostile_emails:
        with pytest.raises(ValueError, match="schema"):
            validate_cyclonedx(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.7",
                    "version": 1,
                    "metadata": {"authors": [{"name": "a", "email": bad_em}]},
                },
                "1.7",
            )
    for good_em in ("sec@example.com", "üser@münchen.de"):
        validate_cyclonedx(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "version": 1,
                "metadata": {"authors": [{"name": "a", "email": good_em}]},
            },
            "1.7",
        )

    # R5A-P1-06: unverified ML-DSA-87 chain never scored LOW and records rationale.
    con_rk = connect(":memory:")
    mitm = _sample_record(
        "s-mitm",
        "tls://mitm.lab:443",
        host="mitm.lab",
        kex_grade="HYBRID_NIST",
        auth_grade="CNSA_2_0",
        chain_grade="CNSA_2_0",
        readiness="PARTIAL_KEX_ONLY",
    )
    mitm["pass1_classical"]["tls"]["chain_verified"] = False
    ingest_wire_stream(con_rk, io.StringIO(json.dumps(mitm) + "\n"), "mitm.jsonl")
    assess_risks(con_rk, "s-mitm", crqc_horizon_year=2030, current_year=2026)
    tier, rat = con_rk.execute(
        "SELECT hndl_tier, rationale_json FROM risk_assessments WHERE scan_id='s-mitm'"
    ).fetchone()
    assert tier != "LOW"
    assert "unverified" in rat.lower()

    # R5A-P2-01: Python AST shadow isolation + self.s / aiohttp / urllib3 / default arg.
    py_shadow = (
        b"def f(hashlib, ssl, session, client):\n"
        b"    hashlib.md5(b'x')\n"
        b"    session.get('https://x', verify=False)\n"
        b"    client.get('https://x', verify=False)\n"
    )
    f_py_sh, _, _, _ = scan_python_bytes(py_shadow, "sh.py")
    assert f_py_sh == []
    py_hits = (
        b"import aiohttp, requests, urllib3\n"
        b"class C:\n"
        b"    def __init__(self):\n"
        b"        self.s = requests.Session()\n"
        b"    def go(self, u):\n"
        b"        self.s.verify = False\n"
        b"async def fetch(u):\n"
        b"    async with aiohttp.ClientSession() as s:\n"
        b"        await s.get(u, ssl=False)\n"
        b"p = urllib3.PoolManager(cert_reqs='CERT_NONE')\n"
        b"def d(x=requests.get('https://x', verify=False)):\n"
        b"    return x\n"
    )
    f_py_hit, _, _, _ = scan_python_bytes(py_hits, "hits.py")
    hit_lines = sorted(
        f["line_number"] for f in f_py_hit if f["rule_id"] == "PY-TLS-VERIFY-FALSE"
    )
    assert hit_lines == [6, 9, 10, 11]

    # R5A-P2-02: Go /v2 shadow, zero-import Go, dot-import md5, .cjs/.jsx, C SSL3_VERSION.
    go_clean = (
        b'package p\nimport "mycorp/internal/tls/v2"\n'
        b"func f() { _ = &tls.Config{CipherSuites: nil} }\n"
    )
    assert scan_treesitter_bytes(go_clean, ".go", "v2.go")[0] == []
    go_noimp = b"package p\nfunc f(md5 int) { _ = &tls.Config{CipherSuites: nil} }\n"
    assert scan_treesitter_bytes(go_noimp, ".go", "noimp.go")[0] == []
    go_dot = b'package p\nimport . "crypto/md5"\nfunc f() { _ = New() }\n'
    assert any(
        f["rule_id"] == "GO-HASH-WEAK"
        for f in scan_treesitter_bytes(go_dot, ".go", "dot.go")[0]
    )
    assert scan_treesitter_bytes(
        b"const tls = require('tls'); tls.connect({rejectUnauthorized: false});\n",
        ".cjs",
        "a.cjs",
    )[0]
    assert any(
        f["rule_id"] == "C-TLS-WEAK-VER"
        for f in scan_treesitter_bytes(
            b"void f(SSL_CTX *c) { SSL_CTX_set_min_proto_version(c, SSL3_VERSION); }\n",
            ".c",
            "a.c",
        )[0]
    )

    # R5A-P2-05: depth-17 metadata.tools.components rejected with ValueError.
    deep_tool: dict = {"type": "library", "bom-ref": "t-leaf", "name": "t-leaf"}
    for i in range(17):
        deep_tool = {
            "type": "library",
            "bom-ref": f"t-{i}",
            "name": f"t-{i}",
            "components": [deep_tool],
        }
    bad_tools = tmp_path / "deep_tools.json"
    bad_tools.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "version": 1,
                "metadata": {"tools": {"components": [deep_tool]}},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="depth"):
        ingest_cbom_file(con, bad_tools, import_id="deep-tools")


def test_r7_c_atomic_dirfd_db_hardening_and_telemetry_allowlist(tmp_path: Path) -> None:
    # R6C-P1-01 / R6A-P1-02 / P1-B03 & R6C-P2-01: write_atomic_text & sync_dir symlink safety.
    victim_dir = tmp_path / "victim_dir"
    victim_dir.mkdir()
    secret = victim_dir / "secret.txt"
    secret.write_text("KEEP", encoding="utf-8")
    link_dir = tmp_path / "link_dir"
    os.symlink(victim_dir, link_dir)
    leaf_link = tmp_path / "leaf_link.txt"
    os.symlink(secret, leaf_link)

    for bad_target in (link_dir / "secret.txt", link_dir / "new.txt", leaf_link):
        with pytest.raises(OSError):
            write_atomic_text(bad_target, "OVERWRITTEN")
    assert secret.read_text(encoding="utf-8") == "KEEP"
    assert not (victim_dir / "new.txt").exists()
    assert list(victim_dir.glob("*.tmp")) == []

    fifo_dir = tmp_path / "fifo_dir"
    os.mkfifo(fifo_dir)
    for bad_dir in (f"{link_dir}/", f"{link_dir}//", f"{link_dir}/.", str(fifo_dir)):
        t0 = time.monotonic()
        with pytest.raises(OSError):
            sync_dir(bad_dir)
        assert (time.monotonic() - t0) < 0.5
    sync_dir(victim_dir)
    sync_dir(f"{victim_dir}/")

    # R6C-P1-02: db.connect and CLI --db reject FIFO (<500ms), symlinks, symlink parent, .wal.
    fifo_db = tmp_path / "evil.duckdb"
    os.mkfifo(fifo_db)
    t0 = time.monotonic()
    with pytest.raises((OSError, ValueError)):
        connect(fifo_db)
    assert (time.monotonic() - t0) < 0.5
    assert cli_main(["--db", str(fifo_db), "gate", "--fail-on", "CRITICAL"]) == 1

    dangling_target = victim_dir / "should_not_exist.duckdb"
    dangling_link = tmp_path / "dangling.duckdb"
    os.symlink(dangling_target, dangling_link)
    with pytest.raises(OSError):
        connect(dangling_link)
    assert not dangling_target.exists()

    real_db = victim_dir / "real.duckdb"
    c_real = connect(real_db)
    c_real.close()
    existing_link = tmp_path / "existing.duckdb"
    os.symlink(real_db, existing_link)
    with pytest.raises(OSError):
        connect(existing_link)
    with pytest.raises(OSError):
        connect(link_dir / "via_parent.duckdb")
    assert not (victim_dir / "via_parent.duckdb").exists()

    wal_db = tmp_path / "waltest.duckdb"
    wal_fifo = tmp_path / "waltest.duckdb.wal"
    os.mkfifo(wal_fifo)
    t0 = time.monotonic()
    with pytest.raises((OSError, ValueError)):
        connect(wal_db)
    assert (time.monotonic() - t0) < 0.5
    wal_fifo.unlink()
    os.symlink(secret, wal_fifo)
    with pytest.raises(OSError):
        connect(wal_db)
    assert secret.read_text(encoding="utf-8") == "KEEP"

    # R6C-P2-02 & R6C-P3-01: run-pqcmap-lab.sh trap disarm & exact closed 4-file allowlist.
    lab_sh = (Path(__file__).resolve().parents[2] / "scripts" / "run-pqcmap-lab.sh").read_text(
        encoding="utf-8"
    )
    assert lab_sh.count("trap '' HUP INT TERM") >= 2
    assert "EXPECTED = frozenset(" in lab_sh
    for fname in (
        '"lab_baseline.jsonl"',
        '"lab_migrated.jsonl"',
        '"lab_sweep_20x.jsonl"',
        '"theia_lab.cbom.json"',
    ):
        assert fname in lab_sh
    assert "dir_fd=src_dfd" in lab_sh


def test_r7_a_ingest_redaction_der_services_idna_and_ast(tmp_path: Path) -> None:
    con = connect(":memory:")
    # R6A-P1-01: forged CNSA_2_0_READY / UNKNOWN / HYBRID_NIST_FULL / PARTIAL_KEX_ONLY.
    forged = []
    # Empty cipher on CNSA_2_0_READY
    r1 = _sample_record(
        "r7-1", "tls://r7-1.lab:443", kex_grade="CNSA_2_0", auth_grade="CNSA_2_0",
        chain_grade="CNSA_2_0", readiness="CNSA_2_0_READY", cnsa2_ok=True,
    )
    r1["pass1_classical"]["tls"]["cipher_suite"] = ""
    r1["pass2_pqc"]["negotiated_cipher_suite"] = ""
    forged.append(r1)
    # TLS 1.2 on CNSA_2_0_READY
    r2 = _sample_record(
        "r7-2", "tls://r7-2.lab:443", kex_grade="CNSA_2_0", auth_grade="CNSA_2_0",
        chain_grade="CNSA_2_0", readiness="CNSA_2_0_READY", cnsa2_ok=True,
    )
    r2["pass1_classical"]["tls"]["version"] = "TLS 1.2"
    r2["pass2_pqc"]["negotiated_version"] = "TLS 1.2"
    forged.append(r2)
    # X25519 + cnsa2_kex_supported=False on CNSA_2_0_READY
    r3 = _sample_record(
        "r7-3", "tls://r7-3.lab:443", kex_grade="CNSA_2_0", auth_grade="CNSA_2_0",
        chain_grade="CNSA_2_0", readiness="CNSA_2_0_READY", cnsa2_ok=True,
    )
    r3["pass2_pqc"]["negotiated_curve_id"] = "X25519"
    r3["pass2_pqc"]["cnsa2_kex_supported"] = False
    forged.append(r3)
    # SSH CNSA_2_0_READY missing pass1_classical.ssh
    r4 = _sample_record(
        "r7-4", "ssh://r7-4.lab:22", proto="ssh", kex_grade="CNSA_2_0",
        auth_grade="CNSA_2_0", chain_grade="CNSA_2_0", readiness="CNSA_2_0_READY", cnsa2_ok=True,
    )
    r4["pass1_classical"] = {"status": "ok", "duration_ms": 5}
    forged.append(r4)
    # auth_grade="UNKNOWN" + chain_auth_grade="CNSA_2_0"
    r5 = _sample_record(
        "r7-5", "tls://r7-5.lab:443", auth_grade="UNKNOWN", chain_grade="CNSA_2_0"
    )
    forged.append(r5)
    # HYBRID_NIST_FULL with pass1_classical.status="timeout"
    r6 = _sample_record(
        "r7-6", "tls://r7-6.lab:443", kex_grade="HYBRID_NIST", auth_grade="PQC_NIST",
        chain_grade="PQC_NIST", readiness="HYBRID_NIST_FULL",
    )
    r6["pass1_classical"]["status"] = "timeout"
    forged.append(r6)
    # PARTIAL_KEX_ONLY with kex_grade="CLASSICAL_WEAK"
    r7 = _sample_record(
        "r7-7", "tls://r7-7.lab:443", kex_grade="CLASSICAL_WEAK", readiness="PARTIAL_KEX_ONLY"
    )
    forged.append(r7)
    for idx, rec in enumerate(forged, 1):
        with pytest.raises(ValueError):
            ingest_wire_stream(con, io.StringIO(json.dumps(rec) + "\n"), f"r7_{idx}.jsonl")
    assert con.execute("SELECT COUNT(*) FROM wire_observations").fetchone()[0] == 0

    # R6A-P1-03 & P2-B04 & P3-B09: closed allowlist redaction + _-IPv6 + () URIs.
    red = Redactor("r7-hmac-key")
    assert "alice" not in red.text("contact alice@openssh.com")
    assert "admin" not in red.text("contact admin@golang.org")
    assert "aes256-gcm@openssh.com" in red.text("cipher aes256-gcm@openssh.com")
    for raw_v6, leak in (
        ("node_2001:db8:cafe::1_prod", "2001:db8:cafe"),
        ("ip6-fe80::1_gw", "fe80::1"),
        ("src_::ffff:10.20.30.40_dst", "10.20.30.40"),
        ("v1.kex@secretcorp.com", "secretcorp"),
        ("custom-kex@intranet", "intranet"),
        ("see (https://corp.internal/dir(1)/secret_leaf)", "secret_leaf"),
    ):
        assert leak not in red.text(raw_v6), raw_v6
    assert "v1.kex@" not in red.text("v1.kex@secretcorp.com")

    con_red = connect(":memory:")
    canary_rec = _sample_record(
        "s-r7red",
        "tls://ok.lab:443",
        host="ok.lab",
        pubkey_algo="CUSTOM_PK_SECRET_CORP",
        sig_algo="CUSTOM_SIG_SECRET_CORP",
    )
    canary_rec["pass1_classical"]["tls"]["cipher_suite"] = "SECRET_CIPHER_CORP_INTERNAL"
    canary_rec["pass2_pqc"]["negotiated_cipher_suite"] = "SECRET_CIPHER_CORP_INTERNAL"
    canary_ssh = _sample_record(
        "s-r7red", "ssh://ok-ssh.lab:22", host="ok-ssh.lab", proto="ssh"
    )
    canary_ssh["target"]["port"] = 22
    canary_ssh["certificates"] = []
    canary_ssh["pass1_classical"] = {
        "status": "ok",
        "duration_ms": 5,
        "ssh": {
            "banner": "SSH-2.0-OpenSSH_10.0",
            "host_key_algo": "secret-corp-kex@openssh.com",
            "host_key_sha256": "SHA256:"
            + base64.b64encode(bytes.fromhex("ee" * 32)).decode("ascii").rstrip("="),
        },
    }
    canary_ssh["pass2_pqc"] = {
        "status": "ok",
        "duration_ms": 5,
        "negotiated_ssh_kex": "secret-corp-internal-kex",
        "middlebox_verdict": "none",
        "downgrade_detected": False,
    }
    cbom_c = tmp_path / "r7_canary.cbom.json"
    cbom_c.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "version": 1,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "proto-c",
                        "name": "tls-proto",
                        "cryptoProperties": {
                            "assetType": "protocol",
                            "protocolProperties": {
                                "type": "tls",
                                "cipherSuites": [
                                    {"name": "TLS_SECRET_CORP_INTERNAL_HOST"},
                                    {"name": "TLS_AES_256_GCM_SHA384"},
                                ],
                            },
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    ingest_wire_stream(
        con_red,
        io.StringIO(json.dumps(canary_rec) + "\n" + json.dumps(canary_ssh) + "\n"),
        "canary.jsonl",
    )
    ingest_cbom_file(con_red, cbom_c, import_id="canary")
    for spec in ("1.7", "1.6"):
        doc = export_cyclonedx(con_red, "s-r7red", spec_version=spec, redactor=red)
        validate_cyclonedx(doc, spec)
        blob = json.dumps(doc)
        for canary in (
            "SECRET_CIPHER_CORP_INTERNAL",
            "CUSTOM_PK_SECRET_CORP",
            "CUSTOM_SIG_SECRET_CORP",
            "secret-corp-kex",
            "secret-corp-internal-kex",
            "TLS_SECRET_CORP_INTERNAL_HOST",
        ):
            assert canary not in blob, f"{canary} leaked in spec {spec}"
        assert "TLS_AES_256_GCM_SHA384" in blob

    # R6A-P2-02: constructed universal primitive tags, unsorted SET, PEM framing & pad bits.
    ed_spki = bytes.fromhex("302a300506032b6570032100") + bytes(range(32))
    ed_b64 = base64.b64encode(ed_spki).decode("ascii")
    # Raw unframed Base64 with format="PEM" -> None
    assert hash_public_key_spki({"type": "public-key", "format": "PEM", "value": ed_b64}) is None
    # Unpadded Base64 inside PEM -> None
    unpad_pem = (
        f"-----BEGIN PUBLIC KEY-----\n{ed_b64.rstrip('=')}\n-----END PUBLIC KEY-----"
    )
    assert hash_public_key_spki({"type": "public-key", "format": "PEM", "value": unpad_pem}) is None
    # Flipped non-zero trailing pad bit (44 bytes -> len%3==2 -> 1 '=' pad -> 2 unused bits)
    assert ed_b64.endswith("=")
    b64_alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    mut_char = b64_alpha[b64_alpha.index(ed_b64[-2]) ^ 1]
    noncanon_b64 = ed_b64[:-2] + mut_char + "="
    assert (
        hash_public_key_spki(
            {"type": "public-key", "format": "DER", "value": noncanon_b64}
        )
        is None
    )
    # Constructed universal primitive tags (0x21 BOOLEAN, 0x22 INTEGER, 0x25 NULL, 0x26 OID)
    for bad_param in (
        b"\x21\x01\x00",
        b"\x22\x01\x01",
        b"\x25\x00",
        b"\x26\x01\x00",
        b"\x2a\x01\x00",
        b"\x31\x06\x02\x01\x02\x02\x01\x01",  # unsorted SET: INT(2) before INT(1)
    ):
        alg = b"\x06\x03\x2b\x65\x70" + bad_param
        alg_seq = bytes([0x30, len(alg)]) + alg
        bs = b"\x03\x03\x00\x01\x02"
        body = alg_seq + bs
        bad_spki = bytes([0x30, len(body)]) + body
        assert (
            hash_public_key_spki(
                {
                    "type": "public-key",
                    "format": "DER",
                    "value": base64.b64encode(bad_spki).decode("ascii"),
                }
            )
            is None
        )

    # R6A-P2-03: depth-17 nested CycloneDX services rejected across all 6 schema locations.
    def _nested_service(depth: int) -> dict:
        svc: dict = {"name": "s-leaf"}
        for i in range(depth):
            svc = {"name": f"s-{i}", "services": [svc]}
        return svc

    def _service_doc(slot: str, depth: int) -> dict:
        svc = _nested_service(depth)
        doc: dict = {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1}
        if slot == "services":
            doc["services"] = [svc]
        elif slot == "metadata.tools.services":
            doc["metadata"] = {"tools": {"services": [svc]}}
        elif slot == "declarations.targets.services":
            doc["declarations"] = {"targets": {"services": [svc]}}
        elif slot == "annotations":
            doc["annotations"] = [
                {
                    "subjects": ["bom"],
                    "annotator": {"service": svc},
                    "timestamp": "2026-12-25T00:00:00Z",
                    "text": "t",
                }
            ]
        elif slot == "vulnerabilities":
            doc["vulnerabilities"] = [{"id": "V-1", "tools": {"services": [svc]}}]
        elif slot == "formulation":
            doc["formulation"] = [{"bom-ref": "f-1", "services": [svc]}]
        return doc

    for idx, slot in enumerate(
        (
            "services",
            "metadata.tools.services",
            "declarations.targets.services",
            "annotations",
            "vulnerabilities",
            "formulation",
        )
    ):
        p_ok = tmp_path / f"svc_ok_{idx}.json"
        p_ok.write_text(json.dumps(_service_doc(slot, 15)), encoding="utf-8")
        ingest_cbom_file(connect(":memory:"), p_ok, import_id=f"svc-ok-{idx}")
        p_bad = tmp_path / f"svc_bad_{idx}.json"
        p_bad.write_text(json.dumps(_service_doc(slot, 17)), encoding="utf-8")
        with pytest.raises(ValueError, match="depth"):
            ingest_cbom_file(connect(":memory:"), p_bad, import_id=f"svc-bad-{idx}")

    # R6A-P2-04: IDNA2008 _check_idn_email accepts ß/xn--strae-oqa/slash, rejects Lu/lig/R-LDH.
    for good_em in ("user@xn--strae-oqa.de", "user@straße.de", "user/dept@example.com"):
        assert _check_idn_email(good_em) is True, good_em
    for bad_em in ("user@BÜCHER.de", "user@\ufb00.de", "user@ab--cd.com", "user@ex\u202e.com"):
        assert _check_idn_email(bad_em) is False, bad_em

    # R6A-P2-05: Python non-Name _dotted_name, RSA.generate, SSLv2/SSLv3 + Go TLS skip verify.
    py_false = (
        b"from my_unrelated_pkg import RSA\n"
        b"def f(objs):\n"
        b"    _ = get_fake().CERT_NONE\n"
        b"    _ = get_fake().TLSVersion.TLSv1\n"
        b"    _ = objs[0].hashlib.md5(b'x')\n"
        b"    _ = RSA.generate(1024)\n"
    )
    assert scan_python_bytes(py_false, "fp.py")[0] == []
    py_ssl = (
        b"import ssl\n"
        b"a = ssl.PROTOCOL_SSLv2\n"
        b"b = ssl.PROTOCOL_SSLv3\n"
        b"c = ssl.TLSVersion.SSLv3\n"
        b"def shadowed(ssl):\n"
        b"    return ssl.PROTOCOL_SSLv2, ssl.PROTOCOL_SSLv3, ssl.TLSVersion.SSLv3\n"
    )
    ssl_hits = scan_python_bytes(py_ssl, "sslv.py")[0]
    assert sorted(f["line_number"] for f in ssl_hits) == [2, 3, 4]
    assert all(f["severity"] == "HIGH" for f in ssl_hits)

    go_shadow_skip = (
        b'package p\nimport "example.com/custom/tls"\n'
        b"func f() { cfg := tls.New(); cfg.InsecureSkipVerify = true }\n"
    )
    assert scan_treesitter_bytes(go_shadow_skip, ".go", "sk.go")[0] == []
    go_real_skip = (
        b'package p\nimport "crypto/tls"\n'
        b"func f() { cfg := &tls.Config{}; cfg.InsecureSkipVerify = true }\n"
    )
    assert any(
        f["rule_id"] == "GO-TLS-SKIP-VERIFY"
        for f in scan_treesitter_bytes(go_real_skip, ".go", "real_sk.go")[0]
    )


def test_r7_b_unverified_tier1_dependencies_ipv6_zone_and_classifier(tmp_path: Path) -> None:
    # P1-B01: unverified TLS Tier-1 disables exact_issuer_serial & position>=1 extra certs.
    dormant_sha = "sha256:" + "d" * 64
    dormant_spki = "sha256:" + "e" * 64
    rogue = _sample_record(
        "s-p1b01",
        "tls://10.88.77.66:9443",
        host="10.88.77.66",
        cert_sha="sha256:" + "1" * 64,
        spki_sha="sha256:" + "2" * 64,
    )
    rogue["pass1_classical"]["tls"]["chain_verified"] = False
    rogue["certificates"][0]["issuer"] = "CN=Old CA"
    rogue["certificates"][0]["serial_hex"] = "01"
    rogue["certificates"][0]["is_self_signed"] = True
    rogue["certificates"].append(
        {
            **rogue["certificates"][0],
            "position": 1,
            "sha256": dormant_sha,
            "spki_sha256": dormant_spki,
            "is_ca": True,
        }
    )
    cbom_p1 = tmp_path / "p1b01.cbom.json"
    cbom_p1.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "version": 1,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "dormant-c",
                        "name": "CN=dormant.corp",
                        "hashes": [{"alg": "SHA-256", "content": "d" * 64}],
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {
                                "subjectName": "CN=dormant.corp",
                                "issuerName": "CN=Old CA",
                                "serialNumber": "01",
                                "relatedCryptographicAssets": [
                                    {"type": "algorithm", "ref": "rsa-p1"}
                                ],
                            },
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "rsa-p1",
                        "name": "RSASSA-PSS-2048",
                        "cryptoProperties": {
                            "assetType": "algorithm",
                            "algorithmProperties": {
                                "primitive": "signature",
                                "algorithmFamily": "RSASSA-PSS",
                            },
                        },
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    db_p1 = tmp_path / "p1b01.duckdb"
    w_p1 = tmp_path / "p1b01.jsonl"
    w_p1.write_text(json.dumps(rogue) + "\n", encoding="utf-8")
    assert cli_main(["--db", str(db_p1), "ingest-wire", str(w_p1)]) == 0
    assert cli_main(["--db", str(db_p1), "ingest-cbom", str(cbom_p1)]) == 0
    assert (
        cli_main(
            ["--db", str(db_p1), "correlate", "--scan-id", "s-p1b01", "--min-dormant-scans", "1"]
        )
        == 0
    )
    assert cli_main(["--db", str(db_p1), "gate", "--fail-on", "SHADOW_CRYPTO"]) == 2
    c_p1 = connect(db_p1)
    st_counts = dict(
        c_p1.execute("SELECT status, COUNT(*) FROM correlations GROUP BY status").fetchall()
    )
    c_p1.close()
    assert st_counts.get("matched", 0) == 0
    assert st_counts.get("shadow_wire_crypto", 0) == 1
    assert st_counts.get("dormant_disk_crypto", 0) == 1

    # P1-B02: top-level CycloneDX dependencies persisted across ingest/correlate/export
    # without algorithm -> non-algorithm cross-bleed.
    con_dep = connect(":memory:")
    wire_b = _sample_record(
        "s-p1b02",
        "tls://svc-b.lab:443",
        host="svc-b.lab",
        cert_sha="sha256:" + "b" * 64,
        spki_sha="sha256:" + "c" * 64,
    )
    cbom_dep = tmp_path / "p1b02.cbom.json"
    cbom_dep.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "version": 1,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "cert-a",
                        "name": "CN=dormant-a.lab",
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {
                                "subjectName": "CN=dormant-a.lab",
                                "issuerName": "CN=CA",
                                "serialNumber": "aa",
                            },
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "key-a",
                        "name": "key-a",
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {"type": "private-key"},
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "cert-b",
                        "name": "CN=svc-b.lab",
                        "hashes": [{"alg": "SHA-256", "content": "b" * 64}],
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {
                                "subjectName": "CN=svc-b.lab",
                                "issuerName": "CN=Test CA",
                                "serialNumber": "deadbeef",
                            },
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "privkey-b",
                        "name": "privkey-b",
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {"type": "private-key"},
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "proto-b",
                        "name": "tls-b",
                        "cryptoProperties": {
                            "assetType": "protocol",
                            "protocolProperties": {"type": "tls"},
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "alg-rsa-2048",
                        "name": "RSASSA-PSS-2048",
                        "cryptoProperties": {
                            "assetType": "algorithm",
                            "algorithmProperties": {
                                "primitive": "signature",
                                "algorithmFamily": "RSASSA-PSS",
                            },
                        },
                    },
                ],
                "dependencies": [
                    {"ref": "cert-a", "dependsOn": ["key-a"]},
                    {"ref": "key-a", "dependsOn": ["alg-rsa-2048"]},
                    {"ref": "proto-b", "dependsOn": ["cert-b", "privkey-b"]},
                    {"ref": "cert-b", "dependsOn": ["alg-rsa-2048"]},
                    {"ref": "alg-rsa-2048", "dependsOn": ["cert-a"]},
                ],
            }
        ),
        encoding="utf-8",
    )
    ingest_wire_stream(con_dep, io.StringIO(json.dumps(wire_b) + "\n"), "p1b02.jsonl")
    ingest_cbom_file(con_dep, cbom_dep, import_id="p1b02")
    corr_dep = correlate_scan(con_dep, "s-p1b02", min_dormant_scans=1)
    assert corr_dep["matched_tier1"] == 1
    assert corr_dep["dormant_disk_crypto"] == 2
    dormant_refs = {
        r[0]
        for r in con_dep.execute(
            "SELECT cbom_bom_ref FROM correlations WHERE status='dormant_disk_crypto'"
        ).fetchall()
    }
    assert dormant_refs == {"cert-a", "key-a"}
    for spec in ("1.7", "1.6"):
        for rdr in (None, Redactor("dep-red")):
            exp = export_cyclonedx(con_dep, "s-p1b02", spec_version=spec, redactor=rdr)
            validate_cyclonedx(exp, spec)
            assert any(len(d.get("dependsOn") or []) > 0 for d in exp.get("dependencies", []))

    # P2-B05: bracketed IPv6 %zone wildcards match target & never falsely match 'tls://f:8443'.
    svcs = [
        {
            "service_name": "nss-z",
            "endpoint_pattern": "tls://[fe80::1%eth*]:8443",
            "host_pattern": None,
            "exposure": "dmz",
            "system_type": "nss",
            "data_retention_years": 15,
            "migration_years": 3,
            "priority_order": 0,
        }
    ]
    assert match_service("tls://[fe80::1%eth0]:8443", "[fe80::1%eth0]", None, svcs) is not None
    assert match_service("tls://f:8443", "f", None, svcs) is None

    # P2-B06: hybrid KEX safe list + asymmetric HPKE/GOST + Composite-ML-KEM & CamelCase.
    for safe_hyb in (
        "p256_bikel1",
        "x25519_hqc128",
        "p256_frodokem640",
        "secp256r1_frodo640aes",
        "brainpoolP256r1_mlkem768",
        "brainpoolP384r1MLKEM1024",
    ):
        assert _is_quantum_vulnerable_asset(safe_hyb, "algorithm", "kem", None) is False, safe_hyb
    assert _is_quantum_vulnerable_asset("GOST", "algorithm", "hash", None) is False
    assert _is_quantum_vulnerable_asset("GOST", "algorithm", "block-cipher", None) is False
    assert _is_quantum_vulnerable_asset("HPKE", "algorithm", "kem", None) is True
    assert _is_quantum_vulnerable_asset("HPKE", "certificate", None, None) is True
    assert _is_quantum_vulnerable_asset("GOST", "certificate", None, None) is True
    assert _is_quantum_vulnerable_asset("Composite-ML-KEM-768", "algorithm", "kem", None) is True
    assert _is_quantum_vulnerable_asset("MLDSA44Ed25519", "algorithm", "signature", None) is True


def test_r8_c_db_uri_spill_tmp_syncdir_and_ast_ancestors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # R7C-P1-01: DuckDB URI/scheme rejection (<500ms, zero CWD ./file: pollution, zero victim ops).
    cwd_dir = tmp_path / "cwd"
    cwd_dir.mkdir()
    monkeypatch.chdir(cwd_dir)
    victim = tmp_path / "victim"
    victim.mkdir()
    sub = victim / "sub"
    sub.mkdir()
    (sub / "evil.py").write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    link = tmp_path / "link"
    os.symlink(victim, link)
    fifo = tmp_path / "evil.fifo"
    os.mkfifo(fifo)
    dangling = tmp_path / "dangling.duckdb"
    os.symlink(victim / "escaped_dangling.duckdb", dangling)
    wal_db = tmp_path / "waluri.duckdb"
    os.symlink(victim / "wal_escape", tmp_path / "waluri.duckdb.wal")

    uri_cases = [
        f"file://{fifo}",
        f"file://{dangling}",
        f"file://{link}/a.duckdb",
        f"file:/{str(link).lstrip('/')}/b.duckdb",
        f"file://localhost{link}/c.duckdb",
        f"file://{wal_db}",
        "md:test",
        "motherduck:test",
        "s3://bucket/a.duckdb",
        "http://127.0.0.1:1/a.duckdb",
        ":memory:named",
    ]
    for bad_uri in uri_cases:
        t0 = time.monotonic()
        with pytest.raises(ValueError):
            connect(bad_uri)
        assert (time.monotonic() - t0) < 0.5, bad_uri
        assert cli_main(["--db", bad_uri, "gate", "--fail-on", "CRITICAL"]) == 1
    assert list(cwd_dir.iterdir()) == []
    assert not (victim / "a.duckdb").exists()
    assert not (victim / "escaped_dangling.duckdb").exists()

    # R7C-P1-03: pre-planted <db>.tmp (symlink, dangling, FIFO, regular file) rejected <500ms.
    tmp_db = tmp_path / "spill.duckdb"
    spill_tmp = tmp_path / "spill.duckdb.tmp"
    os.symlink(victim, spill_tmp)
    with pytest.raises(OSError):
        connect(tmp_db)
    assert cli_main(["--db", str(tmp_db), "gate", "--fail-on", "CRITICAL"]) == 1
    spill_tmp.unlink()
    os.symlink(victim / "nonexistent_spill", spill_tmp)
    with pytest.raises(OSError):
        connect(tmp_db)
    spill_tmp.unlink()
    os.mkfifo(spill_tmp)
    t0 = time.monotonic()
    with pytest.raises(ValueError):
        connect(tmp_db)
    assert (time.monotonic() - t0) < 0.5
    spill_tmp.unlink()
    spill_tmp.write_text("not a dir", encoding="utf-8")
    with pytest.raises(ValueError):
        connect(tmp_db)
    spill_tmp.unlink()

    # R7C-P2-01: sync_dir and scan_repository reject link/sub and link/.. with 0 AST rows.
    for bad_path in (link / "sub", Path(f"{link}/..")):
        with pytest.raises(OSError):
            sync_dir(bad_path)
        con_ast = connect(":memory:")
        with pytest.raises(OSError):
            scan_repository(con_ast, bad_path, service_name="esc")
        assert con_ast.execute("SELECT COUNT(*) FROM ast_findings").fetchone()[0] == 0


def test_r8_a_digests_grading_pem_der_and_ast_scopes() -> None:
    con = connect(":memory:")
    # R7A-P1-01 / R7B-P1-03: non-canonical wire digests rejected at ingest AND scrubbed on export.
    bad_cert_sha = _sample_record(
        "s-bad-sha",
        "tls://ok.lab:443",
        cert_sha="LEAK_CERT_SHA@secretcorp.internal",
    )
    with pytest.raises(ValueError):
        ingest_wire_stream(con, io.StringIO(json.dumps(bad_cert_sha) + "\n"), "bad_sha.jsonl")
    bad_ssh_fp = _sample_record("s-bad-fp", "ssh://ok.lab:22", proto="ssh")
    bad_ssh_fp["target"]["port"] = 22
    bad_ssh_fp["certificates"] = []
    bad_ssh_fp["pass1_classical"] = {
        "status": "ok",
        "duration_ms": 5,
        "ssh": {
            "banner": "SSH-2.0-OpenSSH_10.0",
            "host_key_algo": "ssh-ed25519",
            "host_key_fingerprint_sha256": (
                "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU "
                "root@secret-box.corp.internal"
            ),
        },
    }
    bad_ssh_fp["pass2_pqc"] = {
        "status": "ok",
        "duration_ms": 5,
        "negotiated_ssh_kex": "curve25519-sha256",
        "middlebox_verdict": "none",
        "downgrade_detected": False,
    }
    with pytest.raises(ValueError):
        ingest_wire_stream(con, io.StringIO(json.dumps(bad_ssh_fp) + "\n"), "bad_fp.jsonl")

    # Legacy DB rows with non-canonical digests must still be redacted in export & report.
    con_leg = connect(":memory:")
    r_base = _sample_record("s-leg-1", "tls://ok.lab:443", host="ok.lab")
    r_curr = _sample_record(
        "s-leg-2", "tls://ok.lab:443", host="ok.lab", cert_sha="sha256:" + "f" * 64
    )
    ingest_wire_stream(con_leg, io.StringIO(json.dumps(r_base) + "\n"), "b.jsonl")
    ingest_wire_stream(con_leg, io.StringIO(json.dumps(r_curr) + "\n"), "c.jsonl")
    con_leg.execute(
        "UPDATE cert_chain_entries SET sha256='LEAK_CERT@secretcorp.internal', "
        "spki_sha256='LEAK_SPKI@secretcorp.internal' WHERE scan_id='s-leg-2'"
    )
    con_leg.execute(
        "UPDATE wire_observations SET ssh_host_key_sha256='LEAK_FP@secretcorp.internal' "
        "WHERE scan_id='s-leg-2'"
    )
    correlate_scan(con_leg, "s-leg-2")
    assess_risks(con_leg, "s-leg-2")
    red = Redactor("r8-hmac-key")
    rep_p = build_report_payload(con_leg, "s-leg-2", base_scan_id="s-leg-1", redactor=red)
    for out in (
        json.dumps(rep_p),
        render_markdown(rep_p),
        render_html(rep_p),
        json.dumps(export_cyclonedx(con_leg, "s-leg-2", spec_version="1.7", redactor=red)),
        json.dumps(export_cyclonedx(con_leg, "s-leg-2", spec_version="1.6", redactor=red)),
    ):
        for leak in ("secretcorp.internal", "LEAK_CERT", "LEAK_SPKI", "LEAK_FP"):
            assert leak not in out

    # R7A-P1-02: all 7 forged grading/readiness payloads rejected with 0 rows committed.
    forged_7 = []
    # (a) CNSA_2_0_READY TLS with RSA-2048 cert
    fa = _sample_record(
        "fa", "tls://fa.lab:443", kex_grade="CNSA_2_0", auth_grade="CNSA_2_0",
        chain_grade="CNSA_2_0", readiness="CNSA_2_0_READY", cnsa2_ok=True,
    )
    forged_7.append(fa)
    # (b) CNSA_2_0_READY TLS with certificates: []
    fb = _sample_record(
        "fb", "tls://fb.lab:443", kex_grade="CNSA_2_0", auth_grade="CNSA_2_0",
        chain_grade="CNSA_2_0", readiness="CNSA_2_0_READY", cnsa2_ok=True,
        pubkey_algo="ML-DSA-87", sig_algo="ML-DSA-87",
    )
    fb["certificates"] = []
    forged_7.append(fb)
    # (c) CNSA_2_0_READY SSH with ssh-ed25519 or cert lacking host_key_ca_algo=ssh-mldsa-87
    fc = _sample_record(
        "fc", "ssh://fc.lab:22", proto="ssh", kex_grade="CNSA_2_0", auth_grade="CNSA_2_0",
        chain_grade="CNSA_2_0", readiness="CNSA_2_0_READY", cnsa2_ok=True,
    )
    fc["target"]["port"] = 22
    fc["certificates"] = []
    fc["pass1_classical"] = {
        "status": "ok",
        "duration_ms": 5,
        "ssh": {
            "banner": "SSH-2.0-OpenSSH_10.0",
            "host_key_algo": "ssh-mldsa-87-cert-v01@golang.org",
            "server_ciphers": ["aes256-gcm@openssh.com"],
        },
    }
    fc["pass2_pqc"] = {
        "status": "ok",
        "duration_ms": 5,
        "negotiated_ssh_kex": "mlkem1024nistp384-sha384",
        "middlebox_verdict": "none",
        "downgrade_detected": False,
    }
    forged_7.append(fc)
    # (d) HYBRID_NIST_FULL TLS with TLS 1.2
    fd = _sample_record(
        "fd", "tls://fd.lab:443", kex_grade="HYBRID_NIST", auth_grade="PQC_NIST",
        chain_grade="PQC_NIST", readiness="HYBRID_NIST_FULL",
    )
    fd["pass1_classical"]["tls"]["version"] = "TLS 1.2"
    fd["pass2_pqc"]["negotiated_version"] = "TLS 1.2"
    forged_7.append(fd)
    # (e) PARTIAL_AUTH_ONLY with CLASSICAL_WEAK
    fe = _sample_record(
        "fe", "tls://fe.lab:443", auth_grade="CLASSICAL_WEAK", chain_grade="CLASSICAL_WEAK",
        readiness="PARTIAL_AUTH_ONLY",
    )
    forged_7.append(fe)
    # (f) PARTIAL_KEX_ONLY with pass1.status="connect_error"
    ff = _sample_record(
        "ff", "tls://ff.lab:443", kex_grade="HYBRID_NIST", readiness="PARTIAL_KEX_ONLY"
    )
    ff["pass1_classical"]["status"] = "connect_error"
    forged_7.append(ff)
    # (g) non-ERROR/non-CNSA_2_0_READY with empty cnsa2_gaps=[]
    fg = _sample_record("fg", "tls://fg.lab:443", readiness="NONE")
    fg["grading"]["cnsa2_gaps"] = []
    forged_7.append(fg)
    con_f = connect(":memory:")
    for idx, f_rec in enumerate(forged_7):
        with pytest.raises(ValueError):
            ingest_wire_stream(con_f, io.StringIO(json.dumps(f_rec) + "\n"), f"f{idx}.jsonl")
    assert con_f.execute("SELECT COUNT(*) FROM wire_observations").fetchone()[0] == 0

    # R7A-P2-01: excess ====, Unicode whitespace, single-line PEM, ENUMERATED & tag 0x0F.
    ed_spki = bytes.fromhex("302a300506032b6570032100") + bytes(range(32))
    ed_b64 = base64.b64encode(ed_spki).decode("ascii")
    for bad_val, fmt in (
        (ed_b64 + "====", "DER"),
        (ed_b64[:10] + "\u00a0" + ed_b64[10:], "DER"),
        (ed_b64[:10] + "\u3000" + ed_b64[10:], "DER"),
        (f"-----BEGIN PUBLIC KEY-----{ed_b64}-----END PUBLIC KEY-----", "PEM"),
    ):
        assert hash_public_key_spki({"type": "public-key", "format": fmt, "value": bad_val}) is None
    for bad_p in (b"\x0a\x00", b"\x0a\x02\x00\x01", b"\x0f\x00"):
        alg = b"\x06\x03\x2b\x65\x70" + bad_p
        body = bytes([0x30, len(alg)]) + alg + b"\x03\x03\x00\x01\x02"
        spki = bytes([0x30, len(body)]) + body
        assert (
            hash_public_key_spki(
                {
                    "type": "public-key",
                    "format": "DER",
                    "value": base64.b64encode(spki).decode("ascii"),
                }
            )
            is None
        )

    # R7A-P1-03 & R7A-P2-02: PEP 227 class scope + set_ciphers + Go/C/JS weak TLS isolation.
    py_cls = (
        b"import ssl, requests\n"
        b"from hashlib import md5\n"
        b"class C:\n"
        b"    ssl = True\n"
        b"    def requests(self): pass\n"
        b"    def md5(self, b): return md5(b)\n"
        b"    def f(self):\n"
        b"        requests.get('https://x', verify=False)\n"
        b"        return ssl.PROTOCOL_SSLv3\n"
        b"    def shadow(self, ssl):\n"
        b"        return ssl.PROTOCOL_SSLv3\n"
        b"def sc(ctx):\n"
        b"    ctx.set_ciphers(ciphers='RSA')\n"
        b"    ssl.create_default_context().set_ciphers('RSA')\n"
    )
    py_f = scan_python_bytes(py_cls, "cls.py")[0]
    py_lines = sorted(f["line_number"] for f in py_f)
    assert py_lines == [6, 8, 9, 13, 14]

    go_ssl30 = (
        b'package p\nimport "crypto/tls"\n'
        b"type OtherCfg struct { MaxVersion uint16 }\n"
        b"type MyNonTLS struct { InsecureSkipVerify bool }\n"
        b"type W struct { TLSClientConfig MyNonTLS }\n"
        b"func f(w W) {\n"
        b"  _ = &tls.Config{MinVersion: tls.VersionSSL30}\n"
        b"  _ = OtherCfg{MaxVersion: tls.VersionTLS12}\n"
        b"  var o OtherCfg\n"
        b"  o.MaxVersion = tls.VersionTLS12\n"
        b"  w.TLSClientConfig.InsecureSkipVerify = true\n"
        b"}\n"
    )
    go_f = scan_treesitter_bytes(go_ssl30, ".go", "v30.go")[0]
    assert [f["line_number"] for f in go_f] == [7]
    assert go_f[0]["rule_id"] == "GO-TLS-WEAK-VER"
    c_f = scan_treesitter_bytes(
        b"void f(SSL_CTX *c) {\n"
        b"  SSLv2_method();\n"
        b"  SSLv3_client_method();\n"
        b"  TLSv1_2_server_method();\n"
        b"  SSL_CTX_set_min_proto_version(c, SSL2_VERSION);\n"
        b"}\n",
        ".c",
        "leg.c",
    )[0]
    assert len(c_f) == 4
    js_f = scan_treesitter_bytes(
        b"const tls = require('tls'); tls.connect({minVersion: 'SSLv3'});\n",
        ".js",
        "ssl3.js",
    )[0]
    assert any(f["rule_id"] == "JS-TLS-WEAK-VER" for f in js_f)


def test_r8_b_redact_multihop_isolation_classifier_and_tls_kex_parity(tmp_path: Path) -> None:
    # R7A-P1-04 & R7B-P1-01: sentence-period IPv4, @-tokens, _-DNS, leading ./-, IDN hostnames.
    red = Redactor("r8-red-key")
    for raw, leaks in (
        ("Connected to 10.20.30.40.", ("10.20.30.40",)),
        ("Hosts: 192.168.1.50... done", ("192.168.1.50",)),
        ("-alice@intranet", ("alice", "intranet")),
        ("+alice@intranet", ("alice", "intranet")),
        ("@alice@intranet", ("alice", "intranet")),
        ("-alice@openssh.com", ("alice", "openssh.com")),
        ("+alice@corp.internal", ("alice", "corp")),
        ("-alice@10.0.0.1", ("alice", "10.0.0.1")),
        ("alice@[2001:db8::1]", ("alice", "2001:db8::1")),
        ("-vendor@intranet", ("vendor", "intranet")),
        ("algo@_internal", ("algo", "_internal")),
        ("_dmarc.corp.internal", ("dmarc", "corp")),
        ("_443._tcp.api.corp.internal", ("_443", "corp")),
        ("_acme-challenge.secret-corp.internal", ("acme", "secret-corp")),
        (".secret-corp.internal", ("secret-corp",)),
        ("-secret-corp.internal", ("secret-corp",)),
        ("münchen.corp.internal", ("mü", "corp")),
        ("api.secret.рф", ("secret", "рф")),
        ("secret@münchen.de", ("secret", "mü")),
    ):
        out = red.text(raw)
        for bad in leaks:
            assert bad not in out, f"{bad!r} leaked in {out!r} from {raw!r}"
    assert "+sntrup761x25519-sha512@openssh.com" in red.text("+sntrup761x25519-sha512@openssh.com")
    assert "-hmac-sha1-etm@openssh.com" in red.text("-hmac-sha1-etm@openssh.com")
    assert "1.2.3.4.5" in red.text("oid 1.2.3.4.5")

    # R7B-P2-02: report --redact preserves standard TLS KEX & SSH KEX, pseudonymizes custom.
    con_kex = connect(":memory:")
    r_tls = _sample_record(
        "s-kex", "tls://pqc.lab:443", host="pqc.lab", kex_grade="CNSA_2_0",
        readiness="PARTIAL_KEX_ONLY",
    )
    r_tls_custom = _sample_record(
        "s-kex", "tls://cust.lab:443", host="cust.lab", kex_grade="HYBRID_NIST",
        readiness="PARTIAL_KEX_ONLY",
    )
    r_tls_custom["pass2_pqc"]["negotiated_curve_id"] = "corp-custom-kex"
    ingest_wire_stream(
        con_kex, io.StringIO(json.dumps(r_tls) + "\n" + json.dumps(r_tls_custom) + "\n"), "k.jsonl"
    )
    correlate_scan(con_kex, "s-kex")
    assess_risks(con_kex, "s-kex")
    rep_k = build_report_payload(con_kex, "s-kex", redactor=red)
    details = [e["kex_detail"] for e in rep_k["endpoints"]]
    assert "SecP384r1MLKEM1024" in details
    assert "corp-custom-kex" not in json.dumps(rep_k)

    # R7B-P1-02: multi-hop ownership_graph TLS <-> SSH domain inheritance.
    ed_spki_1 = bytes.fromhex("302a300506032b6570032100") + bytes([1] * 32)
    ed_spki_2 = bytes.fromhex("302a300506032b6570032100") + bytes([2] * 32)
    spki_hex_1 = hashlib.sha256(ed_spki_1).hexdigest()
    spki_hex_2 = hashlib.sha256(ed_spki_2).hexdigest()
    cbom_mh = tmp_path / "mh.cbom.json"
    cbom_mh.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "version": 1,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "ssh-proto",
                        "name": "ssh",
                        "cryptoProperties": {
                            "assetType": "protocol",
                            "protocolProperties": {"type": "ssh"},
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "ssh-priv",
                        "name": "ssh-ed25519",
                        "evidence": {
                            "occurrences": [{"location": "/etc/ssh/ssh_host_ed25519_key"}]
                        },
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {
                                "type": "private-key",
                                "format": "OPENSSH",
                            },
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "ssh-pub",
                        "name": "ed25519-pub",
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {
                                "type": "public-key",
                                "format": "PEM",
                                "value": (
                                    "-----BEGIN PUBLIC KEY-----\n"
                                    + base64.b64encode(ed_spki_1).decode("ascii")
                                    + "\n-----END PUBLIC KEY-----"
                                ),
                            },
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "tls-proto",
                        "name": "tls",
                        "cryptoProperties": {
                            "assetType": "protocol",
                            "protocolProperties": {"type": "tls"},
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "tls-priv",
                        "name": "rsa-priv",
                        "evidence": {
                            "occurrences": [{"location": "/etc/ssl/private/privkey.pem"}]
                        },
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {
                                "type": "private-key",
                                "format": "PKCS8",
                            },
                        },
                    },
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "tls-pub",
                        "name": "ed25519-tls-pub",
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {
                                "type": "public-key",
                                "format": "PEM",
                                "value": (
                                    "-----BEGIN PUBLIC KEY-----\n"
                                    + base64.b64encode(ed_spki_2).decode("ascii")
                                    + "\n-----END PUBLIC KEY-----"
                                ),
                            },
                        },
                    },
                ],
                "dependencies": [
                    {"ref": "ssh-proto", "dependsOn": ["ssh-priv"]},
                    {"ref": "ssh-priv", "dependsOn": ["ssh-pub"]},
                    {"ref": "tls-proto", "dependsOn": ["tls-priv"]},
                    {"ref": "tls-priv", "dependsOn": ["tls-pub"]},
                ],
            }
        ),
        encoding="utf-8",
    )
    con_mh = connect(":memory:")
    tls_x = _sample_record(
        "s-mh", "tls://x.lab:443", host="x.lab", spki_sha=f"sha256:{spki_hex_1}"
    )
    ssh_y = _sample_record("s-mh", "ssh://y.lab:22", host="y.lab", proto="ssh")
    ssh_y["target"]["port"] = 22
    ssh_y["certificates"] = []
    ssh_y["pass1_classical"] = {
        "status": "ok",
        "duration_ms": 5,
        "ssh": {
            "banner": "SSH-2.0-OpenSSH_10.0",
            "host_key_algo": "ssh-ed25519",
            "host_key_fingerprint_sha256": f"sha256:{spki_hex_2}",
        },
    }
    ssh_y["pass2_pqc"] = {
        "status": "ok",
        "duration_ms": 5,
        "negotiated_ssh_kex": "curve25519-sha256",
        "middlebox_verdict": "none",
        "downgrade_detected": False,
    }
    ingest_wire_stream(
        con_mh, io.StringIO(json.dumps(tls_x) + "\n" + json.dumps(ssh_y) + "\n"), "mh.jsonl"
    )
    ingest_cbom_file(con_mh, cbom_mh, import_id="mh")
    corr_mh = correlate_scan(con_mh, "s-mh", min_dormant_scans=1)
    assert corr_mh["matched_tier1"] == 0
    assert corr_mh["matched_tier2"] == 0
    assert corr_mh["shadow_wire_crypto"] == 2
    assert corr_mh["dormant_disk_crypto"] == 4

    # R7B-P2-01: HPKE/GOST unknown/other primitives, concatenated composites, ecdh-* hybrid.
    for prim in (None, "unknown", "other", "kem"):
        assert _is_quantum_vulnerable_asset("HPKE", "algorithm", prim, None) is True, prim
    for prim in (None, "unknown", "other"):
        assert _is_quantum_vulnerable_asset("GOST", "certificate", prim, None) is True, prim
    for comp in (
        "MLDSA87P384",
        "MLDSA65P256",
        "MLDSA65SecP256r1",
        "MLDSA87BrainpoolP384r1",
        "Falcon512Ed25519",
        "SLHDSASHA2128sEd25519",
    ):
        assert _is_quantum_vulnerable_asset(comp, "algorithm", "signature", None) is True, comp
    for safe_k in (
        "HPKE-MLKEM768-X25519",
        "ecdh-nistp256-mlkem768",
        "ecdh_secp384r1_mlkem1024",
    ):
        assert _is_quantum_vulnerable_asset(safe_k, "algorithm", "kem", None) is False, safe_k


# === 4-Pillar CLI Help, Version, and 0-Arg Gate Tests ===


def test_cli_version_flag_and_short_exit_zero(capsys: pytest.CaptureFixture[str]) -> None:
    """Pillar 1: --version/-V exit 0 and print pqcmap-cbom <version> matching __version__."""
    # --version
    exit_code = cli_main(["--version"])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out.strip() == f"pqcmap-cbom {pqcmap_cbom.__version__}"

    # -V
    exit_code = cli_main(["-V"])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out.strip() == f"pqcmap-cbom {pqcmap_cbom.__version__}"


def test_cli_help_flags_exit_zero_stdout_empty_stderr(capsys: pytest.CaptureFixture[str]) -> None:
    """Pillar 2: --help and help exit 0, stdout has content, stderr is empty."""
    # --help
    exit_code = cli_main(["--help"])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "pqcmap-cbom" in captured.out
    assert "ingest-wire" in captured.out
    assert "correlate" in captured.out
    assert "gate" in captured.out

    # help (no topic)
    exit_code = cli_main(["help"])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "pqcmap-cbom" in captured.out


def test_cli_help_subcommand_valid_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    """Pillar 2: help <subcommand> exits 0 and writes subcommand help to stdout."""
    subcommands = [
        "ingest-wire",
        "ingest-cbom",
        "load-inventory",
        "correlate",
        "ast-scan",
        "diff",
        "export",
        "report",
        "gate",
    ]
    for sub in subcommands:
        exit_code = cli_main(["help", sub])
        assert exit_code == 0, f"help {sub} should exit 0"
        captured = capsys.readouterr()
        assert captured.err == "", f"help {sub} stderr should be empty"
        assert captured.out.strip() != "", f"help {sub} stdout should not be empty"
        assert sub.replace("-", "_") in captured.out or sub in captured.out


def test_cli_help_unknown_topic_exits_one(capsys: pytest.CaptureFixture[str]) -> None:
    """Pillar 4: help <unknown> writes error to stderr and exits 1."""
    exit_code = cli_main(["help", "nonexistent_topic"])
    assert exit_code == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "error: unknown help topic" in captured.err
    assert "nonexistent_topic" in captured.err
    # Should list valid topics in the error message
    assert "ingest-wire" in captured.err
    assert "gate" in captured.err


def test_cli_zero_args_exits_one_stderr_help(capsys: pytest.CaptureFixture[str]) -> None:
    """Pillar 3: 0-arg invocation writes help to stderr and exits 1 (never 2)."""
    exit_code = cli_main([])
    assert exit_code == 1, "Zero-arg must exit 1, never 2"
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err != "", "Zero-arg must write to stderr"
    assert "pqcmap-cbom" in captured.err
    assert "ingest-wire" in captured.err
    assert "correlate" in captured.err
    assert "gate" in captured.err


def test_cli_help_epilogs_present(capsys: pytest.CaptureFixture[str]) -> None:
    """Pillar 2: Top-level help and subcommand help contain workflow epilogs."""
    # Top-level help should contain the quick start workflow
    exit_code = cli_main(["--help"])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert "Quick Start Workflow" in captured.out
    assert "ingest-wire" in captured.out
    assert "correlate" in captured.out
    assert "gate" in captured.out

    # Subcommand help should contain examples
    exit_code = cli_main(["help", "ingest-wire"])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert "Examples" in captured.out
    assert "ingest-wire" in captured.out


def test_cli_help_gate_subcommand(capsys: pytest.CaptureFixture[str]) -> None:
    """Pillar 2: help gate shows gate-specific help."""
    exit_code = cli_main(["help", "gate"])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "CI policy gate" in captured.out
    assert "fail-on" in captured.out
    assert "CRITICAL" in captured.out
    assert "HIGH" in captured.out
    assert "NON_CNSA2" in captured.out
    assert "REGRESSION" in captured.out
    assert "MIDDLEBOX" in captured.out
    assert "SHADOW_CRYPTO" in captured.out
