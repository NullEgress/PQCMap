"""Wave 1B adversarial P0 hardening tests (SEC-01..03, 06, 07, 11..14, 17..20)."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
from pathlib import Path

import duckdb
import pytest

import pqcmap_cbom
from pqcmap_cbom.cli import main as cli_main
from pqcmap_cbom.correlate import correlate_scan
from pqcmap_cbom.crypto_norm import (
    ALLOWED_CHAIN_DIAGNOSTICS,
    ALLOWED_MATCH_REASONS,
    ALLOWED_PROTOCOLS,
    BLOCKING_MIDDLEBOX_VERDICTS,
    TLS_BEARING_PROTOCOLS,
    is_valid_der_oid,
    read_der_tlv,
)
from pqcmap_cbom.db import connect
from pqcmap_cbom.diff import diff_scans
from pqcmap_cbom.export_cbom import export_cyclonedx, validate_cyclonedx
from pqcmap_cbom.ingest_cbom import ingest_cbom_file
from pqcmap_cbom.ingest_wire import ingest_wire_stream
from pqcmap_cbom.redact import Redactor
from pqcmap_cbom.report import build_report_payload, render_html, render_markdown
from pqcmap_cbom.risk import assess_risks

# ---------------------------------------------------------------------------
# Pure-stdlib minimal DER X.509 v3 builder & wire/CBOM fixture helpers
# ---------------------------------------------------------------------------


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_oid(dotted: str) -> bytes:
    arcs = [int(p) for p in dotted.split(".")]
    out = bytearray([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        if arc == 0:
            out.append(0)
        else:
            chunks: list[int] = []
            val = arc
            while val:
                chunks.append(val & 0x7F)
                val >>= 7
            chunks.reverse()
            for idx, ch in enumerate(chunks):
                out.append(ch | (0x80 if idx < len(chunks) - 1 else 0))
    return _der_tlv(0x06, bytes(out))


def _der_bitstring_from_indices(bit_indices: list[int]) -> bytes:
    if not bit_indices:
        return _der_tlv(0x03, b"\x00")
    max_bit = max(bit_indices)
    n_bytes = (max_bit // 8) + 1
    buf = bytearray(n_bytes)
    for b in bit_indices:
        buf[b // 8] |= 0x80 >> (b % 8)
    unused = 7 - (max_bit % 8)
    return _der_tlv(0x03, bytes([unused]) + bytes(buf))


def _build_x509_v3_der(
    *,
    is_ca: bool = False,
    key_usage_bits: list[int] | None = None,
    eku_oids: list[str] | None = None,
) -> bytes:
    """Build a minimal valid X.509 v3 DER certificate with real RFC 5280 extensions."""
    version = _der_tlv(0xA0, _der_tlv(0x02, b"\x02"))
    serial = _der_tlv(0x02, b"\x01")
    sig_alg = _der_tlv(0x30, _der_oid("1.2.840.113549.1.1.11") + _der_tlv(0x05, b""))
    cn_attr = _der_tlv(0x30, _der_oid("2.5.4.3") + _der_tlv(0x0C, b"test.corp.internal"))
    name = _der_tlv(0x30, _der_tlv(0x31, cn_attr))
    validity = _der_tlv(
        0x30,
        _der_tlv(0x17, b"260101000000Z") + _der_tlv(0x17, b"270101000000Z"),
    )
    spki = _der_tlv(
        0x30,
        _der_tlv(0x30, _der_oid("1.3.101.112")) + _der_tlv(0x03, b"\x00" + b"\x11" * 32),
    )

    ext_items: list[bytes] = []
    bc_body = _der_tlv(0x01, b"\xff") if is_ca else b""
    ext_items.append(
        _der_tlv(
            0x30,
            _der_oid("2.5.29.19") + _der_tlv(0x04, _der_tlv(0x30, bc_body)),
        )
    )
    if key_usage_bits is not None:
        ext_items.append(
            _der_tlv(
                0x30,
                _der_oid("2.5.29.15")
                + _der_tlv(0x04, _der_bitstring_from_indices(key_usage_bits)),
            )
        )
    if eku_oids is not None:
        eku_seq = _der_tlv(0x30, b"".join(_der_oid(o) for o in eku_oids))
        ext_items.append(_der_tlv(0x30, _der_oid("2.5.29.37") + _der_tlv(0x04, eku_seq)))

    exts = _der_tlv(0xA3, _der_tlv(0x30, b"".join(ext_items)))
    tbs = _der_tlv(0x30, version + serial + sig_alg + name + validity + name + spki + exts)
    sig_val = _der_tlv(0x03, b"\x00" + b"\x22" * 32)
    return _der_tlv(0x30, tbs + sig_alg + sig_val)


def _der_to_pem(der: bytes) -> str:
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----"


def _make_wire_record(
    scan_id: str,
    endpoint_key: str,
    *,
    host: str = "edge.corp.internal",
    resolved_ip: str = "10.20.30.40",
    port: int = 443,
    protocol: str = "tls",
    scanned_at: str = "2026-04-01T12:00:00Z",
    redacted: bool = False,
    pass1_status: str = "ok",
    pass2_status: str = "ok",
    chain_verified: bool = True,
    chain_diagnostics: list[str] | None = None,
    kex_grade: str = "HYBRID_NIST",
    auth_grade: str = "CLASSICAL_STRONG",
    chain_auth_grade: str = "CLASSICAL_STRONG",
    pqc_readiness: str = "PARTIAL_KEX_ONLY",
    cnsa2_compliant: bool = False,
    cnsa2_gaps: list[str] | None = None,
    middlebox_verdict: str = "none",
    downgrade_detected: bool = False,
    cert_sha: str | None = None,
    spki_sha: str | None = None,
    serial_hex: str = "00a1b2c3",
    sans: list[str] | None = None,
    not_before: str = "2026-05-01T00:30:00+02:00",
    not_after: str = "2027-05-01T00:30:00+02:00",
    key_usage: list[str] | None = None,
    ext_key_usage: list[str] | None = None,
    pk_algo: str = "ECDSA",
    pk_param: str = "P-256",
    sig_algo: str = "ECDSAWithSHA256",
    tls_cipher: str = "TLS_AES_256_GCM_SHA384",
    pass2_curve: str = "X25519MLKEM768",
    cnsa2_kex_supported: bool = False,
    quic_extras: dict | None = None,
    ssh_fp: str | None = None,
    ssh_ca_fp: str | None = None,
) -> dict:
    gaps = (
        cnsa2_gaps
        if cnsa2_gaps is not None
        else ([] if pqc_readiness in {"CNSA_2_0_READY", "ERROR"} else ["classical auth"])
    )
    if protocol == "ssh":
        fp = ssh_fp or (
            "SHA256:" + base64.b64encode(bytes.fromhex("ab" * 32)).decode("ascii").rstrip("=")
        )
        ssh_block: dict = {
            "banner": "SSH-2.0-OpenSSH_9.9_CorpBastion",
            "negotiated_kex": "curve25519-sha256",
            "negotiated_host_key_algo": "ssh-ed25519",
            "server_ciphers": ["aes256-gcm@openssh.com"],
            "host_key_fingerprint_sha256": fp,
        }
        if ssh_ca_fp:
            ssh_block["host_key_ca_fingerprint_sha256"] = ssh_ca_fp
            ssh_block["host_key_ca_algo"] = "ssh-ed25519"
        pass1: dict = {"status": pass1_status, "duration_ms": 12, "ssh": ssh_block}
        pass2: dict = {
            "status": pass2_status,
            "duration_ms": 14,
            "negotiated_ssh_kex": "mlkem768x25519-sha256",
            "cnsa2_kex_supported": cnsa2_kex_supported,
            "middlebox_verdict": middlebox_verdict,
            "downgrade_detected": downgrade_detected,
        }
        certs: list[dict] = []
    else:
        tls_block: dict = {
            "version": "TLS 1.3",
            "cipher_suite": tls_cipher,
            "curve_id": "X25519",
            "chain_verified": chain_verified,
            "peer_cert_count": 1,
        }
        if chain_diagnostics is not None:
            tls_block["chain_diagnostics"] = chain_diagnostics
        pass1 = {"status": pass1_status, "duration_ms": 15, "tls": tls_block}
        pass2 = {
            "status": pass2_status,
            "duration_ms": 22,
            "negotiated_version": "TLS 1.3",
            "negotiated_cipher_suite": tls_cipher,
            "negotiated_curve_id": pass2_curve,
            "cnsa2_kex_supported": cnsa2_kex_supported,
            "middlebox_verdict": middlebox_verdict,
            "downgrade_detected": downgrade_detected,
        }
        if quic_extras:
            pass2.update(quic_extras)
        certs = [
            {
                "position": 0,
                "der_bytes": 900,
                "sha256": cert_sha or ("sha256:" + "a1" * 32),
                "spki_sha256": spki_sha or ("sha256:" + "b2" * 32),
                "subject": f"CN={host}",
                "issuer": "CN=SecretCorp Issuing CA",
                "sans": sans if sans is not None else [host],
                "serial_hex": serial_hex,
                "not_before": not_before,
                "not_after": not_after,
                "public_key_algorithm": pk_algo,
                "public_key_bits": 256,
                "public_key_param": pk_param,
                "signature_algorithm": sig_algo,
                "is_ca": False,
                "is_self_signed": False,
                "key_usage": key_usage if key_usage is not None else ["digitalSignature"],
                "ext_key_usage": ext_key_usage if ext_key_usage is not None else ["serverAuth"],
            }
        ]
    rec: dict = {
        "schema_version": "pqcmap.scan.v1",
        "scan_id": scan_id,
        "scanned_at": scanned_at,
        "scanner_version": f"pqcmap-{pqcmap_cbom.__version__}",
        "endpoint_key": endpoint_key,
        "target": {
            "host": host,
            "resolved_ip": resolved_ip,
            "port": port,
            "sni": host if protocol != "ssh" else "",
            "protocol": protocol,
            "protocol_detected_by": "explicit",
        },
        "pass1_classical": pass1,
        "pass2_pqc": pass2,
        "certificates": certs,
        "grading": {
            "kex_grade": kex_grade,
            "auth_grade": auth_grade,
            "chain_auth_grade": chain_auth_grade,
            "pqc_readiness": pqc_readiness,
            "cnsa2_compliant": cnsa2_compliant,
            "cnsa2_gaps": gaps,
            "middlebox_status": middlebox_verdict,
        },
    }
    if redacted:
        rec["redacted"] = True
    return rec


def _ingest_records(
    con: duckdb.DuckDBPyConnection, recs: list[dict], label: str = "w.jsonl"
) -> str:
    body = "\n".join(json.dumps(r) for r in recs) + "\n"
    sid, _ = ingest_wire_stream(con, io.StringIO(body), label)
    return sid


# ---------------------------------------------------------------------------
# 1. Wire Ingest, Closed Enums, QUIC/STARTTLS Parity & Risk Scoring
# ---------------------------------------------------------------------------


class TestWireIngestAndRiskV020:
    """SEC-07, SEC-11, SEC-12, SEC-19: cross-transport wire ingest and HNDL risk invariants."""

    @pytest.mark.parametrize("proto", sorted(ALLOWED_PROTOCOLS))
    def test_accepts_all_canonical_protocols_and_rejects_unknown(self, proto: str) -> None:
        con = connect(":memory:")
        try:
            port = 22 if proto == "ssh" else 443
            rec = _make_wire_record(
                f"s-{proto}",
                f"{proto}://svc.{proto}.corp:{port}",
                host=f"svc.{proto}.corp",
                port=port,
                protocol=proto,
            )
            sid = _ingest_records(con, [rec])
            assert sid == f"s-{proto}"
        finally:
            con.close()

        con_bad = connect(":memory:")
        try:
            bad = _make_wire_record("s-bad", "ftp://bad.corp:21", host="bad.corp", protocol="ftp")
            with pytest.raises(ValueError, match="unsupported target.protocol"):
                _ingest_records(con_bad, [bad])
        finally:
            con_bad.close()

    @pytest.mark.parametrize("proto", sorted(TLS_BEARING_PROTOCOLS))
    def test_chain_verified_invariant_enforced_across_all_tls_bearing_protocols(
        self, proto: str
    ) -> None:
        con = connect(":memory:")
        try:
            bad_cnsa = _make_wire_record(
                f"s-unv-{proto}",
                f"{proto}://unv.corp:443",
                protocol=proto,
                chain_verified=False,
                kex_grade="CNSA_2_0",
                auth_grade="CNSA_2_0",
                chain_auth_grade="CNSA_2_0",
                pqc_readiness="CNSA_2_0_READY",
                cnsa2_compliant=True,
                cnsa2_gaps=[],
                pk_algo="ML-DSA-87",
                pk_param="ML-DSA-87",
                sig_algo="ML-DSA-87",
                pass2_curve="SecP384r1MLKEM1024",
                cnsa2_kex_supported=True,
            )
            with pytest.raises(ValueError, match="chain_verified=True"):
                _ingest_records(con, [bad_cnsa])

            bad_hybrid = _make_wire_record(
                f"s-hyb-{proto}",
                f"{proto}://hyb.corp:443",
                protocol=proto,
                chain_verified=False,
                kex_grade="HYBRID_NIST",
                auth_grade="PQC_NIST",
                chain_auth_grade="PQC_NIST",
                pqc_readiness="HYBRID_NIST_FULL",
            )
            with pytest.raises(ValueError, match="chain_verified=True"):
                _ingest_records(con, [bad_hybrid])

            bad_auth = _make_wire_record(
                f"s-pa-{proto}",
                f"{proto}://pa.corp:443",
                protocol=proto,
                chain_verified=False,
                kex_grade="CLASSICAL_STRONG",
                auth_grade="PQC_NIST",
                chain_auth_grade="PQC_NIST",
                pqc_readiness="PARTIAL_AUTH_ONLY",
            )
            with pytest.raises(ValueError, match="chain_verified=True"):
                _ingest_records(con, [bad_auth])
        finally:
            con.close()

    def test_persists_redacted_chain_diagnostics_quic_info_and_cert_usages(self) -> None:
        con = connect(":memory:")
        try:
            rec = _make_wire_record(
                "s-meta",
                "quic://edge.corp.internal:443",
                protocol="quic",
                redacted=True,
                chain_verified=False,
                chain_diagnostics=["untrusted_root", "expired", "expired"],
                key_usage=["keyEncipherment", "digitalSignature", "digitalSignature"],
                ext_key_usage=["serverAuth", "clientAuth", "serverAuth"],
                quic_extras={
                    "quic_initial_datagrams": 2,
                    "quic_initial_bytes": 2400,
                    "quic_retry_count": 1,
                    "reverse_order_verified": True,
                    "control_probe_first": False,
                },
            )
            _ingest_records(con, [rec])
            assert con.execute("SELECT redacted FROM scans WHERE scan_id='s-meta'").fetchone() == (
                True,
            )
            wrow = con.execute(
                "SELECT chain_verified, chain_diagnostics_json, quic_info_json "
                "FROM wire_observations WHERE scan_id='s-meta'"
            ).fetchone()
            assert wrow is not None
            assert wrow[0] is False
            assert json.loads(wrow[1]) == ["expired", "untrusted_root"]
            assert json.loads(wrow[2]) == {
                "control_probe_first": False,
                "quic_initial_bytes": 2400,
                "quic_initial_datagrams": 2,
                "quic_retry_count": 1,
                "reverse_order_verified": True,
            }
            crow = con.execute(
                "SELECT key_usage_json, eku_json FROM cert_chain_entries WHERE scan_id='s-meta'"
            ).fetchone()
            assert crow is not None
            assert json.loads(crow[0]) == ["digitalSignature", "keyEncipherment"]
            assert json.loads(crow[1]) == ["clientAuth", "serverAuth"]

            # Reject unknown chain_diagnostics, negative QUIC ints, and non-bool redacted.
            bad_diag = _make_wire_record(
                "s-bd", "tls://bd.corp:443", chain_diagnostics=["evil_diag"]
            )
            with pytest.raises(ValueError, match="chain_diagnostics"):
                _ingest_records(con, [bad_diag])

            bad_quic = _make_wire_record(
                "s-bq", "quic://bq.corp:443", protocol="quic", quic_extras={"quic_retry_count": -1}
            )
            with pytest.raises(ValueError, match="non-negative integer"):
                _ingest_records(con, [bad_quic])

            bad_red = _make_wire_record("s-br", "tls://br.corp:443")
            bad_red["redacted"] = "yes"
            with pytest.raises(ValueError, match="must be a boolean"):
                _ingest_records(con, [bad_red])
        finally:
            con.close()

    def test_pass_statuses_and_middlebox_verdicts_blocking_semantics(self) -> None:
        con = connect(":memory:")
        try:
            for st in ("wire_limit_exceeded", "starttls_unsupported", "starttls_protocol_error"):
                rec = _make_wire_record(
                    f"s-{st}",
                    f"smtp://mail.{st}.corp:587",
                    protocol="smtp",
                    pass1_status=st,
                    pass2_status="skipped_pass1_failed",
                    kex_grade="UNKNOWN",
                    auth_grade="UNKNOWN",
                    chain_auth_grade="UNKNOWN",
                    pqc_readiness="ERROR",
                )
                _ingest_records(con, [rec])

            bad_st = _make_wire_record(
                "s-badst",
                "tls://badst.corp:443",
                pass1_status="invented_status",
                kex_grade="UNKNOWN",
                auth_grade="UNKNOWN",
                chain_auth_grade="UNKNOWN",
                pqc_readiness="ERROR",
            )
            with pytest.raises(ValueError, match="invalid pass1_classical.status"):
                _ingest_records(con, [bad_st])

            # stateful_ips_rate_limit is NON-blocking; pairing with BLOCKED_MIDDLEBOX fails closed.
            ok_rl = _make_wire_record(
                "s-rl-ok",
                "tls://rl.corp:443",
                pass2_status="timeout",
                kex_grade="CLASSICAL_STRONG",
                pqc_readiness="NONE",
                middlebox_verdict="stateful_ips_rate_limit",
            )
            _ingest_records(con, [ok_rl])
            bad_rl = _make_wire_record(
                "s-rl-bad",
                "tls://rlb.corp:443",
                pass2_status="timeout",
                kex_grade="CLASSICAL_STRONG",
                pqc_readiness="BLOCKED_MIDDLEBOX",
                middlebox_verdict="stateful_ips_rate_limit",
            )
            with pytest.raises(ValueError, match="requires a blocking middlebox verdict"):
                _ingest_records(con, [bad_rl])

            # quic_udp_fragmentation_drop & quic_anti_amplification_stall ARE blocking.
            for verdict in ("quic_udp_fragmentation_drop", "quic_anti_amplification_stall"):
                assert verdict in BLOCKING_MIDDLEBOX_VERDICTS
                ok_mb = _make_wire_record(
                    f"s-{verdict}",
                    f"quic://{verdict}.corp:443",
                    protocol="quic",
                    pass2_status="timeout",
                    kex_grade="CLASSICAL_STRONG",
                    pqc_readiness="BLOCKED_MIDDLEBOX",
                    middlebox_verdict=verdict,
                )
                _ingest_records(con, [ok_mb])

                bad_mb = _make_wire_record(
                    f"s-bad-{verdict}",
                    f"quic://bad-{verdict}.corp:443",
                    protocol="quic",
                    pass2_status="timeout",
                    kex_grade="CLASSICAL_STRONG",
                    pqc_readiness="NONE",
                    middlebox_verdict=verdict,
                )
                with pytest.raises(ValueError, match="BLOCKED_MIDDLEBOX"):
                    _ingest_records(con, [bad_mb])
        finally:
            con.close()

    @pytest.mark.parametrize("proto", ["quic", "smtp", "imap", "ldap", "postgres"])
    def test_unverified_tls_bearing_protocols_never_score_low_in_risk(self, proto: str) -> None:
        con = connect(":memory:")
        try:
            # Insert directly with strong grades + chain_verified=False to test risk.py guard.
            rec = _make_wire_record(
                f"s-rk-{proto}",
                f"{proto}://svc.corp.internal:443",
                protocol=proto,
                chain_verified=False,
                kex_grade="HYBRID_NIST",
                auth_grade="CLASSICAL_STRONG",
                chain_auth_grade="CLASSICAL_STRONG",
                pqc_readiness="PARTIAL_KEX_ONLY",
            )
            _ingest_records(con, [rec])
            # Even if DB row were forced to CNSA_2_0_READY with chain_verified=False, risk != LOW.
            con.execute(
                "UPDATE wire_observations SET kex_grade='CNSA_2_0', auth_grade='CNSA_2_0', "
                "chain_auth_grade='CNSA_2_0', pqc_readiness='CNSA_2_0_READY', "
                "cnsa2_compliant=TRUE WHERE scan_id=?",
                [f"s-rk-{proto}"],
            )
            assess_risks(con, f"s-rk-{proto}", crqc_horizon_year=2030, current_year=2026)
            row = con.execute(
                "SELECT hndl_tier, rationale_json FROM risk_assessments WHERE scan_id=?",
                [f"s-rk-{proto}"],
            ).fetchone()
            assert row is not None
            assert row[0] != "LOW"
            assert "unverified" in row[1].lower()
        finally:
            con.close()


# ---------------------------------------------------------------------------
# 2. CBOM Extension & Pure-Stdlib X.509 DER Parser Ingest (SEC-06)
# ---------------------------------------------------------------------------


class TestCbomExtensionsAndDerParser:
    """SEC-06: extract is_ca, key_usage_json, eku_json from CDX extensions, props, and DER."""

    def test_extracts_metadata_from_cdx17_extensions_properties_and_linked_der_pem(
        self, tmp_path: Path
    ) -> None:
        ca_der = _build_x509_v3_der(
            is_ca=True,
            key_usage_bits=[5, 6],  # keyCertSign, cRLSign
            eku_oids=["1.3.6.1.5.5.7.3.2", "1.3.6.1.4.1.99999.1.42"],
        )
        client_der = _build_x509_v3_der(
            is_ca=False,
            key_usage_bits=[0, 2],  # digitalSignature, keyEncipherment
            eku_oids=["1.3.6.1.5.5.7.3.2", "1.3.6.1.5.5.7.3.4"],
        )
        cbom_path = tmp_path / "exts.cbom.json"
        cbom_path.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.7",
                    "version": 1,
                    "components": [
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "cert-cdx-ext",
                            "name": "cdx-ext-ca",
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {
                                    "subjectName": "CN=Internal Root CA",
                                    "certificateExtensions": [
                                        {
                                            "commonExtensionName": "basicConstraints",
                                            "commonExtensionValue": "CA:TRUE",
                                        },
                                        {
                                            "commonExtensionName": "keyUsage",
                                            "commonExtensionValue": "keyCertSign, cRLSign",
                                        },
                                        {
                                            "commonExtensionName": "extendedKeyUsage",
                                            "commonExtensionValue": (
                                                "codeSigning, 1.3.6.1.5.5.7.3.8"
                                            ),
                                        },
                                    ],
                                },
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "cert-props",
                            "name": "props-client-cert",
                            "properties": [
                                {"name": "cbomkit:is_ca", "value": "false"},
                                {"name": "pqcmap:key_usage", "value": '["digitalSignature"]'},
                                {"name": "extended_key_usage", "value": "clientAuth, ocspSigning"},
                            ],
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {"subjectName": "CN=mtls-client"},
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "cert-linked-ca-der",
                            "name": "linked-ca-der",
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {
                                    "subjectName": "CN=DER Root CA",
                                    "relatedCryptographicAssets": [
                                        {"type": "other", "ref": "mat-ca-pem"}
                                    ],
                                },
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "mat-ca-pem",
                            "name": "ca-pem-blob",
                            "cryptoProperties": {
                                "assetType": "related-crypto-material",
                                "relatedCryptoMaterialProperties": {
                                    "type": "other",
                                    "format": "PEM",
                                    "value": _der_to_pem(ca_der),
                                },
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "cert-linked-client-der",
                            "name": "linked-client-der",
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {"subjectName": "CN=DER Client"},
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "mat-client-der",
                            "name": "client-der-blob",
                            "cryptoProperties": {
                                "assetType": "related-crypto-material",
                                "relatedCryptoMaterialProperties": {
                                    "type": "other",
                                    "format": "DER",
                                    "value": base64.b64encode(client_der).decode("ascii"),
                                },
                            },
                        },
                    ],
                    "dependencies": [
                        {"ref": "cert-linked-client-der", "dependsOn": ["mat-client-der"]}
                    ],
                }
            ),
            encoding="utf-8",
        )

        con = connect(":memory:")
        try:
            ingest_cbom_file(con, cbom_path, import_id="imp-ext")
            rows = {
                r[0]: (bool(r[1]), json.loads(r[2]), json.loads(r[3]))
                for r in con.execute(
                    "SELECT bom_ref, is_ca, key_usage_json, eku_json "
                    "FROM cbom_assets WHERE import_id='imp-ext'"
                ).fetchall()
            }
            assert rows["cert-cdx-ext"] == (
                True,
                ["cRLSign", "keyCertSign"],
                ["codeSigning", "timeStamping"],
            )
            assert rows["cert-props"] == (
                False,
                ["digitalSignature"],
                ["clientAuth", "ocspSigning"],
            )
            assert rows["cert-linked-ca-der"] == (
                True,
                ["cRLSign", "keyCertSign"],
                ["1.3.6.1.4.1.99999.1.42", "clientAuth"],
            )
            assert rows["cert-linked-client-der"] == (
                False,
                ["digitalSignature", "keyEncipherment"],
                ["clientAuth", "emailProtection"],
            )
        finally:
            con.close()


# ---------------------------------------------------------------------------
# 3. Correlation: EKU/CA Exclusion, SEC-20 Safe Closure, Multi-Scan & SANs
# ---------------------------------------------------------------------------


class TestCorrelationEkuCaSafeClosureAndMultiScan:
    """SEC-03, SEC-06, SEC-11, SEC-14, SEC-20 correlation hardening tests."""

    def test_eku_ca_exclusion_and_sec20_safe_closure_negative_guards(
        self, tmp_path: Path
    ) -> None:
        cbom = tmp_path / "sec20.cbom.json"
        cbom.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.7",
                    "version": 1,
                    "components": [
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "alg-rsa",
                            "name": "RSA-2048",
                            "cryptoProperties": {
                                "assetType": "algorithm",
                                "algorithmProperties": {"primitive": "signature"},
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "proto-shared",
                            "name": "tls-service",
                            "cryptoProperties": {
                                "assetType": "protocol",
                                "protocolProperties": {
                                    "type": "tls",
                                    "cryptoRefArray": [
                                        "cert-client",
                                        "cert-server",
                                        "key-server-only",
                                    ],
                                },
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "cert-ca",
                            "name": "RSA Root CA",
                            "properties": [{"name": "is_ca", "value": "true"}],
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {
                                    "subjectName": "CN=Corp Root CA",
                                    "subjectPublicKeyRef": "key-ca-only",
                                    "signatureAlgorithmRef": "alg-rsa",
                                },
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "key-ca-only",
                            "name": "RSA-2048 CA key",
                            "cryptoProperties": {
                                "assetType": "related-crypto-material",
                                "relatedCryptoMaterialProperties": {
                                    "type": "public-key",
                                    "algorithmRef": "alg-rsa",
                                },
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "cert-ca-ku",
                            "name": "RSA CRL Signer",
                            "properties": [
                                {"name": "key_usage", "value": "keyCertSign, cRLSign"}
                            ],
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {
                                    "subjectName": "CN=CRL Signer",
                                    "signatureAlgorithmRef": "alg-rsa",
                                },
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "cert-client",
                            "name": "RSA mTLS Client",
                            "properties": [{"name": "eku", "value": "clientAuth"}],
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {
                                    "subjectName": "CN=mtls-client.corp",
                                    "subjectPublicKeyRef": "key-shared-dual",
                                    "signatureAlgorithmRef": "alg-rsa",
                                },
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "key-client-only",
                            "name": "RSA-2048 client private key",
                            "cryptoProperties": {
                                "assetType": "related-crypto-material",
                                "relatedCryptoMaterialProperties": {
                                    "type": "private-key",
                                    "algorithmRef": "alg-rsa",
                                },
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "cert-server",
                            "name": "RSA Server Cert",
                            "properties": [{"name": "eku", "value": "serverAuth"}],
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {
                                    "subjectName": "CN=srv.corp.internal",
                                    "subjectPublicKeyRef": "key-shared-dual",
                                    "signatureAlgorithmRef": "alg-rsa",
                                },
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "cert-no-eku",
                            "name": "RSA Legacy No-EKU Cert",
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {
                                    "subjectName": "CN=legacy-noeku.corp",
                                    "signatureAlgorithmRef": "alg-rsa",
                                },
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "key-shared-dual",
                            "name": "RSA-2048 shared key",
                            "cryptoProperties": {
                                "assetType": "related-crypto-material",
                                "relatedCryptoMaterialProperties": {
                                    "type": "public-key",
                                    "algorithmRef": "alg-rsa",
                                },
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "key-server-only",
                            "name": "RSA-2048 server key",
                            "cryptoProperties": {
                                "assetType": "related-crypto-material",
                                "relatedCryptoMaterialProperties": {
                                    "type": "private-key",
                                    "algorithmRef": "alg-rsa",
                                },
                            },
                        },
                    ],
                    "dependencies": [
                        {"ref": "cert-client", "dependsOn": ["key-client-only"]},
                        {"ref": "cert-server", "dependsOn": ["key-server-only"]},
                    ],
                }
            ),
            encoding="utf-8",
        )

        con = connect(":memory:")
        try:
            _ingest_records(
                con,
                [
                    _make_wire_record(
                        "s-sec20",
                        "tls://other.corp:443",
                        host="other.corp",
                        cert_sha="sha256:" + "11" * 32,
                        spki_sha="sha256:" + "22" * 32,
                    )
                ],
            )
            ingest_cbom_file(con, cbom, import_id="imp-sec20")
            res = correlate_scan(con, "s-sec20", min_dormant_scans=1)

            rows = {
                r[0]: (r[1], r[2])
                for r in con.execute(
                    "SELECT cbom_bom_ref, status, match_reason FROM correlations "
                    "WHERE scan_id='s-sec20' AND cbom_bom_ref IS NOT NULL"
                ).fetchall()
            }
            # Every emitted match_reason MUST belong to crypto_norm.ALLOWED_MATCH_REASONS.
            all_reasons = [
                r[0]
                for r in con.execute(
                    "SELECT match_reason FROM correlations WHERE scan_id='s-sec20'"
                ).fetchall()
            ]
            assert all(r in ALLOWED_MATCH_REASONS for r in all_reasons)

            # Excluded CA certs, CA-only keyUsage, clientAuth cert, and exclusively referenced keys.
            assert rows["cert-ca"] == ("excluded_non_server", "excluded_ca_cert")
            assert rows["key-ca-only"] == ("excluded_non_server", "excluded_ca_cert")
            assert rows["cert-ca-ku"] == ("excluded_non_server", "excluded_ca_cert")
            assert rows["cert-client"] == ("excluded_non_server", "excluded_non_server_eku")
            assert rows["key-client-only"] == ("excluded_non_server", "excluded_non_server_eku")

            # SEC-20 negative guards: shared protocol node & dual-referenced key stay eligible!
            assert rows["cert-server"] == (
                "dormant_disk_crypto",
                "vulnerable_asset_not_observed_on_wire",
            )
            assert rows["cert-no-eku"] == (
                "dormant_disk_crypto",
                "vulnerable_asset_not_observed_on_wire",
            )
            assert rows["key-shared-dual"] == (
                "dormant_disk_crypto",
                "vulnerable_asset_not_observed_on_wire",
            )
            assert rows["key-server-only"] == (
                "dormant_disk_crypto",
                "vulnerable_asset_not_observed_on_wire",
            )
            assert res["excluded_non_server"] == 5
            assert res["dormant_disk_crypto"] == 4
        finally:
            con.close()

    def test_multi_scan_dormancy_without_prior_correlate_and_min_scans_override(
        self, tmp_path: Path
    ) -> None:
        sha_present_scan1 = "33" * 32
        sha_always_absent = "44" * 32
        cbom = tmp_path / "dorm.cbom.json"
        cbom.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.7",
                    "version": 1,
                    "components": [
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "cert-seen-scan1",
                            "name": "RSA-2048 seen-scan1",
                            "hashes": [{"alg": "SHA-256", "content": sha_present_scan1}],
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {"subjectName": "CN=flapping.corp"},
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "cert-truly-dormant",
                            "name": "RSA-2048 dormant",
                            "hashes": [{"alg": "SHA-256", "content": sha_always_absent}],
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {"subjectName": "CN=dead.corp"},
                            },
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )

        con = connect(":memory:")
        try:
            # Scan 1 observes cert-seen-scan1 (note: we DO NOT run correlate_scan on scan1!).
            _ingest_records(
                con,
                [
                    _make_wire_record(
                        "scan-1",
                        "tls://flapping.corp:443",
                        host="flapping.corp",
                        scanned_at="2026-04-01T00:00:00Z",
                        cert_sha=f"sha256:{sha_present_scan1}",
                    )
                ],
                "s1.jsonl",
            )
            ingest_cbom_file(con, cbom, import_id="imp-dorm")

            # On scan-1 alone (default min_dormant_scans=2): absent cert -> unverified_single_scan.
            c1 = correlate_scan(con, "scan-1")
            assert c1["matched_tier1"] == 1
            assert c1["dormant_disk_crypto"] == 0
            assert c1["unverified_single_scan"] == 1

            # Explicit min_dormant_scans=1 override flags dormant_disk_crypto on 1 scan.
            c1_ov = correlate_scan(con, "scan-1", min_dormant_scans=1)
            assert c1_ov["dormant_disk_crypto"] == 1
            assert c1_ov["unverified_single_scan"] == 0

            # Clear correlations table completely to prove scan-2 evaluates scan-1 raw wire rows!
            con.execute("DELETE FROM correlations")
            _ingest_records(
                con,
                [
                    _make_wire_record(
                        "scan-2",
                        "quic://other.corp:443",
                        host="other.corp",
                        protocol="quic",
                        scanned_at="2026-04-02T00:00:00Z",
                        cert_sha="sha256:" + "55" * 32,
                    )
                ],
                "s2.jsonl",
            )
            c2 = correlate_scan(con, "scan-2")
            assert c2["dormant_disk_crypto"] == 1
            assert c2["unverified_single_scan"] == 1
            statuses = {
                r[0]: (r[1], r[2])
                for r in con.execute(
                    "SELECT cbom_bom_ref, status, match_reason FROM correlations "
                    "WHERE scan_id='scan-2' AND cbom_bom_ref IS NOT NULL"
                ).fetchall()
            }
            assert statuses["cert-seen-scan1"] == (
                "unverified_single_scan",
                "unverified_single_scan",
            )
            assert statuses["cert-truly-dormant"] == (
                "dormant_disk_crypto",
                "vulnerable_asset_not_observed_on_wire",
            )

            for bad_min in (0, -1, True):
                with pytest.raises(ValueError, match="min_dormant_scans"):
                    correlate_scan(con, "scan-2", min_dormant_scans=bad_min)
        finally:
            con.close()

    def test_excludes_email_and_uri_sans_and_correlates_quic_starttls_in_tls_domain(
        self, tmp_path: Path
    ) -> None:
        cbom = tmp_path / "san_proto.cbom.json"
        cbom.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.7",
                    "version": 1,
                    "components": [
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "cert-email",
                            "name": "admin@secret.corp",
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {"subjectName": "CN=admin@secret.corp"},
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "cert-uri",
                            "name": "https://spiffe.corp/workload",
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {
                                    "subjectName": "https://spiffe.corp/workload"
                                },
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "cert-quic-real",
                            "name": "edge.quic.corp",
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {"subjectName": "CN=edge.quic.corp"},
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "cert-smtp-real",
                            "name": "mail.smtp.corp",
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {"subjectName": "CN=mail.smtp.corp"},
                            },
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        con = connect(":memory:")
        try:
            _ingest_records(
                con,
                [
                    _make_wire_record(
                        "s-san",
                        "tls://san-test.corp:443",
                        host="san-test.corp",
                        sans=[
                            "san-test.corp",
                            "admin@secret.corp",
                            "https://spiffe.corp/workload",
                        ],
                        cert_sha="sha256:" + "61" * 32,
                    ),
                    _make_wire_record(
                        "s-san",
                        "quic://edge.quic.corp:443",
                        host="edge.quic.corp",
                        protocol="quic",
                        cert_sha="sha256:" + "62" * 32,
                    ),
                    _make_wire_record(
                        "s-san",
                        "smtp://mail.smtp.corp:587",
                        host="mail.smtp.corp",
                        port=587,
                        protocol="smtp",
                        cert_sha="sha256:" + "63" * 32,
                    ),
                ],
            )
            ingest_cbom_file(con, cbom, import_id="imp-san")
            corr = correlate_scan(con, "s-san")
            assert corr["matched_tier2"] == 2
            by_ep = dict(
                con.execute(
                    "SELECT endpoint_key, status FROM correlations "
                    "WHERE scan_id='s-san' AND endpoint_key IS NOT NULL"
                ).fetchall()
            )
            assert by_ep["tls://san-test.corp:443"] == "shadow_wire_crypto"
            assert by_ep["quic://edge.quic.corp:443"] == "matched"
            assert by_ep["smtp://mail.smtp.corp:587"] == "matched"
        finally:
            con.close()


# ---------------------------------------------------------------------------
# 4. CT-Log Zero-Leak Redaction, SEC-17 SSH Parity, SEC-18 PEN OIDs, CDX 1.6/1.7
# ---------------------------------------------------------------------------


class TestCtLogZeroLeakAndRedactedCorrelation:
    """SEC-01, SEC-03, SEC-11, SEC-17, SEC-18 across export, diff, and report."""

    def test_ct_log_zero_leak_across_export_16_17_diff_and_reports(self, tmp_path: Path) -> None:
        raw_md5 = "11" * 16
        raw_sha1 = "22" * 20
        raw_sha256 = "33" * 32
        raw_sha384 = "44" * 48
        raw_sha512 = "55" * 64
        wire_cert_hex = "66" * 32
        wire_spki_hex = "77" * 32
        wire_cert_hex_new = "88" * 32
        ssh_raw_bytes = bytes.fromhex("99" * 32)
        ssh_fp_raw = "SHA256:" + base64.b64encode(ssh_raw_bytes).decode("ascii").rstrip("=")
        ssh_ca_bytes = bytes.fromhex("aa" * 32)
        ssh_ca_fp_raw = "SHA256:" + base64.b64encode(ssh_ca_bytes).decode("ascii").rstrip("=")
        raw_serial = "deadbeefcafebabe"
        pen_oid = "1.3.6.1.4.1.99999.1.42"
        std_oid = "1.2.840.113549.1.1.1"
        raw_pem = "-----BEGIN PRIVATE KEY-----\nSUPERSECRETKEYMATERIAL\n-----END PRIVATE KEY-----"

        cbom_path = tmp_path / "ctlog.cbom.json"
        cbom_path.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.7",
                    "version": 1,
                    "components": [
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "ct-cert",
                            "name": "secret-ct-cert.corp.internal",
                            "hashes": [
                                {"alg": "MD5", "content": raw_md5},
                                {"alg": "SHA-1", "content": raw_sha1},
                                {"alg": "SHA-256", "content": raw_sha256},
                                {"alg": "SHA-384", "content": raw_sha384},
                                {"alg": "SHA-512", "content": raw_sha512},
                            ],
                            "properties": [
                                {"name": "oid", "value": pen_oid},
                                {"name": "pqcmap:cert_sha256", "value": f"sha256:{raw_sha256}"},
                                {"name": "pqcmap:serial_hex", "value": raw_serial},
                            ],
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "oid": pen_oid,
                                "certificateProperties": {
                                    "subjectName": "CN=secret-ct.corp.internal",
                                    "issuerName": "CN=SecretCorp Private CA",
                                    "serialNumber": raw_serial,
                                    "notValidBefore": "2026-05-01T00:30:00+02:00",
                                    "notValidAfter": "2027-01-01T01:00:00+02:00",
                                    "creationDate": "2026-05-01T00:30:00+02:00",
                                    "fingerprint": {"alg": "SHA-256", "content": raw_sha256},
                                    "certificateExtensions": [
                                        {
                                            "commonExtensionName": "extendedKeyUsage",
                                            "commonExtensionValue": f"serverAuth, {pen_oid}",
                                        },
                                        {
                                            "customExtensionName": pen_oid,
                                            "customExtensionValue": "secret-ext-data",
                                        },
                                    ],
                                },
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "ct-key",
                            "name": "secret-key-mat",
                            "cryptoProperties": {
                                "assetType": "related-crypto-material",
                                "oid": std_oid,
                                "relatedCryptoMaterialProperties": {
                                    "type": "private-key",
                                    "format": "PEM",
                                    "value": raw_pem,
                                    "creationDate": "2026-05-01T00:30:00+02:00",
                                    "fingerprint": {"alg": "SHA-256", "content": raw_sha256},
                                },
                            },
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )

        con = connect(":memory:")
        try:
            _ingest_records(
                con,
                [
                    _make_wire_record(
                        "s-base",
                        "tls://secret.corp.internal:443",
                        host="secret.corp.internal",
                        scanned_at="2026-04-01T00:00:00Z",
                        cert_sha=f"sha256:{wire_cert_hex}",
                        spki_sha=f"sha256:{wire_spki_hex}",
                        serial_hex=raw_serial,
                    ),
                    _make_wire_record(
                        "s-base",
                        "ssh://bastion.corp.internal:22",
                        host="bastion.corp.internal",
                        port=22,
                        protocol="ssh",
                        scanned_at="2026-04-01T00:00:00Z",
                        ssh_fp=ssh_fp_raw,
                        ssh_ca_fp=ssh_ca_fp_raw,
                    ),
                ],
                "base.jsonl",
            )
            _ingest_records(
                con,
                [
                    _make_wire_record(
                        "s-new",
                        "tls://secret.corp.internal:443",
                        host="secret.corp.internal",
                        scanned_at="2026-04-02T00:00:00Z",
                        cert_sha=f"sha256:{wire_cert_hex_new}",
                        spki_sha=f"sha256:{wire_spki_hex}",
                        serial_hex=raw_serial,
                    ),
                    _make_wire_record(
                        "s-new",
                        "ssh://bastion.corp.internal:22",
                        host="bastion.corp.internal",
                        port=22,
                        protocol="ssh",
                        scanned_at="2026-04-02T00:00:00Z",
                        ssh_fp=ssh_fp_raw,
                        ssh_ca_fp=ssh_ca_fp_raw,
                    ),
                ],
                "new.jsonl",
            )
            ingest_cbom_file(con, cbom_path, import_id="imp-ct")
            correlate_scan(con, "s-new")
            assess_risks(con, "s-new")

            red = Redactor("wave1b-ctlog-key")
            doc17 = export_cyclonedx(con, "s-new", spec_version="1.7", redactor=red)
            validate_cyclonedx(doc17, "1.7")
            doc16 = export_cyclonedx(con, "s-new", spec_version="1.6", redactor=red)
            validate_cyclonedx(doc16, "1.6")
            diff_red = diff_scans(con, "s-base", "s-new", redactor=red)
            rep = build_report_payload(con, "s-new", base_scan_id="s-base", redactor=red)
            md = render_markdown(rep)
            html = render_html(rep)

            blobs = [
                json.dumps(doc17),
                json.dumps(doc16),
                json.dumps(diff_red),
                json.dumps(rep),
                md,
                html,
            ]
            forbidden = [
                raw_md5,
                raw_sha1,
                raw_sha256,
                raw_sha384,
                raw_sha512,
                wire_cert_hex,
                wire_spki_hex,
                wire_cert_hex_new,
                ssh_fp_raw,
                ssh_ca_fp_raw,
                raw_serial,
                pen_oid,
                "99999",
                "secret.corp.internal",
                "bastion.corp.internal",
                "SecretCorp",
                "SUPERSECRETKEYMATERIAL",
                "secret-ext-data",
                "2026-05-01T00:30:00+02:00",
                "2027-01-01T01:00:00+02:00",
                "10.20.30.40",
            ]
            for idx, blob in enumerate(blobs):
                for secret in forbidden:
                    assert secret not in blob, f"leak {secret!r} found in output[{idx}]"

            # Verify UTC month rollover, RFC 5612 PEN OID mapping, std OID preserved, PEM omitted.
            assert doc17["metadata"]["timestamp"].endswith("-01T00:00:00Z")
            assert "1.3.6.1.4.1.32473." in json.dumps(doc17)
            assert std_oid in json.dumps(doc17)
            for comp in doc17["components"]:
                cp = comp.get("cryptoProperties") or {}
                if cp.get("assetType") == "certificate":
                    cprops = cp.get("certificateProperties") or {}
                    if "notValidBefore" in cprops:
                        assert cprops["notValidBefore"] == "2026-04-01T00:00:00Z"
                    if "notValidAfter" in cprops and "2026-12" in cprops["notValidAfter"]:
                        assert cprops["notValidAfter"] == "2026-12-01T00:00:00Z"
                if cp.get("assetType") == "related-crypto-material":
                    mprops = cp.get("relatedCryptoMaterialProperties") or {}
                    assert "value" not in mprops
        finally:
            con.close()

    def test_sec17_redacted_ssh_tier1_correlation_wire_b64_matches_cbom_hex(
        self, tmp_path: Path
    ) -> None:
        key = "sec17-parity-key"
        red = Redactor(key)
        raw_fp_bytes = bytes.fromhex("c0ffee" * 10 + "abcd")
        raw_hex = raw_fp_bytes.hex()
        raw_b64_fp = "SHA256:" + base64.b64encode(raw_fp_bytes).decode("ascii").rstrip("=")

        # Export a redacted CBOM from a raw CBOM containing the SSH host public key <64hex>.
        cbom_raw = tmp_path / "ssh_raw.cbom.json"
        cbom_raw.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.7",
                    "version": 1,
                    "components": [
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "ssh-host-key",
                            "name": "ssh-ed25519",
                            "hashes": [{"alg": "SHA-256", "content": raw_hex}],
                            "cryptoProperties": {
                                "assetType": "related-crypto-material",
                                "relatedCryptoMaterialProperties": {
                                    "type": "public-key",
                                    "format": "SSH",
                                },
                            },
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        con_exp = connect(":memory:")
        try:
            _ingest_records(
                con_exp,
                [
                    _make_wire_record(
                        "s-exp",
                        "ssh://bastion.corp:22",
                        host="bastion.corp",
                        port=22,
                        protocol="ssh",
                        ssh_fp=raw_b64_fp,
                    )
                ],
            )
            ingest_cbom_file(con_exp, cbom_raw, import_id="imp-ssh-raw")
            doc_red = export_cyclonedx(con_exp, "s-exp", spec_version="1.7", redactor=red)
            validate_cyclonedx(doc_red, "1.7")
        finally:
            con_exp.close()

        # Re-ingest ONLY the redacted CBOM + a Go-style redacted SSH wire record with same key.
        red_cbom_path = tmp_path / "ssh_redacted.cbom.json"
        red_cbom_path.write_text(json.dumps(doc_red), encoding="utf-8")
        red_wire = _make_wire_record(
            "s-red-ssh",
            red.endpoint("ssh://bastion.corp:22"),
            host=red.host("bastion.corp"),
            resolved_ip=red.ip("10.20.30.40"),
            port=22,
            protocol="ssh",
            redacted=True,
            ssh_fp=red.ssh_fingerprint(raw_b64_fp),
        )
        con_corr = connect(":memory:")
        try:
            _ingest_records(con_corr, [red_wire])
            ingest_cbom_file(con_corr, red_cbom_path, import_id="imp-ssh-red")
            corr = correlate_scan(con_corr, "s-red-ssh")
            assert corr["matched_tier1"] == 1
            assert corr["shadow_wire_crypto"] == 0
            row = con_corr.execute(
                "SELECT match_tier, match_reason, status FROM correlations "
                "WHERE scan_id='s-red-ssh' AND endpoint_key IS NOT NULL"
            ).fetchone()
            assert row == ("tier1", "exact_ssh_host_key", "matched")
        finally:
            con_corr.close()

    def test_scans_redacted_avoids_double_mapping_rfc2544_and_rfc3849_ips(self) -> None:
        red = Redactor("idempotent-ip-key")
        already_v4 = "198.18.42.99"
        already_v6 = "2001:db8:abcd::42"
        untrusted_v4 = "10.9.8.7"
        con = connect(":memory:")
        try:
            _ingest_records(
                con,
                [
                    _make_wire_record(
                        "s-prered",
                        f"tls://{already_v4}:443",
                        host=already_v4,
                        resolved_ip=already_v4,
                        redacted=True,
                    ),
                    _make_wire_record(
                        "s-prered",
                        f"tls://[{already_v6}]:443",
                        host=already_v6,
                        resolved_ip=already_v6,
                        redacted=True,
                    ),
                    _make_wire_record(
                        "s-prered",
                        f"tls://{untrusted_v4}:443",
                        host=untrusted_v4,
                        resolved_ip=untrusted_v4,
                        redacted=True,
                    ),
                ],
            )
            correlate_scan(con, "s-prered")
            assess_risks(con, "s-prered")
            doc = export_cyclonedx(con, "s-prered", spec_version="1.7", redactor=red)
            validate_cyclonedx(doc, "1.7")
            blob = json.dumps(doc)
            assert already_v4 in blob
            assert already_v6 in blob
            assert untrusted_v4 not in blob

            rep = build_report_payload(con, "s-prered", redactor=red)
            ep_keys = {e["endpoint_key"] for e in rep["endpoints"]}
            assert f"tls://{already_v4}:443" in ep_keys
            assert f"tls://[{already_v6}]:443" in ep_keys
            assert all(untrusted_v4 not in k for k in ep_keys)
        finally:
            con.close()

    def test_diff_scans_redacted_raw_ip_parity_with_export_and_report(self) -> None:
        assert read_der_tlv(_der_oid("2.5.4.3"), 0, len(_der_oid("2.5.4.3"))) == (6, False, 6, 2, 5)
        assert is_valid_der_oid(_der_oid("2.5.4.3")[2:]) is True

        red = Redactor("wave2c-diff-parity-key")
        doc_ep = "tls://198.18.91.235:443"
        doc_v6_ep = "tls://[2001:db8:abcd::42]:443"
        con = connect(":memory:")
        try:
            _ingest_records(
                con,
                [
                    _make_wire_record(
                        "s-go-red-1",
                        doc_ep,
                        host="198.18.91.235",
                        resolved_ip="198.18.91.235",
                        redacted=True,
                        kex_grade="HYBRID_NIST",
                        pqc_readiness="PARTIAL_KEX_ONLY",
                    ),
                    _make_wire_record(
                        "s-go-red-1",
                        doc_v6_ep,
                        host="2001:db8:abcd::42",
                        resolved_ip="2001:db8:abcd::42",
                        redacted=True,
                    ),
                ],
            )
            _ingest_records(
                con,
                [
                    _make_wire_record(
                        "s-go-red-2",
                        doc_ep,
                        host="198.18.91.235",
                        resolved_ip="198.18.91.235",
                        redacted=True,
                        kex_grade="CLASSICAL_STRONG",
                        pqc_readiness="NONE",
                    ),
                ],
            )
            correlate_scan(con, "s-go-red-2")
            assess_risks(con, "s-go-red-2")

            diff_res = diff_scans(con, "s-go-red-1", "s-go-red-2", redactor=red)
            exp_doc = export_cyclonedx(con, "s-go-red-2", spec_version="1.7", redactor=red)
            rep_doc = build_report_payload(
                con, "s-go-red-2", base_scan_id="s-go-red-1", redactor=red
            )
            exp_eps = {
                p["value"]
                for c in exp_doc["components"]
                for p in (c.get("properties") or [])
                if p.get("name") == "pqcmap:endpoint_key"
            }
            assert diff_res["kex_regressions"][0]["endpoint_key"] == doc_ep
            assert diff_res["removed_endpoints"] == [doc_v6_ep]
            assert exp_eps == {doc_ep}
            assert {e["endpoint_key"] for e in rep_doc["endpoints"]} == {doc_ep}
            assert rep_doc["diff"]["kex_regressions"][0]["endpoint_key"] == doc_ep

            # Unredacted scans (scans.redacted = FALSE) MUST still remap RFC 2544/3849 IPs cleanly.
            _ingest_records(
                con,
                [
                    _make_wire_record(
                        "s-unred-1",
                        doc_ep,
                        host="198.18.91.235",
                        resolved_ip="198.18.91.235",
                        redacted=False,
                        kex_grade="HYBRID_NIST",
                        pqc_readiness="PARTIAL_KEX_ONLY",
                    )
                ],
            )
            _ingest_records(
                con,
                [
                    _make_wire_record(
                        "s-unred-2",
                        doc_ep,
                        host="198.18.91.235",
                        resolved_ip="198.18.91.235",
                        redacted=False,
                        kex_grade="CLASSICAL_STRONG",
                        pqc_readiness="NONE",
                    )
                ],
            )
            remapped_ep = red.endpoint(doc_ep)
            assert remapped_ep != doc_ep
            unred_diff = diff_scans(con, "s-unred-1", "s-unred-2", redactor=red)
            assert unred_diff["kex_regressions"][0]["endpoint_key"] == remapped_ep
        finally:
            con.close()

    def test_cross_transport_cyclonedx_16_and_17_schema_validity(self) -> None:
        con = connect(":memory:")
        try:
            recs = [
                _make_wire_record(
                    "s-xport",
                    f"{p}://svc-{p}.corp:443",
                    host=f"svc-{p}.corp",
                    protocol=p,
                )
                for p in ("tls", "quic", "smtp", "imap", "ldap", "postgres")
            ]
            _ingest_records(con, recs)
            doc17 = export_cyclonedx(con, "s-xport", spec_version="1.7")
            validate_cyclonedx(doc17, "1.7")
            doc16 = export_cyclonedx(con, "s-xport", spec_version="1.6")
            validate_cyclonedx(doc16, "1.6")

            def proto_map(doc: dict) -> dict[str, tuple[str, str]]:
                out: dict[str, tuple[str, str]] = {}
                for c in doc["components"]:
                    cp = c.get("cryptoProperties") or {}
                    if cp.get("assetType") != "protocol":
                        continue
                    props = {p["name"]: p["value"] for p in (c.get("properties") or [])}
                    ep = props["pqcmap:endpoint_key"]
                    out[ep] = (cp["protocolProperties"]["type"], props["pqcmap:protocol"])
                return out

            m17 = proto_map(doc17)
            m16 = proto_map(doc16)
            assert m17["quic://svc-quic.corp:443"] == ("quic", "quic")
            assert m16["quic://svc-quic.corp:443"] == ("other", "quic")
            for p in ("tls", "smtp", "imap", "ldap", "postgres"):
                assert m17[f"{p}://svc-{p}.corp:443"] == ("tls", p)
                assert m16[f"{p}://svc-{p}.corp:443"] == ("tls", p)
        finally:
            con.close()


# ---------------------------------------------------------------------------
# 5. CLI Redact Flags, Report Match-Reason Gating & HTML Dashboard CSP
# ---------------------------------------------------------------------------


class TestReportCliAndDashboardCsp:
    """SEC-02, SEC-13, SEC-14: CLI fail-closed key flags, report redaction, and HTML CSP."""

    def test_cli_diff_export_report_redact_and_key_file_fail_closed(self, tmp_path: Path) -> None:
        db = tmp_path / "cli.duckdb"
        w1 = tmp_path / "w1.jsonl"
        w2 = tmp_path / "w2.jsonl"
        w1.write_text(
            json.dumps(
                _make_wire_record(
                    "s-1",
                    "tls://alpha.secret.corp:443",
                    host="alpha.secret.corp",
                    scanned_at="2026-04-01T00:00:00Z",
                    cert_sha="sha256:" + "aa" * 32,
                )
            )
            + "\n",
            encoding="utf-8",
        )
        w2.write_text(
            json.dumps(
                _make_wire_record(
                    "s-2",
                    "tls://alpha.secret.corp:443",
                    host="alpha.secret.corp",
                    scanned_at="2026-04-02T00:00:00Z",
                    cert_sha="sha256:" + "bb" * 32,
                    chain_diagnostics=["expired"],
                )
            )
            + "\n",
            encoding="utf-8",
        )
        assert cli_main(["--db", str(db), "ingest-wire", str(w1)]) == 0
        assert cli_main(["--db", str(db), "ingest-wire", str(w2)]) == 0
        assert cli_main(["--db", str(db), "correlate", "--scan-id", "s-2"]) == 0

        key_file = tmp_path / "hmac.key"
        key_file.write_text("file-hmac-key-2026\n", encoding="utf-8")

        # Key flags without --redact MUST fail closed (exit 1) across diff, export, and report.
        assert (
            cli_main(
                ["--db", str(db), "diff", "--base", "s-1", "--new", "s-2", "--redact-key", "k"]
            )
            == 1
        )
        assert (
            cli_main(
                [
                    "--db",
                    str(db),
                    "diff",
                    "--base",
                    "s-1",
                    "--new",
                    "s-2",
                    "--redact-key-file",
                    str(key_file),
                ]
            )
            == 1
        )
        assert cli_main(["--db", str(db), "export", "--redact-key-file", str(key_file)]) == 1
        assert cli_main(["--db", str(db), "report", "--redact-key-file", str(key_file)]) == 1
        # Both --redact-key and --redact-key-file together MUST fail closed.
        assert cli_main(
            [
                "--db",
                str(db),
                "export",
                "--redact",
                "--redact-key",
                "k",
                "--redact-key-file",
                str(key_file),
            ]
        ) == 1

        # Valid --redact --redact-key-file on diff, export, report produces zero-leak outputs.
        diff_out = tmp_path / "diff.json"
        exp_out = tmp_path / "exp.json"
        rep_out = tmp_path / "rep.html"
        assert (
            cli_main(
                [
                    "--db",
                    str(db),
                    "diff",
                    "--base",
                    "s-1",
                    "--new",
                    "s-2",
                    "--redact",
                    "--redact-key-file",
                    str(key_file),
                    "-o",
                    str(diff_out),
                ]
            )
            == 0
        )
        assert (
            cli_main(
                [
                    "--db",
                    str(db),
                    "export",
                    "--scan-id",
                    "s-2",
                    "--redact",
                    "--redact-key-file",
                    str(key_file),
                    "-o",
                    str(exp_out),
                ]
            )
            == 0
        )
        assert (
            cli_main(
                [
                    "--db",
                    str(db),
                    "report",
                    "--scan-id",
                    "s-2",
                    "--base-scan-id",
                    "s-1",
                    "--format",
                    "html",
                    "--redact",
                    "--redact-key-file",
                    str(key_file),
                    "-o",
                    str(rep_out),
                ]
            )
            == 0
        )
        for out_file in (diff_out, exp_out, rep_out):
            text = out_file.read_text(encoding="utf-8")
            assert "alpha.secret.corp" not in text
            assert ("aa" * 32) not in text
            assert ("bb" * 32) not in text

    def test_report_gates_arbitrary_match_reason_and_verifies_html_csp_hashes(
        self, tmp_path: Path
    ) -> None:
        cbom = tmp_path / "rep.cbom.json"
        cbom.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.7",
                    "version": 1,
                    "components": [
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "unv-cert",
                            "name": "RSA-2048 unverified",
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {"subjectName": "CN=unv.corp"},
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "ca-cert",
                            "name": "RSA-2048 Root CA",
                            "properties": [{"name": "is_ca", "value": "true"}],
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {"subjectName": "CN=Root CA"},
                            },
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        con = connect(":memory:")
        try:
            _ingest_records(
                con,
                [
                    _make_wire_record(
                        "s-rep",
                        "quic://diag.corp:443",
                        host="diag.corp",
                        protocol="quic",
                        chain_verified=False,
                        chain_diagnostics=["expired", "untrusted_root"],
                        quic_extras={"quic_initial_datagrams": 2, "quic_initial_bytes": 2400},
                    )
                ],
            )
            ingest_cbom_file(con, cbom, import_id="imp-rep")
            correlate_scan(con, "s-rep")
            assess_risks(con, "s-rep")

            # Inject an arbitrary non-allowlisted match_reason directly into DuckDB to test SEC-14.
            rogue_reason = "LEAK_ARBITRARY_REASON_secret.corp.internal"
            con.execute(
                "UPDATE correlations SET match_reason=? "
                "WHERE scan_id='s-rep' AND status='shadow_wire_crypto'",
                [rogue_reason],
            )

            red = Redactor("rep-sec14-key")
            payload = build_report_payload(con, "s-rep", redactor=red)
            md = render_markdown(payload)
            html = render_html(payload)

            assert payload["summary"]["unverified_single_scan"] == 1
            assert payload["summary"]["excluded_non_server"] == 1
            assert payload["endpoints"][0]["chain_diagnostics"] == ["expired", "untrusted_root"]
            assert payload["endpoints"][0]["quic_info"] == {
                "quic_initial_bytes": 2400,
                "quic_initial_datagrams": 2,
            }
            for diag in payload["endpoints"][0]["chain_diagnostics"]:
                assert diag in ALLOWED_CHAIN_DIAGNOSTICS

            # Arbitrary match_reason MUST be redacted across JSON, Markdown, and HTML.
            for out in (json.dumps(payload), md, html):
                assert rogue_reason not in out
                assert "LEAK_ARBITRARY_REASON" not in out

            # Verify Markdown renders chain diagnostics & unverified/excluded counts.
            assert "unverified_single_scan=1" in md
            assert "excluded_non_server=1" in md
            assert "expired" in md

            # Verify HTML CSP has zero unsafe-inline AND byte-exact style + script SHA-256 digests!
            assert "unsafe-inline" not in html
            style_csp = re.search(r"style-src 'sha256-([^']+)'", html)
            script_csp = re.search(r"script-src 'sha256-([^']+)'", html)
            assert style_csp is not None
            assert script_csp is not None
            style_m = re.search(r"<style>(.*?)</style>", html, re.DOTALL)
            script_m = re.search(r'<script id="pqcmap-exec">(.*?)</script>', html, re.DOTALL)
            assert style_m is not None
            assert script_m is not None
            exp_style = base64.b64encode(
                hashlib.sha256(style_m.group(1).encode("utf-8")).digest()
            ).decode("ascii")
            exp_script = base64.b64encode(
                hashlib.sha256(script_m.group(1).encode("utf-8")).digest()
            ).decode("ascii")
            assert style_csp.group(1) == exp_style
            assert script_csp.group(1) == exp_script
            assert ".b-unverified_single_scan" in html
            assert '[data-theme="light"] .b-unverified_single_scan' in html
        finally:
            con.close()


# ---------------------------------------------------------------------------
# TestRound1RemediationGates: B-01, B-04(1), B-05, B-08 adversarial gates
# ---------------------------------------------------------------------------


class TestRound1RemediationGates:
    """Permanent fail-closed regression gates for Round 1 Python analyzer findings."""

    def test_b01_mixed_redaction_ingest_fails_closed(self) -> None:
        """ingest_wire_stream must fail closed on mixed redacted/unredacted NDJSON batches."""
        con = connect(":memory:")
        try:
            records = [
                _make_wire_record(
                    "s-mix",
                    "tls://mix-1.corp:443",
                    host="mix-1.corp",
                    protocol="tls",
                    redacted=True,
                ),
                _make_wire_record(
                    "s-mix",
                    "tls://mix-2.corp:443",
                    host="mix-2.corp",
                    protocol="tls",
                    redacted=False,
                ),
            ]
            with pytest.raises(ValueError, match=r"mixed redacted and unredacted"):
                _ingest_records(con, records, "mixed.jsonl")

            assert con.execute("SELECT COUNT(*) FROM scans").fetchone() == (0,)
            assert con.execute("SELECT COUNT(*) FROM wire_observations").fetchone() == (0,)
        finally:
            con.close()

    def test_b01_mixed_redaction_diff_and_cli_gate_fail_closed(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """diff_scans and CLI diff/gate must fail closed when comparing redacted vs unredacted."""
        db_path = tmp_path / "gate_mixed.duckdb"
        con = connect(db_path)
        try:
            _ingest_records(
                con,
                [
                    _make_wire_record(
                        "s-red-base",
                        "tls://host-0123456789abcd.redacted.local:443",
                        host="host-0123456789abcd.redacted.local",
                        resolved_ip="198.18.1.2",
                        redacted=True,
                        kex_grade="HYBRID_NIST",
                        pqc_readiness="PARTIAL_KEX_ONLY",
                    )
                ],
                "red_base.jsonl",
            )
            _ingest_records(
                con,
                [
                    _make_wire_record(
                        "s-plain-new",
                        "tls://api.corp.internal:443",
                        host="api.corp.internal",
                        resolved_ip="10.20.30.40",
                        redacted=False,
                        kex_grade="CLASSICAL_STRONG",
                        pqc_readiness="NONE",
                    )
                ],
                "plain_new.jsonl",
            )

            with pytest.raises(
                ValueError, match=r"cannot diff redacted scan against unredacted scan"
            ):
                diff_scans(con, "s-red-base", "s-plain-new", redactor=None)

            with pytest.raises(
                ValueError, match=r"cannot diff redacted scan against unredacted scan"
            ):
                diff_scans(con, "s-red-base", "s-plain-new", redactor=Redactor("k"))

            with pytest.raises(
                ValueError, match=r"cannot diff redacted scan against unredacted scan"
            ):
                diff_scans(con, "s-plain-new", "s-red-base", redactor=None)
        finally:
            con.close()

        capsys.readouterr()
        assert (
            cli_main(
                [
                    "--db",
                    str(db_path),
                    "gate",
                    "--scan-id",
                    "s-plain-new",
                    "--base-scan-id",
                    "s-red-base",
                    "--fail-on",
                    "REGRESSION",
                ]
            )
            == 1
        )
        gate_err = capsys.readouterr().err
        assert "cannot diff redacted scan against unredacted scan" in gate_err
        assert "unrecognized arguments" not in gate_err

        assert (
            cli_main(
                [
                    "--db",
                    str(db_path),
                    "diff",
                    "--base",
                    "s-red-base",
                    "--new",
                    "s-plain-new",
                ]
            )
            == 1
        )
        diff_err = capsys.readouterr().err
        assert "cannot diff redacted scan against unredacted scan" in diff_err
        assert "unrecognized arguments" not in diff_err

    def test_b01_multi_scan_dormancy_redaction_isolation_and_ingested_at_tiebreak(
        self, tmp_path: Path
    ) -> None:
        """Multi-scan dormancy must isolate redacted scans and break ties by ingested_at."""
        cbom_path = tmp_path / "dormancy_b01.cbom.json"
        cbom_path.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.6",
                    "version": 1,
                    "components": [
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "unv-cert-a",
                            "name": "RSA-2048 unverified A",
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {"subjectName": "CN=unv-a.corp"},
                            },
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

        con = connect(":memory:")
        try:
            ingest_cbom_file(con, cbom_path, import_id="imp-b01")

            # Part A: redacted scan-1 + unredacted scan-2 must keep unmatched asset unverified.
            _ingest_records(
                con,
                [
                    _make_wire_record(
                        "s-red-1",
                        "tls://host-0123456789abcd.redacted.local:443",
                        host="host-0123456789abcd.redacted.local",
                        resolved_ip="198.18.1.2",
                        redacted=True,
                        scanned_at="2026-04-01T00:00:00Z",
                    )
                ],
                "red1.jsonl",
            )
            _ingest_records(
                con,
                [
                    _make_wire_record(
                        "s-plain-2",
                        "tls://plain2.corp:443",
                        host="plain2.corp",
                        redacted=False,
                        scanned_at="2026-04-02T00:00:00Z",
                    )
                ],
                "plain2.jsonl",
            )

            correlate_scan(con, "s-plain-2", min_dormant_scans=2)
            row_a = con.execute(
                "SELECT status FROM correlations "
                "WHERE scan_id = 's-plain-2' AND cbom_bom_ref = 'unv-cert-a'"
            ).fetchone()
            assert row_a == ("unverified_single_scan",)

            # Part B: equal scanned_at must order by TRY_CAST(ingested_at AS TIMESTAMPTZ)
            # before scan_id (remove earlier unredacted scan so only the tied pair exists).
            con.execute("DELETE FROM correlations WHERE scan_id = 's-plain-2'")
            con.execute("DELETE FROM cert_chain_entries WHERE scan_id = 's-plain-2'")
            con.execute("DELETE FROM wire_observations WHERE scan_id = 's-plain-2'")
            con.execute("DELETE FROM scans WHERE scan_id = 's-plain-2'")

            _ingest_records(
                con,
                [
                    _make_wire_record(
                        "s-z-older",
                        "tls://z.corp:443",
                        host="z.corp",
                        redacted=False,
                        scanned_at="2026-05-01T00:00:00Z",
                    )
                ],
                "z.jsonl",
            )
            _ingest_records(
                con,
                [
                    _make_wire_record(
                        "s-a-newer",
                        "tls://a.corp:443",
                        host="a.corp",
                        redacted=False,
                        scanned_at="2026-05-01T00:00:00Z",
                    )
                ],
                "a.jsonl",
            )
            con.execute(
                "UPDATE scans SET ingested_at = '2026-05-01T01:00:00+00:00' "
                "WHERE scan_id = 's-z-older'"
            )
            con.execute(
                "UPDATE scans SET ingested_at = '2026-05-01T02:00:00+00:00' "
                "WHERE scan_id = 's-a-newer'"
            )

            correlate_scan(con, "s-a-newer", min_dormant_scans=2)
            row_b = con.execute(
                "SELECT status FROM correlations "
                "WHERE scan_id = 's-a-newer' AND cbom_bom_ref = 'unv-cert-a'"
            ).fetchone()
            assert row_b == ("dormant_disk_crypto",)

            correlate_scan(con, "s-z-older", min_dormant_scans=2)
            row_c = con.execute(
                "SELECT status FROM correlations "
                "WHERE scan_id = 's-z-older' AND cbom_bom_ref = 'unv-cert-a'"
            ).fetchone()
            assert row_c == ("unverified_single_scan",)
        finally:
            con.close()

    def test_b04_leading_zero_32hex_serial_sentinel_roundtrip(self, tmp_path: Path) -> None:
        """Go-redacted 32-hex serials starting with '00' must survive ingest + export --redact."""
        red = Redactor("b04-leading-zero-key")
        red_serial: str | None = None
        for idx in range(1, 5000):
            cand = red.serial_hex(f"{idx:x}")
            if cand.startswith("00"):
                red_serial = cand
                break
        assert red_serial is not None
        assert len(red_serial) == 32
        assert red_serial.startswith("00")

        cbom_path = tmp_path / "b04_serial.cbom.json"
        cbom_path.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.7",
                    "version": 1,
                    "components": [
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "b04-cert",
                            "name": "RSA-2048 b04",
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {
                                    "subjectName": "CN=b04.corp",
                                    "serialNumber": red_serial,
                                },
                            },
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

        con = connect(":memory:")
        try:
            _ingest_records(
                con,
                [
                    _make_wire_record(
                        "s-b04-wire",
                        "tls://host-0123456789abcd.redacted.local:443",
                        host="host-0123456789abcd.redacted.local",
                        resolved_ip="198.18.1.2",
                        redacted=True,
                        serial_hex=red_serial,
                    )
                ],
                "b04_wire.jsonl",
            )
            stored = con.execute(
                "SELECT serial_hex FROM cert_chain_entries WHERE scan_id = 's-b04-wire'"
            ).fetchone()
            assert stored is not None
            assert len(stored[0]) < 32
            assert not stored[0].startswith("00")

            ingest_cbom_file(con, cbom_path, import_id="imp-b04")
            doc17 = export_cyclonedx(con, "s-b04-wire", spec_version="1.7", redactor=red)
            validate_cyclonedx(doc17, "1.7")

            wire_cert = next(
                c
                for c in doc17["components"]
                if isinstance(c.get("bom-ref"), str) and c["bom-ref"].startswith("cert:")
            )
            cbom_ref = f"cbom:{red.token('imp-b04')}:{red.token('b04-cert')}"
            cbom_cert = next(c for c in doc17["components"] if c.get("bom-ref") == cbom_ref)

            assert (
                wire_cert["cryptoProperties"]["certificateProperties"]["serialNumber"]
                == red_serial
            )
            assert (
                cbom_cert["cryptoProperties"]["certificateProperties"]["serialNumber"]
                == red_serial
            )
            wire_props = {p["name"]: p["value"] for p in wire_cert.get("properties", [])}
            assert wire_props["pqcmap:serial_hex"] == red_serial
        finally:
            con.close()

    def test_b05_self_issued_ca_trust_store_vs_self_signed_leaf(self, tmp_path: Path) -> None:
        """Self-issued trust-store CAs must be excluded while self-signed leaves stay dormant."""
        cbom_path = tmp_path / "cbomkit_theia_b05.cbom.json"
        cbom_path.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.6",
                    "version": 1,
                    "components": [
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "ca-sys",
                            "name": "RSA-2048 ISRG Root X1",
                            "evidence": {
                                "occurrences": [
                                    {"location": "/etc/ssl/certs/ca-certificates.crt"}
                                ]
                            },
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {
                                    "subjectName": (
                                        "CN=ISRG Root X1, "
                                        "O=Internet Security Research Group, C=US"
                                    ),
                                    "issuerName": (
                                        "CN=ISRG Root X1, "
                                        "O=Internet Security Research Group, C=US"
                                    ),
                                },
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "ca-bundle",
                            "name": "RSA-2048 Lab Trust Anchor",
                            "evidence": {"occurrences": [{"location": "lab-ca-bundle.pem"}]},
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {
                                    "subjectName": "CN=Lab Trust Anchor, O=Lab",
                                    "issuerName": "CN=Lab Trust Anchor, O=Lab",
                                },
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "ca-dn",
                            "name": "RSA-2048 Corp Issuing CA",
                            "evidence": {
                                "occurrences": [{"location": "/opt/custom/anchor.pem"}]
                            },
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {
                                    "subjectName": "CN=Corp Issuing CA, O=Corp",
                                    "issuerName": "CN=Corp Issuing CA, O=Corp",
                                },
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "leaf-dormant",
                            "name": "RSA-1024 dormant-legacy.internal.lab",
                            "evidence": {
                                "occurrences": [{"location": "dormant/legacy-rsa-1024.pem"}]
                            },
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {
                                    "subjectName": "CN=dormant-legacy.internal.lab",
                                    "issuerName": "CN=dormant-legacy.internal.lab",
                                },
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "leaf-nginx",
                            "name": "RSA-2048 localhost",
                            "evidence": {
                                "occurrences": [{"location": "/etc/nginx/ssl/server.crt"}]
                            },
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {
                                    "subjectName": "CN=localhost",
                                    "issuerName": "CN=localhost",
                                },
                            },
                        },
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "leaf-explicit-ca-false",
                            "name": "RSA-2048 explicit-leaf",
                            "evidence": {
                                "occurrences": [
                                    {"location": "/etc/ssl/certs/explicit-leaf.crt"}
                                ]
                            },
                            "properties": [{"name": "basic_constraints:ca", "value": "false"}],
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {
                                    "subjectName": "CN=explicit-leaf.internal",
                                    "issuerName": "CN=explicit-leaf.internal",
                                },
                            },
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )

        con = connect(":memory:")
        try:
            ingest_cbom_file(con, cbom_path, import_id="imp-b05")
            ca_map = dict(
                con.execute(
                    "SELECT bom_ref, is_ca FROM cbom_assets WHERE import_id = 'imp-b05'"
                ).fetchall()
            )
            assert ca_map == {
                "ca-sys": True,
                "ca-bundle": True,
                "ca-dn": True,
                "leaf-dormant": False,
                "leaf-nginx": False,
                "leaf-explicit-ca-false": False,
            }

            _ingest_records(
                con,
                [
                    _make_wire_record(
                        "s-b05",
                        "tls://live.corp:443",
                        host="live.corp",
                    )
                ],
                "b05.jsonl",
            )
            correlate_scan(con, "s-b05", min_dormant_scans=1)
            corr_map = {
                row[0]: (row[1], row[2])
                for row in con.execute(
                    "SELECT cbom_bom_ref, status, match_reason FROM correlations "
                    "WHERE scan_id = 's-b05' AND cbom_bom_ref IS NOT NULL"
                ).fetchall()
            }
            assert corr_map["ca-sys"] == ("excluded_non_server", "excluded_ca_cert")
            assert corr_map["ca-bundle"] == ("excluded_non_server", "excluded_ca_cert")
            assert corr_map["ca-dn"] == ("excluded_non_server", "excluded_ca_cert")
            assert corr_map["leaf-dormant"] == (
                "dormant_disk_crypto",
                "vulnerable_asset_not_observed_on_wire",
            )
            assert corr_map["leaf-nginx"] == (
                "dormant_disk_crypto",
                "vulnerable_asset_not_observed_on_wire",
            )
            assert corr_map["leaf-explicit-ca-false"] == (
                "dormant_disk_crypto",
                "vulnerable_asset_not_observed_on_wire",
            )
        finally:
            con.close()

    def test_b08_ipv4_oid_overmatch_and_non_enum_common_ext_cdx17(
        self, tmp_path: Path
    ) -> None:
        """IPv4 literals matching safe OID prefixes must redact, and non-enum exts must convert."""
        cbom_path = tmp_path / "b08_ext.cbom.json"
        cbom_path.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.7",
                    "version": 1,
                    "components": [
                        {
                            "type": "cryptographic-asset",
                            "bom-ref": "peer-cert",
                            "name": "RSA-2048 peer",
                            "properties": [
                                {"name": "peer_ip", "value": "2.5.10.20"},
                                {"name": "alt_ip", "value": "1.2.156.42"},
                                {"name": "oid", "value": "1.2.840.113549.1.1.11"},
                            ],
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {
                                    "subjectName": "CN=peer.corp",
                                    "issuerName": "CN=CA",
                                    "certificateExtensions": [
                                        {
                                            "commonExtensionName": "subjectAlternativeName",
                                            "commonExtensionValue": "2.5.10.20",
                                        },
                                        {
                                            "commonExtensionName": "subjectAlternativeName",
                                            "commonExtensionValue": "1.2.156.42",
                                        },
                                        {
                                            "customExtensionName": "vendor_peer",
                                            "customExtensionValue": "2.5.10.20",
                                        },
                                    ],
                                },
                            },
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

        legacy_raw = {
            "type": "cryptographic-asset",
            "bom-ref": "legacy-cert",
            "name": "RSA-2048 legacy",
            "cryptoProperties": {
                "assetType": "certificate",
                "certificateProperties": {
                    "subjectName": "CN=legacy.corp",
                    "issuerName": "CN=CA",
                    "certificateExtensions": [
                        {
                            "commonExtensionName": "x-nonstandard-ext",
                            "commonExtensionValue": "2.5.10.20",
                        },
                        {
                            "commonExtensionName": "x-empty-ext",
                            "commonExtensionValue": "",
                        },
                    ],
                },
            },
        }

        con = connect(":memory:")
        try:
            ingest_cbom_file(con, cbom_path, import_id="imp-b08")
            con.execute(
                """
                INSERT INTO cbom_assets (
                    import_id, bom_ref, name, asset_type, locations_json, raw_component_json
                ) VALUES ('imp-b08', 'legacy-cert', 'RSA-2048 legacy', 'certificate', '[]', ?)
                """,
                [json.dumps(legacy_raw, sort_keys=True)],
            )
            _ingest_records(
                con,
                [
                    _make_wire_record(
                        "s-b08",
                        "tls://b08.corp:443",
                        host="b08.corp",
                    )
                ],
                "b08.jsonl",
            )

            red = Redactor("b08-key")
            doc17 = export_cyclonedx(con, "s-b08", spec_version="1.7", redactor=red)
            validate_cyclonedx(doc17, "1.7")
            doc16 = export_cyclonedx(con, "s-b08", spec_version="1.6", redactor=red)
            validate_cyclonedx(doc16, "1.6")

            doc17_str = json.dumps(doc17)
            doc16_str = json.dumps(doc16)
            for leaked_ip in ("2.5.10.20", "1.2.156.42"):
                assert leaked_ip not in doc17_str
                assert leaked_ip not in doc16_str
            assert "1.2.840.113549.1.1.11" in doc17_str

            legacy_ref = f"cbom:{red.token('imp-b08')}:{red.token('legacy-cert')}"
            legacy_comp = next(c for c in doc17["components"] if c.get("bom-ref") == legacy_ref)
            legacy_exts = legacy_comp["cryptoProperties"]["certificateProperties"][
                "certificateExtensions"
            ]
            assert len(legacy_exts) == 2
            assert set(legacy_exts[0].keys()) == {"customExtensionName", "customExtensionValue"}
            assert legacy_exts[0]["customExtensionName"] == red.token("x-nonstandard-ext")
            assert legacy_exts[0]["customExtensionValue"] == red.token("2.5.10.20")
            assert set(legacy_exts[1].keys()) == {"customExtensionName"}
            assert legacy_exts[1]["customExtensionName"] == red.token("x-empty-ext")
        finally:
            con.close()


class TestDashboardUXAndCSPInvariants:
    """Verify redesigned HTML dashboard CSP/XSS invariants, UX markup, and redaction."""

    @staticmethod
    def _build_fixture_db(tmp_path: Path):
        con = connect(":memory:")
        spki_raw = "sha256:" + "d" * 64
        ssh_fp_raw = "SHA256:" + base64.b64encode(
            hashlib.sha256(b"secret-ssh-host-key-fixture").digest()
        ).decode("ascii").rstrip("=")
        tls_rec = _make_wire_record(
            "s-ux",
            "tls://secret-edge.corp.internal:443",
            host="secret-edge.corp.internal",
            protocol="tls",
            pqc_readiness="PARTIAL_KEX_ONLY",
            kex_grade="HYBRID_NIST",
            chain_auth_grade="CLASSICAL_STRONG",
            cert_sha="sha256:" + "c" * 64,
            spki_sha=spki_raw,
        )
        ssh_rec = _make_wire_record(
            "s-ux",
            "ssh://secret-bastion.corp.internal:22",
            host="secret-bastion.corp.internal",
            port=22,
            protocol="ssh",
            pqc_readiness="NONE",
            kex_grade="CLASSICAL_STRONG",
            chain_auth_grade="CLASSICAL_STRONG",
        )
        ssh_rec["certificates"] = []
        ssh_rec["pass1_classical"] = {
            "status": "ok",
            "duration_ms": 10,
            "ssh": {
                "banner": "SSH-2.0-OpenSSH_9.9",
                "negotiated_kex": "curve25519-sha256",
                "negotiated_host_key_algo": "ssh-ed25519",
                "host_key_fingerprint_sha256": ssh_fp_raw,
                "host_key_bits": 255,
            },
        }
        ssh_rec["pass2_pqc"] = None
        buf = io.StringIO(json.dumps(tls_rec) + "\n" + json.dumps(ssh_rec) + "\n")
        ingest_wire_stream(con, buf, "ux.jsonl")
        # Add a second matching scan so dormant_disk_crypto triggers with min_dormant_scans=2
        tls_rec2 = json.loads(json.dumps(tls_rec))
        tls_rec2["scan_id"] = "s-ux-2"
        tls_rec2["scanned_at"] = "2026-12-26T00:00:00Z"
        ssh_rec2 = json.loads(json.dumps(ssh_rec))
        ssh_rec2["scan_id"] = "s-ux-2"
        ssh_rec2["scanned_at"] = "2026-12-26T00:00:00Z"
        ingest_wire_stream(
            con,
            io.StringIO(json.dumps(tls_rec2) + "\n" + json.dumps(ssh_rec2) + "\n"),
            "ux2.jsonl",
        )
        cbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [
                {
                    "type": "cryptographic-asset",
                    "bom-ref": "48fab67b-1111-2222-3333-444455556666",
                    "name": "legacy-secret-prod.pem",
                    "cryptoProperties": {
                        "assetType": "certificate",
                        "oid": "1.2.840.113549.1.1.1",
                        "algorithmProperties": {
                            "primitive": "pke",
                            "parameterSetIdentifier": "2048",
                        },
                        "certificateProperties": {
                            "subjectName": "CN=legacy.corp.internal",
                            "issuerName": "CN=Internal CA",
                        },
                    },
                    "evidence": {
                        "occurrences": [{"location": "/etc/ssl/private/legacy-secret-prod.pem"}]
                    },
                }
            ],
        }
        cbom_path = tmp_path / "ux.cbom.json"
        cbom_path.write_text(json.dumps(cbom), encoding="utf-8")
        ingest_cbom_file(con, cbom_path, import_id="theia")
        correlate_scan(con, "s-ux-2", min_dormant_scans=2)
        assess_risks(con, "s-ux-2")
        return con, "s-ux-2", spki_raw, ssh_fp_raw

    def test_csp_xss_and_ux_structure(self, tmp_path: Path) -> None:
        """Verify strict dual SHA-256 CSP, zero inline style/innerHTML, and UX structure."""
        con, scan_id, spki_raw, ssh_fp_raw = self._build_fixture_db(tmp_path)
        try:
            payload = build_report_payload(con, scan_id)
            html = render_html(payload)

            # Strict dual SHA-256 CSP, zero unsafe-inline, zero inline style=, zero innerHTML
            assert "unsafe-inline" not in html.lower()
            assert re.search(r"\bstyle\s*=", html) is None
            assert "innerHTML" not in html
            assert "insertAdjacentHTML" not in html

            style_m = re.search(r"<style>(.*?)</style>", html, re.DOTALL)
            script_m = re.search(r'<script id="pqcmap-exec">(.*?)</script>', html, re.DOTALL)
            assert style_m is not None
            assert script_m is not None
            exp_style = base64.b64encode(
                hashlib.sha256(style_m.group(1).encode("utf-8")).digest()
            ).decode("ascii")
            exp_script = base64.b64encode(
                hashlib.sha256(script_m.group(1).encode("utf-8")).digest()
            ).decode("ascii")
            assert f"style-src 'sha256-{exp_style}'" in html
            assert f"script-src 'sha256-{exp_script}'" in html

            # UX markers: 4 triage KPIs, raw enum toggle, 3 tabs, 5 wire cols, plain-English map
            for marker in (
                "Middlebox Blockers",
                "Shadow Endpoints",
                "Dormant Artifacts",
                "CNSA 2.0 Ready",
                'id="raw-enum-toggle"',
                'id="panel-wire"',
                'id="panel-drift"',
                'id="panel-ast"',
                "Readiness Status",
                "Key Issue / Blocker",
                "HNDL Risk",
                "Inventory Match",
                "Blocked by Network",
                "MTU Drop (over 1,500 B)",
                "Hybrid KEX Only (Legacy Cert)",
                "Shadow Endpoint (Unmapped)",
                "Dormant on Disk",
                "tabular-nums",
                'id="glossary-section"',
                "Glossary &amp; Classification Guide",
                "middlebox_mtu_intolerance",
                "stateful_ips_rate_limit",
                "excluded_non_server_eku",
                "uncorrelated",
            ):
                assert marker in html, f"missing expected UX marker {marker!r}"

            # Verify additive drawer & drift payload fields on unredacted report
            by_ep = {e["endpoint_key"]: e for e in payload["endpoints"]}
            tls_ep = by_ep["tls://secret-edge.corp.internal:443"]
            assert tls_ep["leaf_auth_detail"] == "ECDSA-256"
            assert tls_ep["spki_sha256"] == spki_raw
            assert tls_ep["tls_version"] == "TLS 1.3"
            assert tls_ep["recommended_action"]
            ssh_ep = by_ep["ssh://secret-bastion.corp.internal:22"]
            assert ssh_ep["leaf_auth_detail"] == "ssh-ed25519"
            assert ssh_ep["spki_sha256"] == ssh_fp_raw

            dormant = [d for d in payload["drift_assets"] if d["status"] == "dormant_disk_crypto"]
            assert len(dormant) == 1
            assert dormant[0]["asset_name"] == "legacy-secret-prod.pem"
            assert dormant[0]["asset_location"] == "/etc/ssl/private/legacy-secret-prod.pem"

            # Verify JSON script breakout escaping for </script> and <!--
            evil_payload = json.loads(json.dumps(payload))
            evil_payload["scan_id"] = "s</script><!--<script>alert(1)</script>"
            evil_html = render_html(evil_payload)
            assert "</script><!--<script>alert(1)</script>" not in evil_html
            assert "\\u003c/script\\u003e\\u003c!--" in evil_html
        finally:
            con.close()

    def test_redacted_drawer_and_drift_fields_zero_leak(self, tmp_path: Path) -> None:
        """Verify CT-log redactor scrubs SPKI, SSH fingerprint, asset name/path, and hosts."""
        con, scan_id, spki_raw, ssh_fp_raw = self._build_fixture_db(tmp_path)
        try:
            red = Redactor("ux-redaction-key-32bytes")
            payload = build_report_payload(con, scan_id, redactor=red)
            html = render_html(payload)
            raw_json = json.dumps(payload)
            for secret in (
                spki_raw,
                ssh_fp_raw,
                "secret-edge.corp.internal",
                "secret-bastion.corp.internal",
                "legacy-secret-prod.pem",
                "/etc/ssl/private",
            ):
                assert secret not in raw_json, f"secret {secret!r} leaked in redacted JSON"
                assert secret not in html, f"secret {secret!r} leaked in redacted HTML"
            # Verify redacted endpoints still carry valid pseudonymized digests & safe actions
            assert all(e["recommended_action"] for e in payload["endpoints"])
            tls_eps = [e for e in payload["endpoints"] if e["protocol"] == "tls"]
            assert tls_eps[0]["spki_sha256"].startswith("sha256:")
            assert tls_eps[0]["leaf_auth_detail"] == "ECDSA-256"
        finally:
            con.close()


# ---------------------------------------------------------------------------
# Test: Dashboard UX, Help Modal, Keyboard Shortcuts, CSP, and Offline Invariants
# ---------------------------------------------------------------------------


class TestDashboardHelpModalAndCSPInvariants:
    """Verify help toggle, modal, shortcuts, CSP digests, and zero external assets."""

    def _get_rendered_html(self, tmp_path: Path) -> str:
        """Render a valid dashboard HTML report via the real DuckDB schema."""
        con, scan_id, _, _ = TestDashboardUXAndCSPInvariants._build_fixture_db(tmp_path)
        try:
            payload = build_report_payload(con, scan_id)
            return render_html(payload)
        finally:
            con.close()

    def _assert_dual_csp_and_offline(self, html: str, label: str) -> None:
        assert "default-src 'none'" in html, f"Missing default-src 'none' in {label}"
        style_m = re.search(r"<style>(.*?)</style>", html, re.DOTALL)
        script_m = re.search(r'<script id="pqcmap-exec">(.*?)</script>', html, re.DOTALL)
        assert style_m is not None, f"Missing <style> block in {label}"
        assert script_m is not None, f"Missing <script id='pqcmap-exec'> block in {label}"
        exp_style = base64.b64encode(
            hashlib.sha256(style_m.group(1).encode("utf-8")).digest()
        ).decode("ascii")
        exp_script = base64.b64encode(
            hashlib.sha256(script_m.group(1).encode("utf-8")).digest()
        ).decode("ascii")
        assert f"style-src 'sha256-{exp_style}'" in html
        assert f"script-src 'sha256-{exp_script}'" in html
        assert "innerHTML" not in html
        assert "insertAdjacentHTML" not in html
        cdn_patterns = [
            r"https?://[\w.-]*cdn\.[\w.-]+",
            r"https?://fonts\.(?:googleapis|gstatic)\.com",
            r"https?://ajax\.(?:googleapis|cloudflare)\.com",
        ]
        for pattern in cdn_patterns:
            assert re.search(pattern, html) is None, f"External CDN URL in {label}: {pattern}"
        external_src = re.findall(r'(?:src|href)=["\']https?://[^"\'>]+["\']', html)
        assert len(external_src) == 0, f"External asset URLs in {label}: {external_src}"

    def test_help_toggle_and_modal_attributes(self, tmp_path: Path) -> None:
        """Verify #help-toggle, #help-modal ARIA attributes, shortcuts, and glossary jump."""
        html = self._get_rendered_html(tmp_path)
        btn = re.search(r'<button\s+id="help-toggle"[^>]*>', html)
        assert btn is not None, "Missing #help-toggle button"
        btn_attrs = btn.group(0)
        assert 'aria-haspopup="dialog"' in btn_attrs
        assert 'aria-controls="help-modal"' in btn_attrs
        assert 'aria-expanded="false"' in btn_attrs

        modal = re.search(r'<div\s+id="help-modal"[^>]*>', html)
        assert modal is not None, "Missing #help-modal div"
        modal_attrs = modal.group(0)
        assert 'role="dialog"' in modal_attrs
        assert 'aria-modal="true"' in modal_attrs
        assert 'aria-labelledby="help-modal-title"' in modal_attrs

        for shortcut in ("?", "/", "1", "2", "3", "r", "Esc"):
            assert f"<kbd>{shortcut}</kbd>" in html, f"Missing <kbd>{shortcut}</kbd>"

        jump = re.search(r'<button\s+id="help-jump-glossary"[^>]*>', html)
        assert jump is not None, "Missing #help-jump-glossary button"
        assert 'id="glossary-section"' in html
        assert "glossarySection.open = true" in html
        assert ".help-backdrop.is-hidden" in html
        assert ".is-hidden { display: none !important; }" in html
        self._assert_dual_csp_and_offline(html, "rendered dashboard")

    def test_lab_dashboard_html_contains_help_and_csp(self) -> None:
        """Verify lab/telemetry/lab_dashboard.html has help modal and valid dual SHA-256 CSP."""
        lab_path = Path(__file__).parent.parent.parent / "lab" / "telemetry" / "lab_dashboard.html"
        assert lab_path.exists(), f"Missing lab dashboard file at {lab_path}"
        lab_html = lab_path.read_text(encoding="utf-8")
        assert 'id="help-toggle"' in lab_html, "Missing #help-toggle in lab_dashboard.html"
        assert 'id="help-modal"' in lab_html, "Missing #help-modal in lab_dashboard.html"
        assert 'id="help-jump-glossary"' in lab_html
        self._assert_dual_csp_and_offline(lab_html, "lab_dashboard.html")
