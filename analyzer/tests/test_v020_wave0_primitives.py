"""Wave 0 primitives: crypto_norm, db migrations, redact parity, and anti-clone gates."""

from __future__ import annotations

import ast
import base64
import errno
import gc
import os
import statistics
import time
from pathlib import Path
from unittest.mock import patch

import duckdb
import pytest

import pqcmap_cbom
from pqcmap_cbom.cli import main as cli_main
from pqcmap_cbom.correlate import correlate_scan
from pqcmap_cbom.crypto_norm import (
    ALLOWED_CHAIN_DIAGNOSTICS,
    ALLOWED_MATCH_REASONS,
    ALLOWED_MIDDLEBOX_VERDICTS,
    ALLOWED_PROTOCOLS,
    BLOCKING_MIDDLEBOX_VERDICTS,
    NON_SERVER_EKUS,
    STARTTLS_PROTOCOLS,
    TLS_BEARING_PROTOCOLS,
    coarsen_rfc3339_month,
)
from pqcmap_cbom.db import connect
from pqcmap_cbom.diff import diff_scans
from pqcmap_cbom.export_cbom import export_cyclonedx
from pqcmap_cbom.redact import Redactor, resolve_redact_key
from pqcmap_cbom.report import build_report_payload
from pqcmap_cbom.risk import assess_risks

SRC_PKG_DIR = Path(__file__).resolve().parent.parent / "src" / "pqcmap_cbom"


def _insert_scan(con: duckdb.DuckDBPyConnection, scan_id: str, scanned_at: str) -> None:
    con.execute(
        """
        INSERT INTO scans (
            scan_id, scanned_at, scanner_version, source_file, ingested_at, metadata_json
        ) VALUES (?, ?, ?, 'test.jsonl', ?, '{}')
        """,
        [scan_id, scanned_at, pqcmap_cbom.__version__, scanned_at],
    )


def _insert_wire(
    con: duckdb.DuckDBPyConnection,
    scan_id: str,
    endpoint_key: str,
    *,
    host: str = "api.corp.internal",
    ip: str = "10.0.0.1",
    port: int = 443,
    protocol: str = "tls",
    kex_grade: str = "HYBRID_NIST",
    auth_grade: str = "PQC_NIST",
    chain_auth_grade: str = "PQC_NIST",
    readiness: str = "HYBRID_NIST_FULL",
    cnsa2_ok: bool = False,
    middlebox_verdict: str = "none",
    ssh_fp: str | None = None,
    chain_verified: bool | None = True,
) -> None:
    con.execute(
        """
        INSERT INTO wire_observations (
            scan_id, endpoint_key, host, resolved_ip, port, sni, protocol,
            pass1_status, pass1_duration_ms, tls_version, tls_cipher, pass1_kex,
            pass2_executed, pass2_status, pass2_duration_ms, pass2_kex,
            cnsa2_kex_supported, client_hello_bytes, control_probe_status,
            middlebox_verdict, downgrade_detected, ssh_banner, ssh_host_key_algo,
            ssh_host_key_sha256, kex_grade, auth_grade, chain_auth_grade,
            pqc_readiness, cnsa2_compliant, cnsa2_gaps_json, raw_record_json,
            chain_verified
        ) VALUES (
            ?, ?, ?, ?, ?, ?, ?,
            'ok', 10, 'TLS 1.3', 'TLS_AES_256_GCM_SHA384', 'X25519',
            TRUE, 'ok', 12, 'X25519MLKEM768',
            FALSE, 1400, 'ok',
            ?, FALSE, NULL, NULL,
            ?, ?, ?, ?,
            ?, ?, '[]', '{}',
            ?
        )
        """,
        [
            scan_id,
            endpoint_key,
            host,
            ip,
            port,
            host,
            protocol,
            middlebox_verdict,
            ssh_fp,
            kex_grade,
            auth_grade,
            chain_auth_grade,
            readiness,
            cnsa2_ok,
            chain_verified,
        ],
    )


def _insert_cert(
    con: duckdb.DuckDBPyConnection,
    scan_id: str,
    endpoint_key: str,
    sha256: str,
    spki_sha256: str = "sha256:" + "11" * 32,
) -> None:
    con.execute(
        """
        INSERT INTO cert_chain_entries (
            scan_id, endpoint_key, position, der_bytes, sha256, spki_sha256,
            subject, issuer, sans_json, serial_hex, not_before, not_after,
            pubkey_algo, pubkey_bits, pubkey_param, pubkey_oid, sig_algo,
            sig_oid, is_ca, is_self_signed
        ) VALUES (
            ?, ?, 0, 512, ?, ?,
            'CN=api.corp.internal', 'CN=Corp CA', '["api.corp.internal"]',
            '01ab', '2026-01-01T00:00:00Z', '2027-01-01T00:00:00Z',
            'RSA', 2048, NULL, '1.2.840.113549.1.1.1', 'SHA256WithRSA',
            '1.2.840.113549.1.1.11', FALSE, FALSE
        )
        """,
        [scan_id, endpoint_key, sha256, spki_sha256],
    )


# ---------------------------------------------------------------------------
# 1. crypto_norm constants & coarsen_rfc3339_month
# ---------------------------------------------------------------------------


class TestCryptoNormConstants:
    """Verify exact cardinalities and membership of Wave 0 constants."""

    def test_protocol_constants(self) -> None:
        assert set(ALLOWED_PROTOCOLS) == {
            "tls",
            "ssh",
            "quic",
            "smtp",
            "imap",
            "ldap",
            "postgres",
        }
        assert set(TLS_BEARING_PROTOCOLS) == {"tls", "quic", "smtp", "imap", "ldap", "postgres"}
        assert set(STARTTLS_PROTOCOLS) == {"smtp", "imap", "ldap", "postgres"}
        assert STARTTLS_PROTOCOLS < TLS_BEARING_PROTOCOLS < ALLOWED_PROTOCOLS

    def test_middlebox_verdicts(self) -> None:
        expected_blocking = frozenset(
            {
                "middlebox_mtu_intolerance",
                "pqc_codepoint_intolerance",
                "downgrade_detected",
                "pqc_rejected_tls_alert",
                "quic_udp_fragmentation_drop",
                "quic_anti_amplification_stall",
            }
        )
        assert expected_blocking == BLOCKING_MIDDLEBOX_VERDICTS
        assert BLOCKING_MIDDLEBOX_VERDICTS < ALLOWED_MIDDLEBOX_VERDICTS
        extra = ALLOWED_MIDDLEBOX_VERDICTS - BLOCKING_MIDDLEBOX_VERDICTS
        assert extra == frozenset(
            {"none", "inconclusive", "unknown_interference", "stateful_ips_rate_limit"}
        )

    def test_chain_diagnostics_match_reasons_and_ekus(self) -> None:
        assert set(ALLOWED_CHAIN_DIAGNOSTICS) == {
            "expired",
            "not_yet_valid",
            "untrusted_root",
            "missing_intermediate",
            "hostname_mismatch",
            "self_signed",
            "weak_leaf_signature",
            "weak_intermediate_signature",
            "weak_root_signature",
            "policy_or_eku_mismatch",
        }
        assert set(ALLOWED_MATCH_REASONS) == {
            "exact_cert_sha256",
            "exact_spki_sha256",
            "exact_ssh_host_key",
            "exact_ssh_host_key_sha256",
            "exact_issuer_serial",
            "cert_cn_hostname_match",
            "cert_subject_name_match",
            "cert_name_hostname_match",
            "location_hostname_match",
            "inventory_image_ref",
            "inventory_repo_path",
            "ssh_asset_hostname_match",
            "no_matching_cbom_asset",
            "vulnerable_asset_not_observed_on_wire",
            "unverified_single_scan",
            "excluded_ca_cert",
            "excluded_non_server_eku",
        }
        assert set(NON_SERVER_EKUS) == {
            "clientAuth",
            "codeSigning",
            "emailProtection",
            "timeStamping",
            "ocspSigning",
        }


class TestCoarsenRfc3339Month:
    """UTC conversion, month/year rollover, date-only, and fail-closed validation."""

    def test_valid_inputs_and_rollovers(self) -> None:
        assert coarsen_rfc3339_month("2026-05-01T12:00:00Z") == "2026-05-01T00:00:00Z"
        assert coarsen_rfc3339_month("2026-05-01T12:00:00.123456789Z") == "2026-05-01T00:00:00Z"
        assert coarsen_rfc3339_month("2026-05-01T00:30:00+02:00") == "2026-04-01T00:00:00Z"
        assert coarsen_rfc3339_month("2026-12-31T23:30:00-02:00") == "2027-01-01T00:00:00Z"
        assert coarsen_rfc3339_month("2026-05-01 12:00:00+00:00") == "2026-05-01T00:00:00Z"
        assert coarsen_rfc3339_month("2026-04-15") == "2026-04-01"
        assert coarsen_rfc3339_month("") == ""

    def test_invalid_inputs_raise_value_error(self) -> None:
        with pytest.raises(ValueError, match=r"invalid RFC 3339 date"):
            coarsen_rfc3339_month("2026-02-30")
        with pytest.raises(ValueError, match=r"invalid RFC 3339 date or timestamp"):
            coarsen_rfc3339_month("2026-04-15T12:00:00")
        with pytest.raises(ValueError, match=r"invalid RFC 3339 timestamp"):
            coarsen_rfc3339_month("0001-01-01T00:30:00+02:00")
        with pytest.raises(ValueError, match=r"invalid RFC 3339 date or timestamp"):
            coarsen_rfc3339_month("not-a-date")
        non_str: object = 123
        with pytest.raises(ValueError, match=r"timestamp must be a string"):
            coarsen_rfc3339_month(non_str)


# ---------------------------------------------------------------------------
# 2. db.py additive v0.2.0 schema migrations
# ---------------------------------------------------------------------------


class TestDbSchemaMigrations:
    """Fresh connect and idempotent migration from simulated v0.1.0 on-disk DuckDB."""

    def test_fresh_connect_memory(self) -> None:
        con = connect(":memory:")
        try:
            assert "redacted" in {
                c[1] for c in con.execute("PRAGMA table_info('scans')").fetchall()
            }
            wire_cols = {
                c[1] for c in con.execute("PRAGMA table_info('wire_observations')").fetchall()
            }
            assert {"chain_diagnostics_json", "quic_info_json"} <= wire_cols
            cert_cols = {
                c[1] for c in con.execute("PRAGMA table_info('cert_chain_entries')").fetchall()
            }
            assert {"key_usage_json", "eku_json"} <= cert_cols
            asset_cols = {
                c[1] for c in con.execute("PRAGMA table_info('cbom_assets')").fetchall()
            }
            assert {"is_ca", "key_usage_json", "eku_json"} <= asset_cols
        finally:
            con.close()

    def test_migration_from_v010_on_disk(self, tmp_path: Path) -> None:
        db_file = tmp_path / "v010.duckdb"
        con_old = duckdb.connect(str(db_file))
        con_old.execute(
            """
            CREATE TABLE scans (
                scan_id TEXT PRIMARY KEY,
                scanned_at TEXT NOT NULL,
                scanner_version TEXT NOT NULL,
                source_file TEXT NOT NULL,
                ingested_at TEXT NOT NULL,
                metadata_json TEXT NOT NULL
            );
            CREATE TABLE wire_observations (
                scan_id TEXT NOT NULL,
                endpoint_key TEXT NOT NULL,
                host TEXT NOT NULL,
                resolved_ip TEXT,
                port INTEGER NOT NULL,
                sni TEXT,
                protocol TEXT NOT NULL,
                pass1_status TEXT NOT NULL,
                pass1_duration_ms BIGINT,
                tls_version TEXT,
                tls_cipher TEXT,
                pass1_kex TEXT,
                pass2_executed BOOLEAN NOT NULL,
                pass2_status TEXT,
                pass2_duration_ms BIGINT,
                pass2_kex TEXT,
                cnsa2_kex_supported BOOLEAN NOT NULL,
                client_hello_bytes INTEGER,
                control_probe_status TEXT,
                middlebox_verdict TEXT,
                downgrade_detected BOOLEAN NOT NULL,
                ssh_banner TEXT,
                ssh_host_key_algo TEXT,
                ssh_host_key_sha256 TEXT,
                kex_grade TEXT NOT NULL,
                auth_grade TEXT NOT NULL,
                chain_auth_grade TEXT NOT NULL,
                pqc_readiness TEXT NOT NULL,
                cnsa2_compliant BOOLEAN NOT NULL,
                cnsa2_gaps_json TEXT NOT NULL,
                raw_record_json TEXT NOT NULL,
                chain_verified BOOLEAN,
                PRIMARY KEY (scan_id, endpoint_key)
            );
            CREATE TABLE cert_chain_entries (
                scan_id TEXT NOT NULL,
                endpoint_key TEXT NOT NULL,
                position INTEGER NOT NULL,
                der_bytes INTEGER,
                sha256 TEXT NOT NULL,
                spki_sha256 TEXT NOT NULL,
                subject TEXT NOT NULL,
                issuer TEXT NOT NULL,
                sans_json TEXT NOT NULL,
                serial_hex TEXT NOT NULL,
                not_before TEXT NOT NULL,
                not_after TEXT NOT NULL,
                pubkey_algo TEXT NOT NULL,
                pubkey_bits INTEGER,
                pubkey_param TEXT,
                pubkey_oid TEXT,
                sig_algo TEXT NOT NULL,
                sig_oid TEXT,
                is_ca BOOLEAN NOT NULL,
                is_self_signed BOOLEAN NOT NULL,
                PRIMARY KEY (scan_id, endpoint_key, position)
            );
            CREATE TABLE cbom_assets (
                import_id TEXT NOT NULL,
                bom_ref TEXT NOT NULL,
                name TEXT NOT NULL,
                asset_type TEXT NOT NULL,
                oid TEXT,
                primitive TEXT,
                parameter_set TEXT,
                key_size INTEGER,
                cert_sha256 TEXT,
                spki_sha256 TEXT,
                subject_name TEXT,
                issuer_name TEXT,
                serial_hex TEXT,
                protocol_type TEXT,
                protocol_version TEXT,
                locations_json TEXT NOT NULL,
                raw_component_json TEXT NOT NULL,
                PRIMARY KEY (import_id, bom_ref)
            );
            """
        )
        con_old.execute(
            "INSERT INTO scans VALUES "
            "('s1', '2026-01-01T00:00:00Z', ?, 'a.jsonl', '2026-01-01T00:00:00Z', '{}')",
            [pqcmap_cbom.__version__],
        )
        con_old.execute(
            "INSERT INTO wire_observations VALUES "
            "('s1', 'tls://a.lab:443', 'a.lab', '10.0.0.1', 443, 'a.lab', 'tls', "
            "'ok', 10, 'TLS 1.3', 'TLS_AES_256_GCM_SHA384', 'X25519', TRUE, 'ok', 10, "
            "'X25519MLKEM768', FALSE, 1200, 'ok', 'none', FALSE, NULL, NULL, NULL, "
            "'HYBRID_NIST', 'CLASSICAL_STRONG', 'CLASSICAL_STRONG', 'PARTIAL_KEX_ONLY', "
            "FALSE, '[]', '{}', TRUE)"
        )
        con_old.execute(
            "INSERT INTO cert_chain_entries VALUES "
            "('s1', 'tls://a.lab:443', 0, 512, 'sha256:' || repeat('a', 64), "
            "'sha256:' || repeat('b', 64), 'CN=a.lab', 'CN=CA', '[]', '01', "
            "'2026-01-01T00:00:00Z', '2027-01-01T00:00:00Z', 'RSA', 2048, NULL, NULL, "
            "'SHA256WithRSA', NULL, FALSE, FALSE)"
        )
        con_old.execute(
            "INSERT INTO cbom_assets VALUES "
            "('i1', 'b1', 'leaf', 'certificate', NULL, NULL, NULL, NULL, NULL, NULL, "
            "NULL, NULL, NULL, NULL, NULL, '[]', '{}')"
        )
        con_old.close()

        con_new = connect(db_file)
        try:
            assert con_new.execute(
                "SELECT redacted FROM scans WHERE scan_id = 's1'"
            ).fetchone() == (False,)
            assert con_new.execute(
                "SELECT chain_diagnostics_json, quic_info_json "
                "FROM wire_observations WHERE scan_id = 's1'"
            ).fetchone() == (None, None)
            assert con_new.execute(
                "SELECT key_usage_json, eku_json "
                "FROM cert_chain_entries WHERE scan_id = 's1'"
            ).fetchone() == (None, None)
            assert con_new.execute(
                "SELECT is_ca, key_usage_json, eku_json "
                "FROM cbom_assets WHERE import_id = 'i1'"
            ).fetchone() == (False, None, None)
        finally:
            con_new.close()

        # Reopen a second time to verify migration idempotency.
        con_again = connect(db_file)
        try:
            assert con_again.execute(
                "SELECT redacted FROM scans WHERE scan_id = 's1'"
            ).fetchone() == (False,)
        finally:
            con_again.close()


# ---------------------------------------------------------------------------
# 3. redact.py Go <-> Python Golden HMAC Vectors & Security Invariants
# ---------------------------------------------------------------------------


class TestRedactGoldenVectors:
    """Exact Go <-> Python parity for key='test-key-v020'."""

    def test_all_25_golden_vectors(self) -> None:
        red = Redactor("test-key-v020")
        raw16 = bytes(range(16))
        raw20 = bytes(range(20))
        raw32 = bytes(range(32))
        raw48 = bytes(range(48))
        raw64 = bytes(range(64))
        b64_32 = base64.b64encode(raw32).decode("ascii").rstrip("=")

        assert red.host("Api.Corp.Internal.") == "host-f6486ae3aa77a7.redacted.local"
        assert red.host("*.Payments.Corp.Internal.") == "*.host-9bab73bac04efd.redacted.local"
        assert red.ipv4("10.20.30.40") == "198.18.91.235"
        assert red.ipv4("203.0.113.42") == "198.18.163.253"
        assert red.ipv6("2001:4860:4860:0:0:0:0:8888") == "2001:db8:e412:66cc:d45a:695:421:75de"
        assert red.ipv6("fe80::1%eth0") == "2001:db8:6565:32d4:e733:8872:7ca9:7082"
        assert red.ipv6("::ffff:10.0.0.5") == "2001:db8:6190:8058:1ef2:2fe3:6898:fe90"
        assert red.token("scan-prod-2026-04") == "redacted-e6481dfdb212"
        assert red.path("/etc/nginx/ssl/server.key") == "/redacted/3c7780555fc6"
        assert red.digest_bytes(raw16).hex() == "7199616b84174069b291f3cc13b0b1cb"
        assert red.digest_bytes(raw20).hex() == "1bfd4b5df1197259ed32c7b1bae0aa32d1156831"
        exp32 = "f3a3e85e0d0d69307a4cbebf9471da6b703e3ccad16c223d8e62208d59bb4db5"
        assert red.digest_bytes(raw32).hex() == exp32
        assert red.digest_bytes(raw48).hex() == (
            "1fc06732c55db4be4c0c26755f78e1000cce022980e049fc"
            "70099ff6f9c2b1e9dfc1c40c78eb870c9245e3263e103a08"
        )
        assert red.digest_bytes(raw64).hex() == (
            "408a6ae45a7c69d5a39b188caa8e11a78bf0086c1d829390f2204dbaf75118ba"
            "3d06606d3f4552180da46c19c120ad9a9804d51a0a0238357f6bb38a0a9a8dd1"
        )
        assert red.sha256_digest(f"sha256:{raw32.hex()}") == f"sha256:{exp32}"
        assert red.hex_digest(raw32.hex()) == exp32
        assert (
            red.ssh_fingerprint(f"SHA256:{b64_32}")
            == "SHA256:86PoXg0NaTB6TL6/lHHaa3A+PMrRbCI9jmIgjVm7TbU"
        )
        assert red.serial_hex("0x00:0A:1B:2C:3D") == "389c6c3a23cfa20d34f163bf7745b740"
        assert red.oid("2.16.840.1.101.3.4.3.19") == "2.16.840.1.101.3.4.3.19"
        assert red.oid("1.3.6.1.4.1.12345.1.2.3") == "1.3.6.1.4.1.32473.1042084030.540734257"
        assert red.oid("1.3.6.1.4.1.32473.9.9") == "1.3.6.1.4.1.32473.9.9"
        assert red.coarsen_date("2026-05-01T00:30:00+02:00") == "2026-04-01T00:00:00Z"
        assert red.coarsen_date("2026-04-15") == "2026-04-01"
        assert red.endpoint("quic://edge.corp.internal:443?sni=api.corp.internal") == (
            "quic://host-b22f8d3137a715.redacted.local:443"
            "?sni=host-f6486ae3aa77a7.redacted.local"
        )
        assert red.endpoint("postgres://admin:s3cr3t@db.corp.internal:5432/prod") == (
            "postgres://redacted-6a79d6733752@host-8168334a908a94.redacted.local:5432"
            "/redacted/6e4e0c510151"
        )

    def test_cross_format_digest_correlation(self) -> None:
        red = Redactor("test-key-v020")
        raw = bytes(range(32))
        d_raw = red.digest_bytes(raw)
        assert red.sha256_digest("sha256:" + raw.hex()) == "sha256:" + d_raw.hex()
        assert red.hex_digest(raw.hex()) == d_raw.hex()
        b64_in = base64.b64encode(raw).decode("ascii").rstrip("=")
        fp_out = red.ssh_fingerprint("SHA256:" + b64_in)
        assert base64.b64decode(fp_out.removeprefix("SHA256:") + "=") == d_raw


class TestRedactIdempotencyAndStatelessness:
    """MAC-tagged idempotency (including leading-zero serials) and order independence."""

    def test_idempotency_across_all_methods(self) -> None:
        red = Redactor("test-key-v020")
        assert red.host("api.corp.internal") == red.host(red.host("api.corp.internal"))
        assert red.host("*.api.corp.internal") == red.host(red.host("*.api.corp.internal"))
        assert red.token("tok-123") == red.token(red.token("tok-123"))
        assert red.path("/etc/ssl/private.key") == red.path(red.path("/etc/ssl/private.key"))
        for n in (16, 20, 32, 48, 64):
            raw = bytes(range(n))
            once = red.digest_bytes(raw)
            assert red.digest_bytes(once) == once
        sha = "sha256:" + bytes(range(32)).hex()
        assert red.sha256_digest(sha) == red.sha256_digest(red.sha256_digest(sha))
        hx = bytes(range(32)).hex()
        assert red.hex_digest(hx) == red.hex_digest(red.hex_digest(hx))
        b64 = base64.b64encode(bytes(range(32))).decode("ascii").rstrip("=")
        fp = f"SHA256:{b64}"
        assert red.ssh_fingerprint(fp) == red.ssh_fingerprint(red.ssh_fingerprint(fp))
        assert red.oid("1.3.6.1.4.1.12345.1") == red.oid(red.oid("1.3.6.1.4.1.12345.1"))
        assert red.coarsen_date("2026-05-01T00:30:00+02:00") == red.coarsen_date(
            red.coarsen_date("2026-05-01T00:30:00+02:00")
        )
        assert red.coarsen_date("bad-secret") == red.coarsen_date(red.coarsen_date("bad-secret"))

        # Find a real input whose MAC-tagged 32-hex serial starts with '0' and verify idempotency.
        leading_zero = next(
            out for i in range(1, 500) if (out := red.serial_hex(hex(i))).startswith("0")
        )
        assert len(leading_zero) == 32
        assert red.serial_hex(leading_zero) == leading_zero

    def test_multi_protocol_endpoint_idempotency(self) -> None:
        red = Redactor("test-key-v020")
        schemes = ("tls", "ssh", "quic", "h3", "smtp", "imap", "ldap", "postgres", "postgresql")
        for scheme in schemes:
            ep = f"{scheme}://svc.corp.internal:443/v1/secret?sni=edge.corp.internal#frag"
            once = red.endpoint(ep)
            assert once.startswith(f"{scheme}://")
            assert "corp.internal" not in once
            assert red.endpoint(once) == once
        for scheme in ("tls", "quic", "h3", "smtp", "imap", "ldap", "postgres", "postgresql"):
            ep_sni = f"{scheme}://edge.corp.internal:443@sni.corp.internal"
            once = red.endpoint(ep_sni)
            assert "corp.internal" not in once
            assert red.endpoint(once) == once

    def test_stateless_order_independence(self) -> None:
        r_ab = Redactor("stateless-key")
        r_ba = Redactor("stateless-key")
        a_host, b_host = "alpha.corp.internal", "beta.corp.internal"
        a_ip, b_ip = "10.0.0.1", "10.0.0.2"
        a_v6, b_v6 = "fd00::1", "fd00::2"

        out_a_first = (r_ab.host(a_host), r_ab.ipv4(a_ip), r_ab.ipv6(a_v6), r_ab.token("a"))
        out_b_second = (r_ab.host(b_host), r_ab.ipv4(b_ip), r_ab.ipv6(b_v6), r_ab.token("b"))

        out_b_first = (r_ba.host(b_host), r_ba.ipv4(b_ip), r_ba.ipv6(b_v6), r_ba.token("b"))
        out_a_second = (r_ba.host(a_host), r_ba.ipv4(a_ip), r_ba.ipv6(a_v6), r_ba.token("a"))

        assert out_a_first == out_a_second
        assert out_b_first == out_b_second


class TestRedactAdversarialAndFailClosed:
    """Forged sentinels, cross-key sentinels, malformed inputs, and key-resolution failures."""

    def test_forged_and_cross_key_sentinels_re_redacted(self) -> None:
        red = Redactor("test-key-v020")
        other = Redactor("other-key-v020")

        old_forged_host = "host-61636d6500.redacted.local"
        bad_tag_host = "host-61636d65001122.redacted.local"
        bad_tag_wc = "*.host-61636d65001122.redacted.local"
        bad_tag_tok = "redacted-61636d651122"
        bad_tag_path = "/redacted/61636d651122"
        bad_tag_serial = "61636d6500112233445566778899aabb"
        bad_tag_digest = b"\xaa" * 28 + b"\x00\x00\x00\x00"

        assert red.host(old_forged_host) != old_forged_host
        assert red.host(bad_tag_host) != bad_tag_host
        assert red.host(bad_tag_wc) != bad_tag_wc
        assert red.token(bad_tag_tok) != bad_tag_tok
        assert red.path(bad_tag_path) != bad_tag_path
        assert red.serial_hex(bad_tag_serial) != bad_tag_serial
        assert red.digest_bytes(bad_tag_digest) != bad_tag_digest

        # Cross-key sentinels must not be trusted.
        other_host = other.host("secret.corp.internal")
        other_tok = other.token("secret-tok")
        other_path = other.path("/secret/file")
        other_digest = other.digest_bytes(bytes(range(32)))
        assert red.host(other_host) != other_host
        assert red.token(other_tok) != other_tok
        assert red.path(other_path) != other_path
        assert red.digest_bytes(other_digest) != other_digest

        # Redactor.text() must re-redact forged hosts and forged @-sentinels,
        # while keeping MAC-verified sentinels idempotent.
        valid_host = red.host("real.corp.internal")
        valid_tok = red.token("user")
        valid_at = f"{valid_tok}@{valid_host}"
        forged_at_1 = f"{bad_tag_tok}@redacted.local"
        forged_at_2 = f"{valid_tok}@{bad_tag_host}"

        assert old_forged_host not in red.text(f"peer {old_forged_host}")
        assert bad_tag_host not in red.text(f"peer {bad_tag_host}")
        assert bad_tag_wc not in red.text(f"SAN={bad_tag_wc}")
        assert forged_at_1 not in red.text(f"contact {forged_at_1}")
        assert forged_at_2 not in red.text(f"contact {forged_at_2}")
        assert red.text(f"peer {valid_host} contact {valid_at}") == (
            f"peer {valid_host} contact {valid_at}"
        )

    def test_malformed_inputs_fail_closed(self) -> None:
        red = Redactor("test-key-v020")
        with pytest.raises(ValueError, match=r"unsupported digest length"):
            red.digest_bytes(b"\x00" * 10)
        assert red.oid("1.2.840.secret.corp") == red.token("1.2.840.secret.corp")
        padded_fp = "SHA256:" + base64.b64encode(bytes(range(32))).decode("ascii")
        assert red.ssh_fingerprint(padded_fp) == red.token(padded_fp)
        non_canon_fp = "SHA256:" + ("A" * 42) + "B"
        assert red.ssh_fingerprint(non_canon_fp) == red.token(non_canon_fp)
        assert red.coarsen_date("bad-corp-secret") == red.token("bad-corp-secret")

    def test_resolve_redact_key_precedence_and_failures(self, tmp_path: Path) -> None:
        assert resolve_redact_key(False, None, None) is None
        with pytest.raises(ValueError, match=r"require --redact"):
            resolve_redact_key(False, "k", None)
        with pytest.raises(ValueError, match=r"require --redact"):
            resolve_redact_key(False, None, str(tmp_path / "k"))
        with pytest.raises(ValueError, match=r"cannot specify both"):
            resolve_redact_key(True, "k", str(tmp_path / "k"))

        kf = tmp_path / "key.txt"
        kf.write_text("file-secret-key\r\n", encoding="utf-8")
        assert resolve_redact_key(True, None, str(kf), env_val="env-key") == "file-secret-key"

        empty_kf = tmp_path / "empty.txt"
        empty_kf.write_text("  \r\n", encoding="utf-8")
        with pytest.raises(ValueError, match=r"must not be empty"):
            resolve_redact_key(True, None, str(empty_kf))

        big_kf = tmp_path / "big.txt"
        big_kf.write_bytes(b"a" * 4097)
        with pytest.raises(ValueError, match=r"exceeds maximum size"):
            resolve_redact_key(True, None, str(big_kf))

        link_kf = tmp_path / "link.txt"
        link_kf.symlink_to(kf)
        with pytest.raises(OSError) as exc_info:
            resolve_redact_key(True, None, str(link_kf))
        assert exc_info.value.errno == errno.ELOOP

        bad_utf8 = tmp_path / "bad.bin"
        bad_utf8.write_bytes(b"\xff\xfe\x00")
        with pytest.raises(ValueError, match=r"valid UTF-8"):
            resolve_redact_key(True, None, str(bad_utf8))

        assert resolve_redact_key(True, "cli-key", None, env_val="env-key") == "cli-key"
        with pytest.raises(ValueError, match=r"non-empty string"):
            resolve_redact_key(True, "   ", None)

        assert resolve_redact_key(True, None, None, env_val="env-key\n") == "env-key"
        for blank_env in ("   \n", "\r\n", "\n"):
            with pytest.raises(ValueError, match=r"empty or whitespace-only"):
                resolve_redact_key(True, None, None, env_val=blank_env)
        with (
            patch.dict(os.environ, {"PQCMAP_REDACT_KEY": "\r\n"}, clear=False),
            pytest.raises(ValueError, match=r"empty or whitespace-only"),
        ):
            resolve_redact_key(True, None, None)
        with patch.dict(os.environ, {"PQCMAP_REDACT_KEY": "from-os-env\r\n"}, clear=False):
            assert resolve_redact_key(True, None, None) == "from-os-env"

        with patch.dict(os.environ, {}, clear=True):
            unset_ephemeral = resolve_redact_key(True, None, None)
            assert unset_ephemeral is not None
            assert len(unset_ephemeral) == 64
            int(unset_ephemeral, 16)

        ephemeral = resolve_redact_key(True, None, None, env_val="")
        assert ephemeral is not None
        assert len(ephemeral) == 64
        int(ephemeral, 16)

    def test_text_ipv6_sni_and_bracketed_at_parity(self) -> None:
        red = Redactor("test-key-v020")
        assert (
            red.text("peer:2001:4860:4860::8888")
            == "peer:2001:db8:e412:66cc:d45a:695:421:75de"
        )
        for prefix in ("ipv6", "node", "remote", "source", "src", "peer1", "failed", "deadbeef"):
            assert (
                red.text(f"{prefix}:2001:4860:4860::8888")
                == f"{prefix}:2001:db8:e412:66cc:d45a:695:421:75de"
            )
        assert red.text("deadbeef::1") == "deadbeef::1"
        assert red.text("std::2001:4860:4860::8888") == "std::2001:4860:4860::8888"
        assert (
            red.text("2001:4860:4860::8888.")
            == "2001:db8:e412:66cc:d45a:695:421:75de."
        )
        assert red.text("h3://api.corp.internal:443@edge.corp.internal") == (
            "h3://host-f6486ae3aa77a7.redacted.local:443"
            "@host-b22f8d3137a715.redacted.local"
        )
        assert red.text("postgresql://db.corp.internal:5432@pg.corp.internal") == (
            "postgresql://host-8168334a908a94.redacted.local:5432"
            "@host-56ac69da92e420.redacted.local"
        )
        assert red.text("user@[2001:4860:4860::8888]") == "redacted-6a1079b159d3"

    def test_r2b_go_python_redact_parity_and_edge_hardening(self) -> None:
        from pqcmap_cbom.redact import _IPV4_RE

        red = Redactor("test-key-v020")

        # R2B-02: IPv4-mapped/compatible IPv6 literals and hex-prefixed non-numeric ports.
        out_mapped = red.text("dial ::ffff:10.20.30.40")
        assert out_mapped == f"dial {red.ipv6('::ffff:10.20.30.40')}"
        assert "10.20.30.40" not in out_mapped
        assert "ffff" not in out_mapped

        out_compat = red.text("dial ::10.20.30.40")
        assert out_compat == f"dial {red.ipv6('::10.20.30.40')}"
        assert "10.20.30.40" not in out_compat

        out_mapped_alpha = red.text("dial ::ffff:8.8.8.8.alpha")
        assert "8.8.8.8" not in out_mapped_alpha
        assert "::ffff" not in out_mapped_alpha
        assert "2001:db8:" in out_mapped_alpha

        out_dead_dash = red.text("2001:4860:4860::8888:dead-secretcorp")
        assert (
            out_dead_dash
            == f"[{red.ipv6('2001:4860:4860::8888')}]:{red.token('dead-secretcorp')}"
        )
        for leak in ("2001:4860", "8888", "dead", "secretcorp"):
            assert leak not in out_dead_dash

        out_cafe_under = red.text("2001:4860:4860::8888:cafe_secret")
        assert (
            out_cafe_under
            == f"[{red.ipv6('2001:4860:4860::8888')}]:{red.token('cafe_secret')}"
        )
        for leak in ("2001:4860", "8888", "cafe", "secret"):
            assert leak not in out_cafe_under

        # R2B-03: \Z anchor prevents newline bypass before ':v6'; overlong v6 stays unredacted;
        # re.ASCII keeps non-ASCII digits out of _IPV4_RE.
        exp_v6 = "2001:db8:e412:66cc:d45a:695:421:75de"
        assert red.text("status 404\n:2001:4860:4860::8888") == f"status 404\n:{exp_v6}"
        assert red.text("cafe\n:2001:4860:4860::8888") == f"cafe\n:{exp_v6}"
        assert red.text("ab1234:2001:4860:4860::8888") == f"ab1234:{exp_v6}"
        assert red.text("dead:beef:1:2:3:4:5:6:0::") == "dead:beef:1:2:3:4:5:6:0::"
        arabic_quad = "arabic \u0661.\u0662.\u0663.\u0664"
        assert _IPV4_RE.findall(arabic_quad) == []
        assert red.text(arabic_quad) == arabic_quad

        # R2B-04: bounded 48-char version-keyword lookback must not trigger synthetic '^' match.
        padded_openssl = "corpopenssl" + (" " * 41) + "8.8.4.4"
        out_openssl = red.text(padded_openssl)
        assert out_openssl == "corpopenssl" + (" " * 41) + red.ipv4("8.8.4.4")
        assert "8.8.4.4" not in out_openssl

        padded_version = "myversion" + ("/" * 41) + "203.0.114.5"
        out_version = red.text(padded_version)
        assert out_version == "myversion" + ("/" * 41) + red.ipv4("203.0.114.5")
        assert "203.0.114.5" not in out_version

        assert red.text("openssl 8.8.4.4") == "openssl 8.8.4.4"
        assert red.text("version/203.0.114.5") == "version/203.0.114.5"

        # R2B-05: ipv4()/ipv6() fail closed directly to token() on invalid literals (Go parity).
        for invalid in ("not-an-ip.corp", "10.20.30.40.", "999.999.999.999", "10.0.0.1%eth0"):
            want_tok = red.token(invalid)
            assert red.ipv4(invalid) == want_tok, invalid
            assert red.ipv6(invalid) == want_tok, invalid
        assert red.ipv4("[10.20.30.40]") == red.ipv4("10.20.30.40")
        assert red.ipv6("[fe80::1%25eth0]") == red.ipv6("fe80::1%eth0")


# ---------------------------------------------------------------------------
# 4. Clone consolidation & downstream integration
# ---------------------------------------------------------------------------


class TestCloneConsolidationIntegration:
    """diff_scans, report, cli gate, risk, and export_cbom version integration."""

    def test_diff_scans_redaction_and_report_parity(self) -> None:
        con = connect(":memory:")
        try:
            _insert_scan(con, "scan-secret-base", "2026-01-01T00:00:00Z")
            _insert_scan(con, "scan-secret-new", "2026-01-02T00:00:00Z")

            sha_old = "sha256:" + "aa" * 32
            sha_new = "sha256:" + "bb" * 32
            fp_old = "SHA256:" + base64.b64encode(bytes(range(32))).decode("ascii").rstrip("=")
            fp_new = "SHA256:" + base64.b64encode(bytes(range(1, 33))).decode("ascii").rstrip("=")

            _insert_wire(
                con,
                "scan-secret-base",
                "tls://api.corp.internal:443",
                kex_grade="HYBRID_NIST",
                middlebox_verdict="none",
            )
            _insert_wire(
                con,
                "scan-secret-new",
                "tls://api.corp.internal:443",
                kex_grade="CUSTOM_SECRET_KEX",
                auth_grade="CUSTOM_SECRET_AUTH",
                middlebox_verdict="CUSTOM_SECRET_MB",
            )
            _insert_cert(con, "scan-secret-base", "tls://api.corp.internal:443", sha_old)
            _insert_cert(con, "scan-secret-new", "tls://api.corp.internal:443", sha_new)

            _insert_wire(
                con,
                "scan-secret-base",
                "ssh://bastion.corp.internal:22",
                host="bastion.corp.internal",
                port=22,
                protocol="ssh",
                ssh_fp=fp_old,
            )
            _insert_wire(
                con,
                "scan-secret-new",
                "ssh://bastion.corp.internal:22",
                host="bastion.corp.internal",
                port=22,
                protocol="ssh",
                ssh_fp=fp_new,
            )

            correlate_scan(con, "scan-secret-new")
            assess_risks(con, "scan-secret-new", run_id="run-diff-test")
            red = Redactor("test-key-v020")
            diff = diff_scans(con, "scan-secret-base", "scan-secret-new", redactor=red)
            payload = build_report_payload(
                con, "scan-secret-new", base_scan_id="scan-secret-base", redactor=red
            )

            assert payload["diff"] == diff
            assert diff["base_scan_id"] == red.token("scan-secret-base")
            assert diff["new_scan_id"] == red.token("scan-secret-new")
            assert diff["cert_rotations"][0]["from"] == red.sha256_digest(sha_old)
            assert diff["cert_rotations"][0]["to"] == red.sha256_digest(sha_new)
            assert diff["ssh_host_key_rotations"][0]["from"] == red.ssh_fingerprint(fp_old)
            assert diff["ssh_host_key_rotations"][0]["to"] == red.ssh_fingerprint(fp_new)
            assert diff["kex_regressions"][0]["to"] == red.token("CUSTOM_SECRET_KEX")
            assert diff["middlebox_changes"][0]["to"] == red.token("CUSTOM_SECRET_MB")
            blob = str(diff)
            for leak in (
                "scan-secret",
                "corp.internal",
                sha_old,
                sha_new,
                fp_old,
                fp_new,
                "CUSTOM_SECRET",
            ):
                assert leak not in blob
        finally:
            con.close()

    @pytest.mark.parametrize(
        "verdict",
        ("quic_udp_fragmentation_drop", "quic_anti_amplification_stall"),
    )
    def test_cli_gate_and_risk_use_canonical_blocking_verdicts(
        self, tmp_path: Path, verdict: str
    ) -> None:
        db_file = tmp_path / f"{verdict}.duckdb"
        con = connect(db_file)
        try:
            _insert_scan(con, "s-quic", "2026-04-01T00:00:00Z")
            _insert_wire(
                con,
                "s-quic",
                "quic://edge.corp.internal:443",
                host="edge.corp.internal",
                protocol="quic",
                kex_grade="CNSA_2_0",
                auth_grade="CNSA_2_0",
                chain_auth_grade="CNSA_2_0",
                readiness="CNSA_2_0_READY",
                cnsa2_ok=True,
                middlebox_verdict=verdict,
            )
            con.execute(
                """
                INSERT INTO service_inventory (
                    service_name, endpoint_pattern, host_pattern, owner, image_ref,
                    repo_path, exposure, system_type, data_retention_years,
                    migration_years, criticality, notes, priority_order
                ) VALUES (
                    'edge-quic', 'quic://edge.corp.internal:443', 'edge.corp.internal',
                    'net', NULL, NULL, 'internet', 'standard', 1, 1, 'LOW', NULL, 0
                )
                """
            )
            assess_risks(con, "s-quic", run_id="run-quic")
            row = con.execute(
                "SELECT hndl_tier FROM risk_assessments WHERE scan_id = 's-quic'"
            ).fetchone()
            assert row is not None
            assert row[0] == "HIGH"
        finally:
            con.close()

        assert cli_main(["--db", str(db_file), "gate", "--fail-on", "MIDDLEBOX"]) == 2

    def test_export_cyclonedx_uses_package_version(self) -> None:
        con = connect(":memory:")
        try:
            _insert_scan(con, "s-ver", "2026-04-01T00:00:00Z")
            _insert_wire(con, "s-ver", "tls://api.corp.internal:443")
            doc = export_cyclonedx(con, "s-ver", spec_version="1.7")
            tool_ver = doc["metadata"]["tools"]["components"][0]["version"]
            assert tool_ver == pqcmap_cbom.__version__
        finally:
            con.close()


# ---------------------------------------------------------------------------
# 5. <1s AST Anti-Clone & Mechanical Hygiene Gate
# ---------------------------------------------------------------------------


class TestAstAntiCloneGate:
    """Fast AST guard preventing duplicate constants, assert, noqa, or diff clones."""

    def test_no_duplicate_constants_outside_crypto_norm(self) -> None:
        forbidden_names = frozenset(
            {
                "ALLOWED_PROTOCOLS",
                "MB_VERDICTS",
                "BLOCKING_MIDDLEBOX_VERDICTS",
                "ALLOWED_MIDDLEBOX_VERDICTS",
                "TLS_BEARING_PROTOCOLS",
                "STARTTLS_PROTOCOLS",
                "ALLOWED_CHAIN_DIAGNOSTICS",
                "ALLOWED_MATCH_REASONS",
                "NON_SERVER_EKUS",
            }
        )
        forbidden_literals = frozenset(
            {"middlebox_mtu_intolerance", "quic_udp_fragmentation_drop"}
        )
        for py_file in sorted(SRC_PKG_DIR.rglob("*.py")):
            if py_file.name == "crypto_norm.py":
                continue
            text = py_file.read_text(encoding="utf-8")
            tree = ast.parse(text, filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Name) and target.id in forbidden_names:
                            pytest.fail(f"{py_file} redefines {target.id}")
                elif isinstance(node, ast.AnnAssign):
                    if isinstance(node.target, ast.Name) and node.target.id in forbidden_names:
                        pytest.fail(f"{py_file} redefines {node.target.id}")
                elif (
                    isinstance(node, ast.Constant)
                    and isinstance(node.value, str)
                    and node.value in forbidden_literals
                ):
                    pytest.fail(f"{py_file} duplicates middlebox literal {node.value!r}")

    def test_no_assert_noqa_or_type_ignore_in_src(self) -> None:
        for py_file in sorted(SRC_PKG_DIR.rglob("*.py")):
            text = py_file.read_text(encoding="utf-8")
            tree = ast.parse(text, filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Assert):
                    pytest.fail(f"{py_file} contains forbidden assert statement")
            noqa_marker = "#" + " noqa"
            type_ignore_marker = "type:" + " ignore"
            if noqa_marker in text or type_ignore_marker in text:
                pytest.fail(f"{py_file} contains forbidden suppression directive")

    def test_no_posthoc_diff_data_redaction_in_report(self) -> None:
        report_py = SRC_PKG_DIR / "report.py"
        tree = ast.parse(report_py.read_text(encoding="utf-8"), filename=str(report_py))
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if (
                        isinstance(target, ast.Subscript)
                        and isinstance(target.value, ast.Name)
                        and target.value.id == "diff_data"
                    ):
                        pytest.fail("report.py must not mutate diff_data post-hoc")


# ---------------------------------------------------------------------------
# 6. Round 1 Wave 0: View Migration Order & Redactor Linear-Scaling Gates
# ---------------------------------------------------------------------------


class TestRound1Wave0Gates:
    """C-07 view rebound after v0.1.0 migration and B-07 Redactor.text gates."""

    def test_c07_v_latest_wire_rebound_after_v010_migration(self, tmp_path: Path) -> None:
        """v_latest_wire must rebind after ALTER TABLE migrations on first and second connect."""
        db_file = tmp_path / "v010_views.duckdb"

        con_old = duckdb.connect(str(db_file))
        try:
            con_old.execute(
                """
                CREATE TABLE scans (
                    scan_id TEXT PRIMARY KEY,
                    scanned_at TEXT NOT NULL,
                    scanner_version TEXT NOT NULL,
                    source_file TEXT NOT NULL,
                    ingested_at TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                );
                CREATE TABLE wire_observations (
                    scan_id TEXT NOT NULL,
                    endpoint_key TEXT NOT NULL,
                    host TEXT NOT NULL,
                    resolved_ip TEXT,
                    port INTEGER NOT NULL,
                    sni TEXT,
                    protocol TEXT NOT NULL,
                    pass1_status TEXT NOT NULL,
                    pass1_duration_ms BIGINT,
                    tls_version TEXT,
                    tls_cipher TEXT,
                    pass1_kex TEXT,
                    pass2_executed BOOLEAN NOT NULL,
                    pass2_status TEXT,
                    pass2_duration_ms BIGINT,
                    pass2_kex TEXT,
                    cnsa2_kex_supported BOOLEAN NOT NULL,
                    client_hello_bytes INTEGER,
                    control_probe_status TEXT,
                    middlebox_verdict TEXT,
                    downgrade_detected BOOLEAN NOT NULL,
                    ssh_banner TEXT,
                    ssh_host_key_algo TEXT,
                    ssh_host_key_sha256 TEXT,
                    kex_grade TEXT NOT NULL,
                    auth_grade TEXT NOT NULL,
                    chain_auth_grade TEXT NOT NULL,
                    pqc_readiness TEXT NOT NULL,
                    cnsa2_compliant BOOLEAN NOT NULL,
                    cnsa2_gaps_json TEXT NOT NULL,
                    raw_record_json TEXT NOT NULL,
                    chain_verified BOOLEAN,
                    PRIMARY KEY (scan_id, endpoint_key)
                );
                CREATE TABLE cert_chain_entries (
                    scan_id TEXT NOT NULL,
                    endpoint_key TEXT NOT NULL,
                    position INTEGER NOT NULL,
                    der_bytes INTEGER,
                    sha256 TEXT NOT NULL,
                    spki_sha256 TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    issuer TEXT NOT NULL,
                    sans_json TEXT NOT NULL,
                    serial_hex TEXT NOT NULL,
                    not_before TEXT NOT NULL,
                    not_after TEXT NOT NULL,
                    pubkey_algo TEXT NOT NULL,
                    pubkey_bits INTEGER,
                    pubkey_param TEXT,
                    pubkey_oid TEXT,
                    sig_algo TEXT NOT NULL,
                    sig_oid TEXT,
                    is_ca BOOLEAN NOT NULL,
                    is_self_signed BOOLEAN NOT NULL,
                    PRIMARY KEY (scan_id, endpoint_key, position)
                );
                CREATE TABLE cbom_assets (
                    import_id TEXT NOT NULL,
                    bom_ref TEXT NOT NULL,
                    name TEXT NOT NULL,
                    asset_type TEXT NOT NULL,
                    oid TEXT,
                    primitive TEXT,
                    parameter_set TEXT,
                    key_size INTEGER,
                    cert_sha256 TEXT,
                    spki_sha256 TEXT,
                    subject_name TEXT,
                    issuer_name TEXT,
                    serial_hex TEXT,
                    protocol_type TEXT,
                    protocol_version TEXT,
                    locations_json TEXT NOT NULL,
                    raw_component_json TEXT NOT NULL,
                    PRIMARY KEY (import_id, bom_ref)
                );
                CREATE OR REPLACE VIEW v_latest_wire AS
                SELECT w.*
                FROM wire_observations w
                JOIN (
                    SELECT scan_id FROM scans
                    ORDER BY TRY_CAST(scanned_at AS TIMESTAMPTZ) DESC,
                             TRY_CAST(ingested_at AS TIMESTAMPTZ) DESC,
                             scan_id DESC
                    LIMIT 1
                ) latest ON w.scan_id = latest.scan_id;
                """
            )
            con_old.execute(
                "INSERT INTO scans VALUES "
                "('s1', '2026-01-01T00:00:00Z', ?, 'a.jsonl', '2026-01-01T00:00:01Z', '{}')",
                [pqcmap_cbom.__version__],
            )
            con_old.execute(
                "INSERT INTO wire_observations VALUES "
                "('s1', 'tls://a.lab:443', 'a.lab', '10.0.0.1', 443, 'a.lab', 'tls', "
                "'ok', 10, 'TLS 1.3', 'TLS_AES_256_GCM_SHA384', 'X25519', TRUE, 'ok', 10, "
                "'X25519MLKEM768', FALSE, 1200, 'ok', 'none', FALSE, NULL, NULL, NULL, "
                "'HYBRID_NIST', 'CLASSICAL_STRONG', 'CLASSICAL_STRONG', 'PARTIAL_KEX_ONLY', "
                "FALSE, '[]', '{}', TRUE)"
            )
            con_old.execute(
                "INSERT INTO cert_chain_entries VALUES "
                "('s1', 'tls://a.lab:443', 0, 512, 'sha256:' || repeat('a', 64), "
                "'sha256:' || repeat('b', 64), 'CN=a.lab', 'CN=CA', '[]', '01', "
                "'2026-01-01T00:00:00Z', '2027-01-01T00:00:00Z', 'RSA', 2048, NULL, NULL, "
                "'SHA256WithRSA', NULL, FALSE, FALSE)"
            )
            con_old.execute(
                "INSERT INTO cbom_assets VALUES "
                "('i1', 'b1', 'leaf', 'certificate', NULL, NULL, NULL, NULL, NULL, NULL, "
                "NULL, NULL, NULL, NULL, NULL, '[]', '{}')"
            )
        finally:
            con_old.close()

        # Open twice via connect() and verify migrated columns + v_latest_wire on BOTH opens.
        for _ in range(2):
            con = connect(db_file)
            try:
                assert con.execute(
                    "SELECT chain_diagnostics_json, quic_info_json FROM v_latest_wire"
                ).fetchone() == (None, None)
                assert con.execute(
                    "SELECT redacted FROM scans WHERE scan_id = 's1'"
                ).fetchone() == (False,)
                assert con.execute(
                    "SELECT is_ca, key_usage_json, eku_json "
                    "FROM cbom_assets WHERE import_id = 'i1'"
                ).fetchone() == (False, None, None)
                assert con.execute(
                    "SELECT key_usage_json, eku_json "
                    "FROM cert_chain_entries WHERE scan_id = 's1'"
                ).fetchone() == (None, None)
            finally:
                con.close()

    @staticmethod
    def _measure_cpu_pair(
        fn_15k, fn_60k, rounds: int = 5
    ) -> tuple[float, float, object]:
        """Measure paired 15 KiB vs 60 KiB CPU times via interleaved median-of-N."""
        s15: list[float] = []
        s60: list[float] = []
        last_out: object = None
        for _ in range(rounds):
            gc.collect()
            t0 = time.process_time()
            fn_15k()
            s15.append(time.process_time() - t0)
            gc.collect()
            t1 = time.process_time()
            last_out = fn_60k()
            s60.append(time.process_time() - t1)
        return statistics.median(s15), statistics.median(s60), last_out

    def test_b07_text_linear_scaling_and_scan_already_redacted(self) -> None:
        """Redactor.text() must run in O(N) time and support scan_already_redacted."""
        Redactor("b07-warm").text("a:0:: " * 64 + "1.2.3.4 " * 64)

        red_key = Redactor("b07-key")
        text_15k = "a:0:: " * 2500
        text_60k = "a:0:: " * 10000

        elapsed_15k, elapsed_60k, _ = self._measure_cpu_pair(
            lambda: red_key.text(text_15k),
            lambda: red_key.text(text_60k),
        )

        assert elapsed_60k < 0.100, f"60 KiB IPv6 prefix scan too slow: {elapsed_60k * 1000:.2f} ms"
        ratio = elapsed_60k / max(elapsed_15k, 1e-4)
        assert ratio < 5.0, (
            f"Non-linear scaling: 15KiB={elapsed_15k * 1000:.2f}ms, "
            f"60KiB={elapsed_60k * 1000:.2f}ms, ratio={ratio:.2f}x"
        )

        text_ipv4_60k = "1.2.3.4 " * 7500
        gc.collect()
        t2 = time.process_time()
        red_ipv4 = red_key.text(text_ipv4_60k)
        elapsed_ipv4 = time.process_time() - t2
        assert elapsed_ipv4 < 0.100, f"60 KiB IPv4 scan too slow: {elapsed_ipv4 * 1000:.2f} ms"
        assert "1.2.3.4" not in red_ipv4

        red = Redactor("b07-key")
        assert (
            red.text("dial 198.18.91.235:443", scan_already_redacted=True)
            == "dial 198.18.91.235:443"
        )
        assert red.text("dial 198.18.91.235:443") != "dial 198.18.91.235:443"
        assert "10.0.0.1" not in red.text("dial 10.0.0.1:443", scan_already_redacted=True)
        assert (
            red.text("peer [2001:db8::1]:443", scan_already_redacted=True)
            == "peer [2001:db8::1]:443"
        )
        assert "eth0" not in red.text("peer 2001:db8::1%eth0", scan_already_redacted=True)
        assert (
            red.text("tls://198.18.91.235:443", scan_already_redacted=True)
            == "tls://198.18.91.235:443"
        )

    def test_r3b_go_python_parity_and_60k_scaling(self) -> None:
        """Verify R3B-01/02/03 bit-for-bit Go <-> Python parity and O(N) 60 KiB scaling."""
        import time

        red = Redactor("test-key-v020")

        golden_vectors: list[tuple[str, str, str]] = [
            # R3B-01: <ipv6>:<ipv4> (zone-ID, IPv4-mapped, trailing groups, negative controls)
            (
                "r3b01_v6_full_colon_v4",
                "2001:4860:4860:0:0:0:0:8888:10.20.30.40",
                "2001:db8:e412:66cc:d45a:695:421:75de:198.18.91.235",
            ),
            (
                "r3b01_v6_zone_colon_v4",
                "fe80::1%eth0:10.20.30.40",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082:198.18.91.235",
            ),
            (
                "r3b01_v6_pct25zone_colon_v4",
                "fe80::1%25eth0:10.20.30.40",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082:198.18.91.235",
            ),
            (
                "r3b01_v4mapped_colon_v4",
                "::ffff:10.20.30.40:192.168.1.1",
                "2001:db8:2b38:bb6f:ec8a:7fa9:1e7e:cfc4:198.18.118.40",
            ),
            (
                "r3b01_v6_colon_v4_port",
                "2001:4860:4860:0:0:0:0:8888:10.20.30.40:8080",
                "2001:db8:e412:66cc:d45a:695:421:75de:198.18.91.235:8080",
            ),
            (
                "r3b01_v6_colon_v4_dot",
                "peer 2001:4860:4860:0:0:0:0:8888:10.20.30.40.",
                "peer 2001:db8:e412:66cc:d45a:695:421:75de:198.18.91.235.",
            ),
            (
                "r3b01_v6_embed_colon_v4",
                "2001:4860:4860:1:2:3:10.20.30.40:192.168.1.1",
                "2001:db8:b44c:1555:7bd9:8b6d:abe3:7304:198.18.118.40",
            ),
            (
                "r3b01_v6_trailcolon_v4",
                "fe80:::10.20.30.40",
                "2001:db8:725a:4d2:8a72:9e30:f797:1890:198.18.91.235",
            ),
            (
                "r3b01_v6_triplecolon_v4",
                ":::10.20.30.40",
                "2001:db8:c0eb:33f7:2fbc:f2c7:defd:b810:198.18.91.235",
            ),
            (
                "r3b01_v6_quadcolon_v4",
                "fe80::::10.20.30.40",
                "fe80::::198.18.91.235",
            ),
            (
                "r3b01_v6_5after_colon_v4",
                "fe80::1:2:3:4:5:10.20.30.40",
                "2001:db8:5605:1201:537f:2e82:6182:c417:198.18.91.235",
            ),
            (
                "r3b01_v6_6after_colon_v4",
                "::1:2:3:4:5:6:10.20.30.40",
                "2001:db8:e6c5:75c:c148:2a59:2d1d:a964:198.18.91.235",
            ),
            (
                "r3b01_v6_7after_colon_v4",
                "::1:2:3:4:5:6:7:10.20.30.40",
                "2001:db8:d2ea:abd5:fa4b:b58b:8ab8:53d3:198.18.91.235",
            ),
            (
                "r3b01_v6_fe80_6after_v4",
                "fe80::1:2:3:4:5:6:10.20.30.40",
                "2001:db8:d201:f983:d186:bca5:467b:ac0c:198.18.91.235",
            ),
            (
                "r3b01_v6_7grp_nov6_v4",
                "2001:4860:4860:1:2:3:4:10.20.30.40",
                "2001:4860:4860:1:2:3:4:198.18.91.235",
            ),
            (
                "r3b01_neg_ver_tail_12345",
                "2001:4860:4860::8888:12345.1",
                "2001:4860:4860::8888:12345.1",
            ),
            (
                "r3b01_neg_ver_tail_123",
                "fe80::1:2:123.1",
                "fe80::1:2:123.1",
            ),
            (
                "r3b01_neg_5octet",
                "2001:4860:4860:0:0:0:0:8888:10.20.30.40.50",
                "2001:4860:4860:0:0:0:0:8888:10.20.30.40.50",
            ),
            (
                "r3b01_neg_4digit_oct",
                "2001:4860:4860:0:0:0:0:8888:1000.20.30.40",
                "2001:4860:4860:0:0:0:0:8888:1000.20.30.40",
            ),
            (
                "r3b01_v6_invalid_oct_v4",
                "2001:4860:4860:0:0:0:0:8888:999.999.999.999",
                "2001:db8:e412:66cc:d45a:695:421:75de:999.999.999.999",
            ),
            (
                "r3b01_bracket_colon_v4",
                "[2001:4860:4860:0:0:0:0:8888]:10.20.30.40",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:198.18.91.235",
            ),
            (
                "r3b01_v6_alnum_port_colon_v4",
                "fe80::1:8888g:10.20.30.40",
                "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:redacted-394e78aa6e6e:198.18.91.235",
            ),
            (
                "r3b01_neg_alnum_port_colon_443",
                "fe80::1:8888g:443",
                "fe80::1:8888g:443",
            ),
            (
                "r3b01_neg_alnum_port_dot",
                "fe80::1:8888g.1",
                "fe80::1:8888g.1",
            ),
            # R3B-02: dash/underscore IPv6 ranges with >=2 trailing groups after ::
            (
                "r3b02_dash_range_2001",
                "2001:4860:4860::1:8888-2001:4860:4860::1:8844",
                "2001:db8:83d:3b63:c1eb:99d9:4fd:8ea4-2001:db8:d729:a98e:1658:e355:ded6:ba27",
            ),
            (
                "r3b02_dash_range_fe80",
                "fe80::1:1-fe80::1:2",
                "2001:db8:b966:58f7:44dc:a72b:42db:6f65-2001:db8:80c6:6f07:1ebd:780d:b60f:e0f0",
            ),
            (
                "r3b02_dash_range_dcolon",
                "::1:2-::1:3",
                "2001:db8:b613:91b0:9b66:73f7:d4ed:6530-2001:db8:6c53:e3cc:feac:e471:db:138c",
            ),
            (
                "r3b02_under_range_2001",
                "2001:4860:4860::1:8888_2001:4860:4860::1:8844",
                "2001:db8:83d:3b63:c1eb:99d9:4fd:8ea4_2001:db8:d729:a98e:1658:e355:ded6:ba27",
            ),
            (
                "r3b02_under_range_fe80",
                "fe80::1:1_fe80::1:2",
                "2001:db8:b966:58f7:44dc:a72b:42db:6f65_2001:db8:80c6:6f07:1ebd:780d:b60f:e0f0",
            ),
            (
                "r3b02_under_range_dcolon",
                "::1:2_::1:3",
                "2001:db8:b613:91b0:9b66:73f7:d4ed:6530_2001:db8:6c53:e3cc:feac:e471:db:138c",
            ),
            (
                "r3b02_dash_to_dcolon",
                "2001:4860:4860::1:8888-::1:3",
                "2001:db8:83d:3b63:c1eb:99d9:4fd:8ea4-2001:db8:6c53:e3cc:feac:e471:db:138c",
            ),
            (
                "r3b02_dash_to_v4mapped",
                "2001:4860:4860::1:8888-::ffff:10.20.30.40",
                "2001:db8:83d:3b63:c1eb:99d9:4fd:8ea4-2001:db8:2b38:bb6f:ec8a:7fa9:1e7e:cfc4",
            ),
            (
                "r3b02_dash_to_v4",
                "2001:4860:4860::1:8888-10.20.30.40",
                "2001:db8:83d:3b63:c1eb:99d9:4fd:8ea4-198.18.91.235",
            ),
            (
                "r3b02_under_to_v4",
                "2001:4860:4860::1:8888_10.20.30.40",
                "2001:db8:83d:3b63:c1eb:99d9:4fd:8ea4_198.18.91.235",
            ),
            (
                "r3b02_triple_dash_range",
                "2001:4860:4860::1:8888-2001:4860:4860::1:8844-2001:4860:4860::1:8800",
                "2001:db8:83d:3b63:c1eb:99d9:4fd:8ea4-"
                "2001:db8:d729:a98e:1658:e355:ded6:ba27-"
                "2001:db8:54cd:4bb7:4545:9bae:7b42:7e2c",
            ),
            (
                "r3b02_double_dash_range",
                "2001:4860:4860::1:8888--2001:4860:4860::1:8844",
                "2001:db8:83d:3b63:c1eb:99d9:4fd:8ea4--2001:db8:d729:a98e:1658:e355:ded6:ba27",
            ),
            (
                "r3b02_3trail_dash_range",
                "2001:4860:4860::1:2:3-2001:4860:4860::1:2:4",
                "2001:db8:1e6c:596a:5f62:7cfa:f230:5ae4-2001:db8:251e:1161:4ca4:c6a8:612d:95a9",
            ),
            (
                "r3b02_6trail_dash_range",
                "fe80::1:2:3:4:5:6-fe80::1:2:3:4:5:7",
                "2001:db8:d201:f983:d186:bca5:467b:ac0c-2001:db8:7bc4:7a5a:cd73:2a24:7e1d:b885",
            ),
            (
                "r3b02_dash_ver_tail",
                "fe80::1:2-12345.1",
                "2001:db8:80c6:6f07:1ebd:780d:b60f:e0f0-12345.1",
            ),
            (
                "r3b02_dash_colon_port",
                "fe80::1:2-secretcorp:443",
                "2001:db8:80c6:6f07:1ebd:780d:b60f:e0f0-secretcorp:443",
            ),
            (
                "r3b02_dash_foo_colon_v4",
                "fe80::1:2-foo:10.20.30.40",
                "2001:db8:80c6:6f07:1ebd:780d:b60f:e0f0-foo:198.18.91.235",
            ),
            (
                "r3b02_dash_foo_eof_colon",
                "fe80::1:2-foo:",
                "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:redacted-faabb0a6db9a:",
            ),
            (
                "r3b02_dash_foo_colon_sp",
                "fe80::1:2-foo: bar",
                "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:redacted-faabb0a6db9a: bar",
            ),
            (
                "r3b02_keep_dead_secretcorp",
                "2001:4860:4860::8888:dead-secretcorp",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-c310bf4043d7",
            ),
            (
                "r3b02_keep_cafe_secret",
                "2001:4860:4860::8888:cafe_secret",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-276b9d0df1ee",
            ),
            (
                "r3b02_dcolon_dead_secret",
                "::1:2:dead-secretcorp",
                "[2001:db8:b613:91b0:9b66:73f7:d4ed:6530]:redacted-c310bf4043d7",
            ),
            (
                "r3b02_trailing_dash",
                "fe80::1:2-",
                "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:redacted-9b6181a04f3e",
            ),
            (
                "r3b02_dash_to_full_v6_port",
                "fe80::1:2-2001:4860:4860:0:0:0:0:8888:443",
                "2001:db8:80c6:6f07:1ebd:780d:b60f:e0f0-[2001:db8:e412:66cc:d45a:695:421:75de]:443",
            ),
            (
                "r3b02_overlong_dash_v6",
                "1:2:3:4:5:6:7::8:9-2001:db8::1",
                "1:2:3:4:5:6:7::8:9-2001:db8:4a46:6c3:472a:d627:3bae:2b2d",
            ),
            (
                "r3b02_6before_2after_dash",
                "1:2:3:4:5:6::7:8-a",
                "[2001:db8:4dc7:fd1:252c:1157:cfb5:2807]:redacted-0110eef425ed",
            ),
            (
                "r3b02_dash_to_host",
                "2001:4860:4860::1:8888-host.corp.internal",
                "[2001:db8:abfc:c191:d02:8cae:6f1c:6a66]:host-1becb04b19d1be.redacted.local",
            ),
            # R3B-03: [0-9+.-]-prefixed URIs linear scanner parity
            (
                "r3b03_numdot_https",
                "1.https://api.corp.internal/v1/secret?token=s3cr3t#frag",
                "1.https://host-f6486ae3aa77a7.redacted.local/redacted/e1b81f5d0039"
                "?redacted-c18e86f85c6d=redacted-0b0eb62c1718#redacted-c04c451b6f3a",
            ),
            (
                "r3b03_ellipsis_https",
                "...https://api.corp.internal/secret",
                "...https://host-f6486ae3aa77a7.redacted.local/redacted/9920693ec054",
            ),
            (
                "r3b03_dash_https",
                "-https://api.corp.internal/secret",
                "-https://host-f6486ae3aa77a7.redacted.local/redacted/9920693ec054",
            ),
            (
                "r3b03_plus_https",
                "+https://api.corp.internal/secret",
                "+https://host-f6486ae3aa77a7.redacted.local/redacted/9920693ec054",
            ),
            (
                "r3b03_mixed_prefix_https",
                "0-9.https://api.corp.internal/secret",
                "0-9.https://host-f6486ae3aa77a7.redacted.local/redacted/9920693ec054",
            ),
            (
                "r3b03_foo_dash_https",
                "foo-https://api.corp.internal/secret",
                "foo-https://host-f6486ae3aa77a7.redacted.local/redacted/9920693ec054",
            ),
            (
                "r3b03_digits_only_scheme",
                "123://api.corp.internal/secret",
                "123://host-f6486ae3aa77a7.redacted.local/secret",
            ),
            (
                "r3b03_empty_scheme",
                "://api.corp.internal/secret",
                "://host-f6486ae3aa77a7.redacted.local/secret",
            ),
            ("r3b03_empty_tail_eof", "https://", "https://"),
            ("r3b03_empty_tail_space", "https:// foo", "https:// foo"),
            (
                "r3b03_1a_scheme",
                "1a://api.corp.internal/secret",
                "1a://host-f6486ae3aa77a7.redacted.local/redacted/9920693ec054",
            ),
            (
                "r3b03_multi_prefixed_uris",
                "1.http://a.corp/x 2-https://b.corp/y +ftp://c.corp/z ...ws://d.corp/w",
                "1.http://host-4645916a75b2a5.redacted.local/redacted/cf418809b27c "
                "2-https://host-01da18fcc128b0.redacted.local/redacted/9d9776d1f45a "
                "+ftp://host-4e1248414b06e2.redacted.local/redacted/6eb6cf9455e1 "
                "...ws://host-9f49ad7734637e.redacted.local/redacted/3d3c6bee3994",
            ),
            (
                "r3b03_unicode_prefix_https",
                "\u00e9https://api.corp.internal/secret",
                "\u00e9https://host-f6486ae3aa77a7.redacted.local/redacted/9920693ec054",
            ),
            (
                "r3b03_nbsp_in_uri",
                "https://api.corp.internal/v1/secret\u00a0tail",
                "https://host-f6486ae3aa77a7.redacted.local/redacted/a71f8ac3fecb",
            ),
            (
                "r3b03_vtab_in_uri",
                "https://api.corp.internal/v1/secret\x0bnext",
                "https://host-f6486ae3aa77a7.redacted.local/redacted/c5884fde4bfd",
            ),
            (
                "r3b03_nested_uri_query",
                "https://foo.corp/a?next=https://bar.corp/b",
                "https://host-790928f62097ad.redacted.local/redacted/a25b7a67fa49"
                "?redacted-f6fd35553110=redacted-6b720f656e93",
            ),
            (
                "r3b03_adjacent_quoted_uris",
                '"https://api.corp.internal/a""https://api.corp.internal/b"',
                '"https://host-f6486ae3aa77a7.redacted.local/redacted/a25b7a67fa49"'
                '"https://host-f6486ae3aa77a7.redacted.local/redacted/cc31a508c485"',
            ),
            (
                "r3b03_paren_numdot_uri",
                "(1.https://api.corp.internal/v1/secret).",
                "(1.https://host-f6486ae3aa77a7.redacted.local/redacted/e1b81f5d0039).",
            ),
            (
                "r3b03_012_ab_scheme",
                "0.1+2-a+b://api.corp.internal/secret",
                "0.1+2-a+b://host-f6486ae3aa77a7.redacted.local/redacted/9920693ec054",
            ),
            (
                "r3b03_colon_bar_scheme",
                "foo:bar://api.corp.internal/secret",
                "foo:bar://host-f6486ae3aa77a7.redacted.local/redacted/9920693ec054",
            ),
        ]

        for name, raw, expected in golden_vectors:
            got = red.text(raw)
            assert got == expected, f"{name}: got {got!r}, want {expected!r}"
            if name != "r3b02_dash_to_host":
                assert red.text(got, scan_already_redacted=True) == got, f"{name}: 2-pass drift"

        # 60 KiB O(N) scaling guards for R3B-02 IPv6 dash lookahead and R3B-03 URI scanner.
        red.text("warmup fe80::1:1-fe80::1:2 1.https://api.corp.internal/s")

        # Ratio check (15 KiB vs 60 KiB) on IPv6 dash ranges and URI prefix runs.
        for label, p15k, p60k in (
            ("v6_dash_repeat", "fe80::1:1-" * 1500, "fe80::1:1-" * 6000),
            ("v6_dash_aaaa", "fe80::1:1-aaaa" * 1000, "fe80::1:1-aaaa" * 4000),
            (
                "uri_1a_prefix",
                "1a" * 7500 + " http://api.corp.internal/s",
                "1a" * 30000 + " http://api.corp.internal/s",
            ),
            (
                "uri_1a_nospace",
                "1a" * 7500 + "http://api.corp.internal/s",
                "1a" * 30000 + "http://api.corp.internal/s",
            ),
        ):
            dt15, dt60, raw_out60 = self._measure_cpu_pair(
                lambda p=p15k: red.text(p),
                lambda p=p60k: red.text(p),
            )
            out60 = str(raw_out60)
            assert dt60 < 0.100, f"{label} 60 KiB too slow: {dt60 * 1000:.2f} ms"
            ratio = dt60 / max(dt15, 1e-4)
            assert ratio < 5.0, (
                f"{label} non-linear scaling: 15KiB={dt15 * 1000:.2f}ms, "
                f"60KiB={dt60 * 1000:.2f}ms, ratio={ratio:.2f}x"
            )
            if "api.corp.internal" in p60k:
                assert "api.corp.internal" not in out60
            if label == "v6_dash_repeat":
                assert "fe80" not in out60

        # Single-shot 60 KiB adversarial dash-tail & empty-URI-tail checks (< 100 ms each).
        for label, payload in (
            ("v6_dash_60k_a", "::1:1-" + "a" * 60000),
            ("v6_dash_60k_a_colon", "::1:1-" + "a" * 60000 + ":1"),
            ("v6_dash_repeat_plus_a", "::1:1-" * 6000 + "a" * 30000),
            ("v6_overlong_dash_60k", "1:2:3:4:5:6:7::8:9-" + "a" * 60000 + ":1"),
            ("uri_empty_tail_60k", "a" * 30000 + ":// " + "a" * 30000 + ":// "),
        ):
            gc.collect()
            t0 = time.process_time()
            red.text(payload)
            dt = time.process_time() - t0
            assert dt < 0.100, f"{label} 60 KiB too slow: {dt * 1000:.2f} ms"

    def test_r4b_zone_and_port_range_parity(self) -> None:
        """Verify R4B-01/R4B-02 bit-for-bit Go <-> Python parity and O(N) 60 KiB scaling."""
        import hashlib
        import time

        red = Redactor("test-key-v020")

        golden_vectors: list[tuple[str, str, str]] = [
            (
                "r4b01_zone_dash_v6",
                "fe80::1%eth0-fe80::2",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082-2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r4b01_zone_under_v6",
                "fe80::1%eth0_fe80::2",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082_2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r4b01_pct25_dash_pct25",
                "fe80::1%25eth0-fe80::2%25eth1",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082-2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r4b01_zone_vlan_dash_v6",
                "fe80::1%eth0.100-fe80::2%eth0.200",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082-2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r4b01_zone_dash_v4",
                "fe80::1%eth0-10.20.30.40",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082-198.18.91.235",
            ),
            (
                "r4b01_zone_under_v4",
                "fe80::1%eth0_10.20.30.40",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082_198.18.91.235",
            ),
            (
                "r4b01_zone_vlan_dash_v4",
                "fe80::1%eth0.100-10.20.30.40",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082-198.18.91.235",
            ),
            (
                "r4b01_zone_hyphen_dash_v6",
                "fe80::1%br-lan-fe80::2%br-lan",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082-2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r4b01_zone_dash_v4_port",
                "fe80::1%eth0-10.20.30.40:8080",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082-198.18.91.235:8080",
            ),
            (
                "r4b01_zone_dash_v4_dash_v6",
                "fe80::1%eth0-10.20.30.40-fe80::2",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082-198.18.91.235-"
                "2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r4b01_zone_dash_8grp_v6",
                "fe80::1%eth0-2001:4860:4860:1:2:3:4:8844",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082-2001:db8:7f7:3e38:55ec:fb37:9334:98fa",
            ),
            (
                "r4b01_zone_under_dcolon",
                "fe80::1%eth0_::1",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082_2001:db8:6c72:3506:43ee:43b3:cfaa:72b1",
            ),
            (
                "r4b01_zone_under_bracket_v6",
                "fe80::1%eth0_[fe80::2]",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082_[2001:db8:dc31:17b1:8190:854a:bd5f:325f]",
            ),
            (
                "r4b01_zone_dot_fe80",
                "fe80::1%eth0.fe80::2",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082.2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r4b01_zone_dot_2001",
                "fe80::1%eth0.2001:4860::8888",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082.2001:db8:c7a1:9abd:4ebd:9c04:eb95:bafd",
            ),
            (
                "r4b01_zone_dot_v4_no_leak",
                "fe80::1%eth0.10.20.30.40",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082",
            ),
            (
                "r4b01_zone_bracket_embed_v4",
                "[fe80::1%eth0-10.20.30.40]",
                "[2001:db8:6565:32d4:e733:8872:7ca9:7082-198.18.91.235]",
            ),
            (
                "r4b01_zone_port_dash_v6",
                "fe80::1%eth0.100:443-fe80::2%eth0.200:8443",
                "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:443-"
                "[2001:db8:dc31:17b1:8190:854a:bd5f:325f]:8443",
            ),
            (
                "r4b01_pos_zone_vlan",
                "fe80::1%eth0.100",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082",
            ),
            (
                "r4b01_pos_zone_hyphen",
                "fe80::1%br-lan",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082",
            ),
            (
                "r4b01_pos_zone_hyphen_vlan",
                "fe80::1%br-lan.100",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082",
            ),
            (
                "r4b01_pos_zone_under",
                "fe80::1%eth0_1",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082",
            ),
            (
                "r4b01_pos_zone_pct25",
                "fe80::1%25eth0",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082",
            ),
            (
                "r4b02_bport_dash_8grp",
                "[2001:4860:4860::8888]:443-2001:4860:4860:1:2:3:4:8844",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:443-"
                "2001:db8:7f7:3e38:55ec:fb37:9334:98fa",
            ),
            (
                "r4b02_uport_dash_8grp",
                "2001:4860:4860:0:0:0:0:8888:443-2001:4860:4860:1:2:3:4:8844",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:443-"
                "2001:db8:7f7:3e38:55ec:fb37:9334:98fa",
            ),
            (
                "r4b02_uport_65535_dash_fe80",
                "fe80::1:65535-fe80::2",
                "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:65535-"
                "2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r4b02_uport_65535_under_fe80",
                "fe80::1:65535_fe80::2",
                "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:65535_"
                "2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r4b02_uport_8grp_dash_v4",
                "2001:4860:4860:0:0:0:0:8888:443-10.20.30.40",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:443-198.18.91.235",
            ),
            (
                "r4b02_bport_dash_v4",
                "[2001:4860:4860::8888]:443-10.20.30.40",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:443-198.18.91.235",
            ),
            (
                "r4b02_bport_under_bport",
                "[2001:4860:4860::8888]:443_[2001:4860:4860::8844]:8443",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:443_"
                "[2001:db8:bbdd:3b52:da21:8827:9f1b:40e1]:8443",
            ),
            (
                "r4b02_bport_dash_bport",
                "[2001:4860:4860::8888]:443-[2001:4860:4860::8844]:8443",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:443-"
                "[2001:db8:bbdd:3b52:da21:8827:9f1b:40e1]:8443",
            ),
            (
                "r4b02_bport_badport_dash_v4",
                "[2001:4860:4860::8888]:dead-secretcorp-10.20.30.40",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-c310bf4043d7-198.18.91.235",
            ),
            (
                "r4b02_bport_badport_dash_v6",
                "[2001:4860:4860::8888]:dead-secretcorp-2001:4860:4860::8844",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-c310bf4043d7-"
                "2001:db8:bbdd:3b52:da21:8827:9f1b:40e1",
            ),
            (
                "r4b02_uport_badport_colon_v4",
                "2001:4860:4860:0:0:0:0:8888:dead-secretcorp:10.20.30.40",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-c310bf4043d7:198.18.91.235",
            ),
            (
                "r4b02_bport_colon_v6",
                "[2001:4860:4860::8888]:2001:4860:4860:1:2:3:4:8844",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:2001:db8:7f7:3e38:55ec:fb37:9334:98fa",
            ),
            (
                "r4b02_triple_chain",
                "2001:4860:4860:0:0:0:0:8888:443-2001:4860:4860:0:0:0:0:8844:8443-10.20.30.40",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:443-"
                "[2001:db8:bbdd:3b52:da21:8827:9f1b:40e1]:8443-198.18.91.235",
            ),
            (
                "r4b02_invalid_5hex_dash_fe80",
                "fe80::12345-fe80::2",
                "fe80::12345-2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r4b02_pos_bport_bad",
                "[2001:4860:4860::8888]:443-secretcorp",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-db18c524216a",
            ),
            (
                "r4b02_pos_uport_bad_dash",
                "2001:4860:4860::8888:dead-secretcorp",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-c310bf4043d7",
            ),
            (
                "r4b02_pos_uport_bad_under",
                "2001:4860:4860::8888:cafe_secret",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-276b9d0df1ee",
            ),
            (
                "r4b02_pos_bport_bad_colon_err",
                "[2001:4860:4860::8888]:badport:error",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-01d2cd76bba9:error",
            ),
        ]

        for name, raw, expected in golden_vectors:
            got = red.text(raw)
            assert got == expected, f"{name}: got {got!r}, want {expected!r}"
            assert red.text(got, scan_already_redacted=True) == got, f"{name}: 2-pass drift"

        left_ips = [
            "fe80::1%eth0",
            "fe80::1%25eth0",
            "fe80::1%eth0.100",
            "fe80::1%br-lan",
            "fe80::1%eth0_1",
            "[2001:4860:4860::8888]:443",
            "[fe80::1%eth0]:443",
            "2001:4860:4860:0:0:0:0:8888:443",
            "fe80::1:65535",
            "2001:4860:4860::1:8888",
        ]
        seps = ("-", "_", "--", "__")
        right_ips = [
            "fe80::2",
            "fe80::2%eth1",
            "fe80::2%25eth1",
            "2001:4860:4860:1:2:3:4:8844",
            "2001:4860:4860::8844",
            "[2001:4860:4860::8844]:8443",
            "::1",
            "10.20.30.40",
            "10.20.30.40:8080",
        ]
        sensitive = ("fe80", "eth0", "eth1", "br-lan", "2001:4860", "8888", "8844", "10.20.30.40")
        expected_digest = "935bea38d882fffa7b5ac5d41af3deec564116fd7184004ccd316bf16770204d"

        hasher = hashlib.sha256()
        for li in left_ips:
            for sep in seps:
                for ri in right_ips:
                    raw = f"{li}{sep}{ri}"
                    out = red.text(raw)
                    for s in sensitive:
                        if s in raw:
                            assert s not in out, f"Leak '{s}' in {raw!r} -> {out!r}"
                    assert red.text(out, scan_already_redacted=True) == out, (
                        f"2-pass drift on {raw!r}"
                    )
                    hasher.update(f"{raw}\x00{out}\n".encode())
        assert hasher.hexdigest() == expected_digest

        red.text("warmup fe80::1:1-fe80::1:2")

        for label, payload in (
            ("v6_dash_60k_a", "fe80::1%eth0-" + "a" * 60000),
            ("v6_dash_60k_a_colon", "[::1]:443-" + "a" * 60000),
            ("v6_dash_repeat", "fe80::1%eth0-" * 4000),
            ("v6_dash_repeat_bracket", "[::1]:443-" * 4000),
            ("v6_dash_60k_a_trail", "fe80::1%eth0-" + "a" * 60000 + "::2"),
            ("v6_dash_60k_bracket", "[::1]:443-[" + "a" * 60000),
        ):
            gc.collect()
            t0 = time.process_time()
            out = red.text(payload)
            dt = time.process_time() - t0
            assert dt < 0.100, f"{label} 60 KiB too slow: {dt * 1000:.2f} ms"
            if label == "v6_dash_repeat":
                assert "fe80" not in out
                assert "eth0" not in out
            if label == "v6_dash_repeat_bracket":
                assert "::1" not in out


class TestRound6ColonAndPct25Parity:
    def test_r5b_colon_and_pct25_parity(self) -> None:
        import hashlib
        import time

        red = Redactor("test-key-v020")

        # Part 1: Exact golden table
        golden_vectors = [
            (
                "r5b01_zone_colon_v6",
                "fe80::1%eth0:fe80::2",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082:2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r5b01_zone_colon_2001",
                "fe80::1%eth0:2001:4860:4860::8888",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082:2001:db8:e412:66cc:d45a:695:421:75de",
            ),
            (
                "r5b01_brlan_colon_brlan",
                "fe80::1%br-lan:fe80::2%br-lan",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082:2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r5b01_eth0dst_colon_v6",
                "fe80::1%eth0-dst:fe80::2",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082:2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r5b01_v4mapped_colon_v6",
                "::ffff:10.20.30.40:fe80::2",
                "2001:db8:2b38:bb6f:ec8a:7fa9:1e7e:cfc4:2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r5b01_uport65535_colon_v6",
                "fe80::1:65535:fe80::2",
                "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:65535:2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r5b01_zone_port_timeout",
                "fe80::1%eth0:443:timeout",
                "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:443:timeout",
            ),
            (
                "r5b01_zone_port_eof",
                "fe80::1%eth0:443:eof",
                "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:443:eof",
            ),
            (
                "r5b01_v4mapped_port_timeout",
                "::ffff:10.20.30.40:443:timeout",
                "[2001:db8:2b38:bb6f:ec8a:7fa9:1e7e:cfc4]:443:timeout",
            ),
            (
                "r5b01_uport65535_timeout",
                "fe80::1:65535:timeout",
                "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:65535:timeout",
            ),
            (
                "r5b01_zone_badport_timeout",
                "fe80::1%eth0:badport:timeout",
                "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:redacted-01d2cd76bba9:timeout",
            ),
            (
                "r5b01_zone_vlan_colon_8grp",
                "fe80::1%eth0.100:2001:4860:4860:1:2:3:4:8844",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082:2001:db8:7f7:3e38:55ec:fb37:9334:98fa",
            ),
            (
                "r5b01_zone_vlan_port_colon_8grp",
                "fe80::1%eth0.100:443:2001:4860:4860:1:2:3:4:8844",
                "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:443:2001:db8:7f7:3e38:55ec:fb37:9334:98fa",
            ),
            (
                "r5b01_zone_port_colon_8grp_port",
                "fe80::1%eth0:443:2001:4860:4860:1:2:3:4:8844:8443",
                "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:443:[2001:db8:7f7:3e38:55ec:fb37:9334:98fa]:8443",
            ),
            (
                "r5b01_bport_colon_8grp_port",
                "[2001:4860:4860::8888]:443:2001:4860:4860:1:2:3:4:8844:8443",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:443:[2001:db8:7f7:3e38:55ec:fb37:9334:98fa]:8443",
            ),
            (
                "r5b01_bport_colon_8grp",
                "[2001:4860:4860::8888]:443:2001:4860:4860:1:2:3:4:8844",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:443:2001:db8:7f7:3e38:55ec:fb37:9334:98fa",
            ),
            (
                "r5b01_bport_colon_6grp_v4",
                "[2001:4860:4860::8888]:443:2001:4860:4860:1:2:3:10.20.30.40",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:443:2001:db8:b44c:1555:7bd9:8b6d:abe3:7304",
            ),
            (
                "r5b01_bport_colon_7grp_comp",
                "[2001:4860:4860::8888]:443:fe80::1:2:3:4:5:6",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:443:2001:db8:d201:f983:d186:bca5:467b:ac0c",
            ),
            (
                "r5b01_bport_colon_v6_unchanged",
                "[2001:4860:4860::8888]:2001:4860:4860:1:2:3:4:8844",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:2001:db8:7f7:3e38:55ec:fb37:9334:98fa",
            ),
            (
                "r5b01_neg_alnum_port_colon_443",
                "fe80::1:8888g:443",
                "fe80::1:8888g:443",
            ),
            (
                "r5b01_neg_9grp_deadbeef",
                "dead:beef:1:2:3:4:5:6:0::",
                "dead:beef:1:2:3:4:5:6:0::",
            ),
            (
                "r5b01_neg_10grp",
                "1:2:3:4:5:6:7:8:9:10",
                "1:2:3:4:5:6:7:8:9:10",
            ),
            (
                "r5b02_bare_pct25",
                "fe80::1%25",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082",
            ),
            (
                "r5b02_bracket_pct25_port",
                "[fe80::1%25]:443",
                "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:443",
            ),
            (
                "r5b02_2001_pct25",
                "2001:4860:4860::8888%25",
                "2001:db8:e412:66cc:d45a:695:421:75de",
            ),
            (
                "r5b02_2001_pct25_port",
                "2001:4860:4860::8888%25:443",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:443",
            ),
            (
                "r5b02_pct25_pct_eth0",
                "fe80::1%25%eth0",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082",
            ),
            (
                "r5b02_bracket_pct25_pct_eth0_port",
                "[fe80::1%25%eth0]:443",
                "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:443",
            ),
            (
                "r5b02_pct25_dash_v6",
                "fe80::1%25-fe80::2",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082-2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r5b02_pct25_dash_v4",
                "fe80::1%25-10.20.30.40",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082-198.18.91.235",
            ),
            (
                "r5b02_pct25_under_bracket",
                "fe80::1%25_[fe80::2]",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082_[2001:db8:dc31:17b1:8190:854a:bd5f:325f]",
            ),
            (
                "r5b02_pct25_colon_v6",
                "fe80::1%25:fe80::2",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082:2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r5b02_pct25_port_timeout",
                "fe80::1%25:443:timeout",
                "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:443:timeout",
            ),
            (
                "r5b02_pct2525",
                "fe80::1%2525",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082",
            ),
            (
                "r5b02_pct25eth0",
                "fe80::1%25eth0",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082",
            ),
            (
                "r5b02_pct_eth0_pct20",
                "fe80::1%eth0%201",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082",
            ),
            (
                "r5b02_dbl_pct_eth0",
                "fe80::1%%eth0",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082",
            ),
            (
                "r5b02_uri_pct25",
                "https://[fe80::1%25]:443/secret",
                "https://[2001:db8:6565:32d4:e733:8872:7ca9:7082]:443/redacted/9920693ec054",
            ),
            (
                "r5b02_uri_pct25_pct_eth0",
                "https://[fe80::1%25%eth0]:443/secret",
                "https://[2001:db8:6565:32d4:e733:8872:7ca9:7082]:443/redacted/9920693ec054",
            ),
            (
                "r5b03_bport_bad_dot_digit",
                "[2001:4860:4860::8888]:443-secretcorp.1",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-db18c524216a.1",
            ),
            (
                "r5b03_bport_ver_tail",
                "[2001:4860:4860::8888]:443.1",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:443.1",
            ),
            (
                "r5b03_bport_v4_zero",
                "[2001:4860:4860::8888]:0.20.30.40",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:198.19.8.86",
            ),
        ]

        for name, raw, expected in golden_vectors:
            got = red.text(raw)
            assert got == expected, f"{name}: got {got!r}, want {expected!r}"
            assert red.text(got, scan_already_redacted=True) == got, (
                f"{name}: 2-pass drift"
            )

        # Part 2: Direct ipv6("%25") correlation & scan_already_redacted=True
        base_v6 = red.ipv6("fe80::1")
        pct25_inputs = [
            "fe80::1%25",
            "[fe80::1%25]",
            "fe80::1%2525",
            "fe80::1%25eth0",
            "fe80::1%25%eth0",
            "fe80::1%%eth0",
            "fe80::1%eth0%201",
        ]
        for s in pct25_inputs:
            assert red.ipv6(s) == base_v6, f"ipv6({s!r}) != base"
            assert red.ip(s) == base_v6, f"ip({s!r}) != base"

        scan_input = "2001:db8::1%25"
        expected_scan = "2001:db8:4a46:6c3:472a:d627:3bae:2b2d"
        pass1 = red.text(scan_input, scan_already_redacted=True)
        assert pass1 == expected_scan, f"pass1 mismatch: {pass1!r}"
        pass2 = red.text(pass1, scan_already_redacted=True)
        assert pass2 == pass1, "2-pass drift on scan_already_redacted"
        assert red.ip_for_scan(scan_input, scan_already_redacted=True) == expected_scan

        # Part 3: Shared 180-case colon-delimited Cartesian parity corpus
        left_ips = [
            "fe80::1%eth0",
            "fe80::1%25",
            "fe80::1%25eth0",
            "fe80::1%25%eth0",
            "fe80::1%br-lan",
            "fe80::1%eth0-dst",
            "fe80::1%eth0.100",
            "fe80::1%cafe",
            "::ffff:10.20.30.40",
            "fe80::1:65535",
            "fe80::1%eth0:443",
            "fe80::1%25:443",
            "::ffff:10.20.30.40:443",
            "[2001:4860:4860::8888]:443",
            "[fe80::1%25]:443",
        ]
        right_items = [
            "fe80::2",
            "fe80::2%br-lan",
            "fe80::2%25",
            "fe80::2%25%eth1",
            "2001:4860:4860::8888",
            "2001:4860:4860:1:2:3:4:8844",
            "2001:4860:4860:1:2:3:4:8844:8443",
            "[2001:4860:4860::8844]:8443",
            "::ffff:192.168.1.1",
            "10.20.30.40",
            "timeout",
            "eof",
        ]
        sensitive = (
            "fe80",
            "eth0",
            "eth1",
            "br-lan",
            "dst",
            "2001:4860",
            "8888",
            "8844",
            "10.20.30.40",
            "192.168.1.1",
            "%25",
            "ffff",
        )
        expected_digest = "3a090f0a865891cc27e846a41c92a657a33178c9e30bb49afa1ccca414200e8d"

        hasher = hashlib.sha256()
        for li in left_ips:
            for ri in right_items:
                raw = f"{li}:{ri}"
                out = red.text(raw)
                for s in sensitive:
                    if s in raw:
                        assert s not in out, f"Leak '{s}' in {raw!r} -> {out!r}"
                assert red.text(out, scan_already_redacted=True) == out, (
                    f"2-pass drift on {raw!r}"
                )
                hasher.update(f"{raw}\x00{out}\n".encode())
        assert hasher.hexdigest() == expected_digest

        # Part 4: 60 KiB O(N) scaling guards
        red.text("warmup fe80::1:1-fe80::1:2")

        payloads = [
            ("pct_60k", "fe80::1" + "%" * 60000, ("fe80",)),
            (
                "zone_pct_60k",
                "fe80::1%eth0" + "%" * 60000,
                ("fe80", "eth0"),
            ),
            (
                "colon_zone_pairs",
                "fe80::1%eth0:" * 4000,
                ("fe80", "eth0"),
            ),
            (
                "colon_pct25_pairs",
                "fe80::1%25:" * 4500,
                ("fe80", "%25"),
            ),
            (
                "colon_bport_8grp",
                "[2001:4860:4860::8888]:443:" * 2200,
                ("2001:4860", "8888"),
            ),
            (
                "colon_65535_pairs",
                "fe80::1:65535:" * 4000,
                ("fe80",),
            ),
            (
                "colon_9grp_overlong",
                "443:2001:4860:4860:1:2:3:4:8844:" * 1800,
                (),
            ),
        ]

        for label, payload, sensitive_check in payloads:
            gc.collect()
            t0 = time.process_time()
            out = red.text(payload)
            dt = time.process_time() - t0
            assert dt < 0.100, f"{label} 60 KiB too slow: {dt * 1000:.2f} ms"
            for s in sensitive_check:
                assert s not in out, f"Leak '{s}' in {label}"


class TestRound6BParity:
    """Round 6B: zone, percent, bracket, and overlong IPv6 parity gates."""

    def test_r6b_parity(self) -> None:
        import hashlib
        import time

        red = Redactor("test-key-v020")

        # Part 1: Exact golden table (41 vectors)
        golden_vectors: list[tuple[str, str, str]] = [
            (
                "r6b01_zone_under_1_comp7",
                "fe80::1%eth0_1:fe80::1:2:3:4:5:6",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082"
                ":2001:db8:d201:f983:d186:bca5:467b:ac0c",
            ),
            (
                "r6b01_zone_br1_8grp_port",
                "fe80::1%br-1:2a00:1450:4001:1:2:3:4:200e:8443",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082"
                ":[2001:db8:81a1:eba0:77de:18ff:8c86:e624]:8443",
            ),
            (
                "r6b01_zone_under_1_6grp_v4",
                "fe80::1%eth0_1:2a00:1450:4001:1:2:3:10.20.30.40",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082"
                ":2001:db8:1e77:c64e:78be:2374:4e54:ec8a",
            ),
            (
                "r6b01_zone_under_1_8grp",
                "fe80::1%eth0_1:2a00:1450:4001:1:2:3:4:8844",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082"
                ":2001:db8:8801:bb79:fdea:dd9e:eef8:9229",
            ),
            (
                "r6b01_zone_under_1_port_comp6",
                "fe80::1%eth0_1:443:fe80::1:2:3:4:5",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082"
                ":2001:db8:8bf4:ead8:8f0:cc1:c984:b489",
            ),
            (
                "r6b01_zone_dot_emptyport_overlong",
                "fe80::1%eth0.100::1:2:3:4:5:6:7",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082::1:2:3:4:5:6:7",
            ),
            (
                "r6b01_zone_pct_1_comp7",
                "fe80::1%eth0%1:fe80::1:2:3:4:5:6",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082"
                ":2001:db8:d201:f983:d186:bca5:467b:ac0c",
            ),
            (
                "r6b01_bport_node1_comp7",
                "[2001:4860:4860::8888]:node-1:fe80::1:2:3:4:5:6",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-bc2cf00c0a8a"
                ":2001:db8:d201:f983:d186:bca5:467b:ac0c",
            ),
            (
                "r6b01_bport_node1_8grp_port",
                "[2001:4860:4860::8888]:node-1:2a00:1450:4001:1:2:3:4:200e:8443",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-bc2cf00c0a8a"
                ":[2001:db8:81a1:eba0:77de:18ff:8c86:e624]:8443",
            ),
            (
                "r6b01_bport_node1_8grp",
                "[2001:4860:4860::8888]:node-1:2a00:1450:4001:1:2:3:4:8844",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-bc2cf00c0a8a"
                ":2001:db8:8801:bb79:fdea:dd9e:eef8:9229",
            ),
            (
                "r6b01_bport_443_1_comp7",
                "[2001:4860:4860::8888]:443-1:fe80::1:2:3:4:5:6",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-c1471582ff3b"
                ":2001:db8:d201:f983:d186:bca5:467b:ac0c",
            ),
            (
                "r6b01_bport_443_1_8grp_port",
                "[2001:4860:4860::8888]:443-1:2a00:1450:4001:1:2:3:4:200e:8443",
                "[2001:db8:e412:66cc:d45a:695:421:75de]:redacted-c1471582ff3b"
                ":[2001:db8:81a1:eba0:77de:18ff:8c86:e624]:8443",
            ),
            (
                "r6b01_preserve_zone_dash_8grp",
                "fe80::1%eth0-2001:4860:4860:1:2:3:4:8844",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082"
                "-2001:db8:7f7:3e38:55ec:fb37:9334:98fa",
            ),
            (
                "r6b02_bracket_tcolon_hex",
                "[2001:4860:4860::8888]:::abcd:ef01:2345:6789",
                "[2001:db8:e412:66cc:d45a:695:421:75de]"
                ":2001:db8:93c9:9c11:58ed:ad6a:c7c4:2a6f",
            ),
            (
                "r6b02_bracket_tcolon_v4map",
                "[2001:4860:4860::8888]:::ffff:10.20.30.40",
                "[2001:db8:e412:66cc:d45a:695:421:75de]"
                ":2001:db8:2b38:bb6f:ec8a:7fa9:1e7e:cfc4",
            ),
            (
                "r6b02_bracket_tcolon_loopback",
                "[2001:4860:4860::8888]:::1",
                "[2001:db8:e412:66cc:d45a:695:421:75de]"
                ":2001:db8:6c72:3506:43ee:43b3:cfaa:72b1",
            ),
            (
                "r6b02_zone_under_tcolon_hex",
                "fe80::1%eth0_:::abcd:ef01:2345:6789",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082"
                ":2001:db8:93c9:9c11:58ed:ad6a:c7c4:2a6f",
            ),
            (
                "r6b02_neg_pos0_tcolon_v4",
                ":::10.20.30.40",
                "2001:db8:c0eb:33f7:2fbc:f2c7:defd:b810:198.18.91.235",
            ),
            (
                "r6b02_neg_fe80_qcolon_v4",
                "fe80::::10.20.30.40",
                "fe80::::198.18.91.235",
            ),
            (
                "r6b02_neg_bracket_qcolon_1",
                "[2001:4860:4860::8888]::::1",
                "[2001:db8:e412:66cc:d45a:695:421:75de]::::1",
            ),
            (
                "r6b03_zone_port_dot1",
                "fe80::1%eth0:443.1",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082:443.1",
            ),
            (
                "r6b03_zone_badport_dot1",
                "fe80::1%eth0:443-secretcorp.1",
                "[2001:db8:6565:32d4:e733:8872:7ca9:7082]:redacted-db18c524216a.1",
            ),
            (
                "r6b03_pct25_port_dot1",
                "fe80::1%25:443.1",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082:443.1",
            ),
            (
                "r6b03_v4map_port_dot1",
                "::ffff:10.20.30.40:443.1",
                "2001:db8:2b38:bb6f:ec8a:7fa9:1e7e:cfc4:443.1",
            ),
            (
                "r6b03_v4map_badport_dot1",
                "::ffff:10.20.30.40:443-secretcorp.1",
                "[2001:db8:2b38:bb6f:ec8a:7fa9:1e7e:cfc4]:redacted-db18c524216a.1",
            ),
            (
                "r6b03_neg_bare_port_dot1",
                "2001:4860:4860::8888:12345.1",
                "2001:4860:4860::8888:12345.1",
            ),
            (
                "r6b03_neg_bare_3grp_dot1",
                "fe80::1:2:123.1",
                "fe80::1:2:123.1",
            ),
            (
                "r6b03_neg_v4map_5octet",
                "::ffff:10.20.30.40.50",
                "::ffff:10.20.30.40.50",
            ),
            (
                "r6b04_zone_pct_8grp",
                "fe80::1%eth0%2001:4860:4860:1:2:3:4:8844",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082"
                "%2001:db8:7f7:3e38:55ec:fb37:9334:98fa",
            ),
            (
                "r6b04_pct25_pct_8grp",
                "fe80::1%25%2001:4860:4860:1:2:3:4:8844",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082"
                "%2001:db8:7f7:3e38:55ec:fb37:9334:98fa",
            ),
            (
                "r6b04_pct25_pct_fe80",
                "fe80::1%25%fe80::2",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082"
                "%2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r6b04_zone_pct_fe80",
                "fe80::1%eth0%fe80::2",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082"
                "%2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r6b04_bare_pct_8grp",
                "fe80::1%2001:4860:4860:1:2:3:4:8844",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082"
                "%2001:db8:7f7:3e38:55ec:fb37:9334:98fa",
            ),
            (
                "r6b04_bare_pct_fe80",
                "fe80::1%fe80::2",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082"
                "%2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r6b04_dblpct_fe80",
                "fe80::1%%fe80::2",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082"
                "%%2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r6b04_zone_dblpct_8grp",
                "fe80::1%eth0%%2001:4860:4860:1:2:3:4:8844",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082"
                "%%2001:db8:7f7:3e38:55ec:fb37:9334:98fa",
            ),
            (
                "r6b04_preserve_pct25_pct_eth0",
                "fe80::1%25%eth0",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082",
            ),
            (
                "r6b04_preserve_dblpct_eth0",
                "fe80::1%%eth0",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082",
            ),
            (
                "r6b04_preserve_eth0_pct201",
                "fe80::1%eth0%201",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082",
            ),
            (
                "r6b04_preserve_cafe_colon_fe80",
                "fe80::1%cafe:fe80::2",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082"
                ":2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
            (
                "r6b04_preserve_pct25_colon_fe80",
                "fe80::1%25:fe80::2",
                "2001:db8:6565:32d4:e733:8872:7ca9:7082"
                ":2001:db8:dc31:17b1:8190:854a:bd5f:325f",
            ),
        ]

        for label, raw, expected in golden_vectors:
            out = red.text(raw)
            assert out == expected, f"{label}: {raw!r} -> {out!r} != {expected!r}"
            pass2 = red.text(out, scan_already_redacted=True)
            assert pass2 == expected, f"{label} 2-pass drift: {out!r} -> {pass2!r}"

        # Part 2: Explicit IPv6 correlation assertions for R6B-02
        assert red.ipv6("::ffff:10.20.30.40") in red.text(
            "[2001:4860:4860::8888]:::ffff:10.20.30.40"
        )
        assert red.ipv6("::1") in red.text("[2001:4860:4860::8888]:::1")
        assert red.ipv6("::abcd:ef01:2345:6789") in red.text(
            "[2001:4860:4860::8888]:::abcd:ef01:2345:6789"
        )
        assert red.ipv6("::abcd:ef01:2345:6789") in red.text(
            "fe80::1%eth0_:::abcd:ef01:2345:6789"
        )

        # Part 3: Shared 126-case Cartesian parity corpus
        left_ips = [
            "fe80::1%eth0_1",
            "fe80::1%br-1",
            "fe80::1%eth0",
            "fe80::1%25",
            "::ffff:10.20.30.40",
            "[2001:4860:4860::8888]:node-1",
            "[2001:4860:4860::8888]",
        ]
        seps = [":", "%", "%%"]
        right_ips = [
            "fe80::2",
            "fe80::1:2:3:4:5:6",
            "2a00:1450:4001:1:2:3:4:200e:8443",
            "2a00:1450:4001:1:2:3:10.20.30.40",
            "2a00:1450:4001:1:2:3:4:8844",
            "443:fe80::1:2:3:4:5",
        ]
        sensitive = (
            "fe80",
            "eth0",
            "br-1",
            "2a00",
            "1450",
            "4001",
            "200e",
            "10.20.30.40",
            "8844",
            "node-1",
            "%25",
            "ffff",
        )
        expected_digest = "a74a95bdb6565942d11df97b46b05927c7dcbebf56ebe2c41fb40a0191aea144"

        hasher = hashlib.sha256()
        for li in left_ips:
            for sep in seps:
                for ri in right_ips:
                    raw = f"{li}{sep}{ri}"
                    out = red.text(raw)
                    for s in sensitive:
                        if s in raw:
                            assert s not in out, f"Leak '{s}' in {raw!r} -> {out!r}"
                    assert red.text(out, scan_already_redacted=True) == out, (
                        f"2-pass drift on {raw!r}"
                    )
                    hasher.update(f"{raw}\x00{out}\n".encode())
        assert hasher.hexdigest() == expected_digest

        # Part 4: 60 KiB O(N) scaling guards (< 0.100s each after warmup)
        red.text("warmup fe80::1:1-fe80::1:2")

        payloads = [
            (
                "r6b01_zone_overlong_60k",
                "fe80::1%eth0_1:2a00:1450:4001:1:2:3:4:200e:8443 " * 1300,
                ("fe80", "eth0", "2a00", "200e"),
            ),
            (
                "r6b02_bracket_tcolon_60k",
                "[2001:4860:4860::8888]:::abcd:ef01:2345:6789 " * 1350,
                ("2001:4860", "8888", "abcd", "ef01"),
            ),
            (
                "r6b03_zone_dot1_60k",
                "fe80::1%eth0:443-secretcorp-" + ("a" * 60000) + ".1",
                ("fe80", "eth0", "secretcorp"),
            ),
            (
                "r6b04_pct25_pct_8grp_60k",
                "fe80::1%25%2001:4860:4860:1:2:3:4:8844 " * 1550,
                ("fe80", "%25", "2001:4860", "8844"),
            ),
            (
                "r6b04_pct_filler_60k",
                "fe80::1%25%" + ("a" * 60000) + "%fe80::2",
                ("fe80", "%25"),
            ),
        ]

        for label, payload, sensitive_check in payloads:
            gc.collect()
            t0 = time.process_time()
            out = red.text(payload)
            dt = time.process_time() - t0
            assert dt < 0.100, f"{label} 60 KiB too slow: {dt * 1000:.2f} ms"
            for s in sensitive_check:
                assert s not in out, f"Leak '{s}' in {label}"
