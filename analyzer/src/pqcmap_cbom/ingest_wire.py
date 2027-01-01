"""Ingest pqcmap.scan.v1 NDJSON streams into immutable DuckDB scan snapshots."""

from __future__ import annotations

import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO, TextIO

import duckdb

from pqcmap_cbom.crypto_norm import (
    ALLOWED_AUTH_GRADES,
    ALLOWED_CHAIN_DIAGNOSTICS,
    ALLOWED_KEX_GRADES,
    ALLOWED_MIDDLEBOX_VERDICTS,
    ALLOWED_NIST_POLICY_SOURCES,
    ALLOWED_NIST_STATUSES,
    ALLOWED_PROTOCOLS,
    ALLOWED_READINESS,
    AUTH_GRADE_RANK,
    BLOCKING_MIDDLEBOX_VERDICTS,
    TLS_BEARING_PROTOCOLS,
    canonical_serial,
    is_canonical_sha256_digest,
    is_canonical_ssh_fp,
)
from pqcmap_cbom.db import transaction
from pqcmap_cbom.fs import open_regular_file_nofollow
from pqcmap_cbom.nist_policy import DISALLOW_IMMEDIATE, parse_as_of

EXPECTED_SCHEMA_VERSION = "pqcmap.scan.v1"
MAX_LINE_BYTES = 4 * 1024 * 1024
MAX_STREAM_BYTES = 128 * 1024 * 1024
MAX_RECORDS = 100_000
MAX_JSON_DEPTH = 64

_RFC3339_RE = re.compile(
    r"\A\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-](?:[01]\d|2[0-3]):[0-5]\d)\Z",
    re.ASCII,
)

ALLOWED_PASS_STATUSES: frozenset[str] = frozenset(
    {
        "ok",
        "error",
        "timeout",
        "reset",
        "eof",
        "dial_timeout",
        "dial_reset",
        "connect_error",
        "canceled",
        "tls_alert",
        "protocol_mismatch",
        "unsupported",
        "advertised_only",
        "skipped_pass1_failed",
        "skipped_legacy_tls",
        "server_hello",
        "handshake_other",
        "invalid_record",
        "unexpected_record",
        "unknown",
        "wire_limit_exceeded",
        "starttls_unsupported",
        "starttls_protocol_error",
    }
)
_AUTH_GRADE_RANK: dict[str, int] = AUTH_GRADE_RANK
_CNSA2_TLS_CURVES: frozenset[str] = frozenset({"SecP384r1MLKEM1024", "MLKEM1024"})
_CNSA2_CERT_PK_PLACEHOLDERS: frozenset[str] = frozenset(
    {"", "UNKNOWN", "UNKNOWNPUBLICKEYALGORITHM", "ML-DSA"}
)
_CNSA2_CERT_MLDSA87: frozenset[str] = frozenset({"ML-DSA-87", "MLDSA87"})
_CNSA2_SSH_HOST_KEY_ALGOS: frozenset[str] = frozenset(
    {"ssh-mldsa-87", "ssh-mldsa-87-cert-v01@golang.org"}
)
_CNSA2_SSH_CIPHERS: frozenset[str] = frozenset(
    {"aes256-gcm@openssh.com", "AEAD_AES_256_GCM", "aes256-ctr"}
)
_CNSA2_SSH_MACS: frozenset[str] = frozenset(
    {
        "hmac-sha2-512",
        "hmac-sha2-512-etm@openssh.com",
        "hmac-sha2-384",
        "hmac-sha2-384-etm@openssh.com",
    }
)


def _is_mldsa87_cert(pk_algo: str, pk_param: str | None, sig_algo: str) -> bool:
    """Return True iff certificate public key and signature algorithm both indicate ML-DSA-87."""
    pk_up = pk_algo.strip().upper()
    param_up = (pk_param or "").strip().upper()
    sig_up = sig_algo.strip().upper()
    if pk_up in _CNSA2_CERT_MLDSA87:
        pk_ok = not param_up or param_up in _CNSA2_CERT_MLDSA87
    elif pk_up in _CNSA2_CERT_PK_PLACEHOLDERS:
        pk_ok = param_up in _CNSA2_CERT_MLDSA87
    else:
        pk_ok = False
    return pk_ok and sig_up in _CNSA2_CERT_MLDSA87


def _validate_nist_transition(
    raw: object, line_no: int
) -> tuple[
    str | None,
    str | None,
    str | None,
    str | None,
    str | None,
    bool | None,
    str | None,
    str | None,
]:
    """Validate optional additive grading.nist_transition metadata (v0.1.x omits it cleanly)."""
    if raw is None:
        return (None, None, None, None, None, None, None, None)
    if not isinstance(raw, dict):
        raise ValueError(
            f"line {line_no}: field 'grading.nist_transition' must be an object, "
            f"got {type(raw).__name__}"
        )
    kex_st = _strict_str(raw.get("kex_status"), "grading.nist_transition.kex_status")
    auth_st = _strict_str(raw.get("auth_status"), "grading.nist_transition.auth_status")
    chain_st = _strict_str(
        raw.get("chain_auth_status"), "grading.nist_transition.chain_auth_status"
    )
    overall_st = _strict_str(
        raw.get("overall_status"), "grading.nist_transition.overall_status"
    )
    for fname, fval in (
        ("kex_status", kex_st),
        ("auth_status", auth_st),
        ("chain_auth_status", chain_st),
        ("overall_status", overall_st),
    ):
        if fval is not None and fval != "" and fval not in ALLOWED_NIST_STATUSES:
            raise ValueError(
                f"line {line_no}: invalid grading.nist_transition.{fname} {fval!r}"
            )
    disallow_after = _strict_str(
        raw.get("earliest_disallow_after"),
        "grading.nist_transition.earliest_disallow_after",
    )
    if disallow_after and disallow_after != DISALLOW_IMMEDIATE:
        try:
            parse_as_of(disallow_after)
        except ValueError as exc:
            raise ValueError(
                f"line {line_no}: invalid grading.nist_transition.earliest_disallow_after "
                f"{disallow_after!r}"
            ) from exc
    as_of = _strict_str(raw.get("effective_as_of"), "grading.nist_transition.effective_as_of")
    if as_of is not None and as_of != "":
        try:
            parse_as_of(as_of)
        except ValueError as exc:
            raise ValueError(
                f"line {line_no}: invalid grading.nist_transition.effective_as_of {as_of!r}"
            ) from exc
    pol_src = _strict_str(raw.get("policy_source"), "grading.nist_transition.policy_source")
    if pol_src is not None and pol_src != "" and pol_src not in ALLOWED_NIST_POLICY_SOURCES:
        raise ValueError(
            f"line {line_no}: invalid grading.nist_transition.policy_source {pol_src!r}"
        )
    hyb_exc = _strict_bool(
        raw.get("hybrid_exception_applied"),
        "grading.nist_transition.hybrid_exception_applied",
        default=False,
    )
    return (
        kex_st or None,
        auth_st or None,
        chain_st or None,
        overall_st or None,
        disallow_after or None,
        hyb_exc,
        as_of or None,
        pol_src or None,
    )


def _strict_int(val: object, field: str, *, allow_none: bool = False) -> int | None:
    if val is None:
        if allow_none:
            return None
        raise ValueError(f"field {field!r} must be an integer, got null")
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"field {field!r} must be an integer, got {type(val).__name__}")
    return val


def _strict_str(val: object, field: str, *, required: bool = False) -> str | None:
    if val is None:
        if required:
            raise ValueError(f"field {field!r} is required string")
        return None
    if not isinstance(val, str):
        raise ValueError(f"field {field!r} must be a string, got {type(val).__name__}")
    if required and not val.strip():
        raise ValueError(f"field {field!r} cannot be blank")
    return val


def _strict_bool(val: object, field: str, *, default: bool = False) -> bool:
    if val is None:
        return default
    if not isinstance(val, bool):
        raise ValueError(f"field {field!r} must be a boolean, got {type(val).__name__}")
    return val


def _strict_str_list(val: object, field: str) -> list[str]:
    if val is None:
        return []
    if not isinstance(val, list):
        raise ValueError(f"field {field!r} must be a list of strings, got {type(val).__name__}")
    for idx, item in enumerate(val):
        if not isinstance(item, str):
            raise ValueError(f"field {field}[{idx}] must be a string, got {type(item).__name__}")
    return list(val)


def _strict_opt_dict(val: object, field: str) -> dict | None:
    if val is None:
        return None
    if not isinstance(val, dict):
        raise ValueError(f"field {field!r} must be an object, got {type(val).__name__}")
    return val


def _validate_rfc3339(val: object, field: str, line_no: int) -> str:
    raw = _strict_str(val, field) or ""
    if not raw:
        return ""
    if not _RFC3339_RE.match(raw):
        raise ValueError(f"line {line_no}: invalid RFC 3339 {field} timestamp {raw!r}")
    norm = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    try:
        dt = datetime.fromisoformat(norm)
    except ValueError as exc:
        raise ValueError(f"line {line_no}: invalid RFC 3339 {field} timestamp {raw!r}") from exc
    if dt.tzinfo is None:
        raise ValueError(f"line {line_no}: {field} timestamp must include timezone: {raw!r}")
    return raw


def _parse_iso_utc(raw: str | None, fallback: datetime) -> datetime:
    if not raw:
        return fallback
    if not _RFC3339_RE.match(raw):
        raise ValueError(f"invalid ISO-8601 scanned_at timestamp {raw!r}")
    norm = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    try:
        dt = datetime.fromisoformat(norm)
        if dt.tzinfo is None:
            raise ValueError(f"invalid ISO-8601 scanned_at timestamp {raw!r}")
        return dt.astimezone(UTC)
    except ValueError as exc:
        raise ValueError(f"invalid ISO-8601 scanned_at timestamp {raw!r}") from exc


def _check_json_depth(obj: object, line_no: int, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Iteratively verify JSON container nesting depth does not exceed max_depth."""
    if not isinstance(obj, (dict, list)):
        return
    stack: list[tuple[object, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"line {line_no}: JSON nesting depth exceeds maximum of {max_depth}")
        if isinstance(cur, dict):
            for val in cur.values():
                if isinstance(val, (dict, list)):
                    if depth + 1 > max_depth:
                        raise ValueError(
                            f"line {line_no}: JSON nesting depth exceeds maximum of {max_depth}"
                        )
                    stack.append((val, depth + 1))
        elif isinstance(cur, list):
            for item in cur:
                if isinstance(item, (dict, list)):
                    if depth + 1 > max_depth:
                        raise ValueError(
                            f"line {line_no}: JSON nesting depth exceeds maximum of {max_depth}"
                        )
                    stack.append((item, depth + 1))


def _resolve_middlebox_verdict(
    p2_mb: str | None,
    g_mb: str | None,
    downgrade_det: bool,
    ready: str,
    line_no: int,
) -> str:
    """Validate and resolve middlebox verdict without letting 'none' mask blocking evidence."""
    p2_norm = p2_mb or ""
    g_norm = g_mb or ""
    if p2_norm and p2_norm not in ALLOWED_MIDDLEBOX_VERDICTS:
        raise ValueError(f"line {line_no}: invalid pass2_pqc.middlebox_verdict {p2_norm!r}")
    if g_norm and g_norm not in ALLOWED_MIDDLEBOX_VERDICTS:
        raise ValueError(f"line {line_no}: invalid grading.middlebox_status {g_norm!r}")

    if (
        p2_norm
        and g_norm
        and p2_norm != g_norm
        and not (downgrade_det and p2_norm == "none" and g_norm == "downgrade_detected")
    ):
        raise ValueError(
            f"line {line_no}: contradictory middlebox verdicts: "
            f"pass2.middlebox_verdict={p2_norm!r} conflicts with "
            f"grading.middlebox_status={g_norm!r}"
        )

    p2_non_none = p2_norm if p2_norm not in {"", "none"} else ""
    g_non_none = g_norm if g_norm not in {"", "none"} else ""
    if p2_non_none in BLOCKING_MIDDLEBOX_VERDICTS:
        effective_mb = p2_non_none
    elif g_non_none in BLOCKING_MIDDLEBOX_VERDICTS:
        effective_mb = g_non_none
    elif downgrade_det:
        effective_mb = "downgrade_detected"
    else:
        effective_mb = p2_non_none or g_non_none or "none"

    if downgrade_det and ready != "BLOCKED_MIDDLEBOX":
        raise ValueError(
            f"line {line_no}: inconsistent grading: downgrade_detected=True "
            f"requires pqc_readiness='BLOCKED_MIDDLEBOX', got {ready!r}"
        )
    if effective_mb in BLOCKING_MIDDLEBOX_VERDICTS and ready != "BLOCKED_MIDDLEBOX":
        raise ValueError(
            f"line {line_no}: inconsistent grading: middlebox_verdict={effective_mb!r} "
            f"requires pqc_readiness='BLOCKED_MIDDLEBOX', got {ready!r}"
        )
    if ready == "BLOCKED_MIDDLEBOX" and (
        effective_mb not in BLOCKING_MIDDLEBOX_VERDICTS and not downgrade_det
    ):
        raise ValueError(
            f"line {line_no}: inconsistent grading: pqc_readiness='BLOCKED_MIDDLEBOX' "
            "requires a blocking middlebox verdict or downgrade_detected=True, "
            f"got {effective_mb!r}"
        )
    return effective_mb


def ingest_wire_stream(
    con: duckdb.DuckDBPyConnection,
    stream: BinaryIO | TextIO,
    source_label: str,
    *,
    replace: bool = False,
) -> tuple[str, int]:
    """Read and validate pqcmap NDJSON records with bounded reads, storing atomically in DuckDB."""
    records: list[
        tuple[
            str,
            str,
            int,
            dict,
            datetime,
            str,
            bool | None,
            list[str],
            list[tuple],
            bool,
            list[str],
            str,
            tuple[
                str | None,
                str | None,
                str | None,
                str | None,
                str | None,
                bool | None,
                str | None,
                str | None,
            ],
        ]
    ] = []
    scan_ids: set[str] = set()
    seen_endpoints: set[str] = set()
    total_bytes = 0
    now_dt = datetime.now(UTC)

    line_no = 0
    while True:
        try:
            raw_line = stream.readline(MAX_LINE_BYTES + 1)
        except UnicodeDecodeError as exc:
            raise ValueError(f"invalid UTF-8 at line {line_no + 1}: {exc}") from exc
        if not raw_line:
            break
        line_no += 1
        if isinstance(raw_line, (bytes, bytearray)):
            b_len = len(raw_line)
            if b_len > MAX_LINE_BYTES:
                raise ValueError(f"line {line_no} exceeds maximum size of {MAX_LINE_BYTES} bytes")
            try:
                text_line = bytes(raw_line).decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError(f"invalid UTF-8 at line {line_no}: {exc}") from exc
        elif isinstance(raw_line, str):
            try:
                b_len = len(raw_line.encode("utf-8"))
            except UnicodeError as exc:
                raise ValueError(f"invalid UTF-8 at line {line_no}: {exc}") from exc
            if b_len > MAX_LINE_BYTES:
                raise ValueError(f"line {line_no} exceeds maximum size of {MAX_LINE_BYTES} bytes")
            text_line = raw_line
        else:
            raise ValueError(
                f"line {line_no}: unsupported stream chunk type {type(raw_line).__name__}"
            )

        total_bytes += b_len
        if total_bytes > MAX_STREAM_BYTES:
            raise ValueError(f"input stream exceeds maximum size of {MAX_STREAM_BYTES} bytes")
        stripped = text_line.strip()
        if not stripped:
            continue
        if len(records) >= MAX_RECORDS:
            raise ValueError(f"input stream exceeds maximum of {MAX_RECORDS} records")

        try:
            obj = json.loads(stripped)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ValueError(f"invalid JSON at line {line_no}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"line {line_no} must be a JSON object")
        _check_json_depth(obj, line_no, MAX_JSON_DEPTH)
        sv = obj.get("schema_version")
        if sv != EXPECTED_SCHEMA_VERSION:
            raise ValueError(
                f"line {line_no}: unsupported schema_version {sv!r} "
                f"(expected {EXPECTED_SCHEMA_VERSION!r})"
            )

        sid = (_strict_str(obj.get("scan_id"), "scan_id", required=True) or "").strip()
        rec_redacted = _strict_bool(obj.get("redacted"), "redacted", default=False)
        ek = (_strict_str(obj.get("endpoint_key"), "endpoint_key", required=True) or "").strip()
        target = obj.get("target")
        pass1 = obj.get("pass1_classical")
        grading = obj.get("grading")
        if (
            not isinstance(target, dict)
            or not isinstance(pass1, dict)
            or not isinstance(grading, dict)
        ):
            raise ValueError(
                f"line {line_no}: missing required object fields (target, pass1_classical, grading)"
            )
        if ek in seen_endpoints:
            raise ValueError(f"line {line_no}: duplicate endpoint_key {ek!r} in scan {sid!r}")
        seen_endpoints.add(ek)

        port = _strict_int(target.get("port"), "target.port")
        if port is None or not (1 <= port <= 65535):
            raise ValueError(f"line {line_no}: target.port must be in 1..65535")

        proto = _strict_str(target.get("protocol"), "target.protocol", required=True)
        if proto not in ALLOWED_PROTOCOLS:
            raise ValueError(
                f"line {line_no}: unsupported target.protocol {proto!r} "
                f"(allowed: {sorted(ALLOWED_PROTOCOLS)})"
            )

        kex_g = _strict_str(grading.get("kex_grade"), "grading.kex_grade", required=True)
        auth_g = _strict_str(grading.get("auth_grade"), "grading.auth_grade", required=True)
        chain_g = _strict_str(
            grading.get("chain_auth_grade"), "grading.chain_auth_grade", required=True
        )
        ready = _strict_str(grading.get("pqc_readiness"), "grading.pqc_readiness", required=True)
        if kex_g not in ALLOWED_KEX_GRADES:
            raise ValueError(f"line {line_no}: invalid kex_grade {kex_g!r}")
        if auth_g not in ALLOWED_AUTH_GRADES or chain_g not in ALLOWED_AUTH_GRADES:
            raise ValueError(f"line {line_no}: invalid auth_grade/chain_auth_grade")
        if ready not in ALLOWED_READINESS:
            raise ValueError(f"line {line_no}: invalid pqc_readiness {ready!r}")
        if _AUTH_GRADE_RANK[chain_g] > _AUTH_GRADE_RANK[auth_g]:
            raise ValueError(
                f"line {line_no}: inconsistent grading: chain_auth_grade={chain_g!r} "
                f"cannot exceed auth_grade={auth_g!r}"
            )

        cnsa2_ok = _strict_bool(
            grading.get("cnsa2_compliant"), "grading.cnsa2_compliant", default=False
        )
        expected_cnsa2 = ready == "CNSA_2_0_READY"
        if cnsa2_ok != expected_cnsa2:
            raise ValueError(
                f"line {line_no}: inconsistent grading: cnsa2_compliant={cnsa2_ok} "
                f"conflicts with pqc_readiness={ready!r}"
            )
        if (ready == "CNSA_2_0_READY" or cnsa2_ok) and not (
            kex_g == "CNSA_2_0" and auth_g == "CNSA_2_0" and chain_g == "CNSA_2_0"
        ):
            raise ValueError(
                f"line {line_no}: inconsistent grading: CNSA_2_0_READY requires "
                "kex_grade=auth_grade=chain_auth_grade='CNSA_2_0', "
                f"got kex={kex_g!r}, auth={auth_g!r}, chain={chain_g!r}"
            )
        cnsa2_gaps = _strict_str_list(grading.get("cnsa2_gaps"), "grading.cnsa2_gaps")
        if ready not in {"ERROR", "CNSA_2_0_READY"} and not any(g.strip() for g in cnsa2_gaps):
            raise ValueError(
                f"line {line_no}: inconsistent grading: pqc_readiness={ready!r} requires "
                "non-empty cnsa2_gaps"
            )

        pass2 = _strict_opt_dict(obj.get("pass2_pqc"), "pass2_pqc")
        tls1 = _strict_opt_dict(pass1.get("tls"), "pass1_classical.tls") or {}
        ssh1 = _strict_opt_dict(pass1.get("ssh"), "pass1_classical.ssh") or {}
        ssh_fp = _strict_str(
            ssh1.get("host_key_fingerprint_sha256"),
            "pass1_classical.ssh.host_key_fingerprint_sha256",
        )
        if ssh_fp is not None and ssh_fp != "" and not is_canonical_ssh_fp(ssh_fp):
            raise ValueError(
                f"line {line_no}: invalid pass1_classical.ssh.host_key_fingerprint_sha256 "
                f"digest {ssh_fp!r}"
            )
        ssh_hk_sha = _strict_str(
            ssh1.get("host_key_sha256"),
            "pass1_classical.ssh.host_key_sha256",
        )
        if ssh_hk_sha is not None and ssh_hk_sha != "" and not is_canonical_ssh_fp(ssh_hk_sha):
            raise ValueError(
                f"line {line_no}: invalid pass1_classical.ssh.host_key_sha256 "
                f"digest {ssh_hk_sha!r}"
            )
        ctrl = (
            _strict_opt_dict(pass2.get("control_probe"), "pass2_pqc.control_probe")
            if pass2
            else None
        ) or {}

        p1_status = _strict_str(pass1.get("status"), "pass1_classical.status") or "unknown"
        if p1_status not in ALLOWED_PASS_STATUSES:
            raise ValueError(
                f"line {line_no}: invalid pass1_classical.status {p1_status!r}"
            )
        p2_status = _strict_str(pass2.get("status"), "pass2_pqc.status") if pass2 else None
        if (
            pass2 is not None
            and p2_status is not None
            and p2_status != ""
            and p2_status not in ALLOWED_PASS_STATUSES
        ):
            raise ValueError(f"line {line_no}: invalid pass2_pqc.status {p2_status!r}")
        ctrl_status = _strict_str(ctrl.get("status"), "pass2_pqc.control_probe.status")
        if (
            ctrl_status is not None
            and ctrl_status != ""
            and ctrl_status not in ALLOWED_PASS_STATUSES
        ):
            raise ValueError(
                f"line {line_no}: invalid pass2_pqc.control_probe.status {ctrl_status!r}"
            )
        raw_chain_diags = _strict_str_list(
            tls1.get("chain_diagnostics"), "pass1_classical.tls.chain_diagnostics"
        )
        chain_diags: list[str] = []
        for d_idx, diag in enumerate(raw_chain_diags):
            if diag not in ALLOWED_CHAIN_DIAGNOSTICS:
                raise ValueError(
                    f"line {line_no}: invalid pass1_classical.tls.chain_diagnostics[{d_idx}] "
                    f"{diag!r}"
                )
            chain_diags.append(diag)
        chain_diags = sorted(set(chain_diags))
        quic_info: dict[str, int | bool] = {}
        if pass2 is not None:
            for int_key in ("quic_initial_datagrams", "quic_initial_bytes", "quic_retry_count"):
                if int_key in pass2 and pass2[int_key] is not None:
                    iv = _strict_int(pass2[int_key], f"pass2_pqc.{int_key}")
                    if iv is None or iv < 0:
                        raise ValueError(
                            f"line {line_no}: pass2_pqc.{int_key} must be a non-negative integer"
                        )
                    quic_info[int_key] = iv
            for bool_key in ("reverse_order_verified", "control_probe_first"):
                if bool_key in pass2 and pass2[bool_key] is not None:
                    quic_info[bool_key] = _strict_bool(pass2[bool_key], f"pass2_pqc.{bool_key}")
        quic_info_json = json.dumps(quic_info, sort_keys=True) if quic_info else "{}"

        raw_chain_verified = _strict_bool(
            tls1.get("chain_verified"), "pass1_classical.tls.chain_verified", default=False
        )
        chain_verified: bool | None = (
            raw_chain_verified if proto in TLS_BEARING_PROTOCOLS else None
        )
        p1_tls_ver = _strict_str(tls1.get("version"), "pass1_classical.tls.version")
        p2_tls_ver = (
            _strict_str(pass2.get("negotiated_version"), "pass2_pqc.negotiated_version")
            if pass2
            else None
        )
        p1_tls_cipher = _strict_str(tls1.get("cipher_suite"), "pass1_classical.tls.cipher_suite")
        p2_tls_cipher = (
            _strict_str(
                pass2.get("negotiated_cipher_suite"), "pass2_pqc.negotiated_cipher_suite"
            )
            if pass2
            else None
        )

        if cnsa2_ok:
            if cnsa2_gaps:
                raise ValueError(
                    f"line {line_no}: inconsistent grading: CNSA_2_0_READY requires "
                    f"empty cnsa2_gaps, got {cnsa2_gaps!r}"
                )
            if p1_status != "ok":
                raise ValueError(
                    f"line {line_no}: inconsistent grading: CNSA_2_0_READY requires "
                    f"pass1_classical.status='ok', got {p1_status!r}"
                )
            if pass2 is None or p2_status != "ok":
                raise ValueError(
                    f"line {line_no}: inconsistent grading: CNSA_2_0_READY requires "
                    f"pass2_pqc.status='ok', got {p2_status!r}"
                )
            if proto in TLS_BEARING_PROTOCOLS:
                if not tls1:
                    raise ValueError(
                        f"line {line_no}: inconsistent grading: CNSA_2_0_READY TLS requires "
                        "non-empty pass1_classical.tls"
                    )
                if chain_verified is not True:
                    raise ValueError(
                        f"line {line_no}: inconsistent grading: CNSA_2_0_READY TLS requires "
                        "pass1_classical.tls.chain_verified=True"
                    )
                effective_ver = (p2_tls_ver or "").strip() or (p1_tls_ver or "").strip()
                if effective_ver != "TLS 1.3":
                    raise ValueError(
                        f"line {line_no}: inconsistent grading: CNSA_2_0_READY TLS requires "
                        f"'TLS 1.3', got {effective_ver!r}"
                    )
                effective_cipher = (p2_tls_cipher or "").strip() or (p1_tls_cipher or "").strip()
                if effective_cipher != "TLS_AES_256_GCM_SHA384":
                    raise ValueError(
                        f"line {line_no}: inconsistent grading: CNSA_2_0_READY TLS requires "
                        f"'TLS_AES_256_GCM_SHA384', got {effective_cipher!r}"
                    )
                p2_cnsa2_kex = _strict_bool(
                    pass2.get("cnsa2_kex_supported"),
                    "pass2_pqc.cnsa2_kex_supported",
                    default=False,
                )
                p2_curve = (
                    _strict_str(pass2.get("negotiated_curve_id"), "pass2_pqc.negotiated_curve_id")
                    or ""
                ).strip()
                if not (p2_cnsa2_kex or p2_curve in _CNSA2_TLS_CURVES):
                    raise ValueError(
                        f"line {line_no}: inconsistent grading: CNSA_2_0_READY TLS requires "
                        "cnsa2_kex_supported=True or negotiated_curve_id in "
                        f"{sorted(_CNSA2_TLS_CURVES)}, got {p2_curve!r}"
                    )
            elif proto == "ssh":
                if not ssh1:
                    raise ValueError(
                        f"line {line_no}: inconsistent grading: CNSA_2_0_READY SSH requires "
                        "non-empty pass1_classical.ssh"
                    )
                p2_ssh_kex = (
                    _strict_str(pass2.get("negotiated_ssh_kex"), "pass2_pqc.negotiated_ssh_kex")
                    or ""
                ).strip()
                p1_ssh_kex = (
                    _strict_str(ssh1.get("negotiated_kex"), "pass1_classical.ssh.negotiated_kex")
                    or ""
                ).strip()
                effective_ssh_kex = p2_ssh_kex or p1_ssh_kex
                if effective_ssh_kex != "mlkem1024nistp384-sha384":
                    raise ValueError(
                        f"line {line_no}: inconsistent grading: CNSA_2_0_READY SSH requires "
                        f"'mlkem1024nistp384-sha384', got {effective_ssh_kex!r}"
                    )
                raw_ciphers = _strict_str_list(
                    ssh1.get("server_ciphers"), "pass1_classical.ssh.server_ciphers"
                )
                ssh_ciphers = [c.strip() for c in raw_ciphers if c.strip()]
                if not ssh_ciphers or not set(ssh_ciphers).issubset(_CNSA2_SSH_CIPHERS):
                    raise ValueError(
                        f"line {line_no}: inconsistent grading: CNSA_2_0_READY SSH requires "
                        f"non-empty server_ciphers subset of {sorted(_CNSA2_SSH_CIPHERS)}, "
                        f"got {ssh_ciphers!r}"
                    )
                if "aes256-ctr" in ssh_ciphers:
                    raw_macs = _strict_str_list(
                        ssh1.get("server_macs"), "pass1_classical.ssh.server_macs"
                    )
                    ssh_macs = [m.strip() for m in raw_macs if m.strip()]
                    if not ssh_macs or not set(ssh_macs).issubset(_CNSA2_SSH_MACS):
                        raise ValueError(
                            f"line {line_no}: inconsistent grading: CNSA_2_0_READY SSH with "
                            "aes256-ctr requires non-empty server_macs subset of "
                            f"{sorted(_CNSA2_SSH_MACS)}, got {ssh_macs!r}"
                        )
                neg_hk_algo = (
                    _strict_str(
                        ssh1.get("negotiated_host_key_algo"),
                        "pass1_classical.ssh.negotiated_host_key_algo",
                    )
                    or ""
                ).strip()
                alt_hk_algo = (
                    _strict_str(
                        ssh1.get("host_key_algo"),
                        "pass1_classical.ssh.host_key_algo",
                    )
                    or ""
                ).strip()
                if neg_hk_algo and alt_hk_algo and neg_hk_algo != alt_hk_algo:
                    raise ValueError(
                        f"line {line_no}: contradictory SSH host key algorithms: "
                        f"negotiated_host_key_algo={neg_hk_algo!r} vs "
                        f"host_key_algo={alt_hk_algo!r}"
                    )
                effective_hk_algo = neg_hk_algo or alt_hk_algo
                if effective_hk_algo not in _CNSA2_SSH_HOST_KEY_ALGOS:
                    raise ValueError(
                        f"line {line_no}: inconsistent grading: CNSA_2_0_READY SSH requires "
                        f"host key algorithm in {sorted(_CNSA2_SSH_HOST_KEY_ALGOS)}, "
                        f"got {effective_hk_algo!r}"
                    )
                ca_algo = (
                    _strict_str(
                        ssh1.get("host_key_ca_algo"),
                        "pass1_classical.ssh.host_key_ca_algo",
                    )
                    or ""
                ).strip()
                if "-cert-" in effective_hk_algo:
                    if ca_algo != "ssh-mldsa-87":
                        raise ValueError(
                            f"line {line_no}: inconsistent grading: CNSA_2_0_READY SSH cert "
                            f"{effective_hk_algo!r} requires host_key_ca_algo='ssh-mldsa-87', "
                            f"got {ca_algo!r}"
                        )
                elif ca_algo and ca_algo != "ssh-mldsa-87":
                    raise ValueError(
                        f"line {line_no}: inconsistent grading: CNSA_2_0_READY SSH with "
                        f"host_key_ca_algo={ca_algo!r} requires 'ssh-mldsa-87'"
                    )

        if ready == "HYBRID_NIST_FULL":
            if p1_status != "ok":
                raise ValueError(
                    f"line {line_no}: inconsistent grading: HYBRID_NIST_FULL requires "
                    f"pass1_classical.status='ok', got {p1_status!r}"
                )
            if pass2 is None or p2_status != "ok":
                raise ValueError(
                    f"line {line_no}: inconsistent grading: HYBRID_NIST_FULL requires "
                    f"pass2_pqc.status='ok', got {p2_status!r}"
                )
            if kex_g not in {"HYBRID_NIST", "CNSA_2_0"}:
                raise ValueError(
                    f"line {line_no}: inconsistent grading: HYBRID_NIST_FULL requires "
                    f"kex_grade in ('HYBRID_NIST', 'CNSA_2_0'), got {kex_g!r}"
                )
            if auth_g not in {"PQC_NIST", "CNSA_2_0"} or chain_g not in {"PQC_NIST", "CNSA_2_0"}:
                raise ValueError(
                    f"line {line_no}: inconsistent grading: HYBRID_NIST_FULL requires "
                    "auth_grade and chain_auth_grade in ('PQC_NIST', 'CNSA_2_0'), "
                    f"got auth={auth_g!r}, chain={chain_g!r}"
                )
            if proto in TLS_BEARING_PROTOCOLS:
                if chain_verified is not True:
                    raise ValueError(
                        f"line {line_no}: inconsistent grading: HYBRID_NIST_FULL TLS requires "
                        "pass1_classical.tls.chain_verified=True"
                    )
                effective_ver = (p2_tls_ver or "").strip() or (p1_tls_ver or "").strip()
                if effective_ver != "TLS 1.3":
                    raise ValueError(
                        f"line {line_no}: inconsistent grading: HYBRID_NIST_FULL TLS requires "
                        f"'TLS 1.3', got {effective_ver!r}"
                    )

        if ready == "PARTIAL_AUTH_ONLY":
            if p1_status != "ok":
                raise ValueError(
                    f"line {line_no}: inconsistent grading: PARTIAL_AUTH_ONLY requires "
                    f"pass1_classical.status='ok', got {p1_status!r}"
                )
            if auth_g not in {"PQC_NIST", "CNSA_2_0"} or chain_g not in {"PQC_NIST", "CNSA_2_0"}:
                raise ValueError(
                    f"line {line_no}: inconsistent grading: PARTIAL_AUTH_ONLY requires "
                    "auth_grade and chain_auth_grade in ('PQC_NIST', 'CNSA_2_0'), "
                    f"got auth={auth_g!r}, chain={chain_g!r}"
                )
            if proto in TLS_BEARING_PROTOCOLS and chain_verified is not True:
                raise ValueError(
                    f"line {line_no}: inconsistent grading: PARTIAL_AUTH_ONLY TLS requires "
                    "pass1_classical.tls.chain_verified=True"
                )

        if ready == "PARTIAL_KEX_ONLY":
            if kex_g not in {"HYBRID_NON_NIST", "HYBRID_NIST", "CNSA_2_0"}:
                raise ValueError(
                    f"line {line_no}: inconsistent grading: PARTIAL_KEX_ONLY requires "
                    "kex_grade in ('HYBRID_NON_NIST', 'HYBRID_NIST', 'CNSA_2_0'), "
                    f"got {kex_g!r}"
                )
            if p1_status not in {"ok", "tls_alert"}:
                raise ValueError(
                    f"line {line_no}: inconsistent grading: PARTIAL_KEX_ONLY requires "
                    f"pass1_classical.status in ('ok', 'tls_alert'), got {p1_status!r}"
                )
            if p1_status == "tls_alert" and (pass2 is None or p2_status != "ok"):
                raise ValueError(
                    f"line {line_no}: inconsistent grading: PARTIAL_KEX_ONLY with "
                    "pass1_classical.status='tls_alert' requires pass2_pqc.status='ok', "
                    f"got {p2_status!r}"
                )

        _strict_bool(ctrl.get("executed"), "pass2_pqc.control_probe.executed", default=False)
        downgrade_det = False
        p2_mb: str | None = None
        if pass2 is not None:
            _strict_bool(
                pass2.get("cnsa2_kex_supported"),
                "pass2_pqc.cnsa2_kex_supported",
                default=False,
            )
            downgrade_det = _strict_bool(
                pass2.get("downgrade_detected"),
                "pass2_pqc.downgrade_detected",
                default=False,
            )
            p2_mb = _strict_str(pass2.get("middlebox_verdict"), "pass2_pqc.middlebox_verdict")
        g_mb = _strict_str(grading.get("middlebox_status"), "grading.middlebox_status")
        effective_mb = _resolve_middlebox_verdict(p2_mb, g_mb, downgrade_det, ready, line_no)

        raw_certs = obj.get("certificates")
        parsed_certs: list[tuple] = []
        if raw_certs is not None:
            if not isinstance(raw_certs, list):
                raise ValueError(
                    f"line {line_no}: field 'certificates' must be a list, "
                    f"got {type(raw_certs).__name__}"
                )
            seen_pos: set[int] = set()
            for c_idx, cert in enumerate(raw_certs):
                if not isinstance(cert, dict):
                    raise ValueError(
                        f"line {line_no}: certificates[{c_idx}] must be an object, "
                        f"got {type(cert).__name__}"
                    )
                pos = _strict_int(cert.get("position", 0), f"certificates[{c_idx}].position") or 0
                if pos < 0 or pos in seen_pos:
                    raise ValueError(
                        f"line {line_no}: invalid or duplicate cert position {pos} on {ek!r}"
                    )
                seen_pos.add(pos)
                der_bytes = _strict_int(
                    cert.get("der_bytes"), f"certificates[{c_idx}].der_bytes", allow_none=True
                )
                pk_bits = _strict_int(
                    cert.get("public_key_bits"),
                    f"certificates[{c_idx}].public_key_bits",
                    allow_none=True,
                )
                sans = _strict_str_list(cert.get("sans"), f"certificates[{c_idx}].sans")
                not_before = _validate_rfc3339(
                    cert.get("not_before"), f"certificates[{c_idx}].not_before", line_no
                )
                not_after = _validate_rfc3339(
                    cert.get("not_after"), f"certificates[{c_idx}].not_after", line_no
                )
                is_ca = _strict_bool(
                    cert.get("is_ca"), f"certificates[{c_idx}].is_ca", default=False
                )
                is_self_signed = _strict_bool(
                    cert.get("is_self_signed"),
                    f"certificates[{c_idx}].is_self_signed",
                    default=False,
                )
                cert_sha256 = (
                    _strict_str(cert.get("sha256"), f"certificates[{c_idx}].sha256") or ""
                )
                if cert_sha256 and not is_canonical_sha256_digest(cert_sha256):
                    raise ValueError(
                        f"line {line_no}: invalid certificates[{c_idx}].sha256 "
                        f"digest {cert_sha256!r}"
                    )
                cert_spki_sha256 = (
                    _strict_str(cert.get("spki_sha256"), f"certificates[{c_idx}].spki_sha256")
                    or ""
                )
                if cert_spki_sha256 and not is_canonical_sha256_digest(cert_spki_sha256):
                    raise ValueError(
                        f"line {line_no}: invalid certificates[{c_idx}].spki_sha256 "
                        f"digest {cert_spki_sha256!r}"
                    )
                raw_ku = _strict_str_list(
                    cert.get("key_usage"), f"certificates[{c_idx}].key_usage"
                )
                raw_eku = _strict_str_list(
                    cert.get("ext_key_usage"), f"certificates[{c_idx}].ext_key_usage"
                )
                ku_norm = sorted({item.strip() for item in raw_ku if item.strip()})
                eku_norm = sorted({item.strip() for item in raw_eku if item.strip()})
                parsed_certs.append(
                    (
                        pos,
                        der_bytes,
                        cert_sha256,
                        cert_spki_sha256,
                        _strict_str(cert.get("subject"), f"certificates[{c_idx}].subject") or "",
                        _strict_str(cert.get("issuer"), f"certificates[{c_idx}].issuer") or "",
                        json.dumps(sans, sort_keys=True),
                        canonical_serial(
                            _strict_str(cert.get("serial_hex"), f"certificates[{c_idx}].serial_hex")
                        )
                        or "",
                        not_before,
                        not_after,
                        _strict_str(
                            cert.get("public_key_algorithm"),
                            f"certificates[{c_idx}].public_key_algorithm",
                        )
                        or "",
                        pk_bits,
                        _strict_str(
                            cert.get("public_key_param"),
                            f"certificates[{c_idx}].public_key_param",
                        ),
                        _strict_str(
                            cert.get("public_key_oid"), f"certificates[{c_idx}].public_key_oid"
                        ),
                        _strict_str(
                            cert.get("signature_algorithm"),
                            f"certificates[{c_idx}].signature_algorithm",
                        )
                        or "",
                        _strict_str(
                            cert.get("signature_oid"), f"certificates[{c_idx}].signature_oid"
                        ),
                        is_ca,
                        is_self_signed,
                        json.dumps(ku_norm),
                        json.dumps(eku_norm),
                    )
                )

        if cnsa2_ok and proto in TLS_BEARING_PROTOCOLS:
            if not parsed_certs:
                raise ValueError(
                    f"line {line_no}: inconsistent grading: CNSA_2_0_READY TLS requires "
                    "non-empty certificates"
                )
            if not any(cert_row[0] == 0 for cert_row in parsed_certs):
                raise ValueError(
                    f"line {line_no}: inconsistent grading: CNSA_2_0_READY TLS requires "
                    "a leaf certificate at position 0"
                )
            for cert_row in parsed_certs:
                c_pos = cert_row[0]
                c_pk = cert_row[10]
                c_param = cert_row[12]
                c_sig = cert_row[14]
                if not _is_mldsa87_cert(c_pk, c_param, c_sig):
                    raise ValueError(
                        f"line {line_no}: inconsistent grading: CNSA_2_0_READY TLS certificate "
                        f"position {c_pos} requires ML-DSA-87 public key and signature, "
                        f"got pk={c_pk!r} param={c_param!r} sig={c_sig!r}"
                    )

        nist_meta = _validate_nist_transition(grading.get("nist_transition"), line_no)

        scanned_dt = _parse_iso_utc(_strict_str(obj.get("scanned_at"), "scanned_at"), now_dt)
        scan_ids.add(sid)
        records.append(
            (
                sid,
                ek,
                line_no,
                obj,
                scanned_dt,
                effective_mb,
                chain_verified,
                cnsa2_gaps,
                parsed_certs,
                rec_redacted,
                chain_diags,
                quic_info_json,
                nist_meta,
            )
        )

    if not records:
        raise ValueError("input NDJSON contained zero records")
    if len(scan_ids) > 1:
        raise ValueError(f"expected single scan_id per ingest batch, found: {sorted(scan_ids)}")

    redacted_flags = {bool(r[9]) for r in records}
    if len(redacted_flags) > 1:
        raise ValueError("mixed redacted and unredacted records in a single wire scan batch")

    scan_id = next(iter(scan_ids))
    now_iso = now_dt.isoformat()
    earliest_iso = min(r[4] for r in records).isoformat()
    scan_redacted = next(iter(redacted_flags))
    scanner_version = (
        _strict_str(records[0][3].get("scanner_version"), "scanner_version") or "unknown"
    )

    with transaction(con):
        exists = con.execute("SELECT 1 FROM scans WHERE scan_id = ?", [scan_id]).fetchone()
        if exists is not None:
            if not replace:
                raise ValueError(
                    f"scan_id {scan_id!r} already exists (pass --replace to overwrite)"
                )
            con.execute("DELETE FROM correlations WHERE scan_id = ?", [scan_id])
            con.execute("DELETE FROM risk_assessments WHERE scan_id = ?", [scan_id])
            con.execute("DELETE FROM cert_chain_entries WHERE scan_id = ?", [scan_id])
            con.execute("DELETE FROM wire_observations WHERE scan_id = ?", [scan_id])
            con.execute("DELETE FROM scans WHERE scan_id = ?", [scan_id])

        con.execute(
            """
            INSERT INTO scans (
                scan_id, scanned_at, scanner_version, source_file, ingested_at,
                metadata_json, redacted
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [
                scan_id,
                earliest_iso,
                scanner_version,
                source_label,
                now_iso,
                json.dumps({"record_count": len(records)}),
                scan_redacted,
            ],
        )

        for (
            _,
            ek,
            _lno,
            rec,
            _,
            effective_mb,
            chain_verified,
            cnsa2_gaps,
            parsed_certs,
            _rec_redacted,
            chain_diags,
            quic_info_json,
            nist_meta,
        ) in records:
            target = rec["target"]
            pass1 = rec["pass1_classical"]
            pass2 = rec.get("pass2_pqc")
            grading = rec["grading"]
            tls1 = pass1.get("tls") or {}
            ssh1 = pass1.get("ssh") or {}
            ctrl = (pass2.get("control_probe") if pass2 else None) or {}

            p1_dur = _strict_int(pass1.get("duration_ms", 0), "pass1_classical.duration_ms") or 0
            p2_dur = (
                _strict_int(pass2.get("duration_ms"), "pass2_pqc.duration_ms", allow_none=True)
                if pass2
                else None
            )
            ch_bytes = (
                _strict_int(
                    pass2.get("client_hello_bytes"), "pass2_pqc.client_hello_bytes", allow_none=True
                )
                if pass2
                else None
            )

            p2_status = _strict_str(pass2.get("status"), "pass2_pqc.status") if pass2 else None
            p1_tls_ver = _strict_str(tls1.get("version"), "pass1_classical.tls.version")
            p1_tls_cipher = _strict_str(
                tls1.get("cipher_suite"), "pass1_classical.tls.cipher_suite"
            )
            p2_tls_ver = (
                _strict_str(pass2.get("negotiated_version"), "pass2_pqc.negotiated_version")
                if pass2
                else None
            )
            p2_tls_cipher = (
                _strict_str(
                    pass2.get("negotiated_cipher_suite"), "pass2_pqc.negotiated_cipher_suite"
                )
                if pass2
                else None
            )
            tls_ver = (p2_tls_ver or p1_tls_ver) if p2_status == "ok" else p1_tls_ver
            tls_cipher = (p2_tls_cipher or p1_tls_cipher) if p2_status == "ok" else p1_tls_cipher

            cnsa2_kex_ok = (
                _strict_bool(
                    pass2.get("cnsa2_kex_supported"),
                    "pass2_pqc.cnsa2_kex_supported",
                    default=False,
                )
                if pass2
                else False
            )
            downgrade_det = (
                _strict_bool(
                    pass2.get("downgrade_detected"),
                    "pass2_pqc.downgrade_detected",
                    default=False,
                )
                if pass2
                else False
            )
            cnsa2_compliant = _strict_bool(
                grading.get("cnsa2_compliant"), "grading.cnsa2_compliant", default=False
            )

            con.execute(
                """
                INSERT INTO wire_observations (
                    scan_id, endpoint_key, host, resolved_ip, port, sni, protocol,
                    pass1_status, pass1_duration_ms, tls_version, tls_cipher, pass1_kex,
                    pass2_executed, pass2_status, pass2_duration_ms, pass2_kex,
                    cnsa2_kex_supported, client_hello_bytes, control_probe_status,
                    middlebox_verdict, downgrade_detected,
                    ssh_banner, ssh_host_key_algo, ssh_host_key_sha256,
                    kex_grade, auth_grade, chain_auth_grade, pqc_readiness,
                    cnsa2_compliant, cnsa2_gaps_json, raw_record_json, chain_verified,
                    chain_diagnostics_json, quic_info_json,
                    nist_kex_status, nist_auth_status, nist_chain_auth_status,
                    nist_overall_status, nist_disallow_after, nist_hybrid_exception,
                    nist_as_of, nist_policy_source
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?,
                    ?, ?,
                    ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?
                )
                """,
                [
                    scan_id,
                    ek,
                    _strict_str(target.get("host"), "target.host") or "",
                    _strict_str(target.get("resolved_ip"), "target.resolved_ip"),
                    _strict_int(target.get("port"), "target.port"),
                    _strict_str(target.get("sni"), "target.sni"),
                    _strict_str(target.get("protocol"), "target.protocol") or "",
                    _strict_str(pass1.get("status"), "pass1_classical.status") or "unknown",
                    p1_dur,
                    tls_ver,
                    tls_cipher,
                    _strict_str(tls1.get("curve_id"), "tls.curve_id")
                    or _strict_str(ssh1.get("negotiated_kex"), "ssh.negotiated_kex"),
                    pass2 is not None,
                    p2_status,
                    p2_dur,
                    (
                        _strict_str(pass2.get("negotiated_curve_id"), "pass2.negotiated_curve_id")
                        or _strict_str(pass2.get("negotiated_ssh_kex"), "pass2.negotiated_ssh_kex")
                    )
                    if pass2
                    else None,
                    cnsa2_kex_ok,
                    ch_bytes,
                    _strict_str(ctrl.get("status"), "control_probe.status"),
                    effective_mb,
                    downgrade_det,
                    _strict_str(ssh1.get("banner"), "ssh.banner"),
                    _strict_str(
                        ssh1.get("negotiated_host_key_algo"), "ssh.negotiated_host_key_algo"
                    ),
                    _strict_str(
                        ssh1.get("host_key_fingerprint_sha256"), "ssh.host_key_fingerprint_sha256"
                    ),
                    grading["kex_grade"],
                    grading["auth_grade"],
                    grading["chain_auth_grade"],
                    grading["pqc_readiness"],
                    cnsa2_compliant,
                    json.dumps(cnsa2_gaps, sort_keys=True),
                    json.dumps(rec, sort_keys=True),
                    chain_verified,
                    json.dumps(chain_diags),
                    quic_info_json,
                    *nist_meta,
                ],
            )

            for cert_row in parsed_certs:
                con.execute(
                    """
                    INSERT INTO cert_chain_entries (
                        scan_id, endpoint_key, position, der_bytes, sha256, spki_sha256,
                        subject, issuer, sans_json, serial_hex, not_before, not_after,
                        pubkey_algo, pubkey_bits, pubkey_param, pubkey_oid,
                        sig_algo, sig_oid, is_ca, is_self_signed,
                        key_usage_json, eku_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [scan_id, ek, *cert_row],
                )

    return scan_id, len(records)


def ingest_wire_file(
    con: duckdb.DuckDBPyConnection,
    path: str | Path,
    *,
    replace: bool = False,
) -> tuple[str, int]:
    """Ingest a pqcmap NDJSON file (or '-' for stdin)."""
    if str(path) == "-":
        raw_stdin = getattr(sys.stdin, "buffer", sys.stdin)
        return ingest_wire_stream(con, raw_stdin, "stdin", replace=replace)
    p = Path(path)
    with open_regular_file_nofollow(p, "wire NDJSON", binary=True) as fh:
        return ingest_wire_stream(con, fh, str(p), replace=replace)
