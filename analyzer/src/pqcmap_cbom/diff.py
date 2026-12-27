"""Scan-to-scan cryptographic drift diff engine."""

from __future__ import annotations

import duckdb

from pqcmap_cbom.crypto_norm import ALLOWED_MIDDLEBOX_VERDICTS
from pqcmap_cbom.db import resolve_scan_id
from pqcmap_cbom.redact import Redactor

KEX_RANK = {
    "CNSA_2_0": 4,
    "HYBRID_NIST": 3,
    "HYBRID_NON_NIST": 2,
    "CLASSICAL_STRONG": 1,
    "CLASSICAL_WEAK": 0,
    "UNKNOWN": -1,
}

AUTH_RANK = {
    "CNSA_2_0": 4,
    "PQC_NIST": 3,
    "CLASSICAL_STRONG": 1,
    "CLASSICAL_WEAK": 0,
    "UNKNOWN": -1,
}

READINESS_RANK = {
    "CNSA_2_0_READY": 5,
    "HYBRID_NIST_FULL": 4,
    "PARTIAL_KEX_ONLY": 3,
    "PARTIAL_AUTH_ONLY": 2,
    "NONE": 1,
    "BLOCKED_MIDDLEBOX": 0,
    "ERROR": -1,
}


def _redact_enum(
    value: str | None,
    allowed: set[str] | frozenset[str] | dict[str, int],
    redactor: Redactor | None,
) -> str | None:
    if redactor is None or value is None or not value:
        return value
    if value in allowed:
        return value
    return redactor.token(value)


def _redact_cert_digest(value: str, redactor: Redactor | None) -> str:
    if redactor is None or not value:
        return value
    if value.startswith("sha256:"):
        return redactor.sha256_digest(value)
    if len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value):
        return redactor.hex_digest(value)
    return redactor.sha256_digest(value)


def _redact_ssh_fp(value: str, redactor: Redactor | None) -> str:
    if redactor is None or not value:
        return value
    if value.startswith("SHA256:"):
        return redactor.ssh_fingerprint(value)
    if value.startswith("sha256:"):
        return redactor.sha256_digest(value)
    if len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value):
        return redactor.hex_digest(value)
    return redactor.ssh_fingerprint(value)


def diff_scans(
    con: duckdb.DuckDBPyConnection,
    base_scan_id: str,
    new_scan_id: str,
    redactor: Redactor | None = None,
) -> dict:
    """Compare two immutable DuckDB scan snapshots for regressions, upgrades, and drift."""
    if not isinstance(base_scan_id, str) or not isinstance(new_scan_id, str):
        raise ValueError("base_scan_id and new_scan_id must be non-None strings")
    base_sid = resolve_scan_id(con, base_scan_id)
    new_sid = resolve_scan_id(con, new_scan_id)

    scan_cols = {row[1] for row in con.execute("PRAGMA table_info('scans')").fetchall()}
    base_already_redacted = False
    new_already_redacted = False
    if "redacted" in scan_cols:
        brow = con.execute(
            "SELECT COALESCE(redacted, FALSE) FROM scans WHERE scan_id = ?", [base_sid]
        ).fetchone()
        if brow is not None:
            base_already_redacted = bool(brow[0])
        nrow = con.execute(
            "SELECT COALESCE(redacted, FALSE) FROM scans WHERE scan_id = ?", [new_sid]
        ).fetchone()
        if nrow is not None:
            new_already_redacted = bool(nrow[0])
    if base_already_redacted != new_already_redacted:
        raise ValueError("cannot diff redacted scan against unredacted scan")
    both_already_redacted = base_already_redacted and new_already_redacted

    def load_map(sid: str) -> dict[str, dict]:
        rows = con.execute(
            """
            SELECT endpoint_key, kex_grade, auth_grade, chain_auth_grade, pqc_readiness,
                   middlebox_verdict, cnsa2_compliant, ssh_host_key_sha256
            FROM wire_observations
            WHERE scan_id = ?
            """,
            [sid],
        ).fetchall()
        certs: dict[str, list[str]] = {}
        for ep, sha in con.execute(
            "SELECT endpoint_key, sha256 FROM cert_chain_entries "
            "WHERE scan_id = ? AND position = 0",
            [sid],
        ).fetchall():
            certs.setdefault(ep, []).append(sha)
        return {
            r[0]: {
                "kex_grade": r[1],
                "auth_grade": r[2],
                "chain_auth_grade": r[3],
                "pqc_readiness": r[4],
                "middlebox_verdict": r[5],
                "cnsa2_compliant": bool(r[6]),
                "ssh_host_key_sha256": r[7],
                "leaf_sha256": certs.get(r[0], [None])[0],
            }
            for r in rows
        }

    base = load_map(base_sid)
    curr = load_map(new_sid)
    base_keys = set(base)
    curr_keys = set(curr)

    new_eps = (
        sorted(
            redactor.endpoint_for_scan(ep, scan_already_redacted=new_already_redacted)
            for ep in (curr_keys - base_keys)
        )
        if redactor is not None
        else sorted(curr_keys - base_keys)
    )
    removed_eps = (
        sorted(
            redactor.endpoint_for_scan(ep, scan_already_redacted=base_already_redacted)
            for ep in (base_keys - curr_keys)
        )
        if redactor is not None
        else sorted(base_keys - curr_keys)
    )

    result: dict = {
        "base_scan_id": redactor.token(base_sid) if redactor is not None else base_sid,
        "new_scan_id": redactor.token(new_sid) if redactor is not None else new_sid,
        "new_endpoints": new_eps,
        "removed_endpoints": removed_eps,
        "kex_regressions": [],
        "kex_upgrades": [],
        "auth_regressions": [],
        "auth_upgrades": [],
        "readiness_regressions": [],
        "cnsa2_regressions": [],
        "cert_rotations": [],
        "ssh_host_key_rotations": [],
        "middlebox_changes": [],
        "probe_recoveries": [],
    }

    common_pairs = (
        sorted(
            (
                redactor.endpoint_for_scan(ep, scan_already_redacted=both_already_redacted),
                ep,
            )
            for ep in (base_keys & curr_keys)
        )
        if redactor is not None
        else [(ep, ep) for ep in sorted(base_keys & curr_keys)]
    )

    for out_ep, ep in common_pairs:
        b, c = base[ep], curr[ep]
        b_kex = _redact_enum(b["kex_grade"], KEX_RANK, redactor)
        c_kex = _redact_enum(c["kex_grade"], KEX_RANK, redactor)
        b_auth = _redact_enum(b["auth_grade"], AUTH_RANK, redactor)
        c_auth = _redact_enum(c["auth_grade"], AUTH_RANK, redactor)
        b_chain = _redact_enum(b["chain_auth_grade"], AUTH_RANK, redactor)
        c_chain = _redact_enum(c["chain_auth_grade"], AUTH_RANK, redactor)
        b_ready = _redact_enum(b["pqc_readiness"], READINESS_RANK, redactor)
        c_ready = _redact_enum(c["pqc_readiness"], READINESS_RANK, redactor)
        b_mb = _redact_enum(b["middlebox_verdict"], ALLOWED_MIDDLEBOX_VERDICTS, redactor)
        c_mb = _redact_enum(c["middlebox_verdict"], ALLOWED_MIDDLEBOX_VERDICTS, redactor)

        br_k, cr_k = KEX_RANK.get(b["kex_grade"], -1), KEX_RANK.get(c["kex_grade"], -1)
        kex_recovered = br_k == -1 and cr_k >= 0
        if cr_k < br_k:
            result["kex_regressions"].append({"endpoint_key": out_ep, "from": b_kex, "to": c_kex})
        elif br_k >= 0 and cr_k > br_k:
            result["kex_upgrades"].append({"endpoint_key": out_ep, "from": b_kex, "to": c_kex})

        br_ca, cr_ca = (
            AUTH_RANK.get(b["chain_auth_grade"], -1),
            AUTH_RANK.get(c["chain_auth_grade"], -1),
        )
        br_la, cr_la = AUTH_RANK.get(b["auth_grade"], -1), AUTH_RANK.get(c["auth_grade"], -1)
        auth_recovered = (br_ca == -1 and cr_ca >= 0) or (br_la == -1 and cr_la >= 0)
        if cr_ca < br_ca or cr_la < br_la:
            result["auth_regressions"].append(
                {
                    "endpoint_key": out_ep,
                    "from": f"{b_auth}/{b_chain}",
                    "to": f"{c_auth}/{c_chain}",
                }
            )
        elif (br_ca >= 0 and cr_ca > br_ca) or (br_la >= 0 and cr_la > br_la):
            result["auth_upgrades"].append(
                {
                    "endpoint_key": out_ep,
                    "from": f"{b_auth}/{b_chain}",
                    "to": f"{c_auth}/{c_chain}",
                }
            )

        br_r, cr_r = (
            READINESS_RANK.get(b["pqc_readiness"], -1),
            READINESS_RANK.get(c["pqc_readiness"], -1),
        )
        readiness_recovered = br_r == -1 and cr_r >= 0
        if cr_r < br_r:
            result["readiness_regressions"].append(
                {"endpoint_key": out_ep, "from": b_ready, "to": c_ready}
            )

        if kex_recovered or auth_recovered or readiness_recovered:
            result["probe_recoveries"].append(
                {
                    "endpoint_key": out_ep,
                    "from_kex": b_kex,
                    "to_kex": c_kex,
                    "from_auth": f"{b_auth}/{b_chain}",
                    "to_auth": f"{c_auth}/{c_chain}",
                    "from_readiness": b_ready,
                    "to_readiness": c_ready,
                }
            )

        if b["cnsa2_compliant"] and not c["cnsa2_compliant"]:
            result["cnsa2_regressions"].append({"endpoint_key": out_ep, "from": True, "to": False})

        if b["leaf_sha256"] and c["leaf_sha256"] and b["leaf_sha256"] != c["leaf_sha256"]:
            result["cert_rotations"].append(
                {
                    "endpoint_key": out_ep,
                    "from": _redact_cert_digest(b["leaf_sha256"], redactor),
                    "to": _redact_cert_digest(c["leaf_sha256"], redactor),
                }
            )

        if (
            b["ssh_host_key_sha256"]
            and c["ssh_host_key_sha256"]
            and b["ssh_host_key_sha256"] != c["ssh_host_key_sha256"]
        ):
            result["ssh_host_key_rotations"].append(
                {
                    "endpoint_key": out_ep,
                    "from": _redact_ssh_fp(b["ssh_host_key_sha256"], redactor),
                    "to": _redact_ssh_fp(c["ssh_host_key_sha256"], redactor),
                }
            )

        if b["middlebox_verdict"] != c["middlebox_verdict"]:
            result["middlebox_changes"].append(
                {"endpoint_key": out_ep, "from": b_mb, "to": c_mb}
            )

    result["summary_counts"] = {
        "new_endpoints": len(result["new_endpoints"]),
        "removed_endpoints": len(result["removed_endpoints"]),
        "kex_regressions": len(result["kex_regressions"]),
        "kex_upgrades": len(result["kex_upgrades"]),
        "auth_regressions": len(result["auth_regressions"]),
        "auth_upgrades": len(result["auth_upgrades"]),
        "readiness_regressions": len(result["readiness_regressions"]),
        "cnsa2_regressions": len(result["cnsa2_regressions"]),
        "cert_rotations": len(result["cert_rotations"]),
        "ssh_host_key_rotations": len(result["ssh_host_key_rotations"]),
        "middlebox_changes": len(result["middlebox_changes"]),
        "probe_recoveries": len(result["probe_recoveries"]),
    }
    return result
