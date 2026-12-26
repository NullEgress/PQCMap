"""Scan-to-scan cryptographic drift diff engine."""

from __future__ import annotations

import duckdb

from pqcmap_cbom.db import resolve_scan_id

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


def diff_scans(con: duckdb.DuckDBPyConnection, base_scan_id: str, new_scan_id: str) -> dict:
    """Compare two immutable DuckDB scan snapshots for regressions, upgrades, and drift."""
    if not isinstance(base_scan_id, str) or not isinstance(new_scan_id, str):
        raise ValueError("base_scan_id and new_scan_id must be non-None strings")
    base_sid = resolve_scan_id(con, base_scan_id)
    new_sid = resolve_scan_id(con, new_scan_id)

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

    result: dict = {
        "base_scan_id": base_sid,
        "new_scan_id": new_sid,
        "new_endpoints": sorted(curr_keys - base_keys),
        "removed_endpoints": sorted(base_keys - curr_keys),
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

    for ep in sorted(base_keys & curr_keys):
        b, c = base[ep], curr[ep]
        br_k, cr_k = KEX_RANK.get(b["kex_grade"], -1), KEX_RANK.get(c["kex_grade"], -1)
        kex_recovered = br_k == -1 and cr_k >= 0
        if cr_k < br_k:
            result["kex_regressions"].append(
                {"endpoint_key": ep, "from": b["kex_grade"], "to": c["kex_grade"]}
            )
        elif br_k >= 0 and cr_k > br_k:
            result["kex_upgrades"].append(
                {"endpoint_key": ep, "from": b["kex_grade"], "to": c["kex_grade"]}
            )

        br_ca, cr_ca = (
            AUTH_RANK.get(b["chain_auth_grade"], -1),
            AUTH_RANK.get(c["chain_auth_grade"], -1),
        )
        br_la, cr_la = AUTH_RANK.get(b["auth_grade"], -1), AUTH_RANK.get(c["auth_grade"], -1)
        auth_recovered = (br_ca == -1 and cr_ca >= 0) or (br_la == -1 and cr_la >= 0)
        if cr_ca < br_ca or cr_la < br_la:
            result["auth_regressions"].append(
                {
                    "endpoint_key": ep,
                    "from": f"{b['auth_grade']}/{b['chain_auth_grade']}",
                    "to": f"{c['auth_grade']}/{c['chain_auth_grade']}",
                }
            )
        elif (br_ca >= 0 and cr_ca > br_ca) or (br_la >= 0 and cr_la > br_la):
            result["auth_upgrades"].append(
                {
                    "endpoint_key": ep,
                    "from": f"{b['auth_grade']}/{b['chain_auth_grade']}",
                    "to": f"{c['auth_grade']}/{c['chain_auth_grade']}",
                }
            )

        br_r, cr_r = (
            READINESS_RANK.get(b["pqc_readiness"], -1),
            READINESS_RANK.get(c["pqc_readiness"], -1),
        )
        readiness_recovered = br_r == -1 and cr_r >= 0
        if cr_r < br_r:
            result["readiness_regressions"].append(
                {"endpoint_key": ep, "from": b["pqc_readiness"], "to": c["pqc_readiness"]}
            )

        if kex_recovered or auth_recovered or readiness_recovered:
            result["probe_recoveries"].append(
                {
                    "endpoint_key": ep,
                    "from_kex": b["kex_grade"],
                    "to_kex": c["kex_grade"],
                    "from_auth": f"{b['auth_grade']}/{b['chain_auth_grade']}",
                    "to_auth": f"{c['auth_grade']}/{c['chain_auth_grade']}",
                    "from_readiness": b["pqc_readiness"],
                    "to_readiness": c["pqc_readiness"],
                }
            )

        if b["cnsa2_compliant"] and not c["cnsa2_compliant"]:
            result["cnsa2_regressions"].append({"endpoint_key": ep, "from": True, "to": False})

        if b["leaf_sha256"] and c["leaf_sha256"] and b["leaf_sha256"] != c["leaf_sha256"]:
            result["cert_rotations"].append(
                {"endpoint_key": ep, "from": b["leaf_sha256"], "to": c["leaf_sha256"]}
            )

        if (
            b["ssh_host_key_sha256"]
            and c["ssh_host_key_sha256"]
            and b["ssh_host_key_sha256"] != c["ssh_host_key_sha256"]
        ):
            result["ssh_host_key_rotations"].append(
                {
                    "endpoint_key": ep,
                    "from": b["ssh_host_key_sha256"],
                    "to": c["ssh_host_key_sha256"],
                }
            )

        if b["middlebox_verdict"] != c["middlebox_verdict"]:
            result["middlebox_changes"].append(
                {"endpoint_key": ep, "from": b["middlebox_verdict"], "to": c["middlebox_verdict"]}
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
