"""Auditable Mosca HNDL risk tiering aligned to CNSA 2.0, OMB M-26-15, and EO 14412."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import duckdb

from pqcmap_cbom.crypto_norm import BLOCKING_MIDDLEBOX_VERDICTS, TLS_BEARING_PROTOCOLS
from pqcmap_cbom.db import transaction
from pqcmap_cbom.inventory import match_service

TIER_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_AUTH_SAFE_READINESS = frozenset({"CNSA_2_0_READY", "HYBRID_NIST_FULL", "PARTIAL_AUTH_ONLY"})


def _resolve_chain_verified(
    protocol: str,
    chain_verified: object,
    raw_record_json: str | None,
) -> bool | None:
    """Resolve TLS peer chain verification, falling back to raw_record_json for legacy rows."""
    if protocol not in TLS_BEARING_PROTOCOLS:
        return None
    if isinstance(chain_verified, bool):
        return chain_verified
    if raw_record_json:
        try:
            rec = json.loads(raw_record_json)
        except (json.JSONDecodeError, TypeError):
            return False
        if isinstance(rec, dict):
            p1 = rec.get("pass1_classical")
            if isinstance(p1, dict):
                tls1 = p1.get("tls")
                if isinstance(tls1, dict):
                    return tls1.get("chain_verified") is True
    return False


def _match_service(
    endpoint_key: str,
    host: str,
    services: list[dict],
    sni: str | None = None,
) -> dict | None:
    return match_service(endpoint_key, host, sni, services)


def assess_risks(
    con: duckdb.DuckDBPyConnection,
    scan_id: str,
    *,
    run_id: str | None = None,
    crqc_horizon_year: int = 2030,
    current_year: int | None = None,
) -> dict[str, int | str]:
    """Score wire observations with Mosca X+Y>Z HNDL logic (middleboxes never downgrade HNDL)."""
    if not run_id:
        run_id = f"risk-{scan_id}"
    if current_year is None:
        current_year = datetime.now(UTC).year
    mosca_z = max(0, crqc_horizon_year - current_year)
    now_iso = datetime.now(UTC).isoformat()

    services = [
        {
            "service_name": r[0],
            "endpoint_pattern": r[1],
            "host_pattern": r[2],
            "exposure": r[3],
            "system_type": r[4],
            "data_retention_years": int(r[5]),
            "migration_years": int(r[6]),
            "criticality": r[7],
            "priority_order": int(r[8]),
        }
        for r in con.execute(
            """
            SELECT service_name, endpoint_pattern, host_pattern, exposure, system_type,
                   data_retention_years, migration_years, criticality,
                   COALESCE(priority_order, 0) AS priority_order
            FROM service_inventory
            ORDER BY priority_order ASC, service_name ASC
            """
        ).fetchall()
    ]

    wire_cols = {row[1] for row in con.execute("PRAGMA table_info('wire_observations')").fetchall()}
    if "chain_verified" in wire_cols:
        wire_sql = """
        SELECT endpoint_key, host, sni, protocol, kex_grade, auth_grade, chain_auth_grade,
               pqc_readiness, cnsa2_compliant, middlebox_verdict, chain_verified, raw_record_json
        FROM wire_observations
        WHERE scan_id = ?
        ORDER BY endpoint_key ASC
        """
    else:
        wire_sql = """
        SELECT endpoint_key, host, sni, protocol, kex_grade, auth_grade, chain_auth_grade,
               pqc_readiness, cnsa2_compliant, middlebox_verdict,
               NULL AS chain_verified, raw_record_json
        FROM wire_observations
        WHERE scan_id = ?
        ORDER BY endpoint_key ASC
        """
    wire_rows = con.execute(wire_sql, [scan_id]).fetchall()

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    inserts: list[tuple] = []

    for (
        ep_key,
        host,
        sni,
        proto,
        kex_g,
        auth_g,
        chain_g,
        readiness,
        cnsa2_ok,
        mb,
        chain_verified_col,
        raw_rec_json,
    ) in wire_rows:
        proto_norm = (proto or "").strip().lower()
        tls_chain_verified = _resolve_chain_verified(proto_norm, chain_verified_col, raw_rec_json)
        tls_chain_unverified = (
            proto_norm in TLS_BEARING_PROTOCOLS and tls_chain_verified is not True
        )
        svc = _match_service(ep_key, host, services, sni=sni)
        svc_name = svc["service_name"] if svc else None
        exposure = svc["exposure"] if svc else "internal"
        sys_type = svc["system_type"] if svc else "standard"
        x_years = svc["data_retention_years"] if svc else 5
        y_years = svc["migration_years"] if svc else 2
        mosca_exceeded = (crqc_horizon_year <= current_year) or ((x_years + y_years) > mosca_z)

        rationale: list[str] = []
        gates: list[str] = ["EO_14412"]
        if sys_type == "nss":
            gates.extend(["CNSA_2_0_2027_ACQUISITION", "CNSA_2_0_2030_SIGNING"])
        elif sys_type in {"hva", "fce"}:
            gates.extend(["OMB_M26_15_2030_KEX", "OMB_M26_15_2031_AUTH"])

        kex_nist_safe = kex_g in {"CNSA_2_0", "HYBRID_NIST"}
        kex_quantum_safe = kex_nist_safe or kex_g == "HYBRID_NON_NIST"
        kex_weak = kex_g in {"CLASSICAL_WEAK", "UNKNOWN"}
        auth_grades_quantum_safe = (chain_g in {"CNSA_2_0", "PQC_NIST"}) and (
            auth_g in {"CNSA_2_0", "PQC_NIST"}
        )
        auth_quantum_safe = (
            auth_grades_quantum_safe
            and (proto_norm not in TLS_BEARING_PROTOCOLS or tls_chain_verified is True)
            and (readiness in _AUTH_SAFE_READINESS)
        )
        auth_weak = bool({"CLASSICAL_WEAK", "UNKNOWN"} & {auth_g, chain_g})
        mb_blocked = readiness == "BLOCKED_MIDDLEBOX" or (mb in BLOCKING_MIDDLEBOX_VERDICTS)

        # Evaluate underlying cryptographic HNDL risk FIRST; middleboxes may only escalate.
        if readiness == "ERROR":
            tier = "MEDIUM"
            score = 40
            rationale.append("probe failed; endpoint cryptographic posture unverified")
        elif not kex_quantum_safe:
            if mosca_exceeded and (exposure in {"internet", "dmz"} or sys_type in {"nss", "hva"}):
                tier = "CRITICAL"
                score = 95 if (kex_weak or auth_weak) else 90
                rationale.append(
                    f"classical KEX ({kex_g}) exposed to HNDL "
                    f"with X+Y={x_years + y_years} > Z={mosca_z}"
                )
            elif mosca_exceeded or kex_weak:
                tier = "HIGH"
                score = 75 if (kex_weak or auth_weak) else 70
                rationale.append(f"classical KEX ({kex_g}) requires hybrid ML-KEM upgrade")
            else:
                tier = "MEDIUM"
                if sys_type == "nss":
                    score = 64 if auth_weak else (62 if not auth_quantum_safe else 58)
                elif sys_type in {"hva", "fce"}:
                    score = 58 if auth_weak else (56 if not auth_quantum_safe else 54)
                else:
                    score = 55 if auth_weak else (50 if not auth_quantum_safe else 46)
                rationale.append(
                    f"classical KEX ({kex_g}) within current Mosca horizon "
                    f"(X+Y={x_years + y_years} <= Z={mosca_z})"
                )
        elif kex_g == "HYBRID_NON_NIST" and not auth_quantum_safe:
            tier = "MEDIUM"
            if sys_type == "nss":
                score = 60 if auth_weak else 58
            elif sys_type in {"hva", "fce"}:
                score = 56 if auth_weak else 54
            else:
                score = 54 if auth_weak else 46
            if tls_chain_unverified:
                rationale.append(
                    f"non-NIST hybrid KEX ({kex_g}) requires FIPS 203 ML-KEM migration and "
                    f"TLS certificate chain is unverified (leaf={auth_g}, chain={chain_g})"
                )
            elif auth_grades_quantum_safe:
                rationale.append(
                    f"non-NIST hybrid KEX ({kex_g}) requires FIPS 203 ML-KEM migration and "
                    f"PQC authentication is unconfirmed by readiness={readiness} "
                    f"(leaf={auth_g}, chain={chain_g})"
                )
            else:
                rationale.append(
                    f"non-NIST hybrid KEX ({kex_g}) requires FIPS 203 ML-KEM migration and "
                    f"authentication (leaf={auth_g}, chain={chain_g}) remains classical"
                )
        elif kex_g == "HYBRID_NON_NIST":
            if sys_type in {"nss", "hva", "fce"}:
                tier = "MEDIUM"
                score = 52
                rationale.append(
                    f"non-NIST hybrid KEX ({kex_g}) requires FIPS 203 ML-KEM migration "
                    f"for {sys_type}"
                )
            else:
                tier = "LOW"
                score = 28
                rationale.append(
                    f"non-NIST hybrid KEX ({kex_g}) with PQC auth "
                    f"(leaf={auth_g}, chain={chain_g}); migrate KEX to FIPS 203 ML-KEM"
                )
        elif not auth_quantum_safe:
            tier = "MEDIUM"
            if sys_type == "nss":
                score = 57 if auth_weak else 55
            elif auth_weak:
                score = 50
            else:
                score = 42
            if tls_chain_unverified:
                rationale.append(
                    f"{readiness}: hybrid NIST KEX mitigates passive HNDL, but TLS certificate "
                    f"chain is unverified (leaf={auth_g}, chain={chain_g}); "
                    "authentication untrusted"
                )
            elif auth_grades_quantum_safe:
                rationale.append(
                    f"{readiness}: passive HNDL mitigated, but PQC authentication is "
                    f"unconfirmed by readiness (leaf={auth_g}, chain={chain_g})"
                )
            elif sys_type == "nss":
                rationale.append(
                    "PARTIAL_KEX_ONLY: hybrid NIST KEX mitigates passive HNDL, "
                    f"but auth (leaf={auth_g}, chain={chain_g}) still classical"
                )
            elif auth_weak:
                rationale.append(
                    "PARTIAL_KEX_ONLY: hybrid NIST KEX mitigates passive HNDL, "
                    f"but weak classical auth (leaf={auth_g}, chain={chain_g}) present"
                )
            else:
                rationale.append(
                    "PARTIAL_KEX_ONLY: passive HNDL mitigated; "
                    f"plan ML-DSA auth migration (leaf={auth_g}, chain={chain_g})"
                )
        elif (
            cnsa2_ok
            and readiness == "CNSA_2_0_READY"
            and kex_g == "CNSA_2_0"
            and auth_g == "CNSA_2_0"
            and chain_g == "CNSA_2_0"
        ):
            tier = "LOW"
            score = 10
            rationale.append(
                "endpoint satisfies full CNSA 2.0 TLS 1.3 + ML-KEM-1024 + ML-DSA-87 posture"
            )
        else:
            tier = "LOW"
            score = 22
            rationale.append(
                f"hybrid NIST PQC active (kex={kex_g}, leaf={auth_g}, chain={chain_g}); "
                "gap remains for strict CNSA 2.0"
            )

        if tls_chain_unverified and not any("unverified" in r for r in rationale):
            rationale.append("TLS certificate chain is unverified; certificate identity untrusted")

        if mb_blocked:
            mb_tier = (
                "HIGH"
                if (exposure in {"internet", "dmz"} or sys_type in {"nss", "hva"})
                else "MEDIUM"
            )
            mb_score = 78 if mb_tier == "HIGH" else 58
            if TIER_RANK[mb_tier] > TIER_RANK[tier]:
                tier = mb_tier
            score = max(score, mb_score)
            rationale.append(f"middlebox interference ({mb}) blocks hybrid PQC deployment")

        if exposure in {"internet", "dmz"}:
            score = min(100, score + 3)
            rationale.append(f"exposure={exposure}")
        if sys_type == "nss":
            rationale.append("system_type=nss (Jan 1, 2027 CNSA 2.0 acquisition gate)")

        counts[tier] += 1
        inserts.append(
            (
                run_id,
                scan_id,
                ep_key,
                svc_name,
                tier,
                score,
                x_years,
                y_years,
                mosca_z,
                mosca_exceeded,
                json.dumps(sorted(set(gates))),
                json.dumps(rationale),
                now_iso,
            )
        )

    with transaction(con):
        # Supersede prior risk assessments for this scan_id cleanly.
        con.execute("DELETE FROM risk_assessments WHERE scan_id = ?", [scan_id])
        for row in inserts:
            con.execute(
                """
                INSERT INTO risk_assessments (
                    run_id, scan_id, endpoint_key, service_name, hndl_tier, hndl_score,
                    mosca_x_years, mosca_y_years, mosca_z_years, mosca_exceeded,
                    regulatory_gates_json, rationale_json, assessed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                list(row),
            )

    return {"run_id": run_id, **counts}
