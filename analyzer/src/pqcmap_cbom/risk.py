"""Auditable Mosca HNDL risk tiering aligned to CNSA 2.0, OMB M-26-15, and EO 14412."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime
from typing import Any

import duckdb

from pqcmap_cbom.crypto_norm import BLOCKING_MIDDLEBOX_VERDICTS, TLS_BEARING_PROTOCOLS
from pqcmap_cbom.db import transaction
from pqcmap_cbom.inventory import match_service
from pqcmap_cbom.nist_policy import (
    DISALLOW_IMMEDIATE,
    STATUS_ACCEPTABLE,
    STATUS_ACCEPTABLE_HYBRID,
    STATUS_DEPRECATED,
    STATUS_DISALLOWED,
    STATUS_UNKNOWN,
    NistPolicy,
    default_policy,
    earliest_disallow,
    eval_cert,
    evaluate_wire_observation_nist,
    normalize_as_of,
    worst_status,
)

TIER_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_AUTH_SAFE_READINESS = frozenset({"CNSA_2_0_READY", "HYBRID_NIST_FULL", "PARTIAL_AUTH_ONLY"})


def _extract_ssh_bits_and_ca(
    raw_record_json: str | None,
) -> tuple[int | None, str | None, int | None]:
    """Extract SSH host-key bit size and CA metadata from stored raw_record_json."""
    if not raw_record_json:
        return (None, None, None)
    try:
        rec = json.loads(raw_record_json)
    except (json.JSONDecodeError, TypeError):
        return (None, None, None)
    if not isinstance(rec, dict):
        return (None, None, None)
    p1 = rec.get("pass1_classical")
    if not isinstance(p1, dict):
        return (None, None, None)
    ssh1 = p1.get("ssh")
    if not isinstance(ssh1, dict):
        return (None, None, None)
    hk_bits = ssh1.get("host_key_bits")
    ca_algo = ssh1.get("host_key_ca_algo")
    ca_bits = ssh1.get("host_key_ca_bits")
    return (
        hk_bits if isinstance(hk_bits, int) and not isinstance(hk_bits, bool) else None,
        ca_algo if isinstance(ca_algo, str) else None,
        ca_bits if isinstance(ca_bits, int) and not isinstance(ca_bits, bool) else None,
    )


def _infer_nist_from_grades(
    kex_g: str,
    auth_g: str,
    chain_g: str,
    as_of_date: date,
    pol: NistPolicy,
) -> tuple[str, str, str, str]:
    """Fallback NIST status inference for minimal SQL fixtures lacking raw wire details."""
    sub = pol.ecc_sub384
    sub_st = STATUS_DISALLOWED if as_of_date > sub.disallow_after_date else STATUS_DEPRECATED

    def grade_to_status(g: str, *, is_kex: bool) -> tuple[str, str]:
        if g == "CLASSICAL_WEAK":
            return (STATUS_DISALLOWED, DISALLOW_IMMEDIATE)
        if g == "CLASSICAL_DEPRECATED":
            return (sub_st, sub.disallow_after)
        if g in {"CNSA_2_0", "PQC_NIST"}:
            return (STATUS_ACCEPTABLE, "")
        if g == "HYBRID_NIST":
            return (STATUS_ACCEPTABLE_HYBRID if is_kex else STATUS_ACCEPTABLE, "")
        if g == "CLASSICAL_STRONG":
            tr = pol.classical_transitional
            if as_of_date > tr.disallow_after_date:
                return (STATUS_DISALLOWED, tr.disallow_after)
            if as_of_date > tr.deprecated_after_date:
                return (STATUS_DEPRECATED, tr.disallow_after)
            return (STATUS_ACCEPTABLE, tr.disallow_after)
        return (STATUS_UNKNOWN, "")

    kst, kdis = grade_to_status(kex_g, is_kex=True)
    ast, adis = grade_to_status(auth_g, is_kex=False)
    cst, cdis = grade_to_status(chain_g, is_kex=False)
    overall = worst_status(kst, worst_status(ast, cst))
    dis = earliest_disallow(kdis, earliest_disallow(adis, cdis))
    return (kst, cst, overall, dis)


def evaluate_scan_nist_statuses(
    con: duckdb.DuckDBPyConnection,
    scan_id: str,
    *,
    as_of: date | datetime | str | None = None,
    nist_policy: NistPolicy | None = None,
) -> dict[str, tuple[str, str]]:
    """Return {endpoint_key: (overall_nist_status, disallow_after)} for gate & what-if checks."""
    pol = nist_policy or default_policy()
    eval_date = normalize_as_of(as_of)
    force_reeval = as_of is not None or nist_policy is not None

    wire_cols = {row[1] for row in con.execute("PRAGMA table_info('wire_observations')").fetchall()}
    if "nist_overall_status" in wire_cols:
        eval_sql = """
        SELECT endpoint_key, protocol, pass1_status, tls_version, tls_cipher,
               pass1_kex, pass2_status, pass2_kex, cnsa2_kex_supported,
               downgrade_detected, ssh_host_key_algo, kex_grade, auth_grade,
               chain_auth_grade, raw_record_json,
               nist_overall_status, nist_disallow_after
        FROM wire_observations
        WHERE scan_id = ?
        ORDER BY endpoint_key ASC
        """
    else:
        eval_sql = """
        SELECT endpoint_key, protocol, pass1_status, tls_version, tls_cipher,
               pass1_kex, pass2_status, pass2_kex, cnsa2_kex_supported,
               downgrade_detected, ssh_host_key_algo, kex_grade, auth_grade,
               chain_auth_grade, raw_record_json,
               NULL AS nist_overall_status, NULL AS nist_disallow_after
        FROM wire_observations
        WHERE scan_id = ?
        ORDER BY endpoint_key ASC
        """
    rows = con.execute(eval_sql, [scan_id]).fetchall()

    certs_by_ep: dict[str, list[dict[str, Any]]] = {}
    for ep, pk_a, pk_b, pk_p, sig_a in con.execute(
        """
        SELECT endpoint_key, pubkey_algo, pubkey_bits, pubkey_param, sig_algo
        FROM cert_chain_entries
        WHERE scan_id = ?
        ORDER BY endpoint_key ASC, position ASC
        """,
        [scan_id],
    ).fetchall():
        certs_by_ep.setdefault(ep, []).append(
            {
                "pubkey_algo": pk_a,
                "pubkey_bits": pk_b,
                "pubkey_param": pk_p,
                "sig_algo": sig_a,
            }
        )

    out: dict[str, tuple[str, str]] = {}
    for (
        ep,
        proto,
        p1_st,
        tls_ver,
        tls_cipher,
        p1_kex,
        p2_st,
        p2_kex,
        cnsa2_kex,
        dg,
        ssh_hk,
        kex_g,
        auth_g,
        chain_g,
        raw_rec,
        stored_st,
        stored_dis,
    ) in rows:
        if not force_reeval and stored_st:
            out[ep] = (str(stored_st), str(stored_dis or ""))
            continue
        ssh_bits, ca_algo, ca_bits = _extract_ssh_bits_and_ca(raw_rec)
        ev = evaluate_wire_observation_nist(
            protocol=proto,
            pass1_status=p1_st,
            tls_version=tls_ver,
            tls_cipher=tls_cipher,
            pass1_kex=p1_kex,
            pass2_status=p2_st,
            pass2_kex=p2_kex,
            cnsa2_kex_supported=bool(cnsa2_kex),
            downgrade_detected=bool(dg),
            certs=certs_by_ep.get(ep),
            ssh_host_key_algo=ssh_hk,
            ssh_host_key_bits=ssh_bits,
            ssh_ca_algo=ca_algo,
            ssh_ca_bits=ca_bits,
            as_of=eval_date,
            policy=pol,
        )
        if ev.overall_status == STATUS_UNKNOWN and p1_st == "ok":
            _, _, fb_st, fb_dis = _infer_nist_from_grades(
                kex_g, auth_g, chain_g, eval_date, pol
            )
            out[ep] = (fb_st, fb_dis)
        else:
            out[ep] = (ev.overall_status, ev.earliest_disallow_after)
    return out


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
    as_of: date | datetime | str | None = None,
    nist_policy: NistPolicy | None = None,
) -> dict[str, int | str]:
    """Score wire observations with Mosca X+Y>Z HNDL logic and NIST transition cutoffs."""
    if not run_id:
        run_id = f"risk-{scan_id}"
    pol = nist_policy or default_policy()
    eval_date = normalize_as_of(as_of) if as_of is not None else datetime.now(UTC).date()
    force_reeval = as_of is not None or nist_policy is not None
    if current_year is None:
        current_year = eval_date.year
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
    wire_base_rows = con.execute(
        """
        SELECT endpoint_key, host, sni, protocol, pass1_status, tls_version, tls_cipher,
               pass1_kex, pass2_status, pass2_kex, cnsa2_kex_supported, downgrade_detected,
               ssh_host_key_algo, kex_grade, auth_grade, chain_auth_grade,
               pqc_readiness, cnsa2_compliant, middlebox_verdict, raw_record_json
        FROM wire_observations
        WHERE scan_id = ?
        ORDER BY endpoint_key ASC
        """,
        [scan_id],
    ).fetchall()
    cv_map: dict[str, bool | None] = {}
    if "chain_verified" in wire_cols:
        for ep, cv in con.execute(
            "SELECT endpoint_key, chain_verified FROM wire_observations WHERE scan_id = ?",
            [scan_id],
        ).fetchall():
            cv_map[ep] = cv
    nist_col_map: dict[str, tuple[str | None, str | None, str | None, str | None, bool | None]] = {}
    if "nist_overall_status" in wire_cols:
        for ep, nk, nc, no, nd, nh in con.execute(
            "SELECT endpoint_key, nist_kex_status, nist_chain_auth_status, "
            "nist_overall_status, nist_disallow_after, nist_hybrid_exception "
            "FROM wire_observations WHERE scan_id = ?",
            [scan_id],
        ).fetchall():
            nist_col_map[ep] = (nk, nc, no, nd, nh)
    wire_rows = [
        (
            *base[:19],
            cv_map.get(base[0]),
            base[19],
            *(nist_col_map.get(base[0], (None, None, None, None, None))),
        )
        for base in wire_base_rows
    ]

    certs_by_ep: dict[str, list[dict[str, Any]]] = {}
    for ep, pk_a, pk_b, pk_p, sig_a in con.execute(
        """
        SELECT endpoint_key, pubkey_algo, pubkey_bits, pubkey_param, sig_algo
        FROM cert_chain_entries
        WHERE scan_id = ?
        ORDER BY endpoint_key ASC, position ASC
        """,
        [scan_id],
    ).fetchall():
        certs_by_ep.setdefault(ep, []).append(
            {
                "pubkey_algo": pk_a,
                "pubkey_bits": pk_b,
                "pubkey_param": pk_p,
                "sig_algo": sig_a,
            }
        )

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    inserts: list[tuple] = []

    for (
        ep_key,
        host,
        sni,
        proto,
        p1_status,
        tls_ver,
        tls_cipher,
        p1_kex,
        p2_status,
        p2_kex,
        cnsa2_kex_sup,
        downgrade_det,
        ssh_hk_algo,
        kex_g,
        auth_g,
        chain_g,
        readiness,
        cnsa2_ok,
        mb,
        chain_verified_col,
        raw_rec_json,
        stored_nist_kex,
        stored_nist_chain,
        stored_nist_overall,
        stored_nist_disallow,
        stored_nist_hyb_exc,
    ) in wire_rows:
        proto_norm = (proto or "").strip().lower()
        tls_chain_verified = _resolve_chain_verified(proto_norm, chain_verified_col, raw_rec_json)
        tls_chain_unverified = (
            proto_norm in TLS_BEARING_PROTOCOLS and tls_chain_verified is not True
        )
        if not force_reeval and stored_nist_overall:
            eff_nist_kex = str(stored_nist_kex or STATUS_UNKNOWN)
            eff_nist_chain = str(stored_nist_chain or STATUS_UNKNOWN)
            eff_nist_overall = str(stored_nist_overall)
            eff_nist_disallow = str(stored_nist_disallow or "")
            eff_nist_hyb_exc = bool(stored_nist_hyb_exc)
        else:
            ssh_bits, ca_algo, ca_bits = _extract_ssh_bits_and_ca(raw_rec_json)
            ev = evaluate_wire_observation_nist(
                protocol=proto_norm,
                pass1_status=p1_status,
                tls_version=tls_ver,
                tls_cipher=tls_cipher,
                pass1_kex=p1_kex,
                pass2_status=p2_status,
                pass2_kex=p2_kex,
                cnsa2_kex_supported=bool(cnsa2_kex_sup),
                downgrade_detected=bool(downgrade_det),
                certs=certs_by_ep.get(ep_key),
                ssh_host_key_algo=ssh_hk_algo,
                ssh_host_key_bits=ssh_bits,
                ssh_ca_algo=ca_algo,
                ssh_ca_bits=ca_bits,
                as_of=eval_date,
                policy=pol,
            )
            if ev.overall_status == STATUS_UNKNOWN and p1_status == "ok":
                (
                    eff_nist_kex,
                    eff_nist_chain,
                    eff_nist_overall,
                    eff_nist_disallow,
                ) = _infer_nist_from_grades(kex_g, auth_g, chain_g, eval_date, pol)
                eff_nist_hyb_exc = False
            else:
                eff_nist_kex = ev.kex_status
                eff_nist_chain = ev.chain_auth_status
                eff_nist_overall = ev.overall_status
                eff_nist_disallow = ev.earliest_disallow_after
                eff_nist_hyb_exc = ev.hybrid_exception_applied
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
        has_sub384_ecc = (
            eff_nist_disallow == pol.ecc_sub384.disallow_after
            or "CLASSICAL_DEPRECATED" in {kex_g, auth_g, chain_g}
            or any(
                eval_cert(
                    c.get("pubkey_algo", ""),
                    c.get("pubkey_bits", 0),
                    c.get("pubkey_param", ""),
                    c.get("sig_algo", ""),
                    eval_date,
                    pol,
                ).disallow_after
                == pol.ecc_sub384.disallow_after
                for c in (certs_by_ep.get(ep_key) or ())
            )
        )
        if eff_nist_overall in {STATUS_DEPRECATED, STATUS_DISALLOWED}:
            if has_sub384_ecc:
                gates.append("NIST_2027_SUB384_ECC_DISALLOW")
            if eff_nist_disallow == pol.classical_transitional.disallow_after:
                gates.append("NIST_2032_CLASSICAL_DISALLOW")

        kex_nist_safe = kex_g in {"CNSA_2_0", "HYBRID_NIST"}
        kex_quantum_safe = kex_nist_safe or kex_g == "HYBRID_NON_NIST"
        kex_weak = kex_g in {"CLASSICAL_WEAK", "UNKNOWN"}
        auth_deprecated = (
            "CLASSICAL_DEPRECATED" in {auth_g, chain_g}
            or eff_nist_chain in {STATUS_DEPRECATED, STATUS_DISALLOWED}
        )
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
                score = 60 if auth_weak else (59 if auth_deprecated else 58)
            elif sys_type in {"hva", "fce"}:
                score = 56 if auth_weak else (55 if auth_deprecated else 54)
            else:
                score = 54 if auth_weak else (50 if auth_deprecated else 46)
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
                score = 57 if auth_weak else (56 if auth_deprecated else 55)
            elif auth_weak:
                score = 50
            elif auth_deprecated:
                score = 48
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
            elif auth_deprecated:
                rationale.append(
                    "PARTIAL_KEX_ONLY: hybrid NIST KEX mitigates passive HNDL (SP 800-56C/135), "
                    f"but auth (leaf={auth_g}, chain={chain_g}) uses NIST-deprecated <384-bit ECC "
                    f"(disallow_after={eff_nist_disallow or pol.ecc_sub384.disallow_after})"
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

        if eff_nist_hyb_exc and eff_nist_kex == STATUS_ACCEPTABLE_HYBRID:
            rationale.append(
                "hybrid PQ/T KEX remains NIST-acceptable past 2027 under SP 800-56C/SP 800-135"
            )
        if readiness != "ERROR" and (
            eff_nist_overall == STATUS_DISALLOWED or auth_weak or kex_weak
        ):
            if TIER_RANK["HIGH"] > TIER_RANK[tier]:
                tier = "HIGH"
            floor_score = (
                75
                if (auth_weak or kex_weak or eff_nist_disallow == DISALLOW_IMMEDIATE)
                else 74
            )
            score = max(score, floor_score)
            if eff_nist_overall == STATUS_DISALLOWED:
                if eff_nist_disallow == DISALLOW_IMMEDIATE:
                    rationale.append(
                        "NIST immediately disallowed weak algorithm active; "
                        "immediate algorithm migration required"
                    )
                elif eff_nist_disallow:
                    rationale.append(
                        f"NIST transition cutoff passed (disallowed after {eff_nist_disallow} "
                        f"as of {eval_date.isoformat()}); immediate algorithm migration required"
                    )
        elif (
            readiness != "ERROR"
            and eff_nist_overall == STATUS_DEPRECATED
            and eff_nist_disallow
            and not any("disallow_after=" in r for r in rationale)
        ):
            rationale.append(
                f"NIST deprecated algorithm active (disallow_after={eff_nist_disallow})"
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
                eff_nist_overall,
                eff_nist_disallow or None,
            )
        )

    risk_cols = {row[1] for row in con.execute("PRAGMA table_info('risk_assessments')").fetchall()}
    has_risk_nist = "nist_status" in risk_cols and "nist_disallow_after" in risk_cols

    with transaction(con):
        # Supersede prior risk assessments for this scan_id cleanly.
        con.execute("DELETE FROM risk_assessments WHERE scan_id = ?", [scan_id])
        for row in inserts:
            if has_risk_nist:
                con.execute(
                    """
                    INSERT INTO risk_assessments (
                        run_id, scan_id, endpoint_key, service_name, hndl_tier, hndl_score,
                        mosca_x_years, mosca_y_years, mosca_z_years, mosca_exceeded,
                        regulatory_gates_json, rationale_json, assessed_at,
                        nist_status, nist_disallow_after
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    list(row),
                )
            else:
                con.execute(
                    """
                    INSERT INTO risk_assessments (
                        run_id, scan_id, endpoint_key, service_name, hndl_tier, hndl_score,
                        mosca_x_years, mosca_y_years, mosca_z_years, mosca_exceeded,
                        regulatory_gates_json, rationale_json, assessed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    list(row[:13]),
                )

    return {"run_id": run_id, **counts}
