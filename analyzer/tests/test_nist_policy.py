"""4-pillar unit, adversarial, and Go<->Python cross-language parity tests for nist_policy."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
from pathlib import Path

import pytest

from pqcmap_cbom.nist_policy import (
    DISALLOW_IMMEDIATE,
    GRADE_CLASSICAL_DEPRECATED,
    GRADE_CLASSICAL_STRONG,
    GRADE_CLASSICAL_WEAK,
    GRADE_CNSA20,
    GRADE_HYBRID_NIST,
    GRADE_PQC_NIST,
    MAX_POLICY_FILE_BYTES,
    POLICY_SOURCE_CUSTOM,
    POLICY_SOURCE_EMBEDDED,
    STATUS_ACCEPTABLE,
    STATUS_ACCEPTABLE_HYBRID,
    STATUS_DEPRECATED,
    STATUS_DISALLOWED,
    combine_weakest_auth,
    default_policy,
    earliest_disallow,
    eval_cert,
    eval_ssh_ca,
    eval_ssh_host_key,
    eval_ssh_kex,
    eval_tls_kex,
    load_policy_file,
    parse_as_of,
    worst_status,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _find_go127() -> str | None:
    cand = "/home/shade/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.0.linux-amd64/bin/go"
    if Path(cand).is_file():
        return cand
    return shutil.which("go")


def test_three_way_policy_json_byte_parity() -> None:
    p_pack = (REPO_ROOT / "packaging" / "nist-transition-policy.json").read_bytes()
    p_go = (REPO_ROOT / "internal" / "nistpolicy" / "nist-transition-policy.json").read_bytes()
    p_py = (
        REPO_ROOT / "analyzer" / "src" / "pqcmap_cbom" / "policies" / "nist-transition-policy.json"
    ).read_bytes()
    assert p_pack == p_go == p_py
    pol = default_policy()
    assert pol.source == POLICY_SOURCE_EMBEDDED
    assert pol.ecc_sub384.deprecated_after == "2026-12-31"
    assert pol.ecc_sub384.disallow_after == "2027-12-31"
    assert pol.classical_transitional.deprecated_after == "2028-12-31"
    assert pol.classical_transitional.disallow_after == "2032-12-31"
    assert pol.hybrid_exception_on is True


def test_parse_as_of_validation() -> None:
    for s in ("2026-12-31", "2027-01-01", "2028-02-29", "2033-01-01"):
        assert parse_as_of(s).isoformat() == s
    for bad in ("", "2027-1-1", "2027/01/01", "2027-02-29", "2027-01-01T00:00:00Z", "bad"):
        with pytest.raises(ValueError):
            parse_as_of(bad)


def test_load_policy_file_custom_override_and_adversarial_inputs(tmp_path: Path) -> None:
    valid = tmp_path / "custom.json"
    payload = {
        "schema_version": "pqcmap.nist-policy.v1",
        "policy_source": "untrusted_label",
        "effective_publication": "Custom test",
        "cutoffs": {
            "ecc_sub384": {"deprecated_after": "2026-06-30", "disallow_after": "2027-06-30"},
            "classical_transitional": {
                "deprecated_after": "2028-12-31",
                "disallow_after": "2030-12-31",
            },
        },
        "hybrid_exception": {
            "enabled": False,
            "standards": ["RFC 10042"],
            "tls_curves": ["X25519MLKEM768"],
            "ssh_kex": ["mlkem768x25519-sha256"],
        },
    }
    valid.write_text(json.dumps(payload), encoding="utf-8")
    pol = load_policy_file(valid)
    assert pol.source == POLICY_SOURCE_CUSTOM
    assert str(valid) not in pol.source
    dec = eval_ssh_kex("mlkem768x25519-sha256", as_of="2027-07-01", policy=pol)
    assert dec.grade == GRADE_HYBRID_NIST
    assert dec.nist_status == STATUS_DISALLOWED
    assert dec.hybrid_exception is False

    # Adversarial cases.
    bad_cases: list[tuple[str, bytes]] = [
        ("unknown_top", b'{"schema_version":"pqcmap.nist-policy.v1","extra":1}'),
        ("bad_schema", b'{"schema_version":"v99"}'),
        (
            "reversed_dates",
            json.dumps(
                {
                    **payload,
                    "cutoffs": {
                        "ecc_sub384": {
                            "deprecated_after": "2028-01-01",
                            "disallow_after": "2027-12-31",
                        },
                        "classical_transitional": {
                            "deprecated_after": "2028-12-31",
                            "disallow_after": "2032-12-31",
                        },
                    },
                }
            ).encode(),
        ),
        (
            "bad_curve",
            json.dumps(
                {
                    **payload,
                    "hybrid_exception": {"enabled": True, "tls_curves": ["EvilCurve"]},
                }
            ).encode(),
        ),
        ("oversized", b" " * (MAX_POLICY_FILE_BYTES + 32)),
    ]
    for name, raw in bad_cases:
        p = tmp_path / f"{name}.json"
        p.write_bytes(raw)
        with pytest.raises((ValueError, OSError)):
            load_policy_file(p)

    with pytest.raises(ValueError):
        load_policy_file("")

    if os.name != "nt":
        link = tmp_path / "symlink.json"
        link.symlink_to(valid)
        with pytest.raises((ValueError, OSError)):
            load_policy_file(link)


def test_boundary_dates_and_hybrid_exception() -> None:
    pol = default_policy()
    strong = GRADE_CLASSICAL_STRONG
    depr = GRADE_CLASSICAL_DEPRECATED
    cases = [
        ("2026-12-31", strong, STATUS_ACCEPTABLE, False, strong, STATUS_ACCEPTABLE),
        ("2027-01-01", depr, STATUS_DEPRECATED, True, strong, STATUS_ACCEPTABLE),
        ("2027-12-31", depr, STATUS_DEPRECATED, True, strong, STATUS_ACCEPTABLE),
        ("2028-01-01", depr, STATUS_DISALLOWED, True, strong, STATUS_ACCEPTABLE),
        ("2028-12-31", depr, STATUS_DISALLOWED, True, strong, STATUS_ACCEPTABLE),
        ("2029-01-01", depr, STATUS_DISALLOWED, True, depr, STATUS_DEPRECATED),
        ("2032-12-31", depr, STATUS_DISALLOWED, True, depr, STATUS_DEPRECATED),
        ("2033-01-01", depr, STATUS_DISALLOWED, True, depr, STATUS_DISALLOWED),
    ]
    for ds, sub_g, sub_st, sub_hyb, tr_g, tr_st in cases:
        for curve in ("X25519", "CurveP256", "secp256r1"):
            d = eval_tls_kex("TLS 1.3", curve, "TLS_AES_256_GCM_SHA384", ds, pol)
            assert (d.grade, d.nist_status, d.disallow_after) == (sub_g, sub_st, "2027-12-31")
        for curve in ("X25519MLKEM768", "SecP256r1MLKEM768"):
            d = eval_tls_kex("TLS 1.3", curve, "TLS_AES_256_GCM_SHA384", ds, pol)
            assert (d.grade, d.nist_status, d.hybrid_exception) == (
                GRADE_HYBRID_NIST,
                STATUS_ACCEPTABLE_HYBRID,
                sub_hyb,
            )
        for kex in ("mlkem768x25519-sha256", "mlkem768nistp256-sha256"):
            d = eval_ssh_kex(kex, ds, pol)
            assert (d.grade, d.nist_status, d.hybrid_exception) == (
                GRADE_HYBRID_NIST,
                STATUS_ACCEPTABLE_HYBRID,
                sub_hyb,
            )
        p256 = eval_cert("ECDSA", 256, "P-256", "ECDSA-SHA256", ds, pol)
        assert (p256.grade, p256.nist_status) == (sub_g, sub_st)
        p384 = eval_cert("ECDSA", 384, "P-384", "ECDSA-SHA256", ds, pol)
        assert (p384.grade, p384.nist_status) == (tr_g, tr_st)
        p224 = eval_cert("ECDSA", 224, "P-224", "ECDSA-SHA256", ds, pol)
        assert (p224.grade, p224.nist_status, p224.disallow_after) == (
            GRADE_CLASSICAL_WEAK,
            STATUS_DISALLOWED,
            DISALLOW_IMMEDIATE,
        )
        assert eval_ssh_ca("ssh-rsa+rsa-sha2-256", 2048, ds, pol).grade == tr_g
        assert eval_ssh_host_key("ssh-mldsa-87", 0, ds, pol).grade == GRADE_CNSA20
        assert eval_ssh_host_key("ssh-mldsa-65", 0, ds, pol).grade == GRADE_PQC_NIST

    assert worst_status(STATUS_ACCEPTABLE, STATUS_DEPRECATED) == STATUS_DEPRECATED
    assert worst_status(STATUS_DEPRECATED, STATUS_DISALLOWED) == STATUS_DISALLOWED
    assert earliest_disallow("2032-12-31", "2027-12-31") == "2027-12-31"
    assert earliest_disallow("2027-12-31", DISALLOW_IMMEDIATE) == DISALLOW_IMMEDIATE
    merged = combine_weakest_auth(
        eval_cert("ECDSA", 384, "P-384", "ECDSA-SHA384", "2027-01-01", pol),
        eval_cert("ECDSA", 256, "P-256", "ECDSA-SHA256", "2027-01-01", pol),
    )
    assert merged.grade == GRADE_CLASSICAL_DEPRECATED
    assert merged.nist_status == STATUS_DEPRECATED
    assert merged.disallow_after == "2027-12-31"


def test_go_python_cross_language_oracle_parity(tmp_path: Path) -> None:
    """Prove Go internal/nistpolicy and Python nist_policy match 100% across all vectors."""
    go_bin = _find_go127()
    assert go_bin is not None, "Go toolchain required for cross-language oracle parity"
    out_file = tmp_path / "go_oracle.json"
    env = {
        **os.environ,
        "GOTOOLCHAIN": "local",
        "PQCMAP_DUMP_NIST_ORACLE": "1",
        "PQCMAP_ORACLE_OUT": str(out_file),
    }
    async def _run_oracle() -> tuple[int, str, str]:
        proc = await asyncio.create_subprocess_exec(
            go_bin,
            "test",
            "-count=1",
            "-run",
            "^TestEmitOracleVectors$",
            "./internal/nistpolicy",
            cwd=str(REPO_ROOT),
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, stderr_b = await proc.communicate()
        return proc.returncode or 0, stdout_b.decode("utf-8", "replace"), stderr_b.decode(
            "utf-8", "replace"
        )

    rc, out_txt, err_txt = asyncio.run(_run_oracle())
    assert rc == 0, f"Go oracle failed:\n{out_txt}\n{err_txt}"
    rows = json.loads(out_file.read_text(encoding="utf-8"))
    assert len(rows) > 200
    pol = default_policy()

    cert_bits = {
        "ML-DSA-87": 0,
        "ML-DSA-65": 0,
        "ECDSA": None,
        "Ed25519": 255,
        "RSA": None,
    }
    # Match exact cert order emitted by Go TestEmitOracleVectors per date.
    cert_specs = [
        ("ML-DSA-87", 0, "ML-DSA-87"),
        ("ML-DSA-65", 0, "ML-DSA-65"),
        ("ECDSA", 256, "ECDSA-SHA256"),
        ("ECDSA", 384, "ECDSA-SHA256"),
        ("ECDSA", 224, "ECDSA-SHA256"),
        ("Ed25519", 255, "PureEd25519"),
        ("RSA", 2048, "SHA256-RSA"),
        ("RSA", 1024, "SHA256-RSA"),
    ]
    cert_idx = 0
    for row in rows:
        kind = row["kind"]
        inp = row["input"]
        as_of = row["as_of"]
        go_res = row["result"]
        if kind == "tls_kex":
            py_res = eval_tls_kex(inp[0], inp[1], inp[2], as_of, pol)
        elif kind == "ssh_kex":
            py_res = eval_ssh_kex(inp[0], as_of, pol)
        elif kind == "ssh_hk":
            py_res = eval_ssh_host_key(inp[0], int(inp[1]), as_of, pol)
        elif kind == "cert":
            pk, bits, sig = cert_specs[cert_idx % len(cert_specs)]
            cert_idx += 1
            assert (pk, sig) == (inp[0], inp[1])
            py_res = eval_cert(pk, bits, "", sig, as_of, pol)
        else:
            raise AssertionError(f"unexpected kind {kind!r}")
        _ = cert_bits
        assert (
            py_res.grade,
            py_res.nist_status,
            py_res.deprecated_after,
            py_res.disallow_after,
            py_res.hybrid_exception,
        ) == (
            go_res["Grade"],
            go_res["NISTStatus"],
            go_res["DeprecatedAfter"],
            go_res["DisallowAfter"],
            go_res["HybridException"],
        ), f"parity mismatch for {row}: py={py_res} vs go={go_res}"


def test_nist_policy_parser_strict_types_and_trimmed_cutoffs(tmp_path: Path) -> None:
    """Lock P2-3: reject falsy non-list/non-str fields & canonicalize whitespace-padded dates."""
    base = json.loads(
        (REPO_ROOT / "packaging" / "nist-transition-policy.json").read_text(encoding="utf-8")
    )

    # Whitespace-padded cutoff dates must normalize to canonical YYYY-MM-DD.
    padded = json.loads(json.dumps(base))
    padded["cutoffs"]["ecc_sub384"]["deprecated_after"] = " 2026-12-31 "
    padded["cutoffs"]["ecc_sub384"]["disallow_after"] = " 2027-12-31 "
    p_ok = tmp_path / "padded.json"
    p_ok.write_text(json.dumps(padded), encoding="utf-8")
    pol = load_policy_file(p_ok)
    assert pol.ecc_sub384.deprecated_after == "2026-12-31"
    assert pol.ecc_sub384.disallow_after == "2027-12-31"
    assert earliest_disallow(pol.ecc_sub384.disallow_after, "2026-01-01") == "2026-01-01"

    # Malformed falsy / wrong-type fields must fail closed identically to Go json.Decoder.
    bad_mutations = [
        ("tls_curves_false", lambda d: d["hybrid_exception"].__setitem__("tls_curves", False)),
        ("ssh_kex_zero", lambda d: d["hybrid_exception"].__setitem__("ssh_kex", 0)),
        ("standards_false", lambda d: d["hybrid_exception"].__setitem__("standards", False)),
        ("eff_pub_false", lambda d: d.__setitem__("effective_publication", False)),
        ("policy_source_int", lambda d: d.__setitem__("policy_source", 123)),
    ]
    for name, mutate in bad_mutations:
        doc = json.loads(json.dumps(base))
        mutate(doc)
        fp = tmp_path / f"{name}.json"
        fp.write_text(json.dumps(doc), encoding="utf-8")
        with pytest.raises(ValueError, match="must be a"):
            load_policy_file(fp)
