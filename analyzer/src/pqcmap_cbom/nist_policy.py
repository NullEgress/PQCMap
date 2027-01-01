"""Canonical offline NIST Cryptographic Algorithm Transition Timelines evaluator.

Mirrors internal/nistpolicy/policy.go byte-for-byte with zero network I/O.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, date, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from pqcmap_cbom.fs import read_bounded_regular_file

MAX_POLICY_FILE_BYTES = 256 * 1024
SCHEMA_VERSION = "pqcmap.nist-policy.v1"

POLICY_SOURCE_EMBEDDED = "embedded_nist_csrc_2026_12"
POLICY_SOURCE_CUSTOM = "custom_override"

STATUS_ACCEPTABLE = "acceptable"
STATUS_ACCEPTABLE_HYBRID = "acceptable_hybrid"
STATUS_DEPRECATED = "deprecated"
STATUS_DISALLOWED = "disallowed"
STATUS_NON_NIST_HYBRID = "non_nist_hybrid"
STATUS_UNKNOWN = "unknown"

DISALLOW_IMMEDIATE = "immediate"

GRADE_CNSA20 = "CNSA_2_0"
GRADE_HYBRID_NIST = "HYBRID_NIST"
GRADE_PQC_NIST = "PQC_NIST"
GRADE_HYBRID_NON_NIST = "HYBRID_NON_NIST"
GRADE_CLASSICAL_STRONG = "CLASSICAL_STRONG"
GRADE_CLASSICAL_DEPRECATED = "CLASSICAL_DEPRECATED"
GRADE_CLASSICAL_WEAK = "CLASSICAL_WEAK"
GRADE_UNKNOWN = "UNKNOWN"

_ISO_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z", re.ASCII)
_EMBEDDED_POLICY_PATH = Path(__file__).parent / "policies" / "nist-transition-policy.json"

_ALLOWED_HYBRID_TLS_CURVES: frozenset[str] = frozenset(
    {"X25519MLKEM768", "SecP256r1MLKEM768"}
)
_ALLOWED_HYBRID_SSH_KEX: frozenset[str] = frozenset(
    {"mlkem768x25519-sha256", "mlkem768nistp256-sha256"}
)
_STRONG_TLS_AEAD_CIPHERS: frozenset[str] = frozenset(
    {
        "TLS_AES_256_GCM_SHA384",
        "TLS_AES_128_GCM_SHA256",
        "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305",
        "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_DHE_RSA_WITH_CHACHA20_POLY1305",
    }
)
_AUTH_GRADE_RANK: dict[str, int] = {
    GRADE_UNKNOWN: 0,
    GRADE_CLASSICAL_WEAK: 1,
    GRADE_CLASSICAL_DEPRECATED: 2,
    GRADE_CLASSICAL_STRONG: 3,
    GRADE_PQC_NIST: 4,
    GRADE_CNSA20: 5,
}
_STATUS_SEVERITY: dict[str, int] = {
    STATUS_ACCEPTABLE: 0,
    STATUS_ACCEPTABLE_HYBRID: 1,
    STATUS_NON_NIST_HYBRID: 2,
    STATUS_UNKNOWN: 3,
    STATUS_DEPRECATED: 4,
    STATUS_DISALLOWED: 5,
}


@dataclass(frozen=True)
class CutoffWindow:
    deprecated_after: str
    disallow_after: str
    deprecated_after_date: date
    disallow_after_date: date


@dataclass(frozen=True)
class NistPolicy:
    source: str
    effective_publication: str
    ecc_sub384: CutoffWindow
    classical_transitional: CutoffWindow
    hybrid_exception_on: bool
    hybrid_tls_curves: frozenset[str]
    hybrid_ssh_kex: frozenset[str]


@dataclass(frozen=True)
class Decision:
    grade: str
    nist_status: str
    deprecated_after: str = ""
    disallow_after: str = ""
    hybrid_exception: bool = False


def parse_as_of(raw: str) -> date:
    """Strictly parse an ISO-8601 UTC date YYYY-MM-DD."""
    if not isinstance(raw, str):
        raise ValueError(f"invalid --as-of date {raw!r} (expected YYYY-MM-DD)")
    s = raw.strip()
    if not _ISO_DATE_RE.match(s):
        raise ValueError(f"invalid --as-of date {raw!r} (expected YYYY-MM-DD)")
    try:
        parsed = date.fromisoformat(s)
    except ValueError as exc:
        raise ValueError(f"invalid --as-of date {raw!r} (expected YYYY-MM-DD)") from exc
    if parsed.isoformat() != s:
        raise ValueError(f"invalid --as-of date {raw!r} (expected YYYY-MM-DD)")
    return parsed


def normalize_as_of(val: date | datetime | str | None) -> date:
    if val is None:
        return datetime.now(UTC).date()
    if isinstance(val, datetime):
        return val.astimezone(UTC).date() if val.tzinfo else val.date()
    if isinstance(val, date):
        return val
    return parse_as_of(val)


def _parse_cutoff(name: str, obj: Any) -> CutoffWindow:
    if not isinstance(obj, dict):
        raise ValueError(f"{name} must be an object")
    unknown = set(obj.keys()) - {"deprecated_after", "disallow_after"}
    if unknown:
        raise ValueError(f"{name} contains unknown fields: {sorted(unknown)}")
    dep_raw = obj.get("deprecated_after")
    dis_raw = obj.get("disallow_after")
    if not isinstance(dep_raw, str) or not isinstance(dis_raw, str):
        raise ValueError(f"{name} requires string deprecated_after and disallow_after")
    dep = parse_as_of(dep_raw)
    dis = parse_as_of(dis_raw)
    if dis < dep:
        raise ValueError(
            f"{name}: disallow_after ({dis_raw}) precedes deprecated_after ({dep_raw})"
        )
    return CutoffWindow(
        deprecated_after=dep.isoformat(),
        disallow_after=dis.isoformat(),
        deprecated_after_date=dep,
        disallow_after_date=dis,
    )


def _parse_policy_bytes(raw: bytes, canonical_source: str) -> NistPolicy:
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"parse nist policy JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("nist policy JSON must be an object")
    allowed_top = {
        "schema_version",
        "policy_source",
        "effective_publication",
        "cutoffs",
        "hybrid_exception",
    }
    unknown = set(data.keys()) - allowed_top
    if unknown:
        raise ValueError(f"nist policy contains unknown top-level fields: {sorted(unknown)}")
    if data.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(
            f"unsupported nist policy schema_version {data.get('schema_version')!r} "
            f"(want {SCHEMA_VERSION!r})"
        )
    raw_policy_source = data.get("policy_source")
    if raw_policy_source is not None and not isinstance(raw_policy_source, str):
        raise ValueError("nist policy policy_source must be a string")
    cutoffs = data.get("cutoffs")
    if not isinstance(cutoffs, dict):
        raise ValueError("nist policy missing cutoffs object")
    unknown_cut = set(cutoffs.keys()) - {"ecc_sub384", "classical_transitional"}
    if unknown_cut:
        raise ValueError(f"nist policy cutoffs contains unknown fields: {sorted(unknown_cut)}")
    sub384 = _parse_cutoff("cutoffs.ecc_sub384", cutoffs.get("ecc_sub384"))
    trans = _parse_cutoff("cutoffs.classical_transitional", cutoffs.get("classical_transitional"))

    hyb = data.get("hybrid_exception")
    if not isinstance(hyb, dict):
        raise ValueError("nist policy missing hybrid_exception object")
    unknown_hyb = set(hyb.keys()) - {"enabled", "standards", "tls_curves", "ssh_kex"}
    if unknown_hyb:
        raise ValueError(
            f"nist policy hybrid_exception contains unknown fields: {sorted(unknown_hyb)}"
        )
    enabled = hyb.get("enabled")
    if not isinstance(enabled, bool):
        raise ValueError("nist policy hybrid_exception.enabled must be a boolean")
    tls_curves_raw = hyb.get("tls_curves")
    if tls_curves_raw is None:
        tls_curves_raw = []
    ssh_kex_raw = hyb.get("ssh_kex")
    if ssh_kex_raw is None:
        ssh_kex_raw = []
    if not isinstance(tls_curves_raw, list) or not all(isinstance(x, str) for x in tls_curves_raw):
        raise ValueError("hybrid_exception.tls_curves must be a list of strings")
    if not isinstance(ssh_kex_raw, list) or not all(isinstance(x, str) for x in ssh_kex_raw):
        raise ValueError("hybrid_exception.ssh_kex must be a list of strings")
    for c in tls_curves_raw:
        if c not in _ALLOWED_HYBRID_TLS_CURVES:
            raise ValueError(f"unsupported hybrid_exception.tls_curves entry {c!r}")
    for k in ssh_kex_raw:
        if k not in _ALLOWED_HYBRID_SSH_KEX:
            raise ValueError(f"unsupported hybrid_exception.ssh_kex entry {k!r}")
    standards = hyb.get("standards")
    if standards is None:
        standards = []
    if not isinstance(standards, list) or not all(isinstance(x, str) for x in standards):
        raise ValueError("hybrid_exception.standards must be a list of strings")
    eff_pub = data.get("effective_publication")
    if eff_pub is None:
        eff_pub = ""
    if not isinstance(eff_pub, str):
        raise ValueError("effective_publication must be a string")

    return NistPolicy(
        source=canonical_source,
        effective_publication=eff_pub.strip(),
        ecc_sub384=sub384,
        classical_transitional=trans,
        hybrid_exception_on=enabled,
        hybrid_tls_curves=frozenset(tls_curves_raw),
        hybrid_ssh_kex=frozenset(ssh_kex_raw),
    )


@lru_cache(maxsize=1)
def default_policy() -> NistPolicy:
    raw = _EMBEDDED_POLICY_PATH.read_bytes()
    return _parse_policy_bytes(raw, POLICY_SOURCE_EMBEDDED)


def load_policy_file(path: str | Path) -> NistPolicy:
    raw_path = str(path).strip()
    if not raw_path:
        raise ValueError("nist policy path must not be empty")
    raw = read_bounded_regular_file(raw_path, MAX_POLICY_FILE_BYTES, "nist policy")
    return _parse_policy_bytes(raw, POLICY_SOURCE_CUSTOM)


def _eval_window(w: CutoffWindow, as_of: date) -> Decision:
    if as_of > w.disallow_after_date:
        return Decision(
            grade=GRADE_CLASSICAL_DEPRECATED,
            nist_status=STATUS_DISALLOWED,
            deprecated_after=w.deprecated_after,
            disallow_after=w.disallow_after,
        )
    if as_of > w.deprecated_after_date:
        return Decision(
            grade=GRADE_CLASSICAL_DEPRECATED,
            nist_status=STATUS_DEPRECATED,
            deprecated_after=w.deprecated_after,
            disallow_after=w.disallow_after,
        )
    return Decision(
        grade=GRADE_CLASSICAL_STRONG,
        nist_status=STATUS_ACCEPTABLE,
        deprecated_after=w.deprecated_after,
        disallow_after=w.disallow_after,
    )


def worst_status(a: str, b: str) -> str:
    return a if _STATUS_SEVERITY.get(a, 3) >= _STATUS_SEVERITY.get(b, 3) else b


def earliest_disallow(a: str, b: str) -> str:
    if a == DISALLOW_IMMEDIATE or b == DISALLOW_IMMEDIATE:
        return DISALLOW_IMMEDIATE
    if not a:
        return b
    if not b:
        return a
    return a if a <= b else b


def combine_weakest_auth(a: Decision, b: Decision) -> Decision:
    rank_a = _AUTH_GRADE_RANK.get(a.grade, 0)
    rank_b = _AUTH_GRADE_RANK.get(b.grade, 0)
    grade = a.grade if rank_a <= rank_b else b.grade
    return Decision(
        grade=grade,
        nist_status=worst_status(a.nist_status, b.nist_status),
        deprecated_after=earliest_disallow(a.deprecated_after, b.deprecated_after),
        disallow_after=earliest_disallow(a.disallow_after, b.disallow_after),
        hybrid_exception=a.hybrid_exception or b.hybrid_exception,
    )


def _weak_disallowed() -> Decision:
    return Decision(GRADE_CLASSICAL_WEAK, STATUS_DISALLOWED, disallow_after=DISALLOW_IMMEDIATE)


def eval_tls_kex(
    version: str,
    curve: str,
    cipher: str,
    as_of: date | datetime | str | None = None,
    policy: NistPolicy | None = None,
) -> Decision:
    pol = policy or default_policy()
    d = normalize_as_of(as_of)
    if version not in {"TLS 1.3", "TLS 1.2"}:
        return _weak_disallowed()
    if curve == "MLKEM1024":
        if version == "TLS 1.3":
            return Decision(GRADE_CNSA20, STATUS_ACCEPTABLE)
        return _weak_disallowed()
    if curve == "SecP384r1MLKEM1024":
        if version != "TLS 1.3":
            return _weak_disallowed()
        cdec = _eval_window(pol.classical_transitional, d)
        return Decision(
            GRADE_CNSA20,
            STATUS_ACCEPTABLE_HYBRID,
            hybrid_exception=pol.hybrid_exception_on and cdec.nist_status != STATUS_ACCEPTABLE,
        )
    if curve == "MLKEM768":
        if version == "TLS 1.3":
            return Decision(GRADE_HYBRID_NIST, STATUS_ACCEPTABLE)
        return _weak_disallowed()
    if curve in {"X25519MLKEM768", "SecP256r1MLKEM768"}:
        if version != "TLS 1.3":
            return _weak_disallowed()
        cdec = _eval_window(pol.ecc_sub384, d)
        if pol.hybrid_exception_on and curve in pol.hybrid_tls_curves:
            return Decision(
                GRADE_HYBRID_NIST,
                STATUS_ACCEPTABLE_HYBRID,
                hybrid_exception=cdec.nist_status != STATUS_ACCEPTABLE,
            )
        return Decision(
            GRADE_HYBRID_NIST,
            cdec.nist_status,
            deprecated_after=cdec.deprecated_after,
            disallow_after=cdec.disallow_after,
        )
    if curve in {
        "X25519Kyber768Draft00",
        "SecP256r1Kyber768Draft00",
        "X25519Kyber512Draft00",
        "Kyber768",
        "Kyber1024",
        "Kyber512",
        "MLKEM512",
    }:
        if version == "TLS 1.3":
            return Decision(GRADE_HYBRID_NON_NIST, STATUS_NON_NIST_HYBRID)
        return _weak_disallowed()
    if curve in {"NONE", ""}:
        return _weak_disallowed()
    if curve in {"X25519", "x25519", "CurveP256", "secp256r1"}:
        c = (cipher or "").strip()
        if not c:
            return Decision(GRADE_UNKNOWN, STATUS_UNKNOWN)
        if c not in _STRONG_TLS_AEAD_CIPHERS:
            return _weak_disallowed()
        return _eval_window(pol.ecc_sub384, d)
    if curve in {"CurveP384", "secp384r1", "CurveP521", "secp521r1", "x448", "X448"}:
        c = (cipher or "").strip()
        if not c:
            return Decision(GRADE_UNKNOWN, STATUS_UNKNOWN)
        if c not in _STRONG_TLS_AEAD_CIPHERS:
            return _weak_disallowed()
        return _eval_window(pol.classical_transitional, d)
    return Decision(GRADE_UNKNOWN, STATUS_UNKNOWN)


def eval_ssh_kex(
    active_kex: str,
    as_of: date | datetime | str | None = None,
    policy: NistPolicy | None = None,
) -> Decision:
    pol = policy or default_policy()
    d = normalize_as_of(as_of)
    if active_kex == "mlkem1024nistp384-sha384":
        cdec = _eval_window(pol.classical_transitional, d)
        return Decision(
            GRADE_CNSA20,
            STATUS_ACCEPTABLE_HYBRID,
            hybrid_exception=pol.hybrid_exception_on and cdec.nist_status != STATUS_ACCEPTABLE,
        )
    if active_kex in {"mlkem768x25519-sha256", "mlkem768nistp256-sha256"}:
        cdec = _eval_window(pol.ecc_sub384, d)
        if pol.hybrid_exception_on and active_kex in pol.hybrid_ssh_kex:
            return Decision(
                GRADE_HYBRID_NIST,
                STATUS_ACCEPTABLE_HYBRID,
                hybrid_exception=cdec.nist_status != STATUS_ACCEPTABLE,
            )
        return Decision(
            GRADE_HYBRID_NIST,
            cdec.nist_status,
            deprecated_after=cdec.deprecated_after,
            disallow_after=cdec.disallow_after,
        )
    if active_kex in {"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}:
        return Decision(GRADE_HYBRID_NON_NIST, STATUS_NON_NIST_HYBRID)
    if active_kex in {"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256"}:
        return _eval_window(pol.ecc_sub384, d)
    if active_kex in {
        "curve448-sha512",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "diffie-hellman-group14-sha256",
        "diffie-hellman-group15-sha512",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group17-sha512",
        "diffie-hellman-group18-sha512",
        "diffie-hellman-group-exchange-sha256",
    }:
        return _eval_window(pol.classical_transitional, d)
    if active_kex in {
        "diffie-hellman-group1-sha1",
        "diffie-hellman-group14-sha1",
        "diffie-hellman-group-exchange-sha1",
    }:
        return Decision(GRADE_CLASSICAL_WEAK, STATUS_DISALLOWED, disallow_after=DISALLOW_IMMEDIATE)
    return Decision(GRADE_UNKNOWN, STATUS_UNKNOWN)


def eval_sig_algo(
    sig: str,
    as_of: date | datetime | str | None = None,
    policy: NistPolicy | None = None,
) -> Decision:
    pol = policy or default_policy()
    d = normalize_as_of(as_of)
    sig_upper = (sig or "").strip().upper()
    if sig_upper in {"ML-DSA-87", "MLDSA87"}:
        return Decision(GRADE_CNSA20, STATUS_ACCEPTABLE)
    if sig_upper in {"ML-DSA-65", "MLDSA65", "ML-DSA-44", "MLDSA44"}:
        return Decision(GRADE_PQC_NIST, STATUS_ACCEPTABLE)
    if sig_upper in {"PUREED25519", "ED25519"}:
        return _eval_window(pol.ecc_sub384, d)
    if sig_upper in {
        "SHA256WITHRSA",
        "SHA384WITHRSA",
        "SHA512WITHRSA",
        "SHA256-RSA",
        "SHA384-RSA",
        "SHA512-RSA",
        "SHA256WITHRSAPSS",
        "SHA384WITHRSAPSS",
        "SHA512WITHRSAPSS",
        "SHA256-RSAPSS",
        "SHA384-RSAPSS",
        "SHA512-RSAPSS",
        "ECDSAWITHSHA256",
        "ECDSAWITHSHA384",
        "ECDSAWITHSHA512",
        "ECDSA-SHA256",
        "ECDSA-SHA384",
        "ECDSA-SHA512",
        "PUREED448",
        "ED448",
    }:
        return _eval_window(pol.classical_transitional, d)
    if sig_upper in {
        "MD2WITHRSA",
        "MD5WITHRSA",
        "MD2-RSA",
        "MD5-RSA",
        "SHA1WITHRSA",
        "SHA1-RSA",
        "SHA-1WITHRSA",
        "DSAWITHSHA1",
        "DSA-SHA1",
        "DSAWITHSHA256",
        "DSA-SHA256",
        "ECDSAWITHSHA1",
        "ECDSA-SHA1",
        "ECDSA-SHA-1",
    }:
        return Decision(GRADE_CLASSICAL_WEAK, STATUS_DISALLOWED, disallow_after=DISALLOW_IMMEDIATE)
    if (
        "MD2" in sig_upper
        or "MD5" in sig_upper
        or "SHA1" in sig_upper
        or "SHA-1" in sig_upper
        or sig_upper.startswith("DSA")
    ):
        return Decision(GRADE_CLASSICAL_WEAK, STATUS_DISALLOWED, disallow_after=DISALLOW_IMMEDIATE)
    return Decision(GRADE_UNKNOWN, STATUS_UNKNOWN)


def eval_cert(
    pubkey_algo: str | None,
    pubkey_bits: int | None,
    pubkey_param: str | None,
    sig_algo: str | None,
    as_of: date | datetime | str | None = None,
    policy: NistPolicy | None = None,
) -> Decision:
    pol = policy or default_policy()
    d = normalize_as_of(as_of)
    pk = (pubkey_algo or "").strip().upper()
    param = (pubkey_param or "").strip().upper()
    bits = int(pubkey_bits or 0)
    sig_dec = eval_sig_algo(sig_algo or "", d, pol)

    if pk == "ML-DSA-87":
        pk_dec = Decision(GRADE_CNSA20, STATUS_ACCEPTABLE)
    elif pk in {"ML-DSA-65", "ML-DSA-44"}:
        pk_dec = Decision(GRADE_PQC_NIST, STATUS_ACCEPTABLE)
    elif pk == "RSA":
        if bits <= 0:
            pk_dec = Decision(GRADE_UNKNOWN, STATUS_UNKNOWN)
        elif bits < 2048:
            pk_dec = Decision(
                GRADE_CLASSICAL_WEAK, STATUS_DISALLOWED, disallow_after=DISALLOW_IMMEDIATE
            )
        else:
            pk_dec = _eval_window(pol.classical_transitional, d)
    elif pk == "ECDSA":
        if bits <= 0:
            pk_dec = Decision(GRADE_UNKNOWN, STATUS_UNKNOWN)
        elif bits < 256:
            pk_dec = Decision(
                GRADE_CLASSICAL_WEAK, STATUS_DISALLOWED, disallow_after=DISALLOW_IMMEDIATE
            )
        elif bits < 384:
            pk_dec = _eval_window(pol.ecc_sub384, d)
        else:
            pk_dec = _eval_window(pol.classical_transitional, d)
    elif pk == "ED25519":
        pk_dec = _eval_window(pol.ecc_sub384, d)
    elif pk == "ED448":
        pk_dec = _eval_window(pol.classical_transitional, d)
    elif pk == "DSA":
        pk_dec = Decision(
            GRADE_CLASSICAL_WEAK, STATUS_DISALLOWED, disallow_after=DISALLOW_IMMEDIATE
        )
    elif pk in {"", "UNKNOWN", "UNKNOWNPUBLICKEYALGORITHM", "ML-DSA"}:
        if param == "ML-DSA-87":
            pk_dec = Decision(GRADE_CNSA20, STATUS_ACCEPTABLE)
        elif param in {"ML-DSA-65", "ML-DSA-44"}:
            pk_dec = Decision(GRADE_PQC_NIST, STATUS_ACCEPTABLE)
        else:
            pk_dec = Decision(GRADE_UNKNOWN, STATUS_UNKNOWN)
    else:
        pk_dec = Decision(GRADE_UNKNOWN, STATUS_UNKNOWN)
    return combine_weakest_auth(pk_dec, sig_dec)


def eval_ssh_host_key(
    algo: str | None,
    bits: int | None,
    as_of: date | datetime | str | None = None,
    policy: NistPolicy | None = None,
) -> Decision:
    pol = policy or default_policy()
    d = normalize_as_of(as_of)
    a = (algo or "").strip()
    b = int(bits or 0)
    if a in {"ssh-mldsa-87", "ssh-mldsa-87-cert-v01@golang.org"}:
        return Decision(GRADE_CNSA20, STATUS_ACCEPTABLE)
    if a in {
        "ssh-mldsa-65",
        "ssh-mldsa-65-cert-v01@golang.org",
        "ssh-mldsa-44",
        "ssh-mldsa-44-cert-v01@golang.org",
        "ssh-mldsa44-ed25519",
        "ssh-mldsa44-ed25519-cert",
        "ssh-mldsa87-p384",
    }:
        return Decision(GRADE_PQC_NIST, STATUS_ACCEPTABLE)
    if a in {
        "ssh-ed25519",
        "ssh-ed25519-cert-v01@openssh.com",
        "sk-ssh-ed25519@openssh.com",
        "sk-ssh-ed25519-cert-v01@openssh.com",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
    }:
        return _eval_window(pol.ecc_sub384, d)
    if a in {
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        "ecdsa-sha2-nistp521",
        "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    }:
        return _eval_window(pol.classical_transitional, d)
    if a in {
        "rsa-sha2-256",
        "rsa-sha2-256-cert-v01@openssh.com",
        "rsa-sha2-512",
        "rsa-sha2-512-cert-v01@openssh.com",
    }:
        if b <= 0:
            return Decision(GRADE_UNKNOWN, STATUS_UNKNOWN)
        if b < 2048:
            return Decision(
                GRADE_CLASSICAL_WEAK, STATUS_DISALLOWED, disallow_after=DISALLOW_IMMEDIATE
            )
        return _eval_window(pol.classical_transitional, d)
    if a in {"ssh-rsa", "ssh-rsa-cert-v01@openssh.com"}:
        if b <= 0:
            return Decision(GRADE_UNKNOWN, STATUS_UNKNOWN)
        return Decision(GRADE_CLASSICAL_WEAK, STATUS_DISALLOWED, disallow_after=DISALLOW_IMMEDIATE)
    if a in {"ssh-dss", "ssh-dss-cert-v01@openssh.com"}:
        return Decision(GRADE_CLASSICAL_WEAK, STATUS_DISALLOWED, disallow_after=DISALLOW_IMMEDIATE)
    return Decision(GRADE_UNKNOWN, STATUS_UNKNOWN)


def eval_ssh_ca(
    ca_algo: str | None,
    ca_bits: int | None,
    as_of: date | datetime | str | None = None,
    policy: NistPolicy | None = None,
) -> Decision:
    a = (ca_algo or "").strip()
    if "+" in a:
        key_part, sig_part = a.split("+", 1)
        if key_part == "ssh-rsa" and sig_part in {"rsa-sha2-256", "rsa-sha2-512", "ssh-rsa"}:
            return eval_ssh_host_key(sig_part, ca_bits, as_of, policy)
        return Decision(GRADE_UNKNOWN, STATUS_UNKNOWN)
    if a.endswith(("-cert-v01@openssh.com", "-cert-v01@golang.org", "-cert")):
        return Decision(GRADE_UNKNOWN, STATUS_UNKNOWN)
    return eval_ssh_host_key(a, ca_bits, as_of, policy)


_TLS_BEARING_PROTOCOLS: frozenset[str] = frozenset(
    {"tls", "https", "quic", "h3", "smtp", "imap", "ldap", "postgres", "postgresql"}
)


@dataclass(frozen=True)
class WireNistEvaluation:
    effective_as_of: str
    policy_source: str
    kex_grade: str
    auth_grade: str
    chain_auth_grade: str
    kex_status: str
    auth_status: str
    chain_auth_status: str
    overall_status: str
    earliest_disallow_after: str
    hybrid_exception_applied: bool


def evaluate_wire_observation_nist(
    *,
    protocol: str,
    pass1_status: str,
    tls_version: str | None = None,
    tls_cipher: str | None = None,
    pass1_kex: str | None = None,
    pass2_status: str | None = None,
    pass2_kex: str | None = None,
    cnsa2_kex_supported: bool = False,
    downgrade_detected: bool = False,
    certs: list[dict[str, Any]] | None = None,
    ssh_host_key_algo: str | None = None,
    ssh_host_key_bits: int | None = None,
    ssh_ca_algo: str | None = None,
    ssh_ca_bits: int | None = None,
    as_of: date | datetime | str | None = None,
    policy: NistPolicy | None = None,
) -> WireNistEvaluation:
    """Re-evaluate a stored wire observation under a chosen --as-of date and NIST policy."""
    pol = policy or default_policy()
    d = normalize_as_of(as_of)
    proto = (protocol or "").strip().lower()
    if (pass1_status or "").strip() != "ok":
        return WireNistEvaluation(
            effective_as_of=d.isoformat(),
            policy_source=pol.source,
            kex_grade=GRADE_UNKNOWN,
            auth_grade=GRADE_UNKNOWN,
            chain_auth_grade=GRADE_UNKNOWN,
            kex_status=STATUS_UNKNOWN,
            auth_status=STATUS_UNKNOWN,
            chain_auth_status=STATUS_UNKNOWN,
            overall_status=STATUS_UNKNOWN,
            earliest_disallow_after="",
            hybrid_exception_applied=False,
        )

    if proto in _TLS_BEARING_PROTOCOLS:
        active_ver = (tls_version or "").strip()
        active_cipher = (tls_cipher or "").strip()
        active_kex = (pass1_kex or "").strip()
        if (pass2_status or "").strip() == "ok" and (pass2_kex or "").strip():
            active_kex = (pass2_kex or "").strip()
        kex_dec = eval_tls_kex(active_ver, active_kex, active_cipher, d, pol)
        pass2_ok = (pass2_status or "").strip() == "ok" and not downgrade_detected
        if (
            pass2_ok
            and cnsa2_kex_supported
            and active_ver == "TLS 1.3"
            and kex_dec.grade != GRADE_CNSA20
        ):
            kex_dec = eval_tls_kex("TLS 1.3", "SecP384r1MLKEM1024", active_cipher, d, pol)
        auth_dec = Decision(GRADE_UNKNOWN, STATUS_UNKNOWN)
        chain_dec = auth_dec
        if certs:
            c0 = certs[0]
            auth_dec = eval_cert(
                c0.get("pubkey_algo"),
                c0.get("pubkey_bits"),
                c0.get("pubkey_param"),
                c0.get("sig_algo"),
                d,
                pol,
            )
            chain_dec = auth_dec
            for c in certs[1:]:
                cdec = eval_cert(
                    c.get("pubkey_algo"),
                    c.get("pubkey_bits"),
                    c.get("pubkey_param"),
                    c.get("sig_algo"),
                    d,
                    pol,
                )
                chain_dec = combine_weakest_auth(chain_dec, cdec)
    elif proto == "ssh":
        active_kex = (pass1_kex or "").strip()
        if (
            (pass2_status or "").strip() == "ok"
            and not downgrade_detected
            and (pass2_kex or "").strip()
        ):
            active_kex = (pass2_kex or "").strip()
        kex_dec = eval_ssh_kex(active_kex, d, pol)
        auth_dec = eval_ssh_host_key(ssh_host_key_algo, ssh_host_key_bits, d, pol)
        chain_dec = auth_dec
        hk_algo = (ssh_host_key_algo or "").strip()
        if (ssh_ca_algo or "").strip():
            ca_dec = eval_ssh_ca(ssh_ca_algo, ssh_ca_bits, d, pol)
            chain_dec = combine_weakest_auth(auth_dec, ca_dec)
        elif hk_algo.endswith(("-cert-v01@openssh.com", "-cert-v01@golang.org", "-cert")):
            chain_dec = combine_weakest_auth(auth_dec, Decision(GRADE_UNKNOWN, STATUS_UNKNOWN))
    else:
        return WireNistEvaluation(
            effective_as_of=d.isoformat(),
            policy_source=pol.source,
            kex_grade=GRADE_UNKNOWN,
            auth_grade=GRADE_UNKNOWN,
            chain_auth_grade=GRADE_UNKNOWN,
            kex_status=STATUS_UNKNOWN,
            auth_status=STATUS_UNKNOWN,
            chain_auth_status=STATUS_UNKNOWN,
            overall_status=STATUS_UNKNOWN,
            earliest_disallow_after="",
            hybrid_exception_applied=False,
        )

    return WireNistEvaluation(
        effective_as_of=d.isoformat(),
        policy_source=pol.source,
        kex_grade=kex_dec.grade,
        auth_grade=auth_dec.grade,
        chain_auth_grade=chain_dec.grade,
        kex_status=kex_dec.nist_status,
        auth_status=auth_dec.nist_status,
        chain_auth_status=chain_dec.nist_status,
        overall_status=worst_status(kex_dec.nist_status, chain_dec.nist_status),
        earliest_disallow_after=earliest_disallow(kex_dec.disallow_after, chain_dec.disallow_after),
        hybrid_exception_applied=kex_dec.hybrid_exception or chain_dec.hybrid_exception,
    )
