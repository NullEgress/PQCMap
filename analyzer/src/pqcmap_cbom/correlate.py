"""Tiered wire-to-disk correlation detecting shadow_wire_crypto and dormant_disk_crypto."""

from __future__ import annotations

import base64
import json
import re
from collections import deque
from datetime import UTC, datetime
from pathlib import Path

import duckdb

from pqcmap_cbom.db import transaction
from pqcmap_cbom.inventory import match_service

from .crypto_norm import (
    ALLOWED_MATCH_REASONS,
    TLS_BEARING_PROTOCOLS,
    canonical_serial,
    hash_public_key_spki,
)

_SCHEMA_DIR = Path(__file__).parent / "schemas"
_CN_RE = re.compile(r"(?:^|[,/+]\s*)CN\s*=\s*([^,/+]+)", re.IGNORECASE)
_ASYM_PRIMITIVES = frozenset({"signature", "pke", "key-agree", "kem"})
_UNSPECIFIED_PRIMITIVES = frozenset({"", "unknown", "other"})
_ASYM_MAT_TYPES = frozenset({"private-key", "public-key", "privatekey", "publickey"})
_SYM_MAT_TYPES = frozenset(
    {
        "secret-key",
        "symmetric-key",
        "password",
        "credential",
        "token",
        "initialization-vector",
        "nonce",
        "salt",
        "digest",
        "tag",
        "ciphertext",
        "shared-secret",
    }
)
_SYM_HINT_RE = re.compile(
    r"(?<![a-z0-9])(?:secret[-_\s]?key|symmetric[-_\s]?key|block[-_\s]?cipher"
    r"|stream[-_\s]?cipher|hmac|cmac|gmac|mac|hash|kdf|hkdf|pbkdf2|streebog"
    r"|kuznyechik|magma|28147|34\.?11|34\.?12|34\.?13)(?![a-z0-9])",
    re.IGNORECASE,
)
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_GOST_RE = re.compile(r"(?<![a-z0-9])gost(?![a-z0-9])", re.IGNORECASE)
_HPKE_RE = re.compile(r"(?<![a-z0-9])hpke(?![a-z0-9])", re.IGNORECASE)
_PQC_SIG_COMP_PREFIX = (
    r"(?:(?:hash[-_]?)?(?:"
    r"ml[-_]?dsa[-_]?(?:44|65|87)"
    r"|slh[-_]?dsa[-_]?(?:(?:sha2|shake)[-_]?)?(?:128|192|256)[sf]"
    r"|fn[-_]?dsa[-_]?(?:512|1024)"
    r"|falcon[-_]?(?:padded[-_]?)?(?:512|1024)"
    r"|dilithium\d*"
    r"))"
)
_CLASSICAL_COMP_SUFFIX = (
    r"(?:ed25519|ed448|ecdsa|rsa(?:ssa|es|pss|\d{3,5})?"
    r"|secp(?:256|384|521)r1|nistp(?:256|384|521)"
    r"|brainpoolp(?:256|384|512)r1|prime256v1|p[-_]?(?:256|384|521))"
)
_COMPOSITE_PQC_RE = re.compile(
    r"(?<![a-z0-9])(?:"
    r"composite(?:[\s_-]+(?:hash[\s_-]*)?)?"
    r"(?:ml[\s_-]?dsa(?:[\s_-]?(?:44|65|87))?"
    r"|ml[\s_-]?kem(?:[\s_-]?(?:512|768|1024))?"
    r"|slh[\s_-]?dsa(?:[\s_-]?(?:sha2|shake)[\s_-]?(?:128|192|256)[sf])?"
    r"|fn[\s_-]?dsa(?:[\s_-]?(?:512|1024))?"
    r"|falcon(?:[\s_-]?(?:512|1024))?"
    r"|dilithium\d*|sphincs\+?)(?![a-z0-9])"
    rf"|{_PQC_SIG_COMP_PREFIX}[-_]?{_CLASSICAL_COMP_SUFFIX}"
    r")",
    re.IGNORECASE,
)

_PQC_SAFE_SCHEMA_FAMILIES = frozenset(
    {
        "BIKE",
        "Classic-McEliece",
        "Falcon",
        "FrodoKEM",
        "HQC",
        "LMS",
        "ML-DSA",
        "ML-KEM",
        "SLH-DSA",
        "XMSS",
    }
)

_NON_VULN_SCHEMA_FAMILIES = _PQC_SAFE_SCHEMA_FAMILIES | frozenset(
    {
        "3GPP-XOR",
        "AES",
        "ARIA",
        "Argon2",
        "Ascon",
        "BLAKE2",
        "BLAKE3",
        "Blowfish",
        "CAMELLIA",
        "CAST5",
        "CAST6",
        "CMAC",
        "CTR_DRBG",
        "ChaCha",
        "ChaCha20",
        "Fortuna",
        "GOST",
        "HC",
        "HKDF",
        "HMAC",
        "HMAC_DRBG",
        "HPKE",
        "Hash_DRBG",
        "IDEA",
        "IKE-PRF",
        "MILENAGE",
        "PBES2",
        "PBKDF2",
        "PBMAC1",
        "Poly1305",
        "RABBIT",
        "RC5",
        "RC6",
        "RIPEMD",
        "SEED",
        "SHA-2",
        "SHA-3",
        "SM3",
        "SM4",
        "SNOW3G",
        "SP800-108",
        "Salsa20",
        "Serpent",
        "SipHash",
        "TUAK",
        "Twofish",
        "UMAC",
        "Whirlpool",
        "Yarrow",
        "ZUC",
        "bcrypt",
        "scrypt",
        "yescrypt",
    }
)


def _schema_token_to_pattern(token: str) -> str:
    return r"[-_]".join(re.escape(part) for part in token.split("-"))


def _compile_crypto_defs_regexes() -> tuple[re.Pattern[str], re.Pattern[str]]:
    raw = (_SCHEMA_DIR / "cryptography-defs.schema.json").read_text(encoding="utf-8")
    doc = json.loads(raw)
    defs = doc.get("definitions") or {}
    alg_enum = defs.get("algorithmFamiliesEnum", {}).get("enum")
    curve_enum = defs.get("ellipticCurvesEnum", {}).get("enum")
    if (
        not isinstance(alg_enum, list)
        or not alg_enum
        or not isinstance(curve_enum, list)
        or not curve_enum
    ):
        raise RuntimeError("Invalid bundled schemas/cryptography-defs.schema.json definitions")

    schema_families = frozenset(str(x) for x in alg_enum)
    if not _PQC_SAFE_SCHEMA_FAMILIES.issubset(schema_families):
        raise RuntimeError("Bundled cryptography-defs.schema.json missing expected PQC families")

    vuln_families = sorted(schema_families - _NON_VULN_SCHEMA_FAMILIES, key=len, reverse=True)
    curve_tokens: set[str] = set()
    for entry in curve_enum:
        c_str = str(entry)
        curve_tokens.add(c_str)
        if "/" in c_str:
            curve_tokens.add(c_str.split("/", 1)[1])
    sorted_curves = sorted(curve_tokens, key=len, reverse=True)

    hybrid_curves = (
        r"(?:curve(?:25519|448)|x25519|x448|secp(?:256|384|521)r1|nistp(?:256|384|521)"
        r"|brainpoolp(?:256|384|512)r1|prime256v1|p[-_]?(?:256|384|521))"
    )
    pqc_kem = (
        r"(?:ml[-_]?kem[-_]?(?:512|768|1024)"
        r"|kyber[-_]?(?:512|768|1024)(?:[-_]?draft\d{0,2}|[-_]?90s)?"
        r"|sntrup(?:653|761|857|953|1013|1277)?"
        r"|frodo(?:kem)?(?:[-_]?(?:640|976|1344)(?:[-_]?(?:aes|shake))?|[-_]?\d+)?"
        r"|bike(?:[-_]?l?[135])?"
        r"|hqc(?:[-_]?(?:128|192|256))?"
        r"|(?:classic[-_]?)?mceliece(?:[-_]?\d{4,7}[f]?)?)"
    )
    safe_pqc_re = re.compile(
        r"(?<![a-z0-9])(?:"
        rf"(?:ecdhe?[-_]?)?{hybrid_curves}[-_]?{pqc_kem}"
        rf"|(?:ecdhe?[-_]?)?{pqc_kem}[-_]?{hybrid_curves}"
        rf"|ecdhe?[-_]?{pqc_kem}"
        r"|(?<!composite-)(?<!composite_)(?:hash[-_]?)?(?:"
        r"ml[-_]?dsa(?:[-_]?(?:44|65|87))?"
        r"|slh[-_]?dsa(?:[-_]?(?:sha2|shake)[-_]?(?:128|192|256)[sf])?"
        r"|fn[-_]?dsa(?:[-_]?(?:512|1024))?"
        r")"
        rf"|{pqc_kem}"
        r"|ml[-_]?kem(?:[-_]?(?:512|768|1024))?"
        r"|falcon(?:[-_]?(?:padded[-_]?)?(?:512|1024))?"
        r"|frodokem(?:[-_]?(?:640|976|1344))?"
        r"|(?:classic[-_]?)?mceliece(?:[-_]?\d{6,7}[f]?)?"
        r"|hqc(?:[-_]?(?:128|192|256))?"
        r"|bike(?:[-_]?l[135])?"
        r"|hss|lms|lmots|xmss(?:mt)?"
        r")(?![a-z0-9])",
        re.IGNORECASE,
    )

    schema_patterns = [_schema_token_to_pattern(t) for t in [*vuln_families, *sorted_curves]]
    extra_patterns = [
        r"composite[\s_-]+(?:hash[\s_-]*)?ml[-_]?dsa",
        r"(?:rsassa|rsaes|rsa)(?:[-_]?(?:pss|pkcs1(?:v15)?|oaep|encryption|\d{3,5}))?",
        r"(?:md[245]|sha[-_]?(?:1|224|256|384|512)|sha3[-_]?(?:224|256|384|512))"
        r"with(?:rsa|dsa|ecdsa)(?:encryption)?",
        r"(?:ecdsa|dsa)with(?:sha[-_]?\d+|sha3[-_]?\d+)",
        r"(?:id[-_])?ecpublickey",
        r"dhpublicnumber|dhkeyagreement|dhkem(?:[-_]?\d{3,4})?",
        r"ssh[-_]dss",
        r"(?:ecdsa|ecdhe|ecdh|eddsa|ecies|ecmqv|mqv|x3dh)(?:[-_]?\d{3,4})?",
        r"(?:ffdhe|ffdh|dhe|dsa|dh)(?:[-_]?\d{3,5})?",
        r"diffie[-_]hellman",
        r"spake2\+",
        r"gost[-_ ]?(?:r[-_ ]?)?34\.?10(?:[-_ ]\d{2,4})?",
        r"x25519|x448|ed25519|ed448|curve25519|curve448",
        r"nistp(?:192|224|256|384|521)|nist[bk][-_]?(?:163|233|283|409|571)",
        r"p[-_]?(?:192|224|256|384|521)|k[-_]?(?:163|233|283|409|571)",
        r"sha[-_]?1",
    ]
    vuln_word_re = re.compile(
        r"(?<![a-z0-9])(?:" + "|".join([*schema_patterns, *extra_patterns]) + r")(?![a-z0-9])",
        re.IGNORECASE,
    )
    return safe_pqc_re, vuln_word_re


_SAFE_PQC_TOKEN_RE, _VULN_WORD_RE = _compile_crypto_defs_regexes()

_VULN_OID_PREFIXES = (
    "1.2.840.113549.1.1",  # PKCS#1 RSA
    "1.2.840.113549.1.3",  # PKCS#3 DH
    "1.2.840.10045",  # ANSI X9.62 ECDSA / EC public key
    "1.2.840.10040",  # ANSI X9.57 DSA
    "1.2.840.10046",  # ANSI X9.42 DH
    "1.3.132.0",  # SEC 2 elliptic curves
    "1.3.132.1",  # SEC 1 ECDH / ECMQV
    "1.3.14.3.2",  # OIW secsig (SHA-1 / RSA / DSA / ElGamal)
    "1.3.36.3.3.1",  # TeleTrusT RSA
    "1.3.36.3.3.2.8",  # Brainpool ECC
    "1.2.250.1.223.101.256.1",  # ANSSI FRP256v1
    "1.2.156.10197.1.301",  # OSCCA SM2
    "1.2.643.2.2",  # CryptoPro GOST R 34.10-2001
    "1.2.643.7.1.1.1",  # TC26 GOST R 34.10-2012
    "1.2.643.7.1.2.1",  # TC26 GOST R 34.10-2012 paramSet
)
_VULN_EXACT_OIDS = frozenset(
    {
        "1.2.840.113549.2.5",  # MD5
        "1.3.101.110",  # X25519
        "1.3.101.111",  # X448
        "1.3.101.112",  # Ed25519
        "1.3.101.113",  # Ed448
        *(f"2.16.840.1.101.3.4.3.{n}" for n in range(1, 17)),  # NIST DSA/ECDSA/RSA
    }
)

_GENERIC_HOSTNAMES = frozenset(
    {
        "localhost",
        "cert",
        "certs",
        "auth",
        "root",
        "prod",
        "test",
        "keys",
        "nginx",
        "haproxy",
        "envoy",
        "proxy",
        "vault",
        "ssl",
        "tls",
        "pki",
        "fullchain",
        "privkey",
        "chain",
    }
)
_CRYPTO_EXTS = (".pem", ".crt", ".cer", ".der", ".key", ".pub", ".p12", ".pfx")
_X509_ONLY_EXTS = (".crt", ".cer", ".p12", ".pfx")
_PKIX_ONLY_FORMATS = frozenset({"PKCS1", "PKCS8", "PKCS12", "SPKI", "JWK", "X509", "X.509"})
_SSH_ONLY_FORMATS = frozenset({"SSH", "OPENSSH"})
_TLS_PROTO_TYPES = TLS_BEARING_PROTOCOLS | frozenset({"ssl", "dtls", "https"})
_CA_ONLY_KEY_USAGES = frozenset({"keycertsign", "certsign", "crlsign"})
_SERVER_AUTH_EKUS = frozenset(
    {"serverauth", "anyextendedkeyusage", "1.3.6.1.5.5.7.3.1", "2.5.29.37.0"}
)
_TLS_DIR_MARKERS = (
    "/etc/letsencrypt/",
    "/etc/ssl/",
    "/etc/pki/",
    "/etc/nginx/",
    "/etc/apache",
    "/etc/httpd/",
)
_TLS_BASENAMES = frozenset(
    {
        "privkey.pem",
        "fullchain.pem",
        "cert.pem",
        "chain.pem",
        "server.pem",
        "tls.key",
        "tls.crt",
    }
)
_SSH_DIR_MARKERS = ("/etc/ssh/", "/.ssh/")
_SSH_NAME_PREFIXES = ("ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-")
_SSH_KEY_STEMS = ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")


def _norm_format(fmt: str | None) -> str:
    if not fmt:
        return ""
    s = fmt.strip().upper()
    if s in {"X.509", "X509"}:
        return s
    return s.replace("#", "").replace("-", "").replace(" ", "")


def _is_tls_x509_location(location: str) -> bool:
    """Return True if location matches TLS/X.509/PKIX directories, basenames, or extensions."""
    if not location:
        return False
    norm = location.strip().replace("\\", "/").lower()
    if not norm:
        return False
    slashed = f"/{norm.lstrip('/')}"
    if any(marker in slashed for marker in _TLS_DIR_MARKERS):
        return True
    segments = [seg for seg in norm.split("/") if seg and seg not in {".", ".."}]
    return any(seg in _TLS_BASENAMES or seg.endswith(_X509_ONLY_EXTS) for seg in segments)


def _is_ssh_location(location: str) -> bool:
    """Return True if location matches SSH directories, host/user key names, or .pub suffix."""
    if not location:
        return False
    norm = location.strip().replace("\\", "/").lower()
    if not norm:
        return False
    slashed = f"/{norm.lstrip('/')}"
    if any(marker in slashed for marker in _SSH_DIR_MARKERS):
        return True
    segments = [seg for seg in norm.split("/") if seg and seg not in {".", ".."}]
    for seg in segments:
        if (
            seg.startswith(("ssh_host_", "authorized_keys", "known_hosts"))
            or seg.endswith(".pub")
        ):
            return True
        for stem in _SSH_KEY_STEMS:
            if seg == stem or seg.startswith((f"{stem}.", f"{stem}_", f"{stem}-")):
                return True
    return False


def _is_direct_tls_or_x509_asset(
    asset: dict,
    akey: tuple[str, str],
    rev_cert_parents: dict[tuple[str, str], set[str]],
) -> bool:
    if asset["asset_type"] == "certificate":
        return True
    if akey in rev_cert_parents:
        return True
    if asset["mat_format"] in _PKIX_ONLY_FORMATS:
        return True
    if (asset["protocol_type"] or "").strip().lower() in _TLS_PROTO_TYPES:
        return True
    name_l = (asset["name"] or "").strip().lower()
    if _is_tls_x509_location(name_l):
        return True
    return any(_is_tls_x509_location(loc) for loc in asset["locations"])


def _is_direct_ssh_asset(asset: dict) -> bool:
    if asset["mat_format"] in _SSH_ONLY_FORMATS:
        return True
    if (asset["protocol_type"] or "").strip().lower() == "ssh":
        return True
    name_l = (asset["name"] or "").strip().lower()
    if name_l.startswith(_SSH_NAME_PREFIXES) or _is_ssh_location(name_l):
        return True
    return any(_is_ssh_location(loc) for loc in asset["locations"])


def _propagate_domain_ownership(
    seeds: set[tuple[str, str]],
    ownership_graph: dict[tuple[str, str], set[tuple[str, str]]],
    assets_by_key: dict[tuple[str, str], dict],
) -> set[tuple[str, str]]:
    """Multi-hop BFS propagating domain ownership to linked related-crypto-material siblings."""
    owned = set(seeds)
    queue: deque[tuple[str, str]] = deque(seeds)
    while queue:
        cur = queue.popleft()
        for nbr in ownership_graph.get(cur, ()):
            if nbr in owned:
                continue
            nbr_asset = assets_by_key.get(nbr)
            if nbr_asset is None or nbr_asset["asset_type"] != "related-crypto-material":
                continue
            owned.add(nbr)
            queue.append(nbr)
    return owned


def _is_tls_or_x509_asset(
    asset: dict,
    akey: tuple[str, str],
    tls_owned: set[tuple[str, str]],
    rev_cert_parents: dict[tuple[str, str], set[str]],
) -> bool:
    return akey in tls_owned or _is_direct_tls_or_x509_asset(asset, akey, rev_cert_parents)


def _is_ssh_asset(
    asset: dict,
    akey: tuple[str, str],
    ssh_owned: set[tuple[str, str]],
) -> bool:
    return akey in ssh_owned or _is_direct_ssh_asset(asset)


def _resolve_wire_chain_verified(
    proto_norm: str,
    chain_verified: object,
    raw_record_json: str | None,
) -> bool:
    """Resolve TLS peer chain verification status, failing closed for missing/unverified chains."""
    if proto_norm not in TLS_BEARING_PROTOCOLS:
        return False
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


def _extract_cn(dn: str | None) -> str | None:
    if not dn:
        return None
    m = _CN_RE.search(dn)
    return m.group(1).strip().lower() if m else None


def _normalize_sha256_digest(val: str | None) -> str | None:
    """Normalize 'sha256:<64hex>' or bare '<64hex>' to canonical 'sha256:<64-lower-hex>'."""
    if not val or not isinstance(val, str):
        return None
    s = val.strip().lower()
    if s.startswith("sha256:"):
        body = s[7:]
        return f"sha256:{body}" if _HEX64_RE.match(body) else None
    if _HEX64_RE.match(s):
        return f"sha256:{s}"
    return None


def _ssh_fp_to_sha256_hex(fp: str | None) -> str | None:
    if not fp or not isinstance(fp, str):
        return None
    s = fp.strip()
    if s.startswith("SHA256:"):
        b64 = s[7:]
        pad = "=" * ((4 - (len(b64) % 4)) % 4)
        try:
            raw = base64.b64decode(b64 + pad, validate=True)
            if len(raw) == 32:
                return f"sha256:{raw.hex().lower()}"
        except ValueError:
            return None
    if s.lower().startswith("sha256:"):
        body = s[7:].lower()
        if _HEX64_RE.match(body):
            return f"sha256:{body}"
    return None


def _is_vulnerable_oid(oid: str | None) -> bool:
    if not oid or not isinstance(oid, str):
        return False
    norm = oid.strip().lower().removeprefix("urn:oid:").removeprefix("oid:").strip(".")
    if not norm:
        return False
    if norm in _VULN_EXACT_OIDS:
        return True
    return any(norm == pfx or norm.startswith(f"{pfx}.") for pfx in _VULN_OID_PREFIXES)


def _is_quantum_vulnerable_asset(
    name: str,
    asset_type: str,
    primitive: str | None,
    param: str | None,
    oid: str | None = None,
    algorithm_family: str | None = None,
    mat_type: str | None = None,
) -> bool:
    if asset_type not in {"certificate", "related-crypto-material", "algorithm"}:
        return False
    if _is_vulnerable_oid(oid):
        return True
    blob = " ".join([name or "", primitive or "", param or "", algorithm_family or ""])
    if _COMPOSITE_PQC_RE.search(blob):
        return True
    prim_norm = (primitive or "").strip().lower()
    mat_norm = (mat_type or "").strip().lower()
    if not _SAFE_PQC_TOKEN_RE.search(blob):
        if _HPKE_RE.search(blob):
            if prim_norm in _ASYM_PRIMITIVES:
                return True
            if prim_norm in _UNSPECIFIED_PRIMITIVES:
                if asset_type in {"algorithm", "certificate"}:
                    if not _SYM_HINT_RE.search(blob):
                        return True
                elif asset_type == "related-crypto-material" and (
                    mat_norm in _ASYM_MAT_TYPES
                    or (mat_norm not in _SYM_MAT_TYPES and not _SYM_HINT_RE.search(blob))
                ):
                    return True
        if _GOST_RE.search(blob):
            if prim_norm in _ASYM_PRIMITIVES:
                return True
            if prim_norm in _UNSPECIFIED_PRIMITIVES:
                if asset_type == "certificate":
                    if not _SYM_HINT_RE.search(blob):
                        return True
                elif asset_type == "related-crypto-material" and (
                    mat_norm in _ASYM_MAT_TYPES
                    or (mat_norm not in _SYM_MAT_TYPES and not _SYM_HINT_RE.search(blob))
                ):
                    return True
    cleaned = _SAFE_PQC_TOKEN_RE.sub(" ", blob)
    return bool(_VULN_WORD_RE.search(cleaned))


def _match_service(
    endpoint_key: str,
    host: str,
    services: list[dict],
    sni: str | None = None,
) -> dict | None:
    return match_service(endpoint_key, host, sni, services)


def _location_matches_hostname(hostname: str, location: str) -> bool:
    """Match a hostname against a path segment or crypto-file basename stem (never subdomain)."""
    if not hostname or not location:
        return False
    h = hostname.strip().lower().strip(".")
    if len(h) < 4 or "*" in h or h in _GENERIC_HOSTNAMES:
        return False
    norm = location.strip().replace("\\", "/").lower()
    segments = [seg for seg in norm.split("/") if seg and seg not in {".", ".."}]
    if not segments:
        return False
    if h in segments:
        return True
    basename = segments[-1]
    for ext in _CRYPTO_EXTS:
        if basename.endswith(ext):
            return basename[: -len(ext)] == h
    return False


def _image_ref_matches(inv_image: str, target_image: str) -> bool:
    """Match container image_ref on canonical '/', ':', '@' boundaries (never substring)."""
    needle = inv_image.strip().lower().rstrip("/")
    hay = target_image.strip().lower()
    if not needle or not hay:
        return False
    if needle == hay:
        return True
    start = 0
    while True:
        idx = hay.find(needle, start)
        if idx < 0:
            return False
        end = idx + len(needle)
        left_ok = idx == 0 or hay[idx - 1] in {"/", "="}
        right_ok = end == len(hay) or hay[end] in {":", "@", "?", "&"}
        if left_ok and right_ok:
            return True
        start = idx + 1


def _repo_path_matches(inv_repo: str, source_path: str) -> bool:
    """Match repo_path on canonical '/' path-segment boundaries (never substring)."""
    raw_needle = inv_repo.strip().replace("\\", "/").lower().rstrip("/")
    raw_hay = source_path.strip().replace("\\", "/").lower().rstrip("/")
    if not raw_needle or not raw_hay:
        return False
    if raw_needle.startswith("/"):
        return raw_hay == raw_needle or raw_hay.startswith(f"{raw_needle}/")
    needle = raw_needle
    while needle.startswith("./"):
        needle = needle[2:]
    if not needle:
        return False
    start = 0
    while True:
        idx = raw_hay.find(needle, start)
        if idx < 0:
            return False
        end = idx + len(needle)
        left_ok = idx == 0 or raw_hay[idx - 1] == "/"
        right_ok = end == len(raw_hay) or raw_hay[end] == "/"
        if left_ok and right_ok:
            return True
        start = idx + 1


def _cert_has_conflicting_subject(subject_name: str | None, hostnames: set[str]) -> bool:
    """Return True if a certificate explicitly names a CN/subject outside this endpoint."""
    subj_raw = (subject_name or "").strip().lower()
    if not subj_raw:
        return False
    cn = _extract_cn(subject_name)
    if cn:
        return cn not in hostnames
    if "=" not in subj_raw:
        return subj_raw not in hostnames
    return True


def _parse_component_links_and_meta(
    raw_json: str,
) -> tuple[set[str], set[str], str, str, str | None, str, str | None]:
    """Extract CycloneDX 1.6/1.7 crypto refs, pubkey refs, meta, format, and fallback SPKI."""
    refs: set[str] = set()
    pubkey_refs: set[str] = set()
    extra_parts: list[str] = []
    mat_type = ""
    fallback_spki: str | None = None
    mat_format = ""
    alg_family: str | None = None
    try:
        comp = json.loads(raw_json) if raw_json else {}
    except json.JSONDecodeError:
        return refs, pubkey_refs, "", mat_type, fallback_spki, mat_format, alg_family
    if not isinstance(comp, dict):
        return refs, pubkey_refs, "", mat_type, fallback_spki, mat_format, alg_family

    comp_deps = comp.get("dependencies")
    if isinstance(comp_deps, list):
        for dep in comp_deps:
            if isinstance(dep, str) and dep:
                refs.add(dep)
            elif isinstance(dep, dict):
                for dref in dep.get("dependsOn") or []:
                    if isinstance(dref, str) and dref:
                        refs.add(dref)

    cp = comp.get("cryptoProperties")
    if not isinstance(cp, dict):
        return refs, pubkey_refs, "", mat_type, fallback_spki, mat_format, alg_family

    def add_rel_list(items: object, *, track_pubkey: bool = False) -> None:
        if not isinstance(items, list):
            return
        for item in items:
            if isinstance(item, dict) and isinstance(item.get("ref"), str) and item["ref"]:
                refs.add(item["ref"])
                if track_pubkey:
                    rel_t = str(item.get("type") or "").strip().lower().replace("-", "")
                    if rel_t == "publickey":
                        pubkey_refs.add(item["ref"])
            elif isinstance(item, str) and item:
                refs.add(item)

    is_cert = cp.get("assetType") == "certificate"
    add_rel_list(cp.get("relatedCryptographicAssets"), track_pubkey=is_cert)

    cert = cp.get("certificateProperties")
    if isinstance(cert, dict):
        cert_fmt = cert.get("certificateFormat")
        if isinstance(cert_fmt, str) and cert_fmt.strip():
            mat_format = _norm_format(cert_fmt)
        spk_ref = cert.get("subjectPublicKeyRef")
        if isinstance(spk_ref, str) and spk_ref:
            refs.add(spk_ref)
            pubkey_refs.add(spk_ref)
        sig_ref = cert.get("signatureAlgorithmRef")
        if isinstance(sig_ref, str) and sig_ref:
            refs.add(sig_ref)
        add_rel_list(cert.get("relatedCryptographicAssets"), track_pubkey=True)
        add_rel_list(cert.get("relatedCryptoMaterial"), track_pubkey=True)

    mat = cp.get("relatedCryptoMaterialProperties")
    if isinstance(mat, dict):
        mat_type = str(mat.get("type") or "").strip().lower()
        raw_fmt = mat.get("format")
        if isinstance(raw_fmt, str) and raw_fmt.strip():
            mat_format = _norm_format(raw_fmt)
        if mat_type in {"public-key", "publickey"}:
            fallback_spki = hash_public_key_spki(mat)
        alg_ref = mat.get("algorithmRef")
        if isinstance(alg_ref, str) and alg_ref:
            refs.add(alg_ref)
        sec = mat.get("securedBy")
        if isinstance(sec, dict):
            for sec_key in ("algorithmRef", "ref"):
                sec_val = sec.get(sec_key)
                if isinstance(sec_val, str) and sec_val:
                    refs.add(sec_val)
        add_rel_list(mat.get("relatedCryptographicAssets"))

    proto = cp.get("protocolProperties")
    if isinstance(proto, dict):
        add_rel_list(proto.get("cryptoRefArray"))
        add_rel_list(proto.get("relatedCryptographicAssets"))
        for cs in proto.get("cipherSuites") or []:
            if isinstance(cs, dict):
                add_rel_list(cs.get("algorithms"))
        ike = proto.get("ikev2TransformTypes")
        if isinstance(ike, dict):
            for ike_key in ("encr", "prf", "integ", "ke", "auth"):
                items = ike.get(ike_key)
                if not isinstance(items, list):
                    continue
                for item in items:
                    if isinstance(item, str) and item:
                        refs.add(item)
                    elif isinstance(item, dict):
                        for rk in ("algorithm", "ref"):
                            rv = item.get(rk)
                            if isinstance(rv, str) and rv:
                                refs.add(rv)

    alg = cp.get("algorithmProperties")
    if isinstance(alg, dict):
        fam = alg.get("algorithmFamily")
        if isinstance(fam, str) and fam.strip():
            alg_family = fam.strip()
        for key in ("ellipticCurve", "curve", "algorithmFamily"):
            val = alg.get(key)
            if isinstance(val, str) and val:
                extra_parts.append(val)

    return refs, pubkey_refs, " ".join(extra_parts), mat_type, fallback_spki, mat_format, alg_family


def _load_optional_bom_dependencies(
    con: duckdb.DuckDBPyConnection,
    ref_graph: dict[tuple[str, str], set[str]],
) -> None:
    """Merge persisted CycloneDX BOM dependencies into ref_graph if present in DuckDB."""
    imp_cols = {row[1] for row in con.execute("PRAGMA table_info('cbom_imports')").fetchall()}
    if "dependencies_json" in imp_cols:
        for imp_id, raw_deps in con.execute(
            "SELECT import_id, dependencies_json FROM cbom_imports "
            "WHERE dependencies_json IS NOT NULL"
        ).fetchall():
            try:
                dep_list = json.loads(raw_deps)
            except (json.JSONDecodeError, TypeError):
                continue
            if not isinstance(dep_list, list):
                continue
            for entry in dep_list:
                if not isinstance(entry, dict):
                    continue
                src = entry.get("ref")
                if not isinstance(src, str) or not src:
                    continue
                depends_on = entry.get("dependsOn")
                if not isinstance(depends_on, list):
                    continue
                for dst in depends_on:
                    if isinstance(dst, str) and dst:
                        ref_graph.setdefault((imp_id, src), set()).add(dst)

    dep_tbl = con.execute(
        "SELECT 1 FROM information_schema.tables WHERE table_name = 'cbom_dependencies'"
    ).fetchone()
    if dep_tbl is not None:
        dep_cols = [
            row[1] for row in con.execute("PRAGMA table_info('cbom_dependencies')").fetchall()
        ]
        if {"import_id", "ref", "depends_on"}.issubset(dep_cols):
            for imp_id, src, dst in con.execute(
                "SELECT import_id, ref, depends_on FROM cbom_dependencies"
            ).fetchall():
                if isinstance(src, str) and src and isinstance(dst, str) and dst:
                    ref_graph.setdefault((imp_id, src), set()).add(dst)


def _build_ownership_graph(
    ref_graph: dict[tuple[str, str], set[str]],
    assets_by_key: dict[tuple[str, str], dict],
) -> dict[tuple[str, str], set[tuple[str, str]]]:
    """Build bidirectional ownership edges across cert/material/protocol, never via algorithm."""
    ownership: dict[tuple[str, str], set[tuple[str, str]]] = {}
    bidirectional_pairs = frozenset(
        {
            ("certificate", "related-crypto-material"),
            ("related-crypto-material", "certificate"),
            ("related-crypto-material", "related-crypto-material"),
            ("protocol", "certificate"),
            ("certificate", "protocol"),
            ("protocol", "related-crypto-material"),
            ("related-crypto-material", "protocol"),
        }
    )
    for src_key, dst_refs in ref_graph.items():
        src_asset = assets_by_key.get(src_key)
        if src_asset is None:
            continue
        src_type = src_asset["asset_type"]
        imp_id = src_key[0]
        for dst_ref in dst_refs:
            dst_key = (imp_id, dst_ref)
            dst_asset = assets_by_key.get(dst_key)
            if dst_asset is None:
                continue
            dst_type = dst_asset["asset_type"]
            if (src_type, dst_type) in bidirectional_pairs:
                ownership.setdefault(src_key, set()).add(dst_key)
                ownership.setdefault(dst_key, set()).add(src_key)
    return ownership


def _matched_asset_closure(
    import_id: str,
    start_ref: str,
    ref_graph: dict[tuple[str, str], set[str]],
    ownership_graph: dict[tuple[str, str], set[tuple[str, str]]],
    assets_by_key: dict[tuple[str, str], dict],
) -> set[tuple[str, str]]:
    """Return cycle-safe closure over bidirectional ownership edges plus outgoing crypto refs."""
    visited: set[tuple[str, str]] = set()
    stack = [(import_id, start_ref)]
    while stack:
        cur = stack.pop()
        if cur in visited or cur not in assets_by_key:
            continue
        visited.add(cur)
        cur_type = assets_by_key[cur]["asset_type"]
        for nxt_ref in ref_graph.get(cur, ()):
            nxt = (import_id, nxt_ref)
            if nxt in visited or nxt not in assets_by_key:
                continue
            nxt_type = assets_by_key[nxt]["asset_type"]
            if cur_type == "algorithm" and nxt_type != "algorithm":
                continue
            stack.append(nxt)
        for nbr in ownership_graph.get(cur, ()):
            if nbr not in visited and nbr in assets_by_key:
                stack.append(nbr)
    return visited


def _correlate_wire_rows(
    con: duckdb.DuckDBPyConnection,
    scan_id: str,
) -> list[tuple]:
    wire_cols = {row[1] for row in con.execute("PRAGMA table_info('wire_observations')").fetchall()}
    if "chain_verified" in wire_cols:
        sql = """
        SELECT endpoint_key, host, sni, protocol, ssh_host_key_sha256, kex_grade,
               chain_auth_grade, chain_verified, raw_record_json
        FROM wire_observations
        WHERE scan_id = ?
        ORDER BY endpoint_key ASC
        """
    else:
        sql = """
        SELECT endpoint_key, host, sni, protocol, ssh_host_key_sha256, kex_grade,
               chain_auth_grade, NULL AS chain_verified, raw_record_json
        FROM wire_observations
        WHERE scan_id = ?
        ORDER BY endpoint_key ASC
        """
    return con.execute(sql, [scan_id]).fetchall()


def _cert_exclusion_reason(asset: dict) -> str | None:
    """Return canonical non-server exclusion reason for a CBOM certificate, or None."""
    if asset["asset_type"] != "certificate":
        return None
    if asset["is_ca"]:
        return "excluded_ca_cert"
    ku_norm = [
        k.strip().lower().replace("_", "").replace("-", "").replace(" ", "")
        for k in asset["key_usage"]
        if isinstance(k, str) and k.strip()
    ]
    if ku_norm and all(k in _CA_ONLY_KEY_USAGES for k in ku_norm):
        return "excluded_ca_cert"
    eku_norm = [
        e.strip().lower().replace("_", "").replace("-", "").replace(" ", "")
        for e in asset["eku"]
        if isinstance(e, str) and e.strip()
    ]
    if eku_norm and not any(e in _SERVER_AUTH_EKUS for e in eku_norm):
        return "excluded_non_server_eku"
    return None


def _build_safe_exclusion_map(
    assets: list[dict],
    assets_by_key: dict[tuple[str, str], dict],
    ref_graph: dict[tuple[str, str], set[str]],
) -> dict[tuple[str, str], str]:
    """Compute non-server exclusions using ONLY direct cert <-> material edges (never protocol)."""
    cert_excl: dict[tuple[str, str], str] = {}
    for asset in assets:
        if asset["asset_type"] != "certificate":
            continue
        reason = _cert_exclusion_reason(asset)
        if reason is not None:
            cert_excl[(asset["import_id"], asset["bom_ref"])] = reason

    mat_to_direct_certs: dict[tuple[str, str], set[tuple[str, str]]] = {}
    for src_key, dst_refs in ref_graph.items():
        src_asset = assets_by_key.get(src_key)
        if src_asset is None:
            continue
        src_type = src_asset["asset_type"]
        imp_id = src_key[0]
        for dst_ref in dst_refs:
            dst_key = (imp_id, dst_ref)
            dst_asset = assets_by_key.get(dst_key)
            if dst_asset is None:
                continue
            dst_type = dst_asset["asset_type"]
            if src_type == "certificate" and dst_type == "related-crypto-material":
                mat_to_direct_certs.setdefault(dst_key, set()).add(src_key)
            elif src_type == "related-crypto-material" and dst_type == "certificate":
                mat_to_direct_certs.setdefault(src_key, set()).add(dst_key)

    exclusions = dict(cert_excl)
    for asset in assets:
        if asset["asset_type"] != "related-crypto-material":
            continue
        mkey = (asset["import_id"], asset["bom_ref"])
        ref_certs = mat_to_direct_certs.get(mkey)
        if not ref_certs:
            continue
        if all(ck in cert_excl for ck in ref_certs):
            if all(cert_excl[ck] == "excluded_ca_cert" for ck in ref_certs):
                exclusions[mkey] = "excluded_ca_cert"
            else:
                exclusions[mkey] = "excluded_non_server_eku"
    return exclusions


def _load_certs_by_endpoint(
    con: duckdb.DuckDBPyConnection,
    scan_id: str,
) -> dict[str, list[dict]]:
    certs_by_ep: dict[str, list[dict]] = {}
    for row in con.execute(
        """
        SELECT endpoint_key, position, sha256, spki_sha256, subject, issuer, sans_json, serial_hex
        FROM cert_chain_entries
        WHERE scan_id = ?
        ORDER BY endpoint_key ASC, position ASC
        """,
        [scan_id],
    ).fetchall():
        certs_by_ep.setdefault(row[0], []).append(
            {
                "position": row[1],
                "sha256": row[2],
                "spki_sha256": row[3],
                "subject": row[4],
                "issuer": row[5],
                "sans": json.loads(row[6] or "[]"),
                "serial_hex": canonical_serial(row[7]),
            }
        )
    return certs_by_ep


def _match_scan_wire_observations(
    con: duckdb.DuckDBPyConnection,
    target_scan_id: str,
    run_id: str,
    *,
    assets: list[dict],
    assets_by_key: dict[tuple[str, str], dict],
    ref_graph: dict[tuple[str, str], set[str]],
    ownership_graph: dict[tuple[str, str], set[tuple[str, str]]],
    rev_cert_parents: dict[tuple[str, str], set[str]],
    tls_owned: set[tuple[str, str]],
    ssh_owned: set[tuple[str, str]],
    services: list[dict],
    by_cert_sha: dict[str, list[dict]],
    by_spki_sha: dict[str, list[dict]],
    by_issuer_serial: dict[tuple[str, str], list[dict]],
) -> tuple[set[tuple[str, str]], list[tuple], dict[str, int]]:
    """Run Tier-1 and Tier-2 wire correlation for one scan snapshot."""
    wire_rows = _correlate_wire_rows(con, target_scan_id)
    certs_by_ep = _load_certs_by_endpoint(con, target_scan_id)

    matched_assets: set[tuple[str, str]] = set()
    entries: list[tuple] = []
    counts = {
        "matched_tier1": 0,
        "matched_tier2": 0,
        "shadow_wire_crypto": 0,
    }

    for (
        ep_key,
        host,
        sni,
        proto,
        ssh_fp,
        _kex_g,
        _auth_g,
        chain_verified_col,
        raw_rec_json,
    ) in wire_rows:
        proto_norm = (proto or "").strip().lower()
        is_ssh = proto_norm == "ssh"
        is_tls_bearing = proto_norm in TLS_BEARING_PROTOCOLS
        tls_chain_verified = _resolve_wire_chain_verified(
            proto_norm, chain_verified_col, raw_rec_json
        )
        svc = _match_service(ep_key, host, services, sni=sni)
        svc_name = svc["service_name"] if svc else None
        ep_certs = certs_by_ep.get(ep_key, [])
        ep_matched_assets: set[tuple[str, str]] = set()

        # Tier 1: exact cert SHA-256, SPKI SHA-256, (issuer, serial), or SSH host key fingerprint.
        if is_tls_bearing:
            for cert in ep_certs:
                if not tls_chain_verified and cert["position"] != 0:
                    continue
                hits: list[tuple[dict, str]] = []
                cert_sha = _normalize_sha256_digest(cert["sha256"])
                if cert_sha:
                    for a in by_cert_sha.get(cert_sha, []):
                        hits.append((a, "exact_cert_sha256"))
                spki_sha = _normalize_sha256_digest(cert["spki_sha256"])
                if spki_sha:
                    for a in by_spki_sha.get(spki_sha, []):
                        hits.append((a, "exact_spki_sha256"))
                if tls_chain_verified:
                    issuer_norm = (cert["issuer"] or "").strip().lower()
                    serial_norm = cert["serial_hex"]
                    if issuer_norm and serial_norm:
                        for a in by_issuer_serial.get((issuer_norm, serial_norm), []):
                            hits.append((a, "exact_issuer_serial"))
                for a, reason in hits:
                    akey = (a["import_id"], a["bom_ref"])
                    if akey in ep_matched_assets or _is_ssh_asset(a, akey, ssh_owned):
                        continue
                    ep_matched_assets.add(akey)
                    matched_assets.update(
                        _matched_asset_closure(
                            a["import_id"], a["bom_ref"], ref_graph, ownership_graph, assets_by_key
                        )
                    )
                    entries.append(
                        (
                            run_id,
                            target_scan_id,
                            ep_key,
                            svc_name,
                            a["import_id"],
                            a["bom_ref"],
                            "tier1",
                            "HIGH",
                            reason,
                            "matched",
                        )
                    )
                    counts["matched_tier1"] += 1

        if is_ssh:
            ssh_hex = _ssh_fp_to_sha256_hex(ssh_fp)
            if ssh_hex and not ep_matched_assets:
                ssh_hits = [*by_cert_sha.get(ssh_hex, []), *by_spki_sha.get(ssh_hex, [])]
                for a in ssh_hits:
                    akey = (a["import_id"], a["bom_ref"])
                    if akey in ep_matched_assets or _is_tls_or_x509_asset(
                        a, akey, tls_owned, rev_cert_parents
                    ):
                        continue
                    ep_matched_assets.add(akey)
                    matched_assets.update(
                        _matched_asset_closure(
                            a["import_id"], a["bom_ref"], ref_graph, ownership_graph, assets_by_key
                        )
                    )
                    entries.append(
                        (
                            run_id,
                            target_scan_id,
                            ep_key,
                            svc_name,
                            a["import_id"],
                            a["bom_ref"],
                            "tier1",
                            "HIGH",
                            "exact_ssh_host_key",
                            "matched",
                        )
                    )
                    counts["matched_tier1"] += 1

        # Tier 2: leaf cert CN/SAN or subjectName match, or explicit inventory image/repo match.
        if not ep_matched_assets and (is_tls_bearing or is_ssh):
            hostnames = {host.lower().strip(".")}
            if sni:
                hostnames.add(sni.lower().strip("."))
            if is_tls_bearing and tls_chain_verified:
                for cert in ep_certs:
                    if cert["position"] != 0:
                        continue
                    cn = _extract_cn(cert["subject"])
                    if cn and "@" not in cn and "://" not in cn:
                        hostnames.add(cn.strip("."))
                    for san in cert["sans"]:
                        san_s = str(san).strip()
                        if not san_s or "@" in san_s or "://" in san_s:
                            continue
                        hostnames.add(san_s.lower().strip("."))
            hostnames.discard("")

            for a in assets:
                akey = (a["import_id"], a["bom_ref"])
                if akey in ep_matched_assets:
                    continue
                if is_ssh and _is_tls_or_x509_asset(a, akey, tls_owned, rev_cert_parents):
                    continue
                if is_tls_bearing and _is_ssh_asset(a, akey, ssh_owned):
                    continue
                name_l = (a["name"] or "").strip().lower().strip(".")
                reason = None
                cn = _extract_cn(a["subject_name"])
                subj_raw = (a["subject_name"] or "").strip().lower().strip(".")
                if is_tls_bearing and cn and cn.strip(".") in hostnames:
                    reason = "cert_cn_hostname_match"
                elif (
                    is_tls_bearing
                    and a["asset_type"] == "certificate"
                    and subj_raw
                    and subj_raw in hostnames
                ):
                    reason = "cert_subject_name_match"
                elif (
                    is_tls_bearing
                    and a["asset_type"] == "certificate"
                    and name_l
                    and name_l in hostnames
                ):
                    reason = "cert_name_hostname_match"
                elif a["asset_type"] in {"certificate", "related-crypto-material"} and any(
                    _location_matches_hostname(h, loc)
                    for h in hostnames
                    for loc in a["locations"]
                ):
                    reason = "ssh_asset_hostname_match" if is_ssh else "location_hostname_match"
                elif (
                    is_tls_bearing
                    and svc
                    and svc.get("image_ref")
                    and a["asset_type"] == "certificate"
                    and a["image_or_target"]
                    and not _cert_has_conflicting_subject(a["subject_name"], hostnames)
                    and _image_ref_matches(svc["image_ref"], a["image_or_target"])
                ):
                    reason = "inventory_image_ref"
                elif (
                    is_tls_bearing
                    and svc
                    and svc.get("repo_path")
                    and a["asset_type"] == "certificate"
                    and a["source_path"]
                    and not _cert_has_conflicting_subject(a["subject_name"], hostnames)
                    and _repo_path_matches(svc["repo_path"], a["source_path"])
                ):
                    reason = "inventory_repo_path"
                if reason:
                    ep_matched_assets.add(akey)
                    matched_assets.update(
                        _matched_asset_closure(
                            a["import_id"], a["bom_ref"], ref_graph, ownership_graph, assets_by_key
                        )
                    )
                    entries.append(
                        (
                            run_id,
                            target_scan_id,
                            ep_key,
                            svc_name,
                            a["import_id"],
                            a["bom_ref"],
                            "tier2",
                            "MEDIUM",
                            reason,
                            "matched",
                        )
                    )
                    counts["matched_tier2"] += 1

        if not ep_matched_assets:
            entries.append(
                (
                    run_id,
                    target_scan_id,
                    ep_key,
                    svc_name,
                    None,
                    None,
                    "unmatched",
                    "NONE",
                    "no_matching_cbom_asset",
                    "shadow_wire_crypto",
                )
            )
            counts["shadow_wire_crypto"] += 1

    return matched_assets, entries, counts


def correlate_scan(
    con: duckdb.DuckDBPyConnection,
    scan_id: str,
    *,
    run_id: str | None = None,
    min_dormant_scans: int = 2,
) -> dict[str, int | str]:
    """Correlate wire observations against CBOM assets, superseding prior runs for scan_id."""
    if (
        isinstance(min_dormant_scans, bool)
        or not isinstance(min_dormant_scans, int)
        or min_dormant_scans < 1
    ):
        raise ValueError(
            f"min_dormant_scans must be an integer >= 1, got {min_dormant_scans!r}"
        )
    if not run_id:
        run_id = f"corr-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}-{scan_id}"

    asset_cols = {row[1] for row in con.execute("PRAGMA table_info('cbom_assets')").fetchall()}
    has_ext_cols = {"is_ca", "key_usage_json", "eku_json"}.issubset(asset_cols)
    if has_ext_cols:
        asset_sql = """
        SELECT a.import_id, a.bom_ref, a.name, a.asset_type, a.oid, a.primitive, a.parameter_set,
               a.cert_sha256, a.spki_sha256, a.subject_name, a.issuer_name, a.serial_hex,
               a.protocol_type, a.locations_json, a.raw_component_json,
               i.image_or_target, i.source_path,
               COALESCE(a.is_ca, FALSE), a.key_usage_json, a.eku_json
        FROM cbom_assets a
        JOIN cbom_imports i ON a.import_id = i.import_id
        ORDER BY a.import_id ASC, a.bom_ref ASC
        """
    else:
        asset_sql = """
        SELECT a.import_id, a.bom_ref, a.name, a.asset_type, a.oid, a.primitive, a.parameter_set,
               a.cert_sha256, a.spki_sha256, a.subject_name, a.issuer_name, a.serial_hex,
               a.protocol_type, a.locations_json, a.raw_component_json,
               i.image_or_target, i.source_path,
               FALSE AS is_ca, '[]' AS key_usage_json, '[]' AS eku_json
        FROM cbom_assets a
        JOIN cbom_imports i ON a.import_id = i.import_id
        ORDER BY a.import_id ASC, a.bom_ref ASC
        """
    asset_rows = con.execute(asset_sql).fetchall()

    assets: list[dict] = []
    assets_by_key: dict[tuple[str, str], dict] = {}
    ref_graph: dict[tuple[str, str], set[str]] = {}
    rev_cert_parents: dict[tuple[str, str], set[str]] = {}
    for r in asset_rows:
        out_refs, pubkey_refs, extra_meta, mat_type, fallback_spki, mat_format, alg_family = (
            _parse_component_links_and_meta(r[14] or "")
        )
        param_combined = " ".join(p for p in (r[6], extra_meta) if p) or None
        spki_val = _normalize_sha256_digest(r[8])
        if not spki_val and r[3] == "related-crypto-material":
            spki_val = fallback_spki
        try:
            ku_list = json.loads(r[18] or "[]")
            if not isinstance(ku_list, list):
                ku_list = []
        except (json.JSONDecodeError, TypeError):
            ku_list = []
        try:
            eku_list = json.loads(r[19] or "[]")
            if not isinstance(eku_list, list):
                eku_list = []
        except (json.JSONDecodeError, TypeError):
            eku_list = []
        asset = {
            "import_id": r[0],
            "bom_ref": r[1],
            "name": r[2],
            "asset_type": r[3],
            "oid": r[4],
            "primitive": r[5],
            "parameter_set": param_combined,
            "algorithm_family": alg_family,
            "cert_sha256": _normalize_sha256_digest(r[7]),
            "spki_sha256": spki_val,
            "subject_name": r[9],
            "issuer_name": r[10],
            "serial_hex": canonical_serial(r[11]),
            "protocol_type": r[12],
            "locations": json.loads(r[13] or "[]"),
            "image_or_target": r[15] or "",
            "source_path": r[16] or "",
            "is_ca": bool(r[17]),
            "key_usage": ku_list,
            "eku": eku_list,
            "mat_type": mat_type,
            "mat_format": mat_format,
            "pubkey_refs": pubkey_refs,
        }
        akey = (asset["import_id"], asset["bom_ref"])
        assets.append(asset)
        assets_by_key[akey] = asset
        ref_graph[akey] = out_refs

    _load_optional_bom_dependencies(con, ref_graph)
    ownership_graph = _build_ownership_graph(ref_graph, assets_by_key)
    asset_excl_reason = _build_safe_exclusion_map(assets, assets_by_key, ref_graph)

    for asset in assets:
        if asset["asset_type"] != "certificate":
            continue
        imp_id = asset["import_id"]
        akey = (imp_id, asset["bom_ref"])
        cert_ref = asset["bom_ref"]
        for target_ref in ref_graph.get(akey, ()):
            t_key = (imp_id, target_ref)
            t_asset = assets_by_key.get(t_key)
            if t_asset is None:
                continue
            is_pubkey_target = target_ref in asset["pubkey_refs"] or (
                t_asset["asset_type"] == "related-crypto-material"
                and t_asset["mat_type"] in {"public-key", "publickey"}
            )
            if is_pubkey_target:
                rev_cert_parents.setdefault(t_key, set()).add(cert_ref)

    tls_seeds: set[tuple[str, str]] = set()
    ssh_seeds: set[tuple[str, str]] = set()
    for asset in assets:
        akey = (asset["import_id"], asset["bom_ref"])
        if asset["asset_type"] == "algorithm":
            continue
        if _is_direct_tls_or_x509_asset(asset, akey, rev_cert_parents):
            tls_seeds.add(akey)
        if _is_direct_ssh_asset(asset):
            ssh_seeds.add(akey)

    tls_owned = _propagate_domain_ownership(tls_seeds, ownership_graph, assets_by_key)
    ssh_owned = _propagate_domain_ownership(ssh_seeds, ownership_graph, assets_by_key)

    services = [
        {
            "service_name": r[0],
            "endpoint_pattern": r[1],
            "host_pattern": r[2],
            "image_ref": r[3],
            "repo_path": r[4],
            "priority_order": int(r[5]),
        }
        for r in con.execute(
            "SELECT service_name, endpoint_pattern, host_pattern, image_ref, repo_path, "
            "COALESCE(priority_order, 0) AS priority_order "
            "FROM service_inventory ORDER BY priority_order ASC, service_name ASC"
        ).fetchall()
    ]

    by_cert_sha: dict[str, list[dict]] = {}
    by_spki_sha: dict[str, list[dict]] = {}
    by_issuer_serial: dict[tuple[str, str], list[dict]] = {}
    for a in assets:
        if a["cert_sha256"]:
            by_cert_sha.setdefault(a["cert_sha256"], []).append(a)
        if a["spki_sha256"]:
            by_spki_sha.setdefault(a["spki_sha256"], []).append(a)
        if a["issuer_name"] and a["issuer_name"].strip() and a["serial_hex"]:
            by_issuer_serial.setdefault(
                (a["issuer_name"].strip().lower(), a["serial_hex"]), []
            ).append(a)

    match_ctx = {
        "assets": assets,
        "assets_by_key": assets_by_key,
        "ref_graph": ref_graph,
        "ownership_graph": ownership_graph,
        "rev_cert_parents": rev_cert_parents,
        "tls_owned": tls_owned,
        "ssh_owned": ssh_owned,
        "services": services,
        "by_cert_sha": by_cert_sha,
        "by_spki_sha": by_spki_sha,
        "by_issuer_serial": by_issuer_serial,
    }
    matched_assets, entries, wire_counts = _match_scan_wire_observations(
        con, scan_id, run_id, **match_ctx
    )
    counts = {
        "matched_tier1": wire_counts["matched_tier1"],
        "matched_tier2": wire_counts["matched_tier2"],
        "shadow_wire_crypto": wire_counts["shadow_wire_crypto"],
        "dormant_disk_crypto": 0,
        "unverified_single_scan": 0,
        "excluded_non_server": 0,
    }

    # Evaluate unmatched CBOM certificates/crypto-material: EKU/CA exclusions & multi-scan dormancy.
    unmatched_candidates: list[dict] = []
    for a in assets:
        akey = (a["import_id"], a["bom_ref"])
        if akey in matched_assets:
            continue
        if a["asset_type"] not in {"certificate", "related-crypto-material"}:
            continue
        excl_reason = asset_excl_reason.get(akey)
        if excl_reason is not None:
            entries.append(
                (
                    run_id,
                    scan_id,
                    None,
                    None,
                    a["import_id"],
                    a["bom_ref"],
                    "unmatched",
                    "NONE",
                    excl_reason,
                    "excluded_non_server",
                )
            )
            counts["excluded_non_server"] += 1
            continue
        reachable = _matched_asset_closure(
            a["import_id"], a["bom_ref"], ref_graph, ownership_graph, assets_by_key
        )
        if any(
            _is_quantum_vulnerable_asset(
                assets_by_key[rk]["name"],
                assets_by_key[rk]["asset_type"],
                assets_by_key[rk]["primitive"],
                assets_by_key[rk]["parameter_set"],
                oid=assets_by_key[rk]["oid"],
                algorithm_family=assets_by_key[rk]["algorithm_family"],
                mat_type=assets_by_key[rk]["mat_type"],
            )
            for rk in reachable
        ):
            unmatched_candidates.append(a)

    preceding_scans: list[str] = []
    prev_matched_by_scan: dict[str, set[tuple[str, str]]] = {}
    if unmatched_candidates and min_dormant_scans > 1:
        scan_cols = {row[1] for row in con.execute("PRAGMA table_info('scans')").fetchall()}
        has_redacted_col = "redacted" in scan_cols
        if has_redacted_col:
            scan_meta = con.execute(
                "SELECT scanned_at, ingested_at, COALESCE(redacted, FALSE) "
                "FROM scans WHERE scan_id = ?",
                [scan_id],
            ).fetchone()
        else:
            scan_meta = con.execute(
                "SELECT scanned_at, ingested_at, FALSE FROM scans WHERE scan_id = ?",
                [scan_id],
            ).fetchone()
        if scan_meta is not None:
            target_scanned_at = str(scan_meta[0] or "")
            target_ingested_at = str(scan_meta[1] or "")
            target_redacted = bool(scan_meta[2])
            if has_redacted_col:
                preceding_sql = """
                    WITH target AS (
                        SELECT
                            TRY_CAST(? AS TIMESTAMPTZ) AS scanned_ts,
                            CAST(? AS VARCHAR) AS scanned_raw,
                            TRY_CAST(? AS TIMESTAMPTZ) AS ingested_ts,
                            CAST(? AS VARCHAR) AS ingested_raw,
                            CAST(? AS VARCHAR) AS scan_id,
                            CAST(? AS BOOLEAN) AS redacted
                    )
                    SELECT s.scan_id
                    FROM scans s, target t
                    WHERE s.scan_id != t.scan_id
                      AND COALESCE(s.redacted, FALSE) = t.redacted
                      AND EXISTS (
                          SELECT 1 FROM wire_observations w WHERE w.scan_id = s.scan_id
                      )
                      AND (
                          TRY_CAST(s.scanned_at AS TIMESTAMPTZ) < t.scanned_ts
                          OR (
                              TRY_CAST(s.scanned_at AS TIMESTAMPTZ) IS NULL
                              AND t.scanned_ts IS NOT NULL
                          )
                          OR (
                              TRY_CAST(s.scanned_at AS TIMESTAMPTZ) IS NULL
                              AND t.scanned_ts IS NULL
                              AND s.scanned_at < t.scanned_raw
                          )
                          OR (
                              (
                                  TRY_CAST(s.scanned_at AS TIMESTAMPTZ) = t.scanned_ts
                                  OR (
                                      TRY_CAST(s.scanned_at AS TIMESTAMPTZ) IS NULL
                                      AND t.scanned_ts IS NULL
                                      AND s.scanned_at = t.scanned_raw
                                  )
                              )
                              AND (
                                  TRY_CAST(s.ingested_at AS TIMESTAMPTZ) < t.ingested_ts
                                  OR (
                                      TRY_CAST(s.ingested_at AS TIMESTAMPTZ) IS NULL
                                      AND t.ingested_ts IS NOT NULL
                                  )
                                  OR (
                                      TRY_CAST(s.ingested_at AS TIMESTAMPTZ) IS NULL
                                      AND t.ingested_ts IS NULL
                                      AND s.ingested_at < t.ingested_raw
                                  )
                                  OR (
                                      (
                                          TRY_CAST(s.ingested_at AS TIMESTAMPTZ) = t.ingested_ts
                                          OR (
                                              TRY_CAST(s.ingested_at AS TIMESTAMPTZ) IS NULL
                                              AND t.ingested_ts IS NULL
                                              AND s.ingested_at = t.ingested_raw
                                          )
                                      )
                                      AND s.scan_id < t.scan_id
                                  )
                              )
                          )
                      )
                    ORDER BY TRY_CAST(s.scanned_at AS TIMESTAMPTZ) DESC NULLS LAST,
                             TRY_CAST(s.ingested_at AS TIMESTAMPTZ) DESC NULLS LAST,
                             s.scanned_at DESC,
                             s.ingested_at DESC,
                             s.scan_id DESC
                    LIMIT ?
                    """
            else:
                preceding_sql = """
                    WITH target AS (
                        SELECT
                            TRY_CAST(? AS TIMESTAMPTZ) AS scanned_ts,
                            CAST(? AS VARCHAR) AS scanned_raw,
                            TRY_CAST(? AS TIMESTAMPTZ) AS ingested_ts,
                            CAST(? AS VARCHAR) AS ingested_raw,
                            CAST(? AS VARCHAR) AS scan_id,
                            CAST(? AS BOOLEAN) AS redacted
                    )
                    SELECT s.scan_id
                    FROM scans s, target t
                    WHERE s.scan_id != t.scan_id
                      AND EXISTS (
                          SELECT 1 FROM wire_observations w WHERE w.scan_id = s.scan_id
                      )
                      AND (
                          TRY_CAST(s.scanned_at AS TIMESTAMPTZ) < t.scanned_ts
                          OR (
                              TRY_CAST(s.scanned_at AS TIMESTAMPTZ) IS NULL
                              AND t.scanned_ts IS NOT NULL
                          )
                          OR (
                              TRY_CAST(s.scanned_at AS TIMESTAMPTZ) IS NULL
                              AND t.scanned_ts IS NULL
                              AND s.scanned_at < t.scanned_raw
                          )
                          OR (
                              (
                                  TRY_CAST(s.scanned_at AS TIMESTAMPTZ) = t.scanned_ts
                                  OR (
                                      TRY_CAST(s.scanned_at AS TIMESTAMPTZ) IS NULL
                                      AND t.scanned_ts IS NULL
                                      AND s.scanned_at = t.scanned_raw
                                  )
                              )
                              AND (
                                  TRY_CAST(s.ingested_at AS TIMESTAMPTZ) < t.ingested_ts
                                  OR (
                                      TRY_CAST(s.ingested_at AS TIMESTAMPTZ) IS NULL
                                      AND t.ingested_ts IS NOT NULL
                                  )
                                  OR (
                                      TRY_CAST(s.ingested_at AS TIMESTAMPTZ) IS NULL
                                      AND t.ingested_ts IS NULL
                                      AND s.ingested_at < t.ingested_raw
                                  )
                                  OR (
                                      (
                                          TRY_CAST(s.ingested_at AS TIMESTAMPTZ) = t.ingested_ts
                                          OR (
                                              TRY_CAST(s.ingested_at AS TIMESTAMPTZ) IS NULL
                                              AND t.ingested_ts IS NULL
                                              AND s.ingested_at = t.ingested_raw
                                          )
                                      )
                                      AND s.scan_id < t.scan_id
                                  )
                              )
                          )
                      )
                    ORDER BY TRY_CAST(s.scanned_at AS TIMESTAMPTZ) DESC NULLS LAST,
                             TRY_CAST(s.ingested_at AS TIMESTAMPTZ) DESC NULLS LAST,
                             s.scanned_at DESC,
                             s.ingested_at DESC,
                             s.scan_id DESC
                    LIMIT ?
                    """
            preceding_scans = [
                str(r[0])
                for r in con.execute(
                    preceding_sql,
                    [
                        target_scanned_at,
                        target_scanned_at,
                        target_ingested_at,
                        target_ingested_at,
                        scan_id,
                        target_redacted,
                        min_dormant_scans - 1,
                    ],
                ).fetchall()
            ]
        if len(preceding_scans) >= min_dormant_scans - 1:
            for prev_sid in preceding_scans:
                prev_matched, _, _ = _match_scan_wire_observations(
                    con, prev_sid, run_id, **match_ctx
                )
                prev_matched_by_scan[prev_sid] = prev_matched

    for a in unmatched_candidates:
        akey = (a["import_id"], a["bom_ref"])
        confirmed_dormant = min_dormant_scans == 1 or (
            len(preceding_scans) >= min_dormant_scans - 1
            and all(akey not in prev_matched_by_scan[ps] for ps in preceding_scans)
        )
        if confirmed_dormant:
            status = "dormant_disk_crypto"
            reason = "vulnerable_asset_not_observed_on_wire"
            counts["dormant_disk_crypto"] += 1
        else:
            status = "unverified_single_scan"
            reason = "unverified_single_scan"
            counts["unverified_single_scan"] += 1
        entries.append(
            (
                run_id,
                scan_id,
                None,
                None,
                a["import_id"],
                a["bom_ref"],
                "unmatched",
                "NONE",
                reason,
                status,
            )
        )

    for row in entries:
        if row[8] not in ALLOWED_MATCH_REASONS:
            raise ValueError(f"internal invariant violation: disallowed match_reason {row[8]!r}")

    with transaction(con):
        # Supersede all prior correlation runs for this scan_id so CI gates never see stale rows.
        con.execute("DELETE FROM correlations WHERE scan_id = ?", [scan_id])
        for row in entries:
            con.execute(
                """
                INSERT INTO correlations (
                    run_id, scan_id, endpoint_key, service_name, import_id, cbom_bom_ref,
                    match_tier, match_confidence, match_reason, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                list(row),
            )

    return {"run_id": run_id, **counts}
