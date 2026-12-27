"""Ingest CycloneDX 1.6 and 1.7 CBOM JSON files (including cbomkit-theia output)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path

import duckdb

from pqcmap_cbom.crypto_norm import (
    canonical_serial,
    hash_public_key_spki,
    is_valid_der_oid,
    read_der_tlv,
)
from pqcmap_cbom.db import transaction
from pqcmap_cbom.fs import read_bounded_regular_file

SUPPORTED_SPEC_VERSIONS = {"1.6", "1.7"}
MAX_CBOM_BYTES = 64 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_COMPONENT_DEPTH = 16
_HEX64_RE = re.compile(r"\A([0-9a-fA-F]{64})\Z", re.ASCII)
_PEDIGREE_COMPONENT_KEYS = ("ancestors", "descendants", "variants")
_PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----[ \t]*\r?\n"
    r"([A-Za-z0-9+/= \t\r\n]+?)"
    r"\r?\n[ \t]*-----END CERTIFICATE-----",
    re.ASCII,
)
_CA_CERT_TYPES: frozenset[str] = frozenset(
    {"root", "intermediate", "ca", "root-ca", "intermediate-ca", "root_ca", "intermediate_ca"}
)
_KEY_USAGE_BITS: tuple[str, ...] = (
    "digitalSignature",
    "contentCommitment",
    "keyEncipherment",
    "dataEncipherment",
    "keyAgreement",
    "keyCertSign",
    "cRLSign",
    "encipherOnly",
    "decipherOnly",
)
_KEY_USAGE_ALIASES: dict[str, str] = {
    "digitalsignature": "digitalSignature",
    "contentcommitment": "contentCommitment",
    "nonrepudiation": "contentCommitment",
    "keyencipherment": "keyEncipherment",
    "dataencipherment": "dataEncipherment",
    "keyagreement": "keyAgreement",
    "keycertsign": "keyCertSign",
    "certsign": "keyCertSign",
    "certificatesign": "keyCertSign",
    "crlsign": "cRLSign",
    "encipheronly": "encipherOnly",
    "decipheronly": "decipherOnly",
}
_EKU_OID_MAP: dict[str, str] = {
    "1.3.6.1.5.5.7.3.1": "serverAuth",
    "1.3.6.1.5.5.7.3.2": "clientAuth",
    "1.3.6.1.5.5.7.3.3": "codeSigning",
    "1.3.6.1.5.5.7.3.4": "emailProtection",
    "1.3.6.1.5.5.7.3.5": "ipsecEndSystem",
    "1.3.6.1.5.5.7.3.6": "ipsecTunnel",
    "1.3.6.1.5.5.7.3.7": "ipsecUser",
    "1.3.6.1.5.5.7.3.8": "timeStamping",
    "1.3.6.1.5.5.7.3.9": "ocspSigning",
    "2.5.29.37.0": "anyExtendedKeyUsage",
}
_EKU_ALIASES: dict[str, str] = {
    "serverauth": "serverAuth",
    "tlswebserverauthentication": "serverAuth",
    "idkpserverauth": "serverAuth",
    "clientauth": "clientAuth",
    "tlswebclientauthentication": "clientAuth",
    "idkpclientauth": "clientAuth",
    "codesigning": "codeSigning",
    "idkpcodesigning": "codeSigning",
    "emailprotection": "emailProtection",
    "smime": "emailProtection",
    "idkpemailprotection": "emailProtection",
    "ipsecendsystem": "ipsecEndSystem",
    "ipsectunnel": "ipsecTunnel",
    "ipsecuser": "ipsecUser",
    "timestamping": "timeStamping",
    "idkptimestamping": "timeStamping",
    "ocspsigning": "ocspSigning",
    "idkpocspsigning": "ocspSigning",
    "anyextendedkeyusage": "anyExtendedKeyUsage",
    "any": "anyExtendedKeyUsage",
}
_DOTTED_OID_RE = re.compile(r"\A[0-2](?:\.(?:0|[1-9][0-9]*))+\Z", re.ASCII)
_BASIC_CONSTRAINTS_CA_RE = re.compile(
    r"(?:^|[,;\s{])(?:is_?ca|ca)\s*[:=]\s*(true|false|yes|no|1|0)(?=$|[,;\s}])",
    re.IGNORECASE,
)
_CA_TRUST_STORE_DIR_MARKERS: tuple[str, ...] = (
    "/etc/ssl/certs/",
    "/usr/share/ca-certificates/",
    "/etc/ca-certificates/",
    "/etc/pki/ca-trust/",
    "/etc/pki/tls/certs/ca-bundle",
)
_CA_TRUST_STORE_BASENAME_RE = re.compile(
    r"\A(?:"
    r"ca-certificates(?:\.[a-z0-9._-]+)?"
    r"|(?:[a-z0-9._-]+[-_])?ca[-_]bundle(?:\.[a-z0-9._-]+)?"
    r"|cacerts(?:\.[a-z0-9._-]+)?"
    r"|(?:[a-z0-9._-]+[-_])?truststore(?:\.[a-z0-9._-]+)?"
    r"|(?:[a-z0-9._-]+[-_])?root[-_]ca(?:\.[a-z0-9._-]+)?"
    r"|[a-z0-9._-]+[-_]root\.(?:pem|crt|cer|der)"
    r")\Z",
    re.ASCII,
)
_SELF_ISSUED_CA_DN_RE = re.compile(
    r"\b(?:root\s+ca|issuing\s+ca|intermediate\s+ca|certification\s+authority|certificate\s+authority)\b",
    re.IGNORECASE,
)


def _decode_der_oid(oid_bytes: bytes) -> str | None:
    """Decode validated X.690 DER OBJECT IDENTIFIER content octets to dotted decimal form."""
    if not is_valid_der_oid(oid_bytes):
        return None
    arcs: list[int] = []
    acc = 0
    for b in oid_bytes:
        acc = (acc << 7) | (b & 0x7F)
        if (b & 0x80) == 0:
            arcs.append(acc)
            acc = 0
    if not arcs:
        return None
    first = arcs[0]
    if first < 40:
        out = [0, first]
    elif first < 80:
        out = [1, first - 40]
    else:
        out = [2, first - 80]
    out.extend(arcs[1:])
    return ".".join(str(x) for x in out)


def _decode_pem_or_der_cert(raw_val: str) -> bytes | None:
    """Decode an X.509 PEM certificate block or raw base64 DER certificate bytes."""
    s = raw_val.strip()
    if not s:
        return None
    if "-----BEGIN" in s:
        m = _PEM_CERT_RE.search(s)
        if not m:
            return None
        clean = re.sub(r"[ \t\r\n]+", "", m.group(1))
    else:
        if "-----" in s:
            return None
        clean = re.sub(r"[ \t\r\n]+", "", s)
    if not clean or len(clean) % 4 == 1:
        return None
    padded = clean if (len(clean) % 4 == 0) else (clean + "=" * ((4 - len(clean) % 4) % 4))
    if padded.endswith("==="):
        return None
    try:
        der = base64.b64decode(padded, validate=True)
    except (ValueError, binascii.Error):
        return None
    if len(der) < 16 or der[0] != 0x30:
        return None
    return der


def _parse_x509_der_extensions(der: bytes) -> tuple[bool | None, set[str], set[str]]:
    """Extract (explicit_is_ca, key_usages, ekus) from X.509 v3 TBSCertificate DER extensions."""
    explicit_ca: bool | None = None
    key_usages: set[str] = set()
    ekus: set[str] = set()

    outer = read_der_tlv(der, 0, len(der))
    if outer is None:
        return None, key_usages, ekus
    b0, is_const, tag_num, cert_start, cert_end = outer
    if b0 != 0x30 or not is_const or tag_num != 0x10 or cert_end != len(der):
        return None, key_usages, ekus

    tbs = read_der_tlv(der, cert_start, cert_end)
    if tbs is None or tbs[0] != 0x30 or not tbs[1]:
        return None, key_usages, ekus
    _, _, _, pos, tbs_end = tbs

    # Optional [0] EXPLICIT version
    first = read_der_tlv(der, pos, tbs_end)
    if first is None:
        return None, key_usages, ekus
    if first[0] == 0xA0 and first[1]:
        pos = first[4]

    # Mandatory TBSCertificate fields: serial, sigAlg, issuer, validity, subject, spki (6 fields)
    for _ in range(6):
        fld = read_der_tlv(der, pos, tbs_end)
        if fld is None:
            return None, key_usages, ekus
        pos = fld[4]

    # Walk optional [1] issuerUniqueID, [2] subjectUniqueID, [3] EXPLICIT extensions
    exts_slice: tuple[int, int] | None = None
    while pos < tbs_end:
        opt = read_der_tlv(der, pos, tbs_end)
        if opt is None:
            return None, key_usages, ekus
        ob0, o_const, _otag, o_start, o_end = opt
        if ob0 == 0xA3 and o_const:
            exts_slice = (o_start, o_end)
            break
        pos = o_end

    if exts_slice is None:
        return None, key_usages, ekus

    ext_seq = read_der_tlv(der, exts_slice[0], exts_slice[1])
    if ext_seq is None or ext_seq[0] != 0x30 or not ext_seq[1]:
        return None, key_usages, ekus

    epos, e_end = ext_seq[3], ext_seq[4]
    while epos < e_end:
        ext_item = read_der_tlv(der, epos, e_end)
        if ext_item is None or ext_item[0] != 0x30 or not ext_item[1]:
            break
        epos = ext_item[4]
        cpos, c_end = ext_item[3], ext_item[4]

        oid_tlv = read_der_tlv(der, cpos, c_end)
        if oid_tlv is None or oid_tlv[0] != 0x06 or oid_tlv[1]:
            continue
        oid_str = _decode_der_oid(der[oid_tlv[3] : oid_tlv[4]])
        if not oid_str:
            continue
        cpos = oid_tlv[4]

        nxt = read_der_tlv(der, cpos, c_end)
        if nxt is None:
            continue
        if nxt[0] == 0x01 and not nxt[1]:
            cpos = nxt[4]
            nxt = read_der_tlv(der, cpos, c_end)
            if nxt is None:
                continue
        if nxt[0] != 0x04 or nxt[1]:
            continue
        ext_val = der[nxt[3] : nxt[4]]

        if oid_str == "2.5.29.19":
            bc_seq = read_der_tlv(ext_val, 0, len(ext_val))
            if bc_seq is not None and bc_seq[0] == 0x30 and bc_seq[1]:
                bc_ca = False
                if bc_seq[3] < bc_seq[4]:
                    ca_tlv = read_der_tlv(ext_val, bc_seq[3], bc_seq[4])
                    if (
                        ca_tlv is not None
                        and ca_tlv[0] == 0x01
                        and not ca_tlv[1]
                        and ca_tlv[4] - ca_tlv[3] == 1
                        and ext_val[ca_tlv[3]] != 0x00
                    ):
                        bc_ca = True
                if bc_ca:
                    explicit_ca = True
                elif explicit_ca is None:
                    explicit_ca = False
        elif oid_str == "2.5.29.15":
            ku_tlv = read_der_tlv(ext_val, 0, len(ext_val))
            if ku_tlv is not None and ku_tlv[0] == 0x03 and not ku_tlv[1]:
                bs_start, bs_end = ku_tlv[3], ku_tlv[4]
                if bs_end - bs_start >= 1:
                    unused = ext_val[bs_start]
                    if 0 <= unused <= 7:
                        total_bits = max(0, (bs_end - bs_start - 1) * 8 - unused)
                        for bit_idx in range(min(total_bits, len(_KEY_USAGE_BITS))):
                            byte_val = ext_val[bs_start + 1 + (bit_idx // 8)]
                            if byte_val & (0x80 >> (bit_idx % 8)):
                                key_usages.add(_KEY_USAGE_BITS[bit_idx])
        elif oid_str == "2.5.29.37":
            eku_seq = read_der_tlv(ext_val, 0, len(ext_val))
            if eku_seq is not None and eku_seq[0] == 0x30 and eku_seq[1]:
                upos, u_end = eku_seq[3], eku_seq[4]
                while upos < u_end:
                    u_tlv = read_der_tlv(ext_val, upos, u_end)
                    if u_tlv is None:
                        break
                    upos = u_tlv[4]
                    if u_tlv[0] == 0x06 and not u_tlv[1]:
                        u_oid = _decode_der_oid(ext_val[u_tlv[3] : u_tlv[4]])
                        if u_oid:
                            ekus.add(_EKU_OID_MAP.get(u_oid, u_oid))

    return explicit_ca, key_usages, ekus


def _parse_bool_flag(val: object) -> bool | None:
    if isinstance(val, bool):
        return val
    if isinstance(val, int) and val in (0, 1):
        return bool(val)
    if isinstance(val, str):
        low = val.strip().lower()
        if low in {"true", "yes", "1"}:
            return True
        if low in {"false", "no", "0"}:
            return False
    return None


def _parse_basic_constraints_ca(val: object) -> bool | None:
    direct = _parse_bool_flag(val)
    if direct is not None:
        return direct
    if isinstance(val, dict):
        for k, v in val.items():
            if str(k).strip().lower() in {"ca", "is_ca", "isca"}:
                b = _parse_bool_flag(v)
                if b is not None:
                    return b
        return None
    if isinstance(val, str):
        s = val.strip()
        if s.startswith("{"):
            try:
                parsed = json.loads(s)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, dict):
                return _parse_basic_constraints_ca(parsed)
        m = _BASIC_CONSTRAINTS_CA_RE.search(s)
        if m:
            return m.group(1).lower() in {"true", "yes", "1"}
    return None


def _normalize_dn(dn: object) -> str:
    if not isinstance(dn, str):
        return ""
    collapsed = re.sub(r"\s+", " ", dn.strip()).lower()
    return re.sub(r"\s*([,=])\s*", r"\1", collapsed)


def _is_ca_trust_store_location(loc: str) -> bool:
    if not isinstance(loc, str):
        return False
    norm = loc.strip().replace("\\", "/").lower()
    if not norm:
        return False
    rel = norm.lstrip("/")
    while rel.startswith("./"):
        rel = rel[2:]
    if not rel:
        return False
    padded = f"/{rel}"
    if any(marker in padded for marker in _CA_TRUST_STORE_DIR_MARKERS):
        return True
    basename = rel.rsplit("/", 1)[-1]
    return bool(basename and _CA_TRUST_STORE_BASENAME_RE.match(basename))


def _parse_str_tokens(val: object) -> list[str]:
    if isinstance(val, list):
        return [str(x).strip() for x in val if isinstance(x, str) and x.strip()]
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return []
        if s.startswith("["):
            try:
                parsed = json.loads(s)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, list):
                return [str(x).strip() for x in parsed if isinstance(x, str) and x.strip()]
        return [tok.strip() for tok in re.split(r"[,;]+", s) if tok.strip()]
    return []


def _norm_key_usage_token(raw: str) -> str:
    compact = re.sub(r"[^a-z0-9]+", "", raw.lower())
    return _KEY_USAGE_ALIASES.get(compact, raw.strip())


def _norm_eku_token(raw: str) -> str:
    s = raw.strip()
    s_oid = re.sub(r"^(?:urn:oid:|oid:)", "", s, flags=re.IGNORECASE).strip()
    if _DOTTED_OID_RE.match(s_oid):
        return _EKU_OID_MAP.get(s_oid, s_oid)
    compact = re.sub(r"[^a-z0-9]+", "", s.lower())
    return _EKU_ALIASES.get(compact, s)


def _extract_cert_extensions_metadata(
    comp: dict,
    cert: dict,
    mat: dict,
    linked_cert_values: list[str],
    *,
    locations: list[str] | None = None,
    subject_name: str | None = None,
    issuer_name: str | None = None,
) -> tuple[bool, list[str], list[str]]:
    """Extract (is_ca, sorted key_usage list, sorted eku list) from CBOM extensions/props/DER."""
    is_ca = False
    explicit_ca: bool | None = None
    key_usages: set[str] = set()
    ekus: set[str] = set()

    def apply_ext_pair(ext_name: str, ext_val: object) -> None:
        nonlocal is_ca, explicit_ca
        norm_name = re.sub(r"[^a-z0-9]+", "", ext_name.lower())
        if norm_name in {"basicconstraints", "252919", "isca", "ca", "basicconstraintsca"}:
            bc = _parse_basic_constraints_ca(ext_val)
            if bc is True:
                is_ca = True
                explicit_ca = True
            elif bc is False and explicit_ca is None:
                explicit_ca = False
        elif norm_name in {"keyusage", "252915"}:
            for tok in _parse_str_tokens(ext_val):
                key_usages.add(_norm_key_usage_token(tok))
        elif norm_name in {"extkeyusage", "extendedkeyusage", "eku", "252937"}:
            for tok in _parse_str_tokens(ext_val):
                ekus.add(_norm_eku_token(tok))

    cert_type = cert.get("certificateType")
    if isinstance(cert_type, str) and cert_type.strip().lower() in _CA_CERT_TYPES:
        is_ca = True
        explicit_ca = True

    for ext_field in ("certificateExtensions", "extensions"):
        raw_exts = cert.get(ext_field)
        if isinstance(raw_exts, list):
            for entry in raw_exts:
                if not isinstance(entry, dict):
                    continue
                if "commonExtensionName" in entry:
                    apply_ext_pair(
                        str(entry.get("commonExtensionName") or ""),
                        entry.get("commonExtensionValue"),
                    )
                elif "customExtensionName" in entry:
                    apply_ext_pair(
                        str(entry.get("customExtensionName") or ""),
                        entry.get("customExtensionValue"),
                    )
                elif "name" in entry or "oid" in entry:
                    apply_ext_pair(
                        str(entry.get("name") or entry.get("oid") or ""),
                        entry.get("value"),
                    )
        elif isinstance(raw_exts, dict):
            for k, v in raw_exts.items():
                apply_ext_pair(str(k), v)

    for prop in comp.get("properties") or []:
        if not isinstance(prop, dict):
            continue
        raw_pname = prop.get("name")
        if not isinstance(raw_pname, str) or not raw_pname.strip():
            continue
        pname = raw_pname.strip().lower()
        for prefix in ("cbomkit:", "pqcmap:", "certificate:", "cert:", "x509:"):
            if pname.startswith(prefix):
                pname = pname[len(prefix) :]
        pval = prop.get("value")
        if pname in {
            "is_ca",
            "isca",
            "ca",
            "basic_constraints:ca",
            "basicconstraints:ca",
            "basic_constraints",
            "basicconstraints",
        }:
            bc = _parse_basic_constraints_ca(pval)
            if bc is True:
                is_ca = True
                explicit_ca = True
            elif bc is False and explicit_ca is None:
                explicit_ca = False
        elif pname in {"certificate_type", "certificatetype"}:
            if isinstance(pval, str) and pval.strip().lower() in _CA_CERT_TYPES:
                is_ca = True
                explicit_ca = True
        elif pname in {"key_usage", "keyusage"}:
            for tok in _parse_str_tokens(pval):
                key_usages.add(_norm_key_usage_token(tok))
        elif pname in {
            "eku",
            "ext_key_usage",
            "extkeyusage",
            "extended_key_usage",
            "extendedkeyusage",
        }:
            for tok in _parse_str_tokens(pval):
                ekus.add(_norm_eku_token(tok))

    cand_values: list[str] = []
    for raw_v in (cert.get("value"), mat.get("value"), *linked_cert_values):
        if isinstance(raw_v, str) and raw_v.strip():
            cand_values.append(raw_v)
    for raw_v in cand_values:
        der = _decode_pem_or_der_cert(raw_v)
        if der is None:
            continue
        der_ca, der_ku, der_eku = _parse_x509_der_extensions(der)
        if der_ca is True:
            is_ca = True
            explicit_ca = True
        elif der_ca is False and explicit_ca is None:
            explicit_ca = False
        key_usages.update(der_ku)
        ekus.update(der_eku)

    # Self-issued trust-store / CA-authority detection for scanners (e.g., cbomkit-theia CDX 1.6)
    # that emit subjectName/issuerName + file locations without BasicConstraints or raw DER.
    # Never overrides explicit CA:FALSE and never flags self-signed leaf server certs.
    if not is_ca and explicit_ca is not False:
        subj = subject_name if subject_name is not None else cert.get("subjectName")
        iss = issuer_name if issuer_name is not None else cert.get("issuerName")
        subj_norm = _normalize_dn(subj)
        iss_norm = _normalize_dn(iss)
        if subj_norm and subj_norm == iss_norm:
            locs = locations if locations is not None else _extract_locations(comp)
            if any(_is_ca_trust_store_location(loc) for loc in locs) or (
                isinstance(subj, str) and bool(_SELF_ISSUED_CA_DN_RE.search(subj))
            ):
                is_ca = True

    return is_ca, sorted(key_usages), sorted(ekus)


def _strict_opt_str(val: object, field: str) -> str | None:
    if val is None:
        return None
    if not isinstance(val, str):
        raise ValueError(f"CBOM field {field!r} must be a string, got {type(val).__name__}")
    return val


def _strict_opt_dict(val: object, field: str) -> dict:
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise ValueError(f"CBOM field {field!r} must be an object, got {type(val).__name__}")
    return val


def _normalize_sha256(value: str | None) -> str | None:
    if not value or not isinstance(value, str):
        return None
    s = value.strip()
    if s.lower().startswith("sha256:"):
        s = s[7:].strip()
    elif s.lower().startswith("sha-256:"):
        s = s[8:].strip()
    if ":" in s:
        s = s.replace(":", "")
    m = _HEX64_RE.match(s)
    if not m:
        return None
    return f"sha256:{m.group(1).lower()}"


def _first_sha256_hash(obj: object) -> str | None:
    entries = [obj] if isinstance(obj, dict) else (obj if isinstance(obj, list) else [])
    for entry in entries:
        if isinstance(entry, dict) and str(entry.get("alg", "")).upper() == "SHA-256":
            norm = _normalize_sha256(entry.get("content"))
            if norm:
                return norm
    return None


def _extract_hashes(comp: dict, cert: dict, mat: dict) -> tuple[str | None, str | None]:
    cert_sha: str | None = None
    spki_sha: str | None = None

    cp = comp.get("cryptoProperties")
    asset_type = cp.get("assetType") if isinstance(cp, dict) else None
    raw_mat_type = mat.get("type")
    is_pubkey_mat = (
        asset_type == "related-crypto-material"
        and isinstance(raw_mat_type, str)
        and raw_mat_type.strip().lower() in {"public-key", "publickey"}
    )

    if not is_pubkey_mat:
        cert_sha = _first_sha256_hash(comp.get("hashes"))
        # Official CycloneDX 1.7 certificate/material fingerprint objects.
        for block in (cert, mat):
            if cert_sha is None:
                cert_sha = _first_sha256_hash(block.get("fingerprint"))

    for prop in comp.get("properties") or []:
        if not isinstance(prop, dict):
            continue
        pname = str(prop.get("name", "")).lower()
        pval = prop.get("value")
        if not isinstance(pval, str):
            continue
        if "spki" in pname and "sha256" in pname:
            norm = _normalize_sha256(pval)
            if norm:
                spki_sha = norm
        elif is_pubkey_mat and pname == "fingerprint:sha256":
            norm = _normalize_sha256(pval)
            if norm and spki_sha is None:
                spki_sha = norm
        elif pname in {
            "cert:sha256",
            "certificate:sha256",
            "pqcmap:cert_sha256",
            "fingerprint:sha256",
        }:
            norm = _normalize_sha256(pval)
            if norm and cert_sha is None:
                cert_sha = norm

    if is_pubkey_mat:
        if spki_sha is None:
            spki_sha = hash_public_key_spki(mat)
        if spki_sha is None:
            spki_sha = _first_sha256_hash(mat.get("fingerprint"))
        if spki_sha is None:
            spki_sha = _first_sha256_hash(comp.get("hashes"))
    return cert_sha, spki_sha


def _extract_locations(comp: dict) -> list[str]:
    locs: list[str] = []
    evidence = comp.get("evidence")
    if isinstance(evidence, dict):
        for occ in evidence.get("occurrences") or []:
            if isinstance(occ, dict) and isinstance(occ.get("location"), str) and occ["location"]:
                locs.append(occ["location"])
    for prop in comp.get("properties") or []:
        if (
            isinstance(prop, dict)
            and str(prop.get("name", "")).lower() in {"path", "location", "file"}
            and isinstance(prop.get("value"), str)
            and prop["value"]
        ):
            locs.append(prop["value"])
    return sorted(set(locs))


def _extract_source_tool(doc: dict) -> str:
    meta = doc.get("metadata")
    if not isinstance(meta, dict):
        return "unknown"
    tools = meta.get("tools")
    if isinstance(tools, dict):
        comps = tools.get("components") or []
        if comps and isinstance(comps[0], dict):
            return str(comps[0].get("name") or "unknown")
    if isinstance(tools, list) and tools and isinstance(tools[0], dict):
        return str(tools[0].get("name") or "unknown")
    return "unknown"


def _extract_image_or_target(doc: dict) -> str | None:
    meta = doc.get("metadata")
    if not isinstance(meta, dict):
        return None
    comp = meta.get("component")
    if isinstance(comp, dict):
        return str(comp.get("purl") or comp.get("name") or "") or None
    return None


def _check_json_depth(obj: object, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Iteratively verify overall JSON container nesting depth does not exceed max_depth."""
    if not isinstance(obj, (dict, list)):
        return
    stack: list[tuple[object, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"CBOM JSON nesting depth exceeds maximum of {max_depth}")
        if isinstance(cur, dict):
            for val in cur.values():
                if isinstance(val, (dict, list)):
                    if depth + 1 > max_depth:
                        raise ValueError(f"CBOM JSON nesting depth exceeds maximum of {max_depth}")
                    stack.append((val, depth + 1))
        elif isinstance(cur, list):
            for item in cur:
                if isinstance(item, (dict, list)):
                    if depth + 1 > max_depth:
                        raise ValueError(f"CBOM JSON nesting depth exceeds maximum of {max_depth}")
                    stack.append((item, depth + 1))


def _iter_components(items: list) -> list[dict]:
    """Iteratively flatten nested components and pedigree subtrees, failing closed past depth 16."""
    out: list[dict] = []
    stack: list[tuple[object, int]] = [(item, 0) for item in reversed(items)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_COMPONENT_DEPTH:
            raise ValueError(
                f"CBOM component nesting depth exceeds maximum of {MAX_COMPONENT_DEPTH}"
            )
        if not isinstance(item, dict):
            raise ValueError(f"CBOM component entry must be an object, got {type(item).__name__}")
        out.append(item)

        child_lists: list[list] = []
        sub = item.get("components")
        if sub is not None:
            if not isinstance(sub, list):
                raise ValueError(
                    f"CBOM nested 'components' must be a list, got {type(sub).__name__}"
                )
            if sub:
                child_lists.append(sub)

        ped = item.get("pedigree")
        if ped is not None:
            if not isinstance(ped, dict):
                raise ValueError(f"CBOM 'pedigree' must be an object, got {type(ped).__name__}")
            for ped_key in _PEDIGREE_COMPONENT_KEYS:
                ped_sub = ped.get(ped_key)
                if ped_sub is not None:
                    if not isinstance(ped_sub, list):
                        raise ValueError(
                            f"CBOM pedigree.{ped_key!r} must be a list, "
                            f"got {type(ped_sub).__name__}"
                        )
                    if ped_sub:
                        child_lists.append(ped_sub)

        if child_lists:
            if depth + 1 > MAX_COMPONENT_DEPTH:
                raise ValueError(
                    f"CBOM component nesting depth exceeds maximum of {MAX_COMPONENT_DEPTH}"
                )
            for clist in reversed(child_lists):
                for child in reversed(clist):
                    stack.append((child, depth + 1))
    return out


def _strip_nested_crypto_assets(comp: dict) -> dict:
    """Return a copy of comp with nested cryptographic-asset children stripped iteratively."""

    def _base_copy(src_node: dict) -> dict:
        return {k: v for k, v in src_node.items() if k not in {"components", "pedigree"}}

    def _has_nested_components(src_node: dict) -> bool:
        if isinstance(src_node.get("components"), list) and src_node["components"]:
            return True
        ped_obj = src_node.get("pedigree")
        if isinstance(ped_obj, dict):
            return any(
                isinstance(ped_obj.get(pk), list) and ped_obj[pk] for pk in _PEDIGREE_COMPONENT_KEYS
            )
        return False

    root: dict = _base_copy(comp)
    stack: list[tuple[dict, dict, int]] = [(comp, root, 0)]
    while stack:
        src, dst, depth = stack.pop()
        if depth > MAX_COMPONENT_DEPTH:
            raise ValueError(
                f"CBOM component nesting depth exceeds maximum of {MAX_COMPONENT_DEPTH}"
            )
        sub = src.get("components")
        if isinstance(sub, list):
            if sub and depth + 1 > MAX_COMPONENT_DEPTH:
                raise ValueError(
                    f"CBOM component nesting depth exceeds maximum of {MAX_COMPONENT_DEPTH}"
                )
            kept: list[dict] = []
            for child in sub:
                if not isinstance(child, dict):
                    continue
                if child.get("type") == "cryptographic-asset":
                    continue
                child_copy = _base_copy(child)
                kept.append(child_copy)
                if _has_nested_components(child):
                    stack.append((child, child_copy, depth + 1))
                elif isinstance(child.get("pedigree"), dict):
                    child_copy["pedigree"] = dict(child["pedigree"])
            if kept:
                dst["components"] = kept

        ped = src.get("pedigree")
        if isinstance(ped, dict):
            ped_copy: dict = {
                pk: pv for pk, pv in ped.items() if pk not in _PEDIGREE_COMPONENT_KEYS
            }
            for ped_key in _PEDIGREE_COMPONENT_KEYS:
                ped_list = ped.get(ped_key)
                if not isinstance(ped_list, list):
                    continue
                if ped_list and depth + 1 > MAX_COMPONENT_DEPTH:
                    raise ValueError(
                        f"CBOM component nesting depth exceeds maximum of {MAX_COMPONENT_DEPTH}"
                    )
                kept_ped: list[dict] = []
                for child in ped_list:
                    if not isinstance(child, dict):
                        continue
                    if child.get("type") == "cryptographic-asset":
                        continue
                    child_copy = _base_copy(child)
                    kept_ped.append(child_copy)
                    if _has_nested_components(child):
                        stack.append((child, child_copy, depth + 1))
                    elif isinstance(child.get("pedigree"), dict):
                        child_copy["pedigree"] = dict(child["pedigree"])
                if kept_ped:
                    ped_copy[ped_key] = kept_ped
            if ped_copy:
                dst["pedigree"] = ped_copy
    return root


def _check_service_depth(items: list) -> None:
    """Iteratively enforce MAX_COMPONENT_DEPTH across recursive CycloneDX service subtrees."""
    stack: list[tuple[object, int]] = [(item, 0) for item in reversed(items)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_COMPONENT_DEPTH:
            raise ValueError(
                f"CBOM service nesting depth exceeds maximum of {MAX_COMPONENT_DEPTH}"
            )
        if not isinstance(item, dict):
            raise ValueError(f"CBOM service entry must be an object, got {type(item).__name__}")
        sub = item.get("services")
        if sub is not None:
            if not isinstance(sub, list):
                raise ValueError(
                    f"CBOM nested 'services' must be a list, got {type(sub).__name__}"
                )
            if sub:
                if depth + 1 > MAX_COMPONENT_DEPTH:
                    raise ValueError(
                        f"CBOM service nesting depth exceeds maximum of {MAX_COMPONENT_DEPTH}"
                    )
                for child in reversed(sub):
                    stack.append((child, depth + 1))


def _validate_dependencies(raw_deps: object) -> list[dict[str, object]]:
    """Validate CycloneDX top-level 'dependencies' entries (ref + optional dependsOn/provides)."""
    if raw_deps is None:
        return []
    if not isinstance(raw_deps, list):
        raise ValueError(f"CBOM 'dependencies' must be a list, got {type(raw_deps).__name__}")
    out: list[dict[str, object]] = []
    for idx, entry in enumerate(raw_deps):
        if not isinstance(entry, dict):
            raise ValueError(
                f"CBOM dependencies[{idx}] must be an object, got {type(entry).__name__}"
            )
        ref = entry.get("ref")
        if not isinstance(ref, str) or not ref:
            raise ValueError(f"CBOM dependencies[{idx}].ref must be a non-empty string")
        norm: dict[str, object] = {"ref": ref}
        if "dependsOn" in entry and entry["dependsOn"] is not None:
            deps_on = entry["dependsOn"]
            if not isinstance(deps_on, list):
                raise ValueError(
                    f"CBOM dependencies[{idx}].dependsOn must be a list, "
                    f"got {type(deps_on).__name__}"
                )
            for d_idx, dep_ref in enumerate(deps_on):
                if not isinstance(dep_ref, str) or not dep_ref:
                    raise ValueError(
                        f"CBOM dependencies[{idx}].dependsOn[{d_idx}] must be a non-empty string"
                    )
            norm["dependsOn"] = list(deps_on)
        if "provides" in entry and entry["provides"] is not None:
            provides = entry["provides"]
            if not isinstance(provides, list):
                raise ValueError(
                    f"CBOM dependencies[{idx}].provides must be a list, "
                    f"got {type(provides).__name__}"
                )
            for p_idx, prov_ref in enumerate(provides):
                if not isinstance(prov_ref, str) or not prov_ref:
                    raise ValueError(
                        f"CBOM dependencies[{idx}].provides[{p_idx}] must be a non-empty string"
                    )
            norm["provides"] = list(provides)
        out.append(norm)
    return out


def _validate_extra_component_trees(doc: dict) -> None:
    """Enforce MAX_COMPONENT_DEPTH across all secondary CycloneDX component & service subtrees."""
    top_services = doc.get("services")
    if top_services is not None:
        if not isinstance(top_services, list):
            raise ValueError(
                f"CBOM 'services' must be a list, got {type(top_services).__name__}"
            )
        _check_service_depth(top_services)

    meta = doc.get("metadata")
    if isinstance(meta, dict):
        meta_comp = meta.get("component")
        if isinstance(meta_comp, dict):
            _iter_components([meta_comp])
        meta_tools = meta.get("tools")
        if isinstance(meta_tools, dict):
            tool_comps = meta_tools.get("components")
            if tool_comps is not None:
                if not isinstance(tool_comps, list):
                    raise ValueError(
                        "CBOM 'metadata.tools.components' must be a list, "
                        f"got {type(tool_comps).__name__}"
                    )
                _iter_components(tool_comps)
            tool_svcs = meta_tools.get("services")
            if tool_svcs is not None:
                if not isinstance(tool_svcs, list):
                    raise ValueError(
                        "CBOM 'metadata.tools.services' must be a list, "
                        f"got {type(tool_svcs).__name__}"
                    )
                _check_service_depth(tool_svcs)

    decls = doc.get("declarations")
    if isinstance(decls, dict):
        targets = decls.get("targets")
        if isinstance(targets, dict):
            if isinstance(targets.get("components"), list):
                _iter_components(targets["components"])
            decl_svcs = targets.get("services")
            if decl_svcs is not None:
                if not isinstance(decl_svcs, list):
                    raise ValueError(
                        "CBOM 'declarations.targets.services' must be a list, "
                        f"got {type(decl_svcs).__name__}"
                    )
                _check_service_depth(decl_svcs)

    annots = doc.get("annotations")
    if isinstance(annots, list):
        for ann in annots:
            if isinstance(ann, dict):
                annotator = ann.get("annotator")
                if isinstance(annotator, dict):
                    if isinstance(annotator.get("component"), dict):
                        _iter_components([annotator["component"]])
                    ann_svc = annotator.get("service")
                    if ann_svc is not None:
                        if not isinstance(ann_svc, dict):
                            raise ValueError(
                                "CBOM 'annotations[*].annotator.service' must be an object, "
                                f"got {type(ann_svc).__name__}"
                            )
                        _check_service_depth([ann_svc])

    vulns = doc.get("vulnerabilities")
    if isinstance(vulns, list):
        for vuln in vulns:
            if isinstance(vuln, dict):
                vtools = vuln.get("tools")
                if isinstance(vtools, dict):
                    if isinstance(vtools.get("components"), list):
                        _iter_components(vtools["components"])
                    v_svcs = vtools.get("services")
                    if v_svcs is not None:
                        if not isinstance(v_svcs, list):
                            raise ValueError(
                                "CBOM 'vulnerabilities[*].tools.services' must be a list, "
                                f"got {type(v_svcs).__name__}"
                            )
                        _check_service_depth(v_svcs)

    formulation = doc.get("formulation")
    if isinstance(formulation, list):
        for formula in formulation:
            if isinstance(formula, dict):
                if isinstance(formula.get("components"), list):
                    _iter_components(formula["components"])
                f_svcs = formula.get("services")
                if f_svcs is not None:
                    if not isinstance(f_svcs, list):
                        raise ValueError(
                            "CBOM 'formulation[*].services' must be a list, "
                            f"got {type(f_svcs).__name__}"
                        )
                    _check_service_depth(f_svcs)


def ingest_cbom_file(
    con: duckdb.DuckDBPyConnection,
    path: str | Path,
    *,
    import_id: str | None = None,
    replace: bool = False,
) -> tuple[str, int]:
    """Parse, schema-validate, and persist cryptographic-asset components from a CycloneDX CBOM."""
    from pqcmap_cbom.export_cbom import validate_cyclonedx

    p = Path(path)
    raw = read_bounded_regular_file(p, MAX_CBOM_BYTES, "CBOM")

    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"invalid CBOM JSON in {p}: {exc}") from exc

    if not isinstance(doc, dict):
        raise ValueError("CBOM JSON root must be an object")
    _check_json_depth(doc, MAX_JSON_DEPTH)
    if doc.get("bomFormat") != "CycloneDX":
        raise ValueError(f"unsupported bomFormat {doc.get('bomFormat')!r} (expected 'CycloneDX')")
    spec_ver = doc.get("specVersion")
    if not isinstance(spec_ver, str) or spec_ver not in SUPPORTED_SPEC_VERSIONS:
        raise ValueError(
            f"unsupported CycloneDX specVersion {spec_ver!r} "
            f"(allowed: {sorted(SUPPORTED_SPEC_VERSIONS)})"
        )

    raw_components = doc.get("components")
    if raw_components is None:
        raw_components = []
    elif not isinstance(raw_components, list):
        raise ValueError("CBOM 'components' must be a list")

    # Enforce strict component & service depth bounds before schema validation.
    flat_components = _iter_components(raw_components)
    _validate_extra_component_trees(doc)
    dependencies = _validate_dependencies(doc.get("dependencies"))
    dependencies_json = json.dumps(dependencies, sort_keys=True)

    try:
        validate_cyclonedx(doc, spec_ver)
    except RecursionError as exc:
        raise ValueError(f"CBOM nesting depth exceeded during schema validation: {exc}") from exc

    if not import_id:
        digest = hashlib.sha256(raw).hexdigest()[:12]
        import_id = f"cbom-{digest}"

    source_tool = _extract_source_tool(doc)
    image_or_target = _extract_image_or_target(doc)
    now_iso = datetime.now(UTC).isoformat()

    # Pre-index related-crypto-material PEM/DER values and BOM dependency edges so certificates
    # referencing embedded certificate material can extract X.509 BasicConstraints/KeyUsage/EKU.
    mat_values_by_ref: dict[str, str] = {}
    for comp in flat_components:
        if comp.get("type") != "cryptographic-asset":
            continue
        raw_ref = comp.get("bom-ref")
        if not isinstance(raw_ref, str) or not raw_ref:
            continue
        cp_obj = comp.get("cryptoProperties")
        if not isinstance(cp_obj, dict):
            continue
        mat_obj = cp_obj.get("relatedCryptoMaterialProperties")
        if isinstance(mat_obj, dict) and isinstance(mat_obj.get("value"), str):
            val_s = mat_obj["value"].strip()
            if val_s and (
                "BEGIN CERTIFICATE" in val_s
                or str(mat_obj.get("type") or "").strip().lower() in {"certificate", "other", ""}
            ):
                mat_values_by_ref[raw_ref] = val_s

    dep_targets_by_ref: dict[str, set[str]] = {}
    for dep_entry in dependencies:
        src_ref = dep_entry.get("ref")
        deps_on = dep_entry.get("dependsOn")
        if isinstance(src_ref, str) and isinstance(deps_on, list):
            for dst_ref in deps_on:
                if isinstance(dst_ref, str) and dst_ref:
                    dep_targets_by_ref.setdefault(src_ref, set()).add(dst_ref)

    assets_to_insert: list[tuple] = []
    seen_refs: set[str] = set()
    for idx, comp in enumerate(flat_components):
        if comp.get("type") != "cryptographic-asset":
            continue
        cp = _strict_opt_dict(comp.get("cryptoProperties"), "component.cryptoProperties")
        asset_type = _strict_opt_str(cp.get("assetType"), "cryptoProperties.assetType") or "unknown"
        raw_bom_ref = _strict_opt_str(comp.get("bom-ref"), "component.bom-ref")
        base_ref = raw_bom_ref or f"asset-{idx}"
        bom_ref = base_ref
        suffix = 1
        while bom_ref in seen_refs:
            bom_ref = f"{base_ref}-{suffix}"
            suffix += 1
        seen_refs.add(bom_ref)

        alg = _strict_opt_dict(
            cp.get("algorithmProperties"), "cryptoProperties.algorithmProperties"
        )
        cert = _strict_opt_dict(
            cp.get("certificateProperties"), "cryptoProperties.certificateProperties"
        )
        proto = _strict_opt_dict(
            cp.get("protocolProperties"), "cryptoProperties.protocolProperties"
        )
        mat = _strict_opt_dict(
            cp.get("relatedCryptoMaterialProperties"),
            "cryptoProperties.relatedCryptoMaterialProperties",
        )

        comp_name = _strict_opt_str(comp.get("name"), "component.name") or bom_ref
        oid = _strict_opt_str(cp.get("oid"), "cryptoProperties.oid")
        primitive = _strict_opt_str(alg.get("primitive"), "algorithmProperties.primitive")
        param_set = _strict_opt_str(
            alg.get("parameterSetIdentifier"), "algorithmProperties.parameterSetIdentifier"
        )
        subject_name = _strict_opt_str(cert.get("subjectName"), "certificateProperties.subjectName")
        issuer_name = _strict_opt_str(cert.get("issuerName"), "certificateProperties.issuerName")
        serial_str = _strict_opt_str(cert.get("serialNumber"), "certificateProperties.serialNumber")
        proto_type = _strict_opt_str(proto.get("type"), "protocolProperties.type")
        proto_ver = _strict_opt_str(proto.get("version"), "protocolProperties.version")

        cert_sha, spki_sha = _extract_hashes(comp, cert, mat)

        key_size: int | None = None
        raw_size = mat.get("size")
        if raw_size is not None:
            if isinstance(raw_size, bool) or not isinstance(raw_size, int):
                raise ValueError(
                    "CBOM field 'relatedCryptoMaterialProperties.size' must be an integer, "
                    f"got {type(raw_size).__name__}"
                )
            key_size = raw_size
        elif param_set and param_set.isascii() and param_set.isdigit():
            key_size = int(param_set)

        serial_raw = canonical_serial(serial_str)
        locs = _extract_locations(comp)
        linked_refs: set[str] = set()
        if raw_bom_ref:
            linked_refs.update(dep_targets_by_ref.get(raw_bom_ref, ()))
        for rel_block in (
            cp.get("relatedCryptographicAssets"),
            cert.get("relatedCryptographicAssets"),
        ):
            if isinstance(rel_block, list):
                for item in rel_block:
                    if isinstance(item, dict) and isinstance(item.get("ref"), str):
                        linked_refs.add(item["ref"])
        linked_cert_values = [
            mat_values_by_ref[r] for r in sorted(linked_refs) if r in mat_values_by_ref
        ]
        is_ca, key_usage_list, eku_list = _extract_cert_extensions_metadata(
            comp,
            cert,
            mat,
            linked_cert_values,
            locations=locs,
            subject_name=subject_name,
            issuer_name=issuer_name,
        )
        stripped_comp = _strip_nested_crypto_assets(comp)

        assets_to_insert.append(
            (
                import_id,
                bom_ref,
                comp_name,
                asset_type,
                oid,
                primitive,
                param_set,
                key_size,
                cert_sha,
                spki_sha,
                subject_name,
                issuer_name,
                serial_raw,
                proto_type,
                proto_ver,
                json.dumps(locs),
                json.dumps(stripped_comp, sort_keys=True),
                is_ca,
                json.dumps(key_usage_list),
                json.dumps(eku_list),
            )
        )

    with transaction(con):
        exists = con.execute(
            "SELECT 1 FROM cbom_imports WHERE import_id = ?", [import_id]
        ).fetchone()
        if exists is not None:
            if not replace:
                raise ValueError(
                    f"import_id {import_id!r} already exists (pass --replace to overwrite)"
                )
            con.execute("DELETE FROM cbom_assets WHERE import_id = ?", [import_id])
            con.execute("DELETE FROM cbom_imports WHERE import_id = ?", [import_id])

        # Invalidate all cached correlations on both fresh inserts and --replace so stale
        # correlations rows never mask newly ingested CBOM assets against CI gates.
        con.execute("DELETE FROM correlations")

        con.execute(
            """
            INSERT INTO cbom_imports (
                import_id, source_tool, spec_version, source_path, image_or_target,
                imported_at, dependencies_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [
                import_id,
                source_tool,
                spec_ver,
                str(p),
                image_or_target,
                now_iso,
                dependencies_json,
            ],
        )
        for row in assets_to_insert:
            con.execute(
                """
                INSERT INTO cbom_assets (
                    import_id, bom_ref, name, asset_type, oid, primitive, parameter_set,
                    key_size, cert_sha256, spki_sha256, subject_name, issuer_name, serial_hex,
                    protocol_type, protocol_version, locations_json, raw_component_json,
                    is_ca, key_usage_json, eku_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                list(row),
            )

    return import_id, len(assets_to_insert)
