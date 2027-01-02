"""Export unified CycloneDX 1.7 (or 1.6) CBOMs validated against official JSON schemas."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import unicodedata
import uuid
from collections.abc import Set as AbstractSet
from datetime import UTC, date, datetime
from pathlib import Path

import duckdb
from jsonschema import Draft7Validator, FormatChecker
from referencing import Registry, Resource

from pqcmap_cbom import __version__
from pqcmap_cbom.crypto_norm import (
    ALLOWED_MIDDLEBOX_VERDICTS,
    KNOWN_CERT_PK_ALGOS,
    KNOWN_CERT_SIG_ALGOS,
    KNOWN_TLS_CIPHERS,
    KNOWN_TLS_KEX_GROUPS,
    KNOWN_TLS_VERSIONS,
    TLS_BEARING_PROTOCOLS,
    redact_ssh_algo,
    sanitize_nist_date,
    sanitize_nist_policy_source,
    sanitize_nist_status,
)

SCHEMA_DIR = Path(__file__).parent / "schemas"
_MAX_TRANSFORM_DEPTH = 128
_RFC3339_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z", re.ASCII)
_RFC3339_RE = re.compile(
    r"\A\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-](?:[01]\d|2[0-3]):[0-5]\d)\Z",
    re.ASCII,
)
_BIDI_CONTROL_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x061C,
        0x200E,
        0x200F,
        *range(0x202A, 0x202F),
        *range(0x2066, 0x206A),
    }
)
_IRI_BAD_PCT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})", re.ASCII)
_IRI_SCHEME_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9+.-]*\Z", re.ASCII)
_IPV_FUTURE_RE = re.compile(r"\Av[0-9A-Fa-f]+\.[A-Za-z0-9\-._~!$&'()*+,;=:]+\Z", re.ASCII)
_IRI_UNRESERVED_ASCII = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)
_IRI_SUB_DELIMS = frozenset("!$&'()*+,;=")
_IRI_IUSERINFO_ASCII = _IRI_UNRESERVED_ASCII | _IRI_SUB_DELIMS | frozenset(":%")
_IRI_IREG_NAME_ASCII = _IRI_UNRESERVED_ASCII | _IRI_SUB_DELIMS | frozenset("%")
_IRI_IPCHAR_ASCII = _IRI_UNRESERVED_ASCII | _IRI_SUB_DELIMS | frozenset(":@%")
_IRI_IPATH_ASCII = _IRI_IPCHAR_ASCII | frozenset("/")
_IRI_IQUERY_FRAG_ASCII = _IRI_IPCHAR_ASCII | frozenset("/?")
_IPV6_LITERAL_CHARS = frozenset("0123456789abcdefABCDEF:.")
_SINGLE_REF_KEYS = frozenset(
    {
        "bom-ref",
        "signatureAlgorithmRef",
        "subjectPublicKeyRef",
        "algorithmRef",
        "ref",
    }
)
_ARRAY_REF_KEYS = frozenset({"algorithms", "cryptoRefArray"})
_IKEV2_REF_KEYS = frozenset({"encr", "prf", "integ", "ke", "auth"})
_IKEV2_ITEM_PARENT_KEY = "ikev2TransformTypes.item"
_PEDIGREE_COMPONENT_KEYS = ("ancestors", "descendants", "variants")
_STRICT_NUM_VERSION_RE = re.compile(r"\A[vV]?\d+(?:\.\d+){0,7}\Z", re.ASCII)
_PURE_OID_RE = re.compile(r"\A(?:urn:oid:|oid:)?\d+(?:\.\d+)+\Z", re.ASCII | re.IGNORECASE)
_HASH_CONTENT_RE = re.compile(
    r"\A(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}|[a-fA-F0-9]{96}|[a-fA-F0-9]{128})\Z",
    re.ASCII,
)
_LOCALE_RE = re.compile(r"\A[a-z]{2}(?:-[A-Z]{2})?\Z", re.ASCII)
_SAFE_PARAM_SET_RE = re.compile(r"\A\d{1,5}[sf]?\Z", re.ASCII)
_SAFE_CIPHER_ID_RE = re.compile(
    r"\A0x[0-9a-fA-F]{2}(?:,\s*0x[0-9a-fA-F]{2}){0,3}\Z",
    re.ASCII,
)
_SAFE_MIME_TYPES: frozenset[str] = frozenset(
    {
        "text/plain",
        "text/markdown",
        "application/octet-stream",
        "application/json",
        "application/x-pem-file",
        "application/pkix-cert",
        "application/pkcs8",
        "application/pkcs10",
        "application/pkcs12",
    }
)
_SAFE_PROPERTY_NAMES: frozenset[str] = frozenset(
    {
        "path",
        "location",
        "file",
        "version",
        "specversion",
        "oid",
        "algorithmfamily",
        "pqcmap:cert_sha256",
        "pqcmap:spki_sha256",
        "pqcmap:ssh_host_key_sha256",
        "pqcmap:ssh_host_key_ca_sha256",
        "pqcmap:serial_hex",
        "pqcmap:pubkey_oid",
        "pqcmap:signature_oid",
    }
)
_OID_PROP_NAMES: frozenset[str] = frozenset(
    {"oid", "pqcmap:pubkey_oid", "pqcmap:signature_oid"}
)
_SHA256_PROP_NAMES: frozenset[str] = frozenset(
    {
        "pqcmap:cert_sha256",
        "pqcmap:spki_sha256",
        "cert:sha256",
        "certificate:sha256",
        "fingerprint:sha256",
        "spki:sha256",
    }
)
_SSH_FP_PROP_NAMES: frozenset[str] = frozenset(
    {"pqcmap:ssh_host_key_sha256", "pqcmap:ssh_host_key_ca_sha256"}
)
_SERIAL_PROP_NAMES: frozenset[str] = frozenset(
    {"pqcmap:serial_hex", "serial_hex", "certificate:serial_hex"}
)
_SAFE_KEY_USAGE_NAMES: frozenset[str] = frozenset(
    {
        "digitalSignature",
        "contentCommitment",
        "nonRepudiation",
        "keyEncipherment",
        "dataEncipherment",
        "keyAgreement",
        "keyCertSign",
        "cRLSign",
        "encipherOnly",
        "decipherOnly",
    }
)
_SAFE_EKU_NAMES: frozenset[str] = frozenset(
    {
        "serverAuth",
        "clientAuth",
        "codeSigning",
        "emailProtection",
        "ipsecEndSystem",
        "ipsecTunnel",
        "ipsecUser",
        "timeStamping",
        "ocspSigning",
        "anyExtendedKeyUsage",
    }
)
_SAFE_CERT_FORMATS: frozenset[str] = frozenset({"X.509", "X509", "PGP", "CVC"})
_SAFE_CERT_EXTS: frozenset[str] = frozenset(
    {"pem", "crt", "cer", "der", "p12", "pfx", "p7b", "p7c", "jks", ".pem", ".crt", ".cer", ".der"}
)
_SAFE_MAT_FORMATS: frozenset[str] = frozenset(
    {"DER", "PEM", "SPKI", "PKCS1", "PKCS8", "PKCS12", "JWK", "SSH", "OPENSSH", "RAW", "HEX"}
)
_SAFE_SECURED_BY_MECHANISMS: frozenset[str] = frozenset(
    {"Software", "Hardware", "HSM", "TPM", "TEE", "KMS"}
)
_SAFE_REL_ASSET_TYPES: frozenset[str] = frozenset(
    {
        "algorithm",
        "publicKey",
        "privateKey",
        "secretKey",
        "signatureAlgorithm",
        "certificate",
        "protocol",
        "related-crypto-material",
        "key",
        "other",
    }
)
_SAFE_RELEASE_TYPES: frozenset[str] = frozenset(
    {"major", "minor", "patch", "pre-release", "internal"}
)
_SAFE_CURVE_ALIASES: frozenset[str] = frozenset(
    {
        "P-256",
        "P-384",
        "P-521",
        "X25519",
        "X448",
        "Ed25519",
        "Ed448",
        "secp256r1",
        "secp384r1",
        "secp521r1",
        "prime256v1",
    }
)
_SAFE_TLS_GROUPS_SIGS: frozenset[str] = frozenset(
    {
        "secp256r1",
        "secp384r1",
        "secp521r1",
        "x25519",
        "x448",
        "X25519",
        "X448",
        "ffdhe2048",
        "ffdhe3072",
        "ffdhe4096",
        "ffdhe6144",
        "ffdhe8192",
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
        "MLKEM512",
        "MLKEM768",
        "MLKEM1024",
        "ML-KEM-512",
        "ML-KEM-768",
        "ML-KEM-1024",
        "X25519Kyber768Draft00",
        "SecP256r1Kyber768Draft00",
        "rsa_pkcs1_sha256",
        "rsa_pkcs1_sha384",
        "rsa_pkcs1_sha512",
        "ecdsa_secp256r1_sha256",
        "ecdsa_secp384r1_sha384",
        "ecdsa_secp521r1_sha512",
        "rsa_pss_rsae_sha256",
        "rsa_pss_rsae_sha384",
        "rsa_pss_rsae_sha512",
        "rsa_pss_pss_sha256",
        "rsa_pss_pss_sha384",
        "rsa_pss_pss_sha512",
        "ed25519",
        "ed448",
        "mldsa44",
        "mldsa65",
        "mldsa87",
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
    }
)
_SPDX_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")

_FORMAT_CHECKER = FormatChecker()
_FORMAT_CHECKER.checkers.update(Draft7Validator.FORMAT_CHECKER.checkers)


@_FORMAT_CHECKER.checks("date", ValueError)
def _check_rfc3339_date(val: object) -> bool:
    if not isinstance(val, str):
        return True
    if not _RFC3339_DATE_RE.match(val):
        return False
    try:
        date.fromisoformat(val)
    except ValueError:
        return False
    return True


@_FORMAT_CHECKER.checks("date-time", ValueError)
def _check_rfc3339_datetime(val: object) -> bool:
    if not isinstance(val, str):
        return True
    if not _RFC3339_RE.match(val):
        return False
    norm = val[:-1] + "+00:00" if val.endswith(("Z", "z")) else val
    try:
        dt = datetime.fromisoformat(norm)
    except ValueError:
        return False
    return dt.tzinfo is not None


_IDN_EMAIL_ATEXT_ASCII: frozenset[str] = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-/=?^_`{|}~"
)
_IDN_ASCII_LABEL_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z", re.ASCII)
_IDN_ULABEL_ASCII_CHARS: frozenset[str] = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
_IDN_LOCAL_NON_ASCII_CATS: frozenset[str] = frozenset(
    {"Lu", "Ll", "Lt", "Lm", "Lo", "Mn", "Mc", "Me", "Nd", "Nl"}
)
_IDN_DOMAIN_NON_ASCII_CATS: frozenset[str] = frozenset(
    {"Ll", "Lo", "Lm", "Mn", "Mc", "Nd"}
)
# RFC 5892 §2.6 Table F PVALID exceptions (explicitly PVALID despite casefold/category).
_IDNA2008_PVALID_EXCEPTIONS: frozenset[int] = frozenset(
    {0x00DF, 0x03C2, 0x06FD, 0x06FE, 0x0F0B, 0x3007}
)
# RFC 5892 DISALLOWED non-ASCII LetterDigits/stable codepoint ranges (UCD 15.0 oracle-verified).
_IDNA2008_DISALLOWED_RANGES: tuple[tuple[int, int], ...] = (
    (0x034F, 0x034F),  # COMBINING GRAPHEME JOINER
    (0x0640, 0x0640),  # ARABIC TATWEEL
    (0x07FA, 0x07FA),  # NKO LAJANYALAN
    (0x1100, 0x11FF),  # HANGUL JAMO
    (0x17B4, 0x17B5),  # KHMER VOWEL INHERENT AQ/AA
    (0x180B, 0x180D),  # MONGOLIAN FREE VARIATION SELECTOR 1..3
    (0x180F, 0x180F),  # MONGOLIAN FREE VARIATION SELECTOR 4
    (0x20D0, 0x20DC),  # COMBINING DIACRITICAL MARKS FOR SYMBOLS
    (0x20E1, 0x20E1),  # COMBINING LEFT RIGHT ARROW ABOVE
    (0x20E5, 0x20F0),  # COMBINING DIACRITICAL MARKS FOR SYMBOLS
    (0x302E, 0x302F),  # HANGUL TONE MARKS
    (0x3031, 0x3035),  # VERTICAL KANA REPEAT MARKS
    (0x303B, 0x303B),  # VERTICAL IDEOGRAPHIC ITERATION MARK
    (0xA960, 0xA97C),  # HANGUL JAMO EXTENDED-A
    (0xD7B0, 0xD7C6),  # HANGUL JAMO EXTENDED-B
    (0xD7CB, 0xD7FB),  # HANGUL JAMO EXTENDED-B
    (0xFE00, 0xFE0F),  # VARIATION SELECTOR-1..16
    (0x1D165, 0x1D169),  # MUSICAL SYMBOL COMBINING STEMS
    (0x1D16D, 0x1D172),  # MUSICAL SYMBOL COMBINING FLAGS
    (0x1D17B, 0x1D182),  # MUSICAL SYMBOL COMBINING ACCENTS
    (0x1D185, 0x1D18B),  # MUSICAL SYMBOL COMBINING DOIT..TRIPLE TONGUE
    (0x1D1AA, 0x1D1AD),  # MUSICAL SYMBOL COMBINING BOWS
    (0x1D242, 0x1D244),  # COMBINING GREEK MUSICAL MARKS
    (0xE0100, 0xE01EF),  # VARIATION SELECTOR-17..256
)
_BIDI_RTL_TRIGGERS: frozenset[str] = frozenset({"R", "AL", "AN"})
_BIDI_RTL_ALLOWED: frozenset[str] = frozenset(
    {"R", "AL", "AN", "EN", "ES", "CS", "ET", "ON", "BN", "NSM"}
)
_BIDI_RTL_END: frozenset[str] = frozenset({"R", "AL", "EN", "AN"})
_BIDI_LTR_ALLOWED: frozenset[str] = frozenset({"L", "EN", "ES", "CS", "ET", "ON", "BN", "NSM"})
_BIDI_LTR_END: frozenset[str] = frozenset({"L", "EN"})


def _is_noncharacter(cp: int) -> bool:
    return (0xFDD0 <= cp <= 0xFDEF) or ((cp & 0xFFFF) in (0xFFFE, 0xFFFF))


def _is_in_ranges(cp: int, ranges: tuple[tuple[int, int], ...]) -> bool:
    return any(lo <= cp <= hi for lo, hi in ranges)


def _is_allowed_idn_char(ch: str, allowed_cats: frozenset[str]) -> bool:
    cp = ord(ch)
    if cp < 0x80 or cp in _BIDI_CONTROL_CODEPOINTS or cp == 0xFEFF or _is_noncharacter(cp):
        return False
    if 0xD800 <= cp <= 0xDFFF or ch.isspace():
        return False
    return unicodedata.category(ch) in allowed_cats


def _is_valid_idna2008_ulabel_char(ch: str) -> bool:
    """Validate one non-ASCII character against RFC 5892 IDNA2008 PVALID (+ safe CONTEXTO)."""
    cp = ord(ch)
    if cp < 0x80 or cp in _BIDI_CONTROL_CODEPOINTS or cp == 0xFEFF or _is_noncharacter(cp):
        return False
    if 0xD800 <= cp <= 0xDFFF or ch.isspace():
        return False
    if cp in _IDNA2008_PVALID_EXCEPTIONS:
        return True
    if _is_in_ranges(cp, _IDNA2008_DISALLOWED_RANGES):
        return False
    if unicodedata.category(ch) not in _IDN_DOMAIN_NON_ASCII_CATS:
        return False
    nfkc = unicodedata.normalize("NFKC", ch)
    return nfkc == ch and unicodedata.normalize("NFKC", nfkc.casefold()) == ch


def _is_valid_idna2008_ulabel(u: str) -> str | None:
    """Validate an RFC 5890-5892 IDNA2008 U-label and return its ASCII 'xn--' A-label."""
    if not u or u.isascii() or len(u) > 63:
        return None
    if u.startswith("-") or u.endswith("-"):
        return None
    if len(u) >= 4 and u[2:4] == "--":
        return None
    if unicodedata.category(u[0])[0] == "M":
        return None
    if unicodedata.normalize("NFC", u) != u:
        return None
    has_arabic_indic = False
    has_ext_arabic_indic = False
    for ch in u:
        cp = ord(ch)
        if cp < 0x80:
            if ch not in _IDN_ULABEL_ASCII_CHARS:
                return None
        else:
            if not _is_valid_idna2008_ulabel_char(ch):
                return None
            if 0x0660 <= cp <= 0x0669:
                has_arabic_indic = True
            elif 0x06F0 <= cp <= 0x06F9:
                has_ext_arabic_indic = True
    if has_arabic_indic and has_ext_arabic_indic:
        return None
    try:
        puny = u.encode("punycode").decode("ascii")
    except UnicodeError:
        return None
    if not puny:
        return None
    alabel = f"xn--{puny}"
    if not _IDN_ASCII_LABEL_RE.match(alabel):
        return None
    return alabel


def _check_idna_bidi_domain(ulabels: list[str]) -> bool:
    """Enforce RFC 5893 IDNA2008 BiDi rules across domain labels."""
    is_bidi = any(
        unicodedata.bidirectional(ch) in _BIDI_RTL_TRIGGERS
        for lbl in ulabels
        for ch in lbl
    )
    if not is_bidi:
        return True
    for lbl in ulabels:
        classes = [unicodedata.bidirectional(ch) for ch in lbl]
        if classes[0] in {"R", "AL"}:
            if any(c not in _BIDI_RTL_ALLOWED for c in classes):
                return False
            if "EN" in classes and "AN" in classes:
                return False
            idx = len(classes) - 1
            while idx >= 0 and classes[idx] == "NSM":
                idx -= 1
            if idx < 0 or classes[idx] not in _BIDI_RTL_END:
                return False
        elif classes[0] == "L":
            if any(c not in _BIDI_LTR_ALLOWED for c in classes):
                return False
            idx = len(classes) - 1
            while idx >= 0 and classes[idx] == "NSM":
                idx -= 1
            if idx < 0 or classes[idx] not in _BIDI_LTR_END:
                return False
        else:
            return False
    return True


def _is_valid_idn_label(lbl: str) -> tuple[str, str] | None:
    """Validate one RFC 5890-5892 ASCII/A-label/U-label, returning (alabel, ulabel)."""
    if not lbl:
        return None
    if lbl.isascii():
        if not _IDN_ASCII_LABEL_RE.match(lbl):
            return None
        low = lbl.lower()
        if len(low) >= 4 and low[2:4] == "--":
            if not low.startswith("xn--"):
                return None
            payload = low[4:]
            if not payload:
                return None
            try:
                decoded = payload.encode("ascii").decode("punycode")
            except UnicodeError:
                return None
            if not decoded or decoded.isascii():
                return None
            alabel = _is_valid_idna2008_ulabel(decoded)
            if alabel is None or alabel.lower() != low:
                return None
            return low, decoded
        return low, low

    alabel = _is_valid_idna2008_ulabel(lbl)
    if alabel is None:
        return None
    return alabel, lbl


@_FORMAT_CHECKER.checks("idn-email", ValueError)
def _check_idn_email(val: object) -> bool:
    """Validate idn-email strictly against closed positive RFC 6531 / 5322 / 5890-5893 grammar."""
    if not isinstance(val, str):
        return True
    if not val or val.count("@") != 1:
        return False
    local, domain = val.split("@", 1)
    if not local or not domain:
        return False
    if local.startswith(".") or local.endswith(".") or ".." in local:
        return False
    if domain.startswith(".") or domain.endswith(".") or ".." in domain:
        return False

    for atom in local.split("."):
        if not atom or unicodedata.category(atom[0])[0] == "M":
            return False
        for ch in atom:
            cp = ord(ch)
            if cp < 0x80:
                if ch not in _IDN_EMAIL_ATEXT_ASCII:
                    return False
            elif not _is_allowed_idn_char(ch, _IDN_LOCAL_NON_ASCII_CATS):
                return False
    try:
        if len(local.encode("utf-8")) > 64:
            return False
    except UnicodeEncodeError:
        return False

    ascii_labels: list[str] = []
    ulabels: list[str] = []
    for lbl in domain.split("."):
        res = _is_valid_idn_label(lbl)
        if res is None:
            return False
        alabel, ulabel = res
        ascii_labels.append(alabel)
        ulabels.append(ulabel)
    if not ascii_labels or len(".".join(ascii_labels)) > 253:
        return False
    return _check_idna_bidi_domain(ulabels)


def _is_ucschar(cp: int) -> bool:
    """Closed positive RFC 3987 §2.2 ucschar allowlist minus BiDi controls (§4.1/UAX #9) and BOM."""
    if cp == 0xFEFF or cp in _BIDI_CONTROL_CODEPOINTS:
        return False
    if 0xA0 <= cp <= 0xD7FF or 0xF900 <= cp <= 0xFDCF or 0xFDF0 <= cp <= 0xFFEF:
        return True
    if 0x10000 <= cp <= 0xDFFFD or 0xE1000 <= cp <= 0xEFFFD:
        return (cp & 0xFFFF) not in (0xFFFE, 0xFFFF)
    return False


def _is_iprivate(cp: int) -> bool:
    """Closed positive RFC 3987 §2.2 iprivate allowlist (permitted ONLY in iquery)."""
    if 0xE000 <= cp <= 0xF8FF:
        return True
    if 0xF0000 <= cp <= 0xFFFFD or 0x100000 <= cp <= 0x10FFFD:
        return (cp & 0xFFFF) not in (0xFFFE, 0xFFFF)
    return False


def _is_valid_iri_part(
    part: str, ascii_allowed: frozenset[str], *, allow_private: bool = False
) -> bool:
    for ch in part:
        cp = ord(ch)
        if cp < 0x80:
            if ch not in ascii_allowed:
                return False
        elif not (_is_ucschar(cp) or (allow_private and _is_iprivate(cp))):
            return False
    return True


def _validate_port_str(port_str: str) -> bool:
    if port_str == "":
        return True
    if not (port_str.isascii() and port_str.isdigit()):
        return False
    return 0 <= int(port_str) <= 65535


def _validate_authority(netloc: str) -> bool:
    if netloc.count("@") > 1:
        return False
    has_userinfo = "@" in netloc
    if has_userinfo:
        userinfo, hostport = netloc.split("@", 1)
        if not _is_valid_iri_part(userinfo, _IRI_IUSERINFO_ASCII):
            return False
    else:
        hostport = netloc
    if hostport.startswith("["):
        end = hostport.find("]")
        if end == -1:
            return False
        ip_lit = hostport[1:end]
        rest = hostport[end + 1 :]
        if not _IPV_FUTURE_RE.match(ip_lit):
            if "%" in ip_lit or not ip_lit or any(c not in _IPV6_LITERAL_CHARS for c in ip_lit):
                return False
            try:
                ipaddress.IPv6Address(ip_lit)
            except ValueError:
                return False
        if rest == "":
            return True
        if not rest.startswith(":"):
            return False
        return _validate_port_str(rest[1:])
    if "[" in hostport or "]" in hostport:
        return False
    if ":" in hostport:
        if hostport.count(":") > 1:
            return False
        host_part, port_str = hostport.split(":", 1)
        if not host_part and (port_str or has_userinfo):
            return False
        if not _is_valid_iri_part(host_part, _IRI_IREG_NAME_ASCII):
            return False
        return _validate_port_str(port_str)
    if not hostport and has_userinfo:
        return False
    return _is_valid_iri_part(hostport, _IRI_IREG_NAME_ASCII)


@_FORMAT_CHECKER.checks("iri-reference", ValueError)
def _check_iri_reference(val: object) -> bool:
    """Validate IRI-reference strictly against closed positive RFC 3987 §2.2 character grammar."""
    if not isinstance(val, str):
        return True
    if "%" in val and _IRI_BAD_PCT_RE.search(val):
        return False

    if "#" in val:
        before_frag, frag = val.split("#", 1)
        if not _is_valid_iri_part(frag, _IRI_IQUERY_FRAG_ASCII, allow_private=False):
            return False
    else:
        before_frag = val

    if "?" in before_frag:
        before_query, query = before_frag.split("?", 1)
        if not _is_valid_iri_part(query, _IRI_IQUERY_FRAG_ASCII, allow_private=True):
            return False
    else:
        before_query = before_frag

    colon_idx = before_query.find(":")
    slash_idx = before_query.find("/")
    if colon_idx != -1 and (slash_idx == -1 or colon_idx < slash_idx):
        scheme = before_query[:colon_idx]
        if not _IRI_SCHEME_RE.match(scheme):
            return False
        rest = before_query[colon_idx + 1 :]
    else:
        rest = before_query

    if rest.startswith("//"):
        after_slashes = rest[2:]
        if "/" in after_slashes:
            authority, path_tail = after_slashes.split("/", 1)
            path = f"/{path_tail}"
        else:
            authority = after_slashes
            path = ""
        if not _validate_authority(authority):
            return False
    else:
        path = rest

    return _is_valid_iri_part(path, _IRI_IPATH_ASCII, allow_private=False)


@_FORMAT_CHECKER.checks("uri", ValueError)
def _check_rfc3986_uri(val: object) -> bool:
    """Validate RFC 3986 URI strictly against closed positive ASCII character grammar."""
    if not isinstance(val, str):
        return True
    if not val or not val.isascii():
        return False
    if "%" in val and _IRI_BAD_PCT_RE.search(val):
        return False

    if "#" in val:
        before_frag, frag = val.split("#", 1)
        if not _is_valid_iri_part(frag, _IRI_IQUERY_FRAG_ASCII, allow_private=False):
            return False
    else:
        before_frag = val

    if "?" in before_frag:
        before_query, query = before_frag.split("?", 1)
        if not _is_valid_iri_part(query, _IRI_IQUERY_FRAG_ASCII, allow_private=False):
            return False
    else:
        before_query = before_frag

    colon_idx = before_query.find(":")
    if colon_idx <= 0:
        return False
    scheme = before_query[:colon_idx]
    if not _IRI_SCHEME_RE.match(scheme):
        return False
    rest = before_query[colon_idx + 1 :]

    if rest.startswith("//"):
        after_slashes = rest[2:]
        if "/" in after_slashes:
            authority, path_tail = after_slashes.split("/", 1)
            path = f"/{path_tail}"
        else:
            authority = after_slashes
            path = ""
        if not _validate_authority(authority):
            return False
    else:
        path = rest

    return _is_valid_iri_part(path, _IRI_IPATH_ASCII, allow_private=False)


_ALGO_OID_MAP = {
    "ML-KEM-768": ("2.16.840.1.101.3.4.4.2", "kem", "768", ["encapsulate", "decapsulate"]),
    "ML-KEM-1024": ("2.16.840.1.101.3.4.4.3", "kem", "1024", ["encapsulate", "decapsulate"]),
    "MLKEM1024": ("2.16.840.1.101.3.4.4.3", "kem", "1024", ["encapsulate", "decapsulate"]),
    "SecP384r1MLKEM1024": (
        "2.16.840.1.101.3.4.4.3",
        "kem",
        "1024",
        ["encapsulate", "decapsulate", "keyderive"],
    ),
    "X25519MLKEM768": (
        "2.16.840.1.101.3.4.4.2",
        "kem",
        "768",
        ["encapsulate", "decapsulate", "keyderive"],
    ),
    "SecP256r1MLKEM768": (
        "2.16.840.1.101.3.4.4.2",
        "kem",
        "768",
        ["encapsulate", "decapsulate", "keyderive"],
    ),
    "mlkem768x25519-sha256": (
        "2.16.840.1.101.3.4.4.2",
        "kem",
        "768",
        ["encapsulate", "decapsulate", "keyderive"],
    ),
    "mlkem768nistp256-sha256": (
        "2.16.840.1.101.3.4.4.2",
        "kem",
        "768",
        ["encapsulate", "decapsulate", "keyderive"],
    ),
    "mlkem1024nistp384-sha384": (
        "2.16.840.1.101.3.4.4.3",
        "kem",
        "1024",
        ["encapsulate", "decapsulate", "keyderive"],
    ),
    "ML-DSA-44": ("2.16.840.1.101.3.4.3.17", "signature", "44", ["sign", "verify"]),
    "ML-DSA-65": ("2.16.840.1.101.3.4.3.18", "signature", "65", ["sign", "verify"]),
    "ML-DSA-87": ("2.16.840.1.101.3.4.3.19", "signature", "87", ["sign", "verify"]),
}

def _cdx_protocol_type(proto: str, spec_version: str) -> str:
    p = (proto or "").strip().lower()
    if p == "ssh":
        return "ssh"
    if p == "quic":
        return "quic" if spec_version == "1.7" else "other"
    if p in TLS_BEARING_PROTOCOLS:
        return "tls"
    return "unknown"


_16_CACHE: dict[str, set[str]] = {}
_17_ENUM_CACHE: dict[str, frozenset[str]] = {}


def _load_schema_bundle(spec_version: str) -> tuple[dict, Registry]:
    bom_schema = json.loads(
        (SCHEMA_DIR / f"bom-{spec_version}.schema.json").read_text(encoding="utf-8")
    )
    spdx_schema = json.loads((SCHEMA_DIR / "spdx.schema.json").read_text(encoding="utf-8"))
    jsf_schema = json.loads((SCHEMA_DIR / "jsf-0.82.schema.json").read_text(encoding="utf-8"))
    crypto_defs = json.loads(
        (SCHEMA_DIR / "cryptography-defs.schema.json").read_text(encoding="utf-8")
    )
    registry = Registry().with_resources(
        [
            ("spdx.schema.json", Resource.from_contents(spdx_schema)),
            (
                spdx_schema.get("$id", "http://cyclonedx.org/schema/spdx.schema.json"),
                Resource.from_contents(spdx_schema),
            ),
            ("jsf-0.82.schema.json", Resource.from_contents(jsf_schema)),
            (
                jsf_schema.get("$id", "http://cyclonedx.org/schema/jsf-0.82.schema.json"),
                Resource.from_contents(jsf_schema),
            ),
            ("cryptography-defs.schema.json", Resource.from_contents(crypto_defs)),
            (
                crypto_defs.get("$id", "http://cyclonedx.org/schema/cryptography-defs.schema.json"),
                Resource.from_contents(crypto_defs),
            ),
            (
                bom_schema.get(
                    "$id", f"http://cyclonedx.org/schema/bom-{spec_version}.schema.json"
                ),
                Resource.from_contents(bom_schema),
            ),
        ]
    )
    return bom_schema, registry


def _resolve_local_ref(node: object, bom16: dict, crypto_defs: dict) -> dict:
    """Iteratively resolve local JSON Schema $ref pointers against bom-1.6 and cryptography-defs."""
    cur = node
    for _ in range(16):
        if not isinstance(cur, dict) or not isinstance(cur.get("$ref"), str):
            break
        ref = cur["$ref"]
        target: object
        if ref.startswith("#/"):
            target = bom16
            frag = ref[2:]
        elif "#/" in ref:
            doc_part, frag = ref.split("#/", 1)
            if doc_part.endswith("cryptography-defs.schema.json"):
                target = crypto_defs
            elif doc_part.endswith("bom-1.6.schema.json"):
                target = bom16
            else:
                break
        elif ref.endswith("cryptography-defs.schema.json"):
            cur = crypto_defs
            continue
        else:
            break
        for part in frag.split("/"):
            if isinstance(target, dict) and part in target:
                target = target[part]
            else:
                target = {}
                break
        cur = target
    return cur if isinstance(cur, dict) else {}


def _schema_16_allowlists() -> dict[str, set[str]]:
    """Derive exact allowed property keys and enums directly from bundled CycloneDX 1.6 schema."""
    if _16_CACHE:
        return _16_CACHE
    bom16 = json.loads((SCHEMA_DIR / "bom-1.6.schema.json").read_text(encoding="utf-8"))
    crypto_defs = json.loads(
        (SCHEMA_DIR / "cryptography-defs.schema.json").read_text(encoding="utf-8")
    )
    defs = bom16.get("definitions", {})
    comp_node = _resolve_local_ref(defs.get("component", {}), bom16, crypto_defs)
    cp_node = _resolve_local_ref(defs.get("cryptoProperties", {}), bom16, crypto_defs)
    cp_props = cp_node.get("properties") or {}

    _16_CACHE["component"] = set((comp_node.get("properties") or {}).keys())
    _16_CACHE["cryptoProperties"] = set(cp_props.keys())
    for key in (
        "algorithmProperties",
        "certificateProperties",
        "protocolProperties",
        "relatedCryptoMaterialProperties",
    ):
        sub_node = _resolve_local_ref(cp_props.get(key, {}), bom16, crypto_defs)
        _16_CACHE[key] = set((sub_node.get("properties") or {}).keys())

    proto_node = _resolve_local_ref(cp_props.get("protocolProperties", {}), bom16, crypto_defs)
    proto_props = proto_node.get("properties") or {}
    proto_type_node = _resolve_local_ref(proto_props.get("type", {}), bom16, crypto_defs)
    _16_CACHE["proto_types"] = set(proto_type_node.get("enum") or [])

    cs_arr = _resolve_local_ref(proto_props.get("cipherSuites", {}), bom16, crypto_defs)
    cs_item = _resolve_local_ref(cs_arr.get("items", {}), bom16, crypto_defs)
    _16_CACHE["cipher_suite_props"] = set((cs_item.get("properties") or {}).keys())

    alg_node = _resolve_local_ref(cp_props.get("algorithmProperties", {}), bom16, crypto_defs)
    alg_props = alg_node.get("properties") or {}
    alg_prim_node = _resolve_local_ref(alg_props.get("primitive", {}), bom16, crypto_defs)
    _16_CACHE["alg_primitives"] = set(alg_prim_node.get("enum") or [])

    ext_node = _resolve_local_ref(defs.get("externalReference", {}), bom16, crypto_defs)
    ext_props = ext_node.get("properties") or {}
    _16_CACHE["external_ref_props"] = set(ext_props.keys())
    ext_type_node = _resolve_local_ref(ext_props.get("type", {}), bom16, crypto_defs)
    _16_CACHE["external_ref_types"] = set(ext_type_node.get("enum") or [])

    hash_node = _resolve_local_ref(defs.get("hash", {}), bom16, crypto_defs)
    hash_alg_node = _resolve_local_ref(
        (hash_node.get("properties") or {}).get("alg", {}), bom16, crypto_defs
    )
    _16_CACHE["hash_algs"] = set(hash_alg_node.get("enum") or [])

    ped_node = _resolve_local_ref(
        (comp_node.get("properties") or {}).get("pedigree", {}), bom16, crypto_defs
    )
    _16_CACHE["pedigree_props"] = set((ped_node.get("properties") or {}).keys())

    mc_node = _resolve_local_ref(defs.get("modelCard", {}), bom16, crypto_defs)
    _16_CACHE["model_card_props"] = set((mc_node.get("properties") or {}).keys())

    ev_node = _resolve_local_ref(defs.get("componentEvidence", {}), bom16, crypto_defs)
    _16_CACHE["evidence_props"] = set((ev_node.get("properties") or {}).keys())

    lic_node = _resolve_local_ref(defs.get("license", {}), bom16, crypto_defs)
    _16_CACHE["license_props"] = set((lic_node.get("properties") or {}).keys())

    lc_node = _resolve_local_ref(defs.get("licenseChoice", {}), bom16, crypto_defs)
    expr_props: set[str] = {"expression", "acknowledgement", "bom-ref"}
    one_of = lc_node.get("oneOf")
    if isinstance(one_of, list) and len(one_of) >= 2 and isinstance(one_of[1], dict):
        expr_items = one_of[1].get("items")
        if isinstance(expr_items, list) and expr_items and isinstance(expr_items[0], dict):
            parsed_expr = set((expr_items[0].get("properties") or {}).keys())
            if parsed_expr:
                expr_props = parsed_expr
    _16_CACHE["license_expr_props"] = expr_props
    return _16_CACHE


def _schema_17_enums() -> dict[str, frozenset[str]]:
    """Load closed positive enum allowlists directly from bundled CycloneDX 1.7/SPDX schemas."""
    if _17_ENUM_CACHE:
        return _17_ENUM_CACHE
    bom17 = json.loads((SCHEMA_DIR / "bom-1.7.schema.json").read_text(encoding="utf-8"))
    cdefs = json.loads((SCHEMA_DIR / "cryptography-defs.schema.json").read_text(encoding="utf-8"))
    spdx = json.loads((SCHEMA_DIR / "spdx.schema.json").read_text(encoding="utf-8"))
    defs = bom17.get("definitions", {})
    comp_props = (defs.get("component", {}) or {}).get("properties", {})
    cp_props = (defs.get("cryptoProperties", {}) or {}).get("properties", {})
    alg_props = (cp_props.get("algorithmProperties", {}) or {}).get("properties", {})
    cert_props = (cp_props.get("certificateProperties", {}) or {}).get("properties", {})
    proto_props = (cp_props.get("protocolProperties", {}) or {}).get("properties", {})
    mat_props = (cp_props.get("relatedCryptoMaterialProperties", {}) or {}).get("properties", {})
    cdefs_defs = cdefs.get("definitions", {})

    cert_state_items = (cert_props.get("certificateState", {}) or {}).get("items", {})
    cert_state_enum = (
        ((cert_state_items.get("oneOf") or [{}])[0].get("properties", {}).get("state", {})).get(
            "enum"
        )
        or []
    )
    cert_ext_items = (cert_props.get("certificateExtensions", {}) or {}).get("items", {})
    common_ext_enum = (
        (
            (cert_ext_items.get("oneOf") or [{}])[0]
            .get("properties", {})
            .get("commonExtensionName", {})
        ).get("enum")
        or []
    )
    mc_props = (defs.get("modelCard", {}) or {}).get("properties", {})
    mc_params = (mc_props.get("modelParameters", {}) or {}).get("properties", {})
    approach_enum = (
        ((mc_params.get("approach", {}) or {}).get("properties", {}).get("type", {})).get("enum")
        or []
    )
    id_ev_props = (defs.get("componentIdentityEvidence", {}) or {}).get("properties", {})
    id_methods = (id_ev_props.get("methods", {}) or {}).get("items", {}).get("properties", {})
    patent_items = (defs.get("patentAssertions", {}) or {}).get("items", {}).get("properties", {})

    _17_ENUM_CACHE.update(
        {
            "component_types": frozenset((comp_props.get("type", {}) or {}).get("enum") or []),
            "component_scopes": frozenset((comp_props.get("scope", {}) or {}).get("enum") or []),
            "asset_types": frozenset((cp_props.get("assetType", {}) or {}).get("enum") or []),
            "alg_primitives": frozenset((alg_props.get("primitive", {}) or {}).get("enum") or []),
            "alg_families": frozenset(
                (cdefs_defs.get("algorithmFamiliesEnum", {}) or {}).get("enum") or []
            ),
            "elliptic_curves": frozenset(
                (cdefs_defs.get("ellipticCurvesEnum", {}) or {}).get("enum") or []
            ),
            "exec_envs": frozenset(
                (alg_props.get("executionEnvironment", {}) or {}).get("enum") or []
            ),
            "impl_platforms": frozenset(
                (alg_props.get("implementationPlatform", {}) or {}).get("enum") or []
            ),
            "cert_levels": frozenset(
                ((alg_props.get("certificationLevel", {}) or {}).get("items", {})).get("enum") or []
            ),
            "cipher_modes": frozenset((alg_props.get("mode", {}) or {}).get("enum") or []),
            "paddings": frozenset((alg_props.get("padding", {}) or {}).get("enum") or []),
            "crypto_functions": frozenset(
                ((alg_props.get("cryptoFunctions", {}) or {}).get("items", {})).get("enum") or []
            ),
            "cert_states": frozenset(cert_state_enum),
            "common_ext_names": frozenset(common_ext_enum),
            "proto_types": frozenset((proto_props.get("type", {}) or {}).get("enum") or []),
            "mat_types": frozenset((mat_props.get("type", {}) or {}).get("enum") or []),
            "mat_states": frozenset((mat_props.get("state", {}) or {}).get("enum") or []),
            "hash_algs": frozenset((defs.get("hash-alg", {}) or {}).get("enum") or []),
            "external_ref_types": frozenset(
                ((defs.get("externalReference", {}) or {}).get("properties", {}).get("type", {}))
                .get("enum")
                or []
            ),
            "spdx_ids": frozenset(spdx.get("enum") or []),
            "license_ack": frozenset(
                (defs.get("licenseAcknowledgementEnumeration", {}) or {}).get("enum") or []
            ),
            "license_types": frozenset(
                (
                    (defs.get("licensing", {}) or {})
                    .get("properties", {})
                    .get("licenseTypes", {})
                    .get("items", {})
                ).get("enum")
                or []
            ),
            "data_types": frozenset(
                ((defs.get("componentData", {}) or {}).get("properties", {}).get("type", {})).get(
                    "enum"
                )
                or []
            ),
            "identity_fields": frozenset((id_ev_props.get("field", {}) or {}).get("enum") or []),
            "identity_techniques": frozenset(
                (id_methods.get("technique", {}) or {}).get("enum") or []
            ),
            "approach_types": frozenset(approach_enum),
            "energy_activities": frozenset(
                (
                    (defs.get("energyConsumption", {}) or {})
                    .get("properties", {})
                    .get("activity", {})
                ).get("enum")
                or []
            ),
            "energy_sources": frozenset(
                (
                    (defs.get("energyProvider", {}) or {})
                    .get("properties", {})
                    .get("energySource", {})
                ).get("enum")
                or []
            ),
            "patent_assertion_types": frozenset(
                (patent_items.get("assertionType", {}) or {}).get("enum") or []
            ),
            "patch_types": frozenset(
                ((defs.get("patch", {}) or {}).get("properties", {}).get("type", {})).get("enum")
                or []
            ),
            "issue_types": frozenset(
                ((defs.get("issue", {}) or {}).get("properties", {}).get("type", {})).get("enum")
                or []
            ),
        }
    )
    return _17_ENUM_CACHE


def _build_validator(spec_version: str) -> Draft7Validator:
    if spec_version not in {"1.6", "1.7"}:
        raise ValueError(f"unsupported CycloneDX spec version: {spec_version!r}")
    bom_schema, registry = _load_schema_bundle(spec_version)
    return Draft7Validator(
        bom_schema,
        registry=registry,
        format_checker=_FORMAT_CHECKER,
    )


def validate_cyclonedx(doc: dict, spec_version: str) -> None:
    """Validate a CycloneDX CBOM strictly against bundled official JSON Schema + formats."""
    validator = _build_validator(spec_version)
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    if errors:
        preview = "; ".join(
            f"{'.'.join(str(p) for p in err.path) or '<root>'}: {err.message}" for err in errors[:5]
        )
        raise ValueError(
            f"CycloneDX {spec_version} schema validation failed ({len(errors)} errors): {preview}"
        )


def _clone_json(obj: object, *, max_depth: int = _MAX_TRANSFORM_DEPTH) -> object:
    """Iteratively deep-copy JSON-compatible objects with strict depth bounding."""
    if not isinstance(obj, (dict, list)):
        return obj
    if max_depth < 0:
        raise ValueError(f"CBOM nesting depth exceeds maximum of {_MAX_TRANSFORM_DEPTH}")
    root: dict | list = {} if isinstance(obj, dict) else []
    stack: list[tuple[dict | list, dict | list, int]] = [(obj, root, 0)]
    while stack:
        src, dst, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"CBOM nesting depth exceeds maximum of {_MAX_TRANSFORM_DEPTH}")
        if isinstance(src, dict) and isinstance(dst, dict):
            for k, v in src.items():
                if isinstance(v, dict):
                    if depth + 1 > max_depth:
                        raise ValueError(
                            f"CBOM nesting depth exceeds maximum of {_MAX_TRANSFORM_DEPTH}"
                        )
                    child_d: dict = {}
                    dst[k] = child_d
                    stack.append((v, child_d, depth + 1))
                elif isinstance(v, list):
                    if depth + 1 > max_depth:
                        raise ValueError(
                            f"CBOM nesting depth exceeds maximum of {_MAX_TRANSFORM_DEPTH}"
                        )
                    child_l: list = []
                    dst[k] = child_l
                    stack.append((v, child_l, depth + 1))
                else:
                    dst[k] = v
        elif isinstance(src, list) and isinstance(dst, list):
            for item in src:
                if isinstance(item, dict):
                    if depth + 1 > max_depth:
                        raise ValueError(
                            f"CBOM nesting depth exceeds maximum of {_MAX_TRANSFORM_DEPTH}"
                        )
                    child_d = {}
                    dst.append(child_d)
                    stack.append((item, child_d, depth + 1))
                elif isinstance(item, list):
                    if depth + 1 > max_depth:
                        raise ValueError(
                            f"CBOM nesting depth exceeds maximum of {_MAX_TRANSFORM_DEPTH}"
                        )
                    child_l = []
                    dst.append(child_l)
                    stack.append((item, child_l, depth + 1))
                else:
                    dst.append(item)
    return root


def _project_hashes_to_16(raw_hashes: list, allowed_algs: set[str], rem_depth: int) -> list[dict]:
    out: list[dict] = []
    for entry in raw_hashes:
        if not isinstance(entry, dict):
            continue
        alg = entry.get("alg")
        if allowed_algs and alg not in allowed_algs:
            continue
        cloned = _clone_json(entry, max_depth=rem_depth)
        if isinstance(cloned, dict):
            out.append(cloned)
    return out


def _project_external_references_to_16(
    raw_exts: list, allow: dict[str, set[str]], rem_depth: int
) -> list[dict]:
    ext_out_list: list[dict] = []
    for ext in raw_exts:
        if not isinstance(ext, dict):
            continue
        ext_out: dict = {}
        for ek, ev in ext.items():
            if ek not in allow["external_ref_props"] or ek == "hashes":
                continue
            ext_out[ek] = _clone_json(ev, max_depth=rem_depth)
        etype = ext_out.get("type")
        if (
            allow["external_ref_types"]
            and etype is not None
            and etype not in allow["external_ref_types"]
        ):
            ext_out["type"] = "other"
        if isinstance(ext.get("hashes"), list):
            kept_ext_hashes = _project_hashes_to_16(ext["hashes"], allow["hash_algs"], rem_depth)
            if kept_ext_hashes:
                ext_out["hashes"] = kept_ext_hashes
        ext_out_list.append(ext_out)
    return ext_out_list


def _project_licenses_to_16(
    raw_licenses: list, allow: dict[str, set[str]], rem_depth: int
) -> list[dict]:
    """Project 1.7 licenseChoice onto valid CycloneDX 1.6 licenseChoice oneOf form."""
    lic_items: list[dict] = []
    expr_items: list[dict] = []
    for entry in raw_licenses:
        if not isinstance(entry, dict):
            continue
        if isinstance(entry.get("license"), dict):
            lic_obj = {
                lk: _clone_json(lv, max_depth=rem_depth)
                for lk, lv in entry["license"].items()
                if lk in allow["license_props"]
            }
            lic_items.append({"license": lic_obj})
        elif isinstance(entry.get("expression"), str):
            expr_obj = {
                ek: _clone_json(ev, max_depth=rem_depth)
                for ek, ev in entry.items()
                if ek in allow["license_expr_props"]
            }
            expr_items.append(expr_obj)
    if lic_items:
        return lic_items
    if expr_items:
        return [expr_items[0]]
    return []


def _project_model_card_to_16(raw_mc: dict, allow: dict[str, set[str]], rem_depth: int) -> dict:
    """Project modelCard to 1.6, stripping 1.7-only keys and projecting energyProvider refs."""
    mc_out: dict = {
        k: _clone_json(v, max_depth=rem_depth)
        for k, v in raw_mc.items()
        if k in allow["model_card_props"]
    }
    considerations = mc_out.get("considerations")
    if not isinstance(considerations, dict):
        return mc_out
    env_cons = considerations.get("environmentalConsiderations")
    if not isinstance(env_cons, dict):
        return mc_out
    consumptions = env_cons.get("energyConsumptions")
    if not isinstance(consumptions, list):
        return mc_out
    for consumption in consumptions:
        if not isinstance(consumption, dict):
            continue
        providers = consumption.get("energyProviders")
        if not isinstance(providers, list):
            continue
        for provider in providers:
            if not isinstance(provider, dict):
                continue
            if isinstance(provider.get("externalReferences"), list):
                provider["externalReferences"] = _project_external_references_to_16(
                    provider["externalReferences"], allow, rem_depth
                )
    return mc_out


def _project_single_component_to_16(comp: dict, allow: dict[str, set[str]], rem_depth: int) -> dict:
    """Project one component dict (excluding nested components/pedigree trees) to 1.6 cleanly."""
    out: dict = {}
    for k, v in comp.items():
        if k in {"components", "pedigree"} or k not in allow["component"]:
            continue
        if k in {
            "cryptoProperties",
            "externalReferences",
            "hashes",
            "licenses",
            "evidence",
            "modelCard",
        }:
            continue
        out[k] = _clone_json(v, max_depth=rem_depth)

    if isinstance(comp.get("hashes"), list):
        kept_hashes = _project_hashes_to_16(comp["hashes"], allow["hash_algs"], rem_depth)
        if kept_hashes:
            out["hashes"] = kept_hashes

    if isinstance(comp.get("externalReferences"), list):
        out["externalReferences"] = _project_external_references_to_16(
            comp["externalReferences"], allow, rem_depth
        )

    if isinstance(comp.get("licenses"), list):
        out["licenses"] = _project_licenses_to_16(comp["licenses"], allow, rem_depth)

    if isinstance(comp.get("evidence"), dict):
        ev_out: dict = {}
        for ek, ev in comp["evidence"].items():
            if ek not in allow["evidence_props"]:
                continue
            if ek == "licenses" and isinstance(ev, list):
                ev_out["licenses"] = _project_licenses_to_16(ev, allow, rem_depth)
            else:
                ev_out[ek] = _clone_json(ev, max_depth=rem_depth)
        out["evidence"] = ev_out

    if isinstance(comp.get("modelCard"), dict):
        out["modelCard"] = _project_model_card_to_16(comp["modelCard"], allow, rem_depth)

    if isinstance(comp.get("pedigree"), dict):
        ped_out: dict = {
            pk: _clone_json(pv, max_depth=rem_depth)
            for pk, pv in comp["pedigree"].items()
            if pk in allow["pedigree_props"] and pk not in _PEDIGREE_COMPONENT_KEYS
        }
        out["pedigree"] = ped_out

    cp = comp.get("cryptoProperties")
    if isinstance(cp, dict):
        cp_out: dict = {}
        for k, v in cp.items():
            if k not in allow["cryptoProperties"]:
                continue
            if k in {
                "certificateProperties",
                "algorithmProperties",
                "protocolProperties",
                "relatedCryptoMaterialProperties",
            }:
                continue
            cp_out[k] = _clone_json(v, max_depth=rem_depth)

        cert = cp.get("certificateProperties")
        if isinstance(cert, dict):
            cert_out: dict = {
                k: _clone_json(v, max_depth=rem_depth)
                for k, v in cert.items()
                if k in allow["certificateProperties"]
            }
            if (
                "certificateFileExtension" in cert
                and "certificateExtension" not in cert_out
                and "certificateExtension" in allow["certificateProperties"]
            ):
                cert_out["certificateExtension"] = _clone_json(
                    cert["certificateFileExtension"], max_depth=rem_depth
                )
            rel_cert = cert.get("relatedCryptographicAssets")
            if isinstance(rel_cert, list):
                fallback_sig_ref: str | None = None
                for entry in rel_cert:
                    if not isinstance(entry, dict):
                        continue
                    ref_val = entry.get("ref")
                    if not isinstance(ref_val, str) or not ref_val:
                        continue
                    rtype = str(entry.get("type") or "")
                    if (
                        rtype == "publicKey"
                        and "subjectPublicKeyRef" not in cert_out
                        and "subjectPublicKeyRef" in allow["certificateProperties"]
                    ):
                        cert_out["subjectPublicKeyRef"] = ref_val
                    elif (
                        rtype == "signatureAlgorithm"
                        and "signatureAlgorithmRef" not in cert_out
                        and "signatureAlgorithmRef" in allow["certificateProperties"]
                    ):
                        cert_out["signatureAlgorithmRef"] = ref_val
                    elif rtype == "algorithm" and fallback_sig_ref is None:
                        fallback_sig_ref = ref_val
                if (
                    fallback_sig_ref is not None
                    and "signatureAlgorithmRef" not in cert_out
                    and "signatureAlgorithmRef" in allow["certificateProperties"]
                ):
                    cert_out["signatureAlgorithmRef"] = fallback_sig_ref
            cp_out["certificateProperties"] = cert_out

        alg = cp.get("algorithmProperties")
        if isinstance(alg, dict):
            alg_out: dict = {
                k: _clone_json(v, max_depth=rem_depth)
                for k, v in alg.items()
                if k in allow["algorithmProperties"]
            }
            if (
                "ellipticCurve" in alg
                and "curve" not in alg_out
                and "curve" in allow["algorithmProperties"]
            ):
                alg_out["curve"] = _clone_json(alg["ellipticCurve"], max_depth=rem_depth)
            prim = alg_out.get("primitive")
            if allow["alg_primitives"] and prim is not None and prim not in allow["alg_primitives"]:
                alg_out["primitive"] = "other"
            cp_out["algorithmProperties"] = alg_out

        proto = cp.get("protocolProperties")
        if isinstance(proto, dict):
            proto_out: dict = {}
            for k, v in proto.items():
                if k not in allow["protocolProperties"] or k == "ikev2TransformTypes":
                    continue
                if k == "cipherSuites":
                    continue
                proto_out[k] = _clone_json(v, max_depth=rem_depth)
            ptype = proto_out.get("type")
            if allow["proto_types"] and ptype is not None and ptype not in allow["proto_types"]:
                proto_out["type"] = "other"
            if isinstance(proto.get("cipherSuites"), list) and allow["cipher_suite_props"]:
                proto_out["cipherSuites"] = [
                    {
                        ck: _clone_json(cv, max_depth=rem_depth)
                        for ck, cv in cs.items()
                        if ck in allow["cipher_suite_props"]
                    }
                    for cs in proto["cipherSuites"]
                    if isinstance(cs, dict)
                ]
            rel_proto = proto.get("relatedCryptographicAssets")
            if isinstance(rel_proto, list) and "cryptoRefArray" in allow["protocolProperties"]:
                existing_refs = list(proto_out.get("cryptoRefArray") or [])
                seen_proto_refs = set(existing_refs)
                for entry in rel_proto:
                    if isinstance(entry, dict):
                        rv = entry.get("ref")
                        if isinstance(rv, str) and rv and rv not in seen_proto_refs:
                            seen_proto_refs.add(rv)
                            existing_refs.append(rv)
                if existing_refs:
                    proto_out["cryptoRefArray"] = existing_refs
            cp_out["protocolProperties"] = proto_out

        mat = cp.get("relatedCryptoMaterialProperties")
        if isinstance(mat, dict):
            mat_out: dict = {
                k: _clone_json(v, max_depth=rem_depth)
                for k, v in mat.items()
                if k in allow["relatedCryptoMaterialProperties"]
            }
            rel_mat = mat.get("relatedCryptographicAssets")
            if (
                isinstance(rel_mat, list)
                and "algorithmRef" not in mat_out
                and "algorithmRef" in allow["relatedCryptoMaterialProperties"]
            ):
                for entry in rel_mat:
                    if not isinstance(entry, dict):
                        continue
                    rv = entry.get("ref")
                    if entry.get("type") == "algorithm" and isinstance(rv, str) and rv:
                        mat_out["algorithmRef"] = rv
                        break
            cp_out["relatedCryptoMaterialProperties"] = mat_out
        out["cryptoProperties"] = cp_out

    return out


def _has_nested_component_trees(comp: dict) -> bool:
    if isinstance(comp.get("components"), list) and comp["components"]:
        return True
    ped = comp.get("pedigree")
    if isinstance(ped, dict):
        return any(isinstance(ped.get(pk), list) and ped[pk] for pk in _PEDIGREE_COMPONENT_KEYS)
    return False


def _project_component_to_16(comp: dict) -> dict:
    """Iterative positive-allowlist projection from CycloneDX 1.7 component to 1.6 schema."""
    if not isinstance(comp, dict):
        raise ValueError(f"component must be an object, got {type(comp).__name__}")
    allow = _schema_16_allowlists()
    root_out = _project_single_component_to_16(comp, allow, _MAX_TRANSFORM_DEPTH)
    stack: list[tuple[dict, dict, int]] = [(comp, root_out, 0)]
    while stack:
        src, dst, depth = stack.pop()
        if depth > _MAX_TRANSFORM_DEPTH:
            raise ValueError(
                f"CBOM component nesting depth exceeds maximum of {_MAX_TRANSFORM_DEPTH}"
            )
        rem = _MAX_TRANSFORM_DEPTH - (depth + 1)

        subs = src.get("components")
        if isinstance(subs, list):
            if subs and depth + 1 > _MAX_TRANSFORM_DEPTH:
                raise ValueError(
                    f"CBOM component nesting depth exceeds maximum of {_MAX_TRANSFORM_DEPTH}"
                )
            proj_subs: list[dict] = []
            for sub in subs:
                if not isinstance(sub, dict):
                    continue
                sub_out = _project_single_component_to_16(sub, allow, rem)
                proj_subs.append(sub_out)
                if _has_nested_component_trees(sub):
                    stack.append((sub, sub_out, depth + 1))
            dst["components"] = proj_subs

        src_ped = src.get("pedigree")
        if isinstance(src_ped, dict):
            dst_ped = dst.setdefault("pedigree", {})
            for pk in _PEDIGREE_COMPONENT_KEYS:
                ped_subs = src_ped.get(pk)
                if not isinstance(ped_subs, list):
                    continue
                if ped_subs and depth + 1 > _MAX_TRANSFORM_DEPTH:
                    raise ValueError(
                        f"CBOM component nesting depth exceeds maximum of {_MAX_TRANSFORM_DEPTH}"
                    )
                proj_ped_subs: list[dict] = []
                for sub in ped_subs:
                    if not isinstance(sub, dict):
                        continue
                    sub_out = _project_single_component_to_16(sub, allow, rem)
                    proj_ped_subs.append(sub_out)
                    if _has_nested_component_trees(sub):
                        stack.append((sub, sub_out, depth + 1))
                dst_ped[pk] = proj_ped_subs
    return root_out


def _rewrite_bom_refs(obj: object, ref_map: dict[str, str]) -> object:
    """Iteratively rewrite intra-CBOM bom-ref links with deep-copy isolation and depth bounding."""
    if not isinstance(obj, (dict, list)):
        return obj
    root: dict | list = {} if isinstance(obj, dict) else []
    # Stack frame: (src_container, dst_container, depth, parent_key)
    stack: list[tuple[dict | list, dict | list, int, str]] = [(obj, root, 0, "")]
    while stack:
        src, dst, depth, parent_key = stack.pop()
        if depth > _MAX_TRANSFORM_DEPTH:
            raise ValueError(f"CBOM nesting depth exceeds maximum of {_MAX_TRANSFORM_DEPTH}")
        if isinstance(src, dict) and isinstance(dst, dict):
            for k, v in src.items():
                if (
                    k in _SINGLE_REF_KEYS
                    or (parent_key == _IKEV2_ITEM_PARENT_KEY and k == "algorithm")
                ) and isinstance(v, str):
                    dst[k] = ref_map.get(v, v)
                elif (
                    k in _ARRAY_REF_KEYS
                    or (parent_key == "ikev2TransformTypes" and k in _IKEV2_REF_KEYS)
                ) and isinstance(v, list):
                    if depth + 1 > _MAX_TRANSFORM_DEPTH:
                        raise ValueError(
                            f"CBOM nesting depth exceeds maximum of {_MAX_TRANSFORM_DEPTH}"
                        )
                    child_parent = (
                        _IKEV2_ITEM_PARENT_KEY
                        if (parent_key == "ikev2TransformTypes" and k in _IKEV2_REF_KEYS)
                        else k
                    )
                    mapped_list: list = []
                    for item in v:
                        if isinstance(item, str):
                            mapped_list.append(ref_map.get(item, item))
                        elif isinstance(item, dict):
                            if depth + 2 > _MAX_TRANSFORM_DEPTH:
                                raise ValueError(
                                    f"CBOM nesting depth exceeds maximum of {_MAX_TRANSFORM_DEPTH}"
                                )
                            child_d: dict = {}
                            mapped_list.append(child_d)
                            stack.append((item, child_d, depth + 2, child_parent))
                        elif isinstance(item, list):
                            if depth + 2 > _MAX_TRANSFORM_DEPTH:
                                raise ValueError(
                                    f"CBOM nesting depth exceeds maximum of {_MAX_TRANSFORM_DEPTH}"
                                )
                            child_l: list = []
                            mapped_list.append(child_l)
                            stack.append((item, child_l, depth + 2, child_parent))
                        else:
                            mapped_list.append(item)
                    dst[k] = mapped_list
                elif isinstance(v, dict):
                    if depth + 1 > _MAX_TRANSFORM_DEPTH:
                        raise ValueError(
                            f"CBOM nesting depth exceeds maximum of {_MAX_TRANSFORM_DEPTH}"
                        )
                    child_d = {}
                    dst[k] = child_d
                    stack.append((v, child_d, depth + 1, k))
                elif isinstance(v, list):
                    if depth + 1 > _MAX_TRANSFORM_DEPTH:
                        raise ValueError(
                            f"CBOM nesting depth exceeds maximum of {_MAX_TRANSFORM_DEPTH}"
                        )
                    child_l = []
                    dst[k] = child_l
                    stack.append((v, child_l, depth + 1, k))
                else:
                    dst[k] = v
        elif isinstance(src, list) and isinstance(dst, list):
            for item in src:
                if isinstance(item, dict):
                    if depth + 1 > _MAX_TRANSFORM_DEPTH:
                        raise ValueError(
                            f"CBOM nesting depth exceeds maximum of {_MAX_TRANSFORM_DEPTH}"
                        )
                    child_d = {}
                    dst.append(child_d)
                    stack.append((item, child_d, depth + 1, parent_key))
                elif isinstance(item, list):
                    if depth + 1 > _MAX_TRANSFORM_DEPTH:
                        raise ValueError(
                            f"CBOM nesting depth exceeds maximum of {_MAX_TRANSFORM_DEPTH}"
                        )
                    child_l = []
                    dst.append(child_l)
                    stack.append((item, child_l, depth + 1, parent_key))
                else:
                    dst.append(item)
    return root


def _redact_ref_str(val: str, redactor, valid_refs: AbstractSet[str] | None) -> str:
    if not val:
        return val
    if valid_refs is not None and val in valid_refs:
        return val
    return f"cbom:{redactor.token(val)}"


def _redact_iri_str(val: str, redactor) -> str:
    return f"https://redacted.local/{redactor.token(val)}" if val else val


def _redact_email_str(val: str, redactor) -> str:
    return f"{redactor.token(val)}@redacted.local" if val else val


def _redact_omnibor_str(val: str, redactor) -> str:
    if not val:
        return val
    digest = hashlib.sha256(redactor.token(val).encode("ascii")).hexdigest()
    return f"gitoid:blob:sha256:{digest}"


def _redact_swhid_str(val: str, redactor) -> str:
    if not val:
        return val
    digest = hashlib.sha256(redactor.token(val).encode("ascii")).hexdigest()[:40]
    return f"swh:1:cnt:{digest}"


def _is_pure_spdx_expression(expr: str, spdx_ids: frozenset[str]) -> bool:
    tokens = _SPDX_TOKEN_RE.findall(expr.strip())
    if not tokens:
        return False
    has_license = False
    for tok in tokens:
        if tok in {"(", ")", "AND", "OR"}:
            continue
        base = tok[:-1] if tok.endswith("+") else tok
        if base in spdx_ids:
            has_license = True
            continue
        return False
    return has_license


_CHILD_DICT_CTX: dict[tuple[str, str], str] = {
    ("component", "pedigree"): "pedigree",
    ("component", "cryptoProperties"): "cryptoProperties",
    ("component", "evidence"): "evidence",
    ("component", "supplier"): "orgEntity",
    ("component", "manufacturer"): "orgEntity",
    ("component", "modelCard"): "modelCard",
    ("component", "swid"): "swid",
    ("component", "releaseNotes"): "releaseNotes",
    ("orgEntity", "address"): "address",
    ("orgOrContact", "address"): "address",
    ("licenseChoiceItem", "license"): "license",
    ("licenseChoiceItem", "licensing"): "licensing",
    ("license", "text"): "attachment",
    ("license", "licensing"): "licensing",
    ("expressionDetail", "text"): "attachment",
    ("licensing", "licensor"): "party",
    ("licensing", "licensee"): "party",
    ("licensing", "purchaser"): "party",
    ("party", "organization"): "orgEntity",
    ("party", "individual"): "contact",
    ("govParty", "organization"): "orgEntity",
    ("govParty", "contact"): "contact",
    ("evidence", "callstack"): "callstack",
    ("evidence", "identity"): "identityEvidence",
    ("commit", "author"): "identifiableAction",
    ("commit", "committer"): "identifiableAction",
    ("patch", "diff"): "diff",
    ("diff", "text"): "attachment",
    ("issue", "source"): "issueSource",
    ("componentData", "contents"): "dataContents",
    ("componentData", "graphics"): "graphicsCollection",
    ("componentData", "governance"): "dataGovernance",
    ("dataContents", "attachment"): "attachment",
    ("graphic", "image"): "attachment",
    ("modelCard", "modelParameters"): "modelParameters",
    ("modelCard", "quantitativeAnalysis"): "quantitativeAnalysis",
    ("modelCard", "considerations"): "considerations",
    ("modelParameters", "approach"): "approach",
    ("quantitativeAnalysis", "graphics"): "graphicsCollection",
    ("considerations", "environmentalConsiderations"): "envConsiderations",
    ("energyConsumption", "activityEnergyCost"): "energyMeasure",
    ("energyConsumption", "co2CostEquivalent"): "co2Measure",
    ("energyConsumption", "co2CostOffset"): "co2Measure",
    ("energyProvider", "organization"): "orgEntity",
    ("energyProvider", "energyProvided"): "energyMeasure",
    ("swid", "text"): "attachment",
    ("releaseNoteItem", "text"): "attachment",
    ("patentAssertion", "asserter"): "orgOrContact",
    ("cryptoProperties", "algorithmProperties"): "algorithmProperties",
    ("cryptoProperties", "certificateProperties"): "certificateProperties",
    ("cryptoProperties", "protocolProperties"): "protocolProperties",
    ("cryptoProperties", "relatedCryptoMaterialProperties"): "relatedCryptoMaterialProperties",
    ("certificateProperties", "fingerprint"): "hash",
    ("protocolProperties", "ikev2TransformTypes"): "ikev2",
    ("relatedCryptoMaterialProperties", "securedBy"): "securedBy",
    ("relatedCryptoMaterialProperties", "fingerprint"): "hash",
}

_CHILD_LIST_OBJ_CTX: dict[tuple[str, str], str] = {
    ("component", "components"): "component",
    ("component", "hashes"): "hash",
    ("component", "properties"): "property",
    ("component", "externalReferences"): "externalReference",
    ("component", "licenses"): "licenseChoiceItem",
    ("component", "authors"): "contact",
    ("component", "data"): "componentData",
    ("component", "patentAssertions"): "patentAssertion",
    ("orgEntity", "contact"): "contact",
    ("orgOrContact", "contact"): "contact",
    ("externalReference", "hashes"): "hash",
    ("externalReference", "properties"): "property",
    ("licenseChoiceItem", "expressionDetails"): "expressionDetail",
    ("licenseChoiceItem", "properties"): "property",
    ("license", "properties"): "property",
    ("evidence", "occurrences"): "occurrence",
    ("evidence", "identity"): "identityEvidence",
    ("evidence", "licenses"): "licenseChoiceItem",
    ("callstack", "frames"): "frame",
    ("identityEvidence", "methods"): "identityMethod",
    ("pedigree", "ancestors"): "component",
    ("pedigree", "descendants"): "component",
    ("pedigree", "variants"): "component",
    ("pedigree", "commits"): "commit",
    ("pedigree", "patches"): "patch",
    ("patch", "resolves"): "issue",
    ("dataContents", "properties"): "property",
    ("graphicsCollection", "collection"): "graphic",
    ("dataGovernance", "custodians"): "govParty",
    ("dataGovernance", "stewards"): "govParty",
    ("dataGovernance", "owners"): "govParty",
    ("modelCard", "properties"): "property",
    ("modelParameters", "datasets"): "datasetItem",
    ("envConsiderations", "energyConsumptions"): "energyConsumption",
    ("envConsiderations", "properties"): "property",
    ("energyConsumption", "energyProviders"): "energyProvider",
    ("energyConsumption", "properties"): "property",
    ("energyProvider", "externalReferences"): "externalReference",
    ("releaseNotes", "resolves"): "issue",
    ("releaseNotes", "notes"): "releaseNoteItem",
    ("releaseNotes", "properties"): "property",
    ("certificateProperties", "certificateState"): "certState",
    ("certificateProperties", "certificateExtensions"): "certExtension",
    ("certificateProperties", "relatedCryptographicAssets"): "relCryptoAsset",
    ("protocolProperties", "cipherSuites"): "cipherSuite",
    ("protocolProperties", "relatedCryptographicAssets"): "relCryptoAsset",
    ("relatedCryptoMaterialProperties", "relatedCryptographicAssets"): "relCryptoAsset",
}

_DATETIME_KEYS_BY_CTX: dict[str, frozenset[str]] = {
    "certificateProperties": frozenset(
        {
            "notValidBefore",
            "notValidAfter",
            "creationDate",
            "activationDate",
            "deactivationDate",
            "revocationDate",
            "destructionDate",
        }
    ),
    "relatedCryptoMaterialProperties": frozenset(
        {"creationDate", "activationDate", "updateDate", "expirationDate"}
    ),
    "licensing": frozenset({"expiration", "lastRenewal"}),
    "identifiableAction": frozenset({"timestamp"}),
    "releaseNotes": frozenset({"timestamp"}),
}

_IRI_STR_KEYS: frozenset[tuple[str, str]] = frozenset(
    {
        ("externalReference", "url"),
        ("license", "url"),
        ("expressionDetail", "url"),
        ("commit", "url"),
        ("diff", "url"),
        ("issueSource", "url"),
        ("dataContents", "url"),
        ("swid", "url"),
        ("releaseNotes", "featuredImage"),
        ("releaseNotes", "socialImage"),
    }
)

_BOM_REF_CTXS: frozenset[str] = frozenset(
    {
        "orgEntity",
        "orgOrContact",
        "contact",
        "address",
        "licenseChoiceItem",
        "license",
        "expressionDetail",
        "occurrence",
        "componentData",
        "modelCard",
        "energyProvider",
        "patentAssertion",
    }
)


def _redact_oid_str(val: str, redactor) -> str:
    """Scrub private IANA PEN OIDs via redactor.oid while preserving optional urn:oid:/oid:."""
    s = val.strip()
    low = s.lower()
    prefix = ""
    body = s
    if low.startswith("urn:oid:"):
        prefix = s[:8]
        body = s[8:]
    elif low.startswith("oid:"):
        prefix = s[:4]
        body = s[4:]
    return f"{prefix}{redactor.oid(body)}"


def _redact_sha256_value(val: str, redactor) -> str:
    if redactor is None or not val:
        return val
    s = val.strip()
    if s.lower().startswith("sha256:"):
        body = s[7:]
        if len(body) == 64 and all(c in "0123456789abcdefABCDEF" for c in body):
            return redactor.sha256_digest(f"sha256:{body}")
    if _HASH_CONTENT_RE.match(s):
        return redactor.hex_digest(s)
    return redactor.token(val)


def _redact_ssh_fp_value(val: str, redactor) -> str:
    if redactor is None or not val:
        return val
    s = val.strip()
    if s.startswith("SHA256:"):
        return redactor.ssh_fingerprint(s)
    if s.lower().startswith("sha256:"):
        body = s[7:]
        if len(body) == 64 and all(c in "0123456789abcdefABCDEF" for c in body):
            return redactor.sha256_digest(f"sha256:{body}")
    if len(s) == 64 and all(c in "0123456789abcdefABCDEF" for c in s):
        return redactor.hex_digest(s)
    return redactor.token(val)


def _redact_cert_extension_obj(ext: dict, redactor, enums: dict[str, frozenset[str]]) -> None:
    """Redact CycloneDX 1.7 certificateExtension entries while scrubbing private PEN OIDs."""
    if "commonExtensionName" in ext:
        common_name = ext.get("commonExtensionName")
        if (
            not isinstance(common_name, str)
            or not common_name
            or common_name not in enums["common_ext_names"]
        ):
            cval = ext.get("commonExtensionValue")
            raw_name = (
                common_name
                if isinstance(common_name, str) and common_name
                else str(common_name or "extension")
            )
            ext.clear()
            ext["customExtensionName"] = redactor.token(raw_name)
            if cval is not None and str(cval) != "":
                ext["customExtensionValue"] = redactor.token(str(cval))
            return

        cval = ext.get("commonExtensionValue")
        if isinstance(cval, str) and cval:
            cs = cval.strip()
            if common_name == "extendedKeyUsage":
                parts = [p.strip() for p in cs.split(",") if p.strip()]
                red_parts = []
                for p in parts:
                    if p in _SAFE_EKU_NAMES:
                        red_parts.append(p)
                    elif _PURE_OID_RE.match(p):
                        red_parts.append(_redact_oid_str(p, redactor))
                    else:
                        red_parts.append(redactor.token(p))
                ext["commonExtensionValue"] = (
                    ", ".join(red_parts) if red_parts else redactor.token(cval)
                )
            elif common_name == "certificatePolicies":
                parts = [p.strip() for p in cs.split(",") if p.strip()]
                red_parts = [
                    _redact_oid_str(p, redactor) if _PURE_OID_RE.match(p) else redactor.token(p)
                    for p in parts
                ]
                ext["commonExtensionValue"] = (
                    ", ".join(red_parts) if red_parts else redactor.token(cval)
                )
            elif common_name == "keyUsage":
                parts = [p.strip() for p in cs.split(",") if p.strip()]
                red_parts = [
                    p if p in _SAFE_KEY_USAGE_NAMES else redactor.token(p) for p in parts
                ]
                ext["commonExtensionValue"] = (
                    ", ".join(red_parts) if red_parts else redactor.token(cval)
                )
            elif common_name == "basicConstraints":
                low = re.sub(r"\s+", "", cs.lower())
                if low in {"ca:true", "ca=true"}:
                    ext["commonExtensionValue"] = "CA:TRUE"
                elif low in {"ca:false", "ca=false"}:
                    ext["commonExtensionValue"] = "CA:FALSE"
                else:
                    ext["commonExtensionValue"] = redactor.token(cval)
            else:
                ext["commonExtensionValue"] = redactor.token(cval)

    custom_name = ext.get("customExtensionName")
    if isinstance(custom_name, str) and custom_name:
        xs = custom_name.strip()
        ext["customExtensionName"] = (
            _redact_oid_str(xs, redactor) if _PURE_OID_RE.match(xs) else redactor.token(custom_name)
        )
    custom_val = ext.get("customExtensionValue")
    if isinstance(custom_val, str) and custom_val:
        ext["customExtensionValue"] = redactor.token(custom_val)

    for extra_k, extra_v in list(ext.items()):
        if (
            extra_k
            not in {
                "commonExtensionName",
                "commonExtensionValue",
                "customExtensionName",
                "customExtensionValue",
            }
            and isinstance(extra_v, str)
            and extra_v
        ):
            ext[extra_k] = redactor.token(extra_v)


def _redact_property_obj(prop: dict, redactor, enums: dict[str, frozenset[str]]) -> None:
    raw_name = prop.get("name")
    pname_l = raw_name.strip().lower() if isinstance(raw_name, str) else ""
    if isinstance(raw_name, str) and raw_name and pname_l not in _SAFE_PROPERTY_NAMES:
        prop["name"] = f"redacted:{redactor.token(raw_name)}"
    pval = prop.get("value")
    if isinstance(pval, str) and pval:
        s = pval.strip()
        if pname_l in {"path", "location", "file"}:
            prop["value"] = redactor.path(pval)
        elif pname_l in _SHA256_PROP_NAMES:
            prop["value"] = _redact_sha256_value(pval, redactor)
        elif pname_l in _SSH_FP_PROP_NAMES:
            prop["value"] = _redact_ssh_fp_value(pval, redactor)
        elif pname_l in _SERIAL_PROP_NAMES:
            prop["value"] = redactor.serial_hex(pval)
        elif pname_l in _OID_PROP_NAMES:
            prop["value"] = (
                _redact_oid_str(s, redactor) if _PURE_OID_RE.match(s) else redactor.token(pval)
            )
        elif not (
            (pname_l in {"version", "specversion"} and _STRICT_NUM_VERSION_RE.match(s))
            or (pname_l == "algorithmfamily" and s in enums["alg_families"])
        ):
            prop["value"] = redactor.token(pval)
    for extra_k, extra_v in list(prop.items()):
        if extra_k not in {"name", "value"} and isinstance(extra_v, str) and extra_v:
            prop[extra_k] = redactor.token(extra_v)


def _redact_attachment_obj(att: dict, redactor) -> None:
    enc = att.get("encoding")
    is_b64 = enc == "base64"
    if isinstance(enc, str) and enc and not is_b64:
        att["encoding"] = redactor.token(enc)
    ctype = att.get("contentType")
    if isinstance(ctype, str) and ctype and ctype.strip().lower() not in _SAFE_MIME_TYPES:
        att["contentType"] = "application/octet-stream" if is_b64 else "text/plain"
    content = att.get("content")
    if isinstance(content, str) and content:
        tok = redactor.token(content)
        att["content"] = (
            base64.b64encode(tok.encode("ascii")).decode("ascii") if is_b64 else tok
        )
    for extra_k, extra_v in list(att.items()):
        if (
            extra_k not in {"encoding", "contentType", "content"}
            and isinstance(extra_v, str)
            and extra_v
        ):
            att[extra_k] = redactor.token(extra_v)


def _redact_str_field(
    ctx: str,
    key: str,
    val: str,
    depth: int,
    redactor,
    valid_refs: AbstractSet[str] | None,
    enums: dict[str, frozenset[str]],
) -> str:
    """Closed positive allowlist string redactor: only audited technical/enum values pass."""
    if not val:
        return val
    s = val.strip()

    if key == "bom-ref":
        if ctx == "component":
            if depth == 0 and valid_refs is not None and val in valid_refs:
                return val
            return f"cbom:{redactor.token(val)}"
        if ctx in _BOM_REF_CTXS:
            return f"cbom:{redactor.token(val)}"
        return f"cbom:{redactor.token(val)}"

    if (ctx, key) in _IRI_STR_KEYS:
        return _redact_iri_str(val, redactor)

    if key == "email" and ctx in {"contact", "orgOrContact", "identifiableAction"}:
        return _redact_email_str(val, redactor)

    if key in _DATETIME_KEYS_BY_CTX.get(ctx, ()):
        return (
            redactor.coarsen_date(val) if _check_rfc3339_datetime(val) else "1970-01-01T00:00:00Z"
        )

    if ctx == "component":
        if key == "type" and val in enums["component_types"]:
            return val
        if key == "scope" and val in enums["component_scopes"]:
            return val
        if key == "mime-type":
            return val if s.lower() in _SAFE_MIME_TYPES else "application/octet-stream"
        if key == "version" and _STRICT_NUM_VERSION_RE.match(s):
            return val
        if key == "purl":
            return f"pkg:generic/{redactor.token(val)}"
        if key == "cpe":
            return f"cpe:2.3:a:redacted:{redactor.token(val)}:*:*:*:*:*:*:*:*"
        return redactor.token(val)

    if ctx == "hash":
        if key == "alg" and val in enums["hash_algs"]:
            return val
        if key == "content" and _HASH_CONTENT_RE.match(val):
            return redactor.hex_digest(val)
        return redactor.token(val)

    if ctx == "externalReference" and key == "type" and val in enums["external_ref_types"]:
        return val

    if ctx == "licenseChoiceItem":
        if key == "acknowledgement" and val in enums["license_ack"]:
            return val
        if key == "expression":
            if _is_pure_spdx_expression(val, enums["spdx_ids"]):
                return val
            return f"LicenseRef-{redactor.token(val)}"
        return redactor.token(val)

    if ctx == "license":
        if key == "id" and val in enums["spdx_ids"]:
            return val
        if key == "acknowledgement" and val in enums["license_ack"]:
            return val
        return redactor.token(val)

    if ctx == "expressionDetail" and key == "licenseIdentifier":
        return val if val in enums["spdx_ids"] else f"LicenseRef-{redactor.token(val)}"

    if ctx == "occurrence" and key == "location":
        return redactor.path(val)

    if ctx == "frame" and key == "fullFilename":
        return redactor.path(val)

    if ctx == "identityEvidence" and key == "field" and val in enums["identity_fields"]:
        return val

    if ctx == "identityMethod" and key == "technique" and val in enums["identity_techniques"]:
        return val

    if ctx == "patch" and key == "type" and val in enums["patch_types"]:
        return val

    if ctx == "issue" and key == "type" and val in enums["issue_types"]:
        return val

    if ctx == "componentData" and key == "type" and val in enums["data_types"]:
        return val

    if ctx == "datasetRef" and key == "ref":
        return f"cbom:{redactor.token(val)}"

    if ctx == "approach" and key == "type" and val in enums["approach_types"]:
        return val

    if ctx == "energyConsumption" and key == "activity" and val in enums["energy_activities"]:
        return val

    if ctx == "energyProvider" and key == "energySource" and val in enums["energy_sources"]:
        return val

    if ctx == "energyMeasure" and key == "unit" and val == "kWh":
        return val

    if ctx == "co2Measure" and key == "unit" and val == "tCO2eq":
        return val

    if ctx == "swid" and key == "version" and _STRICT_NUM_VERSION_RE.match(s):
        return val

    if ctx == "releaseNotes" and key == "type" and val in _SAFE_RELEASE_TYPES:
        return val

    if ctx == "releaseNoteItem" and key == "locale":
        return val if _LOCALE_RE.match(val) else "en"

    if ctx == "patentAssertion":
        if key == "assertionType" and val in enums["patent_assertion_types"]:
            return val
        if key == "asserter":
            return _redact_ref_str(val, redactor, valid_refs)
        return redactor.token(val)

    if ctx == "cryptoProperties":
        if key == "assetType" and val in enums["asset_types"]:
            return val
        if key == "oid" and _PURE_OID_RE.match(s):
            return _redact_oid_str(s, redactor)
        return redactor.token(val)

    if ctx == "algorithmProperties":
        if key == "primitive" and val in enums["alg_primitives"]:
            return val
        if key == "algorithmFamily" and val in enums["alg_families"]:
            return val
        if key == "ellipticCurve" and val in enums["elliptic_curves"]:
            return val
        if key == "curve" and (val in enums["elliptic_curves"] or val in _SAFE_CURVE_ALIASES):
            return val
        if key == "parameterSetIdentifier" and _SAFE_PARAM_SET_RE.match(s):
            return val
        if key == "executionEnvironment" and val in enums["exec_envs"]:
            return val
        if key == "implementationPlatform" and val in enums["impl_platforms"]:
            return val
        if key == "mode" and val in enums["cipher_modes"]:
            return val
        if key == "padding" and val in enums["paddings"]:
            return val
        return redactor.token(val)

    if ctx == "certificateProperties":
        if key == "serialNumber":
            return redactor.serial_hex(val)
        if key in {"signatureAlgorithmRef", "subjectPublicKeyRef"}:
            return _redact_ref_str(val, redactor, valid_refs)
        if key == "certificateFormat" and s in _SAFE_CERT_FORMATS:
            return val
        if key in {"certificateExtension", "certificateFileExtension"} and (
            s.lower() in _SAFE_CERT_EXTS
        ):
            return val
        return redactor.token(val)

    if ctx == "certState" and key == "state" and val in enums["cert_states"]:
        return val

    if ctx == "certExtension" and key == "commonExtensionName" and val in enums["common_ext_names"]:
        return val

    if ctx == "relCryptoAsset":
        if key == "type" and val in _SAFE_REL_ASSET_TYPES:
            return val
        if key == "ref":
            return _redact_ref_str(val, redactor, valid_refs)
        return redactor.token(val)

    if ctx == "protocolProperties":
        if key == "type" and val in enums["proto_types"]:
            return val
        if key == "version" and _STRICT_NUM_VERSION_RE.match(s):
            return val
        return redactor.token(val)

    if ctx == "cipherSuite" and key == "name" and s in KNOWN_TLS_CIPHERS:
        return val

    if ctx == "ikev2Item" and key == "algorithm":
        return _redact_ref_str(val, redactor, valid_refs)

    if ctx == "relatedCryptoMaterialProperties":
        if key == "type" and val in enums["mat_types"]:
            return val
        if key == "state" and val in enums["mat_states"]:
            return val
        if key == "algorithmRef":
            return _redact_ref_str(val, redactor, valid_refs)
        if key == "format" and s.upper() in _SAFE_MAT_FORMATS:
            return val
        return redactor.token(val)

    if ctx == "securedBy":
        if key == "algorithmRef":
            return _redact_ref_str(val, redactor, valid_refs)
        if key == "mechanism" and s in _SAFE_SECURED_BY_MECHANISMS:
            return val
        return redactor.token(val)

    return redactor.token(val)


def _redact_string_list(
    ctx: str,
    key: str,
    items: list,
    redactor,
    valid_refs: AbstractSet[str] | None,
    enums: dict[str, frozenset[str]],
) -> list | None:
    """Handle schema-specific string arrays; return None to fall through to default-deny walk."""
    if ctx == "component" and key == "omniborId":
        return [_redact_omnibor_str(x, redactor) if isinstance(x, str) else x for x in items]
    if ctx == "component" and key == "swhid":
        return [_redact_swhid_str(x, redactor) if isinstance(x, str) else x for x in items]
    if (ctx in {"orgEntity", "orgOrContact"} and key == "url") or (
        ctx == "issue" and key == "references"
    ):
        return [_redact_iri_str(x, redactor) if isinstance(x, str) else x for x in items]
    if ctx == "identityEvidence" and key == "tools":
        return [f"cbom:{redactor.token(x)}" if isinstance(x, str) and x else x for x in items]
    if ctx == "patentAssertion" and key == "patentRefs":
        return [
            _redact_ref_str(x, redactor, valid_refs) if isinstance(x, str) else x for x in items
        ]
    if ctx == "algorithmProperties" and key == "certificationLevel":
        return [
            x if (isinstance(x, str) and x in enums["cert_levels"]) else (
                redactor.token(x) if isinstance(x, str) and x else x
            )
            for x in items
        ]
    if ctx == "algorithmProperties" and key == "cryptoFunctions":
        return [
            x if (isinstance(x, str) and x in enums["crypto_functions"]) else (
                redactor.token(x) if isinstance(x, str) and x else x
            )
            for x in items
        ]
    if ctx == "licensing" and key == "licenseTypes":
        return [
            x if (isinstance(x, str) and x in enums["license_types"]) else (
                redactor.token(x) if isinstance(x, str) and x else x
            )
            for x in items
        ]
    if (ctx == "protocolProperties" and key == "cryptoRefArray") or (
        ctx == "cipherSuite" and key == "algorithms"
    ):
        return [
            _redact_ref_str(x, redactor, valid_refs) if isinstance(x, str) else x for x in items
        ]
    if ctx == "cipherSuite" and key == "identifiers":
        return [
            x if (isinstance(x, str) and _SAFE_CIPHER_ID_RE.match(x.strip())) else (
                redactor.token(x) if isinstance(x, str) and x else x
            )
            for x in items
        ]
    if ctx == "cipherSuite" and key in {"tlsGroups", "tlsSignatureSchemes"}:
        return [
            x if (isinstance(x, str) and x.strip() in _SAFE_TLS_GROUPS_SIGS) else (
                redactor.token(x) if isinstance(x, str) and x else x
            )
            for x in items
        ]
    return None


def _redact_imported_component(
    comp: dict, redactor, *, valid_refs: AbstractSet[str] | None = None
) -> dict:
    """Iteratively redact an imported CycloneDX component using a closed positive allowlist."""
    cloned = _clone_json(comp)
    if not isinstance(cloned, dict):
        raise ValueError(f"component must be an object, got {type(comp).__name__}")
    enums = _schema_17_enums()

    # Stack frames: (container, schema_ctx, component_depth, container_depth)
    stack: list[tuple[dict | list, str, int, int]] = [(cloned, "component", 0, 0)]
    while stack:
        node, ctx, comp_depth, depth = stack.pop()
        if depth > _MAX_TRANSFORM_DEPTH:
            raise ValueError(
                f"CBOM component nesting depth exceeds maximum of {_MAX_TRANSFORM_DEPTH}"
            )

        if isinstance(node, list):
            for idx, item in enumerate(node):
                if isinstance(item, str):
                    if item:
                        node[idx] = redactor.token(item)
                elif isinstance(item, (dict, list)):
                    if depth + 1 > _MAX_TRANSFORM_DEPTH:
                        raise ValueError(
                            "CBOM component nesting depth exceeds maximum of "
                            f"{_MAX_TRANSFORM_DEPTH}"
                        )
                    stack.append((item, "generic", comp_depth, depth + 1))
            continue

        if ctx == "component":
            node.pop("signature", None)
            if not isinstance(node.get("name"), str) or not node["name"]:
                node["name"] = redactor.token("asset")

        if ctx == "property":
            _redact_property_obj(node, redactor, enums)
            continue

        if ctx == "certExtension":
            _redact_cert_extension_obj(node, redactor, enums)
            continue

        if ctx == "attachment":
            _redact_attachment_obj(node, redactor)
            continue

        if ctx in {"relatedCryptoMaterialProperties", "certificateProperties"}:
            node.pop("value", None)

        for k, v in list(node.items()):
            if isinstance(v, str):
                node[k] = _redact_str_field(
                    ctx, k, v, comp_depth, redactor, valid_refs, enums
                )
            elif isinstance(v, dict):
                if depth + 1 > _MAX_TRANSFORM_DEPTH:
                    raise ValueError(
                        f"CBOM component nesting depth exceeds maximum of {_MAX_TRANSFORM_DEPTH}"
                    )
                child_ctx = _CHILD_DICT_CTX.get((ctx, k), "generic")
                stack.append((v, child_ctx, comp_depth, depth + 1))
            elif isinstance(v, list):
                if ctx == "ikev2" and k in _IKEV2_REF_KEYS:
                    if depth + 1 > _MAX_TRANSFORM_DEPTH:
                        raise ValueError(
                            "CBOM component nesting depth exceeds maximum of "
                            f"{_MAX_TRANSFORM_DEPTH}"
                        )
                    for idx, item in enumerate(v):
                        if isinstance(item, str):
                            v[idx] = _redact_ref_str(item, redactor, valid_refs)
                        elif isinstance(item, dict):
                            stack.append((item, "ikev2Item", comp_depth, depth + 1))
                        elif isinstance(item, list):
                            stack.append((item, "generic", comp_depth, depth + 1))
                    continue

                mapped_strs = _redact_string_list(ctx, k, v, redactor, valid_refs, enums)
                if mapped_strs is not None:
                    node[k] = mapped_strs
                    continue

                list_obj_ctx = _CHILD_LIST_OBJ_CTX.get((ctx, k))
                if list_obj_ctx is not None:
                    if v and depth + 1 > _MAX_TRANSFORM_DEPTH:
                        raise ValueError(
                            "CBOM component nesting depth exceeds maximum of "
                            f"{_MAX_TRANSFORM_DEPTH}"
                        )
                    next_comp_depth = (
                        comp_depth + 1 if list_obj_ctx == "component" else comp_depth
                    )
                    for idx, item in enumerate(v):
                        if isinstance(item, dict):
                            item_ctx = list_obj_ctx
                            if item_ctx == "datasetItem":
                                item_ctx = "datasetRef" if "ref" in item else "componentData"
                            stack.append((item, item_ctx, next_comp_depth, depth + 1))
                        elif isinstance(item, str):
                            if item:
                                v[idx] = redactor.token(item)
                        elif isinstance(item, list):
                            stack.append((item, "generic", comp_depth, depth + 1))
                    continue

                if v and depth + 1 > _MAX_TRANSFORM_DEPTH:
                    raise ValueError(
                        f"CBOM component nesting depth exceeds maximum of {_MAX_TRANSFORM_DEPTH}"
                    )
                stack.append((v, "generic", comp_depth, depth + 1))

    return cloned


def _sha256_hex(val: str | None) -> str | None:
    if not val:
        return None
    s = val.strip().lower()
    if s.startswith("sha256:"):
        s = s[7:]
    if len(s) == 64 and all(c in "0123456789abcdef" for c in s):
        return s
    return None


def _props(items: list[tuple[str, str]]) -> list[dict]:
    return [{"name": k, "value": str(v)} for k, v in items if v is not None and str(v) != ""]


def export_cyclonedx(
    con: duckdb.DuckDBPyConnection,
    scan_id: str,
    *,
    spec_version: str = "1.7",
    redactor=None,
) -> dict:
    """Build and schema-validate a unified CycloneDX CBOM merging wire, CBOM, and AST findings."""
    if spec_version not in {"1.6", "1.7"}:
        raise ValueError(f"unsupported spec_version {spec_version!r} (allowed: 1.6, 1.7)")

    scan_cols = {row[1] for row in con.execute("PRAGMA table_info('scans')").fetchall()}
    scan_already_redacted = False
    if "redacted" in scan_cols:
        srow = con.execute("SELECT redacted FROM scans WHERE scan_id = ?", [scan_id]).fetchone()
        if srow is not None:
            scan_already_redacted = bool(srow[0])

    def r_ep(v: str) -> str:
        return (
            redactor.endpoint_for_scan(v, scan_already_redacted=scan_already_redacted)
            if redactor
            else v
        )

    def r_host(v: str) -> str:
        return (
            redactor.host_for_scan(v, scan_already_redacted=scan_already_redacted)
            if redactor
            else v
        )

    def r_ip(v: str) -> str:
        return (
            redactor.ip_for_scan(v, scan_already_redacted=scan_already_redacted)
            if redactor
            else v
        )

    def r_path(v: str) -> str:
        return redactor.path(v) if redactor else v

    components: list[dict] = []
    dependencies: list[dict] = []
    seen_refs: set[str] = set()
    algo_refs: dict[str, str] = {}

    def ensure_algo_component(name: str, *, proto: str | None = None) -> str:
        if redactor:
            stripped = name.strip()
            if proto == "ssh":
                out_name = redact_ssh_algo(name, redactor)
            elif proto in TLS_BEARING_PROTOCOLS:
                out_name = (
                    stripped if stripped in KNOWN_TLS_KEX_GROUPS else redactor.token(name)
                )
            elif (
                stripped in KNOWN_TLS_KEX_GROUPS
                or stripped in KNOWN_CERT_PK_ALGOS
                or stripped in KNOWN_CERT_SIG_ALGOS
            ):
                out_name = stripped
            else:
                out_name = redactor.token(name)
        else:
            out_name = name
        if out_name in algo_refs:
            return algo_refs[out_name]
        ref = f"algo:{out_name.lower().replace(' ', '-')}"
        if ref in seen_refs:
            return ref
        seen_refs.add(ref)
        algo_refs[out_name] = ref
        meta = _ALGO_OID_MAP.get(name)
        alg_props: dict = {"primitive": meta[1] if meta else "other"}
        if meta:
            alg_props["parameterSetIdentifier"] = meta[2]
            alg_props["cryptoFunctions"] = meta[3]
        crypto_props: dict = {"assetType": "algorithm", "algorithmProperties": alg_props}
        if meta:
            crypto_props["oid"] = meta[0]
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": out_name,
                "cryptoProperties": crypto_props,
            }
        )
        return ref

    # Pre-load imported CBOM components and build per-import bom-ref rewrite maps.
    existing_cbom_keys: set[tuple[str, str]] = set()
    ref_maps: dict[str, dict[str, str]] = {}
    imported_rows = con.execute(
        "SELECT import_id, bom_ref, raw_component_json FROM cbom_assets "
        "ORDER BY import_id ASC, bom_ref ASC"
    ).fetchall()
    for imp_id, bom_ref, _raw in imported_rows:
        existing_cbom_keys.add((imp_id, bom_ref))
        merged = (
            f"cbom:{redactor.token(imp_id)}:{redactor.token(bom_ref)}"
            if redactor
            else f"cbom:{imp_id}:{bom_ref}"
        )
        ref_maps.setdefault(imp_id, {})[bom_ref] = merged

    imp_dep_edges: dict[tuple[str, str], set[str]] = {}
    imp_cols = {row[1] for row in con.execute("PRAGMA table_info('cbom_imports')").fetchall()}
    if "dependencies_json" in imp_cols:
        for imp_id, raw_deps in con.execute(
            "SELECT import_id, dependencies_json FROM cbom_imports "
            "WHERE dependencies_json IS NOT NULL"
        ).fetchall():
            rmap = ref_maps.get(imp_id)
            if not rmap:
                continue
            try:
                dep_list = json.loads(raw_deps)
            except (json.JSONDecodeError, TypeError):
                continue
            if not isinstance(dep_list, list):
                continue
            for entry in dep_list:
                if not isinstance(entry, dict):
                    continue
                src_raw = entry.get("ref")
                if not isinstance(src_raw, str) or src_raw not in rmap:
                    continue
                deps_raw = entry.get("dependsOn")
                if not isinstance(deps_raw, list):
                    continue
                src_mapped = rmap[src_raw]
                bucket = imp_dep_edges.setdefault((imp_id, src_mapped), set())
                for dst_raw in deps_raw:
                    if not isinstance(dst_raw, str) or dst_raw not in rmap:
                        continue
                    dst_mapped = rmap[dst_raw]
                    if dst_mapped != src_mapped:
                        bucket.add(dst_mapped)

    risks: dict[str, dict] = {}
    for row in con.execute(
        """
        SELECT endpoint_key, hndl_tier, hndl_score, mosca_exceeded,
               regulatory_gates_json, service_name
        FROM risk_assessments
        WHERE scan_id = ?
        ORDER BY assessed_at ASC
        """,
        [scan_id],
    ).fetchall():
        risks[row[0]] = {
            "tier": row[1],
            "score": int(row[2]),
            "mosca_exceeded": bool(row[3]),
            "gates": json.loads(row[4] or "[]"),
            "service_name": row[5],
        }

    # Latest correlation entries (superseded per scan_id by correlate_scan).
    ep_corr_status: dict[str, str] = {}
    ep_corr_refs: dict[str, list[str]] = {}
    asset_corr_status: dict[tuple[str, str], str] = {}
    for ep, imp_id, bref, status in con.execute(
        "SELECT endpoint_key, import_id, cbom_bom_ref, status FROM correlations WHERE scan_id = ?",
        [scan_id],
    ).fetchall():
        if ep:
            if ep_corr_status.get(ep) != "matched":
                ep_corr_status[ep] = status
            if imp_id and bref and (imp_id, bref) in existing_cbom_keys:
                ep_corr_refs.setdefault(ep, []).append(ref_maps[imp_id][bref])
        if imp_id and bref:
            asset_corr_status[(imp_id, bref)] = status

    wire_cols = {row[1] for row in con.execute("PRAGMA table_info('wire_observations')").fetchall()}
    if "nist_overall_status" in wire_cols:
        wire_sql = """
        SELECT endpoint_key, host, resolved_ip, port, protocol, tls_version, tls_cipher,
               pass1_kex, pass2_kex, cnsa2_kex_supported, middlebox_verdict, kex_grade,
               auth_grade, chain_auth_grade, pqc_readiness, cnsa2_compliant, ssh_banner,
               ssh_host_key_algo, ssh_host_key_sha256, raw_record_json,
               nist_kex_status, nist_auth_status, nist_chain_auth_status,
               nist_overall_status, nist_disallow_after, nist_hybrid_exception,
               nist_as_of, nist_policy_source
        FROM wire_observations
        WHERE scan_id = ?
        ORDER BY endpoint_key ASC
        """
    else:
        wire_sql = """
        SELECT endpoint_key, host, resolved_ip, port, protocol, tls_version, tls_cipher,
               pass1_kex, pass2_kex, cnsa2_kex_supported, middlebox_verdict, kex_grade,
               auth_grade, chain_auth_grade, pqc_readiness, cnsa2_compliant, ssh_banner,
               ssh_host_key_algo, ssh_host_key_sha256, raw_record_json,
               NULL AS nist_kex_status, NULL AS nist_auth_status,
               NULL AS nist_chain_auth_status, NULL AS nist_overall_status,
               NULL AS nist_disallow_after, NULL AS nist_hybrid_exception,
               NULL AS nist_as_of, NULL AS nist_policy_source
        FROM wire_observations
        WHERE scan_id = ?
        ORDER BY endpoint_key ASC
        """
    wire_rows = con.execute(wire_sql, [scan_id]).fetchall()

    svc_ep_refs: dict[str, list[str]] = {}
    for row in wire_rows:
        (
            ep_key,
            host,
            resolved_ip,
            _port,
            proto,
            tls_ver,
            tls_cipher,
            p1_kex,
            p2_kex,
            cnsa2_kex,
            mb_verdict,
            kex_g,
            auth_g,
            chain_g,
            readiness,
            cnsa2_ok,
            ssh_banner,
            ssh_hk_algo,
            ssh_hk_sha256,
            raw_record_json,
            nist_kex_st,
            nist_auth_st,
            nist_chain_st,
            nist_overall_st,
            nist_disallow_after,
            nist_hyb_exc,
            nist_as_of,
            nist_policy_src,
        ) = row
        ep_ref = f"wire:{r_ep(ep_key)}"
        if ep_ref in seen_refs:
            ep_ref = f"{ep_ref}-{len(seen_refs)}"
        seen_refs.add(ep_ref)
        active_kex = p2_kex or p1_kex or ""
        dep_targets: list[str] = []

        if active_kex:
            dep_targets.append(ensure_algo_component(active_kex, proto=proto))

        for pos, sha, spki, subj, iss, serial_hex, nb, na, pk_algo, sig_algo in con.execute(
            """
            SELECT position, sha256, spki_sha256, subject, issuer, serial_hex,
                   not_before, not_after, pubkey_algo, sig_algo
            FROM cert_chain_entries
            WHERE scan_id = ? AND endpoint_key = ?
            ORDER BY position ASC
            """,
            [scan_id, ep_key],
        ).fetchall():
            cert_ref = f"cert:{r_ep(ep_key)}:{pos}"
            if cert_ref in seen_refs:
                cert_ref = f"{cert_ref}-{len(seen_refs)}"
            seen_refs.add(cert_ref)
            cert_props: dict = {
                "subjectName": redactor.token(subj) if redactor else subj,
                "issuerName": redactor.token(iss) if redactor else iss,
            }
            if nb:
                cert_props["notValidBefore"] = redactor.coarsen_date(nb) if redactor else nb
            if na:
                cert_props["notValidAfter"] = redactor.coarsen_date(na) if redactor else na
            serial_out = (
                redactor.serial_hex(serial_hex) if (redactor and serial_hex) else (serial_hex or "")
            )
            if spec_version == "1.7" and serial_out:
                cert_props["serialNumber"] = serial_out
            if pk_algo in _ALGO_OID_MAP:
                cert_props["subjectPublicKeyRef"] = ensure_algo_component(pk_algo)
            if sig_algo in _ALGO_OID_MAP:
                cert_props["signatureAlgorithmRef"] = ensure_algo_component(sig_algo)
            pk_out = (
                pk_algo
                if (not redactor or not pk_algo or pk_algo.strip() in KNOWN_CERT_PK_ALGOS)
                else redactor.token(pk_algo)
            )
            sig_out = (
                sig_algo
                if (not redactor or not sig_algo or sig_algo.strip() in KNOWN_CERT_SIG_ALGOS)
                else redactor.token(sig_algo)
            )
            cert_sha_out = _redact_sha256_value(sha, redactor)
            spki_sha_out = _redact_sha256_value(spki, redactor)
            hex_sha = _sha256_hex(cert_sha_out)
            if spec_version == "1.7" and hex_sha:
                cert_props["fingerprint"] = {"alg": "SHA-256", "content": hex_sha}
            c_comp: dict = {
                "type": "cryptographic-asset",
                "bom-ref": cert_ref,
                "name": f"{r_ep(ep_key)} cert[{pos}]",
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": cert_props,
                },
                "properties": _props(
                    [
                        ("pqcmap:cert_sha256", cert_sha_out),
                        ("pqcmap:spki_sha256", spki_sha_out),
                        ("pqcmap:serial_hex", serial_out),
                        ("pqcmap:pubkey_algorithm", pk_out),
                        ("pqcmap:signature_algorithm", sig_out),
                    ]
                ),
            }
            if hex_sha:
                c_comp["hashes"] = [{"alg": "SHA-256", "content": hex_sha}]
            components.append(c_comp)
            dep_targets.append(cert_ref)

        risk = risks.get(ep_key, {})
        if risk.get("service_name"):
            svc_ep_refs.setdefault(risk["service_name"], []).append(ep_ref)

        proto_norm = (proto or "").strip().lower()
        proto_props: dict = {"type": _cdx_protocol_type(proto_norm, spec_version)}
        if proto_norm in TLS_BEARING_PROTOCOLS and tls_ver:
            if redactor and tls_ver.strip() not in KNOWN_TLS_VERSIONS:
                proto_props["version"] = redactor.token(tls_ver)
            else:
                proto_props["version"] = tls_ver.removeprefix("TLS ").strip()
            if tls_cipher:
                cipher_out = (
                    tls_cipher
                    if (not redactor or tls_cipher.strip() in KNOWN_TLS_CIPHERS)
                    else redactor.token(tls_cipher)
                )
                proto_props["cipherSuites"] = [{"name": cipher_out}]
        elif proto_norm == "ssh" and ssh_banner:
            proto_props["version"] = "redacted" if redactor else ssh_banner

        mb_raw = mb_verdict or "none"
        mb_out = (
            mb_raw
            if (not redactor or mb_raw in ALLOWED_MIDDLEBOX_VERDICTS)
            else redactor.token(mb_raw)
        )
        prop_items = [
            ("pqcmap:endpoint_key", r_ep(ep_key)),
            ("pqcmap:protocol", proto_norm),
            ("pqcmap:kex_grade", kex_g),
            ("pqcmap:auth_grade", auth_g),
            ("pqcmap:chain_auth_grade", chain_g),
            ("pqcmap:pqc_readiness", readiness),
            ("pqcmap:cnsa2_compliant", str(bool(cnsa2_ok)).lower()),
            ("pqcmap:cnsa2_kex_supported", str(bool(cnsa2_kex)).lower()),
            ("pqcmap:middlebox_verdict", mb_out),
            ("pqcmap:correlation_status", ep_corr_status.get(ep_key, "uncorrelated")),
        ]
        if nist_overall_st:
            prop_items.append(
                ("pqcmap:nist_overall_status", sanitize_nist_status(nist_overall_st, redactor))
            )
        if nist_kex_st:
            prop_items.append(
                ("pqcmap:nist_kex_status", sanitize_nist_status(nist_kex_st, redactor))
            )
        if nist_auth_st:
            prop_items.append(
                ("pqcmap:nist_auth_status", sanitize_nist_status(nist_auth_st, redactor))
            )
        if nist_chain_st:
            prop_items.append(
                ("pqcmap:nist_chain_auth_status", sanitize_nist_status(nist_chain_st, redactor))
            )
        if nist_disallow_after:
            prop_items.append(
                (
                    "pqcmap:nist_disallow_after",
                    sanitize_nist_date(nist_disallow_after, redactor, allow_immediate=True),
                )
            )
        if nist_hyb_exc is not None:
            prop_items.append(("pqcmap:nist_hybrid_exception", str(bool(nist_hyb_exc)).lower()))
        if nist_as_of:
            prop_items.append(
                (
                    "pqcmap:nist_as_of",
                    sanitize_nist_date(nist_as_of, redactor, allow_immediate=False),
                )
            )
        if nist_policy_src:
            prop_items.append(
                (
                    "pqcmap:nist_policy_source",
                    sanitize_nist_policy_source(nist_policy_src, redactor),
                )
            )
        if resolved_ip:
            prop_items.append(("pqcmap:resolved_ip", r_ip(resolved_ip)))
        if risk:
            prop_items.append(("pqcmap:hndl_tier", risk["tier"]))
            prop_items.append(("pqcmap:hndl_score", str(risk["score"])))
            prop_items.append(("pqcmap:regulatory_gates", ",".join(risk["gates"])))
        if ssh_hk_algo:
            prop_items.append(
                (
                    "pqcmap:ssh_host_key_algo",
                    redact_ssh_algo(ssh_hk_algo, redactor) if redactor else ssh_hk_algo,
                )
            )
        if ssh_hk_sha256:
            prop_items.append(
                ("pqcmap:ssh_host_key_sha256", _redact_ssh_fp_value(ssh_hk_sha256, redactor))
            )
        ssh_hk_ca_sha256 = ""
        if raw_record_json:
            try:
                rec_obj = json.loads(raw_record_json)
            except (json.JSONDecodeError, TypeError):
                rec_obj = None
            if isinstance(rec_obj, dict):
                p1_obj = rec_obj.get("pass1_classical")
                if isinstance(p1_obj, dict):
                    ssh_obj = p1_obj.get("ssh")
                    if isinstance(ssh_obj, dict) and isinstance(
                        ssh_obj.get("host_key_ca_fingerprint_sha256"), str
                    ):
                        ssh_hk_ca_sha256 = ssh_obj["host_key_ca_fingerprint_sha256"]
        if ssh_hk_ca_sha256:
            prop_items.append(
                (
                    "pqcmap:ssh_host_key_ca_sha256",
                    _redact_ssh_fp_value(ssh_hk_ca_sha256, redactor),
                )
            )

        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": ep_ref,
                "name": f"{r_host(host)} ({proto.upper()})",
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": proto_props,
                },
                "properties": _props(prop_items),
            }
        )
        dep_targets.extend(r for r in ep_corr_refs.get(ep_key, []) if r)
        dependencies.append({"ref": ep_ref, "dependsOn": sorted(set(dep_targets))})

    # Include imported CBOM components with rewritten internal refs and optional redaction.
    valid_refs_by_imp: dict[str, set[str]] = {
        imp_id: set(rmap.values()) for imp_id, rmap in ref_maps.items()
    }
    exported_import_refs: list[tuple[str, str]] = []
    for imp_id, bom_ref, raw_json in imported_rows:
        merged_ref = ref_maps[imp_id][bom_ref]
        if merged_ref in seen_refs:
            continue
        seen_refs.add(merged_ref)
        raw_comp = json.loads(raw_json)
        raw_comp = _rewrite_bom_refs(raw_comp, ref_maps[imp_id])
        raw_comp["bom-ref"] = merged_ref
        if redactor:
            raw_comp = _redact_imported_component(
                raw_comp, redactor, valid_refs=valid_refs_by_imp[imp_id]
            )
        if spec_version == "1.6":
            raw_comp = _project_component_to_16(raw_comp)
        props = list(raw_comp.get("properties") or [])
        props.append(
            {
                "name": "pqcmap:source_import_id",
                "value": redactor.token(imp_id) if redactor else imp_id,
            }
        )
        if (imp_id, bom_ref) in asset_corr_status:
            props.append(
                {
                    "name": "pqcmap:correlation_status",
                    "value": asset_corr_status[(imp_id, bom_ref)],
                }
            )
        raw_comp["properties"] = props
        components.append(raw_comp)
        exported_import_refs.append((imp_id, merged_ref))

    emitted_comp_refs = {
        c["bom-ref"] for c in components if isinstance(c.get("bom-ref"), str)
    }
    for imp_id, merged_ref in exported_import_refs:
        dep_targets_imp = sorted(
            d for d in imp_dep_edges.get((imp_id, merged_ref), ()) if d in emitted_comp_refs
        )
        dependencies.append({"ref": merged_ref, "dependsOn": dep_targets_imp})

    # Attach latest AST findings (already deduplicated per repo_path/service_name on scan).
    ast_rows = con.execute(
        """
        SELECT service_name, language, file_path, line_number, rule_id, severity,
               crypto_primitive, symbol, call_chain_json, pqc_impact
        FROM ast_findings
        ORDER BY file_path ASC, line_number ASC, rule_id ASC
        """
    ).fetchall()
    if ast_rows:
        occurrences = []
        linked_svcs: set[str] = set()
        for svc_name, lang, fpath, lineno, rule_id, sev, prim, sym, chain_j, impact in ast_rows:
            if svc_name:
                linked_svcs.add(svc_name)
            sym_out = redactor.token(sym) if redactor else sym
            ctx_out = (
                f"{rule_id} [{sev}/{lang}] {prim}: {impact}"
                if redactor
                else f"{rule_id} [{sev}/{lang}] {prim}: {impact} chain={chain_j}"
            )
            occurrences.append(
                {
                    "location": r_path(fpath),
                    "line": int(lineno),
                    "symbol": sym_out,
                    "additionalContext": ctx_out,
                }
            )
        ast_ref = "pqcmap:ast-findings"
        components.append(
            {
                "type": "application",
                "bom-ref": ast_ref,
                "name": "pqcmap-ast-source-evidence",
                "evidence": {"occurrences": occurrences[:500]},
                "properties": _props([("pqcmap:ast_finding_count", str(len(ast_rows)))]),
            }
        )
        for svc_name in sorted(linked_svcs):
            for ep_ref in svc_ep_refs.get(svc_name, []):
                for dep in dependencies:
                    if dep["ref"] == ep_ref:
                        dep["dependsOn"] = sorted(set(dep["dependsOn"] + [ast_ref]))

    now_ts = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    doc = {
        "$schema": f"http://cyclonedx.org/schema/bom-{spec_version}.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": redactor.coarsen_date(now_ts) if redactor is not None else now_ts,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "pqcmap-cbom",
                        "version": __version__,
                    }
                ]
            },
            "properties": _props(
                [
                    ("pqcmap:scan_id", redactor.token(scan_id) if redactor else scan_id),
                    ("pqcmap:redacted", str(redactor is not None).lower()),
                ]
            ),
        },
        "components": components,
        "dependencies": dependencies,
    }

    if redactor is not None:
        doc.pop("signature", None)
    validate_cyclonedx(doc, spec_version)
    return doc
