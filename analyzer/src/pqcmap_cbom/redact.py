"""Stateless HMAC-SHA256 pseudonymization with exact Go <-> Python parity."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import struct
import unicodedata
import urllib.parse
from collections.abc import Iterator

from pqcmap_cbom.crypto_norm import (
    KNOWN_SSH_ALGOS,
    KNOWN_SSH_AT_ALGOS,
    canonical_serial,
    coarsen_rfc3339_month,
)
from pqcmap_cbom.crypto_norm import redact_ssh_algo as _redact_ssh_algo_impl
from pqcmap_cbom.fs import read_bounded_regular_file

_ASCII_WS = " \t\r\n\f\v"
_IPV4_RE = re.compile(
    r"(?<![a-zA-Z0-9.])((?:\d{1,3}+\.){3}+\d{1,3}+)(?![a-zA-Z0-9])(?!\.[0-9])",
    re.ASCII,
)
_SEMVER_TAIL_RE = re.compile(
    r"\.(?:alpha|beta|rc|pre|post|dev|patch|final)(?![a-zA-Z0-9])",
    re.IGNORECASE | re.ASCII,
)
_STRICT_VER_KW_RE = re.compile(
    r"(?:^|[\s(\[{,;\"'-])(?:"
    r"openssl|openssh|libressl|boringssl|wolfssl|gnutls|mbedtls|rustls|nss|liboqs|"
    r"python|golang|openjdk|linux|alpine|debian|ubuntu|glibc|version|ver|release"
    r")(?:[\s/=:_+-]+)$",
    re.IGNORECASE | re.ASCII,
)
_V6_ZERO12 = b"\x00" * 12
_V6_RFC3849_PREFIX = b"\x20\x01\x0d\xb8"

_HEX_GROUP_BEFORE_COLON_RE = re.compile(
    r"(?:\A|[^0-9a-zA-Z])[0-9a-fA-F]{1,4}\Z",
    re.ASCII,
)
_H4 = r"[0-9a-fA-F]{1,4}+"
_V4_TAIL = r"(?:\d{1,3}+\.){3}+\d{1,3}+"
_V6_ZONE = r"(?:%++[0-9a-zA-Z_]++(?:(?:[.-]|%++)[0-9a-zA-Z_]++)*+)?"
_V6_CORE = (
    r"(?:"
    rf"::(?:(?:{_H4}:){{0,5}}+{_V4_TAIL}|{_H4}(?::{_H4}){{0,6}}+)?"
    rf"|(?:{_H4}:){{6}}+(?:{_V4_TAIL}|{_H4}:{_H4})"
    rf"|(?:{_H4}:){{1,7}}+:(?:(?:{_H4}:){{0,4}}+{_V4_TAIL}|{_H4}(?::{_H4}){{0,5}}+)?"
    rf"){_V6_ZONE}"
)
_PORT_TOK = r"[0-9a-zA-Z_-]++"
_IPV6_RE = re.compile(
    rf"\[(?P<b_addr>{_V6_CORE})\](?::(?P<b_port>{_PORT_TOK}))?"
    rf"|(?P<u_addr>{_V6_CORE})(?::(?P<u_port>{_PORT_TOK}))?",
    re.ASCII,
)
_ASCII_ALNUM = frozenset("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_ASCII_DIGITS = frozenset("0123456789")
_ASCII_HEX = frozenset("0123456789abcdefABCDEF")
_ASCII_ALNUM_RUN_RE = re.compile(r"[0-9a-zA-Z]++", re.ASCII)
_ASCII_TAIL_RUN_RE = re.compile(r"[0-9a-zA-Z_-]++", re.ASCII)

_HOST_NON_ASCII_CATS: frozenset[str] = frozenset(
    {"Lu", "Ll", "Lt", "Lm", "Lo", "Mn", "Mc", "Nd"}
)
_HOST_TLD_NON_ASCII_CATS: frozenset[str] = frozenset(
    {"Lu", "Ll", "Lt", "Lm", "Lo", "Mn", "Mc"}
)
_REDACTED_HOST_RE = re.compile(
    r"\Ahost-([0-9a-f]{10})([0-9a-f]{4})\.redacted\.local\Z",
    re.ASCII,
)
_REDACTED_TOK_RE = re.compile(r"\Aredacted-([0-9a-f]{8})([0-9a-f]{4})\Z", re.ASCII)
_REDACTED_PATH_RE = re.compile(r"\A/redacted/([0-9a-f]{8})([0-9a-f]{4})\Z", re.ASCII)
_REDACTED_AT_TOK_RE = re.compile(
    r"\Aredacted-([0-9a-f]{8})([0-9a-f]{4})@"
    r"(?:host-([0-9a-f]{10})([0-9a-f]{4})\.)?redacted\.local\Z",
    re.ASCII,
)
_NON_WS_AT_TOK_RE = re.compile(r"(?<!\S)[^\s@]*+@\S*+")
_AT_QUOTE_CHARS: frozenset[str] = frozenset({'"', "'", "`"})
_AT_OPEN_TO_CLOSE: dict[str, str] = {"(": ")", "[": "]", "{": "}", "<": ">"}
_AT_CLOSE_TO_OPEN: dict[str, str] = {")": "(", "]": "[", "}": "{", ">": "<"}
_AT_TRACKED_CHARS: tuple[str, ...] = ("(", ")", "[", "]", "{", "}", "<", ">", '"', "'", "`")
_URI_SCHEME_ALPHA: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
)
_URI_SCHEME_CONT: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-"
)
_URI_TAIL_RE = re.compile(r"[^\t\n\f\r \"'<>`]+")
_SEMVER_TAG_RE = re.compile(
    r"\Av?\d+(?:\.\d+)+\.(?:alpha|beta|rc|pre|post|dev|patch|final)\Z",
    re.IGNORECASE | re.ASCII,
)
_SCHEME_RE = re.compile(r"\A([a-zA-Z][a-zA-Z0-9+.-]*)://(.*)\Z", re.DOTALL | re.ASCII)
_SNI_TARGET_SCHEMES: frozenset[str] = frozenset(
    {
        "",
        "auto",
        "tls",
        "quic",
        "h3",
        "smtp",
        "imap",
        "ldap",
        "postgres",
        "postgresql",
    }
)
_ALLOWED_DIGEST_LENS: frozenset[int] = frozenset({16, 20, 32, 48, 64})
_ALLOWED_HEX_DIGEST_LENS: frozenset[int] = frozenset({32, 40, 64, 96, 128})
_SHA256_PREFIXED_RE = re.compile(r"\Asha256:([0-9a-fA-F]{64})\Z", re.ASCII)
_HEX_ONLY_RE = re.compile(r"\A[0-9a-fA-F]+\Z", re.ASCII)
_SSH_B64_FP_RE = re.compile(r"\ASHA256:([A-Za-z0-9+/]{43})\Z", re.ASCII)
_OID_RE = re.compile(r"\A[0-2](?:\.(?:0|[1-9][0-9]*))+\Z", re.ASCII)
_SAFE_OID_PREFIXES: tuple[str, ...] = (
    "2.16.840.1.101.",
    "1.2.840.",
    "1.3.101.",
    "1.3.132.",
    "1.3.6.1.5.5.7.",
    "2.5.",
    "1.3.14.",
    "1.3.36.",
    "0.4.0.",
    "1.2.643.",
    "1.2.156.",
    "1.3.6.1.4.1.32473.",
)
_DOC_PEN_OID = "1.3.6.1.4.1.32473"
_RFC2544_NET = ipaddress.IPv4Network("198.18.0.0/15")
_RFC3849_NET = ipaddress.IPv6Network("2001:db8::/32")


def _is_doc_redacted_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True only for zone-free RFC 2544 (198.18.0.0/15) or RFC 3849 (2001:db8::/32) IPs."""
    if isinstance(addr, ipaddress.IPv4Address):
        return addr in _RFC2544_NET
    if getattr(addr, "scope_id", None) is not None:
        return False
    return addr in _RFC3849_NET


def mac(key_bytes: bytes, domain: str, data_bytes: bytes) -> bytes:
    """Compute 32-byte domain-separated HMAC-SHA256 matching Go internal/redact."""
    return hmac.digest(key_bytes, domain.encode("ascii") + b"\x00" + data_bytes, "sha256")


def resolve_redact_key(
    redact: bool,
    key: str | None,
    key_file: str | None,
    env_val: str | None = None,
) -> str | None:
    """Resolve and validate the redaction key from CLI flags, key file, env, or CSPRNG."""
    if not redact:
        if key is not None or key_file is not None:
            raise ValueError("--redact-key and --redact-key-file require --redact")
        return None
    if key is not None and key_file is not None:
        raise ValueError("cannot specify both --redact-key and --redact-key-file")
    if key_file is not None:
        raw = read_bounded_regular_file(key_file, 4096, "redact key")
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("redact key file must be valid UTF-8") from exc
        resolved = decoded.rstrip("\r\n")
        if not resolved or not resolved.strip():
            raise ValueError("redact key file must not be empty")
        return resolved
    if key is not None:
        if not isinstance(key, str) or not key.strip():
            raise ValueError("redact key must be a non-empty string")
        return key
    raw_env = os.environ.get("PQCMAP_REDACT_KEY") if env_val is None else env_val
    if raw_env:
        resolved_env = raw_env.rstrip("\r\n")
        if not resolved_env.strip():
            raise ValueError("PQCMAP_REDACT_KEY must not be empty or whitespace-only")
        return resolved_env
    return secrets.token_hex(32)


def _iter_uri_spans(value: str) -> Iterator[tuple[int, int]]:
    """Yield (start, end) URI spans matching Go's reURIInText in strict O(N) time."""
    n = len(value)
    last_end = 0
    search_pos = 0
    scheme_alpha = _URI_SCHEME_ALPHA
    scheme_cont = _URI_SCHEME_CONT
    tail_match = _URI_TAIL_RE.match
    while search_pos < n:
        sep = value.find("://", search_pos)
        if sep < 0:
            break
        scheme_start = -1
        i = sep - 1
        while i >= last_end:
            ch = value[i]
            if ch in scheme_cont:
                if ch in scheme_alpha:
                    scheme_start = i
                i -= 1
            else:
                break
        tail_start = sep + 3
        if scheme_start < 0:
            search_pos = tail_start
            continue
        m = tail_match(value, tail_start)
        if m is None:
            search_pos = tail_start
            continue
        end = m.end()
        yield scheme_start, end
        last_end = end
        search_pos = end


def _trim_uri_token(raw: str) -> tuple[str, str]:
    """Split trailing prose punctuation or unbalanced closing brackets in O(N) time."""
    open_p = raw.count("(")
    close_p = raw.count(")")
    open_b = raw.count("[")
    close_b = raw.count("]")
    open_c = raw.count("{")
    close_c = raw.count("}")
    hi = len(raw)
    while hi > 0:
        ch = raw[hi - 1]
        if ch in ".,;:!?":
            hi -= 1
        elif ch == ")" and close_p > open_p:
            close_p -= 1
            hi -= 1
        elif ch == "]" and close_b > open_b:
            close_b -= 1
            hi -= 1
        elif ch == "}" and close_c > open_c:
            close_c -= 1
            hi -= 1
        else:
            break
    return raw[:hi], raw[hi:]


def _strip_outer_at_token_punct(raw: str) -> tuple[str, str, str]:
    """Strip outer delimiters from an @-token in O(N) time while preserving internal [ipv6]."""
    if not raw or "@" not in raw:
        return "", raw, ""

    open_to_close = _AT_OPEN_TO_CLOSE
    close_to_open = _AT_CLOSE_TO_OPEN
    quote_chars = _AT_QUOTE_CHARS
    counts: dict[str, int] = {ch: raw.count(ch) for ch in _AT_TRACKED_CHARS}
    match_close: list[int] | None = None
    if any(counts[op] and counts[cl] for op, cl in open_to_close.items()):
        match_close = [-1] * len(raw)
        stacks: dict[str, list[int]] = {"(": [], "[": [], "{": [], "<": []}
        for idx, ch in enumerate(raw):
            if ch in stacks:
                stacks[ch].append(idx)
            elif ch in close_to_open:
                stk = stacks[close_to_open[ch]]
                if stk:
                    match_close[stk.pop()] = idx

    lo = 0
    hi = len(raw)
    while lo < hi:
        first = raw[lo]
        last = raw[hi - 1]
        if hi - lo >= 2:
            if (
                match_close is not None
                and first in open_to_close
                and last == open_to_close[first]
                and match_close[lo] == hi - 1
            ):
                counts[first] -= 1
                counts[last] -= 1
                lo += 1
                hi -= 1
                continue
            if first in quote_chars and last == first and counts[first] == 2:
                counts[first] -= 2
                lo += 1
                hi -= 1
                continue

        if last in ".,;:!?":
            hi -= 1
            continue
        if last in quote_chars and counts[last] == 1:
            counts[last] -= 1
            hi -= 1
            continue
        if last in close_to_open:
            opener = close_to_open[last]
            if counts[last] > counts[opener]:
                counts[last] -= 1
                hi -= 1
                continue

        if first in ",;:":
            lo += 1
            continue
        if first in quote_chars and counts[first] == 1:
            counts[first] -= 1
            lo += 1
            continue
        if first in open_to_close:
            closer = open_to_close[first]
            if counts[first] > counts[closer]:
                counts[first] -= 1
                lo += 1
                continue

        break

    return raw[:lo], raw[lo:hi], raw[hi:]


def _is_safe_ssh_list_item(tok: str) -> bool:
    if tok in KNOWN_SSH_ALGOS:
        return True
    return len(tok) > 1 and tok[0] in "+-" and tok[1:] in KNOWN_SSH_ALGOS


def _is_host_label_char(ch: str) -> bool:
    if ch.isascii():
        return ch.isalnum() or ch in "_-"
    return unicodedata.category(ch) in _HOST_NON_ASCII_CATS


def _is_valid_tld(label: str) -> bool:
    if not label or len(label) > 63:
        return False
    if label.isascii():
        if label.isalpha() and 2 <= len(label) <= 63:
            return True
        low = label.lower()
        return (
            low.startswith("xn--")
            and len(low) >= 6
            and low[-1].isalnum()
            and all(c.isalnum() or c == "-" for c in low[4:])
        )
    if len(label) < 2:
        return False
    has_letter = False
    for ch in label:
        if ch.isascii():
            if not ch.isalpha():
                return False
            has_letter = True
        else:
            cat = unicodedata.category(ch)
            if cat not in _HOST_TLD_NON_ASCII_CATS:
                return False
            if cat[0] == "L":
                has_letter = True
    return has_letter


def _is_valid_port(val: str) -> bool:
    return val.isascii() and val.isdigit() and 1 <= int(val) <= 65535


def _is_ascii_hex(val: str) -> bool:
    return bool(val) and all(ch in _ASCII_HEX for ch in val)


def _has_colon_follow_at(s: str, idx: int) -> bool:
    return idx + 1 < len(s) and s[idx] == ":" and (s[idx + 1] in _ASCII_ALNUM or s[idx + 1] == ":")


def _has_dot_digit_follow_at(s: str, idx: int) -> bool:
    return idx + 1 < len(s) and s[idx] == "." and s[idx + 1] in _ASCII_DIGITS


def _starts_with_bracketed_v6_prefix(s: str, idx: int) -> bool:
    """Report in O(1) (<= 6 chars) whether s[idx:] starts with '[::' or '[<1..4 hex>:'."""
    n = len(s)
    if idx + 2 >= n or s[idx] != "[":
        return False
    p = idx + 1
    if s[p] == ":" and s[p + 1] == ":":
        return True
    hex_count = 0
    while p < n and hex_count < 4 and s[p] in _ASCII_HEX:
        p += 1
        hex_count += 1
    return hex_count > 0 and p < n and s[p] == ":"


def _has_leading_v4_tail_at(s: str, idx: int) -> bool:
    """Mirror Go hasLeadingV4Tail(s[idx:]) in O(1) without slicing."""
    n = len(s)
    i = idx
    digits = _ASCII_DIGITS
    for oct_idx in range(4):
        if oct_idx > 0:
            if i >= n or s[i] != ".":
                return False
            i += 1
        d_start = i
        while i < n and s[i] in digits and i - d_start < 3:
            i += 1
        if i == d_start:
            return False
    if i < n:
        if s[i] in digits:
            return False
        if s[i] == "." and i + 1 < n and s[i + 1] in digits:
            return False
    return True


def _has_leading_v4_end_at(s: str, idx: int) -> bool:
    """Mirror Go hasLeadingV4EndAt(s, idx) matching _IPV4_RE trailing boundary."""
    n = len(s)
    i = idx
    digits = _ASCII_DIGITS
    for oct_idx in range(4):
        if oct_idx > 0:
            if i >= n or s[i] != ".":
                return False
            i += 1
        d_start = i
        while i < n and s[i] in digits and i - d_start < 3:
            i += 1
        if i == d_start:
            return False
    if i < n:
        if s[i] in _ASCII_ALNUM:
            return False
        if s[i] == "." and i + 1 < n and s[i + 1] in digits:
            return False
    return True


def _has_leading_ipv6_prefix_at(s: str, idx: int) -> bool:
    """Mirror Go hasLeadingIPv6PrefixAt(s, idx) in O(1) (<= 8 groups)."""
    n = len(s)
    if idx + 1 >= n:
        return False
    if s[idx] == ":" and s[idx + 1] == ":":
        return idx + 2 >= n or s[idx + 2] != ":"
    p = idx
    groups = 0
    hex_chars = _ASCII_HEX
    alnum_chars = _ASCII_ALNUM
    while groups < 8:
        if groups == 6 and _has_leading_v4_tail_at(s, p):
            return True
        h_start = p
        while p < n and p - h_start < 4 and s[p] in hex_chars:
            p += 1
        if p == h_start:
            return False
        if p < n and s[p] in alnum_chars:
            return False
        groups += 1
        if groups == 8:
            return True
        if p >= n or s[p] != ":":
            return False
        p += 1
        if p < n and s[p] == ":":
            return p + 1 >= n or s[p + 1] != ":"
    return False


def _has_overlong_colon_hex_groups(s: str, idx: int) -> bool:
    """Mirror Go hasOverlongColonHexGroups(s, idx) in O(1) (<= 9 groups)."""
    n = len(s)
    p = idx
    groups = 0
    has_double_colon = False
    hex_chars = _ASCII_HEX
    alnum_chars = _ASCII_ALNUM
    while groups < 9:
        if p + 1 < n and s[p] == ":" and s[p + 1] == ":":
            if has_double_colon:
                return False
            has_double_colon = True
            groups += 1
            p += 2
            if p >= n or s[p] not in hex_chars:
                return False
            continue
        if _has_leading_v4_tail_at(s, p):
            groups += 2
            return groups >= 9
        h_start = p
        while p < n and p - h_start < 4 and s[p] in hex_chars:
            p += 1
        if p == h_start:
            return False
        if p < n and s[p] in alnum_chars:
            return False
        groups += 1
        if groups >= 9:
            return True
        if p >= n or s[p] != ":":
            return False
        if p + 1 < n and s[p + 1] == ":":
            if has_double_colon:
                return False
            has_double_colon = True
            groups += 1
            p += 2
            if groups >= 9:
                return True
            if p >= n or s[p] not in hex_chars:
                return False
            continue
        p += 1
    return groups >= 9


def _has_leading_uncompressed_v6_port_at(s: str, idx: int) -> bool:
    """Mirror Go hasLeadingUncompressedV6PortAt(s, idx) in O(1)."""
    n = len(s)
    p = idx
    hex_chars = _ASCII_HEX
    alnum_chars = _ASCII_ALNUM
    digits = _ASCII_DIGITS
    for g in range(8):
        if g > 0:
            if p >= n or s[p] != ":":
                return False
            p += 1
        h_start = p
        while p < n and p - h_start < 4 and s[p] in hex_chars:
            p += 1
        if p == h_start or (p < n and s[p] in alnum_chars):
            return False
    if p >= n or s[p] != ":":
        return False
    p += 1
    d_start = p
    while p < n and s[p] in digits and p - d_start < 6:
        p += 1
    if p == d_start or p - d_start > 5 or (p < n and s[p] in alnum_chars):
        return False
    if not _is_valid_port(s[d_start:p]):
        return False
    return not _has_colon_follow_at(s, p) and not _has_dot_digit_follow_at(s, p)


def _trim_port_range_continuation(port: str, s: str, port_start: int, end: int) -> tuple[str, int]:
    """Mirror Go trimPortRangeContinuation line-for-line."""
    if not port:
        return port, end
    if _has_colon_follow_at(s, end) and not _has_leading_v4_tail_at(s, end + 1):
        sep = max(port.rfind("-"), port.rfind("_"))
        if sep >= 0 and _has_leading_ipv6_prefix_at(s, port_start + sep + 1):
            trim_sep = sep
            while trim_sep > 0 and port[trim_sep - 1] in "-_":
                trim_sep -= 1
            if not _has_overlong_colon_hex_groups(s, port_start + sep + 1) or (
                trim_sep > 0
                and _is_valid_port(port[:trim_sep])
                and _has_leading_uncompressed_v6_port_at(s, port_start + sep + 1)
            ):
                if trim_sep > 0:
                    return port[:trim_sep], port_start + trim_sep
                return "", port_start - 1
    elif _has_dot_digit_follow_at(s, end):
        sep = max(port.rfind("-"), port.rfind("_"))
        if sep >= 0 and _has_leading_v4_end_at(s, port_start + sep + 1):
            while sep > 0 and port[sep - 1] in "-_":
                sep -= 1
            if sep > 0:
                return port[:sep], port_start + sep
            return "", port_start - 1
    elif _starts_with_bracketed_v6_prefix(s, end):
        sep = len(port)
        while sep > 0 and port[sep - 1] in "-_":
            sep -= 1
        if sep < len(port):
            if sep > 0:
                return port[:sep], port_start + sep
            return "", port_start - 1
    return port, end


def _has_zone_embedded_v4_range(cand: str, s: str, cand_start: int) -> bool:
    """Mirror Go hasZoneEmbeddedV4Range line-for-line."""
    pct_idx = cand.find("%")
    if pct_idx < 0:
        return False
    zone = cand[pct_idx + 1 :]
    zone_start = cand_start + pct_idx + 1
    next_dash = zone.find("-")
    next_under = zone.find("_")
    while next_dash >= 0 or next_under >= 0:
        if next_dash >= 0 and (next_under < 0 or next_dash < next_under):
            idx = next_dash
            next_dash = zone.find("-", idx + 1)
        else:
            idx = next_under
            next_under = zone.find("_", idx + 1)
        if _has_leading_v4_end_at(s, zone_start + idx + 1):
            return True
    return False


def _trim_zone_range_continuation(
    cand: str, port: str, s: str, cand_start: int, end: int
) -> tuple[str, str, int, bool]:
    """Mirror Go trimZoneRangeContinuation line-for-line."""
    pct_idx = cand.find("%")
    if pct_idx < 0:
        return cand, port, end, False
    zone = cand[pct_idx + 1 :]
    zone_start = cand_start + pct_idx + 1

    # 1. Embedded IPv4 quad after [-_] inside %zone (e.g., fe80::1%eth0-10.20.30.40[:8080]).
    next_dash = zone.find("-")
    next_under = zone.find("_")
    while next_dash >= 0 or next_under >= 0:
        if next_dash >= 0 and (next_under < 0 or next_dash < next_under):
            idx = next_dash
            next_dash = zone.find("-", idx + 1)
        else:
            idx = next_under
            next_under = zone.find("_", idx + 1)
        if _has_leading_v4_end_at(s, zone_start + idx + 1):
            sep = idx
            while sep > 0 and zone[sep - 1] in "-_":
                sep -= 1
            if sep > 0:
                return cand[: pct_idx + 1 + sep], "", zone_start + sep, False
            return cand[:pct_idx], "", cand_start + pct_idx, False

    # 2. IPv6 continuation following %zone (directly or across a stolen u_port).
    if _has_colon_follow_at(s, end) and not _has_leading_v4_tail_at(s, end + 1):
        port_start = cand_start + len(cand) + 1
        if (
            port
            and _is_valid_port(port)
            and _has_overlong_colon_hex_groups(s, port_start)
            and _has_leading_ipv6_prefix_at(s, end + 1)
        ):
            return cand, port, end, False
        sep = max(zone.rfind("-"), zone.rfind("_"), zone.rfind("."), zone.rfind("%"))
        if sep >= 0 and _has_leading_ipv6_prefix_at(s, zone_start + sep + 1):
            if _has_overlong_colon_hex_groups(s, zone_start + sep + 1):
                return cand, port, end, False
            is_dot = zone[sep] == "."
            if not is_dot:
                while sep > 0 and zone[sep - 1] in "-_%":
                    sep -= 1
            if sep > 0:
                return cand[: pct_idx + 1 + sep], "", zone_start + sep, is_dot
            return cand[:pct_idx], "", cand_start + pct_idx, False
        if (
            not (port and _has_leading_ipv6_prefix_at(s, port_start))
            and _has_leading_ipv6_prefix_at(s, zone_start)
            and not _has_overlong_colon_hex_groups(s, zone_start)
        ):
            return cand[:pct_idx], "", cand_start + pct_idx, False

    # 3. Trailing [-_] in %zone immediately before bracketed IPv6.
    if not port and _starts_with_bracketed_v6_prefix(s, end):
        sep = len(zone)
        while sep > 0 and zone[sep - 1] in "-_":
            sep -= 1
        if sep < len(zone):
            if sep > 0:
                return cand[: pct_idx + 1 + sep], "", zone_start + sep, False
            return cand[:pct_idx], "", cand_start + pct_idx, False

    return cand, port, end, False


def _normalize_ipv6_zone(raw: str) -> str:
    """Decode RFC 6874 '%25' -> '%' at the first '%' only when a non-empty zone follows."""
    if ":" not in raw:
        return raw
    pct = raw.find("%")
    if pct >= 0 and raw.startswith("%25", pct) and len(raw) > pct + 3:
        return raw[: pct + 1] + raw[pct + 3 :]
    return raw


def _is_valid_ipv6_str(cand: str) -> bool:
    if not cand:
        return False
    if "%" in cand:
        norm = _normalize_ipv6_zone(cand)
        ip_part, zone_part = norm.split("%", 1)
        if not zone_part:
            return False
        try:
            socket.inet_pton(socket.AF_INET6, ip_part)
        except OSError:
            return False
        return True
    try:
        socket.inet_pton(socket.AF_INET6, cand)
    except OSError:
        return False
    return True


def _parse_ip_addr(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    norm = _normalize_ipv6_zone(raw)
    if ":" in norm and "%" in norm:
        ip_part, zone_part = norm.split("%", 1)
        if not zone_part:
            raise ValueError(f"empty IPv6 zone in {raw!r}")
        if "%" in zone_part:
            # Mirror Go netip.ParseAddr, which accepts any non-empty zone string
            # (including pct-encoded zones containing '%'); preserve non-None
            # scope_id so _is_doc_redacted_ip rejects zoned addresses.
            base = ipaddress.IPv6Address(ip_part)
            return ipaddress.IPv6Address(f"{base.compressed}%z")
    return ipaddress.ip_address(norm)


def _canonical_ipv6_bytes(packed: bytes) -> str:
    """Return RFC 5952 compressed IPv6 from 16-byte big-endian bytes, matching Go netip."""
    if packed[:12] == _V6_ZERO12:
        return ipaddress.IPv6Address(packed).compressed
    return socket.inet_ntop(socket.AF_INET6, packed)


def _canonical_ipv6(addr: ipaddress.IPv6Address) -> str:
    """Return RFC 5952 compressed IPv6 (zone stripped), matching Go netip.Addr.String()."""
    return _canonical_ipv6_bytes(addr.packed)


def _is_private_or_special_v4_bytes(packed: bytes) -> bool:
    """Return True for RFC 1918/6598/3927/5737/2544/multicast/reserved IPv4 ranges."""
    b0, b1, b2 = packed[0], packed[1], packed[2]
    return (
        b0 in (0, 10, 127)
        or b0 >= 224
        or (b0 == 100 and 64 <= b1 <= 127)
        or (b0 == 169 and b1 == 254)
        or (b0 == 172 and 16 <= b1 <= 31)
        or (b0 == 192 and b1 == 168)
        or (b0 == 192 and b1 == 0 and b2 == 2)
        or (b0 == 198 and b1 in (18, 19))
        or (b0 == 198 and b1 == 51 and b2 == 100)
        or (b0 == 203 and b1 == 0 and b2 == 113)
    )


def _has_trailing_port_or_brackets(val: str) -> bool:
    if val.startswith("["):
        return True
    if val.count(":") == 1:
        _, port = val.split(":", 1)
        return _is_valid_port(port)
    return False


def _looks_like_target_before_sni(left: str, right: str, scheme: str) -> bool:
    """Detect PQCMap 'host[:port]@sni' target syntax versus RFC 3986 'userinfo@host[:port]'."""
    if _has_trailing_port_or_brackets(right):
        return False
    if left.startswith("["):
        return True
    h_part, sep, p_part = left.rpartition(":")
    cand_host = h_part if (sep and _is_valid_port(p_part)) else left
    try:
        _parse_ip_addr(cand_host)
        return True
    except ValueError:
        pass
    return bool(
        scheme.lower() in _SNI_TARGET_SCHEMES
        and sep
        and _is_valid_port(p_part)
        and "." in h_part
        and ":" not in right
    )


class Redactor:
    """Stateless keyed HMAC-SHA256 pseudonymizer with MAC-tagged idempotent sentinels."""

    def __init__(self, key: str | None = None) -> None:
        if key is not None and (not isinstance(key, str) or not key.strip()):
            raise ValueError("redact key must be a non-empty string")
        self._key = key.encode("utf-8") if key is not None else secrets.token_bytes(32)

    def _mac(self, domain: str, data: bytes) -> bytes:
        return mac(self._key, domain, data)

    def _expand_mac(self, domain: str, raw: bytes, length: int) -> bytes:
        out = bytearray()
        counter = 0
        while len(out) < length:
            out.extend(self._mac(domain, bytes([counter]) + raw))
            counter += 1
        return bytes(out[:length])

    def _is_valid_host_sentinel(self, value: str) -> bool:
        m = _REDACTED_HOST_RE.match(value)
        if not m:
            return False
        payload, tag = m.group(1), m.group(2)
        expected = self._mac("sentinel-host", payload.encode("ascii"))[:2].hex()
        return hmac.compare_digest(tag, expected)

    def _is_valid_token_sentinel(self, value: str) -> bool:
        m = _REDACTED_TOK_RE.match(value)
        if not m:
            return False
        payload, tag = m.group(1), m.group(2)
        expected = self._mac("sentinel-tok", payload.encode("ascii"))[:2].hex()
        return hmac.compare_digest(tag, expected)

    def _is_valid_path_sentinel(self, value: str) -> bool:
        m = _REDACTED_PATH_RE.match(value)
        if not m:
            return False
        payload, tag = m.group(1), m.group(2)
        expected = self._mac("sentinel-path", payload.encode("ascii"))[:2].hex()
        return hmac.compare_digest(tag, expected)

    def _is_safe_at_token(self, tok: str) -> bool:
        """Allow only exact standard SSH @-algorithms or MAC-verified redacted @-sentinels."""
        if tok in KNOWN_SSH_AT_ALGOS:
            return True
        if len(tok) > 1 and tok[0] in "+-" and tok[1:] in KNOWN_SSH_AT_ALGOS:
            return True
        m = _REDACTED_AT_TOK_RE.match(tok)
        if not m:
            return False
        tok_payload, tok_tag, host_payload, host_tag = m.groups()
        exp_tok = self._mac("sentinel-tok", tok_payload.encode("ascii"))[:2].hex()
        if not hmac.compare_digest(tok_tag, exp_tok):
            return False
        if host_payload is not None:
            exp_host = self._mac("sentinel-host", host_payload.encode("ascii"))[:2].hex()
            if not hmac.compare_digest(host_tag, exp_host):
                return False
        return True

    def _pseudonymize_v4_bytes(self, packed: bytes) -> str:
        canon = f"{packed[0]}.{packed[1]}.{packed[2]}.{packed[3]}"
        d = self._mac("ipv4", canon.encode("ascii"))
        return f"198.{18 + (d[0] & 1)}.{d[1]}.{1 + (d[2] % 254)}"

    def _pseudonymize_v6_bytes(self, packed: bytes) -> str:
        canon = _canonical_ipv6_bytes(packed)
        d = self._mac("ipv6", canon.encode("ascii"))
        return socket.inet_ntop(socket.AF_INET6, _V6_RFC3849_PREFIX + d[:12])

    def _pseudonymize_ip(self, addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
        if addr.version == 4:
            return self._pseudonymize_v4_bytes(addr.packed)
        return self._pseudonymize_v6_bytes(addr.packed)

    def ipv4(self, value: str) -> str:
        if not value:
            return value
        raw = value.strip()
        if raw.startswith("[") and raw.endswith("]"):
            raw = raw[1:-1].strip()
        try:
            addr = _parse_ip_addr(raw)
        except ValueError:
            return self.token(value)
        return self._pseudonymize_ip(addr)

    def ipv6(self, value: str) -> str:
        if not value:
            return value
        raw = value.strip()
        if raw.startswith("[") and raw.endswith("]"):
            raw = raw[1:-1].strip()
        try:
            addr = _parse_ip_addr(raw)
        except ValueError:
            return self.token(value)
        return self._pseudonymize_ip(addr)

    def _format_ip_for_scan(
        self,
        addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
        *,
        scan_already_redacted: bool,
    ) -> str:
        if scan_already_redacted and _is_doc_redacted_ip(addr):
            return str(addr) if addr.version == 4 else _canonical_ipv6(addr)
        return self._pseudonymize_ip(addr)

    def ip(self, value: str) -> str:
        return self.ip_for_scan(value, scan_already_redacted=False)

    def ip_for_scan(self, ip_str: str, *, scan_already_redacted: bool = False) -> str:
        if not ip_str:
            return ip_str
        raw = ip_str.strip()
        if raw.startswith("[") and raw.endswith("]"):
            raw = raw[1:-1].strip()
        try:
            addr = _parse_ip_addr(raw)
        except ValueError:
            return (
                self.host_for_scan(raw, scan_already_redacted=scan_already_redacted)
                if raw
                else self.token(ip_str)
            )
        return self._format_ip_for_scan(addr, scan_already_redacted=scan_already_redacted)

    def _redact_hostname(self, host_key: str) -> str:
        if self._is_valid_host_sentinel(host_key):
            return host_key
        payload = self._mac("host", host_key.encode("utf-8"))[:5].hex()
        tag = self._mac("sentinel-host", payload.encode("ascii"))[:2].hex()
        return f"host-{payload}{tag}.redacted.local"

    def host(self, value: str) -> str:
        return self.host_for_scan(value, scan_already_redacted=False)

    def host_for_scan(self, host_str: str, *, scan_already_redacted: bool = False) -> str:
        if not host_str:
            return host_str
        raw = host_str.strip()
        if raw.startswith("[") and raw.endswith("]"):
            inner = raw[1:-1].strip()
            if not inner:
                return self.token(host_str)
            try:
                addr = _parse_ip_addr(inner)
                return self._format_ip_for_scan(
                    addr, scan_already_redacted=scan_already_redacted
                )
            except ValueError:
                raw = inner
        key = raw.lower().rstrip(".")
        if not key:
            return self.token(host_str)
        prefix = ""
        while key.startswith("*."):
            prefix += "*."
            key = key[2:]
        if not key:
            return self.token(host_str)
        if not prefix:
            try:
                addr = _parse_ip_addr(key)
                return self._format_ip_for_scan(
                    addr, scan_already_redacted=scan_already_redacted
                )
            except ValueError:
                pass
        return f"{prefix}{self._redact_hostname(key)}"

    def _redact_host_port(
        self,
        hp: str,
        *,
        bracket_bare_v6: bool,
        scan_already_redacted: bool = False,
    ) -> str:
        if not hp:
            return ""
        if hp.startswith("["):
            close = hp.find("]")
            if close < 0:
                inner_bad = hp[1:].strip()
                return (
                    self.host_for_scan(inner_bad, scan_already_redacted=scan_already_redacted)
                    if inner_bad
                    else self.token(hp)
                )
            inner = hp[1:close].strip()
            tail = hp[close + 1 :]
            if not inner:
                red_host = self.token(hp[: close + 1])
            else:
                try:
                    addr = _parse_ip_addr(inner)
                    red_ip = self._format_ip_for_scan(
                        addr, scan_already_redacted=scan_already_redacted
                    )
                    red_host = f"[{red_ip}]" if addr.version == 6 else red_ip
                except ValueError:
                    red_host = self.host_for_scan(
                        inner, scan_already_redacted=scan_already_redacted
                    )
            if not tail:
                return red_host
            if tail.startswith(":"):
                p_str = tail[1:]
                if not p_str:
                    return red_host
                if _is_valid_port(p_str):
                    return f"{red_host}:{p_str}"
                return f"{red_host}:{self.token(p_str)}"
            return f"{red_host}-{self.token(tail)}"

        if hp.count(":") >= 2:
            try:
                addr = _parse_ip_addr(hp)
                red_ip = self._format_ip_for_scan(
                    addr, scan_already_redacted=scan_already_redacted
                )
                return f"[{red_ip}]" if (addr.version == 6 and bracket_bare_v6) else red_ip
            except ValueError:
                h_cand, _, p_cand = hp.rpartition(":")
                if h_cand and p_cand:
                    try:
                        addr = _parse_ip_addr(h_cand)
                        red_ip = self._format_ip_for_scan(
                            addr, scan_already_redacted=scan_already_redacted
                        )
                        red_p = p_cand if _is_valid_port(p_cand) else self.token(p_cand)
                        return f"[{red_ip}]:{red_p}" if addr.version == 6 else f"{red_ip}:{red_p}"
                    except ValueError:
                        pass
                return self.host_for_scan(hp, scan_already_redacted=scan_already_redacted)

        if hp.count(":") == 1:
            h_part, p_part = hp.split(":", 1)
            red_h = (
                self.host_for_scan(h_part, scan_already_redacted=scan_already_redacted)
                if h_part
                else ""
            )
            if not p_part:
                return red_h
            if _is_valid_port(p_part):
                return f"{red_h}:{p_part}" if red_h else f":{p_part}"
            red_p = self.token(p_part)
            return f"{red_h}:{red_p}" if red_h else f":{red_p}"

        return self.host_for_scan(hp, scan_already_redacted=scan_already_redacted)

    def endpoint(self, endpoint_key: str) -> str:
        return self.endpoint_for_scan(endpoint_key, scan_already_redacted=False)

    def endpoint_for_scan(
        self, endpoint: str, *, scan_already_redacted: bool = False
    ) -> str:
        if not endpoint:
            return endpoint
        m = _SCHEME_RE.match(endpoint)
        if m:
            scheme = m.group(1)
            scheme_prefix = f"{scheme}://"
            rest = m.group(2)
            has_scheme = True
        else:
            scheme = ""
            scheme_prefix = ""
            rest = endpoint
            has_scheme = False

        frag: str | None = None
        if "#" in rest:
            rest, frag = rest.split("#", 1)

        query: str | None = None
        if "?" in rest:
            rest, query = rest.split("?", 1)

        raw_path = ""
        if "/" in rest:
            authority, p_tail = rest.split("/", 1)
            raw_path = f"/{p_tail}"
        else:
            authority = rest

        if "@" in authority:
            left, right = authority.rsplit("@", 1)
            if _looks_like_target_before_sni(left, right, scheme):
                red_left = self._redact_host_port(
                    left,
                    bracket_bare_v6=has_scheme,
                    scan_already_redacted=scan_already_redacted,
                )
                red_right = (
                    self.host_for_scan(right, scan_already_redacted=scan_already_redacted)
                    if right
                    else ""
                )
                red_auth = f"{red_left}@{red_right}" if red_right else red_left
            else:
                red_user = self.token(left) if left else ""
                red_hp = self._redact_host_port(
                    right,
                    bracket_bare_v6=has_scheme,
                    scan_already_redacted=scan_already_redacted,
                )
                red_auth = f"{red_user}@{red_hp}" if red_user else red_hp
        else:
            red_auth = self._redact_host_port(
                authority,
                bracket_bare_v6=has_scheme,
                scan_already_redacted=scan_already_redacted,
            )

        red_path = raw_path if not raw_path or raw_path == "/" else self.path(raw_path)

        red_query = ""
        if query is not None:
            if not query:
                red_query = "?"
            else:
                out_parts: list[str] = []
                for raw_seg in re.split(r"([&;])", query):
                    if raw_seg in {"&", ";"}:
                        out_parts.append(raw_seg)
                        continue
                    if not raw_seg:
                        continue
                    if "=" in raw_seg:
                        raw_k, raw_v = raw_seg.split("=", 1)
                        k = urllib.parse.unquote_plus(raw_k)
                        v = urllib.parse.unquote_plus(raw_v)
                        if k.lower() == "sni":
                            red_v = (
                                urllib.parse.quote_plus(
                                    self.host_for_scan(
                                        v, scan_already_redacted=scan_already_redacted
                                    )
                                )
                                if v
                                else ""
                            )
                            out_parts.append(f"sni={red_v}")
                        else:
                            red_k = urllib.parse.quote_plus(self.token(k)) if k else ""
                            red_v = urllib.parse.quote_plus(self.token(v)) if v else ""
                            out_parts.append(f"{red_k}={red_v}")
                    else:
                        k = urllib.parse.unquote_plus(raw_seg)
                        out_parts.append(urllib.parse.quote_plus(self.token(k)) if k else "")
                red_query = f"?{''.join(out_parts)}"

        red_frag = ""
        if frag is not None:
            red_frag = f"#{self.token(frag)}" if frag else "#"

        return f"{scheme_prefix}{red_auth}{red_path}{red_query}{red_frag}"

    def path(self, value: str) -> str:
        if not value:
            return value
        if self._is_valid_path_sentinel(value):
            return value
        payload = self._mac("path", value.encode("utf-8"))[:4].hex()
        tag = self._mac("sentinel-path", payload.encode("ascii"))[:2].hex()
        return f"/redacted/{payload}{tag}"

    def token(self, value: str) -> str:
        if not value:
            return value
        if self._is_valid_token_sentinel(value):
            return value
        payload = self._mac("tok", value.encode("utf-8"))[:4].hex()
        tag = self._mac("sentinel-tok", payload.encode("ascii"))[:2].hex()
        return f"redacted-{payload}{tag}"

    def digest_bytes(self, raw: bytes) -> bytes:
        if not isinstance(raw, (bytes, bytearray)):
            raise ValueError(f"digest must be bytes, got {type(raw).__name__}")
        raw_bytes = bytes(raw)
        n = len(raw_bytes)
        if n not in _ALLOWED_DIGEST_LENS:
            raise ValueError(
                f"unsupported digest length {n}; expected one of {sorted(_ALLOWED_DIGEST_LENS)}"
            )
        sentinel_domain = f"sentinel-digest{n}"
        expected_tag = self._mac(sentinel_domain, raw_bytes[: n - 4])[:4]
        if hmac.compare_digest(raw_bytes[n - 4 :], expected_tag):
            return raw_bytes
        body = self._expand_mac(f"digest{n}", raw_bytes, n - 4)
        tag = self._mac(sentinel_domain, body)[:4]
        return body + tag

    def sha256_digest(self, value: str) -> str:
        if not value:
            return value
        m = _SHA256_PREFIXED_RE.match(value)
        if m:
            raw32 = bytes.fromhex(m.group(1))
            return "sha256:" + self.digest_bytes(raw32).hex()
        return self.token(value)

    def hex_digest(self, value: str) -> str:
        if not value:
            return value
        if len(value) in _ALLOWED_HEX_DIGEST_LENS and _HEX_ONLY_RE.match(value):
            return self.digest_bytes(bytes.fromhex(value)).hex()
        return self.token(value)

    def ssh_fingerprint(self, value: str) -> str:
        if not value:
            return value
        m = _SSH_B64_FP_RE.match(value)
        if m:
            b64_raw = m.group(1)
            try:
                raw32 = base64.b64decode(f"{b64_raw}=", validate=True)
            except (ValueError, binascii.Error):
                return self.token(value)
            if (
                len(raw32) == 32
                and base64.b64encode(raw32).decode("ascii").rstrip("=") == b64_raw
            ):
                out_raw = self.digest_bytes(raw32)
                return "SHA256:" + base64.b64encode(out_raw).decode("ascii").rstrip("=")
        return self.token(value)

    def serial_hex(self, value: str) -> str:
        if not value:
            return value
        canon = canonical_serial(value)
        if canon is None:
            return self.token(value)
        if 1 <= len(canon) <= 32:
            cand = canon.zfill(32)
            expected = self._mac("sentinel-serial", cand[:24].encode("ascii"))[:4].hex()
            if hmac.compare_digest(cand[24:], expected):
                return cand
        body = self._mac("serial", canon.encode("ascii"))[:12].hex()
        tag = self._mac("sentinel-serial", body.encode("ascii"))[:4].hex()
        return f"{body}{tag}"

    def oid(self, value: str) -> str:
        if not value:
            return value
        s = value.strip()
        if not _OID_RE.match(s):
            return self.token(value)
        if s.startswith(_SAFE_OID_PREFIXES) or s == _DOC_PEN_OID:
            return s
        a, b = struct.unpack(">II", self._mac("pen-oid", s.encode("ascii"))[:8])
        return f"{_DOC_PEN_OID}.{a}.{b}"

    def coarsen_date(self, ts: str) -> str:
        if not ts:
            return ts
        try:
            return coarsen_rfc3339_month(ts)
        except ValueError:
            return self.token(ts)

    def redact_ssh_algo(self, value: str) -> str:
        """Redact non-standard RFC 4251 '@<domain>' SSH algorithms; preserve standard ones."""
        return _redact_ssh_algo_impl(value, self)

    def _redact_hosts_in_chunk(self, text: str) -> str:
        """Scan plain text linearly for ASCII, wildcard, '_', leading './-', and IDN hosts."""
        if "." not in text:
            return text
        n = len(text)
        out: list[str] = []
        i = 0
        while i < n:
            ch = text[i]
            if ch == "." and i + 1 < n and text[i + 1] == ".":
                dot_start = i
                while i < n and text[i] == ".":
                    i += 1
                out.append(text[dot_start:i])
                continue

            is_wc_start = text.startswith("*.", i) and i + 2 < n and text[i + 2] != "."
            is_lead_dot = ch == "." and i + 1 < n and _is_host_label_char(text[i + 1])
            if not (is_wc_start or is_lead_dot or _is_host_label_char(ch)):
                out.append(ch)
                i += 1
                continue

            start = i
            while text.startswith("*.", i) and i + 2 < n and text[i + 2] != ".":
                i += 2
            while i < n:
                cur = text[i]
                if cur == ".":
                    if i + 1 < n and text[i + 1] == ".":
                        break
                    i += 1
                elif _is_host_label_char(cur):
                    i += 1
                else:
                    break

            raw = text[start:i]
            trail = ""
            core = raw
            while core and core[-1] in ".-":
                trail = core[-1] + trail
                core = core[:-1]

            if not core or "." not in core:
                out.append(raw)
                continue

            body = core
            while body.startswith("*."):
                body = body[2:]
            if body.startswith("."):
                body = body[1:]

            labels = body.split(".")
            if (
                len(labels) < 2
                or any(not lbl or len(lbl) > 128 for lbl in labels)
                or not _is_valid_tld(labels[-1])
            ):
                out.append(raw)
                continue

            sentinel_cand = core
            while sentinel_cand.startswith("*."):
                sentinel_cand = sentinel_cand[2:]
            if (
                self._is_valid_host_sentinel(sentinel_cand)
                or core.lower() == "redacted.local"
                or _SEMVER_TAG_RE.match(core)
            ):
                out.append(raw)
                continue

            out.append(self.host(core))
            if trail:
                out.append(trail)

        return "".join(out)

    def _redact_ipv6_in_chunk(self, s: str, *, scan_already_redacted: bool = False) -> str:
        """Mirror Go redactIPv6InChunk line-for-line in strict O(N) time."""
        n = len(s)
        parts: list[str] = []
        pos = 0
        search_pos = 0
        v6_search = _IPV6_RE.search
        alnum_match = _ASCII_ALNUM_RUN_RE.match
        tail_match = _ASCII_TAIL_RUN_RE.match
        alnum_chars = _ASCII_ALNUM

        while search_pos < n:
            m = v6_search(s, search_pos)
            if m is None:
                break
            start = m.start()
            end = m.end()

            # Bracketed branch: [b_addr](:b_port)?
            b_addr = m.group("b_addr")
            if b_addr is not None:
                b_addr_start, b_addr_end = m.span("b_addr")
                if _has_zone_embedded_v4_range(b_addr, s, b_addr_start):
                    search_pos = start + 1
                    continue
                port = ""
                b_port = m.group("b_port")
                if b_port is not None:
                    port_start = m.start("b_port")
                    port, end = _trim_port_range_continuation(b_port, s, port_start, end)
                    if port and (
                        (
                            _has_dot_digit_follow_at(s, end)
                            and (_is_valid_port(port) or _has_leading_v4_tail_at(s, port_start))
                        )
                        or (
                            _has_colon_follow_at(s, end)
                            and not _has_leading_v4_tail_at(s, end + 1)
                            and _has_leading_ipv6_prefix_at(s, port_start)
                            and not (
                                _is_valid_port(port)
                                and _has_overlong_colon_hex_groups(s, port_start)
                                and _has_leading_ipv6_prefix_at(s, end + 1)
                            )
                        )
                    ):
                        port = ""
                        end = b_addr_end + 1
                red_ip = self._redact_ipv6_cand_for_scan(
                    b_addr, scan_already_redacted=scan_already_redacted
                )
                if red_ip is None:
                    search_pos = start + 1
                    continue
                red = f"[{red_ip}]"
                if port:
                    red_port = port if _is_valid_port(port) else self.token(port)
                    red = f"{red}:{red_port}"
                parts.append(s[pos:start])
                parts.append(red)
                pos = end
                search_pos = end
                continue

            # Unbracketed branch: u_addr(:u_port)?
            if start > 0 and s[start - 1] in alnum_chars:
                am = alnum_match(s, start)
                search_pos = am.end() if am is not None else start + 1
                continue
            if (
                pos > 0
                and start == pos
                and start + 2 < n
                and s[start] == ":"
                and s[start + 1] == ":"
                and s[start + 2] == ":"
                and (start + 3 >= n or s[start + 3] != ":")
            ):
                search_pos = start + 1
                continue
            if start >= 2 and s[start - 2] == ":" and s[start - 1] == ":":
                search_pos = end
                continue
            prev1 = s[start - 1] if start >= 1 else ""
            if prev1 == ":":
                win_start = max(pos, start - 6)
                prefix_win = s[win_start : start - 1]
                if win_start > pos:
                    prefix_win = "x" + prefix_win
                if _HEX_GROUP_BEFORE_COLON_RE.search(prefix_win):
                    search_pos = end
                    continue
            u_addr_start, u_addr_end = m.span("u_addr")
            cand = m.group("u_addr")
            if not cand or (
                cand.startswith("::") and prev1 == ":" and not (pos > 0 and start == pos + 1)
            ):
                search_pos = end
                continue
            port = ""
            port_start = -1
            u_port = m.group("u_port")
            if u_port is not None:
                if _has_dot_digit_follow_at(s, end) and _has_leading_v4_tail_at(s, u_addr_end + 1):
                    end = u_addr_end
                else:
                    if cand.endswith(":"):
                        search_pos = end
                        continue
                    port_start = m.start("u_port")
                    port = u_port
            elif _has_dot_digit_follow_at(s, end):
                last_colon = cand.rfind(":")
                if (
                    0 < last_colon < len(cand) - 1
                    and cand[last_colon - 1] != ":"
                    and _has_leading_v4_tail_at(s, u_addr_start + last_colon + 1)
                    and _is_valid_ipv6_str(cand[:last_colon])
                ):
                    cand = cand[:last_colon]
                    end = u_addr_start + last_colon

            if end < n and (s[end] in alnum_chars or s[end] in "_-"):
                next_is_alnum = s[end] in alnum_chars
                if port:
                    if next_is_alnum:
                        search_pos = end
                        continue
                else:
                    tm = tail_match(s, end)
                    tail_end = tm.end() if tm is not None else end
                    tail_has_follow = (
                        _has_colon_follow_at(s, tail_end)
                        or _has_dot_digit_follow_at(s, tail_end)
                        or _starts_with_bracketed_v6_prefix(s, tail_end)
                    )
                    full_tok = s[start:tail_end]
                    last_colon = cand.rfind(":")
                    split_ok = False
                    if (
                        (next_is_alnum or not tail_has_follow)
                        and 0 < last_colon < len(cand) - 1
                        and cand[last_colon - 1] != ":"
                        and _is_ascii_hex(cand[last_colon + 1 :])
                        and _is_valid_ipv6_str(cand[:last_colon])
                    ):
                        cand = full_tok[:last_colon]
                        port = full_tok[last_colon + 1 :]
                        port_start = u_addr_start + last_colon + 1
                        end = tail_end
                        split_ok = True
                    if not split_ok and next_is_alnum:
                        am = alnum_match(s, end)
                        search_pos = am.end() if am is not None else end + 1
                        continue

            if port:
                port, end = _trim_port_range_continuation(port, s, port_start, end)
            cand, port, end, zone_dot_trimmed = _trim_zone_range_continuation(
                cand, port, s, u_addr_start, end
            )
            unambig_cand = "%" in cand or "." in cand
            if not zone_dot_trimmed and _has_dot_digit_follow_at(s, end):
                if unambig_cand and port:
                    if _is_valid_port(port) or _has_leading_v4_tail_at(s, port_start):
                        port = ""
                        end = port_start - 1
                else:
                    search_pos = end
                    continue
            if _has_colon_follow_at(s, end) and not _has_leading_v4_tail_at(s, end + 1):
                if unambig_cand:
                    if (
                        port
                        and _has_leading_ipv6_prefix_at(s, port_start)
                        and not (
                            _is_valid_port(port)
                            and _has_overlong_colon_hex_groups(s, port_start)
                            and _has_leading_ipv6_prefix_at(s, end + 1)
                        )
                    ):
                        port = ""
                        end = port_start - 1
                elif not (port and _is_valid_port(port) and len(port) == 5):
                    search_pos = end
                    continue
            red_ip = self._redact_ipv6_cand_for_scan(
                cand, scan_already_redacted=scan_already_redacted
            )
            if red_ip is None:
                search_pos = end
                continue
            parts.append(s[pos:start])
            if port:
                red_port = port if _is_valid_port(port) else self.token(port)
                parts.append(f"[{red_ip}]:{red_port}")
            else:
                parts.append(red_ip)
            pos = end
            search_pos = end

        if pos == 0:
            return s
        parts.append(s[pos:])
        return "".join(parts)

    def _redact_ipv6_cand_for_scan(
        self, cand: str, *, scan_already_redacted: bool = False
    ) -> str | None:
        if "%" in cand:
            norm_cand = _normalize_ipv6_zone(cand)
            ip_part, zone_part = norm_cand.split("%", 1)
            if not zone_part:
                return None
            try:
                packed = socket.inet_pton(socket.AF_INET6, ip_part)
            except OSError:
                return None
            return self._pseudonymize_v6_bytes(packed)
        try:
            packed = socket.inet_pton(socket.AF_INET6, cand)
        except OSError:
            return None
        if scan_already_redacted and packed[:4] == _V6_RFC3849_PREFIX:
            return _canonical_ipv6_bytes(packed)
        return self._pseudonymize_v6_bytes(packed)

    def _redact_plain_chunk(self, chunk: str, *, scan_already_redacted: bool = False) -> str:
        if not chunk:
            return chunk

        out = (
            self._redact_ipv6_in_chunk(chunk, scan_already_redacted=scan_already_redacted)
            if ":" in chunk
            else chunk
        )
        out = self._redact_hosts_in_chunk(out)
        s_v4 = out

        def repl_v4(m: re.Match[str]) -> str:
            cand = m.group(1)
            try:
                packed = socket.inet_pton(socket.AF_INET, cand)
            except OSError:
                return cand
            if not _is_private_or_special_v4_bytes(packed):
                start = m.start()
                if _STRICT_VER_KW_RE.search(
                    s_v4, max(0, start - 48), start
                ) or _SEMVER_TAIL_RE.match(s_v4, m.end()):
                    return cand
            if scan_already_redacted and packed[0] == 198 and packed[1] in (18, 19):
                return f"{packed[0]}.{packed[1]}.{packed[2]}.{packed[3]}"
            return self._pseudonymize_v4_bytes(packed)

        return _IPV4_RE.sub(repl_v4, s_v4) if "." in s_v4 else s_v4

    def _redact_at_token(self, raw: str) -> str:
        lead, core, trail = _strip_outer_at_token_punct(raw)
        if core == "@":
            return raw
        if self._is_safe_at_token(core):
            return f"{lead}{core}{trail}"
        if "," in core and '"' not in core and "'" not in core:
            items = core.split(",")
            if all(item and ("@" in item or _is_safe_ssh_list_item(item)) for item in items):
                red_items = [
                    item
                    if (
                        self._is_safe_at_token(item)
                        if "@" in item
                        else _is_safe_ssh_list_item(item)
                    )
                    else self.token(item)
                    for item in items
                ]
                return f"{lead}{','.join(red_items)}{trail}"
        return f"{lead}{self.token(core)}{trail}"

    def _redact_non_uri_segment(
        self, segment: str, *, scan_already_redacted: bool = False
    ) -> str:
        if not segment:
            return segment
        if "@" not in segment:
            return self._redact_plain_chunk(segment, scan_already_redacted=scan_already_redacted)
        parts: list[str] = []
        pos = 0
        for m in _NON_WS_AT_TOK_RE.finditer(segment):
            if m.start() > pos:
                parts.append(
                    self._redact_plain_chunk(
                        segment[pos : m.start()],
                        scan_already_redacted=scan_already_redacted,
                    )
                )
            parts.append(self._redact_at_token(m.group(0)))
            pos = m.end()
        if pos < len(segment):
            parts.append(
                self._redact_plain_chunk(
                    segment[pos:], scan_already_redacted=scan_already_redacted
                )
            )
        return "".join(parts)

    def text(self, value: str, *, scan_already_redacted: bool = False) -> str:
        if not value:
            return value
        if "://" not in value:
            return self._redact_non_uri_segment(
                value, scan_already_redacted=scan_already_redacted
            )
        parts: list[str] = []
        pos = 0
        for start, end in _iter_uri_spans(value):
            if start > pos:
                parts.append(
                    self._redact_non_uri_segment(
                        value[pos:start],
                        scan_already_redacted=scan_already_redacted,
                    )
                )
            uri, tail = _trim_uri_token(value[start:end])
            parts.append(
                self.endpoint_for_scan(uri, scan_already_redacted=scan_already_redacted)
            )
            if tail:
                parts.append(
                    self._redact_non_uri_segment(
                        tail, scan_already_redacted=scan_already_redacted
                    )
                )
            pos = end
        if pos < len(value):
            parts.append(
                self._redact_non_uri_segment(
                    value[pos:], scan_already_redacted=scan_already_redacted
                )
            )
        return "".join(parts)


# ---------------------------------------------------------------------------
# Lab telemetry bridge-IP sanitizer (private-IP-only RFC 5737 mapping)
# ---------------------------------------------------------------------------

_BRIDGE_PRIVATE_V4_NETS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("169.254.0.0/16"),
)
_BRIDGE_PRIVATE_V6_NETS = (
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
)
_BRIDGE_H4 = r"[0-9a-fA-F]{1,4}"
_BRIDGE_V4_TAIL = r"(?:\d{1,3}\.){3}\d{1,3}"
_BRIDGE_V6_ZONE = r"(?:%+[0-9a-zA-Z_]+(?:[.-][0-9a-zA-Z_]+)*)?"
_BRIDGE_V6_BRACKET_ZONE = r"(?:%[0-9a-zA-Z_.:@-]+)?"
_BRIDGE_V6_CORE_NO_ZONE = (
    r"(?:"
    rf"(?:{_BRIDGE_H4}:){{6}}(?:{_BRIDGE_V4_TAIL}|{_BRIDGE_H4}:{_BRIDGE_H4})"
    rf"|::(?:(?:{_BRIDGE_H4}:){{0,5}}{_BRIDGE_V4_TAIL}|{_BRIDGE_H4}(?::{_BRIDGE_H4}){{0,6}})?"
    rf"|(?:{_BRIDGE_H4}:){{7}}:"
    rf"|(?:{_BRIDGE_H4}:){{6}}:(?:{_BRIDGE_H4})?"
    rf"|(?:{_BRIDGE_H4}:){{5}}:(?:{_BRIDGE_V4_TAIL}|{_BRIDGE_H4}(?::{_BRIDGE_H4})?)?"
    rf"|(?:{_BRIDGE_H4}:){{4}}:(?:(?:{_BRIDGE_H4}:)?{_BRIDGE_V4_TAIL}|{_BRIDGE_H4}(?::{_BRIDGE_H4}){{0,2}})?"
    rf"|(?:{_BRIDGE_H4}:){{3}}:(?:(?:{_BRIDGE_H4}:){{0,2}}{_BRIDGE_V4_TAIL}|{_BRIDGE_H4}(?::{_BRIDGE_H4}){{0,3}})?"
    rf"|(?:{_BRIDGE_H4}:){{2}}:(?:(?:{_BRIDGE_H4}:){{0,3}}{_BRIDGE_V4_TAIL}|{_BRIDGE_H4}(?::{_BRIDGE_H4}){{0,4}})?"
    rf"|{_BRIDGE_H4}::(?:(?:{_BRIDGE_H4}:){{0,4}}{_BRIDGE_V4_TAIL}|{_BRIDGE_H4}(?::{_BRIDGE_H4}){{0,5}})?"
    r")"
)
_BRIDGE_V6_CORE = rf"{_BRIDGE_V6_CORE_NO_ZONE}{_BRIDGE_V6_ZONE}"
_BRIDGE_V6_BRACKET_CORE = rf"{_BRIDGE_V6_CORE_NO_ZONE}{_BRIDGE_V6_BRACKET_ZONE}"
_BRIDGE_IPV6_TOKEN_RE = re.compile(
    rf"\[(?P<b_addr>{_BRIDGE_V6_BRACKET_CORE})\]"
    rf"|(?<![0-9a-zA-Z])(?P<u_addr>{_BRIDGE_V6_CORE})(?::(?P<u_port>\d{{1,5}}))?(?![0-9a-zA-Z])",
    re.ASCII,
)
_BRIDGE_NEXT_HEX_GROUP_RE = re.compile(
    r":(?::[0-9a-fA-F]{1,4}(?![0-9a-zA-Z])|[0-9a-fA-F]{1,4}(?![0-9a-zA-Z]))",
    re.ASCII,
)
_BRIDGE_BRACKET_ZONE_DASH_HEX_COLON_RE = re.compile(r"-[0-9a-fA-F]{1,4}:", re.ASCII)
_BRIDGE_IPV4_AT_END_RE = re.compile(
    r"(?<![a-zA-Z0-9.])((?:\d{1,3}\.){3}\d{1,3})\Z",
    re.ASCII,
)
_BRIDGE_V6_ADDR_CHARS = frozenset("0123456789abcdefABCDEF:.")
_BRIDGE_LABEL_BOUNDARY_CHARS = frozenset(
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_.-%"
)
_BRIDGE_ZONE_SCAN_CHARS = frozenset(
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_.:@-"
)


def _is_bridge_valid_port(port: str) -> bool:
    return bool(port) and not port.startswith("0") and _is_valid_port(port)


def _canonical_private_ip(raw: str) -> str | None:
    stripped = raw.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(stripped)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv4Address):
        if any(addr in net for net in _BRIDGE_PRIVATE_V4_NETS):
            return str(addr)
        return None
    mapped = addr.ipv4_mapped
    if mapped is not None and any(mapped in net for net in _BRIDGE_PRIVATE_V4_NETS):
        return str(mapped)
    if any(addr in net for net in _BRIDGE_PRIVATE_V6_NETS):
        return addr.compressed
    return None


def _build_bridge_ip_mapping(found_ips: set[str]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    used_slots: set[int] = set()
    span = 250 - 10 + 1
    for canon in sorted(found_ips):
        digest = hashlib.sha256(canon.encode("ascii")).digest()
        start = (int.from_bytes(digest[:4], "big") % span) + 10
        chosen = None
        for offset in range(span):
            cand = 10 + ((start - 10 + offset) % span)
            if cand not in used_slots:
                chosen = cand
                break
        if chosen is None:
            raise ValueError("more than 241 distinct bridge IPs encountered in lab telemetry")
        used_slots.add(chosen)
        mapping[canon] = f"192.0.2.{chosen}"
    return mapping


def _is_bridge_ipv6_before(text: str, end_idx: int) -> bool:
    j = end_idx - 1
    while j >= 0 and text[j] in _BRIDGE_V6_ADDR_CHARS:
        j -= 1
    tok = text[j + 1 : end_idx]
    if ":" not in tok:
        return False
    if tok.startswith(":") and not tok.startswith("::"):
        tok = tok[1:]
        if ":" not in tok:
            return False
    try:
        ipaddress.IPv6Address(tok)
        return True
    except ValueError:
        return False


def _is_bridge_ipv6_range_dash(text: str, dash_idx: int) -> bool:
    if dash_idx <= 0:
        return False
    if text[dash_idx - 1] == "]":
        open_idx = text.rfind("[", max(0, dash_idx - 128), dash_idx - 1)
        if open_idx == -1:
            return False
        inner = text[open_idx + 1 : dash_idx - 1].split("%", 1)[0]
        try:
            ipaddress.IPv6Address(inner)
            return True
        except ValueError:
            return False
    if _is_bridge_ipv6_before(text, dash_idx):
        return True
    z = dash_idx - 1
    floor = max(0, dash_idx - 65)
    while z >= floor and text[z] in _BRIDGE_ZONE_SCAN_CHARS:
        z -= 1
    if z > 0 and text[z] == "%" and z < dash_idx - 1:
        return _is_bridge_ipv6_before(text, z)
    return False


def _is_bridge_preceded_by_endpoint_colon(text: str, start: int) -> bool:
    if start < 2 or text[start - 1] != ":":
        return False
    if text[start - 2] == "]":
        return True
    win_start = max(0, start - 17)
    m_v4 = _BRIDGE_IPV4_AT_END_RE.search(text[win_start : start - 1])
    if m_v4 is None:
        return False
    try:
        ipaddress.IPv4Address(m_v4.group(1))
        return True
    except ValueError:
        return False


def _is_bridge_non_continuation_boundary(text: str, idx: int) -> bool:
    if idx <= 0:
        return False
    ch = text[idx - 1]
    if ch not in _BRIDGE_LABEL_BOUNDARY_CHARS:
        return False
    return not (ch == "-" and _is_bridge_ipv6_range_dash(text, idx - 1))


def _is_bridge_mid_label_start(text: str, start: int) -> bool:
    if start <= 0:
        return False
    ch = text[start - 1]
    if ch in {"_", ".", "%"}:
        return True
    return ch == "-" and not _is_bridge_ipv6_range_dash(text, start - 1)


def _is_bridge_ipv6_continuation_prefix(text: str, start: int, consumed_end: int) -> bool:
    if start <= consumed_end or start <= 0 or text[start - 1] != ":":
        return False
    if start - 1 <= consumed_end:
        return False
    if start >= 2 and text[start - 2] == ":":
        dc = start - 2
        if dc <= consumed_end:
            return False
        if not _is_bridge_non_continuation_boundary(text, dc):
            return True
        j = dc
        while j > consumed_end and dc - j < 4 and text[j - 1] in _ASCII_HEX:
            j -= 1
        return j < dc and not _is_bridge_non_continuation_boundary(text, j)
    c = start - 1
    j = c
    while j > consumed_end and c - j < 4 and text[j - 1] in _ASCII_HEX:
        j -= 1
    if j >= c:
        return False
    if _is_bridge_non_continuation_boundary(text, j):
        return False
    if _is_bridge_preceded_by_endpoint_colon(text, j):
        port_tok = text[j:c]
        if _is_bridge_valid_port(port_tok) or port_tok == "0":
            return False
    return True


def _has_unsafe_bracket_zone(b_addr: str, text: str, b_addr_start: int) -> bool:
    pct_idx = b_addr.find("%")
    if pct_idx < 0:
        return False
    zone = b_addr[pct_idx + 1 :]
    zone_start = b_addr_start + pct_idx + 1
    if (
        "::" in zone
        or _BRIDGE_BRACKET_ZONE_DASH_HEX_COLON_RE.search(zone) is not None
        or _has_zone_embedded_v4_range(b_addr, text, b_addr_start)
        or _IPV4_RE.search(zone) is not None
        or _has_leading_ipv6_prefix_at(text, zone_start)
    ):
        return True
    for idx, ch in enumerate(zone):
        if ch in "-_.:@" and _has_leading_ipv6_prefix_at(text, zone_start + idx + 1):
            return True
    return False


def _leading_v6_is_private_at(text: str, idx: int) -> bool:
    m = _BRIDGE_IPV6_TOKEN_RE.match(text, idx)
    if m is None:
        return False
    u_addr = m.group("u_addr")
    return u_addr is not None and _canonical_private_ip(u_addr) is not None


def _is_bridge_preceded_by_endpoint_port_colon(text: str, start: int) -> bool:
    if start < 3 or text[start - 1] != ":":
        return False
    j = start - 1
    while j > 0 and text[j - 1].isdigit() and (start - 1 - (j - 1)) <= 5:
        j -= 1
    port_str = text[j : start - 1]
    if not port_str or not (_is_bridge_valid_port(port_str) or port_str == "0"):
        return False
    return _is_bridge_preceded_by_endpoint_colon(text, j)


def _bridge_no_span_advance(
    text: str,
    start: int,
    u_addr: str,
    match_end: int,
    consumed_end: int,
    endpoint_port_end: int,
) -> tuple[int, int, int]:
    colon_idx = u_addr.find(":")
    if colon_idx != -1:
        if _is_bridge_mid_label_start(text, start):
            return start + colon_idx + 1, consumed_end, endpoint_port_end
        if _is_bridge_preceded_by_endpoint_colon(text, start):
            first_group = u_addr[:colon_idx]
            if _is_bridge_valid_port(first_group) or first_group == "0":
                port_end = start + colon_idx
                return port_end + 1, port_end, port_end
    return match_end, consumed_end, endpoint_port_end


def _iter_private_v6_spans(
    text: str,
    unambig_ips: set[str] | None = None,
) -> list[tuple[int, int, str, bool]]:
    spans: list[tuple[int, int, str, bool]] = []
    n = len(text)
    pos = 0
    consumed_end = 0
    endpoint_port_end = -1
    while (m := _BRIDGE_IPV6_TOKEN_RE.search(text, pos)) is not None:
        b_addr = m.group("b_addr")
        if b_addr is not None:
            if _has_unsafe_bracket_zone(b_addr, text, m.start("b_addr")):
                pos = m.start() + 1
                continue
            canon = _canonical_private_ip(b_addr)
            if canon is not None:
                spans.append((m.start(), m.end(), canon, True))
            pos = m.end()
            consumed_end = m.end()
            continue

        u_addr = m.group("u_addr")
        if u_addr is None:
            pos = m.end()
            continue
        start = m.start("u_addr")
        u_addr_end = m.end("u_addr")
        match_end = m.end()
        u_port = m.group("u_port")

        if "%" in u_addr:
            pct_idx = u_addr.find("%")
            zone_start = start + pct_idx + 1
            while zone_start < u_addr_end and text[zone_start] == "%":
                zone_start += 1
            trimmed_cand, trimmed_port, trimmed_end, _ = _trim_zone_range_continuation(
                u_addr, u_port or "", text, start, match_end
            )
            keep_zone_id = (
                trimmed_cand == u_addr[:pct_idx]
                and u_port is None
                and match_end < n
                and text[match_end] == ":"
                and (match_end + 1 >= n or text[match_end + 1] != ":")
                and _has_leading_ipv6_prefix_at(text, match_end + 1)
                and not (
                    _leading_v6_is_private_at(text, zone_start)
                    and not _leading_v6_is_private_at(text, match_end + 1)
                )
            )
            if not keep_zone_id:
                u_addr = trimmed_cand
                u_addr_end = start + len(u_addr)
                match_end = trimmed_end
                u_port = trimmed_port or None

        if _is_bridge_ipv6_continuation_prefix(text, start, consumed_end):
            pos, consumed_end, endpoint_port_end = _bridge_no_span_advance(
                text, start, u_addr, match_end, consumed_end, endpoint_port_end
            )
            continue
        if match_end + 1 < n and text[match_end] == "." and text[match_end + 1].isdigit():
            pos, consumed_end, endpoint_port_end = _bridge_no_span_advance(
                text, start, u_addr, match_end, consumed_end, endpoint_port_end
            )
            continue
        unambig_token = "%" in u_addr or "." in u_addr
        if not unambig_token and _BRIDGE_NEXT_HEX_GROUP_RE.match(text, match_end):
            pos, consumed_end, endpoint_port_end = _bridge_no_span_advance(
                text, start, u_addr, match_end, consumed_end, endpoint_port_end
            )
            continue

        if u_port is not None:
            if not _is_bridge_valid_port(u_port) and not (
                unambig_token or "::" in u_addr or len(u_port) > 4 or u_port == "0"
            ):
                pos, consumed_end, endpoint_port_end = _bridge_no_span_advance(
                    text, start, u_addr, match_end, consumed_end, endpoint_port_end
                )
                continue
            canon = _canonical_private_ip(u_addr)
            if canon is not None:
                spans.append((start, u_addr_end, canon, True))
                pos = match_end
                consumed_end = match_end
                if _is_bridge_valid_port(u_port) or u_port == "0":
                    endpoint_port_end = match_end
            elif unambig_token and (_is_bridge_valid_port(u_port) or u_port == "0"):
                pos = match_end
                consumed_end = match_end
                endpoint_port_end = match_end
            else:
                pos, consumed_end, endpoint_port_end = _bridge_no_span_advance(
                    text, start, u_addr, match_end, consumed_end, endpoint_port_end
                )
            continue

        split_canon: str | None = None
        split_end = u_addr_end
        is_unambig = True
        if not unambig_token and "::" in u_addr:
            last_colon = u_addr.rfind(":")
            if last_colon > 0 and u_addr[last_colon - 1] != ":":
                tail_port = u_addr[last_colon + 1 :]
                if _is_bridge_valid_port(tail_port):
                    head_canon = _canonical_private_ip(u_addr[:last_colon])
                    full_canon = _canonical_private_ip(u_addr)
                    has_port_ctx = (
                        (match_end < n and text[match_end] == ":")
                        or text.startswith("->", match_end)
                        or (start >= 2 and text[start - 2 : start] in {"->", "//"})
                        or endpoint_port_end == start - 1
                        or _is_bridge_preceded_by_endpoint_port_colon(text, start)
                    )
                    if head_canon is not None:
                        if has_port_ctx:
                            if (
                                unambig_ips is not None
                                and full_canon in unambig_ips
                                and head_canon not in unambig_ips
                            ):
                                split_canon = full_canon
                            else:
                                split_canon = head_canon
                                split_end = start + last_colon
                                is_unambig = False
                        elif (
                            unambig_ips is not None
                            and head_canon in unambig_ips
                            and full_canon not in unambig_ips
                        ):
                            split_canon = head_canon
                            split_end = start + last_colon
                            is_unambig = False

        if split_canon is not None:
            spans.append((start, split_end, split_canon, is_unambig))
            pos = match_end
            consumed_end = match_end
            continue

        canon = _canonical_private_ip(u_addr)
        if canon is not None:
            spans.append((start, u_addr_end, canon, True))
            pos = match_end
            consumed_end = match_end
        else:
            pos, consumed_end, endpoint_port_end = _bridge_no_span_advance(
                text, start, u_addr, match_end, consumed_end, endpoint_port_end
            )
    return spans


def _collect_bridge_ips_from_text(
    text: str,
    found: set[str],
    unambig_ips: set[str] | None = None,
    *,
    unambig_only: bool = False,
) -> None:
    if "." not in text and ":" not in text:
        return
    v6_ranges: list[tuple[int, int]] = []
    if ":" in text:
        for s_idx, e_idx, canon, is_unambig in _iter_private_v6_spans(text, unambig_ips):
            v6_ranges.append((s_idx, e_idx))
            if not unambig_only or is_unambig:
                found.add(canon)
    if "." in text:
        for m in _IPV4_RE.finditer(text):
            ms, me = m.span(1)
            if any(vs <= ms and me <= ve for vs, ve in v6_ranges):
                continue
            canon = _canonical_private_ip(m.group(1))
            if canon is not None:
                found.add(canon)


def _rewrite_bridge_ips_in_text(
    text: str,
    mapping: dict[str, str],
    unambig_ips: set[str] | None = None,
) -> str:
    if "." not in text and ":" not in text:
        return text
    out = text
    if ":" in out:
        v6_spans = _iter_private_v6_spans(out, unambig_ips)
        if v6_spans:
            parts: list[str] = []
            pos = 0
            for s_idx, e_idx, canon, _ in v6_spans:
                parts.append(out[pos:s_idx])
                parts.append(mapping.get(canon, out[s_idx:e_idx]))
                pos = e_idx
            parts.append(out[pos:])
            out = "".join(parts)

    if "." in out:

        def _sub_v4(match: re.Match[str]) -> str:
            raw = match.group(1)
            canon = _canonical_private_ip(raw)
            if canon is not None and canon in mapping:
                return mapping[canon]
            return raw

        out = _IPV4_RE.sub(_sub_v4, out)
    return out


def _walk_collect_bridge_ips(
    node: object,
    found: set[str],
    unambig_ips: set[str] | None = None,
    *,
    unambig_only: bool = False,
) -> None:
    if isinstance(node, str):
        _collect_bridge_ips_from_text(node, found, unambig_ips, unambig_only=unambig_only)
    elif isinstance(node, dict):
        for k, v in node.items():
            if isinstance(k, str):
                _collect_bridge_ips_from_text(k, found, unambig_ips, unambig_only=unambig_only)
            _walk_collect_bridge_ips(v, found, unambig_ips, unambig_only=unambig_only)
    elif isinstance(node, list):
        for item in node:
            _walk_collect_bridge_ips(item, found, unambig_ips, unambig_only=unambig_only)


def _walk_rewrite_bridge_ips(
    node: object,
    mapping: dict[str, str],
    unambig_ips: set[str] | None = None,
) -> object:
    if isinstance(node, str):
        return _rewrite_bridge_ips_in_text(node, mapping, unambig_ips)
    if isinstance(node, dict):
        return {
            (
                _rewrite_bridge_ips_in_text(k, mapping, unambig_ips)
                if isinstance(k, str)
                else k
            ): _walk_rewrite_bridge_ips(v, mapping, unambig_ips)
            for k, v in node.items()
        }
    if isinstance(node, list):
        return [_walk_rewrite_bridge_ips(item, mapping, unambig_ips) for item in node]
    return node


def sanitize_bridge_ips(jsonl_texts: dict[str, str]) -> tuple[dict[str, str], dict[str, str]]:
    """Deterministically rewrite private/bridge IPs in lab JSONL to RFC 5737 192.0.2.10..250."""
    parsed: dict[str, list[object]] = {}
    unambig_ips: set[str] = set()
    for name, content in sorted(jsonl_texts.items()):
        records: list[object] = []
        for line in content.splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            _walk_collect_bridge_ips(rec, unambig_ips, unambig_only=True)
            records.append(rec)
        parsed[name] = records

    found: set[str] = set()
    for records in parsed.values():
        for rec in records:
            _walk_collect_bridge_ips(rec, found, unambig_ips, unambig_only=False)

    mapping = _build_bridge_ip_mapping(found)
    sanitized: dict[str, str] = {}
    for name, records in parsed.items():
        lines = [
            json.dumps(_walk_rewrite_bridge_ips(rec, mapping, unambig_ips), separators=(",", ":"))
            for rec in records
        ]
        sanitized[name] = ("\n".join(lines) + "\n") if lines else ""
    return sanitized, mapping
