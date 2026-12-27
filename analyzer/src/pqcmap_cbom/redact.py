"""Stateless HMAC-SHA256 pseudonymization with exact Go <-> Python parity."""

from __future__ import annotations

import base64
import binascii
import hmac
import ipaddress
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
_H4 = r"[0-9a-fA-F]{1,4}+(?![0-9a-zA-Z])(?!\.[0-9])"
_H4_OPT = (
    r"[0-9a-fA-F]{1,4}+(?![0-9a-zA-Z])(?!\.[0-9])"
    r"(?![-_](?![0-9a-zA-Z_-]*+(?::[0-9a-zA-Z:]|\.[0-9])))"
)
_V4_TAIL = r"(?:\d{1,3}+\.){3}+\d{1,3}+"
_V6_ZONE = r"(?:%[0-9a-zA-Z_]+(?:[.-][0-9a-zA-Z_]+)*+)?"
_V6_CORE = (
    r"(?:"
    rf"::(?:(?:{_H4}:){{0,5}}+{_V4_TAIL}|{_H4}(?::{_H4_OPT}){{0,6}}+)?"
    rf"|(?:{_H4}:){{6}}+(?:{_V4_TAIL}|{_H4}:{_H4})"
    rf"|(?:{_H4}:){{1,7}}+:(?:(?:{_H4}:){{0,4}}+{_V4_TAIL}|{_H4}(?::{_H4_OPT}){{0,5}}+)?"
    rf"){_V6_ZONE}"
)
_PORT_TOK = r"[0-9a-zA-Z_-]++(?!\.[0-9])"
_IPV6_RE = re.compile(
    r"(?:"
    rf"\[(?P<b_addr>{_V6_CORE})\](?::(?P<b_port>{_PORT_TOK}))?"
    rf"|(?<![0-9a-zA-Z])(?P<u_addr>{_V6_CORE})(?:(?<!:):(?P<u_port>{_PORT_TOK}))?"
    rf"(?![0-9a-zA-Z])(?!:(?!{_V4_TAIL}(?![0-9])(?!\.[0-9]))[0-9a-zA-Z:])(?!\.[0-9])"
    r")",
    re.ASCII,
)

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


def _parse_ip_addr(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    norm = raw.replace("%25", "%", 1) if ":" in raw and "%25" in raw else raw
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

    def _redact_plain_chunk(self, chunk: str, *, scan_already_redacted: bool = False) -> str:
        if not chunk:
            return chunk

        s_v6 = chunk

        def repl_v6(m: re.Match[str]) -> str:
            b_addr = m.group("b_addr")
            if b_addr is not None:
                cand = b_addr
                port = m.group("b_port")
                bracketed = True
            else:
                start = m.start()
                prev1 = s_v6[start - 1] if start >= 1 else ""
                prev2 = s_v6[start - 2 : start] if start >= 2 else ""
                if prev2 == "::":
                    return m.group(0)
                if prev1 == ":":
                    win_start = max(0, start - 6)
                    prefix_win = s_v6[win_start : start - 1]
                    if win_start > 0:
                        prefix_win = "x" + prefix_win
                    if _HEX_GROUP_BEFORE_COLON_RE.search(prefix_win):
                        return m.group(0)
                cand = m.group("u_addr")
                if not cand or (cand.startswith("::") and prev1 == ":"):
                    return m.group(0)
                port = m.group("u_port")
                bracketed = False
            if "%" in cand:
                norm_cand = cand.replace("%25", "%", 1) if "%25" in cand else cand
                try:
                    addr = ipaddress.IPv6Address(norm_cand)
                except ValueError:
                    return m.group(0)
                red_ip = self._format_ip_for_scan(
                    addr, scan_already_redacted=scan_already_redacted
                )
            else:
                try:
                    packed = socket.inet_pton(socket.AF_INET6, cand)
                except OSError:
                    return m.group(0)
                if scan_already_redacted and packed[:4] == _V6_RFC3849_PREFIX:
                    red_ip = _canonical_ipv6_bytes(packed)
                else:
                    red_ip = self._pseudonymize_v6_bytes(packed)
            if port:
                red_port = port if _is_valid_port(port) else self.token(port)
                return f"[{red_ip}]:{red_port}"
            return f"[{red_ip}]" if bracketed else red_ip

        out = _IPV6_RE.sub(repl_v6, s_v6) if ":" in s_v6 else s_v6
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
