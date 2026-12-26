"""Collision-free deterministic pseudonymization for external briefs, CBOMs, and dashboards."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import secrets
import unicodedata
import urllib.parse

from pqcmap_cbom.crypto_norm import KNOWN_SSH_ALGOS, KNOWN_SSH_AT_ALGOS
from pqcmap_cbom.crypto_norm import redact_ssh_algo as _redact_ssh_algo_impl

_IPV4_RE = re.compile(r"(?<![a-zA-Z0-9.])((?:\d{1,3}+\.){3}+\d{1,3}+)(?![a-zA-Z0-9])(?!\.[0-9])")
_SEMVER_TAIL_RE = re.compile(
    r"\.(?:alpha|beta|rc|pre|post|dev|patch|final)(?![a-zA-Z0-9])",
    re.IGNORECASE,
)
_STRICT_VER_KW_RE = re.compile(
    r"(?:^|[\s(\[{,;\"'-])(?:"
    r"openssl|openssh|libressl|boringssl|wolfssl|gnutls|mbedtls|rustls|nss|liboqs|"
    r"python|golang|openjdk|linux|alpine|debian|ubuntu|glibc|version|ver|release"
    r")(?:[\s/=:_+-]+)$",
    re.IGNORECASE,
)
_PRIVATE_OR_SPECIAL_V4 = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)

_HEX_GROUP_BEFORE_COLON_RE = re.compile(r"(?:^|[^0-9a-zA-Z])[0-9a-fA-F]{1,4}$")
_H4 = r"[0-9a-fA-F]{1,4}+(?![0-9a-zA-Z])(?!\.[0-9])"
_V4_TAIL = r"(?:\d{1,3}+\.){3}+\d{1,3}+"
_V6_ZONE = r"(?:%[0-9a-zA-Z_]+(?:[.-][0-9a-zA-Z_]+)*+)?"
_V6_CORE = (
    r"(?:"
    rf"::(?:{_H4}(?::{_H4}){{0,6}}+(?::{_V4_TAIL})?|{_V4_TAIL})?"
    rf"|(?:{_H4}:){{6}}+(?:{_V4_TAIL}|{_H4}:{_H4})"
    rf"|(?:{_H4}:){{1,7}}+:(?:(?:{_H4}:){{0,4}}+{_V4_TAIL}|{_H4}(?::{_H4}){{0,5}}+)?"
    rf"){_V6_ZONE}"
)
_PORT_TOK = r"[0-9a-zA-Z_-]++(?!\.[0-9])"
_IPV6_RE = re.compile(
    r"(?:"
    rf"\[(?P<b_addr>{_V6_CORE})\](?::(?P<b_port>{_PORT_TOK}))?"
    rf"|(?<![0-9a-zA-Z])(?P<u_addr>{_V6_CORE})(?:(?<!:):(?P<u_port>{_PORT_TOK}))?"
    rf"(?![0-9a-zA-Z])(?!:(?!{_V4_TAIL}(?![0-9.]))[0-9a-zA-Z:])(?!\.[0-9])"
    r")"
)

_HOST_NON_ASCII_CATS: frozenset[str] = frozenset(
    {"Lu", "Ll", "Lt", "Lm", "Lo", "Mn", "Mc", "Nd"}
)
_HOST_TLD_NON_ASCII_CATS: frozenset[str] = frozenset(
    {"Lu", "Ll", "Lt", "Lm", "Lo", "Mn", "Mc"}
)
_REDACTED_HOST_RE = re.compile(r"\Ahost-[0-9a-f]{10}\.redacted\.local\Z")
_NON_WS_AT_TOK_RE = re.compile(r"(?<!\S)[^\s@]*+@\S*+")
_AT_QUOTE_CHARS: frozenset[str] = frozenset({'"', "'", "`"})
_AT_OPEN_TO_CLOSE: dict[str, str] = {"(": ")", "[": "]", "{": "}", "<": ">"}
_AT_CLOSE_TO_OPEN: dict[str, str] = {")": "(", "]": "[", "}": "{", ">": "<"}
_AT_TRACKED_CHARS: tuple[str, ...] = ("(", ")", "[", "]", "{", "}", "<", ">", '"', "'", "`")
_REDACTED_AT_TOK_RE = re.compile(
    r"\Aredacted-[0-9a-f]{12}@(?:host-[0-9a-f]{10}\.)?redacted\.local\Z"
)
_URI_IN_TEXT_RE = re.compile(
    r"(?<![a-zA-Z0-9+.-])([a-zA-Z][a-zA-Z0-9+.-]*://[^\s\"'<>`]+)"
)
_SEMVER_TAG_RE = re.compile(
    r"^v?\d+(?:\.\d+)+\.(?:alpha|beta|rc|pre|post|dev|patch|final)$",
    re.IGNORECASE,
)
_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://(.*)$", re.DOTALL)
_SAFE_PATH_EXTS = frozenset(
    {
        "pem",
        "crt",
        "cer",
        "der",
        "key",
        "pub",
        "p12",
        "pfx",
        "jks",
        "keystore",
        "csr",
        "crl",
        "py",
        "go",
        "js",
        "mjs",
        "cjs",
        "ts",
        "tsx",
        "jsx",
        "java",
        "c",
        "h",
        "cc",
        "cpp",
        "hpp",
        "rs",
        "rb",
        "php",
        "cs",
        "kt",
        "swift",
        "json",
        "jsonl",
        "ndjson",
        "yaml",
        "yml",
        "toml",
        "xml",
        "conf",
        "cfg",
        "ini",
        "env",
        "txt",
        "md",
        "html",
        "log",
        "sql",
        "sh",
        "bash",
    }
)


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


def _is_safe_at_token(tok: str) -> bool:
    """Allow only exact standard SSH @-algorithms (optional single +/- modifier) or sentinels."""
    if tok in KNOWN_SSH_AT_ALGOS or _REDACTED_AT_TOK_RE.match(tok):
        return True
    return len(tok) > 1 and tok[0] in "+-" and tok[1:] in KNOWN_SSH_AT_ALGOS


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
        scheme.lower() in {"", "tls", "auto"}
        and sep
        and _is_valid_port(p_part)
        and "." in h_part
        and ":" not in right
    )


class Redactor:
    """Stable keyed HMAC pseudonymizer mapping hosts/IPs to collision-free documentation tokens."""

    def __init__(self, key: str | None = None) -> None:
        if key is not None and (not isinstance(key, str) or not key.strip()):
            raise ValueError("redact key must be a non-empty string")
        raw_key = key.encode("utf-8") if key is not None else secrets.token_bytes(32)
        self._key = raw_key
        self._hosts: dict[str, str] = {}
        self._ips: dict[str, str] = {}
        self._tokens: dict[str, str] = {}
        self._paths: dict[str, str] = {}
        self._used_ips: set[str] = set()
        self._used_hosts: set[str] = set()
        self._used_tokens: set[str] = set()
        self._used_paths: set[str] = set()

    def _digest(self, label: str, value: str) -> bytes:
        return hmac.new(self._key, f"{label}:{value}".encode(), hashlib.sha256).digest()

    def _pseudonymize_ip(self, addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
        canon = addr.compressed
        if canon in self._ips:
            return self._ips[canon]

        d = self._digest("ip", canon)
        if addr.version == 6:
            offset = 0
            while True:
                h = self._digest("ip6", f"{canon}:{offset}")
                tok = f"2001:db8:{h[0]:02x}{h[1]:02x}:{h[2]:02x}{h[3]:02x}::{h[4]:02x}{h[5]:02x}"
                if tok not in self._used_ips:
                    break
                offset += 1
        else:
            # 198.18.0.0/15 (RFC 2544 benchmarking block: 131,070 usable addresses).
            num = int.from_bytes(d[:4], "big")
            span = (1 << 17) - 2
            slot = num % span
            while True:
                b2 = 18 + ((slot + 1) >> 16)
                b3 = ((slot + 1) >> 8) & 0xFF
                b4 = (slot + 1) & 0xFF
                tok = f"198.{b2}.{b3}.{b4}"
                if tok not in self._used_ips:
                    break
                slot = (slot + 1) % span
        self._ips[canon] = tok
        self._used_ips.add(tok)
        return tok

    def ip(self, value: str) -> str:
        if not value:
            return value
        raw = value.strip()
        if raw.startswith("[") and raw.endswith("]"):
            raw = raw[1:-1].strip()
        try:
            addr = _parse_ip_addr(raw)
        except ValueError:
            return self.host(raw) if raw else self.token(value)
        return self._pseudonymize_ip(addr)

    def host(self, value: str) -> str:
        if not value:
            return value
        raw = value.strip()
        if raw.startswith("[") and raw.endswith("]"):
            inner = raw[1:-1].strip()
            if not inner:
                return self.token(value)
            try:
                addr = _parse_ip_addr(inner)
                return self._pseudonymize_ip(addr)
            except ValueError:
                raw = inner
        key = raw.lower().rstrip(".")
        if not key:
            return self.token(value)
        if key in self._hosts:
            return self._hosts[key]
        try:
            addr = _parse_ip_addr(key)
            tok = self._pseudonymize_ip(addr)
            self._hosts[key] = tok
            return tok
        except ValueError:
            pass
        offset = 0
        while True:
            h = self._digest("host", f"{key}:{offset}").hex()[:10]
            tok = f"host-{h}.redacted.local"
            if tok not in self._used_hosts:
                break
            offset += 1
        self._hosts[key] = tok
        self._used_hosts.add(tok)
        return tok

    def _redact_host_port(self, hp: str, *, bracket_bare_v6: bool) -> str:
        if not hp:
            return ""
        if hp.startswith("["):
            close = hp.find("]")
            if close < 0:
                inner_bad = hp[1:].strip()
                return self.host(inner_bad) if inner_bad else self.token(hp)
            inner = hp[1:close].strip()
            tail = hp[close + 1 :]
            if not inner:
                red_host = self.token(hp[: close + 1])
            else:
                try:
                    addr = _parse_ip_addr(inner)
                    red_ip = self._pseudonymize_ip(addr)
                    red_host = f"[{red_ip}]" if addr.version == 6 else red_ip
                except ValueError:
                    red_host = self.host(inner)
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
                red_ip = self._pseudonymize_ip(addr)
                return f"[{red_ip}]" if (addr.version == 6 and bracket_bare_v6) else red_ip
            except ValueError:
                h_cand, _, p_cand = hp.rpartition(":")
                if h_cand and p_cand:
                    try:
                        addr = _parse_ip_addr(h_cand)
                        red_ip = self._pseudonymize_ip(addr)
                        red_p = p_cand if _is_valid_port(p_cand) else self.token(p_cand)
                        return f"[{red_ip}]:{red_p}" if addr.version == 6 else f"{red_ip}:{red_p}"
                    except ValueError:
                        pass
                return self.host(hp)

        if hp.count(":") == 1:
            h_part, p_part = hp.split(":", 1)
            red_h = self.host(h_part) if h_part else ""
            if not p_part:
                return red_h
            if _is_valid_port(p_part):
                return f"{red_h}:{p_part}" if red_h else f":{p_part}"
            red_p = self.token(p_part)
            return f"{red_h}:{red_p}" if red_h else f":{red_p}"

        return self.host(hp)

    def endpoint(self, endpoint_key: str) -> str:
        if not endpoint_key:
            return endpoint_key
        m = _SCHEME_RE.match(endpoint_key)
        if m:
            scheme = m.group(1)
            scheme_prefix = f"{scheme}://"
            rest = m.group(2)
            has_scheme = True
        else:
            scheme = ""
            scheme_prefix = ""
            rest = endpoint_key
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
                red_left = self._redact_host_port(left, bracket_bare_v6=has_scheme)
                red_right = self.host(right) if right else ""
                red_auth = f"{red_left}@{red_right}" if red_right else red_left
            else:
                red_user = self.token(left) if left else ""
                red_hp = self._redact_host_port(right, bracket_bare_v6=has_scheme)
                red_auth = f"{red_user}@{red_hp}" if red_user else red_hp
        else:
            red_auth = self._redact_host_port(authority, bracket_bare_v6=has_scheme)

        if not raw_path or raw_path == "/":
            red_path = raw_path
        else:
            red_path = f"/{self.path(raw_path.lstrip('/'))}"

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
                            red_v = urllib.parse.quote_plus(self.host(v)) if v else ""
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
        if value in self._paths:
            return self._paths[value]
        suffix = ""
        base = value.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
        if "." in base:
            ext = base.rsplit(".", 1)[-1].lower()
            if ext in _SAFE_PATH_EXTS:
                suffix = f".{ext}"
        offset = 0
        while True:
            h = self._digest("path", f"{offset}:{value}").hex()[:12]
            tok = f"redacted/{h}{suffix}"
            if tok not in self._used_paths:
                break
            offset += 1
        self._paths[value] = tok
        self._used_paths.add(tok)
        return tok

    def token(self, value: str) -> str:
        if not value:
            return value
        if value in self._tokens:
            return self._tokens[value]
        offset = 0
        while True:
            h = self._digest("tok", f"{offset}:{value}").hex()[:12]
            tok = f"redacted-{h}"
            if tok not in self._used_tokens:
                break
            offset += 1
        self._tokens[value] = tok
        self._used_tokens.add(tok)
        return tok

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

            if (
                _REDACTED_HOST_RE.match(core)
                or core.lower() == "redacted.local"
                or _SEMVER_TAG_RE.match(core)
            ):
                out.append(raw)
                continue

            out.append(self.host(core))
            if trail:
                out.append(trail)

        return "".join(out)

    def _redact_plain_chunk(self, chunk: str) -> str:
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
                prefix = s_v6[: m.start()]
                if prefix.endswith("::") or (
                    prefix.endswith(":") and _HEX_GROUP_BEFORE_COLON_RE.search(prefix[:-1])
                ):
                    return m.group(0)
                cand = m.group("u_addr")
                if not cand or (cand.startswith("::") and prefix.endswith(":")):
                    return m.group(0)
                port = m.group("u_port")
                bracketed = False
            norm_cand = cand.replace("%25", "%", 1) if "%25" in cand else cand
            try:
                addr = ipaddress.IPv6Address(norm_cand)
            except ValueError:
                return m.group(0)
            red_ip = self._pseudonymize_ip(addr)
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
                addr = ipaddress.IPv4Address(cand)
            except ValueError:
                return cand
            if not any(addr in net for net in _PRIVATE_OR_SPECIAL_V4):
                prefix = s_v4[: m.start()]
                if _STRICT_VER_KW_RE.search(prefix) or _SEMVER_TAIL_RE.match(s_v4[m.end() :]):
                    return cand
            return self._pseudonymize_ip(addr)

        return _IPV4_RE.sub(repl_v4, s_v4) if "." in s_v4 else s_v4

    def _redact_at_token(self, raw: str) -> str:
        lead, core, trail = _strip_outer_at_token_punct(raw)
        if core == "@":
            return raw
        if _is_safe_at_token(core):
            return f"{lead}{core}{trail}"
        if "," in core and '"' not in core and "'" not in core:
            items = core.split(",")
            if all(item and ("@" in item or _is_safe_ssh_list_item(item)) for item in items):
                red_items = [
                    item
                    if (
                        _is_safe_at_token(item)
                        if "@" in item
                        else _is_safe_ssh_list_item(item)
                    )
                    else self.token(item)
                    for item in items
                ]
                return f"{lead}{','.join(red_items)}{trail}"
        return f"{lead}{self.token(core)}{trail}"

    def _redact_non_uri_segment(self, segment: str) -> str:
        if not segment:
            return segment
        if "@" not in segment:
            return self._redact_plain_chunk(segment)
        parts: list[str] = []
        pos = 0
        for m in _NON_WS_AT_TOK_RE.finditer(segment):
            if m.start() > pos:
                parts.append(self._redact_plain_chunk(segment[pos : m.start()]))
            parts.append(self._redact_at_token(m.group(0)))
            pos = m.end()
        if pos < len(segment):
            parts.append(self._redact_plain_chunk(segment[pos:]))
        return "".join(parts)

    def text(self, value: str) -> str:
        if not value:
            return value
        if "://" not in value:
            return self._redact_non_uri_segment(value)
        parts: list[str] = []
        pos = 0
        for m in _URI_IN_TEXT_RE.finditer(value):
            if m.start() > pos:
                parts.append(self._redact_non_uri_segment(value[pos : m.start()]))
            uri, tail = _trim_uri_token(m.group(1))
            parts.append(self.endpoint(uri))
            if tail:
                parts.append(self._redact_non_uri_segment(tail))
            pos = m.end()
        if pos < len(value):
            parts.append(self._redact_non_uri_segment(value[pos:]))
        return "".join(parts)
