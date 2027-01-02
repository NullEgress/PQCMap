"""Built-in stdlib ast analyzer for Python repositories with import-alias tracking."""

from __future__ import annotations

import ast
from pathlib import Path

from pqcmap_cbom.fs import read_bounded_regular_file

MAX_FILE_BYTES = 2 * 1024 * 1024
_MAX_AST_DEPTH = 512
_MAX_ATTR_DEPTH = 128

_ACT_NODE = 0
_ACT_POP_FUNC = 1
_ACT_POP_SCOPE = 2
_ACT_POP_CLASS = 3
_ACT_ENTER_FUNC = 4
_ACT_ENTER_LAMBDA = 5
_ACT_ENTER_CLASS = 6
_ACT_PUSH_COMP_SCOPE = 7
_ACT_ENTER_EXCEPT_NAME = 8
_ACT_RESTORE_EXCEPT_NAME = 9
_ACT_BIND_ASSIGN = 10
_ACT_BIND_ANN_ASSIGN = 11
_ACT_SHADOW_TARGET = 12
_ACT_BIND_WITH_ITEM = 13
_ACT_BIND_NAMED_EXPR = 14
_ACT_SHADOW_NAME = 15

_SCOPE_LEXICAL = 0
_SCOPE_CLASS = 1
_SCOPE_COMP = 2

_WEAK_IMPORTS = {
    "Crypto.Cipher.DES": ("PY-CRYPTO-DES", "HIGH", "CWE-327", "DES", "Weak symmetric cipher"),
    "Cryptodome.Cipher.DES": ("PY-CRYPTO-DES", "HIGH", "CWE-327", "DES", "Weak symmetric cipher"),
    "Crypto.Cipher.ARC4": ("PY-CRYPTO-RC4", "HIGH", "CWE-327", "RC4", "Deprecated stream cipher"),
    "Cryptodome.Cipher.ARC4": (
        "PY-CRYPTO-RC4",
        "HIGH",
        "CWE-327",
        "RC4",
        "Deprecated stream cipher",
    ),
    "Crypto.PublicKey.RSA": (
        "PY-CRYPTO-RSA",
        "MEDIUM",
        "CWE-327",
        "RSA",
        "Quantum-vulnerable public-key algorithm",
    ),
    "Cryptodome.PublicKey.RSA": (
        "PY-CRYPTO-RSA",
        "MEDIUM",
        "CWE-327",
        "RSA",
        "Quantum-vulnerable public-key algorithm",
    ),
    "Crypto.PublicKey.DSA": (
        "PY-CRYPTO-DSA",
        "HIGH",
        "CWE-327",
        "DSA",
        "Deprecated and quantum-vulnerable signature",
    ),
    "Cryptodome.PublicKey.DSA": (
        "PY-CRYPTO-DSA",
        "HIGH",
        "CWE-327",
        "DSA",
        "Deprecated and quantum-vulnerable signature",
    ),
    "Crypto.PublicKey.ECC": (
        "PY-CRYPTO-ECC",
        "MEDIUM",
        "CWE-327",
        "ECDSA/ECDH",
        "Quantum-vulnerable elliptic-curve crypto",
    ),
    "cryptography.hazmat.primitives.asymmetric.rsa": (
        "PY-CRYPTO-RSA",
        "MEDIUM",
        "CWE-327",
        "RSA",
        "Quantum-vulnerable asymmetric crypto",
    ),
    "cryptography.hazmat.primitives.asymmetric.ec": (
        "PY-CRYPTO-ECC",
        "MEDIUM",
        "CWE-327",
        "ECDSA/ECDH",
        "Quantum-vulnerable elliptic-curve crypto",
    ),
    "cryptography.hazmat.primitives.asymmetric.dsa": (
        "PY-CRYPTO-DSA",
        "HIGH",
        "CWE-327",
        "DSA",
        "Deprecated and quantum-vulnerable signature",
    ),
    "cryptography.hazmat.primitives.asymmetric.ed25519": (
        "PY-CRYPTO-ED25519",
        "HIGH",
        "CWE-327",
        "Ed25519",
        "NIST-deprecated Ed25519 (<384-bit ECC; disallowed after Dec 31, 2027)",
    ),
    "cryptography.hazmat.primitives.asymmetric.x25519": (
        "PY-CRYPTO-X25519",
        "HIGH",
        "CWE-327",
        "X25519",
        "NIST-deprecated standalone X25519 (<384-bit ECC; disallowed after Dec 31, 2027; "
        "use X25519MLKEM768 hybrid)",
    ),
    "cryptography.hazmat.primitives.asymmetric.dh": (
        "PY-CRYPTO-DH",
        "MEDIUM",
        "CWE-327",
        "DH",
        "Quantum-vulnerable Diffie-Hellman key exchange",
    ),
}

_TLS_HTTP_PREFIXES = (
    "requests.",
    "httpx.",
    "urllib3.",
    "aiohttp.",
)

_HTTP_CLIENT_CONSTRUCTORS = frozenset(
    {
        "requests.Session",
        "requests.sessions.Session",
        "httpx.Client",
        "httpx.AsyncClient",
        "aiohttp.ClientSession",
        "aiohttp.client.ClientSession",
        "urllib3.PoolManager",
        "urllib3.poolmanager.PoolManager",
        "urllib3.HTTPSConnectionPool",
        "urllib3.connectionpool.HTTPSConnectionPool",
        "urllib3.ProxyManager",
    }
)

_SSL_CONTEXT_CONSTRUCTORS = frozenset(
    {
        "ssl.SSLContext",
        "ssl.create_default_context",
        "ssl._create_default_https_context",
        "ssl._create_unverified_context",
        "ssl._create_stdlib_context",
    }
)

_HMAC_CALL_NAMES = frozenset({"hmac.new", "hmac.HMAC", "hmac.digest"})

_KEYGEN_MODULES = {
    "cryptography.hazmat.primitives.asymmetric.rsa",
    "cryptography.hazmat.primitives.asymmetric.ec",
    "cryptography.hazmat.primitives.asymmetric.dsa",
    "cryptography.hazmat.primitives.asymmetric.dh",
}

_PYCRYPTO_RSA_GENERATE_QUALNAMES = frozenset(
    {
        "Crypto.PublicKey.RSA.generate",
        "Cryptodome.PublicKey.RSA.generate",
    }
)

_PYCRYPTO_ECC_GENERATE_QUALNAMES = frozenset(
    {
        "Crypto.PublicKey.ECC.generate",
        "Cryptodome.PublicKey.ECC.generate",
    }
)

_PY_SUB384_CURVE_TOKENS = frozenset(
    {
        "SECP256R1",
        "SECP256K1",
        "SECP224R1",
        "SECP192R1",
        "P-256",
        "P256",
        "PRIME256V1",
        "NISTP256",
        "P-224",
        "P224",
        "ED25519",
        "X25519",
    }
)

_SSL_NAME_RULES = {
    "ssl.CERT_NONE": (
        "PY-TLS-CERT-NONE",
        "HIGH",
        "CWE-295",
        "TLS_NO_VERIFY",
        "Disables certificate verification",
    ),
    "ssl.PROTOCOL_SSLv2": (
        "PY-TLS-SSLV2",
        "HIGH",
        "CWE-327",
        "SSL 2.0",
        "Deprecated weak SSL version",
    ),
    "ssl.PROTOCOL_SSLv3": (
        "PY-TLS-SSLV3",
        "HIGH",
        "CWE-327",
        "SSL 3.0",
        "Deprecated weak SSL version",
    ),
    "ssl.PROTOCOL_TLSv1": (
        "PY-TLS-10",
        "HIGH",
        "CWE-327",
        "TLS 1.0",
        "Weak TLS version",
    ),
    "ssl.PROTOCOL_TLSv1_1": (
        "PY-TLS-11",
        "HIGH",
        "CWE-327",
        "TLS 1.1",
        "Weak TLS version",
    ),
    "ssl.PROTOCOL_TLSv1_2": (
        "PY-TLS-12-PIN",
        "MEDIUM",
        "CWE-327",
        "TLS 1.2",
        "Pinned TLS 1.2 prevents TLS 1.3 ML-KEM negotiation",
    ),
    "ssl.OP_NO_TLSv1_3": (
        "PY-TLS-NO-13",
        "MEDIUM",
        "CWE-327",
        "TLS 1.2",
        "Disabling TLS 1.3 prevents TLS 1.3 ML-KEM negotiation",
    ),
}

_WEAK_HASH_QUALNAMES = {
    "cryptography.hazmat.primitives.hashes.MD5": "MD5",
    "cryptography.hazmat.primitives.hashes.SHA1": "SHA-1",
    "Crypto.Hash.MD5": "MD5",
    "Crypto.Hash.SHA1": "SHA-1",
    "Cryptodome.Hash.MD5": "MD5",
    "Cryptodome.Hash.SHA1": "SHA-1",
}


def _dotted_name(node: ast.AST) -> str:
    """Iteratively extract dotted attribute chain rooted at an ast.Name with strict hop limit."""
    parts: list[str] = []
    cur: ast.AST = node
    hops = 0
    while isinstance(cur, ast.Attribute):
        hops += 1
        if hops > _MAX_ATTR_DEPTH:
            return ""
        parts.append(cur.attr)
        cur = cur.value
    if not isinstance(cur, ast.Name):
        return ""
    parts.append(cur.id)
    parts.reverse()
    return ".".join(parts)


def _strict_pos_int(node: ast.AST) -> int | None:
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
    ):
        return node.value
    return None


def _is_ssl_tls_version_member(resolved: str, member: str) -> bool:
    return resolved in {f"ssl.TLSVersion.{member}", f"TLSVersion.{member}"}


class _PythonVisitor:
    """Iterative Python AST analyzer with bounded depth and lexical alias/shadow tracking."""

    def __init__(self, rel_path: str, lines: list[str]) -> None:
        self.rel_path = rel_path
        self.lines = lines
        self.findings: list[dict] = []
        self.call_edges: dict[str, set[str]] = {}
        self.entrypoints: set[str] = set()
        self.warnings: list[str] = []
        self._aliases: dict[str, str | None] = {}
        self._scope_kind: int = _SCOPE_LEXICAL
        self._alias_frames: list[tuple[dict[str, str | None], int]] = []
        self._self_attrs: dict[str, str | None] = {}
        self._self_attrs_frames: list[dict[str, str | None]] = []
        self._func_pushed_self_attrs: list[bool] = []
        self._class_depth = 0
        self._except_saved: list[tuple[str, bool, str | None]] = []
        self._func_stack: list[str] = []
        self._seen_hits: set[tuple[int, str]] = set()

    def _qual(self, name: str) -> str:
        return f"python::{name}"

    def _resolve(self, dotted: str) -> str:
        if not dotted:
            return ""
        parts = dotted.split(".")
        head = parts[0]
        if len(parts) >= 2 and head == "self" and self._aliases.get("self") is None:
            attr = parts[1]
            if attr in self._self_attrs:
                mapped_attr = self._self_attrs[attr]
                if mapped_attr is None:
                    return ""
                return ".".join([mapped_attr, *parts[2:]])
        if head in self._aliases:
            mapped = self._aliases[head]
            if mapped is None:
                return ""
            return ".".join([mapped, *parts[1:]])
        return dotted

    def _is_self_attr(self, node: ast.AST) -> str | None:
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "self"
            and self._aliases.get("self") is None
        ):
            return node.attr
        return None

    def _nearest_lexical_aliases(self) -> dict[str, str | None]:
        """Return nearest non-class enclosing lexical scope (PEP 227)."""
        if self._scope_kind != _SCOPE_CLASS:
            return self._aliases
        for frame_aliases, frame_kind in reversed(self._alias_frames):
            if frame_kind != _SCOPE_CLASS:
                return frame_aliases
        return self._aliases

    def _bind_name(
        self, name: str, mapped: str | None, *, propagate_comp: bool = False
    ) -> None:
        self._aliases[name] = mapped
        if propagate_comp and self._scope_kind == _SCOPE_COMP:
            for frame_aliases, frame_kind in reversed(self._alias_frames):
                if frame_kind == _SCOPE_CLASS:
                    break
                frame_aliases[name] = mapped
                if frame_kind != _SCOPE_COMP:
                    break

    def _infer_http_client_ctor(self, value: ast.AST | None) -> str | None:
        if value is None:
            return None
        if isinstance(value, ast.Call):
            ctor_res = self._resolve(_dotted_name(value.func))
            if ctor_res in _HTTP_CLIENT_CONSTRUCTORS:
                return ctor_res
            return None
        if isinstance(value, (ast.Name, ast.Attribute)):
            val_res = self._resolve(_dotted_name(value))
            if val_res in _HTTP_CLIENT_CONSTRUCTORS:
                return val_res
        return None

    def _resolve_http_client_call(self, func: ast.AST, resolved: str) -> str:
        """Return canonical HTTP-client symbol for direct, tracked, or chained-constructor calls."""
        if resolved.startswith(_TLS_HTTP_PREFIXES):
            return resolved
        if isinstance(func, ast.Attribute):
            owner_ctor = self._infer_http_client_ctor(func.value)
            if owner_ctor is not None:
                return f"{owner_ctor}.{func.attr}"
        return ""

    def _resolve_set_ciphers_call(self, func: ast.AST, raw_name: str, resolved: str) -> str:
        """Return symbol for set_ciphers on a named target or chained ssl context constructor."""
        if raw_name and raw_name.rsplit(".", 1)[-1] == "set_ciphers":
            return resolved or raw_name
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "set_ciphers"
            and isinstance(func.value, ast.Call)
        ):
            ctor_res = self._resolve(_dotted_name(func.value.func))
            if ctor_res in _SSL_CONTEXT_CONSTRUCTORS:
                return f"{ctor_res}.set_ciphers"
        return ""

    def _iter_target_bindings(
        self, tgt: ast.AST, value: ast.AST | None
    ) -> list[tuple[ast.AST, ast.AST | None]]:
        """Iteratively unpack assignment/loop/with target trees into leaf (target, value) pairs."""
        leaves: list[tuple[ast.AST, ast.AST | None]] = []
        work: list[tuple[ast.AST, ast.AST | None, int]] = [(tgt, value, 0)]
        while work:
            cur_t, cur_v, d = work.pop()
            if d > _MAX_AST_DEPTH:
                continue
            if isinstance(cur_t, (ast.Tuple, ast.List)):
                if (
                    cur_v is not None
                    and isinstance(cur_v, (ast.Tuple, ast.List))
                    and len(cur_t.elts) == len(cur_v.elts)
                    and not any(isinstance(e, ast.Starred) for e in cur_t.elts)
                    and not any(isinstance(e, ast.Starred) for e in cur_v.elts)
                ):
                    for sub_t, sub_v in reversed(list(zip(cur_t.elts, cur_v.elts, strict=True))):
                        work.append((sub_t, sub_v, d + 1))
                else:
                    for sub_t in reversed(cur_t.elts):
                        work.append((sub_t, None, d + 1))
            elif isinstance(cur_t, ast.Starred):
                work.append((cur_t.value, None, d + 1))
            else:
                leaves.append((cur_t, cur_v))
        return leaves

    def _shadow_target(self, tgt: ast.AST) -> None:
        for leaf, _ in self._iter_target_bindings(tgt, None):
            if isinstance(leaf, ast.Name):
                self._aliases[leaf.id] = None
            else:
                self_attr = self._is_self_attr(leaf)
                if self_attr is not None:
                    self._self_attrs[self_attr] = None

    def _snippet(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.lines):
            return self.lines[lineno - 1].strip()[:180]
        return ""

    def _add(
        self,
        node: ast.AST,
        rule_id: str,
        sev: str,
        cwe: str,
        prim: str,
        symbol: str,
        impact: str,
    ) -> None:
        lineno = int(getattr(node, "lineno", 1))
        hit_key = (lineno, rule_id)
        if hit_key in self._seen_hits:
            return
        self._seen_hits.add(hit_key)
        enc = self._func_stack[-1] if self._func_stack else ""
        self.findings.append(
            {
                "language": "python",
                "file_path": self.rel_path,
                "line_number": lineno,
                "rule_id": rule_id,
                "severity": sev,
                "cwe": cwe,
                "crypto_primitive": prim,
                "symbol": symbol,
                "snippet": self._snippet(lineno),
                "pqc_impact": impact,
                "enclosing_func": enc,
                "enclosing_key": self._qual(enc) if enc else "",
            }
        )

    def _handle_func_def(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        if node.name in {
            "main",
            "run",
            "handle",
            "app",
            "serve",
            "start",
            "handler",
        } or node.name.startswith(("handle_", "route_", "api_")):
            self.entrypoints.add(self._qual(node.name))

    def _handle_import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                self._aliases[alias.asname] = alias.name
            else:
                top = alias.name.split(".", 1)[0]
                self._aliases[top] = top
            meta = _WEAK_IMPORTS.get(alias.name)
            if meta:
                self._add(node, meta[0], meta[1], meta[2], meta[3], alias.name, meta[4])

    def _handle_import_from(self, node: ast.ImportFrom) -> None:
        if node.level > 0:
            for alias in node.names:
                if alias.name != "*":
                    local = alias.asname or alias.name
                    self._aliases[local] = None
            return
        mod = node.module or ""
        for alias in node.names:
            full = f"{mod}.{alias.name}" if mod else alias.name
            if alias.name != "*":
                local = alias.asname or alias.name
                self._aliases[local] = full
            meta = _WEAK_IMPORTS.get(full) or _WEAK_IMPORTS.get(mod)
            if meta:
                self._add(node, meta[0], meta[1], meta[2], meta[3], full, meta[4])

    def _check_assignment(
        self,
        node: ast.AST,
        tgt: ast.AST,
        value: ast.AST,
        *,
        propagate_comp: bool = False,
    ) -> None:
        leaves = self._iter_target_bindings(tgt, value)
        pending_names: list[tuple[str, str | None]] = []
        pending_self_attrs: list[tuple[str, str | None]] = []

        for leaf, leaf_val in leaves:
            tgt_name = _dotted_name(leaf)
            val_res = self._resolve(_dotted_name(leaf_val)) if leaf_val is not None else ""
            if (
                leaf_val is not None
                and (tgt_name == "maximum_version" or tgt_name.endswith(".maximum_version"))
                and val_res in {"ssl.TLSVersion.TLSv1_2", "TLSVersion.TLSv1_2"}
            ):
                self._add(
                    node,
                    "PY-TLS-12-PIN",
                    "MEDIUM",
                    "CWE-327",
                    "TLS 1.2",
                    val_res,
                    "Pinned maximum TLS 1.2 blocks TLS 1.3 ML-KEM",
                )
            elif (
                (tgt_name == "check_hostname" or tgt_name.endswith(".check_hostname"))
                and isinstance(leaf_val, ast.Constant)
                and leaf_val.value is False
            ):
                self._add(
                    node,
                    "PY-TLS-NO-HOSTNAME",
                    "HIGH",
                    "CWE-295",
                    "TLS_NO_VERIFY",
                    tgt_name,
                    "Disables TLS hostname verification",
                )
            elif (
                isinstance(leaf, ast.Attribute)
                and leaf.attr == "verify"
                and isinstance(leaf_val, ast.Constant)
                and leaf_val.value is False
            ):
                owner_res = self._infer_http_client_ctor(leaf.value)
                if owner_res is not None:
                    self._add(
                        node,
                        "PY-TLS-VERIFY-FALSE",
                        "HIGH",
                        "CWE-295",
                        "TLS_NO_VERIFY",
                        f"{owner_res}.verify",
                        "TLS certificate verification explicitly disabled",
                    )

            if isinstance(leaf, ast.Name):
                pending_names.append((leaf.id, self._infer_http_client_ctor(leaf_val)))
            else:
                self_attr = self._is_self_attr(leaf)
                if self_attr is not None:
                    pending_self_attrs.append((self_attr, self._infer_http_client_ctor(leaf_val)))

        for name, mapped in pending_names:
            self._bind_name(name, mapped, propagate_comp=propagate_comp)
        for attr, mapped in pending_self_attrs:
            self._self_attrs[attr] = mapped

    def _handle_assign(self, node: ast.Assign) -> None:
        for tgt in node.targets:
            self._check_assignment(node, tgt, node.value)

    def _handle_ann_assign(self, node: ast.AnnAssign) -> None:
        ann_res = self._resolve(_dotted_name(node.annotation))
        if node.value is not None:
            self._check_assignment(node, node.target, node.value)
            if (
                isinstance(node.target, ast.Name)
                and self._aliases.get(node.target.id) not in _HTTP_CLIENT_CONSTRUCTORS
                and ann_res in _HTTP_CLIENT_CONSTRUCTORS
            ):
                self._aliases[node.target.id] = ann_res
            else:
                self_attr = self._is_self_attr(node.target)
                if (
                    self_attr is not None
                    and self._self_attrs.get(self_attr) not in _HTTP_CLIENT_CONSTRUCTORS
                    and ann_res in _HTTP_CLIENT_CONSTRUCTORS
                ):
                    self._self_attrs[self_attr] = ann_res
        else:
            mapped = ann_res if ann_res in _HTTP_CLIENT_CONSTRUCTORS else None
            if isinstance(node.target, ast.Name):
                self._aliases[node.target.id] = mapped
            else:
                self_attr = self._is_self_attr(node.target)
                if self_attr is not None:
                    self._self_attrs[self_attr] = mapped

    def _handle_attribute(self, node: ast.Attribute) -> None:
        if not isinstance(node.ctx, ast.Load):
            return
        resolved = self._resolve(_dotted_name(node))
        if not resolved:
            return
        if resolved in {"ssl.PROTOCOL_SSLv2", "ssl._SSLMethod.PROTOCOL_SSLv2"}:
            self._add(
                node,
                "PY-TLS-SSLV2",
                "HIGH",
                "CWE-327",
                "SSL 2.0",
                resolved,
                "Deprecated weak SSL version",
            )
        elif resolved in {
            "ssl.PROTOCOL_SSLv3",
            "ssl._SSLMethod.PROTOCOL_SSLv3",
        } or _is_ssl_tls_version_member(resolved, "SSLv3"):
            self._add(
                node,
                "PY-TLS-SSLV3",
                "HIGH",
                "CWE-327",
                "SSL 3.0",
                resolved,
                "Deprecated weak SSL version",
            )
        elif resolved in {
            "ssl.PROTOCOL_TLSv1",
            "ssl._SSLMethod.PROTOCOL_TLSv1",
        } or _is_ssl_tls_version_member(resolved, "TLSv1"):
            self._add(node, "PY-TLS-10", "HIGH", "CWE-327", "TLS 1.0", resolved, "Weak TLS version")
        elif resolved in {
            "ssl.PROTOCOL_TLSv1_1",
            "ssl._SSLMethod.PROTOCOL_TLSv1_1",
        } or _is_ssl_tls_version_member(resolved, "TLSv1_1"):
            self._add(node, "PY-TLS-11", "HIGH", "CWE-327", "TLS 1.1", resolved, "Weak TLS version")
        elif resolved in {"ssl.PROTOCOL_TLSv1_2", "ssl._SSLMethod.PROTOCOL_TLSv1_2"}:
            self._add(
                node,
                "PY-TLS-12-PIN",
                "MEDIUM",
                "CWE-327",
                "TLS 1.2",
                resolved,
                "Pinned TLS 1.2 prevents TLS 1.3 ML-KEM negotiation",
            )
        elif resolved in {"ssl.OP_NO_TLSv1_3", "ssl.Options.OP_NO_TLSv1_3"}:
            self._add(
                node,
                "PY-TLS-NO-13",
                "MEDIUM",
                "CWE-327",
                "TLS 1.2",
                resolved,
                "Disabling TLS 1.3 prevents TLS 1.3 ML-KEM negotiation",
            )
        elif resolved in {"ssl.CERT_NONE", "ssl.VerifyMode.CERT_NONE"}:
            self._add(
                node,
                "PY-TLS-CERT-NONE",
                "HIGH",
                "CWE-295",
                "TLS_NO_VERIFY",
                resolved,
                "Disables certificate verification",
            )
        elif resolved in _WEAK_HASH_QUALNAMES:
            prim = _WEAK_HASH_QUALNAMES[resolved]
            self._add(
                node,
                f"PY-HASH-{prim.replace('-', '')}",
                "HIGH",
                "CWE-328",
                prim,
                resolved,
                "Deprecated collision-prone hash",
            )

    def _handle_name(self, node: ast.Name) -> None:
        if not isinstance(node.ctx, ast.Load):
            return
        resolved = self._resolve(node.id)
        ssl_meta = _SSL_NAME_RULES.get(resolved)
        if ssl_meta is not None:
            rule_id, sev, cwe, prim, impact = ssl_meta
            self._add(node, rule_id, sev, cwe, prim, resolved, impact)
        elif resolved in _WEAK_HASH_QUALNAMES:
            prim = _WEAK_HASH_QUALNAMES[resolved]
            self._add(
                node,
                f"PY-HASH-{prim.replace('-', '')}",
                "HIGH",
                "CWE-328",
                prim,
                resolved,
                "Deprecated collision-prone hash",
            )

    def _handle_call(self, node: ast.Call) -> None:
        raw_name = _dotted_name(node.func)
        resolved = self._resolve(raw_name)
        tail = resolved.rsplit(".", 1)[-1] if resolved else ""
        raw_tail = raw_name.rsplit(".", 1)[-1] if raw_name else ""
        call_tail = tail or raw_tail
        if self._func_stack and call_tail:
            self.call_edges.setdefault(self._qual(self._func_stack[-1]), set()).add(
                self._qual(call_tail)
            )

        # hashlib.md5 / sha1 (including aliases) and hashlib.new("md5"|"sha1" / name="md5")
        if resolved in {"hashlib.md5", "hashlib.sha1"}:
            prim = "MD5" if resolved.endswith("md5") else "SHA-1"
            self._add(
                node,
                f"PY-HASH-{prim.replace('-', '')}",
                "HIGH",
                "CWE-328",
                prim,
                resolved,
                "Deprecated collision-prone hash",
            )
        elif resolved == "hashlib.new":
            alg_node: ast.AST | None = node.args[0] if node.args else None
            if alg_node is None:
                for kw in node.keywords:
                    if kw.arg == "name":
                        alg_node = kw.value
                        break
            if isinstance(alg_node, ast.Constant) and isinstance(alg_node.value, str):
                alg = alg_node.value.lower()
                if alg in {"md5", "sha1", "sha-1"}:
                    prim = "MD5" if alg == "md5" else "SHA-1"
                    self._add(
                        node,
                        f"PY-HASH-{prim.replace('-', '')}",
                        "HIGH",
                        "CWE-328",
                        prim,
                        f"hashlib.new({alg!r})",
                        "Deprecated collision-prone hash",
                    )
        elif resolved in _HMAC_CALL_NAMES:
            dm_node: ast.AST | None = node.args[2] if len(node.args) >= 3 else None
            if dm_node is None:
                for kw in node.keywords:
                    if kw.arg in {"digestmod", "digest"}:
                        dm_node = kw.value
                        break
            if dm_node is not None:
                weak_prim: str | None = None
                weak_sym = resolved
                if isinstance(dm_node, ast.Constant) and isinstance(dm_node.value, str):
                    alg = dm_node.value.lower()
                    if alg in {"md5", "sha1", "sha-1"}:
                        weak_prim = "MD5" if alg == "md5" else "SHA-1"
                        weak_sym = f"{resolved}({alg!r})"
                elif isinstance(dm_node, (ast.Name, ast.Attribute)):
                    dm_res = self._resolve(_dotted_name(dm_node))
                    if dm_res in {"hashlib.md5", "hashlib.sha1"}:
                        weak_prim = "MD5" if dm_res.endswith("md5") else "SHA-1"
                        weak_sym = f"{resolved}({dm_res})"
                    elif dm_res in _WEAK_HASH_QUALNAMES:
                        weak_prim = _WEAK_HASH_QUALNAMES[dm_res]
                        weak_sym = f"{resolved}({dm_res})"
                if weak_prim is not None:
                    self._add(
                        node,
                        f"PY-HASH-{weak_prim.replace('-', '')}",
                        "HIGH",
                        "CWE-328",
                        weak_prim,
                        weak_sym,
                        "Deprecated collision-prone hash",
                    )
        elif resolved in _WEAK_HASH_QUALNAMES:
            prim = _WEAK_HASH_QUALNAMES[resolved]
            self._add(
                node,
                f"PY-HASH-{prim.replace('-', '')}",
                "HIGH",
                "CWE-328",
                prim,
                resolved,
                "Deprecated collision-prone hash",
            )

        if resolved == "ssl._create_unverified_context":
            self._add(
                node,
                "PY-TLS-UNVERIFIED-CTX",
                "HIGH",
                "CWE-295",
                "TLS_NO_VERIFY",
                resolved,
                "Creates unverified TLS context",
            )

        # Exact module match for generate_private_key (never substring "ec" in "security").
        mod_part = resolved.rsplit(".", 1)[0] if "." in resolved else ""
        if tail == "generate_private_key" and mod_part in _KEYGEN_MODULES:
            is_sub384_ec = False
            sub384_curve_name = ""
            if mod_part.endswith(".ec"):
                curve_node: ast.AST | None = node.args[0] if node.args else None
                if curve_node is None:
                    for kw in node.keywords:
                        if kw.arg == "curve":
                            curve_node = kw.value
                            break
                if curve_node is not None:
                    target_curve = (
                        curve_node.func if isinstance(curve_node, ast.Call) else curve_node
                    )
                    cname = self._resolve(_dotted_name(target_curve))
                    ctail = (cname or _dotted_name(target_curve)).rsplit(".", 1)[-1].upper()
                    if ctail in _PY_SUB384_CURVE_TOKENS:
                        is_sub384_ec = True
                        sub384_curve_name = ctail
            if is_sub384_ec:
                self._add(
                    node,
                    "PY-ECC-SUB384-DEPRECATED",
                    "HIGH",
                    "CWE-327",
                    sub384_curve_name,
                    resolved,
                    "NIST-deprecated <384-bit ECC curve (disallowed after Dec 31, 2027)",
                )
            else:
                self._add(
                    node,
                    "PY-KEYGEN-CLASSICAL",
                    "MEDIUM",
                    "CWE-327",
                    "RSA/ECDSA",
                    resolved,
                    "Quantum-vulnerable key generation",
                )
            if mod_part.endswith(".rsa"):
                ksize = None
                for kw in node.keywords:
                    if kw.arg == "key_size":
                        ksize = _strict_pos_int(kw.value)
                if ksize is None and len(node.args) >= 2:
                    ksize = _strict_pos_int(node.args[1])
                if ksize is not None and ksize < 3072:
                    self._add(
                        node,
                        "PY-RSA-SMALL-KEY",
                        "HIGH",
                        "CWE-326",
                        f"RSA-{ksize}",
                        resolved,
                        "Classical RSA key below 3072-bit baseline",
                    )

        if resolved in {
            "cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey.generate",
            "cryptography.hazmat.primitives.asymmetric.x25519.X25519PrivateKey.generate",
        }:
            prim = "Ed25519" if "ed25519" in resolved else "X25519"
            self._add(
                node,
                "PY-ECC-SUB384-DEPRECATED",
                "HIGH",
                "CWE-327",
                prim,
                resolved,
                f"NIST-deprecated standalone {prim} (<384-bit ECC; disallowed after Dec 31, 2027)",
            )

        if resolved in _PYCRYPTO_ECC_GENERATE_QUALNAMES:
            curve_arg: ast.AST | None = node.args[0] if node.args else None
            if curve_arg is None:
                for kw in node.keywords:
                    if kw.arg == "curve":
                        curve_arg = kw.value
                        break
            cval = (
                curve_arg.value.strip().upper()
                if isinstance(curve_arg, ast.Constant) and isinstance(curve_arg.value, str)
                else ""
            )
            if cval in _PY_SUB384_CURVE_TOKENS:
                self._add(
                    node,
                    "PY-ECC-SUB384-DEPRECATED",
                    "HIGH",
                    "CWE-327",
                    cval,
                    resolved,
                    "NIST-deprecated <384-bit ECC curve (disallowed after Dec 31, 2027)",
                )
            else:
                self._add(
                    node,
                    "PY-KEYGEN-CLASSICAL",
                    "MEDIUM",
                    "CWE-327",
                    cval or "ECDSA/ECDH",
                    resolved,
                    "Quantum-vulnerable elliptic-curve key generation",
                )

        if resolved in _PYCRYPTO_RSA_GENERATE_QUALNAMES:
            ksize = None
            for kw in node.keywords:
                if kw.arg == "bits":
                    ksize = _strict_pos_int(kw.value)
            if ksize is None and node.args:
                ksize = _strict_pos_int(node.args[0])
            if ksize is not None and ksize < 3072:
                self._add(
                    node,
                    "PY-RSA-SMALL-KEY",
                    "HIGH",
                    "CWE-326",
                    f"RSA-{ksize}",
                    resolved,
                    "Classical RSA key below 3072-bit baseline",
                )

        set_ciphers_sym = self._resolve_set_ciphers_call(node.func, raw_name, resolved)
        if set_ciphers_sym:
            cipher_arg: ast.AST | None = node.args[0] if node.args else None
            if cipher_arg is None:
                for kw in node.keywords:
                    if kw.arg == "ciphers":
                        cipher_arg = kw.value
                        break
            if isinstance(cipher_arg, ast.Constant) and isinstance(cipher_arg.value, str):
                self._add(
                    node,
                    "PY-TLS-PINNED-CIPHERS",
                    "MEDIUM",
                    "CWE-327",
                    "TLS_CIPHER_PIN",
                    set_ciphers_sym,
                    "Hardcoded cipher string may block PQC agility",
                )

        # Scope TLS-verification disables strictly to known HTTP/TLS clients
        # (requests/httpx/aiohttp/urllib3, tracked aliases, self.<attr>, and chained factories).
        http_sym = self._resolve_http_client_call(node.func, resolved)
        if http_sym:
            for kw in node.keywords:
                if (
                    (
                        kw.arg == "verify"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is False
                    )
                    or (
                        http_sym.startswith("aiohttp.")
                        and kw.arg in {"ssl", "verify_ssl"}
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is False
                    )
                ):
                    self._add(
                        node,
                        "PY-TLS-VERIFY-FALSE",
                        "HIGH",
                        "CWE-295",
                        "TLS_NO_VERIFY",
                        http_sym,
                        "TLS certificate verification explicitly disabled",
                    )
                elif http_sym.startswith("urllib3.") and kw.arg == "cert_reqs":
                    cert_reqs_disabled = False
                    if (
                        isinstance(kw.value, ast.Constant)
                        and isinstance(kw.value.value, str)
                        and kw.value.value.upper() in {"CERT_NONE", "NONE"}
                    ):
                        cert_reqs_disabled = True
                    elif isinstance(kw.value, (ast.Name, ast.Attribute)):
                        cr_res = self._resolve(_dotted_name(kw.value))
                        if cr_res in {"ssl.CERT_NONE", "ssl.VerifyMode.CERT_NONE", "CERT_NONE"}:
                            cert_reqs_disabled = True
                    if cert_reqs_disabled:
                        self._add(
                            node,
                            "PY-TLS-VERIFY-FALSE",
                            "HIGH",
                            "CWE-295",
                            "TLS_NO_VERIFY",
                            http_sym,
                            "TLS certificate verification explicitly disabled",
                        )

    def visit(self, tree: ast.AST) -> None:
        """Iteratively walk tree with bounded depth and exact Python lexical/binding scopes."""
        stack: list[tuple[int, object, int]] = [(_ACT_NODE, tree, 0)]
        truncated = False
        while stack:
            act, payload, depth = stack.pop()
            if act == _ACT_POP_FUNC:
                self._func_stack.pop()
                self._aliases, self._scope_kind = self._alias_frames.pop()
                if self._func_pushed_self_attrs.pop():
                    self._self_attrs = self._self_attrs_frames.pop()
                continue
            if act == _ACT_POP_SCOPE:
                self._aliases, self._scope_kind = self._alias_frames.pop()
                continue
            if act == _ACT_POP_CLASS:
                self._aliases, self._scope_kind = self._alias_frames.pop()
                self._self_attrs = self._self_attrs_frames.pop()
                self._class_depth -= 1
                continue
            if act == _ACT_ENTER_FUNC:
                fn_node = payload
                if not isinstance(fn_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                param_bindings: dict[str, str | None] = {}
                for arg in (
                    *fn_node.args.posonlyargs,
                    *fn_node.args.args,
                    *fn_node.args.kwonlyargs,
                ):
                    bound: str | None = None
                    if arg.annotation is not None:
                        ann_res = self._resolve(_dotted_name(arg.annotation))
                        if ann_res in _HTTP_CLIENT_CONSTRUCTORS:
                            bound = ann_res
                    param_bindings[arg.arg] = bound
                if fn_node.args.vararg is not None:
                    param_bindings[fn_node.args.vararg.arg] = None
                if fn_node.args.kwarg is not None:
                    param_bindings[fn_node.args.kwarg.arg] = None
                self._aliases[fn_node.name] = None
                lexical_parent = self._nearest_lexical_aliases()
                self._func_stack.append(fn_node.name)
                self._alias_frames.append((self._aliases, self._scope_kind))
                self._aliases = dict(lexical_parent)
                self._scope_kind = _SCOPE_LEXICAL
                pushed_self = self._class_depth == 0
                self._func_pushed_self_attrs.append(pushed_self)
                if pushed_self:
                    self._self_attrs_frames.append(self._self_attrs)
                    self._self_attrs = {}
                for pname, pval in param_bindings.items():
                    self._aliases[pname] = pval
                continue
            if act == _ACT_ENTER_LAMBDA:
                lam_node = payload
                if not isinstance(lam_node, ast.Lambda):
                    continue
                lexical_parent = self._nearest_lexical_aliases()
                self._alias_frames.append((self._aliases, self._scope_kind))
                self._aliases = dict(lexical_parent)
                self._scope_kind = _SCOPE_LEXICAL
                for arg in (
                    *lam_node.args.posonlyargs,
                    *lam_node.args.args,
                    *lam_node.args.kwonlyargs,
                ):
                    self._aliases[arg.arg] = None
                if lam_node.args.vararg is not None:
                    self._aliases[lam_node.args.vararg.arg] = None
                if lam_node.args.kwarg is not None:
                    self._aliases[lam_node.args.kwarg.arg] = None
                continue
            if act == _ACT_ENTER_CLASS:
                cls_node = payload
                if not isinstance(cls_node, ast.ClassDef):
                    continue
                self._aliases[cls_node.name] = None
                lexical_parent = self._nearest_lexical_aliases()
                self._alias_frames.append((self._aliases, self._scope_kind))
                self._aliases = dict(lexical_parent)
                self._scope_kind = _SCOPE_CLASS
                self._self_attrs_frames.append(self._self_attrs)
                self._self_attrs = {}
                self._class_depth += 1
                continue
            if act == _ACT_PUSH_COMP_SCOPE:
                lexical_parent = self._nearest_lexical_aliases()
                self._alias_frames.append((self._aliases, self._scope_kind))
                self._aliases = dict(lexical_parent)
                self._scope_kind = _SCOPE_COMP
                continue
            if act == _ACT_ENTER_EXCEPT_NAME:
                if isinstance(payload, str):
                    existed = payload in self._aliases
                    self._except_saved.append((payload, existed, self._aliases.get(payload)))
                    self._aliases[payload] = None
                continue
            if act == _ACT_RESTORE_EXCEPT_NAME:
                ename, existed, prev_val = self._except_saved.pop()
                if existed:
                    self._aliases[ename] = prev_val
                else:
                    self._aliases.pop(ename, None)
                continue
            if act == _ACT_BIND_ASSIGN:
                if isinstance(payload, ast.Assign):
                    self._handle_assign(payload)
                continue
            if act == _ACT_BIND_ANN_ASSIGN:
                if isinstance(payload, ast.AnnAssign):
                    self._handle_ann_assign(payload)
                continue
            if act == _ACT_SHADOW_TARGET:
                if isinstance(payload, ast.AST):
                    self._shadow_target(payload)
                continue
            if act == _ACT_BIND_WITH_ITEM:
                if isinstance(payload, tuple) and len(payload) == 2:
                    w_node, w_item = payload
                    if (
                        isinstance(w_node, (ast.With, ast.AsyncWith))
                        and isinstance(w_item, ast.withitem)
                        and w_item.optional_vars is not None
                    ):
                        self._check_assignment(w_node, w_item.optional_vars, w_item.context_expr)
                continue
            if act == _ACT_BIND_NAMED_EXPR:
                if isinstance(payload, ast.NamedExpr):
                    self._check_assignment(
                        payload, payload.target, payload.value, propagate_comp=True
                    )
                continue
            if act == _ACT_SHADOW_NAME:
                if isinstance(payload, str):
                    self._aliases[payload] = None
                continue

            node = payload
            if not isinstance(node, ast.AST):
                continue
            if depth > _MAX_AST_DEPTH:
                if not truncated:
                    truncated = True
                    self.warnings.append(
                        f"Python AST traversal depth exceeded {_MAX_AST_DEPTH} in {self.rel_path}; "
                        "deeply nested subtree truncated"
                    )
                continue

            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._handle_func_def(node)
                stack.append((_ACT_POP_FUNC, None, -1))
                for stmt in reversed(node.body):
                    stack.append((_ACT_NODE, stmt, depth + 1))
                stack.append((_ACT_ENTER_FUNC, node, -1))
                if node.returns is not None:
                    stack.append((_ACT_NODE, node.returns, depth + 1))
                all_args = [
                    *node.args.posonlyargs,
                    *node.args.args,
                    *node.args.kwonlyargs,
                ]
                if node.args.vararg is not None:
                    all_args.append(node.args.vararg)
                if node.args.kwarg is not None:
                    all_args.append(node.args.kwarg)
                for arg in reversed(all_args):
                    if arg.annotation is not None:
                        stack.append((_ACT_NODE, arg.annotation, depth + 1))
                for kw_def in reversed(node.args.kw_defaults):
                    if kw_def is not None:
                        stack.append((_ACT_NODE, kw_def, depth + 1))
                for pos_def in reversed(node.args.defaults):
                    stack.append((_ACT_NODE, pos_def, depth + 1))
                for tp in reversed(getattr(node, "type_params", ())):
                    stack.append((_ACT_NODE, tp, depth + 1))
                for dec in reversed(node.decorator_list):
                    stack.append((_ACT_NODE, dec, depth + 1))
                continue

            if isinstance(node, ast.Lambda):
                stack.append((_ACT_POP_SCOPE, None, -1))
                stack.append((_ACT_NODE, node.body, depth + 1))
                stack.append((_ACT_ENTER_LAMBDA, node, -1))
                for kw_def in reversed(node.args.kw_defaults):
                    if kw_def is not None:
                        stack.append((_ACT_NODE, kw_def, depth + 1))
                for pos_def in reversed(node.args.defaults):
                    stack.append((_ACT_NODE, pos_def, depth + 1))
                continue

            if isinstance(node, ast.ClassDef):
                stack.append((_ACT_POP_CLASS, None, -1))
                for stmt in reversed(node.body):
                    stack.append((_ACT_NODE, stmt, depth + 1))
                stack.append((_ACT_ENTER_CLASS, node, -1))
                for tp in reversed(getattr(node, "type_params", ())):
                    stack.append((_ACT_NODE, tp, depth + 1))
                for kw in reversed(node.keywords):
                    stack.append((_ACT_NODE, kw, depth + 1))
                for base in reversed(node.bases):
                    stack.append((_ACT_NODE, base, depth + 1))
                for dec in reversed(node.decorator_list):
                    stack.append((_ACT_NODE, dec, depth + 1))
                continue

            if isinstance(node, ast.Assign):
                stack.append((_ACT_BIND_ASSIGN, node, -1))
                for tgt in reversed(node.targets):
                    stack.append((_ACT_NODE, tgt, depth + 1))
                stack.append((_ACT_NODE, node.value, depth + 1))
                continue

            if isinstance(node, ast.AnnAssign):
                stack.append((_ACT_BIND_ANN_ASSIGN, node, -1))
                stack.append((_ACT_NODE, node.target, depth + 1))
                if node.value is not None:
                    stack.append((_ACT_NODE, node.value, depth + 1))
                stack.append((_ACT_NODE, node.annotation, depth + 1))
                continue

            if isinstance(node, ast.AugAssign):
                stack.append((_ACT_SHADOW_TARGET, node.target, -1))
                stack.append((_ACT_NODE, node.value, depth + 1))
                stack.append((_ACT_NODE, node.target, depth + 1))
                continue

            if isinstance(node, ast.NamedExpr):
                stack.append((_ACT_BIND_NAMED_EXPR, node, -1))
                stack.append((_ACT_NODE, node.target, depth + 1))
                stack.append((_ACT_NODE, node.value, depth + 1))
                continue

            if isinstance(node, (ast.For, ast.AsyncFor)):
                for stmt in reversed(node.orelse):
                    stack.append((_ACT_NODE, stmt, depth + 1))
                for stmt in reversed(node.body):
                    stack.append((_ACT_NODE, stmt, depth + 1))
                stack.append((_ACT_SHADOW_TARGET, node.target, -1))
                stack.append((_ACT_NODE, node.target, depth + 1))
                stack.append((_ACT_NODE, node.iter, depth + 1))
                continue

            if isinstance(node, (ast.With, ast.AsyncWith)):
                for stmt in reversed(node.body):
                    stack.append((_ACT_NODE, stmt, depth + 1))
                for item in reversed(node.items):
                    if item.optional_vars is not None:
                        stack.append((_ACT_BIND_WITH_ITEM, (node, item), -1))
                        stack.append((_ACT_NODE, item.optional_vars, depth + 1))
                    stack.append((_ACT_NODE, item.context_expr, depth + 1))
                continue

            if isinstance(node, ast.ExceptHandler):
                if node.name:
                    stack.append((_ACT_RESTORE_EXCEPT_NAME, None, -1))
                for stmt in reversed(node.body):
                    stack.append((_ACT_NODE, stmt, depth + 1))
                if node.name:
                    stack.append((_ACT_ENTER_EXCEPT_NAME, node.name, -1))
                if node.type is not None:
                    stack.append((_ACT_NODE, node.type, depth + 1))
                continue

            if (
                isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp))
                and node.generators
            ):
                stack.append((_ACT_POP_SCOPE, None, -1))
                if isinstance(node, ast.DictComp):
                    stack.append((_ACT_NODE, node.value, depth + 1))
                    stack.append((_ACT_NODE, node.key, depth + 1))
                else:
                    stack.append((_ACT_NODE, node.elt, depth + 1))
                for idx in range(len(node.generators) - 1, -1, -1):
                    gen = node.generators[idx]
                    for if_expr in reversed(gen.ifs):
                        stack.append((_ACT_NODE, if_expr, depth + 1))
                    stack.append((_ACT_SHADOW_TARGET, gen.target, -1))
                    stack.append((_ACT_NODE, gen.target, depth + 1))
                    if idx > 0:
                        stack.append((_ACT_NODE, gen.iter, depth + 1))
                stack.append((_ACT_PUSH_COMP_SCOPE, None, -1))
                stack.append((_ACT_NODE, node.generators[0].iter, depth + 1))
                continue

            if isinstance(node, ast.MatchAs):
                if node.name:
                    stack.append((_ACT_SHADOW_NAME, node.name, -1))
                if node.pattern is not None:
                    stack.append((_ACT_NODE, node.pattern, depth + 1))
                continue

            if isinstance(node, ast.MatchStar):
                if node.name:
                    self._aliases[node.name] = None
                continue

            if isinstance(node, ast.MatchMapping):
                if node.rest:
                    stack.append((_ACT_SHADOW_NAME, node.rest, -1))
                for pat in reversed(node.patterns):
                    stack.append((_ACT_NODE, pat, depth + 1))
                for k in reversed(node.keys):
                    stack.append((_ACT_NODE, k, depth + 1))
                continue

            if isinstance(node, ast.Import):
                self._handle_import(node)
            elif isinstance(node, ast.ImportFrom):
                self._handle_import_from(node)
            elif isinstance(node, ast.Attribute):
                self._handle_attribute(node)
            elif isinstance(node, ast.Name):
                self._handle_name(node)
            elif isinstance(node, ast.Call):
                self._handle_call(node)

            children = list(ast.iter_child_nodes(node))
            for child in reversed(children):
                stack.append((_ACT_NODE, child, depth + 1))


def scan_python_bytes(
    raw: bytes, rel_path: str
) -> tuple[list[dict], dict[str, set[str]], set[str], list[str]]:
    """Parse Python bytes via stdlib ast; return findings, edges, entrypoints, warnings."""
    source = raw.decode("utf-8", errors="replace")
    try:
        tree = ast.parse(source, filename=rel_path)
    except RecursionError:
        return (
            [],
            {},
            set(),
            [f"Python AST parser recursion limit exceeded in {rel_path}; file skipped"],
        )
    visitor = _PythonVisitor(rel_path, source.splitlines())
    visitor.visit(tree)
    return visitor.findings, visitor.call_edges, visitor.entrypoints, visitor.warnings


def scan_python_file(path: Path, rel_path: str) -> tuple[list[dict], dict[str, set[str]], set[str]]:
    """Parse a Python source file safely via bounded O_NOFOLLOW read and stdlib ast."""
    raw = read_bounded_regular_file(path, MAX_FILE_BYTES, "Python AST source")
    findings, edges, entrypoints, _warnings = scan_python_bytes(raw, rel_path)
    return findings, edges, entrypoints
