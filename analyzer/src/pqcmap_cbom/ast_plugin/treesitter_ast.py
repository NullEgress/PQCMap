"""Optional py-tree-sitter AST scanner using iterative traversal & structural node inspection."""

from __future__ import annotations

import importlib
import re
from pathlib import Path

from pqcmap_cbom.fs import read_bounded_regular_file

MAX_FILE_BYTES = 2 * 1024 * 1024

_EXT_LANG_MAP = {
    ".go": ("go", "tree_sitter_go", "language"),
    ".js": ("javascript", "tree_sitter_javascript", "language"),
    ".mjs": ("javascript", "tree_sitter_javascript", "language"),
    ".cjs": ("javascript", "tree_sitter_javascript", "language"),
    ".jsx": ("javascript", "tree_sitter_javascript", "language"),
    ".ts": ("typescript", "tree_sitter_typescript", "language_typescript"),
    ".tsx": ("typescript", "tree_sitter_typescript", "language_tsx"),
    ".java": ("java", "tree_sitter_java", "language"),
    ".c": ("c", "tree_sitter_c", "language"),
    ".h": ("c", "tree_sitter_c", "language"),
}

_COMMENT_TYPES = {"comment", "line_comment", "block_comment"}
_FUNC_DEF_TYPES = {
    "function_declaration",
    "method_declaration",
    "function_definition",
    "method_definition",
    "arrow_function",
    "function_expression",
}
_CALL_NODE_TYPES = {"call_expression", "method_invocation"}
_MAX_AST_DEPTH = 512
_PARSER_CACHE: dict[str, tuple[str, object] | None] = {}
_GO_CRYPTO_PACKAGES = {
    "crypto/rsa": "rsa",
    "crypto/tls": "tls",
    "crypto/md5": "md5",
    "crypto/sha1": "sha1",
    "crypto/ecdsa": "ecdsa",
    "crypto/ed25519": "ed25519",
    "crypto/ecdh": "ecdh",
    "crypto/elliptic": "elliptic",
}
_GO_TLS_CONFIG_VAR_NAMES = frozenset(
    {
        "tlsconfig",
        "tlscfg",
        "tls_config",
        "tls_cfg",
        "tlsclientconfig",
        "tls_client_config",
    }
)
_GO_WEAK_TLS_VERSIONS = frozenset(
    {
        "tls.VersionSSL30",
        "tls.VersionTLS10",
        "tls.VersionTLS11",
    }
)
_C_LEGACY_TLS_METHODS = frozenset(
    {
        "SSLv2_method",
        "SSLv2_client_method",
        "SSLv2_server_method",
        "SSLv23_method",
        "SSLv23_client_method",
        "SSLv23_server_method",
        "SSLv3_method",
        "SSLv3_client_method",
        "SSLv3_server_method",
        "TLSv1_method",
        "TLSv1_client_method",
        "TLSv1_server_method",
        "TLSv1_1_method",
        "TLSv1_1_client_method",
        "TLSv1_1_server_method",
    }
)
_C_TLS12_METHODS = frozenset(
    {
        "TLSv1_2_method",
        "TLSv1_2_client_method",
        "TLSv1_2_server_method",
    }
)
_GO_MAJOR_VER_RE = re.compile(r"^v[0-9]+$")
_GO_NON_TLS_LITERAL_TYPES = frozenset(
    {
        "int_literal",
        "float_literal",
        "imaginary_literal",
        "rune_literal",
        "interpreted_string_literal",
        "raw_string_literal",
        "true",
        "false",
        "func_literal",
    }
)
_GO_SCOPE_NODE_TYPES = frozenset(
    {
        "function_declaration",
        "method_declaration",
        "func_literal",
        "block",
        "if_statement",
        "for_statement",
        "expression_switch_statement",
        "type_switch_statement",
        "expression_case",
        "type_case",
        "default_case",
        "communication_case",
    }
)

_TS_NODE = 0
_TS_POP_FN = 1
_TS_POP_GO_SCOPE = 2
_TS_GO_BIND_SHORT_VAR = 3
_TS_GO_BIND_VAR_SPEC = 4
_TS_GO_BIND_CONST_SPEC = 5
_TS_GO_BIND_TYPE_SPEC = 6
_TS_GO_BIND_RANGE = 7
_TS_GO_BIND_RECV = 8
_TS_GO_BIND_TYPE_SWITCH_ALIAS = 9
_TS_GO_BIND_ASSIGN = 10


class _GoScope:
    """Lexical Go scope frame tracking active stdlib aliases, shadows, and tls.Config vars."""

    __slots__ = (
        "aliases",
        "non_tls_fields",
        "non_tls_vars",
        "shadowed",
        "tls_fields",
        "tls_vars",
    )

    def __init__(
        self,
        aliases: dict[str, str],
        shadowed: set[str],
        tls_vars: set[str],
        non_tls_vars: set[str],
        tls_fields: set[str] | None = None,
        non_tls_fields: set[str] | None = None,
    ) -> None:
        self.aliases = aliases
        self.shadowed = shadowed
        self.tls_vars = tls_vars
        self.non_tls_vars = non_tls_vars
        self.tls_fields = set() if tls_fields is None else tls_fields
        self.non_tls_fields = set() if non_tls_fields is None else non_tls_fields

    def clone(self) -> _GoScope:
        return _GoScope(
            dict(self.aliases),
            set(self.shadowed),
            set(self.tls_vars),
            set(self.non_tls_vars),
            set(self.tls_fields),
            set(self.non_tls_fields),
        )


def _infer_go_pkg_name(pkg_path: str) -> str:
    """Infer default Go package identifier, stripping trailing /v[0-9]+ major-version segments."""
    parts = [p for p in pkg_path.strip("/").split("/") if p]
    while len(parts) > 1 and _GO_MAJOR_VER_RE.match(parts[-1]):
        parts.pop()
    if not parts:
        return ""
    name = parts[-1]
    if ".v" in name:
        base, ver = name.rsplit(".", 1)
        if base and _GO_MAJOR_VER_RE.match(ver):
            return base
    return name


def treesitter_available() -> bool:
    """Return True when py-tree-sitter core library is installed."""
    try:
        importlib.import_module("tree_sitter")
        return True
    except ImportError:
        return False


def supported_extension(ext: str) -> bool:
    """Return True if the file extension maps to a supported tree-sitter grammar."""
    return ext.lower() in _EXT_LANG_MAP


def _load_parser(ext: str) -> tuple[str, object] | None:
    key = ext.lower()
    if key in _PARSER_CACHE:
        return _PARSER_CACHE[key]
    if key not in _EXT_LANG_MAP:
        _PARSER_CACHE[key] = None
        return None
    lang_name, mod_name, fn_name = _EXT_LANG_MAP[key]
    try:
        ts = importlib.import_module("tree_sitter")
        lang_mod = importlib.import_module(mod_name)
        lang_fn = getattr(lang_mod, fn_name)
        lang = ts.Language(lang_fn())
        result = (lang_name, ts.Parser(lang))
    except (ImportError, AttributeError):
        result = None
    _PARSER_CACHE[key] = result
    return result


def _node_text(node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _extract_parent_assigned_name(node, source_bytes: bytes) -> str:
    parent = node.parent
    if parent is None:
        return ""
    if parent.type == "variable_declarator":
        name_node = parent.child_by_field_name("name")
        if name_node is not None and name_node.type == "identifier":
            return _node_text(name_node, source_bytes).strip()
        return ""
    if parent.type == "pair":
        key_node = parent.child_by_field_name("key")
        if key_node is not None and key_node.type in {"property_identifier", "identifier"}:
            return _node_text(key_node, source_bytes).strip()
        return ""
    if parent.type == "assignment_expression":
        left = parent.child_by_field_name("left")
        if left is not None:
            if left.type == "identifier":
                return _node_text(left, source_bytes).strip()
            if left.type == "member_expression":
                prop = left.child_by_field_name("property")
                if prop is not None:
                    return _node_text(prop, source_bytes).strip()
    return ""


def _extract_func_name(node, source_bytes: bytes) -> str:
    if node.type == "arrow_function":
        return _extract_parent_assigned_name(node, source_bytes)
    name_node = node.child_by_field_name("name")
    if name_node is not None:
        return _node_text(name_node, source_bytes).strip()
    if node.type == "function_expression":
        return _extract_parent_assigned_name(node, source_bytes)
    decl = node.child_by_field_name("declarator")
    cur = decl
    hops = 0
    while cur is not None and hops < 6:
        hops += 1
        if cur.type == "identifier":
            return _node_text(cur, source_bytes).strip()
        next_d = cur.child_by_field_name("declarator")
        if next_d is not None:
            cur = next_d
            continue
        for ch in cur.children:
            if ch.type in {"identifier", "field_identifier", "property_identifier"}:
                return _node_text(ch, source_bytes).strip()
        break
    for ch in node.children:
        if ch.type in {"identifier", "field_identifier", "property_identifier"}:
            return _node_text(ch, source_bytes).strip()
    return ""


def _unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in {"'", '"', "`"}:
        return s[1:-1]
    return s


def _js_assignment_key_leaf(k_node, source_bytes: bytes) -> str:
    if k_node.type == "member_expression":
        prop = k_node.child_by_field_name("property")
        if prop is not None:
            return _node_text(prop, source_bytes).strip()
    elif k_node.type == "subscript_expression":
        idx = k_node.child_by_field_name("index")
        if idx is not None:
            return _unquote(_node_text(idx, source_bytes).strip())
    return _unquote(_node_text(k_node, source_bytes).strip())


def _resolve_go_pkg_expr(
    expr: str,
    go_aliases: dict[str, str],
    go_dot_imports: set[str],
    shadowed: set[str] | None = None,
) -> str:
    s = expr.strip()
    if "." in s:
        pkg, rest = s.split(".", 1)
        mapped = go_aliases.get(pkg)
        if mapped is not None:
            return f"{mapped}.{rest}"
        return ""
    if shadowed is not None and s in shadowed:
        return ""
    if "tls" in go_dot_imports and s in {
        "Config",
        "VersionSSL30",
        "VersionTLS10",
        "VersionTLS11",
        "VersionTLS12",
    }:
        return f"tls.{s}"
    if "rsa" in go_dot_imports and s == "GenerateKey":
        return "rsa.GenerateKey"
    if "ecdsa" in go_dot_imports and s == "GenerateKey":
        return "ecdsa.GenerateKey"
    if "md5" in go_dot_imports and s in {"New", "Sum"}:
        return f"md5.{s}"
    if "sha1" in go_dot_imports and s in {"New", "Sum"}:
        return f"sha1.{s}"
    return s


def _go_type_is_tls_config(
    type_node,
    source_bytes: bytes,
    go_aliases: dict[str, str],
    go_dot_imports: set[str],
    shadowed: set[str] | None = None,
) -> bool:
    cur = type_node
    hops = 0
    while cur is not None and hops < 8:
        hops += 1
        if cur.type == "pointer_type":
            named = [c for c in cur.named_children if c.type not in _COMMENT_TYPES]
            cur = named[0] if named else None
            continue
        break
    if cur is None:
        return False
    norm = _resolve_go_pkg_expr(_node_text(cur, source_bytes), go_aliases, go_dot_imports, shadowed)
    return norm == "tls.Config"


def _go_expr_is_tls_config(
    expr_node,
    source_bytes: bytes,
    scope: _GoScope,
    go_dot_imports: set[str],
) -> bool | None:
    """Return True if Go expr constructs a tls.Config, False if another concrete type, else None."""
    cur = expr_node
    hops = 0
    while cur is not None and hops < 8:
        hops += 1
        if cur.type == "parenthesized_expression":
            named = [c for c in cur.named_children if c.type not in _COMMENT_TYPES]
            cur = named[0] if named else None
            continue
        if cur.type == "unary_expression":
            op = cur.child_by_field_name("operand")
            if op is not None:
                cur = op
                continue
        break
    if cur is None:
        return None
    if cur.type in _GO_NON_TLS_LITERAL_TYPES:
        return False
    if cur.type == "composite_literal":
        t_node = cur.child_by_field_name("type")
        if t_node is None:
            return None
        return _go_type_is_tls_config(
            t_node, source_bytes, scope.aliases, go_dot_imports, scope.shadowed
        )
    if cur.type == "call_expression":
        fn = cur.child_by_field_name("function")
        if fn is None:
            return None
        fn_txt = _node_text(fn, source_bytes).strip()
        if fn_txt == "new":
            args = cur.child_by_field_name("arguments")
            if args is not None:
                named = [c for c in args.named_children if c.type not in _COMMENT_TYPES]
                if named:
                    return _go_type_is_tls_config(
                        named[0], source_bytes, scope.aliases, go_dot_imports, scope.shadowed
                    )
        elif fn.type == "selector_expression":
            f_field = fn.child_by_field_name("field")
            f_op = fn.child_by_field_name("operand")
            if (
                f_field is not None
                and _node_text(f_field, source_bytes).strip() == "Clone"
                and f_op is not None
                and _node_text(f_op, source_bytes).strip() in scope.tls_vars
            ):
                return True
    if cur.type == "identifier":
        ident = _node_text(cur, source_bytes).strip()
        if ident in scope.tls_vars:
            return True
        if ident in scope.non_tls_vars:
            return False
    if cur.type == "selector_expression":
        sub_field = cur.child_by_field_name("field")
        if sub_field is not None:
            fname = _node_text(sub_field, source_bytes).strip()
            if fname in scope.tls_fields:
                return True
            if fname in scope.non_tls_fields:
                return False
            has_stdlib_tls = "tls" in scope.aliases.values() or "tls" in go_dot_imports
            if has_stdlib_tls and fname.lower() in _GO_TLS_CONFIG_VAR_NAMES:
                return True
    return None


def _bind_go_ident(scope: _GoScope, ident: str, tls_kind: bool | None) -> None:
    if not ident or ident == "_":
        return
    scope.aliases.pop(ident, None)
    scope.shadowed.add(ident)
    if tls_kind is True:
        scope.tls_vars.add(ident)
        scope.non_tls_vars.discard(ident)
    elif tls_kind is False:
        scope.tls_vars.discard(ident)
        scope.non_tls_vars.add(ident)
    else:
        scope.tls_vars.discard(ident)
        scope.non_tls_vars.discard(ident)


def _go_expr_items(list_or_expr) -> list:
    if list_or_expr is None:
        return []
    if list_or_expr.type == "expression_list":
        return [c for c in list_or_expr.named_children if c.type not in _COMMENT_TYPES]
    return [list_or_expr]


def _bind_go_var_spec(node, source_bytes: bytes, scope: _GoScope, go_dot_imports: set[str]) -> None:
    t_node = node.child_by_field_name("type")
    val_node = node.child_by_field_name("value")
    names = [_node_text(nm, source_bytes).strip() for nm in node.children_by_field_name("name")]
    if t_node is not None:
        is_tls = _go_type_is_tls_config(
            t_node, source_bytes, scope.aliases, go_dot_imports, scope.shadowed
        )
        for ident in names:
            _bind_go_ident(scope, ident, bool(is_tls))
    elif val_node is not None:
        vals = _go_expr_items(val_node)
        kinds = [
            (
                ident,
                _go_expr_is_tls_config(vals[idx], source_bytes, scope, go_dot_imports)
                if idx < len(vals)
                else None,
            )
            for idx, ident in enumerate(names)
        ]
        for ident, kind in kinds:
            _bind_go_ident(scope, ident, kind)
    else:
        for ident in names:
            _bind_go_ident(scope, ident, None)


def _bind_go_short_var(
    node, source_bytes: bytes, scope: _GoScope, go_dot_imports: set[str]
) -> None:
    left = node.child_by_field_name("left")
    right = node.child_by_field_name("right")
    if left is None:
        return
    l_items = _go_expr_items(left)
    r_items = _go_expr_items(right)
    pending: list[tuple[str, bool | None]] = []
    for idx, ln in enumerate(l_items):
        if ln.type != "identifier":
            continue
        ident = _node_text(ln, source_bytes).strip()
        kind = (
            _go_expr_is_tls_config(r_items[idx], source_bytes, scope, go_dot_imports)
            if idx < len(r_items)
            else None
        )
        pending.append((ident, kind))
    for ident, kind in pending:
        _bind_go_ident(scope, ident, kind)


def _bind_go_assign(node, source_bytes: bytes, scope: _GoScope, go_dot_imports: set[str]) -> None:
    left = node.child_by_field_name("left")
    right = node.child_by_field_name("right")
    if left is None or right is None:
        return
    l_items = _go_expr_items(left)
    r_items = _go_expr_items(right)
    pending: list[tuple[str, bool | None]] = []
    for ln, rn in zip(l_items, r_items, strict=False):
        if ln.type != "identifier":
            continue
        ident = _node_text(ln, source_bytes).strip()
        if not ident or ident == "_":
            continue
        kind = _go_expr_is_tls_config(rn, source_bytes, scope, go_dot_imports)
        pending.append((ident, kind))
    for ident, kind in pending:
        if kind is True:
            scope.tls_vars.add(ident)
            scope.non_tls_vars.discard(ident)
        elif kind is False:
            scope.tls_vars.discard(ident)
            scope.non_tls_vars.add(ident)


def _go_has_short_decl_token(node, source_bytes: bytes) -> bool:
    return any(
        not ch.is_named and _node_text(ch, source_bytes).strip() == ":=" for ch in node.children
    )


def _collect_go_file_header(
    root_node, source_bytes: bytes
) -> tuple[_GoScope, set[str]]:
    """Collect Go stdlib crypto imports (strictly without defaults), struct fields, & pkg vars."""
    explicit_aliases: dict[str, str] = {}
    shadowed_imports: set[str] = set()
    go_dot_imports: set[str] = set()

    # Pass 1A: strict stdlib crypto/* imports only (never pre-seed default aliases).
    stack: list[tuple[object, int]] = [(root_node, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > _MAX_AST_DEPTH or node.type in _COMMENT_TYPES:
            continue
        if node.type == "import_spec":
            path_node = node.child_by_field_name("path")
            name_node = node.child_by_field_name("name")
            if path_node is not None:
                pkg_path = _unquote(_node_text(path_node, source_bytes))
                canon = _GO_CRYPTO_PACKAGES.get(pkg_path)
                if name_node is not None:
                    alias_txt = _node_text(name_node, source_bytes).strip()
                    if alias_txt == ".":
                        if canon is not None:
                            go_dot_imports.add(canon)
                    elif alias_txt != "_":
                        if canon is not None:
                            explicit_aliases[alias_txt] = canon
                        else:
                            shadowed_imports.add(alias_txt)
                elif canon is not None:
                    explicit_aliases[canon] = canon
                else:
                    inferred = _infer_go_pkg_name(pkg_path)
                    if inferred:
                        shadowed_imports.add(inferred)
            continue
        children = node.children
        for i in range(len(children) - 1, -1, -1):
            stack.append((children[i], depth + 1))

    go_aliases: dict[str, str] = {
        k: v for k, v in explicit_aliases.items() if k not in shadowed_imports
    }
    root_scope = _GoScope(go_aliases, set(), set(), set())

    # Pass 1B: package-level type/func/const names first for order-independent resolution.
    top_nodes = [top for top in root_node.named_children if top.type not in _COMMENT_TYPES]
    for top in top_nodes:
        if top.type == "type_declaration":
            for ch in top.named_children:
                if ch.type == "type_spec":
                    nm = ch.child_by_field_name("name")
                    if nm is not None:
                        ident = _node_text(nm, source_bytes).strip()
                        if ident and ident != "_":
                            root_scope.shadowed.add(ident)
        elif top.type == "function_declaration":
            fname = _extract_func_name(top, source_bytes)
            if fname and fname != "_":
                root_scope.shadowed.add(fname)
        elif top.type == "const_declaration":
            for ch in top.named_children:
                if ch.type == "const_spec":
                    for nm in ch.children_by_field_name("name"):
                        ident = _node_text(nm, source_bytes).strip()
                        if ident and ident != "_":
                            root_scope.shadowed.add(ident)
                            root_scope.non_tls_vars.add(ident)

    # Pass 1C: package-level struct fields (both TLS and non-TLS) before package var bindings.
    for top in top_nodes:
        if top.type in {"type_declaration", "var_declaration"}:
            tstack: list[tuple[object, int]] = [(top, 0)]
            while tstack:
                tnode, td = tstack.pop()
                if (
                    td > _MAX_AST_DEPTH
                    or tnode.type in _COMMENT_TYPES
                    or tnode.type == "func_literal"
                ):
                    continue
                if tnode.type == "field_declaration":
                    t_node = tnode.child_by_field_name("type")
                    if t_node is not None:
                        is_tls = _go_type_is_tls_config(
                            t_node,
                            source_bytes,
                            root_scope.aliases,
                            go_dot_imports,
                            root_scope.shadowed,
                        )
                        for fnm in tnode.children_by_field_name("name"):
                            fname = _node_text(fnm, source_bytes).strip()
                            if not fname or fname == "_":
                                continue
                            if is_tls:
                                root_scope.tls_fields.add(fname)
                            else:
                                root_scope.non_tls_fields.add(fname)
                for ch in reversed(tnode.named_children):
                    tstack.append((ch, td + 1))

    # Pass 1D: package-level var bindings (now aware of all shadowed types & struct fields).
    for top in top_nodes:
        if top.type == "var_declaration":
            for ch in top.named_children:
                if ch.type == "var_spec":
                    _bind_go_var_spec(ch, source_bytes, root_scope, go_dot_imports)

    return root_scope, go_dot_imports


def _is_go_tls_config_keyed_element(
    node,
    source_bytes: bytes,
    scope: _GoScope,
    go_dot_imports: set[str],
) -> bool:
    lit_val = node.parent
    if lit_val is None or lit_val.type != "literal_value":
        return False
    comp = lit_val.parent
    if comp is None:
        return False
    if comp.type == "composite_literal":
        type_node = comp.child_by_field_name("type")
        if type_node is None:
            return False
        return _go_type_is_tls_config(
            type_node, source_bytes, scope.aliases, go_dot_imports, scope.shadowed
        )
    if comp.type == "literal_element":
        outer_val = comp.parent
        outer_comp = outer_val.parent if outer_val is not None else None
        if outer_comp is not None and outer_comp.type == "composite_literal":
            outer_type = outer_comp.child_by_field_name("type")
            if outer_type is not None and outer_type.type in {
                "slice_type",
                "array_type",
                "map_type",
            }:
                elem = outer_type.child_by_field_name("element") or outer_type.child_by_field_name(
                    "value"
                )
                if elem is not None:
                    return _go_type_is_tls_config(
                        elem, source_bytes, scope.aliases, go_dot_imports, scope.shadowed
                    )
    return False


def _go_receiver_tls_state(
    l_node,
    source_bytes: bytes,
    scope: _GoScope,
    go_dot_imports: set[str],
) -> bool | None:
    """Return True if selector receiver is a tls.Config, False if known non-tls, else None."""
    if l_node.type != "selector_expression":
        return False
    operand = l_node.child_by_field_name("operand")
    if operand is None:
        return False
    cur = operand
    hops = 0
    while cur is not None and hops < 8:
        hops += 1
        if cur.type == "parenthesized_expression":
            named = [c for c in cur.named_children if c.type not in _COMMENT_TYPES]
            cur = named[0] if named else None
            continue
        if cur.type == "unary_expression":
            op = cur.child_by_field_name("operand")
            if op is not None:
                cur = op
                continue
        break
    if cur is None:
        return None

    has_stdlib_tls = "tls" in scope.aliases.values() or "tls" in go_dot_imports

    if cur.type == "identifier":
        ident = _node_text(cur, source_bytes).strip()
        if ident in scope.tls_vars:
            return True
        if ident in scope.non_tls_vars:
            return False
        if has_stdlib_tls and ident.lower() in _GO_TLS_CONFIG_VAR_NAMES:
            return True
        return None

    if cur.type == "selector_expression":
        sub_field = cur.child_by_field_name("field")
        if sub_field is not None:
            fname = _node_text(sub_field, source_bytes).strip()
            if fname in scope.tls_fields:
                return True
            if fname in scope.non_tls_fields:
                return False
            if has_stdlib_tls and fname.lower() in _GO_TLS_CONFIG_VAR_NAMES:
                return True
        return None

    if cur.type in {"composite_literal", "call_expression"}:
        return _go_expr_is_tls_config(cur, source_bytes, scope, go_dot_imports)
    return None


def _call_callee_and_first_arg(node, source_bytes: bytes) -> tuple[str, str]:
    fn_node = node.child_by_field_name("function") or node.child_by_field_name("name")
    callee = _node_text(fn_node, source_bytes).strip() if fn_node is not None else ""
    if node.type == "method_invocation":
        obj = node.child_by_field_name("object")
        if obj is not None and callee:
            callee = f"{_node_text(obj, source_bytes).strip()}.{callee}"
    first_arg = ""
    args_node = node.child_by_field_name("arguments")
    if args_node is not None:
        for ch in args_node.named_children:
            if ch.type not in _COMMENT_TYPES:
                first_arg = _unquote(_node_text(ch, source_bytes))
                break
    return callee, first_arg


def _make_hit(
    lang: str,
    node,
    lines: list[str],
    rel_path: str,
    enclosing_fn: str,
    rule: tuple[str, str, str, str, str, str],
) -> dict:
    lineno = node.start_point[0] + 1
    snippet = lines[lineno - 1].strip()[:180] if 1 <= lineno <= len(lines) else ""
    return {
        "language": lang,
        "file_path": rel_path,
        "line_number": lineno,
        "rule_id": rule[0],
        "severity": rule[1],
        "cwe": rule[2],
        "crypto_primitive": rule[3],
        "symbol": rule[4][:100],
        "snippet": snippet,
        "pqc_impact": rule[5],
        "enclosing_func": enclosing_fn,
        "enclosing_key": f"{lang}::{enclosing_fn}" if enclosing_fn else "",
    }


def _check_node(
    lang: str,
    node,
    source_bytes: bytes,
    lines: list[str],
    rel_path: str,
    enclosing_fn: str,
    *,
    go_scope: _GoScope | None = None,
    go_dot_imports: set[str] | None = None,
) -> list[dict]:
    ntype = node.type
    rules: list[tuple[str, str, str, str, str, str]] = []
    go_aliases = go_scope.aliases if go_scope is not None else {}
    go_shadowed = go_scope.shadowed if go_scope is not None else set()
    dot_imports = go_dot_imports if go_dot_imports is not None else set()

    if ntype in _CALL_NODE_TYPES:
        callee, arg0 = _call_callee_and_first_arg(node, source_bytes)
        callee_tail = callee.rsplit(".", 1)[-1].rsplit("->", 1)[-1]
        arg0_l = arg0.lower()

        if lang == "go":
            norm_callee = _resolve_go_pkg_expr(callee, go_aliases, dot_imports, go_shadowed)
            if norm_callee == "rsa.GenerateKey":
                rules.append(
                    (
                        "GO-KEYGEN-RSA",
                        "MEDIUM",
                        "CWE-327",
                        "RSA",
                        callee,
                        "Quantum-vulnerable RSA key generation",
                    )
                )
            elif norm_callee == "ecdsa.GenerateKey":
                arg0_clean = arg0.removesuffix("()").strip()
                norm_curve = _resolve_go_pkg_expr(
                    arg0_clean, go_aliases, dot_imports, go_shadowed
                )
                if norm_curve in {"elliptic.P256", "elliptic.P224"}:
                    curve_lbl = norm_curve.split(".", 1)[-1]
                    rules.append(
                        (
                            "GO-ECC-SUB384-DEPRECATED",
                            "HIGH",
                            "CWE-327",
                            f"ECDSA-{curve_lbl}",
                            callee,
                            "NIST-deprecated <384-bit ECC curve (disallowed after Dec 31, 2027)",
                        )
                    )
                else:
                    rules.append(
                        (
                            "GO-KEYGEN-ECDSA",
                            "MEDIUM",
                            "CWE-327",
                            "ECDSA",
                            callee,
                            "Quantum-vulnerable ECDSA key generation",
                        )
                    )
            elif norm_callee == "ed25519.GenerateKey":
                rules.append(
                    (
                        "GO-ECC-SUB384-DEPRECATED",
                        "HIGH",
                        "CWE-327",
                        "Ed25519",
                        callee,
                        "NIST-deprecated Ed25519 (<384-bit ECC; disallowed after Dec 31, 2027)",
                    )
                )
            elif norm_callee in {"ecdh.P256", "ecdh.X25519"}:
                prim = "P-256" if norm_callee.endswith("P256") else "X25519"
                rules.append(
                    (
                        "GO-ECC-SUB384-DEPRECATED",
                        "HIGH",
                        "CWE-327",
                        f"ECDH-{prim}",
                        callee,
                        "NIST-deprecated standalone <384-bit ECDH "
                        "(disallowed after Dec 31, 2027; use X25519MLKEM768 hybrid)",
                    )
                )
            elif norm_callee in {"md5.New", "md5.Sum", "sha1.New", "sha1.Sum"}:
                rules.append(
                    (
                        "GO-HASH-WEAK",
                        "HIGH",
                        "CWE-328",
                        "MD5/SHA-1",
                        callee,
                        "Deprecated collision-prone hash",
                    )
                )
        elif lang in {"javascript", "typescript"}:
            if callee_tail in {"generateKeyPair", "generateKeyPairSync"} and arg0_l in {
                "ed25519",
                "x25519",
            }:
                rules.append(
                    (
                        "JS-ECC-SUB384-DEPRECATED",
                        "HIGH",
                        "CWE-327",
                        arg0.upper(),
                        callee,
                        "NIST-deprecated <384-bit ECC (disallowed after Dec 31, 2027)",
                    )
                )
            elif callee_tail in {"generateKeyPair", "generateKeyPairSync"} and arg0_l in {
                "rsa",
                "ec",
                "dsa",
            }:
                call_txt_l = _node_text(node, source_bytes).lower()
                if arg0_l == "ec" and any(
                    tok in call_txt_l
                    for tok in ("prime256v1", "secp256r1", "p-256", "secp224r1")
                ):
                    rules.append(
                        (
                            "JS-ECC-SUB384-DEPRECATED",
                            "HIGH",
                            "CWE-327",
                            "EC-P256",
                            callee,
                            "NIST-deprecated <384-bit ECC curve (disallowed after Dec 31, 2027)",
                        )
                    )
                else:
                    rules.append(
                        (
                            "JS-KEYGEN-RSA",
                            "MEDIUM",
                            "CWE-327",
                            arg0.upper(),
                            callee,
                            "Quantum-vulnerable asymmetric keygen",
                        )
                    )
            elif callee_tail == "createHash" and arg0_l in {"md5", "sha1", "sha-1"}:
                rules.append(
                    (
                        "JS-HASH-WEAK",
                        "HIGH",
                        "CWE-328",
                        arg0.upper(),
                        callee,
                        "Deprecated collision-prone hash",
                    )
                )
        elif lang == "java":
            if callee.endswith("KeyPairGenerator.getInstance") and arg0_l in {
                "ed25519",
                "x25519",
            }:
                rules.append(
                    (
                        "JAVA-ECC-SUB384-DEPRECATED",
                        "HIGH",
                        "CWE-327",
                        arg0.upper(),
                        callee,
                        "NIST-deprecated <384-bit ECC (disallowed after Dec 31, 2027)",
                    )
                )
            elif callee.endswith("KeyPairGenerator.getInstance") and arg0_l in {"rsa", "dsa", "ec"}:
                rules.append(
                    (
                        "JAVA-KEYGEN-CLASSICAL",
                        "MEDIUM",
                        "CWE-327",
                        arg0.upper(),
                        callee,
                        "Quantum-vulnerable key generation",
                    )
                )
            elif callee.endswith("SSLContext.getInstance") and arg0_l in {
                "tlsv1",
                "tlsv1.1",
                "tlsv1.2",
                "ssl",
                "sslv2",
                "sslv3",
            }:
                rules.append(
                    (
                        "JAVA-TLS-WEAK-VER",
                        "HIGH",
                        "CWE-327",
                        arg0,
                        callee,
                        "Legacy TLS version blocks TLS 1.3 ML-KEM",
                    )
                )
            elif callee.endswith("MessageDigest.getInstance") and arg0_l in {
                "md5",
                "sha-1",
                "sha1",
            }:
                rules.append(
                    (
                        "JAVA-HASH-WEAK",
                        "HIGH",
                        "CWE-328",
                        arg0.upper(),
                        callee,
                        "Deprecated collision-prone hash",
                    )
                )
        elif lang == "c":
            if (
                callee_tail == "EC_KEY_new_by_curve_name"
                and arg0 in {"NID_X9_62_prime256v1", "NID_secp224r1", "NID_X9_62_prime192v1"}
            ) or (
                callee_tail == "EVP_EC_gen"
                and arg0_l in {"p-256", "prime256v1", "secp256r1", "p-224", "secp224r1"}
            ):
                rules.append(
                    (
                        "C-ECC-SUB384-DEPRECATED",
                        "HIGH",
                        "CWE-327",
                        arg0 or "ECDSA-P256",
                        callee,
                        "NIST-deprecated <384-bit ECC curve (disallowed after Dec 31, 2027)",
                    )
                )
            elif callee_tail in {
                "RSA_generate_key",
                "RSA_generate_key_ex",
                "EC_KEY_new_by_curve_name",
                "EVP_RSA_gen",
                "EVP_EC_gen",
            }:
                rules.append(
                    (
                        "C-KEYGEN-CLASSICAL",
                        "MEDIUM",
                        "CWE-327",
                        "RSA/ECDSA",
                        callee,
                        "Quantum-vulnerable OpenSSL key generation",
                    )
                )
            elif callee_tail == "SSL_CTX_set_cipher_list":
                rules.append(
                    (
                        "C-TLS-PINNED-CIPHERS",
                        "MEDIUM",
                        "CWE-327",
                        "TLS_CIPHER_PIN",
                        callee,
                        "Hardcoded cipher string may impede PQC agility",
                    )
                )
            elif callee_tail in _C_LEGACY_TLS_METHODS:
                rules.append(
                    (
                        "C-TLS-WEAK-VER",
                        "HIGH",
                        "CWE-327",
                        "TLS_LEGACY",
                        callee,
                        "Legacy TLS method blocks TLS 1.3 ML-KEM",
                    )
                )
            elif callee_tail in _C_TLS12_METHODS:
                rules.append(
                    (
                        "C-TLS-WEAK-VER",
                        "MEDIUM",
                        "CWE-327",
                        "TLS 1.2",
                        callee,
                        "Pinned TLS 1.2 method blocks TLS 1.3 ML-KEM",
                    )
                )
            elif callee_tail in {"SSL_CTX_set_max_proto_version", "SSL_set_max_proto_version"}:
                args_node = node.child_by_field_name("arguments")
                if args_node is not None:
                    named_args = [
                        c for c in args_node.named_children if c.type not in _COMMENT_TYPES
                    ]
                    if len(named_args) >= 2:
                        ver_node = named_args[1]
                        hops = 0
                        while (
                            ver_node.type in {"parenthesized_expression", "cast_expression"}
                            and hops < 8
                        ):
                            hops += 1
                            inner = ver_node.child_by_field_name("value")
                            if inner is not None:
                                ver_node = inner
                            else:
                                sub_named = [
                                    c
                                    for c in ver_node.named_children
                                    if c.type not in _COMMENT_TYPES
                                ]
                                if not sub_named:
                                    break
                                ver_node = sub_named[-1]
                        if (
                            ver_node.type == "identifier"
                            and _node_text(ver_node, source_bytes).strip() == "TLS1_2_VERSION"
                        ):
                            rules.append(
                                (
                                    "C-TLS-WEAK-VER",
                                    "MEDIUM",
                                    "CWE-327",
                                    "TLS1_2_VERSION",
                                    f"{callee}(..., TLS1_2_VERSION)",
                                    "Pinned max TLS 1.2 blocks TLS 1.3 ML-KEM",
                                )
                            )
            elif callee_tail in {"MD5_Init", "SHA1_Init", "EVP_md5", "EVP_sha1"}:
                rules.append(
                    (
                        "C-HASH-WEAK",
                        "HIGH",
                        "CWE-328",
                        "MD5/SHA-1",
                        callee,
                        "Deprecated collision-prone hash",
                    )
                )

    elif lang == "go" and ntype == "keyed_element" and go_scope is not None:
        parts = [c for c in node.named_children if c.type not in _COMMENT_TYPES]
        if len(parts) == 2:
            k = _node_text(parts[0], source_bytes).strip()
            v = _node_text(parts[1], source_bytes).strip()
            norm_v = _resolve_go_pkg_expr(v, go_aliases, dot_imports, go_shadowed)
            is_tls_cfg = _is_go_tls_config_keyed_element(
                node, source_bytes, go_scope, dot_imports
            )
            if k == "InsecureSkipVerify" and v == "true" and is_tls_cfg:
                rules.append(
                    (
                        "GO-TLS-SKIP-VERIFY",
                        "HIGH",
                        "CWE-295",
                        "TLS_NO_VERIFY",
                        "InsecureSkipVerify: true",
                        "Disables TLS certificate verification",
                    )
                )
            elif k == "CipherSuites" and is_tls_cfg:
                rules.append(
                    (
                        "GO-TLS-PINNED-CIPHERS",
                        "MEDIUM",
                        "CWE-327",
                        "TLS_CIPHER_PIN",
                        "CipherSuites:",
                        "Hardcoded cipher suite list may impede PQC agility",
                    )
                )
            elif (
                k in {"MinVersion", "MaxVersion"}
                and norm_v in _GO_WEAK_TLS_VERSIONS
                and is_tls_cfg
            ):
                rules.append(
                    (
                        "GO-TLS-WEAK-VER",
                        "HIGH",
                        "CWE-327",
                        norm_v,
                        f"{k}: {v}",
                        "Weak pinned TLS version",
                    )
                )
            elif k == "MaxVersion" and norm_v == "tls.VersionTLS12" and is_tls_cfg:
                rules.append(
                    (
                        "GO-TLS-WEAK-VER",
                        "MEDIUM",
                        "CWE-327",
                        norm_v,
                        f"{k}: {v}",
                        "Pinned max TLS 1.2 blocks TLS 1.3 ML-KEM",
                    )
                )

    elif lang == "go" and ntype == "assignment_statement" and go_scope is not None:
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is not None and right is not None:
            l_items = _go_expr_items(left)
            r_items = _go_expr_items(right)
            for l_node, r_node in zip(l_items, r_items, strict=False):
                lt = _node_text(l_node, source_bytes).strip()
                rt = _node_text(r_node, source_bytes).strip()
                lt_leaf = lt.rsplit(".", 1)[-1]
                norm_rt = _resolve_go_pkg_expr(rt, go_aliases, dot_imports, go_shadowed)
                recv_state = _go_receiver_tls_state(l_node, source_bytes, go_scope, dot_imports)
                if lt_leaf == "InsecureSkipVerify" and rt == "true" and recv_state is True:
                    rules.append(
                        (
                            "GO-TLS-SKIP-VERIFY",
                            "HIGH",
                            "CWE-295",
                            "TLS_NO_VERIFY",
                            f"{lt} = true",
                            "Disables TLS certificate verification",
                        )
                    )
                elif lt_leaf == "CipherSuites" and recv_state is True:
                    rules.append(
                        (
                            "GO-TLS-PINNED-CIPHERS",
                            "MEDIUM",
                            "CWE-327",
                            "TLS_CIPHER_PIN",
                            f"{lt} = ...",
                            "Hardcoded cipher suite list may impede PQC agility",
                        )
                    )
                elif (
                    lt_leaf in {"MinVersion", "MaxVersion"}
                    and norm_rt in _GO_WEAK_TLS_VERSIONS
                    and recv_state is True
                ):
                    rules.append(
                        (
                            "GO-TLS-WEAK-VER",
                            "HIGH",
                            "CWE-327",
                            norm_rt,
                            f"{lt} = {rt}",
                            "Weak pinned TLS version",
                        )
                    )
                elif (
                    lt_leaf == "MaxVersion"
                    and norm_rt == "tls.VersionTLS12"
                    and recv_state is True
                ):
                    rules.append(
                        (
                            "GO-TLS-WEAK-VER",
                            "MEDIUM",
                            "CWE-327",
                            norm_rt,
                            f"{lt} = {rt}",
                            "Pinned max TLS 1.2 blocks TLS 1.3 ML-KEM",
                        )
                    )

    elif lang in {"javascript", "typescript"} and ntype in {"pair", "assignment_expression"}:
        if ntype == "pair":
            k_node = node.child_by_field_name("key")
            v_node = node.child_by_field_name("value")
        else:
            k_node = node.child_by_field_name("left")
            v_node = node.child_by_field_name("right")
        if k_node is not None and v_node is not None:
            kt_full = _unquote(_node_text(k_node, source_bytes).strip())
            key_leaf = _js_assignment_key_leaf(k_node, source_bytes)
            vt = _unquote(_node_text(v_node, source_bytes).strip())
            if key_leaf == "rejectUnauthorized" and vt == "false":
                rules.append(
                    (
                        "JS-TLS-SKIP-VERIFY",
                        "HIGH",
                        "CWE-295",
                        "TLS_NO_VERIFY",
                        f"{kt_full}={vt}",
                        "Disables TLS certificate verification",
                    )
                )
            elif key_leaf == "NODE_TLS_REJECT_UNAUTHORIZED" and vt == "0":
                rules.append(
                    (
                        "JS-TLS-SKIP-VERIFY",
                        "HIGH",
                        "CWE-295",
                        "TLS_NO_VERIFY",
                        "NODE_TLS_REJECT_UNAUTHORIZED=0",
                        "Disables TLS verification globally",
                    )
                )
            elif key_leaf in {"minVersion", "maxVersion"} and vt in {"SSLv3", "TLSv1", "TLSv1.1"}:
                rules.append(
                    (
                        "JS-TLS-WEAK-VER",
                        "HIGH",
                        "CWE-327",
                        vt,
                        f"{kt_full}={vt}",
                        "Pinned legacy TLS version",
                    )
                )
            elif key_leaf == "maxVersion" and vt == "TLSv1.2":
                rules.append(
                    (
                        "JS-TLS-WEAK-VER",
                        "MEDIUM",
                        "CWE-327",
                        vt,
                        f"{kt_full}={vt}",
                        "Pinned max TLS 1.2 blocks TLS 1.3 ML-KEM",
                    )
                )

    elif lang == "c" and ntype == "identifier":
        txt = _node_text(node, source_bytes).strip()
        if txt in {
            "SSL2_VERSION",
            "SSL3_VERSION",
            "TLS1_VERSION",
            "TLS1_1_VERSION",
            "SSL_VERIFY_NONE",
        }:
            rules.append(
                (
                    "C-TLS-NO-VERIFY" if txt == "SSL_VERIFY_NONE" else "C-TLS-WEAK-VER",
                    "HIGH",
                    "CWE-295" if txt == "SSL_VERIFY_NONE" else "CWE-327",
                    txt,
                    txt,
                    "Insecure TLS configuration constant",
                )
            )

    return [_make_hit(lang, node, lines, rel_path, enclosing_fn, r) for r in rules]


def scan_treesitter_bytes(
    raw: bytes, ext: str, rel_path: str
) -> tuple[list[dict], dict[str, set[str]], set[str], list[str]]:
    """Parse Go/JS/TS/Java/C bytes iteratively via tree-sitter with lexical Go scope tracking."""
    loaded = _load_parser(ext)
    if loaded is None:
        raise ImportError(f"tree-sitter grammar unavailable for {ext}")
    lang_name, parser = loaded
    tree = parser.parse(raw)
    lines = raw.decode("utf-8", errors="replace").splitlines()

    go_scope_stack: list[_GoScope] = []
    go_dot_imports: set[str] = set()
    if lang_name == "go":
        root_scope, go_dot_imports = _collect_go_file_header(tree.root_node, raw)
        go_scope_stack.append(root_scope)

    findings: list[dict] = []
    seen_hits: set[tuple[int, str]] = set()
    call_edges: dict[str, set[str]] = {}
    entrypoints: set[str] = set()
    warnings: list[str] = []
    truncated = False
    fn_stack: list[str] = [""]

    # Iterative DFS prevents RecursionError on deeply nested adversarial inputs.
    stack: list[tuple[int, object, int]] = [(_TS_NODE, tree.root_node, 0)]
    while stack:
        act, payload, depth = stack.pop()
        if act == _TS_POP_FN:
            fn_stack.pop()
            continue
        if act == _TS_POP_GO_SCOPE:
            go_scope_stack.pop()
            continue
        if act == _TS_GO_BIND_SHORT_VAR:
            _bind_go_short_var(payload, raw, go_scope_stack[-1], go_dot_imports)
            continue
        if act == _TS_GO_BIND_VAR_SPEC:
            _bind_go_var_spec(payload, raw, go_scope_stack[-1], go_dot_imports)
            continue
        if act == _TS_GO_BIND_CONST_SPEC:
            cur_s = go_scope_stack[-1]
            for nm in payload.children_by_field_name("name"):
                _bind_go_ident(cur_s, _node_text(nm, raw).strip(), False)
            continue
        if act == _TS_GO_BIND_TYPE_SPEC:
            nm = payload.child_by_field_name("name")
            if nm is not None:
                _bind_go_ident(go_scope_stack[-1], _node_text(nm, raw).strip(), False)
            continue
        if act == _TS_GO_BIND_RANGE:
            cur_s = go_scope_stack[-1]
            left = payload.child_by_field_name("left")
            if left is not None and _go_has_short_decl_token(payload, raw):
                for ln in _go_expr_items(left):
                    if ln.type == "identifier":
                        _bind_go_ident(cur_s, _node_text(ln, raw).strip(), None)
            continue
        if act == _TS_GO_BIND_RECV:
            cur_s = go_scope_stack[-1]
            left = payload.child_by_field_name("left")
            if left is not None and _go_has_short_decl_token(payload, raw):
                for ln in _go_expr_items(left):
                    if ln.type == "identifier":
                        _bind_go_ident(cur_s, _node_text(ln, raw).strip(), None)
            continue
        if act == _TS_GO_BIND_TYPE_SWITCH_ALIAS:
            cur_s = go_scope_stack[-1]
            alias = payload.child_by_field_name("alias")
            if alias is not None:
                for an in _go_expr_items(alias):
                    if an.type == "identifier":
                        _bind_go_ident(cur_s, _node_text(an, raw).strip(), None)
            continue
        if act == _TS_GO_BIND_ASSIGN:
            _bind_go_assign(payload, raw, go_scope_stack[-1], go_dot_imports)
            continue

        node = payload
        if depth > _MAX_AST_DEPTH:
            if not truncated:
                truncated = True
                warnings.append(
                    f"Tree-sitter AST traversal depth exceeded {_MAX_AST_DEPTH} in {rel_path}; "
                    "deeply nested subtree truncated"
                )
            continue
        if node.type in _COMMENT_TYPES:
            continue

        pushed_fn = False
        if node.type in _FUNC_DEF_TYPES:
            name = _extract_func_name(node, raw)
            if name:
                fn_stack.append(name)
                pushed_fn = True
                if name in {
                    "main",
                    "ServeHTTP",
                    "handle",
                    "handler",
                    "run",
                    "start",
                } or name.startswith(("handle", "Handle")):
                    entrypoints.add(f"{lang_name}::{name}")
        fn = fn_stack[-1]
        if pushed_fn:
            stack.append((_TS_POP_FN, None, -1))

        if lang_name == "go" and node.type in _GO_SCOPE_NODE_TYPES:
            go_scope_stack.append(go_scope_stack[-1].clone())
            stack.append((_TS_POP_GO_SCOPE, None, -1))

        cur_go_scope = go_scope_stack[-1] if go_scope_stack else None

        if node.type in _CALL_NODE_TYPES and fn:
            callee, _ = _call_callee_and_first_arg(node, raw)
            tail = callee.rsplit(".", 1)[-1].rsplit("->", 1)[-1].strip()
            if tail and len(tail) <= 64:
                call_edges.setdefault(f"{lang_name}::{fn}", set()).add(f"{lang_name}::{tail}")

        for hit in _check_node(
            lang_name,
            node,
            raw,
            lines,
            rel_path,
            fn,
            go_scope=cur_go_scope,
            go_dot_imports=go_dot_imports,
        ):
            hit_key = (hit["line_number"], hit["rule_id"])
            if hit_key not in seen_hits:
                seen_hits.add(hit_key)
                findings.append(hit)

        if lang_name == "go" and cur_go_scope is not None:
            ntype = node.type
            if ntype == "parameter_declaration":
                t_node = node.child_by_field_name("type")
                is_tls = t_node is not None and _go_type_is_tls_config(
                    t_node, raw, cur_go_scope.aliases, go_dot_imports, cur_go_scope.shadowed
                )
                for nm in node.children_by_field_name("name"):
                    _bind_go_ident(cur_go_scope, _node_text(nm, raw).strip(), bool(is_tls))
                continue
            if ntype == "variadic_parameter_declaration":
                for nm in node.children_by_field_name("name"):
                    _bind_go_ident(cur_go_scope, _node_text(nm, raw).strip(), False)
                continue
            if ntype == "field_declaration":
                t_node = node.child_by_field_name("type")
                if t_node is not None:
                    is_tls = _go_type_is_tls_config(
                        t_node, raw, cur_go_scope.aliases, go_dot_imports, cur_go_scope.shadowed
                    )
                    for nm in node.children_by_field_name("name"):
                        fname = _node_text(nm, raw).strip()
                        if not fname or fname == "_":
                            continue
                        if is_tls:
                            cur_go_scope.tls_fields.add(fname)
                            if len(go_scope_stack) > 1:
                                cur_go_scope.non_tls_fields.discard(fname)
                        else:
                            cur_go_scope.non_tls_fields.add(fname)
                            if len(go_scope_stack) > 1:
                                cur_go_scope.tls_fields.discard(fname)
                continue
            if ntype == "short_var_declaration":
                stack.append((_TS_GO_BIND_SHORT_VAR, node, -1))
                right = node.child_by_field_name("right")
                if right is not None:
                    stack.append((_TS_NODE, right, depth + 1))
                continue
            if ntype == "var_spec":
                stack.append((_TS_GO_BIND_VAR_SPEC, node, -1))
                val_node = node.child_by_field_name("value")
                if val_node is not None:
                    stack.append((_TS_NODE, val_node, depth + 1))
                continue
            if ntype == "const_spec":
                stack.append((_TS_GO_BIND_CONST_SPEC, node, -1))
                val_node = node.child_by_field_name("value")
                if val_node is not None:
                    stack.append((_TS_NODE, val_node, depth + 1))
                continue
            if ntype == "type_spec":
                stack.append((_TS_GO_BIND_TYPE_SPEC, node, -1))
                t_node = node.child_by_field_name("type")
                if t_node is not None:
                    stack.append((_TS_NODE, t_node, depth + 1))
                continue
            if ntype == "range_clause":
                stack.append((_TS_GO_BIND_RANGE, node, -1))
                left = node.child_by_field_name("left")
                if left is not None:
                    stack.append((_TS_NODE, left, depth + 1))
                right = node.child_by_field_name("right")
                if right is not None:
                    stack.append((_TS_NODE, right, depth + 1))
                continue
            if ntype == "receive_statement":
                stack.append((_TS_GO_BIND_RECV, node, -1))
                left = node.child_by_field_name("left")
                if left is not None:
                    stack.append((_TS_NODE, left, depth + 1))
                right = node.child_by_field_name("right")
                if right is not None:
                    stack.append((_TS_NODE, right, depth + 1))
                continue
            if ntype == "type_switch_statement":
                init_n = node.child_by_field_name("initializer")
                val_n = node.child_by_field_name("value")
                alias_n = node.child_by_field_name("alias")
                skip_ids = {
                    n.id for n in (init_n, val_n, alias_n) if n is not None
                }
                rest_children = [c for c in node.children if c.id not in skip_ids]
                for ch in reversed(rest_children):
                    stack.append((_TS_NODE, ch, depth + 1))
                if alias_n is not None:
                    stack.append((_TS_GO_BIND_TYPE_SWITCH_ALIAS, node, -1))
                if val_n is not None:
                    stack.append((_TS_NODE, val_n, depth + 1))
                if init_n is not None:
                    stack.append((_TS_NODE, init_n, depth + 1))
                continue
            if ntype == "assignment_statement":
                stack.append((_TS_GO_BIND_ASSIGN, node, -1))

        children = node.children
        for i in range(len(children) - 1, -1, -1):
            stack.append((_TS_NODE, children[i], depth + 1))

    return findings, call_edges, entrypoints, warnings


def scan_treesitter_file(
    path: Path, rel_path: str
) -> tuple[list[dict], dict[str, set[str]], set[str]]:
    """Parse a Go/JS/TS/Java/C file safely via bounded O_NOFOLLOW read and tree-sitter AST."""
    raw = read_bounded_regular_file(path, MAX_FILE_BYTES, "Tree-sitter AST source")
    findings, call_edges, entrypoints, _warnings = scan_treesitter_bytes(raw, path.suffix, rel_path)
    return findings, call_edges, entrypoints
