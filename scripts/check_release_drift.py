#!/usr/bin/env python3
"""Release, version, workflow YAML-AST, lockfile, org-slug, and anti-relaxation zero-drift gate."""

from __future__ import annotations

import argparse
import ast
import io
import pathlib
import re
import shlex
import sys
import tokenize
import tomllib

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SKIP_DIR_PARTS = {".git", ".venv", "dist", ".ruff_cache", "__pycache__", ".pytest_cache"}
SKIP_REL_PREFIXES = ("lab/.generated/",)
CANONICAL_ORG_REPO = "github.com/NullEgress/PQCMap"
CANONICAL_REPO_URL_PREFIX = f"https://{CANONICAL_ORG_REPO}/"
LEGACY_ORG_SLUG = "github.com/" + "shade/pqcmap"
USES_PIN_RE = re.compile(
    r"^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)@([^\s#]+)$"
)
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
SEMVER_TAG_RE = re.compile(r"^v([0-9]+\.[0-9]+\.[0-9]+)(?:-rc[0-9]+)?$")
LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")
CHANGELOG_REF_LINK_RE = re.compile(r"^\[([^\]]+)\]:\s*(\S+)\s*$", re.MULTILINE)
SUPPRESSION_RE = re.compile(
    r"//\s*nolint|#\s*noqa|type:\s*ignore|t\.Skip(?:f|Now)?"
    r"|pytest\.skip|pytest\.mark\.skip(?:if)?|unittest\.skip(?:If|Unless)?"
    r"|shellcheck\s+disable"
)
COMMENT_SUPPRESSION_RE = re.compile(
    r"//\s*nolint|#\s*noqa|type:\s*ignore|shellcheck\s+disable"
)
LOCKFILE_ENTRY_RE = re.compile(
    r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)((?:\s+--hash=sha256:[0-9a-f]{64})+)$"
)
HASH_TOKEN_RE = re.compile(r"--hash=sha256:([0-9a-f]{64})")
PEP508_NAME_RE = re.compile(r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)")
PY_LAUNCHER_VER_RE = re.compile(r"^-[23](?:\.[0-9]+)?(?:-[A-Za-z0-9_]+)?$")
HEREDOC_OP_RE = re.compile(
    r"<<(-?)\s*(?:(['\"])([A-Za-z_][A-Za-z0-9_]*)\2|([A-Za-z_][A-Za-z0-9_]*))"
)
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
SHELL_LEADING_KEYWORDS = frozenset(
    {"if", "then", "elif", "else", "fi", "while", "until", "do", "done", "{", "}", "!", "time"}
)
SHELL_WRAPPERS = frozenset({"env", "exec", "nohup", "nice", "sudo"})
REQUIRED_LOCKFILES = (
    "requirements-ast.txt",
    "requirements-build.txt",
    "requirements-ci.txt",
    "requirements-runtime.txt",
)


def _is_skipped_path(rel: str, path: pathlib.Path) -> bool:
    if any(part in SKIP_DIR_PARTS for part in path.parts):
        return True
    return rel == "lab/.generated" or rel.startswith(SKIP_REL_PREFIXES)


def _canonical_yaml_mapping_key(key: object) -> tuple[object, object]:
    """Normalize YAML 1.1 boolean-coerced trigger keys ('on'/True, 'off'/False)."""
    if isinstance(key, bool):
        return ("yaml11_bool_on_off", key)
    if isinstance(key, str) and key.lower() in ("on", "off"):
        return ("yaml11_bool_on_off", key.lower() == "on")
    return (type(key), key)


class _NoAliasSafeLoader(yaml.SafeLoader):
    """Strict YAML SafeLoader rejecting anchors, aliases, merge tags, and duplicate keys."""

    def compose_node(
        self,
        parent: yaml.Node | None,
        index: object,
    ) -> yaml.Node | None:
        if self.check_event(yaml.AliasEvent):
            alias_event = self.peek_event()
            raise yaml.composer.ComposerError(
                None,
                None,
                "YAML aliases are prohibited in workflow files",
                alias_event.start_mark,
            )
        event = self.peek_event()
        anchor = getattr(event, "anchor", None)
        if anchor is not None:
            raise yaml.composer.ComposerError(
                None,
                None,
                f"YAML anchor {anchor!r} is prohibited in workflow files",
                event.start_mark,
            )
        return super().compose_node(parent, index)

    def construct_mapping(
        self,
        node: yaml.MappingNode,
        deep: bool = False,
    ) -> dict[object, object]:
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    "YAML merge keys ('<<') are prohibited in workflow files",
                    key_node.start_mark,
                )
        mapping: dict[object, object] = {}
        seen_keys: set[tuple[object, object]] = set()
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                canonical_key = _canonical_yaml_mapping_key(key)
                is_duplicate = canonical_key in seen_keys
            except TypeError as exc:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"unhashable mapping key {key!r}",
                    key_node.start_mark,
                ) from exc
            if is_duplicate:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"duplicate YAML mapping key {key!r}",
                    key_node.start_mark,
                )
            seen_keys.add(canonical_key)
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def load_strict_yaml(text: str) -> object:
    """Parse a single YAML document using _NoAliasSafeLoader without unsafe yaml.load."""
    loader = _NoAliasSafeLoader(text)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


def _extract_single(path: pathlib.Path, pattern: str, label: str, repo_root: pathlib.Path) -> str:
    if not path.is_file():
        raise ValueError(f"missing required file {path.relative_to(repo_root).as_posix()}")
    text = path.read_text(encoding="utf-8")
    match = re.search(pattern, text, re.MULTILINE)
    if not match:
        raise ValueError(
            f"could not locate {label} in {path.relative_to(repo_root).as_posix()}"
        )
    return match.group(1).strip()


def check_version_parity(
    expected_tag: str | None,
    repo_root: pathlib.Path = REPO_ROOT,
) -> tuple[list[str], str | None]:
    errors: list[str] = []
    sources = (
        (
            "Makefile",
            repo_root / "Makefile",
            r"^VERSION\s*\?=\s*([0-9]+\.[0-9]+\.[0-9]+)$",
            "VERSION",
        ),
        (
            "cmd/pqcmap/main.go",
            repo_root / "cmd/pqcmap/main.go",
            r'^var\s+version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"$',
            "var version",
        ),
        (
            "analyzer/pyproject.toml",
            repo_root / "analyzer/pyproject.toml",
            r'^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"$',
            "project.version",
        ),
        (
            "analyzer/src/pqcmap_cbom/__init__.py",
            repo_root / "analyzer/src/pqcmap_cbom/__init__.py",
            r'^__version__\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"$',
            "__version__",
        ),
    )
    versions: dict[str, str] = {}
    for key, path, pattern, label in sources:
        try:
            versions[key] = _extract_single(path, pattern, label, repo_root)
        except ValueError as exc:
            errors.append(str(exc))
    if not versions:
        return errors, None

    unique = set(versions.values())
    if len(unique) != 1:
        errors.append(f"version mismatch across sources: {versions}")
    canonical = min(unique)

    changelog_path = repo_root / "CHANGELOG.md"
    if not changelog_path.is_file():
        errors.append("missing CHANGELOG.md")
    else:
        cl = changelog_path.read_text(encoding="utf-8")
        unrel_idx = cl.find("## [Unreleased]")
        ver_idx = cl.find(f"## [{canonical}]")
        if unrel_idx < 0:
            errors.append("CHANGELOG.md missing '## [Unreleased]' section")
        if ver_idx < 0:
            errors.append(f"CHANGELOG.md missing '## [{canonical}]' section")
        elif unrel_idx >= 0 and unrel_idx > ver_idx:
            errors.append(
                f"CHANGELOG.md '## [Unreleased]' must appear above '## [{canonical}]'"
            )

        ref_links = dict(CHANGELOG_REF_LINK_RE.findall(cl))
        if canonical not in ref_links or "Unreleased" not in ref_links:
            errors.append("CHANGELOG.md missing bottom compare/release links")
        else:
            expected_unrel = f"{CANONICAL_REPO_URL_PREFIX}compare/v{canonical}...HEAD"
            if ref_links["Unreleased"] != expected_unrel:
                errors.append(
                    f"CHANGELOG.md [Unreleased] link {ref_links['Unreleased']!r} "
                    f"!= {expected_unrel!r}"
                )
            for label, url in ref_links.items():
                if not url.startswith(CANONICAL_REPO_URL_PREFIX):
                    errors.append(
                        f"CHANGELOG.md [{label}] link {url!r} "
                        f"must use {CANONICAL_REPO_URL_PREFIX!r}"
                    )

    if expected_tag is not None:
        match = SEMVER_TAG_RE.match(expected_tag)
        if not match:
            errors.append(
                f"invalid release tag {expected_tag!r} (expected vX.Y.Z or vX.Y.Z-rcN)"
            )
        elif match.group(1) != canonical:
            errors.append(
                f"release tag {expected_tag!r} base version {match.group(1)!r} "
                f"!= canonical {canonical!r}"
            )
    return errors, canonical


def _contains_write_all(node: object) -> bool:
    if isinstance(node, str):
        return node.strip() == "write-all"
    if isinstance(node, dict):
        return any(_contains_write_all(k) or _contains_write_all(v) for k, v in node.items())
    if isinstance(node, list):
        return any(_contains_write_all(item) for item in node)
    return False


def _strip_heredocs_and_comments(script: str) -> tuple[str, list[str]]:
    """Strip heredoc bodies and shell '#' comments while preserving active shell syntax."""
    errors: list[str] = []
    out_lines: list[str] = []
    active_heredocs: list[tuple[bool, str]] = []
    queued_heredocs: list[tuple[bool, str]] = []
    quote: str | None = None
    prev_unquoted_char = ""

    for raw_line_cr in script.split("\n"):
        raw_line = raw_line_cr.removesuffix("\r")
        if active_heredocs:
            strip_tabs, delim = active_heredocs[0]
            candidate = raw_line.lstrip("\t") if strip_tabs else raw_line
            if candidate == delim:
                active_heredocs.pop(0)
            continue

        cleaned_active: list[str] = []
        line_continued = False
        i = 0
        n = len(raw_line)
        while i < n:
            ch = raw_line[i]
            if quote == "'":
                cleaned_active.append(ch)
                if ch == "'":
                    quote = None
                    prev_unquoted_char = "'"
                i += 1
            elif quote == '"':
                if ch == "\\" and i + 1 < n:
                    cleaned_active.append(ch)
                    cleaned_active.append(raw_line[i + 1])
                    i += 2
                else:
                    cleaned_active.append(ch)
                    if ch == '"':
                        quote = None
                        prev_unquoted_char = '"'
                    i += 1
            else:
                if ch == "\\":
                    if i + 1 < n:
                        cleaned_active.append(ch)
                        cleaned_active.append(raw_line[i + 1])
                        prev_unquoted_char = raw_line[i + 1]
                        i += 2
                    else:
                        cleaned_active.append(ch)
                        line_continued = True
                        i += 1
                elif ch in ("'", '"'):
                    quote = ch
                    cleaned_active.append(ch)
                    prev_unquoted_char = ch
                    i += 1
                elif ch == "#":
                    if not prev_unquoted_char or prev_unquoted_char in (
                        " ",
                        "\t",
                        ";",
                        "&",
                        "|",
                        "(",
                        ")",
                    ):
                        break
                    cleaned_active.append(ch)
                    prev_unquoted_char = ch
                    i += 1
                elif raw_line.startswith("<<<", i):
                    cleaned_active.append("<<<")
                    prev_unquoted_char = "<"
                    i += 3
                elif raw_line.startswith("<<", i):
                    hm = HEREDOC_OP_RE.match(raw_line, i)
                    if hm:
                        strip_tabs = hm.group(1) == "-"
                        delim = hm.group(3) or hm.group(4) or ""
                        queued_heredocs.append((strip_tabs, delim))
                        cleaned_active.append(" ")
                        prev_unquoted_char = " "
                        i = hm.end()
                    else:
                        cleaned_active.append(ch)
                        prev_unquoted_char = ch
                        i += 1
                else:
                    cleaned_active.append(ch)
                    prev_unquoted_char = ch
                    i += 1

        out_lines.append("".join(cleaned_active))
        if quote is None and not line_continued:
            prev_unquoted_char = ""
            if queued_heredocs:
                active_heredocs.extend(queued_heredocs)
                queued_heredocs.clear()

    if quote is not None:
        errors.append(f"unterminated multi-line or unclosed quote {quote!r} in shell script")
    unclosed_heredocs = active_heredocs or queued_heredocs
    if unclosed_heredocs:
        errors.append(f"unterminated heredoc waiting for {unclosed_heredocs[0][1]!r}")
    return "\n".join(out_lines), errors


def _find_matching_paren(text: str, start: int) -> int:
    depth = 1
    quote: str | None = None
    idx = start
    length = len(text)
    while idx < length:
        ch = text[idx]
        if quote == "'":
            if ch == "'":
                quote = None
            idx += 1
        elif quote == '"':
            if ch == "\\" and idx + 1 < length:
                idx += 2
            else:
                if ch == '"':
                    quote = None
                idx += 1
        else:
            if ch == "\\" and idx + 1 < length:
                idx += 2
            elif ch in ("'", '"'):
                quote = ch
                idx += 1
            elif ch == "(":
                depth += 1
                idx += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return idx
                idx += 1
            else:
                idx += 1
    return -1


def _extract_shell_commands(
    clean_script: str,
) -> tuple[list[tuple[list[str], str | None]], list[str]]:
    """
    Parse comment/heredoc-stripped shell script into (tokens, prev_control_op) tuples,
    recursively auditing subshells, command substitutions, and process substitutions.
    Fails closed on any quote/subshell/shlex parse error.
    """
    errors: list[str] = []
    results: list[tuple[list[str], str | None]] = []

    def _collect_substs_in_expr(expr: str, out_nested: list[str]) -> bool:
        q: str | None = None
        k = 0
        limit = len(expr)
        while k < limit:
            c = expr[k]
            if q == "'":
                if c == "'":
                    q = None
                k += 1
            else:
                if c == "\\" and k + 1 < limit:
                    k += 2
                    continue
                if q is None and c == "'":
                    q = "'"
                    k += 1
                    continue
                if c == '"':
                    q = None if q == '"' else '"'
                    k += 1
                    continue
                if expr.startswith("$(", k) and not expr.startswith("$((", k):
                    ep = _find_matching_paren(expr, k + 2)
                    if ep < 0:
                        errors.append("unclosed $(...) command substitution")
                        return False
                    out_nested.append(expr[k + 2 : ep])
                    k = ep + 1
                    continue
                if c == "`":
                    eb = expr.find("`", k + 1)
                    if eb < 0:
                        errors.append("unclosed backtick command substitution")
                        return False
                    out_nested.append(expr[k + 1 : eb])
                    k = eb + 1
                    continue
                k += 1
        return True

    def _parse_segment(seg_text: str, initial_prev_op: str | None = None) -> None:
        joined_chars: list[str] = []
        q: str | None = None
        i = 0
        n = len(seg_text)
        while i < n:
            ch = seg_text[i]
            if q == "'":
                joined_chars.append(ch)
                if ch == "'":
                    q = None
                i += 1
            else:
                if ch == "\\" and i + 1 < n and seg_text[i + 1] == "\n":
                    i += 2
                    continue
                if (
                    ch == "\\"
                    and i + 2 < n
                    and seg_text[i + 1] == "\r"
                    and seg_text[i + 2] == "\n"
                ):
                    i += 3
                    continue
                if q == '"':
                    if ch == "\\" and i + 1 < n:
                        joined_chars.append(ch)
                        joined_chars.append(seg_text[i + 1])
                        i += 2
                    else:
                        joined_chars.append(ch)
                        if ch == '"':
                            q = None
                        i += 1
                else:
                    if ch == "\\" and i + 1 < n:
                        joined_chars.append(ch)
                        joined_chars.append(seg_text[i + 1])
                        i += 2
                    elif ch in ("'", '"'):
                        q = ch
                        joined_chars.append(ch)
                        i += 1
                    else:
                        joined_chars.append(ch)
                        i += 1
        if q is not None:
            errors.append(f"unclosed quote {q!r} in shell script")
            return

        s = "".join(joined_chars)
        nested_scripts: list[str] = []
        nested_subshells: list[tuple[str, str | None]] = []
        cur: list[str] = []
        prev_op: str | None = initial_prev_op

        def _flush(next_op: str | None) -> None:
            nonlocal prev_op
            raw_cmd = "".join(cur).strip()
            cur.clear()
            op_for_this = prev_op
            prev_op = next_op
            if not raw_cmd:
                return
            try:
                toks = shlex.split(raw_cmd, posix=True)
            except ValueError as exc:
                errors.append(f"shell parse error in {raw_cmd!r}: {exc}")
                return
            if toks:
                results.append((toks, op_for_this))

        i = 0
        n = len(s)
        q = None
        while i < n:
            ch = s[i]
            if q == "'":
                cur.append(ch)
                if ch == "'":
                    q = None
                i += 1
                continue
            if q == '"':
                if ch == "\\" and i + 1 < n:
                    cur.append(ch)
                    cur.append(s[i + 1])
                    i += 2
                    continue
                if s.startswith("$(", i) and not s.startswith("$((", i):
                    end_p = _find_matching_paren(s, i + 2)
                    if end_p < 0:
                        errors.append("unclosed $(...) command substitution")
                        return
                    nested_scripts.append(s[i + 2 : end_p])
                    cur.append("__CMD_SUBST__")
                    i = end_p + 1
                    continue
                if ch == "`":
                    end_bt = s.find("`", i + 1)
                    if end_bt < 0:
                        errors.append("unclosed backtick command substitution")
                        return
                    nested_scripts.append(s[i + 1 : end_bt])
                    cur.append("__CMD_SUBST__")
                    i = end_bt + 1
                    continue
                cur.append(ch)
                if ch == '"':
                    q = None
                i += 1
                continue

            if ch == "\\" and i + 1 < n:
                cur.append(ch)
                cur.append(s[i + 1])
                i += 2
                continue
            if ch in ("'", '"'):
                q = ch
                cur.append(ch)
                i += 1
                continue

            if s.startswith("[[", i) and (i == 0 or s[i - 1] in " \t\n;(|&"):
                k = i + 2
                qq: str | None = None
                found_close = False
                while k < n:
                    cc = s[k]
                    if qq == "'":
                        if cc == "'":
                            qq = None
                        k += 1
                    elif qq == '"':
                        if cc == "\\" and k + 1 < n:
                            k += 2
                        else:
                            if cc == '"':
                                qq = None
                            k += 1
                    else:
                        if cc == "\\" and k + 1 < n:
                            k += 2
                        elif cc in ("'", '"'):
                            qq = cc
                            k += 1
                        elif s.startswith("]]", k):
                            found_close = True
                            break
                        else:
                            k += 1
                if not found_close:
                    errors.append("unclosed [[ conditional expression")
                    return
                if not _collect_substs_in_expr(s[i + 2 : k], nested_scripts):
                    return
                cur.append("__DOUBLE_BRACKET__ ")
                i = k + 2
                continue

            if s.startswith("$(", i) and not s.startswith("$((", i):
                end_p = _find_matching_paren(s, i + 2)
                if end_p < 0:
                    errors.append("unclosed $(...) command substitution")
                    return
                nested_scripts.append(s[i + 2 : end_p])
                cur.append("__CMD_SUBST__")
                i = end_p + 1
                continue

            if s.startswith("<(", i) or s.startswith(">(", i):
                end_p = _find_matching_paren(s, i + 2)
                if end_p < 0:
                    errors.append("unclosed process substitution")
                    return
                nested_scripts.append(s[i + 2 : end_p])
                cur.append("__PROC_SUBST__")
                i = end_p + 1
                continue

            if ch == "`":
                end_bt = s.find("`", i + 1)
                if end_bt < 0:
                    errors.append("unclosed backtick command substitution")
                    return
                nested_scripts.append(s[i + 1 : end_bt])
                cur.append("__CMD_SUBST__")
                i = end_bt + 1
                continue

            if ch == "(":
                prev_ch = cur[-1] if cur else ""
                if prev_ch == "=":
                    end_p = _find_matching_paren(s, i + 1)
                    if end_p < 0:
                        errors.append("unclosed '(' in array assignment")
                        return
                    if not _collect_substs_in_expr(s[i + 1 : end_p], nested_scripts):
                        return
                    cur.append("__ARRAY_INIT__")
                    i = end_p + 1
                    continue
                end_p = _find_matching_paren(s, i + 1)
                if end_p < 0:
                    errors.append("unclosed '(' subshell")
                    return
                sub_op = prev_op if not "".join(cur).strip() else None
                _flush("(")
                nested_subshells.append((s[i + 1 : end_p], sub_op))
                i = end_p + 1
                continue

            if ch == ")":
                errors.append("unmatched ')' in shell script")
                return

            if ch == "\n":
                _flush("\n")
                i += 1
                continue
            if ch == ";":
                if s.startswith(";;", i):
                    _flush(";;")
                    i += 2
                else:
                    _flush(";")
                    i += 1
                continue
            if s.startswith("&&", i):
                _flush("&&")
                i += 2
                continue
            if s.startswith("||", i):
                _flush("||")
                i += 2
                continue
            if ch == "|":
                if s.startswith("|&", i):
                    _flush("|&")
                    i += 2
                else:
                    _flush("|")
                    i += 1
                continue
            if ch == "&":
                prev_ch = s[i - 1] if i > 0 else ""
                next_ch = s[i + 1] if i + 1 < n else ""
                if prev_ch in (">", "<") or next_ch == ">":
                    cur.append(ch)
                    i += 1
                else:
                    _flush("&")
                    i += 1
                continue

            cur.append(ch)
            i += 1

        _flush(None)
        for sub in nested_scripts:
            _parse_segment(sub)
        for sub_text, sub_op in nested_subshells:
            _parse_segment(sub_text, sub_op)

    _parse_segment(clean_script)
    return results, errors


def _unwrap_command_tokens(tokens: list[str]) -> list[str]:
    """Strip leading shell keywords, VAR=VALUE assignments, and command wrappers."""
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if tok in SHELL_LEADING_KEYWORDS or ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue
        base = tok.rsplit("/", 1)[-1].lower()
        if base in SHELL_WRAPPERS:
            idx += 1
            while idx < n and (tokens[idx].startswith("-") or ENV_ASSIGN_RE.match(tokens[idx])):
                idx += 1
            continue
        if base == "command":
            if idx + 1 < n and tokens[idx + 1] in ("-v", "-V"):
                break
            idx += 1
            while idx < n and tokens[idx].startswith("-"):
                idx += 1
            continue
        break
    return tokens[idx:]


def _normalize_exe_name(exe: str) -> tuple[str, bool]:
    base = exe.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    is_var = "$" in base
    norm = base.lower().strip("${}").removesuffix(".exe")
    return norm, is_var


def _is_python_exe(exe: str) -> bool:
    norm, is_var = _normalize_exe_name(exe)
    if norm == "py" or norm.startswith("python"):
        return True
    return is_var and "py" in norm and "pip" not in norm


def _is_pip_exe(exe: str) -> bool:
    norm, _ = _normalize_exe_name(exe)
    return "pip" in norm


def _is_gpg_exe(exe: str) -> bool:
    norm, _ = _normalize_exe_name(exe)
    return "gpg" in norm


def _extract_python_module_invocation(cmd: list[str]) -> tuple[str, list[str]] | None:
    """
    Scan interpreter/launcher flags in cmd[1:] and return (root_module_lower, module_args)
    when cmd invokes a Python module via '-m <mod>' or attached '-m<mod>' (or clustered '-Bm...').
    """
    if not cmd or not _is_python_exe(cmd[0]):
        return None

    idx = 1
    n = len(cmd)
    while idx < n:
        tok = cmd[idx]
        if tok in ("--", "-") or not tok.startswith("-"):
            return None
        if tok.startswith("-V:") or PY_LAUNCHER_VER_RE.match(tok):
            idx += 1
            continue
        if tok == "--check-hash-based-pycs":
            idx += 2
            continue
        if tok.startswith("--"):
            idx += 1
            continue

        pos = 1
        tlen = len(tok)
        advance_idx = 1
        while pos < tlen:
            ch = tok[pos]
            if ch == "c":
                return None
            if ch in ("W", "X"):
                if pos + 1 == tlen:
                    advance_idx = 2
                break
            if ch == "m":
                if pos + 1 < tlen:
                    raw_mod = tok[pos + 1 :]
                    mod_args = cmd[idx + 1 :]
                elif idx + 1 < n:
                    raw_mod = cmd[idx + 1]
                    mod_args = cmd[idx + 2 :]
                else:
                    return None
                root_mod = raw_mod.strip().lower().split(".", 1)[0]
                return (root_mod, mod_args) if root_mod else None
            pos += 1
        idx += advance_idx

    return None


def _extract_pip_install_args(cmd: list[str]) -> list[str] | None:
    if not cmd:
        return None
    exe = cmd[0]
    rest: list[str] | None = None
    if _is_pip_exe(exe):
        rest = cmd[1:]
    else:
        mod_inv = _extract_python_module_invocation(cmd)
        if mod_inv is not None and mod_inv[0] == "pip":
            rest = mod_inv[1]
    if rest is None or "install" not in rest:
        return None
    inst_idx = rest.index("install")
    return rest[:inst_idx] + rest[inst_idx + 1 :]


def _extract_build_args(cmd: list[str]) -> list[str] | None:
    if not cmd:
        return None
    exe = cmd[0]
    norm, _ = _normalize_exe_name(exe)
    if norm == "pyproject-build":
        return cmd[1:]
    mod_inv = _extract_python_module_invocation(cmd)
    if mod_inv is not None and mod_inv[0] == "build":
        return mod_inv[1]
    return None


def _has_flag_pair(args: list[str], flag: str, value: str) -> bool:
    eq_form = f"{flag}={value}"
    for idx, tok in enumerate(args):
        if tok == eq_form:
            return True
        if tok == flag and idx + 1 < len(args) and args[idx + 1] == value:
            return True
    return False


def _audit_editable_pip_install(prefix: str, args: list[str]) -> list[str]:
    """Enforce a strict closed token allowlist on editable pip installs."""
    errors: list[str] = []
    allowed_flags = {"--no-cache-dir", "--no-deps", "--no-build-isolation"}
    seen_flags: set[str] = set()
    editable_targets: list[str] = []

    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok in allowed_flags:
            seen_flags.add(tok)
            idx += 1
        elif tok in ("-e", "--editable"):
            if idx + 1 >= len(args):
                errors.append(f"{prefix}: editable pip install missing target after {tok!r}")
                idx += 1
            else:
                editable_targets.append(args[idx + 1])
                idx += 2
        elif tok.startswith("--editable="):
            editable_targets.append(tok.split("=", 1)[1])
            idx += 1
        elif tok.startswith("-e") and len(tok) > 2:
            editable_targets.append(tok[2:])
            idx += 1
        else:
            errors.append(
                f"{prefix}: editable pip install prohibits extra token {tok!r} "
                f"(closed allowlist)"
            )
            idx += 1

    if "--no-deps" not in seen_flags or "--no-build-isolation" not in seen_flags:
        errors.append(
            f"{prefix}: editable pip install must pass --no-deps and --no-build-isolation"
        )
    if len(editable_targets) != 1:
        errors.append(
            f"{prefix}: editable pip install must specify exactly one target "
            f"(got {editable_targets!r})"
        )
    elif editable_targets[0] not in ("./analyzer", "analyzer"):
        errors.append(
            f"{prefix}: editable pip install target {editable_targets[0]!r} "
            f"must be './analyzer' without extras"
        )
    return errors


def _audit_run_script(rel: str, job_id: str, step_label: str, script: str) -> list[str]:
    errors: list[str] = []
    prefix = f"{rel} ({job_id} -> {step_label})"
    clean_script, heredoc_errors = _strip_heredocs_and_comments(script)
    for herr in heredoc_errors:
        errors.append(f"{prefix}: {herr}")
    parsed_cmds, parse_errors = _extract_shell_commands(clean_script)
    for perr in parse_errors:
        errors.append(f"{prefix}: {perr}")

    for raw_tokens, prev_op in parsed_cmds:
        cmd = _unwrap_command_tokens(raw_tokens)
        if not cmd:
            continue

        exe_norm, _ = _normalize_exe_name(cmd[0])
        if exe_norm in ("command", "which"):
            for arg in cmd[1:]:
                arg_norm, _ = _normalize_exe_name(arg)
                if arg_norm == "py" or arg_norm.startswith("python"):
                    errors.append(
                        f"{prefix}: prohibited dynamic python lookup {' '.join(cmd)!r} "
                        f"(bind steps.<id>.outputs.python-path via env)"
                    )

        if prev_op == "||" and exe_norm in ("true", ":"):
            errors.append(f"{prefix}: prohibited '|| {exe_norm}' error suppression")

        pip_args = _extract_pip_install_args(cmd)
        if pip_args is not None:
            is_editable = any(
                tok in ("-e", "--editable")
                or tok.startswith("--editable=")
                or (tok.startswith("-e") and not tok.startswith("--"))
                for tok in pip_args
            )
            if is_editable:
                errors.extend(_audit_editable_pip_install(prefix, pip_args))
            else:
                has_hashes = "--require-hashes" in pip_args
                has_binary = _has_flag_pair(pip_args, "--only-binary", ":all:")
                has_offline_wheel = "--no-index" in pip_args and "--no-deps" in pip_args
                if not has_hashes or not (has_binary or has_offline_wheel):
                    errors.append(
                        f"{prefix}: pip install must enforce --require-hashes with "
                        f"--only-binary=:all: (or --no-index --no-deps): {' '.join(cmd)!r}"
                    )

        build_args = _extract_build_args(cmd)
        if build_args is not None and "--no-isolation" not in build_args:
            errors.append(f"{prefix}: python -m build must pass --no-isolation: {' '.join(cmd)!r}")

        if _is_gpg_exe(cmd[0]):
            gpg_args = cmd[1:]
            for idx, tok in enumerate(gpg_args):
                if tok == "--passphrase-file" or tok.startswith("--passphrase-file="):
                    errors.append(f"{prefix}: prohibited gpg --passphrase-file usage")
                elif tok == "--passphrase" or tok.startswith("--passphrase="):
                    errors.append(
                        f"{prefix}: prohibited gpg --passphrase in argv (use --passphrase-fd 0)"
                    )
                elif tok == "--passphrase-fd":
                    if idx + 1 >= len(gpg_args) or gpg_args[idx + 1] != "0":
                        errors.append(f"{prefix}: gpg --passphrase-fd must read fd 0")
                elif tok.startswith("--passphrase-fd=") and tok != "--passphrase-fd=0":
                    errors.append(f"{prefix}: gpg --passphrase-fd must read fd 0")

    return errors


def _audit_smoke_test_artifacts_job(rel: str, jobs: dict[object, object]) -> list[str]:
    errors: list[str] = []
    smoke_job = jobs.get("smoke-test-artifacts")
    smoke_steps = smoke_job.get("steps") if isinstance(smoke_job, dict) else None
    if not isinstance(smoke_steps, list):
        return [f"{rel}: missing 'smoke-test-artifacts' steps"]

    setup_python_ids: set[str] = set()
    has_bound_py_bin_step = False
    for step in smoke_steps:
        if not isinstance(step, dict):
            continue
        uses_val = step.get("uses")
        if (
            isinstance(uses_val, str)
            and uses_val.strip().lower().startswith("actions/setup-python@")
        ):
            step_id = step.get("id")
            if isinstance(step_id, str) and step_id.strip():
                setup_python_ids.add(step_id.strip())
            else:
                errors.append(
                    f"{rel} (smoke-test-artifacts): actions/setup-python step must declare 'id'"
                )
        run_val = step.get("run")
        if not isinstance(run_val, str):
            continue
        clean_run, _ = _strip_heredocs_and_comments(run_val)
        if "PY_BIN" not in clean_run:
            continue
        if re.search(r"(?:^|[;\s])PY_BIN=", clean_run):
            errors.append(
                f"{rel} (smoke-test-artifacts): prohibited shell assignment to PY_BIN "
                f"(bind steps.<id>.outputs.python-path via env)"
            )
        env_val = step.get("env")
        py_bin_env = str(env_val.get("PY_BIN", "")).strip() if isinstance(env_val, dict) else ""
        matched_id = False
        for sid in setup_python_ids:
            expected_expr = f"${{{{ steps.{sid}.outputs.python-path }}}}"
            norm_actual = re.sub(r"\s+", " ", py_bin_env)
            if norm_actual == expected_expr:
                matched_id = True
                has_bound_py_bin_step = True
                break
        if not matched_id:
            errors.append(
                f"{rel} (smoke-test-artifacts): step using PY_BIN must set "
                f"env.PY_BIN to '${{{{ steps.<setup-python-id>.outputs.python-path }}}}'"
            )

    if not setup_python_ids:
        errors.append(f"{rel} (smoke-test-artifacts): missing actions/setup-python step")
    elif not has_bound_py_bin_step:
        errors.append(
            f"{rel} (smoke-test-artifacts): missing verification step using "
            f"env.PY_BIN from setup-python outputs.python-path"
        )
    return errors


def _audit_gpg_loopback_commands(
    parsed_cmds: list[tuple[list[str], str | None]],
) -> tuple[int, int, int, bool]:
    """
    Count gpg --import, --detach-sign, and --verify invocations in a step and verify
    that every gpg --import, --detach-sign, --export-secret-keys, and --quick-generate-key
    uses --batch, --pinentry-mode loopback, and --passphrase-fd 0.
    """
    import_count = 0
    sign_count = 0
    verify_count = 0
    all_loopback_ok = True

    for raw_tokens, _ in parsed_cmds:
        cmd = _unwrap_command_tokens(raw_tokens)
        if not cmd or not _is_gpg_exe(cmd[0]):
            continue
        args = cmd[1:]
        is_import = "--import" in args
        is_sign = "--detach-sign" in args or "-b" in args
        is_verify = "--verify" in args
        is_keygen = "--quick-generate-key" in args or "--quick-gen-key" in args
        is_export = "--export-secret-keys" in args

        if is_import:
            import_count += 1
        if is_sign:
            sign_count += 1
        if is_verify:
            verify_count += 1

        if is_import or is_sign or is_keygen or is_export:
            has_batch = "--batch" in args
            has_loopback = _has_flag_pair(args, "--pinentry-mode", "loopback")
            has_fd0 = _has_flag_pair(args, "--passphrase-fd", "0")
            if not (has_batch and has_loopback and has_fd0):
                all_loopback_ok = False

    return import_count, sign_count, verify_count, all_loopback_ok


def _audit_release_workflow(
    rel: str,
    doc: dict[object, object],
    jobs: dict[object, object],
) -> list[str]:
    errors: list[str] = []
    if "on" in doc and True in doc:
        errors.append(f"{rel}: duplicate 'on' trigger keys")
    on_block = doc.get("on") if "on" in doc else doc.get(True)
    if not isinstance(on_block, dict) or on_block.get("workflow_dispatch") != {}:
        errors.append(
            f"{rel}: must declare 'on.workflow_dispatch: {{}}' (empty dict, no inputs)"
        )

    val_job = jobs.get("validation-gate")
    val_steps = val_job.get("steps") if isinstance(val_job, dict) else None
    if not isinstance(val_steps, list):
        errors.append(f"{rel}: missing 'validation-gate' steps")
    else:
        first_checkout: int | None = None
        ref_validated_before_checkout = False
        for idx, step in enumerate(val_steps):
            if not isinstance(step, dict):
                continue
            uses_val = step.get("uses")
            if (
                first_checkout is None
                and isinstance(uses_val, str)
                and uses_val.strip().lower().startswith("actions/checkout@")
            ):
                first_checkout = idx
            if first_checkout is None:
                run_val = step.get("run")
                env_val = step.get("env")
                env_str = str(env_val) if isinstance(env_val, dict) else ""
                if isinstance(run_val, str):
                    clean_run, ref_herrs = _strip_heredocs_and_comments(run_val)
                    if not ref_herrs and (
                        "github.ref_type" in clean_run
                        or ("REF_TYPE" in clean_run and "github.ref_type" in env_str)
                    ):
                        ref_validated_before_checkout = True
        if first_checkout is None or not ref_validated_before_checkout:
            errors.append(
                f"{rel}: validation-gate must validate github.ref_type "
                f"in a step prior to actions/checkout"
            )

    build_job = jobs.get("build-and-sbom")
    build_steps = build_job.get("steps") if isinstance(build_job, dict) else None
    if not isinstance(build_steps, list):
        errors.append(f"{rel}: missing 'build-and-sbom' steps")
    else:
        has_fail_closed_gpg = False
        for step in build_steps:
            if not isinstance(step, dict):
                continue
            run_val = step.get("run")
            env_val = step.get("env")
            if not isinstance(run_val, str):
                continue
            clean_run, herrs = _strip_heredocs_and_comments(run_val)
            if herrs or "SHA256SUMS" not in clean_run:
                continue
            parsed_cmds, perrs = _extract_shell_commands(clean_run)
            if perrs:
                continue
            env_map = env_val if isinstance(env_val, dict) else {}
            key_bound = "secrets.RELEASE_GPG_PRIVATE_KEY" in str(env_map.get("GPG_KEY", ""))
            has_empty_key_fail = bool(
                re.search(r'\[\s+-z\s+"\$GPG_KEY"\s*\]', clean_run)
                and "exit 1" in clean_run
            )
            has_fallthrough_bug = bool(
                re.search(
                    r'\[\s+"\$IS_PRERELEASE"\s*!=\s*"true"\s*\]\s*&&\s*\[\s+-n\s+"\$GPG_KEY"\s*\]',
                    clean_run,
                )
            )
            imp_cnt, sign_cnt, ver_cnt, loopback_ok = _audit_gpg_loopback_commands(parsed_cmds)
            has_asc_output = "release-assets/SHA256SUMS.asc" in clean_run
            if (
                key_bound
                and has_empty_key_fail
                and not has_fallthrough_bug
                and imp_cnt >= 1
                and sign_cnt >= 1
                and ver_cnt >= 1
                and loopback_ok
                and has_asc_output
            ):
                has_fail_closed_gpg = True
        if not has_fail_closed_gpg:
            errors.append(
                f"{rel}: build-and-sbom must fail closed when RELEASE_GPG_PRIVATE_KEY is missing "
                f"on stable tags, import & sign via --pinentry-mode loopback --passphrase-fd 0, "
                f"and verify SHA256SUMS.asc"
            )

    errors.extend(_audit_smoke_test_artifacts_job(rel, jobs))

    pub_job = jobs.get("attest-and-publish")
    pub_steps = pub_job.get("steps") if isinstance(pub_job, dict) else None
    if not isinstance(pub_steps, list):
        errors.append(f"{rel}: missing 'attest-and-publish' steps")
    else:
        has_asc_guard = False
        has_sha256sums_provenance = False
        for step in pub_steps:
            if not isinstance(step, dict):
                continue
            run_val = step.get("run")
            if isinstance(run_val, str):
                clean_run, asc_herrs = _strip_heredocs_and_comments(run_val)
                if (
                    not asc_herrs
                    and "SHA256SUMS.asc" in clean_run
                    and "! -s release-assets/SHA256SUMS.asc" in clean_run
                    and "exit 1" in clean_run
                ):
                    has_asc_guard = True
            uses_val = step.get("uses")
            with_val = step.get("with")
            if (
                isinstance(uses_val, str)
                and uses_val.strip().lower().startswith("actions/attest-build-provenance@")
                and isinstance(with_val, dict)
            ):
                subjects = str(with_val.get("subject-path", ""))
                subject_lines = {line.strip() for line in subjects.splitlines() if line.strip()}
                if "release-assets/SHA256SUMS" in subject_lines:
                    has_sha256sums_provenance = True
        if not has_asc_guard:
            errors.append(
                f"{rel}: attest-and-publish must fail closed if "
                f"release-assets/SHA256SUMS.asc is missing on stable tags"
            )
        if not has_sha256sums_provenance:
            errors.append(
                f"{rel}: actions/attest-build-provenance subject-path "
                f"must include release-assets/SHA256SUMS"
            )
    return errors


def _audit_rehearsal_workflow(
    rel: str,
    doc: dict[object, object],
    jobs: dict[object, object],
) -> list[str]:
    errors: list[str] = []
    on_block = doc.get("on") if "on" in doc else doc.get(True)
    pr_block = on_block.get("pull_request") if isinstance(on_block, dict) else None
    paths = pr_block.get("paths") if isinstance(pr_block, dict) else None
    if not isinstance(paths, list):
        errors.append(f"{rel}: missing on.pull_request.paths list")
    else:
        path_set = {str(item) for item in paths}
        for req_path in ("packaging/**", "analyzer/src/pqcmap_cbom/**"):
            if req_path not in path_set:
                errors.append(f"{rel}: on.pull_request.paths must include {req_path!r}")

    sign_job = jobs.get("build-bundle-sbom-and-sign-dryrun")
    if isinstance(sign_job, dict) and isinstance(sign_job.get("steps"), list):
        has_rehearsal_gpg = False
        for step in sign_job["steps"]:
            if not isinstance(step, dict) or not isinstance(step.get("run"), str):
                continue
            clean_run, herrs = _strip_heredocs_and_comments(step["run"])
            if herrs or "SHA256SUMS" not in clean_run:
                continue
            parsed_cmds, perrs = _extract_shell_commands(clean_run)
            if perrs:
                continue
            imp_cnt, sign_cnt, ver_cnt, loopback_ok = _audit_gpg_loopback_commands(parsed_cmds)
            if imp_cnt >= 1 and sign_cnt >= 1 and ver_cnt >= 1 and loopback_ok:
                has_rehearsal_gpg = True
        if not has_rehearsal_gpg:
            errors.append(
                f"{rel}: build-bundle-sbom-and-sign-dryrun must exercise loopback "
                f"--passphrase-fd 0 GPG import, detach-sign, and verify"
            )

    if "smoke-test-artifacts" in jobs:
        errors.extend(_audit_smoke_test_artifacts_job(rel, jobs))
    return errors


def check_workflows(repo_root: pathlib.Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    wf_dir = repo_root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return ["missing .github/workflows directory"]

    workflows = sorted([*wf_dir.glob("*.yml"), *wf_dir.glob("*.yaml")])
    if not workflows:
        return ["no .github/workflows/*.yml or *.yaml files found"]

    for wf in workflows:
        rel = wf.relative_to(repo_root).as_posix()
        text = wf.read_text(encoding="utf-8")
        try:
            loaded = load_strict_yaml(text)
        except yaml.YAMLError as exc:
            errors.append(f"{rel}: strict YAML parse failed: {exc}")
            continue

        if not isinstance(loaded, dict):
            errors.append(f"{rel}: workflow root must be a YAML mapping")
            continue

        if "permissions" not in loaded or loaded["permissions"] != {}:
            errors.append(f"{rel}: top-level 'permissions' must be an empty mapping {{}}")
        if _contains_write_all(loaded):
            errors.append(f"{rel}: prohibited 'write-all' permission")

        jobs = loaded.get("jobs")
        if not isinstance(jobs, dict) or not jobs:
            errors.append(f"{rel}: workflow must define a non-empty 'jobs' mapping")
            continue

        is_release_wf = wf.name in ("release.yml", "release.yaml")
        is_rehearsal_wf = wf.name in ("release-rehearsal.yml", "release-rehearsal.yaml")

        for job_id_obj, job_obj in jobs.items():
            job_id = str(job_id_obj)
            if not isinstance(job_obj, dict):
                errors.append(f"{rel}: job {job_id!r} must be a mapping")
                continue
            if job_obj.get("permissions") == "write-all":
                errors.append(f"{rel} ({job_id}): prohibited 'write-all' job permission")

            steps = job_obj.get("steps")
            if not isinstance(steps, list):
                errors.append(f"{rel} ({job_id}): missing steps list")
                continue

            for step_idx, step in enumerate(steps, 1):
                if not isinstance(step, dict):
                    errors.append(f"{rel} ({job_id} step #{step_idx}): step must be a mapping")
                    continue
                step_label = str(step.get("name") or f"step #{step_idx}")
                uses_val = step.get("uses")
                if uses_val is not None:
                    if not isinstance(uses_val, str):
                        errors.append(f"{rel} ({job_id} -> {step_label}): 'uses' must be a string")
                    else:
                        match = USES_PIN_RE.match(uses_val.strip())
                        if not match or not HEX40_RE.match(match.group(2)):
                            errors.append(
                                f"{rel} ({job_id} -> {step_label}): unpinned action {uses_val!r} "
                                f"(must use 40-hex commit SHA)"
                            )
                        elif match.group(1).lower() == "actions/checkout":
                            with_block = step.get("with")
                            if (
                                not isinstance(with_block, dict)
                                or with_block.get("persist-credentials") is not False
                            ):
                                errors.append(
                                    f"{rel} ({job_id} -> {step_label}): actions/checkout missing "
                                    f"boolean 'with.persist-credentials: false'"
                                )
                            if is_release_wf and (
                                not isinstance(with_block, dict)
                                or with_block.get("ref") != "${{ github.sha }}"
                            ):
                                errors.append(
                                    f"{rel} ({job_id} -> {step_label}): {wf.name} "
                                    f"actions/checkout missing 'with.ref: ${{{{ github.sha }}}}'"
                                )

                run_val = step.get("run")
                if isinstance(run_val, str):
                    errors.extend(_audit_run_script(rel, job_id, step_label, run_val))

        if is_release_wf:
            errors.extend(_audit_release_workflow(rel, loaded, jobs))
        elif is_rehearsal_wf:
            errors.extend(_audit_rehearsal_workflow(rel, loaded, jobs))
        elif "smoke-test-artifacts" in jobs:
            errors.extend(_audit_smoke_test_artifacts_job(rel, jobs))

    return errors


def _normalize_pkg_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _extract_pep508_pkg_names(
    raw_specs: object,
    section_label: str,
    errors: list[str],
) -> set[str]:
    names: set[str] = set()
    if raw_specs is None:
        return names
    if not isinstance(raw_specs, list):
        errors.append(f"analyzer/pyproject.toml: {section_label} must be a list of strings")
        return names
    for item in raw_specs:
        if not isinstance(item, str):
            errors.append(
                f"analyzer/pyproject.toml: {section_label} entry {item!r} must be a string"
            )
            continue
        match = PEP508_NAME_RE.match(item)
        if not match:
            errors.append(
                f"analyzer/pyproject.toml: invalid PEP 508 requirement {item!r} "
                f"in {section_label}"
            )
            continue
        names.add(_normalize_pkg_name(match.group(1)))
    return names


def check_lockfiles(repo_root: pathlib.Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    pkg_dir = repo_root / "packaging"
    if not pkg_dir.is_dir():
        return ["missing packaging directory"]

    for req_name in REQUIRED_LOCKFILES:
        if not (pkg_dir / req_name).is_file():
            errors.append(f"packaging/{req_name}: missing required hash-locked requirements file")

    lockfiles = sorted(pkg_dir.glob("requirements-*.txt"))
    if not lockfiles:
        return ["no packaging/requirements-*.txt lockfiles found"]

    global_versions: dict[str, tuple[str, str]] = {}
    global_hashes: dict[str, tuple[frozenset[str], str]] = {}
    packages_by_file: dict[str, set[str]] = {}

    for lf in lockfiles:
        rel = lf.relative_to(repo_root).as_posix()
        raw_lines = [
            line
            for line in lf.read_text(encoding="utf-8").splitlines()
            if not line.lstrip().startswith("#")
        ]
        joined = re.sub(r"\\\r?\n\s*", " ", "\n".join(raw_lines))
        entries = [line.strip() for line in joined.splitlines() if line.strip()]
        if not entries:
            errors.append(f"{rel}: lockfile contains zero pinned entries")
            packages_by_file[lf.name] = set()
            continue

        seen_in_file: set[str] = set()
        for entry in entries:
            match = LOCKFILE_ENTRY_RE.match(entry)
            if not match:
                errors.append(
                    f"{rel}: invalid lockfile entry {entry[:80]!r} "
                    f"(must be 'pkg==version --hash=sha256:<64-hex>...')"
                )
                continue
            pkg_raw, pkg_ver, hash_blob = match.group(1), match.group(2), match.group(3)
            norm = _normalize_pkg_name(pkg_raw)
            hashes = frozenset(HASH_TOKEN_RE.findall(hash_blob))
            if not hashes:
                errors.append(f"{rel}: {pkg_raw}=={pkg_ver} has zero sha256 hashes")
                continue
            if norm in seen_in_file:
                errors.append(f"{rel}: duplicate package entry for {norm!r}")
                continue
            seen_in_file.add(norm)

            if norm in global_versions:
                prev_ver, prev_file = global_versions[norm]
                if prev_ver != pkg_ver:
                    errors.append(
                        f"lockfile version split for {norm!r}: "
                        f"{prev_file} has {prev_ver} vs {rel} has {pkg_ver}"
                    )
            else:
                global_versions[norm] = (pkg_ver, rel)

            if norm in global_hashes:
                prev_hashes, prev_file = global_hashes[norm]
                if prev_hashes != hashes:
                    errors.append(
                        f"lockfile hash-set mismatch for {norm!r}: "
                        f"{prev_file} ({len(prev_hashes)} hashes) vs {rel} ({len(hashes)} hashes)"
                    )
            else:
                global_hashes[norm] = (hashes, rel)

        packages_by_file[lf.name] = seen_in_file

    pyproject_path = repo_root / "analyzer" / "pyproject.toml"
    if not pyproject_path.is_file():
        errors.append("missing analyzer/pyproject.toml")
        return errors

    try:
        pyproject_data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        errors.append(f"analyzer/pyproject.toml: invalid TOML: {exc}")
        return errors

    build_sys = pyproject_data.get("build-system")
    build_reqs = build_sys.get("requires") if isinstance(build_sys, dict) else None
    proj = pyproject_data.get("project")
    proj_deps = proj.get("dependencies") if isinstance(proj, dict) else None
    opt_deps = proj.get("optional-dependencies") if isinstance(proj, dict) else None
    ast_deps = opt_deps.get("ast") if isinstance(opt_deps, dict) else None
    dev_deps = opt_deps.get("dev") if isinstance(opt_deps, dict) else None

    closure_checks = (
        ("build-system.requires", build_reqs, "requirements-build.txt"),
        ("project.dependencies", proj_deps, "requirements-runtime.txt"),
        ("project.optional-dependencies.ast", ast_deps, "requirements-ast.txt"),
        ("project.optional-dependencies.dev", dev_deps, "requirements-ci.txt"),
    )
    for section_label, raw_specs, lock_filename in closure_checks:
        declared = _extract_pep508_pkg_names(raw_specs, section_label, errors)
        if lock_filename not in packages_by_file:
            continue
        locked = packages_by_file[lock_filename]
        missing = sorted(declared - locked)
        for pkg_name in missing:
            errors.append(
                f"packaging/{lock_filename}: missing hash-locked entry for {pkg_name!r} "
                f"declared in analyzer/pyproject.toml ({section_label})"
            )

    return errors


def check_org_and_version_drift(
    canonical: str | None,
    repo_root: pathlib.Path = REPO_ROOT,
) -> list[str]:
    errors: list[str] = []
    gomod = repo_root / "go.mod"
    if not gomod.is_file():
        errors.append("missing go.mod")
    else:
        gomod_lines = [line.strip() for line in gomod.read_text(encoding="utf-8").splitlines()]
        expected_mod = f"module {CANONICAL_ORG_REPO}"
        if expected_mod not in gomod_lines:
            errors.append(f"go.mod must declare '{expected_mod}'")

    scan_targets: list[pathlib.Path] = [
        repo_root / "go.mod",
        repo_root / "CHANGELOG.md",
        repo_root / "Makefile",
        repo_root / "README.md",
        repo_root / "analyzer" / "pyproject.toml",
    ]
    for folder in (
        ".github/workflows",
        "scripts",
        "internal",
        "cmd",
        "analyzer/src",
        "analyzer/tests",
        "packaging",
        "lab",
        "docs",
    ):
        folder_path = repo_root / folder
        if folder_path.is_dir():
            scan_targets.extend(sorted(p for p in folder_path.rglob("*") if p.is_file()))

    legacy_lower = LEGACY_ORG_SLUG.lower()
    seen_slug_paths: set[str] = set()
    for path in scan_targets:
        if not path.is_file():
            continue
        rel = path.relative_to(repo_root).as_posix()
        if rel in seen_slug_paths or _is_skipped_path(rel, path):
            continue
        seen_slug_paths.add(rel)
        if rel == "scripts/check_release_drift.py":
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for ln, line in enumerate(text.splitlines(), 1):
            if legacy_lower in line.lower():
                errors.append(f"{rel}:{ln}: stale legacy repository slug '{LEGACY_ORG_SLUG}'")

    if canonical is not None:
        double_lit = f'"{canonical}"'
        single_lit = f"'{canonical}'"
        backtick_lit = f"`{canonical}`"

        py_targets: list[pathlib.Path] = []
        for py_folder in ("analyzer/src", "analyzer/tests"):
            py_dir = repo_root / py_folder
            if py_dir.is_dir():
                py_targets.extend(sorted(py_dir.rglob("*.py")))

        for py in py_targets:
            rel = py.relative_to(repo_root).as_posix()
            if _is_skipped_path(rel, py) or rel == "analyzer/src/pqcmap_cbom/__init__.py":
                continue
            text = py.read_text(encoding="utf-8")
            for ln, line in enumerate(text.splitlines(), 1):
                if double_lit in line or single_lit in line:
                    errors.append(
                        f"{rel}:{ln}: hardcoded current version literal {canonical!r} "
                        f"(import pqcmap_cbom.__version__ dynamically)"
                    )

        for go_test in sorted(repo_root.rglob("*_test.go")):
            rel = go_test.relative_to(repo_root).as_posix()
            if _is_skipped_path(rel, go_test):
                continue
            text = go_test.read_text(encoding="utf-8")
            for ln, line in enumerate(text.splitlines(), 1):
                if double_lit in line or backtick_lit in line:
                    errors.append(
                        f"{rel}:{ln}: hardcoded current version literal {canonical!r} "
                        f"in Go test"
                    )
    return errors


def check_python_syntax_and_no_src_asserts(repo_root: pathlib.Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    bases = (
        repo_root / "analyzer" / "src",
        repo_root / "analyzer" / "tests",
        repo_root / "scripts",
    )
    for base in bases:
        if not base.exists():
            continue
        for py in sorted(base.rglob("*.py")):
            rel = py.relative_to(repo_root).as_posix()
            if _is_skipped_path(rel, py):
                continue
            try:
                tree = ast.parse(
                    py.read_text(encoding="utf-8"),
                    filename=rel,
                    feature_version=(3, 12),
                )
            except SyntaxError as exc:
                errors.append(f"{rel}: Python 3.12 syntax error: {exc}")
                continue
            if rel.startswith(("analyzer/src/", "scripts/")):
                for node in ast.walk(tree):
                    if isinstance(node, ast.Assert):
                        errors.append(f"{rel}:{node.lineno}: prohibited assert statement")
    return errors


def _dotted_attr_chain(node: ast.AST) -> str | None:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        parts.reverse()
        return ".".join(parts)
    return None


def _check_python_suppressions(rel: str, text: str) -> list[str]:
    errors: list[str] = []
    flagged_lines: set[int] = set()

    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
    except tokenize.TokenError:
        for ln, line in enumerate(text.splitlines(), 1):
            if SUPPRESSION_RE.search(line):
                errors.append(f"{rel}:{ln}: prohibited suppression token")
        return errors

    for tok in tokens:
        ln = tok.start[0]
        if (
            tok.type == tokenize.COMMENT
            and COMMENT_SUPPRESSION_RE.search(tok.string)
            and ln not in flagged_lines
        ):
            errors.append(f"{rel}:{ln}: prohibited suppression token")
            flagged_lines.add(ln)

    try:
        tree = ast.parse(text, filename=rel)
    except SyntaxError:
        for ln, line in enumerate(text.splitlines(), 1):
            if SUPPRESSION_RE.search(line) and ln not in flagged_lines:
                errors.append(f"{rel}:{ln}: prohibited suppression token")
                flagged_lines.add(ln)
        return errors

    direct_skip_names: set[str] = set()
    mark_aliases: set[str] = set()
    module_aliases: dict[str, str] = {
        "pytest": "pytest",
        "unittest": "unittest",
        "t": "t",
    }

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name
                if alias.name in ("pytest", "unittest"):
                    module_aliases[local] = alias.name
                elif alias.name == "pytest.mark":
                    mark_aliases.add(local)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                local = alias.asname or alias.name
                if mod == "pytest" and alias.name == "mark":
                    mark_aliases.add(local)
                elif (
                    (mod == "pytest" and alias.name == "skip")
                    or (mod == "pytest.mark" and alias.name in ("skip", "skipif"))
                    or (mod == "unittest" and alias.name in ("skip", "skipIf", "skipUnless"))
                ):
                    direct_skip_names.add(local)

    for node in ast.walk(tree):
        ln = getattr(node, "lineno", 0)
        if ln <= 0 or ln in flagged_lines:
            continue
        if isinstance(node, ast.Name) and node.id in direct_skip_names:
            errors.append(f"{rel}:{ln}: prohibited suppression token")
            flagged_lines.add(ln)
            continue
        if not isinstance(node, ast.Attribute):
            continue
        chain = _dotted_attr_chain(node)
        if chain is None:
            continue
        parts = chain.split(".")
        root_mod = module_aliases.get(parts[0])
        is_prohibited = (
            (root_mod == "pytest" and parts[1:] in (["skip"], ["mark", "skip"], ["mark", "skipif"]))
            or (root_mod == "unittest" and parts[1:] in (["skip"], ["skipIf"], ["skipUnless"]))
            or (root_mod == "t" and parts[1:] in (["Skip"], ["Skipf"], ["SkipNow"]))
            or (parts[0] in mark_aliases and parts[1:] in (["skip"], ["skipif"]))
        )
        if is_prohibited:
            errors.append(f"{rel}:{ln}: prohibited suppression token")
            flagged_lines.add(ln)

    return errors


def check_suppressions_and_links(repo_root: pathlib.Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    for folder in ("internal", "cmd", "lab", "analyzer/src", "analyzer/tests", "scripts"):
        root = repo_root / folder
        if not root.exists():
            continue
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(repo_root).as_posix()
            if _is_skipped_path(rel, path) or rel == "scripts/check_release_drift.py":
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if path.suffix == ".py":
                errors.extend(_check_python_suppressions(rel, text))
            else:
                for ln, line in enumerate(text.splitlines(), 1):
                    if SUPPRESSION_RE.search(line):
                        errors.append(f"{rel}:{ln}: prohibited suppression token")

    md_targets: list[pathlib.Path] = []
    readme = repo_root / "README.md"
    if readme.is_file():
        md_targets.append(readme)
    docs_dir = repo_root / "docs"
    if docs_dir.is_dir():
        md_targets.extend(sorted(docs_dir.rglob("*.md")))

    for md in md_targets:
        rel = md.relative_to(repo_root).as_posix()
        text = md.read_text(encoding="utf-8")
        for match in LINK_RE.finditer(text):
            target = match.group(1)
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            if target.startswith("file://"):
                errors.append(f"{rel}: hardcoded file:// link {target!r}")
                continue
            if not (md.parent / target).resolve().exists():
                errors.append(f"{rel}: broken relative link {target!r}")
    return errors


def run_all_checks(
    expected_tag: str | None = None,
    repo_root: pathlib.Path = REPO_ROOT,
) -> list[str]:
    errors, canonical = check_version_parity(expected_tag, repo_root=repo_root)
    errors.extend(check_workflows(repo_root=repo_root))
    errors.extend(check_lockfiles(repo_root=repo_root))
    errors.extend(check_org_and_version_drift(canonical, repo_root=repo_root))
    errors.extend(check_python_syntax_and_no_src_asserts(repo_root=repo_root))
    errors.extend(check_suppressions_and_links(repo_root=repo_root))
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify PQCMap release, workflow YAML-AST, lockfile, and zero-drift gates."
    )
    parser.add_argument(
        "--tag",
        default=None,
        help="Optional release tag vX.Y.Z or vX.Y.Z-rcN to verify.",
    )
    parser.add_argument(
        "--repo-root",
        type=pathlib.Path,
        default=REPO_ROOT,
        help="Optional repository root path (defaults to PQCMap root).",
    )
    args = parser.parse_args(argv)

    errors = run_all_checks(expected_tag=args.tag, repo_root=args.repo_root.resolve())
    if errors:
        for err in errors:
            print(f"DRIFT_ERROR: {err}", file=sys.stderr)
        return 1
    print("RELEASE_DRIFT_CHECK_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
