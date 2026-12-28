#!/usr/bin/env python3
"""Release, version, workflow YAML-AST, lockfile, org-slug, and anti-relaxation zero-drift gate."""

from __future__ import annotations

import argparse
import ast
import io
import itertools
import pathlib
import re
import sys
import tokenize
import tomllib
from typing import NamedTuple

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
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
ASSIGN_PREFIX_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]+\])?\+?$")
SHELL_FUNC_NAME_RE = re.compile(r"^[A-Za-z0-9_.:/-]+$")
ALLOWED_WORKFLOW_SHELLS = frozenset({"bash"})
GITHUB_HOSTED_POSIX_RUNNER_RE = re.compile(
    r"^(?:ubuntu|macos)-[A-Za-z0-9._-]+\Z",
    re.IGNORECASE,
)
SHELL_INTERPRETER_EXES = frozenset({"bash", "sh", "dash", "zsh"})
DEC_INT_RE = re.compile(r"^[+-]?[0-9]+$")
PY_BIN_ASSIGN_RE = re.compile(r"^PY_BIN(?:\[[^\]]*\])?\+?=")
SHELL_METACHARS = frozenset(" \t\n;&|()<>")
SHELL_MAX_NESTING_DEPTH = 64
SHELL_DECL_BUILTINS = frozenset({"export", "declare", "typeset", "local", "readonly"})
REQUIRED_LOCKFILES = (
    "requirements-ast.txt",
    "requirements-build.txt",
    "requirements-ci.txt",
    "requirements-runtime.txt",
)
SITE_FORBIDDEN_CDN_RE = re.compile(
    r"(?:fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.jsdelivr\.net|"
    r"unpkg\.com|cdnjs\.cloudflare\.com|googletagmanager\.com|"
    r"google-analytics\.com|plausible\.io|use\.typekit\.net|"
    r"""<script\b[^>]*\bsrc=["']https?://|"""
    r"""<link\b[^>]*\brel=["']stylesheet["'][^>]*\bhref=["']https?://|"""
    r"""@import\s+(?:url\()?["']https?://)""",
    re.IGNORECASE,
)
SITE_TEXT_EXTS = frozenset({".html", ".css", ".js", ".mjs", ".ts", ".astro", ".mdx", ".md", ".svg"})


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

    site_pkg = repo_root / "site" / "package.json"
    if site_pkg.is_file():
        try:
            versions["site/package.json"] = _extract_single(
                site_pkg,
                r'^\s*"version"\s*:\s*"([0-9]+\.[0-9]+\.[0-9]+)"\s*,?$',
                "version",
                repo_root,
            )
        except ValueError as exc:
            errors.append(str(exc))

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


class _PendingHeredoc(NamedTuple):
    strip_tabs: bool
    delim: str
    is_quoted: bool


class _ShellWord(NamedTuple):
    text: str
    raw: str
    quoted: bool
    has_subst: bool
    is_assignment: bool


class _ShellRedirection(NamedTuple):
    fd: str
    op: str
    target: str


class _ShellCommand(NamedTuple):
    words: tuple[str, ...]
    assignments: tuple[str, ...]
    redirections: tuple[_ShellRedirection, ...]
    prev_op: str | None
    negated: bool = False
    or_terminal: bool = False
    in_or_fallback: bool = False
    is_dbl_bracket: bool = False
    piped: bool = False


class _IfBranch(NamedTuple):
    condition_cmds: tuple[int, ...]
    direct_body_cmds: tuple[int, ...]
    body_cmd_start: int = 0
    body_cmd_end: int = 0
    guard_eligible: bool = True


class _AndChain(NamedTuple):
    cmds: tuple[int, ...]
    guard_eligible: bool = True


class _OrFallback(NamedTuple):
    cmd_start: int
    cmd_end: int
    terminal_cmds: tuple[int, ...]
    in_condition: bool
    negated: bool
    piped: bool
    rhs_kind: str
    stmt_count: int
    terminal_unconditional: bool


class _BlockInfo:
    __slots__ = (
        "cmd_end",
        "cmd_start",
        "direct_cmds",
        "negated",
        "piped",
        "rhs_kind",
        "stmt_count",
        "terminal_cmds",
        "terminal_unconditional",
    )

    def __init__(
        self,
        direct_cmds: list[int],
        terminal_cmds: list[int],
        cmd_start: int,
        cmd_end: int,
        *,
        rhs_kind: str = "empty",
        stmt_count: int = 0,
        terminal_unconditional: bool = False,
        negated: bool = False,
        piped: bool = False,
    ) -> None:
        self.direct_cmds = direct_cmds
        self.terminal_cmds = terminal_cmds
        self.cmd_start = cmd_start
        self.cmd_end = cmd_end
        self.rhs_kind = rhs_kind
        self.stmt_count = stmt_count
        self.terminal_unconditional = terminal_unconditional
        self.negated = negated
        self.piped = piped


class _ParsedShellScript(NamedTuple):
    commands: tuple[_ShellCommand, ...]
    if_branches: tuple[_IfBranch, ...]
    and_chains: tuple[_AndChain, ...]
    or_fallbacks: tuple[_OrFallback, ...]
    errors: tuple[str, ...]
    active_source: str
    saw_dq_param_squote: bool = False
    dq_param_diverged_closed: bool = False


class _ShellParser:
    """Single-pass fail-closed recursive-descent POSIX/bash shell lexer and parser."""

    def __init__(
        self,
        script: str,
        depth: int = 0,
        *,
        dq_param_squote_quotes: bool = False,
    ) -> None:
        self.src = script.replace("\r\n", "\n")
        self.n = len(self.src)
        self.pos = 0
        self.depth = depth
        self.dq_param_squote_quotes = dq_param_squote_quotes
        self.pending_heredocs: list[_PendingHeredoc] = []
        self.commands: list[_ShellCommand] = []
        self.if_branches: list[_IfBranch] = []
        self.and_chains: list[_AndChain] = []
        self.or_fallbacks: list[_OrFallback] = []
        self.errors: list[str] = []
        self.excluded_spans: list[tuple[int, int]] = []
        self.saw_dq_param_squote = False
        self.dq_param_diverged_closed = False
        self._guard_scope = "top"
        self._in_cond_depth = 0
        if "\x00" in self.src:
            self.errors.append("prohibited NUL byte in shell script")
        elif depth > SHELL_MAX_NESTING_DEPTH:
            self.errors.append("shell script exceeds maximum nesting depth")

    def parse(self) -> _ParsedShellScript:
        if not self.errors:
            self._parse_list(stop_tokens=frozenset())
            self._skip_newlines()
            if not self.errors and self.pos < self.n:
                ch = self.src[self.pos]
                if ch == ")":
                    self.errors.append("unmatched ')' in shell script")
                else:
                    snippet = self.src[self.pos : self.pos + 24]
                    self.errors.append(f"unexpected trailing shell syntax near {snippet!r}")
            if not self.errors and self.pending_heredocs:
                self.errors.append(
                    f"unterminated heredoc waiting for {self.pending_heredocs[0].delim!r}"
                )
        return _ParsedShellScript(
            commands=tuple(self.commands),
            if_branches=tuple(self.if_branches),
            and_chains=tuple(self.and_chains),
            or_fallbacks=tuple(self.or_fallbacks),
            errors=tuple(self.errors),
            active_source=self._build_active_source(),
            saw_dq_param_squote=self.saw_dq_param_squote,
            dq_param_diverged_closed=self.dq_param_diverged_closed,
        )

    def _build_active_source(self) -> str:
        if not self.excluded_spans:
            return self.src
        parts: list[str] = []
        cursor = 0
        for span_start, span_end in sorted(self.excluded_spans):
            if span_start > cursor:
                parts.append(self.src[cursor:span_start])
            cursor = max(cursor, span_end)
        if cursor < self.n:
            parts.append(self.src[cursor:])
        return "".join(parts)

    def _merge_child(self, child: _ShellParser) -> None:
        offset = len(self.commands)
        self.commands.extend(child.commands)
        for branch in child.if_branches:
            self.if_branches.append(
                _IfBranch(
                    condition_cmds=tuple(i + offset for i in branch.condition_cmds),
                    direct_body_cmds=tuple(i + offset for i in branch.direct_body_cmds),
                    body_cmd_start=branch.body_cmd_start + offset,
                    body_cmd_end=branch.body_cmd_end + offset,
                    guard_eligible=False,
                )
            )
        for chain in child.and_chains:
            self.and_chains.append(
                _AndChain(
                    cmds=tuple(i + offset for i in chain.cmds),
                    guard_eligible=False,
                )
            )
        for fb in child.or_fallbacks:
            self.or_fallbacks.append(
                _OrFallback(
                    cmd_start=fb.cmd_start + offset,
                    cmd_end=fb.cmd_end + offset,
                    terminal_cmds=tuple(i + offset for i in fb.terminal_cmds),
                    in_condition=fb.in_condition,
                    negated=fb.negated,
                    piped=fb.piped,
                    rhs_kind=fb.rhs_kind,
                    stmt_count=fb.stmt_count,
                    terminal_unconditional=fb.terminal_unconditional,
                )
            )
        self.saw_dq_param_squote = self.saw_dq_param_squote or child.saw_dq_param_squote
        self.dq_param_diverged_closed = (
            self.dq_param_diverged_closed or child.dq_param_diverged_closed
        )
        self.errors.extend(child.errors)

    def _snapshot(self) -> tuple[int, int, int, int, int, int, int, bool, bool, str, int]:
        return (
            self.pos,
            len(self.commands),
            len(self.if_branches),
            len(self.and_chains),
            len(self.or_fallbacks),
            len(self.errors),
            len(self.excluded_spans),
            self.saw_dq_param_squote,
            self.dq_param_diverged_closed,
            self._guard_scope,
            self._in_cond_depth,
        )

    def _restore(
        self,
        snap: tuple[int, int, int, int, int, int, int, bool, bool, str, int],
    ) -> None:
        (
            pos,
            n_cmd,
            n_if,
            n_and,
            n_or,
            n_err,
            n_span,
            saw_sq,
            div_closed,
            scope,
            cond_depth,
        ) = snap
        self.pos = pos
        del self.commands[n_cmd:]
        del self.if_branches[n_if:]
        del self.and_chains[n_and:]
        del self.or_fallbacks[n_or:]
        del self.errors[n_err:]
        del self.excluded_spans[n_span:]
        self.saw_dq_param_squote = saw_sq
        self.dq_param_diverged_closed = div_closed
        self._guard_scope = scope
        self._in_cond_depth = cond_depth

    def _strip_guard_eligibility(self, if_start: int, and_start: int) -> None:
        for i in range(if_start, len(self.if_branches)):
            b = self.if_branches[i]
            if b.guard_eligible:
                self.if_branches[i] = _IfBranch(
                    condition_cmds=b.condition_cmds,
                    direct_body_cmds=b.direct_body_cmds,
                    body_cmd_start=b.body_cmd_start,
                    body_cmd_end=b.body_cmd_end,
                    guard_eligible=False,
                )
        for j in range(and_start, len(self.and_chains)):
            c = self.and_chains[j]
            if c.guard_eligible:
                self.and_chains[j] = _AndChain(cmds=c.cmds, guard_eligible=False)

    def _mark_or_fallback(self, info: _BlockInfo) -> None:
        term_set = set(info.terminal_cmds)
        for idx in range(info.cmd_start, info.cmd_end):
            cmd = self.commands[idx]
            self.commands[idx] = _ShellCommand(
                words=cmd.words,
                assignments=cmd.assignments,
                redirections=cmd.redirections,
                prev_op=cmd.prev_op,
                negated=cmd.negated,
                or_terminal=cmd.or_terminal or (idx in term_set),
                in_or_fallback=True,
                is_dbl_bracket=cmd.is_dbl_bracket,
                piped=cmd.piped,
            )

    def _mark_negated(self, cmd_indices: list[int]) -> None:
        for idx in cmd_indices:
            cmd = self.commands[idx]
            self.commands[idx] = _ShellCommand(
                words=cmd.words,
                assignments=cmd.assignments,
                redirections=cmd.redirections,
                prev_op=cmd.prev_op,
                negated=not cmd.negated,
                or_terminal=cmd.or_terminal,
                in_or_fallback=cmd.in_or_fallback,
                is_dbl_bracket=cmd.is_dbl_bracket,
                piped=cmd.piped,
            )

    def _mark_piped(self, cmd_start: int, cmd_end: int) -> None:
        for idx in range(cmd_start, cmd_end):
            cmd = self.commands[idx]
            if not cmd.piped:
                self.commands[idx] = _ShellCommand(
                    words=cmd.words,
                    assignments=cmd.assignments,
                    redirections=cmd.redirections,
                    prev_op=cmd.prev_op,
                    negated=cmd.negated,
                    or_terminal=cmd.or_terminal,
                    in_or_fallback=cmd.in_or_fallback,
                    is_dbl_bracket=cmd.is_dbl_bracket,
                    piped=True,
                )

    def _is_word_boundary(self, idx: int) -> bool:
        while idx + 1 < self.n and self.src[idx] == "\\" and self.src[idx + 1] == "\n":
            idx += 2
        return idx >= self.n or self.src[idx] in SHELL_METACHARS

    def _skip_horiz_ws(self) -> None:
        while self.pos < self.n:
            ch = self.src[self.pos]
            if ch in (" ", "\t"):
                self.pos += 1
            elif ch == "\\" and self.pos + 1 < self.n and self.src[self.pos + 1] == "\n":
                self.pos += 2
            else:
                break

    def _skip_horiz_ws_and_comment(self) -> None:
        self._skip_horiz_ws()
        if self.pos < self.n and self.src[self.pos] == "#":
            start = self.pos
            nl = self.src.find("\n", self.pos)
            self.pos = self.n if nl < 0 else nl
            self.excluded_spans.append((start, self.pos))

    def _consume_newline(self) -> bool:
        self._skip_horiz_ws_and_comment()
        if self.pos < self.n and self.src[self.pos] == "\n":
            self.pos += 1
            self._drain_pending_heredocs()
            return True
        return False

    def _skip_newlines(self) -> None:
        while not self.errors and self._consume_newline():
            pass

    def _drain_pending_heredocs(self) -> None:
        while self.pending_heredocs and not self.errors:
            hd = self.pending_heredocs.pop(0)
            body_start = self.pos
            body_lines: list[str] = []
            closed = False
            while self.pos < self.n:
                nl = self.src.find("\n", self.pos)
                if nl < 0:
                    line = self.src[self.pos :]
                    self.pos = self.n
                else:
                    line = self.src[self.pos : nl]
                    self.pos = nl + 1
                candidate = line.lstrip("\t") if hd.strip_tabs else line
                if candidate == hd.delim:
                    closed = True
                    self.excluded_spans.append((body_start, self.pos))
                    break
                body_lines.append(candidate)
            if not closed:
                self.errors.append(f"unterminated heredoc waiting for {hd.delim!r}")
                return
            if not hd.is_quoted and body_lines:
                body_text = "\n".join(body_lines) + "\n"
                child = _ShellParser(
                    body_text,
                    depth=self.depth + 1,
                    dq_param_squote_quotes=self.dq_param_squote_quotes,
                )
                if not child.errors:
                    child._scan_unquoted_heredoc_body()
                self._merge_child(child)

    def _match_prefix(self, prefix: str, start: int | None = None) -> int | None:
        """Match prefix starting at start/self.pos, skipping embedded '\\\n' continuations."""
        idx = self.pos if start is None else start
        if idx >= self.n or self.src[idx] != prefix[0]:
            return None
        idx += 1
        for expected in prefix[1:]:
            while idx + 1 < self.n and self.src[idx] == "\\" and self.src[idx + 1] == "\n":
                idx += 2
            if idx >= self.n or self.src[idx] != expected:
                return None
            idx += 1
        return idx

    def _match_case_delim(self) -> int | None:
        for delim in (";;&", ";;", ";&"):
            end = self._match_prefix(delim)
            if end is not None:
                return end
        return None

    def _scan_unquoted_heredoc_body(self) -> None:
        while self.pos < self.n and not self.errors:
            ch = self.src[self.pos]
            if ch == "\\":
                if self.pos + 1 < self.n and self.src[self.pos + 1] in ("$", "`", "\\", "\n"):
                    self.pos += 2
                else:
                    self.pos += 1
            elif (end_a := self._match_prefix("$((", self.pos)) is not None:
                self._scan_arith_expansion(end_a)
            elif (end_c := self._match_prefix("$(", self.pos)) is not None:
                self._parse_cmd_subst(end_c)
            elif (end_p := self._match_prefix("${", self.pos)) is not None:
                self._scan_param_expansion(end_p, in_double_quotes=True)
            elif ch == "`":
                self._parse_backtick_subst(in_double_quotes=False)
            else:
                self.pos += 1

    def _peek_reserved_word_span(self) -> tuple[str, int] | None:
        self._skip_horiz_ws_and_comment()
        if self.pos >= self.n:
            return None
        ch = self.src[self.pos]
        if ch in SHELL_METACHARS or ch in ("'", '"', "\\", "#", "$", "`"):
            return None
        chars: list[str] = []
        end = self.pos
        while end < self.n:
            c = self.src[end]
            if c == "\\" and end + 1 < self.n and self.src[end + 1] == "\n":
                end += 2
                continue
            if c in SHELL_METACHARS:
                break
            if c in ("'", '"', "\\", "$", "`"):
                return None
            chars.append(c)
            end += 1
        return ("".join(chars), end) if chars else None

    def _peek_reserved_word(self) -> str | None:
        span = self._peek_reserved_word_span()
        return span[0] if span is not None else None

    def _consume_reserved_word(self, expected: str) -> bool:
        span = self._peek_reserved_word_span()
        if span is not None and span[0] == expected:
            self.pos = span[1]
            return True
        return False

    def _read_single_quoted(self, out_chars: list[str]) -> bool:
        self.pos += 1
        end_sq = self.src.find("'", self.pos)
        if end_sq < 0:
            self.errors.append("unclosed quote \"'\" in shell script")
            self.pos = self.n
            return False
        out_chars.append(self.src[self.pos : end_sq])
        self.pos = end_sq + 1
        return True

    def _read_double_quoted(self, out_chars: list[str]) -> bool:
        self.pos += 1
        while self.pos < self.n and not self.errors:
            ch = self.src[self.pos]
            if ch == '"':
                self.pos += 1
                return True
            if ch == "\\":
                if self.pos + 1 >= self.n:
                    self.errors.append("unclosed quote '\"' in shell script")
                    self.pos = self.n
                    return False
                nxt = self.src[self.pos + 1]
                if nxt == "\n":
                    self.pos += 2
                elif nxt in ('"', "\\", "$", "`"):
                    out_chars.append(nxt)
                    self.pos += 2
                else:
                    out_chars.append("\\")
                    out_chars.append(nxt)
                    self.pos += 2
            elif (end_a := self._match_prefix("$((", self.pos)) is not None:
                self._scan_arith_expansion(end_a)
                out_chars.append("__ARITH__")
            elif (end_c := self._match_prefix("$(", self.pos)) is not None:
                self._parse_cmd_subst(end_c)
                out_chars.append("__CMD_SUBST__")
            elif (end_p := self._match_prefix("${", self.pos)) is not None:
                start_pe = self.pos
                self._scan_param_expansion(end_p, in_double_quotes=True)
                out_chars.append(self.src[start_pe : self.pos].replace("\\\n", ""))
            elif ch == "`":
                self._parse_backtick_subst(in_double_quotes=True)
                out_chars.append("__CMD_SUBST__")
            else:
                out_chars.append(ch)
                self.pos += 1
        if not self.errors:
            self.errors.append("unclosed quote '\"' in shell script")
        return False

    def _scan_param_expansion(self, after_open: int, *, in_double_quotes: bool) -> None:
        if self.depth >= SHELL_MAX_NESTING_DEPTH:
            self.errors.append("shell script exceeds maximum nesting depth")
            return
        self.depth += 1
        try:
            self.pos = after_open
            saw_crossed_brace = False
            while self.pos < self.n and not self.errors:
                ch = self.src[self.pos]
                if ch == "}":
                    if saw_crossed_brace:
                        self.dq_param_diverged_closed = True
                    self.pos += 1
                    return
                if ch == "\\":
                    if self.pos + 1 >= self.n:
                        self.errors.append("unclosed '${...}' parameter expansion")
                        self.pos = self.n
                        return
                    self.pos += 2
                elif ch == "'":
                    if in_double_quotes:
                        self.saw_dq_param_squote = True
                        if not self.dq_param_squote_quotes:
                            self.pos += 1
                        else:
                            self.pos += 1
                            crossed_brace = False
                            closed_sq = False
                            while self.pos < self.n and not self.errors:
                                c = self.src[self.pos]
                                if c == "'":
                                    self.pos += 1
                                    closed_sq = True
                                    break
                                if c == "}":
                                    crossed_brace = True
                                    self.pos += 1
                                elif c == "\\" and self.pos + 1 < self.n:
                                    if self.src[self.pos + 1] == "'":
                                        self.pos += 1
                                    else:
                                        self.pos += 2
                                elif (end_a := self._match_prefix("$((", self.pos)) is not None:
                                    self._scan_arith_expansion(end_a)
                                elif (end_c := self._match_prefix("$(", self.pos)) is not None:
                                    self._parse_cmd_subst(end_c)
                                elif (end_p := self._match_prefix("${", self.pos)) is not None:
                                    self._scan_param_expansion(end_p, in_double_quotes=True)
                                elif c == "`":
                                    self._parse_backtick_subst(in_double_quotes=True)
                                else:
                                    self.pos += 1
                            if not closed_sq:
                                if not self.errors:
                                    self.errors.append("unclosed quote \"'\" in '${...}'")
                                return
                            if crossed_brace:
                                saw_crossed_brace = True
                    else:
                        self._read_single_quoted([])
                elif ch == '"':
                    self._read_double_quoted([])
                elif self._match_prefix("$'", self.pos) is not None:
                    self.errors.append("unsupported ANSI-C $'...' quoting in workflow run script")
                    self.pos = self.n
                    return
                elif self._match_prefix('$"', self.pos) is not None:
                    self.errors.append('unsupported locale $"..." quoting in workflow run script')
                    self.pos = self.n
                    return
                elif (end_a := self._match_prefix("$((", self.pos)) is not None:
                    self._scan_arith_expansion(end_a)
                elif (end_c := self._match_prefix("$(", self.pos)) is not None:
                    self._parse_cmd_subst(end_c)
                elif (end_p := self._match_prefix("${", self.pos)) is not None:
                    self._scan_param_expansion(end_p, in_double_quotes=in_double_quotes)
                elif ch == "`":
                    self._parse_backtick_subst(in_double_quotes=in_double_quotes)
                else:
                    self.pos += 1
            if not self.errors:
                self.errors.append("unclosed '${...}' parameter expansion")
        finally:
            self.depth -= 1

    def _scan_arith_inner(self, *, allow_backtrack: bool) -> bool:
        """Scan arithmetic expression after '((' until matching '))'.

        Returns True if closed cleanly with '))', False if it should backtrack to
        nested subshell / command-substitution syntax (or on error).
        """
        paren_depth = 0
        while self.pos < self.n and not self.errors:
            ch = self.src[self.pos]
            if ch == "\\":
                if self.pos + 1 >= self.n:
                    self.errors.append("unclosed arithmetic expression")
                    self.pos = self.n
                    return False
                self.pos += 2
            elif ch == '"':
                self._read_double_quoted([])
            elif ch == "'":
                if allow_backtrack and paren_depth == 0:
                    return False
                self._read_single_quoted([])
            elif self._match_prefix("$'", self.pos) is not None:
                self.errors.append("unsupported ANSI-C $'...' quoting in workflow run script")
                self.pos = self.n
                return False
            elif self._match_prefix('$"', self.pos) is not None:
                self.errors.append('unsupported locale $"..." quoting in workflow run script')
                self.pos = self.n
                return False
            elif (end_a := self._match_prefix("$((", self.pos)) is not None:
                self._scan_arith_expansion(end_a)
            elif (end_c := self._match_prefix("$(", self.pos)) is not None:
                self._parse_cmd_subst(end_c)
            elif (end_p := self._match_prefix("${", self.pos)) is not None:
                self._scan_param_expansion(end_p, in_double_quotes=False)
            elif ch == "`":
                self._parse_backtick_subst(in_double_quotes=False)
            elif ch == "(":
                paren_depth += 1
                self.pos += 1
            elif ch == ")":
                if paren_depth > 0:
                    paren_depth -= 1
                    self.pos += 1
                elif (end_close := self._match_prefix("))", self.pos)) is not None:
                    self.pos = end_close
                    return True
                elif allow_backtrack:
                    return False
                else:
                    self.errors.append("unclosed arithmetic expression")
                    return False
            elif ch == ";" and allow_backtrack and paren_depth == 0:
                return False
            else:
                self.pos += 1
        if not self.errors:
            self.errors.append("unclosed arithmetic expression")
        return False

    def _scan_arith_expansion(self, after_open: int) -> None:
        if self.depth >= SHELL_MAX_NESTING_DEPTH:
            self.errors.append("shell script exceeds maximum nesting depth")
            return
        self.depth += 1
        try:
            snap = self._snapshot()
            self.pos = after_open
            if self._scan_arith_inner(allow_backtrack=True):
                return
            if self.errors:
                return
            self._restore(snap)
            end_c = self._match_prefix("$(", self.pos)
            if end_c is None:
                self.errors.append("unclosed '$((...))' arithmetic expansion")
                return
            self._parse_cmd_subst(end_c)
        finally:
            self.depth -= 1

    def _parse_backtick_subst(self, *, in_double_quotes: bool) -> None:
        if self.depth >= SHELL_MAX_NESTING_DEPTH:
            self.errors.append("shell script exceeds maximum nesting depth")
            return
        self.pos += 1
        inner_chars: list[str] = []
        while self.pos < self.n:
            ch = self.src[self.pos]
            if ch == "\\":
                if self.pos + 1 >= self.n:
                    self.errors.append("unclosed backtick command substitution")
                    self.pos = self.n
                    return
                nxt = self.src[self.pos + 1]
                if nxt == "\n":
                    self.pos += 2
                elif nxt in ("$", "`", "\\") or (in_double_quotes and nxt == '"'):
                    inner_chars.append(nxt)
                    self.pos += 2
                else:
                    inner_chars.append("\\")
                    inner_chars.append(nxt)
                    self.pos += 2
            elif ch == "`":
                self.pos += 1
                child = _ShellParser(
                    "".join(inner_chars),
                    depth=self.depth + 1,
                    dq_param_squote_quotes=self.dq_param_squote_quotes,
                )
                child.parse()
                self._merge_child(child)
                return
            else:
                inner_chars.append(ch)
                self.pos += 1
        self.errors.append("unclosed backtick command substitution")

    def _parse_cmd_subst(self, after_open: int) -> None:
        if self.depth >= SHELL_MAX_NESTING_DEPTH:
            self.errors.append("shell script exceeds maximum nesting depth")
            return
        self.depth += 1
        saved_heredocs = self.pending_heredocs
        saved_scope = self._guard_scope
        saved_cond = self._in_cond_depth
        self.pending_heredocs = []
        self._guard_scope = "ineligible"
        self._in_cond_depth = 0
        try:
            self.pos = after_open
            self._parse_list(stop_tokens=frozenset(), stop_at_rparen=True)
            if self.errors:
                return
            self._skip_newlines()
            if self.pos >= self.n or self.src[self.pos] != ")":
                self.errors.append("unclosed $(...) command substitution")
                return
            if self.pending_heredocs:
                self.errors.append(
                    f"unterminated heredoc waiting for {self.pending_heredocs[0].delim!r}"
                )
                return
            self.pos += 1
        finally:
            self.pending_heredocs = saved_heredocs
            self._guard_scope = saved_scope
            self._in_cond_depth = saved_cond
            self.depth -= 1

    def _parse_proc_subst(self, after_open: int) -> None:
        if self.depth >= SHELL_MAX_NESTING_DEPTH:
            self.errors.append("shell script exceeds maximum nesting depth")
            return
        self.depth += 1
        saved_heredocs = self.pending_heredocs
        saved_scope = self._guard_scope
        saved_cond = self._in_cond_depth
        self.pending_heredocs = []
        self._guard_scope = "ineligible"
        self._in_cond_depth = 0
        try:
            self.pos = after_open
            self._parse_list(stop_tokens=frozenset(), stop_at_rparen=True)
            if self.errors:
                return
            self._skip_newlines()
            if self.pos >= self.n or self.src[self.pos] != ")":
                self.errors.append("unclosed process substitution")
                return
            if self.pending_heredocs:
                self.errors.append(
                    f"unterminated heredoc waiting for {self.pending_heredocs[0].delim!r}"
                )
                return
            self.pos += 1
        finally:
            self.pending_heredocs = saved_heredocs
            self._guard_scope = saved_scope
            self._in_cond_depth = saved_cond
            self.depth -= 1

    def _parse_array_initializer(self) -> None:
        if self.depth >= SHELL_MAX_NESTING_DEPTH:
            self.errors.append("shell script exceeds maximum nesting depth")
            return
        self.depth += 1
        try:
            self.pos += 1
            while self.pos < self.n and not self.errors:
                self._skip_newlines()
                if self.pos >= self.n:
                    self.errors.append("unclosed '(' in array assignment")
                    return
                if self.src[self.pos] == ")":
                    self.pos += 1
                    return
                before = self.pos
                self._read_word(allow_array_init=False)
                if self.pos == before and not self.errors:
                    self.errors.append("unexpected token in array assignment")
                    return
            if not self.errors:
                self.errors.append("unclosed '(' in array assignment")
        finally:
            self.depth -= 1

    def _read_word(self, *, allow_array_init: bool = False) -> _ShellWord | None:
        self._skip_horiz_ws()
        if self.pos >= self.n or self.errors:
            return None
        ch0 = self.src[self.pos]
        if ch0 == "#" or (
            ch0 in SHELL_METACHARS
            and self._match_prefix("<(", self.pos) is None
            and self._match_prefix(">(", self.pos) is None
        ):
            return None

        start = self.pos
        out_chars: list[str] = []
        quoted = False
        has_subst = False
        is_assignment = False

        while self.pos < self.n and not self.errors:
            ch = self.src[self.pos]
            if (end_ps := self._match_prefix("<(", self.pos)) is not None or (
                end_ps := self._match_prefix(">(", self.pos)
            ) is not None:
                has_subst = True
                self._parse_proc_subst(end_ps)
                out_chars.append("__PROC_SUBST__")
                continue
            if (
                allow_array_init
                and is_assignment
                and ch == "("
                and out_chars
                and out_chars[-1] == "="
            ):
                self._parse_array_initializer()
                out_chars.append("__ARRAY_INIT__")
                continue
            if ch in SHELL_METACHARS:
                break
            if ch == "\\":
                if self.pos + 1 >= self.n:
                    self.errors.append("trailing backslash escape at end of shell script")
                    self.pos += 1
                    return None
                nxt = self.src[self.pos + 1]
                if nxt == "\n":
                    self.pos += 2
                else:
                    quoted = True
                    out_chars.append(nxt)
                    self.pos += 2
            elif ch == "'":
                quoted = True
                self._read_single_quoted(out_chars)
            elif ch == '"':
                quoted = True
                self._read_double_quoted(out_chars)
            elif ch == "$":
                if self._match_prefix("$'", self.pos) is not None:
                    self.errors.append("unsupported ANSI-C $'...' quoting in workflow run script")
                    self.pos = self.n
                    return None
                if self._match_prefix('$"', self.pos) is not None:
                    self.errors.append('unsupported locale $"..." quoting in workflow run script')
                    self.pos = self.n
                    return None
                if (end_a := self._match_prefix("$((", self.pos)) is not None:
                    has_subst = True
                    self._scan_arith_expansion(end_a)
                    out_chars.append("__ARITH__")
                elif (end_c := self._match_prefix("$(", self.pos)) is not None:
                    has_subst = True
                    self._parse_cmd_subst(end_c)
                    out_chars.append("__CMD_SUBST__")
                elif (end_p := self._match_prefix("${", self.pos)) is not None:
                    start_pe = self.pos
                    self._scan_param_expansion(end_p, in_double_quotes=False)
                    out_chars.append(self.src[start_pe : self.pos].replace("\\\n", ""))
                else:
                    out_chars.append("$")
                    self.pos += 1
            elif ch == "`":
                has_subst = True
                self._parse_backtick_subst(in_double_quotes=False)
                out_chars.append("__CMD_SUBST__")
            else:
                if (
                    ch == "="
                    and not is_assignment
                    and not quoted
                    and not has_subst
                    and ASSIGN_PREFIX_RE.match("".join(out_chars))
                ):
                    is_assignment = True
                out_chars.append(ch)
                self.pos += 1

        if self.errors:
            return None
        return _ShellWord(
            text="".join(out_chars),
            raw=self.src[start : self.pos],
            quoted=quoted,
            has_subst=has_subst,
            is_assignment=is_assignment,
        )

    def _parse_heredoc_delimiter(self, *, strip_tabs: bool) -> str | None:
        self._skip_horiz_ws()
        if self.pos >= self.n or self.src[self.pos] in "\n;&|()<>#":
            self.errors.append("missing or malformed heredoc delimiter")
            return None
        delim_chars: list[str] = []
        is_quoted = False
        saw_any = False
        while self.pos < self.n and not self.errors:
            ch = self.src[self.pos]
            if ch in SHELL_METACHARS:
                break
            saw_any = True
            if ch == "'":
                is_quoted = True
                if not self._read_single_quoted(delim_chars):
                    return None
            elif ch == '"':
                is_quoted = True
                self.pos += 1
                closed_dq = False
                while self.pos < self.n:
                    c = self.src[self.pos]
                    if c == '"':
                        self.pos += 1
                        closed_dq = True
                        break
                    if c == "\\" and self.pos + 1 < self.n:
                        nxt = self.src[self.pos + 1]
                        if nxt == "\n":
                            self.pos += 2
                        elif nxt in ('"', "\\", "$", "`"):
                            delim_chars.append(nxt)
                            self.pos += 2
                        else:
                            delim_chars.append("\\")
                            delim_chars.append(nxt)
                            self.pos += 2
                    else:
                        delim_chars.append(c)
                        self.pos += 1
                if not closed_dq:
                    self.errors.append("unclosed quote '\"' in heredoc delimiter")
                    return None
            elif ch == "\\":
                if self.pos + 1 >= self.n:
                    self.errors.append("trailing backslash in heredoc delimiter")
                    self.pos += 1
                    return None
                nxt = self.src[self.pos + 1]
                if nxt == "\n":
                    self.pos += 2
                else:
                    is_quoted = True
                    delim_chars.append(nxt)
                    self.pos += 2
            elif self._match_prefix("$'", self.pos) is not None:
                self.errors.append("unsupported ANSI-C $'...' quoting in workflow run script")
                self.pos = self.n
                return None
            elif self._match_prefix('$"', self.pos) is not None:
                self.errors.append('unsupported locale $"..." quoting in workflow run script')
                self.pos = self.n
                return None
            elif ch in ("$", "`"):
                self.errors.append("unsupported expansion character in heredoc delimiter")
                return None
            else:
                delim_chars.append(ch)
                self.pos += 1
        delim = "".join(delim_chars)
        if not saw_any or not delim:
            self.errors.append("missing or empty heredoc delimiter")
            return None
        self.pending_heredocs.append(
            _PendingHeredoc(strip_tabs=strip_tabs, delim=delim, is_quoted=is_quoted)
        )
        return delim

    def _try_parse_redirection(self) -> _ShellRedirection | None:
        self._skip_horiz_ws()
        if self.pos >= self.n or self.errors:
            return None
        scan = self.pos
        fd = ""
        if self.src[scan].isdigit():
            digits: list[str] = []
            d_end = scan
            while d_end < self.n:
                if self.src[d_end].isdigit():
                    digits.append(self.src[d_end])
                    d_end += 1
                elif (
                    self.src[d_end] == "\\"
                    and d_end + 1 < self.n
                    and self.src[d_end + 1] == "\n"
                ):
                    d_end += 2
                else:
                    break
            if (
                d_end < self.n
                and self.src[d_end] in ("<", ">")
                and self._match_prefix("<(", d_end) is None
                and self._match_prefix(">(", d_end) is None
            ):
                fd = "".join(digits)
                scan = d_end
            else:
                return None
        elif self.src[scan] == "{":
            p = scan + 1
            while p + 1 < self.n and self.src[p] == "\\" and self.src[p + 1] == "\n":
                p += 2
            if p < self.n and self.src[p].isascii() and (self.src[p].isalpha() or self.src[p] == "_"):
                fd_chars: list[str] = ["{", self.src[p]]
                p += 1
                while p < self.n:
                    if p + 1 < self.n and self.src[p] == "\\" and self.src[p + 1] == "\n":
                        p += 2
                        continue
                    c = self.src[p]
                    if c.isascii() and (c.isalnum() or c == "_"):
                        fd_chars.append(c)
                        p += 1
                    else:
                        break
                dynamic_subscript = False
                subscript_ok = True
                if p < self.n and self.src[p] == "[":
                    fd_chars.append("[")
                    p += 1
                    bracket_depth = 1
                    sub_len = 0
                    while p < self.n and bracket_depth > 0:
                        if p + 1 < self.n and self.src[p] == "\\" and self.src[p + 1] == "\n":
                            p += 2
                            continue
                        c = self.src[p]
                        if c == "\n":
                            subscript_ok = False
                            break
                        if c in ("$", "`", "'", '"'):
                            dynamic_subscript = True
                        if c == "[":
                            bracket_depth += 1
                        elif c == "]":
                            bracket_depth -= 1
                        fd_chars.append(c)
                        p += 1
                        if bracket_depth > 0:
                            sub_len += 1
                    if bracket_depth != 0 or sub_len == 0:
                        subscript_ok = False
                    while p + 1 < self.n and self.src[p] == "\\" and self.src[p + 1] == "\n":
                        p += 2
                if subscript_ok and p < self.n and self.src[p] == "}":
                    fd_chars.append("}")
                    after_fd = p + 1
                    while (
                        after_fd + 1 < self.n
                        and self.src[after_fd] == "\\"
                        and self.src[after_fd + 1] == "\n"
                    ):
                        after_fd += 2
                    if (
                        after_fd < self.n
                        and self.src[after_fd] in ("<", ">")
                        and self._match_prefix("<(", after_fd) is None
                        and self._match_prefix(">(", after_fd) is None
                    ):
                        if dynamic_subscript:
                            self.errors.append(
                                "unsupported dynamic named-FD subscript in workflow run script"
                            )
                            return None
                        fd = "".join(fd_chars)
                        scan = after_fd
                    else:
                        return None
                else:
                    return None
            else:
                return None

        op = ""
        after_op = scan
        if not fd and (end_op := self._match_prefix("&>>", scan)) is not None:
            op, after_op = "&>>", end_op
        elif not fd and (end_op := self._match_prefix("&>", scan)) is not None:
            op, after_op = "&>", end_op
        elif (end_op := self._match_prefix("<<<", scan)) is not None:
            op, after_op = "<<<", end_op
        elif (end_op := self._match_prefix("<<-", scan)) is not None:
            op, after_op = "<<-", end_op
        elif (end_op := self._match_prefix("<<", scan)) is not None:
            op, after_op = "<<", end_op
        elif (end_op := self._match_prefix(">>", scan)) is not None:
            op, after_op = ">>", end_op
        elif (end_op := self._match_prefix(">|", scan)) is not None:
            op, after_op = ">|", end_op
        elif (end_op := self._match_prefix("<>", scan)) is not None:
            op, after_op = "<>", end_op
        elif (end_op := self._match_prefix("<&", scan)) is not None:
            op, after_op = "<&", end_op
        elif (end_op := self._match_prefix(">&", scan)) is not None:
            op, after_op = ">&", end_op
        elif self.src[scan] == "<" and self._match_prefix("<(", scan) is None:
            op, after_op = "<", scan + 1
        elif self.src[scan] == ">" and self._match_prefix(">(", scan) is None:
            op, after_op = ">", scan + 1
        else:
            return None

        self.pos = after_op
        if op in ("<<", "<<-"):
            delim = self._parse_heredoc_delimiter(strip_tabs=(op == "<<-"))
            if delim is None:
                return None
            return _ShellRedirection(fd=fd, op=op, target=delim)

        target_word = self._read_word(allow_array_init=False)
        if target_word is None:
            if not self.errors:
                self.errors.append(f"missing target after redirection {op!r}")
            return None
        return _ShellRedirection(fd=fd, op=op, target=target_word.text)

    def _parse_trailing_redirections(self) -> list[_ShellRedirection]:
        redirs: list[_ShellRedirection] = []
        while not self.errors:
            redir = self._try_parse_redirection()
            if redir is None:
                break
            redirs.append(redir)
        return redirs

    def _parse_double_bracket(self, after_open: int, prev_op: str | None) -> _BlockInfo:
        cmd_start = len(self.commands)
        self.pos = after_open
        tokens: list[str] = ["[["]
        after_regex = False

        while self.pos < self.n and not self.errors:
            self._skip_horiz_ws_and_comment()
            if self.pos < self.n and self.src[self.pos] == "\n":
                self.pos += 1
                self._drain_pending_heredocs()
                continue
            if self.pos >= self.n:
                self.errors.append("unclosed '[[' conditional expression")
                return _BlockInfo(
                    [], [], cmd_start, len(self.commands), rhs_kind="dbl_bracket", stmt_count=1
                )
            end_close = self._match_prefix("]]", self.pos)
            if end_close is not None and self._is_word_boundary(end_close):
                self.pos = end_close
                tokens.append("]]")
                redirs = self._parse_trailing_redirections()
                idx = len(self.commands)
                self.commands.append(
                    _ShellCommand(
                        words=tuple(tokens),
                        assignments=(),
                        redirections=tuple(redirs),
                        prev_op=prev_op,
                        is_dbl_bracket=True,
                    )
                )
                return _BlockInfo(
                    [idx],
                    [idx],
                    cmd_start,
                    len(self.commands),
                    rhs_kind="dbl_bracket",
                    stmt_count=1,
                    terminal_unconditional=False,
                )

            if not after_regex:
                if self.src[self.pos] in ("(", ")"):
                    tokens.append(self.src[self.pos])
                    self.pos += 1
                    continue
                if (end_op := self._match_prefix("&&", self.pos)) is not None:
                    tokens.append("&&")
                    self.pos = end_op
                    continue
                if (end_op := self._match_prefix("||", self.pos)) is not None:
                    tokens.append("||")
                    self.pos = end_op
                    continue
            elif self.src[self.pos] == ")":
                tokens.append(")")
                self.pos += 1
                after_regex = False
                continue

            before = self.pos
            out_chars: list[str] = []
            regex_paren_depth = 0
            while self.pos < self.n and not self.errors:
                ch = self.src[self.pos]
                if after_regex:
                    if regex_paren_depth == 0:
                        if ch in (" ", "\t", "\n", ")"):
                            break
                        if (
                            self._match_prefix("&&", self.pos) is not None
                            or self._match_prefix("||", self.pos) is not None
                        ):
                            break
                    elif ch == "\n":
                        out_chars.append(ch)
                        self.pos += 1
                        self._drain_pending_heredocs()
                        continue
                else:
                    if ch in (" ", "\t", "\n", "(", ")"):
                        break
                    if (
                        self._match_prefix("&&", self.pos) is not None
                        or self._match_prefix("||", self.pos) is not None
                    ):
                        break

                if ch == "\\":
                    if self.pos + 1 >= self.n:
                        self.errors.append("unclosed '[[' conditional expression")
                        self.pos = self.n
                        return _BlockInfo(
                            [],
                            [],
                            cmd_start,
                            len(self.commands),
                            rhs_kind="dbl_bracket",
                            stmt_count=1,
                        )
                    nxt = self.src[self.pos + 1]
                    if nxt == "\n":
                        self.pos += 2
                    else:
                        out_chars.append(nxt)
                        self.pos += 2
                elif ch == "'":
                    self._read_single_quoted(out_chars)
                elif ch == '"':
                    self._read_double_quoted(out_chars)
                elif ch == "$":
                    if self._match_prefix("$'", self.pos) is not None:
                        self.errors.append(
                            "unsupported ANSI-C $'...' quoting in workflow run script"
                        )
                        self.pos = self.n
                        return _BlockInfo(
                            [],
                            [],
                            cmd_start,
                            len(self.commands),
                            rhs_kind="dbl_bracket",
                            stmt_count=1,
                        )
                    if self._match_prefix('$"', self.pos) is not None:
                        self.errors.append(
                            'unsupported locale $"..." quoting in workflow run script'
                        )
                        self.pos = self.n
                        return _BlockInfo(
                            [],
                            [],
                            cmd_start,
                            len(self.commands),
                            rhs_kind="dbl_bracket",
                            stmt_count=1,
                        )
                    if (end_a := self._match_prefix("$((", self.pos)) is not None:
                        self._scan_arith_expansion(end_a)
                        out_chars.append("__ARITH__")
                    elif (end_cmd := self._match_prefix("$(", self.pos)) is not None:
                        self._parse_cmd_subst(end_cmd)
                        out_chars.append("__CMD_SUBST__")
                    elif (end_p := self._match_prefix("${", self.pos)) is not None:
                        start_pe = self.pos
                        self._scan_param_expansion(end_p, in_double_quotes=False)
                        out_chars.append(self.src[start_pe : self.pos].replace("\\\n", ""))
                    else:
                        out_chars.append("$")
                        self.pos += 1
                elif ch == "`":
                    self._parse_backtick_subst(in_double_quotes=False)
                    out_chars.append("__CMD_SUBST__")
                elif after_regex and ch == "(":
                    regex_paren_depth += 1
                    out_chars.append("(")
                    self.pos += 1
                elif after_regex and ch == ")":
                    regex_paren_depth -= 1
                    out_chars.append(")")
                    self.pos += 1
                else:
                    out_chars.append(ch)
                    self.pos += 1
            if after_regex and regex_paren_depth > 0 and not self.errors:
                self.errors.append("unclosed '(' in '[[' regex")
                return _BlockInfo(
                    [], [], cmd_start, len(self.commands), rhs_kind="dbl_bracket", stmt_count=1
                )
            if self.pos == before and not self.errors:
                self.errors.append("unclosed '[[' conditional expression")
                return _BlockInfo(
                    [], [], cmd_start, len(self.commands), rhs_kind="dbl_bracket", stmt_count=1
                )
            tok = "".join(out_chars)
            tokens.append(tok)
            after_regex = tok == "=~"

        if not self.errors:
            self.errors.append("unclosed '[[' conditional expression")
        return _BlockInfo(
            [], [], cmd_start, len(self.commands), rhs_kind="dbl_bracket", stmt_count=1
        )

    def _parse_if(self, after_open: int) -> _BlockInfo:
        cmd_start = len(self.commands)
        terminal_cmds: list[int] = []
        self.pos = after_open
        entry_scope = self._guard_scope
        is_first_branch = True
        try:
            while not self.errors:
                self._guard_scope = "ineligible"
                self._in_cond_depth += 1
                try:
                    cond_info = self._parse_list(stop_tokens=frozenset({"then"}))
                finally:
                    self._in_cond_depth -= 1
                if self.errors:
                    return _BlockInfo(
                        [],
                        [],
                        cmd_start,
                        len(self.commands),
                        rhs_kind="compound_other",
                        stmt_count=1,
                    )
                if not self._consume_reserved_word("then"):
                    self.errors.append("missing 'then' in 'if' statement")
                    return _BlockInfo(
                        [],
                        [],
                        cmd_start,
                        len(self.commands),
                        rhs_kind="compound_other",
                        stmt_count=1,
                    )
                if (
                    is_first_branch
                    and entry_scope == "top"
                    and len(cond_info.direct_cmds) == 1
                    and _is_test_prerelease_not_true(self.commands[cond_info.direct_cmds[0]])
                ):
                    self._guard_scope = "prerelease_then"
                else:
                    self._guard_scope = "ineligible"
                body_info = self._parse_list(stop_tokens=frozenset({"elif", "else", "fi"}))
                if self.errors:
                    return _BlockInfo(
                        [],
                        [],
                        cmd_start,
                        len(self.commands),
                        rhs_kind="compound_other",
                        stmt_count=1,
                    )
                branch_eligible = is_first_branch and entry_scope in ("top", "prerelease_then")
                self.if_branches.append(
                    _IfBranch(
                        condition_cmds=tuple(cond_info.direct_cmds),
                        direct_body_cmds=tuple(body_info.direct_cmds),
                        body_cmd_start=body_info.cmd_start,
                        body_cmd_end=body_info.cmd_end,
                        guard_eligible=branch_eligible,
                    )
                )
                terminal_cmds.extend(body_info.terminal_cmds)
                if self._consume_reserved_word("elif"):
                    is_first_branch = False
                    continue
                if self._consume_reserved_word("else"):
                    self._guard_scope = "ineligible"
                    else_info = self._parse_list(stop_tokens=frozenset({"fi"}))
                    terminal_cmds.extend(else_info.terminal_cmds)
                if not self._consume_reserved_word("fi"):
                    if not self.errors:
                        self.errors.append("unclosed 'if' statement (missing 'fi')")
                    return _BlockInfo(
                        [],
                        [],
                        cmd_start,
                        len(self.commands),
                        rhs_kind="compound_other",
                        stmt_count=1,
                    )
                self._parse_trailing_redirections()
                return _BlockInfo(
                    [],
                    terminal_cmds,
                    cmd_start,
                    len(self.commands),
                    rhs_kind="compound_other",
                    stmt_count=1,
                    terminal_unconditional=False,
                )
            return _BlockInfo(
                [], [], cmd_start, len(self.commands), rhs_kind="compound_other", stmt_count=1
            )
        finally:
            self._guard_scope = entry_scope

    def _parse_for(self, after_open: int) -> _BlockInfo:
        cmd_start = len(self.commands)
        self.pos = after_open
        saved_scope = self._guard_scope
        self._guard_scope = "ineligible"
        try:
            self._skip_horiz_ws()
            if (end_dp := self._match_prefix("((", self.pos)) is not None:
                self.pos = end_dp
                if not self._scan_arith_inner(allow_backtrack=False):
                    return _BlockInfo(
                        [],
                        [],
                        cmd_start,
                        len(self.commands),
                        rhs_kind="compound_other",
                        stmt_count=1,
                    )
                self._skip_horiz_ws_and_comment()
                if self.pos < self.n and self.src[self.pos] == ";":
                    self.pos += 1
                self._skip_newlines()
            else:
                var_word = self._read_word(allow_array_init=False)
                if var_word is None:
                    if not self.errors:
                        self.errors.append("missing loop variable in 'for' loop")
                    return _BlockInfo(
                        [],
                        [],
                        cmd_start,
                        len(self.commands),
                        rhs_kind="compound_other",
                        stmt_count=1,
                    )
                self._skip_newlines()
                if self._consume_reserved_word("in"):
                    while self.pos < self.n and not self.errors:
                        self._skip_horiz_ws_and_comment()
                        if self.pos >= self.n or self.src[self.pos] in ("\n", ";"):
                            break
                        before = self.pos
                        word = self._read_word(allow_array_init=False)
                        if word is None or self.pos == before:
                            if not self.errors:
                                self.errors.append("unexpected token in 'for ... in' list")
                            return _BlockInfo(
                                [],
                                [],
                                cmd_start,
                                len(self.commands),
                                rhs_kind="compound_other",
                                stmt_count=1,
                            )
                    if self.pos < self.n and self.src[self.pos] == ";":
                        self.pos += 1
                    self._skip_newlines()
                else:
                    if self.pos < self.n and self.src[self.pos] == ";":
                        self.pos += 1
                    self._skip_newlines()
            if not self._consume_reserved_word("do"):
                if not self.errors:
                    self.errors.append("missing 'do' in 'for' loop")
                return _BlockInfo(
                    [], [], cmd_start, len(self.commands), rhs_kind="compound_other", stmt_count=1
                )
            body_info = self._parse_list(stop_tokens=frozenset({"done"}))
            if not self.errors and not self._consume_reserved_word("done"):
                self.errors.append("unclosed 'for' loop (missing 'done')")
                return _BlockInfo(
                    [], [], cmd_start, len(self.commands), rhs_kind="compound_other", stmt_count=1
                )
            self._parse_trailing_redirections()
            return _BlockInfo(
                [],
                body_info.terminal_cmds,
                cmd_start,
                len(self.commands),
                rhs_kind="compound_other",
                stmt_count=1,
                terminal_unconditional=False,
            )
        finally:
            self._guard_scope = saved_scope

    def _parse_while_until(self, kw: str, after_open: int) -> _BlockInfo:
        cmd_start = len(self.commands)
        self.pos = after_open
        saved_scope = self._guard_scope
        self._guard_scope = "ineligible"
        try:
            self._in_cond_depth += 1
            try:
                self._parse_list(stop_tokens=frozenset({"do"}))
            finally:
                self._in_cond_depth -= 1
            if self.errors:
                return _BlockInfo(
                    [], [], cmd_start, len(self.commands), rhs_kind="compound_other", stmt_count=1
                )
            if not self._consume_reserved_word("do"):
                self.errors.append(f"missing 'do' in '{kw}' loop")
                return _BlockInfo(
                    [], [], cmd_start, len(self.commands), rhs_kind="compound_other", stmt_count=1
                )
            body_info = self._parse_list(stop_tokens=frozenset({"done"}))
            if not self.errors and not self._consume_reserved_word("done"):
                self.errors.append(f"unclosed '{kw}' loop (missing 'done')")
                return _BlockInfo(
                    [], [], cmd_start, len(self.commands), rhs_kind="compound_other", stmt_count=1
                )
            self._parse_trailing_redirections()
            return _BlockInfo(
                [],
                body_info.terminal_cmds,
                cmd_start,
                len(self.commands),
                rhs_kind="compound_other",
                stmt_count=1,
                terminal_unconditional=False,
            )
        finally:
            self._guard_scope = saved_scope

    def _parse_case(self, after_open: int) -> _BlockInfo:
        cmd_start = len(self.commands)
        terminal_cmds: list[int] = []
        self.pos = after_open
        saved_scope = self._guard_scope
        self._guard_scope = "ineligible"
        try:
            subj = self._read_word(allow_array_init=False)
            if subj is None:
                if not self.errors:
                    self.errors.append("missing subject word in 'case' statement")
                return _BlockInfo(
                    [], [], cmd_start, len(self.commands), rhs_kind="compound_other", stmt_count=1
                )
            self._skip_newlines()
            if not self._consume_reserved_word("in"):
                self.errors.append("missing 'in' in 'case' statement")
                return _BlockInfo(
                    [], [], cmd_start, len(self.commands), rhs_kind="compound_other", stmt_count=1
                )
            while not self.errors:
                self._skip_newlines()
                if self._consume_reserved_word("esac"):
                    self._parse_trailing_redirections()
                    return _BlockInfo(
                        [],
                        terminal_cmds,
                        cmd_start,
                        len(self.commands),
                        rhs_kind="compound_other",
                        stmt_count=1,
                        terminal_unconditional=False,
                    )
                if self.pos >= self.n:
                    self.errors.append("unclosed 'case' statement (missing 'esac')")
                    return _BlockInfo(
                        [],
                        [],
                        cmd_start,
                        len(self.commands),
                        rhs_kind="compound_other",
                        stmt_count=1,
                    )
                if self.src[self.pos] == "(":
                    self.pos += 1
                while not self.errors:
                    self._skip_horiz_ws()
                    pat = self._read_word(allow_array_init=False)
                    if pat is None:
                        if not self.errors:
                            self.errors.append("malformed pattern in 'case' statement")
                        return _BlockInfo(
                            [],
                            [],
                            cmd_start,
                            len(self.commands),
                            rhs_kind="compound_other",
                            stmt_count=1,
                        )
                    self._skip_horiz_ws()
                    if self.pos < self.n and self.src[self.pos] == "|":
                        self.pos += 1
                        continue
                    if self.pos < self.n and self.src[self.pos] == ")":
                        self.pos += 1
                        break
                    self.errors.append("malformed pattern in 'case' statement")
                    return _BlockInfo(
                        [],
                        [],
                        cmd_start,
                        len(self.commands),
                        rhs_kind="compound_other",
                        stmt_count=1,
                    )
                arm_info = self._parse_list(
                    stop_tokens=frozenset({"esac"}),
                    stop_at_case_delim=True,
                )
                terminal_cmds.extend(arm_info.terminal_cmds)
                if self.errors:
                    return _BlockInfo(
                        [],
                        [],
                        cmd_start,
                        len(self.commands),
                        rhs_kind="compound_other",
                        stmt_count=1,
                    )
                self._skip_horiz_ws_and_comment()
                if (end_cd := self._match_case_delim()) is not None:
                    self.pos = end_cd
                elif self._peek_reserved_word() == "esac":
                    continue
                else:
                    self.errors.append("missing ';;' or 'esac' in 'case' arm")
                    return _BlockInfo(
                        [],
                        [],
                        cmd_start,
                        len(self.commands),
                        rhs_kind="compound_other",
                        stmt_count=1,
                    )
            return _BlockInfo(
                [], [], cmd_start, len(self.commands), rhs_kind="compound_other", stmt_count=1
            )
        finally:
            self._guard_scope = saved_scope

    def _parse_subshell(self) -> _BlockInfo:
        cmd_start = len(self.commands)
        self.pos += 1
        saved_scope = self._guard_scope
        self._guard_scope = "ineligible"
        try:
            inner = self._parse_list(stop_tokens=frozenset(), stop_at_rparen=True)
            if self.errors:
                return _BlockInfo(
                    [], [], cmd_start, len(self.commands), rhs_kind="subshell", stmt_count=0
                )
            self._skip_newlines()
            if self.pos >= self.n or self.src[self.pos] != ")":
                self.errors.append("unclosed '(' subshell")
                return _BlockInfo(
                    [], [], cmd_start, len(self.commands), rhs_kind="subshell", stmt_count=0
                )
            self.pos += 1
            self._parse_trailing_redirections()
            return _BlockInfo(
                [],
                inner.terminal_cmds,
                cmd_start,
                len(self.commands),
                rhs_kind="subshell",
                stmt_count=inner.stmt_count,
                terminal_unconditional=inner.terminal_unconditional,
            )
        finally:
            self._guard_scope = saved_scope

    def _parse_brace_group(self, after_open: int) -> _BlockInfo:
        cmd_start = len(self.commands)
        self.pos = after_open
        inner = self._parse_list(stop_tokens=frozenset({"}"}))
        if self.errors:
            return _BlockInfo([], [], cmd_start, len(self.commands), rhs_kind="group", stmt_count=0)
        if not self._consume_reserved_word("}"):
            self.errors.append("unclosed '{' brace group")
            return _BlockInfo([], [], cmd_start, len(self.commands), rhs_kind="group", stmt_count=0)
        self._parse_trailing_redirections()
        return _BlockInfo(
            inner.direct_cmds,
            inner.terminal_cmds,
            cmd_start,
            len(self.commands),
            rhs_kind="group",
            stmt_count=inner.stmt_count,
            terminal_unconditional=inner.terminal_unconditional,
        )

    def _parse_arith_or_subshell(self, after_open: int) -> _BlockInfo:
        cmd_start = len(self.commands)
        snap = self._snapshot()
        self.pos = after_open
        if self._scan_arith_inner(allow_backtrack=True):
            self._parse_trailing_redirections()
            return _BlockInfo(
                [],
                [],
                cmd_start,
                len(self.commands),
                rhs_kind="arith",
                stmt_count=1,
                terminal_unconditional=False,
            )
        if self.errors:
            return _BlockInfo([], [], cmd_start, len(self.commands), rhs_kind="arith", stmt_count=1)
        self._restore(snap)
        return self._parse_subshell()

    def _parse_function_body(self) -> _BlockInfo:
        cmd_start = len(self.commands)
        saved_scope = self._guard_scope
        saved_cond = self._in_cond_depth
        self._guard_scope = "ineligible"
        self._in_cond_depth = 0
        try:
            self._skip_newlines()
            body = self._parse_command(prev_op=None)
            return _BlockInfo(
                [],
                [],
                cmd_start,
                body.cmd_end,
                rhs_kind="compound_other",
                stmt_count=1,
                terminal_unconditional=False,
            )
        finally:
            self._guard_scope = saved_scope
            self._in_cond_depth = saved_cond

    def _parse_command(self, prev_op: str | None) -> _BlockInfo:
        if self.depth >= SHELL_MAX_NESTING_DEPTH:
            self.errors.append("shell script exceeds maximum nesting depth")
            return _BlockInfo([], [], len(self.commands), len(self.commands))
        self.depth += 1
        try:
            self._skip_horiz_ws_and_comment()
            cmd_start = len(self.commands)
            if self.pos >= self.n or self.errors:
                return _BlockInfo([], [], cmd_start, cmd_start)

            if (end_dp := self._match_prefix("((", self.pos)) is not None:
                return self._parse_arith_or_subshell(end_dp)
            if self.src[self.pos] == "(":
                return self._parse_subshell()

            kw_span = self._peek_reserved_word_span()
            if kw_span is not None:
                kw, kw_end = kw_span
                if kw == "{":
                    return self._parse_brace_group(kw_end)
                if kw == "[[":
                    return self._parse_double_bracket(kw_end, prev_op)
                if kw == "if":
                    return self._parse_if(kw_end)
                if kw == "for":
                    return self._parse_for(kw_end)
                if kw in ("while", "until"):
                    return self._parse_while_until(kw, kw_end)
                if kw == "case":
                    return self._parse_case(kw_end)
                if kw == "function":
                    self.pos = kw_end
                    fname = self._read_word(allow_array_init=False)
                    if fname is None:
                        if not self.errors:
                            self.errors.append("missing function name after 'function'")
                        return _BlockInfo([], [], cmd_start, len(self.commands))
                    self._skip_horiz_ws()
                    if self.pos < self.n and self.src[self.pos] == "(":
                        self.pos += 1
                        self._skip_horiz_ws()
                        if self.pos >= self.n or self.src[self.pos] != ")":
                            self.errors.append("malformed function header '()'")
                            return _BlockInfo([], [], cmd_start, len(self.commands))
                        self.pos += 1
                    return self._parse_function_body()

            words: list[str] = []
            first_word_quoted = False
            assignments: list[str] = []
            redirs: list[_ShellRedirection] = []
            while self.pos < self.n and not self.errors:
                self._skip_horiz_ws_and_comment()
                if self.pos >= self.n:
                    break
                ch = self.src[self.pos]
                if ch in ("\n", ";", "&", "|", ")"):
                    if ch == "&" and (
                        self._match_prefix("&>", self.pos) is not None
                        or self._match_prefix("&>>", self.pos) is not None
                    ):
                        pass
                    else:
                        break
                if ch == "(":
                    if (
                        len(words) == 1
                        and not first_word_quoted
                        and not assignments
                        and not redirs
                        and SHELL_FUNC_NAME_RE.match(words[0])
                    ):
                        scan = self.pos + 1
                        while scan < self.n:
                            if self.src[scan] in (" ", "\t"):
                                scan += 1
                            elif (
                                self.src[scan] == "\\"
                                and scan + 1 < self.n
                                and self.src[scan + 1] == "\n"
                            ):
                                scan += 2
                            else:
                                break
                        if scan < self.n and self.src[scan] == ")":
                            self.pos = scan + 1
                            return self._parse_function_body()
                    self.errors.append(
                        f"unexpected '(' in shell command near {self.src[self.pos : self.pos + 16]!r}"
                    )
                    return _BlockInfo([], [], cmd_start, len(self.commands))

                before = self.pos
                redir = self._try_parse_redirection()
                if redir is not None:
                    redirs.append(redir)
                    continue
                if self.errors:
                    return _BlockInfo([], [], cmd_start, len(self.commands))
                word = self._read_word(allow_array_init=(not words))
                if word is None:
                    if self.pos == before:
                        break
                    return _BlockInfo([], [], cmd_start, len(self.commands))
                if not words and word.is_assignment:
                    assignments.append(word.text)
                else:
                    if not words:
                        first_word_quoted = word.quoted or word.has_subst
                    words.append(word.text)

            if not words and not assignments and not redirs:
                return _BlockInfo(
                    [],
                    [],
                    cmd_start,
                    len(self.commands),
                    rhs_kind="empty",
                    stmt_count=0,
                    terminal_unconditional=False,
                )
            idx = len(self.commands)
            self.commands.append(
                _ShellCommand(
                    words=tuple(words),
                    assignments=tuple(assignments),
                    redirections=tuple(redirs),
                    prev_op=prev_op,
                )
            )
            return _BlockInfo(
                [idx],
                [idx],
                cmd_start,
                len(self.commands),
                rhs_kind="simple",
                stmt_count=1,
                terminal_unconditional=True,
            )
        finally:
            self.depth -= 1

    def _parse_pipeline(self, prev_op: str | None) -> _BlockInfo:
        self._skip_horiz_ws_and_comment()
        cmd_start = len(self.commands)
        if_start = len(self.if_branches)
        and_start = len(self.and_chains)
        negated = False
        is_coproc = False
        while not self.errors:
            kw_span = self._peek_reserved_word_span()
            if kw_span is None:
                break
            kw, kw_end = kw_span
            if kw == "!":
                self.pos = kw_end
                negated = not negated
                self._skip_horiz_ws_and_comment()
            elif kw == "time":
                time_snap = self._snapshot()
                self.pos = kw_end
                self._skip_horiz_ws_and_comment()
                if (end_p := self._match_prefix("-p", self.pos)) is not None and (
                    self._is_word_boundary(end_p)
                ):
                    self.pos = end_p
                    self._skip_horiz_ws_and_comment()
                if (end_dd := self._match_prefix("--", self.pos)) is not None and (
                    self._is_word_boundary(end_dd)
                ):
                    self.pos = end_dd
                    self._skip_horiz_ws_and_comment()
                elif self.pos < self.n and self.src[self.pos] == "-":
                    self._restore(time_snap)
                    break
            elif kw == "coproc":
                is_coproc = True
                self.pos = kw_end
                self._skip_horiz_ws_and_comment()
                name_snap = self._snapshot()
                name_span = self._peek_reserved_word_span()
                if name_span is not None and name_span[0] not in (
                    "{",
                    "[[",
                    "if",
                    "for",
                    "while",
                    "until",
                    "case",
                ):
                    self.pos = name_span[1]
                    self._skip_horiz_ws_and_comment()
                    next_kw = self._peek_reserved_word()
                    if not (
                        (self.pos < self.n and self.src[self.pos] == "(")
                        or next_kw in ("{", "[[", "if", "for", "while", "until", "case")
                    ):
                        self._restore(name_snap)
            else:
                break

        saved_scope = self._guard_scope
        if is_coproc:
            self._guard_scope = "ineligible"
        try:
            first = self._parse_command(prev_op)
        finally:
            self._guard_scope = saved_scope
        if self.errors:
            return _BlockInfo([], [], cmd_start, len(self.commands))
        last = first
        direct_cmds = list(first.direct_cmds)
        is_piped = False
        while not self.errors:
            self._skip_horiz_ws_and_comment()
            pipe_op: str | None = None
            after_pipe = self.pos
            if (end_pe := self._match_prefix("|&", self.pos)) is not None:
                pipe_op, after_pipe = "|&", end_pe
            elif (
                self.pos < self.n
                and self.src[self.pos] == "|"
                and self._match_prefix("||", self.pos) is None
            ):
                pipe_op, after_pipe = "|", self.pos + 1
            if pipe_op is None:
                break
            is_piped = True
            self.pos = after_pipe
            self._skip_newlines()
            before = self.pos
            saved_pipe_scope = self._guard_scope
            self._guard_scope = "ineligible"
            try:
                stage = self._parse_command(pipe_op)
            finally:
                self._guard_scope = saved_pipe_scope
            if self.pos == before and not self.errors:
                self.errors.append(f"missing command after {pipe_op!r} operator")
                return _BlockInfo([], [], cmd_start, len(self.commands))
            last = stage

        if is_piped:
            self._mark_piped(cmd_start, len(self.commands))
            self._strip_guard_eligibility(if_start, and_start)
            direct_cmds = []
        if is_coproc:
            self._strip_guard_eligibility(if_start, and_start)
            direct_cmds = []
        if negated:
            self._mark_negated(last.terminal_cmds)
            self._strip_guard_eligibility(if_start, and_start)

        rhs_kind = "coproc" if is_coproc else ("pipeline" if is_piped else first.rhs_kind)
        stmt_count = 1 if (is_coproc or is_piped) else first.stmt_count
        term_uncond = False if is_coproc else last.terminal_unconditional
        term_cmds = [] if is_coproc else last.terminal_cmds
        return _BlockInfo(
            direct_cmds,
            term_cmds,
            cmd_start,
            len(self.commands),
            rhs_kind=rhs_kind,
            stmt_count=stmt_count,
            terminal_unconditional=term_uncond,
            negated=negated,
            piped=is_piped,
        )

    def _parse_and_or(self, prev_op: str | None) -> _BlockInfo:
        cmd_start = len(self.commands)
        entry_scope = self._guard_scope
        first = self._parse_pipeline(prev_op)
        if self.errors:
            return _BlockInfo([], [], cmd_start, len(self.commands))
        direct_cmds = list(first.direct_cmds)
        terminal_cmds = list(first.terminal_cmds)
        terminal_unconditional = first.terminal_unconditional
        and_chain: list[int] = list(first.direct_cmds) if len(first.direct_cmds) == 1 else []
        and_chain_eligible = (
            entry_scope in ("top", "prerelease_then")
            and prev_op in (None, "\n", ";")
            and not first.piped
        )

        while not self.errors:
            self._skip_horiz_ws_and_comment()
            if (end_op := self._match_prefix("&&", self.pos)) is not None:
                op = "&&"
            elif (end_op := self._match_prefix("||", self.pos)) is not None:
                op = "||"
            else:
                break
            self.pos = end_op
            self._skip_newlines()
            before = self.pos
            saved_scope = self._guard_scope
            self._guard_scope = "ineligible"
            try:
                rhs = self._parse_pipeline(op)
            finally:
                self._guard_scope = saved_scope
            if self.pos == before and not self.errors:
                self.errors.append(f"missing command after {op!r} operator")
                return _BlockInfo([], [], cmd_start, len(self.commands))
            if op == "||":
                self._mark_or_fallback(rhs)
                self.or_fallbacks.append(
                    _OrFallback(
                        cmd_start=rhs.cmd_start,
                        cmd_end=rhs.cmd_end,
                        terminal_cmds=tuple(rhs.terminal_cmds),
                        in_condition=(self._in_cond_depth > 0),
                        negated=rhs.negated,
                        piped=rhs.piped,
                        rhs_kind=rhs.rhs_kind,
                        stmt_count=rhs.stmt_count,
                        terminal_unconditional=rhs.terminal_unconditional,
                    )
                )
                if len(and_chain) >= 2:
                    self.and_chains.append(
                        _AndChain(cmds=tuple(and_chain), guard_eligible=and_chain_eligible)
                    )
                and_chain = list(rhs.direct_cmds) if len(rhs.direct_cmds) == 1 else []
                and_chain_eligible = False
                terminal_cmds.extend(rhs.terminal_cmds)
                terminal_unconditional = terminal_unconditional and rhs.terminal_unconditional
            else:
                if and_chain and len(rhs.direct_cmds) == 1 and not rhs.piped:
                    and_chain.append(rhs.direct_cmds[0])
                else:
                    if len(and_chain) >= 2:
                        self.and_chains.append(
                            _AndChain(cmds=tuple(and_chain), guard_eligible=and_chain_eligible)
                        )
                    and_chain = []
                    and_chain_eligible = False
                terminal_cmds = list(rhs.terminal_cmds)
                terminal_unconditional = rhs.terminal_unconditional
            direct_cmds.extend(rhs.direct_cmds)

        if len(and_chain) >= 2:
            self.and_chains.append(
                _AndChain(cmds=tuple(and_chain), guard_eligible=and_chain_eligible)
            )
        return _BlockInfo(
            direct_cmds,
            terminal_cmds,
            cmd_start,
            len(self.commands),
            rhs_kind=first.rhs_kind,
            stmt_count=1,
            terminal_unconditional=terminal_unconditional,
            negated=first.negated,
            piped=first.piped,
        )

    def _parse_list(
        self,
        *,
        stop_tokens: frozenset[str],
        stop_at_rparen: bool = False,
        stop_at_case_delim: bool = False,
    ) -> _BlockInfo:
        cmd_start = len(self.commands)
        direct_cmds: list[int] = []
        terminal_cmds: list[int] = []
        terminal_unconditional = False
        stmt_count = 0
        prev_op: str | None = None
        entry_scope = self._guard_scope
        terminated = False

        try:
            while not self.errors:
                self._skip_newlines()
                if self.pos >= self.n or self.errors:
                    break
                if stop_at_rparen and self.src[self.pos] == ")":
                    break
                if stop_at_case_delim and self._match_case_delim() is not None:
                    break
                kw = self._peek_reserved_word()
                if kw is not None and kw in stop_tokens:
                    break
                if kw in ("then", "elif", "else", "fi", "do", "done", "esac", "}"):
                    self.errors.append(f"unexpected reserved word {kw!r} in shell script")
                    break
                if self.src[self.pos] == ")":
                    self.errors.append("unmatched ')' in shell script")
                    break
                if self._match_case_delim() is not None:
                    self.errors.append("unexpected case terminator in shell script")
                    break
                if (
                    self._match_prefix("&&", self.pos) is not None
                    or self._match_prefix("||", self.pos) is not None
                    or self._match_prefix("|&", self.pos) is not None
                    or self.src[self.pos] in (";", "|", "&")
                ):
                    if (
                        self._match_prefix("&>", self.pos) is not None
                        or self._match_prefix("&>>", self.pos) is not None
                    ):
                        pass
                    else:
                        snippet = self.src[self.pos : self.pos + 2]
                        self.errors.append(f"unexpected shell operator {snippet!r}")
                        break

                if terminated:
                    self._guard_scope = "ineligible"
                if_start = len(self.if_branches)
                and_start = len(self.and_chains)
                before = self.pos
                item = self._parse_and_or(prev_op)
                if self.errors:
                    break
                if self.pos == before:
                    snippet = self.src[self.pos : self.pos + 20]
                    self.errors.append(f"unexpected shell token near {snippet!r}")
                    break
                stmt_count += 1

                self._skip_horiz_ws_and_comment()
                is_background = (
                    self.pos < self.n
                    and self.src[self.pos] == "&"
                    and self._match_prefix("&&", self.pos) is None
                    and self._match_prefix("&>", self.pos) is None
                    and self._match_prefix("&>>", self.pos) is None
                )
                if is_background:
                    self._strip_guard_eligibility(if_start, and_start)
                    terminal_cmds = []
                    terminal_unconditional = False
                else:
                    direct_cmds.extend(item.direct_cmds)
                    terminal_cmds = list(item.terminal_cmds)
                    terminal_unconditional = item.terminal_unconditional
                    if any(
                        self.commands[cidx].prev_op in (None, "\n", ";")
                        and _is_unconditional_terminating_cmd(self.commands[cidx])
                        for cidx in item.direct_cmds
                    ):
                        terminated = True

                if self.pos >= self.n:
                    break
                if stop_at_rparen and self.src[self.pos] == ")":
                    break
                if stop_at_case_delim and self._match_case_delim() is not None:
                    break
                if self._match_case_delim() is not None:
                    self.errors.append("unexpected case terminator in shell script")
                    break
                if self.src[self.pos] == ";":
                    self.pos += 1
                    prev_op = ";"
                elif is_background:
                    self.pos += 1
                    prev_op = "&"
                elif self.src[self.pos] == "\n":
                    self.pos += 1
                    self._drain_pending_heredocs()
                    prev_op = "\n"
                else:
                    next_kw = self._peek_reserved_word()
                    if next_kw is not None and next_kw in stop_tokens:
                        break
                    if self.src[self.pos] == ")":
                        self.errors.append("unmatched ')' in shell script")
                    else:
                        snippet = self.src[self.pos : self.pos + 20]
                        self.errors.append(f"unexpected shell token near {snippet!r}")
                    break

            return _BlockInfo(
                direct_cmds,
                terminal_cmds,
                cmd_start,
                len(self.commands),
                stmt_count=stmt_count,
                terminal_unconditional=terminal_unconditional,
            )
        finally:
            self._guard_scope = entry_scope


def _parse_shell_script_detail(script: str) -> _ParsedShellScript:
    """Parse a workflow shell script with the single unified recursive-descent parser."""
    return _ShellParser(script).parse()


def _parse_shell_script(script: str) -> tuple[list[_ShellCommand], list[str]]:
    """Parse a workflow shell script into structured commands and fail-closed errors."""
    parsed = _parse_shell_script_detail(script)
    return list(parsed.commands), list(parsed.errors)


def _strip_heredocs_and_comments(script: str) -> tuple[str, list[str]]:
    """Return active (non-comment, non-heredoc) source and parse errors via the unified parser."""
    parsed = _parse_shell_script_detail(script)
    return parsed.active_source, list(parsed.errors)


def _skip_wrapper_options(
    tokens: list[str],
    idx: int,
    *,
    short_arg_opts: frozenset[str] = frozenset(),
    long_arg_opts: frozenset[str] = frozenset(),
    allow_env_assigns: bool = False,
    allow_bare_dash_flag: bool = False,
    fail_short_opts: frozenset[str] = frozenset(),
    fail_long_opts: frozenset[str] = frozenset(),
    wrapper_name: str = "",
    extra_errors: list[str] | None = None,
) -> int:
    """Advance past wrapper options (including separate option arguments) to wrapped command."""
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if tok == "--":
            idx += 1
            break
        if allow_env_assigns and ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue
        if tok == "-":
            if allow_bare_dash_flag:
                idx += 1
                continue
            break
        if not tok.startswith("-"):
            break
        if tok.startswith("--"):
            opt_name = tok.split("=", 1)[0]
            if opt_name in fail_long_opts and extra_errors is not None:
                extra_errors.append(
                    f"prohibited {wrapper_name} {opt_name} option in workflow run script"
                )
            if "=" not in tok and opt_name in long_arg_opts:
                idx = min(idx + 2, n)
            else:
                idx += 1
            continue
        consumed_extra = False
        for pos in range(1, len(tok)):
            ch = tok[pos]
            if ch in fail_short_opts and extra_errors is not None:
                extra_errors.append(
                    f"prohibited {wrapper_name} -{ch} option in workflow run script"
                )
            if ch in short_arg_opts:
                if pos + 1 == len(tok):
                    idx = min(idx + 2, n)
                    consumed_extra = True
                break
        if not consumed_extra:
            idx += 1
    if allow_env_assigns:
        while idx < n and ENV_ASSIGN_RE.match(tokens[idx]):
            idx += 1
    return idx


def _wrapper_has_flag(
    tokens: list[str],
    start_idx: int,
    *,
    short_flags: frozenset[str] = frozenset(),
    long_flags: frozenset[str] = frozenset(),
    short_arg_opts: frozenset[str] = frozenset(),
    long_arg_opts: frozenset[str] = frozenset(),
) -> bool:
    """Return True if a wrapper receives any short_flags/long_flags before '--' or command."""
    idx = start_idx
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if tok in ("--", "-") or not tok.startswith("-"):
            return False
        if tok.startswith("--"):
            opt_name = tok.split("=", 1)[0]
            if opt_name in long_flags:
                return True
            if "=" not in tok and opt_name in long_arg_opts:
                idx = min(idx + 2, n)
            else:
                idx += 1
            continue
        consumed_extra = False
        for pos in range(1, len(tok)):
            ch = tok[pos]
            if ch in short_flags:
                return True
            if ch in short_arg_opts:
                if pos + 1 == len(tok):
                    idx = min(idx + 2, n)
                    consumed_extra = True
                break
        if not consumed_extra:
            idx += 1
    return False


def _chrt_requires_priority(tokens: list[str], start_idx: int) -> bool:
    """Return True if chrt's active policy requires a priority positional argument."""
    short_arg_opts = frozenset({"T", "P", "D"})
    long_arg_opts = frozenset({"--sched-runtime", "--sched-period", "--sched-deadline"})
    optional_prio_short = frozenset({"b", "d", "e", "i", "o"})
    required_prio_short = frozenset({"f", "r"})
    optional_prio_long = frozenset({"--batch", "--deadline", "--ext", "--idle", "--other"})
    required_prio_long = frozenset({"--fifo", "--rr"})
    requires_prio = True
    idx = start_idx
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if tok in ("--", "-") or not tok.startswith("-"):
            break
        if tok.startswith("--"):
            opt_name = tok.split("=", 1)[0]
            if opt_name in optional_prio_long:
                requires_prio = False
            elif opt_name in required_prio_long:
                requires_prio = True
            if "=" not in tok and opt_name in long_arg_opts:
                idx = min(idx + 2, n)
            else:
                idx += 1
            continue
        consumed_extra = False
        for pos in range(1, len(tok)):
            ch = tok[pos]
            if ch in optional_prio_short:
                requires_prio = False
            elif ch in required_prio_short:
                requires_prio = True
            if ch in short_arg_opts:
                if pos + 1 == len(tok):
                    idx = min(idx + 2, n)
                    consumed_extra = True
                break
        if not consumed_extra:
            idx += 1
    return requires_prio


def _shell_has_dash_c_flag(args: list[str]) -> bool:
    """Return True if a POSIX shell receives -c/+c (including clustered short flags)."""
    idx = 0
    n = len(args)
    while idx < n:
        tok = args[idx]
        if tok in ("--", "-", "+") or not tok.startswith(("-", "+")):
            return False
        if tok.startswith("--"):
            opt_name = tok.split("=", 1)[0]
            if "=" not in tok and opt_name in ("--rcfile", "--init-file"):
                idx += 2
            else:
                idx += 1
            continue
        extra_args = 0
        for ch in tok[1:]:
            if ch == "c":
                return True
            if ch in ("o", "O"):
                extra_args += 1
        idx += 1 + extra_args
    return False


def _command_has_lookup_flag(tokens: list[str], start_idx: int) -> bool:
    """Return True if 'command' receives -v or -V before '--' or command word."""
    for tok in tokens[start_idx:]:
        if tok == "--" or not tok.startswith("-") or tok == "-":
            return False
        if tok.startswith("--"):
            continue
        if "v" in tok[1:] or "V" in tok[1:]:
            return True
    return False


def _unwrap_command_tokens(
    tokens: list[str],
    extra_errors: list[str] | None = None,
) -> list[str]:
    """Unwrap leading VAR=VAL assignments and command wrappers with option-argument arities."""
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue
        base = tok.rsplit("/", 1)[-1].lower()
        if base == "builtin":
            idx = _skip_wrapper_options(tokens, idx + 1)
            continue
        if base == "command":
            if _command_has_lookup_flag(tokens, idx + 1):
                break
            idx = _skip_wrapper_options(tokens, idx + 1)
            continue
        if base == "exec":
            idx = _skip_wrapper_options(
                tokens,
                idx + 1,
                short_arg_opts=frozenset({"a"}),
            )
            continue
        if base == "nohup":
            idx = _skip_wrapper_options(tokens, idx + 1)
            continue
        if base == "env":
            idx = _skip_wrapper_options(
                tokens,
                idx + 1,
                short_arg_opts=frozenset({"u", "C", "a", "P", "S"}),
                long_arg_opts=frozenset({"--unset", "--chdir", "--argv0", "--split-string"}),
                allow_env_assigns=True,
                allow_bare_dash_flag=True,
                fail_short_opts=frozenset({"S"}),
                fail_long_opts=frozenset({"--split-string"}),
                wrapper_name="env",
                extra_errors=extra_errors,
            )
            continue
        if base == "nice":
            idx = _skip_wrapper_options(
                tokens,
                idx + 1,
                short_arg_opts=frozenset({"n"}),
                long_arg_opts=frozenset({"--adjustment"}),
            )
            continue
        if base == "sudo":
            idx = _skip_wrapper_options(
                tokens,
                idx + 1,
                short_arg_opts=frozenset(
                    {"u", "g", "C", "h", "p", "r", "t", "U", "T", "D", "R", "d"}
                ),
                long_arg_opts=frozenset(
                    {
                        "--user",
                        "--group",
                        "--close-from",
                        "--host",
                        "--prompt",
                        "--role",
                        "--type",
                        "--other-user",
                        "--command-timeout",
                        "--chdir",
                        "--chroot",
                    }
                ),
                allow_env_assigns=True,
            )
            continue
        if base == "timeout":
            idx = _skip_wrapper_options(
                tokens,
                idx + 1,
                short_arg_opts=frozenset({"k", "s"}),
                long_arg_opts=frozenset({"--kill-after", "--signal"}),
            )
            if idx < n:
                idx += 1
            continue
        if base == "stdbuf":
            idx = _skip_wrapper_options(
                tokens,
                idx + 1,
                short_arg_opts=frozenset({"i", "o", "e"}),
                long_arg_opts=frozenset({"--input", "--output", "--error"}),
            )
            continue
        if base == "time":
            idx = _skip_wrapper_options(
                tokens,
                idx + 1,
                short_arg_opts=frozenset({"f", "o"}),
                long_arg_opts=frozenset({"--format", "--output"}),
            )
            continue
        if base == "setsid":
            idx = _skip_wrapper_options(tokens, idx + 1)
            continue
        if base == "ionice":
            ionice_short_arg = frozenset({"c", "n", "p", "P", "u"})
            ionice_long_arg = frozenset(
                {"--class", "--classdata", "--pid", "--pgid", "--uid"}
            )
            if _wrapper_has_flag(
                tokens,
                idx + 1,
                short_flags=frozenset({"p", "P", "u"}),
                long_flags=frozenset({"--pid", "--pgid", "--uid"}),
                short_arg_opts=ionice_short_arg,
                long_arg_opts=ionice_long_arg,
            ):
                break
            idx = _skip_wrapper_options(
                tokens,
                idx + 1,
                short_arg_opts=ionice_short_arg,
                long_arg_opts=ionice_long_arg,
            )
            continue
        if base == "taskset":
            if _wrapper_has_flag(
                tokens,
                idx + 1,
                short_flags=frozenset({"p"}),
                long_flags=frozenset({"--pid"}),
            ):
                break
            idx = _skip_wrapper_options(tokens, idx + 1)
            if idx < n:
                idx += 1
            continue
        if base == "chrt":
            chrt_short_arg = frozenset({"T", "P", "D"})
            chrt_long_arg = frozenset(
                {"--sched-runtime", "--sched-period", "--sched-deadline"}
            )
            if _wrapper_has_flag(
                tokens,
                idx + 1,
                short_flags=frozenset({"p"}),
                long_flags=frozenset({"--pid"}),
                short_arg_opts=chrt_short_arg,
                long_arg_opts=chrt_long_arg,
            ):
                break
            req_prio = _chrt_requires_priority(tokens, idx + 1)
            idx = _skip_wrapper_options(
                tokens,
                idx + 1,
                short_arg_opts=chrt_short_arg,
                long_arg_opts=chrt_long_arg,
            )
            if idx < n and (
                req_prio or (tokens[idx].isascii() and tokens[idx].isdigit())
            ):
                idx += 1
            continue
        if base == "unshare":
            idx = _skip_wrapper_options(
                tokens,
                idx + 1,
                short_arg_opts=frozenset({"l", "R", "w", "S", "G"}),
                long_arg_opts=frozenset(
                    {
                        "--load-interp",
                        "--propagation",
                        "--root",
                        "--wd",
                        "--setuid",
                        "--setgid",
                        "--map-user",
                        "--map-group",
                        "--map-users",
                        "--map-groups",
                        "--owner",
                        "--setgroups",
                        "--monotonic",
                        "--boottime",
                    }
                ),
            )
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


def _classify_exit_or_return_args(args: list[str]) -> tuple[str, str | None]:
    """Classify exit/return arguments into ('bare'|'zero'|'nonzero'|'invalid', display_arg)."""
    rem = args[1:] if args and args[0] == "--" else args
    if not rem:
        return "bare", None
    if len(rem) > 1:
        return "invalid", " ".join(rem)
    raw = rem[0]
    stripped = raw.strip(" \t\r\n\v\f")
    if not DEC_INT_RE.match(stripped):
        return "invalid", raw
    if int(stripped, 10) % 256 == 0:
        return "zero", stripped
    return "nonzero", stripped


def _is_exec_command_replacement(words: tuple[str, ...]) -> bool:
    """Return True when raw command words invoke 'exec <cmd>' rather than bare redirection."""
    idx = 0
    n = len(words)
    word_list = list(words)
    while idx < n and ENV_ASSIGN_RE.match(words[idx]):
        idx += 1
    while idx < n:
        base = words[idx].rsplit("/", 1)[-1].lower()
        if base == "builtin":
            idx = _skip_wrapper_options(word_list, idx + 1)
            continue
        if base == "command" and not _command_has_lookup_flag(word_list, idx + 1):
            idx = _skip_wrapper_options(word_list, idx + 1)
            continue
        if base == "exec":
            after = _skip_wrapper_options(
                word_list, idx + 1, short_arg_opts=frozenset({"a"})
            )
            return after < n
        return False
    return False


def _is_unconditional_terminating_cmd(cmd: _ShellCommand) -> bool:
    if cmd.is_dbl_bracket or cmd.piped or not cmd.words:
        return False
    if _is_exec_command_replacement(cmd.words):
        return True
    unwrapped = _unwrap_command_tokens(list(cmd.words))
    if not unwrapped:
        return False
    exe_norm, _ = _normalize_exe_name(unwrapped[0])
    return exe_norm in ("exit", "return")


def _is_prior_guard_disqualifier(cmd: _ShellCommand) -> bool:
    """Return True if a command before exit 1 in a guard body may exit 0, return, or exec."""
    if cmd.is_dbl_bracket or not cmd.words:
        return False
    if _is_exec_command_replacement(cmd.words):
        return True
    unwrapped = _unwrap_command_tokens(list(cmd.words))
    if not unwrapped:
        return False
    exe_norm, _ = _normalize_exe_name(unwrapped[0])
    if exe_norm in ("return", "trap", "eval", "source", "."):
        return True
    if exe_norm == "exit":
        kind, _ = _classify_exit_or_return_args(unwrapped[1:])
        return kind != "nonzero"
    return False


def _is_nonzero_exit_cmd(cmd: _ShellCommand) -> bool:
    if cmd.is_dbl_bracket or cmd.negated or cmd.piped or not cmd.words:
        return False
    unwrapped = _unwrap_command_tokens(list(cmd.words))
    if not unwrapped:
        return False
    exe_norm, _ = _normalize_exe_name(unwrapped[0])
    if exe_norm != "exit":
        return False
    kind, _ = _classify_exit_or_return_args(unwrapped[1:])
    return kind == "nonzero"


def _parsed_mentions_text(parsed: _ParsedShellScript, needle: str) -> bool:
    for cmd in parsed.commands:
        if any(needle in w for w in cmd.words):
            return True
        if any(needle in a for a in cmd.assignments):
            return True
        if any(needle in r.target for r in cmd.redirections):
            return True
    return False


def _audit_or_fallback(
    prefix: str,
    parsed: _ParsedShellScript,
    fb: _OrFallback,
) -> list[str]:
    errors: list[str] = []
    term_set = set(fb.terminal_cmds)

    for idx in range(fb.cmd_start, fb.cmd_end):
        if idx in term_set:
            continue
        cmd_obj = parsed.commands[idx]
        if cmd_obj.is_dbl_bracket or not cmd_obj.words:
            continue
        if not fb.in_condition and _is_exec_command_replacement(cmd_obj.words):
            errors.append(
                f"{prefix}: prohibited 'exec' in '||' fallback before terminal exit"
            )
            continue
        unwrapped = _unwrap_command_tokens(list(cmd_obj.words))
        if not unwrapped:
            continue
        exe_norm, _ = _normalize_exe_name(unwrapped[0])
        if not fb.in_condition and exe_norm in ("trap", "eval", "source", "."):
            errors.append(
                f"{prefix}: prohibited '{exe_norm}' in '||' fallback before terminal exit"
            )
            continue
        if exe_norm in ("exit", "return"):
            kind, disp = _classify_exit_or_return_args(unwrapped[1:])
            if kind == "zero":
                errors.append(
                    f"{prefix}: prohibited '|| {exe_norm} {disp}' error suppression"
                )
            elif not fb.in_condition and kind != "nonzero":
                errors.append(
                    f"{prefix}: prohibited '|| {exe_norm}' with non-nonzero status "
                    f"before terminal exit"
                )

    if fb.in_condition:
        for tidx in fb.terminal_cmds:
            tcmd = parsed.commands[tidx]
            if tcmd.is_dbl_bracket or not tcmd.words:
                continue
            unwrapped = _unwrap_command_tokens(list(tcmd.words))
            if not unwrapped:
                continue
            exe_norm, _ = _normalize_exe_name(unwrapped[0])
            if exe_norm in ("true", ":"):
                errors.append(f"{prefix}: prohibited '|| {exe_norm}' error suppression")
            elif (tcmd.negated or fb.negated) and exe_norm == "false":
                errors.append(f"{prefix}: prohibited '|| ! false' error suppression")
            elif exe_norm in ("exit", "return"):
                kind, disp = _classify_exit_or_return_args(unwrapped[1:])
                if kind == "zero":
                    errors.append(
                        f"{prefix}: prohibited '|| {exe_norm} {disp}' error suppression"
                    )
        return errors

    if fb.piped:
        errors.append(
            f"{prefix}: prohibited piped '||' fallback "
            f"(only unpiped non-zero exit/return, false, or sole bare exit is allowed)"
        )
        return errors

    if fb.rhs_kind not in ("simple", "group", "subshell"):
        errors.append(
            f"{prefix}: prohibited '||' fallback ({fb.rhs_kind}) "
            f"(closed allowlist permits only non-zero exit/return, false, or sole bare exit)"
        )
        return errors

    if not fb.terminal_cmds or not fb.terminal_unconditional:
        errors.append(
            f"{prefix}: prohibited non-terminating '||' fallback "
            f"(must end unconditionally with non-zero exit/return, false, or sole bare exit)"
        )
        return errors

    sole_command_rhs = (
        fb.stmt_count == 1
        and fb.cmd_end - fb.cmd_start == 1
        and len(fb.terminal_cmds) == 1
    )

    for tidx in fb.terminal_cmds:
        tcmd = parsed.commands[tidx]
        if tcmd.is_dbl_bracket:
            errors.append(f"{prefix}: prohibited '|| [[ ... ]]' error suppression")
            continue
        if not tcmd.words:
            errors.append(
                f"{prefix}: prohibited '|| <assignment/redirection>' error suppression"
            )
            continue
        if tcmd.piped:
            errors.append(f"{prefix}: prohibited piped terminal command in '||' fallback")
            continue
        unwrapped = _unwrap_command_tokens(list(tcmd.words))
        if not unwrapped:
            errors.append(f"{prefix}: prohibited empty command in '||' fallback")
            continue
        exe_norm, _ = _normalize_exe_name(unwrapped[0])
        is_neg = tcmd.negated or fb.negated

        if exe_norm in ("true", ":"):
            errors.append(f"{prefix}: prohibited '|| {exe_norm}' error suppression")
            continue
        if is_neg and exe_norm == "false":
            errors.append(f"{prefix}: prohibited '|| ! false' error suppression")
            continue
        if is_neg:
            errors.append(
                f"{prefix}: prohibited negated '||' fallback '! {' '.join(unwrapped)}'"
            )
            continue
        if exe_norm == "false":
            continue
        if exe_norm in ("exit", "return"):
            kind, disp = _classify_exit_or_return_args(unwrapped[1:])
            if kind == "nonzero":
                continue
            if kind == "zero":
                errors.append(
                    f"{prefix}: prohibited '|| {exe_norm} {disp}' error suppression"
                )
                continue
            if (
                kind == "bare"
                and exe_norm == "exit"
                and sole_command_rhs
                and not tcmd.assignments
            ):
                continue
            errors.append(
                f"{prefix}: prohibited '|| {exe_norm}' fallback "
                f"(must pass explicit non-zero integer or be sole-command bare exit)"
            )
            continue
        errors.append(
            f"{prefix}: prohibited '|| {exe_norm}' fallback "
            f"(closed allowlist permits only non-zero exit/return, false, or sole bare exit)"
        )
    return errors


def _audit_parsed_shell_script(prefix: str, parsed: _ParsedShellScript) -> list[str]:
    errors: list[str] = []
    for perr in parsed.errors:
        errors.append(f"{prefix}: {perr}")

    for fb in parsed.or_fallbacks:
        errors.extend(_audit_or_fallback(prefix, parsed, fb))

    for shell_cmd in parsed.commands:
        if shell_cmd.is_dbl_bracket or not shell_cmd.words:
            continue
        wrapper_errs: list[str] = []
        cmd = _unwrap_command_tokens(list(shell_cmd.words), extra_errors=wrapper_errs)
        for werr in wrapper_errs:
            errors.append(f"{prefix}: {werr}")
        if not cmd:
            continue

        exe_norm, _ = _normalize_exe_name(cmd[0])
        if exe_norm == "eval":
            errors.append(
                f"{prefix}: prohibited dynamic shell execution 'eval' in workflow run script"
            )
        elif exe_norm in ("source", "."):
            errors.append(
                f"{prefix}: prohibited dynamic shell sourcing {exe_norm!r} "
                f"in workflow run script"
            )
        elif exe_norm in SHELL_INTERPRETER_EXES and _shell_has_dash_c_flag(cmd[1:]):
            errors.append(
                f"{prefix}: prohibited dynamic shell invocation '{exe_norm} -c' "
                f"in workflow run script"
            )
        if exe_norm in ("command", "which"):
            for arg in cmd[1:]:
                arg_norm, _ = _normalize_exe_name(arg)
                if arg_norm == "py" or arg_norm.startswith("python"):
                    errors.append(
                        f"{prefix}: prohibited dynamic python lookup {' '.join(cmd)!r} "
                        f"(bind steps.<id>.outputs.python-path via env)"
                    )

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


def _audit_run_script(rel: str, job_id: str, step_label: str, script: str) -> list[str]:
    prefix = f"{rel} ({job_id} -> {step_label})"
    parsed = _parse_shell_script_detail(script)
    errors = _audit_parsed_shell_script(prefix, parsed)
    if parsed.saw_dq_param_squote:
        bash_parsed = _ShellParser(script, dq_param_squote_quotes=True).parse()
        if bash_parsed.dq_param_diverged_closed:
            seen = set(errors)
            for err in _audit_parsed_shell_script(prefix, bash_parsed):
                if err not in seen:
                    seen.add(err)
                    errors.append(err)
    return errors


def _has_py_bin_shell_assignment(parsed: _ParsedShellScript) -> bool:
    for shell_cmd in parsed.commands:
        if any(PY_BIN_ASSIGN_RE.match(assign) for assign in shell_cmd.assignments):
            return True
        if not shell_cmd.words:
            continue
        cmd = _unwrap_command_tokens(list(shell_cmd.words))
        if not cmd:
            continue
        exe_norm, _ = _normalize_exe_name(cmd[0])
        if exe_norm in SHELL_DECL_BUILTINS and any(
            PY_BIN_ASSIGN_RE.match(arg) for arg in cmd[1:]
        ):
            return True
        if exe_norm == "read" and "PY_BIN" in cmd[1:]:
            return True
    return False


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
        parsed_run = _parse_shell_script_detail(run_val)
        if not _parsed_mentions_text(parsed_run, "PY_BIN"):
            continue
        if _has_py_bin_shell_assignment(parsed_run):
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
    parsed_cmds: tuple[_ShellCommand, ...] | list[_ShellCommand],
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

    for shell_cmd in parsed_cmds:
        if shell_cmd.is_dbl_bracket or not shell_cmd.words:
            continue
        cmd = _unwrap_command_tokens(list(shell_cmd.words))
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


def _test_expr_inner_tokens(cmd: _ShellCommand) -> list[str] | None:
    """Extract inner tokens of '[ ... ]', 'test ...', or '[[ ... ]]' commands."""
    unwrapped = _unwrap_command_tokens(list(cmd.words))
    if not unwrapped:
        return None
    if unwrapped[0] == "[" and len(unwrapped) >= 2 and unwrapped[-1] == "]":
        return unwrapped[1:-1]
    if unwrapped[0] == "[[" and len(unwrapped) >= 2 and unwrapped[-1] == "]]":
        return unwrapped[1:-1]
    if unwrapped[0] == "test" and len(unwrapped) >= 2:
        return unwrapped[1:]
    return None


def _is_test_prerelease_not_true(cmd: _ShellCommand) -> bool:
    if cmd.negated:
        return False
    inner = _test_expr_inner_tokens(cmd)
    return inner in (
        ["$IS_PRERELEASE", "!=", "true"],
        ["${IS_PRERELEASE}", "!=", "true"],
    )


def _is_test_nonempty_gpg_key(cmd: _ShellCommand) -> bool:
    if cmd.negated:
        return False
    inner = _test_expr_inner_tokens(cmd)
    return inner in (["-n", "$GPG_KEY"], ["-n", "${GPG_KEY}"])


def _is_test_empty_gpg_key(cmd: _ShellCommand) -> bool:
    if cmd.negated:
        return False
    inner = _test_expr_inner_tokens(cmd)
    return inner in (["-z", "$GPG_KEY"], ["-z", "${GPG_KEY}"])


def _is_test_missing_sha256sums_asc(cmd: _ShellCommand) -> bool:
    inner = _test_expr_inner_tokens(cmd)
    if inner is None:
        return False
    if cmd.negated:
        return inner == ["-s", "release-assets/SHA256SUMS.asc"]
    return inner == ["!", "-s", "release-assets/SHA256SUMS.asc"]


def _matches_guard_condition(
    cond_cmds: list[_ShellCommand],
    target_pred: object,
) -> bool:
    if not callable(target_pred):
        return False
    if len(cond_cmds) == 1:
        return bool(target_pred(cond_cmds[0]))
    if len(cond_cmds) == 2 and cond_cmds[1].prev_op == "&&":
        return (
            _is_test_prerelease_not_true(cond_cmds[0]) and bool(target_pred(cond_cmds[1]))
        ) or (bool(target_pred(cond_cmds[0])) and _is_test_prerelease_not_true(cond_cmds[1]))
    return False


def _has_scoped_exit_guard(parsed: _ParsedShellScript, target_pred: object) -> bool:
    """Verify target_pred directly guards an unconditional non-zero exit in parent-shell scope."""
    for branch in parsed.if_branches:
        if not branch.guard_eligible:
            continue
        cond_cmds = [parsed.commands[i] for i in branch.condition_cmds]
        if not _matches_guard_condition(cond_cmds, target_pred):
            continue
        exit_idx: int | None = None
        for body_idx in branch.direct_body_cmds:
            body_cmd = parsed.commands[body_idx]
            if body_cmd.prev_op in (None, "\n", ";") and _is_nonzero_exit_cmd(body_cmd):
                exit_idx = body_idx
                break
        if exit_idx is None:
            continue
        if any(
            _is_prior_guard_disqualifier(parsed.commands[k])
            for k in range(branch.body_cmd_start, exit_idx)
        ):
            continue
        return True
    for chain in parsed.and_chains:
        if not chain.guard_eligible or len(chain.cmds) < 2:
            continue
        first_cmd = parsed.commands[chain.cmds[0]]
        if first_cmd.prev_op not in (None, "\n", ";"):
            continue
        last_cmd = parsed.commands[chain.cmds[-1]]
        if not _is_nonzero_exit_cmd(last_cmd):
            continue
        cond_cmds = [parsed.commands[i] for i in chain.cmds[:-1]]
        if _matches_guard_condition(cond_cmds, target_pred):
            return True
    return False


def _has_gpg_fallthrough_bug(parsed: _ParsedShellScript) -> bool:
    for chain in parsed.and_chains:
        for left_idx, right_idx in itertools.pairwise(chain.cmds):
            if _is_test_prerelease_not_true(
                parsed.commands[left_idx]
            ) and _is_test_nonempty_gpg_key(parsed.commands[right_idx]):
                return True
    return False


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
                    parsed_ref = _parse_shell_script_detail(run_val)
                    if not parsed_ref.errors and (
                        _parsed_mentions_text(parsed_ref, "github.ref_type")
                        or (
                            _parsed_mentions_text(parsed_ref, "REF_TYPE")
                            and "github.ref_type" in env_str
                        )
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
            parsed_run = _parse_shell_script_detail(run_val)
            if parsed_run.errors or not _parsed_mentions_text(parsed_run, "SHA256SUMS"):
                continue
            env_map = env_val if isinstance(env_val, dict) else {}
            key_bound = "secrets.RELEASE_GPG_PRIVATE_KEY" in str(env_map.get("GPG_KEY", ""))
            has_empty_key_fail = _has_scoped_exit_guard(parsed_run, _is_test_empty_gpg_key)
            has_fallthrough_bug = _has_gpg_fallthrough_bug(parsed_run)
            imp_cnt, sign_cnt, ver_cnt, loopback_ok = _audit_gpg_loopback_commands(
                parsed_run.commands
            )
            has_asc_output = _parsed_mentions_text(parsed_run, "release-assets/SHA256SUMS.asc")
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
                parsed_asc = _parse_shell_script_detail(run_val)
                if not parsed_asc.errors and _has_scoped_exit_guard(
                    parsed_asc, _is_test_missing_sha256sums_asc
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
            parsed_run = _parse_shell_script_detail(step["run"])
            if parsed_run.errors or not _parsed_mentions_text(parsed_run, "SHA256SUMS"):
                continue
            imp_cnt, sign_cnt, ver_cnt, loopback_ok = _audit_gpg_loopback_commands(
                parsed_run.commands
            )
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


def _extract_defaults_run_shell(
    container: dict[object, object],
    scope_label: str,
) -> tuple[str | None, bool, list[str]]:
    """Validate defaults.run.shell when present; return (valid_shell, was_specified, errors)."""
    if "defaults" not in container or container["defaults"] is None:
        return None, False, []
    defaults = container["defaults"]
    if not isinstance(defaults, dict):
        return None, False, [f"{scope_label}: 'defaults' must be a mapping"]
    if "run" not in defaults or defaults["run"] is None:
        return None, False, []
    run_defaults = defaults["run"]
    if not isinstance(run_defaults, dict):
        return None, False, [f"{scope_label}: 'defaults.run' must be a mapping"]
    if "shell" not in run_defaults:
        return None, False, []
    shell_val = run_defaults["shell"]
    if isinstance(shell_val, str) and shell_val in ALLOWED_WORKFLOW_SHELLS:
        return shell_val, True, []
    return (
        None,
        True,
        [
            (
                f"{scope_label}: unsupported defaults.run.shell {shell_val!r} "
                f"(must be 'bash')"
            )
        ],
    )


def _runs_on_requires_explicit_shell(runs_on: object) -> bool:
    """Return True unless runs-on is a single known GitHub-hosted POSIX runner string."""
    if not isinstance(runs_on, str) or "${{" in runs_on:
        return True
    return GITHUB_HOSTED_POSIX_RUNNER_RE.fullmatch(runs_on) is None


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

        wf_default_shell, wf_shell_specified, wf_shell_errs = _extract_defaults_run_shell(
            loaded, rel
        )
        errors.extend(wf_shell_errs)

        jobs = loaded.get("jobs")
        if not isinstance(jobs, dict) or not jobs:
            errors.append(f"{rel}: workflow must define a non-empty 'jobs' mapping")
            continue

        is_release_wf = wf.name in ("release.yml", "release.yaml")
        is_rehearsal_wf = wf.name in ("release-rehearsal.yml", "release-rehearsal.yaml")
        is_pages_wf = wf.name in ("pages.yml", "pages.yaml")

        for job_id_obj, job_obj in jobs.items():
            job_id = str(job_id_obj)
            if not isinstance(job_obj, dict):
                errors.append(f"{rel}: job {job_id!r} must be a mapping")
                continue
            if job_obj.get("permissions") == "write-all":
                errors.append(f"{rel} ({job_id}): prohibited 'write-all' job permission")

            job_default_shell, job_shell_specified, job_shell_errs = _extract_defaults_run_shell(
                job_obj, f"{rel} ({job_id})"
            )
            errors.extend(job_shell_errs)
            inherited_specified = job_shell_specified or wf_shell_specified
            inherited_shell = job_default_shell if job_shell_specified else wf_default_shell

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

                step_has_shell = "shell" in step
                effective_shell: str | None = inherited_shell
                if step_has_shell:
                    raw_shell = step.get("shell")
                    if isinstance(raw_shell, str) and raw_shell in ALLOWED_WORKFLOW_SHELLS:
                        effective_shell = raw_shell
                    else:
                        effective_shell = None
                        errors.append(
                            f"{rel} ({job_id} -> {step_label}): unsupported shell "
                            f"{raw_shell!r} (must be 'bash')"
                        )

                if "run" in step:
                    run_val = step.get("run")
                    if not isinstance(run_val, str):
                        errors.append(
                            f"{rel} ({job_id} -> {step_label}): 'run' must be a string"
                        )
                    else:
                        if (
                            effective_shell is None
                            and not step_has_shell
                            and not inherited_specified
                            and _runs_on_requires_explicit_shell(job_obj.get("runs-on"))
                        ):
                            errors.append(
                                f"{rel} ({job_id} -> {step_label}): explicit shell "
                                f"('bash') required for runs-on "
                                f"{job_obj.get('runs-on')!r}"
                            )
                        errors.extend(_audit_run_script(rel, job_id, step_label, run_val))

        if is_release_wf:
            errors.extend(_audit_release_workflow(rel, loaded, jobs))
        elif is_rehearsal_wf:
            errors.extend(_audit_rehearsal_workflow(rel, loaded, jobs))
        elif is_pages_wf:
            errors.extend(_audit_pages_workflow(rel, loaded, jobs))
        elif "smoke-test-artifacts" in jobs:
            errors.extend(_audit_smoke_test_artifacts_job(rel, jobs))

    return errors


def _audit_pages_workflow(
    rel: str,
    loaded: dict[object, object],
    jobs: dict[object, object],
) -> list[str]:
    """Enforce hardened GitHub Pages workflow boundaries on pages.yml."""
    errors: list[str] = []
    on_block = loaded.get("on", loaded.get(True))
    if isinstance(on_block, dict) and "workflow_dispatch" in on_block:
        wd = on_block.get("workflow_dispatch")
        if wd is not None and (not isinstance(wd, dict) or wd.get("inputs")):
            errors.append(
                f"{rel}: workflow_dispatch must not accept untrusted inputs (use {{}})"
            )

    build_job = jobs.get("build")
    if not isinstance(build_job, dict):
        errors.append(f"{rel}: missing required 'build' job")
    else:
        build_perms = build_job.get("permissions")
        if isinstance(build_perms, dict) and (
            build_perms.get("pages") == "write" or build_perms.get("id-token") == "write"
        ):
            errors.append(
                f"{rel} (build): pages/id-token write permissions must be scoped "
                "exclusively to the deploy job"
            )
        build_steps = build_job.get("steps")
        saw_npm_ci = False
        saw_verify_dist = False
        if isinstance(build_steps, list):
            for step in build_steps:
                if not isinstance(step, dict):
                    continue
                run_val = step.get("run")
                if not isinstance(run_val, str):
                    continue
                parsed = _parse_shell_script_detail(run_val)
                for cmd in parsed.commands:
                    words = _unwrap_command_tokens(cmd.words)
                    if not words:
                        continue
                    exe = pathlib.PurePosixPath(words[0]).name
                    if exe == "npm" and len(words) >= 2:
                        sub = words[1]
                        if sub in ("install", "i", "add"):
                            errors.append(
                                f"{rel} (build): prohibited floating 'npm {sub}' "
                                "(use deterministic 'npm ci')"
                            )
                        elif sub == "ci":
                            saw_npm_ci = True
                        elif sub == "run" and len(words) >= 3 and words[2] == "verify:dist":
                            saw_verify_dist = True
        if not saw_npm_ci:
            errors.append(f"{rel} (build): missing deterministic 'npm ci' step")
        if not saw_verify_dist:
            errors.append(f"{rel} (build): missing 'npm run verify:dist' zero-CDN/link gate")

    deploy_job = jobs.get("deploy")
    if not isinstance(deploy_job, dict):
        errors.append(f"{rel}: missing required 'deploy' job")
    else:
        env_block = deploy_job.get("environment")
        env_name = (
            env_block.get("name")
            if isinstance(env_block, dict)
            else (env_block if isinstance(env_block, str) else None)
        )
        if env_name != "github-pages":
            errors.append(
                f"{rel} (deploy): deploy job must target environment 'github-pages'"
            )
        deploy_perms = deploy_job.get("permissions")
        if (
            not isinstance(deploy_perms, dict)
            or deploy_perms.get("pages") != "write"
            or deploy_perms.get("id-token") != "write"
        ):
            errors.append(
                f"{rel} (deploy): deploy job must declare 'pages: write' and 'id-token: write'"
            )
        deploy_steps = deploy_job.get("steps")
        saw_deploy_action = False
        if isinstance(deploy_steps, list):
            for step in deploy_steps:
                if not isinstance(step, dict):
                    continue
                uses_val = step.get("uses")
                if isinstance(uses_val, str) and uses_val.strip().lower().startswith(
                    "actions/deploy-pages@"
                ):
                    saw_deploy_action = True
        if not saw_deploy_action:
            errors.append(f"{rel} (deploy): missing pinned actions/deploy-pages step")

    return errors


def check_site_no_external_cdn(repo_root: pathlib.Path = REPO_ROOT) -> list[str]:
    """Verify Astro Starlight source and built dist contain zero external font/CDN URLs."""
    errors: list[str] = []
    site_dir = repo_root / "site"
    if not site_dir.is_dir():
        return errors

    pkg_json = site_dir / "package.json"
    pkg_lock = site_dir / "package-lock.json"
    if pkg_json.is_file() and not pkg_lock.is_file():
        errors.append("site/package-lock.json: missing lockfile required for deterministic npm ci")

    scan_targets: list[pathlib.Path] = []
    astro_cfg = site_dir / "astro.config.mjs"
    if astro_cfg.is_file():
        scan_targets.append(astro_cfg)
    for sub in ("src", "dist"):
        root = site_dir / sub
        if not root.is_dir():
            continue
        for p in sorted(root.rglob("*")):
            if p.is_file() and p.suffix.lower() in SITE_TEXT_EXTS:
                scan_targets.append(p)

    for path in scan_targets:
        rel = path.relative_to(repo_root).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        match = SITE_FORBIDDEN_CDN_RE.search(text)
        if match:
            errors.append(
                f"{rel}: prohibited external font/analytics/CDN reference {match.group(0)!r}"
            )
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
    errors.extend(check_site_no_external_cdn(repo_root=repo_root))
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
