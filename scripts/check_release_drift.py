#!/usr/bin/env python3
"""Release, version, workflow security, link, and anti-relaxation zero-drift gate."""

from __future__ import annotations

import argparse
import ast
import pathlib
import re
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", ".venv", "dist", ".ruff_cache", "__pycache__", "lab/.generated"}
SHA_PIN_RE = re.compile(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)@([^\s#]+)")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
SEMVER_TAG_RE = re.compile(r"^v([0-9]+\.[0-9]+\.[0-9]+)(?:-rc[0-9]+)?$")
LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")
SUPPRESSION_RE = re.compile(
    r"//nolint|#\s*noqa|type:\s*ignore|t\.Skip|pytest\.skip|shellcheck\s+disable"
)


def _extract_single(path: pathlib.Path, pattern: str, label: str) -> str:
    text = path.read_text(encoding="utf-8")
    m = re.search(pattern, text, re.MULTILINE)
    if not m:
        raise ValueError(f"could not locate {label} in {path.relative_to(REPO_ROOT)}")
    return m.group(1).strip()


def check_version_parity(expected_tag: str | None) -> list[str]:
    errors: list[str] = []
    versions = {
        "Makefile": _extract_single(
            REPO_ROOT / "Makefile", r"^VERSION\s*\?=\s*([0-9]+\.[0-9]+\.[0-9]+)$", "VERSION"
        ),
        "cmd/pqcmap/main.go": _extract_single(
            REPO_ROOT / "cmd/pqcmap/main.go",
            r'^var\s+version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"$',
            "var version",
        ),
        "analyzer/pyproject.toml": _extract_single(
            REPO_ROOT / "analyzer/pyproject.toml",
            r'^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"$',
            "project.version",
        ),
        "analyzer/src/pqcmap_cbom/__init__.py": _extract_single(
            REPO_ROOT / "analyzer/src/pqcmap_cbom/__init__.py",
            r'^__version__\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"$',
            "__version__",
        ),
    }
    unique = set(versions.values())
    if len(unique) != 1:
        errors.append(f"version mismatch across sources: {versions}")
    canonical = next(iter(unique))

    changelog_path = REPO_ROOT / "CHANGELOG.md"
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
            errors.append(f"CHANGELOG.md '## [Unreleased]' must appear above '## [{canonical}]'")
        if f"[{canonical}]:" not in cl or "[Unreleased]:" not in cl:
            errors.append("CHANGELOG.md missing bottom compare/release links")

    if expected_tag is not None:
        m = SEMVER_TAG_RE.match(expected_tag)
        if not m:
            errors.append(
                f"invalid release tag {expected_tag!r} (expected vX.Y.Z or vX.Y.Z-rcN)"
            )
        elif m.group(1) != canonical:
            errors.append(
                f"release tag {expected_tag!r} base version {m.group(1)!r} != canonical {canonical!r}"
            )
    return errors


def check_workflows() -> list[str]:
    errors: list[str] = []
    wf_dir = REPO_ROOT / ".github" / "workflows"
    if not wf_dir.is_dir():
        return ["missing .github/workflows directory"]

    workflows = sorted(wf_dir.glob("*.yml"))
    if not workflows:
        return ["no .github/workflows/*.yml files found"]

    for wf in workflows:
        rel = wf.relative_to(REPO_ROOT).as_posix()
        text = wf.read_text(encoding="utf-8")
        lines = text.splitlines()

        if not re.search(r"^permissions:\s*\{\s*\}\s*$", text, re.MULTILINE):
            errors.append(f"{rel}: missing top-level 'permissions: {{}}'")
        if "write-all" in text:
            errors.append(f"{rel}: prohibited 'write-all' permission")

        for idx, line in enumerate(lines, 1):
            m = SHA_PIN_RE.search(line)
            if not m:
                continue
            action, ref = m.group(1), m.group(2)
            if not HEX40_RE.match(ref):
                errors.append(f"{rel}:{idx}: unpinned action {action}@{ref} (must use 40-hex SHA)")
            if action == "actions/checkout":
                window = "\n".join(lines[idx : min(len(lines), idx + 8)])
                if "persist-credentials: false" not in window:
                    errors.append(f"{rel}:{idx}: actions/checkout missing 'persist-credentials: false'")
                if wf.name == "release.yml" and "ref: ${{ github.sha }}" not in window:
                    errors.append(f"{rel}:{idx}: release.yml actions/checkout missing 'ref: ${{{{ github.sha }}}}'")

        if wf.name == "release.yml":
            if not re.search(r"^\s+workflow_dispatch:\s*\{\s*\}\s*$", text, re.MULTILINE):
                errors.append(f"{rel}: must declare 'workflow_dispatch: {{}}' with no untrusted inputs")
            val_pos = text.find("github.ref_type")
            co_pos = text.find("actions/checkout@")
            if val_pos < 0 or (co_pos >= 0 and val_pos > co_pos):
                errors.append(f"{rel}: must validate github.ref_type before actions/checkout")

    return errors


def check_python_syntax_and_no_src_asserts() -> list[str]:
    errors: list[str] = []
    for base in (REPO_ROOT / "analyzer" / "src", REPO_ROOT / "analyzer" / "tests", REPO_ROOT / "scripts"):
        if not base.exists():
            continue
        for py in sorted(base.rglob("*.py")):
            rel = py.relative_to(REPO_ROOT).as_posix()
            try:
                tree = ast.parse(py.read_text(encoding="utf-8"), filename=rel, feature_version=(3, 12))
            except SyntaxError as exc:
                errors.append(f"{rel}: Python 3.12 syntax error: {exc}")
                continue
            if rel.startswith("analyzer/src/"):
                for node in ast.walk(tree):
                    if isinstance(node, ast.Assert):
                        errors.append(f"{rel}:{node.lineno}: prohibited assert in analyzer/src/")
    return errors


def check_suppressions_and_links() -> list[str]:
    errors: list[str] = []
    for folder in ("internal", "cmd", "lab", "analyzer/src", "analyzer/tests", "scripts"):
        root = REPO_ROOT / folder
        if not root.exists():
            continue
        for p in sorted(root.rglob("*")):
            if not p.is_file() or any(part in SKIP_DIRS for part in p.parts):
                continue
            rel = p.relative_to(REPO_ROOT).as_posix()
            if rel.startswith("lab/.generated/") or rel == "scripts/check_release_drift.py":
                continue
            try:
                text = p.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for ln, line in enumerate(text.splitlines(), 1):
                if SUPPRESSION_RE.search(line):
                    errors.append(f"{rel}:{ln}: prohibited suppression token")

    for md in [REPO_ROOT / "README.md", *sorted((REPO_ROOT / "docs").glob("*.md"))]:
        rel = md.relative_to(REPO_ROOT).as_posix()
        text = md.read_text(encoding="utf-8")
        for m in LINK_RE.finditer(text):
            target = m.group(1)
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            if target.startswith("file://"):
                errors.append(f"{rel}: hardcoded file:// link {target!r}")
                continue
            if not (md.parent / target).resolve().exists():
                errors.append(f"{rel}: broken relative link {target!r}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify PQCMap release and workflow zero-drift gates.")
    parser.add_argument("--tag", default=None, help="Optional release tag vX.Y.Z or vX.Y.Z-rcN to verify.")
    args = parser.parse_args()

    errors: list[str] = []
    errors.extend(check_version_parity(args.tag))
    errors.extend(check_workflows())
    errors.extend(check_python_syntax_and_no_src_asserts())
    errors.extend(check_suppressions_and_links())

    if errors:
        for err in errors:
            print(f"DRIFT_ERROR: {err}", file=sys.stderr)
        return 1
    print("RELEASE_DRIFT_CHECK_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
