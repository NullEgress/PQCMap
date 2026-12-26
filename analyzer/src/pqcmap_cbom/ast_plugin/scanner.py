"""Repository AST scanner with dir_fd O_NOFOLLOW traversal, binary skip, and resource budgets."""

from __future__ import annotations

import contextlib
import errno
import json
import os
import stat
import uuid
from datetime import UTC, datetime
from pathlib import Path

import duckdb

from pqcmap_cbom.ast_plugin.callgraph import attach_call_chains
from pqcmap_cbom.ast_plugin.python_ast import scan_python_bytes
from pqcmap_cbom.ast_plugin.treesitter_ast import (
    scan_treesitter_bytes,
    supported_extension,
    treesitter_available,
)
from pqcmap_cbom.db import transaction
from pqcmap_cbom.fs import open_parent_dir_nofollow

try:
    import fcntl as _fcntl
except ImportError:
    _fcntl = None

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "__pycache__",
    ".pytest_cache",
}
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_FILES = 10_000
MAX_TOTAL_BYTES = 128 * 1024 * 1024
MAX_DIRS = 10_000
MAX_DIR_DEPTH = 128
MAX_FINDINGS = 10_000


def _read_regular_nofolow(dir_fd: int, name: str) -> tuple[bytes | None, int | None]:
    """Open name relative to dir_fd without following symlinks/FIFOs; reject binary files."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except OSError as exc:
        return None, exc.errno
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
            return None, None
        nonblock = getattr(os, "O_NONBLOCK", 0)
        if _fcntl is not None and nonblock:
            cur_flags = _fcntl.fcntl(fd, _fcntl.F_GETFL)
            if cur_flags & nonblock:
                _fcntl.fcntl(fd, _fcntl.F_SETFL, cur_flags & ~nonblock)
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        return None, exc.errno
    finally:
        os.close(fd)
    if len(data) > MAX_FILE_BYTES or b"\x00" in data[:8192]:
        return None, None
    return data, None


def _scan_dir_entries(
    dir_fd: int,
    rel_prefix: str,
    collected: list[tuple[str, bytes]],
    total_bytes_box: list[int],
    warnings: list[str],
    *,
    include_treesitter: bool = True,
) -> tuple[list[str], int, bool]:
    """Scan one directory FD, collecting files immediately and returning pending subdirs."""
    skipped_symlinks = 0
    pending_subdirs: list[str] = []
    limit_hit = False

    with os.scandir(dir_fd) as it:
        entries = sorted(it, key=lambda e: e.name)

    for entry in entries:
        if len(collected) >= MAX_TOTAL_FILES:
            warnings.append(f"AST scan file budget capped at {MAX_TOTAL_FILES} files")
            limit_hit = True
            break
        if total_bytes_box[0] >= MAX_TOTAL_BYTES:
            warnings.append(f"AST scan byte budget capped at {MAX_TOTAL_BYTES} bytes")
            limit_hit = True
            break
        name = entry.name
        try:
            if entry.is_symlink():
                skipped_symlinks += 1
                continue
            is_dir = entry.is_dir(follow_symlinks=False)
            is_file = entry.is_file(follow_symlinks=False) if not is_dir else False
        except OSError:
            continue

        if is_dir:
            if name not in SKIP_DIRS:
                pending_subdirs.append(name)
        elif is_file:
            ext = Path(name).suffix.lower()
            if ext != ".py" and not (include_treesitter and supported_extension(ext)):
                continue
            raw, err_no = _read_regular_nofolow(dir_fd, name)
            if err_no is not None:
                if err_no in (errno.ELOOP, errno.ENOTDIR):
                    skipped_symlinks += 1
                elif err_no == errno.EMFILE:
                    rel = f"{rel_prefix}/{name}" if rel_prefix else name
                    warnings.append(f"FD limit reached (EMFILE) while reading {rel}")
                    limit_hit = True
                    break
                continue
            if raw is None:
                continue
            if total_bytes_box[0] + len(raw) > MAX_TOTAL_BYTES:
                warnings.append(f"AST scan byte budget capped at {MAX_TOTAL_BYTES} bytes")
                limit_hit = True
                break
            total_bytes_box[0] += len(raw)
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            collected.append((rel, raw))

    # Reverse so pop() visits subdirectories in deterministic lexicographical order.
    pending_subdirs.reverse()
    return pending_subdirs, skipped_symlinks, limit_hit


def _walk_dir_fds(
    root: Path, *, include_treesitter: bool = True
) -> tuple[list[tuple[str, bytes]], int, list[str]]:
    """Traverse root via O_DIRECTORY | O_NOFOLLOW keeping only O(depth) open directory FDs."""
    collected: list[tuple[str, bytes]] = []
    skipped_symlinks = 0
    total_bytes_box = [0]
    warnings: list[str] = []
    dirs_visited = 0
    depth_warned = False
    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )

    root_fd = open_parent_dir_nofollow(root, create=False)
    try:
        if not stat.S_ISDIR(os.fstat(root_fd).st_mode):
            raise ValueError(f"repository path is not a directory: {root}")
    except BaseException:
        os.close(root_fd)
        raise
    # Stack frames hold ONLY active ancestor directories: (dir_fd, rel_prefix, pending_subdirs).
    stack: list[tuple[int, str, list[str]]] = []
    try:
        dirs_visited += 1
        try:
            root_subdirs, syms, limit_hit = _scan_dir_entries(
                root_fd,
                "",
                collected,
                total_bytes_box,
                warnings,
                include_treesitter=include_treesitter,
            )
            skipped_symlinks += syms
        except BaseException:
            os.close(root_fd)
            raise

        if root_subdirs and not limit_hit:
            stack.append((root_fd, "", root_subdirs))
        else:
            os.close(root_fd)

        while stack:
            cur_fd, rel_prefix, pending_subdirs = stack[-1]
            if not pending_subdirs:
                stack.pop()
                os.close(cur_fd)
                continue

            if len(collected) >= MAX_TOTAL_FILES or total_bytes_box[0] >= MAX_TOTAL_BYTES:
                break

            if dirs_visited >= MAX_DIRS:
                warnings.append(f"directory traversal capped at {MAX_DIRS} directories")
                break

            sub_name = pending_subdirs.pop()
            sub_rel = f"{rel_prefix}/{sub_name}" if rel_prefix else sub_name
            try:
                sub_fd = os.open(sub_name, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    skipped_symlinks += 1
                elif exc.errno == errno.EMFILE:
                    warnings.append(f"FD limit reached (EMFILE) while opening directory {sub_rel}")
                    break
                else:
                    warnings.append(
                        f"skipped unreadable directory {sub_rel}: {exc.strerror or exc}"
                    )
                continue

            dirs_visited += 1
            try:
                child_subdirs, syms, limit_hit = _scan_dir_entries(
                    sub_fd,
                    sub_rel,
                    collected,
                    total_bytes_box,
                    warnings,
                    include_treesitter=include_treesitter,
                )
                skipped_symlinks += syms
            except OSError as exc:
                os.close(sub_fd)
                if exc.errno == errno.EMFILE:
                    warnings.append(f"FD limit reached (EMFILE) while scanning directory {sub_rel}")
                    break
                warnings.append(f"skipped unreadable directory {sub_rel}: {exc.strerror or exc}")
                continue
            except BaseException:
                os.close(sub_fd)
                raise

            if limit_hit:
                os.close(sub_fd)
                break
            if child_subdirs:
                if len(stack) >= MAX_DIR_DEPTH:
                    os.close(sub_fd)
                    if not depth_warned:
                        depth_warned = True
                        warnings.append(f"directory nesting depth capped at {MAX_DIR_DEPTH}")
                else:
                    stack.append((sub_fd, sub_rel, child_subdirs))
            else:
                # Close leaf directory immediately so open FD count stays strictly O(depth).
                os.close(sub_fd)
    finally:
        for fd, _, _ in stack:
            with contextlib.suppress(OSError):
                os.close(fd)
    return collected, skipped_symlinks, warnings


def scan_repository(
    con: duckdb.DuckDBPyConnection,
    repo_path: str | Path,
    *,
    service_name: str | None = None,
    ast_scan_id: str | None = None,
) -> dict:
    """Scan a repository securely in memory and persist deduplicated AST findings into DuckDB."""
    if not str(repo_path):
        raise ValueError("repository path must not be empty")
    root = Path(repo_path).expanduser()

    if not ast_scan_id:
        ast_scan_id = f"ast-{uuid.uuid4().hex[:10]}"

    ts_ok = treesitter_available()
    warnings: list[str] = []
    if not ts_ok:
        warnings.append(
            "py-tree-sitter extra not installed; scanning Python files only via stdlib ast"
        )

    files, skipped_symlinks, walk_warnings = _walk_dir_fds(root, include_treesitter=ts_ok)
    warnings.extend(walk_warnings)
    all_findings: list[dict] = []
    all_edges: dict[str, set[str]] = {}
    all_entrypoints: set[str] = set()
    files_scanned = 0

    for rel, raw in files:
        ext = Path(rel).suffix.lower()
        # Parse directly from bytes captured through the verified O_NOFOLLOW FD (zero disk spills).
        try:
            if ext == ".py":
                findings, edges, eps, file_warnings = scan_python_bytes(raw, rel)
                files_scanned += 1
            elif supported_extension(ext):
                if not ts_ok:
                    continue
                findings, edges, eps, file_warnings = scan_treesitter_bytes(raw, ext, rel)
                files_scanned += 1
            else:
                continue
        except (
            SyntaxError,
            UnicodeDecodeError,
            ValueError,
            RecursionError,
            ImportError,
            OSError,
        ):
            continue

        warnings.extend(file_warnings)
        all_findings.extend(findings)
        for caller, callees in edges.items():
            all_edges.setdefault(caller, set()).update(callees)
        all_entrypoints.update(eps)
        if len(all_findings) >= MAX_FINDINGS:
            all_findings = all_findings[:MAX_FINDINGS]
            warnings.append(f"AST findings capped at {MAX_FINDINGS}")
            break

    enriched = attach_call_chains(all_findings, all_edges, all_entrypoints)
    # Deduplicate by composite PK (file_path, line_number, rule_id).
    dedup: dict[tuple[str, int, str], dict] = {}
    for item in enriched:
        key = (item["file_path"], int(item["line_number"]), item["rule_id"])
        dedup.setdefault(key, item)
    rows = list(dedup.values())
    now_iso = datetime.now(UTC).isoformat()

    with transaction(con):
        # Replace prior findings for the same (repo_path, service_name) to avoid duplicate drift.
        if service_name is None:
            con.execute(
                "DELETE FROM ast_findings WHERE repo_path = ? AND service_name IS NULL",
                [str(root)],
            )
        else:
            con.execute(
                "DELETE FROM ast_findings WHERE repo_path = ? AND service_name = ?",
                [str(root), service_name],
            )
        for item in rows:
            con.execute(
                """
                INSERT INTO ast_findings (
                    ast_scan_id, repo_path, service_name, language, file_path, line_number,
                    rule_id, severity, cwe, crypto_primitive, symbol, snippet,
                    call_chain_json, pqc_impact, scanned_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    ast_scan_id,
                    str(root),
                    service_name,
                    item["language"],
                    item["file_path"],
                    int(item["line_number"]),
                    item["rule_id"],
                    item["severity"],
                    item.get("cwe"),
                    item["crypto_primitive"],
                    item["symbol"],
                    item["snippet"],
                    json.dumps(item.get("call_chain") or []),
                    item["pqc_impact"],
                    now_iso,
                ],
            )

    return {
        "ast_scan_id": ast_scan_id,
        "repo_path": str(root),
        "service_name": service_name,
        "files_scanned": files_scanned,
        "findings": len(rows),
        "skipped_symlinks": skipped_symlinks,
        "treesitter_enabled": ts_ok,
        "warnings": warnings,
    }
