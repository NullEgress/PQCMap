"""Safe non-blocking bounded regular-file reader, opener, and atomic writer."""

from __future__ import annotations

import contextlib
import errno
import os
import secrets
import stat
import sys
from pathlib import Path
from typing import BinaryIO, Literal, TextIO, overload

try:
    import fcntl as _fcntl
except ImportError:
    _fcntl = None

_DIR_OPEN_FLAGS: int = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_FILE_OPEN_FLAGS: int = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)

_UNSUPPORTED_DIR_FSYNC_ERRNOS: frozenset[int] = frozenset(
    {
        errno.EINVAL,
        errno.EROFS,
        *(
            getattr(errno, name)
            for name in ("ENOTSUP", "EOPNOTSUPP")
            if hasattr(errno, name)
        ),
    }
)


@overload
def open_regular_file_nofollow(
    path: str | Path,
    label: str,
    *,
    binary: Literal[True],
) -> BinaryIO: ...


@overload
def open_regular_file_nofollow(
    path: str | Path,
    label: str,
    *,
    binary: Literal[False] = False,
) -> TextIO: ...


def open_regular_file_nofollow(
    path: str | Path,
    label: str,
    *,
    binary: bool = False,
) -> BinaryIO | TextIO:
    """Open path without following symlinks or blocking on FIFOs, verifying S_ISREG."""
    parent_raw, base_name = split_target_path(path, label)
    parent_fd = open_parent_dir_nofollow(parent_raw, create=False)
    fd = -1
    transferred = False
    try:
        fd = os.open(base_name, _FILE_OPEN_FLAGS, dir_fd=parent_fd)
        close_parent = parent_fd
        parent_fd = -1
        os.close(close_parent)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} path {os.fspath(path)!r} must be a regular file")
        nonblock = getattr(os, "O_NONBLOCK", 0)
        if _fcntl is not None and nonblock:
            cur_flags = _fcntl.fcntl(fd, _fcntl.F_GETFL)
            if cur_flags & nonblock:
                _fcntl.fcntl(fd, _fcntl.F_SETFL, cur_flags & ~nonblock)
        fh: BinaryIO | TextIO = (
            os.fdopen(fd, "rb") if binary else os.fdopen(fd, "r", encoding="utf-8")
        )
        transferred = True
        return fh
    finally:
        if parent_fd >= 0:
            close_parent = parent_fd
            parent_fd = -1
            with contextlib.suppress(OSError):
                os.close(close_parent)
        if not transferred and fd >= 0:
            close_fd = fd
            fd = -1
            with contextlib.suppress(OSError):
                os.close(close_fd)


def read_bounded_regular_file(path: str | Path, max_bytes: int, label: str) -> bytes:
    """Open path without following symlinks or blocking on FIFOs and read <= max_bytes."""
    with open_regular_file_nofollow(path, label, binary=True) as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(
            f"{label} file {os.fspath(path)!r} exceeds maximum size of {max_bytes} bytes"
        )
    return raw


def split_target_path(path: str | Path, label: str) -> tuple[str, str]:
    """Expand '~', validate file target path, and split into (parent_dir, base_name)."""
    raw_path = os.fspath(path)
    if not raw_path or "\x00" in raw_path:
        raise ValueError(f"{label} path cannot be empty or contain NUL bytes")
    if raw_path.endswith("/") or raw_path.endswith("\\"):
        raise ValueError(f"{label} path {raw_path!r} must not end with a directory separator")
    expanded = os.path.expanduser(raw_path)
    if not expanded or "\x00" in expanded:
        raise ValueError(f"{label} path cannot be empty or contain NUL bytes")
    if expanded.endswith("/") or expanded.endswith("\\"):
        raise ValueError(f"{label} path {raw_path!r} must not end with a directory separator")
    parent_raw, base_name = os.path.split(expanded)
    if (
        base_name in {"", ".", ".."}
        or "\x00" in base_name
        or os.sep in base_name
        or (os.altsep and os.altsep in base_name)
        or (os.name == "nt" and ":" in base_name)
    ):
        raise ValueError(f"{label} path {raw_path!r} must refer to a file, not {base_name!r}")
    return parent_raw or ".", base_name


def _open_darwin_ssv_root_link(root_fd: int, seg: str) -> int | None:
    """Allow ONLY macOS SSV depth-1 root-owned symlinks (/var, /tmp, /etc -> private/<seg>)."""
    if sys.platform != "darwin" or seg not in {"var", "tmp", "etc"}:
        return None
    try:
        link_st = os.lstat(f"/{seg}")
        if not stat.S_ISLNK(link_st.st_mode) or link_st.st_uid != 0:
            return None
        target = os.readlink(f"/{seg}")
        if target not in {f"private/{seg}", f"/private/{seg}"}:
            return None
        priv_fd = os.open("private", _DIR_OPEN_FLAGS, dir_fd=root_fd)
    except OSError:
        return None
    try:
        priv_st = os.fstat(priv_fd)
        if not stat.S_ISDIR(priv_st.st_mode) or priv_st.st_uid != 0:
            return None
        target_fd = os.open(seg, _DIR_OPEN_FLAGS, dir_fd=priv_fd)
    except OSError:
        return None
    finally:
        with contextlib.suppress(OSError):
            os.close(priv_fd)
    try:
        target_st = os.fstat(target_fd)
        if not stat.S_ISDIR(target_st.st_mode) or target_st.st_uid != 0:
            os.close(target_fd)
            return None
        return target_fd
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(target_fd)
        raise


def open_parent_dir_nofollow(parent_path: str | Path, *, create: bool = True) -> int:
    """Open (and optionally create) a directory tree without following any symlink component."""
    raw = os.path.expanduser(os.fspath(parent_path))
    if not raw or "\x00" in raw:
        raise ValueError("directory path cannot be empty or contain NUL bytes")
    norm_sep = raw.replace(os.altsep, os.sep) if os.altsep else raw
    is_abs = os.path.isabs(norm_sep)
    root = os.sep if is_abs else "."
    parts = [part for part in norm_sep.split(os.sep) if part not in {"", "."}]
    if create and ".." in parts:
        raise ValueError(
            f"directory path {raw!r} must not contain '..' components when creating directories"
        )
    cur_fd = os.open(root, _DIR_OPEN_FLAGS)
    try:
        if not stat.S_ISDIR(os.fstat(cur_fd).st_mode):
            raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), root)
        for idx, part in enumerate(parts):
            if part == "..":
                next_fd = os.open("..", _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            else:
                try:
                    next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
                except FileNotFoundError:
                    if not create:
                        raise
                    with contextlib.suppress(FileExistsError):
                        os.mkdir(part, 0o777, dir_fd=cur_fd)
                    next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
                except OSError:
                    ssv_fd = (
                        _open_darwin_ssv_root_link(cur_fd, part)
                        if (is_abs and idx == 0)
                        else None
                    )
                    if ssv_fd is None:
                        raise
                    next_fd = ssv_fd
            try:
                if not stat.S_ISDIR(os.fstat(next_fd).st_mode):
                    raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), part)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.close(next_fd)
                raise
            prev_fd = cur_fd
            cur_fd = next_fd
            with contextlib.suppress(OSError):
                os.close(prev_fd)
        return cur_fd
    except BaseException:
        if cur_fd >= 0:
            close_fd = cur_fd
            cur_fd = -1
            with contextlib.suppress(OSError):
                os.close(close_fd)
        raise


def _fsync_dir_fd(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in _UNSUPPORTED_DIR_FSYNC_ERRNOS:
            raise


def sync_dir(dir_path: str | Path) -> None:
    """Flush directory metadata to disk without following symlinks or blocking on FIFOs."""
    fd = open_parent_dir_nofollow(dir_path, create=False)
    try:
        _fsync_dir_fd(fd)
        close_fd = fd
        fd = -1
        os.close(close_fd)
    finally:
        if fd >= 0:
            close_fd = fd
            fd = -1
            with contextlib.suppress(OSError):
                os.close(close_fd)


def write_atomic_text(path: str | Path, content: str, *, mode: int = 0o600) -> None:
    """Atomically write UTF-8 text via a dir_fd-pinned temp file, fsync, rename, and dir sync."""
    parent_raw, base_name = split_target_path(path, "output")
    dir_fd = open_parent_dir_nofollow(parent_raw, create=True)
    fd = -1
    tmp_name: str | None = None
    committed = False
    try:
        try:
            st = os.lstat(base_name, dir_fd=dir_fd)
        except FileNotFoundError:
            st = None
        if st is not None:
            if stat.S_ISLNK(st.st_mode):
                raise OSError(
                    errno.ELOOP,
                    f"refusing to atomically overwrite symlink leaf {base_name!r}",
                    str(path),
                )
            if stat.S_ISDIR(st.st_mode):
                raise IsADirectoryError(errno.EISDIR, os.strerror(errno.EISDIR), str(path))
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"output path {path} must not be a special file")

        prefix = f".{base_name[:64]}."
        tmp_flags = (
            os.O_CREAT
            | os.O_EXCL
            | os.O_WRONLY
            | getattr(os, "O_NOFOLLOW", 0)
        )
        for _ in range(64):
            cand = f"{prefix}{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(cand, tmp_flags, mode, dir_fd=dir_fd)
                tmp_name = cand
                break
            except FileExistsError:
                continue
        if fd < 0 or tmp_name is None:
            raise FileExistsError(
                errno.EEXIST,
                "failed to allocate unique temporary file name",
                str(path),
            )

        if hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8", closefd=False) as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fd)
        close_fd = fd
        fd = -1
        os.close(close_fd)
        os.replace(tmp_name, base_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        committed = True
        _fsync_dir_fd(dir_fd)
        close_dir_fd = dir_fd
        dir_fd = -1
        os.close(close_dir_fd)
    finally:
        if fd >= 0:
            close_fd = fd
            fd = -1
            with contextlib.suppress(OSError):
                os.close(close_fd)
        if not committed and tmp_name is not None and dir_fd >= 0:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name, dir_fd=dir_fd)
        if dir_fd >= 0:
            close_dir_fd = dir_fd
            dir_fd = -1
            with contextlib.suppress(OSError):
                os.close(close_dir_fd)
