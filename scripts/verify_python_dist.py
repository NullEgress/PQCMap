#!/usr/bin/env python3
"""Offline zero-extra-dep PyPI wheel and sdist verifier for pqcmap-cbom.

Uses only Python stdlib + already-locked packaging>=24 (packaging==26.4) so it runs
identically in GitHub Actions and air-gapped NAS rehearsals with zero network access.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import stat
import sys
import tarfile
import zipfile
from email.parser import HeaderParser

from packaging.version import InvalidVersion, Version

EXPECTED_PACKAGE_NAME = "pqcmap-cbom"
EXPECTED_LICENSE_EXPR = "Apache-2.0"
EXPECTED_REQUIRES_PYTHON = ">=3.12"

REQUIRED_BUNDLED_SUFFIXES: tuple[str, ...] = (
    "pqcmap_cbom/schemas/bom-1.6.schema.json",
    "pqcmap_cbom/schemas/bom-1.7.schema.json",
    "pqcmap_cbom/schemas/cryptography-defs.schema.json",
    "pqcmap_cbom/schemas/jsf-0.82.schema.json",
    "pqcmap_cbom/schemas/spdx.schema.json",
    "pqcmap_cbom/templates/dashboard.html.j2",
    "pqcmap_cbom/policies/nist-transition-policy.json",
)

REQUIRED_PROJECT_URL_LABELS: frozenset[str] = frozenset(
    {"Homepage", "Documentation", "Repository", "Issues", "Changelog"}
)

FORBIDDEN_PATH_SEGMENTS: frozenset[str] = frozenset(
    {"tests", "lab", ".git", ".venv", "__pycache__", ".pytest_cache"}
)
FORBIDDEN_SUFFIXES: tuple[str, ...] = (".duckdb", ".duckdb.wal", ".pem", ".key", ".env")

_MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)")


def _check_markdown_links(description: str, label: str, errors: list[str]) -> None:
    if len(description.strip()) < 200:
        errors.append(f"{label}: README/description body is unexpectedly short (<200 chars)")
    for m in _MD_LINK_RE.finditer(description):
        url = m.group(1).strip()
        if url.startswith(("https://", "http://", "mailto:", "#")):
            continue
        errors.append(
            f"{label}: relative or non-HTTP(S) link/image {url!r} will break on PyPI"
        )


def _validate_metadata(
    raw_text: str,
    label: str,
    expected_version: str | None,
    errors: list[str],
) -> str | None:
    msg = HeaderParser().parsestr(raw_text)
    name = (msg.get("Name") or "").strip()
    if name != EXPECTED_PACKAGE_NAME:
        errors.append(f"{label}: Name={name!r}, want {EXPECTED_PACKAGE_NAME!r}")

    ver_raw = (msg.get("Version") or "").strip()
    parsed_ver: str | None = None
    try:
        v = Version(ver_raw)
        parsed_ver = str(v)
    except InvalidVersion:
        errors.append(f"{label}: invalid PEP 440 Version {ver_raw!r}")
    else:
        if expected_version is not None:
            try:
                want_v = str(Version(expected_version))
            except InvalidVersion:
                errors.append(f"invalid --expected-version {expected_version!r}")
            else:
                if parsed_ver != want_v:
                    errors.append(f"{label}: Version={parsed_ver!r}, want {want_v!r}")

    req_py = (msg.get("Requires-Python") or "").strip()
    if req_py != EXPECTED_REQUIRES_PYTHON:
        errors.append(
            f"{label}: Requires-Python={req_py!r}, want {EXPECTED_REQUIRES_PYTHON!r}"
        )

    lic_expr = (msg.get("License-Expression") or "").strip()
    if lic_expr != EXPECTED_LICENSE_EXPR:
        errors.append(
            f"{label}: License-Expression={lic_expr!r}, want {EXPECTED_LICENSE_EXPR!r}"
        )

    lic_files = [v.strip() for v in (msg.get_all("License-File") or []) if v.strip()]
    if "LICENSE" not in lic_files:
        errors.append(f"{label}: missing PEP 639 License-File 'LICENSE' (got {lic_files!r})")

    desc_ct = (msg.get("Description-Content-Type") or "").strip().lower()
    if not desc_ct.startswith("text/markdown"):
        errors.append(
            f"{label}: Description-Content-Type={desc_ct!r}, want 'text/markdown'"
        )

    urls: dict[str, str] = {}
    for entry in msg.get_all("Project-URL") or []:
        if "," in entry:
            k, v = entry.split(",", 1)
            urls[k.strip()] = v.strip()
    for req_label in sorted(REQUIRED_PROJECT_URL_LABELS):
        val = urls.get(req_label, "")
        if not val.startswith("https://"):
            errors.append(
                f"{label}: missing or non-HTTPS Project-URL {req_label!r} (got {val!r})"
            )

    body = msg.get_payload()
    if not isinstance(body, str):
        errors.append(f"{label}: missing text description payload")
    else:
        _check_markdown_links(body, label, errors)

    return parsed_ver


def _check_archive_path_hygiene(rel_path: str, archive_label: str, errors: list[str]) -> None:
    parts = pathlib.PurePosixPath(rel_path).parts
    if any(p in FORBIDDEN_PATH_SEGMENTS for p in parts):
        errors.append(f"{archive_label}: forbidden non-runtime path leaked: {rel_path!r}")
    low = rel_path.lower()
    if low.endswith(FORBIDDEN_SUFFIXES) or pathlib.PurePosixPath(low).name.startswith(".env"):
        errors.append(f"{archive_label}: forbidden secret/DB artifact leaked: {rel_path!r}")


def verify_dist_dir(
    dist_dir: pathlib.Path,
    expected_version: str | None = None,
) -> list[str]:
    errors: list[str] = []
    if not dist_dir.is_dir():
        return [f"dist directory does not exist: {dist_dir}"]

    wheels = sorted(dist_dir.glob("pqcmap_cbom-*.whl"))
    sdists = sorted(dist_dir.glob("pqcmap_cbom-*.tar.gz"))
    if len(wheels) != 1:
        errors.append(f"expected exactly 1 wheel in {dist_dir}, found {len(wheels)}: {wheels}")
    if len(sdists) != 1:
        errors.append(f"expected exactly 1 sdist in {dist_dir}, found {len(sdists)}: {sdists}")
    if errors:
        return errors

    whl_path = wheels[0]
    sdist_path = sdists[0]
    whl_ver: str | None = None
    sdist_ver: str | None = None

    with zipfile.ZipFile(whl_path, "r") as zf:
        infos = zf.infolist()
        names = [i.filename for i in infos]
        if not infos:
            errors.append(f"{whl_path.name}: empty wheel archive")
        for info in infos:
            zmode = info.external_attr >> 16
            if stat.S_ISLNK(zmode):
                errors.append(f"{whl_path.name}: symlink entry rejected: {info.filename!r}")
            zperm = stat.S_IMODE(zmode)
            if zperm != 0:
                req = 0o055 if info.is_dir() else 0o044
                if (zperm & req) != req:
                    errors.append(
                        f"{whl_path.name}: {info.filename!r} mode {oct(zperm)} lacks public read"
                    )
            _check_archive_path_hygiene(info.filename, whl_path.name, errors)

        meta_entries = [n for n in names if n.endswith(".dist-info/METADATA")]
        if len(meta_entries) != 1:
            errors.append(f"{whl_path.name}: expected 1 METADATA file, found {meta_entries!r}")
        else:
            meta_txt = zf.read(meta_entries[0]).decode("utf-8")
            whl_ver = _validate_metadata(
                meta_txt, f"{whl_path.name}:METADATA", expected_version, errors
            )

        if not any(n.endswith(".dist-info/licenses/LICENSE") for n in names):
            errors.append(f"{whl_path.name}: missing bundled .dist-info/licenses/LICENSE")

        for suffix in REQUIRED_BUNDLED_SUFFIXES:
            if suffix not in names:
                errors.append(f"{whl_path.name}: missing required bundled asset {suffix!r}")

    with tarfile.open(sdist_path, "r:gz") as tf:
        members = tf.getmembers()
        if not members:
            errors.append(f"{sdist_path.name}: empty sdist archive")
        names = [m.name for m in members]
        for m in members:
            if m.issym() or m.islnk() or not (m.isfile() or m.isdir()):
                errors.append(f"{sdist_path.name}: symlink/non-regular rejected: {m.name!r}")
            req = 0o055 if m.isdir() else 0o044
            if (m.mode & req) != req:
                errors.append(
                    f"{sdist_path.name}: {m.name!r} mode {oct(m.mode & 0o7777)} lacks public read"
                )
            _check_archive_path_hygiene(m.name, sdist_path.name, errors)

        pkg_infos = [m for m in members if m.isfile() and m.name.count("/") == 1 and m.name.endswith("/PKG-INFO")]
        if len(pkg_infos) != 1:
            errors.append(
                f"{sdist_path.name}: expected 1 top-level PKG-INFO, found {[m.name for m in pkg_infos]!r}"
            )
        else:
            fh = tf.extractfile(pkg_infos[0])
            if fh is None:
                errors.append(f"{sdist_path.name}: failed to extract PKG-INFO")
            else:
                sdist_ver = _validate_metadata(
                    fh.read().decode("utf-8"),
                    f"{sdist_path.name}:PKG-INFO",
                    expected_version,
                    errors,
                )

        if not any(n.count("/") == 1 and n.endswith("/LICENSE") for n in names):
            errors.append(f"{sdist_path.name}: missing top-level LICENSE file")
        if not any(n.count("/") == 1 and n.endswith("/README.md") for n in names):
            errors.append(f"{sdist_path.name}: missing top-level README.md file")
        for suffix in REQUIRED_BUNDLED_SUFFIXES:
            want_sdist_suffix = f"/src/{suffix}"
            if not any(n.endswith(want_sdist_suffix) for n in names):
                errors.append(
                    f"{sdist_path.name}: missing required bundled asset *{want_sdist_suffix!r}"
                )

    if whl_ver and sdist_ver and whl_ver != sdist_ver:
        errors.append(f"wheel version {whl_ver!r} != sdist version {sdist_ver!r}")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify pqcmap-cbom wheel and sdist PEP 639 metadata, assets, and hygiene."
    )
    parser.add_argument(
        "--dist-dir",
        type=pathlib.Path,
        required=True,
        help="Directory containing built pqcmap_cbom wheel and sdist artifacts.",
    )
    parser.add_argument(
        "--expected-version",
        default=None,
        help="Optional expected PEP 440 version string (e.g., 0.2.0 or 0.2.0rc1).",
    )
    args = parser.parse_args(argv)

    errors = verify_dist_dir(args.dist_dir, expected_version=args.expected_version)
    if errors:
        for err in errors:
            print(f"DIST_VERIFY_ERROR: {err}", file=sys.stderr)
        return 1
    print(f"PYTHON_DIST_VERIFY_PASS: {args.dist_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
