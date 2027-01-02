"""Wave 3 tests for verify_python_dist.py, render_homebrew_formula.py, and drift invariants."""

from __future__ import annotations

import asyncio
import importlib.util
import io
import shutil
import tarfile
import zipfile
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_script(name: str) -> ModuleType:
    path = REPO_ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _valid_metadata(version: str = "9.8.7", body: str | None = None) -> str:
    readme = body if body is not None else (
        "# pqcmap-cbom\n\n"
        "Offline DuckDB CBOM correlation, Mosca HNDL risk tiering, and NIST 2027 "
        "cryptographic transition policy gating for "
        "[PQCMap](https://github.com/NullEgress/PQCMap).\n\n"
        "Install with `pipx install \"pqcmap-cbom[ast]\"` and read the docs at "
        "[Starlight Docs](https://nullegress.github.io/PQCMap/).\n"
    )
    return (
        "Metadata-Version: 2.4\n"
        "Name: pqcmap-cbom\n"
        f"Version: {version}\n"
        "Requires-Python: >=3.12\n"
        "License-Expression: Apache-2.0\n"
        "License-File: LICENSE\n"
        "Description-Content-Type: text/markdown\n"
        "Project-URL: Homepage, https://github.com/NullEgress/PQCMap\n"
        "Project-URL: Documentation, https://nullegress.github.io/PQCMap/\n"
        "Project-URL: Repository, https://github.com/NullEgress/PQCMap\n"
        "Project-URL: Issues, https://github.com/NullEgress/PQCMap/issues\n"
        "Project-URL: Changelog, https://github.com/NullEgress/PQCMap/blob/main/CHANGELOG.md\n"
        "\n"
        f"{readme}"
    )


def _write_fake_dists(
    dist_dir: Path,
    *,
    whl_version: str = "9.8.7",
    sdist_version: str = "9.8.7",
    meta_text: str | None = None,
    extra_whl_entries: dict[str, bytes] | None = None,
    omit_policy: bool = False,
) -> None:
    dist_dir.mkdir(parents=True, exist_ok=True)
    meta = meta_text if meta_text is not None else _valid_metadata(whl_version)
    sdist_meta = meta_text if meta_text is not None else _valid_metadata(sdist_version)
    bundled = [
        "pqcmap_cbom/schemas/bom-1.6.schema.json",
        "pqcmap_cbom/schemas/bom-1.7.schema.json",
        "pqcmap_cbom/schemas/cryptography-defs.schema.json",
        "pqcmap_cbom/schemas/jsf-0.82.schema.json",
        "pqcmap_cbom/schemas/spdx.schema.json",
        "pqcmap_cbom/templates/dashboard.html.j2",
    ]
    if not omit_policy:
        bundled.append("pqcmap_cbom/policies/nist-transition-policy.json")

    whl_path = dist_dir / f"pqcmap_cbom-{whl_version}-py3-none-any.whl"
    with zipfile.ZipFile(whl_path, "w") as zf:
        def add_zip(name: str, data: bytes, mode: int = 0o100644) -> None:
            zi = zipfile.ZipInfo(name)
            zi.external_attr = mode << 16
            zf.writestr(zi, data)

        add_zip(f"pqcmap_cbom-{whl_version}.dist-info/METADATA", meta.encode("utf-8"))
        add_zip(f"pqcmap_cbom-{whl_version}.dist-info/licenses/LICENSE", b"Apache-2.0\n")
        for b in bundled:
            add_zip(b, b"{}\n")
        for k, v in (extra_whl_entries or {}).items():
            add_zip(k, v)

    sdist_path = dist_dir / f"pqcmap_cbom-{sdist_version}.tar.gz"
    top = f"pqcmap_cbom-{sdist_version}"
    with tarfile.open(sdist_path, "w:gz") as tf:
        def add_tar(name: str, data: bytes, mode: int = 0o644) -> None:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mode = mode
            tf.addfile(ti, io.BytesIO(data))

        add_tar(f"{top}/PKG-INFO", sdist_meta.encode("utf-8"))
        add_tar(f"{top}/LICENSE", b"Apache-2.0\n")
        add_tar(f"{top}/README.md", b"# pqcmap-cbom\n")
        for b in bundled:
            add_tar(f"{top}/src/{b}", b"{}\n")


def test_verify_python_dist_valid_and_adversarial(tmp_path: Path) -> None:
    mod = _load_script("verify_python_dist")

    ok_dir = tmp_path / "ok"
    _write_fake_dists(ok_dir, whl_version="9.8.7rc1", sdist_version="9.8.7rc1")
    assert mod.verify_dist_dir(ok_dir, expected_version="9.8.7rc1") == []

    rel_link_dir = tmp_path / "rel_link"
    bad_meta = _valid_metadata(
        body=(
            "# pqcmap-cbom\n\n"
            + ("Offline DuckDB analyzer description text. " * 6)
            + "\nSee [local doc](docs/cli-reference.md).\n"
        )
    )
    _write_fake_dists(rel_link_dir, meta_text=bad_meta)
    errs = mod.verify_dist_dir(rel_link_dir)
    assert any("relative or non-HTTP(S)" in e for e in errs)

    leak_dir = tmp_path / "leak"
    _write_fake_dists(leak_dir, extra_whl_entries={"tests/test_leak.py": b"x=1\n"})
    errs = mod.verify_dist_dir(leak_dir)
    assert any("forbidden non-runtime path" in e for e in errs)

    db_leak_dir = tmp_path / "dbleak"
    _write_fake_dists(db_leak_dir, extra_whl_entries={"pqcmap_cbom/state.duckdb": b"db"})
    errs = mod.verify_dist_dir(db_leak_dir)
    assert any("forbidden secret/DB artifact" in e for e in errs)

    no_pol_dir = tmp_path / "nopol"
    _write_fake_dists(no_pol_dir, omit_policy=True)
    errs = mod.verify_dist_dir(no_pol_dir)
    assert any("nist-transition-policy.json" in e for e in errs)

    mismatch_dir = tmp_path / "mismatch"
    _write_fake_dists(mismatch_dir, whl_version="9.8.7", sdist_version="9.8.8")
    errs = mod.verify_dist_dir(mismatch_dir)
    assert any("wheel version" in e for e in errs)


def test_render_homebrew_formula_valid_and_fail_closed(tmp_path: Path) -> None:
    mod = _load_script("render_homebrew_formula")
    sha_lines = [
        f"{'1' * 64}  pqcmap-9.8.7-darwin-arm64.tar.gz",
        f"{'2' * 64}  pqcmap-9.8.7-darwin-amd64.tar.gz",
        f"{'3' * 64}  pqcmap-9.8.7-linux-arm64.tar.gz",
        f"{'4' * 64}  pqcmap-9.8.7-linux-amd64.tar.gz",
        f"{'5' * 64}  pqcmap-9.8.7-windows-amd64.zip",
    ]
    sums_file = tmp_path / "SHA256SUMS"
    sums_file.write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
    out_rb = tmp_path / "Formula" / "pqcmap.rb"

    rc = mod.main(
        [
            "--tag",
            "v9.8.7",
            "--checksums",
            str(sums_file),
            "--output",
            str(out_rb),
        ]
    )
    assert rc == 0
    rb_text = out_rb.read_text(encoding="utf-8")
    assert "class Pqcmap < Formula" in rb_text
    assert 'license "Apache-2.0"' in rb_text
    assert 'version "9.8.7"' in rb_text
    want_arm_url = (
        "https://github.com/NullEgress/PQCMap/releases/download/"
        "v9.8.7/pqcmap-9.8.7-darwin-arm64.tar.gz"
    )
    assert want_arm_url in rb_text
    assert f'sha256 "{"1" * 64}"' in rb_text
    assert f'sha256 "{"4" * 64}"' in rb_text

    ruby_bin = shutil.which("ruby")
    if ruby_bin:
        async def _check_ruby() -> int:
            proc = await asyncio.create_subprocess_exec(
                ruby_bin,
                "-c",
                str(out_rb),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await proc.communicate()
            return proc.returncode or 0

        assert asyncio.run(_check_ruby()) == 0

    # Missing darwin-arm64 archive must fail closed
    incomplete = tmp_path / "SHA256SUMS.incomplete"
    incomplete.write_text("\n".join(sha_lines[1:]) + "\n", encoding="utf-8")
    assert (
        mod.main(
            [
                "--version",
                "9.8.7",
                "--checksums",
                str(incomplete),
                "--output",
                str(tmp_path / "bad.rb"),
            ]
        )
        == 1
    )

    with pytest.raises(ValueError, match="must equal"):
        mod.render_formula(
            version="9.8.7",
            tag="v9.8.8",
            checksums=mod.parse_checksums("\n".join(sha_lines)),
        )


def test_drift_gate_packaging_and_policy_invariants(tmp_path: Path) -> None:
    drift = _load_script("check_release_drift")
    assert drift.check_nist_policy_and_packaging_invariants(REPO_ROOT) == []

    # Copy minimal repo layout and mutate one policy copy to prove fail-closed drift detection
    for rel in (
        "LICENSE",
        "analyzer/LICENSE",
        "analyzer/README.md",
        "analyzer/pyproject.toml",
        "packaging/nist-transition-policy.json",
        "internal/nistpolicy/nist-transition-policy.json",
        "analyzer/src/pqcmap_cbom/policies/nist-transition-policy.json",
        "scripts/verify_python_dist.py",
        "scripts/render_homebrew_formula.py",
    ):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes((REPO_ROOT / rel).read_bytes())

    assert drift.check_nist_policy_and_packaging_invariants(tmp_path) == []
    (tmp_path / "internal/nistpolicy/nist-transition-policy.json").write_text(
        "{}\n", encoding="utf-8"
    )
    errs = drift.check_nist_policy_and_packaging_invariants(tmp_path)
    assert any("NIST transition policy drift" in e for e in errs)
