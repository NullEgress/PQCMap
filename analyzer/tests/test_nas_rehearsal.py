"""4-pillar unit and adversarial gate tests for PQCMap NAS rehearsal (CI3-10 / CI3-15)."""

from __future__ import annotations

import ast
import asyncio
import io
import json
import os
import re
import shutil
import stat
import struct
import sys
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

import pytest

import pqcmap_cbom

REPO_ROOT = Path(__file__).resolve().parents[2]
LAB_DIR = REPO_ROOT / "lab"
SCRIPTS_DIR = REPO_ROOT / "scripts"
DOCS_DIR = REPO_ROOT / "docs"
DOCKERFILE = LAB_DIR / "Dockerfile.rehearsal"
REHEARSAL_SH = SCRIPTS_DIR / "nas-pqcmap-rehearsal.sh"
RUN_LAB_SH = SCRIPTS_DIR / "run-pqcmap-lab.sh"
DEMO_ENV_SH = DOCS_DIR / "demo" / "demo-env.sh"
INIT_MLDSA_CA_SH = LAB_DIR / "configs" / "mldsa-ca" / "init-mldsa-ca.sh"
BASH_BIN = shutil.which("bash") or "/bin/bash"
UNSAFE_TMP = os.sep + "tmp"
UNSAFE_VAR = os.sep + "var"
UNSAFE_ETC = os.sep + "etc"
RFC1918_IPV4_RE = re.compile(
    r"\b(?:10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}"
    r"|192\.168\.[0-9]{1,3}\.[0-9]{1,3}"
    r"|172\.(?:1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3})\b"
)

REQUIRED_TRACKED_FILES: tuple[str, ...] = (
    "LICENSE",
    "README.md",
    "SECURITY.md",
    "CHANGELOG.md",
    "Makefile",
    "go.mod",
    "go.sum",
    "analyzer/pyproject.toml",
    "analyzer/MANIFEST.in",
    "analyzer/README.md",
    "analyzer/LICENSE",
    "packaging/nist-transition-policy.json",
    "internal/nistpolicy/nist-transition-policy.json",
    "analyzer/src/pqcmap_cbom/policies/nist-transition-policy.json",
    "scripts/verify_python_dist.py",
    "scripts/render_homebrew_formula.py",
    "packaging/requirements-build.txt",
    "packaging/requirements-runtime.txt",
    "packaging/requirements-ast.txt",
    "packaging/requirements-ci.txt",
    "site/package.json",
    "site/package-lock.json",
    "lab/Dockerfile.rehearsal",
    "lab/telemetry/lab_report.md",
    "lab/telemetry/lab_dashboard.html",
    ".github/workflows/ci.yml",
    ".github/workflows/release-rehearsal.yml",
    ".github/workflows/release.yml",
)

EXPECTED_DIGESTS: dict[str, str] = {
    "golang:1.27.0-bookworm": (
        "ded31c68586d2e49e760acc2e65a884b23d032e9bbbed0ae0c55abd3fcaf4452"
    ),
    "node:24-bookworm-slim": (
        "57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202"
    ),
    "anchore/syft:v1.34.2": (
        "ee1df8b04a53e303238785d200c07d76af70ba401c94735c05867f6e4799b80f"
    ),
    "python:3.12-slim-bookworm": (
        "632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2"
    ),
}


@dataclass(frozen=True)
class _ProcResult:
    returncode: int
    stdout: str
    stderr: str


def _run(
    args: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
) -> _ProcResult:
    async def _exec() -> _ProcResult:
        proc = await asyncio.create_subprocess_exec(
            *args,
            env=env,
            cwd=str(cwd) if cwd is not None else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out_b, err_b = await proc.communicate()
        rc = proc.returncode if proc.returncode is not None else -1
        return _ProcResult(
            rc,
            out_b.decode("utf-8", errors="replace"),
            err_b.decode("utf-8", errors="replace"),
        )

    return asyncio.run(_exec())


def _extract_marked_section(path: Path, begin: str, end: str) -> str:
    content = path.read_text(encoding="utf-8")
    start_idx = content.find(begin)
    end_idx = content.find(end)
    assert start_idx != -1, f"missing marker {begin!r} in {path}"
    assert end_idx != -1, f"missing marker {end!r} in {path}"
    assert end_idx > start_idx, f"marker {end!r} precedes {begin!r} in {path}"
    return content[start_idx + len(begin) : end_idx].strip()


def _extract_bash_function(path: Path, name: str) -> str:
    content = path.read_text(encoding="utf-8")
    match = re.search(
        rf"^{re.escape(name)}\(\)\s*\{{.*?^\}}",
        content,
        re.MULTILINE | re.DOTALL,
    )
    assert match is not None, f"bash function {name!r} not found in {path}"
    return match.group(0)


def _make_logging_stubs(tmp_path: Path, *, ssh_exit: int = 255) -> tuple[Path, Path, Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    docker_log = tmp_path / "docker.log"
    ssh_log = tmp_path / "ssh.log"
    docker_stub = bin_dir / "docker"
    docker_stub.write_text(
        f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{docker_log}"\nexit 255\n',
        encoding="utf-8",
    )
    docker_stub.chmod(0o755)
    ssh_stub = bin_dir / "ssh"
    ssh_stub.write_text(
        f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{ssh_log}"\nexit {ssh_exit}\n',
        encoding="utf-8",
    )
    ssh_stub.chmod(0o755)
    return bin_dir, docker_log, ssh_log


def _git_clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    return env


def _build_fixture_repo(tmp_path: Path) -> tuple[Path, Path]:
    """Create an isolated git working tree containing nas-pqcmap-rehearsal.sh and assets."""
    repo = tmp_path / "fixture_repo"
    repo.mkdir()
    git_env = _git_clean_env()
    assert _run(["git", "init"], cwd=repo, env=git_env).returncode == 0
    email_cmd = ["git", "config", "user.email", "ci@example.invalid"]
    assert _run(email_cmd, cwd=repo, env=git_env).returncode == 0
    assert (
        _run(["git", "config", "user.name", "CI Fixture"], cwd=repo, env=git_env).returncode == 0
    )

    for rel in REQUIRED_TRACKED_FILES:
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f"fixture:{rel}\n", encoding="utf-8")
        target.chmod(0o644)

    for static_rel in ("docs/guide.md", "assets/logo.svg"):
        asset = repo / static_rel
        asset.parent.mkdir(parents=True, exist_ok=True)
        asset.write_text("static-fixture\n", encoding="utf-8")
        asset.chmod(0o644)

    script_dst = repo / "scripts" / "nas-pqcmap-rehearsal.sh"
    script_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(REHEARSAL_SH, script_dst)
    script_dst.chmod(0o755)

    assert _run(["git", "add", "."], cwd=repo, env=git_env).returncode == 0
    assert (
        _run(["git", "commit", "--no-gpg-sign", "-m", "fixture"], cwd=repo, env=git_env).returncode
        == 0
    )
    return repo, script_dst


def _minimal_elf64(*, include_pt_interp: bool) -> bytes:
    """Construct a minimal valid little-endian ELF64 header with 1 program header."""
    p_type = 3 if include_pt_interp else 1  # PT_INTERP=3, PT_LOAD=1
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    header_rest = struct.pack(
        "<HHIQQQIHHHHHH",
        2,  # ET_EXEC
        62,  # EM_X86_64
        1,  # EV_CURRENT
        0x401000,  # e_entry
        64,  # e_phoff
        0,  # e_shoff
        0,  # e_flags
        64,  # e_ehsize
        56,  # e_phentsize
        1,  # e_phnum
        0,  # e_shentsize
        0,  # e_shnum
        0,  # e_shstrndx
    )
    phdr = struct.pack("<IIQQQQQQ", p_type, 5, 0, 0x400000, 0x400000, 120, 120, 0x1000)
    return e_ident + header_rest + phdr


class TestDockerfileRehearsalInvariants:
    """Pillar 1: Dockerfile.rehearsal @sha256 pins, non-root USER, hash-locked pip."""

    def test_all_from_instructions_match_verified_multiarch_digests(self) -> None:
        content = DOCKERFILE.read_text(encoding="utf-8")
        from_lines = [
            line.strip() for line in content.splitlines() if line.strip().startswith("FROM ")
        ]
        assert len(from_lines) == 4
        seen_images: dict[str, str] = {}
        for line in from_lines:
            assert ":latest" not in line
            assert "@sha256:" in line
            ref = line.split()[1]
            image_tag, digest = ref.split("@sha256:", 1)
            assert re.fullmatch(r"[0-9a-f]{64}", digest) is not None
            seen_images[image_tag] = digest
        assert seen_images == EXPECTED_DIGESTS

    def test_non_root_final_user_65534(self) -> None:
        content = DOCKERFILE.read_text(encoding="utf-8")
        user_lines = [
            line.strip() for line in content.splitlines() if line.strip().startswith("USER ")
        ]
        assert user_lines == ["USER 65534:65534"]

    def test_every_pip_command_is_hash_locked_and_binary_only(self) -> None:
        content = DOCKERFILE.read_text(encoding="utf-8")
        joined = content.replace("\\\n", " ")
        pip_cmds = [
            seg.strip()
            for seg in re.split(r"&&|;", joined)
            if "/pip install " in seg or "/pip download " in seg or "pip install " in seg
        ]
        assert len(pip_cmds) == 3
        for cmd in pip_cmds:
            assert "--no-cache-dir" in cmd
            assert "--require-hashes" in cmd
            assert "--only-binary=:all:" in cmd
            assert "/opt/packaging/requirements-" in cmd
        assert content.count("/bin/pip check") == 2

    def test_offline_and_git_isolation_env_vars(self) -> None:
        content = DOCKERFILE.read_text(encoding="utf-8")
        for token in (
            "GOTOOLCHAIN=local",
            'GOTOOLCHAIN="local"',
            'GOMODCACHE="/opt/gomodcache"',
            'GOPROXY="off"',
            'PIP_DISABLE_PIP_VERSION_CHECK="1"',
            'SYFT_CHECK_FOR_APP_UPDATE="false"',
            'ASTRO_TELEMETRY_DISABLED="1"',
            'GIT_CONFIG_GLOBAL="/dev/null"',
            'GIT_CONFIG_NOSYSTEM="1"',
            "go mod download all",
        ):
            assert token in content


class TestRehearsalScriptSyntaxAndContainmentInvariants:
    """Pillar 2: ShellCheck, AST parsing, and Stage-2 containment invariants."""

    def test_script_mode_and_zero_suppressions(self) -> None:
        mode = stat.S_IMODE(os.stat(REHEARSAL_SH).st_mode)
        assert mode == 0o755
        content = REHEARSAL_SH.read_text(encoding="utf-8")
        assert "set -euo pipefail" in content
        assert "umask 077" in content
        suppress_directive = "shellcheck" + " " + "disable"
        assert suppress_directive not in content
        assert "rsync -a" not in content
        assert "cp -a " not in content
        assert "cp -RP " not in content
        expected_rsync = (
            "-rtz --executability --delete --no-links --no-devices "
            "--no-specials --no-owner --no-group"
        )
        assert expected_rsync in content

    def test_zero_private_lan_ip_literals_in_owned_files(self) -> None:
        cgnat_re = re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b")
        ula_re = re.compile(r"(?i)\bf[cd][0-9a-f]{2}:[0-9a-f:]*:")
        host_path_re = re.compile(
            r"(?:/home/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+|/mnt/[A-Za-z0-9._-]+)"
        )
        user_ipv4_re = re.compile(r"\b[a-z0-9._-]+@\d{1,3}(?:\.\d{1,3}){3}\b")
        for path in (DOCKERFILE, REHEARSAL_SH, Path(__file__)):
            text = path.read_text(encoding="utf-8")
            hits = RFC1918_IPV4_RE.findall(text)
            assert hits == [], f"private RFC 1918 IPv4 literal leaked in {path.name}: {hits}"
            assert cgnat_re.findall(text) == [], f"CGNAT IPv4 literal leaked in {path.name}"
            assert ula_re.findall(text) == [], f"ULA IPv6 literal leaked in {path.name}"
            assert host_path_re.findall(text) == [], (
                f"identifying local filesystem path literal leaked in {path.name}"
            )
            if path != Path(__file__):
                assert user_ipv4_re.findall(text) == [], (
                    f"hardcoded user@ipv4 literal leaked in {path.name}"
                )

    def test_outer_script_passes_bash_n_and_shellcheck(self) -> None:
        res_n = _run([BASH_BIN, "-n", str(REHEARSAL_SH)])
        assert res_n.returncode == 0, res_n.stderr
        res_sc = _run(["shellcheck", "--norc", "-s", "bash", str(REHEARSAL_SH)])
        assert res_sc.returncode == 0, res_sc.stdout + res_sc.stderr

    def test_all_embedded_and_composed_heredoc_streams_pass_bash_n_and_shellcheck(self) -> None:
        txt = REHEARSAL_SH.read_text(encoding="utf-8")
        stage2 = _extract_marked_section(
            REHEARSAL_SH, "# BEGIN_STAGE2_CONTAINER_SCRIPT", "# END_STAGE2_CONTAINER_SCRIPT"
        )
        safe_remote_m = re.search(
            r"cat <<'SAFE_REMOTE_WORK_SH'\n(.*?)\nSAFE_REMOTE_WORK_SH", txt, re.DOTALL
        )
        mkdir_m = re.search(r"<<'MKDIR_SH'\n(.*?)\nMKDIR_SH", txt, re.DOTALL)
        remote_clean_m = re.search(
            r"cat <<'REMOTE_CLEAN_SH'\n(.*?)\nREMOTE_CLEAN_SH", txt, re.DOTALL
        )
        docker_exec_a_m = re.search(
            r"cat <<'DOCKER_EXEC_SH'\n(.*?)\nDOCKER_EXEC_SH", txt, re.DOTALL
        )
        docker_exec_b_m = re.search(
            r"cat <<'DOCKER_EXEC_END'\n(.*?)\nDOCKER_EXEC_END", txt, re.DOTALL
        )
        remote_hdr_m = re.search(
            r"cat <<'REMOTE_EXEC_HDR'\n(.*?)\nREMOTE_EXEC_HDR", txt, re.DOTALL
        )
        assert safe_remote_m is not None
        assert mkdir_m is not None
        assert remote_clean_m is not None
        assert docker_exec_a_m is not None
        assert docker_exec_b_m is not None
        assert remote_hdr_m is not None

        local_exec = (
            f"{docker_exec_a_m.group(1)}\n{stage2}\n{docker_exec_b_m.group(1)}"
        )
        remote_clean = f"{safe_remote_m.group(1)}\n{remote_clean_m.group(1)}"
        remote_exec = f"{safe_remote_m.group(1)}\n{remote_hdr_m.group(1)}\n{local_exec}"

        suppress_directive = "shellcheck" + " " + "disable"
        streams = {
            "stage2": stage2,
            "mkdir_sh": mkdir_m.group(1),
            "remote_clean": remote_clean,
            "local_exec": local_exec,
            "remote_exec": remote_exec,
        }
        for label, stream in streams.items():
            assert suppress_directive not in stream, f"suppression found in {label}"
            with tempfile.NamedTemporaryFile(mode="w", suffix=".sh", delete=False) as fh:
                fh.write("#!/usr/bin/env bash\n" + stream + "\n")
                tmp_script = Path(fh.name)
            try:
                res_n = _run([BASH_BIN, "-n", str(tmp_script)])
                assert res_n.returncode == 0, f"{label} bash -n failed: {res_n.stderr}"
                res_sc = _run(["shellcheck", "--norc", "-s", "bash", str(tmp_script)])
                assert res_sc.returncode == 0, (
                    f"{label} shellcheck --norc -s bash failed: {res_sc.stdout}{res_sc.stderr}"
                )
            finally:
                tmp_script.unlink(missing_ok=True)

    def test_embedded_pyeof_blocks_parse_python312_with_zero_asserts(self) -> None:
        content = REHEARSAL_SH.read_text(encoding="utf-8")
        blocks = re.findall(r"<<'PYEOF'\n(.*?)\nPYEOF", content, re.DOTALL)
        assert len(blocks) == 5
        for idx, block in enumerate(blocks, 1):
            tree = ast.parse(block, filename=f"pyeof_{idx}.py", feature_version=(3, 12))
            assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))

    def test_docker_run_and_stage2_gate_invariants(self) -> None:
        outer = REHEARSAL_SH.read_text(encoding="utf-8")
        assert "-quit" not in outer
        assert '-v "$STAGE_DIR:/src:ro"' not in outer
        for flag in (
            'docker build --force-rm --label "pqcmap.rehearsal.run=${RUN_ID}"',
            'docker run --rm -i --name "$CTR_NAME"',
            '--label "pqcmap.rehearsal.run=${RUN_ID}"',
            "--network none",
            "--user 65534:65534",
            "--cap-drop ALL",
            "--security-opt no-new-privileges:true",
            "--read-only",
            "--memory 8g",
            "--cpus 6",
            "--pids-limit 512",
            '--mount "type=bind,source=$STAGE_DIR,target=/src,readonly"',
            "-e GOPROXY=off",
            "-e GOTOOLCHAIN=local",
            "-e GIT_CONFIG_GLOBAL=/dev/null",
            "-e GIT_CONFIG_NOSYSTEM=1",
            "-o ServerAliveInterval=15",
            "-o ServerAliveCountMax=3",
            "--from0 --files-from=-",
            'grep -Fxq "PQCMAP_NAS_REHEARSAL_PASS" "$STAGE2_LOG"',
        ):
            assert flag in outer

        stage2 = _extract_marked_section(
            REHEARSAL_SH, "# BEGIN_STAGE2_CONTAINER_SCRIPT", "# END_STAGE2_CONTAINER_SCRIPT"
        )
        cp_work = f"cp -R --no-dereference --preserve=mode /src/. {UNSAFE_TMP}/work/"
        cp_site = (
            "cp -R --no-dereference --preserve=mode /opt/site-node_modules "
            f"{UNSAFE_TMP}/work/site/node_modules"
        )
        for gate_token in (
            cp_work,
            cp_site,
            'NEG_TAG="v0.0.0"',
            'scripts/check_release_drift.py --tag "$NEG_TAG"',
            "GOOS=windows GOARCH=amd64 go vet ./...",
            "GOOS=darwin GOARCH=arm64 go vet ./...",
            "go mod tidy -diff",
            'GOOS=windows GOARCH=amd64 go test -c -o /dev/null "$pkg"',
            'GOOS=darwin GOARCH=arm64 go test -c -o /dev/null "$pkg"',
            "shellcheck --norc -s bash scripts/*.sh docs/demo/*.sh",
            "go test -count=1 -race -p 4 -timeout 10m ./...",
            "GOMAXPROCS=1 go test -v -count=30 -race",
            "TestPerIPAliasConcurrencyLimit|TestDirectRunHostExclusionAndNormalizedHostGate",
            'grep -Fq "no tests to run" "$stress_log"',
            'grep -Fq -- "--- PASS: ${required_stress_test}" "$stress_log"',
            "/opt/venv-test/bin/pytest -q -W error::DeprecationWarning analyzer/tests",
            "--owner=0 --group=0 --numeric-owner",
            "umask 022 &&",
            "/opt/venv-build/bin/python -m build --no-isolation --outdir",
            "syft dir:.",
            'cdx.get("bomFormat") != "CycloneDX"',
            'spdx_ver.startswith("SPDX-")',
            "allow-loopback-pinentry",
            "--quick-generate-key",
            "gpg --verify",
            "--find-links /opt/wheelhouse",
            "--require-hashes",
            "--only-binary=:all:",
            'if [[ "$ver_out" != "pqcmap ${VERSION} ("* ]]; then',
            "npm run build",
            "npm run verify:dist",
            'echo "PQCMAP_NAS_REHEARSAL_PASS"',
        ):
            assert gate_token in stage2


class TestRehearsalRuntimeFailClosedGates:
    """Pillar 3 & 4: Behavioral & adversarial fail-closed execution tests."""

    @pytest.mark.parametrize(
        ("uid_val", "gid_val"),
        [("0", "1000"), ("1000", "0"), ("0", "0"), ("root", "1000"), ("1000", "wheel")],
    )
    def test_uid_gid_zero_or_non_numeric_rejected_before_docker_or_ssh(
        self, tmp_path: Path, uid_val: str, gid_val: str
    ) -> None:
        bin_dir, docker_log, ssh_log = _make_logging_stubs(tmp_path)
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["LAB_UID"] = uid_val
        env["LAB_GID"] = gid_val
        res = _run([BASH_BIN, str(REHEARSAL_SH), "--local"], env=env)
        assert res.returncode == 1
        assert "UID" in res.stderr and "GID" in res.stderr
        assert not docker_log.exists()
        assert not ssh_log.exists()

    def test_help_and_mutually_exclusive_or_unknown_cli_flags(self, tmp_path: Path) -> None:
        bin_dir, docker_log, ssh_log = _make_logging_stubs(tmp_path)
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"

        res_help = _run([BASH_BIN, str(REHEARSAL_SH), "--help"], env=env)
        assert res_help.returncode == 0
        assert "Usage:" in res_help.stdout

        res_conflict = _run(
            [BASH_BIN, str(REHEARSAL_SH), "--local", "--remote", "user@192.0.2.1"],
            env=env,
        )
        assert res_conflict.returncode == 1
        assert "mutually exclusive" in res_conflict.stderr

        res_unknown = _run([BASH_BIN, str(REHEARSAL_SH), "--unknown-flag"], env=env)
        assert res_unknown.returncode == 1

        env_no_host = env.copy()
        env_no_host.pop("PQCMAP_NAS_HOST", None)
        env_no_host.pop("PQCMAP_REMOTE_HOST", None)
        res_no_host = _run([BASH_BIN, str(REHEARSAL_SH)], env=env_no_host)
        assert res_no_host.returncode == 1
        assert "PQCMAP_NAS_HOST=user@lab-host.example" in res_no_host.stderr
        assert "--local" in res_no_host.stderr
        assert not docker_log.exists()
        assert not ssh_log.exists()

    @pytest.mark.parametrize(
        "bad_host",
        ["", "bad host", "-opt@host", "u@h..x", "u@-host", "u@host-"],
    )
    def test_invalid_remote_host_rejected_without_ssh_or_docker(
        self, tmp_path: Path, bad_host: str
    ) -> None:
        bin_dir, docker_log, ssh_log = _make_logging_stubs(tmp_path)
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["PQCMAP_NAS_HOST"] = bad_host
        res = _run([BASH_BIN, str(REHEARSAL_SH)], env=env)
        assert res.returncode == 1
        assert not ssh_log.exists()
        assert not docker_log.exists()

    @pytest.mark.parametrize(
        "bad_root",
        [
            "relative/path",
            "/",
            f"{UNSAFE_TMP}/../etc",
            f"{UNSAFE_TMP}//dup",
            f"{UNSAFE_TMP}/./dot",
        ],
    )
    def test_invalid_remote_work_root_rejected_without_ssh_or_docker(
        self, tmp_path: Path, bad_root: str
    ) -> None:
        bin_dir, docker_log, ssh_log = _make_logging_stubs(tmp_path)
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["PQCMAP_NAS_HOST"] = "user@192.0.2.1"
        env["PQCMAP_REMOTE_WORK_ROOT"] = bad_root
        res = _run([BASH_BIN, str(REHEARSAL_SH)], env=env)
        assert res.returncode == 1
        assert "invalid PQCMAP_REMOTE_WORK_ROOT" in res.stderr
        assert not ssh_log.exists()
        assert not docker_log.exists()

    def test_clean_tree_gate_rejects_untracked_required_file(self, tmp_path: Path) -> None:
        repo, script_dst = _build_fixture_repo(tmp_path)
        git_env = _git_clean_env()
        assert (
            _run(
                ["git", "rm", "--cached", "lab/Dockerfile.rehearsal"],
                cwd=repo,
                env=git_env,
            ).returncode
            == 0
        )
        bin_dir, docker_log, ssh_log = _make_logging_stubs(tmp_path)
        env = _git_clean_env()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        res = _run([BASH_BIN, str(script_dst), "--local"], cwd=repo, env=env)
        assert res.returncode == 1
        assert "lab/Dockerfile.rehearsal" in res.stderr
        assert "not tracked in git" in res.stderr
        assert not docker_log.exists()
        assert not ssh_log.exists()

    def test_clean_tree_gate_rejects_gitignored_required_file(self, tmp_path: Path) -> None:
        repo, script_dst = _build_fixture_repo(tmp_path)
        (repo / ".gitignore").write_text("SECURITY.md\n", encoding="utf-8")
        bin_dir, docker_log, ssh_log = _make_logging_stubs(tmp_path)
        env = _git_clean_env()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        res = _run([BASH_BIN, str(script_dst), "--local"], cwd=repo, env=env)
        assert res.returncode == 1
        assert "SECURITY.md" in res.stderr
        assert "matched by .gitignore" in res.stderr
        assert not docker_log.exists()
        assert not ssh_log.exists()

    def test_clean_tree_gate_rejects_0600_static_asset(self, tmp_path: Path) -> None:
        repo, script_dst = _build_fixture_repo(tmp_path)
        (repo / "docs" / "guide.md").chmod(0o600)
        bin_dir, docker_log, ssh_log = _make_logging_stubs(tmp_path)
        env = _git_clean_env()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        res = _run([BASH_BIN, str(script_dst), "--local"], cwd=repo, env=env)
        assert res.returncode == 1
        assert "docs/guide.md" in res.stderr
        assert "lacks group/other read bits" in res.stderr
        assert not docker_log.exists()
        assert not ssh_log.exists()

    def test_unreachable_remote_host_fails_closed_without_local_docker_fallback(
        self, tmp_path: Path
    ) -> None:
        repo, script_dst = _build_fixture_repo(tmp_path)
        bin_dir, docker_log, ssh_log = _make_logging_stubs(tmp_path, ssh_exit=255)
        env = _git_clean_env()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["PQCMAP_NAS_HOST"] = "user@192.0.2.1"
        env.pop("PQCMAP_REMOTE_HOST", None)

        res_remote = _run([BASH_BIN, str(script_dst)], cwd=repo, env=env)
        assert res_remote.returncode == 1
        assert "user@192.0.2.1" in res_remote.stderr
        assert "refusing local fallback" in res_remote.stderr
        assert ssh_log.exists() and "user@192.0.2.1" in ssh_log.read_text(encoding="utf-8")
        assert not docker_log.exists()

    def test_docker_executor_enforces_interactive_stdin_and_pass_sentinel(
        self, tmp_path: Path
    ) -> None:
        txt = REHEARSAL_SH.read_text(encoding="utf-8")
        stage2_m = re.search(
            r"cat <<'REHEARSAL_STAGE2_SH'\n(.*?)\nREHEARSAL_STAGE2_SH", txt, re.DOTALL
        )
        docker_exec_a = re.search(
            r"cat <<'DOCKER_EXEC_SH'\n(.*?)\nDOCKER_EXEC_SH", txt, re.DOTALL
        )
        docker_exec_b = re.search(
            r"cat <<'DOCKER_EXEC_END'\n(.*?)\nDOCKER_EXEC_END", txt, re.DOTALL
        )
        assert stage2_m is not None and docker_exec_a is not None and docker_exec_b is not None
        exec_script = tmp_path / "exec_test.sh"
        body = f"{docker_exec_a.group(1)}\n{stage2_m.group(1)}\n{docker_exec_b.group(1)}"
        exec_script.write_text(f"#!/usr/bin/env bash\n{body}\n", encoding="utf-8")
        exec_script.chmod(0o755)

        stage_dir = tmp_path / "work_parent" / "src"
        (stage_dir / "lab").mkdir(parents=True)
        (stage_dir / "lab" / "Dockerfile.rehearsal").write_text("FROM scratch\n", encoding="utf-8")

        stub_dir = tmp_path / "docker_stubs"
        stub_dir.mkdir()
        stdin_capture = tmp_path / "stdin_bytes.txt"
        docker_stub = stub_dir / "docker"
        docker_stub.write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'sub="$1"; shift\n'
            'if [ "$sub" = "run" ]; then\n'
            "  saw_i=0\n"
            '  for a in "$@"; do\n'
            '    if [ "$a" = "-i" ]; then saw_i=1; fi\n'
            "  done\n"
            '  if [ "$saw_i" -ne 1 ]; then echo "missing -i" >&2; exit 99; fi\n'
            f'  cat > "{stdin_capture}"\n'
            '  if [ "${EMIT_SENTINEL:-0}" = "1" ]; then\n'
            '    echo "PQCMAP_NAS_REHEARSAL_PASS"\n'
            "  fi\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        docker_stub.chmod(0o755)

        env = os.environ.copy()
        env["PATH"] = f"{stub_dir}:{env.get('PATH', '')}"

        # Case 1: docker run exits 0 WITHOUT sentinel (simulating missing -i / premature EOF).
        env["EMIT_SENTINEL"] = "0"
        res_no_sentinel = _run(
            [
                BASH_BIN,
                str(exec_script),
                str(stage_dir),
                "pqcmap-rehearsal-run1",
                "img:ephemeral",
                "ctr-run",
            ],
            env=env,
        )
        assert res_no_sentinel.returncode == 1
        assert "PQCMAP_NAS_REHEARSAL_PASS" in res_no_sentinel.stderr
        assert "BEGIN_STAGE2_CONTAINER_SCRIPT" in stdin_capture.read_text(encoding="utf-8")

        # Case 2: docker run receives -i + stdin and emits sentinel -> exits 0 cleanly.
        env["EMIT_SENTINEL"] = "1"
        res_with_sentinel = _run(
            [
                BASH_BIN,
                str(exec_script),
                str(stage_dir),
                "pqcmap-rehearsal-run1",
                "img:ephemeral",
                "ctr-run",
            ],
            env=env,
        )
        assert res_with_sentinel.returncode == 0, res_with_sentinel.stderr

    def test_cp_preserve_mode_retains_0755_under_umask_077(self, tmp_path: Path) -> None:
        src_dir = tmp_path / "src"
        dst_dir = tmp_path / "dst"
        (src_dir / "scripts").mkdir(parents=True)
        dst_dir.mkdir()
        exec_file = src_dir / "scripts" / "nas-pqcmap-rehearsal.sh"
        exec_file.write_text("#!/usr/bin/env bash\n", encoding="utf-8")
        exec_file.chmod(0o755)
        reg_file = src_dir / "LICENSE"
        reg_file.write_text("Apache-2.0\n", encoding="utf-8")
        reg_file.chmod(0o644)

        cmd = (
            "set -euo pipefail; umask 077; "
            'cp -R --no-dereference --preserve=mode "$1/." "$2/"; '
            'chmod -R u+rwX "$2"'
        )
        res = _run([BASH_BIN, "-c", cmd, "--", str(src_dir), str(dst_dir)])
        assert res.returncode == 0, res.stderr
        copied_sh = dst_dir / "scripts" / "nas-pqcmap-rehearsal.sh"
        assert stat.S_IMODE(copied_sh.stat().st_mode) == 0o755
        assert stat.S_IMODE((dst_dir / "LICENSE").stat().st_mode) == 0o644


class TestDarwinSSVAndTarballValidators:
    """Pillar 4: 6-point Darwin SSV cross-script parity and Stage-6/Stage-8 validators."""

    def test_symlinked_tmpdir_rejected_on_linux(self, tmp_path: Path) -> None:
        real_dir = tmp_path / "real_tmp"
        real_dir.mkdir()
        link_dir = tmp_path / "link_tmp"
        link_dir.symlink_to(real_dir)
        bin_dir, docker_log, ssh_log = _make_logging_stubs(tmp_path)
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["TMPDIR"] = str(link_dir)
        res = _run([BASH_BIN, str(REHEARSAL_SH), "--local"], env=env)
        assert res.returncode == 1
        assert "symlink or non-dir" in res.stderr
        assert not docker_log.exists()
        assert not ssh_log.exists()

    def test_darwin_ssv_helper_byte_identical_across_all_four_scripts(self) -> None:
        canonical = _extract_bash_function(RUN_LAB_SH, "is_verified_darwin_ssv_link")
        for script_path in (REHEARSAL_SH, DEMO_ENV_SH, INIT_MLDSA_CA_SH):
            extracted = _extract_bash_function(script_path, "is_verified_darwin_ssv_link")
            assert extracted == canonical, f"Darwin SSV helper drifted in {script_path}"
        assert UNSAFE_TMP in canonical
        assert UNSAFE_VAR in canonical
        assert UNSAFE_ETC not in canonical
        assert "printf 'x'" in canonical

    def test_six_point_darwin_ssv_function_gates(self, tmp_path: Path) -> None:
        raw_ssv = _extract_bash_function(REHEARSAL_SH, "is_verified_darwin_ssv_link")
        val_fn = _extract_bash_function(REHEARSAL_SH, "validate_base_tmp_dir")
        sim_root = tmp_path / "darwin_root"
        (sim_root / "private" / "tmp").mkdir(parents=True)
        (sim_root / "private" / "var" / "folders" / "zz" / "T").mkdir(parents=True)
        (sim_root / "private" / "etc").mkdir(parents=True)
        (sim_root / "tmp").symlink_to("private/tmp")
        (sim_root / "var").symlink_to("private/var")
        (sim_root / "etc").symlink_to("private/etc")

        sim_tmp = str(sim_root / "tmp")
        sim_var = str(sim_root / "var")
        sim_etc = str(sim_root / "etc")
        sim_priv = str(sim_root / "private")
        sim_var_sub = str(sim_root / "var" / "folders" / "zz" / "T")

        # Relocate root-anchored SSV paths into sim_root so every lstat/readlink/-d check runs live.
        relocated_ssv = (
            raw_ssv.replace(f"    {UNSAFE_TMP})", f"    {sim_tmp})")
            .replace(f"    {UNSAFE_VAR})", f"    {sim_var})")
            .replace('"/private/', f'"{sim_priv}/')
            .replace('"/private"', f'"{sim_priv}"')
        )
        harness = (
            "set -euo pipefail\n"
            f"{relocated_ssv}\n"
            f"{val_fn}\n"
            'validate_base_tmp_dir "$1"\n'
        )
        stub_dir = tmp_path / "stubs"
        stub_dir.mkdir()
        uname_s = stub_dir / "uname"
        uname_s.write_text('#!/bin/sh\nprintf "%s\\n" "${FAKE_KERNEL:-Darwin}"\n', encoding="utf-8")
        uname_s.chmod(0o755)
        stat_s = stub_dir / "stat"
        stat_s.write_text(
            '#!/bin/sh\n'
            'for last; do :; done\n'
            'if [ -n "${NONROOT_PATH:-}" ] && [ "$last" = "$NONROOT_PATH" ]; then\n'
            '  echo "1000"\n'
            "else\n"
            '  echo "0"\n'
            "fi\n",
            encoding="utf-8",
        )
        stat_s.chmod(0o755)

        base_env = os.environ.copy()
        base_env["PATH"] = f"{stub_dir}:{base_env.get('PATH', '')}"
        base_env["FAKE_KERNEL"] = "Darwin"
        base_env.pop("NONROOT_PATH", None)

        # Positive baselines: /tmp and /var/folders/zz/T MUST pass on simulated Darwin!
        res_tmp_ok = _run([BASH_BIN, "-c", harness, "--", sim_tmp], env=base_env)
        assert res_tmp_ok.returncode == 0, res_tmp_ok.stderr
        res_var_ok = _run([BASH_BIN, "-c", harness, "--", sim_var_sub], env=base_env)
        assert res_var_ok.returncode == 0, res_var_ok.stderr

        # Point 1: Linux kernel rejects the exact same valid symlinked root.
        linux_env = {**base_env, "FAKE_KERNEL": "Linux"}
        assert _run([BASH_BIN, "-c", harness, "--", sim_tmp], env=linux_env).returncode != 0

        # Point 2: /etc symlink and nested symlink under /var/folders/zz reject on Darwin.
        assert _run([BASH_BIN, "-c", harness, "--", sim_etc], env=base_env).returncode != 0
        nested_link = sim_root / "var" / "folders" / "zz" / "evil_link"
        nested_link.symlink_to(sim_root / "private" / "tmp")
        assert _run([BASH_BIN, "-c", harness, "--", str(nested_link)], env=base_env).returncode != 0

        # Point 3: Non-root lstat uid on the depth-1 /tmp symlink rejects.
        bad_link_uid = {**base_env, "NONROOT_PATH": sim_tmp}
        assert _run([BASH_BIN, "-c", harness, "--", sim_tmp], env=bad_link_uid).returncode != 0

        # Point 4: Trailing-newline symlink target ("private/tmp\n") and wrong target reject.
        (sim_root / "tmp").unlink()
        os.symlink("private/tmp\n", sim_root / "tmp")
        assert _run([BASH_BIN, "-c", harness, "--", sim_tmp], env=base_env).returncode != 0
        (sim_root / "tmp").unlink()
        (sim_root / "tmp").symlink_to(str(sim_root / "private" / "var"))
        assert _run([BASH_BIN, "-c", harness, "--", sim_tmp], env=base_env).returncode != 0
        (sim_root / "tmp").unlink()
        (sim_root / "tmp").symlink_to("private/tmp")
        assert _run([BASH_BIN, "-c", harness, "--", sim_tmp], env=base_env).returncode == 0

        # Point 5 & 6: Non-root /private or non-root /private/tmp, or symlinked /private/tmp reject.
        bad_priv_uid = {**base_env, "NONROOT_PATH": sim_priv}
        assert _run([BASH_BIN, "-c", harness, "--", sim_tmp], env=bad_priv_uid).returncode != 0
        bad_target_uid = {**base_env, "NONROOT_PATH": str(sim_root / "private" / "tmp")}
        assert _run([BASH_BIN, "-c", harness, "--", sim_tmp], env=bad_target_uid).returncode != 0
        real_ptmp = sim_root / "private" / "real_tmp"
        real_ptmp.mkdir()
        (sim_root / "private" / "tmp").rmdir()
        (sim_root / "private" / "tmp").symlink_to(real_ptmp)
        assert _run([BASH_BIN, "-c", harness, "--", sim_tmp], env=base_env).returncode != 0

    def test_stage6_tarball_and_elf_validator_accepts_normalized_and_rejects_bad_archives(
        self, tmp_path: Path
    ) -> None:
        stage2 = _extract_marked_section(
            REHEARSAL_SH, "# BEGIN_STAGE2_CONTAINER_SCRIPT", "# END_STAGE2_CONTAINER_SCRIPT"
        )
        blocks = re.findall(r"<<'PYEOF'\n(.*?)\nPYEOF", stage2, re.DOTALL)
        tar_validator = next(b for b in blocks if "tarfile" in b and "PT_INTERP" in b)
        bundle_dir = tmp_path / "bundle"
        dist_dir = tmp_path / "dist"
        bundle_dir.mkdir()
        dist_dir.mkdir()
        validator_code = tar_validator.replace(
            'pathlib.Path("' + UNSAFE_TMP + '/bundle")',
            f"pathlib.Path({str(bundle_dir)!r})",
        )
        ver = pqcmap_cbom.__version__

        for arch in ("linux-amd64", "linux-arm64"):
            (dist_dir / f"pqcmap-{arch}").write_bytes(_minimal_elf64(include_pt_interp=False))

        def _write_tar(
            target: str,
            *,
            uid: int = 0,
            gid: int = 0,
            uname: str = "",
            license_mode: int = 0o644,
        ) -> None:
            tar_path = bundle_dir / f"pqcmap-{ver}-{target}.tar.gz"
            entries = [
                ("pqcmap", 0o755, b"binary-bytes"),
                ("LICENSE", license_mode, b"Apache-2.0"),
                ("README.md", 0o644, b"# PQCMap"),
            ]
            with tarfile.open(tar_path, "w:gz") as tf:
                for name, mode, payload in entries:
                    info = tarfile.TarInfo(name=name)
                    info.size = len(payload)
                    info.mode = mode
                    info.uid = uid
                    info.gid = gid
                    info.uname = uname
                    info.gname = uname
                    tf.addfile(info, io.BytesIO(payload))

        for target in ("linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64"):
            _write_tar(target)

        def _write_win_zip(
            *, exe_mode: int = 0o755, lic_mode: int = 0o644, symlink: bool = False
        ) -> None:
            zip_path = bundle_dir / f"pqcmap-{ver}-windows-amd64.zip"
            entries = [
                ("pqcmap.exe", exe_mode, b"mz-pe-binary"),
                ("LICENSE", lic_mode, b"Apache-2.0"),
                ("README.md", 0o644, b"# PQCMap"),
            ]
            with zipfile.ZipFile(zip_path, "w") as zf:
                for zname, zperm, payload in entries:
                    zinfo = zipfile.ZipInfo(zname)
                    ftype = stat.S_IFLNK if (symlink and zname == "LICENSE") else stat.S_IFREG
                    zinfo.external_attr = (ftype | zperm) << 16
                    zf.writestr(zinfo, payload)

        _write_win_zip()

        py_bin = sys.executable
        res_ok = _run([py_bin, "-c", validator_code, ver], cwd=tmp_path)
        assert res_ok.returncode == 0, res_ok.stderr

        # Windows zip symlink or 0600 mode must fail closed.
        _write_win_zip(symlink=True)
        res_zip_sym = _run([py_bin, "-c", validator_code, ver], cwd=tmp_path)
        assert res_zip_sym.returncode != 0
        assert "symlink" in res_zip_sym.stderr
        _write_win_zip(lic_mode=0o600)
        res_zip_mode = _run([py_bin, "-c", validator_code, ver], cwd=tmp_path)
        assert res_zip_mode.returncode != 0
        assert "mode" in res_zip_mode.stderr
        _write_win_zip()

        # Non-zero uid/uname must fail closed.
        _write_tar("linux-amd64", uid=1000, gid=1000)
        res_uid = _run([py_bin, "-c", validator_code, ver], cwd=tmp_path)
        assert res_uid.returncode != 0
        assert "uid/gid" in res_uid.stderr

        # Accidental 0600 static file mode under umask 077 must fail closed.
        _write_tar("linux-amd64", uid=0, gid=0, license_mode=0o600)
        res_mode = _run([py_bin, "-c", validator_code, ver], cwd=tmp_path)
        assert res_mode.returncode != 0
        assert "mode" in res_mode.stderr

        # Dynamically linked ELF64 (PT_INTERP present) must fail closed.
        _write_tar("linux-amd64", uid=0, gid=0, license_mode=0o644)
        (dist_dir / "pqcmap-linux-amd64").write_bytes(_minimal_elf64(include_pt_interp=True))
        res_dyn = _run([py_bin, "-c", validator_code, ver], cwd=tmp_path)
        assert res_dyn.returncode != 0
        assert "PT_INTERP" in res_dyn.stderr

    def test_stage8_sbom_validator_rejects_empty_components_or_packages(
        self, tmp_path: Path
    ) -> None:
        stage2 = _extract_marked_section(
            REHEARSAL_SH, "# BEGIN_STAGE2_CONTAINER_SCRIPT", "# END_STAGE2_CONTAINER_SCRIPT"
        )
        blocks = re.findall(r"<<'PYEOF'\n(.*?)\nPYEOF", stage2, re.DOTALL)
        sbom_validator = next(b for b in blocks if "CycloneDX" in b and "spdxVersion" in b)
        validator_code = sbom_validator.replace(
            'pathlib.Path("' + UNSAFE_TMP + '/bundle")',
            f"pathlib.Path({str(tmp_path)!r})",
        )
        ver = pqcmap_cbom.__version__
        cdx_file = tmp_path / f"pqcmap-v{ver}.cdx.json"
        spdx_file = tmp_path / f"pqcmap-v{ver}.spdx.json"
        py_bin = sys.executable

        cdx_file.write_text(
            json.dumps({"bomFormat": "CycloneDX", "components": [{"name": "pqcmap"}]}),
            encoding="utf-8",
        )
        spdx_file.write_text(
            json.dumps({"spdxVersion": "SPDX-2.3", "packages": [{"name": "pqcmap"}]}),
            encoding="utf-8",
        )
        assert _run([py_bin, "-c", validator_code, ver]).returncode == 0

        cdx_file.write_text(
            json.dumps({"bomFormat": "CycloneDX", "components": []}),
            encoding="utf-8",
        )
        res_empty_cdx = _run([py_bin, "-c", validator_code, ver])
        assert res_empty_cdx.returncode != 0
        assert "zero components" in res_empty_cdx.stderr


class TestRound1LensCGates:
    """C-01..C-06 behavioral adversarial and composition gates for NAS rehearsal."""

    def test_c01_closed_git_tracked_staging_excludes_untracked_and_gitignored(
        self, tmp_path: Path
    ) -> None:
        repo_dir, script_dst = _build_fixture_repo(tmp_path)
        git_env = _git_clean_env()
        (repo_dir / ".gitignore").write_text("ignored_build.txt\n", encoding="utf-8")
        (repo_dir / ".gitignore").chmod(0o644)
        assert _run(["git", "add", ".gitignore"], cwd=repo_dir, env=git_env).returncode == 0
        assert (
            _run(
                ["git", "commit", "--no-gpg-sign", "-m", "ignore"],
                cwd=repo_dir,
                env=git_env,
            ).returncode
            == 0
        )

        # Write untracked and gitignored files that MUST NOT enter WORK_DIR/src.
        (repo_dir / "untracked_secret.env").write_text("TOP_SECRET=1\n", encoding="utf-8")
        (repo_dir / "untracked_dir").mkdir()
        (repo_dir / "untracked_dir" / "leak.key").write_text("KEY\n", encoding="utf-8")
        (repo_dir / "ignored_build.txt").write_text("IGNORED\n", encoding="utf-8")

        stub_dir = tmp_path / "c01_stubs"
        stub_dir.mkdir()
        staged_manifest = tmp_path / "staged_files.txt"
        docker_stub = stub_dir / "docker"
        docker_stub.write_text(
            "#!/usr/bin/env bash\n"
            'if [ "$1" = "build" ]; then\n'
            '  for last; do :; done\n'
            f'  (cd "$last" && find . -type f | sort) > "{staged_manifest}"\n'
            "  exit 44\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        docker_stub.chmod(0o755)

        safe_tmp = tmp_path / "clean_tmp"
        safe_tmp.mkdir()
        env = _git_clean_env()
        env["PATH"] = f"{stub_dir}:{env.get('PATH', '')}"
        env["TMPDIR"] = str(safe_tmp)

        res = _run([BASH_BIN, str(script_dst), "--local"], cwd=repo_dir, env=env)
        assert res.returncode == 44
        staged = {
            line.removeprefix("./")
            for line in staged_manifest.read_text(encoding="utf-8").splitlines()
            if line.strip()
        }
        assert "CHANGELOG.md" in staged
        assert "lab/telemetry/lab_report.md" in staged
        assert "lab/telemetry/lab_dashboard.html" in staged
        assert ".gitignore" in staged
        assert "untracked_secret.env" not in staged
        assert "untracked_dir/leak.key" not in staged
        assert "ignored_build.txt" not in staged
        assert list(safe_tmp.iterdir()) == []

    @pytest.mark.parametrize(
        "target_rel",
        [
            "CHANGELOG.md",
            "lab/telemetry/lab_report.md",
            "lab/telemetry/lab_dashboard.html",
            "site/package.json",
        ],
    )
    def test_c01_0600_required_or_telemetry_or_site_assets_fail_closed(
        self, tmp_path: Path, target_rel: str
    ) -> None:
        repo_dir, script_dst = _build_fixture_repo(tmp_path)
        (repo_dir / target_rel).chmod(0o600)
        bin_dir, docker_log, ssh_log = _make_logging_stubs(tmp_path)
        safe_tmp = tmp_path / "safe_tmp"
        safe_tmp.mkdir()
        env = _git_clean_env()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["TMPDIR"] = str(safe_tmp)
        res = _run([BASH_BIN, str(script_dst), "--local"], cwd=repo_dir, env=env)
        assert res.returncode == 1
        assert target_rel in res.stderr
        assert "lacks group/other read bits" in res.stderr
        assert not docker_log.exists()
        assert not ssh_log.exists()

    def test_c01_symlinked_tracked_file_fails_closed(self, tmp_path: Path) -> None:
        repo_dir, script_dst = _build_fixture_repo(tmp_path)
        lic = repo_dir / "LICENSE"
        lic.unlink()
        lic.symlink_to("README.md")
        bin_dir, docker_log, ssh_log = _make_logging_stubs(tmp_path)
        safe_tmp = tmp_path / "safe_tmp"
        safe_tmp.mkdir()
        env = _git_clean_env()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["TMPDIR"] = str(safe_tmp)
        res = _run([BASH_BIN, str(script_dst), "--local"], cwd=repo_dir, env=env)
        assert res.returncode == 1
        assert "missing or a symlink" in res.stderr
        assert not docker_log.exists()
        assert not ssh_log.exists()

    def test_c02_composed_remote_exec_self_cleans_on_build_fail_run_fail_sigterm_and_keep_image(
        self, tmp_path: Path
    ) -> None:
        txt = REHEARSAL_SH.read_text(encoding="utf-8")
        safe_remote = re.search(
            r"cat <<'SAFE_REMOTE_WORK_SH'\n(.*?)\nSAFE_REMOTE_WORK_SH", txt, re.DOTALL
        )
        remote_hdr = re.search(
            r"cat <<'REMOTE_EXEC_HDR'\n(.*?)\nREMOTE_EXEC_HDR", txt, re.DOTALL
        )
        docker_exec_a = re.search(
            r"cat <<'DOCKER_EXEC_SH'\n(.*?)\nDOCKER_EXEC_SH", txt, re.DOTALL
        )
        stage2_m = re.search(
            r"cat <<'REHEARSAL_STAGE2_SH'\n(.*?)\nREHEARSAL_STAGE2_SH", txt, re.DOTALL
        )
        docker_exec_b = re.search(
            r"cat <<'DOCKER_EXEC_END'\n(.*?)\nDOCKER_EXEC_END", txt, re.DOTALL
        )
        assert (
            safe_remote is not None
            and remote_hdr is not None
            and docker_exec_a is not None
            and stage2_m is not None
            and docker_exec_b is not None
        )
        remote_exec_script = tmp_path / "remote_exec_composed.sh"
        composed = "\n".join(
            [
                "#!/usr/bin/env bash",
                safe_remote.group(1),
                remote_hdr.group(1),
                docker_exec_a.group(1),
                stage2_m.group(1),
                docker_exec_b.group(1),
            ]
        )
        remote_exec_script.write_text(composed + "\n", encoding="utf-8")
        remote_exec_script.chmod(0o755)

        stub_dir = tmp_path / "c02_stubs"
        stub_dir.mkdir()
        docker_log = tmp_path / "c02_docker.log"
        ready_fifo = tmp_path / "ready.fifo"
        hold_fifo = tmp_path / "hold.fifo"
        os.mkfifo(ready_fifo)
        os.mkfifo(hold_fifo)

        docker_stub = stub_dir / "docker"
        docker_stub.write_text(
            "#!/usr/bin/env bash\n"
            f'printf "%s\\n" "$*" >> "{docker_log}"\n'
            'case "$1" in\n'
            "  build)\n"
            '    exit "${FAKE_BUILD_EXIT:-0}"\n'
            "    ;;\n"
            "  run)\n"
            '    if [ "${BLOCK_ON_FIFO:-0}" = "1" ]; then\n'
            f'      echo "READY" > "{ready_fifo}"\n'
            f'      read -r _ < "{hold_fifo}" || true\n'
            "    fi\n"
            '    exit "${FAKE_RUN_EXIT:-0}"\n'
            "    ;;\n"
            "  ps)\n"
            '    echo "labeled-cid-1"\n'
            "    ;;\n"
            "  images)\n"
            '    echo "labeled-iid-1"\n'
            "    ;;\n"
            "esac\n"
            "exit 0\n",
            encoding="utf-8",
        )
        docker_stub.chmod(0o755)

        def _make_remote_work(tag: str) -> Path:
            rw = tmp_path / f"pqcmap-rehearsal.{tag}"
            (rw / "src" / "lab").mkdir(parents=True)
            (rw / "src" / "lab" / "Dockerfile.rehearsal").write_text(
                "FROM scratch\n", encoding="utf-8"
            )
            return rw

        base_env = os.environ.copy()
        base_env["PATH"] = f"{stub_dir}:{base_env.get('PATH', '')}"

        # (a) Mid-build failure with KEEP_IMAGE=0 cleans $REMOTE_WORK, containers, and images.
        rw_a = _make_remote_work("aaaa01")
        docker_log.unlink(missing_ok=True)
        res_a = _run(
            [
                BASH_BIN,
                str(remote_exec_script),
                str(rw_a),
                "run-a",
                "run-a:ephemeral",
                "run-a-ctr",
                "0",
            ],
            env={**base_env, "FAKE_BUILD_EXIT": "42"},
        )
        assert res_a.returncode == 42
        assert not rw_a.exists()
        log_a = docker_log.read_text(encoding="utf-8")
        assert f"build --force-rm --label pqcmap.rehearsal.run=run-a -f {rw_a}/src/" in log_a
        assert "rm -f run-a-ctr" in log_a
        assert "rm -f labeled-cid-1" in log_a
        assert "image rm -f run-a:ephemeral" in log_a
        assert "image rm -f labeled-iid-1" in log_a

        # (b) Mid-run failure with KEEP_IMAGE=1 cleans $REMOTE_WORK & containers, keeps images.
        rw_b = _make_remote_work("bbbb02")
        docker_log.unlink(missing_ok=True)
        res_b = _run(
            [
                BASH_BIN,
                str(remote_exec_script),
                str(rw_b),
                "run-b",
                "run-b:ephemeral",
                "run-b-ctr",
                "1",
            ],
            env={**base_env, "FAKE_BUILD_EXIT": "0", "FAKE_RUN_EXIT": "43"},
        )
        assert res_b.returncode == 43
        assert not rw_b.exists()
        log_b = docker_log.read_text(encoding="utf-8")
        assert "rm -f run-b-ctr" in log_b
        assert "image rm -f" not in log_b

        # (c) SIGTERM mid-run triggers remote EXIT trap and deletes $REMOTE_WORK.
        rw_c = _make_remote_work("cccc03")
        docker_log.unlink(missing_ok=True)

        async def _run_and_sigterm() -> int:
            proc = await asyncio.create_subprocess_exec(
                BASH_BIN,
                str(remote_exec_script),
                str(rw_c),
                "run-c",
                "run-c:ephemeral",
                "run-c-ctr",
                "0",
                env={**base_env, "BLOCK_ON_FIFO": "1"},
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            token = await asyncio.to_thread(ready_fifo.read_text, encoding="utf-8")
            assert token.strip() == "READY"
            proc.terminate()
            # Unblock stub docker child pipe if still open so bash trap completes immediately.
            hold_fd = os.open(hold_fifo, os.O_WRONLY | os.O_NONBLOCK)
            try:
                os.write(hold_fd, b"GO\n")
            finally:
                os.close(hold_fd)
            await proc.communicate()
            return proc.returncode if proc.returncode is not None else -1

        rc_sigterm = asyncio.run(_run_and_sigterm())
        assert rc_sigterm != 0
        assert not rw_c.exists()
        log_c = docker_log.read_text(encoding="utf-8")
        assert "rm -f run-c-ctr" in log_c
        assert "image rm -f run-c:ephemeral" in log_c

    def test_c02_mkdir_sh_rolls_back_created_dir_if_src_subdir_creation_fails(
        self, tmp_path: Path
    ) -> None:
        txt = REHEARSAL_SH.read_text(encoding="utf-8")
        mkdir_m = re.search(r"<<'MKDIR_SH'\n(.*?)\nMKDIR_SH", txt, re.DOTALL)
        assert mkdir_m is not None
        mkdir_script = tmp_path / "mkdir_remote.sh"
        mkdir_script.write_text(f"#!/usr/bin/env bash\n{mkdir_m.group(1)}\n", encoding="utf-8")
        mkdir_script.chmod(0o755)

        real_mkdir = shutil.which("mkdir")
        assert real_mkdir is not None
        stub_dir = tmp_path / "mkdir_stubs"
        stub_dir.mkdir()
        mkdir_wrapper = stub_dir / "mkdir"
        mkdir_wrapper.write_text(
            "#!/usr/bin/env bash\n"
            'for last; do :; done\n'
            'case "$last" in\n'
            "  */pqcmap-rehearsal.*/src)\n"
            "    exit 55\n"
            "    ;;\n"
            "esac\n"
            f'exec "{real_mkdir}" "$@"\n',
            encoding="utf-8",
        )
        mkdir_wrapper.chmod(0o755)

        work_root = tmp_path / "remote_cache_root"
        work_root.mkdir(mode=0o700)
        env = os.environ.copy()
        env["PATH"] = f"{stub_dir}:{env.get('PATH', '')}"
        res = _run([BASH_BIN, str(mkdir_script), str(work_root)], env=env)
        assert res.returncode != 0
        assert list(work_root.iterdir()) == []

    @pytest.mark.parametrize("bad_leaf", ["bad:dir", "bad,dir", "bad\tdir"])
    def test_c03_tmpdir_colon_comma_or_control_char_rejected_before_docker_or_ssh(
        self, tmp_path: Path, bad_leaf: str
    ) -> None:
        bin_dir, docker_log, ssh_log = _make_logging_stubs(tmp_path)
        bad_tmp = tmp_path / bad_leaf
        if "\t" not in bad_leaf:
            bad_tmp.mkdir()
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["TMPDIR"] = str(bad_tmp)
        res = _run([BASH_BIN, str(REHEARSAL_SH), "--local"], env=env)
        assert res.returncode == 1
        assert "unsafe temp directory" in res.stderr
        assert not docker_log.exists()
        assert not ssh_log.exists()

    def test_c05_posix_find_wrapper_rejecting_quit_succeeds_end_to_end(
        self, tmp_path: Path
    ) -> None:
        repo_dir, script_dst = _build_fixture_repo(tmp_path)
        real_find = shutil.which("find")
        assert real_find is not None
        stub_dir = tmp_path / "c05_stubs"
        stub_dir.mkdir()

        find_wrapper = stub_dir / "find"
        find_wrapper.write_text(
            "#!/usr/bin/env bash\n"
            'for arg in "$@"; do\n'
            '  if [ "$arg" = "-quit" ]; then\n'
            '    echo "non-POSIX -quit passed to find" >&2\n'
            "    exit 97\n"
            "  fi\n"
            "done\n"
            f'exec "{real_find}" "$@"\n',
            encoding="utf-8",
        )
        find_wrapper.chmod(0o755)

        docker_stub = stub_dir / "docker"
        docker_stub.write_text(
            "#!/usr/bin/env bash\n"
            'if [ "$1" = "run" ]; then\n'
            '  cat >/dev/null\n'
            '  echo "PQCMAP_NAS_REHEARSAL_PASS"\n'
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        docker_stub.chmod(0o755)

        safe_tmp = tmp_path / "c05_tmp"
        safe_tmp.mkdir()
        env = _git_clean_env()
        env["PATH"] = f"{stub_dir}:{env.get('PATH', '')}"
        env["TMPDIR"] = str(safe_tmp)

        res = _run([BASH_BIN, str(script_dst), "--local"], cwd=repo_dir, env=env)
        assert res.returncode == 0, res.stderr

    def test_c06_stage7_wheel_and_sdist_validator_and_stage10_anchored_version(
        self, tmp_path: Path
    ) -> None:
        stage2 = _extract_marked_section(
            REHEARSAL_SH, "# BEGIN_STAGE2_CONTAINER_SCRIPT", "# END_STAGE2_CONTAINER_SCRIPT"
        )
        blocks = re.findall(r"<<'PYEOF'\n(.*?)\nPYEOF", stage2, re.DOTALL)
        stage7_block = next(b for b in blocks if "empty wheel archive" in b)
        bundle_dir = tmp_path / "bundle7"
        bundle_dir.mkdir()
        validator_code = stage7_block.replace(
            'pathlib.Path("' + UNSAFE_TMP + '/bundle")',
            f"pathlib.Path({str(bundle_dir)!r})",
        )
        ver = pqcmap_cbom.__version__
        whl_path = bundle_dir / f"pqcmap_cbom-{ver}-py3-none-any.whl"
        sdist_path = bundle_dir / f"pqcmap_cbom-{ver}.tar.gz"
        py_bin = sys.executable

        def _write_whl(*, mode: int = 0o644, symlink: bool = False) -> None:
            with zipfile.ZipFile(whl_path, "w") as zf:
                zinfo = zipfile.ZipInfo("pqcmap_cbom/__init__.py")
                ftype = stat.S_IFLNK if symlink else stat.S_IFREG
                zinfo.external_attr = (ftype | mode) << 16
                zf.writestr(zinfo, "__all__ = []\n")

        def _write_sdist(*, mode: int = 0o644, symlink: bool = False) -> None:
            with tarfile.open(sdist_path, "w:gz") as tf:
                payload = b"name = 'pqcmap-cbom'\n"
                tinfo = tarfile.TarInfo(name=f"pqcmap_cbom-{ver}/pyproject.toml")
                if symlink:
                    tinfo.type = tarfile.SYMTYPE
                    tinfo.linkname = "target"
                    tinfo.size = 0
                    tinfo.mode = 0o777
                    tf.addfile(tinfo)
                else:
                    tinfo.size = len(payload)
                    tinfo.mode = mode
                    tf.addfile(tinfo, io.BytesIO(payload))

        _write_whl(mode=0o644)
        _write_sdist(mode=0o644)
        res_ok = _run([py_bin, "-c", validator_code, ver])
        assert res_ok.returncode == 0, res_ok.stderr

        _write_whl(symlink=True)
        assert _run([py_bin, "-c", validator_code, ver]).returncode != 0
        _write_whl(mode=0o600)
        assert _run([py_bin, "-c", validator_code, ver]).returncode != 0
        _write_whl(mode=0o644)

        _write_sdist(symlink=True)
        assert _run([py_bin, "-c", validator_code, ver]).returncode != 0
        _write_sdist(mode=0o600)
        assert _run([py_bin, "-c", validator_code, ver]).returncode != 0

        # Stage-10 start-anchored pqcmap version check.
        ver_gate = '[[ "$1" == "pqcmap $2 ("* ]]'
        assert (
            _run([BASH_BIN, "-c", ver_gate, "--", f"pqcmap {ver} (go1.27.0 linux/amd64)", ver])
            .returncode
            == 0
        )
        assert (
            _run([BASH_BIN, "-c", ver_gate, "--", f"WARN: pqcmap {ver} (go1.27.0)", ver])
            .returncode
            != 0
        )
        assert (
            _run([BASH_BIN, "-c", ver_gate, "--", f"pqcmap {ver}0 (go1.27.0)", ver]).returncode
            != 0
        )
