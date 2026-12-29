"""Adversarial gate tests for PQCMap lab hardening (LAB-01/04/05/06/07/08/15/16)."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import re
import shutil
import signal
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml

from pqcmap_cbom.redact import Redactor

REPO_ROOT = Path(__file__).resolve().parents[2]
LAB_DIR = REPO_ROOT / "lab"
SCRIPTS_DIR = REPO_ROOT / "scripts"
DOCS_DIR = REPO_ROOT / "docs"
RUN_LAB_SH = SCRIPTS_DIR / "run-pqcmap-lab.sh"
DEMO_ENV_SH = DOCS_DIR / "demo" / "demo-env.sh"
BASH_BIN = shutil.which("bash") or "/bin/bash"
UNSAFE_TMP = os.sep + "tmp"


@dataclass(frozen=True)
class _ProcResult:
    returncode: int
    stdout: str | bytes
    stderr: str | bytes


def _run(
    args: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
    text: bool = True,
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
        if text:
            return _ProcResult(
                rc,
                out_b.decode("utf-8", errors="replace"),
                err_b.decode("utf-8", errors="replace"),
            )
        return _ProcResult(rc, out_b, err_b)

    return asyncio.run(_exec())


def _extract_marked_python(path: Path, begin: str, end: str) -> str:
    content = path.read_text(encoding="utf-8")
    start_idx = content.find(begin)
    end_idx = content.find(end)
    assert start_idx != -1, f"missing marker {begin!r} in {path}"
    assert end_idx != -1, f"missing marker {end!r} in {path}"
    assert end_idx > start_idx, f"marker {end!r} precedes {begin!r} in {path}"
    return content[start_idx + len(begin) : end_idx].strip()


def _load_bridge_ip_sanitizer() -> dict[str, Any]:
    code = _extract_marked_python(
        RUN_LAB_SH, "# BEGIN_BRIDGE_IP_SANITIZER", "# END_BRIDGE_IP_SANITIZER"
    )
    with tempfile.TemporaryDirectory() as tmp_dir:
        mod_path = Path(tmp_dir) / "_bridge_ip_sanitizer.py"
        mod_path.write_text(code + "\n", encoding="utf-8")
        spec = importlib.util.spec_from_file_location("_bridge_ip_sanitizer", mod_path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    return vars(module)


def _extract_bash_function(path: Path, name: str) -> str:
    content = path.read_text(encoding="utf-8")
    match = re.search(rf"^{re.escape(name)}\(\)\s*\{{.*?^\}}", content, re.MULTILINE | re.DOTALL)
    assert match is not None, f"bash function {name!r} not found in {path}"
    fn_body = match.group(0)
    if name != "is_verified_darwin_ssv_link" and "is_verified_darwin_ssv_link" in fn_body:
        helper = re.search(
            r"^is_verified_darwin_ssv_link\(\)\s*\{.*?^\}", content, re.MULTILINE | re.DOTALL
        )
        assert helper is not None, f"is_verified_darwin_ssv_link not found in {path}"
        return f"{helper.group(0)}\n{fn_body}"
    return fn_body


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


class TestLAB05FailClosedRemoteMode:
    """LAB-05: Remote mode fails closed without falling back to local Docker."""

    def test_remote_host_unreachable_exits_1_without_docker(self, tmp_path: Path) -> None:
        bin_dir, docker_log, ssh_log = _make_logging_stubs(tmp_path, ssh_exit=255)
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["PQCMAP_REMOTE_HOST"] = "user@192.0.2.1"
        result = _run([BASH_BIN, str(RUN_LAB_SH), "telemetry"], env=env)
        assert result.returncode == 1
        assert "refusing local fallback" in result.stderr
        assert ssh_log.exists() and ssh_log.read_text(encoding="utf-8").strip() != ""
        assert not docker_log.exists()

    def test_empty_remote_host_without_local_exits_1(self, tmp_path: Path) -> None:
        bin_dir, docker_log, ssh_log = _make_logging_stubs(tmp_path, ssh_exit=255)
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["PQCMAP_REMOTE_HOST"] = ""
        result = _run([BASH_BIN, str(RUN_LAB_SH), "telemetry"], env=env)
        assert result.returncode == 1
        assert not ssh_log.exists()
        assert not docker_log.exists()

    @pytest.mark.parametrize(
        "bad_host",
        ["bad host", "-opt@host", "u@h..x", "u@-host", "u@host-"],
    )
    def test_invalid_remote_host_calls_neither_ssh_nor_docker(
        self, tmp_path: Path, bad_host: str
    ) -> None:
        bin_dir, docker_log, ssh_log = _make_logging_stubs(tmp_path)
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["PQCMAP_REMOTE_HOST"] = bad_host
        result = _run([BASH_BIN, str(RUN_LAB_SH), "telemetry"], env=env)
        assert result.returncode == 1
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
    def test_invalid_remote_work_root_calls_neither_ssh_nor_docker(
        self, tmp_path: Path, bad_root: str
    ) -> None:
        bin_dir, docker_log, ssh_log = _make_logging_stubs(tmp_path)
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["PQCMAP_REMOTE_HOST"] = "user@192.0.2.1"
        env["PQCMAP_REMOTE_WORK_ROOT"] = bad_root
        result = _run([BASH_BIN, str(RUN_LAB_SH), "telemetry"], env=env)
        assert result.returncode == 1
        assert not ssh_log.exists()
        assert not docker_log.exists()

    def test_local_flag_overrides_remote_host(self, tmp_path: Path) -> None:
        bin_dir, _docker_log, ssh_log = _make_logging_stubs(tmp_path, ssh_exit=255)
        go_stub = bin_dir / "go-stop"
        go_stub.write_text('#!/bin/sh\necho "go version go1.26.0 linux/amd64"\n', encoding="utf-8")
        go_stub.chmod(0o755)
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["PQCMAP_REMOTE_HOST"] = "user@192.0.2.1"
        env["GO_BIN"] = str(go_stub)
        result = _run([BASH_BIN, str(RUN_LAB_SH), "telemetry", "--local"], env=env)
        assert result.returncode == 1
        assert "using local Docker daemon" in result.stdout
        assert "Go >= 1.27 required" in result.stderr
        assert not ssh_log.exists()


class TestLAB06StaticHardeningGates:
    """LAB-04, LAB-06, LAB-07, LAB-09, LAB-10: Static hardening invariants."""

    def test_unique_pinned_alpine_digest_across_all_lab_files(self) -> None:
        files = [
            LAB_DIR / "Dockerfile.openssl-cnsa2",
            LAB_DIR / "Dockerfile.openssh",
            LAB_DIR / "docker-compose.yml",
            LAB_DIR / "docker-compose.baseline.yml",
            RUN_LAB_SH,
            LAB_DIR / "inventory.yaml",
        ]
        digests: set[str] = set()
        unpinned: list[str] = []
        for fpath in files:
            content = fpath.read_text(encoding="utf-8")
            digests.update(m.group(0) for m in re.finditer(r"alpine@sha256:[0-9a-f]{64}", content))
            unpinned.extend(m.group(0) for m in re.finditer(r"alpine:[^\s\"']+", content))
        assert len(digests) == 1, f"expected 1 unique Alpine digest, found {sorted(digests)}"
        assert not unpinned, f"found unpinned Alpine refs: {unpinned}"

    def test_no_ssh_keygen_auto_or_gotoolchain_auto(self) -> None:
        files = [
            LAB_DIR / "Dockerfile.openssl-cnsa2",
            LAB_DIR / "Dockerfile.openssh",
            RUN_LAB_SH,
            DEMO_ENV_SH,
        ]
        for fpath in files:
            content = fpath.read_text(encoding="utf-8")
            assert "ssh-keygen -A" not in content, f"forbidden ssh-keygen -A in {fpath}"
            assert "GOTOOLCHAIN=auto" not in content, f"forbidden GOTOOLCHAIN=auto in {fpath}"

    def test_dockerfiles_nonroot_and_split_paths(self) -> None:
        ossl = (LAB_DIR / "Dockerfile.openssl-cnsa2").read_text(encoding="utf-8")
        assert "USER 65534:65534" in ossl
        assert '"-key", "/private/mldsa87-server-key.pem"' in ossl
        assert "/certs/mldsa87-server-key.pem" not in ossl

        ossh = (LAB_DIR / "Dockerfile.openssh").read_text(encoding="utf-8")
        assert "USER 65534:65534" in ossh
        assert "apk add --no-cache openssh-server openssh-client &&" in ossh
        assert "bash" not in ossh
        assert "EXPOSE 2222" in ossh
        assert '"-f", "/etc/ssh/sshd_config"' in ossh

    def test_docker_compose_hardening(self) -> None:
        compose = yaml.safe_load((LAB_DIR / "docker-compose.yml").read_text(encoding="utf-8"))
        services = compose["services"]
        for svc_name, key_file in (
            ("openssh-pqc", "openssh-pqc-ed25519.key"),
            ("openssh-legacy", "openssh-legacy-ed25519.key"),
        ):
            svc = services[svc_name]
            assert svc.get("user") == "${LAB_UID:-1000}:${LAB_GID:-1000}"
            assert svc.get("cap_drop") == ["ALL"]
            assert "cap_add" not in svc
            assert svc.get("read_only") is True
            assert "no-new-privileges:true" in svc.get("security_opt", [])
            assert svc.get("mem_limit") == "128m"
            assert svc.get("pids_limit") == 64
            expected_mount = f"./.generated/ssh/{key_file}:/ssh/ssh_host_ed25519_key:ro"
            assert expected_mount in svc.get("volumes", [])

        for svc_name, key_file in (
            ("pqc-cnsa2-proxy", "mldsa87-server-key.pem"),
            ("hybrid-partial-proxy", "rsa-server-key.pem"),
            ("legacy-tls-server", "rsa-server-key.pem"),
        ):
            svc = services[svc_name]
            expected_mount = f"./.generated/private/{key_file}:/private/{key_file}:ro"
            assert expected_mount in svc.get("volumes", [])
            if svc_name != "pqc-cnsa2-proxy":
                assert f"--key=/private/{key_file}" in svc.get("command", [])

        internal_net = compose["networks"]["pqcmap_internal"]
        assert internal_net.get("internal") is True
        assert "ipam" not in internal_net

    def test_sshd_configs_nonroot_port_2222(self) -> None:
        for fname in ("sshd-lab-pqc.conf", "sshd-lab-legacy.conf"):
            text = (LAB_DIR / "configs" / "openssh" / fname).read_text(encoding="utf-8")
            lines = {line.strip() for line in text.splitlines() if line.strip()}
            assert "Port 2222" in lines
            assert "Port 22" not in lines
            assert "PidFile none" in lines
            assert "StrictModes no" in lines
            assert "HostKey /ssh/ssh_host_ed25519_key" in lines
            assert "/etc/ssh/ssh_host_ed25519_key" not in text

    def test_inventory_repo_path_attribution(self) -> None:
        inv = yaml.safe_load((LAB_DIR / "inventory.yaml").read_text(encoding="utf-8"))
        by_name = {svc["name"]: svc for svc in inv["services"]}
        assert "repo_path" not in by_name["pqc-cnsa2-proxy"]
        assert by_name["hybrid-partial-proxy"]["repo_path"] == "lab/simulators"
        assert by_name["legacy-tls-server"]["repo_path"] == "lab/simulators"

    def test_run_pqcmap_lab_script_invariants(self) -> None:
        content = RUN_LAB_SH.read_text(encoding="utf-8")
        assert "rsync -a" not in content
        assert "rsync -az" not in content
        assert "cp -a " not in content
        assert f"{UNSAFE_TMP}/pqcmap-lab/" not in content
        expected_rsync = (
            "-rtz --executability --delete --no-links --no-devices "
            "--no-specials --no-owner --no-group"
        )
        assert expected_rsync in content
        assert '--out "$GEN_DIR"' in content
        assert 'find "$WORK_DIR" -type l' in content
        assert "GOTOOLCHAIN=local" in content
        assert "read_bounded_regular_file" in content
        assert "open_parent_dir_nofollow" in content
        assert "write_atomic_text" in content
        assert "openssh-pqc:2222" in content
        assert "openssh-legacy:2222" in content
        assert "openssh-pqc:22 " not in content
        assert "openssh-legacy:22\n" not in content
        assert content.count("ghcr.io/cbomkit/cbomkit-theia") == 1
        assert content.count("emit_lab_runner_script") >= 3
        assert "$GEN_DIR/certs:/scan:ro" in content
        assert "--service hybrid-partial-proxy" in content
        assert (
            "gate --base-scan-id lab-baseline-v1 --scan-id lab-migrated-v1 --fail-on REGRESSION"
            in content
        )
        assert (
            'docker ps -aq --filter "label=com.docker.compose.project=${PROJECT_NAME}"'
            in content
        )
        assert 'docker images -q --filter "reference=${PROJECT_NAME}-*:ephemeral"' in content

        base_line = next(
            line for line in content.splitlines() if "-o /telemetry/lab_baseline.jsonl" in line
        )
        mig_line = next(
            line for line in content.splitlines() if "-o /telemetry/lab_migrated.jsonl" in line
        )
        assert content.index(base_line) < content.index(mig_line)
        required_flags = (
            "--probe-pqc --reverse-order-probe --verify-cooldown 1s --target-timeout 10s"
        )
        assert required_flags in base_line
        assert required_flags in mig_line

    def test_demo_env_script_invariants(self) -> None:
        content = DEMO_ENV_SH.read_text(encoding="utf-8")
        assert "--upstream 127.0.0.1:18441" in content
        assert "--upstream 127.0.0.1:18443" not in content
        assert '--out "$DEMO_DIR/pki"' in content
        assert "$DEMO_DIR/pki/private/" in content
        assert "$DEMO_DIR/pki/certs/" in content
        assert "GOTOOLCHAIN=local" in content
        assert "mktemp -d" in content


class TestLAB08BridgeIPSanitizer:
    """LAB-08 & LAB-10: Bridge IP sanitization and null-safe summary metrics."""

    @pytest.fixture
    def sanitizer_ns(self) -> dict[str, Any]:
        return _load_bridge_ip_sanitizer()

    def test_sanitizes_rfc1918_cgnat_mapped_and_ula(self, sanitizer_ns: dict[str, Any]) -> None:
        sanitize_bridge_ips = sanitizer_ns["sanitize_bridge_ips"]
        payload = {
            "target": {"resolved_ip": "10.1.2.3"},
            "pass1_classical": {"error": "dial tcp 172.16.4.9:8443: i/o timeout"},
            "pass2_pqc": {
                "error": "read tcp 172.31.255.254:40000->192.168.1.50:8443: reset",
                "control_probe": {
                    "error": "connect 100.64.0.10 -> 100.127.255.1 and [fd00::1] / fc00:abcd::42"
                },
            },
        }
        jsonl_texts = {
            "lab_baseline.jsonl": json.dumps(payload) + "\n",
            "lab_migrated.jsonl": (
                json.dumps(
                    {
                        "target": {"resolved_ip": "::ffff:172.16.4.9"},
                        "pass1_classical": {"error": "ok 172.16.4.9"},
                        "pass2_pqc": {"error": "ok fd00::1"},
                    }
                )
                + "\n"
            ),
            "lab_sweep_20x.jsonl": "",
        }
        sanitized, mapping = sanitize_bridge_ips(jsonl_texts)
        base_rec = json.loads(sanitized["lab_baseline.jsonl"])
        mig_rec = json.loads(sanitized["lab_migrated.jsonl"])

        expected_private = [
            "10.1.2.3",
            "172.16.4.9",
            "172.31.255.254",
            "192.168.1.50",
            "100.64.0.10",
            "100.127.255.1",
            "fd00::1",
            "fc00:abcd::42",
        ]
        for raw_ip in expected_private:
            mapped = mapping[raw_ip]
            assert mapped.startswith("192.0.2.")
            slot = int(mapped.split(".")[-1])
            assert 10 <= slot <= 250
            assert raw_ip not in sanitized["lab_baseline.jsonl"]
            assert raw_ip not in sanitized["lab_migrated.jsonl"]

        assert len(set(mapping.values())) == len(expected_private)
        assert base_rec["target"]["resolved_ip"] == mapping["10.1.2.3"]
        assert mig_rec["target"]["resolved_ip"] == mapping["172.16.4.9"]
        assert mig_rec["pass1_classical"]["error"] == f"ok {mapping['172.16.4.9']}"
        assert mig_rec["pass2_pqc"]["error"] == f"ok {mapping['fd00::1']}"
        assert mapping["172.16.4.9"] in base_rec["pass1_classical"]["error"]

    def test_preserves_public_and_doc_ips(self, sanitizer_ns: dict[str, Any]) -> None:
        sanitize_bridge_ips = sanitizer_ns["sanitize_bridge_ips"]
        jsonl_texts = {
            "lab_baseline.jsonl": json.dumps(
                {
                    "target": {"resolved_ip": "172.32.0.1"},
                    "pass1_classical": {"error": "peer 100.128.0.1 oid 1.2.840.113549.1.1.1"},
                    "pass2_pqc": {
                        "error": "203.0.113.5 2001:db8::1 2026-12-25T21:45:55Z",
                        "control_probe": {},
                    },
                }
            )
            + "\n",
            "lab_migrated.jsonl": "",
            "lab_sweep_20x.jsonl": "",
        }
        sanitized, mapping = sanitize_bridge_ips(jsonl_texts)
        assert mapping == {}
        rec = json.loads(sanitized["lab_baseline.jsonl"])
        assert rec["target"]["resolved_ip"] == "172.32.0.1"
        assert "100.128.0.1" in rec["pass1_classical"]["error"]
        assert "203.0.113.5" in rec["pass2_pqc"]["error"]
        assert "2001:db8::1" in rec["pass2_pqc"]["error"]

    def test_over_241_distinct_ips_raises(self, sanitizer_ns: dict[str, Any]) -> None:
        sanitize_bridge_ips = sanitizer_ns["sanitize_bridge_ips"]
        lines = [
            json.dumps({"target": {"resolved_ip": f"10.0.{i // 256}.{i % 256}"}})
            for i in range(242)
        ]
        with pytest.raises(ValueError, match="241"):
            sanitize_bridge_ips(
                {
                    "lab_baseline.jsonl": "\n".join(lines) + "\n",
                    "lab_migrated.jsonl": "",
                    "lab_sweep_20x.jsonl": "",
                }
            )

    def test_redactor_idempotent_on_sanitized_output(self, sanitizer_ns: dict[str, Any]) -> None:
        sanitize_bridge_ips = sanitizer_ns["sanitize_bridge_ips"]
        jsonl_texts = {
            "lab_baseline.jsonl": json.dumps(
                {
                    "target": {"resolved_ip": "172.16.4.9"},
                    "pass1_classical": {"error": "dial tcp 172.16.4.9:8443: timeout"},
                    "pass2_pqc": {"error": "reset by 10.2.3.4:443"},
                }
            )
            + "\n",
            "lab_migrated.jsonl": "",
            "lab_sweep_20x.jsonl": "",
        }
        sanitized, _ = sanitize_bridge_ips(jsonl_texts)
        re_sanitized, re_mapping = sanitize_bridge_ips(sanitized)
        assert re_sanitized == sanitized
        assert re_mapping == {}
        rec = json.loads(sanitized["lab_baseline.jsonl"])
        redactor = Redactor(key="lab-hardening-test-key")
        once_ip = redactor.ip(rec["target"]["resolved_ip"])
        twice_ip = redactor.ip_for_scan(once_ip, scan_already_redacted=True)
        assert once_ip == twice_ip
        once_err = redactor.text(rec["pass1_classical"]["error"])
        twice_err = redactor.text(once_err, scan_already_redacted=True)
        assert once_err == twice_err

    def test_latency_summary_handles_null_certs_and_quic_fields(self, tmp_path: Path) -> None:
        code = _extract_marked_python(
            RUN_LAB_SH, "# BEGIN_LATENCY_SUMMARY", "# END_LATENCY_SUMMARY"
        )
        sweep_path = tmp_path / "sweep.jsonl"
        out_path = tmp_path / "summary.json"
        records = [
            {
                "endpoint_key": "quic://quic-pqc:4433",
                "target": {"protocol": "quic"},
                "pass1_classical": {"duration_ms": 12, "tls": {"chain_verified": True}},
                "pass2_pqc": {
                    "duration_ms": 18,
                    "client_hello_bytes": 1850,
                    "middlebox_verdict": "none",
                    "reverse_order_verified": True,
                    "control_probe_first": True,
                    "quic_initial_datagrams": 2,
                    "quic_initial_bytes": 2400,
                    "quic_retry_count": 1,
                },
                "certificates": None,
                "grading": {
                    "pqc_readiness": "CNSA_2_0_READY",
                    "kex_grade": "CNSA_2_0",
                    "chain_auth_grade": "CNSA_2_0",
                    "cnsa2_compliant": True,
                },
            },
            {
                "endpoint_key": "ssh://openssh-pqc:2222",
                "target": {"protocol": "ssh"},
                "pass1_classical": {"duration_ms": 5},
                "pass2_pqc": {"duration_ms": 7, "middlebox_verdict": "none"},
                "certificates": None,
                "grading": {
                    "pqc_readiness": "PARTIAL_KEX_ONLY",
                    "kex_grade": "HYBRID",
                    "chain_auth_grade": "CLASSICAL_STRONG",
                    "cnsa2_compliant": False,
                },
            },
        ]
        sweep_path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
        proc = _run(
            [sys.executable, "-c", code, str(sweep_path), str(out_path)],
            env={**os.environ, "PYTHONPATH": str(REPO_ROOT / "analyzer" / "src")},
        )
        assert proc.returncode == 0, proc.stderr
        summary = json.loads(out_path.read_text(encoding="utf-8"))
        q = summary["quic://quic-pqc:4433"]
        assert q["protocol"] == "quic"
        assert q["chain_verified"] is True
        assert q["reverse_order_verified"] is True
        assert q["control_probe_first"] is True
        assert q["quic_initial_datagrams_max"] == 2
        assert q["quic_initial_bytes_max"] == 2400
        assert q["quic_retry_count_max"] == 1
        assert q["cert_chain_count"] == 0
        assert q["cert_chain_der_bytes"] == 0
        s = summary["ssh://openssh-pqc:2222"]
        assert s["protocol"] == "ssh"
        assert s["chain_verified"] is None
        assert s["quic_initial_datagrams_max"] is None


class TestLAB15DemoEnvSymlinkSafety:
    """LAB-15: demo-env.sh rejects symlinks, unsafe targets, and missing dir args."""

    def test_symlink_dir_start_and_stop_fail_closed(self, tmp_path: Path) -> None:
        real_dir = tmp_path / "real_dir"
        real_dir.mkdir()
        sentinel = real_dir / "sentinel.txt"
        sentinel.write_text("keep-me", encoding="utf-8")
        demo_link = tmp_path / "demo_link"
        demo_link.symlink_to(real_dir)

        for action in ("start", "stop"):
            res = _run([BASH_BIN, str(DEMO_ENV_SH), str(demo_link), action])
            assert res.returncode != 0
            assert demo_link.is_symlink()
            assert sentinel.read_text(encoding="utf-8") == "keep-me"

    def test_parent_symlink_component_fails_closed(self, tmp_path: Path) -> None:
        real_parent = tmp_path / "real_parent"
        real_parent.mkdir()
        parent_link = tmp_path / "parent_link"
        parent_link.symlink_to(real_parent)
        res = _run([BASH_BIN, str(DEMO_ENV_SH), str(parent_link / "demo"), "start"])
        assert res.returncode != 0
        assert not (real_parent / "demo").exists()

    def test_dangling_symlink_fails_closed(self, tmp_path: Path) -> None:
        demo_link = tmp_path / "dangling"
        demo_link.symlink_to(tmp_path / "missing_target")
        res = _run([BASH_BIN, str(DEMO_ENV_SH), str(demo_link), "start"])
        assert res.returncode != 0
        assert demo_link.is_symlink()

    @pytest.mark.parametrize(
        "args",
        [
            ["", "start"],
            ["", "stop"],
            ["/", "start"],
            [UNSAFE_TMP, "stop"],
            ["stop"],
            ["start"],
            ["../escape", "start"],
        ],
    )
    def test_unsafe_args_fail_closed(self, tmp_path: Path, args: list[str]) -> None:
        res = _run([BASH_BIN, str(DEMO_ENV_SH), *args], cwd=tmp_path)
        assert res.returncode != 0
        assert list(tmp_path.iterdir()) == []


class TestLAB16RemoteSSHArgQuoting:
    """LAB-16: ssh_quote/build_ssh_cmd neutralize shell metacharacters."""

    def test_build_ssh_cmd_neutralizes_metacharacters(self, tmp_path: Path) -> None:
        fn_defs = (
            _extract_bash_function(RUN_LAB_SH, "ssh_quote")
            + "\n"
            + _extract_bash_function(RUN_LAB_SH, "build_ssh_cmd")
        )
        marker = tmp_path / "pwned"
        hostile_args = [
            f"$(touch {marker})",
            "`id`",
            "arg with spaces",
            "*.py",
            "it's",
            "$HOME",
            "",
        ]
        quote_proc = _run([BASH_BIN, "-c", fn_defs + '\nbuild_ssh_cmd "$@"', "--", *hostile_args])
        assert quote_proc.returncode == 0, quote_proc.stderr
        quoted = quote_proc.stdout
        assert quoted

        shells = [[BASH_BIN, "-c"]]
        if Path("/bin/sh").exists():
            shells.append(["/bin/sh", "-c"])
        for shell_cmd in shells:
            eval_proc = _run([*shell_cmd, f"printf '%s\\0' {quoted}"], cwd=tmp_path, text=False)
            assert eval_proc.returncode == 0, eval_proc.stderr.decode("utf-8", errors="replace")
            decoded = eval_proc.stdout.decode("utf-8")
            parts = decoded.split("\x00")
            assert parts[-1] == ""
            assert parts[:-1] == hostile_args
            assert not marker.exists(), f"shell expansion occurred under {shell_cmd}"


class TestPhase2Full14ServiceLabParity:
    """Phase 2: 14-service parity, baseline override, runner stages, glob safety, CBOM."""

    def test_all_14_compose_services_hardened(self) -> None:
        """Assert exact 14 services, hardening flags, memory/PID caps, and network isolation."""
        compose_path = LAB_DIR / "docker-compose.yml"
        data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
        services = data.get("services") or {}
        expected_names = frozenset(
            {
                "pqc-cnsa2-proxy",
                "hybrid-partial-proxy",
                "legacy-tls-server",
                "middlebox-mtu-sim",
                "middlebox-dpi-sim",
                "middlebox-ips-sim",
                "openssh-pqc",
                "openssh-legacy",
                "starttls-smtp",
                "starttls-imap",
                "starttls-ldap",
                "starttls-postgres",
                "quic-pqc-proxy",
                "h3-udp-mb-sim",
            }
        )
        assert set(services.keys()) == expected_names
        for name, svc in services.items():
            assert svc.get("user") == "${LAB_UID:-1000}:${LAB_GID:-1000}", name
            assert svc.get("cap_drop") == ["ALL"], name
            assert "cap_add" not in svc, name
            assert svc.get("read_only") is True, name
            sec_opts = svc.get("security_opt") or []
            assert "no-new-privileges:true" in sec_opts, name
            expected_mem = "256m" if name == "pqc-cnsa2-proxy" else "128m"
            assert svc.get("mem_limit") == expected_mem, name
            assert svc.get("pids_limit") == 64, name
            assert svc.get("networks") == ["pqcmap_internal"], name
        networks = data.get("networks") or {}
        assert networks.get("pqcmap_internal") == {"internal": True}
        ips_sim = services.get("middlebox-ips-sim") or {}
        assert ips_sim.get("depends_on") == ["legacy-tls-server"]
        cmd = ips_sim.get("command") or []
        assert "--ips-window=600ms" in cmd

    def test_baseline_compose_overrides_only_3_upgradeable_services(self) -> None:
        """Assert baseline override contains only the 3 upgradeable services and command keys."""
        baseline_path = LAB_DIR / "docker-compose.baseline.yml"
        data = yaml.safe_load(baseline_path.read_text(encoding="utf-8"))
        services = data.get("services") or {}
        assert set(services.keys()) == {
            "hybrid-partial-proxy",
            "starttls-smtp",
            "quic-pqc-proxy",
        }
        for name, svc in services.items():
            assert set(svc.keys()) == {"command"}, name
        assert "--mode=legacy" in services["hybrid-partial-proxy"]["command"]
        assert "--mode=starttls-smtp-legacy" in services["starttls-smtp"]["command"]
        assert "--mode=quic-classical" in services["quic-pqc-proxy"]["command"]
        for svc_name in services:
            assert "middlebox" not in svc_name

    def test_inventory_14_services_match_compose_and_runner_targets(self) -> None:
        """Assert inventory, compose, and both runner URI blocks are consistent."""
        from pqcmap_cbom.db import connect
        from pqcmap_cbom.inventory import load_inventory_file

        inv_data = yaml.safe_load((LAB_DIR / "inventory.yaml").read_text(encoding="utf-8"))
        compose_data = yaml.safe_load(
            (LAB_DIR / "docker-compose.yml").read_text(encoding="utf-8")
        )
        compose_services = set((compose_data.get("services") or {}).keys())
        inv_services = inv_data.get("services") or []
        assert len(inv_services) == 14
        assert {s["name"] for s in inv_services} == compose_services

        expected_image = (
            "alpine@sha256:2dea97a48e36f00d50cb2bb9dda99384da355affd1e2041e85dcf20321d9cc83"
        )
        no_repo = {"pqc-cnsa2-proxy", "openssh-pqc", "openssh-legacy"}
        for svc in inv_services:
            name = svc["name"]
            assert svc.get("image_ref") == expected_image, name
            if name in no_repo:
                assert "repo_path" not in svc, name
            else:
                assert svc.get("repo_path") == "lab/simulators", name

        runner_content = RUN_LAB_SH.read_text(encoding="utf-8")
        base_marker = runner_content.index("-scan-baseline")
        mig_marker = runner_content.index("-scan-migrated")
        baseline_section = runner_content[base_marker:mig_marker]
        migrated_section = runner_content[mig_marker:]
        uri_re = r"(?:tls|ssh|smtp|imap|ldap|postgres|quic|h3)://[a-z0-9-]+:\d+"
        baseline_uris = set(re.findall(uri_re, baseline_section))
        migrated_uris = set(re.findall(uri_re, migrated_section))
        assert baseline_uris == migrated_uris
        assert len(baseline_uris) == 14

        inv_map = {
            svc["name"]: svc["endpoint_pattern"].split("://", 1)[0] + "://"
            for svc in inv_services
        }
        for uri in baseline_uris:
            host = uri.split("://", 1)[1].split(":", 1)[0]
            assert host in inv_map, f"URI host {host} not in inventory"
            assert uri.startswith(inv_map[host]), f"URI {uri} mismatches {inv_map[host]}"

        con = connect(":memory:")
        try:
            assert load_inventory_file(con, LAB_DIR / "inventory.yaml") == 14
        finally:
            con.close()

    def test_runner_two_stage_quic_wait_mtls_and_sweep_invariants(self) -> None:
        """Assert runner script enforces 2-stage flow, QUIC wait, mTLS CBOM, and sweep sleep."""
        content = RUN_LAB_SH.read_text(encoding="utf-8")
        assert "docker-compose.baseline.yml" in content
        assert "cbom/lab-mtls.cdx.json" in content
        assert '"lab_mtls.cdx.json"' in content
        assert "--import-id lab-mtls-cdx" in content
        assert (
            '-f "$LAB_DIR/docker-compose.yml" -f "$LAB_DIR/docker-compose.baseline.yml"'
            in content
        )
        assert "quic://quic-pqc-proxy:8443" in content
        assert "h3://h3-udp-mb-sim:8443" in content
        assert "pqcmap scan --quiet" in content
        assert "hybrid-partial-proxy starttls-smtp quic-pqc-proxy" in content
        assert "sleep 0.8" in content
        assert "seq 1 20" in content
        assert "correlate --scan-id lab-migrated-v1 --crqc-horizon-year 2030" in content
        assert "cp -a " not in content

    def test_demo_env_validate_dir_does_not_expand_globs(self, tmp_path: Path) -> None:
        """Assert validate_demo_dir uses IFS read and never expands globs into symlinks."""
        real_dir = tmp_path / "real_target"
        real_dir.mkdir()
        decoy_link = tmp_path / "decoy_symlink"
        decoy_link.symlink_to(real_dir)

        fn_def = _extract_bash_function(DEMO_ENV_SH, "validate_demo_dir")
        assert "IFS='/' read -r -a segments" in fn_def
        assert "for seg in ${check_path#/}" not in fn_def

        res = _run(
            [BASH_BIN, "-c", fn_def + '\nvalidate_demo_dir "$1"', "--", f"{tmp_path}/*"],
            cwd=tmp_path,
        )
        assert res.returncode == 0, res.stderr

        # Direct symlink with literal '*' in its own name must still be rejected.
        glob_link = tmp_path / "sub*dir"
        glob_link.symlink_to(real_dir)
        res2 = _run(
            [BASH_BIN, "-c", fn_def + '\nvalidate_demo_dir "$1"', "--", str(glob_link)],
            cwd=tmp_path,
        )
        assert res2.returncode != 0

    def test_lab_mtls_cdx_and_unmatched_root_ca_correlation(self, tmp_path: Path) -> None:
        """Assert mTLS client cert and unmatched Root CA exclude cleanly in DuckDB."""
        import io

        import pqcmap_cbom
        from pqcmap_cbom.correlate import correlate_scan
        from pqcmap_cbom.crypto_norm import ALLOWED_MATCH_REASONS
        from pqcmap_cbom.db import connect
        from pqcmap_cbom.ingest_cbom import ingest_cbom_file
        from pqcmap_cbom.ingest_wire import ingest_wire_stream

        cbom_data = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "version": 1,
            "components": [
                {
                    "type": "cryptographic-asset",
                    "bom-ref": "alg-rsa",
                    "name": "RSA-2048",
                    "cryptoProperties": {
                        "assetType": "algorithm",
                        "algorithmProperties": {"primitive": "signature"},
                    },
                },
                {
                    "type": "cryptographic-asset",
                    "bom-ref": "cert-mtls-client",
                    "name": "Lab mTLS Client Cert",
                    "properties": [{"name": "eku", "value": "clientAuth"}],
                    "cryptoProperties": {
                        "assetType": "certificate",
                        "certificateProperties": {
                            "subjectName": "CN=lab-mtls-client",
                            "subjectPublicKeyRef": "key-mtls-client",
                            "signatureAlgorithmRef": "alg-rsa",
                        },
                    },
                },
                {
                    "type": "cryptographic-asset",
                    "bom-ref": "key-mtls-client",
                    "name": "Lab mTLS Client Key",
                    "cryptoProperties": {
                        "assetType": "related-crypto-material",
                        "relatedCryptoMaterialProperties": {
                            "type": "private-key",
                            "algorithmRef": "alg-rsa",
                        },
                    },
                },
                {
                    "type": "cryptographic-asset",
                    "bom-ref": "cert-legacy-root-ca",
                    "name": "Legacy Lab Root CA",
                    "properties": [{"name": "is_ca", "value": "true"}],
                    "cryptoProperties": {
                        "assetType": "certificate",
                        "certificateProperties": {
                            "subjectName": "CN=Legacy Lab Root CA",
                            "subjectPublicKeyRef": "key-legacy-root-ca",
                            "signatureAlgorithmRef": "alg-rsa",
                        },
                    },
                },
                {
                    "type": "cryptographic-asset",
                    "bom-ref": "key-legacy-root-ca",
                    "name": "Legacy Lab Root CA Key",
                    "cryptoProperties": {
                        "assetType": "related-crypto-material",
                        "relatedCryptoMaterialProperties": {
                            "type": "private-key",
                            "algorithmRef": "alg-rsa",
                        },
                    },
                },
            ],
            "dependencies": [
                {"ref": "cert-mtls-client", "dependsOn": ["key-mtls-client"]},
                {"ref": "cert-legacy-root-ca", "dependsOn": ["key-legacy-root-ca"]},
            ],
        }
        cbom_path = tmp_path / "lab_mtls.cdx.json"
        cbom_path.write_text(json.dumps(cbom_data), encoding="utf-8")

        rec = {
            "schema_version": "pqcmap.scan.v1",
            "scan_id": "lab-migrated-v1",
            "scanned_at": "2026-04-01T12:00:00Z",
            "scanner_version": f"pqcmap-{pqcmap_cbom.__version__}",
            "endpoint_key": "tls://pqc-cnsa2-proxy:8443",
            "target": {
                "host": "pqc-cnsa2-proxy",
                "resolved_ip": "192.0.2.10",
                "port": 8443,
                "sni": "pqc-cnsa2-proxy",
                "protocol": "tls",
                "protocol_detected_by": "explicit",
            },
            "pass1_classical": {
                "status": "ok",
                "duration_ms": 10,
                "tls": {
                    "version": "TLS 1.3",
                    "cipher_suite": "TLS_AES_256_GCM_SHA384",
                    "curve_id": "X25519",
                    "chain_verified": True,
                    "peer_cert_count": 1,
                },
            },
            "pass2_pqc": {
                "status": "ok",
                "duration_ms": 12,
                "negotiated_version": "TLS 1.3",
                "negotiated_cipher_suite": "TLS_AES_256_GCM_SHA384",
                "negotiated_curve_id": "X25519MLKEM768",
                "cnsa2_kex_supported": False,
                "middlebox_verdict": "none",
                "downgrade_detected": False,
            },
            "certificates": [
                {
                    "position": 0,
                    "der_bytes": 900,
                    "sha256": "sha256:" + "11" * 32,
                    "spki_sha256": "sha256:" + "22" * 32,
                    "subject": "CN=pqc-cnsa2-proxy",
                    "issuer": "CN=Lab Root",
                    "sans": ["pqc-cnsa2-proxy"],
                    "serial_hex": "010203",
                    "not_before": "2026-01-01T00:00:00Z",
                    "not_after": "2027-01-01T00:00:00Z",
                    "public_key_algorithm": "ECDSA",
                    "public_key_bits": 256,
                    "public_key_param": "P-256",
                    "signature_algorithm": "ECDSAWithSHA256",
                    "is_ca": False,
                    "is_self_signed": False,
                    "key_usage": ["digitalSignature"],
                    "ext_key_usage": ["serverAuth"],
                }
            ],
            "grading": {
                "kex_grade": "HYBRID_NIST",
                "auth_grade": "CLASSICAL_STRONG",
                "chain_auth_grade": "CLASSICAL_STRONG",
                "pqc_readiness": "PARTIAL_KEX_ONLY",
                "cnsa2_compliant": False,
                "cnsa2_gaps": ["classical auth"],
                "middlebox_status": "none",
            },
        }
        con = connect(":memory:")
        try:
            ingest_wire_stream(con, io.StringIO(json.dumps(rec) + "\n"), "lab.jsonl")
            ingest_cbom_file(con, cbom_path, import_id="lab-mtls-cdx")
            correlate_scan(con, "lab-migrated-v1")
            rows = con.execute(
                "SELECT cbom_bom_ref, status, match_reason FROM correlations "
                "WHERE scan_id = 'lab-migrated-v1' AND cbom_bom_ref IS NOT NULL"
            ).fetchall()
            row_map = {ref: (status, reason) for ref, status, reason in rows}
            assert row_map["cert-mtls-client"] == (
                "excluded_non_server",
                "excluded_non_server_eku",
            )
            assert row_map["key-mtls-client"] == (
                "excluded_non_server",
                "excluded_non_server_eku",
            )
            assert row_map["cert-legacy-root-ca"] == (
                "excluded_non_server",
                "excluded_ca_cert",
            )
            assert row_map["key-legacy-root-ca"] == (
                "excluded_non_server",
                "excluded_ca_cert",
            )
            all_reasons = [
                r[0]
                for r in con.execute(
                    "SELECT match_reason FROM correlations WHERE scan_id = 'lab-migrated-v1'"
                ).fetchall()
            ]
            assert all(r in ALLOWED_MATCH_REASONS for r in all_reasons)
        finally:
            con.close()


def _extract_heredoc(path: Path, tag: str) -> str:
    content = path.read_text(encoding="utf-8")
    pattern = rf"<<'{re.escape(tag)}'[^\n]*\n(.*?)\n{re.escape(tag)}\b"
    match = re.search(pattern, content, re.DOTALL)
    assert match is not None, f"heredoc {tag!r} not found in {path}"
    return match.group(1)


class TestPhase2Round1LensCRemediation:
    """LENS-C-01/02/03/04/07 adversarial gate tests."""

    def test_lens_c_01_recursive_json_sanitizer_and_ipv6_port_zone(self) -> None:
        """LENS-C-01: recursive JSON walk + IPv6 <v6>: <err>, <v6>:<port>:, [v6%zone]:port."""
        sanitizer = _load_bridge_ip_sanitizer()
        sanitize_bridge_ips = sanitizer["sanitize_bridge_ips"]

        timestamp = "2026-12-28T08:00:00Z"
        oid = "1.2.840.113549.1.1.1"
        public_v4 = "172.32.0.1"
        public_v4_dns = "8.8.8.8"
        doc_v4_1 = "192.0.2.250"
        doc_v4_2 = "198.51.100.7"
        doc_v4_3 = "203.0.113.9"
        doc_v6 = "2001:db8::1"

        rec: dict[str, Any] = {
            "endpoint_key": "tls://[fd00::1%eth0]:8443",
            "scanned_at": timestamp,
            "error": "dial tcp fd00::1:8443: i/o timeout",
            "target": {
                "resolved_ip": "fd00::1%eth0",
                "host": "172.16.4.9",
                "sni": "10.20.30.40",
            },
            "pass1_classical": {
                "tls": {
                    "verify_error": "connect fd00::1: timeout (oid 1.2.840.113549.1.1.1)",
                },
            },
            "grading": {
                "cnsa2_gaps": [
                    "legacy peer ::ffff:172.16.4.9:8443: rsa-2048",
                    "zoned [fd00::1%eth0]:8443 and fd00::1%eth0",
                ],
                "notes": [
                    f"ts={timestamp} oid={oid} pub={public_v4},{public_v4_dns}",
                    f"docs={doc_v4_1},{doc_v4_2},{doc_v4_3},[{doc_v6}]:8443",
                ],
            },
            "certificates": [
                {
                    "sans": [
                        "fd00::1%eth0",
                        "192.168.99.5",
                        public_v4,
                        doc_v6,
                        oid,
                        timestamp,
                    ],
                }
            ],
            "nested": {
                "deep": {
                    "errors": [
                        "dial tcp fd00::2:18443: connection refused",
                        "read tcp 100.64.1.2:41000->fd00::1:8443: reset",
                    ],
                }
            },
        }
        sanitized_texts, mapping = sanitize_bridge_ips(
            {"lab_baseline.jsonl": json.dumps(rec) + "\n"}
        )
        expected_keys = {
            "fd00::1",
            "fd00::2",
            "172.16.4.9",
            "10.20.30.40",
            "192.168.99.5",
            "100.64.1.2",
        }
        assert set(mapping.keys()) == expected_keys
        assert len(set(mapping.values())) == len(expected_keys)
        for mapped in mapping.values():
            assert mapped.startswith("192.0.2.")
            slot = int(mapped.rsplit(".", 1)[1])
            assert 10 <= slot <= 250

        out_raw = sanitized_texts["lab_baseline.jsonl"]
        assert "%eth0" not in out_raw
        assert "fd00::" not in out_raw
        assert "::ffff:" not in out_raw
        for raw_priv in ("172.16.4.9", "10.20.30.40", "192.168.99.5", "100.64.1.2"):
            assert raw_priv not in out_raw

        out = json.loads(out_raw)
        m_v6_1 = mapping["fd00::1"]
        m_v6_2 = mapping["fd00::2"]
        m_172 = mapping["172.16.4.9"]
        assert out["endpoint_key"] == f"tls://{m_v6_1}:8443"
        assert out["scanned_at"] == timestamp
        assert out["error"] == f"dial tcp {m_v6_1}:8443: i/o timeout"
        assert out["target"]["resolved_ip"] == m_v6_1
        assert out["target"]["host"] == m_172
        assert out["target"]["sni"] == mapping["10.20.30.40"]
        assert (
            out["pass1_classical"]["tls"]["verify_error"]
            == f"connect {m_v6_1}: timeout (oid {oid})"
        )
        assert out["grading"]["cnsa2_gaps"] == [
            f"legacy peer {m_172}:8443: rsa-2048",
            f"zoned {m_v6_1}:8443 and {m_v6_1}",
        ]
        assert out["grading"]["notes"] == [
            f"ts={timestamp} oid={oid} pub={public_v4},{public_v4_dns}",
            f"docs={doc_v4_1},{doc_v4_2},{doc_v4_3},[{doc_v6}]:8443",
        ]
        assert out["certificates"][0]["sans"] == [
            m_v6_1,
            mapping["192.168.99.5"],
            public_v4,
            doc_v6,
            oid,
            timestamp,
        ]
        assert out["nested"]["deep"]["errors"] == [
            f"dial tcp {m_v6_2}:18443: connection refused",
            f"read tcp {mapping['100.64.1.2']}:41000->{m_v6_1}:8443: reset",
        ]

    def test_lens_c_02_demo_env_path_normalization_protected_dirs_and_pid_guard(
        self, tmp_path: Path
    ) -> None:
        """LENS-C-02: reject //, ., .., protected $PWD/$REPO_ROOT, and non-regular/symlink pids."""
        fake_home = tmp_path / "fake_home"
        fake_home.mkdir()
        home_keep = fake_home / "keep.txt"
        home_keep.write_text("safe", encoding="utf-8")

        work_cwd = tmp_path / "work_cwd"
        work_cwd.mkdir()
        cwd_keep = work_cwd / "keep.txt"
        cwd_keep.write_text("safe", encoding="utf-8")

        env = os.environ.copy()
        env["HOME"] = str(fake_home)

        bad_dirs = [
            f"{fake_home}//",
            f"{fake_home}/.",
            "./.",
            ".//",
            f"/{UNSAFE_TMP}",
            f"{UNSAFE_TMP}//",
            f"{UNSAFE_TMP}///",
            str(work_cwd),
            f"{work_cwd}/",
            f"{work_cwd}///",
            str(REPO_ROOT),
            f"{REPO_ROOT}/",
            f"{REPO_ROOT}///",
        ]
        for bad_dir in bad_dirs:
            for action in ("start", "stop"):
                res = _run(
                    [BASH_BIN, str(DEMO_ENV_SH), bad_dir, action],
                    cwd=work_cwd,
                    env=env,
                )
                assert res.returncode != 0, f"expected failure for {bad_dir!r} ({action})"
        assert home_keep.read_text(encoding="utf-8") == "safe"
        assert cwd_keep.read_text(encoding="utf-8") == "safe"

        # Symlink PID file must fail closed without deleting directory or signaling target PIDs.
        target_pids = tmp_path / "real_pids"
        target_pids.write_text(f"{os.getpid()}\n", encoding="utf-8")
        sym_dir = tmp_path / "sym_pid_demo"
        sym_dir.mkdir()
        (sym_dir / "pids").symlink_to(target_pids)
        sym_res = _run([BASH_BIN, str(DEMO_ENV_SH), str(sym_dir), "stop"], cwd=work_cwd, env=env)
        assert sym_res.returncode != 0
        assert sym_dir.exists()

        # Non-regular FIFO PID file must fail closed immediately without blocking on open().
        fifo_dir = tmp_path / "fifo_pid_demo"
        fifo_dir.mkdir()
        os.mkfifo(fifo_dir / "pids")
        fifo_res = _run(
            [BASH_BIN, str(DEMO_ENV_SH), str(fifo_dir), "stop"],
            cwd=work_cwd,
            env=env,
        )
        assert fifo_res.returncode != 0
        assert fifo_dir.exists()

    def test_lens_c_03_early_gotoolchain_local_before_any_go_call(self, tmp_path: Path) -> None:
        """LENS-C-03: export GOTOOLCHAIN=local precedes every go invocation statically & live."""
        for script_path in (RUN_LAB_SH, DEMO_ENV_SH):
            content = script_path.read_text(encoding="utf-8")
            export_idx = content.find("export GOTOOLCHAIN=local")
            umask_idx = content.find("umask 077")
            assert export_idx != -1, f"missing export GOTOOLCHAIN=local in {script_path}"
            assert umask_idx != -1 and umask_idx < export_idx
            for marker in ("go env GOPATH", '"$GO_BIN" version', '"$GO_BIN" build'):
                m_idx = content.find(marker)
                assert m_idx != -1, f"missing {marker!r} in {script_path}"
                assert export_idx < m_idx, f"export GOTOOLCHAIN=local must precede {marker!r}"

        # Runtime check: intercept `go` with GO_BIN & GOTOOLCHAIN unset inside REPO_ROOT.
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        go_log = tmp_path / "go_invocations.log"
        go_stub = bin_dir / "go"
        go_stub.write_text(
            f'#!/bin/sh\nprintf "%s|%s\\n" "${{GOTOOLCHAIN:-unset}}" "$*" >> "{go_log}"\n'
            'if [ "$1" = "env" ]; then\n'
            f'  printf "%s\\n" "{tmp_path / "empty_gopath"}"\n'
            "  exit 0\n"
            "fi\n"
            'echo "go version go1.26.0 linux/amd64"\n',
            encoding="utf-8",
        )
        go_stub.chmod(0o755)

        env = os.environ.copy()
        env.pop("GO_BIN", None)
        env.pop("GOTOOLCHAIN", None)
        env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"

        res_lab = _run([BASH_BIN, str(RUN_LAB_SH), "telemetry", "--local"], cwd=REPO_ROOT, env=env)
        assert res_lab.returncode != 0
        lab_calls = go_log.read_text(encoding="utf-8").splitlines()
        assert "local|env GOPATH" in lab_calls
        assert "local|version" in lab_calls
        assert all(line.startswith("local|") for line in lab_calls)

        go_log.unlink()
        demo_target = tmp_path / "demo_gotoolchain"
        res_demo = _run(
            [BASH_BIN, str(DEMO_ENV_SH), str(demo_target), "start"],
            cwd=REPO_ROOT,
            env=env,
        )
        assert res_demo.returncode != 0
        demo_calls = go_log.read_text(encoding="utf-8").splitlines()
        assert "local|env GOPATH" in demo_calls
        assert "local|version" in demo_calls
        assert all(line.startswith("local|") for line in demo_calls)

    def test_lens_c_04_segment_mkdir_0700_home_symlink_and_ancestor_cleanup(
        self, tmp_path: Path
    ) -> None:
        """LENS-C-04: segment-by-segment mkdir 0700, $HOME symlink check, and ancestor cleanup."""
        mkdir_heredoc = _extract_heredoc(RUN_LAB_SH, "MKDIR_SH")
        assert "mkdir -m 0700 -p" not in mkdir_heredoc
        assert "IFS='/' read -r -a segments" in mkdir_heredoc

        # (a) Default branch rejects symlink $HOME.
        real_home = tmp_path / "real_home"
        real_home.mkdir(mode=0o700)
        sym_home = tmp_path / "sym_home"
        sym_home.symlink_to(real_home)
        env_sym = {**os.environ, "HOME": str(sym_home)}
        res_sym = _run([BASH_BIN, "-c", mkdir_heredoc, "--", ""], env=env_sym)
        assert res_sym.returncode != 0
        assert not (real_home / ".cache").exists()

        # (b) Multi-segment creation enforces 0700 on every new segment without globbing.
        decoy = tmp_path / "glob_decoy"
        decoy.mkdir()
        glob_parent = tmp_path / "seg_a" / "seg*b" / "seg_c"
        res_mk = _run([BASH_BIN, "-c", mkdir_heredoc, "--", str(glob_parent)])
        assert res_mk.returncode == 0, res_mk.stderr
        created_ws = Path(str(res_mk.stdout).strip())
        for check_dir in (
            tmp_path / "seg_a",
            tmp_path / "seg_a" / "seg*b",
            glob_parent,
            created_ws,
            created_ws / "lab",
            created_ws / "lab" / "telemetry",
        ):
            assert check_dir.is_dir() and not check_dir.is_symlink()
            assert (check_dir.stat().st_mode & 0o777) == 0o700

        # (c) Both CLEAN_SH and REMOTE_HDR refuse to rm -rf when an ancestor becomes a symlink.
        safe_remote_sh = _extract_heredoc(RUN_LAB_SH, "SAFE_REMOTE_WORK_SH")
        clean_heredoc = safe_remote_sh + "\n" + _extract_heredoc(RUN_LAB_SH, "CLEAN_SH")
        remote_hdr = safe_remote_sh + "\n" + _extract_heredoc(RUN_LAB_SH, "REMOTE_HDR")

        bin_dir, _docker_log, _ssh_log = _make_logging_stubs(tmp_path)
        stub_env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"}

        victim_root = tmp_path / "victim_root"
        victim_leaf = victim_root / "pqcmap-lab.ABCDEF"
        victim_leaf.mkdir(parents=True)
        (victim_leaf / "lab").mkdir()
        sentinel = victim_leaf / "keep.txt"
        sentinel.write_text("do-not-delete", encoding="utf-8")

        swap_base = tmp_path / "swap_parent"
        swap_base.symlink_to(victim_root)
        tampered_remote_work = swap_base / "pqcmap-lab.ABCDEF"

        _run(
            [BASH_BIN, "-c", clean_heredoc, "--", "proj-test", str(tampered_remote_work)],
            env=stub_env,
        )
        assert sentinel.read_text(encoding="utf-8") == "do-not-delete"

        remote_fail_script = (
            remote_hdr.replace(
                'chmod 0700 -- "$GEN_DIR/private" "$GEN_DIR/ssh"\n'
                'find "$GEN_DIR/private" "$GEN_DIR/ssh" -maxdepth 1 -type f '
                "-exec chmod 0600 -- {} +",
                ":",
            )
            + "\nexit 1\n"
        )
        _run(
            [
                BASH_BIN,
                "-c",
                remote_fail_script,
                "--",
                "proj-test",
                str(tampered_remote_work),
                "net",
                "alp",
                "theia",
                str(tampered_remote_work / "lab"),
            ],
            env=stub_env,
        )
        assert sentinel.read_text(encoding="utf-8") == "do-not-delete"

        # (d) demo-env.sh uses segment-by-segment mkdir 0700 (zero mkdir -p).
        demo_content = DEMO_ENV_SH.read_text(encoding="utf-8")
        assert "mkdir -p" not in demo_content
        mkdir_fn = _extract_bash_function(DEMO_ENV_SH, "mkdir_0700_verified")
        nested_demo = tmp_path / "d_l1" / "d_l2" / "d_leaf"
        res_dmk = _run(
            [BASH_BIN, "-c", mkdir_fn + '\nmkdir_0700_verified "$1"', "--", str(nested_demo)]
        )
        assert res_dmk.returncode == 0, res_dmk.stderr
        for d_seg in (tmp_path / "d_l1", tmp_path / "d_l1" / "d_l2", nested_demo):
            assert d_seg.is_dir() and not d_seg.is_symlink()
            assert (d_seg.stat().st_mode & 0o777) == 0o700

    def test_lens_c_07_inbound_rsync_max_size_base_tmp_ancestors_and_start_rollback(
        self, tmp_path: Path
    ) -> None:
        """LENS-C-07: inbound rsync --max-size=64m, base_tmp ancestor check, start rollback."""
        run_content = RUN_LAB_SH.read_text(encoding="utf-8")
        inbound_idx = run_content.index(
            '"$REMOTE_HOST:$REMOTE_WORK/lab/telemetry/" "$RUN_TEL_DIR/"'
        )
        inbound_block = run_content[max(0, inbound_idx - 220) : inbound_idx + 80]
        assert "--max-size=64m" in inbound_block

        demo_content = DEMO_ENV_SH.read_text(encoding="utf-8")
        arm_block = (
            "trap 'stop_demo \"$?\"' EXIT\n"
            "  trap 'exit 129' HUP\n"
            "  trap 'exit 130' INT\n"
            "  trap 'exit 143' TERM"
        )
        arm_idx = demo_content.find(arm_block)
        ready_idx = demo_content.find("for port in 18441 18442 18443 18444; do")
        disarm_idx = demo_content.rfind("trap - EXIT HUP INT TERM")
        assert arm_idx != -1 and ready_idx != -1 and disarm_idx != -1
        assert arm_idx < ready_idx < disarm_idx

        # XDG_RUNTIME_DIR with symlinked ancestor must fail closed before mktemp -d creates dirs.
        real_rt = tmp_path / "real_rt_parent" / "sub"
        real_rt.mkdir(parents=True)
        sym_rt_parent = tmp_path / "sym_rt_parent"
        sym_rt_parent.symlink_to(tmp_path / "real_rt_parent")
        bad_xdg = sym_rt_parent / "sub"
        res_xdg = _run(
            [BASH_BIN, str(DEMO_ENV_SH)],
            env={**os.environ, "XDG_RUNTIME_DIR": str(bad_xdg)},
        )
        assert res_xdg.returncode != 0
        assert list(real_rt.iterdir()) == []

        # Failing GO_BIN mid-start rolls back and deletes $DEMO_DIR in both explicit & auto modes.
        fail_go = tmp_path / "fail_go.sh"
        fail_go.write_text(
            '#!/bin/sh\necho "go version go1.27.0 linux/amd64"\nexit 1\n',
            encoding="utf-8",
        )
        fail_go.chmod(0o755)
        fail_env = {**os.environ, "GO_BIN": str(fail_go)}

        explicit_demo = tmp_path / "rollback_explicit"
        res_exp = _run([BASH_BIN, str(DEMO_ENV_SH), str(explicit_demo), "start"], env=fail_env)
        assert res_exp.returncode != 0
        assert not explicit_demo.exists()

        clean_xdg = tmp_path / "clean_xdg"
        clean_xdg.mkdir(mode=0o700)
        res_auto = _run(
            [BASH_BIN, str(DEMO_ENV_SH)],
            env={**fail_env, "XDG_RUNTIME_DIR": str(clean_xdg)},
        )
        assert res_auto.returncode != 0
        assert list(clean_xdg.iterdir()) == []


class TestLAB11MTLSRedactedRoundTrip:
    """LB-P1-01: labpki CDX 1.7 schema validation, --redact export, and re-ingest correlation."""

    def test_lb_p1_01_labpki_cdx17_schema_and_redacted_round_trip(
        self, tmp_path: Path
    ) -> None:
        """Build/run labpki, validate CDX 1.7 schema, and verify --redact correlation parity."""
        import glob
        import io

        import jsonschema

        import pqcmap_cbom
        from pqcmap_cbom.correlate import _is_direct_ssh_asset, correlate_scan
        from pqcmap_cbom.db import connect
        from pqcmap_cbom.export_cbom import (
            _FORMAT_CHECKER,
            export_cyclonedx,
            validate_cyclonedx,
        )
        from pqcmap_cbom.ingest_cbom import ingest_cbom_file
        from pqcmap_cbom.ingest_wire import ingest_wire_stream

        # 1. Locate Go 1.27 binary deterministically (GOTOOLCHAIN=local).
        go_bin: str | None = os.environ.get("GO_BIN")
        if not go_bin:
            gopath = os.environ.get("GOPATH", str(Path.home() / "go"))
            pattern = str(
                Path(gopath)
                / "pkg"
                / "mod"
                / "golang.org"
                / "toolchain@v0.0.1-go1.27.*"
                / "bin"
                / "go"
            )
            matches = sorted(glob.glob(pattern))
            if matches:
                go_bin = matches[-1]
        if not go_bin:
            go_bin = shutil.which("go")
        assert go_bin is not None, "Go 1.27 binary not found"

        build_env = {**os.environ, "GOTOOLCHAIN": "local"}
        out_dir = tmp_path / "labpki_out"
        labpki_bin = tmp_path / "labpki_bin"
        res_build = _run(
            [go_bin, "build", "-o", str(labpki_bin), "./lab/simulators/cmd/labpki"],
            env=build_env,
            cwd=REPO_ROOT,
        )
        assert res_build.returncode == 0, f"labpki build failed: {res_build.stderr}"

        res_run = _run([str(labpki_bin), "--out", str(out_dir)])
        assert res_run.returncode == 0, f"labpki run failed: {res_run.stderr}"

        # 2. Strictly validate <tmp>/cbom/lab-mtls.cdx.json against bom-1.7.schema.json.
        cbom_path = out_dir / "cbom" / "lab-mtls.cdx.json"
        assert cbom_path.is_file(), f"CBOM not generated at {cbom_path}"
        raw_doc = json.loads(cbom_path.read_text(encoding="utf-8"))

        schema_path = (
            REPO_ROOT / "analyzer" / "src" / "pqcmap_cbom" / "schemas" / "bom-1.7.schema.json"
        )
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        validator = jsonschema.Draft7Validator(schema, format_checker=_FORMAT_CHECKER)
        errors = list(validator.iter_errors(raw_doc))
        assert not errors, f"CBOM schema validation failed: {[e.message for e in errors]}"
        validate_cyclonedx(raw_doc, "1.7")

        components = raw_doc.get("components", [])
        assert len(components) == 3
        comp_map = {c["bom-ref"]: c for c in components}
        assert set(comp_map) == {
            "alg-rsa-2048-mtls",
            "key-mtls-client-pub",
            "cert-mtls-client-auth",
        }

        key_comp = comp_map["key-mtls-client-pub"]
        assert key_comp["name"] == "mtls-workload-client-spki"
        assert not key_comp["name"].endswith(".pub")
        mat_props = key_comp["cryptoProperties"]["relatedCryptoMaterialProperties"]
        assert mat_props["type"] == "public-key"
        assert mat_props["format"] == "SPKI"
        assert mat_props["size"] == 2048
        assert mat_props["relatedCryptographicAssets"] == [
            {"type": "algorithm", "ref": "alg-rsa-2048-mtls"}
        ]

        cert_comp = comp_map["cert-mtls-client-auth"]
        cert_props = cert_comp["cryptoProperties"]["certificateProperties"]
        assert cert_props["certificateFileExtension"] == "pem"
        assert "certificateExtension" not in cert_props
        ext_map = {
            e["commonExtensionName"]: e["commonExtensionValue"]
            for e in cert_props["certificateExtensions"]
        }
        assert ext_map == {
            "basicConstraints": "CA:FALSE",
            "keyUsage": "digitalSignature",
            "extendedKeyUsage": "clientAuth",
        }
        rel_map = {r["type"]: r["ref"] for r in cert_props["relatedCryptographicAssets"]}
        assert rel_map == {
            "publicKey": "key-mtls-client-pub",
            "signatureAlgorithm": "alg-rsa-2048-mtls",
        }

        deps = raw_doc.get("dependencies", [])
        assert len(deps) == 3
        dep_map = {d["ref"]: d["dependsOn"] for d in deps}
        assert dep_map == {
            "cert-mtls-client-auth": ["key-mtls-client-pub", "alg-rsa-2048-mtls"],
            "key-mtls-client-pub": ["alg-rsa-2048-mtls"],
            "alg-rsa-2048-mtls": [],
        }

        # 3. Assert _is_direct_ssh_asset is False on the SPKI component.
        spki_asset = {
            "name": key_comp["name"],
            "mat_format": mat_props["format"].lower(),
            "protocol_type": None,
            "locations": [],
        }
        assert _is_direct_ssh_asset(spki_asset) is False

        def _make_wire_rec(scan_id: str) -> dict[str, Any]:
            return {
                "schema_version": "pqcmap.scan.v1",
                "scan_id": scan_id,
                "scanned_at": "2026-04-01T12:00:00Z",
                "scanner_version": f"pqcmap-{pqcmap_cbom.__version__}",
                "endpoint_key": "tls://pqc-cnsa2-proxy:8443",
                "target": {
                    "host": "pqc-cnsa2-proxy",
                    "resolved_ip": "192.0.2.10",
                    "port": 8443,
                    "sni": "pqc-cnsa2-proxy",
                    "protocol": "tls",
                    "protocol_detected_by": "explicit",
                },
                "pass1_classical": {
                    "status": "ok",
                    "duration_ms": 10,
                    "tls": {
                        "version": "TLS 1.3",
                        "cipher_suite": "TLS_AES_256_GCM_SHA384",
                        "curve_id": "X25519",
                        "chain_verified": True,
                        "peer_cert_count": 1,
                    },
                },
                "pass2_pqc": {
                    "status": "ok",
                    "duration_ms": 12,
                    "negotiated_version": "TLS 1.3",
                    "negotiated_cipher_suite": "TLS_AES_256_GCM_SHA384",
                    "negotiated_curve_id": "SecP384r1MLKEM1024",
                    "cnsa2_kex_supported": True,
                    "middlebox_verdict": "none",
                    "downgrade_detected": False,
                },
                "certificates": [
                    {
                        "position": 0,
                        "der_bytes": 2400,
                        "sha256": "sha256:" + "aa" * 32,
                        "spki_sha256": "sha256:" + "bb" * 32,
                        "subject": "CN=pqc-cnsa2-proxy",
                        "issuer": "CN=PQCMap Lab ML-DSA-87 Intermediate CA",
                        "sans": ["pqc-cnsa2-proxy"],
                        "serial_hex": "03",
                        "not_before": "2026-01-01T00:00:00Z",
                        "not_after": "2027-01-01T00:00:00Z",
                        "public_key_algorithm": "ML-DSA-87",
                        "public_key_bits": 20736,
                        "public_key_param": "ML-DSA-87",
                        "signature_algorithm": "ML-DSA-87",
                        "is_ca": False,
                        "is_self_signed": False,
                        "key_usage": ["digitalSignature"],
                        "ext_key_usage": ["serverAuth"],
                    }
                ],
                "grading": {
                    "kex_grade": "CNSA_2_0",
                    "auth_grade": "CNSA_2_0",
                    "chain_auth_grade": "CNSA_2_0",
                    "pqc_readiness": "CNSA_2_0_READY",
                    "cnsa2_compliant": True,
                    "cnsa2_gaps": [],
                    "middlebox_status": "none",
                },
            }

        # 4. Ingest -> export_cyclonedx(1.7, redactor) -> re-ingest -> correlate_scan.
        con1 = connect(":memory:")
        try:
            ingest_wire_stream(
                con1,
                io.StringIO(json.dumps(_make_wire_rec("lab-mtls-roundtrip-1")) + "\n"),
                "lab1.jsonl",
            )
            ingest_cbom_file(con1, cbom_path, import_id="imp-lab-mtls")
            res1 = correlate_scan(con1, "lab-mtls-roundtrip-1", min_dormant_scans=1)
            assert res1["dormant_disk_crypto"] == 0
            assert res1["excluded_non_server"] == 2

            redactor = Redactor("test-redaction-key")
            red_doc = export_cyclonedx(
                con1, "lab-mtls-roundtrip-1", spec_version="1.7", redactor=redactor
            )
            validate_cyclonedx(red_doc, "1.7")
            red_json = json.dumps(red_doc)
            assert "mtls-workload-client.internal.lab" not in red_json
            assert "/etc/pqcmap-lab/mtls/mtls-workload-client.pem" not in red_json

            # Verify 1.6 projection parity as well.
            red_doc_16 = export_cyclonedx(
                con1, "lab-mtls-roundtrip-1", spec_version="1.6", redactor=redactor
            )
            validate_cyclonedx(red_doc_16, "1.6")

            red_cbom_path = tmp_path / "exported-redacted-17.cdx.json"
            red_cbom_path.write_text(red_json, encoding="utf-8")

            con2 = connect(":memory:")
            try:
                ingest_wire_stream(
                    con2,
                    io.StringIO(json.dumps(_make_wire_rec("lab-mtls-roundtrip-2")) + "\n"),
                    "lab2.jsonl",
                )
                ingest_cbom_file(con2, red_cbom_path, import_id="imp-redacted-reingest")
                res2 = correlate_scan(con2, "lab-mtls-roundtrip-2", min_dormant_scans=1)
                assert res2["dormant_disk_crypto"] == 0
                assert res2["excluded_non_server"] == 2

                exp_cert_ref = (
                    f"cbom:{redactor.token('imp-lab-mtls')}"
                    f":{redactor.token('cert-mtls-client-auth')}"
                )
                exp_key_ref = (
                    f"cbom:{redactor.token('imp-lab-mtls')}"
                    f":{redactor.token('key-mtls-client-pub')}"
                )
                corr_rows = con2.execute(
                    "SELECT cbom_bom_ref, status, match_reason FROM correlations "
                    "WHERE scan_id = 'lab-mtls-roundtrip-2' AND cbom_bom_ref IS NOT NULL"
                ).fetchall()
                corr_map = {ref: (status, reason) for ref, status, reason in corr_rows}
                assert corr_map[exp_cert_ref] == (
                    "excluded_non_server",
                    "excluded_non_server_eku",
                )
                assert corr_map[exp_key_ref] == (
                    "excluded_non_server",
                    "excluded_non_server_eku",
                )
            finally:
                con2.close()
        finally:
            con1.close()


def _run_bash_fn(fn_def: str, fn_name: str, arg: str) -> _ProcResult:
    return _run([BASH_BIN, "-c", f'{fn_def}\n{fn_name} "$1"', "--", arg])


class TestPhase2Round2LensCRemediation:
    """Adversarial gate tests for Phase 2 Round 2 Lens-C remediation (LENS-C-R2-01..06)."""

    def test_lens_c_r2_01_demo_env_pwd_control_chars_and_relative_dir_canonicalization(
        self, tmp_path: Path
    ) -> None:
        """LENS-C-R2-01: reject CR/LF in $PWD and canonicalize relative DEMO_DIR before cd."""
        fake_home = tmp_path / "fake_home"
        fake_home.mkdir()

        for label, bad_name in (("newline", "bad\npwd"), ("cr", "bad\rpwd")):
            bad_cwd = tmp_path / bad_name
            bad_cwd.mkdir()
            target = tmp_path / f"target_{label}"
            env = {**os.environ, "HOME": str(fake_home)}
            res = _run([BASH_BIN, str(DEMO_ENV_SH), str(target), "start"], cwd=bad_cwd, env=env)
            assert res.returncode != 0, f"expected rejection for {label} in $PWD"
            assert not target.exists()

        # Relative DEMO_DIR must canonicalize against caller $PWD before cd "$REPO_ROOT".
        work_cwd = tmp_path / "caller_cwd"
        work_cwd.mkdir()
        build_log = work_cwd / "go_build.log"
        go_stub = work_cwd / "go_stub.sh"
        go_stub.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = "version" ]; then\n'
            '  echo "go version go1.27.0 linux/amd64"\n'
            "  exit 0\n"
            "fi\n"
            'if [ "$1" = "build" ]; then\n'
            f'  printf "%s|%s\\n" "$(pwd)" "$*" >> "{build_log}"\n'
            "  exit 1\n"
            "fi\n"
            "exit 1\n",
            encoding="utf-8",
        )
        go_stub.chmod(0o755)

        rel_name = "rel_demo_r2_01"
        env_rel = {**os.environ, "GO_BIN": str(go_stub), "HOME": str(fake_home)}
        res_rel = _run(
            [BASH_BIN, str(DEMO_ENV_SH), f"{rel_name}/", "start"],
            cwd=work_cwd,
            env=env_rel,
        )
        assert res_rel.returncode != 0
        assert not (REPO_ROOT / rel_name).exists()
        assert not (work_cwd / rel_name).exists()
        log_lines = build_log.read_text(encoding="utf-8").splitlines()
        assert len(log_lines) == 1
        logged_cwd, logged_args = log_lines[0].split("|", 1)
        assert Path(logged_cwd).resolve() == REPO_ROOT.resolve()
        expected_out = str(work_cwd / rel_name / "bin" / "pqcmap")
        assert f"-o {expected_out} " in logged_args
        assert str(REPO_ROOT / rel_name) not in logged_args

    def test_lens_c_r2_02_run_lab_tmpdir_validation_and_cleanup_ancestor_verification(
        self, tmp_path: Path
    ) -> None:
        """LENS-C-R2-02: validate TMPDIR before mktemp and re-verify WORK_DIR ancestors."""
        real_base = tmp_path / "real_base"
        real_sub = real_base / "sub"
        real_sub.mkdir(parents=True)
        sym_parent = tmp_path / "sym_parent"
        sym_parent.symlink_to(real_base)
        sym_leaf = tmp_path / "sym_leaf"
        sym_leaf.symlink_to(real_base)

        bad_tmpdirs = [
            "reltmp",
            "/",
            f"{tmp_path}//sub",
            f"{tmp_path}/./sub",
            f"{tmp_path}/../x",
            f"{tmp_path}/a\nb",
            f"{tmp_path}/a\rb",
            str(sym_leaf),
            str(sym_parent / "sub"),
        ]
        for bad_tmp in bad_tmpdirs:
            res = _run(
                [BASH_BIN, str(RUN_LAB_SH), "telemetry", "--local"],
                env={**os.environ, "TMPDIR": bad_tmp},
            )
            assert res.returncode != 0, f"expected TMPDIR rejection for {bad_tmp!r}"
        assert list(real_sub.iterdir()) == []
        assert [p.name for p in real_base.iterdir()] == ["sub"]

        safe_fn = _extract_bash_function(RUN_LAB_SH, "safe_to_remove_local_work")
        real_dir = tmp_path / "real_work"
        real_dir.mkdir()
        assert _run_bash_fn(safe_fn, "safe_to_remove_local_work", str(real_dir)).returncode == 0
        for bad_work in (
            str(sym_leaf),
            str(sym_parent / "sub"),
            f"{real_dir}/",
            f"{tmp_path}//real_work",
            f"{tmp_path}/./real_work",
            f"{tmp_path}/../real_work",
            f"{real_dir}\n/other",
            f"{real_dir}\r",
            "/",
        ):
            r = _run_bash_fn(safe_fn, "safe_to_remove_local_work", bad_work)
            assert r.returncode != 0, f"expected safe_to_remove_local_work failure for {bad_work!r}"

        # Verify cleanup() refuses to rm -rf when WORK_DIR has a symlinked ancestor.
        run_content = RUN_LAB_SH.read_text(encoding="utf-8")
        cleanup_match = re.search(
            r"^cleanup\(\)\s*\{.*?\n\}\ntrap cleanup EXIT",
            run_content,
            re.MULTILINE | re.DOTALL,
        )
        assert cleanup_match is not None
        cleanup_fn = cleanup_match.group(0).removesuffix("\ntrap cleanup EXIT")
        assert 'safe_to_remove_local_work "$WORK_DIR"' in cleanup_fn
        victim_leaf = real_sub / "pqcmap-lab.ABCDEF"
        victim_leaf.mkdir()
        sentinel = victim_leaf / "keep.txt"
        sentinel.write_text("do-not-delete", encoding="utf-8")
        bin_dir, _docker_log, _ssh_log = _make_logging_stubs(tmp_path)
        cleanup_script = (
            "set -euo pipefail\n"
            f"{safe_fn}\n"
            f"{cleanup_fn}\n"
            'CLEANED=0; CORR_TMP=""; REMOTE_MODE=0; PROJECT_NAME="proj-test"\n'
            'WORK_DIR="$1"\n'
            "cleanup\n"
        )
        _run(
            [BASH_BIN, "-c", cleanup_script, "--", str(sym_parent / "sub" / "pqcmap-lab.ABCDEF")],
            env={**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"},
        )
        assert sentinel.read_text(encoding="utf-8") == "do-not-delete"

    def test_lens_c_r2_03_ipv6_sanitizer_invalid_ports_labels_bracket_zones_and_next_hex(
        self,
    ) -> None:
        """LENS-C-R2-03: fix all 4 IPv6 sanitizer bypasses while preserving fingerprints/docs."""
        sanitizer = _load_bridge_ip_sanitizer()
        sanitize_bridge_ips = sanitizer["sanitize_bridge_ips"]

        fp_hex = "fd00:1122:3344:5566:7788:99aa:bbcc:ddee:ff00"
        fp_lead4 = "fd00:1122:3344:5566:7788:99aa:bbcc:ddee:0044"
        doc_v6 = "2001:db8:fd00::1"
        doc_prev_dc = "2001:db8::fd00::1"
        bad_next_hex = "fd00::1::2"

        rec: dict[str, Any] = {
            "p_lead": "fd00::1:00443",
            "p_hi1": "fd00::1:65536",
            "p_hi2": "fd00::1:99999",
            "z_zero": "fe80::1%eth0:0",
            "z_lead": "fe80::1%eth0:00443",
            "z_hi": "fe80::1%eth0:65536",
            "m_zero": "::ffff:10.0.0.1:0",
            "m_hi": "::ffff:10.0.0.1:65536",
            "full_zero": "fd00:1122:3344:5566:7788:99aa:bbcc:ddee:0",
            "full_lead": "fd00:1122:3344:5566:7788:99aa:bbcc:ddee:00443",
            "full_hi": "fd00:1122:3344:5566:7788:99aa:bbcc:ddee:65536",
            "fp_hex": fp_hex,
            "fp_lead4": fp_lead4,
            "lbl_peer": "peer:fd00::1",
            "lbl_host": "host:fe80::1%eth0",
            "lbl_err": "error:fd00::1:8443: timeout",
            "lbl_iface": "interface:fd00::1",
            "doc_v6": doc_v6,
            "doc_prev_dc": doc_prev_dc,
            "b_zone_colon": "[fe80::1%eth0:0]:8443",
            "b_zone_at": "[fe80::1%veth0@if4]:8443",
            "next_ok": "fd00::1::ok",
            "next_hex": bad_next_hex,
        }
        sanitized, mapping = sanitize_bridge_ips({"lab_baseline.jsonl": json.dumps(rec) + "\n"})
        out = json.loads(sanitized["lab_baseline.jsonl"])

        expected_keys = {
            "fd00::1",
            "fe80::1",
            "10.0.0.1",
            "fd00:1122:3344:5566:7788:99aa:bbcc:ddee",
        }
        assert set(mapping.keys()) == expected_keys
        m_ula = mapping["fd00::1"]
        m_ll = mapping["fe80::1"]
        m_v4 = mapping["10.0.0.1"]
        m_full = mapping["fd00:1122:3344:5566:7788:99aa:bbcc:ddee"]

        # (1) Invalid port numbers still sanitize private IPv6 while preserving 9-group hex.
        assert out["p_lead"] == f"{m_ula}:00443"
        assert out["p_hi1"] == f"{m_ula}:65536"
        assert out["p_hi2"] == f"{m_ula}:99999"
        assert out["z_zero"] == f"{m_ll}:0"
        assert out["z_lead"] == f"{m_ll}:00443"
        assert out["z_hi"] == f"{m_ll}:65536"
        assert out["m_zero"] == f"{m_v4}:0"
        assert out["m_hi"] == f"{m_v4}:65536"
        assert out["full_zero"] == f"{m_full}:0"
        assert out["full_lead"] == f"{m_full}:00443"
        assert out["full_hi"] == f"{m_full}:65536"
        assert out["fp_hex"] == fp_hex
        assert out["fp_lead4"] == fp_lead4

        # (2) Non-hex colon-prefixed labels sanitized; hex/double-colon prefixed untouched.
        assert out["lbl_peer"] == f"peer:{m_ula}"
        assert out["lbl_host"] == f"host:{m_ll}"
        assert out["lbl_err"] == f"error:{m_ula}:8443: timeout"
        assert out["lbl_iface"] == f"interface:{m_ula}"
        assert out["doc_v6"] == doc_v6
        assert out["doc_prev_dc"] == doc_prev_dc

        # (3) Bracketed zones with ':' or '@' strip full zone cleanly.
        assert out["b_zone_colon"] == f"{m_ll}:8443"
        assert out["b_zone_at"] == f"{m_ll}:8443"
        assert "%eth0:0" not in sanitized["lab_baseline.jsonl"]
        assert "%veth0@if4" not in sanitized["lab_baseline.jsonl"]

        # (4) Non-hex ::ok suffix sanitized; malformed ::2 hex untouched.
        assert out["next_ok"] == f"{m_ula}::ok"
        assert out["next_hex"] == bad_next_hex

    def test_lens_c_r2_04_remote_work_newline_symlink_home_missing_and_local_validation(
        self, tmp_path: Path
    ) -> None:
        """LENS-C-R2-04: CR/LF + leaf-symlink checks, missing/symlink HOME, local REMOTE_WORK."""
        good_dir = tmp_path / "good_dir"
        good_dir.mkdir()
        victim_dir = tmp_path / "victim_dir"
        victim_dir.mkdir()
        sentinel = victim_dir / "sentinel.txt"
        sentinel.write_text("keep", encoding="utf-8")
        sym_leaf = tmp_path / "sym_leaf_victim"
        sym_leaf.symlink_to(victim_dir)

        # (a) Shared SAFE_REMOTE_WORK_SH is emitted for both CLEAN_SH and REMOTE_HDR
        #     and rejects CR/LF, trailing slash, and leaf symlinks.
        run_content = RUN_LAB_SH.read_text(encoding="utf-8")
        assert (
            len(re.findall(r"^safe_to_remove_remote_work\(\)\s*\{", run_content, re.MULTILINE))
            == 1
        )
        assert "emit_safe_to_remove_remote_work\n      cat <<'CLEAN_SH'" in run_content
        assert "emit_safe_to_remove_remote_work\n    cat <<'REMOTE_HDR'" in run_content
        safe_remote_sh = _extract_heredoc(RUN_LAB_SH, "SAFE_REMOTE_WORK_SH")
        fn_match = re.search(
            r"^safe_to_remove_remote_work\(\)\s*\{.*?^\}",
            safe_remote_sh,
            re.MULTILINE | re.DOTALL,
        )
        assert fn_match is not None, "safe_to_remove_remote_work missing in SAFE_REMOTE_WORK_SH"
        fn_def = fn_match.group(0)
        assert _run_bash_fn(fn_def, "safe_to_remove_remote_work", str(good_dir)).returncode == 0
        for bad_target in (
            f"{good_dir}\n{victim_dir}",
            f"{good_dir}\r",
            f"{good_dir}/",
            str(sym_leaf),
        ):
            r = _run_bash_fn(fn_def, "safe_to_remove_remote_work", bad_target)
            assert r.returncode != 0, f"safe_to_remove_remote_work accepted {bad_target!r}"
        assert sentinel.read_text(encoding="utf-8") == "keep"

        # (b) MKDIR_SH: missing $HOME, symlinked $HOME ancestor, CR/LF in $HOME and $work_root.
        mkdir_sh = _extract_heredoc(RUN_LAB_SH, "MKDIR_SH")

        missing_root = tmp_path / "missing_home_root"
        missing_home = missing_root / "user"
        res_missing = _run(
            [BASH_BIN, "-c", mkdir_sh, "--", ""],
            env={**os.environ, "HOME": str(missing_home)},
        )
        assert res_missing.returncode != 0
        assert not missing_root.exists()

        real_parent = tmp_path / "real_home_parent"
        real_home = real_parent / "real_home"
        real_home.mkdir(parents=True)
        sym_parent = tmp_path / "sym_home_parent"
        sym_parent.symlink_to(real_parent)
        res_sym_anc = _run(
            [BASH_BIN, "-c", mkdir_sh, "--", ""],
            env={**os.environ, "HOME": str(sym_parent / "real_home")},
        )
        assert res_sym_anc.returncode != 0
        assert not (real_home / ".cache").exists()

        for bad_home in (f"{good_dir}\n/x", f"{good_dir}\r/x"):
            r_h = _run([BASH_BIN, "-c", mkdir_sh, "--", ""], env={**os.environ, "HOME": bad_home})
            assert r_h.returncode != 0

        for bad_root in (f"{good_dir}\n/x", f"{good_dir}\r/x", str(sym_leaf)):
            r_w = _run([BASH_BIN, "-c", mkdir_sh, "--", bad_root], env=os.environ.copy())
            assert r_w.returncode != 0
        assert sentinel.read_text(encoding="utf-8") == "keep"

        # (c) Local validate_remote_work_path rejects //, /./, /., CR, LF, .. and accepts clean.
        val_fn = _extract_bash_function(RUN_LAB_SH, "validate_remote_work_path")
        valid_remote = "/home/lab/.cache/pqcmap-lab/pqcmap-lab.Ab12Cd"
        assert _run_bash_fn(val_fn, "validate_remote_work_path", valid_remote).returncode == 0
        for bad_remote in (
            "/home//lab/pqcmap-lab.Ab12Cd",
            "/home/./lab/pqcmap-lab.Ab12Cd",
            "/home/lab/.",
            f"{valid_remote}\n/other",
            f"{valid_remote}\r",
            "/home/../lab/pqcmap-lab.Ab12Cd",
        ):
            r_v = _run_bash_fn(val_fn, "validate_remote_work_path", bad_remote)
            assert r_v.returncode != 0, f"expected remote work path rejection for {bad_remote!r}"

    def test_lens_c_r2_05_remote_telemetry_5file_verification_and_inbound_rsync_allowlist(
        self, tmp_path: Path
    ) -> None:
        """LENS-C-R2-05: remote 5-regular-file gate and non-recursive inbound rsync allowlist."""
        expected_files = [
            "lab_baseline.jsonl",
            "lab_migrated.jsonl",
            "lab_sweep_20x.jsonl",
            "theia_lab.cbom.json",
            "lab_mtls.cdx.json",
        ]

        # (a) verify_telemetry_dir enforces exact 5 regular non-symlink files.
        verify_fn = _extract_bash_function(RUN_LAB_SH, "verify_telemetry_dir")
        tel_dir = tmp_path / "tel_dir"
        tel_dir.mkdir()
        for name in expected_files:
            (tel_dir / name).write_text("{}\n", encoding="utf-8")
        assert _run_bash_fn(verify_fn, "verify_telemetry_dir", str(tel_dir)).returncode == 0

        (tel_dir / "extra.txt").write_text("bad\n", encoding="utf-8")
        assert _run_bash_fn(verify_fn, "verify_telemetry_dir", str(tel_dir)).returncode != 0
        (tel_dir / "extra.txt").unlink()

        (tel_dir / ".hidden").write_text("bad\n", encoding="utf-8")
        assert _run_bash_fn(verify_fn, "verify_telemetry_dir", str(tel_dir)).returncode != 0
        (tel_dir / ".hidden").unlink()

        (tel_dir / "subdir").mkdir()
        assert _run_bash_fn(verify_fn, "verify_telemetry_dir", str(tel_dir)).returncode != 0
        (tel_dir / "subdir").rmdir()

        sym_target = tel_dir / "lab_baseline.jsonl"
        sym_target.unlink()
        sym_target.symlink_to(tel_dir / "lab_migrated.jsonl")
        assert _run_bash_fn(verify_fn, "verify_telemetry_dir", str(tel_dir)).returncode != 0
        sym_target.unlink()
        assert _run_bash_fn(verify_fn, "verify_telemetry_dir", str(tel_dir)).returncode != 0

        # (b) Verify RUN_LAB_SH inbound rsync uses non-recursive -dtz + closed 5-file allowlist.
        run_content = RUN_LAB_SH.read_text(encoding="utf-8")
        inbound_idx = run_content.index(
            '"$REMOTE_HOST:$REMOTE_WORK/lab/telemetry/" "$RUN_TEL_DIR/"'
        )
        inbound_block = run_content[max(0, inbound_idx - 420) : inbound_idx + 80]
        assert "rsync -dtz" in inbound_block
        assert "-rtz" not in inbound_block
        assert "--exclude='*/'" in inbound_block
        for name in expected_files:
            assert f"--include='/{name}'" in inbound_block
        assert "--exclude='*'" in inbound_block
        assert "--max-size=64m" in inbound_block

        # (c) Live rsync verification with the exact inbound allowlist flags.
        rsync_bin = shutil.which("rsync")
        if rsync_bin is not None:
            src_dir = tmp_path / "rsync_src"
            dst_dir = tmp_path / "rsync_dst"
            src_dir.mkdir()
            dst_dir.mkdir()
            for name in expected_files:
                (src_dir / name).write_text("ok\n", encoding="utf-8")
            (src_dir / "extra.txt").write_text("nope\n", encoding="utf-8")
            (src_dir / ".hidden").write_text("nope\n", encoding="utf-8")
            (src_dir / "evil_link.jsonl").symlink_to(src_dir / "lab_baseline.jsonl")
            sub = src_dir / "subdir"
            sub.mkdir()
            (sub / "lab_baseline.jsonl").write_text("nested\n", encoding="utf-8")

            res = _run(
                [
                    rsync_bin,
                    "-dtz",
                    "--exclude=*/",
                    *[f"--include=/{name}" for name in expected_files],
                    "--exclude=*",
                    "--max-size=64m",
                    "--no-links",
                    "--no-devices",
                    "--no-specials",
                    "--no-owner",
                    "--no-group",
                    "--",
                    f"{src_dir}/",
                    f"{dst_dir}/",
                ]
            )
            assert res.returncode == 0, res.stderr
            transferred = sorted(p.relative_to(dst_dir).as_posix() for p in dst_dir.rglob("*"))
            assert transferred == sorted(expected_files)

    def test_lens_c_r2_06_demo_env_home_parent_rejection_and_signal_rollback_exit_codes(
        self, tmp_path: Path
    ) -> None:
        """LENS-C-R2-06: refuse $HOME ancestor dirs and preserve 129/130/143 signal rollback."""
        # (a) $HOME parent/ancestor directory must be rejected for both start and stop.
        parent_dir = tmp_path / "home_parent"
        fake_home = parent_dir / "fake_home"
        fake_home.mkdir(parents=True)
        sentinel = parent_dir / "keep.txt"
        sentinel.write_text("safe", encoding="utf-8")
        other_cwd = tmp_path / "other_cwd"
        other_cwd.mkdir()

        env_home = {**os.environ, "HOME": str(fake_home)}
        for action in ("start", "stop"):
            res = _run(
                [BASH_BIN, str(DEMO_ENV_SH), str(parent_dir), action],
                cwd=other_cwd,
                env=env_home,
            )
            assert res.returncode != 0, f"expected HOME parent rejection for {action}"
        assert sentinel.read_text(encoding="utf-8") == "safe"

        # (b) Static trap contract + live HUP(129)/INT(130)/TERM(143) rollback & cleanup.
        demo_content = DEMO_ENV_SH.read_text(encoding="utf-8")
        assert "trap 'stop_demo \"$?\"' EXIT" in demo_content
        assert "trap 'exit 129' HUP" in demo_content
        assert "trap 'exit 130' INT" in demo_content
        assert "trap 'exit 143' TERM" in demo_content
        stop_fn = _extract_bash_function(DEMO_ENV_SH, "stop_demo")
        assert "trap '' HUP INT TERM" in stop_fn
        assert "trap - EXIT" in stop_fn

        async def _verify_signal(sig: signal.Signals, expected_rc: int) -> None:
            sig_name = sig.name.lower()
            marker = tmp_path / f"marker_{sig_name}"
            release = tmp_path / f"release_{sig_name}"
            go_stub = tmp_path / f"go_stub_{sig_name}.sh"
            go_stub.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "version" ]; then\n'
                '  echo "go version go1.27.0 linux/amd64"\n'
                "  exit 0\n"
                "fi\n"
                'if [ "$1" = "build" ]; then\n'
                f'  : > "{marker}"\n'
                f'  i=0; while [ ! -f "{release}" ] && [ "$i" -lt 100 ]; do\n'
                "    i=$((i + 1)); sleep 0.05\n"
                "  done\n"
                "  exit 0\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            go_stub.chmod(0o755)
            demo_dir = tmp_path / f"sig_demo_{sig_name}"
            sig_env = {**os.environ, "GO_BIN": str(go_stub), "HOME": str(fake_home)}
            # Reset SIGHUP/SIGINT/SIGTERM to SIG_DFL before execv so non-interactive
            # bash can trap SIGHUP even when the test runner inherited SIG_IGN.
            exec_code = (
                "import os, signal, sys\n"
                "for s in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):\n"
                "    signal.signal(s, signal.SIG_DFL)\n"
                "os.execv(sys.argv[1], sys.argv[1:])\n"
            )
            proc = await asyncio.create_subprocess_exec(
                sys.executable,
                "-c",
                exec_code,
                BASH_BIN,
                str(DEMO_ENV_SH),
                str(demo_dir),
                "start",
                cwd=str(other_cwd),
                env=sig_env,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                for _ in range(100):
                    if marker.exists():
                        break
                    await asyncio.sleep(0.05)
                assert marker.exists(), f"go build stub did not start for {sig_name}"
                assert demo_dir.is_dir()
                proc.send_signal(sig)
                release.write_text("go\n", encoding="utf-8")
                await asyncio.wait_for(proc.wait(), timeout=10.0)
            finally:
                if proc.returncode is None:
                    proc.kill()
                    await proc.wait()
            assert proc.returncode == expected_rc
            assert not demo_dir.exists()

        async def _run_all_signals() -> None:
            await _verify_signal(signal.SIGTERM, 143)
            await _verify_signal(signal.SIGINT, 130)
            await _verify_signal(signal.SIGHUP, 129)

        asyncio.run(_run_all_signals())


class TestPhase2Round3LensCRemediation:
    """LENS-C-R3-01/02/03 adversarial gate tests."""

    def test_lens_c_r3_01_rfc4291_coupled_ipv6_alternatives_and_ports(self) -> None:
        """LENS-C-R3-01: RFC 4291 coupled L+R<=7 IPv6 alternatives and port preservation."""
        sanitizer = _load_bridge_ip_sanitizer()
        sanitize_bridge_ips = sanitizer["sanitize_bridge_ips"]

        neg_l7_1 = "fd00:1:2:3:4:5:6::1"
        neg_l7_1_port = "fd00:1:2:3:4:5:6::1:8443"
        neg_9hex = "fd00:1122:3344:5566:7788:99aa:bbcc:ddee:ff00"
        neg_9lead = "fd00:1122:3344:5566:7788:99aa:bbcc:ddee:0044"
        neg_l5_ff = "fd00:1:2:3:4::5:6:ff00"

        rec: dict[str, str] = {
            "l6_port": "connect fd00:1:2:3:4:5::6:8443 failed",
            "fe80_l6_port": "connect fe80:0:0:0:1234:5678::1:443 failed",
            "l6_zero": "dial tcp fd00:1:2:3:4:5::6:0: i/o timeout",
            "l6_lead0": "dial tcp fd00:1:2:3:4:5::6:0443: timeout",
            "l5_hi": "fd00:1:2:3:4::5:6:65536",
            "l7_plain": "peer fd00:1:2:3:4:5:6:: ok",
            "l5_v4": "peer fd00:1:2:3:4::10.0.0.1:8443 ok",
            "neg_l7_1": neg_l7_1,
            "neg_l7_1_port": neg_l7_1_port,
            "neg_9hex": neg_9hex,
            "neg_9lead": neg_9lead,
            "neg_l5_ff": neg_l5_ff,
        }
        sanitized, mapping = sanitize_bridge_ips({"lab_baseline.jsonl": json.dumps(rec) + "\n"})
        out = json.loads(sanitized["lab_baseline.jsonl"])

        expected_keys = {
            "fd00:1:2:3:4:5:0:6",
            "fe80::1234:5678:0:1",
            "fd00:1:2:3:4:0:5:6",
            "fd00:1:2:3:4:5:6:0",
            "fd00:1:2:3:4:0:a00:1",
        }
        assert set(mapping.keys()) == expected_keys

        m_l6 = mapping["fd00:1:2:3:4:5:0:6"]
        m_ll = mapping["fe80::1234:5678:0:1"]
        m_l5 = mapping["fd00:1:2:3:4:0:5:6"]
        m_l7 = mapping["fd00:1:2:3:4:5:6:0"]
        m_v4 = mapping["fd00:1:2:3:4:0:a00:1"]

        assert out["l6_port"] == f"connect {m_l6}:8443 failed"
        assert out["fe80_l6_port"] == f"connect {m_ll}:443 failed"
        assert out["l6_zero"] == f"dial tcp {m_l6}:0: i/o timeout"
        assert out["l6_lead0"] == f"dial tcp {m_l6}:0443: timeout"
        assert out["l5_hi"] == f"{m_l5}:65536"
        assert out["l7_plain"] == f"peer {m_l7} ok"
        assert out["l5_v4"] == f"peer {m_v4}:8443 ok"

        assert out["neg_l7_1"] == neg_l7_1
        assert out["neg_l7_1_port"] == neg_l7_1_port
        assert out["neg_9hex"] == neg_9hex
        assert out["neg_9lead"] == neg_9lead
        assert out["neg_l5_ff"] == neg_l5_ff

    def test_lens_c_r3_02_ipv6_mid_label_boundary_cursor_and_double_colon_words(self) -> None:
        """LENS-C-R3-02: mid-label boundary cursor and word::<private-v6> handling."""
        sanitizer = _load_bridge_ip_sanitizer()
        sanitize_bridge_ips = sanitizer["sanitize_bridge_ips"]

        neg_doc1 = "2001:db8:fd00::1"
        neg_doc2 = "2001:db8::fd00::1"
        neg_range = "2001:db8::1-2001:fd00::1"
        neg_cafe = "cafe:fd00::1"

        rec: dict[str, str] = {
            "dash": "pqcmap-lab-proxy-1:fd00::1:8443: connection refused",
            "under": "pqcmap_proxy_1:fe80::1%eth0",
            "rsa": "rsa-2048:fd00::1",
            "dot": "tls1.3:fd00::1",
            "err_dc": "err::fd00::1",
            "tls_dc": "tls::fe80::1%eth0",
            "err_rsa": "error:rsa-2048:fd00::1",
            "dash_dc": "proxy-1::fd00::1",
            "range_priv": "2001:db8::1-fd00::1",
            "zoned_range": "[fe80::1%eth0]-2001:fd00::1",
            "neg_doc1": neg_doc1,
            "neg_doc2": neg_doc2,
            "neg_range": neg_range,
            "neg_cafe": neg_cafe,
        }
        sanitized, mapping = sanitize_bridge_ips({"lab_baseline.jsonl": json.dumps(rec) + "\n"})
        out = json.loads(sanitized["lab_baseline.jsonl"])

        assert set(mapping.keys()) == {"fd00::1", "fe80::1"}
        m_ula = mapping["fd00::1"]
        m_ll = mapping["fe80::1"]

        assert out["dash"] == f"pqcmap-lab-proxy-1:{m_ula}:8443: connection refused"
        assert out["under"] == f"pqcmap_proxy_1:{m_ll}"
        assert out["rsa"] == f"rsa-2048:{m_ula}"
        assert out["dot"] == f"tls1.3:{m_ula}"
        assert out["err_dc"] == f"err::{m_ula}"
        assert out["tls_dc"] == f"tls::{m_ll}"
        assert out["err_rsa"] == f"error:rsa-2048:{m_ula}"
        assert out["dash_dc"] == f"proxy-1::{m_ula}"
        assert out["range_priv"] == f"2001:db8::1-{m_ula}"
        assert out["zoned_range"] == f"{m_ll}-2001:fd00::1"

        assert out["neg_doc1"] == neg_doc1
        assert out["neg_doc2"] == neg_doc2
        assert out["neg_range"] == neg_range
        assert out["neg_cafe"] == neg_cafe

    def test_lens_c_r3_03_demo_env_protects_xdg_runtime_dir_and_ancestors(
        self, tmp_path: Path
    ) -> None:
        """LENS-C-R3-03: demo-env refuses XDG_RUNTIME_DIR and its ancestors."""
        rt_parent = tmp_path / "rt_parent"
        rt_user = rt_parent / "rt_user"
        rt_user.mkdir(parents=True)
        (rt_parent / "keep_parent.txt").write_text("safe_parent", encoding="utf-8")
        (rt_user / "keep_user.txt").write_text("safe_user", encoding="utf-8")

        other_cwd = tmp_path / "other_cwd"
        other_cwd.mkdir()
        fake_home = tmp_path / "fake_home"
        fake_home.mkdir()

        base_env = {**os.environ, "HOME": str(fake_home)}

        for target in (str(rt_user), str(rt_parent)):
            for action in ("start", "stop"):
                env = {**base_env, "XDG_RUNTIME_DIR": str(rt_user)}
                res = _run(
                    [BASH_BIN, str(DEMO_ENV_SH), target, action],
                    cwd=other_cwd,
                    env=env,
                )
                assert res.returncode != 0, (
                    f"expected non-zero for target={target} action={action} "
                    f"XDG_RUNTIME_DIR={rt_user}"
                )

        assert (rt_parent / "keep_parent.txt").read_text(encoding="utf-8") == "safe_parent"
        assert (rt_user / "keep_user.txt").read_text(encoding="utf-8") == "safe_user"

        # Symlinked XDG_RUNTIME_DIR pointing to rt_user.
        sym_xdg = tmp_path / "sym_xdg"
        sym_xdg.symlink_to(rt_user)
        for target in (str(rt_parent), str(rt_user)):
            for action in ("start", "stop"):
                env = {**base_env, "XDG_RUNTIME_DIR": str(sym_xdg)}
                res = _run(
                    [BASH_BIN, str(DEMO_ENV_SH), target, action],
                    cwd=other_cwd,
                    env=env,
                )
                assert res.returncode != 0, (
                    f"expected non-zero for symlinked XDG target={target} action={action}"
                )

        assert (rt_parent / "keep_parent.txt").read_text(encoding="utf-8") == "safe_parent"
        assert (rt_user / "keep_user.txt").read_text(encoding="utf-8") == "safe_user"


class TestPhase2Round4LensCConsolidation:
    """LENS-C-R4: Consolidation into redact.py, zone continuations, and endpoint port tuples."""

    def test_lens_c_r4_01_ipv6_zone_continuations_numeric_zones_and_endpoint_port_tuples(
        self,
    ) -> None:
        """LENS-C-R4-01: assert zero inline clone and verify all zone/endpoint/port vectors."""
        from pqcmap_cbom.redact import sanitize_bridge_ips as canonical_sanitize_bridge_ips

        # 1. Assert zero inline IPv6 clone in RUN_LAB_SH.
        run_content = RUN_LAB_SH.read_text(encoding="utf-8")
        assert "from pqcmap_cbom.redact import sanitize_bridge_ips" in run_content
        assert "_V6_CORE_NO_ZONE" not in run_content
        assert "_iter_private_v6_spans" not in run_content

        sanitizer = _load_bridge_ip_sanitizer()
        sanitize_fn = sanitizer["sanitize_bridge_ips"]
        assert sanitize_fn is canonical_sanitize_bridge_ips

        # 2. Test every LENS-C-R4-01 repro string + controls.
        rec: dict[str, str] = {
            "z1": "2001:db8::1%eth0-fd00::1",
            "z2": "2001:db8::1%eth0-fd00:1122:3344:5566::1",
            "z3": "fe80::1%eth0-fd00:abcd::42",
            "z4": "fe80::1%eth0-fd00:1234::1",
            "z5": "fe80::1%eth0-10.0.0.1",
            "z6": "fe80::1%eth0-2001:fd00::1",
            "z7": "a=[2001:db8::1%eth0;b=[fd00::1]",
            "z8": "addrs=[2001:db8::1%eth0,fd00::2]",
            "z9": "[2001:db8::1%eth0-fd00::1]",
            "z10": "2001:db8::1%2:fd00::1",
            "z11": "fe80::1%2:fd00::1",
            "z12": "fe80::1%ae0:fd00::1",
            "z13": "fe80::1%eth0:8443:fd00::1",
            "z14": "[fe80::1]:8443:fd00::1",
            "z15": "[2001:db8::1]:8443:fd00::1",
            "z16": "10.0.0.1:8443:fd00::1:443",
            "ctrl1": "[fe80::1%eth0:0]:8443",
            "ctrl2": "[fe80::1%veth0@if4]:8443",
            "ctrl3": "2001:db8:fd00::1",
            "ctrl4": "fd00:1122:3344:5566:7788:99aa:bbcc:ddee:ff00",
        }
        expected_keys = {
            "fd00::1",
            "fd00::2",
            "fd00:1122:3344:5566::1",
            "fd00:abcd::42",
            "fd00:1234::1",
            "fe80::1",
            "10.0.0.1",
        }

        sanitized, mapping = sanitize_fn({"lab_baseline.jsonl": json.dumps(rec) + "\n"})
        out = json.loads(sanitized["lab_baseline.jsonl"])
        assert set(mapping.keys()) == expected_keys

        m_fd1 = mapping["fd00::1"]
        m_fd2 = mapping["fd00::2"]
        m_fd_long = mapping["fd00:1122:3344:5566::1"]
        m_fd_abcd = mapping["fd00:abcd::42"]
        m_fd_1234 = mapping["fd00:1234::1"]
        m_ll = mapping["fe80::1"]
        m_v4 = mapping["10.0.0.1"]

        assert out["z1"] == f"2001:db8::1%eth0-{m_fd1}"
        assert out["z2"] == f"2001:db8::1%eth0-{m_fd_long}"
        assert out["z3"] == f"{m_ll}-{m_fd_abcd}"
        assert out["z4"] == f"{m_ll}-{m_fd_1234}"
        assert out["z5"] == f"{m_ll}-{m_v4}"
        assert out["z6"] == f"{m_ll}-2001:fd00::1"
        assert out["z7"] == f"a=[2001:db8::1%eth0;b={m_fd1}"
        assert out["z8"] == f"addrs=[2001:db8::1%eth0,{m_fd2}]"
        assert out["z9"] == f"[2001:db8::1%eth0-{m_fd1}]"
        assert out["z10"] == f"2001:db8::1%2:{m_fd1}"
        assert out["z11"] == f"{m_ll}:{m_fd1}"
        assert out["z12"] == f"{m_ll}:{m_fd1}"
        assert out["z13"] == f"{m_ll}:8443:{m_fd1}"
        assert out["z14"] == f"{m_ll}:8443:{m_fd1}"
        assert out["z15"] == f"[2001:db8::1]:8443:{m_fd1}"
        assert out["z16"] == f"{m_v4}:8443:{m_fd1}:443"

        assert out["ctrl1"] == f"{m_ll}:8443"
        assert out["ctrl2"] == f"{m_ll}:8443"
        assert out["ctrl3"] == "2001:db8:fd00::1"
        assert out["ctrl4"] == "fd00:1122:3344:5566:7788:99aa:bbcc:ddee:ff00"

        # 3. Assert isolated single-string endpoint-port tuple sanitization.
        iso_sanitized, iso_mapping = sanitize_fn(
            {"lab_baseline.jsonl": json.dumps({"isolated": "10.0.0.1:8443:fd00::1:443"}) + "\n"}
        )
        iso_out = json.loads(iso_sanitized["lab_baseline.jsonl"])
        assert iso_out["isolated"] == (
            f"{iso_mapping['10.0.0.1']}:8443:{iso_mapping['fd00::1']}:443"
        )

    def test_lens_c_r5_01_and_02_bracket_zone_uncompressed_and_5digit_ports(self) -> None:
        """LENS-C-R5-01 & R5-02: uncompressed IPv6 in bracketed %zone, %fd00, and 5-digit ports."""
        from pqcmap_cbom.redact import sanitize_bridge_ips

        rec = {
            "b1": "[2001:db8::1%eth0:fd00:1:2:3:4:5:6:7]",
            "b2": "[2001:db8::1%eth0@fd00:1:2:3:4:5:6:7]",
            "b3": "[fe80::1%eth0:fd00:1:2:3:4:5:6:7]",
            "p1": "2001:db8::1%fd00:abcd::42",
            "p2": "fe80::1%fd00:abcd::42",
            "ctrl1": "[fe80::1%eth0:0]:8443",
            "ctrl2": "[fe80::1%veth0@if4]:8443",
            "ctrl3": "fe80::1%ae0:fd00::1",
            "port5": "10.0.0.1:18443:fd00::1:443",
            "port4": "10.0.0.1:8443:fd00::1:443",
            "port5_v6": "[2001:db8::1]:41000:fd00::1:443",
        }
        sanitized, mapping = sanitize_bridge_ips({"lab_baseline.jsonl": json.dumps(rec) + "\n"})
        out = json.loads(sanitized["lab_baseline.jsonl"])
        raw_text = sanitized["lab_baseline.jsonl"].lower()
        for forbidden in ("fd00:", "fe80:", "10.0.0.1"):
            assert forbidden not in raw_text, f"leaked {forbidden!r} in {out!r}"

        assert set(mapping.keys()) == {
            "fd00:1:2:3:4:5:6:7",
            "fe80::1",
            "fd00:abcd::42",
            "fd00::1",
            "10.0.0.1",
        }
        m_full = mapping["fd00:1:2:3:4:5:6:7"]
        m_ll = mapping["fe80::1"]
        m_abcd = mapping["fd00:abcd::42"]
        m_fd1 = mapping["fd00::1"]
        m_v4 = mapping["10.0.0.1"]

        assert out["b1"] == f"[2001:db8::1%eth0:{m_full}]"
        assert out["b2"] == f"[2001:db8::1%eth0@{m_full}]"
        assert out["b3"] == f"[{m_ll}:{m_full}]"
        assert out["p1"] == f"2001:db8::1%{m_abcd}"
        assert out["p2"] == f"{m_ll}%{m_abcd}"
        assert out["ctrl1"] == f"{m_ll}:8443"
        assert out["ctrl2"] == f"{m_ll}:8443"
        assert out["ctrl3"] == f"{m_ll}:{m_fd1}"
        assert out["port5"] == f"{m_v4}:18443:{m_fd1}:443"
        assert out["port4"] == f"{m_v4}:8443:{m_fd1}:443"
        assert out["port5_v6"] == f"[2001:db8::1]:41000:{m_fd1}:443"


class TestPhase4FinalVerifierRemediation:
    """Phase 4 remediation: dict-key sanitization, UID/GID 0 guard, and pinned dir_fd staging."""

    def test_p4_sanitize_bridge_ips_rewrites_json_dict_keys(self) -> None:
        """Verify sanitize_bridge_ips rewrites private IPs in JSON dict keys and values."""
        from pqcmap_cbom.redact import sanitize_bridge_ips

        rec = {
            "172.18.0.5:8443": "v1",
            "[fd00::1]:8443": "v2",
            "nested": {"10.0.0.9": "fe80::1%eth0"},
        }
        sanitized, mapping = sanitize_bridge_ips(
            {"lab_baseline.jsonl": json.dumps(rec) + "\n"}
        )
        assert set(mapping.keys()) == {"172.18.0.5", "fd00::1", "10.0.0.9", "fe80::1"}

        out = json.loads(sanitized["lab_baseline.jsonl"])
        m_v4 = mapping["172.18.0.5"]
        m_fd = mapping["fd00::1"]
        m_inner_v4 = mapping["10.0.0.9"]
        m_ll = mapping["fe80::1"]

        assert out[f"{m_v4}:8443"] == "v1"
        assert out[f"{m_fd}:8443"] == "v2"
        assert out["nested"] == {m_inner_v4: m_ll}

        raw_text = sanitized["lab_baseline.jsonl"]
        for forbidden in ("172.18.0.5", "fd00::1", "10.0.0.9", "fe80::1", "%eth0"):
            assert forbidden not in raw_text, f"leaked {forbidden!r} in sanitized output"

    def test_p4_run_lab_rejects_uid_or_gid_zero(self, tmp_path: Path) -> None:
        """Verify run-pqcmap-lab.sh fails closed when UID or GID is 0."""
        clean_tmp = tmp_path / "clean_tmp"
        clean_tmp.mkdir()

        for uid_val, gid_val in (("0", "1000"), ("1000", "0")):
            bin_dir = tmp_path / f"bin_{uid_val}_{gid_val}"
            bin_dir.mkdir()
            id_stub = bin_dir / "id"
            id_stub.write_text(
                "#!/bin/sh\n"
                f'if [ "$1" = "-u" ]; then echo "{uid_val}"; '
                f'elif [ "$1" = "-g" ]; then echo "{gid_val}"; fi\n',
                encoding="utf-8",
            )
            id_stub.chmod(0o755)

            env = {
                **os.environ,
                "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
                "TMPDIR": str(clean_tmp),
            }
            res = _run([BASH_BIN, str(RUN_LAB_SH), "telemetry", "--local"], env=env)
            assert res.returncode != 0
            assert "UID/GID 0" in str(res.stderr)
            assert list(clean_tmp.iterdir()) == []

        runner_sh = _extract_heredoc(RUN_LAB_SH, "RUNNER_SH")
        assert 'if [ "$LAB_UID" -eq 0 ] || [ "$LAB_GID" -eq 0 ]; then' in runner_sh

        bin_dir_root = tmp_path / "bin_root"
        bin_dir_root.mkdir()
        id_stub_root = bin_dir_root / "id"
        id_stub_root.write_text(
            '#!/bin/sh\nif [ "$1" = "-u" ]; then echo "0"; '
            'elif [ "$1" = "-g" ]; then echo "0"; fi\n',
            encoding="utf-8",
        )
        id_stub_root.chmod(0o755)

        env_root = {
            **os.environ,
            "PATH": f"{bin_dir_root}{os.pathsep}{os.environ.get('PATH', '')}",
        }
        res_root = _run(
            [
                BASH_BIN,
                "-c",
                runner_sh,
                "--",
                "p",
                str(tmp_path),
                "n",
                "a",
                "t",
                str(tmp_path),
                str(tmp_path),
            ],
            env=env_root,
        )
        assert res_root.returncode != 0
        assert "UID/GID 0" in str(res_root.stderr)

    def test_p4_telemetry_stage_dirfd_rejects_symlink_fifo_and_oversized(
        self, tmp_path: Path
    ) -> None:
        """Verify pinned dir_fd=src_dfd telemetry stage rejects symlinks, FIFOs, and >64 MiB."""
        import time

        stage_py = _extract_marked_python(
            RUN_LAB_SH, "# BEGIN_TELEMETRY_STAGE", "# END_TELEMETRY_STAGE"
        )
        assert "dir_fd=src_dfd" in stage_py

        expected_names = sorted(
            [
                "lab_baseline.jsonl",
                "lab_migrated.jsonl",
                "lab_sweep_20x.jsonl",
                "theia_lab.cbom.json",
                "lab_mtls.cdx.json",
            ]
        )

        def _populate_five(d: Path) -> None:
            d.mkdir(exist_ok=True)
            for name in expected_names:
                if name.endswith(".jsonl"):
                    (d / name).write_text(
                        '{"target":{"resolved_ip":"10.1.2.3"}}\n',
                        encoding="utf-8",
                    )
                else:
                    (d / name).write_text("{}\n", encoding="utf-8")

        env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "analyzer" / "src")}

        src_ok = tmp_path / "src_ok"
        dst_ok = tmp_path / "dst_ok"
        dst_ok.mkdir()
        _populate_five(src_ok)
        res_ok = _run([sys.executable, "-c", stage_py, str(src_ok), str(dst_ok)], env=env)
        assert res_ok.returncode == 0, res_ok.stderr
        assert sorted(p.name for p in dst_ok.iterdir()) == expected_names
        baseline_out = (dst_ok / "lab_baseline.jsonl").read_text(encoding="utf-8")
        assert "10.1.2.3" not in baseline_out
        assert "192.0.2." in baseline_out

        src_sym = tmp_path / "src_sym"
        dst_sym = tmp_path / "dst_sym"
        dst_sym.mkdir()
        _populate_five(src_sym)
        (src_sym / "lab_baseline.jsonl").unlink()
        (src_sym / "lab_baseline.jsonl").symlink_to(src_sym / "lab_migrated.jsonl")
        res_sym = _run([sys.executable, "-c", stage_py, str(src_sym), str(dst_sym)], env=env)
        assert res_sym.returncode != 0
        assert list(dst_sym.iterdir()) == []

        src_fifo = tmp_path / "src_fifo"
        dst_fifo = tmp_path / "dst_fifo"
        dst_fifo.mkdir()
        _populate_five(src_fifo)
        (src_fifo / "lab_sweep_20x.jsonl").unlink()
        os.mkfifo(src_fifo / "lab_sweep_20x.jsonl")
        t_start = time.monotonic()
        res_fifo = _run([sys.executable, "-c", stage_py, str(src_fifo), str(dst_fifo)], env=env)
        elapsed = time.monotonic() - t_start
        assert res_fifo.returncode != 0
        assert elapsed < 2.0
        assert list(dst_fifo.iterdir()) == []

        src_big = tmp_path / "src_big"
        dst_big = tmp_path / "dst_big"
        dst_big.mkdir()
        _populate_five(src_big)
        with (src_big / "lab_sweep_20x.jsonl").open("wb") as fh:
            fh.truncate(64 * 1024 * 1024 + 1)
        res_big = _run([sys.executable, "-c", stage_py, str(src_big), str(dst_big)], env=env)
        assert res_big.returncode != 0
        assert "exceeds maximum size" in str(res_big.stderr)
        assert list(dst_big.iterdir()) == []


INIT_MLDSA_CA_SH = LAB_DIR / "configs" / "mldsa-ca" / "init-mldsa-ca.sh"
NAS_REHEARSAL_SH = SCRIPTS_DIR / "nas-pqcmap-rehearsal.sh"
SSV_TMP = UNSAFE_TMP
SSV_VAR = os.sep + "var"
SSV_PRIV = os.sep + "private"
SSV_PRIV_TMP = SSV_PRIV + SSV_TMP
SSV_PRIV_VAR = SSV_PRIV + SSV_VAR


class TestWave1CDarwinSSVAndHeredocShellCheck:
    """CI3-11/12/13: Darwin SSV validation, tamper rejection, and heredoc shellcheck gates."""

    @staticmethod
    def _setup_ssv_simulation(
        base_dir: Path,
        *,
        uname_s: str = "Darwin",
        tmp_target: str = "private/tmp",
        var_target: str = "private/var",
        uid_map: dict[str, int] | None = None,
        private_is_symlink: bool = False,
        private_tmp_is_symlink: bool = False,
    ) -> tuple[Path, dict[str, str], Path]:
        """Build fake_root with SSV symlinks, POSIX PATH stubs, and BASH_ENV shim."""
        fake_root = base_dir / "fake_root"
        fake_root.mkdir(parents=True, exist_ok=True)
        (fake_root / "etc").mkdir(exist_ok=True)

        if private_is_symlink:
            real_priv = fake_root / "real_private"
            (real_priv / "tmp").mkdir(parents=True, exist_ok=True)
            (real_priv / "var" / "folders" / "zz" / "T").mkdir(parents=True, exist_ok=True)
            (fake_root / "private").symlink_to("real_private")
        else:
            priv_dir = fake_root / "private"
            priv_dir.mkdir(exist_ok=True)
            if private_tmp_is_symlink:
                real_ptmp = fake_root / "real_private_tmp"
                real_ptmp.mkdir(exist_ok=True)
                (priv_dir / "tmp").symlink_to("../real_private_tmp")
            else:
                (priv_dir / "tmp").mkdir(exist_ok=True)
            (priv_dir / "var" / "folders" / "zz" / "T").mkdir(parents=True, exist_ok=True)

        disk_tmp_target = (
            "private/tmp"
            if tmp_target.rstrip("\n") in {"private/tmp", SSV_PRIV_TMP}
            else tmp_target
        )
        disk_var_target = (
            "private/var"
            if var_target.rstrip("\n") in {"private/var", SSV_PRIV_VAR}
            else var_target
        )
        (fake_root / "tmp").symlink_to(disk_tmp_target)
        (fake_root / "var").symlink_to(disk_var_target)
        fake_root_phys = str(fake_root.resolve())

        bin_dir = base_dir / "ssv_bin"
        bin_dir.mkdir(exist_ok=True)

        real_test = shutil.which("[") or "/usr/bin/["
        real_readlink = shutil.which("readlink") or "/usr/bin/readlink"
        real_mkdir = shutil.which("mkdir") or "/bin/mkdir"
        real_chmod = shutil.which("chmod") or "/bin/chmod"
        real_rm = shutil.which("rm") or "/bin/rm"
        real_stat = shutil.which("stat") or "/usr/bin/stat"

        def _make_stub(name: str, body: str) -> None:
            stub = bin_dir / name
            stub.write_text(body, encoding="utf-8")
            stub.chmod(0o755)

        match_pat = f"{SSV_TMP}|{SSV_TMP}/*|{SSV_VAR}|{SSV_VAR}/*|{SSV_PRIV}|{SSV_PRIV}/*"
        sub_pat = f"{SSV_TMP}/*|{SSV_VAR}/*|{SSV_PRIV}/*"

        def _rewrite_exec_stub(real_bin: str) -> str:
            return (
                "#!/bin/sh\n"
                "n=$#\n"
                "i=0\n"
                'while [ "$i" -lt "$n" ]; do\n'
                '  a="$1"\n'
                "  shift\n"
                '  case "$a" in\n'
                '    "$SSV_FAKE_ROOT"|"$SSV_FAKE_ROOT"/*)\n'
                '      set -- "$@" "$a"\n'
                "      ;;\n"
                '    "$SSV_FAKE_ROOT_PHYS"|"$SSV_FAKE_ROOT_PHYS"/*)\n'
                '      set -- "$@" "$a"\n'
                "      ;;\n"
                f"    {match_pat})\n"
                '      set -- "$@" "${SSV_FAKE_ROOT}${a}"\n'
                "      ;;\n"
                "    *)\n"
                '      set -- "$@" "$a"\n'
                "      ;;\n"
                "  esac\n"
                "  i=$((i + 1))\n"
                "done\n"
                f'exec "{real_bin}" "$@"\n'
            )

        bracket_body = _rewrite_exec_stub(real_test)
        _make_stub("[", bracket_body)
        _make_stub("test", bracket_body)
        esc_tmp_target = tmp_target.replace("\\", "\\\\").replace("\n", "\\n")
        esc_var_target = var_target.replace("\\", "\\\\").replace("\n", "\\n")
        _make_stub(
            "readlink",
            (
                "#!/bin/sh\n"
                f'if [ "$#" -eq 1 ] && [ "$1" = "{SSV_TMP}" ]; then\n'
                f'  printf "%b\\n" "{esc_tmp_target}"\n'
                "  exit 0\n"
                "fi\n"
                f'if [ "$#" -eq 1 ] && [ "$1" = "{SSV_VAR}" ]; then\n'
                f'  printf "%b\\n" "{esc_var_target}"\n'
                "  exit 0\n"
                "fi\n"
                + _rewrite_exec_stub(real_readlink).removeprefix("#!/bin/sh\n")
            ),
        )
        _make_stub("mkdir", _rewrite_exec_stub(real_mkdir))
        _make_stub("chmod", _rewrite_exec_stub(real_chmod))
        _make_stub("rm", _rewrite_exec_stub(real_rm))

        _make_stub(
            "uname",
            (
                "#!/bin/sh\n"
                'if [ "${1:-}" = "-s" ] || [ "$#" -eq 0 ]; then\n'
                '  printf "%s\\n" "$SSV_UNAME_S"\n'
                "  exit 0\n"
                "fi\n"
                'printf "%s\\n" "$SSV_UNAME_S"\n'
            ),
        )

        uids = uid_map or {}
        uid_tmp = uids.get(SSV_TMP, 0)
        uid_var = uids.get(SSV_VAR, 0)
        uid_priv = uids.get(SSV_PRIV, 0)
        uid_ptmp = uids.get(SSV_PRIV_TMP, 0)
        uid_pvar = uids.get(SSV_PRIV_VAR, 0)
        user_uid = os.getuid()
        _make_stub(
            "stat",
            (
                "#!/bin/sh\n"
                'if [ "${1:-}" = "-f" ] && [ "${2:-}" = "%u" ]; then\n'
                '  target="${3:-}"\n'
                '  case "$target" in\n'
                '    "$SSV_FAKE_ROOT"|"$SSV_FAKE_ROOT"/*)\n'
                '      mapped="$target"\n'
                "      ;;\n"
                f"    {match_pat})\n"
                '      mapped="${SSV_FAKE_ROOT}${target}"\n'
                "      ;;\n"
                "    *)\n"
                '      mapped="$target"\n'
                "      ;;\n"
                "  esac\n"
                '  if [ ! -L "$mapped" ] && [ ! -e "$mapped" ]; then\n'
                "    exit 1\n"
                "  fi\n"
                '  case "$target" in\n'
                f'    {SSV_TMP}) printf "%s\\n" "{uid_tmp}" ;;\n'
                f'    {SSV_VAR}) printf "%s\\n" "{uid_var}" ;;\n'
                f'    {SSV_PRIV}) printf "%s\\n" "{uid_priv}" ;;\n'
                f'    {SSV_PRIV_TMP}) printf "%s\\n" "{uid_ptmp}" ;;\n'
                f'    {SSV_PRIV_VAR}) printf "%s\\n" "{uid_pvar}" ;;\n'
                f'    *) printf "%s\\n" "{user_uid}" ;;\n'
                "  esac\n"
                "  exit 0\n"
                "fi\n"
                f'exec "{real_stat}" "$@"\n'
            ),
        )

        openssl_log = base_dir / "openssl.log"
        _make_stub(
            "openssl",
            (
                "#!/bin/sh\n"
                f'printf "%s\\n" "$*" >> "{openssl_log}"\n'
                'if [ "${1:-}" = "version" ]; then\n'
                '  printf "OpenSSL 3.5.0-stub\\n"\n'
                "  exit 0\n"
                "fi\n"
                'prev=""\n'
                'for arg in "$@"; do\n'
                '  if [ "$prev" = "-out" ]; then\n'
                '    case "$arg" in\n'
                '      "$SSV_FAKE_ROOT"/*)\n'
                '        : > "$arg"\n'
                "        ;;\n"
                f"      {sub_pat})\n"
                '        : > "${SSV_FAKE_ROOT}${arg}"\n'
                "        ;;\n"
                "      *)\n"
                '        : > "$arg"\n'
                "        ;;\n"
                "    esac\n"
                "  fi\n"
                '  prev="$arg"\n'
                "done\n"
                "exit 0\n"
            ),
        )

        docker_log = base_dir / "docker.log"
        _make_stub(
            "docker",
            f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{docker_log}"\nexit 0\n',
        )

        shim = base_dir / "ssv_bash_env.bash"
        shim.write_text(
            "enable -n [ test\n"
            "cd() {\n"
            '  local target="$1"\n'
            '  case "$target" in\n'
            '    "$SSV_FAKE_ROOT"|"$SSV_FAKE_ROOT"/*)\n'
            "      ;;\n"
            f"    {match_pat})\n"
            '      target="${SSV_FAKE_ROOT}${target}"\n'
            "      ;;\n"
            "  esac\n"
            '  builtin cd "$target"\n'
            "}\n"
            "pwd() {\n"
            "  local out\n"
            '  out="$(builtin pwd "$@")" || return $?\n'
            '  case "$out" in\n'
            '    "$SSV_FAKE_ROOT_PHYS"/*)\n'
            '      out="${out#"$SSV_FAKE_ROOT_PHYS"}"\n'
            "      ;;\n"
            '    "$SSV_FAKE_ROOT"/*)\n'
            '      out="${out#"$SSV_FAKE_ROOT"}"\n'
            "      ;;\n"
            "  esac\n"
            '  printf "%s\\n" "$out"\n'
            "}\n"
            "mkdir() {\n"
            '  "$SSV_BIN_DIR/mkdir" "$@" || return $?\n'
            '  if [ -n "${OUT_DIR:-}" ] && [ "$#" -gt 0 ]; then\n'
            '    local last_arg="${!#}"\n'
            '    if [ "$last_arg" = "$OUT_DIR" ]; then\n'
            '      case "$last_arg" in\n'
            f"        {sub_pat})\n"
            '          OUT_DIR="${SSV_FAKE_ROOT}${OUT_DIR}"\n'
            "          ;;\n"
            "      esac\n"
            "    fi\n"
            "  fi\n"
            "}\n",
            encoding="utf-8",
        )

        orig_path = os.environ.get("PATH", "")
        env = {
            **os.environ,
            "PATH": f"{bin_dir}{os.pathsep}{orig_path}",
            "SSV_FAKE_ROOT": str(fake_root),
            "SSV_FAKE_ROOT_PHYS": fake_root_phys,
            "SSV_UNAME_S": uname_s,
            "SSV_BIN_DIR": str(bin_dir),
            "BASH_ENV": str(shim),
        }
        return fake_root, env, docker_log

    @staticmethod
    def _call_fn(path: Path, fn_name: str, arg: str, env: dict[str, str]) -> _ProcResult:
        """Invoke an extracted bash function in isolated non-interactive bash."""
        fn_def = _extract_bash_function(path, fn_name)
        script = f'set -euo pipefail\nREPO_ROOT="{REPO_ROOT}"\n{fn_def}\n{fn_name} "$1"\n'
        return _run([BASH_BIN, "-c", script, "--", arg], env=env, cwd=REPO_ROOT)

    def test_ci3_linux_rejects_darwin_ssv_root_symlinks(self, tmp_path: Path) -> None:
        """CI3-11: Linux strictly fails closed on /tmp -> private/tmp and /var -> private/var."""
        fake_root, env, _ = self._setup_ssv_simulation(tmp_path / "linux_case", uname_s="Linux")
        (fake_root / "private" / "tmp" / "pqcmap-lab.Ab12Cd").mkdir()
        (fake_root / "private" / "var" / "folders" / "zz" / "T" / "pqcmap-lab.Ab12Cd").mkdir()

        for bad_base in (SSV_TMP, f"{SSV_VAR}/folders/zz/T"):
            r_lab = self._call_fn(RUN_LAB_SH, "validate_base_tmp_dir", bad_base, env)
            assert r_lab.returncode != 0
            assert "unsafe temp directory ancestor" in str(r_lab.stderr)

            r_demo_base = self._call_fn(DEMO_ENV_SH, "validate_base_tmp_dir", bad_base, env)
            assert r_demo_base.returncode != 0
            assert "unsafe runtime/temp directory ancestor" in str(r_demo_base.stderr)

        for bad_work in (
            f"{SSV_TMP}/pqcmap-lab.Ab12Cd",
            f"{SSV_VAR}/folders/zz/T/pqcmap-lab.Ab12Cd",
        ):
            r_safe = self._call_fn(RUN_LAB_SH, "safe_to_remove_local_work", bad_work, env)
            assert r_safe.returncode != 0

        r_demo_dir = self._call_fn(DEMO_ENV_SH, "validate_demo_dir", f"{SSV_TMP}/demo-run", env)
        assert r_demo_dir.returncode != 0
        assert f"symlink component '{SSV_TMP}'" in str(r_demo_dir.stderr)

        r_demo_mk = self._call_fn(
            DEMO_ENV_SH, "mkdir_0700_verified", f"{SSV_TMP}/demo-run/bin", env
        )
        assert r_demo_mk.returncode != 0
        assert f"refusing symlink component '{SSV_TMP}'" in str(r_demo_mk.stderr)

        for bad_ca in (f"{SSV_TMP}/ca-out", f"{SSV_VAR}/folders/zz/ca-out"):
            r_ca = _run([BASH_BIN, str(INIT_MLDSA_CA_SH), bad_ca], env=env, cwd=REPO_ROOT)
            assert r_ca.returncode != 0
            assert "must not be a symlink" in str(r_ca.stderr)

    def test_ci3_simulated_darwin_accepts_verified_ssv_across_all_four_siblings(
        self, tmp_path: Path
    ) -> None:
        """CI3-11/13: Simulated Darwin accepts verified SSV (/tmp, /var) across all 4 siblings."""
        for label, tmp_tgt, var_tgt in (
            ("rel_ssv", "private/tmp", "private/var"),
            ("abs_ssv", SSV_PRIV_TMP, SSV_PRIV_VAR),
        ):
            fake_root, env, docker_log = self._setup_ssv_simulation(
                tmp_path / label,
                uname_s="Darwin",
                tmp_target=tmp_tgt,
                var_target=var_tgt,
            )

            for ok_base in (SSV_TMP, f"{SSV_TMP}/", f"{SSV_VAR}/folders/zz/T"):
                r_lab = self._call_fn(RUN_LAB_SH, "validate_base_tmp_dir", ok_base, env)
                assert r_lab.returncode == 0, r_lab.stderr

                r_demo_b = self._call_fn(DEMO_ENV_SH, "validate_base_tmp_dir", ok_base, env)
                assert r_demo_b.returncode == 0, r_demo_b.stderr

            tmp_work = fake_root / "private" / "tmp" / "pqcmap-lab.Ab12Cd"
            var_work = fake_root / "private" / "var" / "folders" / "zz" / "T" / "pqcmap-lab.Ab12Cd"
            tmp_work.mkdir()
            var_work.mkdir()

            for ok_work in (
                f"{SSV_TMP}/pqcmap-lab.Ab12Cd",
                f"{SSV_VAR}/folders/zz/T/pqcmap-lab.Ab12Cd",
            ):
                r_safe = self._call_fn(RUN_LAB_SH, "safe_to_remove_local_work", ok_work, env)
                assert r_safe.returncode == 0, r_safe.stderr

            for bare_root in (SSV_TMP, SSV_VAR):
                r_bare = self._call_fn(RUN_LAB_SH, "safe_to_remove_local_work", bare_root, env)
                assert r_bare.returncode != 0

            # Verify cleanup() executes docker compose down AND removes WORK_DIR under /var/folders.
            run_content = RUN_LAB_SH.read_text(encoding="utf-8")
            cleanup_match = re.search(
                r"^cleanup\(\)\s*\{.*?\n\}\ntrap cleanup EXIT",
                run_content,
                re.MULTILINE | re.DOTALL,
            )
            assert cleanup_match is not None
            cleanup_fn = cleanup_match.group(0).removesuffix("\ntrap cleanup EXIT")
            safe_fn = _extract_bash_function(RUN_LAB_SH, "safe_to_remove_local_work")
            cleanup_script = (
                "set -euo pipefail\n"
                f"{safe_fn}\n"
                f"{cleanup_fn}\n"
                'CLEANED=0; CORR_TMP=""; REMOTE_MODE=0; PROJECT_NAME="proj-ssv"\n'
                'WORK_DIR="$1"\n'
                "cleanup\n"
            )
            r_clean = _run(
                [
                    BASH_BIN,
                    "-c",
                    cleanup_script,
                    "--",
                    f"{SSV_VAR}/folders/zz/T/pqcmap-lab.Ab12Cd",
                ],
                env=env,
                cwd=REPO_ROOT,
            )
            assert r_clean.returncode == 0, r_clean.stderr
            assert docker_log.exists()
            assert "down -v --rmi local --remove-orphans" in docker_log.read_text(encoding="utf-8")
            assert not var_work.exists()

            # demo-env.sh: validate_demo_dir and mkdir_0700_verified
            for ok_demo in (f"{SSV_TMP}/demo-run", f"{SSV_VAR}/folders/zz/T/demo-run"):
                r_dd = self._call_fn(DEMO_ENV_SH, "validate_demo_dir", ok_demo, env)
                assert r_dd.returncode == 0, r_dd.stderr

            r_mk_tmp = self._call_fn(
                DEMO_ENV_SH, "mkdir_0700_verified", f"{SSV_TMP}/demo-run/bin", env
            )
            assert r_mk_tmp.returncode == 0, r_mk_tmp.stderr
            created_bin = fake_root / "private" / "tmp" / "demo-run" / "bin"
            assert created_bin.is_dir() and not created_bin.is_symlink()
            assert (created_bin.stat().st_mode & 0o777) == 0o700

            r_mk_var = self._call_fn(
                DEMO_ENV_SH, "mkdir_0700_verified", f"{SSV_VAR}/folders/zz/T/demo-run/pki", env
            )
            assert r_mk_var.returncode == 0, r_mk_var.stderr
            created_pki = (
                fake_root / "private" / "var" / "folders" / "zz" / "T" / "demo-run" / "pki"
            )
            assert created_pki.is_dir() and not created_pki.is_symlink()
            assert (created_pki.stat().st_mode & 0o777) == 0o700

            for bare_mk in (SSV_TMP, SSV_VAR):
                r_mk_bare = self._call_fn(DEMO_ENV_SH, "mkdir_0700_verified", bare_mk, env)
                assert r_mk_bare.returncode != 0

            # init-mldsa-ca.sh: /tmp/ca-out and /var/folders/zz/ca-out
            r_ca_tmp = _run(
                [BASH_BIN, str(INIT_MLDSA_CA_SH), f"{SSV_TMP}/ca-out"], env=env, cwd=REPO_ROOT
            )
            assert r_ca_tmp.returncode == 0, r_ca_tmp.stderr
            ca_tmp_dir = fake_root / "private" / "tmp" / "ca-out"
            assert ca_tmp_dir.is_dir() and (ca_tmp_dir.stat().st_mode & 0o777) == 0o700
            assert (ca_tmp_dir / "server.pem").is_file()

            r_ca_var = _run(
                [BASH_BIN, str(INIT_MLDSA_CA_SH), f"{SSV_VAR}/folders/zz/ca-out"],
                env=env,
                cwd=REPO_ROOT,
            )
            assert r_ca_var.returncode == 0, r_ca_var.stderr
            ca_var_dir = fake_root / "private" / "var" / "folders" / "zz" / "ca-out"
            assert ca_var_dir.is_dir() and (ca_var_dir.stat().st_mode & 0o777) == 0o700
            assert (ca_var_dir / "server.pem").is_file()

    def test_ci3_simulated_darwin_rejects_tampered_ssv_and_protected_roots(
        self, tmp_path: Path
    ) -> None:
        """CI3-11/13: Simulated Darwin rejects non-root UID, bad targets, nested links, roots."""
        # (a) Non-root ownership on /tmp, /private, or /private/tmp individually
        for idx, bad_path in enumerate((SSV_TMP, SSV_PRIV, SSV_PRIV_TMP)):
            fake_a, env_a, _ = self._setup_ssv_simulation(
                tmp_path / f"uid_tamper_{idx}",
                uname_s="Darwin",
                uid_map={bad_path: 501},
            )
            (fake_a / "private" / "tmp" / "work").mkdir()
            assert (
                self._call_fn(RUN_LAB_SH, "validate_base_tmp_dir", SSV_TMP, env_a).returncode != 0
            )
            assert (
                self._call_fn(
                    RUN_LAB_SH, "safe_to_remove_local_work", f"{SSV_TMP}/work", env_a
                ).returncode
                != 0
            )
            assert (
                self._call_fn(DEMO_ENV_SH, "validate_base_tmp_dir", SSV_TMP, env_a).returncode != 0
            )
            assert (
                self._call_fn(DEMO_ENV_SH, "validate_demo_dir", f"{SSV_TMP}/demo", env_a).returncode
                != 0
            )
            assert (
                self._call_fn(
                    DEMO_ENV_SH, "mkdir_0700_verified", f"{SSV_TMP}/demo/bin", env_a
                ).returncode
                != 0
            )
            assert (
                _run([BASH_BIN, str(INIT_MLDSA_CA_SH), f"{SSV_TMP}/ca-out"], env=env_a).returncode
                != 0
            )

        # (b) Wrong readlink targets (/var -> private/var/../etc, /tmp -> private/var)
        _fake_b, env_b, _ = self._setup_ssv_simulation(
            tmp_path / "bad_target",
            uname_s="Darwin",
            tmp_target="private/var",
            var_target="private/var/../etc",
        )
        assert self._call_fn(RUN_LAB_SH, "validate_base_tmp_dir", SSV_TMP, env_b).returncode != 0
        assert self._call_fn(RUN_LAB_SH, "validate_base_tmp_dir", SSV_VAR, env_b).returncode != 0
        assert self._call_fn(DEMO_ENV_SH, "validate_base_tmp_dir", SSV_VAR, env_b).returncode != 0
        assert (
            self._call_fn(DEMO_ENV_SH, "validate_demo_dir", f"{SSV_VAR}/demo", env_b).returncode
            != 0
        )
        assert (
            _run([BASH_BIN, str(INIT_MLDSA_CA_SH), f"{SSV_VAR}/ca-out"], env=env_b).returncode != 0
        )

        # (c) Nested symlink /tmp/sub -> /etc
        fake_c, env_c, _ = self._setup_ssv_simulation(tmp_path / "nested_sym", uname_s="Darwin")
        (fake_c / "etc" / "work").mkdir(parents=True)
        (fake_c / "private" / "tmp" / "sub").symlink_to("../../etc")
        assert (
            self._call_fn(RUN_LAB_SH, "validate_base_tmp_dir", f"{SSV_TMP}/sub", env_c).returncode
            != 0
        )
        assert (
            self._call_fn(
                RUN_LAB_SH, "safe_to_remove_local_work", f"{SSV_TMP}/sub/work", env_c
            ).returncode
            != 0
        )
        assert (
            self._call_fn(DEMO_ENV_SH, "validate_base_tmp_dir", f"{SSV_TMP}/sub", env_c).returncode
            != 0
        )
        assert (
            self._call_fn(
                DEMO_ENV_SH, "validate_demo_dir", f"{SSV_TMP}/sub/demo", env_c
            ).returncode
            != 0
        )
        assert (
            self._call_fn(
                DEMO_ENV_SH, "mkdir_0700_verified", f"{SSV_TMP}/sub/demo", env_c
            ).returncode
            != 0
        )
        assert (
            _run([BASH_BIN, str(INIT_MLDSA_CA_SH), f"{SSV_TMP}/sub/ca-out"], env=env_c).returncode
            != 0
        )

        # (d) Symlinked /private and symlinked /private/tmp
        _fake_d1, env_d1, _ = self._setup_ssv_simulation(
            tmp_path / "sym_priv", uname_s="Darwin", private_is_symlink=True
        )
        _fake_d2, env_d2, _ = self._setup_ssv_simulation(
            tmp_path / "sym_ptmp", uname_s="Darwin", private_tmp_is_symlink=True
        )
        for env_d in (env_d1, env_d2):
            assert (
                self._call_fn(RUN_LAB_SH, "validate_base_tmp_dir", SSV_TMP, env_d).returncode != 0
            )
            assert (
                self._call_fn(DEMO_ENV_SH, "validate_base_tmp_dir", SSV_TMP, env_d).returncode != 0
            )
            assert (
                self._call_fn(DEMO_ENV_SH, "validate_demo_dir", f"{SSV_TMP}/demo", env_d).returncode
                != 0
            )
            assert (
                _run([BASH_BIN, str(INIT_MLDSA_CA_SH), f"{SSV_TMP}/ca-out"], env=env_d).returncode
                != 0
            )

        # (e) Protected roots passed as DEMO_DIR to demo-env.sh on valid Darwin SSV
        _fake_e, env_e, _ = self._setup_ssv_simulation(tmp_path / "prot_roots", uname_s="Darwin")
        for prot_root in (
            SSV_PRIV,
            SSV_PRIV_TMP,
            SSV_PRIV_VAR,
            f"{SSV_PRIV_VAR}{SSV_TMP}",
            f"{SSV_PRIV}/etc",
            "/Users",
            "/System",
            "/Library",
            SSV_TMP,
            SSV_VAR,
        ):
            r_prot = self._call_fn(DEMO_ENV_SH, "validate_demo_dir", prot_root, env_e)
            assert r_prot.returncode != 0, f"expected protected root rejection for {prot_root!r}"

    def test_ci3_heredoc_streams_and_scripts_pass_bash_n_and_shellcheck(
        self, tmp_path: Path
    ) -> None:
        """CI3-12: All 3 scripts + all 4 composed heredoc streams pass bash -n and shellcheck."""
        shellcheck_bin = shutil.which("shellcheck")
        assert shellcheck_bin is not None, "shellcheck binary must be installed"

        sc_directive = " ".join(("shellcheck", "disable"))
        sc_re = re.compile("".join(("shellcheck", r"\s+", "disable")))
        scripts = (RUN_LAB_SH, DEMO_ENV_SH, INIT_MLDSA_CA_SH)
        helpers: list[str] = []
        for sp in scripts:
            content = sp.read_text(encoding="utf-8")
            assert sc_re.search(content) is None, f"forbidden {sc_directive} in {sp}"
            assert "realpath" not in content, f"forbidden realpath in {sp}"
            assert "ALLOW_SYMLINK" not in content, f"forbidden env symlink bypass in {sp}"
            helpers.append(_extract_bash_function(sp, "is_verified_darwin_ssv_link"))
            r_bn = _run([BASH_BIN, "-n", str(sp)])
            assert r_bn.returncode == 0, f"bash -n failed on {sp}: {r_bn.stderr}"
            r_sc = _run([shellcheck_bin, "-s", "bash", str(sp)])
            assert r_sc.returncode == 0, f"shellcheck failed on {sp}: {r_sc.stdout} {r_sc.stderr}"
            assert str(r_sc.stdout).strip() == ""
            assert str(r_sc.stderr).strip() == ""

        assert helpers[0] == helpers[1] == helpers[2], (
            "is_verified_darwin_ssv_link must stay identical across all 3 scripts"
        )

        safe_remote_sh = _extract_heredoc(RUN_LAB_SH, "SAFE_REMOTE_WORK_SH")
        clean_sh = _extract_heredoc(RUN_LAB_SH, "CLEAN_SH")
        mkdir_sh = _extract_heredoc(RUN_LAB_SH, "MKDIR_SH")
        runner_sh = _extract_heredoc(RUN_LAB_SH, "RUNNER_SH")
        remote_hdr = _extract_heredoc(RUN_LAB_SH, "REMOTE_HDR")

        assert 'local rc="${1:-0}"' in remote_hdr
        assert "trap 'remote_cleanup \"$?\"' EXIT" in remote_hdr
        assert "local rc=$?" not in remote_hdr

        streams = {
            "clean_stream": f"{safe_remote_sh}\n{clean_sh}\n",
            "mkdir_stream": f"{mkdir_sh}\n",
            "runner_stream": f"{runner_sh}\n",
            "remote_exec_stream": f"{safe_remote_sh}\n{remote_hdr}\n{runner_sh}\n",
        }
        for stream_name, stream_body in streams.items():
            stream_file = tmp_path / f"{stream_name}.sh"
            stream_file.write_text(stream_body, encoding="utf-8")
            r_bn = _run([BASH_BIN, "-n", str(stream_file)])
            assert r_bn.returncode == 0, f"bash -n failed on {stream_name}: {r_bn.stderr}"
            r_sc = _run([shellcheck_bin, "-s", "bash", str(stream_file)])
            assert r_sc.returncode == 0, (
                f"shellcheck failed on {stream_name}: {r_sc.stdout} {r_sc.stderr}"
            )
            assert str(r_sc.stdout).strip() == ""
            assert str(r_sc.stderr).strip() == ""


class TestPhase2Round1LensC04AndC07Remediation:
    """Phase 2 Round 1: C04 Darwin tmpdir protection and C07 NAS rehearsal parity."""

    def test_c04_demo_env_protects_tmpdir_ancestors_and_var_folders_on_darwin(
        self, tmp_path: Path
    ) -> None:
        """C04: demo-env.sh rejects bad_dir ancestors and protects sentinel under TMPDIR."""
        fake_root, env, _ = TestWave1CDarwinSSVAndHeredocShellCheck._setup_ssv_simulation(
            tmp_path / "c04_darwin",
            uname_s="Darwin",
        )
        sentinel_dir = fake_root / "private" / "var" / "folders" / "zz" / "T"
        sentinel_dir.mkdir(parents=True, exist_ok=True)
        sentinel = sentinel_dir / "sentinel.txt"
        sentinel.write_text("do-not-delete", encoding="utf-8")

        env_t = {**env, "TMPDIR": f"{SSV_VAR}/folders/zz/T/"}
        bad_dirs = (
            f"{SSV_VAR}/folders/zz/T",
            f"{SSV_PRIV_VAR}/folders/zz/T",
            f"{SSV_VAR}/folders/zz",
            f"{SSV_PRIV_VAR}/folders/zz",
            f"{SSV_VAR}/folders",
            f"{SSV_PRIV_VAR}/folders",
        )
        for bad_dir in bad_dirs:
            for action in ("start", "stop"):
                res = _run(
                    [BASH_BIN, str(DEMO_ENV_SH), bad_dir, action],
                    env=env_t,
                    cwd=REPO_ROOT,
                )
                assert res.returncode != 0, (
                    f"expected failure for bad_dir={bad_dir!r} action={action!r}"
                )
                assert sentinel.read_text(encoding="utf-8") == "do-not-delete"

        env_no_tmp = {k: v for k, v in env.items() if k != "TMPDIR"}
        for bad_root in (f"{SSV_VAR}/folders", f"{SSV_PRIV_VAR}/folders"):
            r_val = TestWave1CDarwinSSVAndHeredocShellCheck._call_fn(
                DEMO_ENV_SH, "validate_demo_dir", bad_root, env_no_tmp
            )
            assert r_val.returncode != 0, f"expected failure for bad_root={bad_root!r}"

        demo_child = fake_root / "private" / "var" / "folders" / "zz" / "T" / "demo-child"
        demo_child.mkdir(parents=True, exist_ok=True)
        r_child = TestWave1CDarwinSSVAndHeredocShellCheck._call_fn(
            DEMO_ENV_SH, "validate_demo_dir", f"{SSV_VAR}/folders/zz/T/demo-child", env_t
        )
        assert r_child.returncode == 0, "expected success for demo-child under TMPDIR"

    def test_c07_nas_rehearsal_fourth_sibling_ssv_and_four_script_parity(
        self, tmp_path: Path
    ) -> None:
        """C07: is_verified_darwin_ssv_link parity and NAS rehearsal fail-closed gates."""
        sp = NAS_REHEARSAL_SH
        fn_name = "is_verified_darwin_ssv_link"
        fn_nas = _extract_bash_function(sp, fn_name)
        fn_run = _extract_bash_function(RUN_LAB_SH, fn_name)
        fn_demo = _extract_bash_function(DEMO_ENV_SH, fn_name)
        fn_ca = _extract_bash_function(INIT_MLDSA_CA_SH, fn_name)
        assert fn_nas == fn_run == fn_demo == fn_ca, (
            "is_verified_darwin_ssv_link must be byte-identical across all 4 scripts"
        )

        fake_linux, env_linux, _ = TestWave1CDarwinSSVAndHeredocShellCheck._setup_ssv_simulation(
            tmp_path / "nas_linux",
            uname_s="Linux",
        )
        (fake_linux / "private" / "tmp" / "work").mkdir(parents=True, exist_ok=True)
        (fake_linux / "private" / "var" / "folders" / "zz" / "T" / "work").mkdir(
            parents=True, exist_ok=True
        )
        r_vbt = TestWave1CDarwinSSVAndHeredocShellCheck._call_fn(
            NAS_REHEARSAL_SH, "validate_base_tmp_dir", SSV_TMP, env_linux
        )
        assert r_vbt.returncode != 0, "Linux should reject SSV_TMP in validate_base_tmp_dir"
        r_vbt2 = TestWave1CDarwinSSVAndHeredocShellCheck._call_fn(
            NAS_REHEARSAL_SH, "validate_base_tmp_dir", f"{SSV_VAR}/folders/zz/T", env_linux
        )
        assert r_vbt2.returncode != 0, "Linux should reject SSV_VAR path in validate_base_tmp_dir"
        r_safe1 = TestWave1CDarwinSSVAndHeredocShellCheck._call_fn(
            NAS_REHEARSAL_SH, "safe_to_remove_local_work", f"{SSV_TMP}/work", env_linux
        )
        assert r_safe1.returncode != 0, "Linux should reject SSV_TMP work dir"
        r_safe2 = TestWave1CDarwinSSVAndHeredocShellCheck._call_fn(
            NAS_REHEARSAL_SH, "safe_to_remove_local_work", f"{SSV_VAR}/folders/zz/T/work", env_linux
        )
        assert r_safe2.returncode != 0, "Linux should reject SSV_VAR work dir"

        for label, tmp_tgt, var_tgt in (
            ("nas_rel", "private/tmp", "private/var"),
            ("nas_abs", SSV_PRIV_TMP, SSV_PRIV_VAR),
        ):
            fake_darwin, env_darwin, _ = (
                TestWave1CDarwinSSVAndHeredocShellCheck._setup_ssv_simulation(
                    tmp_path / label,
                    uname_s="Darwin",
                    tmp_target=tmp_tgt,
                    var_target=var_tgt,
                )
            )
            for ok_base in (SSV_TMP, f"{SSV_TMP}/", f"{SSV_VAR}/folders/zz/T"):
                r_vbt_ok = TestWave1CDarwinSSVAndHeredocShellCheck._call_fn(
                    NAS_REHEARSAL_SH, "validate_base_tmp_dir", ok_base, env_darwin
                )
                assert r_vbt_ok.returncode == 0, (
                    f"Darwin should accept {ok_base!r} in validate_base_tmp_dir"
                )
            tmp_work = fake_darwin / "private" / "tmp" / "pqcmap-rehearsal.Ab12Cd"
            var_work = (
                fake_darwin / "private" / "var" / "folders" / "zz" / "T" / "pqcmap-rehearsal.Ab12Cd"
            )
            tmp_work.mkdir(parents=True, exist_ok=True)
            var_work.mkdir(parents=True, exist_ok=True)
            for ok_work in (
                f"{SSV_TMP}/pqcmap-rehearsal.Ab12Cd",
                f"{SSV_VAR}/folders/zz/T/pqcmap-rehearsal.Ab12Cd",
            ):
                r_safe_ok = TestWave1CDarwinSSVAndHeredocShellCheck._call_fn(
                    NAS_REHEARSAL_SH, "safe_to_remove_local_work", ok_work, env_darwin
                )
                assert r_safe_ok.returncode == 0, (
                    f"Darwin should accept {ok_work!r} in safe_to_remove_local_work"
                )
            for bare_root in (SSV_TMP, SSV_VAR):
                r_bare = TestWave1CDarwinSSVAndHeredocShellCheck._call_fn(
                    NAS_REHEARSAL_SH, "safe_to_remove_local_work", bare_root, env_darwin
                )
                assert r_bare.returncode != 0, (
                    f"Darwin should reject bare {bare_root!r} in safe_to_remove_local_work"
                )

        tamper_cases: list[dict[str, Any]] = [
            {"uid_map": {SSV_TMP: 501}},
            {"uid_map": {SSV_PRIV: 501}},
            {"uid_map": {SSV_PRIV_TMP: 501}},
            {"tmp_target": "private/var", "var_target": "private/var/../etc"},
            {"private_is_symlink": True},
            {"private_tmp_is_symlink": True},
        ]
        for idx, tc in enumerate(tamper_cases):
            fake_tamper, env_tamper, _ = (
                TestWave1CDarwinSSVAndHeredocShellCheck._setup_ssv_simulation(
                    tmp_path / f"tamper_{idx}",
                    uname_s="Darwin",
                    **tc,
                )
            )
            if tc.get("private_is_symlink"):
                (fake_tamper / "real_private" / "tmp" / "work").mkdir(parents=True, exist_ok=True)
            elif tc.get("private_tmp_is_symlink"):
                (fake_tamper / "real_private_tmp" / "work").mkdir(parents=True, exist_ok=True)
            else:
                (fake_tamper / "private" / "tmp" / "work").mkdir(parents=True, exist_ok=True)
            r_vbt_t = TestWave1CDarwinSSVAndHeredocShellCheck._call_fn(
                NAS_REHEARSAL_SH, "validate_base_tmp_dir", SSV_TMP, env_tamper
            )
            assert r_vbt_t.returncode != 0, (
                f"Tampered SSV {tc} should reject SSV_TMP in validate_base_tmp_dir"
            )
            r_safe_t = TestWave1CDarwinSSVAndHeredocShellCheck._call_fn(
                NAS_REHEARSAL_SH, "safe_to_remove_local_work", f"{SSV_TMP}/work", env_tamper
            )
            assert r_safe_t.returncode != 0, (
                f"Tampered SSV {tc} should reject SSV_TMP/work in safe_to_remove_local_work"
            )

        fake_nest, env_nest, _ = TestWave1CDarwinSSVAndHeredocShellCheck._setup_ssv_simulation(
            tmp_path / "nas_nested", uname_s="Darwin"
        )
        (fake_nest / "etc" / "work").mkdir(parents=True, exist_ok=True)
        (fake_nest / "private" / "tmp" / "sub").symlink_to("../../etc")
        assert (
            TestWave1CDarwinSSVAndHeredocShellCheck._call_fn(
                NAS_REHEARSAL_SH, "validate_base_tmp_dir", f"{SSV_TMP}/sub", env_nest
            ).returncode
            != 0
        )
        assert (
            TestWave1CDarwinSSVAndHeredocShellCheck._call_fn(
                NAS_REHEARSAL_SH, "safe_to_remove_local_work", f"{SSV_TMP}/sub/work", env_nest
            ).returncode
            != 0
        )

    def test_c07_darwin_ssv_rejects_trailing_newline_targets_across_all_four_scripts(
        self, tmp_path: Path
    ) -> None:
        """C07: Trailing newline in readlink targets must be rejected across all 4 scripts."""
        for label, t_tgt, v_tgt in (
            ("nl_rel", "private/tmp\n", "private/var\n"),
            ("nl_abs", f"{SSV_PRIV_TMP}\n", f"{SSV_PRIV_VAR}\n"),
        ):
            fake_nl, env_nl, _ = TestWave1CDarwinSSVAndHeredocShellCheck._setup_ssv_simulation(
                tmp_path / label,
                uname_s="Darwin",
                tmp_target=t_tgt,
                var_target=v_tgt,
            )
            (fake_nl / "private" / "tmp" / "work").mkdir(parents=True, exist_ok=True)
            (fake_nl / "private" / "var" / "folders" / "zz" / "T" / "work").mkdir(
                parents=True, exist_ok=True
            )
            for script, fn_name, arg in [
                (RUN_LAB_SH, "validate_base_tmp_dir", SSV_TMP),
                (RUN_LAB_SH, "validate_base_tmp_dir", SSV_VAR),
                (RUN_LAB_SH, "safe_to_remove_local_work", f"{SSV_TMP}/work"),
                (RUN_LAB_SH, "safe_to_remove_local_work", f"{SSV_VAR}/folders/zz/T/work"),
                (NAS_REHEARSAL_SH, "validate_base_tmp_dir", SSV_TMP),
                (NAS_REHEARSAL_SH, "validate_base_tmp_dir", SSV_VAR),
                (NAS_REHEARSAL_SH, "safe_to_remove_local_work", f"{SSV_TMP}/work"),
                (NAS_REHEARSAL_SH, "safe_to_remove_local_work", f"{SSV_VAR}/folders/zz/T/work"),
                (DEMO_ENV_SH, "validate_base_tmp_dir", SSV_TMP),
                (DEMO_ENV_SH, "validate_base_tmp_dir", SSV_VAR),
                (DEMO_ENV_SH, "validate_demo_dir", f"{SSV_TMP}/demo"),
                (DEMO_ENV_SH, "validate_demo_dir", f"{SSV_VAR}/folders/zz/T/demo"),
                (DEMO_ENV_SH, "mkdir_0700_verified", f"{SSV_TMP}/demo/bin"),
                (DEMO_ENV_SH, "mkdir_0700_verified", f"{SSV_VAR}/folders/zz/T/demo/bin"),
            ]:
                r = TestWave1CDarwinSSVAndHeredocShellCheck._call_fn(
                    script, fn_name, arg, env_nl
                )
                assert r.returncode != 0, (
                    f"Trailing newline should reject {script.name} {fn_name}({arg!r})"
                )
            r_ca_tmp = _run(
                [BASH_BIN, str(INIT_MLDSA_CA_SH), f"{SSV_TMP}/ca-out"],
                env=env_nl,
                cwd=REPO_ROOT,
            )
            assert r_ca_tmp.returncode != 0, (
                "Trailing newline should reject INIT_MLDSA_CA_SH on SSV_TMP"
            )
            r_ca_var = _run(
                [BASH_BIN, str(INIT_MLDSA_CA_SH), f"{SSV_VAR}/folders/zz/ca-out"],
                env=env_nl,
                cwd=REPO_ROOT,
            )
            assert r_ca_var.returncode != 0, (
                "Trailing newline should reject INIT_MLDSA_CA_SH on SSV_VAR"
            )
