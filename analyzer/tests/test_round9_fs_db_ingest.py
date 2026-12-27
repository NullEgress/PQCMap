"""Round 9 adversarial gate tests for R8C-P1-01 (fs.py) and R8C-P1-02 (db.py)."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

import pqcmap_cbom
from pqcmap_cbom import db as db_mod
from pqcmap_cbom.cli import main as cli_main
from pqcmap_cbom.db import _reject_non_local_db_target, connect
from pqcmap_cbom.fs import open_regular_file_nofollow, read_bounded_regular_file
from pqcmap_cbom.ingest_cbom import ingest_cbom_file
from pqcmap_cbom.ingest_wire import ingest_wire_file
from pqcmap_cbom.inventory import load_inventory_file


def _valid_wire_record() -> dict:
    return {
        "schema_version": "pqcmap.scan.v1",
        "scan_id": "r9-fs-scan",
        "scanned_at": "2026-04-12T00:00:00Z",
        "scanner_version": pqcmap_cbom.__version__,
        "endpoint_key": "tls://ok.lab:443",
        "target": {
            "host": "ok.lab",
            "resolved_ip": "10.0.0.10",
            "port": 443,
            "sni": "ok.lab",
            "protocol": "tls",
        },
        "pass1_classical": {
            "status": "ok",
            "duration_ms": 5,
            "tls": {
                "version": "TLS 1.3",
                "cipher_suite": "TLS_AES_256_GCM_SHA384",
                "curve_id": "X25519",
                "chain_verified": True,
            },
        },
        "certificates": [],
        "grading": {
            "kex_grade": "CLASSICAL_STRONG",
            "auth_grade": "CLASSICAL_STRONG",
            "chain_auth_grade": "CLASSICAL_STRONG",
            "pqc_readiness": "NONE",
            "cnsa2_compliant": False,
            "cnsa2_gaps": ["requires CNSA 2.0 KEX"],
            "middlebox_status": "none",
        },
    }


def _valid_cbom_doc() -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "test-cbom"}]},
        },
        "components": [],
    }


def _valid_inventory_yaml() -> str:
    return (
        "services:\n"
        "  - name: ok-svc\n"
        "    endpoint_pattern: 'tls://ok.lab:443'\n"
        "    exposure: internal\n"
        "    system_type: nss\n"
        "    data_retention_years: 10\n"
        "    migration_years: 2\n"
        "    criticality: high\n"
    )


def test_r8c_p1_01_open_and_read_reject_symlink_ancestors_trailing_sep_and_fifo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R8C-P1-01: reject symlinked ancestor dirs, link/.., trailing sep, and FIFO."""
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_sub = outside / "sub"
    outside_sub.mkdir()
    outside_file = outside / "file.txt"
    outside_file.write_text("outside-secret\n", encoding="utf-8")
    outside_sub_file = outside_sub / "file.txt"
    outside_sub_file.write_text("outside-sub-secret\n", encoding="utf-8")

    work = tmp_path / "work"
    work.mkdir()
    real_dir = work / "real"
    real_dir.mkdir()
    sibling = work / "sibling.txt"
    sibling.write_text("physical-sibling\n", encoding="utf-8")
    regular = work / "regular.txt"
    regular.write_text("regular-ok\n", encoding="utf-8")

    link_dir = work / "link"
    os.symlink(outside, link_dir)
    leaf_link = work / "leaf_link.txt"
    os.symlink(outside_file, leaf_link)
    fifo = work / "evil.fifo"
    os.mkfifo(fifo)

    symlink_cases = [
        str(link_dir / "file.txt"),
        str(link_dir / "sub" / "file.txt"),
        f"{link_dir}/../sibling.txt",
        Path(f"{link_dir}/../sibling.txt"),
        str(leaf_link),
    ]
    for bad in symlink_cases:
        with pytest.raises(OSError):
            open_regular_file_nofollow(bad, "test", binary=True)
        with pytest.raises(OSError):
            open_regular_file_nofollow(bad, "test", binary=False)
        with pytest.raises(OSError):
            read_bounded_regular_file(bad, 4096, "test")

    invalid_path_cases = [
        f"{regular}/",
        f"{regular}\\",
        "",
        f"{regular}\x00extra",
        str(work),
        f"{work}/.",
        f"{work}/..",
    ]
    for bad in invalid_path_cases:
        with pytest.raises(ValueError):
            open_regular_file_nofollow(bad, "test", binary=True)
        with pytest.raises(ValueError):
            read_bounded_regular_file(bad, 4096, "test")

    t0 = time.monotonic()
    with pytest.raises(ValueError):
        open_regular_file_nofollow(fifo, "test", binary=True)
    assert (time.monotonic() - t0) < 0.5

    t1 = time.monotonic()
    with pytest.raises(ValueError):
        read_bounded_regular_file(fifo, 4096, "test")
    assert (time.monotonic() - t1) < 0.5

    # Legitimate regular file and physical work/real/../sibling must succeed (abs & rel).
    with open_regular_file_nofollow(regular, "test", binary=False) as fh:
        assert fh.read() == "regular-ok\n"
    assert read_bounded_regular_file(regular, 4096, "test") == b"regular-ok\n"

    phys_dotdot_str = f"{real_dir}/../sibling.txt"
    phys_dotdot_path = Path(phys_dotdot_str)
    with open_regular_file_nofollow(phys_dotdot_str, "test", binary=False) as fh:
        assert fh.read() == "physical-sibling\n"
    assert read_bounded_regular_file(phys_dotdot_path, 4096, "test") == b"physical-sibling\n"

    monkeypatch.chdir(tmp_path)
    assert read_bounded_regular_file("work/real/../sibling.txt", 4096, "test") == (
        b"physical-sibling\n"
    )
    with pytest.raises(OSError):
        read_bounded_regular_file("work/link/../sibling.txt", 4096, "test")
    with pytest.raises(OSError):
        read_bounded_regular_file("work/link/file.txt", 4096, "test")
    with pytest.raises(OSError):
        read_bounded_regular_file("work/link/sub/file.txt", 4096, "test")
    with pytest.raises(ValueError):
        read_bounded_regular_file("work/regular.txt/", 4096, "test")


def test_r8c_p1_01_read_callers_inherit_ancestor_symlink_and_fifo_protection(
    tmp_path: Path,
) -> None:
    """R8C-P1-01: ingest-wire, ingest-cbom, and load-inventory reject symlink ancestors & FIFOs."""
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_sub = outside / "sub"
    outside_sub.mkdir()

    wire_payload = json.dumps(_valid_wire_record()) + "\n"
    cbom_payload = json.dumps(_valid_cbom_doc())
    inv_payload = _valid_inventory_yaml()

    for base in (outside, outside_sub):
        (base / "wire.jsonl").write_text(wire_payload, encoding="utf-8")
        (base / "cbom.json").write_text(cbom_payload, encoding="utf-8")
        (base / "inv.yaml").write_text(inv_payload, encoding="utf-8")

    work = tmp_path / "work"
    work.mkdir()
    real_dir = work / "real"
    real_dir.mkdir()
    link_dir = work / "link"
    os.symlink(outside, link_dir)

    (work / "wire.jsonl").write_text(wire_payload, encoding="utf-8")
    (work / "cbom.json").write_text(cbom_payload, encoding="utf-8")
    (work / "inv.yaml").write_text(inv_payload, encoding="utf-8")
    fifo = work / "input.fifo"
    os.mkfifo(fifo)

    con = connect(":memory:")
    try:
        for bad_wire in (
            str(link_dir / "wire.jsonl"),
            str(link_dir / "sub" / "wire.jsonl"),
            f"{link_dir}/../wire.jsonl",
        ):
            with pytest.raises(OSError):
                ingest_wire_file(con, bad_wire)
            assert cli_main(["--db", ":memory:", "ingest-wire", bad_wire]) == 1

        t0 = time.monotonic()
        with pytest.raises(ValueError):
            ingest_wire_file(con, fifo)
        assert (time.monotonic() - t0) < 0.5
        assert cli_main(["--db", ":memory:", "ingest-wire", str(fifo)]) == 1

        # Physical real/../wire.jsonl succeeds.
        sid, count = ingest_wire_file(con, f"{real_dir}/../wire.jsonl")
        assert sid == "r9-fs-scan" and count == 1

        for bad_cbom in (
            str(link_dir / "cbom.json"),
            str(link_dir / "sub" / "cbom.json"),
            f"{link_dir}/../cbom.json",
        ):
            with pytest.raises(OSError):
                ingest_cbom_file(con, bad_cbom)
            assert cli_main(["--db", ":memory:", "ingest-cbom", bad_cbom]) == 1

        t1 = time.monotonic()
        with pytest.raises(ValueError):
            ingest_cbom_file(con, fifo)
        assert (time.monotonic() - t1) < 0.5
        assert cli_main(["--db", ":memory:", "ingest-cbom", str(fifo)]) == 1

        imp_id, assets = ingest_cbom_file(con, f"{real_dir}/../cbom.json")
        assert imp_id.startswith("cbom-") and assets == 0

        for bad_inv in (
            str(link_dir / "inv.yaml"),
            str(link_dir / "sub" / "inv.yaml"),
            f"{link_dir}/../inv.yaml",
        ):
            with pytest.raises(OSError):
                load_inventory_file(con, bad_inv)
            assert cli_main(["--db", ":memory:", "load-inventory", bad_inv]) == 1

        with pytest.raises(ValueError):
            load_inventory_file(con, f"{work / 'inv.yaml'}/")
        assert cli_main(["--db", ":memory:", "load-inventory", f"{work / 'inv.yaml'}/"]) == 1

        t2 = time.monotonic()
        with pytest.raises(ValueError):
            load_inventory_file(con, fifo)
        assert (time.monotonic() - t2) < 0.5
        assert cli_main(["--db", ":memory:", "load-inventory", str(fifo)]) == 1

        loaded = load_inventory_file(con, f"{real_dir}/../inv.yaml")
        assert loaded == 1
    finally:
        con.close()


def test_r8c_p1_02_duckdb_local_path_allowlist_and_zero_cwd_pollution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R8C-P1-02: reject extension schemes, control chars, and BOM with zero CWD side effects."""
    cwd_dir = tmp_path / "clean_cwd"
    cwd_dir.mkdir()
    monkeypatch.chdir(cwd_dir)

    bad_targets = [
        "sqlite_scanner:/tmp/t.db",
        "my_ext://bucket/a.duckdb",
        "postgres_scanner:dbname=foo",
        "_ext:foo/bar.duckdb",
        "123:foo/bar.duckdb",
        "\ufeff:memory:",
        " :memory:",
        ":memory: ",
        ":temp:",
        "file:///tmp/escape.duckdb",
        "bad\npath.duckdb",
        "bad\x00path.duckdb",
        "bad\x1fpath.duckdb",
        "bad\x7fpath.duckdb",
        "",
        "   ",
    ]
    for bad in bad_targets:
        t0 = time.monotonic()
        with pytest.raises(ValueError):
            connect(bad)
        assert (time.monotonic() - t0) < 0.5, bad

        t1 = time.monotonic()
        assert cli_main(["--db", bad, "gate", "--fail-on", "CRITICAL"]) == 1, bad
        assert (time.monotonic() - t1) < 0.5, bad

    assert list(cwd_dir.iterdir()) == []

    # Exact ':memory:' and legitimate local paths continue to work.
    mem_con = connect(":memory:")
    mem_con.close()
    assert list(cwd_dir.iterdir()) == []

    local_db = tmp_path / "nested" / "state.duckdb"
    local_con = connect(local_db)
    local_con.close()
    assert local_db.is_file()


def test_r8c_p1_02_windows_drive_prefix_rules(monkeypatch: pytest.MonkeyPatch) -> None:
    """R8C-P1-02: on nt, permit only exact [A-Za-z]:[/\\] without extra colons."""
    monkeypatch.setattr(db_mod.os, "name", "nt")
    _reject_non_local_db_target(r"C:\data\pqcmap.duckdb")
    _reject_non_local_db_target("D:/data/pqcmap.duckdb")

    for bad in (
        r"C:\data\pqcmap.duckdb:ads",
        "C:/data/a:b.duckdb",
        "C:relative.duckdb",
        "sqlite_scanner:/tmp/t.db",
        "_ext:foo/bar.duckdb",
        "123:foo/bar.duckdb",
        "\ufeff:memory:",
    ):
        with pytest.raises(ValueError):
            _reject_non_local_db_target(bad)
