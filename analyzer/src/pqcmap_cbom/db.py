"""DuckDB schema, safe transaction helper, and connection management for PQCMap."""

from __future__ import annotations

import contextlib
import errno
import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import duckdb

from pqcmap_cbom.fs import open_parent_dir_nofollow, split_target_path

_CTRL_OR_BOM_RE = re.compile(r"[\x00-\x1f\x7f\ufeff]")
_PRE_SEP_COLON_RE = re.compile(r"\A[^/\\]*:")
_WIN_DRIVE_RE = re.compile(r"\A[A-Za-z]:[/\\]", re.ASCII)
_DUCKDB_CONNECT_CONFIG: dict[str, bool] = {
    "autoinstall_known_extensions": False,
    "autoload_known_extensions": False,
}
_TMP_DIR_OPEN_FLAGS: int = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
)

TABLES_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    scanned_at TEXT NOT NULL,
    scanner_version TEXT NOT NULL,
    source_file TEXT NOT NULL,
    ingested_at TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    redacted BOOLEAN DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS wire_observations (
    scan_id TEXT NOT NULL,
    endpoint_key TEXT NOT NULL,
    host TEXT NOT NULL,
    resolved_ip TEXT,
    port INTEGER NOT NULL,
    sni TEXT,
    protocol TEXT NOT NULL,
    pass1_status TEXT NOT NULL,
    pass1_duration_ms BIGINT,
    tls_version TEXT,
    tls_cipher TEXT,
    pass1_kex TEXT,
    pass2_executed BOOLEAN NOT NULL,
    pass2_status TEXT,
    pass2_duration_ms BIGINT,
    pass2_kex TEXT,
    cnsa2_kex_supported BOOLEAN NOT NULL,
    client_hello_bytes INTEGER,
    control_probe_status TEXT,
    middlebox_verdict TEXT,
    downgrade_detected BOOLEAN NOT NULL,
    ssh_banner TEXT,
    ssh_host_key_algo TEXT,
    ssh_host_key_sha256 TEXT,
    kex_grade TEXT NOT NULL,
    auth_grade TEXT NOT NULL,
    chain_auth_grade TEXT NOT NULL,
    pqc_readiness TEXT NOT NULL,
    cnsa2_compliant BOOLEAN NOT NULL,
    cnsa2_gaps_json TEXT NOT NULL,
    raw_record_json TEXT NOT NULL,
    chain_verified BOOLEAN,
    chain_diagnostics_json VARCHAR,
    quic_info_json VARCHAR,
    nist_kex_status TEXT,
    nist_auth_status TEXT,
    nist_chain_auth_status TEXT,
    nist_overall_status TEXT,
    nist_disallow_after TEXT,
    nist_hybrid_exception BOOLEAN,
    nist_as_of TEXT,
    nist_policy_source TEXT,
    PRIMARY KEY (scan_id, endpoint_key)
);

CREATE TABLE IF NOT EXISTS cert_chain_entries (
    scan_id TEXT NOT NULL,
    endpoint_key TEXT NOT NULL,
    position INTEGER NOT NULL,
    der_bytes INTEGER,
    sha256 TEXT NOT NULL,
    spki_sha256 TEXT NOT NULL,
    subject TEXT NOT NULL,
    issuer TEXT NOT NULL,
    sans_json TEXT NOT NULL,
    serial_hex TEXT NOT NULL,
    not_before TEXT NOT NULL,
    not_after TEXT NOT NULL,
    pubkey_algo TEXT NOT NULL,
    pubkey_bits INTEGER,
    pubkey_param TEXT,
    pubkey_oid TEXT,
    sig_algo TEXT NOT NULL,
    sig_oid TEXT,
    is_ca BOOLEAN NOT NULL,
    is_self_signed BOOLEAN NOT NULL,
    key_usage_json VARCHAR,
    eku_json VARCHAR,
    PRIMARY KEY (scan_id, endpoint_key, position)
);

CREATE TABLE IF NOT EXISTS cbom_imports (
    import_id TEXT PRIMARY KEY,
    source_tool TEXT NOT NULL,
    spec_version TEXT NOT NULL,
    source_path TEXT NOT NULL,
    image_or_target TEXT,
    imported_at TEXT NOT NULL,
    dependencies_json TEXT
);

CREATE TABLE IF NOT EXISTS cbom_assets (
    import_id TEXT NOT NULL,
    bom_ref TEXT NOT NULL,
    name TEXT NOT NULL,
    asset_type TEXT NOT NULL,
    oid TEXT,
    primitive TEXT,
    parameter_set TEXT,
    key_size INTEGER,
    cert_sha256 TEXT,
    spki_sha256 TEXT,
    subject_name TEXT,
    issuer_name TEXT,
    serial_hex TEXT,
    protocol_type TEXT,
    protocol_version TEXT,
    locations_json TEXT NOT NULL,
    raw_component_json TEXT NOT NULL,
    is_ca BOOLEAN DEFAULT FALSE,
    key_usage_json VARCHAR,
    eku_json VARCHAR,
    PRIMARY KEY (import_id, bom_ref)
);

CREATE TABLE IF NOT EXISTS service_inventory (
    service_name TEXT PRIMARY KEY,
    endpoint_pattern TEXT,
    host_pattern TEXT,
    owner TEXT,
    image_ref TEXT,
    repo_path TEXT,
    exposure TEXT NOT NULL,
    system_type TEXT NOT NULL,
    data_retention_years INTEGER NOT NULL,
    migration_years INTEGER NOT NULL,
    criticality TEXT NOT NULL,
    notes TEXT,
    priority_order INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS ast_findings (
    ast_scan_id TEXT NOT NULL,
    repo_path TEXT NOT NULL,
    service_name TEXT,
    language TEXT NOT NULL,
    file_path TEXT NOT NULL,
    line_number INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    cwe TEXT,
    crypto_primitive TEXT NOT NULL,
    symbol TEXT NOT NULL,
    snippet TEXT NOT NULL,
    call_chain_json TEXT NOT NULL,
    pqc_impact TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    PRIMARY KEY (ast_scan_id, file_path, line_number, rule_id)
);

CREATE TABLE IF NOT EXISTS correlations (
    run_id TEXT NOT NULL,
    scan_id TEXT NOT NULL,
    endpoint_key TEXT,
    service_name TEXT,
    import_id TEXT,
    cbom_bom_ref TEXT,
    match_tier TEXT NOT NULL,
    match_confidence TEXT NOT NULL,
    match_reason TEXT NOT NULL,
    status TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS risk_assessments (
    run_id TEXT NOT NULL,
    scan_id TEXT NOT NULL,
    endpoint_key TEXT NOT NULL,
    service_name TEXT,
    hndl_tier TEXT NOT NULL,
    hndl_score INTEGER NOT NULL,
    mosca_x_years INTEGER NOT NULL,
    mosca_y_years INTEGER NOT NULL,
    mosca_z_years INTEGER NOT NULL,
    mosca_exceeded BOOLEAN NOT NULL,
    regulatory_gates_json TEXT NOT NULL,
    rationale_json TEXT NOT NULL,
    assessed_at TEXT NOT NULL,
    nist_status TEXT,
    nist_disallow_after TEXT,
    PRIMARY KEY (run_id, scan_id, endpoint_key)
);
"""

VIEWS_SQL = """
CREATE OR REPLACE VIEW v_latest_wire AS
SELECT w.*
FROM wire_observations w
JOIN (
    SELECT scan_id FROM scans
    ORDER BY TRY_CAST(scanned_at AS TIMESTAMPTZ) DESC,
             TRY_CAST(ingested_at AS TIMESTAMPTZ) DESC,
             scan_id DESC
    LIMIT 1
) latest ON w.scan_id = latest.scan_id;

CREATE OR REPLACE VIEW v_shadow_wire_crypto AS
SELECT * FROM correlations WHERE status = 'shadow_wire_crypto';

CREATE OR REPLACE VIEW v_dormant_disk_crypto AS
SELECT * FROM correlations WHERE status = 'dormant_disk_crypto';

CREATE OR REPLACE VIEW v_hndl_priority_queue AS
SELECT r.*, w.protocol, w.pqc_readiness, w.kex_grade, w.chain_auth_grade, w.middlebox_verdict,
       w.nist_overall_status, w.nist_disallow_after AS wire_nist_disallow_after,
       w.nist_hybrid_exception
FROM risk_assessments r
JOIN wire_observations w
  ON r.scan_id = w.scan_id AND r.endpoint_key = w.endpoint_key
ORDER BY r.hndl_score DESC, r.endpoint_key ASC;
"""

SCHEMA_SQL = f"{TABLES_SQL}\n{VIEWS_SQL}"


@contextmanager
def transaction(con: duckdb.DuckDBPyConnection) -> Iterator[None]:
    """Execute a DuckDB transaction, safely rolling back without masking BaseException."""
    con.execute("BEGIN TRANSACTION")
    try:
        yield
        con.execute("COMMIT")
    except BaseException:
        with contextlib.suppress(duckdb.Error):
            con.execute("ROLLBACK")
        raise


def _reject_non_local_db_target(raw: str) -> None:
    """Enforce a closed positive allowlist: pure local filesystem path (not ':...' or scheme)."""
    if not raw or _CTRL_OR_BOM_RE.search(raw):
        raise ValueError(
            "database path cannot be empty or contain control characters or Unicode BOM"
        )
    if not raw.strip() or raw != raw.strip():
        raise ValueError(
            f"database path {raw!r} must not be blank or have leading/trailing whitespace"
        )
    if _PRE_SEP_COLON_RE.match(raw):
        if os.name == "nt" and _WIN_DRIVE_RE.match(raw):
            if ":" in raw[2:]:
                raise ValueError(
                    f"database path {raw!r} must not contain additional ':' characters"
                )
            return
        raise ValueError(
            f"database path {raw!r} must be exact ':memory:' or a local filesystem path, "
            "not a URI or extension scheme"
        )


def _probe_db_target_nofollow(parent_fd: int, filename: str) -> None:
    """Verify an existing DB/WAL entry in parent_fd is a non-symlink regular file."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(filename, flags, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"database path {filename!r} must be a regular file")
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def _probe_db_tmp_dir_nofollow(parent_fd: int, tmp_name: str) -> None:
    """Verify an existing DuckDB '<db>.tmp' spill entry is a real non-symlink directory."""
    try:
        st = os.lstat(tmp_name, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise OSError(
            errno.ELOOP,
            f"refusing to use symlink database spill directory {tmp_name!r}",
            tmp_name,
        )
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"database temporary path {tmp_name!r} must be a directory")
    try:
        fd = os.open(tmp_name, _TMP_DIR_OPEN_FLAGS, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            raise ValueError(f"database temporary path {tmp_name!r} must be a directory")
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def connect(db_path: str | Path = ":memory:") -> duckdb.DuckDBPyConnection:
    """Open a DuckDB connection and ensure all PQCMap tables and views exist."""
    target = os.fspath(db_path)
    if target != ":memory:":
        _reject_non_local_db_target(target)
        expanded = os.path.expanduser(target)
        _reject_non_local_db_target(expanded)
        parent_raw, base_name = split_target_path(expanded, "database")
        parent_fd = open_parent_dir_nofollow(parent_raw, create=True)
        try:
            _probe_db_target_nofollow(parent_fd, base_name)
            _probe_db_target_nofollow(parent_fd, f"{base_name}.wal")
            _probe_db_tmp_dir_nofollow(parent_fd, f"{base_name}.tmp")
        finally:
            with contextlib.suppress(OSError):
                os.close(parent_fd)
        target = os.path.abspath(expanded)
    con = duckdb.connect(target, config=_DUCKDB_CONNECT_CONFIG)
    try:
        migrations: dict[str, tuple[tuple[str, str], ...]] = {
            "service_inventory": (("priority_order", "INTEGER DEFAULT 0"),),
            "scans": (("redacted", "BOOLEAN DEFAULT FALSE"),),
            "cbom_imports": (("dependencies_json", "TEXT"),),
            "wire_observations": (
                ("chain_verified", "BOOLEAN"),
                ("chain_diagnostics_json", "VARCHAR"),
                ("quic_info_json", "VARCHAR"),
                ("nist_kex_status", "TEXT"),
                ("nist_auth_status", "TEXT"),
                ("nist_chain_auth_status", "TEXT"),
                ("nist_overall_status", "TEXT"),
                ("nist_disallow_after", "TEXT"),
                ("nist_hybrid_exception", "BOOLEAN"),
                ("nist_as_of", "TEXT"),
                ("nist_policy_source", "TEXT"),
            ),
            "cert_chain_entries": (
                ("key_usage_json", "VARCHAR"),
                ("eku_json", "VARCHAR"),
            ),
            "cbom_assets": (
                ("is_ca", "BOOLEAN DEFAULT FALSE"),
                ("key_usage_json", "VARCHAR"),
                ("eku_json", "VARCHAR"),
            ),
            "risk_assessments": (
                ("nist_status", "TEXT"),
                ("nist_disallow_after", "TEXT"),
            ),
        }
        with transaction(con):
            con.execute(TABLES_SQL)
            for table_name, cols in migrations.items():
                existing = {
                    row[1] for row in con.execute(f"PRAGMA table_info('{table_name}')").fetchall()
                }
                for col_name, col_type in cols:
                    if col_name not in existing:
                        con.execute(
                            f"ALTER TABLE {table_name} ADD COLUMN IF NOT EXISTS "
                            f"{col_name} {col_type}"
                        )
            con.execute(VIEWS_SQL)
    except BaseException:
        con.close()
        raise
    return con


def resolve_scan_id(con: duckdb.DuckDBPyConnection, scan_id: str | None) -> str:
    """Return explicit scan_id or resolve the most recently scanned snapshot."""
    if scan_id is not None:
        if not isinstance(scan_id, str):
            raise ValueError("scan_id must be a string")
        cleaned = scan_id.strip()
        if not cleaned:
            raise ValueError("scan_id cannot be blank")
        row = con.execute("SELECT scan_id FROM scans WHERE scan_id = ?", [cleaned]).fetchone()
        if row is None:
            raise ValueError(f"scan_id not found in DuckDB: {cleaned}")
        return str(row[0])
    row = con.execute(
        """
        SELECT scan_id FROM scans
        ORDER BY TRY_CAST(scanned_at AS TIMESTAMPTZ) DESC,
                 TRY_CAST(ingested_at AS TIMESTAMPTZ) DESC,
                 scan_id DESC
        LIMIT 1
        """
    ).fetchone()
    if row is None:
        raise ValueError("no scans ingested in DuckDB")
    return str(row[0])
