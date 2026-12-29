#!/usr/bin/env bash
# PQCMap Isolated Air-Gapped Lab Dispatcher
# Enforces air-gapped lab hygiene: internal:true network, COMPOSE_PARALLEL_LIMIT=4,
# pinned SHA-256 digests, isolated per-run workspace, idempotent EXIT cleanup.
# Usage:
#   ./scripts/run-pqcmap-lab.sh telemetry [--local]
#   ./scripts/run-pqcmap-lab.sh up --local
# Optional env:
#   PQCMAP_REMOTE_HOST=user@lab-host.example   Run ephemerally on a remote Docker host over SSH (fails closed if unreachable)
#   PQCMAP_REMOTE_WORK_ROOT=/abs/path          Optional remote staging base dir (default: remote $HOME/.cache/pqcmap-lab)
#   GO_BIN=/path/to/go1.27                     Explicit Go 1.27+ binary path

set -euo pipefail
umask 077
export GOTOOLCHAIN=local

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAB_DIR="$REPO_ROOT/lab"
TEL_DIR="$LAB_DIR/telemetry"
ALPINE_IMG="alpine@sha256:2dea97a48e36f00d50cb2bb9dda99384da355affd1e2041e85dcf20321d9cc83"
THEIA_IMG="ghcr.io/cbomkit/cbomkit-theia@sha256:97ccaa5c0dea08a324b873b9a1bbbe3e639e3fa47e8c163e9292b70faed54314"

ssh_quote() {
  printf '%q' "$1"
}

build_ssh_cmd() {
  local out=""
  local part
  for part in "$@"; do
    if [ -n "$out" ]; then
      out+=" "
    fi
    out+="$(ssh_quote "$part")"
  done
  printf '%s' "$out"
}

is_verified_darwin_ssv_link() {
  local path="$1"
  local ssv_name expected_rel expected_abs raw_target link_target
  case "$path" in
    /tmp) ssv_name="tmp" ;;
    /var) ssv_name="var" ;;
    *) return 1 ;;
  esac
  if [ "$(uname -s 2>/dev/null || true)" != "Darwin" ]; then
    return 1
  fi
  if [ ! -L "$path" ]; then
    return 1
  fi
  if [ "$(stat -f '%u' "$path" 2>/dev/null || true)" != "0" ]; then
    return 1
  fi
  expected_rel="private/$ssv_name"
  expected_abs="/private/$ssv_name"
  if ! raw_target="$(readlink "$path" 2>/dev/null && printf 'x')"; then
    return 1
  fi
  if [[ "$raw_target" != *$'\nx' ]]; then
    return 1
  fi
  link_target="${raw_target%$'\nx'}"
  if [ "$link_target" != "$expected_rel" ] && [ "$link_target" != "$expected_abs" ]; then
    return 1
  fi
  if [ -L "/private" ] || [ ! -d "/private" ]; then
    return 1
  fi
  if [ "$(stat -f '%u' "/private" 2>/dev/null || true)" != "0" ]; then
    return 1
  fi
  if [ -L "$expected_abs" ] || [ ! -d "$expected_abs" ]; then
    return 1
  fi
  if [ "$(stat -f '%u' "$expected_abs" 2>/dev/null || true)" != "0" ]; then
    return 1
  fi
  return 0
}

validate_base_tmp_dir() {
  local raw_base="$1"
  if [ -z "$raw_base" ] || [[ "$raw_base" == *$'\n'* || "$raw_base" == *$'\r'* ]]; then
    echo "error: unsafe temp directory '$raw_base'" >&2
    exit 1
  fi
  if [[ "$raw_base" != /* ]] || [[ "$raw_base" == *//* ]]; then
    echo "error: temp directory '$raw_base' must be a clean absolute path without '//'" >&2
    exit 1
  fi
  local norm_base="$raw_base"
  while [[ "$norm_base" == */ && "$norm_base" != "/" ]]; do
    norm_base="${norm_base%/}"
  done
  if [ "$norm_base" = "/" ]; then
    echo "error: refusing '/' as temp directory" >&2
    exit 1
  fi
  local cur="" seg
  local -a segments=()
  IFS='/' read -r -a segments <<< "${norm_base#/}"
  if [ "${#segments[@]}" -eq 0 ]; then
    echo "error: unsafe temp directory '$raw_base'" >&2
    exit 1
  fi
  for seg in "${segments[@]}"; do
    if [ -z "$seg" ] || [ "$seg" = "." ] || [ "$seg" = ".." ]; then
      echo "error: unsafe segment '$seg' in temp directory '$raw_base'" >&2
      exit 1
    fi
    cur="$cur/$seg"
    if { [ -L "$cur" ] && ! is_verified_darwin_ssv_link "$cur"; } || [ ! -d "$cur" ]; then
      echo "error: unsafe temp directory ancestor '$cur' (symlink or non-dir)" >&2
      exit 1
    fi
  done
}

safe_to_remove_local_work() {
  local target="$1"
  if [ -z "$target" ] || [[ "$target" != /* ]] || [ "$target" = "/" ] \
    || [[ "$target" == */ ]] || [[ "$target" == *//* ]] \
    || [[ "$target" == *$'\n'* || "$target" == *$'\r'* ]]; then
    return 1
  fi
  if [ -L "$target" ]; then
    return 1
  fi
  local cur="" seg
  local -a segments=()
  IFS='/' read -r -a segments <<< "${target#/}"
  if [ "${#segments[@]}" -eq 0 ]; then
    return 1
  fi
  for seg in "${segments[@]}"; do
    if [ -z "$seg" ] || [ "$seg" = "." ] || [ "$seg" = ".." ]; then
      return 1
    fi
    cur="$cur/$seg"
    if [ ! -d "$cur" ] || { [ -L "$cur" ] && ! is_verified_darwin_ssv_link "$cur"; }; then
      return 1
    fi
  done
  if [ ! -d "$target" ] || [ -L "$target" ] || [ ! -O "$target" ]; then
    return 1
  fi
  return 0
}

validate_remote_work_path() {
  local target="$1"
  if [[ ! "$target" =~ ^/[a-zA-Z0-9/_.-]+/pqcmap-lab\.[a-zA-Z0-9]{6}$ ]] \
    || [[ "$target" == *..* ]] \
    || [[ "$target" == *//* ]] \
    || [[ "$target" == */./* ]] \
    || [[ "$target" == */. ]] \
    || [[ "$target" == *$'\n'* || "$target" == *$'\r'* ]]; then
    return 1
  fi
  return 0
}

emit_safe_to_remove_remote_work() {
  cat <<'SAFE_REMOTE_WORK_SH'
safe_to_remove_remote_work() {
  local target="$1"
  if [ -z "$target" ] || [[ "$target" != /* ]] || [ "$target" = "/" ] \
    || [[ "$target" == */ ]] || [[ "$target" == *//* ]] \
    || [[ "$target" == *$'\n'* || "$target" == *$'\r'* ]]; then
    return 1
  fi
  if [ -L "$target" ]; then
    return 1
  fi
  local cur="" seg
  local -a segments=()
  IFS='/' read -r -a segments <<< "${target#/}"
  if [ "${#segments[@]}" -eq 0 ]; then
    return 1
  fi
  for seg in "${segments[@]}"; do
    if [ -z "$seg" ] || [ "$seg" = "." ] || [ "$seg" = ".." ]; then
      return 1
    fi
    cur="$cur/$seg"
    if [ ! -d "$cur" ] || [ -L "$cur" ]; then
      return 1
    fi
  done
  if [ ! -d "$target" ] || [ -L "$target" ] || [ ! -O "$target" ]; then
    return 1
  fi
  return 0
}
SAFE_REMOTE_WORK_SH
}

verify_go_version() {
  local ver major minor
  if ! command -v "$GO_BIN" >/dev/null 2>&1 && [ ! -x "$GO_BIN" ]; then
    echo "error: Go binary '$GO_BIN' not found (install Go >= 1.27 or set GO_BIN)" >&2
    exit 1
  fi
  ver="$({ cd / && "$GO_BIN" version 2>/dev/null; } || true)"
  if ! [[ "$ver" =~ go([0-9]+)\.([0-9]+) ]]; then
    echo "error: unable to parse Go version from '$GO_BIN version': $ver" >&2
    exit 1
  fi
  major="${BASH_REMATCH[1]}"
  minor="${BASH_REMATCH[2]}"
  if [ "$major" -lt 1 ] || { [ "$major" -eq 1 ] && [ "$minor" -lt 27 ]; }; then
    echo "error: Go >= 1.27 required (found: $ver); set GO_BIN to a Go 1.27+ toolchain (GOTOOLCHAIN=local enforced)" >&2
    exit 1
  fi
}

if [ -z "${GO_BIN:-}" ]; then
  GO_BIN="go"
  if command -v go >/dev/null 2>&1; then
    gopath="$({ cd / && go env GOPATH 2>/dev/null; } || true)"
    if [ -n "$gopath" ]; then
      for candidate in "$gopath"/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.*/bin/go; do
        if [ -x "$candidate" ]; then
          GO_BIN="$candidate"
          break
        fi
      done
    fi
  fi
fi

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 {telemetry|up} [--local]" >&2
  exit 1
fi
CMD="$1"
shift
case "$CMD" in
  telemetry|up) ;;
  *)
    echo "error: unknown command '$CMD' (expected telemetry|up)" >&2
    exit 1
    ;;
esac

USE_LOCAL=0
for arg in "$@"; do
  case "$arg" in
    --local) USE_LOCAL=1 ;;
    *)
      echo "error: unknown flag '$arg' (allowed: --local)" >&2
      exit 1
      ;;
  esac
done

REMOTE_HOST=""
REMOTE_WORK_ROOT="${PQCMAP_REMOTE_WORK_ROOT:-}"
REMOTE_MODE=0
if [ "$USE_LOCAL" -eq 0 ] && [ "${PQCMAP_REMOTE_HOST+x}" = "x" ]; then
  REMOTE_HOST="$PQCMAP_REMOTE_HOST"
  if [ -z "$REMOTE_HOST" ]; then
    echo "error: PQCMAP_REMOTE_HOST is set but empty; unset it or pass --local to run locally" >&2
    exit 1
  fi
  if [[ ! "$REMOTE_HOST" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]]; then
    echo "error: invalid PQCMAP_REMOTE_HOST '$REMOTE_HOST' (expected user@host)" >&2
    exit 1
  fi
  remote_user="${REMOTE_HOST%@*}"
  remote_host_part="${REMOTE_HOST#*@}"
  if [[ "$remote_user" == *..* || "$remote_host_part" == *..* || "$remote_user" == *- || "$remote_host_part" == *- ]]; then
    echo "error: invalid PQCMAP_REMOTE_HOST '$REMOTE_HOST' (must not contain '..' or trailing '-')" >&2
    exit 1
  fi
  if [ -n "$REMOTE_WORK_ROOT" ]; then
    if [[ ! "$REMOTE_WORK_ROOT" =~ ^/[a-zA-Z0-9/_.-]+$ ]] \
      || [[ "$REMOTE_WORK_ROOT" == *..* ]] \
      || [[ "$REMOTE_WORK_ROOT" == *//* ]] \
      || [[ "$REMOTE_WORK_ROOT" == */./* ]] \
      || [[ "$REMOTE_WORK_ROOT" == */. ]] \
      || [[ "$REMOTE_WORK_ROOT" == *$'\n'* || "$REMOTE_WORK_ROOT" == *$'\r'* ]] \
      || [ -z "${REMOTE_WORK_ROOT%/}" ]; then
      echo "error: invalid PQCMAP_REMOTE_WORK_ROOT '$REMOTE_WORK_ROOT' (expected safe absolute non-root path)" >&2
      exit 1
    fi
  fi
  if ! ssh -o BatchMode=yes -o ConnectTimeout=3 -- "$REMOTE_HOST" "$(build_ssh_cmd sh -c 'docker info >/dev/null 2>&1')" 2>/dev/null; then
    echo "error: remote Docker host '$REMOTE_HOST' unreachable or docker unavailable (refusing local fallback; pass --local explicitly)" >&2
    exit 1
  fi
  REMOTE_MODE=1
  echo "[pqcmap-lab] using remote Docker host: $REMOTE_HOST (ephemeral workspace)"
else
  echo "[pqcmap-lab] using local Docker daemon"
fi

export COMPOSE_PARALLEL_LIMIT=4
LAB_UID="$(id -u)"
LAB_GID="$(id -g)"
if [ "$LAB_UID" -eq 0 ] || [ "$LAB_GID" -eq 0 ]; then
  echo "error: refusing to run non-root lab containers with UID/GID 0" >&2
  exit 1
fi
export LAB_UID LAB_GID
PROJECT_NAME="pqcmap-lab-$(date -u +%Y%m%d%H%M%S)-$$"
export COMPOSE_PROJECT_NAME="$PROJECT_NAME"
NET_NAME="${PROJECT_NAME}_pqcmap_internal"
REMOTE_WORK=""
base_tmp="${TMPDIR:-/tmp}"
validate_base_tmp_dir "$base_tmp"
while [[ "$base_tmp" == */ && "$base_tmp" != "/" ]]; do
  base_tmp="${base_tmp%/}"
done
WORK_DIR="$(mktemp -d -- "$base_tmp/pqcmap-lab.XXXXXX")"
if [ -L "$WORK_DIR" ] || [ ! -d "$WORK_DIR" ] || [ ! -O "$WORK_DIR" ]; then
  echo "error: created local workspace '$WORK_DIR' failed ownership/symlink check" >&2
  exit 1
fi
GEN_DIR="$WORK_DIR/.generated"
RUN_TEL_DIR="$WORK_DIR/telemetry"
CLEANED=0
CORR_TMP=""

cleanup() {
  trap '' HUP INT TERM
  if [ "$CLEANED" -eq 1 ]; then
    return
  fi
  CLEANED=1
  if [ -n "$CORR_TMP" ]; then
    rm -f -- "$CORR_TMP" || true
    CORR_TMP=""
  fi
  echo "[pqcmap-lab] tearing down ephemeral Compose project: $PROJECT_NAME"
  if [ "$REMOTE_MODE" -eq 1 ]; then
    local remote_clean_cmd
    remote_clean_cmd="$(build_ssh_cmd bash -s -- "$PROJECT_NAME" "$REMOTE_WORK")"
    {
      emit_safe_to_remove_remote_work
      cat <<'CLEAN_SH'
PROJECT_NAME="$1"
REMOTE_WORK="$2"
while IFS= read -r cid; do
  if [ -n "$cid" ]; then docker rm -f "$cid" >/dev/null 2>&1 || true; fi
done < <(docker ps -aq --filter "label=com.docker.compose.project=${PROJECT_NAME}" 2>/dev/null || true)
if safe_to_remove_remote_work "$REMOTE_WORK"; then
  COMPOSE_PROJECT_NAME="$PROJECT_NAME" COMPOSE_PARALLEL_LIMIT=4 docker compose -p "$PROJECT_NAME" -f "$REMOTE_WORK/lab/docker-compose.yml" down -v --rmi local --remove-orphans >/dev/null 2>&1 || true
fi
while IFS= read -r img_id; do
  if [ -n "$img_id" ]; then docker image rm -f "$img_id" >/dev/null 2>&1 || true; fi
done < <(docker images -q --filter "reference=${PROJECT_NAME}-*:ephemeral" 2>/dev/null || true)
if safe_to_remove_remote_work "$REMOTE_WORK"; then
  rm -rf -- "$REMOTE_WORK"
fi
CLEAN_SH
    } | ssh -o BatchMode=yes -o ConnectTimeout=5 -- "$REMOTE_HOST" "$remote_clean_cmd" >/dev/null 2>&1 || true
  else
    while IFS= read -r cid; do
      if [ -n "$cid" ]; then docker rm -f "$cid" >/dev/null 2>&1 || true; fi
    done < <(docker ps -aq --filter "label=com.docker.compose.project=${PROJECT_NAME}" 2>/dev/null || true)
    if safe_to_remove_local_work "$WORK_DIR"; then
      docker compose -p "$PROJECT_NAME" -f "$WORK_DIR/docker-compose.yml" down -v --rmi local --remove-orphans >/dev/null 2>&1 || true
    fi
    while IFS= read -r img_id; do
      if [ -n "$img_id" ]; then docker image rm -f "$img_id" >/dev/null 2>&1 || true; fi
    done < <(docker images -q --filter "reference=${PROJECT_NAME}-*:ephemeral" 2>/dev/null || true)
  fi
  if safe_to_remove_local_work "$WORK_DIR"; then
    rm -rf -- "$WORK_DIR"
  fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

build_lab_artifacts() {
  verify_go_version
  mkdir -p -- "$GEN_DIR/bin" "$RUN_TEL_DIR"
  chmod 0700 -- "$GEN_DIR" "$GEN_DIR/bin" "$RUN_TEL_DIR"
  mkdir -p -- "$TEL_DIR"
  cp -r -- "$LAB_DIR/docker-compose.yml" "$LAB_DIR/docker-compose.baseline.yml" "$LAB_DIR/Dockerfile.openssh" "$LAB_DIR/Dockerfile.openssl-cnsa2" "$LAB_DIR/configs" "$WORK_DIR/"
  echo "[pqcmap-lab] building static Go 1.27 pqcmap, labpki, and labserver binaries..."
  (
    cd "$REPO_ROOT" &&
      CGO_ENABLED=0 GOTOOLCHAIN=local "$GO_BIN" build -trimpath -o "$GEN_DIR/bin/pqcmap" ./cmd/pqcmap &&
      CGO_ENABLED=0 GOTOOLCHAIN=local "$GO_BIN" build -trimpath -o "$GEN_DIR/bin/labpki" ./lab/simulators/cmd/labpki &&
      CGO_ENABLED=0 GOTOOLCHAIN=local "$GO_BIN" build -trimpath -o "$GEN_DIR/bin/labserver" ./lab/simulators/cmd/labserver
  )
  "$GEN_DIR/bin/labpki" --out "$GEN_DIR"
  if [ ! -d "$GEN_DIR/certs" ] || [ ! -d "$GEN_DIR/private" ] || [ ! -d "$GEN_DIR/ssh" ] || [ ! -s "$GEN_DIR/cbom/lab-mtls.cdx.json" ]; then
    echo "error: labpki did not create expected split directories (certs/, private/, ssh/) or cbom/lab-mtls.cdx.json under '$GEN_DIR'" >&2
    exit 1
  fi
  if [ -n "$(find "$WORK_DIR" -type l -print -quit)" ]; then
    echo "error: symlink detected inside staged lab workspace '$WORK_DIR'" >&2
    exit 1
  fi
}

summarize_and_analyze() {
  mkdir -p -- "$TEL_DIR"
  local PY="$REPO_ROOT/.venv/bin/python"
  local CLI="$REPO_ROOT/.venv/bin/pqcmap-cbom"
  local DB="$WORK_DIR/lab.duckdb"
  "$PY" - "$RUN_TEL_DIR" "$TEL_DIR" <<'PYEOF'
# BEGIN_TELEMETRY_STAGE
import contextlib
import os
import stat
import sys
from pathlib import Path

try:
    import fcntl as _fcntl
except ImportError:
    _fcntl = None

from pqcmap_cbom.fs import (
    open_parent_dir_nofollow,
    write_atomic_text,
)

# BEGIN_BRIDGE_IP_SANITIZER
from pqcmap_cbom.redact import sanitize_bridge_ips
# END_BRIDGE_IP_SANITIZER

EXPECTED = frozenset(
    {
        "lab_baseline.jsonl",
        "lab_migrated.jsonl",
        "lab_sweep_20x.jsonl",
        "theia_lab.cbom.json",
        "lab_mtls.cdx.json",
    }
)
JSONL_FILES = ("lab_baseline.jsonl", "lab_migrated.jsonl", "lab_sweep_20x.jsonl")
MAX_BYTES = 64 * 1024 * 1024
CHUNK_BYTES = 1024 * 1024


def main() -> None:
    src_dir = Path(sys.argv[1])
    dst_dir = Path(sys.argv[2])

    dst_fd = open_parent_dir_nofollow(dst_dir, create=False)
    os.close(dst_fd)

    nonblock = getattr(os, "O_NONBLOCK", 0)
    file_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | nonblock
        | getattr(os, "O_CLOEXEC", 0)
    )

    staged: dict[str, str] = {}
    src_dfd = open_parent_dir_nofollow(src_dir, create=False)
    try:
        entry_set = set(os.listdir(src_dfd))
        if entry_set != EXPECTED:
            missing = sorted(EXPECTED - entry_set)
            extra = sorted(entry_set - EXPECTED)
            raise ValueError(
                f"unexpected telemetry directory contents (missing={missing}, extra={extra})"
            )
        for name in sorted(EXPECTED):
            fd = os.open(name, file_flags, dir_fd=src_dfd)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise ValueError(f"refusing non-regular telemetry entry: {name}")
                if st.st_size > MAX_BYTES:
                    raise ValueError(
                        f"telemetry file {name} exceeds maximum size of {MAX_BYTES} bytes"
                    )
                if _fcntl is not None and nonblock:
                    cur_flags = _fcntl.fcntl(fd, _fcntl.F_GETFL)
                    if cur_flags & nonblock:
                        _fcntl.fcntl(fd, _fcntl.F_SETFL, cur_flags & ~nonblock)
                chunks: list[bytes] = []
                total = 0
                while True:
                    remaining = (MAX_BYTES + 1) - total
                    chunk = os.read(fd, min(CHUNK_BYTES, remaining))
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_BYTES:
                        raise ValueError(
                            f"telemetry file {name} exceeds maximum size of {MAX_BYTES} bytes"
                        )
                    chunks.append(chunk)
                staged[name] = b"".join(chunks).decode("utf-8")
            finally:
                with contextlib.suppress(OSError):
                    os.close(fd)
    finally:
        with contextlib.suppress(OSError):
            os.close(src_dfd)

    sanitized_jsonl, _ = sanitize_bridge_ips({name: staged[name] for name in JSONL_FILES})
    staged.update(sanitized_jsonl)

    for name in sorted(EXPECTED):
        write_atomic_text(dst_dir / name, staged[name], mode=0o644)


if __name__ == "__main__":
    main()
# END_TELEMETRY_STAGE
PYEOF
  echo "[pqcmap-lab] running offline Python/DuckDB CBOM correlation, AST, gate, export & dashboard..."
  "$CLI" --db "$DB" ingest-wire "$TEL_DIR/lab_baseline.jsonl"
  "$CLI" --db "$DB" ingest-wire "$TEL_DIR/lab_migrated.jsonl"
  "$CLI" --db "$DB" ingest-cbom "$TEL_DIR/theia_lab.cbom.json" --import-id lab-theia
  "$CLI" --db "$DB" ingest-cbom "$TEL_DIR/lab_mtls.cdx.json" --import-id lab-mtls-cdx
  "$CLI" --db "$DB" load-inventory "$LAB_DIR/inventory.yaml"
  "$CLI" --db "$DB" ast-scan "$REPO_ROOT/lab/simulators" --service hybrid-partial-proxy
  CORR_TMP="$(mktemp -- "$WORK_DIR/.correlation_summary.json.XXXXXX")"
  if ! "$CLI" --db "$DB" correlate --scan-id lab-migrated-v1 --crqc-horizon-year 2030 > "$CORR_TMP"; then
    rm -f -- "$CORR_TMP"
    CORR_TMP=""
    return 1
  fi
  "$PY" - "$CORR_TMP" "$TEL_DIR/correlation_summary.json" <<'PYEOF'
import sys

from pqcmap_cbom.fs import read_bounded_regular_file, write_atomic_text

raw = read_bounded_regular_file(sys.argv[1], 64 * 1024 * 1024, "correlation summary")
write_atomic_text(sys.argv[2], raw.decode("utf-8"), mode=0o644)
PYEOF
  rm -f -- "$CORR_TMP"
  CORR_TMP=""
  "$CLI" --db "$DB" gate --base-scan-id lab-baseline-v1 --scan-id lab-migrated-v1 --fail-on REGRESSION
  "$CLI" --db "$DB" diff --base lab-baseline-v1 --new lab-migrated-v1 -o "$TEL_DIR/lab_diff.json"
  "$CLI" --db "$DB" export --scan-id lab-migrated-v1 --spec-version 1.7 -o "$TEL_DIR/unified_lab.cdx-1.7.cbom.json"
  "$CLI" --db "$DB" export --scan-id lab-migrated-v1 --spec-version 1.6 -o "$TEL_DIR/unified_lab.cdx-1.6.cbom.json"
  "$CLI" --db "$DB" report --scan-id lab-migrated-v1 --base-scan-id lab-baseline-v1 --format md -o "$TEL_DIR/lab_report.md"
  "$CLI" --db "$DB" report --scan-id lab-migrated-v1 --base-scan-id lab-baseline-v1 --format html -o "$TEL_DIR/lab_dashboard.html"
  "$CLI" --db "$DB" report --scan-id lab-migrated-v1 --base-scan-id lab-baseline-v1 --format json -o "$TEL_DIR/lab_report.json"

  "$PY" - "$TEL_DIR/lab_sweep_20x.jsonl" "$TEL_DIR/latency_mtu_summary.json" <<'PYEOF'
# BEGIN_LATENCY_SUMMARY
import json
import statistics
import sys

from pqcmap_cbom.fs import read_bounded_regular_file, write_atomic_text

raw = read_bounded_regular_file(sys.argv[1], 64 * 1024 * 1024, "sweep")
rows = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]
by_ep = {}
for r in rows:
    by_ep.setdefault(r["endpoint_key"], []).append(r)


def pct(vals, p):
    if not vals:
        return None
    s = sorted(vals)
    k = min(len(s) - 1, max(0, round((p / 100.0) * (len(s) - 1))))
    return s[k]


summary = {}
for ep, recs in sorted(by_ep.items()):
    p1 = [x["pass1_classical"]["duration_ms"] for x in recs if x.get("pass1_classical")]
    p2_recs = [x["pass2_pqc"] for x in recs if x.get("pass2_pqc")]
    p2 = [p["duration_ms"] for p in p2_recs]
    ch = [p.get("client_hello_bytes", 0) for p in p2_recs if p.get("client_hello_bytes")]
    q_dgrams = [
        p["quic_initial_datagrams"]
        for p in p2_recs
        if p.get("quic_initial_datagrams") is not None
    ]
    q_bytes = [
        p["quic_initial_bytes"]
        for p in p2_recs
        if p.get("quic_initial_bytes") is not None
    ]
    q_retries = [
        p["quic_retry_count"]
        for p in p2_recs
        if p.get("quic_retry_count") is not None
    ]
    sample = recs[-1]
    certs = sample.get("certificates") or []
    cert_der_bytes = sum(int(c.get("der_bytes", 0) or 0) for c in certs)
    p2_sample = sample.get("pass2_pqc") or {}
    ctrl = p2_sample.get("control_probe") or {}
    tls_sample = (sample.get("pass1_classical") or {}).get("tls") or {}
    grading = sample.get("grading") or {}
    summary[ep] = {
        "samples": len(recs),
        "protocol": (sample.get("target") or {}).get("protocol"),
        "chain_verified": tls_sample.get("chain_verified"),
        "readiness": grading.get("pqc_readiness"),
        "kex_grade": grading.get("kex_grade"),
        "chain_auth_grade": grading.get("chain_auth_grade"),
        "cnsa2_compliant": grading.get("cnsa2_compliant"),
        "middlebox_verdict": p2_sample.get("middlebox_verdict", "none"),
        "reverse_order_verified": bool(p2_sample.get("reverse_order_verified", False)),
        "control_probe_first": bool(p2_sample.get("control_probe_first", False)),
        "control_probe_status": ctrl.get("status"),
        "control_probe_padded_bytes": ctrl.get("padded_bytes"),
        "pass1_p50_ms": pct(p1, 50),
        "pass1_p95_ms": pct(p1, 95),
        "pass1_p99_ms": pct(p1, 99),
        "pass2_p50_ms": pct(p2, 50),
        "pass2_p95_ms": pct(p2, 95),
        "pass2_p99_ms": pct(p2, 99),
        "pass1_mean_ms": round(statistics.mean(p1), 2) if p1 else None,
        "pass2_mean_ms": round(statistics.mean(p2), 2) if p2 else None,
        "client_hello_bytes_max": max(ch) if ch else None,
        "quic_initial_datagrams_max": max(q_dgrams) if q_dgrams else None,
        "quic_initial_bytes_max": max(q_bytes) if q_bytes else None,
        "quic_retry_count_max": max(q_retries) if q_retries else None,
        "cert_chain_count": len(certs),
        "cert_chain_der_bytes": cert_der_bytes,
    }

payload = json.dumps(summary, indent=2) + "\n"
write_atomic_text(sys.argv[2], payload, mode=0o644)
print(payload, end="")
# END_LATENCY_SUMMARY
PYEOF
  echo "[pqcmap-lab] telemetry & CBOM correlation complete in $TEL_DIR"
}

emit_lab_runner_script() {
  cat <<'RUNNER_SH'
set -euo pipefail
PROJECT_NAME="$1"
RUN_ROOT="$2"
NET_NAME="$3"
ALPINE_IMG="$4"
THEIA_IMG="$5"
LAB_DIR="$6"
TEL_DIR="$7"
GEN_DIR="$LAB_DIR/.generated"
export COMPOSE_PROJECT_NAME="$PROJECT_NAME"
export COMPOSE_PARALLEL_LIMIT=4
LAB_UID="$(id -u)"
LAB_GID="$(id -g)"
if [ "$LAB_UID" -eq 0 ] || [ "$LAB_GID" -eq 0 ]; then
  echo "error: refusing to run non-root lab containers with UID/GID 0" >&2
  exit 1
fi
export LAB_UID LAB_GID

# Stage A: Pre-migration baseline (t0) with 3 upgradeable services in classical mode.
docker compose -p "$PROJECT_NAME" -f "$LAB_DIR/docker-compose.yml" -f "$LAB_DIR/docker-compose.baseline.yml" build </dev/null
docker compose -p "$PROJECT_NAME" -f "$LAB_DIR/docker-compose.yml" -f "$LAB_DIR/docker-compose.baseline.yml" up -d --no-build </dev/null

# Wait for all 12 TCP services and both UDP QUIC endpoints inside the air-gapped network.
if ! docker run --rm --name "${PROJECT_NAME}-wait" --label "com.docker.compose.project=${PROJECT_NAME}" \
  --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges:true --read-only --memory 128m --pids-limit 64 \
  --network "$NET_NAME" \
  -v "$GEN_DIR/bin/pqcmap:/usr/local/bin/pqcmap:ro" \
  -v "$GEN_DIR/certs:/certs:ro" \
  "$ALPINE_IMG" sh -eu -c '
    for hp in \
      pqc-cnsa2-proxy:8443 \
      hybrid-partial-proxy:8443 \
      legacy-tls-server:8443 \
      middlebox-mtu-sim:8443 \
      middlebox-dpi-sim:8443 \
      middlebox-ips-sim:8443 \
      openssh-pqc:2222 \
      openssh-legacy:2222 \
      starttls-smtp:587 \
      starttls-imap:143 \
      starttls-ldap:389 \
      starttls-postgres:5432; do
      h="${hp%:*}"; p="${hp#*:}"
      i=0
      until nc -z -w 1 "$h" "$p" >/dev/null 2>&1; do
        i=$((i + 1))
        if [ "$i" -ge 30 ]; then echo "timeout waiting for $hp" >&2; exit 1; fi
        sleep 0.5
      done
    done
    for quri in quic://quic-pqc-proxy:8443 h3://h3-udp-mb-sim:8443; do
      i=0
      until pqcmap scan --quiet --ca-bundle /certs/lab-ca-bundle.pem --timeout 1s --timeout-min 500ms "$quri" 2>/dev/null | grep -q '\''"status":"ok"'\''; do
        i=$((i + 1))
        if [ "$i" -ge 30 ]; then echo "timeout waiting for $quri" >&2; exit 1; fi
        sleep 0.5
      done
    done
  ' </dev/null; then
  docker compose -p "$PROJECT_NAME" -f "$LAB_DIR/docker-compose.yml" -f "$LAB_DIR/docker-compose.baseline.yml" ps </dev/null >&2 || true
  docker compose -p "$PROJECT_NAME" -f "$LAB_DIR/docker-compose.yml" -f "$LAB_DIR/docker-compose.baseline.yml" logs --tail=30 </dev/null >&2 || true
  exit 1
fi

THEIA_ERR="$RUN_ROOT/theia.stderr"
if ! docker run --rm --name "${PROJECT_NAME}-theia" --label "com.docker.compose.project=${PROJECT_NAME}" \
  --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges:true --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m --memory 512m --pids-limit 64 \
  --network none -v "$GEN_DIR/certs:/scan:ro" "$THEIA_IMG" dir /scan \
  </dev/null > "$TEL_DIR/theia_lab.cbom.json" 2>"$THEIA_ERR"; then
  cat "$THEIA_ERR" >&2 || true
  rm -f -- "$THEIA_ERR"
  exit 1
fi
rm -f -- "$THEIA_ERR"
if [ ! -s "$TEL_DIR/theia_lab.cbom.json" ]; then
  echo "error: cbomkit-theia produced empty output" >&2
  exit 1
fi
if [ ! -s "$GEN_DIR/cbom/lab-mtls.cdx.json" ]; then
  echo "error: missing or empty lab-mtls.cdx.json under '$GEN_DIR/cbom'" >&2
  exit 1
fi
cp -- "$GEN_DIR/cbom/lab-mtls.cdx.json" "$TEL_DIR/lab_mtls.cdx.json"

# Ensure middlebox-ips-sim 600ms window is clear after TCP readiness probe.
sleep 1

docker run --rm --name "${PROJECT_NAME}-scan-baseline" --label "com.docker.compose.project=${PROJECT_NAME}" \
  --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges:true --read-only \
  --memory 256m --pids-limit 64 --network "$NET_NAME" \
  -v "$GEN_DIR/bin/pqcmap:/usr/local/bin/pqcmap:ro" \
  -v "$GEN_DIR/certs:/certs:ro" \
  -v "$TEL_DIR:/telemetry" \
  "$ALPINE_IMG" sh -eu -c '
    set -- \
      tls://pqc-cnsa2-proxy:8443 \
      tls://hybrid-partial-proxy:8443 \
      tls://legacy-tls-server:8443 \
      tls://middlebox-mtu-sim:8443 \
      tls://middlebox-dpi-sim:8443 \
      tls://middlebox-ips-sim:8443 \
      ssh://openssh-pqc:2222 \
      ssh://openssh-legacy:2222 \
      smtp://starttls-smtp:587 \
      imap://starttls-imap:143 \
      ldap://starttls-ldap:389 \
      postgres://starttls-postgres:5432 \
      quic://quic-pqc-proxy:8443 \
      h3://h3-udp-mb-sim:8443
    pqcmap scan --probe-pqc --reverse-order-probe --verify-cooldown 1s --target-timeout 10s --ca-bundle /certs/lab-ca-bundle.pem --rate 50 --concurrency 4 --per-host-concurrency 1 --timeout 2s --timeout-min 1s --scan-id lab-baseline-v1 -o /telemetry/lab_baseline.jsonl "$@"
  ' </dev/null

# Stage B: Reset IPS 600ms window and ensure scanned_at(baseline) < scanned_at(migrated),
# then swap the 3 upgradeable services to PQC mode (middleboxes stay unchanged).
sleep 1
docker compose -p "$PROJECT_NAME" -f "$LAB_DIR/docker-compose.yml" up -d --no-build hybrid-partial-proxy starttls-smtp quic-pqc-proxy </dev/null

if ! docker run --rm --name "${PROJECT_NAME}-wait-upgraded" --label "com.docker.compose.project=${PROJECT_NAME}" \
  --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges:true --read-only --memory 128m --pids-limit 64 \
  --network "$NET_NAME" \
  -v "$GEN_DIR/bin/pqcmap:/usr/local/bin/pqcmap:ro" \
  -v "$GEN_DIR/certs:/certs:ro" \
  "$ALPINE_IMG" sh -eu -c '
    for hp in hybrid-partial-proxy:8443 starttls-smtp:587; do
      h="${hp%:*}"; p="${hp#*:}"
      i=0
      until nc -z -w 1 "$h" "$p" >/dev/null 2>&1; do
        i=$((i + 1))
        if [ "$i" -ge 30 ]; then echo "timeout waiting for $hp" >&2; exit 1; fi
        sleep 0.5
      done
    done
    i=0
    until pqcmap scan --quiet --ca-bundle /certs/lab-ca-bundle.pem --timeout 1s --timeout-min 500ms quic://quic-pqc-proxy:8443 2>/dev/null | grep -q '\''"status":"ok"'\''; do
      i=$((i + 1))
      if [ "$i" -ge 30 ]; then echo "timeout waiting for quic://quic-pqc-proxy:8443" >&2; exit 1; fi
      sleep 0.5
    done
  ' </dev/null; then
  docker compose -p "$PROJECT_NAME" -f "$LAB_DIR/docker-compose.yml" ps </dev/null >&2 || true
  docker compose -p "$PROJECT_NAME" -f "$LAB_DIR/docker-compose.yml" logs --tail=30 hybrid-partial-proxy starttls-smtp quic-pqc-proxy </dev/null >&2 || true
  exit 1
fi

# Stage C: Run migrated scan (t1) and 20x latency/MTU sweep (>600ms sleep between iterations for IPS window).
docker run --rm --name "${PROJECT_NAME}-scan-migrated" --label "com.docker.compose.project=${PROJECT_NAME}" \
  --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges:true --read-only \
  --memory 256m --pids-limit 64 --network "$NET_NAME" \
  -v "$GEN_DIR/bin/pqcmap:/usr/local/bin/pqcmap:ro" \
  -v "$GEN_DIR/certs:/certs:ro" \
  -v "$TEL_DIR:/telemetry" \
  "$ALPINE_IMG" sh -eu -c '
    set -- \
      tls://pqc-cnsa2-proxy:8443 \
      tls://hybrid-partial-proxy:8443 \
      tls://legacy-tls-server:8443 \
      tls://middlebox-mtu-sim:8443 \
      tls://middlebox-dpi-sim:8443 \
      tls://middlebox-ips-sim:8443 \
      ssh://openssh-pqc:2222 \
      ssh://openssh-legacy:2222 \
      smtp://starttls-smtp:587 \
      imap://starttls-imap:143 \
      ldap://starttls-ldap:389 \
      postgres://starttls-postgres:5432 \
      quic://quic-pqc-proxy:8443 \
      h3://h3-udp-mb-sim:8443
    pqcmap scan --probe-pqc --reverse-order-probe --verify-cooldown 1s --target-timeout 10s --ca-bundle /certs/lab-ca-bundle.pem --rate 50 --concurrency 4 --per-host-concurrency 1 --timeout 2s --timeout-min 1s --scan-id lab-migrated-v1 -o /telemetry/lab_migrated.jsonl "$@"
    : > /telemetry/lab_sweep_20x.jsonl
    for i in $(seq 1 20); do
      sleep 0.8
      pqcmap scan --quiet --probe-pqc --reverse-order-probe --verify-cooldown 1s --target-timeout 10s --ca-bundle /certs/lab-ca-bundle.pem --rate 100 --concurrency 4 --per-host-concurrency 1 --timeout 2s --timeout-min 1s --scan-id "sweep-$i" "$@" >> /telemetry/lab_sweep_20x.jsonl
    done
  ' </dev/null

verify_telemetry_dir() {
  (
    tel_dir="$1"
    if [ -L "$tel_dir" ] || [ ! -d "$tel_dir" ]; then
      echo "error: telemetry directory '$tel_dir' is missing or a symlink" >&2
      exit 1
    fi
    expected=(
      "lab_baseline.jsonl"
      "lab_migrated.jsonl"
      "lab_sweep_20x.jsonl"
      "theia_lab.cbom.json"
      "lab_mtls.cdx.json"
    )
    found_count=0
    shopt -s nullglob dotglob
    for entry in "$tel_dir"/*; do
      base="${entry##*/}"
      if [ -L "$entry" ] || [ ! -f "$entry" ]; then
        echo "error: unexpected non-regular entry '$base' in telemetry directory" >&2
        exit 1
      fi
      matched=0
      for exp in "${expected[@]}"; do
        if [ "$base" = "$exp" ]; then
          matched=1
          break
        fi
      done
      if [ "$matched" -ne 1 ]; then
        echo "error: unexpected file '$base' in telemetry directory" >&2
        exit 1
      fi
      found_count=$((found_count + 1))
    done
    for exp in "${expected[@]}"; do
      if [ -L "$tel_dir/$exp" ] || [ ! -f "$tel_dir/$exp" ]; then
        echo "error: missing or non-regular expected telemetry file '$exp'" >&2
        exit 1
      fi
    done
    if [ "$found_count" -ne "${#expected[@]}" ]; then
      echo "error: expected ${#expected[@]} telemetry files, found $found_count" >&2
      exit 1
    fi
  )
}

verify_telemetry_dir "$TEL_DIR"
RUNNER_SH
}

create_remote_workspace() {
  local mk_cmd
  mk_cmd="$(build_ssh_cmd bash -s -- "$REMOTE_WORK_ROOT")"
  ssh -o BatchMode=yes -o ConnectTimeout=5 -- "$REMOTE_HOST" "$mk_cmd" <<'MKDIR_SH'
set -euo pipefail
umask 077
work_root="$1"
default_branch=0
if [ -z "$work_root" ]; then
  default_branch=1
  if [ -z "${HOME:-}" ] || [[ "$HOME" != /* ]] || [[ "$HOME" == *//* ]] \
    || [[ "$HOME" == *$'\n'* || "$HOME" == *$'\r'* ]]; then
    echo "error: remote HOME '${HOME:-}' is unsafe or non-absolute" >&2
    exit 1
  fi
  home_norm="$HOME"
  while [[ "$home_norm" == */ && "$home_norm" != "/" ]]; do
    home_norm="${home_norm%/}"
  done
  if [ "$home_norm" = "/" ]; then
    echo "error: refusing root directory as remote HOME" >&2
    exit 1
  fi
  if [ -L "$home_norm" ] || [ ! -d "$home_norm" ] || [ ! -O "$home_norm" ]; then
    echo "error: remote HOME '$home_norm' must exist as an owned non-symlink directory" >&2
    exit 1
  fi
  cur=""
  home_segments=()
  IFS='/' read -r -a home_segments <<< "${home_norm#/}"
  if [ "${#home_segments[@]}" -eq 0 ]; then
    echo "error: remote HOME '$home_norm' resolved to empty segment list" >&2
    exit 1
  fi
  for seg in "${home_segments[@]}"; do
    if [ -z "$seg" ] || [ "$seg" = "." ] || [ "$seg" = ".." ]; then
      echo "error: remote HOME '$home_norm' contains unsafe segment '$seg'" >&2
      exit 1
    fi
    cur="$cur/$seg"
    if [ -L "$cur" ] || [ ! -d "$cur" ]; then
      echo "error: remote HOME ancestor '$cur' is unsafe (symlink or non-dir)" >&2
      exit 1
    fi
  done
  if [ -L "$home_norm" ] || [ ! -d "$home_norm" ] || [ ! -O "$home_norm" ]; then
    echo "error: remote HOME '$home_norm' failed ownership/symlink check" >&2
    exit 1
  fi
  base="$home_norm/.cache/pqcmap-lab"
else
  if [[ "$work_root" != /* ]] || [[ "$work_root" == *//* ]] \
    || [[ "$work_root" == *$'\n'* || "$work_root" == *$'\r'* ]]; then
    echo "error: remote work root '$work_root' must be a clean absolute path without '//' or control chars" >&2
    exit 1
  fi
  base="$work_root"
  while [[ "$base" == */ && "$base" != "/" ]]; do
    base="${base%/}"
  done
  if [ "$base" = "/" ]; then
    echo "error: refusing root directory as remote work root" >&2
    exit 1
  fi
  if [ -L "$base" ]; then
    echo "error: remote work root '$base' must not be a symlink" >&2
    exit 1
  fi
fi

segments=()
IFS='/' read -r -a segments <<< "${base#/}"
if [ "${#segments[@]}" -eq 0 ]; then
  echo "error: remote work root '$base' resolved to empty segment list" >&2
  exit 1
fi
for seg in "${segments[@]}"; do
  if [ -z "$seg" ] || [ "$seg" = "." ] || [ "$seg" = ".." ]; then
    echo "error: remote work root '$base' contains unsafe segment '$seg'" >&2
    exit 1
  fi
done
cur=""
for seg in "${segments[@]}"; do
  cur="$cur/$seg"
  if [ -L "$cur" ]; then
    echo "error: remote work root component '$cur' must not be a symlink" >&2
    exit 1
  fi
  if [ ! -e "$cur" ]; then
    mkdir -m 0700 -- "$cur"
  fi
  if [ ! -d "$cur" ] || [ -L "$cur" ]; then
    echo "error: remote work root component '$cur' is unsafe (symlink or non-dir)" >&2
    exit 1
  fi
done

if [ "$default_branch" -eq 1 ]; then
  if [ -L "$home_norm" ] || [ ! -d "$home_norm" ] || [ ! -O "$home_norm" ]; then
    echo "error: remote HOME '$home_norm' is unsafe (symlink, non-dir, or wrong owner)" >&2
    exit 1
  fi
  if [ -L "$home_norm/.cache" ] || [ ! -d "$home_norm/.cache" ] || [ ! -O "$home_norm/.cache" ]; then
    echo "error: remote cache directory '$home_norm/.cache' is unsafe (symlink, non-dir, or wrong owner)" >&2
    exit 1
  fi
fi

if [ -L "$base" ] || [ ! -d "$base" ] || [ ! -O "$base" ]; then
  echo "error: remote work root '$base' is unsafe (symlink, non-dir, or wrong owner)" >&2
  exit 1
fi
chmod 0700 -- "$base"
created="$(mktemp -d -- "$base/pqcmap-lab.XXXXXX")"
if [ -L "$created" ] || [ ! -d "$created" ] || [ ! -O "$created" ]; then
  echo "error: created remote workspace '$created' failed ownership/symlink check" >&2
  exit 1
fi
chmod 0700 -- "$created"
mkdir -m 0700 -- "$created/lab"
if [ ! -d "$created/lab" ] || [ -L "$created/lab" ]; then
  echo "error: created remote lab subdirectory failed verification" >&2
  exit 1
fi
mkdir -m 0700 -- "$created/lab/telemetry"
if [ ! -d "$created/lab/telemetry" ] || [ -L "$created/lab/telemetry" ]; then
  echo "error: created remote telemetry subdirectory failed verification" >&2
  exit 1
fi
printf '%s\n' "$created"
MKDIR_SH
}

run_telemetry_remote() {
  build_lab_artifacts
  REMOTE_WORK="$(create_remote_workspace)"
  if ! validate_remote_work_path "$REMOTE_WORK"; then
    echo "error: remote workspace path '$REMOTE_WORK' failed safety validation" >&2
    REMOTE_WORK=""
    exit 1
  fi
  echo "[pqcmap-lab] syncing isolated workspace to $REMOTE_HOST:$REMOTE_WORK..."
  rsync -rtz --executability --delete --no-links --no-devices --no-specials --no-owner --no-group \
    -e "ssh -o BatchMode=yes -o ConnectTimeout=5" -- "$WORK_DIR/" "$REMOTE_HOST:$REMOTE_WORK/lab/"

  echo "[pqcmap-lab] executing air-gapped lab & cbomkit-theia remotely on $REMOTE_HOST..."
  local remote_exec_cmd
  remote_exec_cmd="$(build_ssh_cmd bash -s -- "$PROJECT_NAME" "$REMOTE_WORK" "$NET_NAME" "$ALPINE_IMG" "$THEIA_IMG" "$REMOTE_WORK/lab" "$REMOTE_WORK/lab/telemetry")"
  {
    emit_safe_to_remove_remote_work
    cat <<'REMOTE_HDR'
set -euo pipefail
umask 077
PROJECT_NAME="$1"
REMOTE_WORK="$2"
LAB_DIR="$6"
GEN_DIR="$LAB_DIR/.generated"

chmod 0700 -- "$GEN_DIR/private" "$GEN_DIR/ssh"
find "$GEN_DIR/private" "$GEN_DIR/ssh" -maxdepth 1 -type f -exec chmod 0600 -- {} +

REMOTE_CLEANED=0
remote_cleanup() {
  local rc="${1:-0}"
  trap '' HUP INT TERM
  if [ "$REMOTE_CLEANED" -eq 1 ]; then
    return
  fi
  REMOTE_CLEANED=1
  while IFS= read -r cid; do
    if [ -n "$cid" ]; then docker rm -f "$cid" >/dev/null 2>&1 || true; fi
  done < <(docker ps -aq --filter "label=com.docker.compose.project=${PROJECT_NAME}" 2>/dev/null || true)
  if safe_to_remove_remote_work "$REMOTE_WORK"; then
    docker compose -p "$PROJECT_NAME" -f "$LAB_DIR/docker-compose.yml" down -v --rmi local --remove-orphans >/dev/null 2>&1 || true
  fi
  while IFS= read -r img_id; do
    if [ -n "$img_id" ]; then docker image rm -f "$img_id" >/dev/null 2>&1 || true; fi
  done < <(docker images -q --filter "reference=${PROJECT_NAME}-*:ephemeral" 2>/dev/null || true)
  if [ "$rc" -ne 0 ] && safe_to_remove_remote_work "$REMOTE_WORK"; then
    rm -rf -- "$REMOTE_WORK" >/dev/null 2>&1 || true
  fi
}
trap 'remote_cleanup "$?"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
REMOTE_HDR
    emit_lab_runner_script
  } | ssh -o BatchMode=yes -o ConnectTimeout=5 -- "$REMOTE_HOST" "$remote_exec_cmd"

  echo "[pqcmap-lab] syncing telemetry back from $REMOTE_HOST..."
  rsync -dtz \
    --exclude='*/' \
    --include='/lab_baseline.jsonl' \
    --include='/lab_migrated.jsonl' \
    --include='/lab_sweep_20x.jsonl' \
    --include='/theia_lab.cbom.json' \
    --include='/lab_mtls.cdx.json' \
    --exclude='*' \
    --max-size=64m --no-links --no-devices --no-specials --no-owner --no-group \
    -e "ssh -o BatchMode=yes -o ConnectTimeout=5" -- "$REMOTE_HOST:$REMOTE_WORK/lab/telemetry/" "$RUN_TEL_DIR/"
  summarize_and_analyze
}

run_telemetry_local() {
  build_lab_artifacts
  echo "[pqcmap-lab] starting air-gapped topology locally..."
  emit_lab_runner_script | bash -s -- "$PROJECT_NAME" "$WORK_DIR" "$NET_NAME" "$ALPINE_IMG" "$THEIA_IMG" "$WORK_DIR" "$RUN_TEL_DIR"
  summarize_and_analyze
}

case "$CMD" in
  telemetry)
    if [ "$REMOTE_MODE" -eq 1 ]; then
      run_telemetry_remote
    else
      run_telemetry_local
    fi
    ;;
  up)
    if [ "$REMOTE_MODE" -eq 1 ]; then
      echo "error: 'up' interactive mode only supports --local (use 'telemetry' for remote Docker host)" >&2
      exit 1
    fi
    build_lab_artifacts
    docker compose -p "$PROJECT_NAME" -f "$WORK_DIR/docker-compose.yml" build
    docker compose -p "$PROJECT_NAME" -f "$WORK_DIR/docker-compose.yml" up -d --no-build
    trap - EXIT HUP INT TERM
    echo "[pqcmap-lab] running as $PROJECT_NAME (workdir: $WORK_DIR; stop with: docker compose -p \"$PROJECT_NAME\" -f \"$WORK_DIR/docker-compose.yml\" down -v --rmi local --remove-orphans && docker images -q --filter \"reference=${PROJECT_NAME}-*:ephemeral\" | xargs -r docker image rm -f && rm -rf -- \"$WORK_DIR\")"
    ;;
esac
