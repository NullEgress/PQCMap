#!/usr/bin/env bash
# PQCMap Isolated Air-Gapped Lab Dispatcher
# Enforces air-gapped lab hygiene: internal:true network, COMPOSE_PARALLEL_LIMIT=4,
# pinned SHA-256 digests, isolated per-run workspace, idempotent EXIT cleanup.
# Usage:
#   ./scripts/run-pqcmap-lab.sh telemetry [--local]
#   ./scripts/run-pqcmap-lab.sh up --local
# Optional env:
#   PQCMAP_REMOTE_HOST=user@lab-host.example   Run ephemerally on a remote Docker host over SSH
#   PQCMAP_REMOTE_WORK_ROOT=/tmp/pqcmap-lab    Remote staging base directory (default: /tmp/pqcmap-lab)
#   GO_BIN=/path/to/go1.27                     Explicit Go 1.27 binary path

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAB_DIR="$REPO_ROOT/lab"
TEL_DIR="$LAB_DIR/telemetry"
ALPINE_IMG="alpine@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab"
THEIA_IMG="ghcr.io/cbomkit/cbomkit-theia@sha256:97ccaa5c0dea08a324b873b9a1bbbe3e639e3fa47e8c163e9292b70faed54314"

if [ -z "${GO_BIN:-}" ]; then
  GO_BIN="go"
  if command -v go >/dev/null 2>&1; then
    gopath="$(go env GOPATH 2>/dev/null || true)"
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

REMOTE_HOST="${PQCMAP_REMOTE_HOST:-}"
REMOTE_WORK_ROOT="${PQCMAP_REMOTE_WORK_ROOT:-/tmp/pqcmap-lab}"
REMOTE_MODE=0
if [ "$USE_LOCAL" -eq 0 ] && [ -n "$REMOTE_HOST" ]; then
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
  if [[ ! "$REMOTE_WORK_ROOT" =~ ^/[a-zA-Z0-9/_.-]+$ ]] || [[ "$REMOTE_WORK_ROOT" == *..* ]]; then
    echo "error: invalid PQCMAP_REMOTE_WORK_ROOT '$REMOTE_WORK_ROOT' (expected safe absolute path)" >&2
    exit 1
  fi
  if ssh -o BatchMode=yes -o ConnectTimeout=3 -- "$REMOTE_HOST" "docker info >/dev/null 2>&1" 2>/dev/null; then
    REMOTE_MODE=1
    echo "[pqcmap-lab] using remote Docker host: $REMOTE_HOST (ephemeral workspace)"
  else
    echo "[pqcmap-lab] remote host $REMOTE_HOST unreachable or docker unavailable; falling back to local Docker"
  fi
else
  echo "[pqcmap-lab] using local Docker daemon"
fi

export COMPOSE_PARALLEL_LIMIT=4
LAB_UID="$(id -u)"
LAB_GID="$(id -g)"
export LAB_UID LAB_GID
PROJECT_NAME="pqcmap-lab-$(date -u +%Y%m%d%H%M%S)-$$"
export COMPOSE_PROJECT_NAME="$PROJECT_NAME"
NET_NAME="${PROJECT_NAME}_pqcmap_internal"
REMOTE_WORK="${REMOTE_WORK_ROOT%/}/$PROJECT_NAME"
WORK_DIR="$(mktemp -d -- "${TMPDIR:-/tmp}/pqcmap-lab.XXXXXX")"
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
    ssh -o BatchMode=yes -o ConnectTimeout=5 -- "$REMOTE_HOST" bash -s -- "$PROJECT_NAME" "$REMOTE_WORK" <<'CLEAN_SH' >/dev/null 2>&1 || true
PROJECT_NAME="$1"
REMOTE_WORK="$2"
docker rm -f "${PROJECT_NAME}-wait" "${PROJECT_NAME}-theia" "${PROJECT_NAME}-scan" >/dev/null 2>&1 || true
COMPOSE_PROJECT_NAME="$PROJECT_NAME" COMPOSE_PARALLEL_LIMIT=4 docker compose -p "$PROJECT_NAME" -f "$REMOTE_WORK/lab/docker-compose.yml" down -v --rmi local --remove-orphans >/dev/null 2>&1 || true
docker image rm -f "${PROJECT_NAME}-openssl-cnsa2:ephemeral" "${PROJECT_NAME}-openssh:ephemeral" >/dev/null 2>&1 || true
rm -rf -- "$REMOTE_WORK"
CLEAN_SH
  else
    docker rm -f "${PROJECT_NAME}-wait" "${PROJECT_NAME}-theia" "${PROJECT_NAME}-scan" >/dev/null 2>&1 || true
    docker compose -p "$PROJECT_NAME" -f "$WORK_DIR/docker-compose.yml" down -v --rmi local --remove-orphans >/dev/null 2>&1 || true
    docker image rm -f "${PROJECT_NAME}-openssl-cnsa2:ephemeral" "${PROJECT_NAME}-openssh:ephemeral" >/dev/null 2>&1 || true
  fi
  rm -rf -- "$WORK_DIR"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

build_lab_artifacts() {
  mkdir -p "$GEN_DIR/bin" "$GEN_DIR/certs" "$RUN_TEL_DIR" "$TEL_DIR"
  cp -a "$LAB_DIR/docker-compose.yml" "$LAB_DIR/Dockerfile.openssh" "$LAB_DIR/Dockerfile.openssl-cnsa2" "$LAB_DIR/configs" "$WORK_DIR/"
  echo "[pqcmap-lab] building static Go 1.27 pqcmap, labpki, and labserver binaries..."
  (
    cd "$REPO_ROOT" &&
      CGO_ENABLED=0 GOTOOLCHAIN=auto "$GO_BIN" build -trimpath -o "$GEN_DIR/bin/pqcmap" ./cmd/pqcmap &&
      CGO_ENABLED=0 GOTOOLCHAIN=auto "$GO_BIN" build -trimpath -o "$GEN_DIR/bin/labpki" ./lab/simulators/cmd/labpki &&
      CGO_ENABLED=0 GOTOOLCHAIN=auto "$GO_BIN" build -trimpath -o "$GEN_DIR/bin/labserver" ./lab/simulators/cmd/labserver
  )
  "$GEN_DIR/bin/labpki" --out "$GEN_DIR/certs"
}

summarize_and_analyze() {
  mkdir -p "$TEL_DIR"
  local PY="$REPO_ROOT/.venv/bin/python"
  local CLI="$REPO_ROOT/.venv/bin/pqcmap-cbom"
  local DB="$WORK_DIR/lab.duckdb"
  "$PY" - "$RUN_TEL_DIR" "$TEL_DIR" <<'PYEOF'
import contextlib
import os
import stat
import sys
from pathlib import Path

try:
    import fcntl as _fcntl
except ImportError:
    _fcntl = None

from pqcmap_cbom.fs import write_atomic_text

EXPECTED = frozenset(
    {
        "lab_baseline.jsonl",
        "lab_migrated.jsonl",
        "lab_sweep_20x.jsonl",
        "theia_lab.cbom.json",
    }
)
MAX_BYTES = 64 * 1024 * 1024

src_dir = Path(sys.argv[1])
dst_dir = Path(sys.argv[2])
dir_flags = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
)
file_flags = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
)
nonblock = getattr(os, "O_NONBLOCK", 0)

dst_dfd = os.open(str(dst_dir), dir_flags)
try:
    if not stat.S_ISDIR(os.fstat(dst_dfd).st_mode):
        raise ValueError(f"telemetry directory is not a directory: {dst_dir}")
finally:
    with contextlib.suppress(OSError):
        os.close(dst_dfd)

staged: dict[str, str] = {}
src_dfd = os.open(str(src_dir), dir_flags)
try:
    if not stat.S_ISDIR(os.fstat(src_dfd).st_mode):
        raise ValueError(f"telemetry directory is not a directory: {src_dir}")
    entries = os.listdir(src_dfd)
    entry_set = set(entries)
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
            fh = os.fdopen(fd, "rb")
            fd = -1
            with fh:
                raw = fh.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError(
                    f"telemetry file {name} exceeds maximum size of {MAX_BYTES} bytes"
                )
            staged[name] = raw.decode("utf-8")
        finally:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
finally:
    with contextlib.suppress(OSError):
        os.close(src_dfd)

for name in sorted(EXPECTED):
    write_atomic_text(dst_dir / name, staged[name], mode=0o644)
PYEOF
  echo "[pqcmap-lab] running offline Python/DuckDB CBOM correlation, AST, export & dashboard..."
  "$CLI" --db "$DB" ingest-wire "$TEL_DIR/lab_baseline.jsonl"
  "$CLI" --db "$DB" ingest-wire "$TEL_DIR/lab_migrated.jsonl"
  "$CLI" --db "$DB" ingest-cbom "$TEL_DIR/theia_lab.cbom.json" --import-id lab-theia
  "$CLI" --db "$DB" load-inventory "$LAB_DIR/inventory.yaml"
  "$CLI" --db "$DB" ast-scan "$REPO_ROOT/lab/simulators" --service pqc-cnsa2-proxy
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
  "$CLI" --db "$DB" diff --base lab-baseline-v1 --new lab-migrated-v1 -o "$TEL_DIR/lab_diff.json"
  "$CLI" --db "$DB" export --scan-id lab-migrated-v1 --spec-version 1.7 -o "$TEL_DIR/unified_lab.cdx-1.7.cbom.json"
  "$CLI" --db "$DB" export --scan-id lab-migrated-v1 --spec-version 1.6 -o "$TEL_DIR/unified_lab.cdx-1.6.cbom.json"
  "$CLI" --db "$DB" report --scan-id lab-migrated-v1 --base-scan-id lab-baseline-v1 --format md -o "$TEL_DIR/lab_report.md"
  "$CLI" --db "$DB" report --scan-id lab-migrated-v1 --base-scan-id lab-baseline-v1 --format html -o "$TEL_DIR/lab_dashboard.html"
  "$CLI" --db "$DB" report --scan-id lab-migrated-v1 --base-scan-id lab-baseline-v1 --format json -o "$TEL_DIR/lab_report.json"

  "$PY" - "$TEL_DIR/lab_sweep_20x.jsonl" "$TEL_DIR/latency_mtu_summary.json" <<'PYEOF'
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
    p1 = [x["pass1_classical"]["duration_ms"] for x in recs]
    p2 = [x["pass2_pqc"]["duration_ms"] for x in recs if x.get("pass2_pqc")]
    ch = [
        x["pass2_pqc"].get("client_hello_bytes", 0)
        for x in recs
        if x.get("pass2_pqc") and x["pass2_pqc"].get("client_hello_bytes")
    ]
    sample = recs[-1]
    cert_der_bytes = sum(int(c.get("der_bytes", 0)) for c in sample.get("certificates", []))
    ctrl = (sample.get("pass2_pqc") or {}).get("control_probe") or {}
    summary[ep] = {
        "samples": len(recs),
        "readiness": sample["grading"]["pqc_readiness"],
        "kex_grade": sample["grading"]["kex_grade"],
        "chain_auth_grade": sample["grading"]["chain_auth_grade"],
        "cnsa2_compliant": sample["grading"]["cnsa2_compliant"],
        "middlebox_verdict": (sample.get("pass2_pqc") or {}).get("middlebox_verdict", "none"),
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
        "cert_chain_count": len(sample.get("certificates", [])),
        "cert_chain_der_bytes": cert_der_bytes,
    }

payload = json.dumps(summary, indent=2) + "\n"
write_atomic_text(sys.argv[2], payload, mode=0o644)
print(payload, end="")
PYEOF
  echo "[pqcmap-lab] telemetry & CBOM correlation complete in $TEL_DIR"
}

run_telemetry_remote() {
  build_lab_artifacts
  echo "[pqcmap-lab] syncing isolated workspace to $REMOTE_HOST:$REMOTE_WORK..."
  ssh -o BatchMode=yes -o ConnectTimeout=5 -- "$REMOTE_HOST" bash -s -- "$REMOTE_WORK" <<'MKDIR_SH'
mkdir -p -- "$1/lab/telemetry"
MKDIR_SH
  rsync -az --delete -e "ssh -o BatchMode=yes -o ConnectTimeout=5" -- "$WORK_DIR/" "$REMOTE_HOST:$REMOTE_WORK/lab/"

  echo "[pqcmap-lab] executing air-gapped lab & cbomkit-theia remotely on $REMOTE_HOST..."
  ssh -o BatchMode=yes -o ConnectTimeout=5 -- "$REMOTE_HOST" bash -s -- "$PROJECT_NAME" "$REMOTE_WORK" "$NET_NAME" "$ALPINE_IMG" "$THEIA_IMG" <<'REMOTE_SH'
set -euo pipefail
PROJECT_NAME="$1"
REMOTE_WORK="$2"
NET_NAME="$3"
ALPINE_IMG="$4"
THEIA_IMG="$5"
LAB_DIR="$REMOTE_WORK/lab"
GEN_DIR="$LAB_DIR/.generated"
TEL_DIR="$LAB_DIR/telemetry"
export COMPOSE_PROJECT_NAME="$PROJECT_NAME"
export COMPOSE_PARALLEL_LIMIT=4
LAB_UID="$(id -u)"
LAB_GID="$(id -g)"
export LAB_UID LAB_GID

REMOTE_CLEANED=0
remote_cleanup() {
  local rc=$?
  trap '' HUP INT TERM
  if [ "$REMOTE_CLEANED" -eq 1 ]; then
    return
  fi
  REMOTE_CLEANED=1
  docker rm -f "${PROJECT_NAME}-wait" "${PROJECT_NAME}-theia" "${PROJECT_NAME}-scan" >/dev/null 2>&1 || true
  docker compose -p "$PROJECT_NAME" -f "$LAB_DIR/docker-compose.yml" down -v --rmi local --remove-orphans >/dev/null 2>&1 || true
  docker image rm -f "${PROJECT_NAME}-openssl-cnsa2:ephemeral" "${PROJECT_NAME}-openssh:ephemeral" >/dev/null 2>&1 || true
  if [ "$rc" -ne 0 ]; then
    rm -rf -- "$REMOTE_WORK" >/dev/null 2>&1 || true
  fi
}
trap remote_cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

docker compose -p "$PROJECT_NAME" -f "$LAB_DIR/docker-compose.yml" build
docker compose -p "$PROJECT_NAME" -f "$LAB_DIR/docker-compose.yml" up -d --no-build

# Wait for all TCP services inside the air-gapped network instead of fixed sleep.
if ! docker run --rm --name "${PROJECT_NAME}-wait" --label "com.docker.compose.project=${PROJECT_NAME}" \
  --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges:true --read-only --memory 64m --pids-limit 32 \
  --network "$NET_NAME" "$ALPINE_IMG" sh -eu -c '
    for hp in pqc-cnsa2-proxy:8443 hybrid-partial-proxy:8443 legacy-tls-server:8443 middlebox-mtu-sim:8443 middlebox-dpi-sim:8443 openssh-pqc:22 openssh-legacy:22; do
      h="${hp%:*}"; p="${hp#*:}"
      i=0
      until nc -z -w 1 "$h" "$p" >/dev/null 2>&1; do
        i=$((i + 1))
        if [ "$i" -ge 30 ]; then echo "timeout waiting for $hp" >&2; exit 1; fi
        sleep 0.5
      done
    done
  '; then
  docker compose -p "$PROJECT_NAME" -f "$LAB_DIR/docker-compose.yml" ps >&2 || true
  docker compose -p "$PROJECT_NAME" -f "$LAB_DIR/docker-compose.yml" logs --tail=30 >&2 || true
  exit 1
fi

THEIA_ERR="$REMOTE_WORK/theia.stderr"
if ! docker run --rm --name "${PROJECT_NAME}-theia" --label "com.docker.compose.project=${PROJECT_NAME}" \
  --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges:true --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m --memory 512m --pids-limit 64 \
  --network none -v "$GEN_DIR/certs:/scan:ro" "$THEIA_IMG" dir /scan \
  > "$TEL_DIR/theia_lab.cbom.json" 2>"$THEIA_ERR"; then
  cat "$THEIA_ERR" >&2 || true
  rm -f -- "$THEIA_ERR"
  exit 1
fi
rm -f -- "$THEIA_ERR"
if [ ! -s "$TEL_DIR/theia_lab.cbom.json" ]; then
  echo "error: cbomkit-theia produced empty output" >&2
  exit 1
fi

docker run --rm --name "${PROJECT_NAME}-scan" --label "com.docker.compose.project=${PROJECT_NAME}" \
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
      ssh://openssh-pqc:22 \
      ssh://openssh-legacy:22
    pqcmap scan --probe-pqc --ca-bundle /certs/lab-ca-bundle.pem --rate 50 --concurrency 4 --per-host-concurrency 1 --timeout 2s --timeout-min 1s --scan-id lab-migrated-v1 -o /telemetry/lab_migrated.jsonl "$@"
    pqcmap scan --ca-bundle /certs/lab-ca-bundle.pem --rate 50 --concurrency 4 --per-host-concurrency 1 --timeout 2s --timeout-min 1s --scan-id lab-baseline-v1 -o /telemetry/lab_baseline.jsonl "$@"
    : > /telemetry/lab_sweep_20x.jsonl
    for i in $(seq 1 20); do
      pqcmap scan --quiet --probe-pqc --ca-bundle /certs/lab-ca-bundle.pem --rate 100 --concurrency 4 --per-host-concurrency 1 --timeout 2s --timeout-min 1s --scan-id "sweep-$i" "$@" >> /telemetry/lab_sweep_20x.jsonl
    done
  '
REMOTE_SH

  echo "[pqcmap-lab] syncing telemetry back from $REMOTE_HOST..."
  rsync -rtz --no-links --no-devices --no-specials --no-owner --no-group -e "ssh -o BatchMode=yes -o ConnectTimeout=5" -- "$REMOTE_HOST:$REMOTE_WORK/lab/telemetry/" "$RUN_TEL_DIR/"
  summarize_and_analyze
}

run_telemetry_local() {
  build_lab_artifacts
  echo "[pqcmap-lab] starting air-gapped topology locally..."
  docker compose -p "$PROJECT_NAME" -f "$WORK_DIR/docker-compose.yml" build
  docker compose -p "$PROJECT_NAME" -f "$WORK_DIR/docker-compose.yml" up -d --no-build
  if ! docker run --rm --name "${PROJECT_NAME}-wait" --label "com.docker.compose.project=${PROJECT_NAME}" \
    --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges:true --read-only --memory 64m --pids-limit 32 \
    --network "$NET_NAME" "$ALPINE_IMG" sh -eu -c '
      for hp in pqc-cnsa2-proxy:8443 hybrid-partial-proxy:8443 legacy-tls-server:8443 middlebox-mtu-sim:8443 middlebox-dpi-sim:8443 openssh-pqc:22 openssh-legacy:22; do
        h="${hp%:*}"; p="${hp#*:}"
        i=0
        until nc -z -w 1 "$h" "$p" >/dev/null 2>&1; do
          i=$((i + 1))
          if [ "$i" -ge 30 ]; then echo "timeout waiting for $hp" >&2; exit 1; fi
          sleep 0.5
        done
      done
    '; then
    docker compose -p "$PROJECT_NAME" -f "$WORK_DIR/docker-compose.yml" ps >&2 || true
    docker compose -p "$PROJECT_NAME" -f "$WORK_DIR/docker-compose.yml" logs --tail=30 >&2 || true
    exit 1
  fi

  local theia_err="$WORK_DIR/theia.stderr"
  if ! docker run --rm --name "${PROJECT_NAME}-theia" --label "com.docker.compose.project=${PROJECT_NAME}" \
    --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges:true --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m --memory 512m --pids-limit 64 \
    --network none -v "$GEN_DIR/certs:/scan:ro" "$THEIA_IMG" dir /scan \
    > "$RUN_TEL_DIR/theia_lab.cbom.json" 2>"$theia_err"; then
    cat "$theia_err" >&2 || true
    rm -f -- "$theia_err"
    exit 1
  fi
  rm -f -- "$theia_err"
  if [ ! -s "$RUN_TEL_DIR/theia_lab.cbom.json" ]; then
    echo "error: cbomkit-theia produced empty output" >&2
    exit 1
  fi

  docker run --rm --name "${PROJECT_NAME}-scan" --label "com.docker.compose.project=${PROJECT_NAME}" \
    --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges:true --read-only \
    --memory 256m --pids-limit 64 --network "$NET_NAME" \
    -v "$GEN_DIR/bin/pqcmap:/usr/local/bin/pqcmap:ro" \
    -v "$GEN_DIR/certs:/certs:ro" \
    -v "$RUN_TEL_DIR:/telemetry" \
    "$ALPINE_IMG" sh -eu -c '
      set -- \
        tls://pqc-cnsa2-proxy:8443 \
        tls://hybrid-partial-proxy:8443 \
        tls://legacy-tls-server:8443 \
        tls://middlebox-mtu-sim:8443 \
        tls://middlebox-dpi-sim:8443 \
        ssh://openssh-pqc:22 \
        ssh://openssh-legacy:22
      pqcmap scan --probe-pqc --ca-bundle /certs/lab-ca-bundle.pem --rate 50 --concurrency 4 --per-host-concurrency 1 --timeout 2s --timeout-min 1s --scan-id lab-migrated-v1 -o /telemetry/lab_migrated.jsonl "$@"
      pqcmap scan --ca-bundle /certs/lab-ca-bundle.pem --rate 50 --concurrency 4 --per-host-concurrency 1 --timeout 2s --timeout-min 1s --scan-id lab-baseline-v1 -o /telemetry/lab_baseline.jsonl "$@"
      : > /telemetry/lab_sweep_20x.jsonl
      for i in $(seq 1 20); do
        pqcmap scan --quiet --probe-pqc --ca-bundle /certs/lab-ca-bundle.pem --rate 100 --concurrency 4 --per-host-concurrency 1 --timeout 2s --timeout-min 1s --scan-id "sweep-$i" "$@" >> /telemetry/lab_sweep_20x.jsonl
      done
    '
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
    echo "[pqcmap-lab] running as $PROJECT_NAME (workdir: $WORK_DIR; stop with: docker compose -p \"$PROJECT_NAME\" -f \"$WORK_DIR/docker-compose.yml\" down -v --rmi local --remove-orphans && docker image rm -f \"${PROJECT_NAME}-openssl-cnsa2:ephemeral\" \"${PROJECT_NAME}-openssh:ephemeral\" && rm -rf -- \"$WORK_DIR\")"
    ;;
esac
