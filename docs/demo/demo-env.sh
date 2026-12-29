#!/usr/bin/env bash
# Self-contained local demo environment for docs/demo/pqcmap-demo.tape.
# Launches 4 ephemeral local TLS simulators (hybrid ML-KEM-1024/ML-DSA-87,
# hybrid X25519MLKEM768 + RSA-2048, legacy TLS 1.2, and an MTU middlebox)
# so the VHS recording is 100% live, offline, and reproducible.
set -euo pipefail
umask 077
export GOTOOLCHAIN=local

if [[ "${PWD:-}" == *$'\n'* || "${PWD:-}" == *$'\r'* ]]; then
  echo "error: current working directory must not contain control characters" >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ROLLBACK_ACTIVE=0
if [ "$#" -eq 1 ] && { [ "$1" = "start" ] || [ "$1" = "stop" ]; }; then
  echo "error: demo directory path is required for '$1' (usage: $0 [demo-dir] {start|stop})" >&2
  exit 1
fi
ACTION="${2:-start}"
case "$ACTION" in
  start|stop) ;;
  *)
    echo "error: unknown action '$ACTION' (expected start|stop)" >&2
    exit 1
    ;;
esac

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

validate_demo_dir() {
  local target="$1"
  if [ -z "$target" ]; then
    echo "error: demo directory path must not be empty" >&2
    exit 1
  fi
  if [[ "$target" == *$'\n'* || "$target" == *$'\r'* ]]; then
    echo "error: demo directory path must not contain control characters" >&2
    exit 1
  fi
  if [[ "$target" == *//* ]]; then
    echo "error: demo directory path must not contain '//' ('$target')" >&2
    exit 1
  fi
  if [ "$target" = "." ] || [ "$target" = ".." ] \
    || [[ "$target" == ./* || "$target" == ../* ]] \
    || [[ "$target" == */. || "$target" == */.. ]] \
    || [[ "$target" == */./* || "$target" == */../* ]]; then
    echo "error: demo directory path must not contain '.' or '..' components ('$target')" >&2
    exit 1
  fi
  local norm="$target"
  while [[ "$norm" == */ && "$norm" != "/" ]]; do
    norm="${norm%/}"
  done
  if [ -z "$norm" ] || [ "$norm" = "/" ]; then
    echo "error: refusing root directory as demo dir" >&2
    exit 1
  fi
  if [ "$norm" = "." ] || [ "$norm" = ".." ] \
    || [[ "$norm" == ./* || "$norm" == ../* ]] \
    || [[ "$norm" == */. || "$norm" == */.. ]] \
    || [[ "$norm" == */./* || "$norm" == */../* ]]; then
    echo "error: demo directory path must not contain '.' or '..' components ('$target')" >&2
    exit 1
  fi
  local home_norm="${HOME:-}"
  while [[ "$home_norm" == */ && "$home_norm" != "/" ]]; do
    home_norm="${home_norm%/}"
  done
  local home_phys=""
  if [ -n "$home_norm" ] && [ -d "$home_norm" ]; then
    home_phys="$({ cd "$home_norm" && pwd -P; } 2>/dev/null || true)"
  fi
  local xdg_norm="${XDG_RUNTIME_DIR:-}"
  while [[ "$xdg_norm" == */ && "$xdg_norm" != "/" ]]; do
    xdg_norm="${xdg_norm%/}"
  done
  local xdg_phys=""
  if [ -n "$xdg_norm" ] && [ -d "$xdg_norm" ]; then
    xdg_phys="$({ cd "$xdg_norm" && pwd -P; } 2>/dev/null || true)"
  fi
  local tmpdir_norm="${TMPDIR:-}"
  while [[ "$tmpdir_norm" == */ && "$tmpdir_norm" != "/" ]]; do
    tmpdir_norm="${tmpdir_norm%/}"
  done
  local tmpdir_phys=""
  if [ -n "$tmpdir_norm" ] && [ -d "$tmpdir_norm" ]; then
    tmpdir_phys="$({ cd "$tmpdir_norm" && pwd -P; } 2>/dev/null || true)"
  fi
  local pwd_log="${PWD:-}"
  if [[ "$pwd_log" == *$'\n'* || "$pwd_log" == *$'\r'* ]]; then
    echo "error: current working directory must not contain control characters" >&2
    exit 1
  fi
  while [[ "$pwd_log" == */ && "$pwd_log" != "/" ]]; do
    pwd_log="${pwd_log%/}"
  done
  local pwd_phys
  pwd_phys="$(pwd -P)"
  if [[ "$pwd_phys" == *$'\n'* || "$pwd_phys" == *$'\r'* ]]; then
    echo "error: current working directory must not contain control characters" >&2
    exit 1
  fi
  local repo_log="${REPO_ROOT:-}"
  while [[ "$repo_log" == */ && "$repo_log" != "/" ]]; do
    repo_log="${repo_log%/}"
  done
  local repo_phys=""
  if [ -n "$repo_log" ] && [ -d "$repo_log" ]; then
    repo_phys="$(cd "$repo_log" && pwd -P)"
  fi

  local check_path cur=""
  if [[ "$norm" == /* ]]; then
    check_path="$norm"
  else
    if [ "$pwd_log" = "/" ]; then
      check_path="/$norm"
    else
      check_path="$pwd_log/$norm"
    fi
  fi

  local seg
  local -a segments=()
  IFS='/' read -r -a segments <<< "${check_path#/}"
  if [ "${#segments[@]}" -eq 0 ]; then
    echo "error: refusing root directory as demo dir" >&2
    exit 1
  fi
  for seg in "${segments[@]}"; do
    if [ -z "$seg" ] || [ "$seg" = "." ] || [ "$seg" = ".." ]; then
      echo "error: refusing unsafe segment '$seg' in demo directory '$target'" >&2
      exit 1
    fi
    cur="$cur/$seg"
    if [ -L "$cur" ] && ! is_verified_darwin_ssv_link "$cur"; then
      echo "error: refusing demo directory with symlink component '$cur'" >&2
      exit 1
    fi
    if [ -e "$cur" ] && [ ! -d "$cur" ]; then
      echo "error: demo directory path component '$cur' exists and is not a directory" >&2
      exit 1
    fi
  done

  if [ -L "$target" ] || [ -L "$norm" ] || [ -L "$check_path" ]; then
    echo "error: refusing symlink demo directory '$target'" >&2
    exit 1
  fi

  local target_phys="$check_path"
  if [ -d "$check_path" ]; then
    target_phys="$(cd "$check_path" && pwd -P)"
  fi

  local cand
  for cand in "$norm" "$check_path" "$target_phys"; do
    case "$cand" in
      /|.|..|/tmp|/var|/var/tmp|/var/folders|/run|/dev|/proc|/sys|/home|/root|/etc|/usr|/opt|/bin|/sbin|/lib|/lib64|/private|/private/tmp|/private/var|/private/var/tmp|/private/var/folders|/private/etc|/Users|/System|/Library)
        echo "error: refusing unsafe demo directory '$target'" >&2
        exit 1
        ;;
    esac
    if [ -n "$home_norm" ] && { [ "$cand" = "$home_norm" ] || [[ "$home_norm" == "$cand"/* ]]; }; then
      echo "error: refusing HOME directory (or ancestor) as demo directory '$target'" >&2
      exit 1
    fi
    if [ -n "$home_phys" ] && { [ "$cand" = "$home_phys" ] || [[ "$home_phys" == "$cand"/* ]]; }; then
      echo "error: refusing HOME directory (or ancestor) as demo directory '$target'" >&2
      exit 1
    fi
    if [ -n "$xdg_norm" ] && { [ "$cand" = "$xdg_norm" ] || [[ "$xdg_norm" == "$cand"/* ]]; }; then
      echo "error: refusing XDG_RUNTIME_DIR (or ancestor) as demo directory '$target'" >&2
      exit 1
    fi
    if [ -n "$xdg_phys" ] && { [ "$cand" = "$xdg_phys" ] || [[ "$xdg_phys" == "$cand"/* ]]; }; then
      echo "error: refusing XDG_RUNTIME_DIR (or ancestor) as demo directory '$target'" >&2
      exit 1
    fi
    if [ -n "$tmpdir_norm" ] && { [ "$cand" = "$tmpdir_norm" ] || [[ "$tmpdir_norm" == "$cand"/* ]]; }; then
      echo "error: refusing TMPDIR (or ancestor) as demo directory '$target'" >&2
      exit 1
    fi
    if [ -n "$tmpdir_phys" ] && { [ "$cand" = "$tmpdir_phys" ] || [[ "$tmpdir_phys" == "$cand"/* ]]; }; then
      echo "error: refusing TMPDIR (or ancestor) as demo directory '$target'" >&2
      exit 1
    fi
    if [ -n "$pwd_log" ] && { [ "$cand" = "$pwd_log" ] || [[ "$pwd_log" == "$cand"/* ]]; }; then
      echo "error: refusing current working directory (or ancestor) as demo directory '$target'" >&2
      exit 1
    fi
    if [ -n "$pwd_phys" ] && { [ "$cand" = "$pwd_phys" ] || [[ "$pwd_phys" == "$cand"/* ]]; }; then
      echo "error: refusing current working directory (or ancestor) as demo directory '$target'" >&2
      exit 1
    fi
    if [ -n "$repo_log" ] && { [ "$cand" = "$repo_log" ] || [[ "$repo_log" == "$cand"/* ]]; }; then
      echo "error: refusing repository root (or ancestor) as demo directory '$target'" >&2
      exit 1
    fi
    if [ -n "$repo_phys" ] && { [ "$cand" = "$repo_phys" ] || [[ "$repo_phys" == "$cand"/* ]]; }; then
      echo "error: refusing repository root (or ancestor) as demo directory '$target'" >&2
      exit 1
    fi
  done

  if [ -e "$check_path" ]; then
    if [ ! -d "$check_path" ]; then
      echo "error: demo directory '$target' exists and is not a directory" >&2
      exit 1
    fi
    if [ ! -O "$check_path" ]; then
      echo "error: demo directory '$target' is not owned by the current user" >&2
      exit 1
    fi
  fi
}

validate_base_tmp_dir() {
  local raw_base="$1"
  if [ -z "$raw_base" ] || [[ "$raw_base" == *$'\n'* || "$raw_base" == *$'\r'* ]]; then
    echo "error: unsafe runtime/temp directory '$raw_base'" >&2
    exit 1
  fi
  if [[ "$raw_base" != /* ]] || [[ "$raw_base" == *//* ]]; then
    echo "error: runtime/temp directory '$raw_base' must be a clean absolute path without '//'" >&2
    exit 1
  fi
  local norm_base="$raw_base"
  while [[ "$norm_base" == */ && "$norm_base" != "/" ]]; do
    norm_base="${norm_base%/}"
  done
  if [ "$norm_base" = "/" ]; then
    echo "error: refusing '/' as runtime/temp directory" >&2
    exit 1
  fi
  local cur="" seg
  local -a segments=()
  IFS='/' read -r -a segments <<< "${norm_base#/}"
  if [ "${#segments[@]}" -eq 0 ]; then
    echo "error: unsafe runtime/temp directory '$raw_base'" >&2
    exit 1
  fi
  for seg in "${segments[@]}"; do
    if [ -z "$seg" ] || [ "$seg" = "." ] || [ "$seg" = ".." ]; then
      echo "error: unsafe segment '$seg' in runtime/temp directory '$raw_base'" >&2
      exit 1
    fi
    cur="$cur/$seg"
    if { [ -L "$cur" ] && ! is_verified_darwin_ssv_link "$cur"; } || [ ! -d "$cur" ]; then
      echo "error: unsafe runtime/temp directory ancestor '$cur' (symlink or non-dir)" >&2
      exit 1
    fi
  done
}

mkdir_0700_verified() {
  local target="$1"
  if [[ "$target" == *$'\n'* || "$target" == *$'\r'* ]]; then
    echo "error: path must not contain control characters" >&2
    exit 1
  fi
  local abs_path
  if [[ "$target" == /* ]]; then
    abs_path="$target"
  else
    if [[ "${PWD:-}" == *$'\n'* || "${PWD:-}" == *$'\r'* ]]; then
      echo "error: current working directory must not contain control characters" >&2
      exit 1
    fi
    if [ "${PWD:-}" = "/" ]; then
      abs_path="/$target"
    else
      abs_path="${PWD%/}/$target"
    fi
  fi
  local cur="" seg
  local -a segments=()
  IFS='/' read -r -a segments <<< "${abs_path#/}"
  if [ "${#segments[@]}" -eq 0 ]; then
    echo "error: refusing to create empty/root path '$target'" >&2
    exit 1
  fi
  for seg in "${segments[@]}"; do
    if [ -z "$seg" ] || [ "$seg" = "." ] || [ "$seg" = ".." ]; then
      echo "error: unsafe segment '$seg' in '$target'" >&2
      exit 1
    fi
    cur="$cur/$seg"
    if is_verified_darwin_ssv_link "$cur"; then
      continue
    fi
    if [ -L "$cur" ]; then
      echo "error: refusing symlink component '$cur'" >&2
      exit 1
    fi
    if [ ! -e "$cur" ]; then
      mkdir -m 0700 -- "$cur"
    fi
    if [ ! -L "$cur" ] && [ -d "$cur" ]; then
      :
    else
      echo "error: component '$cur' failed non-symlink directory verification" >&2
      exit 1
    fi
  done
  if [ -L "$cur" ] || [ ! -d "$cur" ]; then
    echo "error: component '$cur' failed non-symlink directory verification" >&2
    exit 1
  fi
  if [ ! -O "$cur" ]; then
    echo "error: directory '$cur' is not owned by the current user" >&2
    exit 1
  fi
  chmod 0700 -- "$cur"
}

stop_demo() {
  local prev_rc="${1:-0}"
  local was_rollback="${ROLLBACK_ACTIVE:-0}"
  if [ "$was_rollback" -eq 1 ]; then
    ROLLBACK_ACTIVE=0
    trap '' HUP INT TERM
    trap - EXIT
  elif [ "${ACTION:-}" = "stop" ]; then
    trap '' HUP INT TERM
    trap - EXIT
  fi
  validate_demo_dir "$DEMO_DIR"
  if [ -e "$PID_FILE" ] || [ -L "$PID_FILE" ]; then
    if [ ! -f "$PID_FILE" ] || [ -L "$PID_FILE" ] || [ ! -O "$PID_FILE" ]; then
      echo "error: refusing unsafe pid file '$PID_FILE' (must be regular non-symlink file owned by current user)" >&2
      exit 1
    fi
  fi
  if [ -f "$PID_FILE" ] && [ ! -L "$PID_FILE" ] && [ -O "$PID_FILE" ]; then
    while IFS= read -r pid; do
      if [[ "$pid" =~ ^[0-9]+$ ]] && [ "$pid" -gt 1 ]; then
        kill "$pid" 2>/dev/null || true
      fi
    done < "$PID_FILE"
    rm -f -- "$PID_FILE"
  fi
  if [ -e "$DEMO_DIR" ] || [ -L "$DEMO_DIR" ]; then
    if [ -L "$DEMO_DIR" ] || [ ! -d "$DEMO_DIR" ] || [ ! -O "$DEMO_DIR" ]; then
      echo "error: refusing to remove unsafe demo directory '$DEMO_DIR'" >&2
      exit 1
    fi
    rm -rf -- "$DEMO_DIR"
  fi
  if [ "$was_rollback" -eq 1 ]; then
    if [ "$prev_rc" -ne 0 ]; then
      exit "$prev_rc"
    fi
    exit 1
  fi
}

AUTO_DIR=0
if [ "${1+x}" = "x" ]; then
  DEMO_DIR="$1"
  validate_demo_dir "$DEMO_DIR"
  while [[ "$DEMO_DIR" == */ && "$DEMO_DIR" != "/" ]]; do
    DEMO_DIR="${DEMO_DIR%/}"
  done
  if [[ "$DEMO_DIR" != /* ]]; then
    if [ "$PWD" = "/" ]; then
      DEMO_DIR="/$DEMO_DIR"
    else
      DEMO_DIR="${PWD%/}/$DEMO_DIR"
    fi
  fi
  PID_FILE="$DEMO_DIR/pids"
else
  if [ "$ACTION" = "stop" ]; then
    echo "error: demo directory path is required for stop" >&2
    exit 1
  fi
  base_tmp="${XDG_RUNTIME_DIR:-/tmp}"
  validate_base_tmp_dir "$base_tmp"
  while [[ "$base_tmp" == */ && "$base_tmp" != "/" ]]; do
    base_tmp="${base_tmp%/}"
  done
  DEMO_DIR="$(mktemp -d -- "$base_tmp/pqcmap-vhs-demo.XXXXXX")"
  PID_FILE="$DEMO_DIR/pids"
  ROLLBACK_ACTIVE=1
  trap 'stop_demo "$?"' EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  validate_demo_dir "$DEMO_DIR"
  AUTO_DIR=1
  echo "[demo-env] created demo dir: $DEMO_DIR"
fi

if [ "$ACTION" = "stop" ]; then
  stop_demo 0
  exit 0
fi

if [ "$AUTO_DIR" -eq 0 ]; then
  stop_demo 0
  ROLLBACK_ACTIVE=1
  trap 'stop_demo "$?"' EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
fi
mkdir_0700_verified "$DEMO_DIR"
validate_demo_dir "$DEMO_DIR"
mkdir_0700_verified "$DEMO_DIR/bin"
mkdir_0700_verified "$DEMO_DIR/pki"

GO_BIN="${GO_BIN:-go}"
if [ "$GO_BIN" = "go" ] && command -v go >/dev/null 2>&1; then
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
verify_go_version

(
  cd "$REPO_ROOT"
  CGO_ENABLED=0 GOTOOLCHAIN=local "$GO_BIN" build -trimpath -o "$DEMO_DIR/bin/pqcmap" ./cmd/pqcmap
  CGO_ENABLED=0 GOTOOLCHAIN=local "$GO_BIN" build -trimpath -o "$DEMO_DIR/bin/labpki" ./lab/simulators/cmd/labpki
  CGO_ENABLED=0 GOTOOLCHAIN=local "$GO_BIN" build -trimpath -o "$DEMO_DIR/bin/labserver" ./lab/simulators/cmd/labserver
)

"$DEMO_DIR/bin/labpki" --out "$DEMO_DIR/pki" >/dev/null
cp -- "$DEMO_DIR/pki/certs/lab-ca-bundle.pem" "$DEMO_DIR/ca.pem"
cp -- "$REPO_ROOT/lab/telemetry/theia_lab.cbom.json" "$DEMO_DIR/theia.cbom.json"

cat > "$DEMO_DIR/targets.txt" <<'EOF'
tls://127.0.0.1:18441@pqc-cnsa2-proxy
tls://127.0.0.1:18442@hybrid-partial-proxy
tls://127.0.0.1:18443@legacy-tls-server
tls://127.0.0.1:18444@middlebox-mtu-sim
EOF

cat > "$DEMO_DIR/inventory.yaml" <<'EOF'
services:
  - name: pqc-cnsa2-proxy
    endpoint_pattern: "tls://127.0.0.1:18441*"
    owner: platform-security
    exposure: dmz
    system_type: nss
    data_retention_years: 10
    migration_years: 2
    criticality: critical
  - name: hybrid-partial-proxy
    endpoint_pattern: "tls://127.0.0.1:18442*"
    owner: platform-security
    exposure: internet
    system_type: nss
    data_retention_years: 10
    migration_years: 2
    criticality: high
  - name: legacy-tls-server
    endpoint_pattern: "tls://127.0.0.1:18443*"
    owner: legacy-apps
    exposure: internet
    system_type: nss
    data_retention_years: 10
    migration_years: 3
    criticality: critical
  - name: middlebox-mtu-sim
    endpoint_pattern: "tls://127.0.0.1:18444*"
    owner: netsec
    exposure: internet
    system_type: nss
    data_retention_years: 10
    migration_years: 2
    criticality: critical
EOF

"$DEMO_DIR/bin/labserver" --mode cnsa2 --listen 127.0.0.1:18441 \
  --cert "$DEMO_DIR/pki/certs/mldsa87-server-chain.pem" \
  --key "$DEMO_DIR/pki/private/mldsa87-server-key.pem" >/dev/null 2>&1 &
echo $! >> "$PID_FILE"

"$DEMO_DIR/bin/labserver" --mode hybrid-partial --listen 127.0.0.1:18442 \
  --cert "$DEMO_DIR/pki/certs/rsa-server-chain.pem" \
  --key "$DEMO_DIR/pki/private/rsa-server-key.pem" >/dev/null 2>&1 &
echo $! >> "$PID_FILE"

"$DEMO_DIR/bin/labserver" --mode legacy --listen 127.0.0.1:18443 \
  --cert "$DEMO_DIR/pki/certs/rsa-server-chain.pem" \
  --key "$DEMO_DIR/pki/private/rsa-server-key.pem" >/dev/null 2>&1 &
echo $! >> "$PID_FILE"

"$DEMO_DIR/bin/labserver" --mode mtu-mb --listen 127.0.0.1:18444 \
  --upstream 127.0.0.1:18441 --mtu-limit 1200 >/dev/null 2>&1 &
echo $! >> "$PID_FILE"

# Wait until all 4 demo listeners accept TCP connections.
for port in 18441 18442 18443 18444; do
  ready=0
  for _ in $(seq 1 30); do
    if python3 -c "import socket,sys; s=socket.create_connection(('127.0.0.1', int(sys.argv[1])), 0.2); s.close()" "$port" 2>/dev/null; then
      ready=1
      break
    fi
    sleep 0.1
  done
  if [ "$ready" -ne 1 ]; then
    echo "error: demo listener on port $port failed to start" >&2
    exit 1
  fi
done

ROLLBACK_ACTIVE=0
trap - EXIT HUP INT TERM
