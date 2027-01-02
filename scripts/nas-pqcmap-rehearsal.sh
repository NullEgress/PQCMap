#!/usr/bin/env bash
# PQCMap Isolated Air-Gapped NAS CI & Release Rehearsal Dispatcher (CI3-10 / CI3-15)
# Executes the full 10-stage non-prod release rehearsal inside a multi-arch @sha256-pinned
# container under --network none, --read-only, --cap-drop ALL, and USER 65534:65534.
#
# Usage:
#   PQCMAP_NAS_HOST=user@lab-host.example ./scripts/nas-pqcmap-rehearsal.sh
#   ./scripts/nas-pqcmap-rehearsal.sh --remote user@lab-host.example
#   ./scripts/nas-pqcmap-rehearsal.sh --local
#
# Optional environment variables:
#   PQCMAP_NAS_HOST=user@lab-host.example     Remote Docker host over SSH (fails closed if unreachable)
#   PQCMAP_REMOTE_HOST=user@lab-host.example  Fallback remote Docker host env var if PQCMAP_NAS_HOST is unset
#   PQCMAP_REMOTE_WORK_ROOT=/abs/path         Remote staging parent directory (default: $HOME/.cache/pqcmap-rehearsal)

set -euo pipefail
umask 077
export GOTOOLCHAIN=local
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_CONFIG_NOSYSTEM=1

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

REQUIRED_TRACKED_FILES=(
  "LICENSE"
  "README.md"
  "SECURITY.md"
  "CHANGELOG.md"
  "Makefile"
  "go.mod"
  "go.sum"
  "analyzer/pyproject.toml"
  "analyzer/MANIFEST.in"
  "analyzer/README.md"
  "analyzer/LICENSE"
  "packaging/nist-transition-policy.json"
  "internal/nistpolicy/nist-transition-policy.json"
  "analyzer/src/pqcmap_cbom/policies/nist-transition-policy.json"
  "scripts/verify_python_dist.py"
  "scripts/render_homebrew_formula.py"
  "packaging/requirements-build.txt"
  "packaging/requirements-runtime.txt"
  "packaging/requirements-ast.txt"
  "packaging/requirements-ci.txt"
  "site/package.json"
  "site/package-lock.json"
  "lab/Dockerfile.rehearsal"
  "lab/telemetry/lab_report.md"
  "lab/telemetry/lab_dashboard.html"
  ".github/workflows/ci.yml"
  ".github/workflows/release-rehearsal.yml"
  ".github/workflows/release.yml"
)

SSH_COMMON_OPTS=(
  -o BatchMode=yes
  -o ConnectTimeout=5
  -o ServerAliveInterval=15
  -o ServerAliveCountMax=3
)
RSYNC_SSH_CMD="ssh -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 -o ServerAliveCountMax=3"

usage() {
  cat <<'EOF'
Usage: ./scripts/nas-pqcmap-rehearsal.sh [--local | --remote <user@host>] [--help]

Options:
  --local               Execute rehearsal on the local Docker daemon
  --remote <user@host>  Execute rehearsal on <user@host> over SSH (fails closed if unreachable)
  -h, --help            Show this help message
EOF
}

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
  if [ -z "$raw_base" ] || [[ "$raw_base" == *[[:cntrl:]]* ]] \
    || [[ "$raw_base" == *:* ]] || [[ "$raw_base" == *,* ]]; then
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
    || [[ "$target" == *[[:cntrl:]]* ]] \
    || [[ "$target" == *:* ]] || [[ "$target" == *,* ]]; then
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
  if [[ ! "$target" =~ ^/[a-zA-Z0-9/_.-]+/pqcmap-rehearsal\.[a-zA-Z0-9]{6}$ ]] \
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
    || [[ "$target" == *[[:cntrl:]]* ]] \
    || [[ "$target" == *:* ]] || [[ "$target" == *,* ]]; then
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

validate_remote_host_spec() {
  local host_spec="$1"
  local label="$2"
  local remote_user remote_host_part
  if [ -z "$host_spec" ]; then
    echo "error: $label is empty; pass a valid user@host or use --local" >&2
    exit 1
  fi
  if [[ ! "$host_spec" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]]; then
    echo "error: invalid $label '$host_spec' (expected user@host)" >&2
    exit 1
  fi
  remote_user="${host_spec%@*}"
  remote_host_part="${host_spec#*@}"
  if [[ "$remote_user" == *..* || "$remote_host_part" == *..* || "$remote_user" == *- || "$remote_host_part" == *- ]]; then
    echo "error: invalid $label '$host_spec' (must not contain '..' or trailing '-')" >&2
    exit 1
  fi
}

verify_clean_tree_assets() {
  local rel abs_file bad_perm asset_count
  if ! git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "error: clean-tree gate requires '$REPO_ROOT' to be a git working tree" >&2
    exit 1
  fi
  for rel in "${REQUIRED_TRACKED_FILES[@]}"; do
    abs_file="$REPO_ROOT/$rel"
    if [ ! -f "$abs_file" ] || [ -L "$abs_file" ]; then
      echo "error: clean-tree gate failed: required release asset '$rel' is missing or a symlink" >&2
      exit 1
    fi
    if ! git -C "$REPO_ROOT" ls-files --error-unmatch -- "$rel" >/dev/null 2>&1; then
      echo "error: clean-tree gate failed: required release asset '$rel' is not tracked in git" >&2
      exit 1
    fi
    if git -C "$REPO_ROOT" check-ignore --no-index -q -- "$rel" >/dev/null 2>&1; then
      echo "error: clean-tree gate failed: required release asset '$rel' is matched by .gitignore" >&2
      exit 1
    fi
    bad_perm="$(find "$abs_file" -maxdepth 0 \( ! -perm -0040 -o ! -perm -0004 \) -print)"
    if [ -n "$bad_perm" ]; then
      echo "error: clean-tree gate failed: required release asset '$rel' lacks group/other read bits (mode 0600 hazard)" >&2
      exit 1
    fi
  done

  asset_count=0
  while IFS= read -r -d '' rel; do
    asset_count=$((asset_count + 1))
    abs_file="$REPO_ROOT/$rel"
    if [ ! -f "$abs_file" ] || [ -L "$abs_file" ]; then
      echo "error: clean-tree gate failed: tracked static asset '$rel' is missing or a symlink" >&2
      exit 1
    fi
    bad_perm="$(find "$abs_file" -maxdepth 0 \( ! -perm -0040 -o ! -perm -0004 \) -print)"
    if [ -n "$bad_perm" ]; then
      echo "error: clean-tree gate failed: static asset '$rel' lacks group/other read bits (mode 0600 hazard)" >&2
      exit 1
    fi
  done < <(git -C "$REPO_ROOT" ls-files -z -- packaging docs assets lab/telemetry site)

  if [ "$asset_count" -eq 0 ]; then
    echo "error: clean-tree gate failed: zero tracked static assets discovered under packaging/, docs/, assets/, lab/telemetry/, site/" >&2
    exit 1
  fi
}

stage_repo_locally() {
  local dest_dir="$1"
  local rel abs_file tracked_count=0 first_link=""
  mkdir -m 0700 -- "$dest_dir"
  while IFS= read -r -d '' rel; do
    tracked_count=$((tracked_count + 1))
    abs_file="$REPO_ROOT/$rel"
    if [ ! -f "$abs_file" ] || [ -L "$abs_file" ]; then
      echo "error: tracked path '$rel' is missing or a symlink; refusing to stage" >&2
      exit 1
    fi
  done < <(git -C "$REPO_ROOT" ls-files -z)
  if [ "$tracked_count" -eq 0 ]; then
    echo "error: git ls-files returned zero tracked files in '$REPO_ROOT'" >&2
    exit 1
  fi
  git -C "$REPO_ROOT" ls-files -z \
    | rsync -t --executability --from0 --files-from=- \
        --no-links --no-devices --no-specials --no-owner --no-group \
        -- "$REPO_ROOT/" "$dest_dir/"
  IFS= read -r first_link < <(find "$dest_dir" -type l -print) || true
  if [ -n "$first_link" ]; then
    echo "error: symlink detected inside staged rehearsal workspace '$dest_dir'" >&2
    exit 1
  fi
  chmod -R a+rX -- "$dest_dir"
}

create_remote_workspace() {
  local mk_cmd
  mk_cmd="$(build_ssh_cmd bash -s -- "$REMOTE_WORK_ROOT")"
  ssh "${SSH_COMMON_OPTS[@]}" -- "$REMOTE_HOST" "$mk_cmd" <<'MKDIR_SH'
set -euo pipefail
umask 077
work_root="${1:-}"
default_branch=0
home_norm=""

if [ -z "$work_root" ]; then
  default_branch=1
  if [ -z "${HOME:-}" ] || [[ "$HOME" != /* ]] || [[ "$HOME" == *//* ]] \
    || [[ "$HOME" == *$'\n'* || "$HOME" == *$'\r'* ]]; then
    echo "error: remote HOME is unset or not a clean absolute path" >&2
    exit 1
  fi
  home_norm="$HOME"
  while [[ "$home_norm" == */ && "$home_norm" != "/" ]]; do
    home_norm="${home_norm%/}"
  done
  if [ "$home_norm" = "/" ]; then
    echo "error: refusing '/' as remote HOME" >&2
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
  base="$home_norm/.cache/pqcmap-rehearsal"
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
created=""
MKDIR_OK=0
mkdir_cleanup() {
  trap '' ERR HUP INT TERM
  if [ "$MKDIR_OK" -ne 1 ] && [ -n "$created" ] && [ ! -L "$created" ] && [ -d "$created" ] && [ -O "$created" ]; then
    rm -rf -- "$created" >/dev/null 2>&1 || true
  fi
}
trap mkdir_cleanup EXIT
trap 'mkdir_cleanup; exit 1' ERR
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
created="$(mktemp -d -- "$base/pqcmap-rehearsal.XXXXXX")"
if [ -L "$created" ] || [ ! -d "$created" ] || [ ! -O "$created" ]; then
  echo "error: created remote workspace '$created' failed ownership/symlink check" >&2
  exit 1
fi
chmod 0700 -- "$created"
mkdir -m 0700 -- "$created/src"
if [ ! -d "$created/src" ] || [ -L "$created/src" ]; then
  echo "error: created remote src subdirectory failed verification" >&2
  exit 1
fi
MKDIR_OK=1
printf '%s\n' "$created"
MKDIR_SH
}

emit_rehearsal_stage2_script() {
  cat <<'REHEARSAL_STAGE2_SH'
# BEGIN_STAGE2_CONTAINER_SCRIPT
#!/usr/bin/env bash
set -euo pipefail
umask 077

export HOME="/tmp/home"
export GOCACHE="/tmp/gocache"
export GOPROXY="off"
export GOTOOLCHAIN="local"
export GIT_CONFIG_GLOBAL="/dev/null"
export GIT_CONFIG_NOSYSTEM="1"
export ASTRO_TELEMETRY_DISABLED="1"
export SYFT_CHECK_FOR_APP_UPDATE="false"

mkdir -p /tmp/home /tmp/gocache /tmp/work /tmp/bundle
cp -R --no-dereference --preserve=mode /src/. /tmp/work/
chmod -R u+rwX /tmp/work
cd /tmp/work

VERSION="$(awk -F'[?= ]+' '/^VERSION[[:space:]]*\?=/{print $2; exit}' Makefile)"
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "error: failed to extract canonical semantic VERSION from Makefile (got '$VERSION')" >&2
  exit 1
fi

echo "[rehearsal 1/10] Release drift gate (x4 positive + negative assertions)..."
/opt/venv-test/bin/python scripts/check_release_drift.py
/opt/venv-test/bin/python scripts/check_release_drift.py --tag "v${VERSION}"
/opt/venv-test/bin/python scripts/check_release_drift.py --tag "v${VERSION}-rc1"
if [ "$VERSION" = "0.0.0" ]; then
  NEG_TAG="v0.0.1"
else
  NEG_TAG="v0.0.0"
fi
if /opt/venv-test/bin/python scripts/check_release_drift.py --tag "$NEG_TAG" >/dev/null 2>&1; then
  echo "error: check_release_drift.py unexpectedly succeeded for mismatched --tag $NEG_TAG" >&2
  exit 1
fi

echo "[rehearsal 2/10] Cross-OS go vet, go mod tidy -diff, & Windows/Darwin test compile..."
go vet ./...
GOOS=windows GOARCH=amd64 go vet ./...
GOOS=darwin GOARCH=arm64 go vet ./...
go mod tidy -diff
pkg_count=0
while IFS= read -r pkg; do
  if [ -z "$pkg" ]; then
    continue
  fi
  pkg_count=$((pkg_count + 1))
  GOOS=windows GOARCH=amd64 go test -c -o /dev/null "$pkg"
  GOOS=darwin GOARCH=arm64 go test -c -o /dev/null "$pkg"
done < <(go list ./...)
if [ "$pkg_count" -lt 19 ]; then
  echo "error: expected >= 19 Go packages in cross-OS test compile matrix, found $pkg_count" >&2
  exit 1
fi

echo "[rehearsal 3/10] Ruff, bash -n, & ShellCheck..."
/opt/venv-test/bin/ruff check analyzer/ scripts/check_release_drift.py scripts/verify_python_dist.py scripts/render_homebrew_formula.py
bash -n scripts/*.sh docs/demo/*.sh lab/configs/mldsa-ca/init-mldsa-ca.sh lab/configs/reverse-proxy/pmtu-check.sh
shellcheck --norc -s bash scripts/*.sh docs/demo/*.sh lab/configs/mldsa-ca/init-mldsa-ca.sh lab/configs/reverse-proxy/pmtu-check.sh

echo "[rehearsal 4/10] Full Go 1.27 -race matrix + GOMAXPROCS=1 concurrency stress..."
go test -count=1 -race -p 4 -timeout 10m ./...
stress_log="/tmp/scanner-stress.log"
GOMAXPROCS=1 go test -v -count=30 -race \
  -run 'TestPerIPAliasConcurrencyLimit|TestDirectRunHostExclusionAndNormalizedHostGate' \
  ./internal/scanner | tee "$stress_log"
if grep -Fq "no tests to run" "$stress_log"; then
  echo "error: scanner concurrency stress gate matched zero tests ('no tests to run')" >&2
  exit 1
fi
for required_stress_test in TestPerIPAliasConcurrencyLimit TestDirectRunHostExclusionAndNormalizedHostGate; do
  if ! grep -Fq -- "--- PASS: ${required_stress_test}" "$stress_log"; then
    echo "error: scanner concurrency stress gate missing '--- PASS: ${required_stress_test}'" >&2
    exit 1
  fi
done
rm -f "$stress_log"

echo "[rehearsal 5/10] Full Python pytest suite..."
/opt/venv-test/bin/pip install --no-cache-dir --no-deps --no-build-isolation --target /tmp/py-overlay ./analyzer
PYTHONPATH="/tmp/py-overlay" PATH="/tmp/py-overlay/bin:/opt/venv-test/bin:${PATH}" \
  /opt/venv-test/bin/pytest -q -W error::DeprecationWarning analyzer/tests
rm -rf /tmp/py-overlay analyzer/build analyzer/src/*.egg-info

echo "[rehearsal 6/10] Static cross-OS binaries (5/5) + normalized tarballs/zip (CI3-15)..."
make VERSION="$VERSION" GOTOOLCHAIN=local build-all
for target in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64; do
  if [ ! -s "dist/pqcmap-${target}" ]; then
    echo "error: missing built binary dist/pqcmap-${target}" >&2
    exit 1
  fi
  pkg_stage="$(mktemp -d /tmp/pkg-stage.XXXXXX)"
  cp "dist/pqcmap-${target}" "$pkg_stage/pqcmap"
  cp LICENSE README.md "$pkg_stage/"
  chmod 0755 "$pkg_stage/pqcmap"
  chmod 0644 "$pkg_stage/LICENSE" "$pkg_stage/README.md"
  tar -C "$pkg_stage" --owner=0 --group=0 --numeric-owner \
    -czf "/tmp/bundle/pqcmap-${VERSION}-${target}.tar.gz" \
    pqcmap LICENSE README.md
  rm -rf "$pkg_stage"
done

if [ ! -s "dist/pqcmap-windows-amd64.exe" ]; then
  echo "error: missing built binary dist/pqcmap-windows-amd64.exe" >&2
  exit 1
fi
win_stage="$(mktemp -d /tmp/pkg-stage-win.XXXXXX)"
cp dist/pqcmap-windows-amd64.exe "$win_stage/pqcmap.exe"
cp LICENSE README.md "$win_stage/"
chmod 0755 "$win_stage/pqcmap.exe"
chmod 0644 "$win_stage/LICENSE" "$win_stage/README.md"
(
  cd "$win_stage" &&
    zip -q -X "/tmp/bundle/pqcmap-${VERSION}-windows-amd64.zip" pqcmap.exe LICENSE README.md
)
rm -rf "$win_stage"

/opt/venv-test/bin/python - "$VERSION" <<'PYEOF'
import pathlib
import stat
import struct
import sys
import tarfile
import zipfile

version = sys.argv[1]
bundle = pathlib.Path("/tmp/bundle")

# Verify Linux ELF64 binaries are statically linked (zero PT_INTERP segments).
PT_INTERP = 3
for elf_rel in ("dist/pqcmap-linux-amd64", "dist/pqcmap-linux-arm64"):
    raw = pathlib.Path(elf_rel).read_bytes()
    if raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
        raise SystemExit(f"{elf_rel}: unexpected ELF64 little-endian header")
    e_phoff, _, _, _, e_phentsize, e_phnum, _, _, _ = struct.unpack_from(
        "<QQIHHHHHH", raw, 32
    )
    if e_phnum == 0 or e_phentsize < 56:
        raise SystemExit(f"{elf_rel}: invalid ELF64 program header table ({e_phnum}, {e_phentsize})")
    for idx in range(e_phnum):
        (p_type,) = struct.unpack_from("<I", raw, e_phoff + idx * e_phentsize)
        if p_type == PT_INTERP:
            raise SystemExit(f"{elf_rel}: dynamically linked ELF (PT_INTERP present)")

expected_modes = {
    "pqcmap": 0o755,
    "LICENSE": 0o644,
    "README.md": 0o644,
}
for target in ("linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64"):
    tar_path = bundle / f"pqcmap-{version}-{target}.tar.gz"
    if not tar_path.is_file():
        raise SystemExit(f"missing archive {tar_path}")
    with tarfile.open(tar_path, "r:gz") as tf:
        members = tf.getmembers()
        names = [m.name for m in members]
        if sorted(names) != sorted(expected_modes):
            raise SystemExit(f"{tar_path.name}: unexpected tar members {names!r}")
        for member in members:
            if not member.isfile():
                raise SystemExit(f"{tar_path.name}: non-regular entry {member.name!r}")
            if member.uid != 0 or member.gid != 0:
                raise SystemExit(
                    f"{tar_path.name}: {member.name!r} uid/gid ({member.uid}:{member.gid}) != 0:0"
                )
            if member.uname != "" or member.gname != "":
                raise SystemExit(
                    f"{tar_path.name}: {member.name!r} leaked owner names ({member.uname!r}:{member.gname!r})"
                )
            actual_mode = member.mode & 0o7777
            want_mode = expected_modes[member.name]
            if actual_mode != want_mode:
                raise SystemExit(
                    f"{tar_path.name}: {member.name!r} mode {oct(actual_mode)} != {oct(want_mode)}"
                )

expected_zip_modes = {
    "pqcmap.exe": 0o755,
    "LICENSE": 0o644,
    "README.md": 0o644,
}
zip_path = bundle / f"pqcmap-{version}-windows-amd64.zip"
if not zip_path.is_file():
    raise SystemExit(f"missing archive {zip_path}")
with zipfile.ZipFile(zip_path, "r") as zf:
    znames = sorted(zf.namelist())
    if znames != sorted(expected_zip_modes):
        raise SystemExit(f"{zip_path.name}: unexpected zip entries {znames!r}")
    for info in zf.infolist():
        if info.file_size <= 0:
            raise SystemExit(f"{zip_path.name}: empty entry {info.filename!r}")
        zmode = info.external_attr >> 16
        if stat.S_ISLNK(zmode):
            raise SystemExit(f"{zip_path.name}: symlink entry {info.filename!r} rejected")
        actual_zperm = stat.S_IMODE(zmode)
        want_zperm = expected_zip_modes[info.filename]
        if actual_zperm != want_zperm:
            raise SystemExit(
                f"{zip_path.name}: {info.filename!r} mode {oct(actual_zperm)} != {oct(want_zperm)}"
            )
PYEOF

echo "[rehearsal 7/10] Offline --no-isolation Python wheel & sdist build..."
(
  umask 022 &&
    rm -rf analyzer/build analyzer/src/*.egg-info &&
    /opt/venv-build/bin/python -m build --no-isolation --outdir /tmp/bundle analyzer
)
if [ ! -s "/tmp/bundle/pqcmap_cbom-${VERSION}-py3-none-any.whl" ] || [ ! -s "/tmp/bundle/pqcmap_cbom-${VERSION}.tar.gz" ]; then
  echo "error: expected wheel and sdist missing in /tmp/bundle" >&2
  exit 1
fi
/opt/venv-build/bin/python scripts/verify_python_dist.py --dist-dir /tmp/bundle --expected-version "$VERSION"
/opt/venv-test/bin/python - "$VERSION" <<'PYEOF'
import pathlib
import stat
import sys
import tarfile
import zipfile

version = sys.argv[1]
bundle = pathlib.Path("/tmp/bundle")
whl_path = bundle / f"pqcmap_cbom-{version}-py3-none-any.whl"
sdist_path = bundle / f"pqcmap_cbom-{version}.tar.gz"

with zipfile.ZipFile(whl_path, "r") as zf:
    zinfos = zf.infolist()
    if not zinfos:
        raise SystemExit(f"{whl_path.name}: empty wheel archive")
    for info in zinfos:
        zmode = info.external_attr >> 16
        if stat.S_ISLNK(zmode):
            raise SystemExit(f"{whl_path.name}: symlink entry {info.filename!r} rejected")
        zperm = stat.S_IMODE(zmode)
        if zperm != 0:
            req_bits = 0o055 if info.is_dir() else 0o044
            if (zperm & req_bits) != req_bits:
                raise SystemExit(
                    f"{whl_path.name}: {info.filename!r} lacks public read/traverse bits ({oct(zperm)})"
                )

with tarfile.open(sdist_path, "r:gz") as tf:
    tmembers = tf.getmembers()
    if not tmembers:
        raise SystemExit(f"{sdist_path.name}: empty sdist archive")
    for member in tmembers:
        if member.issym() or member.islnk() or not (member.isfile() or member.isdir()):
            raise SystemExit(f"{sdist_path.name}: non-regular/symlink entry {member.name!r} rejected")
        req_bits = 0o055 if member.isdir() else 0o044
        if (member.mode & req_bits) != req_bits:
            raise SystemExit(
                f"{sdist_path.name}: {member.name!r} lacks public read/traverse bits ({oct(member.mode & 0o7777)})"
            )
PYEOF

echo "[rehearsal 8/10] CycloneDX & SPDX SBOM generation + non-empty JSON validation..."
SYFT_CHECK_FOR_APP_UPDATE=false syft dir:. \
  -o "cyclonedx-json=/tmp/bundle/pqcmap-v${VERSION}.cdx.json"
SYFT_CHECK_FOR_APP_UPDATE=false syft dir:. \
  -o "spdx-json=/tmp/bundle/pqcmap-v${VERSION}.spdx.json"
/opt/venv-test/bin/python - "$VERSION" <<'PYEOF'
import json
import pathlib
import sys

version = sys.argv[1]
bundle = pathlib.Path("/tmp/bundle")
cdx_path = bundle / f"pqcmap-v{version}.cdx.json"
spdx_path = bundle / f"pqcmap-v{version}.spdx.json"

cdx = json.loads(cdx_path.read_text(encoding="utf-8"))
if cdx.get("bomFormat") != "CycloneDX":
    raise SystemExit(f"invalid CycloneDX bomFormat: {cdx.get('bomFormat')!r}")
components = cdx.get("components")
if not isinstance(components, list) or len(components) == 0:
    raise SystemExit("CycloneDX SBOM contains zero components")

spdx = json.loads(spdx_path.read_text(encoding="utf-8"))
spdx_ver = spdx.get("spdxVersion")
if not isinstance(spdx_ver, str) or not spdx_ver.startswith("SPDX-"):
    raise SystemExit(f"invalid SPDX spdxVersion: {spdx_ver!r}")
packages = spdx.get("packages")
if not isinstance(packages, list) or len(packages) == 0:
    raise SystemExit("SPDX SBOM contains zero packages")
PYEOF

echo "[rehearsal 9/10] SHA256SUMS + Homebrew formula syntax + ephemeral loopback GPG signing..."
(
  cd /tmp/bundle &&
    LC_ALL=C sha256sum pqcmap-* pqcmap_cbom-* > SHA256SUMS
)
/opt/venv-test/bin/python scripts/render_homebrew_formula.py \
  --version "$VERSION" \
  --checksums /tmp/bundle/SHA256SUMS \
  --output /tmp/bundle/pqcmap.rb
chmod 0644 /tmp/bundle/pqcmap.rb
ruby -c /tmp/bundle/pqcmap.rb
(
  cd /tmp/bundle &&
    LC_ALL=C sha256sum pqcmap-* pqcmap.rb pqcmap_cbom-* > SHA256SUMS &&
    sha256sum -c SHA256SUMS
)
mkdir -m 0700 /tmp/gpg-gen /tmp/gpg-use
printf 'allow-loopback-pinentry\n' > /tmp/gpg-gen/gpg-agent.conf
printf 'allow-loopback-pinentry\n' > /tmp/gpg-use/gpg-agent.conf
chmod 0600 /tmp/gpg-gen/gpg-agent.conf /tmp/gpg-use/gpg-agent.conf

EPHEM_PASS="ephem-$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
printf '%s\n' "$EPHEM_PASS" | GNUPGHOME=/tmp/gpg-gen gpg --batch \
  --pinentry-mode loopback --passphrase-fd 0 \
  --quick-generate-key "PQCMap Rehearsal Signer <rehearsal@example.invalid>" ed25519 sign 1d
EXPORTED_KEY="$(printf '%s\n' "$EPHEM_PASS" | GNUPGHOME=/tmp/gpg-gen gpg --batch \
  --pinentry-mode loopback --passphrase-fd 0 \
  --armor --export-secret-keys "rehearsal@example.invalid")"
printf '%s\n' "$EPHEM_PASS" | GNUPGHOME=/tmp/gpg-use gpg --batch \
  --pinentry-mode loopback --passphrase-fd 0 \
  --import <(printf '%s' "$EXPORTED_KEY")
printf '%s\n' "$EPHEM_PASS" | GNUPGHOME=/tmp/gpg-use gpg --batch --yes \
  --pinentry-mode loopback --passphrase-fd 0 \
  --armor --detach-sign --output /tmp/bundle/SHA256SUMS.asc /tmp/bundle/SHA256SUMS
GNUPGHOME=/tmp/gpg-use gpg --verify /tmp/bundle/SHA256SUMS.asc /tmp/bundle/SHA256SUMS

/opt/venv-test/bin/python - <<'PYEOF'
import pathlib

raw = bytearray(pathlib.Path("/tmp/bundle/SHA256SUMS").read_bytes())
if not raw:
    raise SystemExit("empty SHA256SUMS")
raw[0] = ord("1") if raw[0] == ord("0") else ord("0")
pathlib.Path("/tmp/gpg-tampered-SHA256SUMS").write_bytes(bytes(raw))
PYEOF

if GNUPGHOME=/tmp/gpg-use gpg --verify /tmp/bundle/SHA256SUMS.asc /tmp/gpg-tampered-SHA256SUMS >/dev/null 2>&1; then
  echo "error: tampered SHA256SUMS unexpectedly passed gpg --verify" >&2
  exit 1
fi
GNUPGHOME=/tmp/gpg-gen gpgconf --kill gpg-agent >/dev/null 2>&1 || true
GNUPGHOME=/tmp/gpg-use gpgconf --kill gpg-agent >/dev/null 2>&1 || true
rm -rf /tmp/gpg-gen /tmp/gpg-use /tmp/gpg-tampered-SHA256SUMS

echo "[rehearsal 10/10] Offline hash-locked wheel smoke, anchored binary smoke & Starlight build..."
/opt/venv-test/bin/python - "$VERSION" <<'PYEOF'
import hashlib
import pathlib
import sys

version = sys.argv[1]
bundle = pathlib.Path("/tmp/bundle")
whl_name = f"pqcmap_cbom-{version}-py3-none-any.whl"
whl_path = bundle / whl_name
if not whl_path.is_file():
    raise SystemExit(f"missing wheel {whl_path}")
actual_sha = hashlib.sha256(whl_path.read_bytes()).hexdigest()
sums = {}
for line in (bundle / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
    if line.strip():
        digest, fname = line.split(None, 1)
        sums[fname.strip().lstrip("*")] = digest.strip()
if sums.get(whl_name) != actual_sha:
    raise SystemExit(f"wheel SHA256 mismatch against SHA256SUMS for {whl_name}")
pathlib.Path("/tmp/wheel-smoke.req").write_text(
    f"pqcmap-cbom=={version} --hash=sha256:{actual_sha}\n",
    encoding="utf-8",
)
PYEOF

/opt/venv-build/bin/python -m venv /tmp/venv-smoke
/tmp/venv-smoke/bin/pip install \
  --no-cache-dir \
  --no-index \
  --find-links /opt/wheelhouse \
  --find-links /tmp/bundle \
  --require-hashes \
  --only-binary=:all: \
  -r /opt/packaging/requirements-runtime.txt \
  -r /opt/packaging/requirements-ast.txt \
  -r /tmp/wheel-smoke.req
/tmp/venv-smoke/bin/pip check
(
  cd /tmp &&
    /tmp/venv-smoke/bin/pqcmap-cbom --version | grep -Fq "pqcmap-cbom ${VERSION}" &&
    /tmp/venv-smoke/bin/pqcmap-cbom --help >/dev/null &&
    /tmp/venv-smoke/bin/pqcmap-cbom ast-scan --help >/dev/null &&
    /tmp/venv-smoke/bin/python -c '
import io, json
from pqcmap_cbom.ast_plugin.treesitter_ast import treesitter_available
from pqcmap_cbom.correlate import correlate_scan
from pqcmap_cbom.db import connect
from pqcmap_cbom.export_cbom import export_cyclonedx
from pqcmap_cbom.ingest_wire import ingest_wire_stream
from pqcmap_cbom.nist_policy import default_policy
from pqcmap_cbom.report import build_report_payload, render_html
from pqcmap_cbom.risk import assess_risks
assert treesitter_available(), "missing tree-sitter in [ast] smoke"
pol = default_policy()
assert pol.ecc_sub384.disallow_after == "2027-12-31"
con = connect(":memory:")
rec = {
    "schema_version": "pqcmap.scan.v1",
    "scan_id": "smoke-1",
    "scanned_at": "2027-06-01T00:00:00Z",
    "scanner_version": "0.2.0",
    "endpoint_key": "tls://smoke.example.com:443",
    "target": {"host": "smoke.example.com", "port": 443, "protocol": "tls"},
    "pass1_classical": {"status": "ok", "duration_ms": 1, "tls": {"version": "TLS 1.3", "cipher_suite": "TLS_AES_256_GCM_SHA384", "curve_id": "X25519", "chain_verified": True}},
    "pass2_pqc": {"status": "ok", "duration_ms": 2, "negotiated_version": "TLS 1.3", "negotiated_cipher_suite": "TLS_AES_256_GCM_SHA384", "negotiated_curve_id": "X25519MLKEM768", "middlebox_verdict": "none"},
    "certificates": [{"position": 0, "sha256": "sha256:" + "a"*64, "spki_sha256": "sha256:" + "b"*64, "subject": "CN=smoke.example.com", "issuer": "CN=CA", "serial_hex": "01", "not_before": "2026-01-01T00:00:00Z", "not_after": "2028-01-01T00:00:00Z", "public_key_algorithm": "ECDSA", "public_key_bits": 256, "public_key_param": "P-256", "signature_algorithm": "ECDSA-SHA256"}],
    "grading": {"kex_grade": "HYBRID_NIST", "auth_grade": "CLASSICAL_DEPRECATED", "chain_auth_grade": "CLASSICAL_DEPRECATED", "pqc_readiness": "PARTIAL_KEX_ONLY", "cnsa2_compliant": False, "cnsa2_gaps": ["demo"], "middlebox_status": "none"},
}
ingest_wire_stream(con, io.StringIO(json.dumps(rec) + "\n"), "smoke.ndjson")
correlate_scan(con, "smoke-1")
assess_risks(con, "smoke-1", as_of="2027-06-01")
export_cyclonedx(con, "smoke-1", spec_version="1.7")
html = render_html(build_report_payload(con, "smoke-1"))
assert "NIST Cryptographic Algorithm Transition Timelines" in html
con.close()
print("CLEAN_TMP_AST_SMOKE_PASS")
'
)
rm -rf /tmp/venv-smoke /tmp/wheel-smoke.req

host_arch="$(uname -m)"
case "$host_arch" in
  x86_64|amd64)
    smoke_target="linux-amd64"
    ;;
  aarch64|arm64)
    smoke_target="linux-arm64"
    ;;
  *)
    echo "error: unsupported container architecture '$host_arch' for native binary smoke" >&2
    exit 1
    ;;
esac
mkdir -p /tmp/bin-smoke
tar -xzf "/tmp/bundle/pqcmap-${VERSION}-${smoke_target}.tar.gz" -C /tmp/bin-smoke
ver_out="$(/tmp/bin-smoke/pqcmap version)"
if [[ "$ver_out" != "pqcmap ${VERSION} ("* ]]; then
  echo "error: unexpected pqcmap version output '$ver_out' (expected prefix 'pqcmap ${VERSION} (')" >&2
  exit 1
fi
/tmp/bin-smoke/pqcmap help >/dev/null
rm -rf /tmp/bin-smoke

cp -R --no-dereference --preserve=mode /opt/site-node_modules /tmp/work/site/node_modules
chmod -R u+rwX /tmp/work/site/node_modules
(
  cd /tmp/work/site &&
    npm run build &&
    npm run verify:dist
)

echo "[rehearsal] verified 10/10 stages for v${VERSION}"
echo "PQCMAP_NAS_REHEARSAL_PASS"
# END_STAGE2_CONTAINER_SCRIPT
REHEARSAL_STAGE2_SH
}

emit_docker_executor_script() {
  cat <<'DOCKER_EXEC_SH'
set -euo pipefail
umask 077
STAGE_DIR="$1"
RUN_ID="$2"
IMG_TAG="$3"
CTR_NAME="$4"
KEEP_IMAGE="${KEEP_IMAGE:-0}"
WORK_PARENT="$(dirname "$STAGE_DIR")"
STAGE2_LOG=""

EXEC_CLEANED=0
exec_cleanup() {
  trap '' HUP INT TERM
  if [ "$EXEC_CLEANED" -eq 1 ]; then
    return
  fi
  EXEC_CLEANED=1
  if [ -n "$STAGE2_LOG" ]; then
    rm -f -- "$STAGE2_LOG" >/dev/null 2>&1 || true
  fi
  docker rm -f "$CTR_NAME" >/dev/null 2>&1 || true
  while IFS= read -r cid; do
    if [ -n "$cid" ]; then docker rm -f "$cid" >/dev/null 2>&1 || true; fi
  done < <(docker ps -aq --filter "label=pqcmap.rehearsal.run=${RUN_ID}" 2>/dev/null || true)
  if [ "$KEEP_IMAGE" != "1" ]; then
    docker image rm -f "$IMG_TAG" >/dev/null 2>&1 || true
    while IFS= read -r iid; do
      if [ -n "$iid" ]; then docker image rm -f "$iid" >/dev/null 2>&1 || true; fi
    done < <(docker images -q --filter "label=pqcmap.rehearsal.run=${RUN_ID}" 2>/dev/null || true)
  fi
  if [ -n "${REMOTE_WORK:-}" ] && declare -F safe_to_remove_remote_work >/dev/null 2>&1; then
    if safe_to_remove_remote_work "$REMOTE_WORK"; then
      rm -rf -- "$REMOTE_WORK" >/dev/null 2>&1 || true
    fi
  fi
}
trap exec_cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

STAGE2_LOG="$(mktemp -- "$WORK_PARENT/stage2-output.XXXXXX")"

echo "[pqcmap-rehearsal] building pinned Stage-1 rehearsal image ($IMG_TAG)..."
docker build --force-rm --label "pqcmap.rehearsal.run=${RUN_ID}" \
  -f "$STAGE_DIR/lab/Dockerfile.rehearsal" -t "$IMG_TAG" "$STAGE_DIR"

echo "[pqcmap-rehearsal] running 10-stage air-gapped Stage-2 rehearsal (--network none, 65534:65534)..."
docker run --rm -i --name "$CTR_NAME" \
  --label "pqcmap.rehearsal.run=${RUN_ID}" \
  --network none \
  --user 65534:65534 \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --read-only \
  --memory 8g --cpus 6 --pids-limit 512 \
  --tmpfs /tmp:rw,exec,nosuid,nodev,size=4g \
  --mount "type=bind,source=$STAGE_DIR,target=/src,readonly" \
  -e HOME=/tmp/home \
  -e GOCACHE=/tmp/gocache \
  -e GOPROXY=off \
  -e GOTOOLCHAIN=local \
  -e GIT_CONFIG_GLOBAL=/dev/null \
  -e GIT_CONFIG_NOSYSTEM=1 \
  -e ASTRO_TELEMETRY_DISABLED=1 \
  "$IMG_TAG" bash -s <<'STAGE2_EOF' | tee "$STAGE2_LOG"
DOCKER_EXEC_SH
  emit_rehearsal_stage2_script
  cat <<'DOCKER_EXEC_END'
STAGE2_EOF

if ! grep -Fxq "PQCMAP_NAS_REHEARSAL_PASS" "$STAGE2_LOG"; then
  echo "error: Stage-2 container exited without emitting PQCMAP_NAS_REHEARSAL_PASS sentinel" >&2
  exit 1
fi
DOCKER_EXEC_END
}

USE_LOCAL=0
EXPLICIT_REMOTE=0
REMOTE_ARG=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --local)
      USE_LOCAL=1
      shift
      ;;
    --remote)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        echo "error: --remote requires a user@host argument" >&2
        exit 1
      fi
      EXPLICIT_REMOTE=1
      REMOTE_ARG="$2"
      shift 2
      ;;
    --remote=*)
      EXPLICIT_REMOTE=1
      REMOTE_ARG="${1#--remote=}"
      if [ -z "$REMOTE_ARG" ]; then
        echo "error: --remote requires a non-empty user@host argument" >&2
        exit 1
      fi
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument '$1' (allowed: --local, --remote <user@host>, --help)" >&2
      exit 1
      ;;
  esac
done

if [ "$USE_LOCAL" -eq 1 ] && [ "$EXPLICIT_REMOTE" -eq 1 ]; then
  echo "error: --local and --remote are mutually exclusive" >&2
  exit 1
fi

HOST_UID="$(id -u)"
HOST_GID="$(id -g)"
LAB_UID="${LAB_UID:-$HOST_UID}"
LAB_GID="${LAB_GID:-$HOST_GID}"
if [[ ! "$LAB_UID" =~ ^[0-9]+$ ]] || [[ ! "$LAB_GID" =~ ^[0-9]+$ ]]; then
  echo "error: LAB_UID and LAB_GID must be numeric non-zero IDs" >&2
  exit 1
fi
if [ "$HOST_UID" -eq 0 ] || [ "$HOST_GID" -eq 0 ] || [ "$LAB_UID" -eq 0 ] || [ "$LAB_GID" -eq 0 ]; then
  echo "error: refusing to run rehearsal with UID/GID 0" >&2
  exit 1
fi
export LAB_UID LAB_GID

base_tmp="${TMPDIR:-/tmp}"
validate_base_tmp_dir "$base_tmp"
while [[ "$base_tmp" == */ && "$base_tmp" != "/" ]]; do
  base_tmp="${base_tmp%/}"
done

REMOTE_HOST=""
REMOTE_WORK_ROOT="${PQCMAP_REMOTE_WORK_ROOT:-}"
REMOTE_MODE=0

if [ "$USE_LOCAL" -eq 0 ]; then
  if [ "$EXPLICIT_REMOTE" -eq 1 ]; then
    REMOTE_HOST="$REMOTE_ARG"
    validate_remote_host_spec "$REMOTE_HOST" "--remote"
  elif [ "${PQCMAP_NAS_HOST+x}" = "x" ]; then
    if [ -z "$PQCMAP_NAS_HOST" ]; then
      echo "error: PQCMAP_NAS_HOST is set but empty; unset it or pass --local to run locally" >&2
      exit 1
    fi
    REMOTE_HOST="$PQCMAP_NAS_HOST"
    validate_remote_host_spec "$REMOTE_HOST" "PQCMAP_NAS_HOST"
  elif [ "${PQCMAP_REMOTE_HOST+x}" = "x" ]; then
    if [ -z "$PQCMAP_REMOTE_HOST" ]; then
      echo "error: PQCMAP_REMOTE_HOST is set but empty; unset it or pass --local to run locally" >&2
      exit 1
    fi
    REMOTE_HOST="$PQCMAP_REMOTE_HOST"
    validate_remote_host_spec "$REMOTE_HOST" "PQCMAP_REMOTE_HOST"
  else
    echo "error: no remote Docker host configured; set PQCMAP_NAS_HOST=user@lab-host.example, pass --remote user@host, or pass --local" >&2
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
fi

verify_clean_tree_assets

if [ "$USE_LOCAL" -eq 0 ]; then
  if ! ssh "${SSH_COMMON_OPTS[@]}" -- "$REMOTE_HOST" "$(build_ssh_cmd sh -c 'docker info >/dev/null 2>&1')" 2>/dev/null; then
    echo "error: remote Docker host '$REMOTE_HOST' unreachable or docker unavailable (refusing local fallback; pass --local explicitly)" >&2
    exit 1
  fi
  REMOTE_MODE=1
  echo "[pqcmap-rehearsal] using remote NAS Docker host: $REMOTE_HOST (ephemeral workspace)"
else
  echo "[pqcmap-rehearsal] using local Docker daemon"
fi

RUN_ID="pqcmap-rehearsal-$(date -u +%Y%m%d%H%M%S)-$$"
IMG_TAG="${RUN_ID}:ephemeral"
CTR_NAME="${RUN_ID}-run"
KEEP_IMAGE="${KEEP_IMAGE:-0}"
REMOTE_WORK=""

WORK_DIR="$(mktemp -d -- "$base_tmp/pqcmap-rehearsal.XXXXXX")"
if [ -L "$WORK_DIR" ] || [ ! -d "$WORK_DIR" ] || [ ! -O "$WORK_DIR" ]; then
  echo "error: created local workspace '$WORK_DIR' failed ownership/symlink check" >&2
  exit 1
fi
chmod 0700 -- "$WORK_DIR"
LOCAL_STAGE_DIR="$WORK_DIR/src"
CLEANED=0

cleanup() {
  trap '' HUP INT TERM
  if [ "$CLEANED" -eq 1 ]; then
    return
  fi
  CLEANED=1
  echo "[pqcmap-rehearsal] cleaning up ephemeral rehearsal artifacts ($RUN_ID)..."
  if [ "$REMOTE_MODE" -eq 1 ]; then
    local remote_clean_cmd
    remote_clean_cmd="$(build_ssh_cmd bash -s -- "$RUN_ID" "$CTR_NAME" "$IMG_TAG" "$REMOTE_WORK" "$KEEP_IMAGE")"
    {
      emit_safe_to_remove_remote_work
      cat <<'REMOTE_CLEAN_SH'
RUN_ID="$1"
CTR_NAME="$2"
IMG_TAG="$3"
REMOTE_WORK="$4"
KEEP_IMAGE="$5"
docker rm -f "$CTR_NAME" >/dev/null 2>&1 || true
while IFS= read -r cid; do
  if [ -n "$cid" ]; then docker rm -f "$cid" >/dev/null 2>&1 || true; fi
done < <(docker ps -aq --filter "label=pqcmap.rehearsal.run=${RUN_ID}" 2>/dev/null || true)
if [ "$KEEP_IMAGE" != "1" ]; then
  docker image rm -f "$IMG_TAG" >/dev/null 2>&1 || true
  while IFS= read -r iid; do
    if [ -n "$iid" ]; then docker image rm -f "$iid" >/dev/null 2>&1 || true; fi
  done < <(docker images -q --filter "label=pqcmap.rehearsal.run=${RUN_ID}" 2>/dev/null || true)
fi
if safe_to_remove_remote_work "$REMOTE_WORK"; then
  rm -rf -- "$REMOTE_WORK"
fi
REMOTE_CLEAN_SH
    } | ssh "${SSH_COMMON_OPTS[@]}" -- "$REMOTE_HOST" "$remote_clean_cmd" >/dev/null 2>&1 || true
  else
    docker rm -f "$CTR_NAME" >/dev/null 2>&1 || true
    while IFS= read -r cid; do
      if [ -n "$cid" ]; then docker rm -f "$cid" >/dev/null 2>&1 || true; fi
    done < <(docker ps -aq --filter "label=pqcmap.rehearsal.run=${RUN_ID}" 2>/dev/null || true)
    if [ "$KEEP_IMAGE" != "1" ]; then
      docker image rm -f "$IMG_TAG" >/dev/null 2>&1 || true
      while IFS= read -r iid; do
        if [ -n "$iid" ]; then docker image rm -f "$iid" >/dev/null 2>&1 || true; fi
      done < <(docker images -q --filter "label=pqcmap.rehearsal.run=${RUN_ID}" 2>/dev/null || true)
    fi
  fi
  if safe_to_remove_local_work "$WORK_DIR"; then
    rm -rf -- "$WORK_DIR"
  fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

stage_repo_locally "$LOCAL_STAGE_DIR"

if [ "$REMOTE_MODE" -eq 1 ]; then
  REMOTE_WORK="$(create_remote_workspace)"
  if ! validate_remote_work_path "$REMOTE_WORK"; then
    echo "error: remote workspace path '$REMOTE_WORK' failed safety validation" >&2
    REMOTE_WORK=""
    exit 1
  fi
  echo "[pqcmap-rehearsal] syncing clean workspace to $REMOTE_HOST:$REMOTE_WORK/src..."
  rsync -rtz --executability --delete --no-links --no-devices --no-specials --no-owner --no-group \
    -e "$RSYNC_SSH_CMD" -- "$LOCAL_STAGE_DIR/" "$REMOTE_HOST:$REMOTE_WORK/src/"

  remote_run_cmd="$(build_ssh_cmd bash -s -- "$REMOTE_WORK" "$RUN_ID" "$IMG_TAG" "$CTR_NAME" "$KEEP_IMAGE")"
  {
    emit_safe_to_remove_remote_work
    cat <<'REMOTE_EXEC_HDR'
set -euo pipefail
umask 077
REMOTE_WORK="$1"
RUN_ID="$2"
IMG_TAG="$3"
CTR_NAME="$4"
KEEP_IMAGE="${5:-0}"
export KEEP_IMAGE
REMOTE_HDR_CLEANED=0
remote_hdr_cleanup() {
  trap '' HUP INT TERM
  if [ "$REMOTE_HDR_CLEANED" -eq 1 ]; then
    return
  fi
  REMOTE_HDR_CLEANED=1
  docker rm -f "$CTR_NAME" >/dev/null 2>&1 || true
  while IFS= read -r cid; do
    if [ -n "$cid" ]; then docker rm -f "$cid" >/dev/null 2>&1 || true; fi
  done < <(docker ps -aq --filter "label=pqcmap.rehearsal.run=${RUN_ID}" 2>/dev/null || true)
  if [ "$KEEP_IMAGE" != "1" ]; then
    docker image rm -f "$IMG_TAG" >/dev/null 2>&1 || true
    while IFS= read -r iid; do
      if [ -n "$iid" ]; then docker image rm -f "$iid" >/dev/null 2>&1 || true; fi
    done < <(docker images -q --filter "label=pqcmap.rehearsal.run=${RUN_ID}" 2>/dev/null || true)
  fi
  if safe_to_remove_remote_work "$REMOTE_WORK"; then
    rm -rf -- "$REMOTE_WORK" >/dev/null 2>&1 || true
  fi
}
trap remote_hdr_cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

if ! safe_to_remove_remote_work "$REMOTE_WORK"; then
  echo "error: unsafe remote workspace '$REMOTE_WORK'" >&2
  exit 1
fi
STAGE_DIR="$REMOTE_WORK/src"
if [ -L "$STAGE_DIR" ] || [ ! -d "$STAGE_DIR" ] || [ ! -O "$STAGE_DIR" ]; then
  echo "error: unsafe remote staged directory '$STAGE_DIR'" >&2
  exit 1
fi
first_remote_link=""
IFS= read -r first_remote_link < <(find "$STAGE_DIR" -type l -print) || true
if [ -n "$first_remote_link" ]; then
  echo "error: symlink detected in remote staged workspace '$STAGE_DIR'" >&2
  exit 1
fi
chmod -R a+rX -- "$STAGE_DIR"
set -- "$STAGE_DIR" "$RUN_ID" "$IMG_TAG" "$CTR_NAME"
REMOTE_EXEC_HDR
    emit_docker_executor_script
  } | ssh "${SSH_COMMON_OPTS[@]}" -- "$REMOTE_HOST" "$remote_run_cmd"
else
  KEEP_IMAGE="$KEEP_IMAGE" emit_docker_executor_script | bash -s -- "$LOCAL_STAGE_DIR" "$RUN_ID" "$IMG_TAG" "$CTR_NAME"
fi
