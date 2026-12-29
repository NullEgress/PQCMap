#!/usr/bin/env bash
# Initialize an offline test ML-DSA-87 Root CA + Server Leaf using OpenSSL 3.5+/4.x.
set -euo pipefail
umask 077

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

if [ "$#" -gt 1 ]; then
  echo "Usage: $0 [output_dir]" >&2
  exit 1
fi

if [ "$#" -eq 0 ]; then
  OUT_DIR="mldsa87-ca-out"
else
  OUT_DIR="$1"
fi

case "$OUT_DIR" in
  "")
    echo "error: invalid output directory (must be non-empty)" >&2
    exit 1
    ;;
  -*)
    echo "error: invalid output directory '$OUT_DIR' (must not start with '-')" >&2
    exit 1
    ;;
  *[[:cntrl:]]*)
    echo "error: invalid output directory (must not contain control characters)" >&2
    exit 1
    ;;
esac

OUT_DIR_NORM="${OUT_DIR%"${OUT_DIR##*[!/]}"}"
if [ -z "$OUT_DIR_NORM" ]; then
  echo "error: invalid output directory '$OUT_DIR' (must not be '/')" >&2
  exit 1
fi

remaining="$OUT_DIR_NORM"
walk=""
is_abs=0
if [[ "$remaining" == /* ]]; then
  is_abs=1
  while [[ "$remaining" == /* ]]; do
    remaining="${remaining#/}"
  done
fi
while [ -n "$remaining" ]; do
  if [[ "$remaining" == */* ]]; then
    seg="${remaining%%/*}"
    remaining="${remaining#*/}"
  else
    seg="$remaining"
    remaining=""
  fi
  if [ -z "$seg" ]; then
    continue
  fi
  if [ "$seg" = "." ] || [ "$seg" = ".." ]; then
    echo "error: invalid output directory '$OUT_DIR' (must not contain '.' or '..' components)" >&2
    exit 1
  fi
  if [ "$is_abs" -eq 1 ] || [ -n "$walk" ]; then
    walk="$walk/$seg"
  else
    walk="$seg"
  fi
  if [ -L "$walk" ] && ! is_verified_darwin_ssv_link "$walk"; then
    echo "error: output directory path component '$walk' must not be a symlink" >&2
    exit 1
  fi
done

if [ -L "$OUT_DIR_NORM" ]; then
  echo "error: output directory '$OUT_DIR' must not be a symlink" >&2
  exit 1
fi

OUT_DIR="$OUT_DIR_NORM"
mkdir -m 700 -- "$OUT_DIR"

echo "Using: $(openssl version)"

# 1. Root CA (ML-DSA-87, FIPS 204 / CNSA 2.0)
openssl genpkey -algorithm ML-DSA-87 -out "$OUT_DIR/root-ca.key"
chmod 600 -- "$OUT_DIR/root-ca.key"
openssl req -new -x509 -key "$OUT_DIR/root-ca.key" \
  -subj "/O=PQCMap Lab/CN=PQCMap ML-DSA-87 Root CA" \
  -days 3650 \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$OUT_DIR/root-ca.pem"

# 2. Server leaf certificate (ML-DSA-87)
openssl genpkey -algorithm ML-DSA-87 -out "$OUT_DIR/server.key"
chmod 600 -- "$OUT_DIR/server.key"
openssl req -new -key "$OUT_DIR/server.key" \
  -subj "/O=PQCMap Lab/CN=service.internal.lab" \
  -out "$OUT_DIR/server.csr"

cat > "$OUT_DIR/server.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:service.internal.lab,DNS:localhost
EOF

openssl x509 -req -in "$OUT_DIR/server.csr" \
  -CA "$OUT_DIR/root-ca.pem" -CAkey "$OUT_DIR/root-ca.key" -CAcreateserial \
  -days 90 -extfile "$OUT_DIR/server.ext" \
  -out "$OUT_DIR/server.pem"

openssl verify -CAfile "$OUT_DIR/root-ca.pem" "$OUT_DIR/server.pem"
echo "Test ML-DSA-87 CA + leaf created in $OUT_DIR"
