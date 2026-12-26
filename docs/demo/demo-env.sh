#!/usr/bin/env bash
# Self-contained local demo environment for docs/demo/pqcmap-demo.tape.
# Launches 4 ephemeral local TLS simulators (hybrid ML-KEM-1024/ML-DSA-87,
# hybrid X25519MLKEM768 + RSA-2048, legacy TLS 1.2, and an MTU middlebox)
# so the VHS recording is 100% live, offline, and reproducible.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEMO_DIR="${1:-/tmp/pqcmap-vhs-demo}"
PID_FILE="$DEMO_DIR/pids"

stop_demo() {
  if [ -f "$PID_FILE" ]; then
    while read -r pid; do
      kill "$pid" 2>/dev/null || true
    done < "$PID_FILE"
    rm -f "$PID_FILE"
  fi
  rm -rf "$DEMO_DIR"
}

if [ "${2:-start}" = "stop" ]; then
  stop_demo
  exit 0
fi

stop_demo
mkdir -p "$DEMO_DIR/bin" "$DEMO_DIR/certs"

GO_BIN="${GO_BIN:-go}"
if [ "$GO_BIN" = "go" ] && command -v go >/dev/null 2>&1; then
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

(
  cd "$REPO_ROOT"
  CGO_ENABLED=0 GOTOOLCHAIN=auto "$GO_BIN" build -trimpath -o "$DEMO_DIR/bin/pqcmap" ./cmd/pqcmap
  CGO_ENABLED=0 GOTOOLCHAIN=auto "$GO_BIN" build -trimpath -o "$DEMO_DIR/bin/labpki" ./lab/simulators/cmd/labpki
  CGO_ENABLED=0 GOTOOLCHAIN=auto "$GO_BIN" build -trimpath -o "$DEMO_DIR/bin/labserver" ./lab/simulators/cmd/labserver
)

"$DEMO_DIR/bin/labpki" --out "$DEMO_DIR/certs" >/dev/null
cp "$DEMO_DIR/certs/lab-ca-bundle.pem" "$DEMO_DIR/ca.pem"
cp "$REPO_ROOT/lab/telemetry/theia_lab.cbom.json" "$DEMO_DIR/theia.cbom.json"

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
  --cert "$DEMO_DIR/certs/mldsa87-server-chain.pem" \
  --key "$DEMO_DIR/certs/mldsa87-server-key.pem" >/dev/null 2>&1 &
echo $! >> "$PID_FILE"

"$DEMO_DIR/bin/labserver" --mode hybrid-partial --listen 127.0.0.1:18442 \
  --cert "$DEMO_DIR/certs/rsa-server-chain.pem" \
  --key "$DEMO_DIR/certs/rsa-server-key.pem" >/dev/null 2>&1 &
echo $! >> "$PID_FILE"

"$DEMO_DIR/bin/labserver" --mode legacy --listen 127.0.0.1:18443 \
  --cert "$DEMO_DIR/certs/rsa-server-chain.pem" \
  --key "$DEMO_DIR/certs/rsa-server-key.pem" >/dev/null 2>&1 &
echo $! >> "$PID_FILE"

"$DEMO_DIR/bin/labserver" --mode mtu-mb --listen 127.0.0.1:18444 \
  --upstream 127.0.0.1:18443 --mtu-limit 1200 >/dev/null 2>&1 &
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
    stop_demo
    exit 1
  fi
done
