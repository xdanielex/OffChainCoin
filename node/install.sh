#!/usr/bin/env bash
# OffChainCoin PQ validator node 0 — one-file installer (Ubuntu/Debian, ARM or x86_64).
# Run as root on the VPS:  sudo bash install.sh
# Options: --prefix DIR --port N --public-url URL --node-name NAME --bootstrap-url URL
#          --skip-apt --no-systemd --no-firewall   (sandbox/test use)
# Idempotent: re-running keeps identity, database and admin token.
# DEMO/TEST ONLY: PQ primitives unaudited; loop KEM is NOT called post-quantum.
set -euo pipefail
PREFIX=/opt/offchaincoin-pq; PORT=8790; PUBLIC_URL=""; NODE_NAME=node0; BOOTSTRAP_URL=""
SKIP_APT=0; NO_SYSTEMD=0; NO_FIREWALL=0
while [ $# -gt 0 ]; do case "$1" in
  --prefix) PREFIX="$2"; shift 2;; --port) PORT="$2"; shift 2;;
  --public-url) PUBLIC_URL="$2"; shift 2;; --node-name) NODE_NAME="$2"; shift 2;;
  --bootstrap-url) BOOTSTRAP_URL="$2"; shift 2;;
  --skip-apt) SKIP_APT=1; shift;; --no-systemd) NO_SYSTEMD=1; shift;;
  --no-firewall) NO_FIREWALL=1; shift;;
  *) echo "unknown option: $1" >&2; exit 2;; esac; done
SRC="$(cd "$(dirname "$0")" && pwd)"
echo "== OffChainCoin PQ node installer =="
echo "prefix=$PREFIX port=$PORT node=$NODE_NAME arch=$(uname -m)"
if [ "$SKIP_APT" = 0 ]; then
  if command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq python3 build-essential libssl-dev openssl curl ca-certificates >/dev/null
  else echo "WARNING: apt-get not found; ensure python3, g++, OpenSSL 3 dev are installed" >&2; fi
fi
mkdir -p "$PREFIX"/{app,lib,data,deploy}
cp "$SRC"/app/*.py "$PREFIX/app/"
cp "$SRC"/deploy/* "$PREFIX/deploy/" 2>/dev/null || true
if [ -f "$SRC/native/src/offchaincoin_pq.cpp" ]; then
  echo "-- building native PQ library from sources ($(uname -m)) --"
  g++ -O2 -fPIC -shared -std=c++17 -DOC_PQ_NO_MAIN \
    -I"$SRC/native/include" -I"$SRC/native/src" \
    "$SRC/native/src/offchaincoin_pq.cpp" \
    "$SRC"/native/src/sign/{challenge,hash,matrix,poly,sampling,serialization,sign,util,platform_linux}.cpp \
    "$SRC/native/src/kem/loop_kem.cpp" \
    -o "$PREFIX/lib/liboffchaincoin_pq.so" -lcrypto
elif [ -f "$SRC/../native/linux-x86_64/liboffchaincoin_pq.so" ]; then
  echo "-- installing prebuilt native PQ library (linux-x86_64, sources withheld pending audit) --"
  cp "$SRC/../native/linux-x86_64/liboffchaincoin_pq.so" "$PREFIX/lib/liboffchaincoin_pq.so"
elif [ -f "$SRC/../native/linux-x86_64/liboffchaincoin_pq.so.b64" ]; then
  echo "-- decoding prebuilt native PQ library (linux-x86_64, sources withheld pending audit) --"
  base64 -d "$SRC/../native/linux-x86_64/liboffchaincoin_pq.so.b64" > "$PREFIX/lib/liboffchaincoin_pq.so"
else
  echo "ERROR: native PQ library not found (no sources, no prebuilt linux-x86_64 library)" >&2
  exit 1
fi
chmod 755 "$PREFIX/lib/liboffchaincoin_pq.so"
# admin token (kept across reinstalls)
if [ ! -f "$PREFIX/data/admin-token" ]; then
  (umask 077; openssl rand -hex 32 > "$PREFIX/data/admin-token" 2>/dev/null || \
   python3 -c "import secrets;print(secrets.token_hex(32))" > "$PREFIX/data/admin-token")
fi
chmod 600 "$PREFIX/data/admin-token"
TOKEN="$(cat "$PREFIX/data/admin-token")"
# environment file
cat > "$PREFIX/node.env" <<EOF
OCC_HOME=$PREFIX
OCC_PQ_LIB=$PREFIX/lib/liboffchaincoin_pq.so
OCC_HOST=127.0.0.1
OCC_PORT=$PORT
OCC_NODE_NAME=$NODE_NAME
OCC_PUBLIC_URL=$PUBLIC_URL
OCC_BOOTSTRAP_URL=$BOOTSTRAP_URL
OCC_WATCHDOG_EXIT=1
OCC_PQ_CONCURRENCY=2
OCC_HTTP_CONCURRENCY=16
OCC_BODY_BUDGET_MB=8
MALLOC_ARENA_MAX=2
PYTHONMALLOC=malloc
OCC_ADMIN_TOKEN=$TOKEN
EOF
chmod 600 "$PREFIX/node.env"
# Operator email notification config: separate protected file, created
# once with placeholders and preserved across reinstalls (node.env is
# rewritten above). Fill it on the node only; never commit real values.
if [ ! -f "$PREFIX/data/notify.env" ]; then
  (umask 077; cat > "$PREFIX/data/notify.env" <<'NOTIFYEOF'
# OffChainCoin governance vote email notification (optional).
# Fill on this node only, then: sudo systemctl restart offchaincoin-pq-node
OCC_OPERATOR_EMAIL=
OCC_SMTP_HOST=
OCC_SMTP_PORT=587
OCC_SMTP_USER=
OCC_SMTP_PASSWORD=
OCC_SMTP_FROM=
OCC_SMTP_TLS=starttls
OCC_NOTIFY_REMINDER_HOURS=24
NOTIFYEOF
  )
fi
chmod 600 "$PREFIX/data/notify.env"
echo "-- creating database + node PQ identity (kept if present) --"
set -a; . "$PREFIX/node.env"; set +a
python3 "$PREFIX/app/node.py" --init > "$PREFIX/data/node-public.json"
cat "$PREFIX/data/node-public.json"; echo
chmod 600 "$PREFIX/data/node-identity.json" 2>/dev/null || true
# service user + permissions (root installs only)
if [ "$(id -u)" = 0 ] && [ "$NO_SYSTEMD" = 0 ]; then
  # 1 GB t3.micro: a small swapfile turns memory spikes into a slow
  # node instead of a hung/OOM-killed one. Skip if swap already on.
  if [ -z "$(swapon --show --noheadings 2>/dev/null)" ] && [ ! -f /swapfile-occ ]; then
    if fallocate -l 512M /swapfile-occ 2>/dev/null; then
      chmod 600 /swapfile-occ; mkswap /swapfile-occ >/dev/null 2>&1 || true
      swapon /swapfile-occ 2>/dev/null || true
    fi
  fi
  id occpq >/dev/null 2>&1 || useradd --system --home "$PREFIX" --shell /usr/sbin/nologin occpq
  chown -R occpq:occpq "$PREFIX"; chmod 700 "$PREFIX/data"
  cat > /etc/systemd/system/offchaincoin-pq-node.service <<EOF
[Unit]
Description=OffChainCoin PQ validator node
After=network-online.target
Wants=network-online.target
[Service]
User=occpq
EnvironmentFile=$PREFIX/node.env
EnvironmentFile=-$PREFIX/data/notify.env
ExecStart=/usr/bin/python3 $PREFIX/app/node.py
Restart=on-failure
RestartSec=5
WatchdogSec=90
TimeoutStopSec=20
CPUQuota=150%
MemoryHigh=320M
MemoryMax=448M
TasksMax=64
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=$PREFIX/data
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now offchaincoin-pq-node
  sleep 1; systemctl --no-pager --lines=5 status offchaincoin-pq-node || true
fi
if [ "$NO_FIREWALL" = 0 ] && command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
  echo "-- ufw active: node binds 127.0.0.1 only; open 80/443 for reverse proxy, NOT $PORT --"
  ufw allow 80/tcp >/dev/null || true; ufw allow 443/tcp >/dev/null || true
fi
cat <<EOF

== DONE ==
Node identity + database: $PREFIX/data/  (identity file chmod 600, back it up encrypted)
Admin token:              $PREFIX/data/admin-token  (keep secret)
Local health check:       curl http://127.0.0.1:$PORT/health
Servers list:             curl http://127.0.0.1:$PORT/servers
HTTPS: put nginx/Caddy in front (see $PREFIX/deploy/nginx.conf.example),
       proxy to 127.0.0.1:$PORT. On Oracle Cloud also open 80/443 in the
       VCN Security List; do NOT expose port $PORT directly.
App bootstrap URL:        your https://... address (no path), in Bootstrap settings.
EOF
