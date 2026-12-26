#!/bin/sh
# BadTower Station single-process production entrypoint: runs the pre-bundled
# worker directly under workerd (no npm, wrangler, esbuild, or inspector) with
# HTTPS on a mounted private CA and persistent SQLite Durable Objects storage.
set -eu

VARS_FILE="${BADTOWER_VARS_FILE:-/run/badtower/.dev.vars}"
CERT_FILE="${BADTOWER_TLS_CERT:-/run/badtower/server.crt}"
KEY_FILE="${BADTOWER_TLS_KEY:-/run/badtower/server.key}"
STATE_DIR="${BADTOWER_STATE_DIR:-/app/data/state/v3/do}"
LISTEN_ADDR="${BADTOWER_LISTEN_ADDR:-0.0.0.0:8787}"
WORKER_BUNDLE="${BADTOWER_WORKER_BUNDLE:-/app/dist/worker.js}"
WORKERD_BIN="${BADTOWER_WORKERD_BIN:-/usr/local/bin/workerd}"
RUNTIME_DIR="${TMPDIR:-/tmp}/workerd"

BADTOWER_PLAN="${BADTOWER_PLAN:-free}"
BADTOWER_MAILBOX_CAPACITY_BYTES="${BADTOWER_MAILBOX_CAPACITY_BYTES:-1000000000}"
BADTOWER_ALLOW_PLAINTEXT="${BADTOWER_ALLOW_PLAINTEXT:-false}"
BADTOWER_STATION_KEY="${BADTOWER_STATION_KEY:-}"
BADTOWER_METRICS_KEY="${BADTOWER_METRICS_KEY:-}"

if [ -f "$VARS_FILE" ]; then
  while IFS= read -r raw_line || [ -n "$raw_line" ]; do
    line=$(printf '%s' "$raw_line" | tr -d '\r')
    case "$line" in
      ''|'#'*) continue ;;
      *=*)
        key=${line%%=*}
        val=${line#*=}
        case "$val" in
          \"*\") val=${val#\"}; val=${val%\"} ;;
          \'*\') val=${val#\'}; val=${val%\'} ;;
        esac
        case "$key" in
          BADTOWER_PLAN) BADTOWER_PLAN="$val" ;;
          BADTOWER_MAILBOX_CAPACITY_BYTES) BADTOWER_MAILBOX_CAPACITY_BYTES="$val" ;;
          BADTOWER_ALLOW_PLAINTEXT) BADTOWER_ALLOW_PLAINTEXT="$val" ;;
          BADTOWER_STATION_KEY) BADTOWER_STATION_KEY="$val" ;;
          BADTOWER_METRICS_KEY) BADTOWER_METRICS_KEY="$val" ;;
        esac
        ;;
    esac
  done < "$VARS_FILE"
fi

if [ -z "$BADTOWER_STATION_KEY" ] || [ -z "$BADTOWER_METRICS_KEY" ]; then
  echo "badtower: BADTOWER_STATION_KEY and BADTOWER_METRICS_KEY are required" >&2
  exit 1
fi

capnp_escape() {
  printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

PLAN_ESC=$(capnp_escape "$BADTOWER_PLAN")
CAP_ESC=$(capnp_escape "$BADTOWER_MAILBOX_CAPACITY_BYTES")
PLAIN_ESC=$(capnp_escape "$BADTOWER_ALLOW_PLAINTEXT")
STATION_ESC=$(capnp_escape "$BADTOWER_STATION_KEY")
METRICS_ESC=$(capnp_escape "$BADTOWER_METRICS_KEY")
STATE_ESC=$(capnp_escape "$STATE_DIR")
ADDR_ESC=$(capnp_escape "$LISTEN_ADDR")

umask 077
mkdir -p "$STATE_DIR" "$RUNTIME_DIR"
ln -sf "$WORKER_BUNDLE" "$RUNTIME_DIR/worker.js"
ln -sf "$KEY_FILE" "$RUNTIME_DIR/server.key"
ln -sf "$CERT_FILE" "$RUNTIME_DIR/server.crt"

cat <<EOF > "$RUNTIME_DIR/station.capnp"
using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  services = [
    ( name = "badtower", worker = .badtowerWorker ),
    ( name = "do-storage", disk = ( path = "$STATE_ESC", writable = true ) ),
  ],
  sockets = [
    (
      name = "https",
      address = "$ADDR_ESC",
      https = (
        tlsOptions = (
          keypair = (
            privateKey = embed "server.key",
            certificateChain = embed "server.crt",
          ),
        ),
      ),
      service = "badtower",
    ),
  ],
);

const badtowerWorker :Workerd.Worker = (
  modules = [
    ( name = "worker.js", esModule = embed "worker.js" ),
  ],
  compatibilityDate = "2026-08-13",
  durableObjectNamespaces = [
    ( className = "Mailbox", uniqueKey = "badtower-Mailbox", enableSql = true ),
    ( className = "BlindRoom", uniqueKey = "badtower-BlindRoom", enableSql = true ),
  ],
  durableObjectStorage = ( localDisk = "do-storage" ),
  bindings = [
    ( name = "MAILBOX", durableObjectNamespace = "Mailbox" ),
    ( name = "BLIND_ROOM", durableObjectNamespace = "BlindRoom" ),
    ( name = "BADTOWER_PLAN", text = "$PLAN_ESC" ),
    ( name = "BADTOWER_MAILBOX_CAPACITY_BYTES", text = "$CAP_ESC" ),
    ( name = "BADTOWER_ALLOW_PLAINTEXT", text = "$PLAIN_ESC" ),
    ( name = "BADTOWER_STATION_KEY", text = "$STATION_ESC" ),
    ( name = "BADTOWER_METRICS_KEY", text = "$METRICS_ESC" ),
  ],
);
EOF

exec "$WORKERD_BIN" serve --experimental "$RUNTIME_DIR/station.capnp"
