#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
PIDS=()
PGDATA=""

cleanup() {
  set +e
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
  done
  if [ -n "$PGDATA" ]; then
    pg_ctl -D "$PGDATA" -m immediate stop >/dev/null 2>&1
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

# Temporary PostgreSQL cluster unless DATABASE_URL is already set.
if [ -z "${DATABASE_URL:-}" ]; then
  if ! command -v initdb >/dev/null 2>&1 || ! command -v pg_ctl >/dev/null 2>&1; then
    echo "set DATABASE_URL or put initdb and pg_ctl in PATH" >&2
    exit 1
  fi
  PGDATA="$TMP/pgdata"
  PGPORT="${PGPORT:-55432}"
  initdb -D "$PGDATA" -A trust -U postgres >/dev/null
  pg_ctl -D "$PGDATA" -l "$TMP/pg.log" -o "-p $PGPORT -k $TMP -c listen_addresses=127.0.0.1" start >/dev/null
  export DATABASE_URL="postgres://postgres@127.0.0.1:$PGPORT/postgres?sslmode=disable"
fi

SERVER_BIN="$TMP/ingest_srv"
AGENT_BIN="$TMP/agentbin"
(cd "$ROOT/server" && go build -o "$SERVER_BIN" ./cmd/ingest)
(cd "$ROOT/agent" && go build -o "$AGENT_BIN" ./cmd/agent)

PORT="${PORT:-18080}"
export DEV_INSECURE=1
export OPERATOR_TOKEN="${OPERATOR_TOKEN:-tok}"
export LISTEN_ADDR="127.0.0.1:$PORT"
export ANCHOR_KEY_FILE="$TMP/anchor.key"
export ANCHOR_LOG_FILE="$TMP/anchors.jsonl"
export ANCHOR_INTERVAL="${ANCHOR_INTERVAL:-1s}"
SERVER_URL="http://127.0.0.1:$PORT"
DB="$TMP/chaos.db"

# init agent: prints device id and public key
INIT_OUT="$("$AGENT_BIN" init-device --db "$DB")"
printf '%s\n' "$INIT_OUT"
DEV="$(printf '%s\n' "$INIT_OUT" | sed -n 's/^device_id=//p')"
PUB="$(printf '%s\n' "$INIT_OUT" | sed -n 's/^public_key=//p')"
if [ -z "$DEV" ] || [ -z "$PUB" ]; then
  echo "FAIL: init-device did not print device_id and public_key" >&2
  exit 1
fi

start_server() {
  "$SERVER_BIN" >"$TMP/server.log" 2>&1 &
  SPID=$!
  PIDS+=("$SPID")
  for _ in $(seq 1 50); do
    if curl -sf "$SERVER_URL/healthz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "FAIL: server did not start" >&2
  cat "$TMP/server.log" >&2
  exit 1
}

count_events() {
  curl -sf -H "Authorization: Bearer $OPERATOR_TOKEN" \
    "$SERVER_URL/v1/events?device_id=$DEV&limit=1000" |
    python3 -c 'import json,sys; print(len(json.load(sys.stdin)["events"]))'
}

start_server

# sync before registration must fail and keep events pending
for _ in $(seq 1 3); do
  "$AGENT_BIN" record --db "$DB" --type gps.fix --payload '{"lat":0.5}' >/dev/null
done
if "$AGENT_BIN" sync --db "$DB" --server "$SERVER_URL" >"$TMP/sync401.log" 2>&1; then
  echo "FAIL: sync before registration should fail" >&2
  exit 1
fi
PENDING401="$("$AGENT_BIN" outbox --db "$DB" | sed -n 's/^pending=//p')"
FAILED401="$("$AGENT_BIN" outbox --db "$DB" | sed -n 's/^failed=//p')"
echo "before register: pending=$PENDING401 failed=$FAILED401"
if [ "$PENDING401" != "3" ] || [ "$FAILED401" != "0" ]; then
  echo "FAIL: events lost after 401 before registration" >&2
  exit 1
fi

# register the agent public key on the server
curl -sf -X POST "$SERVER_URL/v1/admin/devices" \
  -H "Authorization: Bearer $OPERATOR_TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"device_id\":\"$DEV\",\"key_id\":\"default\",\"public_key\":\"$PUB\"}" >"$TMP/register.json"
if grep -q private_key "$TMP/register.json"; then
  echo "FAIL: register response contains a private key" >&2
  exit 1
fi
"$AGENT_BIN" sync --db "$DB" --server "$SERVER_URL"

# batch 1: 50 events
for _ in $(seq 1 50); do
  "$AGENT_BIN" record --db "$DB" --type gps.fix --payload '{"lat":1.0}' >/dev/null
done
"$AGENT_BIN" sync --db "$DB" --server "$SERVER_URL"

# stop server (partition)
kill "$SPID" 2>/dev/null || true
wait "$SPID" 2>/dev/null || true
sleep 1

# batch 2: 50 events while server is down
for _ in $(seq 1 50); do
  "$AGENT_BIN" record --db "$DB" --type gps.fix --payload '{"lat":2.0}' >/dev/null
done

# restart server and sync all pending events
start_server
"$AGENT_BIN" sync --db "$DB" --server "$SERVER_URL"

# verify count = 103 (3 before registration + 50 + 50)
COUNT="$(count_events)"
echo "server events: $COUNT"
if [ "$COUNT" != "103" ]; then
  echo "FAIL: expected 103 got $COUNT" >&2
  exit 1
fi

# outbox empty
OUTBOX="$("$AGENT_BIN" outbox --db "$DB")"
PENDING="$(printf '%s\n' "$OUTBOX" | sed -n 's/^pending=//p')"
FAILED="$(printf '%s\n' "$OUTBOX" | sed -n 's/^failed=//p')"
echo "pending: $PENDING failed: $FAILED"
if [ "$PENDING" != "0" ] || [ "$FAILED" != "0" ]; then
  echo "FAIL: outbox not empty" >&2
  exit 1
fi

# resync -> duplicates, still 103
"$AGENT_BIN" sync --db "$DB" --server "$SERVER_URL"
COUNT2="$(count_events)"
echo "after resync: $COUNT2"
if [ "$COUNT2" != "103" ]; then
  echo "FAIL: duplicates" >&2
  exit 1
fi

# chain and external anchor verification
VERIFY="$(curl -sf -H "Authorization: Bearer $OPERATOR_TOKEN" "$SERVER_URL/v1/admin/verify-chain?device_id=$DEV")"
echo "verify-chain: $VERIFY"
if ! printf '%s' "$VERIFY" | grep -q '"ok":true'; then
  echo "FAIL: verify-chain failed" >&2
  exit 1
fi

echo "CHAOS TEST PASSED"
exit 0
