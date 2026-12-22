#!/usr/bin/env bash
# Who the pod worker and the search worker let in, against LOCAL workers: that a
# pod is torn down only by its owner or an admin, and that every search route but
# the status asks for an admin.
#
# Runs each with `wrangler dev --local` (workerd and miniflare; local D1, R2 and
# KV under a throwaway directory, no remote binding, no credentials) and three
# throwaway keys. It only ever starts its own workers on 127.0.0.1, and the tests
# refuse any other address.
#
# Needs: wrangler, worker-build 0.8.4 (as grant-paging-local-relay.sh), openssl,
# curl. Env: PORT (default 8797), SKIP_BUILD=1 to reuse build/worker.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
port="${PORT:-8797}"
base="http://127.0.0.1:$port"
state="$(mktemp -d)"
wrangler_pid=""

stop() {
  if [ -n "$wrangler_pid" ]; then
    kill "$wrangler_pid" 2>/dev/null || true
    wait "$wrangler_pid" 2>/dev/null || true
    wrangler_pid=""
  fi
}
cleanup() {
  local status=$?
  if [ "$status" -ne 0 ] && [ -f "$state/wrangler.log" ]; then
    log "failed; the worker's log ends:"
    tail -40 "$state/wrangler.log" >&2
  fi
  stop
  rm -rf "$state"
}
trap cleanup EXIT

log() { printf '[worker-gates-local] %s\n' "$*" >&2; }
wrangle() {
  CI=true wrangler "$@" --local --persist-to "$state" >"$state/step.log" 2>&1 ||
    { cat "$state/step.log" >&2; exit 1; }
}
run_test() {
  cargo test --manifest-path "$root/Cargo.toml" -p nostr-bbs-governance-probe \
    --test worker_gates_local "$1" -- --ignored --nocapture
}
# start <path that answers when the worker is up> [wrangler arguments]
start() {
  local up="$1"
  shift
  log "starting wrangler dev --local in $(basename "$PWD") on $base"
  wrangler dev --local --ip 127.0.0.1 --port "$port" --persist-to "$state" "$@" \
    >"$state/wrangler.log" 2>&1 &
  wrangler_pid=$!
  for _ in $(seq 1 120); do
    if curl -sS -o /dev/null "$base$up" 2>/dev/null; then return; fi
    kill -0 "$wrangler_pid" 2>/dev/null || break
    sleep 1
  done
  log "the worker did not start:"
  tail -40 "$state/wrangler.log" >&2
  exit 1
}

pod="$root/crates/nostr-bbs-pod-worker"
search="$root/crates/nostr-bbs-search-worker"
if [ "${SKIP_BUILD:-0}" != "1" ]; then
  for worker in "$pod" "$search"; do
    log "building $(basename "$worker")"
    (cd "$worker" && worker-build --release)
  done
fi

GATES_ADMIN_SK="$(openssl rand -hex 32)"
GATES_OWNER_SK="$(openssl rand -hex 32)"
GATES_OTHER_SK="$(openssl rand -hex 32)"
export GATES_ADMIN_SK GATES_OWNER_SK GATES_OTHER_SK GATES_POD="$base" GATES_SEARCH="$base"
keys="$(run_test print_the_keys)"
key() { printf '%s\n' "$keys" | sed -n "s/^.*$1_PK=//p"; }
admin_pk="$(key ADMIN)"
owner_pk="$(key OWNER)"
other_pk="$(key OTHER)"
[ ${#admin_pk} -eq 64 ] && [ ${#owner_pk} -eq 64 ] && [ ${#other_pk} -eq 64 ] || { log "no pubkeys: $keys"; exit 1; }

cd "$pod"
replay="CREATE TABLE IF NOT EXISTS nip98_replay (event_id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);"
wrangle d1 execute nostr-bbs-auth --command "$replay"
wrangle d1 execute nostr-bbs-relay --command "CREATE TABLE whitelist (pubkey TEXT PRIMARY KEY, is_admin INTEGER NOT NULL DEFAULT 0, cohorts TEXT NOT NULL DEFAULT '[]', expires_at INTEGER); \
  INSERT INTO whitelist (pubkey, is_admin) VALUES ('$admin_pk', 1), ('$owner_pk', 0), ('$other_pk', 0);"
echo note >"$state/note.txt"
for pk in "$owner_pk" "$other_pk"; do
  wrangle r2 object put "nostr-bbs-pods/pods/$pk/note.txt" --file "$state/note.txt"
done
start /health
log "running the pod test"
run_test a_pod_is_torn_down_by_its_owner_or_an_admin
stop

cd "$search"
wrangle d1 execute nostr-bbs-auth --command "$replay"
start /health --var "ADMIN_PUBKEYS:$admin_pk"
log "running the search test"
run_test every_search_route_but_the_status_asks_for_an_admin
log "passed"
