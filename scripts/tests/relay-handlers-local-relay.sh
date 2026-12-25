#!/usr/bin/env bash
# The relay worker's handlers against a LOCAL relay worker: that they ask the
# rules the unit tests cover (event shape, bans and their cache, the first
# decision gate, a card's zone, the form of an approval request in both gate
# modes, the admin routes' 404s, epoch recording), and that check-whitelist
# does not tell a stranger of an admin by ADMIN_PUBKEYS.
#
# Runs the relay with `wrangler dev --local` (workerd and miniflare, a local D1
# under a throwaway directory, no remote binding, no credentials) and four
# throwaway keys. Triage is off, so nothing is sent to a model. Never point this
# at a deployed relay: it only ever starts its own on 127.0.0.1, and the test
# refuses any other address.
#
# Needs: wrangler, worker-build 0.8.4 (as grant-paging-local-relay.sh), openssl,
# curl. Env: PORT (default 8799), SKIP_BUILD=1 to reuse build/worker,
# START_WAIT_SECS (default 600): how long a worker may take to answer, which
# includes the build `wrangler dev` runs.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
worker="$root/crates/nostr-bbs-relay-worker"
port="${PORT:-8799}"
start_wait="${START_WAIT_SECS:-600}"
url="ws://127.0.0.1:$port"
state="$(mktemp -d)"
wrangler_pid=""
config=""

cleanup() {
  local status=$?
  if [ "$status" -ne 0 ] && [ -f "$state/wrangler.log" ]; then
    log "failed; the worker's log ends:"
    tail -40 "$state/wrangler.log" >&2
  fi
  if [ -n "$wrangler_pid" ]; then
    kill "$wrangler_pid" 2>/dev/null || true
    wait "$wrangler_pid" 2>/dev/null || true
  fi
  rm -rf "$state" ${config:+"$config"}
}
trap cleanup EXIT

log() { printf '[relay-handlers-local] %s\n' "$*" >&2; }
d1() {
  CI=true wrangler d1 execute "$1" --local --persist-to "$state" --command "$2" \
    >"$state/d1.log" 2>&1 || { cat "$state/d1.log" >&2; exit 1; }
}
run_test() {
  cargo test --manifest-path "$root/Cargo.toml" -p nostr-bbs-governance-probe \
    --test relay_handlers_local "$1" -- --ignored --nocapture
}
# Each different line, from its first word on, of a move the gate would refuse.
would_refuse() {
  sed -n 's/\x1b\[[0-9;]*m//g; s/^.*\(kanban approval gate (warn): .*\)$/\1/p' "$state/wrangler.log" | LC_ALL=C sort -u
}
# No line of the kanban gate holds an event id or a key.
gate_log_names_nothing() {
  if grep -E 'kanban (approval|deletion) gate' "$state/wrangler.log" | grep -Eq '[0-9a-f]{64}'; then
    log "a line of the kanban gate names an event or a key"
    exit 1
  fi
}

if [ "${SKIP_BUILD:-0}" != "1" ]; then
  log "building the relay worker"
  (cd "$worker" && worker-build --release)
fi
[ -f "$worker/build/worker/shim.mjs" ] || { log "no build/worker/shim.mjs"; exit 1; }

RELAY_ADMIN_SK="$(openssl rand -hex 32)"
RELAY_MEMBER_SK="$(openssl rand -hex 32)"
RELAY_WRITER_SK="$(openssl rand -hex 32)"
RELAY_READER_SK="$(openssl rand -hex 32)"
RELAY_SUSPENDED_SK="$(openssl rand -hex 32)"
RELAY_STRANGER_SK="$(openssl rand -hex 32)"
# A key that only ADMIN_PUBKEYS names. It signs nothing.
RELAY_LISTED_PK="$(printf 'a1%.0s' $(seq 1 32))"
export RELAY_ADMIN_SK RELAY_MEMBER_SK RELAY_WRITER_SK RELAY_READER_SK RELAY_HANDLERS_LOCAL="$url"
export RELAY_SUSPENDED_SK RELAY_STRANGER_SK RELAY_LISTED_PK
keys="$(run_test print_the_keys)"
admin_pk="$(printf '%s\n' "$keys" | sed -n 's/^.*ADMIN_PK=//p')"
member_pk="$(printf '%s\n' "$keys" | sed -n 's/^.*MEMBER_PK=//p')"
writer_pk="$(printf '%s\n' "$keys" | sed -n 's/^.*WRITER_PK=//p')"
reader_pk="$(printf '%s\n' "$keys" | sed -n 's/^.*READER_PK=//p')"
[ ${#writer_pk} -eq 64 ] && [ ${#reader_pk} -eq 64 ] || { log "no writer or reader pubkey: $keys"; exit 1; }
suspended_pk="$(printf '%s\n' "$keys" | sed -n 's/^.*SUSPENDED_PK=//p')"
[ ${#suspended_pk} -eq 64 ] || { log "no suspended pubkey: $keys"; exit 1; }
[ ${#member_pk} -eq 64 ] && [ ${#admin_pk} -eq 64 ] || { log "no pubkeys: $keys"; exit 1; }

cd "$worker"
# event_tags comes from migration 0004 only; made before the first request, so
# the worker's ensure_schema() installs its tag trigger on it.
d1 nostr-bbs-relay "CREATE TABLE IF NOT EXISTS event_tags (event_id TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0); \
  CREATE INDEX IF NOT EXISTS idx_event_tags_lookup ON event_tags(name, value, event_id); \
  CREATE INDEX IF NOT EXISTS idx_event_tags_event ON event_tags(event_id);"
d1 nostr-bbs-auth "CREATE TABLE IF NOT EXISTS nip98_replay (event_id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);"
zones='[{"id":"sealed","required_cohorts":["a"],"visibility":"hidden","encrypted":true},{"id":"plain","required_cohorts":["a"],"visibility":"hidden"},{"id":"other","required_cohorts":["b"],"visibility":"hidden"}]'
# Three switches written without quotes, which `--var` cannot say: it always
# sends text. The test needs rotation to be on, and push makes its own tables.
config="$worker/wrangler.unquoted.toml"
sed -E -e '/^(ZONE_ROTATION|PUSH)_ENABLED *=/d' \
  -e 's/^\[vars\].*/&\nZONE_ROTATION_ENABLED = true\nENCRYPTION_ENABLED = true\nPUSH_ENABLED = true/' wrangler.toml >"$config"
grep -qx 'ZONE_ROTATION_ENABLED = true' "$config" || { log "no [vars] in wrangler.toml"; exit 1; }
# says <pubkey> <isAdmin> <isWhitelisted>: what check-whitelist answers of a key.
says() {
  local got part
  got="$(curl -fsS "http://127.0.0.1:$port/api/check-whitelist?pubkey=$1")"
  for part in "\"isAdmin\":$2" "\"isWhitelisted\":$3"; do
    grep -qF "$part" <<<"$got" || { log "check-whitelist of $1: no $part in $got"; exit 1; }
  done
}
# start_worker <approval gate mode>
start_worker() {
  log "starting wrangler dev --local on $url, approval gate $1"
  wrangler dev --local --ip 127.0.0.1 --port "$port" --persist-to "$state" \
    --var "RELAY_URL:$url" --var "RATE_LIMIT_MSGS_PER_SEC:100000" --var "AUTH_MODE:nip42" \
    --var "ZONE_CONFIG:$zones" --config "$config" \
    --var "JEV_TRIAGE:0" --var "KANBAN_APPROVAL_GATE:$1" --var "ADMIN_PUBKEYS:$RELAY_LISTED_PK" \
    >"$state/wrangler.log" 2>&1 &
  wrangler_pid=$!
  for _ in $(seq 1 "$start_wait"); do
    if curl -fsS "http://127.0.0.1:$port/api/check-whitelist?pubkey=$(printf '0%.0s' $(seq 1 64))" >/dev/null 2>&1; then
      break
    fi
    kill -0 "$wrangler_pid" 2>/dev/null || { log "wrangler exited:"; tail -40 "$state/wrangler.log" >&2; exit 1; }
    sleep 1
  done
}
start_worker enforce

now="$(date +%s)"
d1 nostr-bbs-relay "INSERT INTO whitelist (pubkey, added_at, is_admin, cohorts) VALUES ('$admin_pk', $now, 1, '[]'), \
  ('$member_pk', $now, 0, '[\"b\"]'), ('$writer_pk', $now, 0, '[\"a\"]'), \
  ('$reader_pk', $now, 0, '[\"a\"]'); \
  INSERT INTO whitelist (pubkey, added_at, is_admin, cohorts, suspended_until) VALUES \
  ('$suspended_pk', $now, 0, '[\"a\"]', $((now + 86400))); \
  INSERT INTO agent_registry (pubkey, name, registered_by, registered_at) VALUES ('$member_pk', 'test', '$admin_pk', $now);"

# Boards from before the rule on empty zones: the relay would refuse them now.
old_board() { # <id digit> <pubkey> <d>
  printf "('%s', '%s', %s, 30301, '[[\"d\",\"%s\"],[\"title\",\"B\"],[\"col\",\"todo\",\"To do\",\"0\"],[\"zone\",\"\"]]', '', '%s', '%s', %s)" \
    "$(printf "$1%.0s" $(seq 1 64))" "$2" "$((now - 1000))" "$3" "$(printf '0%.0s' $(seq 1 128))" "$3" "$((now - 1000))"
}
d1 nostr-bbs-relay "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig, d_tag, received_at) VALUES \
  $(old_board 1 "$admin_pk" old-admin), $(old_board 2 "$member_pk" old-own), $(old_board 3 "$member_pk" old-gone);"

log "asking check-whitelist"
# Unsigned, so nobody is told that ADMIN_PUBKEYS names a key.
says "$RELAY_LISTED_PK" false false
says "$admin_pk" true true
says "$member_pk" false true
says "$(printf 'b2%.0s' $(seq 1 32))" false false
# Signed: a member hears of the listed admin, a stranger and a suspended member do not.
run_test a_signed_question_about_a_listed_admin_is_answered_by_who_asks

log "running the test"
run_test the_handlers_ask_the_rules
# PUSH_ENABLED was read, and read as on: the worker made the table.
d1 nostr-bbs-relay "SELECT COUNT(*) FROM push_subscriptions;"
run_test a_move_without_an_approval_is_refused_while_the_gate_enforces
if [ -n "$(would_refuse)" ]; then log "an enforcing gate logs what it would refuse"; exit 1; fi
gate_log_names_nothing

kill "$wrangler_pid"
wait "$wrangler_pid" 2>/dev/null || true
start_worker warn
run_test a_request_no_approver_could_sign_for_is_stored_while_the_gate_warns
warned="$(grep -F 'kanban request form (warn)' "$state/wrangler.log" || true)"
for why in unclear_tag missing_tag other_case bad_board; do
  case "$warned" in *"would refuse: kanban_request_$why"*) ;; *) log "not logged: $why"; exit 1 ;; esac
done
if printf '%s\n' "$warned" | grep -Eq '[0-9a-f]{64}'; then log "a warning names an event or a key"; exit 1; fi
run_test a_move_without_an_approval_is_stored_while_the_gate_warns
logged="$(would_refuse)"
for why in deletion_entry missing; do
  printf '%s\n' "$logged" | grep -qx "kanban approval gate (warn): would refuse: kanban_approval_$why" \
    || { log "not logged: $why; the gate logged: $logged"; exit 1; }
done
if printf '%s\n' "$logged" | grep -qvxE 'kanban approval gate \(warn\): would refuse: kanban_approval_[a-z_]+'; then
  log "a line is more than its reason: $logged"
  exit 1
fi
gate_log_names_nothing
log "passed against $url"
