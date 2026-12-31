#!/usr/bin/env bash
# The relay worker's handlers against a LOCAL relay worker: that they ask the
# rules the unit tests cover (event shape, bans, mutes, suspension and silence, the first
# decision gate, a card's zone, the form of an approval request in both gate
# modes, the admin routes' 404s, epoch recording, a deletion while an index is
# missing, every post, card and calendar event a comment names, by any tag, who may send a
# private message).
#
# Runs the relay with `wrangler dev --local` (workerd and miniflare, a local D1
# under a throwaway directory, no remote binding, no credentials) and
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
# Never registered: it signs gift wraps.
RELAY_ONE_TIME_SK="$(openssl rand -hex 32)"
# A configured recipient, and somebody who joins during a test.
RELAY_SERVICE_SK="$(openssl rand -hex 32)"
RELAY_NEWCOMER_SK="$(openssl rand -hex 32)"
# A device key of the writer's, and an admin of the configuration who has no member row.
RELAY_DEVICE_SK="$(openssl rand -hex 32)"
RELAY_CONFIGURED_SK="$(openssl rand -hex 32)"
export RELAY_SERVICE_SK RELAY_NEWCOMER_SK RELAY_DEVICE_SK RELAY_CONFIGURED_SK
export RELAY_ADMIN_SK RELAY_MEMBER_SK RELAY_WRITER_SK RELAY_READER_SK RELAY_ONE_TIME_SK RELAY_HANDLERS_LOCAL="$url"
keys="$(run_test print_the_keys)"
admin_pk="$(printf '%s\n' "$keys" | sed -n 's/^.*ADMIN_PK=//p')"
member_pk="$(printf '%s\n' "$keys" | sed -n 's/^.*MEMBER_PK=//p')"
writer_pk="$(printf '%s\n' "$keys" | sed -n 's/^.*WRITER_PK=//p')"
reader_pk="$(printf '%s\n' "$keys" | sed -n 's/^.*READER_PK=//p')"
service_pk="$(printf '%s\n' "$keys" | sed -n 's/^.*SERVICE_PK=//p')"
device_pk="$(printf '%s\n' "$keys" | sed -n 's/^.*DEVICE_PK=//p')"
configured_pk="$(printf '%s\n' "$keys" | sed -n 's/^.*CONFIGURED_PK=//p')"
[ ${#service_pk} -eq 64 ] || { log "no service pubkey: $keys"; exit 1; }
[ ${#device_pk} -eq 64 ] && [ ${#configured_pk} -eq 64 ] || { log "no device or admin pubkey: $keys"; exit 1; }
[ ${#writer_pk} -eq 64 ] && [ ${#reader_pk} -eq 64 ] || { log "no writer or reader pubkey: $keys"; exit 1; }
[ ${#member_pk} -eq 64 ] && [ ${#admin_pk} -eq 64 ] || { log "no pubkeys: $keys"; exit 1; }

cd "$worker"
# event_tags comes from migration 0004 only; made before the first request, so
# the worker's ensure_schema() installs its tag trigger on it.
d1 nostr-bbs-relay "CREATE TABLE IF NOT EXISTS event_tags (event_id TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0); \
  CREATE INDEX IF NOT EXISTS idx_event_tags_lookup ON event_tags(name, value, event_id); \
  CREATE INDEX IF NOT EXISTS idx_event_tags_event ON event_tags(event_id);"
d1 nostr-bbs-auth "CREATE TABLE IF NOT EXISTS nip98_replay (event_id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);"
zones='[{"id":"sealed","required_cohorts":["a"],"visibility":"hidden","encrypted":true},{"id":"plain","required_cohorts":["a"],"visibility":"hidden"},{"id":"business","required_cohorts":["business"],"visibility":"hidden"},{"id":"other","required_cohorts":["b"],"visibility":"hidden"}]'
# Three switches written without quotes, which `--var` cannot say: it always
# sends text. The test needs rotation to be on, and push makes its own tables.
config="$worker/wrangler.unquoted.toml"
sed -E -e '/^(ZONE_ROTATION|PUSH)_ENABLED *=/d' \
  -e 's/^\[vars\].*/&\nZONE_ROTATION_ENABLED = true\nENCRYPTION_ENABLED = true\nPUSH_ENABLED = true/' wrangler.toml >"$config"
grep -qx 'ZONE_ROTATION_ENABLED = true' "$config" || { log "no [vars] in wrangler.toml"; exit 1; }
# start_worker <approval gate mode> [more arguments]
start_worker() {
  log "starting wrangler dev --local on $url, approval gate $1"
  wrangler dev --local --ip 127.0.0.1 --port "$port" --persist-to "$state" \
    --var "RELAY_URL:$url" --var "RATE_LIMIT_MSGS_PER_SEC:100000" --var "AUTH_MODE:nip42" \
    --var "INGRESS_RECIPIENTS:[{\"label\":\"service\",\"pubkey\":\"$service_pk\",\"role\":\"primary\"}]" \
    --var "ZONE_CONFIG:$zones" --config "$config" \
    --var "JEV_TRIAGE:0" --var "KANBAN_APPROVAL_GATE:$1" "${@:2}" \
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
start_worker enforce --var "DEVICE_KEYS_ENABLED:true" --var "ADMIN_PUBKEYS:$configured_pk"

now="$(date +%s)"
d1 nostr-bbs-relay "INSERT INTO whitelist (pubkey, added_at, is_admin, cohorts) VALUES ('$admin_pk', $now, 1, '[]'), \
  ('$member_pk', $now, 0, '[\"b\"]'), ('$writer_pk', $now, 0, '[\"a\",\"business\"]'), \
  ('$reader_pk', $now, 0, '[\"a\"]'); \
  INSERT INTO agent_registry (pubkey, name, registered_by, registered_at) VALUES ('$member_pk', 'test', '$admin_pk', $now); \
  CREATE TABLE IF NOT EXISTS device_keys (device_pubkey TEXT PRIMARY KEY, owner_pubkey TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0); \
  INSERT INTO device_keys (device_pubkey, owner_pubkey) VALUES ('$device_pk', '$writer_pk');"

# Boards from before the rule on empty zones: the relay would refuse them now.
old_board() { # <id digit> <pubkey> <d>
  printf "('%s', '%s', %s, 30301, '[[\"d\",\"%s\"],[\"title\",\"B\"],[\"col\",\"todo\",\"To do\",\"0\"],[\"zone\",\"\"]]', '', '%s', '%s', %s)" \
    "$(printf "$1%.0s" $(seq 1 64))" "$2" "$((now - 1000))" "$3" "$(printf '0%.0s' $(seq 1 128))" "$3" "$((now - 1000))"
}
d1 nostr-bbs-relay "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig, d_tag, received_at) VALUES \
  $(old_board 1 "$admin_pk" old-admin), $(old_board 2 "$member_pk" old-own), $(old_board 3 "$member_pk" old-gone);"

log "running the test"
run_test members_and_configured_services_send_private_messages
# From here on the relay has one admin, who may lift their own suspension.
kill "$wrangler_pid"
wait "$wrangler_pid" 2>/dev/null || true
start_worker enforce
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

# An encrypted post in the encrypted zone, then the indexes its lookups name are
# gone. Writer, reader and member may report (TL1), so that a report reaches its lookup;
# the member was removed above and is let in again.
RELAY_SEALED_ORIGINAL="$(openssl rand -hex 32)"
export RELAY_SEALED_ORIGINAL
envelope="$(openssl rand -hex 32)"
export RELAY_SEALED_ENVELOPE="$envelope"
late="$(openssl rand -hex 32)"
stored_post() { # <id> <tags>
  printf "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig) VALUES ('%s', '%s', %s, 42, '%s', 'x', '%s');" \
    "$1" "$admin_pk" "$now" "$2" "$(printf '0%.0s' $(seq 1 128))"
}
sealed_tags="[[\"e\",\"$(printf 'c%.0s' $(seq 1 64))\",\"\",\"root\"],[\"zk\",\"sealed\",\"1\",\"$admin_pk\"],[\"sealed\",\"$RELAY_SEALED_ORIGINAL\",\"1\"]]"
open_tags="[[\"e\",\"$(printf 'b%.0s' $(seq 1 64))\",\"\",\"root\"]]"
open_posts="$(for i in $(seq 1 9); do stored_post "$(printf "${i}d%.0s" $(seq 1 32))" "$open_tags"; done)"
d1 nostr-bbs-relay "$(stored_post "$envelope" "$sealed_tags") $open_posts \
  INSERT INTO channel_zones (channel_id, zone) VALUES ('$(printf 'c%.0s' $(seq 1 64))', 'sealed'); \
  UPDATE whitelist SET trust_level = 1 WHERE pubkey IN ('$writer_pk', '$reader_pk'); \
  INSERT OR REPLACE INTO whitelist (pubkey, added_at, is_admin, cohorts, trust_level) VALUES ('$member_pk', $now, 0, '[\"b\"]', 1); \
  DROP INDEX idx_event_tags_lookup; DROP INDEX idx_event_tags_event;"
# copies <count>: whether so many copies of that post are stored.
copies() {
  d1 nostr-bbs-relay "SELECT 'copies' || '=' || COUNT(*) AS found FROM events WHERE id IN ('$envelope', '$late');"
  grep -qF "copies=$1" "$state/d1.log"
}
kill "$wrangler_pid"
wait "$wrangler_pid" 2>/dev/null || true
start_worker warn
run_test what_needs_an_encrypted_post_is_refused_while_an_index_is_missing
grep -qF 'schema check: missing index idx_event_tags_lookup, idx_event_tags_event:' "$state/wrangler.log" \
  || { log "the missing indexes are not logged"; exit 1; }
copies 1 || { log "the encrypted post is not there"; exit 1; }
d1 nostr-bbs-relay "SELECT 'refused' || '=' || COUNT(*) AS found FROM events WHERE kind IN (5, 7, 1111, 1984) AND instr(tags, '$RELAY_SEALED_ORIGINAL') > 0;"
grep -qF 'refused=0' "$state/d1.log" || { log "a refused event is stored"; exit 1; }
# The repair is the one the log gives.
repair="$(sed -n 's/\x1b\[[0-9;]*m//g; s/^.*schema check: missing index .* Run: \(CREATE INDEX .*;\).*$/\1/p' "$state/wrangler.log" | head -1)"
[ -n "$repair" ] || { log "the log gives no repair"; exit 1; }
d1 nostr-bbs-relay "$repair"
# The relay remembers a failed lookup for 5 seconds.
sleep 6
run_test every_post_named_counts_whoever_writes
d1 nostr-bbs-relay "SELECT 'refused' || '=' || COUNT(*) AS found FROM events WHERE kind IN (7, 1111, 1984) AND instr(tags, '$RELAY_SEALED_ORIGINAL') > 0;"
grep -qF 'refused=0' "$state/d1.log" || { log "a refused event is stored"; exit 1; }
run_test every_form_of_reference_is_judged_by_where_it_leads
run_test what_someone_cannot_read_they_cannot_write_about
run_test a_refusal_is_the_same_for_what_is_there_and_what_is_not
# A channel of a zone that the writer and the reader are in, and nine of no zone.
d1 nostr-bbs-relay "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig) VALUES \
  ('$(printf 'd%.0s' $(seq 1 64))', '$admin_pk', $((now - 9000)), 40, '[]', '{\"name\":\"d\"}', '$(printf '0%.0s' $(seq 1 128))'); \
  INSERT INTO channel_zones (channel_id, zone) VALUES ('$(printf 'd%.0s' $(seq 1 64))', 'plain'); \
  INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig) SELECT printf('%064d', value), \
    '$admin_pk', $((now - 9000)), 40, '[]', '{\"name\":\"open\"}', '$(printf '0%.0s' $(seq 1 128))' \
    FROM json_each('[0,1,2,3,4,5,6,7,9]');"
run_test what_someone_cannot_read_changes_no_answer_of_theirs
run_test a_count_over_many_channels_is_of_what_its_reader_may_read
reports() { RELAY_ADMIN_READS="$1" run_test a_report_is_read_by_its_writer_and_an_admin_in_good_standing; }
reports yes
for state_of_admin in "suspended_until = 99999999999" "suspended_until = NULL, silenced = 1"; do
  d1 nostr-bbs-relay "UPDATE whitelist SET $state_of_admin WHERE pubkey = '$admin_pk';"
  reports no
done
d1 nostr-bbs-relay "UPDATE whitelist SET silenced = 0 WHERE pubkey = '$admin_pk';"
run_test a_message_names_few_events_and_follow_ups_have_a_rate
# The relay remembers who is an admin, so it starts anew, and the flags go after that.
kill "$wrangler_pid"
wait "$wrangler_pid" 2>/dev/null || true
start_worker warn --var "RECIPIENT_KEYS_ENABLED:true"
# An inbox key of the reader's. Then three posts of somebody in a channel of no zone,
# and later ones in the reader's zone, more than a card is made from.
RELAY_INBOX_KEY="$(openssl rand -hex 32)"
RELAY_CARD_AUTHOR="$(openssl rand -hex 32)"
export RELAY_INBOX_KEY RELAY_CARD_AUTHOR
card_posts() { # <id prefix> <first second> <channel digit> <how many> [topic]
  printf "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig) \
    WITH RECURSIVE n(v) AS (SELECT 1 UNION ALL SELECT v + 1 FROM n WHERE v < %s) \
    SELECT printf('%s%%062d', v), '%s', %s + v, 42, '[[\"e\",\"%s\",\"\",\"root\"]%s]', '', '' FROM n;" \
    "$4" "$1" "$RELAY_CARD_AUTHOR" "$2" "$(printf "$3%.0s" $(seq 1 64))" "${5:+,[\"e\",\"$5\",\"\",\"reply\"]}"
}
d1 nostr-bbs-relay "INSERT INTO recipient_keys (key, owner_pubkey, role, created_at) VALUES ('$RELAY_INBOX_KEY', '$reader_pk', 'inbox', $now); \
  $(card_posts ca 1000 b 3) $(card_posts cb 2000 d 5001)"
run_test a_message_to_an_inbox_key_is_found_by_its_owner
run_test a_card_counts_the_posts_its_viewer_may_read
# More posts in the encrypted zone than one count takes in, all in one topic.
topic="$(printf '0f%.0s' $(seq 1 32))"
d1 nostr-bbs-relay "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig) VALUES \
  ('$topic', '$RELAY_CARD_AUTHOR', 19999, 42, '[[\"e\",\"$(printf 'c%.0s' $(seq 1 64))\",\"\",\"root\"]]', '', ''); \
  $(card_posts cc 20000 c 50000 "$topic")"
run_test a_count_of_a_closed_channel_is_that_of_no_channel
d1 nostr-bbs-relay "ALTER TABLE whitelist RENAME COLUMN is_admin TO was_admin;"
run_test what_takes_an_admin_can_be_tried_again_while_nobody_knows_who_is_one
d1 nostr-bbs-relay "ALTER TABLE whitelist RENAME COLUMN was_admin TO is_admin;"
# A second copy, stored at the moment the deletion is.
d1 nostr-bbs-relay "CREATE TRIGGER late_copy AFTER INSERT ON events WHEN NEW.kind = 5 BEGIN $(stored_post "$late" "$sealed_tags") END;"
run_test a_moderators_deletion_of_an_encrypted_post_is_accepted
# Both copies go just after the answer.
for _ in $(seq 1 20); do
  if copies 0; then break; fi
  sleep 1
done
copies 0 || { log "an encrypted copy is still stored"; exit 1; }
d1 nostr-bbs-relay "SELECT 'late' || '=' || COUNT(*) AS found FROM deleted_events WHERE id = '$late';"
grep -qF 'late=1' "$state/d1.log" || { log "the second copy was never stored"; exit 1; }
log "passed against $url"
