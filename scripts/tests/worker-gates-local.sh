#!/usr/bin/env bash
# Who the pod, search and auth workers let in, against LOCAL workers: that a pod
# is torn down only by its owner or an admin, that every search route but the
# status asks for an admin, whom the auth worker serves a kanban case, and that a
# sanctioned member changes nothing public in their pod, that a
# suspended or silenced admin writes nothing there, nor through a device key, there
# or on the relay, and changes nothing of another's pod. Also for whom the pod lists
# a folder and what it says about a file it serves.
#
# Runs each with `wrangler dev --local` (workerd and miniflare; local D1, R2 and
# KV under a throwaway directory, no remote binding, no credentials) and
# throwaway keys. The auth worker's rationale check is held to a local model and
# given none, so none is asked. It only ever starts its own workers on 127.0.0.1,
# and the tests refuse any other address.
#
# Needs: wrangler, worker-build 0.8.4 (as grant-paging-local-relay.sh), openssl,
# curl. Env: PORT (default 8797), SKIP_BUILD=1 to reuse build/worker,
# START_WAIT_SECS (default 600): how long a worker may take to answer, which
# includes the build `wrangler dev` runs. PLAYWRIGHT and CHROME (see
# pod-open-by-link.mjs): without PLAYWRIGHT the browser step is skipped, except
# in CI. CHROME_OLDER: a second Chromium to open the files with. Versions differ
# in how the page around a video asks for it.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
port="${PORT:-8797}"
start_wait="${START_WAIT_SECS:-600}"
base="http://127.0.0.1:$port"
state="$(mktemp -d)"
store="$state"
wrangler_pid=""
config=""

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
  rm -rf "$state" ${config:+"$config"}
}
trap cleanup EXIT

log() { printf '[worker-gates-local] %s\n' "$*" >&2; }
wrangle() {
  CI=true wrangler "$@" --local --persist-to "$store" >"$state/step.log" 2>&1 ||
    { cat "$state/step.log" >&2; exit 1; }
}
run_test() {
  cargo test --manifest-path "$root/Cargo.toml" -p nostr-bbs-governance-probe \
    --test worker_gates_local "$1" -- --ignored --nocapture
}
# unquoted NAME=value...: this worker's configuration in $config, with these
# written without quotes. `--var` cannot say that: it always sends text.
unquoted() {
  config="$PWD/wrangler.unquoted.toml"
  cp wrangler.toml "$config"
  for setting in "$@"; do
    sed -i -e "/^${setting%%=*} *=/d" -e "s/^\\[vars\\].*/&\\n${setting%%=*} = ${setting#*=}/" "$config"
    grep -qx "${setting%%=*} = ${setting#*=}" "$config" || { log "no [vars] in $config"; exit 1; }
  done
}
# start <path that answers when the worker is up> [wrangler arguments]
start() {
  local up="$1"
  shift
  log "starting wrangler dev --local in $(basename "$PWD") on $base"
  wrangler dev --local --ip 127.0.0.1 --port "$port" --persist-to "$store" "$@" \
    >"$state/wrangler.log" 2>&1 &
  wrangler_pid=$!
  for _ in $(seq 1 "$start_wait"); do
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
auth="$root/crates/nostr-bbs-auth-worker"
relay="$root/crates/nostr-bbs-relay-worker"
if [ "${SKIP_BUILD:-0}" != "1" ]; then
  for worker in "$pod" "$search" "$auth" "$relay"; do
    log "building $(basename "$worker")"
    (cd "$worker" && worker-build --release)
  done
fi

GATES_ADMIN_SK="$(openssl rand -hex 32)"
GATES_OWNER_SK="$(openssl rand -hex 32)"
GATES_OTHER_SK="$(openssl rand -hex 32)"
GATES_READER_SK="$(openssl rand -hex 32)"
GATES_STRANGER_SK="$(openssl rand -hex 32)"
# A member the script sanctions, and one it bans before they have a pod.
GATES_HELD_SK="$(openssl rand -hex 32)"
GATES_NAMED_SK="$(openssl rand -hex 32)"
export GATES_HELD_SK GATES_NAMED_SK
export GATES_ADMIN_SK GATES_OWNER_SK GATES_OTHER_SK GATES_READER_SK GATES_STRANGER_SK
export GATES_POD="$base" GATES_SEARCH="$base" GATES_AUTH="$base"
keys="$(run_test print_the_keys)"
key() { printf '%s\n' "$keys" | sed -n "s/^.*$1_PK=//p"; }
admin_pk="$(key ADMIN)"
owner_pk="$(key OWNER)"
other_pk="$(key OTHER)"
reader_pk="$(key READER)"
held_pk="$(key HELD)"
named_pk="$(key NAMED)"
[ ${#held_pk} -eq 64 ] && [ ${#named_pk} -eq 64 ] || { log "no pubkeys: $keys"; exit 1; }
[ ${#reader_pk} -eq 64 ] || { log "no reader pubkey: $keys"; exit 1; }
[ ${#admin_pk} -eq 64 ] && [ ${#owner_pk} -eq 64 ] && [ ${#other_pk} -eq 64 ] || { log "no pubkeys: $keys"; exit 1; }

cd "$pod"
replay="CREATE TABLE IF NOT EXISTS nip98_replay (event_id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);"
wrangle d1 execute nostr-bbs-auth --command "$replay"
wrangle d1 execute nostr-bbs-relay --command "CREATE TABLE whitelist (pubkey TEXT PRIMARY KEY, is_admin INTEGER NOT NULL DEFAULT 0, cohorts TEXT NOT NULL DEFAULT '[]', expires_at INTEGER, suspended_until INTEGER, silenced INTEGER NOT NULL DEFAULT 0); \
  INSERT INTO whitelist (pubkey, is_admin) VALUES ('$admin_pk', 1), ('$owner_pk', 0), ('$other_pk', 0); \
  INSERT INTO whitelist (pubkey, cohorts) VALUES ('$held_pk', '[\"a\"]'), ('$named_pk', '[]'); \
  CREATE TABLE moderation_actions (id TEXT PRIMARY KEY, action TEXT NOT NULL, target_pubkey TEXT NOT NULL, performed_by TEXT NOT NULL, reason TEXT, expires_at INTEGER, event_id TEXT, created_at INTEGER NOT NULL);"
echo note >"$state/note.txt"
for pk in "$owner_pk" "$other_pk"; do
  wrangle r2 object put "nostr-bbs-pods/pods/$pk/note.txt" --file "$state/note.txt"
done
# Folders in the admin's pod, by who may read the files in them.
rule() { # <id> <who, as JSON members> <modes>
  printf '{"@id":"#%s","@type":"acl:Authorization",%s,"acl:accessTo":{"@id":"./"},"acl:default":{"@id":"./"},"acl:mode":[%s]}' "$@"
}
read_mode='{"@id":"acl:Read"}'
everyone="$(rule everyone '"acl:agentClass":{"@id":"foaf:Agent"}' "$read_mode")"
signed_in="$(rule signed-in '"acl:agentClass":{"@id":"acl:AuthenticatedAgent"}' "$read_mode")"
named="$(rule named "\"acl:agent\":{\"@id\":\"did:nostr:$other_pk\"}" "$read_mode")"
owner="$(rule owner "\"acl:agent\":{\"@id\":\"did:nostr:$admin_pk\"}" \
  "$read_mode,{\"@id\":\"acl:Write\"},{\"@id\":\"acl:Control\"}")"
folder() { # <path> <rules, comma-separated>
  printf '{"@context":{"acl":"http://www.w3.org/ns/auth/acl#"},"@graph":[%s]}' "$2" >"$state/folder.acl"
  wrangle r2 object put "nostr-bbs-pods/pods/$admin_pk/$1/.acl" --file "$state/folder.acl"
  wrangle r2 object put "nostr-bbs-pods/pods/$admin_pk/$1/kept-name.txt" --file "$state/note.txt"
}
folder public "$everyone,$owner"
folder media/public "$everyone,$owner"
folder signed "$signed_in,$owner"
folder shared "$everyone,$named,$owner"
folder unnamed "$everyone"
folder profile "$everyone,$owner"
folder closed "$owner"
wrangle r2 object put "nostr-bbs-pods/pods/$admin_pk/public/deep/kept-name.txt" --file "$state/note.txt"
# Files in the admin's pod: name, then stored type.
while IFS='|' read -r name type; do
  wrangle r2 object put "nostr-bbs-pods/pods/$admin_pk/public/$name" --file "$state/note.txt" \
    ${type:+--content-type "$type"}
done <<'FILES'
picture|image/png
clip|video/mp4
fake.html|video/webm;codecs=vp8,opus
named.mp4|text/html
listed|video/mp4, video/mp4
replaced|video/mp4
text|text/plain; charset=utf-8
page|text/html
drawing|image/svg+xml
feed|application/xml
odd|application/x-odd
shouted| Application/X-ODD ; charset=utf-8
broken|image/png, image/png
untyped|
FILES
# A video only the owner may read, and one in a zone, played by a ticket.
GATES_ZONE_VIDEO="$(date +%s)000-0a1b-clip.mp4"
export GATES_ZONE_VIDEO
for name in closed/clip "media/zones/films/$GATES_ZONE_VIDEO"; do
  wrangle r2 object put "nostr-bbs-pods/pods/$admin_pk/$name" --file "$state/note.txt" --content-type video/mp4
done
open_by_link="$root/scripts/tests/pod-open-by-link.mjs"
if [ -n "${PLAYWRIGHT:-}" ]; then
  # The pod takes a video only in a zone, so the videos go into the bucket.
  node "$open_by_link" files "$state/open"
  grep '|video/' "$state/open/list" >"$state/videos"
  while IFS='|' read -r name type; do
    wrangle r2 object put "nostr-bbs-pods/pods/$admin_pk/public/open/$name" --file "$state/open/$name" \
      --content-type "$type" </dev/null
  done <"$state/videos"
elif [ "${CI:-}" = "true" ]; then
  log "PLAYWRIGHT is not set, and CI must open the files in a browser"
  exit 1
fi
zones='ZONE_CONFIG:[{"id":"films","required_cohorts":["a"],"visibility":"hidden"}]'
# The forum's address, for a page that loads the files as the clients do.
export FORUM_ORIGIN="http://127.0.0.1:$((port + 1))"
start /health --var "EXPECTED_ORIGIN:$FORUM_ORIGIN" --var "MEDIA_TICKET_KEY:$(openssl rand -hex 32)" \
  --var "$zones"
log "running the pod tests"
standing() { wrangle d1 execute nostr-bbs-relay --command "UPDATE whitelist SET $1 WHERE pubkey = '$admin_pk';"; }
standing "suspended_until = 99999999999"
GATES_REFUSAL="blocked: account suspended" run_test a_sanctioned_admin_changes_no_pod
standing "suspended_until = 1, silenced = 1"
GATES_REFUSAL="blocked: account silenced (read-only)" run_test a_sanctioned_admin_changes_no_pod
standing "silenced = 0"
wrangle d1 execute nostr-bbs-relay --command "ALTER TABLE whitelist RENAME COLUMN silenced TO was_silenced;"
GATES_REFUSAL="error: the relay is busy and could not check membership; try again" \
  run_test a_sanctioned_admin_changes_no_pod
wrangle d1 execute nostr-bbs-relay --command "ALTER TABLE whitelist RENAME COLUMN was_silenced TO silenced;"
GATES_REFUSAL="" run_test a_sanctioned_admin_changes_no_pod
# The same for an admin of the configuration.
stop
start /health --var "EXPECTED_ORIGIN:$FORUM_ORIGIN" --var "MEDIA_TICKET_KEY:$(openssl rand -hex 32)" \
  --var "$zones" --var "ADMIN_PUBKEYS:$admin_pk"
standing "suspended_until = 99999999999"
GATES_LISTED=1 GATES_REFUSAL="blocked: account suspended" run_test a_sanctioned_admin_changes_no_pod
standing "suspended_until = 1"
stop
start /health --var "EXPECTED_ORIGIN:$FORUM_ORIGIN" --var "MEDIA_TICKET_KEY:$(openssl rand -hex 32)" \
  --var "$zones"
# A sanctioned member and what is public in their pod.
relay_db() { wrangle d1 execute nostr-bbs-relay --command "$1"; }
held() { GATES_RUN="$1" GATES_REFUSAL="$2" run_test a_sanctioned_member_changes_nothing_public; }
acted() { # <id> <action> <member> <end>
  relay_db "INSERT INTO moderation_actions (id, action, target_pubkey, performed_by, expires_at, created_at) VALUES ('$1', '$2', '$3', '$admin_pk', $4, $1);"
}
on_held() { relay_db "UPDATE whitelist SET $1 WHERE pubkey = '$held_pk';"; }
blocked="blocked: a banned or muted member cannot publish this"
held 0 ""
on_held "suspended_until = 99999999999"
held 1 "blocked: account suspended"
on_held "suspended_until = 1, silenced = 1"
held 2 "blocked: account silenced (read-only)"
on_held "silenced = 0"
acted 1 ban "$held_pk" NULL
held 3 "$blocked"
acted 2 unban "$held_pk" NULL
acted 3 mute "$held_pk" 99999999999
held 4 "$blocked"
acted 4 unmute "$held_pk" NULL
relay_db "ALTER TABLE moderation_actions RENAME TO away;"
held 5 "error: the relay is busy and could not check membership; try again"
relay_db "ALTER TABLE away RENAME TO moderation_actions;"
held 6 ""
acted 5 ban "$named_pk" NULL
run_test a_new_pod_names_nobody_under_a_sanction
run_test a_pod_is_torn_down_by_its_owner_or_an_admin
run_test a_folder_is_listed_for_its_owner_and_whom_it_names
run_test a_pod_file_cannot_run_a_script_whatever_its_type
run_test a_pod_stores_a_type_in_one_spelling_or_refuses_it
run_test a_page_without_an_origin_reads_only_videos_open_to_everyone
# Last: it also deletes.
run_test every_answer_of_the_pod_worker_blocks_scripts
if [ -n "${PLAYWRIGHT:-}" ]; then
  log "opening the pod's files in a browser"
  GATES_FILES="$state/open" run_test put_the_files_to_open_by_link
  for chrome in "${CHROME:-}" ${CHROME_OLDER:+"$CHROME_OLDER"}; do
    CHROME="$chrome" timeout -k 10 600 node "$open_by_link" open "$base/pods/$admin_pk/public/open"
  done
else
  log "SKIPPED opening files in a browser: PLAYWRIGHT is not set"
fi
stop
# The switch counts only where there are zones.
unquoted MEDIA_PUBLIC_REQUIRE_FOR=true
start /health --config "$config" --var "$zones"
run_test the_pod_reads_a_switch_without_quotes
stop
rm "$config"

cd "$search"
store="$state/search"
wrangle d1 execute nostr-bbs-auth --command "$replay"
wrangle d1 execute nostr-bbs-relay --file "$relay/migrations/0008_whitelist.sql"
wrangle d1 execute nostr-bbs-relay --command "INSERT INTO whitelist (pubkey, added_at, is_admin, cohorts) VALUES ('$admin_pk', 1, 1, '[]');"
unquoted SEARCH_DEBUG_OPS=true
start /health --config "$config" --var "ADMIN_PUBKEYS:$admin_pk"
log "running the search tests"
run_test every_search_route_but_the_status_asks_for_an_admin
run_test the_search_worker_reads_a_switch_without_quotes
busy="error: the relay is busy and could not check membership; try again"
GATES_REFUSAL="" run_test a_sanctioned_admin_uses_no_search_route
standing "suspended_until = 99999999999"
GATES_REFUSAL="blocked: account suspended" run_test a_sanctioned_admin_uses_no_search_route
standing "suspended_until = 1, silenced = 1"
GATES_REFUSAL="blocked: account silenced (read-only)" run_test a_sanctioned_admin_uses_no_search_route
standing "silenced = 0"
wrangle d1 execute nostr-bbs-relay --command "ALTER TABLE whitelist RENAME COLUMN silenced TO was_silenced;"
GATES_REFUSAL="$busy" run_test a_sanctioned_admin_uses_no_search_route
wrangle d1 execute nostr-bbs-relay --command "ALTER TABLE whitelist RENAME COLUMN was_silenced TO silenced;"
GATES_REFUSAL="" run_test a_sanctioned_admin_uses_no_search_route
stop
# A deployment without the binding.
sed -i '/^binding = "RELAY_DB"/,/^database_id/d' "$config"
sed -i ':a;N;$!ba;s/\[\[d1_databases\]\]\n\n\[vars\]/[vars]/' "$config"
if grep -v '^#' "$config" | grep -q RELAY_DB; then log "RELAY_DB is still in $config"; exit 1; fi
start /health --config "$config" --var "ADMIN_PUBKEYS:$admin_pk"
GATES_REFUSAL="$busy" GATES_MISSING=RELAY_DB run_test a_sanctioned_admin_uses_no_search_route
stop
rm "$config"

# Three kanban cases, one of each form, and one other, all asked for by the owner.
cd "$auth"
store="$state/auth"
wrangle d1 execute nostr-bbs-auth --command "$replay"
for migration in 0009_events 0004_event_tags 0002_governance 0005_governance_receipts 0006_augmentation_conditions \
  0007_ontology_governance 0008_whitelist 0021_decision_signed_event; do
  wrangle d1 execute nostr-bbs-relay --file "$root/crates/nostr-bbs-relay-worker/migrations/$migration.sql"
done
cat >"$state/cases.sql" <<SQL
CREATE TABLE reports (report_event_id TEXT, reporter_pubkey TEXT, reported_event_id TEXT, reported_pubkey TEXT,
  reason TEXT, reason_text TEXT, status TEXT, created_at INTEGER);
INSERT INTO whitelist (pubkey, added_at, is_admin, cohorts) VALUES
  ('$admin_pk', 1, 1, '[]'), ('$owner_pk', 1, 0, '["a"]'),
  ('$reader_pk', 1, 0, '["a"]'), ('$other_pk', 1, 0, '[]');
INSERT INTO broker_cases (id, category, subject_kind, subject_id, title, summary, created_by, created_at, updated_at) VALUES
  ('kanban-approval:1', 'c', 's', '1', 'kept', '{"fields":{"card_title":"kept"}}', '$owner_pk', 1, 1),
  ('kanban-move-c-1', 'c', 's', '2', 'kept', '{}', '$owner_pk', 2, 2),
  ('older-1', 'c', 's', '3', 'kept', '{"fields":{"card_d":"c","board":"b"}}', '$owner_pk', 3, 3),
  ('panel-1', 'c', 's', '4', 'open', '{"fields":{}}', '$owner_pk', 4, 4);
INSERT INTO broker_decisions (decision_id, case_id, outcome, broker_pubkey, reasoning, decided_at, signed_event) VALUES
  ('d1', 'kanban-approval:1', 'approve', '$admin_pk', 'kept', 1, NULL),
  ('d2', 'older-1', 'approve', '$admin_pk', 'kept', 2, '{"tags":[["k","30302"]]}'),
  ('d3', 'panel-1', 'approve', '$admin_pk', 'open', 3, '{"tags":[["k","31400"]]}');
SQL
wrangle d1 execute nostr-bbs-relay --file "$state/cases.sql"
unquoted JEV_RATIONALE_CHECK=1 JEV_RATIONALE_CHECK_LOCAL_ONLY=1 RECIPIENT_KEYS_ENABLED=true
start /health --config "$config"
log "running the auth test"
run_test a_kanban_case_is_served_to_admins_and_whoever_asked
run_test the_auth_worker_reads_a_switch_without_quotes
wrangle d1 execute nostr-bbs-relay --command "ALTER TABLE whitelist RENAME COLUMN is_admin TO was_admin;"
run_test a_case_and_none_look_alike_while_nobody_knows_who_is_an_admin
wrangle d1 execute nostr-bbs-relay --command "ALTER TABLE whitelist RENAME COLUMN was_admin TO is_admin;"
GATES_REFUSAL="" run_test a_sanctioned_admin_writes_nothing
standing "suspended_until = 99999999999"
GATES_REFUSAL="blocked: account suspended" run_test a_sanctioned_admin_writes_nothing
standing "suspended_until = 1, silenced = 1"
GATES_REFUSAL="blocked: account silenced (read-only)" run_test a_sanctioned_admin_writes_nothing
standing "silenced = 0"
wrangle d1 execute nostr-bbs-relay --command "ALTER TABLE whitelist RENAME COLUMN silenced TO was_silenced;"
GATES_REFUSAL="error: the relay is busy and could not check membership; try again" \
  run_test a_sanctioned_admin_writes_nothing
stop
rm "$config"

# The auth worker and the relay in turn, on one database: an admin, their device key
# and another admin.
store="$state/links"
relay_db="$(sed -n '/^database_name = "nostr-bbs-relay"/,/^database_id/s/^database_id = "\(.*\)"/\1/p' "$relay/wrangler.toml")"
[ ${#relay_db} -eq 36 ] || { log "no database id in the relay's wrangler.toml"; exit 1; }
config="$auth/wrangler.unquoted.toml"
sed "/^database_name = \"nostr-bbs-relay\"/,/^database_id/s/^database_id = .*/database_id = \"$relay_db\"/" \
  wrangler.toml >"$config"
grep -qx "database_id = \"$relay_db\"" "$config" || { log "no RELAY_DB in $config"; exit 1; }
links() { wrangle d1 execute nostr-bbs-relay --config "$config" "$@"; }
wrangle d1 execute nostr-bbs-auth --config "$config" --command "$replay"
links --file "$relay/migrations/0008_whitelist.sql"
links --command "INSERT INTO whitelist (pubkey, added_at, is_admin, cohorts) VALUES ('$admin_pk', 1, 1, '[]'), ('$reader_pk', 1, 1, '[]');"
# step <name> <the worker's directory> [wrangler arguments]
step() {
  local name="$1"
  cd "$2"
  shift 2
  start /health --var DEVICE_KEYS_ENABLED:true "$@"
  GATES_STEP="$name" run_test a_device_key_frees_nobody_of_a_suspension
  stop
}
step register "$auth" --config "$config"
# A key that was made both before the workers refused it.
links --command "INSERT INTO whitelist (pubkey, added_at, is_admin, cohorts) VALUES ('$owner_pk', 1, 1, '[]');"
step suspend "$relay" --var JEV_TRIAGE:0
step revoke "$auth" --config "$config"
step lift "$relay" --var JEV_TRIAGE:0
log "passed"
