#!/usr/bin/env bash
# Install the agent signer's systemd unit, run it and look at it, with a key
# that is published in BIP-340's test vectors.
#
# It adds users, files under /etc and a service, so it runs only on a CI machine
# that is thrown away afterwards.
#
# Usage: scripts/tests/agent-signer-unit.sh <path to nostr-bbs-agent-signer>
set -euo pipefail

if [[ "${GITHUB_ACTIONS:-}" != "true" || "${RUNNER_ENVIRONMENT:-}" != "github-hosted" ]]; then
  echo "This installs a service. It runs on a throwaway CI machine only." >&2
  exit 2
fi

here=$(cd "$(dirname "$0")/../.." && pwd)
unit=$here/crates/nostr-bbs-agent-signer/agent-signer.service
program=/usr/local/bin/nostr-bbs-agent-signer
state=/var/lib/agent-signer/state
policy=/etc/agent-signer/policy.toml
service=agent-signer.service
relay_port=7447
# Secret key 3 and its public key: the first signing vector of BIP-340.
export SECRET=0000000000000000000000000000000000000000000000000000000000000003
public=f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9
export PASSPHRASE="a passphrase for this test only"

relay=
client=
clean_up() {
  if [[ -n "$relay" ]]; then kill -- "-$relay" || true; fi
  if [[ -n "$client" ]]; then rm -r "$client"; fi
}
trap clean_up EXIT

fail() {
  echo "FAILED: $*" >&2
  sudo journalctl -u "$service" --no-pager -n 40 >&2 || true
  exit 1
}
as_signer() { sudo -u agent-signer "$program" "$@"; }

echo "== a relay on loopback, the one the crate's tests use"
# In a session of its own, so that the relay ends with the cargo that started it.
AGENT_SIGNER_TEST_RELAY_PORT=$relay_port setsid cargo test --workspace --all-features --test relay -- \
  --ignored --exact a_relay_for_the_service_script >/dev/null &
relay=$!
for _ in $(seq 300); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$relay_port") 2>/dev/null; then break; fi
  sleep 1
done
(exec 3<>"/dev/tcp/127.0.0.1/$relay_port") || fail "no relay"

echo "== install"
sudo install -m 755 "$1" "$program"
sudo useradd --system --home-dir /var/lib/agent-signer --shell /usr/sbin/nologin agent-signer
sudo install -d -m 755 -o agent-signer /etc/agent-signer
sudo install -d -m 700 -o agent-signer /var/lib/agent-signer

# `init` reads from a terminal only, so give it one and type.
python3 - sudo -u agent-signer "$program" init --policy "$policy" --state "$state" \
  --agent-pubkey "$public" --transport-relay ws://127.0.0.1:9 \
  --transport-relay "ws://127.0.0.1:$relay_port" --approval automatic \
  --zone "support=$(printf '11%.0s' {1..32})" <<'PY'
import os, pty, select, sys

answers = [
    (b"(nsec or hex; not shown): ", os.environ["SECRET"]),
    (b"New passphrase for the key file (not shown): ", os.environ["PASSPHRASE"]),
    (b"The same passphrase again: ", os.environ["PASSPHRASE"]),
]
child, terminal = pty.fork()
if child == 0:
    os.execvp(sys.argv[1], sys.argv[1:])
seen = b""
while True:
    if not select.select([terminal], [], [], 120)[0]:
        sys.exit("init went silent after: " + seen.decode(errors="replace"))
    try:
        data = os.read(terminal, 4096)
    except OSError:
        break
    if not data:
        break
    seen += data
    if answers and answers[0][0] in seen:
        select.select([], [], [], 0.5)  # the echo goes off just after the prompt
        os.write(terminal, answers.pop(0)[1].encode() + b"\n")
        seen = b""
print(seen.decode(errors="replace"))
sys.exit(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]))
PY

printf %s "$PASSPHRASE" | sudo systemd-creds encrypt --name=passphrase - /etc/agent-signer/passphrase.cred
sudo install -m 644 "$unit" "/etc/systemd/system/$service"
sudo systemctl daemon-reload

echo "== verify"
systemctl --version | head -n 1
said=$(systemd-analyze verify "/etc/systemd/system/$service" 2>&1) || fail "verify: $said"
[[ "$said" != *agent-signer* ]] || fail "verify: $said"
systemd-analyze security --no-pager "$service" || true
# In tenths: 20 is 2.0, "OK". The network it needs is most of what is left.
sudo systemd-analyze security --threshold=20 --no-pager "$service" >/dev/null || fail "exposure is over 2.0"

wait_for() {
  for _ in $(seq 120); do
    if sudo journalctl -u "$service" --no-pager -o cat | grep -qF "$1"; then return; fi
    sleep 1
  done
  fail "never said: $1"
}

echo "== run"
sudo systemctl start "$service"
wait_for "Signing for"
# The refused connection is tried again, so the network calls get through.
wait_for "trying again"
sleep 5
systemctl is-active --quiet "$service" || fail "it did not keep running"
pid=$(systemctl show -P MainPID "$service")
[[ "$(ps -o user= -p "$pid" | tr -d ' ')" == agent-s* ]] || fail "wrong user"
sudo grep -E '^Max core file size +0 +0 ' "/proc/$pid/limits" || fail "core files are on"
sudo grep -E '^(Seccomp:\s+2|NoNewPrivs:\s+1|CapBnd:\s+0+)$' "/proc/$pid/status" | tee /tmp/status
[[ $(wc -l < /tmp/status) == 3 ]] || fail "the filter, privileges or capabilities are not as written"
group=/sys/fs/cgroup$(systemctl show -P ControlGroup "$service")
[[ "$(cat "$group/memory.swap.max")" == 0 ]] || fail "swap is on"
[[ "$(cat "$group/memory.max")" == $((512 * 1024 * 1024)) ]] || fail "the memory has no bound"

echo "== it signs within its memory"
client=$(mktemp -d -p "$HOME")
key=$("$program" agent-key --client "$client/own")
address=$(as_signer client add --name ci --pubkey "$key" --policy "$policy" --state "$state")
"$program" connect --client "$client/own" <<<"$address" || fail "the client could not connect"
cat >"$client/draft.toml" <<EOF
channel = "$(printf '11%.0s' {1..32})"
reply_to = "$(printf '22%.0s' {1..32})"
content = "Signed by the service."
EOF
posted=$("$program" post --client "$client/own" --draft "$client/draft.toml" \
  --relay "ws://127.0.0.1:$relay_port" --wait 60) || fail "nothing was signed"
[[ "$posted" == "Published "* ]] || fail "not published: $posted"
as_signer audit --state "$state" --json | grep -F "${posted#Published }" >/dev/null || fail "not in the log"
[[ "$(systemctl show -P NRestarts "$service")" == 0 ]] || fail "it was restarted"
grep -qx "oom_kill 0" "$group/memory.events" || fail "it ran out of memory"
if [[ -e "$group/memory.peak" ]]; then echo "at most $(($(cat "$group/memory.peak") / 1024 / 1024)) MiB"; fi

echo "== the owner's commands beside it"
as_signer status --policy "$policy" --state "$state"
as_signer pending --state "$state" | grep -F "0 waiting" || fail "pending"
as_signer audit --state "$state" | grep -F started || fail "the log says nothing"
if sudo "$program" status --policy "$policy" --state "$state"; then fail "root was let in"; fi
if "$program" pending --state "$state"; then fail "another user was let in"; fi

echo "== a file another user owns"
sudo install -m 600 -o "$(id -un)" /dev/null "$state/planted"
if as_signer pending --state "$state"; then fail "another user's file was let in"; fi
sudo rm "$state/planted"
as_signer pending --state "$state" >/dev/null || fail "still refused"

echo "== names are looked up under the same limits"
mapfile -t limits < <(grep -E '^(SystemCall|Restrict|Protect|Private|ProcSubset|MemoryDeny|Capab|NoNew)' "$unit")
sudo systemd-run --quiet --wait --pipe --uid=agent-signer "${limits[@]/#/--property=}" \
  getent ahosts github.com | head -n 2 | grep . || fail "no name lookup"

echo "== a clean stop"
sudo systemctl stop "$service"
[[ "$(systemctl show -P Result "$service")" == success ]] || fail "it did not stop cleanly"
as_signer audit --state "$state" | grep -F stopped || fail "the stop is not in the log"

echo "== a home under /home, which ProtectHome=yes hides"
sudo usermod --home /home/agent-signer agent-signer
sudo install -d -m 700 -o agent-signer /home/agent-signer
sudo systemctl start "$service" || true
wait_for "ProtectHome=yes hides homes"
sudo systemctl stop "$service"
echo "all as expected"
