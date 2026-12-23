# Deploy runbook: Phases 0 to 4 (dormant), and the cutover that is NOT part of it

> Status: readiness runbook. Nothing here has been executed. Deploying and
> migrating are production, outward-facing actions and need explicit operator
> go. This document is the plan to approve, not a record of work done.

## What this deploy is, and is not

It ships the Phases 1 to 4 code to production **dormant**. Every new behaviour
sits behind a flag that is off, so a correctly sequenced deploy changes nothing
a member can see. It is a code-in-place step, not an activation.

The feature flags and their production state for this deploy:

| Flag | Where | This deploy |
|---|---|---|
| `RECIPIENT_KEYS_ENABLED` | relay + auth worker vars | absent / `"false"` — OFF |
| `ZONE_GROUPS_ENABLED` | relay var | absent — OFF |
| `GRANT_SWEEP_ENABLED` | client `window.__ENV__` | absent — OFF |
| `public_inbox` opt-in | per member, client | OFF by default |

With the flags off, `ensure_schema` does not create `recipient_keys`,
`recipient_keys.proof` or `zone_epoch_keys` (gated at `lib.rs:860-899`), and the
D1 migrations `0012`/`0013`/`0014` are not applied (migrations run only by an
explicit `wrangler d1 migrations apply`, never on a worker deploy). So the new
schema stays absent until activation. Keep it that way for this deploy.

## The one hard precondition: RELAY_URL

The NIP-42 relay-tag check now **fails closed**. The shipped `wrangler.toml` has
`RELAY_URL = ""`, and a relay deployed with it blank **refuses every NIP-42
AUTH**, so no client can authenticate and every authenticated write is refused;
it logs an error on each AUTH. This is deliberate
(ADR-2029 security review): the relay never derives its identity from the
request. So `RELAY_URL` must be set in production **before** the relay deploys,
or the board stops accepting posts and DMs.

This also closes a genuine pre-existing production exposure: the live relay today
runs with the relay-tag check skipped, so it is worth setting `RELAY_URL` even
ahead of this deploy.

```
# Set the relay's own wss:// URL as a production var (exact, canonical).
cd crates/nostr-bbs-relay-worker
wrangler secret put RELAY_URL          # or a [vars] entry in the prod config
#   value: wss://<the host clients actually connect to>
# If the relay answers at more than one hostname, also:
wrangler secret put RELAY_URL_ALIASES  # comma-separated wss:// URLs
```

Note: production D1/R2 are named `dreamlab-*`, while the repo config says
`nostr-bbs-*`; production deploys from an out-of-repo config (see
`disaster-recovery.md` §0). Set `RELAY_URL` in whichever config production
actually deploys from.

## On/off variables: check before deploying

The auth, pod, relay and search workers read their on/off variables with one strict parser
(`nostr_bbs_core::switches`, 2026-12-22). Compare each variable with this table **before** deploying a release that has it.

**From this release on, `ENCRYPTION_ENABLED` is on in the relay when it is unset.** A zone flagged `encrypted` needs the
variable set, or it stops taking posts: the relay refuses readable posts there, and clients without the variable do not
encrypt.

- No zone flagged `encrypted`: nothing to do.
- A zone flagged `encrypted`: set `"true"` on the relay and in the clients. `"false"` on the relay turns the rule off.

"Template" is `crates/*/wrangler.toml` in this repository. "Community" is the committed worker configuration of the
community this kit runs, read on 2026-12-22. The settings of attachment encryption are in
[its rollout runbook](encrypted-attachments-rollout.md). **Values changed by hand in the Cloudflare
dashboard were not checked**: list what is really deployed, as below, before deploying.

| Variable | Worker | Template | Community | Reads |
|---|---|---|---|---|
| `ENCRYPTION_ENABLED` | relay | unset | `"true"` | on, **also when unset** |
| `ENCRYPTION_ENABLED` | pod | unset | unset | on |
| `MESH_DELEGATION_REQUIRED` | relay | unset | unset | on |
| `DEVICE_KEYS_ENABLED` | auth, pod, relay | `"false"`, pod unset | `"false"` | off |
| `RECIPIENT_KEYS_ENABLED` | auth, relay | `"false"` | auth `"false"`, relay unset | off |
| `ZONE_GROUPS_ENABLED` | relay | `"false"` | unset | off |
| `ZONE_ROTATION_ENABLED` | auth, relay | `"false"` | unset | off |
| `PUSH_ENABLED` | relay | `"false"` | `"true"` | template off, community on |
| `JEV_TRIAGE` | relay | `"1"` | `"1"` | on |
| `JEV_RATIONALE_CHECK` | auth | `"1"` | `"1"` | on |
| `JEV_TRIAGE_LOCAL_ONLY`, `JEV_RATIONALE_CHECK_LOCAL_ONLY` | relay, auth | unset | unset | off |
| `JEV_LOCAL`, `AGENTBOX_SYSTEM_ONE_PROXY`, `AGENTBOX_SYSTEM_ONE_BACKEND_LOCAL` | auth, relay | unset | unset | off |
| `SEARCH_DEBUG_OPS` | search | unset | unset | off |
| `ZONE_MEDIA_VIDEO_EPUB` | pod | `"on"` | `"on"` | on |
| `MEDIA_PUBLIC_REQUIRE_FOR` | pod | unset | unset | off |
| `PAY_ENABLED` | pod | `"false"` | `"true"` | template off, community on |

### List what each worker really has

Read-only, for someone signed in to the account (`wrangler login`; needs `jq`). Set the four names to the deployed workers'.
It asks which version is live and prints that version's on/off variables. It prints no secret and no other variable, and it
changes nothing.

```bash
switches='^(ENCRYPTION_ENABLED|MESH_DELEGATION_REQUIRED|DEVICE_KEYS_ENABLED|RECIPIENT_KEYS_ENABLED|ZONE_GROUPS_ENABLED|ZONE_ROTATION_ENABLED|PUSH_ENABLED|JEV_TRIAGE|JEV_TRIAGE_LOCAL_ONLY|JEV_RATIONALE_CHECK|JEV_RATIONALE_CHECK_LOCAL_ONLY|JEV_LOCAL|AGENTBOX_SYSTEM_ONE_PROXY|AGENTBOX_SYSTEM_ONE_BACKEND_LOCAL|SEARCH_DEBUG_OPS|ZONE_MEDIA_VIDEO_EPUB|MEDIA_PUBLIC_REQUIRE_FOR|PAY_ENABLED)$'

for worker in nostr-bbs-auth-api nostr-bbs-pod-api nostr-bbs-relay nostr-bbs-search-api; do
  echo "== $worker"
  wrangler deployments status --name "$worker" --json | jq -r '.versions[].version_id' |
    while read -r version; do
      wrangler versions view "$version" --name "$worker" --json </dev/null |
        jq -r --arg s "$switches" '"version \(.id)", (.resources.bindings[]
          | select(.name | test($s)) | "  \(.name) = \(if .type == "plain_text" then .text elif .type == "json" then .json else "(\(.type))" end | tojson)")'
    done
done
```

A variable that is not printed is unset. A value printed without quotes was written without them; it reads as if it had them. Two versions mean a gradual deployment: check both. If a worker prints an error
or no `version` line, nothing was read, so do not take it as "all unset". Compare the values with the table: a deploy
replaces them with those in the configuration file it uses.

Values neither configuration uses, but another deployment might:

| Value | Reads |
|---|---|
| `"1"`, `"yes"`, `"on"`, `"enabled"`, `"TRUE"` | on, except `DEVICE_KEYS_ENABLED`, which is off and logs |
| `"True"`, `"on"` or `"enabled"` in `MESH_DELEGATION_REQUIRED` | required |
| a misspelling, or empty (`""`), in `ENCRYPTION_ENABLED` or `MESH_DELEGATION_REQUIRED` | on, and logs: write `"false"` to turn one off |
| a misspelling in a `_LOCAL_ONLY` variable or `AGENTBOX_SYSTEM_ONE_PROXY` | on, and logs |
| `"true"` in `SEARCH_DEBUG_OPS` | on: answers carry a count of storage reads in `X-Search-R2-Ops` |
| `true`, `false` or a number without quotes | the same as in quotes |
| anything else that is not text (a list or a table) | unclear: the safer reading, and logs |

The clients take only exactly `"true"` for the switches they share with the workers, so write `"true"` and `"false"`
everywhere. After each deploy, look for `unclear_setting` in that worker's log. It is written once per isolate, when the
variable is first read.

## Order

1. **Branch merged and CI green.** `feat/upgrade-phase-0-1` merged to `main`;
   GitHub CI green (it runs on PR and `main`, not on the branch alone).
2. **Backup first.** Run `scripts/dr-export.sh <dir outside the repo>`; record the
   D1 Time Travel bookmark and the per-table counts. A restore rehearsal into a
   scratch D1 was exercised on 2026-10-20 (`disaster-recovery.md`).
3. **Set `RELAY_URL`** (and aliases) in the production relay config. Confirm the
   flags above are off/absent in that config.
4. **Deploy the relay worker.** Immediately verify a member can authenticate and
   post: AUTH must succeed (proves `RELAY_URL` matches), reads and writes behave
   as before. If AUTH fails with `invalid: relay url unconfigured`, `RELAY_URL`
   is wrong or unset — fix it, no rollback of code needed.
5. **Deploy the auth worker.** `RECIPIENT_KEYS_ENABLED="false"` keeps the
   recipient-key routes returning 404. No migration applied.
6. **Deploy the pod worker** (unchanged by this work; deploy only if its code
   moved). After every deploy of it, in this plan or any other: upload a small
   EPUB on a zone board and check that it still downloads **two hours later**.
   An EPUB is due for removal within the hour until the worker has confirmed it
   as stored; if that step fails, the hourly sweep removes every new one. Look
   for `unclear_setting` in its log too: an on/off variable has a value that is
   neither on nor off.
7. **Deploy the clients** (forum-client, bbs-client) to GitHub Pages. Do not
   inject `RECIPIENT_KEYS_ENABLED`, `ZONE_GROUPS_ENABLED` or `GRANT_SWEEP_ENABLED`
   into `window.__ENV__`; absent means off.
8. **Verify dormancy.** A member sends a DM and a channel post, reads existing
   zone content, opens the kanban. All unchanged. The DM relay-list, requests
   inbox, tickets and inbox keys do nothing yet.

## Recording the epochs that already exist

> Not part of this deploy, and never run. It is the step that must come **before** `ZONE_GROUPS_ENABLED` is turned on
> for a relay whose encrypted zones already have keys (ADR-2028). It needs the owner's go.

With `ZONE_GROUPS_ENABLED` on, the relay takes for each `(zone, epoch)` only the key in `zone_epoch_registry`. Zones
that were encrypted before the registry existed have no rows there. Until they do, posts at any epoch above 1 are
refused with `blocked: zone epoch not registered`.

1. Take the export and the Time Travel bookmark (`disaster-recovery.md`).
2. Turn on `ZONE_ROTATION_ENABLED` in the relay and auth workers, and leave `ZONE_GROUPS_ENABLED` off. The route below
   answers 404 without the first. Rotation has behaviour of its own: read ADR-2040 first.
3. List the epochs in use (read-only):
   `wrangler d1 execute <RELAY_DB_NAME> --remote --file scripts/sql/zone-epoch-keys-seen.sql`.
   Members write `zk` tags, so this shows what was used, not what is right.
4. For each line, compare the key with the one the zone owner's browser holds: IndexedDB `zone_keys`, field `pubkey`
   (never copy the `secret` beside it). A key the owner does not hold is not recorded; find out why it is there. An
   epoch the owner holds that no post names is recorded too.
5. For each zone, send the list as an admin, NIP-98 signed over the exact URL and body, first without `apply`:
   `POST /api/admin/zone-rotation/record`
   `{"zone": "<ZONE>", "epochs": [{"epoch": 1, "pubkey": "<HEX>"}]}`.
   The answer names what would be `recorded`, what is `already_registered`, and in `still_unregistered` every lower
   epoch with no key: those stay open to the first member who names one. A `409` lists the `problems`; nothing was
   written.
6. Send it again with `"apply": true`. Repeating it is safe: it answers `already_registered` and writes nothing.
7. Check: `SELECT zone, epoch, pubkey, state FROM zone_epoch_registry ORDER BY zone, epoch` shows each epoch once, as
   `recorded`. Only then can `ZONE_GROUPS_ENABLED` be considered.

To undo it before `ZONE_GROUPS_ENABLED` is on: `DELETE FROM zone_epoch_registry WHERE state = 'recorded'`. Recorded rows
also raise the number the next rotation takes, so do not undo it once a rotation has followed.

## Rollback

Code rollback is `wrangler rollback` (or redeploy the previous version) per
worker. D1 is untouched because no migration was applied and `ensure_schema`
created nothing, so there is no schema to revert. The clients redeploy the
previous Pages build. D1 Time Travel from step 2 is the data safety net, not
expected to be needed for a dormant deploy.

## The cutover and first zone migration are NOT this deploy

ADR-2028's cutover clock (30 days, operator-chosen) starts when this deploy
lands. The cutover and the first zone migration are separate, gated, and **not
executable yet**:

- **Owner tooling is unbuilt.** The NIP-171 key plane ships dormant, but the
  owner flow that generates a zone's recovery master, registers the group
  identity and issues the first `kind:1014` tickets has no caller yet (p4c's
  `register_group_identity` / `HeldGroupIdentities` await it). This is Phase 4
  step 4 and was deliberately deferred; it must be built before any zone moves.
- **The epoch-binding hard blocker** (ADR-2028): `ZONE_GROUPS_ENABLED` must not
  be turned on anywhere until the epoch binding is owner-only. The gate reads
  the owner's registry since 2026-12-20; the epochs that already exist must
  still be recorded in it (the section above).
- **Activation sequence, when the tooling exists**, per the Phase 2 design's
  landing section: turn on `RECIPIENT_KEYS_ENABLED`, register inbox keys,
  re-issue grants to them, confirm the ledger, then (optionally) the sweep; then
  per-zone, smallest first, with the owner holding the master, migrate to
  NIP-171 after a fresh backup and a dry run. The NIP-17 overlay opt-in
  (`public_inbox`) is a separate per-member activation.

So the immediate deliverable the operator can approve is the **dormant deploy
above**. Cutover is a later, separately approved step that first needs the owner
tooling built.
