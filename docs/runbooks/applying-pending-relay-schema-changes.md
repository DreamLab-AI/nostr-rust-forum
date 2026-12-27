# Applying the pending relay schema changes to a live deployment

> **Status: written and checked against source only. Never run against a live Cloudflare account.**
> Written 2026-12-20 against `nostr-rust-forum` branch `fix/estate-audit-2026-12-20` at commit `089db030`, and
> `dreamlab-ai-website` at its remote default branch, `origin/main` `46730393` (2026-12-20). Every command below is the form to
> use, not a record of one that ran. The test that backs the claims about schema is
> `crates/nostr-bbs-relay-worker/src/schema_replay_tests.rs`; it runs against in-memory SQLite, not D1.
> Section 5 revised 2026-12-21 for the website's dispatch-only relay job (`workers-deploy.yml`, `deploy-relay`, on the
> website branch `fix/estate-audit-2026-12-20`, commit `d5a69816`). That workflow has not been run either.
> Sections 1, 4, 6, 8 and 9 revised 2026-12-21 (later) for migrations `0020_agent_case_prefix.sql` and
> `0021_decision_signed_event.sql`: two more additive columns, `agent_registry.case_prefix` and
> `broker_decisions.signed_event`, which the next relay deploy applies with the others.

> Revised 2026-12-21 (latest) against an independent review on 21 December 2026 (review r13, its schema
> section and deploy checklist): section 0 (the checklist) is new; section 1 now says which flags make `0012`, `0013` and
> `0014` take effect and exactly what the first request changes; sections 6 and 9 cover the `signed_event` backfill, the
> envelope repair and the namespace-mode columns. Still never run against a live account.

> Revised 2026-12-21 (after a further independent review on 21 December 2026, review 17): section 0's step 4
> no longer reads as a manual job, and steps 9 and 10 are new (moderator deletes of decisions, the database reset); section
> 8 covers the backfill after a rollback; section 9 covers the kind-5 symptom of a missing `signed_event` column, the
> removal route's new answers and the repair's silent restores. No schema change. Still never run against a live account.

> Revised 2026-12-21 (after an independent review on 21 December 2026): section 0's step 2 now says which probes are
> expected to fail before the deploy; step 9 covers removals the relay now refuses or acknowledges, legacy kanban
> approvals and what the shipped client can do; steps 11 to 13 are new (never reset the live database, read every
> report delete's reply, build with the pinned toolchain). No schema change. Still never run against a live account.

For an operator at a shell with Cloudflare credentials for the account that holds the relay's D1 database. Placeholders are
written `<LIKE_THIS>`; replace each before running. Nothing here needs the auth, pod or preview workers redeployed for the schema; the auth worker serves the new decision
column (`signed_event`) and the case-prefix admin route only once it is redeployed from the same commit.

## 0. Deploy checklist, in order

From review r13's deploy verdict. Each step points at the section that says how.

1. **Bookmark and export first.** Record the D1 Time Travel bookmark, then take the export (section 3). Nothing else
   starts until both are on storage that survives this host.
2. **Read the live schema.** Run each pre-storage probe from `crates/nostr-bbs-relay-worker/src/relay_do/projection_schema.rs`
   (`SELECT <columns> FROM <table> LIMIT 0` for each of its tables), and `PRAGMA table_info` for `agent_registry`,
   `broker_decisions` and `broker_cases`. Confirm the database matches one of the two shapes in section 1 ("provisioned by
   `main`'s worker" or "also had the migration files applied"). If it matches neither, stop: this runbook does not describe it.
   **Expected before the deploy:** three probes fail, and that is not "matches neither": `agent_registry`
   (`panel_address`, `case_prefix`) and `broker_decisions` (`signed_event`). Those are exactly the columns this deploy's
   schema pass adds (section 1). Any other failing probe is a reason to stop.
3. **Confirm the flags in the overlay.** `PUSH_ENABLED = "true"` (the DreamLab overlay sets it), `RECIPIENT_KEYS_ENABLED` and
   `ZONE_GROUPS_ENABLED` absent or `"false"`, and `GOVERNANCE_CASE_NAMESPACE` unset or `"warn"` (`enforce` refuses every
   31402 outside its agent's prefix, and no prefix is assigned yet). Section 7.
4. **Check the `signed_event` backfill after the schema pass (the worker runs it; there is nothing to run by hand), and
   count what it could not fill.** The deployed worker runs it itself at the end of the schema pass and on every cron tick
   (section 6, step 7): it fills `broker_decisions.signed_event` for rows written before `0021` from the envelopes still
   stored, verifying each, and marks itself done. Then count the rows still `NULL`; those decisions' envelopes were already
   gone, and their signatures cannot be recovered from the relay.
5. **Count projected requests that carry an `expiration` tag.** Before this build the NIP-40 sweep removed them (every
   VisionClaw `vault propose` request carries a 14-day one); from this build they are kept while their case holds them
   (review r13, R13-3). Record both numbers from section 6, step 8: requests still stored with a tag, and cases whose request
   is already gone.
6. **Deploy at a quiet time**, when nobody is publishing decisions or appeals (section 5).
7. **Immediately afterwards, run the governance probe end to end** (`nostr-bbs-governance-probe`), read the receipt rows for
   its events, and check that no `projection-committed` receipt lacks its `events` row (section 6, step 9). A decision in
   force without its envelope is restored by the envelope repair within one cron interval (5 minutes on the DreamLab
   overlay) once it is a minute old; one that is still missing after two intervals is section 9.
8. **Keep the previous worker version ready to roll back** (section 8). The new columns are inert to the old code.
9. **Until the worker built from this branch at or after review 17's fixes is the one deployed, do not resolve a report
   with `"delete"` when its target is a 31403, and do not call `POST /api/admin/reset-db`.** On earlier builds a decision
   removed by a moderator could be re-published by the envelope repair (R17-1) or bring back the signer's superseded
   decision as current (R17-2), and a reset re-broadcast every kept decision to every subscriber (R17-10). Once this build
   is deployed: a report "delete" of a decision in force, or of a kanban approval that admitted a card move, needs
   `moderation_action`, the moderator's signed kind-30914 removal attestation
   (`nostr_bbs_core::moderation_events::build_removal_attestation`: tags `d` = `remove-content:<event id>`, `e` = the
   event id, `p` = its author, `action` = `remove-content`, signed by the same key as the NIP-98 header, within 600
   seconds); the reply then carries `governanceEvidence` naming what was done. A reset then restores decisions older
   than an hour without broadcasting them.

   **What an operator can and cannot do from the shipped forum client.** Before this branch the client's admin
   reports page could neither list nor resolve any report (it read the list with the wrong field types and sent
   `action` where the route reads `resolution`), and nothing shipped could build the attestation. Built from this
   branch, the page (Admin, Reports):
   - **can** list pending reports; dismiss, hide or delete each one; and, on "delete", build the kind-30914 removal
     attestation with the kit's builder and sign it with the moderator's own session signer (passkey key or NIP-07
     extension, the same key that signs the NIP-98 request), so a moderator can remove a decision in force or a spent
     kanban approval without writing code. It shows what the reply says was removed, or why nothing was (the report
     then stays in the queue);
   - **cannot** show the reported content itself (the list carries the event id, the reason and the reporter only),
     tell in advance whether a reported event is governance evidence, warn a user (the route has no such resolution,
     so the old "Warn" button is gone), undo a removal, or keep a copy of a removed request or appeal (none is kept);
   - only works once the client is deployed from this branch: the client now live predates it and still cannot list
     reports. Until then the only way to remove a decision is a hand-built request (build the attestation with
     `build_removal_attestation`, sign it with the admin key, and send `POST /api/reports/resolve` with a NIP-98 header
     signed by the same key and the body `{"report_id": <number>, "resolution": "delete", "moderation_action": <signed
     event>}`).
10. **If you ever roll back to `main` and later return to this build**, read section 8's note on the backfill.
11. **Never call `POST /api/admin/reset-db` on the live database.** It empties `events` and every NIP-09 tombstone. A
    decision a moderator removed stays refused afterwards (its decision row's removal record is read at ingest), but every
    other deleted event becomes publishable again by anyone who kept it, and a removed request or appeal has no record to
    refuse it by.
12. **After every report "delete", read the reply's removal fields**: `removed` (the event deleted, or `null`),
    `tombstoned`, `governanceEvidence`, `deleteError` and `alreadyRemoved`. A `409` with `"error": "nothing_removed"`
    means nothing was removed and the report is still pending; dismiss it or remove the content by hand. A `400` naming
    `removal_attestation_*` means the attestation was missing or refused, and nothing was removed.
13. **Build the deployed workers with the pinned toolchain and `worker-build`** (Rust `1.90.0` with
    `wasm32-unknown-unknown`, `worker-build` `0.8.4`, `wrangler` `3.114.17`, as section 5's deploy job pins them). The
    branch's own checks built the release wasm with a newer compiler and `wasm-bindgen` directly; the shipped bundle as
    `worker-build` produces it has not been built from this branch.

## 1. What will change, and why it is additive

Six numbered migrations in `crates/nostr-bbs-relay-worker/migrations/` have not reached the live database. All six add;
none drops, rewrites or deletes a row.

| File | Adds | Feature flag that makes the relay create it |
|---|---|---|
| `0012_recipient_keys.sql` | table `recipient_keys` (`key` primary key, `owner_pubkey`, `zone`, `role` checked to `inbox` or `epoch`, `created_at`, `revoked`), index `idx_recipient_keys_owner` | `RECIPIENT_KEYS_ENABLED` (also created when `ZONE_GROUPS_ENABLED` is on, because it holds the `epoch` rows). **Takes effect only with one of those flags on** |
| `0013_recipient_keys_proof.sql` | column `recipient_keys.proof TEXT` | the same two flags. **Takes effect only with one of them on** |
| `0014_zone_epoch_keys.sql` | table `zone_epoch_keys` (`zone`, `epoch`, `pubkey`, `first_seen`; primary key `zone`, `epoch`) | `ZONE_GROUPS_ENABLED`. **Takes effect only with that flag on** |
| `0019_agent_panel_binding.sql` | column `agent_registry.panel_address TEXT` (ADR-2024; `NULL` on every existing row) | none: added on every schema pass. The relay reads it only to compute the ADR-2024 boundary, which `GOVERNANCE_PANEL_BINDING = "warn"` (the default) logs and never stores or enforces |
| `0020_agent_case_prefix.sql` (added 2026-12-21) | column `agent_registry.case_prefix TEXT` (ADR-2024 option 2, the per-agent case-id namespace; `NULL` on every existing row, meaning no prefix assigned) | none: added on every schema pass. The relay reads it before storing a non-kanban 31402; under `GOVERNANCE_CASE_NAMESPACE = "warn"` (the default) a request outside its author's prefix, or from an agent with none, is admitted as before and only logged. Written only by the admin route `POST /api/governance/agents/case-prefix` on the auth worker |
| `0021_decision_signed_event.sql` (added 2026-12-21) | column `broker_decisions.signed_event TEXT` (the full signed 31403 a decision row was projected from; `NULL` on every existing row until the relay's one-time backfill fills it from the envelope it still stores, verified: corrected 2026-12-21, review r13 R13-7, which found the earlier "cannot be filled in" untrue) | none: added on every schema pass. Written by the relay for every first-order decision and supersession it projects after the deploy; served by the auth worker's `GET /api/governance/decisions` as `signed_event` (an auth worker built before this change omits the field until it is redeployed; see the note at the top) |

Which flags the DreamLab overlay sets (read from `dreamlab-ai-website` `origin/main` `46730393`,
`forum-config/deploy/relay-worker.wrangler.toml`, read-only): `PUSH_ENABLED = "true"`; `RECIPIENT_KEYS_ENABLED`,
`ZONE_GROUPS_ENABLED` and `GOVERNANCE_CASE_NAMESPACE` are absent (off, off, `warn`). So with that overlay `0012`, `0013` and
`0014` do not take effect. The push statements are unchanged between `origin/main` and this branch, so they are no-ops on a
database where push was already on. The overlay's cron is `*/5 * * * *`, which sets the envelope repair's interval.

**Exactly what the first request after the deploy changes** (review r13, reproduced on SQLite, not on D1):

- On a database provisioned by `main`'s worker alone (the runbook's understanding of the live one): four statements change
  the schema: `ALTER TABLE broker_decisions ADD COLUMN signed_event TEXT`, `ALTER TABLE agent_registry ADD COLUMN
  panel_address TEXT`, `ALTER TABLE agent_registry ADD COLUMN case_prefix TEXT`, and `CREATE INDEX IF NOT EXISTS
  idx_broker_cases_stale_after ...`.
- On a database that also had `main`'s migration files `0001`-`0018` applied: the three `ALTER`s only (the index already
  exists from a file).
- Every other statement of the pass (98 in all with every flag off) is an `IF NOT EXISTS` no-op or a duplicate-column error;
  nothing is dropped or rewritten. The two older one-time data jobs (`backfill_tombstones_once`, `rekey_plain_addresses_once`)
  are latched in `settings`, so a database `main` has touched skips them.
- One new one-time data job runs: the `signed_event` backfill (section 6, step 7). It writes only into
  `broker_decisions.signed_event` cells that are `NULL`, only a verified event, and records its progress in `settings`
  (`governance_signed_event_backfill_cursor`, `governance_signed_events_backfilled`). The envelope repair keeps its own
  cursor there too (`governance_envelope_repair_cursor`, review 17). No schema change.

What this means for a deployment that leaves the flags off, as this runbook does: the only schema changes that land are
the three nullable columns `agent_registry.panel_address`, `agent_registry.case_prefix` and
`broker_decisions.signed_event` (and the index, on a worker-provisioned database). `recipient_keys` and `zone_epoch_keys` do not exist afterwards. They are created the first
time a flag is switched on (section 7). That is read from `flag_gated_schema` and `ensure_schema` in
`crates/nostr-bbs-relay-worker/src/lib.rs`.

The same schema pass is idempotent and also runs every other `CREATE ... IF NOT EXISTS` and `ADD COLUMN` the worker holds, so a
live database that is older than this build may gain other additive objects at the same time (for example the six zone-rotation
tables of `0018`, `kanban_move_approvals` of `0015`, and index `idx_broker_cases_stale_after`). It also drops and replaces the
legacy `event_tags` insert triggers with the current writer (`PROBE_BLIND_STMTS`). Nothing in
the pass deletes or rewrites member data.

## 2. Precondition: the branch is merged and the worker is built from it

1. `fix/estate-audit-2026-12-20` is merged to the default branch of `nostr-rust-forum`, and its CI is green. Note the merge
   commit: `<KIT_COMMIT>`.
2. The deployment builds from `<KIT_COMMIT>` in a clean worktree, not from a working copy with local edits:

   ```sh
   git -C <KIT_CHECKOUT> fetch origin
   git -C <KIT_CHECKOUT> worktree add --detach <RELEASE_WORKTREE> <KIT_COMMIT>
   git -C <RELEASE_WORKTREE> log -1 --format='%H %s'
   ```

3. Confirm the worktree has the schema gate that includes the flags. This must print the `format!` with all three flags:

   ```sh
   grep -n 'recipient_keys={}+zone_groups={}' <RELEASE_WORKTREE>/crates/nostr-bbs-relay-worker/src/lib.rs
   ```

   If it prints nothing, the build is older than commit `e43218e9` and this runbook does not apply to it.

## 3. Backup first

The relay database is named in the repository's wrangler template (`crates/nostr-bbs-relay-worker/wrangler.toml`, binding `DB`)
as `nostr-bbs-relay`. The deployment overlay sets its own name. The DreamLab overlay
(`forum-config/deploy/relay-worker.wrangler.toml` in `dreamlab-ai-website`, `origin/main` `46730393`) names it
`dreamlab-relay-v2`; `docs/runbooks/disaster-recovery.md` section 0 lists older names. Use the name your overlay declares:
`<RELAY_DB_NAME>`. `<RELAY_CONFIG>` is the overlay file you will deploy with (section 5), so wrangler resolves the name.

Record the Time Travel bookmark first. It is your rollback point for a damaged database (section 8):

```sh
wrangler d1 time-travel info <RELAY_DB_NAME> --config <RELAY_CONFIG>
```

Then export. Keep the export outside any repository (it holds personal data and ciphertext) and on storage that survives loss
of this host:

```sh
mkdir -p <BACKUP_DIR>
wrangler d1 export <RELAY_DB_NAME> --remote --config <RELAY_CONFIG> --output <BACKUP_DIR>/relay-before-schema-change.sql
```

Do not use `scripts/dr-export.sh` for this: it hard-codes the template names `nostr-bbs-relay` and `nostr-bbs-auth`, which
an overlay with different names does not resolve.

Check the export is non-empty and parses before going on:

```sh
test -s <BACKUP_DIR>/relay-before-schema-change.sql && echo "non-empty"
grep -c '^CREATE TABLE' <BACKUP_DIR>/relay-before-schema-change.sql
sqlite3 :memory: < <BACKUP_DIR>/relay-before-schema-change.sql && echo "parses"
sha256sum <BACKUP_DIR>/relay-before-schema-change.sql | tee <BACKUP_DIR>/relay-before-schema-change.sha256
```

Expected: `non-empty`; a table count of about 20 or more (the disaster-recovery runbook counted 21 user tables on 2026-10-20);
`parses` with no error. An export that is empty or does not load is not a backup: stop and find out why before deploying.
`sqlite3 :memory:` loads into an empty in-memory database, so the trigger hazard in `disaster-recovery.md` section 3 does not
arise.

## 4. The one rule: let the worker apply the schema

**Do not run `wrangler d1 migrations apply`, and do not run the numbered `.sql` files by hand, for these changes.** The deployed
worker applies the schema itself, through `ensure_schema`, on the first request after the deploy.

Why. `0013`, `0019`, `0020` and `0021` are bare `ALTER TABLE ... ADD COLUMN`, and SQLite has no `ADD COLUMN IF NOT EXISTS`. `ensure_schema`
issues the same `ALTER`s and ignores the error when the column already exists, so the worker is the idempotent path and the
files are apply-once. Only that error (`duplicate column name`) is ignored: any other `ALTER` failure fails the pass, so its stamp
is not recorded and the next request runs it again (amended 2026-12-21; before, every `ALTER` error was ignored, and a transient
failure of the `proof` `ALTER` would have recorded the stamp without the column). Amended again 2026-12-21: after any other
`ALTER` error the worker probes for the column (`SELECT <column> FROM <table> LIMIT 0`), and a column that is there counts
as done whatever the error said, so a different wording of the duplicate-column error on D1 cannot fail the pass; a pass that
still fails is retried at most five times per isolate, 30 s, 1, 2 and 4 minutes apart, not on every request. `0006` and `0007` are the same kind. The test proves it on every run: it applies the files, applies them
again, and checks that exactly `0006`, `0007`, `0013`, `0019`, `0020` and `0021` refuse the second run.

What it looks like if someone does it anyway. The statement fails with SQLite's `duplicate column name: proof` (for `0013`) or
`duplicate column name: panel_address` (for `0019`), `duplicate column name: case_prefix` (for `0020`) or
`duplicate column name: signed_event` (for `0021`), reported as `SQLITE_ERROR`. wrangler stops at the failing file, so a file
numbered after it is not applied. The data is untouched; the failure is the whole harm in that case. (The wording wrangler puts
around the message was not captured here.)

There is a second reason. A hand-run `0004_event_tags.sql` re-creates the legacy trigger `trg_event_tags_ai` that
`ensure_schema` drops. The schema pass runs only when the stored stamp changes, so until a later deploy, every new event fires
both the legacy trigger and the current `trg_event_tags_ai_v3`, and `event_tags`, which has no primary key, collects duplicate
rows. The test pins this.

The relay's wrangler template declares `migrations_dir = "migrations"`, so wrangler will find the files if asked. The live
database was provisioned by the worker, not by `wrangler d1 migrations apply` (the comments in `ensure_schema` say so); its
`d1_migrations` bookkeeping, if any, was not examined, so do not assume `migrations apply` would know what has run.

**Do not run `ANALYZE` or `PRAGMA optimize` on an empty or nearly empty relay database**, for example one just created or not
yet filled from a backup. SQLite keeps the statistics it takes then, and goes on planning for a tiny database as the relay
grows, so a read can walk a whole table. The lookups of encrypted posts name their indexes and are not affected; other reads
still rely on the planner. The worker never runs either command. (Added 2026-12-23.)

**Do not drop or rename `idx_event_tags_lookup`, `idx_event_tags_event` or `idx_events_replaceable`.** Lookups name them, and fail
if one is missing. The first two are for encrypted posts. Nothing is then let through unchecked, but much is refused, some of it about ordinary posts:

- every deletion that names a post by its id, a member's of their own post included;
- a reply, edit, reaction, comment or report about an encrypted post, or about one the relay does not have, whoever sends it;
- every topic page.

The refusals say `try again`. Stored reactions and comments on encrypted posts are shown to their authors only, reports to
admins too. With `idx_event_tags_event` alone missing, members' deletions and topic pages still work. Each new isolate logs
`schema check: missing index …` with the statement that puts it back.

`idx_events_replaceable` finds what is named by address. Without it a reaction, comment or report that names a board, card,
calendar event or anything else by its address is refused with `try again`, and stored ones that name a board or card, in any
way, are shown to their authors only (reports to admins too). The schema pass creates this one, so it is missing only if someone dropped it.

Check before a deploy. The query is read-only and looks at the names only:

```bash
wrangler d1 execute <RELAY_DB_NAME> --remote --config <RELAY_CONFIG> --command "SELECT name FROM sqlite_master WHERE type = 'index' AND name IN ('idx_event_tags_lookup', 'idx_event_tags_event', 'idx_events_replaceable') ORDER BY name;"
```

All three names must be printed. In a terminal:

```text
┌────────────────────────┐
│ name                   │
├────────────────────────┤
│ idx_event_tags_event   │
├────────────────────────┤
│ idx_event_tags_lookup  │
├────────────────────────┤
│ idx_events_replaceable │
└────────────────────────┘
```

Piped, or with `--json`, `results` is `[{"name": "idx_event_tags_event"}, {"name": "idx_event_tags_lookup"},
{"name": "idx_events_replaceable"}]`. Fewer names, or no table at all, means an index is missing: do not deploy. Do not use `--file` for this: with `--remote` it prints totals only, so a
missing index looks like a pass, and it makes the database unavailable while it runs. (Read in the source of wrangler 4.176.2
and 3.114.17.)

To put a missing index back, run its statement with `--command` in the same way; an index that is there is left as it is:

```sql
CREATE INDEX IF NOT EXISTS idx_event_tags_lookup ON event_tags(name, value, event_id);
CREATE INDEX IF NOT EXISTS idx_event_tags_event  ON event_tags(event_id);
CREATE INDEX IF NOT EXISTS idx_events_replaceable ON events(kind, pubkey, d_tag);
```

Never run `0004_event_tags.sql` for this. On a relay in use it sets the time of every stored tag to 0, so reads ordered by time
put older posts last, and it brings back the old trigger described above.

## 5. Deploy

How the DreamLab overlay deploys the relay, read from `dreamlab-ai-website` branch `fix/estate-audit-2026-12-20` (the change
that adds the relay job, `d5a69816`, is on that branch and is not yet on its default branch; until it is merged, the relay has no workflow and
the hand procedure at the end of this section is the only one):

- `.github/workflows/workers-deploy.yml` ("Deploy Cloudflare Workers") runs on `workflow_dispatch` only, and a check in
  `scripts/lib/config-mirrors.mjs` fails the website's CI if any other trigger is added. Its dispatch input `target` is
  `workers` (the default: the auth, pod and preview workers), `relay` (the relay alone) or `all`.
- The job `deploy-relay` runs only for `relay` or `all`, after the same pre-deploy gate as the other workers. It clones the kit at
  the workflow's `KIT_REF`, copies `forum-config/deploy/relay-worker.wrangler.toml` over the kit's relay `wrangler.toml`, refuses
  a placeholder binding id or a worker name other than `dreamlab-nostr-relay-v2`, and checks by name (never by value) that the
  relay's Worker secrets are set: `VAPID_PRIVATE_KEY` and `TYPESAFE_API_KEY`, the list `REQUIRED_RELAY_SECRETS` in
  `forum-config/src/deploy_config.rs`, which a test keeps equal to both the workflow's list and what the overlay's `[vars]`
  switch on. It then runs `wrangler deploy` with the same toolchain pins as the other workers (Rust `1.90.0` with
  `wasm32-unknown-unknown`, `worker-build` `0.8.4`, `wrangler` `3.114.17`), and finally makes the first request to `/health`
  with a 30-second limit, which runs the schema pass, and fails unless it answers `200`.

So, for this change:

1. Move the website's `KIT_REF` to `<KIT_COMMIT>` (section 2) in the three workflows and the compatibility record, as its
   `pin-parity` check requires, and merge that.
2. Record the schema stamp (section 6) before the deploy.
3. Dispatch "Deploy Cloudflare Workers" with `target` = `relay`. The schema needs only the relay, so do not use `all` for
   it. The auth worker built from the same commit (the case-prefix admin route and `signed_event` in the decisions API) is
   a separate dispatch with `target` = `workers`, after the relay.
4. Read the job log: the secret check, the deploy, and the health line. The workflow does not run the checks in section 6; run
   them yourself.

Which Cloudflare token the workflow's `CLOUDFLARE_API_TOKEN` secret holds, and whether its scope covers the relay's Durable
Object, D1 bindings and cron trigger, was not checked here; the first dispatch will show it. The workflow has never been run.

If the workflow cannot be used, the hand procedure the overlay described before the workflow existed is equivalent: copy the
overlay over the kit's relay `wrangler.toml` in the release worktree and run `wrangler deploy` there with the same pins, then
make the first request yourself:

```sh
cp <WEBSITE_CHECKOUT>/forum-config/deploy/relay-worker.wrangler.toml <RELEASE_WORKTREE>/crates/nostr-bbs-relay-worker/wrangler.toml
cd <RELEASE_WORKTREE>/crates/nostr-bbs-relay-worker
export CLOUDFLARE_API_TOKEN=<SCOPED_DEPLOY_TOKEN> CLOUDFLARE_ACCOUNT_ID=<ACCOUNT_ID>
wrangler deploy
```

Check the overlay before deploying: it should not set `RECIPIENT_KEYS_ENABLED` or `ZONE_GROUPS_ENABLED` to `"true"` (the
DreamLab overlay sets neither; absent means off). The overlay replaces the template wholesale, so the template's `"false"`
values are not in play.

The schema pass runs on the first request after the deploy, inside that request (about 1.4 seconds, per the comment above
`schema_gate`). The workflow's last step makes it. After a hand deploy, make it now, and make it deliberately:

```sh
curl -sS --max-time 30 -w '\nHTTP %{http_code}\n' https://<RELAY_HOST>/health
```

## 6. Verify

Record the stamp **before** the deploy so there is something to compare:

```sh
wrangler d1 execute <RELAY_DB_NAME> --remote --config <RELAY_CONFIG> --command "SELECT key, value FROM settings WHERE key = 'schema_fingerprint';"
```

After the health request:

1. Health. Expect `HTTP 200` and JSON of the form `{"status":"healthy","version":"<crate version>","runtime":"workers-rs","nips":[...]}`.
   Any other status is the "if something goes wrong" table below.
2. The stamp changed and carries the flags. Run the same query. The value is `<build fingerprint>+push=<0|1>+recipient_keys=<0|1>+zone_groups=<0|1>`.
   It must differ from the value you recorded, and with the flags off the tail is `+recipient_keys=0+zone_groups=0`
   (`+push=1` on the DreamLab overlay, which has push on). An unchanged value means the pass did not complete; section 9.
3. The two columns that must now exist:

   ```sh
   wrangler d1 execute <RELAY_DB_NAME> --remote --config <RELAY_CONFIG> --command "PRAGMA table_info(agent_registry);"
   ```

   Expect a row with `name` `panel_address` and a row with `name` `case_prefix`, each `type` `TEXT`, `notnull` `0`,
   `dflt_value` null. Existing rows read `NULL`:

   ```sh
   wrangler d1 execute <RELAY_DB_NAME> --remote --config <RELAY_CONFIG> --command "SELECT count(*) AS rows, count(panel_address) AS bound, count(case_prefix) AS prefixed FROM agent_registry;"
   ```

   Expect `bound` `0` and `prefixed` `0`. Assigning prefixes is a separate, later step
   (`docs/runbooks/governance-case-ownership.md` section 3). And the decision column:

   ```sh
   wrangler d1 execute <RELAY_DB_NAME> --remote --config <RELAY_CONFIG> --command "SELECT count(*) AS rows, count(signed_event) AS signed FROM broker_decisions;"
   ```

   Straight after the deploy, `signed` is the number of pre-existing decisions whose envelope the relay still stored (the
   backfill, step 7); it grows by one with each decision projected afterwards.
4. With the flags off, the flag-gated tables are absent. This should return no rows:

   ```sh
   wrangler d1 execute <RELAY_DB_NAME> --remote --config <RELAY_CONFIG> --command "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('recipient_keys', 'zone_epoch_keys');"
   ```

5. No duplicate tag writer, and the current one present:

   ```sh
   wrangler d1 execute <RELAY_DB_NAME> --remote --config <RELAY_CONFIG> --command "SELECT name FROM sqlite_master WHERE type = 'trigger' ORDER BY name;"
   ```

   Expect `trg_event_tags_ai_v3` and `trg_event_tags_probe_blind`, and not `trg_event_tags_ai` or `trg_event_tags_ai_v2`.
6. Row counts did not move for the reason of this change: `SELECT count(*) FROM events;` is at least what the export held.
7. The `signed_event` backfill. It runs at the end of the schema pass and then on every cron tick until done, 500 rows a run:

   ```sh
   wrangler d1 execute <RELAY_DB_NAME> --remote --config <RELAY_CONFIG> --command "SELECT key, value FROM settings WHERE key IN ('governance_signed_event_backfill_cursor', 'governance_signed_events_backfilled');"
   wrangler d1 execute <RELAY_DB_NAME> --remote --config <RELAY_CONFIG> --command "SELECT count(*) AS still_null FROM broker_decisions WHERE signed_event IS NULL;"
   ```

   Expect `governance_signed_events_backfilled` set within a few cron ticks: since review 17 its value is the unix time
   the backfill finished (`1` from an earlier build). `still_null` is the decisions whose envelope
   the relay no longer stored; record it. `wrangler tail` shows `signed_event backfill: examined=... written=...
   unverifiable=...`; a non-zero `unverifiable` names stored 31403s that do not verify, which are the operator's to look at.
8. Projected requests and NIP-40 expiry (checklist step 5):

   ```sh
   wrangler d1 execute <RELAY_DB_NAME> --remote --config <RELAY_CONFIG> --command "SELECT count(*) AS held_with_expiration FROM events e WHERE e.kind = 31402 AND EXISTS (SELECT 1 FROM broker_cases c WHERE c.nostr_event_id = e.id) AND EXISTS (SELECT 1 FROM event_tags t WHERE t.event_id = e.id AND t.name = 'expiration');"
   wrangler d1 execute <RELAY_DB_NAME> --remote --config <RELAY_CONFIG> --command "SELECT count(*) AS cases_missing_request FROM broker_cases c WHERE c.nostr_event_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM events e WHERE e.id = c.nostr_event_id);"
   ```

   Run both before the deploy too. With this build `held_with_expiration` stops falling at the expiry instants; requests the
   sweep removed before the deploy (`cases_missing_request`) are not recoverable from the relay (no copy of a request is kept
   anywhere else).
9. Decisions in force with no stored envelope:

   ```sh
   wrangler d1 execute <RELAY_DB_NAME> --remote --config <RELAY_CONFIG> --command "SELECT r.event_id, r.kind, r.case_id, r.projected_at FROM governance_receipts r WHERE r.stage = 'projection-committed' AND r.kind IN (31402, 31403) AND NOT EXISTS (SELECT 1 FROM events e WHERE e.id = r.event_id);"
   ```

   A 31403 listed here whose decision row keeps a signed event is restored by the envelope repair (`envelope repair:
   scanned=... restored=...` in `wrangler tail`) within one cron interval after its first minute. A 31402 (an appeal)
   listed here has no kept copy: only its publisher's resend restores it.

## 7. Leave the feature flags off

Leave `RECIPIENT_KEYS_ENABLED` and `ZONE_GROUPS_ENABLED` unset or `"false"` after this deploy. What switching each on later does:

- `RECIPIENT_KEYS_ENABLED = "true"`: the stored stamp changes, so the next request after that deploy re-runs the schema pass
  once, which creates `recipient_keys`, its index and `proof`. The relay then reads registered inbox keys when it admits
  gift-wraps. The auth worker and the client's `window.__ENV__` carry the same flag and must match (the wrangler template says
  so).
- `ZONE_GROUPS_ENABLED = "true"`: the same re-run creates `recipient_keys` (it holds the `epoch` rows) and `zone_epoch_keys`.
  The template notes that pre-activation blockers remain (README, KF-35); read them first.

Each is its own deploy, with its own backup (section 3) and verification (section 6, expecting the new tables instead of their
absence). Neither needs a migration file run.

## 8. Rollback

While the flags are off the change is nullable columns that nothing the previous worker does touches, so the rollback for a
bad deploy is to redeploy the previous worker: repeat section 5 from the commit that was live before, `<PREVIOUS_KIT_COMMIT>`.
The columns stay; they are inert to the previous worker. The previous worker computes a different stamp and re-runs its own idempotent pass once.
Do not drop the columns.

The `signed_event` backfill after a rollback (review 17, R17-8): `main`'s worker writes decision rows without
`signed_event`. When this build is deployed again, the backfill notices by itself (on each run after it finished it checks
for a row without its signed copy whose envelope the relay received after it finished) and fills those rows. To force a
full re-run instead, delete both of its `settings` keys before redeploying:

```sh
wrangler d1 execute <RELAY_DB_NAME> --remote --config <RELAY_CONFIG> --command \
  "DELETE FROM settings WHERE key IN ('governance_signed_events_backfilled', 'governance_signed_event_backfill_cursor')"
```

Restoring data is only for a damaged database, not for a bad deploy. It replaces everything written since the export or the
bookmark.

- Preferred: Time Travel to the bookmark you recorded in section 3. This rewinds the live database in place
  (`docs/runbooks/disaster-recovery.md` section 4):

  ```sh
  wrangler d1 time-travel restore <RELAY_DB_NAME> --config <RELAY_CONFIG> --bookmark=<BOOKMARK_FROM_SECTION_3>
  ```

- From the export: import only into a new, empty database, never on top of the live one (the import fires the `event_tags`
  trigger and doubles `event_tags`; `disaster-recovery.md` section 3). Compare counts, then point the overlay's
  `database_id` at it and redeploy:

  ```sh
  wrangler d1 create <NEW_RELAY_DB_NAME>
  wrangler d1 execute <NEW_RELAY_DB_NAME> --remote --yes --file <BACKUP_DIR>/relay-before-schema-change.sql
  ```

## 9. If something goes wrong

| What you see | Likely cause | What to do |
|---|---|---|
| Export is empty or `sqlite3` does not load it | the export failed or the wrong database was named | Stop. Do not deploy. Re-check `<RELAY_DB_NAME>` against the overlay |
| `/health` returns non-200 or times out | cold start, build problem, or the schema pass failing | Retry once after a few seconds (a Durable Object is cold after a deploy). Then `wrangler tail <WORKER_NAME>` and look for `schema_gate:` and `ensure_schema:` lines. If the worker is broken, redeploy the previous commit (section 8) |
| Clients get `error: relay schema incomplete (<table>); retry later` for some kinds | the schema pass has not completed for that table, and the relay refuses events it could store but not project | Read the `projection schema: <table> is missing or incomplete` and `schema_gate:` lines in `wrangler tail`, fix the failing statement and deploy again; the first event after that in a new isolate probes again |
| `schema_fingerprint` unchanged after a successful `/health` | the pass did not complete, so its stamp was not recorded. Each isolate retries it at most five times, 30 s, 1, 2 and 4 minutes after each failure, and serves requests meanwhile with the schema the database has | `wrangler tail <WORKER_NAME>` and read the one `schema_gate: schema pass failed (attempt N of 5) ...; failed: <statement>: <error>` line per attempt. A transient error (for example D1 `overloaded`) clears on a later attempt: the line stops and the stamp changes. The same statement failing on every attempt is not transient: fix its cause (for example a missing table), then deploy again, which starts every isolate afresh. After the fifth failure an isolate logs `no further attempt in this isolate` and stops trying until it is recycled or the next deploy. Nothing is lost meanwhile |
| A `schema_gate` line names an `ADD COLUMN` whose column `PRAGMA table_info(<table>);` shows present | cannot happen with this build: after a failed `ALTER` the worker probes, and a present column counts as done. If it is seen, the probe itself failed (read its error in the same line) | Treat as a transient failure (the row above) |
| `panel_address` missing but the stamp changed | on a database with no `agent_registry` table yet, an older build ran this `ALTER` before the table existed; the build in this runbook runs it after | Confirm the column is absent with `PRAGMA table_info(agent_registry);`, then run `ALTER TABLE agent_registry ADD COLUMN panel_address TEXT;` once |
| 31402 or 31403 refused with `error: relay schema incomplete (agent_registry); retry later` or `(broker_decisions)` | the pass has not added a column that mode needs. Since review r13 (R13-9) the probe asks per kind and mode: `case_prefix` only under `GOVERNANCE_CASE_NAMESPACE=enforce` (under `warn` the namespace gate only logs, and a failed read is logged); `signed_event` only for a 31403 (the decision projection writes it); `panel_address` for both | As the row above: read the `schema_gate:` line, fix its cause and deploy again |
| `envelope repair: ... unverifiable=N` in `wrangler tail`, or a decision listed by section 6 step 9 for more than two cron intervals | a decision row keeps a signed event that does not verify, or the Durable Object did not answer the cron's repair request (`envelope repair request failed`) | Read the decision ids in the log line. An unverifiable row is not restored and needs an operator's look; a failed request retries on the next tick |
| Every member's kind-5 by `e` refused with `error: could not look up the deletion's governance targets; retry` | before review 17 (R17-9): `broker_decisions.signed_event` missing. Since then the lookup falls back to one without that column, so this now means another table the lookup reads is missing (`broker_cases`, `governance_receipts`, `broker_decisions` or `kanban_move_approvals`) | `PRAGMA table_info(broker_decisions);` and check the tables exist; complete the schema pass (rows above) |
| A report "delete" answers `503` "could not establish whether the target is governance evidence" or "the removal did not run" | a D1 read or the removal batch failed. Nothing was removed and the report is still pending (review 17, R17-1) | Retry. If it persists, read `report delete of <id>` lines in `wrangler tail` |
| A report "delete" answers `400` with `invalid: removal_attestation_*` | the target is a governance decision in force and the body has no valid `moderation_action` (missing, unverified, not a removal, another key, another event, or more than 600 s from now) | From a forum client built from this branch, press "Delete" again (it signs the attestation with the session key); otherwise build and sign it by hand (section 0, step 9) |
| A report "delete" answers `409` with `"error": "nothing_removed"` | the relay removed nothing: the decision row could not be redacted (its kept event is another event's), or the relay holds no copy and no stored event | The report is still pending. Dismiss it, or remove the content by hand after reading the decision row |
| A resend of a decision is refused with `blocked: decision_removed_by_moderation` | its decision row records a moderator's removal | Expected: a removed decision is never stored again |
| `envelope repair: ... restored_silently=N` | the repair restored decisions older than an hour without broadcasting them (after a database reset, typically) | Nothing: they are served to every REQ. Expected after a reset; after a normal deploy expect `restored=0` |
| `duplicate column name: proof`, `: panel_address`, `: case_prefix` or `: signed_event` from wrangler | a migration file was run by hand (section 4) | Harmless to the data. Stop running files. Check `trg_event_tags_ai` is absent (verification 5) |
| `trg_event_tags_ai` is present next to `trg_event_tags_ai_v3` | `0004` was run by hand after the worker had dropped it | Drop only the legacy trigger: `DROP TRIGGER IF EXISTS trg_event_tags_ai;`. Do not edit `event_tags` rows by hand (`disaster-recovery.md` section 3) |
| Members report a problem and `recipient_keys` exists | a flag was switched on | Switch it back to off and redeploy; the tables stay and are inert |
| Anything that looks like lost or damaged data | | Section 8, Time Travel first |

## Notes

- Two files are numbered `0015`: `0015_event_tags_time_backfill.sql` (a one-off `UPDATE` and `DELETE` on `event_tags`) and
  `0015_kanban_move_approvals.sql` (a new table). They predate any check. `wrangler` orders by file name, so both run, in
  that order. The test fails on any other repeated number, or a third `0015`, and an allowlist in it names both existing files.
- The same test fails if a migration from `0012` on contains `DROP`, `DELETE`, `UPDATE` or `ALTER TABLE ... DROP` or `RENAME`
  that is not on its allowlist with a reason; today only `0015_event_tags_time_backfill.sql` and
  `0016_pubkey_aliases_many_to_one.sql` are listed. It reads the SQL with comments and string literals removed.
- The files do not apply in plain numeric order to an empty database: `0004` and `0006` touch `events`, which `0009` creates. The
  test records this and applies `0009` first. The live database is unaffected because it was never built that way.
- Index `idx_events_topic_root_channel` (`0017`) exists only as a file; the worker does not create it and falls back to a bounded
  walk without it. The one-off backfill in `0015_event_tags_time_backfill.sql` is likewise a file-only step.
- The auth worker has its own `migrations/` directory with the same apply-once property (`0003` and `0006`); the same kind of
  test covers it.
- (Added 2026-12-21.) Known cost of the first request after a deploy: every schema pass runs the probe-blinding batch, whose last
  statement is `DELETE FROM event_tags WHERE name = 'probe'`. `event_tags` has no index that serves `name` alone, so it is a full
  scan of the table under D1's write lock, and other requests queue behind it for as long as it takes. It has run on every pass
  since before branch `fix/estate-audit-2026-12-20`, which does not change it. The pass itself runs once per deploy (or flag
  change), or again on each request while a pass keeps failing (section 9), so a failing pass repeats this cost.
- (Added 2026-12-21, second review.) A failing pass no longer reruns on every request. The duplicate-column wording on real D1
  was never captured, and with the earlier rule a different wording would have failed every pass and rerun it, with the
  probe-blinding scan above, on every request in every isolate; a transient "overloaded" from an `ALTER` would have fed the
  overload the stamp was added to prevent (2026-11-26). Now, after an `ALTER` error that is not `duplicate column name`, the
  worker probes the column and accepts it if present, and a pass that still fails is retried by each isolate at most five
  times with a doubling wait from 30 s (`SCHEMA_PASS_MAX_ATTEMPTS`, `schema_retry_delay_ms` in `src/lib.rs`). What remains:
  every new isolate makes its own first attempt, so a failure that persists still costs one pass per isolate start, as before
  the stamp existed, until its cause is fixed and the worker deployed again. Requests are served throughout; anything that
  needs a missing table or column fails on its own path until the pass completes.
- (Added 2026-12-21, third review.) One isolate runs one pass at a time. Before, every request an isolate took while a pass
  was awaiting D1 started another pass, so under concurrent requests the five-attempt cap and the backoff did not hold and
  one isolate could queue several passes' DDL at once (finding 13). The gate is now claimed before the pass is awaited
  (`SchemaGateState::begin`), requests that find it claimed skip the gate and are served with the schema the database has,
  and the claim is released when the pass is recorded or its request is dropped mid-pass (an abandoned pass is not counted
  as an attempt). Separate isolates still each make their own attempt, as above.
- (Added 2026-12-21, third review, S3.) While the pass has not completed, an event whose projection needs an incomplete
  table is refused before storage instead of being stored without its projection. Before, with
  `broker_cases.stale_after` missing (for example), a 31402 was stored and acknowledged and its case upsert failed
  silently; with `broker_cases.effective_tier` missing, a 31403's rationale check read the error as "no tier" and was
  skipped. Now the relay probes, once per isolate, every column the pass gives each projection table
  (`relay_do/projection_schema.rs`) and answers `OK false` with `error: relay schema incomplete (<table>); retry later`:
  31402 and 31403 need `broker_cases`, `broker_decisions`, `governance_receipts`, `case_delegations` and `broker_roles`
  (and, since the per-agent namespace of 2026-12-21, `agent_registry` with `panel_address` and `case_prefix`);
  1984 needs `reports`; 30910, 30911, 30915 and 30916 need `moderation_actions`; kind 0 needs `profiles`; kind 40 needs
  `channel_creators`. Every other kind is stored as before. The flag-gated tables (`push_subscriptions`, `push_prefs`,
  `recipient_keys`, `zone_epoch_keys`) back no projection of a stored event; with `PUSH_ENABLED` on and the push tables
  missing, a stored event is delivered and only its push notification fails (logged). Clients see the refusal; complete
  the pass (section 9) and they can publish again.
