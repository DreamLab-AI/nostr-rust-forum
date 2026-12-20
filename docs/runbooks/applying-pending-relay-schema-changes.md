# Applying the pending relay schema changes to a live deployment

> **Status: written and checked against source only. Never run against a live Cloudflare account.**
> Written 2026-12-20 against `nostr-rust-forum` branch `fix/estate-audit-2026-12-20` at commit `089db030`, and
> `dreamlab-ai-website` at its remote default branch, `origin/main` `46730393` (2026-12-20). Every command below is the form to
> use, not a record of one that ran. The test that backs the claims about schema is
> `crates/nostr-bbs-relay-worker/src/schema_replay_tests.rs`; it runs against in-memory SQLite, not D1.

For an operator at a shell with Cloudflare credentials for the account that holds the relay's D1 database. Placeholders are
written `<LIKE_THIS>`; replace each before running. Nothing here needs the auth, pod or preview workers redeployed.

## 1. What will change, and why it is additive

Four numbered migrations in `crates/nostr-bbs-relay-worker/migrations/` have not reached the live database. All four add;
none drops, rewrites or deletes a row.

| File | Adds | Feature flag that makes the relay create it |
|---|---|---|
| `0012_recipient_keys.sql` | table `recipient_keys` (`key` primary key, `owner_pubkey`, `zone`, `role` checked to `inbox` or `epoch`, `created_at`, `revoked`), index `idx_recipient_keys_owner` | `RECIPIENT_KEYS_ENABLED` (also created when `ZONE_GROUPS_ENABLED` is on, because it holds the `epoch` rows) |
| `0013_recipient_keys_proof.sql` | column `recipient_keys.proof TEXT` | the same two flags |
| `0014_zone_epoch_keys.sql` | table `zone_epoch_keys` (`zone`, `epoch`, `pubkey`, `first_seen`; primary key `zone`, `epoch`) | `ZONE_GROUPS_ENABLED` |
| `0019_agent_panel_binding.sql` | column `agent_registry.panel_address TEXT` (ADR-2024; `NULL` on every existing row) | none: added on every schema pass. The relay reads it only to compute the ADR-2024 boundary, which `GOVERNANCE_PANEL_BINDING = "warn"` (the default) logs and never stores or enforces |

What this means for a deployment that leaves the flags off, as this runbook does: the only schema change that lands is
`agent_registry.panel_address`. `recipient_keys` and `zone_epoch_keys` do not exist afterwards. They are created the first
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

Why. `0013` and `0019` are bare `ALTER TABLE ... ADD COLUMN`, and SQLite has no `ADD COLUMN IF NOT EXISTS`. `ensure_schema`
issues the same `ALTER`s and ignores the error when the column already exists, so the worker is the idempotent path and the
files are apply-once. `0006` and `0007` are the same kind. The test proves it on every run: it applies the files, applies them
again, and checks that exactly `0006`, `0007`, `0013` and `0019` refuse the second run.

What it looks like if someone does it anyway. The statement fails with SQLite's `duplicate column name: proof` (for `0013`) or
`duplicate column name: panel_address` (for `0019`), reported as `SQLITE_ERROR`. wrangler stops at the failing file, so a file
numbered after it is not applied. The data is untouched; the failure is the whole harm in that case. (The wording wrangler puts
around the message was not captured here.)

There is a second reason. A hand-run `0004_event_tags.sql` re-creates the legacy trigger `trg_event_tags_ai` that
`ensure_schema` drops. The schema pass runs only when the stored stamp changes, so until a later deploy, every new event fires
both the legacy trigger and the current `trg_event_tags_ai_v3`, and `event_tags`, which has no primary key, collects duplicate
rows. The test pins this.

The relay's wrangler template declares `migrations_dir = "migrations"`, so wrangler will find the files if asked. The live
database was provisioned by the worker, not by `wrangler d1 migrations apply` (the comments in `ensure_schema` say so); its
`d1_migrations` bookkeeping, if any, was not examined, so do not assume `migrations apply` would know what has run.

## 5. Deploy

How this repository and the DreamLab overlay deploy. Read from `dreamlab-ai-website` `origin/main` `46730393`:

- `.github/workflows/workers-deploy.yml` ("Deploy Cloudflare Workers") runs on `workflow_dispatch` only; its push trigger was
  removed. It deploys three workers, `dreamlab-auth-api-v2`, `dreamlab-pod-api-v2` and `dreamlab-link-preview-v2`, from the kit
  at its `KIT_REF` pin.
- **It does not deploy the relay.** Its header says the relay (`dreamlab-nostr-relay-v2`) is "operator-deployed by hand from
  the container with a scoped token", and `forum-config/deploy/relay-worker.wrangler.toml` says the same. Both cite a
  `RUNBOOK §9` that is not in that repository at `origin/main`; it was not read here.
- The procedure the overlay's header gives: copy the overlay over the kit's relay `wrangler.toml` in the release worktree, then
  `wrangler deploy`. The `wrangler.toml` carries `[build] command = "worker-build --release"`, so the deploy builds the worker.

So, for the relay:

```sh
cp <WEBSITE_CHECKOUT>/forum-config/deploy/relay-worker.wrangler.toml <RELEASE_WORKTREE>/crates/nostr-bbs-relay-worker/wrangler.toml
cd <RELEASE_WORKTREE>/crates/nostr-bbs-relay-worker
export CLOUDFLARE_API_TOKEN=<SCOPED_DEPLOY_TOKEN> CLOUDFLARE_ACCOUNT_ID=<ACCOUNT_ID>
wrangler deploy
```

The toolchain pins that `workers-deploy.yml` uses for its three workers are Rust `1.90.0` with the `wasm32-unknown-unknown`
target, `worker-build` `0.8.4` installed with `--locked`, and `wrangler` `3.114.17`; its comments explain that `worker-build`
0.8.5 fails to build these crates. The relay is deployed by hand, so which versions that hand deploy uses is yours to decide;
using the same pins is the safe default.

Check the overlay before deploying: it should not set `RECIPIENT_KEYS_ENABLED` or `ZONE_GROUPS_ENABLED` to `"true"` (the
DreamLab overlay sets neither; absent means off). The overlay replaces the template wholesale, so the template's `"false"`
values are not in play.

The schema pass runs on the first request after the deploy, inside that request (about 1.4 seconds, per the comment above
`schema_gate`). Make it now, and make it deliberately:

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
3. The one column that must now exist:

   ```sh
   wrangler d1 execute <RELAY_DB_NAME> --remote --config <RELAY_CONFIG> --command "PRAGMA table_info(agent_registry);"
   ```

   Expect a row with `name` `panel_address`, `type` `TEXT`, `notnull` `0`, `dflt_value` null. Existing rows read `NULL`:

   ```sh
   wrangler d1 execute <RELAY_DB_NAME> --remote --config <RELAY_CONFIG> --command "SELECT count(*) AS rows, count(panel_address) AS bound FROM agent_registry;"
   ```

   Expect `bound` `0`.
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

While the flags are off the change is one nullable column that nothing the previous worker does touches, so the rollback for a
bad deploy is to redeploy the previous worker: repeat section 5 from the commit that was live before, `<PREVIOUS_KIT_COMMIT>`.
The column stays; it is inert. The previous worker computes a different stamp and re-runs its own idempotent pass once.
Do not drop the column.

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
| `/health` returns non-200 or times out | cold start, build problem, or the schema pass failing | Retry once after a few seconds (a Durable Object is cold after a deploy). Then `wrangler tail <WORKER_NAME>` and look for `ensure_schema:` lines. If the worker is broken, redeploy the previous commit (section 8) |
| `schema_fingerprint` unchanged after a successful `/health` | the pass did not complete, so its stamp was not recorded; the next request retries | `wrangler tail <WORKER_NAME>`, make another request, read the `ensure_schema: ... failed` line. Nothing is lost meanwhile |
| `panel_address` missing but the stamp changed | on a database with no `agent_registry` table yet, an older build ran this `ALTER` before the table existed; the build in this runbook runs it after | Confirm the column is absent with `PRAGMA table_info(agent_registry);`, then run `ALTER TABLE agent_registry ADD COLUMN panel_address TEXT;` once |
| `duplicate column name: proof` or `: panel_address` from wrangler | a migration file was run by hand (section 4) | Harmless to the data. Stop running files. Check `trg_event_tags_ai` is absent (verification 5) |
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
