# Normalising pubkeys stored in mixed case

> **Status: written and tested against SQLite only. Never run against a live database.** Running it changes live rows
> and needs the owner's go. Background: ADR-2014, status note of 2026-12-21 (later).

Every lookup binds a lower-case pubkey, so a row stored under a key with upper-case letters is never found. Workers built
from this change no longer write such rows. This runbook finds the ones already there and folds them into the lower-case
row of the same key.

**Folding can grant access.** A row that is never found grants nothing; folded, its cohorts count. Read the preview first.

Replace `<RELAY_DB_NAME>`, `<AUTH_DB_NAME>` and `<CONFIG>` (the wrangler config the deployment uses). Run from the
repository root.

## 1. Look (read-only)

```
wrangler d1 execute <RELAY_DB_NAME> --remote --config <CONFIG> --file scripts/sql/mixed-case-pubkeys-preview.sql
```

No rows: the relay database needs nothing. In the auth database, and for signed events (which cannot be changed):

```
SELECT 'members' AS t, count(*) AS n FROM members WHERE pubkey <> lower(pubkey)
UNION ALL SELECT 'wot_entries', count(*) FROM wot_entries WHERE pubkey <> lower(pubkey)
UNION ALL SELECT 'moderation_actions', count(*) FROM moderation_actions WHERE target_pubkey <> lower(target_pubkey)
UNION ALL SELECT 'mod_reports', count(*) FROM mod_reports WHERE target_pubkey <> lower(target_pubkey);

SELECT count(*) FROM events WHERE pubkey <> lower(pubkey);   -- relay database
```

If the last count is not zero, someone published under an upper-case spelling. Those events stay as they are; the relay
accepts no new ones.

## 2. Decide, row by row

| In the preview | What the fold does | Before running it |
|---|---|---|
| `mixed_cohorts` has a cohort `lower_cohorts` lacks | the member gains it | if they should not have it, delete the mixed row first |
| `lower_pubkey` is empty | the key becomes a member | if it should not be one, delete the mixed row first |
| `mixed_is_admin` is 1 and `lower_is_admin` is not | nothing: the flag is **not** carried over | grant it afterwards with `/api/admins/add` if it is wanted |
| suspended or silenced on either row | the longer suspension and the silence apply | lift it afterwards if it is not wanted |

In the auth database, a ban or mute recorded against an upper-case key starts to apply. List them
(`SELECT * FROM moderation_actions WHERE target_pubkey <> lower(target_pubkey)`) and check each is still meant.

## 3. Deploy first, then fold

1. Deploy the relay and auth workers built from this change, or an older one can write new mixed-case rows.
2. Record the Time Travel bookmark of both databases and export them (`disaster-recovery.md`).
3. Run the folds. Each may be run again: a second run changes nothing, and a run that stopped is finished by repeating it.

```
wrangler d1 execute <RELAY_DB_NAME> --remote --config <CONFIG> --file scripts/sql/normalise-mixed-case-pubkeys-relay.sql
wrangler d1 execute <AUTH_DB_NAME>  --remote --config <CONFIG> --file scripts/sql/normalise-mixed-case-pubkeys-auth.sql
```

## 4. Check

- The preview and the auth counts return nothing.
- `SELECT target_pubkey, target_id, previous_value FROM admin_log WHERE action = 'pubkey_case_merge'` has one row per row
  folded in the relay database, holding it as it was.
- The admin list (`GET /api/admins`) is the one you expect.

If a zone is encrypted, a member who gained a cohort still needs its key granted, as any new member does.

## Undo

Restore the bookmark (it undoes every later write too), or re-insert a single row from `admin_log.previous_value`. The
auth fold keeps no per-row record: its export is the only copy.
