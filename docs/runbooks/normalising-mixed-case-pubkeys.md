# Normalising pubkeys stored in mixed case

> **Status: written and tested against SQLite only. Never run against a live database.** Running it changes live rows
> and needs the owner's go. Background: ADR-2014, status note of 2026-12-21 (later).

Every lookup binds a lower-case pubkey, so a row stored under a key with upper-case letters is never found. Workers built
from this change no longer write such rows. This runbook finds the ones already there and folds them into the lower-case
row of the same key.

> **This can make a removed member a member again.** Removing a member deletes the lower-case row. If a row for the same
> key was left behind under an upper-case spelling, it grants nothing today, and folding it lets that person back in. So
> the fold touches a member row only after you have recorded a review of that exact row (step 2). Run without reviews, it
> changes no member row.

Replace `<RELAY_DB_NAME>`, `<AUTH_DB_NAME>` and `<CONFIG>` (the wrangler config the deployment uses). Run from the
repository root. Queries that must show rows use `--command`: `wrangler d1 execute --remote --file` prints totals only.

## 1. Look (read-only)

Relay database: the member rows, then the counts.

```
wrangler d1 execute <RELAY_DB_NAME> --remote --config <CONFIG> \
  --command "$(grep -v '^--' scripts/sql/mixed-case-pubkeys-preview.sql)"
wrangler d1 execute <RELAY_DB_NAME> --remote --config <CONFIG> \
  --command "$(grep -v '^--' scripts/sql/mixed-case-pubkeys-counts-relay.sql)"
```

Auth database:

```
wrangler d1 execute <AUTH_DB_NAME> --remote --config <CONFIG> \
  --command "$(grep -v '^--' scripts/sql/mixed-case-pubkeys-counts-auth.sql)"
```

All counts zero: nothing to do. `events` counts signed events published under an upper-case spelling. They cannot be
changed and stay as they are; the relay accepts no new ones.

## 2. Decide, row by row

| In the preview | What the fold does | If that is not wanted |
|---|---|---|
| `lower_pubkey` is empty | **the key becomes a member** | delete the mixed row (below). Check `admin_log` for a removal of that key first |
| `mixed_cohorts` has a cohort `lower_cohorts` lacks | the member gains it | delete the mixed row |
| `mixed_is_admin` is 1 and `lower_is_admin` is not | nothing: the flag is **not** carried over | grant it afterwards with `/api/admins/add` |
| suspended or silenced on either row | the longer suspension and the silence apply | lift it afterwards |

Was this key removed? This lists what admins did to it:

```
SELECT action, actor_pubkey, reason, created_at FROM admin_log
WHERE lower(target_pubkey) = lower('<mixed_pubkey>') ORDER BY created_at;
```

To fold a row, record that you reviewed it. One statement per row, with the key exactly as `mixed_pubkey` shows it:

```
INSERT INTO admin_log (actor_pubkey, action, target_pubkey, target_id, reason, created_at)
SELECT 'operator', 'pubkey_case_reviewed', lower(pubkey), pubkey, '<why it may be folded>', CAST(strftime('%s', 'now') AS INTEGER)
FROM whitelist WHERE pubkey = '<mixed_pubkey>';
```

To drop a row instead: `DELETE FROM whitelist WHERE pubkey = '<mixed_pubkey>';`. Use this statement, not the admin page:
`POST /api/admin/user/delete` matches every spelling of the key, so it would remove the member's lower-case row too.

Bans and mutes need no review, but read them, in **both** databases. One recorded against an upper-case key starts to
apply, and so does an unban or unmute. Delete any that is no longer meant:

```
SELECT action, target_pubkey, performed_by, reason, created_at FROM moderation_actions
WHERE target_pubkey <> lower(target_pubkey);
```

In the auth database also read `SELECT * FROM wot_entries WHERE pubkey <> lower(pubkey)`: a folded web-of-trust entry
counts again.

## 3. Deploy first, then fold

1. Deploy the relay and auth workers built from this change, or an older one can write new mixed-case rows.
2. Record the Time Travel bookmark of both databases and export them (`disaster-recovery.md`).
3. Run the folds. Each may be run again: a second run changes nothing, and a run that stopped is finished by repeating it.

```
wrangler d1 execute <RELAY_DB_NAME> --remote --config <CONFIG> --file scripts/sql/normalise-mixed-case-pubkeys-relay.sql
wrangler d1 execute <AUTH_DB_NAME>  --remote --config <CONFIG> --file scripts/sql/normalise-mixed-case-pubkeys-auth.sql
```

## 4. Check

- Run step 1 again. Every count but `events` is zero. A `whitelist` count above zero is rows nobody has reviewed: go back
  to step 2.
- `SELECT target_pubkey, target_id, previous_value FROM admin_log WHERE action = 'pubkey_case_merge'` has one row per row
  folded in the relay database, holding it as it was.
- The admin list (`GET /api/admins`) is the one you expect.

If a zone is encrypted, a member who gained a cohort still needs its key granted, as any new member does. A ban or mute
that starts to apply can take up to 60 seconds, the relay's cache.

## Undo

Restore the bookmark (it undoes every later write too), or re-insert a single member row from
`admin_log.previous_value`. Nothing records the old spelling of a ban or of a row in the auth database: the export is the
only copy.
