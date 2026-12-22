# Normalising pubkeys stored in mixed case

> **Status: written and tested against SQLite only. Never run against a live database.** Running it changes live rows
> and needs the owner's go. Background: ADR-2014, status note of 2026-12-21 (later).

Every lookup binds a lower-case pubkey, so a row stored under a key with upper-case letters is never found. Workers built
from this change no longer write such rows. This runbook finds the ones already there and folds them into the lower-case
row of the same key.

> **This can make a removed member a member again, ban someone, or lift a ban.** A row stored under an upper-case spelling
> does nothing today; folding it puts it into effect. So the fold changes only the rows on a reviewed list, each as it was
> when you read it, and refuses every other. Run without the list, it changes nothing.

Replace `<RELAY_DB_NAME>`, `<AUTH_DB_NAME>` and `<CONFIG>` (the wrangler config the deployment uses). Run from the
repository root. Queries that must show rows use `--command`: `wrangler d1 execute --remote --file` prints totals only.

## 1. Dry run (writes nothing)

It prints one row for every row the fold could change, in both databases. Save each to a file:

```
wrangler d1 execute <RELAY_DB_NAME> --remote --config <CONFIG> --json \
  --command "$(grep -v '^--' scripts/sql/mixed-case-pubkeys-plan-relay.sql)" > plan-relay.json
wrangler d1 execute <AUTH_DB_NAME> --remote --config <CONFIG> --json \
  --command "$(grep -v '^--' scripts/sql/mixed-case-pubkeys-plan-auth.sql)" > plan-auth.json
```

Both files have an empty `results`: nothing to do. The files hold moderators' notes, so delete them afterwards.

The counts (`mixed-case-pubkeys-counts-relay.sql`, `mixed-case-pubkeys-counts-auth.sql`, run the same way) give totals per
table. Their `events` line counts signed events published under an upper-case spelling. They cannot be changed and stay as
they are; the relay accepts no new ones.

## 2. Review: write the list

Turn each plan into a list with one statement per row, under a comment that says what it would do:

```
jq -r '.[0].results[] | "-- \(.effect)\n\(.review_sql)"' plan-relay.json > reviewed-relay.sql
jq -r '.[0].results[] | "-- \(.effect)\n\(.review_sql)"' plan-auth.json > reviewed-auth.sql
```

Go through each list. **Keep a statement only if you want its effect, and replace its `<why>` with your reason** (double any
apostrophe). A statement still saying `<why>` confirms nothing. Delete the others.

| Effect | What the fold does | Before you keep it |
|---|---|---|
| `BECOMES A MEMBER with ...` | the key becomes a member with those cohorts | check that nobody removed it (query below) |
| `merges; gains ...` | the member gains those cohorts; `[]` is none | is each cohort meant? |
| `...; silences`, `...; suspends until ...` | the longer suspension and the silence apply | lift it afterwards if it is not meant |
| `BANS`, `MUTES` | the ban or mute starts to apply, unless a later unban or unmute is folded too | is it still meant? |
| **`LIFTS A BAN`**, **`LIFTS A MUTE`** | **someone blocked today is let back in** | read `reason` and `performed_by` in `stored` |
| `nothing: ...` | the row gets its lower-case spelling; nobody gains or loses anything | |
| `ADDS TO THE WEB OF TRUST ...` | the entry counts again | is it still meant? |

An admin flag on a mixed-case row is **not** carried over: grant it afterwards with `/api/admins/add`.

Was this key removed? This lists what admins did to it:

```
SELECT action, actor_pubkey, reason, created_at FROM admin_log
WHERE lower(target_pubkey) = lower('<pubkey>') ORDER BY created_at;
```

To drop a row instead of folding it: `DELETE FROM whitelist WHERE pubkey = '<the key as stored>';`, or the same by `id` in
`moderation_actions`. Do not use the admin page: `POST /api/admin/user/delete` matches every spelling of the key, so it
would remove the member's lower-case row too.

## 3. Deploy first, then fold

1. Deploy the relay and auth workers built from this change, or an older one can write new mixed-case rows.
2. Record the Time Travel bookmark of both databases and export them (`disaster-recovery.md`).
3. Load the reviewed lists. The auth database has no `admin_log`, so it first gets a table for them:

```
wrangler d1 execute <RELAY_DB_NAME> --remote --config <CONFIG> --file reviewed-relay.sql
wrangler d1 execute <AUTH_DB_NAME>  --remote --config <CONFIG> --file scripts/sql/mixed-case-pubkeys-log-auth.sql
wrangler d1 execute <AUTH_DB_NAME>  --remote --config <CONFIG> --file reviewed-auth.sql
```

4. Run the folds. Each may be run again: a second run changes nothing, and a run that stopped is finished by repeating it.

```
wrangler d1 execute <RELAY_DB_NAME> --remote --config <CONFIG> --file scripts/sql/normalise-mixed-case-pubkeys-relay.sql
wrangler d1 execute <AUTH_DB_NAME>  --remote --config <CONFIG> --file scripts/sql/normalise-mixed-case-pubkeys-auth.sql
```

The fold refuses a row, and leaves it as it is, when it has no review, when it changed after its review, when its effect is
no longer the one reviewed (someone banned the member since, or took a cohort away), and when its review was already used.

## 4. Check

- Repeat the dry run. It lists the rows that were refused and those you left out. Review again any you still want.
- Every change has a record that holds the row as it was, what changed and your reason. In the relay database
  (`pubkey_case_log` instead of `admin_log` in the auth database):
  `SELECT target_id, reason, new_value, previous_value FROM admin_log WHERE action = 'pubkey_case_merge'`.
  `new_value` is `folded`. `NULL` means the run stopped: run the fold again. `abandoned: the row changed` means the row
  changed while a run was stopped: check the member, because part of the old row may have been applied.
- The admin list (`GET /api/admins`) is the one you expect.

If a zone is encrypted, a member who gained a cohort still needs its key granted, as any new member does. A ban or mute
that starts to apply can take up to 60 seconds, the relay's cache.

## Undo

Restore the bookmark (it undoes every later write too), or put single rows back from `previous_value` in the record. A ban or
unban, for example: `UPDATE moderation_actions SET target_pubkey = '<target_pubkey in previous_value>' WHERE id = '<id>';`. A
row put back is not folded again without a new review.
