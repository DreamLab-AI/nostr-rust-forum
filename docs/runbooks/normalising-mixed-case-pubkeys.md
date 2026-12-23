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

The order matters: counts, deploy, bookmark and export, dry run, review, fold one row per key, check.

## 1. Before deploying: the counts and the unnamed events (writes nothing)

```
wrangler d1 execute <RELAY_DB_NAME> --remote --config <CONFIG> \
  --command "$(grep -v '^--' scripts/sql/mixed-case-pubkeys-counts-relay.sql)"
wrangler d1 execute <AUTH_DB_NAME> --remote --config <CONFIG> \
  --command "$(grep -v '^--' scripts/sql/mixed-case-pubkeys-counts-auth.sql)"
wrangler d1 execute <RELAY_DB_NAME> --remote --config <CONFIG> --command "SELECT kind, count(*) FROM events WHERE \
  d_tag = '' AND kind IN (30078,30301,30302,30910,30911,30912,30913,30914,30915,30916,31400,31401,31402,31403,31404,31405,31922,31923,31924,31925) GROUP BY kind;"
```

**The `events` line is how many old messages will disappear.** It counts signed events whose author is spelled with
upper-case letters. The relay goes on serving them, but clients built from this change refuse them and show nothing in
their place; the browser console has a warning. They cannot be saved. The author's spelling is part of what was signed, so
serving one under the lower-case key fails every client's check, and only the key's holder can sign it again, as a new
event (tested: `an_upper_case_author_cannot_be_respelt_without_signing_again`). If the number is not 0, decide before you
deploy whether that loss is acceptable, and list them for their authors:

```
SELECT id, pubkey, kind, created_at FROM events WHERE pubkey <> lower(pubkey) ORDER BY created_at;
```

A governance decision among them stays in force: the relay reads it from its own row.

The last query counts stored events with no name (an empty first `d` tag). Newer ones are refused; those already stored
stay, and are read under the empty name.

## 2. Deploy the relay worker, the auth worker and the clients together

An older worker can still write mixed-case rows, so the dry run that you review comes after this step.

Do not deploy the relay alone. It would behave like this until the rest follows:

- Nothing changes for rows stored under an upper-case key: those members stay out and those bans stay without effect until
  the fold.
- Login under an upper-case key fails.
- It refuses a verb opposite to the proposal, an event with no name and an expiry it cannot read. A client from before
  this change still offers both verbs, so its wrong button gets a refusal and the case stays open.
- An older admin page still stops at the relay's `404` when a member is deleted a second time.

## 3. Bookmark and export both databases

Record the Time Travel bookmark of both databases and export them (`disaster-recovery.md`).

## 4. Dry run (writes nothing)

It prints one row for every row the fold could change. Save each to a file:

```
wrangler d1 execute <RELAY_DB_NAME> --remote --config <CONFIG> --json \
  --command "$(grep -v '^--' scripts/sql/mixed-case-pubkeys-plan-relay.sql)" > plan-relay.json
wrangler d1 execute <AUTH_DB_NAME> --remote --config <CONFIG> --json \
  --command "$(grep -v '^--' scripts/sql/mixed-case-pubkeys-plan-auth.sql)" > plan-auth.json
```

Both files have an empty `results`: nothing to do. The files hold moderators' notes, so delete them afterwards.

## 5. Review: write the list

Turn each plan into a list with one statement per row, under a comment that says what it would do (`tojson` keeps the
comment on one line, whatever a row holds):

```
jq -r '.[0].results[] | "-- \(.effect | tojson) rows for this key: \(.rows_for_key)\n\(.review_sql)"' plan-relay.json > reviewed-relay.sql
jq -r '.[0].results[] | "-- \(.effect | tojson) rows for this key: \(.rows_for_key)\n\(.review_sql)"' plan-auth.json > reviewed-auth.sql
```

Go through each list. **Keep a statement only if you want its effect, and replace its `<why>` with your reason** (double any
apostrophe). A statement still saying `<why>` confirms nothing. Delete the others.

**Where `rows for this key` is above 1, keep one of them.** Each effect is that of its row alone, on what is stored now, and
folding one can change what the others do: two mutes that are harmless alone can make a permanent one together. If you keep
several, the fold takes the oldest, and takes another in a later run only if its effect is still the one you reviewed.

| Effect | What the fold does | Before you keep it |
|---|---|---|
| `BECOMES A MEMBER with ...` | the key becomes a member with those cohorts | check that nobody removed it (query below) |
| `merges; gains ...` | the member gains those cohorts; `[]` is none | is each cohort meant? |
| `...; silences`, `...; suspends until ...` | the longer suspension and the silence apply | lift it afterwards if it is not meant |
| `BANS: was ...; becomes ...`, `MUTES: ...` | the member's state goes from the first to the second | is it still meant? |
| **`LIFTS A BAN: ...`**, **`LIFTS A MUTE: ...`** | **someone blocked today is let back in** | read `reason` and `performed_by` in `stored` |
| `nothing: stays ...` | the row gets its lower-case spelling; nobody gains or loses anything | |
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

## 6. Load the reviews and fold

The auth database has no `admin_log`, so it first gets a table for them:

```
wrangler d1 execute <AUTH_DB_NAME>  --remote --config <CONFIG> --file scripts/sql/mixed-case-pubkeys-log-auth.sql
wrangler d1 execute <RELAY_DB_NAME> --remote --config <CONFIG> --file reviewed-relay.sql
wrangler d1 execute <AUTH_DB_NAME>  --remote --config <CONFIG> --file reviewed-auth.sql
wrangler d1 execute <RELAY_DB_NAME> --remote --config <CONFIG> --file scripts/sql/normalise-mixed-case-pubkeys-relay.sql
wrangler d1 execute <AUTH_DB_NAME>  --remote --config <CONFIG> --file scripts/sql/normalise-mixed-case-pubkeys-auth.sql
```

Each run folds at most one row per key and table. It refuses a row, and leaves it as it is, when it has no review, when it
changed after its review, when its effect is no longer the one reviewed (someone banned the member since, or took a cohort
away), and when its review was already used.

**If a run stops with an error, repeat the dry run (step 4) before you fold again.** The next run finishes the change only
if the row, the member's own row and the effect are still the ones recorded. If somebody deleted or changed the member in
between, it leaves them as they are now and marks the record `abandoned`.

## 7. Check, and repeat

- Repeat the dry run. It lists the rows that were refused, those you left out, and the other rows of a key you folded one
  row of. Review again those you still want, load them and fold, until none is left that you want.
- Every change has a record that holds the effect, the row, the member's lower-case row before and after, and your reason.
  In the relay database (`pubkey_case_log` instead of `admin_log` in the auth database):
  `SELECT id, target_id, reason, new_value, previous_value FROM admin_log WHERE action = 'pubkey_case_merge';`
  `new_value` is `folded`. `NULL` means the run stopped (step 6). `abandoned: ...` means something changed while a run was
  stopped: check that member.
- The admin list (`GET /api/admins`) is the one you expect.

If a zone is encrypted, a member who gained a cohort still needs its key granted, as any new member does. A ban or mute
that starts to apply can take up to 60 seconds, the relay's cache.

## Undo

To take back single changes, ask for each by the `id` of its record (step 7), then run the undo file. In the relay database:

```
INSERT INTO admin_log (actor_pubkey, action, target_pubkey, target_id, reason, created_at)
SELECT 'operator', 'pubkey_case_undo', target_pubkey, id, '<why>', CAST(strftime('%s', 'now') AS INTEGER)
FROM admin_log WHERE id = <id> AND action = 'pubkey_case_merge';
```

```
wrangler d1 execute <RELAY_DB_NAME> --remote --config <CONFIG> --file scripts/sql/undo-mixed-case-pubkeys-relay.sql
```

For the auth database use `pubkey_case_log` and `undo-mixed-case-pubkeys-auth.sql`. Then read the answers:
`SELECT target_id, new_value FROM admin_log WHERE action = 'pubkey_case_undo';`

- `undone`: the folded row is back under its old spelling, and the member's own row has back each value the fold changed.
  What was changed after the fold stays, and so does every cohort granted since.
- `refused: ...`: nothing was changed, and it says why. Several folds of one key come off newest first.

A run that stopped is finished by repeating it. An undone row is not folded again without a new review.

To undo everything, restore the bookmark; that also undoes every later write.
