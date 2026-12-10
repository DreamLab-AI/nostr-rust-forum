# Rollout runbook: recorded WebID card layout (JSON-LD cards for new pods)

> Status: readiness runbook. Nothing here has been executed. Every command below
> is for an operator to review and run against their own deployment; the kit's
> tools only read text files and write text files.

The pod worker and the auth worker now read each pod's recorded layout from
`quota_usage.profile_layout` in the shared auth database (the pod worker's
`REPLAY_DB`, the auth worker's `DB`). The rules, and why a pod's WebID never moves, are in
[`architecture.md`](../architecture.md#webid-profile-card-layout). This runbook is the order to do things in.

The one rule that makes the rollout safe: **a key with no `quota_usage` row and nothing stored under
`pods/<key>/` is a new member and gets a JSON-LD pod.** Every pod that already exists must therefore have a row
before the new workers serve it. The steps below make that so.

## Order

1. **Backfill, before any worker of this version is deployed.** (below)
2. **Apply migration `0006`, before either new worker version first starts.** (below)
3. Deploy the pod worker and the auth worker.
4. Compare, on staging, the DID document and WebFinger answer of a few existing members with the old release's.
   They must be byte-identical.

## 1. Backfill: a `NULL` row for every pod that exists

Existing pods whose key has no row (a pod that never took a write, or one created on another stack) would otherwise be
read as new. The backfill adds a row with a `NULL` layout (= Legacy) for each pod prefix in R2. It is additive:
`INSERT … ON CONFLICT (pubkey) DO NOTHING`, so no existing row is changed and a second run changes nothing.

List the object keys of the pod bucket with whatever tool you already use against R2's S3-compatible API. The tool
reads any text in which `pods/<64 hex>/…` appears, one key per line, so these all work:

```sh
# example: rclone (remote "r2" configured for the account)
rclone lsf --recursive r2:<pod-bucket>/pods/ | sed 's|^|pods/|' > pods-listing.txt
# example: the AWS CLI against the R2 endpoint
aws s3 ls --recursive "s3://<pod-bucket>/pods/" --endpoint-url "https://<account-id>.r2.cloudflarestorage.com" > pods-listing.txt
```

Then generate the SQL (this reads the listing and writes a file; it never connects to anything):

```sh
nostr-bbs-import pod-layout-backfill --listing pods-listing.txt --out pod-layout-backfill.sql --pod-quota-mb <POD_QUOTA_MB>
```

`--pod-quota-mb` (default 50) must be the deployment's `POD_QUOTA_MB`: it is bound as each new row's limit, the same
value the pod worker binds when it creates a row itself, so the backfill neither raises nor lowers anyone's cap.

The command prints the number of pods found. Prefixes whose key is hex but **not lower-case** are listed under
`skipped_not_lower_case` and the command exits non-zero: a pod has one spelling, so these are never rewritten, and they
need a decision from you before you go on (they are a second namespace for a key that probably also has a lower-case
pod).

Review `pod-layout-backfill.sql`, then apply it to the **auth** database:

```sh
wrangler d1 execute <auth-db> --remote --file pod-layout-backfill.sql
```

It needs the `quota_usage` table, which a deployment that has ever run the pod worker has. It does not touch the
`profile_layout` column, so it can run before step 2.

A forum cut over to a new D1 and R2 with `nostr-bbs-import upload-plan`: `quota.sql` records every imported member
as a known key with a `NULL` layout. Members of the old stack that the import does not carry still need this
backfill, run **before any of them signs in on the new stack**.

## 2. Migration `0006` before the workers start

`crates/nostr-bbs-auth-worker/migrations/0006_quota_usage_profile_layout.sql` adds the nullable column. Both workers also
add it at start-up (as `limit_explicit` and migration `0003` are, there is no `ADD COLUMN IF NOT EXISTS` in SQLite). If
either new worker has already started against the database when `wrangler d1 migrations apply` runs, the `ALTER`
fails with `duplicate column name: profile_layout` and wrangler stops there, blocking every later auth migration until
`0006` is marked applied by hand. So:

```sh
wrangler d1 migrations apply <auth-db> --remote     # first
# then deploy the pod worker and the auth worker
```

If the order was reversed, nothing is wrong with the data (the column exists and every row reads `NULL`); mark `0006`
applied and carry on.

## Known limits

- A key that has **no row and nothing stored**, and is then given a row by something other than provisioning (the
  admin `/.quota` call, a bulk-import `quota.sql`, a zone-media write, the owner's own first upload), is a known key with
  no layout, so it is Legacy when it is provisioned. An admin who sets a quota for a member before their pod exists
  therefore decides that the member's pod is Legacy.
- A Legacy pod that was deprovisioned **before** this release has no row and nothing stored, so it looks new. The
  backfill cannot see it (its prefix is empty). If such members exist, add their keys to the listing by hand
  (`pods/<key>/`).
- Legacy pods answer the DID document and WebFinger from a D1 read, so during a D1 outage they answer 503 where the
  previous release answered from the key alone.
