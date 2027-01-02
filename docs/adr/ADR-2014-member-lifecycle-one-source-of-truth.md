---
id: ADR-2014
title: One member lifecycle, one authoritative store, one admin surface
date: 2026-09-24
decision_status: accepted
implementation_status: complete
activation_status: live
supersedes: []
superseded_by: []
verified_commit: 1a26e51
owner: jjohare
review_trigger: phase 1 (the relay `members` projection) merging; any new writer to `whitelist`, auth `members` or `username_reservations`; any new admin tab or sub-view that lists people
repo: nostr-rust-forum
domain: IDENTITY-keys-and-trust.md
evidence_class: source+test+deployment
acceptance_boundary: Phase 1 only - checked-in whitelist DDL, merge on every cohort writer, lower-case keys on write, invite revoke by code, and trust, suspension and silence in the admin list, each with tests. The auth worker deployed on 30 December 2026 (dreamlab-ai-website run 52738431007, kit e3957886) and the relay worker and clients deployed on 31 December 2026 (runs 52952395486 and 52952374621, kit 5351e7d9) contain it. Not established - that the optional fold of stored mixed-case rows has been run.
---

# ADR-2014 — One member lifecycle, one authoritative store, one admin surface

> Owner decision, 2 January 2027: accepted, narrowed to phase 1 (with phase 0, already done). Phases 2 to 5, and the parts of D2 to D5 that only they would build, are withdrawn; their text is kept. The rule that a cohort grant merges and a removal names its cohort stands.

## External review qualification — 2026-11-02

The [dated source reconciliation](../audit/external-review-2026-11-02.md) records the current
implementation evidence, open acceptance gaps and limits of the external review.
It supplements this decision without changing its adoption or activation status.

## Producer repair — 2026-11-03

The [external-review repair receipt](../audit/external-fixes-2026-11-03.md) records the
implemented ceremony, authority, concurrency and consumer-contract changes relevant
to this decision, with their migration and deployment limits. These changes do not
promote the whole decision's implementation or activation status.

## Context

Membership is stored in two D1 databases that never reconcile: the auth worker's
`username_reservations` and `members` (`nostr-bbs-auth`) and the relay's `whitelist`
(`nostr-bbs-relay`), which the auth worker also writes through its `RELAY_DB` binding. The
admin panel derives "Pending" by subtracting one from the other in the browser. On
2026-09-24 the operator reported that 8 pending users bounced back after every approval.
The cause was that the client read only the first page (20 rows) of the relay whitelist
(fixed in `56e8c4f`, see Verification). That this was possible at all is the defect this
record addresses: three notions of "pending", four approve paths, five cohort derivations,
and four writers that replace a member's cohorts rather than merge them.

## Decision

### D1. Today's duplication (the map this decision replaces)

Paths are relative to `crates/`; lines verified at `56e8c4f`, which reached `main` as `b2b30d0`
(identical `git patch-id`). This is the map of the tree **before** phase 1, kept as the record of
what was replaced; rows changed since name the commit that changed them.

**Stores.**

| State | Where | DDL |
|---|---|---|
| Sign-up / handle / real name / dismissed | auth `username_reservations` (`status` `active`/`dismissed`) | `nostr-bbs-auth-worker/src/schema.rs:208`, `:232` |
| "Member" with admin flag and invite provenance | auth `members` | `nostr-bbs-auth-worker/src/schema.rs:116` |
| Access, cohorts, admin flag, trust, suspension, silence, notes | relay `whitelist` | **none in code**: base table only in `SETUP.md:82`; columns added at `nostr-bbs-relay-worker/src/lib.rs:638-648`; `expires_at` is read (`whitelist.rs:87,190,194,208,212`, `relay_do/storage.rs:353`) but defined nowhere. *Since `1a26e51`:* `nostr-bbs-relay-worker/migrations/0008_whitelist.sql`, mirrored by `ensure_schema()` |
| Invites | auth `invitations`, `invitation_redemptions` | `schema.rs:123`, `:136`, `zone_id` ALTER `:158` |
| WoT admission | auth `wot_entries` | `schema.rs:103` |
| Ban / mute | auth `moderation_actions` **and** relay mirror | `schema.rs:70`; `nostr-bbs-relay-worker/src/lib.rs:731` |
| Agents | relay `agent_registry`, `broker_roles` | `lib.rs:758`, `:825` |
| Key succession | relay `pubkey_aliases` | `lib.rs:838` |
| Devices | relay `device_keys` (created by the auth worker) | `nostr-bbs-auth-worker/src/devices.rs:123` |
| Admin audit | relay `admin_log` | `lib.rs:690` |
| NIP-05 handle | KV `POD_META nip05:{username}` | written `username.rs:279`, deleted `:382` |

**Writers to `whitelist`** (cohort semantics in bold where they destroy data):

| Path | Trigger | Semantics |
|---|---|---|
| `nostr-bbs-auth-worker/src/username.rs:307` | username claim (auto-whitelist) | `DO NOTHING` |
| `nostr-bbs-auth-worker/src/invites.rs:245`, `:271` | zone-bound invite redeem | insert then **merge** (the only merge) |
| `nostr-bbs-auth-worker/src/admins.rs:187` | `/api/admins/add` | `DO UPDATE is_admin=1` |
| `nostr-bbs-auth-worker/src/governance_api.rs:465` | `/api/governance/agents/provision` | **replace cohorts**; merge since `1a26e51` |
| `nostr-bbs-relay-worker/src/whitelist.rs:315` | `/api/whitelist/add` | **replace cohorts**, keep `added_at`; merge since `1a26e51` |
| `nostr-bbs-relay-worker/src/whitelist.rs:523` | `/api/whitelist/update-cohorts` | **replace** (and creates rows); since `1a26e51` a `{add, remove}` delta: merge, then revoke by name |
| `nostr-bbs-relay-worker/src/whitelist.rs:395` | `/api/whitelist/set-admin` | update only |
| `nostr-bbs-relay-worker/src/user_admin.rs:197`, `:300`, `:363`, `:458` | delete, suspend, silence, notes | delete / update |
| `nostr-bbs-relay-worker/src/user_admin.rs:610` | `/api/admin/alias` with inherit | **replace cohorts**; merge since `1a26e51` |
| `nostr-bbs-relay-worker/src/trust.rs:238`, `trust_sweep.rs:417` | activity, cron | trust level |
| `nostr-bbs-relay-worker/src/whitelist.rs:467` | `/api/admin/reset-db` | delete all |

Auth `members` is written only by invite redemption (`invites.rs:671`, `:877`) and
`/api/admins/*` (`admins.rs:207`, `:276`, `:335`). A username claim never writes it, so a
claim-joined user fails the invite tenure check (`invites.rs:141`). A plain invite writes
`members` but not `whitelist`. The UI demotes an admin through the relay's `set-admin`, which
leaves `members.is_admin = 1`. Admin status is resolved three ways: the auth worker's
`admin.rs:57`, the relay's `auth.rs:175-204` (which reads a `members` table the relay DB does
not have), and `nostr-bbs-core/src/admin_shared.rs:72-82`.

**Admin UI surfaces** (`nostr-bbs-forum-client/src`):

| Surface | Reads | Writes | Its idea of "pending" |
|---|---|---|---|
| Members → Active (`pages/admin.rs:521`, `admin/user_table.rs`) | `/api/whitelist/list` (all pages since `56e8c4f`), `/api/admin/registrations` again for names (`admin/mod.rs:222`) | add, update-cohorts, set-admin, delete (3 calls, `admin/mod.rs:462-545`), suspend, silence, notes, alias | none; trust is hardcoded "TL0" and silence always shows off, because the list omits both |
| Members → Pending (`admin/registrations.rs:44`) | registrations and the whitelist | `/api/whitelist/add` with `default_approval_cohort()` (`:26`); dismiss | reservations minus whitelist (`admin/membership.rs:105`) |
| Members → Access (`admin/section_requests.rs:38`) | kind 9021 events | `/api/whitelist/add` (**replaces cohorts**, `:314`), kind 9000/9005 with no `h` tag (rejected at `relay_do/nip_handlers.rs:980`) | every 9021 seen; nothing produces 9021 (`nostr-bbs-core/src/groups.rs:208` has no caller) |
| Members → Invites (`admin/invites.rs:85`) | `/api/invites/mine` | create; revoke sends the **code** (`:182`), and the server looks it up by **id** (`nostr-bbs-auth-worker/src/invites.rs:733`) | n/a |
| Overview stat and Members badge (`admin/overview.rs:92`, `pages/admin.rs:375`) | the Pending derivation | none | as Pending |
| Bell alerts (`stores/admin_alerts.rs:59`) | the whitelist | none | "awaiting zone access": whitelisted with no zone-gating cohort, a set that **no tab lists** |
| Agents (`admin/agents_roster.rs:196`) | `/api/governance/agents` | register (writes no whitelist row, so the agent cannot post) and revoke (leaves the whitelist row) | n/a |

The five cohort derivations are `pages/admin.rs:937`, `admin/user_table.rs:27`,
`admin/registrations.rs:26`, `stores/admin_alerts.rs:48` and `admin/invites.rs:70`. The relay's
`check-whitelist` also hardcodes the legacy `home/members/private` names
(`nostr-bbs-relay-worker/src/whitelist.rs:102-126`).

### D2. One lifecycle

*(Withdrawn 2 January 2027, except the cohort rule: every grant is a merge, and the only removal is an explicit revoke of a named cohort.)*

A member is one row keyed by lowercase hex pubkey. It has exactly one `state`:

```
             claim / invite / WoT / admin-add / agent-provision
                               |
                               v
   +----------- requested ----------+
   | decline                        | approve (admin; or auto: invite, WoT, auto_approve zone)
   v                                v
declined                          active <--------------+
   | re-request (admin reopen)      | suspend / silence  | reinstate
   +--> requested                   v                    |
                                 suspended -------------+
                                    | remove
   active --remove--> removed <-----+
```

- `requested`: has a handle and optional real name, **no relay access**. This is Pending.
- `active`: relay access and one or more cohorts. Admin is a flag on an active member, not a
  state.
- `declined`: kept for audit and to hold the handle; can be reopened by an admin only.
- `suspended`: `suspended_until` (NULL means indefinite) plus a `silenced` flag, enforced on the
  device owner as well as the signing key.
- `removed`: a tombstone. The handle is released, the row is kept for audit and to block
  silent re-admission; events are purged only when the admin asks.
- **Cohorts** are a set on the member. Every grant is a **merge**; the only removal is an
  explicit revoke of a named cohort. No endpoint may replace the set wholesale.
- **Trust** (TL0–TL3) stays computed by the relay (`trust.rs`, ADR-2006) and becomes a column
  the admin list returns.
- **Agents** are members with `kind = 'agent'`. Provisioning creates an `active` member with the
  agent cohort merged in, and revoking suspends that member, in one transaction with
  `agent_registry`.
- **Zone access** is "has a cohort that a zone requires". "Awaiting zone access" is a filter
  over `active` members, not a separate pending state.

### D3. One authoritative store

*(Withdrawn 2 January 2027.)*

The relay DB owns membership: a new `members` table in `nostr-bbs-relay` that supersedes
`whitelist`, with a checked-in migration (the first real DDL for this data). It holds
`pubkey`, `state`, `kind`, `cohorts`, `is_admin`, the trust columns, `suspended_until`,
`silenced`, `notes`, `handle`, `requested_at`, `decided_at`, `decided_by` and
`joined_via`. The relay is the admission point, so it keeps the data it enforces on its own
disk. `real_name` stays in the auth DB (the relay never sees real names) and joins by pubkey
at read time.

Auth `members` is retired: `is_admin` and `first_seen_at`/`joined_via_invite_id` move to the
relay row. `username_reservations` keeps only the handle registry (NIP-05) and real name, and
its `status` column is replaced by the member `state`. Every writer in D1 goes through one
relay module (`membership.rs`) exposing `request`, `approve`, `decline`, `grant_cohorts`,
`revoke_cohorts`, `set_admin`, `suspend`, `reinstate` and `remove`. The auth worker calls
it over a service binding or, as an interim step, over `RELAY_DB` using the same SQL constants
from `nostr-bbs-core`. Every transition writes `admin_log` in the same D1 batch. Admin
resolution becomes one query in `nostr-bbs-core/src/admin_shared.rs`.

### D4. One admin surface

*(Withdrawn 2 January 2027.)*

The Members tab is one paginated, server-filtered table: `GET /api/admin/members?state=&cohort=&q=&cursor=`
returns state, cohorts, handle, real name (joined), trust, suspension and silence. The Pending,
Access and "awaiting zone access" views become filters (`state=requested`,
`state=active&cohort=none`). Invites stay a separate panel because they are not people. Row
and bulk actions call `POST /api/admin/members/transition` with
`{pubkeys: [...], action, cohorts?, reason?}`. The endpoint applies all transitions in one
batch and returns a per-pubkey outcome, so a bulk approve either commits or reports each
failure. The client keeps one cohort derivation (from `ZONE_CONFIG`) and no set arithmetic:
it renders what the server returns. The Section Access view is deleted until a producer of
kind 9021 exists.

### D5. Migration that disturbs no existing member

*(Withdrawn 2 January 2027, except the lower-case rule of step 3, which phase 1 builds.)*

1. Create `members` alongside `whitelist`. Copy every `whitelist` row as `state='active'`,
   carrying cohorts, admin, trust, suspension, silence and notes verbatim; a past `expires_at`
   becomes `suspended_until` with the same value. OR the admin flag with auth
   `members.is_admin`. Copy `joined_via_invite_id` and `first_seen_at` where present.
2. Insert every `username_reservations` row not already present as `state='requested'`
   (`status='active'`) or `state='declined'` (`status='dismissed'`).
3. Normalise pubkeys to lowercase. Where two rows collide under case-folding, merge their
   cohorts, keep the earliest `added_at`, and record the merge in `admin_log`.
4. Dual-write for one release: the membership module writes `members` and mirrors `whitelist`.
   Admission reads `members`, falling back to `whitelist` on a miss, and logs every miss.
5. A reconciliation job (cron) compares the two stores and reports differences. Cut-over
   happens when it has reported zero differences for seven days. Then drop the fallback, stop
   mirroring and keep `whitelist` read-only for one further release before removal.

No member loses access, cohorts or admin status at any step. Nothing is deleted before the
cut-over, and step 1 is a pure copy.

### D6. Phased implementation and acceptance

| Phase | Scope | Acceptance tests |
|---|---|---|
| 0 (done, `56e8c4f` = `b2b30d0` on `main`) | Client reads every whitelist page; one Pending derivation | `admin::membership::tests` (5 tests), including 28 members with 8 beyond page 1 |
| 1 (done: DDL and merge in `1a26e51`, the rest by the notes of 21 and 22 December 2026) | Checked-in DDL for `whitelist` including `expires_at`; merge-not-replace on the four replacing writers; lowercase pubkeys on write; invite revoke by code; list returns trust, suspension and silence | For each writer, a pure SQL-builder test that a grant never removes an existing cohort. Revoke-by-code test. Admin-list JSON includes the trust fields |
| 2 (withdrawn 2 January 2027) | Relay `members` table, migration D5 steps 1–3, `membership.rs` module and transition endpoint with audit | Migration fixture: N whitelist + M reservations (including case collisions and past `expires_at`) gives exactly N active and M' requested, with identical cohorts and admin flags. Every transition writes one `admin_log` row. Invalid transitions (e.g. `removed → active`) are refused |
| 3 (withdrawn 2 January 2027) | Dual-write, admission fallback, reconciliation cron | The reconciliation reports zero differences on the fixture. Admission is identical for every fixture pubkey under both stores. Suspension is enforced on a device key whose owner is suspended |
| 4 (withdrawn 2 January 2027) | Single Members table with filters and bulk transitions; delete Pending/Access sub-views and client set arithmetic | Bulk approve of 50 requested members leaves 0 in `state=requested` after refetch. A `wasm32` check. An e2e journey: sign up → appears under Requested → approve → can post |
| 5 (withdrawn 2 January 2027) | Retire auth `members`, `whitelist` fallback and `username_reservations.status`; one admin resolver | `grep` finds no reader of the retired tables. The admin resolver has one implementation, in `nostr-bbs-core` |

## Consequences

- The Pending bounce class of bug becomes impossible: the client no longer infers membership
  from two lists, and the server answers "who is pending" directly.
- Bulk actions become atomic and audited.
- Cohort grants stop destroying data.
- Agents and humans share one lifecycle, so an agent that is provisioned can post, and one that
  is revoked cannot.

Costs:

- A relay-DB migration and a dual-write period.
- The auth worker gains a hard dependency on the relay's membership module, via a service
  binding or shared SQL constants.
- `username_reservations.status` and auth `members` must be kept readable until phase 5.

Follow-on work:

- The living doc `IDENTITY-keys-and-trust.md` needs a Membership section when phase 2 lands.
- The stale kind-0 auto-whitelist prose at `nostr-bbs-relay-worker/src/relay_do/storage.rs:1-4`
  and `nostr-bbs-config/src/schema.rs:209-213` should be corrected in phase 1.

Forbidden after acceptance:

- *(Withdrawn 2 January 2027.)* Any new table or column that records whether a pubkey may use the relay, outside `members`.
- Any endpoint that replaces a member's cohort set.
- *(Withdrawn 2 January 2027.)* Any client-side derivation of membership state.

## Verification

Phase 0 is built. Phase 1 is half built (below); phases 2–5 are not. The duplication map in D1 was taken by `grep -n` and
`sed -n` over the tree at `56e8c4f`. Nothing in this record was checked against a deployed D1.
In particular, whether production `whitelist` has an `expires_at` column is unverified: the
code reads it, but no DDL in the repository creates it.

Phase 0 evidence: `cargo test -p nostr-bbs-forum-client membership` fails at the parent
commit `a623ba8`'s single-page read ("8 members still pending after approval"; pager returned
20 of 250 rows) and passes at `56e8c4f` (5/5; full crate 460/460).

Phase 1 evidence, at `1a26e51` (the slice the disposition below names, taken on the owner's
decision of 2026-10-02, Q5, to land it before the 3 Nov residential):

- **Merge, not replace.** The four writers bind one statement,
  `nostr_bbs_core::whitelist_sql::WHITELIST_GRANT_COHORTS_SQL`, which merges inside SQLite.
  `/api/whitelist/update-cohorts` takes `{pubkey, add, remove}`; removal is by name
  (`WHITELIST_REVOKE_COHORTS_SQL`) in the same D1 batch, a cohort in both lists is refused,
  and the legacy `cohorts` field is read as a grant. The admin cohort editor sends only its
  delta. The acceptance test the D6 row asks for is stronger than a SQL-builder test:
  `cargo test -p nostr-bbs-core whitelist_sql` runs the statements against a real SQLite
  (`rusqlite`, bundled, dev-only), 12 tests. Seeded with the pre-phase-1 replace SQL, three
  fail (`grant_never_removes_an_existing_cohort`, `grant_does_not_duplicate_a_held_cohort`,
  `empty_grant_leaves_cohorts_unchanged`); with the merge, 12/12.
  `tests/whitelist_cohort_writers.rs` in the relay worker fails the build if any source outside
  that module carries the replace idiom (`cohorts = excluded.cohorts`, present in exactly the
  four writers at `b13101f`) or a new `UPDATE whitelist SET cohorts`.
- **Checked-in DDL.** `migrations/0008_whitelist.sql` creates the whole table including
  `expires_at`. `ensure_schema()` runs the same statement before its `ALTER` list, which now
  adds `expires_at`. A test holds the migration and the constant equal and the create ahead
  of the alters. No manual D1 migration is needed on the edge: the worker applies both at
  start-up, and on an existing table the create is a no-op and the alter either adds the
  column or fails harmlessly as a duplicate.
- Suites at `1a26e51`: core 456 + 128 integration, relay worker 366 + 218 integration, auth
  worker 239, forum client 540, all passing; `cargo clippy --workspace --all-targets
  --all-features -D warnings`, `cargo fmt --check` and `cargo check --target
  wasm32-unknown-unknown` clean.

Not done in phase 1, and still owed before the D6 row closes: lowercase pubkeys on write,
invite revoke by code, and trust, suspension and silence in the admin list. The invite
zone grant (`invites.rs:245`, `:271`) already merged and is unchanged; it merges in the
worker rather than in SQL, so two grants racing on one member can still lose one. Whether
production `whitelist` already had `expires_at` is still unchecked against the deployed D1;
phase 1 makes the answer not matter.

## Disposition — 2026-10-02

- **Suitability:** fits, needs revision
- **Priority:** P2 — next cycle (reopens at the start of the next cycle, or earlier if a residential deployment onboards members to a fresh forum instance and hits a cohort or pending defect)
- **Why:** The defect class this record names is still present on `main` at `341c5d2`. `/api/whitelist/add` and `/api/whitelist/update-cohorts` still replace cohorts (`crates/nostr-bbs-relay-worker/src/whitelist.rs:317`, `:525`). No relay `members` table or `membership.rs` exists, and migrations stop at `0007_ontology_governance.sql`. No plan track (planning-cycle §2, §10) names membership, so phases 1–5 are not this cycle's work. The text needs revision on one point: `verified_commit` and every line reference cite `56e8c4f`, which is not on `main`. The same patch landed as `b2b30d0` (identical `git patch-id`), and ADR-2014 itself as `9be9c67`. The branch `fix/pending-approve` is therefore fully merged in substance.
- **Next:** Re-anchor `verified_commit` to `b2b30d0` and re-check the D1 line references at the current HEAD. Then take phase 1 (merge-not-replace on the four replacing writers, plus checked-in `whitelist` DDL) as the first slice next cycle.

### Update — 2026-10-02

The owner brought the phase 1 slice above forward (decision of 2026-10-02, Q5: land before the
3 Nov residential). It is on `main` at `1a26e51`: the four writers merge, and the `whitelist`
DDL is checked in. `verified_commit` is re-anchored there; the D1 map stays the pre-phase-1
record, with changed rows marked. It reaches the edge when the website's kit pin is bumped
past `1a26e51`. The rest of phase 1 and phases 2–5 keep the P2 priority above.

## Status note, 2026-12-21

Re-read against branch `fix/estate-audit-2026-12-20` for register row FORUM-ADR-2014-NO-MEMBERS-TABLE ("phases 1 and 2
are unbuilt; the relay has no `members` table").

- **Phase 1 is not unbuilt; it was three items short, and is now one item short.** The 2026-10-02 slice (`1a26e51`:
  checked-in `whitelist` DDL and merge-not-replace on the four writers) stands. Of the three items the Verification
  section lists as owed: invite revoke by code was done since (`7852fe80`; `nostr-bbs-auth-worker/src/invites.rs`,
  `SQL_FIND_INVITE_FOR_REVOKE` matches `id = ?1 OR code = ?1`); the admin list now returns trust level, suspension and
  silence (`relay-worker` `whitelist.rs` `LIST_MEMBERS`; the forum client's member table shows them instead of a fixed
  `TL0` and an always-off silence switch), and the relay's whitelist writers (`/api/whitelist/add`, `/set-admin`, `/update-cohorts`) store
  lower-case pubkeys, both in the commit that appends this note. Still owed: lower-case pubkeys on the auth worker's
  writers (`admins.rs` add and remove) and the case-collision merge of rows already stored in mixed case, which is D5
  step 3 and belongs with phase 2's migration. No schema change was needed: the columns are in `0008_whitelist.sql`.
- **Phase 2 is not built, and is not self-contained.** It creates `members` as the authoritative store that supersedes
  `whitelist` (D3), retires auth `members` (phase 5), and gives the auth worker a hard dependency on a relay module. That
  is the substance of this record, which is still `proposed`. Before building it the owner would have to decide: (1)
  whether to accept this record at all, given that ADR-2045 moved private storage to Stratum nodes and the census of
  2026-12-20 (a8 item 13) asks for it to be re-scoped against ADR-2045; (2) how the auth worker reaches the membership
  module (service binding, or shared SQL over `RELAY_DB` as D3's interim step); and (3) whether `members` ships behind a
  feature flag that defaults off, as this branch's migration contract requires of every schema change (`089db030`), with
  D5's dual-write and reconciliation as the flag's later phases. Nothing for phase 2 was built.

Header fields are unchanged.

## Status note, 2026-12-21 (later): lower-case keys

The two items the note above leaves owing are built. The first takes effect on deploy; the second is an operator's step
that has not been run. No header field changes, and nothing of phase 2 is built.

- **Can mixed-case keys be in a live database? Yes; whether any are is not known,** because no live database was read.
  Writers that stored a key as typed: the auth worker's `/api/admins/add` (into `whitelist` and `members`),
  `/api/wot/set-referente` and `/api/wot/override/add`, both moderation tables' `target_pubkey`, and until `299399fd`
  the relay's three `/api/whitelist/*` writers. The relay also accepted a signed event whose author was spelled in upper
  case: its id is a hash over the author as written, so the signature verifies.
- **What such a row does.** Lookups compare text and members present lower-case keys, so it is never found: an admin
  added in upper case was not an admin, a ban on an upper-case key banned nobody, and removing an admin by another
  spelling answered `ok` and changed no row. The exception was the upper-case event, which would match an upper-case row.
- **Writers fixed.** Every one of them stores lower case (`nostr_bbs_core::nip98::normalise_pubkey`). Removing an admin,
  deleting a member and withdrawing an override also match rows stored in any case. The self-removal guards compare the
  lower-case key. The relay refuses an event whose author is not lower-case hex (`invalid: event validation failed`), as
  NIP-01 requires.
- **Stored rows (D5 step 3).** `scripts/sql/` holds a read-only preview and one fold per database, tested on SQLite.
  They are not migrations: no worker, deploy or `migrations/` file runs them. Cohorts are united and the earliest
  `added_at` kept, as D5 says, and each folded row is kept in `admin_log`. D5 is silent on the rest, and folding a row
  that never worked can grant what it never granted, so the fold keeps the strictest suspension and silence and **never
  raises an admin flag**. Steps: `docs/runbooks/normalising-mixed-case-pubkeys.md`.

## Status note, 2026-12-22: what the lower-case change missed

In source and tested; not deployed, and the fold has not been run. No header field changes.

- **Four relay routes.** Deleting a user, suspending, silencing and notes still matched the key as typed, and answered
  success when they changed nothing. They now match any spelling and answer `404` when no member has the key.
- **The relay's own `moderation_actions`.** Its ban gate reads that table in lower case, so a ban mirrored against an
  upper-case key stayed unenforced after the fold. The fold now covers it, and the runbook counts it.
- **Folding can restore a removed member.** A removal deletes the lower-case row; an upper-case row left behind becomes a
  membership when folded. The fold now changes a member row only when an operator has recorded a review of that row in
  `admin_log`, so skipping the preview changes no membership.

## Second status note, 2026-12-22: reviews bind to the row, and bans are reviewed too

In source and tested; not deployed, and the fold has not been run. No header field changes.

- **Every membership, ban and unban the fold would change is printed first** by a read-only plan, and is changed only when
  an operator has recorded a review of it with a reason. An unban filed later in upper case can no longer lift a ban
  unseen.
- **A review holds the whole row as it was read.** If the row changes afterwards the review no longer applies, and the row
  is left. A review is used once. The note above said that a review names the key; that is no longer so.
- **Each change is recorded,** in `admin_log` on the relay and in `pubkey_case_log`, a table the operator creates, on the
  auth database. Steps: `docs/runbooks/normalising-mixed-case-pubkeys.md`.
- **Verification.** `verify_event_strict` refuses an event whose key or signature is not lower-case hex, so a relay login
  can no longer use a second spelling of a key.

## Third status note, 2026-12-22: each row is judged when it is folded, and a fold can be undone

In source and tested; not deployed, and the fold has not been run. No header field changes.

- **A run that stopped does not finish a change that is no longer the reviewed one.** It compared the folded row alone, so
  a member deleted between the stop and the next run became a member again. Each run now first compares the row, the
  member's lower-case row and the effect with what was recorded, and every later step compares the rows again. Whatever
  differs is left as it is and marked abandoned.
- **One row per key and table in each run.** Two mutes, each reviewed as harmless alone, could make a permanent one
  together. The next row of a key is judged against what the first one left, and needs a review that still fits.
- **The record holds the lower-case row before and after,** which a merge used to lose, and `undo-mixed-case-pubkeys-*.sql`
  takes back a recorded fold on request. It keeps what was changed since, and refuses what it cannot put back.
- **Old messages under an upper-case author cannot be kept readable.** The clients refuse them since the change to
  `verify_event_strict`, and serving them under the lower-case key fails the same check, because the author is part of the
  signed id. The runbook says so and counts them before anything is deployed.
- **An unfinished deletion stays on the admin page.** When the relay removed a member but the pod or the auth record could
  not be cleared, the page reported success and the member left the list. It now says what is left and offers to try again.

## Status note, 2026-12-27: an admin's own suspension

In source and tested. No header field changes.

- **A suspended or silenced admin changes nothing on the relay.** Every admin route that writes, and topic groups, refuse them
  with the reason their events are refused with (`nostr_bbs_core::admin_standing`). Admin routes that only read stay open to them,
  but for those that show what is written about members: notes, the audit log, moderation actions, reports and registrations.
- **One exception, so that a relay is never left without an admin.** An admin lifts their own suspension or silence when no
  other admin is in good standing: neither suspended nor silenced, and for a device key nor is its owner. The admins of
  `ADMIN_PUBKEYS` count. Lifting another's state is no exception, or two sanctioned admins could free each other.
- **The auth worker asks too.** Its admin routes that write use the same rule and the same reading of the relay's database
  (`require_active_admin` in its `admin.rs`). On a route that is open to others as well, such an admin has only the rights
  everyone has. No route there lifts a suspension or silence, so the exception is the relay's alone.
- **A device key answers for its owner for good.** It is not made an admin: both workers refuse a key that is or was registered
  as one. Where a key is both, listed in `ADMIN_PUBKEYS` or flagged earlier, it is held to its owner's suspension or silence,
  whatever `DEVICE_KEYS_ENABLED` says. What could end that link does not: revoking the key leaves it answerable, as it does for a
  ban or mute; deleting the owner moves the suspension or silence to their device keys' own rows; a registration never changes
  owner; and a device key registers no device keys. Revoking stays open to a sanctioned member, so that a lost device stops
  acting for them.
- **A failed lookup refuses.** When a suspension, a silence or a device key's owner cannot be looked up, a write is refused with
  "try again", as for a ban. A relay on which no device key was ever registered has no table of them, and that is no failure.
  What is read under a failed owner lookup is what the device key itself may read. Whether somebody is an admin is a lookup
  too: when it fails, an admin route answers `503`.
- **The pod worker asks too**, of an admin who changes something of another's: a storage limit, provisioning, tearing down,
  settling payment reservations, and deleting a file in a zone. An owner's own pod is not asked about.
- **A device key needs its owner.** An admin's device key whose owner is neither a member nor in `ADMIN_PUBKEYS` changes
  nothing and does not count as in good standing: nobody is left to answer for it.
- **Who counts.** An entry that is not a key in lower-case hex never signs in, so it is not counted. An admin whose key is lost
  cannot be told from one who is away, and is counted. If that leaves nobody who can act, the operator lists a new key in
  `ADMIN_PUBKEYS`: that admin is in good standing and lifts the others' states.
