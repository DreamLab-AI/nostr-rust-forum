---
id: ADR-2051
title: Zone-key grants follow the issuing admin's invite receipts, and admins group a member's keys privately
date: 2026-12-20
decision_status: accepted
implementation_status: complete
activation_status: live
supersedes: []
superseded_by: []
verified_commit: "3537801d (worktree HEAD on fix/estate-audit-2026-12-20, three commits past 9b551c1d; read from source on 20 December 2026, nothing built or run)"
owner: jjohare
review_trigger: any change to who may deliver a zone key (the first-grant gate in zone_crypto/auto_grant.rs); a second source of receipts besides the auth worker; a proposal to let a group link change access, authorship or decryption; a deployment of the auth worker that serves GET /api/invites/receipts
repo: nostr-rust-forum
evidence_class: source+deployment
acceptance_boundary: Source on main shows the auth worker's single-use zone invitation redemption and receipt endpoint, the client's use of a receipt to approve exactly one zone and recipient, and the admin-only group table and its route. It does not establish that the two additive tables exist in a live database, or that an invitee has received a key through this path, and no test was run for this record. It extends the ADR-2016 amendment of 14 December 2026 and does not replace it; the owner accepted the decision on 2026-12-20. The auth worker deployed on 30 December 2026 (dreamlab-ai-website run 52738431007) was built from e3957886, which contains this, and both web clients built from 5351e7d9, v1.0.0-beta.31, were deployed on 31 December 2026 (dreamlab-ai-website run 52952374621).
---

# ADR-2051 — Zone-key grants follow the issuing admin's invite receipts, and admins group a member's keys privately

**Recorded after the fact on 20 December 2026.** Pull request #192 (merge `0cb36a9d`, commit `e546976b`, 14 December)
changed who may deliver a zone key and recorded it only as a short amendment to ADR-2016 ("2026-12-14 — Issuer approval
through zone invites"). This record states the whole change so the owner can ratify, amend or reverse it.

## Context

ADR-2016 holds that a zone key is wrapped to a recipient only in an admin's browser, and that the relay's roster is not
trusted to widen who holds a key: a sweep wraps a key only to the admin's own key or to a pubkey the admin's device already
knows for that zone (`crates/nostr-bbs-client-core/src/zone_crypto/auto_grant.rs:25-38`). A member who arrived through an
invitation was therefore held for a manual approval in Admin → Encryption even though the admin had issued that very
invitation. Separately, a member who signs up again, or on a second device, has several keys, and admins had no way to
see them as one person.

## Decision

1. **A zone invitation is redeemed once, in one transaction, and leaves a receipt.** The auth worker reserves one use,
   records the redemption and membership together, and retries only unfinished grants of the zone's cohorts; a completed
   redemption never undoes a removal (`crates/nostr-bbs-auth-worker/src/invites.rs:566-581,640-690`, table
   `invite_fulfilment`, `src/schema.rs:210`).
2. **The issuing admin may read their own completed receipts.** `GET /api/invites/receipts`, signed with NIP-98 and
   admin-only, returns only unrevoked zone and recipient pairs for invitations that admin issued
   (`invites.rs:579-612`, route at `src/lib.rs:435`). No code or key material leaves the endpoint.
3. **A receipt approves exactly one zone and one recipient, in the issuer's browser.** The client fetches the receipts
   directly from the auth worker with the admin's signer (`auto_grant.rs:865-877`), and `apply_receipts` adds the recipient
   to the "known" set only for the receipt's own zone and only when that zone's backup was readable
   (`auto_grant.rs:879-888`). A relay roster entry alone stays insufficient. A failed or empty receipt check changes
   nothing. The grant is still built and sealed in an admin's browser; the worker stores no zone secret. Another
   authorised key holder can approve a recipient by hand in Admin → Encryption (`docs/forum-access.md`, "Deliver
   encrypted access").
4. **Admins group a member's keys privately.** The table `admin_user_groups(member, leader)` and
   `POST /api/admin/user-groups` (admin-only) link several keys to one primary account in a single statement that links
   the whole selection or none of it, re-checking existing groups at write time, and require every key to be on the
   active whitelist (`crates/nostr-bbs-auth-worker/src/groups.rs:9-19,62-110`, route at `src/lib.rs:667`). The group is an
   admin-only organisation: it adds no public alias and changes no authorship, permission or decryption key
   (`groups.rs:1`, `docs/forum-access.md`, "Manage member keys").
5. **Sign-up creates a private sign-in link** the member saves in a password manager; the forum reads the key from the URL
   fragment and clears it (`docs/forum-access.md`, "Join a zone"). The same commit removed the recovery-sheet component
   and simplified the sign-up page.

## Consequences

- The auth worker becomes a trusted witness for the binding between an invitation and its redeemer. That trust is named
  in the ADR-2016 amendment; it does not extend to key material.
- Legacy redemptions, made before the receipt table existed, keep the manual review path.
- Revoking an invitation stops future redemptions and removes its receipts from the endpoint, but does not withdraw access
  already granted: that takes removing membership and rotating the key (ADR-2040).
- Two additive tables, `invite_fulfilment` and `admin_user_groups`, are created on first use; rollback restores the
  previous client and worker and leaves the tables (`docs/forum-access.md`, "Deployment"). Deploy the auth worker first.
- Groups are advisory for admins. Access still has to be reviewed on each key.

## Verification

Read at `3537801d` on 20 December 2026; nothing was built or run. `git grep` finds the receipt endpoint, both tables and
the client call at the lines cited. Not verified: tests for these paths, any deployment, and whether the "first recipient"
rule in the ADR-2016 amendment (which says the issuer "may also recognise a first recipient") is the only use of receipts
(`apply_receipts` is called from several places in `auto_grant.rs`, for example `:990`, `:1818` and `:1863`).

## Owner ruling (2026-12-20)

Ratified as accepted by the owner on 2026-12-20, on the coordinator's recommendation: this record was written retrospectively on 2026-12-20 to describe work already on `main`, and `decision_status` moves from `proposed` to `accepted`. Implementation and activation fields, `verified_commit` and the acceptance boundary are unchanged; nothing was built, run or deployed by this ruling.
