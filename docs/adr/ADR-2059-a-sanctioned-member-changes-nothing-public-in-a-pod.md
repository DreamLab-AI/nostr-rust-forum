---
id: ADR-2059
title: While a member is under a sanction, nothing public is added or changed in their pod
date: 2026-12-30
decision_status: accepted
implementation_status: complete
activation_status: inactive
supersedes: []
superseded_by: []
verified_commit: branch fix/sanctioned-members-public-files-2026-12-30, on 76cc9b21
verified_paths: [crates/nostr-bbs-pod-worker/src/public_change.rs, crates/nostr-bbs-pod-worker/src/public_change_tests.rs, crates/nostr-bbs-pod-worker/src/acl.rs, crates/nostr-bbs-pod-worker/src/lib.rs, crates/nostr-bbs-rate-limit/src/ban_mute.rs, crates/nostr-bbs-governance-probe/tests/worker_gates_local.rs]
owner: jjohare
review_trigger: a new way to write to a pod, a new kind of access rule, or a change to what a sanction covers on the relay
repo: nostr-rust-forum
domain: IDENTITY-keys-and-trust.md
evidence_class: source+test
acceptance_boundary: Unit tests show who is judged and what counts as public, and the worker gates script shows it on a local pod worker for each sanction. Device keys, admins and a failed lookup other than of bans and mutes are covered by unit tests only. It does not establish that a deployed worker runs this.
---

# ADR-2059 — While a member is under a sanction, nothing public is added or changed in their pod

## Context

The relay refuses what a suspended, silenced, banned or muted member publishes (ADR-2055). A pod holds files the forum shows to
others, a profile picture for instance. The owner decided on 30 December 2026 that a sanction covers these as well.

## Decision

**What is public.** A file that everyone, or every signed-in agent, may read by the access rule in force for it; and every file
of a zone (`media/zones/`), whichever zone it is.

**What is refused** while a sanction is in force:

- putting, replacing or patching a public file, a file posted to a folder by the rule that will hold for it;
- an access rule under which anything is public, and the deletion of one where anything it decided becomes public by the rules
  further up. They are looked up as for a reader: a file in `/a/` has the rule `/a.acl` too, the folder itself has not;
- making a pod for a key that had one, and a new rule at the root of what is left of one. Both would put the open folders of a
  new pod over files that were stored, or are still being stored, as private.

**Whose sanction.** That of whoever signs the request, and that of the pod's owner, whoever signs. So a key the owner gave access
to does not do it for them. Who is judged for a key is as on the relay: a device key answers for its owner, once revoked too; an
admin's own keys are exempt from a ban or mute, not from a suspension or silence.

**What stays open:** reading; everything private, for the owner and for whoever they let in; an access rule under which nothing is
public, and so the repair of one that cannot be read; taking away one's own files and the whole pod. A file that was taken away is
not put back.

**A new pod** is made for a member under a sanction who never had one, because it holds what is private. That is when nothing is
stored for the key and it has no `quota_usage` row (nor a whole-pod rule in KV, where rules used to be); every authorised write
makes that row first, and taking a pod away keeps it. Of several requests at once, the one that inserts the row makes the pod, and
the others are answered as for a pod made again.
Whoever takes their pod away while under a sanction, or has only ever stored a file
in a zone, gets none until the sanction ends. (Owner decision, 2 January 2027.) The name they chose is left off the public
card. For everybody, the rules that open a folder are written before anything else, so that what is stored
meanwhile is judged by them. The rule at the root is next: once it is there, the owner can store private files even when the making
of the pod stops. A first pod that stops while a sanction is in force is completed when the sanction ends.

**An opening rule that was taken away stays away.** For everybody, deleting one of the four rules by which a new pod opens something
(`OPENING_RULES`) leaves a mark in its place. Everything that reads rules takes the mark for no rule; a request that is still making
the pod finds the place taken, and writes only where nothing is. Putting a rule there replaces the mark, and taking the pod away
removes it.

**A rule that cannot be read** can be replaced by its owner with one under which nothing is public, and deleted where nothing
becomes public by that. Where a pod's root rule is missing, its owner can put a private one there as before.

**Answers.** `403` with the reason `account_sanctioned` and the relay's own text to whoever is under the sanction; `403` with
`pod_restricted`, which does not say why, to somebody else; `403` with
`pod_not_remade` when a pod is not made again; `503` with `standing_unavailable` when a lookup fails.

## Consequences

- A rule that names a public place is refused as a whole. Somebody under a sanction who wants to close one place of several puts a
  rule at that place.
- What was public before the sanction stays so until its owner or an admin takes it away.
- The lookups are made only for a change to something public or for a pod made again, for whoever signs and for the pod's owner.
- The ban or mute rule is in `nostr-bbs-rate-limit` (`ban_mute`), where the relay and the pod worker both use it.

## Verification

- `cargo test -p nostr-bbs-pod-worker --lib public_change`: every sanction, by whoever signs and on the owner; device keys and
  admins; each lookup failing; what counts as public.
- `scripts/tests/worker-gates-local.sh` (`a_sanctioned_member_changes_nothing_public`, `a_new_pod_names_nobody_under_a_sanction`):
  the same on a local pod worker, with a member in good standing and an unknown key that the owner let in.
