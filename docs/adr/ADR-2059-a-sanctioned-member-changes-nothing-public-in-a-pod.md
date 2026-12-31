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
- an access rule under which anything is public, and the deletion of one where what the rule further up opens becomes public.

**Whose sanction.** That of whoever signs the request, and that of the pod's owner, whoever signs. So a key the owner gave access
to does not do it for them. Who is judged for a key is as on the relay: a device key answers for its owner, once revoked too; an
admin's own keys are exempt from a ban or mute, not from a suspension or silence.

**What stays open:** reading; everything private, for the owner and for whoever they let in; an access rule under which nothing is
public, and so the repair of one that cannot be read; taking away one's own files and the whole pod. A file that was taken away is
not put back.

**A new pod** is made for a member under a sanction as for anybody, because it holds what is private. The name they chose is left
off the public card.

**Answers.** `403` with the reason `account_sanctioned` and the relay's own text to whoever is under the sanction; `403` with
`pod_restricted`, which does not say why, to somebody else; `503` with `standing_unavailable` when a lookup fails.

## Consequences

- A rule that names a public place is refused as a whole. Somebody under a sanction who wants to close one place of several puts a
  rule at that place.
- What was public before the sanction stays so until its owner or an admin takes it away.
- The lookups are made only for a change to something public: up to four for a member and as many for the owner of another's pod.
- The ban or mute rule is in `nostr-bbs-rate-limit` (`ban_mute`), where the relay and the pod worker both use it. The relay now
  also refuses when a row of it cannot be read.

## Verification

- `cargo test -p nostr-bbs-pod-worker --lib public_change`: every sanction, by whoever signs and on the owner; device keys and
  admins; each lookup failing; what counts as public.
- `scripts/tests/worker-gates-local.sh` (`a_sanctioned_member_changes_nothing_public`, `a_new_pod_names_nobody_under_a_sanction`):
  the same on a local pod worker, with a member in good standing and an unknown key that the owner let in.
