---
id: ADR-2058
title: Members and the services the operator has configured send private messages to members
date: 2026-12-30
decision_status: accepted
implementation_status: complete
activation_status: live
supersedes: []
superseded_by: []
verified_commit: branch fix/private-messages-from-members-2026-12-30, on 76cc9b21
verified_paths: [crates/nostr-bbs-relay-worker/src/relay_do/private_senders.rs, crates/nostr-bbs-relay-worker/src/relay_do/private_senders_tests.rs, crates/nostr-bbs-relay-worker/src/relay_do/nip_handlers.rs, crates/nostr-bbs-governance-probe/tests/relay_handlers_local.rs]
owner: jjohare
review_trigger: messages from outsiders are wanted (ADR-2027), the relay gains a connection from another relay, or the relay's sign-in mode changes
repo: nostr-rust-forum
domain: IDENTITY-keys-and-trust.md
evidence_class: source+test+ci+deployment
acceptance_boundary: Unit tests show who is let through and what is refused with the relay's own member lookup, and the local relay script shows it on a local relay in the nip42 sign-in mode. The allowlist mode is covered by unit tests only. The relay worker deployed on 31 December 2026 (dreamlab-ai-website run 52952395486) was built from 5351e7d9, v1.0.0-beta.31, which contains this.
---

# ADR-2058 — Members and the services the operator has configured send private messages to members

## Context

A gift wrap (kind 1059) is signed by a one-time key, so the relay admits it by its recipient (ADR-2005) and by the recipients
the operator has configured (ADR-2022). Signing in proves a key, not a membership. The owner decided on 30 December 2026 that
private messages to members come from members and from the services the operator has configured.

## Decision

A private message (kinds 4, 13, 14 and 1059) is taken from a connection signed in with the key of:

- a member whose membership has not run out, or a device key that acts for one and is not revoked;
- an admin of the configuration (`ADMIN_PUBKEYS`), who may have no member row;
- a configured service: a key of the operator's `[[ingress]]` list.

Anyone else is refused with `restricted: only members can send private messages to members`. A lookup that fails refuses with
"try again".

**A gift wrap for configured recipients only is taken from anyone**, as ADR-2022 has it: a website's forms depend on it. Every
recipient the wrap names has to be a configured one, because whoever is named may read it.

The other rules hold as well. The recipient decides as before (ADR-2005, ADR-2022, ADR-2027, ADR-2028). A sanction refuses
whoever it is on, a configured service too (ADR-2055).

**Sign-in mode.** With `AUTH_MODE=nip42`, which the templates ship, every connection signs in before it sends. With `allowlist` a
connection may send other kinds without signing in, but not a private message: it is refused with `auth-required` unless it is
for configured recipients only. Once signed in, the same rule holds as in `nip42`.

## Consequences

- Somebody who has signed in but not joined cannot write to a member or an admin. Joining, by the sign-up page or an
  invitation, makes them a member at once, on the connection they have. A request for a section (kind 9021) is not a private
  message and is as before.
- A person who uses another Nostr client and is no member cannot write to a member here. ADR-2027's requests from outsiders,
  which are off, would need an exception to this rule.
- An `[[ingress]]` key receives private messages from anyone and may send them to every member. List only keys meant for that.
- A relay that federates would need a rule for its peers' connections. None connects today (`MESH_MODE`).
- A private message costs a member one more indexed lookup, and a device key three.

## Verification

- `cargo test -p nostr-bbs-relay-worker --lib private_senders`: each kind from a member, a lapsed member, an admin of the
  configuration, a device key, a revoked one, one whose owner has left, a configured service and a stranger; a wrap for
  configured recipients, alone and beside a member; lookups that fail; every other kind.
- `scripts/tests/relay-handlers-local-relay.sh` (`members_and_configured_services_send_private_messages`): on a local relay, a
  member, a member's device key, an admin of the configuration with no member row, a service, somebody who joins meanwhile
  and a service that is banned.
