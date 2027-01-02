---
id: ADR-2055
title: A sanction holds for gift wraps, by who signs them and who is signed in
date: 2026-12-27
decision_status: accepted
implementation_status: complete
activation_status: live
supersedes: []
superseded_by: []
verified_commit: "9ce9daa9"
owner: jjohare
review_trigger: a change to the relay's sign-in mode, to who may send a gift wrap, or to how a device key is tied to its owner
repo: nostr-rust-forum
evidence_class: source+test+ci+deployment
acceptance_boundary: Unit tests show who is judged and what each sanction refuses, and the local relay script shows it on a local relay. The relay worker deployed on 31 December 2026 (dreamlab-ai-website run 52952395486) was built from 5351e7d9, v1.0.0-beta.31, which contains this.
domain: IDENTITY-keys-and-trust.md
---

# ADR-2055 — A sanction holds for gift wraps, by who signs them and who is signed in

## Context

ADR-2005 admits a gift wrap (kind 1059) by its recipient, because a one-time key signs it. It also left gift wraps outside
ban-gating, on the ground that the recipient rule already bounds them. The owner decided on 27 December 2026 that a
sanction on a member covers the private messages they send as well.

## Decision

Admission is unchanged: the recipient decides, as ADR-2005 says. In addition the relay judges, for every event and so for
every gift wrap:

- the key that signed it, and that key's owner when it is a registered device key;
- the key signed in on the connection, and that key's owner when it is a device key.

If any of these is suspended or silenced, the event is refused, an admin's too. If any is banned or muted, a gift wrap is
refused; an admin's own keys are exempt from a ban or mute. A one-time key has no sanction, so for an ordinary gift wrap
the connection decides.

The rule assumes the sign-in mode the templates ship (`nip42`), in which a connection signs in before it sends.

This supersedes the ban-gating exclusion of ADR-2005, and nothing else in that record.

## Consequences

- A sanctioned member can read their private messages, but not send any, to admins included.
- The relay still learns nothing about a gift wrap's sender beyond who is signed in, which it already knew.
- A gift wrap is refused with "try again" when a ban or mute cannot be looked up.
- When device keys are on, a gift wrap costs up to two more lookups, so that a device key registered a moment ago counts.

## Verification

At `9ce9daa9`: `relay_do/sanctions.rs` (`refusal`), with the tests in `relay_do/sanctions_tests.rs`
(`a_sanctioned_members_connection_sends_nothing_for_anyone`, `a_device_key_answers_for_its_owner`), and
`scripts/tests/relay-handlers-local-relay.sh`.
