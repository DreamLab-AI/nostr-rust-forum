---
id: ADR-2005
title: Admit gift-wraps on the recipient `p` tag, whitelist-gated, never on the ephemeral author
date: 2026-08-31
decision_status: accepted
implementation_status: complete
activation_status: live
supersedes: []
superseded_by: []
verified_commit: 7795af5
owner: jjohare
review_trigger: a requirement to deliver gift-wraps to non-members (e.g. invite DMs to outsiders)
repo: nostr-rust-forum
domain: IDENTITY-keys-and-trust.md
lineage: distils legacy ADR-104 (gift-wrap recipient admission); cross-refs the relay admission model in BASELINE-architecture.md
---

# ADR-2005 — Admit gift-wraps on the recipient `p` tag, whitelist-gated, never on the ephemeral author

> **Note 2026-12-21.** "Only if that recipient is a whitelisted member" is no longer the whole rule. The recipient, never the
> author, still decides, and it is one of: a whitelisted member; an ingress recipient the operator configured (ADR-2022); or,
> with their flags on, a member's registered inbox key (ADR-2027) or a registered zone epoch key (ADR-2028). The decision is
> `recipient_keys::admit_recipient`, tested for each of these, a stranger and a missing `p` tag in
> `relay_do/nip17_adoption_tests.rs`. The line numbers below are out of date.

> **Note 2026-12-27.** Admission still keys on the recipient, never on the one-time author. What this record says of
> ban-gating is superseded by [ADR-2055](ADR-2055-sanctions-hold-for-gift-wraps.md): a suspension, silence, ban or mute also
> holds for gift wraps. The relay judges the wrap's author, the owner of a device key, and whoever is signed in on the
> connection. A one-time author has no sanction of its own, so for an ordinary gift wrap the connection decides. The passages
> this replaces are marked below.

> **Note 2026-12-30.** The recipient still decides who may be written to. Who may write is now asked as well, of whoever is
> signed in on the connection: see [ADR-2058](ADR-2058-members-and-configured-services-send-private-messages.md).

## Context

NIP-17/59 gift-wraps (kind 1059) are signed by a fresh ephemeral key per message, so the
author is intentionally not a member. The relay's standard author-membership gate would
therefore reject every DM. The relay must decide admission on some principal other than
the author.

## Decision

Gift-wrap admission keys on the **recipient** carried in the first `["p", <hex>]` tag, and
accepts only if that recipient is a whitelisted member — the ephemeral author is never used
for the decision. Gift-wraps are consequently **excluded from ban-gating** (which covers
user-authored content kinds), because the recipient-whitelist gate already bounds them to
messages addressed to existing members. *(Superseded on 2026-12-27: the exclusion no
longer holds, see ADR-2055.)* Recipient extraction is a pure function over the
event so the routing decision is unit-testable without a D1 lookup.

## Consequences

- Forecloses author-based admission and open relay of gift-wraps: keying on the ephemeral
  author would either reject all DMs or, if inverted, admit spam to anyone (Invariant on
  recipient-gating).
- Non-members can never receive gift-wrapped DMs through this relay — an invite-to-outsider
  DM flow would need an explicit exception to this gate, not an incremental tweak.
- Ban-gating deliberately does not cover kind 1059; a future reviewer must not "fix" that
  omission, as the recipient gate is the intended bound. *(Superseded on 2026-12-27: kind
  1059 is covered, by the owner's decision, see ADR-2055.)*

## Verification

- Recipient extracted from first `p` tag, not author: `crates/nostr-bbs-relay-worker/src/relay_do/nip_handlers.rs:103-110`.
- Whitelist-gated admission: `nip_handlers.rs:510-518`.
- Gift-wraps excluded from ban-gating: `nip_handlers.rs:58-64`. *(Until 2026-12-27; since then
  `relay_do/sanctions.rs`, see ADR-2055.)*
- Established at `verified_commit` 7795af5 (`git rev-parse --short HEAD`).

## Closeout extension — 2026-09-04

Work packages: CP-04/05. Accountable owner: the existing owner above, with forum release/identity maintainers for cross-service acceptance. Historical verification and activation declarations are preserved; this review does not re-certify a live deployment.

The relay extracts the recipient and checks membership for gift-wrap admission. Admission of a signed envelope is separate from recipient read visibility, decryption and user acknowledgement.

**Acceptance condition:** Test missing/multiple recipient tags, member/non-member recipients, authenticated read visibility, replay and recipient delivery under the pinned client/relay versions. Preserve the explicit ban-gating exception and document its abuse-control boundary. *(Superseded on 2026-12-27: there is no exception to preserve. The condition is now that a sanction holds for gift wraps as ADR-2055 says.)*

Dependencies: CP-01 release identity and the relevant identity, governance and recovery journeys. Reopen when the governed source, dependency, deployment profile or consumer contract changes. See the [estate forum review](../../../VisionFlow/docs/estate-review/forum-decisions.md) and [current source/test receipt](../../../VisionFlow/docs/estate-review/evidence/forum-closeout-snapshot.json).
