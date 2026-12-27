---
id: ADR-2056
title: An appeal from a banned or muted member could reach a configured address
date: 2026-12-27
decision_status: proposed
implementation_status: none
activation_status: inactive
supersedes: []
superseded_by: []
verified_commit: "b33032e0"
owner: jjohare
review_trigger: the owner asks for an appeal path, or a moderation dispute shows the need for one
repo: nostr-rust-forum
domain: IDENTITY-keys-and-trust.md
---

# ADR-2056 — An appeal from a banned or muted member could reach a configured address

> **This is a proposal. Nothing in it is implemented.** The rule in force is
> [ADR-2055](ADR-2055-sanctions-hold-for-gift-wraps.md): there is no appeal path through the relay. The owner decided on
> 27 December 2026 to keep it so for now, and to record this option.

## Context

Under ADR-2055 a banned or muted member publishes only their own lists and settings, signs in, and uses remote signing. A
suspended or silenced member publishes nothing. Gift wraps (kind 1059) are refused to all four, whoever they are for, so the
relay carries no private message from them to an admin. They can still sign in and read, messages from an admin included.

ADR-2005 admits a gift wrap by its recipient, named in the open `p` tag: a member, a recipient declared in configuration, or
a registered recipient key. The relay cannot read what a gift wrap says. ADR-2055 judges who is signed in on the connection,
which is what tells the relay who sends one.

## Decision

Proposed, not in force:

- The relay admits a gift wrap from a banned or muted member only when its recipient is an appeals address named in the
  deployment's configuration, or an admin where the configuration says that admins take appeals.
- It is off by default. With no appeals address and no such setting, ADR-2055 holds unchanged.
- Each member has a limit of appeals in a period, counted for the member and not for the connection or the key that signed the
  wrap. A device key counts as its owner. A message over the limit is refused, and the refusal says when to try again.
- No other kind is admitted. A reply, a reaction or a report stays refused.
- A suspended or silenced member still publishes nothing. The proposal does not change that: those states are defined as
  refusing every event, and an appeal from them would need a decision of its own.
- ADR-2005's recipient rule still applies first: an appeals address must be a recipient it admits.

### Options considered

| Option | What follows |
|---|---|
| **No appeal path through the relay** (the rule in force) | One rule with no exception, and nothing to abuse. A sanctioned member has to reach an admin outside the forum, and has to know how. |
| **A configured appeals address** (proposed) | One mailbox that can be shared, watched or closed without touching an admin's own messages. Somebody has to hold its key and read it. Members have to be told the address. |
| **Any admin as recipient** (proposed only as a setting) | Needs no new key. A sanctioned member can go on writing to the admin who sanctioned them, and admins cannot opt out one by one. Each admin gets their own copy of a dispute, or none knows of the others'. |
| **An appeal form on the auth worker, outside the relay** | The relay's rule keeps no exception. The text is readable to the service and can be checked, limited and listed for admins with the reports. It needs a route, a table, a page and a rule for how long appeals are kept, and it is not end-to-end encrypted. |

## Consequences

If it is accepted:

- **The channel can be abused.** The relay sees the recipient and the size, not the text, so it cannot tell an appeal from abuse
  or advertising. The limit bounds how much arrives and not what it says. An admin who receives abuse can close the channel for
  everyone by configuration; closing it for one member would need a further rule.
- **What ADR-2005 already bounds:** a gift wrap reaches only a recipient the relay admits, so the exception opens no way to
  anyone else. It does not bound how many are sent, which is why the limit is part of the proposal.
- The relay has to keep a count for each member who appeals. It holds who appealed and when, and nothing of what was said.
- The refusal text and the clients have to say where an appeal can go, or nobody finds it.
- ADR-2055 gets a dated note, and its tests a case for each state: banned, muted, suspended and silenced, to the appeals
  address, to an admin and to another member.

If it is not, nothing changes.

## Verification

None: there is nothing to verify. The rule in force was read at `b33032e0`: `relay_do/sanctions.rs` (`refusal`,
`allowed_while_sanctioned`) and `relay_do/nip_handlers.rs` (`gift_wrap_recipient_verdict`).
