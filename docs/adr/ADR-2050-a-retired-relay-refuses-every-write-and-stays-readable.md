---
id: ADR-2050
title: A retired relay refuses every write with a clear reason and stays readable
date: 2026-12-20
decision_status: accepted
implementation_status: partial
activation_status: staged
supersedes: []
superseded_by: []
verified_commit: "3537801d (worktree HEAD on fix/estate-audit-2026-12-20, three commits past 9b551c1d; read from source on 20 December 2026, nothing built or run)"
owner: jjohare
review_trigger: the first relay that is retired with WRITES_CLOSED; a decision on whether the administrative HTTP write routes of a retired relay should also refuse; any change to the NIP-01 OK reason format
repo: nostr-rust-forum
evidence_class: source
acceptance_boundary: Source on main shows the variable, the guard at the top of EVENT handling, the same guard on topic-group changes and three unit tests of the message rule. It does not establish that any relay has been retired this way, that a client shows the reason, or that the HTTP administrative routes (whitelist, suspend, delete and the like, relay-worker lib.rs:404-530) refuse writes in this mode; no code read for this record makes them do so, so implementation_status is partial against the stated intent of retiring the relay. No test was run. The owner accepted the decision on 2026-12-20.
---

# ADR-2050 — A retired relay refuses every write with a clear reason and stays readable

> Owner decision, 2 January 2027: widened. A retired relay refuses administrative writes over HTTP too. That part is decided and not yet built, so implementation stays partial.

**Recorded after the fact on 20 December 2026.** Pull request #164 (`f7b68642`, 1 December) merged on main without a
decision record. This record states what was built so the owner can ratify, amend or reverse it.

## Context

When a deployment moves to a new relay, the old one is usually kept for switch-back and as a read-only record. Left as it
was, it answered `["OK", id, true, ""]` to writes no member would ever read, so a forgotten client or agent looked
healthy while posting into the void (`crates/nostr-bbs-relay-worker/src/relay_do/writes_closed.rs:1-9`).

## Decision

1. **The worker variable `WRITES_CLOSED` retires a relay.** A non-empty value makes every `EVENT` fail with
   `["OK", id, false, "blocked: this relay is closed to writes: <text>"]`, using the NIP-01 `blocked:` machine prefix.
   The operator's text, which says where to go instead, is stripped of control characters and capped at 200 characters
   because it is echoed to every client that writes (`writes_closed.rs:13-34`).
2. **The guard runs first.** It is the first check in event handling, before the rate limit, tag bounds, admission or
   storage, so nothing is stored, admitted or broadcast (`relay_do/nip_handlers.rs:1159-1170`).
3. **Reads and authentication are untouched.** `REQ`, `COUNT` and NIP-42 `AUTH` still work, so history stays readable.
4. **Topic-group changes refuse too**, with `restricted: relay is read only` (`relay_do/topic_groups.rs:88-94`).
5. **Unset, empty or whitespace-only leaves writes open**, so clearing the variable undoes the mode. It is documented,
   commented out, in `crates/nostr-bbs-relay-worker/wrangler.toml:10-12` and must stay unset on a live relay.

## Consequences

- A client or agent aimed at a retired relay sees a refusal with the new address instead of silent acceptance.
- The mode is a worker variable, so entering and leaving it is a redeploy or a variable change, not an in-band event.
- The administrative HTTP routes of the relay worker (`/api/whitelist/*`, `/api/admin/*`, `/api/reports/resolve` and others,
  `crates/nostr-bbs-relay-worker/src/lib.rs:404-530`) are not read here to check for the variable, and `git grep` finds
  no use of `WRITES_CLOSED` outside the two files above. An admin can therefore still change the retired relay's
  whitelist or suspend a member over HTTP. Whether that should be refused too is the owner's decision.
- Other writers, such as the search or pod workers, are separate services and are not covered.

## Verification

Read at `3537801d` on 20 December 2026; nothing was built or run. Three unit tests sit beside the rule
(`writes_closed.rs:35-end`: blank leaves writes open, the NIP-01 prefix, control characters and the cap); they were not
run for this record. The commit also deleted two unreferenced end-to-end smoke scripts. Not verified: any deployment, or
any client's display of the reason.

## Owner ruling (2026-12-20)

Ratified as accepted by the owner on 2026-12-20, on the coordinator's recommendation: this record was written retrospectively on 2026-12-20 to describe work already on `main`, and `decision_status` moves from `proposed` to `accepted`. Implementation and activation fields, `verified_commit` and the acceptance boundary are unchanged; nothing was built, run or deployed by this ruling.
