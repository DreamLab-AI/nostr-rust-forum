---
id: ADR-2035
title: A kanban agent column dispatches its cards to a registered agent, and the agent's result returns as a governed case
date: 2026-11-23
decision_status: proposed
implementation_status: partial
activation_status: inactive
supersedes: []
superseded_by: []
verified_commit: c8b8c4e
owner: jjohare
review_trigger: ADR-2024 reaching `enforce`; the relay approval-column finding (FORUM-KANBAN-APPROVAL-COL-CLIENT-ONLY) closing; the first deployment that sets agentbox `[sovereign_mesh.relay].intent_command`
repo: nostr-rust-forum
evidence_class:
acceptance_boundary:
---

# ADR-2035 — A kanban agent column dispatches its cards to a registered agent, and the agent's result returns as a governed case

> Owner decision, 2 January 2027: Stratum decision D33 is named as the responder for the return path, in simulation first. The record stays proposed.

> **Note 2026-12-21.** The return path below is assigned to a responder in the agent runtime, and a review trigger waits for a runtime
> setting. That runtime is retired and no responder exists. Of this design only the intent's `actor` tag and the relay's
> approval-column gate (warn by default) are built; there is no agent column, registry picker or return path.

## Context
- The parts of a shared agent workflow already exist: zone boards and cards (30301/30302, `kanban.rs`), approval columns that turn a move into a kanban-tagged 31402 (`APPROVAL_COL_TAG`, `kanban.rs:72`), and a 38000 agent intent (`create_agent_intent_signer`, `kanban.rs:802`).
- Dispatch is manual and runs one way. "Send to agent" asks for a pasted 64-hex pubkey (`board.rs:1316`) although the registry is listed at `GET /api/governance/agents` (`auth-worker/src/lib.rs:511`). Nothing in agentbox reads or writes 30302, so a result never reaches the card.
- Until `3e66d40` the intent carried no `actor` tag, so agentbox's `resolveActorRef` takes the actor from the `a` coordinate, which is the card's own d-tag (`agentbox mcp/nostr-bridge/default-intent-spec.js:45`). This is filed as finding AB-INTENT-ACTOR-FROM-CARD-DTAG.
- The approval-column gate exists only in the client. The relay exempts kanban 31402s from the agent-registry gate (`nip_handlers.rs:1349`) but never checks that a card version naming an approval column carries an approved move. This is filed as finding FORUM-KANBAN-APPROVAL-COL-CLIENT-ONLY.
- Industry guidance on shared agent workflows (recurring, verifiable, cheaply reversible work run as a shared system with scrutiny) matches the broker that the forum's 31400–31405 surface already provides: tiers from task properties, calibration sampling, seeded probes and receipts. What is missing is the loop that connects the board to that broker.
- A qualitative field study of 58 companies adopting AI (Anthropic Economics, "Working with AI", 23 November 2026) found that reviewing AI output was the recurring bottleneck: "Without the proper scaffolding in place, that bottleneck is immediate." An agent column can dispatch faster than people decide its cases, so review capacity has to be visible.
- ADR-2024, cited below, is accepted and on main, and its Decisions 1 to 4 run in `warn` (its note of 2026-12-23). The rules this record takes from it bind only once a deployment sets `GOVERNANCE_PANEL_BINDING=enforce`.

## Decision
1. **Agent column.** A board may declare `["agent_col", <col-id>, <agent-pubkey>, <prompt-ref>]`. `<prompt-ref>` is an `https` URL plus `#sha256=<hex>` naming a prompt version held in a pod (solid-pod-rs ADR-2012). The tag is honoured only when the board's author is a forum admin who is not `<agent-pubkey>`, and `<agent-pubkey>` is an active row in `agent_registry`. The ADR-2024 rule applies: an agent never configures its own dispatch. (Amended 2026-12-22 by the owner; see the note of that date.)
2. **Dispatch.** When a card enters an agent column, the client of the person who moved it signs the 38000 intent. The intent carries `p` = agent, `["actor", <agent-pubkey>]`, `a` = card coordinate and `["prompt", <prompt-ref>]`. The person who started a run is therefore its signer of record. Manual "Send to agent" stays, but picks from the registry instead of taking a pasted key.
3. **Return path** (amended 2026-12-22 by the owner; see the note of that date). An agent column must be followed directly by an approval column (`approval_col`), and the board is refused at validation otherwise. The agent finishes by raising the existing kanban-tagged 31402 for the move into that column, carrying `["result", <url>#sha256=<hex>]`, `["run", <run-record-url>]` and `["card_version", <event-id>]` (the version it worked from), with the result and run also in the request's readable text. The agent signs no card. Every agent output therefore becomes a case, and nothing is applied until a person approves it: a person's client writes the card with `pending_move=(<approval column>, <31402 id>)` naming the request, and writes the move itself only after that request is approved; the move requires that approval (`check_approved_entry`).
4. **Tier.** The case's task properties come from `tp-*` tags that the maintainer places on the board for that approval column, never from the agent. With none present, the operator's advertised default is the floor (ADR-2024 Decision 3). Calibration sampling, seeded probes, rationale and receipts apply as for any 31402.
5. **Activation order.** A deployment enables agent columns only after AB-INTENT-ACTOR-FROM-CARD-DTAG and FORUM-KANBAN-APPROVAL-COL-CLIENT-ONLY are closed and ADR-2024 runs at `enforce`. The board feature stays default-off behind `[features].kanban_agent_columns`. (Added 2026-12-22 by the owner.) Whether or not a deployment uses agent columns, `KANBAN_APPROVAL_GATE` is not set to `enforce` until the approver's check of the card's text (`contracts/kanban/v1/README.md`, "What an approver's client checks before it signs") is in every client people use to approve (forum and BBS), and requests pending at that moment have been made again. (Added 2026-12-23.) A deployment switches agent columns on only where `KANBAN_APPROVAL_GATE` is `enforce`; the `enforce` in the first sentence of this decision is ADR-2024's panel binding (`GOVERNANCE_PANEL_BINDING`), a different switch.
6. **Review measurement.** The board shows, for each approval column, the number of open undecided cases and the median decision time over its last 30 decided cases. Decision time is the deciding 31403's `created_at` minus its 31402's `created_at`. Both are already signed, so this adds no tag and no event kind. The figures are visible to board maintainers and to the operator, and they are the input to any later throughput rule.

## Consequences
- Boards become shared, reviewable agent workflows without a second governance system. The broker's existing tiers, probes and receipts govern agent output.
- Each run leaves a trail: a human-signed intent, an agent-signed 31402 naming its result and run record, a signed 31403 and an `applied` receipt. (Amended 2026-12-22 to follow Decision 3.)
- Costs: board validation in core and the client; a registry picker; relay enforcement of approval columns (the linked finding); a responder that raises the 31402 (outside this repository); clients that show the result and write `pending_move` and the move. (Amended 2026-12-22 to follow Decision 3.)
- Dispatch is emitted by the client. A move made from a third-party client that does not implement this ADR raises no intent. An agent-side subscription to its own columns is the fallback if that proves material, and would need its own record.
- Prompt versions and evals live in pods (solid-pod-rs ADR-2012), not in new Nostr kinds. This repository adds no event kind.
- Open question, not decided here: review backpressure (holding dispatch while an approval column's backlog is high). Dispatch is client-signed, so a client-side limit would be a courtesy, not a guarantee, and would repeat the weakness filed as FORUM-KANBAN-APPROVAL-COL-CLIENT-ONLY. It gets its own record, enforced by the relay or the agent, only if Decision 6's figures show a backlog forming.
- Proposed, so it does not change BASELINE-architecture.md. The invariants are written there on acceptance.

## Verification
- At `c8b8c4e`: `rg -n "approval_col|pending_move|column_needs_approval" crates --glob '!**/kanban.rs' --glob '!**/forum-client/**'` returns only the core re-export (`nostr-bbs-core/src/lib.rs:116`), so the relay holds no approval-column check.
- From `3e66d40`, `create_agent_intent_signer` (`kanban.rs`) builds the intent tags `p`, `actor` (= the agent key), `a`, `board` and `card_d`; a unit test pins `actor` equal to `p` and never the card d-tag, which closes AB-INTENT-ACTOR-FROM-CARD-DTAG on the producer side. The `prompt` tag is not built. `board.rs:1316` accepts only a 64-character key.
- `rg -n "30302|kanban" agentbox/mcp/nostr-bridge` returns nothing at agentbox `59b1aca1c`, so there is no return path.
- `implementation_status: partial`: only the `actor` tag of Decision 2 is built. The agent column, registry, `prompt` tag and return path are not.

## Re-verification note, 2026-12-20

The Context statement that the approval-column gate "exists only in the client" is no longer true. The relay now checks every non-admin card version (kind 30302) that enters an approval column: the gate is `kanban_gate.rs` in `crates/nostr-bbs-relay-worker/src/relay_do/`, called from `nip_handlers.rs:1848-1873` (`kanban_approval_gate`), with the pure rules in `check_approved_entry` (`crates/nostr-bbs-core/src/kanban.rs`) and spent approvals in `kanban_move_approvals` (`migrations/0015_kanban_move_approvals.sql`). It is selected by `KANBAN_APPROVAL_GATE` (`crates/nostr-bbs-relay-worker/wrangler.toml:29`), which is `warn` as shipped: a refusal is logged and the event stored; only `enforce` rejects. So the gate is built but not yet enforcing, and Decision 5's activation condition on FORUM-KANBAN-APPROVAL-COL-CLIENT-ONLY closes when `enforce` is set. See KF-36 in `docs/security/known-findings.md`. KF-37 (a kanban 31403 joined no projected case, so the `applied` receipt this record promises was unreachable) is fixed on branch `fix/estate-audit-2026-12-20`: the decision now carries its request's `d`, as the governance contract's 31403 does (`create_card_approval_response_signer`, `crates/nostr-bbs-core/src/kanban.rs`; test `kf37_kanban_decision_joins_the_request_case`). Not deployed; decisions stored before it stay unprojected. No `applied` receipt has been observed.

## Implementation note, 2026-12-21

Since KF-37 was fixed (`a094d35e`) a kanban decision joins its request's case, so the relay's FR2.2 rationale gate
(`governance::check_rationale`) applies to it. A kanban request declares `risk_tier: medium` and has no operator-bound
panel, so under `GOVERNANCE_PANEL_BINDING=warn` its case stays `medium` and a bare decision is admitted; under `enforce`
with `ESCALATION_DEFAULT_TIER` raised to `high` or `critical`, the relay would refuse a decision without a rationale of at
least 20 characters (register FORUM-KANBAN-RATIONALE-UNDER-HIGH-TIER). On branch `fix/estate-audit-2026-12-20` the kanban
card now reads the relay's NIP-11 (`nostr_bbs.panel_binding.mode` and the default tier) and, only when the relay will
require one, shows a rationale field and refuses to send a decision without it; the rationale rides the 31403 as
`reasoning` (`nostr-bbs-core` `create_card_approval_response_with_reasoning_signer`). With `warn`, the card is unchanged.
Header fields are unchanged; not deployed. The relay gate itself still ships in `warn` (FORUM-KANBAN-APPROVAL-COL-CLIENT-ONLY).

**Note, 2026-12-21 (review of `fix/estate-audit-2026-12-20`).** The KF-37 fix let a member choose the case an admin's
kanban approval names: the decision copies the request's `d`, any member may write a kanban request, and a 31403 replaces
the signer's earlier 31403 with the same `d` when it is stored, before projection refuses it (KF-38 in
`docs/security/known-findings.md`). The relay now refuses, before storage, a first-order 31403 whose `e` does not cite the
request its case holds (`relay_do/decision_binding.rs`), and kanban requests carry `d` = `kanban-approval:<random>`, the
only form the decision builders accept. Pending kanban requests made before this change must be raised again. Header
fields are unchanged; not deployed.

**Note, 2026-12-21 (second review of `fix/estate-audit-2026-12-20`, finding 2).** The namespace in the note above was
written only by the client's request builder; the relay still admitted a member's kanban request with any `d`. Because a
case belongs to the first request that opens it, a member could open a governance case id before its agent did, and the
binding gate then refused every decision on the agent's request (KF-39). The relay now enforces the namespace at ingest,
for every author: a kanban request must have a `kanban-approval:` `d`, and no other 31402 may use that prefix
(`nostr_bbs_core::kanban_namespace_refusal`, vectors `contracts/governance/v1/request-namespace-vectors.json`). Header
fields are unchanged; not deployed.

**Note, 2026-12-21 (third review of `fix/estate-audit-2026-12-20`, suspected S4).** Kanban requests stored before the
namespace still exist; the decision builders refuse them, and the relay does not. The board now marks such a pending card
"ask again" (`nostr_bbs_core::kanban_request_predates_namespace`) and offers an "Ask again" button that raises a new
request in the namespace, instead of Approve and Reject that could only fail. Nothing is done to the stored requests or
their cases; whether to close them is the owner's decision. Count query: `docs/runbooks/governance-case-ownership.md`.
Header fields are unchanged; not deployed.

## Note (2026-12-21, latest): withdrawing a kanban approval is open for the owner

Recorded on branch `fix/estate-audit-2026-12-20`; the text above is unchanged. Since KF-42 a second first-order decision
on a decided kanban case is refused, and since KF-44 (`4a5bcd38`) a kind-5 of a projected kanban 31403 is refused too, so
an admin's approval now ends only by expiry (`KANBAN_APPROVAL_TTL_SECS`) or by a supersession. Whether an admin should be
able to withdraw it otherwise is the owner's choice; the options are in the ADR-2010 note of the same date. Header fields
are unchanged; not deployed.

## Note (2026-12-21, after review 17): a kanban approval that admitted a move is evidence

Recorded on branch `fix/estate-audit-2026-12-20`; the text above is unchanged and no header field changes. Not deployed.
Review 17 listed kanban approvals among the residual gaps of "taken effect": a kanban 31403 from before KF-37 (a random
`d`, so no decision row) whose approval admitted a card move, recorded in `kanban_move_approvals`, could be removed by
kind-5, NIP-40 expiry and the user purge. Such an approval gates a board action that took effect (the relay's KF-36 gate
admitted a card version into an approval column on it), so it is evidence in the same sense as a decision in force: the
"taken effect" predicate (`governance_projected!`, `crates/nostr-bbs-relay-worker/src/lib.rs`) now covers a 31402 or 31403
named by a `kanban_move_approvals` row (`request_event_id` or `decision_event_id`). A kanban approval made since KF-37
carries its request's `d` and has a decision row, so it was covered already. The owner's open question above (how an
admin withdraws an approval) is unchanged; a spent approval cannot be deleted by kind-5 either way. Test
`a_kanban_approval_that_admitted_a_move_is_evidence` (failed at `7839fc7e`); commit `4224a711`.

## Note (2026-12-21, after an independent review the same day): a spent legacy kanban approval can be removed again

Recorded on branch `fix/estate-audit-2026-12-20`; the text above is unchanged and no header field changes. Not deployed.
Making a spent kanban approval evidence (the previous note) left no route that could remove one from before kanban
approvals joined their case for its content: it has no decision row to redact, so the report "delete" matched nothing
and closed the report anyway. A moderator can now remove it with the same signed kind-30914 attestation a decision in
force needs: the relay tombstones it under its author and deletes it, the `kanban_move_approvals` row stays as the record
that the move was admitted, and the attestation is kept in the audit log, because that table has no column for a removal
record and the schema is not changed. Commit `b668d8ed`; test
`a_spent_legacy_kanban_approval_is_removable_with_an_attestation`.

## Note (2026-12-22): a card's zone is its board's, and an approval is for the card's text

The text above is unchanged and no header field changes. Not deployed.

- **Zone.** The relay checks write access to a card against the zone of its stored board, and refuses a version whose zone
  tag differs, whoever signs it (`relay_do/kanban_zone.rs`). It serves such a version, if already stored, only to its
  author and to admins; both clients leave it out (`KanbanBoard::holds`, `fold_board_cards`). A board keeps the zone it was
  stored with. Only the key in its coordinate can replace it, and of those keys only an admin's may change the zone;
  its cards must then be published again. An author may also
  delete their board and publish it again with another zone, which gives no access to anyone else's. A card whose board is
  not stored is judged by its own tag, as before.
- **Authors.** Unchanged: whoever may write to the zone may replace any card on its boards, and the newest version wins
  across authors. That is the shared board the `kanban` module documents; this record assumes it and does not decide it.
- **Approval.** A request names the title and description it asks about (`card_text`), and an approval admits a move of
  that text only. Assignees, due date and rank may change meanwhile. A request without the tag approves no move, so
  moves pending from before must be asked for again. Decision 5 says when
  `KANBAN_APPROVAL_GATE` may be set to `enforce`.
- **What an approver sees.** The request's text is its author's word, so both clients show the card as its board has it and
  sign an approval only if the request names that text (`card_to_approve`); a rejection needs no check.
- **What refers to a card.** Intents, kanban approval requests and decisions are read by the zone of the board they name,
  and must carry it. The agent in an intent's `p` may read that intent; it reads the board and its cards only with a cohort
  that may read the zone. A "Send to agent" intent carries the card's title and description, so an agent with no access to
  the zone can work from it, but cannot see later versions. An agent-column intent carries only instructions, so its agent
  needs a cohort that may read the zone.

Operator steps: `docs/runbooks/kanban-card-zones.md`.

## Note (2026-12-22): Decisions 1, 3 and 5 amended by the owner; wire contract on a branch

The owner ruled three things on 2026-12-22, relayed to this branch by the lead of the work:

- Decision 3: the agent's result is attached to the approval request (31402), and a person's approval is still required
  before anything is applied.
- Decision 1: only a forum admin may set up an agent column.
- Decision 5: the activation condition on `KANBAN_APPROVAL_GATE` is added.

The rulings cover these only: the record as a whole stays `proposed`, and activation `inactive`.

Added on 2026-12-23, on review of the branch, and not among those rulings: the last sentence of Decision 5, and the
core's refusal of an agent whose key is a forum admin's, or of which the caller cannot tell (`agent_col_agent_is_admin`).

Decision 1 previously read, in the sentence that changed:

> The tag is honoured only when the board's author is a board maintainer who is not `<agent-pubkey>`, and `<agent-pubkey>` is an active row in `agent_registry`.

Decision 3 previously read:

> **Return path.** An agent column must be followed directly by an approval column (`approval_col`), and the board is refused at validation otherwise. The agent finishes by republishing the card with `s=<agent column>` and `pending_move=(<approval column>, <31402 id>)`, plus `["result", <url>#sha256=<hex>]` and `["run", <run-record-url>]`, which raises the existing kanban-tagged 31402. Every agent output therefore becomes a case. The `pending_move` flow is reused unchanged.

Reason: the decision binds the 31402, so the result is part of what is approved. The lines under Consequences that
depended on the old wording are marked as amended. The order, `pending_move` first and the move after approval, is the
one the existing `pending_move` flow already has.

On branch `feat/agent-columns-2026-12-22`, not merged or deployed, `nostr-bbs-core` gains the `agent_col` reader and
validation (Decision 1), the intent's `prompt` tag with its own derived `d` and an expiry, in an intent that does not repeat the card's text
(Decision 2), and the result
request of Decision 3. The contract is `contracts/kanban/v1/README.md`. Test
`a_result_request_moves_nothing_without_an_approval` covers the move with no decision and with a rejection. The relay's
approval gate still ships as `warn`, which logs a refusal and stores the event.

Which text a result is for is decided by the request's `card_text` digest, not by holding the `card_version` event: a
relay keeps only an author's newest version of an addressable event, so a reader cannot rely on holding that event.
`card_text` is what the approval gate enforces; `card_version` records what the agent worked from.

A person's client must check, before it writes anything on a result, that the request comes from the agent column's own
agent and targets the approval column directly after it.

A second limit: nothing a client can read says that an approval has already admitted a move, so a card moved back to the
agent column lists the result as open again; the gate, when it enforces, refuses the second move, and the person clears
the card. A new request is needed to apply the result again.

Once the branch is merged, two earlier statements no longer describe the source: the note of 2026-12-21 at the top saying
there is no agent column, and the line under Verification saying the `prompt` tag is not built. The core reads the agent
column and builds the `prompt` tag; there is still no registry picker, return path or client that writes either.

The core refuses a prompt intent for a zone-bound card unless the caller states the intent is no more widely readable
than the card. Also open: no client yet writes `agent_col`, shows a result or runs the checks before writing.

## Note, 2026-12-23: the approval gate's switch also covers the form of a request

A kanban approval request in a form no approver could sign for (`card_to_approve`) can be refused when it is written.
This follows `KANBAN_APPROVAL_GATE` and has no switch of its own. The variable now means: are card moves held to their
approvals, from the request on? With `enforce` such a request is refused, for every author; with `warn`, the default, it
is logged by its reason alone and stored.

Both halves wait for the same thing: clients from before `card_text` send requests without it, and those clients must be
gone before `enforce`. While the gate is `warn`, a move without an approval is stored and logged, and so is such a request.

A request's `d` is random, and an approval does not rest on it. Until a request is decided on, its author can replace it
under the same `d`, also by one for another text or column. A decision names its request by event id and is taken only on
the request the case holds, and the gate compares the card, board, column and text of a move with the request of that id.
So an approval of a replaced request moves nothing. The clients replace a request only while no card can name it.

The refusal of a zone tag that names no zone has no switch: no client sends one.

## Note, 2026-12-23: the approval gate's log gives reasons only

The owner's ruling of 23 December: every line the kanban approval gate writes, in `warn` and in `enforce`, gives the
reason and nothing that identifies the event, its author, board, card or content. The request form check already did so.
To find the cards and requests concerned, an operator asks the database: the runbook `docs/runbooks/kanban-card-zones.md`
has a query for each.

## Note, 2026-12-27: a card's board is stored first

The note of 22 December says that a card whose board is not stored is judged by its own tag. That now holds for reading
only. The relay refuses a card on a board that is not stored, or that the card's author may not read, as "referenced event
unknown", and so it does an intent, approval request or calendar event about one. An administrator may read every board. Both
clients offer cards only on boards the relay has sent them.
