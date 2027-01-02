---
id: ADR-2010
title: Track governance decisions through durable projection and application receipts
date: 2026-09-04
decision_status: accepted
implementation_status: partial
activation_status: staged
supersedes: []
superseded_by: []
verified_commit: a5b809e
owner: nostr-rust-forum maintainers (dreamlab AI)
review_trigger: adoption of the receipt contract or changes to projection, retention, authority consumers or signing UI
repo: nostr-rust-forum
domain: BASELINE-architecture.md
lineage: extends the historical governance intent in archived ADR-106; no retrospective ratification or supersession of the frozen record
---

# ADR-2010 — Track governance decisions through durable projection and application receipts

> Owner decision, 2 January 2027: accepted in principle. Activation stays staged until one real decision has run end to end, with its receipt at `projection-committed` recorded here.

## Context

The client waits for relay OK before showing `Response sent`. The relay saves and broadcasts the event before projecting its decision into case tables. Projection and downstream agent application are separate operations; failures can leave a signed response accepted without its intended effect. Existing signature and domain-transition checks are necessary but do not establish delivery of that effect. The current source/test evidence is recorded in the [estate forum review](../../../VisionFlow/docs/estate-review/forum-decisions.md).

## Proposed decision

Track a response through distinct states: **signed → relay-accepted → projection-committed → consumer-received → applied or rejected**. An acknowledgement certifies only its own stage. Timeouts and interrupted delivery remain pending or failed with a recovery path; they must never imply approval or successful mutation. This contract is proposed, not an assertion that the stages are implemented.

Bind every receipt to the full signed event ID, request event ID, case ID, signer, decision outcome, target operation/version and relevant predecessor or supersession. Consumers independently verify authority and correlation before acting. A forum badge or relay OK cannot replace that check. Unknown requests remain unresolved until correlated; the ordinary planner's current missing-case fallback is not sufficient evidence of a valid request.

Persist the accepted envelope and projection atomically where their storage boundary permits it, or retain a durable replay record with idempotent reconciliation. Retrying the same signed event must not duplicate the mutation. Preserve verifiable signed decision history even when the relay replaces older events. Propagate supersession and appeal explicitly: reopening a case does not automatically undo a previously applied operation.

The UI must show the stage reached, collect substantive rationale where the decision requires it, prevent conflicting in-flight actions on the same request, and expose retry after lost acknowledgement or signer cancellation. The downstream operator must be able to distinguish a denied action from an approved action whose write failed.

## Consequences

Forum and agentbox maintainers must agree a versioned receipt contract and retention policy. The forum owns accepted-event persistence and projection; the authority consumer owns independent verification and delivery; the mutation owner supplies the applied/rejected receipt. Assigning these responsibilities does not imply that named owners have accepted a delivery date.

End-to-end atomicity across relay and mutation storage is not assumed. Recovery requires durable correlation, idempotency and operator-visible reconciliation. The existing human review and signature boundaries remain prerequisites for every transition.

## Verification and current gaps

At the recorded source revision, `handle_event` in `crates/nostr-bbs-relay-worker/src/relay_do/nip_handlers.rs` sends OK and broadcasts after `save_event`, then calls `project_action_response`. That projection inserts a decision and updates the case separately. The existing 47 passing core governance tests establish local domain rules; they do not execute D1, browser signing or the downstream mutation. The partial implementation status reflects existing component paths; inactive refers to this proposed complete receipt contract, not the historical forum deployment.

## Closeout extension — 2026-09-04

Work packages: CP-04/05/08/09. Dependencies: CP-01 revision identity, trusted authority configuration, storage recovery and the actual mutation receipt. Accountable roles: forum maintainers with agentbox authority and mutation maintainers. Reopen on protocol, retention, authentication, projection or consumer changes.

**Acceptance condition:** demonstrate one complete signed request/response/application journey and retain the correlated receipts. Inject failure after event persistence, before projection completion, after mutation but before acknowledgement, and during reconnect. Replay duplicates, early responses, unknown requests, revoked signers, conflicting responses, supersession and appeal. Verify restart recovery, retained signed history and visible terminal outcomes without duplicate writes or false success. Browser checks must include rationale, signer cancellation and acknowledgement timeout. Use isolated fixtures before any authorised live exercise.

The [source receipt](../../../VisionFlow/docs/estate-review/evidence/forum-snapshot.json) and [current revalidation](../../../VisionFlow/docs/estate-review/evidence/forum-governance-closeout.json) establish the assessment scope. No production receipt journey has been certified by this documentation change.

## History consumer closeout extension — 2026-09-05

The [decision-history review](../../../VisionFlow/docs/estate-review/decision-history.md) traces the authenticated D1 read API separately from relay-derived UI history. CP-04/05/08/09 must ratify cross-case read authority, provide stable complete traversal, retain exact decision-time request context and distinguish observed/current from projected/applied outcomes. Generated UI reasoning does not capture substantive human rationale. Six source hashes support this extension; no live request, D1 or browser acceptance ran.

## Disclosure closeout extension — 2026-09-05

The [disclosure review](../../../VisionFlow/docs/estate-review/agent-disclosure.md) establishes a public minimal registry and sixteen badge mounts. CP-04/06/09 must distinguish current registration from historical authorship and action-specific authority. One-shot fetch failures hide badges, while revocation removes old authors from fresh active-only results. Require explicit freshness/error states and event-time principal provenance; no badge or registrar label substitutes for the scoped receipt contract above. Source-only review; rendered coverage remains open.

## Acceptance progress — 2026-09-05

**Implemented (relay stages only).** `crates/nostr-bbs-relay-worker/src/relay_do/receipts.rs` adds a durable,
per-event receipt. A new `governance_receipts` table (migration `0005_governance_receipts.sql`, also in the
idempotent `ensure_schema` bootstrap) is keyed by the **full 64-hex signed event id** — never the truncated
`decision_id`, which is a projection key, not an identity — and carries the whole correlation set this ADR
requires: request event id, case id, signer, decision outcome, target operation, supersession, decision id,
and `signed_at` / `accepted_at` / `projected_at` / `replays`.

Stages are `signed → relay-accepted → projection-committed`, with `projection-failed` as the error state.
Each certifies only itself: `relay-accepted` says the relay durably holds the envelope, which is exactly what
the NIP-01 `OK` means and no more. `ReceiptStage::is_applied()` is true for `projection-committed` alone, so
the downstream distinction this ADR turns on — a denied action versus an approved action whose write failed —
is a first-class value rather than an inference.

The projection is now genuinely atomic. `broker_decisions` `INSERT`, `broker_cases` `UPDATE` and the
receipt's stage transition go out as one D1 `batch`, a single implicit transaction, replacing two independent
statements whose results were discarded. The half-applied projection is unrepresentable rather than unlikely.

End-to-end atomicity across `save_event` and the projection is **not** claimed and is not achievable on D1:
the envelope has already committed by the time a projection is planned. This ADR anticipates that and permits
the alternative — a durable replay record with idempotent reconciliation — and the receipt row is that
record. A replay of an already-committed event is counted and short-circuits before any write; a replay of a
receipt still at `relay-accepted` or `projection-failed` is treated as reconciliation and retried, which is
safe because the decision insert is `INSERT OR IGNORE` on a deterministic id and the case update is a state
assignment, not an increment. An event that cannot be correlated to a case mints no receipt and no
projection, rather than being absorbed by a fallback.

`GET /api/governance/receipts` (NIP-98 admin, filters `case` / `event` / `stage` / `signer`) exposes the
stage with derived `applied` and `awaitsProjection` flags. Read authority is scoped to the relay's existing
administrative authority: the history-consumer extension above leaves cross-case read authority for
CP-04/05/08/09 to ratify, so none was invented here.

**Tests and results.** `cargo test -p nostr-bbs-relay-worker --features test-exports` — 452 passed, 0 failed,
no warnings; `cargo test --workspace` — 1823 passed, 0 failed. Fourteen new tests in `receipts::tests` with
failure injection: projection failure after the envelope is stored (asserting no decision row, no case state
change, receipt at `projection-failed` with the reason retained, and `is_applied()` false); a duplicate
replay of a committed event never calling `commit_projection` at all; redelivery after a failure reconciling
exactly once and then degrading to a plain duplicate; repeated failures never applying the mutation; the
receipt store itself being unavailable reported rather than swallowed; and the wire form distinguishing a
failed write from a denial.

**Browser receipts.** The route was probed against a live local `wrangler dev` relay:
`GET /api/governance/receipts` returns `401 {"error":"NIP-98 authentication required"}` unauthenticated, and
`governance_receipts` was confirmed created on the live local D1 with the full column set. A **signed
governance journey was not driven**: a 31403 response requires secp256k1 Schnorr signing and no signing
library is installed in this container. See
[`browser-run.json`](../estate-closeout/2026-09-05/browser-run.json).

**Remaining.** The `consumer-received` and `applied`/`rejected` stages are not implemented — they belong to
agentbox and the mutation owner and need the versioned receipt contract this ADR says both sets of
maintainers must agree. `project_appeal` and `project_supersession` are now receipt-wired through the same stage machine
(`apply_with_receipt`), with state, chain and standing guards (known-findings KF-11, KF-12). No retention policy for `governance_receipts`. Browser-side
acceptance (rationale capture, signer cancellation, acknowledgement timeout, conflicting in-flight actions)
is untouched. Revoked-signer and conflicting-response handling remains with the existing authority checks:
the receipt records what happened, it does not add an authority gate.

**Governed paths changed:** `crates/nostr-bbs-relay-worker/src/relay_do/receipts.rs` (new),
`crates/nostr-bbs-relay-worker/src/relay_do/nip_handlers.rs`,
`crates/nostr-bbs-relay-worker/src/relay_do/mod.rs`, `crates/nostr-bbs-relay-worker/src/lib.rs`,
`crates/nostr-bbs-relay-worker/migrations/0005_governance_receipts.sql` (new). Receipt:
[`adr-2010-receipts.json`](../estate-closeout/2026-09-05/adr-2010-receipts.json).

**Disclosure badges (the extension above).** The client now carries explicit badge states — loading,
loaded with an `as_of`, stale, and unavailable — and the unavailable panel says in terms that it "is not a
claim that there are none", so a fetch failure can no longer read as an absence. Freshness ("checked just
now") is always inspectable. 17 tests in `components::agent_badge`, 9 in `stores::badges`, 6 in
`utils::freshness`. The browser run surfaced a defect that defeats this at runtime: against an unreachable
relay the store still reaches `Loaded`, so the panel renders the *empty* branch rather than *unavailable*,
even 18 seconds past the store's 5-second no-EOSE deadline. The badge code, its wiring at the profile call
site and its tests are all correct — the fault is upstream, most plausibly the relay client invoking its EOSE
callback while the socket is not connected. That is the highest-value follow-up from this pass; details in
[`browser-run.json`](../estate-closeout/2026-09-05/browser-run.json).

`decision_status` stays `proposed` and `implementation_status` stays `partial`: the relay-side stages are
built and tested, but the contract this ADR proposes spans consumers that have not adopted it.

## Estate audit — 2026-09-07

Receipt batching and replay stages exist; proposed/partial/inactive remains the accurate full-contract posture. `crates/nostr-bbs-relay-worker/src/relay_do/receipts.rs:164-180` requires the case tag but accepts an absent request event reference. Case UPDATE construction at `:509-552` does not predicate on the observed prior state, and batch validation checks statement success rather than affected rows. The foreign key on decisions may reject an absent case; this audit does not claim a committed missing-case outcome.

Closeout: enforce complete request/case/operation correlation, legal guarded transitions, zero-row and concurrent-decision handling, then retain durable replay and external application evidence. Signed, relay-accepted and projection-committed are separate states from applied. CP-05/09. See the [federation audit](../../../VisionFlow/docs/estate-review/2026-09-07-federation-audit.md).

## Execution qualification — 2026-09-07

The working-tree relay now rejects a missing request case and unknown persisted state, checks event/case/request/signer/outcome agreement at apply, recognises completed receipts before planning against a terminal case, and uses INSERT OR IGNORE for request projection so redelivery cannot reopen a decided case. Decision insertion requires the observed request, legal prior state, latest decision and incomplete receipt. Subsequent case and receipt writes each depend on the preceding changed-row count; all three must affect one row. Exact-SQL tests cover races, zero-row paths, replay and rollback.

Still incomplete: operation payload binding to the originating signed request, cross-repo authority-consumer/mutation-owner receipt agreement, and live D1/restart/external application evidence. Supersession/appeal projection paths remain separate and are not certified by the ordinary-response transaction tests. A relay projection is not an external applied-operation receipt. Proposed/partial/inactive remains appropriate.

Evidence: [federation execution receipt](../../../VisionFlow/docs/estate-review/closeout/2026-09-07-execution-federation.md).

## Live signed journey and acceptance criterion — 2026-10-02

**The relay half is on the edge and was driven signed.** The forum kit deployed today (`49904f4`) carries the receipt store. The ADR-2011 M4 probe suite signed a 31402 and two 31403s against the live relay as a registered agent ([ADR-2011](ADR-2011-operator-task-properties-set-the-escalation-boundary.md), `.claude/evidence/EXP-AC-M4.live.evidence.md`). One 31403 was refused before storage (`rationale_required`). The other, `b46238b26fd409bc8f6aeba4cfbea437f617015318908d07d8bfb62989291d2b`, was stored and its projection refused. The relay's own receipt read back as `stage: projection-failed`, `applied: false`, with the refusal in `stageError` — a failed write recorded as distinct from an applied one, on the edge. That closes the 2026-09-05 gap "a signed governance journey was not driven" for the refusal path, not for the commit path. Hence `activation_status: staged`: the relay half runs live, but the contract this record proposes, which spans consumers, is not adopted.

**A defect that would have hidden the owner's decision, fixed in `a5b809e`.** `receipts::correlate` read the request id only from an `e` tag marked `request`. Every 31403 producer in the estate signs an unmarked `["e", <request id>]`; the dream engine and the client's decision chain both bind to the unmarked tag. Every decision taken in the forum UI therefore came back `Uncorrelated`: no receipt, no `broker_decisions` row, case still open, while the relay's OK said "accepted". The live table held three receipts, none of them a per-case UI decision. `correlate` now falls back to the first unmarked `e` tag. The projection SQL still requires that id to equal the case's `nostr_event_id`, so a wrong tag cannot commit. **The fix is on the edge.** dreamlab-ai-website `8ab4ab4` pins forum kit `341c5d2`, a descendant of `a5b809e`; "Deploy Cloudflare Workers" run `37015113043` succeeded on 2026-10-02 (13:45Z). Before that deploy, a decision taken in the forum UI was stored but never projected.

**What closes this record (moves `decision_status` to `accepted`).** Both of:

1. A kind-31403 signed by the owner's pubkey on a case whose `broker_cases.effective_tier` is `high` or `critical`, with a `reasoning` the owner typed (at least 20 Unicode scalars after trimming, no template).
2. That event's `governance_receipts` row at `projection-committed`, with `requestEventId` equal to the case's `nostr_event_id` and a `decisionId`, plus the matching `broker_decisions` row (`GET /api/governance/decisions?case_id=<case>`).

The event id, the case id, both reads and the commit the edge ran are recorded in a new section here and in ADR-2011's activation section. An application receipt from the mutation owner (`consumer-received` → `applied` / `not-applied`, or FR7's `applied-manually`) is not required to accept the decision. It is what moves `implementation_status` towards `complete`.

**Owner procedure — the one live high-tier 31403.**

0. *Prerequisites (not the owner's typing).* (a) The edge runs a kit at or after `a5b809e` (website kit-pin bump, then "Deploy Cloudflare Workers"). (b) A **real** high-tier case exists. None does today: the only `high` cases are the two M4 probe cases, which must not be used. Every other open case is a dream-machine `low`/`medium` case or predates migration 0006. A real one is raised by an agent declaring a genuinely irreversible or critical task, e.g. agentbox `governance_request_action` with `action_class` of a `zero-tolerance` class or `task_properties.reversibility: irreversible`. A live candidate is the outstanding release decision "Publish solid-pod-rs 1.0.0-beta.1 and yank legacy alphas" (case `agentbox-release-ops`, raised before 0006 and so untiered; crates.io still tops out at `0.5.0-alpha.10`). A crates.io publish cannot be undone. Confirm with `nostr-bbs-governance-probe --auth-api https://dreamlab-auth-api.solitary-paper-764d.workers.dev --list-cases`, which must show the case at `high`.
1. Sign in with the owner key and open `https://dreamlab-ai.com/community/governance/admin`.
2. Open the card whose tier reads **High**. The proposal is at the top; the agent's declared tier and confidence sit below the controls. Read the proposal, not the agent's framing.
3. In the box labelled "Why you are deciding this, in your own words." type your own reasons: what you checked and why you decide as you do, at least 20 characters. Do not paste the agent's text or a template. Then press **Approve**, **Reject** or **Amend**. The relay refuses an empty or shorter rationale with `rationale_required`.
4. *Recording.* Any admin signer reads `https://dreamlab-nostr-relay.solitary-paper-764d.workers.dev/api/governance/receipts?case=<case id>`, e.g. `nostr-bbs-governance-probe --get '<that URL>'`. The row with `kind: 31403`, the owner's `signerPubkey` and `stage: projection-committed` carries the `eventId`. Record it here, in ADR-2011, and as exit item 4 of the cycle (`dreamlab-cumbria/docs/planning/audit-2026-09-21/evidence/J3-vision-coherence.md`).

## Disposition — 2026-10-02

- **Suitability:** fits
- **Priority:** P1 — this cycle (Track B item 7 / TODO row CY-B7, exit item 4: one real, live, high-tier kind-31403 in the owner's own words)
- **Why:** The relay half is live: the M4 run on the edge read back a `projection-failed` receipt for a refused 31403 (section of 2026-10-02 above), and ADR-2011 is accepted/partial/live on the same run. The correlation fix `a5b809e` is now on the edge: dreamlab-ai-website `8ab4ab4` pins the kit at `341c5d2`, which contains it, and "Deploy Cloudflare Workers" on `8ab4ab4` completed successfully on 2026-10-02T13:45Z. That meets prerequisite 0(a) of the owner procedure. Prerequisite 0(b), a real case at `effective_tier` high, was not checked in this pass (unverified). Verified against forum `main` at `341c5d2`.
- **Next:** Raise one genuinely irreversible case at high tier and confirm it with `--list-cases`. The owner then signs a 31403 on it with typed rationale. The record is ready to accept once its `governance_receipts` row reads `projection-committed` with the matching `broker_decisions` row, as defined above.

## Note — 2026-12-21: one stored successor per decision

Re-verified against branch `fix/estate-audit-2026-12-20` (forum); not deployed. This note changes no header field.

A consumer following `supersedes` tags (VisionClaw) traced that the relay could store and broadcast two supersessions of one decision. The gate before storage read the target's `broker_decisions.superseded_by`, which only the projection wrote, after the `OK` and the broadcast. A supersession whose projection was refused left the mark unset, and two arriving together both passed before either was projected. Reproduced against the relay's SQLite harness (`relay_do/supersession_gate.rs`): at `3af16705` both orders left two stored successors and one projected.

What the relay does now, for a superseding 31403 (KF-41): every check the projection makes runs before storage, and a refusal is `OK false` with the projection's own token. The target's successor slot is then taken by one conditional `UPDATE ... WHERE superseded_by IS NULL` whose affected-row count decides; the loser is refused with `blocked: supersession_target_already_superseded` and never stored. The event is stored, projected, and only then acknowledged and broadcast; a projection that does not commit withdraws the stored copy and gives the slot back. So for supersessions, `OK true` now certifies `projection-committed`, not only `relay-accepted`, and `OK false` means not stored. The claim is taken before storage rather than read back after it because a stored 31403 evicts the signer's earlier 31403 with the same `d` (NIP-33), which a withdrawal cannot restore.

Still open under this record: a first-order 31403 and an appeal 31402 are still projected after the `OK`, so a first-order decision the projection refuses (for example a second decision on a decided case) is stored, broadcast and evicts its signer's earlier decision on the case; and a stored supersession evicts its signer's earlier 31403 on the case, so the relay serves the chain's history through `broker_decisions`, not through the superseded envelopes. Contract: `contracts/governance/v1/supersession-vectors.json`.


## Note — 2026-12-21: first-order decisions and appeals are checked and projected before storage

Re-verified against branch `fix/estate-audit-2026-12-20` (forum); not deployed. This note changes no header field.

The note above left two forms on the old order. Both now follow the supersession's rule: every check the projection makes runs before storage, `OK false` means not stored, and the event is projected before it is acknowledged and broadcast.

**First-order 31403 (no `supersedes` tag; KF-42).** At `9bc816f7` a decision on an already-decided case was stored and broadcast, and, because a 31403 is addressable by `(kind, pubkey, d)` and `d` is the case, it deleted its signer's earlier 31403 on the case: the decision in force, whose row survived. Two decisions racing on an open case were both stored, one projected. Now `relay_do/decision_gate.rs` runs, before storage, the binding (unchanged), the core rule `nostr_bbs_core::governance::first_order_decision_refusal` and the projection's own `plan_action_response`. The checks the projection makes, and where each now runs:

| Projection check | Token | Before storage at |
|---|---|---|
| case named by `d` exists | `blocked: decision_case_missing` | handler binding gate; `decision_gate::admit` |
| decision cites the request the case holds | `blocked: decision_cites_no_request`, `blocked: decision_request_not_case_request` | handler binding gate; `decision_gate::admit` |
| case open to a decision (`open`, `under_review`, `reopened`) | `blocked: case_already_decided`, `blocked: case_state_unknown` | `first_order_decision_refusal` (new) |
| recognised outcome | `blocked: decision_outcome_malformed` | `first_order_decision_refusal` (new) |
| a `system:` decider never closes a `high`/`critical` case | `blocked: decision_human_required` | `first_order_decision_refusal` (new) |
| FR2.2 rationale on a consequential case | the rationale reasons, unchanged | handler, unchanged |
| no self-review | `blocked: self_review` | `first_order_decision_refusal` via the case aggregate (new) |
| `amend` has a diff, `delegate` a delegatee | `blocked: decision_outcome_incomplete` | as above (new) |
| forward share move on `contributor_mesh_share` | `blocked: decision_share_transition_rejected` | as above (new) |
| case still in the planned state, holds the request, no newer decision | the loser's reason, re-derived | the projection batch, now run before the store |

No schema change: the projection batch (`PROJECTION_DECISION_SQL` and the case update conditional on it) is itself the claim. It already wrote only while the case was in the state the plan saw with no newer decision, and D1 runs a batch as one transaction; it now runs before the store, so of two racing decisions exactly one changes a row, and the loser is re-checked and refused with the sequential loser's reason (`blocked: case_already_decided`) without being stored. A store that fails undoes the projection (`DECISION_UNDO_*_SQL`, all or nothing, guarded so a decision something has since built on is never taken back). A repeat of a projected decision is recognised by its committed receipt and acknowledged. A delegation (FR6.2) is recorded only once its decision is stored.

**Appeals (31402 with an `appeal` tag; KF-43).** Standing, the cited decision and the case state ran after the `OK`, so a refused appeal was stored and broadcast. `relay_do/appeal_gate.rs` now runs `nostr_bbs_core::governance::appeal_refusal` and `plan_appeal` before storage (`blocked: appeal_no_standing`, `appeal_target_missing`, `appeal_target_mismatch`, `case_not_appealable:<state>`, `case_missing`), reopens the case before the store (the loser of two appeals gets `blocked: case_not_appealable:reopened`) and undoes the reopening if the store fails.

So for every governance form the relay projects, `OK true` now certifies `projection-committed`. What the ordering costs: for a few milliseconds a receipt can read `projection-committed` before the envelope is stored; an isolate lost between the batch and the store leaves a projected decision with no stored envelope until the same signed event is sent again (`admit` recognises it and stores it). Signed history: a 31403 still replaces its signer's earlier 31403 on the case, so an appealed decision's envelope is replaced when the same signer decides the reopened case, and a superseded one when its signer supersedes it; the decision in force is never replaced, and `broker_decisions` (served by `GET /api/governance/decisions`) keeps the whole chain, with full event ids in `GET /api/governance/receipts`. A kind-5 deletion can still remove any 31403 or 31402 envelope, including the one in force (KF-44). Contracts: `contracts/governance/v1/first-order-decision-vectors.json`, `appeal-vectors.json`.

What a publisher will notice: a second first-order decision on a decided case is refused, including an admin flipping a kanban approval to a rejection (the kanban gate reads the latest stored admin 31403, so before this the flip took effect while the projection refused it; it now has to be a supersession, which the kanban gate does not read, so a kanban approval can no longer be withdrawn once given); and a delegated reviewer's decision on a `delegated` case is refused with `blocked: case_already_decided`, because `delegated` is terminal and that decision never projected (KF-45, needs a ruling).

## Note (2026-12-21, latest): governance envelopes and deletion (KF-44); delegation (KF-45); open choices

Recorded on branch `fix/estate-audit-2026-12-20`; the text above is unchanged. Both built items were the coordinator's
recommendations, applied under the owner's general instruction of 2026-12-21; the owner did not rule on them in their own
words and may reverse either.

- **Built, `4a5bcd38` (clippy fix `5cac6481`):** a kind-5 that names, by `e` id or by a 31402/31403 `a` address (versions
  up to its `created_at`), a governance event the relay has projected (a 31402 a case holds, a 31403 with a decision row,
  an appeal whose receipt was projected) is refused whole, for every signer, before it is stored:
  `blocked: governance_event_protected`. Kinds 31400, 31401, 31404 and 31405 have no projection row and may still be
  deleted. No schema change. Tests in `relay_do/governance_deletion.rs`. Can a 31402/31403 still be stored without being
  projected? Not by the current gates for requests, decisions, supersessions or appeals (each projects before its `OK`);
  what remains are events stored before this branch (for example kanban decisions with a random `d`, KF-37), and the
  narrow windows already recorded under KF-41 and KF-42 (an isolate lost between the claim and the store).
- **Built, `0731f75e`:** a signer's newer 31403 on a case still replaces their older envelope (replaceable semantics
  unchanged), and so can a NIP-40 `expiration` tag, which the relay's expiry sweep honours for any kind. The decision rows
  did not keep the signature. Now the projection writes the full signed event into `broker_decisions.signed_event`
  (migration `0021_decision_signed_event.sql` and `ensure_schema`) and `GET /api/governance/decisions` serves it as
  `signed_event`, so a chain is verifiable from the API alone (test
  `a_chain_of_three_supersessions_is_verifiable_from_the_api_response_alone`). Rows written before it are `null` and stay
  so.
- **Not built, open for the owner (KF-45): what delegation is for.** A `delegate` outcome moves a case to `delegated`,
  which the aggregate treats as terminal, so the delegatee's own 31403 is refused with `blocked: case_already_decided`.
  Options: (a) make `delegated` non-terminal for the named delegatee only (their decision is the case's next first-order
  decision); (b) treat delegation as a reopen addressed to the delegatee (the case returns to `reopened` with
  `assigned_to` set); (c) keep delegation as a recorded hand-off only and have the delegatee act by supersession, which
  needs a role rank above the delegator; (d) retire the `delegate` outcome. The pinning test was not written in this pass
  (the pass was stopped at the owner's request before that item began); it belongs in `relay_do/decision_gate.rs`, named
  `kf45_pending_owner_ruling_a_delegatees_decision_on_a_delegated_case_is_refused`.
- **Open for the owner: withdrawing a kanban approval.** An admin's approval of a kanban move now ends only by expiry
  (`KANBAN_APPROVAL_TTL_SECS`) or by a supersession, since a second first-order decision on a decided case is refused
  (KF-42) and a kind-5 of the decision is refused (KF-44). Options: (a) leave it so (supersede to withdraw); (b) let an
  admin's kind-5 of their own kanban approval through, as kanban cases are not shared facts; (c) a dedicated withdrawal
  outcome that the KF-36 gate reads as spent.

Header fields are unchanged; nothing is deployed.

## Note (2026-12-21, after review r13): governance evidence, and every way out of the store

Recorded on branch `fix/estate-audit-2026-12-20`; the text above is unchanged and no header field changes. Nothing is
deployed. An independent review on 21 December 2026 (review r13) found that the previous passes
protected two exits (kind-5, and validation before storage) and left others. Every choice below that the review left open
is the coordinator's recommendation, applied under the owner's general instruction of 2026-12-21 ("keep pushing on, follow
your own recommendations and re-engineer around the design toward best utility"); the owner did not make any of them in
their own words and may reverse each.

**The principle every change in this pass is held to.** A governance event that has taken effect is evidence: a 31402 a
case holds, a 31403 with a decision row (a first-order decision or a supersession), and an admitted appeal. Its signed form
must remain recoverable and verifiable for as long as its effect stands, whatever path tries to remove it, and whatever
fails between the steps that record it. One SQL predicate now defines "taken effect" for every path that needs it
(`governance_projected!` / `governance_taken_effect!` in `crates/nostr-bbs-relay-worker/src/lib.rs`).

**Every exit from the relay's store, and the rule now.** The test
`exits_table_every_way_out_of_the_store_leaves_evidence_in_force` (`relay_do/governance_evidence_tests.rs`) runs each
row against a fixture holding one of each kind of evidence.

| # | Exit | Could it remove or hide evidence in force before this pass? | Rule now |
|---|---|---|---|
| 1 | kind-5 by `e` | No for a stored event (KF-44); yes for a decision whose envelope was never stored (an orphan, R13-4), and a non-canonical id (upper case, whitespace) passed the gate and could still be folded by a client | Refused whole, for every signer, when any named id has taken effect, stored or not (decision row's kept event, held case, projected receipt); a kind-5 naming a non-canonical id is refused `invalid: deletion_target_malformed` |
| 2 | kind-5 by `a` | Yes: the gate read the kind as an integer and the deleter as a decimal, so `31403.0` deleted the decision in force (R13-1) | One parser for a coordinate (`nostr_bbs_core::coordinate`), used by the gate, the deleter, the kanban gate, panel resolution, kanban and panel-address parsing, and the tombstone backfill; a non-canonical coordinate refuses the kind-5; an address whose decision row or held request is not stored is protected |
| 3 | NIP-09 tombstones | Written by the exits in rows 1, 2, 10 and 14 | They follow those rows' rules (the purge no longer tombstones evidence). A tombstone does not stop the envelope repair |
| 4 | Addressable replacement of a 31402 | Yes: a re-post racing a decision, or an appeal whose `d` was another case's id, pruned the held request (R13-6) | The store of a 31402 never prunes a 31402 that has taken effect (`REQUEST_PRUNE_SQL`); a re-post its case takes prunes the replaced request after the projection; an appeal whose `d` is a case id is refused (`blocked: appeal_d_names_a_case`) |
| 5 | Addressable replacement of a 31403 by its signer's newer 31403 on the case | Yes, by design | Kept, by design (the protocol; a newer decision on the case is a supersession or a post-appeal decision): the decision row keeps the signed event (`signed_event`), the decisions API serves it, and the envelope repair never restores a replaced envelope |
| 6 | Plain replaceable kinds (0, 3, 10000-19999) | Not governance kinds | Unchanged |
| 7 | NIP-40 expiry, cron sweep | Yes (R13-3) | Never a governance event that has taken effect, in the candidate query and in the delete statement |
| 8 | NIP-40 expiry, read-time filter | Yes (R13-3) | Served for as long as it has taken effect (one lookup per page; a failed lookup serves it) |
| 9 | Retention windows (cron) | No: kinds 30000-39999 are kept indefinitely | Unchanged; the delete carries the same guard |
| 10 | Moderator's report "delete" | Yes, and the decisions API kept serving the content (R13-8) | An operator act, not blocked. For a decision with a decision row the row keeps a redacted record (binding fields, `sig`, `content_sha256`, who, when, route; no content) and its `reasoning` is cleared; the API serves `signed_event: null` and `envelope_removed`; the repair never restores it. A held request or admitted appeal goes with no copy, and the reply says so |
| 11 | Moderator "hide" and the three-report auto-hide | No: they write `hidden_events`, which the REQ path does not read | Unchanged |
| 12 | Sealed-envelope purge (kind 42), recipient gift-wrap deletion (kind 1059) | Other kinds only | Unchanged |
| 13 | Admin database reset (`POST /api/admin/reset-db`) | Yes, silently | An operator act, not blocked; it reports `governance_envelopes_removed` and `decision_envelopes_restorable`. The governance tables are not reset, so the envelope repair restores decision envelopes from their rows; requests and appeals are not restorable |
| 14 | Admin user purge with `delete_events` | Yes, silently | Skips the user's governance events that have taken effect (neither deleted nor tombstoned) and reports `governance_events_kept`; a failed delete now reports `events_purged: false` |
| 15 | Request withdraw (case did not take it) | Yes, if the case upsert committed but reported an error | Refused while a case holds the request (same statement) |
| 16 | Supersession withdraw | Yes (R13-2) | Refused while the supersession has a decision row (same statement); also run, guarded, when the store reported failure |
| 17 | Supersession slot release | Could free a slot while the successor was stored | Refused while the successor is stored |
| 18 | Decision undo | Yes, after a store that committed but reported failure (R13-4's double failure) | Refused while the decision is stored |
| 19 | Appeal undo | Yes: could take back a later, acknowledged appeal (R13-5) | Bound to this appeal's reopening time and cited decision, and refused while the appeal is stored |
| 20 | Kanban claim release | Not evidence | Refused while the card event is stored (same statement) |
| 21 | Offline operator tools (`nostr-bbs-bulk-import`, `nostr-bbs-zone-migrate`) | The bulk import prunes replaced addressable versions of what it imports and its reset deletes what it imported; zone-migrate touches kind 42 only | Not changed in this pass; neither is meant to be run over governance kinds |

**What was built, by finding.** R13-1 `e47ef308` (fixes `df4b9f2f`, `e861f68e`); the undo audit and R13-2 `f1e5db19`;
R13-3 `8b2820cf`; R13-4 `6cb84b88`; R13-5 and R13-6 `f9882bdb`; R13-7 `d01eb549`; R13-8 and rows 10, 13 and 14 of the
table `9bfceb34`; R13-9 `99dbf1a3` (see the ADR-2024 note of the same date); negative vectors `c42aaa1a`
(`contracts/governance/v1/evidence-vectors.json`); the runbook
(`docs/runbooks/applying-pending-relay-schema-changes.md`, with review r13's deploy checklist as its section 0) in the
commit after. **Schema: none changed** in this pass: no table, column, index or migration was added; migration `0021`'s
comment was corrected. New `settings` keys only: `governance_signed_event_backfill_cursor` and
`governance_signed_events_backfilled`.

- **The decision row is the durable record (R13-4).** The envelope repair (`relay_do/envelope_repair.rs`) runs from the cron
  inside the relay's Durable Object, restores the signed event of any decision row whose envelope is not stored (verified;
  younger than a minute left alone; replaced, redacted or unverifiable rows skipped) and broadcasts it once. A resend of a
  `delegate` decision records the delegation from the row. **What a subscriber can rely on:** a decision in force is
  delivered live by its own delivery, or by the repair within one cron interval (5 minutes on the DreamLab overlay) after
  its first minute; it is never deleted by a kind-5, by NIP-40, or by a replacement other than its own signer's newer
  decision on the case, and its signed form stays in the decisions API.
- **Request expiry (R13-3).** A request a case holds is exempt from NIP-40 whatever the case's state, an open, unanswered
  case included. The forum's contract for a request's lapse is the case's `stale_after` (ADR-2013: the case closes without
  a decision and keeps its request); NIP-40 on a 31402 is no part of it, and letting an open case's request expire would let
  a later decision cite a request no subscriber can fetch. For the record: VisionClaw's `vault propose` puts a 14-day
  `expiration` on every request it publishes (VisionClaw, branch `fix/golden-thread-2026-12-20`,
  `crates/vault/src/nostr.rs:136`, read only); those requests are now kept while their cases hold them. A decision's signer
  adding an `expiration` to their own decision is no longer a way to delete it later.
- **Moderation (R13-8): the choice made.** A NIP-01 id is the hash of the serialised event, content included, so without
  the content the redacted record's id and signature verify but no longer bind the fields. The choice is to accept that
  unverifiable link rather than keep the content for admins only, because the route exists so that the operator stops
  holding content it judged unlawful or abusive; anyone holding the original can check it against `content_sha256`, the id
  and the signature.
- **Purge: the choice made.** Skip and report, not a flag that removes evidence: an operator who must remove a governance
  event for its content uses the report route (row 10), one event at a time, which leaves the record above.
- **Re-posts: the choice made.** The brief asked for validate-before-store on request re-posts. An undo of the case upsert
  would need the whole prior row; instead the store itself can no longer evict a request a case holds, which closes the race
  the review traced and every other 31402 path that could evict evidence by `d`. A re-post is still stored, then projected;
  `OK false` still means not stored.
- **Not closed.** An admitted appeal whose isolate is lost between the reopening and the store has no kept copy (no
  schema change was made to keep one; a `governance_receipts.signed_event` column would close it, which needs a migration).
  It is protected from deletion by id and is completed only by its publisher's resend. Whether D1 can report an error for a
  batch that committed was not tested; every guard above is written for the case that it can.

## Note (2026-12-21, after review 17): a deliberate removal is also a fact

Recorded on branch `fix/estate-audit-2026-12-20`; the text above is unchanged and no header field changes. Nothing is
deployed. A further independent review on 21 December 2026 (review 17) reviewed the previous note's pass
(`c868e0f4..7839fc7e`) and found that the new machinery (the envelope repair, the backfill) met deliberate removal and
undid it. Each choice below that the review left open is the coordinator's recommendation; the owner may reverse it.

**The two principles every change is now held to.**

1. *Evidence stays.* A governance event that has taken effect is evidence whose signed form stays recoverable and
   verifiable while its effect stands (the previous note).
2. *A deliberate removal is also a fact the system must honour.* Nothing automatic (the envelope repair, the backfill, a
   re-broadcast) may bring back what a moderator removed or what a signer replaced. A removal is recorded where it
   happened (the decision row's removal record, the NIP-09 tombstones, the chain of decision rows), and every automatic
   path reads that record, never the absence of an `events` row.

**What review 17 found, what is fixed, and how it is tested.** Every test was written from the review's description
first and failed at `7839fc7e` (or, where it needs a new constant and so cannot compile there, fails with the old
statement substituted, as stated).

| Finding | Fix | Commit | Test |
|---|---|---|---|
| R17-1 (merge condition): a report "delete" redacted the decision row as a separate step that carried on when it failed; the repair, ignoring tombstones, then re-published the removed content | The route reads what the target is first and removes nothing (503, report left pending) if it cannot; a decision with a row is removed by one D1 batch (redaction, id and address tombstones, DELETE), each step after the redaction guarded on the row recording the removal. Independently, the repair never restores an id tombstoned under its author, an address tombstoned up to its `created_at`, a row with a removal record, or one with no `content` | `0b43fdfb` | `a_moderated_decision_is_not_republished_when_the_redaction_did_not_land`, `a_row_with_a_removal_record_or_cleared_content_is_never_restored`, `a_decision_removal_is_one_batch_that_lands_whole_or_not_at_all` |
| R17-2 (merge condition): "replaced" was read from `events`, so removing a newer decision resurrected the superseded one as the head of its address | A row is restorable only if the rows say it is its signer's decision in force on the case (no newer decision row by the same signer on the case) and no removal applies | `d6685350` | `removing_a_newer_decision_never_resurrects_the_superseded_one` |
| R17-6 (merge condition): the kind-5 rule ran in the gate; `process_deletion`'s deletes ran several awaits later, unguarded | Every deleter statement (deletes by id, by address, plain replaceable) and every tombstone it writes carries the shared predicate itself | `be0bcfc4` | `the_kind5_deleter_cannot_remove_evidence_whatever_happened_since_the_gate` (new constants; fails with the old delete substituted) |
| R17-7 (merge condition): the client read a panel coordinate leniently; supersession and appeal targets were matched by 16 characters | Every client and kit reader of a coordinate uses `nostr_bbs_core::coordinate::parse_coordinate`; a supersession or appeal target must be 64 lower-case hex (`invalid: supersession_target_malformed`, `invalid: appeal_target_malformed`) and is matched against the full id of the decision the relay holds | `b8a32807` | `client_and_relay_resolve_a_noncanonical_panel_a_tag_the_same_way`, `an_ack_bound_by_a_noncanonical_address_binds_to_nothing`, `a_supersession_target_must_be_the_full_canonical_id_of_the_decision`, `an_appeal_target_must_be_the_full_canonical_id_of_the_decision`; vectors `target-id-vectors.json` |
| R17-3: removing any link's content made VisionClaw refuse the case for ever, with a misleading reason; the removal record was not authenticated | The decisions API states each link's standing (`link_status`) and, for a removed link, a `removal` object; the removal of a decision needs the moderator's signed kind-30914 moderation action, kept in the record | `9d4ebcc6` | `a_removed_link_is_unambiguous_and_machine_readable` (auth worker); vectors `removal-vectors.json` |
| R17-4: a re-post on a reopened case pruned the request the standing decisions cite | "Taken effect" covers every request a projected decision's receipt cites | `4224a711` | `a_repost_on_a_reopened_case_never_prunes_the_request_the_decisions_cite` |
| Item 8 (residual): kanban approvals were not evidence | A kanban request or decision recorded in `kanban_move_approvals` (it admitted a card move) is evidence | `4224a711` | `a_kanban_approval_that_admitted_a_move_is_evidence` |
| R17-5: 25 rows that never verify starved the repair | A durable cursor (`settings` key `governance_envelope_repair_cursor`) pages through the candidates, newest first, wrapping when a page is short | `887cbfc3` | `rows_that_never_verify_cannot_starve_the_repair` (at `7839fc7e` it failed on a fixture error, 25 ids sharing one key; corrected, it fails with the cursor removed) |
| R17-10: a database reset re-broadcast every kept decision | A restored decision older than an hour (`REPAIR_ANNOUNCE_MAX_AGE_SECS`, by its `created_at`) is stored without a broadcast | `887cbfc3` | `after_a_reset_old_decisions_are_restored_without_a_broadcast` |
| R17-8: the backfill's page query was quadratic, and its done-marker never re-ran | The page is a range on the `events` primary key; each page's writes are one batch; once done, a run resumes when a row without its signed copy has an envelope received after it finished | `887cbfc3` | `the_backfill_page_is_keyed_on_the_event_id`, `the_backfill_resumes_for_rows_written_empty_after_it_finished` |
| R17-9: without `signed_event`, every kind-5 by `e` was refused relay-wide | The lookup by id falls back to one without the column (a decision row matched by its key) | `4224a711` | `without_the_signed_event_column_a_kind5_by_id_is_still_judged` |
| Tests that did not test their names | `undo_audit_a_supersession_slot_is_not_released_while_its_event_is_stored` now injects the failed withdraw; `an_orphan_projection_is_protected_by_id_and_by_address` now removes the receipt so only the decision-row clause can protect; `exits_table_*` row 10 now drives the failure paths | `39891af1` | the three named; each now fails under the mutation of its guard (the release's `NOT EXISTS events`, the decision-row clause, the removal DELETE's guard and the repair's tombstone clauses) |

**Schema: none changed.** No table, column, index, trigger or migration was added or altered. New `settings` key only:
`governance_envelope_repair_cursor`. The value of `governance_signed_events_backfilled` is now the unix time the backfill
finished (`1` from an earlier build reads as "finished at 1", which makes the next run check once and re-mark it).
The "taken effect" predicate now also reads `kanban_move_approvals`, a table every schema pass since migration `0015`
creates.

**The decision row key (R17-7).** Rows are keyed by `dec-` and the first 16 hex digits of the event id: a 64-bit prefix.
As a key it is not collision-proof. What happens on a collision: the second decision's projection batch fails on the
primary key, so it is refused (`error: the relay could not record the decision; retry`, and the retry fails the same way)
and nothing is overwritten (test `a_decision_id_collision_is_refused_and_overwrites_nothing`). By chance, among `n`
decisions the probability of any collision is about `n^2 / 2^65` (about 3 in 10^8 at a million decisions). By design, an
attacker must find an event whose id shares 64 bits with one chosen decision's: a second-preimage search of about 2^64
SHA-256 evaluations, affordable to someone with mining-scale hardware. Since this pass, what such a collision buys is
bounded: a supersession or appeal is matched on the full id, the repair and the backfill check the full id and the
signature, and the removal route checks the full id; what remains is that a ground event whose prefix collides with a
decision row is treated as "taken effect" by the predicate (it cannot be deleted by kind-5 or expired), and that a
legitimate decision whose prefix collides with an existing row is refused. Recorded as a residual risk; widening the key
would need a migration.

**R17-3: what a consumer receives, and the open choice.** Each entry of `GET /api/governance/decisions` now carries
`link_status`: `signed` (verify `signed_event` as before), `removed_by_moderation`, or `unavailable` (no signed copy kept:
a row from before migration `0021` that the backfill could not fill). A removed link is served as:

```json
{
  "decision_id": "dec-<16 hex>", "case_id": "<case>", "outcome": "<outcome>", "reasoning": "",
  "prior_decision_id": null, "superseded_by": null, "decided_at": 1790000060,
  "signed_event": null,
  "envelope_removed": { "id": "...", "pubkey": "...", "created_at": 1790000060, "kind": 31403, "tags": [], "sig": "...",
                        "content_sha256": "...", "removed": { "by": "<moderator>", "at": 1790002000, "route": "report-delete",
                                                              "attestation": { "...": "signed kind 30914" } } },
  "link_status": "removed_by_moderation",
  "removal": {
    "removed_at": 1790002000,
    "removed_by": "<moderator pubkey, 64 hex>",
    "route": "report-delete",
    "attestation": { "id": "...", "pubkey": "<moderator>", "created_at": 1790002000, "kind": 30914,
                     "tags": [["d", "remove-content:<event id>"], ["e", "<event id>"], ["p", "<decision signer>"],
                              ["action", "remove-content"]],
                     "content": "<the moderator's reason>", "sig": "..." },
    "bound": { "id": "<event id>", "kind": 31403, "pubkey": "<decision signer>", "created_at": 1790000060,
               "tags": [["d", "<case>"], ["e", "<request id>"]], "sig": "...", "content_sha256": "<64 hex>" }
  }
}
```

`attestation` is `null` for a removal recorded before this pass (none on the live database: the route has not been
deployed from this branch). The relay refuses to remove a decision's content without an attestation signed by the
moderator who asks (NIP-98 key), naming the event, with `action = remove-content`, signed within 600 seconds; the
reasons are in `removal-vectors.json`. Kind 30914 is the forum's existing "moderation action" kind
(`nostr_bbs_core::moderation_events::KIND_MODERATION_ACTION`, admin-signed); no kind was invented. The forum's own admin
page does not build the attestation (and, separately, the admin page's resolve request does not match the route's body:
it sends `action`, not `resolution`, a defect older than this branch and not fixed here); an operator builds it with
`nostr_bbs_core::moderation_events::build_removal_attestation` and signs it with the moderator's key.

For the VisionClaw engineer (`src/services/acsp/forum_confirmation.rs`, which already depends on `nostr-bbs-core`):

1. Read `link_status` first. On `removed_by_moderation`, do not fall back to the relay by id (the relay deleted the
   event; the fallback can only fail), and do not report "written before forum commit 0731f75e": give the reason
   "the forum's moderation removed this decision's content; operator action needed".
2. Verify what can be verified: `removal.attestation` with
   `nostr_bbs_core::moderation_events::removal_attestation_refusal(att, removal.removed_by, removal.bound.id, att.created_at)`
   (or an equivalent check: signature, kind 30914, `action = remove-content`, `e = bound.id`), that `att.pubkey` is a
   moderator VisionClaw trusts, that `bound.id` gives the row's `decision_id`, and that `bound.tags`' `d` is the case.
3. Then one of two policies, **which is the owner's decision and is open**:
   - (a) *Never apply.* Treat a removed link as unknown and never apply the case: the safe default, and what VisionClaw
     does today, with an honest reason. A moderator can then block application of a case but cannot change its outcome.
   - (b) *Accept an attested gap.* Accept a chain with a moderator-attested removed link when every later link verifies
     and the next link's `supersedes` tag names `bound.id`, so that a later signed decision vouches for the removed one's
     place in the chain. This cannot apply when the removed link is the decision in force (its outcome is not
     verifiable without its content), so a removal of the head still blocks the case.
   The coordinator recommends (a) until the owner rules.

**Behaviour changes an operator or member will notice.** A report "delete" of a decision needs `moderation_action` in
the body, or is refused with `400` and nothing removed; a delete whose target cannot be read is refused with `503` and
the report stays pending (it was resolved before the action ran; it is now resolved after). A decision older than an hour
restored by the repair is not broadcast; subscribers see it on their next REQ. A supersession or appeal naming its target
by anything but the full lower-case id is refused before storage. A client shows the panel the relay binds when a
request's `a` tag is not canonical. A kanban approval that admitted a move can no longer be deleted by kind-5, expired by
NIP-40 or purged (the ADR-2035 note of the same date). A request a projected decision cites can no longer be pruned or
deleted.

**Not closed, or not tested here.** Real D1 was not run: that a D1 `batch` is one transaction across these four
statements (redaction, two tombstones, DELETE) is Cloudflare's documented behaviour and is modelled in the SQLite
harness, not observed; the cron's call into the Durable Object (`repair_envelopes_via_relay`) and the `settings` cursor
on D1 were not exercised; the wasm32 build of the workers was not built here. A decision row projected before receipts
existed binds its request only through the case, so a request such a row cites is evidence only while its case holds it.
The removal of a held request or admitted appeal by a moderator still keeps no copy (unchanged). Requests are still not
restorable after a database reset.

## Note (2026-12-21, after an independent review the same day): a removal stays removed

Recorded on branch `fix/estate-audit-2026-12-20`; the text above is unchanged and no header field changes. Nothing is
deployed. An independent review of the previous note's pass found that a moderator's removal could still be undone or
misreported in four ways, and that no shipped tool could perform one. What is fixed, and how each is tested (every test
failed at `d4702f65`, or, where it needs a new function, failed there with the old statement substituted):

| Finding | Fix | Commit | Test |
|---|---|---|---|
| A removed decision whose envelope was not stored (an orphan) got no tombstone, because both removal tombstones selected from `events`; a resend was admitted as a repeat and stored; a database reset emptied the tombstones of every earlier removal | The removal batch writes both tombstones from the decision row's removal record (id, signer, kind 31403, the case `d`, `created_at`). Every 31403 is refused at ingest, before storage and before every other gate, when its row records a removal (`blocked: decision_removed_by_moderation`), whatever the tombstones hold. Either alone suffices | `9b20dc90` | `removing_an_orphan_decision_tombstones_it_and_refuses_its_resend`; `a_removed_decision_resent_after_a_reset_is_refused` |
| A spent kanban approval from before kanban approvals joined their case (no decision row) was planned as a decision, matched nothing, and the report was closed; and whenever the redaction matched nothing the route answered `200` | The plan checks the decision row; such an approval needs the same attestation and is tombstoned and deleted (`kanban_move_approvals` has no column for a removal record, so the attestation is kept in the audit row's `admin_log.new_value`); a removal that removed nothing answers `409` `nothing_removed` and leaves the report pending | `b668d8ed` | `a_spent_legacy_kanban_approval_is_removable_with_an_attestation`; `a_report_delete_that_removed_nothing_is_not_a_success` |
| A signer's kind-5 tombstone written before its decision took effect left the decision unrestorable; two moderators' removals overwrote each other | The repair ignores an id tombstone written no later than the relay accepted the decision. The redaction skips a row that records a removal, and the rest of the batch acts only on the record this batch wrote; the route answers `alreadyRemoved` | `d40270d5` | `a_kind5_tombstone_written_before_the_decision_took_effect_does_not_block_its_repair`; `a_second_removal_of_the_same_decision_changes_nothing`; `a_second_delete_is_acknowledged_as_already_removed` |
| No shipped tool could build the attestation; the client's report page could not list or resolve any report (older than this branch) | The page uses the route's request and response shapes and signs the attestation with the session signer | `12e66054` | the four `admin::reports::tests` |

**Schema: none changed.** No table, column, index, trigger or migration was added or altered; no `settings` key is new.

**What the first principle now means at ingest.** A removal record in a decision row is a refusal of that very event for
as long as the row exists. The kind-5 tombstone statements already carried the "has not taken effect" condition; the
residual was a tombstone written before the effect, which that condition cannot see, so it is handled where the
tombstone is read (the repair). An address tombstone records no write time and still always stands, and a resend of a
decision with such a pre-effect id tombstone is still refused (the repair makes it unnecessary).

**Still open or known.** What a consumer may do with a moderator-attested removed link stays the owner's choice
(unchanged). The redaction accepting a row with no kept copy by its 64-bit key alone is recorded as KF-55, unchanged.
A removed kanban approval of the legacy kind has no decision row, so after a database reset (which empties its
tombstones) it could be sent again and stored; it would not take effect again (its approval is spent). Not run on D1 or
Cloudflare; the client page was not run in a browser.

## Note (2026-12-21, delegation pinned): KF-45

The test this record asked for exists: `relay_do/decision_gate.rs`,
`kf45_pending_owner_ruling_a_delegatees_decision_on_a_delegated_case_is_refused`. It pins today's behaviour: after an
admin's `delegate` decision the reviewer gate admits the delegatee for that case, and their decision, approving or
rejecting, is refused before storage with `blocked: case_already_decided`, leaving no event, no receipt and no decision
row, and the case still `delegated` with the hand-over as its only decision. Behaviour is unchanged. What delegation is
for, options (a) to (d) above, is still the owner's to decide; whichever is chosen will change this test on purpose.
