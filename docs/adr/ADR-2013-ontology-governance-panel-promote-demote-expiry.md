---
id: ADR-2013
title: The ontology-governance panel activates Promote, adds Demote, and expires proposals rather than re-surfacing them forever
date: 2026-09-22
decision_status: accepted
implementation_status: complete
activation_status: staged
supersedes: []
superseded_by: []
verified_commit: 64589c7af98571329499fde936d5a829c43fcd4e
verified_paths: [scripts/e2e-ontology-promotion.sh, crates/nostr-bbs-core/src/ontology_governance.rs, crates/nostr-bbs-relay-worker/src/cron.rs, crates/nostr-bbs-relay-worker/src/relay_do/receipts.rs, crates/nostr-bbs-relay-worker/src/relay_do/nip_handlers.rs]
owner: jjohare
review_trigger: `scripts/e2e-ontology-promotion.sh` passing in stub mode and with `E2E_REAL_VAULT=1`; an operator publishing the `ontology-governance` 31400 on the production relay (the activation step); the first real 31402 raised against that panel
repo: nostr-rust-forum
evidence_class: source+test
acceptance_boundary: scripts/e2e-ontology-promotion.sh at 64589c7 passes 30/30 in stub mode and 100/100 with the real vault 0.1.0 and ontomark 0.7.0 on a scratch corpus. The ledger was a local recording stub (no real Loom ledger run) and nothing was published to a relay; the ontology-governance 31400 is unpublished, so activation stays staged
---

# ADR-2013 — The ontology-governance panel activates Promote, adds Demote, and expires proposals rather than re-surfacing them forever

> Owner decision, 2 January 2027: accepted in principle. Activation stays staged until `scripts/e2e-ontology-promotion.sh` is brought up to date with the current agent runtime and the panel is published on the production relay.

## Context

`DecisionOutcome::Promote { pattern_id }` has existed since the broker aggregate was written and has never had a producer or a consumer: the 31403 projection published only `{action, reasoning}`, so nothing wrote a `pattern_id` and nothing read one (`docs/prd/prd-gap-close-forum.md:77`). VisionFlow `PRD-sovereign-corpus` §3.3 gives it its first real consumer — a human-signed corpus promotion — and that consumer addresses its subject by OKF `resource` IRI, not by a pattern id. The same PRD requires the inverse (`Demote`), requires schema-level proposals to be floored at tier `High` (§2 Q7), and requires a 14-day `stale_after` on every `PatchProposal` after which the proposal is no longer safe to apply because the corpus has moved on beneath it. [ADR-2011](ADR-2011-operator-task-properties-set-the-escalation-boundary.md) already supplies the tiering machinery and an `expired` side receipt that nothing yet writes; [ADR-2010](ADR-2010-durable-governance-outcome-receipts.md) supplies the ladder.

## Decision

1. **`Promote` carries an IRI.** `DecisionOutcome::Promote { iri: String }`, and the new `DecisionOutcome::Demote { iri: String }` beside it. This is not a rename of a value anyone held — `pattern_id` had no writer and no reader — so there is no migration and no compatibility alias. Both outcomes carry the IRI **redundantly** with the 31402's `context_url` tag, deliberately: the signed human decision must name its subject inside its own signed bytes, so the apply path cannot be pointed at a different page by a later edit to the request. A `promote` or `demote` body with no `iri` does not parse and is refused rather than parked. `Promote` reaches `CaseState::Promoted` as it always did; `Demote` reaches `CaseState::Decided` and gets no state of its own, because nothing branches on one — the outcome in `broker_decisions.outcome` is what the apply path reads.

2. **The `ontology-governance` panel is a named profile, not a new protocol.** `nostr_bbs_core::ontology_governance` holds one 31400 `PanelDefinition` (`d = ontology-governance`), three request tags (`context_url`, `digest`, `level`), and nothing else. The panel's operator declaration is `verifiability: partial`, `reversibility: reversible`, `stakes: significant`, and `max_pending_hours: 336` — fourteen days, matching the `stale_after` a `PatchProposal` carries, so the escalate-on-age receipt and the expiry sweep land at the same moment rather than a day either side of it. Its actions are `promote | demote | reject`; there is deliberately no `approve`, because a bare approval carries no subject for the apply path to act on.

3. **A schema-level proposal is floored at `High` by a *property*, not by a tier.** `level: schema` or `level: demotion` contributes `stakes: critical` to the ADR-2011 merge, whose `tier_floor()` is `High`. Declaring a tier directly would be an agent setting its own boundary — precisely what the tightening-only merge exists to prevent — whereas a property is merged with `max()` and can only ever raise it. It also puts the *reason* in `broker_cases.tp_stakes`, so a reviewer sees why a case is `High` rather than only that it is. An unrecognised or absent `level` falls back to `content`, the loosest, for the reason `Verifiability::parse` falls back to the loosest: a misspelling loses this profile's extra floor and keeps the panel's, rather than escaping oversight. Combined with ADR-2011 §4, this is what reserves every corpus schema write for a person: a reasoner stamping `system:whelk-gate` cannot resolve the case however well its gate ran.

4. **Expiry closes a case; ageing does not.** A 31402 carrying a `level` tag has its `PatchProposal`'s `stale_after` copied onto `broker_cases.stale_after` at projection time (migration 0007, mirrored in `ensure_schema()`), and a new `expire_stale_proposals` cron sweep closes every still-pending case past it — `CaseState::Closed`, **without a decision**, with an `expired` side receipt saying why and no `broker_decisions` row, because nobody decided anything. This is a different sweep from `escalate_stale_cases` and deliberately so: ageing answers "nobody has looked at this yet" and leaves the case open so somebody still can; expiry answers "this diff no longer describes the page" and must stop the apply. Both receipts routinely land on the same case, in that order, and the history then reads "surfaced, then expired unattended", which is the true story. The receipt is written **before** the close, so a partial failure leaves a visibly-wrong pending case that the next tick retries, rather than a silently-closed case with nothing saying why.

5. **A `stale_after` is only honoured on a request that declared a `level`.** Reading it off any 31402 would let an unrelated agent give its own case a self-serving deadline. An unreadable `stale_after` yields `None` and leaves the case out of the sweep entirely — it still ages, so it is not lost, but it is never closed on a guess.

## Consequences

- The ontology promotion loop is wired end to end and testable without a corpus: `scripts/e2e-ontology-promotion.sh` signs real 31402/31403 events, asserts the `High` floor, runs the relay's own projection and expiry SQL against SQLite loaded from this repository's migrations, and drives agentbox's apply path against a stub `vault`.
- `nostr-bbs-core` gains an RFC 3339 parser (`ontology_governance::parse_rfc3339_utc`). It exists because the crate compiles to `wasm32-unknown-unknown` for the relay worker and carries no calendar dependency; it is deliberately narrow (the profile `vault propose` and `Date#toISOString` emit), refuses anything else rather than guessing, and is tested against offsets, fractional seconds and leap years. A guessed expiry closes a case a human was still reading.
- A published `nostr-bbs-core` gains a new public module and a **breaking** change to `DecisionOutcome`. The crate is `1.0.0-beta.11`; the variant had no users, but the enum is `pub` and the next release note must say so.
- `Demote` is the only decision that may be raised about an already-stable subject. Nothing in this ADR enforces that — the proposer does, by only raising a demotion against a `status: stable` page. Making it a relay rule would require the relay to read the corpus, which it must not.
- The panel is **staged, not live**: the 31400 is defined in code and no operator has published it. Until one does, no 31402 resolves to it and every ontology proposal falls back to its own declaration and the relay's advertised default. Publishing it is the activation step.

## Verification

`implementation_status: partial` — the forum's half is complete and green; the apply path it hands to is agentbox's (ADR-2109) and the corpus it writes to is WS-C's `vault`, which does not exist yet.

At `verified_commit`:

- `cargo test -p nostr-bbs-core --lib` — 413 pre-existing + 14 new `ontology_governance` tests pass. They cover the `High` floor for `schema`/`demotion`, `content` contributing no floor, the loosest-fallback on an unrecognised `level`, the panel's actions and deadline, `stale_after` parsing including the refusals, and the strict-inequality expiry predicate. `the_panel_alone_does_not_floor_a_content_case_at_high` is the falsification target: if the panel itself declared `Critical`, the `level` rule would be untestable theatre.
- `cargo test -p nostr-bbs-relay-worker --lib` — 306 pass, including 10 new `ontology_governance_boundary_tests`: the floor surviving an agent's `risk-tier: low`, a content proposal *not* being floored, `stale_after` ignored on a request with no `level`, `promote`/`demote` projecting with the signed IRI as `outcome_detail`, a subjectless `promote` refused, and `a_reasoner_may_not_promote_a_schema_level_page`.
- `cargo clippy -p nostr-bbs-core -p nostr-bbs-relay-worker --all-targets` — no warnings. `cargo fmt --all` clean.
- `scripts/e2e-ontology-promotion.sh` — 29 assertions, exit 0, including the expiry sweep closing the past-due fixture with an `expired` receipt and **zero** `broker_decisions` rows, the promoted case *not* being swept, and the sweep's idempotency.
- Migration 0007 and its `ensure_schema()` mirror both add `broker_cases.stale_after`; the e2e loads every migration in `wrangler` order, so a column added to one and not the other fails there.

## Close-out 2026-10-30

No status change; `review_trigger` restated because its first clause has fired: a `vault` binary exists (`vault --version` → `vault 0.1.0`, `/nix/store/83ilg82h5ar8vvnqqzysamvxc08iycxq-vault-0.1.0/bin/vault`). Executed at `a7e89dd`:

- `E2E_REAL_VAULT=1 E2E_VAULT_BIN=<that path> bash scripts/e2e-ontology-promotion.sh`: 45 passed, 33 failed. First failure: `content: PatchProposal names level, IRI and page`, expected page `Test E2E Promotion`, got `pages/Test E2E Promotion`. Whether this is a vault version difference or unfinished apply-path work is not established; the script's default binary (`~/workspace/project/target/release/vault`) does not execute in this container (`required file not found`).
- `bash scripts/e2e-ontology-promotion.sh` (stub mode): 9 passed, 10 failed. Step 3 stops with `sqlite3.OperationalError: no such column: d_tag`. Cause, reproduced: the script pre-creates an `events` shim without `d_tag`, so migration `0009_events.sql` (`66ca8d8`, 2026-10-12) skips its `CREATE TABLE IF NOT EXISTS events` and its `idx_events_replaceable (kind, pubkey, d_tag)` index fails. This is a defect in the test harness's shim, not in the relay migrations.

The record stays accepted / partial / staged. Activation remains an operator publishing the 31400.

## Close-out 2026-10-31

Status moves to `accepted / complete / staged`. The forum's half was always green; what blocked completion was the end-to-end script, which had drifted from agentbox. It is now green in both modes at `64589c7` (commits `a0f33f4`, `64589c7`). Activation stays `staged`: the operator still has to publish the `ontology-governance` 31400, and nothing here published to a relay (every `vault propose` is `--dry-run`; the ledger is a local recording stub, with `LOOM_FACADE_URL` pinned to it so the live Loom is never reached).

**Why the 2026-10-30 failures were not the ADR-2109 verb problem.** The 33 real-mode failures and the 9/19 stub run had four harness causes, none a rejected verb (`grep -r "unrecognized subcommand"` over the kept artefacts returned nothing):

1. The `events` shim lacked `d_tag`/`received_at`, so migration `0009_events.sql`'s `idx_events_replaceable` failed. The shim now carries both columns.
2. agentbox now refuses every ontology write without a signer roster (`AGENTBOX_FORUM_GOVERNANCE_SIGNERS`) and refuses a promote whose 31402 it cannot look up (`_ontologyDeps.fetchRequest`). The drivers now seat the human and supply the stored request.
3. Corpus verbs moved to `ontomark` (agentbox `2d49681bf`) and the corpus layout is flat (`knowledge/<id>.md`). The script installs counting wrappers for both binaries, seeds the flat layout and validates with `ontomark`.
4. `commitPage` commits each governed write, so the drivers reset to the seed SHA and judge "written" by diff against it.

**One contract change, asserted rather than loosened.** The fixture's 31402 is a diff-bearing amend, so a human Promote is `ontomark apply <proposal.json>` (agentbox `afc8a0ed6`), not a status `edit`. Stub mode now asserts the `apply` argv (`docs=1`, the `verified+=` attestation as a YAML flow mapping, no `status=` edit). Real mode's "re-promote re-attests" case no longer holds for an amend: the replay is refused `STALE` (hunk 1 expects `status: draft`), the page is unchanged and the ledger holds four entries, not five. The replay is byte-checked: page sha256 and repo HEAD are asserted unchanged. A diff-less promote still re-attests: agentbox's `ontology-apply.test.js` covers the handler logic with a stub binary, and the real-binary path was probed separately on 2026-10-31 (reviewer R2: `ontomark 0.7.0 edit --set status=stable --set 'verified+=…' --expect docs=1,blocks=2` exit 0, then a second attestation at `blocks=1` exit 0). This script no longer exercises it.

Executed (fixture binaries: `vault 0.1.0`, `ontomark 0.7.0`, scratch corpus copied from `visionGraph`'s vocabulary and manifest, read only):

- `bash scripts/e2e-ontology-promotion.sh` → 30 passed, 0 failed.
- `E2E_REAL_VAULT=1 E2E_LEDGER=stub E2E_VAULT_BIN=$(command -v vault) bash scripts/e2e-ontology-promotion.sh` → 100 passed, 0 failed.
- Real Loom ledger (`E2E_LEDGER=loom`) was not run: no `loom-facade` build in this container, so the stub ledger stood in. The attest HTTP contract is held by agentbox ADR-2109.

## Note 2026-12-21: a decision signed after expiry is refused

Decision 4 says expiry "must stop the apply". It did not, for the length of a cron interval: only the sweep read
`stale_after`, so a decision signed after the expiry and received before the sweep closed the case was taken and
projected like any other. The relay now refuses it. In source and tested; not deployed.

- **Rule** (`nostr_bbs_core::governance::expired_proposal_refusal`). The event's own signed `created_at` is compared with
  the case's `stale_after`, by the predicate the sweep uses: later is late, the expiry second itself is in time. Late
  events are refused before storage with `blocked: proposal_expired`.
- **First-order decisions:** refused whatever the outcome. The case closes without a decision, as decision 4 says.
- **Supersessions:** refused unless the outcome is `reject`. Anything else would be a late decision under another name;
  rejecting must stay possible, or a wrong promotion could no longer be taken back once its proposal had aged out.
- **Appeals:** refused. The reopened case could take no decision, and the sweep would close it. An appeal signed in time
  still reopens the case; if nobody decides it before the expiry, the sweep closes it as before.
- **Clock skew.** The signer's clock decides and no tolerance is added. A fast clock can cost a signer the last seconds. A
  back-dated decision is taken while the case is still open: `created_at` is the signer's word, and the relay's own check
  is only that it lies within seven days. The sweep, every five minutes on the relay's clock, ends that window. Comparing
  the relay's clock instead would refuse a decision signed in time and delivered late, which the record does not ask for.
- **Decisions already stored.** Some may have been taken late; no live database was read. They are not deleted or
  changed: they stay in force, a repeat is acknowledged, and the envelope repair restores them, because the decision row
  is the record. `GET /api/governance/decisions` now marks them (`proposal_stale_after`, `signed_after_expiry`), and
  `scripts/sql/decisions-signed-after-expiry.sql` lists them, read-only. One in force whose outcome is not `reject` can be
  taken back with a supersession that rejects. Whether to do that is the owner's decision, case by case.
- **Contract.** `contracts/governance/v1/expired-proposal-vectors.json`. A consumer that applies decisions must make the
  comparison itself, since a relay may hold late decisions from before this rule.
- **Still open.** An expiry exists only on a request that carries a `level` tag (decision 5), so an agent that leaves the
  tag out gets a case that never expires.
- **The verification script is out of date.** `scripts/e2e-ontology-promotion.sh`, named in `verified_paths` and the
  review trigger, drives the apply path of the retired agent runtime. Its relay half (projection and expiry SQL) still
  describes this repository; its apply half proves nothing about the consumer in use. It was not run for this note.

## Note 2026-12-22: an unreadable expiry is refused, and each proposal has one adopting verb

In source and tested; not deployed.

- **Expiry.** Decision 5 leaves a case with an unreadable `stale_after`, or without a `level` tag, out of the sweep. The
  relay now refuses such a request before storage when it declares a `stale_after`: `invalid: proposal_expiry_unreadable`
  or `invalid: proposal_level_missing`. This closes the "still open" item of the note above for a request that declares an
  expiry. One that declares none is still admitted and never expires. A repeat of a request its case already holds is
  acknowledged, and cases already open are not changed.
- **No upper bound.** Neither this record nor the contract limits how far away an expiry may be, and none was added.
- **Which verb adopts a proposal.** `promote` adopts a `content` or `schema` proposal, `demote` a `demotion`, `approve`
  either; `promote` and `demote` must name the proposal's subject. The rule is
  `nostr_bbs_core::ontology_governance::decision_adopts_proposal`, with vectors in
  `contracts/governance/v1/proposal-decision-vectors.json`. It binds the consumer that applies decisions; the relay
  records either verb as before.
- **The panel.** The clients used to offer Promote, Demote and Reject on every ontology case, one of which could apply
  nothing. They now offer **Demote and Reject** on a demotion proposal and **Promote and Reject** on any other. The panel
  definition still declares all three actions. This follows a recommendation and is the owner's to reverse.

## Second note 2026-12-22: the relay refuses the opposite verb, and more expiries

In source and tested; not deployed.

- **Changed from the note above.** The relay no longer records either verb. A `promote` of a `demotion` proposal, a
  `demote` of a `content` or `schema` one, and either on an unknown level are refused before storage with
  `blocked: decision_level_mismatch`, first-order and superseding alike. Stored, such a decision closed the case although
  nothing was applied, and the right decision was then refused. This is amendment 1.1 of `contracts/governance/v1`,
  which is not in kit 1.0.0-beta.25. No producer that sends one was found in the repositories that could be read.
- **What did not change.** The consumer keeps its own check: a relay may hold decisions from before. A request with no
  `level` tag is not judged, because other panels use `promote` with their own meaning. `approve` is always recorded.
- **The panel.** With a missing or unknown level the card offers **Reject** alone and says why. It offered **Promote**.
- **Expiry.** Also refused: an expiry only inside `fields` with no `level` tag, one spelled `staleAfter`, a time with no
  UTC offset, and content that is not a JSON object. A request that declares no expiry still never expires.

## Fourth status note, 2026-12-22: a running relay names its contract revision

In source and tested; not deployed. The relay's NIP-11 document gives `contract_version` and `contract_revision` under
`nostr_bbs.agent_control_surface`, so a producer can tell from outside whether the relay refuses an opposite verb.
