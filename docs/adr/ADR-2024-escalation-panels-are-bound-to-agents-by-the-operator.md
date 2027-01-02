---
id: ADR-2024
title: Escalation panels are bound to agents by the operator, never selected by the request
date: 2026-10-19
decision_status: accepted
implementation_status: partial
activation_status: staged
supersedes: []
superseded_by: []
verified_commit: 4a9b4ff
owner: DreamLab-AI/nostr-rust-forum maintainers
review_trigger: Before any deployment sets GOVERNANCE_PANEL_BINDING=enforce; or when a second operator deploys [governance]
repo: nostr-rust-forum
evidence_class: source
acceptance_boundary: Established at 4a9b4ff, by reading the cited lines and running the rg commands under Verification - Decisions 1 to 4 and the client half of Decision 5 are not built; Decision 5's ingest refusal and Decision 6's standing check are built (ec33b96, merged 6216145). No test or build was run for this record. Not established - the live dream-machine 31400's tags, and the ESCALATION_DEFAULT_TIER that DreamLab's deployed relay runs with.
---

# ADR-2024 — Escalation panels are bound to agents by the operator, never selected by the request

> Owner decision, 2 January 2027: accepted in principle. The `warn` log is read first and the switch then moves to `enforce`; activation stays staged until that is recorded here.

## Context
- ADR-2011 Decision 2 says a declared `risk_tier` carries no authority alone; the escalation boundary comes from operator-held task properties on a panel (31400).
- The requester chooses which panel a 31402 cites. `resolve_panel_tags` (`nip_handlers.rs:3925-3986`) honours an `a` address naming any author's 31400 (:3940), then a `panel` tag (:3948), then the requester's own latest panel (:3966), which it can republish looser at any time (NIP-33) or delete with a kind-5, which leaves no panel to resolve (`process_deletion` :3602, author-scoped at :3659, with no governance-kind exemption; ADR-2033 tombstones the address).
- A requester that cites no panel keeps its own declared tier: `governance.rs` `effective_tier` (:564) has `(Some(d), None) => d` (:576). An allow-list of panels cannot close this, because the escape is citing nothing.
- Appeals. Commit ec33b96 (merged 6216145, 2026-10-19, after this record was first written) fixed the shape flaw this record described. An appeal-marked 31402 whose `case` tag is missing or equals its `d` is refused at ingest (`appeal_shape_refused` :845, gate :1436-1445). `project_appeal` (:4699) reads the case from the `case` tag (:4717-4718). `plan_appeal` (:817-838) limits standing to the requester of record (KF-12). Still open: the receipt is keyed on the appeal's own `d` (`receipts.rs:337-339`), and the client lists an appeal as a new pending case (`panel_registry.rs:268-323` does not check the marker). At 4a9b4ff nothing in this repository or agentbox emits an appeal.
- Since PR #103 (4a9b4ff) a member's kanban 31402 is exempt from the agent-registry gate (:1358-1362). It still projects through `project_action_request` and `resolve_panel_tags` (:1754-1766, :4010), so requesters are no longer only registered agents. The kanban approval gate (KF-36, `kanban_gate.rs`) reads raw events and does not use tiers. KF-37: kanban decisions never join their case.
- `response_admission` admits any admin for any case (:308-323, called at :1388). DreamLab's requesting agents hold the admin flag (KF-12), so an operator binding constrains them only after the admin key split (dreamlab-ai-website ADR-2012 activation step 2(a)).
- DreamLab's JunkieJarvis authors the dream-machine 31400 and raises the 31402s (dreamlab-ai-website `forum-config/dreamlab.toml:280-284` at 63c9fd9e), so under this ADR its panel cannot be its own binding.

## Decision
1. An agent's escalation panel is the one an admin binds to it at registration (`agent_registry.panel_address`, added by a new relay migration and `ensure_schema`). The auth-worker register endpoint accepts the binding and refuses a panel whose author pubkey is the agent's own. A panel is never authored by the agent it governs.
2. Request `a`/panel tags are ignored for tiering. `resolve_panel_tags` reads the binding.
3. With no bound panel, the operator's advertised default tier is a floor: `effective_tier` returns `max(advertised_default, result)`. Agent inputs can only raise a tier, never lower it.
4. Rollout is two-phase, by the relay var `GOVERNANCE_PANEL_BINDING`: `warn` computes both the legacy and the bound answer, stores the legacy one and logs divergence; `enforce` stores the bound one. Decision 3 cannot sit behind the flag (effective_tier is a pure function shared with the client's compute_boundary), so it ships only with `enforce`.
5. Appeal wire shape: an appeal-marked 31402 carries a fresh `d`, a `["case", <case_id>]` tag and `["e", <decision>, "", "appeal"]`. An appeal whose `d` equals its case, or with no `case` tag, is refused at ingest (`blocked: appeal_shape`). The client treats an appeal-marked 31402 as a case event, not a new pending case.
6. Standing: only the case's requester of record (`broker_cases.created_by`) may appeal, citing a decision on that same case while the case is in a terminal state. Deciders and admins supersede instead (ADR-2010 §7a).

## Consequences
- Closes the self-chosen escalation boundary. An agent can no longer declare a `low` case away from member review by citing nothing or by republishing a looser panel.
- Member kanban requests have no binding, so Decision 3's floor governs them. ADR-2035 Decision 4 relies on that floor.
- **Breaks DreamLab as configured.** With `ESCALATION_DEFAULT_TIER=medium` (the kit default, `wrangler.toml:78`), JunkieJarvis's low cases stop being member-suppressed until an operator key publishes the panel and an admin binds it. The agentbox panel publisher moves to the operator key. Rollout: `warn` first, then `enforce` with Decision 3. The kanban approval gate uses the same warn/enforce pattern (`KANBAN_APPROVAL_GATE`, `wrangler.toml:25`) under a separate var.
- Before `enforce`, check whether the live dream-machine 31400 carries `tp-*` tags; if not, Decision 3 alone moves JunkieJarvis's low cases to medium on the next kit pin.
- Appeal receipts (decision_id NULL) reach `GET /api/governance/receipts` and the client reducer (`stores/receipts.rs` `reduce_case` :199, not yet wired, `#[allow(dead_code)]`); `reduce_case` must tolerate a non-31403 row.
- Amends ADR-2011 Decisions 2 and 3 (related, not superseded). ADR-2010's known-findings rows for the appeal and supersession paths move from "not receipt-wired" to wired once the companion code lands.
- Shipped as code-only under ADR-2010 §7a before this ADR is accepted (ec33b96, merged 6216145): supersession case binding and atomic commit; Decision 6's standing check; Decision 5's `appeal_shape` ingest refusal. A `d = case` appeal is therefore refused rather than allowed to overwrite the original request.

## Verification
At 4a9b4ff:
- Not built: `rg -n 'GOVERNANCE_PANEL_BINDING|panel_binding' crates` finds nothing. `agent_registry` has no `panel_address` column (`relay-worker/src/lib.rs:1323-1331`, `migrations/0002_governance.sql:5-13`). The `(Some(d), None) => d` arm stands (`governance.rs:576`). `resolve_panel_tags` still reads request tags (:3940, :3948).
- Built: `rg -n 'fn appeal_shape_refused\(|fn plan_appeal\(|blocked: appeal_shape' crates` gives `nip_handlers.rs:817`, `:845` and `:1443`. Tests: `appeal_projection_tests` (:5653) and the shape assertions at :5823-5834.
- Decision 4's premise holds: the client's `compute_boundary` (`governance_view.rs:227`) calls core `effective_tier` (:242).
- Existing test whose rows Decision 3 flips: `effective_tier_table_holds_for_every_triple_and_tier` (`governance.rs:3301`).
- Planned tests, not yet written: `governance.rs` task_property_tests `declared_low_without_panel_folds_up_to_advertised_default`; `nip_handlers.rs` augmentation_boundary_tests `request_a_tag_cannot_select_a_looser_panel_than_the_binding` and `unbound_agent_cannot_tier_below_advertised_default`; auth-worker `self_authored_panel_binding_is_refused`.
- Before `enforce`: a `warn`-phase deployment log showing zero divergence on DreamLab's live cases.

## Owner ruling (2026-12-20)

Accepted by the owner on 2026-12-20, as written in PR #104 (`docs/adr-2024-panel-binding-reverify`, `ba64478e`); `decision_status` moves from `proposed` to `accepted`. The text above is that branch's, unchanged. Implementation since the record was written: Decisions 1 to 4 were built on branch `fix/estate-audit-2026-12-20` (`70a40569`: `effective_tier_bound`, `PanelAddress`, `agent_registry.panel_address` in migration `0019`, the auth worker's binding, `GOVERNANCE_PANEL_BINDING` with `warn` as default), and KF-37 was fixed on the same branch; neither is merged or deployed, so `implementation_status` (`partial`) and `activation_status` (`inactive`) are left as they were, and `verified_commit` still names what this record's text was verified at. Not decided by this ruling and left to the owner: switching `GOVERNANCE_PANEL_BINDING` from `warn` to `enforce`, applying migration `0019` to the live database, and any deployment.

## Implementation note (2026-12-21)

Decision 4 says Decision 3 "ships only with `enforce`" because the client's preview shares `effective_tier`. On branch
`fix/estate-audit-2026-12-20` the relay now publishes the mode it runs in NIP-11, `nostr_bbs.panel_binding.mode` (`warn`
or `enforce`, parsed by the same `panel_binding_mode_var`), beside the existing
`nostr_bbs.escalation_defaults.default_escalation_tier`. The client's preview (`client-core` `compute_boundary_under`,
used by `stores/panel_registry.rs`) applies `effective_tier` under `warn` and `effective_tier_bound` under `enforce`, and
takes its default tier from the relay's document once fetched (before that, the `window.__ENV__` override as before), so
it no longer diverges from the relay when a deployment switches (register FORUM-CLIENT-TIER-PREVIEW-DIVERGES-UNDER-ENFORCE).
With `warn`, and with a relay that publishes no mode, the preview is unchanged. The client knows only the panel a request
cites, not the operator's binding, so for an agent citing a panel other than its bound one the relay-stored tier
(`with_relay_tier`) still corrects the preview. The kanban card asks the admin for a rationale when the tier the relay
will store is `high` or `critical` (see ADR-2035's note of the same date). Header fields are unchanged; not deployed.

## Note (2026-12-21): who may open a case

Recorded after the second review of branch `fix/estate-audit-2026-12-20` (finding 2, KF-39); the text above is unchanged.
At that branch, a kind-31402 opens a case (`CASE_UPSERT_SQL`, keyed by its `d`, owned by its first author) when it comes
from an active `agent_registry` key with a `d` outside the kanban namespace, or from any whitelisted member as a kanban
approval request with a `kanban-approval:` `d`; the relay now refuses both crossings at ingest
(`nostr_bbs_core::kanban_namespace_refusal`), which removes a member's ability to take a governance case id first. A
registered agent can still open a case id another registered agent will later need (for example VisionClaw's panel key's
`vc-elev-<slug>` ids); every such key is registered by an admin, and the squat is attributable (`broker_cases.created_by`).
Admitting non-kanban requests only from agents with a bound panel (Decision 1) was considered and not done: no live
registration carries `panel_address` yet (migration `0019` is unapplied and `GOVERNANCE_PANEL_BINDING` defaults to
`warn`), so it would refuse every agent request, VisionClaw's included, until an admin binds each agent. Binding a case-id
namespace to each agent at registration, or making a binding a precondition of `enforce`, is left to the owner. Header
fields are unchanged; not deployed.

## Note (2026-12-21, later): a request its case does not take is refused; the per-agent namespace is an open option

Recorded after the third review of branch `fix/estate-audit-2026-12-20` (finding 6); the text above is unchanged. The
relay now refuses before storage, with `OK false` and `blocked: case_held_by_another_request`, a kind-31402 whose case
would not take it (the case exists and belongs to another author, is decided, or holds a request at least as new:
`nostr_bbs_core::governance::request_case_refusal`, vectors `contracts/governance/v1/request-case-holding-vectors.json`).
After storing an admitted request it projects it before the `OK` and reads the case back, so a request that lost a race
to another first request is withdrawn and refused too. Before, such a request was stored and acknowledged, so its
publisher (for example VisionClaw) could not tell that every decision on the case would bind to another author's request.
A read-only admin route, `GET /api/admin/governance/unregistered-cases`, lists cases outside the kanban namespace whose
creator is not an active registered agent; `docs/runbooks/governance-case-ownership.md` says what to do with them. Nothing
is cleaned up automatically.

This does not stop a registered agent from opening a predictable case id first; it makes the squat visible to the
publisher that loses. Closing it needs case ids bound to the agent that may open them, which changes the governance
contract and is the owner's decision. The options, none of them built:

1. **Leave it as now.** Refusal plus the audit route. Every agent key is admin-registered and every case records
   `created_by`, so a squat is attributable and recoverable only by a recorded owner decision.
2. **An admin-assigned prefix per agent.** A new `agent_registry.case_prefix` column, set by the admin who registers the
   key, unique, and not a prefix of (nor prefixed by) any other agent's or `kanban-approval:`. The relay refuses a
   non-kanban 31402 whose `d` does not start with its author's prefix (`blocked: case_id_outside_agent_namespace`). For
   VisionClaw's panel key the prefix would be `vc-` (its ids are `vc-elev-<slug>[--<n>]` and `vc-decelev-<slug>`), so
   VisionClaw's ids do not change. An agent registered without a prefix could open no case until an admin sets one,
   so this needs either a migration that assigns a prefix to each live registration or a `warn` phase, as
   `GOVERNANCE_PANEL_BINDING` has.
3. **A prefix derived from the key.** `d` must start with, for example, the first 16 hex digits of the author's pubkey
   and `:`. Needs no registry column, but changes every agent's ids (VisionClaw's included) and breaks every pending case
   reference, so it would be a `v2` contract.
4. **A prefix bound to the agent's panel.** Reuse the operator binding of Decision 1 (`agent_registry.panel_address`,
   migration `0019`) and require `d` to start with the bound panel's `d`. It ties case ownership to the binding this
   record already decides, but it waits on the same unapplied migration and on every agent being bound.

Recommendation: option 2, with a `warn` phase. It is the smallest change for the existing publisher and keeps the
ownership rule in the registry, where an admin already decides who may publish. Header fields are unchanged; not
deployed.

## Implementation note (2026-12-21, latest): option 2 built behind a `warn` phase

Recorded on branch `fix/estate-audit-2026-12-20`; the text above is unchanged. Option 2 of the previous note (an
admin-assigned case-id prefix per agent) was built as the coordinator's recommendation, applied under the owner's
general instruction of 2026-12-21 ("keep pushing on, follow your own recommendations and re-engineer around the design
toward best utility"). The owner did not choose option 2 in their own words and may reverse it; options 1, 3 and 4 above
stand as the alternatives. Commit `716adfbe`:

- Schema: `agent_registry.case_prefix TEXT` (migration `0020_agent_case_prefix.sql` and the same `ALTER` in
  `ensure_schema`; `agent_registry` added to the projection probe for 31402 and 31403). `NULL` on every existing row.
- Assignment: `POST /api/governance/agents/case-prefix` on the auth worker (admin, NIP-98), one conditional `UPDATE`, so
  a prefix that is equal to, a prefix of or prefixed by another agent's is refused (`409`) even against a concurrent
  assignment; prefixes are 1 to 32 characters of `a-z 0-9 - _ . :` and clear of `kanban-approval:`. `GET
  /api/governance/agents` lists `case_prefix`. The forum client's agents roster does not show or set it yet.
- Rule (`nostr_bbs_core::governance::agent_namespace_refusal`): a 31402 that is neither a kanban approval request nor an
  appeal must have a `d` starting with its author's prefix. Relay var `GOVERNANCE_CASE_NAMESPACE`, parsed as
  `GOVERNANCE_PANEL_BINDING` is and published in NIP-11 as `nostr_bbs.case_namespace`: `warn` (default) admits and logs
  `case namespace (warn): would refuse ...`; `enforce` refuses before storage with
  `blocked: case_id_outside_agent_namespace`, or `blocked: agent_case_prefix_unassigned` for an agent with no prefix
  (decided: under `enforce` an agent without a prefix may open no case; under `warn` it is admitted and logged).
- Audit: `GET /api/admin/governance/unregistered-cases` gains `namespace` (cases outside their creator's prefix, cases
  inside an agent's prefix opened by another key, and uncapped counts). Existing cases are never rewritten.
- Vectors `contracts/governance/v1/request-agent-namespace-vectors.json`; no existing golden file changed.

Open for the owner before `enforce`: VisionClaw's `vault propose` posts 31402s whose `d` is a bare hex digest
(`crates/vault/src/nostr.rs` on its `main`). If that key is registered, no prefix can cover its ids, so under `enforce`
its proposals would be refused; the choices are to change vault's `d` to `<prefix><digest>` (a change to VisionClaw's
contract C5) or to leave this relay in `warn`. VisionClaw's panel key (`vc-elev-`, `vc-decelev-`, `--<n>`) fits the
prefix `vc-` unchanged. Switching to `enforce` is the owner's decision. Header fields are unchanged; not deployed.

## Note (2026-12-21, after review r13): prefix assignment and existing cases; probe columns by mode

Recorded on branch `fix/estate-audit-2026-12-20`; the text above is unchanged and no header field changes. Not deployed.
Both changes are the coordinator's recommendation under the owner's general instruction of 2026-12-21; the owner may
reverse either.

- **Existing cases (review r13, R13-9).** `POST /api/governance/agents/case-prefix` now refuses (`409`, with
  `foreign_cases`, a count) a prefix that covers case ids created by a different key, unless the body carries
  `"acknowledge_existing_cases": true`. The check is in the same conditional `UPDATE` as the overlap rule, so a case opened
  meanwhile is seen. Before, an admin could give agent B the prefix `vc-` while VisionClaw held `vc-...` cases and get
  `200`; B could not take those cases, but under `enforce` it was authorised to open VisionClaw's future ids. Existing
  cases keep their creator in every case.
- **Which column each mode needs.** The relay's pre-storage probe required `agent_registry.case_prefix` and
  `broker_decisions.signed_event` for every 31402 and 31403, so a failed `ALTER` of either refused every governance event
  even under `warn`. Now `case_prefix` is required only for a 31402 under `GOVERNANCE_CASE_NAMESPACE=enforce` (under `warn`
  the namespace gate only logs, and a failed read is logged), and `signed_event` only for a 31403 (its projection writes
  it, and the decision row is the durable record of the signed event). Test
  `under_warn_a_missing_new_column_refuses_only_the_kinds_that_need_it`. The admin route `unregistered-cases` still
  lists its cases on a database without `case_prefix`, and says the namespace audit is unavailable.

## Note (2026-12-21, after review 17): the client reads a panel coordinate as the relay does

Recorded on branch `fix/estate-audit-2026-12-20`; the text above is unchanged and no header field changes. Not deployed.
Review 17 (R17-7) found that the previous pass gave the relay one coordinate parser while the client's panel resolution
(`resolve_panel_ref`) and acknowledgement binding (`panel_acknowledgement`) in
`crates/nostr-bbs-client-core/src/utils/governance_view.rs` still split `kind:pubkey:d` by hand, leniently: a request
with `["a","031400:<pk>:strict"]` or an upper-case pubkey and `["panel","lenient"]` was bound to `lenient` by the relay and
shown under `strict` by the client. Both now read the coordinate with `nostr_bbs_core::coordinate::parse_coordinate`, so a
non-canonical `a` is skipped by both and the `panel` tag decides. So do the other client readers of an `a` coordinate
(calendar RSVPs, profile and badge awards), which also read a `d` containing colons correctly now. The one remaining
hand split is `governance::parse_panel_address`, which lower-cases the pubkey an operator typed and then hands the result
to the same parser. Tests `client_and_relay_resolve_a_noncanonical_panel_a_tag_the_same_way` and
`an_ack_bound_by_a_noncanonical_address_binds_to_nothing`, which failed at `7839fc7e`; commit `b8a32807`. Both
principles of the ADR-2010 note of the same date (after review 17) apply.

## Note (2026-12-23): built, on `main`, and deployed in `warn`

Several notes above say "not merged" or "not deployed", which was true when they were written. Decisions 1 to 4
(`70a40569`), the case prefix and the client's preview are on `main`, and have been deployed since kit `1.0.0-beta.25`,
with `GOVERNANCE_PANEL_BINDING` and `GOVERNANCE_CASE_NAMESPACE` unset, which means `warn`: the relay stores the answer it
gave before and logs where the bound one differs. `activation_status` moves from `inactive` to `staged` for that reason.
The header's `acceptance_boundary` still describes the record's text as verified at `4a9b4ff`.

Left before `enforce`, which is the owner's decision for each of the two switches:

- **`GOVERNANCE_PANEL_BINDING`:** an operator key publishes each agent's panel, its `tp-*` tags are checked (without them
  low cases become medium), an admin binds the agent to it, and the `warn` log shows no unexpected difference.
- **`GOVERNANCE_CASE_NAMESPACE`:** an admin gives each agent a case prefix, and `vault propose` stops using a bare digest as
  its case id. Until then this switch stays at `warn`.

PR #104, where this text was first proposed, is closed: its text is above, unchanged.
