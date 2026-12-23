# Governance contract v1

The wire contract for the governance event kinds 31400-31405, rendered as data.
`nostr-bbs-core` (`crates/nostr-bbs-core/src/governance.rs`) is its only author;
these files are generated from it and never edited by hand.

| File | Content |
|------|---------|
| `<kind>-<name>.json` | One valid, fully populated, signed example of each kind, built with the crate's own types and validated by the crate's own validator. |
| `content-key-order-vectors.json` | Deliberately unsorted nested JSON inputs with the exact content text a producer must emit, plus one signed 31402 built from unsorted `fields` so an event id is pinned as well as the text. |
| `response-binding-vectors.json` | Which 31403 binds a case: the case's own 31402, a member's kanban-shaped 31402 that reuses its `d`, a decision citing the first (`binds: true`) and one citing the second (`binds: false`, though its `d` equals that request's `d` as well). A relay must refuse the second before storing it, because a stored 31403 replaces the signer's earlier 31403 with the same `d`. |
| `request-namespace-vectors.json` | Who may open a case with a 31402: a member's kanban request in the `kanban-approval:` namespace and a registered agent's request outside it are admitted; a member's kanban request with a governance case's `d`, a bare or differently cased prefix, an agent's request inside the namespace and a member's non-kanban request are refused, each with the relay's reason. A relay refuses them at ingest, before storage. |
| `request-case-holding-vectors.json` | Which 31402 a relay accepts for a case that already exists: the case's author's strictly newer re-post while the case is `open`, `under_review` or `reopened`, and a repeat of the held request, are admitted; another author's request for the case, a re-post on a decided case and an older re-post are refused with `OK false` and the reason `blocked: case_held_by_another_request`, and are not stored. A publisher must treat that reply as a failed publish: decisions on the case bind to the request it holds. A relay that cannot read the case answers `error: could not look up the request's case; retry` (retryable, nothing stored). |
| `request-agent-namespace-vectors.json` | Which case ids a registered agent may open (a per-agent namespace, ADR-2024 option 2): an admin assigns each agent a case-id prefix, and a 31402 that is neither a kanban approval request nor an appeal must have a `d` that starts with its author's prefix, byte for byte. VisionClaw's ids (`vc-elev-<slug>`, `vc-decelev-<slug>`, `vc-elev-<slug>--<n>`) under the prefix `vc-`, a member's kanban request and an appeal are admitted; another agent's request for a `vc-` id and a differently cased id are refused with `blocked: case_id_outside_agent_namespace`, and a request from an agent with no prefix with `blocked: agent_case_prefix_unassigned`. Those refusals apply when the relay runs its `enforce` phase, published in NIP-11 as `nostr_bbs.case_namespace.mode`; under `warn` (the default) the same requests are admitted as before and logged, so a publisher must read the mode. `prefix_assignment` pins which prefixes an admin may assign: non-empty, at most 32 characters of `a-z 0-9 - _ . :`, clear of the kanban namespace `kanban-approval:`, and not equal to, a prefix of or prefixed by another agent's. Under `enforce`, `error: could not look up the agent's case prefix; retry` is retryable (nothing stored). |
| `supersession-vectors.json` | Which superseding 31403 (an `e` tag marked `supersedes`) a relay accepts, given what it holds for the decision named: the decision's signer superseding it, a strictly higher role superseding it, a repeat of the stored successor and a supersession of the chain's head are admitted; a second supersession of a decision that already has a successor (`blocked: supersession_target_already_superseded`, also the answer to the loser of two concurrent supersessions), an equal-role other signer (`blocked: supersession_unauthorised`), a decision on another case (`blocked: supersession_case_mismatch`) and an unknown decision (`blocked: supersession_target_missing`) are refused. A decision is superseded at most once, so a relay stores at most one successor per decision. The relay also refuses before storage, with `blocked: ` followed by the projection's token, a supersession its projection would refuse: `supersession_outcome_malformed`, `supersession_reason_missing`, `supersession_state_not_supersedable:<state>`, `supersession_case_missing`, `supersession_human_required` (a `system:` decider on a high or critical case) and `self_review` (the case's requester). Retryable, nothing stored: `error: could not look up the superseded decision; retry` and `error: the relay could not record the supersession; retry` (the projection did not commit; the stored copy was withdrawn). `OK true` means the supersession is stored and projected; `OK false` means it is not stored. |
| `first-order-decision-vectors.json` | Which first-order 31403 (no `e` tag marked `supersedes`) a relay accepts for a case, once the decision cites the request the case holds (`response-binding-vectors.json`): a decision on an `open`, `under_review` or `reopened` case and a repeat of the decision the relay already projected are admitted; a second decision on a decided case (`decided`, `delegated`, `promoted`, `precedent`, `superseded`, `closed`, or a legacy `resolved` or `rejected`) is refused with `blocked: case_already_decided` (also the answer to the loser of two decisions racing on one open case), a case in a state the relay does not recognise with `blocked: case_state_unknown`, an unrecognised outcome with `blocked: decision_outcome_malformed`, a `system:` decider on a `high` or `critical` case with `blocked: decision_human_required`, the case's own requester with `blocked: self_review`, an `amend` without a `diff` or a `delegate` without a delegatee with `blocked: decision_outcome_incomplete`, and a `contributor_mesh_share` move that is not forward with `blocked: decision_share_transition_rejected`. None of these is stored, so none replaces the signer's earlier 31403 on the case (the decision in force). Retryable, nothing stored: `error: could not look up the decision's case; retry` and `error: the relay could not record the decision; retry`; `error: failed to save event` when the store fails (the projection is undone). The relay projects the decision before it stores it: `OK true` means the decision is stored and projected; `OK false` means it is not stored. A decided case's outcome changes only through a supersession (`supersession-vectors.json`), or a fresh decision after an appeal has reopened the case. |
| `expired-proposal-vectors.json` | What a relay still takes on a case whose proposal has expired (`stale_after` in a 31402 with a `level` tag, compared with the event's own signed `created_at`). A decision or appeal signed up to and in the expiry second, any decision on a case with no expiry, and a late supersession that rejects are admitted; a late decision whatever its outcome, a late supersession with any other outcome and a late appeal are refused with `blocked: proposal_expired`, and not stored. `requests`: which declared expiry a relay accepts on a new 31402. |
| `proposal-decision-vectors.json` | Which decision lets a consumer apply an ontology proposal (`adopts`): every verb on a `content`, a `schema`, a `demotion`, an unknown level and no level (`level` is `null`). `approve` adopts any known level, `promote` a `content` or `schema` proposal, `demote` a `demotion`; `promote` and `demote` must name the proposal's `iri`, and are no decision without one. `refusal` is the relay's own answer to each on the open case (amendment 1.1). |
| `appeal-vectors.json` | Which appeal (a 31402 with an `e` tag marked `appeal` and a `case` tag distinct from its `d`) a relay accepts: the requester of record appealing a decided or superseded case is admitted; an appeal by anyone else (`blocked: appeal_no_standing`), of a case that is not decided (`blocked: case_not_appealable:<state>`; the loser of two appeals racing on one case gets `blocked: case_not_appealable:reopened`), citing a decision the relay does not hold (`blocked: appeal_target_missing`) or a decision on another case (`blocked: appeal_target_mismatch`), and of a case the relay does not hold (`blocked: case_missing`) are refused and not stored. A malformed shape is `blocked: appeal_shape` as before. Retryable, nothing stored: `error: could not look up the appealed case; retry`, `error: the relay could not record the appeal; retry`, and `error: failed to save event` (the reopening is undone). `OK true` means the appeal is stored and the case reopened. |
| `evidence-vectors.json` | Governance events that have taken effect are evidence (review r13). `deletions`: a kind-5 naming its targets in canonical form (an `e` id of 64 lower-case hex; an `a` coordinate `<kind>:<pubkey>:<d>` with the kind in plain decimal digits and the pubkey 64 lower-case hex) is well formed; the same deletion with a kind written `31403.0`, `3.1403e4`, `31403e0`, `31403.000`, `031403`, `+31403`, ` 31403` or `0x7aab`, a pubkey in upper case, or an id in upper case or with whitespace is refused before storage with `invalid: deletion_target_malformed`, whoever signs it. `appeals`: an appeal whose own `d` is the id of a case the relay holds is refused before storage with `blocked: appeal_d_names_a_case`; an appeal with its own `d` (for example `<case>:appeal-1`) is not. |
| `target-id-vectors.json` | Review 17 (R17-7): a supersession and an appeal name their target decision by its full event id, 64 lower-case hex digits. The same supersession and appeal with the target written in full, sharing only its first 16 digits with the decision, in upper case, as the 16-digit short form, with a non-hex character and with leading whitespace: the first is admitted; the second is refused as unknown (`blocked: supersession_target_missing`, `blocked: appeal_target_missing`), because a relay matches the whole id against the decision it holds; the rest with `invalid: supersession_target_malformed` or `invalid: appeal_target_malformed`, before storage, whoever signs it. A relay's `dec-` decision id is a display key only. |
| `removal-vectors.json` | Review 17 (R17-3): removing the content of a governance decision in force needs the moderator's signed attestation, a kind-30914 moderation action (`d` = `remove-content:<event id>`, `e` = the event id, `p` = its author, `action` = `remove-content`, signed by the moderator who asks, within 600 seconds of the relay's clock). One accepted attestation, then one refused for each reason: `invalid: removal_attestation_unverified`, `_not_a_removal`, `_wrong_signer`, `_wrong_target`, `_stale`; with none, `invalid: removal_attestation_missing`. Nothing is removed on a refusal. |
| `removed-decision-vectors.json` | A decision a moderator removed, sent again. The relay refuses a 31403 whose id is a removed decision's (its kept record carries a `removed` object) with `blocked: decision_removed_by_moderation`, before storage and whatever its tombstones hold; a record that still holds the full event, a removal record of another event, no record, or another kind refuses nothing by this rule. Each vector gives the event, the record the relay keeps, and the answer. |
| `manifest.json` | The kinds and names, required and optional tags and content fields, every enum string the contract uses, and the numeric rules a producer must respect (for example `min_human_rationale_chars`). |

Fixed test keys and timestamps are used, so the files are reproducible.

## Content key order

Event content is part of the event id, so the same content must be the same
bytes in every build and every language. The rule for free-form JSON in
content (a 31402's `fields`, a 31401 or 31404 body, a 31403 decision body):

* write it compactly, with no whitespace;
* sort every object's keys, recursively, by UTF-16 code unit (RFC 8785 order,
  and the default order of a JavaScript `Array.prototype.sort()` on keys);
* keep array order;
* leave scalars as `serde_json` writes them. This is the key order of RFC 8785
  (JCS), not full JCS: number and string-escape text is not re-normalised, so
  keep numbers to forms both sides print identically (integers, short decimals).

Two limits follow, and a producer in another language must respect both:

* number text is not normalised. `serde_json` writes a float parsed from `1.0`
  as `1.0` where JavaScript's `JSON.stringify` writes `1`; exponent forms and
  integers above 2^53 also differ. Use integers below 2^53, or strings;
* keys that look like integers sort as text (`"10"` before `"9"`). A JavaScript
  object lists such keys first, in numeric order, whatever order they were
  inserted in, so sorting keys into a new object and calling `JSON.stringify`
  is not enough: write each object from its sorted key list.

A signature still verifies when these are broken, because each producer signs
its own bytes; what is lost is the same id for the same content.

Content that is a typed struct (`PanelDefinition`, `ActionRequest` at its top
level) keeps the struct's field declaration order, which is fixed in code and
is unchanged by this rule; only free-form values inside it are sorted.

Without this rule the order depended on whether any crate in the build enabled
`serde_json`'s `preserve_order` feature (Cargo unifies features across a
workspace), so a `-p` build and a `--workspace` build disagreed.
`nostr_bbs_core::governance::canonical_json_string` and
`serialize_canonical` implement it; `content-key-order-vectors.json` pins it.

## Deleting governance events (kind 5)

A relay refuses, before storing it and so before deleting or tombstoning anything, a kind-5 that names by `e` id, or by an
`a` address of kind 31402 or 31403 (the stored versions up to the kind-5's `created_at`), a governance event it has
projected: a 31402 that a case holds, a 31403 with a decision row (a first-order decision or a supersession), or an
appeal it admitted. The answer is `OK false` with `blocked: governance_event_protected`, whoever signs the kind-5,
moderators and admins included, and one protected target refuses the whole kind-5. `error: could not look up the
deletion's governance targets; retry` is retryable (nothing stored or deleted). Kinds 31400, 31401, 31404 and 31405
have no projection row and may still be deleted, as may a 31402 or 31403 the relay stored without projecting.

A signer's newer 31403 on the same case still replaces their older envelope (the kinds are addressable by kind,
signer and `d`); that is the protocol and is unchanged. Instead, the forum's decisions API
(`GET /api/governance/decisions`) serves each decision row's full signed 31403 as `signed_event` (a NIP-01 event
object) for decisions projected since 2026-12-21, so a subscriber can verify every link of a decision chain from the
API alone. Rows projected before that carry `signed_event: null` until the relay's backfill fills them (next section).

## Governance events that have taken effect (added 2026-12-21, review r13)

A 31402 a case holds, a 31403 with a decision row and an admitted appeal are evidence: a relay keeps each, verifiable, for
as long as its effect stands. What a consumer can rely on, and the reasons it may now see:

- `invalid: deletion_target_malformed`: a kind-5 whose `e` or `a` values are not in canonical form (see
  `evidence-vectors.json`). Before, a relay read an `a` kind two ways and `31403.0` deleted a decision in force.
- `blocked: appeal_d_names_a_case`: an appeal whose own `d` is a case id. Give an appeal its own `d`.
- A NIP-40 `expiration` tag does not delete or hide a governance event that has taken effect, at any case state. It still
  applies to everything else, including a 31402 or 31403 the relay never projected.
- A relay restores a decision in force whose envelope it does not store (a failure between projection and storage) from
  the decision row, and broadcasts it, within one cron interval after its first minute.
- `GET /api/governance/decisions` serves, beside `signed_event`, `envelope_removed`: `null`, or the record a moderator's
  removal of the decision for its content left (`id`, `pubkey`, `created_at`, `kind`, `tags`, `sig`, `content_sha256`,
  `removed` {`by`, `at`, `route`}); `signed_event` is then `null`. A NIP-01 id commits to the content, so such a link
  cannot be verified from the response; a holder of the original can check it against the hash, id and signature.
- Rows projected before 2026-12-21 get `signed_event` filled in by the relay from envelopes it still stores, verified;
  a row whose envelope was already gone stays `null`.

## A deliberate removal is also a fact (added 2026-12-21, review 17)

Nothing automatic (the relay's envelope repair, its backfill, a re-broadcast) brings back what a moderator removed or
what a signer replaced. What a consumer can rely on:

- Each entry of `GET /api/governance/decisions` carries `link_status`: `signed` (verify `signed_event`),
  `removed_by_moderation`, or `unavailable` (no signed copy kept; check the relay). Never read a removed link as one that
  was never signed, and never fall back to the relay for it: the relay deleted it.
- A removed link carries `removal`: `removed_at`, `removed_by` (the moderator's key), `route`, `attestation` (the
  moderator's signed kind-30914, see `removal-vectors.json`; `null` only for a removal recorded before attestations were
  required) and `bound` (`id`, `kind`, `pubkey`, `created_at`, `tags`, `sig`, `content_sha256`). The link cannot be
  verified (its id commits to the removed content); the attestation can. Whether a consumer may then accept a chain with
  such a link is the forum owner's open decision (ADR-2010, note after review 17); until it is made, treat it as unknown.
- A relay never re-publishes a decision whose row records a removal, whose id is tombstoned under its signer, or whose
  address is tombstoned up to its `created_at`, and never re-publishes a decision its signer replaced (the decision rows
  record a newer one by the same signer on the case), even when the newer one was itself removed.
- A request a projected decision cites, and a kanban approval request or decision that admitted a card move, are evidence
  like the events listed above.
- A decision the relay restores is broadcast only if it was signed within the last hour; an older one is stored and
  served to every REQ without a live broadcast.

## A removal stays removed (added 2026-12-21, after an independent review)

New refusal and route answers, with their reason strings:

- `blocked: decision_removed_by_moderation` (`OK false`, event not stored): a kind-31403 whose id is a decision a
  moderator removed. Read from the relay's decision record, so it holds after a database reset empties the tombstones
  and for a removed decision whose envelope was never stored. Vectors: `removed-decision-vectors.json`.
- `POST /api/reports/resolve` with `"resolution": "delete"` answers `409` with `"error": "nothing_removed"` when the
  target is governance evidence and it removed nothing (the report stays pending; for any other event it answers `200`
  with `"removed": null`), `503` when the removal did not run (the report stays pending), and `200` with `"alreadyRemoved": true` when an earlier removal already
  removed the decision (nothing changes; the first removal's record and attestation stand; the report is resolved).
- A kanban approval decision from before kanban approvals joined their case (no decision record) that admitted a card
  move is removed with the same attestation as a decision in force; the relay deletes and tombstones it, and keeps the
  attestation in its audit log rather than in a decision record.

## An expired proposal takes no decision (added 2026-12-21)

- `blocked: proposal_expired` (`OK false`, event not stored): the event was signed after the proposal on its case
  expired. The rule is in `expired-proposal-vectors.json`. Before, a relay took such a decision until its sweep closed
  the case.
- The signer's clock decides, with no tolerance. A signer whose clock runs fast can be refused in the last seconds; one
  who back-dates a decision is taken until the relay's sweep has closed the case (it runs every few minutes), after
  which the answer is `blocked: case_already_decided`.
- Decisions a relay took before this rule stay in force, and it still acknowledges and restores them. Each entry of
  `GET /api/governance/decisions` says so: `proposal_stale_after` (unix seconds, or `null`) is the expiry of the
  proposal its case holds, and `signed_after_expiry` is `true` when the decision was signed later. A consumer must not
  apply such a decision unless its outcome is `reject`.

### An expiry the relay would not enforce is refused (added 2026-12-22)

A relay reads an expiry only from the top-level `stale_after` of a 31402 with a `level` tag. It used to take any other
form as "never expires". It now refuses the request (`OK false`, not stored):

- `invalid: proposal_expiry_unreadable`: the request has a `level` tag and its `stale_after` is neither a whole number of
  unix seconds nor an RFC 3339 date and time with an offset (a fraction, a date alone, a time without an offset, digits in
  a string, `null`), or the expiry is given only inside `fields` or only as `staleAfter`. Beside a readable top-level
  `stale_after`, which the relay enforces, those two are not refused.
- `invalid: proposal_content_unreadable`: the request has a `level` tag and its content is not a JSON object.
- `invalid: proposal_level_missing`: the content gives an expiry in any of those places and the request has no `level` tag.

A NIP-40 `expiration` tag is no proposal expiry: it says how long relays keep the event.

A proposal that declares no expiry is still admitted and never expires. This contract sets no upper bound on an expiry, so
one a century away is admitted too.

## Amendment 1.1 (2026-12-22): a verb opposite to the proposal is refused

`manifest.json` gives the contract's `revision`. The text before this amendment is revision 1.0, and that is what the
kit implements up to and including 1.0.0-beta.25. The version stays 1: no event that applied a proposal under
revision 1.0's own consumer rule is refused now, and no producer known to this repository sends the ones that are. (A
consumer that applied a `demote` without comparing the level went beyond that rule.)

A running relay names the revision it implements in its NIP-11 document, as `nostr_bbs.agent_control_surface`
`contract_version` and `contract_revision`. A relay without those fields says nothing about its revision.

- **Changed:** a relay used to store a `promote` or `demote` whatever the proposal's level, and left it to the consumer to
  apply nothing. The case was then closed as `promoted` or `decided` though nothing changed, and the right decision was
  refused with `blocked: case_already_decided`.
- **Now:** `blocked: decision_level_mismatch` (`OK false`, event not stored), for a first-order or a superseding 31403, when
  the request its case holds has a `level` tag and the decision is a `promote` that is not on `content` or `schema`, or a
  `demote` that is not on `demotion`. The case stays open and takes the right decision.
- **Order:** the checks of `response-binding-vectors.json`, `first-order-decision-vectors.json`, `supersession-vectors.json`
  and `expired-proposal-vectors.json` come first. A repeat of a decision the relay already took is acknowledged.
- **Not refused:** a request with no `level` tag is not judged by this rule. Nor is an `approve` on an unknown level, or a
  verb that names another `iri`: a relay stores those, and they adopt nothing.
- **Consumers keep the rule of `proposal-decision-vectors.json`.** A relay may hold decisions from before this amendment.

Vectors: `proposal-decision-vectors.json`, whose entries gain `request` and `refusal`, and which gains the requests with no
`level` and the decisions with no `iri`.

## A panel's own action decides no case (added 2026-12-21)

A panel's button (a 31400 `actions` entry, for example `acknowledge-alerts`) publishes a 31403 whose `d` is the panel's
`d` and whose one `a` tag is the panel's address, `31400:<pubkey>:<d>`. It names no case.

- A relay stores it when an admin signed it, the panel it holds at that address declares the `action`, and no case has
  that `d` as its id. It gets no decision row and no receipt, and does not appear in `GET /api/governance/decisions`.
- `blocked: panel_action_unknown` (`OK false`, event not stored): the relay holds no such panel, or the panel does not
  declare the action. `blocked: self_review`: the panel's own agent signed it.
- `approve`, `reject`, `amend`, `delegate`, `promote`, `demote` and `precedent` always decide a case. A 31403 with one
  of them, compared trimmed and in lower case, follows the decision rules whatever its `a` tag says.
- `blocked: panel_action_replaces_response`: the signer already holds a 31403 with that `d` that is a supersession, uses
  a decision word or has no readable `action`. Storing the action would delete it.
- A signer's newer action on the panel replaces their older one (the kind is addressable), so a consumer applies the
  newest it sees and must not wait for each.

## Who consumes it

Rust consumers depend on `nostr-bbs-core` directly and need no copy; VisionClaw's server and its `vault` command line do.
A consumer that cannot link the crate copies this directory verbatim. None does today: the JavaScript agent runtime that
did is retired. Stratum's design documents (`docs/design/knowledge-and-history.md` in the Stratum repository) say it will
consume v1 and pin `patch_digest` and `base_revision` inside the signed 31402 `fields`; treat that as planned, not built.

## Regenerating

The test `governance_golden_files_match_the_crate` fails when any file is stale.
After an intended change to the contract:

```sh
UPDATE_GOVERNANCE_CONTRACT=1 cargo test -p nostr-bbs-core --test governance_contract_golden
```

Review the diff, commit it, and copy the directory to each consumer. A breaking
change belongs in a new `v2/` directory, not an edit to `v1/`.
