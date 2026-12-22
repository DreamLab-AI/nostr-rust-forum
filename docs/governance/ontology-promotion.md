# Ontology promotion — operator runbook

**What this is:** the human side of the corpus governance loop. Everything below
happens on the `ontology-governance` panel in the forum; you are the single
human signer (`PRD-sovereign-corpus` §2 Q7).

**Records:** forum [ADR-2013](../adr/ADR-2013-ontology-governance-panel-promote-demote-expiry.md),
[ADR-2011](../adr/ADR-2011-operator-task-properties-set-the-escalation-boundary.md)
(tiering), [ADR-2010](../adr/ADR-2010-durable-governance-outcome-receipts.md)
(receipts), VisionClaw ADR-2116 (what this replaced),
VisionFlow `PRD-sovereign-corpus` §3.3 (the state machine).

**Status, 2026-12-21: signing a decision does not change the page.** The agent runtime that applied signed decisions is
retired. Its replacement, an apply command for VisionClaw's `vault`, is not on that repository's default branch yet.
Until it is released, a signed decision is recorded by the forum and nothing writes it to the corpus. The forum half
described here (tiering, rationale, receipts up to `projection-committed`, expiry) works as stated.

---

## The state machine

```
Draft Concept                          working/, status: draft, unverified
      │
      │  vault propose <iri> --level content|schema
      │  ├─ Whelk inconsistency ────────┐
      │  ├─ SUBCLASS_CYCLE              ├─ BLOCKERS. Nothing is posted. Not
      │  ├─ RELATION_CONTRADICTION      │  your decision to make: a proposal
      │  └─ vocabulary violation ───────┘  with blockers never reaches you.
      ▼
machine-confirmed          verified: [process:vault/<ver>]
      │                    31402 ActionRequest on the ontology-governance panel
      │                    tier = panel properties ⊔ level ⊔ agent declaration
      │                    level: schema|demotion  ⇒  stakes critical  ⇒  HIGH
      │
      ├─ you sign 31403 Promote{iri} ──► case → promoted. (Demote{iri} on a demotion.)
      │                                  The page changes only when it is applied.
      ├─ you sign 31403 Reject ────────► receipt `rejected`. Nothing is written.
      │
      └─ 14 d unattended ─────────────► `escalated-on-age` receipt, then
         (panel deadline = stale_after)     `expired` receipt: case CLOSED without
                                            a decision. Page untouched.
stable ──► a conflict or a passed stale_after proposes its own demotion, which
           comes back to you as a `level: demotion` case, floored HIGH.
```

Exposure-level changes inside Loom (manifest, salience, budgets, ranking
weights) never reach this panel. They self-evolve under ADR-140 D6's paired-eval
gate with auto-revert and are ledgered, not signed. If one appears in your
queue, that is a bug — report it rather than deciding it.

---

## What you see, and what each field is for

A case in the `ontology-governance` inbox carries eight fields. They exist
because a signature you cannot justify is worse than no signature.

| Field | What it is | What to do with it |
|---|---|---|
| **Subject IRI** (`context_url`) | `urn:ngm:class:…` — the page's OKF `resource` | The subject of your decision. |
| **Vault page** | the `knowledge/pages/…` id | Open it in Obsidian before you sign. |
| **Level** | `content` \| `schema` \| `demotion` | `schema` and `demotion` are floored at tier **High**: they change what every other page means. |
| **Hypothesis** | the proposer's one-sentence claim | The thing you are agreeing or disagreeing with. If it is vague, reject — a hypothesis you cannot falsify is not a proposal. |
| **Frontmatter diff** | unified diff of the proposed frontmatter | The whole change. Nothing outside this diff is written. |
| **Content digest** | `sha256:…` of the proposed frontmatter | The case id and the 31402's `d` tag carry its hex, after a prefix in newer `vault` builds. |
| **Generation** | `visionGraph@<sha>` | Which build the diff was computed against. If it is far behind `main`, the diff may no longer apply — that is what expiry exists to catch. |
| **Expires** (`stale_after`) | 14 days from proposal | After this the case closes itself. |

**Rationale is mandatory on a High case** and is enforced by the relay before
the event is stored, not by the UI: at least 20 characters after trimming
(ADR-2011 §4). A 31403 without one is refused with `rationale_required`. This
applies to a script publishing directly as much as to you in the forum.

---

## What each decision does

### Promote → `Promote{iri}` (content and schema proposals)

The forum publishes a kind-31403 whose content is
`{"action":"promote","iri":"<iri>","reasoning":"…"}`. The IRI is in **your**
signed bytes, redundantly with the request's `context_url`, so a later edit to
the request cannot repoint your decision at a different page.

The case moves to promoted. The page does not change until the decision is applied (see the status note above).

### Reject

Receipt `rejected`. Nothing is written. The proposal is
dead; the proposer regenerates if it still believes the hypothesis.

### Demote → `Demote{iri}` (demotion proposals)

A `level: demotion` case offers **Demote** in place of **Promote**. Signing it agrees with the proposal: the case moves
to decided, and the page is deprecated once an apply command that follows the contract applies it. Nothing does that
today (see the status note above).

Each proposal has one adopting verb, so a signature cannot mean the opposite of the change it was given for. `promote` on
a demotion, or `demote` on any other proposal, is refused by the relay (`blocked: decision_level_mismatch`) and the case stays
open. A relay may hold one it took before 2026-12-22; it must be applied by nobody. `approve`, which a script may sign,
adopts either. A proposal whose level is missing or unknown can be adopted by nothing, so its card offers **Reject** alone. The rule and its vectors: `contracts/governance/v1/proposal-decision-vectors.json`.

### Do nothing

Two different things happen, and they are **not** the same, though on this
panel they fall due together:

1. **336 hours** (the panel's `max_pending_hours`, 14 days): an
   `escalated-on-age` side receipt. On its own it leaves the case **open**: it
   says "nobody has looked at this yet" and is a prompt, not a verdict.
2. **14 days** (`stale_after`): an `expired` side receipt and the case is
   **closed without a decision** — no `broker_decisions` row, because nobody
   decided anything. The page is untouched. This says "this diff no longer
   describes the page": the corpus has moved on, the digest no longer matches,
   and applying it would write stale frontmatter over newer.

A decision or appeal signed after that instant is refused even before the case is closed
(`blocked: proposal_expired`); a supersession that rejects is still taken (ADR-2013, note of 2026-12-21).

The panel deadline is set to match `stale_after` on purpose (forum ADR-2013), so
both sweeps land on the same five-minute cron tick rather than a day either side
of each other. Both receipts land on the same case, and that is the honest
history: *surfaced, then expired unattended*. If you want an earlier nudge than
fourteen days, it has to come from outside the panel: shortening
`max_pending_hours` alone would re-open the gap ADR-2013 closed. An expired proposal is not a
rejection — nothing was judged. The proposer regenerates from the current
generation.

---

## The receipt ladder

Every decision accrues receipts (ADR-2010). Four are the relay's; four are the
mutation owner's. Two are side receipts that never advance the ladder.

| Stage | Who writes it | What it certifies |
|---|---|---|
| `signed` | relay | valid signature, correlates to a case |
| `relay-accepted` | relay | the envelope passed the relay's checks. A relay `OK` on a decision means more: stored **and** projected. |
| `projection-committed` | relay | decision row, case state and receipt committed together |
| `projection-failed` | relay | terminal until a reconciliation retry supersedes it |
| `consumer-received` | the agent that raised the case, or an admin | it has read the decision |
| `applied` | the agent that raised the case, or an admin | the page was written |
| `not-applied` | the agent that raised the case, or an admin | the act was not carried out |
| `applied-manually` | operator | you did it by hand during an outage |
| `escalated-on-age` | cron | *side*: past the panel deadline, still open |
| `expired` | cron | *side*: past `stale_after`, closed without a decision |

**Reading them correctly.** The first four rungs each imply the ones before.
The three application outcomes do **not**: `applied`, `not-applied` and
`applied-manually` are mutually exclusive claims about the world, exactly one of
which is true. Never reduce them with `max()` — treat them as a set, and if you
ever see more than one on a decision, surface it as the contradiction it is
rather than resolving it.

A decision with no application receipt has not been applied, or nobody has reported it.

**Correlation.** The case id is the 31402's `d` tag, `broker_cases.id` and the `case_id` on every receipt. To follow one
decision:

```
forum   GET /api/governance/cases/<case id>              state and effective tier
forum   GET /api/governance/decisions?case_id=<case id>  the signed decision and your rationale
relay   GET /api/governance/receipts?case=<case id>      the receipt stages
```

---

## Failure modes worth recognising

| Symptom | Cause | What to do |
|---|---|---|
| A proposal you expected never appears | It had blockers (Whelk inconsistency, subclass cycle, relation contradiction, vocabulary violation). Blocked proposals are never posted. | Read `vault conflicts` / `vault gate` output. This is correct behaviour — an inconsistent ontology is not yours to approve. |
| A case shows `medium` when you expected `high` | The 31402's `level` tag is missing or misspelled. An unrecognised level falls back to `content`, the loosest. | Reject it. A schema change that arrived mistyped is a proposal you cannot trust the tiering of. |
| A `system:` actor tried to resolve a High case | A reasoner attempted to close a case reserved for a person. Refused by the relay. | Expected. Nothing to do; it is the floor working. |

---

## Verifying the loop without touching the corpus

```sh
scripts/e2e-ontology-promotion.sh
```

It signs real 31402/31403 events, asserts the `High` floor, and runs the relay's own projection and expiry SQL against
SQLite loaded from this repository's migrations. Its apply step (step 4) still targets the retired agent runtime: without
a checkout of it the script records a failure there and exits 1. It does not test the replacement in VisionClaw.
