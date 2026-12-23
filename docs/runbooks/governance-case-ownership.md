# Governance case ownership: squatted case ids and legacy kanban requests

Read-only checks for two kinds of case a live relay may still hold from before the
kanban namespace rule (`cde42ae6`) and the case-holding refusal (review r3,
2026-12-21). Nothing here changes data. Every step that would change
a case is a decision for the forum's owner, recorded before it is made.

## Background

A governance case (`broker_cases`) belongs to the first kind-31402 that opens
it, keyed by its `d`. A later 31402 with the same `d` takes the case only when it
is by the same author, the case is still undecided and the request is newer.
Since 2026-12-21 the relay answers any other such request `OK false` with
`blocked: case_held_by_another_request` and does not store it (governance
contract v1, `request-case-holding-vectors.json`). Before that, it stored the
request, answered `OK true` and left the case with the first author.

## 1. Cases whose creator is not a registered agent

Since `cde42ae6`, only an active `agent_registry` key may open a case outside
the `kanban-approval:` namespace. A case outside the namespace whose creator is
not such a key was opened either by a member's kanban-shaped request before that
rule (KF-39), or by an agent that has since been deactivated.

List them with the admin route (NIP-98, admin key):

```
GET /api/admin/governance/unregistered-cases?limit=200
```

Each entry carries `id`, `category`, `state`, `createdBy`, `requestEventId`,
`createdAt`, `title` and `registry` (`absent`: no registry row; `inactive`: a
deactivated agent). `truncated: true` means there may be more than `limit`
rows. The same query in the D1 console:

```sql
SELECT c.id, c.state, c.created_by, c.created_at,
       CASE WHEN a.pubkey IS NULL THEN 'absent' ELSE 'inactive' END AS registry
FROM broker_cases c LEFT JOIN agent_registry a ON a.pubkey = c.created_by
WHERE substr(c.id, 1, 16) <> 'kanban-approval:'
  AND (a.pubkey IS NULL OR a.active <> 1)
ORDER BY c.created_at;
```

Do not use `LIKE 'kanban-approval:%'`: `LIKE` ignores case and reads `_` as a
wildcard, while the relay's namespace rule is an exact byte prefix.

What to do with each row:

- `registry = inactive`: an agent that was registered when it opened the case.
  Normally nothing; the case and its decisions are genuine.
- `registry = absent` and the id is one an agent needs (for example VisionClaw's
  `vc-elev-<slug>` or `vc-decelev-<slug>`; its later request for that id is
  refused with `case_held_by_another_request`, which a publisher must treat as a
  failed publish): the case belongs to a member's
  request. Decisions on it bind to that request; the agent cannot take the id.
  Record the row (id, `createdBy`, `requestEventId`, state) and raise it with the
  owner. There is no in-band way to hand a case id to another author; editing or
  deleting the row is an unsigned change to a shared fact and needs the owner's
  recorded decision first. The agent can propose under a fresh id meanwhile.
- `registry = absent` on any other id: report it; leave it.

There is no automatic clean-up, by design.

## 2. Legacy kanban approval requests without the `kanban-approval:` prefix

Kanban approval requests made before the client wrote `d = kanban-approval:<random>`
still exist as cases. The client's decision builder refuses to decide them
(`KanbanError::RequestOutsideKanbanNamespace`). The board now says so on the
card, with an "ask again" badge, the notice "This request predates the current
format: ask again." and an "Ask again" button that raises a new request in the
namespace (`nostr_bbs_core::kanban_request_predates_namespace`); Approve and
Reject are not offered for it. The relay itself would still accept an older
client's or a script's decision on one. Count them:

```sql
SELECT count(*) FROM broker_cases c
JOIN events e ON e.id = c.nostr_event_id
WHERE EXISTS (SELECT 1 FROM json_each(e.tags) t
              WHERE json_extract(t.value, '$[0]') = 'k'
                AND json_extract(t.value, '$[1]') = '30302')
  AND substr(c.id, 1, 16) <> 'kanban-approval:';
```

A legacy kanban request whose `d` was a governance id also appears in section 1.
A case whose request event is no longer stored is not counted (the join drops
it); `SELECT count(*) FROM broker_cases WHERE nostr_event_id NOT IN (SELECT id
FROM events)` shows how many such cases there are in total.

What to do: nothing to the data. A member whose card shows the notice asks
again from the card, which makes a request in the namespace. Whether to close
the old cases is the owner's decision.

## 3. Per-agent case-id prefixes (added 2026-12-21)

Since commit `716adfbe` (ADR-2024 option 2, the coordinator's recommendation, which the owner may reverse) every
registered agent may be given a case-id prefix, and a non-kanban, non-appeal 31402 must have a `d` inside its author's
prefix. The relay var `GOVERNANCE_CASE_NAMESPACE` decides what happens otherwise: `warn` (the default) admits and logs;
`enforce` refuses before storage (`blocked: case_id_outside_agent_namespace`, or `blocked: agent_case_prefix_unassigned`
for an agent with no prefix). The relay publishes the mode in NIP-11 (`nostr_bbs.case_namespace.mode`).

In order, for an operator:

1. Deploy the relay (migration `0020` is applied by its schema pass; `applying-pending-relay-schema-changes.md`) and the
   auth worker from the same commit. Leave `GOVERNANCE_CASE_NAMESPACE` at `warn`.
2. **First step: assign VisionClaw's panel key the prefix `vc-`** (its ids are `vc-elev-<slug>`, `vc-decelev-<slug>` and
   `…--<n>`, so nothing it publishes changes):

   ```
   POST /api/governance/agents/case-prefix   (NIP-98, admin)
   {"pubkey": "<visionclaw panel key, 64 hex>", "case_prefix": "vc-"}
   ```

   `200` stores it; `409` names another agent whose prefix overlaps; `404` means the key is not registered.
3. Assign every other agent that publishes 31402s a prefix covering its ids. List the agents and their
   prefixes with `GET /api/governance/agents`. The key that runs VisionClaw's `vault propose` depends on its build: a build
   whose ids start `vault-` gets the prefix `vault-`; an earlier build uses a bare hex digest as `d`. An agent whose ids
   share no prefix cannot be covered: raise it with the owner before step 5.
4. Watch the `warn` phase: `wrangler tail` lines `case namespace (warn): would refuse ...`, and the `namespace` block of
   `GET /api/admin/governance/unregistered-cases` (`counts.unassigned`, `counts.outside`, `counts.squatted`, with the rows).
   New warnings should stop once every publishing agent has a prefix. A `squatted` row (a case inside an agent's prefix
   opened by another key) is recorded and raised with the owner as in section 1; it is never rewritten.
5. Only with the owner's decision, set `GOVERNANCE_CASE_NAMESPACE = "enforce"` and redeploy the relay. Check NIP-11 shows
   `"mode": "enforce"`.

Rolling back is setting the var to `warn` again; prefixes stay assigned and inert.
