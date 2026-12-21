# Governance case ownership

Read-only checks for governance cases a live relay may still hold from before the kanban namespace rule (`cde42ae6`) and the case-holding refusal
(review r3, 2026-12-21). Nothing here changes data. Every step that would change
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
  `vc-elev-<slug>` or `vc-decelev-<slug>`, whose publisher now logs a failed
  publish with `case_held_by_another_request`): the case belongs to a member's
  request. Decisions on it bind to that request; the agent cannot take the id.
  Record the row (id, `createdBy`, `requestEventId`, state) and raise it with the
  owner. There is no in-band way to hand a case id to another author; editing or
  deleting the row is an unsigned change to a shared fact and needs the owner's
  recorded decision first. The agent can propose under a fresh id meanwhile.
- `registry = absent` on any other id: report it; leave it.

There is no automatic clean-up, by design.
