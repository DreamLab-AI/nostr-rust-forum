# Kanban cards and their board's zone

> **Status: the query is tested against SQLite only and has not been run against a live database.** It reads; it changes
> nothing. Removing anything it lists is an administrator's decision, row by row.

A card belongs to its board, so its zone is its board's zone (ADR-2035, note of 2026-12-22). The relay refuses a card
version whose zone tag says anything else, and a board keeps the zone it was first stored with.

| Relay answer | Meaning |
|---|---|
| `blocked: kanban_card_zone_mismatch` | the card version's zone is not its stored board's |
| `blocked: kanban_board_zone_fixed` | the board version's zone is not the stored one's (an admin's own boards are exempt) |
| `error: could not look up the board; retry` | storage failed; nothing was stored |

## Versions stored before the rule

They need no migration. The relay serves them only to their author and to admins, both clients leave them out, and the
approval gate does not take them for a card's earlier version. A card shows its newest version in the board's own zone.

To list them, from the repository root:

```
wrangler d1 execute <RELAY_DB_NAME> --remote --config <CONFIG> --json \
  --command "$(grep -v '^--' scripts/sql/cards-outside-their-boards-zone.sql)" > stray-cards.json
```

- Empty `results`: nothing to do.
- Read each row before judging it. `card_zone` empty or different may be an old tool or an import that left the tag out:
  its author, or anyone who may write to the zone, publishes the card again from the board.
- A row that should not be there: an administrator deletes that event by id (a kind-5, or a report resolved with
  "delete"; `relay-deletion-and-tombstones.md`). Delete ids from the list only.
- A row whose board was moved by its admin author: publish the cards again with the new zone.

A card whose board is not stored is not listed; it is judged by its own zone tag until the board exists.

The file names members' keys and private zones: delete it afterwards.

## Approvals

A request to move a card now names the card's text, and an approval admits a move of that text only
(`kanban_approval_text_changed`). Requests made before this change do not name it. While `KANBAN_APPROVAL_GATE` is `warn`
their moves are stored and logged; before setting `enforce`, ask again for any move still pending. If a card's title or
description is edited while a request is pending, cancel it and ask again.
