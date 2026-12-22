# Kanban cards and their board's zone

> **Status: the query is tested against SQLite only and has not been run against a live database.** It reads; it changes
> nothing. Removing anything it lists is an administrator's decision, row by row.

A card belongs to its board, so its zone is its board's zone (ADR-2035, note of 2026-12-22). The relay refuses a card
version whose zone tag says anything else, and a board keeps the zone it was first stored with.

| Relay answer | Meaning |
|---|---|
| `blocked: kanban_card_zone_mismatch` | the card version's zone is not its stored board's |
| `blocked: kanban_board_zone_fixed` | the board version's zone is not the stored one's (an admin's own boards are exempt) |
| `blocked: kanban_reference_zone_mismatch` | an intent, approval request or calendar event about a board does not carry that board's zone |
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

## What refers to a card

An agent intent (38000), a kanban approval request (31402) or decision (31403), and any other event that names a board or
card is read by the zone of that board: by those who may read it, the event's author and admins. The agent an intent names
in `p` reads that intent, on a signed-in connection, and nothing else by it. To let an agent read the board and its cards,
add its key to the allow-list with a cohort that may read the zone.

A decision that names no board, as the governance pages sign one, is read as the request it answers is; if that request is
not found, by its author and admins.

This applies at once to events already stored; there is nothing to migrate. To count them by board zone (no names, no
text; `other_tag` is how many carry another zone tag or none):

```
wrangler d1 execute <RELAY_DB_NAME> --remote --config <CONFIG> --json \
  --command "$(grep -v '^--' scripts/sql/kanban-requests-by-board-zone.sql)"
```

An agent or bridge that reads intents must sign in to the relay (NIP-42). In the auth worker's governance routes, kanban
cases go to admins and to whoever asked, and kanban decisions to admins; the board reads its requests from the relay.
Every other case is served as before. The retro client's approval requests made before it used the shared builder cannot
approve a move: cancel the move and ask again.

## Approvals

A request to move a card now names the card's text, and an approval admits a move of that text only
(`kanban_approval_text_changed`). Requests made before this change do not name it. While `KANBAN_APPROVAL_GATE` is `warn`
their moves are stored and logged; before setting `enforce`, ask again for any move still pending. If a card's title or
description is edited while a request is pending, cancel it and ask again.
