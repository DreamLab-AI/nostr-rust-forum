# Kanban cards and their board's zone

> **Status: the query is tested against SQLite only and has not been run against a live database.** It reads; it changes
> nothing. Removing anything it lists is an administrator's decision, row by row.

A card belongs to its board, so its zone is its board's zone (ADR-2035, note of 2026-12-22). The relay refuses a card
version whose zone tag says anything else, and a board keeps the zone it is stored with. Its author can still delete the
board and publish it again with another zone; that gives no access to anyone else's zone, and its old cards then no longer
match it.

| Relay answer | Meaning |
|---|---|
| `blocked: kanban_card_zone_mismatch` | the card version's zone is not its stored board's |
| `blocked: kanban_board_zone_fixed` | the board version's zone is not the stored one's (an admin's own boards are exempt) |
| `blocked: kanban_reference_zone_mismatch` | an intent, approval request or calendar event about a board does not carry that board's zone |
| `blocked: referenced event unknown` | a card, intent, approval request or calendar event names a board that is not stored, or that its author may not read |
| `blocked: kanban_zone_empty` | a board's or card's zone tag names no zone: its value is empty or missing (admins included) |
| `blocked: kanban_request_unclear_tag` | an approval request says something twice, or leaves it blank |
| `blocked: kanban_request_missing_tag` | an approval request lacks a tag every card move has |
| `blocked: kanban_request_other_case` | an approval request also claims to be about something other than a card move |
| `blocked: kanban_request_bad_board` | an approval request names something that is not a board |
| `error: could not look up the board; retry` | storage failed; nothing was stored |

## Deployment

The whole order is here; other sections say what each step is about.

1. Count the boards and cards that name no zone, and settle every row ("Boards and cards that name no zone"). Do this
   before the relay is deployed: the relay's rule on them has no switch, and from then on a card on such a board cannot be
   edited, by an administrator either, until the board is settled.
2. Check that every service that reads intents signs in on the subscription that asks for them, with a key the intents
   name in `p` or one that may read the board's zone.
3. Deploy the relay and the auth worker with `KANBAN_APPROVAL_GATE` at `warn`. Earlier forum clients keep working: their
   approval requests do not name the card's text, and in `warn` they are logged and stored. The retro client of
   `1.0.0-beta.26` sends requests that the relay does not take for kanban requests, so this check does not log them. Then
   run the count of step 1 once more, for what was stored in between.
4. Deploy both clients, close behind.
5. Cancel pending `kanban-move-` requests, and any that do not name the card's text (`card_text`), and ask again.
6. Wait until members' installed apps have updated. The relay's log then has no new line
   `kanban request form (warn): would refuse: kanban_request_missing_tag`, and no unexpected `kanban approval gate (warn)`.
7. Set `KANBAN_APPROVAL_GATE` to `enforce` and deploy the relay again (Decision 5 of ADR-2035). Earlier clients must be
   gone before `enforce`, and the relay must be one that judges requests with `check_request_form` (see `CHANGELOG.md`):
   do not set `enforce` on an earlier build.

To undo step 7, set it back to `warn`. Optional at any time: count the requests, decisions and intents by board zone
("What refers to a card"). The count is a lower bound.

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

A card whose board is not stored is not listed. A stored one is read by its own zone tag, and takes no new version until the
board is stored again (`blocked: referenced event unknown`, administrators included). To remove one, use a kind-5 that
names its event id.

The file names members' keys and private zones: delete it afterwards.

## Boards and cards that name no zone

The relay refuses a board or card whose zone tag names no zone, whoever signs it. A zone with an empty id is refused when
the configuration is checked, and left out if it is deployed all the same. Nothing stored earlier is changed or deleted.
To count and find it (event ids, no names, no text):

```
wrangler d1 execute <RELAY_DB_NAME> --remote --config <CONFIG> --json \
  --command "$(grep -v '^--' scripts/sql/kanban-empty-zones.sql)"
```

Empty `results`: nothing to do. Otherwise settle every row, boards before their cards. The tag does not say which zone was
meant, so ask the author. A `zone` that is a name comes from another tag on the same event: check that it is the right one.

- **An administrator's own board**: the administrator publishes it again with the right zone, or with no zone tag if none
  was meant.
- **A member's board**: a new version with another zone is refused (`kanban_board_zone_fixed`). The author deletes the board
  with a kind-5 that names its event id, then publishes it again with the right zone.
- **An author who cannot be reached**: an administrator deletes the event with a kind-5 that names its id. Agree with the
  administrators first what happens to a board.
- **A card**: once its board is settled, anyone who may write to the zone publishes it again with the board's zone. To
  remove one, use a kind-5. The Delete button on the board publishes a new version of the card, which the relay refuses
  while the card's zone tag names no zone.

## What refers to a card

An agent intent (38000), a kanban approval request (31402) or decision (31403), and any other event that names a board or
card is read by the zone of that board: by those who may read it, the event's author and admins. The agent an intent names
in `p` reads that intent and nothing else by it. To let an agent read the board and its cards, add its key to the
allow-list with a cohort that may read the zone. A "Send to agent" intent carries the card's title and description, so an
agent without that cohort can work from it, but cannot see later versions. An agent-column intent carries only
instructions, so its agent needs the cohort.

A decision that names no board, as the governance pages sign one, is read as the request it answers is; if that request is
not found, by its author and admins.

There is nothing to migrate. To count these events by board zone (no names, no text; `other_tag` is how many carry another
zone tag or none; events that name no stored board are not counted, so the totals are a lower bound):

```
wrangler d1 execute <RELAY_DB_NAME> --remote --config <CONFIG> --json \
  --command "$(grep -v '^--' scripts/sql/kanban-requests-by-board-zone.sql)"
```

Agents and bridges read intents over an authenticated connection (NIP-42), with a key the intent names in `p` or one that
may read the board's zone. An intent that names no board and has no zone is for its author, that key and admins.

In the auth worker's governance routes, kanban cases go to admins and to whoever asked, and kanban decisions to admins; the
board reads its requests from the relay. Every other case is served as before.

The retro client's approval requests made before it used the shared builder cannot approve a move, and a decision on one is
read only by its author and admins.

## Approvals

A request to move a card now names the card's text, and an approval admits a move of that text only
(`kanban_approval_text_changed`). Requests made before this change do not name it. While `KANBAN_APPROVAL_GATE` is
`warn`, a move with no approval is stored and only logged: the approver's check protects the decision, not the board. If
a card's title or description is edited while a request is pending, cancel it and ask again.

Both clients show the approver the card as its board has it now, with the column asked for, and accept Approve only when
the request names that text; Reject always works. A request that says something twice, blank or not at all, that also
names another panel or case, or that names a column the board does not have is listed with that reason and cannot be
approved. A card the relay refused or did not send in time is reported as not loaded, with a button to try again. A
kanban request is never amended, delegated or promoted. The requester's own words are shown apart and marked as theirs.
A request made before it named the text, or before the shared builder, is listed with the reason it cannot be approved:
reject it and ask again. A request is not made for a card whose title or id, or a column whose id, is over 200
characters, shows nothing, or holds a control, separator, text-direction or invisible character. The message gives that
character's code point: change the title. The flags of England, Scotland and Wales are built from such characters.

With `KANBAN_APPROVAL_GATE` at `enforce` the relay refuses to store a kanban request in a form that no approver could
sign for, by the approver's own rule (`card_to_approve`), whoever sends it. At `warn` it logs the reason, without
the event's id, its author or its board, and stores the request unless another rule refuses it. When several reasons
hold, the answer is the first of these, whatever the order of the tags:

1. `kanban_request_unclear_tag`
2. `kanban_request_missing_tag`
3. `kanban_request_other_case`
4. `kanban_request_bad_board`

The check that a kanban request's `d` starts with `kanban-approval:` comes before all four, and so answers for a missing
`d`. The board's zone is looked at after them. The relay does not judge whether the board, card or column exists, or the
card's text: those can change after the request is made, and the approver is shown them.

Limits of the governance pages:

- They load the newest 200 governance events, so an older open request is not listed.
- While a batch of cards is being answered, an older version of a card can show briefly. Approving it approves the text
  the request names, and the relay holds the move to that text.
- If the relay refuses to send changes, or stops, the page says that cards have stopped updating, with a button that
  loads them all again.

## Finding what the gate's log is about

The log of the kanban gate gives the reason and nothing else: no event id, author, board, card or text, in either mode. A
refusal while the gate is `enforce` is not logged; its sender gets the reason in the answer. The lines are:

- `kanban approval gate (warn): would refuse: <reason>`, a card move or a deletion that `enforce` would refuse;
- `kanban request form (warn): would refuse: <reason>`, an approval request that `enforce` would refuse;
- `kanban approval gate: board read failed` and `kanban deletion gate: target read failed`, storage errors in either mode;
- the mode in use, once for each start, or, if the value of `KANBAN_APPROVAL_GATE` is not recognised, a warning that
  quotes it.

To find the requests to cancel and ask again (`kanban_request_missing_tag` for the card's text), those with no decision
first:

```
wrangler d1 execute <RELAY_DB_NAME> --remote --config <CONFIG> --json \
  --command "$(grep -v '^--' scripts/sql/kanban-requests-without-card-text.sql)"
```

To find cards that stand in an approval column with no recorded approval:

```
wrangler d1 execute <RELAY_DB_NAME> --remote --config <CONFIG> --json \
  --command "$(grep -v '^--' scripts/sql/kanban-moves-without-approval.sql)"
```

Read each row of the second list before judging it. It also shows cards that an administrator moved and a member then
edited, and cards moved before the relay had the gate. A version that was replaced or deleted since is in neither list.
Nor does the second list show a card that was approved for the column once, left it, and was moved there again without
an approval. When one member made all of those moves, the relay keeps only their newest version of the card, so the
records are the same as for an edit of the approved card. When another member moved the card out, that member's version
is still stored and shows it, unless they changed or deleted it since.

Both lists hold event ids and members' keys: delete a saved copy afterwards.

## Deleting

A member deletes their own versions. An administrator, and a member an administrator has raised to trust level 3, may
delete any card, in any zone (`docs/IDENTITY-keys-and-trust.md`). This is older than the zone rule and unchanged.
