# Kanban contract v1

The wire contract for dispatching a kanban card to an agent and returning the
result for a decision (ADR-2035). `nostr-bbs-core`
(`crates/nostr-bbs-core/src/kanban.rs`) implements it. This text is contract
amendment 1.2; it adds to the governance contract (`contracts/governance/v1/`,
revision 1.1) and changes nothing in it.

Status: proposed. ADR-2035 is not accepted; its Decisions 1, 3 and 5 were
amended by the owner on 2026-12-22, Decision 3 to put the result on the approval
request, as below. No
relay or client in this repository writes an agent column or a result request.

"A signer's note" below is a proposed addition to amendment 1.2, not accepted
either.

`agent-column-vectors.json` gives boards, references, intents, result requests,
notes and card histories with the expected answer or refusal token for each. Its ids
and signatures are placeholders: it tests parsing and rules, not signatures.

## References

A prompt or result is named by `https://…#sha256=<64 lower-case hex>`
(`PinnedRef`); a run record by an `https` URL, with any one fragment allowed
(`RunRef`). Both are at most 1024 bytes, the most the forum's agent signer can
be set to accept for one tag value, and hold visible ASCII only: no space,
control, invisible or non-ASCII character. The host is a lower-case DNS name or
dotted IPv4 address, with an optional port; user information and IPv6 literals
are refused. No label starts or ends with a hyphen. A host whose last label is a
number, decimal or `0x` hex, must be an IPv4 address of four decimal parts. A
reference is never rewritten.

Parsing is no address policy: a host that names a loopback, private or
link-local address, directly or through DNS, is accepted. Whoever fetches a
reference needs an address policy of its own.

The result and run references of a result request are each at most 512 bytes;
a prompt reference may be 1024.

## Agent columns

Board tag `["agent_col", <col-id>, <agent-pubkey>, <prompt-ref>]`. A column
dispatches only when all of these hold; otherwise it dispatches nothing
(`agent_column`, `validate_agent_columns`):

- the deployment has agent columns switched on (off unless it says otherwise);
- exactly one tag names the column, and it has four elements;
- the board defines the column; column ids are unique, every column has an
  order, and the column and the one after it each have an order of their own;
- the column directly after it is an approval column;
- the key is 64 lower-case hex, is not the board's author and is not a forum
  admin's (`agent_col_agent_is_admin`);
- the board's author is a forum admin (ADR-2035 decision 1), whoever the board
  lists as maintainers;
- the prompt is a `PinnedRef`;
- the board carries no `zk` tag;
- the caller's registry lookup lists the agent as active.

A deployment switches agent columns on only where the relay's
`KANBAN_APPROVAL_GATE` is `enforce`.

Only forum admins set up agent columns. A client asks the relay whether the
board's author is an admin at the time it uses the column, and does not rely on
an earlier answer: admin status can change after the board is accepted. The same
holds for the agent's key, which must be no admin's. The functions that read an
agent column take those answers from `is_admin`: `Some(true)`, `Some(false)`, or
`None` when the lookup failed or is missing, which refuses the column for either
key. Turning a failed lookup into `None` is the client's duty for both keys:
answering `Some(false)` for it would admit the agent's. This changes nothing
about who may write or move cards.

A board without the tag reads exactly as before. The caller verifies the board's
signature.

## Intents (kind 38000)

Tags: `d`, `p`, `actor`, `a`, `board`, `card_d`, `card_version`, `zone` when the
card has one, `prompt` for an agent column, `expiration`.

**`d`.** Kind 38000 is addressable, so each dispatch has its own `d`. The two
builders in this crate write

    d = "kanban-intent:" + hex(SHA-256(
          "kanban-intent-v1" \n card_version \n agent \n prompt-or-empty \n
          hex(SHA-256(content bytes))))

with no final newline. Any reader can recompute it. Another card version, agent,
prompt or task text gives another `d`; publishing the same dispatch again
replaces only itself. A reader accepts an intent with no `d` (written before this
amendment) and refuses one whose `d` is not the derived value.

**Growth.** Each intent is kept under its own `d`, so each carries a NIP-40
`expiration` seven days after `created_at`. The relay refuses an expired event
and its scheduled sweep deletes expired ones. This bounds how long each lives,
not how fast they are written.

**Content.** "Send to agent" (`create_agent_intent_signer`) writes the content
it wrote before this amendment: `type` (`kanban_card_task`), `title`,
`description`, `board`, `card_d`, `column`, `due` and `instructions`. The intent
for an agent column (`create_agent_prompt_intent_signer`) writes only `type` and
`instructions`; the board, card and card version are in its tags, and the agent
reads the card itself, with its own access. With a `prompt` tag the content is
an object of exactly `type`, which is `kanban_card_task`, and the string
`instructions`: a reader refuses another or a repeated key. Without a `prompt`
the content is not judged.

A reader refuses a repeated `zone` or `expiration` tag, and an `expiration` that
is not a number (`parse_agent_intent`).

**`prompt` is a tag**, so that a reader finds, counts and compares it with the
board without parsing content.

**Who can read it.** Tags are not encrypted. The prompt intent is refused for a
card carrying `zk`, and for a zone-bound card unless the caller states that
nobody can read the intent who cannot read the card
(`IntentReaders::WithinCardReaders`). Whoever reads an intent signs in to the
relay (NIP-42), as the agent named in `p` or as a reader of the zone. A "Send to
agent" intent carries the card's title and description, so an agent with no
access to the zone can work from it, but cannot see later versions. An
agent-column intent carries only instructions, so its agent needs a cohort that
may read the zone.

## Results (kind 31402)

The agent returns a result on a kanban approval request and signs no card. The
request is the kanban approval request, `card_text` tag included, with
`["result", <ref>]`, `["run", <url>]` and `["card_version", <event-id>]` (the
version it worked from), once each. The content's `fields` carry `card_title`
and repeat `card_d`, `board`, `target_col`, `result`, `run` and `card_version`
as the tags have them. `reasoning` is exactly three lines:

    Move card <card_title> to column <target_col>
    Result: <ref>
    Run: <url>

where `<card_title>` and `<target_col>` are written as JSON string literals, so
that neither can end its own quotation, with, optionally, ` — <note>` at the end
of the first, so a client that knows
nothing of the tags still shows the result and run
(`create_card_result_approval_request_signer`, `read_card_result`).

The builder and the reader hold the card title, the card id and the target
column to `quoted_request_text`, the rule of the plain approval request: three
tests, in this order:

1. No refused character: U+0000-001F, U+007F-009F, U+00AD, U+034F, U+061C,
   U+115F-1160, U+17B4-17B5, U+200B, U+200E-200F, U+2028-202E, U+2060-206F,
   U+2800, U+3164, U+FEFF, U+FFA0, U+FFF0-FFFB, U+13430-1343F, U+1BCA0-1BCA3,
   U+1D173-1D17A, U+E0000-E0FFF (`is_refused_request_char`). U+200C, U+200D, U+FE00-FE0F, U+180B-180F and white space are
   allowed within visible text.
2. Something visible (`has_visible_text`): at least one character that is not
   white space, not refused, and not U+200C, U+200D, U+FE00-FE0F, U+180B-180F,
   U+FFFC, U+13441-13442, U+16FE4 or U+1D159. A combining mark alone counts.
3. At most 200 characters.

The note holds no refused character: the builder writes each as a space.

A request has one each of `d`, `k`, `a`, `board`, `card_d`, `target_col` and
`card_text`, and at most one `zone` and one `e`. One of these nine twice or
without a value is refused, as is a repeated result tag; `read_card_result`
ignores other tags. `a` is exactly `30302:<pubkey>:<card_d>`, with a key of 64
lower-case hex: the card version the agent worked from. A request that also
claims another case or panel is refused (`card_result_other_case`): one with any
`panel` tag, or an `e` whose fourth element is `appeal` or `supersedes`. The
approver's check refuses the same, and the builder writes neither.

A board takes a result request only when its signer is the agent of an agent
column, its target is the approval column directly after that column, and its
`zone` tag, if it has one, is the board's zone. A
person's client must check both, the signer and the target column, before it
writes anything on a result.

The decision binds the 31402, so the result is part of what is approved. An
attached result applies nothing: `check_approved_entry` refuses the move with no
decision or with a rejection (test
`a_result_request_moves_nothing_without_an_approval`). The relay enforces this
when `KANBAN_APPROVAL_GATE` is `enforce`; under `warn`, the default, it logs the
refusal and stores the event. Admins pass the gate.

## Which text a result is for

Two tags of the request speak of the card:

- `card_text`, the SHA-256 of the title and description, is what is enforced:
  `check_approved_entry`, and so the relay's gate, admits a move of that text
  only, and whether a card still matches a result is decided by it.
- `card_version` records what the agent worked from.

The digest is the rule because a relay keeps only an author's newest version of
an addressable event: once the card is written again, a reader cannot rely on
holding the `card_version` event. A caller that does hold it refuses a request
whose `card_text` is not that version's.

A board's cards are the versions it holds: those naming its coordinate and zone
(`KanbanBoard::holds`, `fold_board_cards`). A version from anywhere else decides
nothing about a card, the current one or one a request names.

A board that gains or changes its zone no longer holds its earlier card
versions. Until a card is published again, a result for it reads `changed`, and
one the board no longer takes is not listed.

A request **was made from different text** when the reader holds its
`card_version` event and that version's title and description do not have the
`card_text`, or holds a version that does have it (that one or the current one)
under a title other than `fields.card_title`.

A card **matches** a result when its current version is one the board holds, its
author is accepted, it is not deleted, and
its title and description have the request's `card_text`. An author is accepted,
on a zone board, when the key may write to that zone; on a board with no zone,
when it is the board's author or a maintainer. A change of assignees, due date
or rank does not end the match.

## Decisions

The caller says what it knows of each request's decision: approved, rejected, or
none known. `request_decision` reads it from the 31403s by the same rule as the
card's badge: the latest by an admin, not signed by the requester, that binds
the request.

## A signer's note (proposed)

An agent intent (38000) and a decision (31403) may each carry one

    ["note", <text>, <UTC time>]

for example `["note","Confirmed in the VisionClaw headset","2026-01-31T09:30:00Z"]`.
It is inside the signed event, so it is the signer's own remark, and only that:
anybody can write anything in their own.

- **No rule reads it.** Nothing that admits, refuses, counts, orders or matches an
  event looks at the tag. An event with a note, without one, or with a malformed one
  is treated alike. The `d` of an intent is not derived from it, so the same dispatch
  with and without a note replaces itself.
- **Form.** Exactly three elements, once in the event. The text passes the three tests
  of `quoted_request_text` above, 200 characters at most among them. The time is
  `YYYY-MM-DDTHH:MM:SSZ` and exists.
- **Replaced.** A task sent again replaces the one before at the same `d`, its note
  included: without a note, none is shown.
- **What a reader shows** (`read_signer_note`): the text and the time, as plain text,
  under a label saying that the signer wrote it and nobody checked it. A note of another
  form, or on another kind, shows nothing; it is no reason to hide or refuse the event.
  The time is the signer's statement too and replaces no `created_at`. Every run of
  white space in the text is shown as one space, so that a text cannot lay out lines of
  its own. A time more than ten minutes after the event's `created_at` is not shown; a
  reader says so in its place.
- **Where a reader limits the notes it lists**, those on intents and those on decisions
  are counted apart: any member may send an intent, and must not push an approver's note
  out of sight. With a limit of five, five newer decisions by other admins or reviewers
  still push a note off the card; the signed decision itself stays on record.

A reader or relay that does not know the tag ignores it, as it does any other tag it
does not know. The vectors under `notes` give what is shown.

## What an approver's client checks before it signs

`card_text` is the requester's statement. These are requirements on a client
that signs a 31403 approving a kanban approval request, plain or with a result.
Rejecting needs no check.

The check is pure:

    card_to_approve(board, versions, request)
        -> Result<MoveToApprove { card, column }, CardCheckRefusal>

It first asks `check_request_form(request)`, which judges the tags alone,
whatever the board and the card show. The first of these that holds is the
answer:

1. not a kanban approval request: `NotForThisBoard`;
2. `d`, `e`, `k`, `a`, `board`, `card_d`, `target_col`, `card_text` or `zone`
   twice or without a value: `UnclearTag`;
3. `d`, `a`, `board`, `card_d` or `target_col` absent: `MissingTag`; then
   `card_text` absent: `TextNotNamed`;
4. another case or panel: a `d` outside the kanban namespace, an `a` other than
   `30302:<64 lower-case hex>:<card_d>`, a `panel` tag, or an `e` marked
   `appeal` or `supersedes`: `OtherCase`;
5. `board` other than `30301:<64 lower-case hex>:<d>`, with a `d` that is not
   empty: `BadBoard` (vectors under `request_forms`).

Then it judges the board and zone (`NotForThisBoard`), the card
(`CardNotShown`), its text (`TextDiffers`) and the column (`ColumnNotShown`).
It folds the stored versions with `fold_board_cards`, and recomputes
`card_text_digest` from the card's title and description. It refuses a request
that is not about one card move on this board, that says one of the tags it
depends on twice or blank, or whose `card_text` is not that of the card
(`CardCheckRefusal` lists the reasons). A request for an agent's result built by
this crate passes it while the card has the text it names.

The approval screen shows the card's title and description and the column as
returned, never as `reasoning` gives them.

## What a reader shows

`requests_answering_card` lists each result request that the board takes, and
each that the card's `pending_move` names. A request that the board does not
take and no `pending_move` names is not listed, because anyone can publish one.
Pass requests whose signature the client has verified and whose signer is a
registered agent, and also the request a `pending_move` names, whatever the
registry now says. The first row that applies decides the standing:

| Standing | When | Show |
|---|---|---|
| `rejected` | the decision known to the caller rejects the request | the result, rejected |
| `not_taken` | `pending_move` names the request and this board does not take it: the signer is not the agent of a column that leads to the target, the board's author is not an admin, or the agent is one | "this board does not take this request; it may have changed since" |
| `other_text` | the request was made from different text | "made from different text" |
| `moved_on` | matches and is in the request's target column | the card has moved on |
| `named` | matches, in the agent column, and `pending_move` names this request and its target | the result under decision |
| `open` | matches, in the agent column, no `pending_move` | the result, available |
| `not_chosen` | matches, in the agent column, `pending_move` names another request | the result, set aside |
| `changed` | anything else: other text, deleted, or in another column | "the card changed after this result was made" |

The list is ordered `named`, `not_taken`, `open`, `not_chosen`, `moved_on`,
`rejected`, `other_text`, `changed`; then newest first, then lowest id. None is
chosen automatically, and `pending_move` names at most one.

`moved_on` does not say which request moved the card. The move carries no
`pending_move`, and the relay keeps only an author's newest version, so no held
version is sure to show it.

## What a person's client checks before it writes

The client writes the card version with `pending_move`, then, once the request
is approved, the move. `check_approved_entry` judges the move against the
`pending_move` version, whenever that was written.

1. **Before `pending_move`** (`check_before_pending_move`): the board takes the
   request, it is not rejected, and the card stands `open`.
2. **Before the move** (`check_before_move`): the board takes the request, the
   card stands `named`, and the request is approved. The move is the current
   version, with its assignees, due date and rank, in the target column and with
   no `pending_move`.
3. **Clearing** a `pending_move` that will not be carried out: a client must
   offer it when the request is rejected, and likewise for `not_taken`,
   `other_text` and a move the relay refuses. It writes the current version
   without `pending_move`; other results for the same text then stand `open`.

If a check fails the client writes nothing. None needs a version the client saw
earlier, so they hold after a reload or on another device.

**Limit: a used or lapsed approval.** Nothing a client can read says that an
approval has already admitted a move: the relay records that for itself, and the
moved card may since have been written again. An approval also lapses after a
time the operator sets, or when the decider stops being an admin. So a card
moved on a result and then moved back to the agent column lists that result
`open`, approved, and both checks can pass; the relay, when it enforces, then
refuses the move and the card keeps its `pending_move`. The person sees a move
that stays pending on an approved request. They clear it as in step 3; for the
result to be applied again, the agent raises a new request and it is approved.
