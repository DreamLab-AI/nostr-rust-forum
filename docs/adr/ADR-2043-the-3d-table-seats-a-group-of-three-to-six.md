---
id: ADR-2043
title: The 3D table seats a group of three to six round the rail
date: 2026-12-02
decision_status: accepted
implementation_status: complete
activation_status: live
supersedes: []
superseded_by: []
verified_commit: "db1a5cf (the base this change was verified on)"
owner: jjohare
review_trigger: the group table maximum rising above six (`table3d/layout.js` MAX_SEATS, `table3d.rs` MAX_SEATS); any change to the seat ring, the deck and muck spots or the card atlas; a vendored-engine update (the scene is held to the multi-way fixture); a proposal to animate seats joining or leaving mid-session
repo: nostr-rust-forum
domain: BASELINE-architecture.md
evidence_class: source+test
acceptance_boundary: Node tests establish that every footprint on the felt is clear of every other and of the rail at two to six seats (heads-up as the control), that the director lands every recorded and generated multi-way hand of three to six seats from every seat with no drift, with side pots, splits, run-outs, refunds and fold-outs all present at every size, and that picks and inspection groups find every seat. Native and wasm builds establish the page and component compile and their unit tests pass. They do not establish how the scene looks on a device. Two group hands played in 3D on the deployed site on 2026-12-02 (Live evidence) support the live status.
---

# ADR-2043 — The 3D table seats a group of three to six round the rail

## Context

ADR-2041 Decision 4 kept every group table flat because the 3D scene placed things by side: the hero
`near`, the one opponent `far` (`table3d/layout.js` `sideOf`). The engine, the seat view and the scene's
director were already seat-count agnostic. The two-seat assumption lived in the layout, in fixed id lists
(nine cards, five chip piles), in the overlay's two name tags, in picking and inspection (one `villain`
group), and in a card atlas of fifteen slots, too few for a six-way showdown (seventeen faces and the back).
Group money tables (ADR-2042) seat up to six; the practice table allows up to nine (`[poker.group]
max_seats`).

## Decision

1. **Seats ring the felt.** At three to six seats `seatLayout(n)` spaces the seats evenly along the felt's
   edge by arc length, the hero at the bottom centre nearest the camera and play running to the hero's left
   as at a real table. Each seat keeps its hole cards, stack, bet line, button and name tag in its own frame
   (along its right hand, in from the edge). Two seats return exactly the heads-up anchors, so a heads-up
   table is laid out as before, chip jitter seeds included (only its tags change on a phone, Decision 6).
2. **Cards turn towards their seat, never upside down.** A group seat's hole cards are turned to lie along
   its rail, folded into ±90° so they always read for the hero (`foldYaw`). Heads-up the far seat's half
   turn folds to zero, which is the square lie it always had.
3. **The deck and the muck move in for a group.** At three or more seats they sit in line with the board,
   closer in than heads-up, where a seat may now be at the end of the table (`spotsFor`).
4. **Everything is by engine seat.** Cards `s0c0…s5c1`, piles `stack0…5` and `bet0…5`, name tags `seat-N`
   and bet tags `bet-N`, peek groups `seatN` at a group table (`villain` stays heads-up). The page always
   renders six of each tag and button and the scene hides the seats a table lacks, so no DOM depends on the
   seat count. Group seat tags are members' display names, as the narration names them.
5. **Fixed sizes cover six seats.** The chip mesh holds every pile at its ceiling and twelve flights
   (`chipCapacity`); the atlas is 5 × 4 slots of a 360 × 504 card on the same 2048² canvas, so GPU memory
   does not grow.
6. **Tags never leave the canvas or cover each other.** A group table is framed a little wider so its
   corner tags have room (`camera.js` `GROUP_X`); each tag is clamped inside the canvas by its own size,
   and seat tags that would still meet are lifted apart, the nearer seat keeping its place (`tags.js`).
   On a phone a tag stacks its chips under the name. Before the first hand the page sends the empty frame
   `{seats: n}` (`table3d::empty_frame`), so an empty practice group table, whose size the member chose,
   already shows its ring. A DREAM group table's size is set by who joins, so it shows its ring from the deal.
7. **Past six, the table stays flat.** A practice group of seven to nine is wider than the scene lays out:
   `TableSurface` shows the flat table with a one-line note when 3D is on.
8. **Each surface owns its flat inspection.** Group tables render through the same `TableSurface` as
   heads-up, one per branch, so the flat card inspection it provides goes with the branch when the game
   changes (the panic ADR-2041 recorded cannot return). This amends ADR-2041 Decision 4.

## Consequences

- Group hands, practice and DREAM, can be watched in 3D: deals round the table, bets to each seat's line,
  side pots pushed to every winner, shown hands lifted for inspection one seat at a time.
- The flat table is still the accessible layer and the fallback; at a group table it announces each line
  itself, so the scene's surface stays quiet to avoid saying it twice.
- A six-seat table is tighter than heads-up: stacks sit closer to the cards. The footprint test in
  `tools/table3d-test.mjs` is the gate for any change to the ring, and heads-up is its control.
- The coach stays heads-up (ADR-2041 Decision 5).

## Live evidence

The first deploy (kit `60983f3`, #169; site `9f0bf01`) showed a defect. A browser key opened a 1/2 DREAM
group table on dreamlab-ai.com with 3D on, and five scripted keys joined (hand `194888cb…`,
2026-12-02, about 09:40Z). The scene drew the six-seat ring, cards and chips correctly. But while the browser
seat was to act, seats 2–5's name tags sat stacked at the canvas's top-left: their anchors were shown
with no transform. The overlay had placed the tags for the old heads-up size before `write()` resized
it, and a table waiting on the hero draws no further frame. Kit `637fc3d` (#170) sizes the overlay in
`place()` first. Its node test drives the real `Overlay` and failed before the fix.

After that fix (site `d2abd0e`, loaded fresh), the same setup dealt a second six-seat hand (`311a9d7a…`).
At each of the browser seat's four turns, every shown seat tag had been placed (`unplaced=0`), the scene
idle. At a phone-width viewport (canvas 424px), the six tags overlapped none of each other and stayed
inside the canvas. The hand ran to showdown. The browser verified the replay and paid its 2-unit leg,
and the harness reported `PASS` with every member cleared.

During that hand's first turn after a fresh load, the action buttons appeared while the scene still
showed the previous heads-up hand. That snapshot did not record whether they were enabled. Three facts
together show they could not act early:

- The scene holds `busy` from the first beat it starts until its queue is empty, and it re-seats to each
  beat's size as the beat starts (`startBeat`). A snap re-seats in the same call (`snapTo`).
- The action bar is disabled while `busy` holds (`pages/table.rs`, `table_busy`).
- The test "a group hand after a heads-up hand re-seats on its first beat, finished or mid-animation"
  (`tools/table3d-test.mjs`) pins the remaining step. A six-seat group frame after a heads-up hand
  returns `queued`, never reconcile-only. Its first beat is the reset onto six seats, and any heads-up
  beats still queued run straight into it. A scene mounted on that frame snaps to six. The test fails
  if the reset keeps the old size.

A live rerun sampled every 250 ms (site `d2abd0e`) showed FOLD, CALL and ALL IN disabled for the first
2.0 s of a six-seat deal, then enabled, with six seat tags shown and all six placed. That scene was
already at six seats from the previous group hand, so it shows the gate holding at a deal, not across a
2→6 change. A rerun from a restored heads-up hand was blocked: the page kept showing a pending group
from the previous harness run, which disabled opening a new table.

Not covered: while the browser waits at an open DREAM group table before the first deal, the scene still
draws the heads-up ring. The money page switches to the group surface only once a hand is dealt, because
the table's final size (three to six, by who joins) is not known before then. A practice group, whose
size is chosen, is sized before its first hand (`empty_frame`).
