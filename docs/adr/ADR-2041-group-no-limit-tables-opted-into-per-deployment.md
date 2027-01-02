---
id: ADR-2041
title: Offer group no-limit hold'em where a deployment opts in, starting at the practice table; money tables stay heads-up limit until their settlement is built
date: 2026-12-01
decision_status: accepted
implementation_status: complete
activation_status: live
supersedes: []
superseded_by: []
verified_commit: "f7b6864 (the base this change was verified on)"
owner: jjohare
review_trigger: a deployment turning on [poker.group] practice (the activation step); any proposal to deal a group hand that settles on a chain; a proposal to let the house bot take a seat at a money table with more than two seats; a vendored-engine update (regenerate both fixture files); the 3D scene gaining more than two seats
repo: nostr-rust-forum
domain: BASELINE-architecture.md
evidence_class: source+test+deployment
acceptance_boundary: The practice table's native tests, the multiway fixtures and a browser run on a local build establish the practice table; the money tables' evidence is ADR-2042's. Live play by a member is not established here. Both web clients built from 5351e7d9, v1.0.0-beta.31, were deployed on 31 December 2026 (dreamlab-ai-website run 52952374621), with [poker.group] practice and money tables switched on.
---

# ADR-2041: Offer group no-limit hold'em where a deployment opts in, starting at the practice table

Amends [ADR-2020](ADR-2020-dream-poker-table-house-seat-and-dealt-member-hands.md).

## Context

- Every table plays heads-up fixed-limit. The practice table seats one bot (`forum-client/src/pages/table.rs`
  `HERO`/`BOT`, `limit: true`). The money path accepts only that game: `bind.rs` refuses a record without
  exactly two seats or with a variant other than `HoldemLimit`. `rules::settlement` derives one transfer from
  one seat's stack delta, and the citizen's ledger clears a debt by the one memo `hand:<root>`.
- The engine underneath does not have that limit. `engine.rs` (a port of Libre Poker `poker.js`) deals two
  to nine seats, with no-limit betting, blinds off the button and side pots. The bots weigh equity against
  every live opponent (`bots.js` `opps`).
- The heads-up fixtures (`tests/fixtures/hands.json`) never seat a third player, so browser/Rust agreement on
  a group hand had no evidence.
- The operator asked for group no-limit games, opt-in per deployment, with the DreamLab forum opted in.

## Decision

1. **Group no-limit is an opt-in per deployment, off by default.** `[poker.group]` in `forum.toml`
   (`nostr-bbs-config` `PokerGroup`, `deny_unknown_fields`) holds `practice` (default `false`) and
   `max_seats` (default 6, validated 3 to 9). `to_env_json` writes `group` only when `practice` is on, so a
   deployment that never opts in projects byte-for-byte what it did before. The client clamps the count to
   3 to 9 again, because the projection is plain JSON in the page (`PokerConfig::group_seats`).
2. **The first group table is the practice table.** With `practice` on, the practice tab offers "No-limit,
   N seats" for every N from 3 to `max_seats`, beside "Heads-up limit". The member sits in seat 0, and a house
   bot sits in every other seat. The bots follow the roster from the operator's `bot_profile`, and a repeated
   character takes a numeral (`poker::group_bots`). Each bot decides from its own seat view under the
   per-step seed (`fair::bot_seed`), as at the heads-up table. Every stack resets to the buy-in each hand.
   The button moves to the next live seat (`poker::next_button`). The group table is in the
   forum client only: the BBS terminal client's poker door keeps its heads-up table unchanged.
3. **No-limit bets are sized, never guessed.** The no-limit bar holds a total, clamped to the legal
   `min_raise_to..=max_raise_to` on every change. It offers a slider, a number field and quick sizes (min,
   half pot, pot, all in; `raise_presets`), and its button names the action (`BET`, `RAISE TO`, `ALL IN`).
   The heads-up limit bar is unchanged.
4. **A group table is shown flat.** The 3D scene lays out two sides (`table3d/layout.js` `sideOf`), so a
   hand with more than two seats always renders as the flat table, and the page says why when 3D is on.
   *Amended by [ADR-2043](ADR-2043-the-3d-table-seats-a-group-of-three-to-six.md): the scene now seats three
   to six round the rail; only a practice group of seven to nine stays flat.*
   Position labels follow the engine: heads-up the button is the small blind; at a group table they read
   `BTN`, `SB`, `BB` for the button and the next two live seats (`position_of`).
5. **The coach stays with heads-up.** Both coach prompts state heads-up fixed-limit rules
   (`client-core/poker/coach.rs`, `poker-citizen/src/coach.rs`). A group hand would get the wrong game, so
   the coach is hidden while a group hand is on the table.
6. **The button goes on a live seat.** The engine, like upstream `poker.js`, makes the button post the
   small blind and act first when two seats are live. Given a button on an empty seat, that seat gets the
   turn. Every caller puts the button on a live seat. The practice table never has an empty seat, the
   fixture generator moves the button, and `next_button` skips empty seats.
7. **Multi-way agreement is evidenced.** `tools/gen-multiway.mjs` records 120 no-limit hands (3 to 9 seats,
   mixed and empty stacks, 838 steps, 666 bot decisions, side pots in 27 hands) from the vendored engine into
   `tests/fixtures/multiway.json`. `tests/multiway.rs` requires the Rust engine and bots to produce the same
   JSON at every step. It is a separate file so `hands.json` stays byte-identical.
8. **Money tables stay heads-up fixed-limit, and no flag pretends otherwise.** ADR-2020's group block is
   lifted as policy, but the practice table is the only group table in this change. A group table that
   settles on a chain is dealt by the house with no house seat, so the house's reserve and daily cap don't
   grow with the seat count. It needs all of the following before any configuration key for it exists:
   - one transfer per (payer, payee) pair, each with its own memo or matched on (root, payer, payee),
     because `hand:<root>` alone cannot clear several debts from one hand;
   - a transfer set derived deterministically from the verified replay, so every player computes the same
     one;
   - `bind` checking the agreed variant and seat count instead of dropping its checks;
   - additive protocol messages (new variants and serde-defaulted fields, `VERSION` unchanged), because the
     running citizen refuses another version and the website deploys before the citizen restarts;
   - a cross-family review of the settlement and bind diff.

## Consequences

- A deployment that sets nothing sees no change, either in its projected `POKER_CONFIG` or on the page.
- Members of an opted-in deployment can practise six-handed (or 3 to 9 seat) no-limit, for chips worth
  nothing, with the same committed and revealed shuffle as the heads-up table.
- Each website deploy now carries two places to keep in step: `[poker.group]` in the forum config, and
  `deploy.yml`'s hand-synced `POKER_CONFIG_JSON` mirror.
- Group hands are not drawn in 3D and are not coached. Either one becomes a follow-on, recorded by this
  ADR's review trigger. (3D landed as ADR-2043; coaching is still heads-up.)
- The money-table work in Decision 8 is unbuilt. Until it lands, `implementation_status` stays `partial`.

## Verification

At the base `f7b6864`, with this change applied:

- `cargo test -p nostr-bbs-poker --test multiway`: 1 pass, 120 hands and 838 steps identical to the
  JavaScript.
- `cargo test -p nostr-bbs-config`: 93 unit tests plus doctests pass, including
  `poker_group_seats_bounded_and_off_by_default` and the `PokerGroup` doctest (off by default and then not
  projected; 10 seats refused).
- `cargo test -p nostr-bbs-client-core --lib poker::`: all pass. That includes the group tests: seats
  clamped, bots named apart, button skips empty seats, positions match the engine's `sb_seat`/`bb_seat`,
  every quick size accepted by the engine, multi-way summaries, and the heads-up sentence unchanged.
- `cargo clippy` (`-D warnings`, all targets and features) on the five touched crates, `cargo fmt --check`,
  and `cargo check -p nostr-bbs-forum-client --target wasm32-unknown-unknown`: clean.
- I played the practice table in Chrome, using a local `trunk build` of this change with
  `POKER_CONFIG.group = {practice: true, max_seats: 6}` projected and the relay pointed at a dead
  address. What I saw:
  - The Game picker offers heads-up limit plus 3 to 6 seats.
  - In a six-seat hand the bots acted in turn, and positions read `BTN`/`SB`/`BB`.
  - The Pot quick size set the total to 21, which was correct for pot 9 with 6 to call, and the raise was accepted.
  - The hand ran to a showdown, and its summary went into the history.
  - The button moved to the next seat on the next hand.
  - Switching back to heads-up dealt with the fixed-limit bar.
  - Nothing panicked once the fix below was in, and the layout held at 390 px wide.
- The first browser run found a defect the native tests could not see, and it is fixed here. After a
  switch from heads-up to a group game, the group layout's card slots looked up the flat-peek context
  that the disposed heads-up surface had provided, and the page panicked (`flat_peek.rs`, disposed
  signal). The group branch now provides its own flat peek. Its layout is keyed on a seat-count memo, so
  it is not rebuilt on every action.

## Amendment 2026-12-02

Decision 8's money-table work is built in [ADR-2042](ADR-2042-group-money-tables-settle-one-transfer-per-debt.md):
the house deals group tables with no seat when started with `--group-max-seats`, `[poker.group] money` lets the
forum show them, and each debt is settled by its own transfer tagged `from:<payer>`. With that, this ADR's
`implementation_status` is complete for what it decided; activation of the money tables is tracked on ADR-2042.
