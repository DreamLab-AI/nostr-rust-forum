---
id: ADR-2042
title: Deal group no-limit tables for the chain asset, the house holding no seat, each debt settled by its own tagged transfer
date: 2026-12-02
decision_status: accepted
implementation_status: complete
activation_status: live
supersedes: []
superseded_by: []
verified_commit: "a82e0a9 (the base this change was verified on)"
owner: jjohare
review_trigger: a house seat started with --group-max-seats on a chain (the activation step); any change to group::transfers, group::bind_group, the from:<payer> memo or the ledger's group-debt matching; a proposal to let the house sit at a group table; a protocol VERSION bump
repo: nostr-rust-forum
domain: BASELINE-architecture.md
evidence_class: source+test
acceptance_boundary: Native and wasm tests establish that the house seats a group in sorted order with the button from the seed, that every member's Done binds to its replay or is refused, that the transfer set clears every seat exactly, and that a group debt clears only by its own tagged payment. They do not establish behaviour on the live relay and chain; the hand dealt, paid and cleared there on 2026-12-02, described at the end of this record, does.
---

# ADR-2042: Deal group no-limit tables for the chain asset, the house holding no seat

Implements [ADR-2041](ADR-2041-group-no-limit-tables-opted-into-per-deployment.md) Decision 8. Amends
[ADR-2020](ADR-2020-dream-poker-table-house-seat-and-dealt-member-hands.md).

## Context

- ADR-2041 opened group no-limit at the practice table and listed what a group table that settles on a
  chain needs before any configuration key for it exists: one transfer per debt, a transfer set every
  player derives from the replay, `bind` checking variant and seat count, additive protocol, and a
  cross-family review.
- A heads-up hand owes one transfer, matched on `hand:<root>` and the payee. A group hand can leave
  several losers and several winners, and two losers can owe one winner under the same root.
- A sidestr transfer pays one recipient (`sidestr_wallet::asset::TransferRequest.to`), and a wallet never
  spends change the chain has not shown.
- The running house seat speaks protocol 1 and the website deploys before it restarts.

## Decision

1. **Opt-in on both sides.** The forum's `[poker.group] money = true` lets the chain tables show group
   tables; the house seat's `--group-max-seats N` (3 to 9, 0 = none; `POKER_GROUP_MAX_SEATS`) makes it deal
   them and say so in its offer (`group_max`). The page shows group tables only when both hold
   (`PokerConfig::group_money`), so a forum that opts in before its house seat restarts stays heads-up.
2. **The house deals and holds no seat.** It reserves nothing and counts nothing against its daily cap.
   Every seat buys in for the table's buy-in; the hand is no-limit.
3. **Forming a table.** A member opens a table by sending `Join` with the commitment of their own offer, or
   joins one the offer lists (`groups`) with that table's commitment, so every nonce is sent after the
   house's commitment is known. Members of a forming table get `Group` whenever it changes. A table deals
   at once when full, or `GROUP_GATHER_SECS` (45 s) after its third member; one that never reaches three
   lapses after `GROUP_TTL` (5 min). A member may wait at one table at a time and may not sit, challenge or
   accept meanwhile. At the deal every member is checked again (debts, holding at least the buy-in, from
   the chain); anyone who fails is dropped and told, and a table left below three waits on.
4. **Nothing about the deal is the house's to choose.** Seats are the members' pubkeys sorted ascending
   (`group::seat_order`): the house knows its secret and every nonce before it deals, and an order it
   chose could be tried until the seed favoured someone. The button is the seed's first eight hex digits
   modulo the seat count (`group::button_of`). The seed is `sha256(secret ‖ nonces in seat order)`. The
   house still chooses *when* to deal, so whether a fourth member gets in is its call; the gathering
   window bounds that, and it is recorded here rather than hidden.
5a. **Every seat is signed for by its own key.** A `Join` carries the member's join proof
   (`group::SignedJoin`, a NIP-01 event of kind 20780 whose content is the table's commitment), and the
   member's nonce is the hash of that proof's signature (`group::nonce_of`), so the key that signed is
   bound to the deck it dealt. The house refuses a join without a valid one. `Done` carries every seat's
   proof in seat order. The house can therefore neither seat a key that never joined (to take a winner's
   payment), nor swap in another key after the deal (its nonce would change the deck), nor add or change
   a nonce (to grind the seed); a BIP-340 signature cannot be predicted without the key, and two
   signatures sharing a nonce would need a SHA-256 collision. Only a signature in lowercase hex counts
   (`group::sig_is_canonical`): signature checks read hex in either case, so a relayer could otherwise
   recase another member's signature to try other decks. `verify` also refuses a hand without exactly one nonce per player, which closes
   the same grinding lever at heads-up tables.
5. **The transfer set is fixed by the replay.** `group::transfers` matches losers to winners in seat order:
   at most `seats − 1` transfers, each from one loser to one winner, clearing every seat's delta exactly.
   `Done` carries `players` and `transfers`; each member's `settlement` is its net.
6. **Binding before paying.** The member's browser replays the hand (`verify`, house seat none) and
   `group::bind_group` holds the house's report to it and to what the member agreed (`Agreed.group_max`
   with the table's blinds and buy-in): three or more seats and no more than agreed, seats sorted and never
   the house, the member where the message says, every seat's nonce and signed join proof, the button the
   seed draws, no-limit at the agreed blinds, every start stack the buy-in, the root, and the transfer set
   equal to the replay's. Any mismatch pays nothing. The browser also pays only if the record charges it
   with no action it did not send, checks and folds aside (`verify::own_actions_sent`; the timeout rule
   below is all a house may do for a member). A page reloaded mid-hand cannot tell, so it does not pay by
   itself and says why. This check covers heads-up hands too.
7. **One transfer per debt, tagged with its debtor.** Each transfer carries `hand:<root>` (unchanged, so
   every existing scanner still reads it) and `from:<payer pubkey>` (`group::from_memo`). The house's chain
   scan (`chain::tally_hand_payment`) counts, per root and payee, every unit (`any`) and units by tagged
   payer (`by`); a tagged transfer's change is recognised by the tag, not by output position. A group debt
   (`Owed.group`) clears only from `by[debtor] ≥ amount`, so an untagged payment, or one debtor's payment,
   never clears another's debt; a heads-up debt clears from `any` as before. A third party paying under
   another member's tag pays that member's creditor, which is no loss to the creditor.
8. **Paying several winners.** The browser pays its legs one at a time, never twice for the same
   (root, payee) (`WalletStore::paid_hand_to`), and a leg that needs the previous leg's change waits for it
   to land and then goes out by itself. `Paid` names the payee (`to`). A leg counts as paid, or received,
   only when the transfers sum to its amount. A member's payment claim buys `claim_grace_secs` from the
   first claim; repeating it does not renew the grace.
9. **A slow member does not hold five others.** In a group hand a member who lets a turn run past
   `GROUP_TURN_SECS` (90 s) is checked for, or folded when they cannot check. The heads-up idle limit
   (30 min) is unchanged.
10. **Restart.** A saved group hand resumes only if it still proves itself, including sorted seats, the
    seed's button and no-limit; otherwise it is voided and nothing is owed. Forming tables are not saved: a
    restart drops them and their members join again.
11. **Additive protocol.** `Join` and `Group` are new variants; `Offer.group_max`/`groups`,
    `State.players`, `Done.players`/`transfers` and `Paid.to` are serde-defaulted and left out when empty, so
    a heads-up message is byte-for-byte what protocol 1 wrote and `VERSION` stays 1.

## Consequences

- Members of a deployment that opts in, at a house seat started with `--group-max-seats`, can play
  no-limit for the chain asset with up to that many others, and settle with each other on the chain.
- A group hand puts up to `seats − 1` transfers on the chain, and a member owing two winners waits about a
  block between them.
- The BBS door shows a group hand's settlement but cannot open or join a group table.
- The coach stays heads-up (ADR-2041 Decision 5). The 3D table stayed heads-up too until
  [ADR-2043](ADR-2043-the-3d-table-seats-a-group-of-three-to-six.md) seated three to six.
- What no check can prevent: the house holds every hand and sees every card (ADR-2020), so a seat whose key
  the house controls plays with the house's knowledge. Members choose whom they sit with; the house cannot
  seat anyone without that key's own signature.
- `nostr-bbs-poker-citizen` gains `examples/group_members.rs`, a harness that drives several members
  through a live table and pays on the chain; it is a test tool, not part of the service.

## Review

The settlement and bind diff was reviewed by a different model family, as ADR-2041 Decision 8 requires:
OpenAI `gpt-6-astra` through the Codex consultant (the producer was Anthropic Claude; the envelope records
`anti_fox_ok: true`). It reported six findings, and every one was confirmed and fixed in this change:
1. extra nonces could grind the seed (high), fixed by Decision 5a and `VerifyError::Nonces`;
2. a winner's key could be substituted (high), fixed by the signed join proofs;
3. a legal but invented action history would be paid (high, and also present at heads-up tables before
   this change), fixed by `own_actions_sent`;
4. a repeated claim renewed the grace (high, also present before), fixed in `Ledger::claim`;
5. a double click overwrote the nonce (medium), fixed by reusing the stored nonce;
6. a short payment counted as a whole leg on the client (medium), fixed by summing against the amount.

A closure check on the fixes found three gaps, each confirmed and closed in this change: a signature's
hex could be recased to change its nonce (fixed by `sig_is_canonical`), a join proof was not kept across
a reload so a retry signed a new one (now kept with the hand's choices), and a queued leg waited for the
whole amount rather than what was still owed (now the remainder).

## Verification

At the base `a82e0a9`, with this change applied:

- `cargo test -p nostr-bbs-poker`: the `group` module's tests, including every 5-unit composition of 3 to 6
  seats (more than 1,000 shapes) settling exactly, and `bind_group` refusing a wrong seat, a padded or
  reordered player list, an inflated, redirected or dropped transfer, a wrong buy-in or root, other
  blinds, a size beyond what was agreed, the house in a seat, a moved button, a limit hand, unsorted seats
  and heads-up; the protocol test that a heads-up offer and `Paid` serialise as before.
- `cargo test -p nostr-bbs-poker-citizen`: 81 tests, including six members dealt in pubkey order whose
  every `Done` verifies and binds; the gathering clock; members dropped at the deal for spent funds; leave
  and lapse; a house without group tables refusing `Join`; a full table; the turn clock; a group hand
  surviving a restart and a reordered one voided; a loser refused until each tagged payment is seen while
  an untagged one clears nothing; the ledger and chain-scan tests for tagged payments.
- `cargo test -p nostr-bbs-client-core`: group agreement, legs from a bound hand, and receipts matched on
  root, payer and payee.
- `cargo clippy -D warnings` on the six touched crates (native, and wasm32 for the two clients), and
  `cargo fmt --check`.

On the live relay and chain (DreamLab, `sidestr:dreamlab`, 2026-12-02), with the house seat at this
branch's `5ed5f3f` started `--group-max-seats 6`, `examples/group_members --open --late-payer 1` drove six
member keys through one table: all six joined with signed proofs, the full table dealt at once, every
member's `Done` verified and bound (seats 0 to 5, five members net −2, one net +10, nets summing to zero),
the five losers each paid the winner one transfer tagged `hand:<root>` and `from:<payer>`, the late payer
was refused a new table while owing and then paid, and every member's next offer showed nothing owed.
The house clears a group debt only from the payer's tagged units, so each clearance is the chain scan
reading that payer's tag. Result `PASS`.

After the merge (`22d987c`, kit #166), with the house seat restarted on that binary and
`POKER_GROUP_MAX_SEATS=6`, and the site deployed with `money = true` for DreamLab:

- Scripted, six member keys (`group_members --open`): every hand dealt, and every `Done` verified
  and bound. The harness reported `FAIL` because some test wallets held only asset carrier outputs
  and could not pay fees ("0 sats mature, 530 needed"). That comes from how the test wallets were
  funded, not from the protocol. Those legs were paid from the CLI with the same `hand:` and `from:`
  memos, and the house cleared them by those tags.
- Browser seat, a real signer on dreamlab-ai.com (hand `63fe93b8…`, one browser seat and five scripted
  keys at a six-seat table): the house accepted the browser's join proof, so the canonical-signature
  rule holds for the real signer. The browser verified the replay and bound the hand. Three scripted
  losers paid automatically. The fourth lacked fee coins and was paid from the CLI with tags. The
  browser's own leg showed "You paid … `0eb286d5…`", but it never landed. The producer refused it
  ("input `15aad400…:1` is not an unspent coin"), because a CLI payment from the same key had
  already spent that coin before the browser's mirror showed it. A relay's `OK` is not the
  producer's verdict, and the wallet kept the refused transfer pending forever. Its coin was spent
  by another transaction, so the 30-minute rule (drop a pending transfer whose coins are still
  unspent) never fired, and the leg counted as paid with no way to send it again.
- Fix (this record's follow-up): the wallet drops a pending transfer as soon as a coin it spends is
  spent by another transaction the chain shows (`fate`: refused, not merely expired). The table then turns a leg whose
  transfer the wallet saw refused back to owed with the reason (`payment_lost`), and
  "Pay now" sends it again. A transfer dropped only by the 30-minute rule is not turned back. It may have been mined after the mirror last looked, and paying it again would pay twice. A cross-family review (Codex, OpenAI) raised this. Covered by `a_pending_transfer_whose_coin_was_spent_elsewhere_is_dropped`
  (which fails with the conflict rule removed) and `a_payment_the_chain_refused_is_owed_again`.
- Not exercised live: a hand with several winners, where one loser pays several legs. That path is
  covered only by the `group` module's exhaustive settlement tests and the citizen binding tests.

After the fix (kit `39ef9f5`, #167; site deployed at `3a66920`), with a fresh browser key that is not used
by any other wallet: the browser opened a 1/2 group table on dreamlab-ai.com and five scripted keys
joined it (hand `9849dd52…`, 2026-12-02 02:33Z). All six seats were dealt, verified and bound. The
browser verified the replay and paid its 2-unit leg to the winner itself. The producer accepted that
transfer from a public relay (tx `8c21353b…`, block 9398). The four scripted losers' tagged transfers
were accepted in the next blocks. The harness reported `PASS`, with every scripted member cleared and
the winner owed 10 by five payers. After a reload, the browser's "Open settlements" was empty: the
house had cleared the browser's debt from its tagged payment.
