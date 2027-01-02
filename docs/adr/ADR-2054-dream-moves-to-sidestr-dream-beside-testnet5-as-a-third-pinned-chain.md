---
id: ADR-2054
title: DREAM moves to sidestr:dream beside testnet5, pinned as a third chain with no faucet
date: 2026-12-26
decision_status: accepted
implementation_status: complete
activation_status: live
supersedes: []
superseded_by: []
verified_commit: "76a9be97dcbfdfe3fa632a1a24cf00bd6c635b41"
owner: jjohare
review_trigger: a deployment naming `sidestr:dream` in `SIDESTR_CHAINS` (the activation step, and the first run of the chain in a browser); the public explorer at sidestr.com/explorer showing a chain beside `tbtc5` (then `DREAM_TBTC5.explorer` becomes true); the browser signing extension shown to sign, or to refuse, a `sidestr:dream` transfer; a faucet or a house seat being run for `sidestr:dream`; the `sidestr:dreamlab` pin being removed once no deployment can roll back to it; a fourth chain; a chain with value (a mainnet parent)
repo: nostr-rust-forum
domain: BASELINE-architecture.md
evidence_class: source+test+deployment
acceptance_boundary: Native tests in the kit, run on the commit that adds this record (its parent is verified_commit) - the sealed document held by its pin, a snapshot of the chain's block file replayed through the wallet's own replay path, the profile and faucet rules, and a transfer signed and verified under the new chain's document. It does not establish that a browser has loaded it from the mirror, that the mirror serves these bytes today, or that the browser signing extension signs for it. Rust 1.89, which CI also checks, was not available where this was verified. Both web clients built from 5351e7d9, v1.0.0-beta.31, were deployed on 31 December 2026 (dreamlab-ai-website run 52952374621), with sidestr:dream among the chains they offer.
---

# ADR-2054 — DREAM moves to sidestr:dream beside testnet5, pinned as a third chain with no faucet

> Owner decision, 2 January 2027: accepted as built.

Amends [ADR-2015](ADR-2015-member-wallets-on-sidestr-dreamlab-and-dream-tips.md) Decisions 1 and 6 and
[ADR-2021](ADR-2021-two-pinned-sidestr-chains-dreamlab-and-dreamlab-txbt4.md) Decisions 1 and 4 (related, not
superseded).

## Context

ADR-2021 pins two chains in the member wallet: `sidestr:dreamlab` beside testnet4, where DREAM was issued with a
supply of 1,000,000, and `sidestr:dreamlab-txbt4`. DREAM has been issued again on a new chain, `sidestr:dream` beside
Bitcoin testnet5 (`tbtc5`, BIP 95): genesis `1efd9f42…4328`, address prefix `dream`, stock headers, asset id
`8580a27d…a97c` at block 304, no decimals, supply 1,000,000,000. The whole supply moved at block 306 from the issuing
key to `bfcf20d4…a452`. Nobody runs a faucet or a poker house seat for the new chain. Runtime config cannot name a
chain that is not pinned, so the wallet cannot read the new chain without a new pin. `tbtc5` is known only to
`sidestr-core` 0.4.4, `sidestr-wallet` 0.5.4 and `sidestr-agent` 0.6.1; `sidestr-agent` 0.6.0 must not be used with it.

## Decision

1. **A third pin, appended.** `wallet/chain.rs` gains `DREAM_TBTC5` and the constants `TBTC5_CHAIN_ID`,
   `TBTC5_PARENT`, `TBTC5_GENESIS_HASH`, `TBTC5_DREAM_ASSET_ID`, `TBTC5_DEFAULT_MIRROR` and `TBTC5_CHAIN_JSON`, the
   sealed document byte for byte as the mirror serves it (`sidestr-dream.chain.json`, sha256 `cb0c0e1f…4794`). `PINS`
   is `[DREAMLAB, DREAMLAB_TXBT4, DREAM_TBTC5]`: the two older pins keep their places.
2. **The old pin stays, for rollback.** `sidestr:dreamlab`, its document, fixtures and tests are unchanged.
   `CHAIN_ID`, `PARENT`, `GENESIS_HASH`, `DREAM_ASSET_ID`, `DEFAULT_MIRROR` and `DREAMLAB` still name it, and so does
   everything that reads them: the default when `SIDESTR_CHAINS` is absent, `SIDESTR_MIRROR` and `SIDESTR_RELAYS`,
   the scalar poker house seat and the pending list moved from before ADR-2021. A deployment moves by naming
   `sidestr:dream` in `SIDESTR_CHAINS` and leaving `sidestr:dreamlab` out; it goes back by editing that list. The
   old chain is expected not to be offered once a deployment has moved.
3. **A pin says whether its chain has a faucet.** `Pin::faucet` is `true` for the two older chains and `false` for
   `sidestr:dream`; `ChainProfile::faucet` carries it and config cannot set it. Where it is `false`, the wallet page,
   the BBS wallet, the tip panel and the poker table show no faucet button and no sentence about one. A member who
   holds nothing is told that a member who holds the asset can send them some. `WalletStore::request_faucet`
   refuses before it builds or publishes a request.
4. **No house seat on the new chain.** `nostr-bbs-poker-citizen` and `nostr-bbs-sidestr-admin` keep their two pins.
   An asset table needs a house seat, so the wallet opens none for `sidestr:dream`; the scalar `citizen_pubkey`
   still means `sidestr:dreamlab` only.
5. **The sidestr crates that read `tbtc5`.** `nostr-bbs-client-core`, `nostr-bbs-forum-client`,
   `nostr-bbs-poker-citizen` and `nostr-bbs-sidestr-admin` require `sidestr-core` 0.4.4, `sidestr-wallet` 0.5.4 and
   `sidestr-agent` 0.6.1. `Cargo.lock` moves those three packages and nothing else.
6. **The brand lint allows the new mirror repository by its exact name** (`scripts/anti-drift-lint.sh`, rule 3). The
   chain id holds no brand string and needed no allowance.
7. **A pin says whether the public explorer can show its chain.** The wallet page's "How this works" linked every
   chain to `https://sidestr.com/explorer/?chain=<id>`. That explorer carries a fixed table of parents with no
   testnet5 in it: for `sidestr:dream` it loads the mirror and then reports `unknown parent "tbtc5"`. `Pin::explorer`
   is `true` for the two older chains and `false` for `sidestr:dream`; `ChainProfile::explorer` carries it and config
   cannot set it. Where it is `false` the page does not link to the explorer and links instead to the chain's sealed
   document on its mirror (`<mirror>/chain.json`, the mirror the profile names), so the page still points at public
   chain data. The BBS wallet never linked to the explorer. When the explorer knows testnet5, setting
   `DREAM_TBTC5.explorer` to `true` restores the link; nothing else depends on it.

## Consequences

A member's key now has an address on a third chain (`dream1…`), and the same script as on the other two. A wallet
that offers both DREAM chains shows two rows called DREAM with different balances, which is why a moved deployment
should leave the old chain out; a deployment that needs both can set a `label` for one. DREAM held on
`sidestr:dreamlab` does not move with the name: the two issues are different assets on different chains, and nothing
here converts one into the other.

Once a deployment no longer offers `sidestr:dreamlab`, the client does not read that chain at all, so members stop
seeing everything that came from it: their balance there, the DREAM tip totals on posts (a post's total is read from
the chains the wallet offers), their wallet activity on it, any transfer of theirs still pending there, the DREAM
poker table, and any hand not yet settled on it. None of it is deleted. The coins, tips and settlements stay on the
old chain and the pending lists stay in each browser under the old chain's key, and what the chain holds is shown
again if the chain is offered again (a pending entry is then checked against the chain as usual, and one older than
thirty minutes that the chain never showed is dropped).

For whoever holds the supply on `sidestr:dream`: at the fixture's tip all 1,000,000,000 DREAM is on one coin, with
one plain coin of 48,950 sats beside it for fees. Every DREAM transfer or starter pack from that key spends that
coin and returns the rest as change on a new one. The wallet builds only from coins in the chain as the mirror last
served it, less those a pending transfer of its own spends, and the producer takes only inputs already in a block,
so the change cannot be spent again until its block is mined and the mirror serves it: the holder sends one transfer
or pack at a time. DREAM is held to the assets rule by the wallets that read it (ADR-2015); spending that key's
coins with a tool that does not apply the rule would destroy the asset.

On `sidestr:dream` a new member gets DREAM only from another member, so whoever
holds the supply has to hand out starter packs from the wallet page until a faucet exists. No poker table settles in
the new DREAM until a house seat is built for it, which needs a pin in the house seat's crate and this record
revisited. A deployment can still name a `citizen_pubkey` for `sidestr:dream`, and the client would then show a
table that no house seat in this kit can serve; operators should not. The build embeds the
1,033-byte document, and the test fixture adds 99 KB to the repository.

## Verification

On the commit that adds this record (parent `76a9be97`), with Rust 1.99.1:

- `cargo test --locked -p nostr-bbs-client-core -p nostr-bbs-forum-client -p nostr-bbs-bbs-client`: 2,524 pass,
  0 fail, 2 ignored. In `wallet::chain`:
  `the_dream_chain_replays_with_the_whole_supply_at_one_key` replays `testdata/dream-blocks.dat` (a snapshot of the
  chain's block file, sha256 `4358fcde…59f4`, to about block 320) through `replay` under the `Stock` family, finds
  DREAM issued at height 304 with supply 1,000,000,000, all of it at `bfcf20d4…a452` and none at the issuing key
  `74df2c93…8b67`, the move at height 306, no transaction read as broken, and each chain's blocks refused by the
  other locks; `each_lock_holds_its_pinned_document`, `the_locks_are_three_and_the_first_two_kept_their_places` and
  `a_dream_document_that_is_not_the_pinned_one_is_refused` hold the pin and refuse the other chains' documents;
  `only_the_two_older_chains_have_a_faucet` holds the faucet flag, the refusal and the explorer flag. In `browser_signer`, built unsigned from
  the public key of the holder `bfcf20d4…a452` over its two real coins in the fixture:
  `a_dream_transfer_on_the_testnet5_chain_conserves_the_supply` (250 DREAM to the recipient and 999,999,750 back,
  read through the assets rule; the whole supply in one transfer), `more_dream_than_the_supply_is_refused_on_the_testnet5_chain`
  (1,000,000,001), `a_sats_send_never_spends_the_dream_carrier_on_the_testnet5_chain` (a send uses the plain coin
  only, and one the plain coin cannot cover fails though the carrier's sats would cover it) and
  `a_dream_pack_on_the_testnet5_chain_conserves_the_supply` (100 DREAM and 2,000 sats).
  `a_signed_sats_pack_verifies_under_the_testnet5_document` covers the signature rules only: a sats-only pack from
  two invented coins is accepted signed, and refused unsigned or signed by another key. No test signs a DREAM
  transfer with the holder's key, which is not in the repository. In
  `wallet::profile`: `the_testnet5_dream_chain_is_offered_when_named` (mirror, label, ticker and asset id from the
  pin, `faucet == false`, config cannot set it, the legacy keys do not steer it) and
  `absent_config_is_todays_wallet` (`sidestr:dreamlab` alone). The four pages' wording is held by
  `a_newcomer_is_pointed_at_a_faucet_only_where_there_is_one`, `the_faucet_is_advised_only_where_the_chain_has_one`,
  `the_faucet_is_advised_at_a_table_only_where_the_chain_has_one` and
  `an_empty_wallet_on_a_chain_without_a_faucet_is_told_who_can_send`, the explorer link by
  `the_explorer_is_linked_only_where_it_can_show_the_chain`, and the BBS wallet's empty-wallet rule (coins in flight
  still count) by `a_wallet_with_coins_in_flight_does_not_hold_nothing`; these test the functions the views render
  from, not the rendered pages.
- `cargo test --locked --workspace --all-targets --all-features` (the house seat and the operator CLI among
  them): 6,330 pass, 0 fail, 27 ignored.
- `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings`,
  `cargo doc --locked --workspace --no-deps` with `RUSTDOCFLAGS="-D warnings -D rustdoc::broken-intra-doc-links"`
  and `cargo deny check`: clean.
- `cargo check --locked --workspace --exclude nostr-bbs-preview-fetcher --target wasm32-unknown-unknown`: clean,
  with `CC_wasm32_unknown_unknown` set to an unwrapped clang as `CONTRIBUTING.md` describes for a Nix host (with
  the wrapped clang it fails inside `secp256k1-sys`, as that section says).
- `scripts/anti-drift-lint.sh`: clean; a probe line naming `DreamLab-AI/sidestr-dreamland`, or a brand string
  beside the allowed repository name, still fails it.
- `git diff 76a9be97 -- Cargo.lock`: `sidestr-agent` 0.6.0 to 0.6.1, `sidestr-core` 0.4.2 to 0.4.4,
  `sidestr-wallet` 0.5.3 to 0.5.4 and their checksums; no other line.

The explorer's refusal of `sidestr:dream` (`unknown parent "tbtc5"`) was reported by review of the first version of
this change, not reproduced here. The mirror served `chain.json` with the pinned sha256 on 2026-12-27.

Not verified: the browser signing extension's support for `sidestr:dream` (it resolves and validates the chain
itself, and no run against it has been made); the chain loaded from its mirror by a browser; any deployment
offering it. `cargo +1.89.0 check --locked` was not run (no 1.89 toolchain where this was verified); the change uses
no language or library feature newer than the code around it.
