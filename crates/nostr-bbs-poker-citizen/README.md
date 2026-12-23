# nostr-bbs-poker-citizen

The house seat of the [nostr-bbs](https://github.com/DreamLab-AI/nostr-rust-forum)
poker table. It holds its own Nostr key, deals committed heads-up limit
hold'em hands to members over gift-wrapped relay messages (kind 20779 rumors,
so DM inboxes never see them), plays the house bot by the book, and settles
every finished hand with one transfer of its chain's asset carrying the memo
`hand:<root>`. The member's browser only ever receives its own seat view.

One instance serves one chain. Two chains are pinned (kit ADR-2021), both
sealed documents compiled in:

| `--chain-id` | Parent | Asset | Producer on the estate's box |
|---|---|---|---|
| `sidestr:dreamlab` (default) | testnet4 (`tbtc4`) | DREAM, `608005d3…78a9` (default) | `http://127.0.0.1:3450` (default) |
| `sidestr:dreamlab-txbt4` | BLAKE2b testnet4 (`txbt4`) | BLAKES7: `--asset-id` and `--ticker` required | `http://127.0.0.1:3451` |

The producer's `/chain.json` must be, field for field, the pinned document of
the chosen chain, or the house seat refuses to start; every block it serves is
then validated against the compiled document under the header family its
parent hands down (Knots' 164-byte v2 headers beside `txbt4`).

The DREAM table:

```sh
nostr-bbs-poker-citizen \
  --key-file ~/sidestr/agents/poker-citizen.key \
  --relay wss://relay.example.org \
  --producer http://127.0.0.1:3450 \
  --state ~/sidestr/agents/poker-citizen.json \
  --stakes-bb 2,10,20,100,200 --buyin-bb 100 --profile tag --daily-cap 20000
```

The BLAKES7 table, a second instance with its own key and its own ledger:

```sh
nostr-bbs-poker-citizen \
  --chain-id sidestr:dreamlab-txbt4 \
  --asset-id <BLAKES7 issue txid, 64 hex> \
  --ticker BLAKES7 \
  --key-file ~/sidestr/agents/poker-citizen-txbt4.key \
  --relay wss://relay.example.org \
  --producer http://127.0.0.1:3451 \
  --state ~/sidestr/agents/poker-citizen-txbt4.json \
  --stakes-bb 2,10,20,100,200 --buyin-bb 100 --profile tag --daily-cap 20000
```

Add `--group-max-seats 6` (`POKER_GROUP_MAX_SEATS`, 3 to 9; 0, the default,
deals none) to deal group no-limit tables of three or more members, the house
holding no seat (forum ADR-2042). The forum shows them only where its
`[poker.group] money` is on. `examples/group_members.rs` drives several member
keys through one live table, pays on the chain and checks every debt clears:

```sh
cargo run -p nostr-bbs-poker-citizen --example group_members -- \
  --relay wss://relay.example.org --citizen <house pubkey> \
  --keys a.key,b.key,c.key --open --late-payer 1
```

Every flag has an environment variable (`--help` lists them; the chain's are
`POKER_CITIZEN_CHAIN`, `POKER_CITIZEN_ASSET` and `POKER_CITIZEN_TICKER`). The
key file is 64 hex characters or an `nsec1…`; it is never a flag's value and
never printed. Testnet only: coins on these chains carry no value.

The relay must admit each house key (whitelisted, so members' wraps to it are
accepted), and each key must hold its chain's asset to cover buy-ins and plain
sats to pay transfer fees. Until the chain shows the asset's issue the house
seat says so at start and members cannot buy in. The state file (`--state`, mode 0600: it holds live hands' secrets)
remembers what members owe, what the house owes, what it paid out today and the hands in play,
across restarts. A payout debt that halts (rejected twice, or replaced too
often) is paid by the operator on-chain with the memo `hand:<root>`; there is
no unhalt command. Set `--alert-pubkey` (`POKER_CITIZEN_ALERT_PUBKEY`, 64 hex
or npub1…) and halted debts and repeated producer refusals also arrive as a
gift-wrapped NIP-17 DM, once per debt and cause per window, with one summary
at startup; the relay must admit that key as a gift-wrap recipient (use the operator's forum
account), and the operator's client must read the forum relay. Without it,
alerts go to stderr only. The forum learns each house seat's key from
`[poker] citizens` (`POKER_CONFIG.citizens`).

Licence: AGPL-3.0-only.
