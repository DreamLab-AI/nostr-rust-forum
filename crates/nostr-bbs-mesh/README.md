# nostr-bbs-mesh

Relay-to-relay federation library for
[nostr-rust-forum](https://github.com/DreamLab-AI/nostr-rust-forum): the
message schema, its NIP-59 delivery, NIP-26 delegation checks and the `[mesh]`
configuration.

## Status

**The library is implemented and tested; no forum deployment federates yet.**

- Implemented: the envelope schema and its validation, JSON canonicalisation,
  delegation verification, configuration, the relay-backed transport, peer
  and loop-avoidance bookkeeping, and an in-memory relay used by the tests.
- Not implemented here: a network socket. `RelayTransport` works over the
  `MeshSocket` trait, and the only implementation in this repository is the
  in-memory `MockSocket`.
- The forum's relay worker reads its `MESH_*` settings and checks events from
  allowed peers, but it opens no connection to a peer. The default mode is
  `standalone`.

## Architecture

A message is an `Envelope` (JSON). It is canonicalised, gift-wrapped under
NIP-59 as a kind-1059 event, and published to a peer relay as an ordinary
`["EVENT", ...]` frame. The receiver unwraps it, validates the envelope and
checks that the signer is the claimed author or holds a valid delegation.
Encryption is NIP-59 as implemented by `nostr-bbs-core`; this crate adds none
of its own.

To use it on a network, implement `MeshSocket` over your WebSocket client.

```toml
[mesh]
mode = "federated"                          # default: "standalone"
peer_relays = ["wss://relay.example.org"]
```

Peer addresses can be on a private network, such as a tailnet, when the host
running the crate can reach it. Cloudflare Workers cannot join one.

## Licence

AGPL-3.0-only.
