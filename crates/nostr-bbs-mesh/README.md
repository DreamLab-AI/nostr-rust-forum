# nostr-bbs-mesh

Federation mesh kit for nostr-bbs deployments. Implements ADR-073: per-peer
connection state, NIP-42 AUTH session management, and kind-30033 federated-
broadcast event emission.

## Status

**Scaffold only** — the mesh feature is gated by `[mesh] mode = "federated"`
in `forum.toml` (default `standalone`), and the relay-worker's runtime
continues to short-circuit when in standalone mode. Full implementation
lands in Sprint v12+ per the PRD-012 Phase X3 plan.

## Architecture

This crate provides the *substrate* — abstract traits + state machines — that
concrete worker implementations plug into. The reference Cloudflare Worker
implementation lives alongside `nostr-bbs-relay-worker`; alternative
deployment targets (libp2p, HTTP/3, Tailscale) implement [`MeshTransport`]
themselves.

```text
    [PeerRelay A]                         [Local Relay]
        │                                       │
        │ wss://A/.well-known/nostr.json#mesh   │
        │◀──────────────────────────────────────│
        │                                       │
        │   ["AUTH", <NIP-42 challenge>]        │
        │──────────────────────────────────────▶│
        │   ["AUTH", <signed challenge>]        │
        │◀──────────────────────────────────────│
        │   ["EVENT", <kind-30033 mesh anchor>] │
        │──────────────────────────────────────▶│
        │                                       │
```

## Tailscale Transport

### Alternative to public relays

The mesh crate's peer relay connections can traverse a
[Tailscale](https://tailscale.com) tailnet instead of the public internet.
This keeps relay traffic private between your own infrastructure nodes —
no NIP-42 challenge is exposed to the open web, and latency drops to
single-digit ms on the same tailnet.

### Configuration

In `forum.toml`, point `peer_relays` at Tailscale
MagicDNS hostnames:

```toml
[mesh]
mode = "federated"
peer_relays = ["ws://node.tailnet-name.ts.net:7777"]
```

Replace `tailnet-name` with your actual tailnet domain (visible in the
Tailscale admin console under **DNS**).

### Discovery

A peer is any Nostr relay reachable over a standard WebSocket. On a tailnet, give its hostname and port in `peer_relays`;
no Tailscale SDK or library is needed, and WireGuard encrypts the link.

### Cross-network federation

The forum runs on Cloudflare Workers and cannot join a tailnet. A bridge from the Worker relay to a public `wss://` peer
is designed but not implemented: the worker's `PeerConnector` has no implementation.

## License

AGPL-3.0-only.
