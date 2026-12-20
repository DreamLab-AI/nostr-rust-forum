---
id: ADR-2049
title: Link previews for unlisted sites come from an isolated VPS fetcher reached over NIP-59
date: 2026-12-20
decision_status: accepted
implementation_status: complete
activation_status: staged
supersedes: []
superseded_by: []
verified_commit: "3537801d (worktree HEAD on fix/estate-audit-2026-12-20, three commits past 9b551c1d; read from source on 20 December 2026, nothing built or run)"
owner: jjohare
review_trigger: the first deployment that sets PREVIEW_FETCHER_PUBKEY and runs the fetcher; any change to the request or reply wire format (v1); a proposal to let the fetcher return images or URLs; a proposal to give the fetcher a listening socket; a change to the preview Worker's allow-list rule
repo: nostr-rust-forum
evidence_class: source
acceptance_boundary: Source on main shows the Worker half (the allow-list bypass only when a fetcher key is configured, the gift-wrapped request and reply, the relay reached through a service binding) and the fetcher daemon (the address policy, the pinned Worker signer, the systemd unit). It does not establish that any deployment runs the fetcher, that the Worker's PREVIEW_RELAY service binding, PREVIEW_RELAY_URL, PREVIEW_SERVICE_KEY and PREVIEW_FETCHER_PUBKEY are set anywhere, or that an exchange has completed, and no test was run for this record. activation_status is staged on that basis. Decision status stays proposed until the owner ratifies a decision recorded after the fact.
---

# ADR-2049 — Link previews for unlisted sites come from an isolated VPS fetcher reached over NIP-59

**Recorded after the fact on 20 December 2026.** Pull requests #178 (Worker transport) and #179 (the fetcher, `fef9b3ca`)
merged on main without a decision record. This record states what was built so the owner can ratify, amend or reverse it.

## Context

The preview Worker must fail closed: its allow-list `PREVIEW_ALLOWED_HOSTS` is required because a Workers runtime cannot
pin resolved IPs, so a denylist alone is open to DNS rebinding (`crates/nostr-bbs-preview-worker/wrangler.toml:15-20`).
The cost is that a link to an unlisted site gets no card. A host outside Cloudflare can resolve a name, check every
address and connect only to the addresses it checked, which the Worker cannot do.

## Decision

1. **A native daemon, `nostr-bbs-preview-fetcher`, fetches metadata for the Worker from an isolated host.** It makes one
   outbound `wss://` connection to the relay, authenticates with NIP-42, subscribes to kind 1059 wraps addressed to it,
   and has no listening socket (`crates/nostr-bbs-preview-fetcher/src/main.rs:1-12`, `src/relay.rs`).
2. **The wire is NIP-59.** The Worker sends a kind-14 rumor, gift-wrapped to the fetcher's key, with
   `{v:1, id, url, deadline}`; the fetcher replies the same way, to the Worker's key only, with
   `{v:1, id, status, title, description, site_name}` (`crates/nostr-bbs-preview-worker/src/federated.rs:52-78`; the fetcher
   unwraps with `nostr_bbs_core::unwrap_gift_kind(.., 14)`, `src/service.rs:73`). The fetcher answers only the one
   Worker key it is configured with, drops requests that are expired, more than 60 s ahead of their deadline,
   malformed or repeating an id (`service.rs:22-26`), and refuses to start if the two keys are equal (`main.rs`).
3. **The Worker uses the fetcher only for hosts the allow-list refuses, and only when `PREVIEW_FETCHER_PUBKEY` is set.**
   Any other refusal (internal address, bad URL) still returns 400 (`crates/nostr-bbs-preview-worker/src/lib.rs:287-301`). A
   peer-fetched Twitter or X URL skips the Worker's own oEmbed call (`lib.rs:323`), and the fetch itself is `federated::fetch` at `lib.rs:342-343`. The Worker's exchange times out after
   12 s (`federated.rs:19`); its relay is reached through the `PREVIEW_RELAY` service binding (`federated.rs:79`).
4. **The fetcher's own policy.** Only `http` or `https` on default ports, no credentials, URLs of at most 2 KiB. Each hop
   resolves the host, refuses it if any address is not public, and connects only to the addresses it checked. At most
   3 redirects, each re-checked, 512 KiB and 8 s (`src/policy.rs`, `src/fetch.rs:18-22`). It returns text only: no
   images and no URLs. It runs as a systemd unit with `DynamicUser`, `ProtectSystem=strict`, a syscall filter and
   `IPAddressDeny` for internal ranges as a second layer (`deploy/preview-fetcher.service:19-46`).

## Consequences

- Members can see a card for any public site, not only those the operator listed, and the Worker still cannot be steered at
  an internal address. The price is a host the operator must run and a relay hop: preview requests and replies are
  wrapped events on the relay (the Worker's request carries an expiration tag, `federated.rs:69`; whether and when the
  relay deletes them was not checked).
- The relay is a transport for service traffic and learns the fact and timing of each request, not the URL (it is wrapped).
  The fetcher host sees every URL that is previewed, so it is trusted with the member's link-reading, as the Worker is.
- Replay protection is by request id and deadline (the seen-id set is bounded at 10,000, `service.rs:26`); how it behaves
  across a restart was not checked.
- The Worker's allow-list stays the default; without a configured fetcher key nothing changes.

## Verification

Read at `3537801d` on 20 December 2026; nothing was built or run. The fetcher has 8 unit tests
(`crates/nostr-bbs-preview-fetcher/src/*.rs`), not run for this record. The commit message of `fef9b3ca` describes the
address blocks and wire in more detail than the code comments. Not verified: any deployment, the Worker's binding and
variables, or the IPv6 allow-list's exact prefixes.

## Owner ruling (2026-12-20)

Ratified as accepted by the owner on 2026-12-20, on the coordinator's recommendation: this record was written retrospectively on 2026-12-20 to describe work already on `main`, and `decision_status` moves from `proposed` to `accepted`. Implementation and activation fields, `verified_commit` and the acceptance boundary are unchanged; nothing was built, run or deployed by this ruling.
