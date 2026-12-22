# nostr-bbs-rate-limit

Request rate limiting and NIP-98 replay protection for the Cloudflare Workers
of [nostr-rust-forum](https://github.com/DreamLab-AI/nostr-rust-forum).

- `check_rate_limit` counts requests per client address in a Workers KV
  namespace, in fixed time windows. It allows the request when KV is
  unavailable, so use it to dampen load and not as an access control.
- `client_ip` reads the client address of a request.
- `verify_nip98` checks a NIP-98 `Authorization` header with `nostr-bbs-core`
  and records its event id in D1, so a token is accepted once. It refuses the
  request when the D1 binding is missing or fails.
- `verify_nip98_at` does the same against the time the request arrived, for
  routes that read a large body first.
- `ensure_replay_schema` creates the replay table and prunes expired rows.

The crate runs inside a Worker: it needs a KV binding for rate limiting and a
D1 binding for replay protection, both named by the caller.

## Licence

AGPL-3.0-only.
