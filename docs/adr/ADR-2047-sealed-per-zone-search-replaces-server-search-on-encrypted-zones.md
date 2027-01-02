---
id: ADR-2047
title: Sealed per-zone search on the member's device replaces server search on encrypted zones
date: 2026-12-20
decision_status: accepted
implementation_status: complete
activation_status: staged
supersedes: []
superseded_by: []
verified_commit: "3537801d (worktree HEAD on fix/estate-audit-2026-12-20, three commits past 9b551c1d; read from source on 20 December 2026, nothing built or run)"
owner: jjohare
review_trigger: Phase 3 of the sealed-search design (a cohort check that lets the search worker serve unencrypted private zones to members); the first deployment that sets SEARCH_PUBLISHERS and runs the nightly update; a change to the manifest format or the per-epoch search key derivation; a proposal to give the search worker any key or plaintext of an encrypted zone
repo: nostr-rust-forum
evidence_class: source+deployment
acceptance_boundary: Source on main shows the public search endpoints closed to admins, the per-zone mode and its validation, the sealed index objects served from the pod worker, the manifest verification and key derivation in the client, and a search worker that has no network code. It does not establish that any deployment has built or published an index, run the nightly update or purged the old server index, and no test was run for this record. activation_status is staged on that basis. The owner accepted the decision on 2026-12-20. Both web clients built from 5351e7d9, v1.0.0-beta.31, were deployed on 31 December 2026 (dreamlab-ai-website run 52952374621), with SEARCH_PUBLISHERS set.
---

# ADR-2047 — Sealed per-zone search on the member's device replaces server search on encrypted zones

> Owner decision, 2 January 2027: narrowed. Phase 3 (server mode for unencrypted private zones, with a cohort check) is withdrawn, so the remaining scope is built.

> **Note 2026-12-21.** The stale rerank configuration named under Consequences is removed from the search worker's
> `wrangler.toml`. The admin rule is now one table (`Route::admin_only` in `search-worker/src/lib.rs`), under test: every
> route but the status one needs a NIP-98 admin.

**Recorded after the fact on 20 December 2026.** The work below landed on main between 24 and 27 November 2026
without a decision record; this record states what was built so that the owner can ratify, amend or reverse it.
Nothing here is a new design.

## Context

Until 24 November the search worker's `/search` required no authentication and embedded each caller's query with
Workers AI, and with `JEV_SEARCH_RERANK=1` sent the query and stored snippets to System One. `/embed` was open to
anyone. An index of an encrypted zone held at the server hands the zone's plaintext to the server, which
ADR-2016 exists to prevent. The search worker is also the only place that held any content of a member's zone.

## Decision

1. **Mode per zone.** A zone has a search mode: `off`, `server` or `sealed`. Unset, it is `sealed` for an encrypted zone,
   `off` for a public zone and `server` for a private unencrypted zone
   (`crates/nostr-bbs-config/src/schema.rs:413-447`). The validator refuses `server` on an encrypted zone, `sealed` on an
   unencrypted one, and anything but `off` on a public zone (`crates/nostr-bbs-config/src/validate.rs:253-275`).
2. **Encrypted zones are searched in the browser.** A publisher (an admin or archivist listed in
   `SEARCH_PUBLISHERS`, from config) builds an index offline (`crates/nostr-bbs-search-build`, shared formats in
   `crates/nostr-bbs-sealed-search`), seals it to the zone key and stores the objects in its own pod under
   `media/zones/<zone>/search/` (`crates/nostr-bbs-pod-worker/src/zone_media.rs:72-112`). The client fetches the signed
   manifest `m.json`, accepts only the newest one that verifies (signature, publisher, zone, this relay, `zone_pk`
   bindings, and a per-zone high-water mark in `localStorage`), checks each object's size and SHA-256, derives the
   per-epoch search key from the held zone key and gives only that key to a dedicated Web Worker
   (`crates/nostr-bbs-client-core/src/utils/sealed_search.rs:1-50`, `Manifest::verify` at
   `crates/nostr-bbs-sealed-search/src/manifest.rs:244`, `verify_manifest_mac` at `src/kdf.rs:85`). Loading starts at sign-in
   (`autoload`, `crates/nostr-bbs-forum-client/src/app.rs:521`, `crates/nostr-bbs-bbs-client/src/app.rs:126`).
3. **The query never leaves the device.** The Web Worker has no network code and embeds the query itself
   (`crates/nostr-bbs-sealed-search-worker/src/main.rs:1-30`). Hits are resolved by one relay request that hides them among
   decoy ids drawn from the index, then opened with the existing zone crypto, and kept only if the `zk` tag names the
   shard's zone, epoch and key.
4. **No public server search.** The search worker's `/search`, `/embed`, `/ingest` and `/admin/purge` all require a
   NIP-98 admin (`crates/nostr-bbs-search-worker/src/lib.rs:403-409`, `:572-577`, `:838-841`, router at `:998-1026`). The System One
   rerank path is deleted, not flagged off. `POST /admin/purge` deletes every stored vector, mapping and snippet so that
   closing the endpoints does not leave old data behind. The global search overlay no longer calls `/embed` or `/search`;
   plaintext zones keep relay NIP-50 text search (commit `c03d7364`).
5. **Updates are incremental.** A nightly job adds new posts as further shard pairs under a manifest with a higher
   `index_version` that lists earlier objects unchanged, so browsers fetch only what is new
   (`docs/runbooks/sealed-search-incremental.md`, `scripts/sealed-search-nightly.sh`).

## Consequences

- The server holds only sealed objects for an encrypted zone; a member's device holds the model, the index and the key.
  Search quality and first-search latency now depend on the device and on how much of the index has loaded; the overlay
  says so while loading and does not report "no results" early.
- A member who holds no key for an epoch cannot search it: the client builds the search key only from a held zone key.
- Someone must build and publish indexes. Until a publisher does, an encrypted zone has no search.
- The old server index survives until an admin calls `/admin/purge`. The commit message for `d3bef5be` says to run it on
  production after deploying; this record does not know whether that was done.
- The search worker still carries stale configuration: `crates/nostr-bbs-search-worker/wrangler.toml` sets
  `JEV_SEARCH_RERANK` and System One variables that nothing reads, because the rerank code is deleted. Cleaning them is
  outside this record.
- *(Phase 3 withdrawn 2 January 2027.)* Server mode for unencrypted private zones (Phase 3 of the design) is not built: the code comment at
  `search-worker/src/lib.rs:404-407` says "Until then: admins".
- Alternatives not taken: keeping a server index behind NIP-98 plus cohort checks for encrypted zones (the server
  would hold plaintext); embedding queries at the server (query text leaves the device).

## Verification

Read at `3537801d` on 20 December 2026; nothing was built or run. The design document the code comments cite
("sealed-search design §5, §6") is not in this repository; the runbook above and the module documentation in
`utils/sealed_search.rs` are what the repository carries. Commits: `d3bef5be` (search worker closed), `c03d7364` (client),
`6ce21726` (worker), `fcd508e0` (crate), `2e10861f` (builder), `fcf7f189` (pod objects), `4234dd88` (nightly update). Not verified: any
deployment, the `/admin/purge` run, and the tests for these crates.

## Owner ruling (2026-12-20)

Ratified as accepted by the owner on 2026-12-20, on the coordinator's recommendation: this record was written retrospectively on 2026-12-20 to describe work already on `main`, and `decision_status` moves from `proposed` to `accepted`. Implementation and activation fields, `verified_commit` and the acceptance boundary are unchanged; nothing was built, run or deployed by this ruling.
