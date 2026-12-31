---
title: Architecture Baseline — nostr-rust-forum
doc_id: NRF-BASELINE
version: 0.3.4
status: draft-for-ratification
verified_commit: 3d6d557 (ADR-2036 shared nostr-bbs-client-core and retro BBS TUI redesign); fd31193 (kit-version, solid-pod-rs and relay-admission paragraphs, and the invariant 6 note); 4a73a7a (ADR-2034 section, re-read 2026-11-23 for the zone-key wait); 3c48e26 (ADR-2033 section, invariants 7 and 8, and the deletion citations in the encrypted-zones section; ADR-2030 to ADR-2032 sections keep 0065dd9; older sections keep their earlier stamp); 426bae5 (ADR-2039 section and the TOPIC-PAGE clause of invariant 9, re-read on 2026-12-23)
sources:
  - Cargo.toml
  - crates/nostr-bbs-upstream-canary/src/lib.rs
  - crates/nostr-bbs-core/src/lib.rs
  - crates/nostr-bbs-client-core/src/lib.rs
  - crates/nostr-bbs-client-core/src/auth/mod.rs
  - crates/nostr-bbs-pod-worker/src/acl.rs
  - crates/nostr-bbs-auth-worker/src/schema.rs
  - crates/nostr-bbs-forum-client/src/main.rs
  - crates/nostr-bbs-bbs-client/src/app.rs
  - crates/nostr-bbs-bbs-client/src/router.rs
  - crates/nostr-bbs-relay-worker/src/relay_do/nip_handlers.rs
  - crates/nostr-bbs-relay-worker/src/lib.rs
  - crates/nostr-bbs-client-core/src/stores/deletion_sync.rs
  - crates/nostr-bbs-client-core/src/stores/tombstones.rs
  - crates/nostr-bbs-client-core/src/relay/receipt.rs
  - crates/nostr-bbs-client-core/src/utils/lookup.rs
date: 2026-08-31
---

# Architecture Baseline — nostr-rust-forum

## Purpose

Single source of truth for how this repository is built today: the crate
topology, the two-tier pod mesh, the Cloudflare Workers portability constraints,
the status of the upstream `nostr` absorption, NIP-05 federation, ACL delegation,
kit publishing, and the two Leptos clients. Ground-truth order: **live code >
audit facts > legacy ADR prose**. Legacy ADRs (086–109, archived 2026-08-31) are
citable evidence, never authority. Identity, key derivation, device keys, DM
delivery and trust levels live in the sibling doc `IDENTITY-keys-and-trust.md`.

## Current State

### Workspace topology

A Cargo workspace (`resolver = "2"`, `edition = "2021"`, `rust-version = "1.89"`,
or 1.94 for the index builder, which runs the search model natively,
`Cargo.toml`) of 20 member crates (counted at `0065dd9`; the layer list below
names the original four layers and is not exhaustive: poker, sidestr-admin,
zone-migrate, jev and governance-probe have since joined) (`Cargo.toml`
`[workspace.members]`). A pure NIP-29 engine crate, `nostr-bbs-groups`, is
proposed by ADR-2030 and is not a member (see "NIP-29 spaces" below):

- **Foundation** — `nostr-bbs-core`: the hand-rolled Nostr protocol primitives
  (event, keys, signer, NIP-04/19/44/59/98, gift-wrap, governance, moderation).
- **Config / federation** — `nostr-bbs-config`, `nostr-bbs-mesh`,
  `nostr-bbs-setup-skill`, `nostr-bbs-rate-limit`, `nostr-bbs-ascii`.
- **Cloudflare Worker reference implementations** — `nostr-bbs-auth-worker`,
  `nostr-bbs-pod-worker`, `nostr-bbs-preview-worker`, `nostr-bbs-relay-worker`,
  `nostr-bbs-search-worker`.
- **Clients (Leptos CSR)** — `nostr-bbs-client-core` (shared headless browser
  engine: auth, relay, zone crypto, DMs, stores, governance, poker, wallets;
  `publish = false`, `AGPL-3.0-only`, ADR-2036), consumed by both
  `nostr-bbs-forum-client` (modern forum) and `nostr-bbs-bbs-client` (re-imagined
  responsive desktop + mobile retro ASCII/BBS TUI, served at `/community/bbs/`).
- **Validation** — `nostr-bbs-upstream-canary` (build canary; not linked into any
  binary).

The release profile is WASM-optimised (`opt-level = "z"`, `lto = true`,
`codegen-units = 1`, `strip = true`, `panic = "abort"`; `Cargo.toml`
`[profile.release]`) because the workers and both clients target
`wasm32-unknown-unknown`.

### Upstream `nostr` absorption — in-flight, not complete

The workspace **already depends on the upstream `nostr` crate**:
`nostr = { version = "0.44.7", features = ["nip04", "nip44", "nip59", "nip98"] }`
(`Cargo.toml` `[workspace.dependencies]`). The `nostr-bbs-upstream-canary` crate
exists to prove the absorption path (rust-nostr replacing hand-rolled crypto)
compiles and runs on this build matrix **before any `nostr-core` module is
deleted** — PASS records "Shape A" (full absorption), FAIL records "Shape C"
(patch-in-place) (`crates/nostr-bbs-upstream-canary/src/lib.rs:1-30`).

Crucially, **no `nostr-bbs-core` crypto module has been deleted**: the hand-rolled
`nip04.rs`, `nip44.rs`, `nip98.rs`, `gift_wrap.rs`, `keys.rs`, `signer.rs`, `event.rs`
and `nip19.rs` are all still present and are what the workers and clients link
against (`crates/nostr-bbs-core/src/`). The upstream dependency is enabled, the
canary is built, but the absorption itself is unfinished. Legacy upstream ADR-076
(status *Proposed*) understates this: the dependency and canary are live work; the
deletion is not done.

### Pod storage

> Mesh note: kind 30033 has one constant, `KIND_MESH_SERVICES` (`crates/nostr-bbs-mesh/src/envelope.rs:74`), used for two meanings: the service list (`envelope.rs`) and the mesh anchor broadcast (`transport.rs:278`, `broadcast_kind30033`). Names are unchanged; separate them only by decision.

The kit serves pods from one tier, `nostr-bbs-pod-worker`: R2 bucket `nostr-bbs-pods` (`PODS`), KV `POD_META`, and D1
`REPLAY_DB` and `RELAY_DB` (`crates/nostr-bbs-pod-worker/wrangler.toml`). It has no filesystem and no git. The self-hosted
native tier of legacy ADR-093 was removed by ADR-2045: a member's private storage is a Stratum node that the browser
reaches directly, when `[stratum]` is configured.

ACL is Web Access Control absorbed over `solid_pod_rs::wac`
(`crates/nostr-bbs-pod-worker/src/acl.rs:1`). The escalation guard
`coerce_required_mode_for_acl` funnels every `.acl`/`.meta` sidecar path to
`AccessMode::Control`, closing the read-side disclosure and write-side control-
coercion holes (`acl.rs:66-88`); per-container delegation is built structurally by
`build_delegation_acl` so the owner is never coerced out (`acl.rs:16`).

### CF-Workers portability constraints (open)

Three `solid-pod-rs` Phase-1 surfaces (`provision-keys`, `nip05-endpoint`,
`export-jsonld`) remain structurally unreachable from `wasm32` CF Workers — legacy
ADR-087 is *Draft, decision deferred*, so ADR-086's pod-federation fallback is
degenerate (the pod returns the same data D1 already holds). The related WAC Turtle
serializer bare-path IRI quirk (legacy ADR-088, *Draft, deferred*) has **zero live
impact** today because the pod-worker writes JSON-LD ACLs and never round-trips
Turtle. Both are latent-risk notes awaiting an upstream champion, not scheduled
work.

### NIP-05 federation & identity storage

NIP-05 usernames are a centrally-administered registry written at claim time into
the auth-worker's D1: `username_reservations(username, pubkey, created_at, …)`
under a pubkey-uniqueness invariant, with a pubkey index and a later `real_name`
column (`crates/nostr-bbs-auth-worker/src/schema.rs:208-232`). The claim/invite
path uses upsert-with-`DO NOTHING` to survive the SELECT-then-branch race
(`crates/nostr-bbs-auth-worker/src/invites.rs:217-225`).

### Kit publishing & versioning

The `nostr-bbs-*` crates are the publishable kit surface (legacy ADR-103). The
current version, in the tree and on crates.io, is **`1.0.0-beta.31`** (2026-12-31)
(`crates/nostr-bbs-core/Cargo.toml:3`; workspace path deps are pinned to `1.0.0-beta.31` in
`Cargo.toml:225-228`). The release before it was `1.0.0-beta.30` (2026-12-30).
`solid-pod-rs` is a **caret** requirement, `0.5.0-alpha.30` with `default-features =
false` and `features = ["core"]` (`Cargo.toml:219`; `Cargo.lock` resolves `0.5.0-alpha.30`); `Cargo.lock` still fixes what a
build resolves, so a newer alpha arrives only through a reviewed `cargo update`.

> Note 2026-11-22: this paragraph previously said `solid-pod-rs` was an exact pin at
> `=0.5.0-alpha.7`. The manifest moved to a caret range under estate register ER-35, an
> owner decision of 2026-10-18 recorded in the comment at `Cargo.toml:207-210`, so that each
> `solid-pod-rs` security release no longer forces a `nostr-bbs-core` republish. See the
> note under invariant 6. Note 2026-12-21: ADR-2007 now records the change.

#### Exit criterion for 1.0 (owner decision, 2026-12-20)

The published crates (`nostr-bbs-core`, `-config`, `-mesh`, `-rate-limit`) leave the
`1.0.0-beta` series for `1.0.0` only when all four of these hold at the commit to be released:

1. **Governance contract v1 is frozen** (`contracts/governance/v1/`): no edit to `v1/` after the
   freeze (a breaking change goes to a new `v2/`, as the contract's README already requires), and
   each known consumer of the contract builds against it: Rust consumers through `nostr-bbs-core`,
   any other through a verbatim copy of `v1/`. The consumers are those named in the contract's
   README under "Who consumes it".
2. **The sealed-original envelope is out of the public API.** Met from `1.0.0-beta.24`: it lives in
   the private crate `nostr-bbs-sealed-original` (`publish = false`) and no published crate exports
   it.
3. **CI is green on `main`** (the `CI required` aggregate of `.github/workflows/ci.yml`, and the ADR
   workflow) for the commit to be released.
4. **No decision record older than 60 days is still `proposed`**: every record in `docs/adr/` whose
   `date` is more than 60 days before the release has been accepted, rejected, superseded or
   withdrawn under the status contract.

Until then every release stays a `1.0.0-beta.N`.

#### Release checklist: one version, one source (added 2026-12-21)

A published crate's version names exactly the files crates.io holds for it. Two revisions of
`nostr-bbs-config` carried `1.0.0-beta.23`: the published crate, packaged from `8cd57019`, and the
source from `5dcdc6fd` on, which added `Stratum::session_targets` (`src/stratum.rs`, `src/schema.rs`,
`src/client_env.rs`, `README.md` differ) without a version bump. A deployment that builds clients from
the kit source and links the library from crates.io, as the DreamLab website does, then runs two
different `nostr-bbs-config`s under one number. So, for every change to a published crate
(`nostr-bbs-core`, `-config`, `-mesh`, `-rate-limit`):

1. If the crate's last version is already on crates.io, bump it in the same pull request as the change
   (the next `1.0.0-beta.N`, moving the workspace path pins in `Cargo.toml` with it), even when the
   release itself will come later.
2. Before publishing, compare each crate's `cargo package --list` with what changed since its last
   tag, so a new file is not left out of the package.
3. After publishing, consumers that pin a kit commit move to a commit whose crate sources equal the
   published crates. The website checks this itself: `scripts/check-kit-crate-parity.mjs`, run by its
   `kit-pin-guard.yml` (website commit `d87e789b`), compares the published `.crate`
   files with the kit source at its `KIT_REF` by file hash and fails on any difference (it reports crates.io being unreachable as skipped, not as a
   pass). It is red for `nostr-bbs-config` at `1.0.0-beta.23` and turns green when the website's
   pins move to the newest release and its `KIT_REF` to that release's commit.

### Client surfaces

- **Forum client** (`nostr-bbs-forum-client`) — the `FORUM_BASE` prefix is added in
  exactly two places (`<Router base=>` and `base_href()`); every internal path is
  base-relative and the service-worker scope is computed against `FORUM_BASE`
  (`crates/nostr-bbs-forum-client/src/main.rs:40-52`; legacy ADR-090). Channel post
  counts are derived from the event set on demand, never accumulated (legacy
  ADR-091); deep-link entry self-bootstraps its own state (legacy ADR-092).
  Zone-first landing scopes navigation to the operator's `[[zones]]` config
  projected into `window.__ENV__.ZONE_CONFIG` (legacy ADR-107).
  Member wallets and tips (ADR-2015, ADR-2021, ADR-2054) are gated on
  `window.__ENV__.SIDESTR_WALLET` in `crates/nostr-bbs-forum-client/src/wallet/mod.rs`;
  unset, the client renders as before. `window.__ENV__.SIDESTR_CHAINS` chooses which
  of the three pinned chains are offered (`src/wallet/profile.rs`); absent, only
  `sidestr:dreamlab`.
- **Retro BBS client** (`nostr-bbs-bbs-client`, served at `/community/bbs/`) —
  re-imagined under [ADR-2036](adr/ADR-2036-shared-client-core-and-retro-tui-redesign.md)
  (superseding [ADR-2008](archive/adr/ADR-2008-bbs-signer-holds-key-directly.md), archived) as a modern responsive desktop + mobile TUI over the
  shared `nostr-bbs-client-core` headless engine (`crates/nostr-bbs-bbs-client/src/app.rs`,
  `src/router.rs`, `src/shell.rs`, `assets/bbs.css`). Uses hash routing (`#/...`)
  while preserving the zone-bound one-shot PWA install (`?pwa=1`, `src/pwa.rs`,
  legacy ADR-109), removes legacy scroll-hijack and 60fps DOM-ghost scripts, and
  achieves member feature parity with `nostr-bbs-forum-client` across encrypted
  zones, governance, DMs, Kanban, Calendar, Colloquy Knowledge, Door Games
  (UA 571-C Sentry + Hold'em Poker), Sidestr wallets, and Solid pods.
  Under [ADR-2046](adr/ADR-2046-share-the-terminal-look-and-browser-auth-with-stratum.md),
  the retro BBS alone mounts the delegated Stratum workspace at `#/stratum`.
  Terminal, voice and telemetry inherit the BBS palette. The main web client
  retains private storage, invitations and administration. Its separate
  [workspace design](stratum-web-design.md) remains under review.

### Relay admission

The relay worker (`nostr-bbs-relay-worker`) gates events by trust level and kind.
Gift-wraps (kind 1059) are recipient-gated on the first `["p", <hex>]` tag rather
than the ephemeral author (`crates/nostr-bbs-relay-worker/src/relay_do/nip_handlers.rs:1175-1185`;
recipient extraction `gift_wrap_recipient` at `:160`; verdict `gift_wrap_recipient_verdict`
at `:2352`). The recipient is admitted when it is a configured `INGRESS_RECIPIENTS` key
(config, no flag), a registered zone epoch key (only with `ZONE_GROUPS_ENABLED`), or a
registered inbox key judged by its owner's membership (only with `RECIPIENT_KEYS_ENABLED`);
otherwise the recipient itself must be a whitelisted member. With both flags off, as the
templates ship, that is ingress or whitelist. Whoever is signed in on the connection has to be a
member, an admin or a configured service for any private message (4, 13, 14, 1059) but a wrap
that names configured recipients only (ADR-2058, `relay_do/private_senders.rs`). A suspension, silence,
ban or mute holds for an event's author, a device key's owner and whoever is signed in on the
connection, for every kind, gift-wraps included (ADR-2055); a banned or muted member may still
publish only their own lists and settings (`relay_do/sanctions.rs`).

## Known divergences & open items

- **Absorption incomplete.** Upstream `nostr` is a live dependency with NIP flags
  enabled and the canary is built, but zero `nostr-bbs-core` crypto modules have
  been deleted (`crates/nostr-bbs-core/src/`). Legacy ADR-076's *Proposed* status
  understates the in-flight dependency+canary work. The absorption is gated on the
  canary verdict (Shape A vs Shape C); until it lands, `nostr-bbs-core` remains the
  authority for on-`wasm32` Schnorr.
- **Kit version drift.** The published-version narrative in legacy ADR-103 and the
  `Cargo.toml` comment ("published to crates.io as 1.0.0-beta.3") is stale — the
  workspace was on `1.0.0-beta.19` when this was written; it is now `1.0.0-beta.23` (`crates/nostr-bbs-core/Cargo.toml:3`). Reconcile
  the published/registry version before the next release.
  > Note 2026-11-23: the `Cargo.toml` comment no longer names 1.0.0-beta.3; it says core, config, mesh and
  > rate-limit are published together at 1.0.0-beta.20, which crates.io serves as their newest version.
  > Note 2026-12-20: the comment (`Cargo.toml:214`) now says beta.23, matching the in-tree version.
- **ADR-109 index/file disagreement.** `docs/adr/README.md:50` lists ADR-109 as
  "implementation pending" while the ADR file header states it shipped in
  `1.0.0-beta.5` (`docs/archive/adr/ADR-109-zone-bound-bbs-pwa-install.md:3`). The file is
  correct; the index is stale.
- **BBS write-path key custody (resolved via ADR-2036).** Legacy ADR-105 §2.3
  decided the BBS client would delegate signing to a forum `sign()` seam; the
  earlier M2 code diverged into a separate `BbsSigner` ([ADR-2008](archive/adr/ADR-2008-bbs-signer-holds-key-directly.md), archived). Under
  [ADR-2036](adr/ADR-2036-shared-client-core-and-retro-tui-redesign.md),
  `BbsSigner` is deleted and both clients share `nostr_bbs_client_core::auth::AuthStore`
  (`crates/nostr-bbs-client-core/src/auth/mod.rs`).
- **CF-Workers pod federation degenerate.** ADR-086's pod fallback returns only
  data D1 already holds because ADR-087's portable-cores decision is unresolved.
- **NIP-29 group semantics are not implemented, and are no longer advertised.** The
  relay only admin-gates 9000-9020 and 39000-39002 on an `h` tag and stores them
  (`relay_do/nip_handlers.rs:60-61,1328-1340`); kind 9 is world-readable
  (`relay_do/nip42.rs:44`). `supported_nips` dropped 29 on 2026-11-16
  (`crates/nostr-bbs-relay-worker/src/nip11.rs:16`, asserted by the test at `:312`,
  re-read at `3c48e26`); this bullet previously said it was advertised, and the
  citations were from `0065dd9`. ADR-2030 proposes the group engine.
- **Deletion and absence gaps (2026-11-22).** No un-tombstone route, a moderator's
  envelope delete tied to current admin status, no record of original authors of
  migrated posts, client cannot identify TL3 moderators, and a cold deep link into an
  encrypted zone can still say "Topic Not Found" before zone keys load. Each is a row in
  [`security/known-findings.md`](security/known-findings.md) (KF-14 to KF-28) with its
  code citation; none is fixed. Decisions: ADR-2033, ADR-2034.
  > Note 2026-11-23: the "Topic Not Found" before zone keys gap (KF-23) is now fixed (kit PR #98,
  > `fd31193`) and closed in the known-findings table; the other gaps in this bullet remain open.
- **Sprint-resident ADRs.** ADR-090/091/092 keep their canonical full text under
  `docs/sprint/2026-05-17-ux-audit/`; the `docs/adr/` stubs reserve the numbers.

## Invariants (must not silently change)

1. **`nostr-bbs-core` owns on-`wasm32` Schnorr** until the canary records Shape A
   and a module is deliberately deleted. Enabling the upstream `nostr` NIP flags
   does not, by itself, retire any hand-rolled module.
2. **`FORUM_BASE` is applied in exactly two places** (`<Router base=>`,
   `base_href()`). Adding a third re-introduces the double-prefix / deep-route-404
   class of bugs.
3. **Channel counts are derived, never accumulated** — a mutable counter drifts
   against deletions and replaceable events.
4. **ACL `.acl`/`.meta` sidecar access coerces to `Control`** — never widen it, or
   the read-disclosure / control-coercion holes reopen.
5. **Gift-wraps are recipient-whitelist-gated**, not author-gated; the ephemeral
   author must never be used for the admission decision.
6. **`solid-pod-rs` stays an exact (`=`) pin** — a caret range would let a resolve
   pull a newer published alpha.
   > Note 2026-11-22: this invariant does not hold at `fd31193`. `Cargo.toml:188` declares a
   > caret requirement at `0.5.0-alpha.24`, changed under ER-35 (owner decision 2026-10-18,
   > `Cargo.toml:184-187`); `Cargo.lock` fixes the resolved version. The invariant and ADR-2007
   > need a ledger record of that decision before the text is changed.
   > Note 2026-12-20: still not holding. `Cargo.toml:211` now declares a caret requirement at
   > `0.5.0-alpha.27` (comment `Cargo.toml:207-210`), and `Cargo.lock` resolves `0.5.0-alpha.27`.
   > Note 2026-12-21: **do not restore the exact pin.** ADR-2007 now says the owner replaced it with a caret range.
   > The rule in force is the caret range with a committed `Cargo.lock`, moved only by a reviewed `cargo update`.
7. **A member's kind-5 is accepted only when the relay can vouch for every `e` target**
   (`member_deletion_gate`); a target with no stored row never counts as the signer's own, and a
   sealed original is never a member's to delete (ADR-2033). Every client folds every `e` tag of a
   stored kind-5 into a tombstone on an ordinary post with no author check, so for ordinary posts this gate is the only one;
   only a restored sealed original is also checked client-side (`stores/tombstones.rs:114`).
8. **A deep-linked page never reports absence from `ChannelStore::loading`**, only from an
   authenticated receipt or the deadline (ADR-2034).
9. **An aggregate read is admitted by the per-event read rule of what it aggregates, and a refusal
   is never an empty answer.** `SECTION-STATS` goes through `channel_read_decision_for(42, …)` on
   `cached_channel_zone` (pin first) and answers a refused or unknown section with the same `CLOSED`
   text (ADR-2038); a new aggregate must reuse the read rule, not restate it. `TOPIC-PAGE` (ADR-2039, `relay_do/topic_page.rs`) is bound by the same rule: admission through `channel_read_decision_for(42, …)` on `cached_channel_zone`, and one `CLOSED` text per reader for a refused reader, a missing channel and a root that is not in the requested channel (`REFUSE_AUTH`, `REFUSE_RESTRICTED`, `topic_page.rs:188-192`).

## Change process

Any change to the crate topology, the absorption status, the pod tiers, ACL
coercion, or a kit version requires: (1) updating the affected section with the new
`file:line`; (2) confirming the touched invariant still holds; (3) bumping `version`
and re-recording `verified_commit` from `git rev-parse --short HEAD`; (4) recording
the decision as a new `docs/adr/` ledger entry (copy `docs/adr/TEMPLATE.md`) in the
same change and regenerating the index (`node scripts/adr-index-gen.js docs/adr`).
Legacy ADR prose is evidence, not authority — cite it, do not defer to it.

## Estate closeout qualification — 2026-09-04

The operative ADR-2001–2009 closeout extensions qualify release identity, canary execution, signer custody and cross-version ACL claims. Index validity is documentation evidence. Native tests and WASM compilation are separate from an executed deployed journey. Shared policy code does not certify equal resolver/cache behaviour across differing pod revisions. Governance relay OK precedes projection and downstream application; expose these as separate receipt stages and require durable reconciliation before complete-system acceptance.

See the [forum review](../../VisionFlow/docs/estate-review/forum-decisions.md) for scoped evidence and acceptance requirements. Historical verified commits and activation claims are not refreshed by this source review.

## Proposed durable governance receipts — ADR-2010

[ADR-2010](adr/ADR-2010-durable-governance-outcome-receipts.md) proposes distinct signed, relay-accepted, projection-committed, consumer-received and applied/rejected states. For a 31403, `OK true` means the decision is stored and projected and `OK false` that it is not stored; it says nothing about whether the decision was applied. The complete receipt contract remains proposed; its relay half is deployed and was observed live on a signed journey on 2026-10-02 (a refused projection recorded as `projection-failed`), so its activation is `staged`. Adoption requires agreement with the authority consumer and mutation owner, plus failure/restart evidence; acceptance waits on the owner's first high-tier 31403 reaching `projection-committed` (procedure in ADR-2010). Historical ADR-106 supplies rationale, not proof of this contract.

## Operator task properties set the escalation boundary — ADR-2011

[ADR-2011](adr/ADR-2011-operator-task-properties-set-the-escalation-boundary.md) moves the human–agent boundary off the requesting agent's own `risk_tier`. `nostr-bbs-core` owns a `TaskProperties {verifiability, reversibility, stakes}` triple carried as `tp-*` tags on a 31400 panel (the operator's declaration) and optionally on a 31402 (the agent's, tightening only); `effective_tier()` derives the tier a case is actually governed by, and the relay stores it on `broker_cases.effective_tier` at projection time so no consumer reads `risk_tier` for suppression or routing. An unlabelled request folds to the advertised `ESCALATION_DEFAULT_TIER` rather than to an accidental `medium`, making the NIP-11 advertisement load-bearing for the first time. A case whose effective tier is high or critical is resolved only by a human 31403.

The ADR-2010 receipt ladder extends past `projection-committed` with the application stages `consumer-received`, `applied`, `not-applied` and `applied-manually`, plus `escalated-on-age` and `expired` as side receipts; `ReceiptStage` moved into `nostr-bbs-core` because the auth worker's receipts endpoint and the relay's projection must agree on the ladder and share no other code. The auth worker gains `POST /api/governance/receipts/{id}/application` (the mutation owner reports what happened; admin-only for `applied-manually`, and only on a case already decided `Approve`) and `GET /api/governance/reviewers` (per-reviewer decisions, time-to-decision, override rate, calibration and probe columns). A relay cron emits one `escalated-on-age` receipt per case past its panel's `max_pending_hours`.

Implementation is **partial and live**: probe blindness holds in the tag index and the D1 projection but not on the raw signed 31402 served over REQ, where stripping the tag would break the signature clients verify. `nostr-bbs-core` is published (`1.0.0-beta.11` 2026-09-15, `1.0.0-beta.12` 2026-10-01); the edge runs kit `49904f4`, and the M4 probe suite (`crates/nostr-bbs-governance-probe`) passed 11/11 against it on 2026-10-02. The boundary is only as strong as the admin list: the agent that raises dream-machine cases holds the admin flag (ADR-2011, activation section).

## Member wallets on sidestr:dreamlab and DREAM tips — ADR-2015

[ADR-2015](adr/ADR-2015-member-wallets-on-sidestr-dreamlab-and-dream-tips.md) gives every member a wallet without a sign-up step: on a sidestr chain a Nostr key's coins pay `OP_1 <x-only key>`, so a member's npub is their address. The forum client (`src/wallet/`) pinned exactly one chain, `sidestr:dreamlab` beside Bitcoin testnet4, and one asset, DREAM (issued at block 372); ADR-2021 adds a second pin and ADR-2054 a third, where DREAM is issued again (both below). It downloads the mirror's `blocks.dat` and validates every block in the browser with the published `sidestr-core` 0.4, and reads DREAM under the SPEC 12 assets rule as a view. It signs transfers with the session key through `sidestr-wallet` 0.5 and `sidestr-agent` 0.4 (`default-features = false`), and delivers them as kind-23500 events to the producer's public relays. No worker holds a balance and no event kind is added (ADR-2012 D3 holds). A tip is a DREAM transfer that carries a `tip:nostr:<event id>` record, rendered by `components/tip_button.rs` inside the reaction row. `/wallet` offers give (DREAM, sats, or a one-transaction starter pack for members and agents), receive, agents, activity, and a tab-only unlock for NIP-07 members. The whole feature is off unless `SIDESTR_WALLET` is set; the identity-key-as-wallet choice is a testnet-scoped departure from agentbox ADR-2101 D3 that the chain lock enforces.

**BLAKE2b testnet4 coins, read-only — [ADR-2019](adr/ADR-2019-member-wallet-shows-blake2b-testnet4-coins-read-only.md).** The same identity key is already a `txbt4` address (`tb1p`, the x-only key untweaked, as bitcoin-blake/blaketest treats it). With `BLAKE_TESTNET_API` set (`https://` only), `/wallet` shows that address and its balance from an Esplora-shaped backend the operator runs (`wallet/parent.rs`), and the split across both branches of the fork when the backend serves `/address/:a/pair`. It does not validate the figure in the tab, and it links to blaketest to move coins. The forum signs no parent-chain spend, and the chain lock (ADR-2015, two chains since ADR-2021, three since ADR-2054) still governs everything it validates or signs. Staged: no conforming backend runs yet (the estate's node follows the SHA-256d branch).

**Two pinned chains — [ADR-2021](adr/ADR-2021-two-pinned-sidestr-chains-dreamlab-and-dreamlab-txbt4.md).** The lock holds two sealed documents (`wallet/chain.rs` `PINS`): `sidestr:dreamlab` beside `tbtc4` (DREAM) and `sidestr:dreamlab-txbt4` beside `txbt4` (genesis `1009aa29…d108`, prefix `drt`; BLAKES7, whose id is named at runtime). The replay follows the parent's header family (`Stock`, or sidestr-header's `Blake2bV2` for Knots v2 headers). `window.__ENV__.SIDESTR_CHAINS` (`[{id, mirror?, asset_id?, ticker?, label?, citizen_pubkey?, relays?}]`) chooses and orders the chains; an unpinned id is ignored with a warning. There is one `WalletStore` per chain (pending lists under `sidestr.pending.<chain>.<owner>`), a chain switcher on `/wallet` remembered in preferences, and one poker asset table per chain with an asset and a house seat (`[poker] citizens`, projected as `POKER_CONFIG.citizens`). One `nostr-bbs-poker-citizen` runs per chain (`--chain-id`, `--asset-id`, `--ticker`). Tips may be paid in any chain's asset (`components/tip_button.rs`: a token picker defaulting to the wallet's chain, totals per asset), and the tip control sits at the far right of a post's reply row, not in `ReactionBar`. Absent `SIDESTR_CHAINS`, the client is exactly ADR-2015's.

**DREAM on `sidestr:dream`, a third pinned chain — [ADR-2054](adr/ADR-2054-dream-moves-to-sidestr-dream-beside-testnet5-as-a-third-pinned-chain.md).** DREAM is issued again on `sidestr:dream` beside Bitcoin testnet5 (`tbtc5`, BIP 95; genesis `1efd9f42…4328`, prefix `dream`, stock headers): asset id `8580a27d…a97c`, block 304, supply 1,000,000,000. `PINS` now holds three sealed documents, the new one appended (`DREAM_TBTC5`, constants `TBTC5_*`); `CHAIN_ID`, `DREAM_ASSET_ID`, `DEFAULT_MIRROR` and `DREAMLAB` still mean `sidestr:dreamlab`, and so do the legacy keys (`SIDESTR_MIRROR`, `SIDESTR_RELAYS`, the scalar house seat, the moved pending list) and the default when `SIDESTR_CHAINS` is absent. A deployment moves to the new chain by naming it in `SIDESTR_CHAINS` and leaving the old one out; naming the old one again is the rollback. A pin says whether its chain has an operator faucet (`Pin::faucet`, carried on `ChainProfile`; config cannot set it): the two older chains do, `sidestr:dream` does not, so there the wallet page, the BBS wallet, the tip panel and the poker table offer and mention none, and `WalletStore::request_faucet` refuses before it publishes. `Pin::explorer` says the same of the public explorer, which has no testnet5 in its parent table: for `sidestr:dream` the wallet page links to the chain's document on its mirror instead of to `sidestr.com/explorer`. `sidestr:dream` has no house seat: `nostr-bbs-poker-citizen` and `nostr-bbs-sidestr-admin` still pin the two older chains only, so no asset table opens for it unless a deployment names a seat that nothing in this kit runs. `tbtc5` is read by `sidestr-core` 0.4.4, `sidestr-wallet` 0.5.4 and `sidestr-agent` 0.6.1, the versions the four crates that use them now require. Implemented and tested in the kit; no deployment has run it, and the browser signing extension's support for the chain is not verified.

**Group no-limit, opted in per deployment ([ADR-2041](adr/ADR-2041-group-no-limit-tables-opted-into-per-deployment.md)).** `[poker.group]` (`practice`, `max_seats` 3 to 9; off by default and then absent from `POKER_CONFIG`) adds "No-limit, N seats" to the practice tab: the member and a house bot in every other seat (`client-core/poker` `group_bots`, `next_button`, `position_of`, `raise_presets`), drawn in 3D round the rail at three to six seats ([ADR-2043](adr/ADR-2043-the-3d-table-seats-a-group-of-three-to-six.md); seven to nine stay flat) and uncoached. `tests/multiway.rs` holds the Rust engine to the JavaScript on 120 recorded 3 to 9 seat hands. Group money tables ([ADR-2042](adr/ADR-2042-group-money-tables-settle-one-transfer-per-debt.md)): with `[poker.group] money = true` and a house seat started with `--group-max-seats N`, the chain tables offer no-limit tables of 3 to N members that the house deals with no seat (`nostr-bbs-poker` `group`: seats in pubkey order, the button from the seed, the loser-to-winner transfer set, `bind_group`). Each debt is paid by its own transfer carrying `hand:<root>` and `from:<payer>`; the house's ledger clears a group debt only from its own tagged payment (`ledger::PaidTo`, `chain::tally_hand_payment`).


## Pod-worker `/pay/` credits only on chain evidence — ADR-2012 D6

The pay routes are live (`PAY_ENABLED = "true"` in production). `crates/nostr-bbs-pod-worker/src/pay_ledger.rs` holds the rules behind a `LedgerDb` seam (D1 in `payments.rs`, SQLite in tests): a deposit is credited only from a confirmed output paying the caller's own derived deposit script, once, under the receipt `txo:<chain>:<txid>:<vout>`; every credit is a `pay_credits` row naming an outpoint or a NIP-98 request id, applied in the same D1 batch. There is no D1 token balance, so `.buy` and `.withdraw` answer 410. `deposit_address.rs` freezes the live derivation (raw additive tweak plus TapTweak on the unlifted key, hrp `bc`, not BIP 341) behind known-answer vectors captured before its rust-bitcoin port; a new scheme takes a new route (sidestr/spec `keys.mjs`, the teller's tagged ledger-scoped tweak).

## Relay read cost — ADR-2018

[ADR-2018](adr/ADR-2018-relay-read-caches-and-activity-throttle.md) makes the relay's D1 cost scale with requests rather than delivered events. The Durable Object holds 60-second memos of channel → zone, viewer cohorts and device owner (`relay_do/read_cache.rs`, fields from `relay_do/mod.rs:122`), the read gate decides membership from the cached cohorts with the pure `zone_read_permitted` (`relay_do/nip_handlers.rs:1746`), and the trust-ledger writes are coalesced by `ActivityLedger` to one flush per pubkey per five minutes. The forcing fact was D1's free tier: 5 M row reads a day, of which the old per-event lookups spent ~70% on machine traffic alone. Any new per-event D1 read on a read path reopens that ADR.

## Encrypted zones and sealed-original history — ADR-2016, ADR-2017

[ADR-2016](adr/ADR-2016-end-to-end-encrypted-zones.md) encrypts new kind-42 posts in a zone with `encrypted = true` behind the `ENCRYPTION_ENABLED` gate (clients: on only for exactly `"true"`; relay and pod workers: on unless clearly off): NIP-44 v2 to a per-epoch zone key, a `["zk", zone, epoch, pk]` tag, keys granted by NIP-59 gift wrap (rumor kind 21453) from an admin, and a relay write gate that refuses plaintext into such a channel (`relay_do/nip_handlers.rs:1485-1497`, checked at `3c48e26`). [ADR-2017](adr/ADR-2017-sealed-original-history-migration.md) migrates the plaintext history that predates the gate: each original is re-published by an admin as a kind-42 envelope carrying a `["sealed", inner_id, "1"]` tag whose ciphertext is the full original signed event (`nostr_bbs_sealed_original`, a private workspace crate with `publish = false` since 2026-12-20; it was `nostr_bbs_core::sealed` before), keeping its id, author and `created_at`; readers substitute the verified inner event. The relay exempts sealed kind-42 from the seven-day drift check (`MAX_TIMESTAMP_DRIFT`, `nip_handlers.rs:44`) and accepts them only from admins into encrypted zones. The plaintext is then removed through the silent `POST /api/admin/events/delete`, never kind-5, because the forum client tombstones kind-5 targets (`tombstones::fold_deletion`, `stores/tombstones.rs:164`) and those are the ids the envelopes restore; the purge records a relay-side tombstone that is never served to clients, and who may delete a migrated post is decided in the next section. `nostr-bbs-zone-migrate` drives the run; the operator procedure is [`security/encrypted-zone-history-migration.md`](security/encrypted-zone-history-migration.md).

## Deletion: tombstones, the member gate, deleter-scoped client sync — ADR-2033

[ADR-2033](adr/ADR-2033-nip09-tombstones-member-deletion-gate-and-deleter-scoped-sync.md) (verified at `3c48e26`). The relay keeps
`deleted_events (id, pubkey)` and `deleted_addresses (kind, pubkey, d_tag, deleted_until)` (`relay-worker/src/lib.rs:746`, `:755`;
created by `ensure_schema`, no migration file) and refuses a tombstoned event at ingest, after every other gate and before
`save_event` (`relay_do/nip_handlers.rs:1607`), failing open if the lookup fails. Tombstones are written before the DELETE, never in the
same D1 batch, on: a kind-5 `e` target (under the signer, and for a moderator also under the row's author), a report resolved as
`delete` (`moderation.rs:349`), the ADR-2017 purge (`admin_events.rs:279`) and a user delete with `delete_events` (`user_admin.rs:225`).
A report resolved as `hide` and kind retention record none. The tables are never served to clients. Two one-time passes mark `settings`:
`nip09_tombstones_backfilled` and `nip09_plain_addresses_rekeyed` (`lib.rs:984`, `:981`); `reset-db` clears the tables, not the markers
(`whitelist.rs:524-525`).

Below TL3 a kind-5 is accepted only if every `e` target is 64 lowercase hex and is the signer's own stored event, a gift wrap addressed
to one of their recipient keys, or an id they already deleted with no row left (`member_deletion_gate`, `nip_handlers.rs:3349`, called at
`:1321`); otherwise the whole kind-5 is refused, and a D1 failure refuses it too. A member therefore cannot delete a migrated (sealed)
post or an id the relay does not hold. An admin or TL3+ skips the gate, and their kind-5 naming a sealed original also deletes the
envelope when its author is a current admin (`delete_sealed_envelopes`, `:3404`).

On the client, `stores/deletion_sync.rs` asks for kind-5s with `since` = `min(newest delivered, local now) - 14 days` per scope,
advancing the marker only when a sync settles complete and paging on `until` for at most 20 pages (`:119`, `:123`);
`stores/tombstones.rs` holds `(id, deleter)` tombstones and honours a restored sealed original's only from its author or a pubkey
`GET /api/check-whitelist` reports as `isAdmin` (`tombstones.rs:114`). Open gaps: `docs/security/known-findings.md` KF-14 to KF-21, KF-25
and KF-27. Operator procedure: [`runbooks/relay-deletion-and-tombstones.md`](runbooks/relay-deletion-and-tombstones.md).

## Absence is reported only after an authenticated answer — ADR-2034

[ADR-2034](adr/ADR-2034-absence-is-reported-only-after-an-authenticated-answer.md) (verified at `3c48e26`, re-read at `4a73a7a`; implementation complete since `fd31193`). A
deep-linked zone, section or topic page says "not found" only on the relay's EOSE for the subscription that would have carried it, and
for a zone that is not public only on an EOSE that followed the relay's `OK true` for the client's AUTH, judged by a per-subscription REQ
ledger (`utils/lookup.rs:62`, `:91`; `relay/receipt.rs:71`). No receipt in 15 s shows an "Unavailable" message. The relay's
20-subscription cap does not count a REQ that replaces a held id (`nip_handlers.rs:52`). In an encrypted zone the topic page and the
section topic list also wait for zone keys before reporting an absence (`Lookup::decide_with_keys`, `utils/lookup.rs:134`;
`pages/thread.rs:645-675`, `section.rs:318-340`): while the grant backlog is pending or moving they show "Fetching your keys for this
zone…", and once it stalls (20 s without progress, 120 s cap, `zone_crypto/grant_backlog.rs:40`, `:49`) a reload message.

> Note 2026-11-24 (kit PR #95): the grant sync now pages past the relay's 1,000-row cap, page 0 plus 50 pages per scope
> (`zone_crypto/grant_paging.rs:108`, `ScopePager` at `:357`), with a per-identity, per-scope, per-key backfill marker and
> a warm stop eight days below it (the relay's seven-day past drift plus a day of skew) and below the marker's floor
> (off while `GRANT_SWEEP_ENABLED` is on). A wrap left to retry (unanswered admin check,
> refused NIP-07 decrypt) now holds the backlog open, the 120 s cap runs from the last scope's delivery
> (`grant_backlog.rs:49`), and wraps are unwrapped newest-queued first, four at a time (`zone_crypto/wrap_queue.rs`).
> Open limit: KF-32 (the page bound). KF-31 (the relay answering a failed query as empty) is fixed: a failed read now sends no EOSE (`relay_do/nip_handlers.rs:2398-2404`).

> Note 2026-11-23: this paragraph used to end "Open gap: the decision does not wait for zone keys, so an encrypted zone can still
> show 'Topic Not Found' briefly (KF-23)". Kit PR #98 (`fd31193`) closed that gap; KF-23 is closed with the operator's live check
> of 2026-11-22. Re-read at `4a73a7a`.

## Rust toolchain floats on stable, deliberately — 2026-10-02

**Decision (owner decision 2026-10-02, R8):** the forum does not pin a Rust toolchain. `rust-toolchain.toml:2` stays `channel = "stable"`, and the CI clippy job keeps `-D warnings` (`.github/workflows/ci.yml:87`), so each new stable release is picked up the day it ships. In the owner's words: "whatever is latest is fine, we don't want to forget and recovery is trivial from a failure to keep up with releases."

**Context.** Stable moved to rustc 1.99.0 on 2026-09-28. Its clippy reports `clippy::double_must_use` on every `#[async_trait]` trait, because the macro's own `#[must_use]` lands on a method that already returns a `must_use` boxed future. Under `-D warnings` that broke CI on 2026-10-02 with no change to forum code.

**Recovery pattern** (d8bd0c7, 6708c38): when a new clippy lint fires on code we do not own, such as a macro expansion, add a scoped `#[allow(clippy::<lint>)]` to the item that triggers it, with a comment that names the cause. Do not add a crate-wide allow and do not pin the toolchain. The first allow site carries the full explanation (`crates/nostr-bbs-core/src/signer.rs:75-76`, `crates/nostr-bbs-core/src/nip98.rs:90-91`), and every other site points back to it (`nostr-bbs-mesh/src/transport.rs:236`, `:249`, `nostr-bbs-relay-worker/src/mesh.rs:141`, `relay_do/receipts.rs:267`, `trust_sweep.rs:191`, `nostr-bbs-setup-skill/src/lib.rs:71`). When a lint fires on our own code, fix the code instead.

**Rejected alternative:** a pinned channel such as `1.98.0`. A pin keeps CI green on release day, but then someone has to remember to move it, and a forgotten pin fails silently: the build stays green on an old compiler while the rest of the estate moves on. A floating channel fails loudly, and the fix takes minutes.

**Reopen if** a stable release breaks the build in a way the recovery pattern cannot fix, such as a miscompile, a wasm32 target regression, or an MSRV floor raised by a dependency. Also reopen if the forum ever ships a crate whose consumers need a declared MSRV.

## Web Push alerts are content-free — ADR-2023

The relay wakes installed PWAs with an **empty** VAPID-signed push after `save_event` (`relay_do/push_fanout.rs`,
`push.rs`); the forum service worker (`sw.js`, which owns push) then calls `POST /api/push/drain` with a
per-subscription bearer token and shows generic notifications from counters. Invariants: no message text, author
or channel in any push-service request; recipients of kind 40/42 alerts pass `resolve_viewer_context` +
`authorize_event`; a wrap addressed to its own submitter alerts nobody; subscription endpoints are `https` on an
allow-listed push-service host; the feature is off unless `PUSH_ENABLED="true"` and the VAPID pair is consistent.
Carrying text in a payload (RFC 8291) needs a new ADR. Tables `push_subscriptions` / `push_prefs` (migration
`0010_push.sql`); preference wire types live in `nostr_bbs_core::push`.

## Deployment profiles — ADR-2029 (proposed)

The kit is specified to build one of two boards from one source tree, chosen once per
deployment by `[deployment] profile` in `forum.toml`. `forum` is everything this document
describes. `room` (proposed, not implemented) replaces NIP-28 channels with Anagram public
rooms (kind 34550 definition, kind 9 messages, flat `q` replies), encrypted zones with NIP-171
epoch groups (ADR-2028) and adds the NIP-17 overlay (ADR-2027), so that nostr.chat, Anagram and
Iris read and join it natively. Kanban, calendar, governance and moderation kinds are identical
in both. The DreamLab deployment is and remains `forum`; a profile cannot change after the first
post because the channel kind is inside every signed event id. Comparison, diagrams and the
decision tree: `docs/deployment-profiles.md`. The relay is the authority for the dialect: it
takes `CHANNEL_DIALECT` from config, publishes it in its NIP-11 `nostr_bbs` block, and pins it in
a D1 settings row on first write; the single client build reads it at runtime. `forum`-only
surfaces are `channel_zones`, the zone write gate (`nip_handlers.rs:1414`), the zone read decision
(`:2354`), sealed originals (ADR-2017) and the channel-creator table (`:2549`). The dialect
abstraction must also cover the ban gate (`:69`), post counters (`:1556`), profile stats
(`profile_stats.rs:11`) and, in the client, tag interpretation in `core/src/thread.rs:69` and
`pages/message_jump.rs:68`, not only kind numbers.

## NIP-29 spaces, federation and spatial descriptors — ADR-2030, ADR-2031, ADR-2032 (proposed)

Nothing in this section is live behaviour. It records three proposed decisions so a reader
can tell what the code does not yet do. Citations to current code were verified at `0065dd9`;
the rest of this document's `verified_commit` stamp is not re-asserted for the older sections.

- **Group engine (ADR-2030).** A new AGPL-3.0-only crate, `nostr-bbs-groups` (pure, no I/O,
  `wasm32`, `?Send`), folds kinds 9000-9022 in the home's admission order and produces
  relay-signed 39000-39003; the relay worker consumes it. `nostr-bbs-core` stays
  `MIT OR Apache-2.0` and never depends on an AGPL crate or holds derived code. obelisk-relay
  code may be ported into the engine with its notice and a `NOTICE` entry; every file is marked
  `own` or `derived`, and derived files are never relicensed permissively. A group backed by a
  zone is a projection of the zone cohort (ADR-2014): 9000, 9001, 9005, 9021 and 9022 are routed
  through the cohort authority, 9009 is refused, and projection lag denies access. A standalone
  group takes membership from the home's admitted NIP-29 event stream; either way the home signs
  the 39002 that consumers read. The
  VisionClaw bridge reads private groups under a forum-issued read grant, not membership.
  End-to-end private groups remain NIP-171 zones (ADR-2028). In `forum` kind 9 carries `h`;
  in `room` NIP-29 is off and an `h`-tagged kind 9 is refused (an amendment of ADR-2029).
- **Federation (ADR-2031).** A space is `(home relay pubkey, group id)`; the operator pins the
  key in configuration and NIP-11 `self` is discovery only. The home is the only writer: it
  applies moderation in admission order (so backdating cannot reorder it), and stamps every 3900x
  with a monotonic `["rev", <u64>]`; `created_at` is wall-clock only and is never bumped; it orders only equal-`rev` heartbeats.
  Mirrors store the home's state verbatim, replace on a greater `rev` or an equal-`rev` heartbeat (identical content, later `created_at`), keep a
  persisted watermark per group and per kind of `(rev, created_at, event id, content digest)`, enforce locally and forward
  writes. The home re-signs 39002 every 30 s and publishes a removal at once. A 39002 is fresh
  while `now − created_at ≤ L + S` (L = 60 s, S = 10 s), stale after it, and stale means deny,
  including live sessions, which are re-checked every C = 10 s. The single end-to-end guarantee
  is D = 90 s from removal at the home to closure of every presence session and dataspace stream
  (rejoin refused). Voice is bound separately: it needs a reachable LiveKit API, and because an
  issued token cannot be revoked it is D_voice = 2L + 2S + C = 150 s, with rejoins removed within
  C until then; a LiveKit API partition is an accepted exception needing operator sign-off. For a zone-backed group the home
  signs 39002 only while the projection is coherent with the cohort (`["proj", <cohort-rev>]`)
  and stops signing when it lags. The signing key is separate from NIP-11 `pubkey`
  and lives in Worker secrets. No `moved_to`: a fork is a new space. Transport is plain signed
  events through `nostr-bbs-mesh`'s `PeerManager`. Prerequisites: an addressable-replacement
  guard in `relay_do/storage.rs`, ordered by `rev` for 3900x, 30312 and kind 30078 only in the
  `visionclaw:dataspace:*` d-tag namespace (a D1 `rev` migration; other kinds keep NIP-01 ordering;
  today both replaceable branches keep a late older row, `storage.rs:97-139`), persisted dedup and watermark, and a
  `PeerConnector` implementation (`relay-worker/src/mesh.rs:143`, no implementor today). The
  30 s re-sign and the C re-check need a Durable Object alarm; the only alarm today is idle
  eviction (`relay_do/mod.rs:448`). Activation order across the estate (round-2 C9): agentbox
  2162; VisionClaw 2159 then 2161 (`public`, `dids`); forum 2030 then 2031 (with the ADR-2032
  30312 publisher, which voice needs); VisionClaw 2157 then 2161 (`space:`); VisionClaw 2160.
- **Spatial descriptor (ADR-2032).** Extra tags on the home-signed 39000 whose content
  references come from a closed set (VisionClaw dataspace URN, Codescape URN, or a relative path
  on the home's node); unknown refs are ignored. The descriptor's frame is the home's own; each
  consumer applies its own placement transform. NIP-53 30312 per space, carrying `rev`, with
  `service` equal to the configured SFU URL (a consumer refuses a mismatch); 10312 coarse
  presence; NIP-78 30078 claims are advisory display state, the claimant must be a member, and
  the d-tag includes the home key. No new kinds.
- **Licence disclosure (ADR-2030 decision 10).** The forum client shows a footer and about-page
  link to Corresponding Source for the exact deployed commit; the NIP-11 `nostr_bbs` block
  (`source_url`, `licence`, commit) supplements it. Today NIP-11 carries only `software`
  (`nip11.rs:208`).

**Pending invariants** (this document has no convention for proposed invariants, so they
are not numbered above; each becomes an Invariant when its ADR is accepted and implemented):
`nostr-bbs-core` has no AGPL crate in `cargo tree`; a mirror never stores a 39000-39003 not
signed by the pinned home key and never emits one; for kinds other than 3900x, 30312 and 30078 under `visionclaw:dataspace:*`, addressable replacement never lets a late
older event or a same-second higher id replace a newer one; those three families instead never let a lower `rev` replace a higher one; 3900x orders by (`rev`, `created_at`) with equal-`rev` changes of content rejected as equivocation; `created_at` of a 3900x is never bumped; a group backed by a zone has
no membership event applied directly (9000, 9001, 9005, 9009, 9021, 9022 are routed or refused);
the home signs no 39002 while a zone-backed group's projection is incoherent with the cohort;
a 39002 older than L + S = 70 s denies, including joined sessions, and a removal closes every presence session and dataspace
stream within D = 90 s (voice: D_voice = 150 s with the LiveKit API reachable, no bound during a partition); a mirror never accepts a snapshot that does not order strictly after its persisted
per-kind `(rev, created_at, event id, content digest)` watermark, though it may rehydrate the exact accepted event; no
`<content-ref>` outside the closed set is honoured; a 30312 whose `service` differs from the
configured SFU URL is refused; `29` is not in `supported_nips` until the whole applicable
gate passes (the forum-applicable tests among E1 to E6 of PLAN §6 and the coherence test), not E1 alone and not the downstream presence or voice gates.

## Nostr kinds in use

This document owns the registry of Nostr kinds the forum reads or writes. It lists the kinds
that have an owning decision; it is not exhaustive for client-only or test-only kinds. Status
is `live` when the code at `0065dd9` handles the kind, `partial`, or `proposed` when only an
ADR names it. Add a row in the same change as any ADR that introduces or reuses a kind.

| Kind | Use | Status | Owner |
|---|---|---|---|
| 13, 14, 1059 | NIP-59 seal, rumor, gift wrap (`nostr-bbs-core/src/gift_wrap.rs:30,33`) | live | ADR-2005, ADR-2025, ADR-2055, ADR-2058 |
| 40, 41, 42 | NIP-28 channels, ban gate at `nip_handlers.rs:69` | live | legacy, no ledger record (ADR-2029 context lists the call sites) |
| 21453 | zone-key grant rumor | live (staged) | ADR-2016; replaced by 1014 in ADR-2028 |
| 9, 9000-9022 | NIP-29 chat and moderation: only the admin gate exists; zone-backed groups route membership events through the cohort | partial | ADR-2030 (proposed) |
| 39000-39003 | NIP-29 relay-signed group state; every event carries `rev`; 39002 re-signed every 30 s while the projection is coherent (`proj`); 39000 carries the ADR-2032 descriptor | proposed | ADR-2030, ADR-2031, ADR-2032 |
| 34550 | Anagram room definition (`room` profile) | proposed | ADR-2029 |
| 1014 | NIP-171 ticket | proposed | ADR-2028 |
| 30301, 30302 | kanban board and card (`nostr-bbs-core/src/kanban.rs:54,56`) | live | `kanban.rs` (no ledger record) |
| 31922, 31923, 31925 | calendar events and RSVPs (`nostr-bbs-core/src/calendar.rs:34-38`) | live | `calendar.rs` (no ledger record) |
| 30910-30916 | moderation actions, protected-read (`nip42.rs:44`; `moderation_events.rs:27`) | live | legacy, no ledger record |
| 31400-31405 | agent control surface (`governance.rs:27`) | live | ADR-2010, ADR-2011 |
| 30033 | mesh service list; an entry in the default federated-kind list (`nostr-bbs-mesh/src/config.rs:37`) | partial | archived ADR-074 D9 |
| 23500 | DREAM transfer or tip, delivered to the chain producer's relays (`nostr-bbs-poker-citizen/src/net.rs:322`) | live (staged) | ADR-2015, ADR-2021 |
| 22242, 27235 | NIP-42 AUTH (`relay_do/nip42.rs:29`), NIP-98 HTTP auth (`nostr-bbs-core/src/nip98.rs:1`) | live | `IDENTITY-keys-and-trust.md` |
| 30312 | NIP-53 interactive room, one per space; carries `rev`, stored by `rev` | proposed, **deferred with voice** | ADR-2032, ADR-2031 |
| 10312 | NIP-53 room presence | proposed | ADR-2032 |
| 30078 | NIP-78 application data; claims are advisory display state | proposed | see d-tag table |

**Kind 30078 d-tag namespaces** (kind 30078 is addressable by `d`; a new namespace needs a row):

| d-tag | Use | Status | Owner |
|---|---|---|---|
| zone recovery and imported-epoch records (own `d` namespace, NIP-44 self-encrypted) | zone key recovery | proposed | ADR-2028 |
| `visionflow:claim:<home-key-hex>:<group>:<spot>` | spot or seat claim, NIP-40 expiry 90 s, plaintext, claimant must be a member, advisory only | proposed | ADR-2032 |
| `nostr-bbs/thread-subs/v1` | a member's topic subscriptions and per-topic read markers; the `d` tag is the only tag (no `e`/`a`/`p`), content is compact JSON NIP-44 encrypted to the author's own key, plaintext held to 40,960 bytes (54,704-byte content); fetched and merged entry-wise before every publish (re-fetched if stale at publish time), published on page hide, at sign-out (bounded) and at most once a minute, on `pagehide` only after a fetch under 10 s old. Third parties see only author, `d`, time and size; the relay operator can infer followed topics and read progress from the client's backlog and title-fetch REQs (`client-core/src/stores/thread_subs_sync.rs`) | client implemented, unreleased | client-core (no ledger record) |
| `visionclaw:dataspace:*` | VisionClaw dataspace catalogue, including endpoint-less withdrawal replacements; the only 30078 namespace stored by `rev` (D1 `rev` migration); every other 30078 `d` tag keeps NIP-01 ordering | proposed | VisionClaw ADR-2161, ADR-2031 decision 7 |

Obelisk's private kinds (20390, 31313, 31314, 25050-25052) and its 30078 d-tags are not
adopted (ADR-2030).

## Shared client engine & re-imagined retro TUI — ADR-2036

[ADR-2036](adr/ADR-2036-shared-client-core-and-retro-tui-redesign.md) extracts the headless browser-client layer into `crates/nostr-bbs-client-core` (`publish = false`, `AGPL-3.0-only`), consumed by both `nostr-bbs-forum-client` and `nostr-bbs-bbs-client`. It deletes the diverged `BbsSigner` (`signer.rs`) and duplicated BBS transport/store modules, superseding [ADR-2008](adr/ADR-2008-bbs-signer-holds-key-directly.md) so key custody, NIP-42 AUTH, encrypted zones (ADR-2016/2017), NIP-09 tombstones (ADR-2033), authenticated absence receipts (ADR-2034), governance control panels (ADR-2010/2011/2013), NIP-59/17 DMs, Poker (ADR-2020), and Sidestr wallets (ADR-2015/2021) share one implementation. `nostr-bbs-bbs-client` is rebuilt as a responsive desktop + mobile phone TUI (`src/shell.rs`, `src/router.rs`, `assets/bbs.css`) using hash routing (`#/...`), preserving ADR-109 `?pwa=1` zone-bound boot (`src/pwa.rs`), four phosphor palettes, pure-CSS CRT scanlines, `AsciiImg`, and the UA 571-C Sentry Gun door game without legacy scroll-hijack or 60fps DOM-ghost scripts. No new Nostr event kinds are introduced.

## Zone-config channel pins — ADR-2037

[ADR-2037](adr/ADR-2037-pin-a-section-to-a-zone-from-zone-config.md) lets `[[zones]] channels` pin existing kind-40 channels to a zone, so a section can be moved (for example into a hidden, encrypted, admin-only zone) without rewriting any event or `channel_zones` row. The relay consults the pin before D1 in `trust::resolve_channel_zone` (`relay-worker/src/trust.rs:595`) and ahead of both 60 s memos in `cached_channel_zone` (`relay_do/nip_handlers.rs:2982`), through which every read and write gate resolves; the two SQL readers outside that path, `/api/profile-stats` and the Jev triage query, overlay the pin themselves. A channel pinned by two zones, or by a zone whose pin list is malformed or misspelt, is an unanswered lookup (fail closed); a kind-42 or comment into a pinned channel whose `zk` names another zone is refused; `/api/admin/channel-zone` refuses a pinned channel; a non-admin's kind-41 needs write access to the channel's resolved zone; and an edit must target a message of its own channel (clients apply edits only within the same channel). Clients keep the signed tag in `ChannelMeta::section_tag` and route by `ChannelMeta::section = zones::effective_section(..)` (`client-core/src/stores/zones.rs:347`), recomputed on every cache load, so every resolver follows a pin and its removal. A pinned channel is never bound in D1 by the admin UI. The pin protects relay reads and metadata and the key of new posts; history synced under the old zone key stays readable to whoever holds it, and the pinned id is public in the page source. `Zone::is_member` now treats empty cohorts on a non-public zone as admins only, matching the relay.

## Section stats — ADR-2038

[ADR-2038](adr/ADR-2038-one-request-returns-a-section-s-topic-stats.md) adds one relay frame, `["SECTION-STATS", <id>, {"channel": <id>}]`, answered once with every marked topic root of the section, its last activity, last participant and reply count, in board order (`relay-worker/src/relay_do/section_stats.rs`, dispatched in `relay_do/mod.rs`, advertised in NIP-11 as `nostr_bbs.section_stats`). It holds no subscription. Admission is `channel_read_decision_for(42, …)` on the zone `cached_channel_zone` resolves, so cohorts, admin bypass, encrypted zones and ADR-2037 pins decide exactly as for REQ; refusals are `CLOSED` and a missing section is refused like a gated one (invariant 9). Roots are read through migration 0017's partial index `idx_events_topic_root_channel` (applied by the operator; a bounded walk of 20,000 topic roots reporting `truncated` until then), and one statement per 100 topics gives activity and counts with every walk capped by rows visited (256 for activity, 1,000 per count, 20,000 count rows per answer). Reply counts come from `topic_reply_counts`, which two triggers on `events` keep ([ADR-2057](adr/ADR-2057-the-database-keeps-each-topic-s-reply-count.md), `relay-worker/src/topic_counts.rs`, migration 0022, created by `ensure_schema`): a topic is counted live only when first listed, while it has replies that expire, or while something naming it is dated after the answer; rows of `events` must therefore only be inserted and deleted, never updated or `REPLACE`d. A 300-topic section costs 5 statements. Answers are memoised per channel for 30 s, computed once per channel at a time (single flight) and at most two at once. Both clients ask once per visit when NIP-11 advertises it (`client-core/src/relay/info.rs`, `ChannelStore::request_section_stats`), fold the answer into the order with `max` (`topics::section_stats::fold_section_stats`) before `FrozenBoard` freezes, and fall back to the per-topic pump, which now fills only figures the answer lacks. `FrozenBoard` also counts a late row sitting below a row of lower known activity and re-takes a cap freeze's provisional baseline once. Requirements: [`prd/prd-section-topic-lists.md`](prd/prd-section-topic-lists.md).

## Thread pages — ADR-2039

[ADR-2039](adr/ADR-2039-a-thread-opens-on-numbered-pages-addressed-by-the-relay.md) replaces a thread's cursor-paged list and its landing and re-pin code with numbered pages of 25 posts, released from kit 1.0.0-beta.21 (implementation partial: `THREAD_WINDOW` is not yet removed; no live verification is recorded; re-read at `426bae5` on 2026-12-23). It adds one relay frame, `["TOPIC-PAGE", <id>, {"channel": <id>, "root": <id>, <one of page, at, focus, after>}]` (`relay_do/topic_page.rs:102`), answered once with the page's post ids in order (`[id, created_at, original, quote]` rows), the topic's `total` and `pages`, the edits the page needs, and where a focus or unread selector landed. It holds no subscription and is advertised in NIP-11 as `nostr_bbs.topic_page {verb, version: 1, per_page: 25, walk_cap: 30000, memo_secs: 30}` (`nip11.rs:323`, `relay_do/mod.rs:147-155`). The tag rules and single flight moved out of `section_stats.rs` into `post_rules.rs` and `single_flight.rs`, shared by both verbs. For a topic that is not merged, the counting rule is the SECTION-STATS reply rule with the topic root as post #1: kind-42 events filed in the topic's channel whose first `reply`-marked `e` tag names a root key, no edits, no expired events, ordered by `(created_at, id)`, applied in Rust to rows the walk returns; a deletion removes the row and moves later posts up by one. Admission is `channel_read_decision_for(42, …)` on the zone `cached_channel_zone` resolves, and a refused reader, a missing channel and a root outside the requested channel get one `CLOSED` text per reader (invariant 9). The walk reads `event_tags` through `idx_event_tags_time` per root key (at most three keys), kind 42 rows naming the channel only, with no migration and no new index; it is bounded by 30,000 rows of the channel, 120,000 index rows visited, 12 MiB of tags in total and 16 KiB per row (`topic_page.rs:114-136`, the per-row figure being `nip11::MAX_TAGS_SIZE` enforced at ingest since #147), and a topic past any bound is refused `too-large`. The ordered index of a topic is memoised in the Durable Object for 30 s and updated or dropped on each write before the writer's `OK`, and a kind-5 drops it before its `OK` and again after its deletes; a replayed event does not touch it (`Stored::New`, `relay_do/storage.rs:168`). Local D1 `rows_read` is 3,339 for a 500-post topic and 33,489 for 5,000 (miniflare; production not measured). Both clients send the verb only when NIP-11 advertises it, fetch the page with one REQ, paint once when its events, edits, reactions and decryption have settled, and keep a per-topic read mark on the device (`nostrbbs:topic_read:v1:<pubkey>`, `stores/topic_read.rs:56`), synchronised between a member's sessions; a topic never read opens on its last page. Merged topics are paged together in date order (`groups`, `chronological`). Against a relay without the verb, on `too-large`, on the unknown-verb `NOTICE` or after 8 s, the client shows the newest 25 posts as a single page. A chunked walk, for topics past those bounds, is not built. The forum's pictures and failed link previews sit in fixed boxes (300 px and 112 px), measured only in a static harness (#144). No new Nostr event kinds are introduced. Requirements and test pointers: [`prd/prd-thread-pages.md`](prd/prd-thread-pages.md); evidence: [`gap-close-evidence/adr-2039/README.md`](gap-close-evidence/adr-2039/README.md).

## Zone key rotation on removal — ADR-2040 (implemented, switched off)

[ADR-2040](adr/ADR-2040-removal-from-an-encrypted-zone-owes-a-key-rotation.md) makes a removal from an encrypted zone owe a key rotation. It is dormant unless `ZONE_ROTATION_ENABLED` is on in the relay worker and the auth worker (`true`, `1`, `yes`, `on` or `enabled`) and exactly `"true"` in the clients' `window.__ENV__`; absent means off everywhere, the removal handlers run the statements they ran before, the event gates return before any D1 read, the cron pass does nothing, the routes answer 404 and the clients send no request.

- **State** (`relay-worker/migrations/0018_zone_rotation.sql`, also created by `ensure_schema` whatever the flag says): `zone_rotation_debt` (per-zone sequence and `owed_since`), the admin-only removed-pubkey list, the epoch registry, the single live claim per zone, the per-zone config fingerprint, and `zone_rotation_demotions`, a queue the auth worker appends to (DDL in `nostr-bbs-core/src/zone_rotation_sql.rs`).
- **Debt writers** (`relay-worker/src/zone_rotation.rs`): row delete (`user_admin.rs`), cohort revoke, admin flag cleared and reset (`whitelist.rs`), the auth worker's demotion through the queue (`auth-worker/src/admins.rs`), and a cron fingerprint pass over `required_cohorts` and `agent_keys`. Each write runs after the removal as its own batch; a failure is logged and never fails or undoes the removal. One read rule, `ZoneConfig::can_read`, serves both the read gate and the debt writer.
- **Routes** (`relay-worker/src/zone_rotation_api.rs`, NIP-98 admin): `GET /api/admin/zone-rotation`, `POST …/claim`, `…/heartbeat`, `…/complete`, `…/dismiss`; and `GET /api/zone-rotation/pending` for any member, which returns only the ids of zones the caller can read. The relay assigns the epoch number at claim and never reissues one; a claim is live while its heartbeat is under 90 s old.
- **Event gates** (`relay_do/nip_handlers.rs`, `rotation_gate`): in a `rotate_on_removal = "freeze"` zone, writes are refused once the grace period (`rotate_freeze_grace_secs`, default 86400) has passed with a debt open; ten minutes after a registered epoch completes, a `zk` naming an earlier epoch is refused. Both read a per-zone 60 s memo in the Durable Object, never D1 per event (ADR-2018), and both admit the write when the memo cannot be loaded.
- **Clients** (`client-core/src/zone_crypto/rotation.rs`, `rotation_run.rs`; admin card in `forum-client/src/admin/zone_encryption.rs`): rotation claims an epoch with a floor of what `plan_mint` would mint, persists the key, grants admins then members, heartbeats, completes. Removed pubkeys are subtracted from every grant path for the zone through `gate_split`. An admin with a local signer discharges a debt at sign-in and after their own removal; a NIP-07 admin is shown it. Members see one line, "Key rotation pending for this zone".

Not exercised against a live D1 or in a browser as of this change. Enabling order: relay and auth workers first, then the client flag.

## Emoji picker and the on-demand catalogue — ADR-2044

The composer and the reaction bar share one picker (`forum-client/src/components/emoji_picker.rs`). Tiers: the caller's compiled-in quick set (`client-core/src/emoji/mod.rs` `COMPOSER_QUICK`, `REACTION_QUICK`), recently used (`client-core/src/stores/recent_emoji.rs`, localStorage `nostrbbs:recent-emojis`, most recent first, 24 kept, plus the skin-tone choice under `nostrbbs:emoji-skin-tone`), the member's custom emoji (`stores/custom_emoji.rs`, unchanged), and "More": the full Unicode catalogue by category, one category mounted at a time, and a search box over the whole catalogue. A pick goes to the caller: the composer's `insert_emoji`, the reaction bar's `toggle_reaction` (so a pick publishes the same NIP-25 kind-7 as a pill click).

The catalogue is **not compiled into the WASM**. It is a static asset, `forum-client/assets/emoji/emoji-15.0.json` (copied to `<public-url>/emoji/` by `index.html`), fetched with `base_href(CATALOGUE_PATH)` on the first "More" or search keystroke and kept for the session in one shared signal (`client-core/src/emoji/loader.rs`); a failure leaves the first three tiers working and offers a retry that revalidates. It is generated from emojibase-data 18.0.0 (MIT; CLDR names and keywords under the Unicode licence) by `crates/nostr-bbs-emoji-gen` via `scripts/gen-emoji-catalogue.sh`, capped at Emoji 15.0; source, integrity and licences are in `assets/emoji/NOTICE.md`. The BBS client's reaction strip is its own retro text UI and does not use the picker.
