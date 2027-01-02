---
id: ADR-2002
title: Absorb upstream `nostr` canary-first — keep hand-rolled core until Shape A is proven
date: 2026-08-31
decision_status: accepted
implementation_status: partial
activation_status: staged
supersedes: []
superseded_by: []
verified_commit: 7795af5
owner: jjohare
review_trigger: a change of the locked `nostr` version, of its features or of the wasm32 toolchain; the canary failing; a proposal to replace a module of `nostr-bbs-core` with upstream
repo: nostr-rust-forum
domain: BASELINE-architecture.md
lineage: distils legacy upstream ADR-076 (absorption, still "Proposed") and the pod-mesh ADR-093; supersedes ADR-076 D5's implicit "just swap the dependency" reading
---

# ADR-2002 — Absorb upstream `nostr` canary-first — keep hand-rolled core until Shape A is proven

## Context

The workspace already depends on upstream `nostr = "0.44.7"` with `nip04/44/59/98`
flags enabled. The tempting move is to delete `nostr-bbs-core`'s hand-rolled crypto
(`nip04.rs`, `nip44.rs`, `nip98.rs`, `gift_wrap.rs`, `keys.rs`, `signer.rs`) now that a
maintained upstream exists. But the binaries target `wasm32-unknown-unknown` on
Cloudflare Workers, and upstream has never been proven on that matrix here.

## Decision

Absorption is gated on empirical proof, not on the dependency being present. A
dedicated `nostr-bbs-upstream-canary` crate — **not linked into any binary** — must
compile and pass its NIP-44 known-answer smokes on the `wasm32` matrix and record
**Shape A (full absorption)** before any `nostr-bbs-core` crypto module is deleted; a
FAIL records **Shape C (patch-in-place)**. Until that verdict lands, `nostr-bbs-core`
remains the sole authority for on-`wasm32` Schnorr, and enabling upstream NIP flags
retires nothing by itself.

## Consequences

- Forecloses the fast path (swap-and-delete): a competent engineer could have deleted
  the hand-roll the moment the dependency resolved; this forbids it until proven.
- Two Schnorr implementations coexist (upstream dependency compiled + hand-roll linked),
  paying duplicate build cost and a standing "which is authoritative" question — answered
  by Invariant 1 of the living doc.
- Absorption is durably in-flight: the deferral itself constrains every crypto change,
  which must still land in `nostr-bbs-core`, not upstream.

## Verification

- Canary is a workspace member and unlinked: `Cargo.toml:34-37`;
  `crates/nostr-bbs-upstream-canary/src/lib.rs:1-30` (PASS→Shape A, FAIL→Shape C).
- Zero core modules deleted — hand-rolled crypto still present and linked:
  `crates/nostr-bbs-core/src/` (`nip44.rs`, `gift_wrap.rs`, `keys.rs`, `signer.rs`).
- Upstream dependency with NIP flags: `Cargo.toml` `[workspace.dependencies] nostr`.
- Established at `verified_commit` 7795af5 (`git rev-parse --short HEAD`).

## Closeout extension — 2026-09-04

Work packages: CP-01/04/08. Accountable owner: the existing owner above, with forum release/identity maintainers for cross-service acceptance. Historical verification and activation declarations are preserved; this review does not re-certify a live deployment.

The canary remains separate from the linked hand-rolled crypto. CI declares native workspace tests and a WASM cargo check; this pass does not establish WASM execution or an absorption verdict.

**Acceptance condition:** Record target, toolchain, features, dependency lock and executed known-answer receipts before Shape A. Separate compile success from runtime success and document each module replacement with rollback and consumer parity.

Dependencies: CP-01 release identity and the relevant identity, governance and recovery journeys. Reopen when the governed source, dependency, deployment profile or consumer contract changes. See the [estate forum review](../../../VisionFlow/docs/estate-review/forum-decisions.md) and [current source/test receipt](../../../VisionFlow/docs/estate-review/evidence/forum-closeout-snapshot.json).

## Re-check, 2026-12-21

`crates/nostr-bbs-core/src/nip04.rs` and `nip44.rs` no longer hold hand-written cryptography: both are adapters over the
upstream `nostr` crate. Read any statement above that they still do as history. No header field changes.

## Verdict, 2027-01-02: Shape A in the browser, with one limit

The canary's tests were run on `wasm32-unknown-unknown` in headless Chrome, and natively, and all passed on both. They are
`crates/nostr-bbs-upstream-canary/tests/published_vectors.rs`, one source for both targets. CI runs the browser half in the
job `browser storage tests` and the native half with the workspace tests.

| Fact | Value |
|---|---|
| Upstream | `nostr` 0.44.8 (`Cargo.lock`), features `std`, `nip04`, `nip44`, `nip59`, `nip98` |
| Target | `wasm32-unknown-unknown`, `wasm-bindgen` 0.2.128 |
| Compiler | Rust 1.99.1 (58cf8f9c3 2026-10-13) |
| Browser | Chrome 148.0.7778.96 (headless shell) |

| Part | Known answers run |
|---|---|
| NIP-44 v2 | 35 conversation keys and 8 invalid ones; 10 payloads sealed with the vector's nonce and opened again; 12 invalid payloads refused. The 3 long messages are refused: see the limit below |
| BIP-340 | the 15 vectors with a 32-byte message, which is what upstream signs: signing with the vector's auxiliary randomness, and verifying |
| NIP-19 | the specification's 4 npub, nsec and nprofile entities, and 5 malformed ones. 3 further entries of the fixture have a checksum that does not hold, and are refused |
| NIP-98 | none can be used: the specification's example event does not hash to its stated id. A header made with the browser's clock and random numbers is read for its own address, method, body and time only |
| NIP-04 | no canonical vector exists: a message sealed by another client opens, a round trip, and malformed content refused |
| NIP-59 | no canonical vector exists: a gift goes round through its three layers, and another key does not open it |

**The limit.** NIP-44 v2 seals messages of up to 65,535 bytes. Upstream 0.44.8 seals up to 65,408 and refuses longer ones, natively
and on wasm32 alike, so the three long vectors cannot be reproduced. `nostr-bbs-core` seals through the same code and has the
same limit. A test pins it, so that a release that moves it is noticed.

**What the verdict allows.** A module of `nostr-bbs-core` may be replaced by upstream for the parts in the table, one at a time,
each with its own review. `nip04.rs` and `nip44.rs` are adapters over upstream already. `event.rs`, `keys.rs`, `signer.rs`,
`nip98.rs` and `gift_wrap.rs` are not replaced by this record.

**What it does not cover.** The tests ran in a browser, not in the Workers runtime, so `implementation_status` stays `partial`: a
module that a Worker uses needs the same tests in that runtime first. Speed and binary size were not measured.
