# Dependency advisory exceptions

These exceptions cover transitive dependencies that cannot be replaced within
this workspace. The security maintainers own the list. It must be reviewed at the
next sealed-search index rebuild or by **2027-02-23**, whichever is earlier, and
whenever the direct parent dependency is upgraded. The last review is recorded
under "Review of 2026-12-23"; it was due by 2026-11-20.

| Advisory | Dependency path / rationale | Removal target |
|---|---|---|
| RUSTSEC-2025-0141 | `bincode 1.3.3` through `gloo-worker`; unmaintained, with no known vulnerability. Browser-only serialization path. | Remove when Gloo replaces bincode or the client moves off `gloo-worker`. |
| RUSTSEC-2024-0384 | `instant 0.1.13` is target-specific legacy browser timing code, through `nostr 0.44.8` for `wasm32` only; unmaintained, with no known vulnerability. | Remove when the workspace moves to a `nostr` release without `instant`. |
| RUSTSEC-2024-0436 | `paste 1.0.15` is a compile-time macro dependency of Leptos, of the number libraries under `candle-core` (`gemm`, `pulp`) and of `tokenizers` (tests of `nostr-bbs-sealed-search` only); unmaintained and absent at runtime. | Remove when Leptos, `candle-core`'s tree and `tokenizers` have all dropped it. |
| RUSTSEC-2026-0173 | `proc-macro-error2 2.0.1` is a compile-time dependency of the Leptos macros and of `age`'s i18n macro (`i18n-embed-fl`); unmaintained and absent at runtime. | Remove when both Leptos and `age` have dropped it. |
| RUSTSEC-2026-0097 | **Ended on review, 2026-12-23: the locked versions have the fix.** Before that: `rand 0.8/0.9` is affected only with a custom logger invoking RNG recursively; this workspace defines no such logger. | Reached. The ignore entry is to be removed. |
| RUSTSEC-2026-0221 | **Ended on review, 2026-12-23: the locked version has the fix.** Before that: `event-listener 5.4.1` entered through Leptos reactive state. The reported cross-thread `!Send` issue was not reachable in the single-threaded browser WASM client. | Reached. The ignore entry is to be removed. |
| RUSTSEC-2026-0543 | `chrono 0.4.45` enters through two crates: `solid-pod-rs` (date handling in its WAC/JSON-LD and provisioning code), and `worker 0.8.5`, on which the relay, auth, pod, preview and search workers are built. Informational "unmaintained" advisory with no known vulnerability and no patched release. Not a direct dependency of this workspace. | Remove when both `solid-pod-rs` and `worker` have dropped `chrono`. One of them alone does not end the exception. |
| RUSTSEC-2026-0367, -0368, -0369, -0429, -0545, -0546, -0547, -0548 | `zip 7.4.0` enters only through `candle-core 0.9.2`, which reads the sealed-search model file. No affected function is called and no affected feature is enabled: see "The archive library (`zip`)" below. | Move to `candle-core` 0.11.1 or later together with the next rebuild of the search index, not before: `docs/runbooks/sealed-search-incremental.md`, "Planned with the next index rebuild". |
| RUSTSEC-2026-0374 | `basic-toml 0.1.10` is a build-time dependency of `i18n-config` (via `age`'s i18n macros); unmaintained, no known vulnerability. | Remove when `age`/`i18n-embed` drop it. |
| RUSTSEC-2026-0620 | `curve25519-dalek 4.1.3` enters only through `age 0.11.5` -> `x25519-dalek 2.0.1` (encryption of the sealed-search index and of attachments). The bug is in the AVX-512 backend, which in 4.0.0-4.1.3 is compiled only by a nightly toolchain; this workspace pins `stable` in `rust-toolchain.toml`, and the browser clients and Workers are `wasm32`, which has no AVX-512. The advisory also states that the x-only multiplication `x25519-dalek` uses is unaffected. The only fixed release is 5.1.0, which `x25519-dalek 2` cannot use. Added 2026-11-29. | Remove when `age` moves to an `x25519-dalek` built on `curve25519-dalek` >= 5.1.0. Re-review if the toolchain ever leaves stable. |

Exceptions suppress CI warnings, not vulnerabilities in application-owned
code. A newly published vulnerability or a change in deployment target must
trigger immediate reassessment rather than waiting for the review date.

## The archive library (`zip`)

`zip 7.4.0` is locked only because `candle-core 0.9.2` needs it. `candle-core`
turns off the library's default features. No crate of this workspace uses `zip`
directly.

| GitHub advisory | RustSec id | Fixed in | What it needs | Here |
|---|---|---|---|---|
| GHSA-m665-v7pm-7grj (critical) | RUSTSEC-2026-0548 | 9.0.5 | the streaming reader, `ZipStreamReader` | compiled in, never called |
| GHSA-hjqx-j4rw-g7xv (high) | RUSTSEC-2026-0546 | 9.0.0 | `ZipArchive::extract` | compiled in, never called |
| GHSA-q7v9-x93c-xqv3 (high) | RUSTSEC-2026-0429 | 9.0.0 | `ZipArchive::extract` | compiled in, never called |
| GHSA-9hj8-73fh-9963 (high) | RUSTSEC-2026-0547 | 9.0.0 | the `legacy-zip` feature | feature off, not compiled |
| GHSA-8hxf-qr8p-62x4 (medium) | RUSTSEC-2026-0545 | 9.0.0 | the `aes-crypto` feature | feature off, not compiled |

So three of the five concern code that is compiled in and never called, and two
concern features that are off. RUSTSEC-2026-0367, -0368 and -0369 also concern
`ZipArchive::extract` and `ZipStreamReader`: compiled in, never called.

| Where the library is a dependency | Reads an archive? |
|---|---|
| Index builder (`nostr-bbs-search-build`), on the operator's machine | the model file `pytorch_model.bin` only, entry by entry in memory; since 1.0.0-beta.26 its SHA-256 is checked against a pinned value first |
| Search worker in the browser (`nostr-bbs-sealed-search-worker`) | no: it loads a GGUF file, and the function that reads the archive is not compiled for `wasm32` |

The forum client, the BBS client, the client core library and the relay worker
do not depend on `zip` when each is built on its own, tests included: they take
`nostr-bbs-sealed-search` without its `model` feature. `zip` is in their
dependency tree only in a build of the whole workspace, where the index builder
and the search worker turn that feature on for every crate. They read no archive
in either case.

Releases before 1.0.0-beta.26 do not check the model file's hash; build indexes
with 1.0.0-beta.26 or later.

EPUB files are zip archives that members upload. Our code checks their first
bytes and serves them as downloads. It never unpacks them.

**When the exception ends.** With the move to `candle-core` 0.11.1 or later,
which takes `zip` 9.1.3 or later. The move may change the vectors the model
gives, so it goes with the next index rebuild. `zip` 9.1.3 needs Rust 1.88; this
workspace states a minimum of 1.85, which must be raised in the same change.

**Standing rule.** Code that unpacks an archive supplied by a member must set its
own limits on the number of entries, the unpacked size and the compression
ratio, and re-opens this exception before it is merged.

**Why CI passes.** The advisory database holds all eight ids. They are ignored by
name in `deny.toml` (`cargo-deny`) and `scripts/security-audit.sh`
(`cargo-audit`), and both files refer to this document. GitHub's own alerts do
not read those files and stay open.

## Review of 2026-12-23

Every row was compared with `Cargo.lock` on `main` and with the advisory
database, and every dependency path with `cargo tree -i` over all workspace
members, features and targets. No exception was added.

| Advisory | Result |
|---|---|
| RUSTSEC-2026-0097 (`rand`) | **No longer applies.** The locked versions, 0.8.8, 0.9.5 and 0.10.3, have the fix. The entry in `scripts/security-audit.sh` can be removed. |
| RUSTSEC-2026-0221 (`event-listener`) | **No longer applies.** The locked version, 5.4.2, has the fix. The entry in `scripts/security-audit.sh` can be removed. |
| RUSTSEC-2025-0141 (`bincode`) | Stays. Only through `gloo-worker`, from `gloo`. `gloo-worker` 0.7.0 no longer depends on `bincode`; 0.5.0 is locked. |
| RUSTSEC-2024-0384 (`instant`) | Stays. Only through `nostr` 0.44.8, for `wasm32` only. `nostr` 0.45.11 no longer depends on it. |
| RUSTSEC-2024-0436 (`paste`) | Stays. Path corrected: also through `candle-core`'s tree and `tokenizers`. `leptos` 0.8.23 still depends on it. |
| RUSTSEC-2026-0173 (`proc-macro-error2`) | Stays. Path corrected: also through `age`. |
| RUSTSEC-2026-0543 (`chrono`) | Stays. Path and removal target corrected: also through `worker` 0.8.5. Ignored only in `scripts/security-audit.sh`; `cargo-deny` passes without an entry. |
| RUSTSEC-2026-0374 (`basic-toml`) | Stays. Only through `i18n-config`, from `age`. |
| RUSTSEC-2026-0620 (`curve25519-dalek`) | Stays. Only through `age`. The toolchain is still stable. `age` 0.13.0 uses `x25519-dalek` 3, which is built on `curve25519-dalek` 5. |
| the eight `zip` ids | Stay, for the reasons above. |

The newer `gloo-worker`, `nostr` and `age` releases were read for their
dependencies only. None was tried here.

## Advisory drift and the watch list

The advisory database is fetched live by `cargo audit` and `cargo deny`, so a
lockfile that has not changed can turn red when a new advisory is published
(2026-10-14: `rustls 0.23.45` and `quinn-proto 0.11.15`). `ci.yml` only runs
`cargo deny` on push and pull request, so drift could first appear at release
time. `audit.yml` therefore also runs `cargo deny check advisories` on its weekly
schedule (Monday 06:17 UTC), alongside `cargo audit`.

`scripts/ci/dep-watchlist.sh` reads the crates listed in
`scripts/ci/dep-watchlist.txt` (currently `rustls`, `quinn-proto`), prints each
locked version from `Cargo.lock` and compares it with the latest crates.io
release. It runs as a non-blocking step, emits a `::warning::` annotation when a
crate is behind, and fails open (exit 0 with a warning) when crates.io is
unreachable. Add a crate to the list after any advisory that hits a TLS or
transport dependency; a lockfile bump is the usual fix.

