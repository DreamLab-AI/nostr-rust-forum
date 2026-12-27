# Dependency advisory exceptions

These exceptions cover transitive dependencies that cannot be replaced within
this workspace. The security maintainers own the list. It must be reviewed by
**2027-02-23**, and whenever the direct parent dependency is upgraded. The last
review is recorded under "Review of 2026-12-23"; it was due by 2026-11-20.

| Advisory | Dependency path / rationale | Removal target |
|---|---|---|
| RUSTSEC-2024-0384 | `instant 0.1.13` is target-specific legacy browser timing code, through `nostr 0.44.8` for `wasm32` only; unmaintained, with no known vulnerability. | Remove with the move to `nostr` 0.45, which no longer depends on `instant`. That is separate planned work: it needs a port of the code that uses `nostr`, and it is a breaking change for the published `nostr-bbs-core`, four of whose public functions expose `nostr` types. |
| RUSTSEC-2024-0436 | `paste 1.0.15` is a compile-time macro dependency of Leptos, of the number libraries under `candle-core` (`gemm`, `pulp`) and of `tokenizers` (native builds of `candle-core`, and tests of `nostr-bbs-sealed-search`); unmaintained and absent at runtime. | Remove when Leptos, `candle-core`'s tree and `tokenizers` have all dropped it. |
| RUSTSEC-2026-0173 | `proc-macro-error2 2.0.1` is a compile-time dependency of the Leptos macros and of `age`'s i18n macro (`i18n-embed-fl`); unmaintained and absent at runtime. | Remove when both Leptos and `age` have dropped it. |
| RUSTSEC-2026-0543 | `chrono 0.4.45` enters through two crates: `solid-pod-rs` (date handling in its WAC/JSON-LD and provisioning code), and `worker 0.8.5`, on which the relay, auth, pod, preview and search workers are built. Informational "unmaintained" advisory with no known vulnerability and no patched release. Not a direct dependency of this workspace. | Remove when both `solid-pod-rs` and `worker` have dropped `chrono`. One of them alone does not end the exception. |
| RUSTSEC-2026-0374 | `basic-toml 0.1.10` is a build-time dependency of `i18n-config` (via `age`'s i18n macros); unmaintained, no known vulnerability. | Remove when `age`/`i18n-embed` drop it. |
| RUSTSEC-2026-0620 | `curve25519-dalek 4.1.3` enters only through `age 0.11.5` -> `x25519-dalek 2.0.1` (encryption of the sealed-search index and of attachments). The bug is in the AVX-512 backend, which in 4.0.0-4.1.3 is compiled only by a nightly toolchain; this workspace pins `stable` in `rust-toolchain.toml`, and the browser clients and Workers are `wasm32`, which has no AVX-512. The advisory also states that the x-only multiplication `x25519-dalek` uses is unaffected. The only fixed release is 5.1.0, which `x25519-dalek 2` cannot use. Added 2026-11-29. | Remove with the move to `age` 0.13, which resolves to `curve25519-dalek` 5.1.0. It needs Rust 1.87, which the workspace has. Two things to settle in that change: `age` 0.13 refuses identities in lower case, so an attachment link whose key is in lower case would stop opening (the links our clients write are in upper case); and it marks the X25519 calls we use as deprecated. Re-review if the toolchain ever leaves stable. |

Exceptions suppress CI warnings, not vulnerabilities in application-owned
code. A newly published vulnerability or a change in deployment target must
trigger immediate reassessment rather than waiting for the review date.

## The archive library (`zip`)

No exception is left. `candle-core` 0.11.1 takes `zip` 9.10.1, which has the fix
for all eight RustSec ids that were listed here (RUSTSEC-2026-0367, -0368, -0369,
-0429, -0545, -0546, -0547 and -0548) and for the five GitHub advisories behind
them. The move did not wait for an index rebuild, because the vectors were
measured and the search results did not change:
`docs/runbooks/sealed-search-incremental.md`, "Changing the model library".

`zip` is still locked only because `candle-core` needs it. The index builder
opens one archive with it, the model file, after checking its SHA-256. EPUB files
are zip archives that members upload; our code checks their first bytes, serves
them as downloads and never unpacks them.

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
members, features and targets. No exception was added and
two ended. A third, `bincode`, ended the same day with the move to `gloo` 0.13.

| Advisory | Result |
|---|---|
| RUSTSEC-2026-0097 (`rand`) | **No longer applies.** The locked versions, 0.8.8, 0.9.5 and 0.10.3, have the fix. Row and ignore entry removed. |
| RUSTSEC-2026-0221 (`event-listener`) | **No longer applies.** The locked version, 5.4.2, has the fix. Row and ignore entry removed. |
| RUSTSEC-2025-0141 (`bincode`) | **No longer applies.** It came in only through `gloo-worker` 0.5.0, from `gloo` 0.11. `gloo` 0.13 brings `gloo-worker` 0.7.0, which does not depend on it, and since only the parts of `gloo` in use are built, `gloo-worker` is no longer locked either. Row and ignore entries removed. |
| RUSTSEC-2024-0384 (`instant`) | Stays. Only through `nostr` 0.44.8, for `wasm32` only. `nostr` 0.45.11 no longer depends on it. |
| RUSTSEC-2024-0436 (`paste`) | Stays. Path corrected: also through `candle-core`'s tree and `tokenizers`. `leptos` 0.8.23 still depends on it. |
| RUSTSEC-2026-0173 (`proc-macro-error2`) | Stays. Path corrected: also through `age`. |
| RUSTSEC-2026-0543 (`chrono`) | Stays. Path and removal target corrected: also through `worker` 0.8.5. Ignored only in `scripts/security-audit.sh`; `cargo-deny` passes without an entry. |
| RUSTSEC-2026-0374 (`basic-toml`) | Stays. Only through `i18n-config`, from `age`. |
| RUSTSEC-2026-0620 (`curve25519-dalek`) | Stays. Only through `age`. The toolchain is still stable. `age` 0.13.0 uses `x25519-dalek` 3, which is built on `curve25519-dalek` 5. |
| the eight `zip` ids | Stayed at this review. Removed on 2026-12-27 with `candle-core` 0.11.1. |

`age` 0.13.0 and `nostr` 0.45.11 were tried on a scratch branch and not taken; the
table above says what each would need.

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

