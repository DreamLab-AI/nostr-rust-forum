---
id: ADR-2044
title: The emoji catalogue is fetched on demand, not compiled into the WASM
date: 2026-12-04
decision_status: accepted
implementation_status: complete
activation_status: live
supersedes: []
superseded_by: []
verified_commit: "c77546c (the base this change was verified on)"
owner: jjohare
review_trigger: raising the Emoji version cap (file name, CATALOGUE_PATH and NOTICE move together); moving the emojibase-data pin; a change to the catalogue format version; a proposal to compile any part of the catalogue into the client; the BBS client gaining a graphical emoji picker
repo: nostr-rust-forum
domain: BASELINE-architecture.md
evidence_class: source+test+deployment
acceptance_boundary: Unit tests establish that the committed catalogue parses, holds only Emoji 15.0 and earlier with no components, contains both quick sets byte for byte, keeps every emoji and skin variant inside the custom-emoji and reaction-rumor caps, and that search ranks shortcode, name, prefix and substring matches as specified; the generator is tested on a fixture. A release build establishes the WASM delta and that the catalogue text is absent from the bundle. A local browser check (built bundle, throwaway key, a local relay) established the lazy fetch, category tabs, skin tone, search, keyboard paths, the composer insert, a reaction published through toggle_reaction, phone width and the failure and retry states. It does not establish behaviour on the deployed site or with members' own emoji fonts. Both web clients built from 5351e7d9, v1.0.0-beta.31, were deployed on 31 December 2026 (dreamlab-ai-website run 52952374621).
---

# ADR-2044 — The emoji catalogue is fetched on demand, not compiled into the WASM

## Context

The composer offered 24 hard-coded emoji and the reaction bar 8, plus each member's custom emoji
(`stores/custom_emoji.rs`). Members asked for the full set with search. The forum WASM is about 9.5 MB raw
and 3.7 MB gzip; compiling a full catalogue in (measured with the `emojis` crate) adds about 363 KB raw and
91 KB gzip to every page load, for a picker most visits never open. Reactions are NIP-25 kind-7 content
strings, capped at 16 scalar values on the way in (`dm/rumors.rs`) and in the custom-emoji store.

## Decision

1. **One picker, progressive tiers.** The composer and the reaction bar share `EmojiPicker`: their own
   quick set (compiled in, unchanged), recently used, the member's custom emoji (add and remove as before),
   then "More" with category tabs that mount one category at a time, and a search box over the whole
   catalogue. The picker only selects; the composer inserts through `insert_emoji` and the reaction bar
   publishes through `toggle_reaction`.
2. **The catalogue is a static asset fetched on first need.** `assets/emoji/emoji-<cap>.json`, served at
   `<public-url>/emoji/`, is fetched with `base_href` on the first "More" or search keystroke, parsed once
   and shared by every picker for the session. Nothing from it is compiled into the client; the reader may
   `include_str!` it only under `#[cfg(test)]`.
3. **Failure degrades, never blocks.** If the fetch fails, the quick, recent and custom tiers keep working
   and a retry control replaces the catalogue grid; the retry revalidates (`cache: no-cache`) so a cached
   bad response cannot pin the failure.
4. **Generated, pinned, reproducible.** `scripts/gen-emoji-catalogue.sh` downloads emojibase-data 18.0.0,
   checks the npm sha512 integrity and runs `nostr-bbs-emoji-gen`; the output is committed, so the build
   needs no network. Source, integrity, cap and licences (MIT; CLDR data under the Unicode licence) are in
   `assets/emoji/NOTICE.md`.
5. **Capped at Emoji 15.0.** A reaction is drawn by every reader's device. 15.0 shipped across iOS 16.4,
   macOS 13.3, Android 13 updates and Windows 11 23H2 during 2023; 15.1 needed iOS 17.4 and a mid-2024
   Windows update, and much of it is ZWJ sequences that split into two glyphs on older systems. The cap is
   in the file name, so raising it changes the URL.
6. **Search ranking.** Case-insensitive, colons ignored, every word must match; ranked exact shortcode,
   exact name, name prefix, word or keyword prefix, then substring, ties in Unicode order.

## Consequences

- The client grows by the picker, search and stores only (65,610 B raw, 21,062 B gzip at this change);
  the 185 KB catalogue (55 KB gzip) is paid once per session by members who open "More" or search.
- The catalogue is network-only in the service worker (JSON is not in its static set), so offline the
  first three tiers work and the catalogue shows the retry.
- Skin tones are single-tone variants only; multi-person tone combinations are left out to keep the file
  small.
- The BBS client keeps its own retro reaction strip.
- Moving the pin or cap is a regenerate-and-commit change; the catalogue tests gate the result.

## Verification

At the base `c77546c` plus this change: `cargo test -p nostr-bbs-client-core -p nostr-bbs-emoji-gen`
(catalogue, search, recent-store and generator tests), `cargo clippy --all-targets --all-features -D
warnings` and `cargo doc` with CI's rustdoc flags on the touched crates. Release builds of the forum
client with the same toolchain: main 9,474,570 B raw / 3,659,368 B gzip, this change 9,540,180 B raw /
3,680,430 B gzip; the bundle contains the catalogue's path but none of its text.
