# ADR-2039 evidence index — thread pages

Index of what is on main for [ADR-2039](../../adr/ADR-2039-a-thread-opens-on-numbered-pages-addressed-by-the-relay.md)
and what was reported about it, as of kit `47dd6b2` (2026-11-29). **Every figure below is cited from a merged PR body and
was not re-run for this index.** The PR bodies are the primary record; this file only points at them. Requirements and
their test names: [`../../prd/prd-thread-pages.md`](../../prd/prd-thread-pages.md).

## Merged changes

| PR | Merge commit | What | Tests reported in the PR body |
|---|---|---|---|
| #144 | `8bbfacf` | Forum: fixed 300 px picture box and 112 px failed link preview (`media_embed.rs`, `link_preview.rs`, `style.css`) | `cargo test -p nostr-bbs-forum-client` 238 passed. Heights measured in headless Chrome 159 on a static harness (see below) |
| #145 | `c814bcd` | Client-core: pure page logic, `topics/pages.rs` | `cargo test -p nostr-bbs-client-core` 1,363 passed, 1 ignored (23 new in `topics::pages`); tests written first |
| #146 | `9da668c` | Relay: `TOPIC-PAGE` verb, `topic_page.rs`, `post_rules.rs`, `single_flight.rs`, NIP-11 advert, memo calls in `nip_handlers.rs`, `Stored::{New, Known, Failed}` in `storage.rs`. Review fixes `c2d8f22`; main merged at `4bf3992` (#147); second security review | `cargo test -p nostr-bbs-relay-worker` 826 + 7 + 4 passed, 0 failed, 5 ignored (measurements); 59 topic-page tests; 28 section-stats tests unchanged. fmt, clippy (native and wasm32), wasm32 check, doc and `scripts/anti-drift-lint.sh` clean |
| #147 | `4bf3992` | Relay: frame length (131,072 bytes) and tag size (16 KiB) enforced at ingest; the walk's per-row bound uses this limit | 8 new tests (`size_limit_tests`, `the_size_limits_are_the_enforced_ones`); relay suite 766 passed, 0 failed; clippy `-D warnings` and wasm32 check clean |
| #148 | `7614a98` | Client-core: reactive layer, `stores/channels/topic_pages.rs`, `stores/topic_read.rs`, one-shot verb map in `relay.rs`, `ReactionStore::ingest` | `cargo test -p nostr-bbs-client-core` 1,410 passed, 1 ignored (27 store tests, 7 relay tests, 8 in `topic_read.rs`, 1 reaction test); forum 238 and BBS 99 passed; five behaviours checked by breaking the code |
| #150 | `5249017` | BBS: thread view as one numbered page, `views/thread_pages.rs`, router `?page=N` and `/p/<post>`, pager and keys, ASCII picture box | `cargo test -p nostr-bbs-bbs-client` 130 passed (32 added: router 4, `thread_pages.rs` 27, picture box 1); 16 deliberate breaks each failed a named test; `scripts/anti-drift-lint.sh` clean |
| #151 | `f732599` | Forum: thread view as one numbered page, `pages/thread_address.rs`, `components/pager.rs`, `components/swipe_actions.rs`, scroll memory. Commits `1d5781c` (pages), `5609cd0` (swipe), `d07be5f` (review fixes) | `cargo test -p nostr-bbs-forum-client` 277 passed (264 at `1d5781c`; 35 new over main's 238); fmt, clippy (native and wasm32), wasm32 check and `scripts/anti-drift-lint.sh` clean; mutation checks listed in the PR, none against the edge-zone or fire-once tests, and fix 3 (anchors) has no unit test |
| #153 | `47dd6b2` | Client-core: removes `topics/landing.rs`, `thread_events`, `thread_replies`, `referenced_event_ids`, `ChannelStore::register_topic`, the `topic_targets` map and the old-way `route_to_list` branch; `post_anchor_id` moves to `topics/pages.rs`. No behaviour change | The PR body gives no counts. Client-core 1,424 to 1,406 tests and 1,813 in total, as reported by the coordinating agent |

Count of `#[test]` attributes in the new files at `f732599` (a grep, for orientation; it does not replace the PR
figures. The relay file's 61 is the PR's 59 plus the two ignored measurement tests, `measure_topic_page_cost` and
`emit_local_d1_check`): relay `topic_page_tests.rs` 61; client-core `topics/pages.rs`
27, `stores/channels/topic_pages.rs` 34, `stores/topic_read.rs` 8; forum `thread_address.rs` 9, `pager.rs` 7,
`swipe_actions.rs` 10; BBS `thread_pages.rs` 27.

## Measurements reported

| Source | What | Result |
|---|---|---|
| #146, local D1 (wrangler 4.166.0, miniflare), after the review fixes | `meta.rows_read` per uncached answer | 3,339 at 500 posts; 33,489 at 5,000. Before the fixes: 1,719 and 17,244. The designed `json_each` SQL read 11,343 and 113,718 |
| #146, native `--release`, rusqlite in memory | uncached; memoised | 4.24 ms, 40.52 ms, 205.70 ms at 500, 5,000, 25,000 posts; 0.03 to 0.04 ms memoised |
| #146, fail-without-fix | seven fixes removed in turn, then two more after the second review | each named test failed (tables in the PR body) |
| #144, headless Chrome 159 over CDP, **static harness** | box and card heights, 360 and 900 px, dark and light | box 300 px in every state; preview card 112 px in every state; no horizontal overflow. The harness is hand-written HTML mirroring the markup with a few lines standing in for the load handlers. The compiled app was not run; Chrome only |

## Known limits reported (not fixed)

From #146: a whitelisted writer can make one topic `too-large` (769 posts of about 16 KiB of tags, 30,001 rows naming the
root and channel, or 120,001 references of any kind), and the better fix is a chunked walk; memo busting by a backdated
reply or a kind-5 on one's own post; peak walk memory up to 12 MiB, two walks at once; an edit that arrives before its
target is not attached until the memo expires; timing differs between a missing topic and a channel the reader is not
admitted to; four or more signers can push a sealed post's author's edit out of the three places; deletions outside the
Durable Object reach the memo only through its 30 s TTL; rows stored before #147 with tags over 16 KiB are skipped.
From #150 and #151: see ADR-2039, "Verification", for what was not tested.

## Outstanding

- **`THREAD_WINDOW`** (`stores/channels.rs:2744`, `configured_thread_window`, `thread_window_max`, used by `enforce_window`): still present after #153. PRD TP-20 is met except for it, and ADR-2039's `implementation_status` stays `partial` until it is removed or shown to be needed.
- **Not run anywhere:** the reactive open, settle and scroll wiring of both thread views (compiled and linted for wasm,
  no automated test); real `setTimeout`, the NIP-11 fetch with no cached document, localStorage persistence and
  cross-tab marks, and the account switch in `provide_topic_read` (#148); the relay on a deployed Durable Object or
  hosted D1; a 25,000-post answer against D1's response limits.

## Live verification

**Pending.** No run in a real browser or on a phone has been recorded, and nothing here is a result. When it is done, the
logs and notes go in this directory and this section and ADR-2039's "Live verification" section cite them. The planned
checks, from PRD TP-7, TP-8, TP-9, TP-12, TP-13 and TP-21:

- For 10 s after `[data-topic-page="ready"]`: no `layout-shift` entry with `hadRecentInput == false`, and constant
  `document.documentElement.scrollHeight` sampled every 100 ms. Cases: cold cache; warm cache; encrypted zone with keys
  arriving; a page with plain, restricted and failing images; a failing link preview; a `?focus=` link; `/go/` of a
  sealed reply; the first-unread landing; the fallback; own-reply navigation; topic-to-topic switching. Forum and BBS.
- The forum picture box and preview card heights in the compiled app, and the BBS ASCII box on real art.
- The address replace racing the router, and scroll restore against a page slower than about 2 s.
- Swipe on a phone: momentum and vertical scrolling, the browser's edge-back gesture against the 24 px zone, `overflow-x:
  clip` in Safari, pointer capture and click swallow on iOS and Android, pinch-zoom on post text, popovers after a swipe,
  the clipboard refusal path, focus movement and screen-reader announcements.
- Production D1 `rows_read` per thread open, from the D1 dashboard, after the relay is deployed.
