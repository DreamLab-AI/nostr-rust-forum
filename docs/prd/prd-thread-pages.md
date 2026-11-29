# PRD — Thread pages (forum and BBS)

**Owner:** jjohare
**Status:** Accepted, not yet built (operator decisions recorded 2026-11-29: the picture box is 300 px tall; a failed link
preview keeps its 112 px frame; the topic root is post #1 and counts toward the 25; live edits fold in place; a topic never
read opens on its last page)
**Date:** 2026-11-29
**Decisions:** [ADR-2039](../adr/ADR-2039-a-thread-opens-on-numbered-pages-addressed-by-the-relay.md) (thread pages),
[ADR-2038](../adr/ADR-2038-one-request-returns-a-section-s-topic-stats.md) (the one-shot verb pattern and the reply rule),
[ADR-2034](../adr/ADR-2034-absence-is-reported-only-after-an-authenticated-answer.md) (absence),
[ADR-2017](../adr/ADR-2017-sealed-original-history-migration.md) (sealed history)
**Code (planned, none of it on main at fda6c42):** relay `relay_do/topic_page.rs`, `relay_do/post_rules.rs`,
`relay_do/single_flight.rs`; client-core `topics::pages`, `stores::channels::topic_pages`, `stores::topic_read`; forum
`pages/thread.rs`, `components/pager.rs`, `components/media_embed.rs`, `components/link_preview.rs`, `style.css`; BBS
`views/thread.rs`, `router.rs`, `ascii_img.rs`, `assets/bbs.css`

`prd-section-topic-lists.md` covers the list of topics in a section. This document holds the requirements for the page a
reader sees after opening one topic, in both clients.

## Problem

A topic is read today from a list the client pages by cursor, newest first. The page lands on the newest or linked post and
then keeps changing height while older history, edits, pictures and decrypted posts arrive, so the reader's place moves
after first paint. Reaching an old post costs one round trip per 100 posts. Posts from the channel's window can appear in
the wrong thread. A thread has no address for "the part I was reading", and there is no per-topic read position, so "take me
to the first unread post" cannot be answered for a topic the member does not follow.

## Requirements

Every test and measurement below is **planned**: none exists at fda6c42. Relay tests are in
`relay_do/topic_page_tests.rs` (rusqlite, as `section_stats_tests.rs`); client-core tests are unit tests of
`topics/pages.rs` unless another module is named. Where the design names a function, the name is given; otherwise the case
is described and the implementation PR supplies the test name.

| Id | Requirement | Acceptance check | Proof (planned) |
|---|---|---|---|
| TP-1 | A thread is shown in numbered pages of 25 posts. The topic root is post #1 and counts toward the 25 on page 1. `pages = max(1, ceil(total / 25))`. | A 26-post topic has 2 pages; page 1 shows the root and 24 replies, page 2 shows 1. | client-core: `page_count` for 0, 1, 25, 26 and 5,001 posts; `page_of_ordinal` and `ordinal_range` round trip; `clamp_page`. Relay: the answer's `total`, `pages` and page 1 row 0 in the oracle test |
| TP-2 | Relay and client agree on what a post is: the root, then kind-42 events filed in the topic's channel whose first `reply`-marked `e` tag names a root key, that are not edits and have not expired, ordered by `(created_at, id)`. | For seeded topics the relay's ordinals equal the client rule's, including same-second ties. | Relay: oracle test comparing `compute` ordinals with the client rule on seeded events. client-core: the `counts_as_post` matrix (edit no; wrong channel no; quote-only no; sealed envelope with `reply` yes; expired no; kind-1111 no; reply to root yes); `page_cards` keeps relay order for same-second ties |
| TP-3 | Edits never count and never add a card; an edit of a post on the page is folded into that post, and edits of the root reach every page. | A topic with 10 edits has the same `total` as without them; the edited post shows its latest text. | Relay: "edits not counted". client-core: `page_cards` folds edits |
| TP-4 | A deleted post is not counted, and later posts move up by one. A link by post id still opens the right page. | After deleting post 30 of 60, `total` is 59, the old post 31 is post 30, and `focus=<its id>` answers the page that now holds it. | Relay: "deleting a row shifts later ordinals"; `focus` by stored id |
| TP-5 | A link to a post (`?focus=<id>`, `/go/<id>`, a notification, search, a bookmark) opens the page holding that post, scrolled to it once and flashed once. The id may be the stored id, a sealed post's inner id, or an edit's id (which opens its target). An id that is not in the topic opens the last page with a notice. | Each of the four id forms answers the expected `page` and `focus`; the unknown id answers `focus: null` and the last page. | Relay: `focus` by stored id, by inner id, by edit id, unknown. client-core: `selector_for` precedence; `scroll_target`. Live: a `?focus=` link and `/go/` of a sealed reply |
| TP-6 | With no link and no page number, a topic opens at the first unread post; a topic never read opens on its last page. The read mark is per topic, kept on the device, and advances only to the newest post on the page shown, never backwards. | With a mark between posts 40 and 41 the answer is page 2 with `first_unread` 40; with no mark the last page opens; reading page 2 of 5 does not mark pages 3 to 5 read. | Relay: `after` at, between and after posts. client-core: `selector_for` (focus, then page, then mark, then last); `scroll_target`; `TopicReadStore` unit tests (mark never moves back, clamped to now, 500-topic cap). Live: the first-unread landing |
| TP-7 | Nothing moves after the page is painted. The page paints once, when its events, edits, quoted posts, reactions and deletions are in and every post is decrypted or has definitively failed. | For 10 s after `[data-topic-page="ready"]`: no `layout-shift` entry with `hadRecentInput == false`, and `document.documentElement.scrollHeight` constant. | client-core: `page_ready` waits for body, edits and decrypt. Live measurement in forum and BBS (`PerformanceObserver` for `layout-shift`, `scrollHeight` sampled every 100 ms), cases: cold cache; warm cache; encrypted zone with keys arriving; a page with plain, restricted and failing images; a failing link preview; a `?focus=` link; `/go/` of a sealed reply; the first-unread landing. Logs under `docs/gap-close-evidence/adr-2039/` |
| TP-8 | Forum pictures and videos sit in one fixed box 300 px tall; loading, loaded, failed, locked and tap-to-load states all render inside it. A failed link preview keeps its 112 px frame. A quote block is one fixed-height line. | The box measures 300 px in every state; a failed preview's card measures 112 px; no height changes when a picture or preview settles. | Live measurement cases "plain, restricted and failing images" and "a failing link preview" (TP-7); computed-height check of `.post-media-box` and `.link-preview-card` in each state |
| TP-9 | BBS ASCII pictures and their status lines sit in a fixed-height box, so a picture arriving does not move the page. | The box height is the same while loading, shown and failed. | Live measurement in the BBS (TP-7) on a page with pictures |
| TP-10 | While a page is open: a new post appears at the end of the last page while it holds fewer than 25; otherwise a "N new replies, go to last page" marker counts it; a post dated before the topic's last post is not inserted. A live edit folds in place; a live deletion becomes a fixed-height "Post deleted" line. | Post 25 of a last page appends; post 26 raises the marker to 1; on page 1 of 3 a new post raises the marker and adds no card. | client-core: `place_live` (append up to 25, then elsewhere; earlier-sorting gives `StaleBefore`; off the last page gives elsewhere); `page_cards` (deleted gives `Deleted`) |
| TP-11 | After posting, the author sees their post: on a last page with room it is appended and scrolled to once; otherwise the client opens the page that now holds it. The relay never answers that request from a memo older than the post. | A `focus=<own id>` request sent on receiving `OK` answers a page that lists the id. | Relay: "memo append" and "invalidation before OK" |
| TP-12 | A page has an address. Forum: `?page=N` on the topic URL, written into the address after the first answer, `?focus=` still accepted, an out-of-range page clamped and the address corrected; back and forward restore each page's own scroll position. BBS: `#/z/<zone>/b/<channel>/t/<root>?page=N`. | Reloading `?page=3` shows page 3; `?page=999` on a 5-page topic shows page 5 and the address reads `?page=5`. | client-core: `clamp_page`. BBS: router unit tests for `from_hash`, `to_hash` and `forum_path` with `page`. Forum: scroll-memory key test with a page number |
| TP-13 | A pager at top and bottom shows `1 … k-2 k-1 [k] k+1 k+2 … P` with the current page marked for assistive technology. BBS adds keys `n`, `p`, `g`, `G`, ignored in inputs and with modifiers. | Pager items for page 1, a middle page and the last page of 13 match the pattern; pressing `n` in the composer types "n". | client-core: `pager_items` at the edges. BBS and forum: markup check (`aria-current="page"`, `<nav aria-label="Pages">`) in the live run |
| TP-14 | Access to a page is exactly access to the topic's channel by REQ: zone cohorts, admin bypass, encrypted zones, the ADR-2037 pin, AUTH state. A refused reader learns nothing, and cannot tell a gated topic from a missing channel or from a root that belongs to another channel. Events filed in another channel never count or appear. | The three refusals carry byte-identical text; a signed-out reader gets `auth-required:`; a crafted reply filed in channel B naming A's root is absent from A's answer. | Relay: "refusal text identical for gated, non-existent channel, and root-in-another-channel"; admission through `channel_read_decision_for(42, …)`; the oracle's cross-channel seed |
| TP-15 | Encrypted zones: the relay pages sealed history from outer tags alone; a sealed post is listed under its envelope id with its inner id, and an envelope whose plaintext original is also stored is listed once. | A topic with sealed replies has the same `total` as its plaintext original; a dual-present reply appears once. | Relay: "sealed shadow dedupe"; "envelope-root and original-root key aliasing"; `focus` by inner id |
| TP-16 | Cost per request is bounded and independent of other channels: one index walk per key (three keys at most), capped at 30,000 index rows per key, no new index or migration; a topic over the cap is refused `too-large` without reading event rows; answers are memoised for 30 s, one computation per topic at a time and two at once. | Rows read stay within the ADR-2039 expectation for 500 and 5,000 posts; the cap refusal makes no primary-key read; a second reader within 30 s costs no rows. | Relay: `measure_topic_page_cost` at 500, 5,000 and 25,000 posts (VM steps); "cap gives `too-large` with no primary-key reads (probe only)"; "busy path"; memo tests. **Local wrangler D1 `meta.rows_read` check** for the 500 and 5,000 seeds, which replaces the local SQLite figures |
| TP-17 | Old client with new relay and new client with old relay both work, and the client never hangs. Against a relay without the verb, on `too-large`, or after 8 s, the thread shows the newest 25 posts as one page with the line "Older posts need a newer relay" and no pager. | With the NIP-11 block absent no `TOPIC-PAGE` frame is sent and the single page renders; an old relay's `NOTICE` fails the request without a toast. | client-core `relay.rs` one-shot tests (extending `section_stats_tests`): one frame out; answer delivered once; CLOSED is the answer; unknown-verb NOTICE fails quietly; cancel drops a late answer; the same set for SECTION-STATS on the shared map. `advertised` unit test; frame shape; `parse` ignores unknown fields and rejects a missing `fields` |
| TP-18 | Reactions show on every page, not only on recent posts. | A reaction on a post of page 1 of a 40-page topic is shown when page 1 opens. | client-core: `ReactionStore::ingest` unit test folding a page body's kind-7 and kind-5 events |
| TP-19 | Only the page's posts are shown: no post from the channel's window that is not on the page, and a reply to a post on the page (not to the root) is shown under that post without being counted. | A channel-window post of another page is absent; a depth-1 child is attached to its parent and `total` is unchanged. | client-core: `page_cards` (depth-1 child attached; channel-window posts not on the page are excluded) |
| TP-20 | The landing and re-pin code is removed, not kept beside the pages. | `grep -rn 'pin_landing\|landing_target\|THREAD_WINDOW\|thread_events' crates` finds nothing after the retirement change. | The grep, run in the retirement PR; workspace build and tests |

## Known exceptions (accepted in ADR-2039)

- A sealed migrated edit counts as a post, so its page shows 24 cards.
- Forward-dated replies sit at the end of the last page until their time passes.
- Kind-1111 comments aimed at the root are shown only as a child of a post on the page.
- A bare `?page=N` drifts by one post per deletion before it.
- `total - 1` can be lower than the section list's reply count for a topic with replies stored both plaintext and sealed.

## Out of scope / follow-up

- Copying the `edit` marker to a sealed envelope's outer tags (a format change to ADR-2017).
- Aligning the SECTION-STATS reply count with `TOPIC-PAGE`'s for dual-present sealed replies.
- Unread counts across a member's subscribed topics (the `TOPIC-STATS` sibling designed in ADR-2038, not built).
- Topics past the 30,000-row walk cap: they get the single latest page until live sizes show what the cap should be.
- Whether the paint gate must also wait for author profile names: decided by the live measurement.
- Diagrams NF-05 (forum client) and NF-11 (Durable Object internals) in the VisionFlow estate corpus
  (`docs/diagrams/nostr-rust-forum/`), which live outside this repository.

## Acceptance (rollout)

The relay worker is deployed first, by hand, with no migration; then the kit client release and the website repin. On a
deployment with the relay and both clients at this change: the relay's NIP-11 advertises `nostr_bbs.topic_page`; a hand-sent
frame for a known topic returns the expected `total`; a non-member's frame for a gated zone gets `restricted:`; a member
opening a long thread sees one page of 25 with a pager and nothing moves after paint (the TP-7 measurement, forum and BBS);
a link to an old post opens its page; D1 rows read per thread open, from the D1 dashboard, within the ADR-2039 expectation.
