---
id: ADR-2039
title: A thread opens on numbered pages of 25 posts, addressed by one TOPIC-PAGE request to the relay
date: 2026-11-29
decision_status: accepted
implementation_status: partial
activation_status: staged
supersedes: []
superseded_by: []
verified_commit: 426bae5 (origin/main on 2026-12-23: names, behaviour and the line numbers in the Decision section re-read in source; tests not re-run; Verification and Departures keep their 2026-11-29 readings); fda6c42 (the pre-implementation revision the Context citations were read at)
verified_paths: [crates/nostr-bbs-relay-worker/src/relay_do/topic_page.rs, crates/nostr-bbs-relay-worker/src/relay_do/topic_page_tests.rs, crates/nostr-bbs-relay-worker/src/relay_do/post_rules.rs, crates/nostr-bbs-relay-worker/src/relay_do/single_flight.rs, crates/nostr-bbs-relay-worker/src/relay_do/storage.rs, crates/nostr-bbs-relay-worker/src/relay_do/mod.rs, crates/nostr-bbs-relay-worker/src/nip11.rs, crates/nostr-bbs-client-core/src/topics/pages.rs, crates/nostr-bbs-client-core/src/topics/thread.rs, crates/nostr-bbs-client-core/src/stores/channels/topic_pages.rs, crates/nostr-bbs-client-core/src/stores/topic_read.rs, crates/nostr-bbs-forum-client/src/pages/thread.rs, crates/nostr-bbs-forum-client/src/pages/thread_address.rs, crates/nostr-bbs-forum-client/src/components/pager.rs, crates/nostr-bbs-forum-client/src/components/swipe_actions.rs, crates/nostr-bbs-forum-client/src/app.rs, crates/nostr-bbs-bbs-client/src/views/thread.rs, crates/nostr-bbs-bbs-client/src/views/thread_pages.rs, crates/nostr-bbs-bbs-client/src/router.rs, crates/nostr-bbs-bbs-client/src/subs.rs]
owner: jjohare
review_trigger: removal of the last retirement residue, `THREAD_WINDOW` and its `thread_window_max` branch in client-core `stores/channels.rs` (then set implementation_status to complete); the live browser and phone verification recorded under docs/gap-close-evidence/adr-2039/; confirmation that a deployed relay and clients serve thread pages as described (then set activation_status to live); a chunked walk replacing the walk cap; any change to channel_read_decision_for, to the topic, reply, edit or sealed tag shapes, or to event_tags and its indexes; live topic sizes approaching the 30,000-row cap
repo: nostr-rust-forum
domain: BASELINE-architecture.md
evidence_class: source+test
acceptance_boundary: Established - the relay verb, the client-core page logic and store, and both thread views were on main at f732599 and were read there and again at 426bae5; the merged PRs report passing unit tests (counts in the evidence index) and local D1 rows_read figures from miniflare. Not established - anything in a real browser or on a phone (the forum picture box and link-preview heights were measured in a hand-written static harness in headless Chrome, #144, not in the compiled app); the reactive open, settle and scroll wiring of both views (compiled and linted for wasm, never run, no automated test); the relay on a deployed Durable Object or hosted D1; old client builds. The retirement is done except `THREAD_WINDOW` (decision 18), so implementation_status is partial; activation_status is staged: the code is in kit releases from 1.0.0-beta.21 and the CHANGELOG records faults fixed from a deployed build (2026-11-30), but no live check of thread pages is recorded here.
---

# ADR-2039 — A thread opens on numbered pages of 25 posts, addressed by one TOPIC-PAGE request to the relay

## Context

_Written at `fda6c42`, before the implementation. The `path:line` citations in this section describe that revision; several files have since moved (#145 to #151), and the as-built locations are in the Decision and Verification sections._

A topic (kind-42 root and its replies) is read today from a client-held list `topic:<root>` that pages by cursor, newest
first, holding up to 1,200 replies (`client-core/src/stores/channels.rs:2737` `THREAD_WINDOW`). The page lands on the newest or
linked post and then re-pins while older history, edits, media and decrypted posts change the height
(`client-core/src/topics/landing.rs`; forum `pages/thread.rs:84-115`, `:591-700`; BBS `views/thread.rs:797-822`, `:1036-1130`),
so the thread keeps growing after first paint and a reader's place moves. Posts from the channel window leak into the list
(`topics/thread.rs:499-515` `thread_events`), reaching post N costs one round trip per 100 posts, and there is no per-topic
read position: `ReadPositionStore` is per channel (`stores/read_position.rs:1-10`) and is bumped whenever any topic of the
channel opens (forum `pages/thread.rs:245-260`); `ThreadSubsStore::read_at` (`stores/thread_subs.rs:457`) covers followed
topics only. The relay already answers one aggregate question per section with a one-shot verb (ADR-2038).

## Decision

This record was written as a design on 2026-11-29 and had not merged when the code it describes landed (#145 to #151). It was revised to the as-built state before it reached main, so the Decision below states what was built at `f732599`, corrected where it is no longer true on main (see [Changes since the build](#changes-since-the-build)); each place where the build differs from the design text is listed in [Departures from the design](#departures-from-the-design). Operator decisions of 2026-11-29 are marked **(operator)**.

We commit to a thread being a sequence of numbered pages of 25 posts, in which the relay says which posts are on a page and the client fetches and paints them once. The relay answers one new one-shot frame, `TOPIC-PAGE`, a sibling of `SECTION-STATS` (ADR-2038): one request, one answer or one `CLOSED`, no held subscription. The topic root is post #1 and counts toward the 25 **(operator)** (merged topics differ, see Changes since the build). Both clients send the verb only when NIP-11 advertises it, open a topic at a linked post, else the page in the address, else the first unread post, else its last page **(operator)**, and show the newest 25 posts as a single page against a relay that cannot answer.

1. **Frame and dispatch.** The verb is `TOPIC-PAGE` (`relay_do/topic_page.rs:102`), version 1 (`:105`), dispatched from `relay_do/mod.rs` beside `SECTION-STATS`. The request id passes `sub_id_ok` and the frame is subject to the per-IP limiter. The two verbs share one single-flight implementation, `relay_do/single_flight.rs` (the concurrency cap is a const generic, so `SingleFlight::default()` in the section-stats tests is unchanged), and one set of tag readers, `relay_do/post_rules.rs`.

2. **Wire contract (version 1).** Request, with exactly one selector (`requested`, `topic_page.rs:270-300`; a second selector, a missing channel or root, or a non-id channel or root is `invalid:`; `channel`, `root` and `focus` are accepted in either case):

   ```text
   ["TOPIC-PAGE", "<id>", {"channel":"<64 hex>","root":"<64 hex>","page":3}]
   ["TOPIC-PAGE", "<id>", {"channel":"…","root":"…","at":"last"}]
   ["TOPIC-PAGE", "<id>", {"channel":"…","root":"…","focus":"<64 hex>"}]   // stored id, sealed inner id, or edit id
   ["TOPIC-PAGE", "<id>", {"channel":"…","root":"…","after":1764400000}]   // first post with created_at > after
   ```

   `root` is the root's stored id or, for a sealed root, its original id. Answer:

   ```text
   ["TOPIC-PAGE", "<id>", {
       "channel":"…", "root":"…", "keys":["<root id>","<envelope or original>"],
       "as_of":1764400123, "per_page":25, "total":312, "pages":13, "page":4,
       "fields":["id","created_at","original","quote"],
       "posts":[["<stored id>",1764300000,null,null], ["<envelope id>",1764300050,"<inner id>",null], …],
       "edits":[["<edit id>","<target id>"], …],
       "focus":"<stored id>" | null,
       "first_unread":87 | null,
       "last":[1764399000,"<id>"]}]
   ```

   - `posts`: at most 25 rows in page order, read by the names in `fields` (`FIELDS`, `topic_page.rs:184`), so added fields are ignored (`TopicPage::parse`, client-core `topics/pages.rs`). On page 1, row 0 is the root. `original` is a sealed post's inner id; `quote` is the plaintext `quote`-marked target, so the client can fetch it with the page. The client refuses an answer whose `per_page` is not 25.
   - `total` counts posts including the root; `pages = max(1, ceil(total / 25))` (`page_count`, `pages.rs:148`); `page` is the page answered, clamped to `1..=pages`.
   - `edits`: the `[edit id, target id]` pairs the page needs, at most 3 per post for the page's 25 posts and the root, so 78 at most, inside the contract's 100 (`MAX_EDITS_PER_POST`, `topic_page.rs:167`, with a compile-time assertion at `:170`). Which edits are listed is decision 5.
   - `focus`: the stored id the `focus` selector matched, or `null` when it matched nothing or was not an event id, in which case `page` is the last page. `first_unread`: the ordinal the `after` selector found, `null` when nothing is newer. `last`: the sort key of the topic's final post, by which the client places live posts.

   Refusals are `CLOSED`, never an empty answer (ADR-2034):

   | Reason | When |
   |---|---|
   | `auth-required: topic pages need an authenticated reader` (`REFUSE_AUTH`, `:188`) | not admitted, no such channel, or `root` not a root of `channel`, and the socket has no accepted AUTH |
   | `restricted: topic not readable` (`REFUSE_RESTRICTED`, `:192`) | the same three cases for an authenticated reader. One text per reader |
   | `invalid: …` (`REFUSE_INVALID`, `:194`) | malformed request |
   | `too-large: topic exceeds the paging cap` (`REFUSE_TOO_LARGE`, `:197`) | decision 4; given only to an admitted reader of an existing topic |
   | `error: topic pages unavailable, try again` (`REFUSE_BUSY`, `:199`) | D1 error, or every walk slot busy with 64 requests already queued for one (a request that finds the slots busy waits; the client retries this refusal three times before showing it); a topic that does not exist still gets the `restricted`/`auth-required` text then |
   | `rate-limited: slow down` (`REFUSE_RATE`, `:201`) | the frame limiter |

   NIP-11 advertises it beside `section_stats` (`nip11.rs:323`, built by `topic_page_advert`, `relay_do/mod.rs:147-155`): `"nostr_bbs": {"topic_page": {"verb":"TOPIC-PAGE","version":1,"per_page":25,"walk_cap":30000,"memo_secs":30}}`. A client sends the verb only when it is advertised (`advertised`, `pages.rs`, which also needs a version it speaks), after AUTH OK in a gated zone, and gives up after 8 s (`TOPIC_PAGE_TIMEOUT_MS`, `pages.rs:53`).

3. **The counting rule, identically on relay and client.** Post #1 is the topic root. After it come the stored kind-42 events that meet all of: filed in the topic's channel; their first `reply`-marked `e` tag names one of the root's keys (its stored id, its sealed original, or its envelope); no `edit`-marked `e` tag; not expired under NIP-40. Order is `(created_at ASC, id ASC)`; page `k` holds ordinals `25(k-1) … 25k-1`, the root being ordinal 0. **Edits never count.** **A deletion moves every later post up by one**: an honoured kind-5 removes the row, and `deleted_events` keeps id, signer and time but not the topic, so there is nothing to count in its place. A link by post id is resolved afresh on every request; only a bare `?page=N` drifts. Reactions, kind-1111 comments and replies to replies are not posts; the client shows a depth-1 child under its parent. The relay's rule is in `topic_page.rs` and `post_rules.rs`; the client's copy is `counts_as_post` (`pages.rs:521`), and the two are held together by `ordinals_equal_the_client_rule_on_seeded_topics`. The root is not a card: `page_cards` returns the page's other posts and the view renders the root itself, so page 1 has up to 24 cards.

4. **The walk, its bounds and its refusals.** The relay resolves the root (the requested id as a stored kind-42, or as the inner id of a `sealed` tag; three keys at most, `MAX_KEYS`, `:140`), then for each key probes and walks `event_tags` on the existing index `idx_event_tags_time`. No migration and no new index. The statements return `id, created_at, pubkey, tags`, and the counting rule is applied **in Rust**, once, for a stored row and for an event just saved.
   - The probe (`WALK_PROBE_SQL`, `:402`) and the walk (`WALK_SQL`, `:419-431`) check each index row against the requested channel on the covering tag index before touching the post row, and read kind 42 only. Rows filed elsewhere that merely name the root are not fetched. Both statements read post rows.
   - Per row, tags longer than `nip11::MAX_TAGS_SIZE` (16 KiB, the limit ingest enforces since #147) are not fetched, not counted, not listed and are logged (`MAX_TAGS_CHARS`, `:129`). Rows stored before #147 can exceed it and are skipped.
   - `WALK_CAP = 30,000` (`:114`) counts the channel's kind-42 rows naming a key. A separate visit bound of `4 × WALK_CAP`, 120,000 index rows per key (`WALK_VISIT_CAP`, `:121`), keeps the walk finite. A topic whose tags total more than 12 MiB, known from the probe before anything is fetched, is refused (`WALK_TAGS_CHARS`, `:136`). Any of the three is `too-large`.
   - Two walks at once at most (`MAX_CONCURRENT`, `:160`), one per topic at a time, at most 64 waiters on a key (`single_flight.rs:16`).

5. **Edits.** An edit is listed with the post its chain of targets ends on (`EDIT_CHAIN_HOPS = 64`, `topic_page.rs:177`, the clients' own bound, resolves an edit to its post). For a plaintext post only its author's edits are listed, and of those the chain the clients follow: the newest edit of the post, then the newest edit of that edit, at most three listed (`MAX_EDITS_PER_POST`). For a sealed post the stored author is the sealer, so each signer's newest edit of the post is kept, for the three signers who edited it most recently, one hop each. One post's edits never displace another's.

6. **Sealed history (ADR-2017) is paged without reading content.** An envelope's outer tags carry the channel, the `sealed` inner id and, for a reply, the copied `reply` tag; its `created_at` equals the inner event's. A sealed root is one topic under its envelope id and its original's id, and an envelope stored beside its original is not a second post. A request naming an envelope id takes a second root lookup to find the original stored beside it.

7. **Admission is the REQ/COUNT rule.** `channel_read_decision_for(42, …)` on the zone `cached_channel_zone` resolves (ADR-2037 pin first), decided before the memo is read. Not admitted, no such channel and a root that is not a root of that channel get one text for a given reader (decision 2). Only rows whose own channel equals the requested channel are listed. An admitted reader learns post ids, times, sealed inner ids, plaintext quote targets, edit pairs and the total, all of which a REQ for the same topic returns to them. The page body is an ordinary REQ, gated per event.

8. **Memo.** The ordered index of a topic is kept in the Durable Object for 30 s (`MEMO_TTL_SECS`, `:152`), keyed by channel and root, at most 100,000 rows across topics (`:156`, least recently read evicted). It is told of every write before the writer's `OK` (`relay_do/nip_handlers.rs`): a reply that sorts after the memo's last post, or a late-dated reply, is placed in the memo; a reply dated before its root, any sealed envelope, and anything that changes the root drop it; a new edit joins it. A kind-5 drops the memo of every topic holding a deleted id, **before** its `OK` and again once its deletes have run. The memo carries a write generation: a walk that started before a save or deletion naming one of its keys, or a deletion of an id it holds, is not memoised, and the waiting request walks again. A replayed event does not touch the memo: `save_event` returns `Stored::{New, Known, Failed}` from D1's change count (`relay_do/storage.rs:168`) and only `New` is noted (`topic_page.rs:1782`). Deletions that run outside the Durable Object (report resolution, the sealed-original purge, user purge, the retention sweep) reach the memo only through its TTL.

9. **The page body is one REQ**, sent after the answer: `{"ids": [<page ids>, <edit ids>, <quote ids>]}`, `{"kinds": [5,7,42,1111], "#e": [<page ids except the root's>], "limit": 1000}` and, when the page shows the root, `{"kinds": [5,7], "#e": [<root keys>], "limit": 200}` (`TopicPage::body_filters`, `pages.rs`). The second filter also names a sealed post's original id, because an opened sealed post is reacted to and answered under its original id. An empty `body_filters()` sends no REQ and settles at once.

10. **Client-core.** The pure logic is `topics/pages.rs` (#145): `selector_for` (`:103`: focus, then page, then read mark, then last), `counts_as_post`, `place_live` (`:577`), `page_cards`, `page_ready` (`:853`), `scroll_target` (`:906`), `pager_items` (`:976`). The reactive layer is `stores/channels/topic_pages.rs` (#148): `open_topic_page`, `close_topic_page`, `topic_page_view`, `topic_page_ready_for`, `topic_own_reply`, an 8-page body cache, and the replacement of a topic's list wholesale when a page is asked for. `relay.rs` holds one map of one-shot verbs for `SECTION-STATS` and `TOPIC-PAGE`, matched by verb and id. `stores/topic_read.rs` keeps a per-topic read mark on the device under `nostrbbs:topic_read:v1:<pubkey>` (`:56`), 500 marks (`MAX_MARKS`, `:61`), clamped to local now and never moving backwards. The unread selector is the later of that mark and the followed-topic marker. Marks are now also synchronised between a member's sessions (see Changes since the build).

11. **Paint once, then nothing moves.** A page is shown only when its page events, edits, quoted posts, reactions and deletions are in and nothing is undecided (`page_ready`). The container carries `data-topic-page="pending|ready|failed"`, plus `data-page` and `data-pages` once answered (forum `pages/thread.rs:1962-1964`; BBS `views/thread.rs:1643-1645`), as the measurement hook. One scroll follows: to the linked post, else the first unread post on the page, else (forum, everything read, last page, not after a pager turn) the newest post, else none. The mark then advances to the newest post on the page shown. **Known movements after ready**, named in the PR bodies: a live answer (a depth-1 child) nests under its post and adds height below it; a live edit folds in place; a post that opens later because its zone key arrives after settling changes height; the BBS breadcrumb line is not fixed-height. A live deletion keeps the card's height as a slot and the short "Post deleted" line appears from the next load. Quote blocks are held as painted.

12. **Live events and own replies.** A new post appends on the last page while it holds fewer than 25; on any other page, or a full last page, a "N new replies" marker counts it (always laid out, hidden at zero). A post sorting before the topic's last is stale and is not shown until the next navigation. After the relay accepts the reader's own post, `topic_own_reply` returns `OnPage` (scroll to it), `Requested` (its page is asked for with `Focus(own id)`) or `NotOpen`; the view then moves to that page as a new history entry.

13. **Addresses.** Forum: `/:category/:section/:topic?page=N`, its alias `/forums/:category/:section/:topic` (`app.rs:1102`, `:1139`; routes unchanged), `?focus=<64-hex id>` and `#post-<id>` (a focus only when the query names none; a focus that is not an id is ignored, `pages/thread_address.rs:19-57`). After the answer the address is replaced, not pushed, with `?page=<n>`, keeping `focus` only if the relay found it; an out-of-range page is clamped and corrected. BBS: `#/z/<zone>/b/<channel>/t/<root>?page=N` and `…/t/<root>/p/<post>` (`router.rs:106-109`, `:188`), with `?focus=` still read. The BBS rewrites its address in place to the page shown, and pushes a new entry only for an own reply that moved the page. Forum scroll memory is keyed `path?page=N` (`components/back_button.rs`) and is not restored when the URL carries a `focus`.

14. **Pagers.** Forum: `<nav>` at top and bottom with first, previous, numbered pages with gaps, next, last; only the current page's `<span>` carries `aria-current="page"`; step links that go nowhere are `aria-disabled`; after a page turn made from the pager focus moves to `#thread-page-heading` (`components/pager.rs`). BBS: `[<<] [<] Page 3 of 9 [>] [>>]` at top and bottom with steps disabled rather than removed, and keys `n` next, `p` previous, `N` last, `P` first (`views/thread_pages.rs:319-322`), ignoring auto-repeat and modifiers and yielding to text fields, the command bar, search and the subscriptions drawer. Both are hidden for one page and in newest-posts mode.

15. **Swipe on posts (forum, touch only).** A horizontal swipe on a thread post card, right, copies a link to the post (the `?focus=` form); left subscribes or unsubscribes through the topic list's `SubscribeToggle`. Topic rows in the forum follow the same rule (right copies the topic link, left toggles the subscription; before, either direction toggled), and a signed-out visitor gets no left swipe on a post or a row. The gesture is `components/swipe_actions.rs`, layered on client-core's `SwipeTracker`: finger only (`PointerKind::Touch`, `:66`), not while the visual viewport is zoomed in (`scale > 1.0 + ZOOM_EPSILON`, 1.01, `:41-46`; the root then carries `swipe-zoomed` and rules give `touch-action: auto`), not from a control, link, field, picture, code block, selected text or sideways-scrolling box, and not within 24 px of a screen edge. The BBS has no swipe on posts. BBS topic rows still swipe to toggle the subscription in either direction (`bbs-client/src/subs.rs:225`), so the two clients now differ on rows, and client-core's `utils/swipe.rs` docs still say "either direction toggles". Both are left to the BBS and core owners.

16. **Against a relay that cannot answer, the client shows one page and says so.** Not advertised, `Unsupported` (the unknown-verb `NOTICE`), `TooLarge` or `Timeout` are the four `FallbackReason`s (`stores/channels/topic_pages.rs:100-110`). The client sends one REQ `{"kinds":[42],"#e":[root],"limit":100}` and shows the newest 25 as a single page with edits folded and no pager; the root is shown even when it is not among them. The note differs: the forum says "Only the newest posts are shown. Older posts need a newer relay." and, for `TooLarge`, "too long for the relay to number its pages"; the BBS says "Showing the newest posts. Older posts need a newer relay." and its new-replies marker asks for the newest posts again.

17. **Fixed heights.** Forum pictures and videos sit in one `.post-media-box`, **300 px** tall (`--post-media-h`; **(operator)**, the design said 240 px) in every state, and a failed link preview keeps its 112 px frame (#144, `components/media_embed.rs`, `components/link_preview.rs`, `style.css`). A deleted or locked card is a fixed `h-12` line. A BBS post's text-art picture sits in `.ascii-img-box`, `--cols × 0.5em` high (34 rows at 68 columns, 20 at 40), scoped to `.bbs-ascii-card` (#150).

18. **Code retired (#153 and #150, #151).** The forum and BBS thread views no longer contain the landing and re-pin code, the history-cursor and older/newer paging, the topic list start or the reply-total effects; `page_keeping_place` stays for the BBS board and `HistoryLoader` for the section page. #153 (`47dd6b2`) then deleted client-core's `topics/landing.rs` (`Landing`, `history_settled`, `landing_target`, `LANDING_*`), `thread_events`, `thread_replies`, `referenced_event_ids`, `ChannelStore::register_topic`, the `topic_targets` map and the old-way branch of `route_to_list`, and moved `post_anchor_id` into `topics/pages.rs:1004`. Kept because still called: `total_for`, `request_total_of`, `note_inserted`, `HistoryLoader`, `load_older`, `load_newer`, `view_key`, `first_line`. **One residue remains:** `THREAD_WINDOW` (`stores/channels.rs:2914`), `configured_thread_window` and the `thread_window_max` field, used by `enforce_window` (`:2028-2031`) for a `topic:` list that is not open as a page. A topic open as a page is never windowed (`:2025`), and the code is probably unreachable for threads now, but #153 did not remove it and it was not checked for other callers. It is the reason `implementation_status` stays `partial`.

## Changes since the build

Read in source at `426bae5` on 2026-12-23; not observed running.

- **Merged topics** (#197, #198). Both clients send `"groups": true` and `"chronological": true` with every request. When the root belongs to a merge, the relay combines the members' indices and pages all their posts, the other opening posts included, in `(created_at, id)` order, so the requested root need not be post #1. The answer adds `merged`. Each member is walked within the bounds of decision 4, and a combination over 100,000 rows is `too-large`. Topics that are not merged page as above. See [merging topics](../forum-access.md#merge-topics).
- **Read progress** (#194). Topic marks are synchronised between sessions signed in with the same key, in an encrypted NIP-78 document; see [read progress](../forum-access.md#read-progress-across-sessions). A per-account floor was also added for unread markers; the page selector does not use it.
- **Forum fixes.** Address updates no longer double a base path (#154). The pager reads its address with `try_get`, and a topic with nothing unread opens its last page at the newest post (#161).
- **Topic rows** (#172). The subscribe bell is gone; the row swipe is unchanged.
- **Second step to the right on posts** (2026-12-27, amends decision 15). A post card released past 0.55 of its width (`SECOND_FRACTION`) copies the post's text, as a Markdown quote, with its link below; from a third of the width up to there it still copies the link alone, and the card lags behind the finger (`card_offset`, `components/swipe_actions.rs`). Holding the Link button for 450 ms with the mouse or the space bar and releasing it does the same (`PostLinkButton`, `pages/thread.rs`). Topic rows keep one step.
- **Releases.** The code is in kit 1.0.0-beta.21 and later.

## Departures from the design

The design note is kept outside this repository; this section records where the merged code differs from it or from the first draft of this record, and why. Where they differ, the code wins.

| Design said | Built | Why, and source |
|---|---|---|
| Walk the tag index with `json_each` fragments per row; the cost proxy is SQLite scan statistics | Tags are read in Rust; statements return `id, created_at, pubkey, tags` and the rule is applied in Rust (`topic_page.rs:419`) | The designed walk read 10,755 rows for 500 posts and 107,955 for 5,000 on a local D1: `json_each` rows do count toward `rows_read`, about nineteen per index row (#146) |
| `WALK_CAP` counts index rows naming a key; the cap refusal reads no event row; the draft claimed "no primary-key read" | `WALK_CAP` counts the channel's kind-42 rows; a separate 120,000-row visit bound and a 12 MiB tag budget also refuse `too-large`; the probe reads post rows (it needs kind and tag length) | Changes made within #146. The probe's extra reads double an uncached answer's `rows_read`. PRD TP-16 changes accordingly |
| Cost: about 1,700 rows for 500 posts, about 17,000 for 5,000 | Local D1 `rows_read` after the fixes: 3,339 and 33,489 (500 and 5,000 posts); native uncached 4.24, 40.52 and 205.70 ms at 500, 5,000 and 25,000 posts; memoised 0.03 to 0.04 ms | #146 "Figures after the fixes". Miniflare, local only |
| A root is a stored kind-42 in the channel with no `reply` tag | The root must also not be an edit | An edit of the root has no `reply` tag and would have been answered as an empty topic (#146) |
| One root lookup | An envelope id as `root` takes a second lookup for the original stored beside it | The single statement could not see the dual-present case (#146) |
| Edits: the newest 100 whose target is on the page, not filtered by author on the relay | At most 3 per post: the author's own chain for plaintext, one per recent signer for sealed; a page lists at most 78 | A per-post cap keeps the list bounded and one post's edits from displacing another's (#146). A sealed post's stored author is the sealer |
| Memo: a qualifying reply after the last post appends; anything earlier drops the topic | A late-dated reply takes its place in the memo; a reply dated before its root, any envelope and anything touching the root drop it. A walk overtaken by a write is not memoised; invalidation is per topic | #146: invalidation is per topic so that unrelated writes do not evict walks |
| Kind-5 `OK` precedes its deletes (open risk in the draft) | The memo drops the targets' topics before the `OK` and again after the deletes | #146 (`the_memo_hears_of_a_deletion_before_its_ok_and_again_once_the_rows_are_gone`). In the gap itself the rows are still stored and an answer lists them, as a REQ would |
| (First #146 commit) a replayed event updated the memo like a new one | Only a new row does (`Stored::New`) | #146; touches `relay_do/storage.rs` |
| The design did not say what a `focus` that is not an id does | It answers the last page with `focus: null`, not a malformed-request refusal | #146 review |
| Per-row tag bound not in the design | 16 KiB (`nip11::MAX_TAGS_SIZE`), enforced at ingest by #147 | #147 made the bound match what the relay accepts, so no accepted post is skipped; older rows can be |
| Single flight takes its cap as a constructor argument | A const generic, plus a 64-waiter cap per key | Keeps `section_stats_tests.rs` unchanged (#146) |
| Refusal text from a `restricted` for all three unreadable cases | `auth-required` before AUTH, `restricted` after, one text per reader (as `section_stats::refusal_for`) | #146 |
| The topic root is a card | The root is not a card; `page_cards` returns the other posts and the view renders the root | Design was silent (#145) |
| `parse` accepts any `per_page` | Refuses an answer whose `per_page` is not 25 | Every ordinal assumes it (#145) |
| BBS pager: numbered, from `pager_items`; keys `n p g G` | `[<<] [<] Page N of M [>] [>>]`; keys `n p N P`; `pager_items` is not used by the BBS | Help documents `g z`, `g g`, `g p` as chords, so a bare `g` would clash (#150) |
| BBS `ThreadView` takes a `page` prop | It reads page and focus from the router and stays mounted across page changes | The app switches views on `Route::screen()`, which strips page and focus (#150) |
| BBS picture box 18 em | `--cols × 0.5em` (34 rows at 68 columns, 20 at 40) | A fixed em of the post's text does not track the art on phones (#150) |
| The forum address replace goes through `keep_address_canonical` | Done in the thread page | `canonical_replacement` compares paths only (#151) |
| Forum scroll restore through client-core's `restores_scroll` | A forum-side `restores()` adds numbered topic pages | Core's `restores_scroll` excludes topics and core was frozen (#151) |
| `?focus=` only | `#post-<id>` also counts as a focus when the query names none | #151 |
| Forum fallback note: "Older posts need a newer relay" | A separate note for `TooLarge`; the BBS wording differs | "needs a newer relay" would be wrong for a topic that is too large (#151, #150) |
| Not designed | Swipe actions on posts and topic rows (forum, touch only) | Operator request, #151 |
| The forum address keeps `focus` after the answer | Only if the relay found it | A reload then goes to the same post and not to a miss (#151) |
| Landing code retired in this change | Retired from the forum and BBS views (#150, #151) and from client-core (#153), except `THREAD_WINDOW` | Package X was a separate change |

## Consequences

**What this makes easy.** A link to post N is one request whatever the topic's size. A page has a stable address. The reply rule has one copy on the relay. "Nothing moves after paint" has a measurement hook, `data-topic-page`, though it has not been measured (see Verification).

**What it makes hard or forecloses.** A topic is no longer one continuous scroll: reading on means a page change. Against a relay without the verb a client cannot show more than a topic's newest 25 posts. The counting rule exists on the relay and again in the client (`counts_as_post`), and the two must stay equal; the oracle test is what holds them. Cursor paging of a thread is gone from both views and from client-core's thread loading, and is not kept as a fallback.

**Rollout and compatibility.**
1. Relay worker first, by hand; no migration, no new index. Checks: NIP-11 shows `nostr_bbs.topic_page`; a hand-sent frame for a known topic returns the expected `total`; a non-member's frame for a gated zone gets `restricted:`.
2. Kit client release (client-core, forum, BBS), then the website repin.

- *Old client, new relay:* the verb is never sent.
- *New client, old relay:* not advertised, so the single latest page, with no error shown. A stale NIP-11 answer that lets the frame through gets the old relay's `NOTICE "Unknown message type: TOPIC-PAGE"`, which fails the request quietly (`Unsupported`).

**Known exceptions and limits** (accepted; from #146, #148, #150, #151 and the design):
- *A sealed migrated edit counts as a post.* The `edit` marker is inside the ciphertext. The relay counts it, the client folds it away after decrypting, and that page shows 24 cards. Fixing it means the migrator copying the marker outside, a format change to ADR-2017.
- *A deletion shifts later posts*; a bare `?page=N` drifts by one post per deletion before it.
- *Forward-dated replies* (accepted up to seven days ahead) sit at the end of the last page until their time passes.
- *Kind-1111 comments aimed at the root* are shown only as a child of a post on the page.
- *`total - 1` can be lower than the section list's reply count* for a topic with replies stored both plaintext and sealed (SECTION-STATS sums both keys).
- *Very large topics* are refused `too-large` (decision 4) and the reader gets the newest 25 posts. Paging the walk in bounded chunks would replace those bounds; it is not built.
- *An edit that arrives before its target* is not attached until the memo expires (30 s); the memo and a fresh walk can differ until then.
- *Sealed posts:* a signer's edit-of-an-edit is not listed. A plaintext edit chain longer than three hops shows its third version.
- *Passkey sessions restore as signed out* in the BBS, so a gated topic shows "only once you are signed in" until the reader signs in again, then is asked for again.
- *Unmeasured:* production D1 wall time and `rows_read`; a 25,000-post walk returns about 28,000 rows with tags in one D1 response (several MB), not exercised against D1's limits.

**Revisit if:** the walk cap or any of the three `too-large` triggers is reached by a real topic; a relay deployment shows D1 `rows_read` per open outside the figures above; the sealed edit format changes; live profile names rewrap a line after paint and the paint gate must wait for them (not decided: no browser run yet).

**Rollback.** Revert the relay change (merged topics now depend on the verb too): NIP-11 drops the block, new clients stop asking and show the single latest page. There is no schema change. Reverting the clients restores cursor paging only by reverting the thread-view changes (#150, #151) as well; the read marks under `nostrbbs:topic_read:v1:` are then unused and harmless.

**Alternatives rejected.**
- *NIP-01 `since`/`until` windows derived from a compact timestamp index.* `created_at` has one-second resolution and both bounds are inclusive, so ties at a page boundary fall on both pages or neither. A time window also returns edits, reactions and late-dated posts, so a page drifts from 25. It still needs the relay to build the index, so it is this decision with a worse fetch.
- *Client cursor walks* (the design before this record). One round trip per 100 posts to reach page N, and the cause of the growth after first paint.
- *Keeping the landing and re-pin code as a fallback.* Two ways to open a thread would both need to hold "nothing moves"; the old-relay case is served by one fixed page.
- *Tombstone rows that keep a deleted post's place.* `deleted_events` holds no topic or post time, so it would need a schema change and a backfill that cannot be made for past deletions; links by id do not need it.
- *`json_each` in the walk's SQL.* Measured on a local D1 at about nineteen `rows_read` per index row, six to seven times the Rust-side rule (#146).
- *Excluding the root from the 25, and opening a never-read topic on page 1.* The operator chose the root as post #1 and the last page.

**Relation to other records.** ADR-2038 is the pattern: the one-shot verb, the shared reply rule and the refusal rule (BASELINE invariant 9); its proposed `TOPIC-STATS` (unread counts across subscribed topics) is a different question and is still not built. ADR-2034 (absence is a refusal, never an empty answer), ADR-2017 (sealed history), ADR-2016 (encrypted zones) and ADR-2037 (zone pins) are depended on as stated above.

## Verification

Checked at `f732599` on 2026-11-29 by reading the code and the merged PR bodies. Test results below are **cited from the PR bodies and were not re-run for this record**; the evidence index is [`../gap-close-evidence/adr-2039/README.md`](../gap-close-evidence/adr-2039/README.md). Requirements and their proofs: [`../prd/prd-thread-pages.md`](../prd/prd-thread-pages.md).

- Relay (#146, after its second review): `cargo test -p nostr-bbs-relay-worker` 826 + 7 + 4 passed, 0 failed, 5 ignored; 59 topic-page tests; 28 section-stats tests unchanged. Seven fixes were each removed and the named test failed; two more for the second review.
- Client-core (#145, #148): 1,363 passed at #145 (23 new in `topics::pages`); 1,410 at #148 (27 store tests, 7 relay one-shot tests, 8 in `topic_read.rs`, 1 for `ReactionStore::ingest`).
- BBS (#150): 130 passed (32 added). Forum (#151): 277 passed (35 added over 238).
- Forum picture box and link-preview heights (#144): measured in headless Chrome 159 against a hand-written static harness that mirrors the markup, at 360 and 900 px, dark and light. Not the compiled app.
- Local D1 `meta.rows_read` (#146): 3,339 for 500 posts and 33,489 for 5,000, miniflare.
- At `47dd6b2`: `topics/landing.rs` is gone; `grep -rn 'fn thread_events\|fn thread_replies\|fn register_topic\|landing_target\|pin_landing' crates` finds nothing; `history_settled` appears only as the unrelated `channel_history_settled` in forum `message_jump.rs`; `post_anchor_id` is `pub fn` in `topics/pages.rs:954`. `grep THREAD_WINDOW crates` still finds `stores/channels.rs:225-226, 2744, 2761-2764, 3928`, so the literal TP-20 grep is not clean. #153: client-core tests 1,424 to 1,406 and 1,813 in total, as given by the coordinating agent; the PR body states no test counts (the deleted tests covered only the deleted code).

**Not verified, and not claimed:**
- Any behaviour in a real browser or on a phone: the layout-shift and `scrollHeight` measurement after `ready`; the scroll to a linked or first-unread post; the address replace racing the router; scroll-memory restore against a page slower than about 2 s; encrypted-zone paint gating; the fallback; own-reply navigation; topic-to-topic switching; swipe against real scrolling, momentum, the browser's edge-back gesture, `overflow-x: clip` in Safari, pointer capture on iOS and Android, pinch-zoom on post text, the clipboard refusal path, and screen-reader announcements.
- The reactive open, settle and scroll wiring of both views (effects, scroll, keys, address rewrite, own reply, focus retry) was compiled and linted for wasm and has no automated test. The store beneath it (open, body, settle, live placement, own reply, cache) does have native tests, which deliver events straight to the subscription callbacks without signature verification and fire timers by hand; the real `setTimeout` path, the NIP-11 fetch when the document is not cached, localStorage persistence and cross-tab reload of read marks, and the account-switch effect are not exercised.
- That `leptos_router` 0.7.8 keeps the view mounted on a query-only change, and intercepts same-origin anchors, was read from its source (#151), not observed.
- The relay on a deployed Durable Object or hosted D1; the D1 binding code and the handler's frame plumbing are compiled for wasm32 but not executed (the tests drive the same pipeline through SQLite); production `rows_read`.
- A sealed post that opens after it was appended, end to end with a zone-key store.
- Old client builds.

### Live verification

**Pending.** No browser or phone run has been recorded. When it is, it goes under `docs/gap-close-evidence/adr-2039/` and this section cites it; until then the claim "nothing moves after the page is painted" is a property of the design and of the unit-tested paint gate, not a measurement.
