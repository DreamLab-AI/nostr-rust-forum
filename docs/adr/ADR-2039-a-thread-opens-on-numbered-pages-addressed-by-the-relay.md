---
id: ADR-2039
title: A thread opens on numbered pages of 25 posts, addressed by one TOPIC-PAGE request to the relay
date: 2026-11-29
decision_status: accepted
implementation_status: none
activation_status: inactive
supersedes: []
superseded_by: []
verified_commit: fda6c42 (origin/main; the verb, the page module and the read mark are absent there, and every citation of existing code below was read at this commit)
verified_paths: [crates/nostr-bbs-relay-worker/src/relay_do/section_stats.rs, crates/nostr-bbs-relay-worker/src/relay_do/mod.rs, crates/nostr-bbs-relay-worker/src/relay_do/nip_handlers.rs, crates/nostr-bbs-relay-worker/src/relay_do/filter.rs, crates/nostr-bbs-relay-worker/src/nip11.rs, crates/nostr-bbs-relay-worker/src/lib.rs, crates/nostr-bbs-core/src/sealed.rs, crates/nostr-bbs-client-core/src/topics/thread.rs, crates/nostr-bbs-client-core/src/topics/landing.rs, crates/nostr-bbs-client-core/src/topics/mod.rs, crates/nostr-bbs-client-core/src/relay.rs, crates/nostr-bbs-client-core/src/stores/channels.rs, crates/nostr-bbs-client-core/src/stores/read_position.rs, crates/nostr-bbs-client-core/src/stores/thread_subs.rs, crates/nostr-bbs-client-core/src/zone_crypto/mod.rs, crates/nostr-bbs-forum-client/src/pages/thread.rs, crates/nostr-bbs-forum-client/src/components/media_embed.rs, crates/nostr-bbs-forum-client/src/components/link_preview.rs, crates/nostr-bbs-forum-client/src/components/back_button.rs, crates/nostr-bbs-forum-client/style.css, crates/nostr-bbs-bbs-client/src/views/thread.rs, crates/nostr-bbs-bbs-client/src/router.rs, crates/nostr-bbs-bbs-client/src/shell.rs, crates/nostr-bbs-bbs-client/assets/bbs.css]
owner: jjohare
review_trigger: the implementation PRs merging (set implementation_status and re-verify every "planned" below); the local D1 rows-read check replacing the SQLite figures; the first deployment of a relay carrying the verb; any change to the channel read rule (channel_read_decision_for), to the topic, reply, edit or sealed tag shapes, to event_tags or its indexes; live topic sizes approaching the 30,000-row walk cap
repo: nostr-rust-forum
domain: BASELINE-architecture.md
evidence_class: source
acceptance_boundary: This record states a decided design; none of it is built at the verified commit. Established - the existing code it builds on and retires was read at fda6c42 (the SECTION-STATS handler, tag rules, single flight and refusals; the channel read rule; the tag index; the sealed envelope's outer tags; the thread pages, landing code and media components of both clients), and the proposed walk SQL was run by the designer against a seeded local SQLite (500 and 5,000 post topics, a 20,000-row topic elsewhere as noise). Not established - anything about the new code (no test exists yet; every test named here is planned), the cost on D1 (the figures are SQLite scan statistics, not D1 rows_read), behaviour in a Durable Object, in a browser (the claim that nothing moves after paint is unmeasured), against the live relay or with old client builds. implementation_status stays none until the implementation PRs merge and their tests are cited here.
---

# ADR-2039 — A thread opens on numbered pages of 25 posts, addressed by one TOPIC-PAGE request to the relay

## Context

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

Operator decisions recorded with this ADR (2026-11-29) are marked **(operator)**; where they differ from the design text, they
win.

1. **A thread is a sequence of numbered pages of 25 posts, and the relay says which posts are on a page.** A new frame on
   the existing socket, `TOPIC-PAGE`, built as a sibling of `SECTION-STATS` (ADR-2038): one request, one answer or one
   `CLOSED`, no held subscription, the per-IP frame limiter, a request id that passes `sub_id_ok` (dispatch beside
   `relay_do/mod.rs:417-426`). The answer names one page's post ids in order; the client then fetches those events with one
   ordinary REQ and paints the page once.

2. **Wire contract (version 1).** Request, with exactly one selector:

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

   - `posts`: at most 25 rows in page order, read by the names in `fields` so added fields are ignored (as
     `SectionStats::parse` does, `client-core/src/topics/section_stats.rs:93`). On page 1, row 0 is the root. `original` is a
     sealed post's inner id; `quote` is the plaintext `quote`-marked target, so the client can fetch it with the page.
   - `total` counts posts including the root; `pages = max(1, ceil(total / 25))`; `page` is the page answered.
   - `edits`: edits whose target is on this page, plus edits of the root (the title is needed on every page), the newest 100
     at most. An edit names the root in a `reply`-marked `e` tag (`topics/thread.rs:577-599` `edit_tags`), so the walk sees it.
   - `focus`: the stored id the `focus` selector matched, or `null` when it matched nothing, in which case `page` is the
     last page. `first_unread`: the ordinal the `after` selector found, `null` when nothing is newer. `last`: the sort key of
     the topic's final post, by which the client places live posts.
   - Selectors: `page` is clamped to `1..=pages`; `focus` matches a post's stored id or its `original`, else an edit id
     (resolved to its target); `after` picks the first post with `created_at > after`, else the last page.

   Refusals are `CLOSED`, never an empty answer (ADR-2034):

   | Reason | When |
   |---|---|
   | `auth-required: topic pages need an authenticated reader` | not admitted, and the socket has no accepted AUTH (the `refusal_for` rule, `relay_do/section_stats.rs:180-186`) |
   | `restricted: topic not readable` | not admitted, **or** the channel does not exist, **or** `root` is not a root of `channel`. One text for all three, so a refusal is not an existence oracle |
   | `invalid: expected {channel, root, and one of page, at, focus, after}` | malformed request |
   | `too-large: topic exceeds the paging cap` | more than `WALK_CAP` (30,000) index rows name one of the topic's keys |
   | `error: topic pages unavailable, try again` | D1 error, or every computation slot is in use (through a copy of `busy_answer`, `section_stats.rs:623-629`, so a full relay does not reveal existence either) |
   | `rate-limited: slow down` | the frame limiter |

   NIP-11 advertises it beside `section_stats` (`nip11.rs:281`):
   `"nostr_bbs": {"topic_page": {"verb":"TOPIC-PAGE","version":1,"per_page":25,"walk_cap":30000,"memo_secs":30}}`. A client
   sends the verb only when it is advertised, after AUTH OK in a gated zone, and gives up after 8 s.

3. **The counting rule: what "a post" is, identically on relay and client.** Post #1 is the topic root, and it counts
   toward the 25 on page 1 **(operator)**. After it come the stored kind-42 events that meet all of:
   - filed in the topic's channel (own channel: the `root`-marked `e` tag, else the first `e` tag);
   - their first `reply`-marked `e` tag names one of the root's keys (the root's stored id, its sealed original, or its
     envelope);
   - no `edit`-marked `e` tag;
   - not expired under NIP-40 (the REQ path's rule).

   Order is `(created_at ASC, id ASC)`; page `k` holds ordinals `25(k-1) … 25k-1` (the root is ordinal 0). This is the reply
   rule `SECTION-STATS` applies (`section_stats.rs:276-285` `qualifies`), plus the root as post #1 and the removal of an
   envelope whose plaintext original is also stored. **Edits never count.** **A deletion moves every later post up by one:**
   an honoured kind-5 removes the row from `events` (`section_stats.rs:42-43`), and a `deleted_events` tombstone holds the id,
   its author and the deletion time (`relay-worker/src/lib.rs:887-892`) but neither the topic nor the post's own time, so
   there is nothing left to count in its place. A link by post id is resolved afresh on every request and never breaks; only
   a bare `?page=N` drifts, by one post per deletion before it. Reactions, kind-1111 comments and replies to replies are not
   posts (decision 7 says how they are shown).

4. **Sealed history (ADR-2017) is paged without reading content.** An envelope's outer tags carry the channel, the `sealed`
   inner id and, for a reply, the copied `reply` tag naming the topic, and its `created_at` equals the inner event's
   (`nostr-bbs-core/src/sealed.rs:25-29`, opening check 6 at `:49`). A post known only by its inner id is matched through
   the `original` value the walk already reads from the `sealed` tag; no separate lookup is made, so a `focus` probe cannot
   test whether an id exists.

5. **Admission is the REQ/COUNT rule, and a reader learns only about the channel they were admitted to.** Admission is
   `channel_read_decision_for(42, …)` (`relay_do/nip_handlers.rs:2533`) on the zone `cached_channel_zone` resolves (`:2982`,
   ADR-2037 pin first) for the viewer `resolve_viewer_context` builds (`:2932`), so cohorts, admin bypass, encrypted zones
   and pins decide exactly as they do for each kind-42 on REQ. It runs before the memo is read. Only rows whose own channel
   equals the requested channel are counted or listed, so a reader admitted to channel A learns nothing from the answer about
   events filed elsewhere that name A's root. What an admitted reader does learn: post ids, their times, the sealed inner
   ids and plaintext quote targets of posts in that channel, the edit-to-target pairs, and the total; all of it is what a REQ
   for the same topic already returns to them. The page-body REQ (decision 7) is an ordinary REQ, gated per event.

6. **Relay computation: one index walk per key, kept in memory, no migration** (planned files, all under
   `crates/nostr-bbs-relay-worker/src/relay_do/`: `topic_page.rs`, `topic_page_tests.rs`, `post_rules.rs`,
   `single_flight.rs`).
   - *Resolve the root:* the requested id as a stored kind-42, or as the inner id of a `sealed` tag. A row is the root only
     if it is root-shaped: its channel is the requested channel, it has no `reply`-marked `e` tag, it has not expired. The
     topic's keys are the requested id, any envelope found through `sealed`, and the `original` of the requested id when
     that id is an envelope (three at most). No root-shaped row means the `restricted` refusal.
   - *Probe, then walk, per key:* a covering-index count of `e`-tag rows naming the key, stopped at `WALK_CAP + 1`
     (`too-large` above the cap, with no row of `events` read); then a walk of those rows oldest first on
     `idx_event_tags_time (name, value, created_at, event_id)` (`relay-worker/src/lib.rs:853-854`), each event read by primary
     key and kept if it is a post or an edit by the counting rule. One statement per key, merged in Rust by
     `(created_at, id)` and de-duplicated; an envelope whose `original` is itself listed is dropped (the shadowing rule of
     `section_stats.rs:542-585` `plan_topics`). A single statement over two keys with `ORDER BY` would sort every row in a
     temporary B-tree.
   - *One copy of the rules:* `marked_e`, `own_channel`, `is_edit`, `has_sealed`, `expired` and `SEALED_COLUMN` move out of
     `section_stats.rs` (`:192-302`) into `post_rules.rs`, and `Slot`, `SingleFlight`, `Role` and `LeadGuard` (`:783-888`)
     into `single_flight.rs` with the concurrency cap as an argument, so both verbs use the same code.
   - *Memo:* the ordered index of a topic is kept in the Durable Object for 30 s, keyed by channel and root, read only after
     admission, at most 100,000 rows across topics (evicting whole topics, least recently used; about 8 MB at worst by the
     design's estimate of 80 bytes a row). One computation per `(channel, root)` at a time; two at once in the isolate.
   - *Invalidation on write:* after `save_event` succeeds and **before** the writer's `OK` is sent
     (`relay_do/nip_handlers.rs:1865`, `:1879`), a qualifying reply that sorts after the memo's last post is appended in
     place, an edit is added to the topic's edits, and anything that sorts earlier (a late-dated or migrated insert) drops
     that topic's memo. A writer's next `focus=<own id>` request therefore always sees its post. An honoured kind-5 drops
     every memoised topic that holds a deleted id. There is one relay Durable Object (`lib.rs:287`), so this reaches every
     reader.
   - Constants: `PER_PAGE = 25`, `WALK_CAP = 30_000` index rows per key, `MAX_KEYS = 3`, `MEMO_TTL_SECS = 30`,
     `MEMO_MAX_ROWS = 100_000`, `MAX_CONCURRENT = 2`.

7. **The page body is one REQ**, sent after the answer:

   ```text
   ["REQ", "tp-…",
     {"ids": [<page ids>, <edit ids>, <quote ids>]},
     {"kinds": [5, 7, 42, 1111], "#e": [<page ids>], "limit": 100}]
   ```

   The second filter brings the page's reactions, deletions and depth-1 children (a reply whose `reply` marker names a post
   on the page and not the root, such as an agent answering the message that tagged it; `topics/thread.rs:369-375`). The
   relay compiles several `#e` values to one limited branch per value (`relay_do/filter.rs`, the doc comment at `:107-136`),
   so the worst case is 25 × 100 tag rows. Children are shown under their parent and are not counted; deeper descendants are
   not shown.

8. **Clients** (shared in client-core, used by forum `pages/thread.rs` and BBS `views/thread.rs`; planned modules
   `topics/pages.rs`, `stores/channels/topic_pages.rs`, `stores/topic_read.rs`):
   - *Which page opens:* a `?focus=<id>` link, else an explicit `?page=N`, else the first unread post, else the last page.
     A topic never read opens on its last page **(operator)**. The unread selector is
     `after = max(ThreadSubsStore::read_at, TopicReadStore::read_at)`; `TopicReadStore` is a new per-topic mark kept on the
     device under `nostrbbs:topic_read:v1:<pubkey>` (500 topics, least recently used evicted, clamped to local now), separate
     from `nostrbbs:read_positions`, whose map the index badges iterate. Once a page has painted, the mark advances to the
     newest post **on that page**, never further and never backwards.
   - *Paint once:* a page is shown only when its page events, its edits and quoted posts, and its kind-7 and kind-5 events
     are in, and every page id is decrypted or has definitively failed. The list container then carries
     `data-topic-page="ready"` (the measurement hook). One scroll follows: to the focus post (centred, flashed once), else to
     the first unread post on the page, else none. There is no re-pin.
   - *Order and membership:* cards follow the relay's page order (today's `sort_by_key(created_at)`,
     `topics/thread.rs:325`, breaks same-second ties differently), and only the page's ids, their children and the live tail
     are shown, which ends the channel-window leak.
   - *Live events while the page is open:* a new post is appended on the last page while it holds fewer than 25; otherwise
     (another page, or a full last page) a "N new replies, go to last page" marker counts it; a post that sorts before the
     topic's last is not rendered until the next navigation. A live edit of a shown post folds in place **(operator)**. A live
     deletion turns its card into a fixed-height "Post deleted" line kept until navigation.
   - *Own reply:* on `OK` from a page that is not the last, or from a full last page, the client navigates to the page that
     now holds the post, focused on it; on a last page with room it is appended and scrolled to once.
   - *Reactions:* the page body's kind-7 and kind-5 events are folded into the reaction store before paint. The session's
     broad reaction sync takes at most 1,000 kind-7 relay-wide (`stores/channels.rs:3212-3221`, `RELAY_FILTER_LIMIT` at
     `:2718`), so older pages can show no reactions today.
   - *One-shot verbs share one map* in `relay.rs` (replacing the `section_stats` map at `:208`): CLOSED by id (`:1590`), the
     answer arm (`:1634`) and the unknown-verb NOTICE (`:1644-1660`) route by verb.
   - *Addresses.* Forum: `/forums/:category/:section/:topic?page=N` and its alias `/:category/:section/:topic?page=N`
     (routes unchanged, `forum-client/src/app.rs:1067`, `:1103`); `?focus=<id>` is still accepted, and after the first
     answer the address is replaced with `?page=<n>` (keeping `focus`). An out-of-range page is clamped and the address
     replaced. `/go/<id>` already ends in `?focus=` (`pages/message_jump.rs:298`), so link producers do not change. BBS:
     `Route::Thread` gains `page` (`bbs-client/src/router.rs:33-37`), written `#/z/<zone>/b/<channel>/t/<root>?page=N`.
     Forum scroll memory is keyed by pathname only (`components/back_button.rs:59`), so it gains the page number.
   - *Pager.* Forum: `<nav aria-label="Pages">` at top and bottom, `1 … k-2 k-1 [k] k+1 k+2 … P`, the current page
     `aria-current="page"`. BBS: a row of buttons above the first post and above the composer, replacing "▲ Load older posts"
     and "▼ Load newer posts" (`views/thread.rs:1176-1230`), with keys `n` next, `p` previous, `g` first, `G` last, ignored
     in inputs and with modifiers; none is bound globally (`shell.rs:862-889` binds `/ [ ] t T ? Escape`, and Ctrl/Cmd-K at
     `:834`).
   - *Header count:* `total - 1` plus posts appended since, so the thread page stops sending its own per-topic COUNT
     (`pages/thread.rs:394`).

9. **Nothing below the first paint changes height by itself.**
   - *Forum picture box:* every image and video sits in one fixed box, **300 px tall (operator; the design text said
     240 px)**, full width up to 32 rem, contents fitted with `object-fit: contain`. The skeleton, the error state and all
     five states of restricted media (`components/media_embed.rs:245-255`, rendered at `:419-497`) render inside that box, so
     a picture arriving, failing or unlocking changes no height. Today the skeleton is `h-48` and the image up to 400 px
     (`:130`, `:169`). "Click for full size" stays a link in a new tab; YouTube keeps `aspect-video`, whose height follows
     the width.
   - *Link preview:* a failed preview keeps the 112 px frame **(operator)**; today the `Failed` state renders a bare link
     outside `.link-preview-card` (`components/link_preview.rs:330`; frame at `forum-client/style.css:503-520`).
   - *Quote block:* one fixed-height truncated line; a sealed quote that resolves late swaps text only.
   - *BBS ASCII picture:* the `<pre class="ascii-img">` (`bbs-client/assets/bbs.css:1031`) and its status lines sit in a
     fixed-height box (18 em in the design), because the fragment arrives asynchronously with a row count that follows the
     image's aspect.
   - The reaction bar always renders its row (`components/reaction_bar.rs:257`), so a first reaction adds a pill, not a row.

10. **Against a relay without the verb the client shows one page and says so.** Not advertised, `too-large`, or no answer
    in 8 s: one REQ `{"kinds":[42],"#e":[root],"limit":100}`, the counting rule applied client-side, the newest 25 shown as a
    single page with edits folded, the pager hidden and the line "Older posts need a newer relay". It uses no cursor, window
    or eviction, so the retirements below stand.

11. **Code retired** (deleted, not kept as a fallback; all present at fda6c42):
    - client-core: `topics/landing.rs` whole (`Landing`, `landing_target`, `history_settled`, `LANDING_MAX_MS`,
      `LANDING_INPUT_GRACE_MS`) except `post_anchor_id`, which moves to `topics/pages.rs`; its re-export
      (`topics/mod.rs:26`); `thread_events` (`topics/thread.rs:499-515`); in `stores/channels.rs`, `THREAD_WINDOW` (`:2737`),
      `configured_thread_window` (`:2756`), the `thread_window_max` field (`:221-223`) and the `topic:` list's history-cursor
      and eviction branches; `route_to_list` (`:1324`) changes for a `topic:` key from "replies to the topic" to the page rule.
    - forum `pages/thread.rs`: `pin_landing` (`:84-115`), the landing block (`:591-700`, with its `ResizeObserver` and input
      listeners), the `?focus` walk through the topic's list (`:482-510`), the topic list start (`:377-396`), the
      `note_inserted` and `reply_total` effects (`:572-589`) and both `HistoryLoader` uses (`:1198-1227`). The `HistoryLoader`
      component stays for the section page (`pages/section.rs:1103`, `:1116`).
    - BBS `views/thread.rs`: `pin_landing` (`:797-822`), the landing block (`:1036-1130`) and the thread's older/newer paging
      (`:1010-1035`, `:1176-1230`). `page_keeping_place` stays for the board (`:648`).
    - Kept on purpose: `request_total_of` (`stores/channels.rs:537`; the board's per-topic pump calls it at `:1543`), the
      `topic:<root>` totals the boards read, and the missing-root walk (`pages/thread.rs:511-558`).

## Consequences

**Rollout order and compatibility.**
1. Relay worker first, deployed by hand; no migration and no new index. Checks: NIP-11 shows `nostr_bbs.topic_page`; a
   hand-sent frame for a known topic returns the expected `total`; a non-member's frame for a gated zone gets `restricted:`.
2. Kit client release (client-core, forum, BBS), then the website repin.

- *Old client, new relay:* the verb is never sent; nothing changes.
- *New client, old relay:* not advertised, so the single latest page of decision 10, with no error shown. Should a stale
  NIP-11 answer let the frame through, the old relay answers `NOTICE "Unknown message type: TOPIC-PAGE"`
  (`relay_do/mod.rs:428-430`), which fails the request quietly. A kit consumer keeps that degraded mode until it redeploys
  its relay.

**Cost (local SQLite measurements, pending a D1 check).** The designer ran the proposed walk against a seeded local SQLite
(posts plus 10% edits and 5% root reactions; a 20,000-row topic in another channel as noise). These are SQLite scan
statistics and local CPU times, **not D1 `rows_read`**; the local wrangler D1 check is planned and replaces them here.

| Per uncached answer | 500 posts | 5,000 posts |
|---|---|---|
| index rows walked | 575 | 5,750 |
| primary-key lookups | 575 | 5,750 |
| probe (covering index) | 575 | 5,750 |
| rows in all, about 3 × walked | about 1,700 | about 17,000 |
| local CPU time | 11 ms | 90 ms |

The other channel's 20,000 rows were not touched. A memo hit, or a page flip within 30 s, reads no rows, and a busy topic
does not re-walk on each new post (append in place). The page body is 25 to 40 primary-key reads plus at most 25 × 100 tag
rows. Root reactions inflate the walk slightly: a kind-7 tags only `["e", <target>]`
(`forum-client/src/components/reaction_bar.rs:218`), so reactions to the root are walked and dropped after the primary-key
read. Expectation, not measurement: an uncached answer for a topic near the cap reads on the order of 100,000 rows.

**What becomes easier.** A link to post N is one request whatever the topic's size. A page has a stable address. Heights
are fixed, so "nothing moves after paint" becomes a measurable property. The reply rule has one copy on the relay.

**What becomes harder or is foreclosed.** A topic is no longer one continuous scroll; reading on means a page change. The
client can no longer show more than a topic's newest 25 posts without a relay that has the verb. The counting rule exists
on the relay and again on the client (`counts_as_post`), and the two must stay equal; the planned oracle test is what
holds them together.

**Known exceptions.**
- *A sealed migrated edit counts as a post.* The envelope copies only the `reply` tag outside (`sealed.rs:29`); the `edit`
  marker is inside the ciphertext. The relay counts it, the client folds it away after decrypting, and that page shows 24
  cards. Fixing it means the migrator copying the `edit` marker outside, a format change to ADR-2017, out of scope. Live
  ADR-2016 encrypted posts keep plaintext tags (`client-core/src/zone_crypto/mod.rs:741-762` encrypts content only), so
  their edits are seen correctly.
- *A deletion shifts later posts* (decision 3).
- *Forward-dated replies* (the relay accepts up to seven days ahead) sit at the end of the last page until their time
  passes.
- *Kind-1111 comments aimed at the root are no longer shown* unless they are a child of a post on the page. The only
  producer found is the chat thread view (`forum-client/src/components/thread_view.rs:102`).
- *A `focus` that is a child, not a counted post:* the relay answers `focus: null`; the client retries once with the
  child's parent or edit target (`topics/jump.rs:108` `parent_of`, `topics/thread.rs:82` `edit_target_of`), then lands on
  the last page with a notice.
- *`total - 1` can be lower than SECTION-STATS `replies`.* SECTION-STATS sums both keys of a sealed root
  (`section_stats.rs:724-737`), so a reply stored both plaintext and sealed counts twice there and once here. Section stats
  can be aligned later.
- *`too-large` discloses a magnitude.* The probe counts every `e`-tag row naming a key, whatever channel the row's event is
  filed in, so the refusal tells an admitted reader that more than 30,000 references exist, some of which may be in
  channels they cannot read: a count, no ids or times (the same class as ADR-2038 item 7b). Read from the proposed SQL, not
  from the design text.

**Open risks.**
- *D1 cost is unmeasured*, and whether `json_each` virtual-table rows count toward D1 `rows_read` is unverified.
- *`WALK_CAP = 30,000` is a guess*; there is no data on live topic sizes. Above it a topic gets the single latest page.
- *Live edits fold in place*, so a long edit above the viewport can move content. This is the operator's choice over an
  "edited, show" control; browser scroll anchoring should hold the viewport, and Safari's support is unverified.
- *Profile names resolving after paint* can rewrap a line. The live measurement decides whether the paint gate must also
  wait for author profiles (bounded at about 1 s).
- *The reply-to-a-post tag shape* (depth-1 children) is inferred from the comment at `topics/thread.rs:369-375`, not from
  the agent's code.
- *That the `ids` filter of the page body passes the same per-row channel check* is inferred from `query_events_checked`
  (`relay_do/storage.rs:751`) being the REQ path; the implementation must test it.
- *Deletion and the memo.* At fda6c42 a kind-5's `OK` is sent (`nip_handlers.rs:1879`) before its deletions are processed
  (`:1900`), unlike a post, whose memo update precedes `OK`. A request arriving between the two could be answered from a
  memo that still lists the deleted post; its body REQ then returns no event for that id. Noted from reading the handler;
  the implementation should either drop the memo before `OK` or test that the client renders the gap as a deleted post.

**Rollback.** Revert the relay change: NIP-11 drops the block, new clients stop asking and show the single latest page.
There is no schema change to undo. Reverting the clients restores cursor paging only by reverting the retirement commit as
well; the read marks under `nostrbbs:topic_read:v1:` are then unused and harmless.

**Alternatives rejected.**
- *NIP-01 `since`/`until` windows derived from a compact timestamp index.* `created_at` has one-second resolution and both
  bounds are inclusive, so ties at a page boundary fall on both pages or on neither. A time window also returns edits,
  reactions and late-dated posts, so a page drifts from 25. It still needs the relay to build the index, so it is this
  decision with a worse fetch.
- *Client cursor walks* (today's design). One round trip per 100 posts to reach page N, and the cause of the growth after
  first paint this record removes.
- *Keeping the landing and re-pin code as a fallback.* Two ways to open a thread would both need to hold "nothing moves";
  the old-relay case is served by one fixed page instead (decision 10).
- *Tombstone rows that keep a deleted post's place.* `deleted_events` holds no topic or post time, so it would need a
  schema change and a backfill that cannot be made for past deletions; links by id do not need it.
- *Excluding the root from the 25, and opening a never-read topic on page 1.* Both were open in the design; the operator
  chose the root as post #1 and the last page.

**Relation to ADR-2038's proposed `TOPIC-STATS`.** That sibling (unread counts across a member's subscribed topics) is a
different question and is still not built; `TOPIC-PAGE` answers for one topic the reader is opening.

## Verification

Nothing of the new behaviour is verified: `implementation_status: none`. At fda6c42 (origin/main):

- `grep -rn 'TOPIC-PAGE\|topic_page' crates docs CHANGELOG.md` finds nothing, so the verb, its advert and the client module
  do not exist yet.
- `git log --all --oneline -- 'docs/adr/ADR-2039*'` is empty and `docs/adr/` ends at ADR-2038 (ADR-2024 is reserved on
  branch `docs/adr-2024-panel-binding`), so 2039 is the next free number.
- Every `path:line` above was read at fda6c42. Corrections made to the design's citations while doing so: `bbs.css` is at
  `crates/nostr-bbs-bbs-client/assets/`, not under `src/`; `deleted_events` holds `id`, `pubkey` and `deleted_at`, not an id
  alone; the landing re-export is `topics/mod.rs:26`; `qualifies` is `section_stats.rs:276-285`; the envelope's
  `created_at` row is `sealed.rs:25`; the CLOSED-by-id arm is `relay.rs:1590`; `route_to_list` starts at
  `stores/channels.rs:1324`; `request_total_of` is defined at `:537` (`:1543` is a caller); the restricted image's object
  URL is revoked on unmount at `media_embed.rs:280-289`; `post_link` is in `client-core/src/utils/post_link.rs`, not
  `stores/notifications.rs`.
- `node scripts/adr-index-gen.js docs/adr --check` passes with this record.

Planned, and to be cited here with results when the implementation merges (requirements and their proofs:
[`../prd/prd-thread-pages.md`](../prd/prd-thread-pages.md)):

- Relay `relay_do/topic_page_tests.rs` (rusqlite, as `section_stats_tests.rs`): an oracle comparing the relay's ordinals
  with the client rule on seeded events; edits not counted; a deletion shifting later ordinals; sealed shadow
  de-duplication and key aliasing; `focus` by stored id, inner id, edit id and unknown id; `after` at, between and past
  posts; the cap refusing with the probe only; one refusal text for gated, missing channel and root in another channel;
  the busy path; memo append, drop on a late insert and on kind-5, and invalidation before `OK`;
  `measure_topic_page_cost` at 500, 5,000 and 25,000 posts.
- A local wrangler D1 `meta.rows_read` check for the 500 and 5,000 seeds (as
  `docs/gap-close-evidence/adr-2038/11-local-d1-check.log`).
- client-core `topics/pages.rs` unit tests and the `relay.rs` one-shot tests (extending `section_stats_tests`, `:1892`).
- A live measurement in a browser, forum and BBS: no `layout-shift` entry without recent input and a constant
  `scrollHeight` for 10 s after `[data-topic-page="ready"]`, over the cases the PRD lists, recorded under
  `docs/gap-close-evidence/adr-2039/`.

Not verified, and not claimed: D1 (local or hosted), a deployed Durable Object, the live relay, a browser, old client
builds.
