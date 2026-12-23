# How the forum decides what is unseen

Audit baseline `59facdde80a2cc533a6469d5667e3935cc75194c`. The section statistics describe a topic's latest activity. Whether the reader has seen it depends on their account and browser. [ADR-2038](../adr/ADR-2038-one-request-returns-a-section-s-topic-stats.md) covers statistics. [Thread-page requirement TP-6](https://github.com/DreamLab-AI/nostr-rust-forum/blob/1f94b8190296188ddb0a176a5ed8bfa0cf8bbd36/docs/prd/prd-thread-pages.md) defines the page-level read mark.

```mermaid
flowchart LR
    posts[Section posts and relay statistics] --> latest[Latest activity per topic]
    page[Thread page shown] --> local[Account and browser topic mark]
    latest --> title[Thread title weight]
    local --> title
    visit[Visit section or channel] --> section[Account and browser section mark]
    section --> chip[Posts since last visit]
    posts --> chip
    page --> followed[Subscribed topic marker]
    followed --> panel[Subscription counts and post notices]
    local --> landing[First unread page]
    followed --> landing
```

| Surface | Finding and correction |
| --- | --- |
| Forum thread list | Every title had the same weight. A title is now bold until the newest activity is covered by the local topic mark. A screen reader also announces unseen posts. |
| Retro board | Revisiting the board cleared NEW on unopened siblings because rows compared against the channel visit. Both clients now compare the topic's activity against the same per-topic store. |
| Section and channel badges | A shared storage key let a second account inherit the first member's visits. The key now includes the account. Unattributed legacy section marks start fresh. Edits and reactions no longer inflate the new-post count. |
| Subscriptions and bell | A subscription counts eligible replies from other people. Its read marker can sync between devices. Explicitly marking all followed topics read also advances the local marks on the device performing the action. The bell has a separate read status for each notification. |

A section visit can clear its activity count while individual thread titles stay bold. On the same browser origin the forum and retro UI share local topic marks. A separate browser profile has its own history. A never-opened topic opens on the last page under TP-6. Opening a page records progress through its newest post, including earlier pages. It does not measure scrolling or whether each post entered the viewport.

Read marks have one-second resolution. A late-arriving post timestamped at or before the mark cannot be distinguished by that timestamp. The per-topic store retains 500 marks per account. Dropping an old mark makes its thread appear unseen again.

## Amendment, 8 December 2026: floor, dot and unread-topic counts

A member still could not tell read from unread. Three causes, each visible in the rules above: a topic with no mark counted as unseen whatever its age, so most titles were bold; the section chips counted only the messages a session had loaded and were cleared by a glance at the section; and bold ignored the followed-topic marker.

```mermaid
flowchart LR
    stats[Relay section stats per section] --> latest[Latest activity per topic]
    page[Thread page shown] --> mark[Topic mark]
    followed[Followed topic marker, synced] --> later[Later of the two marks]
    mark --> later
    first[First load in this browser, less 14 days] --> floor[Account floor]
    all[Mark all read] --> floor
    latest --> unseen{Newer than mark and floor?}
    later --> unseen
    floor --> unseen
    unseen --> dot[Dot and bold on the topic row]
    unseen --> chip[N unread on section cards and index]
```

| Surface | Rule now |
| --- | --- |
| Topic row, forum and retro board | Unread when the latest activity is newer than both the later of the topic mark and the followed-topic marker, and the account's floor. The forum shows a dot before the title as well as bold. |
| Forum index chip and zone section cards | "N unread": the number of topics in the section's relay statistics that are unread by the rule above. Asked one section at a time once the relay has accepted sign-in. Falls back to posts since the last section visit when the statistics are unavailable. |
| Floor | One per account and browser, stored beside the marks. Set once to 14 days before the first load, never ahead of the device clock, moved to the present by "Mark all read". A signed-out reader's floor is the page load. |

The section visit mark is still recorded and now only feeds the fallback. A mark dropped beyond the 500 kept no longer makes old history unseen: the floor covers it. The per-section statistics are a snapshot, refreshed when the index is opened and when a newer post for that section arrives, so a count can trail live activity by one request. Read state remains per browser, except the followed-topic marker.

The relay's statistics list only posts that carry the topic marker. Older threads without it are topics on the board but are absent from the count, so a section card keeps the last-visit signal ("N since last visit") whenever no listed topic is unread and posts have arrived since the reader's last section visit or floor. A statistics request that times out or is refused as busy or rate-limited is repeated up to three times, three seconds apart; other refusals are final.
