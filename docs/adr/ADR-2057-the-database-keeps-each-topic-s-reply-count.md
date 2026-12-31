---
id: ADR-2057
title: The database keeps each topic's reply count
date: 2026-12-30
decision_status: accepted
implementation_status: complete
activation_status: live
supersedes: []
superseded_by: []
verified_commit: branch fix/section-stats-running-counts-2026-12-30, on e3957886
verified_paths: [crates/nostr-bbs-relay-worker/src/topic_counts.rs, crates/nostr-bbs-relay-worker/migrations/0022_topic_reply_counts.sql, crates/nostr-bbs-relay-worker/src/relay_do/section_stats.rs, crates/nostr-bbs-relay-worker/src/relay_do/section_stats_tests.rs, crates/nostr-bbs-relay-worker/src/lib.rs]
owner: jjohare
review_trigger: any statement that updates or REPLACEs a row of events; any change to what counts as a reply (section_stats is_reply); SECTION-STATS returning to the top of the relay's D1 query list
repo: nostr-rust-forum
domain: BASELINE-architecture.md
evidence_class: source+test+deployment+runtime
acceptance_boundary: Established by native tests running the relay's exact SQL, triggers included, against SQLite, and by one run of the schema, the migration file and the statements on a local D1 (wrangler 4.176.2) with results identical to SQLite. Live on dreamlab-ai.com since 2026-12-30 (kit 66e61b0b): 396 stored counts equalled an independent recount on the hosted D1. Not established - the saving over a full day.
---

# ADR-2057 — The database keeps each topic's reply count

## Context

`SECTION-STATS` (ADR-2038) counted every listed topic's replies again for each uncached answer, walking up to 1,000 rows
per topic. On the live relay this was 75% of D1 run time over 24 hours (567 runs, 307 s, about 102 of 121 million rows
read). The answer is memoised for 30 s in the Durable Object, which loses its memory when idle.

ADR-2038 rejected a trigger-kept table because of its backfill over every message and the risk to the write path, and a
snapshot in Durable Object storage because seven deletion paths, most outside the object, would each need a hook.

## Decision

1. **Table `topic_reply_counts (topic, channel, replies, expiring)`, kept by two triggers on `events`** (after insert,
   after delete, kind 42 only). They run in the transaction of the write, so every path is covered, inside the Durable
   Object or not, and a rolled-back write leaves the count alone.
2. **No backfill.** A topic has no row until it is first listed. One `INSERT … SELECT … ON CONFLICT DO NOTHING` then counts
   and stores it, so no write falls between the two. The triggers only `UPDATE` a row that exists.
3. **What time changes is not stored.** Replies with an `expiration` tag are held apart in `expiring`, and a topic that has
   any is counted live. So is a topic named by anything dated after the answer's `as_of`, since a stored count includes it.
4. **The caps stand.** A live count stops at 1,000 rows (`replies: null`) and at 20,000 rows per answer. A topic over the
   cap when first counted is stored as unknown and stays so until the table is next emptied. One that passes the cap later
   keeps its exact count. (Since 2026-12-31 the limits are those of ADR-2038's note of that date. A topic named by a post
   with many tags that is not written as the clients write it is stored as unknown in the same way.)
5. **`ensure_schema` creates it all in one batch and empties the table on each pass**, which corrects a figure left wrong by
   a hand edit. A failure is logged and does not count against the pass: without the table the relay counts live, as before,
   and looks for the table again after 10 minutes.
6. **Rows of `events` are only inserted and deleted.** An `UPDATE` of a post's tags, or an `INSERT OR REPLACE` (whose
   implicit delete fires no trigger), would bypass the count and must not be introduced.

Last activity is still found live: it is a walk that stops at the first reply.

## Consequences

- A known topic's count costs a few index entries whatever its size. Section answers cost one more, cheap, statement.
- Each kind-42 stored or removed costs one primary-key lookup and, for a topic already counted, one row written.
- After each relay deploy that changes the source, every section is counted once more as it is opened.
- A member can keep a topic on the live path with a reply that expires. The cost is then what every topic cost before.
- A deleted topic's row stays until the next schema pass. It is never read, since only listed topics are looked up.

**Rollback.** The previous relay ignores the table; the triggers keep running harmlessly. To remove them: drop
`trg_topic_reply_counts_ai`, `trg_topic_reply_counts_ad`, then the table, in that order.

## Verification

`cargo test -p nostr-bbs-relay-worker --lib -- section_stats schema_replay`:

- every existing `SECTION-STATS` test that reads an answer now takes it three ways (live, first count, stored) and requires
  them equal, including the 12 seeded sections checked against the clients' `classify_topics`;
- `stored_counts_follow_every_kind_of_write`: 240 random writes over 6 seeds (replies, future-dated and expiring replies,
  edits, sealed replies, replies filed in another channel, repeats, single deletions, purges by author, a reset), the
  stored answer compared with a live one after each;
- `a_stored_count_costs_the_same_whatever_the_topic_holds`: 50 topics cost the same SQLite steps with 10 replies each as
  with 400 (23,668), against 3,626,353 when first counted;
- a rolled-back delete, a missing table, growth past the cap, and the migration file being the statements the pass runs.
