//! The forum's topic model, shared by the modern forum and the BBS client so
//! both list the same topics and show the same posts.
//!
//! - [`board`]: a section channel as topics, newest activity first, with
//!   reply counts and last posters.
//! - [`thread`]: one topic's replies, edits and quotes, and the tags a reply
//!   or edit carries.
//! - [`landing`]: opening a topic at its newest (or a linked) post.
//! - [`pages`]: a topic as numbered pages of 25 posts, addressed by the
//!   relay's `TOPIC-PAGE` answer, and the cards one page shows.
//! - [`jump`]: resolving a link to one post to the topic that holds it.
//! - [`section_stats`]: the relay's one-frame topic stats for a section
//!   (ADR-2038) and how a board folds them in.

pub mod board;
pub mod jump;
pub mod landing;
pub mod pages;
pub mod section_stats;
pub mod thread;

pub use board::{
    board_events, board_order, classify_topics, first_paint_ready, latest_post, older_paging_armed,
    sealed_aliases, topic_title, unread_count, updated_accessible_name, updated_label,
    with_topic_stats, BoardInputs, FrozenBoard, TopicSummary, FIRST_PAINT_TIMEOUT_MS,
    FREEZE_CAP_MS, OWN_TOPIC_GRACE_SECS,
};
pub use jump::{channel_events_across, fallback, find_held, parent_of, topic_root_of, Fallback};
pub use landing::{history_settled, landing_target, post_anchor_id, Landing};
pub use pages::{
    clamp_page, counts_as_post, ordinal_range, page_cards, page_count, page_of_ordinal, page_ready,
    pager_items, place_live, scroll_target, selector_for, topic_page_frame, LivePlacement,
    PageCard, PagePost, PageSelector, PagerItem, PostKey, TopicPage, TopicPageState,
    POSTS_PER_PAGE, TOPIC_PAGE_TIMEOUT_MS, TOPIC_PAGE_UNKNOWN_NOTICE, TOPIC_PAGE_VERB,
    TOPIC_PAGE_VERSION,
};
pub use section_stats::{
    fold_section_stats, freeze_ready, SectionStats, SectionStatsState, TopicStat,
    SECTION_STATS_TIMEOUT_MS, SECTION_STATS_VERB,
};
pub use thread::{
    edit_tags, edit_target, edit_target_of, find_topic_root, first_line, latest_version,
    quoted_e_tag, root_e_tag, thread_events, thread_replies, topic_reply_tags, topic_root_tags,
    view_key, QuotedRef, ReplyView, EDIT_MARKER, QUOTE_MARKER,
};
