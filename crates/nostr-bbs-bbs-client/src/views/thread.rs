//! Board topic list + full threaded conversation view.
//!
//! Full parity with `nostr-bbs-forum-client`, on the SAME topic model
//! (client-core [`topics`](nostr_bbs_client_core::topics)):
//! - a board lists its TOPICS (kind-42 roots, from the channel window plus
//!   the section's root list), newest activity first, with the relay's
//!   exact reply count and last poster; a reply is never listed as a topic
//! - a thread shows one numbered page of 25 posts (the root is post #1),
//!   asked of the relay once per navigation and painted once, with a pager
//!   (`[<<] [<] Page 3 of 9 [>] [>>]`, keys `n p N P`); it opens at a linked
//!   post, a named page, the first unread post, else the last page
//!   ([`thread_pages`](crate::views::thread_pages))
//! - NIP-28 kind-42 topics/replies + NIP-22 kind-1111 comments
//! - End-to-end encrypted zones (ADR-2016/2017) via shared `ZoneKeyStore` / `ZoneWriter`
//! - Markdown rendering + on-theme phosphor `AsciiImg`, tap for the original picture
//! - NIP-25 kind-7 reactions (+ custom emoji + kind-5 undo)
//! - Author edits (`edit` marker), NIP-09 deletions, NIP-56 reports (kind-1984)
//! - Per-identity auto-saved drafts (`draft:v2:`), bookmarks, mute, read positions
//! - Image picker + clipboard image paste via NIP-98 Solid Pod PUT

use std::collections::HashMap;
use std::rc::Rc;

use leptos::prelude::*;
use nostr_bbs_client_core::auth::use_auth;
use nostr_bbs_client_core::relay::sign_in::SignIn;
use nostr_bbs_client_core::relay::{not_done, unless_kept, RelayConnection};
use nostr_bbs_client_core::stores::channels::OwnReply;
use nostr_bbs_client_core::stores::channels::{
    roots_key, topic_key, use_channel_store, ChannelStore,
};
use nostr_bbs_client_core::stores::custom_emoji::use_custom_emoji_store;
use nostr_bbs_client_core::stores::mute::use_mute_store;
use nostr_bbs_client_core::stores::profile_cache::try_use_profile_cache;
use nostr_bbs_client_core::stores::reactions::use_reaction_store;
use nostr_bbs_client_core::stores::thread_subs::use_thread_subs;
use nostr_bbs_client_core::stores::topic_read::{read_mark_for, use_topic_read};
use nostr_bbs_client_core::stores::unanswered::{asked, Waiting, WaitingFor};
#[cfg(target_arch = "wasm32")]
use nostr_bbs_client_core::stores::zones::media_target_for_section;
use nostr_bbs_client_core::stores::zones::{load_zones, resolve_zone_param};
use nostr_bbs_client_core::toast::{use_toasts, ToastVariant};
use nostr_bbs_client_core::topics::pages::{scroll_target, PageCard, PageSelector, TopicPageState};
use nostr_bbs_client_core::topics::section_stats::{fold_section_stats, freeze_ready};
use nostr_bbs_client_core::topics::{
    board_events, classify_topics, edit_tags, find_held, find_topic_root, first_paint_ready,
    latest_post, latest_version, post_anchor_id, sealed_aliases, topic_reply_tags, topic_root_tags,
    topic_title, updated_accessible_name, updated_label, with_topic_stats, BoardInputs,
    FrozenBoard, ReplyView, TopicSummary, FIRST_PAINT_TIMEOUT_MS, FREEZE_CAP_MS,
};
use nostr_bbs_client_core::utils::attachment::ACCEPT_IMAGES_ONLY;
use nostr_bbs_client_core::utils::lookup::{
    deadline_after_sign_in, deadline_for, key_state_memo, timeout_detail, zone_is_gated,
};
use nostr_bbs_client_core::utils::scroll_anchor;
use nostr_bbs_client_core::utils::sealed_attachment::{carries_key, name_sealed_links};
use nostr_bbs_client_core::utils::web_storage::Area;
use nostr_bbs_client_core::utils::{format_relative_time, set_timeout_once, shorten_pubkey};
use nostr_bbs_client_core::zone_crypto::store::{
    restored_envelope_of, try_use_zone_key_store, ZoneWriter,
};
use nostr_bbs_client_core::zone_crypto::{encryption_enabled, has_zk_tag};
use nostr_bbs_core::event::{NostrEvent, UnsignedEvent};

use crate::ascii_img::{extract_image_urls, is_protected_media, AsciiImg};
use crate::components::{AuthorChip, EmptyCard, KeyOffer, MarkdownBody};
use crate::config::BbsConfig;
use crate::router::{use_router, Route};
use crate::subs::{read_marker_ids, row_key, RowKey, RowSubs, SubsAnnouncer, SubsRowFrame};
use crate::views::bookmarks::{is_bookmarked, toggle_bookmark, BookmarkItem};
use crate::views::thread_pages::{
    address_after_answer, failure_text, focus_retry, last_page_target, needs_request,
    new_replies_label, open_selector, page_route, pager_key, reply_count, route_with_nav,
    AddressWrite, FocusRetry, Opened, Pager, PagerStep, PaintState, ThreadNav,
};

const BUILTIN_REACTIONS: &[&str] = &["👍", "❤️", "😂", "🔥", "🎉", "👀", "💯", "🙌"];

/// Id of the scrolling content pane (`shell.rs`): the BBS scrolls it, not
/// the window.
const MAIN_PANE_ID: &str = "bbs-main";

/// The text of a draft as it is stored.
fn draft_text(text: &str) -> String {
    name_sealed_links(text)
}

/// `text` as a box opened on its draft holds it, to tell whether two boxes
/// hold the same post.
fn same_post(text: &str) -> String {
    draft_text(text).trim().to_string()
}

/// The posts on their way to the relay, by member, section and text. It
/// outlives the box a post was sent from: a box opened on the same draft
/// meanwhile holds the text too, and must not send it a second time.
#[derive(Clone, Copy, Default)]
pub struct PostsWaiting(Waiting);

impl PostsWaiting {
    fn key(member: &str, scope: &str, text: &str) -> String {
        asked(&[member, scope, &same_post(text)])
    }

    /// Whether the text of this box is on its way. Tracked.
    fn on(self, member: &str, scope: &str, text: &str) -> bool {
        self.0.on(&Self::key(member, scope, text))
    }

    /// `None` when it is on its way already.
    fn start(self, member: &str, scope: &str, text: &str) -> Option<WaitingFor> {
        self.0.start(&Self::key(member, scope, text))
    }
}

/// What tells one post from another after silence: who writes, `tags` (the
/// section, the topic and the post quoted) and the text.
fn post_key(member: &str, tags: &[Vec<String>], text: &str) -> String {
    let tags = serde_json::json!(tags).to_string();
    asked(&[member, &tags, &same_post(text)])
}

thread_local! {
    /// The draft key and text of the last post the relay has accepted.
    static ACCEPTED: ArcRwSignal<Option<(String, String)>> = ArcRwSignal::new(None);
}

fn draft_key(pubkey: &str, scope: &str) -> String {
    format!("draft:v2:{pubkey}:{scope}")
}

/// Tell the boxes open on this draft that `sent` has been published.
fn note_accepted(pubkey: &str, scope: &str, sent: String) {
    ACCEPTED.with(|a| a.set(Some((draft_key(pubkey, scope), sent))));
}

fn load_draft(pubkey: Option<&str>, scope: &str) -> String {
    pubkey
        .and_then(|pk| Area::Local.get(&draft_key(pk, scope)))
        .unwrap_or_default()
}

/// Save the member's draft. An encrypted attachment is kept by name only: its
/// key belongs nowhere but in the encrypted message. No text, no quoted post.
fn save_draft(pubkey: Option<&str>, scope: &str, text: &str) {
    let Some(pk) = pubkey else {
        return;
    };
    let text = draft_text(text);
    if text.trim().is_empty() {
        Area::Local.remove(&draft_key(pk, scope));
        Area::Local.remove(&quote_key(pk, scope));
    } else {
        Area::Local.set(&draft_key(pk, scope), &text);
    }
}

/// A post that a reply quotes: its id and author.
type Quote = (String, String);

/// A section has one draft, so one quoted post is kept beside it: with the topic
/// it is for and a digest of the text. It counts for that topic and text only.
fn quote_key(pubkey: &str, scope: &str) -> String {
    format!("draft-quote:v1:{pubkey}:{scope}")
}

fn text_digest(text: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(same_post(text).as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// The post that the draft `text` quotes in `topic`.
fn load_quote(pubkey: &str, scope: &str, topic: &str, text: &str) -> Option<Quote> {
    let (for_topic, digest, quote): (String, String, Quote) =
        Area::Local.get_json(&quote_key(pubkey, scope))?;
    (for_topic == topic && digest == text_digest(text)).then_some(quote)
}

fn save_quote(pubkey: &str, scope: &str, topic: &str, text: &str, quote: Option<&Quote>) {
    let key = quote_key(pubkey, scope);
    match quote.filter(|_| !same_post(text).is_empty()) {
        Some(quote) => {
            Area::Local.set_json(&key, &(topic, text_digest(text), quote));
        }
        None => Area::Local.remove(&key),
    }
}

/// What a reply box holds: its text and the post it quotes.
#[derive(Clone, Debug, PartialEq)]
struct Reply {
    text: String,
    quote: Option<Quote>,
}

/// Keep the quoted post with the draft of `now`, and return what the box is to
/// hold. `before` is what it held; `None` when its topic has just become known.
/// Then, if it still holds the draft it was `opened` on, it quotes what that
/// draft quoted, unless the member has chosen a post already.
fn keep_quote(
    (pubkey, scope, topic): (&str, &str, &str),
    opened: &str,
    before: Option<&Reply>,
    mut now: Reply,
) -> Reply {
    match before {
        None if now.quote.is_none() && now.text == opened => {
            now.quote = load_quote(pubkey, scope, topic, opened);
        }
        Some(before) if *before == now => {}
        _ => save_quote(pubkey, scope, topic, &now.text, now.quote.as_ref()),
    }
    now
}

pub(crate) fn snippet(content: &str, max: usize) -> String {
    let content = name_sealed_links(content);
    let line = content
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("(no text)");
    let mut out = String::new();
    for (i, ch) in line.chars().enumerate() {
        if i >= max {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

/// What a board without rows says.
#[derive(Clone, Debug, PartialEq, Eq)]
struct BoardCard {
    title: &'static str,
    body: &'static str,
    /// Offer to ask the relay again.
    retry: bool,
}

/// What a board without rows has observed.
#[derive(Clone, Copy, Debug, Default)]
struct BoardWait {
    /// Topics are here but held back for the first paint.
    held: bool,
    /// The relay's answer for this board counts and is complete.
    settled: bool,
    /// The wait has outlasted `LOOKUP_DEADLINE_MS`.
    deadline_passed: bool,
    /// The zone withholds content from anonymous readers.
    gated: bool,
    /// A member is signed in.
    signed_in: bool,
}

/// The card for a board without rows. "Empty" is only said on the relay's
/// answer; a wait that outlasts the deadline says why and offers a retry.
/// `sign_in` is the relay sign-in's own explanation, if it has one.
fn board_card(wait: BoardWait, sign_in: Option<&'static str>) -> BoardCard {
    let out_of_time = !wait.held && !wait.settled && wait.deadline_passed;
    if out_of_time && wait.gated && !wait.signed_in {
        BoardCard {
            title: "Members only",
            body: "Sign in to read this board.",
            retry: false,
        }
    } else if out_of_time {
        BoardCard {
            title: "Topics unavailable",
            body: timeout_detail(
                wait.gated,
                sign_in,
                "This board's topics did not finish loading. Check your connection and try again.",
            ),
            retry: true,
        }
    } else if wait.held || !wait.settled {
        BoardCard {
            title: "Loading topics…",
            body: "Fetching this board's topics (and zone keys if encrypted) from the relay.",
            retry: false,
        }
    } else if wait.signed_in {
        BoardCard {
            title: "Board is empty",
            body: "No topics in this board yet. Tap '+ New Topic' to start the conversation.",
            retry: false,
        }
    } else {
        BoardCard {
            title: "Board is empty",
            body: "No topics loaded yet. If this is a gated zone, sign in to read and post.",
            retry: false,
        }
    }
}

/// [`board_card`] as it changes. The wait has the lookup deadline
/// (`LOOKUP_DEADLINE_MS`), afresh for each `attempt` and, in a `gated` zone,
/// from when the relay accepts the sign-in.
fn board_card_memo(
    held: impl Fn() -> bool + Send + Sync + 'static,
    settled: impl Fn() -> bool + Send + Sync + 'static,
    session: impl Fn() -> (bool, bool) + Send + Sync + 'static,
    gated: bool,
    attempt: RwSignal<u32>,
    sign_in: RwSignal<SignIn>,
) -> Memo<BoardCard> {
    let deadline = deadline_after_sign_in(move || attempt.get(), move || gated, sign_in);
    Memo::new(move |_| {
        let (signed_in, extension) = session();
        board_card(
            BoardWait {
                held: held(),
                settled: settled(),
                deadline_passed: deadline.try_get().unwrap_or(false),
                gated,
                signed_in,
            },
            sign_in.get().page_reason(extension),
        )
    })
}

/// "N reply" / "N replies".
fn replies_label(n: u32) -> String {
    format!("{n} repl{}", if n == 1 { "y" } else { "ies" })
}

/// The content pane, for scroll anchoring and the scroll after paint.
fn main_pane() -> Option<web_sys::HtmlElement> {
    use wasm_bindgen::JsCast;
    web_sys::window()?
        .document()?
        .get_element_by_id(MAIN_PANE_ID)?
        .dyn_into::<web_sys::HtmlElement>()
        .ok()
}

/// Page `key`'s list one step (`older`, else newer) keeping the reader's
/// place: the row on screen before the page lands is where it is after.
/// Called from click handlers, which have no reactive owner: the store is
/// passed in, never looked up from context here.
fn page_keeping_place(
    store: ChannelStore,
    relay: &RelayConnection,
    key: &str,
    needles: Vec<String>,
    gated: bool,
    older: bool,
) {
    let anchor: Rc<std::cell::RefCell<Option<scroll_anchor::Anchor>>> = Rc::default();
    let before = {
        let anchor = anchor.clone();
        Rc::new(move || {
            let pane = main_pane();
            *anchor.borrow_mut() = scroll_anchor::capture(pane.as_deref());
        }) as Rc<dyn Fn()>
    };
    let after = Rc::new(move || {
        if let Some(a) = anchor.borrow_mut().take() {
            scroll_anchor::restore(a, main_pane());
        }
    }) as Rc<dyn Fn()>;
    if older {
        store.load_older(relay, key, needles, gated, before, after);
    } else {
        store.load_newer(relay, key, needles, gated, before, after);
    }
}

/// Board topic list (`#/z/<zone>/b/<channel_id>`): the section's topics,
/// newest activity first, as the forum's section page lists them.
#[component]
pub fn BoardView(zone: String, channel_id: String) -> impl IntoView {
    let router = use_router();
    let relay = expect_context::<RelayConnection>();
    let channels = use_channel_store();
    let auth = use_auth();
    let zk_store = try_use_zone_key_store();
    let enc_gate = encryption_enabled();

    let zones = load_zones();
    let resolved_zone = resolve_zone_param(&zone, &zones).cloned();
    let zone_name = resolved_zone
        .as_ref()
        .map(|z| z.label())
        .unwrap_or_else(|| zone.clone());
    let zone_id = resolved_zone
        .as_ref()
        .map(|z| z.id.clone())
        .unwrap_or_else(|| zone.clone());
    let is_enc = enc_gate && resolved_zone.as_ref().is_some_and(|z| z.encrypted);
    // A gated zone withholds history until AUTH: only the authenticated
    // answer counts (`SyncReceipt::settles`).
    let gated = zone_is_gated(&zone, &zones);
    let cid = StoredValue::new(channel_id.clone());
    // Counts the visits' attempts: "Try again" starts the next one, with a
    // deadline of its own.
    let attempt = RwSignal::new(0u32);
    let sign_in = relay.sign_in();
    let relay_retry = StoredValue::new(relay.clone());
    let try_again = move || {
        let id = cid.get_value();
        channels.rearm_topic_roots(&id);
        channels.rearm_section_stats(&id);
        relay_retry.with_value(RelayConnection::retry_page);
        attempt.update(|n| *n += 1);
        // The button goes while the board loads again: keep the keyboard's
        // place in the board.
        if let Some(pane) = main_pane() {
            let _ = pane.focus();
        }
    };

    // The channel's history, then (once that answer counts) its first page
    // for paging and the section's root list: every topic, dormant ones
    // included, without paging the channel. Asked before AUTH in a gated
    // zone the root list came back empty and was never asked again.
    {
        let relay = relay.clone();
        // A new visit may ask a root list that failed earlier again at
        // once (its backoff otherwise holds).
        channels.rearm_topic_roots(&cid.get_value());
        channels.rearm_section_stats(&cid.get_value());
        Effect::new(move |_| {
            attempt.track();
            let cid = cid.get_value();
            channels.ensure_subscribed(&relay, &cid);
            // The root list goes out alongside the history REQ (once AUTH
            // is done in a gated zone, where only that answer counts), not
            // after its answer: one round trip less before first paint.
            if !gated || relay.authenticated().get() {
                channels.request_topic_roots(&relay, &cid, gated);
                // ADR-2038: the section's topic stats, in the same round
                // trip and under the same AUTH rule.
                channels.request_section_stats(&relay, &cid);
            }
            if channels.history_receipt(&cid).settles(gated) {
                channels.settle_first_page(&cid, gated);
            }
        });
    }

    // Topics: the roots among the window and the root list, replies folded
    // in (client-core, as the forum's section page). A Memo, so the list is
    // classified once per store change.
    let classified = Memo::new(move |_| {
        let cid = cid.get_value();
        channels.channel_messages.with(|m| {
            let window = m.get(&cid).map(Vec::as_slice).unwrap_or(&[]);
            let roots = m.get(&roots_key(&cid)).map(Vec::as_slice).unwrap_or(&[]);
            classify_topics(&cid, &board_events(window, roots))
        })
    });
    // ADR-2038: the relay's section stats give every marked topic its true
    // last activity and reply count in one answer. Folded into the structure
    // the board orders by (the per-topic stats below never are).
    let section_stats = Memo::new(move |_| channels.section_stats(&cid.get_value()));
    let section_stats_settled =
        Memo::new(move |_| channels.section_stats_settled(&cid.get_value()));
    let structured =
        Memo::new(move |_| fold_section_stats(classified.get(), section_stats.get().as_deref()));
    // The window holds a fraction of a long topic: the relay's exact reply
    // total and newest reply where they are in.
    let topics = Memo::new(move |_| {
        with_topic_stats(structured.get(), |t| {
            (
                channels.total_for(&topic_key(&t.id)),
                channels.topic_latest(&t.id),
            )
        })
    });
    {
        let relay = relay.clone();
        Effect::new(move |_| {
            let cid = cid.get_value();
            // Once the section stats have answered or failed, and only for
            // figures they do not carry (all of them when they failed).
            if !channels.history_receipt(&cid).settles(gated) || !section_stats_settled.get() {
                return;
            }
            let stats = section_stats.get();
            let ids: Vec<String> = topics.with(|ts| {
                ts.iter()
                    .filter(|t| stats.as_ref().is_none_or(|s| s.needs_pump(&t.id)))
                    .map(|t| t.id.clone())
                    .collect()
            });
            channels.request_topic_stats(&relay, &cid, &ids, gated);
        });
    }

    let settled = Memo::new(move |_| {
        let cid = cid.get_value();
        channels.history_receipt(&cid).settles(gated)
            && (channels.topic_roots_answered(&cid) || channels.topic_roots_failed(&cid))
    });
    let is_authed = auth.is_authenticated();
    let card = board_card_memo(
        move || !topics.try_with(Vec::is_empty).unwrap_or(true),
        move || settled.try_get().unwrap_or(false),
        move || (is_authed.get(), auth.get().is_nip07),
        gated,
        attempt,
        sign_in,
    );

    // First paint: once topics are found the board waits (on its "Loading
    // topics" card) for its history window's settled answer, its root list
    // and its section stats (ADR-2038; each answered or failed), or
    // FIRST_PAINT_TIMEOUT_MS, so dormant topics do not land under the reader;
    // the section stats never hold the paint past that same timeout. The
    // per-topic stats are not waited for. A store that already holds all
    // three paints at once.
    let hold_expired = RwSignal::new(false);
    {
        let armed = StoredValue::new(false);
        // Armed once there is something to wait on: topics found, or the
        // window answered (an empty board with a refused root list still
        // paints, rather than "Loading topics…" for ever).
        Effect::new(move |_| {
            let started = !topics.with(Vec::is_empty)
                || channels.history_receipt(&cid.get_value()).settles(gated);
            if !started || armed.get_value() {
                return;
            }
            armed.set_value(true);
            set_timeout_once(
                move || {
                    let _ = hold_expired.try_set(true);
                },
                FIRST_PAINT_TIMEOUT_MS,
            );
        });
    }
    // Latched: once painted, the board stays painted.
    let painted = Memo::new(move |prev: Option<&bool>| {
        let cid = cid.get_value();
        prev.copied().unwrap_or(false)
            || first_paint_ready(
                channels.history_receipt(&cid).settles(gated),
                channels.topic_roots_answered(&cid) || channels.topic_roots_failed(&cid),
                section_stats_settled.get(),
                hold_expired.get(),
            )
    });
    // Sealed envelopes and their originals in this board's lists: a sealed
    // root opens under its original id, and swaps in place.
    let sealed_pairs = Memo::new(move |_| {
        let cid = cid.get_value();
        let roots = roots_key(&cid);
        channels.channel_messages.with(|m| {
            let mut pairs = Vec::new();
            for key in [&cid, &roots] {
                if let Some(events) = m.get(key) {
                    pairs.extend(sealed_aliases(events));
                }
            }
            pairs
        })
    });

    // Display order (`FrozenBoard`): provisional while the board loads, in
    // the true order from structure and the section stats (the window's
    // activity, the relay's per-section answer, then root creation; the
    // per-topic stats never enter it), then frozen once, for the visit, when
    // the window has settled and the root list and the section stats have
    // each answered or failed (or FREEZE_CAP_MS after rows first show).
    // After that no row moves; "↻ N updated" offers real activity newer than
    // the freeze, and a row that arrived late below a row of lower known
    // activity. Leaving the board
    // and coming back starts afresh. Every input is a Memo, so the board
    // does not re-run on other channels' traffic.
    let order = RwSignal::new(Vec::<String>::new());
    // A row still shown whose topic left the lists (evicted from the
    // window, kept in place by the board) keeps its last known figures.
    let by_id = Memo::new(move |prev: Option<&HashMap<String, TopicSummary>>| {
        let mut map = topics.with(|ts| {
            ts.iter()
                .map(|t| (t.id.clone(), t.clone()))
                .collect::<HashMap<_, _>>()
        });
        if let Some(prev) = prev {
            order.with(|shown| {
                for id in shown {
                    if !map.contains_key(id) {
                        if let Some(t) = prev.get(id) {
                            map.insert(id.clone(), t.clone());
                        }
                    }
                }
            });
        }
        map
    });
    // The window counts once it has its settled answer and still holds the
    // channel's newest messages.
    let window_settled = Memo::new(move |_| {
        let cid = cid.get_value();
        channels.history_receipt(&cid).settles(gated)
            && channels.history_cursor(&cid).newer_from.is_none()
    });
    let roots_settled = Memo::new(move |_| {
        let cid = cid.get_value();
        channels.topic_roots_answered(&cid) || channels.topic_roots_failed(&cid)
    });
    // The freeze cap: FREEZE_CAP_MS after the board first shows rows.
    let cap_expired = RwSignal::new(false);
    {
        let armed = StoredValue::new(false);
        Effect::new(move |_| {
            let showing = painted.get() && !topics.with(Vec::is_empty);
            if !showing || armed.get_value() {
                return;
            }
            armed.set_value(true);
            set_timeout_once(
                move || {
                    let _ = cap_expired.try_set(true);
                },
                FREEZE_CAP_MS,
            );
        });
    }
    let ready_to_freeze = Memo::new(move |_| {
        freeze_ready(
            window_settled.get(),
            roots_settled.get(),
            section_stats_settled.get(),
            cap_expired.get(),
        )
    });
    // The newest activity known: every topic's (stats included) and the
    // window's newest message (an edit can come back as a newest reply).
    let newest_known = Memo::new(move |_| {
        let cid = cid.get_value();
        let topics_newest = topics.with(|ts| ts.iter().map(|t| t.last_activity).max().unwrap_or(0));
        let window_newest = channels
            .channel_messages
            .with(|m| m.get(&cid).and_then(|evs| latest_post(evs)))
            .map_or(0, |(_, ts)| ts);
        topics_newest.max(window_newest)
    });
    let me = auth.pubkey();
    // The store's deletion decision for a row, from its last known author
    // (a sealed original's author matters).
    let is_deleted = move |id: &str| {
        let author = by_id.with_untracked(|m| m.get(id).map(|t| t.pubkey.clone()));
        channels.deletion_honoured(zk_store, id, author.as_deref().unwrap_or(""))
    };
    let board = StoredValue::new(FrozenBoard::new());
    Effect::new(move |_| {
        let shown = painted.get();
        let ready = ready_to_freeze.get();
        let newest = newest_known.get();
        let me_now = me.get();
        let now_secs = (js_sys::Date::now() / 1000.0) as u64;
        let stats = section_stats.get();
        let baseline_settled = window_settled.get() || stats.is_some();
        let known = |id: &str| stats.as_ref().is_some_and(|s| s.activity_known(id));
        let next = structured.with(|structure| {
            board.try_update_value(|b| {
                sealed_pairs.with(|pairs| b.note_aliases(pairs.iter().cloned()));
                // An original opened as it arrived never had its envelope in
                // a list: the zone cache knows the pair.
                b.note_aliases(structure.iter().filter_map(|t| {
                    restored_envelope_of(zk_store, &t.id).map(|env| (env, t.id.clone()))
                }));
                b.update(
                    structure,
                    &BoardInputs {
                        me: me_now.as_deref(),
                        ready_to_freeze: ready,
                        newest_known: newest,
                        now_secs,
                        deleted: &is_deleted,
                        baseline_settled,
                        activity_known: &known,
                    },
                );
                // Rows show once the board has painted (its loading card
                // until then).
                if shown {
                    b.shown().to_vec()
                } else {
                    Vec::new()
                }
            })
        });
        if let Some(next) = next {
            if order.with_untracked(|current| *current != next) {
                order.set(next);
            }
        }
    });
    let updated = Memo::new(move |_| {
        order.track();
        let me = me.get();
        topics.with(|sorted| {
            board
                .try_with_value(|b| b.updated(sorted, me.as_deref()))
                .unwrap_or(0)
        })
    });
    // Older history adds topics only while the root list is incomplete.
    let can_load_older = Memo::new(move |_| {
        let cid = cid.get_value();
        !channels.topic_roots_complete(&cid)
            && channels.history_cursor(&cid).next_request().is_some()
    });
    let loading_older = Memo::new(move |_| channels.history_cursor(&cid.get_value()).loading);

    let show_new_topic = RwSignal::new(false);
    // The rows' subscribe toggle (and its live region); read-only towards
    // the board: it never touches `order` or the frozen board.
    let row_subs = RowSubs::new();
    // Render closures here read page-owned values with `try_*`: Leptos 0.7
    // drops a page's nested render effects a task hop after the router has
    // disposed the page, and a store write in between (the next page's
    // first effects, for the same channel) re-runs them; `get` then panics
    // (the forum's `history_loader::read_cursor` has the details).
    let channel_name = move || {
        let id = cid.try_get_value().unwrap_or_default();
        channels
            .channels
            .with(|cs| cs.iter().find(|c| c.id == id).map(|c| c.name.clone()))
            .unwrap_or_else(|| shorten_pubkey(&id))
    };
    let zone_back = zone.clone();
    let zone_rows = StoredValue::new(zone.clone());
    let relay_older = relay.clone();

    view! {
        <div class="tui-container">
            <div class="tui-crumb">
                <button
                    type="button"
                    class="bbs-btn bbs-btn-ghost bbs-btn-sm"
                    on:click=move |_| router.go(Route::Zone { slug: zone_back.clone() })
                >"← " {zone_name.clone()}</button>
                <span>"/"</span>
                <strong>"# " {channel_name}</strong>
            </div>

            <div class="tui-page-head">
                <div>
                    <h1 class="tui-page-title">"# " {channel_name}</h1>
                    {is_enc.then(|| {
                        let zid = zone_id.clone();
                        move || {
                            let has_key = zk_store
                                .map(|s| s.latest_tracked(&zid).is_some())
                                .unwrap_or(false);
                            view! {
                                <span class=if has_key { "bbs-badge bbs-badge-ok" } else { "bbs-badge bbs-badge-warn" }>
                                    {if has_key { "🔒 E2E Encrypted · Unlocked" } else { "🔒 E2E Encrypted · Waiting for Key" }}
                                </span>
                            }
                        }
                    })}
                </div>
                <div class="tui-actions">
                    // Always laid out, hidden at zero: its appearing never
                    // moves the list below.
                    <button
                        type="button"
                        class="bbs-btn bbs-btn-ghost bbs-btn-sm bbs-updated-btn"
                        class:bbs-hidden-keep-space=move || updated.try_get().unwrap_or(0) == 0
                        disabled=move || updated.try_get().unwrap_or(0) == 0
                        aria-label=move || updated_accessible_name(updated.try_get().unwrap_or(0))
                        title="Re-sort by latest activity"
                        on:click=move |_| {
                            let newest = newest_known.get_untracked();
                            let now_secs = (js_sys::Date::now() / 1000.0) as u64;
                            let Some(shown) = topics
                                .try_with_untracked(|sorted| {
                                    board.try_update_value(|b| {
                                        b.repaint(sorted, newest, now_secs, &is_deleted);
                                        b.shown().to_vec()
                                    })
                                })
                                .flatten()
                            else {
                                return;
                            };
                            order.set(shown);
                        }
                    >
                        {move || updated_label(updated.try_get().unwrap_or(0))}
                    </button>
                    <button
                        type="button"
                        class="bbs-btn bbs-btn-primary"
                        on:click=move |_| show_new_topic.update(|v| *v = !*v)
                    >
                        {move || if show_new_topic.try_get().unwrap_or(false) { "× Close Composer" } else { "+ New Topic" }}
                    </button>
                </div>
            </div>

            <Show when=move || show_new_topic.try_get().unwrap_or(false) fallback=|| ()>
                <PostComposer
                    channel_id=cid.get_value()
                    topic=None
                    reply_to=RwSignal::new(None)
                    placeholder="Start a new topic (Markdown supported · paste or attach images)…"
                    on_sent=Callback::new(move |_| show_new_topic.set(false))
                />
            </Show>

            {move || {
                if !order.try_with(Vec::is_empty).unwrap_or(false) {
                    return ().into_any();
                }
                let Some(card) = card.try_get() else {
                    return ().into_any();
                };
                view! {
                    <EmptyCard title=card.title body=card.body />
                    {card.retry.then(|| view! {
                        <button
                            type="button"
                            class="bbs-btn bbs-btn-primary"
                            on:click=move |_| try_again()
                        >"[ Try again ]"</button>
                    })}
                }.into_any()
            }}

            <SubsAnnouncer subs=row_subs />
            <div class="tui-stack">
                // Keyed by topic id alone: a stats answer or a decrypted
                // title updates a row in place, it never rebuilds it.
                <For
                    each=move || order.try_get().unwrap_or_default()
                    key=|id| id.clone()
                    children=move |id: String| {
                        view! {
                            <TopicRow
                                id=id
                                topics=by_id
                                zone=zone_rows.try_get_value().unwrap_or_default()
                                channel_id=cid.try_get_value().unwrap_or_default()
                                encrypted=is_enc
                                subs=row_subs
                            />
                        }
                    }
                />
            </div>

            <Show when=move || can_load_older.try_get().unwrap_or(false) fallback=|| ()>
                {
                    let relay = relay_older.clone();
                    view! {
                        <button
                            type="button"
                            class="bbs-btn bbs-btn-sm"
                            disabled=move || loading_older.try_get().unwrap_or(true)
                            on:click=move |_| {
                                let Some(cid) = cid.try_get_value() else {
                                    return;
                                };
                                page_keeping_place(channels, &relay, &cid, vec![cid.clone()], gated, true);
                            }
                        >
                            {move || if loading_older.try_get().unwrap_or(false) { "… Loading" } else { "▼ Load older topics" }}
                        </button>
                    }
                }
            </Show>
        </div>
    }
}

/// One topic row: the title (with NEW) on a line of its own, then the reply
/// count, the most recent poster, the starter when someone else spoke last,
/// and the time of the latest activity. The lock and the subscribe toggle
/// stack in a narrow left gutter.
///
/// The row reads its topic from `topics` by id and each field through its
/// own memo, so late fields update in place. Every line has a fixed height
/// (`bbs.css`, `.bbs-topic-*`), so they never change the row's height.
#[component]
fn TopicRow(
    id: String,
    topics: Memo<HashMap<String, TopicSummary>>,
    zone: String,
    channel_id: String,
    encrypted: bool,
    /// The board's subscribe toggle: `[ ]`/`[*]` beside the card, a swipe on
    /// touch, `s` on the focused card.
    subs: RowSubs,
) -> impl IntoView {
    let router = use_router();
    let root_id = id.clone();
    let anchor_id = id.clone();
    let frame_root = id.clone();
    let frame_channel = channel_id.clone();
    let key_ids = StoredValue::new((id.clone(), channel_id.clone()));
    // A topic briefly missing from the map (the row is about to go) keeps
    // showing what it showed.
    let topic = Memo::new(move |prev: Option<&Option<TopicSummary>>| {
        topics
            .try_with(|m| m.get(&id).cloned())
            .flatten()
            .or_else(|| prev.cloned().flatten())
    });
    let field = move |f: fn(&TopicSummary) -> String| {
        Memo::new(move |_| {
            topic
                .try_with(|t| t.as_ref().map(f))
                .flatten()
                .unwrap_or_default()
        })
    };
    let title = field(|t| topic_title(&t.content));
    let last_pk = field(|t| t.last_pubkey.clone());
    let author_pk = field(|t| t.pubkey.clone());
    let replies = field(|t| replies_label(t.reply_count));
    let activity = field(|t| format_relative_time(t.last_activity));
    let started_by_other = Memo::new(move |_| {
        topic
            .try_with(|t| {
                t.as_ref()
                    .is_some_and(|t| t.reply_count > 0 && t.last_pubkey != t.pubkey)
            })
            .unwrap_or(false)
    });
    let topic_read = use_topic_read();
    let row_subs = nostr_bbs_client_core::stores::thread_subs::try_use_thread_subs();
    let is_unread = Memo::new(move |_| {
        topic
            .try_with(|t| {
                t.as_ref().is_some_and(|t| {
                    nostr_bbs_client_core::stores::topic_read::topic_unseen(
                        row_subs.as_ref(),
                        &topic_read,
                        &t.id,
                        t.last_activity,
                    )
                })
            })
            .unwrap_or(false)
    });
    let open = StoredValue::new(Route::Thread {
        zone,
        channel_id,
        root_id,
        focus: None,
        page: None,
    });
    view! {
        <SubsRowFrame subs=subs root=frame_root channel=frame_channel>
        <div
            class="tui-card tui-card-interactive tui-stack bbs-topic-row"
            class:bbs-topic-locked=encrypted
            role="button"
            tabindex="0"
            data-anchor-id=anchor_id
            on:click=move |_| {
                if let Some(r) = open.try_get_value() {
                    router.go(r);
                }
            }
            on:keydown=move |ev| {
                let modified = ev.ctrl_key() || ev.meta_key() || ev.alt_key();
                match row_key(&ev.key(), modified, ev.repeat()) {
                    Some(RowKey::Open) => {
                        ev.prevent_default();
                        if let Some(r) = open.try_get_value() {
                            router.go(r);
                        }
                    }
                    Some(RowKey::ToggleSubscription) if subs.available() => {
                        ev.prevent_default();
                        if let Some((root, channel)) = key_ids.try_get_value() {
                            subs.toggle(&root, &channel, true);
                        }
                    }
                    _ => {}
                }
            }
        >
            // The lock sits in the left gutter, above the subscribe toggle
            // (`SubsRowFrame`), so the title has the whole first line.
            {encrypted.then(|| view! { <span class="bbs-topic-lock" aria-label="Encrypted">"🔒"</span> })}
            <div class="tui-row bbs-topic-title-row">
                {move || is_unread.try_get().unwrap_or(false).then(|| view! { <span class="bbs-badge bbs-badge-accent">"NEW"</span> })}
                // The whole title on hover: one line on a desktop
                // ellipsises it.
                <strong
                    class="bbs-topic-title"
                    class:bbs-topic-unseen=move || is_unread.get()
                    title=move || title.try_get().unwrap_or_default()
                >
                    {move || title.try_get().unwrap_or_default()}
                </strong>
            </div>
            <div class="tui-row-between bbs-topic-meta" style="font-size:0.8rem">
                <span class="bbs-badge bbs-topic-replies">{move || replies.try_get().unwrap_or_default()}</span>
                <div class="tui-row bbs-topic-people">
                    <span class="tui-muted">"last by"</span>
                    {move || view! { <AuthorChip pubkey=last_pk.try_get().unwrap_or_default() /> }}
                    {move || started_by_other.try_get().unwrap_or(false).then(|| view! {
                        <span class="tui-muted">"· started by"</span>
                        <AuthorChip pubkey=author_pk.try_get().unwrap_or_default() />
                    })}
                </div>
                <span class="tui-muted bbs-topic-time">{move || activity.try_get().unwrap_or_default()}</span>
            </div>
        </div>
        </SubsRowFrame>
    }
}

/// DOM id of the thread container (the `data-topic-page` hook).
const THREAD_ID: &str = "bbs-thread";

/// Scroll a freshly painted page once: to post `target` (centred, and
/// outlined once when `flash`, a linked post), else the content pane to its
/// top, where the page's top pager sits.
fn scroll_after_paint(target: Option<&str>, flash: bool) {
    let Some(doc) = web_sys::window().and_then(|w| w.document()) else {
        return;
    };
    let el = target.and_then(|t| doc.get_element_by_id(&post_anchor_id(t)));
    let Some(el) = el else {
        if let Some(pane) = main_pane() {
            pane.set_scroll_top(0);
        }
        return;
    };
    let opts = web_sys::ScrollIntoViewOptions::new();
    opts.set_block(web_sys::ScrollLogicalPosition::Center);
    el.scroll_into_view_with_scroll_into_view_options(&opts);
    if flash {
        let cl = el.class_list();
        let _ = cl.add_1("bbs-post-focus");
        set_timeout_once(
            move || {
                let _ = cl.remove_1("bbs-post-focus");
            },
            2_500,
        );
    }
}

/// What else on the screen may own a key press, captured while the thread
/// view is set up: a key handler has no reactive owner to look contexts up
/// from.
#[derive(Clone, Copy)]
struct KeyOwners {
    prefs: Option<crate::prefs::BbsPrefs>,
    search: Option<crate::shell::SearchPaletteState>,
    subs_panel: Option<nostr_bbs_client_core::stores::subs_panel::SubsPanel>,
}

impl KeyOwners {
    /// The contexts, from the current owner.
    fn capture() -> Self {
        Self {
            prefs: use_context(),
            search: use_context(),
            subs_panel: use_context(),
        }
    }

    /// Whether a key press belongs to something else: a focused text
    /// control, the command bar or search, or the phone's subscriptions
    /// drawer. The shell's global keys yield to the same things.
    fn elsewhere(self) -> bool {
        let cmd_open = self
            .prefs
            .is_some_and(|p| p.cmd_open.try_get_untracked().unwrap_or(false));
        let search_open = self
            .search
            .is_some_and(|s| s.open.try_get_untracked().unwrap_or(false));
        let drawer = self
            .subs_panel
            .is_some_and(|p| p.is_mobile() && p.is_open());
        if cmd_open || search_open || drawer {
            return true;
        }
        web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.active_element())
            .is_some_and(|el| {
                let tag = el.tag_name();
                ["input", "textarea", "select"]
                    .iter()
                    .any(|t| tag.eq_ignore_ascii_case(t))
            })
    }
}

/// Threaded conversation view (`#/z/<zone>/b/<channel_id>/t/<root_id>`,
/// `?page=N` for a page, `…/p/<focus>` for a linked post): one numbered
/// page of the topic, 25 posts, the root being post #1 on page 1.
///
/// The page is asked for once per navigation (client-core
/// `ChannelStore::open_topic_page`) and paints once: the root, the page's
/// body, its reactions and its decryptions are all in. With no page named
/// it opens at the reader's first unread post, else on the last page, and
/// the address then names the page shown, so Back and reload return to it.
/// It scrolls once after paint, to a linked post or the first unread one.
/// Live replies join only the last page; elsewhere a marker offers them.
#[component]
pub fn ThreadView(zone: String, channel_id: String, root_id: String) -> impl IntoView {
    let router = use_router();
    let relay = expect_context::<RelayConnection>();
    let channels = use_channel_store();
    let mute = use_mute_store();
    let auth = use_auth();
    let toasts = use_toasts();
    let topic_read = use_topic_read();
    let thread_subs = use_thread_subs();
    let zk_store = try_use_zone_key_store();

    let zones = load_zones();
    let resolved_zone = resolve_zone_param(&zone, &zones).cloned();
    let is_enc = encryption_enabled() && resolved_zone.as_ref().is_some_and(|z| z.encrypted);
    let gated = zone_is_gated(&zone, &zones);
    let cid = StoredValue::new(channel_id.clone());
    // The id the page is opened, read and closed under: the route's.
    let root_key = StoredValue::new(root_id.to_lowercase());

    {
        let relay = relay.clone();
        Effect::new(move |_| channels.ensure_subscribed(&relay, &cid.get_value()));
    }

    // Where the route points inside this topic. A route of another screen
    // (the view is about to go) keeps the last value, so it never opens a
    // page.
    let nav = Memo::new(move |prev: Option<&ThreadNav>| {
        let root = root_key.try_get_value().unwrap_or_default();
        router
            .route
            .with(|r| ThreadNav::of(r, &root))
            .or_else(|| prev.cloned())
            .unwrap_or_default()
    });

    // The root, from the channel's window, the section's root list or the
    // page itself (page 1 lists it). Once seen it is kept: a later page's
    // body does not carry it, and replies and edits are tagged with it.
    let pinned_root = StoredValue::new(None::<NostrEvent>);
    let topic_root = Signal::derive(move || {
        let want = root_key.try_get_value().unwrap_or_default();
        let cid = cid.try_get_value().unwrap_or_default();
        let found = channels.channel_messages.with(|m| {
            [cid.clone(), roots_key(&cid), topic_key(&want)]
                .iter()
                .find_map(|key| {
                    m.get(key).and_then(|evs| {
                        find_topic_root(evs, &cid, |id| id.eq_ignore_ascii_case(&want))
                    })
                })
        });
        match found {
            Some(root) => {
                let _ = pinned_root.try_set_value(Some(root.clone()));
                Some(root)
            }
            None => pinned_root.try_get_value().flatten(),
        }
    });

    // The reader's retries (of a failed page, or of the newest posts).
    let attempt = RwSignal::new(0u32);
    // The reader's own reply whose acceptance asked for another page, until
    // that page's answer arrives: its address is then a new history entry.
    let own_reply_moved = StoredValue::new(None::<String>);

    // A root not loaded yet: ask the section's root list once the history
    // answer counts, then the root itself by id (a sealed root by the inner
    // id its envelope names).
    {
        let relay = relay.clone();
        // The retry it was last fetched for: a retry fetches it again.
        let fetched = StoredValue::new(None::<u32>);
        Effect::new(move |_| {
            let attempt = attempt.get();
            if topic_root.with(Option::is_some) {
                return;
            }
            let cid = cid.get_value();
            if !channels.history_receipt(&cid).settles(gated) {
                return;
            }
            channels.request_topic_roots(&relay, &cid, gated);
            if fetched.get_value() != Some(attempt) {
                fetched.set_value(Some(attempt));
                channels.fetch_by_id(&relay, &root_key.get_value());
            }
        });
    }

    // The lookup deadline (client-core `LOOKUP_DEADLINE_MS`), re-armed by a
    // retry. Zone keys still arriving hold the paint until it, so an
    // encrypted page does not swap placeholders for posts under the reader;
    // a root still missing at it fails the page, on any page number.
    let deadline = deadline_for(move || {
        (
            root_key.try_get_value().unwrap_or_default(),
            attempt.try_get().unwrap_or_default(),
        )
    });
    let root_missing = Memo::new(move |_| deadline.get() && topic_root.with(Option::is_none));
    let auth_pubkey = auth.pubkey();
    let keys = key_state_memo(
        move || is_enc && zk_store.is_some(),
        move |now| zk_store.and_then(|z| z.key_phase_for(auth_pubkey.get().as_deref(), now)),
        deadline,
    );

    // The ids the topic's read marks live under: the route's and the root's
    // own (a sealed root opens under its original).
    let read_ids = move || {
        let own = topic_root
            .try_with_untracked(|r| r.as_ref().map(|r| r.id.to_ascii_lowercase()))
            .flatten();
        read_marker_ids(root_key.try_get_value(), own)
    };

    // -- One page request per navigation ------------------------------------
    //
    // Tracks only the navigation, the reader's retry, a focus retry and
    // sign-in: never the traffic. The read mark the landing used is kept
    // for the scroll, as the page marks itself read once painted.
    // A linked post the relay did not find, and the post asked for in its
    // place: keyed by the linked id, so writing the page into the address
    // keeps it (and it is tried once per link, not once per address).
    let focus_override = RwSignal::new(None::<(String, String)>);
    let opened = StoredValue::new(None::<Opened>);
    let open_mark = StoredValue::new(None::<u64>);
    {
        let relay = relay.clone();
        let signed_in = auth.is_authenticated();
        let auth_ready = auth.is_ready();
        Effect::new(move |_| {
            // A gated topic waits for the session to be restored (a NIP-07
            // extension can inject after load), so a reload does not ask
            // signed out, fail, and ask again.
            if gated && !auth_ready.get() {
                return;
            }
            let nav = nav.get();
            let linked = nav.focus.as_deref().map(str::to_lowercase);
            let focus_over = focus_override.with(|o| {
                o.as_ref()
                    .filter(|(at, _)| Some(at) == linked.as_ref())
                    .map(|(_, post)| post.clone())
            });
            let next = Opened {
                nav: nav.clone(),
                attempt: attempt.get(),
                focus_override: focus_over.clone(),
                wait_auth: gated && signed_in.get(),
            };
            let root = root_key.get_value();
            let shown =
                untrack(|| channels.topic_page_state(&root)).and_then(|s| s.page().map(|p| p.page));
            let prev = opened.get_value();
            opened.set_value(Some(next.clone()));
            if !needs_request(prev.as_ref(), &next, shown) {
                return;
            }
            // A new request: an own reply still waiting for its page is
            // superseded and must not make the next settle a push.
            own_reply_moved.set_value(None);
            let marks: Vec<Option<u64>> = untrack(|| {
                read_ids()
                    .iter()
                    .map(|id| read_mark_for(Some(&thread_subs), &topic_read, id))
                    .collect()
            });
            open_mark.set_value(marks.iter().flatten().copied().max());
            let sel = match focus_over {
                Some(post) => PageSelector::Focus(post),
                None => open_selector(&nav, &marks),
            };
            channels.open_topic_page(&relay, &cid.get_value(), &root, sel, next.wait_auth);
        });
    }
    {
        let root = root_key.get_value();
        // Not while the address still shows this topic: the page was not
        // left (a view of the same topic may already have opened it again).
        on_cleanup(move || {
            let still_here = router
                .route
                .try_with_untracked(|r| ThreadNav::of(r, &root).is_some())
                .unwrap_or(false);
            if !still_here {
                channels.close_topic_page(&root);
            }
        });
    }

    let page_state = Memo::new(move |_| channels.topic_page_state(&root_key.get_value()));
    let fallback = Memo::new(move |_| {
        channels
            .topic_page_fallback(&root_key.get_value())
            .is_some()
    });
    let answered =
        Memo::new(move |_| page_state.with(|s| s.as_ref().and_then(|s| s.page().cloned())));
    // The paint gate: the store's (body, reactions, decryptions) and the
    // root, which heads page 1 and tags every reply.
    let ready = Memo::new(move |_| {
        channels.topic_page_ready_for(&root_key.get_value(), keys.get())
            && topic_root.with(Option::is_some)
    });
    let paint = Memo::new(move |_| {
        PaintState::of(page_state.get().as_ref(), ready.get(), root_missing.get())
    });
    let pager = Memo::new(move |_| {
        if !ready.get() {
            return None;
        }
        answered.with(|p| {
            p.as_ref()
                .and_then(|p| Pager::for_page(p.page, p.pages, fallback.get()))
        })
    });
    let new_elsewhere = Memo::new(move |_| channels.topic_new_elsewhere(&root_key.get_value()));
    let appended = Memo::new(move |_| channels.topic_live_tail(&root_key.get_value()).len());

    // A failed request ends any own reply waiting for its page.
    Effect::new(move |_| {
        if page_state.with(|s| matches!(s, Some(TopicPageState::Failed(_)))) {
            own_reply_moved.set_value(None);
        }
    });

    // The address names the page shown (in place of the current entry), so
    // Back and reload return to it rather than re-running the landing. The
    // page the reader's own reply moved to is a new entry instead.
    Effect::new(move |_| {
        let Some(page) = answered.get() else {
            return;
        };
        if fallback.get() {
            own_reply_moved.set_value(None);
            return;
        }
        // Only the answer to the current navigation's own request: between
        // a page change and its request, the old answer is still held.
        let current_nav = nav.get_untracked();
        if opened.with_value(|o| o.as_ref().map(|o| &o.nav) != Some(&current_nav)) {
            return;
        }
        let current = router.route.get_untracked();
        if ThreadNav::of(&current, &root_key.get_value()).is_none() {
            return;
        }
        let own = own_reply_moved.get_value();
        let write = address_after_answer(
            &current_nav,
            page.page,
            page.focus.as_deref(),
            own.as_deref(),
        );
        match write {
            AddressWrite::Keep => {}
            AddressWrite::Replace(next) => {
                if let Some(route) = route_with_nav(&current, next) {
                    router.replace(route);
                }
            }
            AddressWrite::Push(next) => {
                own_reply_moved.set_value(None);
                // The page is already shown: the pushed address is what was
                // opened, so it sends nothing.
                opened.update_value(|o| {
                    if let Some(o) = o {
                        o.nav = next.clone();
                        o.focus_override = None;
                    }
                });
                if let Some(route) = route_with_nav(&current, next) {
                    router.go(route);
                }
            }
        }
    });

    // A linked post the relay did not find (a comment or a depth-1 answer,
    // which it does not count): ask once more for its parent's page.
    {
        let relay = relay.clone();
        let fetched = StoredValue::new(None::<String>);
        let gave_up = StoredValue::new(None::<String>);
        Effect::new(move |_| {
            let nav = nav.get();
            let Some(focus) = nav.focus.as_deref().map(str::to_lowercase) else {
                return;
            };
            if focus_override.with(|o| o.as_ref().is_some_and(|(at, _)| *at == focus)) {
                return;
            }
            // Only the answer to this navigation's own request decides.
            if opened.with_value(|o| o.as_ref().map(|o| &o.nav) != Some(&nav)) {
                return;
            }
            let Some(page) = answered.get() else {
                return;
            };
            if fallback.get() || page.focus.is_some() {
                return;
            }
            let cid = cid.get_value();
            let held = channels
                .channel_messages
                .with(|m| find_held(&focus, m).cloned());
            match focus_retry(&focus, held.as_ref(), &cid, &page.keys) {
                FocusRetry::Wait => {
                    if fetched.get_value().as_deref() != Some(focus.as_str()) {
                        fetched.set_value(Some(focus.clone()));
                        channels.fetch_by_id(&relay, &focus);
                    }
                }
                FocusRetry::Retry(post) => focus_override.set(Some((focus, post))),
                FocusRetry::GiveUp => {
                    if gave_up.get_value().as_deref() != Some(focus.as_str()) {
                        gave_up.set_value(Some(focus));
                        toasts.show(
                            "The linked post was not found in this topic: showing its latest page",
                            ToastVariant::Info,
                        );
                    }
                }
            }
        });
    }

    // The page's cards, once it may paint. The root is not a card.
    let cards = Memo::new(move |_| {
        if !ready.get() {
            return Vec::new();
        }
        let Some(root) = topic_root.get() else {
            return Vec::new();
        };
        channels
            .topic_page_view(&root_key.get_value())
            .map(|view| view.cards(&root))
            .unwrap_or_default()
    });
    // The root at its author's latest edit (the page body carries the root's
    // edits on every page). While a page loads it keeps what it showed.
    let root_view = Memo::new(move |prev: Option<&Option<ReplyView>>| {
        let root = topic_root.get()?;
        let page_events = channels.list_events(&topic_key(&root_key.get_value()));
        if page_events.is_empty() {
            if let Some(Some(shown)) = prev {
                return Some(shown.clone());
            }
        }
        let (content, created_at, edited) = latest_version(&root, &page_events);
        Some(ReplyView {
            id: root.id.clone(),
            pubkey: root.pubkey.clone(),
            content,
            created_at,
            edited,
            quote: None,
            tags: root.tags.clone(),
        })
    });

    // -- After paint -----------------------------------------------------------
    //
    // Once per painted page (a page asked for again, by the reader's own
    // reply for one, paints again): scroll to the linked post or the first
    // unread one, by the mark the landing used.
    {
        let scrolled = StoredValue::new(false);
        Effect::new(move |_| {
            if !ready.get() {
                scrolled.set_value(false);
                return;
            }
            if scrolled.get_value() {
                return;
            }
            scrolled.set_value(true);
            let Some(view) = untrack(|| channels.topic_page_view(&root_key.get_value())) else {
                return;
            };
            let target =
                cards.with_untracked(|cs| scroll_target(&view.page, cs, open_mark.get_value()));
            let linked = nav.get_untracked().focus.map(|f| f.to_lowercase());
            let flash = view.page.focus.is_some();
            set_timeout_once(
                move || {
                    // A linked comment rides inside its parent's card: land
                    // on it once the page is in the DOM.
                    let linked = linked.filter(|f| {
                        web_sys::window()
                            .and_then(|w| w.document())
                            .and_then(|d| d.get_element_by_id(&post_anchor_id(f)))
                            .is_some()
                    });
                    scroll_after_paint(linked.or(target).as_deref(), flash);
                },
                0,
            );
        });
    }

    let reads = nostr_bbs_client_core::stores::read_state::use_read_state();
    Effect::new(move |_| {
        if ready.get() {
            if answered.with(|p| p.as_ref().is_some_and(|p| !p.merged.is_empty())) {
                cards.with(|cards| reads.record_page(None, cards));
            } else {
                topic_root.with(|root| cards.with(|cards| reads.record_page(root.as_ref(), cards)));
            }
        }
    });
    // Reading a page marks the topic read up to the newest post on it, never
    // further: the per-topic mark (where the topic next opens) and, for a
    // followed topic, the subscriptions panel's count.
    let read_upto = move || {
        if !ready.try_get().unwrap_or(false) {
            return None;
        }
        root_key
            .try_get_value()
            .and_then(|root| channels.topic_page_view(&root))
            .and_then(|view| view.read_upto())
    };
    thread_subs.mark_read_while_viewing_ids(read_ids, read_upto);
    Effect::new(move |_| {
        let Some(upto) = read_upto() else {
            return;
        };
        for id in read_ids() {
            topic_read.mark(&id, upto);
        }
    });

    // -- Turning pages ------------------------------------------------------------
    let go_page = Callback::new(move |page: u32| {
        if let Some(route) = page_route(&router.route.get_untracked(), page) {
            router.go(route);
        }
    });
    // "N new replies": the new last page; in newest-posts mode the newest
    // posts again.
    let go_newest = Callback::new(move |()| {
        if fallback.get_untracked() {
            attempt.update(|n| *n += 1);
            return;
        }
        let total = answered.with_untracked(|p| p.as_ref().map_or(0, |p| p.total));
        go_page.run(last_page_target(
            total,
            appended.get_untracked(),
            new_elsewhere.get_untracked(),
        ));
    });
    let key_owners = KeyOwners::capture();
    let key_listener = window_event_listener(leptos::ev::keydown, move |ev| {
        let modified = ev.ctrl_key() || ev.meta_key() || ev.alt_key();
        let Some(step) = pager_key(&ev.key(), modified, ev.repeat()) else {
            return;
        };
        let Some(target) = pager
            .try_get_untracked()
            .flatten()
            .and_then(|p| p.target(step))
        else {
            return;
        };
        if key_owners.elsewhere() {
            return;
        }
        ev.prevent_default();
        go_page.run(target);
    });
    on_cleanup(move || key_listener.remove());

    // The reader's own reply, once the relay has accepted it: on this page
    // it is scrolled to; otherwise its page is asked for with it as focus.
    let accepted = RwSignal::new(None::<NostrEvent>);
    Effect::new(move |_| {
        let Some(own) = accepted.get() else {
            return;
        };
        accepted.set(None);
        let id = own.id.clone();
        match channels.topic_own_reply(&root_key.get_value(), own) {
            OwnReply::OnPage => set_timeout_once(move || scroll_after_paint(Some(&id), false), 0),
            OwnReply::Requested => own_reply_moved.set_value(Some(id.to_lowercase())),
            _ => {}
        }
    });

    // The post the next reply quotes (None = a plain reply to the topic).
    let reply_to = RwSignal::new(None::<(String, String)>);
    let topic_sig: Signal<Option<NostrEvent>> = topic_root;

    let z_back = zone.clone();
    let cid_back = channel_id.clone();
    let zone_cards = StoredValue::new(zone.clone());
    // Render closures below read page-owned values with `try_*`; see
    // `BoardView` for why.
    let topic_heading = move || {
        root_view
            .try_with(|r| r.as_ref().map(|r| snippet(&r.content, 90)))
            .flatten()
            .unwrap_or_else(|| "Thread".to_string())
    };
    let reply_badge = move || {
        if fallback.try_get().unwrap_or(true) {
            return None;
        }
        let total = answered
            .try_with(|p| p.as_ref().map(|p| p.total))
            .flatten()?;
        Some(replies_label(reply_count(
            total,
            appended.try_get().unwrap_or_default(),
        )))
    };
    let post_card = move |post: ReplyView, is_root: bool| {
        view! {
            <ThreadPost
                post=post
                is_root=is_root
                is_encrypted_zone=is_enc
                zone=zone_cards.try_get_value().unwrap_or_default()
                channel_id=cid.try_get_value().unwrap_or_default()
                topic=topic_sig
                reply_to=reply_to
                muted_check=mute
            />
        }
    };
    // Only the bottom copy is announced: both would be read out twice.
    let new_marker = move |live: bool| {
        view! {
            <NewRepliesMarker count=new_elsewhere on_go=go_newest live=live />
        }
    };
    // The cards by id. A slot keeps its element for the visit and reads its
    // own card, so a post deleted live is measured while it is still on
    // screen and its "Post deleted" line keeps that height: nothing below
    // moves. (A page loaded later lists no deleted post at all.)
    let card_ids = Memo::new(move |_| {
        cards.with(|cs| cs.iter().map(|c| c.id().to_string()).collect::<Vec<_>>())
    });
    let card_slot = move |id: String| {
        let slot_ref = NodeRef::<leptos::html::Div>::new();
        let card = Memo::new({
            let id = id.clone();
            move |prev: Option<&Option<PageCard>>| {
                cards
                    .try_with(|cs| cs.iter().find(|c| c.id() == id).cloned())
                    .flatten()
                    .or_else(|| prev.cloned().flatten())
            }
        });
        view! {
            <div class="bbs-card-slot" node_ref=slot_ref>
                {move || match card.try_get().flatten() {
                    Some(PageCard::Post { reply, children }) => view! {
                        {{
                            let primary = root_view.try_with(|r| r.as_ref().is_some_and(|r| r.id == reply.id)).unwrap_or(false);
                            post_card(reply, primary)
                        }}
                        {(!children.is_empty()).then(|| view! {
                            <div class="bbs-post-children">
                                {children.into_iter().map(|c| post_card(c, false)).collect_view()}
                            </div>
                        })}
                    }.into_any(),
                    Some(PageCard::Deleted { id }) => {
                        // Runs before the post leaves the DOM: its height.
                        let kept = slot_ref
                            .get_untracked()
                            .map(|el| el.offset_height())
                            .filter(|h| *h > 0);
                        view! {
                            <div
                                class="tui-card bbs-post-gone bbs-post-reply-indent"
                                id=post_anchor_id(&id)
                                style=kept.map(|h| format!("height:{h}px"))
                            >
                                <span class="tui-muted">"Post deleted"</span>
                            </div>
                        }.into_any()
                    }
                    Some(PageCard::Locked { id }) => view! {
                        <div class="tui-card bbs-post-gone bbs-post-reply-indent" id=post_anchor_id(&id)>
                            <span class="tui-muted">"🔒 Encrypted post: no key on this device opens it"</span>
                            <KeyOffer />
                        </div>
                    }.into_any(),
                    None => ().into_any(),
                }}
            </div>
        }
    };

    view! {
        <div class="tui-container">
            <div class="tui-crumb">
                <button
                    type="button"
                    class="bbs-btn bbs-btn-ghost bbs-btn-sm"
                    on:click=move |_| router.go(Route::Board {
                        zone: z_back.clone(),
                        channel_id: cid_back.clone(),
                    })
                >"← Topics"</button>
                <span>"/"</span>
                <strong>{topic_heading}</strong>
                {is_enc.then(|| view! { <span class="bbs-badge bbs-badge-ok">"🔒 E2E"</span> })}
                {move || reply_badge().map(|label| view! { <span class="bbs-badge">{label}</span> })}
            </div>

            <div
                id=THREAD_ID
                class="tui-stack bbs-thread"
                data-topic-page=move || paint.try_get().unwrap_or(PaintState::Pending).attr()
                data-page=move || answered.try_with(|p| p.as_ref().map(|p| p.page.to_string())).flatten()
                data-pages=move || answered.try_with(|p| p.as_ref().map(|p| p.pages.to_string())).flatten()
            >
                {move || match paint.try_get().unwrap_or(PaintState::Pending) {
                    PaintState::Pending => view! {
                        <div class="bbs-page-pending" role="status">
                            <EmptyCard
                                title="Loading page…"
                                body="Fetching this page of the topic (and zone keys if encrypted) from the relay."
                            />
                        </div>
                    }.into_any(),
                    PaintState::Failed => {
                        let reason = page_state
                            .try_with(|s| {
                                PaintState::reason(s.as_ref(), root_missing.try_get().unwrap_or(false))
                            })
                            .flatten()
                            .unwrap_or_default();
                        view! {
                            <div class="tui-card bbs-page-failed" role="alert" title=reason.clone()>
                                <strong>"This page could not be shown"</strong>
                                <p class="tui-muted">{failure_text(&reason)}</p>
                                <button
                                    type="button"
                                    class="bbs-btn bbs-btn-sm"
                                    on:click=move |_| attempt.update(|n| *n += 1)
                                >"[ Retry ]"</button>
                            </div>
                        }.into_any()
                    }
                    PaintState::Ready => ().into_any(),
                }}

                <Show when=move || ready.try_get().unwrap_or(false) fallback=|| ()>
                    {move || fallback.try_get().unwrap_or(false).then(|| view! {
                        <p class="bbs-page-note tui-muted">
                            "Showing the newest posts. Older posts need a newer relay."
                        </p>
                    })}
                    {move || pager.try_get().flatten().map(|p| view! {
                        <PagerRow pager=p place="top" on_go=go_page />
                        {new_marker(false)}
                    })}
                    {move || {
                        let first = answered.try_with(|p| p.as_ref().is_some_and(|p| p.page == 1 && p.merged.is_empty())).unwrap_or(false);
                        first.then(|| root_view.try_get().flatten().map(|r| post_card(r, true)))
                    }}
                    <For
                        each=move || card_ids.try_get().unwrap_or_default()
                        key=|id| id.clone()
                        children=card_slot
                    />
                    {move || pager.try_get().flatten().map(|p| view! {
                        <PagerRow pager=p place="bottom" on_go=go_page />
                    })}
                    {new_marker(true)}
                </Show>
            </div>

            <PostComposer
                channel_id=channel_id.clone()
                topic=Some(topic_sig)
                reply_to=reply_to
                placeholder="Write a reply (Markdown · @mention · paste/attach image)…"
                on_sent=Callback::new(|_| {})
                accepted=accepted
            />
        </div>
    }
}

/// The pager line, `[<<] [<] Page 3 of 9 [>] [>>]`, at the top or the
/// bottom (`place`) of a page. A step that would stay on the page is shown
/// but disabled, so the line never changes width.
#[component]
fn PagerRow(pager: Pager, place: &'static str, on_go: Callback<u32>) -> impl IntoView {
    view! {
        <nav class="bbs-pager" aria-label="Pages" data-pager=place>
            {PagerStep::ALL.into_iter().map(|step| {
                let target = pager.target(step);
                let button = view! {
                    <button
                        type="button"
                        class="bbs-btn bbs-btn-sm bbs-pager-btn"
                        disabled=target.is_none()
                        aria-label=step.name()
                        title=format!("{} ({})", step.name(), step.key())
                        on:click=move |_| {
                            if let Some(page) = target {
                                on_go.run(page);
                            }
                        }
                    >{step.text()}</button>
                };
                let label = (step == PagerStep::Previous).then(|| view! {
                    <span class="bbs-pager-label" aria-current="page">
                        <span class="bbs-pager-word">"Page "</span>
                        {format!("{} of {}", pager.page(), pager.pages())}
                    </span>
                });
                view! { {button} {label} }
            }).collect_view()}
        </nav>
    }
}

/// "N new replies" on a later page, going there. Always laid out and hidden
/// at zero, so its appearing moves nothing. Announced to screen readers
/// when `live` (one copy per page).
#[component]
fn NewRepliesMarker(count: Memo<u32>, on_go: Callback<()>, live: bool) -> impl IntoView {
    let n = move || count.try_get().unwrap_or(0);
    view! {
        <div class="bbs-new-replies-row">
            <button
                type="button"
                class="bbs-btn bbs-btn-sm bbs-badge bbs-new-replies"
                class:bbs-hidden-keep-space=move || n() == 0
                disabled=move || n() == 0
                aria-live=live.then_some("polite")
                on:click=move |_| on_go.run(())
            >
                {move || new_replies_label(n())}
            </button>
        </div>
    }
}

/// One post of a thread, hidden behind "Show anyway" when its author is
/// muted, and otherwise a [`PostCard`].
#[component]
fn ThreadPost(
    post: ReplyView,
    is_root: bool,
    is_encrypted_zone: bool,
    zone: String,
    channel_id: String,
    topic: Signal<Option<NostrEvent>>,
    reply_to: RwSignal<Option<(String, String)>>,
    muted_check: nostr_bbs_client_core::stores::mute::MuteStore,
) -> impl IntoView {
    let auth = use_auth();
    let muted = muted_check.is_user_muted(&post.pubkey);
    let reveal_muted = RwSignal::new(false);
    let author = post.pubkey.clone();
    let is_mine = move || auth.pubkey().get().as_deref() == Some(author.as_str());
    let post = StoredValue::new(post);
    move || {
        if muted && !reveal_muted.get() {
            view! {
                <div class="tui-card tui-row-between">
                    <span class="tui-muted">"Muted author hidden"</span>
                    <button
                        type="button"
                        class="bbs-btn bbs-btn-sm"
                        on:click=move |_| reveal_muted.set(true)
                    >"Show anyway"</button>
                </div>
            }
            .into_any()
        } else {
            view! {
                <PostCard
                    post=post.get_value()
                    is_root=is_root
                    is_mine=is_mine()
                    is_encrypted_zone=is_encrypted_zone
                    zone=zone.clone()
                    channel_id=channel_id.clone()
                    topic=topic
                    reply_to=reply_to
                />
            }
            .into_any()
        }
    }
}

/// One rendered post card with Markdown, ASCII/Raw image toggle, reactions,
/// reply, bookmark, edit, delete, and report controls.
#[component]
fn PostCard(
    post: ReplyView,
    is_root: bool,
    is_mine: bool,
    is_encrypted_zone: bool,
    zone: String,
    channel_id: String,
    /// The topic's root, for the tags of an edit and a bookmark's thread.
    topic: Signal<Option<NostrEvent>>,
    reply_to: RwSignal<Option<(String, String)>>,
) -> impl IntoView {
    let auth = use_auth();
    let relay = expect_context::<RelayConnection>();
    let toasts = use_toasts();
    let reactions_store = use_reaction_store();
    // Captured during setup: handlers and the publish task have no reactive
    // owner, so a context lookup there finds no zone keys and an encrypted
    // zone's edit would go out unencrypted (and be refused).
    let writer = ZoneWriter::capture();
    let custom_emoji = use_custom_emoji_store();

    let ev_id = post.id.clone();
    let author_pk = post.pubkey.clone();
    let is_e2e = has_zk_tag(&post.tags);
    let is_edited = post.edited;
    // An encrypted attachment (ADR-2052) is named here and opened in the forum;
    // its link holds the file's key and is never shown or requested.
    let has_sealed_file = carries_key(&post.content);
    let shown_text = name_sealed_links(&post.content);
    let closed = post.content == nostr_bbs_client_core::zone_crypto::PLACEHOLDER_MISSING_KEY;
    let imgs = extract_image_urls(&shown_text);
    // The post in the forum, for images the BBS cannot render: its
    // canonical topic URL, focused on this post.
    let post_forum_href = {
        let channels = use_channel_store();
        let root_id = if is_root {
            Some(post.id.clone())
        } else {
            topic.with_untracked(|t| t.as_ref().map(|t| t.id.clone()))
        };
        let route = match root_id {
            Some(root_id) => Route::Thread {
                zone: zone.clone(),
                channel_id: channel_id.clone(),
                root_id,
                focus: Some(post.id.clone()),
                page: None,
            },
            None => Route::Go {
                event_id: post.id.clone(),
                channel: Some(channel_id.clone()),
            },
        };
        let zones = load_zones();
        channels
            .channels
            .with_untracked(|cs| nostr_bbs_client_core::base_href(&route.forum_path(&zones, cs)))
    };

    let show_picker = RwSignal::new(false);
    let editing = RwSignal::new(false);
    let saving = RwSignal::new(false);
    let edit_text = RwSignal::new(post.content.clone());
    let bm_tick = RwSignal::new(0u32);

    let reactions_sig = reactions_store.reactions_for(&ev_id);

    let toggle_react = {
        let ev_id = ev_id.clone();
        let author_pk = author_pk.clone();
        let relay = relay.clone();
        move |emoji: String| {
            let Some(signer) = auth.get_signer() else {
                toasts.show("Sign in to react", ToastVariant::Warning);
                return;
            };
            let me = signer.public_key().to_string();
            let ev_id = ev_id.clone();
            let author_pk = author_pk.clone();
            let relay = relay.clone();
            if let Some(prev_id) = reactions_store.my_reaction_id(&ev_id, &emoji, &me) {
                // Undo via NIP-09 kind-5
                let unsigned = UnsignedEvent {
                    pubkey: me,
                    created_at: (js_sys::Date::now() / 1000.0) as u64,
                    kind: 5,
                    tags: vec![
                        vec!["e".into(), prev_id.clone()],
                        vec!["k".into(), "7".into()],
                    ],
                    content: String::new(),
                };
                reactions_store.remove_local(&prev_id);
                wasm_bindgen_futures::spawn_local(async move {
                    if let Ok(signed) = signer.sign_event(unsigned).await {
                        relay.publish(&signed);
                    }
                });
            } else {
                let unsigned = UnsignedEvent {
                    pubkey: me.clone(),
                    created_at: (js_sys::Date::now() / 1000.0) as u64,
                    kind: 7,
                    tags: vec![vec!["e".into(), ev_id.clone()], vec!["p".into(), author_pk]],
                    content: emoji.clone(),
                };
                wasm_bindgen_futures::spawn_local(async move {
                    if let Ok(signed) = signer.sign_event(unsigned).await {
                        reactions_store.add_local(&signed.id, &ev_id, &emoji, &me);
                        relay.publish(&signed);
                    }
                });
            }
        }
    };

    let save_edit = {
        let ev_id = ev_id.clone();
        let cid = channel_id.clone();
        let relay = relay.clone();
        move |_| {
            let body = edit_text.get_untracked().trim().to_string();
            if body.is_empty() || saving.get_untracked() {
                return;
            }
            let Some(signer) = auth.get_signer() else {
                return;
            };
            let me = signer.public_key().to_string();
            let cid = cid.clone();
            let ev_id = ev_id.clone();
            let relay = relay.clone();
            // As the forum tags an edit: it stays in the topic's paged list
            // and keeps reaching the root author.
            let root = topic.get_untracked();
            let tags = edit_tags(
                &cid,
                root.as_ref().map(|r| (r.id.as_str(), r.pubkey.as_str())),
                &ev_id,
            );
            saving.set(true);
            wasm_bindgen_futures::spawn_local(async move {
                let unsigned = UnsignedEvent {
                    pubkey: me,
                    created_at: (js_sys::Date::now() / 1000.0) as u64,
                    kind: 42,
                    tags,
                    content: body,
                };
                let unsigned = match writer.prepare(&cid, Some(signer.clone()), unsigned).await {
                    Ok(u) => u,
                    Err(e) => {
                        let _ = saving.try_set(false);
                        toasts.show(e, ToastVariant::Error);
                        return;
                    }
                };
                match signer.sign_event(unsigned).await {
                    Ok(signed) => {
                        // The edit box stays open until the relay has it.
                        match writer.publish(&relay, &signed).await {
                            Ok(()) => {
                                let _ = editing.try_set(false);
                                toasts.show("Edit published", ToastVariant::Success);
                            }
                            Err(why) => {
                                let gone = editing.is_disposed();
                                toasts.show(unless_kept(why, gone), ToastVariant::Error)
                            }
                        }
                    }
                    Err(e) => toasts.show(format!("Sign failed: {e}"), ToastVariant::Error),
                }
                let _ = saving.try_set(false);
            });
        }
    };

    let deleting = RwSignal::new(false);
    let delete_post = {
        let ev_id = ev_id.clone();
        let relay = relay.clone();
        move |_| {
            if deleting.get_untracked() {
                return;
            }
            let Some(signer) = auth.get_signer() else {
                return;
            };
            let ev_id = ev_id.clone();
            let relay = relay.clone();
            let unsigned = UnsignedEvent {
                pubkey: signer.public_key().to_string(),
                created_at: (js_sys::Date::now() / 1000.0) as u64,
                kind: 5,
                tags: vec![
                    vec!["e".into(), ev_id.clone()],
                    vec!["k".into(), "42".into()],
                ],
                content: "deleted by author".into(),
            };
            deleting.set(true);
            wasm_bindgen_futures::spawn_local(async move {
                match signer.sign_event(unsigned).await {
                    Ok(signed) => match relay.publish_and_wait(&signed).await {
                        Ok(()) => toasts.show("Deletion published (NIP-09)", ToastVariant::Success),
                        Err(why) => {
                            toasts.show(not_done("Delete failed", &why), ToastVariant::Error)
                        }
                    },
                    Err(e) => toasts.show(format!("Delete failed: {e}"), ToastVariant::Error),
                }
                let _ = deleting.try_set(false);
            });
        }
    };

    let report_post = {
        let ev_id = ev_id.clone();
        let author_pk = author_pk.clone();
        let relay = relay.clone();
        move |_| {
            let Some(signer) = auth.get_signer() else {
                toasts.show("Sign in to report", ToastVariant::Warning);
                return;
            };
            let unsigned = UnsignedEvent {
                pubkey: signer.public_key().to_string(),
                created_at: (js_sys::Date::now() / 1000.0) as u64,
                kind: 1984,
                tags: vec![
                    vec!["e".into(), ev_id.clone(), "other".into()],
                    vec!["p".into(), author_pk.clone()],
                ],
                content: "Reported via BBS client".into(),
            };
            let relay = relay.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match signer.sign_event(unsigned).await {
                    Ok(signed) => {
                        relay.publish(&signed);
                        toasts.show("Report submitted (NIP-56)", ToastVariant::Info);
                    }
                    Err(e) => toasts.show(format!("Report failed: {e}"), ToastVariant::Error),
                }
            });
        }
    };

    let bm_id = ev_id.clone();
    let bm_author = author_pk.clone();
    let bm_preview = if is_encrypted_zone {
        "🔒 Encrypted post".to_string()
    } else {
        snippet(&post.content, 100)
    };
    let bm_created = post.created_at;

    let reply_id = ev_id.clone();
    let reply_pk = author_pk.clone();
    let save_edit_cb = Callback::new(save_edit);
    let toggle_react_cb = Callback::new(toggle_react);

    view! {
        <article
            class="bbs-post"
            class:bbs-post-root=is_root
            class:bbs-post-reply-indent=!is_root
            id=post_anchor_id(&post.id)
        >
            <header class="bbs-post-header">
                <div class="tui-row">
                    <AuthorChip pubkey=author_pk.clone() />
                    {is_e2e.then(|| view! { <span class="bbs-badge bbs-badge-ok">"🔒"</span> })}
                    {is_edited.then(|| view! { <span class="bbs-badge">"edited"</span> })}
                </div>
                <span class="bbs-post-meta">{format_relative_time(post.created_at)}</span>
            </header>

            {post.quote.clone().map(|q| view! {
                <div class="bbs-quote tui-muted" style="font-size:0.82rem;border-left:2px solid var(--border);padding-left:0.5rem">
                    "↳ " <AuthorChip pubkey=q.pubkey /> " " {q.snippet}
                </div>
            })}

            {move || if editing.get() {
                view! {
                    <div class="tui-stack">
                        <textarea
                            class="bbs-textarea"
                            prop:value=move || edit_text.get()
                            on:input=move |ev| edit_text.set(event_target_value(&ev))
                        ></textarea>
                        <div class="tui-row">
                            <button
                                type="button"
                                class="bbs-btn bbs-btn-primary bbs-btn-sm"
                                prop:disabled=move || saving.try_get().unwrap_or(false)
                                on:click=move |ev| save_edit_cb.run(ev)
                            >
                                {move || if saving.try_get().unwrap_or(false) { "Saving…" } else { "Save Edit" }}
                            </button>
                            <button type="button" class="bbs-btn bbs-btn-sm" on:click=move |_| editing.set(false)>
                                "Cancel"
                            </button>
                        </div>
                    </div>
                }.into_any()
            } else {
                view! {
                    <MarkdownBody content=shown_text.clone() />
                    {closed.then(|| view! { <KeyOffer /> })}
                }.into_any()
            }}

            {has_sealed_file.then(|| view! {
                <p class="tui-muted">
                    "Encrypted attachment. "
                    <a href=post_forum_href.clone() target="_blank" rel="noopener">"Open it in the forum"</a>
                </p>
            })}

            {(!imgs.is_empty()).then(|| view! {
                <div class="tui-stack">
                    {imgs.into_iter().map(|src| view! { <PostImage src=src forum_href=post_forum_href.clone() /> }).collect_view()}
                </div>
            })}

            <footer class="bbs-post-footer">
                {move || {
                    let list = reactions_sig.get();
                    list.into_iter().map(|r| {
                        let em = r.emoji.clone();
                        view! {
                            <button
                                type="button"
                                class="bbs-react-pill"
                                class:active=r.reacted_by_me
                                on:click=move |_| toggle_react_cb.run(em.clone())
                            >
                                <span>{r.emoji}</span>
                                <span>{r.count}</span>
                            </button>
                        }
                    }).collect_view()
                }}

                <button
                    type="button"
                    class="bbs-react-pill"
                    title="Add reaction"
                    on:click=move |_| show_picker.update(|v| *v = !*v)
                >"☺+"</button>

                <button
                    type="button"
                    class="bbs-btn bbs-btn-ghost bbs-btn-sm"
                    on:click=move |_| {
                        reply_to.set(Some((reply_id.clone(), reply_pk.clone())));
                        if let Some(el) = web_sys::window()
                            .and_then(|w| w.document())
                            .and_then(|d| d.get_element_by_id("bbs-reply-composer"))
                        {
                            el.scroll_into_view();
                        }
                    }
                >"↳ Reply"</button>

                <button
                    type="button"
                    class="bbs-btn bbs-btn-ghost bbs-btn-sm"
                    on:click=move |_| {
                        let pk = auth.pubkey().get_untracked();
                        let root_id = topic
                            .get_untracked()
                            .map(|r| r.id)
                            .unwrap_or_else(|| bm_id.clone());
                        let saved = toggle_bookmark(
                            pk.as_deref(),
                            BookmarkItem {
                                event_id: bm_id.clone(),
                                zone: zone.clone(),
                                channel_id: channel_id.clone(),
                                root_id,
                                author: bm_author.clone(),
                                preview: bm_preview.clone(),
                                created_at: bm_created,
                            },
                        );
                        bm_tick.update(|n| *n += 1);
                        toasts.show(
                            if saved { "Bookmarked" } else { "Bookmark removed" },
                            ToastVariant::Info,
                        );
                    }
                >
                    {
                        let bm_check_id = ev_id.clone();
                        move || {
                            let _ = bm_tick.get();
                            let pk = auth.pubkey().get();
                            if is_bookmarked(pk.as_deref(), &bm_check_id) {
                                "★ Saved"
                            } else {
                                "☆ Save"
                            }
                        }
                    }
                </button>

                {is_mine.then(|| view! {
                    <button
                        type="button"
                        class="bbs-btn bbs-btn-ghost bbs-btn-sm"
                        on:click=move |_| editing.set(true)
                    >"Edit"</button>
                    <button
                        type="button"
                        class="bbs-btn bbs-btn-ghost bbs-btn-sm"
                        prop:disabled=move || deleting.try_get().unwrap_or(false)
                        on:click=delete_post.clone()
                    >"Delete"</button>
                })}

                {(!is_mine).then(|| view! {
                    <button
                        type="button"
                        class="bbs-btn bbs-btn-ghost bbs-btn-sm"
                        on:click=report_post.clone()
                    >"Report"</button>
                })}
            </footer>

            <Show when=move || show_picker.get() fallback=|| ()>
                <div class="tui-row" style="padding-top:0.35rem">
                    {move || {
                        let mut all: Vec<String> = BUILTIN_REACTIONS.iter().map(|s| s.to_string()).collect();
                        for c in custom_emoji.emojis() {
                            if !all.contains(&c) {
                                all.push(c);
                            }
                        }
                        all.into_iter().map(|em| {
                            let em_click = em.clone();
                            view! {
                                <button
                                    type="button"
                                    class="bbs-react-pill"
                                    on:click=move |_| {
                                        toggle_react_cb.run(em_click.clone());
                                        show_picker.set(false);
                                    }
                                >{em}</button>
                            }
                        }).collect_view()
                    }}
                </div>
            </Show>
        </article>
    }
}

/// On-theme phosphor ASCII image card: tap the art for the original picture
/// (see [`AsciiImg`]).
///
/// Protected media (a zone image: see [`is_protected_media`]) is never sent
/// for rendering: its card shows a placeholder naming the file and linking to
/// the post in the forum (`forum_href`), and the placeholder's toggle fetches
/// the picture with the member's own credentials.
#[component]
fn PostImage(src: String, forum_href: String) -> impl IntoView {
    let protected = is_protected_media(&src);
    let cols = {
        #[cfg(target_arch = "wasm32")]
        {
            web_sys::window()
                .and_then(|w| w.inner_width().ok())
                .and_then(|v| v.as_f64())
                .map(|w| if w < 640.0 { 40 } else { 68 })
                .unwrap_or(68)
        }
        #[cfg(not(target_arch = "wasm32"))]
        68
    };
    view! {
        <div class="bbs-ascii-card">
            <div class="bbs-ascii-card-head">
                <span>"▞ IMG ▚"</span>
                {protected.then(|| view! { <span title="Protected zone media">"🔒"</span> })}
            </div>
            <AsciiImg src=src cols=cols forum_href=forum_href />
        </div>
    }
}

/// Rich Markdown + Image + Encrypted-Zone Composer shared by BoardView and ThreadView.
///
/// `topic` is `None` for a new topic (a root with the topic marker) and the
/// topic's root for a reply, which threads under the root as the forum's
/// replies do; `reply_to` is the post a reply quotes (`None` = the topic).
/// `accepted`, when given, receives the signed post once the relay has
/// accepted it (the thread view places the reader's own reply).
#[component]
fn PostComposer(
    channel_id: String,
    topic: Option<Signal<Option<NostrEvent>>>,
    reply_to: RwSignal<Option<(String, String)>>,
    placeholder: &'static str,
    on_sent: Callback<()>,
    #[prop(optional)] accepted: Option<RwSignal<Option<NostrEvent>>>,
) -> impl IntoView {
    let router = use_router();
    let auth = use_auth();
    // Captured during setup, as the forum does: the send handler and its
    // publish task have no reactive owner, so a context lookup there finds
    // no zone keys (an encrypted zone's post would go out unencrypted and be
    // refused) and no profile cache (typed @mentions would get no `p` tag).
    let writer = ZoneWriter::capture();
    let profiles = try_use_profile_cache();
    let relay = expect_context::<RelayConnection>();
    let toasts = use_toasts();
    let cfg = use_context::<StoredValue<BbsConfig>>().expect("BbsConfig");
    let channels = use_channel_store();

    let initial_draft = load_draft(auth.pubkey().get_untracked().as_deref(), &channel_id);
    let opened_on = initial_draft.clone();
    let text = RwSignal::new(initial_draft);
    let sending = RwSignal::new(false);
    let posts = expect_context::<PostsWaiting>();
    let cid_waiting = StoredValue::new(channel_id.clone());
    // This box's post, or the same one sent from here before the member left.
    let on_its_way = move || {
        let me = auth.pubkey().try_get().flatten().unwrap_or_default();
        sending.try_get().unwrap_or(true)
            || cid_waiting
                .try_with_value(|cid| text.try_with(|t| posts.on(&me, cid, t)))
                .flatten()
                .unwrap_or(true)
    };
    let uploading = RwSignal::new(false);
    let file_ref = NodeRef::<leptos::html::Input>::new();

    // Auto-save per-identity draft
    let cid_draft = channel_id.clone();
    Effect::new(move |_| {
        let Some(val) = text.try_get() else {
            return;
        };
        let pk = auth.pubkey().get();
        save_draft(pk.as_deref(), &cid_draft, &val);
    });

    // A post sent from this board before the member left and came back.
    let cid_accepted = channel_id.clone();
    let accepted_before = ACCEPTED.with(Clone::clone);
    Effect::new(move |seen: Option<()>| {
        let now = accepted_before.get();
        let (Some(()), Some((key, sent))) = (seen, now) else {
            return; // the first run sees what came before this box
        };
        let me = auth.pubkey().get_untracked().unwrap_or_default();
        if key == draft_key(&me, &cid_accepted)
            && text.try_with_untracked(|t| same_post(t) == sent) == Some(true)
        {
            let _ = text.try_set(String::new());
            let _ = reply_to.try_set(None);
        }
    });

    // The post a reply quotes is part of its draft.
    if let Some(topic) = topic {
        let scope = channel_id.clone();
        Effect::new(move |before: Option<Option<Reply>>| {
            let root = topic.get()?;
            let me = auth.pubkey().get_untracked()?;
            let now = Reply {
                text: text.try_get()?,
                quote: reply_to.try_get()?,
            };
            let chosen = now.quote.clone();
            let draft = (me.as_str(), scope.as_str(), root.id.as_str());
            let held = keep_quote(draft, &opened_on, before.flatten().as_ref(), now);
            if held.quote != chosen {
                reply_to.set(held.quote.clone());
            }
            Some(held)
        });
    }

    let submit = {
        let cid = channel_id.clone();
        let relay = relay.clone();
        move || {
            let body = text.get_untracked().trim().to_string();
            if body.is_empty() || sending.get_untracked() {
                return;
            }
            let Some(signer) = auth.get_signer() else {
                toasts.show("Sign in first to post", ToastVariant::Warning);
                return;
            };
            // Built now, from the resolved root: a reply threads under the
            // topic root (quoting the tapped post), a new topic carries the
            // topic marker, exactly as the forum tags them.
            let rtarget = reply_to.get_untracked();
            let mut tags = match topic {
                None => topic_root_tags(&cid),
                Some(root) => {
                    let Some(root) = root.get_untracked() else {
                        toasts.show("The topic is still loading", ToastVariant::Warning);
                        return;
                    };
                    let quote = rtarget.as_ref().map(|(id, pk)| (id.as_str(), pk.as_str()));
                    topic_reply_tags(&cid, &root.id, &root.pubkey, quote)
                }
            };
            let me = signer.public_key().to_string();
            let Some(on_its_way) = posts.start(&me, &cid, &body) else {
                return;
            };
            let key = post_key(&me, &tags, &body);
            let cid = cid.clone();
            let relay = relay.clone();
            sending.set(true);

            wasm_bindgen_futures::spawn_local(async move {
                let sent = same_post(&body);
                // Resolve @handles against ProfileCache
                if let Some(pc) = profiles {
                    let handles: Vec<String> = body
                        .split_whitespace()
                        .filter_map(|w| w.strip_prefix('@'))
                        .map(|h| {
                            h.trim_matches(|c: char| {
                                !c.is_ascii_alphanumeric() && c != '_' && c != '-'
                            })
                            .to_ascii_lowercase()
                        })
                        .filter(|h| !h.is_empty())
                        .collect();
                    if !handles.is_empty() {
                        let entries = pc.entries.get_untracked();
                        for (pk, entry) in entries {
                            let hit = entry
                                .name
                                .as_deref()
                                .map(|n| handles.contains(&n.to_ascii_lowercase()))
                                .unwrap_or(false)
                                || entry
                                    .display_name
                                    .as_deref()
                                    .map(|n| {
                                        handles.contains(&n.to_ascii_lowercase().replace(' ', ""))
                                    })
                                    .unwrap_or(false);
                            if hit
                                && !tags.iter().any(|t| {
                                    t.first().map(String::as_str) == Some("p")
                                        && t.get(1).map(String::as_str) == Some(pk.as_str())
                                })
                            {
                                tags.push(vec!["p".into(), pk]);
                            }
                        }
                    }
                }

                let unsigned = UnsignedEvent {
                    pubkey: me.clone(),
                    created_at: (js_sys::Date::now() / 1000.0) as u64,
                    kind: 42,
                    tags,
                    content: body,
                };
                let build = async {
                    let post = writer.prepare(&cid, Some(signer.clone()), unsigned).await?;
                    let signed = signer.sign_event(post).await;
                    signed.map_err(|e| format!("Sign failed: {e}"))
                };
                // The text stays in the box until the relay has it. After
                // silence the same event goes out again, never a second one.
                match writer.publish_once(&relay, &key, build).await {
                    Ok(signed) => {
                        if let Some(accepted) = accepted {
                            let _ = accepted.try_set(Some(signed));
                        }
                        // The view may have gone since: `try_`.
                        if text.try_with_untracked(|t| same_post(t) == sent) == Some(true) {
                            let _ = text.try_set(String::new());
                        }
                        let _ = reply_to.try_set(None);
                        // Its callback goes with it, and would panic;
                        // what stays is the draft, now sent.
                        if !sending.is_disposed() {
                            on_sent.run(());
                        } else if same_post(&load_draft(Some(&me), &cid)) == sent {
                            save_draft(Some(&me), &cid, "");
                        }
                        // The member may be back, with the text in a new box.
                        note_accepted(&me, &cid, sent);
                    }
                    Err(why) => toasts.show(why, ToastVariant::Error),
                }
                drop(on_its_way);
                let _ = sending.try_set(false);
            });
        }
    };

    let on_pick_file = {
        let cid = channel_id.clone();
        move |ev: web_sys::Event| {
            #[cfg(target_arch = "wasm32")]
            {
                use wasm_bindgen::JsCast;
                let Some(inp) = ev
                    .target()
                    .and_then(|t| t.dyn_into::<web_sys::HtmlInputElement>().ok())
                else {
                    return;
                };
                let Some(file) = inp.files().and_then(|fl| fl.get(0)) else {
                    return;
                };
                inp.set_value("");
                // The board's own section decides, as in the forum; one not
                // loaded yet is in no zone, so nothing is uploaded.
                let section = channels.channels.with_untracked(|cs| {
                    cs.iter().find(|c| c.id == cid).map(|c| c.section.clone())
                });
                let container = match crate::upload::plan_upload(
                    &file.name(),
                    &file.type_(),
                    file.size() as u64,
                    &media_target_for_section(section.as_deref()),
                    &load_zones(),
                    encryption_enabled(),
                ) {
                    Ok(container) => container,
                    Err(refusal) => {
                        toasts.show(refusal, ToastVariant::Warning);
                        return;
                    }
                };
                let Some(signer) = auth.get_signer() else {
                    toasts.show("Sign in to upload images", ToastVariant::Warning);
                    return;
                };
                let pk = signer.public_key().to_string();
                let pod_api = cfg.with_value(|c| c.pod_api.clone());
                uploading.set(true);
                wasm_bindgen_futures::spawn_local(async move {
                    let effective_pod = if !pod_api.is_empty() {
                        pod_api
                    } else {
                        nostr_bbs_client_core::utils::relay_url::pod_api_base()
                    };
                    let res = crate::upload::compress_and_upload(
                        &file,
                        &pk,
                        signer.as_ref(),
                        &effective_pod,
                        &container,
                    )
                    .await;
                    match res {
                        Ok(url) => {
                            text.update(|d| {
                                if !d.is_empty() && !d.ends_with('\n') && !d.ends_with(' ') {
                                    d.push('\n');
                                }
                                d.push_str(&url);
                            });
                            toasts.show("Image uploaded to pod", ToastVariant::Success);
                        }
                        Err(e) => toasts.show(format!("Upload failed: {e}"), ToastVariant::Error),
                    }
                    uploading.set(false);
                });
            }
            #[cfg(not(target_arch = "wasm32"))]
            let _ = (ev, &cid, &cfg, channels);
        }
    };

    let submit_click = submit.clone();
    let submit_key = submit.clone();

    view! {
        {move || if !auth.is_authenticated().get() {
            view! {
                <div class="tui-card tui-row-between">
                    <span class="tui-muted">"Sign in to post or reply in this board."</span>
                    <button
                        type="button"
                        class="bbs-btn bbs-btn-primary bbs-btn-sm"
                        on:click=move |_| router.go(Route::Settings)
                    >"Sign in"</button>
                </div>
            }.into_any()
        } else {
            let sc = submit_click.clone();
            let sk = submit_key.clone();
            let op = on_pick_file.clone();
            view! {
                <div class="bbs-composer" id="bbs-reply-composer">
                    {move || reply_to.try_get().flatten().map(|(id, _)| view! {
                        <div class="tui-row-between" style="font-size:0.8rem">
                            <span class="tui-muted">"↳ Quoting " {shorten_pubkey(&id)} " · replies to the topic"</span>
                            <button
                                type="button"
                                class="bbs-btn bbs-btn-ghost bbs-btn-sm"
                                on:click=move |_| reply_to.set(None)
                            >"Reply to topic"</button>
                        </div>
                    })}
                    <textarea
                        class="bbs-textarea"
                        placeholder=placeholder
                        prop:value=move || text.try_get().unwrap_or_default()
                        on:input=move |ev| text.set(event_target_value(&ev))
                        on:keydown=move |ev| {
                            if (ev.ctrl_key() || ev.meta_key()) && ev.key() == "Enter" {
                                ev.prevent_default();
                                sk();
                            }
                        }
                    ></textarea>
                    <div class="tui-row-between">
                        <div class="tui-row">
                            <button
                                type="button"
                                class="bbs-btn bbs-btn-sm"
                                disabled=move || uploading.try_get().unwrap_or(false)
                                on:click=move |_| {
                                    if let Some(el) = file_ref.get_untracked() {
                                        el.click();
                                    }
                                }
                            >
                                {move || if uploading.try_get().unwrap_or(false) { "… Uploading" } else { "▞ Image" }}
                            </button>
                            <input
                                node_ref=file_ref
                                type="file"
                                accept=ACCEPT_IMAGES_ONLY
                                class="bbs-file-input"
                                on:change=op
                            />
                            <span class="tui-muted" style="font-size:0.76rem">"Ctrl+Enter to send"</span>
                        </div>
                        <button
                            type="button"
                            class="bbs-btn bbs-btn-primary"
                            disabled=move || {
                                on_its_way()
                                    || text.try_with(|t| t.trim().is_empty()).unwrap_or(true)
                            }
                            on:click=move |_| sc()
                        >
                            {move || if on_its_way() { "Sending…" } else { "Send ▶" }}
                        </button>
                    </div>
                </div>
            }.into_any()
        }}
    }
}

#[cfg(test)]
mod tests {
    use super::{
        board_card, board_card_memo, keep_quote, load_draft, load_quote, post_key, quote_key,
        save_draft, topic_reply_tags, topic_root_tags, BoardWait, PostsWaiting, Reply,
    };
    use leptos::prelude::*;
    use nostr_bbs_client_core::relay::sign_in::SignIn;
    use nostr_bbs_client_core::utils::host::virtual_time as clock;
    use nostr_bbs_client_core::utils::web_storage::Area;

    /// A members-only board the relay never answers for, `session` being
    /// (signed in, with an extension).
    fn unanswered_board(
        session: (bool, bool),
    ) -> (
        Owner,
        Memo<super::BoardCard>,
        RwSignal<u32>,
        RwSignal<SignIn>,
    ) {
        clock::install();
        let owner = Owner::new();
        let (card, attempt, sign_in) = owner.with(|| {
            let (attempt, sign_in) = (RwSignal::new(0), RwSignal::new(SignIn::AwaitingSigner));
            let card = board_card_memo(|| false, || false, move || session, true, attempt, sign_in);
            (card, attempt, sign_in)
        });
        clock::settle();
        (owner, card, attempt, sign_in)
    }

    #[test]
    fn a_post_is_the_same_only_with_its_topic_and_the_post_it_quotes() {
        let tags = |topic, quote| topic_reply_tags("board", topic, "author", quote);
        let key = |tags: &[Vec<String>], text| post_key("me", tags, text);
        let first = key(&tags("topic", None), "Thanks");
        assert_eq!(first, key(&tags("topic", None), " Thanks\n"));
        assert_ne!(first, key(&tags("other topic", None), "Thanks"));
        assert_ne!(first, key(&tags("topic", Some(("post", "pk"))), "Thanks"));
        assert_ne!(first, key(&topic_root_tags("board"), "Thanks"));
        assert_ne!(first, key(&tags("topic", None), "Thanks!"));
        assert_ne!(first, post_key("you", &tags("topic", None), "Thanks"));
    }

    /// A reply box: opened, then used, then left.
    struct ReplyBox(&'static str, String, Reply);

    impl ReplyBox {
        fn open(topic: &'static str) -> Self {
            let text = load_draft(Some("me"), "board");
            let empty = Reply {
                text: text.clone(),
                quote: None,
            };
            let held = keep_quote(("me", "board", topic), &text, None, empty);
            Self(topic, text, held)
        }

        fn now(&mut self, text: &str, quote: Option<&str>) {
            save_draft(Some("me"), "board", text);
            let now = Reply {
                text: text.into(),
                quote: quote.map(|id| (id.to_string(), "pk".to_string())),
            };
            let before = Some(&self.2);
            self.2 = keep_quote(("me", "board", self.0), &self.1, before, now);
        }

        fn quotes(&self) -> Option<&str> {
            self.2.quote.as_ref().map(|(id, _)| id.as_str())
        }
    }

    #[test]
    fn a_drafted_reply_keeps_the_post_it_quotes() {
        let mut first = ReplyBox::open("topic");
        first.now("", Some("post"));
        first.now("Yes", Some("post"));
        assert_eq!(ReplyBox::open("topic").quotes(), Some("post"));
        // Opening the section's draft in another topic quotes nothing there and
        // changes nothing here.
        assert_eq!(ReplyBox::open("other").quotes(), None);
        let mut again = ReplyBox::open("topic");
        assert_eq!(again.quotes(), Some("post"));
        // The last choice is what is kept: another post, then none.
        again.now("Yes", Some("second"));
        assert_eq!(ReplyBox::open("topic").quotes(), Some("second"));
        again.now("Yes", None);
        assert_eq!(ReplyBox::open("topic").quotes(), None);
    }

    #[test]
    fn a_quoted_post_goes_with_its_text() {
        let mut first = ReplyBox::open("topic");
        first.now("Yes", Some("post"));
        // Written over in another topic, it is another reply.
        ReplyBox::open("other").now("Something else", None);
        assert_eq!(ReplyBox::open("topic").quotes(), None);

        ReplyBox::open("topic").now("Yes", Some("post"));
        // The forum writes the same draft, and knows nothing of the quote.
        save_draft(Some("me"), "board", "Written in the forum");
        assert_eq!(ReplyBox::open("topic").quotes(), None);
        save_draft(Some("me"), "board", "Yes");
        assert_eq!(ReplyBox::open("topic").quotes(), Some("post"));
        assert!(Area::Local.get(&quote_key("me", "board")).is_some());
        assert_eq!(load_quote("you", "board", "topic", "Yes"), None);
        // Accepted by the relay, or emptied.
        save_draft(Some("me"), "board", "");
        assert_eq!(Area::Local.get(&quote_key("me", "board")), None);
    }

    #[test]
    fn what_the_member_does_before_the_topic_is_known_counts() {
        ReplyBox::open("topic").now("Yes", Some("post"));
        let step = |text: &str, quote: Option<&str>| {
            let now = Reply {
                text: text.into(),
                quote: quote.map(|id| (id.to_string(), "pk".to_string())),
            };
            let held = keep_quote(("me", "board", "topic"), "Yes", None, now);
            held.quote.map(|(id, _)| id)
        };
        assert_eq!(step("Yes", Some("second")).as_deref(), Some("second"));
        assert_eq!(step("Yes", None).as_deref(), Some("second"));
        assert_eq!(step("Yes, but", None), None);
    }

    #[test]
    fn a_text_on_its_way_is_held_in_every_box_of_that_draft() {
        Owner::new().with(|| {
            let posts = PostsWaiting::default();
            let first = posts.start("me", "board", "Hello\n").expect("not sent yet");
            assert!(posts.on("me", "board", " Hello"), "a box opened again");
            assert!(posts.start("me", "board", "Hello").is_none());
            for (member, board, text) in [
                ("me", "board", "Hello, all"),
                ("me", "other", "Hello"),
                ("you", "board", "Hello"),
            ] {
                assert!(!posts.on(member, board, text), "{member} {board} {text}");
            }
            drop(first);
            assert!(!posts.on("me", "board", "Hello"), "settled");
        });
    }

    #[test]
    fn an_unanswered_board_stops_loading_and_try_again_starts_over() {
        let (_owner, card, attempt, _) = unanswered_board((true, true));
        clock::advance(14_999);
        assert_eq!(card.get_untracked().title, "Loading topics…");
        clock::advance(1);
        let late = card.get_untracked();
        assert_eq!((late.title, late.retry), ("Topics unavailable", true));
        assert!(late.body.contains("signing extension"), "{}", late.body);
        attempt.set(1);
        assert_eq!(card.get_untracked().title, "Loading topics…");
        clock::advance(15_000);
        assert!(card.get_untracked().retry);
    }

    #[test]
    fn a_sign_in_just_before_the_limit_is_not_a_connection_fault() {
        let (_owner, card, _, sign_in) = unanswered_board((true, true));
        clock::advance(14_000);
        sign_in.set(SignIn::Accepted);
        clock::advance(14_000);
        assert_eq!(card.get_untracked().title, "Loading topics…");
        clock::advance(1_000);
        assert!(card.get_untracked().body.contains("Check your connection"));
    }

    #[test]
    fn a_visitor_is_told_to_sign_in_not_to_check_the_connection() {
        let (_owner, card, _, sign_in) = unanswered_board((false, false));
        sign_in.set(SignIn::NoSigner);
        clock::advance(15_000);
        assert_eq!(card.get_untracked().title, "Members only");
    }

    #[test]
    fn a_board_the_relay_never_answers_for_stops_waiting_and_says_why() {
        let wait = BoardWait {
            gated: true,
            signed_in: true,
            ..Default::default()
        };
        let why = Some("Waiting for your signing extension to answer.");
        let before = board_card(wait, why);
        assert_eq!((before.title, before.retry), ("Loading topics…", false));

        let late = BoardWait {
            deadline_passed: true,
            ..wait
        };
        let card = board_card(late, why);
        assert_eq!(card.title, "Topics unavailable");
        assert_eq!(Some(card.body), why);
        assert!(card.retry);
        // Sign-in is not what a public board waits for.
        let public = board_card(
            BoardWait {
                gated: false,
                ..late
            },
            why,
        );
        assert!(public.body.contains("Check your connection") && public.retry);
        assert!(board_card(late, None)
            .body
            .contains("Check your connection"));
    }

    #[test]
    fn a_late_answer_beats_the_deadline() {
        let late = BoardWait {
            deadline_passed: true,
            signed_in: true,
            ..Default::default()
        };
        let held = board_card(BoardWait { held: true, ..late }, None);
        assert_eq!((held.title, held.retry), ("Loading topics…", false));
        let empty = board_card(
            BoardWait {
                settled: true,
                ..late
            },
            None,
        );
        assert_eq!((empty.title, empty.retry), ("Board is empty", false));
    }

    #[test]
    fn no_bbs_text_shows_or_stores_an_attachment_key() {
        use nostr_bbs_client_core::utils::sealed_attachment::test_links;
        for link in test_links("a.epub") {
            assert_eq!(super::snippet(&link, 160), "[a.epub]");
            assert_eq!(super::draft_text(&link), "[a.epub]");
        }
        for link in test_links("a.png") {
            assert!(super::extract_image_urls(&super::name_sealed_links(&link)).is_empty());
        }
    }

    /// The sheet's text with comments removed, for rule checks.
    fn css() -> String {
        let raw = include_str!("../../assets/bbs.css");
        let mut out = String::new();
        let mut rest = raw;
        while let Some(at) = rest.find("/*") {
            out.push_str(&rest[..at]);
            rest = rest[at..]
                .find("*/")
                .map_or("", |end| &rest[at + end + 2..]);
        }
        out.push_str(rest);
        out
    }

    /// The body of the first rule whose selector list ends with `selector`,
    /// searching from `from`.
    fn rule<'a>(css: &'a str, selector: &str, from: usize) -> &'a str {
        let at = css[from..]
            .find(&format!("{selector} {{"))
            .map(|i| from + i)
            .unwrap_or_else(|| panic!("no rule for {selector}"));
        let body = &css[at..];
        &body[..body.find('}').expect("rule closes")]
    }

    #[test]
    fn topic_rows_have_fixed_line_heights() {
        let css = css();
        // Neither line of a row wraps, so "started by" or a long title never
        // adds a line.
        assert!(rule(&css, ".bbs-topic-meta", 0).contains("flex-wrap: nowrap"));
        assert!(rule(&css, ".bbs-topic-title-row", 0).contains("flex-wrap: nowrap"));
        assert!(rule(&css, ".bbs-topic-people", 0).contains("flex-wrap: nowrap"));
        let title = rule(&css, ".bbs-topic-title", 0);
        assert!(title.contains("white-space: nowrap") && title.contains("text-overflow: ellipsis"));
        // The reply count and time keep their width.
        assert!(rule(&css, ".bbs-topic-time", 0).contains("flex: 0 0 auto"));
    }

    #[test]
    fn the_title_has_the_first_line_to_itself() {
        // The lock and the subscribe toggle stack in the left gutter and the
        // reply count sits with the metadata, so nothing but NEW shares the
        // title's line (a phone holds ~20 columns).
        let src = include_str!("thread.rs");
        let row = &src[src.find("fn TopicRow(").expect("TopicRow")..];
        let title_row = row.find("bbs-topic-title-row").expect("title row");
        let meta = row.find("bbs-topic-meta\"").expect("meta row");
        let replies = row.find("bbs-topic-replies").expect("reply count");
        let lock = row.find("bbs-topic-lock\"").expect("lock");
        assert!(lock < title_row && title_row < meta && meta < replies);
        let css = css();
        let lock_rule = rule(&css, ".bbs-topic-lock", 0);
        assert!(lock_rule.contains("position: absolute"));
        // The toggle starts one title line below the lock.
        assert!(rule(&css, ".bbs-sub-toggle", 0).contains("+ 1.5em"));
    }

    #[test]
    fn phone_titles_always_take_two_lines() {
        // In the 2x phone layout the title may wrap to two lines and always
        // reserves both (em, so it follows the text scale).
        let css = css();
        let phone = css.find("--fs-mobile: 2;").expect("the phone media query");
        let title = rule(&css, ".bbs-topic-title", phone);
        assert!(title.contains("-webkit-line-clamp: 2"));
        assert!(title.contains("min-height: 3em"));
        assert!(title.contains("white-space: normal"));
    }

    #[test]
    fn a_post_picture_keeps_one_height_whatever_its_state() {
        let css = css();
        let rule = rule(&css, ".bbs-ascii-card .ascii-img-box", 0);
        assert!(rule.contains("height: calc(var(--cols, 80) * 0.5em)"));
        assert!(rule.contains("overflow: hidden"));
        assert!(rule.contains("line-height: 1"));
        // Every art state (loading, loaded, placeholder) is drawn in the box.
        let src = include_str!("../ascii_img.rs");
        let body = &src[src.find("fn art_body(").expect("art_body")..];
        let body = &body[..body.find("\n}\n").expect("end of art_body")];
        assert!(body.contains("class=\"ascii-img-box\""));
        assert!(body.contains("art_face("));
        // Post images are drawn by the card the rule is scoped to.
        let thread = include_str!("thread.rs");
        let image = &thread[thread.find("fn PostImage(").expect("PostImage")..];
        assert!(image.contains("class=\"bbs-ascii-card\""));
    }

    #[test]
    fn the_updated_control_keeps_its_space_when_hidden() {
        let css = css();
        let hidden = rule(&css, ".bbs-hidden-keep-space", 0);
        assert!(hidden.contains("visibility: hidden"));
        assert!(!hidden.contains("display: none"));
    }
}
