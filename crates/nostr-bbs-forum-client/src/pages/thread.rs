//! Thread page -- a single TOPIC (kind-42 root), shown as numbered pages.
//!
//! Route: `/:zone/:section/:topic` (and the legacy `/forums/…` form), with
//! the page in the query: `?page=N`, or `?focus=<post id>` for a link to a
//! post (see [`super::thread_address`]).
//!
//! ## BBS composition
//!
//! - A *zone* (`:category`, readable config id) groups *sections*.
//! - A *section* (`:section`) is a kind-40 channel; the URL carries a HASH of
//!   the channel id (#9), resolved back to the channel via the shared store.
//! - A *topic* (`:topic`) is a kind-42 ROOT message inside that channel; the
//!   URL carries a HASH of the root event id (#9, a prefix of the id itself).
//!
//! ## Pages
//!
//! A topic is read 25 posts to a page, the root being post #1, as the relay
//! numbers them (`TOPIC-PAGE`, ADR-2039). Each navigation opens one page
//! through the shared [`ChannelStore`](crate::stores::channels::ChannelStore)
//! and the page paints once, when its posts, edits, reactions and
//! decryptions are all in; nothing above the reader moves afterwards. The
//! thread container carries `data-topic-page="pending" | "ready" |
//! "failed"` with `data-page` and `data-pages`, so a browser test can wait
//! for the paint and then measure.
//!
//! Live replies join the last page while it has room; anywhere else they are
//! counted in a "new replies" link to the last page. A relay that cannot page
//! a topic gets its newest posts on a single page, with a note.
//!
//! The reply composer publishes a kind-42 e-tagging the topic root (NIP-10
//! root + reply markers). Once the relay accepts it, the post is shown on
//! this page when it belongs here, or its page is opened with it in focus.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use leptos::prelude::*;
use leptos_router::components::A;
use leptos_router::hooks::{use_location, use_navigate, use_params_map, use_query_map};
use leptos_router::NavigateOptions;
use nostr_bbs_core::NostrEvent;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::spawn_local;

use crate::app::{base_href, current_app_path};
use crate::auth::use_auth;
use crate::components::access_denied::AccessDenied;
use crate::components::agent_badge::AgentBadge;
use crate::components::avatar::{Avatar, AvatarSize};
use crate::components::breadcrumb::{Breadcrumb, BreadcrumbItem};
use crate::components::canonical_address::keep_address_canonical;
use crate::components::confirm_dialog::ConfirmDialog;
use crate::components::copy_key::KeyName;
use crate::components::draft_indicator::{return_unsent, unsettled};
use crate::components::link_preview::LinkPreview;
use crate::components::media_embed::{is_embed_url, MediaEmbed};
use crate::components::mention_text::{normalise_mention_pubkey, MentionText};
use crate::components::message_input::MessageInput;
use crate::components::pager::{pager_visible, Pager};
use crate::components::reaction_bar::ReactionBar;
use crate::components::subscriptions_panel::toggle_with_notice;
use crate::components::swipe_actions::{
    card_style, copy_link, copy_post, frame_style, moving, use_swipe_actions, SwipeAction,
    SwipeHint, SwipeSurface,
};
use crate::components::tip_button::TipControl;
use crate::components::toast::{use_toasts, ToastStore, ToastVariant};
use crate::components::user_display::use_display_name_memo;
use crate::relay::{unless_kept, RelayConnection};
use crate::stores::channels::{
    roots_key, topic_key, use_channel_store, ChannelMeta, FallbackReason, OwnReply,
};
use crate::stores::subs_panel::{toggle_label, SubscribeToggle};
use crate::stores::topic_read::{read_mark_for, use_topic_read};
use crate::stores::zone_access::use_zone_access;
use crate::stores::zones::{load_zones, Zone, ZoneVisibility};
use crate::utils::format_relative_time;
use crate::utils::lookup::{
    deadline_after_sign_in, key_state_memo, timeout_detail, zone_is_encrypted, zone_is_gated,
    Lookup,
};
use crate::utils::section_url::{canonical_topic_path, find_by_section_slug, section_path};
use crate::utils::slug_hash::matches_topic_slug;
use crate::utils::swipe::{PointerKind, RowSwipeState};
use crate::utils::zone_theme::zone_accent_style_cfg;
use crate::zone_crypto::key_owner::Owner;

use crate::topics::pages::post_anchor_id;
use crate::topics::{
    board_events, caught_up_target, edit_tags, edit_target_of, find_held, find_topic_root,
    first_line, latest_version, parent_of, scroll_target, topic_reply_tags, view_key, PageCard,
    PageSelector, QuotedRef, ReplyView, TopicPage, TopicPageState,
};

use super::section::{category_display_name, resolve_channel};
use super::thread_address::{
    failure_message, fallback_note, focus_href, new_replies_page, page_href, ThreadAddress,
};

/// Height of the placeholder a page shows until it paints. Fixed, so the
/// page below it (the composer) does not jump while it waits.
const SKELETON_HEIGHT: &str = "height: 36rem";

/// How long a linked post stays outlined after the page scrolls to it.
const FLASH_MS: i32 = 2_500;

/// The post a new reply is quoting — set when the reader taps "Reply" on a post,
/// consumed by the single bottom composer, and cleared after send/dismiss. A
/// reply always appends to the end of the topic; the target only decides which
/// message it quotes and whose author is notified.
#[derive(Clone)]
struct ReplyTarget {
    id: String,
    pubkey: String,
    author: String,
    snippet: String,
}

/// One navigation's page request: the topic and the address it was opened
/// for. A new key means a new request; anything else (store traffic, a
/// decrypt, a read mark moving) never re-opens the page.
#[derive(Clone, Debug, PartialEq, Eq)]
struct OpenKey {
    /// The section's channel id, lower-case.
    channel: String,
    /// The root id the page was asked for by, lower-case.
    root: String,
    /// The page and post the URL names.
    address: ThreadAddress,
    /// Bumped by the reader's "Try again".
    retry: u32,
    /// A gated zone with a signed-in reader: the request waits for AUTH.
    wait_auth: bool,
    /// The signed-in reader's pubkey: another reader is another request.
    reader: Option<String>,
}

impl OpenKey {
    /// The same navigation as `other`, but for another id of the root (a
    /// sealed root opening under its original id).
    fn same_navigation(&self, other: &OpenKey) -> bool {
        self.channel == other.channel
            && self.address == other.address
            && self.retry == other.retry
            && self.wait_auth == other.wait_auth
            && self.reader == other.reader
    }
}

/// Whether moving from key `previous` to `next` needs a new page request.
/// Any change does, except one: once the page has painted (`painted`), the
/// AUTH requirement flipping on its own (the same reader, topic and address)
/// leaves the painted page alone. A real sign-in or sign-out changes the
/// reader and still re-opens.
fn reopen_needed(previous: Option<&OpenKey>, next: &OpenKey, painted: bool) -> bool {
    let Some(previous) = previous else {
        return true;
    };
    if previous == next {
        return false;
    }
    let auth_only = OpenKey {
        wait_auth: next.wait_auth,
        ..previous.clone()
    } == *next;
    !(painted && auth_only)
}

/// Whether to hold the page request back on this address: a legacy
/// `/forums/…` topic address (`current`, base-relative) about to be replaced
/// by its canonical form (`canonical`). That replace changes route, which
/// mounts the page afresh, so a request sent now would be sent twice.
fn defer_open(current: &str, canonical: Option<&str>) -> bool {
    current.starts_with("/forums/") && canonical.is_some_and(|c| c != current)
}

/// Where the shown page stands, for the thread container.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PagePhase {
    /// Asked for, or its posts are still arriving.
    Pending,
    /// Painted.
    Ready,
    /// Refused or failed; the value is the store's reason.
    Failed(String),
}

impl PagePhase {
    /// The `data-topic-page` value.
    fn attr(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Ready => "ready",
            Self::Failed(_) => "failed",
        }
    }
}

/// What a painted page renders: the answer and the cards made from it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ShownPage {
    page: Arc<TopicPage>,
    fallback: Option<FallbackReason>,
    cards: Vec<PageCard>,
    /// Live posts appended to this page.
    appended: u32,
    /// Live posts that belong on a later page.
    new_elsewhere: u32,
    /// How far a reader of this page has read (seconds).
    read_upto: Option<u64>,
    /// The text each locked card shows, by card id.
    locked_notes: HashMap<String, &'static str>,
}

/// The `<For>` key of a card: it re-renders when what it shows changes (an
/// edit, a deletion, a decrypt).
fn card_key(card: &PageCard) -> (String, u64) {
    match card {
        PageCard::Post { reply, children } => {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            view_key(reply).hash(&mut h);
            for child in children {
                child.id.hash(&mut h);
                view_key(child).hash(&mut h);
            }
            (reply.id.clone(), h.finish())
        }
        PageCard::Deleted { id } => (id.clone(), 1),
        PageCard::Locked { id } => (id.clone(), 2),
    }
}

/// Whether the relay's acceptance of the reader's reply to topic
/// `reply_root` still concerns the page: a page is open (`open`: its root id
/// and the ids its answer knows the root by; `None` when the reader has left
/// the thread) and it is that topic's page.
fn own_reply_applies(open: Option<(&str, &[String])>, reply_root: &str) -> bool {
    open.is_some_and(|(root, keys)| {
        root.eq_ignore_ascii_case(reply_root)
            || keys.iter().any(|k| k.eq_ignore_ascii_case(reply_root))
    })
}

/// Whether the address has moved off the topic whose page is open: the
/// topic slug no longer names the open root (`open`), or the section now
/// resolves to another channel than the page was opened in. A channel not
/// resolved yet (`None`, a list reload) is not a move.
fn left_topic(open: &str, opened_channel: Option<&str>, slug: &str, channel: Option<&str>) -> bool {
    let other_channel = matches!(
        (opened_channel, channel),
        (Some(was), Some(now)) if !was.eq_ignore_ascii_case(now)
    );
    other_channel || !matches_topic_slug(open, slug)
}

/// Keep each post's quote block as it was when the post first painted, as
/// adding or removing that line would move every post below it. A post that
/// painted without one never gains it; one that painted with it keeps it,
/// showing the latest text while the quoted post is readable and the text
/// it painted with once it is not (deleted, or no longer decrypted).
/// `painted` holds, by post id, the block each post first painted with;
/// posts not seen before are recorded now.
fn hold_quote_blocks(cards: &mut [PageCard], painted: &mut HashMap<String, Option<QuotedRef>>) {
    let mut hold = |reply: &mut ReplyView| {
        let first = painted
            .entry(reply.id.to_ascii_lowercase())
            .or_insert_with(|| reply.quote.clone());
        reply.quote = match (first.as_ref(), reply.quote.take()) {
            (None, _) => None,
            (Some(_), Some(now)) => Some(now),
            (Some(then), None) => Some(then.clone()),
        };
    };
    for card in cards {
        if let PageCard::Post { reply, children } = card {
            hold(reply);
            children.iter_mut().for_each(&mut hold);
        }
    }
}

/// The text a locked card shows: the decryptor's own placeholder when the
/// post is held with one, else the missing-key line.
fn locked_note(ev: Option<&NostrEvent>) -> &'static str {
    match ev {
        Some(ev) if ev.content == crate::zone_crypto::PLACEHOLDER_UNDECRYPTABLE => {
            crate::zone_crypto::PLACEHOLDER_UNDECRYPTABLE
        }
        _ => crate::zone_crypto::PLACEHOLDER_MISSING_KEY,
    }
}

/// Scroll the first of `ids` that is rendered into the middle of the
/// window, outlining it for a moment when `flash`. Returns whether one was.
fn scroll_to_post(ids: &[String], flash: bool) -> bool {
    let Some(doc) = web_sys::window().and_then(|w| w.document()) else {
        return false;
    };
    let Some(el) = ids
        .iter()
        .find_map(|id| doc.get_element_by_id(&post_anchor_id(id)))
    else {
        return false;
    };
    let opts = web_sys::ScrollIntoViewOptions::new();
    opts.set_block(web_sys::ScrollLogicalPosition::Center);
    el.scroll_into_view_with_scroll_into_view_options(&opts);
    if flash {
        // A ring is a box shadow: it outlines without moving anything.
        let cl = el.class_list();
        let _ = cl.add_2("ring-2", "ring-amber-400/70");
        crate::utils::set_timeout_once(
            move || {
                let _ = cl.remove_2("ring-2", "ring-amber-400/70");
            },
            FLASH_MS,
        );
    }
    true
}

/// The thread's status line: what is happening (`phase`), where the
/// painted page sits (`position`: page, pages, fallback) and whether the
/// reader's zone keys are still arriving.
fn page_status(
    phase: &PagePhase,
    position: Option<(u32, u32, Option<FallbackReason>)>,
    keys_loading: bool,
) -> String {
    match (phase, position) {
        (PagePhase::Pending, _) if keys_loading => {
            "Fetching your keys for this zone\u{2026}".into()
        }
        (PagePhase::Pending, _) => "Loading posts\u{2026}".into(),
        (PagePhase::Failed(_), _) => "This page could not be loaded".into(),
        (PagePhase::Ready, Some((_, _, Some(_)))) => "Showing the newest posts".into(),
        (PagePhase::Ready, Some((page, pages, None))) => format!("Page {page} of {pages}"),
        (PagePhase::Ready, None) => String::new(),
    }
}

/// DOM id of the painted page's heading (the count line), which takes
/// keyboard focus after a page turn.
const PAGE_HEADING_ID: &str = "thread-page-heading";

/// Move keyboard focus to the page heading without scrolling: the scroll
/// target (or the router's scroll to the top) decides where the page sits.
fn focus_page_heading() {
    let Some(el) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.get_element_by_id(PAGE_HEADING_ID))
        .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok())
    else {
        return;
    };
    let opts = web_sys::FocusOptions::new();
    opts.set_prevent_scroll(true);
    let _ = el.focus_with_options(&opts);
}

/// Scroll to the first of `ids` once the browser has laid out the change
/// that put it on screen.
fn scroll_to_post_after_paint(ids: Vec<String>, flash: bool) {
    request_animation_frame(move || {
        scroll_to_post(&ids, flash);
    });
}

/// The base-relative path of the page the window shows, without query.
fn window_app_path() -> Option<String> {
    let pathname = web_sys::window()?.location().pathname().ok()?;
    Some(current_app_path(&pathname))
}

/// The kind-40 channel whose section-hash matches `section_slug_param` within
/// the requested zone. Falls back to the shared plaintext resolver so legacy /
/// seeded plaintext section links keep working.
fn resolve_section_channel(
    channels: &[ChannelMeta],
    category_slug: &str,
    section_slug_param: &str,
    zones: &[Zone],
) -> Option<ChannelMeta> {
    // Hashed form first (#9): the channel-id hash (canonical), or the
    // section-tag hash old Forums index links carry, scoped to the zone.
    if let Some(found) = find_by_section_slug(channels, category_slug, section_slug_param, zones) {
        return Some(found.clone());
    }
    // Legacy plaintext fallback (shared with SectionPage).
    resolve_channel(channels, category_slug, section_slug_param, zones)
}

/// Thread page: one numbered page of a topic, with the reply composer.
#[component]
pub fn ThreadPage() -> impl IntoView {
    let relay = expect_context::<RelayConnection>();
    let sign_in = relay.sign_in();
    let auth = use_auth();
    let store = use_channel_store();
    let topic_read = use_topic_read();
    let subs = crate::stores::thread_subs::try_use_thread_subs();
    let zone_access = use_zone_access();
    // Copy for the zone-first breadcrumb (ADR-107); `ZoneAccess` is `Copy`.
    let za_breadcrumb = zone_access;
    let toasts = use_toasts();
    let location = use_location();
    let query = use_query_map();
    let navigate = StoredValue::new(use_navigate());

    let params = use_params_map();
    let category_slug = move || params.read().get("category").unwrap_or_default();
    let section_param = move || params.read().get("section").unwrap_or_default();
    let topic_param = move || params.read().get("topic").unwrap_or_default();

    // Canonicalised zone URL slug: the `:category` param may be the zone's
    // configured slug OR its immutable id (both resolve via
    // `resolve_zone_param` so legacy `/zone1/…` links keep working), but every
    // link THIS page emits must read `/welcome/…` — never the raw id — so a
    // user arriving via an id URL never sees it propagate into child links.
    let category_url_slug = move || {
        let raw = category_slug();
        let zs = load_zones();
        crate::stores::zones::resolve_zone_param(&raw, &zs)
            .map(|z| crate::stores::zones::zone_slug(z).to_string())
            .unwrap_or(raw)
    };

    // Zone access gate — identical contract to SectionPage (ADR-022: the relay
    // is the real boundary; unknown zones default accessible).
    let has_zone_access = Memo::new(move |_| {
        let cat = category_slug();
        let zs = load_zones();
        let resolved = crate::stores::zones::resolve_zone_param(&cat, &zs).cloned();
        match resolved {
            Some(zone) => {
                zone.visibility == ZoneVisibility::Public || zone_access.is_member_of(&zone)
            }
            None => true,
        }
    });

    // Resolve the section channel from the shared store (hashed slug → channel).
    let resolved_channel = Signal::derive(move || {
        let chans = store.channels.get();
        let zones = load_zones();
        resolve_section_channel(&chans, &category_slug(), &section_param(), &zones)
    });

    // Whether the missing-root walk has restarted the channel's history
    // window from the newest page (see the walk below). Absence is only
    // concluded after the walk covered the newest messages too.
    let groups = crate::components::topic_groups::Session::new(Memo::new(move |_| {
        resolved_channel.get().map(|c| c.id)
    }));
    let restarted = StoredValue::new(false);

    // Pod container for images attached in this thread: the channel's zone.
    let thread_media_target = Signal::derive(move || {
        crate::stores::zones::media_target_for_section(
            resolved_channel.get().map(|c| c.section).as_deref(),
        )
    });

    // Top up the per-channel history once the channel id is known (idempotent):
    // it carries the topic roots and the live posts.
    {
        let relay = relay.clone();
        Effect::new(move |_| {
            if let Some(ch) = resolved_channel.get() {
                store.ensure_subscribed(&relay, &ch.id);
            }
        });
    }

    // The root id the shown page was opened with; every page read uses it.
    let opened_root = RwSignal::new(None::<String>);

    // What this page holds for the channel: its window and topic roots (one
    // root-list REQ, not windowed), plus the open page's own events. The
    // root is found here, and its edits for the title.
    let held_events = Signal::derive(move || {
        let Some(cid) = resolved_channel.get().map(|c| c.id) else {
            return Vec::<NostrEvent>::new();
        };
        let channel = store.list_events(&cid);
        let roots = store.list_events(&roots_key(&cid));
        let mut events = board_events(&channel, &roots);
        if let Some(root) = opened_root.get() {
            let held: HashSet<String> = events.iter().map(|e| e.id.clone()).collect();
            events.extend(
                store
                    .list_events(&topic_key(&root))
                    .into_iter()
                    .filter(|e| !held.contains(&e.id)),
            );
        }
        events
    });

    // The topic root event whose id maps to the :topic slug.
    // The root, once seen, is kept: the bounded channel window can evict it.
    let pinned_root = StoredValue::new(None::<NostrEvent>);
    let topic_root = Signal::derive(move || {
        let cid = match resolved_channel.get() {
            Some(ch) => ch.id,
            None => return Option::<NostrEvent>::None,
        };
        let slug = topic_param();
        // Must be a root anchored to this channel (not itself a reply).
        let found = held_events
            .with(|events| find_topic_root(events, &cid, |id| matches_topic_slug(id, &slug)));
        match found {
            Some(root) => {
                pinned_root.set_value(Some(root.clone()));
                Some(root)
            }
            None => pinned_root
                .get_value()
                .filter(|r| matches_topic_slug(&r.id, &slug)),
        }
    });

    // One URL per topic: an old form (section-tag hash, `/forums/…`, zone id,
    // full root id) is replaced in place by the canonical one. The query
    // (the page) is kept.
    keep_address_canonical(move || {
        let ch = resolved_channel.get()?;
        let root = topic_root.get().map(|r| r.id);
        canonical_topic_path(&ch, &topic_param(), root.as_deref(), &load_zones())
    });

    // "Continue where you left off" (utils::resume): remember this topic.
    // Route plus zone and section names; the topic title only for an
    // unencrypted zone (`point_for` drops it otherwise), never content.
    Effect::new(move |_| {
        if !has_zone_access.get() {
            return;
        }
        let (Some(pk), Some(ch)) = (auth.pubkey().get(), resolved_channel.get()) else {
            return;
        };
        let root = topic_root.get();
        // Always the canonical ids (see `utils::section_url`), whichever form
        // the address had: an old form is about to be replaced. A full-id
        // topic link waits for its root.
        let section = crate::utils::slug_hash::section_slug(&ch.id);
        let param = topic_param();
        let topic = match root.as_ref() {
            Some(r) => crate::utils::slug_hash::topic_slug(&r.id),
            None if crate::utils::slug_hash::is_topic_slug(&param) => param.to_lowercase(),
            None => return,
        };
        let title = root.as_ref().map(|r| first_line(&r.content));
        let name = if ch.name.trim().is_empty() {
            "Section".to_string()
        } else {
            ch.name.clone()
        };
        let visit = crate::utils::resume::TopicVisit {
            slug: &topic,
            title: title.as_deref(),
            is_zone_message: root
                .as_ref()
                .is_some_and(crate::zone_crypto::is_zone_message),
        };
        if let Some(point) = crate::utils::resume::point_for(
            &load_zones(),
            &category_slug(),
            Some((&section, &name)),
            Some(visit),
        ) {
            crate::utils::resume::remember(&pk, &point);
        }
    });

    // The root post's latest content + edited flag, folding in any author
    // edits (the page answer carries the root's edits on every page).
    let root_view = Memo::new(move |_| {
        let root = topic_root.get()?;
        let (content, created_at, edited) =
            held_events.with(|events| latest_version(&root, events));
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

    // Found / loading / not found, for the topic ROOT. Absence is only
    // reported on the relay's EOSE for the subscription that would have
    // carried the thing — the channel list for the section, this channel's
    // history query for the topic — or after the deadline. `store.loading`
    // is NOT an input: it clears on the channel list's first EOSE (or at once
    // from cache), before this channel's kind-42 history has even been
    // requested. Re-armed per topic: the route component is reused across
    // topics.
    // In a members-only zone the deadline starts again once signed in.
    let deadline = deadline_after_sign_in(
        move || (category_slug(), section_param(), topic_param()),
        move || zone_is_gated(&category_slug(), &load_zones()),
        sign_in,
    );
    // In an encrypted zone the root may be a sealed original still under its
    // envelope id until the member's keys arrive. No zone-key store means
    // nothing here can decrypt, so there is nothing to wait for.
    let zone_keys = crate::zone_crypto::store::try_use_zone_key_store();
    let auth_pubkey = auth.pubkey();
    let keys = key_state_memo(
        move || {
            zone_keys.is_some()
                && zone_is_encrypted(
                    &category_slug(),
                    &load_zones(),
                    crate::zone_crypto::encryption_enabled(),
                )
        },
        move |now| zone_keys.and_then(|z| z.key_phase_for(auth_pubkey.get().as_deref(), now)),
        deadline,
    );
    let lookup = Memo::new(move |_| {
        let gated = zone_is_gated(&category_slug(), &load_zones());
        let deadline_passed = deadline.get();
        let channel = resolved_channel.get();
        Lookup::decide(
            channel.is_some(),
            store.channel_receipt.get().settles(gated),
            deadline_passed,
        )
        .then(|| {
            let cid = channel.map(|c| c.id).unwrap_or_default();
            // With paged history a receipt only means the NEWEST page is in:
            // the topic is absent only once the walk below has reached the
            // start of the channel's history.
            let cursor = store.history_cursor(&cid);
            let settled = store.history_receipt(&cid).settles(gated)
                && cursor.exhausted
                && (cursor.newer_from.is_none() || restarted.get_value());
            Lookup::decide_with_keys(
                topic_root.with(Option::is_some),
                settled,
                keys.get(),
                deadline_passed,
            )
        })
    });
    let loading = Memo::new(move |_| lookup.get().is_loading());
    crate::components::section_visitors::observe(
        Memo::new(move |_| {
            if has_zone_access.get() && lookup.get() == Lookup::Found {
                resolved_channel.get().map(|c| c.id)
            } else {
                None
            }
        }),
        false,
    );

    // A missing root: a topic slug is a prefix of the root's id, which the
    // relay cannot match, but any loaded reply names the full root id in its
    // topic (`reply`) tag; fetch the root by that id (a sealed root by the
    // inner id in its `sealed` tag). Failing that, page the CHANNEL back
    // until the root appears (slow on a channel holding many topics: roots
    // carry no outer marker).
    let fetched_root = StoredValue::new(None::<String>);
    {
        let relay = relay.clone();
        Effect::new(move |_| {
            let Some(cid) = resolved_channel.get().map(|c| c.id) else {
                return;
            };
            if topic_root.with(Option::is_some) {
                return;
            }
            let gated = zone_is_gated(&category_slug(), &load_zones());
            // First the section's root list: one REQ, then the slug (an id
            // prefix) matches against it client-side.
            if !store.topic_roots_answered(&cid) {
                if store.history_receipt(&cid).settles(gated) {
                    store.request_topic_roots(&relay, &cid, gated);
                }
                return;
            }
            // Not a marked root: a loaded reply may name it in full.
            let slug = topic_param();
            let named = held_events.with(|events| {
                events.iter().find_map(|e| {
                    nostr_bbs_sealed_original::reply_root_of(e)
                        .filter(|r| matches_topic_slug(r, &slug))
                        .map(str::to_lowercase)
                })
            });
            if let Some(root_id) = named {
                if fetched_root.get_value().as_deref() != Some(root_id.as_str()) {
                    fetched_root.set_value(Some(root_id.clone()));
                    store.fetch_by_id(&relay, &root_id);
                }
                return;
            }
            if !store.history_receipt(&cid).settles(gated) {
                return;
            }
            store.settle_first_page(&cid, gated);
            let cursor = store.history_cursor(&cid);
            // The window may be detached in older history (the section view
            // paged far back and evicted the newest topics): a topic newer
            // than the window would never be found walking older, so start
            // again from the newest page first, once.
            if cursor.newer_from.is_some() && !cursor.loading && !restarted.get_value() {
                restarted.set_value(true);
                store.reload_newest(&relay, &cid, vec![cid.clone()], gated);
                return;
            }
            if cursor.next_request().is_some() {
                store.load_older(
                    &relay,
                    &cid,
                    vec![cid.clone()],
                    gated,
                    Rc::new(|| {}),
                    Rc::new(|| {}),
                );
            }
        });
    }

    // -- The page ---------------------------------------------------------
    //
    // One `open_topic_page` per navigation: the key below changes when the
    // topic, the page or post the URL names, or the reader's "Try again"
    // changes, and on nothing else. Live traffic, decrypts and the read mark
    // moving after paint never send another request.
    let address = Memo::new(move |_| {
        let hash = location.hash.get();
        query.with(|q| {
            ThreadAddress::parse(q.get("page").as_deref(), q.get("focus").as_deref(), &hash)
        })
    });
    // Keep linked post focus across old URLs, including a sealed root's
    // original ID. A failed lookup leaves the original topic accessible.
    let redirect = Memo::new(move |_| {
        let ch = resolved_channel.get()?;
        let param = topic_param();
        groups.snapshot.with(|s| {
            if s.channel != ch.id {
                return None;
            }
            let group = s.groups.iter().find(|g| {
                g.roots[1..]
                    .iter()
                    .flatten()
                    .any(|id| matches_topic_slug(id, &param))
            })?;
            let path = canonical_topic_path(
                &ch,
                &crate::utils::slug_hash::topic_slug(group.primary()),
                Some(group.primary()),
                &load_zones(),
            )?;
            let focus = address
                .get()
                .focus
                .or_else(|| topic_root.get().map(|r| r.id));
            Some(focus.map_or_else(|| path.clone(), |id| focus_href(&path, &id)))
        })
    });
    Effect::new(move |_| {
        if let Some(path) = redirect.get() {
            navigate.with_value(|nav| {
                nav(
                    &path,
                    NavigateOptions {
                        replace: true,
                        scroll: false,
                        ..Default::default()
                    },
                )
            });
        }
    });
    let retry = RwSignal::new(0u32);
    let is_authed = auth.is_authenticated();
    let open_key = Memo::new(move |_| {
        if redirect.get().is_some() {
            return None;
        }
        if !has_zone_access.get() {
            return None;
        }
        let channel_meta = resolved_channel.get()?;
        let channel = channel_meta.id.to_lowercase();
        let root = topic_root.with(|r| r.as_ref().map(|r| r.id.to_lowercase()))?;
        let canonical =
            canonical_topic_path(&channel_meta, &topic_param(), Some(&root), &load_zones());
        if defer_open(
            &current_app_path(&location.pathname.get()),
            canonical.as_deref(),
        ) {
            return None;
        }
        let wait_auth = is_authed.get() && zone_is_gated(&category_slug(), &load_zones());
        Some(OpenKey {
            channel,
            root,
            address: address.get(),
            retry: retry.get(),
            wait_auth,
            reader: auth.pubkey().get(),
        })
    });
    // The key last opened (or that a URL change this page made will
    // produce), the selector and read mark it opened with, and a count of
    // opens so each paint scrolls at most once.
    let last_opened = StoredValue::new(None::<OpenKey>);
    let opened_with = StoredValue::new(None::<PageSelector>);
    let open_mark = StoredValue::new(None::<u64>);
    let open_seq = StoredValue::new(0u64);
    // Whether the page last opened has painted (set by the paint effect).
    let page_painted = StoredValue::new(false);
    // Set by the pager and "new replies" links: the next paint is a page turn
    // the reader made, and takes focus to the page heading.
    let page_turn = StoredValue::new(false);
    let scrolled_seq = StoredValue::new(0u64);
    // Each opened key is settled once (address replaced, focus retried).
    let settled_for = StoredValue::new(None::<OpenKey>);
    // A linked post the relay did not find is retried once, by its parent.
    let focus_retried = StoredValue::new(false);
    // The linked post that was retried by its parent: scrolled to first, as
    // it is drawn under its parent.
    let retried_child = StoredValue::new(None::<String>);
    // For the component's cleanup, which must not rely on arena values.
    let cleanup_root: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    // Record an open this page made (or that the store made for it): the
    // next paint scrolls once, with the read mark as it was now.
    // `try_`: also called from a relay callback, possibly after the page
    // was disposed.
    let note_open = move |selector: PageSelector, mark: Option<u64>| {
        let _ = opened_with.try_set_value(Some(selector));
        let _ = open_mark.try_set_value(mark);
        let _ = open_seq.try_update_value(|n| *n += 1);
        let _ = page_painted.try_set_value(false);
    };

    {
        let relay = relay.clone();
        let cleanup_root = cleanup_root.clone();
        Effect::new(move |_| {
            let Some(key) = open_key.get() else {
                return;
            };
            let previous = last_opened.get_value();
            let current = opened_root.get_untracked();
            if !reopen_needed(previous.as_ref(), &key, page_painted.get_value()) {
                last_opened.set_value(Some(key));
                return;
            }
            // A sealed root that opened under its original id since: the
            // page already answered for it, so it is the same topic.
            if let (Some(prev), Some(cur)) = (previous.as_ref(), current.as_ref()) {
                if prev.same_navigation(&key)
                    && untrack(|| store.topic_page_view(cur)).is_some_and(|v| {
                        v.page
                            .keys
                            .iter()
                            .any(|k| k.eq_ignore_ascii_case(&key.root))
                    })
                {
                    last_opened.set_value(Some(key));
                    return;
                }
            }
            if let Some(cur) = current.as_ref().filter(|c| **c != key.root) {
                store.close_topic_page(cur);
                focus_retried.set_value(false);
            }
            let mark = untrack(|| {
                groups.snapshot.with(|state| {
                    let mark_for = |id: &str| read_mark_for(subs.as_ref(), &topic_read, id);
                    match state.find(&key.root) {
                        Some(g) => g
                            .roots
                            .iter()
                            .map(|keys| {
                                keys.iter()
                                    .filter_map(|k| mark_for(k))
                                    .max()
                                    .unwrap_or_default()
                            })
                            .min()
                            .filter(|m| *m > 0),
                        None => mark_for(&key.root),
                    }
                })
            });
            let selector = key.address.selector(mark);
            note_open(selector.clone(), mark);
            last_opened.set_value(Some(key.clone()));
            if let Ok(mut slot) = cleanup_root.lock() {
                *slot = Some(key.root.clone());
            }
            opened_root.set(Some(key.root.clone()));
            untrack(|| {
                store.open_topic_page(&relay, &key.channel, &key.root, selector, key.wait_auth)
            });
        });
    }
    // The route component is reused across topics: once the address names
    // another topic (or section), the page open for the last one is closed
    // at once, so its posts never show, painted, under the next topic while
    // that one's root is still being found.
    {
        let cleanup_root = cleanup_root.clone();
        Effect::new(move |_| {
            let slug = topic_param();
            let channel = resolved_channel.with(|c| c.as_ref().map(|c| c.id.to_lowercase()));
            let Some(open) = opened_root.get() else {
                return;
            };
            let opened_channel = last_opened.with_value(|k| k.as_ref().map(|k| k.channel.clone()));
            if !left_topic(&open, opened_channel.as_deref(), &slug, channel.as_deref()) {
                return;
            }
            store.close_topic_page(&open);
            if let Ok(mut slot) = cleanup_root.lock() {
                *slot = None;
            }
            last_opened.set_value(None);
            settled_for.set_value(None);
            focus_retried.set_value(false);
            retried_child.set_value(None);
            opened_root.set(None);
        });
    }
    on_cleanup(move || {
        let root = cleanup_root.lock().ok().and_then(|mut slot| slot.take());
        if let Some(root) = root {
            store.close_topic_page(&root);
        }
    });

    // Which posts of the open page painted with a quote block (see
    // `hold_quote_blocks`), for the open counted by the first value.
    let painted_quotes = StoredValue::new((0u64, HashMap::<String, Option<QuotedRef>>::new()));

    // The painted page, once it may paint (`topic_page_ready_for` stays true
    // for the page once it was). `None` until then.
    let shown = Memo::new(move |_| {
        let root_id = opened_root.get()?;
        if !store.topic_page_ready_for(&root_id, keys.get()) {
            return None;
        }
        let view = store.topic_page_view(&root_id)?;
        // Only the root's ids matter to the cards; its content is drawn from
        // `root_view`.
        let root = topic_root.with_untracked(Clone::clone)?;
        let mut cards = view.cards(&root);
        let seq = open_seq.get_value();
        painted_quotes.update_value(|(painted_seq, quoted)| {
            if *painted_seq != seq {
                *painted_seq = seq;
                quoted.clear();
            }
            hold_quote_blocks(&mut cards, quoted);
        });
        let locked_notes = cards
            .iter()
            .filter_map(|card| match card {
                PageCard::Locked { id } => {
                    let ev = view.events.iter().find(|e| e.id.eq_ignore_ascii_case(id));
                    Some((id.clone(), locked_note(ev)))
                }
                _ => None,
            })
            .collect();
        Some(ShownPage {
            appended: u32::try_from(view.live_tail.len()).unwrap_or(u32::MAX),
            new_elsewhere: view.new_elsewhere,
            read_upto: view.read_upto(),
            fallback: view.fallback,
            page: view.page,
            cards,
            locked_notes,
        })
    });
    let phase = Memo::new(move |_| {
        let Some(root) = opened_root.get() else {
            return PagePhase::Pending;
        };
        match store.topic_page_state(&root) {
            Some(TopicPageState::Failed(reason)) => PagePhase::Failed(reason),
            _ if shown.with(Option::is_some) => PagePhase::Ready,
            _ => PagePhase::Pending,
        }
    });
    // Where the painted page sits: (page, pages, fallback).
    let position = Memo::new(move |_| {
        shown.with(|s| s.as_ref().map(|s| (s.page.page, s.page.pages, s.fallback)))
    });

    // Once answered, the address names the page shown: `?page=N`, keeping a
    // linked post the relay found. A replace, not a new history entry; the
    // key it produces is recorded first so it opens nothing.
    Effect::new(move |_| {
        let Some(root) = opened_root.get() else {
            return;
        };
        let Some(TopicPageState::Answered(page)) = store.topic_page_state(&root) else {
            return;
        };
        let fallback = store.topic_page_fallback(&root).is_some();
        let Some(key) = open_key.get_untracked() else {
            return;
        };
        // The URL has moved on: its own request is on its way.
        if last_opened.get_value().as_ref() != Some(&key) {
            return;
        }
        if settled_for.get_value().as_ref() == Some(&key) {
            return;
        }
        settled_for.set_value(Some(key.clone()));
        if fallback {
            return;
        }
        let asked_focus = matches!(opened_with.get_value(), Some(PageSelector::Focus(_)));
        if let Some(focus) = key.address.focus.as_deref() {
            if asked_focus && page.focus.is_none() {
                // Not a counted post: a child or an edit. Its page is its
                // parent's (or its target's), once.
                if !focus_retried.get_value() {
                    focus_retried.set_value(true);
                    // Wherever the store holds it (`/go/` fetched it).
                    let parent = store.channel_messages.with_untracked(|lists| {
                        find_held(focus, lists)
                            .and_then(|e| edit_target_of(e).or_else(|| parent_of(e, &key.channel)))
                            .map(|p| p.to_ascii_lowercase())
                            .filter(|p| p != focus && !page.keys.iter().any(|k| k == p))
                    });
                    if let (Some(parent), Some(path)) = (parent, window_app_path()) {
                        retried_child.set_value(Some(focus.to_string()));
                        navigate.with_value(|nav| {
                            nav(
                                &focus_href(&path, &parent),
                                NavigateOptions {
                                    replace: true,
                                    scroll: false,
                                    ..Default::default()
                                },
                            )
                        });
                        return;
                    }
                }
                toasts.show(
                    "That post could not be found in this topic, so its last page is shown."
                        .to_string(),
                    ToastVariant::Info,
                );
            }
        }
        let settled = key.address.settled(page.page, page.focus.is_some());
        if settled == key.address {
            return;
        }
        let Some(path) = window_app_path() else {
            return;
        };
        let next = OpenKey {
            address: settled.clone(),
            ..key
        };
        last_opened.set_value(Some(next.clone()));
        settled_for.set_value(Some(next));
        navigate.with_value(|nav| {
            nav(
                &format!("{path}{}", settled.query()),
                NavigateOptions {
                    replace: true,
                    scroll: false,
                    ..Default::default()
                },
            )
        });
    });

    // After paint, once per open: scroll to the linked post (outlined), else
    // to the first unread post on the page, else (everything read, last
    // page) to the newest post, else stay at the top. The read
    // mark used is the one the page opened with, so marking the page read
    // below does not take the target away.
    Effect::new(move |_| {
        let Some(target) = shown.with(|s| {
            s.as_ref().map(|s| {
                (
                    scroll_target(&s.page, &s.cards, open_mark.get_value()),
                    s.page.focus.is_some(),
                    caught_up_target(&s.page, &s.cards, open_mark.get_value()),
                )
            })
        }) else {
            return;
        };
        page_painted.set_value(true);
        let seq = open_seq.get_value();
        if scrolled_seq.get_value() == seq {
            return;
        }
        scrolled_seq.set_value(seq);
        let child = retried_child.try_update_value(Option::take).flatten();
        // A page turn the reader made from inside the thread (a pager or "new
        // replies" link) takes keyboard focus to the new page's heading;
        // the first open and live updates never move focus.
        let turned = page_turn.try_update_value(std::mem::take).unwrap_or(false);
        let ids: Vec<String> = match target {
            (Some(id), _, _) => child.into_iter().chain([id]).collect(),
            // Everything read: land on the newest post, unless the reader
            // turned to this page themselves (that opens at its heading).
            (None, _, Some(last)) if !turned => vec![last],
            (None, _, _) => Vec::new(),
        };
        let flash = target.1;
        request_animation_frame(move || {
            if turned {
                focus_page_heading();
            }
            if !ids.is_empty() {
                scroll_to_post(&ids, flash);
            }
        });
    });

    let reads = crate::stores::read_state::use_read_state();
    Effect::new(move |_| {
        shown.with(|page| {
            if let Some(page) = page {
                if page.page.merged.is_empty() {
                    topic_root.with(|root| reads.record_page(root.as_ref(), &page.cards));
                } else {
                    reads.record_page(None, &page.cards);
                }
            }
        });
    });

    // Then mark what the reader has seen: up to the newest post on the page
    // shown, never further (a later page stays unread).
    Effect::new(move |_| {
        let Some((keys, upto)) = shown.with(|s| {
            s.as_ref().and_then(|s| {
                s.read_upto
                    .filter(|_| s.page.merged.is_empty())
                    .map(|upto| (s.page.keys.clone(), upto))
            })
        }) else {
            return;
        };
        for key in &keys {
            topic_read.mark(key, upto);
        }
    });
    // Topic subscriptions: their read marker follows the page shown, so the
    // panel's count and the matching bell notices clear.
    if let Some(subs) = subs {
        subs.mark_read_while_viewing_ids(
            move || shown.with(|s| s.as_ref().map(|s| s.page.keys.clone()).unwrap_or_default()),
            move || {
                shown.with(|s| {
                    s.as_ref()
                        .filter(|s| s.page.merged.is_empty())
                        .and_then(|s| s.read_upto)
                })
            },
        );
    }

    Effect::new(move |_| {
        shown.with(|s| {
            let Some(page) = s.as_ref().filter(|s| !s.page.merged.is_empty()) else {
                return;
            };
            for (i, (ids, until)) in page.page.merged.iter().enumerate() {
                let upto = if i == 0 && page.appended > 0 {
                    page.read_upto
                } else {
                    *until
                };
                if let Some(t) = upto {
                    for id in ids {
                        topic_read.mark(id, t);
                        if let Some(follows) = subs {
                            follows.mark_group_page_read(id, t);
                        }
                    }
                }
            }
        });
    });
    // Section href (hashed) for breadcrumb back-link — REAL section name shown.
    let section_href = move || {
        match resolved_channel.get() {
            Some(ch) => section_path(&category_url_slug(), &ch.id),
            // Preserve whatever section param brought us here.
            None => format!("/{}/{}", category_url_slug(), section_param()),
        }
    };
    let section_name = move || {
        resolved_channel
            .get()
            .map(|c| c.name)
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| "Section".to_string())
    };
    let topic_title = move || {
        if let Some(name) = topic_root.with(|r| {
            r.as_ref().and_then(|root| {
                groups
                    .snapshot
                    .with(|s| s.find(&root.id).and_then(|g| groups.title(g)))
            })
        }) {
            return name;
        }
        root_view
            .get()
            .map(|r| first_line(&r.content))
            .unwrap_or_else(|| "Topic".to_string())
    };
    // The topic's base-relative path, for the pager's links.
    let topic_path = Signal::derive(move || current_app_path(&location.pathname.get()));

    let restore_failed = RwSignal::<Option<String>>::new(None);

    // Quote-and-append: the post the next reply quotes (None = a plain reply to
    // the topic). Set by the "Reply" affordance on any post, shown as a chip
    // above the composer, cleared on send/dismiss. Replies always append to the
    // end of the topic — the target only decides which message is quoted and
    // notified.
    let reply_target = RwSignal::<Option<ReplyTarget>>::new(None);

    // Reply composer → kind-42 e-tagging the topic root (NIP-10 root+reply).
    let relay_for_send = relay;
    let relay_for_edit = relay_for_send.clone();
    let relay_for_delete = relay_for_send.clone();

    // Admin gate for the delete affordance (author-or-admin; the relay is the
    // real boundary — see the kind-5 gate). `ZoneAccess::is_admin` is a signal.
    let is_admin = Signal::derive(move || zone_access.is_admin.get());
    // Captured during setup: the publish tasks below have no reactive owner.
    let zone_writer = crate::zone_crypto::store::ZoneWriter::capture();

    // The relay accepted the reader's reply: show it. On this page (a last
    // page with room) it is scrolled to; otherwise the store has asked for
    // the page holding it, and the address follows as a new history entry.
    //
    // The relay's OK can arrive seconds after Send, when the reader has left
    // the thread (everything this page owns is gone: every read is a `try_`
    // and a miss returns quietly) or the page now shows another topic (the
    // reply's topic, `reply_root`, is checked against the open one).
    let on_own_reply = move |signed: NostrEvent, reply_root: String| {
        let Some(Some(root)) = opened_root.try_get_untracked() else {
            return;
        };
        let keys = untrack(|| store.topic_page_view(&root))
            .map(|v| v.page.keys.clone())
            .unwrap_or_default();
        if !own_reply_applies(Some((&root, &keys)), &reply_root) {
            return;
        }
        let mut ids = vec![signed.id.to_ascii_lowercase()];
        ids.extend(
            nostr_bbs_sealed_original::parse_sealed(&signed.tags)
                .map(|s| s.inner_id.to_ascii_lowercase()),
        );
        match store.topic_own_reply(&root, signed) {
            OwnReply::OnPage => {
                crate::utils::set_timeout_once(move || scroll_to_post_after_paint(ids, false), 0);
            }
            OwnReply::Requested => {
                let own = ids.swap_remove(0);
                let (Some(Some(key)), Some(mark), Some(path)) = (
                    last_opened.try_get_value(),
                    open_mark.try_get_value(),
                    window_app_path(),
                ) else {
                    return;
                };
                let address = ThreadAddress {
                    page: None,
                    focus: Some(own.clone()),
                };
                note_open(PageSelector::Focus(own.clone()), mark);
                let _ = last_opened.try_set_value(Some(OpenKey { address, ..key }));
                navigate.try_with_value(|nav| {
                    nav(
                        &focus_href(&path, &own),
                        NavigateOptions {
                            scroll: false,
                            ..Default::default()
                        },
                    )
                });
            }
            _ => {}
        }
    };

    let do_send_reply = {
        let relay = relay_for_send;
        move |(content, mention_pubkeys): (String, Vec<String>)| {
            let root = match topic_root.get_untracked() {
                Some(r) => r,
                None => return,
            };
            let cid = match resolved_channel.get_untracked() {
                Some(ch) => ch.id,
                None => return,
            };
            let pubkey = auth.pubkey().get_untracked().unwrap_or_default();
            if pubkey.is_empty() {
                toasts.show("Not authenticated".to_string(), ToastVariant::Error);
                return;
            }

            let original = content.clone();
            let now = (js_sys::Date::now() / 1000.0) as u64;
            // Quote-and-append: the reply appends at the end of the topic. If
            // the reader tapped "Reply" on a specific post, the NIP-10 reply
            // marker points at THAT post (quoted inline in the card) and its
            // author is notified; otherwise the reply parent is the topic root.
            let target = reply_target.get_untracked();
            // NIP-10: channel as root anchor, the TOPIC ROOT as the reply parent
            // (so the topic list folds it and the reply list matches it), notify
            // the topic-root author; a tapped sibling is quoted with a separate
            // "quote" marker and its author notified (client-core builds these
            // tags for the BBS too). Then mentions.
            let quote = target.as_ref().map(|t| (t.id.as_str(), t.pubkey.as_str()));
            let mut tags = topic_reply_tags(&cid, &root.id, &root.pubkey, quote);
            for pk in mention_pubkeys {
                if let Some(hex) = normalise_mention_pubkey(&pk) {
                    if !tags.iter().any(|t| t[0] == "p" && t[1] == hex) {
                        tags.push(vec!["p".to_string(), hex]);
                    }
                }
            }
            // Also resolve @handles typed directly into the reply (not picked
            // from the dropdown) so e.g. @junkiejarvis still gets a ["p", pubkey]
            // tag and the relay routes it to the agent's #p-filtered subscription.
            for hex in crate::components::mention_autocomplete::resolve_content_mentions(&content) {
                if !tags
                    .iter()
                    .any(|t| t.len() >= 2 && t[0] == "p" && t[1] == hex)
                {
                    tags.push(vec!["p".to_string(), hex]);
                }
            }
            let unsigned = nostr_bbs_core::UnsignedEvent {
                pubkey,
                created_at: now,
                kind: 42,
                tags,
                content,
            };
            // Consumed — the next reply defaults back to the topic unless the
            // reader taps "Reply" on another post.
            reply_target.set(None);

            let relay = relay.clone();
            let reply_root = root.id.to_ascii_lowercase();
            // An unsent reply goes back into the box. If the page has gone or
            // shows another topic by then, it goes into that topic's draft.
            let written_for = reply_root.clone();
            let writer = Owner::parse(&unsigned.pubkey);
            let put_back = move |why: String, text: String| {
                if opened_root.try_get_untracked().flatten().as_ref() == Some(&written_for) {
                    let _ = restore_failed.try_set(Some(text));
                    toasts.show(why, ToastVariant::Error);
                    return;
                }
                let said = match writer {
                    Some(writer) => {
                        return_unsent(&writer, &written_for, text);
                        format!("{why} {KEPT_AS_DRAFT}")
                    }
                    None => why,
                };
                toasts.show(said, ToastVariant::Error);
            };
            // The box is empty: a new build waits with its reload.
            let on_its_way = unsettled();
            spawn_local(async move {
                let _on_its_way = on_its_way;
                // Encrypted zone (ADR-2016): encrypt to the zone key, or refuse
                // without one and hand the draft back.
                let unsigned = match zone_writer.prepare(&cid, auth.get_signer(), unsigned).await {
                    Ok(u) => u,
                    Err(e) => {
                        put_back(e, original);
                        return;
                    }
                };
                match auth.sign_event_async(unsigned).await {
                    Ok(signed) => match zone_writer.publish(&relay, &signed).await {
                        Ok(()) => on_own_reply(signed, reply_root),
                        Err(why) => put_back(why, original),
                    },
                    Err(e) => {
                        put_back(format!("Failed to sign reply: {e}."), original);
                    }
                }
            });
        }
    };
    let send_callback = Callback::new(do_send_reply);
    // The composer's draft is the topic's, so another topic has another one.
    let reply_draft =
        Memo::new(move |_| topic_root.with(|r| r.as_ref().map(|r| r.id.to_ascii_lowercase())));
    let noop_send = Callback::new(|_: String| {});

    // What the post cards' swipe (and their Link button, and the heading's
    // subscribe button) act on.
    provide_context(ThreadSwipe {
        root: Memo::new(move |_| topic_root.with(|r| r.as_ref().map(|r| r.id.clone()))),
        channel: Memo::new(move |_| resolved_channel.with(|c| c.as_ref().map(|c| c.id.clone()))),
        toggle: SubscribeToggle::new(),
        toasts,
    });

    // Tap "Reply" on any post → quote it, then bring the single bottom composer
    // into view. The reply still appends to the end of the topic
    // (quote-and-append), never nests.
    let on_reply = Callback::new(move |t: ReplyTarget| {
        reply_target.set(Some(t));
        if let Some(el) = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.get_element_by_id("thread-reply-composer"))
        {
            el.scroll_into_view();
        }
    });

    // -- Edit flow --------------------------------------------------------
    //
    // The id of the post currently being edited (original event id), or `None`.
    // Author-gated at the affordance level (only the post's author sees Edit).
    let editing_id = RwSignal::<Option<String>>::new(None);
    // Back into the edit box when an edit was not published.
    let edit_restore = RwSignal::<Option<String>>::new(None);
    let my_pubkey = Signal::derive(move || auth.pubkey().get().unwrap_or_default());

    // Publish an edit: a kind-42 replacing `target_id` with `new_content`. The
    // edit re-anchors to the same channel root and reply parent so it stays in
    // the thread's event stream, and carries `["e", target_id, "", "edit"]` so
    // the render path folds it into the post being edited.
    let publish_edit = {
        let relay = relay_for_edit;
        Callback::new(move |(target_id, new_content): (String, String)| {
            let cid = match resolved_channel.get_untracked() {
                Some(ch) => ch.id,
                None => return,
            };
            let root = topic_root.get_untracked();
            let pubkey = auth.pubkey().get_untracked().unwrap_or_default();
            if pubkey.is_empty() {
                toasts.show("Not authenticated".to_string(), ToastVariant::Error);
                return;
            }
            let now = (js_sys::Date::now() / 1000.0) as u64;
            let cid_for_zone = cid.clone();
            // Channel root anchor (NIP-10), then the edit pointer. When editing a
            // reply we also keep the topic root as the reply parent so the edit
            // re-enters the same thread query; editing the root omits that.
            //
            // The topic author's `p` tag is preserved across the edit. A reply
            // carries `["p", root.pubkey]` when first published, and that p-tag
            // is what makes the reply reach its recipient: notification ingress
            // treats "addressed to me by name" as the signal that a channel-wide
            // read position does not cover this event. Rebuilding the tag list
            // without it made an edited reply invisible to the person it
            // answered. (Client-core builds these tags for the BBS too.)
            let root_ref = root.as_ref().map(|r| (r.id.as_str(), r.pubkey.as_str()));
            let mut tags = edit_tags(&cid, root_ref, &target_id);
            // Preserve @-mention routing on the edited content.
            for hex in
                crate::components::mention_autocomplete::resolve_content_mentions(&new_content)
            {
                if !tags
                    .iter()
                    .any(|t| t.len() >= 2 && t[0] == "p" && t[1] == hex)
                {
                    tags.push(vec!["p".to_string(), hex]);
                }
            }
            let typed = new_content.clone();
            // An edit that was not published goes back into the box, unless
            // the member has closed it or opened another post since.
            let still_open =
                move || editing_id.try_get_untracked().flatten() == Some(target_id.clone());
            let open = still_open.clone();
            let put_back = move |text: String| {
                if open() {
                    let _ = edit_restore.try_set(Some(text));
                }
            };
            let unsigned = nostr_bbs_core::UnsignedEvent {
                pubkey,
                created_at: now,
                kind: 42,
                tags,
                content: new_content,
            };
            let relay = relay.clone();
            spawn_local(async move {
                // An edit in an encrypted zone is itself encrypted (ADR-2016):
                // the relay refuses a plaintext kind-42 there, edits included.
                let unsigned = match zone_writer
                    .prepare(&cid_for_zone, auth.get_signer(), unsigned)
                    .await
                {
                    Ok(u) => u,
                    Err(e) => {
                        toasts.show(e, ToastVariant::Error);
                        put_back(typed);
                        return;
                    }
                };
                match auth.sign_event_async(unsigned).await {
                    Ok(signed) => {
                        match zone_writer.publish(&relay, &signed).await {
                            Ok(()) => {
                                toasts.show("Post edited".to_string(), ToastVariant::Success);
                                // The member may have opened another one since.
                                if still_open() {
                                    let _ = editing_id.try_set(None);
                                }
                            }
                            Err(why) => {
                                toasts.show(unless_kept(why, !still_open()), ToastVariant::Error);
                                put_back(typed);
                            }
                        }
                    }
                    Err(e) => {
                        toasts.show(format!("Failed to sign edit: {e}"), ToastVariant::Error);
                        put_back(typed);
                    }
                }
            });
        })
    };

    // -- Delete flow ------------------------------------------------------
    //
    // Publish a NIP-09 kind-5 deletion for `target_id`. The relay gates WHO may
    // delete (own posts always; others' posts admin/TL3+); the store's kind-5
    // fold removes it when the relay echoes, and we optimistically remove on OK
    // so the deleter never waits on the echo. Author/admin gating happens at the
    // affordance level (`DeleteControls`).
    let publish_delete = {
        let relay = relay_for_delete;
        Callback::new(move |target_id: String| {
            let pubkey = auth.pubkey().get_untracked().unwrap_or_default();
            if pubkey.is_empty() {
                toasts.show("Not authenticated".to_string(), ToastVariant::Error);
                return;
            }
            let now = (js_sys::Date::now() / 1000.0) as u64;
            let unsigned = nostr_bbs_core::UnsignedEvent {
                pubkey,
                created_at: now,
                kind: 5,
                tags: vec![vec!["e".to_string(), target_id.clone()]],
                content: String::new(),
            };
            let relay = relay.clone();
            spawn_local(async move {
                match auth.sign_event_async(unsigned).await {
                    Ok(signed) => {
                        let on_ok = Rc::new(move |accepted: bool, message: String| {
                            if accepted {
                                store.remove_message(&target_id);
                                toasts.show("Post deleted".to_string(), ToastVariant::Success);
                            } else {
                                let reason = if message.trim().is_empty() {
                                    "Delete rejected by relay".to_string()
                                } else {
                                    format!("Delete rejected: {message}")
                                };
                                toasts.show(reason, ToastVariant::Error);
                            }
                        });
                        if let Err(e) = relay.publish_with_ack(&signed, Some(on_ok)) {
                            toasts.show(format!("Delete failed: {e}"), ToastVariant::Error);
                        }
                    }
                    Err(e) => {
                        toasts.show(format!("Failed to sign deletion: {e}"), ToastVariant::Error);
                    }
                }
            });
        })
    };

    let render_root = move |root: ReplyView| {
        view! {
            <RootPost
                post=root
                media_target=thread_media_target
                my_pubkey=my_pubkey
                editing_id=editing_id
                edit_restore=edit_restore
                on_save_edit=publish_edit
                on_reply=on_reply
                can_reply=is_authed.into()
                is_admin=is_admin
                on_delete=publish_delete
            />
        }
    };

    // One card of the page: a post (with the posts answering it), a deleted
    // post's fixed line, or an encrypted post's placeholder.
    let render_card = move |card: PageCard| {
        match card {
        PageCard::Post { reply, children } => {
            if root_view.try_with(|r| r.as_ref().is_some_and(|r| r.id == reply.id)).unwrap_or(false) {
                return render_root(reply).into_any();
            }
            let children = (!children.is_empty()).then(|| {
                view! {
                    <div class="ml-6 sm:ml-10 mt-2 space-y-2 border-l border-gray-700/60 pl-3">
                        {children
                            .into_iter()
                            .map(|child| view! {
                                <ReplyCard
                                    reply=child
                                    media_target=thread_media_target
                                    my_pubkey=my_pubkey
                                    editing_id=editing_id
                                    edit_restore=edit_restore
                                    on_save_edit=publish_edit
                                    on_reply=on_reply
                                    can_reply=is_authed.into()
                                    is_admin=is_admin
                                    on_delete=publish_delete
                                />
                            })
                            .collect_view()}
                    </div>
                }
            });
            view! {
                <div>
                    <ReplyCard
                        reply=reply
                        media_target=thread_media_target
                        my_pubkey=my_pubkey
                        editing_id=editing_id
                        edit_restore=edit_restore
                        on_save_edit=publish_edit
                        on_reply=on_reply
                        can_reply=is_authed.into()
                        is_admin=is_admin
                        on_delete=publish_delete
                    />
                    {children}
                </div>
            }
            .into_any()
        }
        PageCard::Deleted { id } => view! {
            <div
                id=post_anchor_id(&id)
                class="h-12 flex items-center px-4 rounded-lg border border-dashed border-gray-700/60 text-sm text-gray-500 italic scroll-mt-20"
            >
                "Post deleted"
            </div>
        }
        .into_any(),
        PageCard::Locked { id } => {
            let note = shown
                .with_untracked(|s| s.as_ref().and_then(|s| s.locked_notes.get(&id).copied()))
                .unwrap_or(crate::zone_crypto::PLACEHOLDER_MISSING_KEY);
            view! {
                <div
                    id=post_anchor_id(&id)
                    class="min-h-12 py-2 px-4 flex flex-col justify-center rounded-lg border border-gray-700/50 bg-gray-800/30 text-sm text-gray-500 scroll-mt-20"
                >
                    <span class="truncate">{note}</span>
                    {crate::components::key_offer::key_offer_for(note)}
                </div>
            }
            .into_any()
        }
    }
    };

    // "N replies · page 4 of 13" above the posts.
    let count_text = move || {
        shown
            .try_with(|s| match s {
                None => String::new(),
                Some(s) if s.fallback.is_some() => "Newest replies".to_string(),
                Some(s) => {
                    let n = s.page.total.saturating_sub(1).saturating_add(s.appended);
                    let replies = match n {
                        0 => "No replies yet".to_string(),
                        1 => "1 reply".to_string(),
                        n => format!("{n} replies"),
                    };
                    if s.page.pages > 1 {
                        format!("{replies} \u{B7} page {} of {}", s.page.page, s.page.pages)
                    } else {
                        replies
                    }
                }
            })
            .unwrap_or_default()
    };

    // The painted page: count, pager, the root on page 1, the cards, the new
    // replies line (its space is always held, so it never pushes anything)
    // and the pager again.
    //
    // Every read in these closures is a `try_`: they sit several render
    // levels below the page and read page-owned memos (`shown`, `position`,
    // `root_view`) that the channel store drives. Leptos 0.7 can run them once
    // more after the page's owner is disposed (see
    // `history_loader::read_cursor`); a store write in that window (such as
    // the reader's own reply being placed on the page) would make a plain
    // `get` panic and take the whole client down.
    let ready_view = move || {
        let pager = move |label: &'static str, id: &'static str| {
            move || {
                position
                    .try_get()
                    .flatten()
                    .filter(|(_, pages, fallback)| pager_visible(*pages, fallback.is_some()))
                    .map(|(page, pages, _)| {
                        view! {
                            <Pager
                                page=page
                                pages=pages
                                topic_path=topic_path
                                label=label
                                id=id
                                on_navigate=Callback::new(move |()| page_turn.set_value(true))
                            />
                        }
                    })
            }
        };
        view! {
            <h3
                id=PAGE_HEADING_ID
                tabindex="-1"
                class="h-5 text-sm font-semibold text-gray-400 uppercase tracking-wide mb-3 truncate"
            >
                {count_text}
            </h3>
            {move || {
                position.try_get().flatten().and_then(|(_, _, fallback)| fallback).map(|reason| view! {
                    <p class="mb-3 text-sm text-amber-300/90" role="note">{fallback_note(reason)}</p>
                })
            }}
            {pager("Pages", "thread-pager-top")}
            {move || {
                shown.try_with(|s| s.as_ref().is_some_and(|s| s.page.page == 1 && s.page.merged.is_empty()))
                    .unwrap_or(false)
                    .then(|| root_view.try_get().flatten())
                    .flatten()
                    .map(render_root)
            }}
            <div class="space-y-3 mt-4">
                <For
                    each=move || {
                        shown
                            .try_with(|s| s.as_ref().map(|s| s.cards.clone()).unwrap_or_default())
                            .unwrap_or_default()
                    }
                    key=card_key
                    children=render_card
                />
            </div>
            <div class="h-10 mt-3 flex items-center" aria-live="polite">
                {move || {
                    let (n, target) = shown
                        .try_with(|s| {
                            s.as_ref().filter(|s| s.new_elsewhere > 0).map(|s| {
                                (
                                    s.new_elsewhere,
                                    new_replies_page(s.page.total, s.appended, s.new_elsewhere),
                                )
                            })
                        })
                        .flatten()?;
                    let text = if n == 1 {
                        "1 new reply \u{2014} go to the last page".to_string()
                    } else {
                        format!("{n} new replies \u{2014} go to the last page")
                    };
                    // A plain anchor: the router's own click handling navigates
                    // it in place, and unlike `<A>` it is never marked as the
                    // current page (that ignores the query).
                    Some(view! {
                        <a
                            href=move || base_href(&page_href(&topic_path.try_get().unwrap_or_default(), target))
                            class="text-sm font-medium text-[color:var(--zone-accent)] underline hover:opacity-80"
                            on:click=move |_| page_turn.set_value(true)
                        >
                            {text}
                        </a>
                    })
                }}
            </div>
            {pager("Pages, end of thread", "thread-pager-bottom")}
        }
    };

    view! {
        <Show
            when=move || has_zone_access.try_get().unwrap_or(false)
            fallback=move || view! { <AccessDenied zone_id=category_slug() /> }
        >
        // Carry the zone accent through to this page (#29): `:category` IS the
        // zone id, so expose its signature colour as `--zone-accent` on the root
        // (mirrors category.rs). The accent elements below read it via
        // `var(--zone-accent)`.
        <div class="max-w-4xl mx-auto p-4 sm:p-6" style=move || {
            let slug = category_slug();
            let zs = load_zones();
            let accent = crate::stores::zones::resolve_zone_param(&slug, &zs)
                .and_then(|z| z.accent_hex.clone());
            zone_accent_style_cfg(&slug, accent.as_deref())
        }>
            // Zone-first breadcrumb (ADR-107): single-locked-zone members drop
            // the global "Forums" crumb but keep the zone as the landing link;
            // everyone else keeps Home › Forums › {Zone} › {Section} › {Topic}.
            {move || {
                // `try_with`: this closure can re-run after the route has
                // disposed the page (see `history_loader::read_cursor`).
                let Some(slug) = params.try_with(|p| p.get("category").unwrap_or_default()) else {
                    return ().into_any();
                };
                let zone_label = category_display_name(&slug);
                let zone_href = format!("/{}", category_url_slug());
                let sec_name = section_name();
                let sec_href = section_href();
                let topic = topic_title();
                if za_breadcrumb.home_zone().is_some() {
                    view! {
                        <Breadcrumb items=vec![
                            BreadcrumbItem::link("Home", "/"),
                            BreadcrumbItem::link(zone_label, zone_href),
                            BreadcrumbItem::link(sec_name, sec_href),
                            BreadcrumbItem::current(topic),
                        ] />
                    }
                    .into_any()
                } else {
                    view! {
                        <Breadcrumb items=vec![
                            BreadcrumbItem::link("Home", "/"),
                            BreadcrumbItem::link("Forums", "/forums"),
                            BreadcrumbItem::link(zone_label, zone_href),
                            BreadcrumbItem::link(sec_name, sec_href),
                            BreadcrumbItem::current(topic),
                        ] />
                    }
                    .into_any()
                }
            }}

            // Topic heading: the breadcrumb alone is small grey text, so the
            // topic title and its section are repeated here, large and
            // wrapping, where a member looks first. While the lookup is still
            // running the title slot shows a muted placeholder (rather than
            // the stand-in "Topic" the breadcrumb falls back to); once it has
            // failed, the error card below speaks for the page and no heading
            // is drawn. Colour comes from the Tailwind text utilities so the
            // light palette in `stores/preferences.rs` applies.
            <crate::components::zone_rotation_notice::ZoneRotationNotice zone_slug=Signal::derive(move || {
                params.try_with(|p| p.get("category").unwrap_or_default()).unwrap_or_default()
            }) />
            {move || {
                // `try_get`/`try_with`: see the breadcrumb above.
                let title = match lookup.try_get()? {
                    Lookup::Found => view! {
                        <h1 class="topic-heading-title text-white">{topic_title()}</h1>
                    }
                    .into_any(),
                    Lookup::Loading | Lookup::KeysLoading => view! {
                        <h1 class="topic-heading-title text-gray-500">"Loading topic\u{2026}"</h1>
                    }
                    .into_any(),
                    Lookup::NotFound | Lookup::TimedOut | Lookup::KeysTimedOut => {
                        return None;
                    }
                };
                let section = if resolved_channel.try_with(Option::is_some)? {
                    view! {
                        "In section "
                        <A href=base_href(&section_href()) attr:class="za-hover-text">
                            {section_name()}
                        </A>
                    }
                    .into_any()
                } else {
                    view! { "In section \u{2026}" }.into_any()
                };
                Some(view! {
                    <header class="topic-heading">
                        {title}
                        <div class="flex flex-wrap items-center gap-x-3 gap-y-1 min-h-8">
                            <p class="topic-heading-section text-gray-400">{section}</p>
                            <TopicSubscribeButton />
                        </div>
                    </header>
                })
            }}

            // The topic itself could not be found: say so instead of a page.
            // `try_*` in the nested closures below: Leptos 0.7 drops them a
            // task hop after the route disposed this page, and a store write
            // in between re-runs them (see `history_loader::read_cursor`).
            {move || {
                let (heading, detail) = match lookup.try_get()? {
                    Lookup::NotFound => (
                        "Topic Not Found",
                        "This topic could not be found in this section.",
                    ),
                    Lookup::TimedOut => (
                        "Topic Unavailable",
                        timeout_detail(
                            zone_is_gated(&category_slug(), &load_zones()),
                            sign_in.try_get()?.page_reason(auth.state().try_get()?.is_nip07),
                            "This topic did not finish loading. Check your connection and try again.",
                        ),
                    ),
                    Lookup::KeysTimedOut => (
                        "Topic Unavailable",
                        "Your keys for this zone could not all be fetched or checked: the relay or the admin check did not answer, or they are taking too long. Nothing here is missing for certain. Reload to try again.",
                    ),
                    Lookup::Loading | Lookup::KeysLoading | Lookup::Found => return None,
                };
                let back = section_href();
                Some(view! {
                    <div class="glass-card p-8 text-center mt-4">
                        <h2 class="text-xl font-bold text-white mb-2">{heading}</h2>
                        <p class="text-gray-400 text-sm mb-4">{detail}</p>
                        <A href=base_href(&back) attr:class="text-[color:var(--zone-accent)] hover:opacity-80 text-sm underline">
                            "Back to section"
                        </A>
                    </div>
                })
            }}

            // The thread: one page of the topic. `data-topic-page` is the
            // measurement hook (pending, ready, failed); `data-page` and
            // `data-pages` come from the relay's answer once painted.
            <Show when=move || {
                matches!(
                    lookup.try_get(),
                    Some(Lookup::Loading | Lookup::KeysLoading | Lookup::Found)
                )
            }>
                <section
                    id="thread-page"
                    class="mt-6"
                    aria-label="Posts"
                    data-topic-page=move || phase.try_get().map_or("pending", |p| p.attr())
                    data-page=move || position.try_get().flatten().map(|(page, _, _)| page.to_string())
                    data-pages=move || position.try_get().flatten().map(|(_, pages, _)| pages.to_string())
                    aria-busy=move || (phase.try_get() != Some(PagePhase::Ready)).to_string()
                >
                    // One status line for the life of the page, its text
                    // changing with the page, so a screen reader hears each
                    // change once.
                    <p class="sr-only" role="status">
                        {move || {
                            let keys_loading = lookup.try_get() == Some(Lookup::KeysLoading);
                            phase
                                .try_get()
                                .map(|p| page_status(&p, position.try_get().flatten(), keys_loading))
                                .unwrap_or_default()
                        }}
                    </p>
                    {move || match phase.try_get() {
                        None => ().into_any(),
                        Some(PagePhase::Pending) => view! {
                            <div class="relative overflow-hidden" style=SKELETON_HEIGHT aria-hidden="true">
                                <div class="space-y-3">
                                    <div class="skeleton h-5 w-40 rounded"></div>
                                    <div class="skeleton h-28 rounded-xl"></div>
                                    <div class="skeleton h-24 rounded-lg"></div>
                                    <div class="skeleton h-24 rounded-lg"></div>
                                    <div class="skeleton h-24 rounded-lg"></div>
                                    <div class="skeleton h-24 rounded-lg"></div>
                                </div>
                            </div>
                        }
                        .into_any(),
                        Some(PagePhase::Failed(reason)) => view! {
                            <div class="glass-card p-8 text-center" role="alert">
                                <h2 class="text-lg font-semibold text-white mb-2">"This page could not be loaded"</h2>
                                <p class="text-gray-400 text-sm mb-4">{failure_message(&reason)}</p>
                                <button
                                    type="button"
                                    class="px-4 py-2 rounded-md text-sm font-medium text-gray-900 bg-[color:var(--zone-accent)] hover:opacity-90 focus:outline-none focus-visible:ring-2 focus-visible:ring-white"
                                    on:click=move |_| retry.update(|n| *n += 1)
                                >
                                    "Try again"
                                </button>
                            </div>
                        }
                        .into_any(),
                        Some(PagePhase::Ready) => ready_view().into_any(),
                    }}
                </section>
            </Show>

            // Reply composer (always appends at the end of the topic; shows a
            // quote chip when the reader tapped "Reply" on a specific post).
            <Show when=move || {
                is_authed.try_get().unwrap_or(false)
                    && topic_root.try_with(Option::is_some).unwrap_or(false)
                    && loading.try_get() == Some(false)
            }>
                <div id="thread-reply-composer" class="mt-6 bg-gray-800 border border-gray-700 rounded-lg p-3">
                    {move || reply_target.try_get().flatten().map(|t| view! {
                        <div class="flex items-center gap-2 mb-2 px-2 py-1.5 rounded bg-gray-900/60 border-l-2 border-[color:var(--zone-accent)] text-xs">
                            <span class="text-gray-400 shrink-0">"Replying to"</span>
                            <span class="text-[color:var(--zone-accent)] font-medium shrink-0">{t.author.clone()}</span>
                            <span class="text-gray-500 truncate flex-1 min-w-0 italic">{t.snippet.clone()}</span>
                            <button
                                class="text-gray-500 hover:text-gray-300 shrink-0 px-1"
                                aria-label="Cancel reply target"
                                on:click=move |_| reply_target.set(None)
                            >"\u{2715}"</button>
                        </div>
                    })}
                    {move || reply_draft.try_get().flatten().map(|draft| view! { <MessageInput
                        channel_id=draft
                        on_send=noop_send
                        on_send_with_mentions=send_callback
                        enable_image_upload=true
                        media_target=thread_media_target
                        destination=Signal::derive(move || {
                            format!("{}/{}/{}", category_slug(), section_param(), topic_param())
                        })
                        restore_failed=restore_failed
                    /> })}
                </div>
            </Show>
        </div>
        </Show>
    }
}

/// Added to the reason when a reply came back after its page had gone.
const KEPT_AS_DRAFT: &str = "Your reply is kept as a draft: it is in the reply box of that topic.";

/// Extract bare http(s) URLs from post text (mirrors message_bubble.rs).
fn extract_urls(text: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for word in text.split_whitespace() {
        let trimmed = word.trim_matches(|c: char| {
            c == '(' || c == ')' || c == '[' || c == ']' || c == '<' || c == '>' || c == ','
        });
        if (trimmed.starts_with("https://") || trimmed.starts_with("http://")) && trimmed.len() > 10
        {
            urls.push(trimmed.to_string());
        }
    }
    urls
}

/// Body of a post: mention-rendered text, inline media embeds for media URLs,
/// and a link-preview card for the first non-media URL.
#[component]
fn PostBody(
    content: String,
    /// The post's own tags. `MentionText` resolves a typed `@handle` to a
    /// pubkey by pairing it with the event's `["p", pubkey]` tags; without them
    /// it falls back to the NameCache and, failing that, renders the mention as
    /// plain text. Forum posts were rendered WITHOUT their tags, so a mention
    /// of anyone not already cached in this session degraded to grey text
    /// instead of a link — "can't @ other members in posts", from the reader's
    /// side rather than the writer's.
    #[prop(optional, into)]
    tags: Option<Vec<Vec<String>>>,
) -> impl IntoView {
    let urls = extract_urls(&content);
    let (media_urls, link_urls): (Vec<_>, Vec<_>) = urls.into_iter().partition(|u| is_embed_url(u));
    // A post in an encrypted zone gets a card only for a site on the preview
    // allow-list (ADR-2016, 2026-11-30): fetching one hands the URL to the
    // preview worker, outside the zone. Judged by the zone (the route's
    // `:category`) as well as the post's own `zk` tag, so a plaintext post in
    // an encrypted zone is gated too.
    let in_encrypted_zone = leptos_router::hooks::use_params_map()
        .with_untracked(|p| p.get("category"))
        .map_or_else(
            || crate::components::link_preview::category_in_encrypted_zone(""),
            |c| crate::components::link_preview::category_in_encrypted_zone(&c),
        );
    let zone_encrypted =
        in_encrypted_zone || tags.as_deref().is_some_and(crate::zone_crypto::has_zk_tag);
    let first_link = crate::components::link_preview::card_link(link_urls, zone_encrypted);
    // Hide embedded media URLs from the visible text — the embed below (with its
    // own hover "open full" icon) is the representation.
    let text = crate::components::mention_text::strip_media_urls(&content, &media_urls);
    let offer = crate::components::key_offer::key_offer_for(&content);
    let tags = tags.unwrap_or_default();
    view! {
        <>
            {(!text.is_empty()).then(|| view! { <MentionText content=text tags=tags /> })}
            {offer}
            {media_urls
                .into_iter()
                .enumerate()
                .map(|(position, u)| view! { <MediaEmbed url=u position=position encrypted_zone=zone_encrypted /> })
                .collect_view()}
            {first_link.map(|u| view! { <LinkPreview url=u /> })}
        </>
    }
}

/// Whether the signed-in member (`my_pubkey`, hex; empty while signed out)
/// wrote the post signed by `post_pubkey`.
fn is_own_post(my_pubkey: &str, post_pubkey: &str) -> bool {
    !my_pubkey.is_empty() && my_pubkey.eq_ignore_ascii_case(post_pubkey)
}

/// Whether a reply card mounts its per-card controls (edit, delete, tip).
/// Others' posts wait for the reader to engage with the card; the reader's
/// own posts never do, so a just-sent post shows Edit and Delete at once.
fn reply_controls_shown(engaged: bool, editing: bool, own: bool) -> bool {
    engaged || editing || own
}

/// Author-only edit affordance: an inline pencil button that opens the composer
/// in-place for `post_id`. Returns nothing when the viewer is not the author.
#[component]
fn EditControls(
    post_id: String,
    post_pubkey: String,
    my_pubkey: Signal<String>,
    editing_id: RwSignal<Option<String>>,
) -> impl IntoView {
    let pid = post_id.clone();
    let is_author =
        Signal::derive(move || is_own_post(&my_pubkey.try_get().unwrap_or_default(), &post_pubkey));
    let pid_click = pid.clone();
    move || {
        if !is_author.try_get().unwrap_or_default() {
            return None;
        }
        let pid = pid_click.clone();
        Some(view! {
            <button
                class="ml-auto opacity-60 hover:opacity-100 text-xs text-gray-400 hover:text-[color:var(--zone-accent)] transition-colors flex items-center gap-1"
                title="Edit post"
                on:click=move |_| editing_id.set(Some(pid.clone()))
            >
                <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M11 4H4a2 2 0 00-2 2v14a2 2 0 002 2h14a2 2 0 002-2v-7" stroke-linecap="round" stroke-linejoin="round"/>
                    <path d="M18.5 2.5a2.121 2.121 0 013 3L12 15l-4 1 1-4 9.5-9.5z" stroke-linecap="round" stroke-linejoin="round"/>
                </svg>
                "Edit"
            </button>
        })
    }
}

/// Delete affordance: a quiet trash button shown when the viewer is the post's
/// author OR an admin. Opens a [`ConfirmDialog`] (deletion is permanent and
/// removes the post for everyone; a topic ROOT additionally warns that its
/// replies become unreachable) and fires `on_delete` with the post id.
#[component]
fn DeleteControls(
    post_id: String,
    post_pubkey: String,
    /// The topic ROOT deletes the whole topic — the confirm copy warns so.
    is_root: bool,
    my_pubkey: Signal<String>,
    is_admin: Signal<bool>,
    on_delete: Callback<String>,
) -> impl IntoView {
    let can_delete = Signal::derive(move || {
        is_admin.get() || is_own_post(&my_pubkey.try_get().unwrap_or_default(), &post_pubkey)
    });
    let show_confirm = RwSignal::new(false);
    let pid = StoredValue::new(post_id);
    let on_confirm = Callback::new(move |()| on_delete.run(pid.get_value()));
    let (dialog_title, dialog_message) = if is_root {
        (
            "Delete topic".to_string(),
            "Delete this topic? This is permanent and removes it for everyone. \
             Its replies will become unreachable."
                .to_string(),
        )
    } else {
        (
            "Delete post".to_string(),
            "Delete this post? This is permanent and removes it for everyone.".to_string(),
        )
    };

    view! {
        <Show when=move || can_delete.try_get().unwrap_or_default()>
            <button
                class="ml-auto opacity-60 hover:opacity-100 text-xs text-gray-500 hover:text-red-400 transition-colors flex items-center gap-1"
                title="Delete post"
                on:click=move |_| show_confirm.set(true)
            >
                <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M3 6h18M8 6V4a2 2 0 012-2h4a2 2 0 012 2v2m2 0v14a2 2 0 01-2 2H7a2 2 0 01-2-2V6M10 11v6M14 11v6" stroke-linecap="round" stroke-linejoin="round"/>
                </svg>
                "Delete"
            </button>
            <ConfirmDialog
                is_open=show_confirm
                title=dialog_title.clone()
                message=dialog_message.clone()
                confirm_label="Delete".to_string()
                on_confirm=on_confirm
            />
        </Show>
    }
}

/// What a post card's swipe acts on: the topic it belongs to. Provided by
/// [`ThreadPage`] for the cards it renders.
#[derive(Clone, Copy)]
struct ThreadSwipe {
    /// The topic root's id, once known.
    root: Memo<Option<String>>,
    /// The section's channel id, once resolved.
    channel: Memo<Option<String>>,
    toggle: SubscribeToggle,
    toasts: ToastStore,
}

impl ThreadSwipe {
    /// Whether the reader follows the topic. Reactive.
    fn subscribed(self) -> bool {
        self.root
            .with(|r| r.as_deref().is_some_and(|r| self.toggle.pressed(r)))
    }

    /// The link to post `post_id`: the topic's address with the post in
    /// focus, which opens on the post's page and scrolls to it.
    fn post_href(post_id: &str) -> Option<String> {
        window_app_path().map(|path| base_href(&focus_href(&path, post_id)))
    }

    /// Copy the link to post `post_id`.
    fn copy_post_link(self, post_id: &str) {
        if let Some(href) = Self::post_href(post_id) {
            copy_link(&href, self.toasts);
        }
    }

    /// Copy post `post_id`'s `text` and link as one block.
    fn copy_post_block(self, post_id: &str, text: &str) {
        if let Some(href) = Self::post_href(post_id) {
            copy_post(text, &href, self.toasts);
        }
    }

    /// Subscribe to the topic, or unsubscribe: the subscribe button's path.
    fn toggle_subscription(self) {
        let (Some(root), Some(channel)) = (self.root.get_untracked(), self.channel.get_untracked())
        else {
            return;
        };
        toggle_with_notice(self.toggle, self.toasts, &root, &channel);
    }
}

/// A post card's swipe, as [`use_post_swipe`] binds it.
#[derive(Clone, Copy)]
struct PostSwipe {
    /// The element the swipe is bound to.
    frame: NodeRef<leptos::html::Div>,
    /// The card's offset.
    state: RowSwipeState,
    /// Whether the card is past the second step to the right (for the hint).
    second: RwSignal<bool>,
    /// Whether the topic is followed (for the hint).
    subscribed: Signal<bool>,
}

/// The swipe actions of the card for post `post_id` with text `content`.
/// Right copies the post's link, further right its text and link; left
/// subscribes or unsubscribes (signed-in members only).
fn use_post_swipe(post_id: &str, content: &str) -> PostSwipe {
    let frame = NodeRef::<leptos::html::Div>::new();
    let second = RwSignal::new(false);
    let Some(ctx) = use_context::<ThreadSwipe>() else {
        return PostSwipe {
            frame,
            state: RowSwipeState::new(),
            second,
            subscribed: Signal::derive(|| false),
        };
    };
    let id = post_id.to_string();
    let content = content.to_string();
    let state = use_swipe_actions(
        frame,
        SwipeSurface::Card,
        Some(second),
        move || ctx.toggle.available(),
        move |action| match action {
            SwipeAction::CopyLink => ctx.copy_post_link(&id),
            SwipeAction::CopyPost => ctx.copy_post_block(&id, &content),
            SwipeAction::ToggleSubscription => ctx.toggle_subscription(),
        },
    );
    PostSwipe {
        frame,
        state,
        second,
        subscribed: Signal::derive(move || ctx.subscribed()),
    }
}

/// How long the "Link" button is held before it offers the text as well.
const LINK_HOLD_MS: i32 = 450;

/// A hold on a button: pressed long enough it is armed, and the click that
/// releasing it makes then does the button's second action.
#[derive(Clone, Copy)]
struct Hold {
    armed: RwSignal<bool>,
    /// The number of the press under way; a timer from an earlier or ended
    /// press finds another number and does nothing.
    press: StoredValue<u32>,
}

impl Hold {
    fn new() -> Self {
        Self {
            armed: RwSignal::new(false),
            press: StoredValue::new(0),
        }
    }

    /// The button went down.
    fn begin(self) {
        self.end();
        let press = self.press.get_value();
        crate::utils::set_timeout_once(
            move || {
                // `try_`: the card may be gone by now.
                if self.press.try_get_value() == Some(press) {
                    let _ = self.armed.try_set(true);
                }
            },
            LINK_HOLD_MS,
        );
    }

    /// The press ended or was abandoned. Returns whether it was armed.
    fn end(self) -> bool {
        self.press.update_value(|p| *p = p.wrapping_add(1));
        let armed = self.armed.get_untracked();
        if armed {
            self.armed.set(false);
        }
        armed
    }
}

/// A post's "Link" button: a click copies the link to the post (what swiping
/// right does), for every reader and every pointer. Held down with the mouse
/// or the space bar it reveals "Copy text and link", and letting go copies
/// both (what swiping further right does); moving off it first does nothing.
/// A finger's long press is the browser's, and has the swipe instead.
#[component]
fn PostLinkButton(post_id: String, content: String) -> impl IntoView {
    let ctx = use_context::<ThreadSwipe>();
    let id = StoredValue::new(post_id);
    let content = StoredValue::new(content);
    let hold = Hold::new();
    ctx.map(|ctx| {
        view! {
            <button
                type="button"
                class="relative select-none text-xs text-gray-600 hover:text-[color:var(--zone-accent)] transition-colors"
                aria-label="Copy link to this post"
                aria-description="Hold to copy the text and link"
                title="Copy link to this post (hold to copy the text too)"
                on:pointerdown=move |e| {
                    if e.button() == 0 && PointerKind::from_type(&e.pointer_type()) == PointerKind::Mouse {
                        hold.begin();
                    }
                }
                on:pointerleave=move |_| { hold.end(); }
                on:pointercancel=move |_| { hold.end(); }
                on:blur=move |_| { hold.end(); }
                on:keydown=move |e| {
                    if e.key() == " " && !e.repeat() {
                        hold.begin();
                    }
                }
                on:click=move |_| {
                    if hold.end() {
                        content.with_value(|text| ctx.copy_post_block(&id.get_value(), text));
                    } else {
                        ctx.copy_post_link(&id.get_value());
                    }
                }
            >
                "Link"
                <Show when=move || hold.armed.try_get().unwrap_or_default()>
                    <span
                        class="absolute right-0 bottom-full mb-1 z-20 whitespace-nowrap rounded-md border border-amber-400/60 bg-gray-800 px-2 py-1 text-xs font-medium text-amber-200 shadow-lg"
                        data-link-hold=""
                        aria-hidden="true"
                    >
                        "Copy text and link"
                    </span>
                </Show>
            </button>
        }
    })
}

/// The topic's subscribe button in the heading (what swiping left on a post
/// does): a real `<button>` with `aria-pressed`, shown to signed-in members.
/// Its slot is always laid out at the button's
/// size, so the button appearing later (sign-in settling) moves nothing.
#[component]
fn TopicSubscribeButton() -> impl IntoView {
    let ctx = use_context::<ThreadSwipe>();
    let button = ctx.map(|ctx| {
        let pressed = Memo::new(move |_| ctx.subscribed());
        view! {
            <Show when=move || ctx.toggle.available() && ctx.root.with(Option::is_some)>
                <button
                    type="button"
                    class=move || {
                        if pressed.try_get().unwrap_or_default() {
                            "inline-flex items-center justify-center w-full h-8 px-3 rounded-md text-xs font-medium border border-amber-400/60 text-amber-300 hover:bg-gray-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-amber-400"
                        } else {
                            "inline-flex items-center justify-center w-full h-8 px-3 rounded-md text-xs font-medium border border-gray-600 text-gray-300 hover:text-amber-300 hover:bg-gray-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-amber-400"
                        }
                    }
                    aria-pressed=move || if pressed.try_get().unwrap_or_default() { "true" } else { "false" }
                    aria-label=move || toggle_label(pressed.try_get().unwrap_or_default())
                    title=move || toggle_label(pressed.try_get().unwrap_or_default())
                    on:click=move |_| ctx.toggle_subscription()
                >
                    {move || if pressed.try_get().unwrap_or_default() { "Subscribed" } else { "Subscribe" }}
                </button>
            </Show>
        }
    });
    view! { <span class="inline-block w-28 h-8 shrink-0">{button}</span> }
}

/// The topic root post, rendered prominently at the top of the thread.
#[component]
fn RootPost(
    post: ReplyView,
    my_pubkey: Signal<String>,
    editing_id: RwSignal<Option<String>>,
    /// An edit that was not published, for the box it came from.
    edit_restore: RwSignal<Option<String>>,
    on_save_edit: Callback<(String, String)>,
    on_reply: Callback<ReplyTarget>,
    can_reply: Signal<bool>,
    is_admin: Signal<bool>,
    on_delete: Callback<String>,
    /// Pod container for an image attached while editing (the channel zone).
    media_target: Signal<crate::utils::restricted_media::MediaTarget>,
) -> impl IntoView {
    let author_pk = post.pubkey.clone();
    // The name as a string, for the composer's quote line.
    let author = use_display_name_memo(post.pubkey.clone());
    // Quote-and-append: tapping Reply focuses the bottom composer. A StoredValue
    // keeps the target Copy so the inline on:click handler stays `Fn`.
    let reply_info = StoredValue::new((
        post.id.clone(),
        post.pubkey.clone(),
        first_line(&post.content),
    ));
    let time = format_relative_time(post.created_at);
    let pk = post.pubkey.clone();
    // Disclosure badge (COM-13/F2): marks the topic-root author as an agent.
    let author_badge_pubkey = post.pubkey.clone();
    let content = post.content.clone();
    // Carried into PostBody so typed @handles resolve against this post's p-tags.
    let tags = post.tags.clone();
    let edited = post.edited;
    let post_id = post.id.clone();
    let post_pubkey = post.pubkey.clone();
    // NIP-25 reaction bar targets: the topic-root event id + its author.
    let react_id = post.id.clone();
    let react_pk = post.pubkey.clone();

    let is_editing = {
        let pid = post_id.clone();
        Signal::derive(move || editing_id.get().as_deref() == Some(pid.as_str()))
    };
    let edit_initial = content.clone();
    let edit_target_id = post_id.clone();
    let save_edit = Callback::new(move |(text, _mentions): (String, Vec<String>)| {
        on_save_edit.run((edit_target_id.clone(), text));
    });
    let cancel_edit = Callback::new(move |()| editing_id.set(None));
    let noop = Callback::new(|_: String| {});
    let PostSwipe {
        frame,
        state: swipe,
        second,
        subscribed,
    } = use_post_swipe(&post.id, &content);
    let link_post_id = post_id.clone();
    let link_content = content.clone();

    view! {
        // The frame holds the card's place and anchor; the card moves over the
        // swipe hint while a finger drags it, and is back in place after.
        <div
            id=post_anchor_id(&post.id)
            node_ref=frame
            class="relative mt-4 rounded-xl scroll-mt-20 transition-shadow"
            style=move || frame_style(moving(swipe))
        >
        <SwipeHint state=swipe second=second subscribed=subscribed />
        // Topic-root card: its frame is the most prominent accent on the thread
        // page, so it wears the zone colour (#29) via the inherited
        // `--zone-accent` custom property set on the page root.
        <article
            class="relative bg-gray-800/70 border rounded-xl p-5"
            style=move || format!(
                "border-color:color-mix(in srgb, var(--zone-accent) 25%, transparent); {}",
                card_style(swipe)
            )
        >
            <div class="flex items-start gap-3">
                <Avatar pubkey=pk size=AvatarSize::Lg />
                <div class="flex-1 min-w-0">
                    <div class="flex items-baseline gap-2 flex-wrap">
                        <span class="font-semibold text-[color:var(--zone-accent)]"><KeyName pubkey=author_pk key_class="font-mono" /></span>
                        <AgentBadge pubkey=author_badge_pubkey compact=true />
                        <span class="text-xs text-gray-500">{time}</span>
                        {edited.then(|| view! {
                            <span class="text-xs text-gray-600 italic">"(edited)"</span>
                        })}
                        <EditControls
                            post_id=post_id.clone()
                            post_pubkey=post_pubkey.clone()
                            my_pubkey=my_pubkey
                            editing_id=editing_id
                        />
                        <DeleteControls
                            post_id=post_id.clone()
                            post_pubkey=post_pubkey.clone()
                            is_root=true
                            my_pubkey=my_pubkey
                            is_admin=is_admin
                            on_delete=on_delete
                        />
                        // The reply row: Reply, then tips at the far right
                        // (ADR-2021), away from the emoji reactions below.
                        <div class="ml-auto flex items-center gap-3">
                            <Show when=move || can_reply.try_get().unwrap_or(false)>
                                <button
                                    class="text-xs text-gray-500 hover:text-[color:var(--zone-accent)] transition-colors"
                                    on:click=move |_: leptos::ev::MouseEvent| {
                                        let (id, pubkey, snippet) = reply_info.get_value();
                                        on_reply.run(ReplyTarget { id, pubkey, author: author.get_untracked(), snippet });
                                    }
                                    aria-label="Reply to this topic"
                                >"\u{21A9} Reply"</button>
                            </Show>
                            <PostLinkButton post_id=link_post_id content=link_content />
                            <TipControl event_id=post_id.clone() author_pubkey=post_pubkey.clone() open_down=true />
                        </div>
                    </div>
                    <Show
                        when=move || is_editing.try_get().unwrap_or_default()
                        fallback={
                            let content = content.clone();
                            let tags = tags.clone();
                            move || view! {
                                <div class="text-gray-200 mt-2 leading-relaxed whitespace-pre-wrap break-words">
                                    <PostBody content=content.clone() tags=tags.clone() />
                                </div>
                            }
                        }
                    >
                        <div class="mt-2">
                            <MessageInput
                                on_send=noop
                                on_send_with_mentions=save_edit
                                initial_content=edit_initial.clone()
                                is_editing=true
                                enable_image_upload=true
                                media_target=media_target
                                on_cancel_edit=cancel_edit
                                restore_failed=edit_restore
                            />
                        </div>
                    </Show>
                    // NIP-25 emoji reactions on the topic root.
                    <ReactionBar event_id=react_id author_pubkey=react_pk />
                </div>
            </div>
        </article>
        </div>
    }
}

/// A single reply card in the thread.
#[component]
fn ReplyCard(
    reply: ReplyView,
    my_pubkey: Signal<String>,
    editing_id: RwSignal<Option<String>>,
    /// An edit that was not published, for the box it came from.
    edit_restore: RwSignal<Option<String>>,
    on_save_edit: Callback<(String, String)>,
    on_reply: Callback<ReplyTarget>,
    can_reply: Signal<bool>,
    is_admin: Signal<bool>,
    on_delete: Callback<String>,
    /// Pod container for an image attached while editing (the channel zone).
    media_target: Signal<crate::utils::restricted_media::MediaTarget>,
) -> impl IntoView {
    let author_pk = reply.pubkey.clone();
    // The name as a string, for the composer's quote line.
    let author = use_display_name_memo(reply.pubkey.clone());
    // Quote-and-append: tapping Reply quotes THIS post and focuses the composer.
    // StoredValue keeps the target Copy so the inline on:click handler stays `Fn`.
    let reply_info = StoredValue::new((
        reply.id.clone(),
        reply.pubkey.clone(),
        first_line(&reply.content),
    ));
    // Inline quote of the sibling this reply targets (never the topic root):
    // one fixed-height line, so a quote resolving late changes only its text.
    let quote = reply.quote.clone();
    let time = format_relative_time(reply.created_at);
    let pk = reply.pubkey.clone();
    // Disclosure badge (COM-13/F2): marks the reply author as an agent.
    let author_badge_pubkey = reply.pubkey.clone();
    let content = reply.content.clone();
    // Carried into PostBody so typed @handles resolve against this reply's p-tags.
    let tags = reply.tags.clone();
    let edited = reply.edited;
    let post_id = reply.id.clone();
    let post_pubkey = reply.pubkey.clone();
    // NIP-25 reaction bar targets: this reply's event id + its author.
    let react_id = reply.id.clone();
    let react_pk = reply.pubkey.clone();

    let is_editing = {
        let pid = post_id.clone();
        Signal::derive(move || editing_id.get().as_deref() == Some(pid.as_str()))
    };
    let edit_initial = content.clone();
    let edit_target_id = post_id.clone();
    let save_edit = Callback::new(move |(text, _mentions): (String, Vec<String>)| {
        on_save_edit.run((edit_target_id.clone(), text));
    });
    let cancel_edit = Callback::new(move |()| editing_id.set(None));
    let noop = Callback::new(|_: String| {});

    // The per-card controls (edit, delete, tip) mount only once the reader
    // engages with the card (hover, keyboard focus or a tap), then stay: a
    // page holds 25 cards and their answers, and most are only read.
    // An open edit keeps them mounted, and so does authorship: the reader's
    // own post may appear (or remount on a decrypt) under a resting pointer
    // that never fires `mouseenter`.
    let engaged = RwSignal::new(false);
    let own_pubkey = post_pubkey.clone();
    let is_own =
        Signal::derive(move || is_own_post(&my_pubkey.try_get().unwrap_or_default(), &own_pubkey));
    let controls_shown = move || {
        reply_controls_shown(
            engaged.try_get().unwrap_or_default(),
            is_editing.try_get().unwrap_or_default(),
            is_own.try_get().unwrap_or_default(),
        )
    };
    let edit_post_id = post_id.clone();
    let edit_post_pubkey = post_pubkey.clone();
    let delete_post_id = post_id.clone();
    let delete_post_pubkey = post_pubkey.clone();
    let tip_post_id = post_id.clone();
    let tip_post_pubkey = post_pubkey.clone();
    let link_post_id = post_id.clone();
    let link_content = content.clone();
    let PostSwipe {
        frame,
        state: swipe,
        second,
        subscribed,
    } = use_post_swipe(&post_id, &content);
    view! {
        // The frame holds the card's place and anchor; the card moves over the
        // swipe hint while a finger drags it, and is back in place after.
        <div
            id=post_anchor_id(&post_id)
            data-anchor-id=post_id.clone()
            node_ref=frame
            class="relative rounded-lg scroll-mt-20 transition-shadow"
            style=move || frame_style(moving(swipe))
        >
        <SwipeHint state=swipe second=second subscribed=subscribed />
        <div
            class="relative bg-gray-800/40 border border-gray-700/50 rounded-lg p-4"
            style=move || card_style(swipe)
            on:mouseenter=move |_| engaged.set(true)
            on:focusin=move |_| engaged.set(true)
            on:touchstart=move |_| engaged.set(true)
        >
            <div class="flex items-start gap-3">
                <Avatar pubkey=pk size=AvatarSize::Sm />
                <div class="flex-1 min-w-0">
                    <div class="flex items-baseline gap-2 flex-wrap">
                        <span class="font-semibold text-sm text-[color:var(--zone-accent)]"><KeyName pubkey=author_pk key_class="font-mono" /></span>
                        <AgentBadge pubkey=author_badge_pubkey compact=true />
                        <span class="text-xs text-gray-600">{time}</span>
                        {edited.then(|| view! {
                            <span class="text-xs text-gray-600 italic">"(edited)"</span>
                        })}
                        <Show when=controls_shown>
                            <EditControls
                                post_id=edit_post_id.clone()
                                post_pubkey=edit_post_pubkey.clone()
                                my_pubkey=my_pubkey
                                editing_id=editing_id
                            />
                            <DeleteControls
                                post_id=delete_post_id.clone()
                                post_pubkey=delete_post_pubkey.clone()
                                is_root=false
                                my_pubkey=my_pubkey
                                is_admin=is_admin
                                on_delete=on_delete
                            />
                        </Show>
                        // The reply row: Reply, then tips at the far right
                        // (ADR-2021), away from the emoji reactions below.
                        <div class="ml-auto flex items-center gap-3">
                            <Show when=move || can_reply.try_get().unwrap_or(false)>
                                <button
                                    class="text-xs text-gray-600 hover:text-[color:var(--zone-accent)] transition-colors"
                                    on:click=move |_: leptos::ev::MouseEvent| {
                                        let (id, pubkey, snippet) = reply_info.get_value();
                                        on_reply.run(ReplyTarget { id, pubkey, author: author.get_untracked(), snippet });
                                    }
                                    aria-label="Reply to this post"
                                >"\u{21A9} Reply"</button>
                            </Show>
                            <PostLinkButton post_id=link_post_id content=link_content />
                            <Show when=controls_shown>
                                <TipControl event_id=tip_post_id.clone() author_pubkey=tip_post_pubkey.clone() open_down=true />
                            </Show>
                        </div>
                    </div>
                    {quote.map(|q| {
                        view! {
                            <div class="h-6 leading-6 mt-1 mb-0.5 pl-2 border-l-2 border-gray-600 text-xs text-gray-500 truncate">
                                <span class="text-[color:var(--zone-accent)] opacity-80"><KeyName pubkey=q.pubkey.clone() key_class="font-mono" /></span>
                                ": "
                                <span class="italic">{q.snippet.clone()}</span>
                            </div>
                        }
                    })}
                    <Show
                        when=move || is_editing.try_get().unwrap_or_default()
                        fallback={
                            let content = content.clone();
                            let tags = tags.clone();
                            move || view! {
                                <div class="text-sm text-gray-300 mt-1 leading-relaxed whitespace-pre-wrap break-words">
                                    <PostBody content=content.clone() tags=tags.clone() />
                                </div>
                            }
                        }
                    >
                        <div class="mt-2">
                            <MessageInput
                                on_send=noop
                                on_send_with_mentions=save_edit
                                initial_content=edit_initial.clone()
                                is_editing=true
                                enable_image_upload=true
                                media_target=media_target
                                on_cancel_edit=cancel_edit
                                restore_failed=edit_restore
                            />
                        </div>
                    </Show>
                    // NIP-25 emoji reactions on this reply.
                    <ReactionBar event_id=react_id author_pubkey=react_pk />
                </div>
            </div>
        </div>
        </div>
    }
}

// -- Tests --------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(id: &str, quoted: bool) -> ReplyView {
        ReplyView {
            id: id.into(),
            pubkey: "pk".into(),
            content: format!("post {id}"),
            created_at: 1,
            edited: false,
            quote: quoted.then(|| crate::topics::QuotedRef {
                pubkey: "qp".into(),
                snippet: "quoted".into(),
            }),
            tags: Vec::new(),
        }
    }

    fn post(id: &str, quoted: bool, children: Vec<ReplyView>) -> PageCard {
        PageCard::Post {
            reply: reply(id, quoted),
            children,
        }
    }

    fn snippet(cards: &[PageCard], id: &str) -> Option<String> {
        cards.iter().find_map(|card| match card {
            PageCard::Post { reply, .. } if reply.id == id => {
                reply.quote.as_ref().map(|q| q.snippet.clone())
            }
            _ => None,
        })
    }

    fn quoted(cards: &[PageCard]) -> Vec<(String, bool)> {
        let mut out = Vec::new();
        for card in cards {
            if let PageCard::Post { reply, children } = card {
                out.push((reply.id.clone(), reply.quote.is_some()));
                out.extend(children.iter().map(|c| (c.id.clone(), c.quote.is_some())));
            }
        }
        out
    }

    #[test]
    fn a_painted_post_never_gains_a_quote_block() {
        let mut painted = HashMap::new();
        let mut first = vec![
            post("a", false, vec![reply("c", false)]),
            post("b", true, vec![]),
        ];
        hold_quote_blocks(&mut first, &mut painted);
        assert_eq!(
            quoted(&first),
            vec![("a".into(), false), ("c".into(), false), ("b".into(), true)]
        );
        // The quoted posts turn up later: `a` and its child would grow.
        let mut later = vec![
            post("a", true, vec![reply("c", true)]),
            post("b", true, vec![]),
            PageCard::Deleted { id: "x".into() },
            post("live", true, vec![]),
        ];
        hold_quote_blocks(&mut later, &mut painted);
        assert_eq!(
            quoted(&later),
            vec![
                ("a".into(), false),
                ("c".into(), false),
                ("b".into(), true),
                ("live".into(), true),
            ],
            "a post first seen now keeps its block; earlier ones stay as painted"
        );
    }

    #[test]
    fn a_painted_quote_block_never_goes_away() {
        let mut painted = HashMap::new();
        let mut first = vec![post("b", true, vec![])];
        hold_quote_blocks(&mut first, &mut painted);
        // The quoted post's text changes: the block shows the new text.
        let mut edited = vec![post("b", true, vec![])];
        if let PageCard::Post { reply, .. } = &mut edited[0] {
            reply.quote.as_mut().expect("quoted").snippet = "edited".into();
        }
        hold_quote_blocks(&mut edited, &mut painted);
        assert_eq!(snippet(&edited, "b").as_deref(), Some("edited"));
        // The quoted post is deleted: the block stays, with the text it
        // painted with.
        let mut gone = vec![post("b", false, vec![])];
        hold_quote_blocks(&mut gone, &mut painted);
        assert_eq!(snippet(&gone, "b").as_deref(), Some("quoted"));
    }

    #[test]
    fn leaving_the_topic_is_seen_before_the_next_root_resolves() {
        let root = "edd1228c6efe63d0000000000000000000000000000000000000000000000000";
        let slug = crate::utils::slug_hash::topic_slug(root);
        assert!(!left_topic(root, Some("c"), &slug, Some("c")));
        assert!(
            !left_topic(root, Some("c"), &slug, None),
            "a channel list reloading is not a move"
        );
        assert!(
            !left_topic(root, Some("c"), root, Some("C")),
            "the full-id form names the same topic"
        );
        assert!(left_topic(root, Some("c"), "t0123456789abcdef", Some("c")));
        assert!(left_topic(root, Some("c"), &slug, Some("d")));
    }

    #[test]
    fn a_card_is_re_rendered_when_what_it_shows_changes() {
        let plain = post("a", false, vec![]);
        let edited = PageCard::Post {
            reply: ReplyView {
                content: "changed".into(),
                ..reply("a", false)
            },
            children: vec![],
        };
        let answered = post("a", false, vec![reply("c", false)]);
        assert_eq!(card_key(&plain), card_key(&plain.clone()));
        assert_ne!(card_key(&plain), card_key(&edited));
        assert_ne!(card_key(&plain), card_key(&answered));
        assert_ne!(
            card_key(&PageCard::Deleted { id: "a".into() }),
            card_key(&PageCard::Locked { id: "a".into() })
        );
    }

    fn key(root: &str) -> OpenKey {
        OpenKey {
            channel: "c".into(),
            root: root.into(),
            address: ThreadAddress {
                page: Some(2),
                focus: None,
            },
            retry: 0,
            wait_auth: false,
            reader: Some("me".into()),
        }
    }

    #[test]
    fn an_auth_flip_after_paint_does_not_re_open_the_page() {
        let painted = key("r");
        let flipped = OpenKey {
            wait_auth: true,
            ..painted.clone()
        };
        assert!(!reopen_needed(Some(&painted), &painted, true), "same key");
        assert!(
            !reopen_needed(Some(&painted), &flipped, true),
            "AUTH requirement alone, page painted"
        );
        assert!(
            reopen_needed(Some(&painted), &flipped, false),
            "before paint it still re-asks"
        );
        let signed_out = OpenKey {
            wait_auth: true,
            reader: None,
            ..painted.clone()
        };
        assert!(
            reopen_needed(Some(&painted), &signed_out, true),
            "another reader"
        );
        let paged = OpenKey {
            address: ThreadAddress::default(),
            ..painted.clone()
        };
        assert!(reopen_needed(Some(&painted), &paged, true));
        assert!(reopen_needed(None, &painted, true), "nothing open yet");
    }

    /// The router is mounted at `FORUM_BASE`, so a path handed to
    /// `use_navigate` must be app-relative. Wrapping it in `base_href` doubles
    /// the base (`/community/community/…`) and lands on the 404 page; the unit
    /// tests build with an empty base, so only this source check can see it.
    #[test]
    fn no_router_navigation_in_this_file_carries_the_base() {
        let src = include_str!("thread.rs");
        let needle = ["nav", "("].concat();
        let wrapped = ["base", "_href("].concat();
        let mut offenders = Vec::new();
        let mut at = 0;
        while let Some(found) = src[at..].find(&needle) {
            let start = at + found;
            let window: String = src[start..].chars().take(160).collect();
            let first_arg = window.split(',').next().unwrap_or_default();
            if first_arg.contains(&wrapped) {
                offenders.push(src[..start].lines().count());
            }
            at = start + needle.len();
        }
        assert!(
            offenders.is_empty(),
            "navigate given a based path at lines {offenders:?}"
        );
    }

    /// The page's view closures read page-owned reactive values only through
    /// `try_*`. Leptos 0.7 can re-run a nested render closure after the page's
    /// owner is disposed; a plain `get`/`with` on a disposed value panics
    /// ("Tried to access a reactive value that has already been disposed"),
    /// which aborts the WASM instance and leaves the client frozen until a
    /// reload. The reactive graph cannot be driven in a unit test (no lib
    /// target, no DOM), so this source check holds the line instead.
    #[test]
    fn the_page_view_never_reads_a_page_owned_value_with_a_panicking_read() {
        let src = include_str!("thread.rs");
        let start = src
            .find(&["let count_text", " = move ||"].concat())
            .expect("the view section starts at count_text");
        let end = src[start..]
            .find(&["#[cfg(test)]", "\nmod tests"].concat())
            .map_or(src.len(), |e| start + e);
        let flat: String = src[start..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let handles = [
            "position",
            "root_view",
            "shown",
            "topic_path",
            "reply_target",
            "can_reply",
            "has_zone_access",
            "lookup",
            "phase",
            "is_authed",
        ];
        let mut offenders = Vec::new();
        for h in handles {
            for read in [".get()", ".with("] {
                let needle = [h, read].concat();
                if flat.contains(&needle) {
                    offenders.push(needle);
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "panicking reads of page-owned values in the view: {offenders:?}"
        );
    }

    /// A post card's own reactive values (and the reaction bar's) are read only
    /// through `try_*` as well. Cards are keyed by content, so an edit, a
    /// decrypt or a new child reply disposes and rebuilds a card on a live
    /// page; its nested closures stay subscribed to app-level stores
    /// (reactions, thread subscriptions, the profile cache) for a task hop
    /// longer, and a store write in that window re-runs them against the
    /// disposed card. Same panic, same frozen client, as the page-level case.
    #[test]
    fn a_post_card_never_reads_its_own_values_with_a_panicking_read() {
        let flatten =
            |src: &str| -> String { src.chars().filter(|c| !c.is_whitespace()).collect() };
        let thread = flatten(include_str!("thread.rs"));
        let bar = flatten(include_str!("../components/reaction_bar.rs"));
        let checks: [(&str, &String, &[&str]); 2] = [
            (
                "thread.rs",
                &thread,
                &[
                    "is_author",
                    "can_delete",
                    "pressed",
                    "is_editing",
                    "engaged",
                    "is_own",
                ],
            ),
            (
                "reaction_bar.rs",
                &bar,
                &[
                    "reactions",
                    "reactors",
                    "who_open",
                    "show_picker",
                    "emoji_draft",
                ],
            ),
        ];
        let mut offenders = Vec::new();
        for (file, flat, handles) in checks {
            for h in handles {
                for (i, _) in flat.match_indices(&[h, ".get()"].concat()) {
                    // A longer identifier ending in the handle is another value.
                    let before = flat[..i].chars().next_back();
                    if !before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                        offenders.push(format!("{file}: {h}"));
                    }
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "panicking reads of card-owned values: {offenders:?}"
        );
    }

    #[test]
    fn a_legacy_topic_address_waits_for_its_canonical_replace() {
        const CANON: &str = "/welcome/s00405652f2bf/teddb1228c6efe63d";
        let legacy = "/forums/zone1/s00405652f2bf/teddb1228c6efe63d";
        assert!(defer_open(legacy, Some(CANON)));
        assert!(!defer_open(CANON, Some(CANON)), "canonical: open");
        assert!(
            !defer_open("/zone1/s00405652f2bf/teddb1228c6efe63d", Some(CANON)),
            "same route, no remount: open"
        );
        assert!(
            !defer_open(legacy, None),
            "nothing to replace it with: open"
        );
    }

    #[test]
    fn a_reply_accepted_late_only_touches_its_own_topics_page() {
        let keys = vec!["envelope".to_string(), "original".to_string()];
        assert!(!own_reply_applies(None, "original"), "the reader left");
        assert!(
            !own_reply_applies(Some(("other", &[])), "original"),
            "the page now shows another topic"
        );
        assert!(own_reply_applies(Some(("ORIGINAL", &[])), "original"));
        assert!(
            own_reply_applies(Some(("envelope", &keys)), "original"),
            "another id of the same root"
        );
    }

    #[test]
    fn the_status_line_names_the_page() {
        assert_eq!(
            page_status(&PagePhase::Pending, None, false),
            "Loading posts\u{2026}"
        );
        assert!(page_status(&PagePhase::Pending, None, true).starts_with("Fetching your keys"));
        assert_eq!(
            page_status(&PagePhase::Ready, Some((3, 9, None)), false),
            "Page 3 of 9"
        );
        assert_eq!(
            page_status(
                &PagePhase::Ready,
                Some((1, 1, Some(FallbackReason::Timeout))),
                false
            ),
            "Showing the newest posts"
        );
        assert_eq!(
            page_status(&PagePhase::Failed("x".into()), None, false),
            "This page could not be loaded"
        );
    }

    #[test]
    fn a_locked_post_says_why_it_is_locked() {
        let mut ev = NostrEvent {
            id: "a".into(),
            pubkey: "p".into(),
            created_at: 1,
            kind: 42,
            tags: vec![],
            content: crate::zone_crypto::PLACEHOLDER_UNDECRYPTABLE.into(),
            sig: String::new(),
        };
        assert_eq!(
            locked_note(Some(&ev)),
            crate::zone_crypto::PLACEHOLDER_UNDECRYPTABLE
        );
        ev.content = "ciphertext".into();
        assert_eq!(
            locked_note(Some(&ev)),
            crate::zone_crypto::PLACEHOLDER_MISSING_KEY
        );
        assert_eq!(
            locked_note(None),
            crate::zone_crypto::PLACEHOLDER_MISSING_KEY
        );
    }

    #[test]
    fn is_embed_url_classifies_correctly() {
        assert!(is_embed_url("https://pod.example.com/a/photo.jpg"));
        assert!(is_embed_url("https://pod.example.com/a/clip.mp4?v=2"));
        assert!(is_embed_url("https://pod.example.com/a/book.epub"));
        assert!(is_embed_url("https://youtu.be/abc123"));
        assert!(!is_embed_url("https://example.com/article"));
    }

    // ── Own-post controls (Edit/Delete on a just-sent post) ─────────────────

    #[test]
    fn own_post_is_judged_by_pubkey_case_insensitively() {
        let me = "ab".repeat(32);
        assert!(is_own_post(&me, &me));
        assert!(is_own_post(&me.to_uppercase(), &me));
        assert!(!is_own_post(&me, &"cd".repeat(32)));
        assert!(!is_own_post("", ""), "signed out owns nothing");
        assert!(!is_own_post("", &me));
    }

    #[test]
    fn own_posts_show_their_controls_without_engagement() {
        // A just-sent post can mount (or remount, when a decrypt or resolved
        // quote changes its list key) under a resting pointer, so no
        // `mouseenter` ever arrives: the author's own controls must not wait
        // for one.
        assert!(reply_controls_shown(false, false, true));
        assert!(reply_controls_shown(true, false, false));
        assert!(reply_controls_shown(false, true, false));
        assert!(
            !reply_controls_shown(false, false, false),
            "others' posts stay lazy"
        );
    }
}
