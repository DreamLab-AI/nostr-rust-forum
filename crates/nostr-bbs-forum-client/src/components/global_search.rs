//! Global search overlay activated by Cmd+K / Ctrl+K.
//!
//! Searches channels, messages, and users via relay and semantic search API.
//! Supports a "Semantic" toggle for RuVector-powered vector search.
//! Uses `.search-overlay` / `.search-panel` CSS classes from `style.css`.
//!
//! NOT built on the shared [`Modal`](crate::components::modal::Modal) primitive
//! by design: this is a Cmd/Ctrl+K *command palette*, not a dialog. It is
//! top-anchored (`padding-top: 15vh`, not centered), has a search input — not a
//! title+close-X header — as its head, and owns focus-scoped keyboard
//! navigation (ArrowUp/Down/Enter/Escape on the panel). Folding it into the
//! centered, title-bar `Modal` would lose the palette UX and double-bind
//! Escape (Modal's document-global Esc would race the palette's own handler).
//! It already implements backdrop-close, Escape-to-close, and auto-focus
//! itself.

use crate::components::copy_key::KeyGlyph;
use crate::relay::stored::{or_say_slow, stored_events, Latest, Stored, Wait};
use crate::relay::{Filter, RelayConnection};
use crate::utils::lookup::LOOKUP_DEADLINE_MS;
use crate::utils::sealed_search::{preparing_notice, readiness, Found, IndexState, Readiness};
use crate::utils::web_storage::Area;
use gloo::events::EventListener;
use leptos::prelude::*;
use leptos_router::hooks::use_navigate;
use leptos_router::NavigateOptions;
use serde::{Deserialize, Serialize};

/// A raw message search hit before relay hydration: `(event_id, score, content, label)`.
/// Bodies are absent until the id→event hydration pass fills them in.
/// Truncate `text` to at most `max_chars` characters, appending an ellipsis
/// when it was shortened.
///
/// Counts and slices by CHARACTER, never by byte. The previous code did
/// `&content[..77]` after checking `content.len() > 80` — `len()` is bytes, so
/// any content whose 77th byte landed mid-codepoint panicked. In Rust a panic
/// in WASM aborts the module: one message containing an emoji or any non-ASCII
/// script at the wrong offset would take down the entire client for everyone
/// who searched and matched it. Both call sites read fully attacker-controlled
/// text (a message body, a channel description), so this was reachable by
/// anyone who can post.
fn ellipsise(text: &str, max_chars: usize) -> String {
    // `chars().count()` is O(n) but these strings are short and the alternative
    // (byte length) is exactly the bug.
    if text.chars().count() > max_chars {
        let keep = max_chars.saturating_sub(3);
        format!("{}...", text.chars().take(keep).collect::<String>())
    } else {
        text.to_string()
    }
}

/// Shared open-state for the global search overlay. The app shell provides this
/// via context so a visible nav button can open the very same panel that the
/// Cmd/Ctrl+K shortcut toggles.
#[derive(Clone, Copy)]
pub struct SearchOpen(pub RwSignal<bool>);
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;

/// How many semantic hits to ask the worker for.
///
/// Sent as `k` — the ONLY field the worker's `SearchRequest` understands. This
/// used to be sent as `"limit"`, which serde silently discarded, leaving the
/// worker's `default_k()` in charge. That happened to also be 10, so the bug was
/// invisible until someone changed this number and nothing moved.
const SEMANTIC_K: u32 = 10;
const RECENT_KEY: &str = "nostrbbs_recent_searches";

/// Where `owner`'s recent searches are stored. The bare [`RECENT_KEY`] held
/// everybody's; [`load_recents`] drops it.
fn recent_key(owner: Option<&str>) -> String {
    format!("{RECENT_KEY}:v2:{}", owner.unwrap_or("anon"))
}
const MAX_RECENT: usize = 5;

/// Storage slot for the pending debounce `setTimeout` `Closure`, wrapped in
/// `SendWrapper` to satisfy `on_cleanup`'s `Send + Sync` bound on this
/// otherwise-`!Send` wasm-bindgen type. Re-assigning `Some(..)` drops
/// whatever closure was previously stored, so it never leaks via `.forget()`.
type PendingDebounceClosure = StoredValue<Option<send_wrapper::SendWrapper<Closure<dyn FnMut()>>>>;
const DEBOUNCE_MS: i32 = 300;
const SEMANTIC_DEBOUNCE_MS: i32 = 500;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tab {
    All,
    Channels,
    Messages,
    Users,
}
impl Tab {
    fn label(&self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Channels => "Sections",
            Self::Messages => "Messages",
            Self::Users => "Users",
        }
    }
}
const TABS: &[Tab] = &[Tab::All, Tab::Channels, Tab::Messages, Tab::Users];

#[derive(Clone, Debug)]
#[allow(dead_code)]
enum Hit {
    /// A section (kind-40 channel) the member can reach.
    Section {
        name: String,
        desc: String,
        /// Canonical section path (router-relative).
        path: String,
    },
    /// A topic (kind-42 root) in a section the member can reach.
    Topic {
        title: String,
        /// The section's name, as the row's subtitle.
        section: String,
        /// Canonical topic path (router-relative).
        path: String,
    },
    Message {
        /// The matching event itself — the link target.
        event_id: String,
        content: String,
        author: String,
        channel_id: String,
    },
    /// Semantic search result with similarity score.
    SemanticMessage {
        /// The matching event itself — the link target.
        event_id: String,
        /// Containing channel (fallback link when the event id is unknown).
        id: String,
        content: String,
        label: String,
        score: f64,
    },
    User {
        pubkey: String,
        nickname: Option<String>,
    },
}
impl Hit {
    /// The member whose name this hit shows (title or "by …" subtitle). While
    /// that name is still the abridged key the row gets a copy glyph beside it.
    fn person(&self) -> Option<&str> {
        match self {
            Self::Message { author, .. } => Some(author),
            Self::SemanticMessage { label, .. } if crate::utils::is_hex_pubkey(label) => {
                Some(label)
            }
            Self::User { pubkey, .. } => Some(pubkey),
            _ => None,
        }
    }
    fn title(&self) -> String {
        match self {
            Self::Section { name, .. } => name.clone(),
            Self::Topic { title, .. } => ellipsise(title, 80),
            Self::Message { content, .. } | Self::SemanticMessage { content, .. } => ellipsise(
                &crate::utils::sealed_attachment::name_sealed_links(content),
                80,
            ),
            // Tracked: title()/subtitle() run inside the reactive results
            // closure, so the list re-renders when kind-0 metadata arrives.
            Self::User { nickname, pubkey } => nickname.clone().unwrap_or_else(|| {
                crate::components::user_display::use_display_name_tracked(pubkey)
            }),
        }
    }
    fn subtitle(&self) -> String {
        match self {
            Self::Section { desc, .. } => desc.clone(),
            Self::Topic { section, .. } => format!("Topic in {section}"),
            Self::Message { author, .. } => format!(
                "by {}",
                crate::components::user_display::use_display_name_tracked(author)
            ),
            Self::SemanticMessage { label, .. } if !label.is_empty() => {
                format!(
                    "by {}",
                    crate::components::user_display::use_display_name_tracked(label)
                )
            }
            Self::SemanticMessage { .. } => "semantic match".to_string(),
            // The abbreviated key tells apart two members with one name.
            Self::User { pubkey, .. } => {
                format!("Member \u{00b7} {}", crate::utils::shorten_pubkey(pubkey))
            }
        }
    }
    fn icon(&self) -> (&'static str, &'static str) {
        match self {
            Self::Section { .. } => ("#", "bg-blue-500/10 text-blue-400"),
            Self::Topic { .. } => ("T", "bg-blue-500/10 text-blue-400"),
            Self::Message { .. } => ("M", "bg-amber-500/10 text-amber-400"),
            Self::SemanticMessage { .. } => ("S", "bg-amber-500/10 text-amber-400"),
            Self::User { .. } => ("@", "bg-purple-500/10 text-purple-400"),
        }
    }
    /// Router path of the hit, relative to the router base (`FORUM_BASE`),
    /// for `use_navigate`: a result opens in the app, not by a document load.
    fn path(&self) -> String {
        match self {
            Self::Section { path, .. } | Self::Topic { path, .. } => path.clone(),
            // Messages open AT the message: `/go/:id` resolves the topic it
            // lives in and lands on it (pages/message_jump.rs), rather than
            // dropping the reader one level up in the channel. The channel
            // rides along as a hint, as in notifications: in an encrypted
            // zone the post is found in its channel, not on the relay by id.
            Self::Message {
                event_id,
                channel_id,
                ..
            } => crate::utils::post_link::jump_link(event_id, Some(channel_id)),
            Self::SemanticMessage { event_id, id, .. } => {
                crate::utils::post_link::jump_link(event_id, Some(id))
            }
            Self::User { pubkey, .. } => format!("/profile/{pubkey}"),
        }
    }
    fn score(&self) -> Option<f64> {
        match self {
            Self::SemanticMessage { score, .. } => Some(*score),
            _ => None,
        }
    }
}

/// Whether `tab` searches message bodies (and so encrypted zones).
fn searches_messages(tab: &Tab) -> bool {
    matches!(tab, Tab::All | Tab::Messages)
}

/// Whether to tell the member that encrypted zones were not searched yet.
fn sealed_notice(state: IndexState, tab: &Tab, query: &str) -> bool {
    state == IndexState::Loading && searches_messages(tab) && !query.trim().is_empty()
}

/// Whether the open panel should load the encrypted index now: on opening, or
/// for an `extension` session, where each index read is a signature request,
/// once the member has `searched` messages.
fn loads_index(open: bool, extension: bool, searched: bool) -> bool {
    open && (!extension || searched)
}

/// Whether the index load that moved `prev` to `next` should re-run the
/// query in the open panel, so results appear without retyping.
fn rerun_on_ready(prev: IndexState, next: IndexState, open: bool, query: &str, tab: &Tab) -> bool {
    prev == IndexState::Loading
        && next == IndexState::Ready
        && open
        && searches_messages(tab)
        && !query.trim().is_empty()
}

/// Whether to say "No results found": not while searching, not while
/// encrypted zones are still to come, and not when a search or an index
/// failed (the notices say so instead).
fn shows_no_results(
    loading: bool,
    empty: bool,
    query: &str,
    sealed_pending: bool,
    failed: bool,
) -> bool {
    !loading && empty && !query.trim().is_empty() && !sealed_pending && !failed
}

/// What a key pressed anywhere in the search panel does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PanelKey {
    Close,
    Next,
    Previous,
    OpenSelected,
}

/// The panel's use of `key`, if any. Enter opens the selected result from the
/// search box only: on a button it is that button's own key.
fn panel_key(key: &str, in_search_box: bool) -> Option<PanelKey> {
    match key {
        "Escape" => Some(PanelKey::Close),
        "ArrowDown" => Some(PanelKey::Next),
        "ArrowUp" => Some(PanelKey::Previous),
        "Enter" if in_search_box => Some(PanelKey::OpenSelected),
        _ => None,
    }
}

/// The line that some or all encrypted zones could not be searched, once a
/// message search has asked for them and the load has ended.
fn failure_line(
    sealed: IndexState,
    searched: bool,
    tab: &Tab,
    readiness: &Readiness,
    extension: bool,
) -> Option<String> {
    (sealed != IndexState::Loading && searched && searches_messages(tab))
        .then(|| readiness.failure(extension))
        .flatten()
}

/// At most this many rows per local source (sections, topics, members).
const LOCAL_HITS_PER_SOURCE: usize = 8;

/// Lowest semantic score (0..1) an encrypted-zone row needs to be shown. The
/// worker always returns its nearest `SEMANTIC_K`; on the live index genuine
/// matches scored 0.82-1.0 and nonsense queries 0.68-0.70, so 0.75 sits in
/// the gap and drops the filler without touching real matches.
const SEMANTIC_MIN_SCORE: f64 = 0.75;

/// Whether a semantic row scores high enough to be a result.
fn relevant(score: f64) -> bool {
    score >= SEMANTIC_MIN_SCORE
}

/// Case-insensitive substring match; `needle` must already be lowercased.
fn contains_ci(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(needle)
}

/// Ids of the zones the member can open, by the Forums page's rule: public
/// zones, zones whose cohort the member holds, and every zone for an admin.
fn reachable_zone_ids(
    zones: &[crate::stores::zones::Zone],
    cohorts: &[String],
    is_admin: bool,
) -> Vec<String> {
    zones
        .iter()
        .filter(|z| {
            is_admin
                || z.visibility == crate::stores::zones::ZoneVisibility::Public
                || z.is_member(cohorts)
        })
        .map(|z| z.id.clone())
        .collect()
}

/// The zone id `channel` belongs to, when that zone is in `reachable`.
fn reachable_zone_of(
    channel: &crate::stores::channels::ChannelMeta,
    zones: &[crate::stores::zones::Zone],
    reachable: &[String],
) -> Option<String> {
    let tag = crate::utils::section_url::effective_section_tag(channel, zones);
    crate::stores::zones::section_to_zone(tag, zones).filter(|z| reachable.contains(z))
}

/// Sections whose name contains `query` (case-insensitive), in reachable
/// zones, linking to their canonical URL; alphabetical.
fn section_hits(
    channels: &[crate::stores::channels::ChannelMeta],
    zones: &[crate::stores::zones::Zone],
    reachable: &[String],
    query: &str,
) -> Vec<Hit> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    let mut found: Vec<&crate::stores::channels::ChannelMeta> = channels
        .iter()
        .filter(|c| contains_ci(&c.name, &q) && reachable_zone_of(c, zones, reachable).is_some())
        .collect();
    found.sort_by_key(|c| (c.name.to_lowercase(), c.id.clone()));
    found.dedup_by(|a, b| a.id.eq_ignore_ascii_case(&b.id));
    found
        .into_iter()
        .filter_map(|c| {
            Some(Hit::Section {
                name: c.name.clone(),
                desc: ellipsise(&c.description, 100),
                path: crate::utils::section_url::canonical_section_path(c, zones)?,
            })
        })
        .take(LOCAL_HITS_PER_SOURCE)
        .collect()
}

/// Topics (kind-42 roots the store holds, with their channel) whose title
/// contains `query`, in reachable zones, linking to their canonical URL;
/// newest first. A post still locked behind a missing key has no title.
fn topic_hits(
    posts: &[(Option<String>, nostr_bbs_core::NostrEvent)],
    channels: &[crate::stores::channels::ChannelMeta],
    zones: &[crate::stores::zones::Zone],
    reachable: &[String],
    query: &str,
) -> Vec<Hit> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    let mut found: Vec<(u64, Hit)> = posts
        .iter()
        .filter(|(_, ev)| {
            ev.kind == 42
                && nostr_bbs_sealed_original::is_topic_root(ev)
                && ev.content != crate::zone_crypto::PLACEHOLDER_MISSING_KEY
                && ev.content != crate::zone_crypto::PLACEHOLDER_UNDECRYPTABLE
        })
        .filter_map(|(cid, ev)| {
            let title = crate::topics::board::topic_title(&ev.content);
            if !contains_ci(&title, &q) {
                return None;
            }
            let ch = channels.iter().find(|c| Some(&c.id) == cid.as_ref())?;
            reachable_zone_of(ch, zones, reachable)?;
            let slug = crate::utils::section_url::channel_zone_slug(ch, zones)?;
            Some((
                ev.created_at,
                Hit::Topic {
                    title,
                    section: ch.name.clone(),
                    path: crate::utils::section_url::topic_path(&slug, &ch.id, &ev.id),
                },
            ))
        })
        .collect();
    found.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
    found
        .into_iter()
        .map(|(_, h)| h)
        .take(LOCAL_HITS_PER_SOURCE)
        .collect()
}

/// Members whose display name or name contains `query` (case-insensitive),
/// from the profile cache; alphabetical by their shown name. A key replaced
/// by a successor (`successors`, the relay's alias map) is left out, as the
/// mention picker does, so one member is not listed twice.
fn user_hits<'a>(
    entries: impl IntoIterator<Item = &'a crate::stores::profile_cache::ProfileEntry>,
    successors: &std::collections::HashMap<String, String>,
    query: &str,
) -> Vec<Hit> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    let mut found: Vec<(String, String)> = entries
        .into_iter()
        .filter(|e| !successors.contains_key(&e.pubkey))
        .filter(|e| {
            [&e.display_name, &e.name]
                .into_iter()
                .flatten()
                .any(|n| contains_ci(n, &q))
        })
        .map(|e| {
            (
                e.best_label().unwrap_or_else(|| e.pubkey.clone()),
                e.pubkey.clone(),
            )
        })
        .collect();
    found.sort_by_key(|(label, pk)| (label.to_lowercase(), pk.clone()));
    found
        .into_iter()
        .take(LOCAL_HITS_PER_SOURCE)
        .map(|(label, pubkey)| Hit::User {
            pubkey,
            nickname: Some(label),
        })
        .collect()
}

#[derive(Clone, Serialize, Deserialize)]
struct Recent {
    query: String,
}

#[component]
pub(crate) fn GlobalSearch() -> impl IntoView {
    // Open-state is shared via context when the app shell provides it, so the
    // nav search button and Cmd/Ctrl+K drive one overlay. Falls back to a local
    // signal when rendered without a provider (keyboard-only).
    let is_open = use_context::<SearchOpen>()
        .map(|s| s.0)
        .unwrap_or_else(|| RwSignal::new(false));
    let query = RwSignal::new(String::new());
    let tab = RwSignal::new(Tab::All);
    let results: RwSignal<Vec<Hit>> = RwSignal::new(Vec::new());
    let loading = RwSignal::new(false);
    // Search/hydration errors surfaced in the panel (QA HIGH bug #4 — they
    // used to be swallowed silently while the list rendered nothing).
    let search_error: RwSignal<Option<String>> = RwSignal::new(None);
    let sel = RwSignal::new(0usize);
    // Only the newest search runs and writes the panel; an earlier one, with
    // its request to the relay, ends when it starts.
    let latest = StoredValue::new_local(Latest::default());
    let wait = RwSignal::new(Wait::None);
    let input_ref = NodeRef::<leptos::html::Input>::new();
    let me = crate::auth::use_auth().pubkey();
    let recents = RwSignal::new(Vec::new());
    Effect::new(move |_| recents.set(load_recents(me.get().as_deref())));

    // Semantic search toggle
    let semantic_mode = RwSignal::new(false);
    let api_online = RwSignal::new(false);

    // Capture the relay handle at setup time — `do_search` runs from a
    // debounce setTimeout callback where the reactive owner (and therefore
    // context lookup) is not guaranteed.
    let relay_handle = StoredValue::new(expect_context::<RelayConnection>());

    // Sealed per-zone search (encrypted zones): on open, load each sealed
    // zone's verified index into the search worker. Nothing is sent to a
    // search server; the query is embedded in the worker, on this device.
    // The load runs once at a time; the panel shows its progress (`sealed`)
    // and re-runs the query when it completes (effect below `do_search`).
    let zone_store = crate::zone_crypto::store::try_use_zone_key_store();
    let auth = crate::auth::use_auth();
    let sealed = RwSignal::new(IndexState::Idle);
    let sealed_in_flight = StoredValue::new(false);
    // Whether messages were searched since the panel opened.
    let searched = RwSignal::new(false);
    // Counts the times the member asked to load a failed index again.
    let retries = RwSignal::new(0u32);
    let extension = Memo::new(move |_| auth.get().is_nip07);
    let navigate = StoredValue::new(use_navigate());

    // Cmd/Ctrl+K global listener
    let listener = EventListener::new(&gloo::utils::document(), "keydown", move |e| {
        let e = e.dyn_ref::<web_sys::KeyboardEvent>().unwrap();
        if (e.meta_key() || e.ctrl_key()) && e.key() == "k" {
            e.prevent_default();
            is_open.update(|v| *v = !*v);
        }
    });
    let listener_sw = send_wrapper::SendWrapper::new(listener);
    on_cleanup(move || drop(listener_sw));

    // Auto-focus
    Effect::new(move |_| {
        if is_open.get() {
            let r = input_ref;
            crate::utils::set_timeout_once(
                move || {
                    if let Some(el) = r.get() {
                        let el: web_sys::HtmlElement = el.into();
                        let _ = el.focus();
                    }
                },
                50,
            );
        } else {
            latest.with_value(Latest::stop);
            wait.set(Wait::None);
            query.set(String::new());
            results.set(Vec::new());
            sel.set(0);
            search_error.set(None);
            searched.set(false);
        }
    });

    // Debounced search. `dh` holds the pending `setTimeout` handle (0 = none)
    // so a new keystroke can cancel the previous debounce timer; without the
    // `on_cleanup` below (added alongside removing the `.forget()` on the
    // debounce closure), closing/unmounting the search overlay mid-debounce
    // left the timer running and its closure leaked, firing `do_search`
    // (and the `results`/`loading`/`search_error` signal writes inside it)
    // against a disposed component scope.
    let channel_store = crate::stores::channels::use_channel_store();
    let profile_cache = crate::stores::profile_cache::try_use_profile_cache();
    let zone_access = crate::stores::zone_access::use_zone_access();
    let local_hits = move |t: &Tab, q: &str| -> Vec<Hit> {
        let mut out = Vec::new();
        if matches!(t, Tab::All | Tab::Channels) {
            let zones = crate::stores::zones::load_zones();
            let reachable = reachable_zone_ids(
                &zones,
                &zone_access.cohorts.get_untracked(),
                zone_access.is_admin.get_untracked(),
            );
            channel_store.channels.with_untracked(|chans| {
                out.extend(section_hits(chans, &zones, &reachable, q));
                let posts = channel_store
                    .channel_messages
                    .with_untracked(crate::stores::channels::distinct_posts);
                out.extend(topic_hits(&posts, chans, &zones, &reachable, q));
            });
        }
        if matches!(t, Tab::All | Tab::Users) {
            if let Some(cache) = profile_cache {
                cache.entries.with_untracked(|e| {
                    cache
                        .successors
                        .with_untracked(|succ| out.extend(user_hits(e.values(), succ, q)))
                });
            }
        }
        out
    };
    let dh = RwSignal::new(0i32);
    let do_search = move || {
        let q = search_text(&query.get_untracked());
        let t = tab.get_untracked();
        latest.with_value(Latest::stop);
        wait.set(Wait::None);
        if q.trim().is_empty() {
            results.set(Vec::new());
            loading.set(false);
            search_error.set(None);
            return;
        }
        sel.set(0);
        search_error.set(None);
        // Sections, topics and members come from what this device already
        // holds (channel store, profile cache), so they are instant and list
        // above the message hits under "All".
        let local = local_hits(&t, &q);
        if !searches_messages(&t) {
            results.set(local);
            loading.set(false);
            return;
        }
        searched.set(true);
        loading.set(true);
        let relay = relay_handle.with_value(|r| r.clone());
        let member = auth.is_authenticated().get_untracked();
        let runs = latest.get_value();
        wasm_bindgen_futures::spawn_local(async move {
            let search = async move {
                // The search API responds with ids only, and the relay is the
                // text path: it holds every post and matches `content` as a
                // case-insensitive substring, for members and admins alike.
                // The encrypted zones this member holds keys for are searched
                // on this device; the relay hands over the posts found.
                let text = relay_text_search(&relay, &q, member);
                let encrypted = async {
                    match zone_store {
                        Some(store) => {
                            crate::utils::sealed_search::search(&relay, &store, &q, SEMANTIC_K)
                                .await
                                .map(Some)
                        }
                        None => Ok(None),
                    }
                };
                let both = futures_util::future::join(text, encrypted);
                let (text, encrypted) = or_say_slow(both, || {
                    results.set(local.clone());
                    loading.set(false);
                    wait.set(Wait::Slow);
                })
                .await;

                let mut out = local;
                let mut complete = text.complete;
                let mut seen: std::collections::HashSet<String> =
                    text.events.iter().map(|ev| ev.id.clone()).collect();
                out.extend(text.events.iter().map(|ev| Hit::Message {
                    event_id: ev.id.clone(),
                    content: ev.content.clone(),
                    author: ev.pubkey.clone(),
                    channel_id: channel_id_of(ev).unwrap_or_else(|| ev.id.clone()),
                }));
                match encrypted {
                    Ok(found) => {
                        let found = found.unwrap_or_else(Found::nothing);
                        complete &= found.complete;
                        for h in found.hits.into_iter().filter(|h| relevant(h.score)) {
                            if !seen.insert(h.event.id.clone()) {
                                continue;
                            }
                            out.push(Hit::SemanticMessage {
                                event_id: h.event.id.clone(),
                                id: channel_id_of(&h.event).unwrap_or_else(|| h.event.id.clone()),
                                content: h.event.content.clone(),
                                label: h.event.pubkey.clone(),
                                score: h.score,
                            });
                        }
                    }
                    Err(e) => {
                        let msg = format!("Encrypted-zone search failed: {e}");
                        web_sys::console::warn_1(&format!("[search] {msg}").into());
                        search_error.set(Some(msg));
                    }
                }
                results.set(out);
                loading.set(false);
                wait.set(if complete {
                    Wait::None
                } else {
                    Wait::Unanswered
                });
            };
            runs.run(search).await;
        });
    };
    // Holds the pending debounce `Closure` so re-triggering (every keystroke)
    // or unmounting drops the previous one instead of leaking it via
    // `.forget()` — a fast typist cancelling-and-rescheduling on every
    // keystroke would otherwise accumulate one leaked closure per keystroke.
    let debounce_closure: PendingDebounceClosure = StoredValue::new(None);
    on_cleanup(move || {
        if let Some(w) = web_sys::window() {
            let h = dh.get_untracked();
            if h != 0 {
                w.clear_timeout_with_handle(h);
            }
        }
        debounce_closure.set_value(None);
        latest.with_value(Latest::stop);
    });
    let trigger = move || {
        // Nothing is known about these words yet, whatever the search before
        // them still finds.
        latest.with_value(Latest::stop);
        wait.set(Wait::None);
        loading.set(!query.get_untracked().trim().is_empty());
        if let Some(w) = web_sys::window() {
            let p = dh.get_untracked();
            if p != 0 {
                w.clear_timeout_with_handle(p);
            }
        }
        let debounce = if semantic_mode.get_untracked() {
            SEMANTIC_DEBOUNCE_MS
        } else {
            DEBOUNCE_MS
        };
        if let Some(w) = web_sys::window() {
            let f = Closure::wrap(Box::new(move || {
                do_search();
            }) as Box<dyn FnMut()>);
            let h = w
                .set_timeout_with_callback_and_timeout_and_arguments_0(
                    f.as_ref().unchecked_ref(),
                    debounce,
                )
                .unwrap_or(0);
            dh.set(h);
            debounce_closure.set_value(Some(send_wrapper::SendWrapper::new(f)));
        }
    };
    let on_input = move |ev: leptos::ev::Event| {
        let t = ev.target().unwrap();
        let i: web_sys::HtmlInputElement = t.unchecked_into();
        query.set(i.value());
        trigger();
    };

    // Sealed per-zone search (encrypted zones): on open (at the first search
    // with a signing extension), load each sealed zone's verified index into
    // the search worker. Nothing is sent to a search server; the query is
    // embedded in the worker, on this device. A Memo, so the load is asked
    // for once per opening, not once per keystroke.
    // Tracks the key store's readiness too, so a panel opened before the
    // member's keys are read starts the load once they are.
    let wants_index =
        Memo::new(move |_| loads_index(is_open.get(), extension.get(), searched.get()));
    Effect::new(move |_| {
        retries.track();
        if !wants_index.get() {
            return;
        }
        let (Some(store), Some(signer)) = (zone_store, auth.get_signer()) else {
            sealed.set(IndexState::Idle);
            return;
        };
        let zones = crate::utils::sealed_search::sealed_zones();
        let searchable = !zones.is_empty() && !crate::utils::sealed_search::publishers().is_empty();
        let keys_ready = store.ready_for(auth.pubkey().get().as_deref());
        let holds_key = keys_ready && zones.iter().any(|z| store.latest_tracked(z).is_some());
        let ready_now = crate::utils::sealed_search::ready();
        sealed.set(crate::utils::sealed_search::state_on_open(
            searchable, keys_ready, holds_key, ready_now,
        ));
        if !searchable || !holds_key || sealed_in_flight.get_value() {
            return;
        }
        sealed_in_flight.set_value(true);
        wasm_bindgen_futures::spawn_local(async move {
            crate::utils::sealed_search::load_all(&store, &*signer).await;
            let _ = sealed_in_flight.try_set_value(false);
            let next = if crate::utils::sealed_search::ready() {
                IndexState::Ready
            } else {
                IndexState::Idle
            };
            let Some(prev) = sealed.try_get_untracked() else {
                return;
            };
            sealed.set(next);
            api_online.set(next == IndexState::Ready);
            if rerun_on_ready(
                prev,
                next,
                is_open.get_untracked(),
                &query.get_untracked(),
                &tab.get_untracked(),
            ) {
                do_search();
            }
        });
    });

    let failure = Memo::new(move |_| {
        failure_line(
            sealed.get(),
            searched.get(),
            &tab.get(),
            &readiness(),
            extension.get(),
        )
    });
    let retry_index = move |_| {
        retries.update(|n| *n += 1);
        // The button goes while the index loads: back to the search box.
        if let Some(el) = input_ref.get_untracked() {
            let _ = el.focus();
        }
    };

    let search_again = move |_| {
        do_search();
        // The button goes while it searches: back to the search box.
        if let Some(el) = input_ref.get_untracked() {
            let _ = el.focus();
        }
    };

    // Results open in the app (router), as notification rows do, never by a
    // full document load; Enter takes the same path as a click.
    let nav_result = move |idx: usize| {
        let r = results.get_untracked();
        if let Some(hit) = r.get(idx) {
            let me = me.get_untracked();
            save_recent(me.as_deref(), &query.get_untracked());
            recents.set(load_recents(me.as_deref()));
            let path = hit.path();
            is_open.set(false);
            navigate.with_value(|nav| nav(&path, NavigateOptions::default()));
        }
    };
    let on_keydown = move |ev: leptos::ev::KeyboardEvent| {
        let in_search_box = ev
            .target()
            .is_some_and(|t| t.dyn_ref::<web_sys::HtmlInputElement>().is_some());
        let Some(key) = panel_key(&ev.key(), in_search_box) else {
            return;
        };
        ev.prevent_default();
        let n = results.get_untracked().len();
        match key {
            PanelKey::Close => is_open.set(false),
            PanelKey::Next if n > 0 => sel.update(|i| *i = (*i + 1) % n),
            PanelKey::Previous if n > 0 => {
                sel.update(|i| *i = if *i == 0 { n - 1 } else { *i - 1 });
            }
            PanelKey::OpenSelected => nav_result(sel.get_untracked()),
            PanelKey::Next | PanelKey::Previous => {}
        }
    };
    let tab_click = move |t: Tab| {
        tab.set(t);
        // Drop the previous filter's rows at once (and any search still in
        // flight for it) rather than showing them until the new one lands.
        results.set(Vec::new());
        trigger();
    };
    let toggle_semantic = move |_| {
        semantic_mode.update(|v| *v = !*v);
        // Re-trigger search with current query
        if !query.get_untracked().trim().is_empty() {
            trigger();
        }
    };

    view! {
        <Show when=move || is_open.get()>
            <div class="search-overlay" on:click=move |_| is_open.set(false)>
                <div class="search-panel" on:click=|e| e.stop_propagation() on:keydown=on_keydown role="search" aria-label="Global search">
                    <div class="flex items-center gap-3 p-4 border-b border-gray-700/50">
                        <svg class="w-5 h-5 text-gray-400 flex-shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
                        <input node_ref=input_ref type="text" class="flex-1 bg-transparent text-white placeholder-gray-500 focus:outline-none text-sm" placeholder="Search sections, messages, users..." prop:value=move || query.get() on:input=on_input aria-label="Search query" autocomplete="off" />
                        // Semantic toggle pill
                        <button
                            on:click=toggle_semantic
                            class=move || if semantic_mode.get() {
                                "px-2.5 py-1 rounded-full text-xs font-medium bg-amber-500/20 text-amber-400 border border-amber-500/30 transition-colors"
                            } else {
                                "px-2.5 py-1 rounded-full text-xs font-medium text-gray-500 hover:text-gray-300 border border-gray-700 hover:border-gray-600 transition-colors"
                            }
                            title="Toggle semantic search (RuVector)"
                        >
                            "Semantic"
                        </button>
                        <kbd class="hidden sm:inline-flex text-xs text-gray-500 bg-gray-800 px-2 py-1 rounded border border-gray-700">"ESC"</kbd>
                    </div>
                    <div class="flex items-center gap-1 px-4 pt-3 pb-2">
                        {TABS.iter().map(|t| { let t1 = t.clone(); let t2 = t.clone(); let l = t.label(); view! {
                            <button class=move || if tab.get() == t1 { "px-3 py-1 rounded-full text-xs font-medium bg-amber-500/20 text-amber-400 border border-amber-500/30" } else { "px-3 py-1 rounded-full text-xs font-medium text-gray-400 hover:text-white hover:bg-gray-800 border border-transparent transition-colors" } on:click=move |_| tab_click(t2.clone())>{l}</button>
                        }}).collect_view()}
                    </div>
                    <div class="max-h-80 overflow-y-auto px-2 pb-3">
                        <Show when=move || search_error.get().is_some()>
                            <div class="mx-1 mt-2 bg-red-500/10 border border-red-500/30 rounded-lg px-3 py-2 text-xs text-red-300" role="alert">
                                {move || search_error.get().unwrap_or_default()}
                            </div>
                        </Show>
                        <Show when=move || sealed_notice(sealed.get(), &tab.get(), &query.get())>
                            <div class="mx-1 mt-2 flex items-center gap-2 bg-amber-500/10 border border-amber-500/30 rounded-lg px-3 py-2 text-xs text-amber-300" role="status" aria-live="polite">
                                <span class="animate-pulse w-1.5 h-1.5 rounded-full bg-amber-400 flex-shrink-0"></span>
                                {move || preparing_notice(extension.get())}
                            </div>
                        </Show>
                        <Show when=move || wait.get() == Wait::Slow>
                            <div class="mx-1 mt-2 flex items-center gap-2 bg-amber-500/10 border border-amber-500/30 rounded-lg px-3 py-2 text-xs text-amber-300" role="status" aria-live="polite">
                                <span class="animate-pulse w-1.5 h-1.5 rounded-full bg-amber-400 flex-shrink-0"></span>
                                {Wait::Slow.line()}
                            </div>
                        </Show>
                        <Show when=move || wait.get().can_retry()>
                            <div class="mx-1 mt-2 bg-red-500/10 border border-red-500/30 rounded-lg px-3 py-2 text-xs text-red-300" role="alert">
                                {Wait::Unanswered.line()}
                                <button type="button" class="ml-2 underline hover:text-white" on:click=search_again>"Try again"</button>
                            </div>
                        </Show>
                        {move || failure.get().map(|why| view! {
                            <div class="mx-1 mt-2 bg-red-500/10 border border-red-500/30 rounded-lg px-3 py-2 text-xs text-red-300" role="alert">
                                {why}
                                {readiness().can_retry().then(|| view! {
                                    <button type="button" class="ml-2 underline hover:text-white" on:click=retry_index>"Try again"</button>
                                })}
                            </div>
                        })}
                        <Show when=move || loading.get()>
                            <div class="flex items-center justify-center py-8"><div class="animate-spin w-6 h-6 border-2 border-amber-400 border-t-transparent rounded-full"></div></div>
                        </Show>
                        <Show when=move || !loading.get() && !results.get().is_empty()>
                            <div class="space-y-1 mt-1">{move || { results.get().iter().enumerate().map(|(i, h)| {
                                let (il, ic) = h.icon(); let cls = format!("w-8 h-8 rounded-lg flex items-center justify-center text-xs font-bold {}", ic);
                                let ti = h.title(); let su = h.subtitle();
                                let score_badge = h.score();
                                let person = h.person().map(str::to_string);
                                view! { <div class="flex items-center gap-1"><button class=move || if sel.get() == i { "flex-1 min-w-0 flex items-center gap-3 px-3 py-2.5 rounded-lg bg-gray-800 text-left" } else { "flex-1 min-w-0 flex items-center gap-3 px-3 py-2.5 rounded-lg hover:bg-gray-800/50 text-left transition-colors" } on:click=move |_| nav_result(i) on:mouseenter=move |_| sel.set(i)>
                                    <div class=cls.clone()>{il}</div>
                                    <div class="flex-1 min-w-0">
                                        <div class="flex items-center gap-2">
                                            {score_badge.map(|s| view! {
                                                <span class="text-xs px-2 py-0.5 rounded-full bg-amber-500/20 text-amber-400 font-mono">
                                                    {format!("{:.0}%", s * 100.0)}
                                                </span>
                                            })}
                                            <p class="text-sm text-white truncate">{ti.clone()}</p>
                                        </div>
                                        <p class="text-xs text-gray-500 truncate">{su.clone()}</p>
                                    </div>
                                    <svg class="w-4 h-4 text-gray-600 flex-shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="9 18 15 12 9 6"/></svg>
                                </button>
                                {person.map(|pk| view! { <KeyGlyph pubkey=pk class="px-1" /> })}
                                </div> }
                            }).collect_view() }}</div>
                        </Show>
                        <Show when=move || shows_no_results(loading.get(), results.get().is_empty(), &query.get(), sealed_notice(sealed.get(), &tab.get(), &query.get()), failure.with(Option::is_some) || search_error.with(Option::is_some) || wait.get() != Wait::None)>
                            <p class="text-center text-gray-500 text-sm py-8">{move || format!("No results found for '{}'", query.get())}</p>
                        </Show>
                        <Show when=move || !loading.get() && query.get().trim().is_empty()>
                            <div class="px-2 py-4">
                                <Show when=move || !recents.get().is_empty()>
                                    <p class="text-xs text-gray-500 uppercase tracking-wider mb-2 px-1">"Recent"</p>
                                    {move || recents.get().iter().map(|rs| { let q1 = rs.query.clone(); let q2 = rs.query.clone(); view! {
                                        <button class="w-full flex items-center gap-2 px-3 py-2 rounded-lg hover:bg-gray-800/50 text-left transition-colors" on:click=move |_| { query.set(q1.clone()); trigger(); }>
                                            <svg class="w-4 h-4 text-gray-600" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="1 4 1 10 7 10"/><path d="M3.51 15a9 9 0 102.13-9.36L1 10"/></svg>
                                            <span class="text-sm text-gray-400">{q2.clone()}</span>
                                        </button>
                                    }}).collect_view()}
                                </Show>
                                <Show when=move || recents.get().is_empty()>
                                    <p class="text-center text-gray-500 text-sm py-4">"Type to search..."</p>
                                </Show>
                            </div>
                        </Show>
                    </div>
                    <div class="border-t border-gray-700/50 px-4 py-2.5 flex items-center justify-between text-xs text-gray-600">
                        <div class="flex items-center gap-3">
                            <span class="flex items-center gap-1"><kbd class="px-1.5 py-0.5 bg-gray-800 rounded border border-gray-700">{"\u{2191}\u{2193}"}</kbd>" navigate"</span>
                            <span class="flex items-center gap-1"><kbd class="px-1.5 py-0.5 bg-gray-800 rounded border border-gray-700">{"\u{21B5}"}</kbd>" select"</span>
                        </div>
                        <div class="flex items-center gap-3">
                            // Search API status indicator
                            {move || if semantic_mode.get() {
                                if api_online.get() {
                                    view! { <span class="flex items-center gap-1 text-green-600"><span class="w-1.5 h-1.5 rounded-full bg-green-500"></span>"encrypted zones (on device)"</span> }.into_any()
                                } else {
                                    view! { <span class="flex items-center gap-1 text-yellow-600"><span class="w-1.5 h-1.5 rounded-full bg-yellow-500"></span>"text only"</span> }.into_any()
                                }
                            } else {
                                view! { <span></span> }.into_any()
                            }}
                            <span class="flex items-center gap-1"><kbd class="px-1.5 py-0.5 bg-gray-800 rounded border border-gray-700">"esc"</kbd>" close"</span>
                        </div>
                    </div>
                </div>
            </div>
        </Show>
    }
}

/// Extract the containing channel id from a kind-42 message event (`e` tag).
fn channel_id_of(ev: &nostr_bbs_core::NostrEvent) -> Option<String> {
    ev.tags
        .iter()
        .find(|t| t.len() >= 2 && t[0] == "e")
        .map(|t| t[1].clone())
}

/// How many kind-42 events one NIP-50 text query asks the relay for.
const RELAY_TEXT_LIMIT: u64 = 50;

/// NIP-50 text search over kind-42 messages on the relay, newest first. Not
/// `complete` when the relay did not answer in time: "nothing found" is then
/// not what it said.
async fn relay_text_search(relay: &RelayConnection, query: &str, member: bool) -> Stored {
    let q = query.trim();
    let filter = Filter {
        kinds: Some(vec![42]),
        search: Some(q.to_string()),
        limit: Some(RELAY_TEXT_LIMIT),
        ..Default::default()
    };
    let mut found = stored_events(relay, vec![filter], member, LOOKUP_DEADLINE_MS).await;
    // Zone-encrypted posts (ADR-2016) are never search results: the relay
    // matched their ciphertext, which is meaningless to the reader.
    found.events.retain(|ev| {
        ev.kind == 42 && !ev.content.trim().is_empty() && !crate::zone_crypto::has_zk_tag(&ev.tags)
    });
    found
        .events
        .sort_by_key(|ev| std::cmp::Reverse(ev.created_at));
    found
}

/// What is searched for, and kept as a recent search, for `typed`: the relay
/// reads the query, so a pasted attachment link goes by its file name.
fn search_text(typed: &str) -> String {
    crate::utils::sealed_attachment::name_sealed_links(typed)
}

fn load_recents(owner: Option<&str>) -> Vec<Recent> {
    Area::Local.remove(RECENT_KEY);
    Area::Local
        .get_json::<String>(&recent_key(owner))
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_recent(owner: Option<&str>, q: &str) {
    let q = search_text(q);
    if q.trim().is_empty() {
        return;
    }
    let mut r = load_recents(owner);
    r.retain(|x| x.query != q);
    r.insert(
        0,
        Recent {
            query: q.to_string(),
        },
    );
    r.truncate(MAX_RECENT);
    if let Ok(j) = serde_json::to_string(&r) {
        Area::Local.set_json(&recent_key(owner), &j);
    }
}

#[cfg(test)]
mod tests {

    // ── UTF-8 truncation (WASM-abort regression) ────────────────────────────

    #[test]
    fn recent_searches_are_the_account_s_that_made_them() {
        use crate::utils::web_storage::Area;
        Area::Local.set_json(super::RECENT_KEY, "[{\"query\":\"before\"}]");
        assert!(super::load_recents(Some("aa")).is_empty());
        assert_eq!(Area::Local.get(super::RECENT_KEY), None);
        super::save_recent(Some("aa"), "first");
        assert_eq!(super::load_recents(Some("aa"))[0].query, "first");
        assert!(super::load_recents(Some("bb")).is_empty());
        assert!(super::load_recents(None).is_empty());
    }

    #[test]
    fn a_pasted_attachment_key_is_not_searched_for() {
        for link in crate::utils::sealed_attachment::test_links("a.epub") {
            assert_eq!(super::search_text(&link), "[a.epub]");
        }
    }

    #[test]
    fn a_results_title_never_shows_an_attachments_key() {
        for content in crate::utils::sealed_attachment::test_links("a.epub") {
            let hits = [
                super::Hit::Message {
                    event_id: String::new(),
                    content: content.clone(),
                    author: String::new(),
                    channel_id: String::new(),
                },
                super::Hit::SemanticMessage {
                    event_id: String::new(),
                    id: String::new(),
                    content,
                    label: String::new(),
                    score: 1.0,
                },
            ];
            for hit in hits {
                assert_eq!(hit.title(), "[a.epub]");
            }
        }
    }

    #[test]
    fn ellipsise_does_not_panic_on_a_multibyte_boundary() {
        // The regression: `&content[..77]` after `content.len() > 80`. `len()`
        // is bytes, so a codepoint straddling byte 77 panicked — and a panic in
        // WASM aborts the whole module. Every one of these strings puts a
        // multi-byte character at or across the old cut point.
        for s in [
            "a".repeat(76) + "\u{1F600}\u{1F600}\u{1F600}",
            "\u{1F600}".repeat(40),
            "e\u{0301}".repeat(60),
            "\u{4F60}\u{597D}".repeat(50),
            "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}".repeat(10),
        ] {
            let out = ellipsise(&s, 80);
            assert!(out.chars().count() <= 80);
        }
    }

    #[test]
    fn ellipsise_leaves_short_text_alone() {
        assert_eq!(ellipsise("hello", 80), "hello");
        // Counted in CHARS: 40 emoji are 160 bytes but only 40 characters, so
        // this must NOT be truncated at a byte-based threshold of 80.
        let forty = "\u{1F600}".repeat(40);
        assert_eq!(ellipsise(&forty, 80), forty);
    }

    #[test]
    fn ellipsise_marks_truncation_and_respects_the_budget() {
        let long = "a".repeat(200);
        let out = ellipsise(&long, 80);
        assert!(out.ends_with("..."));
        assert_eq!(out.chars().count(), 80);
    }
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn message_hits_link_with_their_channel_hint() {
        // As notifications do: in an encrypted zone the jump page resolves
        // the post from its channel, not from the relay by id.
        let m = Hit::Message {
            event_id: "e1".into(),
            content: String::new(),
            author: String::new(),
            channel_id: "chan".into(),
        };
        assert_eq!(m.path(), "/go/e1?c=chan");
        let sm = Hit::SemanticMessage {
            event_id: "e2".into(),
            id: "chan".into(),
            content: String::new(),
            label: String::new(),
            score: 0.5,
        };
        assert_eq!(sm.path(), "/go/e2?c=chan");
        let unknown = Hit::Message {
            event_id: "e3".into(),
            content: String::new(),
            author: String::new(),
            channel_id: String::new(),
        };
        assert_eq!(unknown.path(), "/go/e3");
    }

    #[test]
    fn every_hit_path_is_app_relative_for_the_router() {
        // The router is mounted at `FORUM_BASE`, so a path handed to
        // `use_navigate` must not carry the base itself (or it doubles up).
        let hits = [
            Hit::Section {
                name: String::new(),
                desc: String::new(),
                path: "/welcome/s0123456789ab".into(),
            },
            Hit::User {
                pubkey: "ab".into(),
                nickname: None,
            },
        ];
        assert_eq!(hits[0].path(), "/welcome/s0123456789ab");
        assert_eq!(hits[1].path(), "/profile/ab");
        for h in &hits {
            assert!(h.path().starts_with('/'), "{}", h.path());
            assert!(!h.path().starts_with("/community/"), "{}", h.path());
        }
    }

    // ── Encrypted-zone index readiness ──────────────────────────────────────

    #[test]
    fn the_notice_shows_only_for_a_pending_message_search() {
        let l = IndexState::Loading;
        assert!(sealed_notice(l, &Tab::All, "Glastonbury"));
        assert!(sealed_notice(l, &Tab::Messages, "Glastonbury"));
        assert!(
            !sealed_notice(l, &Tab::Channels, "Glastonbury"),
            "no messages searched"
        );
        assert!(!sealed_notice(l, &Tab::Users, "Glastonbury"));
        assert!(!sealed_notice(l, &Tab::All, "  "), "no query yet");
        assert!(!sealed_notice(IndexState::Idle, &Tab::All, "Glastonbury"));
        assert!(!sealed_notice(IndexState::Ready, &Tab::All, "Glastonbury"));
    }

    #[test]
    fn an_extension_session_loads_the_index_at_the_first_search() {
        assert!(!loads_index(true, true, false), "opening asks for nothing");
        assert!(loads_index(true, true, true));
        assert!(loads_index(true, false, false), "a held key loads on open");
        assert!(!loads_index(false, true, true), "panel closed");
    }

    #[test]
    fn enter_on_a_button_of_the_search_panel_is_the_button_s() {
        assert_eq!(panel_key("Enter", true), Some(PanelKey::OpenSelected));
        for key in ["Enter", " "] {
            assert_eq!(panel_key(key, false), None, "{key:?} on Try again");
        }
        for in_box in [true, false] {
            assert_eq!(panel_key("Escape", in_box), Some(PanelKey::Close));
            assert_eq!(panel_key("ArrowDown", in_box), Some(PanelKey::Next));
            assert_eq!(panel_key("ArrowUp", in_box), Some(PanelKey::Previous));
        }
    }

    #[test]
    fn a_failed_index_says_so_and_not_that_nothing_was_found() {
        use crate::utils::sealed_search::Unavailable;
        let failed = Readiness::Unavailable(Unavailable::Failed("HTTP 500".into()));
        let part = Readiness::Partial("HTTP 500".into());
        let (idle, ready, loading) = (IndexState::Idle, IndexState::Ready, IndexState::Loading);
        let line = |sealed, searched, tab: &Tab, r| failure_line(sealed, searched, tab, r, true);
        let all = line(idle, true, &Tab::All, &failed).unwrap();
        assert!(all.starts_with("Encrypted zones could not"), "{all}");
        let some = line(ready, true, &Tab::Messages, &part).unwrap();
        assert!(some.starts_with("Some encrypted zones"), "{some}");
        assert_eq!(line(loading, true, &Tab::All, &failed), None, "trying");
        assert_eq!(line(idle, false, &Tab::All, &failed), None, "no search yet");
        assert_eq!(line(idle, true, &Tab::Users, &failed), None);
        assert_eq!(line(ready, true, &Tab::All, &Readiness::Ready), None);
        assert!(!shows_no_results(false, true, "x", false, true));
    }

    #[test]
    fn the_query_reruns_once_the_index_becomes_ready() {
        let (l, r, i) = (IndexState::Loading, IndexState::Ready, IndexState::Idle);
        assert!(rerun_on_ready(l, r, true, "Glastonbury", &Tab::All));
        assert!(rerun_on_ready(l, r, true, "Glastonbury", &Tab::Messages));
        assert!(
            !rerun_on_ready(l, i, true, "Glastonbury", &Tab::All),
            "nothing loaded"
        );
        assert!(
            !rerun_on_ready(r, r, true, "Glastonbury", &Tab::All),
            "a refresh, not a load"
        );
        assert!(
            !rerun_on_ready(l, r, false, "Glastonbury", &Tab::All),
            "panel closed"
        );
        assert!(!rerun_on_ready(l, r, true, "", &Tab::All), "no query");
        assert!(!rerun_on_ready(l, r, true, "Glastonbury", &Tab::Users));
    }

    #[test]
    fn no_results_waits_for_encrypted_zones() {
        assert!(shows_no_results(false, true, "x", false, false));
        assert!(
            !shows_no_results(false, true, "x", true, false),
            "notice says more"
        );
        assert!(
            !shows_no_results(true, true, "x", false, false),
            "still searching"
        );
        assert!(!shows_no_results(false, false, "x", false, false));
        assert!(!shows_no_results(false, true, " ", false, false));
    }

    // Pure tests only: the overlay itself is Leptos/wasm, but the wire contract
    // it depends on is pure, so it is pinned here on the host target.

    #[test]
    fn relay_text_filter_serialises_the_nip50_search_key() {
        // The relay-worker reads `search` (relay_do/filter.rs); a differently
        // spelled key would be silently ignored and the REQ would return the
        // newest 50 kind-42 events regardless of the query.
        let f = Filter {
            kinds: Some(vec![42]),
            search: Some("Glastonbury".to_string()),
            limit: Some(RELAY_TEXT_LIMIT),
            ..Default::default()
        };
        let json = serde_json::to_string(&f).unwrap();
        assert!(json.contains(r#""search":"Glastonbury""#), "was {json}");
        assert!(json.contains(r#""kinds":[42]"#), "was {json}");
        assert!(json.contains(r#""limit":50"#), "was {json}");
        // Absent by default, so existing filters are byte-identical.
        let plain = serde_json::to_string(&Filter::default()).unwrap();
        assert!(!plain.contains("search"), "was {plain}");
    }

    // ── Section, topic and member matching ──────────────────────────────────

    fn zones() -> Vec<crate::stores::zones::Zone> {
        serde_json::from_str(
            r#"[
                {"id":"zone1","slug":"welcome","display_name":"Welcome","visibility":"public"},
                {"id":"zone3","slug":"family","display_name":"Family",
                 "visibility":"locked","required_cohorts":["family"]}
            ]"#,
        )
        .expect("zone config parses")
    }

    fn channel(id: &str, name: &str, section: &str) -> crate::stores::channels::ChannelMeta {
        crate::stores::channels::ChannelMeta {
            id: id.into(),
            name: name.into(),
            description: format!("about {name}"),
            section: section.into(),
            section_tag: section.into(),
            picture: String::new(),
            created_at: 0,
        }
    }

    fn root(id: &str, channel: &str, content: &str, at: u64) -> nostr_bbs_core::NostrEvent {
        nostr_bbs_core::NostrEvent {
            id: id.into(),
            pubkey: "f".repeat(64),
            created_at: at,
            kind: 42,
            tags: vec![vec![
                "e".into(),
                channel.into(),
                String::new(),
                "root".into(),
            ]],
            content: content.into(),
            sig: String::new(),
        }
    }

    #[test]
    fn reachable_zones_follow_the_forums_page_rule() {
        let z = zones();
        assert_eq!(reachable_zone_ids(&z, &[], false), ["zone1"]);
        assert_eq!(
            reachable_zone_ids(&z, &["family".into()], false),
            ["zone1", "zone3"]
        );
        assert_eq!(reachable_zone_ids(&z, &[], true), ["zone1", "zone3"]);
    }

    #[test]
    fn sections_match_by_name_case_insensitively_within_reach() {
        let z = zones();
        let a = "a".repeat(64);
        let chans = vec![
            channel(&a, "Rants", "zone1-rants"),
            channel(&"b".repeat(64), "General", "zone1"),
            channel(&"c".repeat(64), "Family rants", "zone3"),
        ];
        let reach = reachable_zone_ids(&z, &[], false);
        let hits = section_hits(&chans, &z, &reach, "rant");
        assert_eq!(hits.len(), 1, "the locked zone's section is out of reach");
        match &hits[0] {
            Hit::Section { name, path, .. } => {
                assert_eq!(name, "Rants");
                assert_eq!(
                    path,
                    &crate::utils::section_url::section_path("welcome", &a)
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(section_hits(&chans, &z, &reach, "GENERAL").len(), 1);
        assert!(section_hits(&chans, &z, &reach, "photos").is_empty());
        let all = reachable_zone_ids(&z, &[], true);
        assert_eq!(section_hits(&chans, &z, &all, "rants").len(), 2);
    }

    #[test]
    fn topics_match_by_title_and_open_their_canonical_url() {
        let z = zones();
        let a = "a".repeat(64);
        let chans = vec![channel(&a, "Rants", "zone1-rants")];
        let reach = reachable_zone_ids(&z, &[], false);
        let r1 = "1".repeat(64);
        let mut reply = root(&"2".repeat(64), &a, "Support this, Glastonbury too", 3);
        reply
            .tags
            .push(vec!["e".into(), r1.clone(), String::new(), "reply".into()]);
        let posts = vec![
            (
                Some(a.clone()),
                root(&r1, &a, "Glastonbury tickets\nbody", 2),
            ),
            (Some(a.clone()), reply),
            (
                Some(a.clone()),
                root(
                    &"3".repeat(64),
                    &a,
                    crate::zone_crypto::PLACEHOLDER_MISSING_KEY,
                    4,
                ),
            ),
        ];
        let hits = topic_hits(&posts, &chans, &z, &reach, "glastonbury");
        assert_eq!(hits.len(), 1, "replies are not topics: {hits:?}");
        match &hits[0] {
            Hit::Topic {
                title,
                section,
                path,
            } => {
                assert_eq!(title, "Glastonbury tickets");
                assert_eq!(section, "Rants");
                assert_eq!(
                    path,
                    &crate::utils::section_url::topic_path("welcome", &a, &r1)
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(
            topic_hits(&posts, &chans, &z, &reach, "encrypted").is_empty(),
            "a locked placeholder is not a title"
        );
    }

    #[test]
    fn members_match_display_name_or_name() {
        use crate::stores::profile_cache::ProfileEntry;
        let entry = |pk: &str, display: Option<&str>, name: Option<&str>| ProfileEntry {
            pubkey: pk.into(),
            display_name: display.map(Into::into),
            name: name.map(Into::into),
            ..Default::default()
        };
        let people = [
            entry("p1", Some("RedDread"), None),
            entry("p2", None, Some("technologikal")),
            entry("p3", Some("Beema"), Some("beema")),
            entry("p4", None, None),
        ];
        let none = HashMap::new();
        let pk = |hits: Vec<Hit>| -> Vec<String> {
            hits.into_iter()
                .filter_map(|h| match h {
                    Hit::User { pubkey, .. } => Some(pubkey),
                    _ => None,
                })
                .collect()
        };
        assert_eq!(pk(user_hits(people.iter(), &none, "red")), ["p1"]);
        assert_eq!(pk(user_hits(people.iter(), &none, "TECHNO")), ["p2"]);
        assert_eq!(
            pk(user_hits(people.iter(), &none, "beema")),
            ["p3"],
            "matched once"
        );
        assert!(user_hits(people.iter(), &none, "nobody").is_empty());
        assert!(user_hits(people.iter(), &none, " ").is_empty());
    }

    #[test]
    fn a_replaced_key_is_not_listed_beside_its_successor() {
        use crate::stores::profile_cache::ProfileEntry;
        let named = |pk: &str| ProfileEntry {
            pubkey: pk.into(),
            display_name: Some("RedDread".into()),
            ..Default::default()
        };
        let people = [named("old"), named("new")];
        let successors = HashMap::from([("old".to_string(), "new".to_string())]);
        let hits = user_hits(people.iter(), &successors, "red");
        assert_eq!(hits.len(), 1);
        assert!(matches!(&hits[0], Hit::User { pubkey, .. } if pubkey == "new"));
    }

    #[test]
    fn low_scoring_semantic_rows_are_dropped() {
        // Seen on the live index: real matches 82-100 %, nonsense 68-70 %.
        assert!(relevant(0.82));
        assert!(relevant(1.0));
        assert!(!relevant(0.70));
        assert!(!relevant(0.68));
    }
}
