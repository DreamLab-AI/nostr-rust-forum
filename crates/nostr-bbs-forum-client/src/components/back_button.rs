//! Header Back control and the scroll memory behind it.
//!
//! The installed phone app has no browser back button. [`BackButton`] goes
//! back in history when the previous entry is a page of this forum (read from
//! the Navigation API, which knows about replaced entries and reloads), and
//! otherwise goes up one level of the hierarchy (see
//! [`crate::utils::back_nav`]). Where the Navigation API is missing it always
//! goes up: guessing from `history.length` could step out of the app.
//!
//! [`provide_scroll_memory`] keeps each list page's scroll position for the
//! session and puts it back when the member returns to that page, by Back,
//! by the system back gesture or by going up. The browser's own restoration
//! runs before a list has rendered, so on its own it can land short of (or
//! at the top of) where the member was.
//!
//! A topic is read in numbered pages (`?page=N`), each its own history
//! entry, so each page of a topic keeps its own position ([`scroll_key`]).

use std::collections::HashMap;

use leptos::prelude::*;
use leptos_router::hooks::{use_location, use_navigate};
use leptos_router::NavigateOptions;
use wasm_bindgen::{JsCast, JsValue};

use crate::app::{base_href, current_app_path};
use crate::auth::use_auth;
use crate::stores::zone_access::use_zone_access;
use crate::stores::zones::{load_zones, resolve_zone_param};
use crate::utils::back_nav::{is_in_app_entry, is_up_link, restores_scroll, ForumRoute, FORUMS};

/// How long a restore to a numbered topic page waits for that page to
/// paint: the page request's own answer timeout.
const THREAD_PAGE_WAIT_MS: i32 = crate::topics::TOPIC_PAGE_TIMEOUT_MS;

/// The thread container's `data-topic-page` and `data-page`, if a thread is
/// shown.
fn thread_page_attrs() -> (Option<String>, Option<String>) {
    let el = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.get_element_by_id("thread-page"));
    match el {
        Some(el) => (
            el.get_attribute("data-topic-page"),
            el.get_attribute("data-page"),
        ),
        None => (None, None),
    }
}

/// Whether a restore may start. Anything but a numbered topic page
/// (`want_page`) at once. A topic page once the thread shows that page
/// painted (`state` "ready" with `shown` the same page number: the page
/// left may still be on screen, ready, for a moment), or failed, or after
/// [`THREAD_PAGE_WAIT_MS`] (`waited_ms`).
fn restore_may_start(
    want_page: Option<u32>,
    state: Option<&str>,
    shown: Option<&str>,
    waited_ms: i32,
) -> bool {
    let Some(want) = want_page else {
        return true;
    };
    waited_ms >= THREAD_PAGE_WAIT_MS
        || state == Some("failed")
        || (state == Some("ready") && shown.and_then(|p| p.parse::<u32>().ok()) == Some(want))
}

/// The part of a base-relative app path before its query or fragment.
fn path_part(target: &str) -> &str {
    let end = target.find(['?', '#']).unwrap_or(target.len());
    &target[..end]
}

/// The value of query parameter `name` in `target` (an app path that may
/// carry a query and a fragment).
fn query_value<'a>(target: &'a str, name: &str) -> Option<&'a str> {
    let query = target.split('#').next()?.split_once('?')?.1;
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
}

/// `path` with the router's `search` (with or without its leading `?`).
fn with_query(path: &str, search: &str) -> String {
    let search = search.trim_start_matches('?');
    if search.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{search}")
    }
}

/// The page number a topic address names (`?page=N`, at least 1).
fn topic_page(target: &str) -> Option<u32> {
    if !matches!(ForumRoute::parse(target), ForumRoute::Topic { .. }) {
        return None;
    }
    query_value(target, "page")?
        .parse::<u32>()
        .ok()
        .map(|p| p.max(1))
}

/// The key a page's scroll position is kept under: its path, and for a
/// numbered page of a topic `?page=N` too, so the pages of one topic do not
/// share one position. Any other query and the fragment are ignored.
pub(crate) fn scroll_key(target: &str) -> String {
    let path = path_part(target);
    match topic_page(target) {
        Some(page) => format!("{path}?page={page}"),
        None => path.to_string(),
    }
}

/// Whether returning to `target` puts its saved position back: list pages
/// (client-core's rule), and a numbered page of a topic. A link to a post
/// (`focus`) is left to the thread page, which scrolls to that post.
fn restores(target: &str) -> bool {
    restores_scroll(target)
        || (topic_page(target).is_some() && query_value(target, "focus").is_none_or(str::is_empty))
}

/// How long a restore keeps trying, in 50 ms steps (content arrives late).
const RESTORE_ATTEMPTS: u32 = 40;
const RESTORE_STEP_MS: i32 = 50;
/// Steps the restored position must hold, with the page tall enough, before
/// the restore stops re-asserting it (the outgoing page can still be in the
/// DOM for a moment after the route changes).
const RESTORE_HOLD_STEPS: u32 = 3;

#[derive(Default)]
struct ScrollState {
    /// Last known window scroll offset per app path, this session.
    positions: HashMap<String, f64>,
    /// The app path the window is showing.
    current: String,
    /// The page being returned to (by a popstate, or by Back going up), whose
    /// saved position is put back when the route reaches it.
    returning_to: Option<String>,
    /// Between leaving a page and the route reaching the next one, scroll
    /// events belong to neither (the DOM swap clamps the offset before the
    /// route change is seen here), so they are not recorded.
    frozen: bool,
    /// A restore is in progress; scroll events are not recorded meanwhile
    /// (content growing under it would overwrite the target).
    restoring: bool,
    /// Bumped to cancel a restore in progress.
    generation: u32,
}

/// Per-session scroll positions of list pages, provided by the layout.
#[derive(Clone, Copy)]
pub struct ScrollMemory {
    state: StoredValue<ScrollState>,
}

impl ScrollState {
    /// The current page's address was replaced in place, `from` → `to` (an
    /// old-form section or topic URL made canonical; both paths without a
    /// query): keep one entry per page, under `to`, and let a restore
    /// already under way carry on there. Every page of a topic moves.
    fn rename(&mut self, from: &str, to: &str) {
        if from == to {
            return;
        }
        let moved = |key: &str| -> Option<String> {
            (path_part(key) == from).then(|| format!("{to}{}", &key[from.len()..]))
        };
        let keys: Vec<String> = self
            .positions
            .keys()
            .filter(|k| path_part(k) == from)
            .cloned()
            .collect();
        for key in keys {
            if let (Some(y), Some(new_key)) = (self.positions.remove(&key), moved(&key)) {
                self.positions.entry(new_key).or_insert(y);
            }
        }
        if let Some(target) = self.returning_to.as_deref().and_then(moved) {
            self.returning_to = Some(target);
        }
        if let Some(current) = moved(&self.current) {
            self.current = current.clone();
            if self.restoring {
                // The route reaching `to` is the same page, not a fresh visit.
                self.returning_to = Some(current);
            }
        }
    }
}

impl ScrollState {
    /// History traversal to `path`, with the window at `y`. When the route
    /// has already reached `path`, `y` is still the outgoing page's offset,
    /// so it is not saved under `path`, and `path`'s saved offset is
    /// returned to restore now. Otherwise the outgoing page's offset is kept
    /// and the restore waits for the route, as for Back going up.
    fn popped(&mut self, path: &str, y: Option<f64>) -> Option<f64> {
        if self.current == path {
            self.returning_to = None;
            return self.positions.get(path).copied();
        }
        if !self.frozen && !self.restoring {
            if let Some(y) = y {
                self.positions.insert(self.current.clone(), y);
            }
        }
        self.frozen = true;
        self.returning_to = Some(path.to_string());
        None
    }
}

fn scroll_y() -> Option<f64> {
    web_sys::window().and_then(|w| w.scroll_y().ok())
}

impl ScrollMemory {
    /// The member is leaving the current page: keep its offset as it is now,
    /// before the next page replaces it, and stop recording until the route
    /// reaches the next page.
    fn leave(self) {
        let y = scroll_y();
        self.state.update_value(|s| {
            if !s.frozen && !s.restoring {
                if let Some(y) = y {
                    let current = s.current.clone();
                    s.positions.insert(current, y);
                }
            }
            s.frozen = true;
        });
    }

    /// The page's address is about to be replaced in place, `from` → `to`
    /// (both base-relative paths); see [`crate::utils::section_url`].
    pub fn rename(self, from: &str, to: &str) {
        self.state.update_value(|s| s.rename(from, to));
    }

    /// History traversal (Back, the back gesture) to `address` (an app path
    /// with its query). The router's own popstate listener was registered
    /// first, and the route effect it triggers runs as soon as that listener
    /// returns, so this usually runs after the route has already reached
    /// it; see [`ScrollState::popped`].
    fn popped(self, address: String) {
        let y = scroll_y();
        let key = scroll_key(&address);
        let target = self.state.try_update_value(|s| s.popped(&key, y)).flatten();
        if let Some(y) = target.filter(|_| restores(&address)) {
            self.restore(y, topic_page(&address));
        }
    }

    /// Restore `path`'s saved position when the route reaches it.
    fn expect_return(self, path: String) {
        self.state.update_value(|s| s.returning_to = Some(path));
    }

    fn cancel_restore(self) {
        self.state.update_value(|s| {
            if s.restoring {
                s.restoring = false;
                s.generation = s.generation.wrapping_add(1);
            }
        });
    }

    /// Restore offset `y`. For a numbered topic page (`topic_page`), first
    /// wait for that page to paint: until then the thread shows a
    /// fixed-height placeholder, and the offset may not exist yet.
    fn restore(self, y: f64, topic_page: Option<u32>) {
        let Some(generation) = self.state.try_update_value(|s| {
            s.restoring = true;
            s.generation = s.generation.wrapping_add(1);
            s.generation
        }) else {
            return;
        };
        self.await_thread_page(generation, y, topic_page, 0);
    }

    /// Wait (in restore steps) until the thread shows page `topic_page`
    /// painted, or failed, or [`THREAD_PAGE_WAIT_MS`] has passed; then
    /// restore. Cancelled like any restore.
    fn await_thread_page(self, generation: u32, y: f64, topic_page: Option<u32>, waited_ms: i32) {
        let (state, shown) = thread_page_attrs();
        if restore_may_start(topic_page, state.as_deref(), shown.as_deref(), waited_ms) {
            self.restore_step(generation, y, 0, 0);
            return;
        }
        crate::utils::set_timeout_once(
            move || {
                if self.state.try_with_value(|s| s.generation) == Some(generation) {
                    self.await_thread_page(generation, y, topic_page, waited_ms + RESTORE_STEP_MS);
                }
            },
            RESTORE_STEP_MS,
        );
    }

    /// Put the window at `y` once the page is tall enough to hold it, and
    /// keep it there until it has held for a few steps; at the deadline, go
    /// as far as the page allows.
    fn restore_step(self, generation: u32, y: f64, attempt: u32, held: u32) {
        let delay = if attempt == 0 { 0 } else { RESTORE_STEP_MS };
        crate::utils::set_timeout_once(
            move || {
                if self.state.try_with_value(|s| s.generation) != Some(generation) {
                    return;
                }
                let Some(window) = web_sys::window() else {
                    return;
                };
                let max = max_scroll(&window);
                let last = attempt >= RESTORE_ATTEMPTS;
                let mut held = held;
                if max + 1.0 >= y || last {
                    let target = y.min(max.max(0.0));
                    let now = window.scroll_y().unwrap_or(0.0);
                    if (now - target).abs() > 1.0 {
                        window.scroll_to_with_x_and_y(0.0, target);
                        held = 0;
                    } else {
                        held += 1;
                    }
                    if held >= RESTORE_HOLD_STEPS || last {
                        self.state.try_update_value(|s| {
                            if s.generation == generation {
                                s.restoring = false;
                                let current = s.current.clone();
                                s.positions.insert(current, target);
                            }
                        });
                        return;
                    }
                }
                self.restore_step(generation, y, attempt + 1, held);
            },
            delay,
        );
    }
}

fn max_scroll(window: &web_sys::Window) -> f64 {
    let height = window
        .document()
        .and_then(|d| d.document_element())
        .map(|el| el.scroll_height() as f64)
        .unwrap_or(0.0);
    let viewport = window
        .inner_height()
        .ok()
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    height - viewport
}

/// Install the scroll memory. Call once, inside the router (it reads the
/// location).
pub fn provide_scroll_memory() -> ScrollMemory {
    let location = use_location();
    let address = move || {
        with_query(
            &current_app_path(&location.pathname.get()),
            &location.search.get(),
        )
    };
    let memory = ScrollMemory {
        state: StoredValue::new(ScrollState {
            current: scroll_key(&untrack(address)),
            ..Default::default()
        }),
    };
    provide_context(memory);

    // The browser's own restoration stays on (`scrollRestoration = auto`):
    // it runs before the new page has its content, so it can fall short, and
    // the restore below re-asserts the saved offset until it holds; but it
    // still covers reloads, and a page whose runtime has stopped.

    let on_scroll = window_event_listener(leptos::ev::scroll, move |_| {
        let Some(y) = scroll_y() else {
            return;
        };
        memory.state.update_value(|s| {
            if !s.restoring && !s.frozen {
                let current = s.current.clone();
                s.positions.insert(current, y);
            }
        });
    });
    // The router updates the location from its own popstate listener, but
    // the DOM is still the outgoing page here: take its offset now.
    let on_pop = window_event_listener(leptos::ev::popstate, move |_| {
        let Some(location) = web_sys::window().map(|w| w.location()) else {
            return;
        };
        if let Ok(pathname) = location.pathname() {
            let search = location.search().unwrap_or_default();
            memory.popped(with_query(&current_app_path(&pathname), &search));
        }
    });
    // An in-app link click: capture phase, so it runs before the router's
    // own (bubbling) click handler swaps the page.
    if let Some(window) = web_sys::window() {
        gloo::events::EventListener::new_with_options(
            &window,
            "click",
            gloo::events::EventListenerOptions::run_in_capture_phase(),
            move |ev| {
                let link = ev
                    .target()
                    .and_then(|t| t.dyn_into::<web_sys::Element>().ok())
                    .and_then(|el| el.closest("a[href]").ok().flatten());
                if let Some(link) = link {
                    memory.leave();
                    // A link one level up (a topic's breadcrumb to its
                    // section, …) is a return, as Back going up is.
                    let target = link.get_attribute("href").map(|h| current_app_path(&h));
                    let here = memory.state.with_value(|s| s.current.clone());
                    if let Some(target) = target.filter(|t| is_up_link(&here, t)) {
                        memory.expect_return(scroll_key(&target));
                    }
                }
            },
        )
        // The layout lives as long as the app.
        .forget();
    }
    // The member taking over cancels a restore still waiting for content.
    let interrupts = [
        window_event_listener(leptos::ev::wheel, move |_| memory.cancel_restore()),
        window_event_listener(leptos::ev::touchstart, move |_| memory.cancel_restore()),
        window_event_listener(leptos::ev::keydown, move |_| memory.cancel_restore()),
    ];
    on_cleanup(move || {
        on_scroll.remove();
        on_pop.remove();
        interrupts.into_iter().for_each(|h| h.remove());
    });

    // Runs when the page changes: another path, or another page of a topic.
    // A query change that names no other page (a linked post) is not one.
    let key = Memo::new(move |_| scroll_key(&address()));
    Effect::new(move |_| {
        let path = key.get();
        let address = untrack(address);
        let returning = memory.state.try_update_value(|s| {
            s.current = path.clone();
            s.frozen = false;
            if s.returning_to.take().as_deref() == Some(path.as_str()) {
                // Returning: the saved offset, or the top when none is known
                // (the outgoing page's offset is still applied otherwise).
                Some(s.positions.get(&path).copied().unwrap_or(0.0))
            } else {
                // A fresh visit starts at the top (the router scrolls there);
                // a restore still running for the page left is abandoned.
                if s.restoring {
                    s.restoring = false;
                    s.generation = s.generation.wrapping_add(1);
                }
                None
            }
        });
        if let Some(Some(y)) = returning {
            if restores(&address) {
                memory.restore(y, topic_page(&address));
            }
        }
    });

    memory
}

/// Whether the previous history entry is a page of this forum, per the
/// Navigation API. `false` where the API is missing.
fn previous_entry_in_app() -> bool {
    fn get(target: &JsValue, key: &str) -> Option<JsValue> {
        js_sys::Reflect::get(target, &JsValue::from_str(key))
            .ok()
            .filter(|v| !v.is_undefined() && !v.is_null())
    }
    let Some(window) = web_sys::window() else {
        return false;
    };
    let Some(navigation) = get(&window, "navigation") else {
        return false;
    };
    let Some(index) = get(&navigation, "currentEntry")
        .and_then(|e| get(&e, "index"))
        .and_then(|i| i.as_f64())
    else {
        return false;
    };
    if index < 1.0 {
        return false;
    }
    let Some(entries) = get(&navigation, "entries")
        .and_then(|f| f.dyn_into::<js_sys::Function>().ok())
        .and_then(|f| f.call0(&navigation).ok())
        .and_then(|a| a.dyn_into::<js_sys::Array>().ok())
    else {
        return false;
    };
    let Some(url) = get(&entries.get(index as u32 - 1), "url").and_then(|u| u.as_string()) else {
        return false;
    };
    let Ok(origin) = window.location().origin() else {
        return false;
    };
    is_in_app_entry(&url, &origin, &base_href(""))
}

fn back_icon() -> impl IntoView {
    view! {
        <svg class="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
            <polyline points="15 18 9 12 15 6" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
    }
}

/// The header's Back control: shown on every page but the forum's front page
/// (`/`, `/forums`, and a single-zone member's home zone, which `/forums`
/// forwards to). Always visible on narrow screens and in the installed app
/// (`display-mode: standalone`); on desktop from the `xl` breakpoint, where
/// the header has room. A 44 px target with the accessible name "Back".
#[component]
pub fn BackButton() -> impl IntoView {
    let location = use_location();
    let navigate = StoredValue::new(use_navigate());
    let auth = use_auth();
    let zone_access = use_zone_access();
    let memory = use_context::<ScrollMemory>();

    let visible = Memo::new(move |_| {
        let path = current_app_path(&location.pathname.get());
        let route = ForumRoute::parse(&path);
        if route.is_front() {
            return false;
        }
        if let ForumRoute::Zone { zone, .. } = route {
            if let Some(home) = zone_access.home_zone() {
                let zones = load_zones();
                if resolve_zone_param(zone, &zones).is_some_and(|z| z.id == home.id) {
                    return false;
                }
            }
        }
        true
    });

    let on_click = move |_| {
        if previous_entry_in_app() {
            if let Some(history) = web_sys::window().and_then(|w| w.history().ok()) {
                let _ = history.back();
                return;
            }
        }
        let path = current_app_path(&location.pathname.get_untracked());
        let mut target = ForumRoute::parse(&path)
            .up_target()
            .unwrap_or_else(|| FORUMS.to_string());
        // Forums is members-only; a signed-out visitor goes to the landing.
        if target == FORUMS && !auth.is_authenticated().get_untracked() {
            target = "/".to_string();
        }
        if let Some(memory) = memory {
            memory.leave();
            memory.expect_return(target.clone());
        }
        // Replace, so the page left is not "history" for the next Back (a
        // cold topic would otherwise bounce between topic and section); no
        // router scroll-to-top, so a saved position can be restored.
        navigate.with_value(|nav| {
            nav(
                &target,
                NavigateOptions {
                    replace: true,
                    scroll: false,
                    ..Default::default()
                },
            )
        });
    };

    view! {
        <Show when=move || visible.get()>
            <button
                type="button"
                aria-label="Back"
                title="Back"
                class="inline-flex sm:hidden xl:inline-flex [@media(display-mode:standalone)]:inline-flex items-center justify-center shrink-0 w-11 h-11 -ml-2 rounded-lg text-gray-300 hover:text-amber-400 hover:bg-gray-800 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-amber-400"
                on:click=on_click
            >
                {back_icon()}
            </button>
        </Show>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: &str = "/minimoonoir/s6d38b5f106d8";
    const CANONICAL: &str = "/minimoonoir/s00405652f2bf";

    #[test]
    fn a_replaced_address_keeps_one_entry_under_the_canonical_path() {
        let mut s = ScrollState {
            current: OLD.into(),
            ..Default::default()
        };
        s.positions.insert(OLD.into(), 420.0);
        s.rename(OLD, CANONICAL);
        assert_eq!(s.current, CANONICAL);
        assert_eq!(s.positions.get(CANONICAL), Some(&420.0));
        assert!(!s.positions.contains_key(OLD));
        assert_eq!(s.returning_to, None);
    }

    const TOPIC: &str = "/minimoonoir/s00405652f2bf/teddb1228c6efe63d";

    #[test]
    fn back_after_the_route_moved_restores_without_saving_the_topic_offset() {
        // The router's popstate listener ran first: the route is already on
        // the section, and the window still has the topic's offset.
        let mut s = ScrollState {
            current: CANONICAL.into(),
            ..Default::default()
        };
        s.positions.insert(CANONICAL.into(), 900.0);
        assert_eq!(s.popped(CANONICAL, Some(14274.0)), Some(900.0));
        assert_eq!(s.positions.get(CANONICAL), Some(&900.0));
        assert_eq!(s.returning_to, None, "no stale return left behind");
    }

    #[test]
    fn back_before_the_route_moved_keeps_the_topic_offset_and_waits() {
        let mut s = ScrollState {
            current: TOPIC.into(),
            ..Default::default()
        };
        s.positions.insert(CANONICAL.into(), 900.0);
        assert_eq!(s.popped(CANONICAL, Some(14274.0)), None);
        assert_eq!(s.positions.get(TOPIC), Some(&14274.0));
        assert_eq!(s.positions.get(CANONICAL), Some(&900.0));
        assert_eq!(s.returning_to.as_deref(), Some(CANONICAL));
        assert!(s.frozen);
    }

    #[test]
    fn a_newer_canonical_offset_wins_over_the_old_one() {
        let mut s = ScrollState::default();
        s.positions.insert(OLD.into(), 10.0);
        s.positions.insert(CANONICAL.into(), 900.0);
        s.rename(OLD, CANONICAL);
        assert_eq!(s.positions.get(CANONICAL), Some(&900.0));
        assert_eq!(s.positions.len(), 1);
    }

    #[test]
    fn each_page_of_a_topic_has_its_own_key() {
        assert_eq!(scroll_key(TOPIC), TOPIC);
        assert_eq!(
            scroll_key(&format!("{TOPIC}?page=3")),
            format!("{TOPIC}?page=3")
        );
        assert_eq!(
            scroll_key(&format!("{TOPIC}?focus=ab&page=3#post-ab")),
            format!("{TOPIC}?page=3"),
            "a linked post and the fragment do not split the page's entry"
        );
        assert_eq!(
            scroll_key(&format!("{TOPIC}?page=0")),
            format!("{TOPIC}?page=1")
        );
        assert_eq!(scroll_key(&format!("{TOPIC}?page=x")), TOPIC);
        assert_eq!(scroll_key(&format!("{TOPIC}?pages=3")), TOPIC);
        assert_eq!(
            scroll_key(&format!("{CANONICAL}?page=3")),
            CANONICAL,
            "only a topic is paged"
        );
        assert_eq!(with_query(TOPIC, "page=2"), format!("{TOPIC}?page=2"));
        assert_eq!(with_query(TOPIC, "?page=2"), format!("{TOPIC}?page=2"));
        assert_eq!(with_query(TOPIC, ""), TOPIC);
    }

    #[test]
    fn a_numbered_topic_page_is_restored_but_a_linked_post_is_not() {
        assert!(restores(CANONICAL), "a section is a list page");
        assert!(restores(&format!("{TOPIC}?page=2")));
        assert!(!restores(TOPIC), "no page: the thread page decides");
        assert!(
            !restores(&format!("{TOPIC}?page=2&focus=ab")),
            "the thread page scrolls to the linked post"
        );
        assert!(restores(&format!("{TOPIC}?page=2&focus=")));
    }

    #[test]
    fn a_topic_page_is_restored_only_once_that_page_has_painted() {
        assert!(
            restore_may_start(None, None, None, 0),
            "a list page: at once"
        );
        assert!(
            !restore_may_start(Some(2), None, None, 0),
            "thread not shown yet"
        );
        assert!(!restore_may_start(Some(2), Some("pending"), None, 400));
        assert!(
            !restore_may_start(Some(2), Some("ready"), Some("3"), 400),
            "the page left is still on screen"
        );
        assert!(restore_may_start(Some(2), Some("ready"), Some("2"), 400));
        assert!(restore_may_start(Some(2), Some("failed"), None, 400));
        assert!(
            restore_may_start(Some(2), Some("pending"), None, THREAD_PAGE_WAIT_MS),
            "bounded by the page timeout"
        );
    }

    #[test]
    fn a_renamed_topic_moves_every_page_entry() {
        const OLD_TOPIC: &str = "/minimoonoir/s6d38b5f106d8/teddb1228c6efe63d";
        let mut s = ScrollState {
            current: format!("{OLD_TOPIC}?page=2"),
            ..Default::default()
        };
        s.positions.insert(format!("{OLD_TOPIC}?page=1"), 100.0);
        s.positions.insert(format!("{OLD_TOPIC}?page=2"), 200.0);
        s.positions.insert(format!("{OLD_TOPIC}x?page=1"), 7.0);
        s.rename(OLD_TOPIC, TOPIC);
        assert_eq!(s.current, format!("{TOPIC}?page=2"));
        assert_eq!(s.positions.get(&format!("{TOPIC}?page=1")), Some(&100.0));
        assert_eq!(s.positions.get(&format!("{TOPIC}?page=2")), Some(&200.0));
        assert_eq!(
            s.positions.get(&format!("{OLD_TOPIC}x?page=1")),
            Some(&7.0),
            "another path sharing the prefix is left alone"
        );
        assert_eq!(s.positions.len(), 3);
    }

    #[test]
    fn a_restore_under_way_continues_at_the_canonical_path() {
        let mut s = ScrollState {
            current: OLD.into(),
            restoring: true,
            ..Default::default()
        };
        s.rename(OLD, CANONICAL);
        assert_eq!(s.returning_to.as_deref(), Some(CANONICAL));
        // A pending return to the old form follows the rename too.
        let mut t = ScrollState {
            returning_to: Some(OLD.into()),
            ..Default::default()
        };
        t.rename(OLD, CANONICAL);
        assert_eq!(t.returning_to.as_deref(), Some(CANONICAL));
    }
}
