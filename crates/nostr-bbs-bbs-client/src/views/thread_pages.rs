//! Numbered pages of a BBS thread: the pure decisions behind the thread
//! view (`views::thread`).
//!
//! A topic reads as pages of 25 posts, the root being post #1 (client-core
//! [`pages`](nostr_bbs_client_core::topics::pages)). This module holds what
//! the BBS adds on top, with no signals and no browser APIs so every rule
//! runs in a native test:
//!
//! - which page a navigation asks for ([`ThreadNav`], [`open_selector`]) and
//!   when a route change is a new request at all ([`needs_request`]);
//! - the address a shown page settles on ([`canonical_nav`]);
//! - the pager line, `[<<] [<] Page 3 of 9 [>] [>>]` ([`Pager`]), and its
//!   keys ([`pager_key`]);
//! - the "N new replies" marker ([`new_replies_label`],
//!   [`last_page_target`]);
//! - a failed page in plain words ([`failure_text`]) and the
//!   `data-topic-page` hook a browser test waits on ([`PaintState`]);
//! - a linked post the relay did not find on its own ([`focus_retry`]).

use nostr_bbs_client_core::topics::pages::{
    page_count, selector_for, PageSelector, TopicPageState,
};
use nostr_bbs_client_core::topics::parent_of;
use nostr_bbs_client_core::topics::thread::edit_target_of;
use nostr_bbs_core::NostrEvent;

use crate::router::Route;

/// Where a thread route points inside its topic: a linked post (`focus`)
/// and an explicit page number (`page`). Both absent means the landing rule:
/// the page holding the first unread post, else the last page.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ThreadNav {
    /// The linked post, if any.
    pub focus: Option<String>,
    /// The page named in the route, from 1.
    pub page: Option<u32>,
}

impl ThreadNav {
    /// The navigation `route` holds when it is the thread of topic `root`
    /// (compared without regard to case); `None` for any other route.
    pub fn of(route: &Route, root: &str) -> Option<Self> {
        match route {
            Route::Thread {
                root_id,
                focus,
                page,
                ..
            } if root_id.eq_ignore_ascii_case(root) => Some(Self {
                focus: focus.clone(),
                page: *page,
            }),
            _ => None,
        }
    }
}

/// The page request a navigation opens with: the linked post first, then
/// the page named in the route, then the reader's read mark (the latest of
/// `marks`, one per id the topic is known by), and the last page when there
/// is none of these.
pub fn open_selector(nav: &ThreadNav, marks: &[Option<u64>]) -> PageSelector {
    let mark = marks.iter().flatten().copied().max();
    selector_for(nav.focus.as_deref(), nav.page, mark)
}

/// What one page request of the thread view was opened for: the route's
/// navigation, the reader's retry count, the post asked for instead of a
/// linked post the relay did not find ([`focus_retry`]), and whether the
/// request waits for NIP-42 AUTH (a gated zone with a signed-in reader).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Opened {
    /// The route's navigation.
    pub nav: ThreadNav,
    /// How often the reader pressed retry.
    pub attempt: u32,
    /// The parent or edit target asked for in place of `nav.focus`.
    pub focus_override: Option<String>,
    /// Whether the request waits for AUTH: signing in or out on a gated
    /// topic asks again, as the relay's answer depends on it.
    pub wait_auth: bool,
}

/// Whether `next` needs a page request, given what was last opened
/// (`prev`) and the page now shown (`shown_page`, the relay's answer).
///
/// A route change that only writes the shown page into the address
/// ([`canonical_nav`]) is not a request: the focus is unchanged and either
/// decides the page on its own, or is absent and the named page is the one
/// shown. Anything else (another page, another focus, a retry, an
/// override, signing in or out on a gated topic) is.
pub fn needs_request(prev: Option<&Opened>, next: &Opened, shown_page: Option<u32>) -> bool {
    let Some(prev) = prev else {
        return true;
    };
    if prev.attempt != next.attempt
        || prev.focus_override != next.focus_override
        || prev.wait_auth != next.wait_auth
    {
        return true;
    }
    if prev.nav == next.nav {
        return false;
    }
    let same_focus = prev.nav.focus == next.nav.focus;
    let settles_on_shown = next.nav.focus.is_some() || next.nav.page == shown_page;
    !(same_focus && settles_on_shown)
}

/// The navigation the address should hold once page `answered` is shown:
/// `nav` with that page named, or `None` when it names it already. Writing
/// it (in place of the current history entry) makes Back and reload return
/// to the page the reader landed on, not re-run the landing rule.
pub fn canonical_nav(nav: &ThreadNav, answered: u32) -> Option<ThreadNav> {
    (nav.page != Some(answered)).then(|| ThreadNav {
        focus: nav.focus.clone(),
        page: Some(answered),
    })
}

/// How the address follows a page the relay answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressWrite {
    /// It already names the page.
    Keep,
    /// Name the page in place of the current history entry: a landing, a
    /// clamped page, a linked post settling on its page.
    Replace(ThreadNav),
    /// A new history entry: the reader's own reply moved the page.
    Push(ThreadNav),
}

/// The address after page `answered` arrived for navigation `nav`.
/// `answered_focus` is the post the relay matched, and `own_moved` the
/// reader's own reply whose acceptance asked for another page, if one did.
///
/// The move is pushed only for the answer that names that reply, so a
/// reply whose page never arrived (the reader moved on, the request
/// failed) cannot turn a later, unrelated settle into a push. The pushed
/// address names the page and no linked post: Back then returns to the
/// page replied from (a linked post keeps deciding its own page) and a
/// reload opens the page the reply is on.
pub fn address_after_answer(
    nav: &ThreadNav,
    answered: u32,
    answered_focus: Option<&str>,
    own_moved: Option<&str>,
) -> AddressWrite {
    let moved = own_moved
        .zip(answered_focus)
        .is_some_and(|(own, focus)| own.eq_ignore_ascii_case(focus));
    if moved {
        let target = ThreadNav {
            focus: None,
            page: Some(answered),
        };
        return if *nav == target {
            AddressWrite::Keep
        } else {
            AddressWrite::Push(target)
        };
    }
    canonical_nav(nav, answered).map_or(AddressWrite::Keep, AddressWrite::Replace)
}

/// `route` with its thread navigation replaced by `nav`; `None` when it is
/// not a thread route.
pub fn route_with_nav(route: &Route, nav: ThreadNav) -> Option<Route> {
    match route {
        Route::Thread {
            zone,
            channel_id,
            root_id,
            ..
        } => Some(Route::Thread {
            zone: zone.clone(),
            channel_id: channel_id.clone(),
            root_id: root_id.clone(),
            focus: nav.focus,
            page: nav.page,
        }),
        _ => None,
    }
}

/// `route` turned to page `page` of its thread. A page change drops the
/// linked post: a focus would otherwise decide the page and the pager would
/// seem to do nothing.
pub fn page_route(route: &Route, page: u32) -> Option<Route> {
    route_with_nav(
        route,
        ThreadNav {
            focus: None,
            page: Some(page.max(1)),
        },
    )
}

/// One step of the pager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PagerStep {
    /// The first page.
    First,
    /// The page before.
    Previous,
    /// The page after.
    Next,
    /// The last page.
    Last,
}

impl PagerStep {
    /// Every step, in the order the pager shows them.
    pub const ALL: [PagerStep; 4] = [Self::First, Self::Previous, Self::Next, Self::Last];

    /// The control's text.
    pub fn text(self) -> &'static str {
        match self {
            Self::First => "[<<]",
            Self::Previous => "[<]",
            Self::Next => "[>]",
            Self::Last => "[>>]",
        }
    }

    /// The key that takes the step ([`pager_key`]).
    pub fn key(self) -> &'static str {
        match self {
            Self::First => "P",
            Self::Previous => "p",
            Self::Next => "n",
            Self::Last => "N",
        }
    }

    /// The control's accessible name.
    pub fn name(self) -> &'static str {
        match self {
            Self::First => "First page",
            Self::Previous => "Previous page",
            Self::Next => "Next page",
            Self::Last => "Last page",
        }
    }
}

/// The pager of a shown page: page `page` of `pages`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pager {
    page: u32,
    pages: u32,
}

impl Pager {
    /// The pager for page `page` of `pages`; `pages` reads as at least 1 and
    /// `page` is brought inside it.
    pub fn new(page: u32, pages: u32) -> Self {
        let pages = pages.max(1);
        Self {
            page: page.clamp(1, pages),
            pages,
        }
    }

    /// The pager a shown page has, if any: none for a single page, and none
    /// in newest-posts mode (`fallback`), which is always one page.
    pub fn for_page(page: u32, pages: u32, fallback: bool) -> Option<Self> {
        (!fallback && pages > 1).then(|| Self::new(page, pages))
    }

    /// The page shown.
    pub fn page(self) -> u32 {
        self.page
    }

    /// How many pages the topic has.
    pub fn pages(self) -> u32 {
        self.pages
    }

    /// The page `step` goes to, or `None` when it would stay where it is
    /// (back from the first page, on from the last).
    pub fn target(self, step: PagerStep) -> Option<u32> {
        let to = match step {
            PagerStep::First => 1,
            PagerStep::Previous => self.page.saturating_sub(1).max(1),
            PagerStep::Next => self.page.saturating_add(1).min(self.pages),
            PagerStep::Last => self.pages,
        };
        (to != self.page).then_some(to)
    }

    /// Where the reader is: `Page 3 of 9`.
    pub fn label(self) -> String {
        format!("Page {} of {}", self.page, self.pages)
    }

    /// The whole line as text: `[<<] [<] Page 3 of 9 [>] [>>]`.
    pub fn line(self) -> String {
        let [first, previous, next, last] = PagerStep::ALL.map(PagerStep::text);
        format!("{first} {previous} {} {next} {last}", self.label())
    }
}

/// The pager step a key press takes on a thread: `n` next, `p` previous,
/// `N` last, `P` first. Nothing while Ctrl, Meta or Alt is held
/// (`modified`), and nothing for an auto-repeat: each step is a page
/// request, and holding a key must not send a burst of them.
///
/// The global keys are `/ [ ] t ? Esc` and Ctrl/Cmd+K, a focused topic row
/// takes Enter, Space and `s`, and Help lists `g`-prefixed chords, so none
/// of these letters is taken and `g` is avoided.
pub fn pager_key(key: &str, modified: bool, repeat: bool) -> Option<PagerStep> {
    if modified || repeat {
        return None;
    }
    match key {
        "n" => Some(PagerStep::Next),
        "p" => Some(PagerStep::Previous),
        "N" => Some(PagerStep::Last),
        "P" => Some(PagerStep::First),
        _ => None,
    }
}

/// The page the "N new replies" marker goes to: the last page of a topic of
/// `total` posts (the relay's answer) once the `appended` live posts shown
/// and the `new_elsewhere` counted for a later page are added. The new
/// posts may have started a page the answer did not know of; the relay
/// brings a page past the end back to the last one, so this never
/// undershoots.
pub fn last_page_target(total: u32, appended: usize, new_elsewhere: u32) -> u32 {
    let appended = u32::try_from(appended).unwrap_or(u32::MAX);
    page_count(total.saturating_add(appended).saturating_add(new_elsewhere))
}

/// The marker's text for `n` new replies on a later page.
pub fn new_replies_label(n: u32) -> String {
    let noun = if n == 1 { "reply" } else { "replies" };
    format!("▼ {n} new {noun} · go to the last page")
}

/// The topic's reply count as shown: the relay's `total` posts less the
/// root, plus the live posts `appended` since.
pub fn reply_count(total: u32, appended: usize) -> u32 {
    total
        .saturating_sub(1)
        .saturating_add(u32::try_from(appended).unwrap_or(u32::MAX))
}

/// The reason a page fails with when the topic's root event was not found
/// within the lookup deadline.
pub const ROOT_MISSING_REASON: &str = "not-found: topic root";

/// A failed page's reason (the relay's `CLOSED` text, or the client's own)
/// in plain words for the reader.
pub fn failure_text(reason: &str) -> &'static str {
    let prefix = reason.split(':').next().unwrap_or_default().trim();
    match prefix {
        "auth-required" => "This topic can only be read once you are signed in.",
        "restricted" => "You do not have access to read this topic.",
        "rate-limited" => "The relay asked for a pause. Wait a moment, then try again.",
        "timeout" => "The relay did not send this page in time.",
        "offline" => "There is no connection to the relay.",
        "disconnected" => "The connection to the relay closed before the page arrived.",
        "invalid" | "malformed answer" => "The relay's answer could not be read.",
        "not-found" => "The opening post of this topic could not be found.",
        "error" => "The relay could not provide this page just now.",
        _ => "This page could not be loaded.",
    }
}

/// Where a page stands for the reader, as the thread container's
/// `data-topic-page` attribute says it: a browser test waits for `ready`
/// and then measures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaintState {
    /// Asked, or answered but not ready to paint.
    Pending,
    /// Painted.
    Ready,
    /// Refused or failed; the reason is shown with a retry.
    Failed,
}

impl PaintState {
    /// The state from the store's request `state`, its paint gate (`ready`,
    /// which already waits for the root, the body and the keys) and whether
    /// the root is still missing past its deadline (`root_missing`), which
    /// fails the page on any page number.
    pub fn of(state: Option<&TopicPageState>, ready: bool, root_missing: bool) -> Self {
        match state {
            Some(TopicPageState::Failed(_)) => Self::Failed,
            _ if root_missing => Self::Failed,
            Some(TopicPageState::Answered(_)) if ready => Self::Ready,
            _ => Self::Pending,
        }
    }

    /// The reason shown for a failed page: the store's, else the missing
    /// root's.
    pub fn reason(state: Option<&TopicPageState>, root_missing: bool) -> Option<String> {
        match state {
            Some(TopicPageState::Failed(reason)) => Some(reason.clone()),
            _ => root_missing.then(|| ROOT_MISSING_REASON.to_string()),
        }
    }

    /// The `data-topic-page` value.
    pub fn attr(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Ready => "ready",
            Self::Failed => "failed",
        }
    }
}

/// What to do about a linked post the relay did not find in the topic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FocusRetry {
    /// The linked event is not held yet: fetch it, then decide.
    Wait,
    /// Ask once more for the page holding this post: the event answers or
    /// edits a post that is counted (a comment or a depth-1 answer, which
    /// the relay does not count).
    Retry(String),
    /// Nothing to retry with: stay on the last page the relay answered.
    GiveUp,
}

/// The retry for linked post `focus`, given its event `ev` if held, in
/// `channel`, for the topic known by `keys`. Only one level: a parent that
/// is itself not found is not followed further, and the root is never a
/// target (it heads page 1 and is not a card).
pub fn focus_retry(
    focus: &str,
    ev: Option<&NostrEvent>,
    channel: &str,
    keys: &[String],
) -> FocusRetry {
    let Some(ev) = ev else {
        return FocusRetry::Wait;
    };
    let target = edit_target_of(ev)
        .or_else(|| parent_of(ev, channel))
        .map(|t| t.to_lowercase());
    match target {
        Some(t)
            if !t.eq_ignore_ascii_case(focus)
                && !keys.iter().any(|k| k.eq_ignore_ascii_case(&t)) =>
        {
            FocusRetry::Retry(t)
        }
        _ => FocusRetry::GiveUp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr_bbs_client_core::topics::pages::TopicPage;
    use std::sync::Arc;

    fn thread(focus: Option<&str>, page: Option<u32>) -> Route {
        Route::Thread {
            zone: "z".into(),
            channel_id: "c".into(),
            root_id: "ROOT".into(),
            focus: focus.map(str::to_string),
            page,
        }
    }

    fn nav(focus: Option<&str>, page: Option<u32>) -> ThreadNav {
        ThreadNav {
            focus: focus.map(str::to_string),
            page,
        }
    }

    fn opened(focus: Option<&str>, page: Option<u32>) -> Opened {
        Opened {
            nav: nav(focus, page),
            ..Opened::default()
        }
    }

    // -- The selector chosen at open ---------------------------------------

    #[test]
    fn no_page_and_no_mark_opens_the_last_page() {
        assert_eq!(open_selector(&nav(None, None), &[]), PageSelector::Last);
        assert_eq!(
            open_selector(&nav(None, None), &[None, None]),
            PageSelector::Last
        );
    }

    #[test]
    fn no_page_opens_at_the_first_unread_post_by_the_latest_mark() {
        assert_eq!(
            open_selector(&nav(None, None), &[Some(100), None, Some(250)]),
            PageSelector::After(250),
            "the latest of the topic's marks (followed marker, per-topic mark)"
        );
    }

    #[test]
    fn a_page_named_in_the_route_wins_over_the_read_mark() {
        assert_eq!(
            open_selector(&nav(None, Some(3)), &[Some(250)]),
            PageSelector::Number(3)
        );
    }

    #[test]
    fn a_linked_post_wins_over_the_page_and_the_mark() {
        assert_eq!(
            open_selector(&nav(Some("ABC"), Some(3)), &[Some(250)]),
            PageSelector::Focus("abc".into())
        );
    }

    // -- When a navigation is a request -------------------------------------

    #[test]
    fn the_first_navigation_is_a_request() {
        assert!(needs_request(None, &opened(None, None), None));
    }

    #[test]
    fn writing_the_landed_page_into_the_address_is_not_a_request() {
        // Opened by the landing rule, answered page 7, address becomes ?page=7.
        assert!(!needs_request(
            Some(&opened(None, None)),
            &opened(None, Some(7)),
            Some(7)
        ));
        // A linked post decides its page: adding the page changes nothing.
        assert!(!needs_request(
            Some(&opened(Some("f"), None)),
            &opened(Some("f"), Some(3)),
            Some(3)
        ));
    }

    #[test]
    fn an_own_reply_that_moved_the_page_pushes_the_page_without_the_link() {
        // Sent from a linked-post address on page 3; the reply is on page 9.
        let from = nav(Some("f"), Some(3));
        let pushed = match address_after_answer(&from, 9, Some("own"), Some("own")) {
            AddressWrite::Push(to) => to,
            other => panic!("expected a push, got {other:?}"),
        };
        assert_eq!(pushed, nav(None, Some(9)));
        // Pushing it is not a second request for page 9...
        let after_push = Opened {
            nav: pushed.clone(),
            ..Opened::default()
        };
        assert!(!needs_request(Some(&after_push), &after_push, Some(9)));
        // ...and Back to the linked-post address asks for page 3 again.
        assert!(needs_request(
            Some(&after_push),
            &opened(Some("f"), Some(3)),
            Some(9)
        ));
        // From a plain page address too.
        assert_eq!(
            address_after_answer(&nav(None, Some(3)), 9, Some("own"), Some("own")),
            AddressWrite::Push(nav(None, Some(9)))
        );
    }

    #[test]
    fn a_stale_own_reply_never_turns_a_later_settle_into_a_push() {
        // The reply's page never arrived; the reader followed a link instead.
        assert_eq!(
            address_after_answer(&nav(Some("g"), None), 2, Some("g"), Some("own")),
            AddressWrite::Replace(nav(Some("g"), Some(2)))
        );
        // A landing settles in place whatever is pending.
        assert_eq!(
            address_after_answer(&nav(None, None), 7, None, Some("own")),
            AddressWrite::Replace(nav(None, Some(7)))
        );
        assert_eq!(
            address_after_answer(&nav(None, Some(7)), 7, None, None),
            AddressWrite::Keep
        );
    }

    #[test]
    fn another_page_or_focus_is_a_request() {
        assert!(needs_request(
            Some(&opened(None, Some(4))),
            &opened(None, Some(5)),
            Some(4)
        ));
        // Back from page 5 to the page the landing settled on.
        assert!(needs_request(
            Some(&opened(None, Some(5))),
            &opened(None, Some(4)),
            Some(5)
        ));
        assert!(needs_request(
            Some(&opened(Some("a"), Some(2))),
            &opened(None, Some(2)),
            Some(2)
        ));
        assert!(needs_request(
            Some(&opened(None, Some(2))),
            &opened(Some("b"), Some(2)),
            Some(2)
        ));
        // Nothing shown yet (pending): a new page is asked for.
        assert!(needs_request(
            Some(&opened(None, None)),
            &opened(None, Some(2)),
            None
        ));
    }

    #[test]
    fn the_same_navigation_is_not_a_request_but_a_retry_is() {
        let o = opened(None, Some(2));
        assert!(!needs_request(Some(&o), &o, Some(2)));
        let retry = Opened {
            attempt: 1,
            ..o.clone()
        };
        assert!(needs_request(Some(&o), &retry, Some(2)));
        let over = Opened {
            focus_override: Some("parent".into()),
            ..o.clone()
        };
        assert!(needs_request(Some(&o), &over, Some(2)));
        let signed_in = Opened {
            wait_auth: true,
            ..o.clone()
        };
        assert!(needs_request(Some(&o), &signed_in, Some(2)));
    }

    #[test]
    fn the_address_settles_on_the_page_shown() {
        assert_eq!(canonical_nav(&nav(None, None), 7), Some(nav(None, Some(7))));
        assert_eq!(
            canonical_nav(&nav(Some("f"), None), 3),
            Some(nav(Some("f"), Some(3)))
        );
        assert_eq!(
            canonical_nav(&nav(None, Some(3)), 9),
            Some(nav(None, Some(9)))
        );
        assert_eq!(canonical_nav(&nav(None, Some(7)), 7), None);
    }

    #[test]
    fn a_page_change_drops_the_linked_post() {
        assert_eq!(
            page_route(&thread(Some("f"), Some(2)), 3),
            Some(thread(None, Some(3)))
        );
        assert_eq!(
            page_route(&thread(None, None), 0),
            Some(thread(None, Some(1)))
        );
        assert_eq!(page_route(&Route::Zones, 3), None);
        assert_eq!(
            route_with_nav(&thread(None, None), nav(Some("f"), Some(4))),
            Some(thread(Some("f"), Some(4)))
        );
    }

    #[test]
    fn the_navigation_is_read_from_this_topics_route_only() {
        assert_eq!(
            ThreadNav::of(&thread(Some("f"), Some(2)), "root"),
            Some(nav(Some("f"), Some(2)))
        );
        assert_eq!(ThreadNav::of(&thread(None, None), "other"), None);
        assert_eq!(ThreadNav::of(&Route::Zones, "root"), None);
    }

    // -- The pager -----------------------------------------------------------

    #[test]
    fn the_pager_reads_as_text_controls() {
        assert_eq!(Pager::new(3, 9).line(), "[<<] [<] Page 3 of 9 [>] [>>]");
        assert_eq!(Pager::new(1, 2).label(), "Page 1 of 2");
    }

    #[test]
    fn the_pager_steps_inside_the_topic() {
        let mid = Pager::new(3, 9);
        assert_eq!(mid.target(PagerStep::First), Some(1));
        assert_eq!(mid.target(PagerStep::Previous), Some(2));
        assert_eq!(mid.target(PagerStep::Next), Some(4));
        assert_eq!(mid.target(PagerStep::Last), Some(9));
        let first = Pager::new(1, 9);
        assert_eq!(first.target(PagerStep::First), None);
        assert_eq!(first.target(PagerStep::Previous), None);
        assert_eq!(first.target(PagerStep::Next), Some(2));
        let last = Pager::new(9, 9);
        assert_eq!(last.target(PagerStep::Next), None);
        assert_eq!(last.target(PagerStep::Last), None);
        assert_eq!(last.target(PagerStep::Previous), Some(8));
        let second = Pager::new(2, 9);
        assert_eq!(second.target(PagerStep::Previous), Some(1));
    }

    #[test]
    fn the_pager_is_hidden_for_one_page_and_in_fallback() {
        assert_eq!(Pager::for_page(1, 1, false), None);
        assert_eq!(Pager::for_page(1, 0, false), None);
        assert_eq!(Pager::for_page(1, 4, true), None);
        assert_eq!(Pager::for_page(2, 4, false), Some(Pager::new(2, 4)));
    }

    #[test]
    fn the_pager_keeps_its_page_inside_the_topic() {
        let p = Pager::new(12, 4);
        assert_eq!((p.page(), p.pages()), (4, 4));
        let p = Pager::new(0, 0);
        assert_eq!((p.page(), p.pages()), (1, 1));
    }

    // -- Keys ------------------------------------------------------------------

    #[test]
    fn pager_keys() {
        assert_eq!(pager_key("n", false, false), Some(PagerStep::Next));
        assert_eq!(pager_key("p", false, false), Some(PagerStep::Previous));
        assert_eq!(pager_key("N", false, false), Some(PagerStep::Last));
        assert_eq!(pager_key("P", false, false), Some(PagerStep::First));
        for step in PagerStep::ALL {
            assert_eq!(pager_key(step.key(), false, false), Some(step));
        }
    }

    #[test]
    fn pager_keys_yield_to_modifiers_repeats_and_the_global_keys() {
        assert_eq!(pager_key("n", true, false), None, "Ctrl/Meta/Alt");
        assert_eq!(pager_key("n", false, true), None, "auto-repeat");
        for taken in [
            "/", "[", "]", "t", "T", "?", "Escape", "Enter", " ", "s", "g", "G",
        ] {
            assert_eq!(pager_key(taken, false, false), None, "{taken:?} is taken");
        }
    }

    // -- New replies elsewhere -------------------------------------------------

    #[test]
    fn new_replies_go_to_the_new_last_page() {
        // 50 posts = 2 pages; one more starts page 3.
        assert_eq!(last_page_target(50, 0, 0), 2);
        assert_eq!(last_page_target(50, 0, 1), 3);
        assert_eq!(last_page_target(49, 0, 1), 2);
        assert_eq!(last_page_target(u32::MAX, 3, 5), page_count(u32::MAX));
    }

    #[test]
    fn new_replies_after_live_appends_go_past_the_filled_page() {
        // 40 posts (page 2 holds 15); 10 live replies fill page 2, and the
        // next one belongs on page 3, not on the page already shown.
        assert_eq!(last_page_target(40, 10, 1), 3);
        assert_eq!(last_page_target(40, 9, 0), 2);
    }

    #[test]
    fn marker_and_count_wording() {
        assert_eq!(new_replies_label(1), "▼ 1 new reply · go to the last page");
        assert_eq!(
            new_replies_label(4),
            "▼ 4 new replies · go to the last page"
        );
        assert_eq!(reply_count(1, 0), 0, "the root alone");
        assert_eq!(reply_count(26, 2), 27);
        assert_eq!(reply_count(0, 0), 0);
    }

    // -- Failure and paint state ------------------------------------------------

    #[test]
    fn failures_read_in_plain_words() {
        assert_eq!(
            failure_text("restricted: topic not readable"),
            "You do not have access to read this topic."
        );
        assert_eq!(
            failure_text("auth-required: topic pages need an authenticated reader"),
            "This topic can only be read once you are signed in."
        );
        assert_eq!(
            failure_text("timeout"),
            "The relay did not send this page in time."
        );
        assert_eq!(
            failure_text("offline: no connection to the relay"),
            "There is no connection to the relay."
        );
        assert_eq!(
            failure_text("malformed answer"),
            "The relay's answer could not be read."
        );
        assert_eq!(
            failure_text("something new"),
            "This page could not be loaded."
        );
    }

    fn answered() -> TopicPageState {
        TopicPageState::Answered(Arc::new(TopicPage {
            merged: vec![],
            channel: "c".into(),
            root: "r".into(),
            keys: vec!["r".into()],
            as_of: 0,
            total: 1,
            pages: 1,
            page: 1,
            posts: Vec::new(),
            edits: Vec::new(),
            focus: None,
            first_unread: None,
            last: None,
        }))
    }

    #[test]
    fn paint_state_follows_the_store() {
        assert_eq!(PaintState::of(None, false, false), PaintState::Pending);
        assert_eq!(
            PaintState::of(Some(&TopicPageState::Pending), false, false),
            PaintState::Pending
        );
        assert_eq!(
            PaintState::of(Some(&answered()), false, false),
            PaintState::Pending
        );
        assert_eq!(
            PaintState::of(Some(&answered()), true, false),
            PaintState::Ready
        );
        assert_eq!(
            PaintState::of(Some(&TopicPageState::Failed("timeout".into())), true, false),
            PaintState::Failed
        );
        assert_eq!(PaintState::Ready.attr(), "ready");
        assert_eq!(PaintState::Pending.attr(), "pending");
        assert_eq!(PaintState::Failed.attr(), "failed");
    }

    #[test]
    fn a_root_not_found_in_time_fails_the_page_on_any_page() {
        assert_eq!(PaintState::of(None, false, true), PaintState::Failed);
        assert_eq!(
            PaintState::of(Some(&answered()), false, true),
            PaintState::Failed
        );
        assert_eq!(
            PaintState::reason(Some(&answered()), true).as_deref(),
            Some(ROOT_MISSING_REASON)
        );
        assert_eq!(
            failure_text(ROOT_MISSING_REASON),
            "The opening post of this topic could not be found."
        );
        // The store's own refusal is the reason shown when there is one.
        let refused = TopicPageState::Failed("restricted: topic not readable".into());
        assert_eq!(
            PaintState::reason(Some(&refused), true).as_deref(),
            Some("restricted: topic not readable")
        );
        assert_eq!(PaintState::reason(Some(&answered()), false), None);
    }

    // -- A linked post the relay did not find -------------------------------------

    fn event(id: &str, tags: &[&[&str]]) -> NostrEvent {
        NostrEvent {
            id: id.into(),
            pubkey: "pk".into(),
            created_at: 1,
            kind: 42,
            tags: tags
                .iter()
                .map(|t| t.iter().map(|s| s.to_string()).collect())
                .collect(),
            content: String::new(),
            sig: String::new(),
        }
    }

    #[test]
    fn a_child_retries_with_its_parent_once() {
        let keys = vec!["root".to_string()];
        let child = event(
            "kid",
            &[&["e", "chan", "", "root"], &["e", "POST", "", "reply"]],
        );
        assert_eq!(
            focus_retry("kid", Some(&child), "chan", &keys),
            FocusRetry::Retry("post".into())
        );
        let edit = event(
            "ed",
            &[&["e", "chan", "", "root"], &["e", "post", "", "edit"]],
        );
        assert_eq!(
            focus_retry("ed", Some(&edit), "chan", &keys),
            FocusRetry::Retry("post".into())
        );
    }

    #[test]
    fn a_reply_to_the_root_or_an_unheld_post_does_not_retry() {
        let keys = vec!["root".to_string()];
        assert_eq!(focus_retry("x", None, "chan", &keys), FocusRetry::Wait);
        let reply = event(
            "r1",
            &[&["e", "chan", "", "root"], &["e", "ROOT", "", "reply"]],
        );
        assert_eq!(
            focus_retry("r1", Some(&reply), "chan", &keys),
            FocusRetry::GiveUp
        );
        let topic = event("t", &[&["e", "chan", "", "root"]]);
        assert_eq!(
            focus_retry("t", Some(&topic), "chan", &keys),
            FocusRetry::GiveUp
        );
    }
}
