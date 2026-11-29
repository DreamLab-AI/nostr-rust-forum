//! Swipe actions on a post card or topic row, for touch screens: swipe
//! right to copy a link to it, swipe left to subscribe to (or unsubscribe
//! from) its topic.
//!
//! The axis lock, the release threshold and the screen-edge zone are
//! client-core's row-swipe rules ([`SwipeTracker`]), shared with the topic
//! list and the BBS, so every swipe in the forum behaves alike:
//!
//! - touch and pen only, never a mouse;
//! - a press within [`EDGE_EXCLUSION_PX`](crate::utils::swipe::EDGE_EXCLUSION_PX)
//!   of either screen edge is the browser's back or forward swipe and is
//!   left alone;
//! - the card claims the gesture only once horizontal travel is clearly
//!   larger than vertical; mostly vertical travel is the page's scroll;
//! - released past a third of the card's width the action fires, once;
//!   short of it the card springs back and nothing happens.
//!
//! [`SwipeGesture`] adds what a post card needs on top: a press that starts
//! on something the reader means to use (a link, a button, a field, a
//! picture or video, code, selected text, a sideways-scrolling box) never
//! swipes, and the subscribe side can be switched off (no member signed
//! in). [`attach_swipe_actions`] binds it to an element.
//!
//! Both actions stay reachable without swiping: each post has a "Link"
//! button and the topic has a subscribe button.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use gloo::events::{EventListener, EventListenerOptions, EventListenerPhase};
use leptos::prelude::*;
use wasm_bindgen::JsCast;

use crate::stores::subs_panel::swipe_label;
use crate::utils::swipe::{
    PointerKind, RowSwipeState, SwipeDir, SwipeEnd, SwipeMove, SwipeTracker,
};

/// What a committed swipe does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SwipeAction {
    /// Swipe right: copy a link to the post or topic.
    CopyLink,
    /// Swipe left: subscribe to the topic, or unsubscribe.
    ToggleSubscription,
}

/// The action a swipe in direction `dir` (the way the finger moved) does.
pub(crate) fn action_for(dir: SwipeDir) -> SwipeAction {
    match dir {
        SwipeDir::Right => SwipeAction::CopyLink,
        SwipeDir::Left => SwipeAction::ToggleSubscription,
    }
}

/// The hint revealed under a card moving in direction `dir`: what releasing
/// it will do. `subscribed` is whether the reader follows the topic now.
pub(crate) fn hint_label(dir: SwipeDir, subscribed: bool) -> &'static str {
    match action_for(dir) {
        SwipeAction::CopyLink => "Copy link",
        SwipeAction::ToggleSubscription => swipe_label(subscribed),
    }
}

/// Where a press started, as far as swiping is concerned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StartTarget {
    /// Plain card surface (text, padding): may swipe.
    Card,
    /// Something the reader means to use or select: never swipes.
    Interactive,
}

/// What a pointer event means for the card.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum GestureStep {
    /// Not a swipe, or not decided yet: leave the event alone.
    None,
    /// The card follows the finger: offset it by this many CSS pixels and
    /// prevent the page's default for the event.
    Track(f64),
    /// Released past the threshold: run this action, once, and spring back.
    Fire(SwipeAction),
    /// The swipe ended without an action: spring back.
    Cancel,
}

/// The swipe state machine for one card. DOM-free.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct SwipeGesture {
    tracker: SwipeTracker,
    /// Whether the left (subscribe) side is on for the gesture under way.
    left_enabled: bool,
}

impl SwipeGesture {
    /// A pointer of `kind` went down at `(x, y)` on a screen
    /// `viewport_width` wide, on `target`. `subscribe` is whether the left
    /// swipe has anything to do (a member is signed in). Returns whether
    /// the card tracks this pointer.
    pub fn start(
        &mut self,
        kind: PointerKind,
        id: i32,
        (x, y): (f64, f64),
        viewport_width: f64,
        target: StartTarget,
        subscribe: bool,
    ) -> bool {
        if target == StartTarget::Interactive {
            // A press on a control while another finger drags is left to the
            // tracker; otherwise any stale gesture gives way to nothing.
            if !self.tracker.dragging() {
                self.tracker = SwipeTracker::default();
            }
            return false;
        }
        let tracked = self.tracker.down(kind, id, x, y, viewport_width);
        if tracked {
            self.left_enabled = subscribe;
        }
        tracked
    }

    /// The pointer moved to `(x, y)`.
    pub fn moved(&mut self, id: i32, (x, y): (f64, f64)) -> GestureStep {
        match self.tracker.move_to(id, x, y) {
            SwipeMove::Claim { dx } | SwipeMove::Drag { dx } => {
                // With nothing to do on the left, the card does not go that way.
                GestureStep::Track(if self.left_enabled { dx } else { dx.max(0.0) })
            }
            SwipeMove::None | SwipeMove::Undecided => GestureStep::None,
        }
    }

    /// The pointer went up over a card `card_width` wide.
    pub fn end(&mut self, id: i32, card_width: f64) -> GestureStep {
        match self.tracker.up(id, card_width) {
            SwipeEnd::Commit(SwipeDir::Left) if !self.left_enabled => GestureStep::Cancel,
            SwipeEnd::Commit(dir) => GestureStep::Fire(action_for(dir)),
            SwipeEnd::SpringBack => GestureStep::Cancel,
            SwipeEnd::None => GestureStep::None,
        }
    }

    /// The browser took the pointer (`pointercancel`).
    pub fn cancel(&mut self, id: i32) -> GestureStep {
        match self.tracker.cancel(id) {
            SwipeEnd::None => GestureStep::None,
            _ => GestureStep::Cancel,
        }
    }
}

/// Elements a swipe never starts on: links, controls, fields, pictures and
/// video, code, and anything marked editable or opted out.
const NO_SWIPE_SELECTOR: &str = "a, button, input, textarea, select, label, summary, \
     img, video, audio, iframe, canvas, pre, code, [contenteditable], [role=button], \
     [role=link], [data-no-swipe]";

/// Whether the reader has text selected.
fn text_selected() -> bool {
    web_sys::window()
        .and_then(|w| w.get_selection().ok().flatten())
        .is_some_and(|s| !s.is_collapsed())
}

/// Whether `el` scrolls sideways (a wide table, a code block's wrapper).
fn scrolls_sideways(el: &web_sys::Element) -> bool {
    if el.scroll_width() <= el.client_width() {
        return false;
    }
    web_sys::window()
        .and_then(|w| w.get_computed_style(el).ok().flatten())
        .and_then(|s| s.get_property_value("overflow-x").ok())
        .is_some_and(|o| o == "auto" || o == "scroll")
}

/// Classify the press target `target` inside the card `card`.
fn start_target(target: Option<web_sys::EventTarget>, card: &web_sys::Element) -> StartTarget {
    if text_selected() {
        return StartTarget::Interactive;
    }
    let Some(mut el) = target.and_then(|t| t.dyn_into::<web_sys::Element>().ok()) else {
        return StartTarget::Card;
    };
    if el
        .closest(NO_SWIPE_SELECTOR)
        .ok()
        .flatten()
        .is_some_and(|hit| card.contains(Some(&hit)))
    {
        return StartTarget::Interactive;
    }
    // A sideways-scrolling box between the press and the card owns the
    // horizontal gesture.
    while !el.is_same_node(Some(card)) {
        if scrolls_sideways(&el) {
            return StartTarget::Interactive;
        }
        match el.parent_element() {
            Some(parent) => el = parent,
            None => break,
        }
    }
    StartTarget::Card
}

/// Listeners attached by [`attach_swipe_actions`]; dropping it detaches them.
pub(crate) struct SwipeActionsGuard {
    _listeners: Vec<EventListener>,
}

/// The `touch-action` a swipeable card carries: vertical panning and pinch
/// zoom stay the browser's, horizontal travel is the card's to claim.
pub(crate) const CARD_TOUCH_ACTION: &str = "pan-y pinch-zoom";

/// Bind the swipe actions to `card`, driving `state` (the card's offset)
/// and calling `on_fire` once per committed swipe. `subscribe` says, at each
/// press, whether the left swipe has anything to do. The click that ends a
/// claimed swipe is swallowed, so a card that is a link does not follow it.
pub(crate) fn attach_swipe_actions(
    card: &web_sys::HtmlElement,
    state: RowSwipeState,
    subscribe: impl Fn() -> bool + 'static,
    on_fire: impl Fn(SwipeAction) + 'static,
) -> SwipeActionsGuard {
    let _ = card.style().set_property("touch-action", CARD_TOUCH_ACTION);
    let gesture = Rc::new(RefCell::new(SwipeGesture::default()));
    let swallow_click = Rc::new(Cell::new(false));
    let on_fire = Rc::new(on_fire);
    let settle = move || {
        state.settling.set(true);
        state.offset.set(0.0);
        // Back at rest once the spring has run: the card then carries no
        // transform at all (see `card_style`).
        crate::utils::set_timeout_once(
            move || {
                if state.offset.try_get_untracked() == Some(0.0) {
                    let _ = state.settling.try_set(false);
                }
            },
            SETTLE_MS,
        );
    };
    let point = |e: &web_sys::PointerEvent| (f64::from(e.client_x()), f64::from(e.client_y()));

    let down = {
        let gesture = gesture.clone();
        let swallow = swallow_click.clone();
        let card = card.clone();
        EventListener::new(&card.clone(), "pointerdown", move |e| {
            let Some(pe) = e.dyn_ref::<web_sys::PointerEvent>() else {
                return;
            };
            swallow.set(false);
            let width = web_sys::window()
                .and_then(|w| w.inner_width().ok())
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let target = start_target(pe.target(), &card);
            if gesture.borrow_mut().start(
                PointerKind::from_type(&pe.pointer_type()),
                pe.pointer_id(),
                point(pe),
                width,
                target,
                subscribe(),
            ) {
                state.settling.set(false);
            }
        })
    };
    let moved = {
        let gesture = gesture.clone();
        let card = card.clone();
        EventListener::new_with_options(
            &card.clone(),
            "pointermove",
            EventListenerOptions::enable_prevent_default(),
            move |e| {
                let Some(pe) = e.dyn_ref::<web_sys::PointerEvent>() else {
                    return;
                };
                if let GestureStep::Track(dx) =
                    gesture.borrow_mut().moved(pe.pointer_id(), point(pe))
                {
                    let _ = card.set_pointer_capture(pe.pointer_id());
                    e.prevent_default();
                    // Under reduced motion the card does not follow the
                    // finger; the action still fires on release.
                    if !state.reduced_motion {
                        state.offset.set(dx);
                    }
                }
            },
        )
    };
    let up = {
        let gesture = gesture.clone();
        let card = card.clone();
        let swallow = swallow_click.clone();
        EventListener::new(&card.clone(), "pointerup", move |e| {
            let Some(pe) = e.dyn_ref::<web_sys::PointerEvent>() else {
                return;
            };
            let width = card.get_bounding_client_rect().width();
            match gesture.borrow_mut().end(pe.pointer_id(), width) {
                GestureStep::Fire(action) => {
                    swallow.set(true);
                    settle();
                    on_fire(action);
                }
                GestureStep::Cancel => {
                    swallow.set(true);
                    settle();
                }
                GestureStep::None | GestureStep::Track(_) => {}
            }
        })
    };
    let cancel = {
        let gesture = gesture.clone();
        EventListener::new(card, "pointercancel", move |e| {
            let Some(pe) = e.dyn_ref::<web_sys::PointerEvent>() else {
                return;
            };
            if gesture.borrow_mut().cancel(pe.pointer_id()) == GestureStep::Cancel {
                settle();
            }
        })
    };
    let click = {
        let swallow = swallow_click.clone();
        EventListener::new_with_options(
            card,
            "click",
            EventListenerOptions {
                phase: EventListenerPhase::Capture,
                passive: false,
            },
            move |e| {
                if swallow.replace(false) {
                    e.prevent_default();
                    e.stop_propagation();
                }
            },
        )
    };
    SwipeActionsGuard {
        _listeners: vec![down, moved, up, cancel, click],
    }
}

/// Attach the swipe actions to the element behind `frame` once it is
/// mounted; detached with the owner. Returns the state the card renders its
/// offset from. `subscribe` is read at each press.
pub(crate) fn use_swipe_actions(
    frame: NodeRef<leptos::html::Div>,
    subscribe: impl Fn() -> bool + Clone + 'static,
    on_fire: impl Fn(SwipeAction) + Clone + 'static,
) -> RowSwipeState {
    let state = RowSwipeState::new();
    let guard: StoredValue<Option<SwipeActionsGuard>, LocalStorage> = StoredValue::new_local(None);
    Effect::new(move |_| {
        let Some(el) = frame.get() else {
            return;
        };
        if guard.with_value(Option::is_some) {
            return;
        }
        let el: web_sys::HtmlElement = el.unchecked_into();
        let g = attach_swipe_actions(&el, state, subscribe.clone(), on_fire.clone());
        guard.set_value(Some(g));
    });
    state
}

/// The hint revealed behind a card while it moves: what releasing it will
/// do, on the side the card is moving away from. Hidden at rest.
#[component]
pub fn SwipeHint(
    /// The card's swipe state.
    state: RowSwipeState,
    /// Whether the reader follows the topic now (for the left label).
    #[prop(into)]
    subscribed: Signal<bool>,
) -> impl IntoView {
    move || {
        state.revealing().map(|dir| {
            let side = match dir {
                SwipeDir::Right => "justify-start",
                SwipeDir::Left => "justify-end",
            };
            view! {
                <div
                    class=format!("absolute inset-0 rounded-lg bg-amber-500/20 flex items-center {side} px-5 text-amber-200 text-sm font-medium pointer-events-none")
                    aria-hidden="true"
                >
                    {hint_label(dir, subscribed.get())}
                </div>
            }
        })
    }
}

/// How long the spring back runs before the card is at rest (a little over
/// client-core's 180 ms transition).
const SETTLE_MS: i32 = 220;

/// Whether the card is away from rest: following a finger or springing back.
pub(crate) fn moving(state: RowSwipeState) -> bool {
    state.offset.get() != 0.0 || state.settling.get()
}

/// Inline style for a swipeable card's frame: while the card is moving,
/// clip it sideways so it never widens the page (`clip` makes no scroll box
/// and changes no layout). At rest nothing is clipped, so popovers and the
/// focus outline are drawn as before.
pub(crate) fn frame_style(moving: bool) -> &'static str {
    if moving {
        "overflow-x: clip;"
    } else {
        ""
    }
}

/// Inline style for the moving card: its offset, and an opaque background so
/// the hint does not show through a translucent card. At rest, nothing: no
/// transform, which would re-anchor fixed-position popovers inside the card.
pub(crate) fn card_style(state: RowSwipeState) -> String {
    if moving(state) {
        format!("{} background-color: rgb(31 41 55);", state.content_style())
    } else {
        String::new()
    }
}

/// Copy the absolute URL of `href` (a path from the site's root, base
/// included) and confirm with "Link copied", or say the browser refused.
pub(crate) fn copy_link(href: &str, toasts: crate::components::toast::ToastStore) {
    let origin = web_sys::window()
        .and_then(|w| w.location().origin().ok())
        .unwrap_or_default();
    crate::utils::clipboard::copy_with_toast(
        &format!("{origin}{href}"),
        "Link copied",
        crate::components::toast::ToastVariant::Success,
        toasts,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: f64 = 400.0;
    const CARD: f64 = 360.0;

    fn touch(g: &mut SwipeGesture, x: f64, y: f64) -> bool {
        g.start(PointerKind::Touch, 1, (x, y), W, StartTarget::Card, true)
    }

    /// Drive a gesture from `(200, 300)` through `moves`, then release.
    fn swipe(moves: &[(f64, f64)]) -> (Vec<GestureStep>, GestureStep) {
        let mut g = SwipeGesture::default();
        assert!(touch(&mut g, 200.0, 300.0));
        let steps = moves.iter().map(|&p| g.moved(1, p)).collect();
        (steps, g.end(1, CARD))
    }

    #[test]
    fn right_copies_and_left_toggles_the_subscription() {
        assert_eq!(action_for(SwipeDir::Right), SwipeAction::CopyLink);
        assert_eq!(action_for(SwipeDir::Left), SwipeAction::ToggleSubscription);
        assert_eq!(hint_label(SwipeDir::Right, false), "Copy link");
        assert_eq!(hint_label(SwipeDir::Left, false), "Subscribe");
        assert_eq!(hint_label(SwipeDir::Left, true), "Unsubscribe");
    }

    #[test]
    fn mostly_vertical_movement_is_the_pages_scroll() {
        let (steps, end) = swipe(&[(205.0, 330.0), (330.0, 340.0)]);
        assert!(
            steps.iter().all(|s| *s == GestureStep::None),
            "nothing tracked: {steps:?}"
        );
        assert_eq!(end, GestureStep::None, "and nothing fires");
    }

    #[test]
    fn a_short_swipe_does_nothing() {
        let (steps, end) = swipe(&[(220.0, 301.0), (260.0, 302.0)]);
        assert_eq!(steps.last(), Some(&GestureStep::Track(60.0)));
        assert_eq!(end, GestureStep::Cancel, "springs back, no action");
    }

    #[test]
    fn past_the_threshold_it_fires_once() {
        let (_, end) = swipe(&[(220.0, 301.0), (340.0, 305.0)]);
        assert_eq!(end, GestureStep::Fire(SwipeAction::CopyLink));
        let (_, end) = swipe(&[(180.0, 301.0), (60.0, 305.0)]);
        assert_eq!(end, GestureStep::Fire(SwipeAction::ToggleSubscription));

        let mut g = SwipeGesture::default();
        touch(&mut g, 200.0, 300.0);
        g.moved(1, (340.0, 300.0));
        assert_eq!(g.end(1, CARD), GestureStep::Fire(SwipeAction::CopyLink));
        assert_eq!(
            g.end(1, CARD),
            GestureStep::None,
            "a second release fires nothing"
        );
        assert_eq!(g.cancel(1), GestureStep::None);
    }

    #[test]
    fn a_press_in_the_edge_zone_is_the_browsers() {
        for x in [2.0, 20.0, W - 10.0] {
            let mut g = SwipeGesture::default();
            assert!(!touch(&mut g, x, 300.0), "x = {x}");
            assert_eq!(g.moved(1, (x + 200.0, 300.0)), GestureStep::None);
            assert_eq!(g.end(1, CARD), GestureStep::None);
        }
    }

    #[test]
    fn the_direction_locks_after_the_first_decision() {
        // Horizontal first: later vertical travel does not give it back.
        let (steps, end) = swipe(&[(230.0, 302.0), (340.0, 420.0)]);
        assert_eq!(steps[1], GestureStep::Track(140.0));
        assert_eq!(end, GestureStep::Fire(SwipeAction::CopyLink));
        // Vertical first: later horizontal travel is still the page's.
        let (steps, end) = swipe(&[(201.0, 320.0), (360.0, 322.0)]);
        assert_eq!(steps, vec![GestureStep::None, GestureStep::None]);
        assert_eq!(end, GestureStep::None);
    }

    #[test]
    fn controls_and_mice_never_swipe() {
        let mut g = SwipeGesture::default();
        assert!(!g.start(
            PointerKind::Touch,
            1,
            (200.0, 300.0),
            W,
            StartTarget::Interactive,
            true
        ));
        assert_eq!(g.moved(1, (360.0, 300.0)), GestureStep::None);
        assert_eq!(g.end(1, CARD), GestureStep::None);
        assert!(!g.start(
            PointerKind::Mouse,
            1,
            (200.0, 300.0),
            W,
            StartTarget::Card,
            true
        ));
        assert_eq!(g.moved(1, (360.0, 300.0)), GestureStep::None);
    }

    #[test]
    fn without_a_member_the_left_side_does_nothing() {
        let mut g = SwipeGesture::default();
        assert!(g.start(
            PointerKind::Touch,
            1,
            (200.0, 300.0),
            W,
            StartTarget::Card,
            false
        ));
        assert_eq!(
            g.moved(1, (60.0, 302.0)),
            GestureStep::Track(0.0),
            "the card stays put"
        );
        assert_eq!(g.end(1, CARD), GestureStep::Cancel);
        // Copying a link still works.
        assert!(g.start(
            PointerKind::Touch,
            1,
            (200.0, 300.0),
            W,
            StartTarget::Card,
            false
        ));
        g.moved(1, (340.0, 302.0));
        assert_eq!(g.end(1, CARD), GestureStep::Fire(SwipeAction::CopyLink));
    }

    #[test]
    fn the_frame_clips_only_while_the_card_moves() {
        assert_eq!(frame_style(false), "");
        assert_eq!(frame_style(true), "overflow-x: clip;");
    }
}
