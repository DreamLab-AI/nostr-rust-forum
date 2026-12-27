//! Swipe actions on a post card or topic row, for touch screens: swipe
//! right to copy a link to it, swipe left to subscribe to (or unsubscribe
//! from) its topic. A post card has a second step to the right: swiped further,
//! past a stretch where the card resists the finger ([`card_offset`]), it
//! copies the post's text and link together ([`post_block`]).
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
//! Every action stays reachable without swiping: each post has a "Link"
//! button (held down with the mouse or the space bar, it copies the text too)
//! and the topic has a subscribe button.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use gloo::events::{EventListener, EventListenerOptions, EventListenerPhase};
use leptos::prelude::*;
use wasm_bindgen::JsCast;

use crate::stores::subs_panel::swipe_label;
use crate::utils::swipe::{
    lock_decision, Lock, PointerKind, RowSwipeState, SwipeDir, SwipeEnd, SwipeMove, SwipeTracker,
    COMMIT_FRACTION,
};

/// How far above 1 the visual viewport's scale must be for the reader to
/// count as zoomed in (browsers report 1.0000x at rest).
const ZOOM_EPSILON: f64 = 0.01;

/// Whether a visual-viewport `scale` means the reader has zoomed in. Then the
/// page pans sideways under their finger and no swipe is ever claimed.
pub(crate) fn is_zoomed(scale: f64) -> bool {
    scale > 1.0 + ZOOM_EPSILON
}

/// What is known about a press when it lands.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Press {
    /// The pointer's kind; only a finger swipes.
    pub kind: PointerKind,
    /// The visual viewport's scale at the press.
    pub scale: f64,
    /// What the press landed on.
    pub target: StartTarget,
    /// Whether the reader has text selected.
    pub text_selected: bool,
}

impl Press {
    /// Whether this press may become a swipe at all: a finger, not zoomed
    /// in, on the card's plain surface, with no text selected.
    pub fn may_swipe(&self) -> bool {
        self.kind == PointerKind::Touch
            && !is_zoomed(self.scale)
            && self.target == StartTarget::Card
            && !self.text_selected
    }
}

/// What travel `(dx, dy)` from a press means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Claim {
    /// Too little travel to tell.
    Wait,
    /// The card takes the gesture.
    Swipe,
    /// The page (or the browser) keeps it.
    Page,
}

/// The claim decision for a press and its travel so far: never for a press
/// that may not swipe; otherwise the shared axis lock (horizontal travel
/// past the lock distance and clearly larger than vertical).
pub(crate) fn claim(press: &Press, dx: f64, dy: f64) -> Claim {
    if !press.may_swipe() {
        return Claim::Page;
    }
    match lock_decision(dx, dy) {
        Lock::Horizontal => Claim::Swipe,
        Lock::Vertical => Claim::Page,
        Lock::Undecided => Claim::Wait,
    }
}

/// What a committed swipe does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SwipeAction {
    /// Swipe right: copy a link to the post or topic.
    CopyLink,
    /// Swipe right past the resistance (post cards only): copy the post's
    /// text and its link as one block.
    CopyPost,
    /// Swipe left: subscribe to the topic, or unsubscribe.
    ToggleSubscription,
}

/// Fraction of the card's width the finger must travel right for the second
/// step ([`SwipeAction::CopyPost`]). The first commits at
/// [`COMMIT_FRACTION`]; between the two the card resists.
pub(crate) const SECOND_FRACTION: f64 = 0.55;

/// How far a resisting card moves per pixel of finger travel.
const RESISTANCE: f64 = 0.35;

/// How far the card moves per pixel once the resistance gives, until it is
/// back under the finger.
const CATCH_UP: f64 = 3.0;

/// Whether finger travel `dx` on a card `width` wide reaches the second step.
pub(crate) fn past_second(dx: f64, width: f64) -> bool {
    width > 0.0 && dx >= width * SECOND_FRACTION
}

/// Where a card `width` wide with two steps to the right sits for finger
/// travel `dx`: under the finger up to the first step, lagging behind it
/// (resistance) up to the second, then quickly back under it.
pub(crate) fn card_offset(dx: f64, width: f64) -> f64 {
    let first = width * COMMIT_FRACTION;
    let second = width * SECOND_FRACTION;
    if width <= 0.0 || dx <= first {
        dx
    } else if dx < second {
        first + (dx - first) * RESISTANCE
    } else {
        let held = first + (second - first) * RESISTANCE;
        (held + (dx - second) * CATCH_UP).min(dx)
    }
}

/// The action a swipe in direction `dir` (the way the finger moved) does;
/// `second` is whether it went on to the second step.
pub(crate) fn action_for(dir: SwipeDir, second: bool) -> SwipeAction {
    match dir {
        SwipeDir::Right if second => SwipeAction::CopyPost,
        SwipeDir::Right => SwipeAction::CopyLink,
        SwipeDir::Left => SwipeAction::ToggleSubscription,
    }
}

/// The hint revealed under a card moving in direction `dir`: what releasing
/// it will do. `second` is whether it is past the second step, `subscribed`
/// whether the reader follows the topic now.
pub(crate) fn hint_label(dir: SwipeDir, second: bool, subscribed: bool) -> &'static str {
    match action_for(dir, second) {
        SwipeAction::CopyLink => "Copy link",
        SwipeAction::CopyPost => "Copy text and link",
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
    /// The card follows the finger, which has travelled this many CSS pixels:
    /// move it and prevent the page's default for the event.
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
    /// The press under way and where it landed, until the card claims it.
    pending: Option<(Press, f64, f64)>,
    /// Whether the right side has a second step.
    two_step: bool,
    /// The finger's horizontal travel at the last tracked move.
    travel: f64,
}

impl SwipeGesture {
    /// A gesture for a card whose right side has a second step if `two_step`.
    pub fn new(two_step: bool) -> Self {
        Self {
            two_step,
            ..Self::default()
        }
    }

    /// Pointer `id` went down at `(x, y)` on a screen `viewport_width`
    /// wide ([`Press`] says what else is known). `subscribe` is whether the
    /// left swipe has anything to do (a member is signed in). Returns
    /// whether the card tracks this pointer.
    pub fn start(
        &mut self,
        press: Press,
        id: i32,
        (x, y): (f64, f64),
        viewport_width: f64,
        subscribe: bool,
    ) -> bool {
        if !press.may_swipe() {
            // A press that may not swipe while another finger drags is left
            // to the tracker; otherwise any stale gesture gives way.
            if !self.tracker.dragging() {
                self.tracker = SwipeTracker::default();
            }
            return false;
        }
        let tracked = self.tracker.down(press.kind, id, x, y, viewport_width);
        if tracked {
            self.left_enabled = subscribe;
            self.pending = Some((press, x, y));
            self.travel = 0.0;
        }
        tracked
    }

    /// The pointer moved to `(x, y)`, with the visual viewport at `scale`.
    /// A reader who zoomed in before the card claimed the gesture keeps it
    /// for panning.
    pub fn moved(&mut self, id: i32, (x, y): (f64, f64), scale: f64) -> GestureStep {
        if !self.tracker.dragging() {
            let Some((press, x0, y0)) = self.pending else {
                return GestureStep::None;
            };
            // The claim is decided afresh at each move until it is made: the
            // reader may have zoomed in since the press.
            match claim(&Press { scale, ..press }, x - x0, y - y0) {
                Claim::Wait => return GestureStep::None,
                Claim::Page => {
                    self.tracker = SwipeTracker::default();
                    self.pending = None;
                    return GestureStep::None;
                }
                Claim::Swipe => self.pending = None,
            }
        }
        match self.tracker.move_to(id, x, y) {
            SwipeMove::Claim { dx } | SwipeMove::Drag { dx } => {
                self.travel = dx;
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
            SwipeEnd::Commit(dir) => {
                let second = self.two_step && past_second(self.travel, card_width);
                GestureStep::Fire(action_for(dir, second))
            }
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

/// The same for a topic row, whose whole surface is its link: everything
/// but links.
const NO_SWIPE_ROW_SELECTOR: &str = "button, input, textarea, select, label, summary, \
     img, video, audio, iframe, canvas, pre, code, [contenteditable], [role=button], \
     [data-no-swipe]";

/// What kind of element a swipe is bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SwipeSurface {
    /// A post card: a press on any link inside it never swipes.
    Card,
    /// A topic row that is one big link: its link may swipe, its buttons not.
    Row,
}

/// The class on the root element while the reader is zoomed in: swipeable
/// elements then give every touch back to the browser (`style.css`).
const ZOOMED_CLASS: &str = "swipe-zoomed";

/// The attribute every swipeable element carries (the zoomed rule's hook).
const SWIPE_ATTR: &str = "data-swipe";

/// The visual viewport's scale now (1 where the API is missing).
fn viewport_scale() -> f64 {
    web_sys::window()
        .and_then(|w| w.visual_viewport())
        .map_or(1.0, |v| v.scale())
}

thread_local! {
    static ZOOM_WATCH: Cell<bool> = const { Cell::new(false) };
}

/// Keep [`ZOOMED_CLASS`] on the root element in step with the visual
/// viewport's scale. Installed once, for the life of the page.
fn ensure_zoom_watch() {
    if ZOOM_WATCH.with(|w| w.replace(true)) {
        return;
    }
    let Some(window) = web_sys::window() else {
        return;
    };
    let sync = || {
        let zoomed = is_zoomed(viewport_scale());
        if let Some(root) = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.document_element())
        {
            let _ = root.class_list().toggle_with_force(ZOOMED_CLASS, zoomed);
        }
    };
    sync();
    if let Some(viewport) = window.visual_viewport() {
        EventListener::new(&viewport, "resize", move |_| sync()).forget();
    }
}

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

/// Classify the press target `target` inside the swipeable `card`.
fn start_target(
    target: Option<web_sys::EventTarget>,
    card: &web_sys::Element,
    surface: SwipeSurface,
) -> StartTarget {
    let Some(mut el) = target.and_then(|t| t.dyn_into::<web_sys::Element>().ok()) else {
        return StartTarget::Card;
    };
    let selector = match surface {
        SwipeSurface::Card => NO_SWIPE_SELECTOR,
        SwipeSurface::Row => NO_SWIPE_ROW_SELECTOR,
    };
    if el
        .closest(selector)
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

/// Bind the swipe actions to `card` (a [`SwipeSurface`], styled with
/// [`frame_style`]), driving `state`
/// (the card's offset) and calling `on_fire` once per committed swipe.
/// `subscribe` says, at each press, whether the left swipe has anything to
/// do. With `second`, the right side has a second step and the signal says
/// whether the card is past it. The click that ends a claimed swipe is swallowed, so a card that is
/// a link does not follow it.
pub(crate) fn attach_swipe_actions(
    card: &web_sys::HtmlElement,
    surface: SwipeSurface,
    state: RowSwipeState,
    second: Option<RwSignal<bool>>,
    subscribe: impl Fn() -> bool + 'static,
    on_fire: impl Fn(SwipeAction) + 'static,
) -> SwipeActionsGuard {
    ensure_zoom_watch();
    let _ = card.set_attribute(SWIPE_ATTR, "");
    let gesture = Rc::new(RefCell::new(SwipeGesture::new(second.is_some())));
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
            let kind = PointerKind::from_type(&pe.pointer_type());
            // Only a finger is worth inspecting the page for.
            let press = Press {
                kind,
                scale: viewport_scale(),
                target: if kind == PointerKind::Touch {
                    start_target(pe.target(), &card, surface)
                } else {
                    StartTarget::Interactive
                },
                text_selected: kind == PointerKind::Touch && text_selected(),
            };
            if gesture
                .borrow_mut()
                .start(press, pe.pointer_id(), point(pe), width, subscribe())
            {
                state.settling.set(false);
                if let Some(second) = second {
                    second.set(false);
                }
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
                    gesture
                        .borrow_mut()
                        .moved(pe.pointer_id(), point(pe), viewport_scale())
                {
                    let _ = card.set_pointer_capture(pe.pointer_id());
                    e.prevent_default();
                    // Under reduced motion the card does not follow the
                    // finger; the action still fires on release.
                    if state.reduced_motion {
                        return;
                    }
                    let Some(second) = second else {
                        state.offset.set(dx);
                        return;
                    };
                    let width = card.get_bounding_client_rect().width();
                    let past = past_second(dx, width);
                    if second.get_untracked() != past {
                        second.set(past);
                    }
                    state.offset.set(card_offset(dx, width));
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
/// offset from. `second` gives the right side its second step (see
/// [`attach_swipe_actions`]). `subscribe` is read at each press.
pub(crate) fn use_swipe_actions(
    frame: NodeRef<leptos::html::Div>,
    surface: SwipeSurface,
    second: Option<RwSignal<bool>>,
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
        let g = attach_swipe_actions(
            &el,
            surface,
            state,
            second,
            subscribe.clone(),
            on_fire.clone(),
        );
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
    /// Whether the card is past the second step to the right.
    #[prop(into)]
    second: Signal<bool>,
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
            // The second step shows a stronger strip as well as its own words.
            let past = second.get();
            let strip = if past { "bg-amber-500/40" } else { "bg-amber-500/20" };
            view! {
                <div
                    class=format!("absolute inset-0 rounded-lg {strip} flex items-center {side} px-5 text-amber-200 text-sm font-medium pointer-events-none")
                    aria-hidden="true"
                >
                    {hint_label(dir, past, subscribed.get())}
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

/// Inline style for a swipeable card's frame. Vertical panning and pinch zoom
/// stay the browser's and horizontal travel is the card's to claim; this has
/// to be here in every state, as setting `style` replaces whatever else set
/// `touch-action` on the element, and without it the browser takes the
/// swipe. While the card is moving, clip it sideways so it never widens the page (`clip` makes no scroll box
/// and changes no layout). At rest nothing is clipped, so popovers and the
/// focus outline are drawn as before.
pub(crate) fn frame_style(moving: bool) -> &'static str {
    if moving {
        "touch-action: pan-y pinch-zoom; overflow-x: clip;"
    } else {
        "touch-action: pan-y pinch-zoom;"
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

/// The absolute URL of `href` (a path from the site's root, base included).
fn absolute_url(href: &str) -> String {
    let origin = web_sys::window()
        .and_then(|w| w.location().origin().ok())
        .unwrap_or_default();
    format!("{origin}{href}")
}

/// Copy the absolute URL of `href` (a path from the site's root, base
/// included) and confirm with "Link copied", or say the browser refused.
pub(crate) fn copy_link(href: &str, toasts: crate::components::toast::ToastStore) {
    crate::utils::clipboard::copy_with_toast(
        &absolute_url(href),
        "Link copied",
        crate::components::toast::ToastVariant::Success,
        toasts,
    );
}

/// A post as a block to paste elsewhere: its text as a Markdown quote, a
/// blank line, then its link. A post with no text is just the link.
pub(crate) fn post_block(text: &str, url: &str) -> String {
    let text = text.trim();
    if text.is_empty() {
        return url.to_string();
    }
    let mut block = String::with_capacity(text.len() + url.len() + 16);
    for line in text.lines() {
        block.push_str(format!("> {line}").trim_end());
        block.push('\n');
    }
    block.push('\n');
    block.push_str(url);
    block
}

/// Copy `text` and the absolute URL of `href` as one [`post_block`], and
/// confirm or say the browser refused.
pub(crate) fn copy_post(text: &str, href: &str, toasts: crate::components::toast::ToastStore) {
    crate::utils::clipboard::copy_with_toast(
        &post_block(text, &absolute_url(href)),
        "Text and link copied",
        crate::components::toast::ToastVariant::Success,
        toasts,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: f64 = 400.0;
    const CARD: f64 = 360.0;

    fn finger() -> Press {
        Press {
            kind: PointerKind::Touch,
            scale: 1.0,
            target: StartTarget::Card,
            text_selected: false,
        }
    }

    fn touch(g: &mut SwipeGesture, x: f64, y: f64) -> bool {
        g.start(finger(), 1, (x, y), W, true)
    }

    /// Drive a gesture from `(200, 300)` through `moves`, then release.
    fn swipe(moves: &[(f64, f64)]) -> (Vec<GestureStep>, GestureStep) {
        let mut g = SwipeGesture::default();
        assert!(touch(&mut g, 200.0, 300.0));
        let steps = moves.iter().map(|&p| g.moved(1, p, 1.0)).collect();
        (steps, g.end(1, CARD))
    }

    #[test]
    fn only_a_plain_finger_press_may_swipe() {
        assert!(finger().may_swipe());
        for (press, why) in [
            (
                Press {
                    kind: PointerKind::Pen,
                    ..finger()
                },
                "a pen",
            ),
            (
                Press {
                    kind: PointerKind::Mouse,
                    ..finger()
                },
                "a mouse",
            ),
            (
                Press {
                    scale: 1.5,
                    ..finger()
                },
                "zoomed in",
            ),
            (
                Press {
                    target: StartTarget::Interactive,
                    ..finger()
                },
                "a control",
            ),
            (
                Press {
                    text_selected: true,
                    ..finger()
                },
                "text selected",
            ),
        ] {
            assert!(!press.may_swipe(), "{why}");
            assert_eq!(claim(&press, 80.0, 0.0), Claim::Page, "{why}");
        }
        assert!(
            Press {
                scale: 1.005,
                ..finger()
            }
            .may_swipe(),
            "a browser's rounding at rest is not zoom"
        );
    }

    #[test]
    fn the_claim_waits_for_distance_then_follows_the_axis() {
        let p = finger();
        assert_eq!(claim(&p, 6.0, 1.0), Claim::Wait, "too little travel");
        assert_eq!(claim(&p, 40.0, 4.0), Claim::Swipe);
        assert_eq!(claim(&p, -40.0, 4.0), Claim::Swipe);
        assert_eq!(claim(&p, 30.0, 20.0), Claim::Page, "mostly vertical");
        assert_eq!(claim(&p, 2.0, 30.0), Claim::Page);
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
    fn past_the_threshold_right_copies_and_left_subscribes_once() {
        let (_, end) = swipe(&[(220.0, 301.0), (340.0, 305.0)]);
        assert_eq!(end, GestureStep::Fire(SwipeAction::CopyLink));
        let (_, end) = swipe(&[(180.0, 301.0), (60.0, 305.0)]);
        assert_eq!(end, GestureStep::Fire(SwipeAction::ToggleSubscription));

        let mut g = SwipeGesture::default();
        touch(&mut g, 200.0, 300.0);
        g.moved(1, (340.0, 300.0), 1.0);
        assert_eq!(g.end(1, CARD), GestureStep::Fire(SwipeAction::CopyLink));
        assert_eq!(
            g.end(1, CARD),
            GestureStep::None,
            "a second release fires nothing"
        );
        assert_eq!(g.cancel(1), GestureStep::None);
    }

    /// Release a rightward drag of `dx` on a card with or without a second step.
    fn release_at(two_step: bool, dx: f64) -> GestureStep {
        let mut g = SwipeGesture::new(two_step);
        assert!(g.start(finger(), 1, (30.0, 300.0), W, true));
        g.moved(1, (30.0 + dx, 300.0), 1.0);
        g.end(1, CARD)
    }

    #[test]
    fn a_longer_right_swipe_on_a_post_copies_its_text_too() {
        let first = CARD * COMMIT_FRACTION;
        let second = CARD * SECOND_FRACTION;
        assert_eq!(release_at(true, first - 1.0), GestureStep::Cancel);
        for dx in [first + 1.0, second - 1.0] {
            assert_eq!(
                release_at(true, dx),
                GestureStep::Fire(SwipeAction::CopyLink)
            );
        }
        assert_eq!(
            release_at(true, second + 1.0),
            GestureStep::Fire(SwipeAction::CopyPost)
        );
        assert_eq!(
            release_at(false, second + 100.0),
            GestureStep::Fire(SwipeAction::CopyLink),
            "a topic row has one step"
        );
    }

    #[test]
    fn dragging_back_leaves_the_second_step_and_left_has_none() {
        let mut g = SwipeGesture::new(true);
        assert!(g.start(finger(), 1, (30.0, 300.0), W, true));
        g.moved(1, (330.0, 300.0), 1.0);
        g.moved(1, (180.0, 300.0), 1.0);
        assert_eq!(g.end(1, CARD), GestureStep::Fire(SwipeAction::CopyLink));

        assert!(g.start(finger(), 1, (370.0, 300.0), W, true));
        g.moved(1, (40.0, 300.0), 1.0);
        assert_eq!(
            g.end(1, CARD),
            GestureStep::Fire(SwipeAction::ToggleSubscription)
        );
    }

    #[test]
    fn the_card_resists_between_the_steps_then_catches_up() {
        let first = CARD * COMMIT_FRACTION;
        let second = CARD * SECOND_FRACTION;
        assert_eq!(card_offset(-200.0, CARD), -200.0, "never to the left");
        assert_eq!(card_offset(first, CARD), first, "free up to the first");
        let held = card_offset(second - 0.01, CARD);
        assert!(held > first && held < second - 40.0, "lags: {held}");
        assert!(
            (card_offset(second, CARD) - held).abs() < 0.1,
            "no jump where it gives"
        );
        assert_eq!(card_offset(300.0, CARD), 300.0, "back under the finger");
        let mut last = 0.0;
        for dx in 1..=360 {
            let at = card_offset(f64::from(dx), CARD);
            assert!(at > last, "always moves with the finger, at {dx}");
            last = at;
        }
    }

    #[test]
    fn the_frame_keeps_its_touch_action_in_every_state() {
        for moving in [false, true] {
            let style = frame_style(moving);
            assert!(
                style.contains("touch-action: pan-y pinch-zoom;"),
                "moving = {moving}: {style}"
            );
        }
        assert!(!frame_style(false).contains("overflow"), "no clip at rest");
    }

    #[test]
    fn the_hint_names_each_step() {
        assert_eq!(hint_label(SwipeDir::Right, false, false), "Copy link");
        assert_eq!(
            hint_label(SwipeDir::Right, true, false),
            "Copy text and link"
        );
        assert_eq!(hint_label(SwipeDir::Left, false, true), "Unsubscribe");
    }

    #[test]
    fn a_post_block_quotes_the_text_above_the_link() {
        let url = "https://forum.example/a/b/c?focus=ff";
        assert_eq!(
            post_block("Hello\r\n\n> quoted\nbye\n\n", url),
            format!("> Hello\n>\n> > quoted\n> bye\n\n{url}")
        );
        assert_eq!(post_block(" \n", url), url, "no text: just the link");
    }

    #[test]
    fn a_press_in_the_edge_zone_is_the_browsers() {
        for x in [2.0, 20.0, W - 10.0] {
            let mut g = SwipeGesture::default();
            assert!(!touch(&mut g, x, 300.0), "x = {x}");
            assert_eq!(g.moved(1, (x + 200.0, 300.0), 1.0), GestureStep::None);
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
    fn controls_pens_and_mice_never_swipe() {
        for press in [
            Press {
                target: StartTarget::Interactive,
                ..finger()
            },
            Press {
                kind: PointerKind::Pen,
                ..finger()
            },
            Press {
                kind: PointerKind::Mouse,
                ..finger()
            },
        ] {
            let mut g = SwipeGesture::default();
            assert!(!g.start(press, 1, (200.0, 300.0), W, true), "{press:?}");
            assert_eq!(g.moved(1, (360.0, 300.0), 1.0), GestureStep::None);
            assert_eq!(g.end(1, CARD), GestureStep::None);
        }
    }

    #[test]
    fn a_zoomed_reader_pans_instead_of_swiping() {
        let mut g = SwipeGesture::default();
        assert!(!g.start(
            Press {
                scale: 2.0,
                ..finger()
            },
            1,
            (200.0, 300.0),
            W,
            true
        ));
        assert_eq!(g.moved(1, (360.0, 300.0), 2.0), GestureStep::None);
        assert_eq!(g.end(1, CARD), GestureStep::None);
        // Zoomed after the press, before the card claimed: still the page's.
        let mut g = SwipeGesture::default();
        assert!(touch(&mut g, 200.0, 300.0));
        assert_eq!(g.moved(1, (205.0, 300.0), 1.8), GestureStep::None);
        assert_eq!(g.moved(1, (360.0, 300.0), 1.8), GestureStep::None);
        assert_eq!(g.end(1, CARD), GestureStep::None);
    }

    #[test]
    fn without_a_member_the_left_side_does_nothing() {
        let mut g = SwipeGesture::default();
        assert!(g.start(finger(), 1, (200.0, 300.0), W, false));
        assert_eq!(
            g.moved(1, (60.0, 302.0), 1.0),
            GestureStep::Track(0.0),
            "the card stays put"
        );
        assert_eq!(g.end(1, CARD), GestureStep::Cancel);
        // Copying a link still works.
        assert!(g.start(finger(), 1, (200.0, 300.0), W, false));
        g.moved(1, (340.0, 302.0), 1.0);
        assert_eq!(g.end(1, CARD), GestureStep::Fire(SwipeAction::CopyLink));
    }
}
