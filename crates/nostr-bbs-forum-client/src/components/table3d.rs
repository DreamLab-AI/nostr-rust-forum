//! The 3D poker table: a Three.js scene of the same seat view and log the DOM
//! table renders, for members who switch it on (Settings is not involved: the
//! table page carries the toggle, stored as `poker_table_3d`). It seats a
//! heads-up table or a group table of three to six (ADR-2043).
//!
//! The scene lives in `js/table3d/` and three.js in `assets/vendor/`; neither
//! is loaded until this component mounts. The seam is the wasm-bindgen
//! snippet `js/table3d.js`, which dynamic-imports the scene and passes JSON
//! strings both ways, as `js/poker-table.js` does for the engine: Rust holds
//! one opaque handle and never a JavaScript object graph.
//!
//! The view stays authoritative. The scene animates the log entries it has
//! not yet shown and reports `busy` while it does, so the page can hold the
//! action buttons until the river has landed. Anything the scene cannot do —
//! no GPU backend, a failed start, a lost device — reports back as
//! [`Table3dStatus::Failed`], and the page shows the DOM table, which is
//! always rendered anyway as the accessible text layer.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use leptos::prelude::*;
use send_wrapper::SendWrapper;
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::spawn_local;

use crate::components::fx::RenderTier;
use crate::poker::{LogEntry, SeatView};

// -- JS interop with the scene -------------------------------------------------

// `js/table3d.js` statically imports `./librepoker/poker.js` from its own
// snippet directory (`snippets/nostr-bbs-forum-client-<hash>/js/`). wasm-bindgen
// writes a local snippet only under the crate that declares it, and the engine's
// declarations now live in `nostr-bbs-client-core`, so this crate declares the
// file as well; without it the import 404s and the whole module graph (and so
// the app) fails to load.
#[wasm_bindgen(module = "/js/librepoker/poker.js")]
extern "C" {
    #[wasm_bindgen(js_name = cardName)]
    fn librepoker_card_name(card: u32) -> String;
}

#[wasm_bindgen(module = "/js/table3d.js")]
extern "C" {
    #[wasm_bindgen(js_name = table3dInit, catch)]
    async fn table3d_init(
        canvas: &web_sys::HtmlCanvasElement,
        opts_json: &str,
    ) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(js_name = table3dUpdate)]
    fn table3d_update(handle: &JsValue, frame_json: &str) -> String;

    #[wasm_bindgen(js_name = table3dSetOptions)]
    fn table3d_set_options(handle: &JsValue, opts_json: &str) -> String;

    #[wasm_bindgen(js_name = table3dOnEvent)]
    fn table3d_on_event(handle: &JsValue, cb: &Closure<dyn FnMut(String)>);

    #[wasm_bindgen(js_name = table3dDispose)]
    fn table3d_dispose(handle: &JsValue);
}

/// The closure the scene calls with each event, kept alive beside the handle.
type EventListener = Closure<dyn FnMut(String)>;

// -- Pure helpers ----------------------------------------------------------------

/// The GPU API the scene starts on. three's `WebGPURenderer` drives both; the
/// WebGL 2 backend is its `forceWebGL` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Backend {
    /// WebGPU.
    #[serde(rename = "webgpu")]
    WebGpu,
    /// WebGL 2.
    #[serde(rename = "webgl")]
    WebGl,
}

impl Backend {
    /// The backend's name as the scene reports it: `webgpu` or `webgl`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WebGpu => "webgpu",
            Self::WebGl => "webgl",
        }
    }

    /// Read a backend name from the scene; `None` for anything else.
    pub fn parse(s: &str) -> Option<Self> {
        [Self::WebGpu, Self::WebGl]
            .into_iter()
            .find(|b| b.as_str() == s)
    }

    /// A label for people: `WebGPU`, `WebGL 2`.
    pub fn label(self) -> &'static str {
        match self {
            Self::WebGpu => "WebGPU",
            Self::WebGl => "WebGL 2",
        }
    }
}

/// The backend for the app's render tier: WebGPU where the hero probed it,
/// WebGL 2 on the canvas tier when the browser has it, and nothing on the
/// CSS-only tier (reduced motion, or no canvas worth driving), where the DOM
/// table stays.
pub fn choose_backend(tier: RenderTier, webgl2: bool) -> Option<Backend> {
    match tier {
        RenderTier::WebGPU => Some(Backend::WebGpu),
        RenderTier::Canvas2D if webgl2 => Some(Backend::WebGl),
        RenderTier::Canvas2D | RenderTier::CSSOnly => None,
    }
}

/// Whether the browser exposes WebGL 2 at all. A cheap global check, not a
/// context: a blocklisted GPU still fails at init, and init failure falls
/// back to the DOM table.
pub fn has_webgl2() -> bool {
    web_sys::window()
        .and_then(|w| js_sys::Reflect::get(&w, &"WebGL2RenderingContext".into()).ok())
        .is_some_and(|v| !v.is_undefined() && !v.is_null())
}

/// The backend this browser offers the 3D table, if any.
pub fn available_backend(tier: RenderTier) -> Option<Backend> {
    choose_backend(tier, has_webgl2())
}

/// One frame for the scene: what the table shows now and how it got there.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Frame<'a> {
    /// Changes from one hand to the next (the shuffle's seed or commitment):
    /// two hands can show identical views, so the view alone cannot say a new
    /// hand began.
    pub hand_key: &'a str,
    /// The seat view, exactly as the engine serialises it.
    pub view: &'a SeatView,
    /// The hand's whole log so far.
    pub log: &'a [LogEntry],
}

/// The JSON frame the scene's `update` takes.
pub fn frame_json(hand_key: &str, view: &SeatView, log: &[LogEntry]) -> String {
    serde_json::to_string(&Frame {
        hand_key,
        view,
        log,
    })
    .unwrap_or_else(|_| "null".to_string())
}

/// What the scene starts with.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InitOptions {
    /// The GPU API to start on.
    pub backend: Backend,
    /// `auto`, `low` or `high`: real-time shadows and bumped felt, or not.
    pub quality: &'static str,
    /// Animate with short crossfades instead of motion.
    pub reduced_motion: bool,
    /// The four-colour deck (green clubs, blue diamonds).
    pub four_colour: bool,
    /// Let touch drag the camera (the page then stops scrolling under it).
    pub free_look: bool,
}

/// The options that change while the table is up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveOptions {
    /// As [`InitOptions::reduced_motion`].
    pub reduced_motion: bool,
    /// As [`InitOptions::four_colour`].
    pub four_colour: bool,
    /// As [`InitOptions::free_look`].
    pub free_look: bool,
}

/// What a tap on the table landed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickTarget {
    /// The hero's own hole cards.
    HeroCards,
    /// The pot in the middle.
    Pot,
    /// The hero's stack.
    Stack,
    /// Another seat: its cards, its stack, or the rail in front of it.
    Seat,
}

/// A tap on the table: what, and whose (`None` for the pot).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pick {
    /// The thing tapped.
    pub target: PickTarget,
    /// The engine seat it belongs to.
    pub seat: Option<u32>,
}

/// The most seats the scene lays out: the group table maximum.
pub const MAX_SEATS: u32 = 6;

/// The frame for a group table of `seats` before its first hand: no view,
/// only the size (`table3d/director.js` `emptySize`), so the scene rings its
/// seats from the start. Heads-up, and any size the scene does not lay out,
/// need none: the scene's empty table is heads-up.
pub fn empty_frame(seats: u32) -> Option<String> {
    (3..=MAX_SEATS)
        .contains(&seats)
        .then(|| serde_json::json!({ "seats": seats }).to_string())
}

/// A group of cards the member can lift up for a closer look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeekGroup {
    /// The hero's own hole cards.
    Hole,
    /// The community cards dealt so far.
    Board,
    /// The other seat's cards heads-up, once shown at showdown.
    Villain,
    /// At a group table, this engine seat's cards, once shown (below
    /// [`MAX_SEATS`], never the hero's own).
    Seat(u32),
}

/// The scene's names for [`PeekGroup::Seat`], by engine seat.
const SEAT_GROUPS: [&str; MAX_SEATS as usize] =
    ["seat0", "seat1", "seat2", "seat3", "seat4", "seat5"];

impl PeekGroup {
    /// Every group the scene can show, in tab order.
    pub fn all() -> impl Iterator<Item = Self> {
        [Self::Hole, Self::Board, Self::Villain]
            .into_iter()
            .chain((0..MAX_SEATS).map(Self::Seat))
    }

    /// The group's name in the scene's events and the `data-t3d-peek` buttons.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hole => "hole",
            Self::Board => "board",
            Self::Villain => "villain",
            Self::Seat(n) => SEAT_GROUPS.get(n as usize).copied().unwrap_or("seat"),
        }
    }

    /// Read a group name from the scene; `None` for anything else.
    pub fn parse(s: &str) -> Option<Self> {
        Self::all().find(|g| g.as_str() == s)
    }

    /// The group in words, as the inspect announcement and its button say it.
    pub fn label(self) -> String {
        match self {
            Self::Hole => "your hole cards".into(),
            Self::Board => "the board".into(),
            Self::Villain => "their cards".into(),
            Self::Seat(n) => format!("seat {}'s cards", n + 1),
        }
    }

    /// As [`label`](Self::label), naming a group seat by its player when
    /// `names` (by engine seat) has one.
    pub fn label_named(self, names: &[String]) -> String {
        match self {
            Self::Seat(n) => match names.get(n as usize).filter(|s| !s.is_empty()) {
                Some(name) => format!("{name}'s cards"),
                None => self.label(),
            },
            _ => self.label(),
        }
    }
}

/// A group of cards lifted for inspection (`inspecting`) or dropped back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peek {
    /// Which group.
    pub group: PeekGroup,
    /// Lifted (true) or dropped back to the felt (false).
    pub inspecting: bool,
    /// The group's cards, as engine card numbers.
    pub cards: Vec<u8>,
}

/// The live-region text for a [`Peek`], naming cards with `name` (the
/// engine's `card_name` in the page): "Inspecting your hole cards: A♠ K♥",
/// or nothing once the cards are back on the felt.
pub fn peek_text(peek: &Peek, name: impl Fn(u8) -> String) -> String {
    peek_text_named(peek, name, &[])
}

/// As [`peek_text`], naming a group seat's cards by its player from `seats`
/// (display names by engine seat): "Inspecting Ada's cards: Q♦ Q♣".
pub fn peek_text_named(peek: &Peek, name: impl Fn(u8) -> String, seats: &[String]) -> String {
    if !peek.inspecting {
        return String::new();
    }
    let group = peek.group.label_named(seats);
    let cards: Vec<String> = peek.cards.iter().map(|&c| name(c)).collect();
    if cards.is_empty() {
        format!("Inspecting {group}")
    } else {
        format!("Inspecting {group}: {}", cards.join(" "))
    }
}

/// An event from the scene.
#[derive(Debug, Clone, PartialEq)]
pub enum Table3dEvent {
    /// Started; the backend actually in use (WebGPU can fall back on its own).
    Ready(Backend),
    /// Animating log entries the member has not seen yet (true), or settled.
    Busy(bool),
    /// A tap on something worth a tap.
    Pick(Pick),
    /// A group of cards was lifted for inspection, or dropped back.
    Peek(Peek),
    /// The adaptive pixel ratio moved to this value.
    Quality(f64),
    /// The GPU device or context was lost; the scene has stopped.
    Lost(String),
    /// Something failed inside the scene.
    Error(String),
}

#[derive(Deserialize)]
struct RawEvent {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    backend: Option<String>,
    #[serde(default)]
    value: Option<bool>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    seat: Option<u32>,
    #[serde(default)]
    dpr: Option<f64>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    inspecting: Option<bool>,
    #[serde(default)]
    cards: Option<Vec<u8>>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

/// Read one event the scene sent; `None` for anything unrecognised.
pub fn parse_event(json: &str) -> Option<Table3dEvent> {
    let raw: RawEvent = serde_json::from_str(json).ok()?;
    Some(match raw.kind.as_str() {
        "ready" => Table3dEvent::Ready(Backend::parse(raw.backend.as_deref()?)?),
        "busy" => Table3dEvent::Busy(raw.value?),
        "pick" => Table3dEvent::Pick(Pick {
            target: match raw.target.as_deref()? {
                "heroCards" => PickTarget::HeroCards,
                "pot" => PickTarget::Pot,
                "stack" => PickTarget::Stack,
                "seat" => PickTarget::Seat,
                _ => return None,
            },
            seat: raw.seat,
        }),
        "peek" => Table3dEvent::Peek(Peek {
            group: PeekGroup::parse(raw.group.as_deref()?)?,
            inspecting: raw.inspecting?,
            cards: raw.cards.unwrap_or_default(),
        }),
        "quality" => Table3dEvent::Quality(raw.dpr?),
        "lost" => Table3dEvent::Lost(raw.reason.unwrap_or_default()),
        "error" => Table3dEvent::Error(raw.error.unwrap_or_default()),
        _ => return None,
    })
}

/// Read the `{"error": …}` a seam call returned, if it was one.
pub fn seam_error(reply: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(reply).ok()?;
    v.get("error")?.as_str().map(str::to_string)
}

/// Where the scene stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Table3dStatus {
    /// Loading three.js and compiling the scene.
    Loading,
    /// Drawing, on this backend.
    Ready(Backend),
    /// It could not start, or stopped: the DOM table shows instead.
    Failed(String),
}

impl Table3dStatus {
    /// Whether the 3D table is drawing.
    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Ready(_))
    }

    /// Whether the 3D table gave up.
    pub fn is_failed(&self) -> bool {
        matches!(self, Self::Failed(_))
    }
}

/// Whether the OS asks for reduced motion.
fn os_reduced_motion() -> bool {
    web_sys::window()
        .and_then(|w| {
            w.match_media("(prefers-reduced-motion: reduce)")
                .ok()
                .flatten()
        })
        .is_some_and(|mq| mq.matches())
}

// -- The component ---------------------------------------------------------------

/// The 3D table over a canvas, with its DOM labels pinned to the scene.
///
/// `frame` is the JSON from [`frame_json`] (or `None` for an empty table);
/// `busy` and `status` are written by the component for the page to read.
/// `four_colour` and `free_look` may change while the table is up.
#[component]
pub fn Table3d(
    /// The frame to show.
    #[prop(into)]
    frame: Signal<Option<String>>,
    /// The backend to start on (from [`available_backend`]).
    backend: Backend,
    /// Set while the scene animates entries the member has not seen.
    busy: RwSignal<bool>,
    /// Where the scene stands.
    status: RwSignal<Table3dStatus>,
    /// Every seat's label, by engine seat: the hero's is "You". Two for a
    /// heads-up table, three to six at a group table.
    #[prop(into)]
    names: Signal<Vec<String>>,
    /// The chip unit printed after amounts: `chips`, `DREAM`.
    unit: &'static str,
    /// The four-colour deck.
    #[prop(into)]
    four_colour: Signal<bool>,
    /// Touch may orbit the camera.
    #[prop(into)]
    free_look: Signal<bool>,
    /// Called when the member taps something on the table.
    #[prop(optional)]
    on_pick: Option<Callback<Pick>>,
) -> impl IntoView {
    let prefs = crate::stores::preferences::use_preferences();
    let reduced = Memo::new(move |_| prefs.with(|p| p.reduced_motion) || os_reduced_motion());
    // what is lifted for inspection, in words, for the live region
    let peek_live = RwSignal::new(String::new());

    let canvas_ref = NodeRef::<leptos::html::Canvas>::new();
    let handle: Rc<RefCell<Option<JsValue>>> = Rc::new(RefCell::new(None));
    let listener: Rc<RefCell<Option<EventListener>>> = Rc::new(RefCell::new(None));
    let disposed = Rc::new(Cell::new(false));
    let started = Rc::new(Cell::new(false));
    status.set(Table3dStatus::Loading);

    // Start once the canvas is in the document.
    {
        let handle = handle.clone();
        let listener = listener.clone();
        let disposed = disposed.clone();
        Effect::new(move |_| {
            if started.get() {
                return;
            }
            let Some(canvas) = canvas_ref.get() else {
                return;
            };
            started.set(true);
            let opts = InitOptions {
                backend,
                quality: "auto",
                reduced_motion: reduced.get_untracked(),
                four_colour: four_colour.get_untracked(),
                free_look: free_look.get_untracked(),
            };
            let opts = serde_json::to_string(&opts).unwrap_or_else(|_| "{}".into());
            let handle = handle.clone();
            let listener = listener.clone();
            let disposed = disposed.clone();
            spawn_local(async move {
                match table3d_init(&canvas, &opts).await {
                    Ok(h) if disposed.get() => table3d_dispose(&h),
                    Ok(h) => {
                        let cb =
                            Closure::<dyn FnMut(String)>::new(
                                move |json: String| match parse_event(&json) {
                                    Some(Table3dEvent::Ready(b)) => {
                                        status.try_set(Table3dStatus::Ready(b));
                                    }
                                    Some(Table3dEvent::Busy(v)) => {
                                        busy.try_set(v);
                                    }
                                    Some(Table3dEvent::Pick(p)) => {
                                        if let Some(f) = on_pick {
                                            f.run(p);
                                        }
                                    }
                                    Some(Table3dEvent::Peek(p)) => {
                                        let seats = names.try_get_untracked().unwrap_or_default();
                                        peek_live.try_set(peek_text_named(
                                            &p,
                                            crate::poker::card_name,
                                            &seats,
                                        ));
                                    }
                                    Some(Table3dEvent::Lost(reason)) => {
                                        busy.try_set(false);
                                        status.try_set(Table3dStatus::Failed(
                                            if reason.is_empty() {
                                                "the GPU device was lost".into()
                                            } else {
                                                format!("the GPU device was lost ({reason})")
                                            },
                                        ));
                                    }
                                    Some(Table3dEvent::Error(e)) => {
                                        web_sys::console::warn_1(&format!("[Table3d] {e}").into());
                                    }
                                    Some(Table3dEvent::Quality(_)) | None => {}
                                },
                            );
                        table3d_on_event(&h, &cb);
                        *listener.borrow_mut() = Some(cb);
                        // `null` too: an empty table is a frame, so the
                        // first hand dealt is animated rather than snapped to
                        let json = frame.get_untracked().unwrap_or_else(|| "null".into());
                        report(&table3d_update(&h, &json));
                        *handle.borrow_mut() = Some(h);
                    }
                    Err(e) => {
                        let msg = e
                            .as_string()
                            .map(|s| seam_error(&s).unwrap_or(s))
                            .unwrap_or_else(|| "the 3D table could not start".into());
                        web_sys::console::warn_1(&format!("[Table3d] init failed: {msg}").into());
                        busy.try_set(false);
                        status.try_set(Table3dStatus::Failed(msg));
                    }
                }
            });
        });
    }

    // Every new frame goes to the scene once it is up.
    {
        let handle = handle.clone();
        Effect::new(move |_| {
            let json = frame.get().unwrap_or_else(|| "null".into());
            if let Some(h) = handle.borrow().as_ref() {
                report(&table3d_update(h, &json));
            }
        });
    }

    // Live options.
    {
        let handle = handle.clone();
        Effect::new(move |_| {
            let live = LiveOptions {
                reduced_motion: reduced.get(),
                four_colour: four_colour.get(),
                free_look: free_look.get(),
            };
            if let Some(h) = handle.borrow().as_ref() {
                if let Ok(json) = serde_json::to_string(&live) {
                    report(&table3d_set_options(h, &json));
                }
            }
        });
    }

    let cleanup = SendWrapper::new((handle, listener, disposed));
    on_cleanup(move || {
        let (handle, listener, disposed) = &*cleanup;
        disposed.set(true);
        if let Some(h) = handle.borrow_mut().take() {
            table3d_dispose(&h);
        }
        // after dispose: the scene has dropped its listeners, so nothing can
        // call the closure once it is freed
        listener.borrow_mut().take();
        // Nothing is written here. `busy` belongs to the page: when the whole
        // page is going (a switch to another table), a write wakes its Deal
        // button's binding after the page's values are disposed, which
        // panics. The surface releases `busy` itself whenever the scene stops
        // being shown (`TableSurface`). `peek_live` is ours, and a write would
        // wake the live region mid-teardown (a re-entrant task poll in wasm).
    });

    let loading = move || matches!(status.get(), Table3dStatus::Loading);

    view! {
        <div class="t3d-stage">
            <canvas node_ref=canvas_ref class="t3d-canvas" aria-hidden="true"></canvas>
            // One tag and one bet line per seat a table can have, by engine
            // seat: the scene (js/table3d/overlay.js) places them for the
            // table's size and hides the seats it does not have, so this DOM
            // never depends on the seat count.
            <div data-t3d-overlay="" class="t3d-overlay" aria-hidden="true">
                {(0..MAX_SEATS)
                    .map(|i| {
                        let i = i as usize;
                        view! {
                            <div data-t3d-anchor=format!("seat-{i}") class="t3d-tag" hidden=true>
                                <span class="t3d-name">{move || names.with(|n| n.get(i).cloned().unwrap_or_default())}</span>
                                <span class="t3d-num"><span data-t3d-field=format!("stack-{i}")></span>" "{unit}</span>
                            </div>
                        }
                    })
                    .collect_view()}
                {(0..MAX_SEATS)
                    .map(|i| view! {
                        <div data-t3d-anchor=format!("bet-{i}") class="t3d-amount" hidden=true>
                            <span data-t3d-field=format!("bet-{i}")></span>
                        </div>
                    })
                    .collect_view()}
                <div data-t3d-anchor="pot" class="t3d-amount t3d-pot">"Pot "<span data-t3d-field="pot"></span></div>
            </div>
            // Keyboard access to inspection (js/table3d/peek-keys.js): one
            // tab stop per group the table has face up, laid over its cards;
            // Enter or Space lifts it, Escape or Tab away drops it.
            {PeekGroup::all()
                .map(|g| view! {
                    <button
                        type="button"
                        class="t3d-peek"
                        data-t3d-peek=g.as_str()
                        aria-label=move || format!("Inspect {}", names.with(|n| g.label_named(n)))
                        aria-pressed="false"
                        hidden=true
                    ></button>
                })
                .collect_view()}
            <p class="sr-only" aria-live="polite">{move || peek_live.get()}</p>
            <Show when=loading>
                <div class="t3d-veil">
                    <span class="loading-ring"></span>
                    <span class="text-xs text-gray-400">"Setting the table…"</span>
                </div>
            </Show>
        </div>
    }
}

/// Log a seam call's `{"error": …}` reply; the table carries on.
fn report(reply: &str) {
    if let Some(e) = seam_error(reply) {
        web_sys::console::warn_1(&format!("[Table3d] {e}").into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_group_table_tells_the_scene_its_size_before_a_hand() {
        assert_eq!(
            empty_frame(2),
            None,
            "heads-up is the scene's own empty table"
        );
        for n in 3..=MAX_SEATS {
            let f: serde_json::Value = serde_json::from_str(&empty_frame(n).unwrap()).unwrap();
            assert_eq!(f["seats"], n);
            assert!(f.get("view").is_none(), "an empty frame carries no view");
        }
        assert_eq!(
            empty_frame(MAX_SEATS + 1),
            None,
            "past six the table is flat"
        );
        assert_eq!(empty_frame(0), None);
    }

    const VIEW_SHOWDOWN: &str =
        include_str!("../../../nostr-bbs-client-core/src/poker/testdata/view_showdown.json");
    const HAND_SHOWDOWN: &str =
        include_str!("../../../nostr-bbs-client-core/src/poker/testdata/hand_showdown.json");

    #[test]
    fn backend_follows_the_render_tier() {
        assert_eq!(
            choose_backend(RenderTier::WebGPU, false),
            Some(Backend::WebGpu)
        );
        assert_eq!(
            choose_backend(RenderTier::WebGPU, true),
            Some(Backend::WebGpu)
        );
        assert_eq!(
            choose_backend(RenderTier::Canvas2D, true),
            Some(Backend::WebGl)
        );
        assert_eq!(choose_backend(RenderTier::Canvas2D, false), None);
        assert_eq!(choose_backend(RenderTier::CSSOnly, true), None);
        for b in [Backend::WebGpu, Backend::WebGl] {
            assert_eq!(Backend::parse(b.as_str()), Some(b));
            assert_eq!(
                serde_json::to_string(&b).unwrap(),
                format!("\"{}\"", b.as_str())
            );
        }
        assert_eq!(Backend::parse("vulkan"), None);
        assert_eq!(Backend::WebGl.label(), "WebGL 2");
    }

    #[test]
    fn frame_carries_the_engine_shapes_verbatim() {
        let view: SeatView = serde_json::from_str(VIEW_SHOWDOWN).unwrap();
        let hand: serde_json::Value = serde_json::from_str(HAND_SHOWDOWN).unwrap();
        let log: Vec<LogEntry> = serde_json::from_value(hand["log"].clone()).unwrap();
        let json = frame_json("k1", &view, &log);
        let back: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(back["handKey"], "k1");
        // the scene reads the view exactly as the engine wrote it
        let orig: serde_json::Value = serde_json::from_str(VIEW_SHOWDOWN).unwrap();
        assert_eq!(back["view"], orig);
        assert_eq!(back["log"], hand["log"]);
        assert_eq!(back["view"]["toAct"], -1);
        assert_eq!(back["log"][0]["ev"], "sb");
    }

    #[test]
    fn options_serialise_for_the_scene() {
        let o = InitOptions {
            backend: Backend::WebGl,
            quality: "auto",
            reduced_motion: true,
            four_colour: false,
            free_look: true,
        };
        let v: serde_json::Value = serde_json::to_value(&o).unwrap();
        assert_eq!(v["backend"], "webgl");
        assert_eq!(v["reducedMotion"], true);
        assert_eq!(v["fourColour"], false);
        assert_eq!(v["freeLook"], true);
        let l = LiveOptions {
            reduced_motion: false,
            four_colour: true,
            free_look: false,
        };
        assert_eq!(
            serde_json::to_string(&l).unwrap(),
            r#"{"reducedMotion":false,"fourColour":true,"freeLook":false}"#
        );
    }

    #[test]
    fn events_parse_and_junk_does_not() {
        assert_eq!(
            parse_event(r#"{"type":"ready","backend":"webgpu","tier":"high"}"#),
            Some(Table3dEvent::Ready(Backend::WebGpu))
        );
        assert_eq!(
            parse_event(r#"{"type":"busy","value":true}"#),
            Some(Table3dEvent::Busy(true))
        );
        assert_eq!(
            parse_event(r#"{"type":"pick","target":"pot","seat":null}"#),
            Some(Table3dEvent::Pick(Pick {
                target: PickTarget::Pot,
                seat: None
            }))
        );
        assert_eq!(
            parse_event(r#"{"type":"pick","target":"seat","seat":1}"#),
            Some(Table3dEvent::Pick(Pick {
                target: PickTarget::Seat,
                seat: Some(1)
            }))
        );
        assert_eq!(
            parse_event(r#"{"type":"peek","group":"hole","inspecting":true,"cards":[12,50]}"#),
            Some(Table3dEvent::Peek(Peek {
                group: PeekGroup::Hole,
                inspecting: true,
                cards: vec![12, 50],
            }))
        );
        assert_eq!(
            parse_event(r#"{"type":"peek","group":"board","inspecting":false}"#),
            Some(Table3dEvent::Peek(Peek {
                group: PeekGroup::Board,
                inspecting: false,
                cards: vec![],
            }))
        );
        assert_eq!(
            parse_event(r#"{"type":"quality","dpr":1.25}"#),
            Some(Table3dEvent::Quality(1.25))
        );
        assert_eq!(
            parse_event(r#"{"type":"lost","reason":"destroyed"}"#),
            Some(Table3dEvent::Lost("destroyed".into()))
        );
        assert_eq!(
            parse_event(r#"{"type":"error","error":"x"}"#),
            Some(Table3dEvent::Error("x".into()))
        );
        for junk in [
            "",
            "null",
            r#"{"type":"ready","backend":"metal"}"#,
            r#"{"type":"busy"}"#,
            r#"{"type":"pick","target":"felt"}"#,
            r#"{"type":"teleport"}"#,
            r#"{"type":"peek","group":"deck","inspecting":true}"#,
            r#"{"type":"peek","group":"hole"}"#,
            r#"{"type":"peek","group":"hole","inspecting":true,"cards":[999]}"#,
        ] {
            assert_eq!(parse_event(junk), None, "{junk}");
        }
        assert_eq!(
            seam_error(r#"{"error":"bad frame"}"#).as_deref(),
            Some("bad frame")
        );
        assert_eq!(seam_error("null"), None);
        assert!(Table3dStatus::Ready(Backend::WebGl).is_ready());
        assert!(Table3dStatus::Failed(String::new()).is_failed());
        assert!(!Table3dStatus::Loading.is_ready());
    }

    #[test]
    fn peek_groups_round_trip_and_announce_their_cards() {
        let all: Vec<PeekGroup> = PeekGroup::all().collect();
        assert_eq!(all.len(), 3 + MAX_SEATS as usize);
        for g in all {
            assert_eq!(PeekGroup::parse(g.as_str()), Some(g));
        }
        assert_eq!(PeekGroup::parse("pot"), None);
        assert_eq!(PeekGroup::parse("seat6"), None, "past the last seat");
        assert_eq!(PeekGroup::parse("seat"), None);
        // the page names cards with the engine; a stand-in here
        let name = |c: u8| ["A♠", "K♥", "7♣", "2♦", "T♠"][usize::from(c) % 5].to_string();
        let mut p = Peek {
            group: PeekGroup::Hole,
            inspecting: true,
            cards: vec![0, 1],
        };
        assert_eq!(peek_text(&p, name), "Inspecting your hole cards: A♠ K♥");
        p.group = PeekGroup::Board;
        p.cards = vec![2, 3, 4];
        assert_eq!(peek_text(&p, name), "Inspecting the board: 7♣ 2♦ T♠");
        p.group = PeekGroup::Villain;
        p.cards = vec![];
        assert_eq!(peek_text(&p, name), "Inspecting their cards");
        // a group seat: by its player where the page knows the name
        p.group = PeekGroup::Seat(3);
        p.cards = vec![0, 2];
        assert_eq!(peek_text(&p, name), "Inspecting seat 4's cards: A♠ 7♣");
        let seats: Vec<String> = ["You", "Ada", "", "Bo"].map(String::from).to_vec();
        assert_eq!(
            peek_text_named(&p, name, &seats),
            "Inspecting Bo's cards: A♠ 7♣"
        );
        p.group = PeekGroup::Seat(2);
        assert_eq!(
            peek_text_named(&p, name, &seats),
            "Inspecting seat 3's cards: A♠ 7♣",
            "no name: the seat"
        );
        p.inspecting = false;
        assert_eq!(peek_text(&p, name), "", "dropping clears the announcement");
    }

    #[test]
    fn a_tap_on_any_group_seat_parses() {
        for seat in 0..MAX_SEATS {
            assert_eq!(
                parse_event(&format!(
                    r#"{{"type":"pick","target":"seat","seat":{seat}}}"#
                )),
                Some(Table3dEvent::Pick(Pick {
                    target: PickTarget::Seat,
                    seat: Some(seat)
                }))
            );
            assert_eq!(
                parse_event(&format!(
                    r#"{{"type":"peek","group":"seat{seat}","inspecting":true,"cards":[1,2]}}"#
                )),
                Some(Table3dEvent::Peek(Peek {
                    group: PeekGroup::Seat(seat),
                    inspecting: true,
                    cards: vec![1, 2]
                }))
            );
        }
    }
}
