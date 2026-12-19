//! Gated BBS-style Stratum Mesh Workspace UI: Text Terminal, Capybara Voice
//! Cockpit, and Graphical Telemetry (`stratum-animation`) shared by both
//! `nostr-bbs-forum-client` (`/stratum`) and `nostr-bbs-bbs-client` (`#/stratum`).
//!
//! Zero `inner_html`, zero inline scripts, pure Rust `<canvas>` rendering with
//! geometric 2×4 Braille dots so mobile fonts never break alignment.

use leptos::prelude::*;
#[cfg(target_arch = "wasm32")]
use stratum_animation::{
    Host as AnimHost, Playback as AnimPlayback, Pose as AnimPose, Scene as AnimScene,
};

use crate::auth::use_auth;
use crate::stratum::mesh::configured_mesh_nodes;
#[cfg(target_arch = "wasm32")]
use crate::stratum::terminal::braille_dots;
use crate::stratum::terminal::{
    demo_session_bytes, Osc7701Event, TelemetryHost, TermColor, VoicePose, VtTerminal,
};
use crate::stratum::voice::{VoiceEngineState, VoicePhase};

/// Sub-tab inside the gated Stratum Mesh interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StratumTab {
    /// Interactive BBS-style text terminal (`<canvas>` VT + Braille).
    Text,
    /// Capybara-centric client-side voice cockpit (`Scene::Voice`).
    Voice,
    /// Graphical federation telemetry globe & terrain (`Scene::Federation` / `Scene::Terrain`).
    Telemetry,
}

/// Active phosphor palette for the BBS-style Stratum surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhosphorPalette {
    /// Theme identifier (`amber`, `green`, `purple`, `sky`).
    pub id: &'static str,
    /// Primary glowing foreground hex.
    pub fg: &'static str,
    /// Dim secondary foreground hex.
    pub dim: &'static str,
    /// Deep CRT background hex.
    pub bg: &'static str,
    /// Accent border / active pill hex.
    pub accent: &'static str,
}

/// Resolves a BBS phosphor palette by theme name.
pub fn phosphor_palette(theme: &str) -> PhosphorPalette {
    match theme {
        "green" => PhosphorPalette {
            id: "green",
            fg: "#4ade80",
            dim: "#166534",
            bg: "#051109",
            accent: "#22c55e",
        },
        "purple" => PhosphorPalette {
            id: "purple",
            fg: "#d8b4fe",
            dim: "#6b21a8",
            bg: "#0e0717",
            accent: "#a855f7",
        },
        "sky" => PhosphorPalette {
            id: "sky",
            fg: "#7dd3fc",
            dim: "#0369a1",
            bg: "#06101a",
            accent: "#38bdf8",
        },
        _ => PhosphorPalette {
            id: "amber",
            fg: "#fbbf24",
            dim: "#92400e",
            bg: "#120c04",
            accent: "#f59e0b",
        },
    }
}

#[cfg(target_arch = "wasm32")]
fn to_anim_pose(pose: VoicePose) -> AnimPose {
    match pose {
        VoicePose::Idle => AnimPose::Idle,
        VoicePose::Listening => AnimPose::Listening,
        VoicePose::Thinking => AnimPose::Thinking,
        VoicePose::Speaking => AnimPose::Speaking,
        VoicePose::Delighted => AnimPose::Delighted,
        VoicePose::Startled => AnimPose::Startled,
        VoicePose::Shy => AnimPose::Shy,
        VoicePose::Sleepy => AnimPose::Sleepy,
    }
}

/// Maps a [`TermColor`] onto an HTML colour string using the active BBS palette.
pub fn resolve_term_color(
    color: TermColor,
    is_fg: bool,
    bold: bool,
    pal: PhosphorPalette,
) -> String {
    match color {
        TermColor::Default => {
            if is_fg {
                pal.fg.to_owned()
            } else {
                pal.bg.to_owned()
            }
        }
        TermColor::Rgb(r, g, b) => format!("rgb({r},{g},{b})"),
        TermColor::Indexed(idx) => {
            let idx = if is_fg && bold && idx < 8 {
                idx + 8
            } else {
                idx
            };
            match idx {
                0 => "#0b0f17".to_owned(),
                1 => "#ef4444".to_owned(),
                2 => "#4ade80".to_owned(),
                3 => "#fbbf24".to_owned(),
                4 => "#60a5fa".to_owned(),
                5 => "#c084fc".to_owned(),
                6 => "#2dd4bf".to_owned(),
                7 => "#e2e8f0".to_owned(),
                8 => "#475569".to_owned(),
                9 => "#f87171".to_owned(),
                10 => "#86efac".to_owned(),
                11 => "#fde047".to_owned(),
                12 => "#93c5fd".to_owned(),
                13 => "#e9d5ff".to_owned(),
                14 => "#5eead4".to_owned(),
                15 => "#f8fafc".to_owned(),
                16..=231 => {
                    let n = idx - 16;
                    let r = (n / 36) * 51;
                    let g = ((n / 6) % 6) * 51;
                    let b = (n % 6) * 51;
                    format!("rgb({r},{g},{b})")
                }
                232..=255 => {
                    let v = 8 + (idx - 232) * 10;
                    format!("rgb({v},{v},{v})")
                }
            }
        }
    }
}

/// Renders a [`VtTerminal`] grid onto a 2D `<canvas>` using geometric 2×4
/// Braille dots for `U+2800..=U+28FF` and monospace glyphs for all other cells.
#[cfg(target_arch = "wasm32")]
fn draw_terminal_canvas(
    canvas: &web_sys::HtmlCanvasElement,
    term: &VtTerminal,
    scroll_offset: usize,
    pal: PhosphorPalette,
    show_cursor: bool,
) {
    use wasm_bindgen::JsCast;

    let Ok(Some(ctx_val)) = canvas.get_context("2d") else {
        return;
    };
    let Ok(ctx) = ctx_val.dyn_into::<web_sys::CanvasRenderingContext2d>() else {
        return;
    };

    let cols = term.cols().max(1);
    let rows = term.rows().max(1);
    let w = canvas.width().max(1) as f64;
    let h = canvas.height().max(1) as f64;
    let cell_w = w / cols as f64;
    let cell_h = h / rows as f64;

    ctx.set_fill_style_str(pal.bg);
    ctx.fill_rect(0.0, 0.0, w, h);

    let font_px = (cell_h * 0.82).clamp(8.0, 22.0);
    let font_regular =
        format!("{font_px:.1}px ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace");
    let font_bold = format!(
        "bold {font_px:.1}px ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"
    );
    ctx.set_text_baseline("top");

    let (cur_x, cur_y) = term.cursor();
    let dot_r = (cell_w.min(cell_h * 0.5) * 0.22).max(1.0);

    for r in 0..rows {
        let line = term.visible_row(r, scroll_offset);
        let y = r as f64 * cell_h;
        for (c, cell) in line.iter().enumerate() {
            let x = c as f64 * cell_w;
            let (fg_c, bg_c) = if cell.inverse {
                (cell.bg, cell.fg)
            } else {
                (cell.fg, cell.bg)
            };

            if bg_c != TermColor::Default || cell.inverse {
                let bg_str = resolve_term_color(bg_c, false, false, pal);
                ctx.set_fill_style_str(&bg_str);
                ctx.fill_rect(x, y, cell_w + 0.5, cell_h + 0.5);
            }

            if cell.ch != ' ' {
                let fg_str = if cell.dim && fg_c == TermColor::Default {
                    pal.dim.to_owned()
                } else {
                    resolve_term_color(fg_c, true, cell.bold, pal)
                };
                ctx.set_fill_style_str(&fg_str);

                if let Some(mask) = braille_dots(cell.ch) {
                    // Geometric 2×4 Braille dot matrix: crisp on every phone DPI.
                    const BITS: [(u8, f64, f64); 8] = [
                        (0x01, 0.28, 0.14),
                        (0x02, 0.28, 0.38),
                        (0x04, 0.28, 0.62),
                        (0x40, 0.28, 0.86),
                        (0x08, 0.72, 0.14),
                        (0x10, 0.72, 0.38),
                        (0x20, 0.72, 0.62),
                        (0x80, 0.72, 0.86),
                    ];
                    for (bit, dx, dy) in BITS {
                        if (mask & bit) != 0 {
                            ctx.begin_path();
                            let _ = ctx.arc(
                                x + cell_w * dx,
                                y + cell_h * dy,
                                dot_r,
                                0.0,
                                std::f64::consts::TAU,
                            );
                            ctx.fill();
                        }
                    }
                } else {
                    ctx.set_font(if cell.bold { &font_bold } else { &font_regular });
                    let mut s = [0u8; 4];
                    let text = cell.ch.encode_utf8(&mut s);
                    let _ = ctx.fill_text(text, x + 0.5, y + cell_h * 0.08);
                }
            }

            if show_cursor && scroll_offset == 0 && r == cur_y && c == cur_x {
                ctx.set_fill_style_str(pal.accent);
                ctx.fill_rect(x, y + cell_h * 0.82, cell_w, cell_h * 0.18);
            }
        }
    }
}

/// Renders one `stratum-animation` scene frame onto a `<canvas>` by feeding
/// its ANSI-escaped Braille rows through a scratch [`VtTerminal`].
#[cfg(target_arch = "wasm32")]
fn draw_animation_scene(
    canvas: &web_sys::HtmlCanvasElement,
    cols: u16,
    rows: u16,
    scene: AnimScene,
    seconds: f64,
    hosts: &[TelemetryHost],
    pal: PhosphorPalette,
) {
    let anim_hosts: Vec<AnimHost> = hosts
        .iter()
        .map(|h| AnimHost {
            name: h.name.clone(),
            sample: Some((h.age_secs, f64::from(h.cpu_pct), f64::from(h.ram_pct))),
        })
        .collect();
    let lines = stratum_animation::render(
        (cols, rows),
        scene,
        seconds,
        &anim_hosts,
        AnimPlayback::Playing,
    );
    let mut grid = VtTerminal::new(usize::from(cols), usize::from(rows));
    for (idx, line) in lines.iter().enumerate() {
        grid.feed(line.as_bytes());
        if idx + 1 < lines.len() {
            grid.feed(b"\r\n");
        }
    }
    draw_terminal_canvas(canvas, &grid, 0, pal, false);
}

/// Speaks `text` locally using the browser's `window.speechSynthesis` API.
#[cfg(target_arch = "wasm32")]
fn speak_local_tts(text: &str) {
    let Some(window) = web_sys::window() else {
        return;
    };
    let Ok(synth) = js_sys::Reflect::get(&window, &"speechSynthesis".into()) else {
        return;
    };
    if synth.is_undefined() || synth.is_null() {
        return;
    }
    let Ok(ctor) = js_sys::Reflect::get(&window, &"SpeechSynthesisUtterance".into()) else {
        return;
    };
    let Ok(ctor_fn) = wasm_bindgen::JsCast::dyn_into::<js_sys::Function>(ctor) else {
        return;
    };
    let args = js_sys::Array::of1(&wasm_bindgen::JsValue::from_str(text));
    if let Ok(utter) = js_sys::Reflect::construct(&ctor_fn, &args) {
        if let Ok(speak_fn) = js_sys::Reflect::get(&synth, &"speak".into()) {
            if let Ok(f) = wasm_bindgen::JsCast::dyn_into::<js_sys::Function>(speak_fn) {
                let _ = f.call1(&synth, &utter);
            }
        }
    }
}

/// Starts one push-to-talk recognition capture via `SpeechRecognition` or
/// `webkitSpeechRecognition`, invoking `on_result` with transcript text or
/// `on_error` when unavailable/denied.
#[cfg(target_arch = "wasm32")]
fn start_browser_stt(
    on_result: impl Fn(String) + 'static,
    on_end: impl Fn() + 'static,
    on_error: impl Fn(String) + 'static,
) {
    use wasm_bindgen::closure::Closure;
    use wasm_bindgen::JsCast;

    let Some(window) = web_sys::window() else {
        on_error("Browser window unavailable".to_owned());
        return;
    };
    let ctor = js_sys::Reflect::get(&window, &"SpeechRecognition".into())
        .ok()
        .filter(|v| !v.is_undefined() && !v.is_null())
        .or_else(|| {
            js_sys::Reflect::get(&window, &"webkitSpeechRecognition".into())
                .ok()
                .filter(|v| !v.is_undefined() && !v.is_null())
        });
    let Some(ctor_fn) = ctor.and_then(|v| v.dyn_into::<js_sys::Function>().ok()) else {
        on_error(
            "Browser SpeechRecognition is unavailable on this device — use typed draft mode or configure a Layer 1 speech endpoint."
                .to_owned(),
        );
        return;
    };
    let Ok(rec) = js_sys::Reflect::construct(&ctor_fn, &js_sys::Array::new()) else {
        on_error("Could not initialise SpeechRecognition.".to_owned());
        return;
    };
    let _ = js_sys::Reflect::set(&rec, &"continuous".into(), &wasm_bindgen::JsValue::FALSE);
    let _ = js_sys::Reflect::set(&rec, &"interimResults".into(), &wasm_bindgen::JsValue::TRUE);
    let _ = js_sys::Reflect::set(&rec, &"lang".into(), &"en-GB".into());

    let res_cb =
        Closure::<dyn FnMut(wasm_bindgen::JsValue)>::new(move |ev: wasm_bindgen::JsValue| {
            if let Ok(results) = js_sys::Reflect::get(&ev, &"results".into()) {
                let len = js_sys::Reflect::get(&results, &"length".into())
                    .ok()
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0) as u32;
                let mut full = String::new();
                for i in 0..len {
                    if let Ok(item) = js_sys::Reflect::get(&results, &i.into()) {
                        if let Ok(alt) = js_sys::Reflect::get(&item, &0u32.into()) {
                            if let Ok(t) = js_sys::Reflect::get(&alt, &"transcript".into()) {
                                if let Some(s) = t.as_string() {
                                    if !full.is_empty() {
                                        full.push(' ');
                                    }
                                    full.push_str(&s);
                                }
                            }
                        }
                    }
                }
                if !full.is_empty() {
                    on_result(full);
                }
            }
        });
    let _ = js_sys::Reflect::set(&rec, &"onresult".into(), res_cb.as_ref().unchecked_ref());
    res_cb.forget();

    let err_cb =
        Closure::<dyn FnMut(wasm_bindgen::JsValue)>::new(move |ev: wasm_bindgen::JsValue| {
            let code = js_sys::Reflect::get(&ev, &"error".into())
                .ok()
                .and_then(|v| v.as_string())
                .unwrap_or_else(|| "speech error".to_owned());
            on_error(format!("Speech recognition error: {code}"));
        });
    let _ = js_sys::Reflect::set(&rec, &"onerror".into(), err_cb.as_ref().unchecked_ref());
    err_cb.forget();

    let end_cb = Closure::<dyn FnMut()>::new(move || {
        on_end();
    });
    let _ = js_sys::Reflect::set(&rec, &"onend".into(), end_cb.as_ref().unchecked_ref());
    end_cb.forget();

    if let Ok(start_fn) = js_sys::Reflect::get(&rec, &"start".into()) {
        if let Ok(f) = start_fn.dyn_into::<js_sys::Function>() {
            let _ = f.call0(&rec);
        }
    }
}

/// Complete BBS-styled Stratum Mesh Workspace:
/// - Cross-federation Stratum node switcher
/// - `TEXT` tab: interactive VT + geometric Braille `<canvas>` terminal + mobile keybar
/// - `VOICE` tab: animated `stratum-animation` capybara + client-side STT/TTS + draft confirmation
/// - `TELEMETRY` tab: animated `stratum-animation` federation globe & terrain + per-node telemetry cards
#[component]
pub fn StratumMeshWorkspace() -> impl IntoView {
    let auth = use_auth();
    let nodes_sig = RwSignal::new(configured_mesh_nodes());
    let selected_idx = RwSignal::new(0usize);
    let active_tab = RwSignal::new(StratumTab::Voice);
    let theme_override = RwSignal::new(Option::<String>::None);
    let crt_scanlines = RwSignal::new(true);
    let terrain_mode = RwSignal::new(false);

    let connected = RwSignal::new(false);
    let connecting = RwSignal::new(false);
    let status_line = RwSignal::new("Detached — tap Attach or Demo to begin".to_owned());
    let error_msg = RwSignal::new(Option::<String>::None);

    let terminal_sv = StoredValue::new_local(VtTerminal::new(80, 24));
    let terminal_rev = RwSignal::new(0u64);
    let scroll_offset = RwSignal::new(0usize);
    let cmd_input = RwSignal::new(String::new());

    let voice_state = RwSignal::new(VoiceEngineState::default());
    let stt_notice = RwSignal::new(Option::<String>::None);
    let fallback_input = RwSignal::new(String::new());

    let telemetry_hosts = RwSignal::new(vec![
        TelemetryHost {
            name: "dreamlab-forum".to_owned(),
            age_secs: 4,
            cpu_pct: 18,
            ram_pct: 36,
            reachable: None,
            rtt_ms: None,
        },
        TelemetryHost {
            name: "vps-slim".to_owned(),
            age_secs: 6,
            cpu_pct: 12,
            ram_pct: 28,
            reachable: None,
            rtt_ms: None,
        },
        TelemetryHost {
            name: "hp-workhorse".to_owned(),
            age_secs: 9,
            cpu_pct: 31,
            ram_pct: 47,
            reachable: None,
            rtt_ms: None,
        },
        TelemetryHost {
            name: "machinelearn".to_owned(),
            age_secs: 11,
            cpu_pct: 54,
            ram_pct: 62,
            reachable: None,
            rtt_ms: None,
        },
    ]);

    #[cfg(target_arch = "wasm32")]
    let ws_sv = StoredValue::new_local(Option::<web_sys::WebSocket>::None);

    let text_canvas_ref = NodeRef::<leptos::html::Canvas>::new();
    let voice_canvas_ref = NodeRef::<leptos::html::Canvas>::new();
    let tele_canvas_ref = NodeRef::<leptos::html::Canvas>::new();

    let active_node = Memo::new(move |_| {
        let list = nodes_sig.get();
        let idx = selected_idx.get();
        list.get(idx).cloned().or_else(|| list.into_iter().next())
    });

    let active_palette = Memo::new(move |_| {
        let theme = theme_override.get().unwrap_or_else(|| {
            active_node
                .get()
                .map(|n| n.theme)
                .unwrap_or_else(|| "amber".to_owned())
        });
        phosphor_palette(&theme)
    });

    // Helper: send raw bytes to live WebSocket (or echo into local demo terminal).
    let send_pty_bytes = Callback::new(move |bytes: Vec<u8>| {
        if bytes.is_empty() {
            return;
        }
        #[cfg(target_arch = "wasm32")]
        {
            let sent = ws_sv.with_value(|slot| {
                if let Some(ws) = slot.as_ref() {
                    if ws.ready_state() == web_sys::WebSocket::OPEN {
                        let _ = ws.send_with_u8_array(&bytes);
                        return true;
                    }
                }
                false
            });
            if sent {
                return;
            }
        }
        // Demo / local preview echo when not attached to a live node.
        terminal_sv.update_value(|t| {
            t.feed(&bytes);
            if bytes.ends_with(b"\r") {
                t.feed(b"\n\x1b[32m[demo-local]\x1b[0m command confirmed locally (attach to a live Stratum node to execute)\r\nstratum:/workspace$ ");
            }
        });
        terminal_rev.update(|n| *n = n.wrapping_add(1));
    });

    // Helper: feed incoming PTY bytes + apply any untrusted display-only OSC 7701 events.
    let ingest_pty = Callback::new(move |bytes: Vec<u8>| {
        let mut events = Vec::new();
        terminal_sv.update_value(|t| {
            t.feed(&bytes);
            events = t.drain_osc_events();
        });
        terminal_rev.update(|n| *n = n.wrapping_add(1));
        for ev in events {
            match ev {
                Osc7701Event::Pose(pose) => {
                    voice_state.update(|v| v.remote_pose = Some(pose));
                }
                Osc7701Event::Say(text) => {
                    voice_state.update(|v| v.enqueue_say(text.clone()));
                    #[cfg(target_arch = "wasm32")]
                    if !voice_state.get_untracked().muted {
                        speak_local_tts(&text);
                    }
                }
                Osc7701Event::Telemetry(hosts) => {
                    telemetry_hosts.set(hosts);
                }
            }
        }
    });

    // Disconnect active WS cleanly.
    let disconnect_ws = Callback::new(move |()| {
        #[cfg(target_arch = "wasm32")]
        ws_sv.update_value(|slot| {
            if let Some(ws) = slot.take() {
                let _ = ws.close();
            }
        });
        connected.set(false);
        connecting.set(false);
        status_line.set("Detached".to_owned());
    });

    // Switch federated mesh node (anti-footgun: closes WS, clears unsent voice draft).
    let select_node = Callback::new(move |idx: usize| {
        disconnect_ws.run(());
        selected_idx.set(idx);
        voice_state.update(|v| v.clear_on_node_switch());
        error_msg.set(None);
        if let Some(node) = nodes_sig.get_untracked().get(idx).cloned() {
            status_line.set(format!(
                "Selected {} ({}) — detached",
                node.alias, node.origin
            ));
            #[cfg(target_arch = "wasm32")]
            if !voice_state.get_untracked().muted {
                speak_local_tts(&format!("Switched to {}", node.alias));
            }
        }
    });

    // Attach to currently selected Stratum node via NIP-98 + browser WS ticket.
    let on_attach = Callback::new(move |()| {
        let Some(node) = active_node.get_untracked() else {
            error_msg.set(Some("No Stratum mesh node configured.".to_owned()));
            return;
        };
        let Some(signer) = auth.get_signer() else {
            error_msg.set(Some("Sign in with your key or passkey first.".to_owned()));
            return;
        };
        disconnect_ws.run(());
        error_msg.set(None);
        connecting.set(true);
        status_line.set(format!("Signing attach ticket for {}…", node.alias));

        #[cfg(target_arch = "wasm32")]
        {
            wasm_bindgen_futures::spawn_local(async move {
                match crate::stratum::session::request_attach_ticket(&*signer, &node, 80, 24).await
                {
                    Ok(ticket) => {
                        status_line.set(format!(
                            "Opening stream to {} (slot {}, session {})…",
                            node.alias, ticket.slot, ticket.session
                        ));
                        match crate::stratum::session::open_session_websocket(&node, &ticket.ticket)
                        {
                            Ok(ws) => {
                                use wasm_bindgen::closure::Closure;
                                use wasm_bindgen::JsCast;

                                let alias_open = node.alias.clone();
                                let onopen = Closure::<dyn FnMut()>::new(move || {
                                    connecting.set(false);
                                    connected.set(true);
                                    status_line.set(format!("LIVE :: {alias_open}"));
                                });
                                ws.set_onopen(Some(onopen.as_ref().unchecked_ref()));
                                onopen.forget();

                                let onmessage = Closure::<dyn FnMut(web_sys::MessageEvent)>::new(
                                    move |ev: web_sys::MessageEvent| {
                                        if let Ok(ab) = ev.data().dyn_into::<js_sys::ArrayBuffer>()
                                        {
                                            let arr = js_sys::Uint8Array::new(&ab);
                                            ingest_pty.run(arr.to_vec());
                                        } else if let Some(text) = ev.data().as_string() {
                                            ingest_pty.run(text.into_bytes());
                                        }
                                    },
                                );
                                ws.set_onmessage(Some(onmessage.as_ref().unchecked_ref()));
                                onmessage.forget();

                                let alias_close = node.alias.clone();
                                let onclose = Closure::<dyn FnMut(web_sys::CloseEvent)>::new(
                                    move |ev: web_sys::CloseEvent| {
                                        connecting.set(false);
                                        connected.set(false);
                                        status_line.set(format!(
                                            "Closed :: {alias_close} (code {})",
                                            ev.code()
                                        ));
                                    },
                                );
                                ws.set_onclose(Some(onclose.as_ref().unchecked_ref()));
                                onclose.forget();

                                let onerror = Closure::<dyn FnMut(web_sys::ErrorEvent)>::new(
                                    move |_| {
                                        connecting.set(false);
                                        connected.set(false);
                                        error_msg.set(Some(
                                            "WebSocket stream refused or unreachable. Verify node.session_browser_origins includes this origin."
                                                .to_owned(),
                                        ));
                                    },
                                );
                                ws.set_onerror(Some(onerror.as_ref().unchecked_ref()));
                                onerror.forget();

                                ws_sv.set_value(Some(ws));
                            }
                            Err(e) => {
                                connecting.set(false);
                                error_msg.set(Some(e));
                            }
                        }
                    }
                    Err(e) => {
                        connecting.set(false);
                        error_msg.set(Some(format!(
                            "Attach refused by {} ({e}). Ensure this node runs alpha.30+ with node.session_browser_origins enabled.",
                            node.alias
                        )));
                    }
                }
            });
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = signer;
            connecting.set(false);
        }
    });

    // Load offline recorded demo stream (tests Braille, ANSI, capybara OSC 7701, telemetry).
    let on_demo = Callback::new(move |()| {
        let alias = active_node
            .get_untracked()
            .map(|n| n.alias)
            .unwrap_or_else(|| "dreamlab-mesh".to_owned());
        ingest_pty.run(demo_session_bytes(&alias));
        status_line.set(format!("DEMO :: {alias} (recorded OSC 7701 + Braille)"));
    });

    // Probe all configured federated mesh nodes for live reachability + RTT.
    let on_probe_mesh = move |_| {
        let list = nodes_sig.get_untracked();
        if !list.is_empty() {
            #[cfg(target_arch = "wasm32")]
            wasm_bindgen_futures::spawn_local(async move {
                let mut results = Vec::with_capacity(list.len());
                for node in list {
                    let (ok, rtt) = crate::stratum::session::probe_node_reachability(&node).await;
                    results.push(TelemetryHost {
                        name: node.alias,
                        age_secs: if ok { 0 } else { 400 },
                        cpu_pct: if ok { 20 } else { 0 },
                        ram_pct: if ok { 35 } else { 0 },
                        reachable: Some(ok),
                        rtt_ms: rtt,
                    });
                }
                if !results.is_empty() {
                    telemetry_hosts.set(results);
                }
            });
        }
    };

    // Redraw text terminal canvas whenever bytes arrive or palette/scroll changes.
    #[cfg(target_arch = "wasm32")]
    {
        Effect::new(move |_| {
            let _rev = terminal_rev.get();
            let _tab = active_tab.get();
            let pal = active_palette.get();
            let offset = scroll_offset.get();
            if let Some(canvas) = text_canvas_ref.get() {
                terminal_sv.with_value(|term| {
                    draw_terminal_canvas(&canvas, term, offset, pal, true);
                });
            }
        });
    }

    // 15 fps animation loop for Capybara Voice scene and Graphical Telemetry globe.
    #[cfg(target_arch = "wasm32")]
    {
        let start_ms = js_sys::Date::now();
        let tick = RwSignal::new(0u64);
        Effect::new(move |_| {
            use wasm_bindgen::closure::Closure;
            use wasm_bindgen::JsCast;
            if let Some(w) = web_sys::window() {
                let cb = Closure::<dyn FnMut()>::new(move || {
                    tick.update(|n| *n = n.wrapping_add(1));
                });
                if let Ok(id) = w.set_interval_with_callback_and_timeout_and_arguments_0(
                    cb.as_ref().unchecked_ref(),
                    66,
                ) {
                    let cb_sv = StoredValue::new_local(cb);
                    on_cleanup(move || {
                        if let Some(w) = web_sys::window() {
                            w.clear_interval_with_handle(id);
                        }
                        cb_sv.dispose();
                    });
                }
            }
        });

        Effect::new(move |_| {
            let _ = tick.get();
            let tab = active_tab.get();
            let pal = active_palette.get();
            let elapsed = (js_sys::Date::now() - start_ms) / 1000.0;
            if tab == StratumTab::Voice {
                if let Some(canvas) = voice_canvas_ref.get() {
                    let pose = voice_state.get().effective_pose(connected.get());
                    draw_animation_scene(
                        &canvas,
                        84,
                        28,
                        AnimScene::Voice(Some(to_anim_pose(pose))),
                        elapsed,
                        &[],
                        pal,
                    );
                }
            } else if tab == StratumTab::Telemetry {
                if let Some(canvas) = tele_canvas_ref.get() {
                    let hosts = telemetry_hosts.get();
                    let scene = if terrain_mode.get() {
                        AnimScene::Terrain
                    } else {
                        AnimScene::Federation
                    };
                    draw_animation_scene(&canvas, 96, 30, scene, elapsed, &hosts, pal);
                }
            }
        });
    }

    // Load initial demo greeting into the terminal so the BBS screen is immediately alive.
    {
        let initial_alias = active_node
            .get_untracked()
            .map(|n| n.alias)
            .unwrap_or_else(|| "dreamlab-mesh".to_owned());
        ingest_pty.run(demo_session_bytes(&initial_alias));
    }

    let on_ptt = move |_| {
        let consented = voice_state.get_untracked().browser_stt_consent;
        if !consented {
            stt_notice.set(Some(
                "Browser speech recognition may stream audio to your browser vendor (Google/Apple). Click 'Consent & Enable Mic' below, or type directly into the draft box."
                    .to_owned(),
            ));
            return;
        }
        stt_notice.set(None);
        voice_state.update(|v| v.phase = VoicePhase::Listening);
        #[cfg(target_arch = "wasm32")]
        start_browser_stt(
            move |transcript| {
                voice_state.update(|v| v.set_draft(&transcript));
            },
            move || {
                voice_state.update(|v| {
                    if v.phase == VoicePhase::Listening {
                        v.phase = if v.draft.is_empty() {
                            VoicePhase::Idle
                        } else {
                            VoicePhase::Drafting
                        };
                    }
                });
            },
            move |err| {
                voice_state.update(|v| v.phase = VoicePhase::Idle);
                stt_notice.set(Some(err));
            },
        );
    };

    view! {
        <section
            class="stratum-mesh-shell rounded-xl border p-3 sm:p-4 font-mono space-y-3"
            class:stratum-crt-scanlines=move || crt_scanlines.get()
            style=move || {
                let p = active_palette.get();
                format!(
                    "background:{}; color:{}; border-color:{};",
                    p.bg, p.fg, p.accent
                )
            }
        >
            // ── Top BBS Status & Mesh Switcher Bar ──
            <div class="flex flex-wrap items-center justify-between gap-2 border-b pb-2" style=move || format!("border-color:{};", active_palette.get().dim)>
                <div class="flex items-center gap-2 flex-wrap">
                    <span class="font-bold tracking-wider text-sm">">_ STRATUM MESH"</span>
                    <span class="text-xs px-2 py-0.5 rounded border" style=move || format!("border-color:{};", active_palette.get().accent)>
                        {move || active_node.get().map(|n| n.alias).unwrap_or_else(|| "offline-demo".to_owned())}
                    </span>
                    <span class="text-xs opacity-80">{move || status_line.get()}</span>
                </div>
                <div class="flex items-center gap-1.5 flex-wrap text-xs">
                    {["amber", "green", "purple", "sky"].into_iter().map(|t| {
                        view! {
                            <button
                                type="button"
                                class="px-2 py-0.5 rounded border opacity-80 hover:opacity-100"
                                on:click=move |_| theme_override.set(Some(t.to_owned()))
                            >
                                {t}
                            </button>
                        }
                    }).collect_view()}
                    <button
                        type="button"
                        class="px-2 py-0.5 rounded border"
                        on:click=move |_| crt_scanlines.update(|v| *v = !*v)
                    >
                        {move || if crt_scanlines.get() { "CRT:ON" } else { "CRT:OFF" }}
                    </button>
                </div>
            </div>

            // ── Cross-Federation Mesh Node Picker ──
            <div class="flex flex-wrap items-center gap-2 text-xs">
                <span class="opacity-70 uppercase">"Mesh Nodes:"</span>
                {move || {
                    let list = nodes_sig.get();
                    if list.is_empty() {
                        view! { <span class="opacity-70">"No nodes in [stratum] config — demo mode active"</span> }.into_any()
                    } else {
                        list.into_iter().enumerate().map(|(idx, node)| {
                            let is_sel = move || selected_idx.get() == idx;
                            let pal = phosphor_palette(&node.theme);
                            view! {
                                <button
                                    type="button"
                                    class="px-2.5 py-1 rounded border font-semibold transition-opacity"
                                    style=move || if is_sel() {
                                        format!("border-color:{}; background:{}; color:{};", pal.accent, pal.accent, pal.bg)
                                    } else {
                                        format!("border-color:{}; color:{}; opacity:0.8;", pal.dim, pal.fg)
                                    }
                                    on:click=move |_| select_node.run(idx)
                                >
                                    {node.alias}
                                </button>
                            }
                        }).collect_view().into_any()
                    }
                }}
                <div class="ml-auto flex items-center gap-1.5 flex-wrap">
                    <Show
                        when=move || connected.get()
                        fallback=move || view! {
                            <button
                                type="button"
                                class="px-3 py-1 rounded border font-bold"
                                disabled=move || connecting.get()
                                on:click=move |_| on_attach.run(())
                            >
                                {move || if connecting.get() { "ATTACHING…" } else { "ATTACH LIVE" }}
                            </button>
                        }
                    >
                        <button
                            type="button"
                            class="px-3 py-1 rounded border border-red-400 text-red-300 font-bold"
                            on:click=move |_| disconnect_ws.run(())
                        >
                            "DISCONNECT"
                        </button>
                    </Show>
                    <button
                        type="button"
                        class="px-2.5 py-1 rounded border opacity-85 hover:opacity-100"
                        on:click=move |_| on_demo.run(())
                    >
                        "DEMO CAST"
                    </button>
                    <button
                        type="button"
                        class="px-2.5 py-1 rounded border opacity-85 hover:opacity-100"
                        on:click=on_probe_mesh
                    >
                        "PROBE MESH"
                    </button>
                </div>
            </div>

            {move || error_msg.get().map(|msg| view! {
                <div class="text-xs rounded border border-red-500/60 bg-red-950/60 text-red-200 px-3 py-2">
                    {msg}
                </div>
            })}

            // ── Primary BBS Sub-Tabs: Text | Voice | Telemetry ──
            <div class="grid grid-cols-3 gap-2 text-xs sm:text-sm font-bold">
                <button
                    type="button"
                    class="py-2 px-3 rounded border text-center"
                    style=move || if active_tab.get() == StratumTab::Text {
                        let p = active_palette.get();
                        format!("background:{}; color:{}; border-color:{};", p.accent, p.bg, p.accent)
                    } else {
                        let p = active_palette.get();
                        format!("border-color:{}; color:{};", p.dim, p.fg)
                    }
                    on:click=move |_| active_tab.set(StratumTab::Text)
                >
                    "[1] BBS TEXT"
                </button>
                <button
                    type="button"
                    class="py-2 px-3 rounded border text-center"
                    style=move || if active_tab.get() == StratumTab::Voice {
                        let p = active_palette.get();
                        format!("background:{}; color:{}; border-color:{};", p.accent, p.bg, p.accent)
                    } else {
                        let p = active_palette.get();
                        format!("border-color:{}; color:{};", p.dim, p.fg)
                    }
                    on:click=move |_| active_tab.set(StratumTab::Voice)
                >
                    "[2] CAPYBARA VOICE"
                </button>
                <button
                    type="button"
                    class="py-2 px-3 rounded border text-center"
                    style=move || if active_tab.get() == StratumTab::Telemetry {
                        let p = active_palette.get();
                        format!("background:{}; color:{}; border-color:{};", p.accent, p.bg, p.accent)
                    } else {
                        let p = active_palette.get();
                        format!("border-color:{}; color:{};", p.dim, p.fg)
                    }
                    on:click=move |_| active_tab.set(StratumTab::Telemetry)
                >
                    "[3] TELEMETRY"
                </button>
            </div>

            // ── TAB 1: BBS-STYLE TEXT TERMINAL ──
            <Show when=move || active_tab.get() == StratumTab::Text>
                <div class="space-y-2">
                    <div class="rounded border overflow-hidden" style=move || format!("border-color:{};", active_palette.get().dim)>
                        <canvas
                            node_ref=text_canvas_ref
                            width="960"
                            height="480"
                            class="w-full h-auto block"
                            aria-label="Stratum BBS text terminal canvas"
                        />
                    </div>
                    // Mobile accessory keybar + tmux tab quick-switchers
                    <div class="flex flex-wrap gap-1.5 text-xs">
                        {[
                            ("ESC", b"\x1b".to_vec()),
                            ("TAB", b"\t".to_vec()),
                            ("CTRL-C", b"\x03".to_vec()),
                            ("CTRL-D", b"\x04".to_vec()),
                            ("↑", b"\x1b[A".to_vec()),
                            ("↓", b"\x1b[B".to_vec()),
                            ("←", b"\x1b[D".to_vec()),
                            ("→", b"\x1b[C".to_vec()),
                            ("ENTER", b"\r".to_vec()),
                        ].into_iter().map(|(label, seq)| {
                            view! {
                                <button
                                    type="button"
                                    class="px-2 py-1 rounded border"
                                    on:click=move |_| send_pty_bytes.run(seq.clone())
                                >
                                    {label}
                                </button>
                            }
                        }).collect_view()}
                        {(0u8..=5u8).map(|win| {
                            view! {
                                <button
                                    type="button"
                                    class="px-2 py-1 rounded border opacity-80"
                                    title="Switch tmux window"
                                    on:click=move |_| send_pty_bytes.run(vec![0x02, b'0' + win])
                                >
                                    {format!("T{win}")}
                                </button>
                            }
                        }).collect_view()}
                        <button
                            type="button"
                            class="px-2 py-1 rounded border ml-auto"
                            on:click=move |_| scroll_offset.update(|o| *o = o.saturating_add(5))
                        >
                            "PGUP"
                        </button>
                        <button
                            type="button"
                            class="px-2 py-1 rounded border"
                            on:click=move |_| scroll_offset.set(0)
                        >
                            "LIVE"
                        </button>
                    </div>
                    // Direct command input bar for mobile soft keyboards
                    <form
                        class="flex gap-2"
                        on:submit=move |ev: leptos::ev::SubmitEvent| {
                            ev.prevent_default();
                            let text = cmd_input.get_untracked();
                            let mut bytes = text.into_bytes();
                            bytes.push(b'\r');
                            send_pty_bytes.run(bytes);
                            cmd_input.set(String::new());
                        }
                    >
                        <input
                            type="text"
                            class="flex-1 rounded border bg-black/50 px-3 py-2 text-sm focus:outline-none"
                            style=move || format!("border-color:{}; color:{};", active_palette.get().dim, active_palette.get().fg)
                            placeholder="Type command for active pane…"
                            prop:value=move || cmd_input.get()
                            on:input=move |ev| cmd_input.set(event_target_value(&ev))
                        />
                        <button type="submit" class="px-4 py-2 rounded border font-bold text-xs">
                            "RUN ↵"
                        </button>
                    </form>
                </div>
            </Show>

            // ── TAB 2: CAPYBARA VOICE COCKPIT ──
            <Show when=move || active_tab.get() == StratumTab::Voice>
                <div class="space-y-3">
                    <div class="rounded border overflow-hidden" style=move || format!("border-color:{};", active_palette.get().dim)>
                        <canvas
                            node_ref=voice_canvas_ref
                            width="840"
                            height="420"
                            class="w-full h-auto block"
                            aria-label="Capybara voice avatar canvas"
                        />
                    </div>

                    // Pose selector + caption strip
                    <div class="flex flex-wrap items-center justify-between gap-2 text-xs">
                        <div class="flex flex-wrap gap-1">
                            {VoicePose::ALL.into_iter().map(|p| {
                                view! {
                                    <button
                                        type="button"
                                        class="px-2 py-0.5 rounded border opacity-80 hover:opacity-100"
                                        on:click=move |_| voice_state.update(|v| v.remote_pose = Some(p))
                                    >
                                        {p.as_str()}
                                    </button>
                                }
                            }).collect_view()}
                        </div>
                        <button
                            type="button"
                            class="px-2.5 py-1 rounded border"
                            on:click=move |_| voice_state.update(|v| v.muted = !v.muted)
                        >
                            {move || if voice_state.get().muted { "TTS: MUTED" } else { "TTS: ON" }}
                        </button>
                    </div>

                    {move || voice_state.get().last_spoken.map(|caption| view! {
                        <div class="rounded border px-3 py-2 text-xs flex items-center justify-between gap-2" style=move || format!("border-color:{};", active_palette.get().dim)>
                            <span>{format!("SAY: {caption}")}</span>
                            <button
                                type="button"
                                class="px-2 py-0.5 rounded border shrink-0"
                                on:click=move |_| {
                                    #[cfg(target_arch = "wasm32")]
                                    speak_local_tts(&caption);
                                }
                            >
                                "REPLAY"
                            </button>
                        </div>
                    })}

                    // Explicit vendor-privacy disclosure & consent before Web Speech STT
                    {move || stt_notice.get().map(|notice| view! {
                        <div class="rounded border border-amber-500/60 bg-amber-950/40 px-3 py-2 text-xs space-y-2">
                            <p>{notice}</p>
                            <Show when=move || !voice_state.get().browser_stt_consent>
                                <button
                                    type="button"
                                    class="px-3 py-1 rounded border border-amber-400 font-bold"
                                    on:click=move |_| {
                                        voice_state.update(|v| v.browser_stt_consent = true);
                                        stt_notice.set(None);
                                    }
                                >
                                    "Consent & Enable Browser Mic STT"
                                </button>
                            </Show>
                        </div>
                    })}

                    // Push-to-Talk + Editable Sanitised Draft + Explicit Confirm / Enter / Cancel
                    <div class="space-y-2 rounded border p-3" style=move || format!("border-color:{};", active_palette.get().accent)>
                        <div class="flex items-center justify-between gap-2 text-xs">
                            <span class="font-bold">
                                {move || format!(
                                    "VOICE DRAFT -> {}",
                                    active_node.get().map(|n| n.alias).unwrap_or_else(|| "demo".to_owned())
                                )}
                            </span>
                            <span class="opacity-75">
                                {move || format!("pose: {}", voice_state.get().effective_pose(connected.get()).as_str())}
                            </span>
                        </div>
                        <textarea
                            rows="2"
                            class="w-full rounded border bg-black/60 px-3 py-2 text-sm focus:outline-none"
                            style=move || format!("border-color:{}; color:{};", active_palette.get().dim, active_palette.get().fg)
                            placeholder="Tap Push-to-Talk or type here. Draft stays local until you tap Send."
                            prop:value=move || voice_state.get().draft
                            on:input=move |ev| {
                                let raw = event_target_value(&ev);
                                voice_state.update(|v| v.set_draft(&raw));
                            }
                        />
                        <div class="flex flex-wrap gap-2 text-xs font-bold">
                            <button
                                type="button"
                                class="px-4 py-2 rounded border"
                                style=move || {
                                    let p = active_palette.get();
                                    if voice_state.get().phase == VoicePhase::Listening {
                                        "background:#ef4444; color:#fff; border-color:#ef4444;".to_owned()
                                    } else {
                                        format!("background:{}; color:{}; border-color:{};", p.accent, p.bg, p.accent)
                                    }
                                }
                                on:click=on_ptt
                            >
                                {move || if voice_state.get().phase == VoicePhase::Listening { "● LISTENING…" } else { "🎙 PUSH TO TALK" }}
                            </button>
                            <button
                                type="button"
                                class="px-3 py-2 rounded border"
                                disabled=move || voice_state.get().draft.is_empty()
                                on:click=move |_| {
                                    let mut bytes = None;
                                    voice_state.update(|v| bytes = v.confirm_dispatch(false));
                                    if let Some(b) = bytes {
                                        send_pty_bytes.run(b);
                                    }
                                }
                            >
                                "SEND TEXT"
                            </button>
                            <button
                                type="button"
                                class="px-3 py-2 rounded border"
                                disabled=move || voice_state.get().draft.is_empty()
                                on:click=move |_| {
                                    let mut bytes = None;
                                    voice_state.update(|v| bytes = v.confirm_dispatch(true));
                                    if let Some(b) = bytes {
                                        send_pty_bytes.run(b);
                                    }
                                }
                            >
                                "SEND + ENTER ↵"
                            </button>
                            <button
                                type="button"
                                class="px-3 py-2 rounded border opacity-80 ml-auto"
                                on:click=move |_| voice_state.update(|v| v.cancel_draft())
                            >
                                "CANCEL"
                            </button>
                        </div>

                        // Optional Layer 1 server-side speech provider endpoint hook
                        <details class="text-xs opacity-80 pt-1">
                            <summary class="cursor-pointer">"Layer 1 Server Speech Fallback (Optional)"</summary>
                            <div class="flex gap-2 mt-2">
                                <input
                                    type="url"
                                    class="flex-1 rounded border bg-black/50 px-2 py-1"
                                    placeholder="https://speech-node.example/api/v1/speech"
                                    prop:value=move || fallback_input.get()
                                    on:input=move |ev| fallback_input.set(event_target_value(&ev))
                                />
                                <button
                                    type="button"
                                    class="px-2.5 py-1 rounded border"
                                    on:click=move |_| {
                                        let url = fallback_input.get_untracked().trim().to_owned();
                                        voice_state.update(|v| {
                                            v.server_fallback_endpoint = if url.is_empty() { None } else { Some(url) };
                                        });
                                    }
                                >
                                    "SET"
                                </button>
                            </div>
                        </details>
                    </div>
                </div>
            </Show>

            // ── TAB 3: GRAPHICAL FEDERATION TELEMETRY ──
            <Show when=move || active_tab.get() == StratumTab::Telemetry>
                <div class="space-y-3">
                    <div class="flex items-center justify-between text-xs">
                        <span>"PROCEDURAL BRAILLE MESH TELEMETRY (stratum-animation)"</span>
                        <button
                            type="button"
                            class="px-2.5 py-1 rounded border"
                            on:click=move |_| terrain_mode.update(|v| *v = !*v)
                        >
                            {move || if terrain_mode.get() { "SCENE: TERRAIN" } else { "SCENE: FEDERATION GLOBE" }}
                        </button>
                    </div>
                    <div class="rounded border overflow-hidden" style=move || format!("border-color:{};", active_palette.get().dim)>
                        <canvas
                            node_ref=tele_canvas_ref
                            width="960"
                            height="450"
                            class="w-full h-auto block"
                            aria-label="Stratum federation graphical telemetry canvas"
                        />
                    </div>
                    // Live telemetry cards for each federated host
                    <div class="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
                        {move || telemetry_hosts.get().into_iter().map(|h| {
                            let stale = h.age_secs > 330;
                            let rtt_str = h.rtt_ms.map(|ms| format!("{ms}ms")).unwrap_or_else(|| "—".to_owned());
                            let state_label = match h.reachable {
                                Some(true) => "ONLINE",
                                Some(false) => "UNREACHABLE",
                                None if stale => "STALE",
                                None => "MESH SAMPLE",
                            };
                            view! {
                                <div
                                    class="rounded border p-2.5 space-y-1.5"
                                    style=move || format!("border-color:{};", if stale { "#f59e0b" } else { active_palette.get().dim })
                                >
                                    <div class="flex items-center justify-between font-bold">
                                        <span>{h.name}</span>
                                        <span class="opacity-80">{format!("{state_label} · {rtt_str}")}</span>
                                    </div>
                                    <div class="flex items-center justify-between opacity-85">
                                        <span>{format!("CPU {}%", h.cpu_pct)}</span>
                                        <span>{format!("RAM {}%", h.ram_pct)}</span>
                                        <span>{format!("age {}s", h.age_secs)}</span>
                                    </div>
                                </div>
                            }
                        }).collect_view()}
                    </div>
                </div>
            </Show>
        </section>
    }
}
