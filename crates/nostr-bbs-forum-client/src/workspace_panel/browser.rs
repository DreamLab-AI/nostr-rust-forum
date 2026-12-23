//! Native forum UI. Core owns signing and the wire protocol.
use super::windows;
use super::{avatar, Access, Grid, Panel, Phase};
use crate::{
    auth::{use_auth, AuthStore},
    stores::zone_access::use_zone_access,
    stratum::{
        mesh::{configured_mesh_nodes, MeshNode},
        session::{open_session_websocket, request_attach_ticket, ATTACH_WS_SUBPROTOCOL},
    },
};
use gloo::{events::EventListener, timers::callback::Timeout};
use leptos::{html, prelude::*};
use wasm_bindgen::{closure::Closure, JsCast};
use web_sys::{MessageEvent, ResizeObserver, WebSocket};

#[component]
pub(crate) fn Workspace() -> impl IntoView {
    let auth = use_auth();
    let zones = use_zone_access();
    let key = auth.pubkey();
    let authenticated = auth.is_authenticated();
    let access = Memo::new(move |_| {
        let key = key.get();
        let delegated = zones.can_access_stratum_mesh(key.as_deref());
        Access::resolve(authenticated.get(), zones.loaded.get(), key, delegated)
    });
    // Principal changes replace the panel owner and drop all private state.
    view! {
        <section aria-label="Stratum workspace" class="p-3 sm:p-6 text-gray-100">
            {move || match access.get() {
                Access::SignedOut => view! { <p role="status">"Sign in to access Stratum."</p> }.into_any(),
                Access::Checking => view! { <p role="status">"Checking workspace access…"</p> }.into_any(),
                Access::Denied => view! { <p role="status">"Workspace access is unavailable for this account."</p> }.into_any(),
                Access::Granted(owner) => {
                    let nodes = configured_mesh_nodes();
                    if nodes.is_empty() {
                        view! { <p role="status">"No interactive workspace nodes are configured."</p> }.into_any()
                    } else {
                        view! { <Console owner access nodes/> }.into_any()
                    }
                }
            }}
        </section>
    }
}

struct Connection {
    socket: WebSocket,
    listeners: Vec<EventListener>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.listeners.clear();
        let _ = self.socket.close();
    }
}

#[derive(Clone, Copy)]
struct Controller {
    owner: StoredValue<String>,
    access: Memo<Access>,
    panel: RwSignal<Panel>,
    stream: StoredValue<Option<Connection>, LocalStorage>,
    deadline: StoredValue<Option<Timeout>, LocalStorage>,
    issue: RwSignal<String>,
    follow: RwSignal<bool>,
    windows: RwSignal<windows::Windows>,
    voice_node: RwSignal<Option<MeshNode>>,
}

impl Controller {
    fn authorized(self) -> bool {
        matches!((self.owner.try_get_value(), self.access.try_get_untracked()),
            (Some(expected), Some(Access::Granted(actual))) if actual == expected)
    }

    fn current(self, epoch: u64) -> bool {
        self.authorized() && self.panel.try_with_untracked(|p| p.epoch == epoch) == Some(true)
    }

    fn reset(self, node: usize, reason: &str) {
        self.panel.update(|p| p.reset(node));
        self.voice_node.set(None);
        self.windows.set(windows::Windows::default());
        self.deadline.set_value(None);
        self.stream.set_value(None);
        self.follow.set(true);
        self.issue.set(reason.to_string());
    }

    fn stop(self, reason: &str) {
        self.reset(self.panel.with_untracked(|p| p.node), reason);
    }
    fn send(self, send: impl FnOnce(&WebSocket) -> Result<(), wasm_bindgen::JsValue>) -> bool {
        self.authorized()
            && self.stream.with_value(|stream| {
                stream.as_ref().is_some_and(|conn| {
                    conn.socket.ready_state() == WebSocket::OPEN
                        && conn.socket.buffered_amount() < 65536
                        && send(&conn.socket).is_ok()
                })
            })
    }

    fn send_size(self, frame: String) {
        if !self.send(|socket| socket.send_with_str(&frame)) {
            self.stop("The terminal size could not be sent. Reconnect to continue.");
        }
    }

    fn connect(self, auth: AuthStore, targets: &[MeshNode]) {
        if !self.authorized() {
            return;
        }
        let Some(signer) = auth.get_signer() else {
            self.issue
                .set("A signed-in account with a signer is required.".into());
            return;
        };
        if signer.public_key() != self.owner.get_value() {
            self.stop("Account changed. Sign in again.");
            return;
        }
        let Some((epoch, grid)) = self.panel.try_update(|p| p.begin(targets.len())).flatten()
        else {
            return;
        };
        let node = targets[self.panel.with_untracked(|p| p.node)].clone();
        self.issue.set(String::new());
        self.deadline.set_value(Some(Timeout::new(30_000, move || {
            if self.current(epoch) && self.panel.with_untracked(|p| p.phase == Phase::Connecting) {
                self.stop("Connection timed out. Try connecting again.");
            }
        })));
        wasm_bindgen_futures::spawn_local(async move {
            if !self.current(epoch) {
                return;
            }
            let result = request_attach_ticket(&*signer, &node, grid.0, grid.1).await;
            if !self.current(epoch) {
                return;
            }
            let ticket = match result {
                Ok(ticket) if ticket.session == node.session => ticket,
                Ok(_) => return self.stop("The node returned a different session."),
                Err(_) => {
                    return self
                        .stop("Attach request failed. Check node access and browser origin.")
                }
            };
            let Ok(socket) = open_session_websocket(&node, &ticket.ticket) else {
                return self.stop("Could not open the workspace connection.");
            };
            self.voice_node.set(ticket.voice.then_some(node));
            self.listen(socket, epoch);
        });
    }

    fn listen(self, socket: WebSocket, epoch: u64) {
        let open = EventListener::new(&socket, "open", move |_| {
            if !self.current(epoch) {
                return;
            }
            if !self.stream.with_value(|s| {
                s.as_ref()
                    .is_some_and(|c| c.socket.protocol() == ATTACH_WS_SUBPROTOCOL)
            }) {
                return self.stop("The node did not negotiate the session protocol.");
            }
            self.deadline.set_value(None);
            if let Some(frame) = self.panel.try_update(|p| p.opened(epoch)).flatten() {
                self.send_size(frame);
                self.probe(epoch);
            }
        });
        let message = EventListener::new(&socket, "message", move |event| {
            if !self.current(epoch) {
                return;
            }
            let data = event.unchecked_ref::<MessageEvent>().data();
            if let Some(text) = data.as_string() {
                self.control(epoch, &text);
            } else if data.is_instance_of::<js_sys::ArrayBuffer>() {
                let bytes = js_sys::Uint8Array::new(&data).to_vec();
                self.panel.update(|p| p.receive(epoch, &bytes));
            }
        });
        let close = EventListener::new(&socket, "close", move |_| {
            if self.current(epoch) {
                self.stop("Session closed. Connect again when ready.");
            }
        });
        let error = EventListener::new(&socket, "error", move |_| {
            if self.current(epoch) {
                self.stop("Connection failed. Check session access and reconnect.");
            }
        });
        self.stream.set_value(Some(Connection {
            socket,
            listeners: vec![open, message, close, error],
        }));
    }
}

// Keep the terminal measured in CSS pixels, including font zoom and the
// reduced visual viewport while a mobile software keyboard is open.
fn watch_size(
    c: Controller,
    output: NodeRef<html::Pre>,
    sample: NodeRef<html::Span>,
    height: RwSignal<String>,
) {
    Effect::new(move |_| {
        let (Some(output), Some(sample), Some(window)) =
            (output.get(), sample.get(), web_sys::window())
        else {
            return;
        };
        let viewport = window.visual_viewport();
        let terminal = output.clone();
        let glyph = sample.clone();
        let measure = move || {
            let cell = sample.get_bounding_client_rect();
            if let Some(grid) = Grid::measured(
                output.client_width().into(),
                output.client_height().into(),
                cell.width(),
                cell.height(),
            ) {
                if c.panel.try_with_untracked(|p| p.grid) == Some(Some(grid)) {
                    return;
                }
                if let Some(frame) = c.panel.try_update(|p| p.resize(grid)).flatten() {
                    c.send_size(frame);
                }
            }
        };
        measure();
        let callback = Closure::<dyn FnMut()>::new(measure);
        let observer = ResizeObserver::new(callback.as_ref().unchecked_ref()).ok();
        if let Some(o) = &observer {
            o.observe(&terminal);
            o.observe(&glyph);
        }
        let resize = viewport.map(|v| {
            let view = v.clone();
            let sync = move || height.set(format!("{}px", view.height()));
            sync();
            EventListener::new(&v, "resize", move |_| sync())
        });
        let handles = StoredValue::new_local((observer, callback, resize));
        on_cleanup(move || {
            handles.with_value(|(observer, _, _)| {
                if let Some(o) = observer {
                    o.disconnect();
                }
            });
            handles.dispose();
        });
    });
}

#[component]
fn Console(owner: String, access: Memo<Access>, nodes: Vec<MeshNode>) -> impl IntoView {
    let auth = use_auth();
    let pose = RwSignal::new(crate::stratum::terminal::VoicePose::Idle);
    let panel = RwSignal::new(Panel::new());
    let c = Controller {
        owner: StoredValue::new(owner),
        access,
        panel,
        stream: StoredValue::new_local(None),
        deadline: StoredValue::new_local(None),
        issue: RwSignal::new(String::new()),
        follow: RwSignal::new(true),
        voice_node: RwSignal::new(None),
        windows: RwSignal::new(windows::Windows::default()),
    };
    let options = nodes
        .iter()
        .enumerate()
        .map(|(index, node)| {
            let label = format!("{} · {}", node.alias, node.origin);
            view! { <option value=index.to_string()>{label}</option> }
        })
        .collect_view();
    let output = NodeRef::<html::Pre>::new();
    let sample = NodeRef::<html::Span>::new();
    let height = RwSignal::new("100dvh".to_string());
    watch_size(c, output, sample, height);
    let phase = Memo::new(move |_| panel.with(|p| p.phase));
    let idle = move || phase.get() == Phase::Idle;
    let switching = Memo::new(move |_| c.windows.with(|w| w.pending.is_some()));
    let offline = move || phase.get() != Phase::Live || switching.get();
    let transcript = Memo::new(move |_| panel.with(Panel::transcript));
    let draft = Memo::new(move |_| panel.with(|p| p.draft.clone()));
    Effect::new(move |_| {
        transcript.track();
        if c.follow.get() {
            if let Some(el) = output.get() {
                el.set_scroll_top(el.scroll_height());
            }
        }
    });
    let submit = move || {
        if switching.get_untracked() {
            return;
        }
        if let Some(result) =
            panel.try_update(|p| p.submit(|bytes| c.send(|ws| ws.send_with_u8_array(bytes))))
        {
            c.issue.set(result.err().unwrap_or_default().into());
            if result.is_ok() {
                c.follow.set(true);
            }
        }
    };
    let count = nodes.len();
    let switch = move |event| {
        if let Ok(index) = event_target_value(&event).parse::<usize>() {
            if index < count {
                c.reset(index, "");
            }
        }
    };
    let target = nodes
        .iter()
        .map(|n| format!("{} / {}", n.alias, n.session))
        .collect::<Vec<_>>();
    let toggle = move |_| {
        if phase.get_untracked() == Phase::Idle {
            c.connect(auth, &nodes);
        } else {
            c.stop("");
        }
    };
    let scroll = move |_| {
        if let Some(el) = output.get_untracked() {
            c.follow
                .set(el.scroll_height() - el.scroll_top() - el.client_height() <= 2);
        }
    };
    let edit = move |ev| {
        if switching.get_untracked() {
            return;
        }
        panel.update(|p| p.edit(event_target_value(&ev)));
        c.issue.set(String::new());
    };
    let keys = move |ev: web_sys::KeyboardEvent| {
        if ev.key() == "Enter" && !ev.is_composing() && !ev.shift_key() {
            ev.prevent_default();
            if !ev.repeat() && !panel.with_untracked(|p| p.confirm) {
                submit();
            }
        }
    };
    view! {
        <style>{include_str!("panel.css")}</style>
        <div class="workspace-panel" style=move || format!("--viewport:{}",height.get())>
            <header>
                <h1>"Stratum"</h1>
                <span class="workspace-target">{move || panel.with(|p| target[p.node].clone())}</span>
                <label hidden={count==1}>"Node"
                    <select on:change=switch>{options}</select>
                </label>
                <span role="status">{move || match phase.get() {
                    Phase::Idle => "Disconnected",
                    Phase::Connecting => "Connecting…",
                    Phase::Live => "Connected",
                }}</span>
                <button type="button" on:click=toggle disabled=move || panel.with(|p| p.grid.is_none())>
                    {move || match phase.get() {
                        Phase::Idle => "Connect",
                        Phase::Connecting => "Cancel",
                        Phase::Live => "Disconnect",
                    }}
                </button>
            </header>
            <aside aria-label="Workspace avatar">
                <avatar::Avatar pose live=Signal::derive(move || phase.get()==Phase::Live) />
            </aside>
            <div class="workspace-view">
                <WindowStrip c/>
                <div class="workspace-screen">
                <span node_ref=sample aria-hidden="true">"M"</span>
                <pre data-session-output="" node_ref=output tabindex="0" role="region" aria-label="Terminal output and scrollback"
                    on:scroll=scroll>{move || transcript.get()}</pre>
                <Show when=idle>
                    <p>"Connect to the selected node with your signed-in key. Workspace access is checked separately from storage."</p>
                </Show>
                <button type="button" hidden=move || c.follow.get() on:click=move |_| c.follow.set(true)>
                    "Return to live output"
                </button>
            </div>
            <div class="workspace-voice">
                <crate::stratum::speech::Dock node=Signal::derive(move||c.voice_node.get()) owner=Signal::derive(move||match c.access.get(){Access::Granted(key)=>Some(key),_=>None}) windows=c.windows pose
                  pin=Callback::new(move|()|{
                    if c.authorized(){if let Some(frame)=c.windows.try_update(|w|w.pin()).flatten(){c.switch_frame(frame);}}
                  })
                  send=Callback::new(move|line:String|c.send(|socket|socket.send_with_u8_array(line.as_bytes()))) />
            </div>
            </div>
            <p role="alert">{move || c.issue.get()}</p>
            {move || {
                let _ = switching.get();
                view! {
            <div class="workspace-input">
                <textarea aria-label="Terminal input" rows="2" disabled=offline
                    autocapitalize="off" spellcheck="false"
                    placeholder="Command · Shift + Enter for a new line"
                    prop:value=move || draft.get() on:input=edit on:keydown=keys></textarea>
                <button type="button" on:click=move |_| submit() disabled=offline>
                    {move || if panel.with(|p| p.confirm) {"Confirm lines"} else {"Enter"}}
                </button>
            </div>
                }
            }}
        </div>
    }
}
impl Controller {
    fn probe(self, epoch: u64) {
        if !self.current(epoch) || !self.windows.try_update(|w| w.probe()).unwrap_or(false) {
            return;
        }
        if !self.send(|socket| socket.send_with_str(windows::LIST)) {
            self.windows.update(|w| w.waiting = false);
            return;
        }
        self.deadline.set_value(Some(Timeout::new(4500, move || {
            if self.current(epoch) && self.windows.with_untracked(|w| w.waiting) {
                self.windows.update(|w| {
                    w.waiting = false;
                    w.entries.clear()
                });
            }
        })));
    }

    fn select(self, target: &windows::Window) {
        if !self.authorized() {
            return;
        }
        let prompt = format!(
            "Switch to {} ({})? Discard the current draft and clear the terminal.",
            target.name, target.id
        );
        if !web_sys::window()
            .and_then(|win| win.confirm_with_message(&prompt).ok())
            .unwrap_or(false)
        {
            return;
        }
        let Some(frame) = self.windows.try_update(|w| w.select(target)).flatten() else {
            return;
        };
        self.switch_frame(frame);
    }
    fn switch_frame(self, frame: String) {
        let epoch = self.panel.with_untracked(|p| p.epoch);
        self.panel.update(|p| p.edit(String::new()));
        self.issue.set(String::new());
        if !self.send(|s| s.send_with_str(&frame)) {
            return self.stop("Window switch failed. Reconnect to continue.");
        }
        self.deadline.set_value(Some(Timeout::new(10000, move || {
            if self.current(epoch) && self.windows.with_untracked(|w| w.pending.is_some()) {
                self.stop("Window switch timed out. Reconnect to continue.");
            }
        })));
    }

    fn control(self, epoch: u64, text: &str) {
        let Some(action) = self.windows.try_update(|w| w.reply(text)) else {
            return;
        };
        match action {
            windows::Action::Updated => {
                self.deadline.set_value(Some(Timeout::new(1100, move || {
                    if self.current(epoch) {
                        self.windows.update(|w| w.cooling = false);
                    }
                })));
            }
            windows::Action::Close => {
                self.stop("The target could not be verified. Reconnect to continue.")
            }
            windows::Action::Ignore => (),
            windows::Action::Resume(frame) => {
                self.panel.update(|p| {
                    p.edit(String::new());
                    p.screen = p
                        .grid
                        .map(|g| crate::stratum::terminal::VtTerminal::new(g.0.into(), g.1.into()));
                });
                self.follow.set(true);
                if !self.send(|s| s.send_with_str(&frame)) {
                    return self.stop("Window resume failed. Reconnect to continue.");
                }
                self.deadline
                    .set_value(Some(Timeout::new(1100, move || self.probe(epoch))));
            }
        }
    }
}

#[component]
fn WindowStrip(c: Controller) -> impl IntoView {
    move || {
        c.windows.with(|w| {
        let busy=w.waiting || w.pending.is_some();
        let current=w.entries.iter().find(|item|item.active).map(|item|format!("{} {}",item.id,item.name));
        let status=if let Some(id)=&w.pending {format!("Switching to {id}…")}
            else if let Some(label)=current {format!("Active · {label}")}
            else if let Some(id)=&w.pinned {format!("Active · {id}")}
            else {return None};
        let tabs=w.entries.iter().cloned().map(|item|{
            let label=format!("{} {}",item.id,item.name);
            let time = if item.activity == 0 { "No activity timestamp".to_owned() }
                else {format!("Last activity {:02}:{:02} UTC", (item.activity / 3600) % 24, (item.activity / 60) % 60)};
            let hint = format!("{label} · {time}");
            view!{
                <button type="button" aria-current=item.active.to_string() disabled={busy||item.active}
                    title=hint.clone() aria-label=hint on:click=move |_| c.select(&item)>
                    <bdi>{label}</bdi><small>{time}</small>
                </button>
            }
        }).collect_view();
        Some(view!{
            <div class="workspace-tabs" role="group" aria-label="tmux windows">
                <span role="status">{status}</span>
                {tabs}
                <button type="button" disabled={busy || w.cooling} on:click=move |_| c.probe(c.panel.with_untracked(|p|p.epoch))>
                    "Refresh"
                </button>
            </div>
        })
    })
    }
}
