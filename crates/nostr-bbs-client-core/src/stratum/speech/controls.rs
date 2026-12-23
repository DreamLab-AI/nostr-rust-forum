//! A mount lives for one account, attachment and confirmed tmux view.
use super::{clip, reviewed, selection, wav};
use crate::{
    auth::{use_auth, AuthStore},
    stratum::{
        mesh::MeshNode, signed_fetch, terminal::VoicePose, Budget, StratumRequest, StratumUrl,
    },
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use futures_util::future::{AbortHandle, Abortable};
use gloo::{events::EventListener, timers::callback::Timeout};
use leptos::prelude::*;
use serde::Deserialize;
use serde_json::json;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::spawn_local;

#[wasm_bindgen(module = "/js/session-audio.js")]
extern "C" {
    fn media() -> JsValue;
    #[wasm_bindgen(js_name=cancelMedia)]
    fn cancel_media(m: &JsValue);
    #[wasm_bindgen(catch)]
    async fn record(m: &JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    async fn finish(m: &JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    async fn prepare(m: &JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    async fn play(m: &JsValue, wav: js_sys::Uint8Array) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(js_name=selectedReply)]
    pub(super) fn selected_reply() -> String;
}

struct Job {
    media: JsValue,
    abort: AbortHandle,
    timer: Option<Timeout>,
}
impl Drop for Job {
    fn drop(&mut self) {
        self.abort.abort();
        cancel_media(&self.media);
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Stage {
    Ready,
    Permission,
    Listening,
    Encoding,
    Recorded,
    Waiting,
    Review,
    Speaking,
}

#[derive(Clone, Copy)]
struct Desk {
    auth: AuthStore,
    key: Memo<Option<String>>,
    owner: StoredValue<String>,
    node: StoredValue<MeshNode>,
    current: Callback<(), bool>,
    job: StoredValue<Option<Job>, LocalStorage>,
    clip: StoredValue<Vec<u8>>,
    draft: RwSignal<String>,
    note: RwSignal<&'static str>,
    stage: RwSignal<Stage>,
    pose: RwSignal<VoicePose>,
}

impl Desk {
    fn valid(self) -> bool {
        !self.job.is_disposed()
            && self.current.run(())
            && self.key.get_untracked() == self.owner.try_get_value()
            && web_sys::window()
                .and_then(|w| w.document())
                .is_some_and(|d| !d.hidden())
    }
    fn status(self, s: Stage, note: &'static str) {
        self.stage.set(s);
        self.note.set(note);
        self.pose.set(match s {
            Stage::Listening => VoicePose::Listening,
            Stage::Waiting | Stage::Encoding => VoicePose::Thinking,
            Stage::Speaking => VoicePose::Speaking,
            _ => VoicePose::Idle,
        });
    }
    fn clear(self, note: &'static str) {
        self.job.set_value(None);
        self.clip.set_value(vec![]);
        self.draft.set(String::new());
        self.status(Stage::Ready, note);
    }
    fn start<F, Fut>(self, handle: JsValue, work: F)
    where
        F: FnOnce(JsValue) -> Fut + 'static,
        Fut: std::future::Future<Output = Result<(), &'static str>> + 'static,
    {
        let (abort, registration) = AbortHandle::new_pair();
        self.job.set_value(Some(Job {
            media: handle.clone(),
            abort,
            timer: Some(Timeout::new(30000, move || self.clear("Voice timed out."))),
        }));
        spawn_local(async move {
            let task = async move {
                if !self.valid() {
                    return self.clear("Voice stopped.");
                }
                if let Err(reason) = work(handle).await {
                    self.clear(reason);
                }
            };
            let _ = Abortable::new(task, registration).await;
        });
    }
    fn listen(self) {
        if !self.valid() || self.stage.get_untracked() != Stage::Ready {
            return;
        }
        self.status(Stage::Permission, "Waiting for microphone permission…");
        self.start(media(), move |m| async move {
            record(&m)
                .await
                .map_err(|_| "Microphone unavailable. Check permission or type instead.")?;
            if !self.valid() {
                return Err("Recording cancelled.");
            }
            self.status(Stage::Listening, "Recording · 5 seconds maximum");
            self.job.update_value(|j| {
                if let Some(j) = j {
                    j.timer = Some(Timeout::new(5000, move || self.stop()));
                }
            });
            Ok(())
        });
    }
    fn stop(self) {
        if self.stage.get_untracked() != Stage::Listening {
            return;
        }
        self.status(Stage::Encoding, "Preparing clip locally…");
        self.job.update_value(|j| {
            if let Some(j) = j {
                let (abort, registration) = AbortHandle::new_pair();
                j.abort = abort;
                j.timer = Some(Timeout::new(10000, move || {
                    self.clear("Recording timed out.")
                }));
                let m = j.media.clone();
                spawn_local(async move {
                    let task = async move {
                        let packets = finish(&m).await.ok().map(|array| {
                            js_sys::Array::from(&array)
                                .iter()
                                .map(|p| js_sys::Uint8Array::new(&p).to_vec())
                                .collect::<Vec<_>>()
                        });
                        self.job.set_value(None);
                        if !self.valid() {
                            return self.clear("Recording cancelled.");
                        }
                        let Some(bytes) = packets.and_then(|p| clip(&p)) else {
                            return self
                                .clear("Could not encode this clip. Try a shorter recording.");
                        };
                        self.clip.set_value(bytes);
                        self.status(
                            Stage::Recorded,
                            "Recorded locally. Transcribe sends this clip to the selected node.",
                        );
                    };
                    let _ = Abortable::new(task, registration).await;
                });
            }
        });
    }
    async fn request(self, data: serde_json::Value) -> Result<Vec<u8>, &'static str> {
        let fail = "Voice unavailable or refused. Check signing and node permissions.";
        let signer = self.auth.get_signer().ok_or(fail)?;
        if !self.valid() || signer.public_key() != self.owner.get_value() {
            return Err(fail);
        }
        let node = self.node.get_value().stratum_node().ok_or(fail)?;
        let url = StratumUrl::from_trusted_raw(format!("{}/api/v1/sessions/voice", node.origin()));
        let request = StratumRequest::PostJson {
            body: data.to_string().into_bytes(),
        };
        let reply = signed_fetch(&node, &*signer, &url, &request, Budget::Quick)
            .await
            .map_err(|_| fail)?;
        if !self.valid() || reply.status != 200 || reply.truncated {
            return Err(fail);
        }
        Ok(reply.body)
    }
    fn transcribe(self) {
        if !self.valid() || self.stage.get_untracked() != Stage::Recorded {
            return;
        }
        self.status(Stage::Waiting, "Requesting transcription…");
        let data = self.clip.with_value(|v| STANDARD.encode(v));
        self.clip.set_value(vec![]);
        self.start(media(), move |_| async move {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Transcript {
                text: String,
            }
            let body = self.request(json!({"op":"transcribe","data":data})).await?;
            let invalid = "No usable transcript. Record again.";
            let reply: Transcript = serde_json::from_slice(&body).map_err(|_| invalid)?;
            if reply.text.chars().count() > 2048 {
                return Err(invalid);
            }
            let draft = crate::stratum::voice::sanitise_voice_draft(&reply.text);
            if !reviewed(&draft) {
                return Err(invalid);
            }
            self.job.set_value(None);
            self.draft.set(draft);
            self.status(
                Stage::Review,
                "Review before sending. Send inserts text without Enter.",
            );
            Ok(())
        });
    }
    fn read(self) {
        if !self.valid() || self.stage.get_untracked() != Stage::Ready {
            return;
        }
        let text = selected_reply();
        if !selection(&text) {
            return self
                .note
                .set("Select one line of output, up to 160 UTF-8 bytes.");
        }
        if !confirm(&format!(
            "Send only this selection to {} for Jarvis playback?\n\n{text}",
            self.node.get_value().origin
        )) {
            return;
        }
        self.status(Stage::Waiting, "Requesting Jarvis audio…");
        self.start(media(), move |m| async move {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Audio {
                #[serde(rename = "mimeType")]
                mime: String,
                data: String,
            }
            let fail = "Jarvis playback unavailable.";
            prepare(&m).await.map_err(|_| fail)?;
            let body = self
                .request(json!({"op":"speak","voice":"jarvis","text":text}))
                .await?;
            let audio: Audio = serde_json::from_slice(&body).map_err(|_| fail)?;
            let bytes = STANDARD.decode(audio.data).map_err(|_| fail)?;
            if audio.mime != "audio/wav" || !wav(&bytes) {
                return Err(fail);
            }
            self.status(Stage::Speaking, "Playing selection · Jarvis");
            play(&m, js_sys::Uint8Array::from(bytes.as_slice()))
                .await
                .map_err(|_| fail)?;
            self.clear("Playback finished.");
            Ok(())
        });
    }
}

pub(super) fn confirm(message: &str) -> bool {
    web_sys::window()
        .and_then(|w| w.confirm_with_message(message).ok())
        .unwrap_or(false)
}

/// Render only for a confirmed private view. The owner must remount on a target change.
#[component]
pub fn Speech(
    node: MeshNode,
    owner: String,
    window: String,
    current: Callback<(), bool>,
    send: Callback<String, bool>,
    pose: RwSignal<VoicePose>,
) -> impl IntoView {
    let label = format!("{} / {} / {window}", node.alias, node.session);
    let desk = Desk {
        key: use_auth().pubkey(),
        auth: use_auth(),
        owner: StoredValue::new(owner),
        node: StoredValue::new(node),
        current,
        job: StoredValue::new_local(None),
        clip: StoredValue::new(vec![]),
        draft: RwSignal::new(String::new()),
        note: RwSignal::new(""),
        stage: RwSignal::new(Stage::Ready),
        pose,
    };
    let s = desk.stage;
    let draft = desk.draft;
    let listeners = StoredValue::new_local(Vec::new());
    if let Some(win) = web_sys::window() {
        listeners.update_value(|ls| {
            ls.push(EventListener::new(&win, "pagehide", move |_| {
                desk.clear("Voice stopped.")
            }));
            if let Some(doc) = win.document() {
                ls.push(EventListener::new(&doc, "visibilitychange", move |_| {
                    if !desk.valid() {
                        desk.clear("Voice stopped.");
                    }
                }));
            }
        });
    }
    on_cleanup(move || {
        let _ = pose.try_set(VoicePose::Idle);
    });
    let dispatch = move |_| {
        let line = draft.get_untracked();
        if s.get_untracked() != Stage::Review || !reviewed(&line) || !desk.valid() {
            return;
        }
        if confirm(&format!("Insert into {label} without Enter?\n\n{line}")) && desk.valid() {
            if send.run(line) {
                desk.clear("Text sent without Enter.");
            } else {
                desk.clear("Could not send. Check the window.");
            }
        }
    };
    view! {
        <div class="session-speech" role="group" aria-label="Workspace voice">
            <Show when=move||s.get()==Stage::Ready>
                <button type="button" on:click=move |_|desk.listen()>"Record"</button>
                <button type="button" on:mousedown=move |e|e.prevent_default() on:click=move |_|desk.read()>"Read selection"</button>
            </Show>
            <Show when=move||s.get()==Stage::Listening>
                <button type="button" on:click=move |_|desk.stop()>"Stop"</button>
            </Show>
            <Show when=move||s.get()==Stage::Recorded>
                <button type="button" on:click=move |_|desk.transcribe()>"Transcribe"</button>
            </Show>
            <input hidden=move||s.get()!=Stage::Review type="text" aria-label="Editable voice transcript" autocomplete="off" spellcheck="false"
                prop:value=move||draft.get() on:input=move|ev|draft.set(event_target_value(&ev))/>
            <button hidden=move||s.get()!=Stage::Review type="button" disabled=move||!reviewed(&draft.get()) on:click=dispatch>"Send text"</button>
            <button hidden=move||s.get()==Stage::Ready type="button" on:click=move |_|desk.clear("Cancelled.")>"Cancel"</button>
            <span role="status">{move||desk.note.get()}</span>
        </div>
    }
}

/// Both shells keep controls scoped to one verified attachment. The key
/// deliberately excludes activity timestamps and ordinary terminal updates.
#[component]
pub fn Dock(
    node: Signal<Option<MeshNode>>,
    owner: Signal<Option<String>>,
    windows: RwSignal<crate::stratum::windows::Windows>,
    pin: Callback<()>,
    send: Callback<String, bool>,
    pose: RwSignal<VoicePose>,
) -> impl IntoView {
    let view = Memo::new(move |_| {
        let node = node.get()?;
        let owner = owner.get()?;
        windows.with(|w| {
            if w.pending.is_some() {
                return None;
            }
            let active = w.entries.iter().find(|t| t.active)?;
            Some((
                node,
                owner,
                active.id.clone(),
                active.name.clone(),
                w.pinned.as_ref() == Some(&active.id),
            ))
        })
    });
    view! {
        <style>{include_str!("speech.css")}</style>
        <For each=move||view.get().into_iter() key=|(n,o,id,name,pinned)|(n.node.clone(),n.origin.clone(),n.session.clone(),o.clone(),id.clone(),name.clone(),*pinned)
            children=move|target|{
                let (node,owner,id,name,pinned)=target.clone();
                let window=format!("{name} ({id})");
                if !pinned{
                    return view!{<button type="button" class="voice-pin" on:click=move |_|{
                        if confirm(&format!("Pin {} / {} / {window} for voice? This clears the terminal and unsent input. The microphone stays off.",node.alias,node.session)) && view.get_untracked().as_ref()==Some(&target){pin.run(());}
                    }>"Pin for voice"</button>}.into_any();
                }
                let current=Callback::new(move|()|view.try_get_untracked().flatten().as_ref()==Some(&target));
                view!{<Speech node owner window current send pose/>}.into_any()
            }
        />
    }
}
