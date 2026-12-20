//! Explicitly consented BBS browser speech. No server speech requests here.
use super::{
    controls::{confirm, selected_reply},
    reviewed, selection,
};
use crate::stratum::{terminal::VoicePose, voice::sanitise_voice_draft};
use gloo::{events::EventListener, timers::callback::Timeout};
use leptos::prelude::*;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::spawn_local;

#[wasm_bindgen(module = "/js/bbs-browser-speech.js")]
extern "C" {
    #[wasm_bindgen(js_name=browserJob)]
    fn browser_job() -> JsValue;
    #[wasm_bindgen(js_name=abortBrowser)]
    fn abort_browser(job: &JsValue);
    #[wasm_bindgen(js_name=stopBrowser)]
    fn stop_browser(job: &JsValue);
    #[wasm_bindgen(catch,js_name=recogniseBrowser)]
    async fn recognise_browser(job: &JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch,js_name=speakBrowser)]
    async fn speak_browser(job: &JsValue, text: &str) -> Result<JsValue, JsValue>;
}

struct Job {
    handle: JsValue,
    _timeout: Timeout,
}
impl Drop for Job {
    fn drop(&mut self) {
        abort_browser(&self.handle);
    }
}

#[derive(Clone, Copy)]
struct Browser {
    valid: Callback<(), bool>,
    job: StoredValue<Option<Job>, LocalStorage>,
    draft: RwSignal<String>,
    note: RwSignal<&'static str>,
    pose: RwSignal<VoicePose>,
    muted: RwSignal<bool>,
}

impl Browser {
    fn ready(self) -> bool {
        !self.job.is_disposed()
            && self.valid.run(())
            && web_sys::window()
                .and_then(|w| w.document())
                .is_some_and(|d| !d.hidden())
    }
    fn cancel(self, note: &'static str) {
        self.job.set_value(None);
        self.pose.set(VoicePose::Idle);
        self.note.set(note);
    }
    fn run(self, reply: Option<String>) {
        if !self.ready() || self.job.with_value(Option::is_some) {
            return;
        }
        let speaking = reply.is_some();
        if speaking && self.muted.get_untracked() {
            return;
        }
        let handle = browser_job();
        self.job.set_value(Some(Job {
            handle: handle.clone(),
            _timeout: Timeout::new(30000, move || self.cancel("Browser speech timed out.")),
        }));
        self.pose.set(if speaking {
            VoicePose::Speaking
        } else {
            VoicePose::Listening
        });
        self.note.set(if speaking {
            "Browser playback…"
        } else {
            "Listening via browser…"
        });
        spawn_local(async move {
            let current = || {
                self.ready()
                    && self
                        .job
                        .with_value(|slot| slot.as_ref().is_some_and(|j| j.handle == handle))
            };
            if !current() {
                return;
            }
            let result = if let Some(text) = reply {
                speak_browser(&handle, &text).await
            } else {
                recognise_browser(&handle).await
            };
            if !current() {
                return;
            }
            let Ok(value) = result else {
                return self.cancel("Browser speech unavailable or denied. Type instead.");
            };
            if speaking {
                return self.cancel("Browser playback finished.");
            }
            let raw = value.as_string().unwrap_or_default();
            let text = sanitise_voice_draft(&raw);
            if raw.chars().count() > 2048 || !reviewed(&text) {
                return self.cancel("No usable transcript. Try again.");
            }
            self.draft.set(text);
            self.cancel("Review the text before sending.");
        });
    }
}

/// Mounted only after disclosure and consent, for a single attachment and target.
#[component]
pub(crate) fn BrowserSpeech(
    valid: Callback<(), bool>,
    send: Callback<String, bool>,
    pose: RwSignal<VoicePose>,
    target: String,
) -> impl IntoView {
    let draft = RwSignal::new(String::new());
    let muted = RwSignal::new(true);
    let b = Browser {
        valid,
        job: StoredValue::new_local(None),
        draft,
        muted,
        pose,
        note: RwSignal::new(""),
    };
    let idle = move || pose.get() == VoicePose::Idle;
    let clear = move || {
        b.cancel("Cancelled.");
        draft.set(String::new());
    };
    let listeners = StoredValue::new_local(Vec::new());
    if let Some(win) = web_sys::window() {
        listeners.update_value(|ls| {
            ls.push(EventListener::new(&win, "pagehide", move |_| clear()));
            if let Some(doc) = win.document() {
                ls.push(EventListener::new(&doc, "visibilitychange", move |_| {
                    if !b.ready() {
                        clear();
                    }
                }));
            }
        });
    }
    on_cleanup(move || {
        let _ = pose.try_set(VoicePose::Idle);
    });
    let dispatch = move |_| {
        let text = draft.get_untracked();
        if !b.ready() || pose.get_untracked() != VoicePose::Idle || !reviewed(&text) {
            return;
        }
        if confirm(&format!("Insert into {target} without Enter?\n\n{text}")) && b.ready() {
            if send.run(text) {
                draft.set(String::new());
                b.note.set("Text sent without Enter.");
            } else {
                b.note.set("Send failed. Check your connection.");
            }
        }
    };
    view! {
        <div class="session-speech" role="group" aria-label="Browser speech">
            <button type="button" disabled=move||!idle()||!draft.get().is_empty() on:click=move |_|b.run(None)>"Push to talk"</button>
            <button type="button" hidden=move||pose.get()!=VoicePose::Listening on:click=move |_|b.job.with_value(|job|if let Some(j)=job{stop_browser(&j.handle)})>"Stop"</button>
            <button type="button" aria-pressed=move||muted.get().to_string() on:click=move |_|{
                if pose.get_untracked()==VoicePose::Speaking{b.cancel("Muted.");}
                muted.update(|v| *v = !*v);
            }>{move||if muted.get(){"Unmute browser"}else{"Mute browser"}}</button>
            <button type="button" disabled=move||muted.get()||!idle() on:mousedown=move|e|e.prevent_default() on:click=move |_|{
                let text=selected_reply();
                if !selection(&text){return b.note.set("Select one line of output, up to 160 UTF-8 bytes.");}
                if confirm(&format!("Allow the browser speech service to read this selection?\n\n{text}")){b.run(Some(text));}
            }>"Read with browser"</button>
            <input type="text" aria-label="Browser voice draft" autocomplete="off" spellcheck="false" disabled=move||!idle()
                placeholder="Review or type a draft" prop:value=move||draft.get() on:input=move|e|draft.set(event_target_value(&e))/>
            <button type="button" disabled=move||!idle()||!reviewed(&draft.get()) on:click=dispatch>"Send text"</button>
            <button type="button" on:click=move |_|clear()>"Cancel"</button>
            <span role="status">{move||b.note.get()}</span>
        </div>
    }
}

/// No default provider. Leaving a mode disposes its callbacks and consent.
#[component]
pub(crate) fn Choice(
    node: Signal<Option<crate::stratum::mesh::MeshNode>>,
    owner: Signal<Option<String>>,
    advertised: RwSignal<bool>,
    windows: RwSignal<crate::stratum::windows::Windows>,
    pin: Callback<()>,
    send: Callback<String, bool>,
    pose: RwSignal<VoicePose>,
) -> impl IntoView {
    let browser = RwSignal::new(false);
    let target = Memo::new(move |_| {
        if !browser.get() {
            return None;
        }
        let n = node.get()?;
        let key = owner.get()?;
        windows.with(|w| {
            if w.pending.is_some() {
                return None;
            }
            let view = match w.pinned.as_deref() {
                Some(id) => {
                    let t = w.entries.iter().find(|t| t.active && t.id == id)?;
                    format!("{} ({id})", t.name)
                }
                None => "shared session (the active window can change)".to_owned(),
            };
            Some((
                key,
                n.origin,
                format!("{} / {} / {view}", n.alias, n.session),
            ))
        })
    });
    let available =
        move || advertised.get() && windows.with(|w| !w.entries.is_empty() && w.pending.is_none());
    view! {
        <style>{include_str!("speech.css")}</style>
        <Show when=move||!browser.get()>
            <Show when=available>
                <p>"Private node · Jarvis playback and node transcription"</p>
            </Show>
            <super::Dock windows pin pose node=Signal::derive(move||if advertised.get(){node.get()}else{None}) owner send/>
        </Show>
        <div class="space-y-2 border-t pt-2">
            <p>"Browser voice · Your browser may send microphone audio and text selected for playback to its vendor (such as Google or Apple). This is separate from private node speech."</p>
            <button class="voice-pin" type="button" disabled=move||windows.with(|w|w.pending.is_some())
                on:click=move |_|browser.update(|v| *v = !*v)>
                {move||if browser.get(){"Disable browser voice"}else{"I consent · Enable browser voice"}}
            </button>
            <For each=move||target.get().into_iter() key=|t|t.clone() children=move|entry|{
                let label=entry.2.clone();
                let valid=Callback::new(move|()|target.try_get_untracked().flatten().as_ref()==Some(&entry));
                view!{<BrowserSpeech valid send pose target=label/>}
            }/>
        </div>
    }
}
