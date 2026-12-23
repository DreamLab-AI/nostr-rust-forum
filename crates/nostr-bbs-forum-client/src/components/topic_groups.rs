//! Moderation UI and section-scoped group lookup. Plaintext stays inside the
//! view. The title follows the channel's existing NIP-44 zone key policy.
use crate::{
    auth::use_auth,
    relay::{ConnectionState, RelayConnection},
    stores::{
        channels::{use_channel_store, ChannelStore},
        thread_subs::try_use_thread_subs,
    },
    topics::{
        groups::{suggestions, Group, Groups},
        topic_title, TopicSummary,
    },
    zone_crypto::store::{channel_zone, try_use_zone_key_store, ZoneKeyStore},
};
use leptos::prelude::*;
use serde_json::{json, Value};
use std::{collections::HashMap, rc::Rc};

#[derive(Clone, Copy)]
pub struct Session {
    pub snapshot: RwSignal<Groups>,
    pub ready: RwSignal<bool>,
    pub error: RwSignal<String>,
    pending: RwSignal<bool>,
    seq: StoredValue<u64>,
    relay: StoredValue<RelayConnection, LocalStorage>,
    channels: ChannelStore,
    keys: Option<ZoneKeyStore>,
    pub channel: Memo<Option<String>>,
    retry: RwSignal<u32>,
    subs: Option<crate::stores::thread_subs::ThreadSubsStore>,
}

impl Session {
    pub fn new(channel: Memo<Option<String>>) -> Self {
        let relay = expect_context::<RelayConnection>();
        let connected = relay.connection_state();
        let authed = relay.authenticated();
        let pk = use_auth().pubkey();
        let s = Self {
            channel,
            relay: StoredValue::new_local(relay),
            snapshot: RwSignal::new(Groups::default()),
            ready: RwSignal::new(false),
            pending: RwSignal::new(false),
            error: RwSignal::new(String::new()),
            seq: StoredValue::new(0),
            channels: use_channel_store(),
            keys: try_use_zone_key_store(),
            retry: RwSignal::new(0),
            subs: try_use_thread_subs(),
        };
        let supported = RwSignal::new(false);
        wasm_bindgen_futures::spawn_local(async move {
            if let Ok(doc) = crate::relay::info::nip11().await {
                supported.try_set(doc["nostr_bbs"]["topic_groups"]["verb"] == "TOPIC-GROUPS");
            }
        });
        Effect::new(move |_| {
            s.retry.track();
            let id = channel.get();
            let online = connected.get() == ConnectionState::Connected;
            let signed = pk.get().is_none() || authed.get();
            s.seq.update_value(|v| *v += 1);
            s.snapshot.set(Groups::default());
            s.error.set(String::new());
            s.ready.set(false);
            s.pending.set(false);
            if let Some(cid) = id.filter(|_| supported.get() && online && signed) {
                s.send(json!({"channel":cid,"op":"list"}), None);
            }
        });
        s
    }
    fn send(&self, body: Value, done: Option<Rc<dyn Fn()>>) {
        let Some(relay) = self.relay.try_get_value() else {
            return;
        };
        let s = *self;
        let channel = body["channel"].as_str().unwrap_or_default().to_string();
        if self.channel.try_get_untracked().flatten().as_ref() != Some(&channel) {
            return;
        }
        self.seq.update_value(|v| *v += 1);
        let seq = self.seq.get_value();
        self.pending.set(true);
        self.error.set(String::new());
        let id = relay.topic_groups(
            body,
            Rc::new(move |res| {
                if s.seq.try_get_value() != Some(seq)
                    || s.channel.try_get_untracked().flatten().as_ref() != Some(&channel)
                {
                    return;
                }
                s.pending.set(false);
                match res.and_then(|v| {
                    Groups::parse(&channel, v)
                        .ok_or_else(|| "Invalid topic group response".to_string())
                }) {
                    Ok(state) => {
                        if let Some(subs) = s.subs {
                            subs.install_groups(state.clone());
                        }
                        s.snapshot.set(state);
                        s.ready.set(true);
                        if let Some(f) = &done {
                            f();
                        }
                    }
                    Err(e) => s.error.set(e),
                }
            }),
        );
        crate::utils::set_timeout_once(
            move || {
                relay.cancel_topic_groups(&id);
                if s.seq.try_get_value() == Some(seq) && s.pending.try_get_untracked() == Some(true)
                {
                    s.pending.set(false);
                    s.error
                        .set("No confirmation from the relay. Refresh before trying again.".into());
                }
            },
            20_000,
        );
    }

    pub fn title(&self, g: &Group) -> Option<String> {
        if g.title.is_empty() {
            return None;
        }
        let Some(epoch) = g.epoch else {
            return Some(g.title.clone());
        };
        let keys = self.keys?;
        keys.revision.track();
        let (zone, _, _) = channel_zone(self.channels, &self.channel.get()?)?;
        let key = keys.lookup(&zone, epoch)?;
        let pk: [u8; 32] = hex::decode(&g.author).ok()?.try_into().ok()?;
        nostr_bbs_core::nip44::decrypt(&key.secret_bytes()?, &pk, &g.title).ok()
    }
    pub fn fold(&self, topics: &mut HashMap<String, TopicSummary>) {
        self.snapshot.with(|s| s.fold(topics, |g| self.title(g)));
    }
}

#[component]
pub fn MergeTools(session: Session, topics: Memo<Vec<TopicSummary>>) -> impl IntoView {
    let auth = use_auth();
    let open = RwSignal::new(false);
    let selected = RwSignal::new(Vec::<String>::new());
    let title = RwSignal::new(String::new());
    let matches = RwSignal::new(None::<Vec<(String, String, u32)>>);
    let confirm = RwSignal::new(None::<String>);
    let message = RwSignal::new(String::new());
    let snapshot = session.snapshot;
    let pending = session.pending;
    let clear = move || {
        selected.set(Vec::new());
        title.set(String::new());
        matches.set(None);
        confirm.set(None);
    };
    let names = Memo::new(move |_| {
        topics.with(|rows| {
            rows.iter()
                .map(|t| (t.id.clone(), topic_title(&t.content)))
                .collect::<HashMap<_, _>>()
        })
    });
    let label = move |id: &str| {
        names.with(|m| {
            format!(
                "{} · {}",
                m.get(id).map(String::as_str).unwrap_or("Unavailable topic"),
                id.chars().take(8).collect::<String>()
            )
        })
    };
    let merge = move |_| {
        let roots = selected.get_untracked();
        let state = snapshot.get_untracked();
        if !(2..=8).contains(&roots.len()) || pending.get_untracked() {
            return;
        }
        let text = title.get_untracked().trim().to_owned();
        let Some((zone, _, encrypted)) = channel_zone(session.channels, &state.channel) else {
            session
                .error
                .set("Cannot determine the section’s zone.".into());
            return;
        };
        let mut body =
            json!({"channel":state.channel,"op":"merge","revision":state.revision,"roots":roots});
        let completed = move || {
            clear();
            message.try_set("Topics merged. New replies go to the main topic.".into());
        };
        if text.is_empty() || !encrypted {
            body["title"] = text.into();
            session.send(body, Some(Rc::new(completed)));
            return;
        }
        let Some(key) = session
            .keys
            .and_then(|k| k.current_send_key(&zone).ok().flatten())
        else {
            session
                .error
                .set("A current zone key is needed for a custom title.".into());
            return;
        };
        let Some(signer) = auth.get_signer() else {
            return;
        };
        pending.set(true);
        let seq = session.seq.get_value();
        wasm_bindgen_futures::spawn_local(async move {
            let sealed = signer.nip44_encrypt(&key.pubkey, &text).await;
            if session.seq.try_get_value() != Some(seq) {
                return;
            }
            match sealed {
                Ok(cipher) => {
                    body["title"] = cipher.into();
                    body["epoch"] = key.epoch.into();
                    session.send(body, Some(Rc::new(completed)));
                }
                Err(_) => {
                    pending.try_set(false);
                    session
                        .error
                        .try_set("Could not encrypt the new title.".into());
                }
            }
        });
    };
    view! {
        <div class="mb-3 text-sm" data-topic-merge="">
            <button class="text-amber-400 underline" on:click=move |_|open.update(|v|*v = !*v)>{move ||if open.get(){"Close merge tools"}else{"Merge topics"}}</button>
            <Show when=move ||open.get()>
                <div class="mt-2 p-4 rounded-lg bg-gray-900 border border-gray-700 space-y-3">
                <p>"Choose 2–8 topics in this section. All posts appear in date order, including opening posts. The main topic supplies the link, default title and destination for new replies."</p>
                <button class="text-amber-400 underline" disabled=move ||pending.get() on:click=move |_|{
                    clear();message.set(String::new());
                    matches.set(Some(topics.with_untracked(|ts|snapshot.with_untracked(|g|suggestions(ts,g)))));
                }>"Suggest duplicates"</button>
                {move ||matches.get().map(|pairs|view!{
                    <div class="space-y-2">
                        {pairs.is_empty().then_some("No close title matches among loaded topics.")}
                        {pairs.into_iter().map(|(a,b,score)|{
                            let line=format!("{score}% title match · {} ↔ {}",label(&a),label(&b));
                            view!{<button class="block text-left text-amber-300" on:click=move |_|{clear();selected.set(vec![a.clone(),b.clone()]);}>{line}</button>}
                        }).collect_view()}
                    </div>
                })}
                <div class="overflow-y-auto space-y-2" style="max-height:16rem">
                {move ||topics.get().into_iter().filter(|t|snapshot.with(|s|s.find(&t.id).is_none())).map(|t|{
                    let id=StoredValue::new(t.id);let text=label(&id.get_value());
                    view!{<label class="flex gap-2 items-start cursor-pointer">
                        <input type="checkbox" prop:checked=move ||selected.with(|v|v.contains(&id.get_value()))
                        disabled=move ||pending.get()||selected.with(|v|v.len()>=8 && !v.contains(&id.get_value()))
                        on:change=move |ev|{message.set(String::new());selected.update(|v|{
                            let key=id.get_value();v.retain(|item|item!=&key);if event_target_checked(&ev)&&v.len()<8{v.push(key)}
                        });}/><span>{text}</span></label>}
                }).collect_view()}
                </div>
                <strong>{move ||format!("Main topic · {} selected",selected.with(Vec::len))}</strong>
                {move ||selected.get().into_iter().map(|key|{
                    let id=StoredValue::new(key);let text=label(&id.get_value());
                    view!{<label class="flex gap-2"><input type="radio" name="primary-topic" prop:checked=move ||selected.with(|v|v.first()==Some(&id.get_value()))
                        on:change=move |_|selected.update(|v|{let k=id.get_value();v.retain(|r|r!=&k);v.insert(0,k);})/>{text}</label>}
                }).collect_view()}
                <input class="w-full rounded p-2 bg-gray-800" placeholder="Optional new title" aria-label="Optional new title" maxlength="150" prop:value=move ||title.get() on:input=move |ev|title.set(event_target_value(&ev)) />
                <button class="rounded px-3 py-2 bg-amber-500 text-gray-900 disabled:opacity-50" disabled=move ||!session.ready.get()||pending.get()||selected.with(Vec::len)<2 on:click=merge>"Merge selected threads"</button>
                <button class="ml-3 text-amber-400" disabled=move ||pending.get() on:click=move |_|{clear();session.retry.update(|n|*n+=1);}>"Refresh"</button>
                {move ||snapshot.get().groups.into_iter().map(|g|{
                    let id=StoredValue::new(g.primary().to_owned());
                    let names=g.roots.iter().map(|ids|label(&ids[0])).collect::<Vec<_>>().join(" + ");
                    view!{<div class="border-t border-gray-700 pt-2">{names}
                        <button class="block text-amber-400" disabled=move ||pending.get() on:click=move |_|{
                            let key=id.get_value();
                            if confirm.get_untracked()!=Some(key.clone()){confirm.set(Some(key));return;}
                            let state=snapshot.get_untracked();
                            session.send(json!({"op":"undo","channel":state.channel,"revision":state.revision,"primary":key}),Some(Rc::new(move ||{clear();message.try_set("Original topics restored. New replies remain under the main topic.".into());})));
                        }>{move ||if confirm.get()==Some(id.get_value()){"Confirm undo"}else{"Undo merge"}}</button>
                    </div>}
                }).collect_view()}
                <div role="status">{move ||if pending.get(){"Waiting for relay…".into()}else if !session.error.get().is_empty(){session.error.get()}else{message.get()}}</div>
                </div>
            </Show>
        </div>
    }
}

/// The raw summaries preserve each source topic's own unread boundary.
#[derive(Clone, Copy)]
pub struct Board {
    pub raw: Memo<HashMap<String, TopicSummary>>,
    pub groups: RwSignal<Groups>,
}
