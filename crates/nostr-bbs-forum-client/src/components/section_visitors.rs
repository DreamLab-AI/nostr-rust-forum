//! Only mounted forum routes can report a visit. Background loads, history
//! requests and the read receipt store have no path to this code.
use super::user_display::try_display_name_tracked;
use crate::{auth::use_auth, relay::RelayConnection, stores::preferences::use_preferences};
use gloo::{events::EventListener, timers::callback::Interval};
use leptos::prelude::*;
use send_wrapper::SendWrapper;
use std::{cell::Cell, rc::Rc};

/// A section displays the list. A topic only reports activity in its parent.
pub fn observe(channel: Memo<Option<String>>, display: bool) -> RwSignal<Vec<String>> {
    let relay = expect_context::<RelayConnection>();
    let authed = relay.authenticated();
    let me = use_auth().pubkey();
    let prefs = use_preferences();
    let share = Memo::new(move |_| {
        me.get()
            .is_some_and(|pk| prefs.with(|p| p.share_visits.contains(&pk)))
    });
    let members = RwSignal::new(Vec::new());
    let supported = RwSignal::new(false);
    wasm_bindgen_futures::spawn_local(async move {
        if let Ok(doc) = crate::relay::info::nip11().await {
            let cap = &doc["nostr_bbs"]["section_visitors"];
            supported.try_set(
                cap["verb"] == "SECTION-VISITORS"
                    && cap["version"] == 1
                    && cap["window_secs"] == 1800,
            );
        }
    });
    Effect::new(move |_| {
        members.set(Vec::new());
        let Some(cid) = channel.get() else {
            return;
        };
        let sharing = share.get();
        if (!display && !sharing) || !supported.get() || !authed.get() || me.get().is_none() {
            return;
        }
        let Some(doc) = web_sys::window().and_then(|w| w.document()) else {
            return;
        };
        let active = Rc::new(Cell::new(true));
        let mut listeners = Vec::new();
        for event in ["keydown", "pointerdown", "scroll"] {
            let flag = active.clone();
            listeners.push(EventListener::new_with_options(
                &doc,
                event,
                gloo::events::EventListenerOptions::run_in_capture_phase(),
                move |_| flag.set(true),
            ));
        }
        let visible = RwSignal::new(!doc.hidden());
        let d = doc.clone();
        let flag = active.clone();
        listeners.push(EventListener::new(&doc, "visibilitychange", move |_| {
            flag.set(true);
            visible.try_set(!d.hidden());
        }));
        let tick = RwSignal::new(0u64);
        let timer = Interval::new(60_000, move || {
            tick.try_update(|n| *n += 1);
        });
        let resources = SendWrapper::new((timer, listeners));
        on_cleanup(move || drop(resources));
        let relay = relay.clone();
        Effect::new(move |_| {
            if !visible.get() {
                members.set(Vec::new());
                return;
            }
            tick.track();
            let report = sharing && active.replace(false);
            if !display && !report {
                return;
            }
            let expected = cid.clone();
            let received = Rc::new(Cell::new(false));
            let done = received.clone();
            let id = relay.section_visitors(
                &cid,
                report,
                Rc::new(move |res| {
                    done.set(true);
                    if !display {
                        return;
                    }
                    let keys = res
                        .ok()
                        .filter(|v| v["channel"] == expected)
                        .and_then(|v| {
                            serde_json::from_value::<Vec<String>>(v["members"].clone()).ok()
                        })
                        .unwrap_or_default()
                        .into_iter()
                        .take(64)
                        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                        .collect();
                    members.try_set(keys);
                }),
            );
            let conn = SendWrapper::new(relay.clone());
            let timeout = gloo::timers::callback::Timeout::new(12_000, {
                let conn = relay.clone();
                let id = id.clone();
                move || {
                    conn.cancel_section_visitors(&id);
                    if !received.get() {
                        members.try_set(Vec::new());
                    }
                }
            });
            let timeout = SendWrapper::new(timeout);
            on_cleanup(move || {
                drop(timeout);
                conn.cancel_section_visitors(&id);
            });
        });
    });
    members
}

#[component]
pub fn SectionVisitors(members: RwSignal<Vec<String>>) -> impl IntoView {
    let names = Memo::new(move |_| {
        let mut names: Vec<_> = members
            .get()
            .iter()
            .filter_map(|k| try_display_name_tracked(k))
            .filter(|n| !n.trim().is_empty())
            .collect();
        names.sort_by_key(|s| s.to_lowercase());
        names
    });
    move || {
        let list = names.get();
        let extra = list.len().saturating_sub(5);
        (!list.is_empty()).then(||view!{
            <div class="mt-2 text-xs text-gray-400 break-words" data-section-visitors="">
                <span class="inline-block w-2 h-2 rounded-full bg-emerald-400 mr-1" aria-hidden="true"></span>
                "Visited in the last 30 min · "
                <span class="text-gray-200">{list[..list.len().min(5)].join(", ")}</span>
                {(extra>0).then(||view!{
                    <details class="inline-block ml-1 align-top">
                        <summary class="cursor-pointer text-amber-400">{format!("+{extra} more")}</summary>
                        <span class="text-gray-200">{list[5..].join(", ")}</span>
                    </details>
                })}
            </div>
        })
    }
}
