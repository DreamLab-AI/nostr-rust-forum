//! Community Events & Calendar (NIP-52 kinds 31923 & 31925).
//!
//! Renders upcoming & past events, redacted free/busy blocks (`["busy","1"]`),
//! live per-user deduped RSVPs (Accept / Tentative / Decline), poker game deep
//! links (`#/games/poker/<chain>`), and an admin Create Event form.

use std::collections::HashMap;
use std::rc::Rc;

use leptos::prelude::*;
use nostr_bbs_client_core::auth::use_auth;
use nostr_bbs_client_core::relay::{not_done, unless_kept, Filter, RelayConnection};
use nostr_bbs_client_core::stores::zone_access::use_zone_access;
use nostr_bbs_client_core::toast::{use_toasts, ToastVariant};
use nostr_bbs_core::calendar::{
    create_calendar_event_signer, KIND_CALENDAR_EVENT, KIND_CALENDAR_RSVP,
};
use nostr_bbs_core::event::{NostrEvent, UnsignedEvent};

use crate::components::{AuthorChip, EmptyCard, MarkdownBody};
use crate::router::{use_router, Route};

#[derive(Clone, Debug)]
struct CalEvent {
    d_tag: String,
    title: String,
    description: String,
    start: u64,
    location: String,
    host: String,
    created_at: u64,
    is_busy: bool,
    venue: String,
    poker: bool,
    chain: Option<String>,
}

fn tag_val<'a>(ev: &'a NostrEvent, key: &str) -> Option<&'a str> {
    ev.tags
        .iter()
        .find(|t| t.first().map(String::as_str) == Some(key))
        .and_then(|t| t.get(1))
        .map(String::as_str)
}

/// Put `event` in the map, under its author and name, unless a newer version is
/// there.
fn keep_latest(events: &mut HashMap<String, CalEvent>, event: CalEvent) {
    let coord = format!("{}:{}:{}", KIND_CALENDAR_EVENT, event.host, event.d_tag);
    if events
        .get(&coord)
        .is_none_or(|held| held.created_at <= event.created_at)
    {
        events.insert(coord, event);
    }
}

fn parse_event(ev: &NostrEvent) -> Option<CalEvent> {
    if ev.kind != KIND_CALENDAR_EVENT {
        return None;
    }
    let d_tag = nostr_bbs_core::governance::extract_d_tag(&ev.tags)?.to_string();
    let start: u64 = tag_val(ev, "start")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let is_busy = tag_val(ev, "busy") == Some("1");
    let poker = ev.tags.iter().any(|t| {
        t.first().map(String::as_str) == Some("t") && t.get(1).map(String::as_str) == Some("poker")
    });
    Some(CalEvent {
        d_tag,
        title: tag_val(ev, "title").unwrap_or("Untitled Event").to_string(),
        description: ev.content.clone(),
        start,
        location: tag_val(ev, "location").unwrap_or("").to_string(),
        host: ev.pubkey.clone(),
        created_at: ev.created_at,
        is_busy,
        venue: tag_val(ev, "venue").unwrap_or("").to_string(),
        poker,
        chain: tag_val(ev, "chain").map(str::to_string),
    })
}

fn fmt_ts(ts: u64) -> String {
    if ts == 0 {
        return "TBD".into();
    }
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64((ts as f64) * 1000.0));
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        d.get_full_year(),
        d.get_month() + 1,
        d.get_date(),
        d.get_hours(),
        d.get_minutes()
    )
}

/// Calendar & Events view (`#/events`).
#[component]
pub fn EventsView() -> impl IntoView {
    let router = use_router();
    let relay = expect_context::<RelayConnection>();
    let auth = use_auth();
    let zone_access = use_zone_access();
    let toasts = use_toasts();

    let events = RwSignal::new(HashMap::<String, CalEvent>::new());
    // event_coord ("31923:<host>:<d>") -> (user_pubkey -> status)
    let rsvps = RwSignal::new(HashMap::<String, HashMap<String, String>>::new());
    let tab = RwSignal::new("upcoming"); // "upcoming" | "past"
    let show_create = RwSignal::new(false);
    // An event is on its way to the relay: a second press would publish it twice.
    let publishing = RwSignal::new(false);
    let new_title = RwSignal::new(String::new());
    let new_loc = RwSignal::new(String::new());
    let new_desc = RwSignal::new(String::new());
    let new_hours_from_now = RwSignal::new("24".to_string());

    let relay_sub = relay.clone();
    Effect::new(move |_| {
        let f = Filter {
            kinds: Some(vec![KIND_CALENDAR_EVENT, KIND_CALENDAR_RSVP]),
            limit: Some(300),
            ..Default::default()
        };
        let on_ev = Rc::new(move |ev: NostrEvent| {
            if ev.kind == KIND_CALENDAR_EVENT {
                if let Some(ce) = parse_event(&ev) {
                    events.update(|m| keep_latest(m, ce));
                }
            } else if ev.kind == KIND_CALENDAR_RSVP {
                if let (Some(a), Some(status)) = (tag_val(&ev, "a"), tag_val(&ev, "status")) {
                    let a = a.to_string();
                    let status = status.to_string();
                    let pk = ev.pubkey.clone();
                    rsvps.update(|m| {
                        m.entry(a).or_default().insert(pk, status);
                    });
                }
            }
        });
        let sub_id = relay_sub.subscribe(vec![f], on_ev, None);
        let r_clean = relay_sub.clone();
        on_cleanup(move || r_clean.unsubscribe(&sub_id));
    });

    let send_rsvp = {
        let relay = relay.clone();
        move |coord: String, host: String, status: &'static str| {
            let Some(signer) = auth.get_signer() else {
                toasts.show("Sign in to RSVP", ToastVariant::Warning);
                return;
            };
            let now = (js_sys::Date::now() / 1000.0) as u64;
            let unsigned = UnsignedEvent {
                pubkey: signer.public_key().to_string(),
                created_at: now,
                kind: KIND_CALENDAR_RSVP,
                tags: vec![
                    vec!["a".into(), coord.clone()],
                    vec!["d".into(), format!("rsvp-{coord}")],
                    vec!["p".into(), host],
                    vec!["status".into(), status.into()],
                ],
                content: String::new(),
            };
            let relay = relay.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match signer.sign_event(unsigned).await {
                    Ok(signed) => {
                        relay.publish(&signed);
                        toasts.show(format!("RSVP: {status}"), ToastVariant::Success);
                    }
                    Err(e) => toasts.show(format!("RSVP failed: {e}"), ToastVariant::Error),
                }
            });
        }
    };

    let create_event = {
        let relay = relay.clone();
        move |_| {
            let title = new_title.get_untracked().trim().to_string();
            if title.is_empty() || publishing.get_untracked() {
                return;
            }
            let Some(signer) = auth.get_signer() else {
                return;
            };
            let now = (js_sys::Date::now() / 1000.0) as u64;
            let hrs: u64 = new_hours_from_now
                .get_untracked()
                .trim()
                .parse()
                .unwrap_or(24);
            let start = now + hrs * 3600;
            let end = start + 3600;
            let loc = new_loc.get_untracked().trim().to_string();
            let desc = new_desc.get_untracked().trim().to_string();
            let relay = relay.clone();
            publishing.set(true);
            wasm_bindgen_futures::spawn_local(async move {
                let loc = (!loc.is_empty()).then_some(loc.as_str());
                let made = create_calendar_event_signer(
                    signer.as_ref(),
                    &title,
                    start,
                    Some(end),
                    loc,
                    Some(&desc),
                    None,
                );
                match made.await {
                    // The form keeps what was typed until the relay has it.
                    Ok(signed) => match relay.publish_and_wait(&signed).await {
                        Ok(()) => {
                            let _ = new_title.try_set(String::new());
                            let _ = new_loc.try_set(String::new());
                            let _ = new_desc.try_set(String::new());
                            let _ = show_create.try_set(false);
                            toasts.show("Event published", ToastVariant::Success);
                        }
                        Err(why) => {
                            let said = not_done("Event not published", &why);
                            toasts.show(
                                unless_kept(said, publishing.is_disposed()),
                                ToastVariant::Error,
                            );
                        }
                    },
                    Err(e) => toasts.show(format!("Publish failed: {e}"), ToastVariant::Error),
                }
                let _ = publishing.try_set(false);
            });
        }
    };

    view! {
        <div class="tui-container">
            <div class="tui-page-head">
                <div>
                    <h1 class="tui-page-title">"📅 Events & Calendar"</h1>
                    <p class="tui-page-sub">"NIP-52 community schedule with free/busy projections and signed RSVPs."</p>
                </div>
                <div class="tui-actions">
                    {move || zone_access.is_admin.get().then(|| view! {
                        <button
                            type="button"
                            class="bbs-btn bbs-btn-primary"
                            on:click=move |_| show_create.update(|v| *v = !*v)
                        >{move || if show_create.get() { "× Close" } else { "+ New Event" }}</button>
                    })}
                </div>
            </div>

            <Show when=move || show_create.get() fallback=|| ()>
                <div class="tui-card tui-stack">
                    <strong>"Create Calendar Event (kind-31923)"</strong>
                    <input
                        class="bbs-input"
                        type="text"
                        placeholder="Event title…"
                        prop:value=move || new_title.get()
                        on:input=move |ev| new_title.set(event_target_value(&ev))
                    />
                    <div class="tui-row">
                        <input
                            class="bbs-input"
                            style="flex:1 1 180px"
                            type="text"
                            placeholder="Location / URL (optional)"
                            prop:value=move || new_loc.get()
                            on:input=move |ev| new_loc.set(event_target_value(&ev))
                        />
                        <input
                            class="bbs-input"
                            style="width:140px"
                            type="number"
                            placeholder="Hours from now"
                            prop:value=move || new_hours_from_now.get()
                            on:input=move |ev| new_hours_from_now.set(event_target_value(&ev))
                        />
                    </div>
                    <textarea
                        class="bbs-textarea"
                        placeholder="Details…"
                        prop:value=move || new_desc.get()
                        on:input=move |ev| new_desc.set(event_target_value(&ev))
                    ></textarea>
                    <button
                        type="button"
                        class="bbs-btn bbs-btn-primary"
                        prop:disabled=move || publishing.try_get().unwrap_or(false)
                        on:click={
                            let cb = create_event.clone();
                            move |ev| cb(ev)
                        }
                    >
                        {move || if publishing.try_get().unwrap_or(false) { "Publishing…" } else { "Publish Event ▶" }}
                    </button>
                </div>
            </Show>

            <div class="tui-tabs">
                <button
                    type="button"
                    class="tui-tab"
                    class:active=move || tab.get() == "upcoming"
                    on:click=move |_| tab.set("upcoming")
                >"Upcoming"</button>
                <button
                    type="button"
                    class="tui-tab"
                    class:active=move || tab.get() == "past"
                    on:click=move |_| tab.set("past")
                >"Past"</button>
            </div>

            {move || {
                let now = (js_sys::Date::now() / 1000.0) as u64;
                let want_upcoming = tab.get() == "upcoming";
                let mut list: Vec<(String, CalEvent)> = events
                    .get()
                    .into_iter()
                    .filter(|(_, e)| if want_upcoming { e.start >= now || e.start == 0 } else { e.start > 0 && e.start < now })
                    .collect();
                list.sort_by_key(|(_, e)| e.start);
                if !want_upcoming {
                    list.reverse();
                }

                if list.is_empty() {
                    return view! {
                        <EmptyCard
                            title="No events in this view"
                            body="Calendar events (kind-31923) stream from the relay as members schedule them."
                        />
                    }.into_any();
                }

                let rsvp_map = rsvps.get();
                let my_pk = auth.pubkey().get();

                view! {
                    <div class="tui-stack">
                        {list.into_iter().map(|(coord, ev)| {
                            if ev.is_busy {
                                return view! {
                                    <div class="tui-card tui-row-between">
                                        <div>
                                            <strong>"▪ Busy"</strong>
                                            {(!ev.venue.is_empty()).then(|| view! {
                                                <span class="tui-muted">" · venue: " {ev.venue}</span>
                                            })}
                                        </div>
                                        <span class="bbs-badge">{fmt_ts(ev.start)}</span>
                                    </div>
                                }.into_any();
                            }

                            let per_user = rsvp_map.get(&coord);
                            let going = per_user
                                .map(|m| m.values().filter(|s| s.as_str() == "accepted").count())
                                .unwrap_or(0);
                            let maybe = per_user
                                .map(|m| m.values().filter(|s| s.as_str() == "tentative").count())
                                .unwrap_or(0);
                            let mine = my_pk
                                .as_deref()
                                .and_then(|pk| per_user.and_then(|m| m.get(pk)))
                                .cloned();

                            let c1 = coord.clone();
                            let c2 = coord.clone();
                            let c3 = coord.clone();
                            let h1 = ev.host.clone();
                            let h2 = ev.host.clone();
                            let h3 = ev.host.clone();
                            let r1 = send_rsvp.clone();
                            let r2 = send_rsvp.clone();
                            let r3 = send_rsvp.clone();
                            let poker_chain = ev.chain.clone();

                            view! {
                                <div class="tui-card tui-card-accent tui-stack">
                                    <div class="tui-row-between">
                                        <strong>{ev.title}</strong>
                                        <span class="bbs-badge bbs-badge-accent">{fmt_ts(ev.start)}</span>
                                    </div>
                                    <div class="tui-row" style="font-size:0.82rem">
                                        <AuthorChip pubkey=ev.host />
                                        {(!ev.location.is_empty()).then(|| view! {
                                            <span class="tui-muted">"@ " {ev.location}</span>
                                        })}
                                        {ev.poker.then(|| view! {
                                            <button
                                                type="button"
                                                class="bbs-btn bbs-btn-sm bbs-btn-primary"
                                                on:click=move |_| router.go(Route::Poker { chain: poker_chain.clone() })
                                            >"♠ Join Poker Table"</button>
                                        })}
                                    </div>
                                    {(!ev.description.is_empty()).then(|| view! {
                                        <MarkdownBody content=ev.description />
                                    })}
                                    <div class="tui-row-between" style="padding-top:0.4rem;border-top:1px dashed var(--border)">
                                        <span class="tui-muted" style="font-size:0.8rem">
                                            {format!("{going} going · {maybe} maybe")}
                                        </span>
                                        <div class="tui-row">
                                            <button
                                                type="button"
                                                class="bbs-btn bbs-btn-sm"
                                                class:bbs-btn-primary=mine.as_deref() == Some("accepted")
                                                on:click=move |_| r1(c1.clone(), h1.clone(), "accepted")
                                            >"✓ Going"</button>
                                            <button
                                                type="button"
                                                class="bbs-btn bbs-btn-sm"
                                                class:bbs-btn-primary=mine.as_deref() == Some("tentative")
                                                on:click=move |_| r2(c2.clone(), h2.clone(), "tentative")
                                            >"? Maybe"</button>
                                            <button
                                                type="button"
                                                class="bbs-btn bbs-btn-sm"
                                                class:bbs-btn-danger=mine.as_deref() == Some("declined")
                                                on:click=move |_| r3(c3.clone(), h3.clone(), "declined")
                                            >"✗ No"</button>
                                        </div>
                                    </div>
                                </div>
                            }.into_any()
                        }).collect_view()}
                    </div>
                }.into_any()
            }}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_event_replaces_only_an_older_one_of_its_author() {
        let mut events = HashMap::new();
        for (author, at) in [("a", 5), ("b", 9), ("a", 7), ("a", 6)] {
            let event = NostrEvent {
                id: at.to_string(),
                pubkey: author.into(),
                created_at: at,
                kind: KIND_CALENDAR_EVENT,
                tags: vec![vec!["d".into(), "x".into()]],
                content: String::new(),
                sig: String::new(),
            };
            keep_latest(&mut events, parse_event(&event).unwrap());
        }
        let mut held: Vec<_> = events
            .values()
            .map(|e| (e.host.as_str(), e.created_at))
            .collect();
        held.sort_unstable();
        assert_eq!(held, [("a", 7), ("b", 9)]);
    }

    /// Two events made in one second are two events, beside one named the
    /// earlier way, which is still read and replaced under its name.
    #[test]
    fn new_events_get_random_names_and_earlier_names_stay() {
        let make = || {
            nostr_bbs_core::calendar::create_calendar_event(
                &[7; 32],
                "T",
                1_900_000_000,
                Some(1_900_003_600),
                None,
                Some(""),
                None,
            )
            .unwrap()
        };
        let mut earlier = make();
        for tag in &mut earlier.tags {
            if tag[0] == "d" {
                tag[1] = "evt-1766400000".into();
            }
        }
        let mut edited = earlier.clone();
        edited.created_at += 1;

        let mut events = HashMap::new();
        for event in [make(), make(), earlier, edited] {
            keep_latest(&mut events, parse_event(&event).unwrap());
        }
        assert_eq!(events.len(), 3);
        let mut random = 0;
        for event in events.values() {
            assert_eq!((event.title.as_str(), event.start), ("T", 1_900_000_000));
            if event.d_tag != "evt-1766400000" {
                assert_eq!(event.d_tag.len(), 32);
                assert!(event.d_tag.bytes().all(|b| b.is_ascii_hexdigit()));
                random += 1;
            }
        }
        assert_eq!(random, 2);
    }

    /// The pages leave the names to the shared builders. An answer to an event is
    /// named after it, so there is one for each person.
    #[test]
    fn the_pages_name_nothing_themselves() {
        for (page, named) in [
            (include_str!("events.rs"), 1),
            (include_str!("kanban.rs"), 0),
        ] {
            let page = &page[..page.find("#[cfg(test)]").unwrap()];
            assert_eq!(page.matches(r#"vec!["d".into()"#).count(), named);
            assert!(!page.contains("Math::random"));
        }
    }
}
