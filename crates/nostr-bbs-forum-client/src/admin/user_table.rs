//! Whitelist user table component for the admin panel.
//!
//! Displays whitelisted users in a table with truncated pubkeys, cohort badges,
//! trust level indicators, and suspend/silence/notes management.

use leptos::prelude::*;
use send_wrapper::SendWrapper;
use std::collections::HashMap;
use std::rc::Rc;
use wasm_bindgen_futures::spawn_local;

use super::WhitelistUser;
use crate::auth::nip98::fetch_with_nip98_post_signer;
use crate::auth::use_auth;
use crate::components::copy_key::{CopyKey, KeyName};
use crate::components::modal::Modal;
use crate::components::user_display::try_display_name_tracked;
use crate::utils::{shorten_pubkey, Abbrev};

/// Cohort options for the inline editor, derived from the live `ZONE_CONFIG`
/// (`window.__ENV__.ZONE_CONFIG`) rather than a hardcoded list (Task #7,
/// coordinator finding #3 — the prior `home/members/private` set never matched
/// the real `friends/family/business/agent` zone cohorts).
///
/// Returns `(cohort_id, label)` pairs: the union of every zone's
/// `required_cohorts` plus `write_cohorts`, de-duplicated, preserving the order
/// zones are declared so the editor is stable. Each cohort is labelled by the
/// zone it gates (falling back to a humanised cohort id).
fn available_cohorts() -> Vec<(String, String)> {
    available_cohorts_in(&crate::stores::zones::load_zones())
}

/// [`available_cohorts`] over `zones`.
fn available_cohorts_in(zones: &[crate::stores::zones::Zone]) -> Vec<(String, String)> {
    use std::collections::BTreeSet;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out: Vec<(String, String)> = Vec::new();
    for zone in zones {
        let mut cohorts: Vec<String> = zone.required_cohorts.clone();
        if let Some(write) = &zone.write_cohorts {
            cohorts.extend(write.iter().cloned());
        }
        // Prefer the NAMED cohort. The dual-accept `required_cohorts` lists both a
        // zone's generic id ("zone2") and its slug ("minimoonoir"); admins only
        // need the named one, so drop the generic id when the slug cohort is also
        // offered. Zones without a distinct slug keep whatever they declare.
        // Hidden ids are never stripped from users who already hold them — the
        // editor seeds from each user's own cohorts and only toggles shown ones.
        let named_slug: Option<String> = zone
            .slug
            .as_ref()
            .filter(|s| !s.is_empty() && s.as_str() != zone.id.as_str())
            .cloned();
        let hide_generic_id = named_slug
            .as_ref()
            .is_some_and(|s| cohorts.iter().any(|c| c == s));
        for c in cohorts {
            if c.is_empty() {
                continue;
            }
            if hide_generic_id && c == zone.id {
                continue;
            }
            if seen.insert(c.clone()) {
                let label = cohort_label(&c, zones);
                out.push((c, label));
            }
        }
    }
    out
}

/// Callback type for cohort updates: (pubkey, new_cohorts).
/// Callback type for a cohort edit: (pubkey, cohorts to add, cohorts to remove).
type UpdateCallback = Rc<dyn Fn(String, Vec<String>, Vec<String>)>;

/// Callback type for admin toggle: (pubkey, is_admin).
type AdminToggleCallback = Rc<dyn Fn(String, bool)>;

/// Callback type for user deletion: (pubkey, also_delete_events).
type DeleteCallback = Rc<dyn Fn(String, bool)>;

/// Only group explicit links to a listed parent. Keep missing or
/// malformed links visible and never infer a link from a name.
fn group_users(
    users: Vec<WhitelistUser>,
    links: &HashMap<String, String>,
) -> Vec<(WhitelistUser, Vec<WhitelistUser>)> {
    let mut roots = Vec::new();
    let mut children: HashMap<String, Vec<WhitelistUser>> = HashMap::new();
    let present: std::collections::HashSet<_> = users.iter().map(|u| u.pubkey.clone()).collect();
    for u in users {
        if let Some(parent) = links
            .get(&u.pubkey)
            .filter(|p| present.contains(*p) && !links.contains_key(*p))
        {
            children.entry(parent.clone()).or_default().push(u);
        } else {
            roots.push(u);
        }
    }
    roots
        .into_iter()
        .map(|u| {
            let previous = children.remove(&u.pubkey).unwrap_or_default();
            (u, previous)
        })
        .collect()
}

fn member_label(u: &WhitelistUser) -> String {
    let name = u
        .display_name
        .as_deref()
        .filter(|n| !n.is_empty())
        .or(u.handle.as_deref())
        .unwrap_or("Member");
    format!("{name} · {}", Abbrev::Long.apply(&u.pubkey))
}

/// Whitelist user table. Shows username, cohorts, and an edit button for each user.
/// Calls `on_update_cohorts` with the cohorts added and removed when a user's
/// cohorts are changed.
/// Calls `on_toggle_admin` when admin status is toggled for a user.
#[component]
pub fn UserTable(
    users: Signal<Vec<WhitelistUser>>,
    #[prop(into)] on_update_cohorts: UpdateCohortsCb,
    #[prop(into)] on_toggle_admin: AdminToggleCb,
    #[prop(into)] on_delete_user: DeleteCb,
) -> impl IntoView {
    let editing_pubkey = RwSignal::new(Option::<String>::None);
    let editing_cohorts = RwSignal::new(Vec::<String>::new());
    let callback = on_update_cohorts.0;
    let admin_callback = on_toggle_admin.0;
    let delete_callback = on_delete_user.0;

    let admin = super::use_admin();
    let groups = admin.state.groups;
    let cache = crate::stores::profile_cache::try_use_profile_cache();
    let auth = use_auth();
    let checked = RwSignal::new(std::collections::HashSet::<String>::new());
    let links = Memo::new(move |_| {
        let mut links = groups.get();
        if let Some(cache) = cache {
            links.extend(cache.successors.get());
        }
        links
    });
    // Derive choices from current rows so a refresh cannot submit hidden keys.
    let selected = Memo::new(move |_| {
        let keys = checked.get();
        let links = links.get();
        users.with(|rows| {
            rows.iter()
                .filter(|u| keys.contains(&u.pubkey) && !links.contains_key(&u.pubkey))
                .map(|u| {
                    (
                        u.pubkey.clone(),
                        member_label(u),
                        links.values().any(|k| k == &u.pubkey),
                    )
                })
                .collect::<Vec<_>>()
        })
    });
    let target = RwSignal::new(String::new());
    let primary = Memo::new(move |_| {
        let rows = selected.get();
        let mut parents = rows.iter().filter(|(_, _, parent)| *parent);
        if let Some((key, _, _)) = parents.next() {
            return parents.next().is_none().then(|| key.clone());
        }
        let choice = target.get();
        rows.iter().any(|(k, _, _)| *k == choice).then_some(choice)
    });
    let busy = RwSignal::new(false);
    let save = Callback::new(
        move |(members, leader, remove): (Vec<String>, String, bool)| {
            if members.is_empty() || leader.is_empty() || busy.get_untracked() {
                return;
            }
            let Some(signer) = auth.get_signer() else {
                admin.state.error.set(Some("Please sign in again.".into()));
                return;
            };
            let state = admin.state.clone();
            busy.set(true);
            let url = format!(
                "{}/api/admin/user-groups",
                crate::utils::relay_url::auth_api_base()
            );
            let body =
                serde_json::json!({"members":members,"leader":leader,"remove":remove}).to_string();
            spawn_local(async move {
                match fetch_with_nip98_post_signer(&url, &body, &*signer).await {
                    Ok(_) => {
                        state.error.try_set(None);
                        groups.try_update(|m| {
                            for member in members {
                                if remove {
                                    m.remove(&member);
                                } else {
                                    m.insert(member, leader.clone());
                                }
                            }
                        });
                        checked.try_update(|keys| keys.clear());
                        target.try_set(String::new());
                    }
                    Err(e) => {
                        state
                            .error
                            .try_set(Some(format!("Could not update group: {e}")));
                    }
                }
                busy.try_set(false);
            });
        },
    );
    let merge = move |_| {
        if let Some(key) = primary.get_untracked() {
            let members = selected
                .get_untracked()
                .into_iter()
                .map(|(k, _, _)| k)
                .filter(|k| k != &key)
                .collect();
            save.run((members, key, false));
        }
    };
    view! {
        <div class="bg-gray-800 border border-gray-700 rounded-lg">
            <div class="sticky top-0 z-10 rounded-t-lg bg-gray-900 p-3 text-sm space-y-2">
                <p class="text-gray-300">"Select accounts to group under one primary account in Admin. Posts, permissions and decryption keys stay separate."</p>
                <div class="flex items-center gap-3 flex-wrap">
                    <span aria-live="polite">{move || format!("{} selected",selected.with(Vec::len))}</span>
                    {move || {
                        let rows=selected.get();
                        if rows.len()<2 {return ().into_any();}
                        let parents:Vec<_>=rows.iter().filter(|(_,_,parent)|*parent).collect();
                        match parents.as_slice() {
                            [] => view!{
                                <select aria-label="Primary account" class="bg-gray-800 rounded p-2 max-w-full"
                                    disabled=move ||busy.get() on:change=move |ev|target.set(event_target_value(&ev))>
                                    <option value="">"Choose primary account…"</option>
                                    {rows.into_iter().map(|(key,label,_)|view!{<option selected={target.get_untracked()==key} value=key>{label}</option>}).collect_view()}
                                </select>
                            }.into_any(),
                            [(_,label,_)] => view!{<span>{format!("Primary account · {label}")}</span>}.into_any(),
                            _ => view!{<span class="text-amber-300">"Select only one existing group."</span>}.into_any(),
                        }
                    }}
                    <button class="bg-amber-500 text-gray-900 rounded px-3 py-2 font-semibold disabled:opacity-40"
                        disabled=move || { busy.get() || selected.with(Vec::len) < 2 || primary.get().is_none() }
                        on:click=merge>"Merge selected"</button>
                    <Show when=move || !selected.with(Vec::is_empty)>
                        <button class="text-gray-300 underline" disabled=move ||busy.get()
                            on:click=move |_|{checked.update(|keys|keys.clear());target.set(String::new());}>"Clear selection"</button>
                    </Show>
                </div>
            </div>
            // Table header
            <div class="grid grid-cols-12 gap-2 pl-12 pr-4 py-3 bg-gray-750 border-b border-gray-700 text-xs font-semibold text-gray-400 uppercase tracking-wider">
                <div class="col-span-3">"User"</div>
                <div class="col-span-3">"Cohorts"</div>
                <div class="col-span-3">"Status"</div>
                <div class="col-span-3 text-right">"Actions"</div>
            </div>

            // User rows
            <div class="divide-y divide-gray-700">
                {move || {
                    let user_list = users.get();
                    if user_list.is_empty() {
                        view! {
                            <div class="px-4 py-8 text-center text-gray-500">
                                "No whitelisted users found."
                            </div>
                        }.into_any()
                    } else {
                        let aliases = cache.map(|c| c.successors.get()).unwrap_or_default();
                        let links = links.get();
                        let grouped = group_users(user_list, &links);
                        let row=|user|view! {
                            <UserRow user=user editing_pubkey=editing_pubkey editing_cohorts=editing_cohorts
                                on_save=UpdateCohortsCb(callback.clone()) on_toggle_admin=AdminToggleCb(admin_callback.clone())
                                on_delete_user=DeleteCb(delete_callback.clone()) />
                        };
                        grouped.into_iter().map(|(user,children)|{
                            let pk=user.pubkey.clone();
                            let count=children.len();
                            let parent=pk.clone();
                            let label=format!("Select {}",member_label(&user));
                            let key=pk.clone();
                            let selectable=!links.contains_key(&pk);
                            view!{
                                <div>
                                    <div class="flex items-center pl-4">
                                        <div class="w-4 shrink-0">
                                            {selectable.then(||view!{
                                                <input type="checkbox" class="accent-amber-500 cursor-pointer"
                                                    aria-label=label disabled=move ||busy.get()
                                                    prop:checked=move ||checked.with(|keys|keys.contains(&key))
                                                    on:change=move |ev|{
                                                        target.set(String::new());
                                                        checked.update(|keys|{
                                                            if event_target_checked(&ev) {keys.insert(pk.clone());}
                                                            else {keys.remove(&pk);}
                                                        });
                                                    }/>
                                            })}
                                        </div>
                                        <div class="min-w-0 flex-1">{row(user)}</div>
                                    </div>
                                    {(count>0).then(||view!{
                                        <details class="pl-4 pb-2 border-l-2 border-amber-500/40">
                                            <summary class="cursor-pointer text-sm text-amber-300">{format!("Linked keys ({count})")}</summary>
                                            {children.into_iter().map(|child|{
                                                let member=child.pubkey.clone();
                                                let leader=parent.clone();
                                                let alias=aliases.contains_key(&member);
                                                view!{<div class="bg-gray-900 py-2">
                                                    {if alias {view!{<span class="ml-4 text-xs text-gray-400">"Previous key · public alias"</span>}.into_any()}
                                                    else {view!{<button class="block ml-auto mr-4 text-xs text-amber-300 underline" disabled=move ||busy.get()
                                                        on:click=move |_|save.run((vec![member.clone()],leader.clone(),true))>"Remove from group"</button>}.into_any()}}
                                                    {row(child)}
                                                </div>}
                                            }).collect_view()}
                                        </details>
                                    })}
                                </div>
                            }
                        }).collect_view().into_any()
                    }
                }}
            </div>
        </div>
    }
}

/// A wrapper to make the callback Send+Sync for Leptos context.
/// SAFETY: WASM is single-threaded, so Send+Sync is safe. We use
/// SendWrapper internally to satisfy Leptos bounds.
#[derive(Clone)]
pub struct UpdateCohortsCb(SendWrapper<UpdateCallback>);

impl UpdateCohortsCb {
    pub fn new(f: impl Fn(String, Vec<String>, Vec<String>) + 'static) -> Self {
        Self(SendWrapper::new(Rc::new(f)))
    }
}

#[cfg(target_arch = "wasm32")]
unsafe impl Send for UpdateCohortsCb {}
#[cfg(target_arch = "wasm32")]
unsafe impl Sync for UpdateCohortsCb {}

impl<F: Fn(String, Vec<String>, Vec<String>) + 'static> From<F> for UpdateCohortsCb {
    fn from(f: F) -> Self {
        Self::new(f)
    }
}

/// A wrapper to make the admin toggle callback Send+Sync for Leptos context.
#[derive(Clone)]
pub struct AdminToggleCb(SendWrapper<AdminToggleCallback>);

impl AdminToggleCb {
    pub fn new(f: impl Fn(String, bool) + 'static) -> Self {
        Self(SendWrapper::new(Rc::new(f)))
    }
}

#[cfg(target_arch = "wasm32")]
unsafe impl Send for AdminToggleCb {}
#[cfg(target_arch = "wasm32")]
unsafe impl Sync for AdminToggleCb {}

impl<F: Fn(String, bool) + 'static> From<F> for AdminToggleCb {
    fn from(f: F) -> Self {
        Self::new(f)
    }
}

/// A wrapper to make the delete callback Send+Sync for Leptos context.
/// Carries `(pubkey, also_delete_events)`.
#[derive(Clone)]
pub struct DeleteCb(SendWrapper<DeleteCallback>);

impl DeleteCb {
    pub fn new(f: impl Fn(String, bool) + 'static) -> Self {
        Self(SendWrapper::new(Rc::new(f)))
    }
}

#[cfg(target_arch = "wasm32")]
unsafe impl Send for DeleteCb {}
#[cfg(target_arch = "wasm32")]
unsafe impl Sync for DeleteCb {}

impl<F: Fn(String, bool) + 'static> From<F> for DeleteCb {
    fn from(f: F) -> Self {
        Self::new(f)
    }
}

// -- Suspend/Silence types ----------------------------------------------------

/// Duration options for user suspension.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SuspendDuration {
    OneDay,
    OneWeek,
    OneMonth,
    Permanent,
}

impl SuspendDuration {
    fn label(&self) -> &'static str {
        match self {
            Self::OneDay => "1 Day",
            Self::OneWeek => "1 Week",
            Self::OneMonth => "1 Month",
            Self::Permanent => "Permanent",
        }
    }

    fn as_str(&self) -> &'static str {
        match self {
            Self::OneDay => "1d",
            Self::OneWeek => "1w",
            Self::OneMonth => "1m",
            Self::Permanent => "permanent",
        }
    }

    const ALL: &'static [SuspendDuration] =
        &[Self::OneDay, Self::OneWeek, Self::OneMonth, Self::Permanent];
}

// -- Suspend modal ------------------------------------------------------------

#[component]
fn SuspendModal(
    pubkey: String,
    on_close: impl Fn() + 'static + Clone + Send + Sync,
) -> impl IntoView {
    let auth = use_auth();
    let duration = RwSignal::new(SuspendDuration::OneDay);
    let reason = RwSignal::new(String::new());
    let is_submitting = RwSignal::new(false);
    let error_msg = RwSignal::new(Option::<String>::None);

    let pk = pubkey.clone();
    let on_close_submit = on_close.clone();
    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if let Some(signer) = auth.get_signer() {
            is_submitting.set(true);
            error_msg.set(None);
            let body = serde_json::json!({
                "pubkey": pk,
                "duration": duration.get_untracked().as_str(),
                "reason": reason.get_untracked(),
            });
            let body_json = serde_json::to_string(&body).unwrap_or_default();
            let close_fn = on_close_submit.clone();
            spawn_local(async move {
                let url = format!(
                    "{}/api/admin/suspend",
                    crate::utils::relay_url::relay_api_base()
                );
                match fetch_with_nip98_post_signer(&url, &body_json, &*signer).await {
                    Ok(_) => {
                        is_submitting.set(false);
                        close_fn();
                    }
                    Err(e) => {
                        error_msg.set(Some(format!("Failed: {}", e)));
                        is_submitting.set(false);
                    }
                }
            });
        }
    };

    // Resolved nickname (reactive) plus the truncated hex key as the exact
    // technical identifier the admin is acting on — both click-to-copy when
    // they show the key.
    let pk_display = Abbrev::Long.apply(&pubkey);

    // Local visibility for the shared Modal shell; every close path forwards to
    // the caller's `on_close`.
    let is_open = RwSignal::new(true);
    let on_modal_close = {
        let close = on_close.clone();
        Callback::new(move |()| close())
    };

    view! {
        <Modal is_open=is_open title="Suspend User".to_string() on_close=on_modal_close>
            <div>
                <p class="text-sm text-gray-400 mb-4">
                    <KeyName pubkey=pubkey.clone() key_class="font-mono" />
                    " "
                    <span class="font-mono text-xs text-gray-500">
                        <CopyKey full=pubkey.clone() display=pk_display />
                    </span>
                </p>

                {move || error_msg.get().map(|msg| view! {
                    <div class="mb-3 bg-red-900/50 border border-red-700 rounded-lg px-3 py-2 text-red-200 text-sm">{msg}</div>
                })}

                <form on:submit=on_submit class="space-y-4">
                    <div class="space-y-2">
                        <label class="block text-sm font-medium text-gray-300">"Duration"</label>
                        <div class="grid grid-cols-2 gap-2">
                            {SuspendDuration::ALL.iter().map(|&d| {
                                let is_selected = move || duration.get() == d;
                                let cls = move || if is_selected() {
                                    "text-sm rounded-lg px-3 py-2 border-2 border-amber-500 bg-amber-500/10 text-amber-300 cursor-pointer transition-colors"
                                } else {
                                    "text-sm rounded-lg px-3 py-2 border border-gray-600 bg-gray-900 text-gray-400 hover:border-gray-500 cursor-pointer transition-colors"
                                };
                                view! {
                                    <button type="button" class=cls on:click=move |_| duration.set(d)>
                                        {d.label()}
                                    </button>
                                }
                            }).collect_view()}
                        </div>
                    </div>

                    <div class="space-y-1">
                        <label class="block text-sm font-medium text-gray-300">"Reason"</label>
                        <textarea
                            prop:value=move || reason.get()
                            on:input=move |ev| reason.set(event_target_value(&ev))
                            placeholder="Reason for suspension (visible to other admins)"
                            rows="3"
                            class="w-full bg-gray-900 border border-gray-600 rounded-lg px-3 py-2 text-white text-sm placeholder-gray-500 focus:outline-none focus:border-amber-500 focus:ring-1 focus:ring-amber-500 transition-colors resize-none"
                        />
                    </div>

                    <div class="flex justify-end gap-3 pt-2">
                        <button type="button" on:click={
                            let close = on_close.clone();
                            move |_| close()
                        } class="text-sm text-gray-400 hover:text-gray-200 px-4 py-2 transition-colors">
                            "Cancel"
                        </button>
                        <button
                            type="submit"
                            disabled=move || is_submitting.get()
                            class="bg-red-600 hover:bg-red-500 disabled:bg-gray-600 text-white font-medium px-4 py-2 rounded-lg transition-colors text-sm"
                        >
                            {move || if is_submitting.get() { "Suspending..." } else { "Suspend" }}
                        </button>
                    </div>
                </form>
            </div>
        </Modal>
    }
}

// -- Notes modal --------------------------------------------------------------

#[component]
fn NotesModal(
    pubkey: String,
    on_close: impl Fn() + 'static + Clone + Send + Sync,
) -> impl IntoView {
    let auth = use_auth();
    let notes = RwSignal::new(String::new());
    let is_loading = RwSignal::new(true);
    let is_saving = RwSignal::new(false);
    // Saving before the stored notes were read would overwrite them.
    let loaded = RwSignal::new(false);
    let error_msg = RwSignal::new(None::<String>);

    // Load existing notes
    let pk_for_load = pubkey.clone();
    Effect::new(move |_| {
        if let Some(signer) = auth.get_signer() {
            let pk = pk_for_load.clone();
            spawn_local(async move {
                let url = format!(
                    "{}/api/admin/notes/{}",
                    crate::utils::relay_url::relay_api_base(),
                    pk
                );
                let answer = crate::auth::nip98::fetch_with_nip98_get_signer(&url, &*signer)
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|body| {
                        serde_json::from_str::<serde_json::Value>(&body)
                            .ok()
                            .and_then(|v| v.get("notes")?.as_str().map(str::to_string))
                            .ok_or_else(|| "unreadable answer".to_string())
                    });
                match answer {
                    Ok(stored) => {
                        notes.set(stored);
                        loaded.set(true);
                    }
                    Err(e) => error_msg.set(Some(format!("Could not load the notes: {e}"))),
                }
                is_loading.set(false);
            });
        } else {
            is_loading.set(false);
        }
    });

    let pk_for_save = pubkey.clone();
    let on_close_save = on_close.clone();
    let on_save = move |_| {
        if let Some(signer) = auth.get_signer() {
            is_saving.set(true);
            let body = serde_json::json!({
                "pubkey": pk_for_save,
                "notes": notes.get_untracked(),
            });
            let body_json = serde_json::to_string(&body).unwrap_or_default();
            let close_fn = on_close_save.clone();
            spawn_local(async move {
                let url = format!(
                    "{}/api/admin/notes",
                    crate::utils::relay_url::relay_api_base()
                );
                let saved = fetch_with_nip98_post_signer(&url, &body_json, &*signer).await;
                is_saving.set(false);
                match saved {
                    Ok(_) => close_fn(),
                    Err(e) => error_msg.set(Some(format!("Not saved: {e}"))),
                }
            });
        }
    };

    // Resolved nickname (reactive) plus the truncated hex key as the exact
    // technical identifier the admin is acting on — both click-to-copy when
    // they show the key.
    let pk_display = Abbrev::Long.apply(&pubkey);

    // Local visibility for the shared Modal shell; every close path forwards to
    // the caller's `on_close`.
    let is_open = RwSignal::new(true);
    let on_modal_close = {
        let close = on_close.clone();
        Callback::new(move |()| close())
    };

    view! {
        <Modal is_open=is_open title="Admin Notes".to_string() on_close=on_modal_close>
            <div>
                <p class="text-sm text-gray-400 mb-4">
                    <KeyName pubkey=pubkey.clone() key_class="font-mono" />
                    " "
                    <span class="font-mono text-xs text-gray-500">
                        <CopyKey full=pubkey.clone() display=pk_display />
                    </span>
                </p>

                {move || error_msg.get().map(|msg| view! {
                    <div class="mb-3 bg-red-900/50 border border-red-700 rounded-lg px-3 py-2 text-red-200 text-sm">{msg}</div>
                })}

                <Show
                    when=move || !is_loading.get()
                    fallback=|| view! {
                        <div class="h-24 bg-gray-700 rounded-lg animate-pulse"></div>
                    }
                >
                    <textarea
                        prop:value=move || notes.get()
                        on:input=move |ev| notes.set(event_target_value(&ev))
                        placeholder="Private admin notes about this user..."
                        rows="5"
                        class="w-full bg-gray-900 border border-gray-600 rounded-lg px-3 py-2 text-white text-sm placeholder-gray-500 focus:outline-none focus:border-amber-500 focus:ring-1 focus:ring-amber-500 transition-colors resize-none"
                    />
                </Show>

                <div class="flex justify-end gap-3 pt-4">
                    <button on:click={
                        let close = on_close.clone();
                        move |_| close()
                    } class="text-sm text-gray-400 hover:text-gray-200 px-4 py-2 transition-colors">
                        "Cancel"
                    </button>
                    <button
                        on:click=on_save
                        disabled=move || is_saving.get() || !loaded.get()
                        class="bg-amber-500 hover:bg-amber-400 disabled:bg-gray-600 text-gray-900 font-semibold px-4 py-2 rounded-lg transition-colors text-sm"
                    >
                        {move || if is_saving.get() { "Saving..." } else { "Save Notes" }}
                    </button>
                </div>
            </div>
        </Modal>
    }
}

// -- Delete-user modal --------------------------------------------------------

/// Confirmation modal for deleting a user, with an opt-in checkbox to also
/// purge the user's posted messages. Invokes `on_confirm(also_delete_events)`.
#[component]
fn DeleteUserModal(
    pubkey: String,
    display_label: String,
    on_close: impl Fn() + 'static + Clone + Send + Sync,
    on_confirm: impl Fn(bool) + 'static + Clone + Send + Sync,
) -> impl IntoView {
    let also_delete_events = RwSignal::new(false);
    let pk_display = Abbrev::Long.apply(&pubkey);

    let confirm = {
        let on_confirm = on_confirm.clone();
        let on_close = on_close.clone();
        move |_| {
            on_confirm.clone()(also_delete_events.get_untracked());
            on_close.clone()();
        }
    };

    // Local visibility for the shared Modal shell; backdrop / Esc / header X all
    // forward to the caller's `on_close` (equivalent to Cancel — non-destructive).
    let is_open = RwSignal::new(true);
    let on_modal_close = {
        let close = on_close.clone();
        Callback::new(move |()| close())
    };

    view! {
        <Modal is_open=is_open title="Delete User".to_string() on_close=on_modal_close>
            <div>
                <p class="text-sm text-gray-400 mb-4">
                    {display_label}
                    " "
                    <span class="font-mono text-xs text-gray-500">
                        <CopyKey full=pubkey.clone() display=pk_display />
                    </span>
                </p>

                <div class="bg-red-900/40 border border-red-700/60 rounded-lg px-3 py-2 text-red-200 text-sm mb-4">
                    "This removes the user from the whitelist, revoking all relay access. "
                    "Their auth-side handle and provisioning name are also removed. This cannot be undone."
                </div>

                <label class="flex items-start gap-2 cursor-pointer text-sm mb-5">
                    <input
                        type="checkbox"
                        prop:checked=move || also_delete_events.get()
                        on:change=move |ev| also_delete_events.set(event_target_checked(&ev))
                        class="mt-0.5 rounded border-gray-600 bg-gray-900 text-red-500 focus:ring-red-500"
                    />
                    <span class="text-gray-300">
                        "Also delete this user's posted messages"
                        <span class="block text-xs text-gray-500">
                            "Purges every event this pubkey authored from the relay. Other users' messages are unaffected."
                        </span>
                    </span>
                </label>

                <div class="flex justify-end gap-3">
                    <button type="button" on:click={
                        let close = on_close.clone();
                        move |_| close()
                    } class="text-sm text-gray-400 hover:text-gray-200 px-4 py-2 transition-colors">
                        "Cancel"
                    </button>
                    <button
                        type="button"
                        on:click=confirm
                        class="bg-red-600 hover:bg-red-500 text-white font-medium px-4 py-2 rounded-lg transition-colors text-sm"
                    >
                        "Delete User"
                    </button>
                </div>
            </div>
        </Modal>
    }
}

/// A single row in the user table with inline edit capability,
/// suspend/silence buttons, and admin notes.
#[component]
fn UserRow(
    user: WhitelistUser,
    editing_pubkey: RwSignal<Option<String>>,
    editing_cohorts: RwSignal<Vec<String>>,
    on_save: UpdateCohortsCb,
    on_toggle_admin: AdminToggleCb,
    on_delete_user: DeleteCb,
) -> impl IntoView {
    let pk = user.pubkey.clone();
    let pk_display = Abbrev::Long.apply(&pk);
    let cohorts = user.cohorts.clone();
    let is_admin_user = user.is_admin;
    // ADR-2014 phase 1: trust level and silence come from the relay's list.
    let trust_label = user.trust_label();
    let silenced_now = user.silenced;
    // Admin-only real name (enriched from the auth-worker). Rendered on this
    // admin surface only so admins can provision the right person.
    let real_name = user.real_name.clone();
    // Public claimed handle (auth-worker). Task #7: the fallback display name
    // for users whose kind-0 profile has no name (most live "hex" rows). The
    // profile cache (kind-0) is still tried first; the handle covers the gap so
    // the admin table no longer falls back to a raw 64-hex pubkey.
    let handle_fallback = user.handle.clone();
    // The relay's /api/whitelist/list already joins the latest kind-0 and
    // returns its display_name/name as `displayName`. We use it as a source
    // before the auth handle (it is zero-extra-fetch and already loaded).
    let relay_display_name = user.display_name.clone();
    // Reactively resolve display name, in precedence order:
    //   kind-0 profile cache -> relay-joined kind-0 name -> auth handle ->
    //   shortened hex. The cache read subscribes so the name fills in live when
    //   kind-0 metadata arrives. The auth handle is the key Task #7 fix: most
    //   live "hex" rows have a blank kind-0 name but a claimed handle.
    // `None` means no name resolved: the row shows the abridged key, as a
    // click-to-copy button.
    let resolved_name = {
        let pk = pk.clone();
        let handle = handle_fallback.clone();
        let relay_name = relay_display_name.clone();
        Memo::new(move |_| {
            if let Some(name) = try_display_name_tracked(&pk) {
                return Some(name);
            }
            if let Some(n) = relay_name.as_ref() {
                let t = n.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
            if let Some(h) = handle.as_ref() {
                let t = h.trim();
                if !t.is_empty() {
                    return Some(format!("@{t}"));
                }
            }
            None
        })
    };
    let pk_for_label = pk.clone();
    let display_name = move || {
        resolved_name
            .get()
            .unwrap_or_else(|| shorten_pubkey(&pk_for_label))
    };
    let pk_for_name = pk.clone();

    let pk_for_edit = pk.clone();
    let cohorts_for_edit = cohorts.clone();
    let pk_for_check = pk.clone();
    let pk_for_check2 = pk.clone();
    let pk_for_save = pk.clone();
    let pk_for_admin = pk.clone();
    let pk_for_suspend = pk.clone();
    let pk_for_notes = pk.clone();
    let pk_for_silence = pk.clone();
    let pk_for_delete = pk.clone();

    let is_editing = move || editing_pubkey.get().as_deref() == Some(&*pk_for_check);
    let is_editing2 = move || editing_pubkey.get().as_deref() == Some(&*pk_for_check2);

    // Modal states
    let show_suspend_modal = RwSignal::new(false);
    let show_notes_modal = RwSignal::new(false);
    let show_delete_modal = RwSignal::new(false);
    let is_silenced = RwSignal::new(silenced_now);

    // Delete callback (pubkey, also_delete_events).
    let delete_cb = on_delete_user.0;
    let pk_delete = pk_for_delete.clone();
    let on_delete_confirm = move |also_delete_events: bool| {
        delete_cb(pk_delete.clone(), also_delete_events);
    };

    let on_edit_click = move |_| {
        editing_pubkey.set(Some(pk_for_edit.clone()));
        editing_cohorts.set(cohorts_for_edit.clone());
    };

    let save_cb = on_save.0;
    let save_cb_mesh = save_cb.clone();
    let pk_save = pk_for_save.clone();
    let pk_mesh = pk.clone();
    let cohorts_before_edit = cohorts.clone();
    let cohorts_for_mesh = cohorts.clone();
    let default_delegated =
        nostr_bbs_client_core::stratum::mesh::configured_default_delegated_pubkeys();
    let mesh_is_default =
        nostr_bbs_client_core::stratum::mesh::is_default_delegated(&pk_mesh, &default_delegated);
    let mesh_enabled = RwSignal::new(
        nostr_bbs_client_core::stratum::mesh::is_stratum_mesh_delegated(
            &pk_mesh,
            &cohorts_for_mesh,
            &default_delegated,
            true,
        ),
    );
    let on_mesh_toggle = move |ev: leptos::ev::Event| {
        let want = event_target_checked(&ev);
        let (add, remove) = nostr_bbs_client_core::stratum::mesh::delegation_cohort_delta(
            &pk_mesh,
            &cohorts_for_mesh,
            &default_delegated,
            want,
        );
        mesh_enabled.set(want);
        if !add.is_empty() || !remove.is_empty() {
            save_cb_mesh(pk_mesh.clone(), add, remove);
        }
    };
    let on_save_click = move |_| {
        let updated = editing_cohorts.get_untracked();
        // Send what changed, not the final set: a grant made elsewhere since
        // this list loaded must survive the save (ADR-2014 D2).
        let (add, remove) = super::membership::cohort_delta(&cohorts_before_edit, &updated);
        if !add.is_empty() || !remove.is_empty() {
            save_cb(pk_save.clone(), add, remove);
        }
        editing_pubkey.set(None);
    };

    let on_cancel_click = move |_| {
        editing_pubkey.set(None);
    };

    let admin_cb = on_toggle_admin.0;
    let on_admin_toggle = move |_| {
        admin_cb(pk_for_admin.clone(), !is_admin_user);
    };

    // Silence toggle
    let on_silence_toggle = move |_| {
        let auth = use_auth();
        if let Some(signer) = auth.get_signer() {
            let new_state = !is_silenced.get_untracked();
            let body = serde_json::json!({
                "pubkey": pk_for_silence,
                "silenced": new_state,
            });
            let body_json = serde_json::to_string(&body).unwrap_or_default();
            spawn_local(async move {
                let url = format!(
                    "{}/api/admin/silence",
                    crate::utils::relay_url::relay_api_base()
                );
                if fetch_with_nip98_post_signer(&url, &body_json, &*signer)
                    .await
                    .is_ok()
                {
                    is_silenced.set(new_state);
                }
            });
        }
    };

    let cohorts_for_display = cohorts.clone();

    view! {
        <div class="grid grid-cols-12 gap-2 px-4 py-3 items-center text-sm hover:bg-gray-750 hover:border-l-2 hover:border-l-amber-500/50 border-l-2 border-l-transparent transition-all">
            // User column -- reactive display name + admin-only real name + truncated pubkey
            <div class="col-span-3">
                <div class="flex flex-col gap-0.5">
                    <span class="text-white font-medium text-sm">
                        {move || match resolved_name.get() {
                            Some(name) => name.into_any(),
                            None => view! { <CopyKey full=pk_for_name.clone() /> }.into_any(),
                        }}
                    </span>
                    {real_name.map(|rn| view! {
                        <span class="text-xs text-gray-400" title="Real name (admin-only)">
                            {rn}
                        </span>
                    })}
                    <span class="font-mono text-gray-500 bg-gray-900 rounded px-2 py-0.5 text-xs w-fit">
                        <CopyKey full=pk.clone() display=pk_display />
                    </span>
                </div>
            </div>

            // Cohorts column
            <div class="col-span-3">
                <Show
                    when=is_editing
                    fallback={
                        let cohorts_disp = cohorts_for_display.clone();
                        move || {
                            // Zone-scoped so each cohort badge can be labelled with
                            // its owning zone's display_name rather than the raw
                            // cohort id (issue: zone alias leak fix). The cohort
                            // VALUE stored on the user is untouched — only the
                            // rendered text changes.
                            let zones = crate::stores::zones::load_zones();
                            view! {
                                <div class="flex flex-wrap gap-1">
                                    {is_admin_user.then(|| view! {
                                        <span class="inline-block text-xs rounded px-1.5 py-0.5 bg-red-500/20 text-red-300 border border-red-500/30">
                                            "Admin"
                                        </span>
                                    })}
                                    {
                                        // Dedupe by resolved label: a user holding both a
                                        // zone's generic id and its slug (dual-accept, e.g.
                                        // "zone4" + "dreamlab") would otherwise show the
                                        // same zone badge twice.
                                        badges(&cohorts_disp, &zones).into_iter().map(|(c, label)| {
                                            let badge_class = cohort_badge_class(c);
                                            view! {
                                                <span class=badge_class>
                                                    {label}
                                                </span>
                                            }
                                        }).collect_view()
                                    }
                                </div>
                            }
                        }
                    }
                >
                    <CohortEditor editing_cohorts=editing_cohorts />
                </Show>
            </div>

            // Status column -- trust level, silenced indicator, cross-federation Stratum delegation checkbox
            <div class="col-span-3">
                <div class="flex flex-wrap gap-2 items-center">
                    // Trust level badge, from the relay's list (TL0 for a relay that predates it).
                    <span class="inline-block text-xs rounded px-1.5 py-0.5 bg-gray-500/20 text-gray-300 border border-gray-500/30">
                        {trust_label}
                    </span>
                    <label
                        class="inline-flex items-center gap-1.5 text-xs text-amber-300 cursor-pointer select-none"
                        title="Enable cross-federation Stratum terminal, voice & graphical telemetry interface for this user"
                    >
                        <input
                            type="checkbox"
                            class="accent-amber-500 cursor-pointer rounded border-gray-600 bg-gray-900"
                            prop:checked=move || mesh_enabled.get()
                            on:change=on_mesh_toggle
                        />
                        <span>"Stratum Mesh"</span>
                        {mesh_is_default.then(|| view! {
                            <span class="text-[10px] text-emerald-300/90">"(default)"</span>
                        })}
                    </label>
                    {move || is_silenced.get().then(|| view! {
                        <span class="inline-block text-xs rounded px-1.5 py-0.5 bg-yellow-500/20 text-yellow-300 border border-yellow-500/30">
                            "Silenced"
                        </span>
                    })}
                </div>
            </div>

            // Actions column
            <div class="col-span-3 flex justify-end gap-1 flex-wrap">
                <Show
                    when=is_editing2
                    fallback=move || view! {
                        <button
                            on:click=on_admin_toggle.clone()
                            class=if is_admin_user {
                                "text-xs text-red-400 hover:text-red-300 border border-red-500/30 hover:border-red-400 rounded px-2 py-1 transition-colors"
                            } else {
                                "text-xs text-emerald-400 hover:text-emerald-300 border border-emerald-500/30 hover:border-emerald-400 rounded px-2 py-1 transition-colors"
                            }
                        >
                            {if is_admin_user { "Revoke Admin" } else { "Make Admin" }}
                        </button>
                        <button
                            on:click=on_edit_click.clone()
                            class="text-xs text-amber-400 hover:text-amber-300 border border-amber-500/30 hover:border-amber-400 rounded px-2 py-1 transition-colors flex items-center gap-1"
                        >
                            {pencil_icon()}
                            "Edit"
                        </button>
                        <button
                            on:click=move |_| show_suspend_modal.set(true)
                            class="text-xs text-red-400 hover:text-red-300 border border-red-500/30 hover:border-red-400 rounded px-2 py-1 transition-colors"
                        >
                            "Suspend"
                        </button>
                        <button
                            on:click=on_silence_toggle.clone()
                            class=move || if is_silenced.get() {
                                "text-xs text-yellow-400 hover:text-yellow-300 border border-yellow-500/30 hover:border-yellow-400 rounded px-2 py-1 transition-colors"
                            } else {
                                "text-xs text-gray-400 hover:text-gray-300 border border-gray-600 hover:border-gray-500 rounded px-2 py-1 transition-colors"
                            }
                        >
                            {move || if is_silenced.get() { "Unsilence" } else { "Silence" }}
                        </button>
                        <button
                            on:click=move |_| show_notes_modal.set(true)
                            class="text-xs text-blue-400 hover:text-blue-300 border border-blue-500/30 hover:border-blue-400 rounded px-2 py-1 transition-colors flex items-center gap-1"
                        >
                            {notes_icon()}
                        </button>
                        <button
                            on:click=move |_| show_delete_modal.set(true)
                            title="Delete user"
                            class="text-xs text-red-400 hover:text-red-300 border border-red-500/30 hover:border-red-400 rounded px-2 py-1 transition-colors flex items-center gap-1"
                        >
                            {trash_icon()}
                        </button>
                    }
                >
                    <button
                        on:click=on_save_click.clone()
                        class="text-xs text-green-400 hover:text-green-300 border border-green-500/30 hover:border-green-400 rounded px-2 py-1 transition-colors flex items-center gap-1"
                    >
                        {check_icon()}
                        "Save"
                    </button>
                    <button
                        on:click=on_cancel_click
                        class="text-xs text-gray-400 hover:text-gray-300 border border-gray-600 hover:border-gray-500 rounded px-2 py-1 transition-colors flex items-center gap-1"
                    >
                        {x_icon()}
                        "Cancel"
                    </button>
                </Show>
            </div>
        </div>

        // Modals (rendered outside the grid row for correct z-index)
        {move || show_suspend_modal.get().then(|| {
            let pk = pk_for_suspend.clone();
            view! {
                <SuspendModal
                    pubkey=pk
                    on_close=move || show_suspend_modal.set(false)
                />
            }
        })}
        {move || show_notes_modal.get().then(|| {
            let pk = pk_for_notes.clone();
            view! {
                <NotesModal
                    pubkey=pk
                    on_close=move || show_notes_modal.set(false)
                />
            }
        })}
        {move || show_delete_modal.get().then(|| {
            let pk = pk_for_delete.clone();
            let label = display_name();
            let confirm = on_delete_confirm.clone();
            view! {
                <DeleteUserModal
                    pubkey=pk
                    display_label=label
                    on_close=move || show_delete_modal.set(false)
                    on_confirm=confirm
                />
            }
        })}
    }
}

/// All cohort ids that gate the SAME zone. A zone's generic id ("zone4") and its
/// slug ("dreamlab") are dual-accept equivalents (either grants access), so the
/// editor treats them as ONE membership toggle: returns `[id, slug]` for a
/// zone-gating cohort, else `[cohort]`. Without this a user holding both names
/// (legacy + generic) could only ever remove one from the editor, leaving an
/// un-removable orphan.
fn zone_equiv_group(cohort: &str, zones: &[crate::stores::zones::Zone]) -> Vec<String> {
    for z in zones {
        let slug = z.slug.as_deref().unwrap_or("");
        if z.id == cohort || (!slug.is_empty() && slug == cohort) {
            let mut group = vec![z.id.clone()];
            if !slug.is_empty() && slug != z.id {
                group.push(slug.to_string());
            }
            return group;
        }
    }
    vec![cohort.to_string()]
}

/// Inline cohort editor with a checkbox per cohort. The cohort set is derived
/// from the live `ZONE_CONFIG` via [`available_cohorts`] (Task #7) so it always
/// matches the operator's real zones rather than a hardcoded list.
#[component]
fn CohortEditor(editing_cohorts: RwSignal<Vec<String>>) -> impl IntoView {
    let zones = crate::stores::zones::load_zones();
    let cohorts = available_cohorts();
    view! {
        <div class="flex flex-wrap gap-2">
            {cohorts.into_iter().map(|(cohort_id, zone_label)| {
                let label = capitalize(&cohort_id);
                // Every cohort name that gates this same zone, so one checkbox
                // controls the whole zone even when the user also holds the
                // legacy/generic name. Toggling off removes every equivalent.
                let group = zone_equiv_group(&cohort_id, &zones);
                let group_check = group.clone();
                let group_toggle = group;
                let primary = cohort_id.clone();

                let is_checked = move || {
                    editing_cohorts.get().iter().any(|c| group_check.contains(c))
                };

                let on_toggle = move |_| {
                    editing_cohorts.update(|list| {
                        if list.iter().any(|c| group_toggle.contains(c)) {
                            list.retain(|c| !group_toggle.contains(c));
                        } else {
                            list.push(primary.clone());
                        }
                    });
                };

                view! {
                    <label class="flex items-center gap-1 cursor-pointer text-xs" title=zone_label>
                        <input
                            type="checkbox"
                            prop:checked=is_checked
                            on:change=on_toggle
                            class="rounded border-gray-600 bg-gray-900 text-amber-500 focus:ring-amber-500"
                        />
                        <span class="text-gray-300">{label}</span>
                    </label>
                }
            }).collect_view()}
        </div>
    }
}

/// Resolve a raw cohort id to a display label for the read-only user-table
/// badge. The cohort VALUE stored on the whitelisted user is immutable (it
/// gates existing `required_cohorts`/`write_cohorts` config and must never
/// change); only the rendered badge TEXT is affected. Prefers the
/// `display_name` of the zone the cohort gates — the same lookup
/// [`available_cohorts`] uses to label the editor checkboxes — so e.g.
/// `"zone2"` shows as "Minimoonoir" instead of the raw generic id. Falls back
/// to a humanised cohort id for cohorts with no matching zone (`"members"`,
/// `"agent"`, and other non-zone-gated cohorts).
///
/// A cohort is named by the zone it grants ACCESS to: a zone that requires
/// it, searched across every zone first. Only a cohort no zone requires falls
/// back to a zone that lists it in `write_cohorts`. Matching either list in
/// zone order named "minimoonoir" after Welcome once Welcome's write list
/// grew to include it, and every badge collapsed to "Welcome".
fn cohort_label(cohort: &str, zones: &[crate::stores::zones::Zone]) -> String {
    cohort_zone(cohort, zones)
        .map(|z| z.label())
        .unwrap_or_else(|| capitalize(cohort))
}

/// The zone a cohort is named after (see [`cohort_label`]).
fn cohort_zone<'a>(
    cohort: &str,
    zones: &'a [crate::stores::zones::Zone],
) -> Option<&'a crate::stores::zones::Zone> {
    zones
        .iter()
        .find(|z| z.required_cohorts.iter().any(|c| c == cohort))
        .or_else(|| {
            zones.iter().find(|z| {
                z.write_cohorts
                    .as_ref()
                    .is_some_and(|w| w.iter().any(|c| c == cohort))
            })
        })
}

/// The badges for a member holding `cohorts`, in order, each zone once
/// (a member holding both a zone's generic id and its slug gets one badge).
/// Returns `(cohort, label)`: the first cohort held for each label.
fn badges<'a>(
    cohorts: &'a [String],
    zones: &[crate::stores::zones::Zone],
) -> Vec<(&'a str, String)> {
    let mut seen = std::collections::BTreeSet::new();
    cohorts
        .iter()
        .map(|c| (c.as_str(), cohort_label(c, zones)))
        .filter(|(_, label)| seen.insert(label.clone()))
        .collect()
}

/// Capitalise a cohort id for display (`"friends"` -> `"Friends"`).
fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        None => String::new(),
        Some(f) => f.to_uppercase().collect::<String>() + chars.as_str(),
    }
}

/// Read a checkbox's `checked` state from a DOM `change` event.
fn event_target_checked(ev: &leptos::ev::Event) -> bool {
    use wasm_bindgen::JsCast;
    ev.target()
        .and_then(|t| t.dyn_into::<web_sys::HtmlInputElement>().ok())
        .map(|el| el.checked())
        .unwrap_or(false)
}

/// Return a Tailwind CSS class string for a cohort badge based on the cohort
/// name. Covers the generic zone cohorts (friends/family/business/agent) plus
/// the legacy fallback names; any unrecognised cohort renders with the neutral
/// grey badge so config-driven cohorts always have a sensible style.
fn cohort_badge_class(cohort: &str) -> &'static str {
    match cohort {
        // Generic zone cohorts.
        "friends" => "inline-block text-xs rounded px-1.5 py-0.5 bg-amber-500/20 text-amber-300 border border-amber-500/30 hover:shadow-[0_0_6px_rgba(245,158,11,0.3)] transition-shadow",
        "family" => "inline-block text-xs rounded px-1.5 py-0.5 bg-pink-500/20 text-pink-300 border border-pink-500/30 hover:shadow-[0_0_6px_rgba(236,72,153,0.3)] transition-shadow",
        "business" => "inline-block text-xs rounded px-1.5 py-0.5 bg-blue-500/20 text-blue-300 border border-blue-500/30 hover:shadow-[0_0_6px_rgba(59,130,246,0.3)] transition-shadow",
        "agent" => "inline-block text-xs rounded px-1.5 py-0.5 bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 hover:shadow-[0_0_6px_rgba(16,185,129,0.3)] transition-shadow",
        // Legacy fallback cohorts (pre-zone-redesign deployments).
        "home" => "inline-block text-xs rounded px-1.5 py-0.5 bg-amber-500/20 text-amber-300 border border-amber-500/30 hover:shadow-[0_0_6px_rgba(245,158,11,0.3)] transition-shadow",
        "members" => "inline-block text-xs rounded px-1.5 py-0.5 bg-pink-500/20 text-pink-300 border border-pink-500/30 hover:shadow-[0_0_6px_rgba(236,72,153,0.3)] transition-shadow",
        "private" => "inline-block text-xs rounded px-1.5 py-0.5 bg-purple-500/20 text-purple-300 border border-purple-500/30 hover:shadow-[0_0_6px_rgba(168,85,247,0.3)] transition-shadow",
        _ => "inline-block text-xs rounded px-1.5 py-0.5 bg-gray-500/20 text-gray-300 border border-gray-500/30 hover:shadow-[0_0_6px_rgba(107,114,128,0.3)] transition-shadow",
    }
}

// -- SVG icon helpers ---------------------------------------------------------

fn pencil_icon() -> impl IntoView {
    view! {
        <svg xmlns="http://www.w3.org/2000/svg" class="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M17 3a2.828 2.828 0 114 4L7.5 20.5 2 22l1.5-5.5L17 3z"/>
        </svg>
    }
}

fn check_icon() -> impl IntoView {
    view! {
        <svg xmlns="http://www.w3.org/2000/svg" class="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
            <polyline points="20 6 9 17 4 12"/>
        </svg>
    }
}

fn x_icon() -> impl IntoView {
    view! {
        <svg xmlns="http://www.w3.org/2000/svg" class="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
            <line x1="18" y1="6" x2="6" y2="18"/>
            <line x1="6" y1="6" x2="18" y2="18"/>
        </svg>
    }
}

fn notes_icon() -> impl IntoView {
    view! {
        <svg xmlns="http://www.w3.org/2000/svg" class="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/>
            <polyline points="14 2 14 8 20 8"/>
            <line x1="16" y1="13" x2="8" y2="13"/>
            <line x1="16" y1="17" x2="8" y2="17"/>
        </svg>
    }
}

fn trash_icon() -> impl IntoView {
    view! {
        <svg xmlns="http://www.w3.org/2000/svg" class="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <polyline points="3 6 5 6 21 6"/>
            <path d="M19 6v14a2 2 0 01-2 2H7a2 2 0 01-2-2V6m3 0V4a2 2 0 012-2h4a2 2 0 012 2v2"/>
            <line x1="10" y1="11" x2="10" y2="17"/>
            <line x1="14" y1="11" x2="14" y2="17"/>
        </svg>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The live shape: Welcome widened its `write_cohorts` so migrated members
    /// can post in Support; Minimoonoir is gated by its dual-accept cohorts.
    #[test]
    fn only_explicit_links_with_a_parent_are_collapsed() {
        let user = |pk: &str| {
            serde_json::from_value(serde_json::json!({"pubkey":pk,"displayName":"same"})).unwrap()
        };
        let users = vec![user("old"), user("new"), user("other"), user("orphan")];
        let links = HashMap::from([
            ("old".into(), "new".into()),
            ("orphan".into(), "missing".into()),
        ]);
        let grouped = group_users(users, &links);
        assert_eq!(grouped.len(), 3);
        assert_eq!(grouped[0].0.pubkey, "new");
        assert_eq!(grouped[0].1[0].pubkey, "old");
    }

    fn live_zones() -> Vec<crate::stores::zones::Zone> {
        serde_json::from_str(
            r#"[
                {"id":"zone1","slug":"welcome","display_name":"Welcome",
                 "required_cohorts":[],
                 "write_cohorts":["members","agent","minimoonoir","family","dreamlab"]},
                {"id":"zone2","slug":"minimoonoir","display_name":"Minimoonoir",
                 "required_cohorts":["zone2","minimoonoir"]}
            ]"#,
        )
        .expect("zone config parses")
    }

    fn held(c: &[&str]) -> Vec<String> {
        c.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_cohort_is_named_by_the_zone_it_grants_access_to() {
        let z = live_zones();
        assert_eq!(cohort_label("minimoonoir", &z), "Minimoonoir");
        assert_eq!(cohort_label("zone2", &z), "Minimoonoir");
        // Required nowhere, so the zone that lets it write.
        assert_eq!(cohort_label("members", &z), "Welcome");
        assert_eq!(cohort_label("family", &z), "Welcome");
        // Unknown to every zone: the capitalised id.
        assert_eq!(cohort_label("friends", &z), "Friends");
    }

    #[test]
    fn member_badges_show_every_zone_once() {
        let z = live_zones();
        let labels = |c: &[&str]| -> Vec<String> {
            let held = held(c);
            badges(&held, &z).into_iter().map(|(_, l)| l).collect()
        };
        assert_eq!(
            labels(&["members", "minimoonoir"]),
            ["Welcome", "Minimoonoir"]
        );
        assert_eq!(labels(&["zone2", "minimoonoir"]), ["Minimoonoir"]);
    }

    #[test]
    fn editor_checkboxes_are_titled_by_the_zone_they_open() {
        let z = live_zones();
        let titles: std::collections::HashMap<String, String> =
            available_cohorts_in(&z).into_iter().collect();
        assert_eq!(titles["minimoonoir"], "Minimoonoir");
        assert_eq!(titles["members"], "Welcome");
        assert!(!titles.contains_key("zone2"), "the generic id stays hidden");
    }
}
