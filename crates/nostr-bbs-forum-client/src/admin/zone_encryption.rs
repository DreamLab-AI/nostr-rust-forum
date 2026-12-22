//! Admin "Encryption" tab: zone keys for end-to-end encrypted zones (ADR-2016).
//!
//! One card per zone whose `ZONE_CONFIG` entry has `"encrypted": true`:
//! create the first key, grant it to members who are missing it, or rotate to
//! a new epoch. Grants are NIP-59 gift wraps sealed by this admin. The relay
//! cannot be asked who holds a key (wraps are readable only by their
//! recipient and signed by throwaway keys), so "granted" is this admin's own
//! ledger: kept on this device and backed up to the relay, encrypted to the
//! admin ([`crate::zone_crypto::grant_backup`]), so it survives clearing site
//! data. Grants sent by another admin, or before the backup existed, read as
//! "missing" until re-granted; re-sending is harmless. Agents (cohort `agent`) receive a key only in a
//! zone configured with `agent_keys`. Granting to a member who is missing the
//! current key can also send the earlier keys this admin holds, so someone
//! who joins after a rotation can read the zone's history.
//! Both actions re-read the member roster from the relay first, so a tab left
//! open across a cohort change never grants or rotates to a stale list. The
//! roster only names candidates: each action sends the key to members this
//! device has granted before or an admin approved, and holds anyone else for
//! approval ([`crate::zone_crypto::auto_grant::gate_split`]), so a pubkey the
//! relay adds to a cohort never receives a key from a click here.
//! Grants also go out without this tab: on allocation and at an admin's
//! sign-in ([`crate::zone_crypto::auto_grant`]).

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;

use crate::admin::use_admin;
use crate::auth::use_auth;
use crate::components::copy_key::CopyKey;
use crate::relay::RelayConnection;
use crate::stores::zones::{load_zones, Zone};
use crate::utils::shorten_pubkey;
use crate::zone_crypto::auto_grant::{
    gate_split, plan_grant_missing, plan_new_key, report_summary, send_grants, tab_gate, AutoGrant,
    GateRecords, PendingReview, TabPlan, ZoneRule,
};
use crate::zone_crypto::rotation::{
    self as rot, DismissReply, Gate, Mode, PendingKeyAction, Resume, ZoneOwed,
};
use crate::zone_crypto::rotation_run::{
    held_keys, run_rotation, try_use_rotation_store, RotateJob, RotationStore,
};
use crate::zone_crypto::store::{try_use_zone_key_store, ZoneKeyStore};
use crate::zone_crypto::{generate_zone_key, grant_targets, ZoneKey, AGENT_COHORT};

fn now_secs() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

/// The parts of `z` that decide who holds its key.
fn rule_of(z: &Zone) -> ZoneRule {
    ZoneRule {
        id: z.id.clone(),
        required_cohorts: z.required_cohorts.clone(),
        agent_keys: z.agent_keys,
        history_from_epoch: z.history_from_epoch,
    }
}

/// The Encryption tab.
#[component]
pub fn ZoneEncryptionTab() -> impl IntoView {
    let admin = use_admin();
    let auth = use_auth();
    let gate_on = crate::zone_crypto::encryption_enabled();
    let zones: Vec<Zone> = load_zones()
        .into_iter()
        .filter(|z| crate::zone_crypto::zone_is_encrypted(gate_on, z.encrypted))
        .collect();

    // The member list drives grant targeting; load it if the Members tab has
    // not been visited this session. Key actions stay disabled until it has
    // arrived, or a quick click would grant (or rotate) to the admin alone.
    let members_ready = RwSignal::new(!admin.state.users.with_untracked(|u| u.is_empty()));
    if !members_ready.get_untracked() {
        if let Some(signer) = auth.get_signer() {
            let admin = admin.clone();
            spawn_local(async move {
                let _ = admin.fetch_whitelist_signer(&*signer).await;
                let _ = members_ready.try_set(true);
            });
        } else {
            members_ready.set(true);
        }
    }

    let Some(keys) = try_use_zone_key_store() else {
        return view! { <p class="text-sm text-gray-400">"Zone encryption is unavailable in this build."</p> }
            .into_any();
    };

    // ADR-2040: the relay's rotation registry. Probed when this tab opens
    // while it is unsettled (the sign-in sweep makes the first attempt for a
    // signer that does not prompt; a NIP-07 admin's is made here, once per
    // opening). Only a 404 settles it off. Off, the default, adds nothing to
    // this tab: with the client flag off `probe_admin` sends nothing.
    let rotation = try_use_rotation_store();
    if let (Some(rotation), Some(signer), Some(me)) =
        (rotation, auth.get_signer(), auth.pubkey().get_untracked())
    {
        let retry = !auth.state().with_untracked(|s| s.is_nip07);
        spawn_local(async move {
            rotation.probe_admin(signer, &me, retry).await;
        });
    }

    // Members a card's action held back, shown in the approval list straight
    // away (re-checking would re-read the roster and look up every inbox key,
    // one extension prompt per member for a NIP-07 admin).
    let held = RwSignal::new(Held::default());

    if zones.is_empty() {
        return view! {
            <p class="text-sm text-gray-400">
                "No zone is configured as encrypted. Set "
                <code>"encrypted = true"</code>
                " on a zone in the operator config to enable this."
            </p>
        }
        .into_any();
    }

    view! {
        <div class="space-y-6">
            <p class="text-sm text-gray-400 max-w-3xl">
                "Members of an encrypted zone read and write its messages with a shared zone key. \
                 The relay only ever stores ciphertext. Grant the key to each member once; rotate it \
                 when someone leaves so they cannot read anything posted afterwards. Agents get \
                 a key only in zones the operator configured with agent_keys."
            </p>
            {rotation.map(|r| view! { <RotationBar rotation=r /> })}
            <PendingApprovals held=held />
            {zones.into_iter().map(|z| view! { <ZoneKeyCard zone=z keys=keys members_ready=members_ready held=held /> }).collect_view()}
        </div>
    }
    .into_any()
}

/// The line above the cards while the relay's rotation registry is on: how
/// many zones owe a rotation, and a button to read the registry again.
#[component]
fn RotationBar(rotation: RotationStore) -> impl IntoView {
    let auth = use_auth();
    let note: RwSignal<Option<String>> = RwSignal::new(None);
    let busy = RwSignal::new(false);
    let refresh = move |_| {
        let Some(signer) = auth.get_signer() else {
            note.set(Some("Sign in again to check.".into()));
            return;
        };
        busy.set(true);
        spawn_local(async move {
            let r = rotation.refresh(&*signer).await;
            let _ = busy.try_set(false);
            let _ = note.try_set(r.err());
        });
    };
    view! {
        {move || rotation.admin_on_tracked().then(|| {
            let owing = rotation.state().with(|s| s.zones.iter().filter(|z| z.owes()).count());
            view! {
                <div class="flex flex-wrap items-center gap-3 text-sm text-gray-300">
                    <span>{match owing {
                        0 => "No zone owes a key rotation.".to_string(),
                        1 => "1 zone owes a key rotation.".to_string(),
                        n => format!("{n} zones owe a key rotation."),
                    }}</span>
                    <button
                        class="px-2 py-1 text-xs rounded border border-gray-600 text-gray-200 hover:bg-gray-700 disabled:opacity-50"
                        disabled=move || busy.get()
                        on:click=refresh
                    >"Refresh"</button>
                    {move || note.get().map(|n| view! { <span class="text-xs text-red-300">{n}</span> })}
                </div>
            }
        })}
    }
}

/// Why a debt opened, in words (the relay's reason codes).
fn debt_reason_text(reason: Option<&str>) -> &'static str {
    match reason {
        Some("removed") => "a member was removed",
        Some("cohort_revoked") => "a cohort was taken away",
        Some("admin_revoked") => "an admin was demoted",
        Some("reset") => "the member list was reset",
        Some("config") => "the zone's access rules changed",
        _ => "someone lost access",
    }
}

/// `secs` (unix) as `YYYY-MM-DD HH:MM UTC`.
fn when_text(secs: u64) -> String {
    rot::utc_minute(secs)
}

/// The posting line of a debt: nothing special for `owed`, the freeze time
/// for `freeze`.
fn mode_text(mode: Mode, freeze_at: Option<u64>) -> String {
    match (mode, freeze_at) {
        (Mode::Freeze, Some(t)) => format!(
            "Posting in this zone stops at {} unless the key is rotated.",
            when_text(t)
        ),
        (Mode::Freeze, None) => "Posting in this zone stops if the key is not rotated.".into(),
        (Mode::Owed, _) => "Posting continues until the key is rotated.".into(),
    }
}

/// The most removed members one panel lists.
const REMOVED_LISTED: usize = 20;

/// A zone's rotation debt or live claim, with "Rotate now" and "Dismiss".
#[component]
fn DebtPanel(
    zone: ZoneOwed,
    rotation: RotationStore,
    busy: RwSignal<bool>,
    can_rotate: Signal<bool>,
    on_rotate: Callback<()>,
    status: RwSignal<Option<String>>,
) -> impl IntoView {
    let auth = use_auth();
    let asking = RwSignal::new(false);
    let reason = RwSignal::new(String::new());
    let owes = zone.owes();
    let zone_id = zone.zone.clone();
    let seq = zone.seq;
    let note = {
        let z = zone_id.clone();
        move || rotation.state().with(|s| s.notes.get(&z).cloned())
    };

    let dismiss = {
        let zone_id = zone_id.clone();
        move |_| {
            let why = reason.get_untracked().trim().to_string();
            if why.is_empty() {
                status.set(Some("Say why before dismissing.".into()));
                return;
            }
            let Some(signer) = auth.get_signer() else {
                status.set(Some("Sign in again to dismiss.".into()));
                return;
            };
            let zone_id = zone_id.clone();
            busy.set(true);
            spawn_local(async move {
                let r = rotation.dismiss(&*signer, &zone_id, seq, &why).await;
                let _ = busy.try_set(false);
                let _ = status.try_set(Some(match r {
                    Ok(DismissReply::Cleared) => {
                        let _ = asking.try_set(false);
                        let _ = reason.try_set(String::new());
                        "Dismissed. The reason is recorded.".to_string()
                    }
                    Ok(DismissReply::Changed) => {
                        "Another removal arrived since this was shown. The list is reloaded: \
                         check it, then rotate or dismiss again."
                            .to_string()
                    }
                    Ok(DismissReply::NoDebt) => {
                        "Nothing was owed any more. The list is reloaded.".to_string()
                    }
                    Ok(DismissReply::Refused(e)) => e,
                    Err(e) => e,
                }));
            });
        }
    };

    let removed: Vec<String> = zone
        .removed
        .iter()
        .map(|r| r.pubkey.to_ascii_lowercase())
        .collect();
    let more = removed.len().saturating_sub(REMOVED_LISTED);
    let claim = zone.claim.clone().filter(|c| c.live);

    view! {
        <div class="rounded border border-amber-500/40 bg-amber-500/5 p-3 space-y-2">
            {owes.then(|| view! {
                <p class="text-sm font-semibold text-amber-300">
                    {format!(
                        "A key rotation has been owed since {} because {}.",
                        zone.owed_since.map(when_text).unwrap_or_default(),
                        debt_reason_text(zone.reason.as_deref())
                    )}
                </p>
                <p class="text-xs text-gray-400">{mode_text(zone.mode, zone.freeze_at)}</p>
            })}
            {(!removed.is_empty()).then(|| view! {
                <div class="text-xs text-gray-400 space-y-1">
                    <p>"Removed, and left out of the new key:"</p>
                    <ul class="flex flex-wrap gap-x-3 gap-y-1">
                        {removed.into_iter().take(REMOVED_LISTED).map(|pk| view! {
                            <li><CopyKey full=pk.clone() /></li>
                        }).collect_view()}
                    </ul>
                    {(more > 0).then(|| view! { <p>{format!("and {more} more")}</p> })}
                </div>
            })}
            {zone.removed_truncated.then(|| view! {
                <p class="text-xs text-amber-300">{rot::TRUNCATION_WARNING}</p>
            })}
            {claim.map(|c| view! {
                <p class="text-xs text-gray-300">
                    "Being rotated by "
                    <CopyKey full=c.claimed_by.clone() />
                    {format!(" since {}.", when_text(c.claimed_at))}
                </p>
            })}
            {move || note().map(|n| view! { <p class="text-xs text-amber-300">{n}</p> })}
            {owes.then(|| view! {
                <div class="flex flex-wrap items-center gap-2">
                    <button
                        class="px-3 py-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 text-gray-900 text-sm font-semibold disabled:opacity-50"
                        disabled=move || busy.get() || !can_rotate.get()
                        on:click=move |_| on_rotate.run(())
                    >"Rotate now"</button>
                    <button
                        class="px-3 py-1.5 rounded-lg border border-gray-600 text-gray-200 hover:bg-gray-700 text-sm disabled:opacity-50"
                        disabled=move || busy.get()
                        on:click=move |_| asking.update(|a| *a = !*a)
                    >"Dismiss"</button>
                </div>
                {move || asking.get().then(|| view! {
                    <div class="flex flex-wrap items-center gap-2">
                        <input
                            type="text"
                            class="flex-1 min-w-[12rem] px-2 py-1 text-sm rounded bg-gray-900 border border-gray-600 text-gray-100"
                            placeholder="Why no rotation is needed (recorded)"
                            prop:value=move || reason.get()
                            on:input=move |ev| reason.set(event_target_value(&ev))
                        />
                        <button
                            class="px-2 py-1 text-xs rounded bg-red-500/20 hover:bg-red-500/30 text-red-200 disabled:opacity-50"
                            disabled=move || busy.get() || reason.with(|r| r.trim().is_empty())
                            on:click=dismiss.clone()
                        >"Dismiss this debt"</button>
                    </div>
                })}
            })}
        </div>
    }
}

/// First-grant confirmation gate (deepsec #1). The sign-in sweep auto-grants
/// the zone key only to members it has granted before or that an admin has
/// approved; a pubkey the relay's roster newly places in a required cohort is
/// held here for a one-time confirmation, so a hostile relay cannot make the
/// sweep silently wrap the zone key to an injected pubkey. Approving a target
/// records it and grants the key; rotation to already-known members stays
/// automatic and never appears here.
///
/// A browser with no grant record (a fresh device, or site data cleared with
/// no relay backup) lists every member here: "Approve all" confirms them in
/// batches of at most [`APPROVE_ALL_LISTED`], each approving exactly the
/// members its confirmation lists, members without a recognised name first
/// (see [`approve_all_batch`]). Members of a zone whose relay-held record
/// could not be read are listed apart as unverified (check again, or approve explicitly), and a
/// failed check says so rather than showing an empty list.
#[component]
fn PendingApprovals(held: RwSignal<Held>) -> impl IntoView {
    let Some(auto) = AutoGrant::capture() else {
        return ().into_any();
    };
    // `StoredValue` is `Copy`, so the reactive list closure below stays `Fn`
    // (the `Show` children must be) while still reaching the captured handles.
    let auto = StoredValue::new(auto);
    let review: RwSignal<Option<Result<PendingReview, String>>> = RwSignal::new(None);

    let check = move || {
        review.set(None);
        // The fresh check covers whatever the cards held back.
        held.set(Held::default());
        spawn_local(async move {
            let r = auto.get_value().pending_targets().await;
            let _ = review.try_set(Some(r));
        });
    };
    check();

    let drop_rows = move |done: &[(String, String)]| {
        held.update(|h| {
            h.pending.retain(|t| !done.contains(t));
            h.unverified.retain(|t| !done.contains(t));
        });
        review.update(|r| {
            if let Some(Ok(v)) = r {
                v.pending.retain(|t| !done.contains(t));
                v.unverified.retain(|t| !done.contains(t));
            }
        });
    };
    let approve = move |zone: String, pubkey: String| {
        auto.get_value().approve(&zone, &pubkey);
        // Drop the row optimistically; the next check recomputes the set.
        drop_rows(&[(zone, pubkey)]);
    };
    let users = use_admin().state.users;
    // Approves exactly the members its confirmation lists (at most
    // `APPROVE_ALL_LISTED`); any others stay pending for a further click.
    let approve_all = move |targets: Vec<(String, String)>| {
        let roster = users.with_untracked(|u| name_roster(u));
        let ApproveBatch { batch, text, .. } =
            approve_all_batch(&targets, &roster, APPROVE_ALL_LISTED);
        let ok = web_sys::window()
            .and_then(|w| w.confirm_with_message(&text).ok())
            .unwrap_or(false);
        if !ok {
            return;
        }
        auto.get_value().approve_all(batch.clone());
        drop_rows(&batch);
    };

    let row = move |zone: String, pubkey: String| {
        let (z, pk) = (zone.clone(), pubkey.clone());
        view! {
            <li class="flex items-center justify-between gap-3 text-sm">
                <span class="flex items-center gap-2">
                    <code class="text-xs text-gray-300">{zone}</code>
                    <CopyKey full=pubkey />
                </span>
                <button
                    class="px-2 py-1 text-xs rounded bg-amber-600 hover:bg-amber-500 text-white"
                    on:click=move |_| approve(z.clone(), pk.clone())
                >
                    "Approve & send key"
                </button>
            </li>
        }
    };

    view! {
        {move || match review.get() {
            None => ().into_any(),
            Some(Err(e)) => view! {
                <div class="rounded border border-red-500/40 bg-red-500/5 p-4 space-y-2">
                    <h3 class="text-sm font-semibold text-red-300">"Could not check for members awaiting a key"</h3>
                    <p class="text-xs text-gray-400">{e}</p>
                    <button
                        class="px-2 py-1 text-xs rounded border border-gray-600 text-gray-200 hover:bg-gray-700"
                        on:click=move |_| check()
                    >"Check again"</button>
                </div>
            }.into_any(),
            Some(Ok(mut v)) => {
                held.with(|h| h.merge_into(&mut v));
                let PendingReview { pending, unverified, floor_blocked } = v;
                let floors = (!floor_blocked.is_empty()).then(|| view! {
                    <div class="rounded border border-red-500/40 bg-red-500/5 p-4 space-y-1">
                        <h3 class="text-sm font-semibold text-red-300">"No key can be granted for some zones"</h3>
                        {floor_blocked.iter().map(|b| view! {
                            <p class="text-xs text-gray-400">{b.explain()}</p>
                        }).collect_view()}
                    </div>
                });
                // Listed in the order "Approve all" takes them, so the
                // members one click approves are the first rows here.
                let pending = users.with(|u| approve_all_order(&pending, &name_roster(u)));
                let pending_box = (!pending.is_empty()).then(|| {
                    let all = pending.clone();
                    view! {
                        <div class="rounded border border-amber-500/40 bg-amber-500/5 p-4 space-y-3">
                            <div class="flex items-start justify-between gap-3">
                                <div>
                                    <h3 class="text-sm font-semibold text-amber-300">"New members awaiting approval"</h3>
                                    <p class="text-xs text-gray-400 max-w-3xl mt-1">
                                        "These pubkeys are in an encrypted zone's cohort but this browser has no \
                                         record of granting them its key. The sign-in sweep will not send the key \
                                         until you confirm each one here, which stops a compromised relay from \
                                         silently granting the key to an injected pubkey. A browser with no grant \
                                         record yet lists every member: confirm only members you recognise."
                                    </p>
                                </div>
                                {(all.len() > 1).then(|| view! {
                                    <button
                                        class="shrink-0 px-2 py-1 text-xs rounded border border-amber-500 text-amber-200 hover:bg-amber-500/10"
                                        on:click=move |_| approve_all(all.clone())
                                    >{approve_all_label(all.len(), APPROVE_ALL_LISTED)}</button>
                                })}
                            </div>
                            <ul class="space-y-2">
                                {pending.into_iter().map(|(z, pk)| row(z, pk)).collect_view()}
                            </ul>
                        </div>
                    }
                });
                let unverified_box = (!unverified.is_empty()).then(|| view! {
                    <div class="rounded border border-sky-500/40 bg-sky-500/5 p-4 space-y-3">
                        <div class="flex items-start justify-between gap-3">
                            <div>
                                <h3 class="text-sm font-semibold text-sky-300">"Grant status could not be checked"</h3>
                                <p class="text-xs text-gray-400 max-w-3xl mt-1">
                                    "The relay did not return this admin's grant record for these zones, so \
                                     these members may or may not have been granted already. Nothing was sent to \
                                     them. Check again once the relay answers, or approve a member you recognise."
                                </p>
                            </div>
                            <button
                                class="shrink-0 px-2 py-1 text-xs rounded border border-gray-600 text-gray-200 hover:bg-gray-700"
                                on:click=move |_| check()
                            >"Check again"</button>
                        </div>
                        <ul class="space-y-2">
                            {unverified.into_iter().map(|(z, pk)| row(z, pk)).collect_view()}
                        </ul>
                    </div>
                });
                view! { {floors} {pending_box} {unverified_box} }.into_any()
            }
        }}
    }
    .into_any()
}

/// Members the cards' actions held back since the approval list last
/// checked, merged into it without a fresh check.
#[derive(Debug, Default, Clone, PartialEq)]
struct Held {
    pending: Vec<(String, String)>,
    unverified: Vec<(String, String)>,
}

impl Held {
    /// Remember what `plan` held back.
    fn add(&mut self, plan: &TabPlan) {
        for t in &plan.pending {
            if !self.pending.contains(t) {
                self.pending.push(t.clone());
            }
        }
        for t in &plan.unverified {
            if !self.unverified.contains(t) {
                self.unverified.push(t.clone());
            }
        }
    }

    /// Add these members to `review`, once each.
    fn merge_into(&self, review: &mut PendingReview) {
        for t in &self.pending {
            if !review.pending.contains(t) {
                review.pending.push(t.clone());
            }
        }
        for t in &self.unverified {
            if !review.unverified.contains(t) {
                review.unverified.push(t.clone());
            }
        }
    }
}

/// How many pending members the "Approve all" confirmation lists, and so
/// the most one click approves.
const APPROVE_ALL_LISTED: usize = 20;

/// Display names and cohorts by lowercase pubkey, as the relay last returned
/// them.
type Roster = HashMap<String, (Option<String>, Vec<String>)>;

/// `users` as a [`Roster`]: each member's display name (or handle) and
/// cohorts.
fn name_roster(users: &[crate::admin::WhitelistUser]) -> Roster {
    users
        .iter()
        .map(|u| {
            let name = u.display_name.clone().or_else(|| u.handle.clone());
            (u.pubkey.to_ascii_lowercase(), (name, u.cohorts.clone()))
        })
        .collect()
}

/// Unicode format characters that change how a line reads without being
/// visible: bidi embeddings and overrides, isolates and marks, zero-width
/// characters, the word joiner and invisible operators, the byte-order mark
/// and the soft hyphen.
fn is_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// A relay-supplied display name or cohort made safe for one line of a
/// plain-text dialog: format characters (which could reorder or disguise the
/// line) are removed, control characters (a newline could forge a line of
/// the list) become spaces, and the result is capped at 40 characters.
fn one_line_name(name: &str) -> String {
    let clean: String = name
        .chars()
        .filter(|c| !is_format_char(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let clean = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    if clean.chars().count() > 40 {
        format!("{}…", clean.chars().take(39).collect::<String>())
    } else {
        clean
    }
}

/// Whether `pk` is 64 hex characters, the only shape of a Nostr pubkey.
fn well_formed(pk: &str) -> bool {
    pk.len() == 64 && pk.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A pubkey as the dialog shows it: the first and last eight hex characters,
/// so a key cannot pass for another that merely shares a prefix. Anything
/// but 64 hex characters reads "(malformed key)", never the relay's text.
fn key_label(pk: &str) -> String {
    if !well_formed(pk) {
        return "(malformed key)".into();
    }
    let pk = pk.to_ascii_lowercase();
    format!("{}…{}", &pk[..8], &pk[56..])
}

/// The name the dialog shows for `pk`: its roster name made safe, or `None`
/// when it is not on the roster or its name is empty once made safe.
fn shown_name(roster: &Roster, pk: &str) -> Option<String> {
    roster
        .get(&pk.to_ascii_lowercase())
        .and_then(|(name, _)| name.as_deref())
        .map(one_line_name)
        .filter(|n| !n.is_empty())
}

/// The pubkeys in `targets` whose shown name (ignoring case) another pubkey
/// in `targets` also has.
fn duplicate_names(targets: &[(String, String)], roster: &Roster) -> HashSet<String> {
    let mut by_name: HashMap<String, HashSet<String>> = HashMap::new();
    for (_, pk) in targets {
        let pk = pk.to_ascii_lowercase();
        if let Some(name) = shown_name(roster, &pk) {
            by_name.entry(name.to_lowercase()).or_default().insert(pk);
        }
    }
    by_name
        .into_values()
        .filter(|pks| pks.len() > 1)
        .flatten()
        .collect()
}

/// `targets` in the order the approval list shows them and "Approve all"
/// takes them: first the members an admin is least likely to expect (not on
/// the roster, no usable name, a name another pending member shares, or a
/// malformed key), then everyone else; within each, by zone and then by
/// pubkey. A relay-supplied name never decides the order within a group, so
/// it cannot push an entry past the end of the dialog.
fn approve_all_order(targets: &[(String, String)], roster: &Roster) -> Vec<(String, String)> {
    let dups = duplicate_names(targets, roster);
    let recognised = |pk: &str| {
        let pk = pk.to_ascii_lowercase();
        well_formed(&pk) && shown_name(roster, &pk).is_some() && !dups.contains(&pk)
    };
    let mut out = targets.to_vec();
    out.sort_by(|(za, pa), (zb, pb)| {
        (recognised(pa), za, pa.to_ascii_lowercase()).cmp(&(
            recognised(pb),
            zb,
            pb.to_ascii_lowercase(),
        ))
    });
    out
}

/// The "Approve all" button's label for `total` pending entries: it names
/// how many one click approves when that is not all of them.
fn approve_all_label(total: usize, cap: usize) -> String {
    if total > cap {
        format!("Approve these {cap} ({} more remain)", total - cap)
    } else {
        format!("Approve all ({total})")
    }
}

/// One "Approve all" click: the members it approves, the confirmation text
/// listing them, and how many pending entries it leaves for a further click.
#[derive(Debug, Clone, PartialEq)]
struct ApproveBatch {
    /// The `(zone, pubkey)` pairs approved on OK: exactly those listed.
    batch: Vec<(String, String)>,
    /// The confirmation dialog's text.
    text: String,
    /// Pending entries left out of `batch`; they stay pending.
    remaining: usize,
}

/// What one "Approve all" click approves and asks: the first `cap` of
/// `targets` in [`approve_all_order`], each listed under its zone with its
/// display name (where `roster` has one), both ends of its key, its cohorts,
/// and a mark where another pending member has the same name. OK approves
/// `batch` and nothing else, so no member is approved without being shown.
fn approve_all_batch(targets: &[(String, String)], roster: &Roster, cap: usize) -> ApproveBatch {
    let dups = duplicate_names(targets, roster);
    let batch: Vec<(String, String)> = approve_all_order(targets, roster)
        .into_iter()
        .take(cap)
        .collect();
    let remaining = targets.len() - batch.len();
    let members: HashSet<String> = batch
        .iter()
        .map(|(_, pk)| pk.to_ascii_lowercase())
        .collect();
    let mut by_zone: std::collections::BTreeMap<&str, Vec<String>> = Default::default();
    for (zone, pk) in &batch {
        let key = key_label(pk);
        let dup = if dups.contains(&pk.to_ascii_lowercase()) {
            " [duplicate name]"
        } else {
            ""
        };
        let line = match roster.get(&pk.to_ascii_lowercase()) {
            Some((_, cohorts)) => {
                let cohorts = if cohorts.is_empty() {
                    "no cohort".to_string()
                } else {
                    cohorts
                        .iter()
                        .map(|c| one_line_name(c))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                match shown_name(roster, pk) {
                    Some(name) => format!("{name} ({key}) · {cohorts}{dup}"),
                    None => format!("({key}) · no name · {cohorts}"),
                }
            }
            None => format!("({key}) · not in the member list"),
        };
        by_zone.entry(zone.as_str()).or_default().push(line);
    }
    let mut lines = vec![
        format!(
            "Approve and send zone keys: {} grant(s) to {} member(s)? Confirm only if you \
             recognise every one: a compromised relay could have added a pubkey.",
            batch.len(),
            members.len()
        ),
        "Within each zone, members without a recognised name are listed first.".to_string(),
        String::new(),
    ];
    for (zone, entries) in by_zone {
        lines.push(format!("{zone}:"));
        lines.extend(entries.into_iter().map(|e| format!("  {e}")));
    }
    if remaining > 0 {
        lines.push(String::new());
        lines.push(format!(
            "{remaining} more stay awaiting approval: this approves only the {} listed. \
             Review the rest with a further click.",
            batch.len()
        ));
    }
    ApproveBatch {
        batch,
        text: lines.join("\n"),
        remaining,
    }
}

/// How many members of `known` (granted or approved for a zone), other than
/// `me`, are not among `targets`, the zone's members on the roster just read.
fn absent_known(known: &HashSet<String>, targets: &[String], me: &str) -> usize {
    let me = me.to_ascii_lowercase();
    let now: HashSet<String> = targets.iter().map(|t| t.to_ascii_lowercase()).collect();
    known
        .iter()
        .map(|k| k.to_ascii_lowercase())
        .filter(|k| *k != me && !now.contains(k))
        .collect::<HashSet<_>>()
        .len()
}

/// The confirmation shown before a new key is created (`rotate` false) or
/// rotated in at `epoch`: how many members receive it now (`receiving`, the
/// admin not counted), how many are held back (`pending` awaiting approval,
/// `unverified` because the zone's grant record could not be read), and how
/// many members granted or approved before the roster no longer lists
/// (`absent`). Rotation always asks; creation asks only when someone is held
/// back.
///
/// `Err` refuses a rotation that would hand the new key to nobody but the
/// admin while members are held: posting under it would leave every one of
/// them unable to read, with nothing on screen to say so. The text says why
/// and what to do instead. Creating a first key is never refused: on a new
/// zone everyone is pending until approved.
fn new_key_confirmation(
    rotate: bool,
    epoch: u32,
    receiving: usize,
    pending: usize,
    unverified: usize,
    absent: usize,
) -> Result<Option<String>, String> {
    let absent_note = (absent > 0).then(|| {
        format!(
            "{absent} member(s) granted or approved before are no longer in this zone's cohorts \
             on the member list the relay returned and will not receive this key. That is expected for anyone who has left; \
             otherwise check the member list before rotating."
        )
    });
    if rotate && receiving == 0 && pending + unverified > 0 {
        let mut why = vec![format!(
            "Key epoch {epoch} was not created: the rotation would send the new key to nobody \
             but you, and members would be left unable to read new messages."
        )];
        if pending > 0 {
            why.push(format!(
                "{pending} member(s) are awaiting your approval: approve the members you \
                 recognise under \"New members awaiting approval\", then rotate."
            ));
        }
        if unverified > 0 {
            why.push(format!(
                "{unverified} member(s) could not be checked because this zone's grant record \
                 did not load: use \"Check again\" once the relay answers, then rotate."
            ));
        }
        why.extend(absent_note);
        return Err(why.join(" "));
    }
    if !rotate && pending + unverified == 0 {
        return Ok(None);
    }
    let mut lines = vec![
        if rotate {
            format!("Rotate to key epoch {epoch}?")
        } else {
            format!("Create key epoch {epoch}?")
        },
        String::new(),
        format!("{receiving} member(s) receive the key now (and you)."),
        format!(
            "{pending} member(s) are held for your approval and get nothing until you approve \
             them under \"New members awaiting approval\"."
        ),
    ];
    if unverified > 0 {
        lines.push(format!(
            "{unverified} member(s) get nothing for now: this zone's grant record could not be \
             checked."
        ));
    }
    if rotate {
        lines.extend(absent_note);
        lines.push(String::new());
        lines.push(
            "Anyone removed from the zone cannot read messages posted after this. Older \
             messages stay readable with the keys members already hold."
                .into(),
        );
    }
    Ok(Some(lines.join("\n")))
}

#[derive(Clone, PartialEq)]
struct MemberRow {
    pubkey: String,
    name: String,
    /// `name` is the abridged key (no display name or handle): rendered as a
    /// click-to-copy key.
    name_is_key: bool,
    agent: bool,
}

#[component]
fn ZoneKeyCard(
    zone: Zone,
    keys: ZoneKeyStore,
    members_ready: RwSignal<bool>,
    held: RwSignal<Held>,
) -> impl IntoView {
    let admin = use_admin();
    let auth = use_auth();
    let relay = expect_context::<RelayConnection>();
    let zone = StoredValue::new(zone);

    let busy = RwSignal::new(false);
    let status: RwSignal<Option<String>> = RwSignal::new(None);
    // ADR-2040: the rotation registry, if the relay serves it. Every use below
    // is behind `admin_on()`, so with it off this card is what it was.
    let rotation = try_use_rotation_store();
    let removed_now = move || rotation.map(|r| r.removed_snapshot()).unwrap_or_default();
    // This zone's entry in the relay's rotation list, when it owes or has a
    // live claim. A memo, so the panel is rebuilt only when the entry changes
    // (not when some other part of the registry state does).
    let debt_entry = Memo::new(move |_| {
        let r = rotation?;
        let zid = zone.with_value(|z| z.id.clone());
        r.state().with(|s| {
            s.zone(&zid)
                .filter(|z| z.owes() || z.claim.as_ref().is_some_and(|c| c.live))
                .cloned()
        })
    });
    let sent: RwSignal<HashSet<String>> = RwSignal::new(HashSet::new());
    // Also send earlier epochs to members being granted the current key, so a
    // late joiner can read older messages. On by default; the admin can opt out.
    let include_history = RwSignal::new(true);

    let me = move || auth.pubkey().get().unwrap_or_default();
    // The signed-in identity's keys, once loaded for that identity: never the
    // previous account's, even in the moment before the store switches.
    let keys_ready = move || keys.ready_for(auth.pubkey().get().as_deref());
    let latest = move || {
        if !keys_ready() {
            return None;
        }
        zone.with_value(|z| keys.latest_tracked(&z.id))
    };
    // Create and Rotate pick their epoch with `keyset::plan_mint`: never a
    // second key for an epoch in use or held by another account on this
    // browser, and no single post can block them.
    let channels = crate::stores::channels::use_channel_store();
    let mint_plan = move || {
        let zone_id = zone.with_value(|z| z.id.clone());
        let seen = keys.epochs_seen.with(|m| {
            m.iter()
                .filter(|((z, channel), _)| {
                    *z == zone_id
                        && crate::zone_crypto::store::channel_zone(channels, channel)
                            .is_some_and(|(cz, _, _)| cz == zone_id)
                })
                .flat_map(|(_, epochs)| epochs.iter().map(|(e, id)| (*e, id.clone())))
                .collect::<Vec<_>>()
        });
        let ready = channels.msg_eose_received.get() && keys_ready();
        // A new key goes straight to every member, so it may not be minted
        // below the zone's history floor (it could never be granted).
        crate::zone_crypto::keyset::floor_mint(
            crate::zone_crypto::keyset::plan_mint(
                &zone_id,
                latest().map(|k| k.epoch),
                &keys.device_epochs_for(&zone_id),
                &seen,
                ready,
            ),
            zone.with_value(|z| z.history_from_epoch),
        )
    };
    let mint_waiting = move || {
        !matches!(
            mint_plan(),
            crate::zone_crypto::keyset::MintPlan::Mint { .. }
        )
    };
    let mint_epoch = move || match mint_plan() {
        crate::zone_crypto::keyset::MintPlan::Mint { epoch, .. } => epoch.to_string(),
        _ => "…".into(),
    };
    // Refused (or displaced) keys for this zone, with the key held for the
    // same slot when there is one: (offered, held pubkey).
    let zone_conflicts = move || {
        let zone_id = zone.with_value(|z| z.id.clone());
        let held = keys.keys.get();
        keys.conflicts.with(|v| {
            v.iter()
                .filter(|r| r.key.zone == zone_id)
                .filter_map(|r| {
                    let h = held.get(&r.key.store_id())?;
                    crate::zone_crypto::conflicts(h, &r.key).then(|| (r.clone(), h.pubkey.clone()))
                })
                .collect::<Vec<_>>()
        })
    };

    // The first-grant gate for this zone (who this device knows, and whether
    // the relay-held record was read), for the button's count. Every action
    // reads it afresh before sending; this copy is only for display.
    let gate: RwSignal<Option<GateRecords>> = RwSignal::new(None);

    // Reload "granted from this device" and the gate whenever the current
    // epoch changes.
    let relay_for_ledger = relay.clone();
    Effect::new(move |_| {
        let latest_key = latest();
        if latest_key.is_none() {
            sent.set(HashSet::new());
        }
        let relay = relay_for_ledger.clone();
        let signer = auth.get_signer();
        let excluded = removed_now();
        let (zone_id, floor) = zone.with_value(|z| (z.id.clone(), z.history_from_epoch));
        spawn_local(async move {
            // Show what this device knows straight away, then fold in the
            // relay-held record (grants sent before site data was cleared, or
            // from another browser of this admin) and show that.
            if let Some(key) = &latest_key {
                let _ = sent.try_set(keys.grants_sent(&key.zone, key.epoch).await);
            }
            let Some(signer) = signer else {
                return;
            };
            let g = tab_gate(&relay, &*signer, keys, &zone_id, floor, excluded).await;
            if let Some(key) = &latest_key {
                let _ = sent.try_set(keys.grants_sent(&key.zone, key.epoch).await);
            }
            let _ = gate.try_set(Some(g));
        });
    });

    // Grants and rotations go to whoever the roster says is in the zone, so
    // re-read it from the relay right before sending. An admin tab left open
    // across a cohort change would otherwise act on a stale list — and hand
    // the new key to someone excluded since the tab was opened.
    let fresh_roster = {
        let admin = admin.clone();
        move |then: Box<dyn FnOnce()>| {
            let admin = admin.clone();
            let signer = auth.get_signer();
            busy.set(true);
            spawn_local(async move {
                if let Some(signer) = signer {
                    if let Err(e) = admin.fetch_whitelist_signer(&*signer).await {
                        busy.set(false);
                        status.set(Some(format!("Could not refresh the member list: {e}")));
                        return;
                    }
                }
                busy.set(false);
                then();
            });
        }
    };

    let rows = move || {
        let required = zone.with_value(|z| z.required_cohorts.clone());
        admin.state.users.with(|users| {
            let mut v: Vec<MemberRow> = users
                .iter()
                .filter(|u| u.cohorts.iter().any(|c| required.contains(c)))
                .map(|u| MemberRow {
                    pubkey: u.pubkey.to_ascii_lowercase(),
                    name: u
                        .display_name
                        .clone()
                        .or_else(|| u.handle.clone())
                        .unwrap_or_else(|| shorten_pubkey(&u.pubkey)),
                    name_is_key: u.display_name.is_none() && u.handle.is_none(),
                    agent: !zone.with_value(|z| z.agent_keys)
                        && u.cohorts.iter().any(|c| c == AGENT_COHORT),
                })
                .collect();
            v.sort_by_key(|r| r.name.to_lowercase());
            v
        })
    };

    // The roster as `(pubkey, cohorts)`, as last read from the relay.
    let roster = move || {
        admin.state.users.with(|users| {
            users
                .iter()
                .map(|u| (u.pubkey.clone(), u.cohorts.clone()))
                .collect::<Vec<(String, Vec<String>)>>()
        })
    };

    let targets = move || {
        let required = zone.with_value(|z| z.required_cohorts.clone());
        grant_targets(
            &roster(),
            &required,
            &me(),
            zone.with_value(|z| z.agent_keys),
        )
    };

    let missing = move || {
        let s = sent.get();
        targets()
            .into_iter()
            .filter(|pk| !s.contains(pk))
            .collect::<Vec<_>>()
    };

    // `missing`, split by the last gate read: `None` until it has loaded.
    let missing_split = move || {
        let m = missing();
        let zone_id = zone.with_value(|z| z.id.clone());
        let me = me();
        gate.with(|g| g.as_ref().map(|g| gate_split(&zone_id, m, &me, g)))
    };

    // List the members an action held back under "New members awaiting
    // approval" (or as unverified).
    let held_back = move |plan: &TabPlan| {
        let _ = held.try_update(|h| h.add(plan));
    };

    // Send each `(key, recipients)` pair: one gift wrap per recipient, recorded
    // once the relay accepts it. `held` says who the action held back, so the
    // outcome never reads as if everyone was reached.
    let grant = {
        let relay = relay.clone();
        move |plan: Vec<(ZoneKey, Vec<String>)>, held: Option<String>| {
            let Some(signer) = auth.get_signer() else {
                status.set(Some("Sign in again to grant keys.".into()));
                return;
            };
            // A key not yet delivered also goes to the admin's own identity, so
            // this browser's storage is never its only copy.
            let me_pk = me();
            let mut plan = plan;
            // A retry with nobody missing still has to deliver the pending key
            // to the admin, then adopt it.
            if let Some(k) = latest().filter(|k| k.pending_delivery) {
                if !plan
                    .iter()
                    .any(|(p, _)| p.epoch == k.epoch && p.pubkey == k.pubkey)
                {
                    plan.push((k, Vec::new()));
                }
            }
            let plan: Vec<(ZoneKey, Vec<String>)> = plan
                .into_iter()
                .map(|(k, mut r)| {
                    if k.pending_delivery && me_pk.len() == 64 && !r.contains(&me_pk) {
                        r.push(me_pk.clone());
                    }
                    (k, r)
                })
                .collect();
            // Each pending key in this run, with the recipients whose wrap the
            // relay has yet to accept. Emptied by the acks below.
            let awaiting: HashMap<(u32, String), HashSet<String>> = plan
                .iter()
                .filter(|(k, _)| k.pending_delivery)
                .map(|(k, r)| ((k.epoch, k.pubkey.clone()), r.iter().cloned().collect()))
                .collect();
            if !awaiting.is_empty() && me_pk.len() != 64 {
                status.set(Some(
                    "Sign in again: a new key has to reach your own account before it is used."
                        .into(),
                ));
                return;
            }
            let awaiting = Rc::new(RefCell::new(awaiting));
            // The identity sending: its pending key is settled even if the
            // acks land after it signed out.
            let sender = me_pk.clone();
            if plan.iter().all(|(_, r)| r.is_empty()) {
                status.set(Some(match &held {
                    Some(h) => format!("Nothing was sent. {h}"),
                    None => "Everyone eligible already has this key.".into(),
                }));
                return;
            }
            let members: HashSet<&String> = plan.iter().flat_map(|(_, r)| r.iter()).collect();
            let epochs = plan.len();
            busy.set(true);
            status.set(Some(format!(
                "Granting {} key(s) to {} member(s)…",
                epochs,
                members.len()
            )));
            let relay = relay.clone();
            spawn_local(async move {
                // The tab may be closed by the time the relay acks.
                let on_recorded = Rc::new(move |key: &ZoneKey, pk: &str| {
                    let _ = sent.try_update(|s| {
                        s.insert(pk.to_string());
                    });
                    // Adopt a pending key for sending only once the relay has
                    // accepted (`OK true`) every wrap of it in this run, the
                    // admin's own included. A queued or rejected wrap never
                    // gets here, so the key stays pending and the card says so.
                    let id = (key.epoch, key.pubkey.clone());
                    let done = {
                        let mut a = awaiting.borrow_mut();
                        match a.get_mut(&id) {
                            Some(left) => {
                                left.remove(pk);
                                left.is_empty()
                            }
                            None => false,
                        }
                    };
                    if done {
                        awaiting.borrow_mut().remove(&id);
                        keys.mark_delivered(&sender, &key.zone, key.epoch, &key.pubkey);
                    }
                });
                let report = send_grants(keys, &relay, &*signer, plan, on_recorded).await;
                let _ = busy.try_set(false);
                let outcome = match report_summary(&report) {
                    Some(s) if !s.problem => format!(
                        "{} Members receive the key next time they open the forum.",
                        s.text
                    ),
                    Some(s) => s.text,
                    None => "Nothing was sent — try again.".to_string(),
                };
                let _ = status.try_set(Some(match &held {
                    Some(h) => format!("{outcome} {h}"),
                    None => outcome,
                }));
            });
        }
    };

    let create_or_rotate = {
        let grant = grant.clone();
        let fresh_roster = fresh_roster.clone();
        let relay = relay.clone();
        let admin = admin.clone();
        move |rotate: bool| {
            let plan = mint_plan();
            let crate::zone_crypto::keyset::MintPlan::Mint {
                epoch: next_epoch, ..
            } = plan
            else {
                status.set(Some(
                    "A key cannot be created yet: see the note on this card.".into(),
                ));
                return;
            };
            // Planned below an epoch the zone's posts use: never mint that
            // silently, it may not take effect for members on the higher one.
            if let Some(ask) = crate::zone_crypto::keyset::mint_confirmation(&plan) {
                let ok = web_sys::window()
                    .and_then(|w| w.confirm_with_message(&ask).ok())
                    .unwrap_or(false);
                if !ok {
                    return;
                }
            }
            let grant = grant.clone();
            let relay = relay.clone();
            let admin = admin.clone();
            fresh_roster(Box::new(move || {
                let Some(signer) = auth.get_signer() else {
                    status.set(Some("Sign in again to create a key.".into()));
                    return;
                };
                let me = me();
                let rule = zone.with_value(rule_of);
                let members = roster();
                let admins: HashSet<String> = admin.state.users.with_untracked(|u| {
                    u.iter()
                        .filter(|u| u.is_admin)
                        .map(|u| u.pubkey.to_ascii_lowercase())
                        .collect()
                });
                busy.set(true);
                spawn_local(async move {
                    // ADR-2040: what to do about the registry. With the client
                    // flag off this is `Legacy` at once (no request), and
                    // everything below is what it was. With it on and the
                    // probe unsettled, nothing is minted or granted: a rotation
                    // without the registry would drop the exclusions.
                    let mut fresh = false;
                    let registry = match rotation {
                        None => None,
                        Some(r) => {
                            let res = r.resolve_gate(&*signer, &me).await;
                            match res.gate {
                                Gate::Legacy => None,
                                Gate::Unresolved => {
                                    let _ = busy.try_set(false);
                                    let _ = status.try_set(Some(rot::REGISTRY_UNREACHABLE.into()));
                                    return;
                                }
                                // Only a Rotate goes through the registry;
                                // Create runs as before.
                                Gate::Registry => {
                                    fresh = res.fresh;
                                    rotate.then_some(r)
                                }
                            }
                        }
                    };
                    // Read after the probe: it is what fills the exclusions.
                    let excluded = removed_now();
                    // An unfinished claim of this admin's, with its key held
                    // here (a page reload mid fan-out): resume that epoch
                    // instead of minting another.
                    let resume_key = match registry {
                        Some(r) => {
                            if !fresh {
                                let _ = r.refresh(&*signer).await;
                            }
                            // A completion whose reply was lost is adopted,
                            // not rotated over.
                            let _ = r.adopt_completed(keys, &me, &rule.id).await;
                            let claim = r
                                .state()
                                .with_untracked(|s| s.zone(&rule.id).and_then(|z| z.claim.clone()));
                            match rot::resume_decision(
                                &me,
                                claim.as_ref(),
                                &held_keys(keys, &rule.id),
                            ) {
                                Resume::Key { epoch, pubkey } => keys
                                    .all_for_zone(&rule.id)
                                    .into_iter()
                                    .find(|k| k.epoch == epoch && k.pubkey == pubkey),
                                Resume::Fresh => None,
                            }
                        }
                        None => None,
                    };
                    // Who is known for the zone, read before the new key
                    // exists (it has no grants yet): the same record the
                    // sign-in sweep reads, never the roster.
                    let g = tab_gate(
                        &relay,
                        &*signer,
                        keys,
                        &rule.id,
                        rule.history_from_epoch,
                        excluded.clone(),
                    )
                    .await;
                    let _ = busy.try_set(false);
                    let resumed = resume_key.is_some();
                    let key = match resume_key {
                        Some(k) => k,
                        None => {
                            // Re-plan after the round trips: a key may have arrived.
                            let crate::zone_crypto::keyset::MintPlan::Mint { epoch, .. } =
                                mint_plan()
                            else {
                                status.set(Some(
                                    "A key cannot be created yet: see the note on this card."
                                        .into(),
                                ));
                                return;
                            };
                            if epoch != next_epoch {
                                status.set(Some(format!(
                                    "Keys changed while loading members (now epoch {epoch} would be next). Nothing was created; try again."
                                )));
                                return;
                            }
                            let mut key =
                                match generate_zone_key(&rule.id, next_epoch, &me, now_secs()) {
                                    Ok(k) => k,
                                    Err(e) => {
                                        status.set(Some(format!("Could not create a key: {e}")));
                                        return;
                                    }
                                };
                            // Saved before anything is sent, and refused if this
                            // device holds a different key for the epoch; not sent
                            // under until its grants land (see `pending_delivery`).
                            key.pending_delivery = true;
                            key
                        }
                    };
                    // The new key goes to every known member in one batch;
                    // anyone else is held for approval.
                    let plan = plan_new_key(&rule, &members, &me, &key, &g);
                    let (pending, unverified) = plan.held();
                    // Members this device granted or approved for the zone
                    // whom the roster just read no longer places in it.
                    let absent = g.known.get(&rule.id).map_or(0, |known| {
                        let now =
                            grant_targets(&members, &rule.required_cohorts, &me, rule.agent_keys);
                        absent_known(known, &now, &me)
                    });
                    match new_key_confirmation(
                        rotate,
                        key.epoch,
                        plan.receiving(&me),
                        pending,
                        unverified,
                        absent,
                    ) {
                        Ok(None) => {}
                        Ok(Some(ask)) => {
                            let ok = web_sys::window()
                                .and_then(|w| w.confirm_with_message(&ask).ok())
                                .unwrap_or(false);
                            if !ok {
                                return;
                            }
                        }
                        Err(why) => {
                            // Nothing is created; list the held members so
                            // the admin can approve them (approves nobody).
                            held_back(&plan);
                            let _ = gate.try_set(Some(g));
                            let _ = status.try_set(Some(why));
                            return;
                        }
                    }
                    let _ = gate.try_set(Some(g));
                    if let Some(rotation) = registry {
                        // Through the registry: claim, store the key, grant
                        // admins then members with a heartbeat, complete.
                        held_back(&plan);
                        let note = plan.held_note();
                        let recipients: Vec<String> =
                            plan.grants.into_iter().flat_map(|(_, r)| r).collect();
                        let floor_epoch = key.epoch.saturating_sub(1);
                        busy.set(true);
                        status.set(Some(if resumed {
                            "Finishing the rotation you started…".to_string()
                        } else {
                            "Rotating: claiming the zone, then granting the new key…".to_string()
                        }));
                        let zone_id = rule.id.clone();
                        let outcome = run_rotation(RotateJob {
                            store: keys,
                            relay: relay.clone(),
                            signer,
                            rotation,
                            me,
                            rule,
                            key,
                            resumed,
                            floor_epoch,
                            recipients,
                            admins,
                            on_recorded: Rc::new(move |_, pk| {
                                let _ = sent.try_update(|s| {
                                    s.insert(pk.to_string());
                                });
                            }),
                        })
                        .await;
                        let _ = busy.try_set(false);
                        let text = outcome.message(&zone_id);
                        let _ = status.try_set(Some(match note {
                            Some(n) => format!("{text} {n}"),
                            None => text,
                        }));
                        return;
                    }
                    match keys.insert_local(key).await {
                        Ok(()) => {
                            held_back(&plan);
                            let note = plan.held_note();
                            grant(plan.grants, note)
                        }
                        Err(why) => status.set(Some(why)),
                    }
                });
            }));
        }
    };
    let create_or_rotate = StoredValue::new_local(create_or_rotate);
    let grant = StoredValue::new_local(grant);
    let fresh_roster = StoredValue::new_local(fresh_roster);

    let relay_btn = StoredValue::new_local(relay.clone());

    // "Grant to members missing it", as it was before ADR-2040: re-read the
    // roster, restore the relay-held grant record, plan, send.
    let plain_grant = StoredValue::new_local(move || {
        fresh_roster.with_value(|f| {
            f(Box::new(move || {
                let recipients = missing();
                let history = include_history.get_untracked();
                let zone_id = zone.with_value(|z| z.id.clone());
                let floor = crate::zone_crypto::history_floor(&zone_id);
                let all = keys.all_for_zone(&zone_id);
                // Every held key below the floor: say why
                // nothing goes, rather than "everyone has it".
                if let Some(block) = crate::zone_crypto::floor_block(&zone_id, &all, floor) {
                    status.set(Some(block.explain()));
                    return;
                }
                let held = crate::zone_crypto::grantable_keys(all, floor);
                let relay_btn = relay_btn.get_value();
                let Some(signer_btn) = auth.get_signer() else {
                    status.set(Some("Sign in again to grant keys.".into()));
                    return;
                };
                let me_now = me();
                let excluded = removed_now();
                busy.set(true);
                spawn_local(async move {
                    // Restores the relay-held record of every
                    // grantable key, then says who is known.
                    let g =
                        tab_gate(&relay_btn, &*signer_btn, keys, &zone_id, floor, excluded).await;
                    let mut earlier = std::collections::HashMap::new();
                    for k in &held {
                        earlier.insert(k.epoch, keys.grants_sent(&k.zone, k.epoch).await);
                    }
                    // Members the restored record shows as
                    // granted the newest key are not missing.
                    let have = held
                        .iter()
                        .map(|k| k.epoch)
                        .max()
                        .and_then(|e| earlier.get(&e).cloned())
                        .unwrap_or_default();
                    let recipients: Vec<String> = recipients
                        .into_iter()
                        .filter(|pk| !have.contains(pk))
                        .collect();
                    let _ = busy.try_set(false);
                    let plan = plan_grant_missing(
                        &zone_id,
                        &recipients,
                        &me_now,
                        &held,
                        &g,
                        history,
                        |e| earlier.get(&e).cloned().unwrap_or_default(),
                    );
                    let _ = gate.try_set(Some(g));
                    held_back(&plan);
                    let note = plan.held_note();
                    grant.with_value(|f| f(plan.grants, note));
                });
            }))
        })
    });

    // The same button with the registry's client flag on (ADR-2040). In order:
    // settle the registry (probing if need be; unsettled refuses), and for a
    // pending key read the list afresh, adopt a completion whose reply was
    // lost, resume this admin's own claim, refuse a rotation key the registry
    // no longer expects, and only then fall through to the plain grant.
    let registry_grant = StoredValue::new_local(move || {
        let Some(rotation) = rotation else {
            plain_grant.with_value(|f| f());
            return;
        };
        let Some(signer) = auth.get_signer() else {
            status.set(Some("Sign in again to grant keys.".into()));
            return;
        };
        let me_now = me();
        let zid = zone.with_value(|z| z.id.clone());
        busy.set(true);
        spawn_local(async move {
            let res = rotation.resolve_gate(&*signer, &me_now).await;
            match res.gate {
                Gate::Unresolved => {
                    let _ = busy.try_set(false);
                    let _ = status.try_set(Some(rot::REGISTRY_UNREACHABLE.into()));
                    return;
                }
                Gate::Legacy => {
                    let _ = busy.try_set(false);
                    let _ = plain_grant.try_with_value(|f| f());
                    return;
                }
                Gate::Registry => {}
            }
            let pending = held_keys(keys, &zid)
                .into_iter()
                .max_by_key(|k| k.epoch)
                .filter(|k| k.pending_delivery);
            if let Some(p) = pending {
                // A decision about an unfinished key needs the list as it is
                // now (skipped when the probe just read it).
                if !res.fresh {
                    if let Err(e) = rotation.refresh(&*signer).await {
                        let _ = busy.try_set(false);
                        let _ = status.try_set(Some(e));
                        return;
                    }
                }
                let entry = rotation
                    .state()
                    .try_with_untracked(|s| s.zone(&zid).cloned())
                    .flatten();
                let held = held_keys(keys, &zid);
                let action = rot::pending_key_action(
                    Gate::Registry,
                    &me_now,
                    entry.as_ref(),
                    &held,
                    Some(&p),
                );
                match action {
                    PendingKeyAction::AlreadyComplete => {
                        let done = rotation.adopt_completed(keys, &me_now, &zid).await;
                        let _ = busy.try_set(false);
                        let _ = status.try_set(Some(match done {
                            Some(e) => format!(
                                "Key epoch {e} was already recorded complete by the relay. \
                                 It is now in use; nothing more needed sending."
                            ),
                            None => format!(
                                "The relay lists key epoch {} as complete, but this device has no \
                                 record of sending it to you. Nothing was granted: rotate again.",
                                p.epoch
                            ),
                        }));
                        return;
                    }
                    PendingKeyAction::Resume => {
                        let _ = busy.try_set(false);
                        let _ = create_or_rotate.try_with_value(|f| f(true));
                        return;
                    }
                    PendingKeyAction::RotateAgain => {
                        // With no claim on the zone, the completion may have
                        // gone through with its reply lost and the debt
                        // cleared, which drops the zone from the list. Ask.
                        let unclaimed = entry.as_ref().is_none_or(|z| z.claim.is_none());
                        if unclaimed
                            && rotation
                                .confirm_completed(
                                    &*signer, keys, &me_now, &zid, p.epoch, &p.pubkey,
                                )
                                .await
                        {
                            let _ = busy.try_set(false);
                            let _ = status.try_set(Some(format!(
                                "Key epoch {} was already recorded complete by the relay. \
                                 It is now in use; nothing more needed sending.",
                                p.epoch
                            )));
                            return;
                        }
                        let _ = busy.try_set(false);
                        let _ = status.try_set(Some(format!(
                            "Key epoch {} was started here, but the relay is no longer expecting \
                             it (its rotation was taken over, abandoned or not listed). It was not \
                             granted. Rotate again to start a new epoch.",
                            p.epoch
                        )));
                        return;
                    }
                    PendingKeyAction::Plain => {}
                }
            }
            let _ = busy.try_set(false);
            let _ = plain_grant.try_with_value(|f| f());
        });
    });

    // Flag off: straight to the plain grant, with no gate and no request.
    let grant_click = StoredValue::new_local(move || {
        if rotation.is_some() && crate::zone_crypto::inbox_key::zone_rotation_enabled() {
            registry_grant.with_value(|f| f());
        } else {
            plain_grant.with_value(|f| f());
        }
    });
    let title = zone.with_value(|z| {
        if z.display_name.is_empty() {
            z.id.clone()
        } else {
            z.display_name.clone()
        }
    });

    view! {
        <section class="bg-gray-800/60 border border-gray-700 rounded-xl p-4 space-y-4">
            <header class="flex flex-wrap items-center justify-between gap-2">
                <div>
                    <h3 class="text-white font-semibold">{title}</h3>
                    <p class="text-xs text-gray-400">
                        {move || match latest() {
                            Some(k) if k.pending_delivery => format!(
                                "Key epoch {} is not delivered yet · new messages still use the previous key until it reaches members. Grant to retry.",
                                k.epoch
                            ),
                            Some(k) => format!("Key epoch {} · created or received here", k.epoch),
                            None => "No key on this device yet".to_string(),
                        }}
                    </p>
                </div>
                <div class="flex flex-wrap gap-2">
                    {move || latest().is_none().then(|| view! {
                        <button
                            class="px-3 py-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 text-gray-900 text-sm font-semibold disabled:opacity-50"
                            disabled=move || busy.get() || !members_ready.get() || mint_waiting()
                            on:click=move |_| create_or_rotate.with_value(|f| f(false))
                        >{move || format!("Create key (epoch {})", mint_epoch())}</button>
                    })}
                    {move || latest().map(|_| {
                        view! {
                            <button
                                class="px-3 py-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 text-gray-900 text-sm font-semibold disabled:opacity-50"
                                disabled=move || busy.get() || !members_ready.get()
                                    || (missing_split().map_or_else(|| missing().is_empty(), |s| s.send.is_empty())
                                        && !latest().is_some_and(|k| k.pending_delivery))
                                on:click=move |_| grant_click.with_value(|f| f())
                            >{move || match missing_split() {
                                Some(s) if !s.pending.is_empty() || !s.unverified.is_empty() => format!(
                                    "Grant to members missing it ({}) · {} held for approval",
                                    s.send.len(),
                                    s.pending.len() + s.unverified.len()
                                ),
                                Some(s) => format!("Grant to members missing it ({})", s.send.len()),
                                None => format!("Grant to members missing it ({})", missing().len()),
                            }}</button>
                            <button
                                class="px-3 py-1.5 rounded-lg border border-gray-600 text-gray-200 hover:bg-gray-700 text-sm disabled:opacity-50"
                                disabled=move || busy.get() || !members_ready.get() || mint_waiting()
                                on:click=move |_| create_or_rotate.with_value(|f| f(true))
                            >"Rotate key"</button>
                        }
                    })}
                </div>
            </header>

            // ADR-2040: a rotation owed, or one in progress. Nothing here
            // unless the relay's registry is on and lists this zone.
            {move || rotation.and_then(|r| {
                let z = debt_entry.get()?;
                let can = Signal::derive(move || {
                    latest().is_some() && members_ready.get() && !mint_waiting()
                });
                Some(view! {
                    <DebtPanel
                        zone=z
                        rotation=r
                        busy=busy
                        can_rotate=can
                        on_rotate=Callback::new(move |_| create_or_rotate.with_value(|f| f(true)))
                        status=status
                    />
                })
            })}

            {move || (latest().map(|k| k.epoch).unwrap_or(0) > 1).then(|| view! {
                <label class="flex items-center gap-2 text-sm text-gray-300">
                    <input
                        type="checkbox"
                        prop:checked=move || include_history.get()
                        on:change=move |ev| include_history.set(event_target_checked(&ev))
                    />
                    "Also send earlier keys, so new members can read older messages"
                </label>
            })}

            {move || {
                let missing = keys.unheld_epochs(&zone.with_value(|z| z.id.clone()));
                (!missing.is_empty() && keys_ready()).then(|| {
                    let list = missing.iter().map(|e| e.to_string()).collect::<Vec<_>>().join(", ");
                    view! {
                        <div class="flex flex-wrap items-center gap-2 text-sm text-amber-300">
                            <span>{format!(
                                "Messages here use key epoch {list}, which this device does not hold. A grant for it may already be waiting on the relay: re-check before creating or rotating a key."
                            )}</span>
                            <button
                                class="px-2 py-1 rounded bg-amber-500/20 hover:bg-amber-500/30 text-amber-200 text-xs"
                                on:click=move |_| {
                                    let asked = keys.recheck_grants();
                                    status.set(Some(if asked {
                                        "Asked the relay for your grants again. A key found is adopted automatically; if your signing extension has to open messages for it, the page offers that first.".into()
                                    } else {
                                        "Not connected to the relay yet; try again in a moment.".into()
                                    }));
                                }
                            >"Re-check grants"</button>
                        </div>
                    }
                })
            }}

            {move || match mint_plan() {
                crate::zone_crypto::keyset::MintPlan::Mint { note: Some(note), .. }
                | crate::zone_crypto::keyset::MintPlan::Blocked(note) => Some(view! {
                    <p class="text-xs text-amber-300">{note}</p>
                }),
                _ => None,
            }}

            {move || {
                let c = zone_conflicts();
                (!c.is_empty()).then(|| view! {
                    <div class="space-y-2" role="alert">
                        {c.into_iter().map(|(entry, held_pk)| {
                            let offered = entry.key.clone();
                            let short = |s: &str| s.get(..8).unwrap_or(s).to_string();
                            let origin = if entry.displaced {
                                "the key used before".to_string()
                            } else {
                                format!("granted by {}…", short(&offered.granted_by))
                            };
                            let text = format!(
                                "Two different keys for epoch {}: this device uses {}…; {}… ({}) was set aside. Posts that \"could not be decrypted\" usually mean the key in use is the stale one.",
                                offered.epoch,
                                short(&held_pk),
                                short(&offered.pubkey),
                                origin,
                            );
                            let label = if entry.displaced { "Use the earlier key" } else { "Use the granted key" };
                            view! {
                                <div class="flex flex-wrap items-center gap-2 text-sm text-red-300">
                                    <span>{text}</span>
                                    <button
                                        class="px-2 py-1 rounded bg-red-500/20 hover:bg-red-500/30 text-red-200 text-xs"
                                        on:click=move |_| {
                                            let entry = entry.clone();
                                            spawn_local(async move {
                                                let key = entry.key.clone();
                                                match keys.use_refused(&entry).await {
                                                    Ok(()) => status.set(Some(format!(
                                                        "Now using {}… for epoch {}; the other key is kept here in case you need it back.",
                                                        key.pubkey.get(..8).unwrap_or(&key.pubkey),
                                                        key.epoch
                                                    ))),
                                                    Err(why) => status.set(Some(why)),
                                                }
                                            });
                                        }
                                    >
                                        {label}
                                    </button>
                                </div>
                            }
                        }).collect_view()}
                    </div>
                })
            }}

            {move || status.get().map(|s| view! {
                <p class="text-sm text-amber-300" role="status">{s}</p>
            })}

            <p class="text-xs text-gray-500">
                {move || {
                    let t = targets().len();
                    let s = sent.with(|s| targets().iter().filter(|pk| s.contains(*pk)).count());
                    format!("{s} of {t} eligible members recorded as granted by you (including you). Grants sent by other admins show as missing.")
                }}
            </p>

            <ul class="divide-y divide-gray-700/60 text-sm">
                {move || {
                    let s = sent.get();
                    let me = me();
                    rows().into_iter().map(|r| {
                        let label = if r.agent {
                            ("excluded — agent", "text-gray-500")
                        } else if r.pubkey == me {
                            ("you", "text-green-400")
                        } else if s.contains(&r.pubkey) {
                            ("granted", "text-green-400")
                        } else {
                            ("missing", "text-amber-400")
                        };
                        view! {
                            <li class="flex items-center justify-between py-1.5 gap-3">
                                {if r.name_is_key {
                                    view! {
                                        <span class="truncate text-gray-200 font-mono">
                                            <CopyKey full=r.pubkey.clone() display=r.name.clone() />
                                        </span>
                                    }
                                    .into_any()
                                } else {
                                    view! {
                                        <span class="truncate text-gray-200" title=r.pubkey.clone()>{r.name.clone()}</span>
                                    }
                                    .into_any()
                                }}
                                <span class=format!("text-xs {}", label.1)>{label.0}</span>
                            </li>
                        }
                    }).collect_view()
                }}
            </ul>
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(name: &str, cohorts: &[&str]) -> (Option<String>, Vec<String>) {
        (
            Some(name.to_string()),
            cohorts.iter().map(|c| c.to_string()).collect(),
        )
    }

    #[test]
    fn a_debt_reads_in_plain_words() {
        assert_eq!(debt_reason_text(Some("removed")), "a member was removed");
        assert_eq!(
            debt_reason_text(Some("admin_revoked")),
            "an admin was demoted"
        );
        assert_eq!(
            debt_reason_text(Some("something new")),
            "someone lost access"
        );
        assert_eq!(debt_reason_text(None), "someone lost access");
        assert_eq!(when_text(1_700_000_000), "2023-11-14 22:13 UTC");
        assert_eq!(
            mode_text(Mode::Owed, None),
            "Posting continues until the key is rotated."
        );
        assert!(mode_text(Mode::Freeze, None).contains("stops"));
        assert!(mode_text(Mode::Freeze, Some(1_700_000_000)).contains("2023-11-14 22:13 UTC"));
    }

    #[test]
    fn the_rotation_confirmation_counts_who_receives_and_who_is_held() {
        let ask = new_key_confirmation(true, 7, 3, 2, 0, 0)
            .expect("not refused")
            .expect("rotation always asks");
        assert!(ask.contains("Rotate to key epoch 7?"), "{ask}");
        assert!(ask.contains("3 member(s) receive the key now"), "{ask}");
        assert!(
            ask.contains("2 member(s) are held for your approval"),
            "{ask}"
        );
        assert!(!ask.contains("could not be checked"), "{ask}");
        assert!(!ask.contains("not in the member list"), "{ask}");
        let ask = new_key_confirmation(true, 7, 3, 0, 4, 0)
            .expect("not refused")
            .expect("rotation always asks");
        assert!(
            ask.contains("0 member(s) are held for your approval"),
            "{ask}"
        );
        assert!(ask.contains("4 member(s) get nothing for now"), "{ask}");
    }

    #[test]
    fn a_rotation_that_would_reach_only_the_admin_while_members_are_held_is_refused() {
        let why = new_key_confirmation(true, 7, 0, 3, 0, 0).expect_err("refused");
        assert!(why.contains("Key epoch 7 was not created"), "{why}");
        assert!(
            why.contains("3 member(s) are awaiting your approval"),
            "{why}"
        );
        assert!(why.contains("approve the members you recognise"), "{why}");
        let why = new_key_confirmation(true, 7, 0, 0, 2, 1).expect_err("refused");
        assert!(why.contains("2 member(s) could not be checked"), "{why}");
        assert!(why.contains("Check again"), "{why}");
        assert!(
            why.contains("1 member(s) granted or approved before"),
            "{why}"
        );
        // Nobody else in the zone at all: nothing is stranded.
        assert!(new_key_confirmation(true, 7, 0, 0, 0, 0).is_ok());
        // Creating a first key with everyone pending is the normal start.
        assert!(new_key_confirmation(false, 1, 0, 5, 0, 0).is_ok());
    }

    #[test]
    fn the_rotation_confirmation_counts_known_members_missing_from_the_roster() {
        let ask = new_key_confirmation(true, 7, 3, 0, 0, 2)
            .expect("not refused")
            .expect("rotation always asks");
        assert!(
            ask.contains(
                "2 member(s) granted or approved before are no longer in this zone's cohorts on \
                 the member list the relay returned"
            ),
            "{ask}"
        );
        let pk = |c: char| c.to_string().repeat(64);
        let known: HashSet<String> = [pk('a'), pk('b'), pk('c'), pk('f')].into();
        let targets = vec![pk('a'), pk('d'), pk('f')];
        // `f` is the admin: never counted. `B` in upper case is still `b`.
        assert_eq!(
            absent_known(&known, &targets, &pk('F').to_ascii_uppercase()),
            2
        );
        assert_eq!(
            absent_known(&known, &[pk('B').to_ascii_uppercase(), pk('c')], &pk('f')),
            1
        );
    }

    #[test]
    fn approve_all_lists_each_member_by_zone_with_name_key_and_cohorts() {
        let pk = |c: char| c.to_string().repeat(64);
        let roster = HashMap::from([
            (pk('b'), named("Alice", &["family"])),
            (
                pk('c'),
                // A name that tries to forge a line of its own.
                named(
                    "Mallory\n  Bob (dddddddd…) · family",
                    &["family", "business"],
                ),
            ),
        ]);
        let targets = vec![
            ("zone3".to_string(), pk('c')),
            ("zone2".to_string(), pk('b')),
            ("zone3".to_string(), pk('b')),
            ("zone3".to_string(), pk('e')),
        ];
        let text = approve_all_batch(&targets, &roster, 20).text;
        assert!(text.contains("4 grant(s) to 3 member(s)"), "{text}");
        let zone2 = text.find("zone2:").expect("zone2 group");
        let zone3 = text.find("zone3:").expect("zone3 group");
        assert!(zone2 < zone3, "zones in order: {text}");
        assert_eq!(text.matches("zone3:").count(), 1, "one header per zone");
        assert!(
            text.contains("Alice (bbbbbbbb…bbbbbbbb) · family"),
            "{text}"
        );
        assert!(
            text.contains("(eeeeeeee…eeeeeeee) · not in the member list"),
            "{text}"
        );
        assert!(text.contains("family, business"), "{text}");
        assert!(
            text.contains("Within each zone, members without a recognised name are listed first."),
            "{text}"
        );
        // A display name cannot add a line to the list.
        assert!(!text.contains("\n  Bob"), "{text}");
    }

    #[test]
    fn approve_all_approves_exactly_the_members_it_lists() {
        let key = |n: u32| format!("{n:064x}");
        let mut roster = Roster::new();
        let mut targets = Vec::new();
        // An injected key named to sort last by name, with the lowest pubkey.
        roster.insert(key(1), named("zzz Mallory", &["family"]));
        targets.push(("zone3".to_string(), key(1)));
        for i in 0..20 {
            let name = if i == 0 {
                "aaa".to_string()
            } else {
                format!("Member {i:02}")
            };
            roster.insert(key(0x100 + i), named(&name, &["family"]));
            targets.push(("zone3".to_string(), key(0x100 + i)));
        }
        for i in 0..4 {
            targets.push(("zone3".to_string(), key(0x900 + i)));
        }
        let b = approve_all_batch(&targets, &roster, 20);
        assert_eq!(b.batch.len(), 20, "{}", b.text);
        assert_eq!(b.remaining, 5, "{}", b.text);
        for (_, pk) in &targets {
            assert_eq!(
                b.text.contains(&key_label(pk)),
                b.batch.iter().any(|(_, p)| p == pk),
                "listed if and only if approved: {pk}\n{}",
                b.text
            );
        }
        // The name does not decide whether a key is shown.
        assert!(
            b.batch.contains(&("zone3".to_string(), key(1))),
            "{}",
            b.text
        );
        // Keys the relay gave no name come before any named member.
        let unknown = b.text.find(&key_label(&key(0x900))).expect("unknown key");
        let aaa = b.text.find("aaa").expect("aaa listed");
        assert!(unknown < aaa, "{}", b.text);
        assert!(
            b.text
                .contains("Approve and send zone keys: 20 grant(s) to 20 member(s)?"),
            "{}",
            b.text
        );
        assert!(
            b.text.contains("5 more stay awaiting approval"),
            "{}",
            b.text
        );
    }

    #[test]
    fn the_approve_all_button_says_how_many_remain() {
        assert_eq!(
            approve_all_label(57, 20),
            "Approve these 20 (37 more remain)"
        );
        assert_eq!(approve_all_label(20, 20), "Approve all (20)");
        assert_eq!(approve_all_label(5, 20), "Approve all (5)");
    }

    #[test]
    fn unrecognised_members_sort_first_by_zone_and_key_never_by_name() {
        let pk = |c: char| c.to_string().repeat(64);
        let roster = HashMap::from([
            (pk('1'), named("Aaron", &["family"])),
            (pk('2'), (None, vec!["family".to_string()])),
            // Only format characters: as good as no name.
            (pk('3'), named("\u{200B}\u{202E}", &["family"])),
            (pk('4'), named("Dup", &["family"])),
            (pk('5'), named("dup\u{200D}", &["family"])),
            (pk('6'), named("Beth", &["family"])),
        ]);
        let t = |z: &str, c: char| (z.to_string(), pk(c));
        let targets = vec![
            t("zone3", '6'),
            t("zone3", '1'),
            t("zone2", '1'),
            t("zone3", '5'),
            t("zone3", '9'),
            t("zone3", '4'),
            t("zone3", '3'),
            t("zone3", '2'),
        ];
        assert_eq!(
            approve_all_order(&targets, &roster),
            vec![
                t("zone3", '2'),
                t("zone3", '3'),
                t("zone3", '4'),
                t("zone3", '5'),
                t("zone3", '9'),
                t("zone2", '1'),
                t("zone3", '1'),
                t("zone3", '6'),
            ]
        );
    }

    #[test]
    fn the_dialog_shows_both_ends_of_each_key_and_never_a_malformed_one() {
        let pk = format!("{}{}", "ab".repeat(4), "0".repeat(48)) + "cdcdcdcd";
        assert_eq!(key_label(&pk), "abababab…cdcdcdcd");
        assert_eq!(key_label(&pk.to_ascii_uppercase()), "abababab…cdcdcdcd");
        assert_eq!(key_label("abc"), "(malformed key)");
        assert_eq!(key_label(&"\u{202E}".repeat(32)), "(malformed key)");
        assert_eq!(key_label(&"g".repeat(64)), "(malformed key)");
    }

    #[test]
    fn names_and_cohorts_lose_format_characters() {
        assert_eq!(
            one_line_name("Ali\u{202E}ce\u{2066}\u{200B}\u{FEFF}\u{2060}\u{200F}"),
            "Alice"
        );
        assert_eq!(one_line_name("a\u{202A}b\u{2069}c\u{200E}"), "abc");
        let pk = |c: char| c.to_string().repeat(64);
        let roster = HashMap::from([(pk('b'), named("Eve\u{202E}lyn", &["fam\u{200D}ily"]))]);
        let text = approve_all_batch(&[("zone3".to_string(), pk('b'))], &roster, 20).text;
        assert!(
            text.contains("Evelyn (bbbbbbbb…bbbbbbbb) · family"),
            "{text}"
        );
    }

    #[test]
    fn pending_members_sharing_a_display_name_are_both_marked() {
        let pk = |c: char| c.to_string().repeat(64);
        let roster = HashMap::from([
            (pk('a'), named("Alice", &["family"])),
            (pk('b'), named("alice\u{200B}", &["family"])),
            (pk('c'), named("Bob", &["family"])),
            (pk('d'), named("\u{FEFF}", &["family"])),
            (pk('e'), (Some(String::new()), vec!["family".to_string()])),
        ]);
        let t = |z: &str, c: char| (z.to_string(), pk(c));
        let targets = vec![
            t("zone3", 'a'),
            t("zone3", 'b'),
            // One member pending in two zones is not a duplicate.
            t("zone2", 'c'),
            t("zone3", 'c'),
            t("zone3", 'd'),
            t("zone3", 'e'),
        ];
        let text = approve_all_batch(&targets, &roster, 20).text;
        assert_eq!(text.matches("[duplicate name]").count(), 2, "{text}");
        for line in text.lines() {
            if line.contains("aaaaaaaa…") || line.contains("bbbbbbbb…") {
                assert!(line.contains("[duplicate name]"), "{line}");
            }
        }
    }

    #[test]
    fn members_a_card_held_back_are_listed_once() {
        let t = |z: &str, c: char| (z.to_string(), c.to_string().repeat(64));
        let plan = TabPlan {
            grants: Vec::new(),
            pending: vec![t("zone3", 'c'), t("zone3", 'f')],
            unverified: vec![t("zone2", 'g')],
        };
        let mut held = Held::default();
        held.add(&plan);
        held.add(&plan);
        assert_eq!(held.pending.len(), 2, "no duplicates");
        let mut review = PendingReview {
            pending: vec![t("zone3", 'c')],
            ..PendingReview::default()
        };
        held.merge_into(&mut review);
        assert_eq!(review.pending, vec![t("zone3", 'c'), t("zone3", 'f')]);
        assert_eq!(review.unverified, vec![t("zone2", 'g')]);
    }

    #[test]
    fn creating_a_key_asks_only_when_someone_is_held() {
        assert_eq!(new_key_confirmation(false, 1, 5, 0, 0, 0), Ok(None));
        let ask = new_key_confirmation(false, 1, 0, 5, 0, 0)
            .expect("not refused")
            .expect("held members");
        assert!(ask.contains("Create key epoch 1?"), "{ask}");
        assert!(ask.contains("5 member(s) are held"), "{ask}");
    }
}
