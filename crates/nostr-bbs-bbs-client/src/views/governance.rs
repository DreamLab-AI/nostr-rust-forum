//! Full Agent Governance Control Plane (`31400–31405`).
//!
//! Powered by `PanelRegistry`, `CaseProjectionStore`, `ReceiptStore`, and
//! `utils::governance_view` from `nostr-bbs-client-core`:
//! - Pending Cases & Decided Archive tabs
//! - Relay-authoritative `effective_tier` + calibration sample flag (ADR-2011)
//! - High/Critical rationale enforcement (`MIN_RATIONALE_LEN`)
//! - Approve / Reject / Promote / Demote (ADR-2013) / Delegate / Amend / Supersede
//! - Durable execution receipt stage ladder (ADR-2010)
//! - Live panel definitions & state snapshots (`31400`, `31401`, `31404`)

use std::collections::HashMap;
use std::rc::Rc;

use leptos::prelude::*;
use nostr_bbs_client_core::auth::use_auth;
use nostr_bbs_client_core::relay::RelayConnection;
use nostr_bbs_client_core::stores::case_projection::{
    effective_tier_in, is_calibration_sample_in, use_case_projection_store, CASES_NOT_READ,
};
use nostr_bbs_client_core::stores::kanban_cases::{
    decision_tags, is_kanban_case, may_sign, KanbanCases, KANBAN_CASE_TITLE,
};
use nostr_bbs_client_core::stores::panel_registry::{
    chain_steps, resolve_panel_for, use_panel_registry, ActionEntry, DecisionView,
};
use nostr_bbs_client_core::stores::receipts::use_receipt_store;
use nostr_bbs_client_core::stores::zone_access::use_zone_access;
use nostr_bbs_client_core::toast::{use_toasts, ToastVariant};
use nostr_bbs_client_core::utils::governance_view::{
    decision_content, decision_controls, is_decidable_by, normalise_delegate_pubkey, pretty_fields,
    rationale_remaining, rationale_required, rationale_satisfied, safe_context_url, CaseBoundary,
    DecisionControls, REJECT_ONLY_NOTE,
};
use nostr_bbs_client_core::utils::untrusted_text::{case_body, updates_notice};
use nostr_bbs_core::event::UnsignedEvent;
use nostr_bbs_core::governance::{
    broker::DecisionOutcome, canonical_json_string, RiskTier, KIND_ACTION_RESPONSE,
};

use crate::components::{AuthorChip, EmptyCard};

fn tier_badge_class(tier: RiskTier) -> &'static str {
    match tier {
        RiskTier::Low => "bbs-badge bbs-badge-ok",
        RiskTier::Medium => "bbs-badge bbs-badge-info",
        RiskTier::High => "bbs-badge bbs-badge-warn",
        RiskTier::Critical => "bbs-badge bbs-badge-danger",
    }
}

/// What a listed request says: its title, between it and `signer` the page's
/// `badges`, then a kanban request's body or any other's fields and link. The
/// words of a kanban request are in its body only.
fn request_view(
    act: &ActionEntry,
    badges: impl IntoView,
    signer: impl IntoView,
    kanban: Option<impl IntoView>,
) -> impl IntoView {
    let is_kanban = is_kanban_case(act);
    let title = if is_kanban {
        KANBAN_CASE_TITLE.to_string()
    } else {
        act.reasoning
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| act.d_tag.clone())
    };
    let fields = (!is_kanban)
        .then(|| pretty_fields(&act.fields))
        .filter(|f| !f.is_empty());
    let link = act
        .context_url
        .as_deref()
        .filter(|_| !is_kanban)
        .and_then(safe_context_url);
    view! {
        <div class="tui-row-between">
            <div class="tui-row">
                <strong>{title}</strong>
                {badges}
            </div>
            {signer}
        </div>
        {kanban}
        {fields.map(|fields| view! {
            <pre style="margin:0;padding:0.5rem;background:var(--bg-input);border:1px solid var(--border);overflow-x:auto;font-size:0.8rem">
                {fields}
            </pre>
        })}
        {link.map(|u| view! {
            <a href=u target="_blank" rel="noopener" style="font-size:0.82rem">"Open context ↗"</a>
        })}
    }
}

/// One listed case, from everything the page has received.
#[derive(Debug, Clone, PartialEq)]
struct CaseView {
    act: ActionEntry,
    boundary: CaseBoundary,
    chain: Vec<DecisionView>,
    controls: DecisionControls,
    /// Whether the decision controls are shown.
    decidable: bool,
}

/// What a card on the page is of: one request as signed. A newer version of the
/// request is another card, because what was typed was about the one shown.
type CaseId = (String, String, String);

impl CaseView {
    fn id(&self) -> CaseId {
        let act = &self.act;
        (
            act.agent_pubkey.clone(),
            act.d_tag.clone(),
            act.event_id.clone(),
        )
    }
}

/// What is being typed in the cards of the page, by request as signed. It
/// outlives the card, which goes with its tab and when its case leaves the list.
#[derive(Clone, Copy)]
struct Typed(StoredValue<HashMap<CaseId, Words>>);

/// The rationale and the delegate typed for one request.
#[derive(Debug, Clone, Default, PartialEq)]
struct Words {
    rationale: String,
    delegate: String,
}

impl Typed {
    fn new() -> Self {
        Self(StoredValue::new(HashMap::new()))
    }

    fn of(self, id: &CaseId) -> Words {
        self.0
            .try_with_value(|all| all.get(id).cloned())
            .flatten()
            .unwrap_or_default()
    }

    fn holds(self, id: &CaseId) -> bool {
        self.0.with_value(|all| all.contains_key(id))
    }

    fn keep(self, id: &CaseId, words: Words) {
        let blank = words.rationale.trim().is_empty() && words.delegate.trim().is_empty();
        self.0.try_update_value(|all| {
            if blank {
                all.remove(id);
            } else {
                all.insert(id.clone(), words);
            }
        });
    }
}

/// Whether the pending tab lists a case. Low-tier cases are hidden unless
/// asked for, except a calibration sample and one that is being written about.
fn listed_pending(boundary: &CaseBoundary, show_low: bool, writing: bool) -> bool {
    boundary.effective != RiskTier::Low || show_low || boundary.calibration_sample || writing
}

/// The case `first` was, as it is now. A case that has left the list is what it
/// was last, for as long as its card takes to go.
fn followed(cases: Memo<Vec<CaseView>>, first: CaseView) -> Memo<CaseView> {
    let id = first.id();
    Memo::new(move |last: Option<&CaseView>| {
        cases
            .with(|all| all.iter().find(|c| c.id() == id).cloned())
            .unwrap_or_else(|| last.unwrap_or(&first).clone())
    })
}

/// Governance Control Plane view (`#/agents`).
#[component]
pub fn AgentsView() -> impl IntoView {
    let registry = use_panel_registry();
    let projections = use_case_projection_store();
    let receipts = use_receipt_store();
    let zone_access = use_zone_access();
    let auth = use_auth();
    let relay = expect_context::<RelayConnection>();

    // The cards behind kanban requests, for this page's life.
    let kanban = KanbanCases::for_page(&relay);

    let active_tab = RwSignal::new("pending"); // "pending" | "archive" | "panels"
    let show_low_tier = RwSignal::new(false);
    let typed = Typed::new();

    // Load relay-authoritative case projections once signed in.
    Effect::new(move |_| {
        if auth.is_authenticated().get() && projections.needs_load() {
            if let Some(signer) = auth.get_signer() {
                #[cfg(target_arch = "wasm32")]
                projections.load(signer);
                #[cfg(not(target_arch = "wasm32"))]
                let _ = signer;
            }
        }
    });

    // Each card is made once and follows its case from there. What arrives for one
    // case, or for another, does not touch what is being typed.
    let cases = Memo::new(move |_| -> Vec<CaseView> {
        let tab = active_tab.get();
        if tab == "panels" {
            return Vec::new();
        }
        let st = registry.state.read();
        let proj = projections.state.read();
        let is_admin = zone_access.is_admin.get();
        let viewer_pk = auth.pubkey().get();
        let low_ok = show_low_tier.get();

        st.actions
            .iter()
            .filter_map(|act| {
                let panel = resolve_panel_for(&st.panels, &act.tags, &act.agent_pubkey);
                let panel_ctx = panel.map(|p| p.context());
                let calib = is_calibration_sample_in(&proj, &act.agent_pubkey, &act.d_tag);
                let relay_tier = effective_tier_in(&proj, &act.agent_pubkey, &act.d_tag);
                let boundary = act
                    .boundary(panel_ctx.as_ref(), calib)
                    .with_relay_tier(relay_tier);
                let chain = registry.case_chain(&act.d_tag, &act.event_id);
                let steps = chain_steps(&chain);
                let decided = !steps.is_empty()
                    && nostr_bbs_client_core::utils::governance_view::chain_is_decided(&steps);

                if tab == "pending" && decided {
                    return None;
                }
                if tab == "archive" && !decided {
                    return None;
                }
                let controls =
                    decision_controls(&act.tags, &act.fields, panel.map(|p| p.d_tag.as_str()));
                let decidable = is_decidable_by(&steps, viewer_pk.as_deref(), is_admin);
                let case = CaseView {
                    act: act.clone(),
                    boundary,
                    chain,
                    controls,
                    decidable: tab == "pending" && decidable,
                };
                let writing = typed.holds(&case.id());
                (tab == "archive" || listed_pending(&case.boundary, low_ok, writing))
                    .then_some(case)
            })
            .collect()
    });

    // Only the open tab's cards are held.
    Effect::new(move |_| {
        let listed: Vec<ActionEntry> =
            cases.with(|all| all.iter().map(|c| c.act.clone()).collect());
        kanban.want(&relay, &listed);
    });

    view! {
        <div class="tui-container">
            <div class="tui-page-head">
                <div>
                    <h1 class="tui-page-title">"◈ Agents & Governance Control Plane"</h1>
                    <p class="tui-page-sub">
                        "Human-in-the-loop review over signed 31400–31405 panels, task-property risk tiers, and execution receipts."
                    </p>
                </div>
                <div class="tui-actions">
                    <label class="tui-row" style="font-size:0.82rem;cursor:pointer">
                        <input
                            type="checkbox"
                            prop:checked=move || show_low_tier.get()
                            on:change=move |ev| show_low_tier.set(event_target_checked(&ev))
                        />
                        <span>"Show low-tier"</span>
                    </label>
                </div>
            </div>

            <div class="tui-tabs">
                <button
                    type="button"
                    class="tui-tab"
                    class:active=move || active_tab.get() == "pending"
                    on:click=move |_| active_tab.set("pending")
                >"Pending Cases"</button>
                <button
                    type="button"
                    class="tui-tab"
                    class:active=move || active_tab.get() == "archive"
                    on:click=move |_| active_tab.set("archive")
                >"Decided Archive"</button>
                <button
                    type="button"
                    class="tui-tab"
                    class:active=move || active_tab.get() == "panels"
                    on:click=move |_| active_tab.set("panels")
                >"Registered Panels"</button>
            </div>

            <Show when=move || projections.state.read().failed || receipts.state.read().failed>
                <div class="tui-card tui-row" role="status">
                    <span>{CASES_NOT_READ}</span>
                    <button
                        type="button"
                        class="bbs-btn bbs-btn-sm"
                        on:click=move |_| {
                            projections.retry();
                            receipts.retry();
                        }
                    >"[ Try again ]"</button>
                </div>
            </Show>
            {updates_notice(kanban)}

            {move || {
                if active_tab.get() != "panels" {
                    return ().into_any();
                }
                let st = registry.state.get();
                if st.panels.is_empty() {
                    return view! {
                        <EmptyCard
                            title="No live panels registered"
                            body="Agent control panels (kind 31400) appear here automatically as registered agents publish their schemas to the relay."
                        />
                    }.into_any();
                }
                let mut panels: Vec<_> = st.panels.values().cloned().collect();
                panels.sort_by(|a, b| a.definition.title.cmp(&b.definition.title));
                view! {
                    <div class="tui-stack">
                        {panels.into_iter().map(|entry| {
                            let addr = entry.address();
                            let snap = st.panel_states.get(&addr).cloned();
                            view! {
                                <div class="tui-card tui-card-accent tui-stack">
                                    <div class="tui-row-between">
                                        <strong>{entry.definition.title.clone()}</strong>
                                        <AuthorChip pubkey=entry.agent_pubkey.clone() />
                                    </div>
                                    <p class="tui-muted">{entry.definition.description.clone()}</p>
                                    <div class="tui-row">
                                        <span class="bbs-badge">{format!("{:?}", entry.definition.schema)}</span>
                                        <span class="bbs-badge">{format!("d: {}", entry.d_tag)}</span>
                                        <span class="bbs-badge">{format!("↻ {}s", entry.definition.refresh_secs)}</span>
                                    </div>
                                    {snap.map(|val| view! {
                                        <pre class="bbs-md" style="margin:0;overflow-x:auto;font-size:0.8rem">
                                            {pretty_fields(&val)}
                                        </pre>
                                    })}
                                </div>
                            }
                        }).collect_view()}
                    </div>
                }.into_any()
            }}

            {move || {
                let what = match active_tab.get() {
                    "pending" => "No pending agent action requests match the current filter.",
                    "archive" => "No decided governance cases archived yet.",
                    _ => return None,
                };
                cases.with(Vec::is_empty).then(|| view! { <EmptyCard title="All clear" body=what /> })
            }}
            <div class="tui-stack">
                <For each=move || cases.get() key=CaseView::id let:first>
                    <CaseCard case=followed(cases, first) kanban=kanban typed=typed />
                </For>
            </div>
        </div>
    }
}

/// One case: what is asked, what was decided, and the controls to decide it.
/// Made once for a request ([`CaseId`]): only what reads a part of `case` that
/// changed is drawn again.
#[component]
fn CaseCard(case: Memo<CaseView>, kanban: KanbanCases, typed: Typed) -> impl IntoView {
    let receipts = use_receipt_store();
    let auth = use_auth();
    let relay = expect_context::<RelayConnection>();
    let toasts = use_toasts();
    let act = case.with_untracked(|c| c.act.clone());
    let d_tag = act.d_tag.clone();
    let agent_pk = act.agent_pubkey.clone();
    let chain = Memo::new(move |_| case.with(|c| c.chain.clone()));
    let controls = Memo::new(move |_| case.with(|c| c.controls.clone()));
    let decidable = Memo::new(move |_| case.with(|c| c.decidable));
    let effective = Memo::new(move |_| case.with(|c| c.boundary.effective));
    let calibration = Memo::new(move |_| case.with(|c| c.boundary.calibration_sample));
    let needs_why = move || rationale_required(effective.get());
    let id = StoredValue::new(case.with_untracked(CaseView::id));
    let before = id.with_value(|id| typed.of(id));
    let show_delegate = RwSignal::new(!before.delegate.is_empty());
    let rationale = RwSignal::new(before.rationale);
    let delegate_input = RwSignal::new(before.delegate);
    let keep = move || {
        let words = Words {
            rationale: rationale.get_untracked(),
            delegate: delegate_input.get_untracked(),
        };
        id.with_value(|id| typed.keep(id, words));
    };
    let submitting = RwSignal::new(false);

    // Load execution receipts for this case on demand
    let receipt_of = d_tag.clone();
    let stage = Memo::new(move |_| {
        let receipts = receipts.case(&receipt_of)?;
        let first = receipts.by_decision.values().next();
        first.map(|r| r.stage.label())
    });
    Effect::new(move |_| {
        if receipts.needs_load(&d_tag) {
            if let Some(signer) = auth.get_signer() {
                #[cfg(target_arch = "wasm32")]
                receipts.load_case(&d_tag, signer);
                #[cfg(not(target_arch = "wasm32"))]
                let _ = signer;
            }
        }
    });

    let submit_decision = {
        let agent_pk = agent_pk.clone();
        let relay = relay.clone();
        let asked = act.clone();
        move |outcome: DecisionOutcome| {
            if !may_sign(&asked, &untrack(|| kanban.card(&asked)), &outcome) {
                toasts.show(
                    "This request cannot be approved as it stands",
                    ToastVariant::Error,
                );
                return;
            }
            let why = rationale.get_untracked();
            let effective = effective.get_untracked();
            if !rationale_satisfied(effective, &why) {
                let rem = rationale_remaining(effective, &why);
                toasts.show(
                    format!("High/Critical decisions require rationale ({rem} more chars)"),
                    ToastVariant::Warning,
                );
                return;
            }
            let Some(signer) = auth.get_signer() else {
                toasts.show("Sign in first to sign a decision", ToastVariant::Warning);
                return;
            };
            let content = canonical_json_string(
                &serde_json::from_str::<serde_json::Value>(&decision_content(&outcome, &why))
                    .unwrap_or_else(|_| serde_json::json!({ "reasoning": why })),
            );
            let mut tags = decision_tags(&asked);
            tags.push(vec!["p".into(), agent_pk.clone()]);
            let unsigned = UnsignedEvent {
                pubkey: signer.public_key().to_string(),
                created_at: (js_sys::Date::now() / 1000.0) as u64,
                kind: KIND_ACTION_RESPONSE,
                tags,
                content,
            };
            submitting.set(true);
            let relay = relay.clone();
            let id = id.get_value();
            let sent = typed.of(&id);
            wasm_bindgen_futures::spawn_local(async move {
                match signer.sign_event(unsigned).await {
                    Ok(signed) => {
                        let cb = Rc::new(move |ok: bool, msg: String| {
                            if ok {
                                toasts
                                    .show("Signed 31403 decision accepted", ToastVariant::Success);
                                // Sent. What was typed since is not.
                                if typed.of(&id) == sent {
                                    typed.keep(&id, Words::default());
                                    let _ = rationale.try_set(String::new());
                                    let _ = delegate_input.try_set(String::new());
                                }
                            } else {
                                toasts.show(
                                    format!("Relay rejected decision: {msg}"),
                                    ToastVariant::Error,
                                );
                            }
                        });
                        let _ = relay.publish_with_ack(&signed, Some(cb));
                    }
                    Err(e) => toasts.show(format!("Sign error: {e}"), ToastVariant::Error),
                }
                let _ = submitting.try_set(false);
            });
        }
    };
    let submit = Callback::new(submit_decision);

    // A kanban request is shown by its card; its own words come after, marked as
    // the requester's.
    let is_kanban = is_kanban_case(&act);
    let asked = act.clone();
    let may_approve =
        Memo::new(move |_| may_sign(&asked, &kanban.card(&asked), &DecisionOutcome::Approve));
    let kanban_view = is_kanban.then(|| case_body(kanban, &act).into_any());
    let badges = view! {
        <span class=move || tier_badge_class(effective.get())>
            {move || format!("{:?}", effective.get())}
        </span>
        {move || calibration.get().then(|| view! {
            <span class="bbs-badge bbs-badge-info">"CALIBRATION"</span>
        })}
    };
    let signer = view! { <AuthorChip pubkey=act.agent_pubkey.clone() /> };

    view! {
        <div class="tui-card tui-card-accent tui-stack">
            {request_view(&act, badges, signer, kanban_view).into_any()}

            // Decision chain history
            {move || Some(chain.get()).filter(|c| !c.is_empty()).map(|chain| view! {
                <div class="tui-stack" style="font-size:0.82rem;border-top:1px dashed var(--border);padding-top:0.4rem">
                    {chain.into_iter().map(|dv| view! {
                        <div class="tui-row-between">
                            <div class="tui-row">
                                <span class=if dv.effective { "bbs-badge bbs-badge-ok" } else { "bbs-badge" }>
                                    {dv.entry.action.clone()}
                                </span>
                                <AuthorChip pubkey=dv.entry.signer_pubkey.clone() />
                                {dv.superseded.then(|| view! { <span class="tui-muted">"(superseded)"</span> })}
                            </div>
                            <span class="tui-muted">{dv.entry.reason.clone()}</span>
                        </div>
                    }).collect_view()}
                </div>
            })}

            // Receipt ladder (ADR-2010)
            {move || stage.get().map(|stage_lbl| view! {
                <div class="tui-row" style="font-size:0.78rem">
                    <span class="tui-muted">"Receipt:"</span>
                    <span class="bbs-badge bbs-badge-info">{stage_lbl}</span>
                </div>
            })}

            // Decision controls
            <Show when=move || decidable.get()>
                <div class="tui-stack" style="border-top:1px solid var(--border);padding-top:0.55rem">
                    <input
                        class="bbs-input"
                        type="text"
                        placeholder=move || if needs_why() {
                            "Rationale required (min 20 chars for High/Critical)…"
                        } else {
                            "Optional decision rationale…"
                        }
                        prop:value=move || rationale.get()
                        on:input=move |ev| {
                            rationale.set(event_target_value(&ev));
                            keep();
                        }
                    />
                    <div class="tui-row">
                        {move || match controls.get() {
                            asked @ DecisionControls::Ontology { .. } => {
                                let adopt = asked.ontology().map(|(_, outcome)| outcome);
                                let label = match &adopt {
                                    Some(DecisionOutcome::Demote { .. }) => "▼ Demote",
                                    _ => "▶ Promote",
                                };
                                view! {
                                    <button
                                        type="button"
                                        class="bbs-btn bbs-btn-primary bbs-btn-sm"
                                        disabled=move || submitting.get()
                                        on:click=move |_| {
                                            if let Some(outcome) = adopt.clone() {
                                                submit.run(outcome)
                                            }
                                        }
                                    >{label}</button>
                                    <button
                                        type="button"
                                        class="bbs-btn bbs-btn-sm"
                                        disabled=move || submitting.get()
                                        on:click=move |_| submit.run(DecisionOutcome::Reject)
                                    >"✗ Reject"</button>
                                }.into_any()
                            }
                            DecisionControls::RejectOnly => view! {
                                <span class="bbs-muted">{REJECT_ONLY_NOTE}</span>
                                <button
                                    type="button"
                                    class="bbs-btn bbs-btn-danger bbs-btn-sm"
                                    disabled=move || submitting.get()
                                    on:click=move |_| submit.run(DecisionOutcome::Reject)
                                >"✗ Reject"</button>
                            }.into_any(),
                            DecisionControls::ApproveReject => view! {
                                <button
                                    type="button"
                                    class="bbs-btn bbs-btn-primary bbs-btn-sm"
                                    disabled=move || submitting.get() || !may_approve.get()
                                    on:click=move |_| submit.run(DecisionOutcome::Approve)
                                >"▶ Approve"</button>
                                <button
                                    type="button"
                                    class="bbs-btn bbs-btn-danger bbs-btn-sm"
                                    disabled=move || submitting.get()
                                    on:click=move |_| submit.run(DecisionOutcome::Reject)
                                >"✗ Reject"</button>
                                {(!is_kanban).then(|| view! {
                                <button
                                    type="button"
                                    class="bbs-btn bbs-btn-sm"
                                    on:click=move |_| show_delegate.update(|v| *v = !*v)
                                >"↳ Delegate"</button>
                                })}
                            }.into_any(),
                        }}
                    </div>
                    <Show when=move || show_delegate.get() fallback=|| ()>
                        <div class="tui-row">
                            <input
                                class="bbs-input"
                                type="text"
                                placeholder="Delegate pubkey (npub1… or 64-char hex)"
                                prop:value=move || delegate_input.get()
                                on:input=move |ev| {
                                    delegate_input.set(event_target_value(&ev));
                                    keep();
                                }
                            />
                            <button
                                type="button"
                                class="bbs-btn bbs-btn-sm"
                                on:click=move |_| {
                                    let raw = delegate_input.get_untracked();
                                    match normalise_delegate_pubkey(&raw) {
                                        Some(pk) => {
                                            submit.run(DecisionOutcome::Delegate {
                                                delegate_to: pk,
                                            });
                                            show_delegate.set(false);
                                        }
                                        None => toasts.show("Enter a valid npub or 64-char hex pubkey", ToastVariant::Error),
                                    }
                                }
                            >"Send Delegation"</button>
                        </div>
                    </Show>
                </div>
            </Show>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr_bbs_client_core::stores::kanban_cases::REQUESTER_TEXT_LABEL;

    /// A request that says something of its own in every place a request can.
    fn wordy(d: &str) -> ActionEntry {
        ActionEntry {
            d_tag: d.into(),
            agent_pubkey: "bb".into(),
            fields: serde_json::json!({ "title": "Field words" }),
            reasoning: Some("Own words".into()),
            priority: String::new(),
            created_at: 1,
            event_id: "r1".into(),
            confidence: None,
            risk_tier: None,
            context_url: Some("https://example.org/own-link".into()),
            tags: vec![
                vec!["d".into(), d.into()],
                vec!["title".into(), "Tag words".into()],
            ],
        }
    }

    fn rendered(act: &ActionEntry) -> String {
        let kanban = is_kanban_case(act).then(|| case_body(KanbanCases::new(), act));
        request_view(act, "[badges]", "[signer]", kanban).to_html()
    }

    /// A kanban request's card says nothing in the request's words but what is
    /// under their label; the title, the link and the fields are left out.
    #[test]
    fn a_kanban_requests_words_are_only_under_their_label() {
        Owner::new().with(|| {
            let html = rendered(&wordy("kanban-approval:1"));
            let at = |text: &str| {
                assert_eq!(html.matches(text).count(), 1, "{text}: {html}");
                html.find(text).unwrap()
            };
            let title = format!("<strong>{KANBAN_CASE_TITLE}</strong>");
            let order = [
                at(&title),
                at("[badges]"),
                at("[signer]"),
                at("not about a card on this board"),
                at(&format!("<strong>{REQUESTER_TEXT_LABEL}</strong>")),
                at("Own words"),
            ];
            assert!(order.is_sorted(), "{order:?}: {html}");
            for other in ["Tag words", "Field words", "own-link", "<a "] {
                assert!(!html.contains(other), "{other}: {html}");
            }

            // Any other request is shown as it is written.
            let html = rendered(&wordy("vc-elev-1"));
            for own in ["Own words", "Field words", "own-link"] {
                assert!(html.contains(own), "{own}: {html}");
            }
            assert!(!html.contains(REQUESTER_TEXT_LABEL), "{html}");
        });
    }

    fn case(d: &str) -> CaseView {
        let act = wordy(d);
        CaseView {
            boundary: act.boundary(None, false),
            act,
            chain: Vec::new(),
            controls: DecisionControls::ApproveReject,
            decidable: true,
        }
    }

    /// Whatever is learnt of a request, its card is the same one, and what was
    /// typed in it stays. Another version of the request is another card.
    #[test]
    fn a_card_is_made_anew_only_for_another_request() {
        let first = case("a");
        let mut now = first.clone();
        now.boundary = now.boundary.with_relay_tier(Some("critical"));
        now.controls = DecisionControls::RejectOnly;
        now.decidable = false;
        assert_ne!(now, first);
        assert_eq!(now.id(), first.id());
        let others: [fn(&mut ActionEntry); 3] = [
            |act| act.event_id = "r2".into(),
            |act| act.d_tag = "b".into(),
            |act| act.agent_pubkey = "cc".into(),
        ];
        for change in others {
            let mut other = first.clone();
            change(&mut other.act);
            assert_ne!(other.id(), first.id());
        }
    }

    #[test]
    fn a_card_follows_its_case_and_only_its_case() {
        Owner::new().with(|| {
            let all = RwSignal::new(vec![case("a"), case("b")]);
            let cases = Memo::new(move |_| all.get());
            let b = followed(cases, case("b"));
            assert_eq!(b.get_untracked(), case("b"));

            let mut decided = case("b");
            decided.decidable = false;
            all.set(vec![case("c"), decided.clone(), case("a")]);
            assert_eq!(b.get_untracked(), decided);
            // Gone from the list, it is what it was last.
            all.set(vec![case("a")]);
            assert_eq!(b.get_untracked(), decided);
        });
    }

    /// A risk level or another tab takes a card away, never what is typed in it.
    #[test]
    fn what_is_typed_stays_with_its_request_and_keeps_it_listed() {
        Owner::new().with(|| {
            let (typed, one, two) = (Typed::new(), case("a").id(), case("b").id());
            let words = |rationale: &str, delegate: &str| Words {
                rationale: rationale.into(),
                delegate: delegate.into(),
            };
            for typing in [words("because", ""), words("", "npub1"), words("b", "n")] {
                typed.keep(&one, typing.clone());
                assert_eq!((typed.of(&one), typed.holds(&one)), (typing, true));
                assert_eq!((typed.of(&two), typed.holds(&two)), (words("", ""), false));
            }
            typed.keep(&one, words(" ", ""));
            assert!(!typed.holds(&one), "nothing is typed");

            let at = |tier| case("a").boundary.with_relay_tier(Some(tier));
            assert!(!listed_pending(&at("low"), false, false));
            assert!(listed_pending(&at("low"), true, false));
            assert!(listed_pending(&at("low"), false, true));
            assert!(listed_pending(&at("medium"), false, false));
            let mut sample = at("low");
            sample.calibration_sample = true;
            assert!(listed_pending(&sample, false, false));
        });
    }

    /// The page needs a browser: hold that the list makes a card once for each
    /// request, and that a card starts from what was typed for that request.
    #[test]
    fn what_is_typed_belongs_to_a_card_made_once() {
        let page = include_str!("governance.rs");
        let page = &page[..page.find("#[cfg(test)]").unwrap()];
        let list = "<For each=move || cases.get() key=CaseView::id let:first>";
        assert_eq!(page.matches(list).count(), 1);
        let (list, card) = page.split_once("fn CaseCard(").unwrap();
        let card = card.split_whitespace().collect::<Vec<_>>().join(" ");
        for (field, kept) in [("rationale", "rationale"), ("delegate_input", "delegate")] {
            let made = format!("let {field} = RwSignal::new(before.{kept});");
            assert!(!list.contains(&made) && card.contains(&made), "{field}");
            let input = format!("{field}.set(event_target_value(&ev)); keep();");
            assert!(card.contains(&input), "{field}");
        }
        assert!(list.contains("let writing = typed.holds(&case.id());"));
        // The card reads its receipts and its case in parts, never whole.
        assert!(!card.contains("case.get()") && !card.contains("receipts.state"));
    }

    /// The page needs a browser: hold that a kanban request is shown by its card,
    /// and approved only when that may be.
    #[test]
    fn a_kanban_request_is_approved_only_as_shown() {
        let page = include_str!("governance.rs");
        let page = &page[..page.find("#[cfg(test)]").unwrap()];
        let page = page.split_whitespace().collect::<Vec<_>>().join(" ");
        for lines in [
            r"let mut tags = decision_tags(&asked);",
            r"may_sign(&asked, &kanban.card(&asked), &DecisionOutcome::Approve)",
            r"move |outcome: DecisionOutcome| { if !may_sign(&asked, &untrack(|| kanban.card(&asked)), &outcome) {",
            r#"{(!is_kanban).then(|| view! { <button type="button" class="bbs-btn bbs-btn-sm" on:click=move |_| show_delegate"#,
            r"disabled=move || submitting.get() || !may_approve.get()",
            r"{request_view(&act, badges, signer, kanban_view).into_any()}",
            r"kanban.want(&relay, &listed);",
            r"{updates_notice(kanban)}",
        ] {
            assert!(page.contains(lines), "{lines}");
        }
    }
}
