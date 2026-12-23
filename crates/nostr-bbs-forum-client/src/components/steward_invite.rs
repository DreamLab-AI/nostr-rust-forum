//! Inviting a forum member to private storage, for a forum administrator
//! whose key the Stratum node lists as a steward (ADR-2045).
//!
//! Renders nothing unless a node is configured, a signer is present and the
//! node confirms this key is a steward (a signed probe that issues nothing).
//! The invitation is issued by the node, bound to the member's key, and
//! delivered as a forum link (`#stratum-join=`) by the existing encrypted DM
//! path or copied by hand. All decisions are in
//! `nostr_bbs_client_core::stratum::steward`.

use std::rc::Rc;

use leptos::prelude::*;
use leptos::task::spawn_local;
use nostr_bbs_core::signer::Signer;

use crate::auth::use_auth;
use crate::components::member_picker::{MemberName, MemberPicker};
use crate::dm::{provide_dm_store, use_dm_store, DMStore};
use crate::relay::RelayConnection;
use crate::stratum::admission::{check_notice, member_did};
use crate::stratum::steward::{
    check_issued, forum_join_link, invitation_message, issue_body, issue_refusal,
    keep_operation_after, operation_id_for, probe_body, probe_outcome, steward_url, Issued,
    StewardStatus,
};
use crate::stratum::{
    configured_node, fetch_notice, signed_fetch, Budget, OperationId, StratumNode, StratumRequest,
};

/// The forum's pod page, where the member's private storage card picks up
/// the invitation.
const POD_ROUTE: &str = "/pod";

fn now_secs() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

/// The absolute URL of the forum's pods page on this site.
fn pods_page() -> String {
    let origin = web_sys::window()
        .and_then(|w| w.location().origin().ok())
        .unwrap_or_default();
    format!("{origin}{}", crate::app::base_href(POD_ROUTE))
}

fn copy_text(text: &str) {
    if let Some(window) = web_sys::window() {
        let _ = window.navigator().clipboard().write_text(text);
    }
}

/// The issue panel's state.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Panel {
    Idle,
    Issuing,
    Issued {
        member: String,
        issued: Issued,
        link: String,
    },
    Refused(String),
}

/// The steward's invitation panel, for the admin Users tab.
#[component]
pub fn StewardInvitePanel() -> impl IntoView {
    let Some(node) = configured_node() else {
        return ().into_any();
    };
    let auth = use_auth();
    let node = StoredValue::new(node);
    let status = RwSignal::new(None::<StewardStatus>);
    let member = RwSignal::new(None::<String>);
    let panel = RwSignal::new(Panel::Idle);
    let dm_note = RwSignal::new(None::<String>);
    // One operation id per attempt at one member, reused for a retry.
    let attempt = RwSignal::new(None::<(String, OperationId)>);
    if use_context::<DMStore>().is_none() {
        provide_dm_store();
    }
    let dm = use_dm_store();
    let relay = StoredValue::new_local(use_context::<RelayConnection>());

    // The steward check runs once per mount, that is each time the admin
    // members list (Members, Active Users) is opened from another view; a
    // click on the view already showing changes nothing (`admin::select`).
    // The effect reads nothing it tracks (the signer is read untracked, the
    // node is a stored value), so a refusal, a 401 included, is never
    // retried in a loop.
    Effect::new(move |_| {
        let Some(signer) = untrack(|| auth.get_signer()) else {
            return;
        };
        let node = node.get_value();
        spawn_local(async move {
            let request = StratumRequest::PostJson { body: probe_body() };
            let result = signed_fetch(
                &node,
                signer.as_ref(),
                &steward_url(&node),
                &request,
                Budget::Quick,
            )
            .await;
            let found = probe_outcome(&result);
            if let StewardStatus::Trouble(why) = &found {
                web_sys::console::warn_1(&format!("[stratum] steward check: {why}").into());
            }
            status.set(Some(found));
        });
    });

    let issue = move |_| {
        let (Some(signer), Some(member_hex)) = (auth.get_signer(), member.get_untracked()) else {
            return;
        };
        let Some(subject) = member_did(&member_hex.to_ascii_lowercase()) else {
            panel.set(Panel::Refused(
                "That member's key is not a valid key.".into(),
            ));
            return;
        };
        let operation_id = match attempt.get_untracked() {
            Some((who, op)) if who == member_hex => op,
            _ => {
                let op = operation_id_for(&subject, now_secs());
                attempt.set(Some((member_hex.clone(), op.clone())));
                op
            }
        };
        let node = node.get_value();
        panel.set(Panel::Issuing);
        dm_note.set(None);
        spawn_local(async move {
            // Pin the node as the CLI does: its notice must name the
            // configured node and origin before anything is signed for it.
            let notice = match fetch_notice(&node).await {
                Ok(reply) if reply.is_success() => match check_notice(&reply.body, &node) {
                    Ok(notice) => notice,
                    Err(problem) => {
                        panel.set(Panel::Refused(problem.to_string()));
                        return;
                    }
                },
                Ok(reply) => {
                    panel.set(Panel::Refused(reply.refusal().describe()));
                    return;
                }
                Err(failure) => {
                    panel.set(Panel::Refused(failure.describe()));
                    return;
                }
            };
            let body = issue_body(&notice.node, &operation_id, &subject, None);
            let request = StratumRequest::PostJson { body };
            let result = send(&node, &signer, &request).await;
            // Kept whenever the node may have issued (a lost answer, 500,
            // 502, 504, most 503s, a 429), so trying again returns the same
            // invitation instead of a second one holding another slot.
            let keep = keep_operation_after(&result);
            if !keep {
                attempt.set(None);
            }
            let next = match result {
                Ok(reply) if reply.status == 201 || reply.is_success() => {
                    match check_issued(&reply.body, &node, &subject) {
                        Ok(issued) => {
                            attempt.set(None);
                            let link = forum_join_link(&pods_page(), &issued.invitation);
                            Panel::Issued {
                                member: member_hex,
                                issued,
                                link,
                            }
                        }
                        Err(problem) => Panel::Refused(problem.to_string()),
                    }
                }
                // With the operation id kept, the next click signs a new
                // event for it (fresh time and nonce in `signed_fetch`), so
                // identical bytes are never resent.
                Ok(reply) if keep && reply.status >= 500 => Panel::Refused(format!(
                    "{} Trying again returns the same invitation if one was issued.",
                    issue_refusal(&reply)
                )),
                Ok(reply) => Panel::Refused(issue_refusal(&reply)),
                Err(failure) => Panel::Refused(format!(
                    "{} Trying again returns the same invitation if one was issued.",
                    failure.describe()
                )),
            };
            panel.set(next);
        });
    };

    let send_dm = move |_| {
        let Panel::Issued {
            member,
            issued,
            link,
        } = panel.get_untracked()
        else {
            return;
        };
        let (Some(signer), Some(me)) = (auth.get_signer(), auth.pubkey().get_untracked()) else {
            return;
        };
        let text = invitation_message(&link, &issued, now_secs());
        let sent = relay.with_value(|relay| match relay {
            Some(relay) => dm.send_message(relay, &member, &text, signer, &me),
            None => Err("not connected to the relay".to_owned()),
        });
        dm_note.set(Some(match sent {
            Ok(()) => "Sent to the member by encrypted direct message.".to_owned(),
            Err(e) => format!("The direct message was not sent: {e}. Copy the link instead."),
        }));
    };

    view! {
        <Show when=move || status.get() == Some(StewardStatus::Steward)>
            <section
                data-section="stratum-steward"
                class="mt-6 bg-gray-800 border border-gray-700 rounded-lg p-4 text-sm"
            >
                <h3 class="font-semibold text-white mb-1">"Invite to private storage"</h3>
                <p class="text-xs text-gray-400 mb-3">
                    "Your key is a steward of this forum's storage node. An invitation works only for the chosen member's key."
                </p>
                <MemberPicker
                    exclude=Vec::new()
                    on_pick=Callback::new(move |pk: String| {
                        member.set(Some(pk));
                        panel.set(Panel::Idle);
                        dm_note.set(None);
                    })
                    placeholder="Find a member"
                />
                {move || member.get().map(|pk| view! {
                    <div class="mt-3 flex items-center justify-between gap-3">
                        <MemberName pubkey=pk />
                        <button
                            class="px-3 py-1 rounded bg-amber-500 text-gray-900 font-medium disabled:opacity-50"
                            disabled=move || panel.get() == Panel::Issuing
                            on:click=issue
                        >
                            {move || if panel.get() == Panel::Issuing { "Issuing\u{2026}" } else { "Issue invitation" }}
                        </button>
                    </div>
                })}
                {move || match panel.get() {
                    Panel::Idle | Panel::Issuing => ().into_any(),
                    Panel::Refused(text) => view! {
                        <p class="mt-3 text-xs text-amber-300" data-testid="stratum-steward-refused">{text}</p>
                    }.into_any(),
                    Panel::Issued { link, .. } => {
                        let to_copy = link.clone();
                        view! {
                            <div class="mt-3 space-y-2 text-xs">
                                <p class="text-gray-300">"Invitation issued. Deliver this link to the member:"</p>
                                <code class="block break-all bg-gray-900 border border-gray-700 rounded p-2 text-gray-200">{link}</code>
                                <div class="flex gap-3">
                                    <button class="underline" on:click=move |_| copy_text(&to_copy)>"Copy link"</button>
                                    <button class="underline" on:click=send_dm>"Send by direct message"</button>
                                </div>
                                {move || dm_note.get().map(|t| view! { <p class="text-gray-400">{t}</p> })}
                            </div>
                        }.into_any()
                    }
                }}
            </section>
        </Show>
    }
    .into_any()
}

async fn send(
    node: &StratumNode,
    signer: &Rc<dyn Signer>,
    request: &StratumRequest,
) -> Result<crate::stratum::Reply, crate::stratum::Failure> {
    signed_fetch(
        node,
        signer.as_ref(),
        &steward_url(node),
        request,
        Budget::Quick,
    )
    .await
}
