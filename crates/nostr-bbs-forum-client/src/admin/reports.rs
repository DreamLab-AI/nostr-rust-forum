//! Moderation reports tab -- view and resolve pending content reports.
//!
//! Lists `GET /api/reports?status=pending` (relay worker) and resolves a
//! report with a NIP-98 authenticated `POST /api/reports/resolve`, in the
//! shapes the route defines (`crates/nostr-bbs-relay-worker/src/moderation.rs`):
//!
//! - the list serves each report with a numeric `id` and camelCase fields
//!   (`reportedEventId`, `reporterPubkey`, `reasonText`, `createdAt`, ...);
//! - the resolve body is `{report_id: <number>, resolution: "dismiss" |
//!   "hide" | "delete", reason}`. Before this page sent a string `report_id`
//!   and an `action` field the route does not read, so no report could be
//!   listed or resolved from the shipped client.
//!
//! A "delete" also carries `moderation_action`: the moderator's signed
//! kind-30914 removal attestation, built with the kit's
//! [`build_removal_attestation`] and signed through the session's signer (the
//! same signer that signs the NIP-98 header, which the route requires). The
//! route needs it to remove a governance decision or a spent kanban approval
//! and ignores it for any other event. The reply says what was removed; when
//! nothing was removed the route answers with a non-success status and the
//! report stays in the queue, and this page shows why.

use leptos::prelude::*;
use nostr_bbs_core::event::{NostrEvent, UnsignedEvent};
use nostr_bbs_core::moderation_events::build_removal_attestation;
use serde::Deserialize;
use wasm_bindgen_futures::spawn_local;

use crate::auth::nip98::{fetch_with_nip98_get_signer, fetch_with_nip98_post_signer};
use crate::auth::use_auth;
use crate::components::copy_key::KeyName;

// -- Types --------------------------------------------------------------------

/// A moderation report as `GET /api/reports` serves it.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    /// The `reports` row id (a number on the wire).
    pub id: u64,
    /// The reported event's id (the reporter's first `e` tag).
    pub reported_event_id: String,
    /// The author the reporter named (their claim; the relay reads the real
    /// author from the stored event when it removes it).
    #[serde(default)]
    pub reported_pubkey: String,
    #[serde(default)]
    pub reporter_pubkey: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub reason_text: Option<String>,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub created_at: u64,
}

#[derive(Deserialize)]
struct ReportsResponse {
    reports: Vec<Report>,
}

/// How many reports the page loads: the route's largest page.
pub const PAGE: usize = 200;

/// What the page can say about the queue.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Queue {
    /// The list was not loaded: how many are pending is not known.
    #[default]
    Unknown,
    /// Every pending report is loaded.
    Whole,
    /// Only the newest [`PAGE`] are loaded.
    Part,
}

impl Queue {
    /// From how many reports a load returned.
    pub fn loaded(count: usize) -> Self {
        if count < PAGE {
            Self::Whole
        } else {
            Self::Part
        }
    }

    /// The count beside the heading, for `listed` reports on the page.
    pub fn count_label(self, listed: usize) -> String {
        match self {
            Self::Unknown => String::new(),
            Self::Whole => format!("{listed} pending"),
            Self::Part => format!("{listed} newest shown; there may be more"),
        }
    }

    /// What an empty list means.
    pub fn empty_message(self) -> &'static str {
        match self {
            Self::Unknown => "The reports could not be loaded. There may be pending ones.",
            Self::Whole => "No pending reports. The community is behaving well.",
            Self::Part => "Those are done. Reload the page: there may be more.",
        }
    }
}

/// The pending reports in a `GET /api/reports` reply.
pub fn parse_reports(body: &str) -> Result<Vec<Report>, String> {
    serde_json::from_str::<ReportsResponse>(body)
        .map(|r| r.reports)
        .map_err(|e| format!("unexpected reports reply: {e}"))
}

/// Resolution of a report, as the route names it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ReportAction {
    Dismiss,
    Hide,
    Delete,
}

impl ReportAction {
    /// The route's `resolution` value.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Dismiss => "dismiss",
            Self::Hide => "hide",
            Self::Delete => "delete",
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::Dismiss => "Dismiss",
            Self::Hide => "Hide",
            Self::Delete => "Delete",
        }
    }

    fn button_class(&self) -> &'static str {
        match self {
            Self::Dismiss => "text-xs text-gray-400 hover:text-gray-200 border border-gray-600 hover:border-gray-500 rounded px-2 py-1 transition-colors",
            Self::Hide => "text-xs text-yellow-400 hover:text-yellow-300 border border-yellow-500/30 hover:border-yellow-400 rounded px-2 py-1 transition-colors",
            Self::Delete => "text-xs text-red-400 hover:text-red-300 border border-red-500/30 hover:border-red-400 rounded px-2 py-1 transition-colors",
        }
    }
}

/// The unsigned kind-30914 removal attestation a moderator signs for a
/// "delete" of `report`'s event, at `now` (the route accepts one within 600
/// seconds of its clock).
pub fn removal_attestation(moderator: &str, report: &Report, now: u64) -> UnsignedEvent {
    build_removal_attestation(
        moderator,
        &report.reported_event_id,
        &report.reported_pubkey,
        &format!("Removed on report {}", report.id),
        now,
    )
}

/// The `POST /api/reports/resolve` body.
pub fn resolve_body(
    report_id: u64,
    action: ReportAction,
    reason: &str,
    attestation: Option<&NostrEvent>,
) -> String {
    let mut body = serde_json::json!({
        "report_id": report_id,
        "resolution": action.as_str(),
        "reason": reason,
    });
    if let (Some(att), Some(fields)) = (attestation, body.as_object_mut()) {
        fields.insert("moderation_action".into(), serde_json::json!(att));
    }
    body.to_string()
}

/// What a resolved report's reply says was done, for the moderator.
pub fn describe_reply(action: ReportAction, body: &str) -> String {
    let reply: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    if action != ReportAction::Delete {
        return format!("Report resolved: {}", action.label());
    }
    let mut parts = Vec::new();
    if reply["alreadyRemoved"] == true {
        parts.push("Already removed by an earlier moderator; nothing changed".to_string());
    } else if let Some(removed) = reply["removed"].as_object() {
        let id = removed.get("id").and_then(|v| v.as_str()).unwrap_or("");
        parts.push(format!("Removed event {}", short(id)));
    } else {
        parts.push("No stored event was removed".to_string());
    }
    if let Some(e) = reply["deleteError"].as_str() {
        parts.push(format!("delete error: {e}"));
    }
    if let Some(g) = reply["governanceEvidence"].as_str() {
        parts.push(g.to_string());
    }
    format!("Report resolved: {}", parts.join("; "))
}

/// Why the route did not resolve the report, from a failed request's error
/// text (`HTTP <status>: <json body>`): the route's `error` and `detail`.
pub fn describe_refusal(error: &str) -> String {
    let json = error
        .split_once(": ")
        .map(|(_, rest)| rest)
        .and_then(|rest| rest.find('{').map(|i| &rest[i..]));
    let reply: serde_json::Value = json
        .and_then(|j| serde_json::from_str(j).ok())
        .unwrap_or_default();
    match (reply["error"].as_str(), reply["detail"].as_str()) {
        (Some(e), Some(d)) => format!("Not resolved ({e}): {d}"),
        (Some(e), None) => format!("Not resolved: {e}"),
        _ => format!("Not resolved: {error}"),
    }
}

fn short(id: &str) -> &str {
    id.get(..12).unwrap_or(id)
}

// -- Component ----------------------------------------------------------------

/// Reports/moderation queue tab.
#[component]
pub fn ReportsTab() -> impl IntoView {
    let auth = use_auth();

    let reports = RwSignal::new(Vec::<Report>::new());
    let is_loading = RwSignal::new(true);
    let queue = RwSignal::new(Queue::default());
    let action_error = RwSignal::new(Option::<String>::None);
    let action_success = RwSignal::new(Option::<String>::None);

    // Load pending reports
    let auth_for_load = auth;
    Effect::new(move |_| {
        if let Some(signer) = auth_for_load.get_signer() {
            spawn_local(async move {
                let url = format!(
                    "{}/api/reports?status=pending&limit={PAGE}",
                    crate::utils::relay_url::relay_api_base()
                );
                match fetch_with_nip98_get_signer(&url, &*signer).await {
                    Ok(body) => match parse_reports(&body) {
                        Ok(list) => {
                            queue.set(Queue::loaded(list.len()));
                            reports.set(list);
                        }
                        Err(e) => action_error.set(Some(e)),
                    },
                    Err(e) => action_error.set(Some(format!("Could not load reports: {e}"))),
                }
                is_loading.set(false);
            });
        } else {
            is_loading.set(false);
        }
    });

    let resolve_report = move |report: Report, action: ReportAction| {
        if let Some(signer) = auth.get_signer() {
            action_error.set(None);
            action_success.set(None);
            let rid = report.id;

            spawn_local(async move {
                // A "delete" carries the moderator's signed removal
                // attestation, signed by the same signer as the NIP-98 header.
                let attestation = if action == ReportAction::Delete {
                    let now = (js_sys::Date::now() / 1000.0) as u64;
                    let unsigned = removal_attestation(signer.public_key(), &report, now);
                    match signer.sign_event(unsigned).await {
                        Ok(signed) => Some(signed),
                        Err(e) => {
                            action_error
                                .set(Some(format!("Could not sign the removal attestation: {e}")));
                            return;
                        }
                    }
                } else {
                    None
                };
                let body_json = resolve_body(rid, action, "", attestation.as_ref());
                let url = format!(
                    "{}/api/reports/resolve",
                    crate::utils::relay_url::relay_api_base()
                );
                match fetch_with_nip98_post_signer(&url, &body_json, &*signer).await {
                    Ok(reply) => {
                        // The route resolved it: it leaves the queue.
                        reports.update(|list| {
                            list.retain(|r| r.id != rid);
                        });
                        action_success.set(Some(describe_reply(action, &reply)));
                    }
                    Err(e) => {
                        // Not resolved (nothing removed, a refusal, a failure):
                        // the report stays pending.
                        action_error.set(Some(describe_refusal(&e.to_string())));
                    }
                }
            });
        }
    };

    view! {
        <div class="space-y-6">
            <div class="flex items-center justify-between">
                <h2 class="text-lg font-semibold text-white flex items-center gap-2">
                    {flag_icon()}
                    "Moderation Queue"
                </h2>
                <span class="text-sm text-gray-400">
                    {move || queue.get().count_label(reports.get().len())}
                </span>
            </div>

            // Status messages
            {move || action_error.get().map(|msg| view! {
                <div class="bg-red-900/50 border border-red-700 rounded-lg px-4 py-3 text-red-200 text-sm">{msg}</div>
            })}
            {move || action_success.get().map(|msg| view! {
                <div class="bg-green-900/50 border border-green-700 rounded-lg px-4 py-3 text-green-200 text-sm">{msg}</div>
            })}

            <Show
                when=move || !is_loading.get()
                fallback=|| view! {
                    <div class="space-y-3">
                        <ReportSkeleton />
                        <ReportSkeleton />
                        <ReportSkeleton />
                    </div>
                }
            >
                {move || {
                    let report_list = reports.get();
                    if report_list.is_empty() {
                        view! {
                            <div class="bg-gray-800 border border-gray-700 rounded-lg p-12 text-center">
                                {(queue.get() == Queue::Whole).then(check_circle_icon)}
                                <p class="text-gray-400 mt-3 text-sm">{queue.get().empty_message()}</p>
                            </div>
                        }.into_any()
                    } else {
                        let resolve = resolve_report;
                        view! {
                            <div class="space-y-3">
                                {report_list.into_iter().map(move |report| {
                                    let resolve = resolve;
                                    view! { <ReportCard report=report resolve=resolve /> }
                                }).collect_view()}
                            </div>
                        }.into_any()
                    }
                }}
            </Show>
        </div>
    }
}

// -- Report card --------------------------------------------------------------

#[component]
fn ReportCard(
    report: Report,
    resolve: impl Fn(Report, ReportAction) + Clone + 'static,
) -> impl IntoView {
    let reporter_display = view! { <KeyName pubkey=report.reporter_pubkey.clone() /> }.into_any();
    let timestamp = format_timestamp(report.created_at);
    let detail = report.reason_text.clone().unwrap_or_default();
    let target = format!("Reported event: {}", report.reported_event_id);
    let reason = report.reason.clone();

    let make_action = move |action: ReportAction| {
        let resolve = resolve.clone();
        let report = report.clone();
        move |_| {
            resolve(report.clone(), action);
        }
    };

    let on_dismiss = make_action(ReportAction::Dismiss);
    let on_hide = make_action(ReportAction::Hide);
    let on_delete = make_action(ReportAction::Delete);
    view! {
        <div class="bg-gray-800 border border-gray-700 rounded-lg p-4 hover:border-gray-600 transition-colors">
            // Header: reporter, timestamp, count
            <div class="flex items-center justify-between mb-3">
                <div class="flex items-center gap-3">
                    <span class="text-sm text-gray-300 font-medium">"Reported by: "</span>
                    <span class="text-sm text-amber-300 font-mono">{reporter_display}</span>
                </div>
                <div class="flex items-center gap-3">
                    <span class="text-xs text-gray-500">{timestamp}</span>
                </div>
            </div>

            // Reason
            {(!reason.is_empty()).then(|| view! {
                <div class="mb-3">
                    <span class="text-xs text-gray-500 uppercase tracking-wider">"Reason: "</span>
                    <span class="text-sm text-gray-300">{reason.clone()}</span>
                </div>
            })}

            // Content preview
            <div class="bg-gray-900 rounded-lg p-3 mb-3 border-l-2 border-gray-600">
                <p class="text-xs text-gray-500 font-mono break-all">{target}</p>
                <p class="text-sm text-gray-300 whitespace-pre-wrap break-words">{detail}</p>
            </div>

            // Action buttons
            <div class="flex items-center gap-2 justify-end">
                <button on:click=on_dismiss class=ReportAction::Dismiss.button_class()>
                    {ReportAction::Dismiss.label()}
                </button>
                <button on:click=on_hide class=ReportAction::Hide.button_class()>
                    {ReportAction::Hide.label()}
                </button>
                <button on:click=on_delete class=ReportAction::Delete.button_class()>
                    {ReportAction::Delete.label()}
                </button>
            </div>
        </div>
    }
}

// -- Helpers ------------------------------------------------------------------

fn format_timestamp(ts: u64) -> String {
    if ts == 0 {
        return "Unknown".to_string();
    }
    let date = js_sys::Date::new_0();
    date.set_time((ts as f64) * 1000.0);
    let month = date.get_month() + 1;
    let day = date.get_date();
    let hours = date.get_hours();
    let minutes = date.get_minutes();
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        date.get_full_year(),
        month,
        day,
        hours,
        minutes
    )
}

#[component]
fn ReportSkeleton() -> impl IntoView {
    view! {
        <div class="bg-gray-800 border border-gray-700 rounded-lg p-4 animate-pulse">
            <div class="h-4 bg-gray-700 rounded w-48 mb-3"></div>
            <div class="h-16 bg-gray-700 rounded mb-3"></div>
            <div class="flex gap-2 justify-end">
                <div class="h-6 bg-gray-700 rounded w-16"></div>
                <div class="h-6 bg-gray-700 rounded w-16"></div>
                <div class="h-6 bg-gray-700 rounded w-16"></div>
            </div>
        </div>
    }
}

// -- Icons --------------------------------------------------------------------

fn flag_icon() -> impl IntoView {
    view! {
        <svg xmlns="http://www.w3.org/2000/svg" class="w-5 h-5 text-amber-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"/>
            <line x1="4" y1="22" x2="4" y2="15"/>
        </svg>
    }
}

fn check_circle_icon() -> impl IntoView {
    view! {
        <svg xmlns="http://www.w3.org/2000/svg" class="w-12 h-12 text-green-500/50 mx-auto" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
            <path d="M22 11.08V12a10 10 0 11-5.93-9.14"/>
            <polyline points="22 4 12 14.01 9 11.01"/>
        </svg>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr_bbs_core::moderation_events::{removal_attestation_refusal, KIND_MODERATION_ACTION};
    use nostr_bbs_core::signer::{PrfSigner, Signer};

    /// A list reply in the shape the relay's `handle_list_reports` writes.
    const LIST_REPLY: &str = r#"{"reports":[{"id":7,"reportEventId":"r","reporterPubkey":"aa",
        "reportedEventId":"0011223344556677889900112233445566778899001122334455667788990011",
        "reportedPubkey":"bb","reason":"spam","reasonText":"links","status":"pending",
        "resolvedBy":null,"resolution":null,"resolvedAt":null,"createdAt":1790000000}],
        "limit":50,"offset":0}"#;

    fn report() -> Report {
        parse_reports(LIST_REPLY).unwrap().remove(0)
    }

    #[test]
    fn the_list_reply_parses_with_a_numeric_id_and_camel_case_fields() {
        let r = report();
        assert_eq!(r.id, 7);
        assert_eq!(&r.reported_event_id[..4], "0011");
        assert_eq!(r.reported_pubkey, "bb");
        assert_eq!(r.reason_text.as_deref(), Some("links"));
        assert_eq!(r.created_at, 1_790_000_000);
        // The shape the page used to expect (a string id, `event_id`) is
        // not what the route serves, and is an error rather than an empty queue.
        assert!(parse_reports(r#"{"reports":[{"id":"7","event_id":"x"}]}"#).is_err());
    }

    /// Under a load error the page said "No pending reports. The community is
    /// behaving well.", and it showed the first page's length as the count.
    #[test]
    fn an_empty_list_is_good_news_only_when_the_whole_queue_was_loaded() {
        assert_eq!(Queue::default(), Queue::Unknown);
        assert_eq!(Queue::Unknown.count_label(0), "");
        assert!(Queue::Unknown
            .empty_message()
            .contains("could not be loaded"));
        assert_eq!(Queue::loaded(0), Queue::Whole);
        assert_eq!(Queue::loaded(PAGE - 1).count_label(3), "3 pending");
        assert!(Queue::Whole.empty_message().starts_with("No pending"));
        assert_eq!(Queue::loaded(PAGE), Queue::Part);
        assert!(Queue::Part.count_label(PAGE).contains("may be more"));
        assert!(Queue::Part.empty_message().contains("may be more"));
    }

    #[test]
    fn the_resolve_body_carries_a_numeric_report_id_and_a_resolution() {
        let body: serde_json::Value =
            serde_json::from_str(&resolve_body(7, ReportAction::Hide, "", None)).unwrap();
        assert_eq!(body["report_id"], 7);
        assert_eq!(body["resolution"], "hide");
        assert!(body.get("action").is_none());
        assert!(body.get("moderation_action").is_none());
    }

    #[test]
    fn a_delete_carries_an_attestation_signed_through_the_session_signer() {
        let signer = PrfSigner::new(nostr_bbs_core::keys::generate_keypair().unwrap());
        let r = report();
        let now = 1_790_000_100;
        let unsigned = removal_attestation(signer.public_key(), &r, now);
        assert_eq!(unsigned.kind, KIND_MODERATION_ACTION);
        let signed = futures::executor::block_on(signer.sign_event(unsigned)).unwrap();
        // The route's own check accepts it for this moderator and this event.
        assert_eq!(
            removal_attestation_refusal(&signed, signer.public_key(), &r.reported_event_id, now),
            None
        );
        let body: serde_json::Value =
            serde_json::from_str(&resolve_body(r.id, ReportAction::Delete, "", Some(&signed)))
                .unwrap();
        assert_eq!(body["resolution"], "delete");
        let sent: NostrEvent = serde_json::from_value(body["moderation_action"].clone()).unwrap();
        assert_eq!((sent.id, sent.sig), (signed.id.clone(), signed.sig.clone()));
    }

    #[test]
    fn the_reply_says_what_was_removed_and_a_refusal_says_why() {
        let removed = r#"{"success":true,"resolution":"delete","removed":{"id":"0011223344556677","author":"bb","kind":1},"tombstoned":true}"#;
        assert!(
            describe_reply(ReportAction::Delete, removed).contains("Removed event 001122334455")
        );
        let decision = r#"{"success":true,"resolution":"delete","removed":null,"tombstoned":true,"governanceEvidence":"a decision in force: redacted"}"#;
        let text = describe_reply(ReportAction::Delete, decision);
        assert!(text.contains("No stored event was removed"));
        assert!(text.contains("a decision in force: redacted"));
        let again =
            r#"{"success":true,"resolution":"delete","alreadyRemoved":true,"removed":null}"#;
        assert!(describe_reply(ReportAction::Delete, again).contains("Already removed"));
        let refused = r#"Server error: HTTP 409: {"error":"nothing_removed","detail":"the report is still pending"}"#;
        assert_eq!(
            describe_refusal(refused),
            "Not resolved (nothing_removed): the report is still pending"
        );
        assert_eq!(
            describe_refusal("Fetch error: offline"),
            "Not resolved: Fetch error: offline"
        );
    }
}
