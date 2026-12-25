//! Per-zone kanban task board.
//!
//! Route: `/forums/:category/board` (and the `/:category/board` slug alias).
//!
//! Board data rides Kanbanstr-compatible addressable events — kind 30301 board
//! definitions and kind 30302 cards — zone-bound with the calendar's
//! `["zone", <id>]` tag. The relay is the security boundary: zone write
//! cohorts govern who may publish boards/cards, the zone read gate governs who
//! receives them; this page only follows (ADR-022).
//!
//! Collaboration model: a card's identity is `(board coordinate, d tag)` and
//! the newest version across authors wins ([`nostr_bbs_core::fold_board_cards`]), so
//! any zone member can move any card — the intended semantic for a shared
//! zone board.
//!
//! Approval-gated columns (decision-broker bridge): a board may mark columns
//! as requiring a human decision (`approval_col` tags, e.g. "Done"). Moving a
//! card there republishes it with a `pending_move` tag and raises a
//! kanban-scoped kind-31402 ActionRequest; the relay admits these from
//! ordinary members (unlike agent 31402s). An admin resolves it with a
//! kind-31403 Approve/Reject — the same signed, immutable decision event the
//! judgment-broker projector records into D1 `broker_decisions`.
//!
//! Agent dispatch (VisionFlow bridge): "Send to agent" publishes a kind-38000
//! agent intent carrying the card as a JSON task envelope; the agentbox relay
//! consumer routes it to the agent's inbox.

use leptos::prelude::*;
use leptos_router::hooks::use_params_map;
use std::collections::HashMap;
use std::rc::Rc;

use nostr_bbs_core::governance::extract_d_tag;
use nostr_bbs_core::{
    fold_board_cards, parse_agent_intent, parse_approval_decision, read_signer_note, BoardColumn,
    CardInput, KanbanBoard, KanbanCard, NostrEvent, SignerNote, FUTURE_SKEW_SECS,
    KIND_AGENT_INTENT, KIND_KANBAN_BOARD, KIND_KANBAN_CARD,
};

use crate::auth::use_auth;
use crate::components::breadcrumb::{Breadcrumb, BreadcrumbItem};
use crate::components::member_picker::{member_key_hint_tracked, MemberName, MemberPicker};
use crate::components::toast::{use_toasts, ToastStore, ToastVariant};
use crate::relay::{ConnectionState, Filter, RelayConnection};
use crate::stores::kanban_ask::{ask_to_move, newest_version};
use crate::stores::kanban_cases::{shown_move, ShownMove};
use crate::stores::unanswered::{asked, Waiting};
use crate::stores::zone_access::use_zone_access;
use crate::stores::zones::{load_zones, resolve_zone_param, ZoneVisibility};
use crate::utils::untrusted_text::{move_view, signer_note_view};

const KIND_ACTION_REQUEST: u64 = 31402;
const KIND_ACTION_RESPONSE: u64 = 31403;

/// Resolved approval state of a pending move.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PendingState {
    Awaiting,
    Approved,
    Rejected,
    /// Awaiting, but its request predates the `kanban-approval:` namespace:
    /// the decision builder refuses it, so the requester must ask again.
    Outdated,
}

/// What a card says when its pending request predates the namespace.
const OUTDATED_REQUEST_NOTICE: &str = "This request predates the current format: ask again.";

/// What a card shows for its pending move, from the shared evaluation and the
/// request it names.
fn pending_view_state(
    state: Option<nostr_bbs_core::PendingMoveState>,
    request: Option<&NostrEvent>,
) -> Option<PendingState> {
    let outdated = request.is_some_and(nostr_bbs_core::kanban_request_predates_namespace);
    state.map(|s| match s {
        nostr_bbs_core::PendingMoveState::Approved => PendingState::Approved,
        nostr_bbs_core::PendingMoveState::Rejected => PendingState::Rejected,
        nostr_bbs_core::PendingMoveState::Awaiting if outdated => PendingState::Outdated,
        nostr_bbs_core::PendingMoveState::Awaiting => PendingState::Awaiting,
    })
}

/// Board-page shared state, provided as context to card/form children so
/// component props stay plain data (Leptos requires `Send + Sync` props; the
/// relay handle is `Rc`-based and is resolved from context instead).
#[derive(Clone, Copy)]
struct BoardCtx {
    /// Kanban 31402 requests by event id (admins respond to these).
    approval_requests: RwSignal<HashMap<String, NostrEvent>>,
    /// Kanban 31403 decisions by the request event id they bind to (via
    /// `decision_request_link`). Kept as events so the badge can apply the
    /// relay's rules (admin signer, latest wins, no self-review).
    decisions: RwSignal<HashMap<String, Vec<NostrEvent>>>,
    /// Agent intents (38000), the newest at each address. Read for their notes only;
    /// one without a note stays, as it replaces an older one that had it.
    intents: RwSignal<Vec<NostrEvent>>,
    /// Card currently being dragged (HTML5 drag-and-drop). Set on `dragstart`
    /// by the card, consumed on `drop` by the target column.
    dragging: RwSignal<Option<KanbanCard>>,
    /// Every card version received, for what an approver is shown.
    versions: RwSignal<Vec<KanbanCard>>,
    /// The cards whose approval request waits for the relay ([`card_key`]).
    waiting: Waiting,
    /// Where what came of an action is said.
    toasts: ToastStore,
}

impl BoardCtx {
    /// Keeps a decision about a kanban request, once.
    fn take_decision(&self, event: NostrEvent) {
        let Some(decision) = parse_approval_decision(&event) else {
            return;
        };
        self.decisions.update(|map| {
            let list = map.entry(decision.request_id).or_default();
            if !list.iter().any(|e| e.id == event.id) {
                list.push(event);
            }
        });
    }
}

/// What the Move buttons of `card` wait for.
fn card_key(card: &KanbanCard) -> String {
    asked(&[&card.board, &card.d_tag])
}

/// Publish with an ack toast — the RSVP-buttons pattern.
fn publish_with_toast(
    relay: &RelayConnection,
    toasts: ToastStore,
    event: &NostrEvent,
    ok_msg: &'static str,
) {
    let ack = Rc::new(move |accepted: bool, message: String| {
        if accepted {
            toasts.show(ok_msg.to_string(), ToastVariant::Success);
        } else {
            let display = if message.trim().is_empty() {
                "Rejected by relay".to_string()
            } else {
                format!("Rejected: {message}")
            };
            toasts.show(display, ToastVariant::Error);
        }
    });
    if let Err(e) = relay.publish_with_ack(event, Some(ack)) {
        toasts.show(format!("Publish failed: {e}"), ToastVariant::Error);
    }
}

/// Current unix seconds (also used as an append-to-bottom rank).
fn now_secs() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

/// Whether this signing key may skip the approval request flow. The relay
/// exempts an admin by the RAW signer key, so an admin account signing with a
/// different key (a device key) is gated like a member there; the client must
/// raise the request in that case or the relay refuses the move.
fn signs_as_admin(
    account_is_admin: bool,
    account_pubkey: Option<&str>,
    signer_pubkey: &str,
) -> bool {
    account_is_admin && account_pubkey.is_some_and(|a| a.eq_ignore_ascii_case(signer_pubkey))
}

/// Move `card` into `target_col`, honouring the approval gate: a direct move
/// republishes the card; an approval-gated move raises the kanban 31402 first
/// and, once that is stored, republishes the card with the `pending_move` tag.
/// Shared by the card's Move buttons and column drag-and-drop.
fn spawn_move(
    relay: RelayConnection,
    signer: Rc<dyn nostr_bbs_core::signer::Signer>,
    ctx: BoardCtx,
    board: &KanbanBoard,
    card: KanbanCard,
    target_col: String,
    needs_approval: bool,
) {
    let toasts = ctx.toasts;
    // A move asked for already is not asked for twice, nor overtaken.
    let Some(wait) = ctx.waiting.start(&card_key(&card)) else {
        return;
    };
    if !needs_approval {
        let mut input = input_from(&card);
        input.pending_move = None;
        input.column = target_col;
        input.rank = now_secs() as i64;
        wasm_bindgen_futures::spawn_local(async move {
            match nostr_bbs_core::create_card_signer(signer.as_ref(), &input).await {
                Ok(event) => publish_with_toast(&relay, toasts, &event, "Card moved"),
                Err(e) => toasts.show(format!("Card failed: {e}"), ToastVariant::Error),
            }
        });
        return;
    }

    let board = board.clone();
    wasm_bindgen_futures::spawn_local(async move {
        let _wait = wait;
        let versions = ctx.versions;
        let newest = || versions.try_with_untracked(|all| newest_version(&board, all, &card))?;
        match ask_to_move(&relay, signer.as_ref(), &card, &target_col, newest).await {
            Ok(()) => toasts.show("Approval requested".to_string(), ToastVariant::Success),
            Err(why) => toasts.show(why, ToastVariant::Error),
        }
    });
}

/// Render a card description with minimal bullet-list support: consecutive
/// lines starting with `- ` or `* ` become a `<ul>`, everything else renders
/// as paragraphs. Text-only (Leptos escapes by default) — no inline HTML.
fn render_description(text: &str) -> impl IntoView {
    enum Block {
        Para(String),
        List(Vec<String>),
    }
    let mut blocks: Vec<Block> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        let bullet = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "));
        match bullet {
            Some(item) => match blocks.last_mut() {
                Some(Block::List(items)) => items.push(item.to_string()),
                _ => blocks.push(Block::List(vec![item.to_string()])),
            },
            None => {
                if !line.trim().is_empty() {
                    blocks.push(Block::Para(line.to_string()));
                }
            }
        }
    }
    blocks
        .into_iter()
        .map(|b| match b {
            Block::Para(t) => view! {
                <p class="text-xs text-gray-300 whitespace-pre-wrap">{t}</p>
            }
            .into_any(),
            Block::List(items) => view! {
                <ul class="text-xs text-gray-300 list-disc pl-4 space-y-0.5">
                    {items
                        .into_iter()
                        .map(|i| view! { <li>{i}</li> })
                        .collect_view()}
                </ul>
            }
            .into_any(),
        })
        .collect_view()
}

/// Unix seconds -> `datetime-local` input value (`YYYY-MM-DDTHH:MM`, local time).
fn due_to_input_value(ts: u64) -> String {
    let d = js_sys::Date::new_0();
    d.set_time((ts as f64) * 1000.0);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}",
        d.get_full_year(),
        d.get_month() + 1,
        d.get_date(),
        d.get_hours(),
        d.get_minutes()
    )
}

/// `datetime-local` input value -> unix seconds (None when empty/invalid).
fn input_value_to_due(raw: &str) -> Option<u64> {
    if raw.is_empty() {
        return None;
    }
    let ms = js_sys::Date::new(&wasm_bindgen::JsValue::from_str(raw)).get_time();
    if ms.is_nan() {
        None
    } else {
        Some((ms / 1000.0) as u64)
    }
}

/// Rebuild a [`CardInput`] from an existing card version, preserving identity.
fn input_from(card: &KanbanCard) -> CardInput {
    CardInput {
        d_tag: Some(card.d_tag.clone()),
        board: card.board.clone(),
        title: card.title.clone(),
        description: card.description.clone(),
        column: card.column.clone(),
        rank: card.rank,
        assignees: card.assignees.clone(),
        due: card.due,
        zone: card.zone.clone(),
        pending_move: card.pending_move.clone(),
        deleted: card.deleted,
    }
}

/// Whether a board or card event belongs on the page of `zone`.
fn in_page_zone(event: &NostrEvent, zone: &str) -> bool {
    nostr_bbs_core::read_zone_tag(event) == Some(zone)
}

/// What an approver is shown beside Approve: the card's own text and the column,
/// or why the request may not be approved.
fn approver_view(shown: Result<ShownMove, nostr_bbs_core::CardCheckRefusal>) -> AnyView {
    match shown {
        Ok(shown) => move_view(&shown).into_any(),
        Err(refusal) => view! {
            <div class="w-full text-[11px] text-amber-400">{refusal.message()}</div>
        }
        .into_any(),
    }
}

/// A note on something done to a card, and by whom.
#[derive(Debug, Clone, PartialEq)]
struct CardNote {
    /// What was signed.
    act: &'static str,
    signer: String,
    signed_at: u64,
    event_id: String,
    note: SignerNote,
}

/// The most notes a card lists on decisions, and the most on tasks. Counted apart:
/// any member may send a task, and must not push an approver's note off the card.
const MAX_CARD_NOTES: usize = 5;

/// How many of the newest intents, and of the newest decisions, are asked for when
/// a card is opened.
const CARD_LOOKUP_LIMIT: u64 = 20;

/// What asks the relay for the intents and decisions about one card. A decision
/// that names no card is asked for by `request_id`, the request the card waits for.
fn card_filters(board: &str, card_d: &str, request_id: Option<&str>) -> Vec<Filter> {
    let about = |kind| Filter {
        kinds: Some(vec![kind]),
        board_tags: Some(vec![board.to_string()]),
        card_d_tags: Some(vec![card_d.to_string()]),
        limit: Some(CARD_LOOKUP_LIMIT),
        ..Default::default()
    };
    let mut filters = vec![about(KIND_AGENT_INTENT), about(KIND_ACTION_RESPONSE)];
    filters.extend(request_id.map(|id| Filter {
        kinds: Some(vec![KIND_ACTION_RESPONSE]),
        e_tags: Some(vec![id.to_string()]),
        limit: Some(CARD_LOOKUP_LIMIT),
        ..Default::default()
    }));
    filters
}

/// Puts `event` into `list`, in place of an older one its signer wrote at the same
/// `d`; an older one arriving late is left out (NIP-01: the newest counts, and of
/// two as new the one with the lower id).
fn keep_newest(list: &mut Vec<NostrEvent>, event: NostrEvent) {
    let d = extract_d_tag(&event.tags);
    let same = |e: &NostrEvent| {
        e.id == event.id || (d.is_some() && e.pubkey == event.pubkey && extract_d_tag(&e.tags) == d)
    };
    match list.iter().position(same) {
        None => list.push(event),
        Some(at) => {
            let held = &list[at];
            let newer = event.created_at > held.created_at
                || (event.created_at == held.created_at && event.id < held.id);
            if newer {
                list[at] = event;
            }
        }
    }
}

/// The notes on tasks sent to an agent from `card` and on decisions about its
/// moves, newest first. A decision that names no card is found by the request it
/// answers.
fn card_notes(
    card: &KanbanCard,
    intents: &[NostrEvent],
    decisions: &HashMap<String, Vec<NostrEvent>>,
    requests: &HashMap<String, NostrEvent>,
) -> Vec<CardNote> {
    let is_card = |board: Option<&str>, card_d: Option<&str>| {
        board == Some(card.board.as_str()) && card_d == Some(card.d_tag.as_str())
    };
    let tag = |event: &NostrEvent, name: &str| {
        nostr_bbs_core::governance::extract_tag(&event.tags, name).map(str::to_string)
    };
    let newest = |acts: &mut dyn Iterator<Item = (&NostrEvent, &'static str)>| {
        let mut notes: Vec<CardNote> = acts
            .filter_map(|(event, act)| {
                Some(CardNote {
                    act,
                    signer: event.pubkey.clone(),
                    signed_at: event.created_at,
                    event_id: event.id.clone(),
                    note: read_signer_note(event)?,
                })
            })
            .collect();
        notes.sort_by(|a, b| (b.signed_at, &a.event_id).cmp(&(a.signed_at, &b.event_id)));
        notes.truncate(MAX_CARD_NOTES);
        notes
    };
    let mut sent = intents.iter().filter_map(|event| {
        let intent = parse_agent_intent(event).ok()?;
        is_card(Some(&intent.board), Some(&intent.card_d)).then_some((event, "Sent to an agent"))
    });
    let mut decided = decisions.values().flatten().filter_map(|event| {
        let decision = parse_approval_decision(event)?;
        let (board, card_d) = match (decision.board, decision.card_d) {
            (None, None) => {
                let request = requests.get(&decision.request_id)?;
                (tag(request, "board"), tag(request, "card_d"))
            }
            named => named,
        };
        let act = if decision.approved {
            "Approved"
        } else {
            "Rejected"
        };
        is_card(board.as_deref(), card_d.as_deref()).then_some((event, act))
    });
    let mut notes = newest(&mut sent);
    notes.extend(newest(&mut decided));
    notes.sort_by(|a, b| (b.signed_at, &a.event_id).cmp(&(a.signed_at, &b.event_id)));
    notes
}

/// The cards `board` shows, from every card version received.
fn visible_cards(board: &KanbanBoard, versions: Vec<KanbanCard>) -> Vec<KanbanCard> {
    let mut cards = fold_board_cards(board, versions);
    // Deletion tombstones win the fold (newest version), then hide here.
    cards.retain(|c| !c.deleted);
    cards
}

#[component]
pub fn BoardPage() -> impl IntoView {
    let auth = use_auth();
    let is_authed = auth.is_authenticated();
    let zone_access = use_zone_access();
    let relay = expect_context::<RelayConnection>();
    let conn_state = relay.connection_state();

    let params = use_params_map();
    let category_slug = move || params.read().get("category").unwrap_or_default();

    // Canonical zone id for the URL param (slug or legacy id).
    let zone_id = Memo::new(move |_| {
        let slug = category_slug();
        let zs = load_zones();
        resolve_zone_param(&slug, &zs).map(|z| z.id.clone())
    });
    let zone_label = Memo::new(move |_| {
        let slug = category_slug();
        let zs = load_zones();
        resolve_zone_param(&slug, &zs)
            .map(|z| z.label())
            .unwrap_or_else(|| slug.clone())
    });
    let kanban_enabled = Memo::new(move |_| {
        let slug = category_slug();
        let zs = load_zones();
        resolve_zone_param(&slug, &zs)
            .map(|z| z.kanban)
            .unwrap_or(false)
    });

    // Access gate mirrors CategoryPage: relay is the real boundary (ADR-022).
    let has_zone_access = Memo::new(move |_| {
        let slug = category_slug();
        let zs = load_zones();
        match resolve_zone_param(&slug, &zs).cloned() {
            Some(zone) => {
                zone.visibility == ZoneVisibility::Public || zone_access.is_member_of(&zone)
            }
            None => false,
        }
    });
    let is_admin = zone_access.is_admin;

    // -- Relay-fed state ------------------------------------------------------

    let board_events: RwSignal<Vec<NostrEvent>> = RwSignal::new(Vec::new());
    let card_versions: RwSignal<Vec<KanbanCard>> = RwSignal::new(Vec::new());
    let toasts = use_toasts();
    let ctx = BoardCtx {
        approval_requests: RwSignal::new(HashMap::new()),
        decisions: RwSignal::new(HashMap::new()),
        intents: RwSignal::new(Vec::new()),
        dragging: RwSignal::new(None),
        versions: card_versions,
        waiting: Waiting::default(),
        toasts,
    };
    provide_context(ctx);
    let auth_for_drop = auth;

    let loading = RwSignal::new(true);
    let sub_ids: RwSignal<Vec<String>> = RwSignal::new(Vec::new());
    // Selected board d-tag (multi-board zones).
    let selected_board: RwSignal<Option<String>> = RwSignal::new(None);
    let show_create_board = RwSignal::new(false);
    let show_create_card = RwSignal::new(false);

    let relay_for_sub = relay.clone();
    // Copy-able handle over the Rc-based relay for the drag-and-drop handlers:
    // nested view closures capture the arena key instead of moving clones
    // through every closure boundary.
    let relay_for_dnd = StoredValue::new_local(relay.clone());
    let relay_for_cleanup = relay;
    Effect::new(move |_| {
        if conn_state.get() != ConnectionState::Connected {
            return;
        }
        if !sub_ids.get_untracked().is_empty() {
            return;
        }
        let Some(zid) = zone_id.get() else { return };

        loading.set(true);

        // Boards + cards. The relay's zone read gate already withholds other
        // zones' private boards; the zone filter here keeps THIS page scoped
        // when the viewer can read several zones.
        let zid_events = zid.clone();
        let on_kanban = Rc::new(move |event: NostrEvent| {
            if !in_page_zone(&event, &zid_events) {
                return;
            }
            match event.kind {
                KIND_KANBAN_BOARD => {
                    board_events.update(|list| {
                        // Latest per (pubkey, d): replaceable semantics client-side.
                        let d = extract_d_tag(&event.tags).map(str::to_string);
                        if let Some(pos) = list.iter().position(|e| {
                            e.pubkey == event.pubkey && extract_d_tag(&e.tags) == d.as_deref()
                        }) {
                            if list[pos].created_at <= event.created_at {
                                list[pos] = event;
                            }
                        } else {
                            list.push(event);
                        }
                    });
                }
                KIND_KANBAN_CARD => {
                    if let Some(card) = KanbanCard::from_event(&event) {
                        card_versions.update(|list| list.push(card));
                    }
                }
                _ => {}
            }
        });
        let on_eose = Rc::new(move || loading.set(false));
        let sid1 = relay_for_sub.subscribe(
            vec![Filter {
                kinds: Some(vec![KIND_KANBAN_BOARD, KIND_KANBAN_CARD]),
                ..Default::default()
            }],
            on_kanban,
            Some(on_eose),
        );

        // Approval traffic. Low volume; matched client-side by card reference.
        let on_governance = Rc::new(move |event: NostrEvent| match event.kind {
            KIND_ACTION_REQUEST => {
                if nostr_bbs_core::is_kanban_approval_request(&event) {
                    ctx.approval_requests.update(|map| {
                        map.insert(event.id.clone(), event);
                    });
                }
            }
            KIND_ACTION_RESPONSE => {
                ctx.take_decision(event);
            }
            _ => {}
        });
        let sid2 = relay_for_sub.subscribe(
            vec![Filter {
                kinds: Some(vec![KIND_ACTION_REQUEST, KIND_ACTION_RESPONSE]),
                ..Default::default()
            }],
            on_governance,
            None,
        );

        // Tasks sent to agents from now on, for the notes on them; those before are
        // asked for when a card is opened. The relay sends those the reader may read.
        let sid3 = relay_for_sub.subscribe(
            vec![Filter {
                kinds: Some(vec![KIND_AGENT_INTENT]),
                since: Some(now_secs().saturating_sub(FUTURE_SKEW_SECS)),
                ..Default::default()
            }],
            Rc::new(move |event| ctx.intents.update(|list| keep_newest(list, event))),
            None,
        );

        sub_ids.set(vec![sid1, sid2, sid3]);
    });

    on_cleanup(move || {
        for id in sub_ids.get_untracked() {
            relay_for_cleanup.unsubscribe(&id);
        }
    });

    // -- Derived board/card state ----------------------------------------------

    let boards = Memo::new(move |_| {
        let mut list: Vec<KanbanBoard> = board_events
            .get()
            .iter()
            .filter_map(KanbanBoard::from_event)
            .collect();
        list.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
        list
    });

    let active_board = Memo::new(move |_| {
        let list = boards.get();
        match selected_board.get() {
            Some(d) => list.iter().find(|b| b.d_tag == d).cloned(),
            None => list.first().cloned(),
        }
    });

    let active_cards = Memo::new(move |_| {
        let Some(board) = active_board.get() else {
            return Vec::new();
        };
        visible_cards(&board, card_versions.get())
    });

    // -- View --------------------------------------------------------------------

    view! {
        <div class="mesh-bg min-h-[80vh] relative overflow-hidden">
            <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 relative z-10">
                {move || {
                    let label = zone_label.get();
                    let zone_href = format!("/forums/{}", category_slug());
                    view! {
                        <Breadcrumb items=vec![
                            BreadcrumbItem::link("Home", "/"),
                            BreadcrumbItem::link(label, zone_href),
                            BreadcrumbItem::current("Board"),
                        ] />
                    }
                }}

                <Show when=move || !kanban_enabled.get()>
                    <div class="glass-card p-8 text-center mt-6">
                        <h2 class="text-xl font-bold text-white mb-2">"No board here"</h2>
                        <p class="text-sm text-gray-400">
                            "This zone does not have a task board enabled. An operator can enable it with "
                            <code class="text-amber-400">"kanban = true"</code>
                            " on the zone."
                        </p>
                    </div>
                </Show>

                <Show when=move || kanban_enabled.get() && !has_zone_access.get()>
                    <div class="glass-card p-8 text-center mt-6">
                        <h2 class="text-xl font-bold text-white mb-2">"Access restricted"</h2>
                        <p class="text-sm text-gray-400">"You are not a member of this zone."</p>
                    </div>
                </Show>

                <Show when=move || kanban_enabled.get() && has_zone_access.get()>
                    // Header row: title + board picker + actions
                    <div class="flex items-center justify-between flex-wrap gap-3 mt-4 mb-6">
                        <h1 class="text-2xl sm:text-3xl font-bold candy-gradient">
                            {move || format!("{} — Task board", zone_label.get())}
                            // The active board's name — otherwise a single
                            // board's title is invisible (the picker only
                            // mounts with two or more boards), and a board
                            // created with a task-like name looks lost.
                            {move || {
                                active_board
                                    .get()
                                    .map(|b| {
                                        view! {
                                            <span class="block text-sm font-normal text-gray-400 mt-1">
                                                {b.title}
                                            </span>
                                        }
                                    })
                            }}
                        </h1>
                        <div class="flex items-center gap-2">
                            <Show when=move || { boards.get().len() > 1 }>
                                <select
                                    class="bg-gray-900 border border-gray-600 rounded-lg px-3 py-2 text-white text-sm za-focus"
                                    on:change=move |ev| {
                                        selected_board.set(Some(event_target_value(&ev)))
                                    }
                                >
                                    {move || {
                                        boards
                                            .get()
                                            .into_iter()
                                            .map(|b| {
                                                view! {
                                                    <option value=b.d_tag.clone()>{b.title.clone()}</option>
                                                }
                                            })
                                            .collect_view()
                                    }}
                                </select>
                            </Show>
                            <Show when=move || is_authed.get() && active_board.get().is_some()>
                                <button
                                    class="inline-flex items-center gap-1.5 bg-amber-500 hover:bg-amber-400 text-gray-900 font-semibold px-4 py-2 rounded-lg text-sm transition-colors"
                                    on:click=move |_| show_create_card.set(true)
                                >
                                    "+ Card"
                                </button>
                            </Show>
                            <Show when=move || is_authed.get()>
                                <button
                                    class="inline-flex items-center gap-1.5 text-sm text-gray-300 hover:text-white border border-gray-600 hover:border-gray-400 px-3 py-2 rounded-lg transition-colors"
                                    on:click=move |_| show_create_board.set(true)
                                >
                                    "New board"
                                </button>
                            </Show>
                        </div>
                    </div>

                    <Show when=move || loading.get()>
                        <div class="glass-card p-6 animate-pulse">
                            <div class="h-4 bg-gray-700 rounded w-1/3 mb-3"></div>
                            <div class="h-3 bg-gray-700 rounded w-2/3"></div>
                        </div>
                    </Show>

                    <Show when=move || !loading.get() && active_board.get().is_none()>
                        <div class="glass-card p-8 text-center">
                            <h3 class="text-lg font-bold text-white mb-2">"No board yet"</h3>
                            <p class="text-sm text-gray-400 mb-4">
                                "Create the zone's first task board — anyone in the zone can add and move cards."
                            </p>
                        </div>
                    </Show>

                    // Columns
                    <Show when=move || active_board.get().is_some()>
                        <div class="flex gap-4 overflow-x-auto pb-4 items-start">
                            {move || {
                                let Some(board) = active_board.get() else {
                                    return ().into_any();
                                };
                                let cards = active_cards.get();
                                let decisions_map = ctx.decisions.get();
                                let requests_map = ctx.approval_requests.get();
                                let admin = is_admin.get();
                                board
                                    .columns
                                    .iter()
                                    .map(|col| {
                                        let col_id = col.id.clone();
                                        let col_name = col.name.clone();
                                        let needs_approval = board.column_needs_approval(&col_id);
                                        // A card is always drawn in the column its
                                        // `s` tag names. A pending move is only a
                                        // badge there: nothing a writer copies onto
                                        // a card can relocate it.
                                        let col_cards: Vec<KanbanCard> = cards
                                            .iter()
                                            .filter(|c| c.column == col_id)
                                            .cloned()
                                            .collect();
                                        let count = col_cards.len();
                                        // Column drop target: consume the dragged
                                        // card and run the same gated move the
                                        // card's Move buttons use.
                                        let drop_col = col_id.clone();
                                        let drop_approval = needs_approval;
                                        let drop_board = board.clone();
                                        let on_drop = move |ev: leptos::ev::DragEvent| {
                                            ev.prevent_default();
                                            let Some(card) =
                                                ctx.dragging.try_update(|d| d.take()).flatten()
                                            else {
                                                return;
                                            };
                                            if card.column == drop_col {
                                                return;
                                            }
                                            let Some(signer) = auth_for_drop.get_signer() else {
                                                toasts.show(
                                                    "Not authenticated",
                                                    ToastVariant::Error,
                                                );
                                                return;
                                            };
                                            let relay = relay_for_dnd.get_value();
                                            let signer_pk = signer.public_key().to_string();
                                            let account_for_drop = auth_for_drop.pubkey().get_untracked();
                                            spawn_move(
                                                relay,
                                                signer,
                                                ctx,
                                                &drop_board,
                                                card,
                                                drop_col.clone(),
                                                drop_approval
                                                    && !signs_as_admin(
                                                        admin,
                                                        account_for_drop.as_deref(),
                                                        signer_pk.as_str(),
                                                    ),
                                            );
                                        };
                                        view! {
                                            <div
                                                class="flex-shrink-0 w-72 sm:w-80 bg-gray-900/60 border border-gray-700/60 rounded-xl p-3"
                                                on:dragover=move |ev: leptos::ev::DragEvent| {
                                                    ev.prevent_default()
                                                }
                                                on:drop=on_drop
                                            >
                                                <div class="flex items-center justify-between mb-3 px-1">
                                                    <h3 class="text-sm font-bold text-white uppercase tracking-wide">
                                                        {col_name}
                                                        {needs_approval
                                                            .then(|| {
                                                                view! {
                                                                    <span
                                                                        class="ml-1.5 text-amber-400"
                                                                        title="Entering this column requires an admin decision"
                                                                    >
                                                                        {"\u{1F512}"}
                                                                    </span>
                                                                }
                                                            })}
                                                    </h3>
                                                    <span class="text-xs text-gray-500">{count}</span>
                                                </div>
                                                <div class="space-y-2">
                                                    {col_cards
                                                        .into_iter()
                                                        .map(|card| {
                                                            // Same rules as the relay gate; the
                                                            // client has no admin set, so the
                                                            // signer check is left to the relay.
                                                            let pending_state = card
                                                                .pending_move
                                                                .as_ref()
                                                                .and_then(|(_, req)| {
                                                                    nostr_bbs_core::evaluate_pending_move(
                                                                        &card,
                                                                        requests_map.get(req),
                                                                        decisions_map
                                                                            .get(req)
                                                                            .map(Vec::as_slice)
                                                                            .unwrap_or(&[]),
                                                                        |_| true,
                                                                    )
                                                                })
                                                                ;
                                                            let pending_state = pending_view_state(
                                                                pending_state,
                                                                card.pending_move
                                                                    .as_ref()
                                                                    .and_then(|(_, req)| requests_map.get(req)),
                                                            );
                                                            view! {
                                                                <CardView
                                                                    card=card
                                                                    board=board.clone()
                                                                    columns=board.columns.clone()
                                                                    approval_columns=board.approval_columns.clone()
                                                                    pending_state=pending_state
                                                                    is_admin=admin
                                                                />
                                                            }
                                                        })
                                                        .collect_view()}
                                                </div>
                                            </div>
                                        }
                                    })
                                    .collect_view()
                                    .into_any()
                            }}
                        </div>
                    </Show>

                    // Create board form
                    <Show when=move || show_create_board.get()>
                        {move || {
                            zone_id
                                .get()
                                .map(|zid| {
                                    view! {
                                        <CreateBoardForm
                                            zone_id=zid
                                            on_close=Callback::new(move |()| {
                                                show_create_board.set(false)
                                            })
                                            on_created=Callback::new(move |()| {
                                                // Guide straight into card
                                                // creation: the + Card form
                                                // mounts as soon as the new
                                                // board arrives from the relay.
                                                show_create_card.set(true)
                                            })
                                        />
                                    }
                                })
                        }}
                    </Show>

                    // Create card form
                    <Show when=move || show_create_card.get()>
                        {move || {
                            active_board
                                .get()
                                .map(|board| {
                                    view! {
                                        <CreateCardForm
                                            board=board
                                            on_close=Callback::new(move |()| {
                                                show_create_card.set(false)
                                            })
                                        />
                                    }
                                })
                        }}
                    </Show>
                </Show>
            </div>
        </div>
    }
}

// -- Card ------------------------------------------------------------------------

/// Collapsed-card assignee line: nicknames (abridged key while unresolved),
/// each followed by its key hint in brackets when another member shares the
/// nickname. Tracked, so names fill in as profiles arrive.
fn assignee_summary(assignees: &[String]) -> String {
    assignees
        .iter()
        .map(|pk| {
            let name = crate::components::user_display::use_display_name_tracked(pk);
            match member_key_hint_tracked(pk, assignees) {
                Some(hint) => format!("{name} ({hint})"),
                None => name,
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[component]
fn CardView(
    card: KanbanCard,
    board: KanbanBoard,
    columns: Vec<BoardColumn>,
    approval_columns: Vec<String>,
    pending_state: Option<PendingState>,
    is_admin: bool,
) -> impl IntoView {
    let auth = use_auth();
    let toasts = use_toasts();
    let relay = expect_context::<RelayConnection>();
    let ctx = expect_context::<BoardCtx>();
    let my_pubkey = auth.pubkey();

    let expanded = RwSignal::new(false);
    let show_dispatch = RwSignal::new(false);
    let agent_input = RwSignal::new(String::new());
    // Inline edit form state, pre-filled from this card version.
    let editing = RwSignal::new(false);
    let edit_title = RwSignal::new(card.title.clone());
    let edit_desc = RwSignal::new(card.description.clone());
    let edit_due = RwSignal::new(card.due.map(due_to_input_value).unwrap_or_default());
    // Two-step delete confirmation.
    let del_confirm = RwSignal::new(false);

    let title = card.title.clone();
    let description = card.description.clone();
    let due = card.due;
    let assignees = card.assignees.clone();
    let request_id = card.pending_move.as_ref().map(|(_, r)| r.clone());
    let pending_target = card.pending_move.as_ref().map(|(t, _)| t.clone());

    let notes = Memo::new({
        let card = card.clone();
        move |_| {
            ctx.intents.with(|intents| {
                ctx.decisions.with(|decisions| {
                    ctx.approval_requests
                        .with(|requests| card_notes(&card, intents, decisions, requests))
                })
            })
        }
    });

    // Once, when the card is first opened: what the relay holds about this card.
    let lookup = StoredValue::new(None::<String>);
    let end_lookup = {
        let relay = relay.clone();
        move || {
            if let Some(id) = lookup.try_update_value(Option::take).flatten() {
                relay.unsubscribe(&id);
            }
        }
    };
    on_cleanup(end_lookup.clone());
    Effect::new({
        let relay = relay.clone();
        let filters = card_filters(&card.board, &card.d_tag, request_id.as_deref());
        move |asked: Option<bool>| {
            let asked = asked.unwrap_or(false);
            if asked || !expanded.get() {
                return asked;
            }
            let end_lookup = end_lookup.clone();
            let id = relay.subscribe_with_receipt(
                filters.clone(),
                Rc::new(move |event: NostrEvent| match event.kind {
                    KIND_AGENT_INTENT => ctx.intents.update(|list| keep_newest(list, event)),
                    _ => ctx.take_decision(event),
                }),
                // Only an answer to the signed-in reader is the whole of it. The
                // subscription is ended after the relay's own callback returns.
                Rc::new(move |authenticated| {
                    if authenticated {
                        let end_lookup = end_lookup.clone();
                        wasm_bindgen_futures::spawn_local(async move { end_lookup() });
                    }
                }),
            );
            lookup.set_value(Some(id));
            true
        }
    });

    let due_label = due.map(|ts| {
        let d = js_sys::Date::new_0();
        d.set_time((ts as f64) * 1000.0);
        format!(
            "Due {:04}-{:02}-{:02}",
            d.get_full_year(),
            d.get_month() + 1,
            d.get_date()
        )
    });

    // Republish a card version. Shared by move/claim/finalise below.
    let publish_card = {
        let relay = relay.clone();
        move |input: CardInput, ok_msg: &'static str| {
            let Some(signer) = auth.get_signer() else {
                toasts.show("Not authenticated", ToastVariant::Error);
                return;
            };
            let relay = relay.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match nostr_bbs_core::create_card_signer(signer.as_ref(), &input).await {
                    Ok(event) => publish_with_toast(&relay, toasts, &event, ok_msg),
                    Err(e) => toasts.show(format!("Card failed: {e}"), ToastVariant::Error),
                }
            });
        }
    };

    // Copy-able handle so nested Show children (edit form, delete confirm,
    // assignee rows) capture an arena key instead of moving the closure.
    let publish_card_sv = StoredValue::new_local(publish_card.clone());
    let card_sv = StoredValue::new_local(card.clone());

    // Move: approval-gated targets raise a 31402 and mark the card pending
    // (admins move directly). Shared logic with column drag-and-drop.
    let move_to = {
        let relay = relay.clone();
        let card = card.clone();
        let board = board.clone();
        let approval_columns = approval_columns.clone();
        move |target_col: String| {
            let Some(signer) = auth.get_signer() else {
                toasts.show("Not authenticated", ToastVariant::Error);
                return;
            };
            let account = auth.pubkey().get_untracked();
            let needs_approval = approval_columns.contains(&target_col)
                && !signs_as_admin(is_admin, account.as_deref(), signer.public_key());
            spawn_move(
                relay.clone(),
                signer,
                ctx,
                &board,
                card.clone(),
                target_col,
                needs_approval,
            );
        }
    };

    // Admin decision on the pending request. `reasoning` is the admin's
    // rationale, sent when the relay will require one (see `needs_rationale`).
    //
    // What an approver is shown, and may sign for: the card the request names,
    // as this board shows it.
    let to_approve = StoredValue::new({
        let board = board.clone();
        move |request_id: &str| {
            ctx.approval_requests.with(|all| {
                let request = all.get(request_id)?;
                Some(ctx.versions.with(|v| shown_move(&board, v, request)))
            })
        }
    });
    let decide = {
        let relay = relay.clone();
        move |request_id: String, approve: bool, reasoning: Option<String>| {
            let Some(request) = ctx
                .approval_requests
                .get_untracked()
                .get(&request_id)
                .cloned()
            else {
                toasts.show("Request not found yet", ToastVariant::Error);
                return;
            };
            if nostr_bbs_core::kanban_request_predates_namespace(&request) {
                toasts.show(OUTDATED_REQUEST_NOTICE, ToastVariant::Error);
                return;
            }
            if approve {
                let shown = untrack(|| to_approve.with_value(|f| f(&request_id)));
                if let Some(Err(refusal)) = shown {
                    toasts.show(refusal.message(), ToastVariant::Error);
                    return;
                }
            }
            let Some(signer) = auth.get_signer() else {
                toasts.show("Not authenticated", ToastVariant::Error);
                return;
            };
            let relay = relay.clone();
            wasm_bindgen_futures::spawn_local(async move {
                // FR2.2: refuse here what the relay would refuse, and say why.
                let required = nostr_bbs_client_core::relay::info::nip11()
                    .await
                    .is_ok_and(|doc| {
                        nostr_bbs_client_core::utils::governance_view::request_needs_rationale(
                            &doc, &request,
                        )
                    });
                let reasoning = reasoning.filter(|r| !r.trim().is_empty());
                if required
                    && reasoning.as_deref().map_or(0, |r| r.trim().chars().count())
                        < nostr_bbs_core::governance::MIN_HUMAN_RATIONALE_CHARS
                {
                    toasts.show(
                        format!(
                            "This decision needs a rationale of at least {} characters.",
                            nostr_bbs_core::governance::MIN_HUMAN_RATIONALE_CHARS
                        ),
                        ToastVariant::Error,
                    );
                    return;
                }
                match nostr_bbs_core::create_card_approval_response_with_reasoning_signer(
                    signer.as_ref(),
                    &request,
                    approve,
                    reasoning.as_deref(),
                )
                .await
                {
                    Ok(response) => publish_with_toast(
                        &relay,
                        toasts,
                        &response,
                        if approve { "Approved" } else { "Rejected" },
                    ),
                    Err(e) => toasts.show(format!("Decision failed: {e}"), ToastVariant::Error),
                }
            });
        }
    };

    // Finalise a resolved pending move (anyone in the zone can tidy).
    let finalise = {
        let publish_card = publish_card.clone();
        let card = card.clone();
        move |state: PendingState| {
            let Some((target_col, _)) = card.pending_move.clone() else {
                return;
            };
            let mut input = input_from(&card);
            input.pending_move = None;
            if state == PendingState::Approved {
                input.column = target_col;
                input.rank = now_secs() as i64;
            }
            publish_card(input, "Card updated");
        }
    };

    // Claim: add my pubkey to assignees.
    let claim = {
        let publish_card = publish_card.clone();
        let card = card.clone();
        move |_| {
            let Some(me) = my_pubkey.get_untracked() else {
                return;
            };
            if card.assignees.contains(&me) {
                toasts.show("Already assigned", ToastVariant::Info);
                return;
            }
            let mut input = input_from(&card);
            input.assignees.push(me);
            publish_card(input, "Card claimed");
        }
    };

    // Dispatch to agent: kind-38000 agent intent.
    let dispatch = {
        let relay = relay.clone();
        let card = card.clone();
        move |agent_pubkey: String| {
            let Some(signer) = auth.get_signer() else {
                toasts.show("Not authenticated", ToastVariant::Error);
                return;
            };
            let relay = relay.clone();
            let card = card.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match nostr_bbs_core::create_agent_intent_signer(
                    signer.as_ref(),
                    &card,
                    &agent_pubkey,
                    "",
                )
                .await
                {
                    Ok(intent) => {
                        publish_with_toast(&relay, toasts, &intent, "Task dispatched to agent")
                    }
                    Err(e) => toasts.show(format!("Dispatch failed: {e}"), ToastVariant::Error),
                }
            });
        }
    };

    // Due date → zone calendar (kind 31923 linked back to the card).
    let add_to_calendar = {
        let relay = relay.clone();
        let card = card.clone();
        move |_| {
            let Some(signer) = auth.get_signer() else {
                toasts.show("Not authenticated", ToastVariant::Error);
                return;
            };
            let relay = relay.clone();
            let card = card.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match nostr_bbs_core::create_card_due_event_signer(signer.as_ref(), &card).await {
                    Ok(event) => publish_with_toast(
                        &relay,
                        toasts,
                        &event,
                        "Due date added to zone calendar",
                    ),
                    Err(e) => toasts.show(format!("Calendar failed: {e}"), ToastVariant::Error),
                }
            });
        }
    };

    // The Move buttons are off while a move of this card waits for the relay.
    let waits_for = StoredValue::new(card_key(&card));
    let move_waits = move || {
        waits_for
            .with_value(|key| ctx.waiting.on(key))
            .then_some("true")
    };

    let card_column = card.column.clone();
    let card_for_drag = card.clone();

    view! {
        <div
            class="glass-card p-3 border border-gray-700/50 hover:border-gray-500/60 transition-colors cursor-grab active:cursor-grabbing"
            draggable="true"
            on:dragstart=move |ev: leptos::ev::DragEvent| {
                // Firefox requires dataTransfer payload to initiate a drag; the
                // real state rides the shared `dragging` signal.
                if let Some(dt) = ev.data_transfer() {
                    let _ = dt.set_data("text/plain", &card_for_drag.d_tag);
                }
                ctx.dragging.set(Some(card_for_drag.clone()));
            }
            on:dragend=move |_| ctx.dragging.set(None)
        >
            <button class="w-full text-left" on:click=move |_| expanded.update(|e| *e = !*e)>
                <div class="flex items-start justify-between gap-2">
                    <span class="font-medium text-white text-sm leading-snug">{title.clone()}</span>
                    {match pending_state {
                        Some(PendingState::Awaiting) => Some(
                            view! {
                                <span class="text-[10px] uppercase tracking-wide bg-amber-500/20 text-amber-400 rounded-full px-2 py-0.5 flex-shrink-0">
                                    "pending"
                                </span>
                            }
                                .into_any(),
                        ),
                        Some(PendingState::Approved) => Some(
                            view! {
                                <span class="text-[10px] uppercase tracking-wide bg-emerald-500/20 text-emerald-400 rounded-full px-2 py-0.5 flex-shrink-0">
                                    "approved"
                                </span>
                            }
                                .into_any(),
                        ),
                        Some(PendingState::Rejected) => Some(
                            view! {
                                <span class="text-[10px] uppercase tracking-wide bg-red-500/20 text-red-400 rounded-full px-2 py-0.5 flex-shrink-0">
                                    "rejected"
                                </span>
                            }
                                .into_any(),
                        ),
                        Some(PendingState::Outdated) => Some(
                            view! {
                                <span class="text-[10px] uppercase tracking-wide bg-gray-500/20 text-gray-300 rounded-full px-2 py-0.5 flex-shrink-0">
                                    "ask again"
                                </span>
                            }
                                .into_any(),
                        ),
                        None => None,
                    }}
                </div>
                <div class="flex items-center gap-2 mt-1.5 flex-wrap">
                    {due_label
                        .map(|label| {
                            view! {
                                <span class="text-[11px] text-gray-400 bg-gray-800/80 rounded px-1.5 py-0.5">
                                    {label}
                                </span>
                            }
                        })}
                    // Plain text: this sits inside the expand button, so no
                    // nested copy controls — the expanded row carries those.
                    {(!assignees.is_empty())
                        .then(|| {
                            let assignees = assignees.clone();
                            view! {
                                <span class="text-[11px] text-gray-400 truncate">
                                    {move || assignee_summary(&assignees)}
                                </span>
                            }
                        })}
                </div>
            </button>

            <Show when=move || expanded.get()>
                <div class="mt-2 pt-2 border-t border-gray-700/50 space-y-2">
                    {(!description.is_empty())
                        .then(|| render_description(&description))}

                    // What people remarked on what they did with this card.
                    {move || {
                        notes
                            .get()
                            .into_iter()
                            .map(|n| {
                                view! {
                                    <div class="text-[11px] text-gray-300 min-w-0">
                                        <span class="text-gray-500">{n.act}" by "</span>
                                        <MemberName pubkey=n.signer.clone() peers=Vec::new() />
                                        {signer_note_view(&n.note)}
                                    </div>
                                }
                            })
                            .collect_view()
                    }}

                    // Assignees: nickname chips with remove, plus a
                    // type-to-search picker. The card still stores pubkeys.
                    <div class="flex items-center gap-1.5 flex-wrap">
                        <span class="text-[11px] text-gray-500">"Assignees:"</span>
                        {card
                            .assignees
                            .iter()
                            .map(|pk| {
                                let pk_full = pk.clone();
                                let peers: Vec<String> = card
                                    .assignees
                                    .iter()
                                    .filter(|p| *p != pk)
                                    .cloned()
                                    .collect();
                                view! {
                                    <span class="inline-flex items-center gap-1 text-[11px] text-gray-300 bg-gray-800 rounded-full px-2 py-0.5">
                                        <MemberName pubkey=pk.clone() peers=peers />
                                        <button
                                            class="text-gray-500 hover:text-red-400"
                                            title="Remove assignee"
                                            on:click=move |_| {
                                                let card = card_sv.get_value();
                                                let mut input = input_from(&card);
                                                input.assignees.retain(|a| *a != pk_full);
                                                publish_card_sv
                                                    .with_value(|p| p(input, "Assignee removed"));
                                            }
                                        >
                                            {"\u{00d7}"}
                                        </button>
                                    </span>
                                }
                            })
                            .collect_view()}
                        <MemberPicker
                            exclude=card.assignees.clone()
                            placeholder="Assign by nickname\u{2026}"
                            on_pick=Callback::new(move |pk: String| {
                                let card = card_sv.get_value();
                                if card.assignees.iter().any(|a| a.eq_ignore_ascii_case(&pk)) {
                                    toasts.show("Already assigned", ToastVariant::Info);
                                    return;
                                }
                                let mut input = input_from(&card);
                                input.assignees.push(pk);
                                publish_card_sv.with_value(|p| p(input, "Assignee added"));
                            })
                        />
                    </div>

                    // Pending decision row
                    {match (pending_state, request_id.clone(), pending_target.clone()) {
                        (Some(PendingState::Awaiting), Some(req), Some(target)) => {
                            let decide_a = decide.clone();
                            let decide_r = decide.clone();
                            let req_r = req.clone();
                            // Ask for a rationale only when the relay will
                            // require one: its NIP-11 says `enforce` and the
                            // tier it will store is high or critical. With
                            // `warn` (today's default) this stays false.
                            let rationale = RwSignal::new(String::new());
                            let needs_rationale = RwSignal::new(false);
                            if is_admin {
                                if let Some(request) =
                                    ctx.approval_requests.get_untracked().get(&req).cloned()
                                {
                                    wasm_bindgen_futures::spawn_local(async move {
                                        if let Ok(doc) = nostr_bbs_client_core::relay::info::nip11().await {
                                            let needed = nostr_bbs_client_core::utils::governance_view::request_needs_rationale(
                                                &doc, &request,
                                            );
                                            let _ = needs_rationale.try_set(needed);
                                        }
                                    });
                                }
                            }
                            let reasoning = move || {
                                needs_rationale
                                    .get_untracked()
                                    .then(|| rationale.get_untracked())
                            };
                            Some(
                                view! {
                                    <div class="flex items-center gap-2 flex-wrap">
                                        <span class="text-[11px] text-amber-400">
                                            {format!("Awaiting approval \u{2192} {target}")}
                                        </span>
                                        {is_admin.then(|| {
                                            let req = req.clone();
                                            move || to_approve.with_value(|f| f(&req)).map(approver_view)
                                        })}
                                        <Show when=move || is_admin && needs_rationale.get()>
                                            <textarea
                                                class="w-full text-[11px] bg-gray-900 border border-gray-600 rounded px-2 py-1 text-gray-100"
                                                rows="2"
                                                placeholder=format!(
                                                    "Rationale (required at this tier, at least {} characters)",
                                                    nostr_bbs_core::governance::MIN_HUMAN_RATIONALE_CHARS
                                                )
                                                prop:value=move || rationale.get()
                                                on:input=move |ev| rationale.set(event_target_value(&ev))
                                            />
                                        </Show>
                                        <Show when=move || is_admin>
                                            <button
                                                class="text-[11px] bg-emerald-600 hover:bg-emerald-500 text-white rounded px-2 py-1"
                                                on:click={
                                                    let decide_a = decide_a.clone();
                                                    let req_a = req.clone();
                                                    move |_| decide_a(req_a.clone(), true, reasoning())
                                                }
                                            >
                                                "Approve"
                                            </button>
                                            <button
                                                class="text-[11px] bg-red-600 hover:bg-red-500 text-white rounded px-2 py-1"
                                                on:click={
                                                    let decide_r = decide_r.clone();
                                                    let req_r = req_r.clone();
                                                    move |_| decide_r(req_r.clone(), false, reasoning())
                                                }
                                            >
                                                "Reject"
                                            </button>
                                        </Show>
                                    </div>
                                }
                                    .into_any(),
                            )
                        }
                        (Some(PendingState::Outdated), _, Some(target)) => {
                            let ask_again = move_to.clone();
                            Some(
                                view! {
                                    <div class="flex items-center gap-2 flex-wrap">
                                        <span class="text-[11px] text-gray-300">
                                            {OUTDATED_REQUEST_NOTICE}
                                        </span>
                                        <button
                                            class="text-[11px] text-gray-300 hover:text-white border border-gray-600 rounded px-2 py-1 aria-disabled:opacity-50"
                                            aria-disabled=move_waits
                                            on:click={
                                                let target = target.clone();
                                                move |_| ask_again(target.clone())
                                            }
                                        >
                                            {format!("Ask again \u{2192} {target}")}
                                        </button>
                                    </div>
                                }
                                    .into_any(),
                            )
                        }
                        (Some(state @ (PendingState::Approved | PendingState::Rejected)), _, _) => {
                            let finalise = finalise.clone();
                            Some(
                                view! {
                                    <button
                                        class="text-[11px] text-gray-300 hover:text-white border border-gray-600 rounded px-2 py-1"
                                        on:click=move |_| finalise(state)
                                    >
                                        {if state == PendingState::Approved {
                                            "Finalise move"
                                        } else {
                                            "Dismiss rejection"
                                        }}
                                    </button>
                                }
                                    .into_any(),
                            )
                        }
                        _ => None,
                    }}

                    // Move buttons
                    <div class="flex items-center gap-1.5 flex-wrap">
                        <span class="text-[11px] text-gray-500">"Move:"</span>
                        {columns
                            .iter()
                            .filter(|c| c.id != card_column)
                            .map(|c| {
                                let move_to = move_to.clone();
                                let target = c.id.clone();
                                view! {
                                    <button
                                        class="text-[11px] text-gray-300 hover:text-white bg-gray-800 hover:bg-gray-700 rounded px-2 py-1 aria-disabled:opacity-50"
                                        aria-disabled=move_waits
                                        on:click=move |_| move_to(target.clone())
                                    >
                                        {c.name.clone()}
                                    </button>
                                }
                            })
                            .collect_view()}
                    </div>

                    // Actions row
                    <div class="flex items-center gap-1.5 flex-wrap">
                        <button
                            class="text-[11px] text-gray-300 hover:text-white bg-gray-800 hover:bg-gray-700 rounded px-2 py-1"
                            on:click={
                                let claim = claim.clone();
                                move |ev| claim(ev)
                            }
                        >
                            "Claim"
                        </button>
                        {due.is_some()
                            .then(|| {
                                let add_to_calendar = add_to_calendar.clone();
                                view! {
                                    <button
                                        class="text-[11px] text-gray-300 hover:text-white bg-gray-800 hover:bg-gray-700 rounded px-2 py-1"
                                            on:click=add_to_calendar
                                    >
                                        "Add to calendar"
                                    </button>
                                }
                            })}
                        <button
                            class="text-[11px] text-gray-300 hover:text-white bg-gray-800 hover:bg-gray-700 rounded px-2 py-1"
                            on:click=move |_| show_dispatch.update(|s| *s = !*s)
                        >
                            "Send to agent"
                        </button>
                        <button
                            class="text-[11px] text-gray-300 hover:text-white bg-gray-800 hover:bg-gray-700 rounded px-2 py-1"
                            on:click=move |_| editing.update(|e| *e = !*e)
                        >
                            "Edit"
                        </button>
                        {move || {
                            if del_confirm.get() {
                                view! {
                                    <button
                                        class="text-[11px] bg-red-600 hover:bg-red-500 text-white rounded px-2 py-1"
                                        on:click=move |_| {
                                            let card = card_sv.get_value();
                                            let mut input = input_from(&card);
                                            input.deleted = true;
                                            input.pending_move = None;
                                            publish_card_sv
                                                .with_value(|p| p(input, "Card deleted"));
                                        }
                                    >
                                        "Confirm delete"
                                    </button>
                                }
                                    .into_any()
                            } else {
                                view! {
                                    <button
                                        class="text-[11px] text-red-400 hover:text-red-300 bg-gray-800 hover:bg-gray-700 rounded px-2 py-1"
                                        on:click=move |_| del_confirm.set(true)
                                    >
                                        "Delete"
                                    </button>
                                }
                                    .into_any()
                            }
                        }}
                    </div>

                    // Inline edit form (title / description / due date).
                    <Show when=move || editing.get()>
                        <div class="space-y-1.5 bg-gray-900/60 border border-gray-700/60 rounded-lg p-2">
                            <input
                                type="text"
                                maxlength="120"
                                prop:value=move || edit_title.get()
                                on:input=move |ev| edit_title.set(event_target_value(&ev))
                                class="w-full bg-gray-900 border border-gray-600 rounded px-2 py-1 text-xs text-white za-focus"
                            />
                            <textarea
                                placeholder="Description — lines starting with \"- \" render as bullets"
                                prop:value=move || edit_desc.get()
                                on:input=move |ev| edit_desc.set(event_target_value(&ev))
                                class="w-full bg-gray-900 border border-gray-600 rounded px-2 py-1 text-xs text-white placeholder-gray-500 za-focus h-16"
                            ></textarea>
                            <input
                                type="datetime-local"
                                prop:value=move || edit_due.get()
                                on:input=move |ev| edit_due.set(event_target_value(&ev))
                                class="w-full bg-gray-900 border border-gray-600 rounded px-2 py-1 text-xs text-white za-focus"
                            />
                            <div class="flex gap-1.5">
                                <button
                                    class="text-[11px] bg-amber-500 hover:bg-amber-400 text-gray-900 font-semibold rounded px-2 py-1"
                                    on:click=move |_| {
                                        let t = edit_title.get_untracked().trim().to_string();
                                        if t.is_empty() {
                                            toasts.show(
                                                "Card needs a title",
                                                ToastVariant::Error,
                                            );
                                            return;
                                        }
                                        let card = card_sv.get_value();
                                        let mut input = input_from(&card);
                                        input.title = t;
                                        input.description = edit_desc.get_untracked();
                                        input.due =
                                            input_value_to_due(&edit_due.get_untracked());
                                        publish_card_sv.with_value(|p| p(input, "Card updated"));
                                        editing.set(false);
                                    }
                                >
                                    "Save"
                                </button>
                                <button
                                    class="text-[11px] text-gray-400 hover:text-white px-2 py-1"
                                    on:click=move |_| editing.set(false)
                                >
                                    "Cancel"
                                </button>
                            </div>
                        </div>
                    </Show>

                    // Agent dispatch inline row. Wrapped in an interpolation
                    // block so the nested Show's children closure captures a
                    // per-run CLONE of `dispatch`, keeping the outer children
                    // closure `Fn` (not `FnOnce`).
                    {
                        let dispatch = dispatch.clone();
                        view! {
                            <Show when=move || show_dispatch.get()>
                                <div class="flex items-center gap-1.5">
                                    <input
                                        type="text"
                                        placeholder="Agent pubkey (hex)"
                                        prop:value=move || agent_input.get()
                                        on:input=move |ev| agent_input.set(event_target_value(&ev))
                                        class="flex-1 bg-gray-900 border border-gray-600 rounded px-2 py-1 text-[11px] text-white placeholder-gray-500 za-focus"
                                    />
                                    <button
                                        class="text-[11px] bg-amber-500 hover:bg-amber-400 text-gray-900 font-semibold rounded px-2 py-1"
                                        on:click={
                                            let dispatch = dispatch.clone();
                                            move |_| {
                                                let agent =
                                                    agent_input.get_untracked().trim().to_string();
                                                if agent.len() == 64 {
                                                    dispatch(agent);
                                                    show_dispatch.set(false);
                                                } else {
                                                    toasts.show(
                                                        "Agent pubkey must be 64 hex chars",
                                                        ToastVariant::Error,
                                                    );
                                                }
                                            }
                                        }
                                    >
                                        "Send"
                                    </button>
                                </div>
                            </Show>
                        }
                    }
                </div>
            </Show>
        </div>
    }
}

// -- Create board form ---------------------------------------------------------------

#[component]
fn CreateBoardForm(
    zone_id: String,
    on_close: Callback<()>,
    on_created: Callback<()>,
) -> impl IntoView {
    let auth = use_auth();
    let toasts = use_toasts();
    let relay = expect_context::<RelayConnection>();

    let title = RwSignal::new(String::new());
    let approval_done = RwSignal::new(true);
    let submitting = RwSignal::new(false);

    let submit = move |_| {
        let t = title.get_untracked().trim().to_string();
        if t.is_empty() {
            toasts.show("Board needs a title", ToastVariant::Error);
            return;
        }
        let Some(signer) = auth.get_signer() else {
            toasts.show("Not authenticated", ToastVariant::Error);
            return;
        };
        submitting.set(true);
        let zone = zone_id.clone();
        let approval: Vec<String> = if approval_done.get_untracked() {
            vec!["done".to_string()]
        } else {
            Vec::new()
        };
        let relay = relay.clone();
        wasm_bindgen_futures::spawn_local(async move {
            let columns = vec![
                ("todo".to_string(), "To do".to_string()),
                ("doing".to_string(), "Doing".to_string()),
                ("done".to_string(), "Done".to_string()),
            ];
            match nostr_bbs_core::create_board_signer(
                signer.as_ref(),
                &t,
                "",
                &columns,
                &approval,
                &[],
                Some(&zone),
                None,
            )
            .await
            {
                Ok(event) => {
                    publish_with_toast(&relay, toasts, &event, "Board created");
                    on_created.run(());
                    // `on_close` unmounts this form and disposes its signals —
                    // do NOT touch `submitting` after this, even via try_set:
                    // the write re-notifies the disposed `disabled` effect and
                    // panics the WASM runtime.
                    on_close.run(());
                }
                Err(e) => {
                    toasts.show(format!("Board failed: {e}"), ToastVariant::Error);
                    // Error path: form is still mounted, re-enable the button.
                    let _ = submitting.try_set(false);
                }
            }
        });
    };

    view! {
        <div class="glass-card p-5 mt-4 space-y-3 max-w-md">
            <h3 class="text-lg font-semibold text-white">"New board"</h3>
            <input
                type="text"
                maxlength="80"
                placeholder="Board name (e.g. Sprint board) — you add task cards next"
                prop:value=move || title.get()
                on:input=move |ev| title.set(event_target_value(&ev))
                class="w-full bg-gray-900 border border-gray-600 rounded-lg px-3 py-2 text-white placeholder-gray-500 za-focus"
            />
            <label class="flex items-center gap-2 text-sm text-gray-300">
                <input
                    type="checkbox"
                    prop:checked=move || approval_done.get()
                    on:change=move |ev| approval_done.set(event_target_checked(&ev))
                />
                "\"Done\" requires admin approval (decision broker)"
            </label>
            <p class="text-xs text-gray-500">
                "This names the BOARD, not a task. It starts with To do / Doing / Done columns; the card form opens right after so you can add your first task."
            </p>
            <div class="flex gap-2">
                <button
                    class="bg-amber-500 hover:bg-amber-400 text-gray-900 font-semibold px-4 py-2 rounded-lg text-sm disabled:opacity-50"
                    disabled=move || submitting.try_get().unwrap_or(false)
                    on:click=submit
                >
                    "Create board"
                </button>
                <button
                    class="text-sm text-gray-400 hover:text-white px-3 py-2"
                    on:click=move |_| on_close.run(())
                >
                    "Cancel"
                </button>
            </div>
        </div>
    }
}

// -- Create card form ----------------------------------------------------------------

#[component]
fn CreateCardForm(board: KanbanBoard, on_close: Callback<()>) -> impl IntoView {
    let auth = use_auth();
    let toasts = use_toasts();
    let relay = expect_context::<RelayConnection>();

    let title = RwSignal::new(String::new());
    let description = RwSignal::new(String::new());
    let due_input = RwSignal::new(String::new());

    let first_col = board
        .columns
        .first()
        .map(|c| c.id.clone())
        .unwrap_or_else(|| "todo".to_string());
    let board_coord = board.coord();
    let zone = board.zone.clone();

    let submit = move |_| {
        let t = title.get_untracked().trim().to_string();
        if t.is_empty() {
            toasts.show("Card needs a title", ToastVariant::Error);
            return;
        }
        let Some(signer) = auth.get_signer() else {
            toasts.show("Not authenticated", ToastVariant::Error);
            return;
        };
        // datetime-local -> unix seconds
        let due = {
            let raw = due_input.get_untracked();
            if raw.is_empty() {
                None
            } else {
                let ms = js_sys::Date::new(&wasm_bindgen::JsValue::from_str(&raw)).get_time();
                if ms.is_nan() {
                    None
                } else {
                    Some((ms / 1000.0) as u64)
                }
            }
        };
        let input = CardInput {
            d_tag: None,
            board: board_coord.clone(),
            title: t,
            description: description.get_untracked(),
            column: first_col.clone(),
            rank: now_secs() as i64,
            assignees: Vec::new(),
            due,
            zone: zone.clone(),
            pending_move: None,
            deleted: false,
        };
        let relay = relay.clone();
        wasm_bindgen_futures::spawn_local(async move {
            match nostr_bbs_core::create_card_signer(signer.as_ref(), &input).await {
                Ok(event) => {
                    publish_with_toast(&relay, toasts, &event, "Card created");
                    on_close.run(());
                }
                Err(e) => toasts.show(format!("Card failed: {e}"), ToastVariant::Error),
            }
        });
    };

    view! {
        <div class="glass-card p-5 mt-4 space-y-3 max-w-md">
            <h3 class="text-lg font-semibold text-white">"New card"</h3>
            <input
                type="text"
                maxlength="120"
                placeholder="Card title"
                prop:value=move || title.get()
                on:input=move |ev| title.set(event_target_value(&ev))
                class="w-full bg-gray-900 border border-gray-600 rounded-lg px-3 py-2 text-white placeholder-gray-500 za-focus"
            />
            <textarea
                placeholder="Description (optional)"
                prop:value=move || description.get()
                on:input=move |ev| description.set(event_target_value(&ev))
                class="w-full bg-gray-900 border border-gray-600 rounded-lg px-3 py-2 text-white placeholder-gray-500 za-focus h-20"
            ></textarea>
            <div>
                <label class="block text-sm text-gray-400 mb-1">"Due date (optional)"</label>
                <input
                    type="datetime-local"
                    prop:value=move || due_input.get()
                    on:input=move |ev| due_input.set(event_target_value(&ev))
                    class="w-full bg-gray-900 border border-gray-600 rounded-lg px-3 py-2 text-white za-focus"
                />
            </div>
            <div class="flex gap-2">
                <button
                    class="bg-amber-500 hover:bg-amber-400 text-gray-900 font-semibold px-4 py-2 rounded-lg text-sm"
                    on:click=submit
                >
                    "Add card"
                </button>
                <button
                    class="text-sm text-gray-400 hover:text-white px-3 py-2"
                    on:click=move |_| on_close.run(())
                >
                    "Cancel"
                </button>
            </div>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::{
        card_filters, card_notes, in_page_zone, keep_newest, pending_view_state, signs_as_admin,
        visible_cards, PendingState,
    };
    use nostr_bbs_core::event::NostrEvent;
    use nostr_bbs_core::{KanbanBoard, KanbanCard, PendingMoveState};

    fn request(d: &str) -> NostrEvent {
        NostrEvent {
            id: "11".repeat(32),
            pubkey: "22".repeat(32),
            created_at: 1,
            kind: 31402,
            tags: vec![vec!["d".into(), d.into()], vec!["k".into(), "30302".into()]],
            content: String::new(),
            sig: String::new(),
        }
    }

    fn board_event(zone: &str) -> NostrEvent {
        let mut e = request("board1");
        e.kind = 30301;
        e.tags = vec![
            vec!["d".into(), "board1".into()],
            vec!["col".into(), "todo".into(), "To do".into(), "0".into()],
            vec!["zone".into(), zone.into()],
        ];
        e
    }

    fn card_event(id: &str, at: u64, zone: Option<&str>, extra: Vec<Vec<String>>) -> NostrEvent {
        let mut e = request("card1");
        e.id = id.repeat(32);
        e.pubkey = id.repeat(32);
        e.created_at = at;
        e.kind = 30302;
        e.tags = vec![
            vec!["d".into(), "card1".into()],
            vec!["a".into(), format!("30301:{}:board1", "22".repeat(32))],
            vec!["s".into(), "todo".into()],
        ];
        e.tags.extend(zone.map(|z| vec!["zone".into(), z.into()]));
        e.tags.extend(extra);
        e
    }

    /// A card version in another zone than the page's, or in none, never
    /// reaches the page.
    #[test]
    fn the_page_takes_only_events_of_its_zone() {
        assert!(in_page_zone(&board_event("family"), "family"));
        assert!(in_page_zone(
            &card_event("33", 5, Some("family"), vec![]),
            "family"
        ));
        for zone in [None, Some("public")] {
            assert!(!in_page_zone(&card_event("44", 9, zone, vec![]), "family"));
        }
    }

    /// Nor does the board show one that did.
    #[test]
    fn a_board_shows_the_newest_version_in_its_own_zone() {
        let board = KanbanBoard::from_event(&board_event("family")).unwrap();
        let card = |e: NostrEvent| KanbanCard::from_event(&e).unwrap();
        let real = card(card_event("33", 5, Some("family"), vec![]));
        for zone in [None, Some("public")] {
            let deleted = vec![vec!["deleted".to_string(), "1".to_string()]];
            let stray = card(card_event("44", 9, zone, deleted));
            assert_eq!(
                visible_cards(&board, vec![real.clone(), stray]),
                vec![real.clone()]
            );
        }
        let deleted = vec![vec!["deleted".to_string(), "1".to_string()]];
        let gone = card(card_event("44", 9, Some("family"), deleted));
        assert!(visible_cards(&board, vec![real, gone]).is_empty());
    }

    /// The notes a card lists are those on tasks sent from it and on decisions
    /// about it, whichever way the decision says so.
    #[test]
    fn a_card_lists_the_notes_signed_on_it() {
        let board = format!("30301:{}:board1", "22".repeat(32));
        let card = card_event("33", 5, None, vec![]);
        let card = KanbanCard::from_event(&card).unwrap();
        let tag = |t: &[&str]| t.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let note = |text: &str| tag(&["note", text, "2026-01-31T09:30:00Z"]);
        let agent = "44".repeat(32);
        let intent = |id: &str, at: u64, card_d: &str, text: &str| {
            let mut e = request("x");
            (e.id, e.created_at, e.kind) = (id.into(), at, 38000);
            e.tags = vec![
                tag(&["p", &agent]),
                tag(&["actor", &agent]),
                tag(&["a", &format!("30302:{}:{card_d}", "33".repeat(32))]),
                tag(&["board", &board]),
                tag(&["card_d", card_d]),
                note(text),
            ];
            e
        };
        let decision = |id: &str, at: u64, action: &str, tags: Vec<Vec<String>>| {
            let mut e = request("kanban-approval:1");
            (e.id, e.created_at, e.kind) = (id.into(), at, 31403);
            e.content = format!(r#"{{"action":"{action}"}}"#);
            e.tags.extend(tags);
            e
        };
        let of_card = |d: &str| vec![tag(&["board", &board]), tag(&["card_d", d])];
        let mut asked = request("kanban-approval:1");
        asked.tags.extend(of_card("card1"));
        let requests = [("r1".to_string(), asked)].into();

        let mut named = vec![tag(&["e", "r0"]), note("named")];
        named.extend(of_card("card1"));
        let mut elsewhere = vec![tag(&["e", "r1"]), note("elsewhere")];
        elsewhere.extend(of_card("card2"));
        let decisions = [
            (
                "r1".to_string(),
                vec![
                    decision(
                        "d1",
                        8,
                        "approve",
                        vec![tag(&["e", "r1"]), note("by request")],
                    ),
                    decision("d2", 9, "approve", vec![tag(&["e", "r1"])]),
                    decision("d3", 9, "approve", elsewhere),
                ],
            ),
            ("r0".to_string(), vec![decision("d0", 6, "reject", named)]),
            (
                "r9".to_string(),
                vec![decision(
                    "d9",
                    9,
                    "approve",
                    vec![tag(&["e", "r9"]), note("unknown")],
                )],
            ),
        ]
        .into();
        let intents = [
            intent("i1", 7, "card1", "sent"),
            intent("i2", 9, "card2", "another card"),
            intent("i3", 9, "card1", "not\none line"),
        ];
        let seen = |intents: &[NostrEvent]| {
            card_notes(&card, intents, &decisions, &requests)
                .into_iter()
                .map(|n| (n.act, n.note.text))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            seen(&intents),
            [
                ("Approved", "by request".to_string()),
                ("Sent to an agent", "sent".to_string()),
                ("Rejected", "named".to_string()),
            ]
        );
        // However many tasks are sent, the newest few are listed, and they push no
        // decision off the card.
        let many: Vec<_> = (0..40)
            .map(|i| intent(&format!("m{i}"), 100 + i, "card1", &format!("{i}")))
            .collect();
        let listed: Vec<_> = seen(&many).into_iter().map(|(_, text)| text).collect();
        assert_eq!(
            listed,
            ["39", "38", "37", "36", "35", "by request", "named"]
        );

        // The same task sent again without its note: the old one goes, whichever
        // of the two arrives first.
        let sent = |id: &str, at: u64, text: Option<&str>| {
            let mut e = intent(id, at, "card1", text.unwrap_or_default());
            let parsed = nostr_bbs_core::parse_agent_intent(&e).unwrap();
            let version = "55".repeat(32);
            let d = nostr_bbs_core::agent_intent_d(&version, &parsed.agent, None, &e.content);
            e.tags.push(tag(&["card_version", &version]));
            e.tags.push(tag(&["d", &d]));
            e.tags.retain(|t| text.is_some() || t[0] != "note");
            e
        };
        let (old, new) = (sent("o", 200, Some("old")), sent("n", 201, None));
        for order in [[&old, &new], [&new, &old]] {
            let mut held = Vec::new();
            for event in order {
                keep_newest(&mut held, event.clone());
            }
            assert_eq!(held.len(), 1);
            assert!(!seen(&held)
                .iter()
                .any(|(act, _)| *act == "Sent to an agent"));
        }
        assert_eq!(seen(&[old])[0], ("Sent to an agent", "old".to_string()));
    }

    /// The relay is asked for this card's events, and for no more than some.
    #[test]
    fn a_cards_notes_are_looked_up_by_its_board_and_id() {
        let json =
            |request| serde_json::to_value(card_filters("30301:aa:b", "c1", request)).unwrap();
        let about = |kind: u64| {
            serde_json::json!({
                "kinds": [kind], "#board": ["30301:aa:b"], "#card_d": ["c1"], "limit": 20
            })
        };
        assert_eq!(json(None), serde_json::json!([about(38000), about(31403)]));
        assert_eq!(
            json(Some("r1"))[2],
            serde_json::json!({"kinds": [31403], "#e": ["r1"], "limit": 20})
        );
    }

    /// The page needs a browser: hold that a card's notes are shown only in the box
    /// for a signer's own words, under its label, and that they are looked up when
    /// the card is opened.
    #[test]
    fn a_card_shows_a_note_in_the_box_for_a_signers_words() {
        let page = include_str!("board.rs");
        let view = &page[page.find("\nfn CardView(").unwrap()..];
        let view = &view[..view.find("#[cfg(test)]").unwrap()];
        assert!(view.contains("{signer_note_view(&n.note)}"));
        assert_eq!(view.matches("n.note").count(), 1, "shown in no other way");
        assert!(view.contains("card_filters(&card.board, &card.d_tag, request_id.as_deref())"));
    }

    /// A kanban request stored before the `kanban-approval:` namespace cannot
    /// be decided from the card (the decision builder refuses it), so the card
    /// says so instead of offering Approve and Reject that only fail.
    #[test]
    fn an_awaiting_request_from_before_the_namespace_shows_as_outdated() {
        let legacy = request("3f2a9c");
        assert_eq!(
            pending_view_state(Some(PendingMoveState::Awaiting), Some(&legacy)),
            Some(PendingState::Outdated)
        );
    }

    #[test]
    fn a_namespaced_request_and_decided_legacy_requests_are_unchanged() {
        let current = request("kanban-approval:3f2a9c");
        assert_eq!(
            pending_view_state(Some(PendingMoveState::Awaiting), Some(&current)),
            Some(PendingState::Awaiting)
        );
        let legacy = request("3f2a9c");
        // A decision already made on a legacy request can still be finalised.
        assert_eq!(
            pending_view_state(Some(PendingMoveState::Approved), Some(&legacy)),
            Some(PendingState::Approved)
        );
        assert_eq!(
            pending_view_state(Some(PendingMoveState::Rejected), Some(&legacy)),
            Some(PendingState::Rejected)
        );
        assert_eq!(pending_view_state(None, Some(&legacy)), None);
        assert_eq!(
            pending_view_state(Some(PendingMoveState::Awaiting), None),
            Some(PendingState::Awaiting)
        );
    }

    #[test]
    fn admin_skips_the_request_flow_only_when_the_signer_is_the_account_key() {
        assert!(signs_as_admin(true, Some("ab12"), "AB12"));
        assert!(!signs_as_admin(true, Some("ab12"), "device-key"));
        assert!(!signs_as_admin(false, Some("ab12"), "ab12"));
        assert!(!signs_as_admin(true, None, "ab12"));
    }

    /// The page needs a browser: hold that a kanban request is shown by its card,
    /// and approved only when that may be.
    #[test]
    fn a_kanban_request_is_approved_only_as_shown() {
        let page = include_str!("board.rs");
        let page = &page[..page.find("#[cfg(test)]").unwrap()];
        let page = page.split_whitespace().collect::<Vec<_>>().join(" ");
        for lines in [
            r"if approve { let shown = untrack(|| to_approve.with_value(|f| f(&request_id))); if let Some(Err(refusal)) = shown { toasts.show(refusal.message(), ToastVariant::Error); return; } }",
            r"to_approve.with_value(|f| f(&req)).map(approver_view)",
            r"Ok(shown) => move_view(&shown).into_any(),",
        ] {
            assert!(page.contains(lines), "{lines}");
        }
    }
}
