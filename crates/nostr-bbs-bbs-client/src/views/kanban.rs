//! Per-zone Kanban Task Board (`#/z/<zone>/kanban`).
//!
//! Speaks Kanbanstr-compatible addressable kind-30301 (board) and kind-30302
//! (card) scoped by `["zone", id]` using `nostr_bbs_core::kanban`, with:
//! - Multi-author newest-wins card folding (`fold_board_cards`)
//! - Mobile-friendly column filter tabs + desktop horizontal column grid
//! - Create card, move card across columns (including approval-gated columns
//!   raising kind-31402 ActionRequest), and kind-38000 "Send to agent" dispatch!

use std::collections::HashMap;
use std::rc::Rc;

use leptos::prelude::*;
use nostr_bbs_client_core::auth::use_auth;
use nostr_bbs_client_core::relay::{Filter, NotConfirmed, RelayConnection};
use nostr_bbs_client_core::stores::kanban_ask::{ask_to_move, newest_version};
use nostr_bbs_client_core::stores::kanban_backlog::{new_card_column, with_backlog};
use nostr_bbs_client_core::stores::unanswered::{asked, send_once, settled, Waiting};
use nostr_bbs_client_core::stores::zones::{load_zones, resolve_zone_param};
use nostr_bbs_client_core::toast::{use_toasts, ToastVariant};
use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::kanban::{
    create_agent_intent_signer, create_card_signer, fold_board_cards, CardInput, KanbanBoard,
    KanbanCard, KIND_KANBAN_BOARD, KIND_KANBAN_CARD,
};

use crate::components::{AuthorChip, EmptyCard, MarkdownBody};
use crate::router::{use_router, Route};

/// The cards `board` shows, from every card version received.
fn visible_cards(board: &KanbanBoard, versions: Vec<KanbanCard>) -> Vec<KanbanCard> {
    let mut cards = fold_board_cards(board, versions);
    cards.retain(|c| !c.deleted);
    cards
}

/// A card for `board`, which gets a random name when it is signed.
fn new_card(
    board: String,
    title: String,
    description: String,
    column: String,
    zone: String,
) -> CardInput {
    CardInput {
        board,
        title,
        description,
        column,
        rank: 100,
        zone: Some(zone),
        ..CardInput::default()
    }
}

/// `card` moved to `target`.
fn moved_card(card: &KanbanCard, target: String) -> CardInput {
    CardInput {
        d_tag: Some(card.d_tag.clone()),
        board: card.board.clone(),
        title: card.title.clone(),
        description: card.description.clone(),
        column: target,
        rank: card.rank,
        assignees: card.assignees.clone(),
        due: card.due,
        zone: card.zone.clone(),
        pending_move: None,
        deleted: card.deleted,
    }
}

/// What the new-card form waits for.
const NEW_CARD: &str = "new card";

/// What the controls of `card` wait for.
fn card_key(card: &KanbanCard) -> String {
    asked(&[&card.board, &card.d_tag])
}

/// Whether `key` can name the agent of an intent: a hex public key.
fn is_agent_key(key: &str) -> bool {
    key.len() == 64
        && key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Per-zone Kanban board (`#/z/<zone>/kanban`).
#[component]
pub fn KanbanView(zone: String) -> impl IntoView {
    let router = use_router();
    let relay = expect_context::<RelayConnection>();
    let auth = use_auth();
    let toasts = use_toasts();

    let zones = load_zones();
    let resolved = resolve_zone_param(&zone, &zones).cloned();
    let zone_id = resolved
        .as_ref()
        .map(|z| z.id.clone())
        .unwrap_or_else(|| zone.clone());
    let zone_title = resolved
        .as_ref()
        .map(|z| z.label())
        .unwrap_or_else(|| zone.clone());

    let boards = RwSignal::new(HashMap::<String, KanbanBoard>::new());
    let raw_cards = RwSignal::new(Vec::<KanbanCard>::new());
    let selected_board = RwSignal::new(Option::<String>::None);
    let col_filter = RwSignal::new(Option::<String>::None);
    let show_new_card = RwSignal::new(false);
    let new_title = RwSignal::new(String::new());
    let new_desc = RwSignal::new(String::new());
    let new_col = RwSignal::new(String::new());
    let waiting = Waiting::default();

    // Subscribe to zone-scoped 30301 boards and 30302 cards.
    let zid_sub = zone_id.clone();
    let relay_sub = relay.clone();
    Effect::new(move |_| {
        let f_boards = Filter {
            kinds: Some(vec![KIND_KANBAN_BOARD, KIND_KANBAN_CARD]),
            limit: Some(500),
            ..Default::default()
        };
        let z_match = zid_sub.clone();
        let on_ev = Rc::new(move |ev: NostrEvent| {
            if let Some(b) = KanbanBoard::from_event(&ev).map(with_backlog) {
                if b.zone.as_deref() == Some(z_match.as_str()) {
                    let coord = b.coord();
                    boards.update(|m| {
                        let replace = m
                            .get(&coord)
                            .map(|old| b.created_at >= old.created_at)
                            .unwrap_or(true);
                        if replace {
                            m.insert(coord.clone(), b);
                        }
                    });
                    if selected_board.get_untracked().is_none() {
                        selected_board.set(Some(coord));
                    }
                }
            } else if let Some(c) = KanbanCard::from_event(&ev) {
                if c.zone.as_deref() == Some(z_match.as_str()) {
                    raw_cards.update(|list| {
                        if !list.iter().any(|x| x.id == c.id) {
                            list.push(c);
                        }
                    });
                }
            }
        });
        let sub_id = relay_sub.subscribe(vec![f_boards], on_ev, None);
        let r_clean = relay_sub.clone();
        on_cleanup(move || r_clean.unsubscribe(&sub_id));
    });

    let zid_create = zone_id.clone();
    let relay_create = relay.clone();
    let create_card = move |_| {
        let title = new_title.get_untracked().trim().to_string();
        if title.is_empty() {
            return;
        }
        let Some(signer) = auth.get_signer() else {
            toasts.show("Sign in to create cards", ToastVariant::Warning);
            return;
        };
        let Some(b_coord) = selected_board.get_untracked() else {
            return;
        };
        let col = new_col.get_untracked();
        let col = if col.is_empty() {
            boards
                .get_untracked()
                .get(&b_coord)
                .map(new_card_column)
                .unwrap_or_else(|| "todo".into())
        } else {
            col
        };
        let Some(wait) = waiting.start(NEW_CARD) else {
            return;
        };
        let content = new_desc.get_untracked().trim().to_string();
        let key = asked(&[
            signer.public_key(),
            NEW_CARD,
            &b_coord,
            &title,
            &content,
            &col,
        ]);
        let input = new_card(b_coord, title, content, col, zid_create.clone());
        let relay = relay_create.clone();
        wasm_bindgen_futures::spawn_local(async move {
            let _wait = wait;
            let card = async {
                let signed = create_card_signer(signer.as_ref(), &input).await;
                signed.map_err(|e| e.to_string())
            };
            match send_once(&relay, signer.as_ref(), &key, card).await {
                Ok(_) => {
                    settled(&key);
                    new_title.set(String::new());
                    new_desc.set(String::new());
                    show_new_card.set(false);
                    toasts.show("Card published", ToastVariant::Success);
                }
                Err(why) => toasts.show(why.message("Card failed"), ToastVariant::Error),
            }
        });
    };

    let move_card = {
        let relay = relay.clone();
        move |card: KanbanCard, target_col: String, needs_approval: bool| {
            let Some(signer) = auth.get_signer() else {
                toasts.show("Sign in to move cards", ToastVariant::Warning);
                return;
            };
            let Some(wait) = waiting.start(&card_key(&card)) else {
                return;
            };
            let relay = relay.clone();
            wasm_bindgen_futures::spawn_local(async move {
                let _wait = wait;
                let moved = if needs_approval {
                    let newest = || {
                        let board =
                            boards.try_with_untracked(|b| b.get(&card.board).cloned())??;
                        raw_cards.try_with_untracked(|all| newest_version(&board, all, &card))?
                    };
                    ask_to_move(&relay, signer.as_ref(), &card, &target_col, newest).await
                } else {
                    match create_card_signer(signer.as_ref(), &moved_card(&card, target_col)).await
                    {
                        Ok(signed) => {
                            let sent = relay.publish_and_wait(&signed).await;
                            sent.map_err(NotConfirmed::from)
                        }
                        Err(e) => Err(NotConfirmed::Refused(e.to_string())),
                    }
                    .map_err(|why| why.message("Move failed"))
                };
                match moved {
                    Ok(()) if needs_approval => {
                        toasts.show("Approval requested (kind-31402)", ToastVariant::Success)
                    }
                    Ok(()) => toasts.show("Card moved", ToastVariant::Success),
                    Err(why) => toasts.show(why, ToastVariant::Error),
                }
            });
        }
    };

    let dispatch_agent = {
        let relay = relay.clone();
        move |card: KanbanCard, agent: String| {
            let Some(signer) = auth.get_signer() else {
                toasts.show("Sign in first", ToastVariant::Warning);
                return;
            };
            if !is_agent_key(&agent) {
                toasts.show("Agent pubkey must be 64 hex chars", ToastVariant::Error);
                return;
            }
            let Some(wait) = waiting.start(&card_key(&card)) else {
                return;
            };
            let key = asked(&[signer.public_key(), "dispatch", &agent, &card.id]);
            let relay = relay.clone();
            wasm_bindgen_futures::spawn_local(async move {
                let _wait = wait;
                let intent = async {
                    let signed = create_agent_intent_signer(signer.as_ref(), &card, &agent, "");
                    signed.await.map_err(|e| e.to_string())
                };
                match send_once(&relay, signer.as_ref(), &key, intent).await {
                    Ok(_) => {
                        settled(&key);
                        toasts.show("Dispatched to agent (kind-38000)", ToastVariant::Info)
                    }
                    Err(why) => toasts.show(why.message("Dispatch failed"), ToastVariant::Error),
                }
            });
        }
    };

    let zone_back = zone.clone();

    view! {
        <div class="tui-container wide">
            <div class="tui-crumb">
                <button
                    type="button"
                    class="bbs-btn bbs-btn-ghost bbs-btn-sm"
                    on:click=move |_| router.go(Route::Zone { slug: zone_back.clone() })
                >"← " {zone_title.clone()}</button>
                <span>"/"</span>
                <strong>"Kanban"</strong>
            </div>

            <div class="tui-page-head">
                <div>
                    <h1 class="tui-page-title">"▤ " {zone_title} " — Kanban Board"</h1>
                    <p class="tui-page-sub">"Addressable kind-30301/30302 collaborative task board with approval gates & agent dispatch."</p>
                </div>
                <div class="tui-actions">
                    <button
                        type="button"
                        class="bbs-btn bbs-btn-primary"
                        on:click=move |_| show_new_card.update(|v| *v = !*v)
                    >{move || if show_new_card.get() { "× Close" } else { "+ New Card" }}</button>
                </div>
            </div>

            <Show when=move || show_new_card.get() fallback=|| ()>
                <div class="tui-card tui-stack">
                    <strong>"Create Card"</strong>
                    <input
                        class="bbs-input"
                        type="text"
                        placeholder="Card title…"
                        prop:value=move || new_title.get()
                        on:input=move |ev| new_title.set(event_target_value(&ev))
                    />
                    <textarea
                        class="bbs-textarea"
                        placeholder="Description (Markdown)…"
                        prop:value=move || new_desc.get()
                        on:input=move |ev| new_desc.set(event_target_value(&ev))
                    ></textarea>
                    <div class="tui-row">
                        <button
                            type="button"
                            class="bbs-btn bbs-btn-primary"
                            aria-disabled=move || waiting.on(NEW_CARD).then_some("true")
                            on:click={
                                let cb = create_card.clone();
                                move |ev| cb(ev)
                            }
                        >
                            {move || if waiting.on(NEW_CARD) { "Waiting for the relay…" } else { "Publish Card ▶" }}
                        </button>
                    </div>
                </div>
            </Show>

            {move || {
                let bmap = boards.get();
                let Some(coord) = selected_board.get().or_else(|| bmap.keys().next().cloned()) else {
                    return view! {
                        <EmptyCard
                            title="No Kanban board in this zone yet"
                            body="Boards (kind-30301) stream from the relay when configured for this zone."
                        />
                    }.into_any();
                };
                let Some(board) = bmap.get(&coord).cloned() else {
                    return view! { <EmptyCard title="Loading board…" body="Waiting for board definition." /> }.into_any();
                };

                let all_folded = visible_cards(&board, raw_cards.get());

                let filter_sel = col_filter.get();
                let cols_for_tabs = board.columns.clone();
                let cols_all = board.columns.clone();

                view! {
                    // Mobile-friendly column selector tabs
                    <div class="tui-tabs">
                        <button
                            type="button"
                            class="tui-tab"
                            class:active=move || col_filter.get().is_none()
                            on:click=move |_| col_filter.set(None)
                        >"All Columns"</button>
                        {cols_for_tabs.into_iter().map(|col| {
                            let cid = col.id.clone();
                            let cid_act = cid.clone();
                            let cnt = all_folded.iter().filter(|c| c.column == cid).count();
                            view! {
                                <button
                                    type="button"
                                    class="tui-tab"
                                    class:active=move || col_filter.get().as_deref() == Some(cid_act.as_str())
                                    on:click=move |_| col_filter.set(Some(cid.clone()))
                                >
                                    {col.name} " (" {cnt} ")"
                                </button>
                            }
                        }).collect_view()}
                    </div>

                    <div class="bbs-kanban-grid">
                        {board.columns.clone().into_iter().filter(|col| {
                            filter_sel.as_deref().is_none_or(|f| f == col.id)
                        }).map(|col| {
                            let col_id = col.id.clone();
                            let needs_gate = board.column_needs_approval(&col_id);
                            let mut col_cards: Vec<KanbanCard> = all_folded
                                .iter()
                                .filter(|c| c.column == col_id)
                                .cloned()
                                .collect();
                            col_cards.sort_by_key(|c| c.rank);
                            let other_cols = cols_all.clone();
                            let approval_cols = board.approval_columns.clone();

                            view! {
                                <section class="bbs-kanban-col">
                                    <div class="bbs-kanban-col-head">
                                        <span>{col.name}</span>
                                        <div class="tui-row">
                                            {needs_gate.then(|| view! { <span class="bbs-badge bbs-badge-warn">"GATE"</span> })}
                                            <span class="bbs-badge">{col_cards.len()}</span>
                                        </div>
                                    </div>

                                    {if col_cards.is_empty() {
                                        view! { <p class="tui-muted" style="font-size:0.8rem;padding:0.4rem">"(empty)"</p> }.into_any()
                                    } else {
                                        view! {
                                            {col_cards.into_iter().map(|card| {
                                                let other = other_cols.clone();
                                                let ap_cols = approval_cols.clone();
                                                let mv = move_card.clone();
                                                let disp = dispatch_agent.clone();
                                                let card_disp = card.clone();
                                                let key_disp = card_key(&card);
                                                let show_agent = RwSignal::new(false);
                                                let agent = RwSignal::new(String::new());

                                                view! {
                                                    <div class="bbs-kanban-card">
                                                        <strong>{card.title.clone()}</strong>
                                                        {(!card.description.is_empty()).then(|| view! {
                                                            <div style="font-size:0.82rem">
                                                                <MarkdownBody content=card.description.clone() />
                                                            </div>
                                                        })}
                                                        {card.pending_move.as_ref().map(|(to, _)| view! {
                                                            <span class="bbs-badge bbs-badge-warn">
                                                                "⏳ Pending approval → " {to.clone()}
                                                            </span>
                                                        })}
                                                        {(!card.assignees.is_empty()).then(|| view! {
                                                            <div class="tui-row" style="font-size:0.78rem">
                                                                {card.assignees.iter().map(|pk| view! {
                                                                    <AuthorChip pubkey=pk.clone() />
                                                                }).collect_view()}
                                                            </div>
                                                        })}
                                                        <div class="tui-row" style="padding-top:0.25rem;border-top:1px dashed var(--border)">
                                                            {other.into_iter().filter(|c| c.id != card.column).map(|dst| {
                                                                let dst_id = dst.id.clone();
                                                                let gated = ap_cols.iter().any(|x| x == &dst_id);
                                                                let c_mv = card.clone();
                                                                let key = card_key(&card);
                                                                let mv_fn = mv.clone();
                                                                view! {
                                                                    <button
                                                                        type="button"
                                                                        class="bbs-btn bbs-btn-ghost bbs-btn-sm"
                                                                        aria-disabled=move || waiting.on(&key).then_some("true")
                                                                        on:click=move |_| mv_fn(c_mv.clone(), dst_id.clone(), gated)
                                                                    >"→ " {dst.name}</button>
                                                                }
                                                            }).collect_view()}
                                                            <button
                                                                type="button"
                                                                class="bbs-btn bbs-btn-ghost bbs-btn-sm"
                                                                on:click=move |_| show_agent.update(|s| *s = !*s)
                                                            >"◈ Agent"</button>
                                                        </div>
                                                        <div class="tui-row" hidden=move || !show_agent.get()>
                                                            <input
                                                                type="text"
                                                                aria-label="Agent pubkey (hex)"
                                                                placeholder="Agent pubkey (hex)"
                                                                prop:value=move || agent.get()
                                                                on:input=move |ev| agent.set(event_target_value(&ev))
                                                            />
                                                            <button
                                                                type="button"
                                                                class="bbs-btn bbs-btn-ghost bbs-btn-sm"
                                                                aria-disabled=move || waiting.on(&key_disp).then_some("true")
                                                                on:click=move |_| disp(
                                                                    card_disp.clone(),
                                                                    agent.get_untracked().trim().to_ascii_lowercase(),
                                                                )
                                                            >"Send"</button>
                                                        </div>
                                                    </div>
                                                }
                                            }).collect_view()}
                                        }.into_any()
                                    }}
                                </section>
                            }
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
    use nostr_bbs_core::kanban::{create_card, STATUS_TAG};

    fn event(kind: u64, at: u64, zone: Option<&str>, tags: Vec<Vec<String>>) -> NostrEvent {
        let mut tags = tags;
        tags.extend(zone.map(|z| vec!["zone".into(), z.into()]));
        NostrEvent {
            id: format!("{at:064}"),
            pubkey: "22".repeat(32),
            created_at: at,
            kind,
            tags,
            content: String::new(),
            sig: String::new(),
        }
    }

    #[test]
    fn a_board_shows_the_newest_version_in_its_own_zone() {
        let board_tags = vec![
            vec!["d".into(), "board1".into()],
            vec!["col".into(), "todo".into(), "To do".into(), "0".into()],
        ];
        let board = event(KIND_KANBAN_BOARD, 1, Some("family"), board_tags);
        let board = KanbanBoard::from_event(&board).unwrap();
        let card = |at: u64, zone: Option<&str>| {
            let tags = vec![
                vec!["d".into(), "card1".into()],
                vec!["a".into(), board.coord()],
                vec![STATUS_TAG.into(), "todo".into()],
            ];
            KanbanCard::from_event(&event(KIND_KANBAN_CARD, at, zone, tags)).unwrap()
        };
        let old = card(5, Some("family"));
        let new = card(6, Some("family"));
        for zone in [None, Some("public")] {
            assert_eq!(
                visible_cards(&board, vec![old.clone(), new.clone(), card(9, zone)]),
                vec![new.clone()]
            );
        }
        let mut gone = card(9, Some("family"));
        gone.deleted = true;
        assert!(visible_cards(&board, vec![new, gone]).is_empty());
    }

    /// Each new card has a random name of its own; a card named the earlier way
    /// keeps its name when it moves.
    #[test]
    fn new_cards_get_random_names_and_earlier_names_stay() {
        let board = format!("30301:{}:board1", "22".repeat(32));
        let input = new_card(
            board.clone(),
            "T".into(),
            "text".into(),
            "todo".into(),
            "family".into(),
        );
        let made = || KanbanCard::from_event(&create_card(&[7; 32], &input).unwrap()).unwrap();
        let (one, two) = (made(), made());
        assert_ne!(one.d_tag, two.d_tag);
        for card in [one, two] {
            assert_eq!(card.d_tag.len(), 32);
            assert!(card.d_tag.bytes().all(|b| b.is_ascii_hexdigit()));
            assert_eq!((card.rank, card.board.as_str()), (100, board.as_str()));
            assert_eq!(card.title, "T");
            assert_eq!(card.description, "text");
            assert_eq!(card.column, "todo");
            assert_eq!(card.zone.as_deref(), Some("family"));
        }

        let earlier = "card-1766400000-4242";
        let tags = vec![
            vec!["d".into(), earlier.into()],
            vec!["a".into(), board],
            vec![STATUS_TAG.into(), "todo".into()],
        ];
        let card = event(KIND_KANBAN_CARD, 1, Some("family"), tags);
        let card = KanbanCard::from_event(&card).unwrap();
        let moved = moved_card(&card, "done".into());
        assert_eq!(moved.d_tag.as_deref(), Some(earlier));
    }

    /// A move keeps the rest of the card, its due date included.
    #[test]
    fn a_moved_card_keeps_everything_but_its_column() {
        let tags = vec![
            vec!["d".into(), "card1".into()],
            vec!["a".into(), format!("30301:{}:board1", "22".repeat(32))],
            vec![STATUS_TAG.into(), "todo".into()],
            vec!["due".into(), "1766400000".into()],
        ];
        let card = event(KIND_KANBAN_CARD, 1, Some("family"), tags);
        let card = KanbanCard::from_event(&card).unwrap();

        let moved = moved_card(&card, "done".into());
        assert_eq!((moved.column.as_str(), moved.pending_move), ("done", None));
        assert_eq!(moved.due, Some(1766400000));
        assert_eq!(moved.zone.as_deref(), Some("family"));
    }

    /// The page needs a browser: hold that it says nothing was done before the
    /// relay has said so.
    #[test]
    fn the_relays_answer_is_waited_for() {
        let page = include_str!("kanban.rs");
        let page = &page[..page.find("#[cfg(test)]").unwrap()];
        assert!(!page.contains("relay.publish("));
        assert_eq!(page.matches("publish_and_wait(").count(), 1);
        assert_eq!(page.matches("send_once(").count(), 2);
        assert_eq!(page.matches("ask_to_move(").count(), 1);
        // Each goes on only with a wait of its own, and its button shows it.
        assert_eq!(page.matches("waiting.start(").count(), 3);
        assert_eq!(page.matches("let _wait = wait;").count(), 3);
        assert_eq!(page.matches("aria-disabled=move || waiting.on(").count(), 3);
    }

    #[test]
    fn the_page_shows_the_backlog() {
        let page = include_str!("kanban.rs");
        let page = &page[..page.find("#[cfg(test)]").unwrap()];
        for part in [".map(with_backlog)", ".map(new_card_column)"] {
            assert_eq!(page.matches(part).count(), 1, "{part}");
        }
    }

    #[test]
    fn an_agent_is_named_by_a_hex_key() {
        assert!(is_agent_key(&"ab".repeat(32)));
        for key in ["", "ab", &"AB".repeat(32), &"zz".repeat(32)] {
            assert!(!is_agent_key(key), "{key}");
        }
    }
}
