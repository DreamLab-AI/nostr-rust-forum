//! The card behind a kanban approval request, for the pages that list requests.
//!
//! Everything in a request is its author's word. What an approver is shown, and
//! may sign for, is the card as its board shows it now
//! ([`nostr_bbs_core::card_to_approve`]); the request's own text is shown apart
//! and marked as the requester's.

use std::collections::HashMap;
use std::rc::Rc;

use leptos::prelude::*;
use nostr_bbs_core::governance::{broker::DecisionOutcome, extract_tag, KIND_ACTION_REQUEST};
use nostr_bbs_core::{
    approval_response_tags, card_to_approve, is_kanban_case_d, is_kanban_case_tags, parse_coord,
    CardCheckRefusal, KanbanBoard, KanbanCard, MoveToApprove, NostrEvent, KIND_KANBAN_BOARD,
    KIND_KANBAN_CARD, MAX_REQUEST_TEXT_CHARS,
};

use crate::relay::{Filter, RelayConnection};
use crate::stores::panel_registry::ActionEntry;
use crate::utils::{host::now_ms, set_timeout_once};

/// The heading of a kanban request in a list, in place of any the request gives.
pub const KANBAN_CASE_TITLE: &str = "Kanban card move";

/// The label over a requester's own text.
pub const REQUESTER_TEXT_LABEL: &str = "Written by the requester, not checked";

/// What an approver is shown of a kanban request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownMove {
    /// The board's title.
    pub board: String,
    /// The card's title, from the board.
    pub title: String,
    /// The card's description, from the board.
    pub description: String,
    /// The board's name for the column the approval will name, and its id.
    pub target: String,
}

/// The move `request` asks for, if an approver may sign for it. The card and the
/// column are those [`card_to_approve`] returns.
pub fn shown_move(
    board: &KanbanBoard,
    versions: &[KanbanCard],
    request: &NostrEvent,
) -> Result<ShownMove, CardCheckRefusal> {
    let MoveToApprove { card, column } = card_to_approve(board, versions.iter().cloned(), request)?;
    let target = if column.name == column.id {
        column.id
    } else {
        format!("{} ({})", column.name, column.id)
    };
    Ok(ShownMove {
        board: board.title.clone(),
        title: card.title,
        description: card.description,
        target,
    })
}

/// Whether a listed request is about a kanban card, in the shared builder's form
/// or the retro client's earlier one.
pub fn is_kanban_case(entry: &ActionEntry) -> bool {
    is_kanban_case_tags(&entry.tags) || is_kanban_case_d(&entry.d_tag)
}

/// Whether a page may sign `outcome` on `entry`, shown as `card`. A kanban
/// request is approved, as shown, or rejected; no other decision moves a card.
pub fn may_sign(entry: &ActionEntry, card: &CaseCard, outcome: &DecisionOutcome) -> bool {
    !is_kanban_case(entry)
        || match outcome {
            DecisionOutcome::Reject => true,
            DecisionOutcome::Approve => matches!(card, CaseCard::Shown(_)),
            _ => false,
        }
}

/// The tags of a decision on `entry`. A kanban request's carry its board, card
/// and zone, as the shared builder's do; any other's are its case and request.
pub fn decision_tags(entry: &ActionEntry) -> Vec<Vec<String>> {
    approval_response_tags(&request_event(entry)).unwrap_or_else(|_| {
        vec![
            vec!["d".to_string(), entry.d_tag.clone()],
            vec!["e".to_string(), entry.event_id.clone()],
        ]
    })
}

/// The listed request as the event its tags came from. Its content is left out:
/// nothing here reads it.
fn request_event(entry: &ActionEntry) -> NostrEvent {
    NostrEvent {
        id: entry.event_id.clone(),
        pubkey: entry.agent_pubkey.clone(),
        created_at: entry.created_at,
        kind: KIND_ACTION_REQUEST,
        tags: entry.tags.clone(),
        content: String::new(),
        sig: String::new(),
    }
}

/// What the page can say of one kanban request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaseCard {
    /// The relay has not answered yet.
    Loading,
    /// The card; the request may be approved.
    Shown(ShownMove),
    /// The relay refused to answer, or did not in time. It can be asked again
    /// ([`KanbanCases::retry`]).
    NotLoaded,
    /// Why it may not be approved. It can still be rejected.
    Refused(&'static str),
}

/// The most cards asked about in one subscription. Each puts up to two values
/// in a relay query, which holds 100.
const BATCH_CARDS: usize = 40;

/// The most batches waiting for an answer at once.
const BATCHES_AT_ONCE: usize = 2;

// The batches and the one subscription for changes leave most of a connection's
// subscriptions to the rest of the client.
const _: () =
    assert!((BATCHES_AT_ONCE + 1) * 4 <= nostr_bbs_core::event::MAX_SUBSCRIPTIONS_PER_CONNECTION);

/// The most card versions asked for in one batch, newest first.
const BATCH_VERSIONS: u64 = 1000;

/// How long a batch may wait for its answer.
const ANSWER_TIMEOUT_MS: i32 = 15_000;

/// How far back the subscription for changes starts: a version signed by a clock
/// that is behind still arrives.
const CHANGES_SINCE_SECS: u64 = 600;

/// What a request names: its board's coordinate and its card's id.
type CaseKey = (String, String);

/// How far the board and card of one [`CaseKey`] are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Load {
    /// To be asked for, or asked for and not answered.
    Waiting,
    /// Answered. Later versions come by the subscription for changes.
    Answered,
    /// Answered only as far as a reader who is not signed in may see.
    InPart,
    /// Refused, or not answered in time.
    Failed,
}

/// One subscription for the stored boards and cards of some keys. It is closed
/// once answered.
struct Batch {
    sub: String,
    keys: Vec<CaseKey>,
    /// The relay has answered, but not to a signed-in reader yet.
    in_part: bool,
}

#[derive(Default)]
struct Loader {
    queue: Vec<CaseKey>,
    batches: Vec<Batch>,
    changes: Option<String>,
}

/// The boards and cards that listed requests name.
///
/// However many requests are listed, this holds at most three subscriptions: two
/// for what is stored, each closed when answered, and one for changes.
#[derive(Clone, Copy)]
pub struct KanbanCases {
    boards: RwSignal<Vec<KanbanBoard>>,
    versions: RwSignal<Vec<KanbanCard>>,
    loads: RwSignal<HashMap<CaseKey, Load>>,
    loader: StoredValue<Loader>,
    /// The relay refused, or closed, the subscription for changes: what is shown
    /// is no longer kept up to date, until it is asked for again.
    changes_refused: RwSignal<bool>,
    /// The page's relay, for a button that asks again.
    relay: Option<StoredValue<RelayConnection, LocalStorage>>,
}

impl Default for KanbanCases {
    fn default() -> Self {
        Self::new()
    }
}

impl KanbanCases {
    /// An empty store, for one page.
    pub fn new() -> Self {
        Self {
            boards: RwSignal::new(Vec::new()),
            versions: RwSignal::new(Vec::new()),
            loads: RwSignal::new(HashMap::new()),
            loader: StoredValue::new(Loader::default()),
            changes_refused: RwSignal::new(false),
            relay: None,
        }
    }

    /// A store for the current page: each time the reader is signed in, on a new
    /// connection too, it asks for every card again, and it closes what it opened
    /// when the page goes.
    pub fn for_page(relay: &RelayConnection) -> Self {
        let relay = StoredValue::new_local(relay.clone());
        let store = Self {
            relay: Some(relay),
            ..Self::new()
        };
        Effect::new(move |was: Option<bool>| {
            let signed_in = relay
                .try_with_value(|r| r.authenticated())
                .is_some_and(|s| s.get());
            if signed_in && was == Some(false) {
                let _ = relay.try_with_value(|r| store.load_again(r, true));
            }
            signed_in
        });
        on_cleanup(move || {
            let _ = relay.try_with_value(|r| store.close(r));
        });
        store
    }

    /// Hold the boards and cards that `entries` name, and no others: ask for the
    /// new ones and drop those no longer listed. `entries` is everything the page
    /// has open; any that is no kanban request is passed over.
    pub fn want(&self, relay: &RelayConnection, entries: &[ActionEntry]) {
        let mut keys: Vec<CaseKey> = Vec::new();
        for key in entries
            .iter()
            .filter(|e| is_kanban_case(e))
            .filter_map(case_key)
        {
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
        let Some((new, gone)) = self.loads.try_with_untracked(|held| {
            let new = keys.iter().filter(|k| !held.contains_key(*k)).cloned();
            (
                new.collect::<Vec<_>>(),
                held.keys().any(|k| !keys.contains(k)),
            )
        }) else {
            return;
        };
        if new.is_empty() && !gone {
            return;
        }
        self.loads.update(|held| {
            held.retain(|k, _| keys.contains(k));
            held.extend(new.iter().map(|k| (k.clone(), Load::Waiting)));
        });
        if gone {
            self.boards
                .update(|all| all.retain(|b| keys.iter().any(|(board, _)| *board == b.coord())));
            self.versions
                .update(|all| all.retain(|c| keys.iter().any(|(_, card)| *card == c.d_tag)));
        }
        let closed = self.loader.try_update_value(|l| {
            l.queue.retain(|k| keys.contains(k));
            l.queue.extend(new);
            let mut closed: Vec<String> = Vec::new();
            l.batches.retain(|b| {
                let wanted = b.keys.iter().any(|k| keys.contains(k));
                if !wanted {
                    closed.push(b.sub.clone());
                }
                wanted
            });
            if keys.is_empty() {
                closed.extend(l.changes.take());
            }
            closed
        });
        for sub in closed.unwrap_or_default() {
            relay.unsubscribe(&sub);
        }
        if keys.is_empty() {
            self.set_changes_refused(false);
        }
        self.ask(relay);
    }

    /// Whether the cards shown have stopped being updated (reactive).
    pub fn updates_stopped(&self) -> bool {
        self.changes_refused.get()
    }

    fn set_changes_refused(&self, refused: bool) {
        if self.changes_refused.try_get_untracked() == Some(!refused) {
            self.changes_refused.set(refused);
        }
    }

    /// Ask again for every board and card that could not be loaded. If changes
    /// had stopped, ask for every other one again too: it may have changed since.
    pub fn retry(&self, relay: &RelayConnection) {
        let stopped = self.changes_refused.try_get_untracked() == Some(true);
        self.load_again(relay, stopped);
    }

    /// Ask again for what could not be loaded, and with `all` for the rest too:
    /// after a break, the relay sends only the newest of the changes missed.
    fn load_again(&self, relay: &RelayConnection, all: bool) {
        let failed = self.loads.try_update(|held| {
            let mut failed: Vec<CaseKey> = Vec::new();
            for (key, load) in held.iter_mut() {
                if matches!(load, Load::Failed | Load::InPart) || (all && *load == Load::Answered) {
                    *load = Load::Waiting;
                    failed.push(key.clone());
                }
            }
            failed
        });
        let _ = self
            .loader
            .try_update_value(|l| l.queue.extend(failed.unwrap_or_default()));
        self.set_changes_refused(false);
        self.ask(relay);
    }

    /// [`Self::retry`] on the relay of [`Self::for_page`].
    pub fn try_again(&self) {
        if let Some(relay) = self.relay {
            let _ = relay.try_with_value(|r| self.retry(r));
        }
    }

    /// Close every subscription, when the page goes.
    pub fn close(&self, relay: &RelayConnection) {
        let held = self
            .loader
            .try_update_value(std::mem::take)
            .unwrap_or_default();
        let batches = held.batches.into_iter().map(|b| b.sub);
        for sub in batches.chain(held.changes) {
            relay.unsubscribe(&sub);
        }
    }

    /// Open what is due: the subscription for changes, first, so that nothing is
    /// missed between it and a batch, then batches from the queue.
    fn ask(&self, relay: &RelayConnection) {
        let wanted = self.loads.try_with_untracked(|l| !l.is_empty()) == Some(true);
        let refused = self.changes_refused.try_get_untracked() != Some(false);
        let none_open = self.loader.try_with_value(|l| l.changes.is_none());
        if wanted && !refused && none_open == Some(true) {
            let sub = self.ask_for_changes(relay);
            let _ = self.loader.try_update_value(|l| l.changes = Some(sub));
        }
        while let Some(keys) = self
            .loader
            .try_update_value(|l| {
                (l.batches.len() < BATCHES_AT_ONCE && !l.queue.is_empty())
                    .then(|| l.queue.drain(..l.queue.len().min(BATCH_CARDS)).collect())
            })
            .flatten()
        {
            self.ask_for_batch(relay, keys);
        }
    }

    fn ask_for_changes(&self, relay: &RelayConnection) -> String {
        let store = *self;
        let filter = Filter {
            kinds: Some(vec![KIND_KANBAN_BOARD, KIND_KANBAN_CARD]),
            since: Some(((now_ms() / 1000.0) as u64).saturating_sub(CHANGES_SINCE_SECS)),
            ..Default::default()
        };
        let answered_by = relay.clone();
        relay.subscribe_with_receipt_or_closed(
            vec![filter],
            Rc::new(move |event| store.take(&event)),
            Rc::new(|_| {}),
            Rc::new(move |_| {
                store.set_changes_refused(true);
                let sub = store.loader.try_update_value(|l| l.changes.take());
                if let Some(sub) = sub.flatten() {
                    answered_by.unsubscribe(&sub);
                }
            }),
        )
    }

    fn ask_for_batch(&self, relay: &RelayConnection, keys: Vec<CaseKey>) {
        let store = *self;
        // The callbacks learn their subscription's id once it is open.
        let id: Rc<std::cell::OnceCell<String>> = Rc::default();
        let (receipt, refused) = (id.clone(), id.clone());
        let (on_receipt, on_closed) = (relay.clone(), relay.clone());
        let sub = relay.subscribe_with_receipt_or_closed(
            batch_filters(&keys),
            Rc::new(move |event| store.take(&event)),
            Rc::new(move |signed_in| {
                let Some(sub) = receipt.get() else { return };
                if signed_in {
                    store.finish(&on_receipt, sub, Load::Answered);
                } else {
                    let _ = store.loader.try_update_value(|l| {
                        let batch = l.batches.iter_mut().find(|b| b.sub == *sub);
                        if let Some(batch) = batch {
                            batch.in_part = true;
                        }
                    });
                }
            }),
            Rc::new(move |_| {
                if let Some(sub) = refused.get() {
                    store.finish(&on_closed, sub, Load::Failed);
                }
            }),
        );
        let _ = id.set(sub.clone());
        let batch = Batch {
            sub: sub.clone(),
            keys,
            in_part: false,
        };
        let _ = self.loader.try_update_value(|l| l.batches.push(batch));
        let relay = relay.clone();
        set_timeout_once(
            move || store.finish(&relay, &sub, Load::Failed),
            ANSWER_TIMEOUT_MS,
        );
    }

    /// End batch `sub`, if it is still open, and ask for what is next.
    fn finish(&self, relay: &RelayConnection, sub: &str, as_: Load) {
        let batch = self.loader.try_update_value(|l| {
            let at = l.batches.iter().position(|b| b.sub == sub)?;
            Some(l.batches.remove(at))
        });
        let Some(batch) = batch.flatten() else {
            return;
        };
        relay.unsubscribe(sub);
        let load = if batch.in_part && as_ == Load::Failed {
            Load::InPart
        } else {
            as_
        };
        let _ = self.loads.try_update(|held| {
            for key in &batch.keys {
                if let Some(held) = held.get_mut(key) {
                    *held = load;
                }
            }
        });
        self.ask(relay);
    }

    /// Keep `event` if a listed request names it.
    fn take(&self, event: &NostrEvent) {
        let named = |test: &dyn Fn(&CaseKey) -> bool| {
            self.loads.try_with_untracked(|l| l.keys().any(test)) == Some(true)
        };
        if let Some(board) = KanbanBoard::from_event(event) {
            let coord = board.coord();
            if named(&|(board, _)| *board == coord) {
                let _ = self.boards.try_update(|all| keep_board(all, board));
            }
        } else if let Some(card) = KanbanCard::from_event(event) {
            if named(&|(_, d)| *d == card.d_tag) {
                let _ = self.versions.try_update(|all| {
                    if !all.iter().any(|c| c.id == card.id) {
                        all.push(card);
                    }
                });
            }
        }
    }

    /// The card behind `entry` as it stands now (reactive).
    pub fn card(&self, entry: &ActionEntry) -> CaseCard {
        let load = case_key(entry).and_then(|k| self.loads.with(|l| l.get(&k).copied()));
        self.boards.with(|b| {
            self.versions
                .with(|v| case_card(entry, b, v, load.unwrap_or(Load::Waiting)))
        })
    }
}

fn keep_board(all: &mut Vec<KanbanBoard>, board: KanbanBoard) {
    match all.iter_mut().find(|b| b.coord() == board.coord()) {
        Some(held) if held.created_at > board.created_at => {}
        Some(held) => *held = board,
        None => all.push(board),
    }
}

/// The board and card a request names. `None` if it names no board, or an id
/// longer than a request may name ([`MAX_REQUEST_TEXT_CHARS`]).
fn case_key(entry: &ActionEntry) -> Option<CaseKey> {
    let board = extract_tag(&entry.tags, "board")?;
    let (kind, _, board_d) = parse_coord(board)?;
    let card_d = extract_tag(&entry.tags, "card_d")?;
    let short = |id: &str| id.chars().count() <= MAX_REQUEST_TEXT_CHARS;
    (kind == KIND_KANBAN_BOARD && short(board_d) && short(card_d))
        .then(|| (board.to_string(), card_d.to_string()))
}

/// The stored boards and cards of `keys`.
fn batch_filters(keys: &[CaseKey]) -> Vec<Filter> {
    fn distinct<'a>(values: impl Iterator<Item = &'a str>) -> Option<Vec<String>> {
        let mut all: Vec<String> = values.map(str::to_string).collect();
        all.sort();
        all.dedup();
        Some(all)
    }
    let boards = || keys.iter().filter_map(|(board, _)| parse_coord(board));
    vec![
        Filter {
            kinds: Some(vec![KIND_KANBAN_BOARD]),
            authors: distinct(boards().map(|(_, author, _)| author)),
            d_tags: distinct(boards().map(|(_, _, d)| d)),
            ..Default::default()
        },
        Filter {
            kinds: Some(vec![KIND_KANBAN_CARD]),
            d_tags: distinct(keys.iter().map(|(_, card)| card.as_str())),
            limit: Some(BATCH_VERSIONS),
            ..Default::default()
        },
    ]
}

fn case_card(
    entry: &ActionEntry,
    boards: &[KanbanBoard],
    versions: &[KanbanCard],
    load: Load,
) -> CaseCard {
    let Some((named, _)) = case_key(entry) else {
        return CaseCard::Refused(CardCheckRefusal::NotForThisBoard.message());
    };
    match load {
        Load::Waiting => return CaseCard::Loading,
        Load::Failed => return CaseCard::NotLoaded,
        Load::Answered | Load::InPart => {}
    }
    let shown = match boards.iter().find(|b| b.coord() == named) {
        Some(board) => shown_move(board, versions, &request_event(entry)),
        None => Err(CardCheckRefusal::CardNotShown),
    };
    match shown {
        Ok(shown) => CaseCard::Shown(shown),
        // A signed-in reader might see what is missing here.
        Err(_) if load == Load::InPart => CaseCard::NotLoaded,
        Err(refusal) => CaseCard::Refused(refusal.message()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr_bbs_core::card_text_digest;

    const KEY: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const BOARD: &str =
        "30301:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:board1";

    const CARD: &str =
        "30302:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:card1";

    fn event(kind: u64, id: &str, at: u64, tags: &[&[&str]], content: &str) -> NostrEvent {
        NostrEvent {
            id: id.into(),
            pubkey: KEY.into(),
            created_at: at,
            kind,
            tags: tags
                .iter()
                .map(|t| t.iter().map(|p| p.to_string()).collect())
                .collect(),
            content: content.into(),
            sig: String::new(),
        }
    }

    fn board() -> KanbanBoard {
        let tags: &[&[&str]] = &[
            &["d", "board1"],
            &["title", "Family board"],
            &["col", "todo", "To do", "0"],
            &["col", "done", "Done", "1"],
            &["zone", "family"],
        ];
        KanbanBoard::from_event(&event(KIND_KANBAN_BOARD, "b", 1, tags, "")).unwrap()
    }

    fn card(id: &str, at: u64, title: &str, text: &str) -> KanbanCard {
        let tags: &[&[&str]] = &[
            &["d", "card1"],
            &["a", BOARD],
            &["title", title],
            &["s", "todo"],
            &["zone", "family"],
        ];
        KanbanCard::from_event(&event(KIND_KANBAN_CARD, id, at, tags, text)).unwrap()
    }

    fn entry(tags: &[&[&str]]) -> ActionEntry {
        ActionEntry {
            d_tag: "kanban-approval:1".into(),
            agent_pubkey: "bb".into(),
            fields: serde_json::json!({ "card_title": "Claimed" }),
            reasoning: Some("Move card \"Claimed\" to column \"done\"".into()),
            priority: String::new(),
            created_at: 1,
            event_id: "r1".into(),
            confidence: None,
            risk_tier: None,
            context_url: None,
            tags: tags
                .iter()
                .map(|t| t.iter().map(|p| p.to_string()).collect())
                .collect(),
        }
    }

    fn asking_for(title: &str, text: &str, column: &str) -> ActionEntry {
        entry(&[
            &["d", "kanban-approval:1"],
            &["k", "30302"],
            &["a", CARD],
            &["title", "Claimed"],
            &["board", BOARD],
            &["card_d", "card1"],
            &["target_col", column],
            &["card_text", &card_text_digest(title, text)],
            &["zone", "family"],
        ])
    }

    #[test]
    fn a_request_shows_the_boards_card_and_not_its_own_words() {
        let versions = [card("1", 1, "Old", "x"), card("2", 2, "Real", "text")];
        let shown = |e: &ActionEntry| case_card(e, &[board()], &versions, Load::Answered);
        assert_eq!(
            shown(&asking_for("Real", "text", "done")),
            CaseCard::Shown(ShownMove {
                board: "Family board".into(),
                title: "Real".into(),
                description: "text".into(),
                target: "Done (done)".into(),
            })
        );
    }

    #[test]
    fn a_request_for_other_text_is_not_to_be_approved() {
        let versions = [card("1", 1, "Real", "text")];
        let answer = |e: &ActionEntry, boards: &[KanbanBoard]| {
            case_card(e, boards, &versions, Load::Answered)
        };
        let refused = |r: CardCheckRefusal| CaseCard::Refused(r.message());
        let other = asking_for("Real", "other text", "done");
        assert_eq!(
            answer(&other, &[board()]),
            refused(CardCheckRefusal::TextDiffers)
        );
        // A request made before it named the text.
        let mut old = asking_for("Real", "text", "done");
        old.tags.retain(|t| t[0] != "card_text");
        assert_eq!(
            answer(&old, &[board()]),
            refused(CardCheckRefusal::TextNotNamed)
        );
        let good = asking_for("Real", "text", "done");
        assert_eq!(answer(&good, &[]), refused(CardCheckRefusal::CardNotShown));
        assert_eq!(case_card(&good, &[], &[], Load::Waiting), CaseCard::Loading);
        // The retro client's earlier form names no card.
        let mut earlier = entry(&[&["a", BOARD]]);
        earlier.d_tag = "kanban-move-card1-1".into();
        assert!(is_kanban_case(&earlier));
        assert_eq!(
            answer(&earlier, &[board()]),
            refused(CardCheckRefusal::NotForThisBoard)
        );
    }

    /// What is shown is what an approval signs: a request that says one thing
    /// twice, or leaves it blank, is not to be approved.
    #[test]
    fn a_request_that_can_be_read_two_ways_is_not_to_be_approved() {
        let versions = [card("1", 1, "Real", "text")];
        let refused = |e: &ActionEntry| {
            matches!(
                case_card(e, &[board()], &versions, Load::Answered),
                CaseCard::Refused(_)
            )
        };
        let good = asking_for("Real", "text", "done");
        assert!(!refused(&good));
        for name in [
            "d",
            "k",
            "a",
            "board",
            "card_d",
            "target_col",
            "card_text",
            "zone",
            "e",
        ] {
            for at in [0, good.tags.len()] {
                for extra in [vec![name], vec![name, ""], vec![name, "other"]] {
                    let mut asked = good.clone();
                    let mut extra: Vec<String> = extra.into_iter().map(Into::into).collect();
                    if name == "e" && extra.len() == 2 && !extra[1].is_empty() {
                        // One reference is no contradiction; two are.
                        asked.tags.push(extra.clone());
                        extra[1] = "another".into();
                    }
                    let at = at.min(asked.tags.len());
                    asked.tags.insert(at, extra.clone());
                    assert!(refused(&asked), "{extra:?} at {at}");
                }
            }
        }
        // A column the board does not have.
        assert!(refused(&asking_for("Real", "text", "gone")));
        // Another zone than the board's.
        let mut asked = good.clone();
        asked.tags.iter_mut().find(|t| t[0] == "zone").unwrap()[1] = "other".into();
        assert!(refused(&asked));
    }

    /// A kanban request that also claims to be another panel's gets a card
    /// move's buttons, and may not be approved.
    #[test]
    fn a_kanban_request_that_claims_another_panel_is_not_to_be_approved() {
        use crate::utils::governance_view::{decision_controls, DecisionControls};
        let versions = [card("1", 1, "Real", "text")];
        let panel = format!("31400:{KEY}:ontology-governance");
        let fields = serde_json::json!({ "iri": "urn:ngm:class:x" });
        let good = asking_for("Real", "text", "done");
        for claim in [["panel", "ontology-governance"], ["a", &panel]] {
            let mut asked = good.clone();
            let claim: Vec<String> = claim.iter().map(|p| p.to_string()).collect();
            asked.tags.retain(|t| t[0] != claim[0]);
            asked.tags.push(claim.clone());
            asked.tags.push(vec!["level".into(), "content".into()]);
            assert_eq!(
                decision_controls(&asked.tags, &fields, None),
                DecisionControls::ApproveReject,
                "{claim:?}"
            );
            let shown = case_card(&asked, &[board()], &versions, Load::Answered);
            assert!(matches!(shown, CaseCard::Refused(_)), "{claim:?}");
        }
        // The panel its author last published does not change the buttons either.
        let resolved = Some("ontology-governance");
        let mut leveled = good.clone();
        leveled.tags.push(vec!["level".into(), "content".into()]);
        let mut by_id = leveled.clone();
        by_id.tags.retain(|t| t[0] != "k");
        for asked in [leveled, by_id] {
            let controls = decision_controls(&asked.tags, &fields, resolved);
            assert_eq!(controls, DecisionControls::ApproveReject);
        }
    }

    #[test]
    fn a_kanban_request_is_approved_as_shown_or_rejected() {
        use DecisionOutcome::{Approve, Delegate, Promote, Reject};
        let kanban = asking_for("T", "", "done");
        let mut other = entry(&[]);
        other.d_tag = "vc-elev-x".into();
        let shown = CaseCard::Shown(ShownMove {
            board: "B".into(),
            title: "T".into(),
            description: String::new(),
            target: "done".into(),
        });
        let refused = CaseCard::Refused("no");
        let iri = "urn:ngm:class:x".to_string();
        let delegate_to = KEY.to_string();
        let amend = DecisionOutcome::Amend { diff: "x".into() };
        for outcome in [Promote { iri }, Delegate { delegate_to }, amend] {
            assert!(!may_sign(&kanban, &shown, &outcome), "{outcome:?}");
            assert!(may_sign(&other, &CaseCard::Loading, &outcome));
        }
        assert!(may_sign(&kanban, &shown, &Approve));
        for card in [&refused, &CaseCard::Loading] {
            assert!(!may_sign(&kanban, card, &Approve));
            assert!(may_sign(&kanban, card, &Reject));
            assert!(may_sign(&other, card, &Approve));
        }
    }

    #[test]
    fn only_kanban_requests_are_judged_by_a_card() {
        assert!(is_kanban_case(&asking_for("T", "", "done")));
        let mut other = entry(&[&["title", "Panel"]]);
        other.d_tag = "vc-elev-x".into();
        assert!(!is_kanban_case(&other));
        // Any `k` of a card makes it one, not only the first.
        other.tags.push(vec!["k".into(), "1".into()]);
        assert!(!is_kanban_case(&other));
        other.tags.push(vec!["k".into(), "30302".into()]);
        assert!(is_kanban_case(&other));
        assert!(!may_sign(
            &other,
            &CaseCard::Loading,
            &DecisionOutcome::Approve
        ));
    }

    #[test]
    fn a_decision_names_the_board_of_a_kanban_request_only() {
        let mut asked = asking_for("T", "", "done");
        asked.tags.push(vec!["d".into(), asked.d_tag.clone()]);
        asked.tags.push(vec!["zone".into(), "family".into()]);
        let tags = decision_tags(&asked);
        for tag in [
            ["d", "kanban-approval:1"],
            ["e", "r1"],
            ["k", "30302"],
            ["board", BOARD],
            ["card_d", "card1"],
            ["target_col", "done"],
            ["zone", "family"],
        ] {
            assert!(tags.iter().any(|t| *t == tag), "{tag:?}");
        }
        for d in ["vc-elev-x", "kanban-move-card1-1"] {
            let mut other = entry(&[&["d", d], &["a", BOARD]]);
            other.d_tag = d.into();
            assert_eq!(decision_tags(&other), [["d", d], ["e", "r1"]]);
        }
    }

    #[test]
    fn only_the_boards_and_cards_named_are_asked_for() {
        let key = case_key(&asking_for("T", "", "done")).unwrap();
        assert_eq!(key, (BOARD.to_string(), "card1".to_string()));
        let other = (BOARD.to_string(), "card2".to_string());
        let asked = batch_filters(&[key, other]);
        assert_eq!(asked[0].kinds, Some(vec![KIND_KANBAN_BOARD]));
        assert_eq!(asked[0].authors, Some(vec![KEY.to_string()]));
        assert_eq!(asked[0].d_tags, Some(vec!["board1".to_string()]));
        assert_eq!(asked[1].kinds, Some(vec![KIND_KANBAN_CARD]));
        let cards = vec!["card1".to_string(), "card2".to_string()];
        assert_eq!(asked[1].d_tags, Some(cards));
        assert_eq!(asked[1].limit, Some(1000));
        let long = "x".repeat(MAX_REQUEST_TEXT_CHARS + 1);
        for (board, card) in [("x", "card1"), (BOARD, long.as_str())] {
            assert!(case_key(&entry(&[&["board", board], &["card_d", card]])).is_none());
        }
    }

    /// Of two boards held, the one the request names is used, wherever it is.
    #[test]
    fn a_request_is_judged_by_the_board_it_names() {
        let mut second = board();
        second.d_tag = "board2".into();
        let versions = [card("1", 1, "Real", "text")];
        let good = asking_for("Real", "text", "done");
        for boards in [[second.clone(), board()], [board(), second]] {
            let shown = case_card(&good, &boards, &versions, Load::Answered);
            assert!(matches!(shown, CaseCard::Shown(_)), "{shown:?}");
        }
    }

    /// A page with a relay that has no socket.
    fn page(test: impl FnOnce(&RelayConnection, KanbanCases)) {
        Owner::new().with(|| test(&RelayConnection::for_tests(), KanbanCases::new()));
    }

    /// `n` requests, each about a card of its own: `card0`, `card1`, …
    fn many(n: usize) -> Vec<ActionEntry> {
        (0..n)
            .map(|n| {
                let mut e = asking_for("Real", "text", "done");
                e.event_id = format!("r{n}");
                e.tags.iter_mut().find(|t| t[0] == "card_d").unwrap()[1] = format!("card{n}");
                e.tags.iter_mut().find(|t| t[0] == "a").unwrap()[1] =
                    format!("30302:{KEY}:card{n}");
                e
            })
            .collect()
    }

    fn board_event() -> NostrEvent {
        let tags: &[&[&str]] = &[
            &["d", "board1"],
            &["col", "done", "Done", "1"],
            &["col", "todo", "To do", "0"],
            &["zone", "family"],
        ];
        event(KIND_KANBAN_BOARD, "b", 1, tags, "")
    }

    fn card_event(d: &str, id: &str, at: u64, title: &str) -> NostrEvent {
        let tags: &[&[&str]] = &[
            &["d", d],
            &["a", BOARD],
            &["title", title],
            &["s", "todo"],
            &["zone", "family"],
        ];
        event(KIND_KANBAN_CARD, id, at, tags, "text")
    }

    /// The batches open now, with the cards each asks for.
    fn batches(relay: &RelayConnection) -> Vec<(String, Vec<String>)> {
        let cards = |f: &serde_json::Value| serde_json::from_value(f[1]["#d"].clone()).ok();
        let subs = relay.test_subscriptions().into_iter();
        subs.filter_map(|(id, f)| cards(&f).map(|c| (id, c)))
            .collect()
    }

    fn refuse(relay: &RelayConnection, sub: &str) {
        let why = "error: too many subscriptions on this connection";
        relay.test_feed(&serde_json::json!(["CLOSED", sub, why]));
    }

    /// Far more requests than the relay allows subscriptions: few are open at any
    /// time, and every card is shown in the end.
    #[test]
    fn many_requests_are_loaded_by_few_subscriptions() {
        const MAX: usize = nostr_bbs_core::event::MAX_SUBSCRIPTIONS_PER_CONNECTION;
        page(|relay, cases| {
            let asked = many(MAX * 10);
            cases.want(relay, &asked);
            let mut rounds = 0;
            while let Some((sub, cards)) = batches(relay).into_iter().next() {
                let open = relay.test_subscriptions().len();
                assert!(open <= BATCHES_AT_ONCE + 1 && open * 4 <= MAX, "{open}");
                assert!(cards.len() <= BATCH_CARDS);
                relay.test_deliver(&sub, board_event());
                for d in cards {
                    relay.test_deliver(&sub, card_event(&d, &d, 1, "Real"));
                }
                relay.test_receipt(&sub, true);
                rounds += 1;
                assert!(rounds <= asked.len(), "never ends");
            }
            for e in &asked {
                assert!(
                    matches!(cases.card(e), CaseCard::Shown(_)),
                    "{}",
                    e.event_id
                );
            }
            // What stays open is the one subscription for changes, and it works.
            let left = relay.test_subscriptions();
            assert_eq!(left.len(), 1);
            relay.test_deliver(&left[0].0, card_event("card3", "later", 2, "Changed"));
            let differs = CaseCard::Refused(CardCheckRefusal::TextDiffers.message());
            assert_eq!(cases.card(&asked[3]), differs);
            assert!(matches!(cases.card(&asked[4]), CaseCard::Shown(_)));
            // Nothing is asked for twice.
            relay.test_clear_sent();
            cases.want(relay, &asked);
            assert!(relay.test_sent().is_empty());
            cases.close(relay);
            assert!(relay.test_subscriptions().is_empty());
        });
    }

    /// A relay that refuses, or says nothing, has a card reported as not loaded,
    /// and asking again loads it.
    #[test]
    fn a_refusal_or_silence_is_an_answer_and_can_be_asked_again() {
        for silent in [false, true] {
            page(|relay, cases| {
                let asked = many(BATCH_CARDS * 3);
                cases.want(relay, &asked);
                assert_eq!(cases.card(&asked[0]), CaseCard::Loading);
                if silent {
                    crate::utils::host::virtual_time::advance(ANSWER_TIMEOUT_MS as u64 * 2);
                } else {
                    for (sub, _) in relay.test_subscriptions() {
                        refuse(relay, &sub);
                    }
                    // One round for each batch that waited.
                    for _ in 0..3 {
                        for (sub, _) in batches(relay) {
                            refuse(relay, &sub);
                        }
                    }
                    assert!(relay.test_subscriptions().is_empty());
                }
                for e in &asked {
                    assert_eq!(cases.card(e), CaseCard::NotLoaded, "{}", e.event_id);
                    assert!(!may_sign(e, &cases.card(e), &DecisionOutcome::Approve));
                    assert!(may_sign(e, &cases.card(e), &DecisionOutcome::Reject));
                }
                assert!(batches(relay).is_empty(), "not asked again unasked");

                cases.retry(relay);
                assert_eq!(relay.test_subscriptions().len(), BATCHES_AT_ONCE + 1);
                assert_eq!(cases.card(&asked[0]), CaseCard::Loading);
                for _ in 0..3 {
                    for (sub, cards) in batches(relay) {
                        relay.test_deliver(&sub, board_event());
                        for d in cards {
                            relay.test_deliver(&sub, card_event(&d, &d, 1, "Real"));
                        }
                        relay.test_receipt(&sub, true);
                    }
                }
                for e in &asked {
                    assert!(matches!(cases.card(e), CaseCard::Shown(_)));
                }
            });
        }
    }

    /// The subscription for changes.
    fn changes(relay: &RelayConnection) -> Vec<String> {
        let batches = batches(relay);
        relay
            .test_subscriptions()
            .into_iter()
            .map(|(sub, _)| sub)
            .filter(|sub| !batches.iter().any(|(b, _)| b == sub))
            .collect()
    }

    /// Without its subscription for changes the page says so, and asking again
    /// opens it and loads every card anew: any may have changed meanwhile.
    #[test]
    fn a_refused_subscription_for_changes_is_said_and_can_be_asked_again() {
        page(|relay, cases| {
            let answer = |id: &str, at: u64, title: &str| {
                let (sub, cards) = batches(relay).pop().unwrap();
                relay.test_deliver(&sub, board_event());
                for d in cards {
                    relay.test_deliver(&sub, card_event(&d, &format!("{id}{d}"), at, title));
                }
                relay.test_receipt(&sub, true);
            };
            let asked = many(2);
            cases.want(relay, &asked[..1]);
            answer("a", 1, "Real");
            assert!(!cases.updates_stopped());
            refuse(relay, &changes(relay)[0]);
            assert!(cases.updates_stopped());
            assert!(matches!(cases.card(&asked[0]), CaseCard::Shown(_)));

            // A new request is loaded; it does not hide that changes stopped.
            cases.want(relay, &asked);
            answer("b", 1, "Real");
            assert!(matches!(cases.card(&asked[1]), CaseCard::Shown(_)));
            assert!(changes(relay).is_empty());
            assert!(cases.updates_stopped());

            cases.retry(relay);
            assert!(!cases.updates_stopped());
            assert_eq!(changes(relay).len(), 1);
            assert_eq!(cases.card(&asked[0]), CaseCard::Loading);
            answer("c", 2, "Changed");
            let differs = CaseCard::Refused(CardCheckRefusal::TextDiffers.message());
            for e in &asked {
                assert_eq!(cases.card(e), differs);
            }
            // While changes arrive, asking again does not load the rest anew.
            cases.retry(relay);
            assert!(batches(relay).is_empty());

            // With nothing listed there is nothing to say.
            refuse(relay, &changes(relay)[0]);
            assert!(cases.updates_stopped());
            cases.want(relay, &[]);
            assert!(!cases.updates_stopped());
        });
    }

    /// Before the reader is signed in the relay leaves out what they may not
    /// see: that is no answer that a card is missing.
    #[test]
    fn an_answer_before_sign_in_does_not_say_a_card_is_missing() {
        page(|relay, cases| {
            let asked = many(1);
            cases.want(relay, &asked);
            let (sub, _) = batches(relay).pop().unwrap();
            relay.test_receipt(&sub, false);
            assert_eq!(cases.card(&asked[0]), CaseCard::Loading);
            crate::utils::host::virtual_time::advance(ANSWER_TIMEOUT_MS as u64);
            assert_eq!(cases.card(&asked[0]), CaseCard::NotLoaded);
            cases.retry(relay);
            let (sub, _) = batches(relay).pop().unwrap();
            relay.test_receipt(&sub, true);
            let missing = CaseCard::Refused(CardCheckRefusal::CardNotShown.message());
            assert_eq!(cases.card(&asked[0]), missing);
        });
    }

    /// What failed before sign-in is asked for again after it, and the page
    /// closes its subscriptions when it goes.
    #[test]
    fn signing_in_asks_again_and_leaving_the_page_closes_everything() {
        crate::utils::host::virtual_time::install();
        let relay = RelayConnection::for_tests();
        let owner = Owner::new();
        owner.with(|| {
            let cases = KanbanCases::for_page(&relay);
            let settle = crate::utils::host::virtual_time::settle;
            settle();
            cases.want(&relay, &many(1));
            refuse(&relay, &batches(&relay)[0].0);
            assert!(batches(&relay).is_empty());
            relay.authenticated().set(true);
            settle();
            assert_eq!(batches(&relay).len(), 1);

            // A break in the connection: everything is asked for once more when
            // the reader is signed in again, and the changes go on.
            relay.test_receipt(&batches(&relay)[0].0, true);
            assert!(batches(&relay).is_empty());
            let before = changes(&relay);
            relay.test_socket_closed();
            relay.authenticated().set(false);
            settle();
            relay.test_clear_sent();
            relay.test_socket_opened();
            let sent = relay.test_sent().concat();
            assert!(sent.contains(&before[0]), "asked for again: {sent}");
            assert!(batches(&relay).is_empty());
            relay.authenticated().set(true);
            settle();
            assert_eq!(batches(&relay).len(), 1);
            assert_eq!(changes(&relay), before);
            assert!(!cases.updates_stopped());
        });
        owner.cleanup();
        assert!(relay.test_subscriptions().is_empty());
    }

    #[test]
    fn a_request_that_leaves_the_list_is_let_go() {
        page(|relay, cases| {
            let asked = many(BATCH_CARDS * 4);
            cases.want(relay, &asked);
            let (first, _) = batches(relay)[0].clone();
            // Only the last batch's cards stay: the open two are closed for it.
            cases.want(relay, &asked[BATCH_CARDS * 3..]);
            let open = batches(relay);
            assert_eq!(open.len(), 1);
            assert_ne!(open[0].0, first);
            relay.test_deliver(&open[0].0, card_event("card0", "x", 1, "Real"));
            assert!(cases.versions.with_untracked(Vec::is_empty), "not listed");
            let last = format!("card{}", BATCH_CARDS * 3);
            relay.test_deliver(&open[0].0, card_event(&last, "y", 1, "Real"));
            assert_eq!(cases.versions.with_untracked(Vec::len), 1);
            cases.want(relay, &[]);
            assert!(relay.test_subscriptions().is_empty());
            assert!(cases.versions.with_untracked(Vec::is_empty));
        });
    }

    #[test]
    fn a_newer_board_replaces_the_one_held() {
        let mut all = vec![board()];
        let mut newer = board();
        newer.created_at = 5;
        newer.title = "Newer".into();
        keep_board(&mut all, newer);
        keep_board(&mut all, board());
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].title, "Newer");
    }
}
