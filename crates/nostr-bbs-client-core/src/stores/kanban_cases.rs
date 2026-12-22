//! The card behind a kanban approval request, for the pages that list requests.
//!
//! Everything in a request is its author's word. What an approver is shown, and
//! may sign for, is the card as its board shows it now
//! ([`nostr_bbs_core::card_to_approve`]); the request's own text is shown apart
//! and marked as the requester's.

use std::collections::HashSet;
use std::rc::Rc;

use leptos::prelude::*;
use nostr_bbs_core::governance::{broker::DecisionOutcome, extract_tag, KIND_ACTION_REQUEST};
use nostr_bbs_core::{
    approval_response_tags, card_to_approve, is_kanban_case_d, is_kanban_case_tags, parse_coord,
    ApproveRefusal, KanbanBoard, KanbanCard, MoveToApprove, NostrEvent, KIND_KANBAN_BOARD,
    KIND_KANBAN_CARD,
};

use crate::relay::{Filter, RelayConnection};
use crate::stores::panel_registry::ActionEntry;

/// The heading of a kanban request in a list, in place of any the request gives.
pub const KANBAN_CASE_TITLE: &str = "Kanban card move";

/// The label over a requester's own text.
pub const REQUESTER_TEXT_LABEL: &str = "Written by the requester, not checked";

/// What an approver is shown of a kanban request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownMove {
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
) -> Result<ShownMove, ApproveRefusal> {
    let MoveToApprove { card, column } = card_to_approve(board, versions.iter().cloned(), request)?;
    let target = if column.name == column.id {
        column.id
    } else {
        format!("{} ({})", column.name, column.id)
    };
    Ok(ShownMove {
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
    /// Why it may not be approved. It can still be rejected.
    Refused(&'static str),
}

/// The boards and cards that listed requests name, asked for once each.
#[derive(Clone, Copy)]
pub struct KanbanCases {
    boards: RwSignal<Vec<KanbanBoard>>,
    versions: RwSignal<Vec<KanbanCard>>,
    answered: RwSignal<HashSet<String>>,
    asked: StoredValue<HashSet<String>>,
    subs: StoredValue<Vec<String>>,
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
            answered: RwSignal::new(HashSet::new()),
            asked: StoredValue::new(HashSet::new()),
            subs: StoredValue::new(Vec::new()),
        }
    }

    /// Ask the relay for the board and card `entry` names, unless already asked.
    pub fn load(&self, relay: &RelayConnection, entry: &ActionEntry) {
        let Some(filters) = filters(entry) else {
            return;
        };
        let id = entry.event_id.clone();
        if !self
            .asked
            .try_update_value(|a| a.insert(id.clone()))
            .unwrap_or(false)
        {
            return;
        }
        let (store, answered) = (*self, self.answered);
        let sub = relay.subscribe(
            filters,
            Rc::new(move |event| store.take(&event)),
            Some(Rc::new(move || {
                let _ = answered.try_update(|a| a.insert(id.clone()));
            })),
        );
        self.subs.update_value(|s| s.push(sub));
    }

    /// Close what [`Self::load`] opened, when the page goes.
    pub fn close(&self, relay: &RelayConnection) {
        for sub in self
            .subs
            .try_update_value(std::mem::take)
            .unwrap_or_default()
        {
            relay.unsubscribe(&sub);
        }
    }

    fn take(&self, event: &NostrEvent) {
        if let Some(board) = KanbanBoard::from_event(event) {
            let _ = self.boards.try_update(|all| keep_board(all, board));
        } else if let Some(card) = KanbanCard::from_event(event) {
            let _ = self.versions.try_update(|all| {
                if !all.iter().any(|c| c.id == card.id) {
                    all.push(card);
                }
            });
        }
    }

    /// The card behind `entry` as it stands now (reactive).
    pub fn card(&self, entry: &ActionEntry) -> CaseCard {
        let answered = self.answered.with(|a| a.contains(&entry.event_id));
        self.boards
            .with(|b| self.versions.with(|v| case_card(entry, b, v, answered)))
    }
}

fn keep_board(all: &mut Vec<KanbanBoard>, board: KanbanBoard) {
    match all.iter_mut().find(|b| b.coord() == board.coord()) {
        Some(held) if held.created_at > board.created_at => {}
        Some(held) => *held = board,
        None => all.push(board),
    }
}

/// The board and card of a request, by its tags. `None` if it names no board.
fn filters(entry: &ActionEntry) -> Option<Vec<Filter>> {
    let (kind, author, board_d) = parse_coord(extract_tag(&entry.tags, "board")?)?;
    let card_d = extract_tag(&entry.tags, "card_d")?;
    (kind == KIND_KANBAN_BOARD).then(|| {
        vec![
            Filter {
                kinds: Some(vec![KIND_KANBAN_BOARD]),
                authors: Some(vec![author.to_string()]),
                d_tags: Some(vec![board_d.to_string()]),
                ..Default::default()
            },
            Filter {
                kinds: Some(vec![KIND_KANBAN_CARD]),
                d_tags: Some(vec![card_d.to_string()]),
                ..Default::default()
            },
        ]
    })
}

fn case_card(
    entry: &ActionEntry,
    boards: &[KanbanBoard],
    versions: &[KanbanCard],
    answered: bool,
) -> CaseCard {
    if filters(entry).is_none() {
        return CaseCard::Refused(ApproveRefusal::NotForThisBoard.message());
    }
    if !answered {
        return CaseCard::Loading;
    }
    let named = extract_tag(&entry.tags, "board");
    let Some(board) = boards.iter().find(|b| named == Some(b.coord().as_str())) else {
        return CaseCard::Refused(ApproveRefusal::CardNotShown.message());
    };
    match shown_move(board, versions, &request_event(entry)) {
        Ok(shown) => CaseCard::Shown(shown),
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
        let shown = |e: &ActionEntry| case_card(e, &[board()], &versions, true);
        assert_eq!(
            shown(&asking_for("Real", "text", "done")),
            CaseCard::Shown(ShownMove {
                title: "Real".into(),
                description: "text".into(),
                target: "Done (done)".into(),
            })
        );
    }

    #[test]
    fn a_request_for_other_text_is_not_to_be_approved() {
        let versions = [card("1", 1, "Real", "text")];
        let answer =
            |e: &ActionEntry, boards: &[KanbanBoard]| case_card(e, boards, &versions, true);
        let refused = |r: ApproveRefusal| CaseCard::Refused(r.message());
        let other = asking_for("Real", "other text", "done");
        assert_eq!(
            answer(&other, &[board()]),
            refused(ApproveRefusal::TextDiffers)
        );
        // A request made before it named the text.
        let mut old = asking_for("Real", "text", "done");
        old.tags.retain(|t| t[0] != "card_text");
        assert_eq!(
            answer(&old, &[board()]),
            refused(ApproveRefusal::TextNotNamed)
        );
        let good = asking_for("Real", "text", "done");
        assert_eq!(answer(&good, &[]), refused(ApproveRefusal::CardNotShown));
        assert_eq!(case_card(&good, &[], &[], false), CaseCard::Loading);
        // The retro client's earlier form names no card.
        let mut earlier = entry(&[&["a", BOARD]]);
        earlier.d_tag = "kanban-move-card1-1".into();
        assert!(is_kanban_case(&earlier));
        assert_eq!(
            answer(&earlier, &[board()]),
            refused(ApproveRefusal::NotForThisBoard)
        );
    }

    /// What is shown is what an approval signs: a request that says one thing
    /// twice, or leaves it blank, is not to be approved.
    #[test]
    fn a_request_that_can_be_read_two_ways_is_not_to_be_approved() {
        let versions = [card("1", 1, "Real", "text")];
        let refused = |e: &ActionEntry| {
            matches!(
                case_card(e, &[board()], &versions, true),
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
            let shown = case_card(&asked, &[board()], &versions, true);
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
    fn only_the_board_and_card_named_are_asked_for() {
        let asked = filters(&asking_for("T", "", "done")).unwrap();
        assert_eq!(asked[0].kinds, Some(vec![KIND_KANBAN_BOARD]));
        assert_eq!(asked[0].authors, Some(vec![KEY.to_string()]));
        assert_eq!(asked[0].d_tags, Some(vec!["board1".to_string()]));
        assert_eq!(asked[1].kinds, Some(vec![KIND_KANBAN_CARD]));
        assert_eq!(asked[1].d_tags, Some(vec!["card1".to_string()]));
        assert!(filters(&entry(&[&["board", "x"], &["card_d", "card1"]])).is_none());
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
