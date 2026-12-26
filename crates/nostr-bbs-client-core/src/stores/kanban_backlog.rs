//! The Backlog column of every kanban board, both clients.
//!
//! A board's columns are part of the event its owner signed, so only the owner
//! could add one to a board that exists. The clients show the Backlog on every
//! board instead: a card in it carries `["s", "backlog"]` like any other move.

use nostr_bbs_core::kanban::{BoardColumn, KanbanBoard};

/// The id of the Backlog column, on cards and on new boards.
pub const BACKLOG_ID: &str = "backlog";
/// The name the Backlog column is shown under.
pub const BACKLOG_NAME: &str = "Backlog";

fn is_backlog(column: &BoardColumn) -> bool {
    column.id == BACKLOG_ID || column.name.trim().eq_ignore_ascii_case(BACKLOG_NAME)
}

/// `board` with a Backlog as its first column. A board that declares one of its
/// own, by id or by name, is left as its owner made it. An owner who declares one
/// later should give it the id [`BACKLOG_ID`]: cards already moved to the Backlog
/// carry that id, and no column shows them under another.
pub fn with_backlog(mut board: KanbanBoard) -> KanbanBoard {
    if !board.columns.iter().any(is_backlog) {
        let backlog = BoardColumn {
            id: BACKLOG_ID.to_string(),
            name: BACKLOG_NAME.to_string(),
            order: 0,
        };
        board.columns.insert(0, backlog);
    }
    board
}

/// The column a new card starts in: the first that is neither the Backlog nor
/// approval-gated. A board with no such column takes it in its first.
pub fn new_card_column(board: &KanbanBoard) -> String {
    board
        .columns
        .iter()
        .find(|c| !is_backlog(c) && !board.column_needs_approval(&c.id))
        .or_else(|| board.columns.first())
        .map(|c| c.id.clone())
        .unwrap_or_else(|| "todo".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn board(columns: &[(&str, &str)]) -> KanbanBoard {
        KanbanBoard {
            id: "11".repeat(32),
            pubkey: "22".repeat(32),
            d_tag: "board1".into(),
            title: "Board".into(),
            description: String::new(),
            columns: columns
                .iter()
                .zip(0..)
                .map(|((id, name), order)| BoardColumn {
                    id: id.to_string(),
                    name: name.to_string(),
                    order,
                })
                .collect(),
            approval_columns: vec!["done".into()],
            maintainers: Vec::new(),
            zone: Some("family".into()),
            created_at: 1,
        }
    }

    fn ids(board: &KanbanBoard) -> Vec<&str> {
        board.columns.iter().map(|c| c.id.as_str()).collect()
    }

    #[test]
    fn a_board_without_a_backlog_is_shown_with_one_first() {
        let shown = with_backlog(board(&[("todo", "To do"), ("done", "Done")]));
        assert_eq!(ids(&shown), ["backlog", "todo", "done"]);
        assert!(!shown.column_needs_approval(BACKLOG_ID));
        assert_eq!(new_card_column(&shown), "todo");
        assert_eq!(with_backlog(shown.clone()), shown);
    }

    #[test]
    fn a_backlog_the_owner_declared_is_kept_as_it_is() {
        for own in [("backlog", "Later"), ("b1", "BACKLOG ")] {
            let declared = board(&[("todo", "To do"), own]);
            assert_eq!(with_backlog(declared.clone()), declared);
            assert_eq!(new_card_column(&declared), "todo");
        }
    }

    #[test]
    fn a_new_card_does_not_start_in_a_gated_column() {
        let gated = board(&[("backlog", "Backlog"), ("done", "Done")]);
        assert_eq!(new_card_column(&gated), "backlog");
        let later = board(&[("done", "Done"), ("todo", "To do")]);
        assert_eq!(new_card_column(&later), "todo");
    }

    #[test]
    fn a_board_of_only_a_backlog_takes_new_cards_there() {
        let only = board(&[("b1", "Backlog")]);
        assert_eq!(new_card_column(&only), "b1");
    }
}
