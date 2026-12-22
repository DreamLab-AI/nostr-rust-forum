//! The zone of a kanban event (kinds 30301 and 30302), for writing and reading.
//!
//! A card belongs to its board, so its zone is its board's zone. The zone tag a
//! card version carries must say the same, and it is the board's zone that write
//! access is checked against. "The board" is the version stored at the
//! coordinate the card names; only that key can replace it, and it keeps the
//! zone it was first stored with.
//!
//! The rules are pure functions over the stored board's zone, which this module
//! reads with [`super::kanban_gate::SELECT_BOARD_SQL`].

use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::{parse_coord, read_zone_tag, KanbanCard, KIND_KANBAN_BOARD};

use super::NostrRelayDO;

/// Boards remembered at once for reading.
const BOARD_ZONE_CACHE_MAX: usize = 1024;

/// Refusal: a card version's zone tag is not its board's.
pub(crate) const CARD_ZONE_REFUSAL: &str = "blocked: kanban_card_zone_mismatch";

/// Refusal: a board version's zone tag is not the stored board's.
pub(crate) const BOARD_ZONE_REFUSAL: &str = "blocked: kanban_board_zone_fixed";

/// Refusal: the board could not be looked up.
pub(crate) const BOARD_LOOKUP_REFUSAL: &str = "error: could not look up the board; retry";

/// What is known of the stored board an event concerns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StoredBoard {
    /// The board could not be looked up.
    Unknown,
    /// No board is stored at that coordinate.
    Absent,
    /// The stored board's zone tag (`None`: a board of no zone).
    Zone(Option<String>),
}

impl StoredBoard {
    /// From the answer to a board lookup (`Err` is a storage failure).
    pub(crate) fn from_lookup(found: Result<Option<&NostrEvent>, ()>) -> Self {
        match found {
            Err(()) => Self::Unknown,
            Ok(None) => Self::Absent,
            Ok(Some(board)) => Self::Zone(read_zone_tag(board).map(str::to_string)),
        }
    }
}

/// The `(pubkey, d)` of the board an event concerns: the board a card names, or
/// a board's own coordinate. `None` when the event is neither.
pub(crate) fn board_of(event: &NostrEvent) -> Option<(String, String)> {
    if event.kind == KIND_KANBAN_BOARD {
        let d = super::filter::d_tag_value(event);
        return (!d.is_empty()).then(|| (event.pubkey.clone(), d));
    }
    let card = KanbanCard::from_event(event)?;
    let (_, pubkey, d) = parse_coord(&card.board)?;
    Some((pubkey.to_string(), d.to_string()))
}

/// The zone whose write access `event` needs (`None`: no zone), or why it is
/// refused whatever access its author has.
///
/// A card must carry its stored board's zone, admins' cards included: clients
/// show no other. A board must carry the zone it is stored with, except an
/// admin's own. With no board stored, the event's own tag is all there is.
pub(crate) fn write_zone(
    event: &NostrEvent,
    board: &StoredBoard,
    is_admin: bool,
) -> Result<Option<String>, &'static str> {
    let own = read_zone_tag(event);
    match board {
        StoredBoard::Unknown => return Err(BOARD_LOOKUP_REFUSAL),
        StoredBoard::Zone(zone) if zone.as_deref() != own => {
            if event.kind != KIND_KANBAN_BOARD {
                return Err(CARD_ZONE_REFUSAL);
            }
            if !is_admin {
                return Err(BOARD_ZONE_REFUSAL);
            }
        }
        StoredBoard::Zone(_) | StoredBoard::Absent => {}
    }
    Ok(own.map(str::to_string))
}

/// Who may read a kanban event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Readers {
    /// Everyone.
    Everyone,
    /// Readers of this zone, the author and admins.
    Zone(String),
    /// The author and admins.
    AuthorOnly,
}

/// Who may read `event`, given its stored board. A card outside its board's
/// zone is for its author and admins; so is an untagged card whose board could
/// not be looked up. `board` is not used for a board event.
pub(crate) fn readers(event: &NostrEvent, board: &StoredBoard) -> Readers {
    let own = read_zone_tag(event);
    if event.kind != KIND_KANBAN_BOARD {
        match board {
            StoredBoard::Zone(zone) if zone.as_deref() != own => return Readers::AuthorOnly,
            StoredBoard::Unknown if own.is_none() => return Readers::AuthorOnly,
            _ => {}
        }
    }
    match own {
        Some(zone) => Readers::Zone(zone.to_string()),
        None => Readers::Everyone,
    }
}

impl NostrRelayDO {
    /// [`write_zone`] of an incoming kanban event, its board read from storage.
    pub(crate) async fn kanban_write_zone(
        &self,
        event: &NostrEvent,
        is_admin: bool,
    ) -> Result<Option<String>, &'static str> {
        let board = match board_of(event) {
            Some((pubkey, d)) => self.stored_board(&pubkey, &d).await,
            None => StoredBoard::Absent,
        };
        write_zone(event, &board, is_admin)
    }

    /// [`readers`] of a kanban event. The board's zone is remembered for a few
    /// seconds, so a page of cards costs one lookup.
    pub(crate) async fn kanban_readers(&self, event: &NostrEvent) -> Readers {
        if event.kind == KIND_KANBAN_BOARD {
            return readers(event, &StoredBoard::Absent);
        }
        let Some((pubkey, d)) = board_of(event) else {
            return readers(event, &StoredBoard::Absent);
        };
        let key = nostr_bbs_core::board_coord(&pubkey, &d);
        let now = crate::auth::js_now_secs();
        if let Some(board) = self.board_zone_cache.get(&key, now) {
            return readers(event, &board);
        }
        let board = self.stored_board(&pubkey, &d).await;
        if board != StoredBoard::Unknown {
            // Cards may name any board, stored or not: keep the memo small.
            if self.board_zone_cache.len() >= BOARD_ZONE_CACHE_MAX {
                self.board_zone_cache.clear();
            }
            self.board_zone_cache.insert(&key, board.clone(), now);
        }
        readers(event, &board)
    }

    async fn stored_board(&self, pubkey: &str, d: &str) -> StoredBoard {
        let found = self.kanban_board_event(pubkey, d).await;
        StoredBoard::from_lookup(found.as_ref().map(Option::as_ref).map_err(|()| ()))
    }
}

#[cfg(test)]
mod tests {
    use super::super::kanban_gate::SELECT_BOARD_SQL;
    use super::*;
    use nostr_bbs_core::KIND_KANBAN_CARD;
    use rusqlite::{params, Connection, OptionalExtension};

    const OWNER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const MEMBER: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn event(
        kind: u64,
        pubkey: &str,
        zone: Option<&str>,
        mut tags: Vec<Vec<String>>,
    ) -> NostrEvent {
        if let Some(z) = zone {
            tags.push(vec!["zone".into(), z.into()]);
        }
        NostrEvent {
            id: "1".repeat(64),
            pubkey: pubkey.into(),
            created_at: 5,
            kind,
            tags,
            content: String::new(),
            sig: String::new(),
        }
    }

    fn board(zone: Option<&str>) -> NostrEvent {
        let tags = vec![
            vec!["d".into(), "board1".into()],
            vec!["col".into(), "todo".into(), "To do".into(), "0".into()],
        ];
        event(KIND_KANBAN_BOARD, OWNER, zone, tags)
    }

    fn card(zone: Option<&str>) -> NostrEvent {
        let tags = vec![
            vec!["d".into(), "card1".into()],
            vec!["a".into(), format!("30301:{OWNER}:board1")],
            vec!["s".into(), "todo".into()],
        ];
        event(KIND_KANBAN_CARD, MEMBER, zone, tags)
    }

    /// A database holding `stored`, each under its index as id.
    fn db(stored: &[NostrEvent]) -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute(crate::EVENTS_CREATE_SQL, []).unwrap();
        for (i, e) in stored.iter().enumerate() {
            conn.execute(
                "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig, d_tag, \
                 received_at) VALUES (?1, ?2, ?3, ?4, ?5, '', '', ?6, 0)",
                params![
                    format!("{i:064}"),
                    e.pubkey,
                    e.created_at as i64,
                    e.kind as i64,
                    serde_json::to_string(&e.tags).unwrap(),
                    super::super::filter::d_tag_value(e)
                ],
            )
            .unwrap();
        }
        conn
    }

    /// What the Worker learns of `event`'s board from a table holding `stored`.
    fn lookup(stored: &[NostrEvent], event: &NostrEvent) -> StoredBoard {
        let conn = db(stored);
        let Some((pubkey, d)) = board_of(event) else {
            return StoredBoard::Absent;
        };
        let tags: Option<String> = conn
            .query_row(SELECT_BOARD_SQL, params![pubkey, d], |r| r.get("tags"))
            .optional()
            .unwrap();
        let found = tags.map(|t| {
            let mut e = board(None);
            e.tags = serde_json::from_str(&t).unwrap();
            e
        });
        StoredBoard::from_lookup(Ok(found.as_ref()))
    }

    #[test]
    fn a_card_needs_write_access_to_its_boards_zone() {
        let stored = [board(Some("family"))];
        let c = card(Some("family"));
        let zone = write_zone(&c, &lookup(&stored, &c), false);
        assert_eq!(zone, Ok(Some("family".into())));
    }

    #[test]
    fn a_card_whose_zone_is_not_its_boards_is_refused() {
        for (board_zone, card_zone) in [
            (Some("family"), None),
            (Some("family"), Some("public")),
            (Some("family"), Some("Family")),
            (None, Some("public")),
        ] {
            let stored = [board(board_zone)];
            let c = card(card_zone);
            for is_admin in [false, true] {
                assert_eq!(
                    write_zone(&c, &lookup(&stored, &c), is_admin),
                    Err(CARD_ZONE_REFUSAL),
                    "{board_zone:?} {card_zone:?} admin={is_admin}"
                );
            }
        }
    }

    #[test]
    fn a_card_of_a_board_without_a_zone_has_none() {
        let c = card(None);
        assert_eq!(write_zone(&c, &lookup(&[board(None)], &c), false), Ok(None));
    }

    #[test]
    fn a_card_of_a_board_not_stored_is_judged_by_its_own_tag() {
        for zone in [None, Some("family")] {
            let c = card(zone);
            let expected = zone.map(str::to_string);
            assert_eq!(write_zone(&c, &lookup(&[], &c), false), Ok(expected));
        }
    }

    #[test]
    fn a_failed_board_lookup_refuses_the_write() {
        for e in [card(Some("family")), card(None), board(Some("family"))] {
            assert_eq!(
                write_zone(&e, &StoredBoard::from_lookup(Err(())), false),
                Err(BOARD_LOOKUP_REFUSAL)
            );
        }
    }

    #[test]
    fn a_board_keeps_the_zone_it_was_stored_with() {
        let stored = [board(Some("family"))];
        for zone in [None, Some("public")] {
            let b = board(zone);
            let found = lookup(&stored, &b);
            assert_eq!(write_zone(&b, &found, false), Err(BOARD_ZONE_REFUSAL));
            // An admin may move their own board.
            let expected = zone.map(str::to_string);
            assert_eq!(write_zone(&b, &found, true), Ok(expected));
        }
        let same = board(Some("family"));
        let zone = write_zone(&same, &lookup(&stored, &same), false);
        assert_eq!(zone, Ok(Some("family".into())));
        // A board of no zone stays one: tagging it would strand its cards.
        let tagged = board(Some("public"));
        let found = lookup(&[board(None)], &tagged);
        assert_eq!(write_zone(&tagged, &found, false), Err(BOARD_ZONE_REFUSAL));
    }

    /// A board version clients cannot parse (no columns) still fixes the zone.
    #[test]
    fn a_board_without_columns_still_has_its_zone() {
        let mut bare = board(Some("family"));
        bare.tags.retain(|t| t[0] != "col");
        let c = card(None);
        assert_eq!(
            write_zone(&c, &lookup(&[bare], &c), false),
            Err(CARD_ZONE_REFUSAL)
        );
    }

    #[test]
    fn a_new_board_is_judged_by_its_own_tag() {
        // Another key's board of the same name is another board.
        let mut other = board(Some("family"));
        other.pubkey = MEMBER.into();
        let b = board(Some("public"));
        assert_eq!(
            write_zone(&b, &lookup(&[other], &b), false),
            Ok(Some("public".into()))
        );
    }

    #[test]
    fn a_card_whose_zone_is_not_its_boards_is_for_its_author_only() {
        for (board_zone, card_zone) in [
            (Some("family"), None),
            (Some("family"), Some("public")),
            (None, Some("public")),
        ] {
            let c = card(card_zone);
            assert_eq!(
                readers(&c, &lookup(&[board(board_zone)], &c)),
                Readers::AuthorOnly,
                "{board_zone:?} {card_zone:?}"
            );
        }
    }

    #[test]
    fn a_matching_card_and_every_board_are_read_by_their_zone() {
        let family = [board(Some("family"))];
        let c = card(Some("family"));
        assert_eq!(
            readers(&c, &lookup(&family, &c)),
            Readers::Zone("family".into())
        );
        let b = board(Some("family"));
        assert_eq!(
            readers(&b, &StoredBoard::Absent),
            Readers::Zone("family".into())
        );
        assert_eq!(
            readers(&board(None), &StoredBoard::Absent),
            Readers::Everyone
        );
        let c = card(None);
        assert_eq!(readers(&c, &lookup(&[board(None)], &c)), Readers::Everyone);
        assert_eq!(readers(&c, &StoredBoard::Absent), Readers::Everyone);
    }

    /// A failed lookup never widens the readers.
    #[test]
    fn a_failed_board_lookup_hides_an_untagged_card() {
        assert_eq!(
            readers(&card(None), &StoredBoard::Unknown),
            Readers::AuthorOnly
        );
        assert_eq!(
            readers(&card(Some("family")), &StoredBoard::Unknown),
            Readers::Zone("family".into())
        );
    }

    /// The handler asks both rules: the write rule before it stores, for every
    /// author, and the read rule in the one read gate.
    #[test]
    fn the_handlers_ask_these_rules() {
        let handler = include_str!("nip_handlers.rs");
        let asked = handler
            .find("self.kanban_write_zone(&event, is_admin)")
            .unwrap();
        assert!(asked < handler.find("self.save_event(").unwrap());
        let gate = handler
            .find("pub(crate) async fn authorize_event(")
            .unwrap();
        let gate = &handler[gate..];
        let end = gate.find("\n    }\n").unwrap();
        assert!(gate[..end].contains("self.kanban_readers(event)"));
    }

    /// The operator's query lists exactly the versions the rule leaves out.
    #[test]
    fn the_operators_query_lists_the_cards_outside_their_boards_zone() {
        const QUERY: &str =
            include_str!("../../../../scripts/sql/cards-outside-their-boards-zone.sql");
        let mut lost = card(None);
        lost.tags[1][1] = format!("30301:{MEMBER}:gone");
        let mut two_tags = card(Some("family"));
        two_tags.tags.push(vec!["zone".into(), "public".into()]);
        let family = [
            board(Some("family")),
            card(Some("family")),
            card(None),
            card(Some("public")),
            lost,
            two_tags,
        ];
        let open = [board(None), card(None), card(Some("public"))];
        for (stored, expected) in [(&family[..], vec![2, 3]), (&open[..], vec![2])] {
            let conn = db(stored);
            let mut query = conn.prepare(QUERY).unwrap();
            let mut listed: Vec<usize> = query
                .query_map([], |r| r.get::<_, String>("id"))
                .unwrap()
                .map(|id| id.unwrap().parse().unwrap())
                .collect();
            listed.sort_unstable();
            assert_eq!(listed, expected);
            let by_rule: Vec<usize> = (0..stored.len())
                .filter(|i| stored[*i].kind == KIND_KANBAN_CARD)
                .filter(|i| {
                    readers(&stored[*i], &lookup(stored, &stored[*i])) == Readers::AuthorOnly
                })
                .collect();
            assert_eq!(by_rule, expected);
        }
    }
}
