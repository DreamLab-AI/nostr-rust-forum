//! The zone of a kanban event (kinds 30301 and 30302), for writing and reading.
//!
//! A card belongs to its board, so its zone is its board's zone. The zone tag a
//! card version carries must say the same, and it is the board's zone that write
//! access is checked against. "The board" is the version stored at the
//! coordinate the card names; only that key can replace it, and it keeps the
//! zone it is stored with until its author deletes it.
//!
//! The same holds for what quotes a card: an agent intent, an approval request
//! or its decision, a due date in the calendar. Those are read by the zone of
//! the board they concern ([`quote_readers`]), not only by their own tag.
//!
//! The rules are pure functions over the stored board's zone, which this module
//! reads with [`super::kanban_gate::SELECT_BOARD_SQL`].

use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::governance::{KIND_ACTION_REQUEST, KIND_ACTION_RESPONSE};
use nostr_bbs_core::{
    decision_request_link, is_kanban_approval_request, is_kanban_case_d, is_kanban_kind,
    parse_coord, read_zone_tag, KanbanCard, KIND_AGENT_INTENT, KIND_KANBAN_BOARD, KIND_KANBAN_CARD,
    ZONE_TAG,
};

use super::membership::{judged_by_groups, Groups};
use super::nip_handlers::{reference_unseen, RefScope, ViewerContext};
use super::read_cache::TtlCache;
use super::reference_lookup::{Limit, RefZone, ZoneRule};
use super::NostrRelayDO;
use crate::zone_config::ZoneConfig;

/// Boards remembered at once for reading.
const BOARD_ZONE_CACHE_MAX: usize = 1024;

/// Refusal: a card version's zone tag is not its board's.
pub(crate) const CARD_ZONE_REFUSAL: &str = "blocked: kanban_card_zone_mismatch";

/// Refusal: a board version's zone tag is not the stored board's.
pub(crate) const BOARD_ZONE_REFUSAL: &str = "blocked: kanban_board_zone_fixed";

/// Refusal: a board's or card's zone tag names no zone.
pub(crate) const EMPTY_ZONE_REFUSAL: &str = "blocked: kanban_zone_empty";

/// Refusal: an event about a card or board does not carry its board's zone.
pub(crate) const QUOTE_ZONE_REFUSAL: &str = "blocked: kanban_reference_zone_mismatch";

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
    /// What stands for the board is for its author and admins only.
    Hidden,
}

impl StoredBoard {
    /// From the answer to a board lookup (`Err` is a storage failure).
    pub(crate) fn from_lookup(found: &Result<Option<NostrEvent>, ()>) -> Self {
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

/// Whether `event` has a zone tag that names no zone: one with an empty value, or
/// with none.
fn names_no_zone(event: &NostrEvent) -> bool {
    event
        .tags
        .iter()
        .any(|t| t.first().is_some_and(|n| n == ZONE_TAG) && t.get(1).is_none_or(String::is_empty))
}

/// The zone whose write access `event` needs (`None`: no zone), or why it is
/// refused whatever access its author has.
///
/// A card's board must be stored, and be there for its author
/// ([`reference_unseen`], first, so that nothing else is said of it). The card
/// must carry that board's zone, admins' cards included: clients show no other.
/// A board must carry the zone it is stored with, except an admin's own; a new
/// one is judged by its own tag. A zone tag that names no zone is refused,
/// whoever signs.
pub(crate) fn write_zone(
    event: &NostrEvent,
    board: &StoredBoard,
    is_admin: bool,
    can_read: impl Fn(&str) -> bool,
) -> Result<Option<String>, &'static str> {
    if names_no_zone(event) {
        return Err(EMPTY_ZONE_REFUSAL);
    }
    if event.kind != KIND_KANBAN_BOARD && *board != StoredBoard::Unknown {
        let seen = |limit: &Limit| limit.zone().is_some_and(&can_read);
        let scope = scope_of_boards(std::slice::from_ref(board));
        if let Some(reason) = reference_unseen(&scope, is_admin, seen) {
            return Err(reason);
        }
    }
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
        StoredBoard::Hidden => return Err(CARD_ZONE_REFUSAL),
        StoredBoard::Zone(_) | StoredBoard::Absent => {}
    }
    Ok(own.map(str::to_string))
}

/// Who may read a kanban event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Readers {
    /// Everyone.
    Everyone,
    /// Whoever may read every one of these zones, the author and admins.
    Zones(Vec<String>),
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
            StoredBoard::Hidden => return Readers::AuthorOnly,
            _ => {}
        }
    }
    match own {
        Some(zone) => Readers::Zones(vec![zone.to_string()]),
        None => Readers::Everyone,
    }
}

/// Whether `ctx` may read `event`, given who its readers are. The agent an
/// intent is addressed to (`p`) reads that intent, and nothing else by it.
pub(crate) fn permits(
    readers: &Readers,
    event: &NostrEvent,
    ctx: &ViewerContext,
    zones: &ZoneConfig,
) -> bool {
    let is_viewer = |key: &str| {
        ctx.session_pubkey.as_deref() == Some(key) || ctx.access_pubkey.as_deref() == Some(key)
    };
    let in_zones = match readers {
        Readers::Everyone => true,
        Readers::Zones(all) => all
            .iter()
            .all(|z| zones.can_read(z, &ctx.viewer_cohorts, false)),
        Readers::AuthorOnly => false,
    };
    in_zones
        || ctx.viewer_is_admin
        || is_viewer(&event.pubkey)
        || (event.kind == KIND_AGENT_INTENT
            && event
                .tags
                .iter()
                .any(|t| t.len() >= 2 && t[0] == "p" && is_viewer(&t[1])))
}

/// The most boards and cards an event may name and still be read by zone.
const MAX_QUOTED: usize = 8;

/// The board and card coordinates `event` names, as `(kind, pubkey, d)`, when it
/// is one that can quote a card: it names one, or it is an agent intent or a
/// kanban approval request or decision. `None` for every other event, for
/// boards and cards themselves, and for a deletion, which every client that
/// holds the event must receive.
pub(crate) fn quoted(event: &NostrEvent) -> Option<Vec<(u64, String, String)>> {
    if is_kanban_kind(event.kind) || event.kind == 5 {
        return None;
    }
    let mut named: Vec<(u64, String, String)> = Vec::new();
    for t in &event.tags {
        if t.len() < 2 || !matches!(t[0].as_str(), "a" | "A" | "board") {
            continue;
        }
        let Some((kind, pubkey, d)) = parse_coord(&t[1]) else {
            continue;
        };
        let name = (kind, pubkey.to_string(), d.to_string());
        if is_kanban_kind(kind) && !named.contains(&name) {
            named.push(name);
        }
    }
    let is_kanban_decision = event.kind == KIND_ACTION_RESPONSE
        && (event
            .tags
            .iter()
            .any(|t| t.len() >= 2 && t[0] == "k" && t[1] == KIND_KANBAN_CARD.to_string())
            || is_kanban_case_d(&super::filter::d_tag_value(event)));
    let is_about_a_card =
        event.kind == KIND_AGENT_INTENT || is_kanban_approval_request(event) || is_kanban_decision;
    if named.is_empty() && !is_about_a_card {
        return None;
    }
    // A board says where the card is. The card coordinate beside it is that of
    // whoever wrote one version, which may have been replaced.
    if named.iter().any(|(kind, ..)| *kind == KIND_KANBAN_BOARD) {
        named.retain(|(kind, ..)| *kind == KIND_KANBAN_BOARD);
    }
    Some(named)
}

/// The id of the request a kanban decision answers, when the decision names no
/// board or card itself (`named` is what [`quoted`] found). The governance pages
/// sign such a decision: only its case (`d`) and its request (`e`).
pub(crate) fn request_to_ask<'a>(
    event: &'a NostrEvent,
    named: &[(u64, String, String)],
) -> Option<&'a str> {
    (event.kind == KIND_ACTION_RESPONSE && named.is_empty())
        .then(|| decision_request_link(event))
        .flatten()
}

/// What stands for the board of a decision that names none: whatever its stored
/// request is read by. `boards` are those the request names. A request that is
/// not of the decision's own case says nothing, as if none were stored; one for
/// its author only, or read by several zones, hides the decision.
pub(crate) fn board_of_request(
    decision: &NostrEvent,
    request: &NostrEvent,
    boards: &[StoredBoard],
) -> StoredBoard {
    let case = super::filter::d_tag_value(decision);
    if !is_kanban_approval_request(request) || super::filter::d_tag_value(request) != case {
        return StoredBoard::Absent;
    }
    if boards.contains(&StoredBoard::Unknown) {
        return StoredBoard::Unknown;
    }
    match quote_readers(request, boards) {
        Readers::Everyone => StoredBoard::Zone(None),
        Readers::Zones(mut zones) if zones.len() == 1 => StoredBoard::Zone(zones.pop()),
        Readers::Zones(_) | Readers::AuthorOnly => StoredBoard::Hidden,
    }
}

fn is_calendar_event(kind: u64) -> bool {
    matches!(
        kind,
        nostr_bbs_core::KIND_CALENDAR_DATE_EVENT | nostr_bbs_core::KIND_CALENDAR_EVENT
    )
}

/// Who may read an event that quotes a card, given each board it names: readers
/// of the event's own zone and of every such board's (for a decision naming
/// none, [`board_of_request`]). With no tag and no board
/// found, or a failed lookup, its author and admins.
///
/// A calendar event in its board's zone is left to the calendar projection,
/// which shows some viewers the time only.
pub(crate) fn quote_readers(event: &NostrEvent, boards: &[StoredBoard]) -> Readers {
    let own = read_zone_tag(event);
    if boards.contains(&StoredBoard::Unknown) || boards.contains(&StoredBoard::Hidden) {
        return Readers::AuthorOnly;
    }
    let found = |b: &&StoredBoard| matches!(b, StoredBoard::Zone(_));
    if own.is_none() && (boards.is_empty() || !boards.iter().all(|b| found(&b))) {
        return Readers::AuthorOnly;
    }
    let mut zones: Vec<String> = own.map(str::to_string).into_iter().collect();
    for board in boards {
        if let StoredBoard::Zone(Some(zone)) = board {
            if !zones.contains(zone) {
                zones.push(zone.clone());
            }
        }
    }
    if zones.is_empty() || (is_calendar_event(event.kind) && zones.len() == 1 && own.is_some()) {
        return Readers::Everyone;
    }
    Readers::Zones(zones)
}

/// Where the boards an event names are, as for what a comment names: one that is
/// not stored, or is for others only, makes it unknown.
fn scope_of_boards(boards: &[StoredBoard]) -> RefScope {
    if boards.contains(&StoredBoard::Unknown) {
        return RefScope::Unavailable;
    }
    let mut limits: Vec<Limit> = Vec::new();
    for board in boards {
        match board {
            StoredBoard::Zone(None) => {}
            StoredBoard::Zone(Some(zone)) => limits.push(
                RefZone {
                    zone: zone.clone(),
                    rule: ZoneRule::Quote,
                }
                .into(),
            ),
            StoredBoard::Unknown | StoredBoard::Absent | StoredBoard::Hidden => {
                return RefScope::Unknown
            }
        }
    }
    if limits.is_empty() {
        RefScope::Unscoped
    } else {
        RefScope::Within(limits)
    }
}

/// Why an intent, approval request or calendar event about a board is refused:
/// a board it names is not there for its author ([`reference_unseen`], first, so
/// that nothing else is said of it), or its zone tag is not each board's zone.
pub(crate) fn quote_refusal(
    event: &NostrEvent,
    boards: &[StoredBoard],
    is_admin: bool,
    can_read: impl Fn(&str) -> bool,
) -> Option<&'static str> {
    let own = read_zone_tag(event);
    let seen = |limit: &Limit| limit.zone().is_some_and(&can_read);
    let elsewhere =
        |board: &StoredBoard| matches!(board, StoredBoard::Zone(zone) if zone.as_deref() != own);
    reference_unseen(&scope_of_boards(boards), is_admin, seen)
        .or_else(|| boards.iter().any(elsewhere).then_some(QUOTE_ZONE_REFUSAL))
}

/// Whether [`quote_refusal`] is asked of `event` before it is stored. A decision
/// is not refused for its request's zone, and other kinds are gated on reading.
pub(crate) fn is_quote_checked_on_write(event: &NostrEvent) -> bool {
    matches!(event.kind, KIND_AGENT_INTENT | KIND_ACTION_REQUEST) || is_calendar_event(event.kind)
}

/// Whether an author with `cohorts` may store an event of `kind` about a board in
/// `zone`. An intent sends work off a board, so it takes write access; an
/// approval request asks for a move, so read access is enough. A calendar event
/// has its own write gate.
fn may_quote(kind: u64, zone: &str, cohorts: &[String], zones: &ZoneConfig) -> bool {
    is_calendar_event(kind)
        || zones.cohorts_can_write(zone, cohorts)
        || (kind == KIND_ACTION_REQUEST && zones.can_read(zone, cohorts, false))
}

/// Where the stored boards, cards and requests an event names are read.
/// `Err` is a storage failure.
pub(crate) trait KanbanStore {
    /// The board stored at `(pubkey, d)`.
    async fn board(&self, pubkey: &str, d: &str) -> Result<Option<NostrEvent>, ()>;
    /// The card version `pubkey` holds at `d`.
    async fn card(&self, pubkey: &str, d: &str) -> Result<Option<NostrEvent>, ()>;
    /// The kanban approval request `id`.
    async fn request(&self, id: &str) -> Result<Option<NostrEvent>, ()>;
}

impl KanbanStore for NostrRelayDO {
    async fn board(&self, pubkey: &str, d: &str) -> Result<Option<NostrEvent>, ()> {
        self.kanban_board_event(pubkey, d).await
    }

    async fn card(&self, pubkey: &str, d: &str) -> Result<Option<NostrEvent>, ()> {
        self.kanban_card_event(pubkey, d).await
    }

    async fn request(&self, id: &str) -> Result<Option<NostrEvent>, ()> {
        self.kanban_request_event(id).await
    }
}

/// The rules above, asked of what is stored. Boards read for reading are
/// remembered for a few seconds, so a page of cards costs one lookup.
pub(crate) struct Boards<'a, S> {
    store: &'a S,
    memory: &'a TtlCache<StoredBoard>,
    now: u64,
}

impl<S: KanbanStore> Boards<'_, S> {
    /// [`write_zone`] of an incoming kanban event.
    async fn write_zone(
        &self,
        event: &NostrEvent,
        is_admin: bool,
        can_read: impl Fn(&str) -> bool,
    ) -> Result<Option<String>, &'static str> {
        let board = match board_of(event) {
            Some((pubkey, d)) => self.stored(&pubkey, &d).await,
            None => StoredBoard::Absent,
        };
        write_zone(event, &board, is_admin, can_read)
    }

    /// The board a kanban event is read by, remembered. A board event is read
    /// by its own tag.
    async fn board_read_by(&self, event: &NostrEvent) -> StoredBoard {
        match board_of(event) {
            Some((pubkey, d)) if event.kind != KIND_KANBAN_BOARD => {
                self.remembered(KIND_KANBAN_BOARD, &pubkey, &d).await
            }
            _ => StoredBoard::Absent,
        }
    }

    /// [`readers`] of a kanban event.
    async fn readers(&self, event: &NostrEvent) -> Readers {
        readers(event, &self.board_read_by(event).await)
    }

    /// Who may read `event` for the board it is, is on or quotes; `None` when it
    /// has none. `Err`: a board could not be looked up, so nothing is known.
    async fn audience(&self, event: &NostrEvent) -> Result<Option<Readers>, ()> {
        if is_kanban_kind(event.kind) {
            let board = self.board_read_by(event).await;
            return match board {
                StoredBoard::Unknown => Err(()),
                board => Ok(Some(readers(event, &board))),
            };
        }
        let Some(named) = quoted(event) else {
            return Ok(None);
        };
        if named.len() > MAX_QUOTED {
            return Ok(Some(Readers::AuthorOnly));
        }
        let boards = self.boards_quoted(event, &named).await;
        if boards.contains(&StoredBoard::Unknown) {
            return Err(());
        }
        Ok(Some(quote_readers(event, &boards)))
    }

    /// [`quote_readers`] of an event that quotes a card, `None` for any other.
    async fn quote_readers(&self, event: &NostrEvent) -> Option<Readers> {
        let named = quoted(event)?;
        if named.len() > MAX_QUOTED {
            return Some(Readers::AuthorOnly);
        }
        // Everything a reaction, comment or report names is looked up as its
        // target (`reference_lookup`). Only its own tag is left to ask here.
        if super::nip_handlers::is_reference_kind(event.kind) {
            let own = read_zone_tag(event).map(str::to_string);
            return Some(own.map_or(Readers::Everyone, |zone| Readers::Zones(vec![zone])));
        }
        Some(quote_readers(
            event,
            &self.boards_quoted(event, &named).await,
        ))
    }

    /// The boards of what `event` quotes (`named`), or of the request it answers.
    async fn boards_quoted(
        &self,
        event: &NostrEvent,
        named: &[(u64, String, String)],
    ) -> Vec<StoredBoard> {
        let mut boards = self.remembered_all(named).await;
        if let Some(id) = request_to_ask(event, named) {
            boards.push(self.of_request(event, id).await);
        }
        boards
    }

    /// Why an event that quotes a card is refused before it is stored
    /// ([`quote_refusal`]), its boards read afresh.
    async fn quote_refusal(
        &self,
        event: &NostrEvent,
        is_admin: bool,
        can_read: impl Fn(&str) -> bool,
    ) -> Option<&'static str> {
        let named = quoted(event)?;
        if named.len() > MAX_QUOTED {
            return Some(QUOTE_ZONE_REFUSAL);
        }
        let mut boards = Vec::with_capacity(named.len());
        for (kind, pubkey, d) in &named {
            boards.push(self.quoted(*kind, pubkey, d).await);
        }
        quote_refusal(event, &boards, is_admin, can_read)
    }

    /// [`board_of_request`] of the stored request `id`, remembered.
    async fn of_request(&self, decision: &NostrEvent, id: &str) -> StoredBoard {
        let case = super::filter::d_tag_value(decision);
        let key = format!("{KIND_ACTION_REQUEST}:{id}:{case}");
        if let Some(board) = self.memory.get(&key, self.now) {
            return board;
        }
        let board = match self.store.request(id).await {
            Err(()) => StoredBoard::Unknown,
            Ok(None) => StoredBoard::Absent,
            Ok(Some(request)) => {
                let named = quoted(&request).unwrap_or_default();
                if named.len() > MAX_QUOTED {
                    return StoredBoard::Hidden;
                }
                board_of_request(decision, &request, &self.remembered_all(&named).await)
            }
        };
        self.remember(&key, &board);
        board
    }

    async fn remembered_all(&self, named: &[(u64, String, String)]) -> Vec<StoredBoard> {
        let mut boards = Vec::with_capacity(named.len());
        for (kind, pubkey, d) in named {
            boards.push(self.remembered(*kind, pubkey, d).await);
        }
        boards
    }

    /// [`Self::quoted`], remembered.
    async fn remembered(&self, kind: u64, pubkey: &str, d: &str) -> StoredBoard {
        let key = format!("{kind}:{pubkey}:{d}");
        if let Some(board) = self.memory.get(&key, self.now) {
            return board;
        }
        let board = self.quoted(kind, pubkey, d).await;
        self.remember(&key, &board);
        board
    }

    /// A failed lookup is not remembered.
    fn remember(&self, key: &str, board: &StoredBoard) {
        if *board == StoredBoard::Unknown {
            return;
        }
        // An event may name any board, stored or not: keep the memo small.
        if self.memory.len() >= BOARD_ZONE_CACHE_MAX {
            self.memory.clear();
        }
        self.memory.insert(key, board.clone(), self.now);
    }

    /// The board at a coordinate, or the board of the card there. A card whose
    /// board is not stored answers with its own zone.
    async fn quoted(&self, kind: u64, pubkey: &str, d: &str) -> StoredBoard {
        if kind == KIND_KANBAN_BOARD {
            return self.stored(pubkey, d).await;
        }
        let card = match self.store.card(pubkey, d).await {
            Ok(Some(card)) => card,
            Ok(None) => return StoredBoard::Absent,
            Err(()) => return StoredBoard::Unknown,
        };
        let board = match board_of(&card) {
            Some((pubkey, d)) => self.stored(&pubkey, &d).await,
            None => StoredBoard::Absent,
        };
        match board {
            StoredBoard::Absent => StoredBoard::Zone(read_zone_tag(&card).map(str::to_string)),
            known => known,
        }
    }

    async fn stored(&self, pubkey: &str, d: &str) -> StoredBoard {
        StoredBoard::from_lookup(&self.store.board(pubkey, d).await)
    }
}

/// [`NostrRelayDO::kanban_audience`] from another store, whose boards `memory`
/// keeps.
pub(crate) async fn audience_from<S: KanbanStore>(
    store: &S,
    memory: &TtlCache<StoredBoard>,
    event: &NostrEvent,
) -> Result<Option<Readers>, ()> {
    let boards = Boards {
        store,
        memory,
        now: 0,
    };
    boards.audience(event).await
}

impl NostrRelayDO {
    fn boards(&self) -> Boards<'_, Self> {
        Boards {
            store: self,
            memory: &self.board_zone_cache,
            now: crate::auth::js_now_secs(),
        }
    }

    /// The zone whose write access an incoming kanban event needs, or its refusal.
    pub(crate) async fn kanban_write_zone(
        &self,
        event: &NostrEvent,
        principal: &str,
        is_admin: bool,
    ) -> Result<Option<String>, &'static str> {
        let zones = ZoneConfig::load(&self.env);
        let boards = self.boards();
        let judge = async |(cohorts, _): &Groups| {
            let can_read = |zone: &str| zones.can_read(zone, cohorts, false);
            boards.write_zone(event, is_admin, can_read).await
        };
        let (zone, _) = judged_by_groups(self, principal, judge).await?;
        Ok(zone)
    }

    /// Who may read a kanban event.
    pub(crate) async fn kanban_readers(&self, event: &NostrEvent) -> Readers {
        self.boards().readers(event).await
    }

    /// Who may read an event that quotes a card, `None` for any other event.
    pub(crate) async fn kanban_quote_readers(&self, event: &NostrEvent) -> Option<Readers> {
        self.boards().quote_readers(event).await
    }

    /// Who may read `event` for the board it is, is on or quotes; `None` when it
    /// has none, `Err` when a board could not be looked up.
    pub(crate) async fn kanban_audience(&self, event: &NostrEvent) -> Result<Option<Readers>, ()> {
        self.boards().audience(event).await
    }

    /// Why `event` is refused for the zone of a card it quotes, or `None`.
    /// Beyond its tag, its author must have the access [`may_quote`] asks for.
    pub(crate) async fn kanban_quote_refusal(
        &self,
        event: &NostrEvent,
        principal: &str,
        is_admin: bool,
    ) -> Option<&'static str> {
        if !is_quote_checked_on_write(event) {
            return None;
        }
        quoted(event)?;
        let zones = ZoneConfig::load(&self.env);
        let boards = self.boards();
        let judge = async |(cohorts, _): &Groups| {
            let can_read = |zone: &str| zones.can_read(zone, cohorts, false);
            let refusal = boards.quote_refusal(event, is_admin, can_read);
            refusal.await.map_or(Ok(()), Err)
        };
        let (cohorts, _) = match judged_by_groups(self, principal, judge).await {
            Ok(((), groups)) => groups,
            Err(reason) => return Some(reason),
        };
        let zone = read_zone_tag(event)?;
        if is_admin {
            return None;
        }
        (!may_quote(event.kind, zone, &cohorts, &zones)).then_some("blocked: zone access denied")
    }
}

#[cfg(test)]
mod tests {
    use super::super::kanban_gate::{
        SELECT_BOARD_SQL, SELECT_CARD_BY_ADDRESS_SQL, SELECT_REQUEST_SQL,
    };
    use super::super::nip_handlers::{REFERENCE_LOOKUP_REFUSAL, REFERENCE_UNKNOWN_REFUSAL};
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

    /// A card version made from another carries the tags the clients do not know.
    /// The relay judges it by the zone and board the clients write.
    #[test]
    fn tags_carried_over_do_not_change_what_the_relay_reads() {
        let t = |v: &[&str]| v.iter().map(|v| v.to_string()).collect::<Vec<_>>();
        let foreign = [
            t(&["colour", "red"]),
            t(&["l", "urgent"]),
            t(&["l", "urgent"]),
            t(&["estimate", "3", "days"]),
        ];
        let mut stored = card(Some("family"));
        stored.tags.push(t(&["title", "Fix the gate"]));
        stored.tags.extend(foreign.clone());
        // What a reader passes over is not written again: the relay refuses a card
        // with a zone tag that names none.
        stored.tags.push(t(&["zone"]));
        let input = KanbanCard::from_event(&stored).unwrap().to_input();
        let next = nostr_bbs_core::create_card(&[2; 32], &input).unwrap();
        assert!(next.tags.ends_with(&foreign));
        let family = StoredBoard::Zone(Some("family".into()));
        assert_eq!(write_zone(&next, &family, false), Ok(Some("family".into())));
        assert_eq!(board_of(&next), board_of(&stored));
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
        StoredBoard::from_lookup(&Ok(found))
    }

    /// For an author who may read every zone.
    fn write_zone(
        event: &NostrEvent,
        board: &StoredBoard,
        is_admin: bool,
    ) -> Result<Option<String>, &'static str> {
        super::write_zone(event, board, is_admin, |_| true)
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
    fn a_card_on_a_board_its_author_cannot_see_is_refused_as_on_none() {
        let unknown = Err(REFERENCE_UNKNOWN_REFUSAL);
        let family = [board(Some("family"))];
        for zone in [None, Some("family"), Some("public")] {
            let c = card(zone);
            // Not stored: for everyone, admins included.
            for is_admin in [false, true] {
                assert_eq!(write_zone(&c, &lookup(&[], &c), is_admin), unknown);
            }
            // In a zone the author cannot read.
            let hidden = super::write_zone(&c, &lookup(&family, &c), false, |_| false);
            assert_eq!(hidden, unknown, "{zone:?}");
        }
        // An admin sees every board, and is told of its zone.
        let c = card(None);
        let admin = super::write_zone(&c, &lookup(&family, &c), true, |_| false);
        assert_eq!(admin, Err(CARD_ZONE_REFUSAL));
        // One that names no board clients could show it on.
        let mut lost = card(Some("family"));
        lost.tags.retain(|t| t[0] != "a");
        assert_eq!(board_of(&lost), None);
        assert_eq!(write_zone(&lost, &StoredBoard::Absent, false), unknown);
        // A new board is no card.
        let b = board(Some("family"));
        let new = super::write_zone(&b, &StoredBoard::Absent, false, |_| false);
        assert_eq!(new, Ok(Some("family".into())));
    }

    #[test]
    fn a_failed_board_lookup_refuses_the_write() {
        for e in [card(Some("family")), card(None), board(Some("family"))] {
            assert_eq!(
                write_zone(&e, &StoredBoard::from_lookup(&Err(())), false),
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
            Readers::Zones(vec!["family".into()])
        );
        let b = board(Some("family"));
        assert_eq!(
            readers(&b, &StoredBoard::Absent),
            Readers::Zones(vec!["family".into()])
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
            Readers::Zones(vec!["family".into()])
        );
    }

    /// The handler asks both rules: the write rule before it stores, for every
    /// author, and the read rule in the one read gate.
    #[test]
    fn the_handlers_ask_these_rules() {
        let handler = include_str!("nip_handlers.rs");
        let asked = handler
            .find("self.kanban_write_zone(&event, &principal, is_admin)")
            .unwrap();
        assert!(asked < handler.find("self.save_event(").unwrap());
        let gate = handler
            .find("pub(crate) async fn authorize_event(")
            .unwrap();
        let gate = &handler[gate..];
        let end = gate.find("\n    }\n").unwrap();
        assert!(gate[..end].contains("self.kanban_readers(event)"));
        // What quotes a card: before any branch that could deliver it, on the
        // live path too, and before it is stored.
        let quotes = gate[..end]
            .find("self.kanban_quote_readers(event)")
            .unwrap();
        assert!(quotes < gate[..end].find("ReadDecision::Deliver").unwrap());
        assert!(include_str!("broadcast.rs").contains("|| kanban_zone::quoted(event).is_some()"));
        let asked = handler
            .find(".kanban_quote_refusal(&event, &principal, is_admin)")
            .unwrap();
        assert!(asked < handler.find("self.save_event(").unwrap());
    }

    /// The lines that act on the answer, held word for word: they run only in the
    /// Workers runtime (`scripts/tests/relay-handlers-local-relay.sh` runs them).
    #[test]
    fn the_handlers_act_on_the_answer() {
        let squeezed = |src: &str| src.split_whitespace().collect::<Vec<_>>().join(" ");
        let handler = squeezed(include_str!("nip_handlers.rs"));
        for lines in [
            // The refusal is sent and ends the write; write access is asked of
            // the board's zone; without it the write ends.
            "let zone = match self.kanban_write_zone(&event, &principal, is_admin).await { Ok(zone) => zone, \
             Err(reason) => { Self::send_ok(ws, &event.id, false, reason); return; } }; \
             let has_write = match zone.as_deref() { Some(z) if !is_admin => { \
             trust::has_zone_write_access(&principal, z, &self.env).await } _ => is_admin, }; \
             if !calendar_write_permitted(zone.as_deref(), has_write) { \
             Self::send_ok(ws, &event.id, false, \"blocked: zone access denied\"); return; }",
            "if let Some(reason) = self .kanban_quote_refusal(&event, &principal, is_admin) .await \
             { Self::send_ok(ws, &event.id, false, reason); return; }",
            "if let Some(readers) = self.kanban_quote_readers(event).await { \
             if !kanban_zone::permits(&readers, event, ctx, zones) { \
             return ReadDecision::Withhold; } }",
        ] {
            assert!(handler.contains(lines), "{lines}");
        }
        // A storage error reaches the rule as one, not as \"no board\".
        let own = include_str!("kanban_zone.rs");
        let own = squeezed(&own[..own.find("#[cfg(test)]").unwrap()]);
        for lines in [
            "async fn board(&self, pubkey: &str, d: &str) -> Result<Option<NostrEvent>, ()> { \
             self.kanban_board_event(pubkey, d).await }",
            "async fn card(&self, pubkey: &str, d: &str) -> Result<Option<NostrEvent>, ()> { \
             self.kanban_card_event(pubkey, d).await }",
            "async fn request(&self, id: &str) -> Result<Option<NostrEvent>, ()> { \
             self.kanban_request_event(id).await }",
            "boards.write_zone(event, is_admin, can_read).await }; \
             let (zone, _) = judged_by_groups(self, principal, judge).await?; Ok(zone)",
            "{ self.boards().readers(event).await }",
            "{ self.boards().quote_readers(event).await }",
            "let refusal = boards.quote_refusal(event, is_admin, can_read); \
             refusal.await.map_or(Ok(()), Err) }; \
             let (cohorts, _) = match judged_by_groups(self, principal, judge).await { \
             Ok(((), groups)) => groups, Err(reason) => return Some(reason), };",
        ] {
            assert!(own.contains(lines), "{lines}");
        }
        let gate = squeezed(include_str!("kanban_gate.rs"));
        for (name, sql) in [
            ("kanban_board_event", "SELECT_BOARD_SQL"),
            ("kanban_card_event", "SELECT_CARD_BY_ADDRESS_SQL"),
        ] {
            let body = &gate[gate.find(&format!("async fn {name}(")).unwrap()..];
            let ask = format!(
                "let rows = self .kanban_query_events( {sql}, \
                 &[JsValue::from_str(pubkey), JsValue::from_str(d)], ) .await?;"
            );
            assert!(body.find(&ask).is_some_and(|at| at < 300), "{name}");
        }
        assert!(gate.contains(
            "let rows = self .kanban_query_events(SELECT_REQUEST_SQL, &[JsValue::from_str(id)]) \
             .await?;"
        ));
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

    /// A tag that names no zone is no board's or card's, whoever signs, and
    /// whatever is stored.
    #[test]
    fn a_zone_tag_that_names_no_zone_is_refused() {
        for bad in [t(&["zone"]), t(&["zone", ""]), t(&["zone", "", "family"])] {
            for (mut e, stored) in [
                (board(None), vec![]),
                (board(None), vec![board(Some(""))]),
                (board(Some("family")), vec![board(Some("family"))]),
                (card(None), vec![]),
                (card(None), vec![board(Some(""))]),
                (card(Some("family")), vec![board(Some("family"))]),
            ] {
                e.tags.push(bad.clone());
                for is_admin in [false, true] {
                    let answer = write_zone(&e, &lookup(&stored, &e), is_admin);
                    assert_eq!(answer, Err(EMPTY_ZONE_REFUSAL), "{:?}", e.tags);
                }
            }
        }
    }

    /// The operator's query counts what was stored before that rule.
    #[test]
    fn the_operators_query_counts_boards_and_cards_that_name_no_zone() {
        const QUERY: &str = include_str!("../../../../scripts/sql/kanban-empty-zones.sql");
        let bare = |mut e: NostrEvent| {
            e.tags.push(t(&["zone"]));
            e
        };
        let conn = db(&[
            board(Some("")),
            card(Some("")),
            card(Some("")),
            bare(card(None)),
            bare(card(Some("family"))),
            card(Some("family")),
            card(None),
        ]);
        let mut query = conn.prepare(QUERY).unwrap();
        let rows: Vec<(i64, Option<String>, i64)> = query
            .query_map([], |r| {
                Ok((r.get("kind")?, r.get("zone")?, r.get("events")?))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let zone = |z: &str| Some(z.to_string());
        let expected = [
            (30301, zone(""), 1),
            (30302, None, 1),
            (30302, zone(""), 2),
            (30302, zone("family"), 1),
        ];
        assert_eq!(rows, expected);
    }

    // -- What quotes a card ----------------------------------------------------

    const AGENT: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    const OTHER: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

    fn zones() -> ZoneConfig {
        ZoneConfig::from_json(
            r#"[{"id":"family","visibility":"locked","required_cohorts":["family"]},
                {"id":"public","visibility":"public","required_cohorts":[]}]"#,
        )
    }

    fn viewer(key: Option<&str>, cohorts: &[&str]) -> ViewerContext {
        ViewerContext {
            session_pubkey: key.map(str::to_string),
            access_pubkey: key.map(str::to_string),
            is_admin: false,
            viewer_cohorts: cohorts.iter().map(|c| c.to_string()).collect(),
            viewer_is_admin: false,
            recipient_keys: vec![],
            reads_reports: Default::default(),
        }
    }

    fn t(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|p| p.to_string()).collect()
    }

    /// Whether `v` is sent `e`, of any kind that quotes a card.
    fn reads(e: &NostrEvent, boards: &[StoredBoard], v: &ViewerContext) -> bool {
        match quoted(e) {
            Some(_) => permits(&quote_readers(e, boards), e, v, &zones()),
            None => true,
        }
    }

    fn intent(zone: Option<&str>) -> NostrEvent {
        let board = format!("30301:{OWNER}:board1");
        let tags = vec![t(&["p", AGENT]), t(&["board", &board]), t(&["d", "x"])];
        event(KIND_AGENT_INTENT, MEMBER, zone, tags)
    }

    fn result_request(zone: Option<&str>) -> NostrEvent {
        let mut e = event(
            31402,
            AGENT,
            zone,
            vec![
                t(&["d", "kanban-approval:1"]),
                t(&["k", "30302"]),
                t(&["board", &format!("30301:{OWNER}:board1")]),
                t(&["card_version", &"1".repeat(64)]),
                t(&["result", "https://pod.example/r"]),
            ],
        );
        e.content = r#"{"fields":{"card_title":"T"}}"#.into();
        e
    }

    fn decision(zone: Option<&str>) -> NostrEvent {
        let mut e = result_request(zone);
        e.kind = 31403;
        e.pubkey = OWNER.into();
        e
    }

    /// Everyone who is neither the author nor the agent addressed.
    fn outsiders() -> [ViewerContext; 3] {
        [
            viewer(None, &[]),
            viewer(Some(OTHER), &[]),
            viewer(Some(OTHER), &["friends"]),
        ]
    }

    #[test]
    fn an_intent_is_read_in_its_boards_zone_and_by_the_agent_it_names() {
        let family = [StoredBoard::Zone(Some("family".into()))];
        for tag in [Some("family"), None, Some("public")] {
            let e = intent(tag);
            assert!(reads(&e, &family, &viewer(Some(AGENT), &[])), "{tag:?}");
            assert!(reads(&e, &family, &viewer(Some(MEMBER), &[])), "{tag:?}");
            assert!(reads(&e, &family, &viewer(Some(OTHER), &["family"])));
            for v in outsiders() {
                assert!(!reads(&e, &family, &v), "{tag:?}");
            }
        }
    }

    /// Being named by an intent opens the intent, not the board or the card.
    #[test]
    fn an_agent_without_the_zone_reads_no_board_or_card() {
        let agent = viewer(Some(AGENT), &[]);
        let stored = [board(Some("family"))];
        for mut e in [board(Some("family")), card(Some("family"))] {
            e.tags.push(t(&["p", AGENT]));
            let who = readers(&e, &lookup(&stored, &e));
            assert!(!permits(&who, &e, &agent, &zones()));
            assert!(permits(
                &who,
                &e,
                &viewer(Some(AGENT), &["family"]),
                &zones()
            ));
        }
    }

    #[test]
    fn an_approval_request_and_its_decision_are_read_in_the_boards_zone() {
        let family = [StoredBoard::Zone(Some("family".into()))];
        for tag in [Some("family"), None] {
            for mut e in [result_request(tag), decision(tag)] {
                let author = e.pubkey.clone();
                assert!(reads(&e, &family, &viewer(Some(&author), &[])));
                assert!(reads(&e, &family, &viewer(Some(OTHER), &["family"])));
                // Naming a key does not open it, as it does an intent.
                e.tags.push(t(&["p", OTHER]));
                for v in outsiders() {
                    assert!(!reads(&e, &family, &v), "{} {tag:?}", e.kind);
                }
                let mut admin = viewer(Some(OTHER), &[]);
                admin.viewer_is_admin = true;
                assert!(reads(&e, &family, &admin));
            }
        }
    }

    /// A store of `events`, read with the Worker's own statements. It counts the
    /// lookups, and fails those of the kinds in `failing`.
    struct Stored {
        conn: Connection,
        failing: std::cell::RefCell<Vec<u64>>,
        asked: std::cell::Cell<usize>,
        memory: TtlCache<StoredBoard>,
    }

    impl Stored {
        fn new(events: &[NostrEvent]) -> Self {
            let conn = db(events);
            // A request is found by its own id.
            for (i, e) in events.iter().enumerate() {
                if e.kind == KIND_ACTION_REQUEST {
                    let ids = params![e.id, format!("{i:064}")];
                    conn.execute("UPDATE events SET id = ?1 WHERE id = ?2", ids)
                        .unwrap();
                }
            }
            Self {
                conn,
                failing: Default::default(),
                asked: Default::default(),
                memory: TtlCache::new(5),
            }
        }

        fn at(&self, now: u64) -> Boards<'_, Self> {
            Boards {
                store: self,
                memory: &self.memory,
                now,
            }
        }

        fn first(
            &self,
            kind: u64,
            sql: &str,
            with: &[&dyn rusqlite::ToSql],
        ) -> Result<Option<NostrEvent>, ()> {
            self.asked.set(self.asked.get() + 1);
            if self.failing.borrow().contains(&kind) {
                return Err(());
            }
            let row = self.conn.query_row(sql, with, |r| {
                let tags: String = r.get("tags")?;
                let pubkey: String = r.get("pubkey")?;
                let mut e = event(kind, &pubkey, None, serde_json::from_str(&tags).unwrap());
                e.id = r.get("id")?;
                Ok(e)
            });
            Ok(row.optional().unwrap())
        }
    }

    impl KanbanStore for Stored {
        async fn board(&self, pubkey: &str, d: &str) -> Result<Option<NostrEvent>, ()> {
            self.first(KIND_KANBAN_BOARD, SELECT_BOARD_SQL, &[&pubkey, &d])
        }

        async fn card(&self, pubkey: &str, d: &str) -> Result<Option<NostrEvent>, ()> {
            self.first(KIND_KANBAN_CARD, SELECT_CARD_BY_ADDRESS_SQL, &[&pubkey, &d])
        }

        async fn request(&self, id: &str) -> Result<Option<NostrEvent>, ()> {
            self.first(KIND_ACTION_REQUEST, SELECT_REQUEST_SQL, &[&id])
        }
    }

    /// Runs a future that never waits.
    fn ready<F: std::future::Future>(future: F) -> F::Output {
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        match std::pin::pin!(future).poll(&mut context) {
            std::task::Poll::Ready(output) => output,
            std::task::Poll::Pending => panic!("the store never waits"),
        }
    }

    /// Whether `v` is sent `e` from a database holding `stored`.
    fn sent(stored: &[NostrEvent], e: &NostrEvent, v: &ViewerContext) -> bool {
        match ready(Stored::new(stored).at(0).quote_readers(e)) {
            Some(readers) => permits(&readers, e, v, &zones()),
            None => true,
        }
    }

    /// An intent that names a card by its own coordinate and no board.
    fn names_card(author: &str) -> NostrEvent {
        let card = t(&["a", &format!("30302:{author}:card1")]);
        event(KIND_AGENT_INTENT, OWNER, None, vec![card])
    }

    #[test]
    fn a_card_named_alone_is_read_by_its_boards_zone() {
        let member = viewer(Some(OTHER), &["family"]);
        let stored = [board(Some("family")), card(Some("family"))];
        assert!(sent(&stored, &names_card(MEMBER), &member));
        for v in outsiders() {
            assert!(!sent(&stored, &names_card(MEMBER), &v));
        }
        // On an open board, everyone.
        let open = [board(None), card(None)];
        assert!(sent(&open, &names_card(MEMBER), &viewer(None, &[])));
        // Another author's card of that name is not stored.
        assert!(!sent(&open, &names_card(OTHER), &viewer(None, &[])));
        // A card whose board is not stored answers with its own zone.
        for (own, zone) in [(Some("family"), Some("family".to_string())), (None, None)] {
            let store = Stored::new(&[card(own)]);
            assert_eq!(
                ready(store.at(0).quoted(KIND_KANBAN_CARD, MEMBER, "card1")),
                StoredBoard::Zone(zone)
            );
        }
    }

    #[test]
    fn a_failed_lookup_is_an_unknown_board_and_is_not_remembered() {
        let store = Stored::new(&[board(None), card(None)]);
        for (kind, pubkey, d) in [
            (KIND_KANBAN_BOARD, OWNER, "board1"),
            (KIND_KANBAN_CARD, MEMBER, "card1"),
        ] {
            store.failing.replace(vec![kind]);
            let boards = store.at(0);
            assert_eq!(
                ready(boards.remembered(kind, pubkey, d)),
                StoredBoard::Unknown
            );
            store.failing.replace(vec![]);
            assert_eq!(
                ready(boards.remembered(kind, pubkey, d)),
                StoredBoard::Zone(None)
            );
            // Remembered now: a failure no longer shows, until it expires.
            store.failing.replace(vec![kind]);
            let asked = store.asked.get();
            assert_eq!(
                ready(boards.remembered(kind, pubkey, d)),
                StoredBoard::Zone(None)
            );
            assert_eq!(store.asked.get(), asked);
            assert_eq!(
                ready(store.at(5).remembered(kind, pubkey, d)),
                StoredBoard::Unknown
            );
        }
        // A write asks afresh, and is told to try again.
        store.failing.replace(vec![KIND_KANBAN_BOARD]);
        let writes = ready(store.at(0).write_zone(&card(None), false, |_| true));
        assert_eq!(writes, Err(BOARD_LOOKUP_REFUSAL));
        let refused = ready(store.at(0).quote_refusal(&intent(None), false, |_| true));
        assert_eq!(refused, Some(REFERENCE_LOOKUP_REFUSAL));
        assert_eq!(ready(store.at(5).readers(&card(None))), Readers::AuthorOnly);
    }

    /// What a comment on a kanban event, or on what quotes one, is judged by:
    /// the readers of that event, and nothing when a board cannot be looked up.
    #[test]
    fn an_audience_is_the_events_readers_or_a_failed_lookup() {
        let store = Stored::new(&[board(Some("family")), card(Some("family"))]);
        let family = || Readers::Zones(vec!["family".into()]);
        let asked = |e: &NostrEvent, now: u64| ready(store.at(now).audience(e));
        for e in [
            board(Some("family")),
            card(Some("family")),
            names_card(MEMBER),
        ] {
            assert_eq!(asked(&e, 0), Ok(Some(family())), "{}", e.kind);
        }
        assert_eq!(asked(&card(None), 0), Ok(Some(Readers::AuthorOnly)));
        assert_eq!(asked(&names_card(OTHER), 0), Ok(Some(Readers::AuthorOnly)));
        assert_eq!(asked(&event(1, MEMBER, None, vec![]), 0), Ok(None));
        // More than may be named, without a lookup.
        let mut many = names_card(MEMBER);
        many.tags = (0..=MAX_QUOTED)
            .map(|i| t(&["a", &format!("30302:{MEMBER}:c{i}")]))
            .collect();
        store
            .failing
            .replace(vec![KIND_KANBAN_BOARD, KIND_KANBAN_CARD]);
        assert_eq!(asked(&many, 5), Ok(Some(Readers::AuthorOnly)));
        // Its own tag never stands in for a board that could not be read.
        for e in [card(Some("family")), names_card(MEMBER)] {
            assert_eq!(asked(&e, 5), Err(()), "{}", e.kind);
        }
        assert_eq!(asked(&board(Some("family")), 5), Ok(Some(family())));
    }

    /// Two authors' boards of one name are two boards, remembered or not.
    #[test]
    fn a_board_is_remembered_under_its_author() {
        let mut other = board(None);
        other.pubkey = OTHER.into();
        let store = Stored::new(&[board(Some("family")), other]);
        for _ in 0..2 {
            for (author, zone) in [(OWNER, Some("family".to_string())), (OTHER, None)] {
                assert_eq!(
                    ready(store.at(0).remembered(KIND_KANBAN_BOARD, author, "board1")),
                    StoredBoard::Zone(zone)
                );
            }
        }
        assert_eq!(store.asked.get(), 2);
    }

    #[test]
    fn an_upper_case_reference_to_a_card_counts() {
        for coord in [
            format!("30302:{MEMBER}:card1"),
            format!("30301:{OWNER}:board1"),
        ] {
            let note = event(1, MEMBER, None, vec![t(&["A", &coord])]);
            let stored = [board(Some("family")), card(Some("family"))];
            for v in outsiders() {
                assert!(!sent(&stored, &note, &v), "{coord}");
            }
            assert!(sent(&stored, &note, &viewer(Some(OTHER), &["family"])));
        }
    }

    /// A reaction, comment or report is judged by what it names as its target
    /// (`reference_lookup`), so only its own tag is read here, and no board.
    #[test]
    fn a_comment_is_read_here_by_its_own_tag_only() {
        let store = Stored::new(&[board(Some("family")), card(Some("family"))]);
        for kind in [7, 1111, 1984] {
            for (own, readers) in [
                (None, Readers::Everyone),
                (Some("family"), Readers::Zones(vec!["family".into()])),
            ] {
                let named = vec![t(&["a", &format!("30302:{MEMBER}:card1")])];
                let said = event(kind, OTHER, own, named);
                assert_eq!(ready(store.at(0).quote_readers(&said)), Some(readers));
            }
        }
        assert_eq!(store.asked.get(), 0);
    }

    /// A stored request, and a decision on it that names nothing but its `d` and
    /// `e`, as the governance pages sign one.
    fn request_and_bare_decision(zone: Option<&str>) -> (NostrEvent, NostrEvent) {
        let mut request = result_request(zone);
        request.id = "7".repeat(64);
        let e = t(&["e", &request.id]);
        let decision = event(31403, OWNER, None, vec![t(&["d", "kanban-approval:1"]), e]);
        (request, decision)
    }

    /// Whether a bare decision on a request in a board's `zone` is sent to `v`.
    fn sent_bare(zone: Option<&str>, v: &ViewerContext) -> bool {
        let (request, decision) = request_and_bare_decision(zone);
        sent(&[board(zone), request], &decision, v)
    }

    #[test]
    fn a_bare_decision_on_an_open_board_reaches_the_requester() {
        assert!(sent_bare(None, &viewer(Some(AGENT), &[])));
    }

    #[test]
    fn a_bare_decision_on_an_open_board_reaches_everyone() {
        for v in outsiders() {
            assert!(sent_bare(None, &v));
        }
    }

    #[test]
    fn a_bare_decision_in_a_zone_reaches_the_requester() {
        assert!(sent_bare(Some("family"), &viewer(Some(AGENT), &["family"])));
    }

    #[test]
    fn a_bare_decision_in_a_zone_reaches_its_readers() {
        assert!(sent_bare(Some("family"), &viewer(Some(OTHER), &["family"])));
    }

    #[test]
    fn a_bare_decision_in_a_zone_reaches_no_one_outside_it() {
        assert!(!sent_bare(Some("family"), &viewer(Some(AGENT), &[])));
        for v in outsiders() {
            assert!(!sent_bare(Some("family"), &v));
        }
    }

    /// A decision may not take a wider audience than its own board or tag gives
    /// it by pointing at another request.
    #[test]
    fn a_request_never_widens_a_decision_that_says_more() {
        let family = viewer(Some(OTHER), &["family"]);
        let (open, bare) = request_and_bare_decision(None);
        let closed = [board(Some("family")), open.clone()];
        // Its board is closed and its request untagged: the board decides.
        assert!(sent(&closed, &bare, &family));
        let on_open_board = [board(None), open.clone()];
        // The decision's own tag.
        let mut tagged = bare.clone();
        tagged.tags.push(t(&["zone", "family"]));
        assert!(sent(&on_open_board, &tagged, &family));
        // A request of another case, one that is not stored, and a request of
        // another kind of case.
        let mut other_case = bare.clone();
        other_case.tags[0] = t(&["d", "kanban-approval:2"]);
        let mut not_stored = bare.clone();
        not_stored.tags[1] = t(&["e", &"9".repeat(64)]);
        let mut panel = open.clone();
        panel.tags.retain(|t| t[0] != "k");
        for v in outsiders() {
            assert!(!sent(&closed, &bare, &v));
            assert!(!sent(&on_open_board, &tagged, &v));
            assert!(!sent(&on_open_board, &other_case, &v));
            assert!(!sent(&on_open_board, &not_stored, &v));
            assert!(!sent(&[board(None), panel.clone()], &bare, &v));
        }
        assert!(sent(&on_open_board, &other_case, &viewer(Some(OWNER), &[])));
        // A decision that names its board is not asked for its request.
        let mut names_board = decision(None);
        names_board.tags.push(t(&["e", &open.id]));
        let named = quoted(&names_board).unwrap();
        assert_eq!(request_to_ask(&names_board, &named), None);
        assert!(!sent(&closed, &names_board, &viewer(Some(OTHER), &[])));
    }

    #[test]
    fn a_failed_lookup_keeps_a_bare_decision_with_its_author() {
        let (request, bare) = request_and_bare_decision(None);
        for boards in [
            vec![StoredBoard::Unknown],
            vec![StoredBoard::Absent],
            vec![],
            vec![
                StoredBoard::Zone(Some("family".into())),
                StoredBoard::Zone(Some("other".into())),
            ],
        ] {
            let stands_for = [board_of_request(&bare, &request, &boards)];
            assert!(!reads(
                &bare,
                &stands_for,
                &viewer(Some(OTHER), &["family"])
            ));
            assert!(reads(&bare, &stands_for, &viewer(Some(OWNER), &[])));
        }
        // The lookup itself, and that a failure is not remembered.
        let store = Stored::new(&[board(None), request]);
        for failing in [KIND_ACTION_REQUEST, KIND_KANBAN_BOARD] {
            store.failing.replace(vec![failing]);
            assert_eq!(
                ready(store.at(0).quote_readers(&bare)),
                Some(Readers::AuthorOnly)
            );
        }
        store.failing.replace(vec![]);
        assert_eq!(
            ready(store.at(0).quote_readers(&bare)),
            Some(Readers::Everyone)
        );
    }

    /// A decision on a request in the retro client's earlier form: its author's and
    /// the admins', with or without the request.
    #[test]
    fn a_decision_on_an_earlier_retro_request_is_not_for_everyone() {
        let d = "kanban-move-card1-1766400000";
        let mut request = event(
            31402,
            MEMBER,
            None,
            vec![t(&["d", d]), t(&["a", &format!("30301:{OWNER}:board1")])],
        );
        request.id = "7".repeat(64);
        let tags = vec![t(&["d", d]), t(&["e", &request.id])];
        let decision = event(31403, OWNER, None, tags);
        for stored in [vec![], vec![board(None), request]] {
            for v in outsiders() {
                assert!(!sent(&stored, &decision, &v));
            }
            assert!(sent(&stored, &decision, &viewer(Some(OWNER), &[])));
        }
    }

    /// What an author-only request, or one read by several zones, says of a
    /// decision on it, and that the answer is remembered by case.
    #[test]
    fn a_request_not_for_one_zone_keeps_its_decision_with_the_author() {
        let member = viewer(Some(OTHER), &["family"]);
        let (request, mut bare) = request_and_bare_decision(Some("public"));
        let of = |boards: &[StoredBoard]| board_of_request(&bare, &request, boards);
        for boards in [
            vec![StoredBoard::Unknown],
            vec![StoredBoard::Zone(Some("family".into()))],
        ] {
            // A failed lookup stays one: it can be tried again.
            let expected = match boards[0] {
                StoredBoard::Unknown => StoredBoard::Unknown,
                _ => StoredBoard::Hidden,
            };
            assert_eq!(of(&boards), expected, "{boards:?}");
        }
        bare.tags.push(t(&["zone", "family"]));
        let stored = [board(Some("family")), request.clone()];
        assert!(!sent(&stored, &bare, &member));

        let (request, bare) = request_and_bare_decision(None);
        let mut other_case = bare.clone();
        other_case.tags[0] = t(&["d", "kanban-approval:2"]);
        let store = Stored::new(&[board(None), request]);
        for (decision, readers) in [
            (&bare, Readers::Everyone),
            (&other_case, Readers::AuthorOnly),
            (&bare, Readers::Everyone),
        ] {
            assert_eq!(ready(store.at(0).quote_readers(decision)), Some(readers));
        }
    }

    /// Governance decisions that are not about a card go to everyone as before,
    /// and no request is looked up for them.
    #[test]
    fn other_decisions_are_not_judged_by_their_request() {
        for d in ["panel-case-1", "vc-elev-1", "vault-proposal-1"] {
            let tags = vec![t(&["d", d]), t(&["e", &"1".repeat(64)])];
            let e = event(31403, OWNER, None, tags);
            assert_eq!(quoted(&e), None, "{d}");
            assert!(sent(&[], &e, &viewer(None, &[])), "{d}");
        }
    }

    #[test]
    fn what_quotes_a_card_of_an_unknown_board_stays_with_its_author() {
        use StoredBoard::{Absent, Unknown, Zone};
        let member = viewer(Some(OTHER), &["family"]);
        let family = Some("family".to_string());
        for (tag, boards, expected) in [
            (None, vec![Absent], false),
            (None, vec![Unknown], false),
            (None, vec![], false),
            (None, vec![Zone(family.clone()), Absent], false),
            (Some("family"), vec![Unknown], false),
            (Some("family"), vec![Absent], true),
            (Some("family"), vec![], true),
            (None, vec![Zone(None)], true),
        ] {
            assert_eq!(
                reads(&result_request(tag), &boards, &member),
                expected,
                "{boards:?}"
            );
        }
        // Each zone named must be readable.
        let both = [Zone(Some("public".into())), Zone(Some("other".into()))];
        assert!(!reads(
            &result_request(None),
            &both,
            &viewer(Some(OTHER), &["family"])
        ));
        assert!(reads(&result_request(None), &both[..1], &viewer(None, &[])));
    }

    #[test]
    fn other_events_are_not_judged_by_a_board() {
        for kind in [1, 5, 7, 42, 31400, 31401, 31402, 31403, 31404, 31405] {
            let plain = event(kind, MEMBER, None, vec![t(&["d", "x"]), t(&["title", "P"])]);
            assert_eq!(quoted(&plain), None, "{kind}");
            let panel = t(&["a", &format!("31400:{OWNER}:panel")]);
            assert_eq!(
                quoted(&event(kind, MEMBER, None, vec![panel])),
                None,
                "{kind}"
            );
        }
        let card = t(&["a", &format!("30302:{OWNER}:card1")]);
        assert_eq!(quoted(&event(5, MEMBER, None, vec![card.clone()])), None);
        // Any other kind that names a card is.
        for kind in [1, 7, 1111, 31402, 31403, 31923] {
            let e = event(kind, MEMBER, None, vec![card.clone()]);
            assert_eq!(
                quoted(&e),
                Some(vec![(30302, OWNER.into(), "card1".into())])
            );
        }
        // Its board, when it names that too.
        let mut e = intent(None);
        e.tags.push(card);
        assert_eq!(
            quoted(&e),
            Some(vec![(30301, OWNER.into(), "board1".into())])
        );
        // A kanban request or decision naming none is its author's.
        for (kind, tag) in [
            (31402, t(&["k", "30302"])),
            (31403, t(&["k", "30302"])),
            (31403, t(&["d", "kanban-approval:1"])),
        ] {
            let e = event(kind, MEMBER, None, vec![tag]);
            assert_eq!(quoted(&e), Some(vec![]));
            assert!(!reads(&e, &[], &viewer(Some(OTHER), &["family"])));
        }
        // An intent naming none is its author's and its agent's.
        let bare = event(KIND_AGENT_INTENT, MEMBER, None, vec![t(&["p", AGENT])]);
        assert!(reads(&bare, &[], &viewer(Some(AGENT), &[])));
        assert!(!reads(&bare, &[], &viewer(Some(OTHER), &["family"])));
    }

    /// A due date in its board's zone keeps its free/busy view elsewhere.
    #[test]
    fn a_due_date_is_judged_by_its_board_only_when_its_tag_differs() {
        let family = [StoredBoard::Zone(Some("family".into()))];
        let due = |zone| {
            let board = t(&["board", &format!("30301:{OWNER}:board1")]);
            event(
                31923,
                MEMBER,
                zone,
                vec![t(&["d", "card-due-card1"]), board],
            )
        };
        assert_eq!(
            quote_readers(&due(Some("family")), &family),
            Readers::Everyone
        );
        for zone in [None, Some("public")] {
            assert!(!reads(&due(zone), &family, &viewer(Some(OTHER), &[])));
        }
    }

    /// What the retro client sent before it used the shared builders: the board
    /// as `a`, and no agent, card or `k`.
    #[test]
    fn the_older_shapes_naming_only_a_board_are_read_by_its_zone() {
        let board = t(&["a", &format!("30301:{OWNER}:board1")]);
        let zone = t(&["zone", "family"]);
        let dispatch = vec![board.clone(), zone.clone(), t(&["t", "kanban-dispatch"])];
        let request = vec![
            t(&["d", "kanban-move-card1-1766400000"]),
            board,
            zone,
            t(&["t", "kanban-approval"]),
        ];
        let family = [StoredBoard::Zone(Some("family".into()))];
        for (kind, tags) in [(KIND_AGENT_INTENT, dispatch), (31402, request)] {
            let e = event(kind, MEMBER, None, tags);
            assert_eq!(
                quoted(&e),
                Some(vec![(30301, OWNER.into(), "board1".into())])
            );
            assert!(is_quote_checked_on_write(&e));
            assert!(reads(&e, &family, &viewer(Some(MEMBER), &[])));
            assert!(reads(&e, &family, &viewer(Some(OTHER), &["family"])));
            assert!(!reads(&e, &family, &viewer(Some(AGENT), &[])));
            for v in outsiders() {
                assert!(!reads(&e, &family, &v), "{kind}");
            }
        }
    }

    #[test]
    fn the_operators_query_counts_what_quotes_a_card() {
        const QUERY: &str =
            include_str!("../../../../scripts/sql/kanban-requests-by-board-zone.sql");
        let plain = event(31402, AGENT, None, vec![t(&["d", "x"])]);
        let conn = db(&[
            board(Some("family")),
            intent(Some("family")),
            intent(None),
            result_request(Some("public")),
            plain,
        ]);
        let mut query = conn.prepare(QUERY).unwrap();
        let rows: Vec<(i64, String, i64, i64)> = query
            .query_map([], |r| {
                Ok((
                    r.get("kind")?,
                    r.get("board_zone")?,
                    r.get("events")?,
                    r.get("other_tag")?,
                ))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let family = || "family".to_string();
        assert_eq!(rows, [(31402, family(), 1, 1), (38000, family(), 2, 1)]);
    }

    #[test]
    fn an_intent_takes_write_access_and_a_request_read_access() {
        let zones = ZoneConfig::from_json(
            r#"[{"id":"family","visibility":"locked","required_cohorts":["family"],
                 "write_cohorts":["editors"]}]"#,
        );
        let may = |kind, cohort: &str| may_quote(kind, "family", &[cohort.to_string()], &zones);
        assert!(may(KIND_AGENT_INTENT, "editors"));
        assert!(!may(KIND_AGENT_INTENT, "family"));
        assert!(may(31402, "family"));
        for kind in [KIND_AGENT_INTENT, 31402] {
            assert!(!may(kind, "friends"), "{kind}");
        }
        assert!(may(31923, "friends"));
    }

    #[test]
    fn an_event_that_names_too_many_boards_is_not_looked_up() {
        let board = |n: usize| t(&["board", &format!("30301:{OWNER}:b{n}")]);
        let mut e = event(KIND_AGENT_INTENT, MEMBER, None, (0..9).map(board).collect());
        let store = Stored::new(&[]);
        let boards = store.at(0);
        assert_eq!(ready(boards.quote_readers(&e)), Some(Readers::AuthorOnly));
        assert_eq!(
            ready(boards.quote_refusal(&e, false, |_| true)),
            Some(QUOTE_ZONE_REFUSAL)
        );
        assert_eq!(store.asked.get(), 0);
        e.tags.pop();
        assert_eq!(
            ready(boards.quote_refusal(&e, false, |_| true)),
            Some(REFERENCE_UNKNOWN_REFUSAL)
        );
        assert_eq!(store.asked.get(), 8);
    }

    #[test]
    fn what_quotes_a_card_must_carry_its_boards_zone() {
        let family = [StoredBoard::Zone(Some("family".into()))];
        let quote_refusal = |e: &NostrEvent, boards: &[StoredBoard]| {
            super::quote_refusal(e, boards, false, |_| true)
        };
        for make in [intent, result_request] {
            assert!(is_quote_checked_on_write(&make(None)));
            assert_eq!(quote_refusal(&make(Some("family")), &family), None);
            for tag in [None, Some("public")] {
                assert_eq!(quote_refusal(&make(tag), &family), Some(QUOTE_ZONE_REFUSAL));
            }
            assert_eq!(
                quote_refusal(&make(Some("family")), &[StoredBoard::Unknown]),
                Some(REFERENCE_LOOKUP_REFUSAL)
            );
            // Not stored, for others only, or in a zone the author cannot read:
            // one answer, whatever the event's own tag.
            for tag in [None, Some("family"), Some("public")] {
                let e = make(tag);
                let unknown = Some(REFERENCE_UNKNOWN_REFUSAL);
                assert_eq!(quote_refusal(&e, &[StoredBoard::Absent]), unknown);
                assert_eq!(quote_refusal(&e, &[StoredBoard::Hidden]), unknown);
                let outside = super::quote_refusal(&e, &family, false, |_| false);
                assert_eq!(outside, unknown);
                // One of several is enough, and a readable one tells nothing.
                let both = [StoredBoard::Zone(None), StoredBoard::Absent];
                assert_eq!(quote_refusal(&e, &both), unknown);
            }
            // An admin is told of a board in any zone, and not of an absent one.
            let admin =
                |boards: &[StoredBoard]| super::quote_refusal(&make(None), boards, true, |_| false);
            assert_eq!(admin(&family), Some(QUOTE_ZONE_REFUSAL));
            assert_eq!(
                admin(&[StoredBoard::Absent]),
                Some(REFERENCE_UNKNOWN_REFUSAL)
            );
        }
        assert!(is_quote_checked_on_write(&event(
            31923,
            MEMBER,
            None,
            vec![]
        )));
        // A decision, and a request on any other subject, is not asked.
        assert!(!is_quote_checked_on_write(&decision(None)));
        let plain = event(31402, AGENT, None, vec![t(&["d", "x"])]);
        assert_eq!(quoted(&plain), None);
    }
}
