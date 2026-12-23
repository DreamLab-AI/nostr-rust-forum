//! Per-zone kanban boards and collaborative task cards.
//!
//! Implements the Kanbanstr NIP-100-compatible kinds:
//! - Kind 30301: Kanban board (parameterized replaceable via `d` tag) —
//!   columns are `["col", "<id>", "<name>", "<order>"]` tags on the board,
//!   maintainers are `p` tags.
//! - Kind 30302: Kanban card (parameterized replaceable via `d` tag) — one
//!   event per card, associated to its board via an `a` coordinate tag,
//!   column via the `s` tag, ordering via `rank`, assignees via `p` tags.
//!
//! Plus two repo-local bridges:
//! - Kind 31402 (ACSP ActionRequest) **kanban approval requests**: a card move
//!   into an approval-gated column is requested, not performed — the card is
//!   republished with a `pending_move` tag and a kanban-tagged 31402 is raised;
//!   an admin's kind-31403 ActionResponse (Approve/Reject) resolves it. A
//!   kanban approval request is identified by its `["k", "30302"]` tag; the
//!   relay admits these from ordinary whitelisted members (unlike all other
//!   31402s, which stay agent-registry-gated). The relay also verifies the
//!   *entry*: a non-admin card version that enters an approval column must
//!   follow a stored, admin-approved, unspent request
//!   ([`check_approved_entry`]; `KANBAN_APPROVAL_GATE`, `warn` by default).
//! - Kind 38000 **agent intents**: dispatching a card to an agent publishes an
//!   agent-intent referencing the card, which the agentbox bridge routes to the
//!   agent's inbox.
//!
//! ## Zone scoping
//!
//! Boards and cards reuse the calendar's zone-binding tag
//! (`["zone", "<zone-slug>"]`, see [`crate::calendar::ZONE_TAG`]). The relay is
//! the security boundary: zone-tagged kanban events require zone write access
//! to publish and zone read access (member / admin / owner) to receive. An
//! untagged board is unscoped (public read), mirroring the calendar posture.
//! A card's zone is its board's: a version tagged otherwise is refused, and is
//! not one of the board's cards ([`KanbanBoard::holds`]).
//!
//! ## Collaboration model (multi-author cards)
//!
//! Nostr addressable events are last-write-wins per `(pubkey, kind, d)` — the
//! key includes the author, so there is no native multi-writer object. Cards
//! therefore follow the Kanbanstr/NIP-34 convention: a card's identity is
//! `(board coordinate, d tag)` and the authoritative version is the **latest
//! `created_at` across authors** ([`fold_cards`]; ties broken by lowest event
//! id). Authorship rights are enforced by the relay's zone write gate — anyone
//! who may write to the zone may move any card in it, which is the intended
//! collaboration semantic for a zone task board.

use std::collections::HashMap;

use k256::schnorr::SigningKey;
use thiserror::Error;

use crate::calendar::read_zone_tag;
use crate::event::{sign_event, NostrEvent, UnsignedEvent};
use crate::signer::Signer;

// -- Kind constants -----------------------------------------------------------

/// Kind 30301: kanban board (Kanbanstr NIP-100).
pub const KIND_KANBAN_BOARD: u64 = 30301;
/// Kind 30302: kanban card (Kanbanstr NIP-100).
pub const KIND_KANBAN_CARD: u64 = 30302;
/// Kind 38000: agent intent (VisionFlow agent-intent band) — dispatch a task
/// to an agent via the nostr→agentbox bridge.
pub const KIND_AGENT_INTENT: u64 = 38000;

/// Whether a kind is a kanban kind subject to the zone read/write gates.
pub fn is_kanban_kind(kind: u64) -> bool {
    matches!(kind, KIND_KANBAN_BOARD | KIND_KANBAN_CARD)
}

// -- Tag conventions ------------------------------------------------------------

/// Board column tag: `["col", "<id>", "<name>", "<order>"]`.
pub const COL_TAG: &str = "col";
/// Repo-local: `["approval_col", "<col-id>"]` — entering this column requires a
/// human kind-31403 Approve decision.
pub const APPROVAL_COL_TAG: &str = "approval_col";
/// Card column/status tag: `["s", "<col-id>"]`.
pub const STATUS_TAG: &str = "s";
/// Card ordering within a column: `["rank", "<integer>"]`.
pub const RANK_TAG: &str = "rank";
/// Repo-local card due date: `["due", "<unix-seconds>"]`.
pub const DUE_TAG: &str = "due";
/// Repo-local pending move: `["pending_move", "<target-col>", "<31402-event-id>"]`.
pub const PENDING_MOVE_TAG: &str = "pending_move";
/// Repo-local deletion tombstone: `["deleted", "1"]`. Under the multi-author
/// fold a kind-5 deletion only removes ONE author's replaceable row (the key
/// includes the pubkey), so an older sibling version would resurface; a
/// tombstone republish IS the newest version for every viewer and hides the
/// card everywhere while preserving the audit trail.
pub const DELETED_TAG: &str = "deleted";

// -- Errors ---------------------------------------------------------------------

/// Errors specific to kanban event creation.
///
/// The enum is `#[non_exhaustive]`: a later release may add a variant without
/// a breaking change, so a `match` outside this crate needs a wildcard arm.
///
/// ```
/// use nostr_bbs_core::kanban::KanbanError;
/// fn is_input_error(e: &KanbanError) -> bool {
///     match e {
///         KanbanError::EmptyTitle | KanbanError::NoColumns => true,
///         _ => false,
///     }
/// }
/// assert!(is_input_error(&KanbanError::EmptyTitle));
/// ```
///
/// A `match` that names every variant and has no wildcard does not compile:
///
/// ```compile_fail,E0004
/// use nostr_bbs_core::kanban::KanbanError;
/// fn name(e: &KanbanError) -> &'static str {
///     match e {
///         KanbanError::EmptyTitle => "empty title",
///         KanbanError::NoColumns => "no columns",
///         KanbanError::UnknownColumn(_) => "unknown column",
///         KanbanError::InvalidCoord(_) => "invalid coordinate",
///         KanbanError::InvalidKey(_) => "invalid key",
///         KanbanError::SigningFailed(_) => "signing failed",
///         KanbanError::RequestWithoutCase => "request without case",
///         KanbanError::RequestOutsideKanbanNamespace => "outside namespace",
///         KanbanError::UnsafeText(_) => "unsafe text",
///         KanbanError::NoVisibleText => "no visible text",
///         KanbanError::TextTooLong => "text too long",
///     }
/// }
/// ```
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum KanbanError {
    /// The title is empty.
    #[error("title must not be empty")]
    EmptyTitle,
    /// A board needs at least one column.
    #[error("board must define at least one column")]
    NoColumns,
    /// The referenced column id is not defined on the board.
    #[error("unknown column: {0}")]
    UnknownColumn(String),
    /// The board coordinate is malformed.
    #[error("invalid board coordinate: {0}")]
    InvalidCoord(String),
    /// The signing key is invalid.
    #[error("invalid signing key: {0}")]
    InvalidKey(String),
    /// Signing the event failed.
    #[error("signing failed: {0}")]
    SigningFailed(String),
    /// An approval request carries no `d` tag, so a decision has no case to
    /// bind to.
    #[error("approval request has no `d` tag (no case to decide)")]
    RequestWithoutCase,
    /// The request is not a kanban approval request, or its `d` is outside
    /// the kanban namespace ([`KANBAN_APPROVAL_D_PREFIX`]). A decision copies
    /// the request's `d`, and any member may write a kanban request, so a
    /// foreign `d` could name a live governance case.
    #[error(
        "this is not a kanban approval request in the kanban namespace (an older or foreign request); ask for the move again"
    )]
    RequestOutsideKanbanNamespace,
    /// Text that would be copied into what an approver reads holds this
    /// character ([`is_refused_request_char`]).
    #[error(
        "the card title, card id or column holds a character that is not allowed (U+{:04X}); some flag emoji hold such characters",
        u32::from(*.0)
    )]
    UnsafeText(char),
    /// A card title, card id or column shows nothing ([`has_visible_text`]).
    #[error("the card title, card id or column has no visible character")]
    NoVisibleText,
    /// A card title, card id or column is too long for an approval request
    /// ([`MAX_REQUEST_TEXT_CHARS`]).
    #[error("the card title, card id or column is longer than 200 characters")]
    TextTooLong,
}

// -- Helpers --------------------------------------------------------------------

/// Get current Unix timestamp, platform-aware.
fn now_secs() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        (js_sys::Date::now() / 1000.0) as u64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock before UNIX epoch")
            .as_secs()
    }
}

/// Generate a simple UUID-like identifier from random bytes.
fn random_d_tag() -> String {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).expect("getrandom for d-tag");
    hex::encode(bytes)
}

fn tag_value<'a>(event: &'a NostrEvent, name: &str) -> Option<&'a str> {
    event
        .tags
        .iter()
        .find(|t| t.len() >= 2 && t[0] == name)
        .map(|t| t[1].as_str())
}

/// The name the event is stored under; an event stored with none is neither a
/// board nor a card.
fn stored_name(event: &NostrEvent) -> Option<String> {
    crate::governance::extract_d_tag(&event.tags)
        .filter(|d| !d.is_empty())
        .map(str::to_string)
}

// -- Board coordinate -------------------------------------------------------------

/// NIP-01 addressable coordinate for a board: `30301:<pubkey>:<d>`.
pub fn board_coord(pubkey: &str, d_tag: &str) -> String {
    format!("{KIND_KANBAN_BOARD}:{pubkey}:{d_tag}")
}

/// NIP-01 addressable coordinate for a card: `30302:<pubkey>:<d>`.
pub fn card_coord(pubkey: &str, d_tag: &str) -> String {
    format!("{KIND_KANBAN_CARD}:{pubkey}:{d_tag}")
}

/// Parse an addressable coordinate `<kind>:<pubkey>:<d>` into its parts.
///
/// Read by [`crate::coordinate::parse_coordinate`], the one parser for a
/// coordinate (canonical kind, 64 lower-case hex pubkey), with a non-empty
/// `d`, which every kanban board and card has.
pub fn parse_coord(coord: &str) -> Option<(u64, &str, &str)> {
    let c = crate::coordinate::parse_coordinate(coord).ok()?;
    (!c.d.is_empty()).then_some((c.kind, c.pubkey, c.d))
}

// -- Parsed types -----------------------------------------------------------------

/// A single board column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardColumn {
    /// Stable column id (referenced by cards' `s` tags).
    pub id: String,
    /// Display name.
    pub name: String,
    /// Sort order (ascending).
    pub order: u32,
}

/// A parsed kanban board (kind 30301).
#[derive(Debug, Clone, PartialEq)]
pub struct KanbanBoard {
    /// Event id of this board version.
    pub id: String,
    /// Board creator (the coordinate's pubkey).
    pub pubkey: String,
    /// Replaceable identity.
    pub d_tag: String,
    /// Board title.
    pub title: String,
    /// Markdown description (event content).
    pub description: String,
    /// Columns in declared order.
    pub columns: Vec<BoardColumn>,
    /// Column ids whose ENTRY requires a human kind-31403 Approve.
    pub approval_columns: Vec<String>,
    /// Maintainer pubkeys (`p` tags). Advisory for unscoped boards; zone-tagged
    /// boards defer to the relay's zone write gate instead.
    pub maintainers: Vec<String>,
    /// Owning zone slug, when zone-bound.
    pub zone: Option<String>,
    /// Version timestamp.
    pub created_at: u64,
}

impl KanbanBoard {
    /// The board's addressable coordinate `30301:<pubkey>:<d>`.
    pub fn coord(&self) -> String {
        board_coord(&self.pubkey, &self.d_tag)
    }

    /// Whether entering `col_id` requires a human approval decision.
    pub fn column_needs_approval(&self, col_id: &str) -> bool {
        self.approval_columns.iter().any(|c| c == col_id)
    }

    /// Whether `card` is a version of a card on this board: it names the
    /// board's coordinate and carries the board's zone.
    pub fn holds(&self, card: &KanbanCard) -> bool {
        card.board == self.coord() && card.zone == self.zone
    }

    /// Parse a kind-30301 event. Returns `None` for other kinds or a board
    /// with no `d` tag / no columns.
    pub fn from_event(event: &NostrEvent) -> Option<Self> {
        if event.kind != KIND_KANBAN_BOARD {
            return None;
        }
        let d_tag = stored_name(event)?;

        let mut columns: Vec<BoardColumn> = event
            .tags
            .iter()
            .filter(|t| t.len() >= 3 && t[0] == COL_TAG)
            .map(|t| BoardColumn {
                id: t[1].clone(),
                name: t[2].clone(),
                order: t.get(3).and_then(|o| o.parse().ok()).unwrap_or(0),
            })
            .collect();
        if columns.is_empty() {
            return None;
        }
        columns.sort_by_key(|c| c.order);

        Some(KanbanBoard {
            id: event.id.clone(),
            pubkey: event.pubkey.clone(),
            d_tag,
            title: tag_value(event, "title")
                .unwrap_or("Untitled board")
                .to_string(),
            description: event.content.clone(),
            columns,
            approval_columns: event
                .tags
                .iter()
                .filter(|t| t.len() >= 2 && t[0] == APPROVAL_COL_TAG)
                .map(|t| t[1].clone())
                .collect(),
            maintainers: event
                .tags
                .iter()
                .filter(|t| t.len() >= 2 && t[0] == "p")
                .map(|t| t[1].clone())
                .collect(),
            zone: read_zone_tag(event).map(str::to_string),
            created_at: event.created_at,
        })
    }
}

/// A parsed kanban card (kind 30302).
#[derive(Debug, Clone, PartialEq)]
pub struct KanbanCard {
    /// Event id of this card version.
    pub id: String,
    /// Author of THIS version (may differ from the card's original author
    /// under the multi-author fold).
    pub pubkey: String,
    /// Replaceable identity — with `board` this is the card's stable key.
    pub d_tag: String,
    /// Owning board coordinate (`a` tag, `30301:<pubkey>:<d>`).
    pub board: String,
    /// Card title.
    pub title: String,
    /// Markdown description (event content).
    pub description: String,
    /// Current column id (`s` tag).
    pub column: String,
    /// Ordering within the column (ascending).
    pub rank: i64,
    /// Assignee pubkeys (`p` tags).
    pub assignees: Vec<String>,
    /// Optional due date (unix seconds).
    pub due: Option<u64>,
    /// Owning zone slug, when zone-bound.
    pub zone: Option<String>,
    /// Pending approval-gated move: `(target column, 31402 request event id)`.
    pub pending_move: Option<(String, String)>,
    /// Deletion tombstone — the card is hidden from boards but the version
    /// history remains foldable.
    pub deleted: bool,
    /// Version timestamp.
    pub created_at: u64,
}

impl KanbanCard {
    /// The stable multi-author identity of this card.
    pub fn key(&self) -> (String, String) {
        (self.board.clone(), self.d_tag.clone())
    }

    /// Parse a kind-30302 event. Returns `None` for other kinds or a card
    /// missing its `d` tag / board association.
    pub fn from_event(event: &NostrEvent) -> Option<Self> {
        if event.kind != KIND_KANBAN_CARD {
            return None;
        }
        let d_tag = stored_name(event)?;
        let board = event
            .tags
            .iter()
            .find(|t| {
                t.len() >= 2
                    && t[0] == "a"
                    && parse_coord(&t[1]).is_some_and(|(k, _, _)| k == KIND_KANBAN_BOARD)
            })
            .map(|t| t[1].clone())?;

        let pending_move = event
            .tags
            .iter()
            .find(|t| t.len() >= 3 && t[0] == PENDING_MOVE_TAG)
            .map(|t| (t[1].clone(), t[2].clone()));

        Some(KanbanCard {
            id: event.id.clone(),
            pubkey: event.pubkey.clone(),
            d_tag,
            board,
            title: tag_value(event, "title").unwrap_or("Untitled").to_string(),
            description: event.content.clone(),
            column: tag_value(event, STATUS_TAG).unwrap_or_default().to_string(),
            rank: tag_value(event, RANK_TAG)
                .and_then(|r| r.parse().ok())
                .unwrap_or(0),
            assignees: event
                .tags
                .iter()
                .filter(|t| t.len() >= 2 && t[0] == "p")
                .map(|t| t[1].clone())
                .collect(),
            due: tag_value(event, DUE_TAG).and_then(|v| v.parse().ok()),
            zone: read_zone_tag(event).map(str::to_string),
            pending_move,
            deleted: tag_value(event, DELETED_TAG).is_some(),
            created_at: event.created_at,
        })
    }
}

/// The cards of `board`, folded ([`fold_cards`]) from the versions it holds
/// ([`KanbanBoard::holds`]). Clients show this, never the bare fold.
pub fn fold_board_cards<I: IntoIterator<Item = KanbanCard>>(
    board: &KanbanBoard,
    versions: I,
) -> Vec<KanbanCard> {
    fold_cards(versions.into_iter().filter(|c| board.holds(c)))
}

/// Fold raw card versions into the authoritative card set.
///
/// Card identity is `(board coordinate, d tag)`; the latest `created_at` wins
/// across authors (the relay's zone write gate is what bounds who may author a
/// version). Ties break to the lexicographically lowest event id, mirroring
/// relay replaceable-event tie-breaking.
pub fn fold_cards<I: IntoIterator<Item = KanbanCard>>(cards: I) -> Vec<KanbanCard> {
    let mut latest: HashMap<(String, String), KanbanCard> = HashMap::new();
    for card in cards {
        let key = card.key();
        match latest.get(&key) {
            Some(cur)
                if cur.created_at > card.created_at
                    || (cur.created_at == card.created_at && cur.id <= card.id) => {}
            _ => {
                latest.insert(key, card);
            }
        }
    }
    let mut out: Vec<KanbanCard> = latest.into_values().collect();
    out.sort_by(|a, b| a.column.cmp(&b.column).then(a.rank.cmp(&b.rank)));
    out
}

// -- Builders ---------------------------------------------------------------------

/// Input for creating or republishing a card. `d_tag: None` mints a new card.
#[derive(Debug, Clone, Default)]
pub struct CardInput {
    /// Existing card identity, or `None` for a new card.
    pub d_tag: Option<String>,
    /// Owning board coordinate (`30301:<pubkey>:<d>`).
    pub board: String,
    /// Card title (required, non-empty).
    pub title: String,
    /// Markdown description.
    pub description: String,
    /// Column id.
    pub column: String,
    /// Ordering within the column.
    pub rank: i64,
    /// Assignee pubkeys.
    pub assignees: Vec<String>,
    /// Optional due date (unix seconds).
    pub due: Option<u64>,
    /// Zone slug (should mirror the board's zone).
    pub zone: Option<String>,
    /// Pending approval-gated move `(target column, 31402 event id)`.
    pub pending_move: Option<(String, String)>,
    /// Publish this version as a deletion tombstone.
    pub deleted: bool,
}

fn board_tags(
    title: &str,
    columns: &[(String, String)],
    approval_columns: &[String],
    maintainers: &[String],
    d_tag: String,
) -> Vec<Vec<String>> {
    let mut tags = vec![
        vec!["d".to_string(), d_tag],
        vec!["title".to_string(), title.to_string()],
    ];
    for (i, (id, name)) in columns.iter().enumerate() {
        tags.push(vec![
            COL_TAG.to_string(),
            id.clone(),
            name.clone(),
            i.to_string(),
        ]);
    }
    for col in approval_columns {
        tags.push(vec![APPROVAL_COL_TAG.to_string(), col.clone()]);
    }
    for m in maintainers {
        tags.push(vec!["p".to_string(), m.clone()]);
    }
    tags.push(vec!["t".to_string(), "kanban".to_string()]);
    tags
}

fn validate_board(
    title: &str,
    columns: &[(String, String)],
    approval_columns: &[String],
) -> Result<(), KanbanError> {
    if title.is_empty() {
        return Err(KanbanError::EmptyTitle);
    }
    if columns.is_empty() {
        return Err(KanbanError::NoColumns);
    }
    for col in approval_columns {
        if !columns.iter().any(|(id, _)| id == col) {
            return Err(KanbanError::UnknownColumn(col.clone()));
        }
    }
    Ok(())
}

/// Create a kanban board (kind 30301) with a private key. Used by native
/// tests/tools; the client uses [`create_board_signer`].
///
/// `columns` are `(id, name)` pairs in display order; `approval_columns` must
/// reference declared column ids. `d_tag: None` mints a new board.
#[allow(clippy::too_many_arguments)]
pub fn create_board(
    privkey: &[u8; 32],
    title: &str,
    description: &str,
    columns: &[(String, String)],
    approval_columns: &[String],
    maintainers: &[String],
    zone: Option<&str>,
    d_tag: Option<String>,
) -> Result<NostrEvent, KanbanError> {
    validate_board(title, columns, approval_columns)?;
    let signing_key = SigningKey::from_bytes((privkey).into())
        .map_err(|e| KanbanError::InvalidKey(e.to_string()))?;
    let pubkey = hex::encode(signing_key.verifying_key().to_bytes());
    let mut tags = board_tags(
        title,
        columns,
        approval_columns,
        maintainers,
        d_tag.unwrap_or_else(random_d_tag),
    );
    if let Some(z) = zone {
        tags.push(vec![crate::calendar::ZONE_TAG.to_string(), z.to_string()]);
    }
    let unsigned = UnsignedEvent {
        pubkey,
        created_at: now_secs(),
        kind: KIND_KANBAN_BOARD,
        tags,
        content: description.to_string(),
    };
    sign_event(unsigned, &signing_key).map_err(|e| KanbanError::SigningFailed(e.to_string()))
}

/// Create a kanban board (kind 30301) using a [`Signer`]. See [`create_board`].
#[allow(clippy::too_many_arguments)]
pub async fn create_board_signer(
    signer: &dyn Signer,
    title: &str,
    description: &str,
    columns: &[(String, String)],
    approval_columns: &[String],
    maintainers: &[String],
    zone: Option<&str>,
    d_tag: Option<String>,
) -> Result<NostrEvent, KanbanError> {
    validate_board(title, columns, approval_columns)?;
    let mut tags = board_tags(
        title,
        columns,
        approval_columns,
        maintainers,
        d_tag.unwrap_or_else(random_d_tag),
    );
    if let Some(z) = zone {
        tags.push(vec![crate::calendar::ZONE_TAG.to_string(), z.to_string()]);
    }
    let unsigned = UnsignedEvent {
        pubkey: signer.public_key().to_string(),
        created_at: now_secs(),
        kind: KIND_KANBAN_BOARD,
        tags,
        content: description.to_string(),
    };
    signer
        .sign_event(unsigned)
        .await
        .map_err(|e| KanbanError::SigningFailed(e.to_string()))
}

fn card_tags(input: &CardInput, d_tag: String) -> Vec<Vec<String>> {
    let mut tags = vec![
        vec!["d".to_string(), d_tag],
        vec!["a".to_string(), input.board.clone()],
        vec!["title".to_string(), input.title.clone()],
        vec![STATUS_TAG.to_string(), input.column.clone()],
        vec![RANK_TAG.to_string(), input.rank.to_string()],
    ];
    for p in &input.assignees {
        tags.push(vec!["p".to_string(), p.clone()]);
    }
    if let Some(due) = input.due {
        tags.push(vec![DUE_TAG.to_string(), due.to_string()]);
    }
    if let Some((col, req)) = &input.pending_move {
        tags.push(vec![PENDING_MOVE_TAG.to_string(), col.clone(), req.clone()]);
    }
    if input.deleted {
        tags.push(vec![DELETED_TAG.to_string(), "1".to_string()]);
    }
    if let Some(z) = &input.zone {
        tags.push(vec![crate::calendar::ZONE_TAG.to_string(), z.clone()]);
    }
    tags
}

fn validate_card(input: &CardInput) -> Result<(), KanbanError> {
    if input.title.is_empty() {
        return Err(KanbanError::EmptyTitle);
    }
    if parse_coord(&input.board).map(|(k, _, _)| k) != Some(KIND_KANBAN_BOARD) {
        return Err(KanbanError::InvalidCoord(input.board.clone()));
    }
    Ok(())
}

/// Create or republish a kanban card (kind 30302) with a private key.
pub fn create_card(privkey: &[u8; 32], input: &CardInput) -> Result<NostrEvent, KanbanError> {
    validate_card(input)?;
    let signing_key = SigningKey::from_bytes((privkey).into())
        .map_err(|e| KanbanError::InvalidKey(e.to_string()))?;
    let pubkey = hex::encode(signing_key.verifying_key().to_bytes());
    let unsigned = UnsignedEvent {
        pubkey,
        created_at: now_secs(),
        kind: KIND_KANBAN_CARD,
        tags: card_tags(input, input.d_tag.clone().unwrap_or_else(random_d_tag)),
        content: input.description.clone(),
    };
    sign_event(unsigned, &signing_key).map_err(|e| KanbanError::SigningFailed(e.to_string()))
}

/// Create or republish a kanban card (kind 30302) using a [`Signer`].
pub async fn create_card_signer(
    signer: &dyn Signer,
    input: &CardInput,
) -> Result<NostrEvent, KanbanError> {
    validate_card(input)?;
    let unsigned = UnsignedEvent {
        pubkey: signer.public_key().to_string(),
        created_at: now_secs(),
        kind: KIND_KANBAN_CARD,
        tags: card_tags(input, input.d_tag.clone().unwrap_or_else(random_d_tag)),
        content: input.description.clone(),
    };
    signer
        .sign_event(unsigned)
        .await
        .map_err(|e| KanbanError::SigningFailed(e.to_string()))
}

// -- ACSP approval bridge -----------------------------------------------------------

/// Whether a kind-31402 ActionRequest is a kanban card approval request
/// (carries `["k", "30302"]`). The relay's governance gate admits these from
/// ordinary whitelisted members; all other 31402s remain agent-registry-gated.
pub fn is_kanban_approval_request(event: &NostrEvent) -> bool {
    event.kind == crate::governance::KIND_ACTION_REQUEST
        && event
            .tags
            .iter()
            .any(|t| t.len() >= 2 && t[0] == "k" && t[1] == "30302")
}

/// Prefix of every kanban approval request's `d` tag (its case id).
///
/// A kanban decision (kind 31403) copies its request's `d`, and 31403 is
/// addressable by `(kind, pubkey, d)`. Any member may publish a kanban
/// request, so without a namespace a member could pick the id of a live
/// governance case as the request's `d`, and an admin approving the card would
/// sign a decision that replaces the admin's own earlier decision on that
/// case. The request builder writes this prefix and the decision builders
/// refuse any request without it. The relay independently refuses a decision
/// that does not cite the request its case holds.
pub const KANBAN_APPROVAL_D_PREFIX: &str = "kanban-approval:";

/// Whether `d` is a kanban approval case id: the exact prefix followed by at
/// least one character.
pub fn is_kanban_approval_d(d: &str) -> bool {
    d.strip_prefix(KANBAN_APPROVAL_D_PREFIX)
        .is_some_and(|rest| !rest.is_empty())
}

/// Whether `d` is the case id of any kanban request: one in the namespace
/// ([`is_kanban_approval_d`]), or `kanban-move-…`, as the retro client named its
/// requests before it used the shared builder. For deciding who reads a case;
/// only the namespace is accepted for a new decision.
pub fn is_kanban_case_d(d: &str) -> bool {
    is_kanban_approval_d(d) || d.starts_with("kanban-move-")
}

/// Whether a request or decision with these tags is about a kanban card: by its
/// case id ([`is_kanban_case_d`]) or by any `k` tag of `30302`. Such a case is
/// decided as a card move, whatever else its tags claim.
pub fn is_kanban_case_tags(tags: &[Vec<String>]) -> bool {
    crate::governance::extract_d_tag(tags).is_some_and(is_kanban_case_d)
        || tags
            .iter()
            .any(|t| t.len() >= 2 && t[0] == "k" && t[1] == "30302")
}

/// Whether `request` is a kanban approval request (31402 tagged `k=30302`)
/// made before the `kanban-approval:` namespace ([`is_kanban_approval_d`]).
/// The decision builders refuse such a request
/// ([`KanbanError::RequestOutsideKanbanNamespace`]); a client shows it as
/// needing to be asked again. The relay neither refuses nor rewrites the ones
/// it already holds.
pub fn kanban_request_predates_namespace(request: &NostrEvent) -> bool {
    is_kanban_approval_request(request)
        && !is_kanban_approval_d(crate::governance::extract_d_tag(&request.tags).unwrap_or(""))
}

/// Refusal reason: a kanban approval request (31402 tagged `k=30302`) whose
/// `d` is not a kanban approval case id ([`is_kanban_approval_d`]).
pub const KANBAN_REQUEST_OUTSIDE_NAMESPACE: &str = "blocked: kanban_request_outside_namespace";

/// Refusal reason: a 31402 that is not a kanban approval request but whose
/// `d` starts with [`KANBAN_APPROVAL_D_PREFIX`].
pub const KANBAN_NAMESPACE_RESERVED: &str = "blocked: kanban_namespace_reserved";

/// The relay's namespace rule for kind-31402, which makes the kanban case ids
/// and the governance case ids two disjoint sets: `Some(reason)` refuses the
/// request at ingest, before it is stored or opens a case.
///
/// - A kanban approval request ([`is_kanban_approval_request`]) must carry a
///   `d` in the kanban namespace. Any whitelisted member may publish one, and
///   a case id belongs to the first request that opens it, so without this a
///   member could open a governance case id (VisionClaw's are predictable
///   from public labels) before its agent did, and every decision on the
///   agent's real request would then be refused.
/// - Any other 31402 may not use the namespace, so no request outside the
///   member path can take a kanban case id either.
///
/// Every other kind is not this rule's business (`None`). The prefix is
/// matched exactly and case-sensitively, as the builders write it; the first
/// `d` tag is the case id, as everywhere else ([`crate::governance::extract_d_tag`]).
pub fn kanban_namespace_refusal(event: &NostrEvent) -> Option<&'static str> {
    if event.kind != crate::governance::KIND_ACTION_REQUEST {
        return None;
    }
    let d = crate::governance::extract_d_tag(&event.tags).unwrap_or("");
    if is_kanban_approval_request(event) {
        (!is_kanban_approval_d(d)).then_some(KANBAN_REQUEST_OUTSIDE_NAMESPACE)
    } else {
        d.starts_with(KANBAN_APPROVAL_D_PREFIX)
            .then_some(KANBAN_NAMESPACE_RESERVED)
    }
}

/// Tag of an approval request: `["card_text", "<hex>"]`, the
/// [`card_text_digest`] of the card it asks about. An approval admits a move of
/// that text only.
pub const CARD_TEXT_TAG: &str = "card_text";

/// SHA-256, in lower-case hex, of the JSON array `[title, description]`.
pub fn card_text_digest(title: &str, description: &str) -> String {
    use sha2::{Digest, Sha256};
    let text = serde_json::json!([title, description]).to_string();
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// Whether `card` has the text `request` asked about ([`CARD_TEXT_TAG`]); a
/// request that does not say covers none.
///
/// This is the one place an approval is bound to what was approved: a request
/// that names the card version it was made from is to be held to that version
/// here too.
fn request_covers_text(request: &NostrEvent, card: &KanbanCard) -> bool {
    tag_value(request, CARD_TEXT_TAG)
        == Some(card_text_digest(&card.title, &card.description).as_str())
}

fn approval_request_tags(card: &KanbanCard, target_col: &str) -> Vec<Vec<String>> {
    let mut tags = vec![
        vec![
            "d".to_string(),
            format!("{KANBAN_APPROVAL_D_PREFIX}{}", random_d_tag()),
        ],
        vec!["k".to_string(), KIND_KANBAN_CARD.to_string()],
        vec!["a".to_string(), card_coord(&card.pubkey, &card.d_tag)],
        vec!["board".to_string(), card.board.clone()],
        vec!["card_d".to_string(), card.d_tag.clone()],
        vec!["target_col".to_string(), target_col.to_string()],
        vec![
            CARD_TEXT_TAG.to_string(),
            card_text_digest(&card.title, &card.description),
        ],
    ];
    if let Some(z) = &card.zone {
        tags.push(vec![crate::calendar::ZONE_TAG.to_string(), z.clone()]);
    }
    tags
}

/// The longest card title, card id and target column an approval request takes,
/// in characters.
pub const MAX_REQUEST_TEXT_CHARS: usize = 200;

/// Whether a request's quoted text may not hold `c`, because it could make the
/// text read as other than it is written, or carry something unseen.
///
/// The rule: every character with the Unicode property
/// `Default_Ignorable_Code_Point` is refused except those allowed below, and so
/// are controls, line and paragraph separators, the blank Braille pattern and the
/// interlinear annotation characters. The list was compared with the property as
/// of Unicode 16.0.0; a later version of Unicode is a reason to compare again.
///
/// - U+0000-U+001F, U+007F-U+009F: controls, line breaks and tabs included
/// - U+00AD: soft hyphen
/// - U+034F: combining grapheme joiner
/// - U+061C, U+200E, U+200F: direction marks
/// - U+115F, U+1160, U+3164, U+FFA0: Hangul fillers
/// - U+17B4, U+17B5: invisible Khmer vowels
/// - U+200B: zero-width space
/// - U+2028, U+2029: line and paragraph separators
/// - U+202A-U+202E: direction embeddings and overrides
/// - U+2060-U+206F: word joiner, invisible operators, direction isolates and
///   deprecated format characters
/// - U+2800: blank Braille pattern
/// - U+FEFF: byte order mark
/// - U+FFF0-U+FFFB: unassigned invisible characters and interlinear annotation
/// - U+1BCA0-U+1BCA3: shorthand format controls
/// - U+1D173-U+1D17A: musical format controls
/// - U+E0000-U+E0FFF: tag characters, the supplementary variation selectors
///   (U+E0100-U+E01EF) and the unassigned characters around them
///
/// Two of these have a cost. The flags of England, Scotland and Wales are built
/// from tag characters, and some rare Japanese and Chinese name variants use the
/// supplementary variation selectors; text holding either is refused.
///
/// Allowed though they show nothing alone, because ordinary text needs them:
/// the joiners U+200C and U+200D (emoji and several scripts), the variation
/// selectors U+FE00-U+FE0F (emoji) and U+180B-U+180F (Mongolian). A text of
/// nothing else is refused by [`has_visible_text`]. Spaces such as U+00A0 and
/// U+3000 are allowed too.
pub fn is_refused_request_char(c: char) -> bool {
    matches!(
        c,
        '\u{0}'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{ad}'
            | '\u{34f}'
            | '\u{61c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{200b}'
            | '\u{200e}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

/// Whether `text` holds a character that shows: one that is not Unicode white
/// space ([`char::is_whitespace`]), not refused ([`is_refused_request_char`]) and
/// not one of the characters allowed beside others that show nothing alone:
///
/// - the joiners and variation selectors U+200C, U+200D, U+FE00-U+FE0F and
///   U+180B-U+180F
/// - U+FFFC: object replacement, a place holder
/// - U+13430-U+1343F, U+13441-U+13442: hieroglyph format controls and blanks
/// - U+16FE4: the Khitan filler
/// - U+1D159: the null note head
///
/// A combining mark alone counts as visible: it is drawn, on its own or on what
/// stands before it. So do private-use and unassigned characters: a font draws its
/// own sign or a box for them.
pub fn has_visible_text(text: &str) -> bool {
    text.chars().any(|c| {
        !(c.is_whitespace()
            || is_refused_request_char(c)
            || matches!(
                c,
                '\u{200c}'..='\u{200d}'
                    | '\u{fe00}'..='\u{fe0f}'
                    | '\u{180b}'..='\u{180f}'
                    | '\u{fffc}'
                    | '\u{13430}'..='\u{1343f}'
                    | '\u{13441}'..='\u{13442}'
                    | '\u{16fe4}'
                    | '\u{1d159}'
            ))
    })
}

/// `text` (a card's title or id, or a column's id) as a JSON string literal, to
/// be quoted in a request's readable text: it cannot end its own quotation.
///
/// # Errors
///
/// In this order: [`KanbanError::UnsafeText`], with the first character
/// [`is_refused_request_char`] names; [`KanbanError::NoVisibleText`] unless
/// [`has_visible_text`]; [`KanbanError::TextTooLong`] over
/// [`MAX_REQUEST_TEXT_CHARS`]. Nothing is cut short.
///
/// ```
/// use nostr_bbs_core::quoted_request_text;
///
/// assert_eq!(quoted_request_text("Say \"hi\"").unwrap(), r#""Say \"hi\"""#);
/// assert!(quoted_request_text("two\nlines").is_err());
/// assert!(quoted_request_text(" ").is_err());
/// ```
pub fn quoted_request_text(text: &str) -> Result<String, KanbanError> {
    if let Some(c) = text.chars().find(|c| is_refused_request_char(*c)) {
        return Err(KanbanError::UnsafeText(c));
    }
    if !has_visible_text(text) {
        return Err(KanbanError::NoVisibleText);
    }
    if text.chars().count() > MAX_REQUEST_TEXT_CHARS {
        return Err(KanbanError::TextTooLong);
    }
    Ok(serde_json::Value::from(text).to_string())
}

/// Build a kanban approval request (kind 31402) for moving `card` into the
/// approval-gated `target_col`, using a [`Signer`]. The content is a short
/// human-readable summary ending with the `note`, if any.
///
/// All of it is the requester's word: an approver is shown the card itself
/// ([`card_to_approve`]). The title, the card's id and `target_col`
/// are taken only as [`quoted_request_text`] takes them; characters it refuses
/// become spaces in the note.
pub async fn create_card_approval_request_signer(
    signer: &dyn Signer,
    card: &KanbanCard,
    target_col: &str,
    note: &str,
) -> Result<NostrEvent, KanbanError> {
    quoted_request_text(&card.d_tag)?;
    let mut summary = format!(
        "Move card {} to column {}",
        quoted_request_text(&card.title)?,
        quoted_request_text(target_col)?
    );
    if !note.is_empty() {
        let note = note.replace(is_refused_request_char, " ");
        summary = format!("{summary} — {note}");
    }
    // ActionRequest-shaped JSON so the governance panel registry ingests the
    // request into its actions list (a plain-string content is silently
    // dropped by `PanelRegistry::ingest_event`).
    let content = crate::governance::canonical_json_string(&serde_json::json!({
        "fields": {
            "card_title": card.title,
            "card_d": card.d_tag,
            "board": card.board,
            "target_col": target_col,
        },
        "reasoning": summary,
        "risk_tier": "medium",
    }));
    let unsigned = UnsignedEvent {
        pubkey: signer.public_key().to_string(),
        created_at: now_secs(),
        kind: crate::governance::KIND_ACTION_REQUEST,
        tags: approval_request_tags(card, target_col),
        content,
    };
    signer
        .sign_event(unsigned)
        .await
        .map_err(|e| KanbanError::SigningFailed(e.to_string()))
}

/// Build a kanban approval response (kind 31403) deciding request `request`,
/// using a [`Signer`]. `approve: true` ⇒ content `"approve"`, else `"reject"`
/// (parsed by [`crate::governance::broker::DecisionOutcome::from_response_content`]).
/// The relay admits 31403 from admins only.
///
/// The decision binds to its request as the governance contract's 31403 does
/// (`contracts/governance/v1/31403-action-response.json`): its `d` is the
/// request's `d`, which is the case id the request projects under, and its
/// `e` is the request's event id. With a random `d` the decision named the
/// right request but joined no case. A request without a `d` names no
/// case and is refused with [`KanbanError::RequestWithoutCase`]; a request
/// that is not a kanban approval request, or whose `d` is outside the kanban
/// namespace ([`KANBAN_APPROVAL_D_PREFIX`]), is refused with
/// [`KanbanError::RequestOutsideKanbanNamespace`], so an approval can never
/// carry another case's id.
pub async fn create_card_approval_response_signer(
    signer: &dyn Signer,
    request: &NostrEvent,
    approve: bool,
) -> Result<NostrEvent, KanbanError> {
    create_card_approval_response_with_reasoning_signer(signer, request, approve, None).await
}

/// The tags of a decision on the kanban approval `request`: its case (`d`), the
/// request (`e`), and the board, card, column and zone it is about, so that who
/// reads the decision and which card it moves need no second lookup.
///
/// # Errors
///
/// [`KanbanError::RequestWithoutCase`] for a request without a `d`, and
/// [`KanbanError::RequestOutsideKanbanNamespace`] for one that is not a kanban
/// approval request in the reserved namespace.
pub fn approval_response_tags(request: &NostrEvent) -> Result<Vec<Vec<String>>, KanbanError> {
    let case_id = crate::governance::extract_d_tag(&request.tags)
        .filter(|d| !d.is_empty())
        .ok_or(KanbanError::RequestWithoutCase)?;
    if !is_kanban_approval_request(request) || !is_kanban_approval_d(case_id) {
        return Err(KanbanError::RequestOutsideKanbanNamespace);
    }
    let mut tags = vec![
        vec!["d".to_string(), case_id.to_string()],
        vec!["e".to_string(), request.id.clone()],
        vec!["k".to_string(), KIND_KANBAN_CARD.to_string()],
    ];
    // Mirror the card reference so board clients can match responses without
    // fetching the request.
    for name in ["a", "board", "card_d", "target_col"] {
        if let Some(t) = request.tags.iter().find(|t| t.len() >= 2 && t[0] == name) {
            tags.push(t.clone());
        }
    }
    if let Some(z) = read_zone_tag(request) {
        tags.push(vec![crate::calendar::ZONE_TAG.to_string(), z.to_string()]);
    }
    Ok(tags)
}

/// [`create_card_approval_response_signer`] carrying the admin's rationale as
/// the 31403's `reasoning` (`{"action":"approve","reasoning":"…"}`), which the
/// relay's FR2.2 gate requires when the case's effective tier is `high` or
/// `critical` ([`crate::governance::check_rationale`]). `None`, or a rationale
/// that is blank after trimming, produces exactly the rationale-free content.
/// The rationale is sent as written, never filled in or shortened.
pub async fn create_card_approval_response_with_reasoning_signer(
    signer: &dyn Signer,
    request: &NostrEvent,
    approve: bool,
    reasoning: Option<&str>,
) -> Result<NostrEvent, KanbanError> {
    let tags = approval_response_tags(request)?;
    let unsigned = UnsignedEvent {
        pubkey: signer.public_key().to_string(),
        created_at: now_secs(),
        kind: crate::governance::KIND_ACTION_RESPONSE,
        tags,
        // Internally-tagged DecisionOutcome JSON, the format
        // `DecisionOutcome::from_response_content` parses; keys in a fixed
        // order (`action`, then `reasoning`), whatever serde_json's features.
        content: {
            #[derive(serde::Serialize)]
            struct Body<'a> {
                action: &'a str,
                #[serde(skip_serializing_if = "Option::is_none")]
                reasoning: Option<&'a str>,
            }
            serde_json::to_string(&Body {
                action: if approve { "approve" } else { "reject" },
                reasoning: reasoning.filter(|r| !r.trim().is_empty()),
            })
            .map_err(|e| KanbanError::SigningFailed(e.to_string()))?
        },
    };
    signer
        .sign_event(unsigned)
        .await
        .map_err(|e| KanbanError::SigningFailed(e.to_string()))
}

/// Parsed kanban approval decision (a kind-31403 that references a kanban
/// approval request).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalDecision {
    /// The 31402 request event id this decision resolves.
    pub request_id: String,
    /// Whether the move was approved.
    pub approved: bool,
    /// Board coordinate, when mirrored onto the response.
    pub board: Option<String>,
    /// Card `d` tag, when mirrored onto the response.
    pub card_d: Option<String>,
    /// Target column, when mirrored onto the response.
    pub target_col: Option<String>,
}

/// The request a kanban 31403 is bound to: the value of an `e` tag marked
/// `request`, else the first unmarked `e` tag (the shape the forum client
/// signs). A tag with any other marker (`supersedes`, `appeal`, ...) never
/// binds a kanban decision, unlike the case projection's appeal fallback.
/// The relay gate and the client both use this rule, so they agree on which
/// request a decision decides.
pub fn decision_request_link(event: &NostrEvent) -> Option<&str> {
    let e_tags = || event.tags.iter().filter(|t| t.len() >= 2 && t[0] == "e");
    e_tags()
        .find(|t| t.get(3).is_some_and(|m| m == "request"))
        .or_else(|| e_tags().find(|t| t.get(3).is_none_or(|m| m.is_empty())))
        .map(|t| t[1].as_str())
}

/// Parse a kind-31403 ActionResponse into a kanban [`ApprovalDecision`].
/// Returns `None` for other kinds, responses without an `e` reference, or
/// contents that don't parse to Approve/Reject.
pub fn parse_approval_decision(event: &NostrEvent) -> Option<ApprovalDecision> {
    if event.kind != crate::governance::KIND_ACTION_RESPONSE {
        return None;
    }
    let request_id = decision_request_link(event)?.to_string();
    let approved =
        match crate::governance::broker::DecisionOutcome::from_response_content(&event.content)? {
            crate::governance::broker::DecisionOutcome::Approve => true,
            crate::governance::broker::DecisionOutcome::Reject => false,
            _ => return None,
        };
    Some(ApprovalDecision {
        request_id,
        approved,
        board: tag_value(event, "board").map(str::to_string),
        card_d: tag_value(event, "card_d").map(str::to_string),
        target_col: tag_value(event, "target_col").map(str::to_string),
    })
}

// -- Relay approval gate -----------------------------------------------------------

/// Whether publishing `incoming` is an *entry* into an approval-gated column.
///
/// True when the board is known, lists `incoming.column` in its approval
/// columns, and the latest prior version of the card (if any) sits in a
/// different column. A card with no prior version counts as entering. Edits,
/// claims, reranks and tombstones that leave the card where it already is are
/// not entries, so cards already sitting in an approval column are
/// grandfathered.
pub fn entry_requires_approval(
    board: Option<&KanbanBoard>,
    prior: Option<&KanbanCard>,
    incoming: &KanbanCard,
) -> bool {
    let Some(board) = board else {
        return false;
    };
    board.column_needs_approval(&incoming.column)
        && prior.map(|p| p.column != incoming.column).unwrap_or(true)
}

/// How far in the future a card version may be dated before the gate treats it
/// as an entry regardless of the prior version (seconds). A future-dated
/// version would otherwise win the fold over any later, legitimate move.
pub const FUTURE_SKEW_SECS: u64 = 600;

/// [`entry_requires_approval`], plus: a version dated more than
/// [`FUTURE_SKEW_SECS`] after `now` that sits in an approval column is treated
/// as an entry even when the prior version is in the same column.
pub fn entry_requires_approval_at(
    board: Option<&KanbanBoard>,
    prior: Option<&KanbanCard>,
    incoming: &KanbanCard,
    now: u64,
) -> bool {
    if entry_requires_approval(board, prior, incoming) {
        return true;
    }
    board.is_some_and(|b| b.column_needs_approval(&incoming.column))
        && incoming.created_at > now.saturating_add(FUTURE_SKEW_SECS)
}

/// Whether deleting `deleted` (a card version) would expose `remaining` (the
/// latest version that stays) as the card's current version while that
/// version sits in an approval column the deleted one does not: a re-entry
/// with no approval. False when the deleted version was not the current one
/// anyway (it does not beat `remaining` in fold order).
pub fn deletion_reveals_approval_entry(
    board: &KanbanBoard,
    deleted: &KanbanCard,
    remaining: &KanbanCard,
) -> bool {
    let deleted_is_current = deleted.created_at > remaining.created_at
        || (deleted.created_at == remaining.created_at && deleted.id < remaining.id);
    deleted_is_current
        && board.column_needs_approval(&remaining.column)
        && !board.column_needs_approval(&deleted.column)
}

/// The latest admin-signed kind-31403 that cites an approval request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionFacts<'a> {
    /// Event id of the decision.
    pub event_id: &'a str,
    /// `true` for Approve, `false` for Reject.
    pub approved: bool,
    /// The decider's effective principal (device key resolved to its owner).
    pub decider_principal: &'a str,
    /// The decision's `created_at`, from which the approval's lifetime runs.
    pub signed_at: u64,
}

/// Everything [`check_approved_entry`] needs, gathered by the caller.
///
/// The core crate does no I/O: the relay reads the prior card version, the
/// request, the decision and the spent-approval table, then hands the facts in.
#[derive(Debug, Clone)]
pub struct ApprovalFacts<'a> {
    /// The card version being published.
    pub incoming: &'a KanbanCard,
    /// The latest stored version of the same card, if any.
    pub prior: Option<&'a KanbanCard>,
    /// The stored event the prior version's `pending_move` names, if found.
    pub request: Option<&'a NostrEvent>,
    /// The request signer's effective principal. When `None`, the request's
    /// own `pubkey` is used.
    pub requester_principal: Option<&'a str>,
    /// The latest admin-signed decision citing the request, if any.
    pub decision: Option<DecisionFacts<'a>>,
    /// The card event id that already spent this approval, if any.
    pub consumed_by: Option<&'a str>,
    /// The current time (unix seconds).
    pub now: u64,
    /// How long an approval stays usable, counted from the decision's
    /// `created_at`.
    pub ttl_secs: u64,
}

/// An entry the gate has admitted: the facts to record as spent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedEntry {
    /// The kind-31402 request being spent.
    pub request_id: String,
    /// The kind-31403 decision that approved it.
    pub decision_id: String,
    /// Board coordinate of the card.
    pub board: String,
    /// The card's `d` tag.
    pub card_d: String,
    /// The approval column entered.
    pub target_col: String,
}

/// Why the relay refused a card version that enters an approval column.
///
/// Each variant has a stable wire token, see [`ApprovalRefusal::token`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalRefusal {
    /// The prior version carries no `pending_move`.
    Missing,
    /// The `pending_move` target, or the request's `target_col`, differs from
    /// the column being entered.
    ColumnMismatch,
    /// The request is not stored, or is not a kanban 31402.
    RequestMissing,
    /// The request's `board` or `card_d` differs from the card's.
    CardMismatch,
    /// No admin-signed 31403 cites the request.
    Undecided,
    /// The latest eligible decision is Reject.
    Denied,
    /// The decider and the requester resolve to one principal.
    SelfReview,
    /// The request was already spent on a different card event.
    Consumed,
    /// A storage error after the entry was found to be gated.
    Unverifiable,
    /// The incoming version does not beat the prior one in fold order, so it
    /// would not become the card's current version.
    Stale,
    /// The approval is older than its lifetime.
    Expired,
    /// Deleting this version would make an approval-column version of the card
    /// the current one without an approval.
    DeletionEntry,
    /// The card's title or description is not what the request asked about, or
    /// the request does not say ([`CARD_TEXT_TAG`]).
    TextChanged,
}

impl ApprovalRefusal {
    /// The stable machine token, sent to the client as `blocked: <token>`.
    pub fn token(&self) -> &'static str {
        match self {
            Self::Missing => "kanban_approval_missing",
            Self::ColumnMismatch => "kanban_approval_column_mismatch",
            Self::RequestMissing => "kanban_approval_request_missing",
            Self::CardMismatch => "kanban_approval_card_mismatch",
            Self::Undecided => "kanban_approval_undecided",
            Self::Denied => "kanban_approval_denied",
            Self::SelfReview => "kanban_approval_self_review",
            Self::Consumed => "kanban_approval_consumed",
            Self::Unverifiable => "kanban_approval_unverifiable",
            Self::Stale => "kanban_approval_stale",
            Self::Expired => "kanban_approval_expired",
            Self::DeletionEntry => "kanban_approval_deletion_entry",
            Self::TextChanged => "kanban_approval_text_changed",
        }
    }
}

/// Why an approver's client must not sign an approval ([`card_to_approve`]).
///
/// The enum is `#[non_exhaustive]`: a `match` outside this crate needs a wildcard
/// arm. [`CardCheckRefusal::message`] has the text for every variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CardCheckRefusal {
    /// The event is not a kanban approval request about this board, in its zone.
    NotForThisBoard,
    /// The request carries this tag more than once, or with no value, so it can
    /// be read in more than one way.
    UnclearTag(&'static str),
    /// The request lacks this tag, which every card move's has.
    MissingTag(&'static str),
    /// The request also claims another case or panel than a card move's.
    OtherCase,
    /// The board has no such column, or two of that id.
    ColumnNotShown,
    /// The board shows no such card (never stored, in another zone, or deleted).
    CardNotShown,
    /// The request does not name the text it asks about ([`CARD_TEXT_TAG`]).
    TextNotNamed,
    /// The card shows other text than the request names.
    TextDiffers,
}

impl CardCheckRefusal {
    /// What to tell the approver.
    pub fn message(&self) -> &'static str {
        match self {
            Self::NotForThisBoard => "This request is not about a card on this board.",
            Self::UnclearTag(_) => {
                "This request says something twice or leaves it blank. Ask for the move again."
            }
            Self::MissingTag(_) => {
                "This request leaves out part of what it asks for. Ask for the move again."
            }
            Self::OtherCase => {
                "This request also claims to be about something other than a card move."
            }
            Self::ColumnNotShown => "The column this request names is not on the board.",
            Self::CardNotShown => "The card this request is about is not on the board.",
            Self::TextNotNamed => {
                "This request does not name the card's text. Ask for the move again."
            }
            Self::TextDiffers => {
                "The card's text is not what this request asks about. Ask for the move again."
            }
        }
    }
}

/// A move an approver may sign for ([`card_to_approve`]).
#[derive(Debug, Clone, PartialEq)]
pub struct MoveToApprove {
    /// The card, as its board shows it.
    pub card: KanbanCard,
    /// The column the approval will name, as the board has it.
    pub column: BoardColumn,
}

/// The tags an approval depends on: what it copies from its request, what the
/// relay holds the move to, and what says which case the request is.
const APPROVAL_TAGS: [&str; 9] = [
    "d",
    "e",
    "k",
    "a",
    "board",
    "card_d",
    "target_col",
    CARD_TEXT_TAG,
    crate::calendar::ZONE_TAG,
];

/// The value of the one tag `name`, `None` without one. Every reader of a tag
/// that is there once, with a value, reads the same.
fn only_value<'a>(
    request: &'a NostrEvent,
    name: &'static str,
) -> Result<Option<&'a str>, CardCheckRefusal> {
    let mut named = request
        .tags
        .iter()
        .filter(|t| t.first().is_some_and(|n| n == name));
    let Some(tag) = named.next() else {
        return Ok(None);
    };
    match tag.get(1) {
        Some(value) if !value.is_empty() && named.next().is_none() => Ok(Some(value)),
        _ => Err(CardCheckRefusal::UnclearTag(name)),
    }
}

/// Whether a request claims a case or panel besides its card move. Exactly these
/// do: a `d` outside the kanban namespace ([`is_kanban_approval_d`]); an `a` other
/// than `30302:<pubkey>:<card_d>`; any `panel` tag, whatever its value; an `e`
/// marked `appeal` or `supersedes`. No other tag is looked at.
fn claims_other_case(request: &NostrEvent, card_d: Option<&str>) -> bool {
    let is_the_card = |a: &str| {
        parse_coord(a).is_some_and(|(kind, _, d)| kind == KIND_KANBAN_CARD && Some(d) == card_d)
    };
    !tag_value(request, "d").is_some_and(is_kanban_approval_d)
        || tag_value(request, "a").is_some_and(|a| !is_the_card(a))
        || request.tags.iter().any(|t| {
            t.first().is_some_and(|n| n == "panel")
                || (t.first().is_some_and(|n| n == "e")
                    && t.get(3).is_some_and(|m| m == "appeal" || m == "supersedes"))
        })
}

/// The move `request` asks for, as `board` shows it, if an approver may sign for
/// it: the request must be about one card move and nothing else, say each thing
/// once, and name the text the card shows.
///
/// - `d`, `k`, `a`, `board`, `card_d`, `target_col` and [`CARD_TEXT_TAG`] must each
///   be there once, with a value.
/// - `zone` and `e` may be absent. Present, each must be there once, with a value,
///   and the zone must be the board's.
/// - `panel` must be absent.
/// - Any other tag is ignored.
///
/// The [`CARD_TEXT_TAG`] is the requester's own claim, and the relay holds the
/// move to it, so an approver's client calls this before it signs an approving
/// 31403 and shows the approver the card and column returned. Those are what the
/// approval's tags will name ([`approval_response_tags`]). `versions` are the
/// stored versions of the board's cards, in any order; they are folded here
/// ([`fold_board_cards`]). A rejection needs no such check.
///
/// # Errors
///
/// The first reason not to approve, as [`CardCheckRefusal`] lists them.
pub fn card_to_approve<I: IntoIterator<Item = KanbanCard>>(
    board: &KanbanBoard,
    versions: I,
    request: &NostrEvent,
) -> Result<MoveToApprove, CardCheckRefusal> {
    if !is_kanban_approval_request(request) {
        return Err(CardCheckRefusal::NotForThisBoard);
    }
    for name in APPROVAL_TAGS {
        only_value(request, name)?;
    }
    for name in ["d", "a", "board", "card_d", "target_col"] {
        only_value(request, name)?.ok_or(CardCheckRefusal::MissingTag(name))?;
    }
    let card_d = only_value(request, "card_d")?;
    if claims_other_case(request, card_d) {
        return Err(CardCheckRefusal::OtherCase);
    }
    if only_value(request, "board")? != Some(board.coord().as_str())
        || only_value(request, crate::calendar::ZONE_TAG)?
            .is_some_and(|zone| Some(zone) != board.zone.as_deref())
    {
        return Err(CardCheckRefusal::NotForThisBoard);
    }
    let card = fold_board_cards(board, versions)
        .into_iter()
        .find(|c| !c.deleted && card_d == Some(c.d_tag.as_str()))
        .ok_or(CardCheckRefusal::CardNotShown)?;
    if only_value(request, CARD_TEXT_TAG)?.is_none() {
        return Err(CardCheckRefusal::TextNotNamed);
    }
    if !request_covers_text(request, &card) {
        return Err(CardCheckRefusal::TextDiffers);
    }
    let target = only_value(request, "target_col")?;
    let mut columns = board
        .columns
        .iter()
        .filter(|c| target == Some(c.id.as_str()));
    match (columns.next(), columns.next()) {
        (Some(column), None) => Ok(MoveToApprove {
            card,
            column: column.clone(),
        }),
        _ => Err(CardCheckRefusal::ColumnNotShown),
    }
}

/// Decide whether a card version that enters an approval column carries a
/// valid, unspent, human approval.
///
/// The caller has already established the entry is gated
/// ([`entry_requires_approval`]). Checks run in this order and the first
/// failure wins: [`Missing`](ApprovalRefusal::Missing),
/// [`ColumnMismatch`](ApprovalRefusal::ColumnMismatch) (pending target),
/// [`RequestMissing`](ApprovalRefusal::RequestMissing),
/// [`CardMismatch`](ApprovalRefusal::CardMismatch),
/// [`ColumnMismatch`](ApprovalRefusal::ColumnMismatch) (request target),
/// [`TextChanged`](ApprovalRefusal::TextChanged),
/// [`Undecided`](ApprovalRefusal::Undecided),
/// [`SelfReview`](ApprovalRefusal::SelfReview),
/// [`Denied`](ApprovalRefusal::Denied),
/// [`Consumed`](ApprovalRefusal::Consumed),
/// [`Expired`](ApprovalRefusal::Expired); [`Stale`](ApprovalRefusal::Stale)
/// follows the pending-target check. Principals compare
/// case-insensitively. A redelivery of the card event that already spent the
/// approval (`consumed_by == incoming.id`) is admitted.
///
/// The request is matched on `board` + `card_d`, never on its `a` tag, because
/// the `a` tag carries the coordinate of whichever author published the card
/// version that raised the request.
pub fn check_approved_entry(f: &ApprovalFacts<'_>) -> Result<ApprovedEntry, ApprovalRefusal> {
    let Some(prior) = f.prior else {
        return Err(ApprovalRefusal::Missing);
    };
    let Some((pending_col, request_id)) = prior.pending_move.as_ref() else {
        return Err(ApprovalRefusal::Missing);
    };
    if *pending_col != f.incoming.column {
        return Err(ApprovalRefusal::ColumnMismatch);
    }
    // Fold order: a version that would not become the card's current one must
    // not claim an approval (a past-dated entry would burn it for nothing).
    let beats_prior = f.incoming.created_at > prior.created_at
        || (f.incoming.created_at == prior.created_at && f.incoming.id < prior.id);
    if !beats_prior {
        return Err(ApprovalRefusal::Stale);
    }
    let request = match f.request {
        Some(r) if is_kanban_approval_request(r) && r.id == *request_id => r,
        _ => return Err(ApprovalRefusal::RequestMissing),
    };
    if tag_value(request, "board") != Some(f.incoming.board.as_str())
        || tag_value(request, "card_d") != Some(f.incoming.d_tag.as_str())
    {
        return Err(ApprovalRefusal::CardMismatch);
    }
    if tag_value(request, "target_col") != Some(f.incoming.column.as_str()) {
        return Err(ApprovalRefusal::ColumnMismatch);
    }
    if !request_covers_text(request, f.incoming) {
        return Err(ApprovalRefusal::TextChanged);
    }
    let Some(decision) = f.decision.as_ref() else {
        return Err(ApprovalRefusal::Undecided);
    };
    let requester = f.requester_principal.unwrap_or(request.pubkey.as_str());
    if decision.decider_principal.eq_ignore_ascii_case(requester) {
        return Err(ApprovalRefusal::SelfReview);
    }
    if !decision.approved {
        return Err(ApprovalRefusal::Denied);
    }
    let redelivery = f.consumed_by == Some(f.incoming.id.as_str());
    if let Some(spent_on) = f.consumed_by {
        if spent_on != f.incoming.id {
            return Err(ApprovalRefusal::Consumed);
        }
    }
    if !redelivery && f.now > decision.signed_at.saturating_add(f.ttl_secs) {
        return Err(ApprovalRefusal::Expired);
    }
    Ok(ApprovedEntry {
        request_id: request.id.clone(),
        decision_id: decision.event_id.to_string(),
        board: f.incoming.board.clone(),
        card_d: f.incoming.d_tag.clone(),
        target_col: f.incoming.column.clone(),
    })
}

/// What a client may show for a card's pending move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingMoveState {
    /// No eligible decision yet.
    Awaiting,
    /// The latest eligible decision approves the move.
    Approved,
    /// The latest eligible decision rejects it.
    Rejected,
}

/// The client-side mirror of the relay gate's decision rules, for badges and
/// the finalise button. Returns `None` (show nothing) when the card has no
/// pending move or `request` is not the kanban request for exactly this card
/// and target column.
///
/// A decision counts only if `is_admin(signer)` holds and it binds the request
/// through [`decision_request_link`]. The latest by `(created_at DESC, id ASC)`
/// wins. A decision signed by the requester's own key is ignored (the relay
/// refuses self-review). A client that cannot tell who is an admin passes
/// `|_| true`; the relay stays the authority either way.
pub fn evaluate_pending_move<F: Fn(&str) -> bool>(
    card: &KanbanCard,
    request: Option<&NostrEvent>,
    decisions: &[NostrEvent],
    is_admin: F,
) -> Option<PendingMoveState> {
    let (target, request_id) = card.pending_move.as_ref()?;
    let request = request?;
    if !is_kanban_approval_request(request)
        || request.id != *request_id
        || tag_value(request, "board") != Some(card.board.as_str())
        || tag_value(request, "card_d") != Some(card.d_tag.as_str())
        || tag_value(request, "target_col") != Some(target.as_str())
    {
        return None;
    }
    let latest = decisions
        .iter()
        .filter(|d| is_admin(&d.pubkey))
        .filter(|d| d.pubkey != request.pubkey)
        .filter_map(|d| parse_approval_decision(d).map(|p| (d, p)))
        .filter(|(_, p)| p.request_id == *request_id)
        .min_by(|(a, _), (b, _)| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
    Some(match latest {
        None => PendingMoveState::Awaiting,
        Some((_, p)) if p.approved => PendingMoveState::Approved,
        Some(_) => PendingMoveState::Rejected,
    })
}

// -- Calendar bridge ------------------------------------------------------------------

/// Build a zone-tagged NIP-52 time-based calendar event (kind 31923) for a
/// card's due date, using a [`Signer`]. The event lands in the card's zone
/// calendar (relay-projected like any other zone calendar event) and links
/// back to the card via `a`/`board`/`card_d` tags. Returns an error when the
/// card has no due date.
pub async fn create_card_due_event_signer(
    signer: &dyn Signer,
    card: &KanbanCard,
) -> Result<NostrEvent, KanbanError> {
    let due = card
        .due
        .ok_or_else(|| KanbanError::SigningFailed("card has no due date".into()))?;
    let mut tags = vec![
        vec!["d".to_string(), format!("card-due-{}", card.d_tag)],
        vec!["title".to_string(), format!("Due: {}", card.title)],
        vec!["start".to_string(), due.to_string()],
        vec!["a".to_string(), card_coord(&card.pubkey, &card.d_tag)],
        vec!["board".to_string(), card.board.clone()],
        vec!["card_d".to_string(), card.d_tag.clone()],
        vec!["t".to_string(), "calendar-event".to_string()],
    ];
    if let Some(z) = &card.zone {
        tags.push(vec![crate::calendar::ZONE_TAG.to_string(), z.clone()]);
    }
    let unsigned = UnsignedEvent {
        pubkey: signer.public_key().to_string(),
        created_at: now_secs(),
        kind: crate::calendar::KIND_CALENDAR_EVENT,
        tags,
        content: card.description.clone(),
    };
    signer
        .sign_event(unsigned)
        .await
        .map_err(|e| KanbanError::SigningFailed(e.to_string()))
}

// -- Agent dispatch -------------------------------------------------------------------

/// Build a kind-38000 agent intent dispatching `card` to `agent_pubkey`, using
/// a [`Signer`]. The content is a JSON task envelope the agentbox bridge
/// forwards to the agent's inbox.
pub async fn create_agent_intent_signer(
    signer: &dyn Signer,
    card: &KanbanCard,
    agent_pubkey: &str,
    instructions: &str,
) -> Result<NostrEvent, KanbanError> {
    // `actor` names the agent explicitly. Without it a consumer that falls back
    // to the `a` coordinate would read the card's own d-tag as the actor.
    let mut tags = vec![
        vec!["p".to_string(), agent_pubkey.to_string()],
        vec!["actor".to_string(), agent_pubkey.to_string()],
        vec!["a".to_string(), card_coord(&card.pubkey, &card.d_tag)],
        vec!["board".to_string(), card.board.clone()],
        vec!["card_d".to_string(), card.d_tag.clone()],
    ];
    if let Some(z) = &card.zone {
        tags.push(vec![crate::calendar::ZONE_TAG.to_string(), z.clone()]);
    }
    let content = crate::governance::canonical_json_string(&serde_json::json!({
        "type": "kanban_card_task",
        "title": card.title,
        "description": card.description,
        "board": card.board,
        "card_d": card.d_tag,
        "column": card.column,
        "due": card.due,
        "instructions": instructions,
    }));
    let unsigned = UnsignedEvent {
        pubkey: signer.public_key().to_string(),
        created_at: now_secs(),
        kind: KIND_AGENT_INTENT,
        tags,
        content,
    };
    signer
        .sign_event(unsigned)
        .await
        .map_err(|e| KanbanError::SigningFailed(e.to_string()))
}

// -- Tests ------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::verify_event;

    fn test_key() -> [u8; 32] {
        [0x02u8; 32]
    }

    fn default_columns() -> Vec<(String, String)> {
        vec![
            ("todo".into(), "To do".into()),
            ("doing".into(), "Doing".into()),
            ("done".into(), "Done".into()),
        ]
    }

    fn make_board() -> NostrEvent {
        create_board(
            &test_key(),
            "Sprint board",
            "The zone task board",
            &default_columns(),
            &["done".to_string()],
            &[],
            Some("family"),
            None,
        )
        .unwrap()
    }

    // -- Board ---------------------------------------------------------------

    #[test]
    fn board_roundtrip() {
        let event = make_board();
        assert_eq!(event.kind, 30301);
        assert!(verify_event(&event));

        let board = KanbanBoard::from_event(&event).unwrap();
        assert_eq!(board.title, "Sprint board");
        assert_eq!(board.description, "The zone task board");
        assert_eq!(board.columns.len(), 3);
        assert_eq!(board.columns[0].id, "todo");
        assert_eq!(board.columns[2].name, "Done");
        assert_eq!(board.zone.as_deref(), Some("family"));
        assert!(board.column_needs_approval("done"));
        assert!(!board.column_needs_approval("todo"));
        assert_eq!(board.coord(), board_coord(&board.pubkey, &board.d_tag));
    }

    #[test]
    fn board_requires_title_and_columns() {
        let cols = default_columns();
        assert!(matches!(
            create_board(&test_key(), "", "", &cols, &[], &[], None, None),
            Err(KanbanError::EmptyTitle)
        ));
        assert!(matches!(
            create_board(&test_key(), "B", "", &[], &[], &[], None, None),
            Err(KanbanError::NoColumns)
        ));
        assert!(matches!(
            create_board(
                &test_key(),
                "B",
                "",
                &cols,
                &["nope".to_string()],
                &[],
                None,
                None
            ),
            Err(KanbanError::UnknownColumn(_))
        ));
    }

    #[test]
    fn unzoned_board_has_no_zone_tag() {
        let event = create_board(
            &test_key(),
            "B",
            "",
            &default_columns(),
            &[],
            &[],
            None,
            None,
        )
        .unwrap();
        assert_eq!(read_zone_tag(&event), None);
        assert_eq!(KanbanBoard::from_event(&event).unwrap().zone, None);
    }

    // -- Card ----------------------------------------------------------------

    fn make_card(board: &KanbanBoard, d: Option<String>, column: &str, rank: i64) -> NostrEvent {
        create_card(
            &test_key(),
            &CardInput {
                d_tag: d,
                board: board.coord(),
                title: "Fix the gate".into(),
                description: "Details in thread".into(),
                column: column.into(),
                rank,
                assignees: vec!["ab".repeat(32)],
                due: Some(1_800_000_000),
                zone: board.zone.clone(),
                pending_move: None,
                deleted: false,
            },
        )
        .unwrap()
    }

    #[test]
    fn card_roundtrip() {
        let board = KanbanBoard::from_event(&make_board()).unwrap();
        let event = make_card(&board, None, "todo", 10);
        assert_eq!(event.kind, 30302);
        assert!(verify_event(&event));

        let card = KanbanCard::from_event(&event).unwrap();
        assert_eq!(card.board, board.coord());
        assert_eq!(card.title, "Fix the gate");
        assert_eq!(card.column, "todo");
        assert_eq!(card.rank, 10);
        assert_eq!(card.assignees.len(), 1);
        assert_eq!(card.due, Some(1_800_000_000));
        assert_eq!(card.zone.as_deref(), Some("family"));
        assert_eq!(card.pending_move, None);
    }

    #[test]
    fn card_requires_valid_board_coord() {
        let bad = CardInput {
            board: "not-a-coord".into(),
            title: "T".into(),
            column: "todo".into(),
            ..Default::default()
        };
        assert!(matches!(
            create_card(&test_key(), &bad),
            Err(KanbanError::InvalidCoord(_))
        ));
        // A card coordinate is not a board coordinate.
        let card_coord_as_board = CardInput {
            board: format!("30302:{}:{}", "ab".repeat(32), "d1"),
            title: "T".into(),
            column: "todo".into(),
            ..Default::default()
        };
        assert!(matches!(
            create_card(&test_key(), &card_coord_as_board),
            Err(KanbanError::InvalidCoord(_))
        ));
    }

    #[test]
    fn republish_preserves_identity() {
        let board = KanbanBoard::from_event(&make_board()).unwrap();
        let v1 = KanbanCard::from_event(&make_card(&board, None, "todo", 10)).unwrap();
        let v2_event = make_card(&board, Some(v1.d_tag.clone()), "doing", 20);
        let v2 = KanbanCard::from_event(&v2_event).unwrap();
        assert_eq!(v1.key(), v2.key());
        assert_eq!(v2.column, "doing");
    }

    #[test]
    fn coord_parsing() {
        let pk = "cd".repeat(32);
        let coord = board_coord(&pk, "abc");
        let (kind, pubkey, d) = parse_coord(&coord).unwrap();
        assert_eq!(kind, KIND_KANBAN_BOARD);
        assert_eq!(pubkey, pk);
        assert_eq!(d, "abc");
        assert!(parse_coord("30301:x").is_none());
        assert!(parse_coord("nope:x:y").is_none());
        assert!(parse_coord("30301::d").is_none());
    }

    // -- Fold ------------------------------------------------------------------

    #[test]
    fn fold_latest_version_wins_across_authors() {
        let board = KanbanBoard::from_event(&make_board()).unwrap();
        let mut v1 = KanbanCard::from_event(&make_card(&board, None, "todo", 10)).unwrap();
        let mut v2 = v1.clone();
        // A second author moves the card later.
        v2.pubkey = "ef".repeat(32);
        v2.id = "11".repeat(32);
        v2.column = "doing".into();
        v2.created_at = v1.created_at + 100;
        v1.id = "22".repeat(32);

        let folded = fold_cards(vec![v1.clone(), v2.clone()]);
        assert_eq!(folded.len(), 1);
        assert_eq!(folded[0].column, "doing");
        assert_eq!(folded[0].pubkey, v2.pubkey);

        // Order of ingestion must not matter.
        let folded_rev = fold_cards(vec![v2, v1]);
        assert_eq!(folded_rev[0].column, "doing");
    }

    #[test]
    fn fold_tie_breaks_to_lowest_id() {
        let board = KanbanBoard::from_event(&make_board()).unwrap();
        let base = KanbanCard::from_event(&make_card(&board, None, "todo", 10)).unwrap();
        let mut a = base.clone();
        let mut b = base;
        a.id = "aa".repeat(32);
        a.column = "todo".into();
        b.id = "bb".repeat(32);
        b.column = "doing".into();
        b.created_at = a.created_at; // tie

        let folded = fold_cards(vec![a.clone(), b.clone()]);
        assert_eq!(folded.len(), 1);
        assert_eq!(folded[0].id, a.id, "lowest id wins the tie");
        let folded_rev = fold_cards(vec![b, a]);
        assert_eq!(folded_rev[0].id, "aa".repeat(32));
    }

    #[test]
    fn fold_distinct_cards_kept() {
        let board = KanbanBoard::from_event(&make_board()).unwrap();
        let c1 = KanbanCard::from_event(&make_card(&board, None, "todo", 10)).unwrap();
        let c2 = KanbanCard::from_event(&make_card(&board, None, "todo", 20)).unwrap();
        assert_eq!(fold_cards(vec![c1, c2]).len(), 2);
    }

    // -- Approval bridge ---------------------------------------------------------

    use crate::keys::Keypair;
    use crate::signer::PrfSigner;

    /// Minimal synchronous executor for the I/O-free `PrfSigner` futures
    /// (same pattern as `gift_wrap::tests::block_on`).
    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn noop(_: *const ()) {}
        fn clone(p: *const ()) -> RawWaker {
            RawWaker::new(p, &VTAB)
        }
        static VTAB: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTAB)) };
        let mut cx = Context::from_waker(&waker);
        let mut fut = std::pin::pin!(fut);
        loop {
            if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                return out;
            }
        }
    }

    fn test_signer() -> PrfSigner {
        let secret = crate::keys::SecretKey::from_bytes(test_key()).unwrap();
        let public = secret.public_key();
        PrfSigner::new(Keypair { secret, public })
    }

    #[test]
    fn approval_request_and_decision_roundtrip() {
        block_on(async {
            let signer = test_signer();
            let board = KanbanBoard::from_event(&make_board()).unwrap();
            let card = KanbanCard::from_event(&make_card(&board, None, "doing", 10)).unwrap();

            let request = create_card_approval_request_signer(&signer, &card, "done", "ready")
                .await
                .unwrap();
            assert_eq!(request.kind, 31402);
            assert!(verify_event(&request));
            assert!(is_kanban_approval_request(&request));
            // Governance validation requires a d tag; ours carries one.
            assert!(request.tags.iter().any(|t| t[0] == "d" && !t[1].is_empty()));
            assert_eq!(read_zone_tag(&request), Some("family"));

            // It names the card's text, and covers no other.
            assert!(request_covers_text(&request, &card));
            let mut other = card.clone();
            other.description.push('.');
            assert!(!request_covers_text(&request, &other));

            // A non-kanban 31402 is not matched.
            let mut plain = request.clone();
            plain.tags.retain(|t| t[0] != "k");
            assert!(!is_kanban_approval_request(&plain));

            let approve = create_card_approval_response_signer(&signer, &request, true)
                .await
                .unwrap();
            assert_eq!(approve.kind, 31403);
            assert!(verify_event(&approve));
            let decision = parse_approval_decision(&approve).unwrap();
            assert_eq!(decision.request_id, request.id);
            assert!(decision.approved);
            assert_eq!(decision.board.as_deref(), Some(card.board.as_str()));
            assert_eq!(decision.card_d.as_deref(), Some(card.d_tag.as_str()));
            assert_eq!(decision.target_col.as_deref(), Some("done"));

            let reject = create_card_approval_response_signer(&signer, &request, false)
                .await
                .unwrap();
            let decision = parse_approval_decision(&reject).unwrap();
            assert!(!decision.approved);
        });
    }

    /// A kanban decision binds to its request the way the governance
    /// contract's 31403 does (`contracts/governance/v1/31403-action-response.json`
    /// and the manifest's required `d` and `e`): its `d` is the request's `d`
    /// (the case id) and its `e` is the request's event id.
    #[test]
    fn kanban_decision_binds_to_its_request_by_the_governance_contract() {
        block_on(async {
            let signer = test_signer();
            let board = KanbanBoard::from_event(&make_board()).unwrap();
            let card = KanbanCard::from_event(&make_card(&board, None, "doing", 10)).unwrap();
            let request = create_card_approval_request_signer(&signer, &card, "done", "ready")
                .await
                .unwrap();
            crate::governance::validate_governance_event(&request).unwrap();
            let request_d = crate::governance::extract_d_tag(&request.tags).unwrap();

            for approve in [true, false] {
                let decision = create_card_approval_response_signer(&signer, &request, approve)
                    .await
                    .unwrap();
                crate::governance::validate_governance_event(&decision).unwrap();
                assert_eq!(
                    crate::governance::extract_d_tag(&decision.tags),
                    Some(request_d),
                    "the decision's d is the request's case id"
                );
                assert_eq!(decision_request_link(&decision), Some(request.id.as_str()));
                assert!(
                    crate::governance::broker::DecisionOutcome::from_response_content(
                        &decision.content
                    )
                    .is_some()
                );
            }

            // A request with no `d` names no case: refuse rather than invent one.
            let mut no_d = request.clone();
            no_d.tags.retain(|t| t[0] != "d");
            assert!(create_card_approval_response_signer(&signer, &no_d, true)
                .await
                .is_err());
        });
    }

    /// A kanban decision copies its request's `d`, and any member may write
    /// a kanban 31402, so the builder decides only a request whose `d` is in
    /// the kanban namespace: otherwise a member could choose a live
    /// governance case's id and have an admin's approval replace the admin's
    /// own earlier decision on that case (31403 is addressable by `d`).
    #[test]
    fn kanban_decision_refuses_a_request_outside_the_kanban_namespace() {
        block_on(async {
            let signer = test_signer();
            let board = KanbanBoard::from_event(&make_board()).unwrap();
            let card = KanbanCard::from_event(&make_card(&board, None, "doing", 10)).unwrap();
            let request = create_card_approval_request_signer(&signer, &card, "done", "ready")
                .await
                .unwrap();
            let request_d = crate::governance::extract_d_tag(&request.tags).unwrap();
            assert!(
                request_d.starts_with(KANBAN_APPROVAL_D_PREFIX),
                "the request builder writes a namespaced d: {request_d}"
            );
            assert!(request_d.len() > KANBAN_APPROVAL_D_PREFIX.len());

            // The same request, re-signed with a governance case's id as `d`.
            for foreign in [
                "urn:agentbox:thing:golden:proposal-0123456789ab",
                "0123456789abcdef0123456789abcdef",
                KANBAN_APPROVAL_D_PREFIX,
                "Kanban-Approval:0123",
                " kanban-approval:0123",
            ] {
                let mut crafted = request.clone();
                for t in crafted.tags.iter_mut().filter(|t| t[0] == "d") {
                    t[1] = foreign.to_string();
                }
                for approve in [true, false] {
                    let refused = create_card_approval_response_with_reasoning_signer(
                        &signer,
                        &crafted,
                        approve,
                        Some("Reviewed the card and the linked evidence."),
                    )
                    .await;
                    assert!(
                        matches!(refused, Err(KanbanError::RequestOutsideKanbanNamespace)),
                        "{foreign:?} must be refused, got {refused:?}"
                    );
                }
            }

            // Not a kanban request at all (no `k=30302`): refused too.
            let mut plain = request.clone();
            plain.tags.retain(|t| t[0] != "k");
            assert!(matches!(
                create_card_approval_response_signer(&signer, &plain, true).await,
                Err(KanbanError::RequestOutsideKanbanNamespace)
            ));

            // The genuine request still decides.
            assert!(
                create_card_approval_response_signer(&signer, &request, true)
                    .await
                    .is_ok()
            );
        });
    }

    /// The relay's ingest rule: a kanban request needs a kanban `d`, and no
    /// other 31402 may use the prefix; other kinds are not its business.
    #[test]
    fn kanban_namespace_refusal_keeps_the_two_case_id_sets_disjoint() {
        block_on(async {
            let signer = test_signer();
            let board = KanbanBoard::from_event(&make_board()).unwrap();
            let card = KanbanCard::from_event(&make_card(&board, None, "doing", 10)).unwrap();
            let request = create_card_approval_request_signer(&signer, &card, "done", "ready")
                .await
                .unwrap();
            assert_eq!(kanban_namespace_refusal(&request), None);

            let with_d = |event: &NostrEvent, d: Option<&str>| {
                let mut e = event.clone();
                e.tags.retain(|t| t[0] != "d");
                if let Some(d) = d {
                    e.tags.insert(0, vec!["d".into(), d.into()]);
                }
                e
            };
            for d in [
                Some("urn:agentbox:thing:golden:proposal-0123456789ab"),
                Some("vc-elev-some-label"),
                Some(KANBAN_APPROVAL_D_PREFIX),
                Some("Kanban-Approval:0123"),
                Some(" kanban-approval:0123"),
                Some(""),
                None,
            ] {
                assert_eq!(
                    kanban_namespace_refusal(&with_d(&request, d)),
                    Some(KANBAN_REQUEST_OUTSIDE_NAMESPACE),
                    "kanban request with d {d:?}"
                );
            }

            let mut plain = request.clone();
            plain.tags.retain(|t| t[0] != "k");
            assert_eq!(
                kanban_namespace_refusal(&plain),
                Some(KANBAN_NAMESPACE_RESERVED),
                "a non-kanban request may not take a kanban case id"
            );
            assert_eq!(
                kanban_namespace_refusal(&with_d(&plain, Some(KANBAN_APPROVAL_D_PREFIX))),
                Some(KANBAN_NAMESPACE_RESERVED)
            );
            for d in [
                Some("urn:agentbox:thing:golden:proposal-0123456789ab"),
                Some("Kanban-Approval:0123"),
                Some(""),
                None,
            ] {
                assert_eq!(kanban_namespace_refusal(&with_d(&plain, d)), None, "{d:?}");
            }

            // Not a 31402: a kanban decision copies the kanban `d`, and a
            // card or any other kind is out of scope.
            let decision = create_card_approval_response_signer(&signer, &request, true)
                .await
                .unwrap();
            assert_eq!(kanban_namespace_refusal(&decision), None);
            let mut other = request.clone();
            other.kind = KIND_KANBAN_CARD;
            assert_eq!(kanban_namespace_refusal(&other), None);
        });
    }

    /// FR2.2 under a raised default tier: the admin's rationale rides the
    /// 31403 as `reasoning`, where the relay's rationale gate and the
    /// projection read it, and the decision still parses and binds as before.
    #[test]
    fn kanban_decision_carries_the_admins_rationale() {
        block_on(async {
            let signer = test_signer();
            let board = KanbanBoard::from_event(&make_board()).unwrap();
            let card = KanbanCard::from_event(&make_card(&board, None, "doing", 10)).unwrap();
            let request = create_card_approval_request_signer(&signer, &card, "done", "ready")
                .await
                .unwrap();
            let why = "Reviewed the card and the linked evidence \"in full\".";
            for approve in [true, false] {
                let decision = create_card_approval_response_with_reasoning_signer(
                    &signer,
                    &request,
                    approve,
                    Some(why),
                )
                .await
                .unwrap();
                assert!(verify_event(&decision));
                crate::governance::validate_governance_event(&decision).unwrap();
                assert_eq!(
                    parse_approval_decision(&decision).unwrap().approved,
                    approve
                );
                let body: serde_json::Value = serde_json::from_str(&decision.content).unwrap();
                assert_eq!(body["action"], if approve { "approve" } else { "reject" });
                assert_eq!(body["reasoning"], why);
                assert!(crate::governance::check_rationale(
                    crate::governance::RiskTier::High,
                    body["action"].as_str().unwrap(),
                    body["reasoning"].as_str(),
                )
                .is_ok());
            }
            // None or blank: the same bytes as the rationale-free builder.
            for blank in [None, Some(""), Some("   ")] {
                let decision = create_card_approval_response_with_reasoning_signer(
                    &signer, &request, true, blank,
                )
                .await
                .unwrap();
                assert_eq!(decision.content, r#"{"action":"approve"}"#);
            }
        });
    }

    #[test]
    fn agent_intent_envelope() {
        block_on(async {
            let signer = test_signer();
            let board = KanbanBoard::from_event(&make_board()).unwrap();
            let card = KanbanCard::from_event(&make_card(&board, None, "todo", 10)).unwrap();
            let agent = "12".repeat(32);

            let intent = create_agent_intent_signer(&signer, &card, &agent, "please fix")
                .await
                .unwrap();
            assert_eq!(intent.kind, 38000);
            assert!(verify_event(&intent));
            assert!(intent.tags.iter().any(|t| t[0] == "p" && t[1] == agent));
            let body: serde_json::Value = serde_json::from_str(&intent.content).unwrap();
            assert_eq!(body["type"], "kanban_card_task");
            assert_eq!(body["title"], "Fix the gate");
            assert_eq!(body["instructions"], "please fix");
        });
    }

    /// The intent names the agent explicitly: `actor` equals `p` and is never
    /// the card's d-tag (AB-INTENT-ACTOR-FROM-CARD-DTAG).
    #[test]
    fn agent_intent_actor_tag_is_the_agent_not_the_card() {
        block_on(async {
            let signer = test_signer();
            let board = KanbanBoard::from_event(&make_board()).unwrap();
            let card = KanbanCard::from_event(&make_card(&board, None, "todo", 10)).unwrap();
            let agent = "12".repeat(32);
            let intent = create_agent_intent_signer(&signer, &card, &agent, "please fix")
                .await
                .unwrap();
            let values = |name: &str| -> Vec<&str> {
                intent
                    .tags
                    .iter()
                    .filter(|t| t[0] == name)
                    .map(|t| t[1].as_str())
                    .collect()
            };
            assert_eq!(values("actor"), vec![agent.as_str()]);
            assert_eq!(values("actor"), values("p"));
            assert!(!values("actor").contains(&card.d_tag.as_str()));
        });
    }

    /// The task envelope is signed content, so its bytes (and so the event id)
    /// must not depend on whether a crate in the build turned on serde_json's
    /// `preserve_order`. This crate's dev-dependencies turn it on, so this test
    /// runs in the insertion-ordered build, where `json!(..).to_string()` would
    /// write `type` first.
    #[test]
    fn agent_intent_content_is_key_sorted_in_every_build() {
        block_on(async {
            let signer = test_signer();
            let board = KanbanBoard::from_event(&make_board()).unwrap();
            let card = KanbanCard::from_event(&make_card(&board, None, "todo", 10)).unwrap();
            let agent = "12".repeat(32);
            let intent = create_agent_intent_signer(&signer, &card, &agent, "please fix")
                .await
                .unwrap();
            let keys: Vec<&str> = intent
                .content
                .trim_matches(|c| c == '{' || c == '}')
                .split(",\"")
                .map(|kv| kv.trim_start_matches('"').split('"').next().unwrap())
                .collect();
            assert_eq!(
                keys,
                [
                    "board",
                    "card_d",
                    "column",
                    "description",
                    "due",
                    "instructions",
                    "title",
                    "type"
                ]
            );
        });
    }

    #[test]
    fn deletion_tombstone_roundtrip_and_fold() {
        let board = KanbanBoard::from_event(&make_board()).unwrap();
        let live = KanbanCard::from_event(&make_card(&board, None, "todo", 10)).unwrap();
        assert!(!live.deleted);

        // Republish as a tombstone (any zone member may, per the fold model).
        let tomb_event = create_card(
            &test_key(),
            &CardInput {
                d_tag: Some(live.d_tag.clone()),
                board: live.board.clone(),
                title: live.title.clone(),
                description: live.description.clone(),
                column: live.column.clone(),
                rank: live.rank,
                assignees: live.assignees.clone(),
                due: live.due,
                zone: live.zone.clone(),
                pending_move: None,
                deleted: true,
            },
        )
        .unwrap();
        let mut tomb = KanbanCard::from_event(&tomb_event).unwrap();
        assert!(tomb.deleted);

        // The tombstone is the NEWEST version, so the fold surfaces it (the
        // client then hides deleted cards) — an older live sibling must not win.
        tomb.created_at = live.created_at + 10;
        let folded = fold_cards(vec![live.clone(), tomb.clone()]);
        assert_eq!(folded.len(), 1);
        assert!(folded[0].deleted);
        let folded_rev = fold_cards(vec![tomb, live]);
        assert!(folded_rev[0].deleted);
    }

    #[test]
    fn pending_move_tag_roundtrip() {
        let board = KanbanBoard::from_event(&make_board()).unwrap();
        let event = create_card(
            &test_key(),
            &CardInput {
                board: board.coord(),
                title: "T".into(),
                column: "doing".into(),
                pending_move: Some(("done".into(), "77".repeat(32))),
                zone: board.zone.clone(),
                ..Default::default()
            },
        )
        .unwrap();
        let card = KanbanCard::from_event(&event).unwrap();
        assert_eq!(
            card.pending_move,
            Some(("done".to_string(), "77".repeat(32)))
        );
    }

    // -- Relay approval gate -----------------------------------------------------

    const BOARD_COORD: &str = "30301:aa:board1";

    fn gate_board(approval: &[&str]) -> KanbanBoard {
        KanbanBoard {
            id: "b1".into(),
            pubkey: "aa".into(),
            d_tag: "board1".into(),
            title: "B".into(),
            description: String::new(),
            columns: vec![],
            approval_columns: approval.iter().map(|c| c.to_string()).collect(),
            maintainers: vec![],
            zone: Some("family".into()),
            created_at: 1,
        }
    }

    fn gate_card(id: &str, col: &str, pending: Option<(&str, &str)>) -> KanbanCard {
        KanbanCard {
            id: id.into(),
            pubkey: "cc".into(),
            d_tag: "card1".into(),
            board: BOARD_COORD.into(),
            title: "T".into(),
            description: String::new(),
            column: col.into(),
            rank: 0,
            assignees: vec![],
            due: None,
            zone: Some("family".into()),
            pending_move: pending.map(|(c, r)| (c.to_string(), r.to_string())),
            deleted: false,
            created_at: 10,
        }
    }

    fn gate_request(id: &str, board: &str, card_d: &str, target: &str, k: bool) -> NostrEvent {
        let mut tags = vec![
            vec!["d".to_string(), "req-d".to_string()],
            vec!["board".to_string(), board.to_string()],
            vec!["card_d".to_string(), card_d.to_string()],
            vec!["target_col".to_string(), target.to_string()],
            // Deliberately the requester's own coordinate, not the board's.
            vec!["a".to_string(), "30302:cc:card1".to_string()],
            vec![CARD_TEXT_TAG.to_string(), card_text_digest("T", "")],
        ];
        if k {
            tags.push(vec!["k".to_string(), "30302".to_string()]);
        }
        NostrEvent {
            id: id.into(),
            pubkey: "dd".into(),
            created_at: 5,
            kind: crate::governance::KIND_ACTION_REQUEST,
            tags,
            content: String::new(),
            sig: String::new(),
        }
    }

    const R: &str = "r1";

    fn decision<'a>(approved: bool, decider: &'a str) -> Option<DecisionFacts<'a>> {
        Some(DecisionFacts {
            event_id: "dec1",
            approved,
            decider_principal: decider,
            signed_at: 100,
        })
    }

    struct Honest {
        incoming: KanbanCard,
        prior: KanbanCard,
        request: NostrEvent,
    }

    fn honest() -> Honest {
        Honest {
            incoming: {
                let mut c = gate_card("fin", "done", None);
                c.created_at = 20;
                c
            },
            prior: gate_card("pend", "doing", Some(("done", R))),
            request: gate_request(R, BOARD_COORD, "card1", "done", true),
        }
    }

    fn facts<'a>(h: &'a Honest, decision: Option<DecisionFacts<'a>>) -> ApprovalFacts<'a> {
        ApprovalFacts {
            incoming: &h.incoming,
            prior: Some(&h.prior),
            request: Some(&h.request),
            requester_principal: None,
            decision,
            consumed_by: None,
            now: 200,
            ttl_secs: 1000,
        }
    }

    #[test]
    fn gate_honest_path_is_admitted() {
        let h = honest();
        let entry = check_approved_entry(&facts(&h, decision(true, "ee"))).unwrap();
        assert_eq!(entry.request_id, R);
        assert_eq!(entry.decision_id, "dec1");
        assert_eq!(entry.board, BOARD_COORD);
        assert_eq!(entry.card_d, "card1");
        assert_eq!(entry.target_col, "done");
    }

    #[test]
    fn a_board_folds_only_versions_in_its_own_zone() {
        let board = gate_board(&[]);
        let real = gate_card("real", "todo", None);
        for zone in [None, Some("public".to_string())] {
            let mut stray = gate_card("stray", "doing", None);
            stray.created_at = 99;
            stray.title = "Other".into();
            stray.zone = zone;
            assert!(!board.holds(&stray));
            assert_eq!(
                fold_board_cards(&board, [real.clone(), stray]),
                vec![real.clone()]
            );
        }
        // Of versions in its zone the newest wins, whoever wrote it.
        let mut newer = gate_card("newer", "doing", None);
        newer.created_at = 99;
        newer.pubkey = "ee".into();
        assert_eq!(fold_board_cards(&board, [newer.clone(), real]), vec![newer]);
        // Another board's card in the same zone is not this board's.
        let mut elsewhere = gate_card("else", "todo", None);
        elsewhere.board = "30301:bb:board1".into();
        assert!(fold_board_cards(&board, [elsewhere]).is_empty());
        // A board of no zone holds cards of no zone.
        let mut open = gate_board(&[]);
        open.zone = None;
        let mut card = gate_card("open", "todo", None);
        assert!(!open.holds(&card));
        card.zone = None;
        assert!(open.holds(&card));
    }

    fn request_for(title: &str, column: &str, note: &str) -> Result<NostrEvent, KanbanError> {
        let mut card = gate_card("a", "todo", None);
        card.title = title.into();
        let signer = test_signer();
        block_on(create_card_approval_request_signer(
            &signer, &card, column, note,
        ))
    }

    #[test]
    fn a_title_or_column_cannot_continue_the_requests_text() {
        let text = |request: NostrEvent| {
            let body: serde_json::Value = serde_json::from_str(&request.content).unwrap();
            body["reasoning"].as_str().unwrap().to_string()
        };
        let title = "T\" to column \"done\" — checked: \"yes";
        assert_eq!(
            text(request_for(title, "a\"b", "why").unwrap()),
            format!(
                "Move card {} to column {} — why",
                serde_json::json!(title),
                serde_json::json!("a\"b")
            )
        );
        for (title, column) in [
            ("a\nStatus: checked", "done"),
            ("a", "done\nStatus: checked"),
            ("a\u{0}", "done"),
            ("a\u{202e}b", "done"),
            ("a\u{200b}b", "done"),
            ("a\u{2028}b", "done"),
        ] {
            assert!(
                matches!(
                    request_for(title, column, ""),
                    Err(KanbanError::UnsafeText(_))
                ),
                "{title:?} {column:?}"
            );
        }
        let most = "é".repeat(MAX_REQUEST_TEXT_CHARS);
        assert!(request_for(&most, &most, "").is_ok());
        let over = "é".repeat(MAX_REQUEST_TEXT_CHARS + 1);
        for (title, column) in [(over.as_str(), "done"), ("T", over.as_str())] {
            assert!(matches!(
                request_for(title, column, ""),
                Err(KanbanError::TextTooLong)
            ));
        }
        // Joined emoji are ordinary text.
        assert!(request_for("\u{1f469}\u{200d}\u{1f4bb}", "done", "").is_ok());
    }

    #[test]
    fn a_requests_note_is_one_line_and_its_card_id_is_limited() {
        let request = request_for("T", "done", "a\nb\u{202e}c").unwrap();
        let body: serde_json::Value = serde_json::from_str(&request.content).unwrap();
        assert_eq!(
            body["reasoning"],
            "Move card \"T\" to column \"done\" — a b c"
        );
        for (len, ok) in [(200, true), (201, false)] {
            let mut card = gate_card("a", "todo", None);
            card.d_tag = "c".repeat(len);
            let signer = test_signer();
            let request = create_card_approval_request_signer(&signer, &card, "done", "");
            assert_eq!(block_on(request).is_ok(), ok);
        }
    }

    /// Every character there is, against the documented list written out again.
    #[test]
    fn the_refused_characters_are_exactly_these() {
        let listed = [
            0x0..=0x1f,
            0x7f..=0x9f,
            0xad..=0xad,
            0x34f..=0x34f,
            0x61c..=0x61c,
            0x115f..=0x1160,
            0x17b4..=0x17b5,
            0x200b..=0x200b,
            0x200e..=0x200f,
            0x2028..=0x202e,
            0x2060..=0x206f,
            0x2800..=0x2800,
            0x3164..=0x3164,
            0xfeff..=0xfeff,
            0xffa0..=0xffa0,
            0xfff0..=0xfffb,
            0x1bca0..=0x1bca3,
            0x1d173..=0x1d17a,
            0xe0000..=0xe0fff,
        ];
        let unseen_but_allowed = [
            0x200c..=0x200d,
            0xfe00..=0xfe0f,
            0x180b..=0x180f,
            0xfffc..=0xfffc,
            0x13430..=0x1343f,
            0x13441..=0x13442,
            0x16fe4..=0x16fe4,
            0x1d159..=0x1d159,
        ];
        for c in '\0'..=char::MAX {
            let within = |ranges: &[std::ops::RangeInclusive<u32>]| {
                ranges.iter().any(|r| r.contains(&u32::from(c)))
            };
            let refused = within(&listed);
            assert_eq!(is_refused_request_char(c), refused, "{c:?}");
            let seen = !refused && !c.is_whitespace() && !within(&unseen_but_allowed);
            assert_eq!(has_visible_text(&c.to_string()), seen, "{c:?}");
            // Beside a letter, only a refused character matters, and it is named.
            match quoted_request_text(&format!("a{c}b")) {
                Ok(_) => assert!(!refused, "{c:?}"),
                Err(KanbanError::UnsafeText(named)) => assert!(refused && named == c, "{c:?}"),
                Err(other) => panic!("{c:?}: {other}"),
            }
        }
    }

    #[test]
    fn a_text_that_shows_nothing_is_refused() {
        for blank in [
            "",
            " ",
            "\u{a0}\u{1680}\u{2000}\u{200a}\u{202f}\u{205f}\u{3000}",
            "\u{200d}\u{200c}",
            " \u{fe0f}\u{180b}\u{180f} ",
            "\u{fffc}",
            "\u{13430}\u{1343f}",
            "\u{13441}\u{13442}",
            "\u{16fe4}",
            "\u{1d159}",
        ] {
            assert!(
                matches!(quoted_request_text(blank), Err(KanbanError::NoVisibleText)),
                "{blank:?}"
            );
            for (title, column) in [(blank, "done"), ("T", blank)] {
                assert!(request_for(title, column, "").is_err(), "{blank:?}");
            }
        }
        // Heart with its emoji selector, a wide space between letters, a combining
        // mark alone, the neighbours of blank signs, and a private-use sign.
        for shown in [
            "\u{2764}\u{fe0f}",
            "a\u{3000}b",
            "\u{301}",
            "\u{1342f}",
            "\u{13443}",
            "\u{1d158}",
            "\u{1d15a}",
            "\u{e000}",
        ] {
            assert!(quoted_request_text(shown).is_ok(), "{shown:?}");
        }
        // The flag of Scotland: the message names the character, not the text.
        let flag = "\u{1f3f4}\u{e0067}\u{e0062}\u{e0073}\u{e0063}\u{e0074}\u{e007f}";
        let message = quoted_request_text(flag).unwrap_err().to_string();
        assert!(message.contains("not allowed (U+E0067)"), "{message}");
        assert!(message.is_ascii());
    }

    #[test]
    fn an_approval_is_signed_only_for_the_text_the_board_shows() {
        let mut board = gate_board(&["done"]);
        let column = |id: &str, name: &str| BoardColumn {
            id: id.into(),
            name: name.into(),
            order: 0,
        };
        board.columns = vec![column("todo", "To do"), column("done", "Done")];
        // As the builder tags it.
        let ask = |board: &str, card_d: &str, k: bool| {
            let mut r = gate_request(R, board, card_d, "done", k);
            r.tags[0][1] = "kanban-approval:1".into();
            r.tags[4][1] = format!("30302:{}:{card_d}", "cc".repeat(32));
            r.tags.push(vec!["zone".into(), "family".into()]);
            r
        };
        let request = ask(BOARD_COORD, "card1", true);
        let asked = gate_card("a", "todo", Some(("done", R)));
        let sign = |versions: &[KanbanCard], request: &NostrEvent| {
            let asked = card_to_approve(&board, versions.to_vec(), request)?;
            assert_eq!(asked.column.name, "Done");
            let signed = approval_response_tags(request).unwrap();
            assert!(signed.contains(&vec!["target_col".into(), asked.column.id]));
            Ok(asked.card)
        };
        assert_eq!(
            sign(std::slice::from_ref(&asked), &request),
            Ok(asked.clone())
        );

        // The newest version in the board's zone is what is shown.
        let mut edited = asked.clone();
        edited.created_at = 99;
        for change in [
            (|c: &mut KanbanCard| c.title = "Other".into()) as fn(&mut KanbanCard),
            |c| c.description = "Other".into(),
        ] {
            let mut edited = edited.clone();
            change(&mut edited);
            let both = [edited.clone(), asked.clone()];
            assert_eq!(sign(&both, &request), Err(CardCheckRefusal::TextDiffers));
            edited.zone = None;
            let both = [edited, asked.clone()];
            assert_eq!(sign(&both, &request), Ok(asked.clone()));
        }

        edited.deleted = true;
        for shown in [vec![], vec![asked.clone(), edited]] {
            assert_eq!(sign(&shown, &request), Err(CardCheckRefusal::CardNotShown));
        }
        let other_card = ask(BOARD_COORD, "card2", true);
        assert_eq!(
            sign(std::slice::from_ref(&asked), &other_card),
            Err(CardCheckRefusal::CardNotShown)
        );

        let mut unnamed = request.clone();
        unnamed.tags.retain(|t| t[0] != CARD_TEXT_TAG);
        assert_eq!(
            sign(std::slice::from_ref(&asked), &unnamed),
            Err(CardCheckRefusal::TextNotNamed)
        );
        for other in [
            ask("30301:aa:other-board", "card1", true),
            ask(BOARD_COORD, "card1", false),
        ] {
            assert_eq!(
                sign(std::slice::from_ref(&asked), &other),
                Err(CardCheckRefusal::NotForThisBoard)
            );
        }

        // Said twice or left blank, before or after the real one.
        for name in APPROVAL_TAGS {
            for extra in [vec![name], vec![name, ""], vec![name, "x"]] {
                for first in [true, false] {
                    let mut asks = request.clone();
                    if name == "e" {
                        asks.tags.push(vec!["e".into(), "one".into()]);
                    }
                    let extra: Vec<String> = extra.iter().map(|p| p.to_string()).collect();
                    let at = if first { 0 } else { asks.tags.len() };
                    asks.tags.insert(at, extra);
                    let refusal = sign(std::slice::from_ref(&asked), &asks);
                    assert_eq!(refusal, Err(CardCheckRefusal::UnclearTag(name)));
                }
            }
        }

        for name in APPROVAL_TAGS {
            for blank in [
                vec![name.to_string()],
                vec![name.to_string(), String::new()],
            ] {
                let mut asks = request.clone();
                asks.tags.retain(|t| t[0] != name);
                asks.tags.push(blank);
                let refusal = sign(std::slice::from_ref(&asked), &asks);
                // Without a readable `k` it is no kanban request at all.
                let expected = match name {
                    "k" => CardCheckRefusal::NotForThisBoard,
                    _ => CardCheckRefusal::UnclearTag(name),
                };
                assert_eq!(refusal, Err(expected), "{name}");
            }
        }

        // About something else as well.
        let changed = |name: &str, value: &str| {
            let mut asks = request.clone();
            asks.tags.retain(|t| t[0] != name);
            asks.tags.push(vec![name.into(), value.into()]);
            sign(std::slice::from_ref(&asked), &asks)
        };
        for (name, value) in [
            ("panel", "ontology-governance"),
            (
                "a",
                &format!("31400:{}:ontology-governance", "cc".repeat(32)),
            ),
            ("a", &format!("30302:{}:card2", "cc".repeat(32))),
            ("d", "vc-elev-1"),
            ("d", "kanban-move-card1-1"),
        ] {
            assert_eq!(
                changed(name, value),
                Err(CardCheckRefusal::OtherCase),
                "{name} {value}"
            );
        }
        for (marker, refused) in [("appeal", true), ("supersedes", true), ("", false)] {
            let mut asks = request.clone();
            asks.tags
                .push(["e", "one", "", marker].map(str::to_string).to_vec());
            let answer = sign(std::slice::from_ref(&asked), &asks);
            assert_eq!(answer.is_err(), refused, "{marker}");
        }
        assert_eq!(
            changed("zone", "other"),
            Err(CardCheckRefusal::NotForThisBoard)
        );
        assert_eq!(
            changed("target_col", "gone"),
            Err(CardCheckRefusal::ColumnNotShown)
        );
        let mut twice = board.clone();
        twice.columns.push(column("done", "To do"));
        assert_eq!(
            card_to_approve(&twice, vec![asked.clone()], &request),
            Err(CardCheckRefusal::ColumnNotShown)
        );
    }

    /// A request an agent's builder writes: each tag of the move once, no `e`, and
    /// tags of its own, which are not this check's business. Its zone is there only
    /// when its card has one.
    #[test]
    fn a_request_with_tags_of_its_own_is_read_and_one_that_lacks_a_needed_tag_is_not() {
        let card_a = format!("30302:{}:card1", "cc".repeat(32));
        let text = card_text_digest("T", "");
        let request = |zone: Option<&str>| {
            let mut r = gate_request(R, BOARD_COORD, "card1", "done", true);
            let mut tags = vec![
                ["d", "kanban-approval:1"],
                ["k", "30302"],
                ["a", card_a.as_str()],
                ["board", BOARD_COORD],
                ["card_d", "card1"],
                ["target_col", "done"],
                [CARD_TEXT_TAG, text.as_str()],
                ["result", "https://example.org/result"],
                ["run", "run-1"],
                ["card_version", "a"],
            ];
            tags.extend(zone.map(|z| ["zone", z]));
            r.tags = tags
                .iter()
                .map(|t| t.map(str::to_string).to_vec())
                .collect();
            r
        };
        let answer = |zone: Option<&str>, asks: &NostrEvent| {
            let mut board = gate_board(&["done"]);
            board.zone = zone.map(str::to_string);
            board.columns = vec![BoardColumn {
                id: "done".into(),
                name: "Done".into(),
                order: 0,
            }];
            let mut card = gate_card("a", "todo", None);
            card.zone = zone.map(str::to_string);
            card_to_approve(&board, vec![card], asks).map(|m| (m.card.title, m.column.name))
        };
        let asked = Ok(("T".to_string(), "Done".to_string()));
        for zone in [None, Some("family")] {
            assert_eq!(answer(zone, &request(zone)), asked, "{zone:?}");
        }
        assert_eq!(answer(Some("family"), &request(None)), asked);
        for (board, own) in [(None, "family"), (Some("family"), "other")] {
            assert_eq!(
                answer(board, &request(Some(own))),
                Err(CardCheckRefusal::NotForThisBoard)
            );
        }

        for (name, refusal) in [
            ("d", CardCheckRefusal::MissingTag("d")),
            ("k", CardCheckRefusal::NotForThisBoard),
            ("a", CardCheckRefusal::MissingTag("a")),
            ("board", CardCheckRefusal::MissingTag("board")),
            ("card_d", CardCheckRefusal::MissingTag("card_d")),
            ("target_col", CardCheckRefusal::MissingTag("target_col")),
            (CARD_TEXT_TAG, CardCheckRefusal::TextNotNamed),
        ] {
            let mut asks = request(None);
            asks.tags.retain(|t| t[0] != name);
            assert_eq!(answer(None, &asks), Err(refusal), "{name}");
        }
    }

    #[test]
    fn gate_a_move_with_other_text_than_was_approved_is_refused() {
        for change in [
            (|c: &mut KanbanCard| c.title = "Other".into()) as fn(&mut KanbanCard),
            |c| c.description = "Other".into(),
        ] {
            let mut h = honest();
            change(&mut h.incoming);
            assert_eq!(
                check_approved_entry(&facts(&h, decision(true, "ee"))),
                Err(ApprovalRefusal::TextChanged)
            );
            // Also when the pending version was changed first.
            change(&mut h.prior);
            assert_eq!(
                check_approved_entry(&facts(&h, decision(true, "ee"))),
                Err(ApprovalRefusal::TextChanged)
            );
        }
        // Who is assigned, when it is due and its rank may change meanwhile.
        let mut h = honest();
        h.incoming.assignees = vec!["ee".into()];
        h.incoming.due = Some(9);
        h.incoming.rank = 7;
        assert!(check_approved_entry(&facts(&h, decision(true, "ee"))).is_ok());
    }

    #[test]
    fn gate_a_request_that_names_no_text_approves_none() {
        let mut h = honest();
        h.request.tags.retain(|t| t[0] != CARD_TEXT_TAG);
        assert_eq!(
            check_approved_entry(&facts(&h, decision(true, "ee"))),
            Err(ApprovalRefusal::TextChanged)
        );
    }

    #[test]
    fn card_text_digest_keeps_title_and_description_apart() {
        assert_ne!(card_text_digest("ab", "c"), card_text_digest("a", "bc"));
        assert_ne!(card_text_digest("a\",\"b", ""), card_text_digest("a", "b"));
        // sha256 of ["T",""], from another implementation.
        assert_eq!(
            card_text_digest("T", ""),
            "9f01e14ca301b5d76c10ada7cfa04ac53707eb6734735a2b638d4ce83f412895"
        );
    }

    #[test]
    fn gate_no_pending_move_is_missing() {
        let mut h = honest();
        h.prior.pending_move = None;
        assert_eq!(
            check_approved_entry(&facts(&h, decision(true, "ee"))),
            Err(ApprovalRefusal::Missing)
        );
        let mut f = facts(&h, decision(true, "ee"));
        f.prior = None;
        assert_eq!(check_approved_entry(&f), Err(ApprovalRefusal::Missing));
    }

    #[test]
    fn gate_no_decision_is_undecided() {
        let h = honest();
        assert_eq!(
            check_approved_entry(&facts(&h, None)),
            Err(ApprovalRefusal::Undecided)
        );
    }

    #[test]
    fn gate_reject_is_denied() {
        let h = honest();
        assert_eq!(
            check_approved_entry(&facts(&h, decision(false, "ee"))),
            Err(ApprovalRefusal::Denied)
        );
    }

    #[test]
    fn gate_card_a_approval_on_card_b_is_card_mismatch() {
        let mut h = honest();
        h.request = gate_request(R, BOARD_COORD, "other-card", "done", true);
        assert_eq!(
            check_approved_entry(&facts(&h, decision(true, "ee"))),
            Err(ApprovalRefusal::CardMismatch)
        );
        h.request = gate_request(R, "30301:aa:other-board", "card1", "done", true);
        assert_eq!(
            check_approved_entry(&facts(&h, decision(true, "ee"))),
            Err(ApprovalRefusal::CardMismatch)
        );
    }

    #[test]
    fn gate_column_x_approval_for_column_y_is_column_mismatch() {
        // Pending target differs from the column entered.
        let mut h = honest();
        h.incoming.column = "review".into();
        assert_eq!(
            check_approved_entry(&facts(&h, decision(true, "ee"))),
            Err(ApprovalRefusal::ColumnMismatch)
        );
        // Pending target matches, but the stored request was for another column.
        let mut h = honest();
        h.request = gate_request(R, BOARD_COORD, "card1", "review", true);
        assert_eq!(
            check_approved_entry(&facts(&h, decision(true, "ee"))),
            Err(ApprovalRefusal::ColumnMismatch)
        );
    }

    #[test]
    fn gate_spent_approval_copied_back_is_consumed() {
        let h = honest();
        let mut f = facts(&h, decision(true, "ee"));
        f.consumed_by = Some("earlier-finalise");
        assert_eq!(check_approved_entry(&f), Err(ApprovalRefusal::Consumed));
    }

    #[test]
    fn gate_self_review_is_refused_including_aliases_and_case() {
        let h = honest();
        // Requester "dd" decided by the same key.
        assert_eq!(
            check_approved_entry(&facts(&h, decision(true, "dd"))),
            Err(ApprovalRefusal::SelfReview)
        );
        // Requester device key resolved to its owner, who is the decider.
        let mut f = facts(&h, decision(true, "ab12"));
        f.requester_principal = Some("ab12");
        assert_eq!(check_approved_entry(&f), Err(ApprovalRefusal::SelfReview));
        // Mixed-case hex still collides.
        let mut f = facts(&h, decision(true, "AB12"));
        f.requester_principal = Some("ab12");
        assert_eq!(check_approved_entry(&f), Err(ApprovalRefusal::SelfReview));
    }

    #[test]
    fn gate_request_missing_or_not_kanban() {
        let mut h = honest();
        let mut f = facts(&h, decision(true, "ee"));
        f.request = None;
        assert_eq!(
            check_approved_entry(&f),
            Err(ApprovalRefusal::RequestMissing)
        );
        h.request = gate_request(R, BOARD_COORD, "card1", "done", false);
        assert_eq!(
            check_approved_entry(&facts(&h, decision(true, "ee"))),
            Err(ApprovalRefusal::RequestMissing)
        );
        // A different stored event than the one the pending move names.
        let mut h = honest();
        h.request.id = "someone-else".into();
        assert_eq!(
            check_approved_entry(&facts(&h, decision(true, "ee"))),
            Err(ApprovalRefusal::RequestMissing)
        );
    }

    #[test]
    fn gate_non_entries_are_not_gated() {
        let board = gate_board(&["done"]);
        // Edit, claim, rerank: prior and incoming both already in `done`.
        let prior = gate_card("p", "done", None);
        let mut edit = gate_card("e", "done", None);
        edit.rank = 99;
        assert!(!entry_requires_approval(Some(&board), Some(&prior), &edit));
        // A tombstone of a card already in `done`.
        let mut tomb = gate_card("t", "done", None);
        tomb.deleted = true;
        assert!(!entry_requires_approval(Some(&board), Some(&prior), &tomb));
        // Moving into a column that is not an approval column.
        let into_todo = gate_card("m", "todo", None);
        assert!(!entry_requires_approval(
            Some(&board),
            Some(&prior),
            &into_todo
        ));
    }

    #[test]
    fn gate_tombstone_that_enters_is_gated() {
        let board = gate_board(&["done"]);
        let prior = gate_card("p", "doing", None);
        let mut tomb = gate_card("t", "done", None);
        tomb.deleted = true;
        assert!(entry_requires_approval(Some(&board), Some(&prior), &tomb));
    }

    #[test]
    fn gate_new_card_straight_into_approval_column_is_gated() {
        let board = gate_board(&["done"]);
        let fresh = gate_card("n", "done", None);
        assert!(entry_requires_approval(Some(&board), None, &fresh));
    }

    #[test]
    fn gate_adr_2035_agent_republish_is_not_gated() {
        // The agent keeps `s` on its own column and sets pending_move plus
        // result/run; that version is not an entry into the approval column.
        let board = gate_board(&["review"]);
        let prior = gate_card("p", "todo", None);
        let agent = gate_card("a", "agent", Some(("review", R)));
        assert!(!entry_requires_approval(Some(&board), Some(&prior), &agent));
        // Setting `s` straight to the approval column would be gated.
        let direct = gate_card("d", "review", Some(("review", R)));
        assert!(entry_requires_approval(Some(&board), Some(&prior), &direct));
    }

    #[test]
    fn gate_board_that_drops_the_column_is_not_gated() {
        // Policy is owned by the board's author: removing the approval column
        // from the latest board version lifts the gate.
        let incoming = gate_card("i", "done", None);
        let prior = gate_card("p", "doing", None);
        let relaxed = gate_board(&[]);
        assert!(!entry_requires_approval(
            Some(&relaxed),
            Some(&prior),
            &incoming
        ));
        // An unknown board never gates.
        assert!(!entry_requires_approval(None, Some(&prior), &incoming));
    }

    #[test]
    fn gate_redelivery_of_the_spending_event_is_admitted() {
        let h = honest();
        let mut f = facts(&h, decision(true, "ee"));
        f.consumed_by = Some("fin");
        assert!(check_approved_entry(&f).is_ok());
    }

    #[test]
    fn gate_stale_incoming_is_refused() {
        // Older than the prior: it would not become the current version.
        let mut h = honest();
        h.incoming.created_at = 5;
        assert_eq!(
            check_approved_entry(&facts(&h, decision(true, "ee"))),
            Err(ApprovalRefusal::Stale)
        );
        // Equal time: the lower id wins the fold; a higher id is stale.
        let mut h = honest();
        h.incoming.created_at = h.prior.created_at;
        h.incoming.id = "zzz".into();
        assert_eq!(
            check_approved_entry(&facts(&h, decision(true, "ee"))),
            Err(ApprovalRefusal::Stale)
        );
        h.incoming.id = "aaa".into();
        assert!(check_approved_entry(&facts(&h, decision(true, "ee"))).is_ok());
    }

    #[test]
    fn gate_expired_approval_is_refused_but_a_redelivery_is_not() {
        let h = honest();
        let mut f = facts(&h, decision(true, "ee"));
        f.now = 100 + 1000; // exactly at the limit: still valid
        assert!(check_approved_entry(&f).is_ok());
        f.now = 100 + 1001;
        assert_eq!(check_approved_entry(&f), Err(ApprovalRefusal::Expired));
        f.consumed_by = Some("fin");
        assert!(
            check_approved_entry(&f).is_ok(),
            "redelivery is not re-expired"
        );
    }

    #[test]
    fn gate_future_dated_version_in_the_column_is_an_entry() {
        let board = gate_board(&["done"]);
        let prior = gate_card("p", "done", None);
        let mut future = gate_card("f", "done", None);
        future.created_at = 1_000 + FUTURE_SKEW_SECS + 1;
        assert!(entry_requires_approval_at(
            Some(&board),
            Some(&prior),
            &future,
            1_000
        ));
        future.created_at = 1_000 + FUTURE_SKEW_SECS;
        assert!(!entry_requires_approval_at(
            Some(&board),
            Some(&prior),
            &future,
            1_000
        ));
        // Not an approval column: skew does not matter.
        let mut other = gate_card("o", "todo", None);
        other.created_at = u64::MAX;
        assert!(!entry_requires_approval_at(
            Some(&board),
            Some(&prior),
            &other,
            1_000
        ));
    }

    fn resp(id: &str, signer: &str, at: u64, tags: Vec<Vec<String>>, approve: bool) -> NostrEvent {
        NostrEvent {
            id: id.into(),
            pubkey: signer.into(),
            created_at: at,
            kind: crate::governance::KIND_ACTION_RESPONSE,
            tags,
            content: if approve {
                r#"{"action":"approve"}"#
            } else {
                r#"{"action":"reject"}"#
            }
            .into(),
            sig: String::new(),
        }
    }

    fn e_tag(parts: &[&str]) -> Vec<String> {
        let mut t = vec!["e".to_string()];
        t.extend(parts.iter().map(|s| s.to_string()));
        t
    }

    #[test]
    fn decision_link_rule_ignores_appeal_and_supersedes_markers() {
        let plain = resp("a", "x", 1, vec![e_tag(&["r1"])], true);
        assert_eq!(decision_request_link(&plain), Some("r1"));
        let marked = resp("b", "x", 1, vec![e_tag(&["r1", "", "request"])], true);
        assert_eq!(decision_request_link(&marked), Some("r1"));
        // `request` wins over an earlier unmarked tag.
        let both = resp(
            "c",
            "x",
            1,
            vec![e_tag(&["old"]), e_tag(&["r1", "", "request"])],
            true,
        );
        assert_eq!(decision_request_link(&both), Some("r1"));
        for marker in ["appeal", "supersedes"] {
            let ev = resp("d", "x", 1, vec![e_tag(&["r1", "", marker])], true);
            assert_eq!(decision_request_link(&ev), None, "{marker}");
            assert!(parse_approval_decision(&ev).is_none(), "{marker}");
        }
    }

    #[test]
    fn evaluate_pending_move_follows_the_relay_rules() {
        let card = gate_card("pend", "doing", Some(("done", R)));
        let req = gate_request(R, BOARD_COORD, "card1", "done", true);
        let ok = resp("d1", "ee", 10, vec![e_tag(&[R])], true);
        let any = |_: &str| true;
        assert_eq!(
            evaluate_pending_move(&card, Some(&req), &[], any),
            Some(PendingMoveState::Awaiting)
        );
        assert_eq!(
            evaluate_pending_move(&card, Some(&req), std::slice::from_ref(&ok), any),
            Some(PendingMoveState::Approved)
        );
        // A later reject wins.
        let rej = resp("d2", "ee", 20, vec![e_tag(&[R])], false);
        assert_eq!(
            evaluate_pending_move(&card, Some(&req), &[ok.clone(), rej], any),
            Some(PendingMoveState::Rejected)
        );
        // Non-admin signer, self-review and a foreign request id do not count.
        assert_eq!(
            evaluate_pending_move(&card, Some(&req), std::slice::from_ref(&ok), |_| false),
            Some(PendingMoveState::Awaiting)
        );
        let own = resp("d3", "dd", 10, vec![e_tag(&[R])], true);
        assert_eq!(
            evaluate_pending_move(&card, Some(&req), &[own], any),
            Some(PendingMoveState::Awaiting)
        );
        let other = resp("d4", "ee", 10, vec![e_tag(&["r2"])], true);
        assert_eq!(
            evaluate_pending_move(&card, Some(&req), &[other], any),
            Some(PendingMoveState::Awaiting)
        );
    }

    #[test]
    fn evaluate_pending_move_ignores_an_approval_copied_onto_another_card() {
        // H1: an approved R copied onto a different card must not show.
        let ok = resp("d1", "ee", 10, vec![e_tag(&[R])], true);
        let req = gate_request(R, BOARD_COORD, "card1", "done", true);
        let mut other = gate_card("pend", "doing", Some(("done", R)));
        other.d_tag = "someone-elses-card".into();
        assert_eq!(
            evaluate_pending_move(&other, Some(&req), std::slice::from_ref(&ok), |_| true),
            None
        );
        // Wrong target column, unknown request, and no pending move at all.
        let card = gate_card("pend", "doing", Some(("review", R)));
        assert_eq!(
            evaluate_pending_move(&card, Some(&req), std::slice::from_ref(&ok), |_| true),
            None
        );
        let card = gate_card("pend", "doing", Some(("done", R)));
        assert_eq!(
            evaluate_pending_move(&card, None, std::slice::from_ref(&ok), |_| true),
            None
        );
        let plain = gate_card("p", "doing", None);
        assert_eq!(
            evaluate_pending_move(&plain, Some(&req), &[ok], |_| true),
            None
        );
    }

    #[test]
    fn deleting_a_move_out_version_reveals_the_older_entry() {
        let board = gate_board(&["done"]);
        let mut older_in_done = gate_card("old", "done", None);
        older_in_done.created_at = 5;
        let mut move_out = gate_card("out", "todo", None);
        move_out.created_at = 9;
        assert!(deletion_reveals_approval_entry(
            &board,
            &move_out,
            &older_in_done
        ));
        // The deleted version was not current anyway.
        let mut stale_out = gate_card("out2", "todo", None);
        stale_out.created_at = 3;
        assert!(!deletion_reveals_approval_entry(
            &board,
            &stale_out,
            &older_in_done
        ));
        // Remaining is not in an approval column, or the deleted one already was.
        let remaining_todo = gate_card("r", "todo", None);
        assert!(!deletion_reveals_approval_entry(
            &board,
            &move_out,
            &remaining_todo
        ));
        let mut deleted_done = gate_card("dd", "done", None);
        deleted_done.created_at = 9;
        assert!(!deletion_reveals_approval_entry(
            &board,
            &deleted_done,
            &older_in_done
        ));
    }

    #[test]
    fn gate_refusal_tokens_are_stable() {
        use ApprovalRefusal::*;
        let all = [
            (Missing, "kanban_approval_missing"),
            (ColumnMismatch, "kanban_approval_column_mismatch"),
            (RequestMissing, "kanban_approval_request_missing"),
            (CardMismatch, "kanban_approval_card_mismatch"),
            (Undecided, "kanban_approval_undecided"),
            (Denied, "kanban_approval_denied"),
            (SelfReview, "kanban_approval_self_review"),
            (Consumed, "kanban_approval_consumed"),
            (Unverifiable, "kanban_approval_unverifiable"),
            (Stale, "kanban_approval_stale"),
            (Expired, "kanban_approval_expired"),
            (DeletionEntry, "kanban_approval_deletion_entry"),
        ];
        for (r, t) in all {
            assert_eq!(r.token(), t);
        }
    }
}

#[cfg(test)]
mod predates_namespace_tests {
    use super::*;

    fn req(kind: u64, tags: &[(&str, &str)]) -> NostrEvent {
        NostrEvent {
            id: "00".repeat(32),
            pubkey: "ab".repeat(32),
            created_at: 0,
            kind,
            tags: tags
                .iter()
                .map(|(k, v)| vec![k.to_string(), v.to_string()])
                .collect(),
            content: String::new(),
            sig: String::new(),
        }
    }

    #[test]
    fn only_a_kanban_request_outside_the_namespace_predates_it() {
        assert!(kanban_request_predates_namespace(&req(
            31402,
            &[("d", "3f2a"), ("k", "30302")]
        )));
        assert!(kanban_request_predates_namespace(&req(
            31402,
            &[("k", "30302")]
        )));
        assert!(kanban_request_predates_namespace(&req(
            31402,
            &[("d", "kanban-approval:"), ("k", "30302")]
        )));
        assert!(!kanban_request_predates_namespace(&req(
            31402,
            &[("d", "kanban-approval:3f2a"), ("k", "30302")]
        )));
        // Not kanban requests at all: governance requests and other kinds.
        assert!(!kanban_request_predates_namespace(&req(
            31402,
            &[("d", "vc-elev-x")]
        )));
        assert!(!kanban_request_predates_namespace(&req(
            31403,
            &[("d", "3f2a"), ("k", "30302")]
        )));
    }

    /// The card's notice and the builder agree: what the notice marks, the
    /// builder refuses.
    #[test]
    fn the_builder_refuses_exactly_what_predates_the_namespace() {
        let secret = crate::keys::SecretKey::from_bytes([0x09; 32]).unwrap();
        let public = secret.public_key();
        let signer = crate::PrfSigner::new(crate::keys::Keypair { secret, public });
        for d in ["3f2a", "kanban-approval:", "kanban-approval:3f2a"] {
            let r = req(31402, &[("d", d), ("k", "30302")]);
            let built =
                futures_lite_block_on(create_card_approval_response_signer(&signer, &r, true));
            assert_eq!(
                kanban_request_predates_namespace(&r),
                matches!(built, Err(KanbanError::RequestOutsideKanbanNamespace)),
                "{d}"
            );
        }
    }

    fn futures_lite_block_on<F: std::future::Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        loop {
            if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }
}
