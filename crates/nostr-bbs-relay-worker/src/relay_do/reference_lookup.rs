//! Where the things a reaction, comment or report names are kept.
//!
//! A reference-kind event is readable when everything it names is, so the read
//! gate places each target from D1: the event, then what decides its readers (a
//! channel's zone, a card's board, the date an answer is about, the targets of a
//! comment). [`resolve`] is that rule, over a [`Stored`]: the relay itself, one
//! lookup at a time, for a write or a live event; or, for a REQ or COUNT, a
//! [`Shelf`] that loads what the whole answer needs together ([`load_page`]), a
//! statement for each kind of lookup at each step, [`MAX_PAGE_LOOKUPS`] at most.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};

use nostr_bbs_core::coordinate::{parse_coordinate, Coordinate};
use nostr_bbs_core::{
    is_kanban_kind, read_venue_tag, read_zone_tag, NostrEvent, KIND_REPORT_NIP56,
};
use wasm_bindgen::JsValue;

use super::calendar_projection::{is_projected_calendar_kind, project_tier, Projection};
use super::kanban_zone::{audience_from, quoted, KanbanStore, Readers, StoredBoard};
use super::nip42::{
    is_correspondence_kind, is_protected_read_kind, protected_read_permitted_with_keys, AuthMode,
};
use super::nip_handlers::{
    is_reference_kind, parse_trusted_sealers, reference_targets, scope_of_targets,
    stored_target_channel, RefScope, TargetLookupError, MAX_REFERENCE_TARGETS,
};
use super::read_cache::TtlCache;
use super::NostrRelayDO;
use crate::zone_config::{ChannelPin, ZoneConfig};
use crate::{auth, trust};

/// The most things one statement is asked for.
pub(crate) const BATCH_IDS: usize = 1000;

/// The most text one statement is given (D1 takes 2 MB).
const BATCH_BYTES: usize = 500_000;

/// The most statements one answer may run to place what its events name. They
/// go to what asks for least first ([`fair_order`]). What is not placed by then
/// is as if its lookup had failed: shown to its author only.
pub(crate) const MAX_PAGE_LOOKUPS: usize = 50;

/// How many of those are kept for the zones of channels.
const ZONE_LOOKUPS: usize = 10;

/// The stored events with the ids in `?1` (a JSON array): what
/// `TARGET_BY_ID_SQL` answers for each, as a [`TargetRow`]. `CROSS JOIN` fixes
/// the order, so the cost is one primary-key search per id whatever the
/// planner's statistics say.
pub(crate) const TARGETS_BY_IDS_SQL: &str =
    "SELECT e.id AS original, e.id AS id, e.pubkey AS pubkey, e.kind AS kind, e.tags AS tags \
     FROM json_each(?1) w CROSS JOIN events e WHERE e.id = w.value";

/// `SEALED_TARGET_SQL` for every original id in `?1` (a JSON array), with the
/// same shape and trusted-sealer rules (`?2`), as [`TargetRow`]s. At most `?3`
/// rows come back for each id: one more than `MAX_REFERENCE_TARGETS`, enough to
/// tell that there are too many. Its indexes are fixed as in `SEALED_TARGET_SQL`.
pub(crate) const SEALED_TARGETS_SQL: &str =
    "SELECT original, id, kind, tags FROM (\
     SELECT t.value AS original, s.id AS id, s.kind AS kind, s.tags AS tags, \
       ROW_NUMBER() OVER (PARTITION BY t.value ORDER BY s.id) AS nth \
     FROM json_each(?1) w \
       CROSS JOIN event_tags t INDEXED BY idx_event_tags_lookup \
       CROSS JOIN events s INDEXED BY sqlite_autoindex_events_1 \
     WHERE t.name = 'sealed' AND t.value = w.value AND s.id = t.event_id AND s.kind = 42 \
       AND EXISTS (SELECT 1 FROM json_each(s.tags) st \
                   WHERE json_extract(st.value, '$[0]') = 'sealed' \
                     AND json_extract(st.value, '$[1]') = t.value \
                     AND json_type(st.value, '$[2]') = 'text' \
                     AND json_extract(st.value, '$[2]') <> '' \
                     AND json_extract(st.value, '$[2]') NOT GLOB '*[^0-9]*') \
       AND EXISTS (SELECT 1 FROM event_tags z INDEXED BY idx_event_tags_event \
                   WHERE z.event_id = s.id AND z.name = 'zk') \
       AND (s.pubkey IN (SELECT pubkey FROM whitelist WHERE is_admin = 1) \
            OR s.pubkey IN (SELECT a.old_pubkey FROM pubkey_aliases a \
                            WHERE a.new_pubkey IN (SELECT pubkey FROM whitelist WHERE is_admin = 1)) \
            OR s.pubkey IN (SELECT value FROM json_each(?2)))\
     ) WHERE nth <= ?3";

/// The latest version stored at an address: `?1` its kind, `?2` its author,
/// `?3` its `d`.
pub(crate) const TARGET_BY_ADDRESS_SQL: &str =
    "SELECT id, pubkey, created_at, kind, tags, content, sig \
     FROM events INDEXED BY idx_events_replaceable \
     WHERE kind = ?1 AND pubkey = ?2 AND d_tag = ?3 ORDER BY created_at DESC, id LIMIT 1";

/// The same for a kind with one version for each author, whatever `d` it has.
pub(crate) const TARGET_BY_AUTHOR_SQL: &str =
    "SELECT id, pubkey, created_at, kind, tags, content, sig \
     FROM events INDEXED BY idx_events_replaceable \
     WHERE kind = ?1 AND pubkey = ?2 ORDER BY created_at DESC, id LIMIT 1";

/// [`TARGET_BY_ADDRESS_SQL`] for each `[kind, author, d]` in `?1`, as
/// [`TargetRow`]s that answer a position in it.
pub(crate) const TARGETS_BY_ADDRESS_SQL: &str =
    "SELECT CAST(w.key AS TEXT) AS original, e.id AS id, e.pubkey AS pubkey, e.kind AS kind, \
       e.tags AS tags \
     FROM json_each(?1) w CROSS JOIN events e \
     WHERE e.id = (SELECT v.id FROM events v INDEXED BY idx_events_replaceable \
                   WHERE v.kind = json_extract(w.value, '$[0]') \
                     AND v.pubkey = json_extract(w.value, '$[1]') \
                     AND v.d_tag = json_extract(w.value, '$[2]') \
                   ORDER BY v.created_at DESC, v.id LIMIT 1)";

/// The same for [`TARGET_BY_AUTHOR_SQL`] and each `[kind, author]`.
pub(crate) const TARGETS_BY_AUTHOR_SQL: &str =
    "SELECT CAST(w.key AS TEXT) AS original, e.id AS id, e.pubkey AS pubkey, e.kind AS kind, \
       e.tags AS tags \
     FROM json_each(?1) w CROSS JOIN events e \
     WHERE e.id = (SELECT v.id FROM events v INDEXED BY idx_events_replaceable \
                   WHERE v.kind = json_extract(w.value, '$[0]') \
                     AND v.pubkey = json_extract(w.value, '$[1]') \
                   ORDER BY v.created_at DESC, v.id LIMIT 1)";

/// The zones of the channels in `?1` that have one.
pub(crate) const CHANNEL_ZONES_SQL: &str = "SELECT z.channel_id AS channel, z.zone AS zone \
     FROM json_each(?1) w CROSS JOIN channel_zones z WHERE z.channel_id = w.value";

/// The address a target is, when it is one and not an event id.
pub(crate) fn address_of(target: &str) -> Option<Coordinate<'_>> {
    parse_coordinate(target).ok()
}

/// The statement that finds what is stored at an address, and whether it takes
/// the `d`. `None`: events of that kind have no address.
pub(crate) fn address_lookup(address: &Coordinate<'_>) -> Option<(&'static str, bool)> {
    match address.kind {
        30_000..=39_999 => Some((TARGET_BY_ADDRESS_SQL, true)),
        0 | 3 | 10_000..=19_999 if address.d.is_empty() => Some((TARGET_BY_AUTHOR_SQL, false)),
        _ => None,
    }
}

/// How a zone holds what a reference names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ZoneRule {
    /// A post, a board or a card: writing about it takes write access.
    Post,
    /// Something that quotes a card or board of the zone: read access.
    Quote,
    /// A calendar event, with its venue, or an answer to one: the event must be
    /// shown to the reader or writer in full, not as a busy time.
    Calendar(Option<String>),
}

/// A zone that something named by a reference is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RefZone {
    pub(crate) zone: String,
    pub(crate) rule: ZoneRule,
}

impl From<&str> for RefZone {
    fn from(zone: &str) -> Self {
        Self {
            zone: zone.into(),
            rule: ZoneRule::Post,
        }
    }
}

/// A private message, or a moderation event where those take a signed-in
/// reader: what `nip42` decides its readers by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Protected {
    kind: u64,
    author: String,
    recipients: Vec<String>,
}

impl Protected {
    /// `target`, when it is protected under `mode`.
    fn of(target: &NostrEvent, mode: AuthMode) -> Option<Self> {
        let open = !is_protected_read_kind(target.kind)
            || (!is_correspondence_kind(target.kind) && mode != AuthMode::Nip42);
        (!open).then(|| Self {
            kind: target.kind,
            author: target.pubkey.clone(),
            recipients: target
                .tags
                .iter()
                .filter(|t| t.len() >= 2 && t[0] == "p")
                .map(|t| t[1].clone())
                .collect(),
        })
    }
}

/// What limits who may read something a reference names, and so who may read or
/// write the reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Limit {
    Zone(RefZone),
    Protected(Protected),
}

/// Who asks to read or write a reference.
pub(crate) struct Person<'a> {
    pub(crate) pubkey: Option<&'a str>,
    /// The inbox keys that receive private messages for `pubkey`.
    pub(crate) inbox_keys: &'a [String],
    pub(crate) cohorts: &'a [String],
    pub(crate) is_admin: bool,
}

impl Limit {
    /// The zone, when it is one.
    pub(crate) fn zone(&self) -> Option<&str> {
        match self {
            Self::Zone(at) => Some(&at.zone),
            Self::Protected(_) => None,
        }
    }

    /// Whether `person` may see what is behind this limit, given what they may
    /// read of zones. An admin is no party to others' private messages.
    pub(crate) fn shown_to(&self, person: &Person<'_>, can_read: impl Fn(&str) -> bool) -> bool {
        match self {
            Self::Zone(RefZone { zone, rule }) => match rule {
                ZoneRule::Post | ZoneRule::Quote => can_read(zone),
                ZoneRule::Calendar(venue) => {
                    let venue = venue.as_deref();
                    project_tier(person.cohorts, zone, venue, false, person.is_admin)
                        == Projection::Full
                }
            },
            Self::Protected(p) => protected_read_permitted_with_keys(
                p.kind,
                &p.author,
                &p.recipients,
                person.pubkey,
                person.inbox_keys,
                AuthMode::Nip42,
            ),
        }
    }
}

impl From<RefZone> for Limit {
    fn from(zone: RefZone) -> Self {
        Self::Zone(zone)
    }
}

impl From<&str> for Limit {
    fn from(zone: &str) -> Self {
        RefZone::from(zone).into()
    }
}

/// Where something named by a reference is. What is in no place is open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Place {
    /// A channel, whose zone is looked up apart.
    Channel(String),
    /// A zone, or among those a protected event is for.
    Within(Limit),
    /// For its author and admins only: a card outside its board's zone, say. What
    /// is said of it is for whoever said it.
    Hidden,
}

impl Place {
    /// The channel, when it is one.
    pub(crate) fn into_channel(self) -> Option<String> {
        match self {
            Self::Channel(channel) => Some(channel),
            Self::Within(_) | Self::Hidden => None,
        }
    }
}

impl From<&str> for Place {
    fn from(channel: &str) -> Self {
        Self::Channel(channel.into())
    }
}

/// Whether who may read `target` depends on more than its channel: it is a
/// board or a card, quotes one, is in the calendar, or is a private message or
/// a moderation event.
pub(crate) fn has_own_places(target: &NostrEvent) -> bool {
    !is_reference_kind(target.kind)
        && (is_kanban_kind(target.kind)
            || is_projected_calendar_kind(target.kind)
            || is_protected_read_kind(target.kind)
            || quoted(target).is_some())
}

/// The places of a `target` beside its channel, from who may read it for its
/// board (`readers`) and, when it answers a calendar event, that event's zone and
/// venue (`answered`). `mode` says whether moderation events are protected. The
/// same rules as `authorize_event` reads the target by.
pub(crate) fn own_places(
    target: &NostrEvent,
    readers: Option<Readers>,
    answered: Option<(String, Option<String>)>,
    mode: AuthMode,
) -> Vec<Place> {
    let mut places = match readers {
        None | Some(Readers::Everyone) => Vec::new(),
        Some(Readers::AuthorOnly) => vec![Place::Hidden],
        Some(Readers::Zones(zones)) => zones
            .into_iter()
            .map(|zone| {
                let rule = if is_kanban_kind(target.kind) {
                    ZoneRule::Post
                } else {
                    ZoneRule::Quote
                };
                Place::Within(RefZone { zone, rule }.into())
            })
            .collect(),
    };
    let calendar = |zone: String, venue: Option<String>| {
        let rule = ZoneRule::Calendar(venue);
        Place::Within(RefZone { zone, rule }.into())
    };
    if target.kind == nostr_bbs_core::KIND_CALENDAR_RSVP {
        places.push(answered.map_or(Place::Hidden, |(zone, venue)| calendar(zone, venue)));
    } else if is_projected_calendar_kind(target.kind) {
        if let Some(zone) = read_zone_tag(target) {
            places.push(calendar(
                zone.to_string(),
                read_venue_tag(target).map(str::to_string),
            ));
        }
    }
    let protected = Protected::of(target, mode);
    places.extend(protected.map(|p| Place::Within(Limit::Protected(p))));
    places
}

/// What placement reads of a stored event.
#[derive(Debug, Clone, serde::Deserialize)]
pub(crate) struct TargetRow {
    /// The wanted id this row answers: its own, or the original it seals.
    pub(crate) original: String,
    pub(crate) id: String,
    /// Left out for envelopes: an encrypted post is placed by its tags.
    #[serde(default)]
    pub(crate) pubkey: String,
    pub(crate) kind: f64,
    pub(crate) tags: String,
}

impl TargetRow {
    /// The event as far as placement needs it (no text or signature);
    /// `None` when its tags are not the JSON the relay writes.
    fn into_target(self) -> Option<(String, NostrEvent)> {
        Some((
            self.original,
            NostrEvent {
                id: self.id,
                pubkey: self.pubkey,
                created_at: 0,
                kind: self.kind as u64,
                tags: serde_json::from_str(&self.tags).ok()?,
                content: String::new(),
                sig: String::new(),
            },
        ))
    }
}

/// Where the stored events behind one target id place it.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct TargetShape {
    /// Their own channels.
    pub(crate) channels: Vec<String>,
    /// The targets of those that are references themselves, whose channels
    /// count too. Empty for a direct target.
    pub(crate) next: Vec<String>,
}

/// Read the placement of one target from the events stored for it. `Err` when
/// it cannot be placed: a reference without a usable target list, several
/// envelopes that disagree on their channel, or a report. A report is for its
/// writer and the admins, so to name one is to name something unknown, whoever
/// does it.
pub(crate) fn target_shape(targets: &[NostrEvent]) -> Result<TargetShape, ()> {
    let mut shape = TargetShape::default();
    let mut direct: Vec<Option<String>> = Vec::new();
    for target in targets {
        if target.kind == KIND_REPORT_NIP56 {
            return Err(());
        }
        if is_reference_kind(target.kind) {
            let next = reference_targets(target);
            if next.is_empty() || next.len() > MAX_REFERENCE_TARGETS {
                return Err(());
            }
            for id in next {
                if !shape.next.contains(&id) {
                    shape.next.push(id);
                }
            }
        } else {
            direct.push(stored_target_channel(target));
        }
    }
    // Several envelopes for one original must agree on where it lives.
    if direct.windows(2).any(|w| w[0] != w[1]) {
        return Err(());
    }
    shape.channels = direct.into_iter().flatten().take(1).collect();
    Ok(shape)
}

/// The places a target's readers must be able to read, or why there are none:
/// it cannot be placed, or could not be looked up. The two are never mixed up:
/// only the second can be tried again.
pub(crate) type Placement = Result<Vec<Place>, TargetLookupError>;

/// What [`resolve`] found for one target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Resolution {
    /// Stored and placed by its own tags: these channels.
    Direct(Vec<String>),
    /// Named by address, or with places of its own, which can change: these.
    Changing(Vec<Place>),
    /// Nothing usable is stored for it.
    Missing,
    /// It could not be looked up.
    Unavailable,
    /// Placed through its own targets, or not, for one of them is unknown.
    Settled(Placement),
}

impl Resolution {
    /// The answer for a caller with `hops` left: what is placed through its own
    /// targets is refused to one with none.
    pub(crate) fn placement(self, hops: u8) -> Placement {
        match self {
            Self::Direct(channels) => Ok(channels.into_iter().map(Place::Channel).collect()),
            Self::Changing(places) => Ok(places),
            Self::Settled(answer) if hops > 0 => answer,
            Self::Missing | Self::Settled(_) => Err(TargetLookupError::Missing),
            Self::Unavailable => Err(TargetLookupError::Unavailable),
        }
    }
}

/// Memos of [`Resolution`]s, by target id.
pub(crate) struct TargetMemos {
    /// Targets placed by their own tags. Unknown ones are kept apart and for
    /// less time: they may arrive later, or the lookup may work again.
    pub(crate) direct: TtlCache<Vec<String>>,
    changing: TtlCache<Vec<Place>>,
    unknown: TtlCache<TargetLookupError>,
    settled: TtlCache<Placement>,
}

impl TargetMemos {
    /// Direct placements are kept `ttl` seconds, everything else `short`.
    pub(crate) fn new(ttl: u64, short: u64) -> Self {
        Self {
            direct: TtlCache::new(ttl),
            changing: TtlCache::new(short),
            unknown: TtlCache::new(short),
            settled: TtlCache::new(short),
        }
    }

    pub(crate) fn remember(&self, id: &str, resolution: Resolution, now: u64) {
        match resolution {
            Resolution::Direct(channels) => self.direct.insert(id, channels, now),
            Resolution::Changing(places) => self.changing.insert(id, places, now),
            Resolution::Missing => self.unknown.insert(id, TargetLookupError::Missing, now),
            Resolution::Unavailable => {
                self.unknown.insert(id, TargetLookupError::Unavailable, now);
            }
            Resolution::Settled(answer) => self.settled.insert(id, answer, now),
        }
    }

    /// What the memos say about target `id` for a caller with `hops` left.
    /// Answers that needed a hop serve only callers that have one, so a result
    /// never depends on the budget it was memoised under.
    pub(crate) fn get(&self, id: &str, hops: u8, now: u64) -> Option<Placement> {
        if let Some(hit) = self.direct.get(id, now) {
            return Some(Ok(hit.into_iter().map(Place::Channel).collect()));
        }
        if let Some(hit) = self.changing.get(id, now) {
            return Some(Ok(hit));
        }
        if let Some(why) = self.unknown.get(id, now) {
            return Some(Err(why));
        }
        if hops == 1 {
            return self.settled.get(id, now);
        }
        None
    }
}

/// The zone and venue of the calendar event an answer is about.
pub(crate) type Answered = Option<(String, Option<String>)>;

/// What is stored, as far as placing a target takes.
#[allow(async_fn_in_trait)]
pub(crate) trait Stored {
    /// The stored events `target` names: one, or the envelopes of an encrypted
    /// post.
    async fn behind(&self, target: &str) -> Result<Vec<NostrEvent>, TargetLookupError>;
    /// Who may read `event` for the board it is, is on or quotes.
    async fn audience(&self, event: &NostrEvent) -> Result<Option<Readers>, ()>;
    /// The calendar event that `answer` is about.
    async fn answered(&self, answer: &NostrEvent) -> Result<Answered, ()>;
    /// Whether moderation events are protected.
    fn mode(&self) -> AuthMode;
}

/// A target placed by what is stored for it alone.
struct Placed {
    places: Vec<Place>,
    /// Its own targets, when it is a reference itself.
    next: Vec<String>,
    /// Named by address, or with places of its own.
    changing: bool,
}

async fn place<S: Stored>(stored: &S, target: &str) -> Result<Placed, TargetLookupError> {
    let found = stored.behind(target).await?;
    let shape = target_shape(&found).map_err(|()| TargetLookupError::Missing)?;
    let mut places: Vec<Place> = shape.channels.into_iter().map(Place::Channel).collect();
    let mut changing = address_of(target).is_some();
    for event in found.iter().filter(|event| has_own_places(event)) {
        changing = true;
        let unavailable = |()| TargetLookupError::Unavailable;
        let readers = stored.audience(event).await.map_err(unavailable)?;
        let answered = if event.kind == nostr_bbs_core::KIND_CALENDAR_RSVP {
            stored.answered(event).await.map_err(unavailable)?
        } else {
            None
        };
        let own = own_places(event, readers, answered, stored.mode());
        merge_places(&mut places, own);
    }
    Ok(Placed {
        places,
        next: shape.next,
        changing,
    })
}

/// Place `target`, an event id or an address: its channel, the zone of a board,
/// a card or a calendar event, that of the board it quotes, the people a
/// protected event is for. A target that is itself a reference (a reaction to a
/// comment) has the places of ALL its own targets, one hop deep (review finding
/// 2). Several envelopes that disagree on their channel, or an unknown target at
/// any depth, leave it unknown. `known` answers a target that is remembered.
///
/// Every target is asked for, also after one is unknown, so that a page learns
/// at once all it must load.
pub(crate) async fn resolve<S: Stored>(
    stored: &S,
    target: &str,
    known: &dyn Fn(&str) -> Option<Placement>,
) -> Resolution {
    let Placed {
        mut places,
        next,
        changing,
    } = match place(stored, target).await {
        Ok(placed) => placed,
        Err(TargetLookupError::Missing) => return Resolution::Missing,
        Err(TargetLookupError::Unavailable) => return Resolution::Unavailable,
    };
    if next.is_empty() {
        return if changing {
            Resolution::Changing(places)
        } else {
            Resolution::Direct(places.into_iter().filter_map(Place::into_channel).collect())
        };
    }
    let (mut unknown, mut failed) = (false, false);
    for id in &next {
        let hop = match known(id) {
            Some(answer) => answer,
            None => match place(stored, id).await {
                Ok(placed) if placed.next.is_empty() => Ok(placed.places),
                Ok(_) => Err(TargetLookupError::Missing),
                Err(why) => Err(why),
            },
        };
        match hop {
            Ok(more) => merge_places(&mut places, more),
            Err(TargetLookupError::Missing) => unknown = true,
            Err(TargetLookupError::Unavailable) => failed = true,
        }
    }
    if failed {
        Resolution::Unavailable
    } else if unknown {
        Resolution::Settled(Err(TargetLookupError::Missing))
    } else {
        Resolution::Settled(Ok(places))
    }
}

/// Add to `places` those of `more` it does not hold.
pub(crate) fn merge_places(places: &mut Vec<Place>, more: Vec<Place>) {
    for place in more {
        if !places.contains(&place) {
            places.push(place);
        }
    }
}

/// Runs the statements a page needs, so the same code runs against D1 and
/// against SQLite in tests.
#[allow(async_fn_in_trait)]
pub(crate) trait ReferenceDb {
    /// The rows of `sql` for `list`, a JSON array, as its `?1`. For
    /// [`SEALED_TARGETS_SQL`] the other two are filled in.
    async fn rows<T: serde::de::DeserializeOwned>(
        &self,
        sql: &'static str,
        list: &str,
    ) -> Result<Vec<T>, ()>;
}

/// `keys` as JSON arrays of a size a statement takes.
fn batches<K: serde::Serialize>(keys: Vec<K>) -> Vec<(Vec<K>, String)> {
    let mut out: Vec<(Vec<K>, String)> = Vec::new();
    for key in keys {
        // Text and numbers always serialise.
        let json = serde_json::to_string(&key).unwrap_or_default();
        match out.last_mut() {
            Some((batch, list))
                if batch.len() < BATCH_IDS && list.len() + json.len() < BATCH_BYTES =>
            {
                list.push(',');
                list.push_str(&json);
                batch.push(key);
            }
            _ => out.push((vec![key], format!("[{json}"))),
        }
    }
    for (_, list) in &mut out {
        list.push(']');
    }
    out
}

/// Ask `db` twice at most, while there are lookups `left`.
async fn ask<D: ReferenceDb, T: serde::de::DeserializeOwned>(
    db: &D,
    sql: &'static str,
    list: &str,
    left: &mut usize,
) -> Result<Vec<T>, ()> {
    for _ in 0..2 {
        if *left == 0 {
            break;
        }
        *left -= 1;
        if let Ok(rows) = db.rows(sql, list).await {
            return Ok(rows);
        }
    }
    Err(())
}

/// One thing a page looks up.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Key {
    Id(String),
    /// The envelopes of an encrypted original.
    Envelopes(String),
    /// By kind, author and `d`.
    Address(u64, String, String),
    /// By kind and author.
    List(u64, String),
}

/// The statement for each kind of [`Key`], by [`Key::table`].
const TABLES: [&str; 4] = [
    TARGETS_BY_IDS_SQL,
    SEALED_TARGETS_SQL,
    TARGETS_BY_ADDRESS_SQL,
    TARGETS_BY_AUTHOR_SQL,
];

impl Key {
    fn table(&self) -> usize {
        match self {
            Self::Id(_) => 0,
            Self::Envelopes(_) => 1,
            Self::Address(..) => 2,
            Self::List(..) => 3,
        }
    }

    /// Itself in the statement's list. Text and numbers always serialise.
    fn json(&self) -> String {
        match self {
            Self::Id(id) | Self::Envelopes(id) => serde_json::to_string(id),
            Self::Address(kind, author, d) => serde_json::to_string(&(kind, author, d)),
            Self::List(kind, author) => serde_json::to_string(&(kind, author)),
        }
        .unwrap_or_default()
    }

    /// What a row that answers it says it answers: it, or its position.
    fn original(&self, at: usize) -> String {
        match self {
            Self::Id(id) | Self::Envelopes(id) => id.clone(),
            Self::Address(..) | Self::List(..) => at.to_string(),
        }
    }

    /// Its part of a statement's text, as it is written there, and a little for
    /// itself.
    fn cost(&self) -> usize {
        const EACH: usize = 16;
        EACH + self.json().len()
    }
}

/// What a page has loaded of the relay's events. Whoever asks it for something
/// it has not loaded gets a failed lookup, and asks again once that is there.
struct Shelf {
    /// `Err`: could not be looked up.
    loaded: HashMap<Key, Result<Vec<NostrEvent>, ()>>,
    /// Asked for and not loaded, since this was last taken.
    missing: RefCell<Vec<Key>>,
    /// The cost of all that was asked for, loaded or not, since this was last
    /// taken.
    cost: Cell<usize>,
    boards: TtlCache<StoredBoard>,
    mode: AuthMode,
}

impl Shelf {
    fn new(mode: AuthMode) -> Self {
        Self {
            loaded: HashMap::new(),
            missing: RefCell::default(),
            cost: Cell::new(0),
            boards: TtlCache::new(1),
            mode,
        }
    }

    fn get(&self, key: Key) -> Result<Vec<NostrEvent>, ()> {
        self.cost.set(self.cost.get() + key.cost());
        if let Some(found) = self.loaded.get(&key) {
            return found.clone();
        }
        let mut missing = self.missing.borrow_mut();
        if !missing.contains(&key) {
            missing.push(key);
        }
        Err(())
    }

    /// Load `keys`, all of one table, whose list is `list`.
    async fn load<D: ReferenceDb>(
        &mut self,
        db: &D,
        sql: &'static str,
        (keys, list): (&[Key], &str),
        left: &mut usize,
    ) {
        let rows = ask::<D, TargetRow>(db, sql, list, left).await;
        let mut found = rows.map(|rows| {
            let mut found: HashMap<String, Vec<NostrEvent>> = HashMap::new();
            for (of, event) in rows.into_iter().filter_map(TargetRow::into_target) {
                found.entry(of).or_default().push(event);
            }
            found
        });
        for (at, key) in keys.iter().enumerate() {
            let events = match &mut found {
                Ok(found) => Ok(found.remove(&key.original(at)).unwrap_or_default()),
                Err(()) => Err(()),
            };
            self.loaded.insert(key.clone(), events);
        }
    }

    fn at(&self, kind: u64, pubkey: &str, d: &str) -> Result<Option<NostrEvent>, ()> {
        let found = self.get(Key::Address(kind, pubkey.into(), d.into()))?;
        Ok(found.into_iter().next())
    }
}

impl KanbanStore for Shelf {
    async fn board(&self, pubkey: &str, d: &str) -> Result<Option<NostrEvent>, ()> {
        self.at(nostr_bbs_core::KIND_KANBAN_BOARD, pubkey, d)
    }

    async fn card(&self, pubkey: &str, d: &str) -> Result<Option<NostrEvent>, ()> {
        self.at(nostr_bbs_core::KIND_KANBAN_CARD, pubkey, d)
    }

    async fn request(&self, id: &str) -> Result<Option<NostrEvent>, ()> {
        let found = self.get(Key::Id(id.into()))?;
        Ok(found
            .into_iter()
            .find(|e| e.kind == nostr_bbs_core::governance::KIND_ACTION_REQUEST))
    }
}

impl Stored for Shelf {
    async fn behind(&self, target: &str) -> Result<Vec<NostrEvent>, TargetLookupError> {
        let unavailable = |()| TargetLookupError::Unavailable;
        let found = if let Some(at) = address_of(target) {
            let (_, by_d) = address_lookup(&at).ok_or(TargetLookupError::Missing)?;
            let author = at.pubkey.to_string();
            if by_d {
                self.get(Key::Address(at.kind, author, at.d.into()))
            } else {
                self.get(Key::List(at.kind, author))
            }
        } else {
            match self.get(Key::Id(target.into())) {
                Ok(found) if found.is_empty() => self.get(Key::Envelopes(target.into())),
                found => found,
            }
        }
        .map_err(unavailable)?;
        if found.is_empty() || found.len() > MAX_REFERENCE_TARGETS {
            return Err(TargetLookupError::Missing);
        }
        Ok(found)
    }

    async fn audience(&self, event: &NostrEvent) -> Result<Option<Readers>, ()> {
        audience_from(self, &self.boards, event).await
    }

    async fn answered(&self, answer: &NostrEvent) -> Result<Answered, ()> {
        let Some(date) = super::filter::tag_value(answer, "e") else {
            return Ok(None);
        };
        let found = self.get(Key::Id(date))?;
        Ok(found.first().and_then(|date| zone_and_venue(&date.tags)))
    }

    fn mode(&self) -> AuthMode {
        self.mode
    }
}

/// The zone and venue a calendar event's `tags` name; `None` without a zone.
pub(crate) fn zone_and_venue(tags: &[Vec<String>]) -> Answered {
    let value = |name: &str| {
        let tag = tags.iter().find(|t| t.len() >= 2 && t[0] == name)?;
        Some(tag[1].clone())
    };
    Some((
        value(nostr_bbs_core::ZONE_TAG)?,
        value(nostr_bbs_core::VENUE_TAG),
    ))
}

/// The zone a channel has a row for.
#[derive(serde::Deserialize)]
struct ChannelZone {
    channel: String,
    zone: String,
}

/// Where everything the reactions, comments and reports of one answer name is.
/// What it does not hold could not be looked up.
#[derive(Default)]
pub(crate) struct ReferencePage {
    places: HashMap<String, Placement>,
    /// `None`: a channel in no zone.
    zones: HashMap<String, Option<String>>,
}

impl ReferencePage {
    /// Where the targets of `event`, one of the answer's, are together.
    pub(crate) async fn scope(&self, event: &NostrEvent, cfg: &ZoneConfig) -> RefScope {
        let unavailable = || Err(TargetLookupError::Unavailable);
        scope_of_targets(
            &reference_targets(event),
            async |target: &str| {
                let placed = self.places.get(target).cloned();
                placed.unwrap_or_else(unavailable)
            },
            async |channel: &str| {
                let zone = self.zones.get(channel).cloned();
                let looked_up = || async { zone.ok_or(trust::ZoneLookupError) };
                trust::resolve_channel_zone(cfg, channel, looked_up).await
            },
        )
        .await
    }
}

/// The order in which events by these authors, with these costs, are served:
/// each author's cheapest first, and each event after everything that costs less
/// than its author's events up to it. So whoever asks for much waits behind
/// whoever asks for little, however many events they spread it over.
fn fair_order(events: &[(&str, usize)]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..events.len()).collect();
    order.sort_by_key(|&i| (events[i].1, i));
    let mut spent: HashMap<&str, usize> = HashMap::new();
    let mut turn = vec![0; events.len()];
    for &i in &order {
        let (author, cost) = events[i];
        let spent = spent.entry(author).or_default();
        *spent += cost;
        turn[i] = *spent;
    }
    order.sort_by_key(|&i| (turn[i], i));
    order
}

/// A target a page has yet to place.
struct Wanted {
    target: String,
    /// What it still has to ask for, by [`Key::table`].
    missing: [Vec<Key>; TABLES.len()],
    /// How many of the things it asked for are not loaded yet.
    unloaded: usize,
    /// The cost of all it takes, as far as that is known.
    cost: usize,
}

/// The next statement of each table: what the targets of the events in `order`
/// have to ask for, as much as fits.
fn next_lists(
    order: impl Iterator<Item = usize>,
    asked_by: &[(&str, Vec<usize>)],
    wanted: &mut [Wanted],
    loaded: &HashMap<Key, Result<Vec<NostrEvent>, ()>>,
) -> [(Vec<Key>, String); TABLES.len()] {
    let mut lists: [(Vec<Key>, String); TABLES.len()] = Default::default();
    let mut full = [false; TABLES.len()];
    let mut taken: HashSet<Key> = HashSet::new();
    for event in order {
        for &at in &asked_by[event].1 {
            for (table, missing) in wanted[at].missing.iter_mut().enumerate() {
                let (keys, list) = &mut lists[table];
                while let Some(key) = missing.last().filter(|_| !full[table]) {
                    if !loaded.contains_key(key) && !taken.contains(key) {
                        let json = key.json();
                        let fits = keys.len() < BATCH_IDS && list.len() + json.len() < BATCH_BYTES;
                        if !keys.is_empty() && !fits {
                            full[table] = true;
                            break;
                        }
                        list.push(if keys.is_empty() { '[' } else { ',' });
                        list.push_str(&json);
                        keys.push(key.clone());
                        taken.insert(key.clone());
                    }
                    missing.pop();
                }
            }
        }
        if full == [true; TABLES.len()] {
            break;
        }
    }
    for (_, list) in &mut lists {
        list.push(']');
    }
    lists
}

/// What [`load_page`] is told without a lookup.
pub(crate) struct Remembered<'a> {
    /// The placement of a target, for a caller with so many hops left.
    pub(crate) target: &'a dyn Fn(&str, u8) -> Option<Placement>,
    /// The zone of a channel.
    pub(crate) zone: &'a dyn Fn(&str) -> Option<Option<String>>,
}

/// Place everything the reference-kind events among `events` name, and what of
/// that is worth remembering: resolved targets, and zones looked up.
pub(crate) async fn load_page<D: ReferenceDb>(
    db: &D,
    mode: AuthMode,
    events: &[NostrEvent],
    remembered: Remembered<'_>,
) -> (
    ReferencePage,
    Vec<(String, Resolution)>,
    Vec<(String, Option<String>)>,
) {
    let mut page = ReferencePage::default();
    let mut resolved = Vec::new();
    let mut wanted: Vec<Wanted> = Vec::new();
    // Each event's author, and which of `wanted` it names.
    let mut asked_by: Vec<(&str, Vec<usize>)> = Vec::new();
    let mut seen: HashMap<String, Option<usize>> = HashMap::new();
    let mut named: Vec<(&str, Vec<String>)> = Vec::new();
    for event in events.iter().filter(|e| is_reference_kind(e.kind)) {
        let targets = reference_targets(event);
        if targets.len() > MAX_REFERENCE_TARGETS {
            continue;
        }
        let mut waits_for = Vec::new();
        for target in &targets {
            let at = *seen.entry(target.clone()).or_insert_with(|| {
                if let Some(answer) = (remembered.target)(target, 1) {
                    page.places.insert(target.clone(), answer);
                    return None;
                }
                wanted.push(Wanted {
                    target: target.clone(),
                    missing: Default::default(),
                    unloaded: 0,
                    cost: 0,
                });
                Some(wanted.len() - 1)
            });
            waits_for.extend(at);
        }
        asked_by.push((&event.pubkey, waits_for));
        named.push((&event.pubkey, targets));
    }

    // Each step loads what is missing, one statement for each table, in
    // [`fair_order`]. A target leads to a bounded number of further lookups, and
    // is tried again when all it asked for is there; a failed lookup is not
    // asked again.
    let mut left = MAX_PAGE_LOOKUPS - ZONE_LOOKUPS;
    let mut shelf = Shelf::new(mode);
    let known = |target: &str| (remembered.target)(target, 0);
    let mut waiting_for: HashMap<Key, Vec<usize>> = HashMap::new();
    let mut ready: Vec<usize> = (0..wanted.len()).collect();
    let mut unplaced = wanted.len();
    loop {
        for at in std::mem::take(&mut ready) {
            let one = &mut wanted[at];
            let resolution = resolve(&shelf, &one.target, &known).await;
            one.cost = shelf.cost.take();
            let missing = shelf.missing.take();
            if missing.is_empty() {
                if resolution != Resolution::Unavailable {
                    resolved.push((one.target.clone(), resolution.clone()));
                }
                page.places
                    .insert(one.target.clone(), resolution.placement(1));
                unplaced -= 1;
                continue;
            }
            one.unloaded = missing.len();
            for key in missing {
                waiting_for.entry(key.clone()).or_default().push(at);
                one.missing[key.table()].push(key);
            }
        }
        if unplaced == 0 || left == 0 {
            break;
        }
        let costs: Vec<(&str, usize)> = asked_by
            .iter()
            .map(|(author, of)| (*author, of.iter().map(|&at| wanted[at].cost).sum()))
            .collect();
        let order = fair_order(&costs).into_iter();
        let lists = next_lists(order, &asked_by, &mut wanted, &shelf.loaded);
        for (sql, (keys, list)) in TABLES.into_iter().zip(&lists) {
            if keys.is_empty() || left == 0 {
                continue;
            }
            shelf.load(db, sql, (keys, list), &mut left).await;
            for at in keys
                .iter()
                .filter_map(|key| waiting_for.remove(key))
                .flatten()
            {
                wanted[at].unloaded -= 1;
                if wanted[at].unloaded == 0 {
                    ready.push(at);
                }
            }
        }
    }
    // What there was no lookup left for.
    for one in wanted {
        page.places
            .entry(one.target)
            .or_insert(Err(TargetLookupError::Unavailable));
    }

    // The zones, in the same order of events, by how many each needs.
    let mut unzoned: Vec<(&str, Vec<&String>)> = Vec::new();
    for (author, targets) in &named {
        let mut channels = Vec::new();
        let places = targets.iter().filter_map(|target| page.places.get(target));
        for place in places.flatten().flatten() {
            if let Place::Channel(channel) = place {
                if page.zones.contains_key(channel) || channels.contains(&channel) {
                    continue;
                }
                match (remembered.zone)(channel) {
                    Some(zone) => {
                        page.zones.insert(channel.clone(), zone);
                    }
                    None => channels.push(channel),
                }
            }
        }
        unzoned.push((author, channels));
    }
    let costs: Vec<(&str, usize)> = unzoned
        .iter()
        .map(|(author, of)| (*author, of.iter().map(|channel| channel.len()).sum()))
        .collect();
    let mut listed: HashSet<&String> = HashSet::new();
    let channels: Vec<String> = fair_order(&costs)
        .into_iter()
        .flat_map(|event| &unzoned[event].1)
        .filter(|channel| listed.insert(channel))
        .map(|channel| channel.to_string())
        .collect();
    let mut zones = Vec::new();
    left += ZONE_LOOKUPS;
    for (channels, list) in batches(channels) {
        let Ok(rows) = ask::<D, ChannelZone>(db, CHANNEL_ZONES_SQL, &list, &mut left).await else {
            continue;
        };
        let mut found: HashMap<String, String> =
            rows.into_iter().map(|r| (r.channel, r.zone)).collect();
        for channel in channels {
            let zone = found.remove(&channel);
            zones.push((channel.clone(), zone.clone()));
            page.zones.insert(channel, zone);
        }
    }
    (page, resolved, zones)
}

/// [`ReferenceDb`] over the relay's D1.
struct D1Reference {
    db: worker::D1Database,
    trusted: String,
}

impl ReferenceDb for D1Reference {
    async fn rows<T: serde::de::DeserializeOwned>(
        &self,
        sql: &'static str,
        list: &str,
    ) -> Result<Vec<T>, ()> {
        let mut binds = vec![JsValue::from_str(list)];
        if sql == SEALED_TARGETS_SQL {
            binds.push(JsValue::from_str(&self.trusted));
            binds.push(JsValue::from_f64((MAX_REFERENCE_TARGETS + 1) as f64));
        }
        self.db
            .prepare(sql)
            .bind(&binds)
            .map_err(|_| ())?
            .all()
            .await
            .map_err(|e| worker::console_error!("reference target lookup failed: {e}"))?
            .results()
            .map_err(|_| ())
    }
}

impl NostrRelayDO {
    /// [`load_page`] for an answer, through the relay's memos.
    pub(crate) async fn reference_page(
        &self,
        events: &[NostrEvent],
        cfg: &ZoneConfig,
    ) -> ReferencePage {
        if !events.iter().any(|e| is_reference_kind(e.kind)) {
            return ReferencePage::default();
        }
        let trusted = parse_trusted_sealers(
            &self
                .env
                .var("TRUSTED_SEALERS")
                .map(|v| v.to_string())
                .unwrap_or_default(),
        );
        let (Ok(db), Ok(trusted)) = (self.env.d1("DB"), serde_json::to_string(&trusted)) else {
            return ReferencePage::default();
        };
        let now = auth::js_now_secs();
        let remembered = Remembered {
            target: &|target, hops| self.ref_memos.get(target, hops, now),
            // A pin is read from the configuration, whatever is said here.
            zone: &|channel| match cfg.pinned_zone(channel) {
                ChannelPin::Unpinned => self.remembered_channel_zone(channel, now),
                _ => Some(None),
            },
        };
        let db = D1Reference { db, trusted };
        let (page, resolved, zones) = load_page(&db, self.auth_mode(), events, remembered).await;
        let now = auth::js_now_secs();
        for (target, resolution) in resolved {
            self.ref_memos.remember(&target, resolution, now);
        }
        for (channel, zone) in zones {
            self.remember_channel_zone(&channel, zone.as_deref(), now);
        }
        page
    }
}

#[cfg(test)]
#[path = "reference_lookup_tests.rs"]
mod tests;
