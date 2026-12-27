//! Batched target lookups for reactions, comments and reports.
//!
//! A reference-kind event is readable when the message it references is, so
//! the read gate resolves each target's channel from D1. Done one event at a
//! time that is a D1 round trip per reaction (two for a sealed or unknown
//! target), in series: a REQ for a section's reactions was slow whenever the
//! relay's memo was cold. [`resolve_batch`] resolves
//! the targets of a whole answer in at most four statements per
//! [`BATCH_IDS`] ids: stored events and sealed originals, for the targets and
//! then for the targets of those that are themselves references. The per-event
//! gate then finds every answer in the relay's memos.
//!
//! The rules are those of [`NostrRelayDO::reference_target_places`], which
//! still resolves whatever is not memoised; both read [`target_shape`]. What is
//! named by address, or has readers of its own ([`has_own_places`]), is left to
//! it.

use std::collections::HashMap;

use nostr_bbs_core::coordinate::{parse_coordinate, Coordinate};
use nostr_bbs_core::{is_kanban_kind, read_venue_tag, read_zone_tag, NostrEvent};
use wasm_bindgen::JsValue;

use super::calendar_projection::{is_projected_calendar_kind, project_tier, Projection};
use super::kanban_zone::{quoted, Readers};
use super::nip_handlers::{
    is_reference_kind, parse_trusted_sealers, reference_targets, stored_target_channel,
    TargetLookupError, MAX_REFERENCE_TARGETS,
};
use super::read_cache::TtlCache;
use super::NostrRelayDO;
use crate::auth;

/// The most ids one statement is given.
pub(crate) const BATCH_IDS: usize = 1000;

/// The stored events with the ids in `?1` (a JSON array): what
/// `TARGET_BY_ID_SQL` answers for each, as a [`TargetRow`]. `CROSS JOIN` fixes the order, so the cost is
/// one primary-key search per id whatever the planner's statistics say.
pub(crate) const TARGETS_BY_IDS_SQL: &str =
    "SELECT e.id AS original, e.id AS id, e.kind AS kind, e.tags AS tags \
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

impl RefZone {
    /// Whether someone with `cohorts` may see what is there, given what they
    /// may read of zones.
    pub(crate) fn shown_to(
        &self,
        cohorts: &[String],
        is_admin: bool,
        can_read: impl Fn(&str) -> bool,
    ) -> bool {
        match &self.rule {
            ZoneRule::Post | ZoneRule::Quote => can_read(&self.zone),
            ZoneRule::Calendar(venue) => {
                let venue = venue.as_deref();
                project_tier(cohorts, &self.zone, venue, false, is_admin) == Projection::Full
            }
        }
    }
}

impl From<&str> for RefZone {
    fn from(zone: &str) -> Self {
        Self {
            zone: zone.into(),
            rule: ZoneRule::Post,
        }
    }
}

/// Where something named by a reference is. What is in no place is open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Place {
    /// A channel, whose zone is looked up apart.
    Channel(String),
    /// A zone.
    Zone(RefZone),
    /// For its author and admins only: a card outside its board's zone, say.
    Hidden,
}

impl From<&str> for Place {
    fn from(channel: &str) -> Self {
        Self::Channel(channel.into())
    }
}

/// Whether who may read `target` depends on more than its channel: it is a
/// board or a card, quotes one, or is in the calendar.
pub(crate) fn has_own_places(target: &NostrEvent) -> bool {
    !is_reference_kind(target.kind)
        && (is_kanban_kind(target.kind)
            || is_projected_calendar_kind(target.kind)
            || quoted(target).is_some())
}

/// The places of a `target` beside its channel, from who may read it for its
/// board (`readers`) and, when it answers a calendar event, that event's zone and
/// venue (`answered`). The same rules as `authorize_event` reads the target by.
pub(crate) fn own_places(
    target: &NostrEvent,
    readers: Option<Readers>,
    answered: Option<(String, Option<String>)>,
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
                Place::Zone(RefZone { zone, rule })
            })
            .collect(),
    };
    let calendar = |zone: String, venue: Option<String>| {
        Place::Zone(RefZone {
            zone,
            rule: ZoneRule::Calendar(venue),
        })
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
    places
}

/// What placement reads of a stored event.
#[derive(Debug, Clone, serde::Deserialize)]
pub(crate) struct TargetRow {
    /// The wanted id this row answers: its own, or the original it seals.
    pub(crate) original: String,
    pub(crate) id: String,
    pub(crate) kind: f64,
    pub(crate) tags: String,
}

impl TargetRow {
    /// The event as far as placement needs it (no author, text or signature);
    /// `None` when its tags are not the JSON the relay writes.
    fn into_target(self) -> Option<(String, NostrEvent)> {
        Some((
            self.original,
            NostrEvent {
                id: self.id,
                pubkey: String::new(),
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

impl TargetShape {
    /// This placement for a caller with `hops` left: a target that is placed
    /// through its own targets is refused to one with none.
    pub(crate) fn within(self, hops: u8) -> Result<Self, ()> {
        if self.next.is_empty() || hops > 0 {
            Ok(self)
        } else {
            Err(())
        }
    }
}

/// Read the placement of one target from the events stored for it. `Err` when
/// it cannot be placed: a reference without a usable target list, or several
/// envelopes that disagree on their channel.
pub(crate) fn target_shape(targets: &[NostrEvent]) -> Result<TargetShape, ()> {
    let mut shape = TargetShape::default();
    let mut direct: Vec<Option<String>> = Vec::new();
    for target in targets {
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

/// What [`resolve_batch`] found for one id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Resolution {
    /// Stored and placed by its own tags: these channels.
    Direct(Vec<String>),
    /// Named by address, or with places of its own, which can change: these.
    Changing(Vec<Place>),
    /// Nothing (or too much) is stored for it.
    Missing,
    /// It could not be looked up.
    Unavailable,
    /// Placed through its own targets, or stored but not placeable.
    Settled(Placement),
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

/// The two statements a batch runs, so the same code runs against D1 and
/// against SQLite in tests.
#[allow(async_fn_in_trait)]
pub(crate) trait ReferenceDb {
    /// [`TARGETS_BY_IDS_SQL`].
    async fn by_ids(&self, ids: &[String]) -> Result<Vec<TargetRow>, ()>;
    /// [`SEALED_TARGETS_SQL`].
    async fn sealed(&self, originals: &[String]) -> Result<Vec<TargetRow>, ()>;
}

/// Load what is stored for each id. An id left out of the map could not be
/// looked up, or its places are not in its own tags ([`has_own_places`]); one
/// with no events is not stored.
async fn load<D: ReferenceDb>(db: &D, ids: &[String]) -> HashMap<String, Vec<NostrEvent>> {
    let mut found: HashMap<String, Vec<NostrEvent>> = HashMap::new();
    for chunk in ids.chunks(BATCH_IDS) {
        let Ok(rows) = db.by_ids(chunk).await else {
            continue;
        };
        for (id, event) in rows.into_iter().filter_map(TargetRow::into_target) {
            found.entry(id).or_default().push(event);
        }
        let rest: Vec<String> = chunk
            .iter()
            .filter(|id| !found.contains_key(*id))
            .cloned()
            .collect();
        if rest.is_empty() {
            continue;
        }
        let Ok(rows) = db.sealed(&rest).await else {
            continue;
        };
        for id in rest {
            found.insert(id, Vec::new());
        }
        for (original, envelope) in rows.into_iter().filter_map(TargetRow::into_target) {
            if let Some(list) = found.get_mut(&original) {
                list.push(envelope);
            }
        }
        for list in found.values_mut() {
            if list.len() > MAX_REFERENCE_TARGETS {
                list.clear();
            }
        }
    }
    found.retain(|_, events| !events.iter().any(has_own_places));
    found
}

/// Resolve every id in `wanted`, following one hop as the per-event path does
/// with a hop budget of one. `known` answers an id the caller has memoised.
/// An id whose lookup failed is left out, as is one that leads to an address or
/// to something with places of its own: the caller's per-event path then
/// decides it. `wanted` holds no address.
pub(crate) async fn resolve_batch<D: ReferenceDb>(
    db: &D,
    wanted: &[String],
    known: &dyn Fn(&str) -> Option<Placement>,
) -> Vec<(String, Resolution)> {
    let first = load(db, wanted).await;
    let shapes: HashMap<&String, Result<TargetShape, ()>> = first
        .iter()
        .filter(|(_, events)| !events.is_empty())
        .map(|(id, events)| (id, target_shape(events)))
        .collect();
    let mut onward: Vec<String> = Vec::new();
    for shape in shapes.values().flatten() {
        for id in &shape.next {
            if address_of(id).is_none()
                && !first.contains_key(id)
                && known(id).is_none()
                && !onward.contains(id)
            {
                onward.push(id.clone());
            }
        }
    }
    let second = if onward.is_empty() {
        HashMap::new()
    } else {
        load(db, &onward).await
    };

    // The end of the hop budget: a stored, direct target or a refusal.
    // `None`: its lookup failed.
    let last_hop = |id: &String| -> Option<Placement> {
        if let Some(events) = first.get(id).or_else(|| second.get(id)) {
            return Some(match target_shape(events) {
                Ok(s) if s.next.is_empty() && !events.is_empty() => {
                    Ok(s.channels.into_iter().map(Place::Channel).collect())
                }
                _ => Err(TargetLookupError::Missing),
            });
        }
        known(id).filter(|answer| *answer != Err(TargetLookupError::Unavailable))
    };

    let mut out: Vec<(String, Resolution)> = Vec::new();
    for id in first.keys().chain(second.keys()) {
        let events = first.get(id).or_else(|| second.get(id));
        if events.is_some_and(Vec::is_empty) {
            out.push((id.clone(), Resolution::Missing));
            continue;
        }
        let Some(shape) = shapes.get(id) else {
            // A second-hop id: only a direct answer is worth keeping.
            if let Some(Ok(s)) = events.map(|e| target_shape(e)) {
                if s.next.is_empty() {
                    out.push((id.clone(), Resolution::Direct(s.channels)));
                }
            }
            continue;
        };
        let resolution = match shape {
            Err(()) => Resolution::Settled(Err(TargetLookupError::Missing)),
            Ok(s) if s.next.is_empty() => Resolution::Direct(s.channels.clone()),
            Ok(s) => {
                let Some(hops) = s.next.iter().map(last_hop).collect::<Option<Vec<_>>>() else {
                    continue;
                };
                let mut places: Vec<Place> =
                    s.channels.iter().cloned().map(Place::Channel).collect();
                let mut placed = Ok(());
                for hop in hops {
                    match hop {
                        Ok(more) => merge_places(&mut places, more),
                        Err(why) => placed = Err(why),
                    }
                }
                Resolution::Settled(placed.map(|()| places))
            }
        };
        out.push((id.clone(), resolution));
    }
    out
}

/// Add to `places` those of `more` it does not hold.
pub(crate) fn merge_places(places: &mut Vec<Place>, more: Vec<Place>) {
    for place in more {
        if !places.contains(&place) {
            places.push(place);
        }
    }
}

/// The distinct ids the reference-kind events among `events` need resolved,
/// leaving out addresses, those `known` answers and events the gate refuses
/// unlooked-up.
pub(crate) fn wanted_targets(
    events: &[NostrEvent],
    known: &dyn Fn(&str) -> Option<Placement>,
) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for event in events.iter().filter(|e| is_reference_kind(e.kind)) {
        let targets = reference_targets(event);
        if targets.len() > MAX_REFERENCE_TARGETS {
            continue;
        }
        for id in targets {
            if address_of(&id).is_none() && seen.insert(id.clone()) && known(&id).is_none() {
                out.push(id);
            }
        }
    }
    out
}

/// [`ReferenceDb`] over the relay's D1.
struct D1Reference {
    db: worker::D1Database,
    trusted: String,
}

impl D1Reference {
    async fn rows(&self, sql: &str, binds: &[JsValue]) -> Result<Vec<TargetRow>, ()> {
        self.db
            .prepare(sql)
            .bind(binds)
            .map_err(|_| ())?
            .all()
            .await
            .map_err(|e| worker::console_error!("reference target lookup failed: {e}"))?
            .results()
            .map_err(|_| ())
    }
}

impl ReferenceDb for D1Reference {
    async fn by_ids(&self, ids: &[String]) -> Result<Vec<TargetRow>, ()> {
        let ids = serde_json::to_string(ids).map_err(|_| ())?;
        self.rows(TARGETS_BY_IDS_SQL, &[JsValue::from_str(&ids)])
            .await
    }

    async fn sealed(&self, originals: &[String]) -> Result<Vec<TargetRow>, ()> {
        let ids = serde_json::to_string(originals).map_err(|_| ())?;
        self.rows(
            SEALED_TARGETS_SQL,
            &[
                JsValue::from_str(&ids),
                JsValue::from_str(&self.trusted),
                JsValue::from_f64((MAX_REFERENCE_TARGETS + 1) as f64),
            ],
        )
        .await
    }
}

impl NostrRelayDO {
    /// Resolve the targets of every reaction, comment and report in an answer
    /// together, into the memos [`Self::reference_target_places`] reads. A
    /// failed statement memoises nothing.
    pub(crate) async fn prefetch_reference_targets(&self, events: &[NostrEvent]) {
        let now = auth::js_now_secs();
        let known = |id: &str| self.ref_memos.get(id, 1, now);
        let wanted = wanted_targets(events, &known);
        // One target costs the per-event path no more than a batch would.
        if wanted.len() < 2 {
            return;
        }
        let Ok(db) = self.env.d1("DB") else {
            return;
        };
        let trusted = parse_trusted_sealers(
            &self
                .env
                .var("TRUSTED_SEALERS")
                .map(|v| v.to_string())
                .unwrap_or_default(),
        );
        let Ok(trusted) = serde_json::to_string(&trusted) else {
            return;
        };
        let direct = |id: &str| self.ref_memos.get(id, 0, now);
        for (id, resolution) in resolve_batch(&D1Reference { db, trusted }, &wanted, &direct).await
        {
            self.ref_memos.remember(&id, resolution, now);
        }
    }
}

#[cfg(test)]
#[path = "reference_lookup_tests.rs"]
mod tests;
