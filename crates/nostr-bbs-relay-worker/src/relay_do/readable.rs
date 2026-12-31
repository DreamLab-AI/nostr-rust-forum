//! Which stored events a viewer may read, as a condition of the statement that
//! reads them.
//!
//! An answer is built only from events its reader may read. The read gate
//! (`authorize_event`) decides every event after it is read; what it withholds
//! must not have taken a place under the statement's `LIMIT`. This condition
//! therefore leaves out, before the limit applies, what the gate would withhold
//! for one of these reasons:
//!
//! - a report (kind 1984) by somebody else, for whoever does not read reports;
//! - a channel, its metadata or a post in it (kinds 40, 41 and 42), when its zone
//!   does not show it to the viewer;
//! - a protected kind ([`PROTECTED_READ_KINDS`]) that is not for the viewer.
//!
//! The gate stays the authority: a condition can only leave out more rows, never
//! let one through. The rules are the gate's own, taken from the same functions
//! and the same list of kinds.

use nostr_bbs_core::KIND_REPORT_NIP56;
use serde_json::json;

use super::filter::{SQL_CHANNEL_TAG, SQL_FIRST_P_TAG};
use super::nip42::{is_correspondence_kind, AuthMode, PROTECTED_READ_KINDS};
use super::nip_handlers::GIFT_WRAP_KIND;
use crate::zone_config::{ChannelPin, ZoneConfig};

/// What one viewer may read, as far as a statement can tell.
#[derive(Debug, Clone, Default)]
pub(crate) struct Readable {
    /// The keys whose own reports the viewer reads: the session's and the one it
    /// acts for.
    pub(crate) own_keys: Vec<String>,
    /// The session's key, a party to its private messages.
    pub(crate) session: Option<String>,
    /// The keys whose gift wraps the viewer receives.
    pub(crate) wrap_keys: Vec<String>,
    /// Whether the viewer reads what others report.
    pub(crate) reads_reports: bool,
    /// Whether moderation events are open to the viewer.
    pub(crate) reads_moderation: bool,
    /// What the viewer reads of channels.
    pub(crate) channels: Channels,
}

/// What a viewer reads of the channels in zones.
#[derive(Debug, Clone, Default)]
pub(crate) struct Channels {
    /// Whether they read every zone, one that is not configured too.
    every_zone: bool,
    /// The zones whose posts they read.
    zones: Vec<String>,
    /// The zones whose channel definitions they are shown.
    shown: Vec<String>,
    /// Channels whose zone the configuration decides, not `channel_zones`.
    pinned: Vec<String>,
    /// Those of them whose posts they read.
    pinned_read: Vec<String>,
    /// Those of them whose definitions they are shown.
    pinned_shown: Vec<String>,
}

impl Channels {
    /// The channels for a viewer with `cohorts`, by the rule of
    /// `channel_read_decision`.
    pub(crate) fn of(config: &ZoneConfig, cohorts: &[String], is_admin: bool) -> Self {
        let read = |zone: &str| config.can_read(zone, cohorts, is_admin);
        let shown = |zone: &str| read(zone) || config.defs_visible_to_nonmember(zone);
        let zones = |rule: &dyn Fn(&str) -> bool| -> Vec<String> {
            config
                .zone_ids()
                .filter(|z| rule(z))
                .map(str::to_string)
                .collect()
        };
        let pinned = config.pinned_channels();
        let pins = |rule: &dyn Fn(&str) -> bool| -> Vec<String> {
            pinned
                .iter()
                .filter(|c| matches!(config.pinned_zone(c), ChannelPin::Pinned(z) if rule(z)))
                .cloned()
                .collect()
        };
        Self {
            every_zone: is_admin,
            zones: zones(&read),
            shown: zones(&shown),
            pinned_read: pins(&read),
            pinned_shown: pins(&shown),
            pinned,
        }
    }

    /// Whether every channel is open, so that there is nothing to ask.
    fn all(&self) -> bool {
        self.every_zone && self.pinned_read.len() == self.pinned.len()
    }
}

/// How a statement finds out whether a channel is closed. The answer is the same;
/// what it reads is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ZoneLookup {
    /// A look for the channel of each row: for a statement that reaches few.
    EachRow,
    /// All closed channels, once: for a statement that may walk many rows.
    Once,
}

/// The values of the list `name` in the bound document `doc`.
fn listed(doc: &str, name: &str) -> String {
    format!("(SELECT value FROM json_each({doc}, '$.{name}'))")
}

/// `found` when the SQL expression `value` is in `list`, else `other`, also when
/// it is NULL. As the condition of a `CASE`: when SQLite has to tell "not in it"
/// from NULL, it reads another row of the list for each value it does not find.
fn is_in(value: &str, list: &str, [found, other]: [&str; 2]) -> String {
    format!("CASE WHEN ({value}) IN {list} THEN {found} ELSE {other} END")
}

/// Whether the channel that the SQL expression `channel` names is open: a pinned
/// one when it is among `pins`, any other when it is in no zone or in one of
/// `zones`.
fn channel_is_open(
    channels: &Channels,
    channel: &str,
    doc: &str,
    pins: &str,
    zones: &str,
    lookup: ZoneLookup,
) -> String {
    let by_row = if channels.every_zone {
        "1".to_string()
    } else {
        let open_zones = listed(doc, zones);
        match lookup {
            ZoneLookup::EachRow => format!(
                "NOT EXISTS (SELECT 1 FROM channel_zones z WHERE z.channel_id = {channel} \
                 AND z.zone NOT IN {open_zones})"
            ),
            // An event that names no channel is in no zone.
            ZoneLookup::Once => is_in(
                channel,
                &format!(
                    "(SELECT z.channel_id FROM channel_zones z WHERE z.zone NOT IN {open_zones})"
                ),
                ["0", "1"],
            ),
        }
    };
    if channels.pinned.is_empty() {
        return by_row;
    }
    format!(
        "CASE WHEN lower({channel}) IN {} THEN lower({channel}) IN {} ELSE {by_row} END",
        listed(doc, "pinned"),
        listed(doc, pins)
    )
}

impl Readable {
    /// Whether moderation events are open to a viewer (`nip42`'s rule).
    pub(crate) fn moderation_is_open(mode: AuthMode, signed_in: bool) -> bool {
        mode != AuthMode::Nip42 || signed_in
    }

    /// The condition on a row of `events` that a filter for `kinds` needs, and the
    /// document to bind for it; `doc` is that document's placeholder. There is no
    /// document when the condition does not name it: SQLite refuses a value too
    /// many. `None` when no event the filter can match is kept from this viewer for
    /// these reasons.
    pub(crate) fn condition(
        &self,
        kinds: Option<&[u64]>,
        doc: &str,
        lookup: ZoneLookup,
    ) -> Option<(String, Option<String>)> {
        let asked = |kind: &u64| kinds.is_none_or(|all| all.contains(kind));
        let mut arms: Vec<(Vec<u64>, String)> = Vec::new();

        if !self.reads_reports && asked(&KIND_REPORT_NIP56) {
            let own = is_in("events.pubkey", &listed(doc, "own"), ["1", "0"]);
            arms.push((vec![KIND_REPORT_NIP56], own));
        }
        if !self.channels.all() {
            if asked(&42) {
                let open = channel_is_open(
                    &self.channels,
                    SQL_CHANNEL_TAG,
                    doc,
                    "pinned_read",
                    "zones",
                    lookup,
                );
                arms.push((vec![42], open));
            }
            for (kind, channel) in [(41, SQL_CHANNEL_TAG), (40, "events.id")] {
                if asked(&kind) {
                    let open = channel_is_open(
                        &self.channels,
                        channel,
                        doc,
                        "pinned_shown",
                        "shown",
                        lookup,
                    );
                    arms.push((vec![kind], open));
                }
            }
        }
        let protected = |rule: &dyn Fn(u64) -> bool| -> Vec<u64> {
            let kinds = PROTECTED_READ_KINDS.iter().copied();
            kinds.filter(|k| rule(*k) && asked(k)).collect()
        };
        let wraps = protected(&|k| k == GIFT_WRAP_KIND);
        if !wraps.is_empty() {
            let to_viewer = if self.wrap_keys.is_empty() {
                "0".to_string()
            } else {
                let to = format!("lower({SQL_FIRST_P_TAG})");
                is_in(&to, &listed(doc, "wraps"), ["1", "0"])
            };
            arms.push((wraps, to_viewer));
        }
        let letters = protected(&|k| is_correspondence_kind(k) && k != GIFT_WRAP_KIND);
        if !letters.is_empty() {
            let party = if self.session.is_none() {
                "0".to_string()
            } else {
                let me = format!("json_extract({doc}, '$.session')");
                format!(
                    "(lower(events.pubkey) = {me} OR EXISTS (SELECT 1 FROM json_each(events.tags) j \
                     WHERE json_extract(j.value, '$[0]') = 'p' \
                       AND lower(json_extract(j.value, '$[1]')) = {me}))"
                )
            };
            arms.push((letters, party));
        }
        let moderation = protected(&|k| !is_correspondence_kind(k));
        if !self.reads_moderation && !moderation.is_empty() {
            arms.push((moderation, "0".to_string()));
        }
        if arms.is_empty() {
            return None;
        }

        let arms: Vec<String> = arms
            .into_iter()
            .map(|(kinds, rule)| {
                let kinds: Vec<String> = kinds.iter().map(u64::to_string).collect();
                format!("WHEN events.kind IN ({}) THEN {rule}", kinds.join(","))
            })
            .collect();
        let sql = format!("CASE {} ELSE 1 END", arms.join(" "));
        if !sql.contains(doc) {
            return Some((sql, None));
        }
        let lower = |keys: &[String]| -> Vec<String> {
            keys.iter().map(|k| k.to_ascii_lowercase()).collect()
        };
        let document = json!({
            "own": self.own_keys,
            "session": self.session.as_deref().map(str::to_ascii_lowercase),
            "wraps": lower(&self.wrap_keys),
            "zones": self.channels.zones,
            "shown": self.channels.shown,
            "pinned": self.channels.pinned,
            "pinned_read": self.channels.pinned_read,
            "pinned_shown": self.channels.pinned_shown,
        });
        Some((sql, Some(document.to_string())))
    }
}

#[cfg(test)]
#[path = "readable_tests.rs"]
mod tests;
