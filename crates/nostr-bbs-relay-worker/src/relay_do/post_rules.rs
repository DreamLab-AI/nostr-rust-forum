//! What the relay can tell about a kind-42 post from its tags, as SQL
//! fragments over an `events` row alias: the channel it is filed in, its
//! marked `e` tags, whether it is an edit, its `sealed` tags and its NIP-40
//! expiry.
//!
//! `SECTION-STATS` (ADR-2038) builds its statements from these. Every
//! fragment reads the row's own `tags` column with `json_each`; none probes
//! `event_tags`, so none can widen a statement's walk. D1 counts the rows
//! `json_each` yields as rows read (several per tag per event), which is
//! acceptable for that verb's bounded walks. `TOPIC-PAGE` (ADR-2039) walks
//! whole topics, so it applies the same rules in Rust to the `tags` column
//! instead (`topic_page::Tagged`) and uses none of these fragments.

/// The value of the first `e` tag of `alias.tags` whose marker (4th element)
/// is `marker`, in tag order.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(super) fn marked_e(alias: &str, marker: &str) -> String {
    format!(
        "(SELECT json_extract(jt.value, '$[1]') FROM json_each({alias}.tags) jt \
          WHERE json_type(jt.value) = 'array' AND json_extract(jt.value, '$[0]') = 'e' \
            AND json_extract(jt.value, '$[3]') = '{marker}' ORDER BY jt.key LIMIT 1)"
    )
}

/// The channel an event is filed in: its first `root`-marked `e` tag, else
/// its first `e` tag (`filter::channel_tag`, `sealed::channel_of`).
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(super) fn own_channel(alias: &str) -> String {
    format!(
        "COALESCE({}, (SELECT json_extract(jt.value, '$[1]') FROM json_each({alias}.tags) jt \
          WHERE json_type(jt.value) = 'array' AND json_array_length(jt.value) >= 2 \
            AND json_extract(jt.value, '$[0]') = 'e' ORDER BY jt.key LIMIT 1))",
        marked_e(alias, "root")
    )
}

/// Whether the event is an edit (`["e", <target>, _, "edit"]`).
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(super) fn is_edit(alias: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM json_each({alias}.tags) jt \
          WHERE json_type(jt.value) = 'array' AND json_extract(jt.value, '$[0]') = 'e' \
            AND json_extract(jt.value, '$[3]') = 'edit')"
    )
}

/// Whether the event carries any `sealed` tag (well formed or not).
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(super) fn has_sealed(alias: &str) -> String {
    has_tag(alias, "sealed")
}

/// Whether the event carries any tag named `name`.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(super) fn has_tag(alias: &str, name: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM json_each({alias}.tags) jt \
          WHERE json_type(jt.value) = 'array' AND json_extract(jt.value, '$[0]') = '{name}')"
    )
}

/// Whether the event has expired at `now_ph` under NIP-40, exactly as the
/// REQ path decides (`storage::query_events_checked`: the first
/// `expiration` tag's value as `u64::parse` reads it, an optional `+` then
/// decimal digits with leading zeros allowed, strictly before now). Read from the row's own tags, like
/// `filter::SQL_HAS_EXPIRATION`: an `event_tags` probe on `name =
/// 'expiration'` let the planner walk every expiring row on the relay.
#[cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, reason = "SQL is run through D1 only")
)]
pub(super) fn expired(alias: &str, now_ph: &str) -> String {
    // d: the digits after an optional '+'; z: d without leading zeros.
    let v = "json_extract(jt.value, '$[1]')";
    let d = format!("(CASE WHEN substr({v}, 1, 1) = '+' THEN substr({v}, 2) ELSE {v} END)");
    let z = format!("ltrim({d}, '0')");
    format!(
        "COALESCE((SELECT CASE WHEN json_type(jt.value, '$[1]') = 'text' \
             AND {d} <> '' AND {d} NOT GLOB '*[^0-9]*' AND length({z}) <= 18 \
             THEN CAST({z} AS INTEGER) < {now_ph} ELSE 0 END \
           FROM json_each({alias}.tags) jt \
           WHERE json_type(jt.value) = 'array' AND json_array_length(jt.value) >= 2 \
             AND json_extract(jt.value, '$[0]') = 'expiration' ORDER BY jt.key LIMIT 1), 0)"
    )
}

/// The sealed-tags column of a root row `ev` (a JSON array of its `sealed`
/// tags), for [`sealed_inner`] to read.
pub(super) const SEALED_COLUMN: &str =
    "(SELECT json_group_array(json(js.value)) FROM json_each(ev.tags) js \
     WHERE json_type(js.value) = 'array' AND json_extract(js.value, '$[0]') = 'sealed') AS sealed";

/// The id of the original a sealed envelope wraps (ADR-2017), from the JSON
/// array a [`SEALED_COLUMN`] column holds.
///
/// Decided by `nostr_bbs_sealed_original::parse_sealed`, the one definition of
/// a well-formed `sealed` tag, so the relay names the same original the
/// clients open: lowercase, and `None` for a malformed marker.
pub(super) fn sealed_inner(sealed_tags_json: Option<&str>) -> Option<String> {
    let tags: Vec<Vec<String>> = serde_json::from_str(sealed_tags_json?).ok()?;
    nostr_bbs_sealed_original::parse_sealed(&tags).map(|s| s.inner_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_inner_reads_the_first_well_formed_tag() {
        let id = "AB".repeat(32);
        let json = serde_json::json!([["sealed", "nothex", "1"], ["sealed", id, "1"]]).to_string();
        assert_eq!(sealed_inner(Some(&json)), Some("ab".repeat(32)));
        assert_eq!(sealed_inner(Some("[]")), None);
        assert_eq!(sealed_inner(Some("not json")), None);
        assert_eq!(sealed_inner(None), None);
    }
}
