//! `nostr-bbs-emoji-gen` — turn an extracted `emojibase-data` package into
//! the compact emoji catalogue the forum client fetches on demand.
//!
//! The forum client does not compile the Unicode emoji catalogue into its
//! WASM: the picker fetches one static JSON file the first time a member opens
//! "More" or types in the picker's search box. This crate produces that file.
//! It is run by `scripts/gen-emoji-catalogue.sh`, which downloads a pinned
//! `emojibase-data` release, checks its npm integrity hash and calls the
//! binary; the output is committed so the build itself needs no network.
//!
//! # Output format (version 1)
//!
//! ```text
//! {
//!   "v": 1,
//!   "source": "emojibase-data 18.0.0",
//!   "max_version": "15.0",
//!   "groups": [["smileys-emotion", "smileys & emotion"], ...],
//!   "e": [
//!     ["😀", "grinning face", 0, "grinning grinning_face", "cheerful cheery ..."],
//!     ["👋", "waving hand", 1, "wave waving_hand", "hand wave ...", ["👋🏻", ...]],
//!     ...
//!   ]
//! }
//! ```
//!
//! Each row of `e` is `[emoji, name, group index, shortcodes, keywords]` with
//! an optional sixth element listing single-tone skin variants (light to
//! dark). Shortcodes and keywords are space-joined so the file stays small and
//! the client can split lazily. Rows are in Unicode's recommended order.
//!
//! What is dropped, and why:
//! - **Components** (group `component`: tone swatches, hair styles) and the
//!   ungrouped regional-indicator letters: they are building blocks, not
//!   things a member reacts with.
//! - **Anything newer than `max_version`**, including a skin variant newer
//!   than its base: an emoji most readers' devices draw as a box is worse than
//!   no emoji.
//! - **Multi-person skin combinations** (tone pairs such as two people holding
//!   hands in two tones): 25 combinations per base would dominate the file for
//!   little use; the single-tone variants cover the common case.
//!
//! The parsing types here mirror only the fields of `emojibase-data` that are
//! read; unknown fields are ignored so a later emojibase release still parses.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{json, Value};

/// Format version written to `"v"`. The client refuses any other value.
pub const FORMAT_VERSION: u64 = 1;

/// The emojibase group key that holds components (tones, hair), excluded.
const COMPONENT_GROUP_KEY: &str = "component";

/// One emoji record from `en/data.json`.
#[derive(Debug, Deserialize)]
pub struct Record {
    /// Upper-case hex code points joined by `-`; keys the shortcode maps.
    pub hexcode: String,
    /// The fully-qualified emoji string (with any VS16).
    pub emoji: String,
    /// CLDR short name, e.g. `grinning face`.
    pub label: String,
    /// CLDR keywords.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Index into `messages.json` `groups`; absent for regional indicators.
    #[serde(default)]
    pub group: Option<u32>,
    /// Unicode recommended sort order.
    #[serde(default)]
    pub order: Option<u32>,
    /// The Emoji version that introduced this sequence, e.g. `13.1`.
    pub version: f64,
    /// Skin-tone variants.
    #[serde(default)]
    pub skins: Vec<Skin>,
}

/// A skin-tone variant inside a [`Record`].
#[derive(Debug, Deserialize)]
pub struct Skin {
    /// The variant's emoji string.
    pub emoji: String,
    /// Emoji version of this variant (may be newer than its base).
    pub version: f64,
    /// `1`..`5` for a single tone; an array for multi-person combinations.
    #[serde(default)]
    pub tone: Value,
}

/// One group entry from `en/messages.json`.
#[derive(Debug, Deserialize)]
pub struct Group {
    /// Stable key, e.g. `smileys-emotion`.
    pub key: String,
    /// English display text, e.g. `smileys & emotion`.
    pub message: String,
    /// Index referenced by [`Record::group`].
    pub order: u32,
}

/// The parts of `en/messages.json` the generator reads.
#[derive(Debug, Deserialize)]
pub struct Messages {
    /// Top-level emoji groups.
    pub groups: Vec<Group>,
}

/// A shortcode map (`en/shortcodes/*.json`): hexcode → one code or several.
pub type ShortcodeMap = BTreeMap<String, Value>;

/// Errors from [`build`].
#[derive(Debug, PartialEq, Eq)]
pub enum GenError {
    /// `max_version` was not `MAJOR.MINOR`.
    BadVersion(String),
    /// No emoji survived the filters.
    Empty,
}

impl std::fmt::Display for GenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GenError::BadVersion(v) => write!(f, "max version {v:?} is not MAJOR.MINOR"),
            GenError::Empty => write!(f, "no emoji survived the filters"),
        }
    }
}

impl std::error::Error for GenError {}

/// An Emoji version as `(major, minor)`, so `12.1 < 13.0` compares exactly.
fn version_key(v: f64) -> (u32, u32) {
    let tenths = (v * 10.0).round() as u32;
    (tenths / 10, tenths % 10)
}

/// Parse a `MAJOR.MINOR` cap such as `15.0`.
pub fn parse_max_version(s: &str) -> Result<(u32, u32), GenError> {
    let bad = || GenError::BadVersion(s.to_string());
    let (major, minor) = s.split_once('.').ok_or_else(bad)?;
    let major = major.parse::<u32>().map_err(|_| bad())?;
    let minor = minor.parse::<u32>().map_err(|_| bad())?;
    if minor > 9 {
        return Err(bad());
    }
    Ok((major, minor))
}

/// Every shortcode for `hexcode` across `maps`, de-duplicated, first-seen order.
fn shortcodes_for(hexcode: &str, maps: &[&ShortcodeMap]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for map in maps {
        let codes: Vec<String> = match map.get(hexcode) {
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect(),
            _ => Vec::new(),
        };
        for c in codes {
            if !out.contains(&c) {
                out.push(c);
            }
        }
    }
    out
}

/// Build the catalogue JSON value.
///
/// `shortcode_maps` are merged in order (earlier maps' codes come first).
/// `max_version` is the inclusive Emoji version cap, e.g. `"15.0"`.
pub fn build(
    records: &[Record],
    messages: &Messages,
    shortcode_maps: &[&ShortcodeMap],
    source: &str,
    max_version: &str,
) -> Result<Value, GenError> {
    let cap = parse_max_version(max_version)?;

    // Keep every group except components, in emojibase order, and remap the
    // surviving indices so the output's group numbers are contiguous.
    let mut groups: Vec<&Group> = messages
        .groups
        .iter()
        .filter(|g| g.key != COMPONENT_GROUP_KEY)
        .collect();
    groups.sort_by_key(|g| g.order);
    let remap: BTreeMap<u32, usize> = groups
        .iter()
        .enumerate()
        .map(|(i, g)| (g.order, i))
        .collect();

    let mut kept: Vec<&Record> = records
        .iter()
        .filter(|r| r.group.is_some_and(|g| remap.contains_key(&g)))
        .filter(|r| version_key(r.version) <= cap)
        .collect();
    kept.sort_by_key(|r| r.order.unwrap_or(u32::MAX));

    let rows: Vec<Value> = kept
        .iter()
        .map(|r| {
            let group = r.group.and_then(|g| remap.get(&g).copied()).unwrap_or(0);
            let shortcodes = shortcodes_for(&r.hexcode, shortcode_maps).join(" ");
            let mut tags: Vec<&str> = Vec::new();
            for t in &r.tags {
                if !tags.contains(&t.as_str()) {
                    tags.push(t);
                }
            }
            let mut skins: Vec<(u64, &str)> = r
                .skins
                .iter()
                .filter(|s| version_key(s.version) <= cap)
                .filter_map(|s| s.tone.as_u64().map(|t| (t, s.emoji.as_str())))
                .collect();
            skins.sort_by_key(|(t, _)| *t);
            let mut row = vec![
                json!(r.emoji),
                json!(r.label),
                json!(group),
                json!(shortcodes),
                json!(tags.join(" ")),
            ];
            if !skins.is_empty() {
                row.push(json!(skins.iter().map(|(_, e)| *e).collect::<Vec<_>>()));
            }
            Value::Array(row)
        })
        .collect();

    if rows.is_empty() {
        return Err(GenError::Empty);
    }

    Ok(json!({
        "v": FORMAT_VERSION,
        "source": source,
        "max_version": max_version,
        "groups": groups.iter().map(|g| json!([g.key, g.message])).collect::<Vec<_>>(),
        "e": rows,
    }))
}

/// Serialise the catalogue compactly: one row per line, so a regeneration
/// produces a reviewable line diff, at a cost of one byte per emoji.
pub fn to_compact_string(catalogue: &Value) -> String {
    let mut out = String::from("{");
    let obj = catalogue.as_object().cloned().unwrap_or_default();
    let mut first = true;
    for (k, v) in &obj {
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str(&serde_json::to_string(k).unwrap_or_default());
        out.push(':');
        if k == "e" {
            out.push('[');
            let rows = v.as_array().cloned().unwrap_or_default();
            for (i, row) in rows.iter().enumerate() {
                out.push('\n');
                out.push_str(&row.to_string());
                if i + 1 < rows.len() {
                    out.push(',');
                }
            }
            out.push_str("\n]");
        } else {
            out.push_str(&v.to_string());
        }
    }
    out.push_str("}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn messages() -> Messages {
        serde_json::from_value(json!({"groups": [
            {"key": "smileys-emotion", "message": "smileys & emotion", "order": 0},
            {"key": "people-body", "message": "people & body", "order": 1},
            {"key": "component", "message": "components", "order": 2},
            {"key": "flags", "message": "flags", "order": 3},
        ]}))
        .unwrap()
    }

    fn records() -> Vec<Record> {
        serde_json::from_value(json!([
            {"hexcode": "1F600", "emoji": "😀", "label": "grinning face",
             "tags": ["happy", "smile", "happy"], "group": 0, "order": 1, "version": 1.0},
            {"hexcode": "1F44B", "emoji": "👋", "label": "waving hand",
             "tags": ["wave"], "group": 1, "order": 3, "version": 0.6,
             "skins": [
                {"emoji": "👋🏿", "version": 1.0, "tone": 5},
                {"emoji": "👋🏻", "version": 1.0, "tone": 1},
                {"emoji": "👋?", "version": 16.0, "tone": 2},
                {"emoji": "👋👋", "version": 12.0, "tone": [1, 2]}
             ]},
            {"hexcode": "1F3FB", "emoji": "🏻", "label": "light skin tone",
             "group": 2, "order": 4, "version": 1.0},
            {"hexcode": "1F1E6", "emoji": "🇦", "label": "regional indicator A",
             "order": 0, "version": 0.0},
            {"hexcode": "1FAE8", "emoji": "🫨", "label": "shaking face",
             "group": 0, "order": 2, "version": 15.0},
            {"hexcode": "1F642-200D-2194-FE0F", "emoji": "🙂‍↔️", "label": "head shaking horizontally",
             "group": 0, "order": 5, "version": 15.1},
            {"hexcode": "1F3C1", "emoji": "🏁", "label": "chequered flag",
             "group": 3, "order": 6, "version": 0.6},
        ]))
        .unwrap()
    }

    fn maps() -> (ShortcodeMap, ShortcodeMap) {
        let a: ShortcodeMap = serde_json::from_value(
            json!({"1F600": ["grinning", "grinning_face"], "1F44B": "wave"}),
        )
        .unwrap();
        let b: ShortcodeMap =
            serde_json::from_value(json!({"1F600": "grinning", "1F44B": ["wave", "hello"]}))
                .unwrap();
        (a, b)
    }

    fn built() -> Value {
        let (a, b) = maps();
        build(&records(), &messages(), &[&a, &b], "test 1.0", "15.0").unwrap()
    }

    #[test]
    fn drops_components_regional_indicators_and_newer_versions() {
        let cat = built();
        let emoji: Vec<&str> = cat["e"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r[0].as_str().unwrap())
            .collect();
        assert_eq!(emoji, vec!["😀", "🫨", "👋", "🏁"]);
    }

    #[test]
    fn remaps_groups_contiguously_without_components() {
        let cat = built();
        assert_eq!(
            cat["groups"],
            json!([
                ["smileys-emotion", "smileys & emotion"],
                ["people-body", "people & body"],
                ["flags", "flags"]
            ])
        );
        // The flag was group 3 in emojibase; it is group 2 once components go.
        assert_eq!(cat["e"][3][2], json!(2));
    }

    #[test]
    fn merges_shortcodes_and_dedupes_keywords() {
        let cat = built();
        assert_eq!(cat["e"][0][3], json!("grinning grinning_face"));
        assert_eq!(cat["e"][0][4], json!("happy smile"));
        assert_eq!(cat["e"][2][3], json!("wave hello"));
    }

    #[test]
    fn keeps_single_tone_skins_in_tone_order_within_the_cap() {
        let cat = built();
        assert_eq!(cat["e"][2][5], json!(["👋🏻", "👋🏿"]));
        // No skins → no sixth element.
        assert_eq!(cat["e"][0].as_array().unwrap().len(), 5);
    }

    #[test]
    fn cap_is_inclusive_and_exact() {
        assert_eq!(version_key(12.1), (12, 1));
        assert!(version_key(15.0) <= (15, 0));
        assert!(version_key(15.1) > (15, 0));
        let (a, b) = maps();
        let cat = build(&records(), &messages(), &[&a, &b], "t", "15.1").unwrap();
        assert_eq!(cat["e"].as_array().unwrap().len(), 5);
    }

    #[test]
    fn rejects_a_malformed_cap_and_an_empty_result() {
        assert!(parse_max_version("15").is_err());
        assert!(parse_max_version("15.x").is_err());
        assert!(parse_max_version("15.10").is_err());
        let (a, b) = maps();
        assert_eq!(
            build(&[], &messages(), &[&a, &b], "t", "15.0"),
            Err(GenError::Empty)
        );
    }

    #[test]
    fn compact_string_round_trips_one_row_per_line() {
        let cat = built();
        let s = to_compact_string(&cat);
        let back: Value = serde_json::from_str(&s).unwrap();
        assert_eq!(back, cat);
        assert_eq!(s.lines().count(), 4 + 2);
    }
}
