//! The Unicode emoji catalogue behind the shared emoji picker: parsing,
//! search and category grouping (pure), plus the on-demand loader.
//!
//! ## Why the catalogue is fetched, not compiled in
//!
//! Compiling a full emoji table into the forum WASM costs every visitor on
//! every page load, for a picker most of them open rarely. The catalogue is
//! therefore a static asset (`assets/emoji/emoji-<cap>.json` in the forum
//! client, served at `<base>/emoji/`), generated from emojibase-data by
//! `nostr-bbs-emoji-gen` and fetched the first time a member opens "More" or
//! types in the picker's search box. It is parsed once and kept for the
//! session ([`loader`]). The quick sets below stay compiled in, so the first
//! tier of the picker works with no fetch at all, offline included.
//!
//! The file format is documented on `nostr-bbs-emoji-gen`; [`parse_catalogue`]
//! is its reader and refuses any other format version.
//!
//! ## Search ranking
//!
//! [`EmojiCatalogue::search`] is case-insensitive, ignores surrounding colons
//! (`:+1:` finds 👍) and treats a multi-word query as "every word must match".
//! Results rank by tier, best first:
//!
//! 1. the whole query is one of the emoji's shortcodes (`tada`, `+1`);
//! 2. the whole query is the emoji's name (`red heart`);
//! 3. the name starts with the query (`red h` → red heart);
//! 4. every word is a prefix of a name word, keyword or shortcode
//!    (`happy` → 😀 through its CLDR keyword);
//! 5. every word occurs somewhere (substring).
//!
//! Within a tier, fewer weak words rank first, then Unicode's own order, so
//! the familiar face wins over an obscure one with the same keyword.

pub mod loader;

use crate::stores::custom_emoji::normalise_custom_emoji;

/// The catalogue file format this client reads (`"v"` in the file).
pub const CATALOGUE_FORMAT_VERSION: u64 = 1;

/// Base-relative path of the catalogue asset; pass through
/// [`crate::base_href`] to build the URL. The Emoji version cap is in the
/// name, so moving the cap changes the URL and no stale copy is reused.
pub const CATALOGUE_PATH: &str = "/emoji/emoji-15.0.json";

/// The composer's quick row: the first tier of its picker, compiled in.
pub const COMPOSER_QUICK: &[&str] = &[
    "\u{1F44D}",
    "\u{2764}\u{FE0F}",
    "\u{1F602}",
    "\u{1F525}",
    "\u{1F389}",
    "\u{1F440}",
    "\u{1F4AF}",
    "\u{1F64C}",
    "\u{1F60D}",
    "\u{1F914}",
    "\u{1F44F}",
    "\u{1F680}",
    "\u{2728}",
    "\u{1F60E}",
    "\u{1F64F}",
    "\u{1F631}",
    "\u{1F60A}",
    "\u{1F4A1}",
    "\u{1F3AF}",
    "\u{1F48E}",
    "\u{1F30E}",
    "\u{1F4AC}",
    "\u{1F4AA}",
    "\u{1F308}",
];

/// The reaction bar's quick row: the first tier of its picker, compiled in.
pub const REACTION_QUICK: &[&str] = &[
    "\u{1F44D}",
    "\u{2764}\u{FE0F}",
    "\u{1F602}",
    "\u{1F525}",
    "\u{1F389}",
    "\u{1F440}",
    "\u{1F4AF}",
    "\u{1F64C}",
];

/// Most results [`EmojiCatalogue::search`] callers are expected to render.
pub const DEFAULT_SEARCH_LIMIT: usize = 96;

/// Number of skin tones a variant list carries when complete (light → dark).
pub const SKIN_TONES: usize = 5;

/// One emoji in the catalogue.
#[derive(Debug, Clone, PartialEq)]
pub struct EmojiEntry {
    /// The fully-qualified emoji string, as published in a reaction.
    pub emoji: String,
    /// CLDR short name, lower case (`grinning face`).
    pub name: String,
    /// Index into [`EmojiCatalogue::groups`].
    pub group: usize,
    /// Shortcodes without colons (`grinning`, `+1`).
    pub shortcodes: Vec<String>,
    /// CLDR keywords, lower case.
    pub keywords: Vec<String>,
    /// Single-tone skin variants, light to dark; empty when none.
    pub skins: Vec<String>,
}

impl EmojiEntry {
    /// The emoji in skin tone `tone` (`1..=5`), or the base emoji when `tone`
    /// is 0, out of range, or the entry has no complete set of variants.
    pub fn with_tone(&self, tone: u8) -> &str {
        let t = tone as usize;
        if (1..=SKIN_TONES).contains(&t) && self.skins.len() == SKIN_TONES {
            &self.skins[t - 1]
        } else {
            &self.emoji
        }
    }
}

/// One category of the catalogue.
#[derive(Debug, Clone, PartialEq)]
pub struct EmojiGroup {
    /// Stable key (`smileys-emotion`).
    pub key: String,
    /// English label (`smileys & emotion`).
    pub label: String,
    /// The group's first emoji, used as its tab icon.
    pub icon: String,
    /// Range of [`EmojiCatalogue::entries`] in this group (entries are
    /// grouped contiguously in Unicode order).
    pub start: usize,
    /// End of the range (exclusive).
    pub end: usize,
}

/// The parsed catalogue.
#[derive(Debug, Clone, PartialEq)]
pub struct EmojiCatalogue {
    /// Provenance recorded by the generator (`emojibase-data 18.0.0`).
    pub source: String,
    /// The Emoji version cap the file was generated with (`15.0`).
    pub max_version: String,
    /// Categories, in display order.
    pub groups: Vec<EmojiGroup>,
    /// Every emoji, grouped by category in Unicode order.
    pub entries: Vec<EmojiEntry>,
}

/// Why a catalogue file was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogueError {
    /// Not JSON, or not the expected shape.
    Malformed(String),
    /// A format version this client does not read.
    UnsupportedVersion(u64),
    /// Parsed, but held no usable emoji.
    Empty,
}

impl std::fmt::Display for CatalogueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CatalogueError::Malformed(m) => write!(f, "malformed emoji catalogue: {m}"),
            CatalogueError::UnsupportedVersion(v) => {
                write!(f, "unsupported emoji catalogue version {v}")
            }
            CatalogueError::Empty => write!(f, "emoji catalogue is empty"),
        }
    }
}

impl std::error::Error for CatalogueError {}

fn words(s: &str) -> Vec<String> {
    s.split_whitespace().map(str::to_lowercase).collect()
}

/// Parse a catalogue file (format version [`CATALOGUE_FORMAT_VERSION`]).
///
/// The file is a same-origin static asset, but it is still input: a row whose
/// emoji would be refused as a reaction (see
/// [`normalise_custom_emoji`]), or whose group does not exist, is dropped
/// rather than trusted, and skin variants are held to the same rule.
pub fn parse_catalogue(json: &str) -> Result<EmojiCatalogue, CatalogueError> {
    use serde_json::Value;
    let root: Value =
        serde_json::from_str(json).map_err(|e| CatalogueError::Malformed(e.to_string()))?;
    let v = root.get("v").and_then(Value::as_u64).unwrap_or(0);
    if v != CATALOGUE_FORMAT_VERSION {
        return Err(CatalogueError::UnsupportedVersion(v));
    }
    let str_field = |k: &str| {
        root.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let raw_groups = root
        .get("groups")
        .and_then(Value::as_array)
        .ok_or_else(|| CatalogueError::Malformed("missing groups".into()))?;
    let group_meta: Vec<(String, String)> = raw_groups
        .iter()
        .map(|g| {
            let key = g.get(0).and_then(Value::as_str).unwrap_or_default();
            let label = g.get(1).and_then(Value::as_str).unwrap_or(key);
            (key.to_string(), label.to_string())
        })
        .collect();
    let rows = root
        .get("e")
        .and_then(Value::as_array)
        .ok_or_else(|| CatalogueError::Malformed("missing e".into()))?;

    // Bucket rows by group, preserving file order inside each bucket, so the
    // entries end up contiguous per group even if a file interleaves them.
    let mut buckets: Vec<Vec<EmojiEntry>> = vec![Vec::new(); group_meta.len()];
    for row in rows {
        let Some(cells) = row.as_array() else {
            continue;
        };
        let text = |i: usize| cells.get(i).and_then(Value::as_str).unwrap_or_default();
        let Some(emoji) = normalise_custom_emoji(text(0)) else {
            continue;
        };
        let Some(group) = cells
            .get(2)
            .and_then(Value::as_u64)
            .map(|g| g as usize)
            .filter(|g| *g < group_meta.len())
        else {
            continue;
        };
        let skins: Vec<String> = cells
            .get(5)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .filter_map(normalise_custom_emoji)
                    .collect()
            })
            .unwrap_or_default();
        buckets[group].push(EmojiEntry {
            emoji,
            name: text(1).to_lowercase(),
            group,
            shortcodes: words(text(3)),
            keywords: words(text(4)),
            skins,
        });
    }

    let mut groups = Vec::new();
    let mut entries = Vec::new();
    for ((key, label), bucket) in group_meta.into_iter().zip(buckets) {
        if bucket.is_empty() {
            continue;
        }
        let index = groups.len();
        let start = entries.len();
        let icon = bucket[0].emoji.clone();
        entries.extend(bucket.into_iter().map(|mut e| {
            e.group = index;
            e
        }));
        groups.push(EmojiGroup {
            key,
            label,
            icon,
            start,
            end: entries.len(),
        });
    }
    if entries.is_empty() {
        return Err(CatalogueError::Empty);
    }
    Ok(EmojiCatalogue {
        source: str_field("source"),
        max_version: str_field("max_version"),
        groups,
        entries,
    })
}

/// Split a search box's text into lower-case words, dropping the colons a
/// member types around a shortcode (`:tada:`). Empty words are removed.
pub fn query_words(query: &str) -> Vec<String> {
    query
        .split_whitespace()
        .map(|w| w.trim_matches(':').to_lowercase())
        .filter(|w| !w.is_empty())
        .collect()
}

/// How well one query word matches an entry; lower is better.
fn word_tier(entry: &EmojiEntry, word: &str) -> Option<u8> {
    if entry.shortcodes.iter().any(|s| s == word) {
        return Some(0);
    }
    if entry.name.starts_with(word) {
        return Some(1);
    }
    let prefix = |s: &String| s.starts_with(word);
    if entry.name.split(' ').any(|w| w.starts_with(word))
        || entry.keywords.iter().any(prefix)
        || entry.shortcodes.iter().any(prefix)
    {
        return Some(2);
    }
    let contains = |s: &String| s.contains(word);
    if entry.name.contains(word)
        || entry.keywords.iter().any(contains)
        || entry.shortcodes.iter().any(contains)
    {
        return Some(3);
    }
    None
}

/// Rank `entry` for the query `words` (see the module docs), or `None` when
/// some word does not match at all. Lower sorts first.
pub fn rank(entry: &EmojiEntry, words: &[String]) -> Option<(u8, u32)> {
    if words.is_empty() {
        return None;
    }
    let phrase = words.join(" ");
    let snake = words.join("_");
    if entry.shortcodes.iter().any(|s| *s == phrase || *s == snake) {
        return Some((0, 0));
    }
    if entry.name == phrase {
        return Some((1, 0));
    }
    if entry.name.starts_with(&phrase) {
        return Some((2, 0));
    }
    let mut worst = 0u8;
    let mut total = 0u32;
    for w in words {
        let t = word_tier(entry, w)?;
        worst = worst.max(t);
        total += u32::from(t);
    }
    // Every word at least a prefix → tier 3; any substring-only word → tier 4.
    Some((if worst <= 2 { 3 } else { 4 }, total))
}

impl EmojiCatalogue {
    /// The entries of group `index` (empty when out of range).
    pub fn group_entries(&self, index: usize) -> &[EmojiEntry] {
        self.groups
            .get(index)
            .map(|g| &self.entries[g.start..g.end])
            .unwrap_or(&[])
    }

    /// Search the whole catalogue; at most `limit` results, best first.
    /// An empty or colon-only query returns nothing.
    pub fn search(&self, query: &str, limit: usize) -> Vec<&EmojiEntry> {
        let words = query_words(query);
        if words.is_empty() {
            return Vec::new();
        }
        let mut hits: Vec<((u8, u32), usize)> = self
            .entries
            .iter()
            .enumerate()
            .filter_map(|(i, e)| rank(e, &words).map(|r| (r, i)))
            .collect();
        hits.sort();
        hits.into_iter()
            .take(limit)
            .map(|(_, i)| &self.entries[i])
            .collect()
    }

    /// The entry for an exact emoji string, base or skin variant.
    pub fn find(&self, emoji: &str) -> Option<&EmojiEntry> {
        self.entries
            .iter()
            .find(|e| e.emoji == emoji || e.skins.iter().any(|s| s == emoji))
    }
}

#[cfg(test)]
mod tests;
