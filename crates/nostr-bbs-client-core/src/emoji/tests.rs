//! Tests for the catalogue reader and search, over a small fixture and over
//! the committed catalogue itself.
//!
//! The committed file is pulled in with `include_str!` HERE ONLY: this module
//! is `#[cfg(test)]`, so the catalogue never reaches the WASM bundle, which is
//! the whole point of fetching it.

use super::*;
use crate::dm::rumors::MAX_REACTION_CHARS;
use crate::stores::custom_emoji::MAX_EMOJI_CHARS;

/// The committed catalogue asset, as served at `<base>/emoji/`.
const COMMITTED: &str =
    include_str!("../../../nostr-bbs-forum-client/assets/emoji/emoji-15.0.json");

fn committed() -> EmojiCatalogue {
    parse_catalogue(COMMITTED).expect("committed catalogue parses")
}

const FIXTURE: &str = r#"{"v":1,"source":"fixture","max_version":"15.0",
"groups":[["smileys-emotion","smileys & emotion"],["people-body","people & body"],["empty","empty"]],
"e":[
["😀","grinning face",0,"grinning grinning_face","cheerful face grin happy smile"],
["😂","face with tears of joy",0,"joy","face joy laugh tear"],
["👋","waving hand",1,"wave","hand wave waving",["👋🏻","👋🏼","👋🏽","👋🏾","👋🏿"]],
["👍","thumbs up",1,"thumbsup +1 yes","hand thumb up"],
["😃","grinning face with big eyes",0,"smiley","face happy mouth open smile"],
["bad row with spaces",0,0,"",""],
["🙂",0,9,"",""],
["❤️","red heart",0,"heart red_heart","heart love"]
]}"#;

fn fixture() -> EmojiCatalogue {
    parse_catalogue(FIXTURE).expect("fixture parses")
}

fn first(cat: &EmojiCatalogue, q: &str) -> String {
    cat.search(q, 10)
        .first()
        .map(|e| e.emoji.clone())
        .unwrap_or_default()
}

// -- parsing ------------------------------------------------------------------

#[test]
fn parse_groups_entries_contiguously_and_drops_bad_rows() {
    let cat = fixture();
    // The invalid emoji row and the out-of-range group row are gone, and the
    // empty group is not offered as a tab.
    assert_eq!(cat.entries.len(), 6);
    assert_eq!(cat.groups.len(), 2);
    let smileys: Vec<&str> = cat
        .group_entries(0)
        .iter()
        .map(|e| e.emoji.as_str())
        .collect();
    assert_eq!(smileys, vec!["😀", "😂", "😃", "❤️"]);
    let people: Vec<&str> = cat
        .group_entries(1)
        .iter()
        .map(|e| e.emoji.as_str())
        .collect();
    assert_eq!(people, vec!["👋", "👍"]);
    assert_eq!(cat.groups[1].icon, "👋");
    assert!(cat.group_entries(7).is_empty());
}

#[test]
fn parse_refuses_other_versions_and_garbage() {
    assert_eq!(
        parse_catalogue(r#"{"v":2,"groups":[],"e":[]}"#),
        Err(CatalogueError::UnsupportedVersion(2))
    );
    assert!(matches!(
        parse_catalogue("<!DOCTYPE html><title>404</title>"),
        Err(CatalogueError::Malformed(_))
    ));
    assert_eq!(
        parse_catalogue(r#"{"v":1,"groups":[["a","a"]],"e":[]}"#),
        Err(CatalogueError::Empty)
    );
}

#[test]
fn with_tone_picks_the_variant_or_falls_back() {
    let cat = fixture();
    let wave = cat.find("👋").unwrap();
    assert_eq!(wave.with_tone(0), "👋");
    assert_eq!(wave.with_tone(1), "👋🏻");
    assert_eq!(wave.with_tone(5), "👋🏿");
    assert_eq!(wave.with_tone(6), "👋");
    let joy = cat.find("😂").unwrap();
    assert_eq!(joy.with_tone(3), "😂");
    // A skin variant finds its base entry.
    assert_eq!(cat.find("👋🏽").unwrap().emoji, "👋");
}

// -- search -------------------------------------------------------------------

#[test]
fn query_words_strip_colons_and_case() {
    assert_eq!(query_words("  :Tada:  "), vec!["tada"]);
    assert_eq!(query_words("Red  HEART"), vec!["red", "heart"]);
    assert!(query_words(" :: ").is_empty());
}

#[test]
fn exact_shortcode_beats_everything() {
    let cat = fixture();
    assert_eq!(first(&cat, ":+1:"), "👍");
    assert_eq!(first(&cat, "thumbsup"), "👍");
    assert_eq!(first(&cat, "joy"), "😂");
    // `heart` is a shortcode of ❤️ and only a keyword elsewhere.
    assert_eq!(first(&cat, "heart"), "❤️");
}

#[test]
fn name_match_beats_keyword_prefix() {
    let cat = fixture();
    assert_eq!(first(&cat, "red heart"), "❤️");
    assert_eq!(first(&cat, "Grinning Face"), "😀");
    // Name prefix: "grinning face with" only matches the big-eyes face.
    assert_eq!(first(&cat, "grinning face w"), "😃");
}

#[test]
fn keywords_find_emoji_their_names_do_not_mention() {
    let cat = fixture();
    let happy: Vec<&str> = cat
        .search("happy", 10)
        .iter()
        .map(|e| e.emoji.as_str())
        .collect();
    // Both carry the keyword; Unicode order breaks the tie.
    assert_eq!(happy, vec!["😀", "😃"]);
}

#[test]
fn every_word_must_match_and_substrings_rank_last() {
    let cat = fixture();
    assert!(cat.search("happy hand", 10).is_empty());
    let hits: Vec<&str> = cat
        .search("ear", 10)
        .iter()
        .map(|e| e.emoji.as_str())
        .collect();
    // "ear" is only ever a substring (tears, heart) — still found.
    assert!(hits.contains(&"😂") && hits.contains(&"❤️"));
    // A prefix match outranks a substring match.
    let hits: Vec<&str> = cat
        .search("wav", 10)
        .iter()
        .map(|e| e.emoji.as_str())
        .collect();
    assert_eq!(hits, vec!["👋"]);
}

#[test]
fn search_respects_the_limit_and_empty_queries() {
    let cat = fixture();
    assert_eq!(cat.search("face", 2).len(), 2);
    assert!(cat.search("", 10).is_empty());
    assert!(cat.search("   ", 10).is_empty());
}

// -- the committed catalogue -------------------------------------------------

#[test]
fn committed_catalogue_is_the_expected_release_and_cap() {
    let cat = committed();
    assert_eq!(cat.max_version, "15.0");
    assert!(cat.source.starts_with("emojibase-data "), "{}", cat.source);
    // Emoji 15.0 has ~1,870 fully-qualified non-component base sequences.
    assert!(
        (1_800..2_000).contains(&cat.entries.len()),
        "{} entries",
        cat.entries.len()
    );
    let keys: Vec<&str> = cat.groups.iter().map(|g| g.key.as_str()).collect();
    assert_eq!(
        keys,
        vec![
            "smileys-emotion",
            "people-body",
            "animals-nature",
            "food-drink",
            "travel-places",
            "activities",
            "objects",
            "symbols",
            "flags"
        ]
    );
}

#[test]
fn committed_catalogue_fits_every_reaction_and_custom_emoji_cap() {
    let cat = committed();
    let mut longest = 0;
    for e in &cat.entries {
        for s in std::iter::once(&e.emoji).chain(e.skins.iter()) {
            let n = s.chars().count();
            longest = longest.max(n);
            assert!(n <= MAX_REACTION_CHARS, "{s:?} is {n} chars");
            assert!(n <= MAX_EMOJI_CHARS, "{s:?} is {n} chars");
            assert_eq!(normalise_custom_emoji(s).as_deref(), Some(s.as_str()));
        }
    }
    // The longest standard sequences (kiss/couple with tones) are ~10 scalars.
    assert!(longest <= 10, "longest sequence {longest}");
}

#[test]
fn committed_catalogue_has_no_components_or_newer_emoji() {
    let cat = committed();
    // Skin-tone swatches and hair components are building blocks, not picks.
    for c in ["\u{1F3FB}", "\u{1F3FF}", "\u{1F9B0}"] {
        assert!(cat.find(c).is_none(), "{c:?} should be excluded");
    }
    // Emoji 15.1 (head shaking horizontally) and 16.0 (face with bags under
    // eyes) are beyond the cap; 15.0 (shaking face) is inside it.
    assert!(cat.find("\u{1F642}\u{200D}\u{2194}\u{FE0F}").is_none());
    assert!(cat.find("\u{1FAE9}").is_none());
    assert!(cat.find("\u{1FAE8}").is_some());
}

#[test]
fn committed_catalogue_contains_both_quick_sets_byte_for_byte() {
    // A pick from "More" must land in the same reaction pill as the quick row,
    // so the quick sets have to be the catalogue's exact strings (❤️ with VS16).
    let cat = committed();
    for q in COMPOSER_QUICK.iter().chain(REACTION_QUICK.iter()) {
        assert!(
            cat.entries.iter().any(|e| e.emoji == *q),
            "{q:?} missing from the catalogue"
        );
    }
}

#[test]
fn committed_catalogue_search_finds_what_members_type() {
    let cat = committed();
    assert_eq!(first(&cat, ":+1:"), "\u{1F44D}");
    assert_eq!(first(&cat, "thumbsup"), "\u{1F44D}");
    assert_eq!(first(&cat, "tada"), "\u{1F389}");
    assert_eq!(first(&cat, "red heart"), "\u{2764}\u{FE0F}");
    assert_eq!(first(&cat, "JOY"), "\u{1F602}");
    let happy: Vec<&str> = cat
        .search("happy", DEFAULT_SEARCH_LIMIT)
        .iter()
        .map(|e| e.emoji.as_str())
        .collect();
    assert!(happy.contains(&"\u{1F600}"), "happy → {happy:?}");
    // Skin tones: the waving hand carries all five.
    assert_eq!(cat.find("\u{1F44B}").unwrap().skins.len(), SKIN_TONES);
}
