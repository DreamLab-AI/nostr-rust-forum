//! The one reading of an addressable coordinate (`<kind>:<pubkey>:<d>`) and of
//! an event id, for every place in the relay and the core that acts on one.
//!
//! A kind-5 deletion names what it deletes by `e` (an event id) and by `a` (a
//! NIP-01 coordinate). The relay used to read the same `a` value two ways: the
//! governance protection (KF-44) parsed its kind as an integer, the deleter as
//! a decimal number, so `31403.0` or `3.1403e4` passed the protection and was
//! then deleted as kind 31403 (review r13, R13-1). A client folding the stored
//! kind-5 reads it a third way. The fix is one parser, strict enough that no
//! two readers can disagree: a coordinate is acted on only in its canonical
//! spelling, and anything else is malformed for everyone.
//!
//! Canonical form:
//!
//! - **kind**: plain ASCII decimal digits, no sign, point, exponent, leading
//!   zero (except `0` itself) or whitespace, fitting a `u64`;
//! - **pubkey**: exactly 64 lower-case hex digits;
//! - **d**: everything after the second colon, as NIP-01 splits only twice
//!   (it may be empty, and may itself contain colons).
//!
//! An event id is canonical when it is 64 lower-case hex digits, the form the
//! relay stores and compares exactly.

use crate::event::NostrEvent;

/// A coordinate in canonical form, borrowed from the text it was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Coordinate<'a> {
    /// The event kind.
    pub kind: u64,
    /// The author: 64 lower-case hex digits.
    pub pubkey: &'a str,
    /// The `d` identifier: everything after the second colon.
    pub d: &'a str,
}

/// Why a coordinate is not in canonical form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CoordinateError {
    /// Fewer than two colons: there is no `d` part.
    #[error("coordinate has fewer than three colon-separated parts")]
    MissingPart,
    /// The kind is not plain decimal digits without a leading zero, or does
    /// not fit a `u64`.
    #[error("coordinate kind is not a canonical decimal integer")]
    Kind,
    /// The pubkey is not 64 lower-case hex digits.
    #[error("coordinate pubkey is not 64 lower-case hex digits")]
    Pubkey,
}

/// Whether `s` is 64 lower-case hex digits: a canonical event id or pubkey.
///
/// ```
/// use nostr_bbs_core::coordinate::is_lower_hex64;
/// assert!(is_lower_hex64(&"0123456789abcdef".repeat(4)));
/// assert!(!is_lower_hex64(&"0123456789ABCDEF".repeat(4)));
/// assert!(!is_lower_hex64(&format!(" {}", "a".repeat(63))));
/// ```
pub fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether `s` is a kind in canonical spelling, returning it.
fn canonical_kind(s: &str) -> Option<u64> {
    let plain = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let no_leading_zero = s == "0" || !s.starts_with('0');
    if plain && no_leading_zero {
        s.parse::<u64>().ok()
    } else {
        None
    }
}

/// Parse a coordinate that must be in canonical form.
///
/// ```
/// use nostr_bbs_core::coordinate::{parse_coordinate, CoordinateError};
/// let pk = "ab".repeat(32);
/// let raw = format!("31403:{pk}:case:with:colons");
/// let c = parse_coordinate(&raw).unwrap();
/// assert_eq!((c.kind, c.pubkey, c.d), (31403, pk.as_str(), "case:with:colons"));
/// assert_eq!(parse_coordinate(&format!("10002:{pk}:")).unwrap().d, "");
/// for kind in ["31403.0", "3.1403e4", "+31403", "031403", " 31403"] {
///     assert_eq!(
///         parse_coordinate(&format!("{kind}:{pk}:case")),
///         Err(CoordinateError::Kind)
///     );
/// }
/// assert_eq!(
///     parse_coordinate(&format!("31403:{}:case", pk.to_uppercase())),
///     Err(CoordinateError::Pubkey)
/// );
/// ```
pub fn parse_coordinate(raw: &str) -> Result<Coordinate<'_>, CoordinateError> {
    let mut parts = raw.splitn(3, ':');
    let (Some(kind), Some(pubkey), Some(d)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(CoordinateError::MissingPart);
    };
    let kind = canonical_kind(kind).ok_or(CoordinateError::Kind)?;
    if !is_lower_hex64(pubkey) {
        return Err(CoordinateError::Pubkey);
    }
    Ok(Coordinate { kind, pubkey, d })
}

/// The reason a relay gives for a kind-5 that names a target in a form it
/// would not act on exactly: an `e` value that is not a canonical event id,
/// or an `a` value that is not a canonical coordinate. Refused whole, before
/// storage, for every signer: storing it would let a client that reads the
/// value leniently (lower-casing, trimming, a decimal kind) hide an event the
/// relay never deleted, and before R13-1 the relay itself read `a` two ways.
pub const DELETION_TARGET_MALFORMED: &str = "invalid: deletion_target_malformed";

/// The `e` and `a` values a kind-5 names (tags with a value; a bare `["e"]`
/// names nothing), in tag order.
fn deletion_values<'a>(deletion: &'a NostrEvent, name: &'a str) -> impl Iterator<Item = &'a str> {
    deletion
        .tags
        .iter()
        .filter(move |t| t.len() >= 2 && t[0] == name)
        .map(|t| t[1].as_str())
}

/// `Some(`[`DELETION_TARGET_MALFORMED`]`)` when a kind-5 names any `e` id or
/// `a` coordinate that is not canonical; `None` for any other kind.
///
/// ```
/// use nostr_bbs_core::coordinate::{deletion_target_refusal, DELETION_TARGET_MALFORMED};
/// use nostr_bbs_core::event::NostrEvent;
/// let kind5 = |tags: Vec<Vec<String>>| NostrEvent {
///     id: String::new(), pubkey: String::new(), created_at: 0, kind: 5,
///     tags, content: String::new(), sig: String::new(),
/// };
/// let pk = "ab".repeat(32);
/// let ok = kind5(vec![vec!["a".into(), format!("30023:{pk}:post")]]);
/// assert_eq!(deletion_target_refusal(&ok), None);
/// let bad = kind5(vec![vec!["a".into(), format!("30023.0:{pk}:post")]]);
/// assert_eq!(deletion_target_refusal(&bad), Some(DELETION_TARGET_MALFORMED));
/// let upper = kind5(vec![vec!["e".into(), "AB".repeat(32)]]);
/// assert_eq!(deletion_target_refusal(&upper), Some(DELETION_TARGET_MALFORMED));
/// ```
pub fn deletion_target_refusal(deletion: &NostrEvent) -> Option<&'static str> {
    if deletion.kind != 5 {
        return None;
    }
    let bad_e = deletion_values(deletion, "e").any(|id| !is_lower_hex64(id));
    let bad_a = deletion_values(deletion, "a").any(|a| parse_coordinate(a).is_err());
    (bad_e || bad_a).then_some(DELETION_TARGET_MALFORMED)
}

/// The coordinates a kind-5 names by `a`, each read by [`parse_coordinate`];
/// a value that is not canonical is skipped (a relay refuses such a kind-5
/// first, with [`deletion_target_refusal`]).
pub fn deletion_coordinates(deletion: &NostrEvent) -> Vec<Coordinate<'_>> {
    deletion_values(deletion, "a")
        .filter_map(|a| parse_coordinate(a).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PK: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn canonical_coordinates_parse_and_keep_colons_in_d() {
        for (raw, kind, d) in [
            (format!("0:{PK}:"), 0, ""),
            (format!("3:{PK}:"), 3, ""),
            (
                format!("30023:{PK}:room:2026:notes"),
                30_023,
                "room:2026:notes",
            ),
            (format!("31403:{PK}:vc-elev-x"), 31_403, "vc-elev-x"),
            (format!("31403:{PK}:case:"), 31_403, "case:"),
        ] {
            assert_eq!(
                parse_coordinate(&raw),
                Ok(Coordinate {
                    kind,
                    pubkey: PK,
                    d
                }),
                "{raw}"
            );
        }
    }

    #[test]
    fn every_lenient_spelling_is_malformed() {
        for kind in [
            "31403.0",
            "3.1403e4",
            "31403e0",
            "31403.000",
            "031403",
            "00",
            "+31403",
            "-1",
            " 31403",
            "31403 ",
            "0x7aab",
            "7aab",
            "",
            "３１４０３",
            "٣١٤٠٣",
            "99999999999999999999999",
        ] {
            assert_eq!(
                parse_coordinate(&format!("{kind}:{PK}:d")),
                Err(CoordinateError::Kind),
                "{kind:?}"
            );
        }
        for pk in [
            PK.to_uppercase(),
            format!(" {}", &PK[..63]),
            PK[..63].to_string(),
            format!("{PK}a"),
            String::new(),
        ] {
            assert_eq!(
                parse_coordinate(&format!("31403:{pk}:d")),
                Err(CoordinateError::Pubkey),
                "{pk:?}"
            );
        }
        for raw in ["31403", &format!("31403:{PK}"), ""] {
            assert_eq!(parse_coordinate(raw), Err(CoordinateError::MissingPart));
        }
    }

    #[test]
    fn a_kind5_is_refused_for_any_malformed_target_and_only_a_kind5() {
        let ev = |kind: u64, tags: Vec<Vec<&str>>| NostrEvent {
            id: String::new(),
            pubkey: String::new(),
            created_at: 0,
            kind,
            tags: tags
                .into_iter()
                .map(|t| t.into_iter().map(String::from).collect())
                .collect(),
            content: String::new(),
            sig: String::new(),
        };
        let id = "1".repeat(64);
        let a = format!("1:{PK}:");
        assert_eq!(
            deletion_target_refusal(&ev(5, vec![vec!["e", &id], vec!["a", &a]])),
            None
        );
        assert_eq!(
            deletion_target_refusal(&ev(5, vec![vec!["e"], vec!["a"]])),
            None
        );
        let upper = id.replace('1', "A");
        assert_eq!(
            deletion_target_refusal(&ev(5, vec![vec!["e", &id], vec!["e", &upper]])),
            Some(DELETION_TARGET_MALFORMED)
        );
        assert_eq!(
            deletion_target_refusal(&ev(1, vec![vec!["e", "junk"], vec!["a", "junk"]])),
            None
        );
        let good = format!("31403:{PK}:c");
        let k5 = ev(5, vec![vec!["a", &good], vec!["a", "junk"]]);
        assert_eq!(
            deletion_coordinates(&k5),
            vec![Coordinate {
                kind: 31_403,
                pubkey: PK,
                d: "c"
            }]
        );
    }
}
