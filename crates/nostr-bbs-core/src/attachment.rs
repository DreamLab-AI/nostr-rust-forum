//! Forum attachments: the one table of accepted file types, size limits,
//! object names and content checks.
//!
//! The composer (before it offers to upload) and the pod worker (before it
//! stores) both read this module, so a file the composer accepts is a file
//! the worker accepts. Everything here is pure: no clock, no DOM, no Worker
//! types.
//!
//! Three families exist:
//!
//! - **Pictures**: judged by media type ([`COMPOSER_PICTURE_TYPES`],
//!   [`ZONE_PICTURE_TYPES`]). The composer re-encodes them before upload.
//! - **Videos** ([`Kind::Video`]): zone containers only, removed
//!   [`VIDEO_LIFETIME_SECS`] after upload.
//! - **EPUB books** ([`Kind::Epub`]): zone containers only, served only as a
//!   download.
//!
//! A video or EPUB is recognised by its file extension AND its first bytes
//! ([`magic_matches`]), never by the browser's media type: browsers report an
//! `.epub` as `application/epub+zip`, `application/octet-stream` or nothing.
//!
//! Object names for both follow
//! `^[0-9]{13}-[0-9a-f]{4}-[A-Za-z0-9._-]{1,48}\.(mp4|m4v|webm|mov|epub)$`.
//! A video's name carries its upload time in milliseconds, which fixes its
//! expiry.
//!
//! ```
//! use nostr_bbs_core::attachment::{kind_for_name, Kind};
//!
//! let kind = kind_for_name("War and Peace.EPUB").unwrap();
//! assert_eq!(kind, Kind::Epub);
//! assert_eq!(kind.canonical_type(), "application/epub+zip");
//! assert_eq!(kind.max_bytes(), 20 * 1024 * 1024);
//! ```

/// One mebibyte, the unit the limits are stated in (shown to users as "MB").
pub const MIB: u64 = 1024 * 1024;

/// Largest picture the composer takes, before it re-encodes it: 5 MiB.
pub const PICTURE_MAX_BYTES: u64 = 5 * MIB;

/// Largest video accepted: 40 MiB.
pub const VIDEO_MAX_BYTES: u64 = 40 * MIB;

/// Largest EPUB accepted: 20 MiB.
pub const EPUB_MAX_BYTES: u64 = 20 * MIB;

/// Smallest body accepted as a video. A real clip is far larger; the floor
/// stops a flood of 12-byte "videos" that pass the magic check, each costing
/// an expiry row and a sweep delete.
pub const VIDEO_MIN_BYTES: u64 = 1024;

/// A video is removed this long after the time in its name: 14 days.
pub const VIDEO_LIFETIME_SECS: u64 = 14 * 24 * 60 * 60;

/// Media types the composer takes as a picture.
pub const COMPOSER_PICTURE_TYPES: &[&str] = &["image/jpeg", "image/png", "image/webp", "image/gif"];

/// Raster types stored in, and served inline from, a zone container: the
/// composer's plus AVIF. SVG is deliberately absent: it is an active document
/// type.
pub const ZONE_PICTURE_TYPES: &[&str] = &[
    "image/jpeg",
    "image/png",
    "image/webp",
    "image/gif",
    "image/avif",
];

/// How many leading bytes of a file [`magic_matches`] can need: an EPUB's
/// first ZIP entry may carry an extra field of up to 65,535 bytes before the
/// `mimetype` contents.
pub const MAGIC_HEAD_BYTES: usize = 58 + u16::MAX as usize;

/// The video containers accepted, by extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Video {
    /// `.mp4` and `.m4v`: `video/mp4`.
    Mp4,
    /// `.webm`: `video/webm`.
    WebM,
    /// `.mov`: `video/quicktime`.
    QuickTime,
}

/// The attachment kinds beyond raster pictures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A video file.
    Video(Video),
    /// An EPUB book (`application/epub+zip`).
    Epub,
}

impl Kind {
    /// The one `Content-Type` accepted and served for this kind.
    pub fn canonical_type(self) -> &'static str {
        match self {
            Kind::Video(Video::Mp4) => "video/mp4",
            Kind::Video(Video::WebM) => "video/webm",
            Kind::Video(Video::QuickTime) => "video/quicktime",
            Kind::Epub => "application/epub+zip",
        }
    }

    /// Largest file of this kind, in bytes.
    pub fn max_bytes(self) -> u64 {
        match self {
            Kind::Video(_) => VIDEO_MAX_BYTES,
            Kind::Epub => EPUB_MAX_BYTES,
        }
    }

    /// Smallest file of this kind, in bytes.
    pub fn min_bytes(self) -> u64 {
        match self {
            Kind::Video(_) => VIDEO_MIN_BYTES,
            Kind::Epub => 58,
        }
    }

    /// Whether this is a video.
    pub fn is_video(self) -> bool {
        matches!(self, Kind::Video(_))
    }

    /// Object-name stem for a file whose own name leaves nothing usable.
    pub fn default_stem(self) -> &'static str {
        match self {
            Kind::Video(_) => "video",
            Kind::Epub => "book",
        }
    }
}

/// The kind named by a file's extension (case-insensitive), if any.
pub fn kind_for_name(name: &str) -> Option<Kind> {
    let (_, ext) = name.rsplit_once('.')?;
    match ext.to_ascii_lowercase().as_str() {
        "mp4" | "m4v" => Some(Kind::Video(Video::Mp4)),
        "webm" => Some(Kind::Video(Video::WebM)),
        "mov" => Some(Kind::Video(Video::QuickTime)),
        "epub" => Some(Kind::Epub),
        _ => None,
    }
}

/// The parts of a well-formed video or EPUB object name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NameParts<'a> {
    /// Upload time, milliseconds since the epoch.
    pub ms: u64,
    /// The kind its (lower-case) extension names.
    pub kind: Kind,
    /// The part between the nonce and the extension.
    pub stem: &'a str,
}

/// Parse an object name against the grammar in the module docs (the extension
/// must be lower-case).
pub fn parse_name(name: &str) -> Option<NameParts<'_>> {
    let (rest, ext) = name.rsplit_once('.')?;
    if !matches!(ext, "mp4" | "m4v" | "webm" | "mov" | "epub") {
        return None;
    }
    let kind = kind_for_name(name)?;
    let (ms, rest) = rest.split_at_checked(13)?;
    let (nonce, rest) = rest.strip_prefix('-')?.split_at_checked(4)?;
    let stem = rest.strip_prefix('-')?;
    let ms_ok = ms.bytes().all(|c| c.is_ascii_digit());
    let nonce_ok = nonce
        .bytes()
        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    let stem_ok = (1..=48).contains(&stem.len())
        && stem
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'));
    if !(ms_ok && nonce_ok && stem_ok) {
        return None;
    }
    Some(NameParts {
        ms: ms.parse().ok()?,
        kind,
        stem,
    })
}

/// When a video named with upload time `ms` is removed (unix seconds).
pub fn video_expires_at(ms: u64) -> u64 {
    ms / 1000 + VIDEO_LIFETIME_SECS
}

/// Whether `head`, the first bytes of a file ([`MAGIC_HEAD_BYTES`] are always
/// enough), starts the way its kind requires.
///
/// - mp4/m4v/mov: an ISO-BMFF `ftyp` box first.
/// - webm: the EBML magic `1A 45 DF A3`.
/// - EPUB (OCF): a ZIP whose first entry is the stored, uncompressed
///   `mimetype` file holding `application/epub+zip`. An extra field on that
///   entry is accepted (many real EPUBs carry one).
pub fn magic_matches(kind: Kind, head: &[u8]) -> bool {
    match kind {
        Kind::Video(Video::Mp4 | Video::QuickTime) => head.len() >= 12 && &head[4..8] == b"ftyp",
        Kind::Video(Video::WebM) => head.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]),
        Kind::Epub => epub_magic(head),
    }
}

fn epub_magic(head: &[u8]) -> bool {
    if head.len() < 38 {
        return false;
    }
    let extra = usize::from(u16::from_le_bytes([head[28], head[29]]));
    let Some(mime) = head.get(38 + extra..58 + extra) else {
        return false;
    };
    head[0..4] == [0x50, 0x4B, 0x03, 0x04]
        && head[8..10] == [0, 0]
        && head[26..28] == [8, 0]
        && &head[30..38] == b"mimetype"
        && mime == b"application/epub+zip"
}

/// The query parameter that says what a write to `media/public/` is for
/// (`…/media/public/a.jpg?for=profile`). The URL is what NIP-98 signs, so the
/// author vouches for it. A pod worker with zones configured refuses the write
/// without one: `media/public/` is world-readable, and a picture from a zone's
/// board belongs in `media/zones/<zone>/`.
pub const PUBLIC_MEDIA_PARAM: &str = "for";

/// [`PUBLIC_MEDIA_PARAM`] value: a profile picture.
pub const PUBLIC_FOR_PROFILE: &str = "profile";

/// [`PUBLIC_MEDIA_PARAM`] value: a picture in a direct message.
pub const PUBLIC_FOR_DM: &str = "dm";

/// [`PUBLIC_MEDIA_PARAM`] value prefix: a board in the zone whose id follows
/// (`zone:lobby`). Accepted for zones with `visibility = "public"` only.
pub const PUBLIC_FOR_ZONE_PREFIX: &str = "zone:";

#[cfg(test)]
mod tests {
    use super::*;

    fn epub(extra: u16) -> Vec<u8> {
        let mut v = vec![0x50, 0x4B, 0x03, 0x04, 0x0A, 0, 0, 0, 0, 0];
        v.extend_from_slice(&[0; 16]);
        v.extend_from_slice(&[8, 0]);
        v.extend_from_slice(&extra.to_le_bytes());
        v.extend_from_slice(b"mimetype");
        v.extend(std::iter::repeat_n(0xEE, usize::from(extra)));
        v.extend_from_slice(b"application/epub+zip");
        v
    }

    #[test]
    fn the_table() {
        for (name, mime, max) in [
            ("a.mp4", "video/mp4", 41_943_040),
            ("a.m4v", "video/mp4", 41_943_040),
            ("a.webm", "video/webm", 41_943_040),
            ("a.MOV", "video/quicktime", 41_943_040),
            ("b.epub", "application/epub+zip", 20_971_520),
        ] {
            let k = kind_for_name(name).unwrap();
            assert_eq!((k.canonical_type(), k.max_bytes()), (mime, max), "{name}");
        }
        for no in ["a.png", "mp4", "a.mp4.exe", "a.epub.zip", "a.html", ""] {
            assert_eq!(kind_for_name(no), None, "{no}");
        }
        assert_eq!(PICTURE_MAX_BYTES, 5_242_880);
        // Whatever the composer takes, a zone container stores; never SVG.
        assert!(COMPOSER_PICTURE_TYPES
            .iter()
            .all(|t| ZONE_PICTURE_TYPES.contains(t)));
        assert!(!ZONE_PICTURE_TYPES.contains(&"image/svg+xml"));
    }

    #[test]
    fn the_head_is_enough_for_the_longest_extra_field() {
        let book = epub(u16::MAX);
        assert_eq!(book.len(), MAGIC_HEAD_BYTES);
        assert!(magic_matches(Kind::Epub, &book));
        assert!(!magic_matches(Kind::Epub, &book[..MAGIC_HEAD_BYTES - 1]));
        assert!(magic_matches(Kind::Epub, &epub(0)));
        assert_eq!(epub(0).len() as u64, Kind::Epub.min_bytes());
    }

    #[test]
    fn names_split_without_panicking_on_multibyte_input() {
        let p = parse_name("1700000000000-00af-my-clip.mp4").unwrap();
        assert_eq!((p.ms, p.stem), (1_700_000_000_000, "my-clip"));
        for bad in [
            "ééééééééééééé-00af-x.mp4",
            "é.mp4",
            "1700000000000-é-x.epub",
        ] {
            assert_eq!(parse_name(bad), None, "{bad}");
        }
    }
}
