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
//! - **Encrypted files** ([`SealedName`]): any of the above as an age file, from
//!   an end-to-end encrypted zone. The name says only how long to keep it.
//!
//! Object names for videos and books follow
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

/// The raster type `head`, the first bytes of a file, starts like, if it is one
/// of [`COMPOSER_PICTURE_TYPES`].
pub fn picture_type_of(head: &[u8]) -> Option<&'static str> {
    if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if head.starts_with(b"RIFF") && head.get(8..12) == Some(b"WEBP") {
        Some("image/webp")
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Encrypted files
// ---------------------------------------------------------------------------

/// Extension of an encrypted attachment's object name.
pub const SEALED_SUFFIX: &str = ".age";

/// The one media type an encrypted attachment is stored and served as.
pub const SEALED_TYPE: &str = "application/octet-stream";

/// How every age v1 file starts.
pub const AGE_MAGIC: &[u8] = b"age-encryption.org/v1\n";

/// Whether `body` has the outer form of an age v1 file for an X25519
/// recipient: the header line by line, then a payload of a length age writes.
///
/// For a server that has no key. It turns away a file that was not encrypted
/// at all, by mistake or by a client that does not know how; it proves nothing
/// about one made to look like this.
pub fn has_age_form(body: &[u8]) -> bool {
    let Some(mut rest) = body.strip_prefix(AGE_MAGIC) else {
        return false;
    };
    let is_base64 = |l: &[u8]| {
        l.iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    };
    let mut line = || -> Option<&[u8]> {
        // The header of our files stays well under 1 KiB (`sealed_size_limit`).
        let end = rest.iter().take(1024).position(|b| *b == b'\n')?;
        let (line, after) = rest.split_at(end);
        rest = &after[1..];
        Some(line)
    };
    let mut to_x25519 = false;
    loop {
        let Some(head) = line() else {
            return false;
        };
        if let Some(mac) = head.strip_prefix(b"--- ") {
            if mac.len() != 43 || !is_base64(mac) {
                return false;
            }
            break;
        }
        let Some(args) = head.strip_prefix(b"-> ") else {
            return false;
        };
        if !args.iter().all(|b| (b' '..=b'~').contains(b)) {
            return false;
        }
        to_x25519 |= args.starts_with(b"X25519 ");
        // The stanza's body ends with its first line short of 64.
        loop {
            match line() {
                Some(l) if l.len() <= 64 && is_base64(l) => {
                    if l.len() < 64 {
                        break;
                    }
                }
                _ => return false,
            }
        }
    }
    // A 16-byte nonce, then chunks of 64 KiB, each with a 16-byte tag. Only an
    // empty file has an empty chunk.
    let Some(chunks) = rest.len().checked_sub(16) else {
        return false;
    };
    let last = chunks % (64 * 1024 + 16);
    to_x25519 && chunks >= 16 && (last == 0 || last > 16 || chunks == 16)
}

/// How long an encrypted file is kept: all the server is told about what it
/// holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retention {
    /// Removed [`VIDEO_LIFETIME_SECS`] after upload (a video).
    Temporary,
    /// Kept (a book or a picture).
    Kept,
}

impl Retention {
    /// The retention of a file of `kind` (`None`: a picture).
    pub fn of(kind: Option<Kind>) -> Self {
        match kind {
            Some(Kind::Video(_)) => Self::Temporary,
            Some(Kind::Epub) | None => Self::Kept,
        }
    }

    /// The word for it in an object name.
    fn token(self) -> &'static str {
        match self {
            Self::Temporary => "temp",
            Self::Kept => "keep",
        }
    }

    /// Largest encrypted object: [`sealed_size_limit`] of the largest file of
    /// the class.
    pub fn max_sealed_bytes(self) -> u64 {
        let plain = match self {
            Self::Temporary => VIDEO_MAX_BYTES,
            Self::Kept => EPUB_MAX_BYTES,
        };
        sealed_size_limit(plain)
    }
}

/// The most an age file of `plain` bytes can take: a 16-byte tag for each
/// 64 KiB, and a header well under 1 KiB.
pub fn sealed_size_limit(plain: u64) -> u64 {
    plain + plain.div_ceil(64 * 1024) * 16 + 1024
}

/// A well-formed encrypted object name:
/// `^[0-9]{13}-[0-9a-f]{4}-(temp|keep)\.age$`.
///
/// ```
/// use nostr_bbs_core::attachment::{Retention, SealedName};
///
/// let name = SealedName { ms: 1_700_000_000_000, retention: Retention::Kept };
/// assert_eq!(name.with_nonce(0xaf), "1700000000000-00af-keep.age");
/// assert_eq!(SealedName::parse("1700000000000-00af-keep.age"), Some(name));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedName {
    /// Upload time, milliseconds since the epoch.
    pub ms: u64,
    /// How long the object is kept.
    pub retention: Retention,
}

impl SealedName {
    /// Parse an object name.
    pub fn parse(name: &str) -> Option<Self> {
        let rest = name.strip_suffix(SEALED_SUFFIX)?;
        let (ms, rest) = rest.split_at_checked(13)?;
        let (nonce, token) = rest.strip_prefix('-')?.split_at_checked(4)?;
        let retention = match token.strip_prefix('-')? {
            "temp" => Retention::Temporary,
            "keep" => Retention::Kept,
            _ => return None,
        };
        let ok = ms.bytes().all(|c| c.is_ascii_digit())
            && nonce
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
        ok.then(|| ms.parse().ok())
            .flatten()
            .map(|ms| Self { ms, retention })
    }

    /// The object name, told apart from others of the same instant by `nonce`.
    pub fn with_nonce(self, nonce: u16) -> String {
        format!(
            "{:013}-{nonce:04x}-{}{SEALED_SUFFIX}",
            self.ms,
            self.retention.token()
        )
    }

    /// When the object is removed (unix seconds), if it is.
    pub fn expires_at(self) -> Option<u64> {
        (self.retention == Retention::Temporary).then(|| video_expires_at(self.ms))
    }
}

/// Longest file name carried in an encrypted attachment's link, in characters.
const NAME_MAX_CHARS: usize = 80;

/// How every age secret key starts, in lower case. The key is Bech32, so it may
/// be written in either case.
const KEY_START: &[u8] = b"age-secret-key-1";

/// The fragment of an encrypted attachment's link (ADR-2052): `name=value`
/// fields joined by `&`, in any order, unknown ones ignored.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SealedFragment<'a> {
    /// The file's age secret key, as written. Its checksum is not verified
    /// here.
    pub identity: &'a str,
    /// SHA-256 of the stored bytes, as written.
    pub sha256: &'a str,
    /// The file's name, percent-encoded.
    pub name: &'a str,
}

impl<'a> SealedFragment<'a> {
    /// Read the part of a link after `#`. This is the only reader of such a
    /// fragment, and it accepts none that [`carries_key`] would miss: it asks.
    pub fn parse(fragment: &'a str) -> Option<Self> {
        let (mut identity, mut sha256, mut name) = (None, None, None);
        for part in fragment.split('&') {
            match part.split_once('=')? {
                ("age", v) => identity = Some(v),
                ("sha256", v) => sha256 = Some(v),
                ("name", v) => name = Some(v),
                // Room for a later field without breaking this reader.
                _ => {}
            }
        }
        Some(Self {
            identity: identity.filter(|k| carries_key(k))?,
            sha256: sha256?,
            name: name?,
        })
    }
}

/// A file name fit to show and save under: no path, control or
/// direction-changing characters, at most 80 characters with the
/// extension kept.
pub fn clean_name(name: &str) -> String {
    let kept: String = name
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(*c, '/' | '\\')
                && !matches!(*c as u32, 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2069 | 0xFEFF)
        })
        .collect();
    let kept = kept.trim();
    let n = kept.chars().count();
    if n <= NAME_MAX_CHARS {
        return kept.to_string();
    }
    match kept.rsplit_once('.') {
        Some((stem, ext)) if ext.chars().count() < 10 => {
            let room = NAME_MAX_CHARS - 1 - ext.chars().count();
            format!("{}.{ext}", stem.chars().take(room).collect::<String>())
        }
        _ => kept.chars().take(NAME_MAX_CHARS).collect(),
    }
}

/// Whether `text` holds an attachment's key: an age secret key, however the
/// link around it is written, or with no link at all.
pub fn carries_key(text: &str) -> bool {
    text.as_bytes()
        .windows(KEY_START.len())
        .any(|w| w.eq_ignore_ascii_case(KEY_START))
}

/// The ways to write `link`, a whole link as this client builds it, that a
/// reader accepts just as well: for tests of what text leaves the message.
#[doc(hidden)]
pub fn link_spellings(link: &str) -> Vec<String> {
    let (object, fragment) = link.split_once('#').unwrap_or((link, ""));
    let fields: Vec<&str> = fragment.split('&').collect();
    let mut out = vec![link.to_string()];
    let lower: Vec<String> = fields
        .iter()
        .map(|f| match f.strip_prefix("age=") {
            Some(key) => format!("age={}", key.to_ascii_lowercase()),
            None => f.to_string(),
        })
        .collect();
    for fields in [fields.iter().map(|f| f.to_string()).collect(), lower] {
        let mut turned: Vec<String> = fields;
        for _ in 0..turned.len() {
            turned.rotate_left(1);
            out.push(format!("{object}#{}", turned.join("&")));
            out.push(format!("{object}#v=2&{}", turned.join("&")));
        }
    }
    out
}

/// `text` with every link that carries a key replaced by the file's name in
/// brackets, for places that show text and not attachments: quotes, titles,
/// search results, notifications. Text without one is returned as it is.
pub fn name_sealed_links(text: &str) -> String {
    if !carries_key(text) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    for piece in text.split_inclusive(char::is_whitespace) {
        let word = piece.trim_end();
        if carries_key(word) {
            let name = word
                .split(['#', '&'])
                .find_map(|p| p.strip_prefix("name="))
                .and_then(|n| percent_encoding::percent_decode_str(n).decode_utf8().ok())
                .map(|n| clean_name(&n))
                .filter(|n| !n.is_empty());
            out.push_str(&format!("[{}]", name.as_deref().unwrap_or("attachment")));
            out.push_str(&piece[word.len()..]);
        } else {
            out.push_str(piece);
        }
    }
    out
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

    #[test]
    fn a_key_never_survives_in_text() {
        let link = format!(
            "https://pods.example.com/x-keep.age#age=AGE-SECRET-KEY-1{}&sha256=00&name=My%20book.epub",
            "Q".repeat(58)
        );
        for link in link_spellings(&link) {
            assert!(carries_key(&link), "{link}");
            assert_eq!(name_sealed_links(&link), "[My book.epub]");
        }
        // The reader itself asks the guard: a key it would miss is no key.
        let read =
            |key: &str| SealedFragment::parse(&format!("age={key}&sha256=00&name=a")).is_some();
        assert!(read("AGE-SECRET-KEY-1QQ") && read("age-secret-key-1qq"));
        assert!(!read("AGE-SECRET-KEY-2QQ") && !read("QQ"));
        // Glued to other text, in markdown, or cut short, it still goes.
        for text in [
            format!("age-secret-key-1{}", "q".repeat(58)),
            format!("see:{link}"),
            format!("[read]({link})"),
            format!("\"{link}\",next"),
            link[..100].to_string(),
        ] {
            let shown = name_sealed_links(&text);
            assert!(!carries_key(&shown), "{shown}");
        }
        assert_eq!(name_sealed_links("a  b\n"), "a  b\n");
    }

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

    #[test]
    fn a_sealed_name_says_only_when_and_for_how_long() {
        let t = SealedName::parse("1700000000000-00af-temp.age").unwrap();
        assert_eq!(t.expires_at(), Some(1_700_000_000 + VIDEO_LIFETIME_SECS));
        let k = SealedName::parse("1700000000000-00af-keep.age").unwrap();
        assert_eq!(k.expires_at(), None);
        for bad in [
            "1700000000000-00af-book.age",
            "1700000000000-00AF-keep.age",
            "1700000000000-00af-keep.AGE",
            "1700000000000-00af-keep.epub",
            "170000000000-00af-keep.age",
            "17000000000001-00af-keep.age",
            "ééééééééééééé-00af-keep.age",
            "keep.age",
            "b-1-0-v3.age",
        ] {
            assert_eq!(SealedName::parse(bad), None, "{bad}");
        }
        assert_eq!(Retention::of(None), Retention::Kept);
        assert_eq!(Retention::of(Some(Kind::Epub)), Retention::Kept);
        assert_eq!(
            Retention::of(Some(Kind::Video(Video::Mp4))),
            Retention::Temporary
        );
        // It is not a video or a book to anything that goes by extension.
        assert_eq!(kind_for_name("1700000000000-00af-temp.age"), None);
    }

    #[test]
    fn pictures_are_known_by_their_first_bytes() {
        assert_eq!(
            picture_type_of(&[0xFF, 0xD8, 0xFF, 0xE0]),
            Some("image/jpeg")
        );
        assert_eq!(picture_type_of(b"\x89PNG\r\n\x1a\n...."), Some("image/png"));
        assert_eq!(picture_type_of(b"GIF89a"), Some("image/gif"));
        assert_eq!(picture_type_of(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
        for no in [&b"<svg xmlns"[..], b"<html>", b"RIFF\0\0\0\0WAVE", b""] {
            assert_eq!(picture_type_of(no), None);
        }
    }
}
