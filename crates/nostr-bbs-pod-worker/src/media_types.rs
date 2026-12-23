//! Video and EPUB attachments in zone containers: the upload decision and the
//! types served. Pure; no Worker types. The type table, size caps, magic-byte
//! checks and object-name grammar are `nostr_bbs_core::attachment`, which the
//! composer reads too, so the two cannot disagree.
//!
//! Only zone objects (`/media/zones/<zone>/<name>`) may hold these types; the
//! public paths refuse them ([`is_zone_only`]). Raster images keep their own
//! rules in `zone_media`.
//!
//! Object names for both kinds follow
//! `^[0-9]{13}-[0-9a-f]{4}-[A-Za-z0-9._-]{1,48}\.(mp4|m4v|webm|mov|epub)$`
//! (what the client's `pod_object_name` produces). A video's name carries its
//! upload time in milliseconds, which fixes its expiry:
//! `floor(ms / 1000) + VIDEO_LIFETIME_SECS`.

use crate::zone_media::ZonePolicy;
pub use nostr_bbs_core::attachment::*;

/// Largest gap allowed between a video name's time and the request-arrival
/// clock: 10 minutes.
pub const NAME_CLOCK_SKEW_SECS: u64 = 600;

/// Media type of a `Content-Type` value: lower-cased, parameters dropped.
fn media_type(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// Whether an object name has a video extension.
pub fn is_video_name(name: &str) -> bool {
    matches!(kind_for_name(name), Some(Kind::Video(_)))
}

/// Whether a declared `Content-Type` is a video type or EPUB.
fn is_video_or_epub_type(content_type: &str) -> bool {
    let m = media_type(content_type);
    m.starts_with("video/") || m == "application/epub+zip"
}

/// Whether a write must be refused outside zone containers (415 `zone_only`):
/// the declared type is a video type or EPUB, or the name has one of their
/// extensions.
pub fn is_zone_only(content_type: &str, name: &str) -> bool {
    is_video_or_epub_type(content_type) || kind_for_name(name).is_some()
}

/// The expiry of a zone video object name, or `None` when `name` is not a
/// well-formed video name.
pub fn video_expiry_for_name(name: &str) -> Option<u64> {
    match parse_name(name)? {
        NameParts {
            ms,
            kind: Kind::Video(_),
            ..
        } => Some(video_expires_at(ms)),
        _ => None,
    }
}

/// Why a video or EPUB upload is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Kill switch off: 415 `media_type_disabled`.
    Disabled,
    /// Declared type and extension disagree: 415 `unsupported_type`.
    UnsupportedType,
    /// Over the kind's cap: 413 `too_large`.
    TooLarge,
    /// Body does not start like its kind: 415 `content_mismatch`.
    ContentMismatch,
    /// Name off-grammar, or a video's time too far from now: 400
    /// `bad_object_name`.
    BadObjectName,
    /// An unencrypted file for an end-to-end encrypted zone: 415
    /// `encryption_required`.
    EncryptionRequired,
    /// No `Content-Length` on a zone object write: 411 `length_required`.
    LengthRequired,
}

impl Refusal {
    /// HTTP status.
    pub fn status(self) -> u16 {
        match self {
            Refusal::Disabled
            | Refusal::UnsupportedType
            | Refusal::ContentMismatch
            | Refusal::EncryptionRequired => 415,
            Refusal::TooLarge => 413,
            Refusal::BadObjectName => 400,
            Refusal::LengthRequired => 411,
        }
    }

    /// Machine-readable `reason`.
    pub fn reason(self) -> &'static str {
        match self {
            Refusal::Disabled => "media_type_disabled",
            Refusal::UnsupportedType => "unsupported_type",
            Refusal::TooLarge => "too_large",
            Refusal::ContentMismatch => "content_mismatch",
            Refusal::BadObjectName => "bad_object_name",
            Refusal::LengthRequired => "length_required",
            Refusal::EncryptionRequired => "encryption_required",
        }
    }

    /// Human-readable `error`.
    pub fn message(self) -> &'static str {
        match self {
            Refusal::Disabled => "Video and EPUB uploads are switched off for now",
            Refusal::UnsupportedType => {
                "Zone attachments accept video/mp4 (.mp4, .m4v), video/webm (.webm), \
                 video/quicktime (.mov) or application/epub+zip (.epub)"
            }
            Refusal::TooLarge => "Videos can be up to 40 MB; EPUB files up to 20 MB",
            Refusal::ContentMismatch => "File contents do not match its type",
            Refusal::BadObjectName => "Object name is not a valid attachment name",
            Refusal::EncryptionRequired => {
                "This zone is end-to-end encrypted, so files must be encrypted before upload. \
                 Update or reload the forum and try again"
            }
            Refusal::LengthRequired => "A Content-Length header is required for zone uploads",
        }
    }
}

/// What a zone object PUT is, once [`check_zone_upload`] accepts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Upload {
    /// Neither a video nor an EPUB: the raster image rules apply.
    Image,
    /// A video, removed at `expires_at` (unix seconds).
    Video {
        /// Removal time.
        expires_at: u64,
    },
    /// An EPUB (kept like images).
    Epub,
    /// An encrypted file from an end-to-end encrypted zone (ADR-2052). What is
    /// in it is unknown here.
    Sealed {
        /// Removal time, for a temporary one.
        expires_at: Option<u64>,
    },
}

impl Upload {
    /// Removal time (unix seconds) of an object that has one.
    pub fn expires_at(self) -> Option<u64> {
        match self {
            Upload::Video { expires_at } => Some(expires_at),
            Upload::Sealed { expires_at } => expires_at,
            Upload::Epub | Upload::Image => None,
        }
    }

    /// Whether the object is stored through a `media_expiry` row: everything
    /// but a plain picture. The same files as [`has_row`] by name.
    pub fn has_row(self) -> bool {
        self != Upload::Image
    }
}

/// Whether an object name is an encrypted attachment's (by extension; the
/// grammar is [`SealedName`]).
fn is_sealed_file(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(SEALED_SUFFIX)
}

/// Whether objects of this name are removed on a date.
pub fn has_expiry(name: &str) -> bool {
    is_video_name(name) || SealedName::parse(name).is_some_and(|n| n.expires_at().is_some())
}

/// Whether objects of this name are stored and deleted through a
/// `media_expiry` row: videos, EPUBs and encrypted files.
pub fn has_row(name: &str) -> bool {
    kind_for_name(name).is_some() || is_sealed_file(name)
}

/// Inputs to [`check_zone_upload`].
#[derive(Debug, Clone, Copy)]
pub struct UploadCheck<'a> {
    /// Object name (last path segment).
    pub name: &'a str,
    /// Declared `Content-Type`.
    pub content_type: &'a str,
    /// `Content-Length` header, when present and numeric.
    pub declared_len: Option<u64>,
    /// The body as received.
    pub body: &'a [u8],
    /// Request-arrival clock (unix seconds).
    pub arrival_secs: u64,
    /// `ZONE_MEDIA_VIDEO_EPUB`.
    pub enabled: bool,
    /// Whether the zone takes only encrypted files
    /// (`zone_media::requires_encryption`).
    pub encrypted_zone: bool,
}

/// A zone object write as the gate sees it.
#[derive(Debug, Clone, Copy)]
pub struct ZonePut<'a> {
    /// The zone in the path.
    pub zone: &'a str,
    /// Object name (last path segment).
    pub name: &'a str,
    /// Declared `Content-Type`.
    pub content_type: &'a str,
    /// `Content-Length` header, when present and numeric.
    pub declared_len: Option<u64>,
    /// The body as received.
    pub body: &'a [u8],
    /// Request-arrival clock (unix seconds).
    pub arrival_secs: u64,
}

/// [`check_zone_upload`] under the deployment's own settings.
pub fn judge_zone_put(policy: &ZonePolicy, put: &ZonePut<'_>) -> Result<Upload, Refusal> {
    check_zone_upload(&UploadCheck {
        name: put.name,
        content_type: put.content_type,
        declared_len: put.declared_len,
        body: put.body,
        arrival_secs: put.arrival_secs,
        enabled: policy.video_epub,
        encrypted_zone: policy.requires_encryption(put.zone),
    })
}

/// Decide from the headers alone, before the body is read, whether a zone
/// object write can be refused: a video or EPUB name with no `Content-Length`
/// is 411, and a length above the largest cap that could apply to `name` is
/// 413. `other_cap` is the cap for names that are neither video nor EPUB; those
/// keep being accepted without a declared length, as they were before, so an
/// image upload cannot start failing on a header the edge did not forward. A pass is not an acceptance:
/// [`check_zone_upload`] still judges the body that arrives.
pub fn precheck_declared_length(
    name: &str,
    declared_len: Option<u64>,
    other_cap: u64,
) -> Result<(), Refusal> {
    let own_cap = kind_for_name(name)
        .map(Kind::max_bytes)
        .or_else(|| SealedName::parse(name).map(|n| n.retention.max_sealed_bytes()));
    let cap = own_cap.unwrap_or(other_cap);
    match declared_len {
        None if own_cap.is_some() => Err(Refusal::LengthRequired),
        None => Ok(()),
        Some(n) if n > cap => Err(Refusal::TooLarge),
        Some(_) => Ok(()),
    }
}

/// Apply the zone PUT rules for video and EPUB in order: kill switch, type
/// against extension, size, magic bytes, name. Anything that is neither by
/// extension nor by declared type is [`Upload::Image`].
pub fn check_zone_upload(c: &UploadCheck<'_>) -> Result<Upload, Refusal> {
    if is_sealed_file(c.name) {
        return check_sealed_upload(c);
    }
    // Pictures too, and whatever the switch says: with it off nothing at all
    // can be attached in an encrypted zone.
    if c.encrypted_zone {
        return Err(Refusal::EncryptionRequired);
    }
    let by_name = kind_for_name(c.name);
    if by_name.is_none() && !is_video_or_epub_type(c.content_type) {
        return Ok(Upload::Image);
    }
    if !c.enabled {
        return Err(Refusal::Disabled);
    }
    let kind = match by_name {
        Some(k) if media_type(c.content_type) == k.canonical_type() => k,
        _ => return Err(Refusal::UnsupportedType),
    };
    let actual = c.body.len() as u64;
    if c.declared_len.is_some_and(|n| n > kind.max_bytes()) || actual > kind.max_bytes() {
        return Err(Refusal::TooLarge);
    }
    if actual < kind.min_bytes() {
        return Err(Refusal::ContentMismatch);
    }
    if !magic_matches(kind, c.body) {
        return Err(Refusal::ContentMismatch);
    }
    let parts = parse_name(c.name).ok_or(Refusal::BadObjectName)?;
    match kind {
        Kind::Epub => Ok(Upload::Epub),
        Kind::Video(_) => {
            if (parts.ms / 1000).abs_diff(c.arrival_secs) > NAME_CLOCK_SKEW_SECS {
                return Err(Refusal::BadObjectName);
            }
            Ok(Upload::Video {
                expires_at: video_expires_at(parts.ms),
            })
        }
    }
}

/// The rules for an encrypted file: the switch, the opaque type, the name, its
/// size class, and that it has the form of an age file. Whether it really is
/// one, and what it holds, cannot be checked here; the clients check it before encrypting and after decrypting.
/// The switch stops all of them, because a picture cannot be told from a book.
fn check_sealed_upload(c: &UploadCheck<'_>) -> Result<Upload, Refusal> {
    if !c.enabled {
        return Err(Refusal::Disabled);
    }
    if media_type(c.content_type) != SEALED_TYPE {
        return Err(Refusal::UnsupportedType);
    }
    let name = SealedName::parse(c.name).ok_or(Refusal::BadObjectName)?;
    let cap = name.retention.max_sealed_bytes();
    if c.declared_len.is_some_and(|n| n > cap) || c.body.len() as u64 > cap {
        return Err(Refusal::TooLarge);
    }
    if !has_age_form(c.body) {
        return Err(Refusal::ContentMismatch);
    }
    let expires_at = name.expires_at();
    if expires_at.is_some() && (name.ms / 1000).abs_diff(c.arrival_secs) > NAME_CLOCK_SKEW_SECS {
        return Err(Refusal::BadObjectName);
    }
    Ok(Upload::Sealed { expires_at })
}

/// The type to serve for a stored zone object of one of these kinds:
/// `Some((type, attachment))` when the stored type and the extension agree
/// (video inline, EPUB as a download), `None` otherwise.
pub fn served_type(stored: &str, name: &str) -> Option<(&'static str, bool)> {
    let kind = kind_for_name(name)?;
    (media_type(stored) == kind.canonical_type())
        .then_some((kind.canonical_type(), kind == Kind::Epub))
}

/// Whether a served media type is a video type this module accepts.
pub fn is_served_video_type(media: &str) -> bool {
    matches!(media, "video/mp4" | "video/webm" | "video/quicktime")
}

#[cfg(test)]
pub(crate) mod fixtures {
    /// A minimal MP4/MOV head: size, `ftyp`, brand.
    pub fn mp4() -> Vec<u8> {
        let mut v = vec![0, 0, 0, 0x18];
        v.extend_from_slice(b"ftypisom");
        v.resize(super::VIDEO_MIN_BYTES as usize, 0);
        v
    }

    /// A minimal WebM head (EBML magic).
    pub fn webm() -> Vec<u8> {
        let mut v = vec![0x1A, 0x45, 0xDF, 0xA3];
        v.resize(super::VIDEO_MIN_BYTES as usize, 0x9F);
        v
    }

    /// An OCF head: stored `mimetype` entry with `extra` bytes of extra field.
    pub fn epub(extra: u16) -> Vec<u8> {
        let mut v = vec![0x50, 0x4B, 0x03, 0x04, 0x0A, 0x00, 0x00, 0x00];
        v.extend_from_slice(&[0, 0]); // method: stored
        v.extend_from_slice(&[0; 16]); // time, date, crc, sizes
        v.extend_from_slice(&[8, 0]); // name length
        v.extend_from_slice(&extra.to_le_bytes());
        v.extend_from_slice(b"mimetype");
        v.extend(std::iter::repeat_n(0xEE, usize::from(extra)));
        v.extend_from_slice(b"application/epub+zip");
        v.extend_from_slice(b"PK\x03\x04rest");
        v
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;

    const NOW: u64 = 1_800_000_000;
    const VIDEO: &str = "1800000000000-0a1b-clip.mp4";
    const BOOK: &str = "1700000000000-ffff-my_book.v2.epub";

    fn check(name: &str, ct: &str, body: &[u8]) -> Result<Upload, Refusal> {
        check_zone_upload(&UploadCheck {
            name,
            content_type: ct,
            declared_len: Some(body.len() as u64),
            body,
            arrival_secs: NOW,
            enabled: true,
            encrypted_zone: false,
        })
    }

    #[test]
    fn accepted_rows() {
        let exp = NOW + VIDEO_LIFETIME_SECS;
        assert_eq!(
            check(VIDEO, "video/mp4", &mp4()),
            Ok(Upload::Video { expires_at: exp })
        );
        assert_eq!(
            check(
                "1800000000000-0a1b-clip.m4v",
                "Video/MP4; codecs=avc1",
                &mp4()
            ),
            Ok(Upload::Video { expires_at: exp })
        );
        assert_eq!(
            check("1800000000000-0a1b-clip.mov", "video/quicktime", &mp4()),
            Ok(Upload::Video { expires_at: exp })
        );
        assert_eq!(
            check("1800000000000-0a1b-clip.webm", "video/webm", &webm()),
            Ok(Upload::Video { expires_at: exp })
        );
        assert_eq!(
            check(BOOK, "application/epub+zip", &epub(0)),
            Ok(Upload::Epub)
        );
        // An EPUB whose mimetype entry carries an extra field.
        assert_eq!(
            check(BOOK, "application/epub+zip", &epub(28)),
            Ok(Upload::Epub)
        );
    }

    fn sealed(len: usize) -> Vec<u8> {
        let line = "Q".repeat(43);
        let mut v = AGE_MAGIC.to_vec();
        v.extend(format!("-> X25519 {line}\n{line}\n--- {line}\n").bytes());
        v.resize(len, 0x5A);
        v
    }

    #[test]
    fn the_deployments_settings_reach_the_rules() {
        let zones = r#"[{"id":"plain"},{"id":"sealed","encrypted":true}]"#;
        let put = |zone: &str, gate: Option<&str>, switch: Option<&str>| {
            let policy = ZonePolicy::from_vars(&|name| {
                match name {
                    "ZONE_CONFIG" => Some(zones),
                    "ENCRYPTION_ENABLED" => gate,
                    "ZONE_MEDIA_VIDEO_EPUB" => switch,
                    _ => None,
                }
                .map(str::to_string)
            });
            judge_zone_put(
                &policy,
                &ZonePut {
                    zone,
                    name: BOOK,
                    content_type: "application/epub+zip",
                    declared_len: None,
                    body: &epub(0),
                    arrival_secs: NOW,
                },
            )
        };
        let refused = Err(Refusal::EncryptionRequired);
        assert_eq!(put("plain", None, None), Ok(Upload::Epub));
        assert_eq!(put("sealed", None, None), refused, "an unset gate is on");
        assert_eq!(put("sealed", Some("true"), Some("on")), refused);
        assert_eq!(put("sealed", Some("false"), None), Ok(Upload::Epub));
        for on in ["1", "on", "True", "yes", "enabled", "perhaps", ""] {
            assert_eq!(put("sealed", Some(on), None), refused, "{on}");
        }
        for off in ["off", "0", "no", "disabled", " False "] {
            assert_eq!(put("sealed", Some(off), None), Ok(Upload::Epub), "{off}");
        }
        for on in ["yes", "enabled"] {
            assert_eq!(put("plain", None, Some(on)), Ok(Upload::Epub), "{on}");
        }
        for off in [" OFF ", "false", "0", "", "disabled", "perhaps"] {
            assert_eq!(
                put("plain", None, Some(off)),
                Err(Refusal::Disabled),
                "{off}"
            );
        }
    }

    #[test]
    fn encrypted_files_are_taken_unseen_by_size_class_and_kept_or_expired() {
        const TEMP: &str = "1800000000000-0a1b-temp.age";
        const KEEP: &str = "1700000000000-0a1b-keep.age";
        let exp = NOW + VIDEO_LIFETIME_SECS;
        assert_eq!(
            check(TEMP, SEALED_TYPE, &sealed(300)),
            Ok(Upload::Sealed {
                expires_at: Some(exp)
            })
        );
        assert_eq!(
            check(KEEP, SEALED_TYPE, &sealed(300)),
            Ok(Upload::Sealed { expires_at: None })
        );
        // Each class has its own cap, checked from the header alone too.
        for (name, retention) in [(TEMP, Retention::Temporary), (KEEP, Retention::Kept)] {
            let cap = retention.max_sealed_bytes();
            assert!(check(name, SEALED_TYPE, &sealed(cap as usize)).is_ok());
            assert_eq!(
                check(name, SEALED_TYPE, &sealed(cap as usize + 1)),
                Err(Refusal::TooLarge)
            );
            assert_eq!(precheck_declared_length(name, Some(cap), 1), Ok(()));
            assert_eq!(
                precheck_declared_length(name, Some(cap + 1), u64::MAX),
                Err(Refusal::TooLarge)
            );
            assert_eq!(
                precheck_declared_length(name, None, u64::MAX),
                Err(Refusal::LengthRequired)
            );
        }
        // Not an age file, a telling type, an off-grammar name, a stale clock.
        for (name, ct, body, want) in [
            (KEEP, SEALED_TYPE, epub(0), Refusal::ContentMismatch),
            (
                KEEP,
                "application/epub+zip",
                sealed(300),
                Refusal::UnsupportedType,
            ),
            (
                "1700000000000-0a1b-my_book.age",
                SEALED_TYPE,
                sealed(300),
                Refusal::BadObjectName,
            ),
            (
                "1700000000000-0a1b-temp.age",
                SEALED_TYPE,
                sealed(300),
                Refusal::BadObjectName,
            ),
        ] {
            assert_eq!(check(name, ct, &body), Err(want), "{name} {ct}");
        }
        let off = UploadCheck {
            name: KEEP,
            content_type: SEALED_TYPE,
            declared_len: None,
            body: &sealed(300),
            arrival_secs: NOW,
            enabled: false,
            encrypted_zone: false,
        };
        assert_eq!(check_zone_upload(&off), Err(Refusal::Disabled));
        assert!(has_expiry(TEMP) && has_expiry(VIDEO));
        assert!(!has_expiry(KEEP) && !has_expiry(BOOK));
        assert!([TEMP, KEEP, VIDEO, BOOK].into_iter().all(has_row) && !has_row("a.png"));
        for upload in [
            Upload::Sealed { expires_at: None },
            Upload::Sealed {
                expires_at: Some(1),
            },
            Upload::Video { expires_at: 1 },
            Upload::Epub,
        ] {
            assert!(upload.has_row(), "{upload:?}");
        }
        assert!(!Upload::Image.has_row());
    }

    #[test]
    fn an_encrypted_zone_takes_no_unencrypted_file() {
        let put = |name: &str, content_type: &str, body: &[u8], enabled: bool| {
            check_zone_upload(&UploadCheck {
                name,
                content_type,
                declared_len: Some(body.len() as u64),
                body,
                arrival_secs: NOW,
                enabled,
                encrypted_zone: true,
            })
        };
        let clear: [(&str, &str, Vec<u8>); 6] = [
            // Named or typed to look like something else.
            ("a.png", "video/mp4", mp4()),
            (VIDEO, "image/png", mp4()),
            ("1700000000000-0a1b-pic.jpg", "image/jpeg", vec![0xFF; 2000]),
            ("pic.png", "application/octet-stream", vec![0; 2000]),
            (VIDEO, "video/mp4", mp4()),
            (BOOK, "application/epub+zip", epub(0)),
        ];
        for (name, ct, body) in &clear {
            // The kill switch does not let them in again.
            for enabled in [true, false] {
                assert_eq!(
                    put(name, ct, body, enabled),
                    Err(Refusal::EncryptionRequired),
                    "{name} {enabled}"
                );
            }
        }
        // Calling a clear file encrypted does not get it in, nor does the first
        // line of an age file put before one.
        let mut dressed = AGE_MAGIC.to_vec();
        dressed.extend(b"<!doctype html><p>readable</p>".repeat(20));
        assert_eq!(
            put("1700000000000-0a1b-keep.age", SEALED_TYPE, &dressed, true),
            Err(Refusal::ContentMismatch)
        );
        assert_eq!(
            put("1700000000000-0a1b-keep.age", SEALED_TYPE, &epub(0), true),
            Err(Refusal::ContentMismatch)
        );
        assert!(put(
            "1700000000000-0a1b-keep.age",
            SEALED_TYPE,
            &sealed(300),
            true
        )
        .is_ok());
    }

    #[test]
    fn images_are_left_to_the_image_rules() {
        assert_eq!(
            check("1800000000000-0a1b-a.png", "image/png", b"x"),
            Ok(Upload::Image)
        );
        assert_eq!(check("anything.jpg", "image/jpeg", b""), Ok(Upload::Image));
    }

    #[test]
    fn type_and_extension_must_agree() {
        for (name, ct) in [
            (VIDEO, "video/webm"),
            (VIDEO, "video/x-m4v"),
            (VIDEO, "application/octet-stream"),
            ("1800000000000-0a1b-clip.webm", "video/mp4"),
            ("1800000000000-0a1b-clip.mov", "video/mp4"),
            (BOOK, "application/zip"),
            (BOOK, ""),
            ("1800000000000-0a1b-a.png", "video/mp4"),
            ("1800000000000-0a1b-a.png", "application/epub+zip"),
        ] {
            assert_eq!(
                check(name, ct, &mp4()),
                Err(Refusal::UnsupportedType),
                "{name} {ct}"
            );
        }
    }

    #[test]
    fn caps_apply_to_the_header_and_the_body() {
        let mut big = mp4();
        big.resize(VIDEO_MAX_BYTES as usize + 1, 0);
        assert_eq!(check(VIDEO, "video/mp4", &big), Err(Refusal::TooLarge));
        let mut exact = mp4();
        exact.resize(VIDEO_MAX_BYTES as usize, 0);
        assert!(check(VIDEO, "video/mp4", &exact).is_ok());
        // A lying Content-Length is refused before the body is looked at.
        let lying = check_zone_upload(&UploadCheck {
            name: VIDEO,
            content_type: "video/mp4",
            declared_len: Some(VIDEO_MAX_BYTES + 1),
            body: &mp4(),
            arrival_secs: NOW,
            enabled: true,
            encrypted_zone: false,
        });
        assert_eq!(lying, Err(Refusal::TooLarge));
        let mut book = epub(0);
        book.resize(EPUB_MAX_BYTES as usize + 1, 0);
        assert_eq!(
            check(BOOK, "application/epub+zip", &book),
            Err(Refusal::TooLarge)
        );
    }

    #[test]
    fn wrong_or_truncated_magic_is_refused() {
        // .mov carrying WebM magic.
        assert_eq!(
            check("1800000000000-0a1b-clip.mov", "video/quicktime", &webm()),
            Err(Refusal::ContentMismatch)
        );
        assert_eq!(
            check("1800000000000-0a1b-clip.webm", "video/webm", &mp4()),
            Err(Refusal::ContentMismatch)
        );
        // Fewer than 12 bytes.
        assert_eq!(
            check(VIDEO, "video/mp4", &mp4()[..11]),
            Err(Refusal::ContentMismatch)
        );
        assert_eq!(
            check("1800000000000-0a1b-clip.webm", "video/webm", &webm()[..3]),
            Err(Refusal::ContentMismatch)
        );
        // EPUB cut short of the mimetype contents (< 58 bytes).
        assert_eq!(
            check(BOOK, "application/epub+zip", &epub(0)[..57]),
            Err(Refusal::ContentMismatch)
        );
        // Extra field length pointing past the end.
        assert_eq!(
            check(BOOK, "application/epub+zip", &epub(28)[..80]),
            Err(Refusal::ContentMismatch)
        );
        // Deflated mimetype entry.
        let mut deflated = epub(0);
        deflated[8] = 8;
        assert_eq!(
            check(BOOK, "application/epub+zip", &deflated),
            Err(Refusal::ContentMismatch)
        );
        // A plain zip whose first entry is not mimetype.
        let mut zip = epub(0);
        zip[30..38].copy_from_slice(b"META-INF");
        assert_eq!(
            check(BOOK, "application/epub+zip", &zip),
            Err(Refusal::ContentMismatch)
        );
        assert_eq!(
            check(BOOK, "application/epub+zip", b""),
            Err(Refusal::ContentMismatch)
        );
    }

    #[test]
    fn name_grammar() {
        for good in [
            VIDEO,
            BOOK,
            "0000000000000-0000-a.webm",
            "1800000000000-0a1b-ABCdef0123456789abcdefABCDEF0123456789abcdefABCD.epub",
        ] {
            assert!(parse_name(good).is_some(), "{good}");
        }
        for bad in [
            "180000000000-0a1b-clip.mp4",   // 12 digits
            "18000000000000-0a1b-clip.mp4", // 14 digits
            "1800000000000-0A1B-clip.mp4",  // upper-case nonce
            "1800000000000-0a1-clip.mp4",
            "1800000000000-0a1b-.mp4",      // empty stem
            "1800000000000-0a1b-clip.MP4",  // upper-case extension
            "1800000000000-0a1b-cl ip.mp4", // space
            "1800000000000-0a1b-clip.avi",
            "1800000000000-0a1b-ABCdef0123456789abcdefABCDEF0123456789abcdefABCDE.epub", // 49
            "1800000000000_0a1b-clip.mp4",
            "clip.mp4",
        ] {
            assert!(parse_name(bad).is_none(), "{bad}");
        }
        assert_eq!(
            check("1800000000000-0a1b-clip.MP4", "video/mp4", &mp4()),
            Err(Refusal::BadObjectName)
        );
        assert_eq!(
            check("clip.epub", "application/epub+zip", &epub(0)),
            Err(Refusal::BadObjectName)
        );
    }

    #[test]
    fn video_name_time_within_600s_of_arrival() {
        let at = |ms: u64| format!("{ms:013}-0a1b-clip.mp4");
        let edge_late = at((NOW + 600) * 1000 + 999);
        let edge_early = at((NOW - 600) * 1000);
        assert!(check(&edge_late, "video/mp4", &mp4()).is_ok());
        assert!(check(&edge_early, "video/mp4", &mp4()).is_ok());
        assert_eq!(
            check(&at((NOW + 601) * 1000), "video/mp4", &mp4()),
            Err(Refusal::BadObjectName)
        );
        assert_eq!(
            check(&at((NOW - 601) * 1000 + 999), "video/mp4", &mp4()),
            Err(Refusal::BadObjectName)
        );
        // EPUB: grammar only, no time check.
        assert!(check(
            "0000000000001-0a1b-old.epub",
            "application/epub+zip",
            &epub(0)
        )
        .is_ok());
    }

    #[test]
    fn kill_switch_refuses_only_video_and_epub() {
        let off = |name: &str, ct: &str, body: &[u8]| {
            check_zone_upload(&UploadCheck {
                name,
                content_type: ct,
                declared_len: None,
                body,
                arrival_secs: NOW,
                enabled: false,
                encrypted_zone: false,
            })
        };
        assert_eq!(off(VIDEO, "video/mp4", &mp4()), Err(Refusal::Disabled));
        assert_eq!(
            off(BOOK, "application/epub+zip", &epub(0)),
            Err(Refusal::Disabled)
        );
        // Declared type alone is enough to be refused.
        assert_eq!(off("x.png", "video/webm", &webm()), Err(Refusal::Disabled));
        assert_eq!(off("x.png", "image/png", b""), Ok(Upload::Image));
    }

    #[test]
    fn refusal_statuses_and_reasons() {
        assert_eq!(
            (Refusal::Disabled.status(), Refusal::Disabled.reason()),
            (415, "media_type_disabled")
        );
        assert_eq!(Refusal::UnsupportedType.status(), 415);
        assert_eq!(Refusal::TooLarge.status(), 413);
        assert_eq!(Refusal::ContentMismatch.reason(), "content_mismatch");
        assert_eq!(Refusal::BadObjectName.status(), 400);
    }

    #[test]
    fn zone_only_guard() {
        assert!(is_zone_only("video/mp4", "a.bin"));
        assert!(is_zone_only("VIDEO/X-MATROSKA", "a.bin"));
        assert!(is_zone_only("application/epub+zip", "a.bin"));
        assert!(is_zone_only("application/octet-stream", "a.MOV"));
        assert!(is_zone_only("image/png", "a.epub"));
        assert!(!is_zone_only("image/png", "a.png"));
        assert!(!is_zone_only("application/json", "profile"));
    }

    #[test]
    fn serving_type() {
        assert_eq!(served_type("video/mp4", VIDEO), Some(("video/mp4", false)));
        assert_eq!(
            served_type("Video/WebM", "x.webm"),
            Some(("video/webm", false))
        );
        assert_eq!(
            served_type("application/epub+zip", BOOK),
            Some(("application/epub+zip", true))
        );
        assert_eq!(served_type("video/webm", VIDEO), None);
        assert_eq!(served_type("text/html", VIDEO), None);
        assert_eq!(served_type("video/mp4", "x.png"), None);
    }

    #[test]
    fn expiry_from_name() {
        assert_eq!(
            video_expiry_for_name("1800000000999-0a1b-clip.mp4"),
            Some(1_800_000_000 + VIDEO_LIFETIME_SECS)
        );
        assert_eq!(video_expiry_for_name(BOOK), None);
        assert_eq!(video_expiry_for_name("clip.mp4"), None);
        assert_eq!(VIDEO_LIFETIME_SECS, 1_209_600);
        assert_eq!(VIDEO_MAX_BYTES, 41_943_040);
        assert_eq!(EPUB_MAX_BYTES, 20_971_520);
    }

    #[test]
    fn a_tiny_video_is_refused_and_the_floor_is_inclusive() {
        let mut tiny = mp4();
        tiny.truncate(VIDEO_MIN_BYTES as usize - 1);
        assert_eq!(
            check(VIDEO, "video/mp4", &tiny),
            Err(Refusal::ContentMismatch)
        );
        assert!(matches!(
            check(VIDEO, "video/mp4", &mp4()),
            Ok(Upload::Video { .. })
        ));
    }

    #[test]
    fn precheck_requires_a_length_and_applies_the_largest_cap_for_the_name() {
        const OTHER: u64 = 50 * 1024 * 1024;
        let p = |name: &str, n: Option<u64>| precheck_declared_length(name, n, OTHER);
        assert_eq!(p("a.mp4", None), Err(Refusal::LengthRequired));
        assert_eq!(p("a.epub", None), Err(Refusal::LengthRequired));
        assert_eq!(p("a.png", None), Ok(()));
        assert_eq!(Refusal::LengthRequired.status(), 411);
        assert_eq!(Refusal::LengthRequired.reason(), "length_required");
        for name in ["a.mp4", "a.m4v", "a.webm", "a.MOV"] {
            assert_eq!(p(name, Some(VIDEO_MAX_BYTES)), Ok(()), "{name}");
            assert_eq!(p(name, Some(VIDEO_MAX_BYTES + 1)), Err(Refusal::TooLarge));
        }
        assert_eq!(p("a.epub", Some(EPUB_MAX_BYTES)), Ok(()));
        assert_eq!(
            p("a.epub", Some(EPUB_MAX_BYTES + 1)),
            Err(Refusal::TooLarge)
        );
        assert_eq!(p("a.png", Some(OTHER)), Ok(()));
        assert_eq!(p("a.png", Some(OTHER + 1)), Err(Refusal::TooLarge));
        assert_eq!(p("a.png", Some(0)), Ok(()));
    }
}
