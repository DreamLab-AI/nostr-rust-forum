//! Attachments in the composer: whether a picked, pasted or dropped file may
//! be attached here, and what to tell the user when it may not.
//!
//! Everything here is pure (no DOM, no clock), so it is covered by native
//! tests. The accepted types, size limits, object-name grammar and content
//! checks are `nostr_bbs_core::attachment`, the table the pod worker enforces.
//!
//! Only zone containers (`media/zones/<zone>/`) hold videos and EPUB files;
//! DMs and `media/public/` stay picture-only, and so do end-to-end encrypted
//! zones (see [`Place::SealedZone`]).

use crate::stores::zones::Zone;
use crate::utils::restricted_media::{
    is_restricted_media_url_for, is_valid_zone_segment, MediaTarget,
};

pub use nostr_bbs_core::attachment::{
    kind_for_name as kind_for_filename, magic_matches, parse_name, Kind as AttachmentKind,
    NameParts, Video as VideoType, COMPOSER_PICTURE_TYPES, EPUB_MAX_BYTES, MAGIC_HEAD_BYTES, MIB,
    PICTURE_MAX_BYTES, VIDEO_LIFETIME_SECS, VIDEO_MAX_BYTES,
};
use nostr_bbs_core::attachment::{Retention, SealedName};

/// A video is removed this long after the time in its name: 14 days.
pub const VIDEO_LIFETIME_MS: u64 = VIDEO_LIFETIME_SECS * 1000;

/// The `accept` list of the composer's file picker for a zone target.
pub const ACCEPT_ZONE: &str = "image/jpeg,image/png,image/webp,image/gif,video/mp4,video/webm,video/quicktime,.mp4,.m4v,.webm,.mov,application/epub+zip,.epub";

/// The `accept` list for a target that takes pictures only.
pub const ACCEPT_IMAGES_ONLY: &str = "image/jpeg,image/png,image/webp,image/gif";

/// What a place takes as an attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// A zone whose messages are not end-to-end encrypted: pictures, videos
    /// and EPUB files, stored as they are.
    Zone,
    /// An end-to-end encrypted zone (ADR-2016) whose key is held: the same,
    /// each encrypted on this device first (ADR-2052).
    EncryptedZone,
    /// An end-to-end encrypted zone whose key is not held: nothing. A file is
    /// never stored unencrypted instead.
    SealedZone,
    /// DMs, deployments without zones, sections in no zone: pictures only.
    PicturesOnly,
}

impl Place {
    /// The place a composer posts to: its media target, the configured zones,
    /// the deployment's encryption gate, and whether a zone's key is held to
    /// send under. A zone id the configuration does not name counts as
    /// encrypted while the gate is on.
    pub fn of(
        target: &MediaTarget,
        zones: &[Zone],
        encryption_on: bool,
        holds_key: impl FnOnce(&str) -> bool,
    ) -> Self {
        let MediaTarget::Zone(id) = target else {
            return Self::PicturesOnly;
        };
        let flag = zones.iter().find(|z| z.id == *id).map(|z| z.encrypted);
        if !(encryption_on && flag.unwrap_or(true)) {
            Self::Zone
        } else if holds_key(id) {
            Self::EncryptedZone
        } else {
            Self::SealedZone
        }
    }

    /// The `accept` list of the file picker. Without the zone's key it still
    /// lists videos and books: greying them out would hide the reason that
    /// choosing one shows.
    pub fn accept(self) -> &'static str {
        match self {
            Self::Zone | Self::EncryptedZone | Self::SealedZone => ACCEPT_ZONE,
            Self::PicturesOnly => ACCEPT_IMAGES_ONLY,
        }
    }
}

/// The line shown with a file staged in an encrypted zone.
pub const ENCRYPTED_ATTACHMENT_NOTE: &str =
    "Encrypted on this device before it is sent. Only members who can read the message can open it.";

/// The line shown under a file in an encrypted zone that was stored
/// unencrypted, from before ADR-2052.
pub const CLEAR_ATTACHMENT_NOTE: &str =
    "Not end-to-end encrypted: the server can see this attachment.";

/// The limit of `kind` as the user reads it ("Videos can be up to 40 MB.").
pub fn too_large_message(kind: AttachmentKind) -> String {
    let what = if kind.is_video() {
        "Videos"
    } else {
        "EPUB files"
    };
    format!("{what} can be up to {} MB.", kind.max_bytes() / MIB)
}

/// Why a file cannot be attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentRefusal {
    /// Not a type this place takes.
    WrongType(Place),
    /// A video or EPUB over its limit.
    TooLarge(AttachmentKind),
    /// A picture over the composer's limit.
    PictureTooLarge,
    /// A video or EPUB in a place that takes pictures only.
    NotHere,
    /// Any file in an end-to-end encrypted zone whose key is not held.
    SealedZone,
    /// The contents are not what the extension says.
    ContentMismatch(AttachmentKind),
    /// More than one file at once.
    SeveralFiles,
    /// An upload is running; the staged file cannot be replaced under it.
    Busy,
    /// The browser could not read the file.
    Unreadable,
}

impl AttachmentRefusal {
    /// The visible message for this refusal: it names the rule, and the limit
    /// where there is one.
    pub fn message(self) -> String {
        match self {
            Self::WrongType(Place::Zone | Place::EncryptedZone) => {
                "That file type cannot be attached. Use a picture \
                 (JPEG, PNG, WebP or GIF), a video (.mp4, .m4v, .webm or .mov) or a book (.epub)."
                    .into()
            }
            Self::WrongType(_) => "That file type cannot be attached here. Use a picture \
                 (JPEG, PNG, WebP or GIF)."
                .into(),
            Self::TooLarge(kind) => too_large_message(kind),
            Self::PictureTooLarge => {
                format!("Pictures can be up to {} MB.", PICTURE_MAX_BYTES / MIB)
            }
            Self::NotHere => "Videos and EPUB files can only be attached in zone channels.".into(),
            Self::SealedZone => "Files cannot be attached here yet: this zone is end-to-end \
                 encrypted and you do not have its key, so a file would be stored unencrypted on \
                 the server. An admin needs to grant you the key."
                .into(),
            Self::ContentMismatch(kind) if kind.is_video() => {
                "That file's contents do not match its name, so it cannot be attached as a video."
                    .into()
            }
            Self::ContentMismatch(_) => "That file is named .epub but is not a standard EPUB \
                 inside. Export it again from your e-book software and retry."
                .into(),
            Self::SeveralFiles => "Attach one file at a time.".into(),
            Self::Busy => "Wait for the current upload to finish, or cancel it first.".into(),
            Self::Unreadable => "Could not read that file. Please choose it again.".into(),
        }
    }
}

/// What an accepted file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accepted {
    /// A picture: re-encoded by the composer before upload.
    Picture,
    /// A video or EPUB: uploaded as it is, once [`check_contents`] has seen
    /// its first bytes.
    File(AttachmentKind),
}

/// Judge a file by its name, browser media type and size. The one decision
/// for the picker, paste and drag-and-drop.
///
/// The extension decides what a video or EPUB is; `mime` decides pictures
/// only, because browsers report `.epub` as anything from the right type to
/// nothing at all.
///
/// # Errors
///
/// The refusal to show the user.
pub fn judge_file(
    name: &str,
    mime: &str,
    size: u64,
    place: Place,
) -> Result<Accepted, AttachmentRefusal> {
    if place == Place::SealedZone {
        return Err(AttachmentRefusal::SealedZone);
    }
    if let Some(kind) = kind_for_filename(name) {
        return match place {
            Place::PicturesOnly => Err(AttachmentRefusal::NotHere),
            _ if size > kind.max_bytes() => Err(AttachmentRefusal::TooLarge(kind)),
            _ if size < kind.min_bytes() => Err(AttachmentRefusal::ContentMismatch(kind)),
            _ => Ok(Accepted::File(kind)),
        };
    }
    if !COMPOSER_PICTURE_TYPES.contains(&mime) {
        return Err(AttachmentRefusal::WrongType(place));
    }
    if size > PICTURE_MAX_BYTES {
        return Err(AttachmentRefusal::PictureTooLarge);
    }
    Ok(Accepted::Picture)
}

/// Check the first [`MAGIC_HEAD_BYTES`] of a video or EPUB, exactly as the pod
/// worker will, before offering to upload it.
///
/// # Errors
///
/// [`AttachmentRefusal::ContentMismatch`].
pub fn check_contents(kind: AttachmentKind, head: &[u8]) -> Result<(), AttachmentRefusal> {
    if magic_matches(kind, head) {
        Ok(())
    } else {
        Err(AttachmentRefusal::ContentMismatch(kind))
    }
}

/// The object name of a zone object URL on THIS deployment's pod
/// (`{pod_base}/pods/<owner>/media/zones/<zone>/<name>`), or `None` for any
/// other URL. Applies every rule of [`is_restricted_media_url_for`] first.
pub fn zone_object_name<'a>(url: &'a str, pod_base: &str) -> Option<&'a str> {
    if !is_restricted_media_url_for(url, pod_base) {
        return None;
    }
    let path = url.strip_prefix(pod_base.trim_end_matches('/'))?;
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    // ["pods", owner, "media", "zones", zone, name]
    let [_, _, _, _, zone, name] = segs.as_slice() else {
        return None;
    };
    (is_valid_zone_segment(zone) && !name.is_empty()).then_some(*name)
}

/// The last path segment of any URL (query and fragment dropped), for display.
pub fn url_file_name(url: &str) -> &str {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    path.rsplit('/').next().unwrap_or(path)
}

/// The instant a zone video on `pod_base` is removed, in milliseconds since
/// the epoch: its name's upload time plus 14 days.
///
/// `None` unless the URL is a zone object on this pod whose name is a valid
/// video name, or an encrypted file's that expires (so foreign hosts, images, EPUBs and malformed stamps are all
/// `None`). The name alone decides, so no request is needed.
pub fn video_expires_at_ms_for(url: &str, pod_base: &str) -> Option<u64> {
    let name = zone_object_name(url, pod_base)?;
    let ms = match SealedName::parse(name) {
        Some(n) => (n.retention == Retention::Temporary).then_some(n.ms)?,
        None => parse_name(name).filter(|p| p.kind.is_video())?.ms,
    };
    Some(ms.saturating_add(VIDEO_LIFETIME_MS))
}

/// [`video_expires_at_ms_for`] against the build's pod API origin.
pub fn video_expires_at_ms(url: &str) -> Option<u64> {
    video_expires_at_ms_for(url, crate::utils::pod_client::POD_API)
}

/// What the name of a zone video says about its life, before any request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoLife {
    /// The 14 days are up: render "Video expired", make no request.
    Expired,
    /// Still live until this instant (ms since the epoch).
    Until(u64),
    /// Not a zone video with a parseable stamp: no claim either way.
    Unknown,
}

/// Judge a video URL against `now_ms` using only its name.
pub fn video_life_for(url: &str, pod_base: &str, now_ms: u64) -> VideoLife {
    match video_expires_at_ms_for(url, pod_base) {
        Some(at) if now_ms >= at => VideoLife::Expired,
        Some(at) => VideoLife::Until(at),
        None => VideoLife::Unknown,
    }
}

/// A display title for a book from its object-name stem: dashes and
/// underscores become spaces, runs of spaces collapse. Falls back to the whole
/// file name when the name does not parse.
pub fn epub_title(file_name: &str) -> String {
    let stem = parse_name(file_name)
        .map(|p| p.stem.to_string())
        .unwrap_or_else(|| {
            file_name
                .rsplit_once('.')
                .map(|(s, _)| s.to_string())
                .unwrap_or_else(|| file_name.to_string())
        });
    let spaced: String = stem
        .chars()
        .map(|c| if c == '-' || c == '_' { ' ' } else { c })
        .collect();
    let title = spaced.split_whitespace().collect::<Vec<_>>().join(" ");
    if title.is_empty() {
        "Book".to_string()
    } else {
        title
    }
}

/// The display title of a video from its object-name stem, same folding as
/// [`epub_title`] (`Video` when nothing is left).
pub fn video_title(file_name: &str) -> String {
    let t = epub_title(file_name);
    if t == "Book" {
        "Video".to_string()
    } else {
        t
    }
}

/// A file size as `1.5 MB` / `340 KB` / `12 B` (binary units, one decimal for
/// MB and above).
pub fn format_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    if bytes >= MIB {
        format!("{:.1} MB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{} KB", (bytes + KIB / 2) / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POD: &str = "https://pods.example.com";
    const PK: &str = "75876d9075c15bda6d724511ab9edcaabd53ebfa69ace15f918527e89e077968";
    const MS: u64 = 1_700_000_000_000;

    fn zone_url(name: &str) -> String {
        format!("{POD}/pods/{PK}/media/zones/zone2/{name}")
    }

    #[test]
    fn extension_decides_the_canonical_type() {
        let cases = [
            ("a.mp4", "video/mp4"),
            ("A.MP4", "video/mp4"),
            ("a.m4v", "video/mp4"),
            ("a.webm", "video/webm"),
            ("a.mov", "video/quicktime"),
            ("a.MOV", "video/quicktime"),
            ("a.epub", "application/epub+zip"),
            ("book.name.EPUB", "application/epub+zip"),
        ];
        for (name, ty) in cases {
            assert_eq!(
                kind_for_filename(name).unwrap().canonical_type(),
                ty,
                "{name}"
            );
        }
        for no in ["a.png", "a.mp3", "a", "mp4", "a.mp4.exe", "a.epub.zip", ""] {
            assert_eq!(kind_for_filename(no), None, "{no}");
        }
    }

    /// The refusal message, or `None` when accepted.
    fn said(name: &str, mime: &str, size: u64, place: Place) -> Option<String> {
        judge_file(name, mime, size, place)
            .err()
            .map(AttachmentRefusal::message)
    }

    #[test]
    fn an_epub_is_taken_whatever_the_browser_calls_it() {
        for mime in [
            "application/epub+zip",
            "application/octet-stream",
            "",
            "application/zip",
        ] {
            assert_eq!(
                judge_file("Book.EPUB", mime, 1000, Place::Zone),
                Ok(Accepted::File(AttachmentKind::Epub)),
                "{mime:?}"
            );
        }
    }

    #[test]
    fn every_refusal_names_its_rule() {
        let z = Place::Zone;
        assert_eq!(
            said("a.mov", "", VIDEO_MAX_BYTES + 1, z).unwrap(),
            "Videos can be up to 40 MB."
        );
        assert!(judge_file("a.mov", "", VIDEO_MAX_BYTES, z).is_ok());
        assert_eq!(
            said("a.epub", "", EPUB_MAX_BYTES + 1, z).unwrap(),
            "EPUB files can be up to 20 MB."
        );
        assert!(judge_file("a.epub", "", EPUB_MAX_BYTES, z).is_ok());
        for place in [Place::Zone, Place::EncryptedZone, Place::PicturesOnly] {
            assert_eq!(
                said("a.png", "image/png", PICTURE_MAX_BYTES + 1, place).unwrap(),
                "Pictures can be up to 5 MB."
            );
            assert_eq!(
                judge_file("a.png", "image/png", PICTURE_MAX_BYTES, place),
                Ok(Accepted::Picture)
            );
            for (name, mime) in [
                ("notes.pdf", "application/pdf"),
                ("a.svg", "image/svg+xml"),
                ("page.html", "text/html"),
                ("a.epub.zip", "application/zip"),
                ("blob", ""),
            ] {
                let m = said(name, mime, 10, place).unwrap();
                assert!(m.contains("cannot be attached"), "{m}");
                // Only a place that takes them offers videos and books.
                assert_eq!(m.contains(".epub"), place != Place::PicturesOnly, "{m}");
            }
        }
        for name in ["a.mp4", "a.epub"] {
            assert_eq!(
                said(name, "", 5000, Place::PicturesOnly).unwrap(),
                "Videos and EPUB files can only be attached in zone channels."
            );
        }
        assert!(AttachmentRefusal::SeveralFiles
            .message()
            .contains("one file"));
    }

    #[test]
    fn without_the_zones_key_every_file_is_refused_and_says_why() {
        for (name, mime) in [("a.mp4", ""), ("a.epub", ""), ("a.png", "image/png")] {
            let m = said(name, mime, 5000, Place::SealedZone).unwrap();
            assert!(m.contains("end-to-end encrypted"), "{m}");
            assert!(m.contains("unencrypted on the server"), "{m}");
            // With it, all of them are taken.
            assert!(judge_file(name, mime, 5000, Place::EncryptedZone).is_ok());
        }
        // The picker must let one be chosen, or the reason is never seen.
        assert!(Place::SealedZone.accept().contains(".epub"));
    }

    #[test]
    fn the_place_follows_the_zone_flag_and_the_deployment_gate() {
        let zone = |id: &str, encrypted: bool| -> Zone {
            serde_json::from_value(serde_json::json!({ "id": id, "encrypted": encrypted })).unwrap()
        };
        let zones = [
            zone("zone1", false),
            zone("zone2", true),
            zone("zone3", true),
        ];
        let at = |id: &str, on: bool| {
            Place::of(&MediaTarget::Zone(id.into()), &zones, on, |z| z == "zone3")
        };
        assert_eq!(at("zone1", true), Place::Zone);
        assert_eq!(at("zone2", true), Place::SealedZone);
        assert_eq!(at("zone2", false), Place::Zone);
        assert_eq!(at("zone3", true), Place::EncryptedZone);
        assert_eq!(at("zone9", true), Place::SealedZone);
        for t in [MediaTarget::Public, MediaTarget::Unzoned] {
            assert_eq!(Place::of(&t, &zones, true, |_| true), Place::PicturesOnly);
        }
    }

    #[test]
    fn contents_must_be_what_the_name_says() {
        let zip = b"PK\x03\x04 a renamed archive, long enough to be read as a first entry";
        let e = check_contents(AttachmentKind::Epub, zip).unwrap_err();
        assert!(
            e.message().contains("not a standard EPUB"),
            "{}",
            e.message()
        );
        let mp4 = kind_for_filename("a.mp4").unwrap();
        assert!(check_contents(mp4, b"\0\0\0\x18ftypisom").is_ok());
        assert!(check_contents(mp4, b"<html><script>").is_err());
        // Smaller than the worker's floor: refused before any upload.
        assert_eq!(
            judge_file("a.mp4", "video/mp4", 1023, Place::Zone),
            Err(AttachmentRefusal::ContentMismatch(mp4))
        );
    }

    #[test]
    fn video_expiry_comes_from_the_name_alone() {
        let name = format!("{MS}-00af-clip.mp4");
        assert_eq!(
            video_expires_at_ms_for(&zone_url(&name), POD),
            Some(MS + 1_209_600_000)
        );
        assert_eq!(
            video_expires_at_ms_for(&zone_url(&format!("{MS}-00af-c.webm")), POD),
            Some(MS + VIDEO_LIFETIME_MS)
        );
        let sealed = |t: &str| zone_url(&format!("{MS}-00af-{t}.age"));
        assert_eq!(
            video_expires_at_ms_for(&sealed("temp"), POD),
            Some(MS + VIDEO_LIFETIME_MS)
        );
        assert_eq!(video_expires_at_ms_for(&sealed("keep"), POD), None);
        // Foreign host, image, EPUB, malformed stamp, public container, extra depth.
        for no in [
            format!("https://evil.example/pods/{PK}/media/zones/zone2/{name}"),
            zone_url(&format!("{MS}-00af-pic.png")),
            zone_url(&format!("{MS}-00af-book.epub")),
            zone_url("12-00af-clip.mp4"),
            zone_url("clip.mp4"),
            format!("{POD}/pods/{PK}/media/public/{name}"),
            format!("{POD}/pods/{PK}/media/zones/zone2/sub/{name}"),
            format!("{}?x=1", zone_url(&name)),
        ] {
            assert_eq!(video_expires_at_ms_for(&no, POD), None, "{no}");
        }
    }

    #[test]
    fn expired_is_chosen_from_the_name_without_a_request() {
        let url = zone_url(&format!("{MS}-00af-clip.mp4"));
        let end = MS + VIDEO_LIFETIME_MS;
        assert_eq!(video_life_for(&url, POD, end - 1), VideoLife::Until(end));
        assert_eq!(video_life_for(&url, POD, end), VideoLife::Expired);
        assert_eq!(
            video_life_for(&url, POD, end + 86_400_000),
            VideoLife::Expired
        );
        // A foreign video is never judged expired from its name.
        assert_eq!(
            video_life_for("https://cdn.example/a.mp4", POD, u64::MAX),
            VideoLife::Unknown
        );
        // An unstamped zone video: no claim.
        assert_eq!(
            video_life_for(&zone_url("old.mp4"), POD, u64::MAX),
            VideoLife::Unknown
        );
    }

    #[test]
    fn zone_object_names_need_the_exact_depth() {
        assert_eq!(zone_object_name(&zone_url("a.epub"), POD), Some("a.epub"));
        assert_eq!(
            zone_object_name(
                &format!("{POD}/pods/{PK}/media/zones/zone2/search/m.json"),
                POD
            ),
            None
        );
        assert_eq!(zone_object_name(&zone_url("a.epub"), ""), None);
    }

    #[test]
    fn titles_and_sizes_read_well() {
        assert_eq!(
            epub_title("1700000000000-00af-war_and-peace.epub"),
            "war and peace"
        );
        assert_eq!(epub_title("1700000000000-00af-book.epub"), "book");
        assert_eq!(epub_title("plain-name_here.epub"), "plain name here");
        assert_eq!(epub_title("---.epub"), "Book");
        assert_eq!(video_title("1700000000000-00af-my_clip.mp4"), "my clip");
        assert_eq!(video_title("---.mp4"), "Video");
        assert_eq!(url_file_name("https://x.test/a/b/c.epub?x=1#f"), "c.epub");
        assert_eq!(format_size(12), "12 B");
        assert_eq!(format_size(340 * 1024), "340 KB");
        assert_eq!(format_size(1_572_864), "1.5 MB");
        assert_eq!(format_size(EPUB_MAX_BYTES), "20.0 MB");
    }

    #[test]
    fn picker_lists_match_the_design() {
        assert!(ACCEPT_ZONE.contains("application/epub+zip"));
        assert!(ACCEPT_ZONE.contains(".m4v"));
        assert!(!ACCEPT_IMAGES_ONLY.contains("video"));
        assert!(!ACCEPT_IMAGES_ONLY.contains("epub"));
        for t in COMPOSER_PICTURE_TYPES {
            assert!(ACCEPT_ZONE.contains(t) && ACCEPT_IMAGES_ONLY.contains(t));
        }
    }
}
