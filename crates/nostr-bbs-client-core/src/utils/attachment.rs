//! Video and EPUB attachments: the canonical types, size caps, object-name
//! grammar and the 14-day video lifetime, as the pod worker enforces them.
//!
//! Everything here is pure (no DOM, no clock), so it is covered by native
//! tests. The pod worker (`nostr-bbs-pod-worker` `media_types.rs`) is the
//! authority: a name this module accepts is one the worker accepts, and the
//! grammar below is deliberately a line-for-line mirror of its `parse_name`:
//!
//! `^[0-9]{13}-[0-9a-f]{4}-[A-Za-z0-9._-]{1,48}\.(mp4|m4v|webm|mov|epub)$`
//!
//! Only zone containers (`media/zones/<zone>/`) hold these types; DMs and
//! `media/public/` stay image-only.

use crate::utils::restricted_media::{is_restricted_media_url_for, is_valid_zone_segment};

/// Largest video accepted: 40 MiB.
pub const VIDEO_MAX_BYTES: u64 = 40 * 1024 * 1024;

/// Largest EPUB accepted: 20 MiB.
pub const EPUB_MAX_BYTES: u64 = 20 * 1024 * 1024;

/// A video is removed this long after the time in its name: 14 days.
pub const VIDEO_LIFETIME_MS: u64 = 14 * 24 * 60 * 60 * 1000;

/// The `accept` list of the composer's file picker for a zone target.
pub const ACCEPT_ZONE: &str = "image/jpeg,image/png,image/webp,image/gif,video/mp4,video/webm,video/quicktime,.mp4,.m4v,.webm,.mov,application/epub+zip,.epub";

/// The `accept` list for a target that stays image-only (`media/public`).
pub const ACCEPT_IMAGES_ONLY: &str = "image/jpeg,image/png,image/webp,image/gif";

/// A video container the pod accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoType {
    /// `.mp4` and `.m4v`: `video/mp4`.
    Mp4,
    /// `.webm`: `video/webm`.
    WebM,
    /// `.mov`: `video/quicktime`.
    QuickTime,
}

/// An attachment kind beyond raster images.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentKind {
    /// A video file.
    Video(VideoType),
    /// An EPUB book.
    Epub,
}

impl AttachmentKind {
    /// The one `Content-Type` the pod accepts and serves for this kind.
    pub fn canonical_type(self) -> &'static str {
        match self {
            Self::Video(VideoType::Mp4) => "video/mp4",
            Self::Video(VideoType::WebM) => "video/webm",
            Self::Video(VideoType::QuickTime) => "video/quicktime",
            Self::Epub => "application/epub+zip",
        }
    }

    /// Size cap in bytes.
    pub fn max_bytes(self) -> u64 {
        match self {
            Self::Video(_) => VIDEO_MAX_BYTES,
            Self::Epub => EPUB_MAX_BYTES,
        }
    }

    /// Object-name stem used when a file name leaves nothing usable.
    pub fn default_stem(self) -> &'static str {
        match self {
            Self::Video(_) => "video",
            Self::Epub => "book",
        }
    }

    /// Whether this is a video.
    pub fn is_video(self) -> bool {
        matches!(self, Self::Video(_))
    }

    /// The message shown when a file of this kind is over its cap.
    pub fn too_large_message(self) -> &'static str {
        match self {
            Self::Video(_) => "Videos can be up to 40 MB.",
            Self::Epub => "EPUB files can be up to 20 MB.",
        }
    }
}

/// The kind named by the extension of `name` (case-insensitive), if any.
///
/// The extension decides, not the browser's MIME type: browsers report `.m4v`
/// as `video/x-m4v` and `.epub` often as empty.
pub fn kind_for_filename(name: &str) -> Option<AttachmentKind> {
    let (_, ext) = name.rsplit_once('.')?;
    match ext.to_ascii_lowercase().as_str() {
        "mp4" | "m4v" => Some(AttachmentKind::Video(VideoType::Mp4)),
        "webm" => Some(AttachmentKind::Video(VideoType::WebM)),
        "mov" => Some(AttachmentKind::Video(VideoType::QuickTime)),
        "epub" => Some(AttachmentKind::Epub),
        _ => None,
    }
}

/// Why a picked file cannot be attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentRefusal {
    /// Neither an accepted image, video nor EPUB.
    WrongType,
    /// Over the kind's cap.
    TooLarge(AttachmentKind),
    /// A video or EPUB picked for a target that stays image-only.
    NotHere,
}

impl AttachmentRefusal {
    /// The visible message for this refusal.
    pub fn message(self) -> &'static str {
        match self {
            Self::WrongType => {
                "That file type cannot be attached. Use a picture, an MP4, WebM or MOV video, or an EPUB."
            }
            Self::TooLarge(kind) => kind.too_large_message(),
            Self::NotHere => "Videos and EPUB files can only be attached in zone channels.",
        }
    }
}

/// Decide whether a picked file may be attached as a video or EPUB.
///
/// `None` means "not a video or EPUB" (the image path judges it); `Some(Ok)`
/// is an accepted attachment; `Some(Err)` is a refusal to show the user.
/// `zone_target` is whether the composer's target is a zone container.
pub fn check_attachment(
    name: &str,
    size: u64,
    zone_target: bool,
) -> Option<Result<AttachmentKind, AttachmentRefusal>> {
    let kind = kind_for_filename(name)?;
    if !zone_target {
        return Some(Err(AttachmentRefusal::NotHere));
    }
    if size > kind.max_bytes() {
        return Some(Err(AttachmentRefusal::TooLarge(kind)));
    }
    Some(Ok(kind))
}

/// The parts of a well-formed video or EPUB object name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameParts {
    /// Upload time in milliseconds since the epoch.
    pub ms: u64,
    /// The kind its extension names.
    pub kind: AttachmentKind,
    /// The stem between the nonce and the extension.
    pub stem: String,
}

/// Parse an object name against the grammar in the module docs (the extension
/// must be lower-case, exactly as the worker requires).
pub fn parse_name(name: &str) -> Option<NameParts> {
    let (rest, ext) = name.rsplit_once('.')?;
    if !matches!(ext, "mp4" | "m4v" | "webm" | "mov" | "epub") {
        return None;
    }
    let kind = kind_for_filename(name)?;
    let (ms, rest) = rest.split_at_checked(13)?;
    let rest = rest.strip_prefix('-')?;
    let (nonce, rest) = rest.split_at_checked(4)?;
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
        stem: stem.to_string(),
    })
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
/// video name (so foreign hosts, images, EPUBs and malformed stamps are all
/// `None`). The name alone decides, so no request is needed.
pub fn video_expires_at_ms_for(url: &str, pod_base: &str) -> Option<u64> {
    let parts = parse_name(zone_object_name(url, pod_base)?)?;
    parts
        .kind
        .is_video()
        .then(|| parts.ms.saturating_add(VIDEO_LIFETIME_MS))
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
    let stem = parse_name(file_name).map(|p| p.stem).unwrap_or_else(|| {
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

    #[test]
    fn caps_and_default_stems_per_kind() {
        let v = kind_for_filename("a.mp4").unwrap();
        let e = kind_for_filename("a.epub").unwrap();
        assert_eq!(v.max_bytes(), 41_943_040);
        assert_eq!(e.max_bytes(), 20_971_520);
        assert_eq!(v.default_stem(), "video");
        assert_eq!(e.default_stem(), "book");
        assert_eq!(VIDEO_LIFETIME_MS, 1_209_600_000);
    }

    #[test]
    fn checks_give_visible_messages() {
        assert_eq!(check_attachment("a.png", 10, true), None);
        assert_eq!(check_attachment("a.txt", 10, true), None);
        assert_eq!(
            check_attachment("a.mp4", VIDEO_MAX_BYTES, true),
            Some(Ok(kind_for_filename("a.mp4").unwrap()))
        );
        let over = check_attachment("a.mov", VIDEO_MAX_BYTES + 1, true)
            .unwrap()
            .unwrap_err();
        assert_eq!(over.message(), "Videos can be up to 40 MB.");
        let over = check_attachment("a.epub", EPUB_MAX_BYTES + 1, true)
            .unwrap()
            .unwrap_err();
        assert_eq!(over.message(), "EPUB files can be up to 20 MB.");
        // A target that stays image-only refuses both kinds.
        assert_eq!(
            check_attachment("a.mp4", 1, false),
            Some(Err(AttachmentRefusal::NotHere))
        );
        assert_eq!(
            check_attachment("a.epub", 1, false),
            Some(Err(AttachmentRefusal::NotHere))
        );
    }

    #[test]
    fn names_parse_exactly_as_the_worker_does() {
        let ok = parse_name("1700000000000-00af-my-clip.mp4").unwrap();
        assert_eq!(ok.ms, 1_700_000_000_000);
        assert_eq!(ok.stem, "my-clip");
        assert!(ok.kind.is_video());
        assert_eq!(
            parse_name("1700000000000-00af-b.epub").unwrap().kind,
            AttachmentKind::Epub
        );
        assert!(parse_name("1700000000000-00af-a.b_c-d.mov").is_some());
        for bad in [
            "1700000000000-00af-x.MP4",   // upper-case extension
            "170000000000-00af-x.mp4",    // 12-digit stamp
            "17000000000000-00af-x.mp4",  // 14-digit stamp
            "1700000000000-00AF-x.mp4",   // upper-case nonce
            "1700000000000-00ag-x.mp4",   // not hex
            "1700000000000-00a-x.mp4",    // short nonce
            "1700000000000-00af-.mp4",    // empty stem
            "1700000000000-00af-x y.mp4", // space in stem
            "1700000000000-00af-x.png",   // not a video or book
            "1700000000000_00af_x.mp4",   // wrong separators
            "x.mp4",
            "",
        ] {
            assert_eq!(parse_name(bad), None, "{bad}");
        }
        let stem48 = "a".repeat(48);
        assert!(parse_name(&format!("1700000000000-00af-{stem48}.mp4")).is_some());
        assert_eq!(
            parse_name(&format!("1700000000000-00af-{}.mp4", "a".repeat(49))),
            None
        );
        // Multi-byte input must not panic the fixed-width splits.
        assert_eq!(parse_name("ééééééééééééé-00af-x.mp4"), None);
        assert_eq!(parse_name("é.mp4"), None);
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
    }
}
