//! What the pod says about every file it serves: scripts blocked, the type
//! never guessed, and shown in the browser only when its type is on a short
//! list.
//!
//! A pod holds other people's files, and the uploader names the type. So the
//! rules never ask whether a type is dangerous: [`rules`] blocks scripts on
//! every answer, and turns every type it does not know into a download. A type
//! is judged when it is stored ([`stored_type`]), and the serving rule
//! ([`served_type`]) is applied to every answer, whatever the stored type.

/// The type of a file nothing better is known about.
pub const UNKNOWN: &str = "application/octet-stream";

/// The policy on every answer: a page opened from the pod runs no script, has no
/// origin, and loads nothing but video or sound from the pod. That exception is
/// for the browser's own page around a video opened by its link, which loads the
/// file a second time. The policy does not affect a picture or video that another
/// page shows.
pub const SCRIPT_BLOCK: &str = "default-src 'none'; media-src 'self'; sandbox";

/// Types a browser may show when a file is opened by its link.
///
/// - Pictures and videos: decoded, never run. SVG is not among them, because
///   opened by itself it is a document. In a page's `<img>` it still shows.
///   A browser that cannot play a type, as Chromium cannot open MOV, saves it.
/// - Plain text: shown as written, since the type is never guessed.
/// - JSON: shown as text. The worker's own answers and the profile card use it.
const SHOWN: [&str; 14] = [
    "image/jpeg",
    "image/png",
    "image/webp",
    "image/gif",
    "image/avif",
    "image/bmp",
    "video/mp4",
    "video/webm",
    "video/quicktime",
    "text/plain",
    "application/json",
    "application/ld+json",
    "application/did+json",
    "application/jrd+json",
];

/// White space allowed around the parts of a header.
const SPACE: [char; 2] = [' ', '\t'];

/// Whether `s` is a token (RFC 9110, 5.6.2).
fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Take a parameter's value off the front of `rest`: a quoted string, or
/// everything up to the next `;`. A value written without quotes may hold commas
/// between tokens, as `codecs=vp8,opus` often does. It cannot hold a `/`, so a
/// second media type after a comma is never taken for one.
fn take_value(rest: &str) -> Option<(String, &str)> {
    let Some(quoted) = rest.strip_prefix('"') else {
        let (raw, rest) = rest.split_at(rest.find(';').unwrap_or(rest.len()));
        let parts: Vec<&str> = raw.split(',').map(|p| p.trim_matches(SPACE)).collect();
        return parts
            .iter()
            .all(|p| is_token(p))
            .then(|| (parts.join(","), rest));
    };
    let mut value = String::new();
    let mut chars = quoted.char_indices();
    while let Some((at, c)) = chars.next() {
        let c = match c {
            '"' => return Some((value, &quoted[at + 1..])),
            '\\' => chars.next()?.1,
            c => c,
        };
        if !matches!(c, ' '..='~' | '\t') {
            return None;
        }
        value.push(c);
    }
    None
}

/// `raw` as one media type in one spelling: type and parameter names in lower
/// case, no stray white space, and every value that is not a token in quotes.
/// `None` when it is anything else, a list of types included.
///
/// Two headers reach the worker joined by a comma, so a value with both a comma
/// and a `/` is refused even in quotes: it could be read as a second type.
fn one_type(raw: &str) -> Option<String> {
    let raw = raw.trim_matches(SPACE);
    let (media, mut rest) = raw.split_at(raw.find(';').unwrap_or(raw.len()));
    let (kind, subtype) = media.trim_end_matches(SPACE).split_once('/')?;
    if !is_token(kind) || !is_token(subtype) {
        return None;
    }
    let mut out = format!("{kind}/{subtype}").to_ascii_lowercase();
    while let Some(after) = rest.strip_prefix(';') {
        rest = after.trim_start_matches(SPACE);
        if rest.is_empty() || rest.starts_with(';') {
            continue;
        }
        let (name, value) = rest.split_once('=')?;
        if !is_token(name) {
            return None;
        }
        let (value, after) = take_value(value)?;
        if value.contains(',') && value.contains('/') {
            return None;
        }
        rest = after.trim_start_matches(SPACE);
        out.push_str("; ");
        out.push_str(&name.to_ascii_lowercase());
        out.push('=');
        if is_token(&value) {
            out.push_str(&value);
        } else {
            out.push('"');
            out.push_str(&value.replace('\\', "\\\\").replace('"', "\\\""));
            out.push('"');
        }
    }
    rest.is_empty().then_some(out)
}

/// The type to store an upload with, from its `Content-Type` header. No header,
/// or an empty one, is [`UNKNOWN`]; `None` refuses the upload.
pub fn stored_type(header: Option<&str>) -> Option<String> {
    match header.map(|raw| raw.trim_matches(SPACE)) {
        None | Some("") => Some(UNKNOWN.to_string()),
        Some(raw) => one_type(raw),
    }
}

/// The type to serve a stored file with: the one it was stored with, or
/// [`UNKNOWN`] when that is missing or is not one plain media type.
pub fn served_type(stored: Option<&str>) -> String {
    stored
        .and_then(one_type)
        .unwrap_or_else(|| UNKNOWN.to_string())
}

/// Whether a file of this type may be shown when it is opened by its link.
fn is_shown(content_type: &str) -> bool {
    one_type(content_type).is_some_and(|t| {
        let media = t.split(';').next().unwrap_or_default();
        SHOWN.contains(&media)
    })
}

/// The headers every answer gets, from the `Content-Type` it is about to carry.
/// An answer without a type gets no disposition: it has no body.
pub fn rules(content_type: Option<&str>) -> Vec<(&'static str, &'static str)> {
    let mut headers = vec![
        ("Content-Security-Policy", SCRIPT_BLOCK),
        ("X-Content-Type-Options", "nosniff"),
    ];
    if content_type.is_some_and(|t| !is_shown(t)) {
        headers.push(("Content-Disposition", "attachment"));
    }
    headers
}

/// What the answer to a read of a video depends on, apart from the video.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoRead {
    /// The request had no `Authorization` header.
    pub unsigned: bool,
    /// The request's `Origin` is exactly `null`.
    pub from_null: bool,
}

impl VideoRead {
    /// `None` unless `method` reads.
    pub fn new(method: &str, authorization: Option<&str>, origin: Option<&str>) -> Option<Self> {
        matches!(method, "GET" | "HEAD").then_some(Self {
            unsigned: authorization.is_none(),
            from_null: origin == Some("null"),
        })
    }

    /// Whether the answer depends on `Origin`, and whether a page without an
    /// origin may load it: (`Vary: Origin`, `Access-Control-Allow-Origin: null`).
    ///
    /// A video opened by its link is shown by a page of the browser's own. Under
    /// [`SCRIPT_BLOCK`] that page has no origin, and newer Chromium then asks for
    /// the file with `Origin: null`. Every sandboxed frame has that origin, so the
    /// header is given only for what anyone with the link gets without signing in:
    /// a video on the short list, answered in full, in part or as unchanged,
    /// unsigned. (The page has just loaded the file, so its player often asks only
    /// whether it changed.) It goes without `Access-Control-Allow-Credentials`.
    pub fn cors(self, status: u16, content_type: Option<&str>) -> (bool, bool) {
        let video = content_type.is_some_and(|t| t.starts_with("video/") && is_shown(t));
        let open = self.unsigned && video && matches!(status, 200 | 206 | 304);
        (open, open && self.from_null)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn header(content_type: Option<&str>, name: &str) -> Option<&'static str> {
        let found = rules(content_type).into_iter().find(|(n, _)| *n == name);
        found.map(|(_, value)| value)
    }

    fn is_download(content_type: &str) -> bool {
        header(Some(content_type), "Content-Disposition") == Some("attachment")
    }

    /// Adding a type here is a decision: say in [`SHOWN`] why it cannot run.
    #[test]
    fn the_short_list_is_exactly_this() {
        assert_eq!(
            SHOWN,
            [
                "image/jpeg",
                "image/png",
                "image/webp",
                "image/gif",
                "image/avif",
                "image/bmp",
                "video/mp4",
                "video/webm",
                "video/quicktime",
                "text/plain",
                "application/json",
                "application/ld+json",
                "application/did+json",
                "application/jrd+json",
            ]
        );
    }

    #[test]
    fn the_short_list_is_shown_in_any_spelling() {
        for t in SHOWN {
            for spelling in [
                t.to_string(),
                t.to_uppercase(),
                format!(" {t} ; charset=utf-8"),
            ] {
                assert!(!is_download(&spelling), "{spelling}");
            }
        }
    }

    #[test]
    fn documents_and_unknown_types_are_downloads() {
        for t in [
            "text/html",
            "Text/HTML; charset=utf-8",
            "application/xhtml+xml",
            "image/svg+xml",
            "application/xml",
            "application/rss+xml",
            "application/pdf",
            "application/javascript",
            "text/css",
            "application/epub+zip",
            "application/x-odd",
            "image/x-odd",
            UNKNOWN,
            "",
            "picture",
        ] {
            assert!(is_download(t), "{t}");
        }
    }

    #[test]
    fn an_answer_without_a_type_still_gets_the_script_block() {
        assert_eq!(
            header(None, "Content-Security-Policy"),
            Some("default-src 'none'; media-src 'self'; sandbox")
        );
        assert_eq!(header(None, "X-Content-Type-Options"), Some("nosniff"));
        assert_eq!(header(None, "Content-Disposition"), None);
    }

    #[test]
    fn a_page_without_an_origin_loads_only_an_unsigned_video() {
        let null = Some("null");
        let cors = |method, auth, origin, status, media| {
            VideoRead::new(method, auth, origin).map(|r| r.cors(status, Some(media)))
        };
        for media in [
            "video/mp4",
            "video/webm; codecs=\"vp8,opus\"",
            "video/quicktime",
        ] {
            for (method, status) in [("GET", 200), ("GET", 206), ("GET", 304), ("HEAD", 200)] {
                assert_eq!(cors(method, None, null, status, media), Some((true, true)));
                // Any other origin, or none: only `Vary` is added.
                for origin in [
                    None,
                    Some("https://a.example"),
                    Some("NULL"),
                    Some("null, null"),
                    Some(""),
                ] {
                    let answer = cors(method, None, origin, status, media);
                    assert_eq!(answer, Some((true, false)), "{origin:?}");
                }
                // Signed, however badly.
                for auth in ["Nostr e30=", ""] {
                    let answer = cors(method, Some(auth), null, status, media);
                    assert_eq!(answer, Some((false, false)));
                }
            }
        }
        for status in [400, 401, 403, 404, 412, 416, 500, 503] {
            let answer = cors("GET", None, null, status, "video/mp4");
            assert_eq!(answer, Some((false, false)), "{status}");
        }
        for other in [
            "image/png",
            "text/html",
            "video/x-odd",
            "video/mp4, video/mp4",
            "application/json",
        ] {
            let answer = cors("GET", None, null, 200, other);
            assert_eq!(answer, Some((false, false)), "{other}");
        }
        for method in ["PUT", "POST", "PATCH", "DELETE", "OPTIONS"] {
            assert_eq!(cors(method, None, null, 200, "video/mp4"), None, "{method}");
        }
        let untyped = VideoRead::new("GET", None, null).unwrap().cors(200, None);
        assert_eq!(untyped, (false, false));
    }

    #[test]
    fn an_upload_type_is_stored_in_one_spelling() {
        for (sent, stored) in [
            (None, UNKNOWN),
            (Some(""), UNKNOWN),
            (Some("  "), UNKNOWN),
            (Some("IMAGE/Png"), "image/png"),
            (
                Some("\ttext/plain ; Charset=UTF-8 ;"),
                "text/plain; charset=UTF-8",
            ),
            (
                Some("application/ld+json; profile=\"https://example.com/a b\""),
                "application/ld+json; profile=\"https://example.com/a b\"",
            ),
        ] {
            assert_eq!(stored_type(sent).as_deref(), Some(stored), "{sent:?}");
        }
    }

    #[test]
    fn a_parameter_may_hold_a_comma_and_a_quoted_one_anything_printable() {
        for (sent, stored) in [
            (
                "video/webm;codecs=vp8,opus",
                "video/webm; codecs=\"vp8,opus\"",
            ),
            (
                "video/webm; codecs=vp8, opus ; x=1",
                "video/webm; codecs=\"vp8,opus\"; x=1",
            ),
            (
                "video/webm; codecs=\"vp8, opus\"",
                "video/webm; codecs=\"vp8, opus\"",
            ),
            ("text/plain; a=\"b;c\" ; d=e", "text/plain; a=\"b;c\"; d=e"),
            (
                "text/plain; a=\"b\\\"c\\\\\"",
                "text/plain; a=\"b\\\"c\\\\\"",
            ),
            ("text/plain; a=\"b\"", "text/plain; a=b"),
            ("text/plain; a=\"\"", "text/plain; a=\"\""),
        ] {
            assert_eq!(stored_type(Some(sent)).as_deref(), Some(stored), "{sent}");
            assert_eq!(served_type(Some(sent)), stored, "{sent}");
            assert_eq!(served_type(Some(stored)), stored, "{sent}");
        }
    }

    #[test]
    fn anything_but_one_media_type_is_refused_and_served_as_unknown() {
        for bad in [
            "image/png, image/png",
            "image/png;a=b, image/png",
            "image/png;a=b,image/png;c=d",
            "image/png;a=\"b, image/png\"",
            "image/png;a=\"b\", image/png",
            "image/png;a=\"b\"c",
            "image/png;a=\"b\\",
            "image/png;a=b,",
            "image/png;a=,b",
            "image/png;a=",
            "picture",
            "/png",
            "image/",
            "image/png/x",
            "image png",
            "image/p ng",
            "image/png; charset",
            "image/png; =x",
            "image/png; a = b",
            "image/png; a=\"b",
            "image/png\r\nx: y",
            "image/png\u{a0}",
            "im\u{e4}ge/png",
        ] {
            assert_eq!(stored_type(Some(bad)), None, "{bad:?}");
            assert_eq!(served_type(Some(bad)), UNKNOWN, "{bad:?}");
        }
        assert_eq!(served_type(None), UNKNOWN);
    }

    proptest! {
        /// Whatever an uploader writes: scripts are blocked, and a file is shown
        /// only if its type is on the list and nothing else.
        #[test]
        fn no_type_escapes_the_rules(raw in "[ -~\\t]{0,40}|[a-zA-Z]{1,6}/[a-z+]{1,8}[,; a-z/=\"\\\\]{0,16}") {
            prop_assert_eq!(header(Some(&raw), "Content-Security-Policy"), Some(SCRIPT_BLOCK));
            let served = served_type(Some(&raw));
            // Outside quotes there is no comma, so no reader sees a list.
            let mut quoted = false;
            let mut escaped = false;
            for c in served.chars() {
                match c {
                    _ if escaped => escaped = false,
                    '\\' if quoted => escaped = true,
                    '"' => quoted = !quoted,
                    ',' => prop_assert!(quoted, "{}", served),
                    _ => {}
                }
            }
            prop_assert!(!quoted);
            let media = served.split(';').next().unwrap();
            prop_assert_eq!(!is_download(&served), SHOWN.contains(&media));
            // Serving what was stored changes nothing.
            if let Some(stored) = stored_type(Some(&raw)) {
                prop_assert_eq!(served_type(Some(&stored)), stored);
            }
        }
    }
}
