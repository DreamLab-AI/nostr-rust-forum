//! The member's private pod as a plain file browser: listings, previews,
//! uploads and deletes, with GET, HEAD, PUT and DELETE only.

use std::fmt;

use serde_json::Value as Json;
use stratum_node_core::PodPath;

/// The largest file uploaded: 50 MiB. The node may accept less
/// (`max_pod_body_bytes`); it then answers 413.
pub const MAX_UPLOAD_BYTES: u64 = 50 * 1024 * 1024;

/// The most text shown in a preview: 256 KiB.
pub const MAX_PREVIEW_TEXT_BYTES: u64 = 256 * 1024;

/// The largest image shown in a preview: 20 MiB.
pub const MAX_PREVIEW_IMAGE_BYTES: u64 = 20 * 1024 * 1024;

/// The `Accept` value for a container listing.
pub const LISTING_ACCEPT: &str = "application/ld+json";

/// The `Accept` value for reading a file.
pub const ANY_ACCEPT: &str = "*/*";

/// The members a listing names its children under, as the pod server writes
/// them in JSON-LD.
const CONTAINS_KEYS: [&str; 3] = [
    "ldp:contains",
    "contains",
    "http://www.w3.org/ns/ldp#contains",
];

/// What a listed entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntryKind {
    /// A container.
    Folder,
    /// A resource.
    File,
    /// An access-control resource, shown but never deleted or previewed.
    AccessRules,
}

/// One child of a container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The child's own name, without a trailing `/`.
    pub name: String,
    /// Its full pod path.
    pub path: PodPath,
    /// What it is.
    pub kind: EntryKind,
}

/// A container's children, folders first, then files, then access rules,
/// each by name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listing {
    /// The children this client accepts.
    pub entries: Vec<Entry>,
    /// How many named children were not direct children of the container in
    /// this pod and so were left out.
    pub refused: usize,
}

impl Listing {
    /// Reads a JSON-LD container listing for `container` on the node at
    /// `origin`. Children may be named by absolute URL on `origin`, by
    /// absolute path, or relative to the container. Returns `None` when the
    /// body is not JSON.
    pub fn parse(origin: &str, container: &PodPath, body: &[u8]) -> Option<Self> {
        let value: Json = serde_json::from_slice(body).ok()?;
        let nodes: Vec<&Json> = match value.get("@graph").and_then(Json::as_array) {
            Some(graph) => graph.iter().collect(),
            None => match &value {
                Json::Array(items) => items.iter().collect(),
                other => vec![other],
            },
        };
        let mut ids = Vec::new();
        for node in nodes {
            for key in CONTAINS_KEYS {
                match node.get(key) {
                    Some(Json::Array(items)) => ids.extend(items.iter()),
                    Some(item) => ids.push(item),
                    None => {}
                }
            }
        }
        let mut listing = Self::default();
        for item in ids {
            let id = match item {
                Json::String(id) => Some(id.as_str()),
                Json::Object(map) => map.get("@id").and_then(Json::as_str),
                _ => None,
            };
            match id.and_then(|id| resolve(origin, container, id)) {
                Some(path) if !listing.entries.iter().any(|e| e.path == path) => {
                    listing.entries.push(entry(container, path));
                }
                Some(_) => {}
                None => listing.refused += 1,
            }
        }
        listing
            .entries
            .sort_by(|a, b| (a.kind, &a.name).cmp(&(b.kind, &b.name)));
        Some(listing)
    }
}

fn entry(container: &PodPath, path: PodPath) -> Entry {
    let rest = &path.as_str()[container.as_str().len()..];
    let name = rest.strip_suffix('/').unwrap_or(rest).to_owned();
    let kind = if path.is_container() {
        EntryKind::Folder
    } else if path.is_acl() {
        EntryKind::AccessRules
    } else {
        EntryKind::File
    };
    Entry { name, path, kind }
}

/// Resolves a listed child to a pod path that is a direct child of
/// `container` in the same pod, or `None`.
fn resolve(origin: &str, container: &PodPath, id: &str) -> Option<PodPath> {
    if id.is_empty()
        || id.contains(['?', '#', '%'])
        || id.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let path = if id.contains("://") {
        let rest = id.strip_prefix(origin)?;
        rest.starts_with('/').then(|| rest.to_owned())?
    } else if id.starts_with("//") {
        return None;
    } else if id.starts_with('/') {
        id.to_owned()
    } else if id
        .split('/')
        .next()
        .is_some_and(|first| first.contains(':'))
    {
        return None;
    } else {
        format!("{}{id}", container.as_str())
    };
    let child = PodPath::parse(&path).ok()?;
    if child.owner() != container.owner() {
        return None;
    }
    let rest = child.as_str().strip_prefix(container.as_str())?;
    let name = rest.strip_suffix('/').unwrap_or(rest);
    (!name.is_empty() && !name.contains('/')).then_some(child)
}

/// Whether the browser may offer to delete `path`: files only. A container
/// or an access-control resource is never deleted from here.
pub fn may_delete(path: &PodPath) -> bool {
    !path.is_container() && !path.is_acl()
}

/// The type every download is saved under, whatever the node said, so a
/// `blob:` URL on the forum's origin can never be rendered as HTML or SVG.
pub const DOWNLOAD_CONTENT_TYPE: &str = "application/octet-stream";

/// How long a download's `blob:` URL is kept before it is revoked, in
/// milliseconds: long enough for every browser to start the save.
pub const DOWNLOAD_URL_LIFETIME_MS: u32 = 30_000;

/// Whether a listing answer for `answered` may be shown: only if that folder
/// is still the one on screen. A slower answer for a folder the member has
/// left is dropped.
pub fn answer_is_current(shown: Option<&PodPath>, answered: &PodPath) -> bool {
    shown == Some(answered)
}

/// How a file is previewed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreviewKind {
    /// As plain text in a text node, cut at [`MAX_PREVIEW_TEXT_BYTES`].
    Text,
    /// As an image through a `blob:` URL of this raster media type.
    Image(&'static str),
    /// Not previewed; download only.
    None,
}

/// Raster image types previewed. SVG is excluded: it can carry script.
const RASTER_TYPES: [&str; 4] = ["image/png", "image/jpeg", "image/gif", "image/webp"];

/// How to preview a file of `content_type`. Only plain text, JSON and the
/// four raster image types are previewed; HTML and SVG are text at most,
/// never rendered.
pub fn preview_for(content_type: Option<&str>, size: Option<u64>) -> PreviewKind {
    let essence = content_type
        .and_then(|value| value.split(';').next())
        .map(|value| value.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if let Some(raster) = RASTER_TYPES.iter().find(|t| **t == essence) {
        return if size.is_some_and(|s| s > MAX_PREVIEW_IMAGE_BYTES) {
            PreviewKind::None
        } else {
            PreviewKind::Image(raster)
        };
    }
    let textual = essence.starts_with("text/")
        || essence == "application/json"
        || essence == "application/ld+json"
        || essence.ends_with("+json");
    if textual {
        PreviewKind::Text
    } else {
        PreviewKind::None
    }
}

/// The listing in the answer to a container read, or a sentence saying why
/// there is none.
///
/// # Errors
///
/// The node refused, the listing was too large to read whole, or it is not
/// JSON.
pub fn listing_from_reply(
    origin: &str,
    container: &PodPath,
    reply: &super::reply::Reply,
) -> Result<Listing, String> {
    if !reply.is_success() {
        return Err(reply.refusal().describe());
    }
    if reply.truncated {
        return Err("This folder's listing is too large to show here.".to_owned());
    }
    Listing::parse(origin, container, &reply.body)
        .ok_or_else(|| "The node's listing could not be read.".to_owned())
}

/// How to preview the answer to a file read: as [`preview_for`] says, except
/// that a body cut short by the reader's limit is never previewed.
pub fn preview_for_reply(reply: &super::reply::Reply) -> PreviewKind {
    if reply.truncated {
        return PreviewKind::None;
    }
    preview_for(
        reply.content_type.as_deref(),
        u64::try_from(reply.body.len()).ok(),
    )
}

/// Whether a download answer may be saved: a success whose body is whole.
///
/// # Errors
///
/// A sentence for the member when the node refused or the file is larger
/// than the browser may hold.
pub fn check_download(reply: &super::reply::Reply) -> Result<(), String> {
    if !reply.is_success() {
        return Err(reply.refusal().describe());
    }
    if reply.truncated {
        return Err("That file is larger than 256 MiB, too large to download here.".to_owned());
    }
    Ok(())
}

/// The parent folder of `container`, or `None` at the pod root.
pub fn parent_folder(container: &PodPath) -> Option<PodPath> {
    if *container == PodPath::pod_root(&container.owner()) {
        return None;
    }
    let trimmed = container.as_str().trim_end_matches('/');
    let cut = trimmed.rfind('/')?;
    PodPath::parse(&trimmed[..=cut]).ok()
}

/// Why a name cannot be used for an upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameProblem {
    /// Empty, `.` or `..`.
    Empty,
    /// A character outside `A-Z a-z 0-9 - . _ ~`.
    Character,
    /// Ends in `.acl`: access rules are not uploaded from here.
    AccessRules,
    /// Longer than 255 characters.
    TooLong,
}

impl fmt::Display for NameProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "Give the file a name.",
            Self::Character => {
                "File names on the node may use only letters, digits, '-', '.', '_' and '~'."
            }
            Self::AccessRules => "Names ending in .acl are reserved for access rules.",
            Self::TooLong => "That name is too long.",
        })
    }
}

impl std::error::Error for NameProblem {}

/// The longest file name accepted.
const MAX_NAME_LEN: usize = 255;

/// The pod path for uploading `name` into `container`.
///
/// # Errors
///
/// The [`NameProblem`] naming why `name` cannot be used.
pub fn upload_target(container: &PodPath, name: &str) -> Result<PodPath, NameProblem> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(NameProblem::Empty);
    }
    if name.len() > MAX_NAME_LEN {
        return Err(NameProblem::TooLong);
    }
    let grammar = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
    if !name.bytes().all(grammar) {
        return Err(NameProblem::Character);
    }
    if name.ends_with(".acl") {
        return Err(NameProblem::AccessRules);
    }
    if !container.is_container() {
        return Err(NameProblem::Empty);
    }
    container.join(name).map_err(|_| NameProblem::Character)
}

/// A name in the node's grammar suggested from a chosen file's name:
/// disallowed characters become `-`, and an empty result becomes `file`.
pub fn suggest_name(original: &str) -> String {
    let cleaned: String = original
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~') {
                c
            } else {
                '-'
            }
        })
        .take(MAX_NAME_LEN)
        .collect();
    let cleaned = cleaned.trim_matches('.').to_owned();
    let cleaned = cleaned
        .strip_suffix(".acl")
        .map_or(cleaned.clone(), |s| format!("{s}-acl"));
    if cleaned.is_empty() {
        "file".to_owned()
    } else {
        cleaned
    }
}

/// The `Content-Type` to store a file under, by its name's extension.
pub fn content_type_for(name: &str) -> &'static str {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    match ext.as_deref() {
        Some("txt" | "log") => "text/plain",
        Some("md") => "text/markdown",
        Some("csv") => "text/csv",
        Some("json") => "application/json",
        Some("jsonld") => "application/ld+json",
        Some("ttl") => "text/turtle",
        Some("html" | "htm") => "text/html",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("svg") => "image/svg+xml",
        Some("pdf") => "application/pdf",
        Some("zip") => "application/zip",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use stratum_node_core::DidNostr;

    use super::*;

    const ORIGIN: &str = "https://stratum.example";
    const A: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const B: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

    fn root() -> PodPath {
        PodPath::pod_root(&DidNostr::from_hex(A).expect("valid"))
    }

    fn docs() -> PodPath {
        root().join("docs/").expect("valid")
    }

    #[test]
    fn the_pod_servers_listing_shape_is_read_and_sorted() {
        let body = serde_json::json!({
            "@context": {"ldp": "http://www.w3.org/ns/ldp#"},
            "@id": format!("/pods/{A}/docs/"),
            "ldp:contains": [
                {"@id": format!("/pods/{A}/docs/b.txt")},
                {"@id": format!("/pods/{A}/docs/sub/")},
                {"@id": format!("{ORIGIN}/pods/{A}/docs/a.txt")},
                {"@id": "c.json"},
                {"@id": format!("/pods/{A}/docs/b.txt.acl")},
                {"@id": format!("/pods/{A}/docs/b.txt")},
            ],
        });
        let listing = Listing::parse(ORIGIN, &docs(), body.to_string().as_bytes()).expect("json");
        let names: Vec<(&str, EntryKind)> = listing
            .entries
            .iter()
            .map(|e| (e.name.as_str(), e.kind))
            .collect();
        assert_eq!(
            names,
            [
                ("sub", EntryKind::Folder),
                ("a.txt", EntryKind::File),
                ("b.txt", EntryKind::File),
                ("c.json", EntryKind::File),
                ("b.txt.acl", EntryKind::AccessRules),
            ]
        );
        assert_eq!(listing.refused, 0);
    }

    #[test]
    fn children_outside_this_container_or_pod_are_refused() {
        let body = serde_json::json!({
            "@graph": [{
                "contains": [
                    format!("/pods/{B}/docs/x"),
                    format!("/pods/{A}/other/x"),
                    format!("/pods/{A}/docs/deep/x"),
                    "https://elsewhere.example/pods/x",
                    "//elsewhere.example/x",
                    "javascript:alert(1)",
                    "a%2Fb",
                    "../escape",
                    "ok.txt",
                ]
            }]
        });
        let listing = Listing::parse(ORIGIN, &docs(), body.to_string().as_bytes()).expect("json");
        assert_eq!(listing.entries.len(), 1, "{listing:?}");
        assert_eq!(listing.entries[0].name, "ok.txt");
        assert_eq!(listing.refused, 8);
        assert_eq!(Listing::parse(ORIGIN, &docs(), b"<html>"), None);
    }

    #[test]
    fn only_files_are_deletable() {
        assert!(may_delete(&docs().join("a.txt").expect("valid")));
        assert!(!may_delete(&docs()));
        assert!(!may_delete(&root()));
        assert!(!may_delete(&docs().join("a.txt.acl").expect("valid")));
        assert!(!may_delete(&root().acl_path().expect("root acl")));
    }

    #[test]
    fn previews_are_text_or_raster_images_only() {
        assert_eq!(
            preview_for(Some("text/plain; charset=utf-8"), Some(10)),
            PreviewKind::Text
        );
        assert_eq!(
            preview_for(Some("application/json"), None),
            PreviewKind::Text
        );
        assert_eq!(preview_for(Some("text/html"), None), PreviewKind::Text);
        assert_eq!(
            preview_for(Some("IMAGE/PNG"), Some(10)),
            PreviewKind::Image("image/png")
        );
        assert_eq!(
            preview_for(Some("image/svg+xml"), Some(10)),
            PreviewKind::None
        );
        assert_eq!(
            preview_for(Some("image/jpeg"), Some(MAX_PREVIEW_IMAGE_BYTES + 1)),
            PreviewKind::None
        );
        assert_eq!(
            preview_for(Some("application/pdf"), None),
            PreviewKind::None
        );
        assert_eq!(preview_for(None, None), PreviewKind::None);
    }

    #[test]
    fn upload_names_follow_the_node_grammar() {
        assert_eq!(
            upload_target(&docs(), "notes-1_v2.~txt")
                .expect("valid")
                .as_str(),
            format!("/pods/{A}/docs/notes-1_v2.~txt")
        );
        for (name, problem) in [
            ("", NameProblem::Empty),
            (".", NameProblem::Empty),
            ("..", NameProblem::Empty),
            ("my file", NameProblem::Character),
            ("a/b", NameProblem::Character),
            ("caf\u{e9}", NameProblem::Character),
            ("x.acl", NameProblem::AccessRules),
        ] {
            assert_eq!(upload_target(&docs(), name), Err(problem), "{name:?}");
        }
        assert_eq!(
            upload_target(&docs(), &"a".repeat(MAX_NAME_LEN + 1)),
            Err(NameProblem::TooLong)
        );
    }

    #[test]
    fn suggested_names_are_always_uploadable() {
        for original in [
            "My Photo (1).JPG",
            "..",
            "",
            "été.txt",
            "rules.acl",
            "a/b\\c",
        ] {
            let name = suggest_name(original);
            assert!(
                upload_target(&docs(), &name).is_ok(),
                "{original:?} -> {name:?}"
            );
        }
        assert_eq!(suggest_name("My Photo (1).JPG"), "My-Photo--1-.JPG");
    }

    #[test]
    fn a_listing_answer_is_read_only_when_whole_and_successful() {
        use crate::stratum::reply::Reply;
        let ok = Reply {
            status: 200,
            body: br#"{"ldp:contains":[{"@id":"x.txt"}]}"#.to_vec(),
            ..Reply::default()
        };
        assert_eq!(
            listing_from_reply(ORIGIN, &docs(), &ok)
                .expect("listing")
                .entries
                .len(),
            1
        );
        let cut = Reply {
            truncated: true,
            ..ok.clone()
        };
        assert!(listing_from_reply(ORIGIN, &docs(), &cut)
            .unwrap_err()
            .contains("too large"));
        let html = Reply {
            body: b"<html>".to_vec(),
            ..ok.clone()
        };
        assert!(listing_from_reply(ORIGIN, &docs(), &html)
            .unwrap_err()
            .contains("could not be read"));
        let refused = Reply {
            status: 503,
            ..Reply::default()
        };
        assert!(listing_from_reply(ORIGIN, &docs(), &refused).is_err());
    }

    #[test]
    fn a_cut_answer_is_neither_previewed_nor_saved() {
        use crate::stratum::reply::Reply;
        let whole = Reply {
            status: 200,
            body: vec![0; 10],
            content_type: Some("image/png".into()),
            ..Reply::default()
        };
        assert_eq!(preview_for_reply(&whole), PreviewKind::Image("image/png"));
        assert_eq!(check_download(&whole), Ok(()));
        let cut = Reply {
            truncated: true,
            ..whole.clone()
        };
        assert_eq!(preview_for_reply(&cut), PreviewKind::None);
        assert!(check_download(&cut).unwrap_err().contains("too large"));
        let refused = Reply {
            status: 403,
            ..Reply::default()
        };
        assert!(check_download(&refused).is_err());
    }

    #[test]
    fn the_parent_of_a_folder_is_one_level_up_and_the_root_has_none() {
        assert_eq!(parent_folder(&root()), None);
        assert_eq!(parent_folder(&docs()), Some(root()));
        let deep = docs().join("a/").expect("valid").join("b/").expect("valid");
        assert_eq!(
            parent_folder(&deep).map(|p| p.as_str().to_owned()),
            Some(format!("/pods/{A}/docs/a/"))
        );
    }

    #[test]
    fn a_late_listing_for_a_folder_already_left_is_dropped() {
        let other = root().join("other/").expect("valid");
        assert!(answer_is_current(Some(&docs()), &docs()));
        assert!(!answer_is_current(Some(&other), &docs()));
        assert!(!answer_is_current(None, &docs()));
    }

    #[test]
    fn downloads_are_never_typed_as_renderable_content() {
        assert_eq!(DOWNLOAD_CONTENT_TYPE, "application/octet-stream");
        assert_eq!(
            preview_for(Some(DOWNLOAD_CONTENT_TYPE), Some(1)),
            PreviewKind::None
        );
    }

    #[test]
    fn content_types_follow_the_extension() {
        assert_eq!(content_type_for("a.PNG"), "image/png");
        assert_eq!(content_type_for("a.json"), "application/json");
        assert_eq!(content_type_for("noext"), "application/octet-stream");
    }
}
