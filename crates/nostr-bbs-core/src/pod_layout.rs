//! The recorded WebID layout of a member's pod.
//!
//! A pod's WebID profile card lives in one of two layouts:
//!
//! * [`Layout::Legacy`]: HTML with a JSON-LD data island at `profile/card`, WebID
//!   `<pod>/pods/<pk>/profile/card#me`. Every pod created before the JSON-LD
//!   card existed, and every pod whose layout was never recorded.
//! * [`Layout::JsonLd`]: plain JSON-LD at `profile/card.jsonld`, WebID
//!   `<pod>/pods/<pk>/profile/card.jsonld#me`. Pods created since.
//!
//! The layout is **recorded once**, at provisioning time, in the nullable
//! `quota_usage.profile_layout` column of the shared auth D1 database (the one
//! per-pod row the kit keeps), and is never inferred from which files exist: a
//! legacy member, or a Solid app acting for them, who writes `card.jsonld` would
//! otherwise silently move their WebID, and their DID document with it.
//!
//! | Stored value | Meaning |
//! |---|---|
//! | no row, or `NULL` | [`Layout::Legacy`], for ever |
//! | exactly `jsonld` | [`Layout::JsonLd`] |
//! | anything else | an error: never read as Legacy |
//!
//! A failed read of the column is an error too, never Legacy: an outage must not
//! print the wrong WebID for a JSON-LD pod.
//!
//! This module holds the pure parts shared by the pod worker and the auth
//! worker: the parser, the URL derivations and the SQL text. The `async` D1
//! calls live in each worker.

use solid_pod_rs::webid::{webid_jsonld_document_url, webid_legacy_document_url, webid_url_for};

pub use solid_pod_rs::webid::Layout;

/// The only value stored for a JSON-LD pod. A Legacy pod stores `NULL`.
pub const PROFILE_LAYOUT_JSONLD: &str = "jsonld";

/// Creates the per-pod row when no worker has yet. Identical to the pod
/// worker's `pay_ledger::DDL_QUOTA_USAGE` (a test there compares the two).
pub const DDL_QUOTA_USAGE: &str = "CREATE TABLE IF NOT EXISTS quota_usage (\
     pubkey TEXT PRIMARY KEY, \
     limit_bytes INTEGER NOT NULL DEFAULT 52428800, \
     used_bytes INTEGER NOT NULL DEFAULT 0, \
     updated_at INTEGER NOT NULL)";

/// Adds the recorded-layout column. Additive and nullable: every existing row
/// reads as `NULL`, which is [`Layout::Legacy`]. Run at worker start-up and
/// mirrored by the auth worker's `0006_quota_usage_profile_layout.sql`.
/// SQLite has no `ADD COLUMN IF NOT EXISTS`, so a second run fails harmlessly
/// and callers ignore the error.
pub const DDL_QUOTA_USAGE_PROFILE_LAYOUT: &str =
    "ALTER TABLE quota_usage ADD COLUMN profile_layout TEXT";

/// Reads a pod's row: no row yields no result, a row yields its (nullable)
/// `profile_layout`.
pub const SELECT_PROFILE_LAYOUT_SQL: &str =
    "SELECT profile_layout FROM quota_usage WHERE pubkey = ?1";

/// Records `jsonld` for a pod that has no row yet. Binds `?1` pubkey, `?2`
/// default limit in bytes, `?3` unix seconds. It never touches an existing
/// row, so it cannot move a pod that is already known: the caller reads the
/// row back and proceeds only if it now says `jsonld`.
pub const RECORD_PROFILE_LAYOUT_JSONLD_SQL: &str =
    "INSERT INTO quota_usage (pubkey, limit_bytes, used_bytes, updated_at, profile_layout) \
     VALUES (?1, ?2, 0, ?3, 'jsonld') \
     ON CONFLICT(pubkey) DO NOTHING";

/// Makes sure the pod's row exists, leaving an existing row exactly as it is.
/// Binds `?1` pubkey, `?2` default limit in bytes, `?3` unix seconds. Run before
/// a pod is deprovisioned: a Legacy pod that never took a write has no row,
/// and without one its emptied R2 prefix would look like a brand-new key, which
/// would be provisioned again as JSON-LD under a different WebID. The row's
/// `NULL` layout keeps it Legacy.
pub const ENSURE_QUOTA_ROW_SQL: &str =
    "INSERT INTO quota_usage (pubkey, limit_bytes, used_bytes, updated_at) \
     VALUES (?1, ?2, 0, ?3) \
     ON CONFLICT(pubkey) DO NOTHING";

/// A stored `profile_layout` value this build does not know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownLayout(pub String);

impl core::fmt::Display for UnknownLayout {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "unknown profile_layout value {:?}", self.0)
    }
}

impl std::error::Error for UnknownLayout {}

/// What the pod's row says.
///
/// `None` is "no row at all"; `Some(None)` is a row whose column is `NULL`.
/// Both mean Legacy to a reader, but provisioning tells them apart: a row, even
/// with a `NULL` layout, means the pod server has known this key before.
pub type StoredLayout = Option<Option<String>>;

/// Parse the stored column. `NULL` and no row are [`Layout::Legacy`]; exactly
/// `jsonld` is [`Layout::JsonLd`]; anything else (including `JSONLD`, `json-ld`,
/// `legacy` and the empty string) is [`UnknownLayout`].
///
/// ```
/// use nostr_bbs_core::pod_layout::{parse_stored_layout, Layout};
/// assert_eq!(parse_stored_layout(None).unwrap(), Layout::Legacy);
/// assert_eq!(parse_stored_layout(Some(None)).unwrap(), Layout::Legacy);
/// assert_eq!(
///     parse_stored_layout(Some(Some("jsonld".into()))).unwrap(),
///     Layout::JsonLd
/// );
/// assert!(parse_stored_layout(Some(Some("legacy".into()))).is_err());
/// ```
pub fn parse_stored_layout(stored: StoredLayout) -> Result<Layout, UnknownLayout> {
    match stored {
        None | Some(None) => Ok(Layout::Legacy),
        Some(Some(v)) if v == PROFILE_LAYOUT_JSONLD => Ok(Layout::JsonLd),
        Some(Some(v)) => Err(UnknownLayout(v)),
    }
}

/// The member's WebID under the recorded layout.
///
/// For [`Layout::Legacy`] this is byte-identical to the pre-JSON-LD
/// `solid_pod_rs::webid::webid_url`.
///
/// ```
/// use nostr_bbs_core::pod_layout::{webid_for, Layout};
/// assert_eq!(
///     webid_for("https://forum.example", "ab", Layout::Legacy),
///     "https://forum.example/pods/ab/profile/card#me"
/// );
/// assert_eq!(
///     webid_for("https://forum.example", "ab", Layout::JsonLd),
///     "https://forum.example/pods/ab/profile/card.jsonld#me"
/// );
/// ```
pub fn webid_for(pod_base: &str, pubkey: &str, layout: Layout) -> String {
    webid_url_for(pod_base, pubkey, layout)
}

/// URL of the card document (no fragment) under the recorded layout.
pub fn card_document_url(pod_base: &str, pubkey: &str, layout: Layout) -> String {
    match layout {
        Layout::JsonLd => webid_jsonld_document_url(pod_base, pubkey),
        Layout::Legacy => webid_legacy_document_url(pod_base, pubkey),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_and_missing_row_are_legacy() {
        assert_eq!(parse_stored_layout(None), Ok(Layout::Legacy));
        assert_eq!(parse_stored_layout(Some(None)), Ok(Layout::Legacy));
    }

    #[test]
    fn only_the_exact_fixed_string_is_json_ld() {
        assert_eq!(
            parse_stored_layout(Some(Some("jsonld".into()))),
            Ok(Layout::JsonLd)
        );
        for bad in [
            "", "JSONLD", "JsonLd", "json-ld", "legacy", "jsonld\n", " jsonld", "html", "card",
            "jsonld\0",
        ] {
            assert_eq!(
                parse_stored_layout(Some(Some(bad.into()))),
                Err(UnknownLayout(bad.into())),
                "{bad:?} must be an error, not Legacy"
            );
        }
    }

    #[test]
    fn legacy_urls_equal_the_unchanged_solid_pod_rs_helpers() {
        let (base, pk) = ("https://forum.example/", "ab".repeat(32));
        assert_eq!(
            webid_for(base, &pk, Layout::Legacy),
            solid_pod_rs::webid::webid_url(base, &pk)
        );
        assert_eq!(
            card_document_url(base, &pk, Layout::Legacy),
            solid_pod_rs::webid::webid_document_url(base, &pk)
        );
    }

    #[test]
    fn json_ld_urls_name_the_jsonld_card() {
        let pk = "ab".repeat(32);
        assert_eq!(
            webid_for("https://forum.example", &pk, Layout::JsonLd),
            format!("https://forum.example/pods/{pk}/profile/card.jsonld#me")
        );
        assert_eq!(
            card_document_url("https://forum.example", &pk, Layout::JsonLd),
            format!("https://forum.example/pods/{pk}/profile/card.jsonld")
        );
    }

    #[test]
    fn a_json_ld_webid_still_names_its_owner_to_the_event_tag_check() {
        let pk = "ab".repeat(32);
        let webid = webid_for("https://forum.example", &pk, Layout::JsonLd);
        assert!(crate::did::verify_webid_tag(&webid, &pk));
        assert!(!crate::did::verify_webid_tag(&webid, &"cd".repeat(32)));
    }

    #[test]
    fn the_record_sql_never_overwrites_an_existing_row() {
        assert!(RECORD_PROFILE_LAYOUT_JSONLD_SQL.contains("ON CONFLICT(pubkey) DO NOTHING"));
    }

    #[test]
    fn the_auth_worker_migration_runs_the_same_statements() {
        let sql = include_str!(
            "../../nostr-bbs-auth-worker/migrations/0006_quota_usage_profile_layout.sql"
        );
        // Whitespace is the only thing the two spellings may differ in.
        let norm = |t: &str| t.chars().filter(|c| !c.is_whitespace()).collect::<String>();
        let sql = norm(sql);
        assert!(sql.contains(&norm(DDL_QUOTA_USAGE)), "CREATE differs");
        assert!(
            sql.contains(&format!("{};", norm(DDL_QUOTA_USAGE_PROFILE_LAYOUT))),
            "ALTER differs"
        );
    }
}
