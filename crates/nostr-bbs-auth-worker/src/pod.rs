//! Profile retrieval.
//!
//! Serves the authenticated user's WebID profile card from R2. Which object
//! that is depends on the pod's RECORDED layout (`quota_usage.profile_layout`
//! in the shared auth D1 database, read through [`nostr_bbs_core::pod_layout`]),
//! never on which files happen to exist: `profile/card` for a Legacy pod,
//! `profile/card.jsonld` for a JSON-LD pod.

use nostr_bbs_core::d1_helpers::js_str;
use nostr_bbs_core::pod_layout::{
    parse_stored_layout, Layout, StoredLayout, SELECT_PROFILE_LAYOUT_SQL,
};
use worker::*;

/// R2 key of the profile card for `pubkey` under `layout`.
pub(crate) fn profile_object_key(pubkey: &str, layout: Layout) -> String {
    format!("pods/{pubkey}{}", layout.card_path())
}

/// The `Content-Type` to answer with: the type the R2 object was stored with
/// when it is one a profile card may have, else the layout's own type.
///
/// Before the JSON-LD card existed this route labelled every card
/// `application/ld+json`, including the legacy HTML page; the label now follows
/// the bytes.
pub(crate) fn profile_content_type(stored: Option<&str>, layout: Layout) -> &'static str {
    let essence = stored
        .and_then(|t| t.split(';').next())
        .map(|t| t.trim().to_ascii_lowercase());
    match essence.as_deref() {
        Some("application/ld+json") => "application/ld+json",
        Some("text/html") => "text/html",
        _ => layout.card_content_type(),
    }
}

/// Interpret D1's row for [`SELECT_PROFILE_LAYOUT_SQL`]: no row, a `NULL`, or a
/// string. Any other type is an error rather than a guess.
pub(crate) fn stored_layout_from_row(
    row: Option<&serde_json::Value>,
) -> std::result::Result<StoredLayout, String> {
    let Some(row) = row else { return Ok(None) };
    match row.get("profile_layout") {
        // A present row always carries the selected column; if the serialiser
        // leaves a SQL NULL out instead of writing `null`, absence is NULL.
        None | Some(serde_json::Value::Null) => Ok(Some(None)),
        Some(serde_json::Value::String(s)) => Ok(Some(Some(s.clone()))),
        other => Err(format!("unexpected profile_layout column value: {other:?}")),
    }
}

/// The recorded layout of `pubkey`'s pod. A failed read and an unknown stored
/// value are both `Err`: neither is read as Legacy.
pub(crate) async fn read_layout(db: &D1Database, pubkey: &str) -> Result<Layout> {
    let row = db
        .prepare(SELECT_PROFILE_LAYOUT_SQL)
        .bind(&[js_str(pubkey)])
        .map_err(|e| Error::RustError(format!("d1 bind profile_layout: {e:?}")))?
        .first::<serde_json::Value>(None)
        .await
        .map_err(|e| Error::RustError(format!("d1 read profile_layout: {e:?}")))?;
    let stored = stored_layout_from_row(row.as_ref()).map_err(Error::RustError)?;
    parse_stored_layout(stored).map_err(|e| Error::RustError(e.to_string()))
}

fn json_error(status: u16, message: &str, cors: Headers) -> Result<Response> {
    let body = serde_json::json!({ "error": message });
    let json_str = serde_json::to_string(&body).map_err(|e| Error::RustError(e.to_string()))?;
    let resp = Response::ok(json_str)?
        .with_status(status)
        .with_headers(cors);
    resp.headers().set("Content-Type", "application/json").ok();
    Ok(resp)
}

/// Handle GET /api/profile: return the authenticated user's profile card from R2.
pub async fn handle_profile(pubkey: &str, env: &Env, cors: Headers) -> Result<Response> {
    let bucket = env.bucket("PODS")?;
    let layout = match env.d1("DB") {
        Ok(db) => match read_layout(&db, pubkey).await {
            Ok(l) => l,
            Err(e) => {
                console_error!("[profile] layout unavailable: {e}");
                return json_error(503, "Profile layout unavailable, retry shortly", cors);
            }
        },
        Err(e) => {
            console_error!("[profile] DB binding missing: {e}");
            return json_error(503, "Profile layout unavailable, retry shortly", cors);
        }
    };
    let r2_key = profile_object_key(pubkey, layout);

    let object = match bucket.get(&r2_key).execute().await? {
        Some(obj) => obj,
        None => return json_error(404, "Profile not found", cors),
    };

    let stored_type = object.http_metadata().content_type;
    let content_type = profile_content_type(stored_type.as_deref(), layout);
    let body = object
        .body()
        .ok_or_else(|| Error::RustError("R2 object has no body".to_string()))?;
    let bytes = body.bytes().await?;
    let resp = Response::from_bytes(bytes)?.with_headers(cors);
    resp.headers().set("Content-Type", content_type).ok();
    if content_type == "text/html" {
        // The legacy card is a member-editable HTML page: never let it run
        // script on this origin.
        resp.headers()
            .set("Content-Security-Policy", "sandbox; default-src 'none'")
            .ok();
        resp.headers().set("X-Content-Type-Options", "nosniff").ok();
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const PK: &str = "ab";

    #[test]
    fn the_card_object_follows_the_recorded_layout() {
        assert_eq!(
            profile_object_key(PK, Layout::Legacy),
            "pods/ab/profile/card"
        );
        assert_eq!(
            profile_object_key(PK, Layout::JsonLd),
            "pods/ab/profile/card.jsonld"
        );
    }

    #[test]
    fn the_content_type_follows_the_stored_object_not_a_blanket_label() {
        // The mislabel this fixes: a legacy HTML card went out as ld+json.
        assert_eq!(
            profile_content_type(Some("text/html"), Layout::Legacy),
            "text/html"
        );
        assert_eq!(
            profile_content_type(Some("text/html; charset=utf-8"), Layout::Legacy),
            "text/html"
        );
        assert_eq!(
            profile_content_type(Some("application/ld+json"), Layout::JsonLd),
            "application/ld+json"
        );
        // No stored type, or one a card may not have: the layout's type.
        assert_eq!(profile_content_type(None, Layout::Legacy), "text/html");
        assert_eq!(
            profile_content_type(None, Layout::JsonLd),
            "application/ld+json"
        );
        assert_eq!(
            profile_content_type(Some("application/javascript"), Layout::JsonLd),
            "application/ld+json"
        );
    }

    #[test]
    fn the_layout_row_is_read_without_guessing() {
        assert_eq!(stored_layout_from_row(None), Ok(None));
        assert_eq!(
            stored_layout_from_row(Some(&json!({"profile_layout": null}))),
            Ok(Some(None))
        );
        assert_eq!(
            parse_stored_layout(
                stored_layout_from_row(Some(&json!({"profile_layout": "jsonld"}))).unwrap()
            ),
            Ok(Layout::JsonLd)
        );
        assert_eq!(stored_layout_from_row(Some(&json!({}))), Ok(Some(None)));
        assert!(parse_stored_layout(Some(Some("JSONLD".into()))).is_err());
    }

    #[test]
    fn pod_base_urls_are_trimmed_before_appending_pubkey() {
        let pod_base_url = "https://pods.example.com/".trim_end_matches('/');
        let pubkey = "a".repeat(64);
        assert_eq!(
            format!("{pod_base_url}/pods/{pubkey}/profile/card#me"),
            format!("https://pods.example.com/pods/{pubkey}/profile/card#me")
        );
        assert_eq!(
            format!("{pod_base_url}/pods/{pubkey}/"),
            format!("https://pods.example.com/pods/{pubkey}/")
        );
        // The card URL helper agrees for both layouts.
        assert_eq!(
            nostr_bbs_core::pod_layout::card_document_url(
                "https://pods.example.com/",
                &pubkey,
                Layout::Legacy
            ),
            format!("https://pods.example.com/pods/{pubkey}/profile/card")
        );
    }
}
