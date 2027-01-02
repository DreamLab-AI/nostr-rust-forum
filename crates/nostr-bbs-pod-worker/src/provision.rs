//! Pod provisioning — creates default directory structure, ACLs, and TypeIndex
//! documents for new Solid pods.
//!
//! TypeIndex bootstrap (rows 14/164/166 — JSS #301 + #297) mirrors the logic
//! published in solid-pod-rs v0.4.0-alpha.2 `provision.rs`. Both public and
//! private type indexes are created; the public one gets a sibling ACL granting
//! `foaf:Agent` read so Solid clients can discover a freshly bootstrapped pod's
//! public profile without fighting the default-private `/settings/.acl`.

use nostr_bbs_core::pod_layout::{parse_stored_layout, webid_for, Layout, StoredLayout};
use worker::*;

/// Default container structure for a new pod.
const DEFAULT_CONTAINERS: &[&str] = &[
    "profile/",
    "public/",
    "private/",
    "inbox/",
    "settings/",
    "media/",
    "media/public/",
];

/// Storage path of the public type-index document.
///
/// Mirrors `solid_pod_rs::provision::PUBLIC_TYPE_INDEX_PATH`.
pub const PUBLIC_TYPE_INDEX_PATH: &str = "settings/publicTypeIndex.jsonld";

/// Storage path of the private type-index document.
///
/// Mirrors `solid_pod_rs::provision::PRIVATE_TYPE_INDEX_PATH`.
pub const PRIVATE_TYPE_INDEX_PATH: &str = "settings/privateTypeIndex.jsonld";

/// Storage path of the sibling ACL for the public type-index document.
///
/// Mirrors `solid_pod_rs::provision::PUBLIC_TYPE_INDEX_ACL_PATH`.
pub const PUBLIC_TYPE_INDEX_ACL_PATH: &str = "settings/publicTypeIndex.jsonld.acl";

/// Render the JSON-LD body for a Solid TypeIndex document.
///
/// `visibility_marker` is either `"solid:ListedDocument"` (public) or
/// `"solid:UnlistedDocument"` (private). Mirrors
/// `solid_pod_rs::provision::render_type_index_body`.
fn render_type_index_body(pod_base_url: &str, visibility_marker: &str) -> Vec<u8> {
    let body = serde_json::json!({
        "@context": { "solid": "http://www.w3.org/ns/solid/terms#" },
        "@id": pod_base_url,
        "@type": ["solid:TypeIndex", visibility_marker],
        "http://www.w3.org/ns/solid/terms#TypeRegistration": []
    });
    serde_json::to_vec_pretty(&body).unwrap_or_default()
}

/// Build the ACL JSON-LD body for `publicTypeIndex.jsonld`.
///
/// Grants:
/// - Pod owner (`did:nostr:{pubkey}`) → `acl:Read`, `acl:Write`, `acl:Control`
/// - Public (`foaf:Agent`) → `acl:Read`
///
/// Placed at `settings/publicTypeIndex.jsonld.acl` so it overrides the
/// default-private `/settings/.acl` for this one resource.
fn render_public_type_index_acl(owner_did: &str) -> Vec<u8> {
    let acl = serde_json::json!({
        "@context": {
            "acl": "http://www.w3.org/ns/auth/acl#",
            "foaf": "http://xmlns.com/foaf/0.1/"
        },
        "@graph": [
            {
                "@id": "#owner",
                "@type": "acl:Authorization",
                "acl:agent": { "@id": owner_did },
                "acl:accessTo": { "@id": format!("/{PUBLIC_TYPE_INDEX_PATH}") },
                "acl:mode": [
                    { "@id": "acl:Read" },
                    { "@id": "acl:Write" },
                    { "@id": "acl:Control" }
                ]
            },
            {
                "@id": "#public",
                "@type": "acl:Authorization",
                "acl:agentClass": { "@id": "foaf:Agent" },
                "acl:accessTo": { "@id": format!("/{PUBLIC_TYPE_INDEX_PATH}") },
                "acl:mode": { "@id": "acl:Read" }
            }
        ]
    });
    serde_json::to_vec_pretty(&acl).unwrap_or_default()
}

/// One object a provisioning run writes.
pub(crate) struct PodObject {
    /// R2 key.
    pub(crate) key: String,
    pub(crate) body: Vec<u8>,
    pub(crate) content_type: &'static str,
}

/// The store a provisioning run talks to: the pod's R2 prefix and the D1 row
/// that records its layout. Production uses [`CfStore`]; the tests use an
/// in-memory store that can be made to fail part-way through.
pub(crate) trait PodStore {
    /// The pod's `quota_usage` row: no row, a row with a `NULL` layout, or the
    /// stored string. A failed read is an `Err`, never "no row".
    async fn stored_layout(&self, owner_pubkey: &str) -> Result<StoredLayout>;
    /// True when no R2 object exists under `pods/<owner>/`.
    async fn prefix_is_empty(&self, owner_pubkey: &str) -> Result<bool>;
    /// Propose a layout for a key with no row: insert `jsonld` or a `NULL`
    /// (Legacy) row. Never changes an existing row, so when two requests race,
    /// the first insert is the only one that counts.
    async fn propose_layout(&self, owner_pubkey: &str, layout: Layout) -> Result<()>;
    /// Write `key` only if nothing is stored there; `Ok(false)` when something
    /// is, and then the existing bytes are left untouched.
    async fn put_if_absent(&self, obj: &PodObject) -> Result<bool>;
}

/// The layout to PROPOSE for a key that has no row.
///
/// A JSON-LD pod always has its row before its first object (provisioning
/// records it first), so a key with no row and objects under its prefix can only
/// be a pod from before layouts were recorded: Legacy. Nothing stored means a
/// new pod. This is only ever a proposal: the row decides, see
/// [`provision_with`], and nothing acts on the prefix listing directly.
pub(crate) fn propose(prefix_empty: bool) -> Layout {
    if prefix_empty {
        Layout::JsonLd
    } else {
        Layout::Legacy
    }
}

/// The layout a row says: `jsonld` is JSON-LD, `NULL` is Legacy, anything else
/// is an error. A missing row is an error too: it is read after the proposal was
/// inserted, so "no row" means the write was lost, and guessing would be wrong.
pub(crate) fn layout_of_row(stored: StoredLayout) -> std::result::Result<Layout, String> {
    match stored {
        None => Err("no profile_layout row after recording one".into()),
        Some(value) => parse_stored_layout(Some(value)).map_err(|e| e.to_string()),
    }
}

fn ld_json() -> &'static str {
    "application/ld+json"
}

fn acl_object(base: &str, rel: &str, acl: &serde_json::Value) -> PodObject {
    PodObject {
        key: format!("{base}/{rel}"),
        body: serde_json::to_vec(acl).unwrap_or_default(),
        content_type: ld_json(),
    }
}

/// Every object of a pod, in write order. The rules that open something come first:
/// what is stored in the pod while it is made is then judged by them, not by the
/// owner's rule at the root alone. The card comes after everything its
/// WebID document links to, and the root marker (what `pod_exists` checks) is
/// NOT in this list: it is written last by [`provision_with`].
pub(crate) fn pod_objects(
    layout: Layout,
    owner_pubkey: &str,
    owner_did: &str,
    pod_base: &str,
    display_name: Option<&str>,
) -> Vec<PodObject> {
    let base = format!("pods/{owner_pubkey}");
    let mut out = Vec::new();

    for container in DEFAULT_CONTAINERS {
        let meta = serde_json::json!({
            "@context": {"ldp": "http://www.w3.org/ns/ldp#"},
            "@type": "ldp:BasicContainer"
        });
        out.push(PodObject {
            key: format!("{base}/{container}"),
            body: serde_json::to_vec(&meta).unwrap_or_default(),
            content_type: ld_json(),
        });
    }

    let full =
        serde_json::json!([{"@id": "acl:Read"}, {"@id": "acl:Write"}, {"@id": "acl:Control"}]);
    let owner = || {
        serde_json::json!({
            "@id": "#owner",
            "acl:agent": {"@id": owner_did},
            "acl:accessTo": {"@id": "./"},
            "acl:default": {"@id": "./"},
            "acl:mode": full
        })
    };
    let acl_ctx = serde_json::json!({"acl": "http://www.w3.org/ns/auth/acl#"});

    // Root ACL: owner has full control
    out.push(acl_object(
        &base,
        ".acl",
        &serde_json::json!({"@context": acl_ctx, "@graph": [owner()]}),
    ));

    // Public container: world-readable, owner full control
    let public_read = serde_json::json!({
        "@id": "#public",
        "acl:agentClass": {"@id": "foaf:Agent"},
        "acl:accessTo": {"@id": "./"},
        "acl:default": {"@id": "./"},
        "acl:mode": {"@id": "acl:Read"}
    });
    let public_acl = serde_json::json!({"@context": acl_ctx, "@graph": [public_read, owner()]});
    out.push(acl_object(&base, "public/.acl", &public_acl));
    // The forum-client writes images to `/media/public/`; provisioning it
    // explicitly keeps the user-facing media flow aligned with the browser UI.
    out.push(acl_object(&base, "media/public/.acl", &public_acl));

    // Private container: owner-only
    out.push(acl_object(
        &base,
        "private/.acl",
        &serde_json::json!({"@context": acl_ctx, "@graph": [owner()]}),
    ));

    // Inbox: append for authenticated, read+write+control for owner
    out.push(acl_object(
        &base,
        "inbox/.acl",
        &serde_json::json!({"@context": acl_ctx, "@graph": [{
            "@id": "#authenticated-append",
            "acl:agentClass": {"@id": "acl:AuthenticatedAgent"},
            "acl:accessTo": {"@id": "./"},
            "acl:default": {"@id": "./"},
            "acl:mode": {"@id": "acl:Append"}
        }, owner()]}),
    ));

    // Profile container ACL: public-readable (for WebID), owner full control.
    // `acl:default` makes it cover every document in `profile/`, so it covers
    // `card` and `card.jsonld` alike; no per-card ACL is needed.
    out.push(acl_object(&base, "profile/.acl", &public_acl));

    // Settings container ACL: owner-only
    out.push(acl_object(
        &base,
        "settings/.acl",
        &serde_json::json!({"@context": acl_ctx, "@graph": [owner()]}),
    ));

    // TypeIndex bootstrap (rows 14/164/166 — JSS #301 + #297). The public
    // TypeIndex gets a sibling ACL granting foaf:Agent read so Solid clients
    // can discover the pod's public profile. The private TypeIndex inherits the
    // default-private /settings/.acl. Mirrors solid-pod-rs provision_pod.
    let pod_url = format!("{pod_base}/pods/{owner_pubkey}/");
    out.push(PodObject {
        key: format!("{base}/{PUBLIC_TYPE_INDEX_PATH}"),
        body: render_type_index_body(
            &format!("{pod_url}{PUBLIC_TYPE_INDEX_PATH}"),
            "solid:ListedDocument",
        ),
        content_type: ld_json(),
    });
    out.push(PodObject {
        key: format!("{base}/{PRIVATE_TYPE_INDEX_PATH}"),
        body: render_type_index_body(
            &format!("{pod_url}{PRIVATE_TYPE_INDEX_PATH}"),
            "solid:UnlistedDocument",
        ),
        content_type: ld_json(),
    });
    out.push(PodObject {
        key: format!("{base}/{PUBLIC_TYPE_INDEX_ACL_PATH}"),
        body: render_public_type_index_acl(owner_did),
        content_type: ld_json(),
    });

    // The WebID card, of the plan's layout and no other.
    out.push(match layout {
        Layout::JsonLd => PodObject {
            key: format!("{base}/profile/card.jsonld"),
            // The pod's name IS its owner key, and the `.acl` above names the
            // same key as owner, so the card asserts nothing the pod does not.
            body: crate::webid::generate_webid_jsonld_string(
                owner_pubkey,
                Some(&owner_pubkey.to_ascii_lowercase()),
                display_name,
                pod_base,
                None,
            )
            .into_bytes(),
            content_type: Layout::JsonLd.card_content_type(),
        },
        Layout::Legacy => PodObject {
            key: format!("{base}/profile/card"),
            body: crate::webid::generate_webid_html(owner_pubkey, display_name, pod_base)
                .into_bytes(),
            content_type: Layout::Legacy.card_content_type(),
        },
    });
    // The rules that open something come first, and then the one at the root, by which
    // the owner can store anything at all. The sort is stable.
    let root = format!("{base}{}", crate::acl::ROOT_ACL);
    out.sort_by_key(|object| match opens(object) {
        true => 0,
        false if object.key == root => 1,
        false => 2,
    });
    out
}

/// The access rules of a new pod by which anything is public, in the order they are
/// written. One that is taken away leaves a mark ([`crate::acl::RULE_TAKEN_AWAY`]), so
/// that a request that is still making the pod does not put it back.
pub(crate) const OPENING_RULES: [&str; 4] = [
    "/public/.acl",
    "/media/public/.acl",
    "/profile/.acl",
    "/settings/publicTypeIndex.jsonld.acl",
];

/// Whether `object` is an access rule by which anything is public.
fn opens(object: &PodObject) -> bool {
    object.key.ends_with(".acl")
        && crate::acl::parse_acl_with_cap(&object.body)
            .is_none_or(|rule| crate::acl::makes_public(&rule))
}

/// Settle a key's layout: the one rule, shared by provisioning and by the
/// ensure-row step that runs before a write or delete.
///
/// Read the row. With none, propose from the R2 prefix ([`propose`]), insert
/// the proposal without overwriting, read the row back and follow it. Never
/// changes an existing row, and the listing is never acted on directly.
pub(crate) async fn settle_layout<S: PodStore>(store: &S, owner_pubkey: &str) -> Result<Layout> {
    let mut stored = store.stored_layout(owner_pubkey).await?;
    if stored.is_none() {
        let proposal = propose(store.prefix_is_empty(owner_pubkey).await?);
        store.propose_layout(owner_pubkey, proposal).await?;
        stored = store.stored_layout(owner_pubkey).await?;
    }
    layout_of_row(stored).map_err(Error::RustError)
}

/// [`settle_layout`] against Cloudflare R2 and D1. Used before an authorised
/// write, delete or ACL change, so that a Legacy pod (objects stored, no row) is
/// recorded `NULL` while it still has objects, and a key with nothing stored is
/// recorded `jsonld`, exactly as provisioning would.
pub(crate) async fn settle_layout_cf(
    bucket: &Bucket,
    db: &D1Database,
    owner_pubkey: &str,
    default_quota: u64,
) -> Result<Layout> {
    settle_layout(
        &CfStore {
            bucket,
            db,
            default_quota,
        },
        owner_pubkey,
    )
    .await
}

/// Provisioning, against any [`PodStore`].
///
/// # The D1 row is the only decider
///
/// 1. Read the row. If there is none, list the R2 prefix and **propose** a
///    layout: Legacy (a `NULL` row) when anything is stored, `jsonld` when
///    nothing is. Insert the proposal with `ON CONFLICT DO NOTHING`.
/// 2. **Read the row back and follow it**, whatever this request proposed. If a
///    concurrent request inserted first, its row wins and this request follows
///    it, so two requests for one key can never write two layouts' cards.
///    The listing only ever informs the proposal; nothing acts on it directly.
/// 3. Write every object create-only: an existing object is never replaced, so
///    a repeat run cannot rewrite a card, an ACL or an owner's edit.
/// 4. Write the **root marker last**. `pod_exists` (the 409 guard) looks at it,
///    so a run interrupted anywhere before this step is not "a pod that exists":
///    the next call resumes (step 1 finds the row) instead of being refused, and
///    finishes under the same layout.
///
/// Interrupted after step 2, before the card: the layout is recorded and the
/// card is absent. Served as 404 (a JSON-LD pod's card is never generated) until
/// the retry writes it. Interrupted before step 2: nothing is recorded and
/// nothing but ordinary containers can exist; the retry decides afresh.
/// Recording after the card would instead leave a card with no record.
///
/// Returns the layout of the pod, which the caller prints as the WebID.
pub(crate) async fn provision_with<S: PodStore>(
    store: &S,
    owner_pubkey: &str,
    pod_base: &str,
    display_name: Option<&str>,
) -> Result<Layout> {
    let layout = settle_layout(store, owner_pubkey).await?;

    // Canonical owner DID, minted through the shared helper so the URI scheme
    // stays consistent with the rest of the ecosystem. Falls back to the literal
    // form only if `owner_pubkey` is not valid hex (callers validate upstream).
    let owner_did = crate::did::NostrPubkey::from_hex(owner_pubkey)
        .map(|pk| nostr_bbs_core::did_nostr_uri(&pk))
        .unwrap_or_else(|_| format!("did:nostr:{owner_pubkey}"));

    for obj in pod_objects(layout, owner_pubkey, &owner_did, pod_base, display_name) {
        store.put_if_absent(&obj).await?;
    }

    // Root container marker, last.
    let root_meta = serde_json::json!({
        "@context": {"ldp": "http://www.w3.org/ns/ldp#"},
        "@type": "ldp:BasicContainer"
    });
    store
        .put_if_absent(&PodObject {
            key: format!("pods/{owner_pubkey}/"),
            body: serde_json::to_vec(&root_meta).unwrap_or_default(),
            content_type: ld_json(),
        })
        .await?;
    Ok(layout)
}

/// The Cloudflare store: R2 for objects, the shared auth D1 for the layout row.
struct CfStore<'a> {
    bucket: &'a Bucket,
    db: &'a D1Database,
    default_quota: u64,
}

impl PodStore for CfStore<'_> {
    async fn stored_layout(&self, owner_pubkey: &str) -> Result<StoredLayout> {
        crate::layout::read_stored_layout(self.db, owner_pubkey).await
    }

    async fn prefix_is_empty(&self, owner_pubkey: &str) -> Result<bool> {
        nothing_stored(self.bucket, owner_pubkey).await
    }

    async fn propose_layout(&self, owner_pubkey: &str, layout: Layout) -> Result<()> {
        crate::layout::propose_layout(self.db, owner_pubkey, layout, self.default_quota)
            .await
            .map(|_| ())
    }

    async fn put_if_absent(&self, obj: &PodObject) -> Result<bool> {
        let stored = self
            .bucket
            .put(&obj.key, obj.body.clone())
            .http_metadata(HttpMetadata {
                content_type: Some(obj.content_type.into()),
                ..Default::default()
            })
            .only_if(crate::create_only_condition())
            .execute()
            .await?;
        Ok(stored.is_some())
    }
}

/// Provision a pod under its recorded layout and return that layout.
///
/// A key nothing is known about (no row, nothing stored) gets a **JSON-LD** pod
/// (`profile/card.jsonld`, layout recorded in D1). A key with a row follows the
/// row; a key with no row but stored objects is recorded as Legacy and is never
/// moved: see [`provision_with`] for the rules and the write order.
///
/// **Divergence from upstream `solid_pod_rs::provision::provision_pod`
/// (alpha.12):** this CF-Workers port intentionally does NOT perform
/// `git init -b main` against the pod root. The alpha.12 `git` feature
/// pulls in `tokio::process` for the `git init` subprocess fallback,
/// which has no `wasm32-unknown-unknown` target. CF Workers also lacks
/// process-spawning and a Tokio runtime, so the upstream code path is
/// structurally unreachable here. See **ADR-089** (`docs/archive/adr/ADR-089-git-pods-cf-workers-limitation.md`)
/// for the option matrix and shipping decision. Pods provisioned by
/// this worker are LDP+R2 prefixes with no git history; the parallel
/// agentbox deployment of the same kit does git-init on its server
/// Tokio runtime, so users on that tier get a clone-able pod. The
/// forum-client surfaces a clone URL with an "available on git-init-
/// enabled deployments" caveat to bridge the two tiers.
///
/// Native Git anchoring is intentionally not implemented in this Worker crate.
/// Native deployments must use the separately maintained `solid-pod-rs` Git
/// service and a platform secret store; this crate never persists signing keys
/// in repository configuration.
pub async fn provision_pod(
    bucket: &Bucket,
    db: &D1Database,
    kv: &kv::KvStore,
    owner_pubkey: &str,
    pod_base: &str,
    display_name: Option<&str>,
    default_quota: u64,
) -> Result<Layout> {
    let store = CfStore {
        bucket,
        db,
        default_quota,
    };
    let layout = provision_with(&store, owner_pubkey, pod_base, display_name).await?;

    // Initialize quota (KV-based; D1 migration pending)
    #[allow(deprecated)]
    crate::quota::update_usage(kv, owner_pubkey, 0).await?;

    Ok(layout)
}

/// The WebID of a pod under its recorded layout.
pub fn webid_of(pod_base: &str, owner_pubkey: &str, layout: Layout) -> String {
    webid_for(pod_base, owner_pubkey, layout)
}

/// Whether no object is stored under `pods/<owner>/`.
pub(crate) async fn nothing_stored(bucket: &Bucket, owner_pubkey: &str) -> Result<bool> {
    let prefix = format!("pods/{owner_pubkey}/");
    let page = bucket.list().prefix(prefix).limit(1).execute().await?;
    Ok(page.objects().is_empty())
}

/// Whether the key never had a pod here: nothing is stored for it, and it has no
/// `quota_usage` row and no rule from before rules were stored in the pod.
///
/// Another request may be told the same, so this decides nothing until
/// [`is_the_first`] has.
///
/// The row is made by [`settle_layout_cf`] before every authorised write, and before
/// a pod is taken away, which keeps it. So a write that is still under way, judged by
/// the rules of a pod that is gone by now, has left a row.
pub(crate) async fn never_had_a_pod(
    bucket: &Bucket,
    db: &D1Database,
    kv: &kv::KvStore,
    owner_pubkey: &str,
) -> Result<bool> {
    let row = crate::layout::read_stored_layout(db, owner_pubkey).await?;
    Ok(row.is_none()
        && nothing_stored(bucket, owner_pubkey).await?
        && kv
            .get(&crate::acl::old_rule_key(owner_pubkey))
            .text()
            .await?
            .is_none())
}

/// Makes the row of a key that [`never_had_a_pod`], and says whether this request made
/// it. Only one ever does, however many ask at once.
pub(crate) async fn is_the_first(
    db: &D1Database,
    owner_pubkey: &str,
    default_quota: u64,
) -> Result<bool> {
    crate::layout::propose_layout(db, owner_pubkey, propose(true), default_quota).await
}

/// Check if a pod exists (has a root container).
///
/// The root marker is the last object [`provision_with`] writes, so a pod
/// whose creation was interrupted does not "exist" yet and is resumed rather
/// than refused.
pub async fn pod_exists(bucket: &Bucket, owner_pubkey: &str) -> bool {
    let key = format!("pods/{owner_pubkey}/");
    bucket
        .get(&key)
        .execute()
        .await
        .map(|o| o.is_some())
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_containers_are_valid() {
        for c in DEFAULT_CONTAINERS {
            assert!(c.ends_with('/'), "Container must end with /: {c}");
            assert!(!c.contains(".."), "No traversal: {c}");
        }
    }

    #[test]
    fn default_containers_include_required() {
        let names: Vec<&str> = DEFAULT_CONTAINERS.to_vec();
        assert!(names.contains(&"profile/"));
        assert!(names.contains(&"public/"));
        assert!(names.contains(&"private/"));
        assert!(names.contains(&"inbox/"));
        assert!(names.contains(&"settings/"));
        assert!(names.contains(&"media/"));
        assert!(names.contains(&"media/public/"));
    }

    #[test]
    fn type_index_paths_are_under_settings() {
        assert!(PUBLIC_TYPE_INDEX_PATH.starts_with("settings/"));
        assert!(PRIVATE_TYPE_INDEX_PATH.starts_with("settings/"));
        assert!(PUBLIC_TYPE_INDEX_ACL_PATH.starts_with("settings/"));
        assert!(PUBLIC_TYPE_INDEX_ACL_PATH.ends_with(".acl"));
    }

    #[test]
    fn render_type_index_body_is_valid_json() {
        let body = render_type_index_body(
            "https://pods.example/settings/publicTypeIndex.jsonld",
            "solid:ListedDocument",
        );
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let types = v["@type"].as_array().unwrap();
        let type_strs: Vec<&str> = types.iter().filter_map(|t| t.as_str()).collect();
        assert!(type_strs.contains(&"solid:TypeIndex"));
        assert!(type_strs.contains(&"solid:ListedDocument"));
    }

    #[test]
    fn render_public_type_index_acl_is_valid_json() {
        let body = render_public_type_index_acl("did:nostr:aabb");
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(v["@graph"].is_array());
        let graph = v["@graph"].as_array().unwrap();
        assert_eq!(graph.len(), 2);
        // One entry for owner, one for foaf:Agent
        let ids: Vec<&str> = graph.iter().filter_map(|e| e["@id"].as_str()).collect();
        assert!(ids.contains(&"#owner"));
        assert!(ids.contains(&"#public"));
    }

    /// Regression: solid-pod-rs's wac evaluator only matches leading-slash
    /// pod-relative `acl:accessTo` IRIs. If the accessTo is emitted without the
    /// leading slash the public-read carve-out never matches AND the owner is
    /// locked out of `publicTypeIndex.jsonld`. Every authorization's accessTo
    /// must therefore start with "/".
    #[test]
    fn render_public_type_index_acl_access_to_has_leading_slash() {
        let body = render_public_type_index_acl("did:nostr:aabb");
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let graph = v["@graph"].as_array().unwrap();
        for entry in graph {
            let access_to = entry["acl:accessTo"]["@id"]
                .as_str()
                .expect("acl:accessTo @id must be a string");
            assert!(
                access_to.starts_with('/'),
                "acl:accessTo must be a leading-slash pod-relative path: {access_to}"
            );
            assert_eq!(access_to, format!("/{PUBLIC_TYPE_INDEX_PATH}"));
        }
    }

    // -----------------------------------------------------------------
    // Layout recording, ordering and the "existing pods never move" rule,
    // against an in-memory store that can fail part-way through.
    // -----------------------------------------------------------------

    use nostr_bbs_core::pod_layout::{UnknownLayout, PROFILE_LAYOUT_JSONLD};
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    const PK: &str = "00000000000000000000000000000000000000000000000000000000000000a1";
    const BASE: &str = "https://forum.example";

    fn block_on<F: Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("fixture future pended"),
        }
    }

    /// A hook run at a chosen point of a request, to interleave another one.
    type Hook = Box<dyn FnOnce(&Mem)>;

    #[derive(Default)]
    struct Mem {
        row: RefCell<StoredLayout>,
        objects: RefCell<BTreeMap<String, (Vec<u8>, String)>>,
        /// Fail the Nth `put_if_absent` (1-based) and every call after it.
        fail_from_put: Cell<Option<usize>>,
        puts: Cell<usize>,
        /// Every layout a run proposed, in order.
        proposals: RefCell<Vec<Layout>>,
        /// Runs once, just before the R2 listing: another request's turn.
        before_list: RefCell<Option<Hook>>,
        /// What a racing request writes into the row before our insert.
        race_row: RefCell<Option<StoredLayout>>,
    }

    impl PodStore for Mem {
        async fn stored_layout(&self, _: &str) -> Result<StoredLayout> {
            Ok(self.row.borrow().clone())
        }
        async fn prefix_is_empty(&self, _: &str) -> Result<bool> {
            let hook = self.before_list.borrow_mut().take();
            if let Some(hook) = hook {
                hook(self);
            }
            Ok(self.objects.borrow().is_empty())
        }
        async fn propose_layout(&self, _: &str, layout: Layout) -> Result<()> {
            self.proposals.borrow_mut().push(layout);
            if let Some(r) = self.race_row.borrow_mut().take() {
                *self.row.borrow_mut() = r;
            }
            // INSERT … ON CONFLICT DO NOTHING
            let mut row = self.row.borrow_mut();
            if row.is_none() {
                *row = Some(match layout {
                    Layout::JsonLd => Some(PROFILE_LAYOUT_JSONLD.into()),
                    Layout::Legacy => None,
                });
            }
            Ok(())
        }
        async fn put_if_absent(&self, obj: &PodObject) -> Result<bool> {
            self.puts.set(self.puts.get() + 1);
            if let Some(n) = self.fail_from_put.get() {
                if self.puts.get() >= n {
                    return Err(Error::RustError("injected R2 failure".into()));
                }
            }
            let mut objects = self.objects.borrow_mut();
            if objects.contains_key(&obj.key) {
                return Ok(false);
            }
            objects.insert(obj.key.clone(), (obj.body.clone(), obj.content_type.into()));
            Ok(true)
        }
    }

    fn key(rel: &str) -> String {
        format!("pods/{PK}/{rel}")
    }

    fn run(mem: &Mem) -> Result<Layout> {
        block_on(provision_with(mem, PK, BASE, Some("Alice")))
    }

    #[test]
    fn a_new_pod_gets_the_json_ld_card_and_a_recorded_layout() {
        let mem = Mem::default();
        assert_eq!(run(&mem).unwrap(), Layout::JsonLd);
        assert_eq!(*mem.row.borrow(), Some(Some("jsonld".to_string())));

        let objects = mem.objects.borrow();
        let (card, ct) = objects
            .get(&key("profile/card.jsonld"))
            .expect("card.jsonld");
        assert_eq!(ct, "application/ld+json");
        assert!(
            !objects.contains_key(&key("profile/card")),
            "a JSON-LD pod has no legacy card"
        );
        assert!(objects.contains_key(&format!("pods/{PK}/")), "root marker");

        crate::webid::validate_webid_jsonld(card).expect("the stored card validates");
        let v: serde_json::Value = serde_json::from_slice(card).unwrap();
        assert_eq!(v["@id"], format!("{BASE}/pods/{PK}/profile/card.jsonld#me"));
        assert_eq!(v["owl:sameAs"]["@id"], format!("did:nostr:{PK}"));
        assert_eq!(v["foaf:name"], "Alice");
        // The JSON-LD card links the `.jsonld` files this run provisions.
        for link in ["publicTypeIndex", "privateTypeIndex", "preferencesFile"] {
            let url = v[link].as_str().unwrap();
            let rel = url.strip_prefix(&format!("{BASE}/pods/{PK}/")).unwrap();
            if link != "preferencesFile" {
                assert!(objects.contains_key(&key(rel)), "{link} -> {rel}");
            }
        }
    }

    #[test]
    fn the_root_marker_is_the_last_object_written() {
        // Count puts, then fail at the last one: everything but the marker is
        // there, and `pod_exists` (which looks at the marker) would say "no".
        let full = Mem::default();
        run(&full).unwrap();
        let total = full.puts.get();

        let cut = Mem::default();
        cut.fail_from_put.set(Some(total));
        assert!(run(&cut).is_err());
        let objects = cut.objects.borrow();
        assert!(!objects.contains_key(&format!("pods/{PK}/")));
        assert!(objects.contains_key(&key("profile/card.jsonld")));
    }

    #[test]
    fn interruption_at_every_step_never_disagrees_with_the_recorded_layout() {
        let full = Mem::default();
        run(&full).unwrap();
        let total = full.puts.get();

        for fail_at in 1..=total {
            let mem = Mem::default();
            mem.fail_from_put.set(Some(fail_at));
            assert!(run(&mem).is_err(), "fault at put {fail_at}");

            // After ANY interruption the recorded layout is jsonld (it is
            // recorded before the first write) and no legacy card exists.
            assert_eq!(*mem.row.borrow(), Some(Some("jsonld".to_string())));
            assert!(!mem.objects.borrow().contains_key(&key("profile/card")));

            // The retry resumes (it is not refused) and finishes the pod, with
            // the same layout, the same single record and nothing replaced.
            mem.fail_from_put.set(None);
            assert_eq!(run(&mem).unwrap(), Layout::JsonLd);
            assert_eq!(
                *mem.proposals.borrow(),
                vec![Layout::JsonLd],
                "the layout is proposed once"
            );
            let objects = mem.objects.borrow();
            assert!(objects.contains_key(&key("profile/card.jsonld")));
            assert!(objects.contains_key(&format!("pods/{PK}/")));
            assert!(!objects.contains_key(&key("profile/card")));
        }
    }

    #[test]
    fn a_legacy_pod_is_untouched_by_reprovisioning() {
        // A pre-existing pod: R2 objects, no row (the state of every live
        // member before this change).
        let mem = Mem::default();
        let legacy_card = b"<!DOCTYPE html><!-- the member's own edits -->".to_vec();
        let legacy_acl = b"{\"owner\":\"edited\"}".to_vec();
        mem.objects.borrow_mut().insert(
            key("profile/card"),
            (legacy_card.clone(), "text/html".into()),
        );
        mem.objects.borrow_mut().insert(
            key(".acl"),
            (legacy_acl.clone(), "application/ld+json".into()),
        );
        let before_webid = webid_of(BASE, PK, Layout::Legacy);

        assert_eq!(run(&mem).unwrap(), Layout::Legacy);

        let objects = mem.objects.borrow();
        assert_eq!(objects[&key("profile/card")].0, legacy_card, "card bytes");
        assert_eq!(objects[&key(".acl")].0, legacy_acl, "ACL bytes");
        assert!(
            !objects.contains_key(&key("profile/card.jsonld")),
            "no card in the other layout is added"
        );
        // It is recorded as Legacy: a NULL row, so that emptying the pod later
        // cannot turn it into "no row, nothing stored".
        assert_eq!(*mem.proposals.borrow(), vec![Layout::Legacy]);
        assert_eq!(*mem.row.borrow(), Some(None));
        assert_eq!(webid_of(BASE, PK, Layout::Legacy), before_webid);
        assert!(before_webid.ends_with("/profile/card#me"));
    }

    #[test]
    fn a_legacy_pod_that_holds_a_card_jsonld_of_its_own_stays_legacy() {
        let mem = Mem::default();
        mem.objects.borrow_mut().insert(
            key("profile/card.jsonld"),
            (b"{}".to_vec(), "application/ld+json".into()),
        );
        assert_eq!(run(&mem).unwrap(), Layout::Legacy);
        assert_eq!(
            mem.objects.borrow()[&key("profile/card.jsonld")].0,
            b"{}".to_vec(),
            "the member's own document is untouched"
        );
        assert_eq!(*mem.row.borrow(), Some(None));
    }

    #[test]
    fn a_known_key_with_a_null_layout_is_legacy_even_with_an_empty_prefix() {
        // A deprovisioned (or quota-preset) Legacy member: row, no objects.
        let mem = Mem::default();
        *mem.row.borrow_mut() = Some(None);
        assert_eq!(run(&mem).unwrap(), Layout::Legacy);
        let objects = mem.objects.borrow();
        assert!(objects.contains_key(&key("profile/card")));
        assert!(!objects.contains_key(&key("profile/card.jsonld")));
        assert!(mem.proposals.borrow().is_empty(), "the row was not touched");
    }

    #[test]
    fn an_unknown_recorded_value_is_an_error_and_writes_nothing() {
        for bad in ["JSONLD", "legacy", "", "json-ld"] {
            let mem = Mem::default();
            *mem.row.borrow_mut() = Some(Some(bad.into()));
            let err = run(&mem).expect_err("unknown layout must not provision");
            assert!(err.to_string().contains("unknown profile_layout"), "{err}");
            assert!(
                mem.objects.borrow().is_empty(),
                "nothing written for {bad:?}"
            );
            assert_eq!(mem.puts.get(), 0);
        }
        assert_eq!(
            layout_of_row(Some(Some("x".into()))),
            Err(UnknownLayout("x".into()).to_string())
        );
    }

    #[test]
    fn a_racing_row_that_was_inserted_first_decides() {
        // Another request inserted a NULL row between our read and our insert.
        // Our JSON-LD proposal loses, the read-back says Legacy, and we follow
        // it: a Legacy pod, no `card.jsonld`, the existing row unchanged.
        let mem = Mem::default();
        *mem.race_row.borrow_mut() = Some(Some(None));
        assert_eq!(run(&mem).unwrap(), Layout::Legacy);
        let objects = mem.objects.borrow();
        assert!(objects.contains_key(&key("profile/card")));
        assert!(!objects.contains_key(&key("profile/card.jsonld")));
        assert_eq!(*mem.row.borrow(), Some(None));
    }

    /// F1. Request B reads "no row"; request A (same key) then runs to the end
    /// and records `jsonld`; B lists the prefix, sees A's objects and proposes
    /// Legacy. B's proposal must lose to A's row, and B must follow the row:
    /// one pod, one card, one WebID, the same one for both callers.
    #[test]
    fn concurrent_first_provisions_agree_on_one_layout_and_one_card() {
        let mem = Mem::default();
        *mem.before_list.borrow_mut() = Some(Box::new(|m: &Mem| {
            assert_eq!(run(m).unwrap(), Layout::JsonLd, "request A");
        }));
        assert_eq!(
            run(&mem).unwrap(),
            Layout::JsonLd,
            "request B follows the row"
        );

        assert_eq!(
            *mem.proposals.borrow(),
            vec![Layout::JsonLd, Layout::Legacy],
            "B did propose Legacy (it saw A's objects) and lost"
        );
        assert_eq!(*mem.row.borrow(), Some(Some("jsonld".to_string())));
        let objects = mem.objects.borrow();
        assert!(objects.contains_key(&key("profile/card.jsonld")));
        assert!(
            !objects.contains_key(&key("profile/card")),
            "one pod, one card"
        );
    }

    /// The same interleaving the other way round: a Legacy row wins over a
    /// JSON-LD proposal made by a request that saw an empty prefix.
    #[test]
    fn a_legacy_row_inserted_first_beats_a_json_ld_proposal() {
        let mem = Mem::default();
        *mem.race_row.borrow_mut() = Some(Some(None));
        assert_eq!(run(&mem).unwrap(), Layout::Legacy);
        assert!(!mem
            .objects
            .borrow()
            .contains_key(&key("profile/card.jsonld")));
    }

    /// F2(a): with no row, anything stored under the pod prefix is proposed
    /// as Legacy, and the proposal is written as a row before any object.
    #[test]
    fn no_row_and_something_stored_is_recorded_as_legacy() {
        let mem = Mem::default();
        mem.objects
            .borrow_mut()
            .insert(key("media/a.png"), (b"x".to_vec(), "image/png".into()));
        assert_eq!(run(&mem).unwrap(), Layout::Legacy);
        assert_eq!(*mem.proposals.borrow(), vec![Layout::Legacy]);
        assert_eq!(*mem.row.borrow(), Some(None));
        assert!(mem.objects.borrow().contains_key(&key("profile/card")));
    }

    /// F2(a): no row and nothing stored is a new JSON-LD pod, and it too goes
    /// through the insert-then-read-back.
    #[test]
    fn no_row_and_nothing_stored_is_a_new_json_ld_pod() {
        let mem = Mem::default();
        assert_eq!(run(&mem).unwrap(), Layout::JsonLd);
        assert_eq!(*mem.proposals.borrow(), vec![Layout::JsonLd]);
        assert_eq!(*mem.row.borrow(), Some(Some("jsonld".to_string())));
    }

    #[test]
    fn a_proposal_that_left_no_row_is_an_error_not_a_guess() {
        struct Lossy(Mem);
        impl PodStore for Lossy {
            async fn stored_layout(&self, o: &str) -> Result<StoredLayout> {
                self.0.stored_layout(o).await
            }
            async fn prefix_is_empty(&self, o: &str) -> Result<bool> {
                self.0.prefix_is_empty(o).await
            }
            async fn propose_layout(&self, _: &str, _: Layout) -> Result<()> {
                Ok(()) // the insert silently did nothing
            }
            async fn put_if_absent(&self, obj: &PodObject) -> Result<bool> {
                self.0.put_if_absent(obj).await
            }
        }
        let lossy = Lossy(Mem::default());
        assert!(block_on(provision_with(&lossy, PK, BASE, None)).is_err());
        assert!(lossy.0.objects.borrow().is_empty(), "nothing is written");
    }

    /// N1: the ensure-row step before a write uses the same rule. A new member
    /// whose first action is a write (nothing stored yet) is recorded `jsonld`,
    /// and provisioning afterwards creates the JSON-LD card: one WebID.
    #[test]
    fn settling_before_a_first_write_records_jsonld_and_provisioning_follows() {
        let mem = Mem::default();
        assert_eq!(block_on(settle_layout(&mem, PK)).unwrap(), Layout::JsonLd);
        assert_eq!(*mem.row.borrow(), Some(Some("jsonld".to_string())));
        assert_eq!(run(&mem).unwrap(), Layout::JsonLd);
        let objects = mem.objects.borrow();
        assert!(objects.contains_key(&key("profile/card.jsonld")));
        assert!(!objects.contains_key(&key("profile/card")));
    }

    /// N1: the case ensure-row was added for. A Legacy pod (objects stored, no
    /// row) is recorded NULL BEFORE it is emptied, so emptying it cannot turn
    /// it into "no row, nothing stored".
    #[test]
    fn settling_before_a_delete_records_a_populated_legacy_pod_as_null() {
        let mem = Mem::default();
        mem.objects
            .borrow_mut()
            .insert(key("profile/card"), (b"x".to_vec(), "text/html".into()));
        assert_eq!(block_on(settle_layout(&mem, PK)).unwrap(), Layout::Legacy);
        assert_eq!(*mem.row.borrow(), Some(None));
        mem.objects.borrow_mut().clear(); // the owner empties the pod
        assert_eq!(run(&mem).unwrap(), Layout::Legacy);
        assert!(mem.objects.borrow().contains_key(&key("profile/card")));
    }

    #[test]
    fn proposal_and_row_tables() {
        assert_eq!(propose(true), Layout::JsonLd);
        assert_eq!(propose(false), Layout::Legacy);
        assert_eq!(layout_of_row(Some(None)), Ok(Layout::Legacy));
        assert_eq!(
            layout_of_row(Some(Some("jsonld".into()))),
            Ok(Layout::JsonLd)
        );
        assert!(layout_of_row(None).is_err());
    }

    /// A file stored while the pod is made finds every rule that opens something.
    #[test]
    fn the_rules_that_open_come_before_all_else() {
        for layout in [Layout::JsonLd, Layout::Legacy] {
            let objects = pod_objects(layout, PK, "did:nostr:x", BASE, None);
            let open: Vec<&str> = objects
                .iter()
                .take_while(|object| opens(object))
                .map(|object| object.key.split_once(PK).unwrap().1)
                .collect();
            assert_eq!(open, OPENING_RULES);
            assert!(!objects[open.len()..].iter().any(opens));
            assert_eq!(objects[open.len()].key, key(".acl"));
        }
    }

    #[test]
    fn provisioning_writes_every_object_create_only_and_in_one_layout() {
        for layout in [Layout::JsonLd, Layout::Legacy] {
            let did = format!("did:nostr:{PK}");
            let objs = pod_objects(layout, PK, &did, BASE, None);
            let cards: Vec<&str> = objs
                .iter()
                .map(|o| o.key.as_str())
                .filter(|k| k.contains("profile/card"))
                .collect();
            let expected = match layout {
                Layout::JsonLd => key("profile/card.jsonld"),
                Layout::Legacy => key("profile/card"),
            };
            assert_eq!(cards, vec![expected.as_str()]);
        }
    }

    #[test]
    fn the_legacy_card_bytes_are_the_unchanged_generator_output() {
        let did = format!("did:nostr:{PK}");
        let objs = pod_objects(Layout::Legacy, PK, &did, BASE, Some("Alice"));
        let card = objs.iter().find(|o| o.key == key("profile/card")).unwrap();
        assert_eq!(card.content_type, "text/html");
        assert_eq!(
            card.body,
            solid_pod_rs::webid::generate_webid_html(PK, Some("Alice"), BASE).into_bytes()
        );
    }
}
