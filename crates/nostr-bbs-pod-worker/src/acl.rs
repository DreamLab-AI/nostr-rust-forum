//! WAC (Web Access Control) — absorbed adapter over `solid_pod_rs::wac`.
//!
//! Phase 5 absorption (ADR-076/078): the JSON-LD WAC parsing + evaluation
//! moves to the upstream pure-logic surface. Kit-specific extensions stay
//! local:
//!
//! - [`coerce_required_mode_for_acl`] — Sprint v9 STREAM-B B3 escalation guard
//!   for `*.acl` writes. Upstream WAC has no equivalent because the spec
//!   leaves the choice of HTTP-method → mode mapping to the operator.
//! - [`MAX_ACL_DOC_BYTES`] — kit caps ACL JSON-LD at 64 KiB (upstream's
//!   `MAX_ACL_BYTES` is 1 MiB; kit deliberately stricter per audit C3).
//! - [`parse_acl_with_cap`] / [`parse_acl_text_with_cap`] — apply the
//!   stricter cap before delegating to `serde_json::from_slice`.
//! - [`preserves_owner_control`] — invariant check applied to raw JSON-LD
//!   ACL replacements, so a `PUT` of a hand-authored document can never lock
//!   the owner out; structured delegation grants already guarantee this by
//!   construction via `build_delegation_acl`.
//! - [`find_effective_acl`] — CF Workers R2 + KV walk-up resolver. Tied to
//!   the worker-rs API; can't live in upstream which is runtime-agnostic.
//!
//! @see <https://solid.github.io/web-access-control-spec/>

// Pure-logic re-exports from the solid-pod-rs `wac` module. These were the
// kit's hand-rolled implementations; the upstream surface is API-shape
// compatible and battle-tested in the JSS port.
//
// `effective_acl_target` is the SHARED sidecar-elevation policy — the single
// source of truth co-owned with solid-pod-rs' native server (it internally
// consults `protected_resource_for_acl`). The forum re-exports it here so
// every WAC decision (the pod-worker's `.acl` handler AND
// `coerce_required_mode_for_acl` below) funnels through one module and cannot
// drift from upstream.
use solid_pod_rs::wac::{
    classify_policy_read, parse_jsonld_acl_at, AclAuthorization, IdOrIds, IdRef,
    InvalidPolicyReason, PolicyOutcome, PolicyRead, PolicyStep,
};
pub use solid_pod_rs::wac::{
    effective_acl_target, method_to_mode, wac_allow_header, AccessMode, AclDocument,
};

/// Kit policy gate in front of the upstream classifier (applies the stricter
/// [`MAX_ACL_DOC_BYTES`] cap).
///
/// Evaluation deliberately still accepts whatever upstream accepts, including
/// its Turtle fallback: before the storage gate in [`parse_acl_with_cap`]
/// existed, an `acl:Control` holder could store a Turtle ACL, and refusing it
/// here would lock that subtree (owner included) until an operator repaired
/// it. Tightening evaluation is a follow-up once R2 holds no non-JSON sidecar.
/// What is stored in place of a rule of [`crate::provision::OPENING_RULES`] that was
/// taken away. Everything that reads rules takes it for no rule. A version that does not
/// know it has a rule here that cannot be read: nobody is let in, and the owner can
/// replace or delete it ([`owner_may_repair`]).
pub(crate) const RULE_TAKEN_AWAY: &[u8] = b"This access rule was taken away.\n";

/// The rule stored at `key`, with its etag.
pub(crate) async fn stored_rule(
    bucket: &worker::Bucket,
    key: &str,
) -> worker::Result<Option<(String, Vec<u8>)>> {
    let Some(object) = bucket.get(key).execute().await? else {
        return Ok(None);
    };
    let body = object
        .body()
        .ok_or_else(|| worker::Error::RustError("R2 object has no body".into()))?;
    let bytes = body.bytes().await?;
    Ok((bytes != RULE_TAKEN_AWAY).then(|| (object.etag(), bytes)))
}

fn classify_kit_policy(path: &str, read: PolicyRead<'_>, inherited: bool) -> PolicyStep {
    if let PolicyRead::Present { body, .. } = &read {
        if *body == RULE_TAKEN_AWAY {
            return classify_policy_read(path, PolicyRead::Absent, inherited);
        }
        if body.len() > MAX_ACL_DOC_BYTES {
            return PolicyStep::Settled(PolicyOutcome::Invalid {
                policy_path: path.into(),
                reason: InvalidPolicyReason::TooLarge(format!(
                    "{} bytes exceeds kit cap {}",
                    body.len(),
                    MAX_ACL_DOC_BYTES
                )),
            });
        }
    }
    classify_policy_read(path, read, inherited)
}

fn settled_document(step: PolicyStep) -> Option<AclDocument> {
    match step {
        PolicyStep::Settled(PolicyOutcome::Found(doc)) => Some(doc),
        _ => None,
    }
}

/// All access modes, used for iterating when building WAC-Allow headers.
/// `wac_allow_header` (re-exported above from `solid_pod_rs::wac`) does this
/// iteration internally today, so this local copy is currently only
/// exercised by this module's unit tests.
#[cfg_attr(not(test), allow(dead_code))]
pub const ALL_MODES: &[AccessMode] = &[
    AccessMode::Read,
    AccessMode::Write,
    AccessMode::Append,
    AccessMode::Control,
];

/// Evaluate whether access should be granted based on an ACL document.
///
/// Thin wrapper passing `request_origin = None` to upstream WAC 1.x
/// evaluation. The kit's pod-worker does not yet emit `acl:origin`-gated
/// rules; if/when that ships, callers should switch to
/// [`solid_pod_rs::wac::evaluate_access`] directly.
#[inline]
pub fn evaluate_access(
    acl_doc: Option<&AclDocument>,
    agent_uri: Option<&str>,
    resource_path: &str,
    required_mode: AccessMode,
) -> bool {
    solid_pod_rs::wac::evaluate_access(acl_doc, agent_uri, resource_path, required_mode, None)
}

// ---------------------------------------------------------------------------
// Kit-specific: WAC Control coercion for `*.acl` paths (Sprint v9 STREAM-B B3)
// ---------------------------------------------------------------------------

/// Coerce the required `AccessMode` for a request whose target may be an
/// `.acl` / `.meta` sidecar, delegating to the SHARED sidecar-elevation
/// policy [`effective_acl_target`] (`solid_pod_rs::wac::effective_acl_target`).
///
/// A sidecar governs another resource's authorization graph, so WAC §4.3.5
/// requires `acl:Control` on the protected resource for ANY access — read AND
/// write. `effective_acl_target` is the single source of truth for that
/// decision (co-owned with solid-pod-rs' native server), so the forum no
/// longer re-derives it: a sidecar path collapses to `Control`, and a normal
/// path passes through the standard HTTP-method mapping unchanged.
///
/// This closes BOTH the write escalation (a mere `acl:Write` holder seizing
/// `acl:Control` by overwriting a sidecar) and the read-side disclosure (P2-1
/// — an `acl:Read` holder reading the sidecar's authorization graph). Reads
/// and writes now elevate identically, matching the pod-worker's `.acl`
/// handler, which composes the same `effective_acl_target` decision.
pub fn coerce_required_mode_for_acl(path: &str, method: &str) -> AccessMode {
    let base = method_to_mode(method);
    // Delegate sidecar detection + elevation to the shared policy: for an
    // `.acl`/`.meta` path the returned mode is `Control`; otherwise `base`.
    effective_acl_target(path, base).1
}

/// What a request on `path` must be authorised for: the resource whose ACL
/// decides, and the mode it must grant. A sidecar is decided by the ACL of the
/// resource it governs, not by one found for the sidecar's own name.
pub fn access_target(path: &str, method: &str) -> (String, AccessMode) {
    effective_acl_target(path, method_to_mode(method))
}

/// Decide a request on `path`: the ACL that applies and whether it lets
/// `agent` through. `find` looks up the effective ACL of the path it is given,
/// which is the one [`access_target`] names, never a sidecar's own.
pub async fn authorise<F>(
    path: &str,
    method: &str,
    agent: Option<&str>,
    find: impl FnOnce(String) -> F,
) -> (Option<AclDocument>, bool)
where
    F: std::future::Future<Output = Option<AclDocument>>,
{
    let (target, mode) = access_target(path, method);
    let acl = find(target.clone()).await;
    let allowed = evaluate_access(acl.as_ref(), agent, &target, mode);
    (acl, allowed)
}

/// Whether `agent` is shown the listing of the container `path`: its owner is,
/// and so is an agent the rules name with Read, as `did:nostr:<key>`.
///
/// Rules for a class of agents (`foaf:Agent`, `acl:AuthenticatedAgent`) are about
/// the files. Groups are not looked up, so a rule for a group names nobody.
pub fn may_list(
    acl: Option<&AclDocument>,
    agent: Option<&str>,
    is_owner: bool,
    path: &str,
) -> bool {
    if is_owner {
        return true;
    }
    let mut named = acl.cloned();
    for rule in named.iter_mut().flat_map(|doc| &mut doc.graph).flatten() {
        rule.agent_class = None;
    }
    evaluate_access(named.as_ref(), agent, path, AccessMode::Read)
}

/// `acl` for an agent it does not name: what is left is for everyone or for every
/// signed-in agent. Groups are not looked up, so a rule for one lets nobody in.
fn for_strangers(acl: &AclDocument) -> AclDocument {
    let mut acl = acl.clone();
    for rule in acl.graph.iter_mut().flatten() {
        rule.agent = None;
    }
    acl
}

/// Somebody signed in, whom [`for_strangers`] leaves unnamed.
const STRANGER: Option<&str> = Some("did:nostr:stranger");

/// Whether what is at `path`, which `acl` decides, is public: everyone may read
/// it, or every signed-in agent.
pub fn is_public(acl: Option<&AclDocument>, path: &str) -> bool {
    acl.is_some_and(|acl| {
        evaluate_access(Some(&for_strangers(acl)), STRANGER, path, AccessMode::Read)
    })
}

/// Whether `acl` has a rule by which anything is public, wherever it applies.
pub fn makes_public(acl: &AclDocument) -> bool {
    let everywhere = || Some(IdOrIds::Single(IdRef { id: "/".into() }));
    let mut acl = for_strangers(acl);
    for rule in acl.graph.iter_mut().flatten() {
        rule.access_to = everywhere();
        rule.default = everywhere();
    }
    evaluate_access(Some(&acl), STRANGER, "/", AccessMode::Read)
}

/// Whether `acl` makes `place`, a file or a folder, or anything in it public.
pub fn opens_within(acl: &AclDocument, place: &str) -> bool {
    let place = place.trim_end_matches('/');
    let inside = |path: &str| path == place || path.starts_with(&format!("{place}/"));
    let rules = acl.graph.iter().flatten();
    // A rule may name something further down, or be written relative to where it is.
    let named = rules
        .flat_map(|rule| [&rule.access_to, &rule.default])
        .flat_map(|targets| match targets {
            None => Vec::new(),
            Some(IdOrIds::Single(one)) => vec![one.id.clone()],
            Some(IdOrIds::Multiple(all)) => all.iter().map(|one| one.id.clone()).collect(),
        })
        .filter(|path| !path.starts_with('/') || inside(path))
        .flat_map(|path| [format!("{}/x", path.trim_end_matches('/')), path]);
    let here = ["/", "/x", "/x/x"].map(|below| format!("{place}{below}"));
    here.into_iter()
        .chain(named)
        .any(|path| is_public(Some(acl), &path))
}

// ---------------------------------------------------------------------------
// Kit-specific: stricter 64 KiB ACL document cap + R2/KV resolver
// ---------------------------------------------------------------------------

/// Hard cap on the size (in bytes) of an ACL JSON-LD document we will parse.
///
/// 64 KiB is far larger than any realistic policy graph and prevents an
/// attacker from forcing the WAC evaluator to allocate or recurse into a
/// pathologically large `@graph`. A present sidecar beyond this size denies;
/// only confirmed absence may inherit from the parent container.
///
/// The upstream `solid_pod_rs::wac::MAX_ACL_BYTES` is 1 MiB; the kit chooses
/// a tighter ceiling per audit C3 because the forum's pod surface area is
/// far smaller than a generic Solid pod.
pub const MAX_ACL_DOC_BYTES: usize = 64 * 1024;

/// Validate an ACL body for STORAGE, enforcing [`MAX_ACL_DOC_BYTES`] and
/// requiring JSON(-LD).
///
/// Returns `Some(doc)` on success and `None` for any size or parse failure,
/// or when the body is not JSON (Turtle is never stored by the kit).
pub fn parse_acl_with_cap(bytes: &[u8]) -> Option<AclDocument> {
    // Storage gate: the kit only writes JSON-LD ACLs, so a body that is not
    // JSON is refused before upstream's Turtle fallback can accept it.
    serde_json::from_slice::<serde::de::IgnoredAny>(bytes).ok()?;
    settled_document(classify_kit_policy(
        "candidate.acl",
        PolicyRead::Present {
            body: bytes,
            content_type: "",
        },
        false,
    ))
}

/// Return whether an ACL remains controllable by the pod owner.
///
/// Raw JSON-LD replacement is accepted only when the owner retains
/// `acl:Control` on the protected resource. This is the same invariant the
/// structured delegation builder enforces by construction.
pub fn preserves_owner_control(
    document: &AclDocument,
    owner_did: &str,
    protected_path: &str,
) -> bool {
    evaluate_access(
        Some(document),
        Some(owner_did),
        protected_path,
        AccessMode::Control,
    )
}

/// Whether the owner of a pod may put a rule over `stored` or delete it, without
/// `acl:Control`: the way back for a rule nobody can read, which grants nothing to
/// anybody.
///
/// - `requester` is the key that signed the request. The pod is named for its
///   owner's key, so nothing stored has a say in who that is.
/// - `stored` is what is at `acl_path`, and that is the own rule of `protected`: an
///   unreadable rule further up is put right where it is.
/// - A rule that can be read is never passed over, whatever it says of the owner
///   ([`cannot_be_read`]), and storage that did not answer is no such rule.
pub fn owner_may_repair(
    owner: &str,
    requester: Option<&str>,
    acl_path: &str,
    protected: &str,
    stored: &[u8],
) -> bool {
    requester == Some(owner)
        && acl_probe_sequence(protected).first() == Some(&(acl_path.to_string(), false))
        && cannot_be_read(&format!("pods/{owner}{acl_path}"), stored)
}

/// The rule at a pod's root.
pub const ROOT_ACL: &str = "/.acl";

/// What a pod's root container and the rule there answer about themselves: the
/// methods they take, and what they take with those. `None` for anything else.
///
/// Solid Protocol, "Reading Resources" and "Deleting Resources": `Allow`, and an
/// `Accept-` header for each method that sends something; neither takes `DELETE`.
pub fn root_headers(resource_path: &str) -> Option<[(&'static str, &'static str); 2]> {
    match resource_path {
        "/" => Some([
            ("Allow", "GET, HEAD, OPTIONS, POST"),
            ("Accept-Post", "*/*"),
        ]),
        ROOT_ACL => Some([
            ("Allow", "GET, HEAD, OPTIONS, PUT"),
            ("Accept-Put", "application/ld+json"),
        ]),
        _ => None,
    }
}

/// Where the older key-value store keeps a pod's rule: in force only where no rule is
/// stored in the bucket ([`find_effective_acl`]).
pub fn old_rule_key(owner: &str) -> String {
    format!("acl:{owner}")
}

/// Whether the owner of a pod may put a rule at its root, without `acl:Control`,
/// where none is stored in the bucket: nobody has access to such a pod.
///
/// `old` is the older store's entry. One that can be read governs, whatever it says
/// of the owner; one that cannot be read is as good as none. `has_pod`: something is
/// stored for the key. A key without a pod is provisioned.
pub fn owner_may_start_over(
    owner: &str,
    requester: Option<&str>,
    old: Option<&str>,
    has_pod: bool,
) -> bool {
    let unread = |rule: &str| cannot_be_read(&old_rule_key(owner), rule.as_bytes());
    requester == Some(owner) && has_pod && old.is_none_or(unread)
}

/// Whether [`find_effective_acl`] gets nothing out of the rule `stored` at `key`,
/// because it is broken or refused: no document, or one that grants nobody anything
/// made of text that is no document. The resolver tries whatever its JSON parser
/// refused as Turtle, and that reading passes over what it does not understand.
///
/// Broken text that still grants somebody something is in force, and so it stands.
/// A Turtle rule from before [`parse_acl_with_cap`] can be read. So can a document
/// that says nothing, such as `{}`: it lets nobody in, and that is what it says.
fn cannot_be_read(key: &str, stored: &[u8]) -> bool {
    let read = PolicyRead::Present {
        body: stored,
        content_type: "",
    };
    match classify_kit_policy(key, read, false) {
        PolicyStep::Settled(PolicyOutcome::Invalid { .. }) => true,
        PolicyStep::Settled(PolicyOutcome::Found(doc)) => {
            !doc.graph.iter().flatten().any(may_grant)
                && parse_jsonld_acl_at(stored, key).is_err()
                && !is_turtle(stored)
        }
        _ => false,
    }
}

/// Whether a rule names somebody, something and a mode there is. One without any of
/// these grants nothing.
fn may_grant(rule: &AclAuthorization) -> bool {
    let somebody = [
        &rule.agent,
        &rule.agent_class,
        &rule.agent_group,
        &rule.origin,
    ];
    let known = |mode: &IdRef| {
        let modes = ["Read", "Write", "Append", "Control"];
        modes.iter().any(|name| mode.id.ends_with(name))
    };
    somebody.iter().any(|who| who.is_some())
        && (rule.access_to.is_some() || rule.default.is_some())
        && match &rule.mode {
            None => false,
            Some(IdOrIds::Single(mode)) => known(mode),
            Some(IdOrIds::Multiple(modes)) => modes.iter().any(known),
        }
}

/// Whether `text` is Turtle from beginning to end, by a parser that passes over
/// nothing. A byte-order mark before it is no part of it.
fn is_turtle(text: &[u8]) -> bool {
    let text = text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(text);
    // Only so that relative names are names: none of them is looked at.
    oxttl::TurtleParser::new()
        .with_base_iri("https://pod.invalid/")
        .is_ok_and(|parser| parser.for_slice(text).all(|triple| triple.is_ok()))
}

/// Same as [`parse_acl_with_cap`] but operates on a `&str`.
#[cfg(test)]
fn parse_acl_text_with_cap(text: &str) -> Option<AclDocument> {
    parse_acl_with_cap(text.as_bytes())
}

/// Compute the ordered list of R2 sidecar keys to probe for a resource,
/// most-specific first, paired with the WAC `inherited` flag that the
/// resulting [`AclDocument`] must carry.
///
/// The previous resolver had a container-resolution gap (ADR-096): it only
/// ever probed `{path}.acl` and then derived parents from the path with the
/// trailing slash stripped, so for `/private/agent/SOUL.md` it walked
/// `…/SOUL.md.acl → /private/agent.acl → /private.acl → /.acl` and NEVER
/// probed the per-container sidecar `/private/agent/.acl`. A normal Solid
/// container ACL at `<dir>/.acl` was therefore unreachable, forcing
/// deployments to write a flat `<dir>.acl` instead.
///
/// This builder restores correct WAC semantics by probing, at every level of
/// the upward walk, BOTH forms:
///
/// 1. the resource's own flat sidecar `{path}.acl` (resolution-specific to
///    that exact resource; `inherited = false`), and
/// 2. the container sidecar `{dir}/.acl` for each enclosing directory
///    (`inherited = true`, because for an ancestor container only
///    `acl:default` rules may apply — WAC §4.2, enforced by the upstream
///    evaluator's `AclDocument::inherited` gate).
///
/// For the resource's OWN sidecar `inherited` is `false` so its
/// `acl:accessTo` rules apply directly. The flat per-resource sidecar of an
/// ANCESTOR (e.g. `/private/agent.acl` resolved for `/private/agent/SOUL.md`)
/// is treated as inherited, matching the pre-existing walk-up contract.
///
/// Precedence is strictly most-specific-wins: the first key that resolves to
/// a parseable document is returned, so a resource-specific `{path}.acl`
/// beats the container `{dir}/.acl`, which beats `{parent}/.acl`, …, which
/// beats `/.acl`. The legacy flat-sidecar form for each ancestor remains in
/// the sequence (interleaved by specificity) so existing flat deployments
/// keep resolving — both forms stay reachable.
///
/// `(key_path, inherited)` tuples are returned; callers prefix with
/// `pods/{owner_pubkey}` and parse with the size cap.
fn acl_probe_sequence(resource_path: &str) -> Vec<(String, bool)> {
    let mut probes: Vec<(String, bool)> = Vec::new();

    // Normalise: callers pass absolute pod-relative paths beginning with `/`.
    let resource = if resource_path.is_empty() {
        "/"
    } else {
        resource_path
    };

    // (1) The resource's OWN sidecar (`inherited = false`).
    //
    // For a non-container resource `/a/b/c` this is the flat `/a/b/c.acl`,
    // whose `acl:accessTo` applies directly to `/a/b/c`.
    //
    // For a container target `/a/b/` this own-sidecar IS the container
    // sidecar `/a/b/.acl`; it is non-inherited relative to the container
    // itself so `acl:accessTo: /a/b/` and its direct-child rules apply.
    //
    // Both cases are `{resource}.acl`, so a single push covers them.
    probes.push((format!("{resource}.acl"), false));

    // (2) Walk up the enclosing containers. For each ancestor directory we
    // probe the container sidecar `<dir>/.acl` (inherited) AND keep the
    // legacy flat `<dir>.acl` form (also inherited) for backward compat.
    //
    // Most-specific first: immediate parent container before grandparent.
    let mut dir = parent_dir(resource);
    loop {
        // Container sidecar `<dir>/.acl`. `dir` always ends in `/` here
        // (it is a container path, including the root "/").
        probes.push((format!("{dir}.acl"), true));

        if dir == "/" {
            break;
        }

        // Legacy flat sidecar for this ancestor: `<dir without trailing />.acl`
        // e.g. dir = "/private/agent/" -> "/private/agent.acl".
        let flat = dir.trim_end_matches('/');
        if !flat.is_empty() {
            probes.push((format!("{flat}.acl"), true));
        }

        dir = parent_dir(flat);
    }

    probes
}

/// Return the enclosing container path for a pod-relative resource path,
/// always normalised to end with a trailing `/` (so `/a/b/c` -> `/a/b/`,
/// `/a/b/` -> `/a/`, `/a` -> `/`, `/` -> `/`).
fn parent_dir(path: &str) -> String {
    if path == "/" || path.is_empty() {
        return "/".to_string();
    }
    // Strip a single trailing slash (container input) before finding the
    // last separator so `/a/b/` resolves to its parent `/a/`.
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(pos) => format!("{}/", &trimmed[..pos]),
    }
}

/// Find the effective ACL for a resource by walking up the container tree.
///
/// Resolution order (most-specific first; only confirmed absence ascends):
/// 1. R2 sidecar walk built by [`acl_probe_sequence`], which probes BOTH the
///    resource's own flat sidecar `{path}.acl` AND every enclosing container
///    sidecar `{dir}/.acl` (the container case the legacy resolver skipped —
///    ADR-096), interleaved with the legacy flat `{dir}.acl` ancestor form.
/// 2. KV miss-fallback ONLY: the pod-level `acl:{owner_pubkey}` key, consulted
///    exclusively when the R2 walk found nothing at any level.
///
/// ## Why R2 is authoritative and KV is a fallback (delegation masking fix)
///
/// The KV `acl:{owner_pubkey}` key is a legacy whole-pod ACL keyed only by
/// owner. It is NOT a cache of the resolved R2 result: nothing writes through
/// to it on an `.acl` PUT, and the live provisioner
/// ([`crate::provision::provision_pod`]) only ever writes R2 sidecars. Probing
/// it FIRST (the previous behaviour) let a stale, owner-granular KV entry
/// UNCONDITIONALLY short-circuit and shadow every more-specific R2 sidecar —
/// including a per-container delegation grant written by
/// [`build_delegation_acl`] to `<container>/.acl` (ADR-096). A pod whose owner
/// happened to have a KV entry (e.g. legacy auth-worker provisioning) could
/// therefore never have a delegation take effect.
///
/// R2 sidecars are the single source of truth. We resolve them first, by
/// strict most-specific-wins precedence, so a delegation grant becomes
/// effective on the very next resource access. KV is consulted only as a
/// miss-fallback for pods that have no R2 sidecar at all, preserving any
/// pre-existing KV-only deployments without ever masking R2.
///
/// An ACL resolved from an ANCESTOR carries `inherited = true`, so the
/// upstream evaluator honours only its `acl:default` rules (WAC §4.2). The
/// resource's own sidecar carries `inherited = false`. The KV fallback ACL is
/// a pod-level (root) document and is treated as non-inherited (its rules name
/// the pod root via `acl:accessTo`/`acl:default`).
///
/// All ACL documents are parsed via [`parse_acl_with_cap`] so any single
/// graph larger than [`MAX_ACL_DOC_BYTES`] is rejected. A malformed, oversized
/// or unreadable policy terminates resolution with denial; it is never missing.
///
/// Returns `None` on invalid/unavailable policy or after an entirely absent walk (deny-all).
pub async fn find_effective_acl(
    bucket: &worker::Bucket,
    kv: &worker::kv::KvStore,
    owner_pubkey: &str,
    resource_path: &str,
) -> Option<AclDocument> {
    find_acl_without(bucket, kv, owner_pubkey, resource_path, None).await
}

/// [`find_effective_acl`] as it would be if nothing were stored at `gone`.
async fn find_acl_without(
    bucket: &worker::Bucket,
    kv: &worker::kv::KvStore,
    owner_pubkey: &str,
    resource_path: &str,
    gone: Option<&str>,
) -> Option<AclDocument> {
    // (1) R2 sidecar walk — AUTHORITATIVE. Own sidecar, then each enclosing
    // container sidecar, most-specific first. The first present policy settles, so
    // a per-container delegation grant at `<container>/.acl` is honoured before
    // any broader (pod-level) ACL can apply.
    for (probe_path, inherited) in acl_probe_sequence(resource_path) {
        if gone == Some(probe_path.as_str()) {
            continue;
        }
        let acl_key = format!("pods/{owner_pubkey}{probe_path}");
        let step = match bucket.get(&acl_key).execute().await {
            Ok(None) => classify_kit_policy(&acl_key, PolicyRead::Absent, inherited),
            Ok(Some(obj)) => match obj.body() {
                Some(body) => match body.bytes().await {
                    Ok(bytes) => classify_kit_policy(
                        &acl_key,
                        PolicyRead::Present {
                            body: &bytes,
                            content_type: "",
                        },
                        inherited,
                    ),
                    Err(e) => {
                        classify_kit_policy(&acl_key, PolicyRead::Failed(e.to_string()), inherited)
                    }
                },
                None => classify_kit_policy(
                    &acl_key,
                    PolicyRead::Failed("R2 object has no readable body".into()),
                    inherited,
                ),
            },
            Err(e) => classify_kit_policy(&acl_key, PolicyRead::Failed(e.to_string()), inherited),
        };
        match step {
            PolicyStep::Ascend => {}
            terminal => return settled_document(terminal),
        }
    }

    // (2) KV miss-fallback ONLY: a legacy pod-level ACL. Reached solely when
    // the R2 walk resolved nothing, so it can never shadow a more-specific R2
    // sidecar (and therefore can never mask a delegation grant).
    let kv_key = old_rule_key(owner_pubkey);
    match kv.get(&kv_key).text().await {
        Ok(Some(text)) => settled_document(classify_kit_policy(
            &kv_key,
            PolicyRead::Present {
                body: text.as_bytes(),
                content_type: "",
            },
            false,
        )),
        Ok(None) => None,
        Err(e) => settled_document(classify_kit_policy(
            &kv_key,
            PolicyRead::Failed(e.to_string()),
            false,
        )),
    }
}

/// What the rule of `protected`, a file or a folder, decides, as places to look the
/// rule up for: `protected` itself, and for a folder something in it. The two can
/// have different rules further up: a file in `/a/` has the flat `/a.acl`, and the
/// folder itself has not.
fn decided_by_rule_of(protected: &str) -> Vec<String> {
    let mut places = vec![protected.to_string()];
    if protected.ends_with('/') {
        // Nothing can be stored under this name, so it has no rule of its own.
        places.push(format!("{protected}."));
    }
    places
}

/// Whether anything that the rule at `acl_path`, the one of `protected`, decides is
/// public once that rule is gone. A rule further up that cannot be read may be public.
pub async fn opens_without(
    bucket: &worker::Bucket,
    kv: &worker::kv::KvStore,
    owner_pubkey: &str,
    acl_path: &str,
    protected: &str,
) -> bool {
    for place in decided_by_rule_of(protected) {
        let next = find_acl_without(bucket, kv, owner_pubkey, &place, Some(acl_path)).await;
        if next.is_none_or(|next| opens_within(&next, protected)) {
            return true;
        }
    }
    false
}

/// Parse an R2 sidecar's bytes into an [`AclDocument`], stamping the
/// `inherited` flag the [`acl_probe_sequence`] entry carried. Returns `None`
/// if the bytes are oversized or unparseable. A caller must deny at this level.
///
/// Split out from [`find_effective_acl`] so the runtime-agnostic resolution
/// ordering (R2-authoritative, KV-fallback) is unit-testable without the
/// worker R2/KV runtime types — see [`resolve_effective_acl`].
#[cfg(test)]
fn resolve_r2_sidecar(bytes: &[u8], inherited: bool) -> Option<AclDocument> {
    settled_document(classify_kit_policy(
        "fixture.acl",
        PolicyRead::Present {
            body: bytes,
            content_type: "",
        },
        inherited,
    ))
}

/// Parse the legacy KV pod-level ACL text into an [`AclDocument`]. The KV ACL
/// names the pod root directly, so it is non-inherited (the default).
#[cfg(test)]
fn resolve_kv_fallback(text: &str) -> Option<AclDocument> {
    parse_acl_text_with_cap(text)
}

/// Pure, runtime-agnostic core of [`find_effective_acl`]: given an ordered
/// most-specific-first list of R2 sidecar candidates `(bytes, inherited)` and
/// an optional legacy KV pod-level ACL `text`, return the effective ACL using
/// the EXACT precedence the live resolver uses — R2 is authoritative, KV is a
/// miss-fallback consulted only when no R2 sidecar resolves.
///
/// This is the load-bearing ordering that fixes the pod-delegation masking
/// bug (a stale KV `acl:{owner}` entry must never shadow a more-specific R2
/// delegation sidecar). [`find_effective_acl`] is a thin async I/O loop that
/// feeds R2/KV reads into exactly this decision.
///
/// Only invoked from this module's own unit tests today — `find_effective_acl`
/// inlines the equivalent R2-then-KV walk directly against the worker's async
/// R2/KV bindings rather than delegating to this pure core. Kept (not
/// deleted) as the tested source of truth for the precedence rule; flagged
/// dead outside `cfg(test)` builds.
#[cfg(test)]
fn resolve_effective_acl<'a>(
    r2_candidates: impl IntoIterator<Item = (&'a [u8], bool)>,
    kv_text: Option<&str>,
) -> Option<AclDocument> {
    if let Some((bytes, inherited)) = r2_candidates.into_iter().next() {
        return resolve_r2_sidecar(bytes, inherited);
    }
    kv_text.and_then(resolve_kv_fallback)
}

// ---------------------------------------------------------------------------
// Kit-specific: delegation ACL builder (ADR-096)
// ---------------------------------------------------------------------------

/// Build the canonical merged ACL JSON-LD document granting `agent_did`
/// the requested `modes` on `container_path`, while PRESERVING the owner's
/// full `acl:Control` over the same container.
///
/// This is the pure core of the per-container delegation operation
/// (ADR-096): an `acl:Control` holder can grant another `did:nostr` agent
/// Read/Write on one of their containers without hand-authoring JSON-LD.
/// The worker's authed `PUT /<container>/.acl` route serialises a structured
/// grant `{container, agent_did, modes}` through this function and stores the
/// result at the container sidecar `pods/<owner>/<container>/.acl`.
///
/// Invariants:
/// - The emitted `@graph` ALWAYS contains an owner authorisation granting
///   `acl:Read acl:Write acl:Control` on `container_path` via BOTH
///   `acl:accessTo` (the container itself) and `acl:default` (its
///   descendants). This is what stops an owner from locking themselves out:
///   no delegation can overwrite or omit the owner's Control.
/// - The delegate authorisation grants exactly the requested `modes` (deduped,
///   `acl:Control` stripped — a delegation never confers Control; that would
///   let the delegate re-delegate or seize the container) on `container_path`
///   via `acl:accessTo` + `acl:default`.
/// - `owner_did` and `agent_did` are written verbatim as `did:nostr:<hex>`
///   `@id` values; callers validate the DID shape upstream.
///
/// Returns the [`AclDocument`] AST; callers serialise via `serde_json` to the
/// canonical wire shape and round-trip cleanly through this crate's parser.
pub fn build_delegation_acl(
    owner_did: &str,
    agent_did: &str,
    container_path: &str,
    modes: &[AccessMode],
) -> AclDocument {
    use solid_pod_rs::wac::{AclAuthorization, IdOrIds, IdRef};

    // Normalise the container path to a leading-slash form. We keep the
    // trailing slash if present so `acl:accessTo` names the container itself.
    let path = if container_path.is_empty() {
        "/".to_string()
    } else {
        container_path.to_string()
    };

    let id_ref = |s: &str| IdRef { id: s.to_string() };
    let single = |s: &str| Some(IdOrIds::Single(id_ref(s)));

    // Helper: build `acl:mode` value from a mode slice, deduped, in canonical
    // order (Read, Write, Append, Control). Returns `None` for an empty set.
    fn modes_value(modes: &[AccessMode]) -> Option<IdOrIds> {
        use solid_pod_rs::wac::{IdOrIds, IdRef};
        let order = [
            (AccessMode::Read, "acl:Read"),
            (AccessMode::Write, "acl:Write"),
            (AccessMode::Append, "acl:Append"),
            (AccessMode::Control, "acl:Control"),
        ];
        let mut refs: Vec<IdRef> = Vec::new();
        for (m, iri) in order {
            if modes.contains(&m) {
                refs.push(IdRef {
                    id: iri.to_string(),
                });
            }
        }
        match refs.len() {
            0 => None,
            1 => Some(IdOrIds::Single(refs.into_iter().next().unwrap())),
            _ => Some(IdOrIds::Multiple(refs)),
        }
    }

    // Owner authorisation: ALWAYS full control on the container + descendants.
    let owner_auth = AclAuthorization {
        id: Some("#owner".to_string()),
        r#type: Some("acl:Authorization".to_string()),
        agent: single(owner_did),
        agent_class: None,
        agent_group: None,
        origin: None,
        access_to: single(&path),
        default: single(&path),
        mode: modes_value(&[AccessMode::Read, AccessMode::Write, AccessMode::Control]),
        condition: None,
    };

    // Delegate authorisation: requested modes MINUS Control (never delegate
    // Control — that would let the grantee re-delegate or seize the container).
    let delegate_modes: Vec<AccessMode> = modes
        .iter()
        .copied()
        .filter(|m| *m != AccessMode::Control)
        .collect();

    let mut graph = vec![owner_auth];

    if let Some(mode_val) = modes_value(&delegate_modes) {
        graph.push(AclAuthorization {
            id: Some("#delegate".to_string()),
            r#type: Some("acl:Authorization".to_string()),
            agent: single(agent_did),
            agent_class: None,
            agent_group: None,
            origin: None,
            access_to: single(&path),
            default: single(&path),
            mode: Some(mode_val),
            condition: None,
        });
    }

    AclDocument {
        context: Some(serde_json::json!({
            "acl": "http://www.w3.org/ns/auth/acl#"
        })),
        graph: Some(graph),
        inherited: false,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
//
// These exercise the absorbed surface. Semantic parity with the legacy
// hand-roll is required for the absorption to be safe; any divergence must
// be documented and either ratified or reverted.

#[cfg(test)]
mod tests {
    use super::*;
    use solid_pod_rs::wac::{mode_name, AclAuthorization, IdOrIds, IdRef};

    fn make_doc(graph: Vec<AclAuthorization>) -> AclDocument {
        AclDocument {
            context: None,
            graph: Some(graph),
            ..Default::default()
        }
    }

    #[test]
    fn raw_acl_must_preserve_owner_control() {
        let owner = "did:nostr:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let safe = build_delegation_acl(
            owner,
            "did:nostr:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "/private/",
            &[AccessMode::Read],
        );
        assert!(preserves_owner_control(&safe, owner, "/private/"));

        let unsafe_doc = make_doc(vec![auth_read_public("/private/")]);
        assert!(!preserves_owner_control(&unsafe_doc, owner, "/private/"));
    }

    fn auth_read_public(path: &str) -> AclAuthorization {
        AclAuthorization {
            id: None,
            r#type: None,
            agent: None,
            agent_class: Some(IdOrIds::Single(IdRef {
                id: "foaf:Agent".to_string(),
            })),
            agent_group: None,
            origin: None,
            access_to: Some(IdOrIds::Single(IdRef {
                id: path.to_string(),
            })),
            default: None,
            mode: Some(IdOrIds::Single(IdRef {
                id: "acl:Read".to_string(),
            })),
            condition: None,
        }
    }

    fn auth_write_agent(path: &str, agent: &str) -> AclAuthorization {
        AclAuthorization {
            id: None,
            r#type: None,
            agent: Some(IdOrIds::Single(IdRef {
                id: agent.to_string(),
            })),
            agent_class: None,
            agent_group: None,
            origin: None,
            access_to: Some(IdOrIds::Single(IdRef {
                id: path.to_string(),
            })),
            default: None,
            mode: Some(IdOrIds::Single(IdRef {
                id: "acl:Write".to_string(),
            })),
            condition: None,
        }
    }

    #[test]
    fn no_acl_denies_all() {
        assert!(!evaluate_access(None, None, "/foo", AccessMode::Read));
    }

    #[test]
    fn empty_graph_denies_all() {
        let doc = AclDocument {
            context: None,
            graph: None,
            ..Default::default()
        };
        assert!(!evaluate_access(Some(&doc), None, "/foo", AccessMode::Read));
    }

    #[test]
    fn public_read_grants_anonymous() {
        let doc = make_doc(vec![auth_read_public("/")]);
        assert!(evaluate_access(Some(&doc), None, "/", AccessMode::Read));
    }

    #[test]
    fn public_read_denies_write() {
        let doc = make_doc(vec![auth_read_public("/")]);
        assert!(!evaluate_access(Some(&doc), None, "/", AccessMode::Write));
    }

    #[test]
    fn agent_write_grants_matching_agent() {
        let agent = "did:nostr:abc123";
        let doc = make_doc(vec![auth_write_agent("/data", agent)]);
        assert!(evaluate_access(
            Some(&doc),
            Some(agent),
            "/data",
            AccessMode::Write
        ));
    }

    #[test]
    fn agent_write_denies_different_agent() {
        let doc = make_doc(vec![auth_write_agent("/data", "did:nostr:abc123")]);
        assert!(!evaluate_access(
            Some(&doc),
            Some("did:nostr:other"),
            "/data",
            AccessMode::Write
        ));
    }

    #[test]
    fn acl_write_grants_append() {
        let agent = "did:nostr:abc123";
        let doc = make_doc(vec![auth_write_agent("/data", agent)]);
        assert!(evaluate_access(
            Some(&doc),
            Some(agent),
            "/data",
            AccessMode::Append
        ));
    }

    #[test]
    fn access_to_matches_children() {
        let doc = make_doc(vec![auth_read_public("/media")]);
        assert!(evaluate_access(
            Some(&doc),
            None,
            "/media/photo.jpg",
            AccessMode::Read
        ));
    }

    /// Everyone may read, any signed-in key may read, or one agent is named.
    fn folder_rules(classes: &[&str], named: Option<&str>) -> AclDocument {
        let mut graph: Vec<serde_json::Value> = classes
            .iter()
            .map(|class| serde_json::json!({"acl:agentClass": {"@id": class}}))
            .collect();
        graph.extend(named.map(|agent| serde_json::json!({"acl:agent": {"@id": agent}})));
        for rule in &mut graph {
            rule["acl:accessTo"] = serde_json::json!({"@id": "/f/"});
            rule["acl:default"] = serde_json::json!({"@id": "/f/"});
            rule["acl:mode"] = serde_json::json!({"@id": "acl:Read"});
        }
        serde_json::from_value(serde_json::json!({ "@graph": graph })).unwrap()
    }

    #[test]
    fn a_container_is_listed_only_for_its_owner_and_whom_the_rules_name() {
        const NAMED: &str = "did:nostr:named";
        const STRANGER: &str = "did:nostr:stranger";
        for classes in [
            &["foaf:Agent"][..],
            &["http://xmlns.com/foaf/0.1/Agent"],
            &["acl:AuthenticatedAgent"],
            &["foaf:Agent", "acl:AuthenticatedAgent"],
            &[],
        ] {
            let acl = folder_rules(classes, Some(NAMED));
            for path in ["/f/", "/f/deep/"] {
                let list = |agent| may_list(Some(&acl), agent, false, path);
                assert!(list(Some(NAMED)), "{classes:?} {path}");
                assert!(!list(Some(STRANGER)), "{classes:?} {path}");
                assert!(!list(None), "{classes:?} {path}");
            }
        }
        // Reading the files and listing them are separate decisions.
        let open = folder_rules(&["foaf:Agent"], None);
        assert!(evaluate_access(Some(&open), None, "/f/", AccessMode::Read));
        assert!(!may_list(Some(&open), Some(NAMED), false, "/f/"));
        // The owner needs no rule.
        assert!(may_list(Some(&open), Some(NAMED), true, "/f/"));
        assert!(!may_list(None, Some(NAMED), false, "/f/"));
    }

    #[test]
    fn a_container_is_listed_only_for_a_key_named_with_read_on_it() {
        const NAMED: &str = "did:nostr:named";
        let rules = |rule: serde_json::Value| -> AclDocument {
            let everyone = serde_json::json!({
                "acl:agentClass": {"@id": "foaf:Agent"},
                "acl:accessTo": {"@id": "/f/"},
                "acl:default": {"@id": "/f/"},
                "acl:mode": {"@id": "acl:Read"},
            });
            serde_json::from_value(serde_json::json!({ "@graph": [everyone, rule] })).unwrap()
        };
        let rule = |who: &str, name: &str, mode: &str| {
            rules(serde_json::json!({
                who: {"@id": name},
                "acl:accessTo": {"@id": "/f/"},
                "acl:default": {"@id": "/f/"},
                "acl:mode": {"@id": mode},
            }))
        };
        let list = |acl: &AclDocument, path| may_list(Some(acl), Some(NAMED), false, path);
        assert!(list(&rule("acl:agent", NAMED, "acl:Read"), "/f/"));
        for mode in ["acl:Append", "acl:Write"] {
            assert!(!list(&rule("acl:agent", NAMED, mode), "/f/"), "{mode}");
        }
        // Neither a group nor a WebID address is looked up.
        for name in ["/groups#friends", NAMED] {
            let group = rule("acl:agentGroup", name, "acl:Read");
            assert!(!list(&group, "/f/"), "{name}");
        }
        let webid = rule("acl:agent", "https://example.com/card#me", "acl:Read");
        assert!(!list(&webid, "/f/"));

        // Named for the parent folder only: that says nothing of one below it.
        let mut acl = rules(serde_json::json!({
            "acl:agent": {"@id": NAMED},
            "acl:accessTo": {"@id": "/f/"},
            "acl:mode": {"@id": "acl:Read"},
        }));
        assert!(list(&acl, "/f/"));
        acl.inherited = true;
        assert!(!list(&acl, "/f/deep/"));
    }

    #[test]
    fn default_applies_to_children() {
        let auth = AclAuthorization {
            id: None,
            r#type: None,
            agent: None,
            agent_class: Some(IdOrIds::Single(IdRef {
                id: "foaf:Agent".to_string(),
            })),
            agent_group: None,
            origin: None,
            access_to: None,
            default: Some(IdOrIds::Single(IdRef {
                id: "/public".to_string(),
            })),
            mode: Some(IdOrIds::Single(IdRef {
                id: "acl:Read".to_string(),
            })),
            condition: None,
        };
        let doc = make_doc(vec![auth]);
        assert!(evaluate_access(
            Some(&doc),
            None,
            "/public/file.txt",
            AccessMode::Read
        ));
    }

    #[test]
    fn authenticated_agent_requires_auth() {
        let auth = AclAuthorization {
            id: None,
            r#type: None,
            agent: None,
            agent_class: Some(IdOrIds::Single(IdRef {
                id: "acl:AuthenticatedAgent".to_string(),
            })),
            agent_group: None,
            origin: None,
            access_to: Some(IdOrIds::Single(IdRef {
                id: "/members".to_string(),
            })),
            default: None,
            mode: Some(IdOrIds::Single(IdRef {
                id: "acl:Read".to_string(),
            })),
            condition: None,
        };
        let doc = make_doc(vec![auth]);

        // Anonymous denied
        assert!(!evaluate_access(
            Some(&doc),
            None,
            "/members",
            AccessMode::Read
        ));
        // Authenticated granted
        assert!(evaluate_access(
            Some(&doc),
            Some("did:nostr:abc"),
            "/members",
            AccessMode::Read
        ));
    }

    #[test]
    fn method_to_mode_mapping() {
        assert_eq!(method_to_mode("GET"), AccessMode::Read);
        assert_eq!(method_to_mode("HEAD"), AccessMode::Read);
        assert_eq!(method_to_mode("PUT"), AccessMode::Write);
        assert_eq!(method_to_mode("DELETE"), AccessMode::Write);
        assert_eq!(method_to_mode("POST"), AccessMode::Append);
        assert_eq!(method_to_mode("PATCH"), AccessMode::Write);
    }

    #[test]
    fn full_uri_mode_recognized() {
        let auth = AclAuthorization {
            id: None,
            r#type: None,
            agent: None,
            agent_class: Some(IdOrIds::Single(IdRef {
                id: "http://xmlns.com/foaf/0.1/Agent".to_string(),
            })),
            agent_group: None,
            origin: None,
            access_to: Some(IdOrIds::Single(IdRef {
                id: "/".to_string(),
            })),
            default: None,
            mode: Some(IdOrIds::Single(IdRef {
                id: "http://www.w3.org/ns/auth/acl#Read".to_string(),
            })),
            condition: None,
        };
        let doc = make_doc(vec![auth]);
        assert!(evaluate_access(Some(&doc), None, "/", AccessMode::Read));
    }

    #[test]
    fn multiple_modes_on_single_auth() {
        let auth = AclAuthorization {
            id: None,
            r#type: None,
            agent: Some(IdOrIds::Single(IdRef {
                id: "did:nostr:owner".to_string(),
            })),
            agent_class: None,
            agent_group: None,
            origin: None,
            access_to: Some(IdOrIds::Single(IdRef {
                id: "/".to_string(),
            })),
            default: None,
            mode: Some(IdOrIds::Multiple(vec![
                IdRef {
                    id: "acl:Read".to_string(),
                },
                IdRef {
                    id: "acl:Write".to_string(),
                },
                IdRef {
                    id: "acl:Control".to_string(),
                },
            ])),
            condition: None,
        };
        let doc = make_doc(vec![auth]);
        let agent = Some("did:nostr:owner");
        assert!(evaluate_access(Some(&doc), agent, "/", AccessMode::Read));
        assert!(evaluate_access(Some(&doc), agent, "/", AccessMode::Write));
        assert!(evaluate_access(Some(&doc), agent, "/", AccessMode::Append));
        assert!(evaluate_access(Some(&doc), agent, "/", AccessMode::Control));
    }

    #[test]
    fn deserialize_acl_document() {
        let json = concat!(
            r##"{"@context":{"acl":"http://www.w3.org/ns/auth/acl#"},"##,
            r##""@graph":[{"@id":"#public","##,
            r##""acl:agentClass":{"@id":"foaf:Agent"},"##,
            r##""acl:accessTo":{"@id":"/"},"##,
            r##""acl:mode":{"@id":"acl:Read"}}]}"##,
        );
        let doc: AclDocument = serde_json::from_str(json).unwrap();
        assert!(evaluate_access(Some(&doc), None, "/", AccessMode::Read));
    }

    #[test]
    fn mode_name_returns_lowercase() {
        assert_eq!(mode_name(AccessMode::Read), "read");
        assert_eq!(mode_name(AccessMode::Write), "write");
        assert_eq!(mode_name(AccessMode::Append), "append");
        assert_eq!(mode_name(AccessMode::Control), "control");
    }

    #[test]
    fn wac_allow_public_read_only() {
        let doc = make_doc(vec![auth_read_public("/")]);
        let header = wac_allow_header(Some(&doc), None, "/");
        assert_eq!(header, "user=\"read\", public=\"read\"");
    }

    #[test]
    fn wac_allow_owner_full_public_read() {
        let public_read = auth_read_public("/");
        let owner_full = AclAuthorization {
            id: None,
            r#type: None,
            agent: Some(IdOrIds::Single(IdRef {
                id: "did:nostr:owner".to_string(),
            })),
            agent_class: None,
            agent_group: None,
            origin: None,
            access_to: Some(IdOrIds::Single(IdRef {
                id: "/".to_string(),
            })),
            default: None,
            mode: Some(IdOrIds::Multiple(vec![
                IdRef {
                    id: "acl:Read".to_string(),
                },
                IdRef {
                    id: "acl:Write".to_string(),
                },
                IdRef {
                    id: "acl:Control".to_string(),
                },
            ])),
            condition: None,
        };
        let doc = make_doc(vec![public_read, owner_full]);
        let header = wac_allow_header(Some(&doc), Some("did:nostr:owner"), "/");
        assert_eq!(
            header,
            "user=\"read write append control\", public=\"read\""
        );
    }

    #[test]
    fn wac_allow_no_acl_denies_everything() {
        let header = wac_allow_header(None, Some("did:nostr:owner"), "/");
        assert_eq!(header, "user=\"\", public=\"\"");
    }

    #[test]
    fn all_modes_contains_four_entries() {
        assert_eq!(ALL_MODES.len(), 4);
    }

    // ── ACL Control coercion (audit C3) ─────────────────────────────────

    #[test]
    fn coerce_acl_path_put_requires_control() {
        assert_eq!(
            coerce_required_mode_for_acl("/profile/card.acl", "PUT"),
            AccessMode::Control
        );
    }

    #[test]
    fn coerce_acl_path_patch_requires_control() {
        assert_eq!(
            coerce_required_mode_for_acl("/.acl", "PATCH"),
            AccessMode::Control
        );
    }

    #[test]
    fn coerce_acl_path_post_requires_control() {
        // POST normally maps to Append; on .acl it must be Control too.
        assert_eq!(
            coerce_required_mode_for_acl("/data.acl", "POST"),
            AccessMode::Control
        );
    }

    #[test]
    fn coerce_acl_path_delete_requires_control() {
        assert_eq!(
            coerce_required_mode_for_acl("/data.acl", "DELETE"),
            AccessMode::Control
        );
    }

    #[test]
    fn coerce_acl_path_get_requires_control() {
        // P2-1: reading an `.acl` sidecar now elevates to Control under the
        // shared policy — a mere `acl:Read` holder must not read the
        // authorization graph. (Was `Read` under the drifted local copy that
        // relied on a separate handler-level Control check.)
        assert_eq!(
            coerce_required_mode_for_acl("/profile/card.acl", "GET"),
            AccessMode::Control
        );
        assert_eq!(
            coerce_required_mode_for_acl("/profile/card.acl", "HEAD"),
            AccessMode::Control
        );
    }

    #[test]
    fn coerce_meta_sidecar_also_elevates() {
        // The shared policy governs `.meta` sidecars identically to `.acl`.
        assert_eq!(
            coerce_required_mode_for_acl("/data.meta", "GET"),
            AccessMode::Control
        );
        assert_eq!(
            coerce_required_mode_for_acl("/data.meta", "PUT"),
            AccessMode::Control
        );
    }

    #[test]
    fn coerce_non_acl_path_unchanged() {
        assert_eq!(
            coerce_required_mode_for_acl("/profile/card", "PUT"),
            AccessMode::Write
        );
        assert_eq!(
            coerce_required_mode_for_acl("/profile/card", "POST"),
            AccessMode::Append
        );
    }

    // ── P2-1: `.acl` read requires Control, never mere Read (info-disclosure) ──
    //
    // `handle_acl_request`'s GET/HEAD branch needs the worker R2/KV runtime
    // and is not unit-testable natively. Its load-bearing decision is the
    // SHARED sidecar-elevation policy: a GET on an `.acl`/`.meta` path runs the
    // WAC check as `acl:Control` on the PROTECTED resource — never `acl:Read`
    // on the sidecar. This test drives that exact decision through
    // `effective_acl_target` + `evaluate_access`, the two functions the
    // handler composes, on a PUBLIC-READABLE container.

    #[test]
    fn read_only_agent_denied_get_acl_on_public_container() {
        // A public-readable container: foaf:Agent may Read `/public/`.
        let container_acl = make_doc(vec![auth_read_public("/public/")]);
        let read_agent = Some("did:nostr:reader");

        // The requested sidecar path and the shared elevation decision.
        let (protected, required) = effective_acl_target("/public/.acl", AccessMode::Read);
        assert_eq!(protected, "/public/");
        assert_eq!(
            required,
            AccessMode::Control,
            "reading an .acl must elevate to acl:Control on the protected resource"
        );

        // P2-1 FIX: the read-only agent is DENIED the sidecar — a public-read
        // ACL confers no Control.
        assert!(
            !evaluate_access(Some(&container_acl), read_agent, &protected, required),
            "a non-Control agent must be DENIED GET /public/.acl even though /public/ is public-readable"
        );
        // Anonymous is likewise denied.
        assert!(!evaluate_access(
            Some(&container_acl),
            None,
            &protected,
            required
        ));

        // Regression guard: prove the container really IS public-readable, so
        // the deny above is the P2-1 fix and not an artefact of an empty ACL.
        // Under the OLD `Read || Control` shortcut both of these Read grants
        // would have leaked the sidecar to the reader and to anonymous.
        assert!(
            evaluate_access(
                Some(&container_acl),
                read_agent,
                "/public/",
                AccessMode::Read
            ),
            "container must be public-readable, else the P2-1 scenario is vacuous"
        );
        assert!(evaluate_access(
            Some(&container_acl),
            None,
            "/public/",
            AccessMode::Read
        ));
    }

    // ── ACL doc size cap ───────────────────────────────────────────────

    /// The kit only ever writes JSON-LD ACLs (provisioning, delegation, raw
    /// PUT). The ACL PUT handler validates through `parse_acl_with_cap`, so a
    /// Turtle body must be refused there and never reach R2.
    #[test]
    fn turtle_acl_is_refused_for_storage() {
        let turtle = concat!(
            "@prefix acl: <http://www.w3.org/ns/auth/acl#>.\n",
            "<#owner> a acl:Authorization;\n",
            "  acl:agent <did:nostr:abc>;\n",
            "  acl:accessTo <./>;\n",
            "  acl:default <./>;\n",
            "  acl:mode acl:Read, acl:Write, acl:Control.\n",
        );
        assert!(parse_acl_with_cap(turtle.as_bytes()).is_none());
    }

    #[test]
    fn parse_acl_within_cap_succeeds() {
        let json = concat!(
            r##"{"@graph":[{"@id":"#root","##,
            r##""acl:agentClass":{"@id":"foaf:Agent"},"##,
            r##""acl:accessTo":{"@id":"/"},"##,
            r##""acl:mode":{"@id":"acl:Read"}}]}"##,
        );
        let doc = parse_acl_with_cap(json.as_bytes());
        assert!(doc.is_some());
    }

    #[test]
    fn parse_acl_oversized_rejected() {
        // Build a > 64 KiB "ACL document"-shaped blob.
        let pad: String = "a".repeat(MAX_ACL_DOC_BYTES + 10);
        let bytes = pad.into_bytes();
        let doc = parse_acl_with_cap(&bytes);
        assert!(
            doc.is_none(),
            "documents larger than MAX_ACL_DOC_BYTES must be rejected"
        );
    }

    // ── ACL container resolution gap (ADR-096) ─────────────────────────
    //
    // `find_effective_acl` itself needs R2 + KV (worker runtime types) and
    // is therefore not unit-testable on the native target. These tests
    // exercise the PURE probe-sequence builder that is the load-bearing
    // change — `find_effective_acl` is a thin loop over its output that
    // settles the first present policy, so probe order == resolution order.

    /// Convenience: collect just the probe key paths in order.
    fn probe_keys(resource: &str) -> Vec<String> {
        acl_probe_sequence(resource)
            .into_iter()
            .map(|(k, _)| k)
            .collect()
    }

    #[test]
    fn container_sidecar_is_probed_for_direct_child() {
        // BUG REPRO (now fixed): `/private/agent/SOUL.md` must probe the
        // per-container sidecar `/private/agent/.acl`, which the legacy
        // resolver NEVER reached.
        let keys = probe_keys("/private/agent/SOUL.md");
        assert!(
            keys.contains(&"/private/agent/.acl".to_string()),
            "container sidecar /private/agent/.acl must be probed; got {keys:?}"
        );
        // Root container sidecar is the final fallback.
        assert!(keys.contains(&"/.acl".to_string()));
    }

    #[test]
    fn container_sidecar_is_probed_for_deeper_descendant() {
        // The previously-broken case: a deeper resource `/dir/sub/file`
        // must still reach BOTH `/dir/sub/.acl` and `/dir/.acl`.
        let keys = probe_keys("/dir/sub/file");
        assert!(
            keys.contains(&"/dir/sub/.acl".to_string()),
            "immediate container /dir/sub/.acl must be probed; got {keys:?}"
        );
        assert!(
            keys.contains(&"/dir/.acl".to_string()),
            "ancestor container /dir/.acl must be probed; got {keys:?}"
        );
        assert!(keys.contains(&"/.acl".to_string()));
    }

    #[test]
    fn own_flat_sidecar_still_reachable() {
        // The flat-sidecar form must remain reachable (do not break the
        // deployment workaround during migration).
        let keys = probe_keys("/dir/file");
        // Own flat sidecar, most specific.
        assert_eq!(keys.first().map(String::as_str), Some("/dir/file.acl"));
        // Ancestor legacy flat form preserved.
        assert!(
            keys.contains(&"/dir.acl".to_string()),
            "legacy flat ancestor /dir.acl must remain reachable; got {keys:?}"
        );
    }

    #[test]
    fn most_specific_precedence_ordering() {
        // (b) Precedence: `/dir/file.acl` (own) precedes `/dir/.acl`
        // (container) precedes `/.acl` (root). First parseable hit wins,
        // so position in this vec == resolution precedence.
        let keys = probe_keys("/dir/file");
        let pos = |needle: &str| keys.iter().position(|k| k == needle);
        let own = pos("/dir/file.acl").expect("own sidecar present");
        let container = pos("/dir/.acl").expect("container sidecar present");
        let root = pos("/.acl").expect("root sidecar present");
        assert!(
            own < container,
            "own /dir/file.acl must precede container /dir/.acl ({own} !< {container}); {keys:?}"
        );
        assert!(
            container < root,
            "container /dir/.acl must precede root /.acl ({container} !< {root}); {keys:?}"
        );
    }

    #[test]
    fn own_sidecar_is_not_inherited_ancestors_are() {
        // The resource's own sidecar applies `acl:accessTo` directly
        // (inherited = false); every ancestor sidecar applies only
        // `acl:default` (inherited = true) per WAC §4.2.
        let seq = acl_probe_sequence("/private/agent/SOUL.md");
        let (own_key, own_inherited) = &seq[0];
        assert_eq!(own_key, "/private/agent/SOUL.md.acl");
        assert!(!own_inherited, "own sidecar must NOT be inherited");
        for (key, inherited) in &seq[1..] {
            assert!(
                *inherited,
                "ancestor sidecar {key} must be marked inherited"
            );
        }
    }

    #[test]
    fn root_resource_probes_root_sidecar() {
        let keys = probe_keys("/");
        // Own sidecar of the root container IS `/.acl`.
        assert_eq!(keys.first().map(String::as_str), Some("/.acl"));
    }

    #[test]
    fn container_target_probes_its_own_and_parent_sidecars() {
        // A container target `/private/agent/` probes its own `/private/agent/.acl`
        // (non-inherited) then ancestors.
        let seq = acl_probe_sequence("/private/agent/");
        assert_eq!(seq[0], ("/private/agent/.acl".to_string(), false));
        let keys: Vec<String> = seq.into_iter().map(|(k, _)| k).collect();
        assert!(keys.contains(&"/private/.acl".to_string()));
        assert!(keys.contains(&"/.acl".to_string()));
    }

    // ── Delegation builder (ADR-096) ───────────────────────────────────

    const OWNER: &str =
        "did:nostr:0000000000000000000000000000000000000000000000000000000000000001";
    const DELEGATE: &str =
        "did:nostr:0000000000000000000000000000000000000000000000000000000000000002";

    #[test]
    fn build_delegation_grants_owner_control_and_agent_read() {
        // (c) builder emits owner-Control + agent-Read and round-trips
        // through the AclDocument parser.
        let doc = build_delegation_acl(OWNER, DELEGATE, "/private/agent/", &[AccessMode::Read]);

        // Owner retains full Control on the container + descendants.
        assert!(evaluate_access(
            Some(&doc),
            Some(OWNER),
            "/private/agent/",
            AccessMode::Control
        ));
        assert!(evaluate_access(
            Some(&doc),
            Some(OWNER),
            "/private/agent/",
            AccessMode::Write
        ));
        // Delegate has Read on the container...
        assert!(evaluate_access(
            Some(&doc),
            Some(DELEGATE),
            "/private/agent/",
            AccessMode::Read
        ));
        // ...and on descendants (acl:default), but NOT Write or Control.
        assert!(evaluate_access(
            Some(&doc),
            Some(DELEGATE),
            "/private/agent/SOUL.md",
            AccessMode::Read
        ));
        assert!(!evaluate_access(
            Some(&doc),
            Some(DELEGATE),
            "/private/agent/",
            AccessMode::Write
        ));
        assert!(!evaluate_access(
            Some(&doc),
            Some(DELEGATE),
            "/private/agent/",
            AccessMode::Control
        ));

        // Round-trip: serialise to canonical wire JSON-LD and reparse.
        let wire = serde_json::to_string(&doc).expect("serialises");
        let reparsed = parse_acl_text_with_cap(&wire).expect("round-trips through parser");
        assert!(evaluate_access(
            Some(&reparsed),
            Some(OWNER),
            "/private/agent/",
            AccessMode::Control
        ));
        assert!(evaluate_access(
            Some(&reparsed),
            Some(DELEGATE),
            "/private/agent/",
            AccessMode::Read
        ));
    }

    #[test]
    fn build_delegation_grants_write_includes_append() {
        let doc = build_delegation_acl(OWNER, DELEGATE, "/shared/", &[AccessMode::Write]);
        assert!(evaluate_access(
            Some(&doc),
            Some(DELEGATE),
            "/shared/",
            AccessMode::Write
        ));
        // Upstream maps Write -> {Write, Append}, so Append follows.
        assert!(evaluate_access(
            Some(&doc),
            Some(DELEGATE),
            "/shared/",
            AccessMode::Append
        ));
        assert!(!evaluate_access(
            Some(&doc),
            Some(DELEGATE),
            "/shared/",
            AccessMode::Control
        ));
    }

    #[test]
    fn build_delegation_never_grants_control_to_delegate() {
        // (d) Even if a caller asks for Control, the delegate must NOT get
        // it — only the owner holds Control. This is the lock-out guard.
        let doc = build_delegation_acl(
            OWNER,
            DELEGATE,
            "/private/",
            &[AccessMode::Read, AccessMode::Write, AccessMode::Control],
        );
        // Delegate gets Read + Write but Control is stripped.
        assert!(evaluate_access(
            Some(&doc),
            Some(DELEGATE),
            "/private/",
            AccessMode::Read
        ));
        assert!(evaluate_access(
            Some(&doc),
            Some(DELEGATE),
            "/private/",
            AccessMode::Write
        ));
        assert!(
            !evaluate_access(Some(&doc), Some(DELEGATE), "/private/", AccessMode::Control),
            "a delegation must never confer acl:Control on the grantee"
        );
        // Owner Control is intact.
        assert!(evaluate_access(
            Some(&doc),
            Some(OWNER),
            "/private/",
            AccessMode::Control
        ));
    }

    #[test]
    fn build_delegation_owner_control_survives_empty_modes() {
        // A no-op delegation (empty modes) still emits the owner's Control
        // grant — the owner can never be locked out by an empty grant.
        let doc = build_delegation_acl(OWNER, DELEGATE, "/x/", &[]);
        assert!(evaluate_access(
            Some(&doc),
            Some(OWNER),
            "/x/",
            AccessMode::Control
        ));
        // No delegate authorisation emitted, so the delegate has nothing.
        assert!(!evaluate_access(
            Some(&doc),
            Some(DELEGATE),
            "/x/",
            AccessMode::Read
        ));
        // Exactly one authorisation (owner only) in the graph.
        assert_eq!(doc.graph.as_ref().map(Vec::len), Some(1));
    }

    // ── Pod-delegation masking (audit O3 / pod-cartography F-1) ─────────
    //
    // `find_effective_acl` needs the worker R2/KV runtime types and is not
    // unit-testable natively. Its load-bearing logic is the resolution
    // ORDERING — R2 sidecars are authoritative, the legacy KV `acl:{owner}`
    // pod-level entry is a miss-fallback only. `resolve_effective_acl` is the
    // pure core that `find_effective_acl` feeds R2/KV reads into; these tests
    // drive it with the SAME `acl_probe_sequence` order the live resolver
    // uses, modelling a provisioned pod (KV owner ACL set) plus a delegation
    // grant written to the container `.acl`.

    /// The exact legacy pod-level ACL the (now-dead) auth-worker
    /// `pod::provision_pod` writes to KV `acl:{owner}`: owner-only Control on
    /// the pod root, public read on profile/media. Crucially it contains NO
    /// delegate authorisation — so if it shadows R2, the delegate is denied.
    fn legacy_kv_owner_acl() -> String {
        format!(
            concat!(
                r##"{{"@context":{{"acl":"http://www.w3.org/ns/auth/acl#","##,
                r##""foaf":"http://xmlns.com/foaf/0.1/"}},"##,
                r##""@graph":[{{"@id":"#owner","@type":"acl:Authorization","##,
                r##""acl:agent":{{"@id":"{owner}"}},"##,
                r##""acl:accessTo":{{"@id":"/"}},"acl:default":{{"@id":"/"}},"##,
                r##""acl:mode":[{{"@id":"acl:Read"}},{{"@id":"acl:Write"}},"##,
                r##"{{"@id":"acl:Control"}}]}}]}}"##,
            ),
            owner = OWNER,
        )
    }

    /// Build the R2 candidate list for `resource_path` exactly as the live
    /// resolver does — `acl_probe_sequence` order — pulling each sidecar's
    /// bytes from a `(probe_key -> json)` store. `probe_key` is the
    /// pod-relative `.acl` path (the second tuple field of the sequence is the
    /// `inherited` flag).
    fn r2_candidates_for<'a>(
        resource_path: &str,
        store: &'a std::collections::HashMap<String, Vec<u8>>,
    ) -> Vec<(&'a [u8], bool)> {
        acl_probe_sequence(resource_path)
            .into_iter()
            .filter_map(|(key, inherited)| {
                store.get(&key).map(|bytes| (bytes.as_slice(), inherited))
            })
            .collect()
    }

    /// The decision the resource handler makes, over a store of sidecars.
    fn may(
        store: &std::collections::HashMap<String, Vec<u8>>,
        agent: &str,
        method: &str,
        path: &str,
    ) -> bool {
        let find = |target: String| {
            std::future::ready(resolve_effective_acl(
                r2_candidates_for(&target, store),
                None,
            ))
        };
        let mut decision = std::pin::pin!(authorise(path, method, Some(agent), find));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match std::future::Future::poll(decision.as_mut(), &mut cx) {
            std::task::Poll::Ready((_, allowed)) => allowed,
            std::task::Poll::Pending => panic!("parked"),
        }
    }

    /// `/shared/` gives the delegate Control; `/shared/x` has its own ACL that
    /// gives them nothing. The delegate could read and replace `/shared/x.meta`,
    /// because the folder's ACL was found for the sidecar's own name.
    #[test]
    fn control_of_the_folder_does_not_reach_the_meta_of_a_narrower_resource() {
        let json = |acl: &AclDocument| serde_json::to_vec(acl).unwrap();
        // The helper never delegates Control, so the delegate is its "owner".
        let folder = build_delegation_acl(DELEGATE, OWNER, "/shared/", &[AccessMode::Read]);
        let narrow = build_delegation_acl(OWNER, OWNER, "/shared/x", &[AccessMode::Read]);
        let store = std::collections::HashMap::from([
            ("/shared/.acl".to_string(), json(&folder)),
            ("/shared/x.acl".to_string(), json(&narrow)),
        ]);
        for method in ["GET", "HEAD", "PUT", "PATCH", "POST", "DELETE"] {
            assert!(!may(&store, DELEGATE, method, "/shared/x.meta"), "{method}");
            assert!(may(&store, OWNER, method, "/shared/x.meta"), "{method}");
            // Controls: a sidecar with no narrower ACL, and the folder's own.
            assert!(may(&store, DELEGATE, method, "/shared/y.meta"), "{method}");
            assert!(may(&store, DELEGATE, method, "/shared/.meta"), "{method}");
        }
    }

    #[test]
    fn delegation_grant_is_not_masked_by_legacy_kv_owner_acl() {
        // Scenario: a pod was provisioned via the path that sets the KV
        // `acl:{owner}` entry (legacy auth-worker provisioning). The owner
        // then delegates Write on `/private/agent/` to DELEGATE by PUTting
        // the structured grant — the worker serialises it via
        // `build_delegation_acl` and stores it at the CONTAINER sidecar
        // `pods/{owner}/private/agent/.acl`.
        let kv_owner_acl = legacy_kv_owner_acl();

        let delegation =
            build_delegation_acl(OWNER, DELEGATE, "/private/agent/", &[AccessMode::Write]);
        let delegation_bytes = serde_json::to_vec(&delegation).expect("delegation serialises");

        let mut r2: std::collections::HashMap<String, Vec<u8>> = std::collections::HashMap::new();
        // The PUT route stores the grant at the container sidecar; in
        // pod-relative probe-key terms that is `/private/agent/.acl`.
        r2.insert("/private/agent/.acl".to_string(), delegation_bytes);

        // Resolve the effective ACL for a resource INSIDE the delegated
        // container, through the real probe order + resolution precedence.
        let resource = "/private/agent/SOUL.md";
        let candidates = r2_candidates_for(resource, &r2);
        let effective = resolve_effective_acl(candidates, Some(&kv_owner_acl))
            .expect("an ACL must resolve (R2 sidecar present)");

        // THE FIX: the R2 delegation sidecar wins; the KV owner-only ACL did
        // NOT short-circuit and mask it. The delegate now has Write...
        assert!(
            evaluate_access(
                Some(&effective),
                Some(DELEGATE),
                resource,
                AccessMode::Write
            ),
            "delegate must resolve Write — KV owner ACL must not mask the R2 delegation grant"
        );
        // ...and Append (Write implies Append upstream)...
        assert!(evaluate_access(
            Some(&effective),
            Some(DELEGATE),
            resource,
            AccessMode::Append
        ));
        // ...but never Control (delegation never confers Control).
        assert!(!evaluate_access(
            Some(&effective),
            Some(DELEGATE),
            resource,
            AccessMode::Control
        ));
        // The owner's Control survives in the delegation doc.
        assert!(evaluate_access(
            Some(&effective),
            Some(OWNER),
            resource,
            AccessMode::Control
        ));
    }

    #[test]
    fn masking_repro_kv_first_would_have_denied_delegate() {
        // Guard against regressing to the old "KV first" ordering. Under the
        // buggy order the legacy KV owner-only ACL (no delegate authorisation)
        // would have been returned and the delegate denied Write. Assert that
        // the KV doc, on its own, indeed lacks the grant — so the ONLY reason
        // the previous test passes is the R2-first precedence.
        let kv_owner_acl = legacy_kv_owner_acl();
        let kv_doc = resolve_kv_fallback(&kv_owner_acl).expect("KV ACL parses");
        assert!(
            !evaluate_access(
                Some(&kv_doc),
                Some(DELEGATE),
                "/private/agent/SOUL.md",
                AccessMode::Write
            ),
            "legacy KV owner ACL grants the delegate nothing — proving it WOULD mask the grant if probed first"
        );
        // And it keeps owner Control, confirming it is a real owner ACL.
        assert!(evaluate_access(
            Some(&kv_doc),
            Some(OWNER),
            "/private/agent/SOUL.md",
            AccessMode::Control
        ));
    }

    #[test]
    fn kv_fallback_still_serves_when_no_r2_sidecar() {
        // Single-source-of-truth must not break pre-existing KV-only pods:
        // with NO R2 sidecar at any level, the KV owner ACL is the fallback.
        let kv_owner_acl = legacy_kv_owner_acl();
        let empty_r2: std::collections::HashMap<String, Vec<u8>> = std::collections::HashMap::new();
        let candidates = r2_candidates_for("/private/agent/SOUL.md", &empty_r2);
        assert!(candidates.is_empty(), "no R2 sidecars in this scenario");

        let effective = resolve_effective_acl(candidates, Some(&kv_owner_acl))
            .expect("KV fallback resolves when R2 is empty");
        // Owner retains Control via the fallback.
        assert!(evaluate_access(
            Some(&effective),
            Some(OWNER),
            "/private/agent/SOUL.md",
            AccessMode::Control
        ));
    }

    #[test]
    fn no_r2_no_kv_denies_all() {
        let empty_r2: std::collections::HashMap<String, Vec<u8>> = std::collections::HashMap::new();
        let candidates = r2_candidates_for("/foo", &empty_r2);
        assert!(resolve_effective_acl(candidates, None).is_none());
    }

    /// A rule that was taken away is no rule, and no rule that is taken is mistaken for
    /// it: the owner's own line alone is longer.
    #[test]
    fn a_rule_that_was_taken_away_is_no_rule() {
        let mark = PolicyRead::Present {
            body: RULE_TAKEN_AWAY,
            content_type: "",
        };
        assert!(matches!(
            classify_kit_policy("child.acl", mark, false),
            PolicyStep::Ascend
        ));
        assert!(RULE_TAKEN_AWAY.len() < "did:nostr:".len() + 64);
        assert!(parse_acl_with_cap(RULE_TAKEN_AWAY).is_none());
    }

    #[test]
    fn invalid_child_policy_cannot_inherit_an_ancestor_or_kv_grant() {
        let parent = legacy_kv_owner_acl();
        let oversized = vec![b' '; MAX_ACL_DOC_BYTES + 1];
        for child in [b"not an ACL".as_slice(), oversized.as_slice()] {
            let candidates = vec![(child, false), (parent.as_bytes(), true)];
            assert!(
                resolve_effective_acl(candidates, Some(&parent)).is_none(),
                "present invalid policy must deny"
            );
        }
        assert!(matches!(
            classify_kit_policy("child.acl", PolicyRead::Absent, false),
            PolicyStep::Ascend
        ));
        assert!(matches!(
            classify_kit_policy(
                "child.acl",
                PolicyRead::Failed("storage timeout".into()),
                false
            ),
            PolicyStep::Settled(PolicyOutcome::Unavailable { .. })
        ));
    }

    // ---- JSON-LD WebID card (`profile/card.jsonld`) ----------------------

    /// The ACL a JSON-LD pod is actually provisioned with covers the new card:
    /// the world can read it (WebID verification), only the owner can change it.
    #[test]
    fn provisioned_profile_acl_covers_the_json_ld_card() {
        use solid_pod_rs::webid::Layout;
        let pk = "ab".repeat(32);
        let owner_did = format!("did:nostr:{pk}");
        let objects = crate::provision::pod_objects(
            Layout::JsonLd,
            &pk,
            &owner_did,
            "https://forum.example",
            None,
        );
        let mut store: std::collections::HashMap<String, Vec<u8>> =
            std::collections::HashMap::new();
        for o in &objects {
            if let Some(rel) = o.key.strip_prefix(&format!("pods/{pk}")) {
                store.insert(rel.to_string(), o.body.clone());
            }
        }
        assert!(store.contains_key("/profile/card.jsonld"));

        let resource = "/profile/card.jsonld";
        let effective = resolve_effective_acl(r2_candidates_for(resource, &store), None)
            .expect("an ACL resolves for the card");
        assert!(!evaluate_access(None, None, resource, AccessMode::Read));
        assert!(evaluate_access(
            Some(&effective),
            None,
            resource,
            AccessMode::Read
        ));
        assert!(!evaluate_access(
            Some(&effective),
            None,
            resource,
            AccessMode::Write
        ));
        assert!(evaluate_access(
            Some(&effective),
            Some(&owner_did),
            resource,
            AccessMode::Write
        ));
        assert!(evaluate_access(
            Some(&effective),
            Some(&owner_did),
            resource,
            AccessMode::Control
        ));
        assert!(!evaluate_access(
            Some(&effective),
            Some(&format!("did:nostr:{}", "cd".repeat(32))),
            resource,
            AccessMode::Write
        ));
    }

    /// The card's own ACL sidecar needs Control for any access, like the
    /// legacy card's.
    #[test]
    fn the_json_ld_cards_acl_sidecar_needs_control() {
        assert_eq!(
            coerce_required_mode_for_acl("/profile/card.jsonld.acl", "PUT"),
            AccessMode::Control
        );
        assert_eq!(
            coerce_required_mode_for_acl("/profile/card.jsonld.acl", "GET"),
            AccessMode::Control
        );
        assert_eq!(
            coerce_required_mode_for_acl("/profile/card.jsonld", "PUT"),
            AccessMode::Write
        );
        assert_eq!(
            coerce_required_mode_for_acl("/profile/card.jsonld", "GET"),
            AccessMode::Read
        );
    }

    /// The pod's owner puts right a rule nobody can read, at a folder, a file and the
    /// root, and nobody else does.
    #[test]
    fn the_owner_repairs_a_rule_that_cannot_be_read() {
        let owner = "a".repeat(64);
        let did = format!("did:nostr:{owner}");
        let other = "b".repeat(64);
        let deep = format!("{}1{}", "[".repeat(200), "]".repeat(200));
        let reserved = serde_json::json!({
            "@context": { "acl": "http://www.w3.org/ns/auth/acl#" },
            "@graph": [{
                "@id": "#x", "@type": "acl:Authorization",
                "acl:agent": { "@id": did },
                "acl:accessTo": { "@id": "https://ACL-BASE.INVALID/box/" },
                "acl:mode": { "@id": "acl:Control" }
            }]
        })
        .to_string();
        let large = " ".repeat(MAX_ACL_DOC_BYTES + 1);
        let grant = |agent: &str| {
            let doc = build_delegation_acl(agent, agent, "/box/", &[AccessMode::Read]);
            serde_json::to_string(&doc).unwrap()
        };
        let cut = &grant(&did)[..200];
        assert!(cut.contains("acl:Authorization"));
        let prefix = "@prefix acl: <http://www.w3.org/ns/auth/acl#> .";
        // Text that names the term and is neither JSON nor Turtle.
        let own = grant(&did);
        let no_document = [
            format!("\u{feff}{own}"),
            format!("// acl:Authorization\n{own}"),
            format!("# acl:Authorization\n{own}"),
            "<!doctype html><p>acl:Authorization</p>".to_string(),
            format!("{prefix}\nacl:Authorization"),
            format!("{prefix}\n<#x> a acl:Author"),
            "@prefix acl: <http://www.w3.org/ns/au".to_string(),
        ];
        let turtle = |modes: &str| {
            format!(
                "@prefix acl: <http://www.w3.org/ns/auth/acl#> .\n\
                 <#x> a acl:Authorization ; acl:agent <did:nostr:{other}> ; {modes}\n\
                 acl:accessTo </box/> ."
            )
        };
        let whole = turtle("acl:mode acl:Control ;");
        let cuts = [&whole[..75], &whole[..110], &whole[..whole.len() - 25]];
        let mut unreadable = vec!["{nope", "", &deep, &reserved, &large, cut];
        unreadable.extend(no_document.iter().map(String::as_str));
        unreadable.extend(cuts);
        // Readable: the owner's own, one that leaves the owner out, one of nobody.
        let readable = [
            grant(&did),
            grant(&format!("did:nostr:{other}")),
            r#"{"@graph":[]}"#.to_string(),
            "{}".to_string(),
            r#"{"a":1}"#.to_string(),
            turtle("acl:mode acl:Control ;"),
            turtle(""),
            // Broken after a rule that is in force.
            format!("{whole}\n<#y> a acl:Author"),
            // Turtle without a rule says that nobody is let in, as `{}` does.
            prefix.to_string(),
            format!("\u{feff}{prefix}"),
            format!("{prefix}\n# acl:Authorization\n<#x> a <./other> ."),
            format!("\u{feff}{}", turtle("acl:mode acl:Control ;")),
            format!(
                "{prefix}\n[] a acl:Authorization ; acl:agent <did:nostr:{other}> ; \
                 acl:accessTo </box/> ; acl:mode acl:Read ."
            ),
        ];
        for (path, protected) in [
            ("/box/.acl", "/box/"),
            ("/.acl", "/"),
            ("/box/a.txt.acl", "/box/a.txt"),
        ] {
            assert_eq!(effective_acl_target(path, AccessMode::Read).0, protected);
            let may = |who: Option<&str>, stored: &str| {
                owner_may_repair(&owner, who, path, protected, stored.as_bytes())
            };
            for &stored in &unreadable {
                let start: String = stored.chars().take(20).collect();
                assert!(may(Some(&owner), stored), "{path} {start}");
                for who in [None, Some(other.as_str()), Some(""), Some(did.as_str())] {
                    assert!(!may(who, stored), "{path} {who:?} {start}");
                }
            }
            for stored in &readable {
                assert!(!may(Some(&owner), stored), "{path} {stored}");
            }
        }
        // Not the own rule of what the request is about.
        assert!(!owner_may_repair(
            &owner,
            Some(&owner),
            "/box/.acl",
            "/box/sub/",
            b"{nope"
        ));
    }

    /// A pod without a rule at its root is its owner's to give one, unless the older
    /// store has one that can be read.
    #[test]
    fn the_owner_starts_over_where_there_is_no_rule() {
        let owner = "a".repeat(64);
        let other = "b".repeat(64);
        let may = |who: Option<&str>, old: Option<&str>, has_pod: bool| {
            owner_may_start_over(&owner, who, old, has_pod)
        };
        let grant = |key: &str| {
            let agent = format!("did:nostr:{key}");
            let doc = build_delegation_acl(&agent, &agent, "/", &[AccessMode::Read]);
            serde_json::to_string(&doc).unwrap()
        };
        let (own, others) = (grant(&owner), grant(&other));
        for old in [None, Some("{nope"), Some(""), Some(&own[..200])] {
            assert!(may(Some(&owner), old, true), "{old:?}");
            assert!(!may(Some(&owner), old, false), "{old:?}");
            for who in [None, Some(other.as_str())] {
                assert!(!may(who, old, true), "{who:?} {old:?}");
            }
        }
        for old in [own.as_str(), others.as_str(), "{}"] {
            assert!(!may(Some(&owner), Some(old), true), "{old}");
        }
    }
}
