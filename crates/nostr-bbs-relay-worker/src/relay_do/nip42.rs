//! NIP-42 AUTH: pure verification + gating logic for the relay Durable Object.
//!
//! PRD-010 G4 promotes NIP-42 AUTH from an *advertised-but-unenforced* handshake
//! to the **universal write gate**:
//!
//!   - every EVENT (write) path requires an authenticated session;
//!   - reads of the public kinds (0, 1, 3, 7, and most of 30000-39999) stay
//!     open to everyone, including unauthenticated sockets;
//!   - reads of the protected set `{4, 13, 14, 1059, 30910-30916}` require AUTH
//!     (encrypted / sealed DMs and moderation events — the "except moderation"
//!     carve-out from the otherwise-open 30000-39999 range).
//!
//! The pre-existing pubkey **allowlist** does not disappear: it moves from being
//! the *authentication* mechanism (a signed event's pubkey happening to be
//! whitelisted) to being the *authorisation* layer applied AFTER a session has
//! authenticated. A member who authenticates but is not on the allowlist is
//! rejected with NIP-42's `restricted:` reason, distinct from `auth-required:`.
//!
//! Every decision here is a PURE function of its inputs (no `Env`, `WebSocket`,
//! or DO storage), mirroring [`super::session::recovered_challenge`], so the
//! whole state machine is unit-testable without a Workers runtime. The DO
//! handlers (`handle_auth`, `handle_event`, `handle_req`, `handle_count`) call
//! these and perform the side effects (session mutation, wire frames, D1).

use super::filter::{self, NostrFilter};
use nostr_bbs_core::event::NostrEvent;

/// Kind number of the NIP-42 AUTH response event (an ephemeral kind-22242).
pub const KIND_AUTH: u64 = 22242;

/// Maximum clock skew, in seconds, permitted between the relay and a client's
/// AUTH event `created_at`. NIP-42 recommends roughly ten minutes; a wider
/// window would enlarge the replay surface for a captured (but still
/// challenge-bound) AUTH event.
pub const AUTH_MAX_SKEW_SECS: u64 = 600;

/// Event kinds whose READS require an authenticated session (PRD-010 G4).
///
/// Public kinds (metadata 0, notes 1, contacts 3, reactions 7, and the bulk of
/// the 30000-39999 addressable range) stay readable by anyone. This protected
/// set is the exception: encrypted DMs (4), seals (13), private DMs (14), gift
/// wraps (1059), and the moderation events (30910-30916) — the "except
/// moderation" carve-out from the open addressable range.
pub const PROTECTED_READ_KINDS: &[u64] = &[
    4, 13, 14, 1059, 30910, 30911, 30912, 30913, 30914, 30915, 30916,
];

/// Whether reads of `kind` require an authenticated session (PRD-010 G4).
pub fn is_protected_read_kind(kind: u64) -> bool {
    PROTECTED_READ_KINDS.contains(&kind)
}

/// The protected kinds that are *correspondence*: readable only by the parties
/// to them, never merely by anyone who has authenticated.
///
/// The distinction matters because the two halves of [`PROTECTED_READ_KINDS`]
/// have different rules. A moderation event (30910-30916) is protected from
/// anonymous readers but is legitimately readable by the membership. A DM is
/// not: authenticating as *someone* does not make you a party to *this*
/// conversation.
pub fn is_correspondence_kind(kind: u64) -> bool {
    matches!(kind, 4 | 13 | 14 | 1059)
}

/// Whether a protected-kind event may be delivered to this viewer.
///
/// This is the **per-event** gate, deliberately duplicating policy the
/// filter-level gates already express, because those gates decide from what a
/// filter *names*: `protected_read_blocked` and `gate_kind_1059_filters` both
/// inspect `filter.kinds`, and a Nostr filter that omits `kinds` matches every
/// kind while naming none. A `REQ ["sub", {}]` therefore sailed past both and
/// `query_events` returned sealed DMs to anyone (deepsec-gate, auth-bypass,
/// HIGH). A per-event decision cannot be dodged by declining to mention the
/// kind, because by then the kind is a property of the event in hand.
///
/// - **Correspondence** (4, 13, 14, 1059): the viewer must be authenticated and
///   be either the author or a `p`-tagged recipient. Mode-independent, matching
///   the existing design note that "DM privacy never depends on `AUTH_MODE`".
///   Admin is **not** an exemption: an operator role is not a party to someone
///   else's conversation.
/// - **Moderation** (30910-30916): the viewer must be authenticated when the
///   relay is in `Nip42` mode, exactly mirroring `protected_read_blocked`, so
///   legacy `Allowlist` deployments keep their current read behaviour.
/// - Everything else is not protected and passes through untouched.
#[cfg(test)]
pub fn protected_read_permitted(
    kind: u64,
    author: &str,
    recipients: &[String],
    session_pubkey: Option<&str>,
    mode: AuthMode,
) -> bool {
    protected_read_permitted_with_keys(kind, author, recipients, session_pubkey, &[], mode)
}

/// [`protected_read_permitted`] with the viewer's registered inbox keys
/// (Phase 2). For kind 1059 ONLY, a recipient that is one of `inbox_keys` counts
/// as the viewer. Empty `inbox_keys` (the feature off) is the original rule.
pub fn protected_read_permitted_with_keys(
    kind: u64,
    author: &str,
    recipients: &[String],
    session_pubkey: Option<&str>,
    inbox_keys: &[String],
    mode: AuthMode,
) -> bool {
    if !is_protected_read_kind(kind) {
        return true;
    }
    if is_correspondence_kind(kind) {
        let Some(viewer) = session_pubkey else {
            return false;
        };
        return viewer.eq_ignore_ascii_case(author)
            || recipients.iter().any(|r| r.eq_ignore_ascii_case(viewer))
            || (kind == 1059
                && recipients
                    .iter()
                    .any(|r| inbox_keys.iter().any(|k| k.eq_ignore_ascii_case(r))));
    }
    // Moderation kinds: authentication is the whole rule, and only in nip42 mode.
    mode != AuthMode::Nip42 || session_pubkey.is_some()
}

/// AUTH enforcement mode — the operator escape hatch (config `AUTH_MODE`),
/// mirroring the repo's other env-driven toggles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthMode {
    /// Legacy behaviour: writes are gated on the pubkey allowlist alone and no
    /// NIP-42 AUTH round-trip is forced. Recoverable via `AUTH_MODE=allowlist`.
    Allowlist,
    /// PRD-010 G4 (the secure default): NIP-42 AUTH is the universal write gate
    /// and the protected-kind read gate; the allowlist becomes authorisation.
    #[default]
    Nip42,
}

/// Parse the `AUTH_MODE` config value (case-insensitive, whitespace-tolerant).
///
/// Anything other than an explicit `allowlist` resolves to the secure default
/// (`nip42`), so a typo or an empty value fails *closed* (enforced), never open.
pub fn parse_auth_mode(raw: Option<&str>) -> AuthMode {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("allowlist") => AuthMode::Allowlist,
        _ => AuthMode::Nip42,
    }
}

/// The outcome of verifying a client's kind-22242 AUTH event.
#[derive(Debug, PartialEq, Eq)]
pub enum AuthVerdict {
    /// AUTH succeeded; carries the now-authenticated pubkey (hex).
    Ok(String),
    /// AUTH failed; carries the NIP-01 `OK` message the client should receive.
    Rejected(&'static str),
}

/// Canonicalise a relay URL for tolerant comparison: trim, lowercase, drop the
/// `ws`/`wss`/`http`/`https` scheme, and strip a single trailing slash. This
/// absorbs the trivial spelling differences between the URL a client echoes in
/// its `["relay", …]` tag and the relay's own configured `RELAY_URL`, without
/// weakening the host/path identity that actually matters for NIP-42 scoping.
pub fn canonical_relay_url(u: &str) -> String {
    let lower = u.trim().to_ascii_lowercase();
    let no_scheme = lower
        .strip_prefix("wss://")
        .or_else(|| lower.strip_prefix("ws://"))
        .or_else(|| lower.strip_prefix("https://"))
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(lower.as_str());
    no_scheme.trim_end_matches('/').to_string()
}

/// Whether two relay URLs name the same relay after canonicalisation.
pub fn relay_urls_match(a: &str, b: &str) -> bool {
    canonical_relay_url(a) == canonical_relay_url(b)
}

/// Verify a client's kind-22242 AUTH event against the session's challenge, the
/// relay's own URL, and the clock.
///
/// Checks, in order: kind is 22242; the event id + Schnorr signature verify
/// strictly; the `challenge` tag equals the value THIS session was issued; the
/// `relay` tag names THIS relay (canonicalised); and `created_at` is within
/// `±max_skew` of `now`.
///
/// An empty `allowed_relay_urls` REJECTS the AUTH with
/// `invalid: relay url unconfigured`: the relay-tag check is never skipped, or
/// a malicious relay could pass our challenge to a victim as its own and relay
/// the victim's signed AUTH back. The caller builds the set with
/// [`allowed_relay_urls`] from the `RELAY_URL` and `RELAY_URL_ALIASES` vars
/// only, never from the host the request arrived at, so a blank `RELAY_URL`
/// (and no aliases) refuses every AUTH.
///
/// Pure over its inputs (the Schnorr verify is itself a pure function of the
/// event), so the full verdict table is unit-testable without a DO.
pub fn evaluate_auth_event(
    event: &NostrEvent,
    expected_challenge: Option<&str>,
    allowed_relay_urls: &[String],
    now: u64,
    max_skew: u64,
) -> AuthVerdict {
    if event.kind != KIND_AUTH {
        return AuthVerdict::Rejected("invalid: expected kind 22242");
    }

    if nostr_bbs_core::verify_event_strict(event).is_err() {
        return AuthVerdict::Rejected("invalid: signature verification failed");
    }

    // Challenge must equal the exact value issued to this session. A missing
    // session challenge (None) can never match, so it rejects.
    let challenge_tag = filter::tag_value(event, "challenge");
    match (challenge_tag.as_deref(), expected_challenge) {
        (Some(c), Some(expected)) if c == expected => {}
        _ => return AuthVerdict::Rejected("invalid: challenge mismatch"),
    }

    // Relay URL must name THIS relay (canonicalised). NIP-42 scopes a client's
    // AUTH to a specific relay so a malicious relay cannot replay it elsewhere.
    // The allowed set is EXPLICIT operator config (RELAY_URL plus optional
    // RELAY_URL_ALIASES), never a value derived from the inbound request: a
    // request-derived identity lets an attacker's Host poison the binding
    // (Phase 4 security review). Empty set => fail closed, reject every AUTH.
    if allowed_relay_urls.is_empty() {
        return AuthVerdict::Rejected("invalid: relay url unconfigured");
    }
    match filter::tag_value(event, "relay") {
        Some(claimed)
            if allowed_relay_urls
                .iter()
                .any(|a| relay_urls_match(&claimed, a)) => {}
        Some(_) => return AuthVerdict::Rejected("invalid: relay url mismatch"),
        None => return AuthVerdict::Rejected("invalid: missing relay tag"),
    }

    // created_at within the permitted skew window (guards a stale/replayed AUTH).
    if now.abs_diff(event.created_at) > max_skew {
        return AuthVerdict::Rejected("invalid: auth event too old");
    }

    AuthVerdict::Ok(event.pubkey.clone())
}

/// The relay's own URLs for the AUTH relay-tag check, from EXPLICIT config only:
/// the `RELAY_URL` var plus an optional comma-separated `RELAY_URL_ALIASES` (for
/// a relay reachable at more than one hostname, e.g. a custom domain and
/// `workers.dev`). Each is canonicalised; blanks are dropped; the result is
/// deduplicated. Never derived from the inbound request. An empty result means
/// unconfigured, and [`evaluate_auth_event`] then fails closed.
pub fn allowed_relay_urls(var: Option<&str>, aliases: Option<&str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |s: &str| {
        let s = s.trim();
        if !s.is_empty() {
            let c = canonical_relay_url(s);
            if !out.iter().any(|e| relay_urls_match(e, &c)) {
                out.push(c);
            }
        }
    };
    if let Some(v) = var {
        push(v);
    }
    if let Some(a) = aliases {
        for part in a.split(',') {
            push(part);
        }
    }
    out
}

/// Whether `AUTH_MODE` is `nip42` but no relay URL is configured, so
/// [`evaluate_auth_event`] fails closed and refuses every AUTH. Its one
/// production caller is [`warn_if_relay_url_unconfigured`], which the AUTH
/// handler runs on every AUTH; nothing reports it at startup or in NIP-11.
pub fn relay_url_unconfigured_in_nip42(mode: AuthMode, allowed: &[String]) -> bool {
    mode == AuthMode::Nip42 && allowed.is_empty()
}

/// Log a console error when [`relay_url_unconfigured_in_nip42`] holds. Call once
/// per AUTH, before [`evaluate_auth_event`].
pub fn warn_if_relay_url_unconfigured(mode: AuthMode, allowed: &[String]) {
    if relay_url_unconfigured_in_nip42(mode, allowed) {
        #[cfg(target_arch = "wasm32")]
        worker::console_error!(
            "nip42: RELAY_URL and RELAY_URL_ALIASES are unset, so every NIP-42 AUTH is REFUSED (no client can authenticate; every write and every protected-kind read is refused). Set RELAY_URL to this relay's wss:// URL (and RELAY_URL_ALIASES for extra hostnames)."
        );
    }
}

/// Whether an EVENT (write) is admitted, given the mode and whether the session
/// completed NIP-42 AUTH.
///
/// In `Nip42` mode every write requires an authenticated session (PRD-010 G4);
/// the allowlist is then applied downstream as authorisation on the
/// authenticated identity. In `Allowlist` mode the legacy behaviour stands (the
/// allowlist alone gates). Returns the NIP-01 `OK` reason on denial.
pub fn write_auth_ok(mode: AuthMode, session_authed: bool) -> Result<(), &'static str> {
    match mode {
        AuthMode::Nip42 if !session_authed => Err("auth-required: NIP-42 AUTH required to publish"),
        _ => Ok(()),
    }
}

/// Whether a REQ / COUNT with these filters must be rejected for lack of AUTH.
///
/// In `Nip42` mode, any filter requesting a protected-read kind requires an
/// authenticated session. kind-1059's mandatory `#p` rewrite is applied
/// separately (and gates 1059 in BOTH modes, via
/// [`super::NostrRelayDO::gate_kind_1059_filters`]) so DM privacy never depends
/// on `AUTH_MODE`; this predicate adds the wider protected set for `Nip42` mode.
/// Returns `true` ⇒ the request must be rejected as auth-required.
pub fn protected_read_blocked(
    filters: &[NostrFilter],
    session_authed: bool,
    mode: AuthMode,
) -> bool {
    if mode != AuthMode::Nip42 || session_authed {
        return false;
    }
    filters.iter().any(|f| {
        f.kinds
            .as_ref()
            .is_some_and(|ks| ks.iter().any(|k| is_protected_read_kind(*k)))
    })
}

/// The NIP-01 `OK` reason when the allowlist could not be read (the write is
/// refused, fail closed): a machine-readable `error:` prefix and wording that
/// tells the member to retry, never that they are not allowed.
pub const LOOKUP_FAILED_REASON: &str =
    "error: the relay is busy and could not check membership; try again";

/// The NIP-01 `OK` reason for an allowlist (authorisation) denial.
///
/// Under NIP-42 semantics a denial AFTER a completed AUTH is `restricted:`
/// (authenticated but not permitted) — distinct from `auth-required:` (must
/// authenticate first). Legacy `Allowlist` mode keeps the historical
/// `blocked:` message so existing clients / probes see no behavioural drift.
pub fn allowlist_denial_reason(mode: AuthMode, session_authed: bool) -> &'static str {
    if mode == AuthMode::Nip42 && session_authed {
        "restricted: pubkey not in allowlist"
    } else {
        "blocked: pubkey not whitelisted"
    }
}

// ---------------------------------------------------------------------------
// Tests (pure logic; the signed-event verdict table also runs as integration
// tests in tests/nip_handlers_tests.rs against real Schnorr signatures).
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// One key, one session identity: the signer's own key in capitals, with
    /// an id and signature made over that spelling, does not log in.
    #[test]
    fn a_login_must_spell_the_key_in_lower_case() {
        let key = nostr_bbs_core::keys::signing_key_from_bytes(&[7; 32]).unwrap();
        let pubkey = hex::encode(key.verifying_key().to_bytes());
        let url = canonical_relay_url("wss://relay.example");
        let login = |pubkey: String| {
            let mut e = NostrEvent {
                id: String::new(),
                pubkey,
                created_at: 100,
                kind: KIND_AUTH,
                tags: vec![
                    vec!["challenge".into(), "c1".into()],
                    vec!["relay".into(), url.clone()],
                ],
                content: String::new(),
                sig: String::new(),
            };
            let id = nostr_bbs_core::event::recompute_event_id(&e);
            e.id = hex::encode(id);
            e.sig = hex::encode(key.sign_raw(&id, &[0; 32]).unwrap().to_bytes());
            evaluate_auth_event(&e, Some("c1"), std::slice::from_ref(&url), 100, 600)
        };
        assert!(!matches!(login(pubkey.clone()), AuthVerdict::Rejected(_)));
        assert!(matches!(
            login(pubkey.to_uppercase()),
            AuthVerdict::Rejected("invalid: signature verification failed")
        ));
    }

    #[test]
    fn empty_allowlist_in_nip42_is_flagged_as_unconfigured() {
        let empty: Vec<String> = Vec::new();
        let set = vec!["wss://relay.example".to_string()];
        assert!(relay_url_unconfigured_in_nip42(AuthMode::Nip42, &empty));
        assert!(!relay_url_unconfigured_in_nip42(AuthMode::Nip42, &set));
        // Legacy allowlist mode never runs the relay-scoping defence, so no warning.
        assert!(!relay_url_unconfigured_in_nip42(
            AuthMode::Allowlist,
            &empty
        ));
    }

    #[test]
    fn allowed_relay_urls_are_explicit_config_only() {
        // Entries are canonicalised (see canonical_relay_url) and deduped.
        assert_eq!(
            allowed_relay_urls(Some("wss://set.example"), None),
            vec![canonical_relay_url("wss://set.example")]
        );
        // Var plus a comma-separated alias list: the var's own host appears once
        // even though the aliases repeat it in a different case/slash form.
        let got = allowed_relay_urls(
            Some("wss://Forum.Example.org/"),
            Some(" wss://relay.acct.workers.dev , wss://forum.example.org "),
        );
        assert_eq!(
            got,
            vec![
                canonical_relay_url("wss://forum.example.org"),
                canonical_relay_url("wss://relay.acct.workers.dev"),
            ]
        );
        // Nothing configured => empty => evaluate_auth_event fails closed.
        for blank in [None, Some(""), Some("  ")] {
            assert!(allowed_relay_urls(blank, None).is_empty());
        }
        assert!(relay_url_unconfigured_in_nip42(
            AuthMode::Nip42,
            &allowed_relay_urls(None, None)
        ));
    }

    #[test]
    fn auth_matches_any_configured_alias_and_rejects_others() {
        let allowed = allowed_relay_urls(
            Some("wss://forum.example.org"),
            Some("wss://relay.acct.workers.dev"),
        );
        for (claimed, ok) in [
            ("wss://relay.acct.workers.dev/", true),
            ("wss://forum.example.org", true),
            ("wss://evil.example", false),
        ] {
            let matched = allowed.iter().any(|a| relay_urls_match(claimed, a));
            assert_eq!(matched, ok, "{claimed}");
        }
    }

    fn filter_kinds(kinds: Option<Vec<u64>>) -> NostrFilter {
        let mut v = serde_json::Map::new();
        if let Some(k) = kinds {
            v.insert("kinds".to_string(), serde_json::json!(k));
        }
        serde_json::from_value(serde_json::Value::Object(v)).expect("filter")
    }

    #[test]
    fn auth_mode_defaults_to_nip42_and_fails_closed() {
        assert_eq!(parse_auth_mode(None), AuthMode::Nip42);
        assert_eq!(parse_auth_mode(Some("")), AuthMode::Nip42);
        assert_eq!(parse_auth_mode(Some("nonsense")), AuthMode::Nip42);
        assert_eq!(parse_auth_mode(Some("nip42")), AuthMode::Nip42);
        assert_eq!(parse_auth_mode(Some("allowlist")), AuthMode::Allowlist);
        assert_eq!(parse_auth_mode(Some("  AllowList ")), AuthMode::Allowlist);
        assert_eq!(AuthMode::default(), AuthMode::Nip42);
    }

    #[test]
    fn canonical_url_absorbs_scheme_case_and_trailing_slash() {
        assert!(relay_urls_match(
            "wss://Relay.Example.com/",
            "relay.example.com"
        ));
        assert!(relay_urls_match(
            "wss://relay.example.com",
            "wss://relay.example.com/"
        ));
        assert!(!relay_urls_match(
            "wss://relay.example.com",
            "wss://evil.example.com"
        ));
    }

    #[test]
    fn write_gate_requires_auth_only_in_nip42_mode() {
        // nip42 mode: unauthenticated write rejected; authenticated allowed.
        assert!(write_auth_ok(AuthMode::Nip42, false).is_err());
        assert_eq!(
            write_auth_ok(AuthMode::Nip42, false).unwrap_err(),
            "auth-required: NIP-42 AUTH required to publish"
        );
        assert!(write_auth_ok(AuthMode::Nip42, true).is_ok());
        // allowlist mode: unauthenticated write passes the AUTH gate (legacy).
        assert!(write_auth_ok(AuthMode::Allowlist, false).is_ok());
        assert!(write_auth_ok(AuthMode::Allowlist, true).is_ok());
    }

    #[test]
    fn protected_read_gate_blocks_unauthed_protected_kinds_in_nip42() {
        let dm = [filter_kinds(Some(vec![4]))];
        let seal = [filter_kinds(Some(vec![13]))];
        let mod_event = [filter_kinds(Some(vec![30910]))];
        let public = [filter_kinds(Some(vec![1, 7]))];

        // Unauthenticated + nip42: protected kinds blocked, public open.
        assert!(protected_read_blocked(&dm, false, AuthMode::Nip42));
        assert!(protected_read_blocked(&seal, false, AuthMode::Nip42));
        assert!(protected_read_blocked(&mod_event, false, AuthMode::Nip42));
        assert!(!protected_read_blocked(&public, false, AuthMode::Nip42));

        // Authenticated: never blocked.
        assert!(!protected_read_blocked(&dm, true, AuthMode::Nip42));

        // Allowlist mode: the wider protected set is not gated here (kind-1059's
        // own gate still applies via gate_kind_1059_filters).
        assert!(!protected_read_blocked(&dm, false, AuthMode::Allowlist));
    }

    #[test]
    fn protected_read_gate_ignores_public_only_moderation_boundaries() {
        // 30909 and 30917 are just outside the moderation carve-out and stay open.
        let just_below = [filter_kinds(Some(vec![30909]))];
        let just_above = [filter_kinds(Some(vec![30917]))];
        assert!(!protected_read_blocked(&just_below, false, AuthMode::Nip42));
        assert!(!protected_read_blocked(&just_above, false, AuthMode::Nip42));
        // A filter with no kinds constraint requests everything but names no
        // protected kind, so it is not blocked (the per-event read gate still
        // withholds protected content downstream).
        let anykind = [filter_kinds(None)];
        assert!(!protected_read_blocked(&anykind, false, AuthMode::Nip42));
    }

    #[test]
    fn a_failed_membership_lookup_is_an_error_not_a_denial() {
        assert!(LOOKUP_FAILED_REASON.starts_with("error: "));
        assert!(!LOOKUP_FAILED_REASON.contains("allowlist"));
        assert!(!LOOKUP_FAILED_REASON.contains("whitelist"));
        assert!(LOOKUP_FAILED_REASON.contains("try again"));
    }

    #[test]
    fn allowlist_denial_uses_restricted_prefix_after_auth() {
        assert_eq!(
            allowlist_denial_reason(AuthMode::Nip42, true),
            "restricted: pubkey not in allowlist"
        );
        // Unauthenticated (shouldn't reach here in nip42 mode, but be explicit)
        // and legacy mode keep the historical message.
        assert_eq!(
            allowlist_denial_reason(AuthMode::Nip42, false),
            "blocked: pubkey not whitelisted"
        );
        assert_eq!(
            allowlist_denial_reason(AuthMode::Allowlist, true),
            "blocked: pubkey not whitelisted"
        );
    }
}

#[cfg(test)]
mod protected_read_permitted_tests {
    //! The auth-bypass deepsec-gate found at HIGH: a `REQ ["sub", {}]` names no
    //! kinds, matches every kind, and so passed both filter-level gates —
    //! `query_events` then returned sealed DMs to an anonymous socket. These
    //! pin the per-event gate that closes it.
    use super::*;

    const VIEWER: &str = "aaaa";
    const AUTHOR: &str = "bbbb";
    const STRANGER: &str = "cccc";

    fn to(pk: &str) -> Vec<String> {
        vec![pk.to_string()]
    }

    /// The bypass itself: an anonymous viewer receives no correspondence,
    /// whatever the filter did or did not say.
    #[test]
    fn an_anonymous_viewer_receives_no_correspondence() {
        for kind in [4u64, 13, 14, 1059] {
            for mode in [AuthMode::Nip42, AuthMode::Allowlist] {
                assert!(
                    !protected_read_permitted(kind, AUTHOR, &to(VIEWER), None, mode),
                    "kind {kind} leaked to an anonymous viewer in {mode:?}"
                );
            }
        }
    }

    /// DM privacy does not depend on AUTH_MODE — the relay's own design note,
    /// now true of the per-event gate as well as the filter gate.
    #[test]
    fn a_stranger_receives_no_correspondence_in_either_mode() {
        for kind in [4u64, 13, 14, 1059] {
            for mode in [AuthMode::Nip42, AuthMode::Allowlist] {
                assert!(
                    !protected_read_permitted(kind, AUTHOR, &to(VIEWER), Some(STRANGER), mode),
                    "kind {kind} leaked to a stranger in {mode:?}"
                );
            }
        }
    }

    #[test]
    fn the_recipient_and_the_author_both_receive_their_correspondence() {
        for kind in [4u64, 13, 14, 1059] {
            assert!(protected_read_permitted(
                kind,
                AUTHOR,
                &to(VIEWER),
                Some(VIEWER),
                AuthMode::Nip42
            ));
            assert!(protected_read_permitted(
                kind,
                AUTHOR,
                &to(VIEWER),
                Some(AUTHOR),
                AuthMode::Nip42
            ));
        }
    }

    /// Pubkeys are hex and hex is case-insensitive; a recipient must not be
    /// locked out of their own mail by casing.
    #[test]
    fn recipient_matching_is_case_insensitive() {
        assert!(protected_read_permitted(
            1059,
            AUTHOR,
            &to("AAAA"),
            Some("aaaa"),
            AuthMode::Nip42
        ));
    }

    /// An operator role is not a party to someone else's conversation.
    /// Admin-ness is deliberately not an input to this function.
    #[test]
    fn a_gift_wrap_with_several_recipients_serves_each_of_them() {
        let many = vec![VIEWER.to_string(), STRANGER.to_string()];
        assert!(protected_read_permitted(
            1059,
            AUTHOR,
            &many,
            Some(STRANGER),
            AuthMode::Nip42
        ));
        assert!(!protected_read_permitted(
            1059,
            AUTHOR,
            &many,
            Some("dddd"),
            AuthMode::Nip42
        ));
    }

    /// Moderation events are protected from anonymous readers but are
    /// legitimately readable by the membership — a different rule from
    /// correspondence, and one that must not change under legacy AUTH_MODE.
    #[test]
    fn moderation_kinds_need_only_authentication_and_only_in_nip42() {
        for kind in 30910u64..=30916 {
            assert!(!protected_read_permitted(
                kind,
                AUTHOR,
                &[],
                None,
                AuthMode::Nip42
            ));
            assert!(protected_read_permitted(
                kind,
                AUTHOR,
                &[],
                Some(STRANGER),
                AuthMode::Nip42
            ));
            // Legacy deployments keep their current read behaviour.
            assert!(protected_read_permitted(
                kind,
                AUTHOR,
                &[],
                None,
                AuthMode::Allowlist
            ));
        }
    }

    /// Everything outside the protected set passes through untouched: this gate
    /// must not quietly become a general read filter.
    #[test]
    fn unprotected_kinds_are_untouched() {
        for kind in [0u64, 1, 7, 42, 30023, 31402, 31403] {
            assert!(protected_read_permitted(
                kind,
                AUTHOR,
                &[],
                None,
                AuthMode::Nip42
            ));
        }
    }

    #[test]
    fn the_correspondence_set_is_exactly_the_dm_kinds() {
        for kind in PROTECTED_READ_KINDS {
            assert_eq!(
                is_correspondence_kind(*kind),
                matches!(kind, 4 | 13 | 14 | 1059),
                "kind {kind} is on the wrong side of the correspondence split"
            );
        }
    }
}
