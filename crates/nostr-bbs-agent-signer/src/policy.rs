//! The written policy, and the one function that judges a draft against it.
//!
//! A policy is an allow list. A kind, zone, thread, tag or relay it does not
//! name is refused, and [`Policy::parse`] refuses a file with a field it does
//! not know, so a misspelt limit is an error rather than a silent default.
//!
//! [`Policy::evaluate`] is pure: it reads the draft, the client's [`Grant`] and
//! the time, and performs no I/O. Rate limits, duplicates and revocation need
//! state and are applied by [`crate::engine::Engine`].

use nostr::RelayUrl;
use serde::{Deserialize, Serialize};

use crate::{show, Error};

/// A public note (NIP-01).
pub const KIND_NOTE: u64 = 1;
/// A reaction (NIP-25).
pub const KIND_REACTION: u64 = 7;
/// A channel message (NIP-28), the forum's post and reply kind.
pub const KIND_CHANNEL_MESSAGE: u64 = 42;
/// Relay sign-in (NIP-42).
pub const KIND_RELAY_AUTH: u64 = 22242;
/// A remote-signing message (NIP-46).
pub const KIND_REMOTE_SIGNING: u64 = 24133;
/// A governance decision. Never signed, whatever the policy says.
pub const KIND_GOVERNANCE_DECISION: u64 = 31403;

/// A request for a decision, on a kanban card among other things.
pub const KIND_DECISION_REQUEST: u64 = 31402;
/// The tags that say which card such a request moves where.
pub const CARD_TAGS: [&str; 3] = ["card_d", "board", "target_col"];
/// Tags a kanban request may have once, and then with a value. Of two, the
/// forum reads one, and the owner may have read the other.
const SINGLE_TAGS: [&str; 9] = [
    "k",
    "a",
    "board",
    "card_d",
    "target_col",
    "card_text",
    "zone",
    "d",
    "e",
];

/// The policy file version this crate reads.
pub const POLICY_VERSION: u32 = 1;

/// Tag names a post or reaction may carry.
const POST_TAGS: [&str; 2] = ["e", "p"];
/// Kinds a `[[zone]]` may name.
const ZONE_KINDS: [u64; 3] = [KIND_NOTE, KIND_REACTION, KIND_CHANNEL_MESSAGE];
const MAX_CHALLENGE_BYTES: usize = 512;
/// Room for one emoji with modifiers, not for a sentence.
const MAX_REACTION_BYTES: usize = 28;
/// Longest client or zone name.
const MAX_NAME_CHARS: usize = 64;

/// Whether an allowed post is signed at once or waits for the owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Approval {
    /// Every post waits for the owner to approve it.
    Manual,
    /// A post the policy allows is signed at once.
    Automatic,
}

/// Size and time bounds on one event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Longest content, in bytes.
    pub max_content_bytes: usize,
    /// Most tags on one event.
    pub max_tags: usize,
    /// Most `p` tags (people notified) on one event.
    pub max_mentions: usize,
    /// Longest single tag value, in bytes.
    pub max_tag_value_bytes: usize,
    /// Most values in one tag, its name included.
    pub max_tag_values: usize,
    /// How far in the past `created_at` may lie, in seconds.
    pub past_secs: u64,
    /// How far in the future `created_at` may lie, in seconds.
    pub future_secs: u64,
    /// How long an identical draft counts as the same post, in seconds.
    pub duplicate_window_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_content_bytes: 4_000,
            max_tags: 8,
            max_mentions: 2,
            max_tag_value_bytes: 256,
            max_tag_values: 16,
            past_secs: 300,
            future_secs: 60,
            duplicate_window_secs: 86_400,
        }
    }
}

/// How many events may be signed, over all clients together.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Rate {
    /// Posts in any 60 seconds.
    pub per_minute: usize,
    /// Posts in any hour.
    pub per_hour: usize,
    /// Posts in any 24 hours.
    pub per_day: usize,
    /// Relay sign-ins in any hour, counted apart from posts.
    pub auth_per_hour: usize,
}

impl Default for Rate {
    fn default() -> Self {
        Self {
            per_minute: 3,
            per_hour: 20,
            per_day: 60,
            auth_per_hour: 60,
        }
    }
}

/// One place the agent may post.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Zone {
    /// The operator's name for it, used in grants and in the log.
    pub name: String,
    /// The kind-40 channel (section) id.
    pub channel: String,
    /// Kinds allowed here: any of 1, 7 and 42.
    #[serde(default = "default_zone_kinds")]
    pub kinds: Vec<u64>,
    /// If not empty, only replies to these events are allowed.
    #[serde(default)]
    pub threads: Vec<String>,
    /// Whether a post must be a reply. When false the agent may open topics.
    #[serde(default = "default_true")]
    pub replies_only: bool,
}

fn default_zone_kinds() -> Vec<u64> {
    vec![KIND_CHANNEL_MESSAGE]
}

fn default_true() -> bool {
    true
}

fn default_approval() -> Approval {
    Approval::Manual
}

fn default_approval_timeout() -> u64 {
    86_400
}

fn default_approval_valid() -> u64 {
    900
}

/// The whole written policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// File version; must be [`POLICY_VERSION`].
    pub version: u32,
    /// The agent's public key. The signer refuses to start with another key.
    pub agent_pubkey: String,
    /// Relays that carry the signing requests.
    pub transport_relays: Vec<String>,
    /// Relays the agent may sign in to (kind 22242). Empty means none.
    #[serde(default)]
    pub auth_relays: Vec<String>,
    /// Whether posts wait for the owner. Manual unless written otherwise.
    #[serde(default = "default_approval")]
    pub approval: Approval,
    /// How long a queued request waits before it lapses, in seconds.
    #[serde(default = "default_approval_timeout")]
    pub approval_timeout_secs: u64,
    /// How long the owner's approval stays good if the signer cannot act on it
    /// at once, in seconds.
    #[serde(default = "default_approval_valid")]
    pub approval_valid_secs: u64,
    /// Ask for the key file's passphrase at each approval, and honour no
    /// approval made without it.
    #[serde(default)]
    pub approve_with_passphrase: bool,
    /// Allow invisible and text-direction characters in content. The approval
    /// screen writes each one out. Control characters stay refused.
    #[serde(default)]
    pub allow_hidden_characters: bool,
    /// Refuse a kanban request (kind 31402) that leaves open what it asks, as
    /// [`unclear_tags`] finds it. Without this the approval screen warns.
    #[serde(default)]
    pub refuse_unclear_requests: bool,
    /// Any further kinds. Each always waits for the owner, and a client may
    /// ask for one only if its own grant names it.
    #[serde(default)]
    pub extra_kinds: Vec<u64>,
    /// Size and time bounds.
    #[serde(default)]
    pub limits: Limits,
    /// Rate limits.
    #[serde(default)]
    pub rate: Rate,
    /// Where the agent may post.
    #[serde(default, rename = "zone")]
    pub zones: Vec<Zone>,
}

/// An event as a client asks for it, before the signer adds the public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Draft {
    /// Event kind.
    pub kind: u64,
    /// Requested time, Unix seconds.
    pub created_at: u64,
    /// Tags.
    pub tags: Vec<Vec<String>>,
    /// Content.
    pub content: String,
}

/// What one client may ask for, within the policy. `None` means everything
/// the policy's zones allow; it never includes [`Policy::extra_kinds`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    /// Zone names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zones: Option<Vec<String>>,
    /// Event kinds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kinds: Option<Vec<u64>>,
}

/// Which rule allowed a draft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Permit {
    /// A post or reaction in the named zone.
    Post {
        /// The zone's name.
        zone: String,
        /// Whether it waits for the owner.
        needs_approval: bool,
    },
    /// A sign-in to an allowed relay. Never queued.
    RelayAuth,
    /// A kind from [`Policy::extra_kinds`]. Always queued.
    Extra,
}

impl Permit {
    /// Whether the owner must approve before the signer signs.
    pub fn needs_approval(&self) -> bool {
        match self {
            Self::Post { needs_approval, .. } => *needs_approval,
            Self::RelayAuth => false,
            Self::Extra => true,
        }
    }
}

/// Why a request was refused. The code is stable; the text is for people.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// Stable token, written to the log and sent to the client.
    pub code: &'static str,
    /// One sentence of explanation. Never holds content or key material.
    pub detail: String,
}

impl Refusal {
    pub(crate) fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

/// What leaves open which card a kanban request moves where: names of tags.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Unclear {
    /// Given more than once.
    pub repeated: Vec<&'static str>,
    /// Given without a value that can be seen, or, for one of [`CARD_TAGS`],
    /// not given.
    pub without_value: Vec<&'static str>,
}

/// What is unclear in a kanban request, or `None` if `draft` is not one. Any
/// event of kind 31402 with a `k` tag or one of [`CARD_TAGS`] counts.
///
/// ```
/// use nostr_bbs_agent_signer::policy::{unclear_tags, Draft};
/// let tag = |name: &str, value: &str| vec![name.to_owned(), value.to_owned()];
/// let draft = Draft {
///     kind: 31402,
///     created_at: 0,
///     tags: vec![
///         tag("board", "b"),
///         tag("card_d", ""),
///         tag("target_col", "review"),
///         tag("target_col", "done"),
///     ],
///     content: String::new(),
/// };
/// let unclear = unclear_tags(&draft).expect("a kanban request");
/// assert_eq!(unclear.repeated, ["target_col"]);
/// assert_eq!(unclear.without_value, ["card_d"]);
/// ```
pub fn unclear_tags(draft: &Draft) -> Option<Unclear> {
    let values = |name: &str| {
        let named = draft
            .tags
            .iter()
            .filter(|t| t.first().is_some_and(|n| n == name));
        named.map(|t| t.get(1)).collect::<Vec<_>>()
    };
    let about_a_card = std::iter::once("k")
        .chain(CARD_TAGS)
        .any(|name| !values(name).is_empty());
    if draft.kind != KIND_DECISION_REQUEST || !about_a_card {
        return None;
    }
    let mut unclear = Unclear::default();
    for name in SINGLE_TAGS {
        let values = values(name);
        if values.len() > 1 {
            unclear.repeated.push(name);
        }
        let blank = values.iter().any(|v| v.is_none_or(|v| show::is_blank(v)));
        if blank || (values.is_empty() && CARD_TAGS.contains(&name)) {
            unclear.without_value.push(name);
        }
    }
    Some(unclear)
}

/// Whether `s` is a 32-byte value in canonical lower-case hex.
///
/// ```
/// use nostr_bbs_agent_signer::policy::is_hex32;
/// assert!(is_hex32(&"0a".repeat(32)));
/// assert!(!is_hex32(&"0A".repeat(32)));
/// assert!(!is_hex32("0a"));
/// ```
pub fn is_hex32(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Policy {
    /// Read and check a policy file's text.
    ///
    /// # Errors
    ///
    /// Any unknown field, wrong version, non-canonical id, unusable relay URL,
    /// zero limit, or kind that may never be signed.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let policy: Self =
            toml::from_str(text).map_err(|e| Error::Invalid(format!("policy: {e}")))?;
        policy.check()?;
        Ok(policy)
    }

    fn check(&self) -> Result<(), Error> {
        let bad = |why: String| Err(Error::Invalid(format!("policy: {why}")));
        if self.version != POLICY_VERSION {
            return bad(format!("version must be {POLICY_VERSION}"));
        }
        if !is_hex32(&self.agent_pubkey) {
            return bad("agent_pubkey must be 64 lower-case hex characters".into());
        }
        if self.transport_relays.is_empty() {
            return bad("transport_relays names no relay".into());
        }
        for url in self.transport_relays.iter().chain(&self.auth_relays) {
            check_relay_url(url)?;
        }
        let l = &self.limits;
        let r = &self.rate;
        let bounded = [
            ("max_content_bytes", l.max_content_bytes as u64, 65_536),
            ("max_tags", l.max_tags as u64, 100),
            ("max_mentions", l.max_mentions as u64, 100),
            ("max_tag_value_bytes", l.max_tag_value_bytes as u64, 1_024),
            ("max_tag_values", l.max_tag_values as u64, 100),
            ("past_secs", l.past_secs, 3_600),
            ("future_secs", l.future_secs, 900),
            ("duplicate_window_secs", l.duplicate_window_secs, 2_592_000),
            ("per_minute", r.per_minute as u64, 1_000),
            ("per_hour", r.per_hour as u64, 10_000),
            ("per_day", r.per_day as u64, 100_000),
            ("auth_per_hour", r.auth_per_hour as u64, 10_000),
            ("approval_timeout_secs", self.approval_timeout_secs, 604_800),
            ("approval_valid_secs", self.approval_valid_secs, 3_600),
        ];
        for (name, value, max) in bounded {
            if value == 0 || value > max {
                return bad(format!("{name} must be from 1 to {max}"));
            }
        }
        for kind in &self.extra_kinds {
            if *kind > u64::from(u16::MAX) {
                return bad(format!("extra kind {kind} is not a Nostr kind"));
            }
            if [KIND_GOVERNANCE_DECISION, KIND_REMOTE_SIGNING].contains(kind) {
                return bad(format!("kind {kind} may never be signed"));
            }
            if ZONE_KINDS.contains(kind) || *kind == KIND_RELAY_AUTH {
                return bad(format!(
                    "kind {kind} belongs in a [[zone]] or auth_relays, not in extra_kinds"
                ));
            }
        }
        for (i, zone) in self.zones.iter().enumerate() {
            let name = &zone.name;
            if !is_plain_name(name) {
                return bad(format!("zone {} has no usable name", i + 1));
            }
            if !is_hex32(&zone.channel) || !zone.threads.iter().all(|t| is_hex32(t)) {
                return bad(format!(
                    "zone {name}: ids must be 64 lower-case hex characters"
                ));
            }
            if zone.kinds.is_empty() || !zone.kinds.iter().all(|k| ZONE_KINDS.contains(k)) {
                return bad(format!("zone {name}: kinds may only be 1, 7 and 42"));
            }
            // A reaction names an event, not a channel, so the signer can only
            // place it by a listed thread.
            if zone.kinds.contains(&KIND_REACTION) && zone.threads.is_empty() {
                return bad(format!("zone {name}: reactions need a threads list"));
            }
            if self.zones[..i]
                .iter()
                .any(|z| z.name == zone.name || z.channel == zone.channel)
            {
                return bad(format!("zone {name}: name or channel is used twice"));
            }
        }
        Ok(())
    }

    /// Judge one draft. `Ok` says which rule allowed it.
    ///
    /// # Errors
    ///
    /// The first rule the draft breaks.
    pub fn evaluate(&self, draft: &Draft, grant: &Grant, now: u64) -> Result<Permit, Refusal> {
        let kind = draft.kind;
        // These two hold even if a policy value were built without `parse`.
        if [KIND_GOVERNANCE_DECISION, KIND_REMOTE_SIGNING].contains(&kind) {
            return Err(Refusal::new(
                "kind_not_allowed",
                format!("kind {kind} is never signed"),
            ));
        }
        let extra = self.extra_kinds.contains(&kind);
        if !extra && !ZONE_KINDS.contains(&kind) && kind != KIND_RELAY_AUTH {
            return Err(Refusal::new(
                "kind_not_allowed",
                format!("the policy does not name kind {kind}"),
            ));
        }
        let granted = match &grant.kinds {
            Some(kinds) => kinds.contains(&kind),
            None => !extra,
        };
        if !granted {
            return Err(Refusal::new(
                "client_kind_not_granted",
                format!("this client may not ask for kind {kind}"),
            ));
        }
        let oldest = now.saturating_sub(self.limits.past_secs);
        let newest = now.saturating_add(self.limits.future_secs);
        if !(oldest..=newest).contains(&draft.created_at) {
            return Err(Refusal::new(
                "created_at_out_of_range",
                "created_at is too far from the signer's clock",
            ));
        }
        self.check_tag_sizes(draft)?;
        if kind == KIND_RELAY_AUTH {
            return self.evaluate_auth(draft);
        }
        self.check_content(draft, extra)?;
        if extra {
            let clear = unclear_tags(draft).is_none_or(|u| u == Unclear::default());
            if self.refuse_unclear_requests && !clear {
                return Err(Refusal::new(
                    "unclear_request",
                    "a tag of this kanban request is missing, repeated or has no value",
                ));
            }
            return Ok(Permit::Extra);
        }
        self.evaluate_post(draft, grant)
    }

    fn check_tag_sizes(&self, draft: &Draft) -> Result<(), Refusal> {
        let limits = &self.limits;
        if draft.tags.len() > limits.max_tags {
            return Err(Refusal::new(
                "too_many_tags",
                format!("more than {} tags", limits.max_tags),
            ));
        }
        for tag in &draft.tags {
            if tag.is_empty() {
                return Err(Refusal::new("bad_tags", "a tag is empty"));
            }
            if tag.len() > limits.max_tag_values {
                return Err(Refusal::new(
                    "too_many_tag_values",
                    format!("a tag holds more than {} values", limits.max_tag_values),
                ));
            }
            for value in tag {
                if value.len() > limits.max_tag_value_bytes && draft.kind != KIND_RELAY_AUTH {
                    return Err(Refusal::new(
                        "tag_too_long",
                        format!("a tag value is over {} bytes", limits.max_tag_value_bytes),
                    ));
                }
                if show::hides_something(value) {
                    return Err(Refusal::new("bad_tags", "a tag holds unseen characters"));
                }
            }
        }
        let mentions = draft.tags.iter().filter(|t| t[0] == "p").count();
        if mentions > limits.max_mentions {
            return Err(Refusal::new(
                "too_many_mentions",
                format!("more than {} people tagged", limits.max_mentions),
            ));
        }
        Ok(())
    }

    fn check_content(&self, draft: &Draft, extra: bool) -> Result<(), Refusal> {
        let content = &draft.content;
        let max = if draft.kind == KIND_REACTION {
            MAX_REACTION_BYTES
        } else {
            self.limits.max_content_bytes
        };
        if content.len() > max {
            return Err(Refusal::new(
                "content_too_long",
                format!("content is over {max} bytes"),
            ));
        }
        let may_be_empty = content.is_empty() && (draft.kind == KIND_REACTION || extra);
        if show::is_blank(content) && !may_be_empty {
            return Err(Refusal::new("content_empty", "content shows nothing"));
        }
        // Control characters can hide text from whoever approves the post, and
        // serialisers disagree on how to escape them, which changes the id.
        if content
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
        {
            return Err(Refusal::new(
                "content_control_characters",
                "content holds a control character other than line feed or tab",
            ));
        }
        if !self.allow_hidden_characters && show::hides_without_control(content) {
            return Err(Refusal::new(
                "content_hidden_characters",
                "content holds invisible or text-direction characters",
            ));
        }
        let lower = content.to_ascii_lowercase();
        if lower.contains("nsec1") || lower.contains("ncryptsec1") {
            return Err(Refusal::new(
                "content_looks_secret",
                "content holds what looks like a private key",
            ));
        }
        Ok(())
    }

    fn evaluate_auth(&self, draft: &Draft) -> Result<Permit, Refusal> {
        let value = |name: &str| {
            draft
                .tags
                .iter()
                .find(|t| t.len() == 2 && t[0] == name)
                .map(|t| t[1].as_str())
        };
        let (Some(relay), Some(challenge)) = (value("relay"), value("challenge")) else {
            return Err(Refusal::new(
                "bad_tags",
                "a relay sign-in needs one relay and one challenge tag",
            ));
        };
        if draft.tags.len() != 2
            || challenge.is_empty()
            || challenge.len() > MAX_CHALLENGE_BYTES
            || !draft.content.is_empty()
        {
            return Err(Refusal::new(
                "bad_tags",
                "a relay sign-in holds only its relay and challenge",
            ));
        }
        let asked = RelayUrl::parse(relay).ok();
        let named = asked.is_some_and(|asked| {
            self.auth_relays
                .iter()
                .filter_map(|url| RelayUrl::parse(url).ok())
                .any(|url| {
                    url.as_str_without_trailing_slash() == asked.as_str_without_trailing_slash()
                })
        });
        if named {
            Ok(Permit::RelayAuth)
        } else {
            Err(Refusal::new(
                "relay_not_allowed",
                "the policy does not name this relay in auth_relays",
            ))
        }
    }

    fn evaluate_post(&self, draft: &Draft, grant: &Grant) -> Result<Permit, Refusal> {
        for tag in &draft.tags {
            if !POST_TAGS.contains(&tag[0].as_str()) {
                return Err(Refusal::new(
                    "tag_not_allowed",
                    "a post may carry only e and p tags",
                ));
            }
            if !tag.get(1).is_some_and(|id| is_hex32(id)) {
                return Err(Refusal::new(
                    "bad_tags",
                    "e and p tags need 64 lower-case hex characters",
                ));
            }
            // A relay hint, a petname or anything after the marker is text the
            // reader of a post may be shown and the owner might not notice.
            let bare = match tag.as_slice() {
                [_, _] => true,
                [name, _, hint, _] => name == "e" && hint.is_empty(),
                _ => false,
            };
            if !bare {
                return Err(Refusal::new(
                    "tag_extra_text",
                    "e and p tags may hold an id and a marker, and no other text",
                ));
            }
        }
        let place = Place::read(draft)?;
        let zone = self
            .zones
            .iter()
            .find(|z| place.is_in(z, draft.kind))
            .ok_or_else(|| {
                Refusal::new("zone_not_allowed", "the policy does not name this place")
            })?;
        if !zone.kinds.contains(&draft.kind) {
            return Err(Refusal::new(
                "zone_kind_not_allowed",
                format!("zone {} does not allow kind {}", zone.name, draft.kind),
            ));
        }
        if grant
            .zones
            .as_ref()
            .is_some_and(|z| !z.contains(&zone.name))
        {
            return Err(Refusal::new(
                "client_zone_not_granted",
                format!("this client may not post in zone {}", zone.name),
            ));
        }
        if draft.kind != KIND_REACTION {
            // The section itself is a place, not a post to answer.
            let target = place
                .reply
                .or(place.root)
                .filter(|target| *target != zone.channel);
            match target {
                None if zone.replies_only || !zone.threads.is_empty() => {
                    return Err(Refusal::new(
                        "not_a_reply",
                        format!("zone {} allows replies only", zone.name),
                    ));
                }
                Some(target)
                    if !zone.threads.is_empty()
                        && !zone
                            .threads
                            .iter()
                            .any(|t| t == target || place.root == Some(t.as_str())) =>
                {
                    return Err(Refusal::new(
                        "thread_not_allowed",
                        format!("zone {} does not name this thread", zone.name),
                    ));
                }
                _ => {}
            }
        }
        Ok(Permit::Post {
            zone: zone.name.clone(),
            needs_approval: self.approval == Approval::Manual,
        })
    }
}

/// Where a post goes, read from its `e` tags.
#[derive(Clone, Copy)]
struct Place<'a> {
    root: Option<&'a str>,
    reply: Option<&'a str>,
}

impl<'a> Place<'a> {
    /// The relay files a post under its first `e` tag whatever the marker, so
    /// anything but one root followed by at most one reply is refused.
    fn read(draft: &'a Draft) -> Result<Self, Refusal> {
        let refs: Vec<(&str, Option<&str>)> = draft
            .tags
            .iter()
            .filter(|t| t[0] == "e")
            .map(|t| (t[1].as_str(), t.get(3).map(String::as_str)))
            .collect();
        let (root, reply) = match (draft.kind, refs.as_slice()) {
            (_, []) => (None, None),
            (KIND_REACTION, [(id, _)]) => (Some(*id), None),
            (KIND_REACTION, _) => return Err(Self::bad()),
            (_, [(root, Some("root"))]) => (Some(*root), None),
            (_, [(root, Some("root")), (reply, Some("reply"))]) => (Some(*root), Some(*reply)),
            _ => return Err(Self::bad()),
        };
        Ok(Self { root, reply })
    }

    fn bad() -> Refusal {
        Refusal::new(
            "bad_tags",
            "e tags must be one root, then at most one reply; a reaction has one",
        )
    }

    fn is_in(self, zone: &Zone, kind: u64) -> bool {
        let Some(root) = self.root else { return false };
        let listed = zone.threads.iter().any(|t| t == root);
        match kind {
            KIND_CHANNEL_MESSAGE => root == zone.channel,
            KIND_REACTION => listed && zone.kinds.contains(&KIND_REACTION),
            _ => root == zone.channel || listed,
        }
    }
}

/// Whether `name` can be shown and typed: some visible text, nothing hidden.
pub(crate) fn is_plain_name(name: &str) -> bool {
    !show::is_blank(name) && !show::hides_something(name) && name.chars().count() <= MAX_NAME_CHARS
}

fn check_relay_url(url: &str) -> Result<(), Error> {
    let bad = |why: &str| Error::Invalid(format!("policy: relay {url}: {why}"));
    RelayUrl::parse(url).map_err(|_| bad("not a ws:// or wss:// address"))?;
    let parsed = nostr::Url::parse(url).map_err(|_| bad("not an address"))?;
    let host = parsed.host_str().unwrap_or_default();
    if parsed.scheme() == "ws" && !["127.0.0.1", "[::1]", "localhost"].contains(&host) {
        return Err(bad(
            "plain ws:// is allowed only on this machine; use wss://",
        ));
    }
    Ok(())
}
