//! Which clients may ask, and what each may ask for.
//!
//! The list is one JSON file in the state directory, replaced whole under a
//! lock. The running signer reads it again for every request, so revoking a
//! client takes effect at its next request without a restart. Connection
//! secrets are stored only as SHA-256 digests of 32 random bytes.

use std::path::Path;

use nostr::nips::nip46::NostrConnectURI;
use nostr::PublicKey;
use nostr::RelayUrl;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::files::{self, Lock};
use crate::policy::{is_hex32, is_plain_name, Grant, Policy, KIND_RELAY_AUTH};
use crate::{approvals, Error};

pub(crate) const CLIENTS_FILE: &str = "clients.json";
const CLIENTS_LOCK: &str = "clients.lock";
/// How long a connection address works if nobody uses it.
pub const SECRET_VALID_SECS: u64 = 3_600;

/// One authorised client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    /// The operator's name for it.
    pub name: String,
    /// The client's own public key, lower-case hex.
    pub pubkey: String,
    /// What it may ask for, within the policy.
    #[serde(default)]
    pub grant: Grant,
    /// When it was added, Unix seconds.
    pub added_at: u64,
    /// After this time it is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// Digest of the connection secret, until it is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_sha256: Option<String>,
    /// When it connected. Until then it can only `connect`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connected_at: Option<u64>,
    /// When it was revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u64>,
}

impl Client {
    /// Whether `digest` is this client's unused connection secret, in time.
    pub(crate) fn accepts_secret(&self, digest: &str, now: u64) -> bool {
        self.revoked_at.is_none()
            && self.secret_sha256.as_deref() == Some(digest)
            && now.saturating_sub(self.added_at) < SECRET_VALID_SECS
    }

    /// One word for listings.
    pub fn state(&self, now: u64) -> &'static str {
        if self.revoked_at.is_some() {
            "revoked"
        } else if self.expires_at.is_some_and(|t| now >= t) {
            "expired"
        } else if self.connected_at.is_some() {
            "connected"
        } else {
            "waiting"
        }
    }
}

/// A client to authorise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewClient {
    /// The operator's name for it: visible characters, no spaces.
    pub name: String,
    /// The client's own public key, lower-case hex.
    pub pubkey: String,
    /// What it may ask for, within the policy.
    pub grant: Grant,
    /// After this time it is refused.
    pub expires_at: Option<u64>,
}

/// Load the list. A missing file is an empty list.
///
/// # Errors
///
/// If the file is unreadable, open to others, or malformed.
pub fn load(state_dir: &Path) -> Result<Vec<Client>, Error> {
    let path = state_dir.join(CLIENTS_FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }
    serde_json::from_str(&files::read_private(&path)?)
        .map_err(|e| Error::Invalid(format!("{}: {e}", path.display())))
}

/// Change the list under its lock. Nothing is written if `change` fails.
///
/// # Errors
///
/// Those of `change`, or of reading and writing the file.
pub fn update<T>(
    state_dir: &Path,
    change: impl FnOnce(&mut Vec<Client>) -> Result<T, Error>,
) -> Result<T, Error> {
    let _lock = Lock::wait(&state_dir.join(CLIENTS_LOCK))?;
    let mut clients = load(state_dir)?;
    let out = change(&mut clients)?;
    let text = serde_json::to_string_pretty(&clients)
        .map_err(|e| Error::Invalid(format!("clients: {e}")))?;
    files::replace_private(&state_dir.join(CLIENTS_FILE), &text)?;
    Ok(out)
}

/// The digest under which a connection secret is stored.
pub fn secret_digest(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

/// Authorise a client. Returns its `bunker://` address, whose secret works
/// once, within [`SECRET_VALID_SECS`], and is not stored.
///
/// Adding a revoked client's key again replaces the revoked entry. It revives
/// nothing the client asked for before.
///
/// # Errors
///
/// If the name or key is unusable or taken, the key is the agent's own, or the
/// grant names something the policy does not.
pub fn add(
    state_dir: &Path,
    policy: &Policy,
    transport_pubkey: &str,
    new: NewClient,
    now: u64,
) -> Result<String, Error> {
    let NewClient {
        name,
        pubkey,
        grant,
        expires_at,
    } = new;
    let bad = |why: String| Err(Error::Invalid(why));
    if !is_plain_name(&name) || name.chars().any(char::is_whitespace) {
        return bad("a client name needs visible characters and no spaces".into());
    }
    if !is_hex32(&pubkey) || PublicKey::from_hex(&pubkey).is_err() {
        return bad("the client key must be 64 lower-case hex characters".into());
    }
    if pubkey == policy.agent_pubkey || pubkey == transport_pubkey {
        return bad("a client needs its own key, not the agent's or the signer's".into());
    }
    for zone in grant.zones.iter().flatten() {
        if !policy.zones.iter().any(|z| z.name == *zone) {
            return bad(format!("the policy has no zone named {zone}"));
        }
    }
    for kind in grant.kinds.iter().flatten() {
        let named = policy.extra_kinds.contains(kind)
            || (*kind == KIND_RELAY_AUTH && !policy.auth_relays.is_empty())
            || policy.zones.iter().any(|z| z.kinds.contains(kind));
        if !named {
            return bad(format!("the policy does not allow kind {kind}"));
        }
    }

    let mut random = [0u8; 32];
    getrandom::getrandom(&mut random).map_err(|e| Error::Key(format!("randomness: {e}")))?;
    let secret = hex::encode(random);
    let uri = NostrConnectURI::Bunker {
        remote_signer_public_key: PublicKey::from_hex(transport_pubkey)
            .map_err(|_| Error::Key("the transport key is unusable".into()))?,
        relays: policy
            .transport_relays
            .iter()
            .filter_map(|r| RelayUrl::parse(r).ok())
            .collect(),
        secret: Some(secret.clone()),
    };
    approvals::forget_client(state_dir, &pubkey)?;
    update(state_dir, |clients| {
        clients.retain(|c| !(c.revoked_at.is_some() && (c.pubkey == pubkey || c.name == name)));
        if clients.iter().any(|c| c.pubkey == pubkey || c.name == name) {
            return Err(Error::Invalid(
                "that name or key is already authorised; revoke it first".into(),
            ));
        }
        clients.push(Client {
            name,
            pubkey,
            grant,
            added_at: now,
            expires_at,
            secret_sha256: Some(secret_digest(&secret)),
            connected_at: None,
            revoked_at: None,
        });
        Ok(())
    })?;
    Ok(uri.to_string())
}

/// Revoke a client by name, and drop its waiting requests.
///
/// # Errors
///
/// If there is no such client, it is revoked already, or its requests cannot
/// be removed. It is revoked first, so it stays revoked in the last case.
pub fn revoke(state_dir: &Path, name: &str, now: u64) -> Result<(), Error> {
    let pubkey = update(state_dir, |clients| {
        let client = clients
            .iter_mut()
            .find(|c| c.name == name && c.revoked_at.is_none())
            .ok_or_else(|| Error::Invalid(format!("no active client is named {name}")))?;
        client.revoked_at = Some(now);
        client.secret_sha256 = None;
        Ok(client.pubkey.clone())
    })?;
    approvals::forget_client(state_dir, &pubkey)
}
