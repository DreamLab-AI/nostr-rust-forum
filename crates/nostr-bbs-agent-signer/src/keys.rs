//! The agent's key at rest and in memory.
//!
//! On disk both keys are NIP-49 `ncryptsec` strings under the operator's
//! passphrase: scrypt and XChaCha20-Poly1305, implemented by the `nostr`
//! crate. In memory [`AgentKeys`] offers a signature over an event and nothing
//! else: there is no method that returns the agent's secret.
//!
//! The *transport* key is a second key, made by the signer, that addresses and
//! encrypts NIP-46 messages. NIP-46 lets it differ from the user's key, and
//! keeping them apart means the agent's own key never decrypts anything a
//! stranger sent.

use std::path::Path;
use std::sync::Arc;

use k256::schnorr::SigningKey;
use nostr::nips::nip49::{EncryptedSecretKey, KeySecurity};
use nostr::SecretKey;
use nostr::{FromBech32, ToBech32};
use nostr_bbs_core::keys::signing_key_from_bytes;
use nostr_bbs_core::{sign_event, verify_event_strict, NostrEvent, UnsignedEvent};
use zeroize::Zeroizing;

use crate::files;
use crate::Error;

/// The agent's key file inside the state directory.
pub const AGENT_KEY_FILE: &str = "agent.ncryptsec";
/// The transport key file inside the state directory.
pub const TRANSPORT_KEY_FILE: &str = "transport.ncryptsec";
/// The transport public key, readable without the passphrase.
pub const TRANSPORT_PUBKEY_FILE: &str = "transport.pub";
/// The scrypt cost written by default: 2^18, about 256 MiB for each unlock.
pub const DEFAULT_LOG_N: u8 = 18;
/// Shortest passphrase accepted.
pub const MIN_PASSPHRASE_CHARS: usize = 15;
const MIN_DIFFERENT_CHARS: usize = 6;
/// Long enough, and among the first anyone tries. Compared without case,
/// spaces or punctuation.
const WELL_KNOWN: [&str; 14] = [
    "passwordpassword",
    "passwordpassword1",
    "passwordpassword123",
    "password12345678",
    "password123456789",
    "password1234567890",
    "mypasswordispassword",
    "thisismypassword",
    "thisisapassword",
    "correcthorsebatterystaple",
    "qwertyuiopasdfgh",
    "qwertyuiopasdfghjkl",
    "qwertyuiopasdfghjklzxcvbnm",
    "abcdefghijklmnopqrstuvwxyz",
];

/// The agent's signing key and the signer's transport key, unlocked.
///
/// `Debug` prints public keys only. The type is neither `Clone` nor
/// serialisable, and both secrets are wiped on drop.
pub struct AgentKeys {
    signing: SigningKey,
    agent_pubkey: String,
    transport: Arc<TransportKey>,
}

impl std::fmt::Debug for AgentKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentKeys")
            .field("agent_pubkey", &self.agent_pubkey)
            .field("transport", &self.transport)
            .finish()
    }
}

/// A key that signs and encrypts NIP-46 messages: the signer's transport key,
/// or a client's own key.
pub struct TransportKey {
    secret: Zeroizing<[u8; 32]>,
    signing: SigningKey,
    pubkey: String,
}

impl std::fmt::Debug for TransportKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransportKey")
            .field("pubkey", &self.pubkey)
            .finish()
    }
}

impl TransportKey {
    /// Make a new key from the operating system's randomness.
    ///
    /// # Errors
    ///
    /// If the operating system gives none.
    pub fn generate() -> Result<Self, Error> {
        let pair = nostr_bbs_core::generate_keypair().map_err(|e| Error::Key(e.to_string()))?;
        Self::from_secret(Zeroizing::new(*pair.secret.as_bytes()))
    }

    fn from_secret(secret: Zeroizing<[u8; 32]>) -> Result<Self, Error> {
        let signing = signing_key_from_bytes(&secret)
            .map_err(|_| Error::Key("not a valid secret key".into()))?;
        let pubkey = hex::encode(signing.verifying_key().to_bytes());
        Ok(Self {
            secret,
            signing,
            pubkey,
        })
    }

    /// Load a client's key: 64 hex characters in a file only its user can read.
    ///
    /// # Errors
    ///
    /// Names the file, never its contents.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let text = files::read_private(path)?;
        let mut secret = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(text.trim(), secret.as_mut_slice())
            .map_err(|_| Error::Key(format!("{} is not a key file", path.display())))?;
        Self::from_secret(secret)
    }

    /// Write this key to a new file with mode 0600. Never overwrites.
    ///
    /// # Errors
    ///
    /// If the file exists or cannot be written.
    pub fn store(&self, path: &Path) -> Result<(), Error> {
        let text = Zeroizing::new(hex::encode(self.secret.as_slice()));
        files::create_private(path, &text)
    }

    /// The public key, lower-case hex.
    pub fn pubkey(&self) -> &str {
        &self.pubkey
    }

    pub(crate) fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    pub(crate) fn sign(&self, event: UnsignedEvent) -> Result<NostrEvent, Error> {
        sign_event(event, &self.signing).map_err(|e| Error::Key(e.to_string()))
    }
}

/// Parse a secret the operator typed (`nsec1…` or 64 hex characters).
///
/// # Errors
///
/// The message never repeats the input.
pub fn parse_secret(typed: &str) -> Result<SecretKey, Error> {
    SecretKey::parse(typed.trim())
        .map_err(|_| Error::Key("that is not an nsec or a 64-character hex key".into()))
}

/// The public key of `secret`, lower-case hex.
pub fn public_key_of(secret: &SecretKey) -> String {
    nostr::Keys::new(secret.clone()).public_key().to_hex()
}

/// Refuse a passphrase that is short, all digits, a few characters repeated,
/// or well known. A floor, not a measure of strength.
///
/// # Errors
///
/// Says which rule it broke, never the passphrase.
pub fn check_passphrase(passphrase: &str) -> Result<(), Error> {
    let bad = |why: String| Err(Error::Key(format!("the passphrase {why}")));
    if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
        return bad(format!("needs at least {MIN_PASSPHRASE_CHARS} characters"));
    }
    if passphrase.chars().all(|c| c.is_ascii_digit()) {
        return bad("is all digits".into());
    }
    let different: std::collections::HashSet<char> = passphrase.chars().collect();
    if different.len() < MIN_DIFFERENT_CHARS {
        return bad("repeats a few characters".into());
    }
    let plain: Zeroizing<String> = Zeroizing::new(
        passphrase
            .chars()
            .filter(|c| c.is_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect(),
    );
    if WELL_KNOWN.contains(&plain.as_str()) {
        return bad("is one of the first anybody tries".into());
    }
    Ok(())
}

/// Encrypt the agent's key and a new transport key into `state_dir`.
/// Neither file may exist already. Returns the transport public key.
///
/// # Errors
///
/// If the passphrase is weak, or a file exists or cannot be written.
pub fn install(
    state_dir: &Path,
    agent: &SecretKey,
    passphrase: &str,
    log_n: u8,
) -> Result<String, Error> {
    check_passphrase(passphrase)?;
    for name in [AGENT_KEY_FILE, TRANSPORT_KEY_FILE, TRANSPORT_PUBKEY_FILE] {
        if state_dir.join(name).exists() {
            return Err(Error::Key(format!(
                "{name} already exists in {}; nothing was changed",
                state_dir.display()
            )));
        }
    }
    let transport = TransportKey::generate()?;
    let transport_secret = SecretKey::from_slice(transport.secret())
        .map_err(|_| Error::Key("could not make a transport key".into()))?;
    for (name, secret, security) in [
        // Unknown: the operator held this key elsewhere before.
        (AGENT_KEY_FILE, agent, KeySecurity::Unknown),
        (TRANSPORT_KEY_FILE, &transport_secret, KeySecurity::Medium),
    ] {
        let sealed = EncryptedSecretKey::new(secret, passphrase, log_n, security)
            .ok()
            .and_then(|k| k.to_bech32().ok())
            .ok_or_else(|| Error::Key(format!("could not encrypt {name}")))?;
        files::create_private(&state_dir.join(name), &sealed)?;
    }
    files::create_private(&state_dir.join(TRANSPORT_PUBKEY_FILE), &transport.pubkey)?;
    Ok(transport.pubkey)
}

/// The transport public key of an installed signer.
///
/// # Errors
///
/// If no key is installed in `state_dir`.
pub fn transport_pubkey(state_dir: &Path) -> Result<String, Error> {
    let text = files::read_private(&state_dir.join(TRANSPORT_PUBKEY_FILE))?;
    if crate::policy::is_hex32(&text) {
        Ok(text.to_string())
    } else {
        Err(Error::Key(format!("{TRANSPORT_PUBKEY_FILE} is damaged")))
    }
}

fn unlock(path: &Path, passphrase: &str) -> Result<SecretKey, Error> {
    let text = files::read_private(path)?;
    EncryptedSecretKey::from_bech32(text.trim())
        .map_err(|_| Error::Key(format!("{} is not an ncryptsec file", path.display())))?
        .decrypt(passphrase)
        .map_err(|_| Error::Key(format!("{}: wrong passphrase", path.display())))
}

impl TransportKey {
    /// Decrypt a signer's transport key, and leave the agent's alone.
    ///
    /// # Errors
    ///
    /// If the passphrase is wrong or the file is missing or damaged.
    pub fn unlock(state_dir: &Path, passphrase: &str) -> Result<Self, Error> {
        let secret = unlock(&state_dir.join(TRANSPORT_KEY_FILE), passphrase)?;
        Self::from_secret(Zeroizing::new(secret.to_secret_bytes()))
    }
}

impl AgentKeys {
    /// Unlock both keys in `state_dir`.
    ///
    /// # Errors
    ///
    /// If a file is missing, open to others, not NIP-49, or the passphrase is
    /// wrong. No message holds key material.
    pub fn open(state_dir: &Path, passphrase: &str) -> Result<Self, Error> {
        let agent = unlock(&state_dir.join(AGENT_KEY_FILE), passphrase)?;
        let transport = TransportKey::unlock(state_dir, passphrase)?;
        let agent_bytes = Zeroizing::new(agent.to_secret_bytes());
        let signing = signing_key_from_bytes(&agent_bytes)
            .map_err(|_| Error::Key("not a valid secret key".into()))?;
        let agent_pubkey = hex::encode(signing.verifying_key().to_bytes());
        Ok(Self {
            signing,
            agent_pubkey,
            transport: Arc::new(transport),
        })
    }

    /// The agent's public key, lower-case hex.
    pub fn agent_pubkey(&self) -> &str {
        &self.agent_pubkey
    }

    /// The signer's transport key.
    pub fn transport(&self) -> &Arc<TransportKey> {
        &self.transport
    }

    /// Sign as the agent, and verify the result before returning it. Only the
    /// engine calls this, after the policy has allowed the event.
    pub(crate) fn sign(&self, event: UnsignedEvent) -> Result<NostrEvent, Error> {
        let signed = sign_event(event, &self.signing).map_err(|e| Error::Key(e.to_string()))?;
        verify_event_strict(&signed).map_err(|e| Error::Key(e.to_string()))?;
        Ok(signed)
    }
}
