//! The fetcher's own service identity: a secp256k1 secret held in a
//! root-owned 0600 file (systemd hands it over as a credential), loaded into a
//! zeroising buffer and never formatted.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use nostr_bbs_core::keys::signing_key_from_bytes;
use zeroize::Zeroizing;

/// The fetcher's keypair. Debug output shows only the public key.
pub struct Identity {
    secret: Zeroizing<[u8; 32]>,
    pubkey: String,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("pubkey", &self.pubkey)
            .finish()
    }
}

impl Identity {
    /// Wrap a raw secret.
    pub fn from_secret(secret: [u8; 32]) -> Result<Self, String> {
        let secret = Zeroizing::new(secret);
        let sk = signing_key_from_bytes(&secret)
            .map_err(|_| "not a valid secp256k1 secret".to_string())?;
        let pubkey = hex::encode(sk.verifying_key().to_bytes());
        Ok(Self { secret, pubkey })
    }

    /// Load a 64-hex secret from `path`. Errors name the file, never the value.
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = Zeroizing::new(
            std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?,
        );
        let mut secret = [0u8; 32];
        hex::decode_to_slice(raw.trim(), &mut secret)
            .map_err(|_| format!("{} is not 64 hex characters", path.display()))?;
        let id = Self::from_secret(secret);
        secret.iter_mut().for_each(|b| *b = 0);
        id
    }

    /// Generate a new secret into `path` (created 0600, never overwritten).
    pub fn generate(path: &Path) -> Result<Self, String> {
        let pair = nostr_bbs_core::generate_keypair().map_err(|e| e.to_string())?;
        let hex_secret = Zeroizing::new(hex::encode(pair.secret.as_bytes()));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("create {}: {e}", path.display()))?;
        file.write_all(hex_secret.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| e.to_string())?;
        Self::from_secret(*pair.secret.as_bytes())
    }

    /// Lower-case hex x-only public key.
    pub fn pubkey(&self) -> &str {
        &self.pubkey
    }

    /// The secret, for the core's signing and wrapping calls.
    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_then_load_round_trips_and_never_overwrites() {
        let dir = std::env::temp_dir().join(format!("preview-fetcher-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key");
        let made = Identity::generate(&path).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(Identity::load(&path).unwrap().pubkey(), made.pubkey());
        assert!(
            Identity::generate(&path).is_err(),
            "an existing key is never replaced"
        );
        assert!(
            !format!("{made:?}").contains(&hex::encode(made.secret())),
            "debug hides the secret"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
