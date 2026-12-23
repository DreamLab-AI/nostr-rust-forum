//! A signer for tests.

use std::cell::Cell;
use std::rc::Rc;

use async_trait::async_trait;
use nostr_bbs_core::signer::{PrfSigner, Signer, SignerError};
use nostr_bbs_core::{NostrEvent, UnsignedEvent};

/// A signer that counts what it is asked; `held`: the page holds its key.
pub(crate) struct Counting {
    pub key: PrfSigner,
    pub held: bool,
    /// Requests to decrypt, encrypt and sign.
    pub asked: Rc<Cell<[usize; 3]>>,
}

impl Counting {
    fn count(&self, method: usize) {
        let mut n = self.asked.get();
        n[method] += 1;
        self.asked.set(n);
    }
}

#[async_trait(?Send)]
impl Signer for Counting {
    fn public_key(&self) -> &str {
        self.key.public_key()
    }
    async fn sign_event(&self, u: UnsignedEvent) -> Result<NostrEvent, SignerError> {
        self.count(2);
        self.key.sign_event(u).await
    }
    async fn nip44_encrypt(&self, p: &str, t: &str) -> Result<String, SignerError> {
        self.count(1);
        self.key.nip44_encrypt(p, t).await
    }
    async fn nip44_decrypt(&self, p: &str, t: &str) -> Result<String, SignerError> {
        self.count(0);
        self.key.nip44_decrypt(p, t).await
    }
    async fn nip04_encrypt(&self, p: &str, t: &str) -> Result<String, SignerError> {
        self.key.nip04_encrypt(p, t).await
    }
    async fn nip04_decrypt(&self, p: &str, t: &str) -> Result<String, SignerError> {
        self.key.nip04_decrypt(p, t).await
    }
    fn raw_key_bytes(&self) -> Option<[u8; 32]> {
        self.key.raw_key_bytes().filter(|_| self.held)
    }
}
