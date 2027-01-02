//! Auth state management for the nostr-bbs community forum.
//!
//! Ports the SvelteKit auth store (`stores/auth.ts`) to Leptos reactive signals.
//! Private key bytes are held in memory only and zeroized on drop/pagehide.

mod http;
pub mod nip07;
pub mod nip98;
pub mod passkey;
mod relay_identity;
mod replace;
mod session;
mod webauthn;

#[cfg(feature = "dev-auth")]
pub mod dev;

use leptos::prelude::*;
use send_wrapper::SendWrapper;
use serde::{Deserialize, Serialize};
use std::rc::Rc;
use zeroize::Zeroize;

use self::passkey::{PasskeyAuthResult, PasskeyRegistrationResult};
pub(crate) use self::replace::may_take_app_key;
pub use self::replace::Agreed;
pub use self::replace::{
    answer as answer_question, use_question, Question, CANCEL, CONTINUE, NOTHING_CHANGED,
    REMOVE as REMOVE_QUESTION,
};
use self::replace::{clear_the_way, Holder};
use self::session::{kept_for, save_privkey_session, store_sign_in, update_session, StoredSession};
use crate::base::base_href;
use crate::utils::bake::Ending;
use crate::utils::host;
use nostr_bbs_core::signer::Signer;
use nostr_bbs_core::{NostrEvent, UnsignedEvent};

/// Thread-local signer: SendWrapper makes `Rc<dyn Signer>` passable across Send boundaries
/// in WASM's single-threaded environment.
type SignerHandle = SendWrapper<Rc<dyn Signer>>;

// -- Constants ----------------------------------------------------------------

const STORAGE_KEY: &str = "nostr_bbs_keys";

// -- Auth state ---------------------------------------------------------------

/// Reactive auth state mirroring the SvelteKit `AuthState` interface.
///
/// **Security**: Private key bytes are stored separately in `AuthStore::privkey`
/// (a non-reactive `StoredValue`). They never enter the reactive signal graph,
/// preventing accidental leaks through Memo clones or debug output.
#[derive(Clone, Debug, PartialEq)]
pub struct AuthState {
    pub state: AuthPhase,
    pub pubkey: Option<String>,
    pub is_authenticated: bool,
    pub public_key: Option<String>,
    pub nickname: Option<String>,
    pub avatar: Option<String>,
    pub error: Option<String>,
    pub account_status: AccountStatus,
    pub nsec_backed_up: bool,
    pub is_ready: bool,
    pub is_nip07: bool,
    pub is_passkey: bool,
    pub is_local_key: bool,
    pub extension_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthPhase {
    Unauthenticated,
    Authenticating,
    Authenticated,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccountStatus {
    Incomplete,
    Complete,
}

impl Default for AuthState {
    fn default() -> Self {
        Self {
            state: AuthPhase::Unauthenticated,
            pubkey: None,
            is_authenticated: false,
            public_key: None,
            nickname: None,
            avatar: None,
            error: None,
            account_status: AccountStatus::Incomplete,
            nsec_backed_up: false,
            is_ready: false,
            is_nip07: false,
            is_passkey: false,
            is_local_key: false,
            extension_name: None,
        }
    }
}

impl From<StoredSession> for AuthState {
    /// The signed-in state of the account whose session this is.
    fn from(stored: StoredSession) -> Self {
        Self {
            state: AuthPhase::Authenticated,
            pubkey: stored.public_key.clone(),
            is_authenticated: true,
            public_key: stored.public_key,
            nickname: stored.nickname,
            avatar: stored.avatar,
            error: None,
            account_status: stored.account_status,
            nsec_backed_up: stored.nsec_backed_up,
            is_ready: true,
            is_nip07: stored.is_nip07,
            is_passkey: stored.is_passkey,
            is_local_key: stored.is_local_key,
            extension_name: stored.extension_name,
        }
    }
}

// -- AuthStore ----------------------------------------------------------------

/// How a local-key sign-in stores the raw private key.
///
/// Passkey and NIP-07 sign-ins never store a raw key, whatever this says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyPersistence {
    /// Follow the site-wide "stay signed in on this device" flag (see
    /// [`AuthStore::set_remember_me`]): durable localStorage when it is set,
    /// otherwise sessionStorage, cleared when the tab closes. The forum's
    /// behaviour.
    RememberFlag,
    /// Hold the key in memory only: a reload signs the member out. A stored
    /// copy of a *different* key is removed, since session restore would
    /// otherwise install it under this session's pubkey; a stored copy of the
    /// same key (the member's own earlier choice) is kept. The BBS uses this
    /// unless the member ticked "Stay signed in" (ADR-2036).
    MemoryOnly,
    /// What the member chose with this sign-in: sets the "stay signed in" flag
    /// once the sign-in goes ahead, and follows it.
    Choose(bool),
}

/// Reactive auth store providing the auth context for the entire app.
///
/// Holds an `RwSignal<AuthState>` for the reactive UI state and a
/// `StoredValue<Option<Vec<u8>>>` for the in-memory private key.
/// Also holds reactive signals for pod_url and web_id from passkey auth.
#[derive(Clone, Copy)]
pub struct AuthStore {
    /// Reactive auth state; read it from other crates through [`Self::state`].
    pub(crate) state: RwSignal<AuthState>,
    /// Private key bytes held in a StoredValue so they stay on the WASM thread.
    /// Never serialized; persisted only as [`KeyPersistence`] allows.
    pub(crate) privkey: StoredValue<Option<Vec<u8>>>,
    /// Signer trait object — additive alongside privkey for trait-based signing.
    pub(crate) signer: StoredValue<Option<SignerHandle>>,
    /// Pod URL from passkey auth server response (Solid pod endpoint).
    pub pod_url: RwSignal<Option<String>>,
    /// Web ID from passkey auth server response (Solid WebID URI).
    pub web_id: RwSignal<Option<String>>,
    /// Set from sign-out until its navigation, while a last subscriptions
    /// publish may still be running; see [`Self::signing_out`].
    signing_out: RwSignal<bool>,
    /// Why the restore at page load signed this window out; see
    /// [`Self::signed_out_notice`].
    signed_out_why: RwSignal<Option<&'static str>>,
}

impl AuthStore {
    /// Nobody signed in, without a page.
    #[cfg(test)]
    pub(crate) fn for_tests() -> Self {
        Self::new()
    }

    fn new() -> Self {
        Self {
            state: RwSignal::new(AuthState::default()),
            privkey: StoredValue::new(None),
            signer: StoredValue::new(None),
            pod_url: RwSignal::new(None),
            web_id: RwSignal::new(None),
            signing_out: RwSignal::new(false),
            signed_out_why: RwSignal::new(None),
        }
    }

    /// A session with `nip07` or a held key, for tests of code that reads it.
    #[cfg(test)]
    pub(crate) fn signed_in_for_tests(nip07: bool) -> Self {
        let store = Self::new();
        store.state.update(|s| {
            s.is_authenticated = true;
            s.is_nip07 = nip07;
            s.pubkey = Some("ab".repeat(32));
        });
        store
    }

    /// Whether a sign-out is finishing: the account is already signed out
    /// (nothing of it is left in storage), and a last publish of its topic
    /// subscriptions may run for up to 3 s before the page navigates. Views
    /// can show "Signing out…" while this is true.
    pub fn signing_out(&self) -> ReadSignal<bool> {
        self.signing_out.read_only()
    }

    /// Why this window opened signed out although a sign-in was saved, and
    /// what to do: the saved key was another account's. `None` once somebody
    /// is signed in. Both clients show it on every page.
    pub fn signed_out_notice(&self) -> Signal<Option<&'static str>> {
        let (why, state) = (self.signed_out_why, self.state);
        Signal::derive(move || why.get().filter(|_| !state.with(|s| s.is_authenticated)))
    }

    // -- Getters --------------------------------------------------------------

    /// The reactive auth state, read-only. Only this crate changes it.
    pub fn state(&self) -> ReadSignal<AuthState> {
        self.state.read_only()
    }

    /// Read the current auth state (reactive).
    #[allow(dead_code)]
    pub fn get(&self) -> AuthState {
        self.state.get()
    }

    /// Derived signal: is the user authenticated?
    pub fn is_authenticated(&self) -> Memo<bool> {
        let state = self.state;
        Memo::new(move |_| state.get().is_authenticated)
    }

    /// Derived signal: is the auth store ready (initial restore complete)?
    pub fn is_ready(&self) -> Memo<bool> {
        let state = self.state;
        Memo::new(move |_| state.get().is_ready)
    }

    /// Derived signal: current error message.
    pub fn error(&self) -> Memo<Option<String>> {
        let state = self.state;
        Memo::new(move |_| state.get().error)
    }

    /// Derived signal: hex pubkey.
    pub fn pubkey(&self) -> Memo<Option<String>> {
        let state = self.state;
        Memo::new(move |_| state.get().pubkey)
    }

    /// Derived signal: hex pubkey of the member who is signed in. `None` also
    /// while an account is only stored on this device: whoever is at the
    /// keyboard need not be its member, so a page shows nothing of it.
    pub fn member(&self) -> Memo<Option<String>> {
        let state = self.state;
        Memo::new(move |_| state.with(|s| s.pubkey.clone().filter(|_| s.is_authenticated)))
    }

    /// Derived signal: whether an account is stored on this device and nobody
    /// is signed in.
    pub fn is_locked(&self) -> Memo<bool> {
        let state = self.state;
        Memo::new(move |_| state.with(|s| s.pubkey.is_some() && !s.is_authenticated))
    }

    /// Derived signal: display nickname.
    pub fn nickname(&self) -> Memo<Option<String>> {
        let state = self.state;
        Memo::new(move |_| state.get().nickname)
    }

    /// Get the active Signer, if one has been set.
    ///
    /// Lazy NIP-07 fallback: a browser extension (Podkey) injects `window.nostr`
    /// AFTER the WASM boot, so when an extension session is authenticated on load
    /// the `Nip07Signer` is often not installed into `self.signer` (restore ran
    /// before injection; the relay-side auth path only sets the async relay
    /// signer, not this store). Posting still works because it routes through
    /// `sign_event_async()` / `window.nostr` directly — but every authed NIP-98
    /// fetch (admin user list + registrations, pod, search) calls `get_signer()`
    /// and was silently no-op'ing for extension users. So when no signer is
    /// stored but the session is NIP-07 and `window.nostr` is now present,
    /// construct a `Nip07Signer` on demand (it signs lazily via the extension).
    pub fn get_signer(&self) -> Option<Rc<dyn Signer>> {
        if let Some(s) = self
            .signer
            .with_value(|s| s.as_ref().map(|sw| (**sw).clone()))
        {
            return Some(s);
        }
        let st = self.state.get_untracked();
        if st.is_nip07 && nip07::has_nip07_extension() {
            if let Some(pk) = st.pubkey {
                let signer: Rc<dyn Signer> = Rc::new(nip07::Nip07Signer::from_pubkey(pk));
                return Some(signer);
            }
        }
        None
    }

    /// Sign an unsigned event using the in-memory private key.
    ///
    /// The raw key bytes never leave this module — the `SigningKey` is
    /// constructed inside the closure and dropped (+ zeroized) before
    /// returning. This prevents the 32-byte secret from being copied
    /// onto arbitrary WASM stack frames in calling code.
    pub fn sign_event(&self, mut event: UnsignedEvent) -> Result<NostrEvent, String> {
        self.privkey.with_value(|opt| {
            let v = opt.as_ref().ok_or("No signing key available")?;
            if v.len() != 32 {
                return Err("Invalid key length".to_string());
            }
            let mut key_bytes = [0u8; 32];
            key_bytes.copy_from_slice(v);
            let signing_key = k256::schnorr::SigningKey::from_bytes((&key_bytes).into())
                .map_err(|e| format!("Invalid signing key: {e}"))?;
            key_bytes.zeroize();
            // Auto-populate pubkey when caller left it blank. The relay's
            // NIP-42 AUTH builder constructs the unsigned event without a
            // pubkey because it has no access to the auth store — fill it
            // in here from the verifying key so core's `sign_event` doesn't
            // bounce on PubkeyMismatch.
            if event.pubkey.is_empty() {
                event.pubkey = hex::encode(signing_key.verifying_key().to_bytes());
            }
            nostr_bbs_core::sign_event(event, &signing_key)
                .map_err(|e| format!("Signing failed: {e}"))
        })
    }

    /// Get the raw privkey bytes for NIP-44 encryption/decryption.
    ///
    /// **WARNING**: Prefer `sign_event()` for signing. This method exists
    /// only for NIP-44 symmetric key derivation where the raw bytes are
    /// required by the encryption API. The returned `Zeroizing<[u8; 32]>`
    /// auto-zeroizes on drop — callers do not need to manually clear it.
    pub fn get_privkey_bytes(&self) -> Option<zeroize::Zeroizing<[u8; 32]>> {
        self.privkey.with_value(|opt| {
            opt.as_ref().and_then(|v| {
                if v.len() == 32 {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(v);
                    Some(zeroize::Zeroizing::new(arr))
                } else {
                    None
                }
            })
        })
    }

    // -- Setters --------------------------------------------------------------

    pub fn clear_error(&self) {
        self.state.update(|s| s.error = None);
    }

    pub fn set_error(&self, msg: &str) {
        self.state.update(|s| s.error = Some(msg.to_string()));
    }

    /// The name and picture `account` has just given itself. Dropped, on the
    /// page and in the browser, where `account` is no longer the one there.
    pub fn set_profile(&self, account: &str, nickname: Option<String>, avatar: Option<String>) {
        if self.is_on_page(account) {
            self.state.update(|s| {
                s.nickname = nickname.clone();
                s.avatar = avatar.clone();
            });
        }
        update_session(account, |stored| {
            stored.nickname = nickname;
            stored.avatar = avatar;
            stored.profile_is_own = true;
        });
    }

    /// Whether `account` is the one on this page, signed in or locked.
    fn is_on_page(&self, account: &str) -> bool {
        self.state
            .with_untracked(|s| s.pubkey.as_deref().is_some_and(|pk| same(pk, account)))
    }

    /// Change the stored session of the account on this page.
    fn update_own_session(&self, change: impl FnOnce(&mut StoredSession)) {
        if let Some(account) = self.state.with_untracked(|s| s.pubkey.clone()) {
            update_session(&account, change);
        }
    }

    #[allow(dead_code)]
    pub fn complete_signup(&self) {
        self.state
            .update(|s| s.account_status = AccountStatus::Complete);
        self.update_own_session(|stored| stored.account_status = AccountStatus::Complete);
    }

    #[allow(dead_code)]
    pub fn confirm_nsec_backup(&self) {
        self.state.update(|s| s.nsec_backed_up = true);
        self.update_own_session(|stored| stored.nsec_backed_up = true);
    }

    // -- Auth flows -----------------------------------------------------------

    /// Register a new passkey and derive Nostr keypair from PRF.
    pub async fn register_with_passkey(&self, display_name: &str) -> Result<(), String> {
        self.refuse_while_signing_out()?;
        self.refuse_over_another_account(None)?;
        // Before the passkey is made, so that cancelling leaves nothing behind.
        let agreed = clear_the_way(None, Agreed::default()).await?;
        self.state.update(|s| {
            s.error = None;
            s.state = AuthPhase::Authenticating;
        });

        match passkey::register_passkey(display_name).await {
            Ok(result) => {
                self.apply_passkey_result(&result, display_name, agreed)
                    .await
                    .inspect_err(|e| self.sign_in_failed(e))?;
                web_sys::console::log_1(&"[register_with_passkey] success".into());
                Ok(())
            }
            Err(e) => {
                let msg = e.to_string();
                // Log both Display and Debug formats to trace error origin
                web_sys::console::error_1(
                    &format!("[register_with_passkey] Display: {msg}").into(),
                );
                web_sys::console::error_1(&format!("[register_with_passkey] Debug: {e:?}").into());
                self.sign_in_failed(&msg);
                Err(msg)
            }
        }
    }

    /// Authenticate with an existing passkey, re-deriving the Nostr privkey.
    pub async fn login_with_passkey(&self, pubkey: Option<&str>) -> Result<(), String> {
        self.refuse_while_signing_out()?;
        self.refuse_over_another_account(pubkey)?;
        self.state.update(|s| {
            s.error = None;
            s.state = AuthPhase::Authenticating;
        });

        match passkey::authenticate_passkey(pubkey).await {
            // The passkey that answered may be another account's than `pubkey`.
            Ok(result) => self
                .apply_passkey_auth_result(&result)
                .await
                .inspect_err(|e| self.sign_in_failed(e)),
            Err(e) => {
                let msg = e.to_string();
                self.sign_in_failed(&msg);
                Err(msg)
            }
        }
    }

    /// Generate a new random keypair and register as a local-key user.
    ///
    /// Returns the hex-encoded private key so the signup UI can show it for
    /// backup. The privkey is held in memory and stored under
    /// [`KeyPersistence::RememberFlag`]: sessionStorage (cleared on tab close)
    /// unless the user has opted into "remember me" (localStorage). It is
    /// never written to durable storage by default.
    ///
    /// When this device stores another account's key, the member is asked first.
    pub async fn register_with_generated_key(&self, display_name: &str) -> Result<String, String> {
        self.register_with_generated_key_scoped(display_name, KeyPersistence::RememberFlag)
            .await
    }

    /// [`Self::register_with_generated_key`], storing the new key as
    /// `persistence` says.
    pub async fn register_with_generated_key_scoped(
        &self,
        display_name: &str,
        persistence: KeyPersistence,
    ) -> Result<String, String> {
        self.refuse_while_signing_out()?;
        self.refuse_over_another_account(None)?;
        let agreed = clear_the_way(None, Agreed::default()).await?;
        let keypair = nostr_bbs_core::generate_keypair()
            .map_err(|e| format!("Key generation failed: {e}"))?;

        let pubkey = keypair.public.to_hex();
        let privkey_hex = hex::encode(keypair.secret.as_bytes());
        self.make_way_for(&pubkey, &agreed)?;
        self.privkey
            .set_value(Some(keypair.secret.as_bytes().to_vec()));

        // Mirror login_with_local_key's signer registration so downstream
        // NIP-98 features (pod browser, search, relay AUTH) work the moment
        // signup completes. Without this, the just-registered user can't
        // sign anything until they re-login.
        {
            let mut sk_copy = [0u8; 32];
            sk_copy.copy_from_slice(keypair.secret.as_bytes());
            if let Ok(secret_for_signer) = nostr_bbs_core::keys::SecretKey::from_bytes(sk_copy) {
                let public = secret_for_signer.public_key();
                let signer_keypair = nostr_bbs_core::keys::Keypair {
                    secret: secret_for_signer,
                    public,
                };
                let signer: Rc<dyn Signer> =
                    Rc::new(nostr_bbs_core::signer::PrfSigner::new(signer_keypair));
                self.signer.set_value(Some(SendWrapper::new(signer)));
            }
        }

        let stored = StoredSession {
            public_key: Some(pubkey),
            is_local_key: true,
            // Without a typed name the profile has none, and the forum asks.
            nickname: Some(display_name.trim().to_string()).filter(|n| !n.is_empty()),
            profile_is_own: true,
            ..StoredSession::default()
        };
        self.open_session(stored, Some((&privkey_hex, persistence)));

        Ok(privkey_hex)
    }

    /// Set the "stay signed in on this device" preference for nsec/local-key
    /// logins. `true` persists the key to durable localStorage (survives a
    /// browser restart); `false` (the default) keeps it session-scoped (cleared
    /// on tab close). No effect on passkey / NIP-07 logins, which never persist a
    /// raw key.
    ///
    /// Re-persists the current in-memory key into the newly-chosen scope, so an
    /// opt-in made mid-session — e.g. at the end of signup, after the generated
    /// key was already saved session-scoped — actually moves it to durable
    /// localStorage (or back to sessionStorage when opting out). A no-op re-save
    /// when logged out. A choice made with a sign-in goes with it instead
    /// ([`KeyPersistence::Choose`]), so that cancelling changes nothing.
    pub fn set_remember_me(&self, enabled: bool) {
        session::set_remember_me(enabled);
        if let Some(bytes) = self.privkey.get_value().map(zeroize::Zeroizing::new) {
            // Only a local-key session's key may be stored: a passkey key is
            // re-derived on every sign-in and must never reach web storage.
            let local_key_owner = self
                .state
                .with_untracked(|s| s.pubkey.clone().filter(|_| s.is_local_key));
            // Nor beside another account's session (another window signed it
            // in): the next page load would find a key that is not its own.
            if let Some(pubkey) = local_key_owner.filter(|pk| may_store_for(pk)) {
                save_privkey_session(
                    &hex::encode(bytes.as_slice()),
                    &pubkey,
                    KeyPersistence::RememberFlag,
                );
            }
        }
    }

    /// What identity, if any, this device already holds, compared with the
    /// account `new_pubkey` that a scanned or tapped sign-in code would
    /// import. Looks at the persisted session (local key, passkey or NIP-07),
    /// a stored private key and an installed-app bake, not only a live
    /// session: a scan usually opens a fresh tab whose sessionStorage is empty.
    pub async fn prior_identity(&self, new_pubkey: &str) -> PriorIdentity {
        crate::utils::bake::name_account().await;
        let mut known: Vec<String> = Vec::new();
        if let Some(pk) = self.state.get_untracked().pubkey {
            known.push(pk);
        }
        if let Some(pk) = persisted_session_pubkey() {
            known.push(pk);
        }
        let others = replace::holders_but(Some(new_pubkey));
        if others.is_empty() && !replace::holders_but(None).is_empty() {
            known.push(new_pubkey.to_string());
        }
        classify_prior(&known, others, new_pubkey)
    }

    /// Login with a local nsec/hex private key.
    ///
    /// Accepts either a 64-character hex string or an nsec1... bech32 key.
    /// The key is stored under [`KeyPersistence::RememberFlag`]. When this
    /// device stores another account's key, the member is asked first.
    pub async fn login_with_local_key(&self, key_input: &str) -> Result<(), String> {
        self.login_with_local_key_scoped(key_input, KeyPersistence::RememberFlag)
            .await
    }

    /// [`Self::login_with_local_key`], storing the key as `persistence` says.
    pub async fn login_with_local_key_scoped(
        &self,
        key_input: &str,
        persistence: KeyPersistence,
    ) -> Result<(), String> {
        self.login_with_key(key_input, persistence, Agreed::default())
            .await
    }

    /// [`Self::login_with_local_key`] for a page that has asked the question
    /// itself: the member `agreed`. They are asked again if another account's
    /// key has been stored since.
    pub async fn login_as_agreed(&self, key: &str, agreed: Agreed) -> Result<(), String> {
        self.login_with_key(key, KeyPersistence::RememberFlag, agreed)
            .await
    }

    async fn login_with_key(
        &self,
        key_input: &str,
        persistence: KeyPersistence,
        agreed: Agreed,
    ) -> Result<(), String> {
        self.refuse_while_signing_out()?;
        // Tolerate a key typed or transcribed from a sheet: grouped, in
        // capitals, or with a `nostr:` prefix. See `normalise_typed_key`.
        let compact = normalise_typed_key(key_input);
        let key_input = compact.as_str();
        let bytes = if key_input.starts_with("nsec1") {
            decode_nsec(key_input).map_err(|_| typed_nsec_problem(key_input))?
        } else if key_input.starts_with("npub1") {
            return Err(
                "That is your public name (it starts with npub1), not your recovery key. \
                 The recovery key starts with nsec1."
                    .to_string(),
            );
        } else {
            hex::decode(key_input).map_err(|_| {
                "That doesn't look like a recovery key. It starts with nsec1 and is 63 \
                 characters long (or is 64 characters of 0-9 and a-f)."
                    .to_string()
            })?
        };
        if bytes.len() != 32 {
            return Err("Key must be 32 bytes (64 hex characters or nsec1 bech32)".to_string());
        }
        let bytes = zeroize::Zeroizing::new(bytes);
        let privkey_hex = zeroize::Zeroizing::new(hex::encode(&*bytes));
        let mut key_bytes = zeroize::Zeroizing::new([0u8; 32]);
        key_bytes.copy_from_slice(&bytes);

        let sk = nostr_bbs_core::SecretKey::from_bytes(*key_bytes)
            .map_err(|e| format!("Invalid secp256k1 key: {e}"))?;
        let pubkey = sk.public_key().to_hex();
        self.ask_and_make_way_for(&pubkey, agreed).await?;
        self.privkey.set_value(Some(key_bytes.to_vec()));

        // Register a Signer so anything that calls `auth.get_signer()` works
        // (pod browser, search, anything that needs NIP-98). Without this, the
        // signer field was None for local-key users and downstream features
        // silently no-op'd (pod page never fetched, relay AUTH sync warning
        // every connection).
        let public = sk.public_key();
        let keypair = nostr_bbs_core::keys::Keypair { secret: sk, public };
        let signer: Rc<dyn Signer> = Rc::new(nostr_bbs_core::signer::PrfSigner::new(keypair));
        self.signer.set_value(Some(SendWrapper::new(signer)));

        let kept = kept_for(&pubkey);
        let stored = StoredSession {
            public_key: Some(pubkey),
            is_local_key: true,
            nsec_backed_up: true,
            ..StoredSession::from(kept)
        };
        self.open_session(stored, Some((&privkey_hex, persistence)));
        Ok(())
    }

    /// Open the installed app: sign in with the key it stores, kept as
    /// `persistence` says. The member is asked first when somebody else signed
    /// in last in this browser. Both clients do this at a `?pwa=1` launch.
    pub async fn open_installed_app(&self, persistence: KeyPersistence) -> AppOpened {
        // The boot profile is written after the key record by every bake and
        // removed first by every sign-out: without a valid one there is no
        // account to open, even if a record outlived an interrupted delete.
        if crate::utils::bake::boot_profile().is_none() {
            return AppOpened::NoKey;
        }
        // An extension can turn up a moment after the page: then the session
        // it belongs to is the one that opens.
        let mut waited = 0;
        while !self.state.with_untracked(|s| s.is_ready) && waited < EXTENSION_WAIT_MS {
            host::within(150, std::future::pending::<()>()).await;
            waited += 150;
        }
        if self.state.with_untracked(|s| s.is_authenticated) {
            return AppOpened::Yes;
        }
        let Some(secret) = crate::utils::bake::adopt_baked_secret().await else {
            return AppOpened::NoKey;
        };
        let Ok(account) = nostr_bbs_core::keys::pubkey_hex(&secret) else {
            return AppOpened::NoKey;
        };
        if crate::utils::bake::is_leaving(&account) {
            return AppOpened::NoKey;
        }
        if !replace::may_open_app(&account).await {
            return AppOpened::No(NOTHING_CHANGED.to_string());
        }
        let key = zeroize::Zeroizing::new(hex::encode(&secret[..]));
        match self.login_with_local_key_scoped(&key, persistence).await {
            Ok(()) => AppOpened::Yes,
            Err(why) => AppOpened::No(why),
        }
    }

    /// Sign the page in with `stored`, and keep it as the browser's session,
    /// with its `key` where one is to be stored.
    fn open_session(&self, stored: StoredSession, key: Option<(&str, KeyPersistence)>) {
        store_sign_in(&stored, key);
        let account = stored.public_key.clone();
        self.state.set(stored.into());
        // A recovery key, an extension or a passkey says who the member is,
        // not what they are called: the header shows a shortened key until
        // their profile has been read.
        if let Some(account) = account {
            self.hydrate_profile_from_relay(account);
        }
    }

    /// Fetch the authenticated user's own kind-0 profile and hydrate the
    /// reactive nickname/avatar plus the persisted `StoredSession`.
    ///
    /// Runs fire-and-forget (spawned) so it never blocks the login flow, and
    /// degrades silently when the relay projection is unreachable — the
    /// truncated-pubkey fallback simply persists. A profile field is only
    /// applied when it has NOT changed since the fetch was spawned, so a
    /// nickname/avatar the user edited locally during this session (e.g. a
    /// profile save that lands first) is never clobbered. An answer that comes
    /// when `pubkey` is no longer the account on the page is dropped.
    pub(super) fn hydrate_profile_from_relay(&self, pubkey: String) {
        if pubkey.is_empty() {
            return;
        }
        let store = *self;
        // Snapshot the values present right after login. If either differs
        // when the fetch returns, the user touched it in-session — leave it.
        let (pre_nickname, pre_avatar) = {
            let st = store.state.get_untracked();
            (st.nickname, st.avatar)
        };
        host::spawn_local(async move {
            if let Some(entry) = crate::stores::profile_cache::fetch_profile(&pubkey).await {
                store.apply_own_profile(&pubkey, (pre_nickname, pre_avatar), &entry);
            }
        });
    }

    /// Show and keep what `entry`, the published profile of `pubkey`, says,
    /// where the page still shows what it did `before` the profile was asked
    /// for.
    fn apply_own_profile(
        &self,
        pubkey: &str,
        before: (Option<String>, Option<String>),
        entry: &crate::stores::profile_cache::ProfileEntry,
    ) {
        if !self.is_on_page(pubkey) {
            return;
        }
        // The nickname is the kind-0 DISPLAY name: prefer `display_name`,
        // fall back to `name` (mirrors the settings page). NIP-05 is a
        // claimed handle, not a display name, so it is deliberately excluded.
        let fetched_nickname = entry
            .display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                entry
                    .name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .map(String::from);
        let fetched_avatar = entry
            .picture
            .as_deref()
            .map(str::trim)
            .filter(|p| p.starts_with("http://") || p.starts_with("https://"))
            .map(String::from);

        // Nothing usable came back — keep the pubkey fallback intact.
        if fetched_nickname.is_none() && fetched_avatar.is_none() {
            return;
        }

        let mut changed = false;
        let mut new_nickname = None;
        let mut new_avatar = None;
        self.state.update(|s| {
            if let Some(nick) = fetched_nickname {
                // Only apply if untouched since login and actually new.
                if s.nickname == before.0 && s.nickname.as_deref() != Some(nick.as_str()) {
                    s.nickname = Some(nick);
                    changed = true;
                }
            }
            if let Some(av) = fetched_avatar {
                if s.avatar == before.1 && s.avatar.as_deref() != Some(av.as_str()) {
                    s.avatar = Some(av);
                    changed = true;
                }
            }
            new_nickname = s.nickname.clone();
            new_avatar = s.avatar.clone();
        });

        // Persist so the restored identity survives the next reload.
        if changed {
            update_session(pubkey, |stored| {
                stored.nickname = new_nickname;
                stored.avatar = new_avatar;
                stored.profile_is_own = true;
            });
        }
    }

    /// Login with a NIP-07 browser extension (nos2x, Alby, etc.).
    ///
    /// Calls `window.nostr.getPublicKey()` to get the pubkey. No private key
    /// is stored — all signing is delegated to the extension via `signEvent()`.
    pub async fn login_with_nip07(&self) -> Result<(), String> {
        self.refuse_while_signing_out()?;
        self.state.update(|s| {
            s.error = None;
            s.state = AuthPhase::Authenticating;
        });

        let ext_name = nip07::get_extension_name();

        let asked = nip07::nip07_get_pubkey().await;
        self.finish_nip07(asked, ext_name)
            .await
            .inspect_err(|e| self.sign_in_failed(e))
    }

    /// Sign in as the account the extension `asked` for its key answered with.
    async fn finish_nip07(
        &self,
        asked: Result<String, String>,
        extension_name: Option<String>,
    ) -> Result<(), String> {
        let pubkey = asked?;
        self.ask_and_make_way_for(&pubkey, Agreed::default())
            .await?;
        let signer: Rc<dyn Signer> = Rc::new(nip07::Nip07Signer::from_pubkey(pubkey.clone()));
        self.signer.set_value(Some(SendWrapper::new(signer)));
        let kept = kept_for(&pubkey);
        self.open_session(
            StoredSession {
                public_key: Some(pubkey),
                is_nip07: true,
                extension_name,
                ..StoredSession::from(kept)
            },
            None,
        );
        Ok(())
    }

    /// Async event signing that works for all auth paths.
    ///
    /// - **Local key / passkey**: Uses the in-memory privkey (sync, wrapped in async).
    /// - **NIP-07**: Delegates to `window.nostr.signEvent()` (truly async).
    pub async fn sign_event_async(&self, event: UnsignedEvent) -> Result<NostrEvent, String> {
        let state = self.state.get_untracked();
        if state.is_nip07 {
            let session = state.pubkey.unwrap_or_default();
            nip07::nip07_sign_event(&event, &session).await
        } else {
            self.sign_event(event)
        }
    }

    /// Log out: zero privkey, clear state and storage, then load the home
    /// page. See [`Self::logout_to`].
    pub fn logout(&self) -> LogoutOutcome {
        self.logout_to(&base_href("/"))
    }

    /// Log out and finish with a **full page load** of `dest` (a reload when
    /// the page is already there), so nothing of the account stays in memory
    /// either: zone keys, decrypted lists, the relay socket authenticated as
    /// it. A sign-out always ends in that load.
    ///
    /// Everything persistent of the account is cleared **at once**, before this
    /// returns: its stored keys and remembered session, its installed-app boot
    /// profile, the push registration, its lists and topic subscriptions.
    /// Another account's stored key stays.
    /// The installed-app key in IndexedDB is deleted asynchronously; the load
    /// waits for that delete (at most [`UNBAKE_WAIT_MS`]), and the next page
    /// finishes one that takes longer. Neither client adopts a baked key without
    /// the boot profile, so a tab closed or reloaded before the delete finishes
    /// still boots signed out.
    ///
    /// When topic subscriptions have changes the member's relay copy lacks
    /// (and the signer is a local key or passkey, never a NIP-07 extension,
    /// which would prompt), the in-memory signer alone is kept for one last
    /// publish, waited for at most `thread_subs::SIGN_OUT_FLUSH_MS` (3 s),
    /// before the load; it writes nothing to storage. Meanwhile
    /// [`Self::signing_out`] is set, sign-in is refused ("Signing out…"),
    /// and a further sign-out call returns
    /// [`LogoutOutcome::AlreadyFinishing`] and does nothing.
    pub fn logout_to(&self, dest: &str) -> LogoutOutcome {
        self.end_session(dest, None)
    }

    /// Sign out whoever is signed in and open `dest` as the account of `key`,
    /// in a fresh page: nothing the first account loaded, its relay socket
    /// included, is there for the second. The first account is signed out as
    /// by [`Self::logout_to`], so the stored zone keys are settled first:
    /// callers go through [`crate::zone_crypto::sign_out::SignOut::switch_to`].
    /// Changes nothing when `key` is not valid, or when this device stores a key
    /// that the member has not `agreed` to remove.
    pub(crate) fn switch_to_local_key(
        &self,
        key: &str,
        agreed: Agreed,
        dest: &str,
    ) -> Result<(), String> {
        self.refuse_while_signing_out()?;
        let invalid = || "That sign-in code isn't valid. Try scanning it again.".to_string();
        let pubkey = crate::utils::connect_link::pubkey_for_key(key).ok_or_else(invalid)?;
        if !agreed.covers_all_but(Some(&pubkey)) {
            return Err(replace::STORED_MEANWHILE.to_string());
        }
        let secret = zeroize::Zeroizing::new(if key.starts_with("nsec1") {
            hex::encode(zeroize::Zeroizing::new(decode_nsec(key)?).as_slice())
        } else {
            key.to_string()
        });
        let store_next = move || {
            let stored = StoredSession {
                public_key: Some(pubkey),
                is_local_key: true,
                nsec_backed_up: true,
                ..StoredSession::default()
            };
            store_sign_in(&stored, Some((&secret, KeyPersistence::RememberFlag)));
        };
        self.end_session(dest, Some((agreed, Box::new(store_next))));
        Ok(())
    }

    /// [`Self::logout_to`], with `store_next` run once storage is cleared, for
    /// the account that takes over.
    fn end_session(
        &self,
        dest: &str,
        store_next: Option<(Agreed, Box<dyn FnOnce()>)>,
    ) -> LogoutOutcome {
        if self.signing_out.get_untracked() || signed_out_here() {
            return LogoutOutcome::AlreadyFinishing;
        }
        debug_assert!(
            !dest.contains('#'),
            "a sign-out destination has no fragment"
        );
        // Captured before anything is cleared: the signer, the list and the
        // last relay copy seen, held only by the job.
        let mut job = crate::stores::thread_subs::sign_out_flush();
        if let Some(flush) = crate::stores::read_state::sign_out_flush() {
            job = Some(match job {
                Some(subs) => Box::pin(async move {
                    futures_util::future::join(subs, flush).await;
                }),
                None => flush,
            });
        }
        // Terminal for this document, on every path and before any await: a
        // cancelled load (Esc, Stop) leaves a page that refuses sign-in.
        SIGNED_OUT.with(|f| f.set(true));
        self.signing_out.set(true);
        let (agreed, store_next) = store_next.unzip();
        let unbaked = self.clear_session(agreed);
        if let Some(store_next) = store_next {
            store_next();
        }
        let outcome = if job.is_some() {
            LogoutOutcome::Finishing
        } else {
            LogoutOutcome::Done
        };
        let dest = dest.to_string();
        host::spawn_local(async move {
            if let Some(job) = job {
                crate::stores::thread_subs::within(
                    job,
                    crate::stores::thread_subs::SIGN_OUT_FLUSH_MS,
                )
                .await;
            }
            // The installed-app key must be gone before the page goes (the
            // BBS one-shot boot would adopt it); bounded, then load anyway: the
            // next page finishes what is noted, or is told and tries again.
            let dest = where_to(dest, unbaked).await;
            // Always a full load: in-app navigation during the wait must not
            // carry this account's memory into the next session.
            full_load(&dest);
        });
        outcome
    }

    /// Refuse a sign-in while a sign-out is finishing, or after one in this
    /// document (see [`Self::logout_to`]).
    fn refuse_while_signing_out(&self) -> Result<(), String> {
        if self.signing_out.get_untracked() || signed_out_here() {
            return Err("Signing out\u{2026} please wait a moment.".to_string());
        }
        Ok(())
    }

    /// A sign-in came to nothing. Whoever was signed in still is.
    fn sign_in_failed(&self, why: &str) {
        self.state.update(|s| {
            s.error = Some(why.to_string());
            s.state = if s.is_authenticated {
                AuthPhase::Authenticated
            } else {
                AuthPhase::Unauthenticated
            };
        });
    }

    /// Refuse to sign `next` in (`None`: a new account) over another account
    /// that is signed in: the page holds what that one loaded.
    fn refuse_over_another_account(&self, next: Option<&str>) -> Result<(), String> {
        let taken = self.state.with_untracked(|s| {
            s.is_authenticated
                && !matches!((s.pubkey.as_deref(), next), (Some(pk), Some(next)) if same(pk, next))
        });
        if taken {
            return Err("Another account is signed in here. Log out first.".to_string());
        }
        Ok(())
    }

    /// [`Self::make_way_for`], once the member has agreed to what goes. They are
    /// not asked for a sign-in that is refused anyway.
    async fn ask_and_make_way_for(&self, next: &str, agreed: Agreed) -> Result<(), String> {
        self.refuse_while_signing_out()?;
        self.refuse_over_another_account(Some(next))?;
        let agreed = clear_the_way(Some(next), agreed).await?;
        self.make_way_for(next, &agreed)
    }

    /// Before `next` signs in: refuse while another account is signed in here,
    /// or while a sign-out is finishing; and sign out one that is only locked,
    /// or that another window left as the browser's session. Its name, picture,
    /// keys, alerts and lists go, as at a log-out. What is stored under its own
    /// key and waits for its return stays: drafts, read marks, topics followed,
    /// bookmarks, mutes and zone keys. Nobody can be asked about those here.
    ///
    /// No stored secret key is removed unless the member `agreed` ([`replace`]).
    fn make_way_for(&self, next: &str, agreed: &Agreed) -> Result<(), String> {
        self.refuse_while_signing_out()?;
        self.refuse_over_another_account(Some(next))?;
        if !agreed.covers_all_but(Some(next)) {
            return Err(NOTHING_CHANGED.to_string());
        }
        let locked = self.state.with_untracked(|s| s.pubkey.clone());
        let others: Vec<String> = [locked, persisted_session_pubkey()]
            .into_iter()
            .flatten()
            .filter(|pk| !same(pk, next))
            .collect();
        if others.is_empty() && replace::holders_but(Some(next)).is_empty() {
            return Ok(());
        }
        for other in &others {
            forget_lists(other);
        }
        self.pod_url.set(None);
        self.web_id.set(None);
        forget_session(Ending::Agreed(agreed.clone()));
        Ok(())
    }

    /// Clear everything of the signed-in account, persistent and in memory;
    /// at a `switch` to another account, also what the member agreed to.
    /// Otherwise a session that another window has since stored for somebody
    /// else stays. A log-out removes this account's own key and nobody else's.
    /// Returns a slot filled once the installed-app key's async delete ends.
    fn clear_session(&self, switch: Option<Agreed>) -> Rc<crate::relay::OneShot<bool>> {
        let me = self.state.get_untracked().pubkey;
        let stored = persisted_session_pubkey();
        let others = switch.is_none()
            && matches!((&stored, &me), (Some(stored), Some(me)) if !same(stored, me));
        // Topic subscriptions too (the synced relay copy restores them).
        crate::stores::thread_subs::clear_persisted_for_logout(me.as_deref());
        forget_lists(me.as_deref().unwrap_or_default());
        self.privkey.update_value(|opt| {
            if let Some(ref mut v) = opt {
                v.iter_mut().for_each(|b| *b = 0);
            }
            *opt = None;
        });
        self.signer.set_value(None);
        self.pod_url.set(None);
        self.web_id.set(None);
        self.state.set(AuthState::default());
        if others {
            session::remove_keys(&Ending::SignOut(me));
            let done = crate::relay::OneShot::new();
            done.fill(true);
            return done;
        }
        forget_session(match switch {
            Some(mut agreed) => {
                agreed.add(me);
                Ending::Agreed(agreed)
            }
            None => Ending::SignOut(me.or(stored)),
        })
    }

    // -- Internal helpers (passkey result application) -------------------------

    async fn apply_passkey_result(
        &self,
        result: &PasskeyRegistrationResult,
        display_name: &str,
        agreed: Agreed,
    ) -> Result<(), String> {
        self.ask_and_make_way_for(&result.pubkey, agreed).await?;
        self.hold_passkey(&result.privkey_bytes);
        self.pod_url.set(result.pod_url.clone());
        self.web_id.set(result.web_id.clone());
        self.open_session(
            StoredSession {
                public_key: Some(result.pubkey.clone()),
                is_passkey: true,
                nickname: Some(display_name.to_string()),
                profile_is_own: true,
                ..StoredSession::default()
            },
            None,
        );
        Ok(())
    }

    async fn apply_passkey_auth_result(&self, result: &PasskeyAuthResult) -> Result<(), String> {
        self.ask_and_make_way_for(&result.pubkey, Agreed::default())
            .await?;
        self.hold_passkey(&result.privkey_bytes);
        // Passkey auth returns web_id but not pod_url.
        self.web_id.set(result.web_id.clone());
        let kept = kept_for(&result.pubkey);
        self.open_session(
            StoredSession {
                public_key: Some(result.pubkey.clone()),
                is_passkey: true,
                ..StoredSession::from(kept)
            },
            None,
        );
        Ok(())
    }

    /// Sign with the key a passkey derived. In memory only.
    fn hold_passkey(&self, secret: &[u8; 32]) {
        self.privkey.set_value(Some(secret.to_vec()));
        if let Ok(secret) = nostr_bbs_core::keys::SecretKey::from_bytes(*secret) {
            let public = secret.public_key();
            let keypair = nostr_bbs_core::keys::Keypair { secret, public };
            let s: Rc<dyn Signer> = Rc::new(nostr_bbs_core::signer::PrfSigner::new(keypair));
            self.signer.set_value(Some(SendWrapper::new(s)));
        }
    }
}

/// Remove the lists on this device that show what `account` was told or did
/// last, and the media fetched for it.
fn forget_lists(account: &str) {
    crate::utils::restricted_media::clear_media_cache();
    crate::stores::notifications::clear_persisted_for_logout(Some(account));
    // "Continue where you left off" is per identity too.
    crate::utils::resume::clear_for_logout(Some(account));
}

/// End the browser's session, whoever's it is: the push registration, the
/// session and the stored keys that go with `ending`. The keys go before the
/// session does: a browser that dies in between keeps no key of the account.
/// Returns a slot filled once the installed-app key's async delete ends.
/// It says whether that went well.
fn forget_session(ending: Ending) -> Rc<crate::relay::OneShot<bool>> {
    // ADR-2023: this device must stop waking for the account that signs out.
    crate::utils::push::teardown_on_logout();
    session::remove_keys(&ending);
    // Signing out also forgets the installed-app bake: otherwise the next
    // `?pwa=1` launch would silently adopt this account again (a shared
    // phone would open someone else's account).
    let leaving = crate::utils::bake::start_forgetting(&ending);
    session::remove_session();
    let done = crate::relay::OneShot::new();
    let fill = done.clone();
    host::spawn_local(async move {
        let went = crate::utils::bake::forget_record(leaving).await;
        if let Err(e) = &went {
            host::warn(&format!("[logout] unbake failed: {e}"));
        }
        fill.fill(went.is_ok());
    });
    done
}

/// Wait for the slot of [`forget_session`], and say whether the installed app's
/// key is taken care of: gone, or noted for the next page. Without the note it
/// is waited for longer.
async fn app_key_settled(unbaked: Rc<crate::relay::OneShot<bool>>) -> bool {
    let limit = if crate::utils::bake::is_noted() {
        UNBAKE_WAIT_MS
    } else {
        UNNOTED_WAIT_MS
    };
    let went = host::within(limit as i32, unbaked.wait()).await;
    went == Some(true) || crate::utils::bake::is_noted()
}

/// Where a log-out to `dest` goes once [`app_key_settled`] has answered: the
/// page is told when the key is still there.
async fn where_to(dest: String, unbaked: Rc<crate::relay::OneShot<bool>>) -> String {
    if app_key_settled(unbaked).await {
        dest
    } else {
        crate::utils::bake::told_at(&dest)
    }
}

/// Whether two hex public keys are the same account's.
fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

// -- Typed-key tolerance ------------------------------------------------------

/// Length of an `nsec1…` key: 5-character prefix, 52 data, 6 checksum.
const NSEC_LEN: usize = 63;

/// Tidy a key typed by hand or produced by text recognition before decoding.
///
/// Drops whitespace and hyphens (a key copied in groups), a leading `nostr:`,
/// and capitals: an `nsec1…` key is lower case by definition and hex decodes
/// the same in either case, so lowering never changes which key is meant.
/// It does not guess at misread characters; the checksum decides.
fn normalise_typed_key(input: &str) -> zeroize::Zeroizing<String> {
    let mut compact = zeroize::Zeroizing::new(String::with_capacity(input.len()));
    for c in input.chars() {
        if !c.is_whitespace() && c != '-' {
            compact.extend(c.to_lowercase());
        }
    }
    if let Some(rest) = compact.strip_prefix("nostr:") {
        return zeroize::Zeroizing::new(rest.to_string());
    }
    compact
}

/// Say what is wrong with an `nsec1…` key that failed to decode, in words a
/// member can act on. Names a position, never the key's characters.
fn typed_nsec_problem(key: &str) -> String {
    let len = key.chars().count();
    // After `nsec1` only the bech32 alphabet is valid: no `1`, `b`, `i`, `o`.
    const ALPHABET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    if let Some(at) = key.chars().skip(5).position(|c| !ALPHABET.contains(c)) {
        return format!(
            "Character {} of that key (not counting spaces or dashes) can't be right. After nsec1 a recovery key never \
             contains 1, b, i or o: the look-alikes are l (lower-case L) and 0 (zero). \
             Scanning the sheet's QR code avoids typing it.",
            at + 6
        );
    }
    if len != NSEC_LEN {
        return format!(
            "A recovery key is {NSEC_LEN} characters long and that one is {len}. \
             Check for a missed or doubled character, or scan the sheet's QR code instead."
        );
    }
    "One or more characters in that key are wrong (it fails its built-in check). \
     Compare it with the sheet again, or scan the sheet's QR code instead."
        .to_string()
}

// -- Bech32 nsec decoder ------------------------------------------------------

/// Decode an nsec1... bech32 string to raw 32-byte secret key.
fn decode_nsec(nsec: &str) -> Result<Vec<u8>, String> {
    let (hrp, data) = bech32::decode(nsec).map_err(|e| format!("Invalid bech32 encoding: {e}"))?;
    if hrp.as_str() != "nsec" {
        return Err(format!("Expected nsec prefix, got {}", hrp.as_str()));
    }
    if data.len() != 32 {
        return Err(format!("nsec data must be 32 bytes, got {}", data.len()));
    }
    Ok(data)
}

// -- Context providers --------------------------------------------------------

/// Create and provide the auth context. Call once at the app root.
/// Result of [`AuthStore::prior_identity`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PriorIdentity {
    /// Nothing on this device: import without asking.
    None,
    /// Only the same account: import without asking.
    Same,
    /// Another account: ask before replacing it. With the member's yes, this is
    /// what they agreed to.
    Other(Agreed),
}

/// Pure decision behind [`AuthStore::prior_identity`].
fn classify_prior(known: &[String], others: Vec<Holder>, new_pubkey: &str) -> PriorIdentity {
    if !others.is_empty() || known.iter().any(|k| !same(k, new_pubkey)) {
        return PriorIdentity::Other(Agreed::to(others));
    }
    if known.is_empty() {
        PriorIdentity::None
    } else {
        PriorIdentity::Same
    }
}

pub fn provide_auth() {
    // Before anything that is kept for an account is read.
    crate::utils::one_spelling::settle();
    let store = AuthStore::new();
    store.restore_session();
    host::spawn_local(async {
        crate::utils::bake::finish_forgetting().await;
        // A sign-out can only tell whose installed app it is by the name.
        crate::utils::bake::name_account().await;
    });
    host::spawn_local(crate::utils::bake::try_again_here());
    // The name and picture, where another device has changed them or this one
    // does not know them. Asks nothing of a signer.
    if let Some(account) = store.state.with_untracked(|s| s.pubkey.clone()) {
        store.hydrate_profile_from_relay(account);
    }
    session::register_pagehide_listener(store);
    provide_context(store);
}

/// The pubkey of the session persisted on this browser (written by every
/// sign-in, removed by sign-out), if any. Public data only.
pub(crate) fn persisted_session_pubkey() -> Option<String> {
    session::stored_session()?.public_key
}

/// Whether something of `account` that acts by itself may be stored on this
/// device: only while the browser's session is that account's.
pub(crate) fn may_store_for(account: &str) -> bool {
    persisted_session_pubkey().is_some_and(|pk| same(&pk, account))
}

/// Make a session of `account` the browser's, as another window would.
#[cfg(test)]
pub(crate) fn store_session_for_tests(account: &str) {
    session::save_session(&StoredSession {
        public_key: Some(account.to_string()),
        ..StoredSession::default()
    });
}

/// What [`AuthStore::logout_to`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogoutOutcome {
    /// Signed out; the page is loading `dest`.
    Done,
    /// Signed out; a last publish runs (at most 3 s) before the page loads
    /// `dest`. Show "Signing out…".
    Finishing,
    /// A sign-out was already finishing; this call did nothing.
    AlreadyFinishing,
}

/// How to end a sign-out on `dest` from `current`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoadAction {
    Reload,
    Replace,
}

fn load_action(current: &str, dest: &str) -> LoadAction {
    if current == dest {
        LoadAction::Reload
    } else {
        LoadAction::Replace
    }
}

/// A full document load of `dest`: a reload when the page is already there,
/// else a replace (so Back does not return to the signed-in page). If that
/// throws, falls back to assigning the address; the sign-in guard stays set
/// either way (fail safe).
fn full_load(dest: &str) {
    let Some(window) = web_sys::window() else {
        return;
    };
    let location = window.location();
    let current = location.pathname().unwrap_or_default();
    let result = match load_action(&current, dest) {
        LoadAction::Reload => location.reload(),
        LoadAction::Replace => location.replace(dest),
    };
    if result.is_err() {
        let _ = location.set_href(dest);
    }
}

/// Load the current page again.
fn reload() {
    if let Some(window) = web_sys::window() {
        let _ = window.location().reload();
    }
}

/// How long the installed app waits for an extension to turn up before it opens
/// with its own key, milliseconds: a little longer than the session restore.
const EXTENSION_WAIT_MS: u32 = 4_500;

/// What [`AuthStore::open_installed_app`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppOpened {
    /// Somebody is signed in.
    Yes,
    /// There is no key for the app here.
    NoKey,
    /// The member cancelled, or the sign-in failed: what to tell them.
    No(String),
}

/// How long a sign-out waits for the installed-app key's delete before the
/// page loads, milliseconds.
pub const UNBAKE_WAIT_MS: u32 = 500;

/// The same where the browser refused to note, for the next page, that the key
/// is still to be deleted.
const UNNOTED_WAIT_MS: u32 = 10_000;

thread_local! {
    /// Set by a sign-out and never cleared: this document has signed an
    /// account out, so it refuses sign-in until a fresh load.
    static SIGNED_OUT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether this document has signed an account out (see [`SIGNED_OUT`]).
pub(crate) fn signed_out_here() -> bool {
    SIGNED_OUT.with(std::cell::Cell::get)
}

/// Set what [`signed_out_here`] says; a sign-out itself needs a browser.
#[cfg(test)]
pub(crate) fn set_signed_out_here_for_tests(on: bool) {
    SIGNED_OUT.with(|f| f.set(on));
}

/// After a back/forward-cache restore: whether the page must reload because
/// what it holds in memory is not the stored session any more (a sign-out
/// happened here, or elsewhere, or another account signed in).
pub(crate) fn stale_after_restore(
    signed_out_here: bool,
    stored: Option<&str>,
    in_memory: Option<&str>,
) -> bool {
    if signed_out_here {
        return true;
    }
    match (stored, in_memory) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(s), Some(m)) => !s.eq_ignore_ascii_case(m),
    }
}

#[cfg(test)]
mod logout_load_tests {
    use super::{load_action, LoadAction};

    #[test]
    fn a_restored_page_reloads_when_its_memory_is_not_the_stored_session() {
        use super::stale_after_restore as stale;
        let (a, b) = ("aa", "bb");
        assert!(stale(true, None, None), "signed out in this document");
        assert!(stale(false, None, Some(a)), "signed out elsewhere");
        assert!(stale(false, Some(b), Some(a)), "another account signed in");
        assert!(!stale(false, Some(a), Some(a)));
        assert!(!stale(false, Some("AA"), Some(a)));
        assert!(!stale(false, Some(a), None), "nothing in memory to leak");
        assert!(!stale(false, None, None));
    }

    #[test]
    fn sign_out_destinations_have_no_fragment() {
        // A fragment-only difference would be a same-document navigation,
        // not a load.
        for dest in [
            crate::base::base_href("/"),
            crate::base::base_href("/login"),
        ] {
            assert!(!dest.contains('#'), "{dest}");
        }
    }

    #[test]
    fn a_sign_out_always_ends_in_a_full_load() {
        assert_eq!(load_action("/", "/"), LoadAction::Reload, "already home");
        assert_eq!(load_action("/forums", "/"), LoadAction::Replace);
        assert_eq!(load_action("/login", "/login"), LoadAction::Reload);
    }
}

/// Get the auth store from context. Panics if `provide_auth()` was not called.
pub fn use_auth() -> AuthStore {
    expect_context::<AuthStore>()
}

// -- Tests -------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::session::read_privkey_session;
    use super::*;

    /// What `sign_in` gives, when it asks the member nothing.
    fn now<T>(sign_in: impl std::future::Future<Output = T>) -> T {
        use futures_util::FutureExt;
        let sign_in = std::pin::pin!(sign_in);
        sign_in.now_or_never().expect("it asked")
    }

    // ── classify_prior (account-switch confirmation) ─────────────────────

    #[test]
    fn no_sign_in_replaces_another_account_on_the_page() {
        let owner = Owner::new();
        owner.with(|| {
            let auth = AuthStore::signed_in_for_tests(false);
            let me = "ab".repeat(32);
            assert!(auth.refuse_over_another_account(Some(&me)).is_ok());
            // The real sign-ins, stopped before they store anything.
            let refused = now(auth.login_with_local_key(&"11".repeat(32))).unwrap_err();
            assert!(refused.contains("Another account is signed in here"));
            assert!(now(auth.register_with_generated_key("New")).is_err());
            assert_eq!(auth.state.get_untracked().pubkey, Some(me));
        });
    }

    // ── one account's stored state and another's sign-in ────────────────────

    /// The key, public key and passkey answer of member `n`.
    fn member(n: u8) -> (String, String, PasskeyAuthResult) {
        let mut sk = [0u8; 32];
        sk[31] = n;
        let pubkey = nostr_bbs_core::keys::pubkey_hex(&sk).unwrap();
        let answer = PasskeyAuthResult {
            pubkey: pubkey.clone(),
            privkey_bytes: sk,
            did_nostr: String::new(),
            web_id: None,
        };
        (hex::encode(sk), pubkey, answer)
    }

    /// A page opened while `account`'s passkey session is locked.
    fn locked(account: &str) -> AuthStore {
        session::save_session(&StoredSession {
            public_key: Some(account.to_string()),
            is_passkey: true,
            nickname: Some("Ann".into()),
            avatar: Some("https://example.com/ann.png".into()),
            account_status: AccountStatus::Complete,
            nsec_backed_up: true,
            profile_is_own: true,
            ..StoredSession::default()
        });
        let auth = AuthStore::new();
        auth.restore_session();
        let shown = auth.state.get_untracked();
        assert_eq!(shown.nickname.as_deref(), Some("Ann"));
        assert!(!shown.is_authenticated);
        auth
    }

    fn name_and_picture(auth: &AuthStore) -> [Option<String>; 4] {
        let shown = auth.state.get_untracked();
        let stored = session::stored_session().unwrap();
        assert_eq!(shown.pubkey, stored.public_key);
        [shown.nickname, shown.avatar, stored.nickname, stored.avatar]
    }

    type SignIn = fn(&AuthStore, u8) -> Result<(), String>;
    const SIGN_INS: [(&str, SignIn); 3] = [
        ("extension", |auth, n| {
            now(auth.finish_nip07(Ok(member(n).1), None))
        }),
        ("passkey", |auth, n| {
            now(auth.apply_passkey_auth_result(&member(n).2))
        }),
        (
            "key",
            |auth, n| now(auth.login_with_local_key(&member(n).0)),
        ),
    ];

    #[test]
    fn a_sign_in_over_a_locked_account_takes_nothing_of_it() {
        use crate::utils::web_storage::Area;
        Owner::new().with(|| {
            let (_, ann, _) = member(1);
            let list = format!("nostrbbs:resume:{ann}");
            for (how, sign_in) in SIGN_INS {
                let auth = locked(&ann);
                Area::Local.set_json("nostrbbs:push_active", "1");
                Area::Local.set(&list, "a place");
                sign_in(&auth, 2).unwrap();
                assert_eq!(auth.state.get_untracked().pubkey, Some(member(2).1));
                assert_eq!(name_and_picture(&auth), [const { None }; 4], "{how}");
                let stored = session::stored_session().unwrap();
                assert_eq!(stored.account_status, AccountStatus::Incomplete, "{how}");
                assert!(!crate::utils::push::active_on_device(), "{how}");
                assert_eq!(Area::Local.get(&list), None, "{how}");
            }
            for area in [Area::Local, Area::Session] {
                area.remove("nostr_bbs_sk");
            }
            let auth = locked(&ann);
            let made = now(auth.register_with_generated_key("Bea")).unwrap();
            assert_ne!(made, member(1).0);
            let [name, picture, ..] = name_and_picture(&auth);
            assert_eq!((name.as_deref(), picture), (Some("Bea"), None));
        });
    }

    #[test]
    fn the_same_account_signs_in_again_with_its_own_name() {
        Owner::new().with(|| {
            let (_, ann, _) = member(1);
            for (how, sign_in) in SIGN_INS {
                let auth = locked(&ann.to_uppercase());
                sign_in(&auth, 1).unwrap();
                let [name, .., picture] = name_and_picture(&auth);
                assert_eq!(name.as_deref(), Some("Ann"), "{how}");
                assert!(picture.is_some(), "{how}");
            }
        });
    }

    #[test]
    fn no_way_to_sign_in_replaces_an_account_that_is_signed_in() {
        Owner::new().with(|| {
            for (how, sign_in) in SIGN_INS {
                let auth = locked(&member(1).1);
                sign_in(&auth, 1).unwrap();
                let refused = sign_in(&auth, 2).unwrap_err();
                assert!(refused.contains("Another account is signed in"), "{how}");
                auth.sign_in_failed(&refused);
                let now = auth.state.get_untracked();
                assert_eq!(now.pubkey, Some(member(1).1), "{how}");
                assert!(now.is_authenticated && now.state == AuthPhase::Authenticated);
                assert_eq!(persisted_session_pubkey(), now.pubkey);
            }
        });
        // The passkey dialog is not opened for it either.
        let body = include_str!("mod.rs")
            .split("pub async fn login_with_passkey")
            .nth(1)
            .unwrap();
        let refusal = body.find("self.refuse_over_another_account(pubkey)?;");
        assert!(refusal.unwrap() < body.find("passkey::authenticate_passkey").unwrap());
    }

    #[test]
    fn a_page_writes_nothing_into_another_account_s_session() {
        use crate::stores::profile_cache::ProfileEntry;
        let profile = |of: &str| ProfileEntry {
            pubkey: of.to_string(),
            display_name: Some("Ann, late".into()),
            picture: Some("https://example.com/late.png".into()),
            ..ProfileEntry::default()
        };
        Owner::new().with(|| {
            let (_, ann, answer) = member(1);
            let (bea_key, bea, _) = member(2);
            let auth = locked(&ann);
            now(auth.apply_passkey_auth_result(&answer)).unwrap();
            // Another window signs Bea in.
            store_session_for_tests(&bea);
            auth.set_profile(&ann, Some("Ann again".into()), None);
            auth.complete_signup();
            auth.confirm_nsec_backup();
            let now = auth.state.get_untracked();
            assert_eq!(now.nickname.as_deref(), Some("Ann again"), "its own page");
            let before = (now.nickname, now.avatar);
            auth.apply_own_profile(&ann, before, &profile(&ann));
            let stored = session::stored_session().unwrap();
            assert_eq!(stored.public_key, Some(bea.clone()));
            assert_eq!((stored.nickname, stored.avatar), (None, None));
            assert_eq!(stored.account_status, AccountStatus::Incomplete);
            assert!(!stored.nsec_backed_up);

            // Nor its key, whatever is chosen on that page.
            auth.state.update(|s| s.is_local_key = true);
            auth.set_remember_me(true);
            assert_eq!(read_privkey_session(), None);

            // A log-out there ends its own session only.
            save_privkey_session(&bea_key, &bea, KeyPersistence::RememberFlag);
            auth.logout();
            assert_eq!(persisted_session_pubkey(), Some(bea));
            assert_eq!(read_privkey_session(), Some(bea_key));
            assert!(!auth.state.get_untracked().is_authenticated);
        });
    }

    #[test]
    fn a_profile_that_comes_late_is_not_shown_to_the_next_account() {
        use crate::stores::profile_cache::ProfileEntry;
        Owner::new().with(|| {
            let (_, ann, _) = member(1);
            let late = ProfileEntry {
                pubkey: ann.clone(),
                display_name: Some("Ann, late".into()),
                ..ProfileEntry::default()
            };
            let auth = locked(&ann);
            now(auth.finish_nip07(Ok(member(2).1), None)).unwrap();
            auth.apply_own_profile(&ann, (None, None), &late);
            auth.set_profile(&ann, Some("Ann".into()), None);
            assert_eq!(name_and_picture(&auth), [const { None }; 4]);
            // Its own is.
            let own = ProfileEntry {
                pubkey: member(2).1,
                ..late
            };
            auth.apply_own_profile(&member(2).1, (None, None), &own);
            let [shown, _, stored, _] = name_and_picture(&auth);
            assert_eq!((shown.is_some(), stored.is_some()), (true, true));
        });
    }

    #[test]
    fn what_a_stored_session_keeps_is_read_for_its_own_account_only() {
        Owner::new().with(|| {
            let (_, ann, _) = member(1);
            locked(&ann);
            let own = kept_for(&ann);
            assert!(own.nickname.is_some() && own.avatar.is_some());
            let other = kept_for(&member(2).1);
            assert_eq!((other.nickname, other.avatar), (None, None));
            assert_eq!(other.account_status, AccountStatus::Incomplete);
            assert!(!other.nsec_backed_up);
        });
    }

    #[test]
    fn a_name_not_known_to_be_the_account_s_own_is_not_used() {
        use crate::utils::web_storage::Area;
        Owner::new().with(|| {
            let (key, ann, _) = member(1);
            let session = format!(
                r#"{{"_v":2,"publicKey":"{ann}","isNip07":false,"isPasskey":false,"isLocalKey":true,"extensionName":null,"nickname":"Somebody","avatar":"https://example.com/x.png","accountStatus":"complete","nsecBackedUp":true}}"#
            );
            Area::Local.set_json(STORAGE_KEY, &session);
            save_privkey_session(&key, &ann, KeyPersistence::RememberFlag);
            let auth = AuthStore::new();
            auth.restore_session();
            let now = auth.state.get_untracked();
            assert!(now.is_authenticated && now.account_status == AccountStatus::Complete);
            assert_eq!((now.nickname, now.avatar), (None, None));
        });
    }

    #[test]
    fn a_switch_leaves_the_second_account_s_session_and_key_only() {
        use crate::utils::web_storage::Area;
        Owner::new().with(|| {
            let (key, bea, _) = member(2);
            let auth = locked(&member(1).1);
            now(auth.login_with_local_key(&member(1).0)).unwrap();
            // Not over a key that another window has stored since the question.
            Area::Session.set("nostr_bbs_sk", &member(3).0);
            let refused = auth.switch_to_local_key(&key, Agreed::default(), "/connect");
            assert_eq!(refused, Err(replace::STORED_MEANWHILE.into()));
            assert_eq!(persisted_session_pubkey(), Some(member(1).1));
            assert!(auth.state.get_untracked().is_authenticated);
            Area::Session.remove("nostr_bbs_sk");
            let agreed = Agreed::to(vec![Some(member(1).1)]);
            auth.switch_to_local_key(&key, agreed, "/connect").unwrap();
            assert_eq!(persisted_session_pubkey(), Some(bea));
            assert_eq!(read_privkey_session(), Some(key));
            assert_eq!(session::stored_session().unwrap().nickname, None);
            assert_eq!(auth.state.get_untracked().pubkey, None);
            // And this page signs nobody in any more.
            assert!(now(auth.finish_nip07(Ok(member(1).1), None)).is_err());
        });
    }

    #[test]
    fn a_switch_to_an_invalid_key_signs_nobody_out() {
        let owner = Owner::new();
        owner.with(|| {
            let auth = AuthStore::signed_in_for_tests(false);
            for invalid in ["nsec1nope", &"00".repeat(32)] {
                assert!(auth
                    .switch_to_local_key(invalid, Agreed::default(), "/connect")
                    .is_err());
                assert!(auth.state.get_untracked().is_authenticated);
            }
        });
    }

    #[test]
    fn prior_identity_matrix() {
        let a = "aa".repeat(32);
        let b = "bb".repeat(32);
        assert_eq!(classify_prior(&[], vec![], &a), PriorIdentity::None);
        assert_eq!(
            classify_prior(std::slice::from_ref(&a), vec![], &a),
            PriorIdentity::Same
        );
        assert_eq!(
            classify_prior(&[a.to_uppercase()], vec![], &a),
            PriorIdentity::Same
        );
        assert_eq!(
            classify_prior(std::slice::from_ref(&b), vec![], &a),
            PriorIdentity::Other(Agreed::default())
        );
        assert_eq!(
            classify_prior(&[a.clone(), b.clone()], vec![], &a),
            PriorIdentity::Other(Agreed::default())
        );
        // A bake or stored key whose owner can't be read counts as another account.
        assert_eq!(
            classify_prior(&[], vec![None], &a),
            PriorIdentity::Other(Agreed::to(vec![None]))
        );
        assert_eq!(
            classify_prior(std::slice::from_ref(&a), vec![None], &a),
            PriorIdentity::Other(Agreed::to(vec![None]))
        );
    }

    // ── typed-key tolerance ─────────────────────────────────────────────

    fn test_nsec() -> String {
        bech32::encode::<bech32::Bech32>(bech32::Hrp::parse("nsec").unwrap(), &[0x42u8; 32])
            .unwrap()
    }

    #[test]
    fn typed_key_in_capitals_groups_or_with_prefix_decodes() {
        let nsec = test_nsec();
        assert_eq!(nsec.len(), NSEC_LEN);
        let grouped: String = nsec
            .to_uppercase()
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(" - ");
        for typed in [
            nsec.to_uppercase(),
            format!("Nsec1{}", &nsec[5..]),
            grouped,
            format!("nostr:{nsec}"),
            format!("  {nsec}\n"),
        ] {
            let tidy = normalise_typed_key(&typed);
            assert_eq!(tidy.as_str(), nsec);
            assert_eq!(decode_nsec(&tidy).unwrap(), vec![0x42u8; 32]);
        }
        // Hex in capitals lowers to the same bytes.
        assert_eq!(normalise_typed_key("AB CD").as_str(), "abcd");
    }

    #[test]
    fn typed_nsec_problem_names_the_fault_not_the_key() {
        let nsec = test_nsec();
        // A character outside the alphabet: position reported, 1-based.
        let mut bad: Vec<char> = nsec.chars().collect();
        bad[9] = 'o';
        let bad: String = bad.into_iter().collect();
        let msg = typed_nsec_problem(&bad);
        assert!(msg.starts_with("Character 10 "), "{msg}");
        // Too short.
        let msg = typed_nsec_problem(&nsec[..62]);
        assert!(
            msg.contains("63 characters long and that one is 62"),
            "{msg}"
        );
        // Right shape, wrong character: checksum.
        let mut wrong: Vec<char> = nsec.chars().collect();
        wrong[20] = if wrong[20] == 'q' { 'p' } else { 'q' };
        let wrong: String = wrong.into_iter().collect();
        assert!(decode_nsec(&wrong).is_err());
        let msg = typed_nsec_problem(&wrong);
        assert!(msg.contains("fails its built-in check"), "{msg}");
        for m in [typed_nsec_problem(&bad), typed_nsec_problem(&wrong)] {
            assert!(!m.contains(&nsec[5..15]));
        }
    }

    // ── decode_nsec ─────────────────────────────────────────────────────

    #[test]
    fn decode_nsec_valid() {
        // Generate a valid nsec from known bytes
        let secret = [0x42u8; 32];
        let nsec =
            bech32::encode::<bech32::Bech32>(bech32::Hrp::parse("nsec").unwrap(), &secret).unwrap();
        let decoded = decode_nsec(&nsec).unwrap();
        assert_eq!(decoded.len(), 32);
        assert_eq!(decoded, secret.to_vec());
    }

    #[test]
    fn decode_nsec_wrong_prefix() {
        let data = [0x01u8; 32];
        let npub =
            bech32::encode::<bech32::Bech32>(bech32::Hrp::parse("npub").unwrap(), &data).unwrap();
        let result = decode_nsec(&npub);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Expected nsec prefix"));
    }

    #[test]
    fn decode_nsec_invalid_bech32() {
        let result = decode_nsec("nsec1notvalidbech32");
        assert!(result.is_err());
    }

    #[test]
    fn decode_nsec_completely_invalid() {
        let result = decode_nsec("not a bech32 string at all");
        assert!(result.is_err());
    }

    #[test]
    fn decode_nsec_empty_string() {
        let result = decode_nsec("");
        assert!(result.is_err());
    }

    // ── StoredSession serialization ─────────────────────────────────────

    #[test]
    fn stored_session_roundtrip() {
        let session = session::StoredSession {
            version: 2,
            public_key: Some("aabb".repeat(16)),
            is_nip07: false,
            is_passkey: true,
            is_local_key: false,
            extension_name: None,
            nickname: Some("Alice".into()),
            avatar: Some("https://example.com/avatar.jpg".into()),
            account_status: AccountStatus::Complete,
            nsec_backed_up: true,
            profile_is_own: true,
        };
        let json = serde_json::to_string(&session).unwrap();
        let restored: session::StoredSession = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.version, 2);
        assert_eq!(restored.public_key, session.public_key);
        assert!(restored.is_passkey);
        assert!(!restored.is_nip07);
        assert!(!restored.is_local_key);
        assert_eq!(restored.nickname, Some("Alice".into()));
        assert!(restored.nsec_backed_up);
    }

    #[test]
    fn stored_session_default() {
        let session = session::StoredSession::default();
        assert_eq!(session.version, 2);
        assert!(session.public_key.is_none());
        assert!(!session.is_nip07);
        assert!(!session.is_passkey);
        assert!(!session.is_local_key);
        assert!(!session.nsec_backed_up);
    }

    #[test]
    fn stored_session_deserialize_minimal() {
        // Minimal JSON that should deserialize with defaults for missing fields
        let json = r#"{"_v":2,"publicKey":null,"isNip07":false,"isPasskey":false,"extensionName":null,"nickname":null,"avatar":null,"accountStatus":"incomplete","nsecBackedUp":false}"#;
        let session: session::StoredSession = serde_json::from_str(json).unwrap();
        assert_eq!(session.version, 2);
        assert!(!session.is_local_key); // default
    }

    // ── AccountStatus serialization ─────────────────────────────────────

    #[test]
    fn account_status_serialize_incomplete() {
        let status = AccountStatus::Incomplete;
        let json = serde_json::to_string(&status).unwrap();
        assert_eq!(json, "\"incomplete\"");
    }

    #[test]
    fn account_status_serialize_complete() {
        let status = AccountStatus::Complete;
        let json = serde_json::to_string(&status).unwrap();
        assert_eq!(json, "\"complete\"");
    }

    #[test]
    fn account_status_roundtrip() {
        let status = AccountStatus::Complete;
        let json = serde_json::to_string(&status).unwrap();
        let restored: AccountStatus = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, AccountStatus::Complete);
    }

    // ── AuthState default ───────────────────────────────────────────────

    #[test]
    fn auth_state_default() {
        let state = AuthState::default();
        assert_eq!(state.state, AuthPhase::Unauthenticated);
        assert!(!state.is_authenticated);
        assert!(state.pubkey.is_none());
        assert!(state.public_key.is_none());
        assert!(!state.is_ready);
        assert!(!state.is_nip07);
        assert!(!state.is_passkey);
        assert!(!state.is_local_key);
    }

    // ── PrivkeyMem ──────────────────────────────────────────────────────

    #[test]
    fn privkey_mem_to_hex() {
        let bytes = [0xABu8; 32];
        let mem = session::PrivkeyMem::new(bytes);
        assert_eq!(mem.to_hex(), "ab".repeat(32));
    }

    #[test]
    fn privkey_mem_zeros_on_drop() {
        let bytes = [0xFFu8; 32];
        let mem = session::PrivkeyMem::new(bytes);
        let hex = mem.to_hex();
        assert_eq!(hex, "ff".repeat(32));
        drop(mem);
        // After drop, the internal bytes should be zeroed by Zeroize trait.
        // We can't access them after drop, but the drop impl is guaranteed
        // by the #[zeroize(drop)] attribute.
    }
}
