//! NIP-07: Browser Extension signing support.
//!
//! Provides JS interop with `window.nostr` (NIP-07 browser extensions like
//! nos2x, Alby, etc.) for pubkey retrieval and event signing without
//! exposing the private key to the web app.
//!
//! Also implements the [`nostr_bbs_core::signer::Signer`] trait via `Nip07Signer`
//! so extension sessions can be used uniformly with passkey/local-key sessions.

use async_trait::async_trait;
use nostr_bbs_core::signer::{Signer, SignerError};
use nostr_bbs_core::{NostrEvent, UnsignedEvent};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

thread_local! {
    static ANSWERED: std::cell::RefCell<Option<std::rc::Rc<dyn Fn()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `then` each time the extension signs or decrypts something other than a
/// relay sign-in, and so is there and unlocked. Replaces an earlier `then`.
pub(crate) fn when_it_answers(then: std::rc::Rc<dyn Fn()>) {
    ANSWERED.with(|a| *a.borrow_mut() = Some(then));
}

/// It has just done so.
pub(crate) fn it_answered() {
    let then = ANSWERED.with(|a| a.borrow().clone());
    if let Some(then) = then {
        then();
    }
}

/// Check if a NIP-07 browser extension is available (`window.nostr` exists).
pub fn has_nip07_extension() -> bool {
    if let Some(window) = web_sys::window() {
        match js_sys::Reflect::get(&window, &"nostr".into()) {
            Ok(val) => !val.is_undefined() && !val.is_null(),
            Err(_) => false,
        }
    } else {
        false
    }
}

/// Whether the installed NIP-07 extension exposes a usable NIP-44 interface
/// (`window.nostr.nip44` with callable `encrypt` **and** `decrypt`).
///
/// This is the exact capability required to read gift-wrapped DMs (kind-1059):
/// the seal is NIP-44-encrypted, so without it the DM inbox can never decrypt,
/// no matter how the session authenticates. A synchronous probe (no await) so a
/// view can gate a warning banner on it directly. Returns `false` when there is
/// no extension, no `nip44` object, or either primitive is missing/not a
/// function — i.e. deny-by-capability, matching what `nip07_nip44_decrypt`
/// would hit at runtime.
pub fn nip07_has_nip44() -> bool {
    let Some(window) = web_sys::window() else {
        return false;
    };
    let Ok(nostr) = js_sys::Reflect::get(&window, &"nostr".into()) else {
        return false;
    };
    if nostr.is_undefined() || nostr.is_null() {
        return false;
    }
    let Ok(nip44) = js_sys::Reflect::get(&nostr, &"nip44".into()) else {
        return false;
    };
    if nip44.is_undefined() || nip44.is_null() {
        return false;
    }
    let has_fn = |name: &str| {
        js_sys::Reflect::get(&nip44, &name.into())
            .ok()
            .map(|f| f.is_function())
            .unwrap_or(false)
    };
    has_fn("encrypt") && has_fn("decrypt")
}

/// Get the extension name if available (checks common extension identifiers).
pub fn get_extension_name() -> Option<String> {
    let window = web_sys::window()?;
    let nostr = js_sys::Reflect::get(&window, &"nostr".into()).ok()?;
    if nostr.is_undefined() || nostr.is_null() {
        return None;
    }
    // Try to read a name property (some extensions expose this)
    if let Ok(name) = js_sys::Reflect::get(&nostr, &"name".into()) {
        if let Some(s) = name.as_string() {
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    Some("NIP-07 Extension".to_string())
}

/// Get the public key from the NIP-07 extension.
///
/// Calls `window.nostr.getPublicKey()` which returns a Promise resolving
/// to a hex-encoded x-only public key string.
pub async fn nip07_get_pubkey() -> Result<String, String> {
    let window = web_sys::window().ok_or("No window object")?;
    let nostr =
        js_sys::Reflect::get(&window, &"nostr".into()).map_err(|_| "window.nostr not found")?;
    if nostr.is_undefined() || nostr.is_null() {
        return Err("NIP-07 extension not available".to_string());
    }

    let get_pk_fn = js_sys::Reflect::get(&nostr, &"getPublicKey".into())
        .map_err(|_| "getPublicKey not found on window.nostr")?;
    let get_pk_fn: js_sys::Function = get_pk_fn
        .dyn_into()
        .map_err(|_| "getPublicKey is not a function")?;

    let promise = get_pk_fn
        .call0(&nostr)
        .map_err(|e| format!("getPublicKey() call failed: {:?}", e))?;
    let promise: js_sys::Promise = promise
        .dyn_into()
        .map_err(|_| "getPublicKey() did not return a Promise")?;

    let result = JsFuture::from(promise)
        .await
        .map_err(|e| format!("getPublicKey() rejected: {:?}", e))?;

    let mut pubkey = result
        .as_string()
        .ok_or_else(|| "getPublicKey() did not return a string".to_string())?;
    pubkey.make_ascii_lowercase();
    Ok(pubkey)
}

/// Sign an unsigned Nostr event using the NIP-07 extension.
///
/// Passes the unsigned event fields to `window.nostr.signEvent()`, which
/// computes the event ID, signs with the extension's private key, and
/// returns a fully signed `NostrEvent`.
pub async fn nip07_sign_event(
    event: &UnsignedEvent,
    session_pubkey: &str,
) -> Result<NostrEvent, String> {
    let window = web_sys::window().ok_or("No window object")?;
    let nostr =
        js_sys::Reflect::get(&window, &"nostr".into()).map_err(|_| "window.nostr not found")?;
    if nostr.is_undefined() || nostr.is_null() {
        return Err("NIP-07 extension not available".to_string());
    }

    // Build the unsigned event JS object (NIP-07 expects {kind, content, tags, created_at})
    let event_json =
        serde_json::to_string(event).map_err(|e| format!("Failed to serialize event: {e}"))?;
    let event_js: JsValue =
        js_sys::JSON::parse(&event_json).map_err(|_| "Failed to parse event as JS object")?;

    let sign_fn = js_sys::Reflect::get(&nostr, &"signEvent".into())
        .map_err(|_| "signEvent not found on window.nostr")?;
    let sign_fn: js_sys::Function = sign_fn
        .dyn_into()
        .map_err(|_| "signEvent is not a function")?;

    let promise = sign_fn
        .call1(&nostr, &event_js)
        .map_err(|e| format!("signEvent() call failed: {:?}", e))?;
    let promise: js_sys::Promise = promise
        .dyn_into()
        .map_err(|_| "signEvent() did not return a Promise")?;

    let result = JsFuture::from(promise)
        .await
        .map_err(|e| format!("signEvent() rejected: {:?}", e))?;

    let result_json =
        js_sys::JSON::stringify(&result).map_err(|_| "Failed to stringify signed event")?;
    let result_str = result_json
        .as_string()
        .ok_or("Signed event is not a string")?;

    let signed = serde_json::from_str::<NostrEvent>(&result_str)
        .map_err(|e| format!("Failed to parse signed event: {e}"))?;
    let signed = check_extension_event(event, session_pubkey, signed)?;
    if event.kind != 22242 {
        it_answered();
    }
    Ok(signed)
}

/// The error when the extension signs as an account other than the session's.
pub const WRONG_ACCOUNT: &str = "Extension signed with a different key than this session's";

/// How the error starts when the extension's answer is not a valid signature
/// of the event that was asked for.
pub const INVALID_ANSWER: &str = "Extension returned an invalid signed event";

/// Accept an event returned by `window.nostr.signEvent()` only if it is the
/// event that was asked for, signed by the session's key.
///
/// The extension is outside this app's trust boundary: a faulty or hostile
/// one can return any JSON. The event must verify (id recomputed from its
/// fields, BIP-340 signature against its pubkey, via
/// [`nostr_bbs_core::event::verify_event_strict`]); its pubkey must be the
/// session's `session_pubkey` (and the asked pubkey, when one was set); and
/// its kind, tags and content must be exactly those asked for. `created_at`
/// is not compared: an extension may restamp it, and the id covers it.
///
/// The event is returned with its id, key and signature in lower case, as
/// NIP-01 spells them. Their case is only how the bytes are written, so an
/// extension that writes them in capitals is not refused for it. The id is
/// recomputed after that: one hashed over a key in capitals does not match.
pub(crate) fn check_extension_event(
    asked: &UnsignedEvent,
    session_pubkey: &str,
    mut got: NostrEvent,
) -> Result<NostrEvent, String> {
    for hex in [&mut got.id, &mut got.pubkey, &mut got.sig] {
        hex.make_ascii_lowercase();
    }
    nostr_bbs_core::event::verify_event_strict(&got)
        .map_err(|e| format!("{INVALID_ANSWER}: {e}"))?;
    if session_pubkey.is_empty() || !got.pubkey.eq_ignore_ascii_case(session_pubkey) {
        return Err(WRONG_ACCOUNT.to_string());
    }
    if !asked.pubkey.is_empty() && !got.pubkey.eq_ignore_ascii_case(&asked.pubkey) {
        return Err("Extension signed with a different key than requested".to_string());
    }
    if got.kind != asked.kind || got.tags != asked.tags || got.content != asked.content {
        return Err(format!(
            "{INVALID_ANSWER}: it is not the event that was asked for"
        ));
    }
    Ok(got)
}

// ── Nip07Signer ──────────────────────────────────────────────────────────────

/// A [`Signer`] that delegates all cryptographic operations to a NIP-07 browser
/// extension (`window.nostr`). No private key is ever exposed to the app.
pub struct Nip07Signer {
    pub(super) pubkey_hex: String,
}

impl Nip07Signer {
    /// Create a Nip07Signer directly from a known pubkey (e.g. for session restore).
    pub fn from_pubkey(pubkey_hex: String) -> Self {
        Self { pubkey_hex }
    }
}

#[async_trait(?Send)]
impl Signer for Nip07Signer {
    fn public_key(&self) -> &str {
        &self.pubkey_hex
    }

    async fn sign_event(&self, unsigned: UnsignedEvent) -> Result<NostrEvent, SignerError> {
        nip07_sign_event(&unsigned, &self.pubkey_hex)
            .await
            .map_err(SignerError::Backend)
    }

    async fn nip44_encrypt(
        &self,
        recipient_pubkey_hex: &str,
        plaintext: &str,
    ) -> Result<String, SignerError> {
        nip07_nip44_encrypt(recipient_pubkey_hex, plaintext)
            .await
            .inspect(|_| it_answered())
            .map_err(SignerError::EncryptionFailed)
    }

    async fn nip44_decrypt(
        &self,
        sender_pubkey_hex: &str,
        ciphertext: &str,
    ) -> Result<String, SignerError> {
        nip07_nip44_decrypt(sender_pubkey_hex, ciphertext)
            .await
            .inspect(|_| it_answered())
            .map_err(SignerError::DecryptionFailed)
    }

    async fn nip04_encrypt(
        &self,
        recipient_pubkey_hex: &str,
        plaintext: &str,
    ) -> Result<String, SignerError> {
        // Fall back to NIP-44 if NIP-04 is not available
        nip07_nip44_encrypt(recipient_pubkey_hex, plaintext)
            .await
            .inspect(|_| it_answered())
            .map_err(SignerError::EncryptionFailed)
    }

    async fn nip04_decrypt(
        &self,
        sender_pubkey_hex: &str,
        ciphertext: &str,
    ) -> Result<String, SignerError> {
        // NIP-04 ciphertext needs the NIP-04 algorithm. See
        // `nip07_nip04_decrypt` for why this is not simply NIP-44.
        nip07_nip04_decrypt(sender_pubkey_hex, ciphertext)
            .await
            .inspect(|_| it_answered())
            .map_err(SignerError::DecryptionFailed)
    }
}

/// NIP-44 encrypt via `window.nostr.nip44.encrypt(pubkey, plaintext)`.
async fn nip07_nip44_encrypt(
    recipient_pubkey_hex: &str,
    plaintext: &str,
) -> Result<String, String> {
    let window = web_sys::window().ok_or("No window object")?;
    let nostr =
        js_sys::Reflect::get(&window, &"nostr".into()).map_err(|_| "window.nostr not found")?;
    if nostr.is_undefined() || nostr.is_null() {
        return Err("NIP-07 extension not available".to_string());
    }

    let nip44 = js_sys::Reflect::get(&nostr, &"nip44".into())
        .map_err(|_| "window.nostr.nip44 not found")?;
    if nip44.is_undefined() || nip44.is_null() {
        return Err(NO_NIP44.to_string());
    }

    let encrypt_fn = js_sys::Reflect::get(&nip44, &"encrypt".into())
        .map_err(|_| "window.nostr.nip44.encrypt not found")?;
    let encrypt_fn: js_sys::Function = encrypt_fn
        .dyn_into()
        .map_err(|_| "nip44.encrypt is not a function")?;

    let promise = encrypt_fn
        .call2(
            &nip44,
            &JsValue::from_str(recipient_pubkey_hex),
            &JsValue::from_str(plaintext),
        )
        .map_err(|e| format!("nip44.encrypt() call failed: {:?}", e))?;
    let promise: js_sys::Promise = promise
        .dyn_into()
        .map_err(|_| "nip44.encrypt() did not return a Promise")?;

    let result = JsFuture::from(promise)
        .await
        .map_err(|e| format!("nip44.encrypt() rejected: {:?}", e))?;

    result
        .as_string()
        .ok_or_else(|| "nip44.encrypt() did not return a string".to_string())
}

/// NIP-44 decrypt via `window.nostr.nip44.decrypt(pubkey, ciphertext)`.
/// Decrypt via `window.nostr.<ns>.decrypt(pubkey, ciphertext)`.
///
/// Generic over the namespace because NIP-04 and NIP-07's NIP-44 bridge have
/// identical call shapes and differ only in which object hangs off
/// `window.nostr`. Keeping one implementation means the two cannot drift.
async fn nip07_decrypt_via(
    namespace: &str,
    sender_pubkey_hex: &str,
    ciphertext: &str,
) -> Result<String, String> {
    let window = web_sys::window().ok_or("No window object")?;
    let nostr =
        js_sys::Reflect::get(&window, &"nostr".into()).map_err(|_| "window.nostr not found")?;
    if nostr.is_undefined() || nostr.is_null() {
        return Err("NIP-07 extension not available".to_string());
    }

    let ns = js_sys::Reflect::get(&nostr, &namespace.into())
        .map_err(|_| format!("window.nostr.{namespace} not found"))?;
    if ns.is_undefined() || ns.is_null() {
        return Err(no_namespace(namespace));
    }

    let decrypt_fn = js_sys::Reflect::get(&ns, &"decrypt".into())
        .map_err(|_| format!("window.nostr.{namespace}.decrypt not found"))?;
    let decrypt_fn: js_sys::Function = decrypt_fn
        .dyn_into()
        .map_err(|_| format!("{namespace}.decrypt is not a function"))?;

    let promise = decrypt_fn
        .call2(
            &ns,
            &JsValue::from_str(sender_pubkey_hex),
            &JsValue::from_str(ciphertext),
        )
        .map_err(|e| not_opened(namespace, "call failed", &e))?;
    let promise: js_sys::Promise = promise
        .dyn_into()
        .map_err(|_| format!("{namespace}.decrypt() did not return a Promise"))?;

    let result = JsFuture::from(promise)
        .await
        .map_err(|e| not_opened(namespace, "rejected", &e))?;

    result
        .as_string()
        .ok_or_else(|| format!("{namespace}.decrypt() did not return a string"))
}

/// NIP-44 decrypt via `window.nostr.nip44.decrypt(pubkey, ciphertext)`.
async fn nip07_nip44_decrypt(sender_pubkey_hex: &str, ciphertext: &str) -> Result<String, String> {
    nip07_decrypt_via("nip44", sender_pubkey_hex, ciphertext).await
}

/// What we say when the extension has no NIP-44. Compared whole, never searched
/// for: other errors carry the extension's own words and the browser's stack
/// trace, which can name `window.nostr.nip44` in any refusal.
pub(crate) const NO_NIP44: &str = "window.nostr.nip44 not supported by this extension";

/// What an extension threw, in our words. A `nip04` that is only a stub counts
/// as missing, so that NIP-44 is tried.
fn not_opened(namespace: &str, how: &str, e: &JsValue) -> String {
    let message = e.as_string().or_else(|| {
        let message = js_sys::Reflect::get(e, &"message".into()).ok()?;
        message.as_string()
    });
    if namespace == "nip04" && message.is_some_and(|m| is_a_stub(&m)) {
        return no_namespace(namespace);
    }
    format!("{namespace}.decrypt() {how}: {e:?}")
}

/// Whether an extension's own message says only that a method is not there.
/// The whole message counts: one that says more may be a refusal, which must
/// not be asked about a second time.
fn is_a_stub(message: &str) -> bool {
    let message = message.trim().trim_end_matches('.').to_lowercase();
    ["not implemented", "not supported"].contains(&message.as_str())
}

fn no_namespace(namespace: &str) -> String {
    format!("window.nostr.{namespace} not supported by this extension")
}

/// NIP-04 decrypt via `window.nostr.nip04.decrypt(pubkey, ciphertext)`, falling
/// back to NIP-44 only if the extension has no `nip04` namespace at all.
///
/// This used to call NIP-44 unconditionally, which is simply the wrong
/// algorithm: kind-4 content is NIP-04 (AES-256-CBC), not NIP-44
/// (ChaCha20-Poly1305). Every legacy DM therefore failed to decrypt and was
/// dropped with a console warning — invisible to the user, who just saw an
/// empty conversation. The fallback is retained because a small number of
/// extensions expose only `nip44`, and for those a NIP-44 attempt is strictly
/// better than refusing outright; it will fail on genuine NIP-04 ciphertext,
/// which is the honest outcome.
async fn nip07_nip04_decrypt(sender_pubkey_hex: &str, ciphertext: &str) -> Result<String, String> {
    let first = nip07_decrypt_via("nip04", sender_pubkey_hex, ciphertext).await;
    or_without_namespace(first, |nip04_err| {
        web_sys::console::warn_1(
            &format!("[nip07] nip04.decrypt unavailable ({nip04_err}); trying nip44").into(),
        );
        nip07_nip44_decrypt(sender_pubkey_hex, ciphertext)
    })
    .await
}

/// `first`, or `second` if the extension lacks the namespace `first` needed.
/// An extension that has it and did not open the message is not asked again:
/// that would only be a second prompt.
async fn or_without_namespace<F>(
    first: Result<String, String>,
    second: impl FnOnce(String) -> F,
) -> Result<String, String>
where
    F: std::future::Future<Output = Result<String, String>>,
{
    match first {
        Err(e) if e == no_namespace("nip04") => second(e).await,
        answered => answered,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr_bbs_core::event::sign_event;

    fn key(last: u8) -> [u8; 32] {
        let mut sk = [0u8; 32];
        sk[31] = last;
        sk
    }

    fn asked(pubkey: &str) -> UnsignedEvent {
        UnsignedEvent {
            pubkey: pubkey.to_string(),
            created_at: 1_790_000_000,
            kind: 1,
            tags: vec![vec!["t".into(), "forum".into()]],
            content: "hello".into(),
        }
    }

    fn signed_by(sk: &[u8; 32], event: UnsignedEvent) -> NostrEvent {
        let signing = nostr_bbs_core::keys::signing_key_from_bytes(sk).expect("key");
        sign_event(event, &signing).expect("sign")
    }

    /// Every field of `event`, to compare.
    fn whole(event: &NostrEvent) -> serde_json::Value {
        serde_json::to_value(event).expect("an event")
    }

    #[test]
    fn the_sentence_for_no_nip44_is_the_one_given() {
        assert_eq!(no_namespace("nip44"), NO_NIP44);
    }

    #[test]
    fn only_a_message_that_says_nothing_else_is_a_stub() {
        for stub in ["Not implemented", "not implemented.", "Not supported"] {
            assert!(is_a_stub(stub), "{stub}");
        }
        for refusal in [
            "denied",
            "not supported while locked",
            "nip04 not implemented, ask again",
            "",
        ] {
            assert!(!is_a_stub(refusal), "{refusal}");
        }
    }

    #[test]
    fn nip44_is_tried_only_when_the_extension_has_no_nip04() {
        let run = |first: Result<&str, &str>| {
            let asked = std::cell::Cell::new(0);
            let got = futures::executor::block_on(or_without_namespace(
                first.map(String::from).map_err(String::from),
                |_| {
                    asked.set(asked.get() + 1);
                    async { Ok("second".to_string()) }
                },
            ));
            (got.ok(), asked.get())
        };
        let missing = "window.nostr.nip04 not supported by this extension";
        assert_eq!(run(Err(missing)), (Some("second".into()), 1));
        assert_eq!(run(Err("nip04.decrypt() rejected: denied")), (None, 0));
        // The same words from the extension are not our finding.
        let theirs = format!("nip04.decrypt() rejected: {missing}");
        assert_eq!(run(Err(&theirs)), (None, 0));
        assert_eq!(run(Ok("first")), (Some("first".into()), 0));
    }

    #[test]
    fn the_event_asked_for_signed_by_the_session_key_is_accepted() {
        let pk = nostr_bbs_core::keys::pubkey_hex(&key(1)).unwrap();
        let ask = asked(&pk);
        let got = signed_by(&key(1), ask.clone());
        let fields = Ok(whole(&got));
        for me in [pk.clone(), pk.to_uppercase()] {
            let checked = check_extension_event(&ask, &me, got.clone());
            assert_eq!(checked.map(|e| whole(&e)), fields);
        }
    }

    #[test]
    fn an_answer_in_capitals_is_accepted_and_spelt_in_lower_case() {
        let pk = nostr_bbs_core::keys::pubkey_hex(&key(1)).unwrap();
        let ask = asked(&pk);
        let good = signed_by(&key(1), ask.clone());
        let mut capitals = good.clone();
        for hex in [&mut capitals.id, &mut capitals.pubkey, &mut capitals.sig] {
            hex.make_ascii_uppercase();
        }
        let checked = check_extension_event(&ask, &pk, capitals);
        assert_eq!(checked.map(|e| whole(&e)), Ok(whole(&good)));
    }

    #[test]
    fn an_id_hashed_over_a_key_in_capitals_is_refused() {
        // The key is hashed as text, so this is another event, properly signed.
        let pk = nostr_bbs_core::keys::pubkey_hex(&key(1)).unwrap();
        let ask = asked(&pk);
        let mut got = signed_by(&key(1), ask.clone());
        got.pubkey.make_ascii_uppercase();
        let id = nostr_bbs_core::event::compute_event_id(&asked(&got.pubkey));
        let signing = nostr_bbs_core::keys::signing_key_from_bytes(&key(1)).unwrap();
        got.sig = hex::encode(signing.sign_raw(&id, &[0u8; 32]).unwrap().to_bytes());
        got.id = hex::encode(id);
        let refused = check_extension_event(&ask, &pk, got).unwrap_err();
        assert!(refused.starts_with(INVALID_ANSWER), "{refused}");
    }

    #[test]
    fn a_tampered_event_is_refused() {
        let pk = nostr_bbs_core::keys::pubkey_hex(&key(1)).unwrap();
        let ask = asked(&pk);
        let good = signed_by(&key(1), ask.clone());

        // Content changed after signing: the id no longer matches.
        let mut edited = good.clone();
        edited.content = "goodbye".into();
        assert!(check_extension_event(&ask, &pk, edited.clone()).is_err());

        // A forged signature over the right id.
        let mut forged = good.clone();
        forged.sig = "00".repeat(64);
        assert!(check_extension_event(&ask, &pk, forged.clone()).is_err());

        // A validly signed event, but not the one asked for.
        for change in 0..3 {
            let mut other = ask.clone();
            match change {
                0 => other.kind = 4,
                1 => other.tags.push(vec!["p".into(), "aa".repeat(32)]),
                _ => other.content = "something else".into(),
            }
            let got = signed_by(&key(1), other);
            assert!(
                check_extension_event(&ask, &pk, got.clone()).is_err(),
                "change {change} accepted"
            );
        }
    }

    #[test]
    fn an_event_signed_by_another_key_is_refused() {
        let pk = nostr_bbs_core::keys::pubkey_hex(&key(1)).unwrap();
        let other_pk = nostr_bbs_core::keys::pubkey_hex(&key(2)).unwrap();
        let ask = asked(&pk);
        // Valid signature, the same fields, but the extension's key is not
        // the session's.
        let got = signed_by(&key(2), asked(&other_pk));
        assert!(check_extension_event(&ask, &pk, got.clone()).is_err());
        // Asked with an empty pubkey: the session key still decides.
        let got = signed_by(&key(2), asked(&other_pk));
        assert!(check_extension_event(&asked(""), &pk, got.clone()).is_err());
    }
}
