//! The installed app's key record in the browser: WebCrypto and IndexedDB.

use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    IdbDatabase, IdbObjectStore, IdbObjectStoreParameters, IdbOpenDbRequest, IdbRequest,
    IdbTransaction, IdbTransactionMode,
};
use zeroize::{Zeroize, Zeroizing};

use super::{boot_profile, write_boot_profile, BakeError, Stored};
use crate::boot_profile::{
    WrappedKeyEnvelope, AES_ALG, AES_IV_LEN, AES_KEY_BITS, BAKED_DB, BAKED_RECORD_ID, BAKED_STORE,
};

/// Field names inside the IndexedDB record (local to this crate + the BBS
/// unwrap path; not part of the cross-crate wire contract, but kept in sync
/// with `nostr-bbs-bbs-client::pwa`).
const REC_ID: &str = "id";
const REC_WRAP_KEY: &str = "wrapKey";
const REC_ENVELOPE: &str = "envelope";
const ENV_IV_HEX: &str = "iv_hex";
const ENV_CT_HEX: &str = "ct_hex";

/// IndexedDB schema version for `BAKED_DB`.
const BAKED_DB_VERSION: u32 = 1;

fn js_err(v: JsValue) -> BakeError {
    BakeError::Js(format!("{v:?}"))
}

/// A secret under a key that cannot be taken out of the browser.
pub(super) struct Wrapped {
    wrap_key: web_sys::CryptoKey,
    envelope: WrappedKeyEnvelope,
}

/// Encrypt `secret` under a new key.
pub(super) async fn wrap(secret: &[u8; 32]) -> Result<Wrapped, BakeError> {
    let crypto = web_sys::window()
        .and_then(|w| w.crypto().ok())
        .ok_or(BakeError::NoCrypto)?;
    let subtle = crypto.subtle();

    // (1) Non-extractable AES-256-GCM wrapping key.
    let gen_algo = js_object(&[(&"name".into(), &AES_ALG.into())]);
    js_sys::Reflect::set(&gen_algo, &"length".into(), &JsValue::from(AES_KEY_BITS))
        .map_err(js_err)?;
    let usages = js_sys::Array::of2(&"encrypt".into(), &"decrypt".into());
    let key_promise = subtle
        .generate_key_with_object(&gen_algo, false, &usages)
        .map_err(js_err)?;
    let wrap_key = JsFuture::from(key_promise).await.map_err(js_err)?;
    let wrap_key: web_sys::CryptoKey = wrap_key.dyn_into().map_err(js_err)?;

    // (2) Per-record random 12-byte IV.
    let mut iv = [0u8; AES_IV_LEN];
    crypto
        .get_random_values_with_u8_array(&mut iv)
        .map_err(js_err)?;

    // (3) AES-GCM encrypt of the raw secret → ciphertext (secret + GCM tag).
    let enc_algo = js_object(&[(&"name".into(), &AES_ALG.into())]);
    let iv_view = js_sys::Uint8Array::from(&iv[..]);
    js_sys::Reflect::set(&enc_algo, &"iv".into(), &iv_view).map_err(js_err)?;
    let ct_promise = subtle
        .encrypt_with_object_and_u8_array(&enc_algo, &wrap_key, &secret[..])
        .map_err(js_err)?;
    let ct_buf = JsFuture::from(ct_promise).await.map_err(js_err)?;
    let ct = js_sys::Uint8Array::new(&ct_buf).to_vec();
    let envelope = WrappedKeyEnvelope {
        iv_hex: hex::encode(iv),
        ct_hex: hex::encode(&ct),
    };
    Ok(Wrapped { wrap_key, envelope })
}

/// An open connection to the key database. Closed when dropped.
pub(super) struct Records(IdbDatabase);

impl Drop for Records {
    fn drop(&mut self) {
        // Transactions under way still end.
        self.0.close();
    }
}

impl Records {
    pub(super) async fn open() -> Result<Self, BakeError> {
        open_baked_db().await.map(Self).map_err(js_err)
    }

    fn store(
        &self,
        mode: IdbTransactionMode,
    ) -> Result<(IdbTransaction, IdbObjectStore), BakeError> {
        let tx = self
            .0
            .transaction_with_str_and_mode(BAKED_STORE, mode)
            .map_err(js_err)?;
        let store = tx.object_store(BAKED_STORE).map_err(js_err)?;
        Ok((tx, store))
    }

    /// Look at both parts at once: the transaction keeps [`Self::replace`] in
    /// another window from writing in between.
    pub(super) async fn look(&self) -> Result<Stored, BakeError> {
        let (_, store) = self.store(IdbTransactionMode::Readonly)?;
        look_in(&store).await
    }

    /// The record that is there, as in [`Stored`], and its secret if it can be
    /// read.
    pub(super) async fn read(
        &self,
    ) -> Result<Option<(String, Option<Zeroizing<[u8; 32]>>)>, BakeError> {
        let (_, store) = self.store(IdbTransactionMode::Readonly)?;
        let Some(record) = get(&store).await.map_err(js_err)? else {
            return Ok(None);
        };
        Ok(Some((id_of(&record), decrypt(&record).await)))
    }

    /// Store `key` and the boot profile that `may` gives, told what is there.
    /// In one transaction, so no other window writes between the look and the
    /// write, and a profile the browser refuses takes the key with it. The key
    /// is stored as a structured-clone handle (preserves non-extractable),
    /// never as bytes.
    pub(super) async fn replace(
        &self,
        key: &Wrapped,
        may: impl FnOnce(&Stored) -> Result<String, BakeError>,
    ) -> Result<(), BakeError> {
        let (tx, store) = self.store(IdbTransactionMode::Readwrite)?;
        let profile = may(&look_in(&store).await?)?;
        put_record(&store, &key.wrap_key, &key.envelope)
            .await
            .map_err(js_err)?;
        write_boot_profile(&profile).inspect_err(|_| {
            let _ = tx.abort();
        })
    }

    /// Delete the record if it is still `record`. In one transaction: no other
    /// window writes between the look and the delete.
    pub(super) async fn delete(&self, record: &str) -> Result<(), BakeError> {
        let (_, store) = self.store(IdbTransactionMode::Readwrite)?;
        if look_in(&store).await?.record.as_deref() == Some(record) {
            let req = store
                .delete(&JsValue::from_str(BAKED_RECORD_ID))
                .map_err(js_err)?;
            idb_await(&req).await.map_err(js_err)?;
        }
        Ok(())
    }
}

async fn look_in(store: &IdbObjectStore) -> Result<Stored, BakeError> {
    let record = get(store).await.map_err(js_err)?;
    Ok(Stored {
        record: record.as_ref().map(id_of),
        profile: boot_profile(),
    })
}

async fn get(store: &IdbObjectStore) -> Result<Option<JsValue>, JsValue> {
    let record = idb_await(&store.get(&JsValue::from_str(BAKED_RECORD_ID))?).await?;
    Ok((!record.is_undefined() && !record.is_null()).then_some(record))
}

fn id_of(record: &JsValue) -> String {
    js_sys::Reflect::get(record, &REC_ENVELOPE.into())
        .and_then(|envelope| js_sys::Reflect::get(&envelope, &ENV_IV_HEX.into()))
        .ok()
        .and_then(|iv| iv.as_string())
        .unwrap_or_default()
}

/// The secret in `record`. Failures are quiet.
async fn decrypt(record: &JsValue) -> Option<Zeroizing<[u8; 32]>> {
    let envelope = js_sys::Reflect::get(record, &REC_ENVELOPE.into()).ok()?;
    let iv_hex = js_sys::Reflect::get(&envelope, &ENV_IV_HEX.into())
        .ok()?
        .as_string()?;
    let ct_hex = js_sys::Reflect::get(&envelope, &ENV_CT_HEX.into())
        .ok()?
        .as_string()?;
    let iv = hex::decode(&iv_hex).ok()?;
    let mut ct = hex::decode(&ct_hex).ok()?;
    if iv.len() != AES_IV_LEN {
        ct.zeroize();
        return None;
    }

    let wrap_key: web_sys::CryptoKey = js_sys::Reflect::get(record, &REC_WRAP_KEY.into())
        .ok()?
        .dyn_into()
        .ok()?;

    let crypto = web_sys::window()?.crypto().ok()?;
    let subtle = crypto.subtle();
    let dec_algo = js_object(&[(&"name".into(), &AES_ALG.into())]);
    let iv_view = js_sys::Uint8Array::from(&iv[..]);
    js_sys::Reflect::set(&dec_algo, &"iv".into(), &iv_view).ok()?;

    let promise = match subtle.decrypt_with_object_and_u8_array(&dec_algo, &wrap_key, &ct) {
        Ok(p) => p,
        Err(_) => {
            ct.zeroize();
            return None;
        }
    };
    let plain_js = match JsFuture::from(promise).await {
        Ok(v) => v,
        Err(_) => {
            ct.zeroize();
            return None;
        }
    };
    ct.zeroize();

    let mut vec = js_sys::Uint8Array::new(&plain_js).to_vec();
    if vec.len() != 32 {
        vec.zeroize();
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&vec);
    vec.zeroize();
    Some(Zeroizing::new(out))
}

// ---------------------------------------------------------------------------
// IndexedDB plumbing (mirrors stores::indexed_db, scoped to the baked-key DB)
// ---------------------------------------------------------------------------

/// Build a JS object from `(key, value)` pairs. Panics only on an impossible
/// `Reflect::set` failure on a fresh object (never in practice).
fn js_object(pairs: &[(&JsValue, &JsValue)]) -> js_sys::Object {
    let obj = js_sys::Object::new();
    for (k, v) in pairs {
        let _ = js_sys::Reflect::set(&obj, k, v);
    }
    obj
}

/// Resolve an `IdbRequest` to its result once `onsuccess`/`onerror` fires.
async fn idb_await(request: &IdbRequest) -> Result<JsValue, JsValue> {
    let promise = js_sys::Promise::new(&mut |resolve, reject| {
        let req_ok = request.clone();
        let on_success = Closure::once(move |_: web_sys::Event| {
            let result = req_ok.result().unwrap_or(JsValue::UNDEFINED);
            let _ = resolve.call1(&JsValue::NULL, &result);
        });
        let req_err = request.clone();
        let on_error = Closure::once(move |_: web_sys::Event| {
            let err = req_err
                .error()
                .ok()
                .flatten()
                .map(JsValue::from)
                .unwrap_or_else(|| JsValue::from_str("IDB request failed"));
            let _ = reject.call1(&JsValue::NULL, &err);
        });
        request.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));
        request.set_onerror(Some(on_error.as_ref().unchecked_ref()));
        on_success.forget();
        on_error.forget();
    });
    JsFuture::from(promise).await
}

/// Open (or create) `BAKED_DB`, creating the `BAKED_STORE` object store with an
/// out-of-line key on `onupgradeneeded`.
async fn open_baked_db() -> Result<IdbDatabase, JsValue> {
    let factory = web_sys::window()
        .ok_or_else(|| JsValue::from_str("no window"))?
        .indexed_db()?
        .ok_or_else(|| JsValue::from_str("IndexedDB unavailable"))?;
    let request: IdbOpenDbRequest = factory.open_with_u32(BAKED_DB, BAKED_DB_VERSION)?;

    let upgrade = Closure::once(move |event: web_sys::Event| {
        let Some(target) = event.target() else { return };
        let Ok(open_req) = target.dyn_into::<IdbOpenDbRequest>() else {
            return;
        };
        let Ok(result) = open_req.result() else {
            return;
        };
        let Ok(db) = result.dyn_into::<IdbDatabase>() else {
            return;
        };
        if !db.object_store_names().contains(BAKED_STORE) {
            // Out-of-line key (no keyPath); records are put with an explicit key.
            let params = IdbObjectStoreParameters::new();
            if let Err(e) = db.create_object_store_with_optional_parameters(BAKED_STORE, &params) {
                web_sys::console::warn_1(
                    &format!("[bake] create_object_store failed: {e:?}").into(),
                );
            }
        }
    });
    request.set_onupgradeneeded(Some(upgrade.as_ref().unchecked_ref()));
    upgrade.forget();

    let db = idb_await(request.as_ref()).await?;
    db.dyn_into::<IdbDatabase>()
        .map_err(|_| JsValue::from_str("open() did not return IdbDatabase"))
}

/// Put the `{ id, wrapKey, envelope }` record under `BAKED_RECORD_ID`.
async fn put_record(
    store: &IdbObjectStore,
    wrap_key: &web_sys::CryptoKey,
    envelope: &WrappedKeyEnvelope,
) -> Result<(), JsValue> {
    let env_obj = js_sys::Object::new();
    js_sys::Reflect::set(
        &env_obj,
        &ENV_IV_HEX.into(),
        &envelope.iv_hex.as_str().into(),
    )?;
    js_sys::Reflect::set(
        &env_obj,
        &ENV_CT_HEX.into(),
        &envelope.ct_hex.as_str().into(),
    )?;

    let record = js_sys::Object::new();
    js_sys::Reflect::set(&record, &REC_ID.into(), &BAKED_RECORD_ID.into())?;
    js_sys::Reflect::set(&record, &REC_WRAP_KEY.into(), wrap_key.as_ref())?;
    js_sys::Reflect::set(&record, &REC_ENVELOPE.into(), &env_obj)?;

    let req = store.put_with_key(&record, &JsValue::from_str(BAKED_RECORD_ID))?;
    idb_await(&req).await?;
    Ok(())
}
