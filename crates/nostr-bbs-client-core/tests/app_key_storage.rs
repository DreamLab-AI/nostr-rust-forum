//! The installed app's stored key in a real browser: what is written and
//! removed when another window, or slow storage, comes in between.
//!
//! Run in Chrome, as `zone_key_storage.rs`.
#![cfg(target_arch = "wasm32")]

use std::cell::RefCell;
use std::future::Future;
use std::rc::Rc;

use leptos::prelude::{GetUntracked, Owner};
use nostr_bbs_client_core::auth::{answer_question, provide_auth, use_auth, use_question};
use nostr_bbs_client_core::utils::bake::{bake, forget_app_key, BakeError};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_browser);

fn secret(n: u8) -> [u8; 32] {
    let mut sk = [0u8; 32];
    sk[31] = n;
    sk
}
fn account(n: u8) -> String {
    nostr_bbs_core::keys::pubkey_hex(&secret(n)).unwrap()
}

/// What another window can do to the stored app, with the browser's own
/// functions even where a test has slowed the page's.
const OTHER_WINDOW: &str = r"
    const own = window.__own ||= {
        open: IDBFactory.prototype.open,
        make: SubtleCrypto.prototype.generateKey,
        decrypt: SubtleCrypto.prototype.decrypt,
        set: Storage.prototype.setItem,
    };
    const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
    const bytes = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
    const done = (q) => new Promise((ok, no) => { q.onsuccess = () => ok(q.result); q.onerror = () => no(q.error); });
    const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
    const put = (k, v) => own.set.call(localStorage, k, JSON.stringify(JSON.stringify(v)));
    const records = async (mode, f) => {
        const q = own.open.call(indexedDB, 'nostr_bbs_secure', 1);
        q.onupgradeneeded = () => q.result.createObjectStore('baked_keys');
        const db = await done(q);
        const out = await done(f(db.transaction('baked_keys', mode).objectStore('baked_keys')));
        db.close();
        return out;
    };
    const signIn = (account) => put('nostr_bbs_keys', {
        _v: 2, publicKey: account, isNip07: false, isPasskey: true, extensionName: null,
        nickname: null, avatar: null, accountStatus: 'complete', nsecBackedUp: true });
    const profile = (account) => put('nostr_bbs_bootprofile', {
        v: 1, mode: 'zone-app', zone: 'z', created_at: 1, pubkey: account });
    const install = async (sk, account) => {
        const wrapKey = await own.make.call(crypto.subtle, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, wrapKey, bytes(sk));
        await records('readwrite', (s) => s.put({ id: 'default', wrapKey, envelope: { iv_hex: hex(iv), ct_hex: hex(ct) } }, 'default'));
        if (account) profile(account);
    };
    const remove = async () => {
        localStorage.removeItem('nostr_bbs_bootprofile');
        await records('readwrite', (s) => s.delete('default'));
    };
    const app = async () => {
        const r = await records('readonly', (s) => s.get('default'));
        const p = JSON.parse(JSON.parse(localStorage.getItem('nostr_bbs_bootprofile')));
        const sk = r && hex(await own.decrypt.call(crypto.subtle, { name: 'AES-GCM', iv: bytes(r.envelope.iv_hex) }, r.wrapKey, bytes(r.envelope.ct_hex)));
        return [sk ?? 'none', p?.pubkey ?? 'none'].join(' ');
    };
";

/// Run `body` with what [`OTHER_WINDOW`] defines; `a`, `b` are its arguments.
async fn js(body: &str, a: &str, b: &str) -> String {
    let make = js_sys::Function::new_with_args(
        "a, b",
        &format!("return (async () => {{ {OTHER_WINDOW} {body} }})()"),
    );
    let promise: js_sys::Promise = make
        .call2(&JsValue::NULL, &a.into(), &b.into())
        .unwrap()
        .unchecked_into();
    let out = wasm_bindgen_futures::JsFuture::from(promise).await;
    out.unwrap().as_string().unwrap_or_default()
}

/// A browser that stores nothing and is as quick as it is.
async fn empty_device() {
    js(
        "IDBFactory.prototype.open = own.open;
         SubtleCrypto.prototype.generateKey = own.make;
         SubtleCrypto.prototype.decrypt = own.decrypt;
         Storage.prototype.setItem = own.set;
         delete window.__held;
         localStorage.clear(); sessionStorage.clear(); await remove();",
        "",
        "",
    )
    .await;
}

async fn sign_in(n: u8) {
    js("signIn(a)", &account(n), "").await;
}
async fn install(n: u8) {
    js("await install(a, b)", &hex::encode(secret(n)), &account(n)).await;
}
/// The account of the stored key, and the one its boot profile names.
async fn app() -> String {
    js("return app()", "", "").await
}
fn app_of(n: u8) -> String {
    format!("{} {}", hex::encode(secret(n)), account(n))
}
const NO_APP: &str = "none none";

/// Hold every call of a function of WebCrypto until [`let_go`].
async fn hold(function: &str) {
    js(
        "const real = SubtleCrypto.prototype[a];
         SubtleCrypto.prototype[a] = async function (...args) {
             const out = await real.apply(this, args);
             await new Promise((ok) => { window.__held = ok; });
             return out;
         };",
        function,
        "",
    )
    .await;
}
async fn until_held() {
    js(
        "for (let i = 0; i < 200 && !window.__held; i++) await sleep(20);
         if (!window.__held) throw new Error('nothing was held');",
        "",
        "",
    )
    .await;
}
async fn let_go() {
    js("window.__held(); await sleep(0);", "", "").await;
}
async fn sleep(ms: u32) {
    js("await sleep(Number(a))", &ms.to_string(), "").await;
}
/// Answer every opening of the app's database `ms` later.
async fn slow_storage(ms: u32) {
    js(
        "IDBFactory.prototype.open = function (name, version) {
             const q = own.open.call(this, name, version);
             if (name !== 'nostr_bbs_secure') return q;
             return new Proxy(q, {
                 get: (q, k) => (typeof q[k] === 'function' ? q[k].bind(q) : q[k]),
                 set: (q, k, f) => {
                     if (k === 'onsuccess') q.addEventListener('success', (e) => setTimeout(() => f.call(q, e), Number(a)));
                     else q[k] = f;
                     return true;
                 },
             });
         };",
        &ms.to_string(),
        "",
    )
    .await;
}

type Slot<T> = Rc<RefCell<Option<T>>>;
/// Start `task`; its result once there is one.
fn start<T: 'static>(task: impl Future<Output = T> + 'static) -> Slot<T> {
    let slot: Slot<T> = Rc::default();
    let fill = slot.clone();
    wasm_bindgen_futures::spawn_local(async move {
        let out = task.await;
        *fill.borrow_mut() = Some(out);
    });
    slot
}
async fn result<T>(slot: &Slot<T>) -> T {
    for _ in 0..200 {
        if let Some(out) = slot.borrow_mut().take() {
            return out;
        }
        sleep(20).await;
    }
    panic!("no end to it");
}
fn store(n: u8) -> Slot<Result<(), BakeError>> {
    start(async move { bake(&secret(n), "z").await })
}

/// Member `n` signs in over another account's app, and goes on when asked.
async fn sign_in_and_go_on(n: u8) {
    provide_auth();
    let auth = use_auth();
    let key = hex::encode(secret(n));
    let signed_in = start(async move { auth.login_with_local_key(&key).await });
    let question = use_question();
    for _ in 0..200 {
        if question.get_untracked().is_some() {
            break;
        }
        sleep(10).await;
    }
    assert!(question.get_untracked().is_some(), "asked");
    answer_question(true);
    assert_eq!(result(&signed_in).await, Ok(()));
}

#[wasm_bindgen_test]
async fn a_key_is_stored_with_its_account_s_name() {
    empty_device().await;
    sign_in(1).await;
    result(&store(1)).await.unwrap();
    assert_eq!(app().await, app_of(1));
    // And again over itself.
    result(&store(1)).await.unwrap();
    assert_eq!(app().await, app_of(1));
}

#[wasm_bindgen_test]
async fn a_key_another_window_stores_meanwhile_is_not_replaced() {
    for installed in [false, true] {
        empty_device().await;
        sign_in(1).await;
        if installed {
            install(1).await;
        }
        hold("generateKey").await;
        let stored = store(1);
        until_held().await;
        sign_in(2).await;
        install(2).await;
        let_go().await;
        let stored = result(&stored).await;
        assert_eq!(app().await, app_of(2), "installed: {installed}");
        assert!(stored.is_err());
    }
}

#[wasm_bindgen_test]
async fn a_key_removed_meanwhile_does_not_come_back() {
    for taken_over in [false, true] {
        empty_device().await;
        sign_in(1).await;
        install(1).await;
        hold("generateKey").await;
        let stored = store(1);
        until_held().await;
        if taken_over {
            sign_in(2).await;
        }
        js("await remove()", "", "").await;
        let_go().await;
        let stored = result(&stored).await;
        assert_eq!(app().await, NO_APP, "taken over: {taken_over}");
        assert!(stored.is_err());
    }
}

#[wasm_bindgen_test]
async fn a_key_whose_name_cannot_be_written_leaves_what_was_there() {
    empty_device().await;
    sign_in(1).await;
    install(1).await;
    let before = js(
        "return JSON.stringify((await records('readonly', (s) => s.get('default'))).envelope)",
        "",
        "",
    )
    .await;
    js(
        "Storage.prototype.setItem = function (k, v) {
             if (k === 'nostr_bbs_bootprofile') throw new DOMException('full', 'QuotaExceededError');
             return own.set.call(this, k, v);
         };",
        "",
        "",
    )
    .await;
    assert!(result(&store(1)).await.is_err());
    let after = js(
        "return JSON.stringify((await records('readonly', (s) => s.get('default'))).envelope)",
        "",
        "",
    )
    .await;
    assert_eq!(after, before);
}

/// The look that decides and the write are one transaction, so that no window
/// comes in between.
#[wasm_bindgen_test]
async fn a_key_is_written_in_the_transaction_that_looked() {
    let owner = Owner::new();
    owner.set();
    empty_device().await;
    provide_auth();
    sign_in(1).await;
    js(
        "window.__looked = new Set(); window.__wrote = [];
         const real = { get: IDBObjectStore.prototype.get, put: IDBObjectStore.prototype.put };
         window.__real = real;
         IDBObjectStore.prototype.get = function (...x) { __looked.add(this.transaction); return real.get.apply(this, x); };
         IDBObjectStore.prototype.put = function (...x) {
             if (this.name === 'baked_keys') __wrote.push(__looked.has(this.transaction));
             return real.put.apply(this, x);
         };",
        "",
        "",
    )
    .await;
    let stored = result(&store(1)).await;
    let wrote = js(
        "Object.assign(IDBObjectStore.prototype, window.__real); return __wrote.join();",
        "",
        "",
    )
    .await;
    stored.unwrap();
    assert_eq!(wrote, "true");
}

/// A connection left open would keep every other window from changing or
/// deleting the database.
#[wasm_bindgen_test]
async fn no_connection_to_the_app_s_storage_is_left_open() {
    let owner = Owner::new();
    owner.set();
    empty_device().await;
    provide_auth();
    sign_in(1).await;
    js(
        "window.__connections = [0, 0];
         const close = IDBDatabase.prototype.close;
         window.__close = close;
         IDBFactory.prototype.open = function (name, version) {
             const q = own.open.call(this, name, version);
             if (name === 'nostr_bbs_secure') q.addEventListener('success', () => { __connections[0]++; });
             return q;
         };
         IDBDatabase.prototype.close = function () {
             if (this.name === 'nostr_bbs_secure') __connections[1]++;
             return close.call(this);
         };",
        "",
        "",
    )
    .await;
    let stored = result(&store(1)).await;
    let forgotten = forget_app_key(&account(1)).await;
    let left_open = js(
        "IDBFactory.prototype.open = own.open;
         IDBDatabase.prototype.close = window.__close;
         return String(__connections[0] > 0 && __connections[0] - __connections[1]);",
        "",
        "",
    )
    .await;
    stored.unwrap();
    forgotten.unwrap();
    assert_eq!(left_open, "0");
}

#[wasm_bindgen_test]
async fn slow_storage_is_opened_once_to_remove_a_key() {
    let owner = Owner::new();
    owner.set();
    empty_device().await;
    install(1).await;
    slow_storage(250).await;
    sign_in_and_go_on(2).await;
    // As long as a log-out waits before it loads the next page.
    sleep(nostr_bbs_client_core::auth::UNBAKE_WAIT_MS).await;
    assert_eq!(app().await, NO_APP);
}

#[wasm_bindgen_test]
async fn the_next_page_removes_a_key_the_last_one_had_no_time_for() {
    let owner = Owner::new();
    owner.set();
    empty_device().await;
    install(1).await;
    // The page closes before its storage answers.
    slow_storage(1_000_000).await;
    sign_in_and_go_on(2).await;
    assert_eq!(app().await, format!("{} none", hex::encode(secret(1))));
    // The next one, where it answers after more than a log-out waits.
    slow_storage(600).await;
    provide_auth();
    sleep(1_500).await;
    assert_eq!(app().await, NO_APP);
}

#[wasm_bindgen_test]
async fn a_key_stored_between_the_look_and_the_delete_stays() {
    for meanwhile in [None, Some(3)] {
        empty_device().await;
        sign_in(1).await;
        install(1).await;
        hold("decrypt").await;
        let forgotten = start(async { forget_app_key(&account(1)).await });
        until_held().await;
        if let Some(n) = meanwhile {
            install(n).await;
        }
        let_go().await;
        result(&forgotten).await.unwrap();
        let left = meanwhile.map_or(NO_APP.to_string(), app_of);
        assert_eq!(app().await, left);
    }
}

/// Not the app's key, but what the same page does before anything is read.
#[wasm_bindgen_test]
async fn a_page_finds_what_is_kept_under_a_key_in_capitals() {
    let owner = Owner::new();
    owner.set();
    empty_device().await;
    let (new, old) = (account(1), account(1).to_ascii_uppercase());
    assert_ne!(new, old);
    js(
        "localStorage.setItem('nostrbbs:mutes:v2:' + a, '{\"muted_users\":[\"x\"],\"muted_channels\":[]}');",
        &old,
        "",
    )
    .await;
    // What the page reads and writes, in order.
    js(
        "window.seen = [];
         for (const name of ['getItem', 'setItem']) {
             const own = window['own_' + name] = Storage.prototype[name];
             Storage.prototype[name] = function (key, ...rest) {
                 window.seen.push(name + ' ' + key);
                 return own.call(this, key, ...rest);
             };
         }",
        "",
        "",
    )
    .await;
    provide_auth();
    let order = js(
        "for (const name of ['getItem', 'setItem']) Storage.prototype[name] = window['own_' + name];
         const first = (what) => window.seen.indexOf(what);
         const [moved, read] = [first('setItem nostrbbs:mutes:v2:' + a), first('getItem nostr_bbs_keys')];
         return String(moved >= 0 && read > moved);",
        &new,
        "",
    )
    .await;
    assert_eq!(order, "true", "the session is restored after this");
    let kept = js(
        "return [b, a].map((k) => String(localStorage.getItem('nostrbbs:mutes:v2:' + k))).join(' ');",
        &old,
        &new,
    )
    .await;
    assert_eq!(kept, "{\"muted_users\":[\"x\"],\"muted_channels\":[]} null");
}
