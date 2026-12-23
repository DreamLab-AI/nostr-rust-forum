//! Signing out while another tab holds the key database back (ADR-2016).
//!
//! Apart from `zone_key_storage.rs`, because the database stays held for the
//! rest of the page. Run it the same way.
#![cfg(target_arch = "wasm32")]

use std::future::Future;

use nostr_bbs_client_core::stores::indexed_db::{ForumDb, StoredZoneKey};
use nostr_bbs_client_core::zone_crypto::key_owner::Owner;
use nostr_bbs_client_core::zone_crypto::log_out::Plan;
use nostr_bbs_client_core::zone_crypto::sign_out::{remove_within, Held};
use nostr_bbs_client_core::zone_crypto::ZoneKey;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_browser);

/// Ask for a higher version while a connection is open that does not close:
/// no later open is answered.
async fn hold_back() {
    let promise: js_sys::Promise = js_sys::Function::new_no_args(
        "return new Promise((ok, no) => {
            const open = indexedDB.open('members-forum');
            open.onerror = no;
            open.onsuccess = () => {
                const next = indexedDB.open('members-forum', open.result.version + 1);
                next.onupgradeneeded = () => next.transaction.abort();
                next.onblocked = () => ok();
            };
        })",
    )
    .call0(&JsValue::NULL)
    .unwrap()
    .unchecked_into();
    wasm_bindgen_futures::JsFuture::from(promise).await.unwrap();
}

/// `work`, or a failure after ten seconds: a wait without an end must fail
/// this test, not keep it running.
async fn ends<T>(work: impl Future<Output = T>) -> T {
    let timer: js_sys::Promise =
        js_sys::Function::new_no_args("return new Promise((ok) => setTimeout(ok, 10000))")
            .call0(&JsValue::NULL)
            .unwrap()
            .unchecked_into();
    let mut late = std::pin::pin!(wasm_bindgen_futures::JsFuture::from(timer));
    let mut work = std::pin::pin!(work);
    std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(done) = work.as_mut().poll(cx) {
            return std::task::Poll::Ready(done);
        }
        assert!(late.as_mut().poll(cx).is_pending(), "no end to the wait");
        std::task::Poll::Pending
    })
    .await
}

#[wasm_bindgen_test]
async fn a_database_that_does_not_open_ends_the_wait_and_keeps_the_keys() {
    let a = Owner::parse(&"a".repeat(64)).unwrap();
    let key = ZoneKey {
        zone: "z1".into(),
        epoch: 1,
        secret: "1".repeat(64),
        pubkey: "1".repeat(64),
        granted_by: "f".repeat(64),
        received_at: 1,
        group: None,
        pending_delivery: false,
    };
    // Opened before, so it can still read afterwards.
    let db = ForumDb::open().await.unwrap();
    db.put_zone_key_unless_conflicting(&a, &key, Some("g1"))
        .await
        .unwrap();
    assert_eq!(Held::read_within(&a, 5_000).await.unwrap().keys(), 1);
    hold_back().await;
    assert!(ends(Held::read_within(&a, 300)).await.is_none());
    let plan = Plan {
        rows: db.zone_key_rows().await.unwrap(),
        ..Plan::default()
    };
    assert!(!ends(remove_within(&a, &plan, 300)).await);
    let rows: Vec<StoredZoneKey> = db.zone_key_rows().await.unwrap();
    assert_eq!(rows.len(), 1);
}
