//! Stored zone keys, against a real IndexedDB (ADR-2016).
//!
//! A stored key may be the only copy, so these check what the transactions
//! leave behind, which a host test cannot. Run in a browser:
//!
//! ```text
//! CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
//!   cargo test -p nostr-bbs-client-core --target wasm32-unknown-unknown --test zone_key_storage
//! ```
//!
//! with `CHROMEDRIVER` set, or with `NO_HEADLESS=1` and any browser. The
//! runner must have the `wasm-bindgen` version of `Cargo.lock`.
#![cfg(target_arch = "wasm32")]

use nostr_bbs_client_core::stores::indexed_db::{ForumDb, StoredZoneKey, ZoneKeyPut};
use nostr_bbs_client_core::zone_crypto::key_owner::{self, LookAgain, Owner, RefusedKey};
use nostr_bbs_client_core::zone_crypto::log_out::Plan;
use nostr_bbs_client_core::zone_crypto::sign_out::says_yes_within;
use nostr_bbs_client_core::zone_crypto::ZoneKey;
use std::future::Future;
use std::task::Poll;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_browser);

fn owner(c: char) -> Owner {
    Owner::parse(&c.to_string().repeat(64)).unwrap()
}

fn key(zone: &str, secret: char) -> ZoneKey {
    ZoneKey {
        zone: zone.into(),
        epoch: 1,
        secret: secret.to_string().repeat(64),
        pubkey: secret.to_string().repeat(64),
        granted_by: "f".repeat(64),
        received_at: 1,
        group: None,
        pending_delivery: false,
    }
}

/// A row as it was stored before rows had owners.
fn ownerless(key: &ZoneKey) -> StoredZoneKey {
    StoredZoneKey {
        id: key.store_id(),
        owner: None,
        ..StoredZoneKey::owned(&owner('a'), key)
    }
}

/// Run `body` (JavaScript, with the stores `keys` and `kv` and the argument
/// `arg`) in one transaction and wait until it is complete.
async fn raw(body: &str, arg: &str) {
    let run = js_sys::Function::new_with_args(
        "body, arg",
        "return new Promise((ok, no) => {
            const open = indexedDB.open('members-forum');
            open.onerror = no;
            open.onsuccess = () => {
                const db = open.result;
                const t = db.transaction(['zone_keys', 'zone_kv'], 'readwrite');
                new Function('keys', 'kv', 'arg', body)(
                    t.objectStore('zone_keys'), t.objectStore('zone_kv'), JSON.parse(arg));
                t.oncomplete = () => { db.close(); ok(); };
                t.onerror = no;
            };
        })",
    );
    let promise: js_sys::Promise = run
        .call2(&JsValue::NULL, &body.into(), &arg.into())
        .unwrap()
        .unchecked_into();
    wasm_bindgen_futures::JsFuture::from(promise).await.unwrap();
}

/// The database holding exactly `rows`.
async fn device(rows: &[StoredZoneKey]) -> ForumDb {
    let db = ForumDb::open().await.unwrap();
    raw("keys.clear(); kv.clear();", "null").await;
    raw(
        "for (const row of arg) keys.put(row);",
        &serde_json::to_string(rows).unwrap(),
    )
    .await;
    assert_eq!(stored(&db).await, sorted(rows.to_vec()), "seeded");
    db
}

/// Rows as JSON, in id order, so that a difference in any field shows.
fn sorted(mut rows: Vec<StoredZoneKey>) -> Vec<String> {
    rows.sort_by(|a, b| a.id.cmp(&b.id));
    rows.iter()
        .map(|r| serde_json::to_string(r).unwrap())
        .collect()
}

async fn stored(db: &ForumDb) -> Vec<String> {
    sorted(db.zone_key_rows().await.unwrap())
}

fn granted(owner: &Owner, key: &ZoneKey, grant: &str) -> StoredZoneKey {
    StoredZoneKey {
        grant_id: Some(grant.into()),
        ..StoredZoneKey::owned(owner, key)
    }
}

#[wasm_bindgen_test]
async fn storing_a_key_takes_over_the_ownerless_row_that_holds_it_and_no_other() {
    let (a, b, k) = (owner('a'), owner('b'), key("z1", '1'));
    let bystanders = [
        ownerless(&key("z2", '1')),
        StoredZoneKey::owned(&b, &key("z1", '3')),
        StoredZoneKey::owned(&b, &key("z2", '4')),
    ];
    let mut rows = bystanders.to_vec();
    rows.push(ownerless(&k));
    let db = device(&rows).await;
    let put = db.put_zone_key_unless_conflicting(&a, &k, Some("g")).await;
    assert!(matches!(put, Ok(ZoneKeyPut::Stored(_))));
    let mut want = bystanders.to_vec();
    want.push(granted(&a, &k, "g"));
    assert_eq!(stored(&db).await, sorted(want));
}

#[wasm_bindgen_test]
async fn storing_a_key_leaves_an_ownerless_row_with_another_key_alone() {
    let (a, k) = (owner('a'), key("z1", '1'));
    let other = ownerless(&key("z1", '2'));
    let db = device(std::slice::from_ref(&other)).await;
    let put = db.put_zone_key_unless_conflicting(&a, &k, Some("g")).await;
    assert!(matches!(put, Ok(ZoneKeyPut::Stored(_))));
    assert_eq!(stored(&db).await, sorted(vec![other, granted(&a, &k, "g")]));
}

#[wasm_bindgen_test]
async fn a_different_key_never_replaces_the_accounts_own() {
    let (a, held, new) = (owner('a'), key("z1", '1'), key("z1", '2'));
    // The new key also lies here without an owner: it must not be lost either.
    let rows = [granted(&a, &held, "g"), ownerless(&new)];
    let db = device(&rows).await;
    let put = db
        .put_zone_key_unless_conflicting(&a, &new, Some("h"))
        .await;
    assert!(matches!(put, Ok(ZoneKeyPut::Conflict(k)) if k == held));
    assert_eq!(stored(&db).await, sorted(rows.to_vec()));
}

async fn list(db: &ForumDb, id: &str) -> Option<Vec<String>> {
    let json = db.get_zone_kv(id).await.unwrap()?;
    Some(serde_json::from_str(&json).unwrap())
}

/// A sign-out that confirmed `rows` through `grants`.
fn confirmed(rows: Vec<StoredZoneKey>, grants: &[&str]) -> Plan {
    Plan {
        rows,
        unmark: grants.iter().map(|g| g.to_string()).collect(),
        ..Plan::default()
    }
}

#[wasm_bindgen_test]
async fn signing_out_removes_the_confirmed_keys_and_nothing_else() {
    let (a, b) = (owner('a'), owner('b'));
    let gone = granted(&a, &key("z1", '1'), "g1");
    let was = granted(&a, &key("z2", '2'), "g2");
    // Since it was confirmed, this slot has come to hold another key.
    let changed = granted(&a, &key("z2", '5'), "g5");
    let stay = [
        changed,
        granted(&a, &key("z3", '3'), "g3"),
        ownerless(&key("z1", '1')),
        granted(&b, &key("z1", '1'), "g1"),
    ];
    let mut rows = stay.to_vec();
    rows.push(gone.clone());
    let db = device(&rows).await;
    let mark = |o: &Owner| format!("grant_backfill_complete:v1:{o}:identity:{o}");
    let kept = key_owner::ownerless_checked_id(&b);
    for (id, value) in [
        ("processed_wraps:r".to_string(), r#"["g1","g2","mail"]"#),
        (mark(&a), "1"),
        (mark(&b), "1"),
        (kept.clone(), "1"),
    ] {
        db.put_zone_kv(&id, value).await.unwrap();
    }
    let plan = confirmed(vec![gone, was], &["g1", "g2"]);
    db.remove_confirmed_keys(&a, &plan).await.unwrap();

    assert_eq!(stored(&db).await, sorted(stay.to_vec()));
    let done = list(&db, "processed_wraps:r").await;
    assert_eq!(done, Some(vec!["mail".to_string()]));
    assert_eq!(db.get_zone_kv(&mark(&a)).await.unwrap(), None);
    assert!(db.get_zone_kv(&mark(&b)).await.unwrap().is_some());
    assert!(db.get_zone_kv(&kept).await.unwrap().is_some());
}

#[wasm_bindgen_test]
async fn a_tab_left_open_cannot_hide_the_grants_of_removed_keys() {
    let (a, b) = (owner('a'), owner('b'));
    let row = granted(&a, &key("z1", '1'), "g1");
    let db = device(std::slice::from_ref(&row)).await;
    let plan = confirmed(vec![row], &["g1"]);
    db.remove_confirmed_keys(&a, &plan).await.unwrap();
    // The other tab writes its whole list, as it does after any message.
    db.put_zone_kv("processed_wraps:r", r#"["g1","mail"]"#)
        .await
        .unwrap();

    db.look_again_at_removed(&b).await.unwrap();
    let both = Some(vec!["g1".to_string(), "mail".to_string()]);
    assert_eq!(list(&db, "processed_wraps:r").await, both, "not b's");
    db.look_again_at_removed(&a).await.unwrap();
    let mail = Some(vec!["mail".to_string()]);
    assert_eq!(list(&db, "processed_wraps:r").await, mail);
    // Noted until it is dealt with, and then no longer.
    let again = db.look_again_at_removed(&a).await.unwrap();
    assert_eq!(again, ["g1"]);
    db.looked_at_again(&a, "g1").await.unwrap();
    let note = key_owner::look_again_id(&a);
    assert_eq!(db.get_zone_kv(&note).await.unwrap(), None);
    assert!(db.look_again_at_removed(&a).await.unwrap().is_empty());
}

#[wasm_bindgen_test]
async fn a_grant_the_relay_never_sends_is_not_looked_for_for_ever() {
    let a = owner('a');
    let db = device(&[]).await;
    let now = (js_sys::Date::now() / 1000.0) as u64;
    let noted = |id: &str, ago: u64| LookAgain {
        id: id.into(),
        at: now - ago,
    };
    let note = key_owner::look_again_id(&a);
    let (old, new) = (noted("old", LookAgain::MAX_AGE_SECS), noted("new", 60));
    let both = serde_json::to_string(&[&old, &new]).unwrap();
    db.put_zone_kv(&note, &both).await.unwrap();
    assert_eq!(db.look_again_at_removed(&a).await.unwrap(), ["new"]);
    let left = db.get_zone_kv(&note).await.unwrap().unwrap();
    assert_eq!(left, serde_json::to_string(&[&new]).unwrap());
    db.put_zone_kv(&note, &serde_json::to_string(&[&old]).unwrap())
        .await
        .unwrap();
    assert!(db.look_again_at_removed(&a).await.unwrap().is_empty());
    assert_eq!(db.get_zone_kv(&note).await.unwrap(), None);
}

/// Earlier versions noted the wrap ids alone.
#[wasm_bindgen_test]
async fn a_note_without_times_is_read_and_dated() {
    let a = owner('a');
    let db = device(&[]).await;
    let note = key_owner::look_again_id(&a);
    let marked = r#"["g1","mail"]"#;
    db.put_zone_kv("processed_wraps:r", marked).await.unwrap();
    db.put_zone_kv(&note, r#"["g1"]"#).await.unwrap();
    assert_eq!(db.look_again_at_removed(&a).await.unwrap(), ["g1"]);
    let mail = Some(vec!["mail".to_string()]);
    assert_eq!(list(&db, "processed_wraps:r").await, mail);
    let left = db.get_zone_kv(&note).await.unwrap().unwrap();
    let left: Vec<LookAgain> = serde_json::from_str(&left).unwrap();
    let now = (js_sys::Date::now() / 1000.0) as u64;
    assert!(left.len() == 1 && left[0].id == "g1");
    assert!(now - left[0].at < 60, "it can grow old from now on");
    db.looked_at_again(&a, "g1").await.unwrap();
    assert_eq!(db.get_zone_kv(&note).await.unwrap(), None);
}

#[wasm_bindgen_test]
async fn a_removal_given_up_half_way_removes_nothing() {
    let a = owner('a');
    let rows: Vec<_> = ["z1", "z2"]
        .iter()
        .map(|z| granted(&a, &key(z, '1'), "g1"))
        .collect();
    let plan = confirmed(rows.clone(), &["g1"]);
    let mut finished = false;
    for polls in 1..40 {
        let db = device(&rows).await;
        let left = {
            let mut work = std::pin::pin!(db.remove_confirmed_keys(&a, &plan));
            let mut n = 0;
            std::future::poll_fn(|cx| {
                n += 1;
                match work.as_mut().poll(cx) {
                    Poll::Ready(r) => Poll::Ready(Some(r)),
                    Poll::Pending if n == polls => Poll::Ready(None),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await
        };
        if let Some(done) = left {
            done.unwrap();
            finished = true;
            break;
        }
        assert_eq!(stored(&db).await, sorted(rows.clone()), "after {polls}");
    }
    assert!(finished, "the last round ran to the end");
}

#[wasm_bindgen_test]
async fn only_the_confirmed_refused_key_goes_and_an_unreadable_list_stops_it_all() {
    let a = owner('a');
    let entry = |k: ZoneKey| RefusedKey {
        key: k,
        displaced: true,
        grant_id: None,
    };
    let (gone, stays) = (entry(key("z1", '2')), entry(key("z1", '3')));
    let row = granted(&a, &key("z1", '1'), "g1");
    let db = device(std::slice::from_ref(&row)).await;
    let id = key_owner::refused_keys_id(&a);
    let plan = Plan {
        refused: vec![gone.clone()],
        ..confirmed(vec![row.clone()], &["g1"])
    };
    db.put_zone_kv(&id, "not a list").await.unwrap();
    assert!(db.remove_confirmed_keys(&a, &plan).await.is_err());
    assert_eq!(stored(&db).await, sorted(vec![row]));
    let both = serde_json::to_string(&[&gone, &stays]).unwrap();
    db.put_zone_kv(&id, &both).await.unwrap();
    db.remove_confirmed_keys(&a, &plan).await.unwrap();
    assert_eq!(db.refused_keys_strict(&a).await.unwrap(), [stays]);
}

#[wasm_bindgen_test]
async fn looking_again_forgets_how_far_the_grants_were_read() {
    let (a, b) = (owner('a'), owner('b'));
    let row = granted(&a, &key("z1", '1'), "g1");
    let db = device(std::slice::from_ref(&row)).await;
    let plan = confirmed(vec![row], &["g1"]);
    db.remove_confirmed_keys(&a, &plan).await.unwrap();
    let mark = |o: &Owner| format!("grant_backfill_complete:v1:{o}:identity:{o}");
    for o in [&a, &b] {
        db.put_zone_kv(&mark(o), "1").await.unwrap();
    }
    db.look_again_at_removed(&a).await.unwrap();
    assert_eq!(db.get_zone_kv(&mark(&a)).await.unwrap(), None);
    assert!(db.get_zone_kv(&mark(&b)).await.unwrap().is_some());
}

#[wasm_bindgen_test]
async fn an_answer_that_is_missing_or_late_is_a_no() {
    assert!(says_yes_within(async { Some(true) }, 1_000).await);
    assert!(!says_yes_within(async { Some(false) }, 1_000).await);
    assert!(!says_yes_within(async { None }, 1_000).await);
    assert!(!says_yes_within(std::future::pending(), 50).await);
}
