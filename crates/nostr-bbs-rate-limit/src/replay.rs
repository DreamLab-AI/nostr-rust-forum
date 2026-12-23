//! D1-backed NIP-98 replay protection.
//!
//! Replaces the non-atomic KV get+put pattern with `INSERT OR IGNORE` on a
//! `UNIQUE` event_id column, giving true atomic first-seen semantics.

use async_trait::async_trait;
use nostr_bbs_core::nip98::{Nip98Error, Nip98ReplayStore, Nip98Token};
use solid_pod_rs::auth::replay_store::{ReplayError, ReplayStore};
use wasm_bindgen::JsValue;
use worker::{D1Database, Env};

const SQL_RECORD_NONCE: &str =
    "INSERT OR IGNORE INTO nip98_replay (event_id, expires_at) VALUES (?1, ?2)";

/// D1-backed replay store using `INSERT OR IGNORE` for atomic first-seen check.
///
/// The `nip98_replay` table schema: `event_id TEXT PRIMARY KEY, expires_at INTEGER`.
/// `INSERT OR IGNORE` returns `rows_written == 0` when the key already exists.
pub struct D1ReplayStore<'a> {
    pub db: &'a D1Database,
    pub ttl_secs: u64,
}

impl D1ReplayStore<'_> {
    async fn record(&self, event_id: &str) -> Result<bool, String> {
        let expires_at = (js_sys::Date::now() / 1000.0) as i64 + self.ttl_secs as i64;

        let result = self
            .db
            .prepare(SQL_RECORD_NONCE)
            .bind(&[
                JsValue::from_str(event_id),
                JsValue::from_f64(expires_at as f64),
            ])
            .map_err(|e| format!("d1 bind: {e:?}"))?
            .run()
            .await
            .map_err(|e| format!("d1 run: {e:?}"))?;

        match result.meta() {
            Ok(Some(meta)) => first_seen_from_metadata(meta.changes, meta.rows_written),
            _ => Err("D1 replay metadata unavailable".into()),
        }
    }
}

fn first_seen_from_metadata(
    changes: Option<usize>,
    rows_written: Option<usize>,
) -> Result<bool, String> {
    changes
        .or(rows_written)
        .map(|n| n > 0)
        .ok_or_else(|| "D1 replay metadata omitted changed-row count".into())
}

#[cfg(test)]
#[test]
fn replay_metadata_never_treats_an_unknown_write_as_first_seen() {
    assert!(first_seen_from_metadata(Some(1), None).unwrap());
    assert!(!first_seen_from_metadata(Some(0), Some(1)).unwrap());
    assert!(first_seen_from_metadata(None, None).is_err());
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[test]
fn duplicate_nonce_is_refused_without_refreshing_its_expiry() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE nip98_replay(event_id TEXT PRIMARY KEY,expires_at INTEGER NOT NULL)",
    )
    .unwrap();
    let first = db
        .execute(SQL_RECORD_NONCE, rusqlite::params!["signed-id", 100])
        .unwrap();
    let replay = db
        .execute(SQL_RECORD_NONCE, rusqlite::params!["signed-id", 500])
        .unwrap();
    assert!(first_seen_from_metadata(Some(first), None).unwrap());
    assert!(!first_seen_from_metadata(Some(replay), None).unwrap());
    let expiry: i64 = db
        .query_row("SELECT expires_at FROM nip98_replay", [], |r| r.get(0))
        .unwrap();
    assert_eq!(expiry, 100, "replays cannot extend a nonce lifetime");
}

#[async_trait]
impl ReplayStore for D1ReplayStore<'_> {
    async fn check_and_record(&self, event_id: &str) -> Result<(), ReplayError> {
        // worker-rs owns the single-threaded Workers future bridge; no local unsafe marker.
        worker::send::SendFuture::new(async {
            match self.record(event_id).await {
                Ok(true) => Ok(()),
                Ok(false) => Err(ReplayError::Replayed {
                    ttl: std::time::Duration::from_secs(self.ttl_secs),
                }),
                Err(detail) => Err(ReplayError::Unavailable { detail }),
            }
        })
        .await
    }
}

#[async_trait(?Send)]
impl Nip98ReplayStore for D1ReplayStore<'_> {
    async fn seen_or_record(&self, event_id: &str) -> Result<bool, String> {
        match self.check_and_record(event_id).await {
            Ok(()) => Ok(true),
            Err(ReplayError::Replayed { .. }) => Ok(false),
            Err(error) => Err(error.to_string()),
        }
    }
}

/// Create the `nip98_replay` table if it doesn't exist.
///
/// Call once during worker startup (idempotent via `IF NOT EXISTS`).
/// Also prunes expired entries to keep the table bounded.
pub async fn ensure_replay_schema(env: &Env, db_binding: &str) {
    let db = match env.d1(db_binding) {
        Ok(db) => db,
        Err(_) => return,
    };
    let _ = db
        .prepare(
            "CREATE TABLE IF NOT EXISTS nip98_replay (\
                event_id TEXT PRIMARY KEY, \
                expires_at INTEGER NOT NULL\
            )",
        )
        .run()
        .await;
    let now = (js_sys::Date::now() / 1000.0) as i64;
    if let Ok(stmt) = db
        .prepare("DELETE FROM nip98_replay WHERE expires_at < ?1")
        .bind(&[JsValue::from_f64(now as f64)])
    {
        let _ = stmt.run().await;
    }
}

/// Verify a NIP-98 `Authorization` header with D1-backed atomic replay protection.
///
/// This is the single entry point all workers should use. It:
/// 1. Extracts the current timestamp from the JS runtime
/// 2. Looks up the D1 database binding
/// 3. Delegates to `nostr_bbs_core::verify_nip98_token_at_with_replay`
pub async fn verify_nip98(
    auth_header: &str,
    expected_url: &str,
    expected_method: &str,
    body: Option<&[u8]>,
    env: &Env,
    db_binding: &str,
) -> Result<Nip98Token, Nip98Error> {
    let now = (js_sys::Date::now() / 1000.0) as u64;
    let db = env
        .d1(db_binding)
        .map_err(|_| Nip98Error::ReplayBackend(format!("{db_binding} D1 binding missing")))?;
    let ttl = nostr_bbs_core::REPLAY_CACHE_TTL_SECS;
    let store = D1ReplayStore {
        db: &db,
        ttl_secs: ttl,
    };
    nostr_bbs_core::verify_nip98_token_at_with_replay(
        auth_header,
        expected_url,
        expected_method,
        body,
        now,
        &store,
    )
    .await
}

/// Longest a request body may take to arrive when the NIP-98 clock check uses
/// the request-arrival time ([`verify_nip98_at`]): 900 seconds.
///
/// A request whose verification runs more than this long after it arrived is
/// refused as [`Nip98Error::TimestampExpired`]. 40 MiB in 900 s needs a
/// sustained uplink of about 0.37 Mbit/s; slower links are refused.
pub const MAX_TRANSFER_SECS: u64 = 900;

/// Replay-row lifetime used by [`verify_nip98_at`]:
/// [`nostr_bbs_core::REPLAY_CACHE_TTL_SECS`] plus [`MAX_TRANSFER_SECS`].
///
/// With the clock checked at arrival, a second request carrying the same
/// token can arrive up to `created_at + 60` and be verified up to
/// [`MAX_TRANSFER_SECS`] later. The first request's row is written no earlier
/// than `created_at - 60`, so it must live at least `120 + MAX_TRANSFER_SECS`
/// seconds to still be present when that second request is verified.
pub const ARRIVAL_REPLAY_TTL_SECS: u64 = nostr_bbs_core::REPLAY_CACHE_TTL_SECS + MAX_TRANSFER_SECS;

/// Verify a NIP-98 `Authorization` header against the request-arrival clock,
/// with replay protection through any [`Nip98ReplayStore`].
///
/// This is the clock-injected core of [`verify_nip98_at`]:
/// - the `|arrival_secs - created_at| <= 60` tolerance uses `arrival_secs`, so
///   time spent receiving a large body does not count against the window;
/// - a request verified more than [`MAX_TRANSFER_SECS`] after it arrived is
///   refused with [`Nip98Error::TimestampExpired`];
/// - the replay store records the event at verification time, with whatever
///   TTL the store carries (use [`ARRIVAL_REPLAY_TTL_SECS`]).
///
/// The URL, method, payload hash and signature checks are unchanged.
///
/// # Errors
/// Any [`Nip98Error`] from the stateless checks, [`Nip98Error::Replayed`] for
/// a seen event id, or [`Nip98Error::ReplayBackend`] when the store fails.
pub async fn verify_nip98_at_with_store(
    auth_header: &str,
    expected_url: &str,
    expected_method: &str,
    body: Option<&[u8]>,
    arrival_secs: u64,
    verified_secs: u64,
    store: &dyn Nip98ReplayStore,
) -> Result<Nip98Token, Nip98Error> {
    let transfer = verified_secs.saturating_sub(arrival_secs);
    if transfer > MAX_TRANSFER_SECS {
        return Err(Nip98Error::TimestampExpired {
            event_ts: arrival_secs,
            now: verified_secs,
            tolerance: MAX_TRANSFER_SECS,
        });
    }
    // Only the tolerance check sees `arrival_secs`; the store stamps its row
    // from its own (verification-time) clock.
    nostr_bbs_core::verify_nip98_token_at_with_replay(
        auth_header,
        expected_url,
        expected_method,
        body,
        arrival_secs,
        store,
    )
    .await
}

/// Verify a NIP-98 `Authorization` header whose clock is checked against the
/// time the request arrived, with D1-backed atomic replay protection.
///
/// Use this where the body is read before verification and may take longer
/// than the 60-second tolerance to arrive (large uploads). `arrival_secs` is
/// the worker clock captured before the body was read. See
/// [`verify_nip98_at_with_store`] for the rules; the D1 rows written here live
/// for [`ARRIVAL_REPLAY_TTL_SECS`].
///
/// # Errors
/// As [`verify_nip98_at_with_store`], plus [`Nip98Error::ReplayBackend`] when
/// the `db_binding` D1 database is not bound.
pub async fn verify_nip98_at(
    auth_header: &str,
    expected_url: &str,
    expected_method: &str,
    body: Option<&[u8]>,
    arrival_secs: u64,
    env: &Env,
    db_binding: &str,
) -> Result<Nip98Token, Nip98Error> {
    let now = (js_sys::Date::now() / 1000.0) as u64;
    let db = env
        .d1(db_binding)
        .map_err(|_| Nip98Error::ReplayBackend(format!("{db_binding} D1 binding missing")))?;
    let store = D1ReplayStore {
        db: &db,
        ttl_secs: ARRIVAL_REPLAY_TTL_SECS,
    };
    verify_nip98_at_with_store(
        auth_header,
        expected_url,
        expected_method,
        body,
        arrival_secs,
        now,
        &store,
    )
    .await
}

/// Compute the SHA-256 hex digest of a byte slice.
pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(data))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod arrival_tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::future::Future;

    const SK: [u8; 32] = [7u8; 32];
    const URL: &str = "https://pod.example/pods/aa/media/zones/zone1/v.mp4";

    /// Poll a future that completes without waiting (the store is in-memory).
    fn ready<F: Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match f.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => panic!("in-memory store future pended"),
        }
    }

    /// The D1 store's behaviour over SQLite: prune expired rows (as
    /// `ensure_replay_schema` does), then the production `INSERT OR IGNORE`
    /// with `expires_at = <store clock> + ttl`.
    struct SqliteStore {
        db: RefCell<rusqlite::Connection>,
        now: Cell<u64>,
        ttl: u64,
    }

    impl SqliteStore {
        fn new(ttl: u64) -> Self {
            let db = rusqlite::Connection::open_in_memory().unwrap();
            db.execute_batch(
                "CREATE TABLE nip98_replay(event_id TEXT PRIMARY KEY,expires_at INTEGER NOT NULL)",
            )
            .unwrap();
            Self {
                db: RefCell::new(db),
                now: Cell::new(0),
                ttl,
            }
        }

        fn expiry_of_only_row(&self) -> i64 {
            self.db
                .borrow()
                .query_row("SELECT expires_at FROM nip98_replay", [], |r| r.get(0))
                .unwrap()
        }
    }

    #[async_trait(?Send)]
    impl Nip98ReplayStore for SqliteStore {
        async fn seen_or_record(&self, event_id: &str) -> Result<bool, String> {
            let db = self.db.borrow();
            let now = self.now.get() as i64;
            db.execute("DELETE FROM nip98_replay WHERE expires_at < ?1", [now])
                .map_err(|e| e.to_string())?;
            let n = db
                .execute(
                    SQL_RECORD_NONCE,
                    rusqlite::params![event_id, now + self.ttl as i64],
                )
                .map_err(|e| e.to_string())?;
            first_seen_from_metadata(Some(n), None)
        }
    }

    fn token(created_at: u64, body: &[u8]) -> String {
        let t = nostr_bbs_core::nip98::create_token_at(&SK, URL, "PUT", Some(body), created_at)
            .unwrap();
        format!("Nostr {t}")
    }

    fn verify(
        store: &SqliteStore,
        header: &str,
        body: &[u8],
        arrival: u64,
        verified: u64,
    ) -> Result<Nip98Token, Nip98Error> {
        store.now.set(verified);
        ready(verify_nip98_at_with_store(
            header,
            URL,
            "PUT",
            Some(body),
            arrival,
            verified,
            store,
        ))
    }

    const T0: u64 = 1_800_000_000;

    #[test]
    fn a_token_stamped_at_arrival_passes_when_verified_300s_later() {
        let store = SqliteStore::new(ARRIVAL_REPLAY_TTL_SECS);
        let body = b"slow upload";
        let header = token(T0, body);
        verify(&store, &header, body, T0, T0 + 300).expect("arrival clock");
        // The replay row is stamped from the verification clock, not arrival.
        assert_eq!(
            store.expiry_of_only_row(),
            (T0 + 300 + ARRIVAL_REPLAY_TTL_SECS) as i64
        );
    }

    #[test]
    fn the_stamp_check_uses_arrival_in_both_directions() {
        let store = SqliteStore::new(ARRIVAL_REPLAY_TTL_SECS);
        let body = b"x";
        // Stamped 61 s before arrival: refused even though verified at once.
        let old = token(T0 - 61, body);
        assert!(matches!(
            verify(&store, &old, body, T0, T0),
            Err(Nip98Error::TimestampExpired { .. })
        ));
        // Stamped 60 s after arrival: accepted although verification is later.
        let ahead = token(T0 + 60, body);
        verify(&store, &ahead, body, T0, T0 + 200).expect("within 60 s of arrival");
    }

    #[test]
    fn a_transfer_longer_than_the_cap_is_refused() {
        let store = SqliteStore::new(ARRIVAL_REPLAY_TTL_SECS);
        let body = b"x";
        let header = token(T0, body);
        assert!(matches!(
            verify(&store, &header, body, T0, T0 + MAX_TRANSFER_SECS + 1),
            Err(Nip98Error::TimestampExpired { .. })
        ));
        verify(&store, &header, body, T0, T0 + MAX_TRANSFER_SECS).expect("at the cap");
    }

    #[test]
    fn a_slow_replay_after_the_first_row_would_have_lapsed_is_refused() {
        // The first request verifies at once; a replay of the same request
        // arrives 59 s later and trickles its body for the full cap. With a
        // 120 s row the first row is pruned by then and the replay passes.
        let store = SqliteStore::new(ARRIVAL_REPLAY_TTL_SECS);
        let body = b"captured";
        let header = token(T0, body);
        verify(&store, &header, body, T0, T0).expect("first use");
        let replay = verify(&store, &header, body, T0 + 59, T0 + 59 + MAX_TRANSFER_SECS);
        assert!(matches!(replay, Err(Nip98Error::Replayed)), "{replay:?}");
    }
}
