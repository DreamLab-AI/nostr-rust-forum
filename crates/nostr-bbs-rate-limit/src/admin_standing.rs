//! The standing of members and admins, read from the relay's database: what
//! [`nostr_bbs_core::admin_standing`] asks for. Every worker with a binding to
//! that database uses these, so that they agree.

use nostr_bbs_core::admin_standing::{
    self as rule, Admins, LookupFailed, SuspensionRow, SUSPENSION_SQL,
};
use nostr_bbs_core::{
    admin_pubkeys_from_env_str, feature_gate::DEVICE_KEYS_ENABLED_VAR, switches, PubkeyRow,
    ADMIN_PUBKEYS_VAR, WHITELIST_ADMIN_LIST_SQL,
};
use serde::Deserialize;
use wasm_bindgen::JsValue;
use worker::Env;

/// Whether a member is `(suspended, silenced)`. A key without a row is neither.
/// `relay_db`: the binding of the relay's database.
pub async fn check_suspension(
    pubkey: &str,
    env: &Env,
    relay_db: &str,
) -> Result<(bool, bool), LookupFailed> {
    let db = env.d1(relay_db).map_err(|_| LookupFailed)?;
    let stmt = db.prepare(SUSPENSION_SQL);
    let stmt = stmt.bind(&[JsValue::from_str(pubkey)]);
    let row = stmt.map_err(|_| LookupFailed)?;
    let row = row.first::<SuspensionRow>(None).await;
    let row = row.map_err(|_| LookupFailed)?;
    let now = (js_sys::Date::now() / 1000.0) as u64;
    Ok(row.map_or((false, false), |row| row.standing(now)))
}

const DEVICE_OWNER_SQL: &str =
    "SELECT owner_pubkey FROM device_keys WHERE device_pubkey = ?1 AND revoked = 0 LIMIT 1";
/// One row when there is a table of device keys. The auth worker makes it when the
/// first key is registered.
const DEVICE_TABLE_SQL: &str =
    "SELECT name AS owner_pubkey FROM sqlite_master WHERE type = 'table' AND name = 'device_keys'";

#[derive(Deserialize)]
struct OwnerRow {
    owner_pubkey: String,
}

/// The owner of a registered device key that is not revoked. Where there is no
/// table of device keys yet, no key is one. `relay_db`: the binding of the relay's
/// database.
pub async fn device_owner(
    pubkey: &str,
    env: &Env,
    relay_db: &str,
) -> Result<Option<String>, LookupFailed> {
    let db = env.d1(relay_db).map_err(|_| LookupFailed)?;
    let found = match db
        .prepare(DEVICE_OWNER_SQL)
        .bind(&[JsValue::from_str(pubkey)])
    {
        Ok(stmt) => stmt.first::<OwnerRow>(None).await,
        Err(e) => Err(e),
    };
    match found {
        Ok(row) => Ok(row.map(|row| row.owner_pubkey)),
        Err(_) => {
            let table = db.prepare(DEVICE_TABLE_SQL).first::<OwnerRow>(None).await;
            no_owner_without_a_table(table.map(|row| row.is_some()).map_err(|_| LookupFailed))
        }
    }
}

/// What a failed lookup of an owner says, given whether there `is_table` at all.
fn no_owner_without_a_table(
    is_table: Result<bool, LookupFailed>,
) -> Result<Option<String>, LookupFailed> {
    match is_table {
        Ok(false) => Ok(None),
        Ok(true) | Err(LookupFailed) => Err(LookupFailed),
    }
}

/// Whether this worker honours device keys (`DEVICE_KEYS_ENABLED`).
fn device_keys_enabled(env: &Env) -> bool {
    let raw = switches::worker_var(env.as_ref(), DEVICE_KEYS_ENABLED_VAR);
    switches::DEVICE_KEYS_ENABLED.is_on(&|_| raw.clone())
}

/// [`device_owner`], where this worker honours device keys.
pub async fn device_owner_if_enabled(
    pubkey: &str,
    env: &Env,
    relay_db: &str,
) -> Result<Option<String>, LookupFailed> {
    if !device_keys_enabled(env) {
        return Ok(None);
    }
    device_owner(pubkey, env, relay_db).await
}

struct Relay<'a> {
    env: &'a Env,
    db: &'a str,
}

impl Admins for Relay<'_> {
    async fn admins(&self) -> Result<Vec<String>, LookupFailed> {
        let db = self.env.d1(self.db).map_err(|_| LookupFailed)?;
        let rows = db.prepare(WHITELIST_ADMIN_LIST_SQL).all().await;
        let rows = rows.and_then(|found| found.results::<PubkeyRow>());
        let rows = rows.map_err(|_| LookupFailed)?;
        let fixed = self.env.var(ADMIN_PUBKEYS_VAR);
        let fixed = fixed.map(|v| v.to_string()).unwrap_or_default();
        let mut admins = admin_pubkeys_from_env_str(&fixed);
        admins.extend(rows.into_iter().map(|row| row.pubkey));
        Ok(admins)
    }

    async fn owner(&self, key: &str) -> Result<Option<String>, LookupFailed> {
        device_owner_if_enabled(key, self.env, self.db).await
    }

    async fn suspension(&self, key: &str) -> Result<(bool, bool), LookupFailed> {
        check_suspension(key, self.env, self.db).await
    }
}

/// Why a request of `admin`'s, who is known to be one, is refused, if it is
/// ([`nostr_bbs_core::admin_standing::admin_refusal`]). `lifts`: the member whose
/// suspension or silence it lifts, if it does only that. `relay_db`: the binding
/// of the relay's database.
pub async fn admin_refusal(
    admin: &str,
    lifts: Option<&str>,
    env: &Env,
    relay_db: &str,
) -> Option<&'static str> {
    let relay = Relay { env, db: relay_db };
    rule::admin_refusal(&relay, admin, lifts).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A lookup that fails is no "no owner", but for a relay on which no device
    /// key was ever registered.
    #[test]
    fn a_failed_owner_lookup_is_not_no_owner() {
        assert_eq!(no_owner_without_a_table(Ok(false)), Ok(None));
        assert_eq!(no_owner_without_a_table(Ok(true)), Err(LookupFailed));
        assert_eq!(
            no_owner_without_a_table(Err(LookupFailed)),
            Err(LookupFailed)
        );
        let db = rusqlite::Connection::open_in_memory().unwrap();
        let tables = || {
            let mut found = db.prepare(DEVICE_TABLE_SQL).unwrap();
            let found = found.query_map([], |_| Ok(())).unwrap();
            found.count()
        };
        assert_eq!(tables(), 0);
        assert!(db.prepare(DEVICE_OWNER_SQL).is_err());
        db.execute_batch(
            "CREATE TABLE device_keys (device_pubkey TEXT, owner_pubkey TEXT, revoked INTEGER)",
        )
        .unwrap();
        assert_eq!(tables(), 1);
        db.prepare(DEVICE_OWNER_SQL).unwrap();
    }

    /// The admins counted are those flagged on the table the relay makes.
    #[test]
    fn the_flagged_admins_are_listed() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(nostr_bbs_core::whitelist_sql::WHITELIST_CREATE_SQL)
            .unwrap();
        db.execute_batch(
            "INSERT INTO whitelist (pubkey, cohorts, added_at, is_admin) \
             VALUES ('a', '[]', 1, 1), ('b', '[]', 1, 0)",
        )
        .unwrap();
        let mut found = db.prepare(WHITELIST_ADMIN_LIST_SQL).unwrap();
        let found = found.query_map([], |row| row.get::<_, String>(0)).unwrap();
        assert_eq!(found.map(Result::unwrap).collect::<Vec<_>>(), ["a"]);
    }
}
