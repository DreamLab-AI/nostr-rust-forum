//! The standing of members and admins, read from the relay's database: what
//! [`nostr_bbs_core::admin_standing`] asks for. Every worker with a binding to
//! that database uses these, so that they agree.

use nostr_bbs_core::admin_standing::{
    self as rule, Admins, LookupFailed, SuspensionRow, SUSPENSION_SQL,
};
use nostr_bbs_core::nip98::is_canonical_pubkey;
use nostr_bbs_core::{
    admin_pubkeys_from_env_str, feature_gate::DEVICE_KEYS_ENABLED_VAR, is_static_admin, switches,
    IsAdminRow, PubkeyRow, ADMIN_PUBKEYS_VAR, WHITELIST_ADMIN_LIST_SQL, WHITELIST_IS_ADMIN_SQL,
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

const DEVICE_LINK_SQL: &str =
    "SELECT owner_pubkey, revoked FROM device_keys WHERE device_pubkey = ?1 LIMIT 1";
/// One row when there is a table of device keys. The auth worker makes it when the
/// first key is registered.
const DEVICE_TABLE_SQL: &str =
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'device_keys'";

/// Whose device key a key is. It acts for its owner until it is revoked, and
/// answers for them, under a sanction, after that too: a member cannot free a key
/// of a sanction by revoking it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DeviceLink {
    /// The member who registered it.
    pub owner_pubkey: String,
    revoked: i32,
}

impl DeviceLink {
    /// Whether the key no longer acts for its owner.
    pub fn is_revoked(&self) -> bool {
        self.revoked != 0
    }
}

/// Whose device key `pubkey` is or, once revoked, was. Where there is no table of
/// device keys yet, no key is one. `relay_db`: the binding of the relay's
/// database.
pub async fn device_link(
    pubkey: &str,
    env: &Env,
    relay_db: &str,
) -> Result<Option<DeviceLink>, LookupFailed> {
    let db = env.d1(relay_db).map_err(|_| LookupFailed)?;
    let found = match db
        .prepare(DEVICE_LINK_SQL)
        .bind(&[JsValue::from_str(pubkey)])
    {
        Ok(stmt) => stmt.first::<DeviceLink>(None).await,
        Err(e) => Err(e),
    };
    match found {
        Ok(link) => Ok(link),
        Err(_) => no_link_without_a_table(has_device_keys(env, relay_db).await),
    }
}

/// Whether there is a table of device keys. `relay_db`: the binding of the relay's
/// database.
pub async fn has_device_keys(env: &Env, relay_db: &str) -> Result<bool, LookupFailed> {
    let db = env.d1(relay_db).map_err(|_| LookupFailed)?;
    let table = db.prepare(DEVICE_TABLE_SQL);
    let table = table.first::<String>(Some("name")).await;
    let table = table.map_err(|_| LookupFailed)?;
    Ok(table.is_some())
}

/// What a failed lookup of a link says, given whether there `is_table` at all.
fn no_link_without_a_table(
    is_table: Result<bool, LookupFailed>,
) -> Result<Option<DeviceLink>, LookupFailed> {
    match is_table {
        Ok(false) => Ok(None),
        Ok(true) | Err(LookupFailed) => Err(LookupFailed),
    }
}

/// [`device_link`], where this worker honours device keys (`DEVICE_KEYS_ENABLED`).
pub async fn device_link_if_enabled(
    pubkey: &str,
    env: &Env,
    relay_db: &str,
) -> Result<Option<DeviceLink>, LookupFailed> {
    let raw = switches::worker_var(env.as_ref(), DEVICE_KEYS_ENABLED_VAR);
    if !switches::DEVICE_KEYS_ENABLED.is_on(&|_| raw.clone()) {
        return Ok(None);
    }
    device_link(pubkey, env, relay_db).await
}

/// Why `pubkey` cannot be made an admin, if it cannot: it is a device key, or was
/// one. Whether device keys are honoured makes no difference. `relay_db`: the
/// binding of the relay's database.
pub async fn admin_grant_refusal(pubkey: &str, env: &Env, relay_db: &str) -> Option<&'static str> {
    rule::grant_refusal(
        device_link(pubkey, env, relay_db)
            .await
            .map(|l| l.is_some()),
    )
}

/// Whether `pubkey` is flagged as an admin on the relay. No row is no admin, and a
/// lookup that failed is neither. `relay_db`: the binding of the relay's database.
pub async fn is_flagged_admin(
    pubkey: &str,
    env: &Env,
    relay_db: &str,
) -> Result<bool, LookupFailed> {
    let db = env.d1(relay_db).map_err(|_| LookupFailed)?;
    let stmt = db.prepare(WHITELIST_IS_ADMIN_SQL);
    let stmt = stmt.bind(&[JsValue::from_str(pubkey)]);
    let row = stmt.map_err(|_| LookupFailed)?;
    let row = row.first::<IsAdminRow>(None).await;
    let row = row.map_err(|_| LookupFailed)?;
    Ok(row.is_some_and(|row| row.is_admin == 1))
}

/// Whether `pubkey` is an admin: one of the configuration
/// ([`ADMIN_PUBKEYS_VAR`]), which takes no lookup, or
/// [flagged](is_flagged_admin). `relay_db`: the binding of the relay's database.
pub async fn is_admin(pubkey: &str, env: &Env, relay_db: &str) -> Result<bool, LookupFailed> {
    Ok(
        is_static_admin(pubkey, &configured(env))
            || is_flagged_admin(pubkey, env, relay_db).await?,
    )
}

/// The admins of the configuration, as written there.
fn configured(env: &Env) -> String {
    let set = env.var(ADMIN_PUBKEYS_VAR).map(|v| v.to_string());
    set.unwrap_or_default()
}

/// Whether `pubkey` is a member of the relay, suspended ones included.
const MEMBER_SQL: &str = "SELECT pubkey FROM whitelist WHERE pubkey = ?1";

/// Whether `pubkey` is a member of the relay, or an admin of the configuration.
/// `relay_db`: the binding of the relay's database.
pub async fn is_member(pubkey: &str, env: &Env, relay_db: &str) -> Result<bool, LookupFailed> {
    if is_static_admin(pubkey, &configured(env)) {
        return Ok(true);
    }
    let db = env.d1(relay_db).map_err(|_| LookupFailed)?;
    let stmt = db
        .prepare(MEMBER_SQL)
        .bind(&[JsValue::from_str(pubkey)])
        .map_err(|_| LookupFailed)?;
    let row = stmt.first::<PubkeyRow>(None).await;
    Ok(row.map_err(|_| LookupFailed)?.is_some())
}

struct Relay<'a> {
    env: &'a Env,
    db: &'a str,
}

/// Those of `admins` who could sign in: a key in another spelling never verifies.
fn who_sign_in(mut admins: Vec<String>) -> Vec<String> {
    admins.retain(|key| is_canonical_pubkey(key));
    admins
}

impl Admins for Relay<'_> {
    async fn admins(&self) -> Result<Vec<String>, LookupFailed> {
        let db = self.env.d1(self.db).map_err(|_| LookupFailed)?;
        let rows = db.prepare(WHITELIST_ADMIN_LIST_SQL).all().await;
        let rows = rows.and_then(|found| found.results::<PubkeyRow>());
        let rows = rows.map_err(|_| LookupFailed)?;
        let mut admins = admin_pubkeys_from_env_str(&configured(self.env));
        admins.extend(rows.into_iter().map(|row| row.pubkey));
        Ok(who_sign_in(admins))
    }

    /// Whether or not this worker honours device keys: the other one may.
    async fn owner(&self, key: &str) -> Result<Option<String>, LookupFailed> {
        let link = device_link(key, self.env, self.db).await?;
        Ok(link.map(|link| link.owner_pubkey))
    }

    async fn is_member(&self, key: &str) -> Result<bool, LookupFailed> {
        is_member(key, self.env, self.db).await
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
    fn a_failed_link_lookup_is_not_no_link() {
        assert_eq!(no_link_without_a_table(Ok(false)), Ok(None));
        assert_eq!(no_link_without_a_table(Ok(true)), Err(LookupFailed));
        let failed = no_link_without_a_table(Err(LookupFailed));
        assert_eq!(failed, Err(LookupFailed));
        let db = rusqlite::Connection::open_in_memory().unwrap();
        let tables = || {
            let mut found = db.prepare(DEVICE_TABLE_SQL).unwrap();
            let found = found.query_map([], |_| Ok(())).unwrap();
            found.count()
        };
        assert_eq!(tables(), 0);
        assert!(db.prepare(DEVICE_LINK_SQL).is_err());
        db.execute_batch(
            "CREATE TABLE device_keys (device_pubkey TEXT, owner_pubkey TEXT, revoked INTEGER)",
        )
        .unwrap();
        assert_eq!(tables(), 1);
        db.prepare(DEVICE_LINK_SQL).unwrap();
    }

    /// A revoked key is still found as its owner's.
    #[test]
    fn a_link_outlives_its_revocation() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE device_keys (device_pubkey TEXT, owner_pubkey TEXT, revoked INTEGER); \
             INSERT INTO device_keys VALUES ('d', 'a', 0), ('lost', 'a', 1)",
        )
        .unwrap();
        let link = |key: &str| {
            db.query_row(DEVICE_LINK_SQL, [key], |row| {
                Ok(DeviceLink {
                    owner_pubkey: row.get(0)?,
                    revoked: row.get(1)?,
                })
            })
        };
        for (key, revoked) in [("d", false), ("lost", true)] {
            let link = link(key).unwrap();
            assert_eq!((&*link.owner_pubkey, link.is_revoked()), ("a", revoked));
        }
        assert!(link("a").is_err());
    }

    /// An entry that is no key in the spelling that verifies counts for nobody.
    #[test]
    fn an_entry_nobody_signs_in_with_is_not_counted() {
        let key = "ab".repeat(32);
        let entries = [
            key.clone(),
            key.to_uppercase(),
            format!("{key}0"),
            "npub1xyz".into(),
            key[..63].into(),
        ];
        assert_eq!(who_sign_in(entries.into()), [key]);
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
        for (key, member) in [("a", true), ("b", true), ("c", false)] {
            let found = db.prepare(MEMBER_SQL).unwrap().exists([key]).unwrap();
            assert_eq!(found, member, "{key}");
        }
    }
}
