//! The decision on a request to a zone media path, from the deployment's
//! variables and the relay's tables to the accepted file.
//!
//! It has no access to the worker's bindings themselves, so the tests run the
//! same function as the request handler, and hand what it accepts to
//! [`crate::zone_files::store`] as the handler does.

use worker::Method;

use crate::media_types::{judge_zone_put, Upload, ZonePut};
use crate::sql::Sql;
use crate::zone_files::Attachment;
use crate::zone_media::{
    self, Access, AccessRequest, Decision, Vars, WhitelistRow, ZoneMediaPath, ZonePolicy,
};

/// The request facts [`judge`] needs.
pub struct Input<'a> {
    /// The method.
    pub method: &'a Method,
    /// The path inside the pod, the one the zone path was read from.
    pub resource_path: &'a str,
    /// Pod owner (64 lower-case hex).
    pub owner_pubkey: &'a str,
    /// NIP-98-verified signing key, if any.
    pub requester: Option<&'a str>,
    /// Why there is none.
    pub nip98_reason: Option<&'a str>,
    /// Declared `Content-Type`.
    pub content_type: &'a str,
    /// `Content-Length` header, when present and numeric.
    pub content_length: Option<u64>,
    /// The body as received.
    pub body: Option<&'a [u8]>,
    /// Request-arrival clock (unix seconds).
    pub arrival_secs: u64,
    /// A valid media ticket was presented (`judge_ticket`).
    pub ticketed: bool,
}

/// The answer to a request that may not go ahead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// For people.
    pub message: String,
    /// HTTP status.
    pub status: u16,
    /// For clients, where the status does not say it all.
    pub reason: Option<String>,
}

fn no<T>(message: &str, status: u16, reason: Option<&str>) -> Result<T, Refused> {
    Err(Refused {
        message: message.into(),
        status,
        reason: reason.map(str::to_string),
    })
}

/// Decide a request on the zone media path `path`. `Ok` lets it through to the
/// ordinary resource handling (with the WAC walk skipped); it holds the file
/// when the request is an accepted PUT of one that is stored with a row.
/// `relay`: the relay's database, `None` when it is not bound.
pub async fn judge(
    vars: Vars<'_>,
    relay: Option<&impl Sql>,
    path: &ZoneMediaPath<'_>,
    input: &Input<'_>,
) -> Result<Option<Attachment>, Refused> {
    // A valid ticket (GET/HEAD on a zone video object, checked in `fetch`)
    // stands in for NIP-98 and membership.
    if input.ticketed {
        return Ok(None);
    }
    let requester = input.requester;
    let access = zone_media::access_for_method(crate::method_str(input.method));
    let policy = ZonePolicy::from_vars(vars);
    let listed = |name: &str| {
        requester.is_some_and(|pk| zone_media::is_static_admin(vars(name).as_deref(), pk))
    };

    let mut req = AccessRequest {
        access,
        owner: input.owner_pubkey,
        requester,
        static_admin: listed("ADMIN_PUBKEYS"),
        archivist: listed("SEARCH_ARCHIVISTS"),
        requester_row: None,
        device_owner_row: None,
        zones: policy.zones.as_deref(),
        now: input.arrival_secs as i64,
    };

    // Rows only when the decision can depend on them; a failed authority read
    // refuses (503) rather than guessing.
    let requester_row;
    let mut device_owner_row = None;
    if zone_media::needs_whitelist(path, &req) {
        let unavailable = || no("Membership authority unavailable", 503, None);
        let Some(db) = relay else {
            return unavailable();
        };
        let pk = requester.unwrap_or_default();
        requester_row = match whitelist_row(db, pk).await {
            Ok(r) => r,
            Err(_) => return unavailable(),
        };
        if nostr_bbs_core::switches::DEVICE_KEYS_ENABLED.is_on(vars) {
            let Ok(link) = device_link_of(db, pk).await else {
                return unavailable();
            };
            if let Some((owner, revoked)) = link {
                let Ok(row) = whitelist_row(db, &owner).await else {
                    return unavailable();
                };
                // A revoked key reads for nobody but itself, and answers for its
                // owner still.
                if !revoked {
                    device_owner_row = Some(row);
                } else if row.is_some_and(|row| !row.is_unsuspended(req.now)) {
                    return no("Forbidden", 403, None);
                }
            }
        }
        req.requester_row = requester_row.as_ref();
        req.device_owner_row = device_owner_row.as_ref().map(|r| r.as_ref());
    }

    match zone_media::decide(path, &req) {
        Decision::Allow => {}
        Decision::Unauthenticated => return no("Authentication required", 401, input.nip98_reason),
        Decision::Forbidden => return no("Forbidden", 403, None),
        Decision::NotFound => return no("Not found", 404, None),
    }
    if access != Access::Write {
        return Ok(None);
    }

    // Objects in a zone container are written whole (PUT) or removed (DELETE,
    // its own access class); POST/PATCH have no meaning here.
    if *input.method != Method::Put {
        return no("Method not allowed; use PUT or DELETE", 405, None);
    }
    let known = |zone: &str| {
        let zones = policy.zones.as_deref().unwrap_or_default();
        zones.iter().any(|z| z.id == zone)
    };
    if let ZoneMediaPath::Search { zone, name } = path {
        if !zone_media::is_allowed_search_upload_type(input.content_type, name) {
            return no(
                "Search objects: application/octet-stream (.age) or application/json (m.json)",
                415,
                None,
            );
        }
        if input
            .content_length
            .is_some_and(|n| n > zone_media::MAX_SEARCH_OBJECT_BYTES)
        {
            return no("Search object exceeds 32 MB", 413, None);
        }
        if !known(zone) {
            return no("Unknown zone", 400, None);
        }
        return Ok(None);
    }
    let (zone, name) = match path {
        ZoneMediaPath::Object { zone, name } => (*zone, *name),
        _ => ("", ""),
    };
    let put = ZonePut {
        zone,
        name,
        content_type: input.content_type,
        declared_len: input.content_length,
        body: input.body.unwrap_or_default(),
        arrival_secs: input.arrival_secs,
    };
    let upload = match judge_zone_put(&policy, &put) {
        Ok(upload) => upload,
        Err(refusal) => return no(refusal.message(), refusal.status(), Some(refusal.reason())),
    };
    if upload == Upload::Image && !zone_media::is_allowed_upload_type(input.content_type) {
        return no(
            "Zone media accepts image/jpeg, image/png, image/webp, image/gif or image/avif",
            415,
            None,
        );
    }
    if !known(zone) {
        return no("Unknown zone", 400, None);
    }
    Ok(Attachment::accepted(
        input.owner_pubkey,
        input.resource_path,
        upload,
        input.content_type,
    ))
}

/// The relay `whitelist` row for `pubkey`, or `None` when there is none.
async fn whitelist_row(db: &impl Sql, pubkey: &str) -> worker::Result<Option<WhitelistRow>> {
    #[derive(serde::Deserialize)]
    struct Row {
        cohorts: Option<String>,
        is_admin: Option<f64>,
        suspended_until: Option<f64>,
        expires_at: Option<f64>,
    }
    let rows = db.rows::<Row>((
        "SELECT cohorts, is_admin, suspended_until, expires_at FROM whitelist WHERE pubkey = ?1",
        vec![pubkey.into()],
    ));
    Ok(rows.await?.into_iter().next().map(|r| WhitelistRow {
        cohorts: r
            .cohorts
            .as_deref()
            .and_then(|c| serde_json::from_str(c).ok())
            .unwrap_or_default(),
        is_admin: r.is_admin.is_some_and(|v| v as i64 == 1),
        suspended_until: r.suspended_until.map(|v| v as i64),
        expires_at: r.expires_at.map(|v| v as i64),
    }))
}

/// Whose device key `pubkey` is and whether it is revoked (relay `device_keys`), as
/// the relay's `device_link`: without the table no key is one, and any other failure
/// is no answer.
async fn device_link_of(db: &impl Sql, pubkey: &str) -> worker::Result<Option<(String, bool)>> {
    #[derive(serde::Deserialize)]
    struct Link {
        owner_pubkey: String,
        revoked: f64,
    }
    #[derive(serde::Deserialize)]
    struct Table {}
    let links = db.rows::<Link>((
        "SELECT owner_pubkey, revoked FROM device_keys WHERE device_pubkey = ?1 LIMIT 1",
        vec![pubkey.into()],
    ));
    match links.await {
        Ok(links) => Ok(links
            .into_iter()
            .next()
            .map(|l| (l.owner_pubkey, l.revoked != 0.0))),
        Err(e) => {
            let tables = db.rows::<Table>((
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'device_keys'",
                vec![],
            ));
            if tables.await?.is_empty() {
                Ok(None)
            } else {
                Err(e)
            }
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::expiry::tests::{row_count, used, OWNER};
    use crate::expiry::{run_sweep, PutResult};
    use crate::media_types::{Refusal, VIDEO_LIFETIME_SECS};
    use crate::sql::sqlite::Sqlite;
    use crate::zone_files::{r2_key, store, Objects, Outcome, Stored};
    use std::cell::RefCell;
    use std::collections::HashMap;

    const MEMBER: &str = OWNER;
    const DEVICE: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const NOW: u64 = 1_800_000_000;
    const HOUR: u64 = 3600;
    const ZONES: &str = r#"[{"id":"plain","required_cohorts":["m"]},
        {"id":"sealed","required_cohorts":["m"],"encrypted":true}]"#;

    #[derive(Default)]
    struct Bucket(RefCell<HashMap<String, String>>);

    impl Objects for Bucket {
        async fn put_new(&self, key: &str, content_type: &str, _: Vec<u8>) -> PutResult {
            self.0.borrow_mut().insert(key.into(), content_type.into());
            PutResult::Written
        }
        async fn size(&self, _: &str) -> Result<Option<u64>, ()> {
            unreachable!("not asked for a new file")
        }
        async fn delete_object(&self, key: &str) -> Result<(), ()> {
            self.0.borrow_mut().remove(key);
            Ok(())
        }
    }

    fn done<T>(f: impl std::future::Future<Output = T>) -> T {
        futures::FutureExt::now_or_never(f).expect("nothing here waits")
    }

    /// A database with one member and one device of theirs; the clock is in
    /// milliseconds, as JavaScript's is.
    fn db() -> Sqlite {
        let db = crate::expiry::tests::db();
        db.script(&format!(
            "CREATE TABLE whitelist (pubkey TEXT, cohorts TEXT, is_admin INTEGER, \
                 suspended_until INTEGER, expires_at INTEGER); \
             INSERT INTO whitelist VALUES ('{MEMBER}', '[\"m\"]', 0, NULL, NULL); \
             CREATE TABLE device_keys (device_pubkey TEXT, owner_pubkey TEXT, revoked INTEGER); \
             INSERT INTO device_keys VALUES ('{DEVICE}', '{MEMBER}', 0);"
        ));
        db.ms.set(NOW as f64 * 1000.0);
        db
    }

    /// The gate's answer to a request to the member's pod, with these variables on top of the zones.
    fn ask(
        db: &Sqlite,
        vars: &[(&str, &str)],
        (method, who): (Method, &str),
        path: &str,
        content_type: &str,
        body: &[u8],
    ) -> Result<Option<Attachment>, Refused> {
        let vars = |name: &str| {
            let mut all = vars.iter().chain(&[("ZONE_CONFIG", ZONES)]);
            all.find(|(n, _)| *n == name).map(|(_, v)| v.to_string())
        };
        done(judge(
            &vars,
            Some(db),
            &zone_media::classify(path).unwrap(),
            &Input {
                method: &method,
                resource_path: path,
                owner_pubkey: OWNER,
                requester: Some(who),
                nip98_reason: None,
                content_type,
                content_length: Some(body.len() as u64),
                body: Some(body),
                arrival_secs: NOW,
                ticketed: false,
            },
        ))
    }

    fn put(
        db: &Sqlite,
        path: &str,
        content_type: &str,
        body: &[u8],
    ) -> Result<Option<Attachment>, Refused> {
        ask(db, &[], (Method::Put, MEMBER), path, content_type, body)
    }

    fn epub() -> Vec<u8> {
        crate::media_types::fixtures::epub(0)
    }

    const BOOK: &str = "/media/zones/plain/1800000000000-0a1b-book.epub";
    const BOOK_TYPE: &str = "Application/epub+zip; x=y";

    #[test]
    fn a_book_from_the_request_to_the_sweeps_after_it() {
        let (db, bucket) = (db(), Bucket::default());
        let body = epub();
        let bytes = body.len() as i64;
        let file = put(&db, BOOK, BOOK_TYPE, &body)
            .unwrap()
            .expect("a book has a row");
        let files = Stored {
            bucket: &bucket,
            db: &db,
            quota_limit: 50 << 20,
        };
        assert_eq!(done(store(&files, &file, body)), Outcome::Stored);
        let stored = HashMap::from([(r2_key(OWNER, BOOK), "application/epub+zip".to_string())]);
        assert_eq!(*bucket.0.borrow(), stored);
        // Now, when an unconfirmed upload is due, and long after.
        for later in [0, HOUR, 2 * HOUR, 365 * 24 * HOUR] {
            db.ms.set((NOW + later) as f64 * 1000.0);
            assert_eq!(done(run_sweep(&bucket, &db)).due, 0, "{later}");
        }
        assert_eq!(*bucket.0.borrow(), stored);
        assert_eq!((row_count(&db), used(&db)), (1, bytes));
    }

    #[test]
    fn a_video_from_the_request_to_its_removal() {
        let (db, bucket) = (db(), Bucket::default());
        let body = crate::media_types::fixtures::mp4();
        let path = "/media/zones/plain/1800000000000-0a1b-clip.mp4";
        let file = put(&db, path, "video/mp4", &body);
        let files = Stored {
            bucket: &bucket,
            db: &db,
            quota_limit: 50 << 20,
        };
        let file = file.unwrap().unwrap();
        assert_eq!(done(store(&files, &file, body)), Outcome::Stored);
        for (later, left) in [(VIDEO_LIFETIME_SECS - 1, 1), (VIDEO_LIFETIME_SECS, 0)] {
            db.ms.set((NOW + later) as f64 * 1000.0);
            done(run_sweep(&bucket, &db));
            assert_eq!(bucket.0.borrow().len(), left, "{later}");
        }
        assert_eq!((row_count(&db), used(&db)), (0, 0));
    }

    #[test]
    fn the_deployments_variables_decide() {
        let db = db();
        let to = |zone: &str, vars: &[(&str, &str)], who: (Method, &str)| {
            let path = BOOK.replace("plain", zone);
            ask(&db, vars, who, &path, BOOK_TYPE, &epub())
                .map(|file| file.is_some())
                .map_err(|no| no.reason.unwrap_or(no.message))
        };
        let refused = |r: Refusal| Err(r.reason().to_string());
        assert_eq!(to("plain", &[], (Method::Put, MEMBER)), Ok(true));
        assert_eq!(
            to("sealed", &[], (Method::Put, MEMBER)),
            refused(Refusal::EncryptionRequired)
        );
        let off = [("ENCRYPTION_ENABLED", "false")];
        assert_eq!(to("sealed", &off, (Method::Put, MEMBER)), Ok(true));
        let off = [("ZONE_MEDIA_VIDEO_EPUB", "off")];
        assert_eq!(
            to("plain", &off, (Method::Put, MEMBER)),
            refused(Refusal::Disabled)
        );
        let zones = [(
            "ZONE_CONFIG",
            r#"[{"id":"plain","required_cohorts":["other"]}]"#,
        )];
        assert_eq!(
            to("plain", &zones, (Method::Put, MEMBER)),
            Err("Forbidden".into())
        );
        // ADR-2004: a device key counts, for reading, only for exactly `true`.
        for (value, want) in [
            ("true", Ok(false)),
            ("on", Err("Forbidden".to_string())),
            ("false", Err("Forbidden".to_string())),
        ] {
            assert_eq!(
                to(
                    "plain",
                    &[("DEVICE_KEYS_ENABLED", value)],
                    (Method::Get, DEVICE)
                ),
                want
            );
        }
    }

    #[test]
    fn the_relays_rows_decide() {
        const OTHER: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        let put_as_member = (Method::Put, MEMBER);
        let (ago, ahead) = (NOW - 1, NOW + 1);
        let member = |set: &str| format!("UPDATE whitelist SET {set}");
        let devices = [("DEVICE_KEYS_ENABLED", "true")];
        let listed = [("ADMIN_PUBKEYS", OTHER)];
        let owner_listed = [("ADMIN_PUBKEYS", MEMBER)];
        type Row<'a> = (
            String,
            &'a [(&'a str, &'a str)],
            (Method, &'a str),
            &'a str,
            u16,
        );
        // What the database holds, the variables, who asks, the zone, the answer (200: let through).
        let rows: [Row<'_>; 16] = [
            (String::new(), &[], put_as_member.clone(), "plain", 200),
            (
                member(&format!("suspended_until = {ahead}")),
                &[],
                put_as_member.clone(),
                "plain",
                403,
            ),
            (
                member(&format!("suspended_until = {ago}")),
                &[],
                put_as_member.clone(),
                "plain",
                200,
            ),
            (
                member(&format!("expires_at = {ago}")),
                &[],
                put_as_member.clone(),
                "plain",
                403,
            ),
            (
                member(&format!("expires_at = {ahead}")),
                &[],
                put_as_member.clone(),
                "plain",
                200,
            ),
            (
                member("cohorts = '[]'"),
                &[],
                put_as_member.clone(),
                "plain",
                403,
            ),
            (
                member("cohorts = '[]', is_admin = 1"),
                &[],
                put_as_member.clone(),
                "plain",
                200,
            ),
            (String::new(), &devices, (Method::Get, DEVICE), "plain", 200),
            (
                "UPDATE device_keys SET revoked = 1".into(),
                &devices,
                (Method::Get, DEVICE),
                "plain",
                403,
            ),
            (
                member(&format!("suspended_until = {ahead}")),
                &devices,
                (Method::Get, DEVICE),
                "plain",
                403,
            ),
            (String::new(), &[], (Method::Get, OTHER), "plain", 403),
            (String::new(), &listed, (Method::Get, OTHER), "plain", 200),
            // A file is written whole.
            (String::new(), &[], (Method::Post, MEMBER), "plain", 405),
            (String::new(), &[], (Method::Post, OTHER), "plain", 403),
            // Nobody is a member of a zone that does not exist, and an admin cannot make one.
            (String::new(), &[], put_as_member, "nowhere", 403),
            (
                String::new(),
                &owner_listed,
                (Method::Put, MEMBER),
                "nowhere",
                400,
            ),
        ];
        for (change, vars, who, zone, want) in rows {
            let db = db();
            if !change.is_empty() {
                db.script(&change);
            }
            let path = BOOK.replace("plain", zone);
            let context = format!("{change} {vars:?} {who:?} {zone}");
            let got = ask(&db, vars, who, &path, BOOK_TYPE, &epub());
            assert_eq!(got.map_or_else(|no| no.status, |_| 200), want, "{context}");
        }
    }

    #[test]
    fn without_the_relays_tables_nothing_is_guessed() {
        let db = db();
        db.script("DROP TABLE whitelist");
        let answer = put(&db, BOOK, BOOK_TYPE, &epub());
        assert_eq!(answer.unwrap_err().status, 503);
    }

    /// A device key answers for its owner after it is revoked too, though it no longer
    /// reads for them. A lookup that fails is no "not a device key".
    #[test]
    fn a_device_key_answers_for_its_owner() {
        let on = [("DEVICE_KEYS_ENABLED", "true")];
        let member =
            format!("INSERT INTO whitelist VALUES ('{DEVICE}', '[\"m\"]', 0, NULL, NULL);");
        let revoked = "UPDATE device_keys SET revoked = 1;";
        let owner = |until: u64| {
            format!("UPDATE whitelist SET suspended_until = {until} WHERE pubkey = '{MEMBER}';")
        };
        let suspended = owner(NOW + 1);
        for (change, want) in [
            // A member itself, it reads as one, but for its owner's suspension.
            (format!("{member}{revoked}"), 200),
            (format!("{member}{revoked}{suspended}"), 403),
            (format!("{member}{suspended}"), 403),
            (format!("{member}{revoked}{}", owner(NOW)), 200),
            // On a relay that never had one, no key is a device key.
            (format!("{member}DROP TABLE device_keys;"), 200),
            (
                format!("{member}ALTER TABLE device_keys RENAME COLUMN revoked TO other;"),
                503,
            ),
        ] {
            let db = db();
            db.script(&change);
            let got = ask(&db, &on, (Method::Get, DEVICE), BOOK, BOOK_TYPE, &[]);
            assert_eq!(got.map_or_else(|no| no.status, |_| 200), want, "{change}");
        }
    }
}
