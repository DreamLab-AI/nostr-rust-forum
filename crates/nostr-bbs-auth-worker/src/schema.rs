//! Idempotent schema bootstrap for the auth-worker D1 database.
//!
//! Mirrors the `migrations/002_mod_wot_invites_welcome.sql` file so the
//! worker can self-apply the schema on cold start without requiring
//! `wrangler d1 migrations apply` to run first. All statements are safe
//! to re-run: tables use `CREATE TABLE IF NOT EXISTS`, indexes use
//! `CREATE INDEX IF NOT EXISTS`, and each `ALTER TABLE ADD COLUMN` runs only
//! when a probe of its column fails. An ALTER failure is accepted only when a
//! second probe then finds the column (another isolate added it); otherwise
//! the bootstrap fails and the isolate retries on its next request
//! ([`add_columns`]).

use worker::Env;

thread_local! {
    static READY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Batch the bootstrap once per isolate. Retry on the next request after a
/// partial failure. Replay protection still runs on every signed request.
pub async fn ensure_schema(env: &Env) {
    if READY.with(|ready| ready.get()) {
        return;
    }
    if let Err(e) = bootstrap(env).await {
        worker::console_error!("auth schema bootstrap failed: {e}");
        return;
    }
    nostr_bbs_rate_limit::ensure_replay_schema(env, "DB").await;
    READY.with(|ready| ready.set(true));
}

/// Every statement of the one-batch bootstrap, in the order `bootstrap` issues them. Each is
/// idempotent (`IF NOT EXISTS`, `INSERT OR IGNORE`); the column additions that follow the batch
/// are [`COLUMN_ADDITIONS`].
pub(crate) fn bootstrap_statements() -> Vec<&'static str> {
    let mut batch: Vec<&'static str> = Vec::new();

    let base_stmts = [
        "CREATE TABLE IF NOT EXISTS registration_salts (challenge TEXT PRIMARY KEY, prf_salt TEXT NOT NULL, created_at INTEGER NOT NULL)",
        "CREATE TABLE IF NOT EXISTS challenges (\
            pubkey TEXT NOT NULL, \
            challenge TEXT NOT NULL, \
            created_at INTEGER NOT NULL\
        )",
        "CREATE TABLE IF NOT EXISTS webauthn_credentials (\
            pubkey TEXT NOT NULL, \
            credential_id TEXT NOT NULL, \
            public_key TEXT NOT NULL, \
            counter INTEGER NOT NULL DEFAULT 0, \
            prf_salt TEXT, \
            created_at INTEGER NOT NULL\
        )",
    ];
    batch.extend(base_stmts);

    // The dead `nip1984_reports` table (never written) was dropped; kind-1984
    // reports live in the relay's `reports` table (see migration 0005).

    // --- WI-2: moderation tables + indexes ------------------------------
    let mod_stmts = [
        "CREATE TABLE IF NOT EXISTS moderation_actions (\
            id TEXT PRIMARY KEY, \
            action TEXT NOT NULL, \
            target_pubkey TEXT NOT NULL, \
            performed_by TEXT NOT NULL, \
            reason TEXT, \
            expires_at INTEGER, \
            event_id TEXT NOT NULL, \
            created_at INTEGER NOT NULL\
        )",
        "CREATE INDEX IF NOT EXISTS idx_mod_actions_target ON moderation_actions(target_pubkey)",
        "CREATE INDEX IF NOT EXISTS idx_mod_actions_active ON moderation_actions(action, expires_at)",
        "CREATE TABLE IF NOT EXISTS mod_reports (\
            id TEXT PRIMARY KEY, \
            reporter_pubkey TEXT NOT NULL, \
            target_event_id TEXT NOT NULL, \
            target_pubkey TEXT NOT NULL, \
            reason TEXT NOT NULL, \
            status TEXT NOT NULL DEFAULT 'open', \
            event_id TEXT NOT NULL, \
            created_at INTEGER NOT NULL, \
            actioned_by TEXT, \
            actioned_at INTEGER\
        )",
        "CREATE INDEX IF NOT EXISTS idx_mod_reports_status ON mod_reports(status)",
        "CREATE INDEX IF NOT EXISTS idx_mod_reports_target ON mod_reports(target_pubkey)",
    ];
    batch.extend(mod_stmts);

    // --- WI-3: WoT table + instance_settings extensions -----------------
    let wot_stmts = [
        "CREATE TABLE IF NOT EXISTS wot_entries (\
            pubkey TEXT PRIMARY KEY, \
            added_at INTEGER NOT NULL, \
            source TEXT NOT NULL\
        )",
        "CREATE INDEX IF NOT EXISTS idx_wot_source ON wot_entries(source)",
    ];
    batch.extend(wot_stmts);

    // --- WI-4: members + invitations tables -----------------------------
    let invite_stmts = [
        "CREATE TABLE IF NOT EXISTS members (\
            pubkey TEXT PRIMARY KEY, \
            is_admin INTEGER NOT NULL DEFAULT 0, \
            joined_via_invite_id TEXT, \
            first_seen_at INTEGER, \
            created_at INTEGER NOT NULL\
        )",
        "CREATE TABLE IF NOT EXISTS invitations (\
            id TEXT PRIMARY KEY, \
            code TEXT UNIQUE NOT NULL, \
            issued_by TEXT NOT NULL, \
            max_uses INTEGER NOT NULL DEFAULT 1, \
            uses INTEGER NOT NULL DEFAULT 0, \
            expires_at INTEGER NOT NULL, \
            revoked_at INTEGER, \
            revoked_by TEXT, \
            created_at INTEGER NOT NULL\
        )",
        "CREATE INDEX IF NOT EXISTS idx_invitations_code ON invitations(code)",
        "CREATE INDEX IF NOT EXISTS idx_invitations_issuer ON invitations(issued_by)",
        "CREATE TABLE IF NOT EXISTS invitation_redemptions (\
            invitation_id TEXT NOT NULL, \
            pubkey TEXT NOT NULL, \
            redeemed_at INTEGER NOT NULL, \
            PRIMARY KEY (invitation_id, pubkey), \
            FOREIGN KEY (invitation_id) REFERENCES invitations(id)\
        )",
    ];
    batch.extend(invite_stmts);

    // --- WI-5: welcome-bot outbox --------------------------------------
    let welcome_stmts = [
        "CREATE TABLE IF NOT EXISTS welcome_messages (\
            event_id TEXT PRIMARY KEY, \
            target_pubkey TEXT NOT NULL, \
            locale TEXT NOT NULL, \
            signed_json TEXT NOT NULL, \
            sent_at INTEGER, \
            created_at INTEGER NOT NULL\
        )",
        "CREATE INDEX IF NOT EXISTS idx_welcome_messages_pending \
         ON welcome_messages(sent_at) WHERE sent_at IS NULL",
    ];
    batch.extend(welcome_stmts);

    // --- Shared: instance_settings (single-row config) ------------------
    batch.push(
        "CREATE TABLE IF NOT EXISTS instance_settings (\
                id INTEGER PRIMARY KEY CHECK (id = 1), \
                wot_enabled INTEGER NOT NULL DEFAULT 0, \
                wot_referente_pubkey TEXT, \
                wot_last_fetched_at INTEGER, \
                wot_follow_count INTEGER, \
                min_days_active INTEGER NOT NULL DEFAULT 7, \
                invites_per_user INTEGER NOT NULL DEFAULT 3, \
                invite_expiry_hours INTEGER NOT NULL DEFAULT 168, \
                welcome_enabled INTEGER NOT NULL DEFAULT 0, \
                welcome_channel_id TEXT, \
                welcome_message_en TEXT, \
                welcome_message_es TEXT, \
                welcome_bot_pubkey TEXT, \
                welcome_bot_nsec_encrypted TEXT\
            )",
    );
    batch.push("INSERT OR IGNORE INTO instance_settings (id) VALUES (1)");

    // --- Sprint v10: username reservations (idempotent) -----------------
    let username_stmts = [
        "CREATE TABLE IF NOT EXISTS username_reservations (\
            username TEXT PRIMARY KEY NOT NULL \
                CHECK (length(username) BETWEEN 3 AND 30), \
            pubkey TEXT NOT NULL UNIQUE, \
            created_at INTEGER NOT NULL DEFAULT (unixepoch()), \
            status TEXT NOT NULL DEFAULT 'active'\
        )",
        "CREATE INDEX IF NOT EXISTS idx_username_reservations_pubkey \
         ON username_reservations(pubkey)",
    ];
    batch.extend(username_stmts);

    batch.push(nostr_bbs_core::pod_layout::DDL_QUOTA_USAGE);
    batch.push(FULFILMENT);
    batch.push(crate::groups::CREATE);
    batch
}

/// Columns added after the tables exist: `(probe, ddl)`. The probe is a `SELECT` of the column;
/// the `ALTER TABLE ... ADD COLUMN` runs only when the probe fails, so a database that has the
/// column is never sent the failing statement.
pub(crate) const COLUMN_ADDITIONS: [(&str, &str); 3] = [
    (
        "SELECT zone_id FROM invitations LIMIT 0",
        "ALTER TABLE invitations ADD COLUMN zone_id TEXT",
    ),
    (
        "SELECT real_name FROM username_reservations LIMIT 0",
        "ALTER TABLE username_reservations ADD COLUMN real_name TEXT",
    ),
    (
        "SELECT profile_layout FROM quota_usage LIMIT 0",
        nostr_bbs_core::pod_layout::DDL_QUOTA_USAGE_PROFILE_LAYOUT,
    ),
];

async fn bootstrap(env: &Env) -> worker::Result<()> {
    let db = env.d1("DB")?;
    let batch: Vec<_> = bootstrap_statements()
        .into_iter()
        .map(|stmt| db.prepare(stmt))
        .collect();
    db.batch(batch).await?;

    // Existing databases may already have some or all of these columns.
    add_columns(&D1Columns(&db), &COLUMN_ADDITIONS).await
}

/// The two operations the column step needs, so the rule can be replayed
/// against SQLite with injected failures.
pub(crate) trait ColumnStatements {
    /// The error both operations return.
    type Error;
    /// Run a probe `SELECT`; `Ok` means the column exists.
    async fn probe(&self, sql: &str) -> Result<(), Self::Error>;
    /// Run an `ALTER TABLE ... ADD COLUMN`.
    async fn alter(&self, sql: &str) -> Result<(), Self::Error>;
}

struct D1Columns<'a>(&'a worker::D1Database);

impl ColumnStatements for D1Columns<'_> {
    type Error = worker::Error;
    async fn probe(&self, sql: &str) -> Result<(), Self::Error> {
        self.0.prepare(sql).all().await.map(|_| ())
    }
    async fn alter(&self, sql: &str) -> Result<(), Self::Error> {
        self.0.prepare(sql).run().await.map(|_| ())
    }
}

/// Add each `(probe, ddl)` column whose probe fails. An ALTER that fails is
/// accepted only if a second probe now finds the column (another cold isolate
/// added it concurrently, so the ALTER saw `duplicate column name`); any other
/// failure (the ALTER's error) is returned, so [`ensure_schema`] leaves the isolate unready and the
/// next request runs the bootstrap again. A failing first probe on a database
/// that has the column costs one ALTER, which answers `duplicate column name`,
/// and the second probe confirms it.
pub(crate) async fn add_columns<S: ColumnStatements>(
    db: &S,
    additions: &[(&str, &str)],
) -> Result<(), S::Error> {
    for (probe, ddl) in additions {
        if db.probe(probe).await.is_err() {
            if let Err(e) = db.alter(ddl).await {
                // Report the ALTER's own error, the cause worth logging.
                if db.probe(probe).await.is_err() {
                    return Err(e);
                }
            }
        }
    }
    Ok(())
}

pub const FULFILMENT: &str = "CREATE TABLE IF NOT EXISTS invite_fulfilment (
        invitation_id TEXT NOT NULL, pubkey TEXT NOT NULL, attempt TEXT NOT NULL,
        complete INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(invitation_id, pubkey))";
