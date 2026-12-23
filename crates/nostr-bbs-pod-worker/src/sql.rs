//! The few database calls the quota and expiry code makes, so that the same
//! code runs on D1 in the worker and on SQLite in the tests.

use nostr_bbs_core::d1_helpers::{js_i64, js_str};
use serde::de::DeserializeOwned;
use worker::{D1Database, D1PreparedStatement, Result};

/// A bind value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arg {
    /// TEXT.
    Text(String),
    /// INTEGER.
    Int(i64),
}

impl From<&str> for Arg {
    fn from(s: &str) -> Self {
        Arg::Text(s.into())
    }
}

impl From<i64> for Arg {
    fn from(n: i64) -> Self {
        Arg::Int(n)
    }
}

impl From<u64> for Arg {
    fn from(n: u64) -> Self {
        Arg::Int(n as i64)
    }
}

/// What a statement changed, as far as the database says.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Changed {
    /// Rows changed.
    pub changes: Option<usize>,
    /// Rows written, index entries included.
    pub rows_written: Option<usize>,
}

/// A statement and its bind values.
pub type Statement = (&'static str, Vec<Arg>);

/// A database with a clock.
#[allow(async_fn_in_trait)]
pub trait Sql {
    /// Milliseconds since 1970, as JavaScript gives them.
    fn now_ms(&self) -> f64;
    /// Run a statement that returns no rows.
    async fn run(&self, statement: Statement) -> Result<Changed>;
    /// The rows of a query.
    async fn rows<T: DeserializeOwned>(&self, statement: Statement) -> Result<Vec<T>>;
    /// Run the statements as one transaction.
    async fn transaction(&self, statements: Vec<Statement>) -> Result<()>;
}

/// Unix seconds of a JavaScript time.
pub fn secs(ms: f64) -> u64 {
    (ms / 1000.0) as u64
}

fn prepare(db: &D1Database, (sql, args): Statement) -> Result<D1PreparedStatement> {
    let binds: Vec<_> = args
        .iter()
        .map(|a| match a {
            Arg::Text(s) => js_str(s),
            Arg::Int(n) => js_i64(*n),
        })
        .collect();
    db.prepare(sql).bind(&binds)
}

impl Sql for D1Database {
    fn now_ms(&self) -> f64 {
        js_sys::Date::now()
    }
    async fn run(&self, statement: Statement) -> Result<Changed> {
        let result = prepare(self, statement)?.run().await?;
        let meta = result.meta().ok().flatten();
        Ok(meta.map_or_else(Changed::default, |m| Changed {
            changes: m.changes,
            rows_written: m.rows_written,
        }))
    }
    async fn rows<T: DeserializeOwned>(&self, statement: Statement) -> Result<Vec<T>> {
        prepare(self, statement)?.all().await?.results()
    }
    async fn transaction(&self, statements: Vec<Statement>) -> Result<()> {
        let prepared: Result<Vec<_>> = statements.into_iter().map(|s| prepare(self, s)).collect();
        self.batch(prepared?).await?;
        Ok(())
    }
}

/// [`Sql`] on SQLite, the engine D1 is built on.
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) mod sqlite {
    use super::*;
    use rusqlite::{params_from_iter, types::Value, types::ValueRef, Connection};
    use std::cell::{Cell, RefCell};

    pub(crate) struct Sqlite {
        pub(crate) conn: RefCell<Connection>,
        /// The clock, in milliseconds.
        pub(crate) ms: Cell<f64>,
    }

    fn failed(e: impl std::fmt::Display) -> worker::Error {
        worker::Error::RustError(e.to_string())
    }

    fn binds(args: Vec<Arg>) -> impl rusqlite::Params {
        params_from_iter(args.into_iter().map(|a| match a {
            Arg::Text(s) => Value::Text(s),
            Arg::Int(n) => Value::Integer(n),
        }))
    }

    impl Sqlite {
        pub(crate) fn new() -> Self {
            Self {
                conn: RefCell::new(Connection::open_in_memory().unwrap()),
                ms: Cell::new(0.0),
            }
        }
        /// The one number `sql` selects.
        pub(crate) fn number(&self, sql: &str) -> i64 {
            let conn = self.conn.borrow();
            conn.query_row(sql, [], |r| r.get(0)).unwrap()
        }
        pub(crate) fn script(&self, sql: &str) {
            self.conn.borrow().execute_batch(sql).unwrap();
        }
    }

    impl Sql for Sqlite {
        fn now_ms(&self) -> f64 {
            self.ms.get()
        }
        async fn run(&self, (sql, args): Statement) -> Result<Changed> {
            let conn = self.conn.borrow();
            let n = conn.execute(sql, binds(args)).map_err(failed)?;
            Ok(Changed {
                changes: Some(n),
                rows_written: Some(n),
            })
        }
        async fn rows<T: DeserializeOwned>(&self, (sql, args): Statement) -> Result<Vec<T>> {
            let conn = self.conn.borrow();
            let mut query = conn.prepare(sql).map_err(failed)?;
            let names: Vec<String> = query.column_names().map(|n| n.to_string()).collect();
            let mut rows = query.query(binds(args)).map_err(failed)?;
            let mut out = Vec::new();
            while let Some(row) = rows.next().map_err(failed)? {
                let mut fields = serde_json::Map::new();
                for (i, name) in names.iter().enumerate() {
                    let value = match row.get_ref(i).map_err(failed)? {
                        ValueRef::Null => serde_json::Value::Null,
                        ValueRef::Integer(n) => n.into(),
                        ValueRef::Real(n) => n.into(),
                        ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned().into(),
                        ValueRef::Blob(_) => return Err(failed("no blobs here")),
                    };
                    fields.insert(name.clone(), value);
                }
                out.push(serde_json::from_value(fields.into()).map_err(failed)?);
            }
            Ok(out)
        }
        async fn transaction(&self, statements: Vec<Statement>) -> Result<()> {
            let mut conn = self.conn.borrow_mut();
            let tx = conn.transaction().map_err(failed)?;
            for (sql, args) in statements {
                tx.execute(sql, binds(args)).map_err(failed)?;
            }
            tx.commit().map_err(failed)
        }
    }
}
