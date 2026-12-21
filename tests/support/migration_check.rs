//! Shared helpers for the migration tests of the two workers that own a
//! `migrations/` directory (the relay worker and the auth worker).
//!
//! Included into each crate's test module with `#[path]`, so the two workers are
//! held to one reading of "a numbered migration file". Nothing here touches a
//! network or a Cloudflare account: SQLite is the engine D1 is built on, and an
//! in-memory `rusqlite` connection stands in for it.
//!
//! How a file is read matches how it is applied: `rusqlite::Connection::execute_batch`
//! hands the whole file to SQLite, which skips comments and splits statements
//! itself. Where this module has to look inside the SQL (the destructive-statement
//! check), it strips comments and string literals first, so a `-- DOWN: DROP TABLE x`
//! comment is not a `DROP`.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use rusqlite::Connection;

/// One numbered migration file.
#[derive(Debug, Clone)]
pub struct Migration {
    /// The leading digits of the file name, read as a number (`002_x.sql` is 2, `0003_x.sql` is 3).
    pub number: u32,
    /// The file name.
    pub name: String,
    /// The file as written.
    pub sql: String,
}

/// Every `<digits>_*.sql` file in `dir`, ordered by number and then name.
///
/// The order is numeric, not lexical: the auth worker mixes `002_` with `0003_`,
/// and a lexical sort would put `0003` before `002`.
pub fn load(dir: &Path) -> Vec<Migration> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("sql") {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .expect("utf-8 name")
            .to_string();
        let digits: String = name.chars().take_while(|c| c.is_ascii_digit()).collect();
        assert!(
            !digits.is_empty() && name[digits.len()..].starts_with('_'),
            "{name}: a migration file is named <number>_<what>.sql"
        );
        out.push(Migration {
            number: digits.parse().expect("migration number"),
            sql: fs::read_to_string(&path).unwrap_or_else(|e| panic!("{name}: {e}")),
            name,
        });
    }
    out.sort_by(|a, b| (a.number, &a.name).cmp(&(b.number, &b.name)));
    assert!(!out.is_empty(), "{}: no numbered migrations", dir.display());
    out
}

/// Migration numbers used by more than one file, with the file names.
pub fn duplicate_numbers(migrations: &[Migration]) -> Vec<(u32, Vec<String>)> {
    let mut by_number: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for m in migrations {
        by_number.entry(m.number).or_default().push(m.name.clone());
    }
    by_number
        .into_iter()
        .filter(|(_, names)| names.len() > 1)
        .collect()
}

/// `sql` with `--` and `/* */` comments removed and the inside of string literals
/// and quoted identifiers blanked (the quotes stay), so keyword scans see code only.
pub fn strip_comments_and_strings(sql: &str) -> String {
    let chars: Vec<char> = sql.chars().collect();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '-' if chars.get(i + 1) == Some(&'-') => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '/' if chars.get(i + 1) == Some(&'*') => {
                i += 2;
                while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
                    i += 1;
                }
                i += 2;
                out.push(' ');
            }
            '\'' | '"' | '`' => {
                out.push(c);
                i += 1;
                while i < chars.len() {
                    if chars[i] == c {
                        if chars.get(i + 1) == Some(&c) {
                            i += 2; // doubled quote is an escaped quote
                            continue;
                        }
                        break;
                    }
                    i += 1;
                }
                out.push(c);
                i += 1;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

fn tokens(stmt: &str) -> Vec<String> {
    stmt.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_uppercase())
        .collect()
}

fn is_trigger(toks: &[String]) -> bool {
    toks.first().map(String::as_str) == Some("CREATE")
        && toks.iter().take(4).any(|t| t == "TRIGGER")
}

/// The statements of a file, comments removed, split on `;` outside strings and
/// outside a `CREATE TRIGGER ... BEGIN ... END` body.
pub fn split_statements(sql: &str) -> Vec<String> {
    let clean = strip_comments_and_strings(sql);
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in clean.chars() {
        if ch != ';' {
            cur.push(ch);
            continue;
        }
        let toks = tokens(&cur);
        let in_trigger_body = is_trigger(&toks)
            && toks.iter().any(|t| t == "BEGIN")
            && toks.last().map(String::as_str) != Some("END");
        if in_trigger_body {
            cur.push(ch);
            continue;
        }
        if !toks.is_empty() {
            out.push(cur.trim().to_string());
        }
        cur.clear();
    }
    if !tokens(&cur).is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// Why a statement is destructive, if it is: `DROP`, `DELETE`, `UPDATE`, or
/// `ALTER TABLE ... DROP` / `RENAME`. Looks inside a trigger body as well.
fn destructive_reason(stmt: &str) -> Option<String> {
    let toks = tokens(stmt);
    let first = toks.first()?.as_str();
    match first {
        "DROP" | "DELETE" | "UPDATE" => Some(first.to_string()),
        "ALTER" => toks
            .iter()
            .skip(1)
            .find(|t| matches!(t.as_str(), "DROP" | "RENAME"))
            .map(|t| format!("ALTER TABLE ... {t}")),
        "CREATE" if is_trigger(&toks) => {
            let body_start = stmt.to_ascii_uppercase().find("BEGIN")? + "BEGIN".len();
            stmt[body_start..]
                .split(';')
                .find_map(|piece| destructive_reason(piece.trim().trim_end_matches("END").trim()))
                .map(|r| format!("trigger body: {r}"))
        }
        _ => None,
    }
}

/// The destructive statements in a file, each as `<reason>: <statement, whitespace squeezed>`.
pub fn destructive_statements(m: &Migration) -> Vec<String> {
    split_statements(&m.sql)
        .into_iter()
        .filter_map(|s| {
            destructive_reason(&s).map(|why| {
                let squeezed = s.split_whitespace().collect::<Vec<_>>().join(" ");
                format!("{why}: {squeezed}")
            })
        })
        .collect()
}

/// Whether `e` is SQLite's "duplicate column name" error (a second `ADD COLUMN`).
pub fn is_duplicate_column(e: &rusqlite::Error) -> bool {
    e.to_string().contains("duplicate column name")
}

/// Apply a whole file the way D1 applies a migration: one batch, stopping at the first failure.
pub fn apply_file(db: &Connection, m: &Migration) -> rusqlite::Result<()> {
    db.execute_batch(&m.sql)
}

/// Run `stmts` in order. A duplicate-column error from an `ALTER TABLE ... ADD COLUMN` is
/// tolerated (it is what the workers' own `ensure_schema` ignores) and returned; any other
/// error is returned as `Err` with the statement.
pub fn run_tolerating_duplicate_columns(
    db: &Connection,
    stmts: &[&str],
) -> Result<Vec<String>, String> {
    let mut tolerated = Vec::new();
    for sql in stmts {
        match db.execute_batch(sql) {
            Ok(()) => {}
            Err(e)
                if is_duplicate_column(&e) && sql.to_ascii_uppercase().contains("ADD COLUMN") =>
            {
                tolerated.push((*sql).to_string());
            }
            Err(e) => return Err(format!("{e}: {sql}")),
        }
    }
    Ok(tolerated)
}

/// One column as `PRAGMA table_info` reports it.
pub type Column = (String, String, bool, Option<String>, i64);

/// The schema as a comparable value: for each table its columns in order, plus the
/// names of indexes and triggers (keyed `index:<name>` and `trigger:<name>`).
#[derive(Debug, PartialEq, Eq, Clone, Default)]
pub struct Schema {
    pub tables: BTreeMap<String, Vec<Column>>,
    pub indexes: Vec<String>,
    pub triggers: Vec<String>,
}

/// Read the schema of `db`.
pub fn schema(db: &Connection) -> Schema {
    let mut out = Schema::default();
    let names = |kind: &str| -> Vec<String> {
        let mut st = db
            .prepare("SELECT name FROM sqlite_master WHERE type = ?1 AND name NOT LIKE 'sqlite_%' ORDER BY name")
            .expect("sqlite_master");
        st.query_map([kind], |r| r.get::<_, String>(0))
            .expect("query")
            .map(|r| r.expect("row"))
            .collect()
    };
    for table in names("table") {
        let mut st = db
            .prepare("SELECT name, type, \"notnull\", dflt_value, pk FROM pragma_table_info(?1) ORDER BY cid")
            .expect("table_info");
        let cols = st
            .query_map([&table], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)? != 0,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })
            .expect("query")
            .map(|r| r.expect("row"))
            .collect();
        out.tables.insert(table, cols);
    }
    out.indexes = names("index");
    out.triggers = names("trigger");
    out
}

/// A readable account of how two schemas differ, empty when they agree.
/// Column order within a table is ignored: `ADD COLUMN` always appends, so the
/// same columns reached by `CREATE` and by `ALTER` sit in different positions.
pub fn diff(left_name: &str, left: &Schema, right_name: &str, right: &Schema) -> Vec<String> {
    let mut out = Vec::new();
    for (t, lc) in &left.tables {
        match right.tables.get(t) {
            None => out.push(format!("table {t}: only in {left_name}")),
            Some(rc) => {
                let mut a = lc.clone();
                let mut b = rc.clone();
                a.sort();
                b.sort();
                if a != b {
                    out.push(format!("table {t}: columns differ\n    {left_name}: {a:?}\n    {right_name}: {b:?}"));
                }
            }
        }
    }
    for t in right
        .tables
        .keys()
        .filter(|t| !left.tables.contains_key(*t))
    {
        out.push(format!("table {t}: only in {right_name}"));
    }
    for (kind, l, r) in [
        ("index", &left.indexes, &right.indexes),
        ("trigger", &left.triggers, &right.triggers),
    ] {
        for n in l.iter().filter(|n| !r.contains(n)) {
            out.push(format!("{kind} {n}: only in {left_name}"));
        }
        for n in r.iter().filter(|n| !l.contains(n)) {
            out.push(format!("{kind} {n}: only in {right_name}"));
        }
    }
    out
}

/// Destructive statements that are allowed, per file name, each with the reason.
/// A file not listed here must contain none.
pub type DestructiveAllowlist<'a> = &'a [(&'a str, &'a str)];

/// The numbered migrations from `first` on that contain a destructive statement and are not
/// in `allow`, plus the allowlist entries that no longer match anything (so a stale entry fails).
pub fn destructive_violations(
    migrations: &[Migration],
    first: u32,
    allow: DestructiveAllowlist<'_>,
) -> Vec<String> {
    let mut out = Vec::new();
    for m in migrations.iter().filter(|m| m.number >= first) {
        let found = destructive_statements(m);
        let allowed = allow
            .iter()
            .any(|(n, why)| *n == m.name && !why.trim().is_empty());
        if !found.is_empty() && !allowed {
            out.push(format!(
                "{} has destructive statements and no allowlist entry: {found:?}",
                m.name
            ));
        }
    }
    for (name, why) in allow {
        match migrations.iter().find(|m| m.name == *name) {
            None => out.push(format!("allowlist entry {name} matches no file")),
            Some(m) if destructive_statements(m).is_empty() => {
                out.push(format!("allowlist entry {name} ({why}) no longer needed: the file has no destructive statement"))
            }
            Some(_) => {}
        }
    }
    out
}
