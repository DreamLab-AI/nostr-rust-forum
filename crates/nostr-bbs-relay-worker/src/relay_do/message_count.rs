//! Counting the messages that name a channel or a topic, a bounded piece at a time,
//! and how much of that one network address may ask for (ADR-2018).
//!
//! What a message costs to count depends on how its tags are written, so a piece is
//! planned before it is counted: [`plan_sql`] goes over the next messages without
//! taking their tags apart and stops where counting them would read
//! [`PAGE_COST`] rows. Pieces begin and end at a message, not at a second, so any
//! number of messages of one second can be counted.
//!
//! The follow-up questions about topics, which a client asks on its own, are paid
//! from an [`Allowance`].

use super::filter::{self, FilterQuery};
use super::section_stats::Read;
use nostr_bbs_core::event::NostrEvent;
use serde::Deserialize;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

/// Where a message stands in the order they are counted in: `(created_at, id)`.
pub(crate) type Key = (u64, String);

/// Before every message of `second`.
pub(crate) fn start_of(second: u64) -> Key {
    (second, String::new())
}

/// After every message of `second`: no id sorts after this.
pub(crate) fn end_of(second: u64) -> Key {
    (second, "~".into())
}

/// The most messages in one piece.
pub(crate) const PAGE_POSTS: u64 = 2_000;

/// The most rows counting one piece reads.
pub(crate) const PAGE_COST: u64 = 400_000;

/// The most rows planning one piece reads: for each message its tag row and itself,
/// and what adding up takes.
pub(crate) const PLAN_ROWS: u64 = PAGE_POSTS * 6 + 10;

/// The most rows [`filter::build_readable_count`] reads for one message.
pub(crate) const READABLE_POST_ROWS: u64 = 150;

// One statement stays well under a million rows.
const _: () = assert!(PAGE_POSTS * READABLE_POST_ROWS <= PAGE_COST && PAGE_COST <= 1_000_000);

/// The next piece after `(?2, ?3)`, up to second `?4`, of the messages naming `?1`:
/// where it ends, how many messages it has, what counting them reads, how many may
/// expire, and how many were looked at. At most `?5` messages, and `?6` rows to
/// count, but one message at least.
pub(crate) fn plan_sql() -> String {
    format!(
        "WITH page AS (SELECT d.created_at AS c, d.event_id AS i, {} AS k, {} AS x \
         FROM event_tags d CROSS JOIN events ON events.id = d.event_id \
         WHERE d.name = 'e' AND d.value = ?1 AND (d.created_at, d.event_id) > (?2, ?3) \
           AND d.created_at <= ?4 ORDER BY d.created_at, d.event_id LIMIT ?5), \
         w AS (SELECT c, i, SUM(k) OVER o AS k, SUM(x) OVER o AS x, ROW_NUMBER() OVER o AS n, \
           COUNT(*) OVER () AS seen FROM page \
           WINDOW o AS (ORDER BY c, i ROWS UNBOUNDED PRECEDING)) \
         SELECT c, i, k, x, MAX(n) AS n, seen FROM w WHERE k <= ?6 OR n = 1",
        filter::sql_count_cost(),
        filter::SQL_MAY_EXPIRE
    )
}

/// The row [`plan_sql`] answers with; all NULL when no message is left.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct PlanRow {
    c: Option<f64>,
    i: Option<String>,
    k: Option<f64>,
    x: Option<f64>,
    n: Option<f64>,
    seen: Option<f64>,
}

/// One group of [`filter::build_channel_count`].
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct GroupRow {
    ch: Option<String>,
    pub(crate) n: f64,
}

/// The statements of a count, so that it is the same on D1 and in tests.
pub(crate) trait CountDb {
    /// The most messages in one piece.
    fn posts(&self) -> u64 {
        PAGE_POSTS
    }
    /// [`plan_sql`].
    async fn plan(&self, value: &str, after: &Key, hi: u64, cost: u64) -> Read<PlanRow>;
    /// A grouped count.
    async fn groups(&self, q: &FilterQuery) -> Read<GroupRow>;
    /// The events of a statement.
    async fn events(&self, q: &FilterQuery) -> Read<NostrEvent>;
}

/// Why a count has no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Stop {
    /// Whoever asks has used up their [`Allowance`].
    Spent,
    /// The database could not answer, or the count is still being made.
    Failed(String),
}

impl From<String> for Stop {
    fn from(why: String) -> Self {
        Stop::Failed(why)
    }
}

/// One counted piece.
#[derive(Debug, Default)]
pub(crate) struct Piece {
    /// `(own channel, n)`.
    pub(crate) groups: Vec<(String, u64)>,
    /// The messages that expire.
    pub(crate) expiring: Vec<NostrEvent>,
    /// Where the next piece begins; `None` after the last.
    pub(crate) next: Option<Key>,
}

/// A planned piece.
struct Page {
    to: Key,
    cost: u64,
    expiring: bool,
    more: bool,
}

async fn page(
    db: &impl CountDb,
    tab: &Tab<'_>,
    value: &str,
    after: &Key,
    hi: u64,
    cost: u64,
) -> Result<Option<Page>, Stop> {
    tab.reserve(PLAN_ROWS)?;
    let (rows, read) = db.plan(value, after, hi, cost).await?;
    tab.settle(PLAN_ROWS, read);
    let Some(PlanRow {
        c: Some(c),
        i: Some(i),
        k,
        x,
        n,
        seen,
    }) = rows.into_iter().next()
    else {
        return Ok(None);
    };
    let [k, x, n, seen] = [k, x, n, seen].map(|v| v.unwrap_or(0.0) as u64);
    Ok(Some(Page {
        to: (c as u64, i),
        cost: k,
        expiring: x > 0,
        more: n < seen || seen >= db.posts(),
    }))
}

/// Count the next piece of the messages naming `value` after `after`, up to the
/// second `hi`.
pub(crate) async fn count_piece(
    db: &impl CountDb,
    tab: &Tab<'_>,
    value: &str,
    after: &Key,
    hi: u64,
) -> Result<Piece, Stop> {
    let Some(page) = page(db, tab, value, after, hi, PAGE_COST).await? else {
        return Ok(Piece::default());
    };
    let q = filter::build_channel_count(value, after, &page.to);
    // The two statements read the piece's cost together.
    tab.reserve(page.cost)?;
    let (groups, read) = db.groups(&q.grouped).await?;
    let (expiring, more) = if page.expiring {
        db.events(&q.exceptions).await?
    } else {
        (Vec::new(), Some(0))
    };
    tab.settle(page.cost, read.zip(more).map(|(a, b)| a + b));
    Ok(Piece {
        groups: groups
            .into_iter()
            .filter_map(|g| g.ch.map(|ch| (ch, g.n as u64)))
            .collect(),
        expiring,
        next: page.more.then_some(page.to),
    })
}

/// Count all messages naming `value` from the second `lo` to `hi`.
pub(crate) async fn count_range(
    db: &impl CountDb,
    tab: &Tab<'_>,
    value: &str,
    lo: u64,
    hi: u64,
) -> Result<(Vec<(String, u64)>, Vec<NostrEvent>), Stop> {
    let (mut groups, mut expiring) = (Vec::new(), Vec::new());
    let mut after = start_of(lo);
    loop {
        let piece = count_piece(db, tab, value, &after, hi).await?;
        groups = super::read_cache::merge_groups(&groups, &piece.groups);
        expiring.extend(piece.expiring);
        match piece.next {
            Some(next) => after = next,
            None => return Ok((groups, expiring)),
        }
    }
}

/// How many messages naming `value` a viewer may read, from the second `lo` to `hi`,
/// up to [`filter::READABLE_COUNT_MAX`], and whether there are more. `query` builds
/// the statement for one piece.
pub(crate) async fn count_readable(
    db: &impl CountDb,
    tab: &Tab<'_>,
    value: &str,
    (lo, hi): (u64, u64),
    query: impl Fn(&Key, &Key) -> FilterQuery,
) -> Result<(u64, bool), Stop> {
    const MOST: u64 = filter::READABLE_COUNT_MAX;
    let mut after = start_of(lo);
    let mut n = 0;
    // Each message is cheap to look at here, or it is not looked at.
    while let Some(page) = page(db, tab, value, &after, hi, u64::MAX >> 12).await? {
        let most = PAGE_POSTS * READABLE_POST_ROWS;
        tab.reserve(most)?;
        let (rows, read) = db.groups(&query(&after, &page.to)).await?;
        tab.settle(most, read);
        n += rows.first().map_or(0, |row| row.n as u64);
        if n > MOST || !page.more {
            break;
        }
        after = page.to;
    }
    Ok((n.min(MOST), n > MOST))
}

/// The rows a minute that the follow-up questions from one address may read.
pub(crate) const ALLOWANCE_ROWS: u64 = 1_000_000;

/// The most they read in a minute: questions stop when the allowance is used up, and
/// the last piece may begin just before.
#[cfg(test)]
pub(crate) const ALLOWANCE_CEILING: u64 = ALLOWANCE_ROWS + PAGE_COST;

/// What a question about a topic that is closed to whoever asks is charged, whatever
/// it reads: otherwise the charge would tell them how much there is.
pub(crate) const CLOSED_TOPIC_ROWS: u64 = 10_000;

/// Charges are rounded up to this, so that they do not tell one message from none.
/// It is small enough for every topic of a large section to be asked about at once.
pub(crate) const CHARGE_STEP: u64 = 500;

/// What is set aside for the newest message of a topic until it is known what
/// finding it read.
pub(crate) const NEWEST_ROWS: u64 = 10_000;

/// What finding it is charged when the database does not say.
pub(crate) const NEWEST_ROWS_MOST: u64 = 200_000;

const WINDOW_MS: f64 = 60_000.0;

struct Charge {
    id: u64,
    at: f64,
    rows: u64,
}

/// What each address has had read for its follow-up questions in the last minute.
/// The address is the one the frame limit uses (`check_rate_limit`), and like that
/// one it is kept in memory only.
pub(crate) struct Allowance {
    spent: RefCell<HashMap<String, Vec<Charge>>>,
    next: Cell<u64>,
    clock: Box<dyn Fn() -> f64>,
}

impl Allowance {
    /// `clock`: milliseconds.
    pub(crate) fn new(clock: impl Fn() -> f64 + 'static) -> Self {
        Self {
            spent: RefCell::default(),
            next: Cell::default(),
            clock: Box::new(clock),
        }
    }

    /// Begin a question from `ip`, or refuse it: the allowance is used up.
    pub(crate) fn tab(&self, ip: &str) -> Result<Tab<'_>, Stop> {
        let now = (self.clock)();
        let mut spent = self.spent.borrow_mut();
        spent.retain(|_, charges| {
            charges.retain(|c| now - c.at < WINDOW_MS);
            !charges.is_empty()
        });
        let charges = spent.entry(ip.to_string()).or_default();
        if charges.iter().map(|c| c.rows).sum::<u64>() >= ALLOWANCE_ROWS {
            return Err(Stop::Spent);
        }
        let id = self.next.get();
        self.next.set(id + 1);
        charges.push(Charge {
            id,
            at: now,
            rows: CHARGE_STEP,
        });
        Ok(Tab {
            allowance: self,
            ip: ip.to_string(),
            id,
            rows: Cell::new(0),
            closed: Cell::new(false),
        })
    }

    #[cfg(test)]
    pub(crate) fn spent(&self, ip: &str) -> u64 {
        let now = (self.clock)();
        let spent = self.spent.borrow();
        let charges = spent.get(ip).into_iter().flatten();
        let charges = charges.filter(|c| now - c.at < WINDOW_MS);
        charges.map(|c| c.rows).sum()
    }
}

/// What one question is charged.
pub(crate) struct Tab<'a> {
    allowance: &'a Allowance,
    ip: String,
    id: u64,
    /// Read, or set aside for a statement that is running.
    rows: Cell<u64>,
    closed: Cell<bool>,
}

impl Tab<'_> {
    /// Write the charge down, when `allowed` for what the address has spent so far.
    fn write(&self, rows: u64, allowed: impl Fn(u64) -> bool) -> bool {
        let now = (self.allowance.clock)();
        let mut spent = self.allowance.spent.borrow_mut();
        let charges = spent.entry(self.ip.clone()).or_default();
        charges.retain(|c| c.id == self.id || now - c.at < WINDOW_MS);
        if !allowed(charges.iter().map(|c| c.rows).sum()) {
            return false;
        }
        let rows = rows.div_ceil(CHARGE_STEP).max(1) * CHARGE_STEP;
        match charges.iter_mut().find(|c| c.id == self.id) {
            Some(charge) => (charge.at, charge.rows) = (now, rows),
            None => charges.push(Charge {
                id: self.id,
                at: now,
                rows,
            }),
        }
        true
    }

    /// The question is about something closed to whoever asks: from here on it is
    /// charged [`CLOSED_TOPIC_ROWS`] and nothing else.
    pub(crate) fn close(&self) {
        self.closed.set(true);
        self.write(CLOSED_TOPIC_ROWS, |_| true);
    }

    /// Set `rows` aside for a statement, or refuse it: the allowance is used up.
    pub(crate) fn reserve(&self, rows: u64) -> Result<(), Stop> {
        if self.closed.get() {
            return Ok(());
        }
        let with = self.rows.get().saturating_add(rows);
        // The rows of this question's own first step were charged when it began.
        if !self.write(with, |spent| spent < ALLOWANCE_ROWS) {
            return Err(Stop::Spent);
        }
        self.rows.set(with);
        Ok(())
    }

    /// The statement `reserved` was set aside for read `read` rows; when the database
    /// does not say, all of them.
    pub(crate) fn settle(&self, reserved: u64, read: Option<u64>) {
        if self.closed.get() {
            return;
        }
        let rows = self.rows.get().saturating_sub(reserved);
        let rows = rows.saturating_add(read.unwrap_or(reserved));
        self.rows.set(rows);
        self.write(rows, |_| true);
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "message_count_tests.rs"]
mod tests;
