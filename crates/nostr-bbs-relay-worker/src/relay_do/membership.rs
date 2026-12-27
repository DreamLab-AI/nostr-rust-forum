//! What a writer may see, for a refusal that hangs on it.
//!
//! The relay remembers a member's groups for a minute. A refusal that comes from
//! what it remembers is given only once the groups, read afresh, say the same: a
//! member who joined a moment ago is not told that a board is unknown. Groups that
//! cannot be read refuse with "try again" and are not remembered. Both are asked
//! before and apart from whether what the event names is there, so that neither
//! tells a hidden board from an absent one.

use super::nip_handlers::{REFERENCE_LOOKUP_REFUSAL, REFERENCE_UNKNOWN_REFUSAL};
use super::NostrRelayDO;
use crate::auth;
use crate::trust::{self, LookupFailed};

/// A member's groups, and whether they are flagged as an admin.
pub(crate) type Groups = (Vec<String>, bool);

/// Where members' groups are read.
pub(crate) trait Memberships {
    /// As remembered.
    fn remembered(&self, key: &str) -> Option<Groups>;
    /// Read now, and remembered.
    async fn read(&self, key: &str) -> Result<Groups, LookupFailed>;
}

impl Memberships for NostrRelayDO {
    fn remembered(&self, key: &str) -> Option<Groups> {
        self.cohort_cache.get(key, auth::js_now_secs())
    }

    async fn read(&self, key: &str) -> Result<Groups, LookupFailed> {
        let fresh = trust::read_cohorts(key, &self.env).await?;
        let now = auth::js_now_secs();
        self.cohort_cache.insert(key, fresh.clone(), now);
        Ok(fresh)
    }
}

/// `judge` by the groups of `writer`, and those groups. It is asked again when it
/// refused what an event names as unknown by remembered groups that have changed.
pub(crate) async fn judged_by_groups<M: Memberships, T>(
    members: &M,
    writer: &str,
    judge: impl AsyncFn(&Groups) -> Result<T, &'static str>,
) -> Result<(T, Groups), &'static str> {
    let remembered = members.remembered(writer);
    let from_memory = remembered.is_some();
    let read = async || members.read(writer).await.or(Err(REFERENCE_LOOKUP_REFUSAL));
    let groups = match remembered {
        Some(groups) => groups,
        None => read().await?,
    };
    match judge(&groups).await {
        Err(REFERENCE_UNKNOWN_REFUSAL) if from_memory => {
            let fresh = read().await?;
            if fresh == groups {
                return Err(REFERENCE_UNKNOWN_REFUSAL);
            }
            Ok((judge(&fresh).await?, fresh))
        }
        answer => Ok((answer?, groups)),
    }
}

#[cfg(test)]
mod tests {
    use super::super::governance_harness::block_on;
    use super::*;
    use std::cell::{Cell, RefCell};

    struct Members {
        remembered: RefCell<Option<Groups>>,
        now: Option<Groups>,
        reads: Cell<usize>,
    }

    impl Memberships for Members {
        fn remembered(&self, _: &str) -> Option<Groups> {
            self.remembered.borrow().clone()
        }

        async fn read(&self, _: &str) -> Result<Groups, LookupFailed> {
            self.reads.set(self.reads.get() + 1);
            let now = self.now.clone().ok_or(LookupFailed)?;
            *self.remembered.borrow_mut() = Some(now.clone());
            Ok(now)
        }
    }

    fn groups(of: &[&str]) -> Groups {
        (of.iter().map(|g| g.to_string()).collect(), false)
    }

    /// The answer about a board `there` in the zone of `family` or not, how often
    /// the groups were read, and how often the board was judged.
    fn asked(
        remembered: Option<&[&str]>,
        now: Option<&[&str]>,
        there: bool,
    ) -> (Result<(), &'static str>, usize, usize) {
        let members = Members {
            remembered: RefCell::new(remembered.map(groups)),
            now: now.map(groups),
            reads: Cell::new(0),
        };
        let judged = Cell::new(0);
        let judge = async |groups: &Groups| {
            judged.set(judged.get() + 1);
            let seen = there && groups.0.iter().any(|g| g == "family");
            seen.then_some(()).ok_or(REFERENCE_UNKNOWN_REFUSAL)
        };
        let answer = block_on(judged_by_groups(&members, "me", judge));
        if now.is_none() {
            assert_eq!(members.remembered(""), remembered.map(groups), "a failure");
        }
        (answer.map(|_| ()), members.reads.get(), judged.get())
    }

    const UNKNOWN: Result<(), &str> = Err(REFERENCE_UNKNOWN_REFUSAL);
    const AGAIN: Result<(), &str> = Err(REFERENCE_LOOKUP_REFUSAL);
    const FAMILY: Option<&[&str]> = Some(&["family"]);
    const NONE: Option<&[&str]> = Some(&[]);

    /// A member who joined a moment ago is let through; for one who did not, a
    /// hidden board and an absent one cost the same.
    #[test]
    fn a_refusal_from_memory_is_checked_once() {
        assert_eq!(asked(NONE, FAMILY, true), (Ok(()), 1, 2));
        assert_eq!(asked(NONE, FAMILY, false), (UNKNOWN, 1, 2));
        for there in [true, false] {
            assert_eq!(asked(NONE, NONE, there), (UNKNOWN, 1, 1));
            // Read a moment ago: nothing to check.
            assert_eq!(asked(None, NONE, there), (UNKNOWN, 1, 1));
        }
        assert_eq!(asked(FAMILY, NONE, true), (Ok(()), 0, 1));
    }

    /// A failed read says "try again" about every board.
    #[test]
    fn a_failed_read_is_no_refusal_of_the_board() {
        for there in [true, false] {
            assert_eq!(asked(None, None, there), (AGAIN, 1, 0));
            assert_eq!(asked(NONE, None, there), (AGAIN, 1, 1));
        }
    }

    /// Only that refusal is checked.
    #[test]
    fn another_refusal_stands() {
        let members = Members {
            remembered: RefCell::new(Some(groups(&[]))),
            now: Some(groups(&["family"])),
            reads: Cell::new(0),
        };
        let judge = async |_: &Groups| Err::<(), _>("blocked: other");
        let answer = block_on(judged_by_groups(&members, "me", judge));
        assert_eq!(answer, Err("blocked: other"));
        assert_eq!(members.reads.get(), 0);
    }
}
