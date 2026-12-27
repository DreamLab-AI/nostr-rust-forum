//! Looking again at gift wraps that were dealt with before, when the signer
//! is a browser extension.
//!
//! A key can be missing although its grant was opened long ago: the row it
//! was stored in has no owner (see [`super::key_owner`]), or an earlier look
//! refused it. Only opening the grants again can tell, and a grant looks like
//! any direct message until it is open, so every wrap has to be tried. A key
//! held in the page does that unseen. An extension may ask the member about
//! each one, so there the wraps are only collected ([`KeyCheck::hold`]) and
//! the member is told how many there are. The check runs when they ask for it,
//! one wrap at a time (NIP-07 has no call that opens several), and stops at
//! the first one the extension does not open.
//!
//! [`KeyCheck`] is pure. The message list waits for the same extension, so
//! [`crate::dm::opening`] holds the wraps of both and runs the check, and
//! [`use_key_check_line`] is what both clients render.

use leptos::prelude::*;

use crate::dm::opening;

/// Where the check is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Stage {
    /// Not started, or finished.
    #[default]
    Offered,
    /// Opening wraps, one at a time.
    Running,
    /// Ended early: a wrap was not opened. The rest wait for the member.
    Stopped,
}

/// What a page needs to know about the check.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status {
    /// Wraps still to open, the one being opened included.
    pub left: usize,
    /// Requests for what else the same run does (see
    /// [`Extra`](crate::dm::opening::Extra)).
    pub extras: usize,
    /// Where the check is.
    pub stage: Stage,
}

/// The wraps to look at again; `J` is what the store needs to open one.
#[derive(Debug)]
pub struct KeyCheck<J> {
    /// By wrap id, next one last.
    held: Vec<(String, J)>,
    /// The wrap being opened.
    current: Option<String>,
    stage: Stage,
}

impl<J> Default for KeyCheck<J> {
    fn default() -> Self {
        Self {
            held: Vec::new(),
            current: None,
            stage: Stage::Offered,
        }
    }
}

impl<J> KeyCheck<J> {
    /// Collect a wrap, once.
    pub fn hold(&mut self, id: &str, job: J) {
        let known =
            self.current.as_deref() == Some(id) || self.held.iter().any(|(held, _)| held == id);
        if !known {
            self.held.push((id.to_string(), job));
        }
    }

    /// Collect a wrap that is tried after all others.
    pub fn hold_last(&mut self, id: &str, job: J) {
        if !self.held.iter().any(|(held, _)| held == id) {
            self.held.insert(0, (id.to_string(), job));
        }
    }

    /// The member asked for the check. Returns whether it starts now.
    pub fn start(&mut self) -> bool {
        if self.stage == Stage::Running || self.held.is_empty() {
            return false;
        }
        self.stage = Stage::Running;
        true
    }

    /// The next wrap to open among those `wanted` by id, last collected
    /// first: wraps arrive newest first, and grants are usually the oldest.
    /// `None` ends the run.
    pub fn take_next(&mut self, wanted: impl Fn(&str) -> bool) -> Option<(String, J)> {
        if self.stage != Stage::Running {
            return None;
        }
        let next = self
            .held
            .iter()
            .rposition(|(id, _)| wanted(id))
            .map(|i| self.held.remove(i));
        match &next {
            Some((id, _)) => self.current = Some(id.clone()),
            None => self.stage = Stage::Offered,
        }
        next
    }

    /// End a run between two wraps; the rest are offered again. A run that
    /// stopped by itself stays stopped.
    pub fn pause(&mut self) {
        if self.stage == Stage::Running {
            self.stage = Stage::Offered;
        }
    }

    /// The wrap last handed out is dealt with.
    pub fn opened(&mut self) {
        self.current = None;
    }

    /// The wrap last handed out was not opened: stop. It goes to the back, so
    /// a wrap nobody can read does not keep the others from being tried next
    /// time.
    pub fn not_opened(&mut self, job: J) {
        if let Some(id) = self.current.take() {
            self.held.insert(0, (id, job));
        }
        self.stage = Stage::Stopped;
    }

    /// What to show.
    pub fn status(&self) -> Status {
        Status {
            left: self.held.len() + usize::from(self.current.is_some()),
            extras: 0,
            stage: self.stage,
        }
    }
}

/// The line as it reads now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    /// The explanation.
    pub text: &'static str,
    /// The button's label, which says what it may cost.
    pub button: String,
    /// Whether pressing the button does something.
    pub can_ask: bool,
}

/// What a closed post says beside the button, while there is one.
pub const IN_POST: &str = "Your key may be in a message your signing extension has not opened yet.";

/// Requests an extension gets for one wrap: the wrap, then the seal in it.
const REQUESTS_PER_WRAP: usize = 2;

/// What to show: nothing unless the member lacks a key a post needs or the
/// relay asks for (`wanted`) and there are wraps to look at.
fn shown(status: Status, wanted: bool) -> Option<Shown> {
    if status.left == 0 || !(wanted || status.stage == Stage::Running) {
        return None;
    }
    let offer = format!(
        "Check my keys (may ask your extension up to {} times)",
        status.left * REQUESTS_PER_WRAP + status.extras
    );
    Some(match status.stage {
        Stage::Offered => Shown {
            text: "You don't have a key yet that this forum's encrypted posts need. It may be among the private messages sent to your account, which your signing extension has to open.",
            button: offer,
            can_ask: true,
        },
        Stage::Running => Shown {
            text: "Looking for your keys. Your signing extension may ask you about each message.",
            button: format!("Checking, {} left", status.left),
            can_ask: false,
        },
        Stage::Stopped => Shown {
            text: "The check stopped because a message could not be opened. Your signing extension may be locked, or the request was refused.",
            button: offer,
            can_ask: true,
        },
    })
}

/// The line, and how to start the check. See [`use_key_check_line`].
#[derive(Clone, Copy)]
pub struct KeyCheckLine {
    /// The line, or `None` when there is nothing to offer.
    pub shown: Memo<Option<Shown>>,
}

impl KeyCheckLine {
    /// Start the check. Does nothing while one runs.
    pub fn check(self) {
        opening::check_keys();
    }
}

/// Follow the key check for the current component.
pub fn use_key_check_line() -> KeyCheckLine {
    let store = super::store::try_use_zone_key_store();
    KeyCheckLine {
        shown: Memo::new(move |_| {
            store.and_then(|s| shown(opening::key_check_status(), s.misses_a_key()))
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(ids: &[&str]) -> KeyCheck<()> {
        let mut c = KeyCheck::default();
        for id in ids {
            c.hold(id, ());
        }
        c
    }

    fn status(left: usize, stage: Stage) -> Status {
        Status {
            left,
            stage,
            extras: 0,
        }
    }

    #[test]
    fn nothing_is_opened_until_the_member_asks() {
        let mut c = check(&["new", "old"]);
        assert_eq!(c.status(), status(2, Stage::Offered));
        assert!(c.take_next(|_| true).is_none());
        assert!(c.start());
        assert!(!c.start(), "one run at a time");
        assert_eq!(c.take_next(|_| true).unwrap().0, "old");
        assert_eq!(c.status(), status(2, Stage::Running));
    }

    #[test]
    fn a_wrap_is_collected_once() {
        let mut c = check(&["a", "a"]);
        assert_eq!(c.status().left, 1);
        c.start();
        c.take_next(|_| true);
        c.hold("a", ());
        assert_eq!(c.status().left, 1, "nor while it is being opened");
    }

    #[test]
    fn a_run_ends_when_every_wrap_was_opened() {
        let mut c = check(&["a", "b"]);
        c.start();
        while c.take_next(|_| true).is_some() {
            c.opened();
        }
        assert_eq!(c.status(), status(0, Stage::Offered));
        assert!(!c.start(), "nothing left to look at");
    }

    #[test]
    fn the_first_wrap_not_opened_stops_the_run() {
        let mut c = check(&["a", "b", "c"]);
        c.start();
        c.take_next(|_| true);
        c.opened();
        assert_eq!(c.take_next(|_| true).unwrap().0, "b");
        c.not_opened(());
        assert_eq!(c.status(), status(2, Stage::Stopped));
        assert!(c.take_next(|_| true).is_none(), "no further request");
        // Asked again, it goes on with another wrap and comes back to "b".
        assert!(c.start());
        assert_eq!(c.take_next(|_| true).unwrap().0, "a");
        c.opened();
        assert_eq!(c.take_next(|_| true).unwrap().0, "b");
    }

    #[test]
    fn the_offer_says_how_often_the_extension_may_ask() {
        let line = shown(status(7, Stage::Offered), true).unwrap();
        assert!(line.text.starts_with("You don't have a key yet"));
        assert_eq!(
            line.button,
            "Check my keys (may ask your extension up to 14 times)"
        );
        assert!(line.can_ask);
        let one = shown(status(1, Stage::Stopped), true).unwrap();
        assert_eq!(
            one.button,
            "Check my keys (may ask your extension up to 2 times)"
        );
        assert!(one.can_ask);
        assert!(!shown(status(3, Stage::Running), true).unwrap().can_ask);
    }

    #[test]
    fn nothing_is_offered_while_no_key_is_missing() {
        assert_eq!(shown(status(7, Stage::Offered), false), None);
        assert_eq!(shown(status(0, Stage::Offered), true), None);
        assert!(
            shown(status(2, Stage::Running), false).is_some(),
            "stays while it runs"
        );
    }

    /// `store.rs` needs a browser to run, so its use of these rules is checked
    /// in its text.
    #[test]
    fn the_store_asks_an_extension_only_through_the_check() {
        let src: String = include_str!("store.rs")
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with("//"))
            .collect::<Vec<_>>()
            .join(" ");
        let part = |from: &str, to: &str| {
            let rest = src
                .split_once(from)
                .unwrap_or_else(|| panic!("no {from}"))
                .1;
            rest.split_once(to)
                .unwrap_or_else(|| panic!("no {to}"))
                .0
                .to_string()
        };
        let handler = part("fn wrap_handler(", "fn member_opens(");
        let hold = handler
            .find("if !inbox && store.member_opens(&ev, &signer) {")
            .expect("held for an extension");
        assert!(handler.contains("let again = force || (old && store.reconfirm.get_value());"));
        assert!(handler[hold..].contains("store.take_opened( WrapJob {"));
        let queue = handler.find("store.enqueue_wrap(").unwrap();
        assert!(handler[hold..queue].contains("done, ); } return; }"));
        // What is queued for an extension carries the opened layers.
        let take = part("fn take_opened(", "fn enqueue_wrap(");
        let ask = take
            .find("let Some(signer) = opening::open_for_keys(&job.ev, &job.signer, done, retry) else {")
            .expect("through the one place that asks");
        assert!(
            ask < take
                .find("self.enqueue_wrap(WrapJob { signer, ..job });")
                .unwrap()
        );
        let load = part("async fn load_stored(", "pub fn start_grant_sync(");
        assert!(load.contains("key_owner::granted_by_owner(r, owner, groups)"));
        assert!(load.contains("key_owner::needs_check(r, owner, groups)"));
        assert!(load.contains("self.reconfirm.set_value(reconfirm);"));
        let grant = part("async fn insert_persisted(", "pub async fn insert_local(");
        assert!(grant.contains("(lease.owner(), &key, Some(grant_id))"));
    }
}
