//! Single flight for the relay's one-shot aggregate verbs (`SECTION-STATS`,
//! `TOPIC-PAGE`): one computation per key at a time, every concurrent
//! reader of that key waiting for it, and a cap on how many keys compute at
//! once in the isolate.
//!
//! The Durable Object is single threaded, so the state is `RefCell`/`Cell`
//! and a waiter is woken through its stored `Waker`.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

/// Most requests that may wait on one key's computation. Each holds a slot
/// and a waker until the leader answers; past this a request is refused
/// busy like one that found every computation slot taken.
pub(crate) const MAX_WAITERS: usize = 64;

/// Most requests that may wait for a computation slot to come free. Past this
/// a request is refused busy.
pub(crate) const MAX_QUEUED: usize = 64;

/// What the leader hands its waiters: its value, or the error text.
pub(crate) type Flown<V> = Result<V, String>;

/// One waiter's slot for the leader's answer.
pub(crate) struct Slot<V> {
    value: RefCell<Option<Flown<V>>>,
    waker: RefCell<Option<std::task::Waker>>,
}

impl<V> Slot<V> {
    fn new() -> Rc<Self> {
        Rc::new(Self {
            value: RefCell::new(None),
            waker: RefCell::new(None),
        })
    }

    fn fill(&self, v: Flown<V>) {
        if self.value.borrow().is_none() {
            *self.value.borrow_mut() = Some(v);
            if let Some(w) = self.waker.borrow_mut().take() {
                w.wake();
            }
        }
    }

    /// The leader's answer, once it has one.
    pub(crate) async fn wait(self: &Rc<Self>) -> Flown<V> {
        std::future::poll_fn(|cx| {
            if let Some(v) = self.value.borrow_mut().take() {
                return std::task::Poll::Ready(v);
            }
            *self.waker.borrow_mut() = Some(cx.waker().clone());
            std::task::Poll::Pending
        })
        .await
    }
}

/// Single flight per key, and at most `MAX` computations in the isolate
/// across keys (the COUNT builder's `InflightGuard` /
/// `COUNT_FULL_MAX_CONCURRENT` pattern). Readers of a key already being
/// computed wait for that one answer (each was admitted on its own first),
/// at most [`MAX_WAITERS`] of them; past either cap a request is refused
/// busy.
pub(crate) struct SingleFlight<V, const MAX: u32> {
    inflight: RefCell<HashMap<String, Vec<Rc<Slot<V>>>>>,
    running: Cell<u32>,
    /// Requests waiting for a slot, oldest first.
    queued: RefCell<Vec<Rc<Slot<()>>>>,
}

impl<V, const MAX: u32> Default for SingleFlight<V, MAX> {
    fn default() -> Self {
        Self {
            inflight: RefCell::new(HashMap::new()),
            running: Cell::new(0),
            queued: RefCell::new(Vec::new()),
        }
    }
}

/// What a request does: compute, wait for the computation running, or
/// refuse.
pub(crate) enum Role<'a, V: Clone, const MAX: u32> {
    /// Compute, then [`LeadGuard::finish`].
    Lead(LeadGuard<'a, V, MAX>),
    /// Wait for the leader's answer.
    Wait(Rc<Slot<V>>),
    /// Too many computations running, or too many requests already
    /// waiting on this one.
    Busy,
}

impl<V: Clone, const MAX: u32> SingleFlight<V, MAX> {
    /// The role of a request for `key`.
    pub(crate) fn begin(&self, key: &str) -> Role<'_, V, MAX> {
        if let Some(waiters) = self.inflight.borrow_mut().get_mut(key) {
            if waiters.len() >= MAX_WAITERS {
                return Role::Busy;
            }
            let slot = Slot::new();
            waiters.push(slot.clone());
            return Role::Wait(slot);
        }
        if self.running.get() >= MAX {
            return Role::Busy;
        }
        self.running.set(self.running.get() + 1);
        self.inflight
            .borrow_mut()
            .insert(key.to_string(), Vec::new());
        Role::Lead(LeadGuard {
            sf: self,
            key: key.to_string(),
        })
    }

    /// Queue for a computation slot after [`Role::Busy`]: the slot is filled
    /// when a computation ends, and the request then starts again from
    /// [`SingleFlight::begin`]. `None` when queueing cannot help: a slot is
    /// free (the request was refused for its key's [`MAX_WAITERS`]), or
    /// [`MAX_QUEUED`] requests wait already.
    ///
    /// Every queued request is woken each time, oldest first, and those that
    /// find the slots taken again queue again. Waking only one would strand
    /// the rest whenever that one no longer needs the slot.
    pub(crate) fn queue(&self) -> Option<Rc<Slot<()>>> {
        let mut queued = self.queued.borrow_mut();
        if self.running.get() < MAX || queued.len() >= MAX_QUEUED {
            return None;
        }
        let slot = Slot::new();
        queued.push(slot.clone());
        Some(slot)
    }
}

/// The leader's hold on its key and on one concurrency slot, released on
/// drop; waiters not answered by then get an error.
pub(crate) struct LeadGuard<'a, V: Clone, const MAX: u32> {
    sf: &'a SingleFlight<V, MAX>,
    key: String,
}

impl<V: Clone, const MAX: u32> LeadGuard<'_, V, MAX> {
    /// Hand `answer` to every waiter and release the key.
    pub(crate) fn finish(self, answer: Flown<V>) {
        self.release(answer);
    }

    fn release(&self, answer: Flown<V>) {
        let waiters = self.sf.inflight.borrow_mut().remove(&self.key);
        for w in waiters.into_iter().flatten() {
            w.fill(answer.clone());
        }
    }
}

impl<V: Clone, const MAX: u32> Drop for LeadGuard<'_, V, MAX> {
    fn drop(&mut self) {
        self.release(Err("computation abandoned".into()));
        self.sf.running.set(self.sf.running.get().saturating_sub(1));
        for w in self.sf.queued.take() {
            w.fill(Ok(()));
        }
    }
}
