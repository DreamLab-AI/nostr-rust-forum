//! The clock, timers, tasks and console of whatever this code runs in.
//!
//! In the browser these are `Date.now`, `setTimeout`, the microtask queue and
//! the console. Off it (the native test builds) they are the virtual ones in
//! [`virtual_time`], so code that waits, signs asynchronously or logs runs in
//! an ordinary `cargo test`, and a test moves the clock itself.

use std::future::Future;

/// Epoch milliseconds.
pub fn now_ms() -> f64 {
    #[cfg(target_arch = "wasm32")]
    return js_sys::Date::now();
    #[cfg(not(target_arch = "wasm32"))]
    return virtual_time::now_ms();
}

/// Run `task` on this thread without waiting for it.
pub fn spawn_local(task: impl Future<Output = ()> + 'static) {
    #[cfg(target_arch = "wasm32")]
    wasm_bindgen_futures::spawn_local(task);
    #[cfg(not(target_arch = "wasm32"))]
    virtual_time::spawn(Box::pin(task));
}

/// What `task` gives if it ends within `ms`, else `None` (and it is dropped).
pub async fn within<T>(ms: i32, task: impl Future<Output = T>) -> Option<T> {
    use futures_util::future::{select, Either};
    let alarm = crate::relay::OneShot::new();
    let ring = alarm.clone();
    super::set_timeout_once(move || ring.fill(()), ms);
    let (task, alarm) = (std::pin::pin!(task), std::pin::pin!(alarm.wait()));
    match select(task, alarm).await {
        Either::Left((value, _)) => Some(value),
        Either::Right(_) => None,
    }
}

/// Resolve after `ms` milliseconds.
pub async fn sleep(ms: i32) {
    let _ = within(ms, std::future::pending::<()>()).await;
}

/// Write to the console as an error.
pub fn error(line: &str) {
    #[cfg(target_arch = "wasm32")]
    web_sys::console::error_1(&line.into());
    #[cfg(not(target_arch = "wasm32"))]
    virtual_time::record(line);
}

/// Write to the console at its ordinary level.
pub fn log(line: &str) {
    #[cfg(target_arch = "wasm32")]
    web_sys::console::log_1(&line.into());
    #[cfg(not(target_arch = "wasm32"))]
    virtual_time::record(line);
}

/// Write to the console as a warning.
pub fn warn(line: &str) {
    #[cfg(target_arch = "wasm32")]
    web_sys::console::warn_1(&line.into());
    #[cfg(not(target_arch = "wasm32"))]
    virtual_time::record(line);
}

/// A clock that only moves when a test moves it, with the timers and tasks
/// waiting on it. One per thread, so tests do not see each other's.
#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub mod virtual_time {
    use std::cell::{Cell, RefCell};
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Wake, Waker};

    type Task = Pin<Box<dyn Future<Output = ()>>>;

    struct Timer {
        due: u64,
        seq: u64,
        run: Box<dyn FnOnce()>,
    }

    /// Set when a task is woken, so [`settle`] knows to go round again.
    #[derive(Default)]
    struct Woken(AtomicBool);

    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    thread_local! {
        static NOW: Cell<u64> = const { Cell::new(1_800_000_000_000) };
        static SEQ: Cell<u64> = const { Cell::new(0) };
        static TIMERS: RefCell<Vec<Timer>> = const { RefCell::new(Vec::new()) };
        static TASKS: RefCell<Vec<Task>> = const { RefCell::new(Vec::new()) };
        static CONSOLE: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        static WOKEN: Arc<Woken> = Arc::default();
    }

    struct Reactive;

    impl leptos::task::CustomExecutor for Reactive {
        fn spawn(&self, task: leptos::task::any_spawner::PinnedFuture<()>) {
            spawn(task);
        }
        fn spawn_local(&self, task: leptos::task::any_spawner::PinnedLocalFuture<()>) {
            spawn(task);
        }
        fn poll_local(&self) {
            settle();
        }
    }

    /// Let reactive effects run on this clock. Call before creating one.
    pub fn install() {
        // An error means another test has already installed the same thing.
        let _ = leptos::task::Executor::init_custom_executor(Reactive);
    }

    pub(super) fn now_ms() -> f64 {
        NOW.with(Cell::get) as f64
    }

    pub(super) fn spawn(task: Task) {
        TASKS.with(|t| t.borrow_mut().push(task));
    }

    pub(super) fn record(line: &str) {
        CONSOLE.with(|c| c.borrow_mut().push(line.to_string()));
    }

    pub(in crate::utils) fn after(delay_ms: i32, run: Box<dyn FnOnce()>) {
        let seq = SEQ.with(|s| s.replace(s.get() + 1));
        let due = NOW.with(Cell::get) + delay_ms.max(0) as u64;
        TIMERS.with(|t| t.borrow_mut().push(Timer { due, seq, run }));
    }

    /// Take the console lines written so far.
    pub fn take_console() -> Vec<String> {
        CONSOLE.with(|c| std::mem::take(&mut *c.borrow_mut()))
    }

    /// Run every task (reactive effects included) as far as it goes without
    /// the clock moving.
    pub fn settle() {
        let woken = WOKEN.with(Arc::clone);
        let waker = Waker::from(woken.clone());
        let mut cx = Context::from_waker(&waker);
        loop {
            woken.0.store(false, Ordering::SeqCst);
            let mut batch = TASKS.with(|t| std::mem::take(&mut *t.borrow_mut()));
            batch.retain_mut(|task| task.as_mut().poll(&mut cx).is_pending());
            let spawned = TASKS.with(|t| {
                let mut t = t.borrow_mut();
                let spawned = !t.is_empty();
                batch.append(&mut t);
                *t = batch;
                spawned
            });
            if !spawned && !woken.0.load(Ordering::SeqCst) {
                return;
            }
        }
    }

    /// Move the clock on by `ms`, firing the timers that come due in order.
    pub fn advance(ms: u64) {
        settle();
        let end = NOW.with(Cell::get) + ms;
        loop {
            let next = TIMERS.with(|t| {
                let mut t = t.borrow_mut();
                let i = (0..t.len())
                    .filter(|&i| t[i].due <= end)
                    .min_by_key(|&i| (t[i].due, t[i].seq))?;
                Some(t.swap_remove(i))
            });
            let Some(timer) = next else { break };
            NOW.with(|n| n.set(n.get().max(timer.due)));
            (timer.run)();
            settle();
        }
        NOW.with(|n| n.set(end));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[test]
    fn a_task_that_outlasts_its_limit_gives_nothing() {
        let seen: Rc<RefCell<Vec<Option<u8>>>> = Rc::default();
        let (a, b) = (seen.clone(), seen.clone());
        spawn_local(async move {
            let quick = within(50, std::future::ready(7)).await;
            a.borrow_mut().push(quick);
        });
        spawn_local(async move {
            let never = within(50, std::future::pending::<u8>()).await;
            b.borrow_mut().push(never);
        });
        virtual_time::advance(49);
        assert_eq!(*seen.borrow(), [Some(7)]);
        virtual_time::advance(1);
        assert_eq!(*seen.borrow(), [Some(7), None]);
    }

    #[test]
    fn timers_fire_in_order_and_only_when_the_clock_reaches_them() {
        let seen: Rc<RefCell<Vec<u32>>> = Rc::default();
        for (delay, tag) in [(200, 2), (100, 1), (300, 3)] {
            let seen = seen.clone();
            crate::utils::set_timeout_once(move || seen.borrow_mut().push(tag), delay);
        }
        virtual_time::advance(99);
        assert!(seen.borrow().is_empty());
        virtual_time::advance(101);
        assert_eq!(*seen.borrow(), [1, 2]);
        virtual_time::advance(1_000);
        assert_eq!(*seen.borrow(), [1, 2, 3]);
    }
}
