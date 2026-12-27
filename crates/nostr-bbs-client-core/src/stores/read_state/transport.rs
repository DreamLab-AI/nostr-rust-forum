//! One application-root coordinator. Every write follows a verified fetch.
//! Acknowledgement is not a compare-and-swap: read back after a publish to
//! repair a simultaneous writer's lost update. Offline changes remain local.
use super::super::app_data::timed;
use super::{now_secs, sync, ReadStateStore, RelayConnection, State, TAG};
use crate::auth::AuthStore;
use gloo::{events::EventListener, timers::callback::Interval};
use leptos::prelude::*;
use nostr_bbs_core::signer::Signer;
use std::{cell::RefCell, rc::Rc};
use std::{future::Future, pin::Pin};
use sync::LocalOnlyReason as Error;

thread_local! {
    static DRIVER:RefCell<std::rc::Weak<Driver>>=const {RefCell::new(std::rc::Weak::new())};
}

/// Capture the signer before logout. Never use reactive state after logout.
pub(crate) fn sign_out_flush() -> Option<Pin<Box<dyn Future<Output = ()>>>> {
    let d = DRIVER.with(|g| g.borrow().upgrade())?;
    if d.auth.state().with_untracked(|a| a.is_nip07)
        || d.session.borrow().stopped
        || !d.reads.dirty.get_untracked()
        || !d.relay.authenticated().get_untracked()
    {
        return None;
    }
    let signer = d.auth.get_signer()?;
    if !d.reads.active(signer.public_key()) {
        return None;
    }
    let relay = d.relay.clone();
    let mut local = d.reads.state.get_untracked();
    Some(Box::pin(async move {
        let Ok(latest) = sync::fetch_app(&relay, signer.public_key(), TAG).await else {
            return;
        };
        let now = now_secs();
        let remote = if let Some(ev) = latest {
            if ev.created_at >= now {
                return;
            }
            let Ok(copy) = open(&*signer, &ev.content).await else {
                return;
            };
            copy
        } else {
            State::default()
        };
        local.merge(&remote, now);
        let next = local.snapshot(now);
        if remote.snapshot(now) == next {
            return;
        }
        if let Ok(plain) = next.encode() {
            if let Ok(ev) = sync::seal_app(&*signer, TAG, &plain, now).await {
                let _ = sync::publish(&relay, &ev).await;
            }
        }
    }))
}

#[derive(Default)]
struct Session {
    busy: bool,
    stopped: bool,
    verify: bool,
    /// Another device wrote a copy that was not read here yet.
    newer: bool,
    last: Option<(String, State)>,
    // Receipt time and version timestamp of an uncontested, verified read.
    // An outstanding write or a change hint invalidates this shortcut.
    fresh: Option<(u64, u64)>,
    next_prompt: u64,
    retry: u64,
    failures: u32,
}

impl Session {
    fn fresh_for_hide(&self, now: u64) -> bool {
        !self.verify
            && self.fresh.is_some_and(|(at, stamp)| {
                stamp < now
                    && now
                        .checked_sub(at)
                        .is_some_and(|age| age < sync::FRESH_FETCH_MS / 1000)
            })
    }
}

#[derive(PartialEq, Clone, Copy)]
enum Trigger {
    Resume,
    Scheduled,
    Hide,
    /// Part of a run the member started (`dm::opening`).
    Pressed,
}

struct Driver {
    reads: ReadStateStore,
    auth: AuthStore,
    relay: RelayConnection,
    session: RefCell<Session>,
}

async fn open(signer: &dyn Signer, content: &str) -> Result<State, Error> {
    let plain = signer
        .nip44_decrypt(signer.public_key(), content)
        .await
        .map_err(|_| Error::Unreadable)?;
    if plain.len() > sync::MAX_PLAINTEXT_BYTES {
        return Err(Error::Unreadable);
    }
    serde_json::from_str(&plain).map_err(|_| Error::Unreadable)
}

/// The requests a sync of `here` may take, with the relay's copy `known` or
/// not, or known to be out of date (`newer`).
fn requests(known: Option<&State>, newer: bool, here: &State) -> usize {
    let read = usize::from(known.is_none() || newer);
    let write = match known {
        Some(copy) => copy != here,
        None => *here != State::default(),
    };
    read + if write { 2 } else { 0 }
}

impl Driver {
    fn start(self: &Rc<Self>, trigger: Trigger) {
        if let Some(sync) = self.begin(trigger) {
            leptos::task::spawn_local(async move {
                sync.await;
            });
        }
    }

    /// A sync if one is due; it gives whether it went through.
    fn begin(self: &Rc<Self>, trigger: Trigger) -> Option<impl Future<Output = bool> + 'static> {
        let pk = self.reads.current.get_untracked()?;
        if !self.reads.active(&pk) || !self.relay.authenticated().get_untracked() {
            return None;
        }
        let pressed = trigger == Trigger::Pressed;
        if !pressed && !crate::dm::opening::may_ask_unpressed(&pk, self.extension()) {
            // The marks on this device are all there is to wait for.
            if !self.reads.ready.get_untracked() {
                self.reads.ready.set(true);
            }
            return None;
        }
        let now = now_secs();
        let mut s = self.session.borrow_mut();
        if pressed {
            // The member asked, whatever was refused before.
            (s.stopped, s.retry, s.next_prompt) = (false, 0, 0);
        }
        if s.stopped || s.busy || s.retry > now || s.next_prompt > now {
            return None;
        }
        let force = trigger == Trigger::Resume;
        if !force && !pressed && !s.verify && !self.reads.dirty.get_untracked() {
            return None;
        }
        if force && self.reads.ready.get_untracked() {
            self.reads.ready.set(false);
            let reads = self.reads;
            let key = pk.clone();
            crate::utils::set_timeout_once(
                move || {
                    if reads.active(&key) {
                        reads.ready.set(true)
                    }
                },
                10_000,
            );
        }
        let reuse = trigger == Trigger::Hide && s.fresh_for_hide(now);
        s.fresh = None;
        s.busy = true;
        s.verify = false;
        drop(s);
        let driver = self.clone();
        Some(async move {
            let result = driver.run(&pk, reuse).await;
            if !driver.reads.active(&pk) {
                return true;
            }
            if !driver.reads.ready.get_untracked() {
                driver.reads.ready.set(true);
            }
            let ok = result.is_ok();
            {
                let mut s = driver.session.borrow_mut();
                s.busy = false;
                match result {
                    Ok(()) => {
                        s.failures = 0;
                        s.retry = 0;
                        s.newer = false;
                    }
                    Err(reason) => {
                        s.stopped = reason.ends_session();
                        s.failures += 1;
                        s.retry = now_secs() + sync::failure_backoff_ms(s.failures) / 1000;
                        s.verify = true;
                    }
                }
            }
            driver.offer_copy();
            ok
        })
    }

    fn extension(&self) -> bool {
        self.auth.state().with_untracked(|s| s.is_nip07)
    }

    /// Offer the copy to the runs the member starts, with an extension that
    /// does not sync it by itself.
    fn offer_copy(self: &Rc<Self>) {
        let Some(pk) = self.reads.current.get_untracked() else {
            return;
        };
        if !self.extension() {
            return;
        }
        let driver = self.clone();
        crate::dm::opening::offer_extra(
            crate::dm::opening::Extra::ReadMarks,
            &pk,
            self.copy_cost(&pk),
            Rc::new(move || {
                let sync = driver.begin(Trigger::Pressed);
                Box::pin(async move {
                    match sync {
                        Some(sync) => sync.await,
                        None => true,
                    }
                })
            }),
        );
    }

    /// The most requests a sync takes now: one to read the relay's copy, two
    /// to write this device's.
    fn copy_cost(&self, pk: &str) -> usize {
        if crate::dm::opening::may_ask_unpressed(pk, true) || !crate::auth::nip07::nip07_has_nip44()
        {
            return 0;
        }
        let s = self.session.borrow();
        let now = now_secs();
        let here = self.reads.state.with_untracked(|s| s.snapshot(now));
        let known = s.last.as_ref().map(|(_, copy)| copy.snapshot(now));
        requests(known.as_ref(), s.newer, &here)
    }

    async fn run(&self, pk: &str, reuse: bool) -> Result<(), Error> {
        let extension = self.extension();
        if extension && !crate::auth::nip07::nip07_has_nip44() {
            return Err(Error::NoNip44);
        }
        let signer = self
            .auth
            .get_signer()
            .filter(|s| s.public_key() == pk)
            .ok_or(Error::NoSigner)?;
        if reuse {
            // The page can be frozen before another relay round trip. Only
            // local signers reach this path. Retain the dirty bit until verified.
            let now = now_secs();
            let next = self.reads.state.with_untracked(|s| s.snapshot(now));
            let plain = next.encode()?;
            let event = sync::seal_app(&*signer, TAG, &plain, now).await?;
            if self.reads.active(pk) && !self.session.borrow().verify {
                self.relay.publish(&event);
            }
            self.session.borrow_mut().verify = true;
            return Ok(());
        }
        let latest = sync::fetch_app(&self.relay, pk, TAG).await?;
        let fetched = now_secs();
        if !self.reads.active(pk) {
            return Err(Error::NoSigner);
        }
        let mut remote = State::default();
        let mut stamp = 0;
        let id = latest.as_ref().map(|e| e.id.clone());
        if let Some(ev) = latest {
            stamp = ev.created_at;
            let known = self
                .session
                .borrow()
                .last
                .as_ref()
                .filter(|(id, _)| *id == ev.id)
                .map(|(_, s)| s.clone());
            remote = match known {
                Some(state) => state,
                None => {
                    if extension {
                        self.delay_prompt();
                    }
                    timed(open(&*signer, &ev.content), 120_000).await?
                }
            };
            if !self.reads.active(pk) {
                return Err(Error::NoSigner);
            }
            self.session.borrow_mut().last = Some((ev.id, remote.clone()));
            self.reads.update(&remote);
        } else {
            // Read, and there is none: an empty copy, under no event's id.
            self.session.borrow_mut().last = Some((String::new(), State::default()));
        }
        if !self.reads.ready.get_untracked() {
            self.reads.ready.set(true);
        }
        let now = now_secs();
        let next = self.reads.state.with_untracked(|s| s.snapshot(now));
        if remote.snapshot(now) == next {
            self.session.borrow_mut().fresh = Some((fetched, stamp));
            self.reads.dirty.set(false);
            return Ok(());
        }
        // A same-second replacement might lose the NIP-01 id tie.
        if stamp >= now {
            self.session.borrow_mut().verify = true;
            return Ok(());
        }
        let plain = next.encode()?;
        if extension {
            self.delay_prompt();
        }
        let ev = timed(sync::seal_app(&*signer, TAG, &plain, now), 120_000).await?;
        if !self.reads.active(pk) {
            return Err(Error::NoSigner);
        }
        if now_secs().saturating_sub(now) >= sync::FRESH_FETCH_MS / 1000 {
            let current = sync::fetch_app(&self.relay, pk, TAG).await?;
            if current.map(|e| e.id) != id {
                self.session.borrow_mut().verify = true;
                return Ok(());
            }
        }
        if !self.reads.active(pk) {
            return Err(Error::NoSigner);
        }
        sync::publish(&self.relay, &ev).await?;
        if self.reads.active(pk) {
            let mut s = self.session.borrow_mut();
            s.last = Some((ev.id, next));
            s.verify = true;
        }
        Ok(())
    }

    fn delay_prompt(&self) {
        self.session.borrow_mut().next_prompt =
            now_secs() + sync::EXTENSION_MARKER_INTERVAL_MS / 1000;
    }
}

pub(super) fn start(reads: ReadStateStore, auth: AuthStore, relay: RelayConnection) {
    let driver = Rc::new(Driver {
        reads,
        auth,
        relay,
        session: RefCell::default(),
    });
    DRIVER.with(|g| *g.borrow_mut() = Rc::downgrade(&driver));
    let d = driver.clone();
    Effect::new(move |_| {
        let pk = reads.current.get();
        *d.session.borrow_mut() = Session::default();
        // Never block the local bell indefinitely on an offline relay or signer.
        if let Some(owner) = pk {
            crate::utils::set_timeout_once(
                move || {
                    if reads.active(&owner) {
                        reads.ready.set(true)
                    }
                },
                10_000,
            );
        }
    });
    let d = driver.clone();
    let connected = driver.relay.authenticated();
    let auto = crate::dm::opening::use_auto();
    Effect::new(move |_| {
        let pk = reads.current.get();
        let _ = auto.get();
        if connected.get() && pk.is_some() {
            d.start(Trigger::Resume);
        }
    });
    let d = driver.clone();
    Effect::new(move |_| {
        reads.state.track();
        let _ = (reads.current.get(), auto.get());
        d.offer_copy();
    });
    let d = driver.clone();
    Interval::new(45_000, move || d.start(Trigger::Scheduled)).forget();
    let d = driver.clone();
    if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
        let hide = d.clone();
        if let Some(win) = web_sys::window() {
            EventListener::new(&win, "pagehide", move |_| {
                if !auth.state().with_untracked(|s| s.is_nip07) {
                    hide.start(Trigger::Hide);
                }
            })
            .forget();
        }
        EventListener::new(&doc.clone(), "visibilitychange", move |_| {
            if doc.hidden() {
                if !auth.state().with_untracked(|s| s.is_nip07) {
                    d.start(Trigger::Hide);
                }
            } else {
                d.start(Trigger::Resume);
            }
        })
        .forget();
    }
    // A live update is a hint only. Re-fetch the winning signed event after
    // publication, including when two clients wrote in the same second.
    let mut sub: Option<String> = None;
    Effect::new(move |_| {
        let pk = reads.current.get();
        if let Some(id) = sub.take() {
            driver.relay.unsubscribe(&id);
        }
        if let Some(pk) = pk {
            let d = driver.clone();
            sub = Some(driver.relay.subscribe(
                vec![crate::relay::Filter {
                    kinds: Some(vec![sync::KIND_APP_DATA]),
                    authors: Some(vec![pk.clone()]),
                    d_tags: Some(vec![TAG.into()]),
                    limit: Some(0),
                    ..Default::default()
                }],
                Rc::new(move |ev| {
                    if !reads.active(&pk)
                        || d.session
                            .borrow()
                            .last
                            .as_ref()
                            .is_some_and(|(id, _)| *id == ev.id)
                    {
                        return;
                    }
                    {
                        let mut s = d.session.borrow_mut();
                        s.verify = true;
                        s.newer = true;
                    }
                    d.offer_copy();
                    let d = d.clone();
                    crate::utils::set_timeout_once(move || d.start(Trigger::Scheduled), 500);
                }),
                None,
            ));
        }
    });
}

#[test]
fn private_copy_has_only_application_tag_and_needs_the_same_identity() {
    use nostr_bbs_core::{keys::generate_keypair, signer::PrfSigner, verify_event_strict};
    futures::executor::block_on(async {
        let me = PrfSigner::new(generate_keypair().unwrap());
        let other = PrfSigner::new(generate_keypair().unwrap());
        let mut data = State::default();
        let id = "ab".repeat(32);
        data.receipt(&id, 1_800_000_000, true);
        let ev = sync::seal_app(&me, TAG, &data.encode().unwrap(), 1_800_000_000)
            .await
            .unwrap();
        verify_event_strict(&ev).unwrap();
        assert_eq!(ev.tags, vec![vec!["d", TAG]]);
        assert!(!ev.content.contains(&id));
        assert_eq!(open(&me, &ev.content).await.unwrap(), data);
        assert_eq!(open(&other, &ev.content).await, Err(Error::Unreadable));
    });
}

#[test]
fn leaving_only_reuses_a_fresh_uncontested_fetch() {
    let mut s = Session::default();
    assert!(!s.fresh_for_hide(100));
    s.fresh = Some((100, 100));
    assert!(!s.fresh_for_hide(100));
    assert!(s.fresh_for_hide(101));
    assert!(!s.fresh_for_hide(105));
    assert!(!s.fresh_for_hide(99));
    s.verify = true;
    assert!(!s.fresh_for_hide(101));
}

#[test]
fn a_sync_costs_one_request_to_read_and_two_to_write() {
    let empty = State::default();
    let mut marks = State::default();
    marks.receipt(&"ab".repeat(32), 1_800_000_000, true);
    assert_eq!(requests(None, false, &empty), 1);
    assert_eq!(requests(None, false, &marks), 3);
    assert_eq!(requests(Some(&marks), false, &marks), 0);
    assert_eq!(requests(Some(&empty), false, &marks), 2);
    assert_eq!(requests(Some(&marks), true, &marks), 1);
}
