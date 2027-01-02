//! The question before an account's stored key is removed from this device.
//!
//! A device stores the secret key of an account in three places: `localStorage`
//! ("stay signed in"), this window's `sessionStorage`, and the installed app's
//! record ([`crate::utils::bake`]). There is room for one account. Signing
//! another one in, making a new account, and storing an installed app's key all
//! remove what was there, and that may be the only copy of the key. So none of
//! them does it before the member has said so. Nothing else removes it: a
//! log-out removes the key of the account that logs out, and a page load none
//! but one that a log-out had no time for. Until then it is used for nobody but
//! its own account.
//!
//! An app's key record that no valid boot profile names is not such a key:
//! nothing can open it, so it is replaced without a question.
//!
//! [`clear_the_way`] asks, [`Agreed`] is the answer, and
//! `AuthStore::make_way_for` refuses to remove the key of any account that the
//! answer does not cover. Both clients render [`Question`] once, on every page.
//! It says nothing about whose key it is.

use std::cell::RefCell;
use std::rc::Rc;

use leptos::prelude::*;
use serde::{Deserialize, Serialize};

use super::same;
use super::session::stored_key_accounts;
use crate::relay::OneShot;
use crate::utils::bake;

/// What the member is asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum About {
    /// Going on removes another account's key.
    Remove,
    /// The installed app holds the key of an account other than the one that
    /// signed in last in this browser.
    OpenApp,
}

/// The question as it reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Question {
    /// Its heading.
    pub title: &'static str,
    /// Its paragraphs.
    pub text: &'static [&'static str],
}

/// Asked before another account's stored key is removed.
pub const REMOVE: Question = Question {
    title: "Another account is stored on this device",
    text: &[
        "If you continue, it is removed from this device. It can then be opened again only with its recovery key or its passkey.",
        "If you are not sure that somebody has one of these, cancel. Nothing is changed then.",
    ],
};

const OPEN_APP: Question = Question {
    title: "This app belongs to another account",
    text: &[
        "The account of this app is not the one that signed in last on this device. If you continue, the app opens with its own account, and the other one is signed out here.",
        "If you cancel, nothing is changed.",
    ],
};

/// Returned when the member cancels.
pub const NOTHING_CHANGED: &str = "Cancelled. Nothing was changed on this device.";

/// Returned when another window has stored a further account's key since the
/// member was asked.
pub(super) const STORED_MEANWHILE: &str = "Another account was stored on this device in the meantime. Nothing was changed. Use the sign-in code again.";

/// The button that goes on, in both clients.
pub const CONTINUE: &str = "Continue";
/// The button that changes nothing, in both clients: the first one, and what
/// Escape does.
pub const CANCEL: &str = "Cancel";

thread_local! {
    static ASKED: ArcRwSignal<Option<About>> = ArcRwSignal::new(None);
    static ANSWER: RefCell<Option<Rc<OneShot<bool>>>> = const { RefCell::new(None) };
}

/// The question on the page, while there is one.
pub fn use_question() -> Memo<Option<Question>> {
    let asked = ASKED.with(Clone::clone);
    Memo::new(move |_| {
        asked.get().map(|about| match about {
            About::Remove => REMOVE,
            About::OpenApp => OPEN_APP,
        })
    })
}

/// Answer the question on the page.
pub fn answer(go_on: bool) {
    ASKED.with(|a| a.set(None));
    if let Some(slot) = ANSWER.with(|a| a.borrow_mut().take()) {
        slot.fill(go_on);
    }
}

async fn ask(about: About) -> bool {
    // One at a time: whoever comes second is not answered by the first's.
    if ANSWER.with(|a| a.borrow().is_some()) {
        return false;
    }
    let slot = OneShot::new();
    ANSWER.with(|a| *a.borrow_mut() = Some(slot.clone()));
    ASKED.with(|a| a.set(Some(about)));
    slot.wait().await
}

/// An account whose key this device stores; `None` when that cannot be told.
pub(crate) type Holder = Option<String>;

/// Whose keys the member has agreed to remove.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Agreed(Vec<Holder>);

impl Agreed {
    /// Whether it covers the key of `account` (`None`: whose cannot be told).
    pub(crate) fn covers(&self, account: Option<&str>) -> bool {
        self.0.iter().any(|h| match (h.as_deref(), account) {
            (Some(h), Some(account)) => same(h, account),
            (None, None) => true,
            _ => false,
        })
    }

    /// The member agrees to the removal of these keys.
    pub(crate) fn to(holders: Vec<Holder>) -> Self {
        Self(holders)
    }

    /// Cover the key of `account` too.
    pub(crate) fn add(&mut self, account: Option<String>) {
        if let Some(account) = account {
            self.add_all(&Self(vec![Some(account)]));
        }
    }

    /// Cover every key that `other` covers too.
    pub(crate) fn add_all(&mut self, other: &Self) {
        for holder in &other.0 {
            if !self.covers(holder.as_deref()) {
                self.0.push(holder.clone());
            }
        }
    }

    /// Whether this covers everybody but `next` whose key is stored here.
    pub(super) fn covers_all_but(&self, next: Option<&str>) -> bool {
        holders_but(next).iter().all(|h| self.covers(h.as_deref()))
    }
}

/// Everybody but `next` whose key is stored here. A new account has no `next`.
pub(super) fn holders_but(next: Option<&str>) -> Vec<Holder> {
    let mut holders = stored_key_accounts();
    if let Some(profile) = bake::boot_profile() {
        holders.push(profile.pubkey);
    }
    holders.retain(|h| !matches!((h, next), (Some(h), Some(next)) if same(h, next)));
    holders
}

/// Ask, if anybody's key but `next`'s would have to go and `agreed` does not
/// cover it. The error is what to tell a member who cancelled.
pub(super) async fn clear_the_way(
    next: Option<&str>,
    mut agreed: Agreed,
) -> Result<Agreed, String> {
    loop {
        bake::name_account().await;
        if agreed.covers_all_but(next) {
            return Ok(agreed);
        }
        // What is there now; if another window stores a different account's
        // key meanwhile, the member is asked again.
        let there = holders_but(next);
        if !ask(About::Remove).await {
            return Err(NOTHING_CHANGED.to_string());
        }
        agreed = Agreed(there);
    }
}

/// Whether the installed app's stored key may be replaced or removed: `agreed`
/// covers it, there is none that any app could open, or the member agrees. What
/// comes back covers that too; `None`: they did not.
pub(crate) async fn may_take_app_key(mut agreed: Agreed) -> Option<Agreed> {
    loop {
        bake::name_account().await;
        let Some(of) = bake::boot_profile().map(|p| p.pubkey) else {
            return Some(agreed);
        };
        if agreed.covers(of.as_deref()) {
            return Some(agreed);
        }
        if !ask(About::Remove).await {
            return None;
        }
        agreed.0.push(of);
    }
}

/// Whether the installed app may open as `account`: nobody else signed in last
/// in this browser, or the member agrees.
pub(super) async fn may_open_app(account: &str) -> bool {
    match super::persisted_session_pubkey() {
        Some(last) if !same(&last, account) => ask(About::OpenApp).await,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::session::{save_session, StoredSession};
    use crate::auth::{AppOpened, AuthStore, KeyPersistence, PriorIdentity};
    use crate::boot_profile::{BootProfile, BOOTPROFILE_KEY};
    use crate::utils::bake::for_tests::{raw as app_secret, store as store_app_record};
    use crate::utils::host::{self, virtual_time};
    use crate::utils::web_storage::{everything, refuse_writes_at, Area};
    use std::future::Future;
    use std::pin::Pin;

    const KEY: &str = "nostr_bbs_sk";

    fn secret(n: u8) -> [u8; 32] {
        let mut sk = [0u8; 32];
        sk[31] = n;
        sk
    }
    fn hexed(n: u8) -> String {
        hex::encode(secret(n))
    }
    fn account(n: u8) -> String {
        nostr_bbs_core::keys::pubkey_hex(&secret(n)).unwrap()
    }

    /// Member `n` agrees to the removal of their own key.
    fn own(n: u8) -> Agreed {
        Agreed::to(vec![Some(account(n))])
    }

    /// An installed app with member `n`'s key, whose profile names `named`.
    fn install_app(n: Option<u8>, named: Option<u8>) {
        store_app_record(n.map(secret));
        let mut profile = BootProfile::new("z".into(), 1);
        profile.pubkey = named.map(account);
        Area::Local.set_json(BOOTPROFILE_KEY, &serde_json::to_string(&profile).unwrap());
    }

    fn empty_device() {
        for ((area, key), _) in everything() {
            area.remove(&key);
        }
        store_app_record(None);
        bake::for_tests::opens_after(0);
        STARTED.with(|s| s.borrow_mut().clear());
        ASKED.with(|a| a.set(None));
        ANSWER.with(|a| a.borrow_mut().take());
    }

    fn page() -> AuthStore {
        let auth = AuthStore::new();
        auth.restore_session();
        auth
    }

    /// Start `task`; its result once there is one.
    fn start<T: 'static>(task: impl Future<Output = T> + 'static) -> Rc<RefCell<Option<T>>> {
        let out = Rc::new(RefCell::new(None));
        let done = out.clone();
        let task = Box::pin(async move {
            let result = task.await;
            *done.borrow_mut() = Some(result);
        });
        STARTED.with(|s| s.borrow_mut().push(task));
        go_on_with_tasks();
        out
    }

    thread_local! {
        static STARTED: RefCell<Vec<Pin<Box<dyn Future<Output = ()>>>>> = RefCell::default();
    }

    /// Run the tasks of [`start`], and not what a sign-in leaves to do in the
    /// background, which needs a browser.
    fn go_on_with_tasks() {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        STARTED.with(|s| {
            s.borrow_mut()
                .retain_mut(|task| task.as_mut().poll(&mut cx).is_pending());
        });
    }

    fn asked() -> Option<Question> {
        use_question().get_untracked()
    }

    fn reply(go_on: bool) {
        answer(go_on);
        go_on_with_tasks();
    }

    type Done = Rc<RefCell<Option<Result<(), String>>>>;
    type SignIn = fn(AuthStore) -> Done;
    /// Every way member 2, or a new member, signs in.
    const WAYS: [(&str, SignIn); 5] = [
        ("extension", |auth| {
            start(async move { auth.finish_nip07(Ok(account(2)), None).await })
        }),
        ("passkey", |auth| {
            start(async move {
                let answer = crate::auth::passkey::PasskeyAuthResult {
                    pubkey: account(2),
                    privkey_bytes: secret(2),
                    did_nostr: String::new(),
                    web_id: None,
                };
                auth.apply_passkey_auth_result(&answer).await
            })
        }),
        ("key", |auth| {
            start(async move {
                let stay = KeyPersistence::Choose(false);
                auth.login_with_local_key_scoped(&hexed(2), stay).await
            })
        }),
        ("key in memory", |auth| {
            start(async move {
                let memory = KeyPersistence::MemoryOnly;
                auth.login_with_local_key_scoped(&hexed(2), memory).await
            })
        }),
        ("new account", |auth| {
            start(async move { auth.register_with_generated_key("Bea").await.map(drop) })
        }),
    ];

    /// Every place that can hold member 1's key.
    const PLACES: [(&str, fn()); 6] = [
        ("app", || install_app(Some(1), Some(1))),
        ("app without a name", || install_app(Some(1), None)),
        ("app that cannot be read", || install_app(None, None)),
        ("browser", || {
            Area::Local.set(KEY, &hexed(1));
        }),
        ("window", || {
            Area::Session.set(KEY, &hexed(1));
        }),
        ("not a key", || {
            Area::Local.set(KEY, "zz");
        }),
    ];

    /// Member 1 used this browser last, and is locked.
    fn lock_member_1() {
        save_session(&StoredSession {
            public_key: Some(account(1)),
            is_passkey: true,
            nickname: Some("Ann".into()),
            profile_is_own: true,
            ..StoredSession::default()
        });
    }

    fn each_way(check: impl Fn(&str, SignIn, AuthStore)) {
        Owner::new().with(|| {
            for (how, sign_in) in WAYS {
                for (place, put) in PLACES {
                    for locked in [false, true] {
                        empty_device();
                        if locked {
                            lock_member_1();
                        }
                        put();
                        let before = everything();
                        let auth = page();
                        assert_eq!(everything(), before, "a page load removes nothing");
                        check(&format!("{how}, {place}, locked: {locked}"), sign_in, auth);
                    }
                }
            }
        });
    }

    #[test]
    fn cancelling_changes_nothing_whatever_the_way_in() {
        each_way(|case, sign_in, auth| {
            let shown = auth.state.get_untracked();
            let mut before = everything();
            let done = sign_in(auth);
            assert_eq!(asked(), Some(REMOVE), "{case}");
            assert!(done.borrow().is_none(), "{case}");
            assert_eq!(auth.state.get_untracked(), shown, "{case}");
            // Naming the installed app's account changes nobody's key.
            before.retain(|((_, key), _)| key != BOOTPROFILE_KEY);
            let profile = bake::boot_profile();
            let mut waiting = everything();
            waiting.retain(|((_, key), _)| key != BOOTPROFILE_KEY);
            assert_eq!(waiting, before, "nothing before the answer: {case}");
            reply(false);
            assert_eq!(*done.borrow(), Some(Err(NOTHING_CHANGED.into())), "{case}");
            assert_eq!(asked(), None, "{case}");
            let mut after = everything();
            after.retain(|((_, key), _)| key != BOOTPROFILE_KEY);
            assert_eq!(after, before, "{case}");
            assert_eq!(bake::boot_profile(), profile, "{case}");
            assert_eq!(auth.state.get_untracked(), shown, "{case}");
            assert!(auth.get_signer().is_none() && auth.get_privkey_bytes().is_none());
        });
    }

    #[test]
    fn going_on_removes_the_other_key_and_signs_in() {
        each_way(|case, sign_in, auth| {
            let done = sign_in(auth);
            assert_eq!(asked(), Some(REMOVE), "{case}");
            reply(true);
            assert_eq!(*done.borrow(), Some(Ok(())), "{case}");
            assert_eq!(asked(), None, "asked once: {case}");
            let now = auth.state.get_untracked().pubkey.unwrap();
            assert_ne!(now, account(1), "{case}");
            assert!(holders_but(Some(&now)).is_empty(), "{case}");
            assert!(bake::boot_profile().is_none(), "{case}");
            assert_eq!(crate::auth::persisted_session_pubkey(), Some(now), "{case}");
        });
    }

    #[test]
    fn nobody_is_asked_when_no_other_key_is_stored() {
        Owner::new().with(|| {
            for (how, sign_in) in WAYS {
                empty_device();
                lock_member_1();
                assert_eq!(*sign_in(page()).borrow(), Some(Ok(())), "{how}");
            }
            // Nor for the member's own key, wherever it is. Their app stays,
            // and is named now.
            for (how, sign_in) in &WAYS[..4] {
                for named in [None, Some(2)] {
                    empty_device();
                    let auth = page();
                    install_app(Some(2), named);
                    Area::Local.set(KEY, &hexed(2).to_uppercase());
                    assert_eq!(*sign_in(auth).borrow(), Some(Ok(())), "{how}");
                    assert_eq!(bake::baked_pubkey(), Some(account(2)), "{how}");
                }
            }
        });
    }

    #[test]
    fn staying_signed_in_is_chosen_with_the_sign_in() {
        Owner::new().with(|| {
            for (stay, area) in [(true, Area::Local), (false, Area::Session)] {
                empty_device();
                let auth = page();
                let choice = KeyPersistence::Choose(stay);
                let done =
                    start(async move { auth.login_with_local_key_scoped(&hexed(2), choice).await });
                assert_eq!(*done.borrow(), Some(Ok(())));
                for a in [Area::Local, Area::Session] {
                    assert_eq!(a.get(KEY), (a == area).then(|| hexed(2)));
                }
                let flag = if stay { "true" } else { "off" };
                assert_eq!(Area::Local.get("nostr_bbs_remember").as_deref(), Some(flag));
            }
        });
    }

    #[test]
    fn an_answer_covers_only_the_accounts_it_was_given_for() {
        Owner::new().with(|| {
            empty_device();
            install_app(Some(1), Some(1));
            let auth = page();
            let done = WAYS[0].1(auth);
            // Another window stores a third account's key meanwhile.
            install_app(Some(3), Some(3));
            reply(true);
            assert_eq!(asked(), Some(REMOVE), "asked again");
            assert_eq!(bake::baked_pubkey(), Some(account(3)));
            reply(false);
            assert!(matches!(*done.borrow(), Some(Err(_))));
            assert_eq!(bake::baked_pubkey(), Some(account(3)));
            // And no sign-in goes round the question.
            let unasked = auth.make_way_for(&account(2), &Agreed::default());
            assert_eq!(unasked, Err(NOTHING_CHANGED.into()));
        });
    }

    #[test]
    fn a_second_sign_in_does_not_take_the_first_one_s_answer() {
        Owner::new().with(|| {
            empty_device();
            install_app(Some(1), Some(1));
            let auth = page();
            let (first, second) = (WAYS[0].1(auth), WAYS[2].1(auth));
            assert!(matches!(*second.borrow(), Some(Err(_))));
            assert!(first.borrow().is_none());
            reply(true);
            assert_eq!(*first.borrow(), Some(Ok(())));
        });
    }

    #[test]
    fn the_question_names_nobody() {
        for q in [REMOVE, OPEN_APP] {
            let said = format!("{} {}", q.title, q.text.join(" "));
            for part in ["npub", "\u{2026}", "{"] {
                assert!(!said.contains(part), "{said}");
            }
        }
        for way in ["removed from this device", "recovery key", "passkey"] {
            assert!(REMOVE.text[0].contains(way));
        }
    }

    #[test]
    fn the_app_s_key_is_replaced_or_forgotten_only_when_the_member_agrees() {
        Owner::new().with(|| {
            for (of, asks) in [(None, false), (Some(2), false), (Some(1), true)] {
                empty_device();
                if let Some(n) = of {
                    install_app(Some(n), None);
                }
                let may = start(async { may_take_app_key(own(2)).await });
                assert_eq!(asked().is_some(), asks);
                if asks {
                    reply(false);
                }
                assert_eq!(may.borrow().as_ref().map(Option::is_some), Some(!asks));
            }
            // One that does not say whose it is counts as somebody else's.
            install_app(None, None);
            let may = start(async { may_take_app_key(own(2)).await });
            assert_eq!(asked(), Some(REMOVE));
            reply(true);
            assert!(may.borrow().as_ref().unwrap().is_some());
            // A third account's, stored while the member was asked.
            install_app(Some(1), None);
            let may = start(async { may_take_app_key(own(2)).await });
            install_app(Some(3), Some(3));
            reply(true);
            assert_eq!(asked(), Some(REMOVE), "asked again");
            reply(false);
            assert_eq!(*may.borrow(), Some(None));
        });
    }

    #[test]
    fn storing_and_forgetting_the_app_s_key_ask_first() {
        Owner::new().with(|| {
            // Member 1's, whether or not it says so, and one that cannot be
            // read; member 2 is signed in.
            for (of, named) in [(Some(1), Some(1)), (Some(1), None), (None, None)] {
                empty_device();
                save_session(&session_of(2, "key"));
                install_app(of, named);
                let stored = start(async { bake::bake(&secret(2), "z").await });
                assert_eq!(asked(), Some(REMOVE), "store: {of:?} {named:?}");
                reply(false);
                let declined = |r: &Option<Result<(), bake::BakeError>>| {
                    matches!(r, Some(Err(bake::BakeError::Declined)))
                };
                assert!(declined(&stored.borrow()));
                let forgot = start(async { bake::forget_app_key(&account(2)).await });
                assert_eq!(asked(), Some(REMOVE), "forget: {of:?} {named:?}");
                reply(false);
                assert!(declined(&forgot.borrow()));
                assert!(bake::boot_profile().is_some());
                assert_eq!(app_secret(), of.map(secret));
                let forgot = start(async { bake::forget_app_key(&account(2)).await });
                reply(true);
                assert!(matches!(*forgot.borrow(), Some(Ok(()))));
                assert!(bake::boot_profile().is_none() && app_secret().is_none());
            }
            // One's own goes without a question.
            empty_device();
            install_app(Some(2), Some(2));
            let forgot = start(async { bake::forget_app_key(&account(2)).await });
            assert!(asked().is_none() && matches!(*forgot.borrow(), Some(Ok(()))));
            assert!(app_secret().is_none());
        });
    }

    type Stored = Rc<RefCell<Option<Result<(), bake::BakeError>>>>;
    fn store_app(n: u8) -> Stored {
        start(async move { bake::bake(&secret(n), "z").await })
    }

    #[test]
    fn the_app_s_key_is_stored_only_for_the_account_signed_in() {
        Owner::new().with(|| {
            for signed_in in [None, Some(1)] {
                empty_device();
                if let Some(n) = signed_in {
                    save_session(&session_of(n, "key"));
                    install_app(Some(n), Some(n));
                }
                let stored = store_app(2);
                assert!(asked().is_none(), "nothing to ask about");
                let refused = matches!(*stored.borrow(), Some(Err(bake::BakeError::NotSignedIn)));
                assert!(refused, "{signed_in:?}");
                assert_eq!(app_secret(), signed_in.map(secret));
            }
            empty_device();
            save_session(&session_of(2, "key"));
            assert!(matches!(*store_app(2).borrow(), Some(Ok(()))));
            assert_eq!(app_secret(), Some(secret(2)));
            assert_eq!(bake::baked_pubkey(), Some(account(2)));
        });
    }

    #[test]
    fn what_changed_while_the_app_s_key_was_made_stays_as_it_is() {
        // What another window does meanwhile, the key then stored and the
        // account its boot profile names.
        type Case = (fn(), Option<u8>, Option<u8>);
        let cases: [Case; 5] = [
            // Another account takes over, with and without its app.
            (
                || {
                    save_session(&session_of(3, "key"));
                    install_app(Some(3), Some(3));
                },
                Some(3),
                Some(3),
            ),
            (|| save_session(&session_of(3, "key")), Some(2), Some(2)),
            // Somebody's key turns up, or the member's own again.
            (|| install_app(Some(3), Some(3)), Some(3), Some(3)),
            (|| store_app_record(Some(secret(2))), Some(2), Some(2)),
            // The member forgets the app; its key goes after its profile.
            (|| Area::Local.remove(BOOTPROFILE_KEY), Some(2), None),
        ];
        Owner::new().with(|| {
            for (n, (meanwhile, key, named)) in cases.into_iter().enumerate() {
                empty_device();
                save_session(&session_of(2, "key"));
                install_app(Some(2), Some(2));
                bake::for_tests::meanwhile(meanwhile);
                let stored = store_app(2);
                let left = bake::boot_profile();
                assert!(matches!(*stored.borrow(), Some(Err(_))), "case {n}");
                assert_eq!(app_secret(), key.map(secret), "case {n}");
                assert_eq!(left.and_then(|p| p.pubkey), named.map(account), "case {n}");
            }
        });
    }

    #[test]
    fn a_key_stored_while_the_question_is_open_is_asked_about_too() {
        Owner::new().with(|| {
            empty_device();
            save_session(&session_of(2, "key"));
            install_app(Some(1), Some(1));
            let stored = store_app(2);
            assert_eq!(asked(), Some(REMOVE));
            install_app(Some(3), Some(3));
            reply(true);
            assert_eq!(asked(), Some(REMOVE), "about the third account");
            reply(true);
            assert!(asked().is_none(), "once for each");
            assert!(matches!(*stored.borrow(), Some(Ok(()))));
            assert_eq!(app_secret(), Some(secret(2)));
        });
    }

    #[test]
    fn a_boot_profile_that_is_refused_leaves_the_app_as_it_was() {
        Owner::new().with(|| {
            for before in [None, Some(2)] {
                empty_device();
                save_session(&session_of(2, "key"));
                if let Some(n) = before {
                    install_app(Some(n), Some(n));
                }
                let there = bake::boot_profile();
                refuse_writes_at(Some(BOOTPROFILE_KEY));
                let stored = store_app(2);
                refuse_writes_at(None);
                assert!(matches!(*stored.borrow(), Some(Err(_))));
                assert_eq!(app_secret(), before.map(secret));
                assert_eq!(bake::boot_profile(), there);
            }
        });
    }

    #[test]
    fn a_session_stored_in_capitals_is_its_account_s() {
        Owner::new().with(|| {
            for kind in ["key", "passkey"] {
                empty_device();
                let mut session = session_of(2, kind);
                session.public_key = Some(account(2).to_uppercase());
                save_session(&session);
                Area::Local.set(KEY, &hexed(2));
                let auth = page();
                assert_eq!(auth.state.get_untracked().pubkey, Some(account(2)));
                assert_eq!(auth.state.get_untracked().is_authenticated, kind == "key");
                assert_eq!(crate::auth::persisted_session_pubkey(), Some(account(2)));
            }
        });
    }

    #[test]
    fn a_passkey_s_key_is_never_stored() {
        Owner::new().with(|| {
            for stay in [true, false] {
                empty_device();
                let auth = page();
                assert_eq!(*WAYS[1].1(auth).borrow(), Some(Ok(())));
                assert!(auth.get_privkey_bytes().is_some(), "it signs with it");
                auth.set_remember_me(stay);
                assert!(holders_but(None).is_empty(), "stay signed in: {stay}");
            }
            // A pasted one is, where the member says.
            empty_device();
            let auth = page();
            assert_eq!(*WAYS[2].1(auth).borrow(), Some(Ok(())));
            auth.set_remember_me(true);
            assert_eq!(Area::Local.get(KEY), Some(hexed(2)));
        });
    }

    #[test]
    fn a_key_that_no_boot_profile_names_is_replaced_without_a_question() {
        let not_valid = [
            None,
            Some(r#"{"v":2,"mode":"zone-app","zone":"z","created_at":1}"#),
            Some(r#"{"v":1,"mode":"zone-app","zone":" ","created_at":1}"#),
            Some("not json"),
        ];
        Owner::new().with(|| {
            for profile in not_valid {
                empty_device();
                store_app_record(Some(secret(1)));
                if let Some(json) = profile {
                    Area::Local.set_json(BOOTPROFILE_KEY, json);
                }
                // Nothing opens it.
                let opened = open_app(page());
                assert_eq!(*opened.borrow(), Some(AppOpened::NoKey), "{profile:?}");
                save_session(&session_of(2, "key"));
                let stored = store_app(2);
                assert!(asked().is_none(), "{profile:?}");
                assert!(matches!(*stored.borrow(), Some(Ok(()))), "{profile:?}");
                assert_eq!(app_secret(), Some(secret(2)));
            }
            // One that opens is asked about, whoever's it is said to be.
            empty_device();
            install_app(Some(1), None);
            assert_eq!(*open_app(page()).borrow(), Some(AppOpened::Yes));
            save_session(&session_of(2, "key"));
            let _stored = store_app(2);
            assert_eq!(asked(), Some(REMOVE));
        });
    }

    #[test]
    fn a_locked_account_is_not_the_member_on_the_page() {
        Owner::new().with(|| {
            empty_device();
            let auth = page();
            let seen = || {
                (
                    auth.member().get_untracked(),
                    auth.is_locked().get_untracked(),
                )
            };
            assert_eq!(seen(), (None, false));
            lock_member_1();
            let auth = page();
            let seen = || {
                (
                    auth.member().get_untracked(),
                    auth.is_locked().get_untracked(),
                )
            };
            assert_eq!(seen(), (None, true));
            assert_eq!(*WAYS[0].1(auth).borrow(), Some(Ok(())));
            assert_eq!(seen(), (Some(account(2)), false));
        });
    }

    #[test]
    fn a_name_that_was_not_typed_is_none() {
        Owner::new().with(|| {
            for (typed, name) in [("", None), ("  ", None), (" Bea ", Some("Bea"))] {
                empty_device();
                let auth = page();
                let made = start(async move { auth.register_with_generated_key(typed).await });
                assert!(matches!(*made.borrow(), Some(Ok(_))));
                assert_eq!(auth.nickname().get_untracked().as_deref(), name);
            }
        });
    }

    #[test]
    fn the_question_comes_before_a_passkey_is_made() {
        Owner::new().with(|| {
            empty_device();
            Area::Local.set(KEY, &hexed(1));
            let auth = page();
            let made = start(async move { auth.register_with_passkey("Bea").await });
            assert_eq!(asked(), Some(REMOVE));
            reply(false);
            assert_eq!(*made.borrow(), Some(Err(NOTHING_CHANGED.into())));
        });
    }

    #[test]
    fn a_late_delete_takes_no_record_stored_since() {
        Owner::new().with(|| {
            for (agreed, how) in [(false, "log-out"), (true, "sign-in")] {
                empty_device();
                let auth = member_2_in("passkey");
                // Member 2's own goes at the log-out, member 1's at the sign-in.
                install_app(Some(if agreed { 1 } else { 2 }), None);
                let done = if agreed {
                    let agreed = Agreed::to(vec![Some(account(1)), None]);
                    AuthStore::new().make_way_for(&account(2), &agreed).unwrap();
                    None
                } else {
                    Some(auth.clear_session(None))
                };
                // Another window stores a third account's key before the delete.
                install_app(Some(3), Some(3));
                virtual_time::advance(10);
                assert_eq!(app_secret(), Some(secret(3)), "{how}");
                assert_eq!(bake::baked_pubkey(), Some(account(3)), "{how}");
                drop(done);
            }
        });
    }

    /// A key can be stored between the member's answer and the removal.
    #[test]
    fn what_the_member_agreed_to_takes_no_other_account_s_key() {
        Owner::new().with(|| {
            for (stored, stays) in [(1, false), (3, true)] {
                empty_device();
                for area in [Area::Local, Area::Session] {
                    area.set(KEY, &hex::encode(secret(stored)));
                }
                install_app(Some(stored), Some(stored));
                let agreed = bake::Ending::Agreed(own(1));
                crate::auth::session::remove_keys(&agreed);
                let going = bake::start_forgetting(&agreed);
                for area in [Area::Local, Area::Session] {
                    assert_eq!(area.get(KEY).is_some(), stays);
                }
                assert_eq!(bake::boot_profile().is_some(), stays);
                start(async { bake::forget_record(going).await });
                assert_eq!(app_secret(), stays.then(|| secret(stored)));
            }
        });
    }

    #[test]
    fn a_log_out_while_the_app_s_key_cannot_be_read_takes_only_a_named_one() {
        Owner::new().with(|| {
            for (of, named, stays) in [(1, None, true), (2, None, true), (2, Some(2), false)] {
                empty_device();
                let auth = member_2_in("passkey");
                install_app(Some(of), named);
                bake::for_tests::unreadable(true);
                let _ = auth.clear_session(None);
                virtual_time::advance(10);
                bake::for_tests::unreadable(false);
                assert_eq!(app_secret().is_some(), stays, "{of} {named:?}");
                assert_eq!(bake::boot_profile().is_some(), stays, "{of} {named:?}");
            }
        });
    }

    #[test]
    fn a_log_out_leaves_another_account_s_app_alone() {
        Owner::new().with(|| {
            for (of, stays) in [(1, true), (2, false)] {
                empty_device();
                let auth = page();
                let done = WAYS[0].1(auth);
                assert_eq!(*done.borrow(), Some(Ok(())));
                install_app(Some(of), Some(of));
                let _ = auth.clear_session(None);
                assert_eq!(bake::boot_profile().is_some(), stays);
                assert_eq!(crate::auth::persisted_session_pubkey(), None);
            }
        });
    }

    /// Let `ms` pass, for the tasks of [`start`] too.
    fn pass(ms: u64) {
        virtual_time::advance(ms);
        go_on_with_tasks();
    }

    #[test]
    fn a_log_out_opens_the_app_s_storage_once() {
        Owner::new().with(|| {
            for named in [None, Some(2)] {
                empty_device();
                let auth = member_2_in("passkey");
                install_app(Some(2), named);
                bake::for_tests::opens_after(250);
                let _ = auth.clear_session(None);
                assert!(bake::is_noted());
                pass(u64::from(crate::auth::UNBAKE_WAIT_MS) - 1);
                assert_eq!(app_secret(), None, "{named:?}");
                assert_eq!(bake::boot_profile(), None);
                assert!(!bake::is_noted());
            }
        });
    }

    #[test]
    fn the_next_page_removes_the_app_s_key_that_a_log_out_had_no_time_for() {
        // The app's key, the account its boot profile names, and the key a
        // third account stores before the next page looks.
        for (named, stored_since) in [(None, None), (Some(2), None), (Some(2), Some(3))] {
            Owner::new().with(|| {
                empty_device();
                let auth = member_2_in("passkey");
                install_app(Some(2), named);
                bake::for_tests::opens_after(600);
                let _ = auth.clear_session(None);
                pass(u64::from(crate::auth::UNBAKE_WAIT_MS));
                virtual_time::close_page();
                assert_eq!(app_secret(), Some(secret(2)), "still there");
                // No app opens with it.
                bake::for_tests::opens_after(0);
                assert_eq!(*open_app(page()).borrow(), Some(AppOpened::NoKey));
                if let Some(n) = stored_since {
                    install_app(Some(n), Some(n));
                }
                start(bake::finish_forgetting());
                assert_eq!(app_secret(), stored_since.map(secret));
                assert_eq!(bake::baked_pubkey(), stored_since.map(account));
                assert!(!bake::is_noted());
            });
        }
    }

    #[test]
    fn a_key_stored_again_is_not_removed_by_an_earlier_log_out() {
        Owner::new().with(|| {
            empty_device();
            let auth = member_2_in("passkey");
            install_app(Some(2), Some(2));
            bake::for_tests::opens_after(600);
            let _ = auth.clear_session(None);
            virtual_time::close_page();
            // The next page waits for its storage when the member, signed in
            // again, installs the app again.
            host::spawn_local(bake::finish_forgetting());
            virtual_time::settle();
            bake::for_tests::opens_after(0);
            save_session(&session_of(2, "key"));
            assert!(matches!(*store_app(2).borrow(), Some(Ok(()))));
            virtual_time::advance(601);
            assert_eq!(app_secret(), Some(secret(2)));
            assert_eq!(bake::baked_pubkey(), Some(account(2)));
        });
    }

    #[test]
    fn an_app_is_installed_while_the_last_one_s_key_is_being_removed() {
        Owner::new().with(|| {
            empty_device();
            save_session(&session_of(2, "key"));
            install_app(Some(1), Some(1));
            let going = bake::start_forgetting(&bake::Ending::Agreed(own(1)));
            // Its key goes while the next one is made.
            bake::for_tests::meanwhile(|| store_app_record(None));
            assert!(matches!(*store_app(2).borrow(), Some(Ok(()))));
            start(async { bake::forget_record(going).await });
            assert_eq!(app_secret(), Some(secret(2)));
        });
    }

    fn open_app(auth: AuthStore) -> Rc<RefCell<Option<AppOpened>>> {
        start(async move { auth.open_installed_app(KeyPersistence::MemoryOnly).await })
    }

    #[test]
    fn the_app_opens_as_its_own_account_over_another_s_session_only_when_told() {
        Owner::new().with(|| {
            for named in [None, Some(1)] {
                empty_device();
                assert_eq!(*open_app(page()).borrow(), Some(AppOpened::NoKey));
                install_app(Some(1), named);
                // Nobody signed in last, or its own member did.
                for own in [false, true] {
                    if own {
                        lock_member_1();
                    }
                    let auth = page();
                    assert_eq!(*open_app(auth).borrow(), Some(AppOpened::Yes));
                    assert_eq!(auth.state.get_untracked().pubkey, Some(account(1)));
                }
                // Member 2 did, and is locked.
                save_session(&StoredSession {
                    public_key: Some(account(2)),
                    is_passkey: true,
                    ..StoredSession::default()
                });
                let auth = page();
                let opened = open_app(auth);
                assert_eq!(asked(), Some(OPEN_APP));
                reply(false);
                assert!(matches!(*opened.borrow(), Some(AppOpened::No(_))));
                assert!(!auth.state.get_untracked().is_authenticated);
                let last = crate::auth::persisted_session_pubkey();
                assert_eq!(last, Some(account(2)));
                assert!(bake::boot_profile().is_some());
                let opened = open_app(auth);
                reply(true);
                assert_eq!(*opened.borrow(), Some(AppOpened::Yes));
                assert_eq!(auth.state.get_untracked().pubkey, Some(account(1)));
            }
        });
    }

    #[test]
    fn the_app_waits_for_an_extension_that_turns_up_late() {
        Owner::new().with(|| {
            empty_device();
            install_app(Some(1), Some(1));
            let auth = page();
            auth.state.update(|s| s.is_ready = false);
            let opened = open_app(auth);
            for _ in 0..6 {
                virtual_time::advance(150);
                go_on_with_tasks();
            }
            assert!(opened.borrow().is_none() && asked().is_none());
            auth.state.update(|s| {
                s.is_ready = true;
                s.is_authenticated = true;
                s.pubkey = Some(account(2));
            });
            virtual_time::advance(150);
            go_on_with_tasks();
            assert_eq!(*opened.borrow(), Some(AppOpened::Yes));
            assert_eq!(auth.state.get_untracked().pubkey, Some(account(2)));
        });
    }

    fn session_of(n: u8, how: &str) -> StoredSession {
        StoredSession {
            public_key: Some(account(n)),
            is_passkey: how == "passkey",
            is_nip07: how == "extension",
            is_local_key: how == "key",
            ..StoredSession::default()
        }
    }

    /// Member 2 is on the page, signed in `how`, and the browser's session is
    /// theirs. An extension's restore looks for it in the page: signed in here.
    fn member_2_in(how: &str) -> AuthStore {
        save_session(&session_of(2, how));
        if how == "key" {
            Area::Local.set(KEY, &hexed(2));
        }
        let auth = if how == "extension" {
            AuthStore::new()
        } else {
            page()
        };
        auth.state.update(|s| {
            s.pubkey = Some(account(2));
            s.is_authenticated = true;
        });
        auth
    }

    #[test]
    fn a_page_load_removes_nobody_s_key_and_uses_only_the_session_s_own() {
        Owner::new().with(|| {
            // Every place, under every session but an extension's, and none.
            for how in ["", "passkey", "key"] {
                for (area, key) in [
                    (Area::Local, hexed(1)),
                    (Area::Session, hexed(1)),
                    (Area::Local, "zz".to_string()),
                ] {
                    let case = format!("{how} {area:?} {key}");
                    empty_device();
                    area.set(KEY, &key);
                    if !how.is_empty() {
                        save_session(&session_of(2, how));
                    }
                    for load in 0..2 {
                        let auth = page();
                        assert_eq!(area.get(KEY), Some(key.clone()), "{case}");
                        assert!(auth.get_signer().is_none(), "{case}");
                        assert!(auth.get_privkey_bytes().is_none(), "{case}");
                        let now = auth.state.get_untracked();
                        assert!(!now.is_authenticated && now.is_ready, "{case}");
                        assert_ne!(now.pubkey, Some(account(1)), "it says whose: {case}");
                        // Only another account's key in localStorage ends the
                        // session, and the page says so once.
                        let ends = how == "key" && area == Area::Local && key != "zz";
                        let stays = !how.is_empty() && !ends;
                        let left = crate::auth::persisted_session_pubkey();
                        assert_eq!(left, stays.then(|| account(2)), "{case}");
                        let said = auth.signed_out_notice().get_untracked();
                        let window = how == "key" && area == Area::Session;
                        assert_eq!(said.is_some(), window || (ends && load == 0), "{case}");
                    }
                    // The next sign-in asks.
                    let _done = WAYS[0].1(page());
                    assert_eq!(asked(), Some(REMOVE), "{case}");
                    reply(false);
                    assert_eq!(area.get(KEY), Some(key), "{case}");
                }
            }
        });
    }

    #[test]
    fn beside_the_session_s_own_key_another_s_stays() {
        Owner::new().with(|| {
            for (own, other) in [(Area::Local, Area::Session), (Area::Session, Area::Local)] {
                empty_device();
                save_session(&session_of(2, "key"));
                own.set(KEY, &hexed(2));
                other.set(KEY, &hexed(1));
                let auth = page();
                let now = auth.state.get_untracked();
                assert_eq!((now.is_authenticated, now.pubkey), (true, Some(account(2))));
                let signer = auth.get_signer().unwrap();
                assert_eq!(signer.public_key(), account(2));
                assert_eq!(other.get(KEY), Some(hexed(1)));
                // Choosing where the own key is kept does not touch it either.
                for stay in [true, false] {
                    auth.set_remember_me(stay);
                    assert_eq!(other.get(KEY), Some(hexed(1)), "{own:?} {stay}");
                }
                let _ = auth.clear_session(None);
                assert_eq!((own.get(KEY), other.get(KEY)), (None, Some(hexed(1))));
            }
        });
    }

    #[test]
    fn a_log_out_removes_the_own_key_and_nobody_else_s() {
        Owner::new().with(|| {
            for how in ["extension", "passkey", "key"] {
                for (place, put) in PLACES {
                    let case = format!("{how}, {place}");
                    empty_device();
                    let auth = member_2_in(how);
                    if how == "key" && ["browser", "not a key"].contains(&place) {
                        continue; // that is where the own key is
                    }
                    put();
                    let stored = Area::Local.get(KEY).filter(|_| how != "key");
                    let stored = (stored, Area::Session.get(KEY));
                    let app = bake::boot_profile().is_some();
                    let _ = auth.clear_session(None);
                    virtual_time::advance(10);
                    let left = (Area::Local.get(KEY), Area::Session.get(KEY));
                    assert_eq!(left, stored, "{case}");
                    assert_eq!(bake::boot_profile().is_some(), app, "{case}");
                    assert_eq!(holders_but(Some(&account(2))).len(), 1, "{case}");
                    assert_eq!(crate::auth::persisted_session_pubkey(), None, "{case}");
                    let _done = WAYS[2].1(page());
                    assert_eq!(asked(), Some(REMOVE), "{case}");
                    reply(false);
                }
                // The own key goes from both places.
                empty_device();
                let auth = member_2_in(how);
                Area::Local.set(KEY, &hexed(2).to_uppercase());
                Area::Session.set(KEY, &hexed(2));
                let _ = auth.clear_session(None);
                virtual_time::advance(10);
                assert!(holders_but(None).is_empty(), "{how}");
            }
        });
    }

    #[test]
    fn a_log_out_takes_an_app_that_turns_out_to_be_the_own_one() {
        Owner::new().with(|| {
            for (of, stays) in [(Some(2), false), (Some(1), true), (None, true)] {
                empty_device();
                let auth = member_2_in("passkey");
                install_app(of, None);
                let done = auth.clear_session(None);
                virtual_time::advance(10);
                assert_eq!(bake::boot_profile().is_some(), stays, "{of:?}");
                if stays {
                    let mut wait = std::pin::pin!(done.wait());
                    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                    assert!(wait.as_mut().poll(&mut cx).is_ready(), "the page goes on");
                }
            }
        });
    }

    #[test]
    fn a_write_that_fails_leaves_no_key_beside_another_session() {
        Owner::new().with(|| {
            for refused in ["nostr_bbs_keys", KEY] {
                for stay in [true, false] {
                    empty_device();
                    lock_member_1();
                    let auth = page();
                    refuse_writes_at(Some(refused));
                    let choice = KeyPersistence::Choose(stay);
                    let done = start(async move {
                        auth.login_with_local_key_scoped(&hexed(2), choice).await
                    });
                    refuse_writes_at(None);
                    // They are in until the page closes, and no key is left.
                    assert_eq!(*done.borrow(), Some(Ok(())));
                    assert!(auth.state.get_untracked().is_authenticated);
                    assert!(holders_but(None).is_empty(), "{refused} {stay}");
                    let session = crate::auth::persisted_session_pubkey();
                    let kept = (refused == KEY).then(|| account(2));
                    assert_eq!(session, kept, "{refused} {stay}");
                    let next = page().state.get_untracked();
                    assert_eq!((next.is_authenticated, next.pubkey), (false, kept));
                }
            }
        });
    }

    #[test]
    fn logging_out_after_another_window_took_over_clears_this_window_s_key() {
        Owner::new().with(|| {
            empty_device();
            Area::Local.set("nostr_bbs_remember", "off");
            let auth = page();
            let done = start(async move { auth.login_with_local_key(&hexed(1)).await });
            assert_eq!(*done.borrow(), Some(Ok(())));
            assert_eq!(Area::Session.get(KEY), Some(hexed(1)));
            // Another window: member 2 takes the browser over.
            save_session(&StoredSession {
                public_key: Some(account(2)),
                is_local_key: true,
                ..StoredSession::default()
            });
            Area::Local.set(KEY, &hexed(2));
            let _ = auth.clear_session(None);
            assert_eq!(Area::Session.get(KEY), None);
            assert_eq!(Area::Local.get(KEY), Some(hexed(2)), "theirs stays");
        });
    }

    #[test]
    fn an_account_only_another_window_signed_in_is_signed_out_too() {
        Owner::new().with(|| {
            empty_device();
            let auth = page();
            lock_member_1();
            let place = format!("nostrbbs:resume:{}", account(1));
            Area::Local.set(&place, "a place");
            Area::Local.set_json("nostrbbs:push_active", "1");
            assert_eq!(*WAYS[0].1(auth).borrow(), Some(Ok(())));
            assert_eq!(Area::Local.get(&place), None);
            assert!(!crate::utils::push::active_on_device());
        });
    }

    #[test]
    fn a_sign_in_code_asks_about_every_other_account() {
        Owner::new().with(|| {
            let prior = |n: u8| {
                let auth = page();
                let found = start(async move { auth.prior_identity(&account(n)).await });
                let found = found.borrow_mut().take().unwrap();
                found
            };
            for (place, put) in PLACES {
                empty_device();
                assert_eq!(prior(2), PriorIdentity::None);
                put();
                assert!(matches!(prior(2), PriorIdentity::Other(_)), "{place}");
            }
            empty_device();
            Area::Local.set(KEY, &hexed(2));
            assert_eq!(prior(2), PriorIdentity::Same);
        });
    }

    /// The browser stores no note, and its storage opens after `ms`.
    fn log_out_without_a_note(ms: i32) -> Rc<RefCell<Option<String>>> {
        empty_device();
        let auth = member_2_in("passkey");
        install_app(Some(2), Some(2));
        refuse_writes_at(Some("nostr_bbs_app_key_leaving"));
        bake::for_tests::opens_after(ms);
        let unbaked = auth.clear_session(None);
        assert!(!bake::is_noted());
        start(crate::auth::where_to("/login".into(), unbaked))
    }

    #[test]
    fn a_log_out_that_cannot_note_the_app_s_key_waits_ten_seconds_for_it() {
        Owner::new().with(|| {
            for (opens, waits, settled) in [(9_000, 9_000, true), (14_000, 10_000, false)] {
                let out = log_out_without_a_note(opens);
                pass(waits - 1);
                assert_eq!(*out.borrow(), None, "still waiting");
                pass(2);
                let told = match settled {
                    true => "/login",
                    false => "/login?app-key-still-there",
                };
                assert_eq!(out.borrow().as_deref(), Some(told));
                assert_eq!(app_secret().is_none(), settled);
                refuse_writes_at(None);
            }
        });
    }

    #[test]
    fn the_next_page_says_that_the_app_s_key_is_still_there_and_tries_again() {
        let told = |dest: &str| bake::told_at(dest);
        assert_eq!(told("/login"), "/login?app-key-still-there");
        assert_eq!(told("/login?a=b"), "/login?a=b&app-key-still-there");
        // How long its storage takes, what it says, and whether the key goes.
        for (opens, says) in [(100, vec![]), (14_000, vec![true, false])] {
            Owner::new().with(|| {
                let _ = log_out_without_a_note(1_000_000);
                virtual_time::close_page();
                refuse_writes_at(None);
                bake::for_tests::opens_after(opens);
                let said = Rc::new(RefCell::new(vec![]));
                let hear = said.clone();
                let gone = start(async move {
                    bake::try_again("?a=b&app-key-still-there", |s| hear.borrow_mut().push(s)).await
                });
                pass(1_000);
                assert_eq!(*said.borrow(), says[..says.len().min(1)]);
                pass(14_000);
                assert_eq!(*said.borrow(), says);
                assert_eq!((*gone.borrow(), app_secret()), (Some(true), None));
            });
        }
    }

    #[test]
    fn an_address_removes_no_app_s_key_that_can_be_opened() {
        for (query, named, stays) in [
            ("?app-key-still-there", Some(1), true),
            ("?a=b", None, true),
            ("?app-key-still-there", None, false),
        ] {
            empty_device();
            install_app(Some(1), Some(1));
            if named.is_none() {
                Area::Local.remove(BOOTPROFILE_KEY);
            }
            start(bake::try_again(query, |_| {}));
            pass(1_000);
            assert_eq!(app_secret().is_some(), stays, "{query} {named:?}");
        }
    }

    #[test]
    fn two_log_outs_on_slow_storage_remove_both_accounts_keys() {
        // The second one's app, or the first one's still.
        for left in [1, 2] {
            Owner::new().with(|| {
                empty_device();
                install_app(Some(left), None);
                bake::for_tests::opens_after(1_000_000);
                for n in [1, 2] {
                    let ending = bake::Ending::SignOut(Some(account(n)));
                    let going = bake::start_forgetting(&ending);
                    host::spawn_local(async move {
                        let _ = bake::forget_record(going).await;
                    });
                    virtual_time::settle();
                    virtual_time::close_page();
                }
                bake::for_tests::opens_after(0);
                start(bake::finish_forgetting());
                assert_eq!(app_secret(), None, "member {left}'s");
                assert!(!bake::is_noted());
            });
        }
    }

    #[test]
    fn an_app_replaced_while_its_key_is_read_keeps_its_own_name() {
        empty_device();
        install_app(Some(1), None);
        bake::for_tests::meanwhile(|| install_app(Some(2), Some(2)));
        start(bake::name_account());
        let named = bake::boot_profile().and_then(|p| p.pubkey);
        assert_eq!(named, Some(account(2)));
        // Without another window it gets the name of its key.
        install_app(Some(1), None);
        start(bake::name_account());
        let named = bake::boot_profile().and_then(|p| p.pubkey);
        assert_eq!(named, Some(account(1)));
    }
}
