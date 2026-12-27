//! The question before an account's stored key is removed from this device.
//!
//! A device stores the secret key of an account in three places: `localStorage`
//! ("stay signed in"), this window's `sessionStorage`, and the installed app's
//! record ([`crate::utils::bake`]). There is room for one account. Signing
//! another one in, making a new account, and storing an installed app's key all
//! remove what was there, and that may be the only copy of the key. So none of
//! them does it before the member has said so.
//!
//! [`clear_the_way`] asks, [`Agreed`] is the answer, and
//! `AuthStore::make_way_for` refuses to remove the key of any account that the
//! answer does not cover. Both clients render [`Question`] once, on every page.
//! It says nothing about whose key it is.

use std::cell::RefCell;
use std::rc::Rc;

use leptos::prelude::*;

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
pub(super) type Holder = Option<String>;

/// Whose keys the member has agreed to remove.
#[derive(Debug, Default)]
pub(crate) struct Agreed(Vec<Holder>);

impl Agreed {
    /// Whether this covers everybody but `next` whose key is stored here.
    pub(super) fn covers_all_but(&self, next: Option<&str>) -> bool {
        holders_but(next).iter().all(|h| self.0.contains(h))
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

/// Whether the installed app's stored key may be replaced or removed by
/// `account`: it is theirs, there is none, or the member agrees.
pub(crate) async fn may_take_app_key(account: &str) -> bool {
    bake::name_account().await;
    let anothers =
        bake::boot_profile().is_some_and(|p| !matches!(p.pubkey, Some(of) if same(&of, account)));
    !anothers || ask(About::Remove).await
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
    use crate::auth::session::{save_privkey_session, save_session, StoredSession};
    use crate::auth::{AppOpened, AuthStore, KeyPersistence, PriorIdentity};
    use crate::boot_profile::{BootProfile, BOOTPROFILE_KEY};
    use crate::utils::bake::for_tests::store as store_app_record;
    use crate::utils::host::virtual_time;
    use crate::utils::web_storage::{everything, Area};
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
        ("browser", || Area::Local.set(KEY, &hexed(1))),
        ("window", || Area::Session.set(KEY, &hexed(1))),
        ("not a key", || Area::Local.set(KEY, "zz")),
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
                        // A window's key does not outlive the page load.
                        empty_device();
                        if locked {
                            lock_member_1();
                        }
                        let auth = page();
                        put();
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
            let done = sign_in(auth);
            assert_eq!(asked(), Some(REMOVE), "{case}");
            assert!(done.borrow().is_none(), "{case}");
            assert_eq!(auth.state.get_untracked(), shown, "{case}");
            let mut before = everything();
            // Naming the installed app's account changes nobody's key.
            before.retain(|((_, key), _)| key != BOOTPROFILE_KEY);
            let profile = bake::boot_profile();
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
                let may = start(async { may_take_app_key(&account(2)).await });
                assert_eq!(asked().is_some(), asks);
                if asks {
                    reply(false);
                }
                assert_eq!(*may.borrow(), Some(!asks));
            }
            install_app(None, None);
            let may = start(async { may_take_app_key(&account(2)).await });
            reply(true);
            assert_eq!(*may.borrow(), Some(true));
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

    #[test]
    fn a_window_keeps_no_key_of_an_account_that_is_not_the_browser_s() {
        Owner::new().with(|| {
            let session = |n: u8, passkey: bool, nip07: bool| StoredSession {
                public_key: Some(account(n)),
                is_passkey: passkey,
                is_nip07: nip07,
                is_local_key: !passkey && !nip07,
                ..StoredSession::default()
            };
            // Another window has replaced the account, or signed it out.
            for (passkey, nip07) in [(true, false), (false, true), (false, false)] {
                empty_device();
                Area::Session.set(KEY, &hexed(1));
                save_session(&session(2, passkey, nip07));
                if nip07 {
                    // Restoring this one looks for the extension in the page.
                    crate::auth::session::drop_window_key_unless(Some(&account(2)));
                } else {
                    page();
                }
                assert_eq!(Area::Session.get(KEY), None, "{passkey} {nip07}");
            }
            empty_device();
            Area::Session.set(KEY, &hexed(1));
            page();
            assert_eq!(Area::Session.get(KEY), None);
            // Its own stays.
            save_session(&session(1, false, false));
            Area::Session.set(KEY, &hexed(1));
            assert!(page().state.get_untracked().is_authenticated);
            assert_eq!(Area::Session.get(KEY), Some(hexed(1)));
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
                // The page load removes a window's key that nobody uses.
                let left = place != "window";
                assert_eq!(prior(2) == PriorIdentity::Other, left, "{place}");
            }
            empty_device();
            save_privkey_session(&hexed(2), &account(2), KeyPersistence::RememberFlag);
            assert_eq!(prior(2), PriorIdentity::Same);
        });
    }
}
