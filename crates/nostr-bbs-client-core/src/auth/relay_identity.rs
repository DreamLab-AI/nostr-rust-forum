//! The relay socket belongs to the account signed in on the page.

use leptos::prelude::*;

use super::AuthStore;
use crate::relay::{AuthSignAsyncCallback, RelayConnection};

/// What the relay connection does when the signed-in account may have changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// The same account: leave the socket alone.
    Keep,
    /// The same account, which now signs another way.
    NewSigner,
    /// Connect, signing in as the account (or as a visitor).
    Connect,
    /// Another account took over the page. The socket, subscriptions, lists,
    /// indexes and zone keys in memory are the first one's.
    StartOver,
}

/// Who is signed in, and whether an extension signs for them.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Session {
    account: String,
    extension: bool,
}

/// `before`: the session at the last step, `None` before the first.
fn step(before: Option<&Option<Session>>, now: &Option<Session>) -> Step {
    match (before, now) {
        (Some(before), now) if before == now => Step::Keep,
        (Some(Some(before)), Some(now)) if before.account == now.account => Step::NewSigner,
        (Some(Some(_)), Some(_)) => Step::StartOver,
        _ => Step::Connect,
    }
}

impl AuthStore {
    /// Keep `relay` signed in as the account on this page: connect at
    /// sign-in, drop the account's socket at sign-out. Signed out, connect as
    /// a visitor if `visitors`, else stay disconnected. Call once at the app
    /// root.
    ///
    /// No sign-in replaces another account within a page (see
    /// `switch_to_local_key`); should one, the page loads afresh, so
    /// nothing of the first account is shown to or asked for by the second.
    pub fn keep_relay_signed_in(&self, relay: RelayConnection, visitors: bool) {
        let auth = *self;
        auth.tie(&relay);
        let session = Memo::new(move |_| {
            auth.state.with(|s| {
                let account = s.pubkey.clone().filter(|_| s.is_authenticated)?;
                Some(Session {
                    account,
                    extension: s.is_nip07,
                })
            })
        });
        Effect::new(move |before: Option<Option<Session>>| {
            let now = session.get();
            match step(before.as_ref(), &now) {
                Step::Keep => {}
                Step::NewSigner => auth.sign_for(&relay),
                Step::StartOver => {
                    relay.clear_auth_signer();
                    relay.disconnect();
                    super::reload();
                }
                Step::Connect => {
                    match now {
                        Some(_) => auth.sign_for(&relay),
                        None => relay.clear_auth_signer(),
                    }
                    if now.is_some() || visitors {
                        relay.connect();
                    } else {
                        relay.disconnect();
                    }
                }
            }
            now
        });
    }

    /// Let `relay` see which account is on this page, so that it uses no
    /// socket of another one, whatever brought that about.
    fn tie(&self, relay: &RelayConnection) {
        let state = self.state;
        relay.belong_to(std::rc::Rc::new(move || {
            state.with_untracked(|s| s.pubkey.clone().filter(|_| s.is_authenticated))
        }));
    }

    /// Answer `relay`'s sign-in challenges as this account.
    fn sign_for(&self, relay: &RelayConnection) {
        let auth = *self;
        if auth.state.with_untracked(|s| s.is_nip07) {
            let signer: AuthSignAsyncCallback = std::rc::Rc::new(move |event| {
                Box::pin(async move { auth.sign_event_async(event).await })
            });
            relay.set_auth_signer_async(signer);
        } else {
            relay.set_auth_signer(std::rc::Rc::new(move |event| auth.sign_event(event)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_socket_follows_the_account_not_whether_somebody_is_signed_in() {
        let session = |account: &str, extension| {
            Some(Session {
                account: account.into(),
                extension,
            })
        };
        let (a, b) = (session("a", false), session("b", false));
        assert_eq!(step(None, &a), Step::Connect, "opened signed in");
        assert_eq!(step(None, &None), Step::Connect, "opened as a visitor");
        assert_eq!(step(Some(&None), &a), Step::Connect, "signed in");
        assert_eq!(step(Some(&a), &None), Step::Connect, "signed out");
        assert_eq!(step(Some(&a), &a), Step::Keep);
        assert_eq!(step(Some(&a), &b), Step::StartOver);
        assert_eq!(step(Some(&a), &session("a", true)), Step::NewSigner);
        assert_eq!(step(Some(&a), &session("b", true)), Step::StartOver);
    }

    #[test]
    fn a_change_of_account_that_no_sign_out_preceded_closes_the_socket() {
        let owner = Owner::new();
        owner.with(|| {
            let auth = AuthStore::signed_in_for_tests(false);
            let relay = RelayConnection::for_tests();
            auth.tie(&relay);
            let me = auth.state.get_untracked().pubkey.expect("signed in");
            relay.test_signed_in_as(&me);
            let read = || relay.count(vec![], std::rc::Rc::new(|_| {}));
            read();
            assert_eq!(relay.test_connects(), 0);
            // Straight into the state, past every guard on the way in.
            auth.state.update(|s| s.pubkey = Some("cd".repeat(32)));
            read();
            assert_eq!(relay.test_connects(), 1);
        });
    }

    #[test]
    fn keeping_the_relay_signed_in_ties_it_to_the_page_first() {
        let source = include_str!("relay_identity.rs");
        let body = source.split("pub fn keep_relay_signed_in").nth(1).unwrap();
        let tied = body.find("auth.tie(&relay);").expect("tied");
        assert!(tied < body.find("relay.connect();").unwrap());
        let over = body.split("Step::StartOver =>").nth(1).unwrap();
        for call in ["clear_auth_signer();", "disconnect();", "super::reload();"] {
            assert!(over.split("Step::Connect").next().unwrap().contains(call));
        }
    }
}
