//! Admin alert producer — surfaces new members awaiting zone access.
//!
//! With no `auto_approve` zone configured, a fresh joiner is auto-whitelisted
//! with only the base `members` cohort: they can use the public zone but every
//! locked zone renders as a locked tile until an admin grants a zone cohort
//! (Admin → Users). Nothing pushed that fact to admins — a new joiner was only
//! visible if an admin happened to open the panel.
//!
//! This producer polls the whitelist (NIP-98-signed GET, admin-gated
//! server-side so it is a no-op for non-admins even if invoked) while the
//! signed-in user is an admin (with a signing extension, only as the member
//! chose: see `Watch`), classifies members that hold **no zone-gating
//! cohort**, and raises a [`NotificationKind::JoinRequest`] bell notification
//! for each member not seen before, linking to the admin panel. The seen-set
//! persists in `localStorage` so alerts fire once per member per browser, and
//! a first-run burst (or a batch of joiners between polls) collapses into one
//! summary notification instead of flooding the bell.
//!
//! Context discipline: the auth / zone-access / notification handles are all
//! `Copy` context stores captured once in [`start_admin_alerts`] (inside the
//! component tree) and threaded through the poll chain — `use_*` context
//! lookups are NOT valid inside detached timers or spawned futures.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;

use leptos::prelude::*;
use nostr_bbs_core::signer::Signer;

use crate::auth::nip98::Nip98ClientError;
use crate::auth::use_auth;
use crate::dm::opening::{
    in_time, may_ask_unpressed, offer_extra, use_auto, withdraw_extra, Extra,
};
use crate::stores::notifications::{use_notification_store, NotificationKind, NotificationStoreV2};
use crate::stores::zone_access::use_zone_access;
use crate::stores::zones::{load_zones, ZoneVisibility};
use crate::types::KeyRef;
use crate::utils::web_storage::Area;
use crate::utils::{host::now_ms, Abbrev};
use crate::whitelist::{fetch_newest_members, fetch_whitelist_rows, WhitelistUser};
use crate::zone_crypto::sign_out;

/// `localStorage` key holding the JSON array of already-alerted pubkeys.
const SEEN_KEY: &str = "nostrbbs_admin_seen_joiners";

/// Poll cadence (5 minutes) — new joiners are rare; the first poll fires
/// immediately on admin session start.
const POLL_MS: i32 = 300_000;

/// Above this many unseen joiners in one poll, collapse to a single summary
/// notification (first run on an established deployment would otherwise flood
/// the bell with historical members).
const BURST_CAP: usize = 5;

/// The cohorts that gate entry to any non-public zone. A member holding none
/// of these is "awaiting zone access".
pub fn zone_gate_cohorts() -> HashSet<String> {
    load_zones()
        .iter()
        .filter(|z| z.visibility != ZoneVisibility::Public)
        .flat_map(|z| z.required_cohorts.iter().cloned())
        .collect()
}

/// Members awaiting a zone grant: not an admin, not an agent, and holding no
/// zone-gating cohort. Agents are provisioned via config, not the admin panel,
/// so alerting on them would be noise.
pub fn awaiting_zone_access<'a>(
    users: &'a [WhitelistUser],
    gate: &HashSet<String>,
) -> Vec<&'a WhitelistUser> {
    users
        .iter()
        .filter(|u| {
            !u.is_admin
                && !u.cohorts.iter().any(|c| c == "agent")
                && !u.cohorts.iter().any(|c| gate.contains(c))
        })
        .collect()
}

/// Short human label for a member: display name, else claimed handle, else
/// truncated pubkey ([`Abbrev::Id`], character-safe).
fn member_label(user: &WhitelistUser) -> String {
    for candidate in [user.display_name.as_deref(), user.handle.as_deref()]
        .into_iter()
        .flatten()
    {
        if !candidate.trim().is_empty() {
            return candidate.trim().to_string();
        }
    }
    Abbrev::Id.apply(&user.pubkey)
}

/// The member's key as [`member_label`] abridges it, so the notification
/// centre can render that fallback label as a click-to-copy key.
fn member_key(user: &WhitelistUser) -> KeyRef {
    KeyRef {
        full: user.pubkey.clone(),
        display: Abbrev::Id.apply(&user.pubkey),
    }
}

/// Where the members `admin` has been told about are stored.
fn seen_key(admin: &str) -> String {
    format!("{SEEN_KEY}:v2:{admin}")
}

fn load_seen(admin: &str) -> HashSet<String> {
    // From before the list had an owner.
    Area::Local.remove(SEEN_KEY);
    Area::Local.get_json(&seen_key(admin)).unwrap_or_default()
}

fn save_seen(admin: &str, seen: &HashSet<String>) {
    Area::Local.set_json(&seen_key(admin), seen);
}

/// Said on the admin page while [`notices_wait`].
pub const NOTICES_WAIT: &str = "New members are shown here when you open this page, and those who wait for a zone key under Encryption. To get a notice in the bell when somebody joins, turn on \"Open new messages automatically on this device\" on the Messages page. While it is off, the button there that opens your messages also checks for new members.";

/// Whether the notices wait for a press: with a signing extension, while the
/// switch is off.
pub fn notices_wait(extension: bool, auto: bool) -> bool {
    extension && !auto
}

type Reading = Pin<Box<dyn Future<Output = Result<(), Nip98ClientError>>>>;

/// When an administrator's member list is read. Each read is signed. A key
/// the page holds signs it on arrival and every [`POLL_MS`], and so does an
/// extension with the switch on. With the switch off it is one request of the
/// run the member starts ([`Extra::NewMembers`]).
struct Watch {
    /// The signer of the administrator on the page.
    admin: Box<dyn Fn() -> Option<Rc<dyn Signer>>>,
    /// Reads the list and raises the notices.
    read: Box<dyn Fn(Rc<dyn Signer>) -> Reading>,
    /// Whose list was last asked for unpressed, and when.
    asked: RefCell<Option<(String, f64)>>,
    /// The extension refused or did not answer: only a press asks again.
    refused: Cell<bool>,
}

impl Watch {
    /// The page has loaded, the switch was turned, or [`POLL_MS`] have gone.
    async fn look(self: Rc<Self>) {
        let Some(signer) = (self.admin)() else {
            withdraw_extra(Extra::NewMembers);
            return;
        };
        let me = signer.public_key().to_string();
        let extension = signer.raw_key_bytes().is_none();
        if extension && (self.refused.get() || !may_ask_unpressed(&me, true)) {
            self.offer(&me);
            return;
        }
        withdraw_extra(Extra::NewMembers);
        let now = now_ms();
        // Half, as the timer does not start with the first look.
        let recent = |(who, at): &(String, f64)| *who == me && now - at < f64::from(POLL_MS / 2);
        if sign_out::has_begun() || self.asked.borrow().as_ref().is_some_and(recent) {
            return;
        }
        *self.asked.borrow_mut() = Some((me.clone(), now));
        let reading = (self.read)(signer);
        if !extension {
            let _ = reading.await;
        } else if !matches!(
            in_time(reading).await,
            Some(Ok(()) | Err(Nip98ClientError::HttpStatus(_) | Nip98ClientError::Fetch(_)))
        ) {
            self.refused.set(true);
            self.offer(&me);
        }
    }

    /// Offer one look to the run the member starts next.
    fn offer(self: &Rc<Self>, me: &str) {
        let watch = self.clone();
        let act = move || -> Pin<Box<dyn Future<Output = bool>>> {
            let watch = watch.clone();
            Box::pin(async move {
                let Some(signer) = (watch.admin)() else {
                    return true;
                };
                let done = matches!(in_time((watch.read)(signer)).await, Some(Ok(())));
                if done {
                    watch.refused.set(false);
                    withdraw_extra(Extra::NewMembers);
                }
                done
            })
        };
        offer_extra(Extra::NewMembers, me, 1, Rc::new(act));
    }
}

/// One poll: fetch, classify, notify unseen joiners, persist the seen-set. An
/// extension signs for the newest members only, one request however many
/// there are.
async fn poll_once(
    signer: Rc<dyn Signer>,
    store: NotificationStoreV2,
) -> Result<(), Nip98ClientError> {
    let rows = if signer.raw_key_bytes().is_some() {
        fetch_whitelist_rows(&*signer)
            .await
            .map_err(Nip98ClientError::Fetch)?
    } else {
        fetch_newest_members(&*signer).await?
    };

    let gate = zone_gate_cohorts();
    let awaiting = awaiting_zone_access(&rows, &gate);

    let admin = signer.public_key();
    let mut seen = load_seen(admin);
    let unseen: Vec<&&WhitelistUser> = awaiting
        .iter()
        .filter(|u| !seen.contains(&u.pubkey))
        .collect();
    if unseen.is_empty() {
        return Ok(());
    }

    if unseen.len() > BURST_CAP {
        store.add(
            NotificationKind::JoinRequest,
            "New members awaiting access",
            &format!(
                "{} members have joined and are waiting for zone access.",
                unseen.len()
            ),
            Some("/admin"),
        );
    } else {
        for user in &unseen {
            store.add_naming(
                NotificationKind::JoinRequest,
                "New member awaiting access",
                &format!(
                    "{} has joined — grant zone access in Admin.",
                    member_label(user)
                ),
                Some("/admin"),
                member_key(user),
            );
        }
    }
    for user in &unseen {
        seen.insert(user.pubkey.clone());
    }
    save_seen(admin, &seen);
    Ok(())
}

/// Look again every [`POLL_MS`]. Each look checks afresh who is on the page,
/// so nothing has to be cancelled at a log-out or demotion.
fn schedule_look(watch: Rc<Watch>) {
    crate::utils::set_timeout_once(
        move || {
            crate::utils::host::spawn_local(watch.clone().look());
            schedule_look(watch);
        },
        POLL_MS,
    );
}

/// Mount the producer (call once from the app root, after the auth,
/// zone-access and notification providers). See `Watch` for when it asks.
pub fn start_admin_alerts() {
    let auth = use_auth();
    let zone_access = use_zone_access();
    let store = use_notification_store();
    let watch = Rc::new(Watch {
        admin: Box::new(move || {
            let admin = zone_access.is_admin.get_untracked();
            admin.then(|| auth.get_signer()).flatten()
        }),
        read: Box::new(move |signer| Box::pin(poll_once(signer, store))),
        asked: RefCell::default(),
        refused: Cell::default(),
    });
    schedule_look(watch.clone());
    let auto = use_auto();
    let me = auth.pubkey();
    Effect::new(move |_| {
        me.track();
        if auto.get() {
            // Turned on: the member asks for it to go by itself again.
            watch.refused.set(false);
        }
        if zone_access.is_admin.get() {
            crate::utils::host::spawn_local(watch.clone().look());
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::counting_signer::Counting;
    use crate::dm::opening::{check_keys, key_check_status, set_auto_for_tests};
    use crate::utils::host::{
        self,
        virtual_time::{advance, settle},
    };
    use nostr_bbs_core::{keys::generate_keypair, signer::PrfSigner, UnsignedEvent};

    fn user(pubkey: &str, cohorts: &[&str], is_admin: bool) -> WhitelistUser {
        WhitelistUser {
            pubkey: pubkey.to_string(),
            cohorts: cohorts.iter().map(|s| s.to_string()).collect(),
            display_name: None,
            added_at: None,
            is_admin,
            trust_level: 0,
            suspended_until: None,
            silenced: false,
            real_name: None,
            handle: None,
        }
    }

    fn gate() -> HashSet<String> {
        ["friends", "family", "business"]
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    /// A watch over one administrator, and what their signer was asked to
    /// sign. A read signs once; `answer` is what comes of it.
    fn watch(
        held: bool,
        answer: fn() -> Result<(), Nip98ClientError>,
    ) -> (Rc<Watch>, String, Rc<Cell<[usize; 3]>>) {
        withdraw_extra(Extra::NewMembers);
        let me = Counting {
            key: PrfSigner::new(generate_keypair().unwrap()),
            held,
            asked: Rc::default(),
        };
        let (name, asked) = (me.public_key().to_string(), me.asked.clone());
        let me: Rc<dyn Signer> = Rc::new(me);
        let watch = Watch {
            admin: Box::new(move || Some(me.clone())),
            read: Box::new(move |signer| {
                Box::pin(async move {
                    let event = UnsignedEvent {
                        pubkey: signer.public_key().to_string(),
                        created_at: 1,
                        kind: 27235,
                        tags: vec![],
                        content: String::new(),
                    };
                    signer.sign_event(event).await.unwrap();
                    answer()
                })
            }),
            asked: RefCell::default(),
            refused: Cell::default(),
        };
        (Rc::new(watch), name, asked)
    }

    fn look(watch: &Rc<Watch>) {
        host::spawn_local(watch.clone().look());
        settle();
    }

    /// Requests announced for a press of the button.
    fn announced() -> usize {
        key_check_status().extras
    }

    #[test]
    fn a_key_the_page_holds_reads_the_list_by_itself() {
        let (watch, _, asked) = watch(true, || Ok(()));
        look(&watch);
        look(&watch);
        assert_eq!((asked.get()[2], announced()), (1, 0), "once per arrival");
        advance(POLL_MS as u64);
        look(&watch);
        assert_eq!(asked.get()[2], 2);
    }

    #[test]
    fn with_the_switch_on_an_extension_reads_it_by_itself() {
        let (watch, me, asked) = watch(false, || Ok(()));
        set_auto_for_tests(&me, true);
        look(&watch);
        look(&watch);
        assert_eq!((asked.get()[2], announced()), (1, 0));
        advance(POLL_MS as u64);
        look(&watch);
        assert_eq!(asked.get()[2], 2);
        set_auto_for_tests(&me, false);
        advance(POLL_MS as u64);
        look(&watch);
        assert_eq!((asked.get()[2], announced()), (2, 1), "turned off again");
    }

    #[test]
    fn with_the_switch_off_the_list_is_read_in_the_run_the_member_starts() {
        let (watch, _, asked) = watch(false, || Ok(()));
        look(&watch);
        advance(POLL_MS as u64);
        look(&watch);
        assert_eq!((asked.get()[2], announced()), (0, 1), "nothing unasked");
        check_keys();
        settle();
        assert_eq!(
            (asked.get()[2], announced()),
            (1, 0),
            "as many as announced"
        );
        check_keys();
        settle();
        assert_eq!(asked.get()[2], 1, "nothing is pending");
        advance(POLL_MS as u64);
        look(&watch);
        assert_eq!((asked.get()[2], announced()), (1, 1), "offered, not read");
    }

    #[test]
    fn after_a_refusal_only_a_press_asks_again() {
        let (watch, me, asked) = watch(false, || Err(Nip98ClientError::Signer("no".into())));
        set_auto_for_tests(&me, true);
        for _ in 0..3 {
            look(&watch);
            advance(POLL_MS as u64);
        }
        assert_eq!((asked.get()[2], announced()), (1, 1));
        check_keys();
        settle();
        assert_eq!((asked.get()[2], announced()), (2, 1), "still offered");
        set_auto_for_tests(&me, false);
    }

    #[test]
    fn a_relay_that_fails_is_asked_again_at_the_next_look() {
        let (watch, me, asked) = watch(false, || Err(Nip98ClientError::HttpStatus(503)));
        set_auto_for_tests(&me, true);
        look(&watch);
        look(&watch);
        assert_eq!((asked.get()[2], announced()), (1, 0), "not at once");
        advance(POLL_MS as u64);
        look(&watch);
        assert_eq!(asked.get()[2], 2);
        set_auto_for_tests(&me, false);
    }

    #[test]
    fn the_admin_page_says_when_notices_wait() {
        assert!(notices_wait(true, false));
        assert!(!notices_wait(true, true));
        assert!(!notices_wait(false, false), "a key the page holds");
        assert!(NOTICES_WAIT.contains(crate::dm::opening::AUTO_LABEL));
    }

    #[test]
    fn each_administrator_has_their_own_list_of_seen_members() {
        let seen: HashSet<String> = ["cc".repeat(32)].into();
        save_seen("aa", &seen);
        assert_eq!(load_seen("aa"), seen);
        assert!(load_seen("bb").is_empty());
    }

    #[test]
    fn members_only_cohort_is_awaiting() {
        let users = vec![user("a", &["members"], false)];
        assert_eq!(awaiting_zone_access(&users, &gate()).len(), 1);
    }

    #[test]
    fn zone_cohort_holder_is_not_awaiting() {
        let users = vec![user("a", &["members", "friends"], false)];
        assert!(awaiting_zone_access(&users, &gate()).is_empty());
    }

    #[test]
    fn admins_and_agents_are_excluded() {
        let users = vec![
            user("a", &["members"], true),
            user("b", &["members", "agent"], false),
        ];
        assert!(awaiting_zone_access(&users, &gate()).is_empty());
    }

    #[test]
    fn empty_cohorts_is_awaiting() {
        let users = vec![user("a", &[], false)];
        assert_eq!(awaiting_zone_access(&users, &gate()).len(), 1);
    }

    #[test]
    fn member_label_prefers_display_name_then_handle_then_pubkey() {
        let mut u = user(
            "11ed64225dd5e2c5e18f61ad43d5ad9272d08739d3a20dd25886197b0738663c",
            &[],
            false,
        );
        assert_eq!(member_label(&u), "11ed6422…663c");
        // The fallback label is exactly the key's display, so it renders as a
        // click-to-copy key that copies the full hex.
        let k = member_key(&u);
        assert_eq!(k.display, member_label(&u));
        assert_eq!(k.full, u.pubkey);
        u.handle = Some("beema".to_string());
        assert_eq!(member_label(&u), "beema");
        u.display_name = Some("Beema".to_string());
        assert_eq!(member_label(&u), "Beema");
    }
}
