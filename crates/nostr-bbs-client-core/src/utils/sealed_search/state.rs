//! Readiness of encrypted-zone search, as a search UI shows it.
//!
//! Pure state: [`ZoneLoad`] is where one zone's index load stands,
//! [`aggregate`] folds the zones into one [`Readiness`], and [`before_load`]
//! gives the state while no load can start yet. The browser side
//! (`sealed_search.rs`) keeps the per-zone states and publishes the aggregate
//! as a signal.

use std::fmt;

/// Why an index did not load.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The signer did not answer in the time a request stays valid.
    SignerSilent,
    /// The signer refused or failed; why (for the console).
    Unsigned(String),
    /// The pod did not accept the signed request: it was approved too late,
    /// or this device's clock is wrong.
    Expired,
    /// The pod says this account may not read the zone.
    Refused,
    /// Anything else; why (for the console).
    Other(String),
}

impl Failure {
    /// Whether trying again could help. A refusal stands.
    pub fn can_retry(&self) -> bool {
        *self != Self::Refused
    }

    /// Which of several failures to report: the lowest.
    fn rank(&self) -> u8 {
        match self {
            Self::SignerSilent => 0,
            Self::Expired => 1,
            Self::Unsigned(_) => 2,
            Self::Other(_) => 3,
            Self::Refused => 4,
        }
    }

    /// The one of the two to report.
    pub fn or_worse(self, other: Self) -> Self {
        if other.rank() < self.rank() {
            other
        } else {
            self
        }
    }

    /// What happened and what to do, for the member. `extension`: the session
    /// signs with a NIP-07 extension.
    fn explain(&self, extension: bool) -> &'static str {
        match self {
            Self::SignerSilent => {
                "Your signing extension did not answer within a minute. Open it, then try again."
            }
            Self::Unsigned(_) if extension => {
                "Your signing extension did not sign the request. Check it, then try again."
            }
            Self::Unsigned(_) => "This session could not sign the request.",
            Self::Expired if extension => {
                "A request must be approved within a minute, and the server did not accept this one. Try again, and approve each request as it appears."
            }
            Self::Expired => {
                "The server did not accept this session's request. Check that this device's clock is right, then try again."
            }
            Self::Refused => "The server does not let this account read their index.",
            Self::Other(_) => "Their index did not load. Try again in a moment.",
        }
    }
}

impl From<String> for Failure {
    fn from(why: String) -> Self {
        Self::Other(why)
    }
}

impl From<&str> for Failure {
    fn from(why: &str) -> Self {
        Self::Other(why.to_string())
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SignerSilent => f.write_str("the signer did not answer in time"),
            Self::Unsigned(why) => write!(f, "the signer did not sign: {why}"),
            Self::Expired => f.write_str("the pod did not accept the signed request (HTTP 401)"),
            Self::Refused => f.write_str("the pod refused this account (HTTP 403)"),
            Self::Other(why) => f.write_str(why),
        }
    }
}

/// Why encrypted-zone search cannot answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unavailable {
    /// No zone is set up for sealed search, or no index publisher is configured.
    NotConfigured,
    /// Nobody is signed in.
    SignedOut,
    /// The member holds no key for any zone with sealed search.
    NoKeys,
    /// No publisher has an index this member can open.
    NoIndex,
    /// Loading failed.
    Failed(Failure),
}

impl fmt::Display for Unavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotConfigured => f.write_str("Encrypted zones are not set up for search."),
            Self::SignedOut => f.write_str("Sign in to search encrypted zones."),
            Self::NoKeys => f.write_str("You hold no key for an encrypted zone."),
            Self::NoIndex => {
                f.write_str("No search index has been published for your encrypted zones.")
            }
            Self::Failed(why) => write!(f, "Encrypted zones could not be searched: {why}"),
        }
    }
}

/// Where encrypted-zone search stands, across every zone this member can search.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum Readiness {
    /// Nothing has started: the loader has not run yet in this session.
    #[default]
    Idle,
    /// Indexes are on their way. `loaded` of `total` shards are searchable
    /// (`total` is 0 until the manifests are read); results found meanwhile
    /// come from the loaded shards only, so they are partial.
    Loading {
        /// Shards searchable so far.
        loaded: u32,
        /// Shards to load (0 while the manifests are still being read).
        total: u32,
    },
    /// Every index this member can open is loaded.
    Ready,
    /// Some indexes are loaded; at least one failed, and why.
    Partial(Failure),
    /// Nothing can be searched, and why.
    Unavailable(Unavailable),
}

impl Readiness {
    /// Whether loading is still under way.
    pub fn is_loading(&self) -> bool {
        matches!(self, Self::Loading { .. })
    }

    /// Whether results found now may be missing matches that are still loading.
    pub fn is_partial(&self) -> bool {
        self.is_loading()
    }

    /// Whether a search UI must not say "no results" for a message search:
    /// an empty answer now may only mean the index has not arrived.
    pub fn hides_no_results(&self) -> bool {
        self.is_loading()
    }

    /// The line a search UI shows while results are or may be partial, if any.
    pub fn notice(&self) -> Option<String> {
        match self {
            Self::Loading { total: 0, .. } => Some(preparing_notice(false).into()),
            Self::Loading { loaded, total } => Some(format!(
                "Encrypted zones are still loading ({loaded} of {total} parts); results so far may be incomplete."
            )),
            _ => None,
        }
    }

    /// [`notice`](Self::notice) for a session that signs with a NIP-07
    /// `extension` or not: while the manifests are being read, an extension
    /// may be asking the member to approve it.
    pub fn notice_for(&self, extension: bool) -> Option<String> {
        match self {
            Self::Loading { total: 0, .. } => Some(preparing_notice(extension).into()),
            other => other.notice(),
        }
    }

    /// Why some or all encrypted zones could not be searched, if so.
    fn why_not(&self) -> Option<&Failure> {
        match self {
            Self::Partial(why) | Self::Unavailable(Unavailable::Failed(why)) => Some(why),
            _ => None,
        }
    }

    /// The line that says all or some of the encrypted zones could not be
    /// searched, why, and what to do. A search UI says this instead of "no
    /// results", and offers to try again when [`can_retry`](Self::can_retry).
    /// `extension` as in [`notice_for`](Self::notice_for).
    pub fn failure(&self, extension: bool) -> Option<String> {
        let some = match self {
            Self::Partial(_) => "Some encrypted zones",
            _ => "Encrypted zones",
        };
        self.why_not().map(|why| {
            format!(
                "{some} could not be searched, so results may be missing. {}",
                why.explain(extension)
            )
        })
    }

    /// Whether a load failed in a way that trying again could mend.
    pub fn can_retry(&self) -> bool {
        self.why_not().is_some_and(Failure::can_retry)
    }
}

/// Where one zone's index load stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ZoneLoad {
    /// Started: reading the manifest.
    Pending,
    /// `loaded` of `total` shards are in the worker.
    Loading {
        /// Shards in the worker.
        loaded: u32,
        /// Shards this member can open.
        total: u32,
    },
    /// Every shard this member can open is in the worker.
    Ready,
    /// Every publisher answered and none has an index this member can open.
    NoIndex,
    /// The load stopped; shards already loaded stay searchable.
    Failed(Failure),
}

/// One [`Readiness`] for every zone being loaded or loaded.
///
/// Loading while any zone is still under way (shards summed across zones);
/// then ready if any zone loaded (partly, if another failed), else the
/// failure, else no index. A zone without an index never holds the others
/// back: one ready zone and several without an index is ready.
pub fn aggregate<'a>(zones: impl IntoIterator<Item = &'a ZoneLoad>) -> Readiness {
    let (mut busy, mut any_ready, mut any) = (false, false, false);
    let (mut loaded, mut total) = (0u32, 0u32);
    let mut failure: Option<Failure> = None;
    for z in zones {
        any = true;
        match z {
            ZoneLoad::Pending => busy = true,
            ZoneLoad::Loading {
                loaded: l,
                total: t,
            } => {
                busy = true;
                loaded += l;
                total += t;
            }
            ZoneLoad::Ready => any_ready = true,
            ZoneLoad::NoIndex => {}
            ZoneLoad::Failed(why) => {
                failure = Some(match failure {
                    Some(f) => f.or_worse(why.clone()),
                    None => why.clone(),
                });
            }
        }
    }
    if !any {
        Readiness::Idle
    } else if busy {
        Readiness::Loading { loaded, total }
    } else if let Some(why) = failure {
        if any_ready {
            Readiness::Partial(why)
        } else {
            Readiness::Unavailable(Unavailable::Failed(why))
        }
    } else if any_ready {
        Readiness::Ready
    } else {
        Readiness::Unavailable(Unavailable::NoIndex)
    }
}

/// Whether the indexes wait for the member's first search instead of loading
/// at sign-in. `extension`: the session signs with a NIP-07 extension, where
/// every index read costs a signature request the member may have to approve;
/// `save_data`: the browser asks to save data. `searched`: a load has already
/// been asked for in this session, so a newly held zone key is followed up.
pub fn waits_for_first_search(extension: bool, save_data: bool, searched: bool) -> bool {
    (extension || save_data) && !searched
}

/// What a search UI says from the moment a search asks for the indexes until
/// the first of them is read. `extension` as in [`waits_for_first_search`].
pub fn preparing_notice(extension: bool) -> &'static str {
    if extension {
        "Preparing search of encrypted zones. Your signing extension may ask you to approve it; results will appear here."
    } else {
        "Encrypted zones are still loading; results will appear here."
    }
}

/// The state while no load can start, or `None` when one should start.
///
/// `configured`: a sealed zone and a publisher are configured; `signed_in`:
/// an identity is signed in; `keys_ready`: its stored zone keys are read;
/// `holds_key`: one of them is for a sealed zone.
pub fn before_load(
    configured: bool,
    signed_in: bool,
    keys_ready: bool,
    holds_key: bool,
) -> Option<Readiness> {
    if !configured {
        Some(Readiness::Unavailable(Unavailable::NotConfigured))
    } else if !signed_in {
        Some(Readiness::Unavailable(Unavailable::SignedOut))
    } else if !keys_ready {
        // The keys are being read: a search typed now must wait, not be told
        // there is nothing.
        Some(Readiness::Loading {
            loaded: 0,
            total: 0,
        })
    } else if !holds_key {
        Some(Readiness::Unavailable(Unavailable::NoKeys))
    } else {
        None
    }
}

/// What the sign-in loader observes.
#[derive(Clone, Copy, Debug)]
pub struct AtSignIn {
    /// A sealed zone and a publisher are configured.
    pub configured: bool,
    /// An identity is signed in.
    pub signed_in: bool,
    /// Its stored zone keys are read.
    pub keys_ready: bool,
    /// One of them is for a sealed zone.
    pub holds_key: bool,
    /// The session signs with a NIP-07 extension.
    pub extension: bool,
    /// The browser asks to save data.
    pub save_data: bool,
    /// A load has already been asked for in this session.
    pub searched: bool,
}

/// What the sign-in loader does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadStep {
    /// No load can start; show this.
    CannotLoad(Readiness),
    /// Leave the load to the first search.
    WaitForSearch,
    /// Load now.
    Load,
}

/// The step for `now`: [`before_load`], then [`waits_for_first_search`].
pub fn load_step(now: AtSignIn) -> LoadStep {
    if let Some(r) = before_load(now.configured, now.signed_in, now.keys_ready, now.holds_key) {
        LoadStep::CannotLoad(r)
    } else if waits_for_first_search(now.extension, now.save_data, now.searched) {
        LoadStep::WaitForSearch
    } else {
        LoadStep::Load
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_extension_is_not_asked_for_an_index_before_the_first_search() {
        assert!(waits_for_first_search(true, false, false));
        assert!(!waits_for_first_search(true, false, true), "a search asked");
        assert!(
            !waits_for_first_search(false, false, false),
            "a held key signs without asking: ready before the first search"
        );
        assert!(waits_for_first_search(false, true, false), "save data");
    }

    #[test]
    fn the_first_search_says_it_is_preparing_and_what_it_waits_for() {
        let r = Readiness::Loading {
            loaded: 0,
            total: 0,
        };
        let line = r.notice_for(true).unwrap();
        assert!(line.starts_with("Preparing search"), "{line}");
        assert!(line.contains("extension"), "{line}");
        assert_eq!(r.notice_for(false), r.notice());
        let part = Readiness::Loading {
            loaded: 2,
            total: 8,
        };
        assert_eq!(part.notice_for(true), part.notice());
    }

    #[test]
    fn a_failed_load_is_told_apart_from_finding_nothing() {
        let failed = Readiness::Unavailable(Unavailable::Failed("JsValue(Error)".into()));
        let line = failed.failure(true).unwrap();
        assert!(line.starts_with("Encrypted zones could not be searched"));
        assert!(!line.contains("JsValue"), "the cause is for the console");
        for r in [
            Readiness::Idle,
            Readiness::Ready,
            Readiness::Unavailable(Unavailable::NoKeys),
            Readiness::Unavailable(Unavailable::NoIndex),
        ] {
            assert_eq!(r.failure(true), None, "{r:?}");
            assert!(!r.can_retry());
        }
    }

    #[test]
    fn each_failure_says_what_happened_and_whether_to_try_again() {
        let failed = |why| Readiness::Unavailable(Unavailable::Failed(why));
        for (why, extension, words, retry) in [
            (Failure::SignerSilent, true, "did not answer within", true),
            (Failure::Expired, true, "approved within a minute", true),
            (Failure::Expired, false, "clock", true),
            (Failure::Unsigned("no".into()), true, "did not sign", true),
            (Failure::Refused, true, "does not let this account", false),
        ] {
            let r = failed(why);
            let line = r.failure(extension).unwrap();
            assert!(line.contains(words), "{line}");
            assert_eq!(r.can_retry(), retry, "{line}");
        }
        assert!(!failed(Failure::Expired)
            .failure(false)
            .unwrap()
            .contains("approve"));
    }

    #[test]
    fn the_loader_leaves_an_extension_session_to_its_first_search() {
        let key = AtSignIn {
            configured: true,
            signed_in: true,
            keys_ready: true,
            holds_key: true,
            extension: false,
            save_data: false,
            searched: false,
        };
        let extension = AtSignIn {
            extension: true,
            ..key
        };
        assert_eq!(load_step(key), LoadStep::Load);
        assert_eq!(load_step(extension), LoadStep::WaitForSearch);
        let after_search = AtSignIn {
            searched: true,
            ..extension
        };
        assert_eq!(load_step(after_search), LoadStep::Load, "a new zone key");
        let no_key = AtSignIn {
            holds_key: false,
            ..key
        };
        assert!(matches!(load_step(no_key), LoadStep::CannotLoad(_)));
    }

    fn loading(loaded: u32, total: u32) -> ZoneLoad {
        ZoneLoad::Loading { loaded, total }
    }

    #[test]
    fn nothing_started_is_idle() {
        assert_eq!(aggregate([]), Readiness::Idle);
    }

    #[test]
    fn one_ready_zone_beside_zones_without_an_index_is_ready() {
        // The live shape: zone2 has an index; four other sealed zones have none.
        let zones = [
            ZoneLoad::Ready,
            ZoneLoad::NoIndex,
            ZoneLoad::NoIndex,
            ZoneLoad::NoIndex,
            ZoneLoad::NoIndex,
        ];
        assert_eq!(aggregate(&zones), Readiness::Ready);
    }

    #[test]
    fn loading_sums_shards_and_waits_for_every_zone() {
        let zones = [loading(3, 8), ZoneLoad::Ready, loading(1, 2)];
        assert_eq!(
            aggregate(&zones),
            Readiness::Loading {
                loaded: 4,
                total: 10
            }
        );
        // A manifest still being read keeps it loading, total not yet known.
        assert_eq!(
            aggregate(&[ZoneLoad::Pending, ZoneLoad::NoIndex]),
            Readiness::Loading {
                loaded: 0,
                total: 0
            }
        );
    }

    #[test]
    fn the_load_walks_from_pending_through_shards_to_ready() {
        let mut z = ZoneLoad::Pending;
        let mut seen = vec![aggregate([&z])];
        for loaded in 0..=3 {
            z = loading(loaded, 3);
            seen.push(aggregate([&z]));
        }
        z = ZoneLoad::Ready;
        seen.push(aggregate([&z]));
        assert_eq!(
            seen,
            [
                Readiness::Loading {
                    loaded: 0,
                    total: 0
                },
                Readiness::Loading {
                    loaded: 0,
                    total: 3
                },
                Readiness::Loading {
                    loaded: 1,
                    total: 3
                },
                Readiness::Loading {
                    loaded: 2,
                    total: 3
                },
                Readiness::Loading {
                    loaded: 3,
                    total: 3
                },
                Readiness::Ready,
            ]
        );
        assert!(seen[2].is_partial() && seen[2].hides_no_results());
        assert!(!seen[5].is_partial() && !seen[5].hides_no_results());
    }

    #[test]
    fn a_failure_is_reported_whether_or_not_another_zone_loaded() {
        let failed = |why: &str| ZoneLoad::Failed(why.into());
        assert_eq!(
            aggregate(&[failed("HTTP 500"), ZoneLoad::NoIndex]),
            Readiness::Unavailable(Unavailable::Failed("HTTP 500".into()))
        );
        let part = aggregate(&[failed("HTTP 500"), ZoneLoad::Ready]);
        assert_eq!(part, Readiness::Partial("HTTP 500".into()));
        assert!(part.failure(true).unwrap().starts_with("Some encrypted"));
        assert!(part.can_retry());
        assert_eq!(
            aggregate(&[ZoneLoad::NoIndex, ZoneLoad::NoIndex]),
            Readiness::Unavailable(Unavailable::NoIndex)
        );
    }

    #[test]
    fn of_several_failures_one_that_can_be_retried_is_reported() {
        let zones = [
            ZoneLoad::Failed(Failure::Refused),
            ZoneLoad::Failed(Failure::SignerSilent),
            ZoneLoad::Failed("HTTP 500".into()),
        ];
        assert_eq!(
            aggregate(&zones),
            Readiness::Unavailable(Unavailable::Failed(Failure::SignerSilent))
        );
    }

    #[test]
    fn before_a_load_can_start() {
        use Unavailable::*;
        let u = Readiness::Unavailable;
        assert_eq!(before_load(false, true, true, true), Some(u(NotConfigured)));
        assert_eq!(before_load(true, false, false, false), Some(u(SignedOut)));
        assert_eq!(
            before_load(true, true, false, false),
            Some(Readiness::Loading {
                loaded: 0,
                total: 0
            }),
            "keys still being read: wait, do not say there is nothing"
        );
        assert_eq!(before_load(true, true, true, false), Some(u(NoKeys)));
        assert_eq!(before_load(true, true, true, true), None);
    }

    #[test]
    fn only_loading_hides_no_results_and_shows_a_notice() {
        let l0 = Readiness::Loading {
            loaded: 0,
            total: 0,
        };
        let l = Readiness::Loading {
            loaded: 2,
            total: 8,
        };
        assert!(l0.hides_no_results() && l.hides_no_results());
        assert!(l.notice().unwrap().contains("2 of 8"));
        assert!(l0.notice().is_some());
        for r in [
            Readiness::Idle,
            Readiness::Ready,
            Readiness::Unavailable(Unavailable::NoKeys),
        ] {
            assert!(!r.hides_no_results(), "{r:?}");
            assert_eq!(r.notice(), None);
        }
    }
}
