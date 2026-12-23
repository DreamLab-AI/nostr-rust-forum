//! What logging out may remove from the device.
//!
//! A stored key is removed only when the relay has just served this account a
//! grant that yields the same key ([`Served`], collected at log-out time and
//! never from what an earlier sign-in noted). Anything else stays, bound to
//! its owner (see [`super::key_owner`]), because it may be the only copy.
//!
//! This module only decides. A sign-out nobody asked for (an expired or
//! cleared session) has no signer left to confirm anything with, so it plans
//! with nothing served and removes nothing.

use super::key_owner::{Owner, RefusedKey};
use super::ZoneKey;
use crate::stores::indexed_db::StoredZoneKey;

/// A key a grant (or ticket) yielded when opened during this log-out, after
/// every check a new grant gets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Served {
    /// The gift wrap it came in.
    pub wrap_id: String,
    /// The key.
    pub key: ZoneKey,
    /// Whether the wrap was opened with the account's inbox key. It is then
    /// only as recoverable as that key.
    pub via_inbox: bool,
}

/// The account's inbox key on this device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum InboxCopy {
    /// None is stored.
    #[default]
    Absent,
    /// The relay has just served a backup that opens to the same key.
    Confirmed,
    /// Stored, and not confirmed.
    Unconfirmed,
}

/// What to remove and what stays.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Plan {
    /// Rows to remove. Each is compared with storage again when removed.
    pub rows: Vec<StoredZoneKey>,
    /// Refused or displaced keys to remove.
    pub refused: Vec<RefusedKey>,
    /// Whether the inbox key goes.
    pub inbox: bool,
    /// Wraps to take off the list of those dealt with. That list is shared by
    /// every account here, and a grant left on it would be skipped at the next
    /// sign-in, so the key would not come back.
    pub unmark: Vec<String>,
    /// Keys that stay because no grant was found, the inbox key included.
    pub only_copy: usize,
    /// Keys that stay because they were made here and are not delivered yet.
    pub undelivered: usize,
}

impl Plan {
    /// Keys that stay on the device.
    pub fn kept(&self) -> usize {
        self.only_copy + self.undelivered
    }
}

fn yields(served: &Served, key: &ZoneKey) -> bool {
    served.key.zone == key.zone
        && served.key.epoch == key.epoch
        && served.key.group == key.group
        && served.key.secret.eq_ignore_ascii_case(&key.secret)
        && served.key.pubkey.eq_ignore_ascii_case(&key.pubkey)
}

/// Decide for `owner`. Rows of other accounts and rows without an owner are
/// neither removed nor counted.
pub fn plan(
    owner: &Owner,
    rows: &[StoredZoneKey],
    refused: &[RefusedKey],
    inbox: InboxCopy,
    served: &[Served],
) -> Plan {
    let mut plan = Plan::default();
    let usable: Vec<&Served> = served
        .iter()
        .filter(|s| !s.via_inbox || inbox == InboxCopy::Confirmed)
        .collect();
    let may_go = |key: &ZoneKey, plan: &mut Plan| {
        if key.pending_delivery {
            plan.undelivered += 1;
            return false;
        }
        let ids: Vec<&String> = usable
            .iter()
            .filter(|s| yields(s, key))
            .map(|s| &s.wrap_id)
            .collect();
        if ids.is_empty() {
            plan.only_copy += 1;
            return false;
        }
        for id in ids {
            if !plan.unmark.contains(id) {
                plan.unmark.push(id.clone());
            }
        }
        true
    };
    for row in rows
        .iter()
        .filter(|r| r.owner.as_deref() == Some(owner.as_str()))
    {
        if may_go(&row.to_zone_key(), &mut plan) {
            plan.rows.push(row.clone());
        }
    }
    for entry in refused {
        if may_go(&entry.key, &mut plan) {
            plan.refused.push(entry.clone());
        }
    }
    match inbox {
        InboxCopy::Absent => {}
        InboxCopy::Confirmed => plan.inbox = true,
        InboxCopy::Unconfirmed => plan.only_copy += 1,
    }
    plan
}

/// Whether the stored row still holds the key that was confirmed.
pub fn same_key(now: &StoredZoneKey, confirmed: &StoredZoneKey) -> bool {
    now.owner == confirmed.owner
        && now.secret == confirmed.secret
        && now.pubkey == confirmed.pubkey
        && !now.pending_delivery
}

/// Whether the `zone_kv` record `id` goes when `plan` is carried out: what
/// `owner`'s next sign-in must work out afresh once a key is gone. Records of
/// other accounts, the refused list (edited key by key) and the member's
/// choices are not among them.
pub fn goes_with_keys(id: &str, owner: &Owner, plan: &Plan) -> bool {
    let removed = plan.inbox || !plan.rows.is_empty() || !plan.refused.is_empty();
    removed
        && ((plan.inbox && id == super::inbox_key::local_id(owner.as_str()))
            || hides_grants(id, owner))
}

/// Whether the `zone_kv` record `id` notes how far `owner`'s grants have been
/// read, so that a sign-in finding it may not look at an old grant again.
pub fn hides_grants(id: &str, owner: &Owner) -> bool {
    id == super::key_owner::inbox_granted_id(owner)
        || id == super::key_owner::ownerless_checked_id(owner)
        || id.starts_with(&format!("grant_backfill_complete:v1:{owner}:"))
}

/// Which wraps to ask the relay for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ask {
    /// No key is stored: nothing to confirm.
    Nothing,
    /// These wraps, by id: every key has its grant recorded.
    ByIds(Vec<String>),
    /// Every wrap addressed to the account: some key has no grant recorded.
    All,
}

/// What confirming `owner`'s keys needs. Undelivered keys stay whatever the
/// relay says, so they are not asked about.
pub fn ask(owner: &Owner, rows: &[StoredZoneKey], refused: &[RefusedKey]) -> Ask {
    let grants = rows
        .iter()
        .filter(|r| r.owner.as_deref() == Some(owner.as_str()) && !r.pending_delivery)
        .map(|r| r.grant_id.clone())
        .chain(
            refused
                .iter()
                .filter(|r| !r.key.pending_delivery)
                .map(|r| r.grant_id.clone()),
        );
    let Some(mut ids) = grants.collect::<Option<Vec<String>>>() else {
        return Ask::All;
    };
    ids.sort();
    ids.dedup();
    if ids.is_empty() {
        Ask::Nothing
    } else {
        Ask::ByIds(ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner(c: char) -> Owner {
        Owner::parse(&c.to_string().repeat(64)).unwrap()
    }

    fn key(zone: &str, epoch: u32, secret: char) -> ZoneKey {
        ZoneKey {
            zone: zone.into(),
            epoch,
            secret: secret.to_string().repeat(64),
            pubkey: secret.to_string().repeat(64),
            granted_by: "f".repeat(64),
            received_at: 1,
            group: None,
            pending_delivery: false,
        }
    }

    fn row(o: &Owner, k: &ZoneKey, grant: Option<&str>) -> StoredZoneKey {
        StoredZoneKey {
            grant_id: grant.map(str::to_string),
            ..StoredZoneKey::owned(o, k)
        }
    }

    fn served(id: &str, k: &ZoneKey) -> Served {
        Served {
            wrap_id: id.into(),
            key: k.clone(),
            via_inbox: false,
        }
    }

    #[test]
    fn a_key_goes_only_when_the_same_key_was_served_now() {
        let (a, k) = (owner('a'), key("z", 1, '1'));
        let rows = [row(&a, &k, Some("g1"))];
        // A recorded grant id is no proof by itself.
        let none = plan(&a, &rows, &[], InboxCopy::Absent, &[]);
        assert!(none.rows.is_empty() && none.unmark.is_empty());
        assert_eq!(none.kept(), 1);
        let yes = plan(&a, &rows, &[], InboxCopy::Absent, &[served("g2", &k)]);
        assert_eq!(yes.rows, rows);
        assert_eq!(yes.unmark, ["g2"]);
        assert_eq!(yes.kept(), 0);
    }

    #[test]
    fn a_grant_for_another_key_confirms_nothing() {
        let (a, k) = (owner('a'), key("z", 1, '1'));
        let group = ZoneKey {
            group: Some("9".repeat(64)),
            ..k.clone()
        };
        for other in [key("z", 1, '2'), key("z", 2, '1'), key("y", 1, '1'), group] {
            let p = plan(
                &a,
                &[row(&a, &k, Some("g"))],
                &[],
                InboxCopy::Absent,
                &[served("g", &other)],
            );
            assert!(p.rows.is_empty(), "{other:?}");
            assert_eq!(p.only_copy, 1);
        }
    }

    #[test]
    fn an_undelivered_key_stays_even_if_served() {
        let a = owner('a');
        let k = ZoneKey {
            pending_delivery: true,
            ..key("z", 1, '1')
        };
        let p = plan(
            &a,
            &[row(&a, &k, None)],
            &[],
            InboxCopy::Absent,
            &[served("g", &k)],
        );
        assert!(p.rows.is_empty() && p.unmark.is_empty());
        assert_eq!((p.undelivered, p.only_copy, p.kept()), (1, 0, 1));
    }

    #[test]
    fn other_accounts_and_ownerless_rows_are_left_alone() {
        let (a, b, k) = (owner('a'), owner('b'), key("z", 1, '1'));
        let ownerless = StoredZoneKey {
            owner: None,
            ..row(&a, &k, None)
        };
        let p = plan(
            &a,
            &[row(&b, &k, None), ownerless],
            &[],
            InboxCopy::Absent,
            &[served("g", &k)],
        );
        assert_eq!(p, Plan::default());
    }

    #[test]
    fn refused_and_displaced_keys_follow_the_same_rule() {
        let a = owner('a');
        let entry = |k: ZoneKey| RefusedKey {
            key: k,
            displaced: true,
            grant_id: None,
        };
        let (x, y) = (entry(key("z", 1, '1')), entry(key("z", 1, '2')));
        let p = plan(
            &a,
            &[],
            &[x.clone(), y],
            InboxCopy::Absent,
            &[served("g", &x.key)],
        );
        assert_eq!(p.refused, [x]);
        assert_eq!(p.only_copy, 1);
    }

    #[test]
    fn a_grant_to_the_inbox_key_counts_only_with_that_key_confirmed() {
        let (a, k) = (owner('a'), key("z", 1, '1'));
        let rows = [row(&a, &k, Some("g"))];
        let s = [Served {
            via_inbox: true,
            ..served("g", &k)
        }];
        let lost = plan(&a, &rows, &[], InboxCopy::Unconfirmed, &s);
        assert!(lost.rows.is_empty() && !lost.inbox);
        assert_eq!(lost.only_copy, 2);
        let kept = plan(&a, &rows, &[], InboxCopy::Confirmed, &s);
        assert!(kept.inbox);
        assert_eq!(kept.rows.len(), 1);
        assert_eq!(kept.kept(), 0);
    }

    #[test]
    fn a_row_that_changed_since_it_was_confirmed_is_not_removed() {
        let (a, b) = (owner('a'), owner('b'));
        let k = key("z", 1, '1');
        let was = row(&a, &k, Some("g"));
        assert!(same_key(&was, &was));
        assert!(!same_key(&row(&a, &key("z", 1, '2'), Some("g")), &was));
        assert!(!same_key(&row(&b, &k, Some("g")), &was));
        let undelivered = ZoneKey {
            pending_delivery: true,
            ..k
        };
        assert!(!same_key(&row(&a, &undelivered, None), &was));
    }

    /// A key stored with a wrong secret or pubkey is not what the relay has.
    #[test]
    fn a_grant_confirms_only_the_same_secret_and_pubkey() {
        let (a, k) = (owner('a'), key("z", 1, '1'));
        for other in [
            ZoneKey {
                secret: "2".repeat(64),
                ..k.clone()
            },
            ZoneKey {
                pubkey: "2".repeat(64),
                ..k.clone()
            },
        ] {
            let p = plan(
                &a,
                &[row(&a, &k, Some("g"))],
                &[],
                InboxCopy::Absent,
                &[served("g", &other)],
            );
            assert!(p.rows.is_empty() && p.unmark.is_empty());
            assert_eq!(p.only_copy, 1);
        }
    }

    #[test]
    fn the_marks_that_would_hide_a_grant_go_with_the_key() {
        use crate::zone_crypto::{grant_paging::GrantScope, inbox_key, key_owner};
        let (a, b, k) = (owner('a'), owner('b'), key("z", 1, '1'));
        let p = plan(
            &a,
            &[row(&a, &k, None)],
            &[],
            InboxCopy::Unconfirmed,
            &[served("g", &k)],
        );
        let mark = |o: &Owner| GrantScope::Identity.marker_id(o.as_str(), o.as_str());
        assert!(goes_with_keys(&mark(&a), &a, &p));
        assert!(goes_with_keys(&key_owner::ownerless_checked_id(&a), &a, &p));
        assert!(goes_with_keys(&key_owner::inbox_granted_id(&a), &a, &p));
        for stays in [
            mark(&b),
            inbox_key::local_id(a.as_str()),
            key_owner::refused_keys_id(&a),
            "processed_wraps:x".to_string(),
            format!("dm_accepted:v1:{a}"),
            key_owner::look_again_id(&a),
        ] {
            assert!(!goes_with_keys(&stays, &a, &p), "{stays}");
        }
        assert!(!goes_with_keys(&mark(&a), &a, &Plan::default()));
        let inbox = plan(&a, &[], &[], InboxCopy::Confirmed, &[]);
        assert!(goes_with_keys(&inbox_key::local_id(a.as_str()), &a, &inbox));
    }

    #[test]
    fn the_relay_is_asked_by_id_only_when_every_key_has_one() {
        let (a, b) = (owner('a'), owner('b'));
        let (k1, k2) = (key("z", 1, '1'), key("z", 2, '2'));
        assert_eq!(ask(&a, &[row(&b, &k1, None)], &[]), Ask::Nothing);
        let with = [row(&a, &k1, Some("g")), row(&a, &k2, Some("g"))];
        assert_eq!(ask(&a, &with, &[]), Ask::ByIds(vec!["g".into()]));
        let refused = RefusedKey {
            key: key("z", 1, '3'),
            displaced: false,
            grant_id: None,
        };
        assert_eq!(ask(&a, &with, &[refused]), Ask::All);
        let undelivered = ZoneKey {
            pending_delivery: true,
            ..k1
        };
        assert_eq!(ask(&a, &[row(&a, &undelivered, None)], &[]), Ask::Nothing);
    }
}
