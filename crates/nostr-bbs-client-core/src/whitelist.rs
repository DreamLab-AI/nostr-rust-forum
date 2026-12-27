//! Paginated relay whitelist reader & membership derivations.
//!
//! Shared between `stores::admin_alerts`, `zone_crypto::auto_grant`, and the
//! admin membership surface.

use serde::{Deserialize, Serialize};

use crate::auth::nip98::{fetch_with_nip98_get_signer, Nip98ClientError};
use nostr_bbs_core::signer::Signer;

/// A whitelisted user returned from the relay API.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WhitelistUser {
    pub pubkey: String,
    #[serde(default)]
    pub cohorts: Vec<String>,
    #[serde(default, alias = "displayName")]
    pub display_name: Option<String>,
    #[serde(default, alias = "addedAt")]
    pub added_at: Option<u64>,
    #[serde(default, alias = "isAdmin")]
    pub is_admin: bool,
    /// Relay-computed trust level, TL0 to TL3 (ADR-2006); 0 from a relay that
    /// predates it in the list (ADR-2014 phase 1).
    #[serde(default, alias = "trustLevel")]
    pub trust_level: u8,
    /// Unix seconds until which the member is suspended, if suspended.
    #[serde(default, alias = "suspendedUntil")]
    pub suspended_until: Option<u64>,
    /// Whether the member is silenced.
    #[serde(default)]
    pub silenced: bool,
    /// Admin-only real name, enriched from auth-worker `/api/admin/registrations`.
    #[serde(default, skip)]
    pub real_name: Option<String>,
    /// Claimed public handle (username), enriched from auth-worker.
    #[serde(default, skip)]
    pub handle: Option<String>,
}

impl WhitelistUser {
    /// The trust badge text, `TL0` to `TL3`.
    pub fn trust_label(&self) -> String {
        format!("TL{}", self.trust_level)
    }

    /// Whether the member is suspended at `now` (Unix seconds).
    pub fn is_suspended_at(&self, now: u64) -> bool {
        self.suspended_until.is_some_and(|until| now < until)
    }
}

/// A username reservation returned from the auth-worker
/// `GET /api/admin/registrations` route.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Registration {
    pub pubkey: String,
    #[serde(default)]
    pub handle: Option<String>,
    #[serde(default)]
    pub real_name: Option<String>,
    #[serde(default)]
    pub created_at: u64,
}

/// Rows requested per page (the relay caps `limit` at 100).
pub const WHITELIST_PAGE_SIZE: u32 = 100;

/// Upper bound on requests per refresh.
const MAX_PAGES: u32 = 500;

#[derive(Deserialize)]
struct WhitelistPage {
    users: Vec<WhitelistUser>,
    #[serde(default)]
    total: Option<u64>,
}

/// Collects the whole relay whitelist, one page at a time.
pub struct WhitelistPager {
    users: Vec<WhitelistUser>,
    seen: std::collections::HashSet<String>,
    offset: u32,
    pages: u32,
    done: bool,
}

impl Default for WhitelistPager {
    fn default() -> Self {
        Self::new()
    }
}

impl WhitelistPager {
    pub fn new() -> Self {
        Self {
            users: Vec::new(),
            seen: std::collections::HashSet::new(),
            offset: 0,
            pages: 0,
            done: false,
        }
    }

    /// Query string for the next request (`?limit=…&offset=…`), or `None`
    /// once the whitelist is fully read.
    pub fn next_query(&self) -> Option<String> {
        if self.done {
            None
        } else {
            Some(format!(
                "?limit={WHITELIST_PAGE_SIZE}&offset={}",
                self.offset
            ))
        }
    }

    /// Absorb one response body.
    pub fn absorb(&mut self, body: &str) -> Result<(), String> {
        let page: WhitelistPage =
            serde_json::from_str(body).map_err(|e| format!("Failed to parse whitelist: {e}"))?;
        let returned = page.users.len() as u32;
        if returned == 0
            && page
                .total
                .is_some_and(|total| total > u64::from(self.offset))
        {
            return Err("The relay returned an incomplete member list.".into());
        }
        for user in page.users {
            if self.seen.insert(user.pubkey.to_ascii_lowercase()) {
                self.users.push(user);
            }
        }
        self.pages += 1;
        self.offset = self.offset.saturating_add(returned);
        let reached_total = page.total.is_some_and(|t| u64::from(self.offset) >= t);
        self.done = returned < WHITELIST_PAGE_SIZE || reached_total || self.pages >= MAX_PAGES;
        Ok(())
    }

    pub fn into_users(self) -> Vec<WhitelistUser> {
        self.users
    }
}

/// Reservations whose pubkey is not on the whitelist, newest first.
pub fn pending_registrations(
    registrations: &[Registration],
    whitelist: &[WhitelistUser],
) -> Vec<Registration> {
    let whitelisted: std::collections::HashSet<String> = whitelist
        .iter()
        .map(|u| u.pubkey.to_ascii_lowercase())
        .collect();
    let mut pending: Vec<Registration> = registrations
        .iter()
        .filter(|r| !whitelisted.contains(&r.pubkey.to_ascii_lowercase()))
        .cloned()
        .collect();
    pending.sort_by_key(|r| std::cmp::Reverse(r.created_at));
    pending
}

/// Cohort delta `(add, remove)` for `/api/whitelist/update-cohorts`.
pub fn cohort_delta(original: &[String], edited: &[String]) -> (Vec<String>, Vec<String>) {
    let mut add: Vec<String> = Vec::new();
    for c in edited {
        if !original.contains(c) && !add.contains(c) {
            add.push(c.clone());
        }
    }
    let mut remove: Vec<String> = Vec::new();
    for c in original {
        if !edited.contains(c) && !remove.contains(c) {
            remove.push(c.clone());
        }
    }
    (add, remove)
}

/// Fetch every row of the relay whitelist via NIP-98 paginated GETs.
pub async fn fetch_whitelist_rows(signer: &dyn Signer) -> Result<Vec<WhitelistUser>, String> {
    let base = format!(
        "{}/api/whitelist/list",
        crate::utils::relay_url::relay_api_base()
    );
    read_pages(
        |query| async move { fetch_with_nip98_get_signer(&query, signer).await },
        &base,
    )
    .await
}

/// The members added last, up to [`WHITELIST_PAGE_SIZE`], in one signed
/// request that is never repeated: a signing extension is asked once.
pub async fn fetch_newest_members(
    signer: &dyn Signer,
) -> Result<Vec<WhitelistUser>, Nip98ClientError> {
    let url = format!(
        "{}/api/whitelist/list?limit={WHITELIST_PAGE_SIZE}&offset=0",
        crate::utils::relay_url::relay_api_base()
    );
    let body = fetch_with_nip98_get_signer(&url, signer).await?;
    let mut pager = WhitelistPager::new();
    pager.absorb(&body).map_err(Nip98ClientError::ServerError)?;
    Ok(pager.into_users())
}

async fn read_pages<F: std::future::Future<Output = Result<String, Nip98ClientError>>>(
    mut fetch: impl FnMut(String) -> F,
    base: &str,
) -> Result<Vec<WhitelistUser>, String> {
    let mut pager = WhitelistPager::new();
    while let Some(query) = pager.next_query() {
        let url = format!("{base}{query}");
        let mut response = fetch(url.clone()).await;
        // Sign again for this page only. Never repeat a refused signature or
        // an authentication/authorisation failure.
        if matches!(
            response,
            Err(Nip98ClientError::HttpStatus(500 | 502..=504) | Nip98ClientError::Fetch(_))
        ) {
            crate::stratum::sleep_ms(400).await;
            response = fetch(url).await;
        }
        let body = response.map_err(|e| {
            format!(
                "Could not load member list (page {}, {e}).",
                pager.pages + 1
            )
        })?;
        pager.absorb(&body)?;
    }
    Ok(pager.into_users())
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::executor::block_on;
    use std::future::ready;

    /// ADR-2014 phase 1: the relay's list carries trust, suspension and
    /// silence; a relay that predates them still parses, as TL0, unsuspended
    /// and not silenced.
    #[test]
    fn whitelist_user_reads_trust_suspension_and_silence() {
        let u: WhitelistUser = serde_json::from_value(serde_json::json!({
            "pubkey": "aa", "trustLevel": 2, "suspendedUntil": 5000, "silenced": true
        }))
        .unwrap();
        assert_eq!(
            (u.trust_level, u.suspended_until, u.silenced),
            (2, Some(5000), true)
        );
        assert_eq!(u.trust_label(), "TL2");
        let old: WhitelistUser =
            serde_json::from_value(serde_json::json!({"pubkey": "aa"})).unwrap();
        assert_eq!(
            (old.trust_level, old.suspended_until, old.silenced),
            (0, None, false)
        );
        assert_eq!(old.trust_label(), "TL0");
        assert!(u.is_suspended_at(4999) && !u.is_suspended_at(5000));
    }

    #[test]
    fn transient_failure_retries_only_the_missing_page() {
        let users: Vec<_> = (0..100)
            .map(|i| serde_json::json!({"pubkey":format!("{i:064x}")}))
            .collect();
        let mut calls = Vec::new();
        let rows = block_on(read_pages(
            |url| {
                calls.push(url);
                ready(match calls.len() {
                    1 => Ok(serde_json::json!({"users":users,"total":101}).to_string()),
                    2 => Err(Nip98ClientError::HttpStatus(500)),
                    3 => Ok(r#"{"users":[{"pubkey":"last"}],"total":101}"#.into()),
                    _ => panic!("unexpected retry"),
                })
            },
            "",
        ))
        .unwrap();
        assert_eq!(rows.len(), 101);
        assert_eq!(
            calls,
            [
                "?limit=100&offset=0",
                "?limit=100&offset=100",
                "?limit=100&offset=100"
            ]
        );
    }

    #[test]
    fn errors_are_bounded_and_never_mean_empty() {
        for (status, expected) in [(401, 1), (403, 1), (503, 2)] {
            let mut calls = 0;
            let err = block_on(read_pages(
                |_| {
                    calls += 1;
                    ready(Err(Nip98ClientError::HttpStatus(status)))
                },
                "",
            ))
            .unwrap_err();
            assert_eq!(calls, expected);
            assert_eq!(
                err,
                format!("Could not load member list (page 1, HTTP {status}).")
            );
        }
        assert!(WhitelistPager::new()
            .absorb(r#"{"users":[],"total":1}"#)
            .is_err());
    }
}
