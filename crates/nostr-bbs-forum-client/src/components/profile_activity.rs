//! Activity section of the user card: how long someone has been posting, how
//! much, where they are most active, and which other keys are the same person.
//!
//! Backed by the relay's `GET /api/profile-stats`, which counts only what the
//! viewer could read anyway (see `profile_stats.rs` in the relay worker). The
//! request is NIP-98 signed with a key the page holds, so a member's card
//! includes the zones they belong to. A signing extension is not asked, since
//! nobody pressed for it: the count then covers the public sections, and the
//! block says so. Results are memoised per viewer and pubkey for the session.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use leptos::prelude::*;
use nostr_bbs_core::signer::Signer;
use serde::Deserialize;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::{spawn_local, JsFuture};

use crate::app::base_href;
use crate::auth::use_auth;
use crate::components::copy_key::{CopyKey, KeyGlyph};
use crate::components::user_display::use_display_name_tracked;
use crate::utils::{format_relative_time, relay_url::relay_api_base};

/// One channel in the "most active in" list.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub(crate) struct TopChannel {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    pub count: u32,
}

/// `/api/profile-stats` response.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub(crate) struct ProfileStats {
    #[serde(default)]
    pub superseded_by: Option<String>,
    #[serde(default)]
    pub identities: Vec<String>,
    pub post_count: u32,
    #[serde(default)]
    pub first_post_at: Option<u64>,
    #[serde(default)]
    pub last_post_at: Option<u64>,
    #[serde(default)]
    pub top_channels: Vec<TopChannel>,
    #[serde(default)]
    pub truncated: bool,
    /// `"viewer"` when the zones the viewer can read are counted.
    #[serde(default)]
    pub scope: String,
}

impl ProfileStats {
    /// Whether a member is told that their zones are not counted.
    fn leaves_zones_out(&self, signed_in: bool) -> bool {
        signed_in && self.scope != "viewer"
    }

    /// Keys in the identity other than `shown` (the key the card is about).
    pub fn other_identities(&self, shown: &str) -> Vec<String> {
        self.identities
            .iter()
            .filter(|k| k.as_str() != shown)
            .cloned()
            .collect()
    }
}

thread_local! {
    /// By viewer (`None` for a visitor) and the key the card is about.
    static STATS_MEMO: RefCell<HashMap<(Option<String>, String), ProfileStats>> =
        RefCell::new(HashMap::new());
}

/// The signer to sign with unpressed: one whose key the page holds.
fn unpressed(signer: Option<Rc<dyn Signer>>) -> Option<Rc<dyn Signer>> {
    signer.filter(|s| s.raw_key_bytes().is_some())
}

/// "Jul 2026" from Unix seconds.
fn month_year(ts: u64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ts as f64 * 1000.0));
    let m = MONTHS[(d.get_month() as usize).min(11)];
    format!("{m} {}", d.get_full_year())
}

async fn fetch_stats(pubkey: &str, signer: Option<Rc<dyn Signer>>) -> Option<ProfileStats> {
    let url = format!("{}/api/profile-stats?pubkey={}", relay_api_base(), pubkey);
    let text = match signer {
        Some(s) => crate::auth::nip98::fetch_with_nip98_get_signer(&url, &*s)
            .await
            .ok(),
        None => None,
    };
    let text = match text {
        Some(t) => t,
        // Not signed, or the signed request failed: public scope.
        None => {
            let win = web_sys::window()?;
            let resp: web_sys::Response = JsFuture::from(win.fetch_with_str(&url))
                .await
                .ok()?
                .dyn_into()
                .ok()?;
            if !resp.ok() {
                return None;
            }
            JsFuture::from(resp.text().ok()?).await.ok()?.as_string()?
        }
    };
    serde_json::from_str(&text).ok()
}

/// Activity block for a user card. `compact` trims it for the popover.
#[component]
pub(crate) fn ProfileActivity(pubkey: String, #[prop(optional)] compact: bool) -> impl IntoView {
    // Read here: the task below has no context to find it in.
    let auth = use_auth();
    let viewer = auth.pubkey().get_untracked();
    let signed_in = viewer.is_some();
    let memo = (viewer, pubkey.clone());
    let stats: RwSignal<Option<ProfileStats>> =
        RwSignal::new(STATS_MEMO.with(|m| m.borrow().get(&memo).cloned()));
    let failed = RwSignal::new(false);

    if stats.get_untracked().is_none() {
        let pk = pubkey.clone();
        let signer = unpressed(auth.get_signer());
        spawn_local(async move {
            // The card may be closed before the answer: `try_`.
            match fetch_stats(&pk, signer).await {
                Some(s) => {
                    STATS_MEMO.with(|m| m.borrow_mut().insert(memo, s.clone()));
                    let _ = stats.try_set(Some(s));
                }
                None => {
                    let _ = failed.try_set(true);
                }
            }
        });
    }

    let shown = StoredValue::new(pubkey);
    let max_channels = if compact { 3 } else { 5 };

    move || {
        if failed.get() {
            return None;
        }
        let Some(s) = stats.get() else {
            return Some(
                view! {
                    <div class="mt-3 h-10 rounded-lg bg-gray-900/40 animate-pulse" aria-hidden="true"></div>
                }
                .into_any(),
            );
        };
        let shown_pk = shown.get_value();
        let moved = s.superseded_by.clone();
        let others = s.other_identities(&shown_pk);
        let count_label = if s.truncated {
            format!("{}+ posts", s.post_count)
        } else if s.post_count == 1 {
            "1 post".to_string()
        } else {
            format!("{} posts", s.post_count)
        };
        let since = s.first_post_at.map(month_year);
        let last = s.last_post_at.map(format_relative_time);
        let channels: Vec<TopChannel> = s.top_channels.iter().take(max_channels).cloned().collect();

        Some(
            view! {
                <div class="mt-3 space-y-2 text-xs">
                    {moved.map(|next| {
                        let href = base_href(&format!("/profile/{next}"));
                        let next_name = next.clone();
                        view! {
                            <div class="flex items-center gap-1">
                                <a href=href class="flex-1 block rounded-lg border border-amber-500/40 bg-amber-500/10 \
                                                  px-2.5 py-1.5 text-amber-300 hover:bg-amber-500/20">
                                    "Now posts as " {move || use_display_name_tracked(&next_name)} " →"
                                </a>
                                <KeyGlyph pubkey=next.clone() />
                            </div>
                        }
                    })}
                    <div class="flex flex-wrap gap-x-3 gap-y-1 text-gray-400">
                        {since.map(|m| view! { <span>"Posting since " <span class="text-gray-200">{m}</span></span> })}
                        <span class="text-gray-200">{count_label}</span>
                        {last.map(|l| view! { <span>"Last active " {l}</span> })}
                    </div>
                    {s.leaves_zones_out(signed_in).then(|| view! {
                        <p class="text-gray-500">"Counts posts in public sections only."</p>
                    })}
                    {(!channels.is_empty()).then(|| view! {
                        <div>
                            <div class="text-[10px] uppercase tracking-wide text-gray-500 mb-1">"Most active in"</div>
                            <ul class="space-y-0.5">
                                {channels.into_iter().map(|c| {
                                    let href = base_href(&format!("/chat/{}", c.id));
                                    let label = c.name.clone().unwrap_or_else(|| format!("#{}", &c.id[..8.min(c.id.len())]));
                                    view! {
                                        <li class="flex justify-between gap-2">
                                            <a href=href class="truncate text-amber-400/90 hover:text-amber-300">{label}</a>
                                            <span class="flex-shrink-0 text-gray-500">{c.count}</span>
                                        </li>
                                    }
                                }).collect_view()}
                            </ul>
                        </div>
                    })}
                    {(!others.is_empty()).then(|| view! {
                        <div class="text-gray-400">
                            "Also posted as "
                            {others.into_iter().map(|k| view! {
                                <span class="font-mono text-[11px] text-amber-400/80 mr-1">
                                    <CopyKey full=k />
                                </span>
                            }).collect_view()}
                        </div>
                    })}
                </div>
            }
            .into_any(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr_bbs_core::signer::{PrfSigner, SignerError};
    use nostr_bbs_core::{NostrEvent, UnsignedEvent};

    #[test]
    fn parses_stats_and_lists_other_identities() {
        let new = "b4".repeat(32);
        let old = "cd".repeat(32);
        let json = format!(
            r#"{{"pubkey":"{new}","superseded_by":null,"identities":["{new}","{old}"],
               "post_count":123,"first_post_at":1784460000,"last_post_at":1790000000,
               "top_channels":[{{"id":"abc","name":"Games","zone":null,"count":12,"last_at":1}}],
               "truncated":false,"scope":"viewer"}}"#
        );
        let s: ProfileStats = serde_json::from_str(&json).unwrap();
        assert_eq!(s.post_count, 123);
        assert_eq!(s.top_channels[0].name.as_deref(), Some("Games"));
        assert_eq!(s.other_identities(&new), vec![old.clone()]);
        assert_eq!(s.other_identities(&old), vec![new]);
        assert!(!s.leaves_zones_out(true));
        let public = ProfileStats {
            scope: "public".into(),
            ..s
        };
        assert!(public.leaves_zones_out(true));
        assert!(
            !public.leaves_zones_out(false),
            "a visitor sees what there is"
        );
    }

    /// An extension: it signs, and gives no key.
    struct Extension(PrfSigner);

    #[async_trait::async_trait(?Send)]
    impl Signer for Extension {
        fn public_key(&self) -> &str {
            self.0.public_key()
        }
        async fn sign_event(&self, _: UnsignedEvent) -> Result<NostrEvent, SignerError> {
            unreachable!("not asked")
        }
        async fn nip44_encrypt(&self, _: &str, _: &str) -> Result<String, SignerError> {
            unreachable!("not asked")
        }
        async fn nip44_decrypt(&self, _: &str, _: &str) -> Result<String, SignerError> {
            unreachable!("not asked")
        }
        async fn nip04_encrypt(&self, _: &str, _: &str) -> Result<String, SignerError> {
            unreachable!("not asked")
        }
        async fn nip04_decrypt(&self, _: &str, _: &str) -> Result<String, SignerError> {
            unreachable!("not asked")
        }
    }

    #[test]
    fn only_a_key_the_page_holds_signs_unpressed() {
        let key = || PrfSigner::new(nostr_bbs_core::generate_keypair().unwrap());
        assert!(unpressed(Some(Rc::new(key()))).is_some());
        assert!(unpressed(Some(Rc::new(Extension(key())))).is_none());
        assert!(unpressed(None).is_none());
    }
}
