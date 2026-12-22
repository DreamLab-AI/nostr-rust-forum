//! Open Graph link preview card -- lazy-loaded via IntersectionObserver.
//!
//! The card has one fixed height (`.link-preview-card` in `style.css`) while
//! it loads and once it has loaded, so a preview arriving never moves the
//! posts below it. Outcomes are remembered for the session: a preview already
//! fetched paints at once on the next visit, and a site the preview service
//! refused shows its link straight away, with no placeholder first. A preview
//! that failed, or has nothing to show, keeps the same frame around the site's
//! host name and the link, so failing never changes the height either.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen::prelude::*;

use crate::stores::preferences::use_preferences;

/// Compile-time fallback for the link-preview API base URL.
///
/// The kit ships with **no** baked-in endpoint: operators point the client at
/// their own link-preview worker via `window.__ENV__.VITE_LINK_PREVIEW_API_URL`
/// at runtime (the canonical injection path the deploy uses for every other
/// worker endpoint: relay, pod, search), or via the `VITE_LINK_PREVIEW_API_URL`
/// env var at build time. When neither is set the feature is simply inert —
/// no preview is fetched and the bare link renders unchanged.
const PREVIEW_API_FALLBACK: Option<&str> = option_env!("VITE_LINK_PREVIEW_API_URL");

/// Resolve the link-preview API base URL at runtime.
///
/// Prefers `window.__ENV__.VITE_LINK_PREVIEW_API_URL` (injected by the deploy
/// workflow alongside `VITE_RELAY_URL` etc.) so the endpoint can change per
/// environment without a rebuild. Falls back to the build-time constant.
/// Returns `None` when no endpoint is configured, in which case the preview
/// feature stays inert. A trailing slash is trimmed so the `/preview` path
/// joins cleanly.
fn preview_api() -> Option<String> {
    let base = web_sys::window()
        .and_then(|w| js_sys::Reflect::get(&w, &"__ENV__".into()).ok())
        .filter(|v| !v.is_undefined() && !v.is_null())
        .and_then(|env| js_sys::Reflect::get(&env, &"VITE_LINK_PREVIEW_API_URL".into()).ok())
        .and_then(|v| v.as_string())
        .filter(|s| !s.is_empty())
        .or_else(|| PREVIEW_API_FALLBACK.map(str::to_string))?;
    Some(base.trim_end_matches('/').to_string())
}

/// JSON shape returned by the link-preview worker's `GET /preview` endpoint.
///
/// The worker emits `siteName` (camelCase) per the OpenGraph response contract,
/// so the `site_name` field is aliased to accept either spelling.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
struct OgData {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    image: Option<String>,
    #[serde(default, alias = "siteName")]
    site_name: Option<String>,
    #[serde(default)]
    url: Option<String>,
}

thread_local! {
    /// Previews fetched this session, by URL.
    static LOADED: RefCell<HashMap<String, OgData>> = RefCell::new(HashMap::new());
    /// Sites the preview service refused this session (not on its allow-list).
    static REFUSED_HOSTS: RefCell<HashSet<String>> = RefCell::new(HashSet::new());
}

/// The site of a plain http(s) URL, lowercased.
///
/// `None` for anything but a bare host name: credentials, an explicit port, a
/// backslash or an IP literal. The preview service refuses or reads those
/// differently, so a refusal of such a URL says nothing about its site.
fn host_of(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let host = rest.split(['/', '?', '#']).next()?;
    let plain = !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    plain.then(|| host.to_ascii_lowercase())
}

/// The host a browser opens for an http(s) `url`, lowercased, for display.
///
/// Unlike [`host_of`] this reads every URL, since the failed card must name
/// the site for odd links too: credentials and the port are dropped, a
/// backslash ends the host as it does in a browser, and an IPv6 literal keeps
/// its brackets. `None` when the URL is not http(s) or names no host.
fn shown_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#', '\\']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = match host_port.find(']') {
        Some(end) if host_port.starts_with('[') => &host_port[..=end],
        _ => host_port.split(':').next()?,
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// Whether a 400 answer's `error` text is the allow-list refusal, the only
/// refusal that holds for every link to the same site.
fn is_allow_list_refusal(error: &str) -> bool {
    error.contains("preview allow-list")
}

/// Env var naming the hosts the preview worker may fetch, the same value as
/// the worker's `PREVIEW_ALLOWED_HOSTS` (both projected from the operator
/// config's `[preview].allowed_hosts`).
const ALLOWED_HOSTS_VAR: &str = "PREVIEW_ALLOWED_HOSTS";

/// Whether `host` is on the allow-list `raw` (comma or whitespace separated).
/// The worker's matching rules, exactly: entries are lowercased and lose a
/// leading dot, and an entry matches the host itself or any subdomain of it.
fn allow_list_allows(raw: &str, host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    raw.split([',', ' ', '\t', '\n', '\r'])
        .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|e| !e.is_empty())
        .any(|e| host == e || host.ends_with(&format!(".{e}")))
}

/// Whether a link in an end-to-end encrypted zone may get a card, given the
/// allow-list `allowed` (`None` when the deployment sets none).
///
/// Fetching a card sends the URL to the preview worker, outside the zone
/// (ADR-2016). So only a link the worker would fetch anyway is sent: a plain
/// host name (no credentials, port or IP literal, see [`host_of`]) on the
/// allow-list. No allow-list means no cards: the gate fails closed.
fn encrypted_zone_may_preview(url: &str, allowed: Option<&str>) -> bool {
    match (allowed, host_of(url)) {
        (Some(raw), Some(host)) => allow_list_allows(raw, &host),
        _ => false,
    }
}

/// The link a post's card is fetched for: the first link, or in an end-to-end
/// encrypted zone the first link whose site is on the preview allow-list.
/// Reads the allow-list from `window.__ENV__` only in an encrypted zone.
pub(crate) fn card_link(links: Vec<String>, zone_encrypted: bool) -> Option<String> {
    let links = previewable(links);
    if !zone_encrypted {
        return links.into_iter().next();
    }
    // A deployment may route cards for public sites to its own isolated fetcher.
    // This explicitly opts encrypted threads into sending their link to that service.
    if nostr_bbs_client_core::utils::relay_url::window_env("PREVIEW_PUBLIC_SITES").as_deref()
        == Some("true")
    {
        return links.into_iter().find(|url| host_of(url).is_some());
    }
    let allowed = nostr_bbs_client_core::utils::relay_url::window_env(ALLOWED_HOSTS_VAR);
    card_link_with(links, true, allowed.as_deref())
}

/// Whether posts shown under the zone route segment `category` (the thread
/// page's `:category`) are in an end-to-end encrypted zone. Judged by the
/// zone, not the post: a plaintext post in an encrypted zone (for example one
/// imported before the zone was sealed) is gated too. With encryption on, a
/// route that names no known zone counts as encrypted, so the gate fails closed.
pub(crate) fn category_in_encrypted_zone(category: &str) -> bool {
    let zones = crate::stores::zones::load_zones();
    zone_gate(
        crate::zone_crypto::encryption_enabled(),
        crate::stores::zones::resolve_zone_param(category, &zones).map(|z| z.encrypted),
    )
}

/// Whether messages in channel `channel_id` are in an end-to-end encrypted
/// zone, by the channel's section. As [`category_in_encrypted_zone`], an
/// unknown channel or section counts as encrypted while encryption is on.
pub(crate) fn channel_in_encrypted_zone(channel_id: &str) -> bool {
    if !crate::zone_crypto::encryption_enabled() {
        return false;
    }
    let section = use_context::<crate::stores::channels::ChannelStore>().and_then(|store| {
        store.channels.with_untracked(|cs| {
            cs.iter()
                .find(|c| c.id == channel_id)
                .map(|c| c.section.clone())
        })
    });
    let zones = crate::stores::zones::load_zones();
    let flag = section
        .as_deref()
        .and_then(|s| crate::stores::zones::section_to_zone(s, &zones))
        .and_then(|zid| zones.iter().find(|z| z.id == zid).map(|z| z.encrypted));
    zone_gate(true, flag)
}

/// The zone rule both checks share (unit-tested): nothing is encrypted with
/// the master gate off; otherwise the zone's own flag, and an unknown zone
/// counts as encrypted.
fn zone_gate(encryption_on: bool, zone_encrypted: Option<bool>) -> bool {
    encryption_on && zone_encrypted.unwrap_or(true)
}

/// [`card_link`] with the allow-list passed in (unit-tested).
fn card_link_with(
    links: Vec<String>,
    zone_encrypted: bool,
    allowed: Option<&str>,
) -> Option<String> {
    let mut links = links.into_iter();
    if zone_encrypted {
        links.find(|u| encrypted_zone_may_preview(u, allowed))
    } else {
        links.next()
    }
}

/// `links` without any that carries an attachment's key: a preview hands the
/// whole link to the preview worker, in every zone.
fn previewable(mut links: Vec<String>) -> Vec<String> {
    links.retain(|l| !crate::utils::sealed_attachment::carries_key(l));
    links
}

/// What this session already knows about `url`, if anything.
fn known_outcome(url: &str) -> Option<PreviewState> {
    if let Some(data) = LOADED.with(|m| m.borrow().get(url).cloned()) {
        return Some(PreviewState::Loaded(data));
    }
    let host = host_of(url)?;
    REFUSED_HOSTS
        .with(|h| h.borrow().contains(&host))
        .then_some(PreviewState::Failed)
}

/// Remember a fetched preview for the rest of the session.
fn remember_loaded(url: &str, data: &OgData) {
    LOADED.with(|m| m.borrow_mut().insert(url.to_string(), data.clone()));
}

/// Remember that the preview service refuses this URL's site.
fn remember_refused(url: &str) {
    if let Some(host) = host_of(url) {
        REFUSED_HOSTS.with(|h| h.borrow_mut().insert(host));
    }
}

/// Why a preview fetch failed.
#[derive(Clone, Debug, PartialEq)]
enum FetchError {
    /// The preview service refused the URL (HTTP 400): its site is not on the
    /// allow-list, so every link to that site will be refused too.
    Refused,
    /// Anything else: may work on a later try, so it is not remembered.
    Other,
}

impl OgData {
    /// Nothing to show: no title, description, image or site name.
    fn is_blank(&self) -> bool {
        let blank = |f: &Option<String>| f.as_deref().is_none_or(|v| v.trim().is_empty());
        blank(&self.title)
            && blank(&self.description)
            && blank(&self.image)
            && blank(&self.site_name)
    }
}

/// Internal loading state for the preview fetch.
#[derive(Clone, Debug, PartialEq)]
enum PreviewState {
    Idle,
    Loading,
    Loaded(OgData),
    Failed,
}

/// Display an Open Graph preview card for a URL.
///
/// Lazy-loads: only fetches OG metadata when the card scrolls into view
/// via IntersectionObserver. Shows a skeleton while loading, and on failure
/// the same frame holding the host name and the link.
#[component]
pub(crate) fn LinkPreview(
    /// The URL to fetch a preview for.
    url: String,
) -> impl IntoView {
    // Honour the "Show link previews" preference (#wire-settings). `prefs` is
    // a `Copy` `RwSignal`, so both the observer effect and the render block
    // below read it independently: when off, the card renders nothing AND the
    // observer never attaches, so the preview is never *fetched* either.
    let prefs = use_preferences();

    let state = RwSignal::new(known_outcome(&url).unwrap_or(PreviewState::Idle));
    let container_ref = NodeRef::<leptos::html::Div>::new();
    let url_for_display = url.clone();
    let url_for_fetch = url.clone();
    let url_for_fallback = url.clone();

    // Set up IntersectionObserver to trigger fetch on visibility
    Effect::new(move |_| {
        // Don't attach the observer (and so never fetch) while link previews
        // are disabled. Re-runs and attaches if the pref is flipped on.
        if !prefs.get().show_link_previews {
            return;
        }
        let el = match container_ref.get() {
            Some(el) => el,
            None => return,
        };
        if state.get_untracked() != PreviewState::Idle {
            return;
        }

        let state_sig = state;
        let fetch_url = url_for_fetch.clone();

        let callback = Closure::wrap(Box::new(
            move |entries: js_sys::Array, observer: web_sys::IntersectionObserver| {
                for i in 0..entries.length() {
                    let entry: web_sys::IntersectionObserverEntry = entries.get(i).unchecked_into();
                    if entry.is_intersecting() {
                        observer.disconnect();
                        state_sig.set(PreviewState::Loading);
                        let url_clone = fetch_url.clone();
                        wasm_bindgen_futures::spawn_local(async move {
                            match fetch_og_data(&url_clone).await {
                                // Nothing to show: the frame with the
                                // host and the link, not an empty one.
                                Ok(data) if data.is_blank() => {
                                    state_sig.set(PreviewState::Failed);
                                }
                                Ok(data) => {
                                    remember_loaded(&url_clone, &data);
                                    state_sig.set(PreviewState::Loaded(data));
                                }
                                Err(e) => {
                                    if e == FetchError::Refused {
                                        remember_refused(&url_clone);
                                    }
                                    state_sig.set(PreviewState::Failed);
                                }
                            }
                        });
                        break;
                    }
                }
            },
        )
            as Box<dyn FnMut(js_sys::Array, web_sys::IntersectionObserver)>);

        let opts = web_sys::IntersectionObserverInit::new();
        opts.set_threshold(&JsValue::from_f64(0.1));

        if let Ok(observer) = web_sys::IntersectionObserver::new_with_options(
            callback.as_ref().unchecked_ref(),
            &opts,
        ) {
            let html_el: &web_sys::Element = &el;
            observer.observe(html_el);

            // Previously this leaked `callback` via `.forget()` with no
            // `on_cleanup`. The observer normally self-disconnects after the
            // first intersection, but if the card unmounts (channel switch,
            // message list re-render) *before* it ever intersects, the
            // observer and its closure stayed alive and could still invoke
            // `state_sig.set(..)` against a disposed signal. `on_cleanup`
            // registered here re-runs before this effect's next execution
            // AND on final disposal, so it also guards against stacking a
            // second observer if the effect re-runs (e.g. the preference
            // toggles off then on) while the first one is still pending.
            let guard = send_wrapper::SendWrapper::new((observer, callback));
            on_cleanup(move || {
                let (observer, callback) = guard.take();
                observer.disconnect();
                drop(callback);
            });
        }
    });

    view! {
        <div node_ref=container_ref class="mt-2 max-w-lg">
            {move || {
                // Preference gate (#wire-settings): render nothing when link
                // previews are disabled. The observer effect also bails on the
                // same pref, so disabling also means never fetching.
                if !prefs.get().show_link_previews {
                    return ().into_any();
                }
                match state.get() {
                    PreviewState::Idle | PreviewState::Loading => {
                        // Skeleton: the same fixed-height frame as the loaded card.
                        view! {
                            <div class="link-preview-card animate-pulse">
                                <div class="link-preview-thumb skeleton"></div>
                                <div class="link-preview-body space-y-2">
                                    <div class="skeleton h-3 w-1/3"></div>
                                    <div class="skeleton h-4 w-3/4"></div>
                                    <div class="skeleton h-3 w-full"></div>
                                </div>
                            </div>
                        }.into_any()
                    }
                    PreviewState::Loaded(ref data) => {
                        let title = data.title.clone().unwrap_or_default();
                        let desc = data.description.clone().unwrap_or_default();
                        // Drop og:image unless it is a safe http(s) URL.
                        let image = data.image.clone().filter(|u| is_web_url(u));
                        let site = data.site_name.clone().unwrap_or_default();
                        // Use og:url only if it is a safe http(s) URL; otherwise
                        // fall back to the displayed URL, which is always http(s)
                        // (extract_urls only accepts those schemes).
                        let href = data
                            .url
                            .clone()
                            .filter(|u| is_web_url(u))
                            .unwrap_or_else(|| url_for_display.clone());

                        // Sanitize: strip any HTML tags from title/description
                        let title = strip_tags(&title);
                        let desc = strip_tags(&desc);

                        view! {
                            <a
                                href=href
                                target="_blank"
                                rel="noopener noreferrer"
                                class="link-preview-card no-underline text-inherit"
                            >
                                {image.map(|src| view! {
                                    <div class="link-preview-thumb bg-gray-800">
                                        <img
                                            src=src
                                            alt=""
                                            class="w-full h-full object-cover"
                                            loading="lazy"
                                        />
                                    </div>
                                })}
                                <div class="link-preview-body">
                                    {(!site.is_empty()).then(|| view! {
                                        <p class="text-xs text-gray-500 mb-1 uppercase tracking-wide truncate">
                                            {site}
                                        </p>
                                    })}
                                    {(!title.is_empty()).then(|| view! {
                                        <h4 class="text-sm font-semibold text-white truncate mb-1">
                                            {title}
                                        </h4>
                                    })}
                                    {(!desc.is_empty()).then(|| view! {
                                        <p class="text-xs text-gray-400 line-clamp-2">
                                            {desc}
                                        </p>
                                    })}
                                </div>
                            </a>
                        }.into_any()
                    }
                    PreviewState::Failed => {
                        // The same frame as the loaded card, so a failure
                        // known at first render and one that arrives later
                        // both leave the height alone.
                        let link_href = url_for_fallback.clone();
                        let link_text = url_for_fallback.clone();
                        let host = shown_host(&url_for_fallback);
                        view! {
                            <a
                                href=link_href
                                target="_blank"
                                rel="noopener noreferrer"
                                class="link-preview-card no-underline text-inherit"
                            >
                                <div class="link-preview-body">
                                    {host.map(|host| view! {
                                        <p class="text-xs text-gray-500 mb-1 truncate">
                                            {host}
                                        </p>
                                    })}
                                    <p class="link-preview-link text-sm text-amber-400">
                                        {link_text}
                                    </p>
                                </div>
                            </a>
                        }.into_any()
                    }
                }
            }}
        </div>
    }
}

/// Fetch OG metadata from the link-preview worker's `GET /preview` endpoint.
async fn fetch_og_data(url: &str) -> Result<OgData, FetchError> {
    if crate::utils::sealed_attachment::carries_key(url) {
        return Err(FetchError::Other);
    }
    // No endpoint configured ⇒ feature inert: report a soft failure so the card
    // falls back to the bare link rather than panicking on a missing base URL.
    let api = preview_api().ok_or(FetchError::Other)?;
    let fetch_url = format!("{}/preview?url={}", api, js_sys::encode_uri_component(url));

    let opts = web_sys::RequestInit::new();
    opts.set_method("GET");

    let request = web_sys::Request::new_with_str_and_init(&fetch_url, &opts)
        .map_err(|_| FetchError::Other)?;

    let window = web_sys::window().ok_or(FetchError::Other)?;
    let resp_val = wasm_bindgen_futures::JsFuture::from(window.fetch_with_request(&request))
        .await
        .map_err(|_| FetchError::Other)?;

    let resp: web_sys::Response = resp_val.unchecked_into();
    if !resp.ok() {
        if resp.status() != 400 {
            return Err(FetchError::Other);
        }
        // A 400 is also the answer to a malformed URL or a private address;
        // only the allow-list refusal is about the site as a whole.
        let error = match resp.json() {
            Ok(promise) => wasm_bindgen_futures::JsFuture::from(promise)
                .await
                .ok()
                .and_then(|body| js_sys::Reflect::get(&body, &"error".into()).ok())
                .and_then(|v| v.as_string())
                .unwrap_or_default(),
            Err(_) => String::new(),
        };
        return Err(if is_allow_list_refusal(&error) {
            FetchError::Refused
        } else {
            FetchError::Other
        });
    }

    let json_val =
        wasm_bindgen_futures::JsFuture::from(resp.json().map_err(|_| FetchError::Other)?)
            .await
            .map_err(|_| FetchError::Other)?;

    serde_wasm_bindgen::from_value(json_val).map_err(|_| FetchError::Other)
}

/// Strip HTML tags from a string (naive approach, no regex crate needed).
/// Only `http`/`https` URLs are safe to place in an `href` or `src`. og:url and
/// og:image come from the fetched (untrusted) page, so this blocks script-bearing
/// schemes such as `javascript:` and `data:` from reaching the DOM.
fn is_web_url(u: &str) -> bool {
    u.starts_with("http://") || u.starts_with("https://")
}

fn strip_tags(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut in_tag = false;
    for ch in input.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => result.push(ch),
            _ => {}
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── encrypted-zone gate (ADR-2016, 2026-11-30) ─────────────────────────

    const LIST: &str = "bbc.co.uk, youtube.com, youtu.be, .wikipedia.org";

    #[test]
    fn the_allow_list_matches_like_the_worker() {
        assert!(allow_list_allows(LIST, "youtube.com"));
        assert!(allow_list_allows(LIST, "www.youtube.com"));
        assert!(allow_list_allows(LIST, "M.YouTube.com"));
        assert!(allow_list_allows(LIST, "en.wikipedia.org"));
        assert!(allow_list_allows(LIST, "wikipedia.org"));
        assert!(!allow_list_allows(LIST, "notbbc.co.uk"));
        assert!(!allow_list_allows(LIST, "evilyoutube.com"));
        assert!(!allow_list_allows(LIST, "youtube.com.evil.com"));
        assert!(!allow_list_allows("", "youtube.com"));
    }

    #[test]
    fn an_encrypted_zone_previews_only_listed_plain_hosts() {
        let ok = |u: &str| encrypted_zone_may_preview(u, Some(LIST));
        assert!(ok("https://www.youtube.com/shorts/abc"));
        assert!(ok("https://www.bbc.co.uk/news/1"));
        assert!(!ok("https://www.theverge.com/tech/1"));
        // Credentials, ports and IP literals never pass, whatever they name.
        assert!(!ok("https://youtube.com@evil.com/"));
        assert!(!ok("https://evil.com@youtube.com/"));
        assert!(!ok("https://youtube.com:8443/watch"));
        assert!(!ok("https://127.0.0.1/"));
        assert!(!ok("javascript:alert(1)"));
    }

    #[test]
    fn the_zone_decides_and_an_unknown_zone_counts_as_encrypted() {
        assert!(zone_gate(true, Some(true)));
        assert!(!zone_gate(true, Some(false)));
        assert!(zone_gate(true, None));
        assert!(!zone_gate(false, Some(true)));
        assert!(!zone_gate(false, None));
    }

    #[test]
    fn no_allow_list_means_no_cards_in_an_encrypted_zone() {
        assert!(!encrypted_zone_may_preview(
            "https://youtube.com/watch",
            None
        ));
    }

    #[test]
    fn the_card_link_skips_unlisted_sites_only_when_encrypted() {
        let links = vec![
            "https://www.theverge.com/a".to_string(),
            "https://youtu.be/xyz".to_string(),
        ];
        // Unencrypted: the first link, listed or not (the worker refuses it).
        assert_eq!(
            card_link_with(links.clone(), false, Some(LIST)).as_deref(),
            Some("https://www.theverge.com/a")
        );
        // Encrypted: the first listed link; nothing without an allow-list.
        assert_eq!(
            card_link_with(links.clone(), true, Some(LIST)).as_deref(),
            Some("https://youtu.be/xyz")
        );
        assert_eq!(card_link_with(links, true, None), None);
    }

    #[test]
    fn a_link_with_an_attachment_key_never_gets_a_card() {
        let link = crate::utils::sealed_attachment::test_link("a.epub");
        let links = vec![link, "https://www.theverge.com/a".to_string()];
        assert_eq!(previewable(links), vec!["https://www.theverge.com/a"]);
    }

    #[test]
    fn host_of_reads_the_site() {
        assert_eq!(
            host_of("https://Example.org/a?b#c").as_deref(),
            Some("example.org")
        );
        // Not a bare host name: no site is named, so no site can be blamed.
        for odd in [
            "http://u:p@example.org/x",
            "https://example.org:8443/x",
            "https://a.example\\@example.org/",
            "https://[::1]/",
        ] {
            assert_eq!(host_of(odd), None, "{odd}");
        }
        assert_eq!(
            host_of("https://example.org").as_deref(),
            Some("example.org")
        );
        assert_eq!(host_of("ftp://example.org/"), None);
        assert_eq!(host_of("https:///path"), None);
    }

    #[test]
    fn shown_host_names_where_the_link_goes() {
        for (url, host) in [
            ("https://Example.org/a?b#c", "example.org"),
            ("https://example.org", "example.org"),
            ("http://u:p@example.org/x", "example.org"),
            ("https://example.org:8443/x", "example.org"),
            // A browser reads the backslash as a slash: this opens a.example.
            ("https://a.example\\@example.org/", "a.example"),
            ("https://[::1]:8080/x", "[::1]"),
            ("https://[::1]/", "[::1]"),
            ("https://example.org?q=a@b", "example.org"),
        ] {
            assert_eq!(shown_host(url).as_deref(), Some(host), "{url}");
        }
        for none in ["ftp://example.org/", "https:///path", "example.org", ""] {
            assert_eq!(shown_host(none), None, "{none}");
        }
    }

    #[test]
    fn shown_host_agrees_with_the_remembered_site() {
        for url in [
            "https://Example.org/a?b#c",
            "http://sub.example.org",
            "https://a-b.example.org/x#y",
        ] {
            assert!(host_of(url).is_some(), "{url}");
            assert_eq!(shown_host(url), host_of(url), "{url}");
        }
    }

    #[test]
    fn the_failed_frame_is_the_fixed_height_card() {
        let style = include_str!("../../style.css");
        let rule = |selector: &str| {
            let open = format!("\n{selector} {{");
            let start = style
                .find(&open)
                .unwrap_or_else(|| panic!("style.css has no `{selector}` rule"))
                + open.len();
            let len = style[start..]
                .find('}')
                .unwrap_or_else(|| panic!("`{selector}` rule is not closed"));
            &style[start..start + len]
        };
        assert!(rule(".link-preview-card").contains("height: 112px;"));
        // The link is clamped, so a long URL cannot push past the frame.
        let link = rule(".link-preview-link");
        assert!(link.contains("-webkit-line-clamp: 2;"), "{link}");
        assert!(link.contains("overflow: hidden;"), "{link}");
    }

    #[test]
    fn only_the_allow_list_refusal_is_about_the_site() {
        assert!(is_allow_list_refusal(
            "URL not allowed (this site is not on the forum's preview allow-list)"
        ));
        assert!(!is_allow_list_refusal(
            "URL not allowed (private or internal address)"
        ));
        assert!(!is_allow_list_refusal("Invalid URL"));
        assert!(!is_allow_list_refusal(""));
    }

    #[test]
    fn a_refusal_of_an_odd_url_does_not_blame_its_site() {
        remember_refused("https://me@odd.test/x");
        remember_refused("https://odd.test:8443/x");
        assert_eq!(known_outcome("https://odd.test/a"), None);
    }

    #[test]
    fn a_preview_with_nothing_to_show_is_blank() {
        assert!(OgData::default().is_blank());
        assert!(OgData {
            url: Some("https://x.test/".into()),
            title: Some("  ".into()),
            ..OgData::default()
        }
        .is_blank());
        assert!(!OgData {
            site_name: Some("X".into()),
            ..OgData::default()
        }
        .is_blank());
    }

    #[test]
    fn a_loaded_preview_is_known_for_that_url_only() {
        let data = OgData {
            title: Some("T".into()),
            ..OgData::default()
        };
        assert_eq!(known_outcome("https://loaded.test/a"), None);
        remember_loaded("https://loaded.test/a", &data);
        assert_eq!(
            known_outcome("https://loaded.test/a"),
            Some(PreviewState::Loaded(data))
        );
        assert_eq!(known_outcome("https://loaded.test/b"), None);
    }

    #[test]
    fn a_refused_site_fails_every_link_to_it_at_once() {
        assert_eq!(known_outcome("https://refused.test/a"), None);
        remember_refused("https://refused.test/a");
        assert_eq!(
            known_outcome("https://REFUSED.test/other"),
            Some(PreviewState::Failed)
        );
        assert_eq!(known_outcome("https://allowed.test/a"), None);
    }
}
