//! Fetch the emoji catalogue once per session and share it between pickers.
//!
//! Every reaction bar on a page carries a picker, so the state is one
//! process-wide signal rather than per-component: the first picker to need
//! the catalogue starts the fetch, every other picker sees `Loading` and then
//! the same parsed [`EmojiCatalogue`]. The signal is an `ArcRwSignal` held in
//! a thread-local, not an arena `RwSignal`, so it outlives whichever component
//! happened to create it.
//!
//! A failed fetch (offline, a deploy without the asset, an HTML 404 page where
//! JSON was expected) leaves the state `Failed`; [`ensure_loaded`] from a
//! retry control starts a fresh attempt. The quick, recent and custom tiers do
//! not depend on this state, so they keep working throughout.

use std::sync::Arc;

use leptos::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;

use super::{parse_catalogue, EmojiCatalogue, CATALOGUE_PATH};

/// Where the shared catalogue is in its lifecycle.
#[derive(Debug, Clone)]
pub enum CatalogueState {
    /// Nobody has asked for it yet.
    Idle,
    /// A fetch is in flight.
    Loading,
    /// Parsed and cached for the session.
    Ready(Arc<EmojiCatalogue>),
    /// The last attempt failed; the message is for the console, not members.
    Failed(String),
}

thread_local! {
    static STATE: ArcRwSignal<CatalogueState> = ArcRwSignal::new(CatalogueState::Idle);
}

/// The shared catalogue state. Reading it inside a reactive closure tracks it.
pub fn catalogue_state() -> ArcRwSignal<CatalogueState> {
    STATE.with(Clone::clone)
}

/// Start fetching the catalogue unless it is already loading or loaded.
/// Safe to call on every keystroke: only `Idle` and `Failed` start a fetch.
pub fn ensure_loaded() {
    let state = catalogue_state();
    let retry = match state.get_untracked() {
        CatalogueState::Idle => false,
        CatalogueState::Failed(_) => true,
        CatalogueState::Loading | CatalogueState::Ready(_) => return,
    };
    state.set(CatalogueState::Loading);
    wasm_bindgen_futures::spawn_local(async move {
        let next = match fetch_catalogue(retry).await {
            Ok(cat) => CatalogueState::Ready(Arc::new(cat)),
            Err(e) => {
                web_sys::console::warn_1(&format!("[emoji] catalogue load failed: {e}").into());
                CatalogueState::Failed(e)
            }
        };
        state.set(next);
    });
}

/// Fetch and parse the catalogue. A retry revalidates with the server
/// (`cache: no-cache`): the failure being retried may itself be sitting in
/// the HTTP cache under the same URL (an HTML 404 page, say), and a plain
/// retry would be handed that same response again.
async fn fetch_catalogue(revalidate: bool) -> Result<EmojiCatalogue, String> {
    // Base-relative: the forum is served under a sub-path (FORUM_BASE) and
    // the page has no <base href>, so a document-relative URL would resolve
    // against a deep route and 404.
    let url = crate::base_href(CATALOGUE_PATH);
    let win = web_sys::window().ok_or("no window")?;
    let init = web_sys::RequestInit::new();
    if revalidate {
        init.set_cache(web_sys::RequestCache::NoCache);
    }
    let resp = JsFuture::from(win.fetch_with_str_and_init(&url, &init))
        .await
        .map_err(|e| format!("fetch {url}: {e:?}"))?;
    let resp: web_sys::Response = resp.dyn_into().map_err(|_| "not a Response".to_string())?;
    if !resp.ok() {
        return Err(format!("fetch {url}: HTTP {}", resp.status()));
    }
    let text = JsFuture::from(resp.text().map_err(|e| format!("{e:?}"))?)
        .await
        .map_err(|e| format!("{e:?}"))?
        .as_string()
        .ok_or("body is not text")?;
    parse_catalogue(&text).map_err(|e| e.to_string())
}
