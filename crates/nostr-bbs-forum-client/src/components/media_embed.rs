//! Inline media embeds for images, direct video files, EPUB books and YouTube
//! videos.
//!
//! Zone attachments (video, EPUB) live on the pod behind NIP-98, so neither an
//! `<video src>` nor an `<a href>` can reach them directly: a video is played
//! through a short-lived ticket link ([`RestrictedVideo`]) and a book is
//! downloaded through a signed fetch into a blob ([`EpubCard`]). Neither ever
//! navigates to the pod URL.
//!
//! An encrypted attachment (ADR-2052) uses the same three embeds: its link is
//! read into a [`SealedLink`], the stored object is fetched whole and opened on
//! this device, and only the object's own URL is ever requested.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use leptos::prelude::*;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;

use crate::stores::preferences::use_preferences;
use crate::utils::attachment::{
    epub_title, format_size, url_file_name, video_life_for, video_title, VideoLife,
    CLEAR_ATTACHMENT_NOTE,
};
use crate::utils::pod_client::POD_API;
use crate::utils::restricted_media::{
    cache_blob, cached_blob, delete_restricted_object, fetch_restricted_attachment,
    fetch_restricted_blob, fetch_sealed_attachment, head_restricted_size, is_restricted_media_url,
    is_restricted_media_url_for, mint_video_ticket, save_blob_as, RestrictedFetchError,
    TicketError,
};
use crate::utils::sealed_attachment::{carries_key, SealedLink};

/// How many zone-restricted images in one post load on sight; later ones wait
/// for a tap, so a single post cannot make every viewer sign many requests.
pub(crate) const RESTRICTED_AUTOLOAD_PER_POST: usize = 4;

/// Detected media type from a URL.
#[derive(Clone, Debug, PartialEq)]
enum MediaType {
    Image,
    /// A directly-hosted video file (mp4/webm/ogg/mov) -- rendered with a
    /// native `<video controls>` player.
    Video,
    /// An EPUB book, shown as a card with a Download button.
    Epub,
    YouTube(String), // video ID
    /// A link with an attachment's key that is not whole. Never shown as text
    /// or requested.
    BrokenSealed,
    Unknown,
}

/// Detect what kind of media a URL points to.
fn detect_media(url: &str) -> MediaType {
    detect_media_on(url, POD_API)
}

/// [`detect_media`] with encrypted attachments looked for on `pod_base`.
fn detect_media_on(url: &str, pod_base: &str) -> MediaType {
    if carries_key(url) {
        return match SealedLink::parse(url, pod_base) {
            Some(link) => match link.kind() {
                Some(kind) if kind.is_video() => MediaType::Video,
                Some(_) => MediaType::Epub,
                None => MediaType::Image,
            },
            None => MediaType::BrokenSealed,
        };
    }
    let lower = url.to_lowercase();
    // Strip any query string once for extension checks.
    let path = lower.split('?').next().unwrap_or(&lower);

    // Image extensions
    let image_exts = [".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg"];
    for ext in &image_exts {
        if path.ends_with(ext) {
            return MediaType::Image;
        }
    }

    // Direct video file extensions (HTML5 <video>-playable containers).
    let video_exts = [".mp4", ".webm", ".ogg", ".ogv", ".mov", ".m4v"];
    for ext in &video_exts {
        if path.ends_with(ext) {
            return MediaType::Video;
        }
    }

    if path.ends_with(".epub") {
        return MediaType::Epub;
    }

    // YouTube: youtube.com/watch?v=ID or youtu.be/ID
    if lower.contains("youtube.com/watch") {
        // Search and slice the SAME string. `lower` and `url` can differ in
        // byte length (non-ASCII case folding), so a position found in `lower`
        // must never index `url` — that could split a char boundary and panic.
        // Search `url` directly ("v=" is already lowercase) so the extracted,
        // case-sensitive video ID is preserved.
        if let Some(pos) = url.find("v=") {
            let after_v = &url[pos + 2..];
            let video_id: String = after_v
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            if !video_id.is_empty() {
                return MediaType::YouTube(video_id);
            }
        }
    } else if lower.contains("youtu.be/") {
        if let Some(pos) = url.find("youtu.be/") {
            let after = &url[pos + 9..];
            let video_id: String = after
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            if !video_id.is_empty() {
                return MediaType::YouTube(video_id);
            }
        }
    }

    MediaType::Unknown
}

/// Whether a URL is something [`MediaEmbed`] renders (image, video file, EPUB
/// or YouTube). Both post classifiers use this one function: the text of a post
/// hides every URL classified as media, so a URL counted as media here but not
/// rendered would vanish from the post.
pub(crate) fn is_embed_url(url: &str) -> bool {
    !matches!(detect_media(url), MediaType::Unknown)
}

/// Load progress of a plain `<img>` embed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ImageLoad {
    /// Requested, nothing to show yet.
    Pending,
    /// Decoded and on screen.
    Shown,
    /// The browser could not load it.
    Failed,
}

impl ImageLoad {
    /// Classes of the link that wraps the `<img>`.
    ///
    /// The link is laid out (never `display: none`) until the image has either
    /// loaded or failed. A browser does not fetch an image it has decided is
    /// off screen, and everything inside a `display: none` box is off screen,
    /// so hiding the link while it waits would leave `load` unfired and the
    /// skeleton up for ever. A pending image is made invisible with opacity,
    /// which does not affect loading.
    fn link_class(self) -> &'static str {
        match self {
            // No `group` while pending: the open-full icon belongs to a shown
            // picture, not to the placeholder.
            Self::Pending => "post-media-link post-media-pending",
            Self::Shown => "post-media-link group",
            Self::Failed => "post-media-link post-media-gone",
        }
    }
}

/// Embed images, video files and YouTube videos inline in messages.
///
/// Images and video files sit in one fixed-height box (`.post-media-box` in
/// `style.css`) in every state, so nothing below the embed moves when the
/// media arrives or fails. The picture is fitted inside the box, never
/// cropped, and a click opens the original in a new tab. YouTube keeps a 16:9
/// frame, whose height follows a width that is known at first paint.
#[component]
pub(crate) fn MediaEmbed(
    /// The media URL to embed.
    url: String,
    /// Position of this embed among the post's media (0-based). Zone-restricted
    /// images past [`RESTRICTED_AUTOLOAD_PER_POST`] are tap-to-load.
    #[prop(optional)]
    position: usize,
    /// Whether the post is in an end-to-end encrypted zone, where a file that
    /// was stored unencrypted is marked as such.
    #[prop(optional)]
    encrypted_zone: bool,
) -> impl IntoView {
    let media_type = detect_media(&url);
    let sealed = SealedLink::parse(&url, POD_API);
    let marked_clear = encrypted_zone && sealed.is_none() && is_restricted_media_url(&url);

    // Honour the "Show link previews" preference (#wire-settings): when off,
    // inline media derived from a posted link is gated out of the render (and
    // so never loaded), matching link-preview suppression. `prefs` is a `Copy`
    // `RwSignal`, read inside the reactive block so toggling re-renders.
    let prefs = use_preferences();

    move || {
        if !prefs.get().show_link_previews {
            return ().into_any();
        }
        let embed = match media_type.clone() {
            MediaType::BrokenSealed => view! {
                <p class="text-xs text-gray-500">"This attachment's link is incomplete."</p>
            }
            .into_any(),
            MediaType::Image if sealed.is_some() || is_restricted_media_url(&url) => view! {
                <RestrictedImage
                    url=url.clone()
                    sealed=sealed.clone()
                    auto_load=position < RESTRICTED_AUTOLOAD_PER_POST
                />
            }
            .into_any(),
            MediaType::Image => {
                let img_url = url.clone();
                let full_url = url.clone();
                let load = RwSignal::new(ImageLoad::Pending);

                view! {
                <div class="post-media-box">
                    <Show when=move || load.get() == ImageLoad::Pending>
                        <div class="post-media-skeleton" aria-hidden="true"></div>
                    </Show>

                    <Show when=move || load.get() == ImageLoad::Failed>
                        <div class="post-media-state text-gray-500 text-xs">
                            <svg class="w-4 h-4 flex-shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
                                <rect x="3" y="3" width="18" height="18" rx="2" ry="2"/>
                                <circle cx="8.5" cy="8.5" r="1.5"/>
                                <polyline points="21 15 16 10 5 21"/>
                            </svg>
                            <span>"Failed to load image"</span>
                        </div>
                    </Show>

                    // See `ImageLoad::link_class`: this link stays laid out
                    // while the image is pending, so the browser always
                    // fetches it.
                    <a
                        href=full_url
                        target="_blank"
                        rel="noopener noreferrer"
                        title="Open full image"
                        class=move || load.get().link_class()
                    >
                        <img
                            src=img_url
                            alt="Embedded image"
                            class="post-media-img"
                            decoding="async"
                            on:load=move |_| load.set(ImageLoad::Shown)
                            on:error=move |_| load.set(ImageLoad::Failed)
                        />
                        // Hover-revealed "open full" affordance — hidden by default,
                        // so the raw URL never has to be shown as text.
                        <span
                            class="absolute top-2 right-2 p-1.5 rounded-md bg-black/60 text-gray-100 opacity-0 group-hover:opacity-100 transition-opacity pointer-events-none"
                            aria-hidden="true"
                        >
                            <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                <polyline points="15 3 21 3 21 9" stroke-linecap="round" stroke-linejoin="round"/>
                                <polyline points="9 21 3 21 3 15" stroke-linecap="round" stroke-linejoin="round"/>
                                <line x1="21" y1="3" x2="14" y2="10" stroke-linecap="round"/>
                                <line x1="3" y1="21" x2="10" y2="14" stroke-linecap="round"/>
                            </svg>
                        </span>
                    </a>
                </div>
            }
            .into_any()
            }
            MediaType::Video if sealed.is_some() || is_restricted_media_url_for(&url, POD_API) => {
                view! {
                    <RestrictedVideo url=url.clone() sealed=sealed.clone() />
                }
                .into_any()
            }
            MediaType::Video => view! { <PlainVideo url=url.clone() /> }.into_any(),
            MediaType::Epub => view! {
                <EpubCard url=url.clone() sealed=sealed.clone() position=position />
            }
            .into_any(),
            MediaType::YouTube(video_id) => {
                let embed_url = format!("https://www.youtube-nocookie.com/embed/{}", video_id);

                view! {
                <div class="mt-2 max-w-lg">
                    <div class="relative w-full overflow-hidden rounded-lg border border-gray-700/50" style="padding-top: 56.25%">
                        <iframe
                            src=embed_url
                            class="absolute inset-0 w-full h-full border-0"
                            allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture"
                            allowfullscreen=true
                            // The page sends no Referer (ADR-2025); YouTube refuses an
                            // embed with none ("Error 153"), so this frame opts back in
                            // to the browser default.
                            referrerpolicy="strict-origin-when-cross-origin"
                            title="YouTube video"
                        />
                    </div>
                </div>
            }
            .into_any()
            }
            MediaType::Unknown => {
                // Not a recognized media URL -- render nothing
                view! { <span></span> }.into_any()
            }
        };
        view! {
            {embed}
            {marked_clear.then(|| view! {
                <p class="text-[10px] text-amber-400">{CLEAR_ATTACHMENT_NOTE}</p>
            })}
        }
        .into_any()
    }
}

/// Load state of a zone-restricted image.
#[derive(Clone, Debug, PartialEq)]
enum RestrictedState {
    /// Not yet in view.
    Idle,
    /// Waiting for a tap (NIP-07 signer, or past the per-post auto-load cap).
    NeedsTap,
    /// Signing and fetching.
    Loading,
    /// Rendered from this component's own object URL.
    Loaded(String),
    /// 401/403, or signed out: not readable by this viewer.
    Locked,
    /// Anything else.
    Failed,
}

/// A zone-restricted pod image (`…/media/zones/<zone>/<name>`).
///
/// `<img src>` cannot carry NIP-98, so the bytes are fetched with a signed GET
/// once the placeholder scrolls into view, kept as a Blob in a small per-user
/// LRU, and shown through an object URL this component creates and revokes on
/// unmount. A viewer whose zone membership does not cover the image sees a
/// locked placeholder; the pod decides, at request time, from live membership.
#[component]
fn RestrictedImage(
    /// The restricted URL (already checked to be on this deployment's pod), or
    /// an encrypted picture's whole link. The cache is keyed by it, so a
    /// picture opened from one link is never shown for another.
    url: String,
    /// The link's parts, for an encrypted picture.
    sealed: Option<SealedLink>,
    /// Fetch on sight (else wait for a tap).
    auto_load: bool,
) -> impl IntoView {
    let auth = crate::auth::use_auth();
    let state = RwSignal::new(RestrictedState::Idle);
    let placeholder = NodeRef::<leptos::html::Div>::new();

    // This component's object URL and liveness: an await that lands after
    // unmount must not mint a URL nobody will revoke.
    let alive = Rc::new(Cell::new(true));
    let object_url: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
    {
        let guard = send_wrapper::SendWrapper::new((alive.clone(), object_url.clone()));
        on_cleanup(move || {
            let (alive, object_url) = guard.take();
            alive.set(false);
            let taken = object_url.borrow_mut().take();
            if let Some(u) = taken {
                let _ = web_sys::Url::revoke_object_url(&u);
            }
        });
    }

    // Show `blob` through a fresh object URL owned by this component.
    let show: Rc<dyn Fn(&web_sys::Blob)> = {
        let alive = alive.clone();
        let object_url = object_url.clone();
        Rc::new(move |blob: &web_sys::Blob| {
            if !alive.get() {
                return;
            }
            match web_sys::Url::create_object_url_with_blob(blob) {
                Ok(u) => {
                    if let Some(old) = object_url.borrow_mut().replace(u.clone()) {
                        let _ = web_sys::Url::revoke_object_url(&old);
                    }
                    state.try_set(RestrictedState::Loaded(u));
                }
                Err(_) => {
                    state.try_set(RestrictedState::Failed);
                }
            }
        })
    };

    // Sign + fetch (or reuse a cached blob).
    let start: Rc<dyn Fn()> = {
        let url = url.clone();
        let alive = alive.clone();
        let show = show.clone();
        Rc::new(move || {
            let Some(owner) = auth.pubkey().get_untracked() else {
                state.try_set(RestrictedState::Locked);
                return;
            };
            if let Some(blob) = cached_blob(&owner, &url) {
                show(&blob);
                return;
            }
            let Some(signer) = auth.get_signer() else {
                state.try_set(RestrictedState::Locked);
                return;
            };
            state.try_set(RestrictedState::Loading);
            let url = url.clone();
            let sealed = sealed.clone();
            let alive = alive.clone();
            let show = show.clone();
            wasm_bindgen_futures::spawn_local(async move {
                let result = match &sealed {
                    Some(link) => fetch_sealed_attachment(link, signer.as_ref()).await,
                    None => fetch_restricted_blob(&url, signer.as_ref()).await,
                };
                if !alive.get() {
                    return;
                }
                match result {
                    Ok(blob) => {
                        cache_blob(&owner, &url, &blob);
                        show(&blob);
                    }
                    Err(RestrictedFetchError::Locked) => {
                        state.try_set(RestrictedState::Locked);
                    }
                    Err(RestrictedFetchError::Failed(e)) => {
                        web_sys::console::warn_1(&format!("[zone media] {e}").into());
                        state.try_set(RestrictedState::Failed);
                    }
                }
            });
        })
    };

    // A NIP-07 extension may prompt for every signature: never sign unasked.
    let manual = !auto_load || auth.state().with_untracked(|st| st.is_nip07);

    // Already cached for this viewer: show at once, no observer, no request.
    let cached_now = auth
        .pubkey()
        .get_untracked()
        .and_then(|owner| cached_blob(&owner, &url));
    if let Some(blob) = cached_now {
        show(&blob);
    }

    {
        let start = send_wrapper::SendWrapper::new(start.clone());
        Effect::new(move |_| {
            let Some(el) = placeholder.get() else {
                return;
            };
            if state.get_untracked() != RestrictedState::Idle {
                return;
            }
            let start = (*start).clone();
            let callback = Closure::wrap(Box::new(
                move |entries: js_sys::Array, observer: web_sys::IntersectionObserver| {
                    for i in 0..entries.length() {
                        let entry: web_sys::IntersectionObserverEntry =
                            entries.get(i).unchecked_into();
                        if entry.is_intersecting() {
                            observer.disconnect();
                            if manual {
                                state.try_set(RestrictedState::NeedsTap);
                            } else {
                                start();
                            }
                            break;
                        }
                    }
                },
            )
                as Box<dyn FnMut(js_sys::Array, web_sys::IntersectionObserver)>);
            let opts = web_sys::IntersectionObserverInit::new();
            opts.set_threshold(&JsValue::from_f64(0.01));
            if let Ok(observer) = web_sys::IntersectionObserver::new_with_options(
                callback.as_ref().unchecked_ref(),
                &opts,
            ) {
                let target: &web_sys::Element = &el;
                observer.observe(target);
                let guard = send_wrapper::SendWrapper::new((observer, callback));
                on_cleanup(move || {
                    let (observer, callback) = guard.take();
                    observer.disconnect();
                    drop(callback);
                });
            }
        });
    }

    let tap = send_wrapper::SendWrapper::new(start);

    // One box for every state, so a state change never changes the height.
    // The observer watches the box itself: it is always laid out, and an
    // element inside a hidden box would never intersect.
    view! {
        <div node_ref=placeholder class="post-media-box">
            {move || match state.get() {
                RestrictedState::Loaded(src) => {
                    let href = src.clone();
                    view! {
                        <a
                            href=href
                            target="_blank"
                            rel="noopener noreferrer"
                            title="Open full image"
                            class="post-media-link"
                        >
                            <img
                                src=src
                                alt="Embedded image"
                                class="post-media-img"
                                decoding="async"
                            />
                        </a>
                    }
                    .into_any()
                }
                RestrictedState::Locked => view! {
                    <div
                        class="post-media-state text-gray-400 text-xs"
                        role="img"
                        aria-label="Image restricted to zone members"
                    >
                        <svg class="w-4 h-4 flex-shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
                            <rect x="5" y="11" width="14" height="10" rx="2"/>
                            <path d="M8 11V7a4 4 0 018 0v4" stroke-linecap="round"/>
                        </svg>
                        <span>"Image restricted to members of this zone"</span>
                    </div>
                }
                .into_any(),
                RestrictedState::Failed => view! {
                    <div class="post-media-state text-gray-500 text-xs">
                        <svg class="w-4 h-4 flex-shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
                            <rect x="3" y="3" width="18" height="18" rx="2" ry="2"/>
                            <circle cx="8.5" cy="8.5" r="1.5"/>
                            <polyline points="21 15 16 10 5 21"/>
                        </svg>
                        <span>"Failed to load image"</span>
                    </div>
                }
                .into_any(),
                RestrictedState::NeedsTap => {
                    let tap = tap.clone();
                    view! {
                        <button
                            type="button"
                            class="post-media-state text-gray-300 text-xs"
                            on:click=move |_| (*tap)()
                        >
                            <svg class="w-4 h-4 flex-shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
                                <rect x="3" y="3" width="18" height="18" rx="2" ry="2"/>
                                <circle cx="8.5" cy="8.5" r="1.5"/>
                                <polyline points="21 15 16 10 5 21"/>
                            </svg>
                            "Tap to load image"
                        </button>
                    }
                    .into_any()
                }
                RestrictedState::Idle | RestrictedState::Loading => view! {
                    <div
                        class="post-media-state post-media-skeleton text-gray-500 text-xs"
                        aria-busy="true"
                    >
                        "Loading image…"
                    </div>
                }
                .into_any(),
            }}
        </div>
    }
}

/// A directly-hosted video on a foreign host: the native player in the media
/// box, with an error state in place of a silent black rectangle.
#[component]
fn PlainVideo(url: String) -> impl IntoView {
    let failed = RwSignal::new(false);
    let src = url.clone();
    let href = url;
    view! {
        <div class="post-media-box">
            {move || {
                if failed.try_get().unwrap_or(true) {
                    let href = href.clone();
                    view! {
                        <div class="post-media-state text-gray-400 text-xs">
                            <span>"This video can't be played here."</span>
                            <a
                                class="underline"
                                href=href
                                target="_blank"
                                rel="noopener noreferrer"
                            >
                                "Open link"
                            </a>
                        </div>
                    }
                    .into_any()
                } else {
                    // Lazy metadata preload keeps the feed light.
                    view! {
                        <video
                            src=src.clone()
                            class="post-media-video"
                            controls=true
                            preload="metadata"
                            playsinline=true
                            on:error=move |_| {
                                failed.try_set(true);
                            }
                        >
                            "Your browser does not support embedded video."
                        </video>
                    }
                    .into_any()
                }
            }}
        </div>
    }
}

/// What a zone video's box shows.
#[derive(Clone, Debug, PartialEq, Eq)]
enum VideoState {
    /// The placeholder: tap to play.
    Idle,
    /// Asking the pod for a playback link.
    Minting,
    /// Playing from this ticketed link.
    Playing(String),
    /// The 14 days are up; chosen from the name, or by the pod's 410.
    Expired,
    /// 401/403, or signed out.
    Locked,
    /// The pod has no ticket key configured.
    Unavailable,
    /// The object is gone (404).
    Gone,
    /// The browser cannot decode the file (for example HEVC in Firefox), or
    /// the link failed after a re-mint.
    CantPlay,
    /// An admin removed it.
    Removed,
    /// Anything else.
    Failed,
}

/// The state a zone video starts in. A name whose 14 days are up renders
/// "Video expired" at once, with no request.
fn initial_video_state(url: &str, pod_base: &str, now_ms: u64) -> VideoState {
    match video_life_for(url, pod_base, now_ms) {
        VideoLife::Expired => VideoState::Expired,
        VideoLife::Until(_) | VideoLife::Unknown => VideoState::Idle,
    }
}

/// What to do when the player reports an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ErrorAction {
    /// The link has run out: mint another and resume.
    Remint,
    /// The file will not play: show the can't-play state.
    CantPlay,
}

/// Decide between a re-mint and the can't-play state. A lapsed ticket looks
/// like a decode failure to the player (a 403 mid-stream is `MEDIA_ERR_SRC_NOT_SUPPORTED`
/// too), so the ticket's own `exp` decides: if it has run out, and no re-mint
/// has been tried yet, mint once more; otherwise the file itself is the cause.
fn error_action(now_ms: u64, ticket_exp_ms: u64, remints_done: u8) -> ErrorAction {
    if remints_done == 0 && now_ms.saturating_add(5_000) >= ticket_exp_ms {
        ErrorAction::Remint
    } else {
        ErrorAction::CantPlay
    }
}

/// Everything the video box's handlers share. All `Copy`, so the closures
/// that capture it stay `Send` and survive a rebuilt card without holding a
/// disposed signal: every read after an await is a `try_*`.
#[derive(Clone, Copy)]
struct VideoCtx {
    state: RwSignal<VideoState>,
    url: StoredValue<String>,
    /// The link of an encrypted video, which plays from a decrypted copy.
    sealed: StoredValue<Option<SealedLink>>,
    /// That copy's object URL, revoked when the card goes.
    object_url: StoredValue<Option<String>>,
    ticket_exp_ms: StoredValue<u64>,
    resume_at: StoredValue<f64>,
    remints: StoredValue<u8>,
    auth: crate::auth::AuthStore,
}

/// Fetch and open an encrypted video and give the player a URL to the copy.
/// `None` when the card went away meanwhile.
async fn open_sealed_video(
    ctx: VideoCtx,
    link: &SealedLink,
    signer: &dyn nostr_bbs_core::signer::Signer,
) -> Option<VideoState> {
    let result = fetch_sealed_attachment(link, signer).await;
    // An object URL made now would never be revoked.
    ctx.state.try_get_untracked()?;
    Some(match result {
        Ok(blob) => match web_sys::Url::create_object_url_with_blob(&blob) {
            Ok(u) => {
                if let Some(Some(old)) = ctx.object_url.try_update_value(|v| v.replace(u.clone())) {
                    let _ = web_sys::Url::revoke_object_url(&old);
                }
                VideoState::Playing(u)
            }
            Err(_) => VideoState::Failed,
        },
        Err(RestrictedFetchError::Locked) => VideoState::Locked,
        Err(RestrictedFetchError::Failed(e)) => {
            web_sys::console::warn_1(&format!("[zone video] {e}").into());
            VideoState::Failed
        }
    })
}

/// Start (or resume) playback: from a ticketed link, or for an encrypted video
/// from a copy opened on this device.
fn start_video(ctx: VideoCtx) {
    let Some(url) = ctx.url.try_get_value() else {
        return;
    };
    if matches!(
        ctx.state.try_get_untracked(),
        None | Some(VideoState::Minting)
    ) {
        return;
    }
    let Some(signer) = ctx.auth.get_signer() else {
        ctx.state.try_set(VideoState::Locked);
        return;
    };
    ctx.state.try_set(VideoState::Minting);
    let sealed = ctx.sealed.try_get_value().flatten();
    wasm_bindgen_futures::spawn_local(async move {
        if let Some(link) = sealed {
            if let Some(next) = open_sealed_video(ctx, &link, signer.as_ref()).await {
                // A copy on this device has no ticket to lapse.
                ctx.ticket_exp_ms.try_set_value(u64::MAX);
                ctx.state.try_set(next);
            }
            return;
        }
        let result = mint_video_ticket(&url, signer.as_ref()).await;
        let next = match result {
            Ok(ticket) => {
                ctx.ticket_exp_ms.try_set_value(ticket.expires_at_ms);
                VideoState::Playing(ticket.url)
            }
            Err(TicketError::Locked) => VideoState::Locked,
            Err(TicketError::Expired) => VideoState::Expired,
            Err(TicketError::Gone) => VideoState::Gone,
            Err(TicketError::Unavailable) => VideoState::Unavailable,
            Err(TicketError::Failed(e)) => {
                web_sys::console::warn_1(&format!("[zone video] {e}").into());
                VideoState::Failed
            }
        };
        ctx.state.try_set(next);
    });
}

/// The player reported an error: re-mint once if the link has lapsed, else
/// show the can't-play state.
fn on_video_error(ctx: VideoCtx, current_time: f64) {
    let now = js_sys::Date::now() as u64;
    let exp = ctx.ticket_exp_ms.try_get_value().unwrap_or(0);
    let done = ctx.remints.try_get_value().unwrap_or(1);
    match error_action(now, exp, done) {
        ErrorAction::Remint => {
            ctx.remints.try_set_value(done + 1);
            ctx.resume_at.try_set_value(current_time);
            // `start_video` refuses to run over `Minting`, and the player is
            // still on screen with the dead link: leave `Playing` first.
            ctx.state.try_set(VideoState::Idle);
            start_video(ctx);
        }
        ErrorAction::CantPlay => {
            ctx.state.try_set(VideoState::CantPlay);
        }
    }
}

/// "Available until 14 Dec 2026", dated in UK English.
fn available_until(ms: u64) -> String {
    let date = js_sys::Date::new(&JsValue::from_f64(ms as f64));
    let opts = js_sys::Object::new();
    for (k, v) in [("day", "numeric"), ("month", "short"), ("year", "numeric")] {
        let _ = js_sys::Reflect::set(&opts, &JsValue::from_str(k), &JsValue::from_str(v));
    }
    let when: String = date.to_locale_date_string("en-GB", &opts).into();
    format!("Available until {when}")
}

/// Download a zone attachment through the signed fetch and save it as
/// `file_name`. `busy` is held while it runs; `error` gets a short message on
/// failure.
fn download_attachment(
    url: String,
    file_name: String,
    auth: crate::auth::AuthStore,
    busy: RwSignal<bool>,
    error: RwSignal<Option<String>>,
) {
    if busy.try_get_untracked().unwrap_or(true) {
        return;
    }
    let Some(signer) = auth.get_signer() else {
        error.try_set(Some("Sign in to download.".into()));
        return;
    };
    busy.try_set(true);
    error.try_set(None);
    wasm_bindgen_futures::spawn_local(async move {
        let result = match SealedLink::parse(&url, POD_API) {
            Some(link) => fetch_sealed_attachment(&link, signer.as_ref()).await,
            None => fetch_restricted_attachment(&url, signer.as_ref()).await,
        };
        let outcome = match result {
            Ok(blob) => save_blob_as(&blob, &file_name),
            Err(RestrictedFetchError::Locked) => {
                Err("You can't download this attachment.".to_string())
            }
            Err(RestrictedFetchError::Failed(e)) => {
                web_sys::console::warn_1(&format!("[zone download] {e}").into());
                Err("Download failed.".to_string())
            }
        };
        if let Err(msg) = outcome {
            error.try_set(Some(msg));
        }
        busy.try_set(false);
    });
}

/// Admin-only "Remove attachment" for a zone object: a signed `DELETE`, which
/// the pod authorises for the owner or an admin. Renders nothing for anyone
/// else. On success `removed` is set so the embed shows its removed state.
#[component]
fn RemoveAttachment(url: String, removed: RwSignal<bool>) -> impl IntoView {
    let auth = crate::auth::use_auth();
    let is_admin = use_context::<crate::stores::zone_access::ZoneAccess>().map(|za| za.is_admin);
    let url = StoredValue::new(url);
    let busy = RwSignal::new(false);
    let error = RwSignal::new(Option::<String>::None);
    let on_click = move |_| {
        let confirmed = web_sys::window()
            .and_then(|w| {
                w.confirm_with_message(
                    "Remove this attachment for everyone? This cannot be undone.",
                )
                .ok()
            })
            .unwrap_or(false);
        if !confirmed || busy.try_get_untracked().unwrap_or(true) {
            return;
        }
        let (Some(url), Some(signer)) = (url.try_get_value(), auth.get_signer()) else {
            return;
        };
        busy.try_set(true);
        error.try_set(None);
        wasm_bindgen_futures::spawn_local(async move {
            match delete_restricted_object(&url, signer.as_ref()).await {
                Ok(()) => {
                    removed.try_set(true);
                }
                Err(e) => {
                    web_sys::console::warn_1(&format!("[zone remove] {e:?}").into());
                    error.try_set(Some("Could not remove it.".to_string()));
                }
            }
            busy.try_set(false);
        });
    };
    view! {
        <Show when=move || is_admin.is_some_and(|a| a.try_get().unwrap_or(false))>
            <button
                type="button"
                class="post-attachment-remove"
                disabled=move || busy.try_get().unwrap_or(true)
                on:click=on_click
            >
                {move || error.try_get().flatten().unwrap_or_else(|| "Remove attachment".to_string())}
            </button>
        </Show>
    }
}

/// A zone video (`…/media/zones/<zone>/<stamp>-<stem>.mp4`).
///
/// A `<video src>` cannot send NIP-98, so tapping the placeholder asks the pod
/// for a short-lived ticketed link (membership is checked at that moment) and
/// plays from it. Everything sits in the same 300 px `.post-media-box` as an
/// image, with a fixed caption row, so no state changes the height. A name
/// whose 14 days are up shows "Video expired" with no request at all.
///
/// An encrypted video (`sealed`) is downloaded whole and opened on this device
/// on the same tap: no ticket could let a player read it.
#[component]
fn RestrictedVideo(url: String, sealed: Option<SealedLink>) -> impl IntoView {
    let auth = crate::auth::use_auth();
    let now = js_sys::Date::now() as u64;
    let (object, file_name) = object_and_name(&url, sealed.as_ref());
    let life = video_life_for(&object, POD_API, now);
    let title = video_title(&file_name);
    let caption = match life {
        VideoLife::Until(at) => Some(available_until(at)),
        VideoLife::Expired | VideoLife::Unknown => None,
    };

    let ctx = VideoCtx {
        state: RwSignal::new(initial_video_state(&object, POD_API, now)),
        url: StoredValue::new(url.clone()),
        sealed: StoredValue::new(sealed),
        object_url: StoredValue::new(None),
        ticket_exp_ms: StoredValue::new(0),
        resume_at: StoredValue::new(0.0),
        remints: StoredValue::new(0),
        auth,
    };
    on_cleanup(move || {
        if let Some(Some(u)) = ctx.object_url.try_update_value(Option::take) {
            let _ = web_sys::Url::revoke_object_url(&u);
        }
    });
    let removed = RwSignal::new(false);
    Effect::new(move |_| {
        if removed.try_get().unwrap_or(false) {
            ctx.state.try_set(VideoState::Removed);
        }
    });
    let video_ref = NodeRef::<leptos::html::Video>::new();
    Effect::new(move |_| {
        if let Some(el) = video_ref.get() {
            if let Ok(promise) = el.play() {
                // Autoplay may be refused (no user gesture left after the
                // mint); the controls are on screen, so the refusal is benign.
                wasm_bindgen_futures::spawn_local(async move {
                    let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
                });
            }
        }
    });

    let busy = RwSignal::new(false);
    let dl_error = RwSignal::new(Option::<String>::None);
    let remove_url = object;
    let dl_url = url;
    let dl_name = file_name;

    let note = |text: &'static str| {
        view! { <div class="post-media-state text-gray-400 text-xs">{text}</div> }.into_any()
    };

    view! {
        <div class="post-media-box">
            <div class="post-video">
                <div class="post-video-main">
                    {move || match ctx.state.try_get().unwrap_or(VideoState::Failed) {
                        VideoState::Playing(src) => view! {
                            <video
                                node_ref=video_ref
                                src=src
                                class="post-video-el"
                                controls=true
                                preload="metadata"
                                playsinline=true
                                on:loadedmetadata=move |ev| {
                                    // The player took the link: a later lapse may
                                    // be re-minted again.
                                    ctx.remints.try_set_value(0);
                                    let at = ctx.resume_at.try_get_value().unwrap_or(0.0);
                                    if at > 0.0 {
                                        ctx.resume_at.try_set_value(0.0);
                                        if let Some(v) = ev
                                            .target()
                                            .and_then(|t| t.dyn_into::<web_sys::HtmlVideoElement>().ok())
                                        {
                                            v.set_current_time(at);
                                        }
                                    }
                                }
                                on:error=move |ev| {
                                    let at = ev
                                        .target()
                                        .and_then(|t| t.dyn_into::<web_sys::HtmlVideoElement>().ok())
                                        .map(|v| v.current_time())
                                        .unwrap_or(0.0);
                                    on_video_error(ctx, at);
                                }
                            ></video>
                        }
                        .into_any(),
                        VideoState::Idle => view! {
                            <button
                                type="button"
                                class="post-video-play text-gray-300 text-xs"
                                on:click=move |_| start_video(ctx)
                            >
                                <svg class="w-8 h-8 flex-shrink-0" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                                    <path d="M8 5v14l11-7z"/>
                                </svg>
                                <span class="post-video-title">{title.clone()}</span>
                                <span>"Tap to play"</span>
                            </button>
                        }
                        .into_any(),
                        VideoState::Minting => view! {
                            <div
                                class="post-media-state post-media-skeleton text-gray-500 text-xs"
                                aria-busy="true"
                            >
                                "Loading video…"
                            </div>
                        }
                        .into_any(),
                        VideoState::Expired => view! {
                            <div class="post-media-state text-gray-400 text-xs">
                                <span class="post-video-title">"Video expired"</span>
                                <span>"Videos are removed 14 days after upload."</span>
                            </div>
                        }
                        .into_any(),
                        VideoState::Locked => note("Video restricted to members of this zone"),
                        VideoState::Unavailable => note("Video playback is not available right now."),
                        VideoState::Gone => note("This video is no longer available."),
                        VideoState::Removed => note("Attachment removed"),
                        VideoState::Failed => view! {
                            <button
                                type="button"
                                class="post-video-play text-gray-300 text-xs"
                                on:click=move |_| {
                                    ctx.state.try_set(VideoState::Idle);
                                    start_video(ctx);
                                }
                            >
                                "Could not load the video. Tap to retry."
                            </button>
                        }
                        .into_any(),
                        VideoState::CantPlay => {
                            let url = dl_url.clone();
                            let name = dl_name.clone();
                            view! {
                                <div class="post-media-state text-gray-400 text-xs">
                                    <span>"This video can't play in this browser"</span>
                                    <button
                                        type="button"
                                        class="underline"
                                        disabled=move || busy.try_get().unwrap_or(true)
                                        on:click=move |_| {
                                            download_attachment(
                                                url.clone(),
                                                name.clone(),
                                                auth,
                                                busy,
                                                dl_error,
                                            )
                                        }
                                    >
                                        {move || {
                                            dl_error
                                                .try_get()
                                                .flatten()
                                                .unwrap_or_else(|| "Download".to_string())
                                        }}
                                    </button>
                                </div>
                            }
                            .into_any()
                        }
                    }}
                </div>
                <div class="post-video-caption text-gray-500 text-xs">
                    <span class="post-video-until">{caption}</span>
                    <RemoveAttachment url=remove_url removed=removed />
                </div>
            </div>
        </div>
    }
}

/// The URL to request for an attachment, and its file name: from the link for
/// an encrypted one, whose stored name says neither.
fn object_and_name(url: &str, sealed: Option<&SealedLink>) -> (String, String) {
    match sealed {
        Some(link) => (link.object_url.clone(), link.name.clone()),
        None => (url.to_string(), url_file_name(url).to_string()),
    }
}

/// What an EPUB card shows beside its title.
fn epub_meta(size: Option<u64>, error: Option<&str>, removed: bool) -> String {
    if removed {
        return "Attachment removed".to_string();
    }
    if let Some(e) = error {
        return e.to_string();
    }
    match size {
        Some(n) => format!("EPUB · {}", format_size(n)),
        None => "EPUB".to_string(),
    }
}

/// An EPUB link, as a fixed-height card (title from the file name, size from a
/// signed `HEAD`, a Download button).
///
/// A zone book is fetched with a signed GET into a blob and saved through an
/// `<a download>`; the pod URL is never navigated to (it would answer with
/// `Content-Disposition: attachment`, but only for a request that carried
/// NIP-98, which a navigation cannot). A book on another host is an ordinary
/// link. The size lookup signs a request, so it waits until the card is on
/// screen, stays within [`RESTRICTED_AUTOLOAD_PER_POST`], and is left to the
/// Download tap for a NIP-07 signer (which may prompt per signature).
#[component]
fn EpubCard(
    url: String,
    /// The link's parts, for an encrypted book.
    sealed: Option<SealedLink>,
    #[prop(optional)] position: usize,
) -> impl IntoView {
    let auth = crate::auth::use_auth();
    let (object, file_name) = object_and_name(&url, sealed.as_ref());
    let restricted = is_restricted_media_url_for(&object, POD_API);
    let title = epub_title(&file_name);

    let card = NodeRef::<leptos::html::Div>::new();
    let size = RwSignal::new(Option::<u64>::None);
    let error = RwSignal::new(Option::<String>::None);
    let busy = RwSignal::new(false);
    let removed = RwSignal::new(false);

    if restricted && position < RESTRICTED_AUTOLOAD_PER_POST {
        let manual = auth.state().with_untracked(|st| st.is_nip07);
        if !manual {
            let size_url = object.clone();
            Effect::new(move |_| {
                let Some(el) = card.get() else {
                    return;
                };
                let size_url = size_url.clone();
                let callback = Closure::wrap(Box::new(
                    move |entries: js_sys::Array, observer: web_sys::IntersectionObserver| {
                        for i in 0..entries.length() {
                            let entry: web_sys::IntersectionObserverEntry =
                                entries.get(i).unchecked_into();
                            if entry.is_intersecting() {
                                observer.disconnect();
                                let Some(signer) = auth.get_signer() else {
                                    return;
                                };
                                let size_url = size_url.clone();
                                wasm_bindgen_futures::spawn_local(async move {
                                    if let Ok(n) =
                                        head_restricted_size(&size_url, signer.as_ref()).await
                                    {
                                        size.try_set(Some(n));
                                    }
                                });
                                break;
                            }
                        }
                    },
                )
                    as Box<dyn FnMut(js_sys::Array, web_sys::IntersectionObserver)>);
                let opts = web_sys::IntersectionObserverInit::new();
                opts.set_threshold(&JsValue::from_f64(0.01));
                if let Ok(observer) = web_sys::IntersectionObserver::new_with_options(
                    callback.as_ref().unchecked_ref(),
                    &opts,
                ) {
                    let target: &web_sys::Element = &el;
                    observer.observe(target);
                    let guard = send_wrapper::SendWrapper::new((observer, callback));
                    on_cleanup(move || {
                        let (observer, callback) = guard.take();
                        observer.disconnect();
                        drop(callback);
                    });
                }
            });
        }
    }

    let download_url = url.clone();
    let download_name = file_name.clone();
    // Never the message's own link: an encrypted one carries the key.
    let link_url = object.clone();
    let remove_url = object;

    view! {
        <div node_ref=card class="post-epub-card">
            <svg class="post-epub-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true">
                <path d="M4 19.5A2.5 2.5 0 016.5 17H20" stroke-linecap="round" stroke-linejoin="round"/>
                <path d="M6.5 2H20v20H6.5A2.5 2.5 0 014 19.5v-15A2.5 2.5 0 016.5 2z" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
            <div class="post-epub-body">
                <span class="post-epub-title">{title}</span>
                <span class="post-epub-meta">
                    {move || {
                        epub_meta(
                            size.try_get().flatten(),
                            error.try_get().flatten().as_deref(),
                            removed.try_get().unwrap_or(false),
                        )
                    }}
                </span>
            </div>
            <div class="post-epub-actions">
                <Show when=move || !removed.try_get().unwrap_or(true)>
                    {
                        let download_url = download_url.clone();
                        let download_name = download_name.clone();
                        let link_url = link_url.clone();
                        move || {
                            if restricted {
                                let url = download_url.clone();
                                let name = download_name.clone();
                                view! {
                                    <button
                                        type="button"
                                        class="post-epub-download"
                                        disabled=move || busy.try_get().unwrap_or(true)
                                        on:click=move |_| {
                                            download_attachment(
                                                url.clone(),
                                                name.clone(),
                                                auth,
                                                busy,
                                                error,
                                            )
                                        }
                                    >
                                        "Download"
                                    </button>
                                }
                                .into_any()
                            } else {
                                view! {
                                    <a
                                        class="post-epub-download"
                                        href=link_url.clone()
                                        target="_blank"
                                        rel="noopener noreferrer"
                                    >
                                        "Download"
                                    </a>
                                }
                                .into_any()
                            }
                        }
                    }
                </Show>
                <Show when=move || restricted>
                    <RemoveAttachment url=remove_url.clone() removed=removed />
                </Show>
            </div>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STYLE: &str = include_str!("../../style.css");

    /// The declarations of the first rule whose selector is exactly `selector`.
    fn rule(selector: &str) -> &'static str {
        let open = format!("\n{selector} {{");
        let start = STYLE
            .find(&open)
            .unwrap_or_else(|| panic!("style.css has no `{selector}` rule"))
            + open.len();
        let len = STYLE[start..]
            .find('}')
            .unwrap_or_else(|| panic!("`{selector}` rule is not closed"));
        &STYLE[start..start + len]
    }

    #[test]
    fn a_pending_image_keeps_its_link_laid_out() {
        // `post-media-gone` is the only class here that removes the link from
        // layout; a pending image under it would never be fetched.
        assert!(rule(".post-media-gone").contains("display: none"));
        for load in [ImageLoad::Pending, ImageLoad::Shown] {
            let class = load.link_class();
            assert!(
                !class
                    .split(' ')
                    .any(|c| c == "post-media-gone" || c == "hidden"),
                "{load:?}: {class}"
            );
        }
        assert!(ImageLoad::Failed
            .link_class()
            .split(' ')
            .any(|c| c == "post-media-gone"));
    }

    #[test]
    fn only_a_pending_image_is_transparent() {
        let pending = |load: ImageLoad| {
            load.link_class()
                .split(' ')
                .any(|c| c == "post-media-pending")
        };
        assert!(pending(ImageLoad::Pending));
        assert!(!pending(ImageLoad::Shown));
    }

    #[test]
    fn the_box_has_one_fixed_height() {
        let boxed = rule(".post-media-box");
        assert!(boxed.contains("--post-media-h: 300px;"), "{boxed}");
        assert!(boxed.contains("height: var(--post-media-h);"), "{boxed}");
        assert!(boxed.contains("overflow: hidden;"), "{boxed}");
        // Fitted, never cropped.
        assert!(rule(".post-media-img").contains("object-fit: contain;"));
        assert!(rule(".post-media-video").contains("object-fit: contain;"));
    }

    #[test]
    fn every_box_class_in_the_markup_is_in_the_stylesheet() {
        // The Tailwind build only emits utilities, so a `post-media-*` class
        // with no rule in style.css would silently size nothing.
        let source = include_str!("media_embed.rs");
        let mut seen = 0;
        for class in source
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
            .filter(|w| w.starts_with("post-media-") && !w.ends_with('-'))
        {
            seen += 1;
            assert!(
                STYLE.contains(&format!(".{class} "))
                    || STYLE.contains(&format!(".{class},"))
                    || STYLE.contains(&format!(".{class}:")),
                "style.css has no rule for `.{class}`"
            );
        }
        assert!(seen > 0, "no post-media classes found in the markup");
    }

    #[test]
    fn video_and_epub_boxes_have_fixed_heights() {
        // The video sits in the same 300 px box as an image, in one pinned
        // layer: a fixed caption row under a player area that may shrink.
        let layer = rule(".post-video");
        assert!(layer.contains("flex-direction: column;"), "{layer}");
        assert!(rule(".post-video-main").contains("min-height: 0;"));
        assert!(rule(".post-video-main").contains("flex: 1 1 auto;"));
        let caption = rule(".post-video-caption");
        assert!(caption.contains("flex: 0 0 1.75rem;"), "{caption}");
        assert!(caption.contains("height: 1.75rem;"), "{caption}");
        assert!(rule(".post-video-el").contains("object-fit: contain;"));
        // The EPUB card has its own fixed height, whatever it holds.
        let card = rule(".post-epub-card");
        assert!(card.contains("--post-epub-h: 72px;"), "{card}");
        assert!(card.contains("height: var(--post-epub-h);"), "{card}");
        assert!(card.contains("overflow: hidden;"), "{card}");
        assert!(rule(".post-epub-title").contains("text-overflow: ellipsis;"));
    }

    #[test]
    fn every_video_and_epub_class_in_the_markup_is_in_the_stylesheet() {
        let source = include_str!("media_embed.rs");
        let mut seen = 0;
        for class in source
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
            .filter(|w| {
                (w.starts_with("post-video-")
                    || w.starts_with("post-epub-")
                    || w.starts_with("post-attachment-"))
                    && !w.ends_with('-')
            })
        {
            seen += 1;
            assert!(
                STYLE.contains(&format!(".{class} "))
                    || STYLE.contains(&format!(".{class},"))
                    || STYLE.contains(&format!(".{class}:")),
                "style.css has no rule for `.{class}`"
            );
        }
        assert!(seen > 0);
    }

    const PK: &str = "75876d9075c15bda6d724511ab9edcaabd53ebfa69ace15f918527e89e077968";
    const POD: &str = "https://pods.example.com";
    const MS: u64 = 1_700_000_000_000;

    fn zone_video(ms: u64) -> String {
        format!("{POD}/pods/{PK}/media/zones/zone2/{ms}-00af-clip.mp4")
    }

    /// An encrypted file's link as a message carries it.
    fn sealed_url(token: &str, name: &str) -> String {
        let (_, sealed) = crate::utils::sealed_attachment::Sealer::new()
            .unwrap()
            .finish()
            .unwrap();
        let object = format!("{POD}/pods/{PK}/media/zones/zone2/{MS}-00af-{token}.age");
        sealed.link(&object, name, POD).unwrap().to_url()
    }

    #[test]
    fn an_encrypted_file_gets_the_embed_its_name_says_and_only_its_object_is_requested() {
        for (token, name, want) in [
            ("temp", "clip.mp4", MediaType::Video),
            ("keep", "My book.epub", MediaType::Epub),
            ("keep", "photo.jpg", MediaType::Image),
        ] {
            for url in nostr_bbs_core::attachment::link_spellings(&sealed_url(token, name)) {
                assert_eq!(detect_media_on(&url, POD), want, "{name}");
                let link = SealedLink::parse(&url, POD);
                let (object, shown) = object_and_name(&url, link.as_ref());
                assert_eq!(shown, name);
                assert!(
                    !object.contains('#') && object.ends_with(".age"),
                    "{object}"
                );
            }
        }
        // Kept from view and from every request even when it cannot be read.
        let cut = sealed_url("keep", "a.epub").replace("&sha256=", "&x=");
        assert_eq!(detect_media_on(&cut, POD), MediaType::BrokenSealed);
        assert!(is_embed_url(&cut));
    }

    #[test]
    fn an_expired_video_is_chosen_from_the_name_alone() {
        let day = 86_400_000;
        let at = MS + 14 * day;
        assert_eq!(
            initial_video_state(&zone_video(MS), POD, at),
            VideoState::Expired
        );
        assert_eq!(
            initial_video_state(&zone_video(MS), POD, at - 1),
            VideoState::Idle
        );
        // Not ours, or no stamp: never judged expired without asking the pod.
        assert_eq!(
            initial_video_state("https://cdn.example/a.mp4", POD, u64::MAX),
            VideoState::Idle
        );
        assert_eq!(
            initial_video_state(
                &format!("{POD}/pods/{PK}/media/zones/zone2/old.mp4"),
                POD,
                u64::MAX
            ),
            VideoState::Idle
        );
    }

    #[test]
    fn a_lapsed_ticket_is_re_minted_once_and_a_codec_failure_is_not() {
        let exp = 1_000_000;
        // A copy opened on this device never lapses.
        assert_eq!(error_action(exp, u64::MAX, 0), ErrorAction::CantPlay);
        // Mid-ticket: the file is the problem.
        assert_eq!(error_action(exp - 60_000, exp, 0), ErrorAction::CantPlay);
        // At or past the ticket's own expiry: mint once.
        assert_eq!(error_action(exp, exp, 0), ErrorAction::Remint);
        assert_eq!(error_action(exp + 600_000, exp, 0), ErrorAction::Remint);
        // Never twice.
        assert_eq!(error_action(exp + 600_000, exp, 1), ErrorAction::CantPlay);
        // No ticket yet (exp 0) behaves as lapsed on the first error only.
        assert_eq!(error_action(5, 0, 0), ErrorAction::Remint);
    }

    #[test]
    fn the_epub_card_meta_line() {
        assert_eq!(epub_meta(None, None, false), "EPUB");
        assert_eq!(epub_meta(Some(1_572_864), None, false), "EPUB · 1.5 MB");
        assert_eq!(
            epub_meta(Some(1), Some("Download failed."), false),
            "Download failed."
        );
        assert_eq!(epub_meta(Some(1), None, true), "Attachment removed");
    }

    #[test]
    fn video_and_epub_urls_are_embeds_in_both_classifiers() {
        assert_eq!(detect_media("https://x.test/a/book.epub"), MediaType::Epub);
        assert_eq!(
            detect_media("https://x.test/a/Book.EPUB?x=1"),
            MediaType::Epub
        );
        for v in ["a.mp4", "a.m4v", "a.webm", "a.mov", "a.MOV"] {
            assert_eq!(
                detect_media(&format!("https://x.test/{v}")),
                MediaType::Video,
                "{v}"
            );
            assert!(is_embed_url(&format!("https://x.test/{v}")), "{v}");
        }
        assert!(is_embed_url(&zone_video(MS)));
        assert!(is_embed_url(&format!(
            "{POD}/pods/{PK}/media/zones/zone2/1-0000-b.epub"
        )));
        assert!(is_embed_url("https://x.test/p.png"));
        assert!(is_embed_url("https://youtu.be/abc123"));
        assert!(!is_embed_url("https://example.com/article"));
        assert!(!is_embed_url("https://x.test/a.epub.html"));
    }

    #[test]
    fn media_kinds_are_told_apart_by_url() {
        assert_eq!(detect_media("https://x.test/a.PNG?w=1"), MediaType::Image);
        assert_eq!(detect_media("https://x.test/a.mp4"), MediaType::Video);
        assert_eq!(
            detect_media("https://youtu.be/abc_-123?t=4"),
            MediaType::YouTube("abc_-123".into())
        );
        assert_eq!(detect_media("https://x.test/page"), MediaType::Unknown);
    }
}
