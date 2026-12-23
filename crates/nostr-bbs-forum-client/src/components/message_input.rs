//! Rich message compose box with markdown preview, emoji picker, character counter,
//! draft auto-save (debounced 2s to localStorage), and `@`-mention autocomplete.

use leptos::prelude::*;
use nostr_bbs_client_core::emoji::COMPOSER_QUICK;
use std::future::Future;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::spawn_local;

use crate::auth::use_auth;
use crate::components::draft_indicator::{clear_draft, load_draft, save_draft, DraftIndicator};
use crate::components::emoji_picker::EmojiPicker;
use crate::components::mention_autocomplete::{
    local_candidates, merge_candidates, search_profiles, MentionAutocomplete, MentionCandidate,
    NETWORK_SEARCH_MIN_LEN,
};
use crate::utils::attachment::{
    check_contents, format_size, judge_file, Accepted, AttachmentKind, AttachmentRefusal, Place,
    ENCRYPTED_ATTACHMENT_NOTE, MAGIC_HEAD_BYTES, PICTURE_MAX_BYTES,
};
use crate::utils::image_compress::{compress_image_default, generate_thumbnail};
use crate::utils::pod_client::{
    attachment_upload_url, read_file_head, upload_file_xhr, upload_image_with_thumbnail_signer,
    upload_sealed_xhr, UploadError, UploadHandle,
};
use crate::utils::restricted_media::{discard_upload, MediaTarget};

/// The line the composer shows under a staged video.
const VIDEO_LIFETIME_NOTE: &str = "Videos are removed after 14 days";

/// Pending attachment for preview before sending: a picture (previewed
/// through a data URL, compressed on send) or a video or EPUB (`kind` set,
/// uploaded as is on send).
#[derive(Clone, Debug)]
struct ImageAttachment {
    file: web_sys::File,
    data_url: String,
    name: String,
    /// `Some` for a video or EPUB; `None` for a picture.
    kind: Option<AttachmentKind>,
    size: u64,
}

/// What a paste or a drop carried, as far as attaching goes.
#[derive(Clone, Debug)]
pub(crate) enum Incoming<F> {
    /// No file: leave the event to the browser.
    Nothing,
    /// One file to judge.
    File(F),
    /// More than one file.
    Several,
}

/// Choose from the files of a paste or drop, given as `(is_image, file)`.
///
/// On paste (`has_text` is whether plain text came with it), Office and Docs
/// copies carry the text AND a rendering of it as an image, and the text is
/// what was meant, so an image that came with text is not a file to attach.
/// Any other file is taken even so: copying a file in a file manager also puts
/// its name on the clipboard as text.
pub(crate) fn choose_file<F>(files: Vec<(bool, F)>, has_text: bool) -> Incoming<F> {
    let mut wanted = files
        .into_iter()
        .filter(|(is_image, _)| !(has_text && *is_image))
        .map(|(_, f)| f);
    match (wanted.next(), wanted.next()) {
        (None, _) => Incoming::Nothing,
        (Some(f), None) => Incoming::File(f),
        (Some(_), Some(_)) => Incoming::Several,
    }
}

/// The files a `DataTransfer` holds. `items()` is read first (Safari exposes a
/// pasted image reliably only there), `files()` as the fallback. A dropped
/// folder has no `File` behind it and is not listed.
pub(crate) fn transfer_files(dt: &web_sys::DataTransfer) -> Vec<(bool, web_sys::File)> {
    let tagged = |f: web_sys::File| (f.type_().starts_with("image/"), f);
    let items = dt.items();
    let from_items: Vec<_> = (0..items.length())
        .filter_map(|i| items.get(i))
        .filter(|it| it.kind() == "file")
        .filter_map(|it| it.get_as_file().ok().flatten())
        .map(tagged)
        .collect();
    if !from_items.is_empty() {
        return from_items;
    }
    dt.files()
        .map(|files| {
            (0..files.length())
                .filter_map(|i| files.get(i))
                .map(tagged)
                .collect()
        })
        .unwrap_or_default()
}

/// What a paste carried (see [`choose_file`]). Whatever its type, a pasted
/// file is returned, so the caller can say why it is refused.
pub(crate) fn pasted_file(ev: &web_sys::ClipboardEvent) -> Incoming<web_sys::File> {
    let Some(dt) = ev.clipboard_data() else {
        return Incoming::Nothing;
    };
    let has_text = dt
        .get_data("text/plain")
        .map(|t| !t.trim().is_empty())
        .unwrap_or(false);
    choose_file(transfer_files(&dt), has_text)
}

/// Where a message goes: what the page shows and the media container of its
/// zone. Taken when Send is pressed; an upload can outlast the page it began on.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Destination {
    page: String,
    target: MediaTarget,
}

/// Whether a message begun for `started` may be sent now that its upload is
/// done. `None`: the composer is gone.
fn still_there(started: &Destination, now: Option<&Destination>) -> bool {
    now == Some(started)
}

/// How an attachment is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    /// Encrypted on this device, whatever it is.
    Encrypted,
    /// A video or an EPUB, as it is.
    File(AttachmentKind),
    /// A picture, resized, with a thumbnail.
    Picture,
}

/// How a staged attachment (`None`: a picture) is sent from `place`, if at all.
/// Nothing but [`Route::Encrypted`] leaves an encrypted zone.
fn route(place: Place, kind: Option<AttachmentKind>) -> Result<Route, AttachmentRefusal> {
    match (place, kind) {
        (Place::SealedZone, _) => Err(AttachmentRefusal::SealedZone),
        (Place::EncryptedZone, _) => Ok(Route::Encrypted),
        (Place::Zone, Some(kind)) => Ok(Route::File(kind)),
        (Place::PicturesOnly, Some(_)) => Err(AttachmentRefusal::NotHere),
        (Place::Zone | Place::PicturesOnly, None) => Ok(Route::Picture),
    }
}

/// What an upload needs, whichever way it goes: the file, how it was staged, the
/// member's key and signer, where the composer was, and the target there with
/// its container.
type Sending = (
    web_sys::File,
    ImageAttachment,
    String,
    std::rc::Rc<dyn nostr_bbs_core::signer::Signer>,
    Destination,
    MediaTarget,
    String,
);

/// Send `it` the way `route` says: the only place where the ways part, so that
/// the choice cannot be passed over.
/// `tests/composer_browser.mjs` checks the composer's own call.
fn send_by<T>(
    route: Route,
    it: T,
    encrypted: impl FnOnce(T),
    file: impl FnOnce(T, AttachmentKind),
    picture: impl FnOnce(T),
) {
    match route {
        Route::Encrypted => encrypted(it),
        Route::File(kind) => file(it, kind),
        Route::Picture => picture(it),
    }
}

/// What a finished upload leaves the composer to do.
#[derive(Debug, PartialEq, Eq)]
enum Finished {
    /// Post the message with this link.
    Post(String),
    /// Post nothing, and say so; the draft and the staged file stay.
    Keep(Option<String>),
}

/// Wait for an upload begun for `started`, whose files are at the URLs it
/// yields (the one to post first), and decide what becomes of it. If the
/// composer is somewhere else by then nothing is posted, and the files are
/// removed again.
async fn finish_upload(
    started: Destination,
    upload: impl Future<Output = Result<Vec<String>, UploadError>>,
    here: impl Fn() -> Option<Destination>,
    remove: impl AsyncFn(&str),
) -> Finished {
    let result = upload.await;
    let stayed = still_there(&started, here().as_ref());
    match result {
        Ok(urls) if !stayed => {
            for url in &urls {
                // The object alone: the rest of an encrypted file's link is
                // its key.
                remove(url.split('#').next().unwrap_or(url)).await;
            }
            Finished::Keep(Some(MOVED_AWAY.into()))
        }
        Ok(urls) => match urls.into_iter().next() {
            Some(url) => Finished::Post(url),
            None => Finished::Keep(None),
        },
        Err(UploadError::Cancelled) => Finished::Keep((!stayed).then(|| MOVED_AWAY.into())),
        Err(UploadError::Failed(message)) => Finished::Keep(Some(message)),
    }
}

/// Run `cancel` whenever `destination` becomes another one.
fn cancel_on_move(destination: Signal<String>, cancel: impl Fn() + Send + Sync + 'static) {
    let before = StoredValue::new(destination.get_untracked());
    Effect::new_isomorphic(move |_| {
        let now = destination.get();
        if before.try_get_value().is_some_and(|b| b != now) {
            before.try_set_value(now);
            cancel();
        }
    });
}

/// Shown when it may not.
const MOVED_AWAY: &str = "The upload was cancelled because you opened another page. Nothing was \
     posted; your text and file are still here.";

/// Maximum message length in characters.
const MAX_CHARS: usize = 4096;

/// Storage slot for a pending one-shot `setTimeout` `Closure`, wrapped in
/// `SendWrapper` to satisfy `on_cleanup`'s `Send + Sync` bound on this
/// otherwise-`!Send` wasm-bindgen type. Re-assigning `Some(..)` drops
/// whatever closure was previously stored, so it never leaks via `.forget()`.
type PendingTimerClosure =
    StoredValue<Option<send_wrapper::SendWrapper<wasm_bindgen::closure::Closure<dyn FnMut()>>>>;

// -- Mention autocomplete ----------------------------------------------------
//
// Candidate sourcing, ranking, and the dropdown view live in
// `components/mention_autocomplete.rs`. This module owns only the
// textarea-side concerns: detecting the active `@<query>` token at the caret,
// driving the candidate signal (local sources first, network merge after),
// keyboard navigation, and splicing the chosen handle back into the textarea
// while stashing the pubkey for `["p", pubkey]` tag emission.

/// Max candidates shown in the dropdown.
const MENTION_LIMIT: usize = 10;

/// Round `idx` down to the nearest UTF-8 char boundary that is `<= idx`.
///
/// `caret_pos` arrives from the DOM's `selectionStart`, which counts UTF-16
/// code units, not bytes. When the textarea contains any multi-byte character
/// (e.g. the em-dash `—`, three bytes) before the caret, the raw value can land
/// *inside* a UTF-8 sequence. Slicing `&text[..caret_pos]` on a non-boundary
/// panics, and the panic aborts the WASM runtime — the whole app goes dead.
/// Flooring to a char boundary makes every downstream slice infallible.
fn floor_char_boundary(text: &str, idx: usize) -> usize {
    if idx >= text.len() {
        return text.len();
    }
    let mut i = idx;
    while i > 0 && !text.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Characters allowed inside a `@<query>` mention token.
///
/// Covers usernames (`a-z 0-9 _ -`), capitalised display-name typing
/// (`A-Z`), and NIP-05 handles (`. @`) so a user can begin typing any of the
/// labels the candidates expose. Whitespace always closes the token.
fn is_mention_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@')
}

/// Locate the `@<query>` token at or before `caret_pos` inside `text`.
///
/// Returns `Some((token_start, query))` where:
/// - `token_start` is the byte index of the leading `@`
/// - `query` is the text between that `@` and `caret_pos`
///
/// The query may be empty (the moment after `@` is typed) so the dropdown can
/// open immediately and offer the local roster. Returns `None` when there is
/// no active mention token (no `@`, `@` glued to a word, or whitespace in the
/// query).
fn detect_mention_token(text: &str, caret_pos: usize) -> Option<(usize, String)> {
    // `caret_pos` may be a UTF-16 offset that falls inside a multi-byte char;
    // floor it to a valid UTF-8 boundary before any byte slicing.
    let caret_pos = floor_char_boundary(text, caret_pos);
    let prefix = &text[..caret_pos];

    // Find the most recent `@` that begins a token (start-of-string or
    // whitespace before it). Scanning from the end lets a NIP-05-style query
    // ("alice@host") keep working: we anchor on the leading `@`.
    let mut at_pos = None;
    for (idx, _) in prefix.char_indices().rev() {
        if prefix.as_bytes()[idx] == b'@' {
            let starts_token = idx == 0
                || prefix[..idx]
                    .chars()
                    .last()
                    .map(|c| c.is_whitespace())
                    .unwrap_or(true);
            if starts_token {
                at_pos = Some(idx);
                break;
            }
        }
    }
    let at_pos = at_pos?;
    let query = &prefix[at_pos + 1..];
    // Whitespace closes the token; any non-mention char (e.g. punctuation that
    // is not part of a handle) also closes it.
    if query.contains(char::is_whitespace) {
        return None;
    }
    if !query.chars().all(is_mention_char) {
        return None;
    }
    Some((at_pos, query.to_string()))
}

/// Rich message input with markdown preview, emoji picker, character counter,
/// and `@`-mention autocomplete.
#[component]
pub(crate) fn MessageInput(
    /// Callback fired with the message text when the user sends.
    on_send: Callback<String>,
    /// Optional callback fired alongside `on_send` with the list of mentioned
    /// pubkeys collected from the autocomplete dropdown. Allows callers to
    /// emit `["p", pubkey]` event tags. Existing call sites that omit this
    /// prop receive only `on_send` and the autocomplete still works for the
    /// content-side replacement.
    #[prop(optional)]
    on_send_with_mentions: Option<Callback<(String, Vec<String>)>>,
    /// Placeholder text shown in the empty textarea.
    #[prop(default = "Type a message...")]
    placeholder: &'static str,
    /// Optional callback fired on every keystroke (for typing indicators).
    #[prop(optional)]
    on_typing: Option<Callback<()>>,
    /// Optional channel ID for draft persistence. When set, content is auto-saved
    /// to localStorage every 2 seconds and restored on mount.
    #[prop(optional, into)]
    channel_id: Option<String>,
    /// Optional callback fired when an image file is attached for upload.
    #[prop(optional)]
    on_image_attach: Option<Callback<web_sys::File>>,
    /// When `true`, the composer handles photo upload end-to-end: an attached
    /// image is compressed and uploaded to the user's pod (NIP-98) on send, and
    /// the resulting public URL is appended to the message content so it renders
    /// inline via `MediaEmbed`. This enables the paperclip affordance without the
    /// caller wiring `on_image_attach`. The two are independent: a caller may use
    /// either or both.
    #[prop(optional)]
    enable_image_upload: bool,
    /// Pod container for an attached image: the channel's zone container
    /// (`media/zones/<zone>`), from
    /// [`media_target_for_section`](crate::stores::zones::media_target_for_section).
    /// Omitted: `media/public` on a deployment without zones, and the upload is
    /// refused on one with zones (never silently public).
    #[prop(optional, into)]
    media_target: Option<Signal<crate::utils::restricted_media::MediaTarget>>,
    /// The topic or section a message goes to, as the page's route names it.
    /// The router keeps a page mounted when only its parameters change, so an
    /// upload can outlive the topic it was started in: it is cancelled when
    /// this changes, and its message is never sent anywhere else.
    #[prop(optional, into)]
    destination: Option<Signal<String>>,
    /// Optional initial textarea content. Used by the edit flow to pre-fill the
    /// composer with the post being edited. Existing call sites omit it and the
    /// composer opens empty (then restores any saved draft).
    #[prop(optional, into)]
    initial_content: Option<String>,
    /// When `true`, the send button renders as a "Save edit" action and the
    /// composer styling signals edit mode. Purely cosmetic — the publish path is
    /// the caller's responsibility via `on_send` / `on_send_with_mentions`.
    #[prop(optional)]
    is_editing: bool,
    /// Optional callback fired when the user cancels an in-progress edit
    /// (only rendered when `is_editing` is set).
    #[prop(optional)]
    on_cancel_edit: Option<Callback<()>>,
    /// Optional restore channel for failed sends. The send path publishes with
    /// an ack callback; when the relay rejects the message (OK=false, e.g.
    /// "zone access denied"), the caller pushes the original text here. The
    /// input re-fills the textarea so the user does not lose what they wrote.
    /// Omitting this prop preserves the legacy fire-and-forget clear behaviour.
    #[prop(optional)]
    restore_failed: Option<RwSignal<Option<String>>>,
) -> impl IntoView {
    let content = RwSignal::new(initial_content.clone().unwrap_or_default());
    let file_input_ref = NodeRef::<leptos::html::Input>::new();
    let attachment = RwSignal::new(Option::<ImageAttachment>::None);
    // The paperclip shows when EITHER the caller wants the raw file
    // (`on_image_attach`) OR the composer should upload it itself
    // (`enable_image_upload`).
    let has_image_support = on_image_attach.is_some() || enable_image_upload;
    // Tracks the self-contained pod upload triggered on send. `None` when idle,
    // `Some(true)` while uploading, `Some(false)` is unused (errors surface via
    // `upload_error`). Disables the send button while a photo is in flight.
    let uploading = RwSignal::new(false);
    let upload_error: RwSignal<Option<String>> = RwSignal::new(None);
    // Bytes sent / total of a running video or EPUB upload, 0.0..=1.0.
    let progress = RwSignal::new(0.0_f64);
    // The running upload's cancel handle (`SendWrapper`: `!Send` Rc inside).
    let upload_handle: StoredValue<Option<send_wrapper::SendWrapper<UploadHandle>>> =
        StoredValue::new(None);
    on_cleanup(move || {
        // Leaving mid-upload cancels it: nothing may land on a composer that
        // is gone, and an abandoned file must not stay on the pod.
        if let Some(Some(h)) = upload_handle.try_update_value(Option::take) {
            h.take().abort();
        }
    });
    // Where a message sent now would go.
    let going_to = move || -> Option<Destination> {
        Some(Destination {
            page: match destination {
                Some(d) => d.try_get_untracked()?,
                None => String::new(),
            },
            target: match media_target {
                Some(t) => t.try_get_untracked()?,
                None => crate::stores::zones::media_target_for_section(None),
            },
        })
    };
    if let Some(destination) = destination {
        cancel_on_move(destination, move || {
            if let Some(h) = upload_handle.try_get_value().flatten() {
                h.abort();
            }
        });
    }
    // What may be attached here (see `Place`). Whether the zone's key is held is
    // tracked, so a key that arrives while the composer is open counts.
    let zone_keys = crate::zone_crypto::store::try_use_zone_key_store();
    let place = Memo::new(move |_| {
        media_target
            .and_then(|t| {
                t.try_with(|t| {
                    Place::of(
                        t,
                        &crate::stores::zones::load_zones(),
                        crate::zone_crypto::encryption_enabled(),
                        |zone| {
                            zone_keys.is_some_and(|k| {
                                k.latest_tracked(zone).is_some()
                                    && matches!(k.current_send_key(zone), Ok(Some(_)))
                            })
                        },
                    )
                })
            })
            .unwrap_or(Place::PicturesOnly)
    });
    // Auth store captured in the component's reactive scope (Copy) so the send
    // callback can read pubkey/signer without re-entering context.
    let auth = use_auth();

    // Mention autocomplete state.
    let mention_open = RwSignal::new(false);
    let mention_query = RwSignal::new(String::new());
    let mention_token_start = RwSignal::new(0usize);
    let mention_candidates: RwSignal<Vec<MentionCandidate>> = RwSignal::new(Vec::new());
    let mention_active_idx = RwSignal::new(0usize);
    let mention_seq = RwSignal::new(0u32);
    let mention_debounce: RwSignal<Option<i32>> = RwSignal::new(None);
    // Pubkeys selected via the autocomplete dropdown — passed through to
    // `on_send_with_mentions` so callers can build `["p", pubkey]` tags.
    let selected_mentions: RwSignal<Vec<(String, String)>> = RwSignal::new(Vec::new());

    // -- Draft persistence ------------------------------------------------
    // Per signed-in identity: no drafts are kept while signed out or locked,
    // and a draft is written only while the identity that typed it is still
    // the one signed in.
    let draft_owner = move || {
        auth.state().with_untracked(|s| {
            crate::zone_crypto::key_owner::owner_from_auth(s.is_authenticated, s.pubkey.as_deref())
        })
    };
    let owner_at_open = draft_owner();
    let cid_for_draft = channel_id.clone();
    let has_draft = Memo::new({
        let cid = channel_id.clone();
        move |_| {
            if cid.is_none() {
                return false;
            }
            !content.get().trim().is_empty()
        }
    });

    if let (Some(cid), Some(owner)) = (channel_id.as_ref(), owner_at_open.as_ref()) {
        if let Some(draft) = load_draft(owner, cid) {
            content.set(draft);
        }
    }

    let draft_timer: RwSignal<Option<i32>> = RwSignal::new(None);
    // Holds the pending draft-save `Closure` so it can be dropped (instead of
    // leaked via `.forget()`) once it fires or the component unmounts.
    // Re-assigning `Some(..)` drops whatever closure was previously stored.
    let draft_closure: PendingTimerClosure = StoredValue::new(None);
    let schedule_draft_save = {
        let cid = channel_id.clone();
        move || {
            let Some(ref cid) = cid else { return };
            if let Some(tid) = draft_timer.get_untracked() {
                if let Some(w) = web_sys::window() {
                    w.clear_timeout_with_handle(tid);
                }
            }
            let cid_inner = cid.clone();
            let owner = owner_at_open.clone();
            let cb = wasm_bindgen::closure::Closure::wrap(Box::new(move || {
                let Some(owner) = owner
                    .as_ref()
                    .filter(|o| draft_owner().as_ref() == Some(*o))
                else {
                    return;
                };
                let text = content.get_untracked();
                save_draft(owner, &cid_inner, &text);
            }) as Box<dyn FnMut()>);
            if let Some(w) = web_sys::window() {
                if let Ok(tid) = w.set_timeout_with_callback_and_timeout_and_arguments_0(
                    cb.as_ref().unchecked_ref(),
                    2000,
                ) {
                    draft_timer.set(Some(tid));
                }
            }
            draft_closure.set_value(Some(send_wrapper::SendWrapper::new(cb)));
        }
    };

    let show_preview = RwSignal::new(false);
    let show_emoji = RwSignal::new(false);
    let emoji_trigger_ref = NodeRef::<leptos::html::Button>::new();
    let textarea_ref = NodeRef::<leptos::html::Textarea>::new();

    // Restore-on-failure: when the send path reports a rejected publish, it
    // pushes the failed text here, so nothing is silently lost.
    if let Some(restore) = restore_failed {
        let untouched = initial_content.clone().unwrap_or_default();
        Effect::new(move |_| {
            if let Some(failed) = restore.get() {
                content.update(|now| *now = with_unsent(now, &untouched, failed));
                restore.set(None);
            }
        });
    }

    let char_count = move || content.get().len();
    let is_empty = move || content.get().trim().is_empty() && attachment.get().is_none();
    let is_over_limit = move || char_count() > MAX_CHARS;

    let resize_textarea = move || {
        if let Some(el) = textarea_ref.get() {
            let el: web_sys::HtmlElement = el.into();
            el.style().set_property("height", "auto").ok();
            let scroll_h = el.scroll_height();
            let clamped = scroll_h.clamp(44, 200);
            el.style()
                .set_property("height", &format!("{}px", clamped))
                .ok();
        }
    };

    // When opened with pre-filled content (edit flow), size the textarea to fit
    // once it is mounted. Runs once: the guard returns early after the resize.
    if initial_content.is_some() {
        Effect::new(move |ran: Option<bool>| {
            if ran == Some(true) {
                return true;
            }
            if textarea_ref.get().is_some() {
                resize_textarea();
                true
            } else {
                false
            }
        });
    }

    // -- Mention autocomplete: token detection + debounced fetch ----------
    //
    // Two-stage resolution so `@mention` works even when the relay search
    // endpoint is empty or undeployed:
    //   1. Seed the dropdown synchronously from the LOCAL sources (read-only
    //      ProfileCache + known-users seed). This is what makes typing `@junk`
    //      surface `junkiejarvis` (pubkey 2de44d…) with no network at all.
    //   2. Debounce-fetch the relay search endpoint and merge richer results
    //      in, preferring network records but never dropping a local match.
    //
    // `local` is computed by the caller inside a reactive scope (so it
    // subscribes to the ProfileCache) and threaded through here.
    // Holds the pending mention-search debounce `Closure`, mirroring
    // `draft_closure` above: dropped (not leaked) on the next debounce reset
    // and on component cleanup.
    let mention_closure: PendingTimerClosure = StoredValue::new(None);
    let trigger_mention_search = move |query: String, local: Vec<MentionCandidate>| {
        // Cancel any previous pending network fetch.
        if let Some(h) = mention_debounce.get_untracked() {
            if let Some(w) = web_sys::window() {
                w.clear_timeout_with_handle(h);
            }
            mention_debounce.set(None);
        }

        // Stage 1: show local candidates immediately.
        mention_candidates.set(local.clone());
        mention_active_idx.set(0);

        // Below the network-search threshold we rely on local sources only.
        if query.len() < NETWORK_SEARCH_MIN_LEN {
            return;
        }

        let seq_now = mention_seq.get_untracked().wrapping_add(1);
        mention_seq.set(seq_now);

        let cb = wasm_bindgen::closure::Closure::wrap(Box::new(move || {
            let q = mention_query.get_untracked();
            if q.len() < NETWORK_SEARCH_MIN_LEN {
                return;
            }
            let q_for_fetch = q.clone();
            let local_for_merge = local.clone();
            spawn_local(async move {
                // `search_profiles` degrades to an empty list on any failure,
                // so the local candidates remain in place if the relay is down.
                let network = search_profiles(&q_for_fetch, MENTION_LIMIT).await;
                if mention_seq.get_untracked() == seq_now {
                    let merged = merge_candidates(network, local_for_merge.clone(), MENTION_LIMIT);
                    mention_candidates.set(merged);
                    mention_active_idx.set(0);
                }
            });
        }) as Box<dyn FnMut()>);

        if let Some(w) = web_sys::window() {
            if let Ok(h) = w.set_timeout_with_callback_and_timeout_and_arguments_0(
                cb.as_ref().unchecked_ref(),
                200,
            ) {
                mention_debounce.set(Some(h));
            }
        }
        mention_closure.set_value(Some(send_wrapper::SendWrapper::new(cb)));
    };

    // Both `schedule_draft_save` and `trigger_mention_search` leave a pending
    // `setTimeout` running against `content`/`mention_*` signals that belong
    // to this component's reactive scope. If the composer unmounts (message
    // sent, edit cancelled, channel switched) before either timer fires, the
    // callback runs against disposed signals. Clear both outstanding timers
    // on cleanup so nothing fires post-unmount.
    on_cleanup(move || {
        if let Some(w) = web_sys::window() {
            if let Some(tid) = draft_timer.get_untracked() {
                w.clear_timeout_with_handle(tid);
            }
            if let Some(h) = mention_debounce.get_untracked() {
                w.clear_timeout_with_handle(h);
            }
        }
        draft_closure.set_value(None);
        mention_closure.set_value(None);
    });

    let update_mention_state = move || {
        let Some(el) = textarea_ref.get_untracked() else {
            return;
        };
        let el: web_sys::HtmlTextAreaElement = el;
        let caret = el.selection_start().ok().flatten().unwrap_or(0) as usize;
        let text = content.get_untracked();
        match detect_mention_token(&text, caret) {
            Some((start, query)) => {
                mention_token_start.set(start);
                mention_query.set(query.clone());
                mention_open.set(true);
                // Compute local candidates here (reactive scope -> subscribes
                // to ProfileCache) and thread them into the search trigger.
                let local = local_candidates(&query, MENTION_LIMIT);
                trigger_mention_search(query, local);
            }
            None => {
                mention_open.set(false);
                mention_candidates.set(Vec::new());
                mention_query.set(String::new());
            }
        }
    };

    let draft_saver = StoredValue::new(schedule_draft_save.clone());
    let on_input = Callback::new(move |ev: leptos::ev::Event| {
        let target = ev.target().unwrap();
        let textarea: web_sys::HtmlTextAreaElement = target.unchecked_into();
        content.set(textarea.value());
        resize_textarea();
        if let Some(cb) = on_typing {
            cb.run(());
        }
        draft_saver.with_value(|f| f());
        update_mention_state();
    });

    // Selecting a candidate from the dropdown — replace the @<query> token
    // with @<candidate.handle> in the textarea and stash the pubkey so the
    // send path can emit a ["p", pubkey] tag on the kind-42 event.
    let select_candidate = Callback::new(move |c: MentionCandidate| {
        let start = mention_token_start.get_untracked();
        let mut text = content.get_untracked();
        // `start` indexes the `@`; bail if it is stale (content shrank) or no
        // longer lands on a char boundary (defensive — it always should).
        if start >= text.len() || !text.is_char_boundary(start) {
            return;
        }
        // Replace from `start` through the current end of the token. The token
        // ends at the first char that cannot belong to a mention.
        let after_at = &text[start + 1..];
        let token_len = after_at
            .chars()
            .take_while(|c| is_mention_char(*c))
            .map(char::len_utf8)
            .sum::<usize>();
        let token_end = start + 1 + token_len;
        // Splice the handle. Strip whitespace from the handle so the inserted
        // token stays a single mention (display names may contain spaces).
        let handle = c.handle();
        let safe_handle: String = handle.chars().filter(|c| !c.is_whitespace()).collect();
        let safe_handle = if safe_handle.is_empty() {
            crate::utils::Abbrev::Name.apply(&c.pubkey)
        } else {
            safe_handle
        };
        let replacement = format!("@{} ", safe_handle);
        text.replace_range(start..token_end, &replacement);
        content.set(text);
        // Track the (handle, pubkey) pair. `do_send` filters this list against
        // the final text so a backspaced-away mention drops its p-tag.
        selected_mentions.update(|v| {
            if !v.iter().any(|(_, pk)| pk == &c.pubkey) {
                v.push((safe_handle.clone(), c.pubkey.clone()));
            }
        });
        // Place caret after the replacement.
        if let Some(el) = textarea_ref.get_untracked() {
            let el: web_sys::HtmlTextAreaElement = el;
            let new_pos = (start + replacement.len()) as u32;
            let _ = el.set_selection_range(new_pos, new_pos);
            let _ = el.focus();
        }
        mention_open.set(false);
        mention_candidates.set(Vec::new());
        mention_query.set(String::new());
    });

    // Keyboard path: resolve the highlighted row to its candidate, then select.
    let select_active = move || {
        let idx = mention_active_idx.get_untracked();
        if let Some(c) = mention_candidates.get_untracked().get(idx).cloned() {
            select_candidate.run(c);
        }
    };

    let cid_for_clear = StoredValue::new(cid_for_draft.clone());

    // Emit `text` through the send callbacks (filtering mentions to those still
    // present) and reset the composer. Shared by the synchronous send path and
    // the async upload-then-send path so both behave identically post-send.
    let finalize_send = Callback::new(move |text: String| {
        let text = text.trim().to_string();
        if text.len() > MAX_CHARS {
            // Over the limit once the image link was appended: keep the text
            // in the composer (draft included) and say so, rather than drop
            // the message and the draft on the floor.
            content.set(text);
            upload_error.set(Some(format!(
                "Message is over {MAX_CHARS} characters with the image link; shorten it and send again"
            )));
            return;
        }
        if !text.is_empty() {
            // Determine which selected mentions actually appear in the final text
            // (the user may have backspaced past one).
            let mentions = selected_mentions.get_untracked();
            let active_pubkeys: Vec<String> = mentions
                .iter()
                .filter(|(handle, _)| text.contains(&format!("@{}", handle)))
                .map(|(_, pk)| pk.clone())
                .collect();

            if let Some(cb) = on_send_with_mentions {
                cb.run((text.clone(), active_pubkeys));
            }
            on_send.run(text);
        }
        content.set(String::new());
        selected_mentions.set(Vec::new());
        mention_open.set(false);
        show_preview.set(false);
        cid_for_clear.with_value(|cid_opt| {
            if let (Some(cid), Some(owner)) = (cid_opt.as_ref(), draft_owner()) {
                clear_draft(&owner, cid);
            }
        });
        if let Some(el) = textarea_ref.get() {
            let el: web_sys::HtmlElement = el.into();
            el.style().set_property("height", "auto").ok();
        }
    });

    let settle = move |finished: Finished| {
        uploading.try_set(false);
        match finished {
            Finished::Post(url) => {
                attachment.try_set(None);
                if let Some(text) = content.try_get_untracked() {
                    finalize_send.run(with_link(&text, &url));
                }
            }
            Finished::Keep(Some(message)) => {
                upload_error.try_set(Some(message));
            }
            Finished::Keep(None) => {}
        }
    };

    let do_send = Callback::new(move |()| {
        let att = attachment.get_untracked();

        // Legacy raw-file path: hand the caller the File for its own upload.
        if let Some(ref a) = att {
            if let Some(cb) = on_image_attach {
                cb.run(a.file.clone());
            }
        }

        let text = content.get_untracked();

        // Self-contained upload path: compress + upload the attachment to the
        // user's pod, append the public URL to the content, then send. The URL
        // is detected as media by `MediaEmbed`, so the photo renders inline.
        if enable_image_upload {
            if let Some(a) = att {
                let file = a.file.clone();
                let kind = a.kind;
                // Staging refused this already; checked again here so nothing
                // is ever uploaded in clear to an encrypted zone.
                let route = match route(place.get_untracked(), kind) {
                    Ok(route) => route,
                    Err(refusal) => {
                        upload_error.set(Some(refusal.message()));
                        return;
                    }
                };
                let pk = match auth.pubkey().get_untracked() {
                    Some(p) if !p.is_empty() => p,
                    _ => {
                        upload_error.set(Some("Sign in to attach a photo".into()));
                        return;
                    }
                };
                let signer = match auth.get_signer() {
                    Some(s) => s,
                    None => {
                        upload_error.set(Some("No signing key available".into()));
                        return;
                    }
                };
                let Some(started) = going_to() else {
                    return;
                };
                let target = started.target.clone();
                let Some(container) = target.container_path() else {
                    upload_error.set(Some(
                        "This section is not in a zone, so images cannot be attached here".into(),
                    ));
                    return;
                };
                upload_error.set(None);
                uploading.set(true);
                // Where a video, an EPUB or any encrypted upload ends.
                let done = move |finished: Finished| {
                    // A composer that unmounted meanwhile has aborted the
                    // request; nothing below may touch it.
                    if attachment.try_get_untracked().is_none() {
                        return;
                    }
                    upload_handle.try_set_value(None);
                    progress.try_set(0.0);
                    settle(finished);
                };
                let on_progress = move |loaded: f64, total: f64| {
                    if total > 0.0 {
                        progress.try_set((loaded / total).clamp(0.0, 1.0));
                    }
                };
                let encrypted = move |(file, a, pk, signer, started, _, container): Sending| {
                    let uploader = signer.clone();
                    progress.set(0.0);
                    spawn_local(async move {
                        let upload = async {
                            // A picture is still resized, which also drops the
                            // camera's metadata, and is a JPEG afterwards.
                            let (body, name) = if kind.is_some() {
                                (web_sys::Blob::from(file), a.name)
                            } else {
                                let small = compress_image_default(&file).await.map_err(|e| {
                                    UploadError::Failed(format!("Compression failed: {e}"))
                                })?;
                                if small.size() as u64 > PICTURE_MAX_BYTES {
                                    let refusal = AttachmentRefusal::PictureTooLarge;
                                    return Err(UploadError::Failed(refusal.message()));
                                }
                                (small, jpeg_name(&a.name))
                            };
                            // Left while the picture was resized: nothing to
                            // abort yet, so nothing is sent.
                            if !still_there(&started, going_to().as_ref()) {
                                return Err(UploadError::Cancelled);
                            }
                            let to = (pk.as_str(), container.as_str());
                            let (handle, upload) =
                                upload_sealed_xhr(&body, &name, kind, to, signer, on_progress);
                            upload_handle
                                .try_set_value(Some(send_wrapper::SendWrapper::new(handle)));
                            upload.await.map(|url| vec![url])
                        };
                        let discard =
                            async |url: &str| discard_upload(url, uploader.as_ref()).await;
                        done(finish_upload(started.clone(), upload, going_to, discard).await);
                    });
                };
                let plain = move |(file, a, pk, signer, started, _, container): Sending, kind| {
                    let uploader = signer.clone();
                    // Video or EPUB: PUT the File as it is, with progress. The
                    // name is stamped now, so a retry after a cancel or a
                    // failure never reuses a name the first try may have made.
                    progress.set(0.0);
                    let url = attachment_upload_url(&a.name, kind, &pk, &container, None);
                    let (handle, upload) = upload_file_xhr(&file, &url, kind, signer, on_progress);
                    upload_handle.set_value(Some(send_wrapper::SendWrapper::new(handle)));
                    spawn_local(async move {
                        let discard =
                            async |url: &str| discard_upload(url, uploader.as_ref()).await;
                        let upload = async { upload.await.map(|url| vec![url]) };
                        done(finish_upload(started, upload, going_to, discard).await);
                    });
                };
                let picture = move |(file, _, pk, signer, started, target, _): Sending| {
                    spawn_local(async move {
                        let upload = async {
                            let failed = |what: &str, e: String| {
                                UploadError::Failed(format!("{what} failed: {e}"))
                            };
                            let compressed = compress_image_default(&file)
                                .await
                                .map_err(|e| failed("Compression", e))?;
                            let thumbnail = generate_thumbnail(&file)
                                .await
                                .map_err(|e| failed("Thumbnail", e))?;
                            let (image_url, thumb_url) = upload_image_with_thumbnail_signer(
                                &compressed,
                                &thumbnail,
                                &file.name(),
                                &pk,
                                signer.as_ref(),
                                &target,
                            )
                            .await
                            .map_err(|e| failed("Upload", e))?;
                            Ok(vec![image_url, thumb_url])
                        };
                        // Only zone objects can be removed; a public one stays.
                        let discard = async |url: &str| discard_upload(url, signer.as_ref()).await;
                        settle(finish_upload(started, upload, going_to, discard).await);
                    });
                };
                let it = (file, a, pk, signer, started, target, container);
                send_by(route, it, encrypted, plain, picture);
                return;
            }
        }

        // No upload pending — clear any legacy attachment preview and send the
        // text immediately.
        attachment.set(None);
        finalize_send.run(text);
    });

    let on_keydown = Callback::new(move |ev: leptos::ev::KeyboardEvent| {
        // `is_send_shortcut` decides; the mention picker below still takes a
        // plain Enter to choose a candidate.
        let key = ev.key();
        if mention_open.get_untracked() {
            let len = mention_candidates.get_untracked().len();
            if len > 0 {
                match key.as_str() {
                    "ArrowDown" => {
                        ev.prevent_default();
                        mention_active_idx.update(|i| *i = (*i + 1) % len);
                        return;
                    }
                    "ArrowUp" => {
                        ev.prevent_default();
                        mention_active_idx.update(|i| *i = if *i == 0 { len - 1 } else { *i - 1 });
                        return;
                    }
                    "Enter" | "Tab" => {
                        ev.prevent_default();
                        select_active();
                        return;
                    }
                    "Escape" => {
                        ev.prevent_default();
                        mention_open.set(false);
                        return;
                    }
                    _ => {}
                }
            } else if key == "Escape" {
                ev.prevent_default();
                mention_open.set(false);
                return;
            }
        }
        // Plain Enter (and Shift+Enter) insert a new line, as in any textarea;
        // Ctrl+Enter, or Cmd+Enter on macOS, sends. Keys pressed while an IME
        // is composing never send.
        if is_send_shortcut(&key, ev.ctrl_key(), ev.meta_key(), ev.is_composing()) {
            ev.prevent_default();
            // The Send button's own guards: an over-limit draft or a pending
            // upload is not sent, and must not be wiped by the clear that
            // follows a send either.
            if is_empty() || is_over_limit() || uploading.get_untracked() {
                return;
            }
            do_send.run(());
        }
    });

    let insert_emoji = move |emoji: String| {
        content.update(|c| c.push_str(&emoji));
        show_emoji.set(false);
        if let Some(el) = textarea_ref.get() {
            let el: web_sys::HtmlElement = el.into();
            let _ = el.focus();
        }
    };

    let refuse = move |refusal: AttachmentRefusal| {
        upload_error.try_set(Some(refusal.message()));
    };
    // Bumped by every pick, so a slow read never replaces a later choice.
    let pick = StoredValue::new(0_u32);

    // Stage a file as the pending attachment: judged, then uploaded on send.
    // One path for the file picker, paste and drag-and-drop, and every refusal
    // is shown. A picture is previewed through a data URL; a video or EPUB is
    // staged once its first bytes are what its name says.
    let stage_file = move |file: web_sys::File| {
        if uploading.get_untracked() {
            refuse(AttachmentRefusal::Busy);
            return;
        }
        let this_pick = pick.get_value().wrapping_add(1);
        pick.set_value(this_pick);
        let is_current = move || pick.try_get_value() == Some(this_pick);
        let fname = file.name();
        let size = file.size() as u64;
        let accepted = match judge_file(&fname, &file.type_(), size, place.get_untracked()) {
            Ok(a) => a,
            Err(refusal) => {
                refuse(refusal);
                return;
            }
        };
        upload_error.set(None);
        if let Accepted::File(kind) = accepted {
            spawn_local(async move {
                let head = read_file_head(&file, MAGIC_HEAD_BYTES).await;
                if !is_current() {
                    return;
                }
                match head {
                    Err(message) => {
                        upload_error.try_set(Some(message));
                    }
                    Ok(head) => match check_contents(kind, &head) {
                        Err(refusal) => refuse(refusal),
                        Ok(()) => {
                            attachment.try_set(Some(ImageAttachment {
                                file,
                                data_url: String::new(),
                                name: fname,
                                kind: Some(kind),
                                size,
                            }));
                        }
                    },
                }
            });
            return;
        }
        let Ok(reader) = web_sys::FileReader::new() else {
            refuse(AttachmentRefusal::Unreadable);
            return;
        };
        let file_clone = file.clone();
        let onload = wasm_bindgen::closure::Closure::once_into_js(move |ev: web_sys::Event| {
            if !is_current() {
                return;
            }
            let data_url = ev
                .target()
                .and_then(|t| t.dyn_into::<web_sys::FileReader>().ok())
                .and_then(|r| r.result().ok())
                .and_then(|v| v.as_string());
            match data_url {
                // `try_set`: the composer may have gone while the file was read.
                Some(data_url) => {
                    attachment.try_set(Some(ImageAttachment {
                        file: file_clone,
                        data_url,
                        name: fname,
                        kind: None,
                        size,
                    }));
                }
                None => refuse(AttachmentRefusal::Unreadable),
            }
        });
        // `loadend` fires after a success and after a failure alike.
        reader.set_onloadend(Some(onload.unchecked_ref()));
        if reader.read_as_data_url(&file).is_err() {
            refuse(AttachmentRefusal::Unreadable);
        }
    };

    // Take what a paste or drop carried; `true` when it was a file.
    let take_incoming = move |incoming: Incoming<web_sys::File>| match incoming {
        Incoming::Nothing => false,
        Incoming::File(file) => {
            stage_file(file);
            true
        }
        Incoming::Several => {
            refuse(AttachmentRefusal::SeveralFiles);
            true
        }
    };

    let on_image_selected = move |ev: leptos::ev::Event| {
        let input: web_sys::HtmlInputElement = ev.target().unwrap().unchecked_into();
        if let Some(file) = input.files().and_then(|files| files.get(0)) {
            stage_file(file);
        }
        input.set_value("");
    };

    // Paste-to-attach: a file on the clipboard (a screenshot, a copied
    // picture, a copied book) becomes the pending attachment, or is refused
    // aloud. A text paste is left to the browser, so the default is only
    // cancelled when there was a file.
    let on_paste = move |ev: web_sys::Event| {
        if !has_image_support {
            return;
        }
        // Leptos types `paste` as a plain Event (ClipboardEvent is unstable
        // upstream); the clipboard is only reachable through the real type.
        let Some(ev) = ev.dyn_ref::<web_sys::ClipboardEvent>() else {
            return;
        };
        if take_incoming(pasted_file(ev)) {
            ev.prevent_default();
        }
    };

    // Drag-and-drop onto the composer. Without the `dragover` cancel the
    // browser opens a dropped file in place of the page. Dragged text is left
    // to the textarea.
    let drags_files = |ev: &web_sys::DragEvent| {
        ev.data_transfer()
            .is_some_and(|dt| dt.types().includes(&"Files".into(), 0))
    };
    let on_dragover = move |ev: web_sys::DragEvent| {
        if has_image_support && drags_files(&ev) {
            ev.prevent_default();
        }
    };
    let on_drop = move |ev: web_sys::DragEvent| {
        if !has_image_support || !drags_files(&ev) {
            return;
        }
        ev.prevent_default();
        let files = ev.data_transfer().map(|dt| transfer_files(&dt));
        if !take_incoming(choose_file(files.unwrap_or_default(), false)) {
            // A folder, or a file the browser would not hand over.
            refuse(AttachmentRefusal::Unreadable);
        }
    };

    let open_file_picker = move |_| {
        if let Some(el) = file_input_ref.get() {
            let el: web_sys::HtmlElement = el.into();
            el.click();
        }
    };

    let clear_attachment = move |_| {
        // A read still in progress must not bring the file back.
        pick.update_value(|p| *p = p.wrapping_add(1));
        attachment.set(None);
    };

    // Cancel a running upload: aborts the request and keeps the draft text and
    // the staged file, so Send can be pressed again.
    let cancel_upload = move |_| {
        if let Some(h) = upload_handle.try_get_value().flatten() {
            h.abort();
        }
    };

    let preview_html = move || {
        let raw = content.get();
        if raw.trim().is_empty() {
            return "<p class=\"text-gray-500 italic\">Nothing to preview</p>".to_string();
        }
        crate::utils::sanitize::sanitize_markdown(&raw)
    };

    let counter_class = move || {
        let count = char_count();
        if count > MAX_CHARS {
            "text-xs text-red-400 font-medium"
        } else if count > MAX_CHARS - 200 {
            "text-xs text-amber-400"
        } else {
            "text-xs text-gray-500"
        }
    };

    view! {
        <div class="glass-card p-3 rounded-2xl relative" on:dragover=on_dragover on:drop=on_drop>
            // Edit-mode banner with a cancel affordance.
            {is_editing.then(|| view! {
                <div class="mb-2 flex items-center justify-between gap-2 px-1">
                    <span class="text-xs text-amber-400 flex items-center gap-1.5">
                        <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                            <path d="M11 4H4a2 2 0 00-2 2v14a2 2 0 002 2h14a2 2 0 002-2v-7" stroke-linecap="round" stroke-linejoin="round"/>
                            <path d="M18.5 2.5a2.121 2.121 0 013 3L12 15l-4 1 1-4 9.5-9.5z" stroke-linecap="round" stroke-linejoin="round"/>
                        </svg>
                        "Editing post"
                    </span>
                    {on_cancel_edit.map(|cb| view! {
                        <button
                            class="text-xs text-gray-400 hover:text-white underline"
                            on:click=move |_| cb.run(())
                        >
                            "Cancel"
                        </button>
                    })}
                </div>
            })}

            // Upload error (self-contained photo upload path).
            {move || upload_error.get().map(|e| view! {
                <div role="alert" class="mb-2 px-3 py-2 bg-red-500/10 border border-red-500/30 rounded-lg text-xs text-red-400">
                    {e}
                </div>
            })}

            // Hidden file input for image attachment
            {if has_image_support {
                Some(view! {
                    <input
                        node_ref=file_input_ref
                        type="file"
                        accept=move || place.get().accept()
                        class="hidden"
                        on:change=on_image_selected
                    />
                })
            } else {
                None
            }}

            // Image attachment preview
            {move || {
                attachment.get().map(|att| {
                    let kind = att.kind;
                    // A video, an EPUB and any encrypted upload report progress
                    // and can be cancelled.
                    let cancellable = move || {
                        uploading.try_get().unwrap_or(false)
                            && (kind.is_some()
                                || place.try_get() == Some(Place::EncryptedZone))
                    };
                    let size_text = format_size(att.size);
                    let name = att.name.clone();
                    let data_url = att.data_url.clone();
                    view! {
                        <div class="mb-2 flex items-start gap-2 p-2 bg-gray-800/60 rounded-xl border border-gray-700/50">
                            {match kind {
                                None => view! {
                                    <img
                                        src=data_url
                                        alt="Attachment preview"
                                        class="w-16 h-16 object-cover rounded-lg border border-gray-600/50"
                                    />
                                }
                                .into_any(),
                                Some(k) => view! {
                                    <div
                                        class="w-16 h-16 flex items-center justify-center rounded-lg border border-gray-600/50 text-amber-400 flex-shrink-0"
                                        aria-hidden="true"
                                    >
                                        <svg class="w-7 h-7" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
                                            {if k.is_video() {
                                                view! { <path d="M8 5v14l11-7z" stroke-linejoin="round"/> }.into_any()
                                            } else {
                                                view! {
                                                    <path d="M4 19.5A2.5 2.5 0 016.5 17H20" stroke-linecap="round" stroke-linejoin="round"/>
                                                    <path d="M6.5 2H20v20H6.5A2.5 2.5 0 014 19.5v-15A2.5 2.5 0 016.5 2z" stroke-linecap="round" stroke-linejoin="round"/>
                                                }
                                                .into_any()
                                            }}
                                        </svg>
                                    </div>
                                }
                                .into_any(),
                            }}
                            <div class="flex-1 min-w-0">
                                <p class="text-xs text-gray-400 truncate">{name}</p>
                                {match kind {
                                    None => view! {
                                        <p class="text-[10px] text-gray-600">"Will be compressed & uploaded"</p>
                                    }
                                    .into_any(),
                                    Some(k) => view! {
                                        <p class="text-[10px] text-gray-500">{size_text}</p>
                                        {k.is_video().then(|| view! {
                                            <p class="text-[10px] text-gray-500">{VIDEO_LIFETIME_NOTE}</p>
                                        })}
                                    }
                                    .into_any(),
                                }}
                                {move || (place.get() == Place::EncryptedZone).then(|| view! {
                                    <p class="text-[10px] text-gray-500">{ENCRYPTED_ATTACHMENT_NOTE}</p>
                                })}
                                        <Show when=move || cancellable()>
                                            <div
                                                class="mt-1 h-1.5 w-full rounded bg-gray-700 overflow-hidden"
                                                role="progressbar"
                                                aria-valuemin="0"
                                                aria-valuemax="100"
                                                aria-valuenow=move || (progress.try_get().unwrap_or(0.0) * 100.0).round() as i32
                                            >
                                                <div
                                                    class="h-full bg-amber-500"
                                                    style=move || format!("width: {:.0}%", progress.try_get().unwrap_or(0.0) * 100.0)
                                                ></div>
                                            </div>
                                        </Show>
                            </div>
                            {move || {
                                if cancellable() {
                                    view! {
                                        <button
                                            type="button"
                                            class="px-2 py-1 text-xs text-gray-300 hover:text-red-400 border border-gray-600/50 rounded-md flex-shrink-0"
                                            on:click=cancel_upload
                                        >
                                            "Cancel"
                                        </button>
                                    }
                                    .into_any()
                                } else {
                                    view! {
                                        <button
                                            class="p-1 text-gray-500 hover:text-red-400 transition-colors flex-shrink-0"
                                            on:click=clear_attachment
                                            title="Remove attachment"
                                        >
                                            <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                                <line x1="18" y1="6" x2="6" y2="18" stroke-linecap="round"/>
                                                <line x1="6" y1="6" x2="18" y2="18" stroke-linecap="round"/>
                                            </svg>
                                        </button>
                                    }
                                    .into_any()
                                }
                            }}
                        </div>
                    }
                })
            }}

            // Preview area
            <Show when=move || show_preview.get()>
                <div class="mb-2 p-3 bg-gray-800/60 rounded-xl border border-gray-700/50 max-h-48 overflow-y-auto">
                    <div
                        class="prose prose-invert prose-sm max-w-none text-gray-200"
                        inner_html=preview_html
                    />
                </div>
            </Show>

            // Textarea
            <Show when=move || !show_preview.get()>
                <div class="relative">
                    <textarea
                        node_ref=textarea_ref
                        class="w-full bg-transparent text-white placeholder-gray-500 resize-none focus:outline-none focus:ring-1 focus:ring-amber-400 rounded-xl p-3 text-sm leading-relaxed min-h-[44px] max-h-[200px]"
                        placeholder=placeholder
                        prop:value=move || content.get()
                        // Read-only while a file uploads: the message is sent,
                        // and the box cleared, when the upload ends.
                        readonly=move || uploading.get()
                        on:input=move |ev| on_input.run(ev)
                        on:keydown=move |ev| on_keydown.run(ev)
                        on:paste=on_paste
                        on:click=move |_| update_mention_state()
                        on:keyup=move |ev: leptos::ev::KeyboardEvent| {
                            // Update token detection on caret-moving keys (left/right/home/end).
                            match ev.key().as_str() {
                                "ArrowLeft" | "ArrowRight" | "Home" | "End" => update_mention_state(),
                                _ => {}
                            }
                        }
                        rows="1"
                        aria-label="Message input"
                        aria-multiline="true"
                    />

                    // Mention autocomplete dropdown (view + ranking live in
                    // components/mention_autocomplete.rs).
                    <MentionAutocomplete
                        open=mention_open
                        query=mention_query
                        candidates=mention_candidates
                        active_idx=mention_active_idx
                        on_select=select_candidate
                    />
                </div>
            </Show>

            // Bottom toolbar
            <div class="flex items-center justify-between mt-1.5 px-1">
                <div class="flex items-center gap-1">
                    <button
                        class=move || {
                            if show_preview.get() {
                                "p-1.5 rounded-lg text-amber-400 bg-amber-400/10 transition-colors"
                            } else {
                                "p-1.5 rounded-lg text-gray-500 hover:text-gray-300 hover:bg-gray-700/50 transition-colors"
                            }
                        }
                        on:click=move |_| show_preview.update(|v| *v = !*v)
                        title="Toggle markdown preview"
                    >
                        // Eye icon — unmistakably "preview/view", so it is not
                        // confused with the image-attach button (which is a photo
                        // glyph). The old rectangle read as a picture frame and sent
                        // users hunting for image-attach to the empty preview pane.
                        <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                            <path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7-11-7-11-7z" stroke-linecap="round" stroke-linejoin="round"/>
                            <circle cx="12" cy="12" r="3"/>
                        </svg>
                    </button>

                    <div class="relative">
                        <button
                            class=move || {
                                if show_emoji.get() {
                                    "p-1.5 rounded-lg text-amber-400 bg-amber-400/10 transition-colors"
                                } else {
                                    "p-1.5 rounded-lg text-gray-500 hover:text-gray-300 hover:bg-gray-700/50 transition-colors"
                                }
                            }
                            node_ref=emoji_trigger_ref
                            on:click=move |_| show_emoji.update(|v| *v = !*v)
                            title="Emoji picker"
                            aria-label="Emoji picker"
                            aria-haspopup="dialog"
                            aria-expanded=move || if show_emoji.get() { "true" } else { "false" }
                        >
                            <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                <circle cx="12" cy="12" r="10"/>
                                <path d="M8 14s1.5 2 4 2 4-2 4-2" stroke-linecap="round"/>
                                <line x1="9" y1="9" x2="9.01" y2="9"/>
                                <line x1="15" y1="9" x2="15.01" y2="9"/>
                            </svg>
                        </button>

                        <Show when=move || show_emoji.get()>
                            // The shared picker (components/emoji_picker.rs):
                            // this composer's quick set, then recent, the
                            // viewer's own emoji and the full catalogue on
                            // demand. A pick is inserted at the end of the
                            // draft, as before.
                            <EmojiPicker
                                quick=COMPOSER_QUICK
                                label="Insert emoji"
                                on_select=move |emoji: String| insert_emoji(emoji)
                                on_close=move || {
                                    show_emoji.set(false);
                                    if let Some(el) = emoji_trigger_ref.get_untracked() {
                                        let _ = el.focus();
                                    }
                                }
                            />
                        </Show>
                    </div>

                    {if has_image_support {
                        Some(view! {
                            <button
                                class="p-1.5 rounded-lg text-gray-500 hover:text-gray-300 hover:bg-gray-700/50 transition-colors"
                                on:click=open_file_picker
                                aria-label="Attach a file"
                                title="Attach a file"
                            >
                                // Photo glyph (frame + sun + mountain) — the universal
                                // "insert image" affordance. Replaces the paperclip,
                                // which users did not read as "attach image".
                                <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                    <rect x="3" y="3" width="18" height="18" rx="2" ry="2" stroke-linecap="round" stroke-linejoin="round"/>
                                    <circle cx="8.5" cy="8.5" r="1.5"/>
                                    <path d="M21 15l-5-5L5 21" stroke-linecap="round" stroke-linejoin="round"/>
                                </svg>
                            </button>
                        })
                    } else {
                        None
                    }}
                </div>

                <div class="flex items-center gap-2">
                    {channel_id.clone().map(|cid| view! {
                        <DraftIndicator channel_id=cid has_draft=has_draft />
                    })}

                    <span class=counter_class>
                        {move || format!("{}/{}", char_count(), MAX_CHARS)}
                    </span>

                    <button
                        class="w-8 h-8 flex items-center justify-center rounded-full bg-amber-500 hover:bg-amber-400 disabled:bg-gray-700 disabled:text-gray-500 text-gray-900 transition-all glow-hover flex-shrink-0"
                        on:click=move |_| do_send.run(())
                        title="Send (Ctrl+Enter)"
                        disabled=move || is_empty() || is_over_limit() || uploading.get()
                        aria-label=move || {
                            if uploading.get() {
                                "Uploading attachment"
                            } else if is_editing {
                                "Save edit"
                            } else {
                                "Send message"
                            }
                        }
                    >
                        {move || {
                            if uploading.get() {
                                // Spinner while the attachment uploads to the pod.
                                view! {
                                    <svg class="w-4 h-4 animate-spin" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
                                        <path d="M12 2v4m0 12v4m-7.07-3.93l2.83-2.83m8.48-8.48l2.83-2.83M2 12h4m12 0h4M4.93 4.93l2.83 2.83m8.48 8.48l2.83 2.83" stroke-linecap="round"/>
                                    </svg>
                                }.into_any()
                            } else if is_editing {
                                // Checkmark for "save edit".
                                view! {
                                    <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
                                        <polyline points="20 6 9 17 4 12" stroke-linecap="round" stroke-linejoin="round"/>
                                    </svg>
                                }.into_any()
                            } else {
                                view! {
                                    <svg class="w-4 h-4" viewBox="0 0 20 20" fill="currentColor">
                                        <path fill-rule="evenodd" d="M10 17a.75.75 0 01-.75-.75V5.612L5.29 9.77a.75.75 0 01-1.08-1.04l5.25-5.5a.75.75 0 011.08 0l5.25 5.5a.75.75 0 11-1.08 1.04l-3.96-4.158V16.25A.75.75 0 0110 17z" clip-rule="evenodd"/>
                                    </svg>
                                }.into_any()
                            }
                        }}
                    </button>
                </div>
            </div>
        </div>
    }
}

// -- Tests --------------------------------------------------------------------

/// The composer's text once `unsent`, which could not be sent, is back in it.
/// `now` is what it holds, and `untouched` what it opened with: anything
/// written since stays, below.
fn with_unsent(now: &str, untouched: &str, unsent: String) -> String {
    if now.trim().is_empty() || now == untouched {
        unsent
    } else if now.contains(&unsent) {
        now.to_string()
    } else {
        format!("{unsent}\n\n{now}")
    }
}

/// The name a picture goes out under once it has been resized to a JPEG.
fn jpeg_name(name: &str) -> String {
    let stem = name.rsplit_once('.').map_or(name, |(stem, _)| stem);
    let stem = if stem.trim().is_empty() {
        "photo"
    } else {
        stem
    };
    format!("{stem}.jpg")
}

/// The message to send once its attachment is stored: the text with the link
/// on a line of its own.
fn with_link(text: &str, url: &str) -> String {
    let text = text.trim_end();
    if text.trim().is_empty() {
        url.to_string()
    } else {
        format!("{text}\n{url}")
    }
}

/// Whether a keydown in the composer should send the message.
///
/// Enter alone inserts a new line, as in any multi-line text box; only
/// Ctrl+Enter (or Cmd+Enter on macOS) sends. A key pressed while an input
/// method is composing text never sends, so confirming a CJK candidate with
/// Enter cannot post a half-typed message.
pub(crate) fn is_send_shortcut(key: &str, ctrl: bool, meta: bool, composing: bool) -> bool {
    key == "Enter" && (ctrl || meta) && !composing
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsent_text_comes_back_without_costing_what_was_written_since() {
        let back = |now: &str, untouched: &str| with_unsent(now, untouched, "mine".into());
        assert_eq!(back("", ""), "mine");
        assert_eq!(back(" \n", ""), "mine");
        assert_eq!(back("the post", "the post"), "mine", "an edit opened again");
        assert_eq!(back("more", ""), "mine\n\nmore");
        assert_eq!(back("mine, again", ""), "mine, again");
    }

    #[test]
    fn an_upload_is_posted_only_where_it_was_started() {
        let at = |page: &str, zone: &str| Destination {
            page: page.into(),
            target: MediaTarget::Zone(zone.into()),
        };
        let started = at("lobby/chat/topic-a", "lobby");
        assert!(still_there(&started, Some(&started.clone())));
        for moved in [
            at("lobby/chat/topic-b", "lobby"),
            at("family/chat/topic-a", "family"),
            // The same page, but its board moved to another zone meanwhile.
            at("lobby/chat/topic-a", "family"),
        ] {
            assert!(!still_there(&started, Some(&moved)), "{moved:?}");
        }
        assert!(!still_there(&started, None));
    }

    #[test]
    fn nothing_leaves_an_encrypted_zone_unencrypted() {
        let book = Some(AttachmentKind::Epub);
        for kind in [None, book] {
            assert_eq!(route(Place::EncryptedZone, kind), Ok(Route::Encrypted));
            assert_eq!(
                route(Place::SealedZone, kind),
                Err(AttachmentRefusal::SealedZone)
            );
        }
        assert_eq!(route(Place::Zone, None), Ok(Route::Picture));
        assert_eq!(
            route(Place::Zone, book),
            Ok(Route::File(AttachmentKind::Epub))
        );
        assert_eq!(route(Place::PicturesOnly, None), Ok(Route::Picture));
        assert_eq!(
            route(Place::PicturesOnly, book),
            Err(AttachmentRefusal::NotHere)
        );
    }

    #[test]
    fn an_attachment_goes_the_way_that_was_chosen() {
        let went = |place, kind| {
            let way = std::cell::Cell::new("");
            let route = route(place, kind).unwrap();
            send_by(
                route,
                "a.epub",
                |_| way.set("encrypted"),
                |_, _| way.set("as it is"),
                |_| way.set("picture"),
            );
            way.get()
        };
        let book = Some(AttachmentKind::Epub);
        assert_eq!(went(Place::EncryptedZone, book), "encrypted");
        assert_eq!(went(Place::EncryptedZone, None), "encrypted");
        assert_eq!(went(Place::Zone, book), "as it is");
        assert_eq!(went(Place::Zone, None), "picture");
    }

    #[test]
    fn a_finished_upload_is_posted_or_removed_by_where_the_composer_is() {
        use std::cell::RefCell;
        let at = |page: &str| Destination {
            page: page.into(),
            target: MediaTarget::Zone("lobby".into()),
        };
        let run = |result: Result<Vec<String>, UploadError>, now: Option<Destination>| {
            let place = RefCell::new(Some(at("topic-a")));
            let removed = RefCell::new(Vec::new());
            // The member moves while the upload runs.
            let upload = async {
                *place.borrow_mut() = now;
                result
            };
            let finished = futures::executor::block_on(finish_upload(
                at("topic-a"),
                upload,
                || place.borrow().clone(),
                async |url: &str| removed.borrow_mut().push(url.to_string()),
            ));
            (finished, removed.into_inner())
        };
        let stored = || Ok(vec!["file#age=key".to_string(), "thumb".to_string()]);
        let moved = || Finished::Keep(Some(MOVED_AWAY.into()));
        let both = vec!["file".to_string(), "thumb".to_string()];
        assert_eq!(
            run(stored(), Some(at("topic-a"))),
            (Finished::Post("file#age=key".into()), vec![])
        );
        assert_eq!(run(stored(), Some(at("topic-b"))), (moved(), both.clone()));
        assert_eq!(run(stored(), None), (moved(), both));
        let cancelled = || Err(UploadError::Cancelled);
        assert_eq!(
            run(cancelled(), Some(at("topic-a"))),
            (Finished::Keep(None), vec![])
        );
        assert_eq!(run(cancelled(), Some(at("topic-b"))), (moved(), vec![]));
    }

    #[tokio::test]
    async fn moving_cancels_a_running_upload() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let _ = any_spawner::Executor::init_tokio();
        let owner = Owner::new();
        owner.set();
        let page = RwSignal::new("topic-a".to_string());
        let cancels = Arc::new(AtomicUsize::new(0));
        let count = cancels.clone();
        cancel_on_move(page.into(), move || {
            count.fetch_add(1, Ordering::SeqCst);
        });
        let settle = || tokio::time::sleep(std::time::Duration::from_millis(50));
        settle().await;
        assert_eq!(cancels.load(Ordering::SeqCst), 0);
        page.set("topic-b".into());
        settle().await;
        assert_eq!(cancels.load(Ordering::SeqCst), 1);
        page.set("topic-b".into());
        settle().await;
        assert_eq!(cancels.load(Ordering::SeqCst), 1, "the same page");
    }

    /// Every composer on a page the router can reuse names its destination.
    #[test]
    fn the_page_composers_name_their_destination() {
        for (page, src) in [
            ("thread", include_str!("../pages/thread.rs")),
            ("section", include_str!("../pages/section.rs")),
            ("channel", include_str!("../pages/channel.rs")),
        ] {
            let composers = src.matches("<MessageInput").count();
            let edits = src.matches("is_editing=true").count();
            let pinned = src.matches("destination=").count();
            assert_eq!(pinned, composers - edits, "{page}");
        }
    }

    #[test]
    fn plain_enter_inserts_a_new_line() {
        assert!(!is_send_shortcut("Enter", false, false, false));
    }

    #[test]
    fn ctrl_or_cmd_enter_sends() {
        assert!(is_send_shortcut("Enter", true, false, false));
        assert!(is_send_shortcut("Enter", false, true, false));
    }

    #[test]
    fn enter_while_composing_never_sends() {
        assert!(!is_send_shortcut("Enter", true, false, true));
        assert!(!is_send_shortcut("Enter", false, false, true));
    }

    #[test]
    fn other_keys_with_ctrl_do_not_send() {
        assert!(!is_send_shortcut("a", true, false, false));
        assert!(!is_send_shortcut("Tab", true, false, false));
    }

    #[test]
    fn detect_token_at_end() {
        let r = detect_mention_token("hi @al", 6);
        assert_eq!(r, Some((3, "al".to_string())));
    }

    #[test]
    fn detect_token_at_start() {
        let r = detect_mention_token("@bob", 4);
        assert_eq!(r, Some((0, "bob".to_string())));
    }

    #[test]
    fn detect_token_requires_whitespace_before_at() {
        // `@` immediately after a non-space letter should NOT be a mention.
        let r = detect_mention_token("foo@bar", 7);
        assert_eq!(r, None);
    }

    #[test]
    fn detect_token_returns_none_for_no_at() {
        let r = detect_mention_token("hello world", 5);
        assert_eq!(r, None);
    }

    #[test]
    fn detect_token_aborts_on_whitespace_in_query() {
        // After typing a space, the token is closed.
        let r = detect_mention_token("@alice ", 7);
        assert_eq!(r, None);
    }

    #[test]
    fn detect_token_aborts_on_disallowed_char() {
        let r = detect_mention_token("@al!ce", 6);
        assert_eq!(r, None);
    }

    #[test]
    fn detect_token_caret_in_middle() {
        // Caret at index 6 in "hi @ali rest" — only "@al" is before caret
        // (positions 0..6 = "hi @al"), so query is "al".
        let r = detect_mention_token("hi @ali rest", 6);
        assert_eq!(r, Some((3, "al".to_string())));
    }

    #[test]
    fn detect_token_caret_after_full_query() {
        // Caret at index 7 = end of "ali".
        let r = detect_mention_token("hi @ali rest", 7);
        assert_eq!(r, Some((3, "ali".to_string())));
    }

    #[test]
    fn floor_char_boundary_clamps_into_multibyte() {
        // "ab—" is bytes: a(0) b(1) then em-dash occupies bytes 2..5.
        let s = "ab\u{2014}";
        assert_eq!(s.len(), 5);
        // Boundaries are 0, 1, 2, 5.
        assert_eq!(floor_char_boundary(s, 0), 0);
        assert_eq!(floor_char_boundary(s, 2), 2);
        // 3 and 4 land inside the em-dash → floored back to 2.
        assert_eq!(floor_char_boundary(s, 3), 2);
        assert_eq!(floor_char_boundary(s, 4), 2);
        // Past the end clamps to len.
        assert_eq!(floor_char_boundary(s, 5), 5);
        assert_eq!(floor_char_boundary(s, 99), 5);
    }

    #[test]
    fn detect_token_no_panic_with_multibyte_at_caret() {
        // Regression: caret_pos from selectionStart was a UTF-16 offset that
        // could fall inside a multi-byte char, panicking on `&text[..caret]`
        // ("end byte index N is not a char boundary; inside '—'"). The em-dash
        // here spans bytes 30..33; a caret of 31 must NOT panic.
        let text = "look at this thread for the —fix";
        let dash_byte = text.find('\u{2014}').unwrap();
        assert_eq!(dash_byte, 28);
        // Caret one byte into the em-dash — previously a hard panic.
        let _ = detect_mention_token(text, dash_byte + 1);
        // And exactly at the QA-reported shape: em-dash spanning 30..33.
        let text2 = "0123456789012345678901234567890\u{2014}x"; // dash at byte 31
        let dash2 = text2.find('\u{2014}').unwrap();
        assert_eq!(dash2, 31);
        let r = detect_mention_token(text2, 32);
        // No `@` present, so the result is None — the point is it returns
        // rather than panicking.
        assert_eq!(r, None);
    }

    #[test]
    fn detect_token_multibyte_before_at() {
        // A multi-byte char before the `@` must not corrupt the byte indices.
        // "— @al" : em-dash(0..3) space(3) @(4) a(5) l(6).
        let text = "\u{2014} @al";
        let r = detect_mention_token(text, text.len());
        assert_eq!(r, Some((4, "al".to_string())));
    }

    #[test]
    fn detect_token_opens_on_bare_at() {
        // The instant after typing `@`, the empty-query token opens so the
        // dropdown can show the local roster.
        let r = detect_mention_token("hi @", 4);
        assert_eq!(r, Some((3, String::new())));
    }

    #[test]
    fn detect_token_allows_uppercase_and_nip05_chars() {
        // Capitalised display-name typing.
        let r = detect_mention_token("@Alice", 6);
        assert_eq!(r, Some((0, "Alice".to_string())));
        // NIP-05-style handle: anchors on the leading `@`, keeps the inner `@`.
        let r2 = detect_mention_token("@alice@host.tld", 15);
        assert_eq!(r2, Some((0, "alice@host.tld".to_string())));
    }

    #[test]
    fn is_mention_char_classes() {
        assert!(is_mention_char('a'));
        assert!(is_mention_char('Z'));
        assert!(is_mention_char('9'));
        assert!(is_mention_char('_'));
        assert!(is_mention_char('-'));
        assert!(is_mention_char('.'));
        assert!(is_mention_char('@'));
        assert!(!is_mention_char(' '));
        assert!(!is_mention_char('!'));
    }
}

#[cfg(test)]
mod attach_tests {
    use super::{choose_file, with_link, Incoming};

    fn chosen(files: &[(bool, &'static str)], has_text: bool) -> Result<Option<&'static str>, ()> {
        match choose_file(files.to_vec(), has_text) {
            Incoming::Nothing => Ok(None),
            Incoming::File(f) => Ok(Some(f)),
            Incoming::Several => Err(()),
        }
    }

    #[test]
    fn any_pasted_file_reaches_the_judge_not_only_pictures() {
        assert_eq!(chosen(&[(true, "shot.png")], false), Ok(Some("shot.png")));
        assert_eq!(chosen(&[(false, "b.epub")], false), Ok(Some("b.epub")));
        assert_eq!(chosen(&[(false, "b.pdf")], false), Ok(Some("b.pdf")));
        // A file manager puts the file's name on the clipboard as text too.
        assert_eq!(chosen(&[(false, "b.epub")], true), Ok(Some("b.epub")));
    }

    #[test]
    fn a_text_paste_stays_a_text_paste() {
        assert_eq!(chosen(&[], true), Ok(None));
        // Office copies carry a picture of the text.
        assert_eq!(chosen(&[(true, "render.png")], true), Ok(None));
    }

    #[test]
    fn several_files_are_refused_not_cut_to_the_first() {
        assert_eq!(
            chosen(&[(false, "a.epub"), (true, "b.png")], false),
            Err(())
        );
    }

    #[test]
    fn the_link_goes_on_its_own_line() {
        assert_eq!(with_link("", "https://u"), "https://u");
        assert_eq!(with_link(" \n", "https://u"), "https://u");
        assert_eq!(with_link("Try this \n", "https://u"), "Try this\nhttps://u");
    }

    /// The composer clears its text when the message goes. The text must be
    /// read when the upload ENDS, and the box closed to typing until then, or
    /// what was typed during a long upload is lost.
    #[test]
    fn text_typed_during_an_upload_is_not_lost() {
        let code = include_str!("message_input.rs");
        let code = &code[..code.find("mod attach_tests").unwrap()];
        let settle = &code[code.find("let settle = ").unwrap()..];
        let read = settle.find("content.try_get_untracked()").unwrap();
        assert!(read < settle.find("with_link(&text, &url)").unwrap());
        assert_eq!(
            code.matches(" with_link(").count() + code.matches("(with_link(").count(),
            2
        );
        assert!(code.contains("readonly=move || uploading.get()"));
    }

    /// Picker, paste and drop all end in the one judged path.
    #[test]
    fn every_way_in_is_judged() {
        let code = include_str!("message_input.rs");
        let code = &code[..code.find("mod attach_tests").unwrap()];
        assert_eq!(code.matches("judge_file(&").count(), 1);
        for handler in [
            "on:change=on_image_selected",
            "on:paste=on_paste",
            "on:drop=on_drop",
        ] {
            assert!(code.contains(handler), "{handler}");
        }
    }
}
