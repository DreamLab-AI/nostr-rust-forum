//! Private storage on a Stratum node (ADR-2045): the member's own pod there,
//! and joining the node with an invitation.
//!
//! Shown only when `window.__ENV__` names a node (`STRATUM_ORIGIN`,
//! `STRATUM_NODE`) and a signer is present. Every request goes from this
//! browser straight to the node, signed by the member's key through the
//! existing signer; no forum Worker takes part. All decisions (what a status
//! means, which request comes next, what may be previewed or deleted) live in
//! `nostr_bbs_client_core::stratum`; this component only sends and draws.

use std::rc::Rc;

use leptos::prelude::*;
use leptos::task::spawn_local;
use nostr_bbs_core::signer::Signer;
use wasm_bindgen::JsCast;

use crate::auth::use_auth;
use crate::stratum::admission::{check_notice, member_did, parse_invitation, Notice};
use crate::stratum::files::{
    answer_is_current, check_download, content_type_for, listing_from_reply, may_delete,
    parent_folder, preview_for_reply, suggest_name, upload_target, Entry, EntryKind, Listing,
    PreviewKind, ANY_ACCEPT, DOWNLOAD_CONTENT_TYPE, DOWNLOAD_URL_LIFETIME_MS, LISTING_ACCEPT,
    MAX_PREVIEW_TEXT_BYTES, MAX_UPLOAD_BYTES,
};
use crate::stratum::join::{JoinFlow, JoinStage, Next, Planned};
use crate::stratum::membership::{
    from_operation, from_operation_refusal, from_pod_probe, Membership, Probe,
};
use crate::stratum::{
    admission, configured_node, fetch_notice, signed_fetch, sleep_ms, take_pending_invitation,
    Budget, Failure, PodPath, Reply, StratumNode, StratumRequest, StratumUrl, WritePrecondition,
};

/// What the card shows above everything else.
#[derive(Clone, Debug, PartialEq, Eq)]
enum CardState {
    Checking,
    Known(Membership),
}

/// The join panel.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
enum JoinPanel {
    /// Nothing started.
    #[default]
    Closed,
    /// Fetching the node's notice.
    LoadingNotice,
    /// The notice is shown; waiting for the member to accept.
    Notice(Notice),
    /// The flow is running or stopped; the text says where it stands.
    Running { stage: JoinStage, message: String },
}

/// A file shown in the preview pane.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Preview {
    Text {
        name: String,
        text: String,
        cut: bool,
    },
    Image {
        name: String,
        url: String,
    },
    None {
        name: String,
    },
}

fn local_storage() -> Option<web_sys::Storage> {
    web_sys::window()?.local_storage().ok().flatten()
}

/// The "join in progress" marker, per node and key. It holds no invitation.
fn marker_key(node: &StratumNode, pubkey: &str) -> String {
    format!("stratum-join:{}:{pubkey}", node.origin())
}

fn set_marker(node: &StratumNode, pubkey: &str, on: bool) {
    if let Some(storage) = local_storage() {
        let key = marker_key(node, pubkey);
        let _ = if on {
            storage.set_item(&key, "1")
        } else {
            storage.remove_item(&key)
        };
    }
}

fn has_marker(node: &StratumNode, pubkey: &str) -> bool {
    local_storage()
        .and_then(|s| s.get_item(&marker_key(node, pubkey)).ok().flatten())
        .is_some()
}

fn object_url(bytes: &[u8], mime: &str) -> Option<String> {
    let array = js_sys::Uint8Array::from(bytes);
    let parts = js_sys::Array::new();
    parts.push(&array.buffer());
    let options = web_sys::BlobPropertyBag::new();
    options.set_type(mime);
    let blob = web_sys::Blob::new_with_u8_array_sequence_and_options(&parts, &options).ok()?;
    web_sys::Url::create_object_url_with_blob(&blob).ok()
}

fn revoke(url: &str) {
    let _ = web_sys::Url::revoke_object_url(url);
}

/// Saves `bytes` as `name`, typed as an opaque download whatever the node
/// said, and revokes the `blob:` URL only once the browser has had time to
/// start the save.
fn save_as(bytes: &[u8], name: &str) {
    let Some(url) = object_url(bytes, DOWNLOAD_CONTENT_TYPE) else {
        return;
    };
    let anchor = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.create_element("a").ok())
        .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok());
    if let Some(anchor) = anchor {
        let _ = anchor.set_attribute("href", &url);
        let _ = anchor.set_attribute("download", name);
        let _ = anchor.set_attribute("rel", "noopener");
        anchor.click();
    }
    let later = wasm_bindgen::closure::Closure::once_into_js(move || revoke(&url));
    if let Some(window) = web_sys::window() {
        let _ = window.set_timeout_with_callback_and_timeout_and_arguments_0(
            later.unchecked_ref(),
            i32::try_from(DOWNLOAD_URL_LIFETIME_MS).unwrap_or(i32::MAX),
        );
    }
}

fn confirm(text: &str) -> bool {
    web_sys::window()
        .and_then(|w| w.confirm_with_message(text).ok())
        .unwrap_or(false)
}

async fn send(
    node: &StratumNode,
    signer: &Rc<dyn Signer>,
    url: &StratumUrl,
    request: &StratumRequest,
    budget: Budget,
) -> Result<Reply, Failure> {
    signed_fetch(node, signer.as_ref(), url, request, budget).await
}

fn get(accept: &str) -> StratumRequest {
    StratumRequest::Get {
        accept: accept.to_owned(),
    }
}

/// The private storage card. Renders nothing unless a node is configured
/// and the member is signed in with a valid key.
#[component]
pub fn PrivateStorageCard() -> impl IntoView {
    let Some(node) = configured_node() else {
        return ().into_any();
    };
    let auth = use_auth();
    let pubkey = auth.pubkey();
    let node = StoredValue::new(node);

    let state = RwSignal::new(CardState::Checking);
    let join = RwSignal::new(JoinPanel::Closed);
    let flow = RwSignal::new(None::<JoinFlow>);
    let invitation_text = RwSignal::new(String::new());

    let container = RwSignal::new(None::<PodPath>);
    let listing = RwSignal::new(None::<Result<Listing, String>>);
    let preview = RwSignal::new(None::<Preview>);
    let notice_line = RwSignal::new(None::<String>);
    let replace_offer = RwSignal::new(None::<(PodPath, String)>);
    let file_input = NodeRef::<leptos::html::Input>::new();
    // The chosen file (a handle to it on disk, not its bytes) while a
    // "replace the existing file" offer is open.
    let replace_file = StoredValue::new_local(None::<(web_sys::File, String)>);

    // The member's key as Stratum names it; `None` hides the card.
    let me = Memo::new(move |_| pubkey.get().as_deref().and_then(member_did));

    let load_listing = move |path: PodPath| {
        let Some(signer) = auth.get_signer() else {
            return;
        };
        let node = node.get_value();
        container.set(Some(path.clone()));
        listing.set(None);
        spawn_local(async move {
            let url = StratumUrl::for_path(&node, &path);
            let result = send(&node, &signer, &url, &get(LISTING_ACCEPT), Budget::Quick).await;
            if !answer_is_current(container.get_untracked().as_ref(), &path) {
                return;
            }
            listing.set(Some(match result {
                Ok(reply) => listing_from_reply(node.origin(), &path, &reply),
                Err(failure) => Err(failure.describe()),
            }));
        });
    };

    let check = move |use_operation: bool| {
        let (Some(signer), Some(me), Some(pk)) = (
            auth.get_signer(),
            me.get_untracked(),
            pubkey.get_untracked(),
        ) else {
            return;
        };
        let node = node.get_value();
        state.set(CardState::Checking);
        spawn_local(async move {
            let ask_operation = |node: StratumNode, signer: Rc<dyn Signer>| async move {
                let url = admission::AdmissionRoute::Operation.url(&node);
                match send(
                    &node,
                    &signer,
                    &url,
                    &get("application/json"),
                    Budget::Quick,
                )
                .await
                {
                    Ok(reply) if reply.is_success() => {
                        match admission::parse_operation(&reply.body) {
                            Some(op) if admission::check_operation(&op, &me, &node).is_ok() => {
                                from_operation(&op)
                            }
                            _ => Membership::Trouble(
                                "The node's answer about your membership could not be trusted."
                                    .to_owned(),
                            ),
                        }
                    }
                    Ok(reply) => from_operation_refusal(&reply),
                    Err(failure) => Membership::Trouble(failure.describe()),
                }
            };
            let membership = if use_operation || has_marker(&node, &pk) {
                ask_operation(node.clone(), signer.clone()).await
            } else {
                let root = PodPath::pod_root(&me);
                let url = StratumUrl::for_path(&node, &root);
                let result = send(&node, &signer, &url, &get(LISTING_ACCEPT), Budget::Quick).await;
                if let Ok(reply) = &result {
                    if reply.is_success() {
                        container.set(Some(root.clone()));
                        listing.set(Some(listing_from_reply(node.origin(), &root, reply)));
                    }
                }
                match from_pod_probe(&result) {
                    Probe::Decided(membership) => membership,
                    // No membership, or redeemed and still reserved.
                    Probe::AskOperation => ask_operation(node.clone(), signer.clone()).await,
                }
            };
            if membership == Membership::Member && has_marker(&node, &pk) {
                set_marker(&node, &pk, false);
            }
            if membership == Membership::Member && container.get_untracked().is_none() {
                load_listing(PodPath::pod_root(&me));
            }
            state.set(CardState::Known(membership));
        });
    };

    // Runs the join flow from `next` until it finishes or stops.
    let drive = move |mut next: Next| {
        let (Some(signer), Some(pk)) = (auth.get_signer(), pubkey.get_untracked()) else {
            return;
        };
        let node = node.get_value();
        spawn_local(async move {
            loop {
                let planned: Planned = match next {
                    Next::Send(planned) => planned,
                    Next::SendAfter { delay_ms, planned } => {
                        if let Some(f) = flow.get_untracked() {
                            join.set(JoinPanel::Running {
                                stage: f.stage(),
                                message: f
                                    .last_error()
                                    .map(|e| format!("The node is preparing your storage ({e})."))
                                    .unwrap_or_else(|| {
                                        "The node is preparing your storage.".to_owned()
                                    }),
                            });
                        }
                        sleep_ms(delay_ms).await;
                        planned
                    }
                    Next::Joined => {
                        set_marker(&node, &pk, false);
                        join.set(JoinPanel::Closed);
                        flow.set(None);
                        notice_line.set(Some(
                            "You have joined. This is your private storage.".into(),
                        ));
                        check(false);
                        return;
                    }
                    Next::Stop { stage, message } => {
                        if stage == JoinStage::Refused {
                            set_marker(&node, &pk, false);
                        }
                        join.set(JoinPanel::Running { stage, message });
                        return;
                    }
                    Next::Ignore => return,
                };
                if let Some(f) = flow.get_untracked() {
                    join.set(JoinPanel::Running {
                        stage: f.stage(),
                        message: match f.stage() {
                            JoinStage::Redeeming => "Redeeming your invitation\u{2026}",
                            JoinStage::Profile => "Setting up your profile card\u{2026}",
                            JoinStage::Confirming => "Confirming your membership\u{2026}",
                            _ => "Checking your membership\u{2026}",
                        }
                        .to_owned(),
                    });
                }
                let result = send(
                    &node,
                    &signer,
                    &planned.url,
                    &planned.request,
                    Budget::Quick,
                )
                .await;
                let mut decided = Next::Ignore;
                flow.update(|f| {
                    if let Some(f) = f.as_mut() {
                        decided = f.on_reply(planned.step, result);
                    }
                });
                next = decided;
            }
        });
    };

    let open_notice = move |()| {
        join.set(JoinPanel::LoadingNotice);
        let node = node.get_value();
        spawn_local(async move {
            let panel = match fetch_notice(&node).await {
                Ok(reply) if reply.is_success() => match check_notice(&reply.body, &node) {
                    Ok(notice) => JoinPanel::Notice(notice),
                    Err(problem) => JoinPanel::Running {
                        stage: JoinStage::Refused,
                        message: problem.to_string(),
                    },
                },
                Ok(reply) => JoinPanel::Running {
                    stage: JoinStage::Refused,
                    message: reply.refusal().describe(),
                },
                Err(failure) => JoinPanel::Running {
                    stage: JoinStage::Refused,
                    message: failure.describe(),
                },
            };
            join.set(panel);
        });
    };

    let accept = move |()| {
        let (JoinPanel::Notice(notice), Some(me), Some(pk)) = (
            join.get_untracked(),
            me.get_untracked(),
            pubkey.get_untracked(),
        ) else {
            return;
        };
        let unfinished = state.get_untracked() == CardState::Known(Membership::Unfinished);
        let invitation = if unfinished {
            None
        } else {
            match parse_invitation(&invitation_text.get_untracked()) {
                Ok(id) => Some(id),
                Err(problem) => {
                    join.set(JoinPanel::Running {
                        stage: JoinStage::Refused,
                        message: problem.to_string(),
                    });
                    return;
                }
            }
        };
        let node_value = node.get_value();
        set_marker(&node_value, &pk, true);
        let (started, next) = JoinFlow::begin(node_value, me, notice, invitation);
        flow.set(Some(started));
        drive(next);
    };

    let check_again = move |()| {
        let mut next = Next::Ignore;
        flow.update(|f| {
            if let Some(f) = f.as_mut() {
                next = f.check_again();
            }
        });
        drive(next);
    };

    let open_entry = move |entry: Entry| {
        if entry.kind == EntryKind::Folder {
            if let Some(Preview::Image { url, .. }) = preview.get_untracked() {
                revoke(&url);
            }
            preview.set(None);
            load_listing(entry.path);
            return;
        }
        let Some(signer) = auth.get_signer() else {
            return;
        };
        let node = node.get_value();
        spawn_local(async move {
            let url = StratumUrl::for_path(&node, &entry.path);
            match send(&node, &signer, &url, &get(ANY_ACCEPT), Budget::Preview).await {
                Ok(reply) if reply.is_success() => {
                    let shown = match preview_for_reply(&reply) {
                        PreviewKind::Text => {
                            let cap = usize::try_from(MAX_PREVIEW_TEXT_BYTES).unwrap_or(usize::MAX);
                            let cut = reply.body.len() > cap;
                            let text =
                                String::from_utf8_lossy(&reply.body[..reply.body.len().min(cap)])
                                    .into_owned();
                            Preview::Text {
                                name: entry.name,
                                text,
                                cut,
                            }
                        }
                        PreviewKind::Image(mime) => match object_url(&reply.body, mime) {
                            Some(url) => Preview::Image {
                                name: entry.name,
                                url,
                            },
                            None => Preview::None { name: entry.name },
                        },
                        PreviewKind::None => Preview::None { name: entry.name },
                    };
                    if let Some(Preview::Image { url, .. }) = preview.get_untracked() {
                        revoke(&url);
                    }
                    preview.set(Some(shown));
                }
                Ok(reply) => notice_line.set(Some(reply.refusal().describe())),
                Err(failure) => notice_line.set(Some(failure.describe())),
            }
        });
    };

    let download = move |entry: Entry| {
        let Some(signer) = auth.get_signer() else {
            return;
        };
        let node = node.get_value();
        notice_line.set(Some(format!("Downloading {}\u{2026}", entry.name)));
        spawn_local(async move {
            let url = StratumUrl::for_path(&node, &entry.path);
            match send(&node, &signer, &url, &get(ANY_ACCEPT), Budget::Transfer).await {
                Ok(reply) => match check_download(&reply) {
                    Ok(()) => {
                        save_as(&reply.body, &entry.name);
                        notice_line.set(None);
                    }
                    Err(text) => notice_line.set(Some(text)),
                },
                Err(failure) => notice_line.set(Some(failure.describe())),
            }
        });
    };

    let delete = move |entry: Entry| {
        if !may_delete(&entry.path)
            || !confirm(&format!("Delete {} from your private storage?", entry.name))
        {
            return;
        }
        let Some(signer) = auth.get_signer() else {
            return;
        };
        let node = node.get_value();
        spawn_local(async move {
            let url = StratumUrl::for_path(&node, &entry.path);
            match send(&node, &signer, &url, &StratumRequest::Delete, Budget::Quick).await {
                Ok(reply) if reply.is_success() => {
                    notice_line.set(Some(format!("Deleted {}.", entry.name)));
                    if let Some(c) = container.get_untracked() {
                        load_listing(c);
                    }
                }
                Ok(reply) => notice_line.set(Some(reply.refusal().describe())),
                Err(failure) => notice_line.set(Some(failure.describe())),
            }
        });
    };

    // Writes `bytes` at `target`; on a create-only conflict offers to replace.
    let put = move |target: PodPath,
                    file: web_sys::File,
                    content_type: String,
                    precondition: WritePrecondition| {
        let Some(signer) = auth.get_signer() else {
            return;
        };
        let node = node.get_value();
        let name = target
            .as_str()
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_owned();
        notice_line.set(Some(format!("Uploading {name}\u{2026}")));
        spawn_local(async move {
            // Read the chosen file only now, and hold its bytes only for this
            // request; a later replace reads it again from disk.
            let Ok(buffer) = wasm_bindgen_futures::JsFuture::from(file.array_buffer()).await else {
                notice_line.set(Some("The file could not be read.".to_owned()));
                return;
            };
            let url = StratumUrl::for_path(&node, &target);
            let create_only = precondition == WritePrecondition::CreateOnly;
            let request = StratumRequest::Put {
                body: js_sys::Uint8Array::new(&buffer).to_vec(),
                content_type: content_type.clone(),
                precondition,
            };
            drop(buffer);
            match send(&node, &signer, &url, &request, Budget::Transfer).await {
                Ok(reply) if reply.is_success() => {
                    notice_line.set(Some(format!("Uploaded {name}.")));
                    replace_offer.set(None);
                    if let Some(c) = container.get_untracked() {
                        load_listing(c);
                    }
                }
                Ok(reply) if reply.status == 412 && create_only => {
                    // Ask for the current version before offering to replace it.
                    let head =
                        send(&node, &signer, &url, &StratumRequest::Head, Budget::Quick).await;
                    match head {
                        Ok(h) if h.is_success() && h.etag.is_some() => {
                            let etag = h.etag.unwrap_or_default();
                            replace_offer.set(Some((target.clone(), etag)));
                            replace_file.set_value(Some((file, content_type)));
                            notice_line.set(Some(format!("A file named {name} already exists.")));
                        }
                        _ => notice_line.set(Some(format!("A file named {name} already exists."))),
                    }
                }
                Ok(reply) => notice_line.set(Some(reply.refusal().describe())),
                Err(failure) => notice_line.set(Some(failure.describe())),
            }
        });
    };

    let on_file = move |_| {
        let Some(input) = file_input.get() else {
            return;
        };
        let Some(file) = input.files().and_then(|files| files.get(0)) else {
            return;
        };
        input.set_value("");
        let Some(folder) = container.get_untracked() else {
            return;
        };
        let name = suggest_name(&file.name());
        let target = match upload_target(&folder, &name) {
            Ok(target) => target,
            Err(problem) => {
                notice_line.set(Some(problem.to_string()));
                return;
            }
        };
        if file.size() > MAX_UPLOAD_BYTES as f64 {
            notice_line.set(Some("That file is larger than 50 MiB.".to_owned()));
            return;
        }
        let content_type = if file.type_().is_empty() {
            content_type_for(&name).to_owned()
        } else {
            file.type_()
        };
        replace_offer.set(None);
        replace_file.set_value(None);
        put(target, file, content_type, WritePrecondition::CreateOnly);
    };

    let replace = move |_| {
        let Some((target, etag)) = replace_offer.get_untracked() else {
            return;
        };
        let Some((file, content_type)) = replace_file.get_value() else {
            return;
        };
        replace_file.set_value(None);
        replace_offer.set(None);
        put(target, file, content_type, WritePrecondition::Replace(etag));
    };

    // Runs once a valid key is known, and again only if it changes. The
    // invitation leaves the address bar here, with a member to give it to.
    Effect::new(move |_| {
        if me.get().is_none() {
            return;
        }
        untrack(|| {
            if let Some(invitation) = take_pending_invitation() {
                invitation_text.set(invitation.to_string());
            }
            if auth.get_signer().is_some() {
                check(false);
            }
        });
    });

    // Revoke an image preview's blob URL when the card goes away.
    on_cleanup(move || {
        if let Some(Preview::Image { url, .. }) = preview.get_untracked() {
            revoke(&url);
        }
    });

    let npub = move || me.get().map(|d| d.to_npub()).unwrap_or_default();
    let is_nip07 = move || auth.get().is_nip07;
    let origin = StoredValue::new(node.get_value().origin().to_owned());

    view! {
        <Show when=move || me.get().is_some()>
            <section
                data-section="private-storage"
                class="mb-6 bg-gray-800/50 border border-gray-700/50 rounded-lg p-4"
            >
                <div class="flex items-center justify-between gap-3 mb-2">
                    <h2 class="text-sm font-semibold text-white">"Private storage"</h2>
                    <span class="text-xs text-gray-500 font-mono truncate" title="The key that signs every request to the node">
                        {npub}
                    </span>
                </div>
                {move || notice_line.get().map(|text| view! {
                    <p class="text-xs text-amber-300 mb-2" data-testid="private-storage-notice">{text}</p>
                })}
                {move || match state.get() {
                    CardState::Checking => view! {
                        <p class="text-xs text-gray-400">"Checking your private storage\u{2026}"</p>
                    }.into_any(),
                    CardState::Known(Membership::Trouble(text)) => view! {
                        <div class="flex items-center justify-between gap-3 text-xs text-gray-400">
                            <span data-testid="private-storage-trouble">{text}</span>
                            <button class="underline" on:click=move |_| check(false)>"Try again"</button>
                        </div>
                    }.into_any(),
                    CardState::Known(Membership::Suspended) => view! {
                        <p class="text-xs text-gray-400">
                            "The node's operator has suspended your membership. Ask the forum's administrators."
                        </p>
                    }.into_any(),
                    CardState::Known(Membership::NotMember) | CardState::Known(Membership::Unfinished) => {
                        let unfinished = state.get() == CardState::Known(Membership::Unfinished);
                        view! {
                            <div class="text-xs text-gray-300 space-y-2">
                                {if unfinished {
                                    view! { <p>"Your membership on this node is not finished yet."</p> }.into_any()
                                } else {
                                    view! {
                                        <p>
                                            "This forum offers private storage on an invitation-only node. "
                                            "An invitation comes from the forum's administrators and works only for your key."
                                        </p>
                                        <label class="block">
                                            <span class="text-gray-400">"Invitation"</span>
                                            <input
                                                class="mt-1 w-full bg-gray-900 border border-gray-700 rounded px-2 py-1 font-mono"
                                                placeholder="32 characters, 0-9 and a-f"
                                                prop:value=move || invitation_text.get()
                                                on:input=move |ev| invitation_text.set(event_target_value(&ev))
                                            />
                                        </label>
                                    }.into_any()
                                }}
                                <JoinView
                                    join=join
                                    label=if unfinished { "Finish joining" } else { "Join" }
                                    on_open=Callback::new(open_notice)
                                    on_accept=Callback::new(accept)
                                    on_check=Callback::new(check_again)
                                />
                                <button class="underline text-gray-500" on:click=move |_| check(true)>
                                    "Check membership"
                                </button>
                            </div>
                        }.into_any()
                    }
                    CardState::Known(Membership::Member) => view! {
                        <FileBrowser
                            container=container
                            listing=listing
                            preview=preview
                            replace_offer=replace_offer
                            file_input=file_input
                            on_open=Callback::new(open_entry)
                            on_download=Callback::new(download)
                            on_delete=Callback::new(delete)
                            on_up=Callback::new(move |path: PodPath| load_listing(path))
                            on_file=Callback::new(on_file)
                            on_replace=Callback::new(replace)
                        />
                    }.into_any(),
                }}
                <Show when=is_nip07>
                    <a
                        class="block mt-3 text-xs text-gray-500 underline"
                        href=move || origin.get_value()
                        target="_blank"
                        rel="noopener noreferrer"
                    >
                        "Open on the node"
                    </a>
                </Show>
            </section>
        </Show>
    }
    .into_any()
}

#[component]
fn JoinView(
    join: RwSignal<JoinPanel>,
    label: &'static str,
    on_open: Callback<()>,
    on_accept: Callback<()>,
    on_check: Callback<()>,
) -> impl IntoView {
    move || {
        match join.get() {
        JoinPanel::Closed => view! {
            <button class="px-3 py-1 rounded bg-amber-500 text-gray-900 font-medium" on:click=move |_| on_open.run(())>
                {label}
            </button>
        }
        .into_any(),
        JoinPanel::LoadingNotice => view! {
            <p class="text-gray-400">"Reading the node's admission notice\u{2026}"</p>
        }
        .into_any(),
        JoinPanel::Notice(notice) => view! {
            <div class="space-y-2">
                <p class="text-gray-400">"Read the node's admission notice. Joining means you accept it."</p>
                <pre class="whitespace-pre-wrap bg-gray-900 border border-gray-700 rounded p-2 text-gray-200">
                    {notice.text}
                </pre>
                <button class="px-3 py-1 rounded bg-amber-500 text-gray-900 font-medium" on:click=move |_| on_accept.run(())>
                    "Accept and join"
                </button>
            </div>
        }
        .into_any(),
        JoinPanel::Running { stage, message } => {
            let can_check = matches!(stage, JoinStage::Stalled | JoinStage::Lost);
            let can_restart = stage == JoinStage::Refused;
            view! {
                <div class="space-y-1">
                    <p class="text-gray-300" data-testid="private-storage-join">{message}</p>
                    <Show when=move || can_check>
                        <button class="underline" on:click=move |_| on_check.run(())>"Check again"</button>
                    </Show>
                    <Show when=move || can_restart>
                        <button class="underline" on:click=move |_| join.set(JoinPanel::Closed)>"Start over"</button>
                    </Show>
                </div>
            }
            .into_any()
        }
    }
    }
}

#[component]
fn FileBrowser(
    container: RwSignal<Option<PodPath>>,
    listing: RwSignal<Option<Result<Listing, String>>>,
    preview: RwSignal<Option<Preview>>,
    replace_offer: RwSignal<Option<(PodPath, String)>>,
    file_input: NodeRef<leptos::html::Input>,
    on_open: Callback<Entry>,
    on_download: Callback<Entry>,
    on_delete: Callback<Entry>,
    on_up: Callback<PodPath>,
    on_file: Callback<()>,
    on_replace: Callback<()>,
) -> impl IntoView {
    let location = move || {
        container
            .get()
            .map(|c| {
                let root_len = PodPath::pod_root(&c.owner()).as_str().len();
                format!("/{}", &c.as_str()[root_len..])
            })
            .unwrap_or_default()
    };
    let parent = move || container.get().as_ref().and_then(parent_folder);
    view! {
        <div class="text-xs">
            <div class="flex items-center justify-between gap-2 mb-2">
                <span class="font-mono text-gray-400">{location}</span>
                <div class="flex items-center gap-2">
                    {move || parent().map(|p| view! {
                        <button class="underline text-gray-400" on:click=move |_| on_up.run(p.clone())>"Up"</button>
                    })}
                    <label class="cursor-pointer px-2 py-1 rounded bg-gray-700 text-gray-100">
                        "Upload"
                        <input type="file" class="hidden" node_ref=file_input on:change=move |_| on_file.run(()) />
                    </label>
                </div>
            </div>
            {move || replace_offer.get().map(|_| view! {
                <button class="mb-2 underline text-amber-300" on:click=move |_| on_replace.run(())>
                    "Replace the existing file"
                </button>
            })}
            {move || match listing.get() {
                None => view! { <p class="text-gray-500">"Loading\u{2026}"</p> }.into_any(),
                Some(Err(text)) => view! { <p class="text-gray-400">{text}</p> }.into_any(),
                Some(Ok(l)) if l.entries.is_empty() => view! {
                    <p class="text-gray-500">"This folder is empty."</p>
                }.into_any(),
                Some(Ok(l)) => view! {
                    <ul class="divide-y divide-gray-700/50" data-testid="private-storage-listing">
                        {l.entries.into_iter().map(|entry| {
                            let deletable = may_delete(&entry.path);
                            let is_file = entry.kind == EntryKind::File;
                            let label = if entry.kind == EntryKind::Folder {
                                format!("{}/", entry.name)
                            } else {
                                entry.name.clone()
                            };
                            let (e1, e2, e3) = (entry.clone(), entry.clone(), entry.clone());
                            view! {
                                <li class="flex items-center justify-between gap-2 py-1">
                                    <button class="text-left text-gray-200 hover:text-amber-300 truncate"
                                        disabled=entry.kind == EntryKind::AccessRules
                                        on:click=move |_| on_open.run(e1.clone())>
                                        {label}
                                    </button>
                                    <span class="flex gap-2 flex-shrink-0">
                                        <Show when=move || is_file>
                                            <button class="underline text-gray-400" on:click={
                                                let e = e2.clone();
                                                move |_| on_download.run(e.clone())
                                            }>"Download"</button>
                                        </Show>
                                        <Show when=move || deletable>
                                            <button class="underline text-red-400" on:click={
                                                let e = e3.clone();
                                                move |_| on_delete.run(e.clone())
                                            }>"Delete"</button>
                                        </Show>
                                    </span>
                                </li>
                            }
                        }).collect_view()}
                    </ul>
                    {(l.refused > 0).then(|| view! {
                        <p class="text-gray-500 mt-1">{format!("{} entries from elsewhere were not shown.", l.refused)}</p>
                    })}
                }.into_any(),
            }}
            {move || preview.get().map(|p| match p {
                Preview::Text { name, text, cut } => view! {
                    <div class="mt-3">
                        <p class="text-gray-400 mb-1">{name}{cut.then_some(" (first 256 KiB)")}</p>
                        <pre class="whitespace-pre-wrap bg-gray-900 border border-gray-700 rounded p-2 max-h-80 overflow-auto text-gray-200">{text}</pre>
                    </div>
                }.into_any(),
                Preview::Image { name, url } => view! {
                    <div class="mt-3">
                        <p class="text-gray-400 mb-1">{name.clone()}</p>
                        <img class="max-h-80 rounded" src=url alt=name />
                    </div>
                }.into_any(),
                Preview::None { name } => view! {
                    <p class="mt-3 text-gray-400">{format!("{name} cannot be previewed here; download it instead.")}</p>
                }.into_any(),
            })}
        </div>
    }
}
