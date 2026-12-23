//! Category browsing page -- shows the SECTIONS within a zone and lets a user
//! open a new TOPIC inside one of them.
//!
//! Route: /forums/:category
//!
//! ## BBS composition (the contract this page restores)
//!
//! - A *zone* (config: public/Landing, friends, family, business) groups
//!   *sections*.
//! - A *section* is a kind-40 channel carrying a `["section", <slug>]` tag that
//!   routes to this zone (exact id match, or `<zone>-` prefix).
//! - A *topic* is a kind-42 root message (a thread) inside a section channel;
//!   replies e-tag the root.
//!
//! This page therefore lists the zone's *sections* (read from the shared
//! [`ChannelStore`](crate::stores::channels::ChannelStore) — NO per-page relay subscription) with per-section topic
//! counts, and offers a "New Topic" form whose **Section** dropdown is populated
//! from those same resolved sections. Creating a topic publishes a kind-42 root
//! e-tagging the selected section channel — it does NOT create a new channel.
//!
//! Previously this page (a) ran its own redundant kind-40/kind-42 subscriptions
//! that duplicated the store, and (b) populated the Section dropdown from a dead
//! hardcoded `ZONE_SECTIONS` const that had no entry for config-driven zones
//! (friends/family/business) — so the dropdown rendered empty while the section
//! tile rendered fine, and "New Topic" minted a *channel* instead of a thread.

use leptos::prelude::*;
use leptos_router::components::A;
use leptos_router::hooks::use_params_map;

use crate::app::base_href;
use crate::auth::use_auth;
use crate::components::breadcrumb::{Breadcrumb, BreadcrumbItem};
use crate::components::channel_edit_modal::ChannelEditModal;
use crate::components::empty_state::EmptyState;
use crate::components::section_card::SectionCard;
use crate::components::toast::{use_toasts, ToastVariant};
use crate::components::zone_hero::ZoneHero;
use crate::relay::{not_done, unless_kept, ConnectionState, RelayConnection};
use crate::stores::channels::{use_channel_store, ChannelMeta};
use crate::stores::zone_access::use_zone_access;
use crate::stores::zones::{load_zones, section_to_zone, Zone, ZoneVisibility};
use crate::utils::capitalize;
use crate::utils::lookup::{deadline_after_sign_in, timeout_detail, zone_is_gated, Lookup};
use crate::utils::zone_theme::zone_accent_style_cfg;
use wasm_bindgen_futures::spawn_local;

/// The sections (kind-40 channels) belonging to `category_slug`, resolved from
/// the shared store using the SAME zone-routing logic the Forums index uses.
fn sections_for_zone(
    channels: &[ChannelMeta],
    category_slug: &str,
    zones: &[Zone],
) -> Vec<ChannelMeta> {
    // The URL param may be the zone's slug (short URLs, issue #45) or its
    // legacy id — canonicalise to the zone ID, which is what
    // `section_to_zone` yields for channel routing.
    let cat = crate::stores::zones::resolve_zone_param(category_slug, zones)
        .map(|z| z.id.to_lowercase())
        .unwrap_or_else(|| category_slug.to_lowercase());
    let mut out: Vec<ChannelMeta> = channels
        .iter()
        .filter(|ch| {
            let section = if ch.section.is_empty() {
                zones.first().map(|z| z.id.clone()).unwrap_or_default()
            } else {
                ch.section.clone()
            };
            section_to_zone(&section, zones)
                .map(|z| z.to_lowercase() == cat)
                .unwrap_or(false)
        })
        .cloned()
        .collect();
    // Operator-pinned sections (the zone's `section_order`) first, in the
    // configured order, then by name: the same rule the Forums index tile and
    // the retro BBS use, so a pinned section leads on every surface.
    let section_order = crate::stores::zones::resolve_zone_param(category_slug, zones)
        .map(|z| z.section_order.clone())
        .unwrap_or_default();
    out.sort_by(|a, b| {
        crate::stores::zones::section_cmp(&a.section, &b.section, &section_order)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    out
}

/// Category page showing the sections within a zone.
#[component]
pub fn CategoryPage() -> impl IntoView {
    let auth = use_auth();
    let is_authed = auth.is_authenticated();
    let zone_access = use_zone_access();
    // Copy signal for the empty-state closure below — admins get a direct path
    // to seed the zone's first section.
    let za_admin = zone_access.is_admin;
    // Copy for the zone-first breadcrumb (ADR-107); `ZoneAccess` is `Copy`.
    let za_breadcrumb = zone_access;
    let store = use_channel_store();
    let relay_for_totals = StoredValue::new(expect_context::<RelayConnection>());
    let toasts = use_toasts();

    let params = use_params_map();
    let category_slug = move || params.read().get("category").unwrap_or_default();

    // Valid zone if it appears in the live ZONE_CONFIG.
    let is_valid_zone = Memo::new(move |_| {
        let cat = category_slug();
        {
            let zs = load_zones();
            crate::stores::zones::resolve_zone_param(&cat, &zs).is_some()
        }
    });

    // Zone access gate: the category slug IS the zone ID (ADR-022 — relay is the
    // real boundary; unknown zones default accessible).
    let has_zone_access = Memo::new(move |_| {
        let cat = category_slug();
        let zs = load_zones();
        let resolved = crate::stores::zones::resolve_zone_param(&cat, &zs).cloned();
        match resolved {
            Some(zone) => {
                zone.visibility == ZoneVisibility::Public || zone_access.is_member_of(&zone)
            }
            None => true,
        }
    });

    // "Continue where you left off" (utils::resume): remember this zone once
    // the member is known to be allowed in.
    Effect::new(move |_| {
        if !has_zone_access.get() {
            return;
        }
        let Some(pk) = auth.pubkey().get() else {
            return;
        };
        if let Some(point) =
            crate::utils::resume::point_for(&load_zones(), &category_slug(), None, None)
        {
            crate::utils::resume::remember(&pk, &point);
        }
    });

    // Gate with a one-shot self-heal refresh so a just-granted member (e.g. a
    // fresh invite redeem, whose cohort read is momentarily stale) doesn't flash
    // "Access Restricted" — it auto-retries once and shows a neutral "checking"
    // state meanwhile, instead of making the user click through twice.
    let access_gate = crate::stores::zone_access::zone_access_gate(
        zone_access,
        is_authed.into(),
        has_zone_access.into(),
    );

    // Sections (channels) for this zone, derived reactively from the shared
    // store. `Signal::derive` (not `Memo`) — `ChannelMeta` is not `PartialEq`.
    let zone_sections = Signal::derive(move || {
        let chans = store.channels.get();
        let zones = load_zones();
        sections_for_zone(&chans, &category_slug(), &zones)
    });

    // Section stats for this zone's sections, so each card can say whether
    // it holds unread topics: asked one at a time, once AUTH is accepted.
    // A signed-out reader has no read state, so nothing is asked.
    Effect::new(move |_| {
        let cids: Vec<String> =
            zone_sections.with(|secs| secs.iter().map(|s| s.id.clone()).collect());
        let authed = relay_for_totals.with_value(|r| r.authenticated().get());
        if is_authed.get() && authed {
            relay_for_totals.with_value(|r| store.request_section_snapshots(r, cids));
        }
    });

    // Loading until a section shows up, the relay's channel-list EOSE says
    // there are none, or the deadline passes. Not `store.loading`: that clears
    // on the first EOSE, which before NIP-42 AUTH is an anonymous answer
    // without a Hidden zone's sections, so "No sections yet" showed on a cold
    // deep link before the authenticated replay had arrived.
    // Re-armed per zone: the route component is reused across zones.
    // In a members-only zone the deadline starts again once signed in.
    let deadline = deadline_after_sign_in(
        category_slug,
        move || zone_is_gated(&category_slug(), &load_zones()),
        relay_for_totals.with_value(|r| r.sign_in()),
    );
    let sections_lookup = Memo::new(move |_| {
        let gated = zone_is_gated(&category_slug(), &load_zones());
        Lookup::decide(
            zone_sections.with(|s| !s.is_empty()),
            store.channel_receipt.get().settles(gated),
            deadline.get(),
        )
    });
    let loading = Memo::new(move |_| sections_lookup.get().is_loading());
    // Found, or authoritatively empty. A timeout is neither, so the
    // "No sections exist" hint must not show for it.
    let settled =
        Memo::new(move |_| matches!(sections_lookup.get(), Lookup::Found | Lookup::NotFound));

    // -- New topic creation state --
    let show_new_topic = RwSignal::new(false);
    let topic_name = RwSignal::new(String::new());
    let creating = RwSignal::new(false);
    let create_error = RwSignal::new(Option::<String>::None);
    // Selected SECTION = the channel id of the section the topic lands in.
    let selected_section = RwSignal::new(String::new());

    // -- Admin section-rename state (issue #44) --
    // `edit_target` re-mounts the modal with fresh prefilled props each time a
    // pencil is clicked; `edit_open` toggles its visibility.
    let edit_target = RwSignal::new(Option::<ChannelMeta>::None);
    let edit_open = RwSignal::new(false);

    // Keep `selected_section` valid: preselect the only/first section so the
    // form is immediately submittable instead of stuck on "Please select".
    Effect::new(move |_| {
        let secs = zone_sections.get();
        let cur = selected_section.get_untracked();
        let still_valid = !cur.is_empty() && secs.iter().any(|s| s.id == cur);
        if !still_valid {
            selected_section.set(secs.first().map(|s| s.id.clone()).unwrap_or_default());
        }
    });

    let display_name = move || {
        let slug = category_slug();
        {
            let zs = load_zones();
            crate::stores::zones::resolve_zone_param(&slug, &zs).cloned()
        }
        .map(|z| z.label())
        .unwrap_or_else(|| capitalize(&slug))
    };

    // Zone gradient/icon are keyed off the slug; ZoneHero falls back gracefully
    // for config zones it doesn't special-case.
    let zone_id_for_hero = move || category_slug();
    let zone_icon = move || -> &'static str {
        // Sparkle is the neutral default for config zones.
        "M12 2l2.4 7.2L22 12l-7.6 2.8L12 22l-2.4-7.2L2 12l7.6-2.8L12 2z"
    };

    view! {
        <Show
            when=move || is_valid_zone.get()
            fallback=move || view! {
                <div class="max-w-lg mx-auto p-8 text-center">
                    <div class="glass-card p-8">
                        <div class="w-14 h-14 rounded-full bg-gray-500/10 flex items-center justify-center mx-auto mb-4">
                            <svg class="w-7 h-7 text-gray-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
                                <circle cx="12" cy="12" r="10" stroke-linecap="round"/>
                                <path d="M12 8v4M12 16h.01" stroke-linecap="round" stroke-linejoin="round"/>
                            </svg>
                        </div>
                        <h2 class="text-xl font-bold text-white mb-2">"Zone Not Found"</h2>
                        <p class="text-gray-400 text-sm mb-4">
                            {move || format!("The zone \"{}\" does not exist.", category_slug())}
                        </p>
                        <a href=base_href("/forums") class="za-text hover:opacity-80 text-sm underline">
                            "Back to Forums"
                        </a>
                    </div>
                </div>
            }
        >
        <Show
            when=move || {
                access_gate.get() == crate::stores::zone_access::AccessGate::Granted
            }
            fallback=move || {
                // Still resolving (initial fetch or the one-shot self-heal
                // retry) → neutral "checking" state, never "restricted".
                if access_gate.get() == crate::stores::zone_access::AccessGate::Checking {
                    return view! {
                        <div class="max-w-lg mx-auto p-8 text-center">
                            <div class="glass-card p-8">
                                <div class="w-12 h-12 rounded-full border-2 border-gray-700 border-t-amber-400 animate-spin mx-auto mb-4"></div>
                                <p class="text-gray-400 text-sm">"Checking your access…"</p>
                            </div>
                        </div>
                    }
                    .into_any();
                }
                view! {
                    <div class="max-w-lg mx-auto p-8 text-center">
                        <div class="glass-card p-8">
                            <div class="w-14 h-14 rounded-full bg-red-500/10 flex items-center justify-center mx-auto mb-4">
                                <svg class="w-7 h-7 text-red-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
                                    <rect x="3" y="11" width="18" height="11" rx="2" ry="2" stroke-linecap="round" stroke-linejoin="round"/>
                                    <path d="M7 11V7a5 5 0 0110 0v4" stroke-linecap="round" stroke-linejoin="round"/>
                                </svg>
                            </div>
                            <h2 class="text-xl font-bold text-white mb-2">"Access Restricted"</h2>
                            <p class="text-gray-400 text-sm mb-4">
                                {move || format!("You don't have access to the {} zone.", capitalize(&category_slug()))}
                            </p>
                            <a href=base_href("/forums") class="za-text hover:opacity-80 text-sm underline">
                                "Back to Forums"
                            </a>
                        </div>
                    </div>
                }
                .into_any()
            }
        >
        // The page-root carries the zone accent as `--zone-accent`. Descendant
        // links/buttons here use it; it also cascades to anything navigated to
        // within the same subtree. The chat/thread pages mount under their own
        // routes (not as children here) so they cannot inherit it via cascade —
        // see the PR follow-up note for carrying the accent into thread.rs.
        <div
            class="max-w-5xl mx-auto p-4 sm:p-6"
            style=move || {
                let slug = category_slug();
                let zs = load_zones();
                let accent = crate::stores::zones::resolve_zone_param(&slug, &zs)
                    .and_then(|z| z.accent_hex.clone());
                zone_accent_style_cfg(&slug, accent.as_deref())
            }
        >
            // Zone hero banner
            {move || {
                let slug = category_slug();
                let zs = load_zones();
                let zone = crate::stores::zones::resolve_zone_param(&slug, &zs).cloned();
                let banner = zone.as_ref().and_then(|z| z.banner_image_url.clone()).unwrap_or_default();
                let accent = zone.as_ref().and_then(|z| z.accent_hex.clone());
                let label = zone.map(|z| z.label());
                view! {
                    <ZoneHero
                        title=display_name()
                        description="Browse sections and start a topic".to_string()
                        zone_id=zone_id_for_hero()
                        icon=zone_icon()
                        banner_url=banner
                        zone_label=label.unwrap_or_default()
                        accent_hex=accent.unwrap_or_default()
                    />
                }
            }}

            // Switch-to-BBS sash: also under the ZONE hero so single-locked-zone
            // members (zone-first nav, ADR-107) — who never see the /forums index
            // — still meet it.
            {crate::components::bbs_sash::bbs_switch_sash()}

            // Zone task board entry (kanban = true zones only). Rendered under
            // the hero so it is discoverable from the zone landing itself.
            {move || {
                let slug = category_slug();
                let zs = load_zones();
                let has_board = crate::stores::zones::resolve_zone_param(&slug, &zs)
                    .map(|z| z.kanban)
                    .unwrap_or(false);
                has_board.then(|| {
                    view! {
                        <div class="mb-4">
                            <A
                                href=base_href(&format!("/forums/{slug}/board"))
                                attr:class="inline-flex items-center gap-2 text-sm font-semibold text-amber-400 hover:text-amber-300 bg-amber-500/10 hover:bg-amber-500/15 border border-amber-500/30 rounded-lg px-4 py-2 transition-colors"
                            >
                                <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                    <rect x="3" y="3" width="5" height="18" rx="1"/>
                                    <rect x="10" y="3" width="5" height="12" rx="1"/>
                                    <rect x="17" y="3" width="5" height="8" rx="1"/>
                                </svg>
                                "Task board"
                            </A>
                        </div>
                    }
                })
            }}

            // Zone-first breadcrumb (ADR-107): single-locked-zone members drop
            // the global "Forums" crumb (their landing IS the zone); everyone
            // else keeps Home › Forums › {Zone}.
            {move || {
                let zone_label = display_name();
                if za_breadcrumb.home_zone().is_some() {
                    view! {
                        <Breadcrumb items=vec![
                            BreadcrumbItem::link("Home", "/"),
                            BreadcrumbItem::current(zone_label),
                        ] />
                    }
                    .into_any()
                } else {
                    view! {
                        <Breadcrumb items=vec![
                            BreadcrumbItem::link("Home", "/"),
                            BreadcrumbItem::link("Forums", "/forums"),
                            BreadcrumbItem::current(zone_label),
                        ] />
                    }
                    .into_any()
                }
            }}

            // New Topic button + inline form. Discoverable on the page (not just
            // via direct URL): the trigger is always rendered for authed users
            // once the zone's section list has settled.
            <Show when=move || is_authed.get() && settled.get()>
                <div class="mb-4">
                    <Show
                        when=move || !show_new_topic.get()
                        fallback=move || {
                            let relay_create = expect_context::<RelayConnection>();
                            let auth_create = use_auth();
                            let zone_writer = crate::zone_crypto::store::ZoneWriter::capture();
                            let toasts = toasts;
                            view! {
                                <div class="bg-gray-800 border border-gray-700 rounded-lg p-5 space-y-3">
                                    <h3 class="text-lg font-semibold text-white">"New Topic"</h3>
                                    <input
                                        type="text"
                                        maxlength="80"
                                        placeholder="Topic title"
                                        prop:value=move || topic_name.get()
                                        on:input=move |ev| topic_name.set(event_target_value(&ev))
                                        class="w-full bg-gray-900 border border-gray-600 rounded-lg px-3 py-2 text-white placeholder-gray-500 za-focus"
                                    />
                                    // Section picker — populated from the zone's
                                    // actual resolved sections (channels). The
                                    // <option> value is the channel id the topic
                                    // root e-tags.
                                    <div>
                                        <label class="block text-sm text-gray-400 mb-1">"Section"</label>
                                        <select
                                            on:change=move |ev| selected_section.set(event_target_value(&ev))
                                            prop:value=move || selected_section.get()
                                            class="w-full bg-gray-900 border border-gray-600 rounded-lg px-3 py-2 text-white za-focus"
                                        >
                                            {move || {
                                                zone_sections.get().into_iter().map(|s| {
                                                    let id = s.id.clone();
                                                    let label = if s.name.is_empty() { s.id.clone() } else { s.name.clone() };
                                                    view! { <option value=id>{label}</option> }
                                                }).collect_view()
                                            }}
                                        </select>
                                    </div>
                                    {move || create_error.get().map(|e| view! {
                                        <p class="text-red-400 text-sm">{e}</p>
                                    })}
                                    <div class="flex gap-2">
                                        <button
                                            type="button"
                                            disabled=move || creating.get() || topic_name.get().trim().len() < 3
                                            on:click=move |_| {
                                                if creating.get_untracked() {
                                                    return;
                                                }
                                                let title = topic_name.get_untracked();
                                                let section_cid = selected_section.get_untracked();
                                                if section_cid.is_empty() {
                                                    create_error.set(Some("Please select a section".into()));
                                                    return;
                                                }
                                                if title.trim().len() < 3 {
                                                    create_error.set(Some("Title must be at least 3 characters".into()));
                                                    return;
                                                }
                                                creating.set(true);
                                                create_error.set(None);
                                                // Async sign so NIP-07 / extension (Podkey)
                                                // users can post — the sync signer needs a
                                                // local in-browser key.
                                                let relay = relay_create.clone();
                                                spawn_local(async move {
                                                    match publish_topic_root(
                                                        &auth_create,
                                                        zone_writer,
                                                        &relay,
                                                        &section_cid,
                                                        &title,
                                                    ).await {
                                                        Ok(()) => {
                                                            let _ = topic_name.try_set(String::new());
                                                            let _ = show_new_topic.try_set(false);
                                                            toasts.show(
                                                                "Topic created".to_string(),
                                                                ToastVariant::Success,
                                                            );
                                                        }
                                                        Err(e) => {
                                                            toasts.show(
                                                                unless_kept(
                                                                    not_done("Topic not created", &e),
                                                                    creating.is_disposed(),
                                                                ),
                                                                ToastVariant::Error,
                                                            );
                                                            let _ = create_error.try_set(Some(e));
                                                        }
                                                    }
                                                    let _ = creating.try_set(false);
                                                });
                                            }
                                            class="za-solid disabled:bg-gray-600 disabled:cursor-not-allowed text-gray-900 font-semibold px-4 py-2 rounded-lg transition-colors text-sm"
                                        >
                                            {move || if creating.get() { "Creating..." } else { "Create Topic" }}
                                        </button>
                                        <button
                                            type="button"
                                            on:click=move |_| {
                                                show_new_topic.set(false);
                                                create_error.set(None);
                                            }
                                            class="text-gray-400 hover:text-white px-3 py-2 text-sm transition-colors"
                                        >
                                            "Cancel"
                                        </button>
                                    </div>
                                </div>
                            }
                        }
                    >
                        // Trigger is disabled (with a hint) when the zone has no
                        // sections yet — a topic needs a section to live in.
                        {move || {
                            let has_sections = !zone_sections.with(|s| s.is_empty());
                            if has_sections {
                                view! {
                                    <button
                                        type="button"
                                        on:click=move |_| {
                                            // Preselect first section so the form opens ready.
                                            if selected_section.get_untracked().is_empty() {
                                                if let Some(first) = zone_sections.get_untracked().first() {
                                                    selected_section.set(first.id.clone());
                                                }
                                            }
                                            show_new_topic.set(true);
                                        }
                                        class="flex items-center gap-2 za-chip-btn border px-4 py-2 rounded-lg transition-colors text-sm font-medium"
                                    >
                                        <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                            <circle cx="12" cy="12" r="10"/>
                                            <line x1="12" y1="8" x2="12" y2="16"/>
                                            <line x1="8" y1="12" x2="16" y2="12"/>
                                        </svg>
                                        "New Topic"
                                    </button>
                                }.into_any()
                            } else {
                                view! {
                                    <p class="text-gray-500 text-sm">
                                        "No sections exist in this zone yet."
                                    </p>
                                }.into_any()
                            }
                        }}
                    </Show>
                </div>
            </Show>

            // Loading
            <Show when=move || loading.get()>
                <div class="space-y-3">
                    <SectionSkeleton/>
                    <SectionSkeleton/>
                    <SectionSkeleton/>
                </div>
            </Show>

            // Content — the zone's sections as cards, each linking into its
            // topic list, with a per-section topic count derived from the store.
            <Show when=move || !loading.get()>
                {move || {
                    let secs = zone_sections.get();
                    // Canonicalise the `:category` URL param to the zone's URL
                    // slug before handing it to SectionCard — the param may be
                    // the zone's slug OR its immutable id (legacy links both
                    // route here via `resolve_zone_param`), but every outbound
                    // section href must read `/welcome/…`, never `/zone1/…`.
                    let cat = {
                        let zs = load_zones();
                        crate::stores::zones::resolve_zone_param(&category_slug(), &zs)
                            .map(|z| crate::stores::zones::zone_slug(z).to_string())
                            .unwrap_or_else(category_slug)
                    };
                    let last_active = store.last_active.get();

                    if secs.is_empty() && sections_lookup.get() == Lookup::TimedOut {
                        // No receipt before the deadline: say so, rather than
                        // claim the zone has no sections.
                        view! {
                            <div class="glass-card p-8 text-center">
                                <h2 class="text-xl font-bold text-white mb-2">"Sections Unavailable"</h2>
                                <p class="text-gray-400 text-sm">
                                    {timeout_detail(
                                        zone_is_gated(&category_slug(), &load_zones()),
                                        relay_for_totals
                                            .with_value(|r| r.sign_in().get())
                                            .page_reason(auth.get().is_nip07),
                                        "This zone's sections did not finish loading. Check your connection and try again.",
                                    )}
                                </p>
                            </div>
                        }.into_any()
                    } else if secs.is_empty() {
                        let empty_icon: Box<dyn FnOnce() -> leptos::prelude::AnyView + Send> = Box::new(|| view! {
                            <svg class="w-7 h-7 text-gray-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
                                <path d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z" stroke-linecap="round" stroke-linejoin="round"/>
                            </svg>
                        }.into_any());
                        // Admins get a "Create a section" CTA that deep-links to
                        // the admin panel's Channels tab (`?tab=channels`) — its
                        // "Create Channel" form is where sections are actually
                        // created (sections ARE channels). The admin panel's
                        // "Sections" tab is join-request approvals, not creation,
                        // so we must not land on bare /admin (Overview). Everyone
                        // else keeps the informational copy and a link back to
                        // the forums index.
                        if za_admin.get() {
                            view! {
                                <EmptyState
                                    icon=empty_icon
                                    title="No sections yet".to_string()
                                    description="This zone has no sections. Create the first one to get the community started.".to_string()
                                    action_label="Create a section".to_string()
                                    action_href=base_href("/admin?tab=channels")
                                />
                            }.into_any()
                        } else {
                            // Non-admins can't seed sections. Pick an escape that
                            // doesn't loop: a single-locked-zone member is
                            // auto-forwarded /forums → /forums/{home_zone}
                            // (ADR-107), so a "Back to Forums" link would bounce
                            // straight back to this same empty page. For them the
                            // real escape is the site root (matching the
                            // zone-first breadcrumb's "Home" crumb); multi-zone
                            // members and public-only users keep the forums index.
                            let (action_label, action_href) = if za_breadcrumb.home_zone().is_some() {
                                ("Back to Home".to_string(), base_href("/"))
                            } else {
                                ("Back to Forums".to_string(), base_href("/forums"))
                            };
                            view! {
                                <EmptyState
                                    icon=empty_icon
                                    title="No sections yet".to_string()
                                    description="This zone has no sections. An admin can seed one for the community.".to_string()
                                    action_label=action_label
                                    action_href=action_href
                                />
                            }.into_any()
                        }
                    } else {
                        // Admins get a per-card pencil that opens the rename
                        // modal seeded with that section's current metadata.
                        let is_admin = za_admin.get();
                        let cards: Vec<_> = secs.iter().map(|s| {
                            // True total (relay COUNT + live since), not
                            // the size of the history window held.
                            relay_for_totals.with_value(|r| store.request_total(r, &s.id));
                            let mc = store.total_for(&s.id);
                            let la = last_active.get(&s.id).copied().unwrap_or(0);
                            let on_edit = if is_admin {
                                let meta = s.clone();
                                Some(Callback::new(move |_: ()| {
                                    edit_target.set(Some(meta.clone()));
                                    edit_open.set(true);
                                }))
                            } else {
                                None
                            };
                            view! {
                                <SectionCard
                                    name=s.name.clone()
                                    description=s.description.clone()
                                    channel_id=s.id.clone()
                                    message_count=mc
                                    last_activity=la
                                    category=cat.clone()
                                    on_edit=on_edit
                                />
                            }
                        }).collect();
                        view! {
                            <div class="space-y-3">
                                {cards.into_iter().collect_view()}
                            </div>
                        }.into_any()
                    }
                }}
            </Show>

            // Admin section-rename modal. Re-created whenever `edit_target`
            // changes so each open prefills the newly-clicked section's fields;
            // the store folds the kind-41 edit back in when the relay echoes it.
            {move || edit_target.get().map(|meta| view! {
                <ChannelEditModal
                    is_open=edit_open
                    channel_id=meta.id
                    section=meta.section_tag
                    picture=meta.picture
                    initial_name=meta.name
                    initial_description=meta.description
                />
            })}
        </div>
        </Show>
        </Show>
    }
}

/// Skeleton loader for section cards.
#[component]
fn SectionSkeleton() -> impl IntoView {
    view! {
        <div class="section-list-card">
            <div class="space-y-2">
                <div class="h-5 skeleton rounded w-1/3"></div>
                <div class="h-3 skeleton rounded w-2/3"></div>
                <div class="flex gap-3 mt-3">
                    <div class="h-3 skeleton rounded w-16"></div>
                    <div class="h-3 skeleton rounded w-20"></div>
                </div>
            </div>
        </div>
    }
}

/// Publish a new TOPIC: a kind-42 root message e-tagging the selected section
/// channel. The topic title becomes the message content (the thread starter).
/// This is the same shape `SectionPage` produces for a root post, so the new
/// topic appears in the section's message list immediately on relay echo.
async fn publish_topic_root(
    auth: &crate::auth::AuthStore,
    zone_writer: crate::zone_crypto::store::ZoneWriter,
    relay: &RelayConnection,
    section_channel_id: &str,
    title: &str,
) -> Result<(), String> {
    if relay.connection_state().get_untracked() != ConnectionState::Connected {
        return Err("Relay not connected".to_string());
    }

    let pubkey = auth
        .pubkey()
        .get_untracked()
        .ok_or_else(|| "Not authenticated".to_string())?;

    let now = (js_sys::Date::now() / 1000.0) as u64;
    // NIP-10 root marker pointing at the section channel (kind-40) id, and
    // the topic marker that lists the root in the section's root list
    // (`#t:["topic"]`), as sealed roots are.
    let mut tags = vec![
        vec![
            "e".to_string(),
            section_channel_id.to_string(),
            String::new(),
            "root".to_string(),
        ],
        vec![
            "t".to_string(),
            nostr_bbs_sealed_original::TOPIC_MARKER.to_string(),
        ],
    ];
    // @handles typed into the topic title/body get ["p", pubkey] tags so
    // mentioned users / agents (e.g. @junkiejarvis) are addressable and
    // reachable via the relay's #p-filtered subscriptions.
    for hex in crate::components::mention_autocomplete::resolve_content_mentions(title) {
        if !tags
            .iter()
            .any(|t| t.len() >= 2 && t[0] == "p" && t[1] == hex)
        {
            tags.push(vec!["p".to_string(), hex]);
        }
    }

    let unsigned = nostr_bbs_core::UnsignedEvent {
        pubkey,
        created_at: now,
        kind: 42,
        tags,
        content: title.trim().to_string(),
    };
    // Encrypted zone (ADR-2016): encrypt to the zone key, or refuse without one.
    let unsigned = zone_writer
        .prepare(section_channel_id, auth.get_signer(), unsigned)
        .await?;

    let signed = auth.sign_event_async(unsigned).await?;

    // The form stays as it is until the relay has taken the topic.
    zone_writer.publish(relay, &signed).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn channel(name: &str, section: &str) -> ChannelMeta {
        ChannelMeta {
            id: format!("id-{name}"),
            name: name.to_string(),
            description: String::new(),
            section: section.to_string(),
            section_tag: section.to_string(),
            picture: String::new(),
            created_at: 0,
        }
    }

    fn zones(section_order: &str) -> Vec<Zone> {
        serde_json::from_str(&format!(
            r#"[{{"id":"zone2","slug":"minimoonoir","display_name":"Minimoonoir",
                "required_cohorts":["zone2"],"visibility":"locked","encrypted":true,
                "section_order":{section_order}}}]"#
        ))
        .expect("zone config parses")
    }

    fn names(list: &[ChannelMeta]) -> Vec<&str> {
        list.iter().map(|c| c.name.as_str()).collect()
    }

    #[test]
    fn a_pinned_section_leads_the_zone_page() {
        let channels = [
            channel("Events", "zone2-events"),
            channel("Music", "zone2-music"),
            channel("Photos", "zone2-photos"),
            channel("Rants", "zone2-rants"),
        ];
        let zs = zones(r#"["zone2-rants"]"#);
        // By the zone's slug and by its id: both addresses reach the page.
        for param in ["minimoonoir", "zone2"] {
            let out = sections_for_zone(&channels, param, &zs);
            assert_eq!(names(&out), ["Rants", "Events", "Music", "Photos"]);
        }
    }

    #[test]
    fn a_zone_with_no_pins_lists_sections_by_name() {
        let channels = [
            channel("photos", "zone2-photos"),
            channel("Events", "zone2-events"),
            channel("Music", "zone2-music"),
        ];
        let out = sections_for_zone(&channels, "minimoonoir", &zones("[]"));
        assert_eq!(names(&out), ["Events", "Music", "photos"]);
    }
}
