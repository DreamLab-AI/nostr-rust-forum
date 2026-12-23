//! The shared emoji picker, used by the composer and the reaction bar.
//!
//! Progressive tiers, cheapest first, so the common case costs nothing:
//!
//! 1. **Quick row** — the caller's compiled-in set
//!    ([`COMPOSER_QUICK`](nostr_bbs_client_core::emoji::COMPOSER_QUICK) or
//!    [`REACTION_QUICK`](nostr_bbs_client_core::emoji::REACTION_QUICK)).
//! 2. **Recent** — what the viewer picked lately
//!    ([`RecentEmojiStore`](crate::stores::recent_emoji::RecentEmojiStore)).
//! 3. **Mine** — the viewer's custom emoji, with the add box and per-emoji
//!    remove control the reaction bar has always had.
//! 4. **More** — the full Unicode catalogue by category, one category mounted
//!    at a time (never ~1,900 buttons at once), with a skin-tone choice.
//!
//! The search box searches the whole catalogue. The catalogue is not in the
//! WASM: the first "More" or the first keystroke fetches it
//! ([`loader`](nostr_bbs_client_core::emoji::loader)), once per session and
//! shared by every picker on the page. If that fetch fails, tiers 1–3 keep
//! working and a small retry control replaces the catalogue grid.
//!
//! The picker only *selects*: it hands the emoji to `on_select` and lets the
//! caller act (the composer inserts it; the reaction bar toggles a reaction
//! through its existing publish path). It records the pick as recent first.
//!
//! Keyboard: the search box takes focus on open (not on touch-first devices,
//! where the on-screen keyboard would cover the picker); arrow keys move
//! between emoji inside a grid, ArrowDown from the search box enters the
//! first grid, and Escape closes via `on_close` (the caller returns focus to
//! its trigger).

use leptos::html;
use leptos::prelude::*;
use nostr_bbs_client_core::emoji::loader::{catalogue_state, ensure_loaded, CatalogueState};
use nostr_bbs_client_core::emoji::DEFAULT_SEARCH_LIMIT;
use wasm_bindgen::JsCast;

use crate::stores::custom_emoji::{use_custom_emoji_store, MAX_EMOJI_CHARS};
use crate::stores::recent_emoji::use_recent_emoji_store;

/// Columns of `.emoji-grid` (style.css); arrow-key Up/Down move by this much.
const GRID_COLUMNS: i32 = 8;

/// Skin-tone choices: the default plus the five Fitzpatrick modifiers, each
/// shown on a raised hand.
const TONES: &[(&str, &str)] = &[
    ("\u{270B}", "Default skin tone"),
    ("\u{270B}\u{1F3FB}", "Light skin tone"),
    ("\u{270B}\u{1F3FC}", "Medium-light skin tone"),
    ("\u{270B}\u{1F3FD}", "Medium skin tone"),
    ("\u{270B}\u{1F3FE}", "Medium-dark skin tone"),
    ("\u{270B}\u{1F3FF}", "Dark skin tone"),
];

/// Whether the primary pointer is coarse (a finger). Autofocusing a text box
/// there raises the on-screen keyboard over the picker.
fn coarse_pointer() -> bool {
    web_sys::window()
        .and_then(|w| w.match_media("(pointer: coarse)").ok().flatten())
        .map(|m| m.matches())
        .unwrap_or(false)
}

/// Capitalise a catalogue label for display (`smileys & emotion` → `Smileys & emotion`).
fn sentence_case(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// Move focus between emoji buttons in the same grid with the arrow keys.
/// Returns `true` when it handled the key.
fn move_focus(ev: &web_sys::KeyboardEvent) -> bool {
    let delta = match ev.key().as_str() {
        "ArrowLeft" => -1,
        "ArrowRight" => 1,
        "ArrowUp" => -GRID_COLUMNS,
        "ArrowDown" => GRID_COLUMNS,
        _ => return false,
    };
    let Some(target) = ev
        .target()
        .and_then(|t| t.dyn_into::<web_sys::Element>().ok())
    else {
        return false;
    };
    if !target.has_attribute("data-emoji-cell") {
        return false;
    }
    let Some(grid) = target.closest(".emoji-grid").ok().flatten() else {
        return false;
    };
    let Ok(cells) = grid.query_selector_all("[data-emoji-cell]") else {
        return false;
    };
    let len = cells.length() as i32;
    let mut index = -1;
    for i in 0..len {
        if cells.item(i as u32).as_ref() == Some(target.as_ref()) {
            index = i;
            break;
        }
    }
    if index < 0 {
        return false;
    }
    let next = (index + delta).clamp(0, len - 1);
    if let Some(el) = cells
        .item(next as u32)
        .and_then(|n| n.dyn_into::<web_sys::HtmlElement>().ok())
    {
        let _ = el.focus();
    }
    true
}

/// Focus the first emoji button inside `root`, if any.
fn focus_first_cell(root: &web_sys::Element) {
    if let Some(el) = root
        .query_selector("[data-emoji-cell]")
        .ok()
        .flatten()
        .and_then(|n| n.dyn_into::<web_sys::HtmlElement>().ok())
    {
        let _ = el.focus();
    }
}

/// One emoji button. `data-emoji-cell` is what the arrow keys walk.
fn cell(emoji: String, label: String, pick: UnsyncCallback<String>) -> impl IntoView {
    let shown = emoji.clone();
    view! {
        <button
            type="button"
            class="emoji-btn"
            data-emoji-cell=""
            title=label.clone()
            aria-label=label
            on:click=move |_| pick.run(emoji.clone())
        >
            {shown}
        </button>
    }
}

/// The picker panel. The caller owns the open state, the trigger button and
/// the panel's position (`class`).
#[component]
pub(crate) fn EmojiPicker(
    /// The first tier: the caller's compiled-in quick set.
    quick: &'static [&'static str],
    /// Called with the chosen emoji (already recorded as recent).
    #[prop(into)]
    on_select: UnsyncCallback<(String,)>,
    /// Called on Escape; the caller closes and refocuses its trigger.
    #[prop(into)]
    on_close: UnsyncCallback<()>,
    /// Accessible name of the panel ("Add reaction", "Insert emoji").
    #[prop(into)]
    label: String,
    /// Positioning classes for the panel (it is absolutely positioned).
    #[prop(default = "absolute bottom-full left-0 mb-2")]
    class: &'static str,
) -> impl IntoView {
    let recent = use_recent_emoji_store();
    let custom = use_custom_emoji_store();
    let state: RwSignal<CatalogueState> = RwSignal::from(catalogue_state());

    let query = RwSignal::new(String::new());
    let expanded = RwSignal::new(false);
    let active_group = RwSignal::new(0usize);
    let emoji_draft = RwSignal::new(String::new());

    let panel_ref = NodeRef::<html::Div>::new();
    let search_ref = NodeRef::<html::Input>::new();

    let pick = UnsyncCallback::new(move |emoji: String| {
        recent.record(&emoji);
        on_select.run((emoji,));
    });

    // Focus the search box once it mounts, except on touch-first devices.
    Effect::new(move |_| {
        if let Some(el) = search_ref.get() {
            if !coarse_pointer() {
                let _ = el.focus();
            }
        }
    });

    let add_custom = move || {
        if custom.add(&emoji_draft.get_untracked()) {
            emoji_draft.set(String::new());
        }
    };

    let searching = move || !query.get().trim().is_empty();

    // The catalogue-backed grid for the current search or category; the same
    // loading / retry states serve both.
    let catalogue_view = move |for_search: bool| {
        match state.get() {
            CatalogueState::Ready(cat) => {
                let tone = recent.tone();
                let entries: Vec<(String, String)> = if for_search {
                    cat.search(&query.get(), DEFAULT_SEARCH_LIMIT)
                        .into_iter()
                        .map(|e| (e.with_tone(tone).to_string(), e.name.clone()))
                        .collect()
                } else {
                    cat.group_entries(active_group.get())
                        .iter()
                        .map(|e| (e.with_tone(tone).to_string(), e.name.clone()))
                        .collect()
                };
                if entries.is_empty() {
                    view! { <p class="px-1 py-2 text-xs text-gray-400">"No matching emoji"</p> }
                        .into_any()
                } else {
                    view! {
                        <div class="emoji-grid" role="group" aria-label=if for_search { "Search results" } else { "Emoji" }>
                            {entries.into_iter().map(|(e, name)| cell(e, name, pick)).collect_view()}
                        </div>
                    }
                    .into_any()
                }
            }
            CatalogueState::Failed(_) => view! {
                // While searching, the tiers below the search box are hidden,
                // so keep the quick row reachable under the retry line.
                {for_search.then(|| view! {
                    <div class="emoji-grid mb-1" role="group" aria-label="Quick">
                        {quick.iter().map(|&e| cell(e.to_string(), e.to_string(), pick)).collect_view()}
                    </div>
                })}
                <p class="px-1 py-2 text-xs text-gray-400" role="status">
                    "Couldn\u{2019}t load the emoji list. "
                    <button
                        type="button"
                        class="underline text-amber-400 hover:text-amber-300 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-amber-400/60 rounded"
                        on:click=move |_| ensure_loaded()
                    >
                        "Retry"
                    </button>
                </p>
            }
            .into_any(),
            CatalogueState::Idle | CatalogueState::Loading => view! {
                <p class="px-1 py-2 text-xs text-gray-400" role="status">"Loading emoji\u{2026}"</p>
            }
            .into_any(),
        }
    };

    view! {
        <div
            node_ref=panel_ref
            class=format!("{class} glass-card p-2 rounded-xl shadow-lg z-50 w-[min(18rem,calc(100vw-2rem))] max-h-[min(30rem,75vh)] overflow-y-auto")
            role="dialog"
            aria-label=label
            on:keydown=move |ev| {
                if ev.key() == "Escape" {
                    ev.prevent_default();
                    ev.stop_propagation();
                    on_close.run(());
                } else if move_focus(&ev) {
                    ev.prevent_default();
                }
            }
        >
            <input
                node_ref=search_ref
                type="search"
                class="w-full mb-2 px-2 py-1 rounded-md bg-gray-800/70 border border-gray-600/50 text-sm text-gray-100 placeholder-gray-500 focus:outline-none focus:border-amber-500/60"
                placeholder="Search emoji"
                aria-label="Search emoji"
                autocomplete="off"
                prop:value=move || query.get()
                on:input=move |ev| {
                    query.set(event_target_value(&ev));
                    ensure_loaded();
                }
                on:keydown=move |ev| {
                    if ev.key() == "ArrowDown" {
                        if let Some(panel) = panel_ref.get_untracked() {
                            ev.prevent_default();
                            let panel: web_sys::Element = panel.into();
                            focus_first_cell(&panel);
                        }
                    } else if ev.key() == "Enter" {
                        // Enter picks the best match, as in other chat pickers.
                        ev.prevent_default();
                        if let CatalogueState::Ready(cat) = state.get_untracked() {
                            if let Some(e) = cat.search(&query.get_untracked(), 1).first() {
                                pick.run(e.with_tone(recent.tone_untracked()).to_string());
                            }
                        }
                    }
                }
            />

            <Show
                when=searching
                fallback=move || view! {
                    // Tier 1: quick row.
                    <div class="emoji-grid" role="group" aria-label="Quick">
                        {quick.iter().map(|&e| cell(e.to_string(), e.to_string(), pick)).collect_view()}
                    </div>

                    // Tier 2: recently used.
                    <Show when=move || !recent.emojis().is_empty()>
                        <p class="mt-2 mb-1 px-1 text-[10px] uppercase tracking-wide text-gray-500">"Recent"</p>
                        <div class="emoji-grid" role="group" aria-label="Recently used">
                            <For each=move || recent.emojis() key=|e| e.clone() let:e>
                                {cell(e.clone(), e, pick)}
                            </For>
                        </div>
                    </Show>

                    // Tier 3: the viewer's own emoji, with remove controls and
                    // the add box (the OS emoji keyboard is the right tool for
                    // typing a glyph that is not in the catalogue).
                    <p class="mt-2 mb-1 px-1 text-[10px] uppercase tracking-wide text-gray-500">"Mine"</p>
                    <Show when=move || !custom.emojis().is_empty()>
                        <div class="emoji-grid" role="group" aria-label="My emoji">
                            <For each=move || custom.emojis() key=|e| e.clone() let:mine>
                                {
                                    let for_remove = mine.clone();
                                    let for_label = mine.clone();
                                    view! {
                                        <span class="relative inline-flex justify-center">
                                            {cell(mine.clone(), mine.clone(), pick)}
                                            // Remove: always rendered (no hover on
                                            // touch), small and on the corner so it
                                            // never reflows the grid.
                                            <button
                                                type="button"
                                                class="absolute -top-1 -right-1 w-3.5 h-3.5 inline-flex items-center justify-center rounded-full bg-gray-800 border border-gray-600/60 text-[9px] leading-none text-gray-400 opacity-80 hover:opacity-100 hover:text-red-400 focus-visible:opacity-100 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-red-400/60 transition-opacity"
                                                on:click=move |ev| {
                                                    ev.stop_propagation();
                                                    custom.remove(&for_remove);
                                                }
                                                aria-label=format!("Remove {} from my emoji", for_label)
                                                title="Remove"
                                            >
                                                "\u{00D7}"
                                            </button>
                                        </span>
                                    }
                                }
                            </For>
                        </div>
                    </Show>
                    <div class="flex items-center gap-1 mt-1">
                        <input
                            type="text"
                            class="w-24 px-1.5 py-0.5 rounded-md bg-gray-800/70 border border-gray-600/50 text-sm text-gray-100 placeholder-gray-500 focus:outline-none focus:border-amber-500/60"
                            maxlength=MAX_EMOJI_CHARS.to_string()
                            placeholder="Add emoji"
                            aria-label="Add your own emoji"
                            prop:value=move || emoji_draft.get()
                            on:input=move |ev| emoji_draft.set(event_target_value(&ev))
                            on:keydown=move |ev| {
                                if ev.key() == "Enter" {
                                    ev.prevent_default();
                                    add_custom();
                                }
                            }
                        />
                        <button
                            type="button"
                            class="px-1.5 py-0.5 rounded-md text-xs text-gray-300 bg-gray-700/60 hover:bg-amber-500/25 hover:text-amber-300 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-amber-400/60 transition-colors"
                            on:click=move |_| add_custom()
                            title="Save emoji"
                        >
                            "Add"
                        </button>
                        <button
                            type="button"
                            class="ml-auto px-2 py-0.5 rounded-md text-xs text-gray-300 bg-gray-700/60 hover:bg-amber-500/25 hover:text-amber-300 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-amber-400/60 transition-colors"
                            aria-expanded=move || if expanded.get() { "true" } else { "false" }
                            on:click=move |_| {
                                expanded.update(|v| *v = !*v);
                                ensure_loaded();
                            }
                        >
                            {move || if expanded.get() { "Less" } else { "More" }}
                        </button>
                    </div>

                    // Tier 4: the full catalogue, one category at a time.
                    <Show when=move || expanded.get()>
                        <div class="mt-2 pt-2 border-t border-gray-600/40">
                            {move || match state.get() {
                                CatalogueState::Ready(cat) => {
                                    let tabs = cat
                                        .groups
                                        .iter()
                                        .enumerate()
                                        .map(|(i, g)| {
                                            let name = sentence_case(&g.label);
                                            view! {
                                                <button
                                                    type="button"
                                                    role="tab"
                                                    class=move || if active_group.get() == i {
                                                        "shrink-0 w-8 h-8 rounded-md text-lg leading-none bg-amber-500/20 ring-1 ring-amber-400/50"
                                                    } else {
                                                        "shrink-0 w-8 h-8 rounded-md text-lg leading-none opacity-70 hover:opacity-100 hover:bg-gray-700/50"
                                                    }
                                                    aria-selected=move || if active_group.get() == i { "true" } else { "false" }
                                                    aria-label=name.clone()
                                                    title=name
                                                    on:click=move |_| active_group.set(i)
                                                >
                                                    {g.icon.clone()}
                                                </button>
                                            }
                                        })
                                        .collect_view();
                                    view! {
                                        <div class="flex gap-0.5 overflow-x-auto pb-1" role="tablist" aria-label="Emoji categories">
                                            {tabs}
                                        </div>
                                    }
                                    .into_any()
                                }
                                _ => ().into_any(),
                            }}
                            <div class="flex items-center gap-0.5 my-1" role="group" aria-label="Skin tone">
                                {TONES.iter().enumerate().map(|(i, &(hand, name))| {
                                    let tone = i as u8;
                                    view! {
                                        <button
                                            type="button"
                                            class=move || if recent.tone() == tone {
                                                "w-6 h-6 rounded text-sm leading-none bg-amber-500/20 ring-1 ring-amber-400/50"
                                            } else {
                                                "w-6 h-6 rounded text-sm leading-none opacity-60 hover:opacity-100"
                                            }
                                            aria-pressed=move || if recent.tone() == tone { "true" } else { "false" }
                                            aria-label=name
                                            title=name
                                            on:click=move |_| recent.set_tone(tone)
                                        >
                                            {hand}
                                        </button>
                                    }
                                }).collect_view()}
                            </div>
                            <div role="tabpanel">{move || catalogue_view(false)}</div>
                        </div>
                    </Show>
                }
            >
                <div>{move || catalogue_view(true)}</div>
            </Show>
        </div>
    }
}
