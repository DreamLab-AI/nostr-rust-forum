//! Decorative companion. Only attachment and local voice state reach the artwork.
//! A replay is an explicit local gesture and never inferred from a session.
use leptos::prelude::*;
use send_wrapper::SendWrapper;
use std::{cell::RefCell, rc::Rc};
use wasm_bindgen::prelude::*;

#[wasm_bindgen(module = "/js/stratum-avatar.js")]
extern "C" {
    #[wasm_bindgen(js_name = mountAvatar, catch)]
    fn mount(canvas: &web_sys::HtmlCanvasElement) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(js_name = updateAvatar)]
    fn update(handle: &JsValue, capybara: bool, live: bool, replay: u32);
    #[wasm_bindgen(js_name = disposeAvatar)]
    fn dispose(handle: &JsValue);
}

#[component]
pub(super) fn Avatar(
    live: Signal<bool>,
    pose: RwSignal<crate::stratum::terminal::VoicePose>,
) -> impl IntoView {
    let capybara = RwSignal::new(false);
    let replay = RwSignal::new(0u32);
    let canvas = NodeRef::<leptos::html::Canvas>::new();
    let handle = Rc::new(RefCell::new(None));
    let cleanup = SendWrapper::new(handle.clone());
    on_cleanup(move || {
        if let Some(h) = cleanup.borrow_mut().take() {
            dispose(&h);
        }
    });
    Effect::new(move |_| {
        let Some(el) = canvas.get() else { return };
        let mut slot = handle.borrow_mut();
        if slot.is_none() {
            *slot = mount(&el).ok();
        }
        if let Some(h) = slot.as_ref() {
            update(h, capybara.get(), live.get(), replay.get());
        }
    });

    let button = "padding:.45rem .8rem;min-height:44px;border-radius:2rem;border:1px solid currentColor;font-size:.875rem";
    view! {
        <div class="stratum-avatar" data-voice=move||pose.get().as_str() style="display:flex;align-items:center;justify-content:center;flex-wrap:wrap;gap:.75rem">
            <div aria-hidden="true" style="width:min(100%,clamp(104px,22vh,240px));aspect-ratio:1;position:relative;border-radius:50%;overflow:hidden;background:#081625;color:#fbbf24">
                <svg viewBox="0 0 100 100" style="width:100%;height:100%">
                    <Show when=move || capybara.get() fallback=move || view! {
                        <ellipse cx="50" cy="50" rx="40" ry="14" transform="rotate(-26 50 50)" fill="none" stroke="#7dd3fc"/>
                        <circle cx="50" cy="50" r="17" fill="currentColor"/>
                        <circle cx="86" cy="32" r="4" fill="#7dd3fc"/>
                    }>
                        <g fill="#9a613a">
                            <circle cx="29" cy="33" r="7"/>
                            <circle cx="71" cy="33" r="7"/>
                            <rect x="22" y="28" width="56" height="52" rx="23"/>
                        </g>
                        <circle cx="50" cy="22" r="9" fill="#fb923c"/>
                        <g fill="#241710">
                            <circle cx="35" cy="48" r="3"/>
                            <circle cx="65" cy="48" r="3"/>
                            <ellipse cx="50" cy="59" rx="7" ry="4"/>
                            <path d="M50 59v9m-10 -2q10 5 20 0" fill="none" stroke="#241710" stroke-width="2"/>
                        </g>
                        <Show when=move || replay.get() != 0>
                            <path fill="#fde68a" d="m17 15 2 7 6 2-6 2-2 7-2-7-6-2 6-2zM83 25l2 7 6 2-6 2-2 7-2-7-6-2 6-2z"/>
                        </Show>
                    </Show>
                </svg>
                <canvas node_ref=canvas style="position:absolute;inset:0;width:100%;height:100%;visibility:hidden"></canvas>
            </div>
            <details class="workspace-avatar-options">
                <summary>"Avatar"</summary>
                <button type="button" style=button on:click=move |_| { capybara.update(|v| *v = !*v); replay.set(0); }>
                    {move || if capybara.get() { "Show orbit core" } else { "Show capybara" }}
                </button>
                <Show when=move || capybara.get()>
                    <button type="button" style=button on:click=move |_| replay.update(|n| *n = n.wrapping_add(1))>
                        "Replay celebration"
                    </button>
                    <span style="position:absolute;clip-path:inset(50%);width:1px;height:1px;overflow:hidden" role="status">
                        {move || if replay.get() % 2 == 1 { "Thrilled!" } else if replay.get() != 0 { "Celebrating!" } else { "" }}
                    </span>
                </Show>
            </details>
        </div>
    }
}
