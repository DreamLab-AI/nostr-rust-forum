//! Cross-Federation Stratum Mesh page (BBS-style text terminal, Capybara voice
//! cockpit, and graphical telemetry) — gated for delegated users (D28 / ADR-2046).

use leptos::prelude::*;
use nostr_bbs_client_core::stratum::ui::StratumMeshWorkspace;

use crate::auth::use_auth;
use crate::stores::zone_access::use_zone_access;

/// Gated `/stratum` page in the modern forum PWA.
#[component]
pub fn StratumPage() -> impl IntoView {
    let auth = use_auth();
    let zone_access = use_zone_access();
    let pubkey = auth.pubkey();
    let delegated =
        Memo::new(move |_| zone_access.can_access_stratum_mesh(pubkey.get().as_deref()));

    view! {
        <div class="max-w-6xl mx-auto px-3 sm:px-6 py-4 sm:py-6 space-y-4">
            <Show
                when=move || delegated.get()
                fallback=|| view! {
                    <div class="rounded-xl border border-gray-700 bg-gray-900/80 p-6 text-center space-y-2">
                        <h1 class="text-lg font-semibold text-amber-300">"Cross-Federation Stratum Interface"</h1>
                        <p class="text-sm text-gray-300">
                            "Access to the Stratum BBS terminal, client-side voice cockpit and graphical mesh telemetry is restricted to delegated accounts."
                        </p>
                        <p class="text-xs text-gray-400">
                            "An administrator can enable your account via the \"Stratum Mesh\" checkbox in Admin → Users."
                        </p>
                    </div>
                }
            >
                <StratumMeshWorkspace />
            </Show>
        </div>
    }
}
