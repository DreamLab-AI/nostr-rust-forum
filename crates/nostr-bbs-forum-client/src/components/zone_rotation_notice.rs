//! The member's notice that a zone's key rotation is pending (ADR-2040
//! decision 10): one quiet line, with no names and no counts.
//!
//! Nothing renders, and nothing is asked of the relay, unless the zone is
//! encrypted and the relay's rotation registry is on. A member's client
//! learns that from one `GET /api/zone-rotation/pending` per sign-in; an
//! admin's from the admin probe at sign-in, which also lists the debts. A
//! member signing with a NIP-07 extension is not probed here: the request is
//! a signature, and an extension may prompt for it.

use leptos::prelude::*;
use leptos::task::spawn_local;

use crate::auth::use_auth;
use crate::stores::zone_access::use_zone_access;
use crate::stores::zones::{load_zones, resolve_zone_param};
use crate::zone_crypto::rotation_run::try_use_rotation_store;

/// The id of the encrypted zone `slug` names, if it names one.
fn encrypted_zone_id(slug: &str) -> Option<String> {
    if !crate::zone_crypto::encryption_enabled() {
        return None;
    }
    let zones = load_zones();
    resolve_zone_param(slug, &zones)
        .filter(|z| crate::zone_crypto::zone_is_encrypted(true, z.encrypted))
        .map(|z| z.id.clone())
}

/// "Key rotation pending for this zone", shown to readers of the zone named
/// by `zone_slug` while it owes a rotation.
#[component]
pub fn ZoneRotationNotice(#[prop(into)] zone_slug: Signal<String>) -> impl IntoView {
    let Some(rotation) = try_use_rotation_store() else {
        return ().into_any();
    };
    let auth = use_auth();
    let access = use_zone_access();

    // One member probe per sign-in, for a member whose signer does not prompt.
    // An admin is covered by the sign-in probe; a member of a zone that is not
    // encrypted is never probed.
    Effect::new(move |_| {
        let (Some(me), true) = (auth.pubkey().get(), access.loaded.get()) else {
            return;
        };
        if access.is_admin.get() || encrypted_zone_id(&zone_slug.get()).is_none() {
            return;
        }
        if auth.state().with_untracked(|s| s.is_nip07) {
            return;
        }
        let Some(signer) = auth.get_signer() else {
            return;
        };
        spawn_local(async move {
            rotation.probe_member(&*signer, &me).await;
        });
    });

    view! {
        {move || {
            let zone = encrypted_zone_id(&zone_slug.get())?;
            rotation.zone_pending(&zone).then(|| view! {
                <p class="text-xs text-amber-300/80 mt-1" role="status">
                    "Key rotation pending for this zone"
                </p>
            })
        }}
    }
    .into_any()
}
