//! The on/off variables in the workers' `wrangler.toml` templates: every value
//! is clear and in quotes, and each reads as the deploy runbook's table says.

use nostr_bbs_core::switches;

const TEMPLATES: [(&str, &str); 4] = [
    (
        "auth",
        include_str!("../../nostr-bbs-auth-worker/wrangler.toml"),
    ),
    (
        "pod",
        include_str!("../../nostr-bbs-pod-worker/wrangler.toml"),
    ),
    ("relay", include_str!("../wrangler.toml")),
    (
        "search",
        include_str!("../../nostr-bbs-search-worker/wrangler.toml"),
    ),
];

fn value(toml: &str, name: &str) -> Option<String> {
    toml.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        if key.trim() != name {
            return None;
        }
        // The workers take a value without quotes too, but `wrangler` hands it
        // over as JSON, and the clients take only the text "true".
        let quoted = value
            .trim()
            .strip_prefix('"')
            .and_then(|v| v.split_once('"'));
        let (value, rest) = quoted.unwrap_or_else(|| panic!("{name} needs quotes: {value}"));
        assert!(
            rest.is_empty() || rest.trim_start().starts_with('#'),
            "{line}"
        );
        Some(value.to_string())
    })
}

#[test]
fn every_switch_in_a_template_is_clear() {
    for (worker, toml) in TEMPLATES {
        for switch in switches::ALL {
            let raw = value(toml, switch.name());
            assert!(
                switch.parse(raw.as_deref()).is_ok(),
                "{worker} {} = {raw:?}",
                switch.name()
            );
        }
    }
}

#[test]
fn the_templates_switch_these_on() {
    let on = |worker: &str| -> Vec<&str> {
        let (_, toml) = TEMPLATES.into_iter().find(|(w, _)| *w == worker).unwrap();
        switches::ALL
            .into_iter()
            .filter(|s| value(toml, s.name()).is_some())
            .filter(|s| s.parse(value(toml, s.name()).as_deref()) == Ok(true))
            .map(|s| s.name())
            .collect()
    };
    assert_eq!(on("auth"), ["JEV_RATIONALE_CHECK"]);
    assert_eq!(on("pod"), ["ZONE_MEDIA_VIDEO_EPUB"]);
    assert_eq!(on("relay"), ["JEV_TRIAGE"]);
    assert!(on("search").is_empty());
}
