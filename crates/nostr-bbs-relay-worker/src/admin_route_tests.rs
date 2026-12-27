//! Every admin route that writes asks for the admin's standing
//! (`nostr_bbs_core::admin_standing`).

/// Every admin check of a request that writes asks for the standing: the check
/// that does not is made with `GET` only, in every file of this crate.
#[test]
fn every_admin_write_asks() {
    fn sources(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|e| e == "rs") {
                found.push(path);
            }
        }
    }
    let mut files = Vec::new();
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    sources(&src, &mut files);

    let (any, active) = (
        "auth::require_nip98_admin(",
        "auth::require_nip98_active_admin",
    );
    let (mut reads, mut writes) = (0, 0);
    for file in files {
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        if name == "admin_route_tests.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap();
        let call = |rest: &str| -> String {
            let end = rest.find(")\n").unwrap_or(rest.len());
            rest[..end].to_string()
        };
        for rest in text.split(any).skip(1) {
            assert!(call(rest).contains("\"GET\""), "{name}: {}", call(rest));
            reads += 1;
        }
        writes += text.matches(active).count();
        // An admin check made without either is one of an event or a socket.
        if text.contains("auth::is_admin(") {
            assert_eq!(name, "topic_groups.rs");
        }
    }
    // 14 routes, one for the five of the zone rotation, and the three below.
    assert!(reads > 5);
    assert_eq!(writes, 18);
}

/// Only the two routes that lift a state say whose they lift.
#[test]
fn only_a_lift_can_be_the_exception() {
    let src = include_str!("user_admin.rs");
    for (name, lifts) in [
        ("handle_suspend", "suspension_lifted(&body_bytes)"),
        ("handle_silence", "silence_lifted(&body_bytes)"),
    ] {
        let body = src.split_once(&format!("async fn {name}(")).unwrap().1;
        let body = &body[..body.find("\n}\n").unwrap()];
        assert!(body.contains(lifts), "{name}");
    }
    assert_eq!(
        src.matches("auth::require_nip98_active_admin_or_own(")
            .count(),
        2
    );
}

/// What is written about members is read by an admin in good standing only: their
/// notes, the audit log and the reports.
#[test]
fn reads_about_members_ask_too() {
    for (src, name) in [
        (include_str!("user_admin.rs"), "handle_notes_get"),
        (include_str!("audit.rs"), "handle_audit_log_list"),
        (include_str!("moderation.rs"), "handle_list_reports"),
    ] {
        let body = src.split_once(&format!("async fn {name}(")).unwrap().1;
        let body = &body[..body.find("\n}\n").unwrap()];
        assert!(body.contains("auth::require_nip98_active_admin("), "{name}");
    }
}

/// A device key is refused before anybody is made an admin.
#[test]
fn a_grant_asks_whether_it_is_a_device_key() {
    let src = include_str!("whitelist.rs");
    let body = src.split_once("async fn handle_set_admin(").unwrap().1;
    let body = &body[..body.find("\n}\n").unwrap()];
    let asked = body
        .find("if let Some(reason) = crate::trust::admin_grant_refusal(")
        .unwrap();
    assert!(body[..asked].trim_end().ends_with("if new_admin_status {"));
    assert!(asked < body.find("prepare(").unwrap());
}
