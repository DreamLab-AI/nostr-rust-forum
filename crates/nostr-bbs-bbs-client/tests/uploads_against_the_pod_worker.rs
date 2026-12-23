#![cfg(not(target_arch = "wasm32"))]
//! The clients' upload URLs, judged by the pod worker.
//!
//! Both halves are the shipped code: the BBS decides where a picked picture
//! goes (`plan_upload`), client-core names it and builds the URL it is sent to,
//! and the worker's own route parser and rules take that URL apart. One zone
//! configuration, as one string, is given to both sides.

use nostr_bbs_bbs_client::upload::plan_upload;
use nostr_bbs_client_core::stores::zones::Zone;
use nostr_bbs_client_core::utils::pod_client::{pod_object_name, thumb_filename, UploadTarget};
use nostr_bbs_client_core::utils::restricted_media::{media_target_for, MediaTarget};

use nostr_bbs_pod_worker::test_exports::{
    self as pod, Access, AccessRequest, Decision, Purpose, Upload, WhitelistRow, ZoneMediaPath,
    ZonePolicy, ZonePut,
};

const POD: &str = "https://pods.example.com";
const OWNER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const JPEG: &[u8] = &[0xff, 0xd8, 0xff, 0xe0, 0, 0x10, b'J', b'F', b'I', b'F', 0];

const ZONES: &str = r#"[
    {"id": "lobby", "visibility": "public", "write_cohorts": ["members"]},
    {"id": "members", "visibility": "locked", "required_cohorts": ["members"]},
    {"id": "sealed", "visibility": "locked", "required_cohorts": ["members"], "encrypted": true}
]"#;

/// The URLs (picture, thumbnail) the BBS sends for a photo picked on a board
/// with this section, or its refusal.
fn bbs_sends(section: &str, config: Option<&str>) -> Result<[String; 2], String> {
    let zones: Vec<Zone> = config.map_or_else(Vec::new, |c| serde_json::from_str(c).unwrap());
    let ids: Vec<String> = zones.iter().map(|z| z.id.clone()).collect();
    let target = media_target_for(Some(section), config.map(|_| ids.as_slice()));
    let file = "Caf\u{e9} photo (1).JPG";
    let size = JPEG.len() as u64;
    let upload = plan_upload(file, "image/jpeg", size, &target, &zones, true)?;
    let name = pod_object_name(file, "1800000000000-0a1b");
    let url = |name: &str| upload.upload_url(POD, OWNER, name);
    Ok([url(&name), url(&thumb_filename(&name))])
}

/// What the worker makes of a picture its owner, a member, PUTs to `url`.
fn worker_accepts(url: &str, config: Option<&str>) -> Result<(), &'static str> {
    let url = worker::Url::parse(url).map_err(|_| "not a URL")?;
    let (owner, path) = pod::pod_route(url.path()).ok_or("no such route")?;
    assert_eq!(owner, OWNER);
    let vars = |name: &str| match name {
        "ZONE_CONFIG" => config.map(str::to_string),
        "ENCRYPTION_ENABLED" => Some("true".to_string()),
        "MEDIA_PUBLIC_REQUIRE_FOR" => Some("on".to_string()),
        _ => None,
    };
    match pod::clear_write(&worker::Method::Put, path, &url, &vars) {
        Ok((_, Purpose::Fine)) => {}
        Ok((_, Purpose::Unstated)) | Err(_) => return Err("public_purpose_required"),
    }
    let Some(zone_path) = pod::classify(path) else {
        return Ok(()); // The owner's own folder: the ordinary access rules.
    };
    let policy = ZonePolicy::from_vars(&vars);
    let row = WhitelistRow {
        cohorts: vec!["members".into()],
        ..Default::default()
    };
    let request = AccessRequest {
        access: Access::Write,
        owner: OWNER,
        requester: Some(OWNER),
        static_admin: false,
        archivist: false,
        requester_row: Some(&row),
        device_owner_row: None,
        zones: policy.zones.as_deref(),
        now: 1_800_000_000,
    };
    if pod::decide(&zone_path, &request) != Decision::Allow {
        return Err("forbidden");
    }
    let ZoneMediaPath::Object { zone, name } = zone_path else {
        return Err("not an object");
    };
    let put = ZonePut {
        zone,
        name,
        content_type: "image/jpeg",
        declared_len: Some(JPEG.len() as u64),
        body: JPEG,
        arrival_secs: 1_800_000_000,
    };
    match pod::judge_zone_put(&policy, &put) {
        Ok(Upload::Image) => Ok(()),
        Ok(_) => Err("not taken as a picture"),
        Err(refusal) => Err(refusal.reason()),
    }
}

#[test]
fn a_bbs_picture_is_accepted_on_every_kind_of_board_that_takes_pictures() {
    for (section, config, folder) in [
        ("lobby", Some(ZONES), "/media/zones/lobby/"),
        ("members-chat", Some(ZONES), "/media/zones/members/"),
        ("general", None, "/media/public/"),
    ] {
        for url in bbs_sends(section, config).expect(section) {
            assert!(url.contains(folder), "{url}");
            assert_eq!(worker_accepts(&url, config), Ok(()), "{url}");
        }
    }
}

#[test]
fn the_bbs_sends_nothing_from_a_board_the_worker_would_have_to_refuse() {
    for section in ["sealed-chat", "elsewhere"] {
        assert!(bbs_sends(section, Some(ZONES)).is_err(), "{section}");
    }
}

#[test]
fn a_public_file_that_says_nothing_is_refused_once_there_are_zones() {
    // Where every BBS picture went before it followed the zones.
    let [url, _] = bbs_sends("general", None).unwrap();
    assert_eq!(
        worker_accepts(&url, Some(ZONES)),
        Err("public_purpose_required")
    );
}

#[test]
fn the_forum_clients_public_files_are_accepted_with_and_without_zones() {
    let dm = UploadTarget::of(&MediaTarget::DirectMessage).unwrap();
    for target in [dm, UploadTarget::profile()] {
        let url = target.upload_url(POD, OWNER, "avatar 1.png");
        assert_eq!(worker_accepts(&url, Some(ZONES)), Ok(()), "{url}");
        assert_eq!(worker_accepts(&url, None), Ok(()), "{url}");
    }
}
