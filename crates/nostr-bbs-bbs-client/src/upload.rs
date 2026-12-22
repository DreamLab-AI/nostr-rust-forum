//! The composer's picture button: whether a picked file may be uploaded from
//! this board and where it goes, then compression and the upload itself.
//!
//! The accepted types and the size limit are the shared attachment table
//! (`nostr_bbs_core::attachment`, through client-core's `attachment` module),
//! and compression, object naming and the NIP-98 `PUT` are client-core's, as in
//! the forum client. The rules here are the forum's, with two differences: the
//! BBS takes pictures only, and it takes nothing in an end-to-end encrypted
//! zone: it cannot encrypt a file as the forum does (ADR-2052), and one stored
//! as it is could be read by the server although the post cannot.

use nostr_bbs_client_core::stores::zones::Zone;
use nostr_bbs_client_core::utils::attachment::{judge_file, Accepted, AttachmentRefusal, Place};
use nostr_bbs_client_core::utils::pod_client::UploadTarget;
use nostr_bbs_client_core::utils::restricted_media::MediaTarget;

/// Why nothing can be attached in an end-to-end encrypted zone.
pub const SEALED_ZONE_REFUSAL: &str = "Pictures cannot be attached here. This zone is \
     end-to-end encrypted, and the BBS cannot encrypt a picture yet. Use the forum to attach one.";

/// Why nothing can be attached on a board whose section names no zone.
pub const UNZONED_REFUSAL: &str =
    "This board is not in a zone, so pictures cannot be attached here.";

/// Why a video or book cannot be attached.
pub const PICTURES_ONLY_REFUSAL: &str = "Only pictures can be attached here. Use the forum to \
     attach a video or a book.";

/// Where in the pod a picked file goes, or the reason to show instead.
///
/// `target` is the board's media target (`media_target_for_section`): never
/// `media/public` once the deployment declares zones.
///
/// # Errors
///
/// The refusal to show the member.
pub fn plan_upload(
    name: &str,
    mime: &str,
    size: u64,
    target: &MediaTarget,
    zones: &[Zone],
    encryption_on: bool,
) -> Result<UploadTarget, String> {
    // The BBS cannot encrypt a file, so it counts as holding no zone's key.
    // Anything but a plain zone is refused, so a kind of encrypted zone added
    // later cannot fall through to an unencrypted upload.
    if matches!(target, MediaTarget::Zone(_))
        && Place::of(target, zones, encryption_on, |_| false) != Place::Zone
    {
        return Err(SEALED_ZONE_REFUSAL.into());
    }
    let upload = UploadTarget::of(target).ok_or(UNZONED_REFUSAL)?;
    match judge_file(name, mime, size, Place::PicturesOnly) {
        Ok(Accepted::Picture) => Ok(upload),
        Ok(Accepted::File(_)) | Err(AttachmentRefusal::NotHere) => {
            Err(PICTURES_ONLY_REFUSAL.into())
        }
        Err(refusal) => Err(refusal.message()),
    }
}

/// Compress one image and upload it, with a thumbnail, to `target` (from
/// [`plan_upload`]) on the member's own pod. Returns the picture's URL.
#[cfg(target_arch = "wasm32")]
pub async fn compress_and_upload(
    file: &web_sys::File,
    pubkey: &str,
    signer: &dyn nostr_bbs_core::signer::Signer,
    pod_api: &str,
    target: &UploadTarget,
) -> Result<String, String> {
    use nostr_bbs_client_core::utils::image_compress::{
        compress_image_default, generate_thumbnail,
    };
    use nostr_bbs_client_core::utils::pod_client::{
        pod_object_name, thumb_filename, upload_stamp, upload_to_target_signer,
    };

    let pod = Some(pod_api.trim_end_matches('/'));
    let blob = compress_image_default(file).await?;
    let name = pod_object_name(&file.name(), &upload_stamp());
    let url = upload_to_target_signer(&blob, &name, pubkey, signer, pod, target).await?;
    // Best effort: the board draws the full picture as ASCII, so a failed
    // thumbnail must not fail the post.
    if let Ok(thumb) = generate_thumbnail(file).await {
        let thumb_name = thumb_filename(&name);
        let _ = upload_to_target_signer(&thumb, &thumb_name, pubkey, signer, pod, target).await;
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr_bbs_client_core::utils::attachment::PICTURE_MAX_BYTES;
    use nostr_bbs_client_core::utils::restricted_media::media_target_for;

    fn zones() -> Vec<Zone> {
        serde_json::from_value(serde_json::json!([
            { "id": "lobby", "visibility": "public" },
            { "id": "members", "visibility": "locked" },
            { "id": "sealed", "visibility": "locked", "encrypted": true },
        ]))
        .expect("zones parse")
    }

    /// A 1 KB JPEG picked on a board with this section.
    fn pick(section: Option<&str>) -> Result<String, String> {
        let zones = zones();
        let ids: Vec<String> = zones.iter().map(|z| z.id.clone()).collect();
        let target = media_target_for(section, Some(&ids));
        plan_upload("cat.jpg", "image/jpeg", 1024, &target, &zones, true)
            .map(|t| t.container().to_string())
    }

    #[test]
    fn a_picture_from_an_encrypted_board_is_refused_with_the_reason() {
        let refusal = pick(Some("sealed-rants")).expect_err("must not upload");
        assert!(refusal.contains("end-to-end encrypted"), "{refusal}");
    }

    #[test]
    fn a_picture_from_a_members_board_goes_to_its_zone_never_to_public_media() {
        assert_eq!(
            pick(Some("members-chat")).as_deref(),
            Ok("media/zones/members")
        );
        assert_eq!(pick(Some("lobby")).as_deref(), Ok("media/zones/lobby"));
    }

    #[test]
    fn a_board_in_no_zone_or_not_known_yet_uploads_nothing() {
        assert!(pick(Some("elsewhere")).is_err());
        assert!(pick(None).is_err());
    }

    #[test]
    fn a_zone_the_configuration_does_not_name_counts_as_encrypted() {
        let target = MediaTarget::Zone("gone".into());
        assert!(plan_upload("a.jpg", "image/jpeg", 9, &target, &zones(), true).is_err());
    }

    #[test]
    fn type_and_size_follow_the_shared_table() {
        let target = MediaTarget::Zone("members".into());
        let plan = |name: &str, mime: &str, size: u64| {
            plan_upload(name, mime, size, &target, &zones(), true)
        };
        assert!(plan("a.png", "image/png", PICTURE_MAX_BYTES).is_ok());
        assert!(plan("a.png", "image/png", PICTURE_MAX_BYTES + 1).is_err());
        assert!(plan("a.svg", "image/svg+xml", 10).is_err());
        assert!(plan("a.txt", "text/plain", 10).is_err());
        assert!(plan("a.mp4", "video/mp4", 4096).is_err());
    }

    #[test]
    fn a_deployment_without_zones_keeps_public_media() {
        let target = media_target_for(Some("general"), None);
        assert_eq!(
            plan_upload("a.gif", "image/gif", 10, &target, &[], false)
                .as_ref()
                .map(UploadTarget::container),
            Ok("media/public")
        );
    }
}
