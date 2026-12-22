# Rolling out zone attachments and their encryption

> Status: readiness runbook. Nothing here has been run against a deployed worker. Every deployment and every change of a
> variable is an operator action.

Videos, EPUB books and pictures on zone boards, and their encryption in end-to-end encrypted zones
([ADR-2052](../adr/ADR-2052-attachments-in-encrypted-zones-are-age-files-keyed-by-the-message.md)), reach members in steps.
A page that is already open keeps running the old client until it is loaded again, and nothing forces that. Each wait
below is for those pages.

## Settings on the pod worker

| Variable | During the rollout | At the end |
|---|---|---|
| `ENCRYPTION_ENABLED` | `"false"` on the **pod worker only**; the relay worker and the clients keep theirs | `"true"`, as on the relay worker |
| `MEDIA_PUBLIC_REQUIRE_FOR` | unset (off): a public upload that does not say what it is for is stored and counted | `"on"` |
| `ZONE_MEDIA_VIDEO_EPUB` | `"on"` | `"on"` |

On is `on`, `true` or `1`; off is `off`, `false`, `0` or empty. Any other value logs `unclear_setting` and is taken as the
safer reading: `ENCRYPTION_ENABLED` and `MEDIA_PUBLIC_REQUIRE_FOR` on, `ZONE_MEDIA_VIDEO_EPUB` off. The relay worker takes
only exactly `"true"` for its `ENCRYPTION_ENABLED`, so write `"true"` in both.

An unset `ENCRYPTION_ENABLED` counts as on. A deployment without encrypted zones needs only step 1 and the last setting.

## Steps

1. **Index builder, then the website with zone attachments, without the encryption change.** The sealed-search index
   builder goes first so that it never indexes a link with a key in it. The pod worker of the same release may follow the
   website at any time, because it accepts what older pages send. Wait a few days.
2. **The pod worker with the encryption change**, with `ENCRYPTION_ENABLED = "false"` on that worker only. It takes
   encrypted files, and still takes unencrypted pictures from older pages.
3. **The website with the encryption change.** From here new attachments in encrypted zones are encrypted. Wait a few days.
4. **`ENCRYPTION_ENABLED = "true"` on the pod worker.** It now refuses every unencrypted file in an encrypted zone. A page
   that is still old can no longer attach pictures there until it is reloaded.

Between steps 2 and 4 the worker does not refuse unencrypted videos and EPUB files in encrypted zones; the clients do.

**`MEDIA_PUBLIC_REQUIRE_FOR = "on"`** can be set once the pod worker's log has shown no `public_media_without_purpose` for
a few days. A page that is still old can then no longer change a profile picture, attach pictures to direct messages, or
attach pictures in the BBS until it is reloaded. Until it is on, an old BBS page still puts pictures from members' boards
in public media.

## Checks after deploying a pod worker

1. Upload a small EPUB on a zone board. **Two hours later, check that it still downloads.** An EPUB is recorded as due for
   removal within the hour and made permanent once it is stored; if that second step failed, the hourly sweep would remove
   every new EPUB. After step 3 do the same with a picture or a book in an encrypted zone.
2. Upload a short video, play it, and remove it.
3. The log has no `unclear_setting`. In the sweep's log line (`media_sweep`), `r2_failed` and `d1_failed` stay at 0.
4. After step 4, an unencrypted picture sent to an encrypted zone gets 415 `encryption_required`.

## Large files on phones

The browser holds both copies of an encrypted file, encrypted and decrypted: allow 80 MB or more for a 40 MB video. A
desktop browser can keep them on disk. A phone may reload the page instead, which loses the upload or the playback, and
playback starts only when the whole file is there. Try a 40 MB video on an iPhone and on an Android phone before telling
members about it.

## Going back

- `ZONE_MEDIA_VIDEO_EPUB = "off"` stops new videos, EPUB files and all encrypted uploads. In an encrypted zone nothing can
  be attached then, pictures included, because unencrypted files stay refused there while `ENCRYPTION_ENABLED` is on.
  Files already stored still open.
- `ENCRYPTION_ENABLED = "false"` on the pod worker lets older clients store unencrypted pictures in encrypted zones again.
