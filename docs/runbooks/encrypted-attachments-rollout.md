# Rolling out zone attachments and their encryption

> Status: readiness runbook. Nothing here has been run against a deployed worker. Every deployment and every change of a
> variable is an operator action.

Videos, EPUB books and pictures on zone boards, and their encryption in end-to-end encrypted zones
([ADR-2052](../adr/ADR-2052-attachments-in-encrypted-zones-are-age-files-keyed-by-the-message.md)), reach members in steps.
A page that is already open keeps running the old client until it is loaded again, and nothing forces that. Each wait
below is for those pages.

A video in a zone is removed 14 days after it was uploaded. An EPUB and a picture stay until somebody deletes them, and
count towards the author's storage until then. Encrypting a file does not change this.

## Settings on the pod worker

| Variable | During the rollout | At the end |
|---|---|---|
| `ENCRYPTION_ENABLED` | `"false"` on the **pod worker only**; the relay worker and the clients keep theirs | `"true"`, as on the relay worker |
| `MEDIA_PUBLIC_REQUIRE_FOR` | unset (off): a public upload that does not say what it is for is stored and counted | `"on"` |
| `ZONE_MEDIA_VIDEO_EPUB` | `"on"` | `"on"` |

On is `true`, `1`, `yes`, `on` or `enabled`; off is `false`, `0`, `no`, `off`, `disabled` or empty (an empty
`ENCRYPTION_ENABLED` is unclear, not off). Write values in quotes; `true`, `false` and numbers read the same without them. Any other value logs
`unclear_setting` and is taken as the safer reading: `ENCRYPTION_ENABLED` and `MEDIA_PUBLIC_REQUIRE_FOR` on, `ZONE_MEDIA_VIDEO_EPUB` off. The relay worker reads
its `ENCRYPTION_ENABLED` the same way; the clients take only exactly `"true"`, so write `"true"` everywhere.

An unset `ENCRYPTION_ENABLED` counts as on. A deployment without encrypted zones needs only step 1 and the last setting.

## Steps

1. **The index builder, built from the release with the encryption change**, and after it the website with zone attachments
   but without that change. Only the new builder keeps attachment keys out of the sealed-search index; the builder of the
   earlier release does not, and would index a link with its key. The pod worker of the earlier release may follow the
   website at any time, because it accepts what older pages send. Wait a few days.
2. **The pod worker with the encryption change**, with `ENCRYPTION_ENABLED = "false"` on that worker only. It takes
   encrypted files, and still takes unencrypted pictures from older pages.
3. **The website with the encryption change.** From here new attachments in encrypted zones are encrypted. Wait
   for open pages to be reloaded, but no longer than needed: see below.
4. **`ENCRYPTION_ENABLED = "true"` on the pod worker.** It now refuses every unencrypted file in an encrypted zone. A page
   that is still old can no longer attach pictures there until it is reloaded.

### When the website and the workers share one pin

If one kit version pins both, and merging a change of it publishes the pages, steps 2 and 3 are one merge. No separate pin
is needed, because the worker can be live well before the pages.

1. Before the merge: the new index builder is in use (step 1), and the change of the pin also sets
   `ENCRYPTION_ENABLED = "false"` for the pod worker. **Not earlier:** `"false"` admits unencrypted files
   to encrypted zones, so set it only together with this release. **Not later:** without it the new worker
   starts at step 4 and pages that are still open can no longer attach pictures there.
2. Merge, and dispatch the pod worker's deployment at once.
3. Check that it finished without an error before the pages are published. If it failed or is late, cancel the pages'
   run. New pages against the old worker get 415 for every attachment in an encrypted zone until the new worker is live;
   nothing is stored unencrypted, and the draft and the file stay in the composer.
4. Within days, set `"true"` and deploy the pod worker again (step 4).

**Keep the time between steps 2 and 4 short: days, not weeks.** In it the worker does not refuse unencrypted files in
encrypted zones, videos and EPUB files included. Only the clients do, so a fault in a client would not be caught.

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

### Going back to an earlier pod worker

Prefer the two settings above: they need no earlier version. Before step 3 no encrypted file exists, and the pod worker of
the release without the encryption change can be deployed again as it is.

After step 3 **no earlier version is safe by itself**. It does not know that encrypted files have a row in `media_expiry`,
so a deleted temporary one is refunded at once and again when the sweep reaches its row, and its owner gets more storage
than they should. To go back all the same:

1. Set `ZONE_MEDIA_VIDEO_EPUB = "off"`, so that no new encrypted file is stored. Wait until uploads in progress are done.
2. Take the export or bookmark (`disaster-recovery.md`), then remove those rows from the pod worker's `REPLAY_DB`:
   `wrangler d1 execute <DB_NAME> --remote --file scripts/sql/forget-encrypted-attachment-rows.sql`.
3. Deploy the earlier version of the pod worker.

The files stay, each is refunded once when it is deleted, and the pod worker of this release can be deployed again later.
What is lost is their expiry: a temporary encrypted file stored before step 2 stays, and stays billed, until its author
deletes it.

If the earlier version was deployed without this, run step 2 at once. An amount that was already refunded twice cannot be
told from the database; correct `quota_usage.used_bytes` from the sizes of the objects under `pods/<owner>/`.
