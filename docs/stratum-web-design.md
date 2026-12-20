# Native Stratum panel

The main forum owns the responsive Rust/WASM workspace at `/stratum`. The [retro BBS](adr/ADR-2046-share-the-terminal-look-and-browser-auth-with-stratum.md) retains its own presentation at `#/stratum`. Both use client-core authorization, signing, session transport and terminal parsing.

## Access and attachment

Desktop and mobile navigation appear automatically for the current delegated account with at least one explicitly configured mesh target. A direct route checks authentication and delegation again. Storage alone grants no terminal access. A browser origin must also be accepted by the chosen node, which independently checks the signed request and membership. The forum never proxies terminal data.

The header names the node and session. Only multiple targets need a selector. Connect requests a new short-lived ticket and checks the returned session and negotiated protocol. A pending request can be cancelled. Closing the connection, switching nodes or losing authorization clears output and drafts. Connecting again requires a deliberate gesture.

## Interaction

The measured terminal has a selectable text transcript, independent scrollback and a return-to-live action. ResizeObserver measures the text grid. Visual viewport changes account for mobile keyboards. Enter sends a line, Shift+Enter adds a line and pasted multiple lines require explicit confirmation. IME composition cannot trigger Enter. Input is sent only through the attached socket.

The orbit core and optional capybara receive connection and local voice state only. Capybara mode and its celebration are local choices. Reduced motion uses a static image. Graphics failure leaves terminal controls usable. No transcript, sound samples or terminal-driven lip sync reach the artwork.

## Optional D30 window strip

After the session opens, the client sends one `window_list` text control. Alpha.30 ignores the probe. Without an authoritative non-empty reply there are no tabs. PTY data remains binary and has no control authority. The client accepts at most 128 distinct tmux IDs, one active view and names of at most 96 characters. Names are display text. The UTC timestamps show the last reported window activity, with no inference about running jobs. Refresh requests another snapshot.

Selecting another window asks for confirmation using its name and opaque ID. Cancellation sends nothing. Confirmation drops the draft, freezes the composer and sends `window_switch`. The runner validates the named window and opens a private linked view. The panel waits for `window_switched` with the expected ID, resets its VT parser and sends the new nonce in `window_resume`. A mismatched marker, timeout or disconnect clears private state and requires another attach. A new snapshot is required before another switch. No terminal text, shell command or global tmux selection drives navigation.

Verify the strip with legacy silence, a valid 15-window response, stale IDs, cancellation, mismatched acknowledgment, private target closure and a second attached client. A synthetic socket establishes client behavior only. Live private-view acceptance requires a D30 runner and controller.

## Optional session voice

The forum and the retro BBS Voice tab share the private speech controls. A successful attachment must explicitly advertise `voice: true`. Absent or false leaves the terminal usable without private microphone controls. The node can refuse any later request. The browser never probes storage or a different host for speech.

1. Select **Pin for voice** and confirm the session and window. This also works for a single active window. The client waits for the D30 switch acknowledgment, resume and matching fresh window list. A previously confirmed private view already qualifies. Pinning clears the terminal and unsent input. It never requests a microphone.
2. **Record** starts one visible recording. **Stop** or the five-second cutoff releases the microphone and prepares a local clip. **Cancel** discards it. **Transcribe** signs and sends that clip to the attached node. WebCodecs produces mono Opus, packaged as Ogg in Rust and limited to 12,000 bytes. Unsupported capture leaves typing available.
3. Edit the single-line transcript and choose **Send text**. Confirm its exact contents and destination. The client sends those UTF-8 bytes once through the verified PTY without Enter. A foreground application can still act on individual keystrokes. Check what is running before sending.
4. Select one line in the displayed output and choose **Read selection**. Review the exact selection and origin. Only confirmed text up to 160 UTF-8 bytes is sent. The client accepts a bounded mono 24 kHz PCM WAV and offers **Cancel** during playback. The private controls never use browser speech synthesis. Both surfaces ignore OSC speech and never forward output automatically.

Both operations use NIP-98 signed JSON POST requests to `/api/v1/sessions/voice`. Transcription sends `{"op":"transcribe","data":"<base64 Ogg>"}` and expects `{"text":"..."}`. Read-aloud sends `{"op":"speak","voice":"jarvis","text":"..."}` and expects `{"mimeType":"audio/wav","data":"<base64 WAV>"}`. The client supplies no model URL, provider token or session transcript. It stores no recordings or voice drafts on disk. Leaving the view, losing the identity, changing the target or hiding the page cancels local work. Cancellation cannot retract data a node already received.

Verify both shells with synthetic audio and an isolated signer. Exercise missing and false capability, denial after attach, stale reply, permission pending during a switch, cancellation, invalid WAV, edited text without CR, and a one-window session. Compare the approved sample digest before Web Audio decoding and route playback to an unconsumed media stream. Live acceptance still requires an opted-in node, operator-approved providers, actual grant withdrawal and physical device checks.

### Browser speech in the BBS only

With an attached workspace, open **Voice** and review the browser vendor disclosure. **I consent · Enable browser voice** switches away from private controls and cancels their pending work. It does not start recording. The browser may send audio or selected text to an external speech provider. No browser speech operation calls the signed node voice endpoint. A private request failure never opts the member in.

Use **Push to talk** and **Stop**, then edit the draft. **Send text** confirms the exact destination and inserts the reviewed text without Enter. On a shared legacy attachment, another tmux client can change the active window. Check the foreground application before confirming. For playback, unmute the browser, select output and approve **Read with browser**. **Cancel** clears the draft and stops speech. Disabling browser voice or leaving the tab, node or account disposes the controls and consent. This mode is available even when the node has no private speech support.

Run `node --test scripts/tests/bbs_browser_speech.test.mjs` for adapter regressions. In isolated Chromium use a simulated recognition service and synthesizer. Verify no vendor calls before consent or in response to OSC, cancellation on source or target changes, and separation of browser and private requests on both legacy and configured attachments.

## Release checks

Run the forum crate tests, wasm32 build and `python3 scripts/tests/test_stratum_surfaces.py`. Exercise delegated, denied, revoked, missing node and signed-out fixtures in isolation. Check keyboard focus, IME, multiline confirmation, resize, target changes, cancellation, reconnect, teardown and reduced motion. Keep synthetic keys, responses and terminal output outside production. Live acceptance still requires an opted-in node, a real signed attach, second-browser revocation and physical phone checks.
