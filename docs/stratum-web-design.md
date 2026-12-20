# A separate Stratum workspace for the main forum

Design review · 20 December 2026 · Proposed, disabled in the web client

The existing web page wrapped the BBS component. Removing the wrapper leaves no separate modern terminal. Keep the [BBS route](adr/ADR-2046-share-the-terminal-look-and-browser-auth-with-stratum.md) available to delegated users while the web interaction is designed and tested.

## First session

Use the existing forum navigation, typography, focus treatment and colour tokens. Show a single node selector, connection status and Connect action above a full-width terminal. A disconnected screen explains which node the user can reach. It contains no simulated activity. Put the text composer and explicit Enter at the bottom. Show one action to disconnect while attached. Keep the terminal mounted when opening a secondary panel.

On a phone, use the available height above the keyboard. Keep the composer visible, let the user scroll back independently, and offer a return to live output. Replace the fixed 80 by 24 layout with measured character cells and the session resize frame. Test portrait, landscape, zoom, paste confirmation and switching input methods. Provide a selectable text transcript and labelled controls alongside canvas output.

## Voice and avatar

Open Voice as an optional drawer. Show microphone consent and browser vendor disclosure before capture. Keep the editable draft visible until dispatch succeeds. Cancel listening and clear private output on account or node change. Typed input must work without speech or graphics.

Prototype a small three-dimensional group of orbiting points around a solid core in the drawer. Use still, gathering, pulsing and settling states for idle, listening, speaking and completion. Keep an adjacent text label authoritative. Avoid movement while reading the terminal. Compare the prototype with a simple static status icon before adopting it. Keep the capybara in the BBS.

The forum already has a [lazy 3D integration](../crates/nostr-bbs-forum-client/src/components/table3d.rs). Reuse its renderer loading and disposal pattern. Load graphics only on request, pause when hidden, and fall back to the static icon on reduced motion, lost GPU context or failed load. Never send transcripts or terminal output into a renderer. Use local state for microphone indicators. Remote display events must never initiate capture or submit a command.

## Conditions for enabling a web route

- Test direct links and all navigation surfaces with signed-out, denied, revoked and delegated accounts. Bind outstanding lookups and connections to the current account and node. Verify admin changes from a second browser.
- Exercise a signed attach on an opted-in host, reconnect after backgrounding, denied origin, expired ticket, withdrawal and session teardown. Recover drafts only within the same session.
- Put real measurements behind a collapsed details panel. Identify the source and age of each sample. Show unavailable data explicitly.
- Verify keyboard-only and screen reader use, mobile Safari and Chrome, no microphone, no GPU, and low-power performance. Record the results before restoring a main navigation entry.
