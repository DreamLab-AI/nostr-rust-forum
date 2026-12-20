# Native Stratum panel

The main forum owns the responsive Rust/WASM workspace at `/stratum`. The [retro BBS](adr/ADR-2046-share-the-terminal-look-and-browser-auth-with-stratum.md) retains its own presentation at `#/stratum`. Both use client-core authorization, signing, session transport and terminal parsing.

## Access and attachment

Desktop and mobile navigation appear automatically for the current delegated account with at least one explicitly configured mesh target. A direct route checks authentication and delegation again. Storage alone grants no terminal access. A browser origin must also be accepted by the chosen node, which independently checks the signed request and membership. The forum never proxies terminal data.

The header names the node and session. Only multiple targets need a selector. Connect requests a new short-lived ticket and checks the returned session and negotiated protocol. A pending request can be cancelled. Closing the connection, switching nodes or losing authorization clears output and drafts. Connecting again requires a deliberate gesture.

## Interaction

The measured terminal has a selectable text transcript, independent scrollback and a return-to-live action. ResizeObserver measures the text grid. Visual viewport changes account for mobile keyboards. Enter sends a line, Shift+Enter adds a line and pasted multiple lines require explicit confirmation. IME composition cannot trigger Enter. Input is sent only through the attached socket.

The desktop avatar receives one connection boolean. Capybara mode and its celebration are local choices. Reduced motion uses a static image. Graphics failure leaves terminal controls usable. Voice capture and speech controls belong to a separate client handoff.

## Optional D30 window strip

After the session opens, the client sends one `window_list` text control. Alpha.30 ignores the probe. Without an authoritative non-empty reply there are no tabs. PTY data remains binary and has no control authority. The client accepts at most 128 distinct tmux IDs, one active view and names of at most 96 characters. Names are display text. The UTC timestamps show the last reported window activity, with no inference about running jobs. Refresh requests another snapshot.

Selecting another window asks for confirmation using its name and opaque ID. Cancellation sends nothing. Confirmation drops the draft, freezes the composer and sends `window_switch`. The runner validates the named window and opens a private linked view. The panel waits for `window_switched` with the expected ID, resets its VT parser and sends the new nonce in `window_resume`. A mismatched marker, timeout or disconnect clears private state and requires another attach. A new snapshot is required before another switch. No terminal text, shell command or global tmux selection drives navigation.

Verify the strip with legacy silence, a valid 15-window response, stale IDs, cancellation, mismatched acknowledgment, private target closure and a second attached client. A synthetic socket establishes client behavior only. Live private-view acceptance requires a D30 runner and controller.

## Release checks

Run the forum crate tests, wasm32 build and `python3 scripts/tests/test_stratum_surfaces.py`. Exercise delegated, denied, revoked, missing node and signed-out fixtures in isolation. Check keyboard focus, IME, multiline confirmation, resize, target changes, cancellation, reconnect, teardown and reduced motion. Keep synthetic keys, responses and terminal output outside production. Live acceptance still requires an opted-in node, a real signed attach, second-browser revocation and physical phone checks.
