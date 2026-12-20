# Native Stratum panel

The main forum owns the responsive Rust/WASM workspace at `/stratum`. The [retro BBS](adr/ADR-2046-share-the-terminal-look-and-browser-auth-with-stratum.md) retains its own presentation at `#/stratum`. Both use client-core authorization, signing, session transport and terminal parsing.

## Access and attachment

Desktop and mobile navigation appear automatically for the current delegated account with at least one explicitly configured mesh target. A direct route checks authentication and delegation again. Storage alone grants no terminal access. A browser origin must also be accepted by the chosen node, which independently checks the signed request and membership. The forum never proxies terminal data.

The header names the node and session. Only multiple targets need a selector. Connect requests a new short-lived ticket and checks the returned session and negotiated protocol. A pending request can be cancelled. Closing the connection, switching nodes or losing authorization clears output and drafts. Connecting again requires a deliberate gesture.

## Interaction

The measured terminal has a selectable text transcript, independent scrollback and a return-to-live action. ResizeObserver measures the text grid. Visual viewport changes account for mobile keyboards. Enter sends a line, Shift+Enter adds a line and pasted multiple lines require explicit confirmation. IME composition cannot trigger Enter. Input is sent only through the attached socket.

The desktop avatar receives one connection boolean. Capybara mode and its celebration are local choices. Reduced motion uses a static image. Graphics failure leaves terminal controls usable. Voice capture and speech controls belong to a separate client handoff.

## Window targeting contract for a future server revision

The current stream carries PTY data and supports resize. No window list or switch is implied. Keep the session label until an authorized server advertises structured window support. Bind a snapshot and monotonically increasing revision to an attachment generation. Give each window an opaque server identifier and a display label, plus a single active identifier. Never derive targets from terminal text, labels, or numeric position.

Submit only an identifier and expected revision over the negotiated control channel. The node must check current membership and that the window still belongs to this attachment. Suspend input during selection, wait for authoritative acknowledgment, then render the confirmed active tab. Reject stale input after a focus change, detach or reconnect. Keep shell commands out of the protocol.

## Release checks

Run the forum crate tests, wasm32 build and `python3 scripts/tests/test_stratum_surfaces.py`. Exercise delegated, denied, revoked, missing node and signed-out fixtures in isolation. Check keyboard focus, IME, multiline confirmation, resize, target changes, cancellation, reconnect, teardown and reduced motion. Keep synthetic keys, responses and terminal output outside production. Live acceptance still requires an opted-in node, a real signed attach, second-browser revocation and physical phone checks.
