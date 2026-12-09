# nostr-bbs-ascii

On-theme ASCII-art image rendering for the retro BBS client of
[nostr-rust-forum](https://github.com/DreamLab-AI/nostr-rust-forum).

An image is projected onto a character grid. Each cell takes a glyph from a
dark-to-light ramp and a phosphor level `0..=7`, both chosen by luma. The HTML
emitter writes the level as a `pN` class and leaves the colour to the
stylesheet, so one cached render recolours with the active theme and the cache
needs no theme key.

The projection and the HTML, plain-text and ANSI emitters are pure and have no
dependencies, so the crate builds for any target, including
`wasm32-unknown-unknown`. Decoding sits behind the `decode` feature.

## Usage

```toml
[dependencies]
nostr-bbs-ascii = "1.0.0-beta.12"
# Server side, to decode PNG/JPEG/GIF/WebP/BMP bytes:
# nostr-bbs-ascii = { version = "1.0.0-beta.12", features = ["decode"] }
```

```rust
use nostr_bbs_ascii::{render_luma, RenderOptions};

// A 4 × 2 luma grid, dark to light across each row.
let luma = [0, 85, 170, 255, 0, 85, 170, 255];
let art = render_luma(&luma, 4, 2, &RenderOptions::default());

assert_eq!((art.cols, art.rows), (4, 1));
assert_eq!(art.to_plain(), " -*@\n");
assert!(art.to_html().contains("<span class=\"p7\">@</span>"));
```

With `decode`, `render_bytes` takes encoded image bytes. It sniffs the format
from the bytes, checks the dimensions in the header against `MAX_PIXELS`
before allocating, downscales a JPEG while decoding it, and bounds any other
decode by `MAX_DECODE_BYTES`. Failures are reported as `AsciiError::NotAnImage`,
`AsciiError::Decode` (corrupt or truncated) or `AsciiError::TooLarge`.

## Changes

See [CHANGELOG.md](CHANGELOG.md).

## Licence

AGPL-3.0-only. See the
[repository licence](https://github.com/DreamLab-AI/nostr-rust-forum/blob/main/LICENSE).
