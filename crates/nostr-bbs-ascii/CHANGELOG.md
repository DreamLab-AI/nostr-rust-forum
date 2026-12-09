# Changelog

All notable changes to `nostr-bbs-ascii` are recorded here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Pre-release versions
may break the API: `^1.0.0-beta.10` accepts 1.0.0-beta.11, so read the
breaking entries below before upgrading.

Until 1.0.0-beta.10 this crate was released in lockstep with the other kit
crates. From 1.0.0-beta.11 it is released on its own when it changes.

## [Unreleased]

## [1.0.0-beta.11] — 2026-12-09

The `decode` path is rebuilt so that phone photos render and a failure says
what went wrong (#127). The default, decoder-free API is unchanged apart from
added documentation.

### Changed (breaking)

- `AsciiError` is now `#[non_exhaustive]` and gains the `NotAnImage` variant.
  A `match` on it needs a wildcard arm.
- Bytes that are not an image in a supported format (an HTML error page, JSON,
  SVG, empty input) now return `AsciiError::NotAnImage`. In 1.0.0-beta.10 they
  returned `AsciiError::Decode`, which now means a supported format whose
  bytes are corrupt or truncated.
- The `Display` messages changed: `Decode` now reads "corrupt or truncated
  image" (was "unsupported or corrupt image") and `TooLarge` reads "image too
  large to render" (was "image exceeds maximum pixel budget"). The new
  `NotAnImage` reads "not an image (or an unsupported format)".

### Changed

- `render_bytes` sniffs the format from the bytes and accepts only PNG, JPEG,
  GIF, WebP and BMP.
- `MAX_PIXELS` (24 megapixels, unchanged) is now checked against the
  dimensions in the image header before any pixel buffer is allocated. In
  1.0.0-beta.10 the whole image was decoded first. An image with a zero
  dimension returns `AsciiError::Decode`.
- A JPEG is downscaled during decode (DCT scaling to 1/2, 1/4 or 1/8, keeping
  about four source pixels per output column and at least 256 across), so a
  12-megapixel photo decodes to well under a megapixel. A JPEG render can
  therefore differ slightly from the 1.0.0-beta.10 output.
- A GIF renders its first frame.

### Added

- `MAX_DECODE_BYTES` (64 MiB): the most a non-JPEG decode may allocate, and
  the limit on a scaled JPEG's output buffer. Going over it returns
  `AsciiError::TooLarge`.
- Documentation on every public item, a crate-level example, a README, and
  docs.rs builds with all features so the `decode` API is documented.

## [1.0.0-beta.10] — 2026-09-06

Released with the kit at 1.0.0-beta.10. See the repository
[CHANGELOG](https://github.com/DreamLab-AI/nostr-rust-forum/blob/main/CHANGELOG.md).
