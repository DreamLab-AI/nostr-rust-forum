# Emoji catalogue — source, version and licence

`emoji-15.0.json` is the catalogue the forum client's emoji picker fetches on
demand (served at `<public-url>/emoji/`). It is generated, not hand-edited:

```sh
scripts/gen-emoji-catalogue.sh
```

| | |
|---|---|
| Source | [emojibase-data](https://www.npmjs.com/package/emojibase-data) **18.0.0** (`en/data.json`, `en/messages.json`, `en/shortcodes/emojibase.json`, `en/shortcodes/github.json`) |
| Integrity | `sha512-TPPRRYv2zPd0jKI+pTpMquwWNZXYAsC3IVsCMeg2X8y8fEzKwOks4/5bz0YavF5r6d71aGPpb6oDnUEwSLLMoA==` (npm `dist.integrity`, checked by the script) |
| Generator | `crates/nostr-bbs-emoji-gen` |
| Emoji version cap | **15.0** |
| Contents | non-component emoji in Unicode order, with CLDR name, group, shortcodes (emojibase + GitHub presets), CLDR keywords and single-tone skin variants |

## Why Emoji 15.0

A reaction is drawn by every reader's device, so an emoji their system font
lacks shows as a box to everyone. Emoji 15.0 shipped in iOS 16.4 and macOS
13.3 (March 2023), Android 13 (2023 updates) and Windows 11 23H2 (October
2023), so most members' devices draw all of it. Emoji 15.1 arrived only with
iOS 17.4 (March 2024) and a June 2024 Windows 11 update, and much of it is ZWJ
sequences that fall back to two separate glyphs on older systems. Raise the cap
by rerunning the script with `EMOJI_MAX_VERSION`; the file name (and so the
URL) changes with it, and `CATALOGUE_PATH` in
`nostr-bbs-client-core/src/emoji/mod.rs` must follow.

## Licences

- **emojibase-data** — MIT License, Copyright (c) 2017-2019 Miles Johnson.

  > Permission is hereby granted, free of charge, to any person obtaining a copy
  > of this software and associated documentation files (the "Software"), to deal
  > in the Software without restriction, including without limitation the rights
  > to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
  > copies of the Software, and to permit persons to whom the Software is
  > furnished to do so, subject to the following conditions:
  >
  > The above copyright notice and this permission notice shall be included in all
  > copies or substantial portions of the Software.
  >
  > THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
  > IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
  > FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
  > AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
  > LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
  > OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
  > SOFTWARE.

- **Names and keywords** are derived by emojibase from the Unicode CLDR
  annotations, and the emoji sequences and ordering from the Unicode emoji data
  files. Both are © Unicode, Inc. and distributed under the
  [Unicode License v3](https://www.unicode.org/license.txt), which permits
  redistribution of the data with this notice.
