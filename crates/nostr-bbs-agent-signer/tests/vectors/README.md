# Published test vectors

Both files are kept unmodified and are used only by this crate's tests. If one
is updated upstream, replace it whole and update its digest; never edit a vector
to make a test pass.

| File | Source | SHA-256 |
|---|---|---|
| `nip44.vectors.json` | <https://github.com/paulmillr/nip44>, `nip44.vectors.json`, fetched 22 December 2026 | `269ed0f69e4c192512cc779e78c555090cebc7c785b609e338a62afc3ce25040` |
| `bip340.csv` | <https://github.com/bitcoin/bips>, `bip-0340/test-vectors.csv`, fetched 22 December 2026 | `34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d` |

BIP-340 is licensed BSD-2-Clause. The NIP-44 vector repository states no licence
for the vectors file, and none is assumed here; the crate is not published. If it
ever is, settle that first or leave the file out of the package.
