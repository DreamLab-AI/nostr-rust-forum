# ARCHIVED — ADR (nostr-rust-forum)

The first cut is **frozen** (2026-08-31): do not add to it or edit its records. Later cuts are listed below by date.

These ADR records (086–109) drifted from the code and were retired in the archive
cut of 2026-08-31. They are kept read-only for history and to resolve inbound
cross-references. `_legacy-index.md` is the frozen pre-cut register index.

The living decision surface is **`docs/`**:
- Architecture baseline ........... docs/BASELINE-architecture.md
- Identity, keys & trust .......... docs/IDENTITY-keys-and-trust.md
- New ADR ledger .................. docs/adr/

**How the archive maps to the living docs:**

| Archived ADRs | Now governed by |
|---|---|
| 086, 087, 088, 089, 093, 096, 103 | `docs/BASELINE-architecture.md` |
| 090, 091, 092, 105, 106, 107, 108, 109 | `docs/BASELINE-architecture.md` (Client surfaces) |
| 094, 095, 097, 098, 099, 100, 101, 102, 104 | `docs/IDENTITY-keys-and-trust.md` |

New decisions go in `docs/adr/` using `docs/adr/TEMPLATE.md`. The consolidation
itself is recorded at `docs/adr/ADR-2001-corpus-consolidation.md`.

Note: ADRs 090/091/092 also have canonical full text under
`docs/sprint/2026-05-17-ux-audit/` (cited directly by client code from that
location); those sprint copies are unchanged.

## Second cut, 2026-12-21

Records from `docs/adr/` whose decision a later record replaced. This is the coordinator's recommendation, applied under
the owner's general instruction; the owner may reverse it.

| Record | Title | Reason | Now governed by |
|---|---|---|---|
| [ADR-2008](ADR-2008-bbs-signer-holds-key-directly.md) | Let the retro BBS client hold its SecretKey directly | Its `BbsSigner` is deleted; both clients share one `AuthStore` | [ADR-2036](../../adr/ADR-2036-shared-client-core-and-retro-tui-redesign.md) |
| [ADR-2026](ADR-2026-zone-key-recovery-master.md) | Derive zone epoch keys from a 12-word recovery master | Never built; the zone key plane that was adopted has its own recovery | [ADR-2028](../../adr/ADR-2028-zones-adopt-nip171-key-plane.md) |
