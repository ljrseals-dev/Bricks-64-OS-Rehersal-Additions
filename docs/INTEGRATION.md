# Integration notes: Bricks-64-OS-Rehersal

How the pieces in this package fit together. Nothing here changes existing behavior.

## Layout

```
brick-os-rehearsal/
├── b64/              DOS Base64 (B64.C) and host tests
├── wflow/            weights-flow pipeline (+ witnesses.py)
├── exhume_clean/     clean-room codecs and binary-format parsers
├── exhume_skills/    the 16 Exhume skill prompts as Python modules
└── tests/            test_wflow.py, test_wflow_smoke.py, test_codecs.py, ...
```

## What each package is for

| Package | Role | Depends on |
|---|---|---|
| `b64/` | 16-bit DOS Base64 | nothing |
| `exhume_clean` | Base64, RLE, LZSS, DEFLATE, MZ and OMF parsing | Python standard library only |
| `wflow` | Auditable sparse edits to a weights file | Python standard library only |
| `exhume_skills` | Skill prompts for the Exhume toolkit | Exhume (separate repo) |

No package imports another, so any of them can be copied alone.

## Where they connect

- **Base64 appears three times.** `b64/B64.C` (DOS), `wflow.Base64Codec` (uses Python's `base64`), and `exhume_clean.b64` (written from RFC 4648). Their outputs are identical for valid input. `exhume_clean.b64` is useful as an independent cross-check in tests.
- **Encrypting weights files.** `wflow.seal` provides the RSA-OAEP seal (hybrid with AES-256-GCM) that plugs into the same `seal` and `unseal` hooks. Seal first or compress first? Compress before encrypting: encrypted data does not compress. Chain them yourself: `seal=lambda b: oaep_seal(zlib_compress(b))` and the reverse for `unseal`. That combination is untested.
- **Compressing weights files.** `Base64Codec` has `seal` and `unseal` hooks that take and return bytes. A compressor fits there:

  ```python
  from exhume_clean import zlib_compress, zlib_decompress
  from wflow import Base64Codec
  codec = Base64Codec(seal=zlib_compress, unseal=zlib_decompress)
  ```

  The digest still covers the canonical document, so compression does not change what is anchored. This is untested with the pipeline, so run the `wflow` tests with this codec before relying on it.
- **Reading DOS binaries.** `exhume_clean.MZExe` and `exhume_clean.OMFModule` describe executables and object files. They parse structure only, and do not replace Exhume's tools.

## wflow and London Fog

London Fog (`ljrseals-dev/reimagined-spoon`, grown out of the earlier ARTIFACT sketch in `supreme-goggles`) defines the anchoring design that wflow follows:

| Idea | London Fog | wflow |
|---|---|---|
| Pre-write, fail closed | dual-TSA quorum | `Anchor.pre_write`: every witness must timestamp; any failure blocks the write |
| Post-write, detection | transparency log + monitor, freeze on failure | `post_write_mode="freeze"` with `Governance` (the default `"rollback"` is stricter) |
| Four-eyes above a risk threshold | `FourEyesGate` | `Governance.check` |
| Sparsity budget | 0.1% | `Governance(max_fraction=...)` |
| Hash-chained local ledger | `anchoring/ledger` | `HashChainLog` |

Unfreeze: wflow can require an Ed25519 signature from a trusted key bound to the specific freeze, with replay protection (`Governance(trusted_keys=...)`). It is a signed message, not an entry in a signed ledger as in London Fog. Not matched: wflow has no monitor loop, no temporal-sandwich check, and no TSA quorum rules beyond "at least `min_witnesses` succeed".

`wflow/londonfog.py` calls London Fog's real `anchor_imprint` for RFC 3161 timestamps. London Fog has tile reading and inclusion checks but **no Rekor submit client**, so `wflow/rekor_v2.py` provides one, written from the public Rekor v2 client notes.

## Exhume overlap

Exhume's `tools/` already covers byte matching, map-building and verification. `exhume_clean` does not duplicate those. It adds general-purpose parsers and codecs that were written without consulting Exhume or Borland code (see `exhume_clean/CLEAN-ROOM.md`).

## Missing from this repo (per its own README)

- The full BRICK-OS v0.2.0 tree and the larger Exhume/zstd source zips. Add them as submodules or sibling directories.
- Real TSA and Rekor credentials. The clients exist (`londonfog.py`, `rekor_v2.py`) but are untested against live services.
- A signing key wrapper for `RekorV2Log`, and an inclusion-check function built on London Fog's `TileStore`.

## Known gaps

- `exhume_clean` parsers were tested on synthetic files only, not real Borland binaries.
- 32-bit OMF records are kept raw.
- The DEFLATE compressor is pure Python and slow on large inputs.
- The Rekor v2 client and London Fog bridge are tested against fakes only. Use a staging Rekor for the first live run.
- Unfreeze is unsigned unless you set `trusted_keys`. Even then the freeze and nonce files are plain files.
- Unit-test files were run as plain functions in a sandbox that cannot launch `unittest`; run them once locally.

## Pushing

Write access from the build environment was limited. Copy the folders in and run:

```
git add . && git commit -m "Add exhume_clean, wflow witnesses, tests and docs" && git push
```
