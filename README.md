# brick-os-rehearsal (additions)

New in this drop. Drop these folders into the repository root next to the existing `b64/`, `exhume_skills/` and `wflow/`.

| Path | What |
|---|---|
| `wflow/` | Updated `wflow` package: governance, freeze, Rekor v2 client, London Fog bridge, OAEP seal, manifest + delta store. See `wflow/README.md` |
| `exhume_clean/` | Clean-room Base64, RLE, LZSS, DEFLATE (both ways), MZ and OMF parsers. See `exhume_clean/README.md` and `CLEAN-ROOM.md` |
| `tests/` | `wflow` test suites |
| `docs/INTEGRATION.md` | How the packages fit together and what is not done |
| `docs/architecture.html` | One-page diagram of the write path (open in a browser) |
| `tools/b64dec.py` | Standalone Base64 decoder |

## Run the tests

```
python3 -W error -m unittest discover -s tests -v
python3 -W error -m unittest discover -s exhume_clean/tests -v
```

Some wflow tests need the `cryptography` package (sealing, signed unfreeze) and skip or fail without it.

## Read before relying on it

- Every test run so far was done as plain functions in a restricted sandbox, **not** through `unittest`. Run both commands above once.
- The Rekor v2 client and the London Fog bridge were only tested against fakes. Use a staging Rekor for the first live run.
- The `fsync` and temp-file atomic-write paths were not exercised in that sandbox.
- The parsers in `exhume_clean` were tested only on synthetic files.

## Existing files this will overwrite

`wflow/` already exists in the repository. Copying this `wflow/` over it replaces `__init__.py`, `core.py`, `adapters.py` and `pipeline.py` and adds new modules. Check `git diff` before committing; the old `tests/test_wflow_smoke.py` is kept and still applies.
