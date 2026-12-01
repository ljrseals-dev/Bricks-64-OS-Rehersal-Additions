# wflow

Weights-flow pipeline: propose a sparse edit to a weights file, have a critic judge it, anchor the change with independent witnesses, and only then write it. If anything in the chain fails, the file is left unchanged (fail closed).

## Layers

| Layer | Module | What it does |
|---|---|---|
| Bottom | `core.py` | `Weights` (float32 tensors), `SparseDelta` (bit-exact edits), `Base64Codec` (wrapped Base64 with optional seal/unseal hooks), canonical JSON, atomic file writes |
| Middle | `adapters.py` | `Critic` interface with `ObjectiveCritic` and `CallableCritic`; `Anchor`; `HashChainLog`; `LocalWitness` |
| Network | `witnesses.py` | `TsaWitness` and `RekorLog`, which take an injected transport function (no endpoints hard-coded) |
| Network | `rekor_v2.py` | `RekorV2Log`: a Rekor v2 `hashedrekord` submit client (injected signer, HTTP transport and inclusion check) |
| Bridge | `londonfog.py` | `LondonFogTsaWitness` (real RFC 3161 via London Fog's `anchoring` package) and `LondonFogTlog`. Optional; needs that package and OpenSSL |
| Store | `deltastore.py` | `DeltaStore`: opt-in manifest + one sparse-delta file per step, replayed and verified on load |
| Seal | `seal.py` | RSA-OAEP sealing for `Base64Codec` (hybrid: RSA-OAEP wraps a one-time AES-256-GCM key). Optional; needs `cryptography` |
| Policy | `governance.py` | `Governance`: sparsity budget, four-eyes approval, durable freeze |
| Top | `pipeline.py` | `SparseCompiler` (proposes k-sparse edits and self-tunes its step size), `Pipeline` (the only code path that writes weights) |

## How a step works

1. `SparseCompiler.propose` picks up to `k` weights and nudges them.
2. `SparseDelta.apply` builds a candidate; the base is never mutated.
3. The critic returns a verdict. A failed verdict is logged and nothing is written.
4. `Anchor.pre_write` asks every witness to timestamp the record. Fewer than `min_witnesses` receipts, or any witness error, raises `AnchorError` before any write.
5. The weights file is written atomically.
6. `Anchor.post_write` appends a `committed` entry to the transparency log and verifies the log. What happens on failure depends on the mode (below).

If a `Governance` object is attached, it runs between steps 3 and 4. A frozen pipeline refuses at the very start.

A rejected step returns `StepResult(accepted=False, reason=...)`. Reasons start with `critic:`, `governance:`, `anchor:` or `frozen:`.

## Manifest + sparse-delta storage (opt-in)

By default the weights file holds the full weights document and is rewritten every step. For a history of small edits, use a store instead:

```python
from wflow import DeltaStore
store = DeltaStore("weights_store", codec)          # same codec, so the OAEP seal covers every file
p = Pipeline("unused", compiler, critic, anchor, codec=codec, store=store)
```

Layout: `manifest.json` (the ordered chain), `base.b64` (full weights at step 0), `deltas/000001.b64`, `000002.b64`, and so on. Each accepted step writes one small delta file and then the manifest, in that order, so a crash leaves at worst an unreferenced delta file.

Loading replays the chain and checks each step: the delta file hash, the delta digest, that its parent is the previous state, and that the result matches the manifest. A damaged, missing, reordered or edited file raises `StoreError`; it is never silently loaded.

What gets anchored: witnesses timestamp the step record **before** the write, but the manifest digest only exists after it, so the transparency-log entry carries the manifest digest. The log entry therefore covers the whole history, the pre-write timestamp covers the step.

`store.compact()` folds the chain into a new base. If it is interrupted after replacing the base and before rewriting the manifest, the store refuses to open (it never returns wrong weights) until repaired. Copy the directory first if that matters.

Limits: this detects damage and reordering of files you hold. It cannot show that the whole directory was not swapped for an older consistent copy; the anchored manifest digest is how you would notice that. The default single-file mode is unchanged.

## Sealing the weights file (RSA-OAEP)

```python
from wflow import Base64Codec
from wflow.seal import make_oaep_codec_hooks, generate_keypair

pub, priv = generate_keypair(3072)                     # or load your own PEM keys
seal, unseal = make_oaep_codec_hooks(public_pem=pub, private_pem=priv)
codec = Base64Codec(seal=seal, unseal=unseal)
p = Pipeline(path, compiler, critic, anchor, codec=codec)
```

RSA-OAEP can only encrypt a few hundred bytes, so each save makes a fresh AES-256-GCM key, encrypts the file with it, and wraps that key with RSA-OAEP (SHA-256). The header is bound into the GCM tag, so changing any byte of the blob makes unsealing fail. RSA keys under 2048 bits are refused.

What it gives you: the file on disk is confidential and tamper-evident. What it does not: **it does not prove who sealed it**, since anyone with the public key can seal. Authenticity comes from the witnesses and the transparency log. A writer-only process can be given just the public key. Key storage, passphrases and rotation are yours; nothing here writes keys to disk. Without sealing, the weights file is plain Base64 of readable JSON.

The anchored digest covers the weights document, not the sealed bytes, so sealing does not change what is timestamped.

## Governance

```python
from wflow import Governance
gov = Governance(max_fraction=1e-3,        # reject any edit touching more than 0.1% of weights
                 risk_fraction=5e-4,       # above 0.05% a named approver is required
                 approver="alice",         # or a callable fn(record) -> name or None
                 freeze_path="freeze.json")
p = Pipeline(path, compiler, critic, anchor, governance=gov)
```

- Over `max_fraction`: rejected with `governance: budget`.
- Over `risk_fraction` with no approver: rejected with `governance: four-eyes`. When approved, the approver's name goes into the anchored record.
- The gate runs before the witnesses, so a rejected edit never reaches a timestamp authority.
- With no `governance` argument, none of this runs.

## Post-write failure: rollback or freeze

`Anchor(..., post_write_mode=...)` chooses what a transparency-log failure after the write does:

| Mode | Behavior |
|---|---|
| `"rollback"` (default) | The previous file bytes are restored and the step is rejected |
| `"freeze"` | The write stands, a freeze marker is written to `freeze_path`, and every later step returns `frozen:` until `gov.unfreeze("name")` |

`"freeze"` follows London Fog's design: the log is a detection control, not a prevention control. It needs a `Governance` object to hold the freeze, and without one it falls back to rollback. Failures **before** the write (witnesses) always block the write and never freeze.

### Unfreezing

By default `gov.unfreeze("alice")` only needs a non-empty name. That is not a signed approval.

For a signed approval like London Fog's, give `Governance` the keys you trust:

```python
gov = Governance(freeze_path="freeze.json",
                 trusted_keys={"alice-key": alice_public_key_32_bytes})   # Ed25519, raw bytes
msg = Governance.unfreeze_message(gov.freeze_id(), "alice", "alice-key", nonce="n1")
sig = {"key_id": "alice-key", "nonce": "n1", "sig": base64.b64encode(alice_private_key.sign(msg)).decode()}
gov.unfreeze("alice", sig)
```

The signature must come from a trusted key, cover this approver, this exact freeze (its digest) and an unused nonce. A wrong key, a changed approver, a reused nonce, a signature made for a different freeze, or a malformed one is refused and the system stays frozen. Used nonces are kept in `freeze.json.used`, so a replay is refused after a restart too. This needs the `cryptography` package, imported only when you use it.

Limits: the freeze marker and the nonce file are plain files, so someone with disk access can delete them. `trusted_keys` must come from you, not from anything in the weights directory.

## Quick start

```python
from wflow import (Weights, Pipeline, SparseCompiler, ObjectiveCritic,
                   Anchor, HashChainLog, LocalWitness)

loss = lambda w: sum(v * v for t in w.tensors.values() for v in t)
log = HashChainLog("tlog.jsonl")
witnesses = [LocalWitness("a", HashChainLog("w1.jsonl")),
             LocalWitness("b", HashChainLog("w2.jsonl"))]

p = Pipeline("weights.b64", SparseCompiler(k=2, scale=0.3, seed=1),
             ObjectiveCritic(loss), Anchor(witnesses, log), reject_log="rejects.jsonl")
p.genesis(Weights({"a": [1.0, 2.0]}, {"a": (2,)}))
for r in p.run(30):
    print(r.accepted, r.reason, r.score)
```

## Plugging in real witnesses

```python
from wflow import TsaWitness, RekorLog

tsa = TsaWitness("tsa", request_fn=my_tsa_request, verify_fn=my_tsa_verify)
rekor = RekorLog(append_fn=my_rekor_append, verify_fn=my_rekor_verify)
anchor = Anchor([tsa, LocalWitness("local", HashChainLog("w.jsonl"))], rekor, min_witnesses=2)
```

`request_fn(digest_hex)` must return a dict with a `token`. `append_fn(kind, payload)` must return a dict entry.

### Real services

```python
# RFC 3161 through London Fog (needs its `anchoring` package on the path, and OpenSSL)
from wflow.londonfog import LondonFogTsaWitness
w = LondonFogTsaWitness("primary", tsa_entry, mode="TTC")

# Rekor v2
from wflow.rekor_v2 import RekorV2Log, urllib_post
log = RekorV2Log("https://<shard url>", signer, urllib_post, verify_fn=my_inclusion_check)
```

- `RekorV2Log` signs the record digest and POSTs a `hashedRekordRequestV002` to `/api/v2/log/entries`. It rejects unknown entry kinds or versions and a reply that recorded a different digest. Its timeout has a 20 s floor, because Rekor can block until a checkpoint includes the entry.
- `signer` needs `.sign(digest)`, `.public_key_der` and `.key_details`. This package contains no key handling.
- `verify()` returns False unless you pass `verify_fn`. It never reports inclusion it has not checked. London Fog's `verify_inclusion` needs a `TileStore` and a witnessed checkpoint, and its `verify_consistency` is only partly implemented.
- Get the Rekor shard URL from the signing config or TUF. Do not hard-code it.

## Test

```
python3 -W error -m unittest discover -s tests -v
```

| File | Covers |
|---|---|
| `test_wflow.py` | codec, deltas, critics, pipeline, fail-closed and rollback, tampered log, witnesses, sealed codec |
| `test_governance.py` | budget, four-eyes, freeze, restart, unfreeze, unchanged defaults |
| `test_signed_unfreeze.py` | Ed25519-signed unfreeze: valid, wrong key, tampered approver, replay, stale freeze, malformed |
| `test_rekor_v2.py` | the Rekor v2 client against a fake server, and wired into the pipeline |
| `test_deltastore.py` | manifest + delta chain: replay, tampering, reordering, missing files, compaction, pipeline, rollback, freeze |
| `test_seal.py` | RSA-OAEP seal: round trips, wrong key, tampering with every region, small and non-RSA keys, full pipeline |
| `test_wflow_modes.py` | offline (simulated TSAs and log) and online (real) modes |

The sealed-codec tests need `exhume_clean` next to this folder, and skip without it.

**Online mode** is opt-in because it sends real digests to external services. Set `WFLOW_ONLINE=1`, plus `LF_TSA_PRIMARY_*` and `LF_TSA_WITNESS_*` (`URL`, `ROOT_PEM`, `FPR`, `POLICY_OID`), plus `LF_REKOR_URL`, `LF_REKOR_SIGNER` and `LF_REKOR_VERIFY`. Use a staging Rekor, not production.

## Guarantees and limits

- Digests use integer-only canonical JSON; floats travel as IEEE-754 bit patterns, so they are stable across runs.
- Non-finite weights and edits are rejected.
- The local witnesses and hash-chain log are stand-ins. They show tampering but are not independent third parties.
- `SparseCompiler` is a random-search proposer, not a trained model.
- The Rekor v2 client and the London Fog bridge have only been tested against fakes. Nothing here has talked to a live Rekor or TSA.
- The weights file is written with `fsync` and an atomic rename. The author's test runs happened in a restricted sandbox that blocked both, so those code paths have not been exercised yet. Run the suite locally once.
