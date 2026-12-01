"""Manifest + sparse-delta storage for wflow (opt-in alternative to the single weights file).

Directory layout:
    manifest.json        ordered chain: base digest, then one entry per delta
    base.b64             the full weights document at step 0 (through the same Base64Codec / seal)
    deltas/000001.b64    one sparse delta per accepted step (same codec)

Every file goes through the codec you pass in, so an OAEP seal covers all of them.

Reading replays the chain and checks, for each step: the delta file's sha256 matches the manifest,
the delta's own digest matches, the parent digest equals the previous child, and the resulting
digest equals the manifest's child. Any mismatch raises StoreError, so a damaged or reordered chain
is refused rather than silently loaded.

The manifest digest is what gets anchored (see Pipeline), so one timestamp and log entry cover the
whole history, not just the newest step.

Limits: this detects damage and reordering of files you hold. It cannot prove no one swapped the
whole directory for an older consistent copy; that is what the anchored manifest digest is for.
"""
from __future__ import annotations

import json
import os

from .core import (Weights, SparseDelta, Base64Codec, canon, sha256, save_weights, load_weights,
                   CodecError, _atomic_write, DELTA_FORMAT)

MANIFEST_FORMAT = "wflow-manifest/1"


class StoreError(RuntimeError):
    pass


def _read(path):
    with open(path, "rb") as f:
        return f.read()


def delta_from_doc(doc: dict) -> SparseDelta:
    if doc.get("format") != DELTA_FORMAT:
        raise StoreError("unknown delta format")
    return SparseDelta({n: {int(i): int(b) for i, b in e} for n, e in doc["edits"].items()})


class DeltaStore:
    def __init__(self, root: str, codec: Base64Codec | None = None):
        self.root = root
        self.codec = codec or Base64Codec()
        self.manifest_path = os.path.join(root, "manifest.json")
        self.base_path = os.path.join(root, "base.b64")
        self.delta_dir = os.path.join(root, "deltas")

    # ---------- manifest ----------
    def exists(self) -> bool:
        return os.path.exists(self.manifest_path)

    def _load_manifest(self) -> dict:
        try:
            m = json.loads(_read(self.manifest_path))
        except (OSError, ValueError) as e:
            raise StoreError("manifest unreadable: %s" % e)
        if m.get("format") != MANIFEST_FORMAT or not isinstance(m.get("deltas"), list):
            raise StoreError("not a wflow manifest")
        return m

    def manifest_digest(self) -> str:
        """Digest of the manifest as stored. This is what the pipeline anchors."""
        return sha256(canon(self._load_manifest()))

    def _write_manifest(self, m: dict) -> None:
        _atomic_write(self.manifest_path, canon(m))

    def _delta_path(self, n: int) -> str:
        return os.path.join(self.delta_dir, "%06d.b64" % n)

    # ---------- reading ----------
    def load(self) -> Weights:
        m = self._load_manifest()
        try:
            w = load_weights(self.base_path, self.codec)
        except (OSError, CodecError) as e:
            raise StoreError("base unreadable: %s" % e)
        if w.digest() != m["base_digest"]:
            raise StoreError("base digest does not match the manifest")
        for i, ent in enumerate(m["deltas"], 1):
            if ent.get("n") != i:
                raise StoreError("delta numbering broken at %d" % i)
            if ent["parent"] != w.digest():
                raise StoreError("delta %d does not follow the previous state" % i)
            try:
                text = _read(self._delta_path(i))
            except OSError as e:
                raise StoreError("delta %d missing: %s" % (i, e))
            if sha256(text) != ent["file_sha256"]:
                raise StoreError("delta %d file does not match the manifest" % i)
            try:
                d = delta_from_doc(json.loads(self.codec.decode(text)))
            except (CodecError, ValueError, KeyError) as e:
                raise StoreError("delta %d unreadable: %s" % (i, e))
            if d.digest() != ent["delta_digest"]:
                raise StoreError("delta %d digest mismatch" % i)
            try:
                w = d.apply(w)
            except (KeyError, IndexError, ValueError) as e:
                raise StoreError("delta %d does not apply: %s" % (i, e))
            if w.digest() != ent["child"]:
                raise StoreError("delta %d produced an unexpected state" % i)
        return w

    # ---------- writing ----------
    def create(self, weights: Weights) -> str:
        if self.exists():
            raise StoreError("store already exists")
        os.makedirs(self.delta_dir, exist_ok=True)
        save_weights(self.base_path, weights, self.codec)
        self._write_manifest({"format": MANIFEST_FORMAT, "base_digest": weights.digest(), "deltas": []})
        return self.manifest_digest()

    def append(self, delta: SparseDelta, parent: Weights, child: Weights) -> str:
        """Write the next delta and extend the manifest. Returns the new manifest digest.

        The manifest is written last, so a crash between the two steps leaves an unreferenced
        delta file, never a manifest that points at something missing."""
        m = self._load_manifest()
        n = len(m["deltas"]) + 1
        if parent.digest() != (m["deltas"][-1]["child"] if m["deltas"] else m["base_digest"]):
            raise StoreError("parent is not the head of the chain")
        if delta.apply(parent).digest() != child.digest():
            raise StoreError("delta does not produce the stated child")
        text = self.codec.encode(canon(delta.doc()))
        os.makedirs(self.delta_dir, exist_ok=True)
        _atomic_write(self._delta_path(n), text)
        m["deltas"].append({"n": n, "parent": parent.digest(), "child": child.digest(),
                            "delta_digest": delta.digest(), "file_sha256": sha256(text)})
        self._write_manifest(m)
        return self.manifest_digest()

    def snapshot(self):
        """Bytes needed to undo the next append: (manifest bytes, number of deltas)."""
        return _read(self.manifest_path), len(self._load_manifest()["deltas"])

    def rollback_to(self, snap) -> None:
        manifest_bytes, count = snap
        _atomic_write(self.manifest_path, manifest_bytes)
        for n in range(count + 1, count + 64):
            p = self._delta_path(n)
            if os.path.exists(p):
                os.remove(p)

    def compact(self) -> str:
        """Fold the whole chain into a new base. Returns the new manifest digest.

        Order: replace base.b64, then rewrite the manifest, then delete the old delta files.
        Interrupted after the base is replaced but before the manifest: load() refuses with a
        base/manifest mismatch (it never returns wrong weights), but the store does not open
        until you repair it, for example by restoring the previous base.b64.
        Interrupted after the manifest: the weights load correctly and the leftover delta files
        are ignored. Take a copy of the directory before compacting if that matters to you."""
        w = self.load()
        old = len(self._load_manifest()["deltas"])
        save_weights(self.base_path, w, self.codec)
        self._write_manifest({"format": MANIFEST_FORMAT, "base_digest": w.digest(), "deltas": []})
        for n in range(1, old + 1):
            p = self._delta_path(n)
            if os.path.exists(p):
                os.remove(p)
        return self.manifest_digest()
