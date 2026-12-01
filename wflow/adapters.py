"""Plug points. Critic = reimagined-spoon side. Anchor = London Fog side.
Local stand-ins are real and tested; the Tsa/Rekor classes are the seams to wire to London Fog."""
from __future__ import annotations
import json, os
from dataclasses import dataclass
from typing import Callable, Protocol
from .core import canon, sha256, Weights, SparseDelta


@dataclass(frozen=True)
class Verdict:
    passed: bool
    score: float
    reason: str


class Critic(Protocol):
    def evaluate(self, base: Weights, candidate: Weights, delta: SparseDelta) -> Verdict: ...


class ObjectiveCritic:
    """Pass only if the loss strictly improves by > min_gain and the edit stays sparse."""
    def __init__(self, loss_fn: Callable[[Weights], float], min_gain: float = 0.0, max_edits: int = 64):
        self.loss_fn, self.min_gain, self.max_edits = loss_fn, min_gain, max_edits

    def evaluate(self, base, candidate, delta):
        if delta.count() == 0:
            return Verdict(False, 0.0, "empty delta")
        if delta.count() > self.max_edits:
            return Verdict(False, 0.0, "too many edits (%d)" % delta.count())
        gain = self.loss_fn(base) - self.loss_fn(candidate)
        if gain > self.min_gain:
            return Verdict(True, gain, "loss improved")
        return Verdict(False, gain, "no improvement")


class CallableCritic:
    """Seam for reimagined-spoon: fn(base_doc, candidate_doc, delta_doc) -> {passed, score, reason}."""
    def __init__(self, fn):
        self.fn = fn

    def evaluate(self, base, candidate, delta):
        r = self.fn(base.doc(), candidate.doc(), delta.doc())
        return Verdict(bool(r["passed"]), float(r.get("score", 0.0)), str(r.get("reason", "")))


class AnchorError(RuntimeError):
    pass


class HashChainLog:
    """Append-only JSONL, each entry hashes its predecessor. Local stand-in for a transparency log."""
    def __init__(self, path: str):
        self.path = path

    def _entries(self):
        if not os.path.exists(self.path):
            return []
        with open(self.path, "rb") as f:
            return [json.loads(l) for l in f.read().splitlines() if l.strip()]

    def append(self, kind: str, payload: dict) -> dict:
        es = self._entries()
        prev = es[-1]["hash"] if es else "0" * 64
        body = {"seq": len(es), "prev": prev, "kind": kind, "payload": payload}
        entry = dict(body, hash=sha256(canon(body)))
        with open(self.path, "ab") as f:
            f.write(canon(entry) + b"\n")
            f.flush()
            os.fsync(f.fileno())
        return entry

    def verify(self) -> bool:
        prev = "0" * 64
        for i, e in enumerate(self._entries()):
            body = {k: e[k] for k in ("seq", "prev", "kind", "payload")}
            if e["seq"] != i or e["prev"] != prev or e["hash"] != sha256(canon(body)):
                return False
            prev = e["hash"]
        return True

    def committed(self) -> int:
        return sum(1 for e in self._entries() if e["kind"] == "committed")


class LocalWitness:
    def __init__(self, name: str, log: HashChainLog):
        self.name, self.log = name, log

    def timestamp(self, digest: str) -> dict:
        return self.log.append("timestamp", {"witness": self.name, "digest": digest})


from .witnesses import TsaWitness, RekorLog  # noqa: E402


class Anchor:
    """Pre-write: every witness must timestamp the record (fail closed, min_witnesses of them).
    Post-write: log the commit and verify the log; failure makes the pipeline roll back."""
    def __init__(self, witnesses, tlog, min_witnesses: int = 2, post_write_mode: str = "rollback"):
        if post_write_mode not in ("rollback", "freeze"):
            raise ValueError("post_write_mode must be 'rollback' or 'freeze'")
        self.witnesses, self.tlog, self.min_witnesses = list(witnesses), tlog, min_witnesses
        self.post_write_mode = post_write_mode

    def pre_write(self, record: dict) -> dict:
        digest = sha256(canon(record))
        receipts = []
        for w in self.witnesses:
            try:
                receipts.append(w.timestamp(digest))
            except Exception as e:
                raise AnchorError("witness %s failed: %s" % (getattr(w, "name", "?"), e))
        if len(receipts) < self.min_witnesses:
            raise AnchorError("need %d witnesses, got %d" % (self.min_witnesses, len(receipts)))
        return {"record_digest": digest, "receipts": receipts}

    def post_write(self, record: dict, pre: dict, file_sha256: str) -> dict:
        try:
            entry = self.tlog.append("committed", {"record": pre["record_digest"], "file_sha256": file_sha256,
                                                   "receipts": [r["hash"] for r in pre["receipts"]]})
            ok = self.tlog.verify()
        except Exception as e:
            raise AnchorError("transparency log failed: %s" % e)
        if not ok:
            raise AnchorError("transparency log failed verification")
        return entry
