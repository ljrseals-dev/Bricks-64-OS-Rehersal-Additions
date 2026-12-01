"""Top of the stack: the self-optimizing compiler and the only code path that writes weights."""
from __future__ import annotations
import json, os, random
from dataclasses import dataclass
from .core import Weights, SparseDelta, Base64Codec, save_weights, load_weights, canon, sha256, _atomic_write
from .adapters import AnchorError
from .governance import Governance, GovernanceError
from .deltastore import DeltaStore, StoreError


class SparseCompiler:
    """Proposes k-sparse rewrites; the step size self-tunes from the critic's verdicts."""
    def __init__(self, k=8, scale=0.1, seed=0, min_scale=1e-4, max_scale=1.0):
        self.k, self.scale, self.min_scale, self.max_scale = k, scale, min_scale, max_scale
        self.rng = random.Random(seed)

    def propose(self, base: Weights) -> SparseDelta:
        sites = [(n, len(t)) for n, t in sorted(base.tensors.items())]
        total = sum(c for _, c in sites)
        picks = set()
        while len(picks) < min(self.k, total):
            r = self.rng.randrange(total)
            for n, c in sites:
                if r < c:
                    picks.add((n, r))
                    break
                r -= c
        values = {}
        for n, i in picks:
            values.setdefault(n, {})[i] = base.tensors[n][i] + self.rng.gauss(0, self.scale)
        return SparseDelta.from_values(values)

    def feedback(self, accepted: bool) -> None:
        self.scale = min(self.max_scale, self.scale * 1.25) if accepted else max(self.min_scale, self.scale * 0.8)


@dataclass(frozen=True)
class StepResult:
    accepted: bool
    reason: str
    score: float
    digest: str


class Pipeline:
    def __init__(self, path, compiler, critic, anchor, codec=None, reject_log=None, governance=None, store=None):
        self.path, self.compiler, self.critic, self.anchor = path, compiler, critic, anchor
        self.codec = codec or Base64Codec()
        self.reject_log = reject_log
        self.governance = governance
        self.store = store                                       # optional DeltaStore; path is then unused
        if store is not None:
            self.base = store.load() if store.exists() else None
        else:
            self.base = load_weights(path, self.codec) if os.path.exists(path) else None

    def genesis(self, weights: Weights) -> None:
        if self.base is not None:
            raise RuntimeError("weights file already exists")
        self._commit(weights, None)

    def _commit(self, candidate: Weights, delta, approval=None) -> None:
        if self.store is not None:
            return self._commit_store(candidate, delta, approval)
        record = {"parent": candidate.parent, "child": candidate.digest(), "step": candidate.step,
                  "delta": delta.digest() if delta else None}
        if approval:
            record["approved_by"] = approval["approved_by"]
        pre = self.anchor.pre_write(record)                      # may raise AnchorError: nothing written
        previous = None
        if os.path.exists(self.path):
            with open(self.path, "rb") as f:
                previous = f.read()
        freeze_mode = getattr(self.anchor, "post_write_mode", "rollback") == "freeze"
        try:
            file_sha = save_weights(self.path, candidate, self.codec)
        except BaseException:
            self._restore(previous)
            raise
        try:
            self.anchor.post_write(record, pre, file_sha)
        except AnchorError as e:
            if freeze_mode and self.governance is not None:
                # detection-only: the write stands, the system freezes and alarms
                self.governance.freeze("POST_WRITE_ANCHOR_FAILED", str(e))
            else:
                self._restore(previous)                          # roll back to last anchored state
                raise
        except BaseException:
            self._restore(previous)
            raise
        self.base = candidate

    def _commit_store(self, candidate: Weights, delta, approval=None) -> None:
        """Same ceremony as _commit, but the write is one delta file plus a manifest update.
        The anchored record carries the NEW manifest digest, so one timestamp and one log entry
        cover the whole chain. The manifest digest is not known until the write, so the pre-write
        witnesses timestamp the record without it and post_write logs it together with the digest."""
        st = self.store
        record = {"parent": candidate.parent, "child": candidate.digest(), "step": candidate.step,
                  "delta": delta.digest() if delta else None}
        if approval:
            record["approved_by"] = approval["approved_by"]
        pre = self.anchor.pre_write(record)                      # may raise AnchorError: nothing written
        snap = st.snapshot() if st.exists() else None
        freeze_mode = getattr(self.anchor, "post_write_mode", "rollback") == "freeze"

        def undo():
            if snap is not None:
                st.rollback_to(snap)
            else:
                for rel in ("manifest.json", "base.b64"):
                    q = os.path.join(st.root, rel)
                    if os.path.exists(q):
                        os.remove(q)

        try:
            if delta is None:
                manifest_digest = st.create(candidate)
            else:
                manifest_digest = st.append(delta, self.base, candidate)
        except BaseException:
            undo()
            raise
        try:
            self.anchor.post_write(dict(record, manifest=manifest_digest), pre, manifest_digest)
        except AnchorError as e:
            if freeze_mode and self.governance is not None:
                self.governance.freeze("POST_WRITE_ANCHOR_FAILED", str(e))
            else:
                undo()
                raise
        except BaseException:
            undo()
            raise
        self.base = candidate

    def _restore(self, previous):
        if previous is None:
            if os.path.exists(self.path):
                os.remove(self.path)
        else:
            _atomic_write(self.path, previous)

    def _reject(self, reason, delta):
        if self.reject_log:
            with open(self.reject_log, "ab") as f:
                f.write(canon({"reason": reason, "delta": delta.digest(), "step": self.base.step}) + b"\n")

    def step(self) -> StepResult:
        base = self.base
        if self.governance is not None and self.governance.is_frozen():
            info = self.governance.freeze_info() or {}
            return StepResult(False, "frozen: %s" % info.get("code", "FROZEN"), 0.0, base.digest())
        delta = self.compiler.propose(base)
        candidate = delta.apply(base)
        v = self.critic.evaluate(base, candidate, delta)
        if not v.passed:
            self.compiler.feedback(False)
            self._reject("critic: " + v.reason, delta)
            return StepResult(False, "critic: " + v.reason, v.score, base.digest())
        approval = None
        if self.governance is not None:
            try:
                approval = self.governance.check(base, delta)
            except GovernanceError as e:
                self.compiler.feedback(False)
                self._reject("governance: %s" % e, delta)
                return StepResult(False, "governance: %s" % e, v.score, base.digest())
        try:
            self._commit(candidate, delta, approval)
        except AnchorError as e:
            self.compiler.feedback(False)
            self._reject("anchor: %s" % e, delta)
            return StepResult(False, "anchor: %s" % e, v.score, base.digest())
        self.compiler.feedback(True)
        return StepResult(True, v.reason, v.score, candidate.digest())

    def run(self, n: int):
        return [self.step() for _ in range(n)]
