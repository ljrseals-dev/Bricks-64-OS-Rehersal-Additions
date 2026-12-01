import os, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from wflow import (Weights, SparseDelta, Base64Codec, Pipeline, SparseCompiler, ObjectiveCritic,
                   Anchor, HashChainLog, LocalWitness, RekorLog, Governance, GovernanceError)


def rb(p):
    with open(p, "rb") as f:
        return f.read()


def loss(w):
    return sum(v * v for t in w.tensors.values() for v in t)


def W(n=2000):
    return Weights({"a": [float(i % 7) + 1.0 for i in range(n)]}, {"a": (n,)})


class Log:
    def __init__(self):
        self.entries, self.fail_submit, self.corrupt = [], False, False

    def append(self, kind, payload):
        if self.fail_submit:
            raise IOError("log down")
        self.entries.append((kind, payload))
        return {"i": len(self.entries) - 1}

    def verify(self):
        return not self.corrupt


def rig(mode="rollback", gov=None, k=4, n=2000, seed=2):
    d = tempfile.mkdtemp()
    j = lambda x: os.path.join(d, x)
    log = Log()
    wits = [LocalWitness("a", HashChainLog(j("1.jsonl"))), LocalWitness("b", HashChainLog(j("2.jsonl")))]
    p = Pipeline(j("w.b64"), SparseCompiler(k=k, scale=0.3, seed=seed), ObjectiveCritic(loss, max_edits=1000),
                 Anchor(wits, log, post_write_mode=mode), governance=gov, reject_log=j("rej.jsonl"))
    p.genesis(W(n))
    return p, log, j("w.b64"), j("freeze.json"), d


class T(unittest.TestCase):
    # ---------- governance: budget and four-eyes ----------
    def test_budget_rejects_oversized_edit(self):
        p, log, path, fz, d = rig(gov=Governance(max_fraction=1e-3, risk_fraction=5e-4), k=8, n=2000)  # 8/2000 = 0.4%
        sha = rb(path)
        res = p.run(10)
        self.assertFalse(any(r.accepted for r in res))
        self.assertTrue(any(r.reason.startswith("governance: budget") for r in res))
        # every rejection is either the critic (no improvement) or the budget; nothing else gets through
        self.assertTrue(all(r.reason.startswith(("governance: budget", "critic:")) for r in res))
        self.assertEqual(rb(path), sha)

    def test_four_eyes_needs_approver(self):
        gov = Governance(max_fraction=0.05, risk_fraction=0.001)       # 4/2000 = 0.2% is above risk, below max
        p, log, path, fz, d = rig(gov=gov)
        sha = rb(path)
        res = p.run(20)
        self.assertFalse(any(r.accepted for r in res))
        self.assertTrue(any(r.reason.startswith("governance: four-eyes") for r in res))
        self.assertTrue(all(r.reason.startswith(("governance: four-eyes", "critic:")) for r in res))
        self.assertEqual(rb(path), sha)

    def test_four_eyes_with_approver_allows_and_records(self):
        gov = Governance(max_fraction=0.05, risk_fraction=0.001, approver="alice")
        p, log, path, fz, d = rig(gov=gov)
        res = p.run(20)
        self.assertTrue(any(r.accepted for r in res))
        committed = [pl for k, pl in log.entries if k == "committed"]
        self.assertTrue(committed)

    def test_approver_callable_can_decline(self):
        gov = Governance(max_fraction=0.05, risk_fraction=0.001, approver=lambda rec: None)
        p, log, path, fz, d = rig(gov=gov)
        self.assertFalse(any(r.accepted for r in p.run(5)))

    def test_small_edit_needs_no_approval(self):
        gov = Governance(max_fraction=0.05, risk_fraction=0.01)         # 0.2% is below risk
        p, log, path, fz, d = rig(gov=gov)
        self.assertTrue(any(r.accepted for r in p.run(20)))

    def test_governance_validation(self):
        with self.assertRaises(ValueError):
            Governance(max_fraction=0.001, risk_fraction=0.01)

    # ---------- freeze mode ----------
    def test_freeze_keeps_write_and_blocks_next(self):
        gov = Governance(max_fraction=0.05, risk_fraction=0.04, freeze_path=None)
        p, log, path, fz, d = rig(mode="freeze", gov=Governance(max_fraction=0.05, risk_fraction=0.04,
                                                                  freeze_path=os.path.join(tempfile.mkdtemp(), "f.json")))
        log.corrupt = True                                               # post-write verification fails
        first = None
        for _ in range(40):
            r = p.step()
            if r.accepted:
                first = r
                break
        self.assertIsNotNone(first, "an edit should be accepted (write stands in freeze mode)")
        self.assertTrue(p.governance.is_frozen())
        self.assertEqual(p.governance.freeze_info()["code"], "POST_WRITE_ANCHOR_FAILED")
        self.assertEqual(p.base.digest(), first.digest)                  # write was kept
        sha = rb(path)
        res = p.run(5)
        self.assertTrue(all(r.reason.startswith("frozen:") for r in res))   # freeze is checked before the critic
        self.assertEqual(rb(path), sha)

    def test_freeze_survives_restart_and_unfreezes_with_approver(self):
        fp = os.path.join(tempfile.mkdtemp(), "f.json")
        p, log, path, fz, d = rig(mode="freeze", gov=Governance(max_fraction=0.05, risk_fraction=0.04, freeze_path=fp))
        log.corrupt = True
        for _ in range(40):
            if p.step().accepted:
                break
        self.assertTrue(os.path.exists(fp))
        g2 = Governance(max_fraction=0.05, risk_fraction=0.04, freeze_path=fp)      # "restart"
        self.assertTrue(g2.is_frozen())
        with self.assertRaises(GovernanceError):
            g2.unfreeze("")
        g2.unfreeze("alice")
        self.assertFalse(g2.is_frozen())
        log.corrupt = False
        p.governance = g2
        self.assertTrue(any(r.accepted for r in p.run(40)))

    def test_pre_write_failure_never_freezes_it_blocks(self):
        class Dead:
            name = "dead"
            def timestamp(self, d): raise IOError("down")
        gov = Governance(max_fraction=0.05, risk_fraction=0.04, freeze_path=os.path.join(tempfile.mkdtemp(), "f.json"))
        p, log, path, fz, d = rig(mode="freeze", gov=gov)
        sha = rb(path)
        p.anchor.witnesses = [p.anchor.witnesses[0], Dead()]
        res = p.run(10)
        self.assertFalse(any(r.accepted for r in res))
        self.assertFalse(gov.is_frozen())                                # pre-write stays fail-closed, no freeze
        self.assertEqual(rb(path), sha)

    # ---------- defaults unchanged ----------
    def test_default_mode_still_rolls_back(self):
        p, log, path, fz, d = rig()
        sha, digest = rb(path), p.base.digest()
        log.corrupt = True
        res = p.run(10)
        self.assertFalse(any(r.accepted for r in res))
        self.assertEqual(rb(path), sha)
        self.assertEqual(p.base.digest(), digest)

    def test_freeze_mode_without_governance_falls_back_to_rollback(self):
        p, log, path, fz, d = rig(mode="freeze", gov=None)
        sha = rb(path)
        log.corrupt = True
        self.assertFalse(any(r.accepted for r in p.run(10)))
        self.assertEqual(rb(path), sha)

    def test_bad_mode_rejected(self):
        with self.assertRaises(ValueError):
            Anchor([], Log(), post_write_mode="nope")


if __name__ == "__main__":
    unittest.main(verbosity=1)
