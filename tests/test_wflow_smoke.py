"""Minimal smoke test for the packaged wflow (does not require the full original suite)."""
import os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from wflow import Weights, SparseDelta, Base64Codec, Pipeline, SparseCompiler, ObjectiveCritic
from wflow.adapters import HashChainLog, LocalWitness, Anchor

def loss(w):
    return sum(v*v for t in w.tensors.values() for v in t)

class Smoke(unittest.TestCase):
    def test_roundtrip_and_one_step(self):
        d = tempfile.mkdtemp()
        log = HashChainLog(os.path.join(d, "tlog.jsonl"))
        wits = [LocalWitness("a", HashChainLog(os.path.join(d, "w1.jsonl"))),
                LocalWitness("b", HashChainLog(os.path.join(d, "w2.jsonl")))]
        p = Pipeline(os.path.join(d, "w.b64"), SparseCompiler(k=2, scale=0.3, seed=1),
                     ObjectiveCritic(loss), Anchor(wits, log))
        p.genesis(Weights({"a": [1.0, 2.0]}, {"a": (2,)}))
        before = loss(p.base)
        res = p.run(30)
        self.assertTrue(any(r.accepted for r in res))
        self.assertLessEqual(loss(p.base), before)
        self.assertTrue(log.verify())

if __name__ == "__main__":
    unittest.main(verbosity=1)
