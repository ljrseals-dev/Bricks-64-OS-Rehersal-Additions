import json, os, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from wflow import (Weights, SparseDelta, Base64Codec, Pipeline, SparseCompiler, ObjectiveCritic, Anchor,
                   HashChainLog, LocalWitness, Governance, DeltaStore, StoreError)


def rb(p):
    with open(p, "rb") as f:
        return f.read()


def wb(p, b):
    with open(p, "wb") as f:
        f.write(b)


def loss(w):
    return sum(v * v for t in w.tensors.values() for v in t)


def W(n=300):
    return Weights({"a": [float(i % 7) + 1.0 for i in range(n)], "b": [0.5] * 50}, {"a": (n,), "b": (50,)})


class Log:
    def __init__(self):
        self.entries, self.fail, self.corrupt = [], False, False

    def append(self, kind, payload):
        if self.fail:
            raise IOError("down")
        self.entries.append((kind, payload))
        return {"i": len(self.entries)}

    def verify(self):
        return not self.corrupt


def chain(n_steps=4):
    """Build a store with n_steps real deltas, returning (store, final weights)."""
    d = tempfile.mkdtemp()
    st = DeltaStore(os.path.join(d, "s"))
    w = W()
    st.create(w)
    for i in range(n_steps):
        delta = SparseDelta.from_values({"a": {i: 9.0 + i, i + 10: 0.25}})
        nxt = delta.apply(w)
        st.append(delta, w, nxt)
        w = nxt
    return st, w, d


def rig(mode="rollback", gov=None, codec=None):
    d = tempfile.mkdtemp()
    j = lambda x: os.path.join(d, x)
    log = Log()
    wits = [LocalWitness("a", HashChainLog(j("1.jsonl"))), LocalWitness("b", HashChainLog(j("2.jsonl")))]
    st = DeltaStore(j("store"), codec)
    p = Pipeline(j("unused.b64"), SparseCompiler(k=4, scale=0.3, seed=2), ObjectiveCritic(loss, max_edits=100),
                 Anchor(wits, log, post_write_mode=mode), codec=codec, governance=gov, store=st)
    p.genesis(W())
    return p, st, log, d


class T(unittest.TestCase):
    # ---------- the store on its own ----------
    def test_replay_matches_final_state(self):
        st, w, d = chain(5)
        self.assertEqual(st.load().digest(), w.digest())
        self.assertEqual(len(json.loads(rb(st.manifest_path))["deltas"]), 5)

    def test_deltas_are_small_next_to_the_base(self):
        st, w, d = chain(3)
        base = len(rb(st.base_path))
        for n in (1, 2, 3):
            self.assertLess(len(rb(st._delta_path(n))), base // 4)

    def test_tampered_delta_file_refused(self):
        st, w, d = chain(3)
        p = st._delta_path(2)
        blob = bytearray(rb(p))
        blob[5] = ord("A") if blob[5] != ord("A") else ord("B")
        wb(p, bytes(blob))
        with self.assertRaises(StoreError):
            st.load()

    def test_missing_delta_refused(self):
        st, w, d = chain(3)
        os.remove(st._delta_path(2))
        with self.assertRaises(StoreError):
            st.load()

    def test_reordered_deltas_refused(self):
        st, w, d = chain(3)
        a, b = st._delta_path(1), st._delta_path(2)
        ta, tb = rb(a), rb(b)
        wb(a, tb)
        wb(b, ta)
        with self.assertRaises(StoreError):
            st.load()

    def test_manifest_edits_refused(self):
        st, w, d = chain(3)
        m = json.loads(rb(st.manifest_path))
        m["deltas"][1]["child"] = "0" * 64
        wb(st.manifest_path, json.dumps(m).encode())
        with self.assertRaises(StoreError):
            st.load()

    def test_swapped_base_refused(self):
        st, w, d = chain(2)
        other = DeltaStore(os.path.join(d, "other"))
        other.create(Weights({"a": [3.0] * 300, "b": [1.0] * 50}, {"a": (300,), "b": (50,)}))
        wb(st.base_path, rb(other.base_path))
        with self.assertRaises(StoreError):
            st.load()

    def test_manifest_digest_changes_with_every_append_and_edit(self):
        st, w, d = chain(2)
        before = st.manifest_digest()
        delta = SparseDelta.from_values({"a": {50: 7.0}})
        st.append(delta, w, delta.apply(w))
        self.assertNotEqual(st.manifest_digest(), before)

    def test_append_refuses_wrong_parent_and_wrong_child(self):
        st, w, d = chain(2)
        delta = SparseDelta.from_values({"a": {60: 2.0}})
        with self.assertRaises(StoreError):
            st.append(delta, W(), delta.apply(W()))                # parent is not the head
        with self.assertRaises(StoreError):
            st.append(delta, w, W())                               # child is not delta(parent)

    def test_create_twice_refused(self):
        st, w, d = chain(0)
        with self.assertRaises(StoreError):
            st.create(W())

    def test_compact_keeps_state_and_shrinks_chain(self):
        st, w, d = chain(4)
        st.compact()
        self.assertEqual(st.load().digest(), w.digest())
        self.assertEqual(json.loads(rb(st.manifest_path))["deltas"], [])
        self.assertEqual(os.listdir(st.delta_dir), [])

    def test_compact_interrupted_is_detected_not_wrong(self):
        st, w, d = chain(3)
        # simulate: new base written, manifest not yet rewritten
        from wflow.core import save_weights
        save_weights(st.base_path, st.load(), st.codec)
        with self.assertRaises(StoreError):
            st.load()

    def test_not_a_manifest_refused(self):
        st, w, d = chain(1)
        wb(st.manifest_path, b'{"format":"nope","deltas":[]}')
        with self.assertRaises(StoreError):
            st.load()
        wb(st.manifest_path, b"not json")
        with self.assertRaises(StoreError):
            st.load()

    def test_snapshot_and_rollback(self):
        st, w, d = chain(2)
        snap = st.snapshot()
        before = st.manifest_digest()
        delta = SparseDelta.from_values({"a": {70: 1.0}})
        st.append(delta, w, delta.apply(w))
        st.rollback_to(snap)
        self.assertEqual(st.manifest_digest(), before)
        self.assertEqual(st.load().digest(), w.digest())
        self.assertFalse(os.path.exists(st._delta_path(3)))

    # ---------- through the pipeline ----------
    def test_pipeline_writes_deltas_and_resumes(self):
        p, st, log, d = rig()
        res = p.run(40)
        acc = sum(r.accepted for r in res)
        self.assertGreater(acc, 0)
        self.assertEqual(len(json.loads(rb(st.manifest_path))["deltas"]), acc)
        self.assertEqual(st.load().digest(), p.base.digest())
        p2 = Pipeline(os.path.join(d, "unused.b64"), SparseCompiler(seed=3), ObjectiveCritic(loss), Anchor([], log),
                      store=DeltaStore(st.root))
        self.assertEqual(p2.base.digest(), p.base.digest())
        self.assertFalse(os.path.exists(os.path.join(d, "unused.b64")))   # single-file path untouched

    def test_log_entry_carries_the_manifest_digest(self):
        p, st, log, d = rig()
        p.run(20)
        committed = [pl for k, pl in log.entries if k == "committed"]
        self.assertTrue(committed)
        self.assertEqual(committed[-1]["file_sha256"], st.manifest_digest())

    def test_log_failure_rolls_back_the_chain(self):
        p, st, log, d = rig()
        p.run(10)
        digest, mdig = p.base.digest(), st.manifest_digest()
        log.fail = True
        self.assertFalse(any(r.accepted for r in p.run(15)))
        self.assertEqual(p.base.digest(), digest)
        self.assertEqual(st.manifest_digest(), mdig)
        self.assertEqual(st.load().digest(), digest)

    def test_genesis_failure_leaves_nothing_behind(self):
        d = tempfile.mkdtemp()
        log = Log()
        log.fail = True
        st = DeltaStore(os.path.join(d, "s"))
        p = Pipeline(os.path.join(d, "u"), SparseCompiler(), ObjectiveCritic(loss),
                     Anchor([LocalWitness("a", HashChainLog(os.path.join(d, "1"))),
                             LocalWitness("b", HashChainLog(os.path.join(d, "2")))], log), store=st)
        with self.assertRaises(Exception):
            p.genesis(W())
        self.assertFalse(st.exists())

    def test_witness_failure_writes_nothing(self):
        class Dead:
            name = "dead"
            def timestamp(self, dg): raise IOError("down")
        p, st, log, d = rig()
        mdig = st.manifest_digest()
        p.anchor.witnesses = [p.anchor.witnesses[0], Dead()]
        self.assertFalse(any(r.accepted for r in p.run(10)))
        self.assertEqual(st.manifest_digest(), mdig)

    def test_freeze_mode_keeps_the_delta(self):
        gov = Governance(max_fraction=0.05, risk_fraction=0.04, freeze_path=os.path.join(tempfile.mkdtemp(), "f.json"))
        p, st, log, d = rig("freeze", gov)
        log.corrupt = True
        got = None
        for _ in range(40):
            r = p.step()
            if r.accepted:
                got = r
                break
        self.assertIsNotNone(got)
        self.assertTrue(gov.is_frozen())
        self.assertEqual(st.load().digest(), got.digest)           # the write stands
        self.assertTrue(all(r.reason.startswith("frozen:") for r in p.run(3)))

    def test_default_single_file_mode_unchanged(self):
        d = tempfile.mkdtemp()
        j = lambda x: os.path.join(d, x)
        p = Pipeline(j("w.b64"), SparseCompiler(k=4, scale=0.3, seed=2), ObjectiveCritic(loss, max_edits=100),
                     Anchor([LocalWitness("a", HashChainLog(j("1"))), LocalWitness("b", HashChainLog(j("2")))], Log()))
        p.genesis(W())
        self.assertTrue(any(r.accepted for r in p.run(20)))
        self.assertTrue(os.path.exists(j("w.b64")))
        self.assertFalse(os.path.exists(j("store")))


if __name__ == "__main__":
    unittest.main(verbosity=1)
