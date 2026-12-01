import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from wflow import (Weights, SparseDelta, Base64Codec, CodecError, Pipeline, SparseCompiler,
                   ObjectiveCritic, CallableCritic, Anchor, AnchorError, HashChainLog,
                   LocalWitness, TsaWitness, RekorLog, save_weights, load_weights, canon)


try:
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "exhume_clean"))
    from exhume_clean import zlib_compress, zlib_decompress
    HAVE_CLEAN = True
except ImportError:
    HAVE_CLEAN = False


def rb(p):
    with open(p, "rb") as f:
        return f.read()


def wb(p, b):
    with open(p, "wb") as f:
        f.write(b)


def loss(w):
    return sum(v * v for t in w.tensors.values() for v in t)


def W():
    return Weights({"a": [1.0, 2.0, 3.0], "b": [0.5, -0.5]}, {"a": (3,), "b": (2,)})


class Rig:
    def __init__(self, witnesses=None, tlog=None, compiler=None, critic=None):
        self.d = tempfile.mkdtemp()
        j = lambda n: os.path.join(self.d, n)
        self.log = tlog or HashChainLog(j("tlog.jsonl"))
        self.wits = witnesses or [LocalWitness("a", HashChainLog(j("w1.jsonl"))),
                                  LocalWitness("b", HashChainLog(j("w2.jsonl")))]
        self.path = j("w.b64")
        self.reject = j("reject.jsonl")
        self.p = Pipeline(self.path, compiler or SparseCompiler(k=2, scale=0.3, seed=1),
                          critic or ObjectiveCritic(loss), Anchor(self.wits, self.log),
                          reject_log=self.reject)


class T(unittest.TestCase):
    def test_codec_roundtrip_and_wrap(self):
        c = Base64Codec(wrap=16)
        raw = bytes(range(256))
        enc = c.encode(raw)
        self.assertTrue(all(len(l) <= 16 for l in enc.splitlines()))
        self.assertEqual(c.decode(enc), raw)

    def test_codec_rejects_garbage(self):
        with self.assertRaises(CodecError):
            Base64Codec().decode(b"not*base64!")

    def test_codec_seal_hooks(self):
        c = Base64Codec(seal=lambda b: b[::-1], unseal=lambda b: b[::-1])
        self.assertEqual(c.decode(c.encode(b"hello")), b"hello")

    def test_weights_file_roundtrip_and_digest_stable(self):
        d = tempfile.mkdtemp(); p = os.path.join(d, "w.b64"); c = Base64Codec()
        w = W(); save_weights(p, w, c)
        self.assertEqual(load_weights(p, c).digest(), w.digest())

    def test_delta_apply_and_bounds(self):
        w = W()
        child = SparseDelta.from_values({"a": {1: 9.0}}).apply(w)
        self.assertEqual(child.tensors["a"][1], 9.0)
        self.assertEqual(w.tensors["a"][1], 2.0)           # base untouched
        self.assertEqual(child.parent, w.digest())
        with self.assertRaises(IndexError):
            SparseDelta.from_values({"a": {99: 1.0}}).apply(w)
        with self.assertRaises(KeyError):
            SparseDelta.from_values({"zzz": {0: 1.0}}).apply(w)
        with self.assertRaises(ValueError):
            SparseDelta.from_values({"a": {0: float("nan")}})

    def test_critic_gates(self):
        w = W(); good = SparseDelta.from_values({"a": {2: 0.0}})
        c = ObjectiveCritic(loss, max_edits=1)
        self.assertTrue(c.evaluate(w, good.apply(w), good).passed)
        bad = SparseDelta.from_values({"a": {2: 50.0}})
        self.assertFalse(c.evaluate(w, bad.apply(w), bad).passed)
        self.assertFalse(c.evaluate(w, w, SparseDelta({})).passed)
        many = SparseDelta.from_values({"a": {0: 0.0, 1: 0.0}})
        self.assertIn("too many", c.evaluate(w, many.apply(w), many).reason)

    def test_callable_critic(self):
        c = CallableCritic(lambda b, k, d: {"passed": True, "score": 1.5, "reason": "ok"})
        w = W(); dl = SparseDelta.from_values({"a": {0: 0.0}})
        self.assertTrue(c.evaluate(w, dl.apply(w), dl).passed)

    def test_pipeline_improves_and_log_verifies(self):
        r = Rig(); r.p.genesis(W()); before = loss(r.p.base)
        res = r.p.run(40)
        self.assertTrue(any(x.accepted for x in res))
        self.assertLessEqual(loss(r.p.base), before)
        self.assertTrue(r.log.verify())
        self.assertEqual(load_weights(r.path, Base64Codec()).digest(), r.p.base.digest())

    def test_genesis_twice_refused(self):
        r = Rig(); r.p.genesis(W())
        with self.assertRaises(RuntimeError):
            r.p.genesis(W())

    def test_witness_failure_blocks_write_fail_closed(self):
        class Dead:
            name = "dead"
            def timestamp(self, d): raise IOError("down")
        r = Rig()
        r.p.genesis(W()); sha = rb(r.path)
        r.p.anchor.witnesses = [r.wits[0], Dead()]
        res = r.p.run(15)
        self.assertTrue(any(x.reason.startswith("anchor:") for x in res))
        self.assertFalse(any(x.accepted for x in res))
        self.assertEqual(rb(r.path), sha)                    # file unchanged

    def test_too_few_witnesses(self):
        r = Rig(); r.p.genesis(W()); sha = rb(r.path)
        r.p.anchor.witnesses = [r.wits[0]]
        res = r.p.run(10)
        self.assertFalse(any(x.accepted for x in res))
        self.assertEqual(rb(r.path), sha)

    def test_post_write_failure_rolls_back(self):
        r = Rig(); r.p.genesis(W()); sha = rb(r.path); digest = r.p.base.digest()
        def boom(*a, **k): raise RuntimeError("log down")
        r.log.append = boom
        r.p.anchor.tlog = r.log
        res = r.p.run(10)
        self.assertFalse(any(x.accepted for x in res))
        self.assertEqual(rb(r.path), sha)                    # rolled back
        self.assertEqual(r.p.base.digest(), digest)

    def test_tampered_log_detected(self):
        r = Rig(); r.p.genesis(W()); r.p.run(20)
        self.assertTrue(r.log.verify())
        lines = rb(r.log.path).decode().splitlines()
        e = json.loads(lines[0]); e["payload"]["file_sha256"] = "0" * 64
        lines[0] = canon(e).decode()
        wb(r.log.path, ("\n".join(lines) + "\n").encode())
        self.assertFalse(r.log.verify())

    def test_reject_log_written(self):
        r = Rig(critic=ObjectiveCritic(lambda w: 0.0))      # never improves
        r.p.genesis(W()); r.p.run(5)
        self.assertEqual(len(rb(r.reject).splitlines()), 5)

    def test_compiler_scale_self_tunes(self):
        c = SparseCompiler(scale=0.1)
        c.feedback(True); self.assertGreater(c.scale, 0.1)
        s = c.scale; c.feedback(False); self.assertLess(c.scale, s)
        for _ in range(200): c.feedback(False)
        self.assertGreaterEqual(c.scale, c.min_scale)

    def test_tsa_witness_injected(self):
        w = TsaWitness("tsa", lambda dg: {"token": "tok-" + dg[:4]}, lambda dg, t: t == "tok-" + dg[:4])
        r = w.timestamp("abcd" + "0" * 60)
        self.assertEqual(r["token"], "tok-abcd"); self.assertIn("hash", r)
        with self.assertRaises(ValueError):
            TsaWitness("t", lambda dg: {}).timestamp("00")
        with self.assertRaises(ValueError):
            TsaWitness("t", lambda dg: {"token": "x"}, lambda dg, t: False).timestamp("00")
        with self.assertRaises(TypeError):
            TsaWitness("t", None)

    def test_rekor_injected_end_to_end(self):
        store = []
        def app(kind, payload):
            e = {"i": len(store), "kind": kind, "payload": payload}; store.append(e); return e
        rekor = RekorLog(app, lambda: all(e["i"] == n for n, e in enumerate(store)))
        tsa = TsaWitness("tsa", lambda dg: {"token": "t" + dg[:6]})
        loc = LocalWitness("loc", HashChainLog(os.path.join(tempfile.mkdtemp(), "l.jsonl")))
        r = Rig(witnesses=[tsa, loc], tlog=rekor)
        r.p.genesis(W()); r.p.run(20)
        self.assertGreaterEqual(len([e for e in store if e["kind"] == "committed"]), 1)

    def test_rekor_bad_entry_and_failed_verify(self):
        with self.assertRaises(ValueError):
            RekorLog(lambda k, p: None, lambda: True).append("k", {})
        self.assertFalse(RekorLog(lambda k, p: {}, lambda: False).verify())
        r = Rig(tlog=RekorLog(lambda k, p: {"ok": 1}, lambda: False))
        with self.assertRaises(AnchorError):
            r.p.anchor.post_write({}, {"record_digest": "x", "receipts": []}, "y")

    @unittest.skipUnless(HAVE_CLEAN, "exhume_clean not on path")
    def test_sealed_codec_pipeline(self):
        import base64, zlib
        codec = Base64Codec(seal=zlib_compress, unseal=zlib_decompress)
        d = tempfile.mkdtemp()
        j = lambda n: os.path.join(d, n)
        log = HashChainLog(j("t.jsonl"))
        wits = [LocalWitness("a", HashChainLog(j("1.jsonl"))), LocalWitness("b", HashChainLog(j("2.jsonl")))]
        n = 400
        w0 = Weights({"a": [float(i % 7) for i in range(n)]}, {"a": (n,)})
        path = j("w.b64")
        p = Pipeline(path, SparseCompiler(k=4, scale=0.3, seed=2), ObjectiveCritic(loss),
                     Anchor(wits, log), codec=codec)
        p.genesis(w0)
        res = p.run(30)
        self.assertTrue(any(r.accepted for r in res))
        # reload and resume agree with the in-memory state
        self.assertEqual(load_weights(path, codec).digest(), p.base.digest())
        p2 = Pipeline(path, SparseCompiler(seed=3), ObjectiveCritic(loss), Anchor(wits, log), codec=codec)
        self.assertEqual(p2.base.digest(), p.base.digest())
        self.assertTrue(log.verify())
        # the file really is sealed: stdlib zlib opens it, a plain codec refuses it
        inner = zlib.decompress(base64.b64decode(b"".join(rb(path).split())))
        self.assertIn(b'"format":"wflow/1"', inner)
        with self.assertRaises(CodecError):
            load_weights(path, Base64Codec())
        # smaller than the unsealed file
        plain = j("plain.b64")
        save_weights(plain, p.base, Base64Codec())
        self.assertLess(len(rb(path)), len(rb(plain)))

    @unittest.skipUnless(HAVE_CLEAN, "exhume_clean not on path")
    def test_sealed_codec_fails_closed(self):
        class Dead:
            name = "dead"
            def timestamp(self, d): raise IOError("down")
        codec = Base64Codec(seal=zlib_compress, unseal=zlib_decompress)
        r = Rig()
        r.p.codec = codec
        r.p.genesis(W())
        sha = rb(r.path)
        r.p.anchor.witnesses = [r.wits[0], Dead()]
        res = r.p.run(10)
        self.assertFalse(any(x.accepted for x in res))
        self.assertEqual(rb(r.path), sha)


if __name__ == "__main__":
    unittest.main(verbosity=1)
