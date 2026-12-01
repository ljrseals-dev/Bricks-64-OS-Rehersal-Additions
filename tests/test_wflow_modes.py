"""Sealed-codec pipeline test, runnable in two modes with the same assertions.

OFFLINE (default, always runs): witnesses are in-process simulations of a TSA and a transparency log,
including latency-free failure injection. No network, no OpenSSL.

ONLINE (opt-in): set WFLOW_ONLINE=1 and the variables below. Real digests are sent to the
configured TSAs, so it never runs by default.

    WFLOW_ONLINE=1
    LF_TSA_PRIMARY_URL, LF_TSA_PRIMARY_ROOT_PEM, LF_TSA_PRIMARY_FPR, LF_TSA_PRIMARY_POLICY_OID
    LF_TSA_WITNESS_URL, LF_TSA_WITNESS_ROOT_PEM, LF_TSA_WITNESS_FPR, LF_TSA_WITNESS_POLICY_OID
    LF_REKOR_URL, LF_REKOR_SIGNER, and (for inclusion checks) LF_REKOR_VERIFY: see make_online_tlog().

Online mode also needs London Fog's `anchoring` package on PYTHONPATH and OpenSSL installed.
"""
import base64, hashlib, os, sys, tempfile, unittest, zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(HERE, "..", "exhume_clean"))

from wflow import (Weights, Base64Codec, CodecError, Pipeline, SparseCompiler, ObjectiveCritic,
                   Anchor, HashChainLog, LocalWitness, TsaWitness, RekorLog, load_weights, canon)
from wflow.londonfog import online_enabled

try:
    from exhume_clean import zlib_compress, zlib_decompress
    HAVE_CLEAN = True
except ImportError:
    HAVE_CLEAN = False


def rb(p):
    with open(p, "rb") as f:
        return f.read()


def loss(w):
    return sum(v * v for t in w.tensors.values() for v in t)


# ---------- offline simulations (same interfaces as the real thing) ----------
class SimTsa:
    """Behaves like a TSA: returns an opaque token bound to the digest; can be told to fail."""
    def __init__(self, name):
        self.name, self.fail, self.calls = name, False, 0

    def request(self, digest):
        self.calls += 1
        if self.fail:
            raise IOError("simulated TSA outage")
        return {"token": hashlib.sha256((self.name + digest).encode()).hexdigest()}

    def verify(self, digest, token):
        return token == hashlib.sha256((self.name + digest).encode()).hexdigest()


class SimLog:
    def __init__(self):
        self.entries, self.fail_submit, self.corrupt = [], False, False

    def submit(self, kind, payload):
        if self.fail_submit:
            raise IOError("simulated log outage")
        e = {"i": len(self.entries), "kind": kind, "payload": payload}
        self.entries.append(e)
        return e

    def verify(self):
        return not self.corrupt and all(e["i"] == n for n, e in enumerate(self.entries))


def make_offline(d):
    tsa1, tsa2, log = SimTsa("tsa1"), SimTsa("tsa2"), SimLog()
    wits = [TsaWitness("tsa1", tsa1.request, tsa1.verify), TsaWitness("tsa2", tsa2.request, tsa2.verify)]
    return wits, RekorLog(log.submit, log.verify), (tsa1, tsa2, log)


# ---------- online (London Fog) ----------
def make_online_tlog():
    """Real Rekor v2 log. Needs, in the environment:
        LF_REKOR_URL         shard base URL (resolve from the signing config / TUF; do not hard-code)
        LF_REKOR_SIGNER      "module:attr" naming an object with .sign(digest)->bytes,
                             .public_key_der and .key_details (your real signing key wrapper)
    Inclusion verification is London Fog's: it needs a TileStore and a witnessed checkpoint, so
    LF_REKOR_VERIFY names a "module:attr" callable fn(entry, leaf_digest)->bool wrapping
    anchoring.tlog.inclusion.verify_inclusion. Without it, verify() reports False and the
    test fails rather than pretending the entry was checked."""
    import importlib
    from wflow.rekor_v2 import RekorV2Log, urllib_post

    def resolve(spec):
        mod, attr = spec.split(":")
        return getattr(importlib.import_module(mod), attr)
    env = os.environ
    for k in ("LF_REKOR_URL", "LF_REKOR_SIGNER"):
        if k not in env:
            raise unittest.SkipTest("%s not set" % k)
    verify_fn = resolve(env["LF_REKOR_VERIFY"]) if "LF_REKOR_VERIFY" in env else None
    return RekorV2Log(env["LF_REKOR_URL"], resolve(env["LF_REKOR_SIGNER"]), urllib_post, verify_fn)


def make_online(d):
    from wflow.londonfog import LondonFogTsaWitness
    from anchoring.tsa.policy import TsaEntry

    def entry(prefix, role):
        e = os.environ
        return TsaEntry(tsa_id=prefix.lower(), role=role, url=e[prefix + "_URL"], operator_id=prefix.lower() + "-op",
                        policy_oid=e[prefix + "_POLICY_OID"], root_pem_path=e[prefix + "_ROOT_PEM"],
                        root_fingerprint_sha256=e[prefix + "_FPR"], max_accuracy_s=1.0, distrust_after=None)
    wits = [LondonFogTsaWitness("primary", entry("LF_TSA_PRIMARY", "primary"), "TTC"),
            LondonFogTsaWitness("witness", entry("LF_TSA_WITNESS", "witness"), "TTC")]
    return wits, make_online_tlog(), None


MODES = [("offline", make_offline)]
if online_enabled():
    MODES.append(("online", make_online))


class T(unittest.TestCase):
    def _rig(self, factory, codec):
        d = tempfile.mkdtemp()
        wits, tlog, sim = factory(d)
        n = 200
        w0 = Weights({"a": [float(i % 7) for i in range(n)]}, {"a": (n,)})
        path = os.path.join(d, "w.b64")
        p = Pipeline(path, SparseCompiler(k=4, scale=0.3, seed=2), ObjectiveCritic(loss),
                     Anchor(wits, tlog, min_witnesses=2), codec=codec)
        return d, path, p, w0, wits, tlog, sim

    @unittest.skipUnless(HAVE_CLEAN, "exhume_clean not on path")
    def test_sealed_pipeline_both_modes(self):
        codec = Base64Codec(seal=zlib_compress, unseal=zlib_decompress)
        for mode, factory in MODES:
            with self.subTest(mode=mode):
                d, path, p, w0, wits, tlog, sim = self._rig(factory, codec)
                p.genesis(w0)
                res = p.run(8 if mode == "online" else 30)      # keep real network calls few
                self.assertTrue(any(r.accepted for r in res))
                self.assertEqual(load_weights(path, codec).digest(), p.base.digest())
                self.assertTrue(tlog.verify())
                inner = zlib.decompress(base64.b64decode(b"".join(rb(path).split())))
                self.assertIn(b'"format":"wflow/1"', inner)
                with self.assertRaises(CodecError):
                    load_weights(path, Base64Codec())

    def test_witness_outage_fails_closed_offline(self):
        d, path, p, w0, wits, tlog, (tsa1, tsa2, log) = self._rig(make_offline, Base64Codec())
        p.genesis(w0)
        sha = rb(path)
        tsa2.fail = True
        res = p.run(10)
        self.assertFalse(any(r.accepted for r in res))
        self.assertTrue(any(r.reason.startswith("anchor:") for r in res))
        self.assertEqual(rb(path), sha)                          # file untouched

    def test_log_outage_rolls_back_offline(self):
        d, path, p, w0, wits, tlog, (tsa1, tsa2, log) = self._rig(make_offline, Base64Codec())
        p.genesis(w0)
        sha, digest = rb(path), p.base.digest()
        log.fail_submit = True
        res = p.run(10)
        self.assertFalse(any(r.accepted for r in res))
        self.assertEqual(rb(path), sha)
        self.assertEqual(p.base.digest(), digest)

    def test_log_failing_verification_rolls_back_offline(self):
        d, path, p, w0, wits, tlog, (tsa1, tsa2, log) = self._rig(make_offline, Base64Codec())
        p.genesis(w0)
        sha = rb(path)
        log.corrupt = True
        res = p.run(10)
        self.assertFalse(any(r.accepted for r in res))
        self.assertEqual(rb(path), sha)

    def test_bad_token_rejected_offline(self):
        d = tempfile.mkdtemp()
        tsa = SimTsa("t")
        bad = TsaWitness("t", lambda dg: {"token": "forged"}, tsa.verify)
        with self.assertRaises(ValueError):
            bad.timestamp("ab" * 32)

    @unittest.skipUnless(online_enabled(), "set WFLOW_ONLINE=1 to run against real TSAs")
    def test_online_witnesses_return_verifiable_receipts(self):
        wits, _, _ = make_online(tempfile.mkdtemp())
        for w in wits:
            r = w.timestamp(hashlib.sha256(b"wflow online smoke test").hexdigest())
            self.assertIn("hash", r)
            self.assertIn("gen_time", r)


if __name__ == "__main__":
    unittest.main(verbosity=1)
