import base64, hashlib, json, os, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from wflow import (Weights, Pipeline, SparseCompiler, ObjectiveCritic, Anchor, HashChainLog, LocalWitness,
                   Governance)
from wflow.rekor_v2 import (RekorV2Log, RekorError, build_request, parse_entry, MIN_TIMEOUT_S)


def rb(p):
    with open(p, "rb") as f:
        return f.read()


def loss(w):
    return sum(v * v for t in w.tensors.values() for v in t)


class FakeSigner:
    key_details = "PKIX_ECDSA_P256_SHA_256"
    public_key_der = b"\x30\x59fake-public-key"

    def sign(self, digest):
        return hashlib.sha256(b"sig" + digest).digest()


class FakeRekor:
    """Stands in for rekor-tiles: validates the request shape like the real server, returns a TLE-like reply."""
    def __init__(self):
        self.entries, self.calls, self.mode, self.last_timeout = [], 0, "ok", None

    def post(self, url, body, headers, timeout):
        self.calls += 1
        self.last_timeout = timeout
        if self.mode == "down":
            raise IOError("connection refused")
        if self.mode == "500":
            return 500, b"oops"
        if self.mode == "garbage":
            return 201, b"not json"
        assert url.endswith("/api/v2/log/entries"), url
        assert headers["Content-Type"] == "application/json"
        req = json.loads(body)["hashedRekordRequestV002"]
        digest = base64.b64decode(req["digest"])
        assert len(digest) == 32
        v = req["signature"]["verifier"]
        assert v["keyDetails"] and v["publicKey"]["rawBytes"] and req["signature"]["content"]
        kind = "hashedrekord" if self.mode != "unknown_kind" else "dsse"
        digest_in_body = req["digest"] if self.mode != "wrong_digest" else base64.b64encode(b"\0" * 32).decode()
        canon_body = {"apiVersion": "0.0.2", "kind": kind, "spec": {"hashedRekordV002": {
            "data": {"algorithm": "SHA2_256", "digest": digest_in_body},
            "signature": {"content": req["signature"]["content"], "verifier": v}}}}
        entry = {"logIndex": str(len(self.entries)),
                 "canonicalizedBody": base64.b64encode(json.dumps(canon_body).encode()).decode()}
        self.entries.append(entry)
        return 201, json.dumps(entry).encode()


def make(mode="ok", verify=True):
    fake = FakeRekor()
    fake.mode = mode
    seen = []
    vf = (lambda entry, leaf: (seen.append((entry, leaf)) or True)) if verify else None
    return RekorV2Log("https://rekor.example", FakeSigner(), fake.post, vf), fake, seen


class T(unittest.TestCase):
    def test_request_shape(self):
        r = build_request(b"\x01" * 32, b"sig", b"pub", "PKIX_ECDSA_P256_SHA_256")["hashedRekordRequestV002"]
        self.assertEqual(base64.b64decode(r["digest"]), b"\x01" * 32)
        self.assertEqual(r["signature"]["verifier"]["keyDetails"], "PKIX_ECDSA_P256_SHA_256")
        self.assertIn("publicKey", r["signature"]["verifier"])

    def test_request_validation(self):
        with self.assertRaises(RekorError):
            build_request(b"short", b"s", b"p", "PKIX_ECDSA_P256_SHA_256")
        with self.assertRaises(RekorError):
            build_request(b"\0" * 32, b"s", b"p", "MD5_WITH_FEELINGS")

    def test_append_and_verify(self):
        log, fake, seen = make()
        e = log.append("committed", {"x": 1})
        self.assertEqual(e["logIndex"], "0")
        self.assertTrue(log.verify())
        self.assertEqual(len(seen[0][1]), 32)

    def test_verify_false_without_verify_fn_or_entry(self):
        log, _, _ = make(verify=False)
        self.assertFalse(log.verify())                          # no entry yet
        log.append("k", {})
        self.assertFalse(log.verify())                          # entry, but no inclusion check supplied

    def test_verify_fn_exception_is_false(self):
        log, _, _ = make()
        log.append("k", {})
        log.verify_fn = lambda e, l: 1 / 0
        self.assertFalse(log.verify())

    def test_timeout_floor(self):
        log, fake, _ = make()
        log.timeout = 5
        self.assertGreaterEqual(RekorV2Log("https://r", FakeSigner(), fake.post, None, timeout=1).timeout, MIN_TIMEOUT_S)
        log.append("k", {})

    def test_failures_are_typed(self):
        for mode, code in [("down", "LOG_UNAVAILABLE"), ("500", "LOG_REJECTED"), ("garbage", "BAD_REPLY"),
                           ("unknown_kind", "UNKNOWN_ENTRY_TYPE"), ("wrong_digest", "DIGEST_MISMATCH")]:
            with self.subTest(mode=mode):
                log, _, _ = make(mode)
                with self.assertRaises(RekorError) as cm:
                    log.append("k", {})
                self.assertEqual(cm.exception.code, code)

    def test_parse_entry_rejects_unknown(self):
        body = base64.b64encode(json.dumps({"apiVersion": "9.9", "kind": "hashedrekord"}).encode()).decode()
        with self.assertRaises(RekorError):
            parse_entry({"canonicalizedBody": body})
        with self.assertRaises(RekorError):
            parse_entry({})

    def test_url_validation(self):
        with self.assertRaises(ValueError):
            RekorV2Log("ftp://x", FakeSigner(), lambda *a: (200, b""))
        with self.assertRaises(TypeError):
            RekorV2Log("https://x", FakeSigner(), None)

    # ---- wired into the real pipeline ----
    def _pipeline(self, mode, log, gov=None):
        d = tempfile.mkdtemp()
        j = lambda n: os.path.join(d, n)
        wits = [LocalWitness("a", HashChainLog(j("1.jsonl"))), LocalWitness("b", HashChainLog(j("2.jsonl")))]
        p = Pipeline(j("w.b64"), SparseCompiler(k=4, scale=0.3, seed=2), ObjectiveCritic(loss, max_edits=100),
                     Anchor(wits, log, post_write_mode=mode), governance=gov)
        p.genesis(Weights({"a": [float(i % 7) + 1 for i in range(2000)]}, {"a": (2000,)}))
        return p, j("w.b64")

    def test_pipeline_with_rekor_v2(self):
        log, fake, _ = make()
        p, path = self._pipeline("rollback", log)
        res = p.run(20)
        self.assertTrue(any(r.accepted for r in res))
        self.assertGreaterEqual(len(fake.entries), 2)           # genesis + accepted steps

    def test_log_down_rolls_back_by_default(self):
        log, fake, _ = make()
        p, path = self._pipeline("rollback", log)
        sha = rb(path)
        fake.mode = "down"
        self.assertFalse(any(r.accepted for r in p.run(10)))
        self.assertEqual(rb(path), sha)

    def test_log_down_freezes_in_freeze_mode(self):
        log, fake, _ = make()
        gov = Governance(max_fraction=0.05, risk_fraction=0.04,
                         freeze_path=os.path.join(tempfile.mkdtemp(), "f.json"))
        p, path = self._pipeline("freeze", log, gov)
        fake.mode = "down"
        accepted = None
        for _ in range(40):
            r = p.step()
            if r.accepted:
                accepted = r
                break
        self.assertIsNotNone(accepted)                          # write stands
        self.assertTrue(gov.is_frozen())
        self.assertTrue(all(r.reason.startswith("frozen:") for r in p.run(3)))

    def test_wrong_digest_from_log_is_not_trusted(self):
        log, fake, _ = make()
        p, path = self._pipeline("rollback", log)
        sha = rb(path)
        fake.mode = "wrong_digest"
        self.assertFalse(any(r.accepted for r in p.run(10)))
        self.assertEqual(rb(path), sha)


if __name__ == "__main__":
    unittest.main(verbosity=1)
