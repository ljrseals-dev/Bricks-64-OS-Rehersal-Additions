import base64, os, struct, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from wflow import (Weights, Base64Codec, CodecError, Pipeline, SparseCompiler, ObjectiveCritic,
                   Anchor, HashChainLog, LocalWitness, load_weights, save_weights)
from wflow.seal import make_oaep_codec_hooks, generate_keypair, SealError

try:
    import cryptography  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False


def rb(p):
    with open(p, "rb") as f:
        return f.read()


def loss(w):
    return sum(v * v for t in w.tensors.values() for v in t)


class Log:
    def __init__(self):
        self.n = 0

    def append(self, kind, payload):
        self.n += 1
        return {"i": self.n}

    def verify(self):
        return True


@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pub, cls.priv = generate_keypair(2048)
        cls.pub2, cls.priv2 = generate_keypair(2048)
        seal, unseal = make_oaep_codec_hooks(cls.pub, cls.priv)
        cls.seal, cls.unseal = staticmethod(seal), staticmethod(unseal)

    def test_roundtrip_various_sizes(self):
        for n in (0, 1, 15, 16, 255, 256, 5000, 200000):
            raw = os.urandom(n)
            self.assertEqual(self.unseal(self.seal(raw)), raw)

    def test_each_seal_is_different(self):
        a, b = self.seal(b"same"), self.seal(b"same")
        self.assertNotEqual(a, b)                                  # fresh key and nonce every time
        self.assertEqual(self.unseal(a), self.unseal(b))

    def test_plaintext_not_visible(self):
        marker = b"SECRET-WEIGHTS-MARKER" * 5
        self.assertNotIn(b"SECRET-WEIGHTS-MARKER", self.seal(marker))

    def test_wrong_private_key_fails(self):
        _, unseal2 = make_oaep_codec_hooks(self.pub2, self.priv2)
        with self.assertRaises(SealError):
            unseal2(self.seal(b"data"))

    def test_tampering_with_every_region_fails(self):
        blob = bytearray(self.seal(b"hello" * 100))
        wlen = struct.unpack(">H", bytes(blob[4:6]))[0]
        positions = {"magic": 0, "wrapped_len": 5, "wrapped_key": 10, "nonce": 6 + wlen + 2,
                     "ciphertext": 6 + wlen + 12 + 5, "tag": len(blob) - 1}
        for name, pos in positions.items():
            with self.subTest(region=name):
                bad = bytearray(blob)
                bad[pos] ^= 0x01
                with self.assertRaises(SealError):
                    self.unseal(bytes(bad))

    def test_truncation_and_garbage_fail(self):
        blob = self.seal(b"hello")
        for bad in (b"", b"WFS1", blob[:10], blob[:-1], b"X" * 400, b"WFS1\x00\x00" + b"\0" * 40):
            with self.assertRaises(SealError):
                self.unseal(bad)

    def test_public_only_can_seal_not_unseal(self):
        seal, unseal = make_oaep_codec_hooks(public_pem=self.pub)
        blob = seal(b"x")
        with self.assertRaises(SealError):
            unseal(blob)
        _, unseal_full = make_oaep_codec_hooks(self.pub, self.priv)
        self.assertEqual(unseal_full(blob), b"x")

    def test_private_only_cannot_seal_without_public(self):
        seal, _ = make_oaep_codec_hooks(public_pem=None, private_pem=self.priv)
        self.assertEqual(self.unseal(seal(b"y")), b"y")            # public half is derived from the private key
        s2, _ = make_oaep_codec_hooks()
        with self.assertRaises(SealError):
            s2(b"z")

    def test_small_key_refused(self):
        pub, priv = generate_keypair(2048)
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization
        small = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        pem = small.public_key().public_bytes(serialization.Encoding.PEM,
                                              serialization.PublicFormat.SubjectPublicKeyInfo)
        with self.assertRaises(SealError):
            make_oaep_codec_hooks(public_pem=pem)
        with self.assertRaises(ValueError):
            generate_keypair(1024)

    def test_non_rsa_key_refused(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        pem = Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        with self.assertRaises(SealError):
            make_oaep_codec_hooks(public_pem=pem)

    # ---- through Base64Codec and the pipeline ----
    def test_codec_roundtrip_and_plain_codec_cannot_read(self):
        import json
        codec = Base64Codec(seal=self.seal, unseal=self.unseal)
        raw = os.urandom(3000)
        text = codec.encode(raw)
        self.assertEqual(codec.decode(text), raw)
        seen = Base64Codec().decode(text)                          # a plain codec decodes Base64 only
        self.assertTrue(seen.startswith(b"WFS1"))
        with self.assertRaises(ValueError):
            json.loads(seen)                                       # and what it gets is not a weights document

    def test_pipeline_end_to_end_sealed(self):
        codec = Base64Codec(seal=self.seal, unseal=self.unseal)
        d = tempfile.mkdtemp()
        j = lambda x: os.path.join(d, x)
        wits = [LocalWitness("a", HashChainLog(j("1.jsonl"))), LocalWitness("b", HashChainLog(j("2.jsonl")))]
        p = Pipeline(j("w.b64"), SparseCompiler(k=4, scale=0.3, seed=2), ObjectiveCritic(loss, max_edits=100),
                     Anchor(wits, Log()), codec=codec)
        p.genesis(Weights({"a": [float(i % 7) + 1 for i in range(300)]}, {"a": (300,)}))
        res = p.run(30)
        self.assertTrue(any(r.accepted for r in res))
        self.assertEqual(load_weights(j("w.b64"), codec).digest(), p.base.digest())
        # a fresh pipeline resumes from the sealed file
        p2 = Pipeline(j("w.b64"), SparseCompiler(seed=3), ObjectiveCritic(loss), Anchor(wits, Log()), codec=codec)
        self.assertEqual(p2.base.digest(), p.base.digest())
        # the file on disk shows no weights document and no plaintext markers
        text = rb(j("w.b64"))
        inner = base64.b64decode(b"".join(text.split()))
        self.assertTrue(inner.startswith(b"WFS1"))
        self.assertNotIn(b"wflow/1", inner)
        # the wrong key cannot read it
        _, unseal2 = make_oaep_codec_hooks(self.pub2, self.priv2)
        with self.assertRaises(SealError):
            load_weights(j("w.b64"), Base64Codec(seal=self.seal, unseal=unseal2))

    def test_sealed_file_tampering_blocks_resume(self):
        codec = Base64Codec(seal=self.seal, unseal=self.unseal)
        d = tempfile.mkdtemp()
        path = os.path.join(d, "w.b64")
        save_weights(path, Weights({"a": [1.0, 2.0]}, {"a": (2,)}), codec)
        blob = bytearray(base64.b64decode(b"".join(rb(path).split())))
        blob[-3] ^= 0x01
        with open(path, "wb") as f:
            f.write(base64.b64encode(bytes(blob)))
        with self.assertRaises(SealError):
            load_weights(path, codec)


if __name__ == "__main__":
    unittest.main(verbosity=1)
