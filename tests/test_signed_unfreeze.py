import base64, os, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from wflow import Governance, GovernanceError

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False


def pub_bytes(k):
    return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def sign(gov, key, key_id, approver, nonce, freeze_id=None):
    fid = freeze_id or gov.freeze_id()
    msg = Governance.unfreeze_message(fid, approver, key_id, nonce)
    return {"key_id": key_id, "nonce": nonce, "sig": base64.b64encode(key.sign(msg)).decode()}


def frozen_gov(trusted):
    gov = Governance(max_fraction=0.05, risk_fraction=0.04,
                     freeze_path=os.path.join(tempfile.mkdtemp(), "f.json"), trusted_keys=trusted)
    gov.freeze("POST_WRITE_ANCHOR_FAILED", "log down")
    return gov


@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class T(unittest.TestCase):
    def setUp(self):
        self.k = Ed25519PrivateKey.generate()
        self.other = Ed25519PrivateKey.generate()
        self.trusted = {"alice-key": pub_bytes(self.k)}

    def test_valid_signature_unfreezes(self):
        g = frozen_gov(self.trusted)
        g.unfreeze("alice", sign(g, self.k, "alice-key", "alice", "n1"))
        self.assertFalse(g.is_frozen())
        self.assertIn("(signed)", g.alarms[-1]["detail"])

    def test_name_alone_is_refused_when_keys_configured(self):
        g = frozen_gov(self.trusted)
        for bad in (None, {}, {"key_id": "alice-key"}):
            with self.assertRaises(GovernanceError):
                g.unfreeze("alice", bad)
        self.assertTrue(g.is_frozen())

    def test_untrusted_key_refused(self):
        g = frozen_gov(self.trusted)
        with self.assertRaises(GovernanceError):
            g.unfreeze("mallory", sign(g, self.other, "mallory-key", "mallory", "n1"))
        self.assertTrue(g.is_frozen())

    def test_wrong_signer_for_known_key_id_refused(self):
        g = frozen_gov(self.trusted)
        with self.assertRaises(GovernanceError):
            g.unfreeze("alice", sign(g, self.other, "alice-key", "alice", "n1"))   # right id, wrong private key
        self.assertTrue(g.is_frozen())

    def test_tampered_approver_refused(self):
        g = frozen_gov(self.trusted)
        sig = sign(g, self.k, "alice-key", "alice", "n1")
        with self.assertRaises(GovernanceError):
            g.unfreeze("bob", sig)                                                 # signed for alice, presented as bob
        self.assertTrue(g.is_frozen())

    def test_replayed_nonce_refused(self):
        g = frozen_gov(self.trusted)
        sig = sign(g, self.k, "alice-key", "alice", "n1")
        g.unfreeze("alice", sig)
        g.freeze("POST_WRITE_ANCHOR_FAILED", "log down")                           # same marker contents again
        with self.assertRaises(GovernanceError):
            g.unfreeze("alice", sig)
        self.assertTrue(g.is_frozen())

    def test_signature_for_a_different_freeze_refused(self):
        g = frozen_gov(self.trusted)
        stale = sign(g, self.k, "alice-key", "alice", "n1")
        g.unfreeze("alice", stale)
        g.freeze("EQUIVOCATION_SUSPECTED", "different freeze")                     # a new, different freeze
        with self.assertRaises(GovernanceError):
            g.unfreeze("alice", sign(g, self.k, "alice-key", "alice", "n1", freeze_id="0" * 64))
        self.assertTrue(g.is_frozen())

    def test_malformed_signature_refused(self):
        g = frozen_gov(self.trusted)
        for sig in ("!!!notbase64", base64.b64encode(b"short").decode()):
            with self.assertRaises(GovernanceError):
                g.unfreeze("alice", {"key_id": "alice-key", "nonce": "n9", "sig": sig})
        self.assertTrue(g.is_frozen())

    def test_empty_nonce_and_empty_approver_refused(self):
        g = frozen_gov(self.trusted)
        with self.assertRaises(GovernanceError):
            g.unfreeze("alice", sign(g, self.k, "alice-key", "alice", ""))
        with self.assertRaises(GovernanceError):
            g.unfreeze("", sign(g, self.k, "alice-key", "", "n2"))

    def test_bad_trusted_key_length_refused(self):
        g = frozen_gov({"alice-key": b"short"})
        with self.assertRaises(GovernanceError):
            g.unfreeze("alice", sign(g, self.k, "alice-key", "alice", "n1"))

    def test_nonce_survives_restart(self):
        g = frozen_gov(self.trusted)
        sig = sign(g, self.k, "alice-key", "alice", "n1")
        g.unfreeze("alice", sig)
        g.freeze("POST_WRITE_ANCHOR_FAILED", "log down")
        g2 = Governance(max_fraction=0.05, risk_fraction=0.04, freeze_path=g.freeze_path, trusted_keys=self.trusted)
        with self.assertRaises(GovernanceError):
            g2.unfreeze("alice", sig)                                              # nonce store is on disk

    def test_default_unsigned_behavior_unchanged(self):
        g = Governance(max_fraction=0.05, risk_fraction=0.04,
                       freeze_path=os.path.join(tempfile.mkdtemp(), "f.json"))
        g.freeze("X", "y")
        with self.assertRaises(GovernanceError):
            g.unfreeze("")
        g.unfreeze("alice")
        self.assertFalse(g.is_frozen())


if __name__ == "__main__":
    unittest.main(verbosity=1)
