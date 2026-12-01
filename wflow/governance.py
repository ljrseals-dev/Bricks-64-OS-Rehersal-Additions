"""Governance for wflow: sparsity budget, four-eyes gate, durable freeze.

Modelled on the ARTIFACT / London Fog design (supreme-goggles governance.py and
reimagined-spoon docs/ANCHORING_DESIGN.md), written for wflow's own types.

* Budget: an edit touching more than max_fraction of all weights is rejected outright.
* Four-eyes: an edit above risk_fraction needs a named approver, else it is rejected.
* Freeze: a post-write log failure in "freeze" mode keeps the write, records an alarm,
  and blocks every later write until unfreeze() is called with an approver. The marker
  is a file next to the weights, so it survives a restart.
"""
from __future__ import annotations

import json
import os

from .core import canon, sha256


class GovernanceError(RuntimeError):
    pass


class Governance:
    def __init__(self, max_fraction: float = 1e-3, risk_fraction: float = 5e-4,
                 approver=None, freeze_path: str | None = None, trusted_keys: dict | None = None):
        if not 0 < risk_fraction <= max_fraction <= 1:
            raise ValueError("need 0 < risk_fraction <= max_fraction <= 1")
        self.max_fraction, self.risk_fraction = max_fraction, risk_fraction
        self.approver = approver           # None, a name (str), or fn(record)->str|None
        self.freeze_path = freeze_path
        # key_id -> raw 32-byte Ed25519 public key. When set, unfreeze() requires a signature.
        # Supply these yourself; never read them from the freeze file or the weights directory.
        self.trusted_keys = dict(trusted_keys) if trusted_keys else None
        self.alarms: list[dict] = []

    # ---- budget and four-eyes ----
    @staticmethod
    def fraction(base, delta) -> float:
        total = sum(len(t) for t in base.tensors.values())
        return delta.count() / total if total else 1.0

    def check(self, base, delta) -> dict | None:
        """Raise GovernanceError to reject; return approval info (or None) to allow."""
        frac = self.fraction(base, delta)
        if frac > self.max_fraction:
            raise GovernanceError("budget: edit touches %.5f%% of weights (max %.5f%%)"
                                  % (frac * 100, self.max_fraction * 100))
        if frac > self.risk_fraction:
            who = self.approver({"fraction": frac, "delta": delta.digest()}) if callable(self.approver) else self.approver
            if not who:
                raise GovernanceError("four-eyes: edit of %.5f%% exceeds %.5f%%, approval required"
                                      % (frac * 100, self.risk_fraction * 100))
            return {"approved_by": str(who), "fraction": frac}
        return None

    # ---- freeze ----
    def is_frozen(self) -> bool:
        return bool(self.freeze_path and os.path.exists(self.freeze_path))

    def freeze(self, code: str, detail: str) -> dict:
        alarm = {"code": code, "detail": detail}
        self.alarms.append(alarm)
        if self.freeze_path:
            tmp = self.freeze_path + ".tmp"
            with open(tmp, "wb") as f:
                f.write(canon(alarm))
            os.replace(tmp, self.freeze_path)
        return alarm

    def freeze_info(self):
        if not self.is_frozen():
            return None
        with open(self.freeze_path, "rb") as f:
            return json.loads(f.read())

    def freeze_id(self):
        """Digest of the current freeze marker. A signed unfreeze is bound to exactly this freeze."""
        if not self.is_frozen():
            return None
        with open(self.freeze_path, "rb") as f:
            return sha256(f.read())

    @property
    def _nonce_path(self):
        return self.freeze_path + ".used" if self.freeze_path else None

    def _used_nonces(self) -> set:
        if not self._nonce_path or not os.path.exists(self._nonce_path):
            return set()
        with open(self._nonce_path, "r") as f:
            return set(l.strip() for l in f if l.strip())

    @staticmethod
    def unfreeze_message(freeze_id: str, approver: str, key_id: str, nonce: str) -> bytes:
        """The exact bytes an approver signs: SHA-256 over canonical JSON, as raw 32 bytes."""
        rec = {"action": "unfreeze", "freeze_id": freeze_id, "approver": approver,
               "key_id": key_id, "nonce": nonce}
        return bytes.fromhex(sha256(canon(rec)))

    def unfreeze(self, approver: str, signature: dict | None = None) -> None:
        """Clear the freeze.

        Without trusted_keys: a non-empty approver name is enough (unsigned; see README).
        With trusted_keys: `signature` must be {"key_id", "nonce", "sig": base64 Ed25519 signature
        over unfreeze_message(...)} from a trusted key, bound to this freeze, with an unused nonce.
        """
        if not approver:
            raise GovernanceError("unfreeze requires a named approver")
        if self.trusted_keys is not None:
            self._check_signature(approver, signature)
        if self.freeze_path and os.path.exists(self.freeze_path):
            os.remove(self.freeze_path)
        self.alarms.append({"code": "UNFROZEN", "detail": "by %s%s" % (approver, " (signed)" if self.trusted_keys is not None else "")})

    def _check_signature(self, approver, signature):
        import base64
        if not isinstance(signature, dict) or not {"key_id", "nonce", "sig"} <= set(signature):
            raise GovernanceError("unfreeze requires a signature {key_id, nonce, sig}")
        fid = self.freeze_id()
        if fid is None:
            raise GovernanceError("not frozen")
        key_id, nonce = signature["key_id"], str(signature["nonce"])
        pub = self.trusted_keys.get(key_id)
        if pub is None or len(pub) != 32:
            raise GovernanceError("unfreeze key %r is not trusted" % (key_id,))
        if not nonce or nonce in self._used_nonces():
            raise GovernanceError("unfreeze nonce missing or already used")
        try:
            raw = base64.b64decode(signature["sig"], validate=True)
            if len(raw) != 64:
                raise ValueError("signature length")
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            try:
                Ed25519PublicKey.from_public_bytes(bytes(pub)).verify(
                    raw, self.unfreeze_message(fid, approver, key_id, nonce))
            except InvalidSignature:
                raise GovernanceError("unfreeze signature invalid")
        except GovernanceError:
            raise
        except ImportError:
            raise GovernanceError("signed unfreeze needs the 'cryptography' package")
        except Exception as e:
            raise GovernanceError("unfreeze signature malformed: %s" % e)
        with open(self._nonce_path, "a") as f:                  # burn the nonce before clearing the freeze
            f.write(nonce + "\n")
