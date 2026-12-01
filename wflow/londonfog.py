"""Bridge between wflow and London Fog (ljrseals-dev/reimagined-spoon).

Requires London Fog's `anchoring` package on the import path and an OpenSSL binary
(London Fog pins 3.0.13; override with LONDON_FOG_OPENSSL). Nothing here runs unless you
call it, so wflow itself keeps no dependency on London Fog.

What is real:
  * LondonFogTsaWitness.timestamp(digest) does an actual RFC 3161 request through
    anchoring.tsa.adapter.anchor_imprint, which verifies the token (ten checks) and
    raises TsaError on any failure. wflow's Anchor treats any exception as a failed witness,
    so the write is refused (fail closed).

What is NOT a drop-in:
  * London Fog treats the transparency log as post-write, detection-only (fail-alarming),
    and its package has tile reading plus inclusion/consistency checks but no submit client.
    LondonFogTlog therefore takes an injected `submit_fn` for the hashedrekord submission and
    uses London Fog's own verify_inclusion / TileStore for verification. Without those
    it refuses to construct, rather than pretending to verify.
"""
from __future__ import annotations

import hashlib
import os
from typing import Callable

from .core import canon, sha256


def _import_anchoring():
    try:
        from anchoring.tsa.adapter import anchor_imprint, TsaError          # type: ignore
        from anchoring.tsa.policy import Covers, TsaEntry                    # type: ignore
    except ImportError as e:
        raise ImportError("London Fog 'anchoring' package not importable: %s" % e)
    return anchor_imprint, TsaError, Covers, TsaEntry


class LondonFogTsaWitness:
    """One RFC 3161 TSA as a wflow witness.

    entry: an anchoring.tsa.policy.TsaEntry (url, root_pem_path, fingerprint, policy OID, ...).
    mode:  "CTT" or "TTC" (London Fog requires it explicitly; no default).
    covers_what: label for what the imprint covers, e.g. "payload" or "run_anchor".
    """
    def __init__(self, name: str, entry, mode: str, covers_what: str = "payload", timeout: float = 15.0):
        if mode not in ("CTT", "TTC"):
            raise ValueError("mode must be CTT or TTC")
        self.name, self.entry, self.mode = name, entry, mode
        self.covers_what, self.timeout = covers_what, timeout
        self._anchor_imprint, self._TsaError, self._Covers, _ = _import_anchoring()

    def timestamp(self, digest: str) -> dict:
        data = digest.encode("ascii")           # the wflow record digest is what gets timestamped
        covers = self._Covers(what=self.covers_what, sha256=hashlib.sha256(data).hexdigest())
        anchor = self._anchor_imprint(data, mode=self.mode, covers=covers,
                                      entry=self.entry, timeout=self.timeout)
        body = {"witness": self.name, "digest": digest, "tsa_id": anchor.tsa_id,
                "gen_time": anchor.gen_time.isoformat(), "accuracy_s": anchor.accuracy_s,
                "serial": anchor.serial, "token_sha256": hashlib.sha256(anchor.token_bytes).hexdigest()}
        return dict(body, hash=sha256(canon(body)))


class LondonFogTlog:
    """Transparency-log adapter with injected submission and verification.

    submit_fn(kind, payload) -> dict   : submits a hashedrekord v2 entry; returns the log entry.
    verify_fn() -> bool                : e.g. verify_inclusion against the latest witnessed
                                         checkpoint, built from anchoring.tlog (TileStore etc.).
    Both are required: this class will not report a log as verified on its own say-so.
    """
    def __init__(self, submit_fn: Callable[[str, dict], dict], verify_fn: Callable[[], bool]):
        if not (callable(submit_fn) and callable(verify_fn)):
            raise TypeError("submit_fn and verify_fn are required")
        self._submit, self._verify = submit_fn, verify_fn

    def append(self, kind: str, payload: dict) -> dict:
        entry = self._submit(kind, payload)
        if not isinstance(entry, dict):
            raise ValueError("log returned a non-dict entry")
        return entry

    def verify(self) -> bool:
        return bool(self._verify())


def online_enabled() -> bool:
    """Online tests are opt-in: they send real digests to external services."""
    return os.environ.get("WFLOW_ONLINE") == "1"
