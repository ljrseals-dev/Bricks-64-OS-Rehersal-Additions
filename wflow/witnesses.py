"""Network-facing witnesses with an injectable transport.

No endpoints, keys or wire formats are hard-coded. You pass a callable that does
the real I/O (e.g. London Fog's client); tests pass a fake. Both classes fail closed:
any transport error or malformed reply raises, so Anchor aborts the write.
"""
from __future__ import annotations
from typing import Callable
from .core import canon, sha256


class TsaWitness:
    """RFC-3161-style timestamp witness.

    request_fn(digest_hex: str) -> dict with at least {"token": str}  (opaque TSA response)
    verify_fn(digest_hex, token) -> bool   (optional; checks the token binds the digest)
    """
    def __init__(self, name: str, request_fn: Callable[[str], dict],
                 verify_fn: Callable[[str, str], bool] | None = None):
        if not callable(request_fn):
            raise TypeError("request_fn must be callable")
        self.name, self.request_fn, self.verify_fn = name, request_fn, verify_fn

    def timestamp(self, digest: str) -> dict:
        reply = self.request_fn(digest)
        if not isinstance(reply, dict) or not reply.get("token"):
            raise ValueError("TSA reply missing token")
        token = str(reply["token"])
        if self.verify_fn is not None and not self.verify_fn(digest, token):
            raise ValueError("TSA token does not bind digest")
        body = {"witness": self.name, "digest": digest, "token": token}
        return dict(body, hash=sha256(canon(body)))


class RekorLog:
    """Transparency-log client.

    append_fn(kind, payload) -> dict (the log's entry; must be JSON-serialisable)
    verify_fn() -> bool       (consistency / monitor check)
    """
    def __init__(self, append_fn: Callable[[str, dict], dict], verify_fn: Callable[[], bool]):
        if not (callable(append_fn) and callable(verify_fn)):
            raise TypeError("append_fn and verify_fn must be callable")
        self._append, self._verify = append_fn, verify_fn

    def append(self, kind: str, payload: dict) -> dict:
        entry = self._append(kind, payload)
        if not isinstance(entry, dict):
            raise ValueError("log returned a non-dict entry")
        return entry

    def verify(self) -> bool:
        return bool(self._verify())
