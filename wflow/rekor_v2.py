"""Rekor v2 (rekor-tiles) hashedrekord submit client for wflow's transparency-log slot.

Written from the public Rekor v2 client notes (sigstore/rekor-tiles CLIENTS.md):
  * one write API: POST {base}/api/v2/log/entries
  * body: {"hashedRekordRequestV002": {"digest": b64, "signature": {"content": b64,
          "verifier": {"publicKey": {"rawBytes": b64 DER}, "keyDetails": "..."}}}}
  * the reply is a TransparencyLogEntry (JSON); clients must check kind/apiVersion and
    fail gracefully on ones they do not know
  * creating an entry can block until a checkpoint includes it, so the timeout is >= 20 s

Everything environment-specific is injected, nothing is hard-coded:
  signer      -> object with .sign(digest: bytes) -> bytes, .public_key_der -> bytes, .key_details -> str
  http_post   -> fn(url, body: bytes, headers: dict, timeout: float) -> (status:int, body:bytes)
  verify_fn   -> fn(entry: dict, leaf_digest: bytes) -> bool   (e.g. London Fog verify_inclusion
                 against a witnessed checkpoint). If omitted, verify() reports False: this client
                 will not claim inclusion it has not checked.

The Rekor shard URL should come from the signing config / TUF, not a constant (per London Fog's notes).
"""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Callable

from .core import canon

MIN_TIMEOUT_S = 20.0
KNOWN_KIND, KNOWN_API = "hashedrekord", "0.0.2"
ALLOWED_KEY_DETAILS = {
    "PKIX_RSA_PKCS1V15_2048_SHA256", "PKIX_RSA_PKCS1V15_3072_SHA256", "PKIX_RSA_PKCS1V15_4096_SHA256",
    "PKIX_ECDSA_P256_SHA_256", "PKIX_ECDSA_P384_SHA_384", "PKIX_ECDSA_P521_SHA_512", "PKIX_ED25519_PH",
}


class RekorError(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        self.code = code
        super().__init__("%s: %s" % (code, detail) if detail else code)


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def build_request(digest: bytes, signature: bytes, public_key_der: bytes, key_details: str) -> dict:
    if len(digest) != 32:
        raise RekorError("BAD_DIGEST", "expected a 32-byte SHA-256 digest")
    if key_details not in ALLOWED_KEY_DETAILS:
        raise RekorError("BAD_KEY_DETAILS", key_details)
    return {"hashedRekordRequestV002": {
        "digest": _b64(digest),
        "signature": {"content": _b64(signature),
                      "verifier": {"publicKey": {"rawBytes": _b64(public_key_der)}, "keyDetails": key_details}}}}


def parse_entry(entry: dict) -> dict:
    """Check the reply is a kind/apiVersion we understand and return its canonicalized body."""
    body = entry.get("canonicalizedBody") or entry.get("canonicalized_body")
    if body is None:
        raise RekorError("NO_BODY", "reply has no canonicalized body")
    try:
        doc = json.loads(base64.b64decode(body)) if isinstance(body, str) else body
    except Exception as e:
        raise RekorError("BAD_BODY", repr(e))
    kind, api = doc.get("kind"), doc.get("apiVersion") or doc.get("api_version")
    if (kind, api) != (KNOWN_KIND, KNOWN_API):
        raise RekorError("UNKNOWN_ENTRY_TYPE", "%s %s" % (kind, api))
    return doc


class RekorV2Log:
    """wflow transparency-log adapter: append(kind, payload) -> entry, verify() -> bool."""

    def __init__(self, base_url: str, signer, http_post: Callable, verify_fn: Callable | None = None,
                 timeout: float = MIN_TIMEOUT_S):
        if not base_url.startswith(("https://", "http://")):
            raise ValueError("base_url must be an http(s) URL")
        if not callable(http_post):
            raise TypeError("http_post must be callable")
        self.base_url = base_url.rstrip("/")
        self.signer, self.http_post, self.verify_fn = signer, http_post, verify_fn
        self.timeout = max(float(timeout), MIN_TIMEOUT_S)        # the server may block until a checkpoint
        self.last_entry = None
        self.last_leaf_digest = None

    def append(self, kind: str, payload: dict) -> dict:
        artifact = canon({"kind": kind, "payload": payload})
        digest = hashlib.sha256(artifact).digest()
        sig = self.signer.sign(digest)
        req = build_request(digest, sig, self.signer.public_key_der, self.signer.key_details)
        try:
            status, body = self.http_post(self.base_url + "/api/v2/log/entries", canon(req),
                                          {"Content-Type": "application/json"}, self.timeout)
        except RekorError:
            raise
        except Exception as e:
            raise RekorError("LOG_UNAVAILABLE", "%s: %s" % (type(e).__name__, e))
        if status not in (200, 201):
            raise RekorError("LOG_REJECTED", "HTTP %s" % status)
        try:
            entry = json.loads(body)
        except ValueError as e:
            raise RekorError("BAD_REPLY", repr(e))
        if not isinstance(entry, dict):
            raise RekorError("BAD_REPLY", "reply is not an object")
        doc = parse_entry(entry)                                  # graceful failure on unknown kind/version
        spec = (doc.get("spec") or {}).get("hashedRekordV002") or {}
        if (spec.get("data") or {}).get("digest") != _b64(digest):
            raise RekorError("DIGEST_MISMATCH", "log recorded a different digest than we sent")
        self.last_entry, self.last_leaf_digest = entry, digest
        return entry

    def verify(self) -> bool:
        if self.verify_fn is None or self.last_entry is None:
            return False                                          # never claim inclusion unchecked
        try:
            return bool(self.verify_fn(self.last_entry, self.last_leaf_digest))
        except Exception:
            return False


def urllib_post(url: str, body: bytes, headers: dict, timeout: float):
    """Real transport (stdlib). Pass as http_post for live use; tests inject a fake instead."""
    import urllib.error
    import urllib.request
    req = urllib.request.Request(url, data=body, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
