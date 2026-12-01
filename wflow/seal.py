"""RSA-OAEP sealing for Base64Codec (hybrid: RSA-OAEP wraps a one-time AES-256-GCM key).

RSA-OAEP alone can only encrypt a few hundred bytes, so a weights file cannot go through it
directly. Each seal() call makes a fresh random AES-256-GCM key and nonce, encrypts the data
with them, and wraps the key with RSA-OAEP (SHA-256, MGF1-SHA-256) under the recipient's
public key. Only the private-key holder can unseal.

Blob layout (all integers big-endian):
    magic "WFS1" | u16 wrapped_key_len | wrapped_key | 12-byte nonce | AES-GCM ciphertext+tag

The header (magic, wrapped-key length, wrapped key) is bound into the GCM tag as associated
data, so changing any of it makes unseal fail. This gives confidentiality and tamper detection
for the file bytes. It does NOT authenticate who sealed it: anyone with the public key can seal.
Authenticity comes from wflow's anchoring (witness timestamps and the transparency log).

Needs the `cryptography` package, imported only when you use this module.

    seal, unseal = make_oaep_codec_hooks(public_pem=PUB, private_pem=PRIV)
    codec = Base64Codec(seal=seal, unseal=unseal)

Writers that never read back can pass only public_pem; readers need private_pem.
Key storage, rotation and passphrases are yours to handle; nothing here touches disk.
"""
from __future__ import annotations

import os
import struct

MAGIC = b"WFS1"
NONCE_LEN = 12
MIN_RSA_BITS = 2048


class SealError(ValueError):
    pass


def _crypto():
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.exceptions import InvalidTag
    except ImportError as e:
        raise ImportError("OAEP sealing needs the 'cryptography' package: %s" % e)
    return hashes, serialization, padding, rsa, AESGCM, InvalidTag


def _oaep(padding, hashes):
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def generate_keypair(bits: int = 3072):
    """Convenience for tests and setup. Returns (public_pem, private_pem_unencrypted)."""
    hashes, serialization, padding, rsa, _, _ = _crypto()
    if bits < MIN_RSA_BITS:
        raise ValueError("RSA key must be at least %d bits" % MIN_RSA_BITS)
    k = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    priv = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption())
    pub = k.public_key().public_bytes(serialization.Encoding.PEM,
                                      serialization.PublicFormat.SubjectPublicKeyInfo)
    return pub, priv


def make_oaep_codec_hooks(public_pem: bytes | None = None, private_pem: bytes | None = None,
                          private_password: bytes | None = None):
    """Return (seal, unseal) for Base64Codec. Either may be unusable if its key is not given."""
    hashes, serialization, padding, rsa, AESGCM, InvalidTag = _crypto()
    pub = priv = None
    if private_pem is not None:
        priv = serialization.load_pem_private_key(private_pem, password=private_password)
        if not isinstance(priv, rsa.RSAPrivateKey):
            raise SealError("private key is not RSA")
        pub = priv.public_key()
    if public_pem is not None:
        pub = serialization.load_pem_public_key(public_pem)
        if not isinstance(pub, rsa.RSAPublicKey):
            raise SealError("public key is not RSA")
    if pub is not None and pub.key_size < MIN_RSA_BITS:
        raise SealError("RSA key too small (%d bits, need >= %d)" % (pub.key_size, MIN_RSA_BITS))

    def seal(raw: bytes) -> bytes:
        if pub is None:
            raise SealError("no public key configured for sealing")
        key = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(NONCE_LEN)
        wrapped = pub.encrypt(key, _oaep(padding, hashes))
        header = MAGIC + struct.pack(">H", len(wrapped)) + wrapped
        return header + nonce + AESGCM(key).encrypt(nonce, bytes(raw), header)

    def unseal(blob: bytes) -> bytes:
        if priv is None:
            raise SealError("no private key configured for unsealing")
        if len(blob) < len(MAGIC) + 2 or blob[:4] != MAGIC:
            raise SealError("not a sealed blob (bad magic)")
        (wlen,) = struct.unpack(">H", blob[4:6])
        end = 6 + wlen
        if wlen == 0 or len(blob) < end + NONCE_LEN + 16:
            raise SealError("sealed blob truncated")
        header, nonce, body = blob[:end], blob[end:end + NONCE_LEN], blob[end + NONCE_LEN:]
        try:
            key = priv.decrypt(blob[6:end], _oaep(padding, hashes))
            return AESGCM(key).decrypt(nonce, body, header)
        except (InvalidTag, ValueError):
            raise SealError("unseal failed: wrong key or the data was altered")

    return seal, unseal
