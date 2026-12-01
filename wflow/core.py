"""Bottom of the stack: weights file format, sparse deltas, Base64 codec.
Integer-only canonical JSON (floats travel as IEEE-754 bit patterns / base64 blobs),
so digests are stable and RFC 8785-compatible by construction."""
from __future__ import annotations
import array, base64, binascii, hashlib, json, math, os, struct, sys, tempfile

FORMAT = "wflow/1"
DELTA_FORMAT = "wflow-delta/1"
assert array.array("f").itemsize == 4


class CodecError(ValueError):
    pass


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def f32_bits(x: float) -> int:
    if not math.isfinite(x):
        raise ValueError("non-finite weight")
    return struct.unpack("<I", struct.pack("<f", x))[0]


def bits_f32(b: int) -> float:
    return struct.unpack("<f", struct.pack("<I", b))[0]


def _blob(a: array.array) -> bytes:
    a = array.array("f", a)
    if sys.byteorder == "big":
        a.byteswap()
    return a.tobytes()


def _unblob(raw: bytes) -> array.array:
    a = array.array("f")
    a.frombytes(raw)
    if sys.byteorder == "big":
        a.byteswap()
    return a


class Weights:
    def __init__(self, tensors, shapes, parent=None, step=0):
        self.tensors = {n: array.array("f", t) for n, t in tensors.items()}
        self.shapes = {n: tuple(shapes[n]) for n in self.tensors}
        for n, t in self.tensors.items():
            size = 1
            for d in self.shapes[n]:
                size *= d
            if size != len(t):
                raise ValueError("shape/size mismatch for %s" % n)
            if not all(math.isfinite(v) for v in t):
                raise ValueError("non-finite weight in %s" % n)
        self.parent = parent
        self.step = step

    def clone(self, parent=None, step=None):
        return Weights(self.tensors, self.shapes,
                       self.parent if parent is None else parent,
                       self.step if step is None else step)

    def doc(self) -> dict:
        return {"format": FORMAT, "parent": self.parent, "step": self.step,
                "tensors": {n: {"shape": list(self.shapes[n]),
                                "f32le": base64.b64encode(_blob(t)).decode("ascii")}
                            for n, t in self.tensors.items()}}

    def digest(self) -> str:
        return sha256(canon(self.doc()))

    @classmethod
    def from_doc(cls, doc: dict) -> "Weights":
        if doc.get("format") != FORMAT:
            raise CodecError("unknown weights format")
        tensors, shapes = {}, {}
        for n, t in doc["tensors"].items():
            tensors[n] = _unblob(base64.b64decode(t["f32le"], validate=True))
            shapes[n] = t["shape"]
        return cls(tensors, shapes, doc.get("parent"), doc.get("step", 0))


class SparseDelta:
    """edits: {tensor: {index: float32 bit pattern}}"""
    def __init__(self, edits):
        self.edits = {n: {int(i): int(b) for i, b in e.items()} for n, e in edits.items() if e}

    @classmethod
    def from_values(cls, values):
        return cls({n: {i: f32_bits(v) for i, v in e.items()} for n, e in values.items()})

    def count(self) -> int:
        return sum(len(e) for e in self.edits.values())

    def doc(self) -> dict:
        return {"format": DELTA_FORMAT,
                "edits": {n: [[i, b] for i, b in sorted(e.items())] for n, e in sorted(self.edits.items())}}

    def digest(self) -> str:
        return sha256(canon(self.doc()))

    def apply(self, base: Weights) -> Weights:
        child = base.clone(parent=base.digest(), step=base.step + 1)
        for n, e in self.edits.items():
            if n not in child.tensors:
                raise KeyError("unknown tensor %s" % n)
            t = child.tensors[n]
            for i, b in e.items():
                if not 0 <= i < len(t):
                    raise IndexError("%s[%d] out of range" % (n, i))
                v = bits_f32(b)
                if not math.isfinite(v):
                    raise ValueError("non-finite edit")
                t[i] = v
        return child


class Base64Codec:
    """Bottom layer. seal/unseal hooks take and return bytes (plug rsa_tool or any AEAD here)."""
    def __init__(self, wrap=76, seal=None, unseal=None):
        self.wrap, self.seal, self.unseal = wrap, seal, unseal

    def encode(self, raw: bytes) -> bytes:
        data = self.seal(raw) if self.seal else raw
        text = base64.b64encode(data)
        if self.wrap:
            text = b"\n".join(text[i:i + self.wrap] for i in range(0, len(text), self.wrap))
        return text + b"\n"

    def decode(self, text: bytes) -> bytes:
        flat = b"".join(text.split())
        try:
            data = base64.b64decode(flat, validate=True)
        except (binascii.Error, ValueError) as e:
            raise CodecError("invalid Base64: %s" % e)
        return self.unseal(data) if self.unseal else data


def _atomic_write(path: str, data: bytes) -> None:
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".wflow-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def save_weights(path: str, w: Weights, codec: Base64Codec) -> str:
    text = codec.encode(canon(w.doc()))
    _atomic_write(path, text)
    return sha256(text)


def load_weights(path: str, codec: Base64Codec) -> Weights:
    with open(path, "rb") as f:
        raw = codec.decode(f.read())
    try:
        return Weights.from_doc(json.loads(raw))
    except (ValueError, KeyError) as e:
        raise CodecError("bad weights document: %s" % e)
