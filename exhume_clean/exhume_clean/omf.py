"""OMF (relocatable object module) reader, written from the public Intel/Microsoft OMF description.

Parses records (type, length, body, checksum) and decodes the common 16-bit ones:
THEADR, LNAMES, SEGDEF, GRPDEF, PUBDEF, EXTDEF, LEDATA, MODEND. Other records are kept raw.
Every record is checked against its checksum byte.
"""
import struct

NAMES = {
    0x80: "THEADR", 0x88: "COMENT", 0x8A: "MODEND", 0x8B: "MODEND32", 0x8C: "EXTDEF",
    0x90: "PUBDEF", 0x91: "PUBDEF32", 0x94: "LINNUM", 0x96: "LNAMES", 0x98: "SEGDEF",
    0x99: "SEGDEF32", 0x9A: "GRPDEF", 0x9C: "FIXUPP", 0x9D: "FIXUPP32", 0xA0: "LEDATA",
    0xA1: "LEDATA32", 0xA2: "LIDATA", 0xB0: "COMDEF", 0xF0: "LIBHDR", 0xF1: "LIBEND",
}


class OMFError(ValueError):
    pass


class Record:
    def __init__(self, rtype, body, offset, checksum_ok):
        self.type, self.body, self.offset, self.checksum_ok = rtype, body, offset, checksum_ok

    @property
    def name(self):
        return NAMES.get(self.type, "0x%02X" % self.type)

    def __repr__(self):
        return "<%s %d bytes @%d>" % (self.name, len(self.body), self.offset)


def parse_records(data: bytes, strict: bool = True):
    recs, p = [], 0
    while p < len(data):
        if p + 3 > len(data):
            raise OMFError("truncated record header at %d" % p)
        rtype = data[p]
        length = struct.unpack_from("<H", data, p + 1)[0]
        if length < 1 or p + 3 + length > len(data):
            raise OMFError("bad record length at %d" % p)
        raw = data[p:p + 3 + length]
        ok = (sum(raw) & 0xFF) == 0            # checksum byte makes the sum 0 (0 means "unchecked" in some tools)
        if not ok and raw[-1] == 0:
            ok = True
        if strict and not ok:
            raise OMFError("checksum mismatch at %d" % p)
        recs.append(Record(rtype, raw[3:-1], p, ok))
        p += 3 + length
    return recs


def _index(b, p):
    """OMF index: 1 byte, or 2 bytes if the high bit of the first is set. Returns (value, new_pos)."""
    v = b[p]
    if v & 0x80:
        return ((v & 0x7F) << 8) | b[p + 1], p + 2
    return v, p + 1


def _pstring(b, p):
    n = b[p]
    return bytes(b[p + 1:p + 1 + n]).decode("latin-1"), p + 1 + n


class Module:
    def __init__(self, data: bytes, strict: bool = True):
        self.records = parse_records(data, strict)
        self.name = None
        self.lnames = [""]          # index 0 unused (indices are 1-based)
        self.segments, self.groups, self.publics, self.externs, self.ledata = [], [], [], [], []
        self.entry_present = False
        self.fixups = []             # decoded FIXUP subrecords
        self.threads = {}            # ('frame'|'target', n) -> (method, index)
        self._last_data = None       # index into self.ledata of the preceding LEDATA
        for r in self.records:
            if r.name in ("LEDATA", "LEDATA32"):
                self._last_data = len(self.ledata)
            fn = getattr(self, "_" + r.name.lower(), None)
            if fn:
                fn(r.body)
        if not self.records or self.records[-1].name not in ("MODEND", "MODEND32"):
            raise OMFError("module does not end with MODEND")

    def _theadr(self, b):
        self.name, _ = _pstring(b, 0)

    def _lnames(self, b):
        p = 0
        while p < len(b):
            s, p = _pstring(b, p)
            self.lnames.append(s)

    def _segdef(self, b):
        attr = b[0]
        p = 1
        if (attr >> 5) == 0:                  # absolute segment: frame + offset precede length
            p += 3
        length = struct.unpack_from("<H", b, p)[0]
        p += 2
        name, p = _index(b, p)
        cls, p = _index(b, p)
        ovl, p = _index(b, p)
        big = bool(attr & 2)
        self.segments.append({"align": attr >> 5, "combine": (attr >> 2) & 7,
                              "length": 0x10000 if big and length == 0 else length,
                              "name": self.lnames[name], "class": self.lnames[cls]})

    def _grpdef(self, b):
        name, p = _index(b, 0)
        members = []
        while p < len(b):
            if b[p] == 0xFF:
                idx, p = _index(b, p + 1)
                members.append(idx)
            else:
                break
        self.groups.append({"name": self.lnames[name], "segments": members})

    def _pubdef(self, b):
        grp, p = _index(b, 0)
        seg, p = _index(b, p)
        if seg == 0:
            p += 2
        while p < len(b):
            s, p = _pstring(b, p)
            off = struct.unpack_from("<H", b, p)[0]
            p += 2
            _, p = _index(b, p)                # type index
            self.publics.append({"name": s, "segment": seg, "group": grp, "offset": off})

    def _extdef(self, b):
        p = 0
        while p < len(b):
            s, p = _pstring(b, p)
            _, p = _index(b, p)
            self.externs.append(s)

    def _ledata(self, b):
        seg, p = _index(b, 0)
        off = struct.unpack_from("<H", b, p)[0]
        self.ledata.append({"segment": seg, "offset": off, "data": bytes(b[p + 2:])})

    # FIXUPP: THREAD subrecords (bit7=0) and FIXUP subrecords (bit7=1), per the public OMF description
    LOC = {0: "low byte", 1: "offset", 2: "segment", 3: "pointer", 4: "high byte", 5: "offset (loader-resolved)"}
    FRAME = {0: "SEGDEF", 1: "GRPDEF", 2: "EXTDEF", 3: "absolute", 4: "location", 5: "target", 6: "none"}
    TARGET = {0: "SEGDEF", 1: "GRPDEF", 2: "EXTDEF", 3: "absolute"}

    def _fixupp(self, b):
        p = 0
        while p < len(b):
            first = b[p]
            if not first & 0x80:                          # THREAD
                p += 1
                kind = "target" if not first & 0x40 else "frame"
                method, num = (first >> 2) & 7, first & 3
                idx = None
                if (kind == "target" and method < 4) or (kind == "frame" and method < 3):
                    idx, p = _index(b, p)
                self.threads[(kind, num)] = (method, idx)
                continue
            if p + 2 >= len(b):
                raise OMFError("truncated FIXUP subrecord")
            locat = (first << 8) | b[p + 1]
            p += 2
            fixdata = b[p]
            p += 1
            fx = {"mode": "segment-relative" if locat & 0x4000 else "self-relative",
                  "location": self.LOC.get((locat >> 10) & 15, "type %d" % ((locat >> 10) & 15)),
                  "offset": locat & 0x3FF,
                  "data_record": self._last_data}
            if fixdata & 0x80:                            # frame from thread
                fx["frame"] = self._thread("frame", (fixdata >> 4) & 3)
            else:
                m = (fixdata >> 4) & 7
                idx = None
                if m < 3:
                    idx, p = _index(b, p)
                fx["frame"] = (self.FRAME.get(m, "method %d" % m), idx)
            if fixdata & 0x08:                            # target from thread
                fx["target"] = self._thread("target", fixdata & 3)
            else:
                m = fixdata & 3
                idx, p = _index(b, p)
                fx["target"] = (self.TARGET[m], idx)
            fx["displacement"] = 0
            if not fixdata & 0x04:                        # P bit clear: displacement present
                fx["displacement"] = struct.unpack_from("<H", b, p)[0]
                p += 2
            self.fixups.append(fx)

    def _thread(self, kind, n):
        if (kind, n) not in self.threads:
            raise OMFError("FIXUP refers to undefined %s thread %d" % (kind, n))
        method, idx = self.threads[(kind, n)]
        names = self.FRAME if kind == "frame" else self.TARGET
        return (names.get(method, "method %d" % method), idx)

    def segment_image(self, seg_index: int) -> bytes:
        """Assemble the LEDATA bytes of one segment (1-based) into its image."""
        if not 1 <= seg_index <= len(self.segments):
            raise IndexError("no such segment")
        img = bytearray(self.segments[seg_index - 1]["length"])
        for d in self.ledata:
            if d["segment"] == seg_index:
                end = d["offset"] + len(d["data"])
                if end > len(img):
                    raise OMFError("LEDATA beyond segment length")
                img[d["offset"]:end] = d["data"]
        return bytes(img)

    def describe(self) -> str:
        out = ["OMF module %r: %d records" % (self.name, len(self.records))]
        for i, s in enumerate(self.segments, 1):
            out.append("  seg %d %s/%s len=%d" % (i, s["name"], s["class"], s["length"]))
        for g in self.groups:
            out.append("  group %s %s" % (g["name"], g["segments"]))
        for s in self.publics:
            out.append("  public %s seg%d+%04X" % (s["name"], s["segment"], s["offset"]))
        for s in self.externs:
            out.append("  extern %s" % s)
        for f in self.fixups:
            out.append("  fixup %s %s @%03X frame=%s target=%s+%d" % (
                f["mode"], f["location"], f["offset"], f["frame"], f["target"], f["displacement"]))
        return "\n".join(out)


# ---- writer helpers (tests and tooling) ----
def record(rtype: int, body: bytes) -> bytes:
    head = bytes([rtype]) + struct.pack("<H", len(body) + 1) + body
    return head + bytes([(-sum(head)) & 0xFF])


def pstr(s: str) -> bytes:
    b = s.encode("latin-1")
    return bytes([len(b)]) + b
