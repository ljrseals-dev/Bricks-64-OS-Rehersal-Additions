"""DEFLATE decoder (RFC 1951) with zlib (RFC 1950) and gzip (RFC 1952) wrappers.

Decompression only. Canonical Huffman decoding per section 3.2.2 of the RFC.
"""


class InflateError(ValueError):
    pass


_LEN_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59,
             67, 83, 99, 115, 131, 163, 195, 227, 258]
_LEN_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0]
_DIST_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769,
              1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577]
_DIST_EXTRA = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13]
_CL_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]


class _Bits:
    def __init__(self, data, pos=0):
        self.d, self.p, self.buf, self.n = data, pos, 0, 0

    def need(self, k):
        while self.n < k:
            if self.p >= len(self.d):
                raise InflateError("unexpected end of data")
            self.buf |= self.d[self.p] << self.n
            self.p += 1
            self.n += 8

    def get(self, k):
        if k == 0:
            return 0
        self.need(k)
        v = self.buf & ((1 << k) - 1)
        self.buf >>= k
        self.n -= k
        return v

    def align(self):
        self.buf, self.n = 0, 0


def _build(lengths):
    """Canonical Huffman: returns (count per length, symbols sorted by code)."""
    count = [0] * 16
    for l in lengths:
        count[l] += 1
    count[0] = 0
    left = 1
    for l in range(1, 16):
        left = (left << 1) - count[l]
        if left < 0:
            raise InflateError("over-subscribed code")
    offs = [0] * 17
    for l in range(1, 16):
        offs[l + 1] = offs[l] + count[l]
    syms = [0] * len(lengths)
    for s, l in enumerate(lengths):
        if l:
            syms[offs[l]] = s
            offs[l] += 1
    return count, syms


def _decode(br, table):
    count, syms = table
    code = first = index = 0
    for l in range(1, 16):
        code |= br.get(1)
        c = count[l]
        if code - c < first:
            return syms[index + (code - first)]
        index += c
        first += c
        first <<= 1
        code <<= 1
    raise InflateError("bad Huffman code")


_FIXED = None


def _fixed():
    global _FIXED
    if _FIXED is None:
        l = [8] * 144 + [9] * 112 + [7] * 24 + [8] * 8
        _FIXED = (_build(l), _build([5] * 30))
    return _FIXED


def _block(br, out, lt, dt):
    while True:
        s = _decode(br, lt)
        if s < 256:
            out.append(s)
        elif s == 256:
            return
        else:
            s -= 257
            if s >= 29:
                raise InflateError("bad length symbol")
            length = _LEN_BASE[s] + br.get(_LEN_EXTRA[s])
            d = _decode(br, dt)
            if d >= 30:
                raise InflateError("bad distance symbol")
            dist = _DIST_BASE[d] + br.get(_DIST_EXTRA[d])
            if dist > len(out):
                raise InflateError("distance too far back")
            for _ in range(length):
                out.append(out[-dist])


def _inflate_from(data, pos):
    br = _Bits(data, pos)
    out = bytearray()
    while True:
        final = br.get(1)
        kind = br.get(2)
        if kind == 0:
            br.align()
            if br.p + 4 > len(data):
                raise InflateError("truncated stored block")
            ln = data[br.p] | (data[br.p + 1] << 8)
            nln = data[br.p + 2] | (data[br.p + 3] << 8)
            if ln != (~nln & 0xFFFF):
                raise InflateError("stored block length check failed")
            br.p += 4
            if br.p + ln > len(data):
                raise InflateError("truncated stored block")
            out.extend(data[br.p:br.p + ln])
            br.p += ln
        elif kind == 1:
            lt, dt = _fixed()
            _block(br, out, lt, dt)
        elif kind == 2:
            hlit, hdist, hclen = br.get(5) + 257, br.get(5) + 1, br.get(4) + 4
            cl = [0] * 19
            for i in range(hclen):
                cl[_CL_ORDER[i]] = br.get(3)
            clt = _build(cl)
            lengths = []
            while len(lengths) < hlit + hdist:
                s = _decode(br, clt)
                if s < 16:
                    lengths.append(s)
                elif s == 16:
                    if not lengths:
                        raise InflateError("repeat with no previous length")
                    lengths.extend([lengths[-1]] * (3 + br.get(2)))
                elif s == 17:
                    lengths.extend([0] * (3 + br.get(3)))
                else:
                    lengths.extend([0] * (11 + br.get(7)))
            if len(lengths) > hlit + hdist:
                raise InflateError("too many code lengths")
            _block(br, out, _build(lengths[:hlit]), _build(lengths[hlit:]))
        else:
            raise InflateError("invalid block type")
        if final:
            break
    return bytes(out), br.p


def inflate(data: bytes) -> bytes:
    return _inflate_from(data, 0)[0]


def _adler32(data):
    a, b = 1, 0
    for x in data:
        a = (a + x) % 65521
        b = (b + a) % 65521
    return (b << 16) | a


def zlib_decompress(data: bytes) -> bytes:
    if len(data) < 6:
        raise InflateError("too short")
    cmf, flg = data[0], data[1]
    if (cmf & 15) != 8 or ((cmf << 8) | flg) % 31:
        raise InflateError("bad zlib header")
    if flg & 32:
        raise InflateError("preset dictionary unsupported")
    out, p = _inflate_from(data, 2)
    if p + 4 > len(data) or int.from_bytes(data[p:p + 4], "big") != _adler32(out):
        raise InflateError("adler32 mismatch")
    return out


_CRC = []
for _n in range(256):
    _c = _n
    for _ in range(8):
        _c = (0xEDB88320 ^ (_c >> 1)) if _c & 1 else _c >> 1
    _CRC.append(_c)


def crc32(data, c=0):
    c ^= 0xFFFFFFFF
    for x in data:
        c = _CRC[(c ^ x) & 255] ^ (c >> 8)
    return c ^ 0xFFFFFFFF


def gzip_decompress(data: bytes) -> bytes:
    if len(data) < 18 or data[0] != 0x1F or data[1] != 0x8B or data[2] != 8:
        raise InflateError("bad gzip header")
    flg, p = data[3], 10
    if flg & 4:
        p += 2 + (data[p] | (data[p + 1] << 8))
    for bit in (8, 16):
        if flg & bit:
            while data[p]:
                p += 1
            p += 1
    if flg & 2:
        p += 2
    out, p = _inflate_from(data, p)
    if p + 8 > len(data):
        raise InflateError("truncated trailer")
    if int.from_bytes(data[p:p + 4], "little") != crc32(out):
        raise InflateError("crc32 mismatch")
    if int.from_bytes(data[p + 4:p + 8], "little") != (len(out) & 0xFFFFFFFF):
        raise InflateError("length mismatch")
    return out
