"""DEFLATE compressor (RFC 1951) with zlib (RFC 1950) and gzip (RFC 1952) wrappers.

LZ77 with hash chains and one-byte lazy matching (lazy=False for greedy), then the smallest of stored / fixed / dynamic Huffman per block.
Code lengths are length-limited with a simple Kraft-sum repair, not package-merge.
"""
import heapq

from .inflate import _LEN_BASE, _LEN_EXTRA, _DIST_BASE, _DIST_EXTRA, _CL_ORDER, _adler32, crc32

BLOCK_TOKENS = 16384
MAX_CHAIN = 64


class _Out:
    def __init__(self):
        self.b, self.acc, self.n = bytearray(), 0, 0

    def put(self, v, k):
        self.acc |= v << self.n
        self.n += k
        while self.n >= 8:
            self.b.append(self.acc & 255)
            self.acc >>= 8
            self.n -= 8

    def put_code(self, code, k):          # Huffman codes go MSB first
        r = 0
        for _ in range(k):
            r = (r << 1) | (code & 1)
            code >>= 1
        self.put(r, k)

    def align(self):
        if self.n:
            self.b.append(self.acc & 255)
            self.acc, self.n = 0, 0


def _lz77(data, lazy=True):
    """Return tokens: int literal, or (length, dist). With lazy=True, defer a match by one byte
    when the next position has a strictly longer match."""
    n, tokens, head, prev = len(data), [], {}, [0] * len(data)

    def insert(p):
        if p + 2 < n:
            h = (data[p] << 16) | (data[p + 1] << 8) | data[p + 2]
            prev[p] = head.get(h, -1)
            head[h] = p

    def longest(i):
        if i + 2 >= n:
            return 0, 0
        h = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2]
        cand, chain, bl, bd = head.get(h, -1), 0, 0, 0
        lim = min(258, n - i)
        while cand >= 0 and i - cand <= 32768 and chain < MAX_CHAIN:
            k = 0
            while k < lim and data[cand + k] == data[i + k]:
                k += 1
            if k > bl:
                bl, bd = k, i - cand
                if k == lim:
                    break
            cand = prev[cand]
            chain += 1
        return (bl, bd) if bl >= 3 else (0, 0)

    i = 0
    while i < n:
        best_len, best_dist = longest(i)
        if best_len and lazy and best_len < 32 and i + 1 < n:
            insert(i)                                   # position i must be searchable from i+1
            nl, nd = longest(i + 1)
            if nl > best_len:
                tokens.append(data[i])                  # emit literal, take the later match next round
                i += 1
                continue
            for p in range(i + 1, i + best_len):
                insert(p)
            tokens.append((best_len, best_dist))
            i += best_len
            continue
        if best_len:
            tokens.append((best_len, best_dist))
            for p in range(i, i + best_len):
                insert(p)
            i += best_len
        else:
            tokens.append(data[i])
            insert(i)
            i += 1
    return tokens


def _len_sym(l):
    for s in range(28, -1, -1):
        if _LEN_BASE[s] <= l:
            return s


def _dist_sym(d):
    for s in range(29, -1, -1):
        if _DIST_BASE[s] <= d:
            return s


def _lengths(freq, limit):
    """Huffman code lengths for freq, limited to `limit` bits."""
    syms = [s for s, f in enumerate(freq) if f]
    L = [0] * len(freq)
    if not syms:
        return L
    if len(syms) == 1:
        L[syms[0]] = 1
        return L
    heap = [(freq[s], s, None, None) for s in syms]
    heapq.heapify(heap)
    uid = len(freq)
    while len(heap) > 1:
        a, b = heapq.heappop(heap), heapq.heappop(heap)
        heapq.heappush(heap, (a[0] + b[0], uid, a, b))
        uid += 1
    stack = [(heap[0], 0)]
    while stack:
        node, depth = stack.pop()
        if node[2] is None:
            L[node[1]] = max(depth, 1)
        else:
            stack.append((node[2], depth + 1))
            stack.append((node[3], depth + 1))
    if max(L) > limit:                       # clamp, then repair the Kraft sum
        for s in syms:
            L[s] = min(L[s], limit)
        while sum(1 << (limit - L[s]) for s in syms) > (1 << limit):
            s = max((x for x in syms if L[x] < limit), key=lambda x: L[x])
            L[s] += 1
    return L


def _codes(L):
    count = [0] * 16
    for l in L:
        count[l] += 1
    count[0] = 0
    nxt, code = [0] * 17, 0
    for b in range(1, 16):
        code = (code + count[b - 1]) << 1
        nxt[b] = code
    codes = [0] * len(L)
    for s, l in enumerate(L):
        if l:
            codes[s] = nxt[l]
            nxt[l] += 1
    return codes


def _freqs(tokens):
    lf, df = [0] * 286, [0] * 30
    for t in tokens:
        if isinstance(t, int):
            lf[t] += 1
        else:
            lf[257 + _len_sym(t[0])] += 1
            df[_dist_sym(t[1])] += 1
    lf[256] += 1
    return lf, df


def _emit(out, tokens, LL, DL):
    lc, dc = _codes(LL), _codes(DL)
    for t in tokens:
        if isinstance(t, int):
            out.put_code(lc[t], LL[t])
        else:
            s = _len_sym(t[0])
            out.put_code(lc[257 + s], LL[257 + s])
            out.put(t[0] - _LEN_BASE[s], _LEN_EXTRA[s])
            d = _dist_sym(t[1])
            out.put_code(dc[d], DL[d])
            out.put(t[1] - _DIST_BASE[d], _DIST_EXTRA[d])
    out.put_code(lc[256], LL[256])


def _rle_lengths(seq):
    """Code-length alphabet run-length coding: list of (symbol, extra_bits, extra_value)."""
    out, i = [], 0
    while i < len(seq):
        v, run = seq[i], 1
        while i + run < len(seq) and seq[i + run] == v:
            run += 1
        i += run
        if v == 0:
            while run >= 11:
                r = min(run, 138)
                out.append((18, 7, r - 11))
                run -= r
            if run >= 3:
                out.append((17, 3, run - 3))
                run = 0
        else:
            out.append((v, 0, 0))
            run -= 1
            while run >= 3:
                r = min(run, 6)
                out.append((16, 2, r - 3))
                run -= r
        out.extend([(v, 0, 0)] * run)
    return out


_FIXED_LL = [8] * 144 + [9] * 112 + [7] * 24 + [8] * 8
_FIXED_DL = [5] * 30


def _block(out, data, tokens, final):
    lf, df = _freqs(tokens)
    LL, DL = _lengths(lf, 15), _lengths(df, 15)
    if not any(DL):
        DL[0] = 1
    hlit = max(257, max(i for i, l in enumerate(LL) if l) + 1)
    hdist = max(1, max(i for i, l in enumerate(DL) if l) + 1)
    rl = _rle_lengths(LL[:hlit] + DL[:hdist])
    cf = [0] * 19
    for s, _, _ in rl:
        cf[s] += 1
    CL = _lengths(cf, 7)
    hclen = max(4, max(i for i, s in enumerate(_CL_ORDER) if CL[s]) + 1)
    extra = sum(_LEN_EXTRA[_len_sym(t[0])] + _DIST_EXTRA[_dist_sym(t[1])]
                for t in tokens if not isinstance(t, int))
    dyn_bits = 3 + 14 + 3 * hclen + sum(CL[s] + e for s, e, _ in rl) + extra
    dyn_bits += sum(lf[s] * LL[s] for s in range(286)) + sum(df[s] * DL[s] for s in range(30))
    fix_bits = 3 + extra + sum(lf[s] * _FIXED_LL[s] for s in range(286)) + sum(df[s] * 5 for s in range(30))
    stored_bits = 3 + 7 + 32 + 8 * len(data)
    best = min(dyn_bits, fix_bits, stored_bits)
    if best == stored_bits and len(data) <= 65535:
        out.put(1 if final else 0, 1)
        out.put(0, 2)
        out.align()
        out.b += len(data).to_bytes(2, "little") + (~len(data) & 0xFFFF).to_bytes(2, "little") + data
    elif best == fix_bits:
        out.put(1 if final else 0, 1)
        out.put(1, 2)
        _emit(out, tokens, _FIXED_LL, _FIXED_DL)
    else:
        out.put(1 if final else 0, 1)
        out.put(2, 2)
        out.put(hlit - 257, 5)
        out.put(hdist - 1, 5)
        out.put(hclen - 4, 4)
        for i in range(hclen):
            out.put(CL[_CL_ORDER[i]], 3)
        cc = _codes(CL)
        for s, e, v in rl:
            out.put_code(cc[s], CL[s])
            if e:
                out.put(v, e)
        _emit(out, tokens, LL, DL)


def deflate(data: bytes, lazy: bool = True) -> bytes:
    out = _Out()
    if not data:
        _block(out, b"", [], True)
    else:
        tokens = _lz77(data, lazy)
        pos = 0
        for k in range(0, len(tokens), BLOCK_TOKENS):
            chunk = tokens[k:k + BLOCK_TOKENS]
            size = sum(1 if isinstance(t, int) else t[0] for t in chunk)
            final = k + BLOCK_TOKENS >= len(tokens)
            _block(out, data[pos:pos + size], chunk, final)
            pos += size
    out.align()
    return bytes(out.b)


def zlib_compress(data: bytes) -> bytes:
    return b"\x78\x9c" + deflate(data) + _adler32(data).to_bytes(4, "big")


def gzip_compress(data: bytes) -> bytes:
    return (b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff" + deflate(data)
            + crc32(data).to_bytes(4, "little") + (len(data) & 0xFFFFFFFF).to_bytes(4, "little"))
