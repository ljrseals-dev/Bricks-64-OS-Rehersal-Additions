"""LZSS (Storer-Szymanski) with a 4096-byte window and match lengths 3..18.

Stream: groups of 8 items preceded by a flag byte (LSB first). Flag bit 1 = literal byte;
0 = two bytes: offset (12 bits, distance back 1..4096 stored as distance-1) and length-3 (4 bits).
"""
WINDOW, MIN_LEN, MAX_LEN = 4096, 3, 18


def lzss_compress(data: bytes) -> bytes:
    out = bytearray()
    i, n = 0, len(data)
    flags, items, nbits = 0, bytearray(), 0
    while i < n:
        best_len = best_dist = 0
        for dist in range(1, min(i, WINDOW) + 1):
            k = 0
            while k < MAX_LEN and i + k < n and data[i + k - dist] == data[i + k]:
                k += 1
            if k > best_len:
                best_len, best_dist = k, dist
                if k == MAX_LEN:
                    break
        if best_len >= MIN_LEN:
            d = best_dist - 1
            items.append(d & 255)
            items.append(((d >> 8) << 4) | (best_len - MIN_LEN))
            i += best_len
        else:
            flags |= 1 << nbits
            items.append(data[i])
            i += 1
        nbits += 1
        if nbits == 8:
            out.append(flags); out.extend(items)
            flags, items, nbits = 0, bytearray(), 0
    if nbits:
        out.append(flags); out.extend(items)
    return bytes(out)


def lzss_decompress(data: bytes, size_hint: int = -1) -> bytes:
    out = bytearray()
    i, n = 0, len(data)
    while i < n:
        flags = data[i]
        i += 1
        for b in range(8):
            if i >= n:
                break
            if flags >> b & 1:
                out.append(data[i]); i += 1
            else:
                if i + 1 >= n:
                    raise ValueError("truncated match")
                lo, hi = data[i], data[i + 1]
                i += 2
                dist = (((hi >> 4) << 8) | lo) + 1
                length = (hi & 15) + MIN_LEN
                if dist > len(out):
                    raise ValueError("match before start of output")
                for _ in range(length):
                    out.append(out[-dist])
    return bytes(out)
