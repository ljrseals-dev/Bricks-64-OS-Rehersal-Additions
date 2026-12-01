"""Byte-oriented run-length coding (PackBits-style framing).

Control byte c: 0..127 -> copy c+1 literal bytes; 129..255 -> repeat next byte 257-c times; 128 unused.
"""


def rle_encode(data: bytes) -> bytes:
    out = bytearray()
    i, n = 0, len(data)
    lit = bytearray()

    def flush():
        while lit:
            part = lit[:128]
            del lit[:128]
            out.append(len(part) - 1)
            out.extend(part)

    while i < n:
        j = i
        while j + 1 < n and data[j + 1] == data[i] and j - i < 127:
            j += 1
        run = j - i + 1
        if run >= 3:
            flush()
            out.append(257 - run)
            out.append(data[i])
            i = j + 1
        else:
            lit.append(data[i])
            i += 1
    flush()
    return bytes(out)


def rle_decode(data: bytes) -> bytes:
    out = bytearray()
    i, n = 0, len(data)
    while i < n:
        c = data[i]
        i += 1
        if c < 128:
            if i + c + 1 > n:
                raise ValueError("truncated literal run")
            out.extend(data[i:i + c + 1])
            i += c + 1
        elif c == 128:
            raise ValueError("reserved control byte")
        else:
            if i >= n:
                raise ValueError("truncated repeat run")
            out.extend(bytes([data[i]]) * (257 - c))
            i += 1
    return bytes(out)
