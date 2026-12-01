"""Base64 per RFC 4648, no libraries."""
STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
URL = STD[:62] + "-_"


def b64encode(data: bytes, urlsafe: bool = False, pad: bool = True, wrap: int = 0) -> str:
    alpha = URL if urlsafe else STD
    out = []
    for i in range(0, len(data), 3):
        chunk = data[i:i + 3]
        n = int.from_bytes(chunk + b"\0" * (3 - len(chunk)), "big")
        quad = [alpha[(n >> s) & 63] for s in (18, 12, 6, 0)]
        keep = len(chunk) + 1
        s = "".join(quad[:keep])
        if pad:
            s += "=" * (4 - keep)
        out.append(s)
    text = "".join(out)
    if wrap:
        text = "\n".join(text[i:i + wrap] for i in range(0, len(text), wrap))
    return text


def b64decode(text: str, urlsafe: bool = False, strict: bool = False) -> bytes:
    table = {c: i for i, c in enumerate(URL if urlsafe else STD)}
    out = bytearray()
    acc = bits = pad = count = 0
    for ch in text:
        if ch in " \t\r\n":
            continue
        if ch == "=":
            pad += 1
            continue
        if pad:
            raise ValueError("data after padding")
        if ch not in table:
            if strict:
                raise ValueError("invalid character %r" % ch)
            continue
        acc = (acc << 6) | table[ch]
        bits += 6
        count += 1
        if bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 255)
            acc &= (1 << bits) - 1
    if strict:
        if count % 4 == 1:
            raise ValueError("impossible length")
        if acc:
            raise ValueError("non-zero trailing bits")
        if pad and (count + pad) % 4:
            raise ValueError("bad padding")
    return bytes(out)
