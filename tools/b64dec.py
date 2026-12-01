#!/usr/bin/env python3
"""b64dec.py - Base64 decoder written from RFC 4648 (clean-room, no libraries).

Usage: python3 b64dec.py input.txt output.bin [--urlsafe] [--strict]
Reads base64 text, writes the decoded binary bytes.
"""
import sys

STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
URL = STD[:62] + "-_"


def decode(text, urlsafe=False, strict=False):
    alpha = URL if urlsafe else STD
    table = {c: i for i, c in enumerate(alpha)}
    out = bytearray()
    acc = 0      # bit accumulator
    bits = 0     # bits currently held in accumulator
    pad = 0      # '=' characters seen
    count = 0    # data characters seen
    for ch in text:
        if ch in " \t\r\n":
            continue            # MIME-style whitespace is ignored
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
            out.append((acc >> bits) & 0xFF)
            acc &= (1 << bits) - 1
    if strict:
        if count % 4 == 1:
            raise ValueError("impossible length")
        if acc != 0:
            raise ValueError("non-zero trailing bits")
        if pad and (count + pad) % 4 != 0:
            raise ValueError("bad padding")
    return bytes(out)


def main(argv):
    args = [a for a in argv[1:] if not a.startswith("--")]
    if len(args) != 2:
        print(__doc__)
        return 1
    with open(args[0], "r") as f:
        data = decode(f.read(), "--urlsafe" in argv, "--strict" in argv)
    with open(args[1], "wb") as f:
        f.write(data)
    print("wrote %d bytes" % len(data))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
