"""CLI: python3 -m exhume_clean <mzinfo|omfinfo|b64d|b64e|inflate|zlib|gunzip|unrle|unlzss|deflate|zlibc|gzipc> in out"""
import sys
from . import (deflate, zlib_compress, gzip_compress, b64decode, b64encode, rle_decode, lzss_decompress, inflate, zlib_decompress, gzip_decompress)

def main(a):
    if len(a) != 4:
        print(__doc__); return 1
    cmd, src, dst = a[1:]
    if cmd in ("mzinfo", "omfinfo"):
        from .mz import MZExe
        from .omf import Module
        info = (MZExe if cmd == "mzinfo" else Module)(open(src, "rb").read()).describe()
        open(dst, "w").write(info + "\n")
        print(info)
        return 0
    if cmd == "b64d":
        out = b64decode(open(src).read())
    elif cmd == "b64e":
        out = (b64encode(open(src, "rb").read(), wrap=76) + "\n").encode()
    else:
        fn = {"inflate": inflate, "zlib": zlib_decompress, "gunzip": gzip_decompress,
              "deflate": deflate, "zlibc": zlib_compress, "gzipc": gzip_compress, "unrle": rle_decode, "unlzss": lzss_decompress}.get(cmd)
        if not fn:
            print(__doc__); return 1
        out = fn(open(src, "rb").read())
    with open(dst, "wb") as f:
        f.write(out)
    print("wrote %d bytes" % len(out))
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
