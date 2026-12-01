import base64, gzip, os, random, sys, unittest, zlib
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from exhume_clean import (b64decode, b64encode, rle_encode, rle_decode, lzss_compress,
                          lzss_decompress, inflate, zlib_decompress, gzip_decompress, InflateError)

R = random.Random(7)


def blobs():
    yield b""
    yield b"a"
    yield b"abc" * 500
    yield bytes(range(256)) * 4
    yield b"\x00" * 1000
    for n in (1, 2, 3, 7, 100, 1000, 5000):
        yield bytes(R.randrange(256) for _ in range(n))
        yield bytes(R.choice(b"ab ") for _ in range(n))


class T(unittest.TestCase):
    def test_b64_rfc_vectors(self):
        for raw, enc in [(b"", ""), (b"f", "Zg=="), (b"fo", "Zm8="), (b"foo", "Zm9v"),
                         (b"foob", "Zm9vYg=="), (b"fooba", "Zm9vYmE="), (b"foobar", "Zm9vYmFy")]:
            self.assertEqual(b64encode(raw), enc)
            self.assertEqual(b64decode(enc, strict=True), raw)

    def test_b64_matches_stdlib(self):
        for b in blobs():
            self.assertEqual(b64encode(b), base64.b64encode(b).decode())
            self.assertEqual(b64encode(b, urlsafe=True), base64.urlsafe_b64encode(b).decode())
            self.assertEqual(b64decode(b64encode(b, wrap=76)), b)
            self.assertEqual(b64encode(b, pad=False), base64.b64encode(b).decode().rstrip("="))

    def test_b64_strict_errors(self):
        for bad in ("Zm9v!", "Z", "Zm9vY", "Zh=="):
            with self.assertRaises(ValueError):
                b64decode(bad, strict=True)

    def test_rle_roundtrip(self):
        for b in blobs():
            self.assertEqual(rle_decode(rle_encode(b)), b)
        self.assertLess(len(rle_encode(b"\x00" * 1000)), 20)

    def test_rle_errors(self):
        for bad in (b"\x05ab", b"\x80", b"\xfe"):
            with self.assertRaises(ValueError):
                rle_decode(bad)

    def test_lzss_roundtrip(self):
        for b in blobs():
            if len(b) <= 1000:
                self.assertEqual(lzss_decompress(lzss_compress(b)), b)
        self.assertLess(len(lzss_compress(b"abc" * 500)), 500)

    def test_lzss_errors(self):
        with self.assertRaises(ValueError):
            lzss_decompress(bytes([0x00, 0x05, 0x00]))   # match before start

    def test_inflate_vs_zlib_all_levels(self):
        for b in blobs():
            for lvl in (0, 1, 6, 9):
                z = zlib.compress(b, lvl)
                self.assertEqual(zlib_decompress(z), b)
                self.assertEqual(inflate(z[2:-4]), b)

    def test_inflate_raw_and_gzip(self):
        for b in blobs():
            c = zlib.compressobj(9, zlib.DEFLATED, -15)
            self.assertEqual(inflate(c.compress(b) + c.flush()), b)
            self.assertEqual(gzip_decompress(gzip.compress(b)), b)

    def test_inflate_fixed_huffman_known(self):
        c = zlib.compressobj(9, zlib.DEFLATED, -15, 9, zlib.Z_FIXED)
        self.assertEqual(inflate(c.compress(b"hello hello hello") + c.flush()), b"hello hello hello")

    def test_inflate_corruption_detected(self):
        z = bytearray(zlib.compress(b"x" * 500 + b"hello world" * 40, 9))
        z[-1] ^= 1
        with self.assertRaises(InflateError):
            zlib_decompress(bytes(z))
        with self.assertRaises(InflateError):
            inflate(b"\x07")                             # invalid block type 3
        with self.assertRaises(InflateError):
            inflate(zlib.compress(b"abc" * 100)[2:10])    # truncated
        g = bytearray(gzip.compress(b"data" * 50)); g[-5] ^= 1
        with self.assertRaises(InflateError):
            gzip_decompress(bytes(g))


if __name__ == "__main__":
    unittest.main(verbosity=1)
