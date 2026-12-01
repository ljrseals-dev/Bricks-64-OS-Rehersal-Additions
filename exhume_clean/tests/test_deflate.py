import gzip, os, random, sys, unittest, zlib
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from exhume_clean import deflate, zlib_compress, gzip_compress, inflate, zlib_decompress, gzip_decompress

R = random.Random(11)


def blobs():
    yield b""
    yield b"a"
    yield b"abc" * 3000
    yield bytes(range(256)) * 20
    yield b"\x00" * 70000
    yield bytes(R.randrange(256) for _ in range(40000))          # incompressible
    yield bytes(R.choice(b"abcde ") for _ in range(50000))
    yield b"The quick brown fox jumps over the lazy dog. " * 2000


class T(unittest.TestCase):
    def test_roundtrip_own_inflate(self):
        for b in blobs():
            self.assertEqual(inflate(deflate(b)), b)

    def test_stdlib_reads_our_output(self):
        for b in blobs():
            self.assertEqual(zlib.decompress(zlib_compress(b)), b)
            self.assertEqual(gzip.decompress(gzip_compress(b)), b)
            self.assertEqual(zlib.decompress(deflate(b), -15), b)

    def test_wrappers_roundtrip(self):
        for b in blobs():
            self.assertEqual(zlib_decompress(zlib_compress(b)), b)
            self.assertEqual(gzip_decompress(gzip_compress(b)), b)

    def test_actually_compresses(self):
        self.assertLess(len(deflate(b"abc" * 3000)), 200)
        self.assertLess(len(deflate(b"\x00" * 70000)), 400)
        r = bytes(R.randrange(256) for _ in range(20000))
        self.assertLess(len(deflate(r)), len(r) + 100)               # stored fallback


if __name__ == "__main__":
    unittest.main(verbosity=1)
