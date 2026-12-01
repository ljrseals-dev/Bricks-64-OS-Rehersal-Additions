import os, struct, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from exhume_clean.mz import MZExe, MZError, build_mz
from exhume_clean.omf import Module, OMFError, parse_records, record, pstr


def sample_obj():
    lnames = record(0x96, pstr("") + pstr("_TEXT") + pstr("CODE"))
    segdef = record(0x98, bytes([0x48]) + struct.pack("<H", 8) + bytes([2, 3, 1]))
    pubdef = record(0x90, bytes([0, 1]) + pstr("_main") + struct.pack("<H", 2) + bytes([0]))
    extdef = record(0x8C, pstr("_printf") + bytes([0]))
    ledata = record(0xA0, bytes([1]) + struct.pack("<H", 0) + bytes(range(1, 9)))
    modend = record(0x8A, bytes([0]))
    return record(0x80, pstr("hello.c")) + lnames + segdef + pubdef + extdef + ledata + modend


class TestMZ(unittest.TestCase):
    def test_parse_and_fields(self):
        mod = bytes(range(64))
        exe = build_mz(mod, relocs=[(4, 0), (10, 1)], cs=0x0003, ip=0x0010, ss=0x0004, sp=0x0100, min_alloc=5)
        m = MZExe(exe)
        self.assertEqual(m.module, mod)
        self.assertEqual(m.relocs, [(4, 0), (10, 1)])
        self.assertEqual(m.entry, (3, 0x10))
        self.assertEqual(m.initial_stack, (4, 0x100))
        self.assertEqual(m.min_alloc, 5)
        self.assertEqual(m.header_size % 16, 0)
        self.assertIn("MZ executable", m.describe())

    def test_relocation_applies_load_segment(self):
        mod = bytearray(32)
        struct.pack_into("<H", mod, 4, 0x0010)
        struct.pack_into("<H", mod, 26, 0xFFFF)          # wraps
        m = MZExe(build_mz(bytes(mod), relocs=[(4, 0), (10, 1)]))
        img = m.load_image(0x1000)
        self.assertEqual(struct.unpack_from("<H", img, 4)[0], 0x1010)
        self.assertEqual(struct.unpack_from("<H", img, 26)[0], 0x0FFF)
        self.assertEqual(m.module[4:6], struct.pack("<H", 0x10))   # original untouched

    def test_trailing_overlay_kept(self):
        m = MZExe(build_mz(b"\x90" * 20, extra=b"OVERLAY"))
        self.assertEqual(m.extra, b"OVERLAY")

    def test_multi_page_sizes(self):
        mod = bytes(i & 255 for i in range(1300))
        m = MZExe(build_mz(mod))
        self.assertEqual(m.module, mod)

    def test_errors(self):
        with self.assertRaises(MZError):
            MZExe(b"NOPE" * 20)
        with self.assertRaises(MZError):
            MZExe(b"MZ" + b"\0" * 26)                     # zero pages
        good = build_mz(b"\0" * 40, relocs=[(0, 0)])
        with self.assertRaises(MZError):
            MZExe(good[:30])                              # truncated
        with self.assertRaises(MZError):
            MZExe(build_mz(b"\0" * 8, relocs=[(100, 0)]))  # reloc outside module


class TestOMF(unittest.TestCase):
    def test_parse_module(self):
        m = Module(sample_obj())
        self.assertEqual(m.name, "hello.c")
        self.assertEqual(m.segments[0]["name"], "_TEXT")
        self.assertEqual(m.segments[0]["class"], "CODE")
        self.assertEqual(m.segments[0]["length"], 8)
        self.assertEqual(m.publics[0]["name"], "_main")
        self.assertEqual(m.publics[0]["offset"], 2)
        self.assertEqual(m.externs, ["_printf"])
        self.assertEqual(m.segment_image(1), bytes(range(1, 9)))
        self.assertIn("public _main", m.describe())

    def test_record_checksums_roundtrip(self):
        for r in parse_records(sample_obj()):
            self.assertTrue(r.checksum_ok)

    def test_corruption_detected(self):
        bad = bytearray(sample_obj())
        bad[8] ^= 0xFF
        with self.assertRaises(OMFError):
            Module(bytes(bad))
        Module(bytes(bad), strict=False) if False else None

    def test_missing_modend_and_truncation(self):
        with self.assertRaises(OMFError):
            Module(record(0x80, pstr("x")))
        with self.assertRaises(OMFError):
            parse_records(sample_obj()[:-3])

    def test_two_byte_index(self):
        lnames = record(0x96, pstr("") + pstr("A"))
        # SEGDEF with name index encoded in two bytes (0x80 | hi, lo) = 2
        segdef = record(0x98, bytes([0x48]) + struct.pack("<H", 1) + bytes([0x80, 2, 1, 1]))
        data = record(0x80, pstr("m")) + lnames + segdef + record(0x8A, bytes([0]))
        self.assertEqual(Module(data).segments[0]["name"], "A")


if __name__ == "__main__":
    unittest.main(verbosity=1)
