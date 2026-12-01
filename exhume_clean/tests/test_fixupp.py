import os, struct, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from exhume_clean.omf import Module, OMFError, record, pstr


def base(fix_body):
    ln = record(0x96, pstr("") + pstr("_TEXT") + pstr("CODE"))
    sd = record(0x98, bytes([0x48]) + struct.pack("<H", 8) + bytes([2, 3, 1]))
    ed = record(0x8C, pstr("_printf") + bytes([0]))
    le = record(0xA0, bytes([1]) + struct.pack("<H", 0) + bytes(range(8)))
    return (record(0x80, pstr("m")) + ln + sd + ed + le + record(0x9C, fix_body)
            + record(0x8A, bytes([0])))


def loc(seg_rel, ltype, off):
    return struct.pack(">H", 0x8000 | (0x4000 if seg_rel else 0) | (ltype << 10) | off)


class T(unittest.TestCase):
    def test_direct(self):
        f = Module(base(loc(True, 1, 3) + bytes([0x04 | 2, 1, 1]))).fixups[0]
        self.assertEqual((f["mode"], f["location"], f["offset"]), ("segment-relative", "offset", 3))
        self.assertEqual((f["frame"], f["target"], f["displacement"]), (("SEGDEF", 1), ("EXTDEF", 1), 0))
        self.assertEqual(f["data_record"], 0)

    def test_displacement_and_self_relative(self):
        body = loc(False, 1, 5) + bytes([0x00, 1, 1]) + struct.pack("<H", 0x1234)
        f = Module(base(body)).fixups[0]
        self.assertEqual((f["mode"], f["displacement"], f["target"]), ("self-relative", 0x1234, ("SEGDEF", 1)))

    def test_threads(self):
        tt = bytes([(2 << 2) | 0, 1])
        ft = bytes([0x40 | (0 << 2) | 1, 1])
        body = tt + ft + loc(True, 3, 0) + bytes([0x80 | (1 << 4) | 0x08 | 0x04])
        f = Module(base(body)).fixups[0]
        self.assertEqual((f["location"], f["frame"], f["target"]), ("pointer", ("SEGDEF", 1), ("EXTDEF", 1)))

    def test_errors(self):
        fd = 0x80 | (1 << 4) | 0x08 | 0x04
        with self.assertRaises(OMFError):
            Module(base(loc(True, 1, 0) + bytes([fd])))      # undefined threads
        with self.assertRaises(OMFError):
            Module(base(loc(True, 1, 0)))                    # truncated

    def test_describe(self):
        d = Module(base(loc(True, 1, 3) + bytes([0x06, 1, 1]))).describe()
        self.assertIn("fixup segment-relative offset @003", d)


if __name__ == "__main__":
    unittest.main(verbosity=1)
