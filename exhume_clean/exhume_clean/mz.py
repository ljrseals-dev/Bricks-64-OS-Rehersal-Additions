"""DOS MZ executable parser, written from the public EXE header layout.

Reads the 28-byte header, relocation table and load module; can compute the
image a DOS loader would build for a given load segment.
"""
import struct

MZ_SIG = (b"MZ", b"ZM")
HEADER_FMT = "<2s13H"   # signature + 13 words = 28 bytes


class MZError(ValueError):
    pass


class MZExe:
    def __init__(self, data: bytes):
        if len(data) < 28 or data[:2] not in MZ_SIG:
            raise MZError("not an MZ executable")
        (self.sig, last, pages, nreloc, hdr_paras, self.min_alloc, self.max_alloc,
         self.ss, self.sp, self.checksum, self.ip, self.cs, self.reloc_off,
         self.overlay) = struct.unpack_from(HEADER_FMT, data, 0)
        self.last_page_bytes = last
        self.pages = pages
        self.header_size = hdr_paras * 16
        if pages == 0:
            raise MZError("zero page count")
        size = pages * 512
        if last:
            size -= 512 - last
        self.file_size = size
        if size > len(data) or self.header_size > size:
            raise MZError("header sizes exceed file")
        if self.reloc_off + 4 * nreloc > len(data):
            raise MZError("relocation table outside file")
        self.relocs = [struct.unpack_from("<HH", data, self.reloc_off + 4 * i)
                       for i in range(nreloc)]            # (offset, segment)
        self.module = bytes(data[self.header_size:size])
        self.extra = bytes(data[size:])                    # overlay / trailing data
        for off, seg in self.relocs:
            if seg * 16 + off + 2 > len(self.module):
                raise MZError("relocation points outside load module")

    @property
    def entry(self):
        return (self.cs, self.ip)

    @property
    def initial_stack(self):
        return (self.ss, self.sp)

    def load_image(self, load_seg: int) -> bytes:
        """Load module with relocations applied for the given segment (what DOS puts in memory)."""
        img = bytearray(self.module)
        for off, seg in self.relocs:
            p = seg * 16 + off
            v = (struct.unpack_from("<H", img, p)[0] + load_seg) & 0xFFFF
            struct.pack_into("<H", img, p, v)
        return bytes(img)

    def describe(self) -> str:
        return "\n".join([
            "MZ executable",
            "  file size (declared): %d" % self.file_size,
            "  header size: %d bytes" % self.header_size,
            "  load module: %d bytes" % len(self.module),
            "  relocations: %d" % len(self.relocs),
            "  entry CS:IP = %04X:%04X" % self.entry,
            "  stack SS:SP = %04X:%04X" % self.initial_stack,
            "  min/max alloc paragraphs: %d / %d" % (self.min_alloc, self.max_alloc),
            "  trailing bytes: %d" % len(self.extra)])


def build_mz(module: bytes, relocs=(), cs=0, ip=0, ss=0, sp=0, min_alloc=0, max_alloc=0xFFFF,
             header_paras=None, extra: bytes = b"") -> bytes:
    """Build a minimal MZ file (used for tests and tooling)."""
    n = len(relocs)
    need = 28 + 4 * n
    hp = header_paras or ((need + 15) // 16)
    hdr_size = hp * 16
    total = hdr_size + len(module)
    pages, last = divmod(total, 512)
    if last:
        pages += 1
    head = struct.pack(HEADER_FMT, b"MZ", last, pages, n, hp, min_alloc, max_alloc,
                       ss, sp, 0, ip, cs, 28, 0)
    table = b"".join(struct.pack("<HH", o, s) for o, s in relocs)
    return (head + table).ljust(hdr_size, b"\0") + module + extra
