# exhume_clean

Dependency-free, clean-room codecs for research and education.

| Module | Does |
|---|---|
| `b64` | Base64 encode and decode (RFC 4648), standard and URL-safe, strict mode |
| `rle` | Run-length encode and decode |
| `lzss` | LZSS compress and decompress (4096-byte window, matches 3..18) |
| `inflate` | DEFLATE, zlib and gzip decompression, with Adler-32 and CRC-32 checks |
| `mz` | DOS MZ EXE parser: header, relocations, load module, relocated image |
| `omf` | OMF object-file reader: records, checksums, segments, publics, externs, LEDATA, FIXUPP (threads and fixups) |
| `deflate` | DEFLATE, zlib and gzip compression (LZ77 hash chains; picks stored, fixed or dynamic Huffman per block) |

## Use

```python
from exhume_clean import b64decode, inflate, zlib_decompress
raw = b64decode(open("blob.b64").read())
data = zlib_decompress(raw)
```

Command line:

```
python3 -m exhume_clean b64d  in.txt out.bin
python3 -m exhume_clean b64e  in.bin out.txt
python3 -m exhume_clean mzinfo prog.exe info.txt   # also: omfinfo
python3 -m exhume_clean zlib  in.z   out.bin     # also: inflate, gunzip, unrle, unlzss
```

## Test

```
python3 -W error -m unittest discover -s tests -v
```

Tests compare against Python's standard `base64`, `zlib` and `gzip` across all compression levels,
stored, fixed and dynamic Huffman blocks, and corrupted input.

## Notes

- The MZ and OMF parsers cover the common 16-bit records and header fields. 32-bit OMF records (LEDATA32, PUBDEF32, FIXUPP32, SEGDEF32) are kept raw.
- They parse structure only. They do not disassemble or decompile anything.

- The LZSS bit layout is a common convention, not a standard. Streams from other LZSS tools may differ.
- The compressor is greedy (no lazy matching), so output is close to but not always as small as zlib level 9.
- Corrupt input raises `ValueError` (`InflateError` for DEFLATE).
- See `CLEAN-ROOM.md` for sources and boundaries.
