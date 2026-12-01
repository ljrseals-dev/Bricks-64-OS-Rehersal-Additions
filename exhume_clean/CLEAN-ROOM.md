# Clean-room statement

Every module in `exhume_clean/` was written from public specifications and general
algorithm descriptions only.

| Module | Source used |
|---|---|
| `b64.py` | RFC 4648 (Base64, URL-safe variant, section 3.5 canonical checks) |
| `rle.py` | The public PackBits-style run-length framing convention |
| `lzss.py` | The published description of LZSS (Storer and Szymanski, 1982); the 12/4-bit layout is this project's own choice |
| `deflate.py` | RFC 1951 sections 3.2.1-3.2.7, plus the textbook Huffman algorithm and LZ77 |
| `mz.py` | The publicly documented DOS EXE header layout (28-byte header, relocation table, page-based size) |
| `omf.py` | The public Intel/Microsoft OMF record format (type, length, body, checksum; index and counted-string encodings, and the FIXUPP THREAD/FIXUP subrecord layout) |
| `inflate.py` | RFC 1951 (DEFLATE), RFC 1950 (zlib), RFC 1952 (gzip) |

## What was not consulted

- No source code from Borland, borland-reborn, Exhume, zlib, or any other implementation.
- Python's `zlib`, `gzip` and `base64` appear **only in the tests**, as independent references to check output against.

## Boundaries

- The parsers were tested only on synthetic files built in the test code, not on any real Borland binary.
- This package does not decompile or reproduce any compiler's output. Byte-matching decompilation is
  covered by the separate Exhume toolkit.
- Reading a program's published executable is not covered by this statement; it applies to the code in this folder.

## Licence

MIT for this package. It grants no rights in any third-party software or data you may decode with it.
