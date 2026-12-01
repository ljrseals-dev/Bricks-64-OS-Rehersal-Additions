"""exhume_clean - clean-room codecs written from public specifications.

Sources: RFC 4648 (Base64), RFC 1951 (DEFLATE), RFC 1950 (zlib), RFC 1952 (gzip),
the public description of LZSS, and plain run-length encoding. No third-party code consulted.
"""
from .b64 import b64decode, b64encode
from .rle import rle_encode, rle_decode
from .lzss import lzss_compress, lzss_decompress
from .deflate import deflate, zlib_compress, gzip_compress
from .mz import MZExe, MZError
from .omf import Module as OMFModule, OMFError
from .inflate import inflate, zlib_decompress, gzip_decompress, InflateError

__all__ = ["b64decode", "b64encode", "rle_encode", "rle_decode", "lzss_compress",
           "lzss_decompress", "MZExe", "MZError", "OMFModule", "OMFError", "deflate", "zlib_compress", "gzip_compress", "inflate", "zlib_decompress", "gzip_decompress", "InflateError"]
