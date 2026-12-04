#!/usr/bin/env python3
"""Decompress an init_boot ramdisk (lz4_legacy / gzip / other) and list the
cpio (newc) entries it contains.  Read-only, PC side."""
import hashlib
import io
import struct
import sys
import zlib

import lz4.frame  # provided by the lz4 wheel

PAGE = 4096


def read_stream(path):
    d = open(path, "rb").read()
    ramdisk_size = struct.unpack_from("<I", d, 12)[0]
    return d[PAGE:PAGE + ramdisk_size]


def lz4_legacy_decompress(buf):
    """lz4 legacy: magic 02 21 4c 18, then blocks of u32 size + lz4 block data.
    The blocks carry no uncompressed size; GKI uses one 8 MiB-max block, and
    python-lz4 zero-pads to the given size, so strip the trailing padding."""
    out = bytearray()
    assert buf[:4] == b"\x02\x21\x4c\x18"
    off = 4
    nblocks = 0
    import lz4.block
    while off + 4 <= len(buf):
        (bsz,) = struct.unpack_from("<I", buf, off)
        if bsz == 0 or bsz > 0x800000:
            break
        off += 4
        blk = lz4.block.decompress(buf[off:off + bsz], uncompressed_size=0x800000)
        blk = blk.rstrip(b"\x00")
        out += blk
        off += bsz
        nblocks += 1
    return bytes(out), nblocks, off


def list_cpio(c, show=True):
    off = 0
    entries = []
    while off + 110 <= len(c):
        if c[off:off + 6] != b"070701":
            break
        f = lambda i: int(c[off + 6 + 8 * i: off + 14 + 8 * i], 16)
        ino, mode, uid, gid, nlink, mtime, fsize = (f(i) for i in range(7))
        namesize = f(11)
        name = c[off + 110: off + 110 + namesize - 1].decode(errors="replace")
        hdr_end = off + 110 + namesize
        data_off = (hdr_end + 3) & ~3
        data = c[data_off: data_off + fsize]
        entries.append((name, mode, fsize, hashlib.sha256(data).hexdigest()[:16], uid, gid))
        if show:
            print("  %-48s mode=%o uid=%d gid=%d size=%d sha256=%s" % (name, mode, uid, gid, fsize, entries[-1][3]))
        off = (data_off + fsize + 3) & ~3
        if name == "TRAILER!!!":
            break
    return entries, off


if __name__ == "__main__":
    for p in sys.argv[1:]:
        buf = read_stream(p)
        if buf[:4] == b"\x02\x21\x4c\x18":
            c, nb, end = lz4_legacy_decompress(buf)
            print("== %s ramdisk=%d lz4_legacy blocks=%d consumed=%d cpio=%d" % (p, len(buf), nb, end, len(c)))
        elif buf[:2] == b"\x1f\x8b":
            c = zlib.decompress(buf, 31)
            print("== %s ramdisk=%d gzip cpio=%d" % (p, len(buf), len(c)))
        else:
            print("== %s unknown compression %s" % (p, buf[:8].hex()))
            continue
        entries, off = list_cpio(c)
        # concatenated archives (TRAILER followed by another 070701)
        while off + 110 <= len(c) and c[off:off + 6] == b"070701":
            print("  -- concatenated cpio at %d" % off)
            entries2, consumed = list_cpio(c[off:])
            entries += entries2
            off += consumed
        print("  total entries=%d" % len(entries))
