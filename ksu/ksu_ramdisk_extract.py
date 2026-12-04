#!/usr/bin/env python3
"""Extract selected cpio entries from an init_boot ramdisk into an output
directory (PC side, read-only on the image)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ksu_ramdisk_list import read_stream, lz4_legacy_decompress  # noqa: E402


def walk(c):
    off = 0
    while off + 110 <= len(c) and c[off:off + 6] == b"070701":
        f = lambda i: int(c[off + 6 + 8 * i: off + 14 + 8 * i], 16)
        fsize = f(6)
        namesize = f(11)
        name = c[off + 110: off + 110 + namesize - 1].decode()
        hdr_end = off + 110 + namesize
        data_off = (hdr_end + 3) & ~3
        yield name, c[data_off: data_off + fsize]
        off = (data_off + fsize + 3) & ~3
        if name == "TRAILER!!!":
            break


if __name__ == "__main__":
    img, outdir = sys.argv[1], sys.argv[2]
    want = set(sys.argv[3:])
    os.makedirs(outdir, exist_ok=True)
    c, _, _ = lz4_legacy_decompress(read_stream(img))
    for name, data in walk(c):
        if name in want:
            p = os.path.join(outdir, name.replace("/", "_"))
            with open(p, "wb") as fh:
                fh.write(data)
            print("wrote %s (%d bytes)" % (p, len(data)))
            if len(data) < 256:
                print("  content: %r" % data)
