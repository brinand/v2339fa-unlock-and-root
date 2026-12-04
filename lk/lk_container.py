#!/usr/bin/env python3
"""Split an MTK LK container (the lk partition image) into its sub-images and list strings.

usage: python -I lk_container.py <lk-image> <out-dir> [--strings REGEX]
Writes <out-dir>/<name>.bin for every sub-image (payload only) and prints the 512-byte headers.
Nothing is executed; the image is only read.
"""
import hashlib
import os
import re
import struct
import sys

MAGIC, EXT_MAGIC, HDR = 0x58881688, 0x58891689, 512


def parse(img):
    off, out = 0, []
    while off + HDR <= len(img):
        magic, dsize, name = struct.unpack_from("<II32s", img, off)
        if magic != MAGIC:
            break
        maddr, mode, ext_magic = struct.unpack_from("<III", img, off + 40)
        hdr_version, img_type, img_list_end, align_size = struct.unpack_from("<QQQQ", img, off + 52)
        name = name.split(b"\x00")[0].decode("ascii", "replace")
        out.append(dict(off=off, name=name, dsize=dsize, maddr=maddr, mode=mode, ext_magic=ext_magic,
                        hdr_version=hdr_version, img_type=img_type, img_list_end=img_list_end,
                        align_size=align_size, payload=img[off + HDR:off + HDR + dsize]))
        off += HDR + dsize
        # the certificate follows the payload; the next header starts at the next 4-byte boundary after it
        nxt = img.find(struct.pack("<I", MAGIC), off, off + 4096)
        out[-1]["cert_bytes"] = (nxt - off) if nxt != -1 else len(img) - off
        if nxt == -1:
            break
        off = nxt
    return out


def main():
    img = open(sys.argv[1], "rb").read()
    outdir = sys.argv[2]
    os.makedirs(outdir, exist_ok=True)
    parts = parse(img)
    print("%s: %d B, %d sub-image(s), parsed up to 0x%x" % (os.path.basename(sys.argv[1]), len(img), len(parts), sum(HDR + p["dsize"] + p["cert_bytes"] for p in parts)))
    for p in parts:
        path = os.path.join(outdir, p["name"] + ".bin")
        open(path, "wb").write(p["payload"])
        print("  %-13s hdr@0x%-7x payload %8d B  maddr=0x%08x mode=%d ext_magic=0x%08x hdr_version=%d img_type=%d list_end=%d align=%d cert+pad=%d  sha256=%s" % (
            p["name"], p["off"], p["dsize"], p["maddr"], p["mode"], p["ext_magic"], p["hdr_version"], p["img_type"],
            p["img_list_end"], p["align_size"], p["cert_bytes"], hashlib.sha256(p["payload"]).hexdigest()[:16]))
    if "--strings" in sys.argv:
        rx = re.compile(sys.argv[sys.argv.index("--strings") + 1].encode(), re.I)
        for p in parts:
            for m in re.finditer(rb"[\x20-\x7e]{4,}", p["payload"]):
                if rx.search(m.group(0)):
                    print("%-13s +0x%-7x %s" % (p["name"], m.start(), m.group(0).decode("ascii")))


if __name__ == "__main__":
    main()
