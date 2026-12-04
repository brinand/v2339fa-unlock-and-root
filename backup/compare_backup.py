#!/usr/bin/env python3
"""Relate the backed-up partitions to the local firmware package (BSP), for the backup manifest.

usage: python -I compare_backup.py <backup-dir> <bsp-dir>
Prints, for every backed-up partition, its relation to the package images (equal /
prefix-equal with an all-0x00 or all-0xFF tail / different, first differing offset), then
decodes what the unlock route has to reason about: AVB footers (build identity of each slot),
misc (A/B slot metadata), seccfg, and the preloader placement in the raw boot LUs.
Images are only read, never executed.
"""
import hashlib
import os
import struct
import sys
import zlib


def tail_kind(img, n):
    t = img[n:]
    if not t:
        return "exact-size"
    if t.count(0) == len(t):
        return "tail-zero"
    if t.count(0xFF) == len(t):
        return "tail-FF"
    return "tail-data"


def relate(name, img, bsp_name, bsp):
    if img == bsp:
        return "%-22s == %-34s equal (%d B)" % (name, bsp_name, len(img))
    if len(bsp) <= len(img) and img[:len(bsp)] == bsp:
        return "%-22s == %-34s prefix-equal, image %d B, partition %d B, %s" % (
            name, bsp_name, len(bsp), len(img), tail_kind(img, len(bsp)))
    n = min(len(img), len(bsp))
    off = next((i for i in range(n) if img[i] != bsp[i]), n)
    return "%-22s != %-34s different at 0x%x (image %d B, partition %d B)" % (name, bsp_name, off, len(bsp), len(img))


def find_all(hay, needle, limit=8):
    out, i = [], hay.find(needle)
    while i != -1 and len(out) < limit:
        out.append(i)
        i = hay.find(needle, i + 1)
    return out


def nz_runs(x, bs=4096):
    """Ranges (start, end) of 4K blocks that are not all zero."""
    runs, start = [], None
    for i in range(0, len(x), bs):
        on = any(x[i:i + bs])
        if on and start is None:
            start = i
        if not on and start is not None:
            runs.append((start, i))
            start = None
    if start is not None:
        runs.append((start, len(x)))
    return runs


def avb_footer(img):
    """(original_image_size, vbmeta_offset, vbmeta_size) of the footer at the end of the image data."""
    used = len(img.rstrip(b"\x00"))
    p = img.rfind(b"AVBf")
    if p == -1 or p + 64 > used + 28:
        return None
    return struct.unpack(">QQQ", img[p + 12:p + 36])


def avb_props(vb):
    """(rollback, flags, location, [(key, value)]) of an AvbVBMetaImageHeader; properties are key, NUL, value."""
    auth = struct.unpack_from(">Q", vb, 12)[0]
    desc_off, desc_size = struct.unpack_from(">QQ", vb, 96)
    rollback, = struct.unpack_from(">Q", vb, 112)
    flags, loc = struct.unpack_from(">II", vb, 120)
    out, p, end = [], 256 + auth + desc_off, 256 + auth + desc_off + desc_size
    while p + 16 <= end:
        tag, nbf = struct.unpack_from(">QQ", vb, p)
        if tag == 0:
            kl, vl = struct.unpack_from(">QQ", vb, p + 16)
            key = vb[p + 32:p + 32 + kl]
            v0 = p + 32 + kl + (1 if vb[p + 32 + kl:p + 32 + kl + 1] == b"\x00" else 0)
            out.append((key.decode("ascii", "replace"), vb[v0:v0 + vl].decode("ascii", "replace")))
        p += 16 + nbf
    return rollback, flags, loc, out


def main():
    bdir, bspdir = sys.argv[1], sys.argv[2]

    def rd(n):
        p = os.path.join(bdir, n + ".img")
        return open(p, "rb").read() if os.path.exists(p) else None

    cache = {}

    def bsp(f):
        if f not in cache:
            cache[f] = open(os.path.join(bspdir, f), "rb").read()
        return cache[f]

    # package images small enough to be compared whole
    names = sorted(f for f in os.listdir(bspdir)
                   if f.lower().endswith((".img", ".bin"))
                   and 0 < os.path.getsize(os.path.join(bspdir, f)) <= 64 << 20)
    print("package: %s" % bspdir)
    print("package images compared (<= 64 MiB): %d" % len(names))
    print()
    print("== A/B partitions against the slot-less package images")
    handled = set()
    pairs = [
        ("lk_a", "lk.img"), ("lk_b", "lk.img"),
        ("boot_a", "boot.img"), ("boot_b", "boot.img"),
        ("init_boot_a", "init_boot.img"), ("init_boot_b", "init_boot.img"),
        ("vendor_boot_a", "vendor_boot.img"), ("vendor_boot_b", "vendor_boot.img"),
        ("dtbo_a", "dtbo.img"), ("dtbo_b", "dtbo.img"),
        ("vbmeta_a", "vbmeta.img"), ("vbmeta_b", "vbmeta.img"),
        ("vbmeta_system_a", "vbmeta_system.img"), ("vbmeta_system_b", "vbmeta_system.img"),
        ("vbmeta_vendor_a", "vbmeta_vendor.img"), ("vbmeta_vendor_b", "vbmeta_vendor.img"),
        ("vbmeta_vgc_a", "vbmeta_vgc.img"), ("vbmeta_vgc_b", "vbmeta_vgc.img"),
        ("preloader_raw_a", "preloader_k6989v1_64.bin"), ("preloader_raw_b", "preloader_k6989v1_64.bin"),
        ("preloader_raw_a", "preloader.img"), ("preloader_raw_b", "preloader.img"),
        ("sda", "preloader_k6989v1_64.bin"), ("sdb", "preloader_k6989v1_64.bin"), ("sdd", "preloader_k6989v1_64.bin"),
    ]
    for name, bsp_name in pairs:
        img = rd(name)
        if img is None or not os.path.exists(os.path.join(bspdir, bsp_name)):
            continue
        print(relate(name, img, bsp_name, bsp(bsp_name)))
        handled.add(name)

    # vbmeta_oem: the package carries one generic and many carrier-specific images
    for name in ("vbmeta_oem_a", "vbmeta_oem_b"):
        img = rd(name)
        if img is None:
            continue
        hits = []
        for f in names:
            if f.startswith("vbmeta_oem"):
                b = bsp(f)
                if img[:len(b)] == b:
                    hits.append("%s%s" % (f, "" if len(b) == len(img) else " (prefix, %d/%d B)" % (len(b), len(img))))
        print("%-22s vbmeta_oem* (%d B): %s" % (name, len(img), "; ".join(hits) if hits else "no byte-equal image in the package"))
        handled.add(name)

    print()
    print("== every other dump: content, and any package image that equals it or is a prefix of it")
    for f in sorted(os.listdir(bdir)):
        if not f.endswith(".img") or f[:-4] in handled:
            continue
        img = open(os.path.join(bdir, f), "rb").read()
        used = len(img.rstrip(b"\x00"))
        hits = [n for n in names if len(bsp(n)) <= len(img) and img[:len(bsp(n))] == bsp(n)]
        print("%-22s %11d B, non-zero bytes %10d, last one at 0x%-9x %s" % (
            f[:-4], len(img), len(img) - img.count(0), used - 1 if used else 0,
            "== " + "; ".join(hits) if hits else "(no package image is a prefix of it)"))

    print()
    print("== AVB: footer vbmeta of the boot-chain images (the fingerprint names the build of each slot)")
    for n in ("boot_a", "boot_b", "init_boot_a", "init_boot_b", "vendor_boot_a", "vendor_boot_b",
              "pvmfw_a", "pvmfw_b", "dtbo_a", "dtbo_b", "tee_a", "tee_b"):
        img = rd(n)
        if img is None:
            continue
        f = avb_footer(img)
        if not f:
            print("%-13s no AVB footer in the image" % n)
            continue
        orig, off, size = f
        rollback, flags, loc, props = avb_props(img[off:off + size])
        fps = [v for k, v in props if k.endswith("fingerprint")]
        print("%-13s image %d B + vbmeta %d B: rollback=%d flags=%d loc=%d %s" % (
            n, orig, size, rollback, flags, loc, fps[0] if fps else "(no fingerprint property)"))
    print("AVB flags: bit0 = verification disabled, bit1 = hashtree disabled")

    print()
    print("== AVB: chained vbmeta partitions (header fields)")
    for n in ("vbmeta_a", "vbmeta_b", "vbmeta_system_a", "vbmeta_system_b", "vbmeta_vendor_a", "vbmeta_vendor_b",
              "vbmeta_oem_a", "vbmeta_oem_b"):
        img = rd(n)
        if img is None:
            continue
        rollback, flags, loc, props = avb_props(img)
        print("%-16s rollback=%d flags=%d loc=%d property descriptors=%d" % (n, rollback, flags, loc, len(props)))

    print()
    print("== misc: bootloader_message + A/B bootloader_control (AOSP layout, 32 bytes at 0x800)")
    m = rd("misc")
    if m:
        print("bootloader_message: command=%r status=%r recovery=%r; bytes 0..0x800 all zero: %s" % (
            m[0:32].split(b"\x00")[0], m[32:64].split(b"\x00")[0], m[64:128].split(b"\x00")[0], not any(m[:0x800])))
        print("misc non-zero 4K blocks: %s" % (", ".join("0x%x-0x%x" % r for r in nz_runs(m)) or "none"))
        bc = m[0x800:0x820]
        magic, crc = struct.unpack_from("<I", bc, 4)[0], struct.unpack_from("<I", bc, 28)[0]
        print("bootloader_control raw: %s" % bc.hex())
        print("  slot_suffix=%r magic=0x%08x major=%d minor=%d bits@10=0x%04x crc32_le=0x%08x (%s)" % (
            bc[0:4].split(b"\x00")[0].decode("ascii", "replace"), magic, bc[8], bc[9], struct.unpack_from("<H", bc, 10)[0],
            crc, "ok" if crc == (zlib.crc32(bc[:28]) & 0xffffffff) else "MISMATCH"))
        for i in range(2):
            b0, b1 = bc[12 + 2 * i], bc[13 + 2 * i]
            print("  slot_info[%d] (bytes %d,%d = %02x %02x): priority=%d tries_remaining=%d successful_boot=%d verity_corrupted=%d" % (
                i, 12 + 2 * i, 13 + 2 * i, b0, b1, b0 & 0xF, (b0 >> 4) & 0x7, (b0 >> 7) & 1, b1 & 1))

    print()
    print("== seccfg (MTK layout: magic, version, size, three u32, end magic, then 32 bytes of hash)")
    s = rd("seccfg")
    if s:
        u = lambda o: struct.unpack_from("<I", s, o)[0]
        print("header[0:28] = %s" % s[:28].hex())
        print("  magic=%r version=%d size=%d u32@0x0C=%d u32@0x10=%d u32@0x14=%d end=%r" % (
            s[0:4], u(4), u(8), u(0x0C), u(0x10), u(0x14), s[0x18:0x1C]))
        h = hashlib.sha256(s[:28]).hexdigest()
        print("  bytes[0x1C:0x3C] = %s" % s[0x1C:0x3C].hex())
        print("  sha256(header[0:28]) = %s: %s" % (
            h, "equals bytes[28:60]" if s[28:60].hex() == h else "does NOT equal bytes[28:60] (the hash is not a plain SHA-256 of the header)"))
        print("  further non-zero bytes: %s" % (", ".join("0x%x(%02x)" % (i, s[i]) for i in range(0x3C, 0x400) if s[i]) or "none below 0x400"))

    print()
    print("== preloader placement in the raw boot LUs (preloader_raw_a/b = dm-linear 'pl_a'/'pl_b' over sda/sdb)")
    a, b = rd("preloader_raw_a"), rd("preloader_raw_b")
    sa, sb, sd = rd("sda"), rd("sdb"), rd("sdd")
    for n, x in (("sda", sa), ("sdb", sb), ("sdd", sd)):
        if x is not None:
            print("%s: %d B, non-zero 4K blocks: %s, first 8 bytes %r" % (
                n, len(x), ", ".join("0x%x-0x%x" % r for r in nz_runs(x)) or "none", x[:8]))
    pi = bsp("preloader.img") if os.path.exists(os.path.join(bspdir, "preloader.img")) else None
    for slot, p, raw in (("a", a, sa), ("b", b, sb)):
        if p is None or raw is None:
            continue
        print("preloader_raw_%s == s%s[0x1000:0x%x]: %s" % (slot, slot, 0x1000 + len(p), raw[0x1000:0x1000 + len(p)] == p))
        if pi is not None:
            print("s%s[0:%d] == preloader.img: %s" % (slot, len(pi), raw[:len(pi)] == pi))
    if sa is not None and sb is not None and pi is not None:
        print("sda[0:4096] == sdb[0:4096] == preloader.img[0:4096]: %s (4 KiB header starting %r)" % (
            sa[:4096] == sb[:4096] == pi[:4096], sa[:8]))
    if sd is not None:
        print("sdd: device provisioning data in its first 4 KiB block (serial number etc.), device-unique")
    if a is not None and b is not None:
        off = next((i for i in range(min(len(a), len(b))) if a[i] != b[i]), len(a))
        same = sum(1 for i in range(0, len(a), 4096) if a[i:i + 4096] == b[i:i + 4096])
        print("preloader_raw_a vs preloader_raw_b: first difference at 0x%x; identical 4K blocks: %d of %d" % (off, same, len(a) // 4096))


if __name__ == "__main__":
    main()
