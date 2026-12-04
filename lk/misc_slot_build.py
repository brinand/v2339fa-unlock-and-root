#!/usr/bin/env python3
"""misc_slot_build.py — build a misc partition image that makes the other slot active and requests
fastboot on the next boot. Offline only.

usage: python -I misc_slot_build.py <misc_backup.img> <out.img> [--fastboot] [--target b]

bootloader_control (offset 0x800, 32 bytes, magic BCAB) is edited in place: target slot =
priority 15 / tries 7 / successful 0, the other slot keeps its successful flag and gets priority 14;
the CRC-32 over the first 28 bytes is recomputed. With --fastboot the BCB command (offset 0) is set
to "boot-fastboot". Everything else in the image is left byte-identical to the backup.
"""
import hashlib
import struct
import sys
import zlib

BCB_COMMAND = 0x000
BOOTCTRL = 0x800
MAGIC = 0x42414342


def parse(d):
    bc = d[BOOTCTRL:BOOTCTRL + 0x20]
    magic, = struct.unpack_from("<I", bc, 4)
    crc, = struct.unpack_from("<I", bc, 0x1C)
    slots = []
    for i in range(4):
        b0, b1 = bc[0x0C + 2 * i], bc[0x0D + 2 * i]
        slots.append((b0 & 0xF, (b0 >> 4) & 7, b0 >> 7, b1 & 1))
    return dict(suffix=bc[:4].rstrip(b"\0").decode("latin1"), magic=magic, version=bc[8],
                nb_slot=bc[9] & 7, slots=slots, crc=crc, crc_ok=(zlib.crc32(bc[:0x1C]) & 0xFFFFFFFF) == crc,
                command=d[BCB_COMMAND:BCB_COMMAND + 32].rstrip(b"\0"))


def describe(p):
    return "suffix=%r magic=%08x v%d nbslot=%d crc=%08x(%s) cmd=%r slots(prio,tries,ok,verity)=%s" % (
        p["suffix"], p["magic"], p["version"], p["nb_slot"], p["crc"], "ok" if p["crc_ok"] else "BAD",
        p["command"], p["slots"])


def build(d, target="b", fastboot=True):
    p = parse(d)
    if p["magic"] != MAGIC or p["nb_slot"] != 2 or not p["crc_ok"]:
        raise SystemExit("source is not a valid bootloader_control: " + describe(p))
    out = bytearray(d)
    idx = {"a": 0, "b": 1}[target]
    other = 1 - idx
    base = BOOTCTRL + 0x0C
    b_other = out[base + 2 * other]
    out[base + 2 * idx] = 15 | (7 << 4)                    # priority 15, tries 7, not successful
    out[base + 2 * other] = (b_other & 0xF0) | 14          # priority 14, tries/successful unchanged
    crc = zlib.crc32(bytes(out[BOOTCTRL:BOOTCTRL + 0x1C])) & 0xFFFFFFFF
    struct.pack_into("<I", out, BOOTCTRL + 0x1C, crc)
    if fastboot:
        out[BCB_COMMAND:BCB_COMMAND + 32] = b"boot-fastboot".ljust(32, b"\0")
    return bytes(out)


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    args = sys.argv[1:]
    target = args[args.index("--target") + 1] if "--target" in args else "b"
    d = open(args[0], "rb").read()
    out = build(d, target, "--no-fastboot" not in args)
    open(args[1], "wb").write(out)
    print("source :", describe(parse(d)))
    print("output :", describe(parse(out)))
    print("written %s size %d sha256 %s" % (args[1], len(out), hashlib.sha256(out).hexdigest()))


if __name__ == "__main__":
    main()
