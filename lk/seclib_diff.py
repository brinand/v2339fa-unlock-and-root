#!/usr/bin/env python3
"""seclib_diff.py — find where (and whether) a function's code from one AArch64 image occurs in another.

usage: python -I seclib_diff.py <src.bin> <dst.bin> <src_off:len> [...]
Each instruction is masked so that PC-relative immediates (B/BL, B.cond, CBZ/TBZ, ADRP/ADR, LDR-literal)
and register operands of ADRP/ADR do not count; the remaining opcode bits are compared. A match therefore
means "same instruction sequence", which for independently linked copies of the same source is what we
want to know. Read-only; nothing is executed.
"""
import struct
import sys

PC_REL = (0x14000000, 0xFC000000), (0x54000000, 0xFF00001F), (0x34000000, 0xFF00001F), \
         (0x36000000, 0xFF00001F), (0x90000000, 0x9F00001F), (0x10000000, 0x9F00001F), \
         (0x18000000, 0xFF00001F), (0x58000000, 0xFF00001F), (0x10000000, 0xFC000000)


def mask(w):
    for sig, m in PC_REL:
        if (w & m) == sig:
            return w & m
    return w


def masked(d, off, n):
    return [mask(struct.unpack_from("<I", d, off + 4 * i)[0]) for i in range(n)]


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    src = open(sys.argv[1], "rb").read()
    dst = open(sys.argv[2], "rb").read()
    dm = [mask(w) for (w,) in struct.iter_unpack("<I", dst[:len(dst) & ~3])]
    for spec in sys.argv[3:]:
        off, ln = (int(x, 0) for x in spec.split(":"))
        sm = masked(src, off, ln // 4)
        hits = []
        for i in range(0, len(dm) - len(sm) + 1):
            if dm[i:i + len(sm)] == sm:
                hits.append(i * 4)
        # longest prefix that matches somewhere (to gauge "same function, different tail")
        best = 0
        for n in (len(sm), len(sm) // 2, len(sm) // 4, 16, 8):
            if n <= best:
                continue
            pref = sm[:n]
            if any(dm[i:i + n] == pref for i in range(0, len(dm) - n + 1)):
                best = n
                break
        print("src +0x%-6x len %-5d  full-sequence hits in dst: %s  | longest matching prefix: %d insns" % (
            off, ln, [hex(h) for h in hits] or "none", best))


if __name__ == "__main__":
    main()
