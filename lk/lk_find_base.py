#!/usr/bin/env python3
"""lk_find_base.py — find the load address of an MTK LK sub-image payload.

usage: python -I lk_find_base.py <lk-payload.bin> [payload2.bin ...]
An ADRP+ADD pair addresses a string only when the payload is placed at its true load address:
the low 12 bits of the base decide every target offset, the upper bits come from absolute
pointers stored in the image. The image is only read.
"""
import collections
import struct
import sys

import capstone
from capstone import arm64 as A

n_print = lambda d, i: 0 <= i < len(d) and 0x20 <= d[i] < 0x7e


def string_start(d, i):
    return 0 <= i < len(d) and n_print(d, i) and (i == 0 or d[i - 1] == 0)


def adrp_add_pairs(d):
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    pairs, last, pos, total = [], {}, 0, 0
    while pos + 4 <= len(d):
        stopped = None
        for insn in md.disasm(d[pos:], pos):
            stopped = insn.address + 4
            total += 1
            ops, m = insn.operands, insn.mnemonic
            if m == "adrp" and len(ops) == 2:
                last[ops[0].reg] = (insn.address, ops[1].imm - (insn.address & ~0xFFF))
            elif m == "add" and len(ops) == 3 and ops[1].type == A.ARM64_OP_REG and ops[2].type == A.ARM64_OP_IMM \
                    and ops[1].reg in last and ops[1].reg == ops[0].reg and insn.address - last[ops[1].reg][0] <= 24:
                pairs.append(last[ops[1].reg] + (ops[2].imm,))
            elif ops and ops[0].type == A.ARM64_OP_REG and not (
                    m in ("b", "bl", "br", "blr", "ret", "cmp", "cmn", "tst", "ccmp", "ccmn")
                    or m.startswith(("b.", "cb", "tb", "st"))):
                last.pop(ops[0].reg, None)  # the register is overwritten by something else
        if stopped is None:
            pos += 4
        else:
            pos = stopped
    return pairs, total


def main():
    for path in sys.argv[1:]:
        d = open(path, "rb").read()
        pairs, total = adrp_add_pairs(d)
        best = []
        for low in range(4096):
            hits = sum(1 for pc, page, add in pairs if string_start(d, pc - ((low + pc) & 0xFFF) + page + add))
            best.append((hits, low))
        best.sort(reverse=True)
        hits, low = best[0]
        print("%s: %d B, %d instructions decoded, %d ADRP+ADD pairs" % (path, len(d), total, len(pairs)))
        print("  low 12 bits of the base: 0x%03x gives %d string-start targets (%.0f%% of pairs); runner-up %s" % (
            low, hits, 100.0 * hits / max(1, len(pairs)), ", ".join("0x%03x=%d" % (l, h) for h, l in best[1:4])))
        # absolute 8-byte pointers stored in the image decide the upper bits
        ptrs = [v for o in range(0, len(d) - 7, 4) for (v,) in [struct.unpack_from("<Q", d, o)] if 0x40000000 <= v < 0x60000000]
        hist = collections.Counter(v >> 20 for v in ptrs)
        print("  absolute pointers in 0x40000000..0x60000000: %d; top upper bits (>>20): %s" % (
            len(ptrs), ", ".join("0x%x00000 x%d" % (k, c) for k, c in hist.most_common(6))))
        cands = sorted({(v >> 20) << 20 for v in ptrs} | {0x40000000, 0x45000000, 0x46000000, 0x4FF00000, 0x50000000})
        scores = []
        for hi in cands:
            base = hi + low
            ok = sum(1 for v in ptrs if base <= v < base + len(d) and (string_start(d, v - base) or (v - base) % 4 == 0 and v - base < 0x300000))
            scores.append((ok, base))
        scores.sort(reverse=True)
        print("  candidate bases: %s" % ", ".join("0x%x (%d pointers land in the image)" % (b, o) for o, b in scores[:5]))


if __name__ == "__main__":
    main()
