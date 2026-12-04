#!/usr/bin/env python3
"""lk_bxref.py — list branch/call sites (B, BL, B.cond, CBZ/CBNZ, TBZ/TBNZ) that target given offsets
inside the LK sub-image, and data words holding 0xoffset (relative tables).

usage: python -I lk_bxref.py <lk.img> <offset>[,<offset>...]
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I drops the script directory

import capstone

import lk_strxref as x


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    lk = x.load(sys.argv[1])
    targets = [int(a, 16) for a in sys.argv[2].split(",")]
    tset = set(targets)
    for ins in x.disasm_all(lk):
        if ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_CALL):
            try:
                if ins.operands[-1].type == capstone.arm64.ARM64_OP_IMM and ins.operands[-1].imm in tset:
                    print("branch  -> 0x%06x from 0x%06x  %s %s" % (ins.operands[-1].imm, ins.address, ins.mnemonic, ins.op_str))
            except Exception:
                pass
    words = struct.unpack_from("<%dI" % (len(lk) // 4), lk)
    for t in targets:
        for i, w in enumerate(words):
            if w == t:
                print("word    == 0x%06x at 0x%06x   (neighbours: %s)" % (
                    t, i * 4, " ".join("%08x" % v for v in words[max(0, i - 4):i + 6])))


if __name__ == "__main__":
    main()
