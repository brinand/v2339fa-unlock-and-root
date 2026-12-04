#!/usr/bin/env python3
"""lk_strxref.py — find AArch64 code sites that form the address of a string (or any byte offset)
inside the LK sub-image of an lk container: ADR, ADRP+ADD, ADRP+LDR(literal). The base register
produced by ADRP is followed with capstone's register-write information until it is overwritten.

usage: python -I lk_strxref.py <lk.img> <text> [<text>...]        (text matched as ASCII substring)
       python -I lk_strxref.py <lk.img> --offset 0xb04c9 [0x...]
Prints, per string offset: image offset, text, referencing instructions as (adrp-site kind@use-site).
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I drops the script directory

import capstone

import pl_verify_emu as m

FOLLOW = 2000      # functions here keep one page base register alive across hundreds of instructions


def load(path):
    d = open(path, "rb").read()
    info = m.parse_container(d)["lk"]
    return d[info["hdr"] + 0x200:info["hdr"] + 0x200 + info["dsize"]]


def disasm_all(lk):
    """capstone stops at the first undecodable word (data inside the text): restart after it."""
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    off = 0
    end = len(lk) // 4 * 4
    while off < end:
        last = off
        for ins in md.disasm(lk[off:end], off):
            last = ins.address + ins.size
            yield ins
        off = last + 4 if last == off else last      # force a skip when nothing was decoded


NOWRITE = ("cmp", "cmn", "tst", "ccmp", "ccmn", "fcmp", "fcmpe", "fccmp", "fccmpe", "b.", "cb", "tb",
           "st", "prfm", "nop", "ret", "br", "blr")


def xrefs(lk, targets):
    insns = list(disasm_all(lk))
    res = {t: [] for t in targets}
    for i, ins in enumerate(insns):
        if ins.mnemonic not in ("adrp", "adr"):
            continue
        try:
            rd = ins.operands[0].reg
            page = ins.operands[1].imm
        except Exception:
            continue
        if ins.mnemonic == "adr":
            if page in res:
                res[page].append((ins.address, "adr", ins.address))
            continue
        rdname = ins.reg_name(rd)
        for j in range(i + 1, min(i + FOLLOW, len(insns))):
            n = insns[j]
            ops = n.operands
            if n.mnemonic == "add" and len(ops) == 3 and ops[1].type == capstone.arm64.ARM64_OP_REG \
                    and ops[1].reg == rd and ops[2].type == capstone.arm64.ARM64_OP_IMM:
                t = page + ops[2].imm
                if t in res:
                    res[t].append((ins.address, "add", n.address))
                if ops[0].reg == rd:
                    page = t
            elif n.mnemonic.startswith("ldr") and len(ops) == 2 and ops[1].type == capstone.arm64.ARM64_OP_MEM \
                    and ops[1].mem.base == rd and ops[1].mem.index == 0:
                t = page + ops[1].mem.disp
                if t in res:
                    res[t].append((ins.address, "ldr", n.address))
            if n.mnemonic.startswith(NOWRITE) or n.mnemonic == "b":
                continue
            try:
                _, written = n.regs_access()
            except Exception:
                written = []
            if rdname in [n.reg_name(r) for r in written]:
                break
    return res


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    lk = load(sys.argv[1])
    args = sys.argv[2:]
    if args and args[0] == "--offset":
        targets = [int(a, 16) for a in args[1:]]
    else:
        targets = []
        for text in args:
            pat = text.encode("latin1")
            start = 0
            while True:
                k = lk.find(pat, start)
                if k < 0:
                    break
                targets.append(k)
                start = k + 1
    res = xrefs(lk, set(targets))
    for t in targets:
        end = lk.find(b"\0", t)
        print("0x%06x %-44r <- %s" % (t, lk[t:min(end, t + 44)].decode("latin1"),
                                      ", ".join("adrp@0x%x %s@0x%x" % r for r in res[t]) or "-"))


if __name__ == "__main__":
    main()
