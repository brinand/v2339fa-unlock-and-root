#!/usr/bin/env python3
"""bin_xref.py — who references a string in a raw AArch64 image, and disassembly of that function.

usage: python -I bin_xref.py <binary> <base-hex> <string-offset>[,<string-offset>...] [--all] [--disasm N] [--func]
Prints every ADRP+ADD pair that addresses one of the strings (as base+offset), the function it sits in
(found by scanning back to a common AArch64 prologue), and optionally that function's disassembly with
every ADRP+ADD string reference annotated. The image is only read.
"""
import bisect
import struct
import sys

import capstone
from capstone import arm64 as A

PROLOGUES = (0xD503233F, 0xA9BF7BFD, 0xA9BD7BFD)  # paciasp, stp x29,x30,[sp,#-imm]! (two encodings)


def u32(d, i):
    return struct.unpack_from("<I", d, i)[0] if 0 <= i <= len(d) - 4 else None


def disasm_all(d):
    """[(offset, size, mnemonic, op_str, operands)] by linear sweep that resumes after an undecodable word."""
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    out, pos = [], 0
    while pos + 4 <= len(d):
        stopped = None
        for insn in md.disasm(d[pos:], pos):
            stopped = insn.address + insn.size
            out.append(insn)
        pos = (stopped if stopped is not None else pos + 4)
    return out


def adrp_add_map(insns, low):
    """{instruction_index_of_add: (reg, target_offset)} for adrp xN / add xN, xN, #imm pairs.

    ADRP addresses a page relative to the instruction's own page, so the target's offset inside the
    image depends on the low 12 bits of the load address (`low`).
    """
    pairs, last = {}, {}
    for i, insn in enumerate(insns):
        ops, m = insn.operands, insn.mnemonic
        if m == "adrp" and len(ops) == 2:
            last[ops[0].reg] = (i, ops[1].imm - (insn.address & ~0xFFF))
        elif m == "add" and len(ops) == 3 and ops[1].type == A.ARM64_OP_REG and ops[2].type == A.ARM64_OP_IMM \
                and ops[1].reg in last and ops[1].reg == ops[0].reg and i - last[ops[1].reg][0] <= 6:
            pairs[i] = (ops[0].reg, insn.address - ((low + insn.address) & 0xFFF) + last[ops[1].reg][1] + ops[2].imm)
        elif ops and ops[0].type == A.ARM64_OP_REG and not (
                m in ("b", "bl", "br", "blr", "ret", "cmp", "cmn", "tst", "ccmp", "ccmn")
                or m.startswith(("b.", "cb", "tb", "st"))):
            last.pop(ops[0].reg, None)
    return pairs


def cstr(d, off, n=100):
    end = d.find(b"\x00", off, off + n)
    return d[off:end if end != -1 else off + n].decode("ascii", "replace")


def func_start(d, insns, idx):
    for j in range(idx, -1, -1):
        w = u32(d, insns[j].address)
        if w in PROLOGUES:
            return j
        if insns[j].mnemonic == "stp" and insns[j].op_str.startswith("x29, x30, [sp") and j > 0 \
                and insns[j - 1].mnemonic == "sub" and insns[j - 1].op_str.startswith("sp, sp, #"):
            return j - 1  # sub sp, sp, #N / stp x29, x30, [sp, #N]
    return idx


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    flags = [a for a in sys.argv[1:] if a.startswith("--")]
    d = open(args[0], "rb").read()
    base = int(args[1], 16)
    targets = {base + int(t, 16) for t in args[2].split(",") if t != "x"}
    insns = disasm_all(d)
    pairs = adrp_add_map(insns, base & 0xFFF)
    if "--at" in flags:  # plain listing: --at <image-offset> --disasm <count>
        at = int(sys.argv[sys.argv.index("--at") + 1], 16)
        n = int(sys.argv[sys.argv.index("--disasm") + 1]) if "--disasm" in flags else 40
        for i in insns:
            if i.address < at or i.address >= at + 4 * n:
                continue
            note = ""
            if i.mnemonic.startswith("b") and not i.mnemonic.startswith(("bic", "bfi", "bfxil", "brk"))                     and i.operands and i.operands[-1].type == A.ARM64_OP_IMM:
                note = "   ; -> 0x%x" % (base + i.operands[-1].imm)
            elif i.mnemonic == "adr":
                note = "   ; -> 0x%x" % (base + i.operands[1].imm)
            elif i.address in pairs and i.mnemonic == "add":
                tgt = pairs[i.address][1]
                if 0 <= tgt < len(d) and 0x20 <= d[tgt] < 0x7E:
                    note = "   ; -> %r" % cstr(d, tgt, 80)
            print("    0x%x  %-8s %s%s" % (base + i.address, i.mnemonic, i.op_str, note))
        return
    by_off = {i.address: i for i in insns}
    hits = [(i, t) for i, (_, t) in pairs.items() if base + t in targets]
    print("%s: %d instructions, %d adrp+add pairs, %d hit(s)" % (args[0], len(insns), len(pairs), len(hits)))
    for ji, t in hits:
        off = insns[ji].address
        k = func_start(d, insns, ji)
        print("  string 0x%x referenced at 0x%x (file +0x%x); function starts 0x%x (file +0x%x), %-90r" % (
            base + t, base + off, off, base + insns[k].address, insns[k].address, cstr(d, t, 90)))
        if "--disasm" in flags:
            n = int(sys.argv[sys.argv.index("--disasm") + 1]) if "--disasm" in flags else 60
            for i in insns[k:k + n] if "--func" in flags else insns[max(k, ji - n):ji + n]:
                note = ""
                if i.mnemonic.startswith("b") and not i.mnemonic.startswith(("bic", "bfi", "bfxil", "brk", "bt")) \
                        and i.operands and i.operands[-1].type == A.ARM64_OP_IMM:
                    note = "   ; -> 0x%x" % (base + i.operands[-1].imm)
                elif i.address in pairs and i.mnemonic == "add":
                    tgt = pairs[i.address][1]
                    if 0 <= tgt < len(d) and 0x20 <= d[tgt] < 0x7E:
                        note = "   ; -> %r" % cstr(d, tgt, 80)
                print("    0x%x  %-8s %s%s" % (base + i.address, i.mnemonic, i.op_str, note))


if __name__ == "__main__":
    main()
