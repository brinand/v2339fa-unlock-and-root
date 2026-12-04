#!/usr/bin/env python3
"""pl_emu_trace.py — debug trace of the emulated preloader cert verification: return values of the PSS /
MGF1 / hash-context / signature functions and the memcmp calls. Read-only.

usage: python -I pl_emu_trace.py <preloader.bin> <lk_partition.img> <image_name>
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I drops the script directory

from unicorn import UC_HOOK_CODE
from unicorn.arm64_const import (UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
                                 UC_ARM64_REG_X30)

import pl_verify_emu as m

FUNCS = {0x920BC: "pss_decode", 0x91F74: "mgf1", 0x9408C: "pss384", 0x8B6E8: "cert_sig_verify",
         0x81464: "memcmp", 0x8C1FC: "f_8c1fc", 0x8D3DC: "cert2_parse", 0x93EFC: "mgf384",
         0x936E0: "s256_init", 0x93714: "s256_update", 0x93788: "s256_final"}


class Tr(m.Emu):
    def __init__(self, pl, img):
        self.pending = {}
        m.Emu.__init__(self, pl, img)

    def h_s256_update(self, uc):
        ln = uc.reg_read(UC_ARM64_REG_X2)
        data = bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X1), min(ln, 0x40))) if ln else b""
        m.Emu.h_s256_update(self, uc)
        sys.stderr.write("  s256_update len=%d %s -> %d\n" % (ln, data.hex(), uc.reg_read(UC_ARM64_REG_X0)))

    def h_s256_final(self, uc):
        out = uc.reg_read(UC_ARM64_REG_X1)
        m.Emu.h_s256_final(self, uc)
        sys.stderr.write("  s256_final  %s -> %d\n" % (bytes(uc.mem_read(out, 0x20)).hex(), uc.reg_read(UC_ARM64_REG_X0)))

    def h_hash(self, uc):
        data, ln = uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X1)
        d = bytes(uc.mem_read(data, min(ln, 0x40))) if ln else b""
        out = uc.reg_read(UC_ARM64_REG_X2)
        m.Emu.h_hash(self, uc)
        sys.stderr.write("  hash_one    len=%d %s -> %s\n" % (ln, d.hex(), bytes(uc.mem_read(out, 0x20)).hex()))


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    pl = open(sys.argv[1], "rb").read()
    img = open(sys.argv[2], "rb").read()
    name = sys.argv[3]
    e = Tr(pl, img)
    uc = e.uc

    def hk(uc, address, size, ud):
        off = address - m.BASE
        if off in FUNCS:
            lr = uc.reg_read(UC_ARM64_REG_X30)
            e.pending.setdefault(lr, []).append((FUNCS[off], [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2)]))
        elif address in e.pending:
            for nm, a in e.pending.pop(address):
                sys.stderr.write("%-15s args %s -> 0x%x\n" % (nm, [hex(x) for x in a], uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF))

    uc.hook_add(UC_HOOK_CODE, hk, begin=1, end=0)

    def run(off, *a):
        uc.reg_write(UC_ARM64_REG_SP, m.STACK)
        for i, x in enumerate(a):
            uc.reg_write(UC_ARM64_REG_X0 + i, x)
        uc.reg_write(UC_ARM64_REG_X30, m.STOP)
        uc.emu_start(m.va(off), m.STOP + 4, count=50000000)
        return uc.reg_read(UC_ARM64_REG_X0)

    run(0x89E78, m.va(0xCF158), 0x100)
    idx = pl.find(name.encode() + b"\0")
    rc = run(0x8A558, 1, m.va(idx))
    print("cert_verify rc = 0x%x" % rc)
    for l in e.logs:
        print("log: %r" % l)


if __name__ == "__main__":
    main()
