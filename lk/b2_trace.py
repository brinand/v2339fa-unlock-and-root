#!/usr/bin/env python3
"""b2_trace.py — debug trace of the emulated bl2_ext verification: entries/returns of the security-library
functions and the primitives substituted in Python. Read-only.

usage: python -I b2_trace.py <bl2_ext.bin> <lk_partition.img> <target> <case>
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I drops the script directory

from unicorn import UC_HOOK_CODE
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X30

import b2_verify_emu as m
import pl_verify_emu as pm

FUNCS = {0x5D100: "cert_chain", 0x5D49C: "hdr_check", 0x5C24C: "hdr_parse", 0x60054: "cert1_parse",
         0x60AEC: "cert2_parse", 0x5F900: "cert_fields", 0x5E060: "cert_socid", 0x6052C: "cert_auth",
         0x611D8: "sw_cert_auth", 0x5EE54: "pss_hash", 0x5F55C: "f_5f55c", 0x5F3B4: "f_5f3b4",
         0x60F24: "asn1_next", 0x5E294: "oid_scan", 0x5E8F8: "pubk_check", 0x52928: "rsa_sw",
         0x547F4: "pss_decode", 0x52078: "pss256", 0x5D8E4: "hdr_auth", 0x5DA74: "img_auth",
         0x5CAF0: "fw_decode_check", 0x5CE78: "img_hash", 0x5CFBC: "img_hash2", 0x5C0D4: "memcmp?"}
PRIMS = {0x54778: "hash1", 0x546E8: "hash1b", 0x5470C: "h_init", 0x54730: "h_upd", 0x54754: "h_fin",
         0x5467C: "h_init2", 0x546A0: "h_upd2", 0x546C4: "h_fin2", 0x23DE4: "devinfo", 0x64558: "read"}


class Tr(m.Emu):
    def __init__(self, b2, view):
        self.pending = {}
        m.Emu.__init__(self, b2, view)

    def h_hash(self, uc):
        a = [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3)]
        m.Emu.h_hash(self, uc)
        out = bytes(uc.mem_read(a[2], 0x20)).hex() if a[1] <= 0x400 else "?"
        sys.stderr.write("    hash1  len=%d type=%d -> %s\n" % (a[1], a[3], out))

    def h_update(self, uc):
        a = [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2)]
        d = bytes(uc.mem_read(a[1], min(a[2], 0x30))) if a[2] else b""
        m.Emu.h_update(self, uc)
        sys.stderr.write("    h_upd  len=%d %s\n" % (a[2], d.hex()))

    def h_final(self, uc):
        a = [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1)]
        m.Emu.h_final(self, uc)
        sys.stderr.write("    h_fin  %s\n" % bytes(uc.mem_read(a[1], 0x20)).hex())

    def h_devinfo(self, uc):
        idx = uc.reg_read(UC_ARM64_REG_X0)
        m.Emu.h_devinfo(self, uc)
        sys.stderr.write("    devinfo[%#x] -> %#x\n" % (idx, uc.reg_read(UC_ARM64_REG_X0)))

    def h_read(self, uc):
        a = [uc.reg_read(r) for r in (UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3)]
        m.Emu.h_read(self, uc)
        sys.stderr.write("    read off=%#x len=%#x\n" % (a[1], a[2]))


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    b2 = open(sys.argv[1], "rb").read()
    container = open(sys.argv[2], "rb").read()
    target, case = sys.argv[3], sys.argv[4]
    cases, info = pm.build_cases(container, target, [case])
    view = bytes(cases[case][info["hdr"]:])
    e = Tr(b2, view)
    uc = e.uc
    uc.mem_write(m.SCRATCH, view[:0x200])
    nm = target.encode() + b"\0"
    uc.mem_write(m.SCRATCH + 0x800, nm)

    def hk(uc, address, size, ud):
        off = address - m.BASE
        if off in FUNCS or off in PRIMS:
            nm = FUNCS.get(off) or PRIMS.get(off)
            a = [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3)]
            lr = uc.reg_read(UC_ARM64_REG_X30)
            if off in FUNCS:
                e.pending.setdefault(lr, []).append((nm, a))
                sys.stderr.write("%-14s args %s\n" % (nm, [hex(x) for x in a]))
            elif off in (0x5467C, 0x5470C):
                sys.stderr.write("    h_init ctx=%#x\n" % a[0])
        elif address in e.pending:
            for nm, a in e.pending.pop(address):
                sys.stderr.write("%-14s -> %#x\n" % (nm, uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF))

    uc.hook_add(UC_HOOK_CODE, hk, begin=1, end=0)
    try:
        rc = e.call(0x5D100, m.SCRATCH + 0x1000, m.SCRATCH + 0x800, m.SCRATCH, 0x200, 0, 0)
        print("cert_chain rc = %#x" % rc)
        for l in e.logs:
            print("log: %r" % l)
    finally:
        sys.stderr.write("logs: %s\n" % e.logs[-8:])


if __name__ == "__main__":
    main()
