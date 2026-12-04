#!/usr/bin/env python3
"""pl_emu_probe.py — debug probe: dump buffers around the RSA engine while the preloader's real cert
verifier runs under Unicorn (pl_verify_emu.Emu). Read-only.

usage: python -I pl_emu_probe.py <preloader.bin> <lk_partition.img> [image_name]
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I drops the script directory

from unicorn import UC_HOOK_CODE
from unicorn.arm64_const import (UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
                                 UC_ARM64_REG_X3, UC_ARM64_REG_X30)

import pl_verify_emu as m

RSA_CALL = 0x92564   # FUN_02093464(sig, key, out, type)
RSA = 0x964A4        # FUN_020973a4(sig, exp, mod, out)
PSS = 0x920BC        # FUN_02092fbc(mhash, mhash_len, em, em_len)
REV = 0x90938        # FUN_02090938(buf, len): in-place byte reversal


class Probe(m.Emu):
    def __init__(self, pl, img):
        self.ev = []
        m.Emu.__init__(self, pl, img)

    def h_rsa(self, uc):
        a = [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3)]
        self.ev.append(("engine", a, bytes(uc.mem_read(a[0], 0x100)), bytes(uc.mem_read(a[1], 0x100)),
                        bytes(uc.mem_read(a[2], 0x100))))
        m.Emu.h_rsa(self, uc)


def hd(b):
    return b[:8].hex() + ".." + b[-8:].hex()


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    pl = open(sys.argv[1], "rb").read()
    img = open(sys.argv[2], "rb").read()
    name = sys.argv[3] if len(sys.argv) > 3 else "bl2_ext"
    e = Probe(pl, img)
    uc = e.uc

    def hk(uc, address, size, ud):
        off = address - m.BASE
        x = [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3)]
        if off == RSA_CALL:
            e.ev.append(("call", x, bytes(uc.mem_read(x[0], 0x100)), bytes(uc.mem_read(x[1], 0x120))))
        elif off == PSS:
            e.ev.append(("pss", x, bytes(uc.mem_read(x[2], 0x100)), bytes(uc.mem_read(x[0], 0x20))))
        elif off == REV:
            e.ev.append(("rev", x[:2], bytes(uc.mem_read(x[0], x[1]))))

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
    for ev in e.ev:
        if ev[0] == "rev":
            print("rev   buf=0x%x len=0x%x  %s" % (ev[1][0], ev[1][1], hd(ev[2])))
        elif ev[0] == "call":
            print("rsacall %s" % [hex(v) for v in ev[1]])
            print("   sig  %s" % hd(ev[2]))
            print("   key0 %s" % hd(ev[3][:0x100]))
            print("   key+100 %s" % ev[3][0x100:0x120].hex())
        elif ev[0] == "engine":
            print("engine %s" % [hex(v) for v in ev[1]])
            print("   sig  %s" % hd(ev[2]))
            print("   exp  %s" % hd(ev[3]))
            print("   mod  %s" % hd(ev[4]))
            sig, exp, mod = ev[2], ev[3], ev[4]
            want = pow(int.from_bytes(sig, "big"), int.from_bytes(exp, "big"), int.from_bytes(mod, "big")).to_bytes(256, "big")
            print("   want EM head %s tail %s" % (want[:4].hex(), want[-4:].hex()))
            globals()["want"] = want
        elif ev[0] == "pss":
            em = ev[2]
            print("pss   %s" % [hex(v) for v in ev[1]])
            print("   mhash %s" % ev[3][:0x20].hex())
            print("   em   %s | ==want %s | ==rev %s" % (hd(em), em == globals().get("want"), em == globals().get("want", b"")[::-1]))


if __name__ == "__main__":
    main()
