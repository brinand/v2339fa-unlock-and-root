#!/usr/bin/env python3
"""pl_emu_bt.py — debug probe: on an unmapped access, print a frame-pointer backtrace (file offsets).
Read-only.

usage: python -I pl_emu_bt.py <preloader.bin> <lk_partition.img> <image_name> [cert|img]
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I drops the script directory

from unicorn import UC_HOOK_MEM_UNMAPPED, UC_HOOK_CODE
from unicorn.arm64_const import (UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X30, UC_ARM64_REG_PC,
                                 UC_ARM64_REG_X29, UC_ARM64_REG_LR)

import pl_verify_emu as m


class Bt(m.Emu):
    def _unmapped(self, uc, access, address, size, value, ud):
        pc = uc.reg_read(UC_ARM64_REG_PC)
        sys.stderr.write("UNMAPPED access %d at 0x%x size %d from pc 0x%x (file +0x%x)\n" % (
            access, address, size, pc, pc - m.BASE))
        fp = uc.reg_read(UC_ARM64_REG_X29)
        seen = 0
        while fp and seen < 12:
            try:
                saved = bytes(uc.mem_read(fp, 16))
            except Exception:
                break
            prev = int.from_bytes(saved[:8], "little")
            lr = int.from_bytes(saved[8:], "little")
            sys.stderr.write("   frame fp=0x%x  ret=0x%x (file +0x%x)\n" % (fp, lr, lr - m.BASE))
            if prev <= fp:
                break
            fp = prev
            seen += 1
        return False


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    pl = open(sys.argv[1], "rb").read()
    img = open(sys.argv[2], "rb").read()
    name = sys.argv[3]
    stage = sys.argv[4] if len(sys.argv) > 4 else "cert"
    e = Bt(pl, img)
    uc = e.uc
    extra = [int(a, 16) for a in sys.argv[5:]]

    def hk(uc, address, size, ud):
        off = address - m.BASE
        if off in extra:
            x = [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3)]
            sys.stderr.write("hit +0x%x args %s lr +0x%x\n" % (off, [hex(v) for v in x], uc.reg_read(UC_ARM64_REG_LR) - m.BASE))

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
    if rc == 0:
        import hashlib
        import struct
        info = m.parse_container(img)[name]
        ds = struct.unpack_from("<I", img, info["hdr"] + 4)[0]
        raw = img[info["hdr"] + 0x200:info["hdr"] + 0x200 + ds]
        buf = 0x40200000
        uc.mem_write(buf, raw + b"\0" * ((-len(raw)) % 16))
        e.abort = None
        rc2 = run(0x8A9BC, buf, ds)
        print("img_auth rc = 0x%x" % rc2)


if __name__ == "__main__":
    main()
