#!/usr/bin/env python3
"""b2_verify_emu.py — run bl2_ext's real certificate / header / image verification code under Unicorn.

usage: python -I b2_verify_emu.py <bl2_ext.bin> <lk_partition.img> [target] [case ...]
target: sub-image of the container bl2_ext verifies (default: lk)
Cases (see pl_verify_emu.build_cases): orig, override, wrap, plain, override_wronghash, badsig,
badcert1, hdrflip_nooverride (default: all).

bl2_ext is linked at 0xffff000078000000 (LK kernel half + physical load address 0x78000000). Its
functions are machine code; only the hardware / platform primitives are substituted in Python:
partition reads (bytes from the container), the heap, hashes (hashlib), log output, timers. RSA and
PSS run as the image's own software code. Evidence level: emulation, not the real device.
"""
import hashlib
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I drops the script directory

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED
from unicorn.arm64_const import (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
                                 UC_ARM64_REG_X30, UC_ARM64_REG_SP, UC_ARM64_REG_PC)

import pl_verify_emu as m

BASE = 0xffff000078000000
STOP = 0x50000000
STACK = 0x40080000
HEAP = 0x40100000
IMG = 0x40200000
SCRATCH = 0x40040000
SCRATCH_HEAP = 0x40300000                                 # the 0x4000-byte buffer of FUN_78064300
BSS_LO, BSS_SZ = 0x360000, 0x00200000          # 0x78360000.. (0x78364xxx .. 0x78366xxx)


def va(off):
    return BASE + off


class Emu(object):
    def __init__(self, b2, part_view):
        self.view = part_view
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        u = self.uc
        u.mem_map(0x00100000, 0x00100000)
        u.mem_map(0x40000000, 0x10000000)              # stack, heap, image buffer, scratch, sentinel
        u.mem_map(STOP & ~0xFFF, 0x1000)
        u.mem_write(STOP, bytes.fromhex("c0035fd6"))
        u.mem_map(BASE, 0x100000)                      # bl2_ext image (0xb6878 bytes) + data
        u.mem_write(BASE, b2)
        u.mem_map(BASE + BSS_LO, BSS_SZ)
        self.heap = HEAP
        self.hctx = {}
        self.logs = []
        self.reads = []
        self.hashes = []
        self.abort = None
        self.blob_hash = None        # SHA-256 of cert1's key blob (what the eFuse holds on a stock device)
        self.hooks = {
            va(0x64558): self.h_read,     # FUN_78064558(dev, buf, off, len): partition read
            va(0x64300): self.h_heap0,    # FUN_78064300: 0x4000-byte scratch heap init
            va(0x64398): self.h_heap1,    # FUN_78064398: scratch heap free
            va(0x3F944): self.h_malloc,   # malloc(size)
            va(0x3F9C8): self.h_calloc,   # calloc(n, size)
            va(0x3F984): self.h_memalign, # memalign(align, size)
            va(0x72AB0): self.h_ret0,     # free (thunk)
            va(0x3FA74): self.h_ret0,     # free
            va(0x40030): self.h_log,      # FUN_78040030(fmt, ...): printf
            va(0x3FED4): self.h_log,      # FUN_7803fed4(s): puts
            va(0x8604): self.h_ret0,      # timer ticks
            va(0xCEB0): self.h_ret0,      # FUN_7800ceb0(): RSA engine mode -> 0 (software path)
            va(0x3F670): self.h_abort,    # FUN_7803f670(file, line, func): assert / abort
            va(0x23DE4): self.h_devinfo,   # FUN_78023de4(idx): eFuse devinfo word
            # hash API (hardware engines behind these)
            va(0x54778): self.h_hash,     # FUN_78054778(data, len, out, type): one-shot
            va(0x546E8): self.h_hash,     # FUN_780546e8(data, len, out, type): one-shot
            va(0x5470C): self.h_init,     # FUN_7805470c(ctx, type)
            va(0x54730): self.h_update,   # FUN_78054730(ctx, data, len, type)
            va(0x54754): self.h_final,    # FUN_78054754(ctx, out, type)
            va(0x5467C): self.h_init,     # FUN_7805467c(ctx, type)
            va(0x546A0): self.h_update,   # FUN_780546a0(ctx, data, len, type)
            va(0x546C4): self.h_final,    # FUN_780546c4(ctx, out, type)
        }
        u.hook_add(UC_HOOK_CODE, self._code, begin=1, end=0)
        u.hook_add(UC_HOOK_MEM_UNMAPPED, self._unmapped)

    @staticmethod
    def _ret(uc, val=0):
        uc.reg_write(UC_ARM64_REG_X0, val & 0xFFFFFFFFFFFFFFFF)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))

    def _code(self, uc, address, size, ud):
        if address == STOP:
            uc.emu_stop()
            return
        h = self.hooks.get(address)
        if h is not None:
            h(uc)

    def _unmapped(self, uc, access, address, size, value, ud):
        pc = uc.reg_read(UC_ARM64_REG_PC)
        sys.stderr.write("UNMAPPED access %d at 0x%x size %d from pc 0x%x (+0x%x)\n" % (
            access, address, size, pc, pc - BASE))
        return False

    def h_read(self, uc):
        buf, off, ln = (uc.reg_read(r) for r in (UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3))
        chunk = self.view[off:off + ln]
        if len(chunk) != ln:
            raise RuntimeError("short read off=0x%x len=0x%x" % (off, ln))
        uc.mem_write(buf, bytes(chunk))
        self.reads.append((off, ln))
        self._ret(uc, 0)

    def h_heap0(self, uc):
        uc.mem_write(va(0x366B58), SCRATCH_HEAP.to_bytes(8, "little"))
        uc.mem_write(va(0x366B60), bytes(8))
        self._ret(uc, 0)

    def h_heap1(self, uc):
        uc.mem_write(va(0x366B58), bytes(16))
        self._ret(uc, 0)

    def h_malloc(self, uc):
        size = uc.reg_read(UC_ARM64_REG_X0)
        p = self.heap
        self.heap += (size + 0x1FF) & ~0xFF
        uc.mem_write(p, bytes(size))
        self._ret(uc, p)

    def h_devinfo(self, uc):
        """eFuse devinfo words. 0x1b = SBC config (bit 1 = secure boot on, as on this S-chip);
        0xdc + ver*8 .. = SHA-256 of the endorsed root key blob (8 words). Everything else: 0."""
        idx = uc.reg_read(UC_ARM64_REG_X0)
        val = 0
        if idx == 0x1B:
            val = 2
        elif self.blob_hash is not None and 0xDC <= idx < 0xDC + 8:
            val = struct.unpack_from("<I", self.blob_hash, (idx - 0xDC) * 4)[0]
        self._ret(uc, val)

    def _alloc(self, size, align=0x100):
        p = (self.heap + align - 1) & ~(align - 1)
        self.heap = p + ((size + 0xFF) & ~0xFF)
        self.uc.mem_write(p, bytes(size))
        return p

    def h_calloc(self, uc):
        n, size = uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X1)
        self._ret(uc, self._alloc(n * size))

    def h_memalign(self, uc):
        align, size = uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X1)
        self._ret(uc, self._alloc(size, max(align, 8)))

    def h_ret0(self, uc):
        self._ret(uc, 0)

    def h_log(self, uc):
        fmt = uc.reg_read(UC_ARM64_REG_X0)
        s = bytes(uc.mem_read(fmt, 160)).split(b"\0")[0].decode("latin1", "replace")
        self.logs.append(s)
        self._ret(uc, 0)

    def h_abort(self, uc):
        self.abort = [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2)]
        self._ret(uc, 0)
        uc.emu_stop()

    def _ctor(self, typ, data=b""):
        return (hashlib.sha256 if typ == 0 else hashlib.sha384)(data)

    def h_hash(self, uc):
        data, ln, out, typ = (uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
                                                       UC_ARM64_REG_X3))
        dig = self._ctor(typ, bytes(uc.mem_read(data, ln)) if ln else b"").digest()
        uc.mem_write(out, dig)
        self.hashes.append((typ, ln, dig.hex()[:16]))
        if out == va(0x365564):          # cert1's key blob hash (FUN_7805e8f8), compared with the eFuse
            self.blob_hash = dig
        self._ret(uc, 0)

    def h_init(self, uc):
        ctx, typ = uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X1)
        self.hctx[ctx] = self._ctor(typ)
        self._ret(uc, 0)

    def h_update(self, uc):
        ctx, data, ln = (uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2))
        h = self.hctx.get(ctx)
        if h is None:
            self._ret(uc, 0x10101B)
            return
        h.update(bytes(uc.mem_read(data, ln)) if ln else b"")
        self._ret(uc, 0)

    def h_final(self, uc):
        ctx, out = uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X1)
        h = self.hctx.pop(ctx, None)
        if h is None:
            self._ret(uc, 0x10101B)
            return
        dig = h.digest()
        uc.mem_write(out, dig)
        self.hashes.append((-1, 0, dig.hex()[:16]))
        self._ret(uc, 0)

    def call(self, off, *args):
        uc = self.uc
        uc.reg_write(UC_ARM64_REG_SP, STACK)
        for i, a in enumerate(args):
            uc.reg_write(UC_ARM64_REG_X0 + i, a)
        uc.reg_write(UC_ARM64_REG_X30, STOP)
        uc.emu_start(va(off), STOP + 4, count=2000000000)
        return uc.reg_read(UC_ARM64_REG_X0)


def run(b2, container, target, case):
    info = m.parse_container(container)[target]
    view = bytes(container[info["hdr"]:])
    e = Emu(b2, view)
    uc = e.uc
    uc.mem_write(SCRATCH, view[:0x200])                      # image header the caller already read
    nm = target.encode() + b"\0"
    uc.mem_write(SCRATCH + 0x800, nm)
    # FUN_7805d100(dev, name, hdr, hdr_len, offset (by value), type)
    rc = e.call(0x5D100, SCRATCH + 0x1000, SCRATCH + 0x800, SCRATCH, 0x200, 0, 0)
    res = {"chain": rc & 0xFFFFFFFF}
    if rc == 0 and e.abort is None:
        res["hdr"] = e.call(0x5D8E4, SCRATCH, 0x200) & 0xFFFFFFFF
        ds = struct.unpack_from("<I", view, 4)[0]
        raw = view[0x200:0x200 + ds]
        uc.mem_write(IMG, raw + b"\0" * ((-len(raw)) % 16))
        res["img"] = e.call(0x5DA74, IMG, ds) & 0xFFFFFFFF
    return e, res


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    b2 = open(sys.argv[1], "rb").read()
    container = open(sys.argv[2], "rb").read()
    target = sys.argv[3] if len(sys.argv) > 3 else "lk"
    wanted = sys.argv[4:] or ["orig", "override", "wrap", "plain", "override_wronghash", "badsig", "badcert1",
                              "hdrflip_nooverride"]
    cases, info = m.build_cases(container, target, wanted)
    for case in wanted:
        e, res = run(b2, cases[case], target, case)
        logs = [l for l in e.logs if "pass" in l or "fail" in l or "Fail" in l or "SW" in l]
        print("%-8s %-18s chain=0x%-8x hdr=%-10s img=%-10s abort=%s reads=%d logs=%s" % (
            target, case, res["chain"], ("0x%x" % res["hdr"]) if "hdr" in res else "n/a",
            ("0x%x" % res["img"]) if "img" in res else "n/a", e.abort, len(e.reads), logs[-6:]))


if __name__ == "__main__":
    main()
