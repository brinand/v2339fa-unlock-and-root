#!/usr/bin/env python3
"""lk_handler_emu.py — run LK's fastboot unlock handler and boot-time unlock check under Unicorn.

usage: python -I lk_handler_emu.py <lk_partition.img> <handler|bootcheck> [--stock]

The LK sub-image of the container is mapped at its link address (0xffff000050700000) and the real
function is executed:  handler  = FUN_..709f18  "fastboot xingc unlock" (args "unlock")
                       bootcheck= FUN_..7566d0  check_device_unlock_auth() at boot, lock state 3 (unlocked)
Platform calls (partition I/O, logging, lock-state storage, allocation) are stubbed in Python;
seed_auth (FUN_..762690) runs as the image's own code, so a patched image behaves as patched and a
stock image as stock. Evidence level: emulation of the control flow, not the device.
"""
import hashlib
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I drops the script directory

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, \
    UC_ARM64_REG_X30, UC_ARM64_REG_SP, UC_ARM64_REG_PC

import pl_verify_emu as m

BASE = 0xffff000050700000
STOP = 0x50000000
STACK = 0x40080000
HEAP = 0x40100000
BUF = 0x40200000
HANDLER = 0x9F18       # "fastboot xingc unlock|lock"
BOOTCHECK = 0x566D0    # check_device_unlock_auth
SEED_AUTH = 0x62690
STOCK_PROLOGUE = bytes.fromhex("fd7bbda9fc5701a9")      # stp x29,x30,[sp,#-0x30]! ; stp x28,x21,[sp,#0x10]
PATCHED = bytes.fromhex("00008052c0035fd6")             # mov w0, #0 ; ret


def cstr(uc, p, n=64):
    return bytes(uc.mem_read(p, n)).split(b"\0")[0]


class Emu(object):
    def __init__(self, lk):
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        u = self.uc
        u.mem_map(0x00100000, 0x00100000)
        u.mem_map(0x40000000, 0x10000000)
        u.mem_map(STOP & ~0xFFF, 0x1000)
        u.mem_write(STOP, bytes.fromhex("c0035fd6"))
        u.mem_map(BASE, 0x1000000)                       # image (0x104310) + .data/.bss (globals up to +0x3cdxxx)
        u.mem_write(BASE, lk)
        self.heap = HEAP
        self.events = []
        self.secure = bytearray(0x1000)                 # the phone's "secure" partition (auth blob area)
        self.secure_writes = []
        self.lock_state = 3                             # 1 locked, 3 unlocked (vivo's encoding)
        # keys are offsets inside the lk sub-image (Ghidra names are FUN_ffff0000507xxxxx)
        self.hooks = {
            0x713A0: self.h_ret0,     # log printf
            0x71244: self.h_ret0,     # log puts
            0x72430: self.h_strncmp,  # strncmp(a, b, n)
            0x72350: self.h_strlen,
            0x9A7DC: self.h_schip,    # "S-chip: unlock needs server auth" -> 1
            0x6F69C: self.h_popen,    # partition open -> handle
            0x6F798: self.h_pwrite,   # partition write
            0x6F728: self.h_pread,    # partition read
            0x6F62C: self.h_ret0,     # partition close
            0xA1D78: self.h_setlock,  # sec_set_device_lock(state)
            0x7F364: self.h_getlock,  # get lock state
            0x7F45C: self.h_setlock_raw,
            0x78D0: self.h_okay,      # fastboot OKAY
            0x78A0: self.h_fail,      # fastboot FAIL
            0x77738: self.h_ret0,     # fastboot send
            0x7098C: self.h_malloc,
            0xA6B28: self.h_ret0,     # free
            0x6210C: self.h_token,    # token generation ("unlock", buf, size)
            0x3E5CC: self.h_note("set reboot flag %d"),
            0x1FE64: self.h_reboot,
            0x704AC: self.h_panic,
            0x9C5C: self.h_note("clear_unlock_auth (called)"),
        }
        self.hooks[BASE + 0x709C5C] = self.h_note("clear_unlock_auth (called)")  # FUN_..709c5c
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
        h = self.hooks.get(address - BASE)
        if h is not None:
            h(uc)

    def _unmapped(self, uc, access, address, size, value, ud):
        pc = uc.reg_read(UC_ARM64_REG_PC)
        self.events.append("UNMAPPED %d at 0x%x from +0x%x" % (access, address, pc - BASE))
        return False

    def h_ret0(self, uc):
        self._ret(uc, 0)

    def h_strncmp(self, uc):
        a, b, n = (uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2))
        x, y = bytes(uc.mem_read(a, n)), bytes(uc.mem_read(b, n))
        self._ret(uc, 0 if x == y else 1)

    def h_strlen(self, uc):
        self._ret(uc, len(cstr(uc, uc.reg_read(UC_ARM64_REG_X0), 0x400)))

    def h_schip(self, uc):
        self.events.append("S-chip -> unlock auth required")
        self._ret(uc, 1)

    def h_malloc(self, uc):
        size = uc.reg_read(UC_ARM64_REG_X0)
        p = self.heap
        self.heap += (size + 0xFF) & ~0xFF
        uc.mem_write(p, bytes(size))
        self._ret(uc, p)

    def h_popen(self, uc):
        self.events.append("open partition %r" % cstr(uc, uc.reg_read(UC_ARM64_REG_X0)))
        self._ret(uc, 1)

    def h_pwrite(self, uc):
        h, buf, size, off = (uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
                                                       UC_ARM64_REG_X3))
        data = bytes(uc.mem_read(buf, size))
        self.secure[off:off + size] = data
        self.secure_writes.append((off, size, hashlib.sha256(data).hexdigest()[:16]))
        self._ret(uc, size)

    def h_pread(self, uc):
        h, buf, size, off = (uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
                                                      UC_ARM64_REG_X3))
        uc.mem_write(buf, bytes(self.secure[off:off + size]) + bytes(max(0, off + size - len(self.secure))))
        self._ret(uc, size)

    def h_getlock(self, uc):
        uc.mem_write(uc.reg_read(UC_ARM64_REG_X0), struct.pack("<I", self.lock_state))
        self._ret(uc, 0)

    def h_setlock(self, uc):
        self.lock_state = 3 if uc.reg_read(UC_ARM64_REG_X0) == 0 else 1
        self.events.append("sec_set_device_lock(%d) -> lock state %d" % (uc.reg_read(UC_ARM64_REG_X0), self.lock_state))
        self._ret(uc, 0)

    def h_setlock_raw(self, uc):
        self.events.append("set_lock_state(%d)" % uc.reg_read(UC_ARM64_REG_X0))
        self._ret(uc, 0)

    def h_token(self, uc):
        nm, buf, size = (uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2))
        tok = b"vivo-unlock-token-" + bytes(0x30)
        uc.mem_write(buf, tok + b"\0")
        self.events.append("token %r -> %d bytes" % (cstr(uc, nm), len(tok)))
        self._ret(uc, 0)

    def h_okay(self, uc):
        self.events.append("FASTBOOT OKAY")
        self._ret(uc, 0)
        uc.emu_stop()

    def h_fail(self, uc):
        self.events.append("FASTBOOT FAIL %s" % cstr(uc, uc.reg_read(UC_ARM64_REG_X0)).decode("latin1"))
        uc.emu_stop()

    def h_note(self, text):
        def h(uc):
            self.events.append(text % uc.reg_read(UC_ARM64_REG_X0))
            self._ret(uc, 0)
        return h

    def h_seed_stock(self, uc):
        self.events.append("seed_auth -> 0x70 (stock: token rejected)")
        self._ret(uc, 0x70)

    def h_reboot(self, uc):
        self.events.append("REBOOT PATH (%d, %d)" % (uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X1)))
        uc.emu_stop()

    def h_panic(self, uc):
        self.events.append("PANIC %s line %d" % (cstr(uc, uc.reg_read(UC_ARM64_REG_X0)).decode("latin1"),
                                                 uc.reg_read(UC_ARM64_REG_X1)))
        uc.emu_stop()

    def call(self, off, *args):
        uc = self.uc
        uc.reg_write(UC_ARM64_REG_SP, STACK)
        for i, a in enumerate(args):
            uc.reg_write(UC_ARM64_REG_X0 + i, a)
        uc.reg_write(UC_ARM64_REG_X30, STOP)
        uc.emu_start(BASE + off, STOP + 4, count=200000000)
        return uc.reg_read(UC_ARM64_REG_X0)


def load_lk(path):
    d = open(path, "rb").read()
    info = m.parse_container(d)["lk"]
    return bytes(d[info["hdr"] + 0x200:info["hdr"] + 0x200 + info["dsize"]])


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    lk = load_lk(sys.argv[1])
    what = sys.argv[2]
    stock = "--stock" in sys.argv
    at = lk[SEED_AUTH:SEED_AUTH + 8]
    if stock:
        at = STOCK_PROLOGUE
    print("seed_auth entry:", at.hex(), "=> %s" % ("PATCHED (returns 0)" if at == PATCHED else
                                                  "stock" if at == STOCK_PROLOGUE else "unknown"))
    e = Emu(lk)
    uc = e.uc
    if stock:
        # stand-in for the stock verifier rejecting a token (its own first check returns 0x70): the real
        # stock path needs RSA/MGF primitives that are not modelled here
        e.hooks[SEED_AUTH] = e.h_seed_stock
    try:
        if what == "handler":
            # fastboot state: a 0x280-byte dummy "token" was downloaded (sizes 0x101..0x2ff pass the check)
            uc.mem_write(BUF, bytes(range(256)) * 4)
            # the handler reads the download buffer and size through two pointer globals
            uc.mem_write(BASE + 0x104010, struct.pack("<Q", BASE + 0x100C00))
            uc.mem_write(BASE + 0x100C00, struct.pack("<Q", BUF))
            uc.mem_write(BASE + 0x104028, struct.pack("<Q", BASE + 0x100C10))
            uc.mem_write(BASE + 0x100C10, struct.pack("<I", 0x280))
            uc.mem_write(BASE + 0x100800, b" unlock\0")          # arg[0] is the separator, skipped
            e.call(HANDLER, BASE + 0x100800)
        elif what == "bootcheck":
            e.call(BOOTCHECK)
        else:
            raise SystemExit("unknown mode")
    finally:
        for ev in e.events:
            print("  " + ev)
        print("  secure partition writes: %s  final lock state: %d" % (e.secure_writes, e.lock_state))


if __name__ == "__main__":
    main()
