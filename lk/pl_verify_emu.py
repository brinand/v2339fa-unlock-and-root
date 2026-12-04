#!/usr/bin/env python3
"""pl_verify_emu.py — run the preloader's real certificate/image verification code under Unicorn.

usage: python -I pl_verify_emu.py <preloader.bin> <lk_partition.img> [case ...]
Cases: orig, override, wrap, plain, badsig, badcert1 (default: all).

The preloader image is mapped at its link address; FUN_0208b458 ("cert verify", header hash +
cert1 + cert2 with RSA-PSS) and FUN_0208b8bc ("img auth", image hash) run as real machine code.
Only I/O is replaced: the partition read copies bytes from a container image held in Python,
logging / timing / TRNG calls return immediately, the abort routine stops the emulation.
Evidence level: emulation of the real verifier code (not the real device).
"""
import hashlib
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED
from unicorn.arm64_const import (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
                                 UC_ARM64_REG_X30, UC_ARM64_REG_SP, UC_ARM64_REG_PC, UC_ARM64_REG_NZCV)

BASE = 0x2000f00          # file offset 0 of the preloader binary
STOP = 0x50000000         # sentinel return address
STACK = 0x40080000
HEAP = 0x40100000
MAGIC = bytes([0x88, 0x16, 0x88, 0x58])
OID = bytes([0x06, 0x07, 0x60, 0x86, 0x76, 0x93, 0x16])  # 2.16.886.2454


def va(off):
    return BASE + off


def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def bits_value(data):
    return b"\x03" + der_len(len(data) + 1) + b"\x00" + data


def oid_field(g, a, value):
    return OID + bytes([g, a]) + value


def override_block(header_hash, image_hash):
    content = (oid_field(2, 4, bits_value(header_hash)) + oid_field(2, 1, bits_value(image_hash)))
    return b"\xa0" + der_len(len(content)) + content


def wrap_prefix(cert):
    # pyasn1 BitString(hexValue=cert.hex()): first two hex digits become the unused-bits octet
    return b"\x03" + der_len(len(cert)) + cert[:1] + cert[1:]


def replace_field(cert, g, a, new_value):
    """Re-encode the first <g>.<a> field of cert with new_value (BIT STRING), keeping the rest."""
    j = cert.find(OID + bytes([g, a]))
    if j < 0:
        raise ValueError("field %d.%d not found" % (g, a))
    k = j + 9
    ln = cert[k + 1]
    hlen = 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(cert[k + 2:k + 2 + n], "big")
        hlen = 2 + n
    old = cert[k:k + hlen + ln]
    new = bits_value(new_value)
    tbs_len_off = 2  # the outer SEQUENCE uses a long form: 30 82 xx xx
    assert cert[0] == 0x30 and cert[1] == 0x82
    outer = int.from_bytes(cert[2:4], "big")
    inner_off = 4
    assert cert[inner_off] == 0x30 and cert[inner_off + 1] == 0x82
    inner = int.from_bytes(cert[inner_off + 2:inner_off + 4], "big")
    delta = len(new) - len(old)
    out = cert[:k] + new + cert[k + hlen + ln:]
    out = out[:inner_off + 2] + (inner + delta).to_bytes(2, "big") + out[inner_off + 4:]
    out = out[:2] + (outer + delta).to_bytes(2, "big") + out[4:]
    return out


def field(cert, g, a):
    j = cert.find(OID + bytes([g, a]))
    k = j + 9
    ln = cert[k + 1]
    return cert[k + 2:k + 2 + ln]


def parse_container(d):
    """name -> dict(hdr=offset, dsize, c1=offset, c1len, c2=offset, c2len)"""
    out = {}
    off = 0
    while True:
        off = d.find(MAGIC, off)
        if off < 0 or off + 0x200 > len(d):
            break
        dsize = struct.unpack_from("<I", d, off + 4)[0]
        name = d[off + 8:off + 0x28].split(b"\0")[0].decode("latin1")
        nxt = off + 0x200 + dsize
        c1 = d.find(MAGIC, nxt)
        if c1 >= 0 and d[c1 + 8:c1 + 0x28].split(b"\0")[0] == b"cert1":
            c1len = struct.unpack_from("<I", d, c1 + 4)[0]
            c2 = d.find(MAGIC, c1 + 0x200 + c1len)
            c2len = struct.unpack_from("<I", d, c2 + 4)[0]
            out[name] = dict(hdr=off, dsize=dsize, c1=c1, c1len=c1len, c2=c2, c2len=c2len,
                             c2sig=struct.unpack_from("<I", d, c2 + 0x40)[0])
        off = nxt
    return out


class Emu(object):
    def __init__(self, pl, container):
        self.container = container
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        u = self.uc
        u.mem_map(0x00100000, 0x00100000)            # low globals (0x100948, 0x102a00)
        u.mem_map(0x02000000, 0x00400000)            # SRAM: preloader image at 0x02000f00 + bss
        u.mem_map(0x10000000, 0x00100000)            # 0x10001088 / 0x1002c0e4 registers
        u.mem_map(0x1C000000, 0x01000000)            # peripherals (0x1c00b008, 0x1c806008)
        u.mem_map(0x40000000, 0x10000000)            # stack, heap, sentinel
        u.mem_map(STOP & ~0xFFF, 0x1000)             # sentinel return page
        u.mem_write(STOP, bytes.fromhex("c0035fd6"))  # ret
        u.mem_write(BASE, pl)
        self.heap = HEAP
        self.abort = None
        self.reads = []
        self.logs = []
        self.hashes = []
        self.blob_hash = None
        self.rsa_calls = 0
        self.hooks = {
            va(0x79A24): self.h_read,      # FUN_0207a924(part, buf, off, len): partition read
            va(0x8FB04): self.h_malloc,    # FUN_02090a04(size): malloc + memset
            va(0x8FA74): self.h_malloc,    # FUN_02090974(size): malloc
            va(0x79574): self.h_ret0,      # FUN_0207a474(part): log
            va(0x7747C): self.h_log,       # FUN_0207837c(fmt, ...): log
            va(0x800C8): self.h_abort,     # FUN_02080fc8: abort
            va(0x8095C): self.h_ret0,      # FUN_0208185c: critical section enter/leave
            va(0x809C8): self.h_ret0,      # FUN_020818c8: delay
            va(0x9422C): self.h_trng,      # FUN_0209512c(ptr): TRNG read
            va(0x71918): self.h_abort,     # FUN_02071918: pl_abort
            va(0x92540): self.h_hash,      # FUN_02093440(data, len, out, type): hardware SHA engine
            va(0x94800): self.h_sbc,       # FUN_02095700(): sbc_en (eFuse) — 1 on an S-chip
            va(0x9481C): self.h_otp,       # FUN_0209571c(dst, len, ver): eFuse copy of the key-blob hash
            va(0x964A4): self.h_rsa,       # FUN_020973a4(sig, exp, mod, out): hardware RSA engine
            # streaming SHA over a singleton engine context: init / update / final (SHA-256 family)
            va(0x936E0): self.h_s256_init,   # FUN_020945e0(ctx)      -> engine 0x20f9b80
            va(0x93714): self.h_s256_update, # FUN_02094614(ctx, data, len)
            va(0x93788): self.h_s256_final,  # FUN_02094688(ctx, out)  -> FUN_02097128(engine, out)
            # same trio for SHA-384 (PSS with a 3072-bit key)
            va(0x937D8): self.h_s384_init,   # FUN_020946d8(ctx)      -> engine 0x20f9c00
            va(0x9380C): self.h_s384_update, # FUN_0209470c(ctx, data, len)
            va(0x93878): self.h_s384_final,  # FUN_02094778(ctx, out)
        }
        self.sha = {}        # engine address -> hashlib object (one stream per algorithm)
        u.hook_add(UC_HOOK_CODE, self._code, begin=1, end=0)
        u.hook_add(UC_HOOK_MEM_UNMAPPED, self._unmapped)

    def _sha_init(self, uc, engine, ctor):
        """The real code zeroes the caller's context and starts the hardware engine; keep a hashlib object."""
        ctx = uc.reg_read(UC_ARM64_REG_X0)
        if ctx == 0:
            self._ret(uc, 0xFFFFFFFFFFFFFFFF)
            return
        uc.mem_write(ctx, bytes(0x50))
        self.sha[engine] = ctor()
        self._ret(uc, 0)

    def _sha_update(self, uc, engine):
        ctx, data, ln = (uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2))
        h = self.sha.get(engine)
        if ctx == 0 or data == 0 or h is None:
            self._ret(uc, 0xFFFFFFFFFFFFFFFF)
            return
        if ln == 0:
            self._ret(uc, 1)             # FUN_0209706c returns 1 for an empty update
            return
        h.update(bytes(uc.mem_read(data, ln)))
        total = int.from_bytes(uc.mem_read(ctx, 8), "little") + (ln << 3)
        uc.mem_write(ctx, total.to_bytes(8, "little"))   # buf_len field (ctx+0x48) was set to 0 by init
        self._ret(uc, 0)

    def _sha_final(self, uc, engine, kind):
        ctx, out = (uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1))
        h = self.sha.pop(engine, None)
        if ctx == 0 or out == 0 or h is None:
            self._ret(uc, 0xFFFFFFFFFFFFFFFF)
            return
        total = int.from_bytes(uc.mem_read(ctx, 8), "little")
        uc.mem_write(ctx + 0x48, bytes(8))
        dig = h.digest()
        uc.mem_write(out, dig)
        self.hashes.append((kind, total, dig.hex()[:16]))
        self._ret(uc, 0)

    def h_s256_init(self, uc):
        self._sha_init(uc, 0x20F9B80, hashlib.sha256)

    def h_s256_update(self, uc):
        self._sha_update(uc, 0x20F9B80)

    def h_s256_final(self, uc):
        self._sha_final(uc, 0x20F9B80, 0)

    def h_s384_init(self, uc):
        self._sha_init(uc, 0x20F9C00, hashlib.sha384)

    def h_s384_update(self, uc):
        self._sha_update(uc, 0x20F9C00)

    def h_s384_final(self, uc):
        self._sha_final(uc, 0x20F9C00, 1)

    def h_rsa(self, uc):
        """The real code drives a hardware RSA engine; substitute out = sig^e mod n (2048-bit).

        All three input buffers are 0x100 bytes big-endian at this point (FUN_02093338 reversed them).
        The output is written big-endian: FUN_02093338 reverses it once and its caller reverses it again
        (FUN_0208c5e8: FUN_02090938(0x20f7a04, key_len)), so what the PSS decoder sees is the raw engine
        output, and PSS needs the encoded message most-significant byte first."""
        sig, exp, mod, out = (uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
                                                       UC_ARM64_REG_X3))
        s = int.from_bytes(uc.mem_read(sig, 0x100), "big")
        e = int.from_bytes(uc.mem_read(exp, 0x100), "big")
        n = int.from_bytes(uc.mem_read(mod, 0x100), "big")
        uc.mem_write(out, pow(s, e, n).to_bytes(0x100, "big"))
        self.rsa_calls += 1
        self._ret(uc, 0)

    def h_sbc(self, uc):
        self._ret(uc, 1)

    def h_otp(self, uc):
        """The eFuse holds the hash of the stock key blob (otherwise the stock device would not boot)."""
        dst, ln = uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X1)
        val = self.blob_hash if self.blob_hash else bytes(ln)
        uc.mem_write(dst, val[:ln] + bytes(max(0, ln - len(val))))
        self._ret(uc, 0)

    def h_hash(self, uc):
        """The real code drives a hardware SHA engine through MMIO; substitute the standard algorithm."""
        data, ln, out, typ = (uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
                                                       UC_ARM64_REG_X3))
        buf = bytes(uc.mem_read(data, ln)) if ln else b""
        if typ == 0:
            dig = hashlib.sha256(buf).digest()
        elif typ in (1, 2):
            dig = hashlib.sha384(buf).digest()
        else:
            self._ret(uc, 0x10101B)
            return
        uc.mem_write(out, dig)
        self.hashes.append((typ, ln, dig.hex()[:16]))
        if data == 0x20F820C:        # cert1's OID 1.1 key blob: its hash is what the eFuse stores
            self.blob_hash = dig
        self._ret(uc, 0)

    def _code(self, uc, address, size, ud):
        if address == STOP:
            uc.emu_stop()
            return
        h = self.hooks.get(address)
        if h is not None:
            h(uc)

    def _unmapped(self, uc, access, address, size, value, ud):
        pc = uc.reg_read(UC_ARM64_REG_PC)
        sys.stderr.write("UNMAPPED access %d at 0x%x size %d from pc 0x%x\n" % (access, address, size, pc))
        return False

    @staticmethod
    def _ret(uc, val=0):
        uc.reg_write(UC_ARM64_REG_X0, val & 0xFFFFFFFFFFFFFFFF)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))

    def h_read(self, uc):
        buf, off, ln = (uc.reg_read(r) for r in (UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3))
        chunk = self.container[off:off + ln]
        if len(chunk) != ln:
            raise RuntimeError("short read off=0x%x len=0x%x" % (off, ln))
        uc.mem_write(buf, bytes(chunk))
        self.reads.append((off, ln))
        self._ret(uc, 0)            # the caller treats any non-zero value as a failed read

    def h_malloc(self, uc):
        size = uc.reg_read(UC_ARM64_REG_X0)
        p = self.heap
        self.heap += (size + 0x1FF) & ~0xFF
        uc.mem_write(p, bytes(size))
        self._ret(uc, p)

    def h_ret0(self, uc):
        self._ret(uc, 0)

    def h_log(self, uc):
        fmt = uc.reg_read(UC_ARM64_REG_X0)
        s = uc.mem_read(fmt, 64).split(b"\0")[0].decode("latin1", "replace")
        self.logs.append(s)
        self._ret(uc, 0)

    def h_abort(self, uc):
        self.abort = uc.reg_read(UC_ARM64_REG_X0)
        self._ret(uc, 0)
        uc.emu_stop()

    def h_trng(self, uc):
        p = uc.reg_read(UC_ARM64_REG_X0)
        if p:
            uc.mem_write(p, bytes([0x5A, 0xA5, 0x5A, 0xA5]))
        self._ret(uc, 0)

    def call(self, off, *args):
        uc = self.uc
        uc.reg_write(UC_ARM64_REG_SP, STACK)
        for i, a in enumerate(args):
            uc.reg_write(UC_ARM64_REG_X0 + i, a)
        uc.reg_write(UC_ARM64_REG_X30, STOP)
        uc.emu_start(va(off), STOP + 4, count=400000000)
        return uc.reg_read(UC_ARM64_REG_X0)


def align16(n):
    return (n + 15) // 16 * 16


def build_cases(container, target, wanted=None):
    """Return ({case: container bytes}, sub-image info) for sub-image `target`.

    Only the cases in `wanted` are built (all when None), so a container that is already forged
    (cert2 does not start with a SEQUENCE) can still be verified as it is (case "orig")."""
    info = parse_container(container)[target]
    wanted = list(wanted) if wanted is not None else None
    base = bytearray(container)
    hdr_off, dsize = info["hdr"], info["dsize"]
    data_off = hdr_off + 0x200
    cases = {"orig": bytes(base)}

    def with_cert2(cert2fn, mutate=None):
        c = bytearray(base)
        if mutate:
            mutate(c)
        hh = hashlib.sha256(bytes(c[hdr_off:hdr_off + 0x200])).digest()
        raw = bytes(c[data_off:data_off + struct.unpack_from("<I", c, hdr_off + 4)[0]])
        ih = hashlib.sha256(raw + b"\0" * ((-len(raw)) % 16)).digest()
        orig = bytes(c[info["c2"] + 0x200:info["c2"] + 0x200 + info["c2len"]])
        new = bytes(cert2fn(orig, hh, ih))
        assert 0x200 + align16(len(new)) <= 0x1000, "cert2 too large"
        # the loader walks by headers, so a grown cert2 just shifts everything after it
        start = info["c2"] + 0x200
        end = start + align16(info["c2len"])
        out = bytearray(bytes(c[:start]) + new + bytes(align16(len(new)) - len(new)) + bytes(c[end:]))
        struct.pack_into("<I", out, info["c2"] + 4, len(new))
        return bytes(out)

    def flip_data_byte(c):
        c[data_off + 0x100] ^= 1

    def flip_sig_byte(c):
        pass

    def need(name):
        return wanted is None or name in wanted

    if need("override"):
        cases["override"] = with_cert2(
            lambda orig, hh, ih: override_block(hh, ih) + orig, flip_data_byte)
    if need("wrap"):
        cases["wrap"] = with_cert2(
            lambda orig, hh, ih: wrap_prefix(orig) + replace_field(replace_field(orig, 2, 4, hh), 2, 1, ih),
            flip_data_byte)
    if need("plain"):
        cases["plain"] = with_cert2(
            lambda orig, hh, ih: replace_field(replace_field(orig, 2, 4, hh), 2, 1, ih), flip_data_byte)
    # control: untouched image, but the override block advertises wrong hashes -> must still pass cert verify
    if need("override_wronghash"):
        cases["override_wronghash"] = with_cert2(
            lambda orig, hh, ih: override_block(bytes(32), bytes(32)) + orig)

    def break_sig(c):
        c[info["c2"] + 0x200 + info["c2len"] - 1] ^= 1

    def break_cert1(c):
        c[info["c1"] + 0x200 + info["c1len"] - 1] ^= 1

    def flip_header_name(c):
        c[hdr_off + 0x20] ^= 1

    if need("badsig"):
        cases["badsig"] = with_cert2(
            lambda orig, hh, ih: override_block(hh, ih) + (orig[:-1] + bytes([orig[-1] ^ 1])), flip_data_byte)
    if need("badcert1"):
        cases["badcert1"] = with_cert2(lambda orig, hh, ih: orig, break_cert1)
    if need("hdrflip_nooverride"):
        cases["hdrflip_nooverride"] = with_cert2(lambda orig, hh, ih: orig, flip_header_name)
    return cases, info


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    pl = open(sys.argv[1], "rb").read()
    container = open(sys.argv[2], "rb").read()
    wanted = sys.argv[3:] or ["orig", "override", "wrap", "plain", "override_wronghash", "badsig", "badcert1",
                              "hdrflip_nooverride"]
    for target in ("bl2_ext", "lk"):
        cases, info = build_cases(container, target, wanted)
        name_ptr = None
        for case in wanted:
            if case not in cases:
                continue
            e = Emu(pl, cases[case])
            # seclib init: install the embedded RSA-2048 root key (real code)
            r = e.call(0x89E78, va(0xCF158), 0x100)          # FUN_0208ad78(&DAT_020d0058, 0x100)
            assert r == 0, hex(r)
            if name_ptr is None:
                # address of the NUL-terminated image name string inside the mapped preloader
                nm = target.encode() + b"\0"
                idx = pl.find(nm)
                # prefer the standalone string occurrence that follows a NUL
                while idx > 0 and pl[idx - 1] != 0:
                    idx = pl.find(nm, idx + 1)
                name_ptr = va(idx)
            rc = e.call(0x8A558, 1, name_ptr)                # FUN_0208b458(part, name): cert verify
            img_auth = None
            if rc == 0 and e.abort is None:
                # image auth: map the (padded) image data and call FUN_0208b8bc(addr, len)
                c = cases[case]
                ds = struct.unpack_from("<I", c, info["hdr"] + 4)[0]
                raw = c[info["hdr"] + 0x200:info["hdr"] + 0x200 + ds]
                buf = 0x40200000
                e.uc.mem_write(buf, raw + b"\0" * ((-len(raw)) % 16))
                e.abort = None
                img_auth = e.call(0x8A9BC, buf, ds)
            logs = [l for l in e.logs if "fail" in l or "ok" in l or "Pass" in l]
            print("%-8s %-18s cert_verify=0x%-10x img_auth=%s abort=%s reads=%d logs=%s" % (
                target, case, rc & 0xFFFFFFFFFFFFFFFF, "n/a" if img_auth is None else hex(img_auth),
                e.abort, len(e.reads), logs[-3:]))


if __name__ == "__main__":
    main()
