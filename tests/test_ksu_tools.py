#!/usr/bin/env python3
"""ksu/ 的离线工具。被测对象只读文件、不做任何设备操作；boot 镜像与 vbmeta 由测试代码现场构造。"""
import contextlib
import hashlib
import io
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ksu"))
import ksu_bootimg_inspect as bi  # noqa: E402

try:
    import ksu_ramdisk_list as rl
except ImportError:  # the lz4 wheel is not installed
    rl = None

PAGE = 4096


def boot_header(ramdisk_size, header_version=4):
    h = bytearray(PAGE)
    h[0:8] = b"ANDROID!"
    struct.pack_into("<4I", h, 8, 0, ramdisk_size, 0x1C000189, 1584)
    struct.pack_into("<I", h, 40, header_version)
    return bytes(h)


def lz4_legacy(*blocks, trailing=0):
    out = b"\x02\x21\x4c\x18"
    for b in blocks:
        out += struct.pack("<I", len(b)) + b
    return out + b"\0" * trailing


def hash_descriptor(image, salt, name=b"init_boot"):
    digest = hashlib.sha256(salt + image).digest()
    body = (struct.pack(">Q", len(image)) + b"sha256".ljust(32, b"\0")
            + struct.pack(">4I", len(name), len(salt), len(digest), 0) + b"\0" * 60 + name + salt + digest)
    return struct.pack(">QQ", 2, len(body)) + body, digest


def property_descriptor(key, value):
    body = struct.pack(">QQ", len(key), len(value) + 1) + key + b"\0" + value + b"\0"
    return struct.pack(">QQ", 0, len(body)) + body


def vbmeta(descs, rollback=0, flags=0):
    desc = b"".join(descs)
    desc += b"\0" * (-len(desc) % 8)
    pk = b"\x07" * 264                      # public key block; nothing here verifies it
    aux = desc + pk
    aux += b"\0" * (-len(aux) % 64)
    auth = b"\0" * 32 + b"\x09" * 256       # hash + signature
    auth += b"\0" * (-len(auth) % 32)
    h = b"AVB0" + struct.pack(">II", 1, 0) + struct.pack(">QQI", len(auth), len(aux), 1)
    h += struct.pack(">10Q", 0, 32, 32, 256, len(desc), len(pk), len(desc) + len(pk), 0, 0, len(desc))
    h += struct.pack(">Q", rollback) + struct.pack(">I", flags)
    return h + b"\0" * (256 - len(h)) + auth + aux


def cpio(name, data=b"", mode=0o100644):
    fields = [0, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name) + 1, 0]
    hdr = b"070701" + b"".join(b"%08X" % x for x in fields) + name.encode() + b"\0"
    hdr += b"\0" * (-len(hdr) % 4)
    return hdr + data + b"\0" * (-len(data) % 4)


class BootImage(unittest.TestCase):
    def setUp(self):
        self.ramdisk = lz4_legacy(b"\x44" * 1000, b"\x44" * 37, trailing=5)
        self.salt = b"\x11" * 32
        body = boot_header(len(self.ramdisk)) + self.ramdisk
        self.body = body + b"\0" * (-len(body) % PAGE)
        hd, self.digest = hash_descriptor(self.body, self.salt)
        self.vb = vbmeta([hd, property_descriptor(b"com.android.build.init_boot.os_version", b"14")], rollback=3)
        self.img = self.body + self.vb
        self.img += b"\0" * (-(len(self.img) + 64) % PAGE)
        self.img += (b"AVBf" + struct.pack(">II", 1, 0)
                     + struct.pack(">QQQ", len(self.body), len(self.body), len(self.vb)) + b"\0" * 28)
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "init_boot.img")
        with open(self.path, "wb") as fh:
            fh.write(self.img)

    def tearDown(self):
        self.tmp.cleanup()

    def test_header(self):
        h = bi.parse_header(self.img)
        self.assertEqual((h["header_version"], h["header_size"], h["kernel_size"], h["ramdisk_size"]),
                         (4, 1584, 0, len(self.ramdisk)))
        self.assertEqual((h["os_version"], h["signature_size"], h["cmdline"]), (0x1C000189, 0, b""))

    def test_not_a_boot_image(self):
        with self.assertRaises(ValueError):
            bi.parse_header(b"NOPE!" + bytes(8192))

    def test_ramdisk(self):
        ramdisk = self.img[PAGE:PAGE + len(self.ramdisk)]
        self.assertEqual(bi.magic_name(ramdisk), "lz4_legacy")
        self.assertEqual(bi.lz4_legacy_blocks(ramdisk), ([1000, 37], 5))
        self.assertEqual(bi.magic_name(b"\x04\x22\x4d\x18xxxx"), "lz4_frame")
        self.assertEqual(bi.magic_name(b"\x1f\x8bxxxx"), "gzip")
        self.assertEqual(bi.magic_name(b"whatever"), "unknown:7768617465766572")

    def test_footer(self):
        foot = bi.parse_footer(self.img)
        self.assertEqual((foot["version"], foot["original_image_size"], foot["vbmeta_offset"], foot["vbmeta_size"]),
                         ("1.0", len(self.body), len(self.body), len(self.vb)))
        self.assertIsNone(bi.parse_footer(b"\0" * 8192))

    def test_vbmeta(self):
        v = bi.parse_vbmeta(self.img, len(self.body))
        self.assertEqual((v["algorithm"], v["rollback"], v["flags"]), (1, 3, 0))
        desc_len = sum(d["bytes"] for d in v["descriptors"])
        desc_len += -desc_len % 8
        self.assertEqual(v["public_key"], (desc_len, 264))
        self.assertEqual(v["public_key_metadata"], (desc_len + 264, 0))
        hd, prop = v["descriptors"]
        self.assertEqual((prop["kind"], prop["key"], prop["value"]),
                         ("property", "com.android.build.init_boot.os_version", "14"))
        self.assertEqual((hd["kind"], hd["partition"], hd["algorithm"], hd["image_size"]),
                         ("hash", "init_boot", "sha256", len(self.body)))
        self.assertEqual((hd["salt"], hd["digest"]), (self.salt, self.digest))
        with self.assertRaises(ValueError):
            bi.parse_vbmeta(b"\0" * 4096, 0)

    def test_digest_check(self):
        hd = bi.parse_vbmeta(self.img, len(self.body))["descriptors"][0]
        calc, ok = bi.digest_check(self.img, hd)
        self.assertTrue(ok)
        self.assertEqual(calc, self.digest.hex())
        stale = bytearray(self.img)
        stale[PAGE + 10] ^= 0xFF                      # ramdisk changed, vbmeta carried over unchanged
        calc, ok = bi.digest_check(bytes(stale), hd)
        self.assertFalse(ok)
        self.assertEqual(calc, hashlib.sha256(self.salt + bytes(stale[:len(self.body)])).hexdigest())

    def test_inspect_output(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            h, foot, v = bi.inspect(self.path)
        text = out.getvalue()
        self.assertEqual((h, foot, v), (bi.parse_header(self.img), bi.parse_footer(self.img),
                                        bi.parse_vbmeta(self.img, len(self.body))))
        for needle in ("size=%d sha256=%s" % (len(self.img), hashlib.sha256(self.img).hexdigest()),
                       "ramdisk @0x1000: lz4_legacy blocks=[1000, 37] trailing=5",
                       "rollback=3", "property com.android.build.init_boot.os_version=14",
                       "hash partition=init_boot algorithm=sha256 image_size=%d" % len(self.body),
                       "-> MATCH"):
            self.assertIn(needle, text)


@unittest.skipIf(rl is None, "the lz4 wheel is not installed")
class RamdiskList(unittest.TestCase):
    def test_list_cpio(self):
        c = (cpio("init", b"\x01\x02\x03\x04\x05\x06\x07\x08", 0o100755) + cpio("ksu_config", b"allow_shell=1 bundled=1")
             + cpio("TRAILER!!!"))
        entries, off = rl.list_cpio(c, show=False)
        self.assertEqual([e[0] for e in entries], ["init", "ksu_config", "TRAILER!!!"])
        self.assertEqual((entries[0][1], entries[0][2]), (0o100755, 8))
        self.assertEqual(entries[1][2], 23)
        self.assertEqual(entries[1][3], hashlib.sha256(b"allow_shell=1 bundled=1").hexdigest()[:16])
        self.assertEqual(off, len(c))

    def test_lz4_legacy_decompress(self):
        import lz4.block
        data = cpio("init", b"abcd" * 50) + cpio("TRAILER!!!")
        blk = lz4.block.compress(data, store_size=False)   # lz4 block format, as in a legacy frame
        out, nblocks, end = rl.lz4_legacy_decompress(b"\x02\x21\x4c\x18" + struct.pack("<I", len(blk)) + blk)
        self.assertEqual((out.rstrip(b"\0"), nblocks, end), (data.rstrip(b"\0"), 1, 8 + len(blk)))
        with self.assertRaises(AssertionError):
            rl.lz4_legacy_decompress(b"not lz4")

    def test_read_stream(self):
        c = cpio("init.real", b"x" * 10)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "img")
            with open(path, "wb") as fh:
                fh.write(boot_header(len(c)) + c + b"\0" * 100)
            self.assertEqual(rl.read_stream(path), c)


if __name__ == "__main__":
    unittest.main()
