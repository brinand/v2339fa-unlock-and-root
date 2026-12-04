# -*- coding: utf-8 -*-
"""pl_verify_emu 的纯计算部分测试：容器解析 + DER 编码辅助函数。

pl_verify_emu 在模块级 `from unicorn import ...`，所以没有 unicorn 时整个模块 import 不了，
相关用例 skip（模块里被测的这些函数本身是纯计算，不需要 Unicorn）。
"""
import os
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lk"))
sys.path.insert(0, ROOT)

try:
    import pl_verify_emu as m                       # noqa: E402  需要 unicorn
    _HAS_UNICORN = True
    _IMPORT_REASON = ""
except ImportError as exc:                          # pragma: no cover
    _HAS_UNICORN = False
    _IMPORT_REASON = "未安装 unicorn（pl_verify_emu.py 在模块级 import unicorn）：%s" % exc

from lkdata import (BL2_DSIZE, C1LEN_BL2, C1LEN_LK, C2LEN_BL2, C2LEN_LK,  # noqa: E402
                    C2SIG, LK_DSIZE, align16, make_container)


@unittest.skipUnless(_HAS_UNICORN, _IMPORT_REASON)
class TestParseContainer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.img = make_container()
        cls.info = m.parse_container(cls.img)

    def test_sub_image_entries(self):
        lk = self.info["lk"]
        self.assertEqual(lk["hdr"], 0)
        self.assertEqual(lk["dsize"], LK_DSIZE)
        self.assertEqual(lk["c1"], lk["hdr"] + 0x200 + LK_DSIZE)         # cert1 头紧跟 payload
        self.assertEqual(lk["c1len"], C1LEN_LK)
        self.assertEqual(lk["c2"], lk["c1"] + 0x200 + align16(C1LEN_LK))  # cert2 头 16 对齐
        self.assertEqual(lk["c2len"], C2LEN_LK)
        self.assertEqual(lk["c2sig"], C2SIG)
        bl2 = self.info["bl2_ext"]
        self.assertEqual(bl2["hdr"], lk["c2"] + 0x200 + align16(C2LEN_LK))  # cert2 区域之后平移
        self.assertEqual(bl2["dsize"], BL2_DSIZE)
        self.assertEqual(bl2["c1len"], C1LEN_BL2)
        self.assertEqual(bl2["c2len"], C2LEN_BL2)
        self.assertEqual(bl2["c2sig"], C2SIG)

    def test_cert_headers_and_magic_locations(self):
        # cert1/cert2 头上确实是容器 magic + 名字 + 长度
        import struct
        lk = self.info["lk"]
        for off, name, ln in ((lk["c1"], b"cert1", C1LEN_LK), (lk["c2"], b"cert2", C2LEN_LK)):
            magic, dsize = struct.unpack_from("<I", self.img, off)[0], struct.unpack_from("<I", self.img, off + 4)[0]
            self.assertEqual((magic, dsize), (0x58881688, ln))
            self.assertEqual(self.img[off + 8:off + 16], name.ljust(8, b"\0"))


@unittest.skipUnless(_HAS_UNICORN, _IMPORT_REASON)
class TestDerHelpers(unittest.TestCase):
    """对照 docs/03-lk-patch.md 记录的 override 块形态：
    [0] (0xA0) len=88，OID 2.16.886.2454.2.4 = 头哈希在前、2.16.886.2454.2.1 = 镜像哈希在后，
    BIT STRING 带前导 0x00，整块 90 字节。"""

    def test_der_len(self):
        self.assertEqual(m.der_len(0x10), b"\x10")            # 短形
        self.assertEqual(m.der_len(88), b"\x58")
        self.assertEqual(m.der_len(0x7F), b"\x7f")
        self.assertEqual(m.der_len(200), b"\x81\xc8")         # 长形 1 字节
        self.assertEqual(m.der_len(300), b"\x82\x01\x2c")     # 长形 2 字节

    def test_bits_value_has_leading_zero_octet(self):
        v = m.bits_value(b"\xaa" * 32)
        self.assertEqual(v, b"\x03\x21\x00" + b"\xaa" * 32)   # tag 03, len 0x21(=32+1), 0x00, 数据

    def test_oid_field(self):
        # OID 2.16.886.2454 前缀 + <g><a> 两字节
        self.assertEqual(m.oid_field(2, 4, b"XX"),
                         bytes([0x06, 0x07, 0x60, 0x86, 0x76, 0x93, 0x16, 2, 4]) + b"XX")

    def test_override_block_layout(self):
        hh = bytes(range(32))
        ih = bytes(range(32, 64))
        block = m.override_block(hh, ih)
        self.assertEqual(len(block), 90)                       # 文档：90 字节的 DER [0] 块
        self.assertEqual(block[0], 0xA0)                       # [0]
        self.assertEqual(block[1], 88)                         # len=88
        self.assertEqual(block[2], 0x06)                       # 从 OID 开始
        field2_4 = m.oid_field(2, 4, m.bits_value(hh))         # 头哈希在前
        field2_1 = m.oid_field(2, 1, m.bits_value(ih))         # 镜像哈希在后
        self.assertEqual(block[2:], field2_4 + field2_1)
        # 顺序：第一个字段是 2.4，第二个是 2.1
        self.assertEqual(block[9], 2)
        self.assertEqual(block[10], 4)
        self.assertEqual(block[2 + 9 + 35 + 7], 2)
        self.assertEqual(block[2 + 9 + 35 + 8], 1)

    def test_align16(self):
        self.assertEqual(m.align16(0), 0)
        self.assertEqual(m.align16(1), 16)
        self.assertEqual(m.align16(16), 16)
        self.assertEqual(m.align16(48), 48)

    def test_wrap_prefix(self):
        # pyasn1 BitString(hexValue=cert.hex()) 的等价形态：首字节变成未用位字节
        cert = bytes([0x30, 0x82, 0x01, 0x0A, 0x02, 0x01])
        self.assertEqual(m.wrap_prefix(cert), b"\x03\x06" + cert)

    def test_field_first_match(self):
        # field() 取第一个匹配的 OID 字段值
        hh = b"\x11" * 32
        ih = b"\x22" * 32
        blob = m.oid_field(2, 4, m.bits_value(hh)) + m.oid_field(2, 1, m.bits_value(ih))
        self.assertEqual(m.field(blob, 2, 4), b"\x00" + hh)
        self.assertEqual(m.field(blob, 2, 1), b"\x00" + ih)


if __name__ == "__main__":
    unittest.main()
