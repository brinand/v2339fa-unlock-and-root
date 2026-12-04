# -*- coding: utf-8 -*-
"""cert_fields 的 OID 字段提取 + der_dump 的 TLV 长度解析测试（纯标准库，离线）。

cert_fields 的两条规则都在这里覆盖：
  - 同一 OID 出现多次时取第一个（补丁镜像的 override 块在前，所以比对的是它）；
  - 镜像哈希 = 镜像数据补零到 16 字节倍数之后的 SHA-256。
"""
import hashlib
import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lk"))
sys.path.insert(0, ROOT)

import cert_fields as cf                               # noqa: E402
import der_dump as dd                                  # noqa: E402
from lkdata import bits_value, cert2_payload, der_len, oid_prefix, pattern, sub_image  # noqa: E402


def lk_header(dsize):
    """lk 子镜像的 512 字节头（lkdata.header），这里只需要它的哈希。"""
    from lkdata import header
    return header("lk", dsize)


class _Out(io.StringIO):
    """main() 会把控制台切到 UTF-8（sys.stdout.reconfigure），StringIO 没有这个方法。"""

    def reconfigure(self, **kwargs):
        pass


class TestFindFields(unittest.TestCase):
    def test_first_field_wins_on_duplicate_oid(self):
        h1, h2, h3 = (bytes([0x11]) * 32), (bytes([0x22]) * 32), (bytes([0x33]) * 32)
        der = (oid_prefix(2, 4) + bits_value(h1)
               + oid_prefix(2, 1) + bits_value(h2)
               + oid_prefix(2, 4) + bits_value(h3))   # 第二个 2.4 必须被忽略
        f = cf.find_fields(der)
        self.assertEqual(set(f), {"2.4", "2.1"})
        self.assertEqual(f["2.4"], (3, b"\x00" + h1))    # BIT STRING 值含未用位字节
        self.assertEqual(f["2.1"], (3, b"\x00" + h2))

    def test_long_form_length(self):
        val = bytes(range(200))
        der = oid_prefix(2, 4) + b"\x04" + der_len(200) + val      # OCTET STRING, 长形长度 0x81 0xC8
        f = cf.find_fields(der)
        self.assertEqual(f["2.4"], (4, val))

    def test_no_oid_prefix(self):
        self.assertEqual(cf.find_fields(b"not a cert"), {})


def bits_value(data):
    from lkdata import bits_value
    return bits_value(data)


class TestCertFieldsMain(unittest.TestCase):
    def _run_main(self, blob):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "lk.img")
            with open(path, "wb") as fh:
                fh.write(blob)
            argv = sys.argv
            sys.argv = ["cert_fields.py", path]
            try:
                buf = _Out()
                with redirect_stdout(buf):
                    cf.main()
            finally:
                sys.argv = argv
            return buf.getvalue()

    def _container(self, data, cert2):
        from lkdata import MAGIC_SEQ
        assert MAGIC_SEQ not in data and MAGIC_SEQ not in cert2, "合成数据混入了容器 magic 序列"
        c2len = len(cert2)
        return sub_image("lk", len(data), 0x20, c2len, data=data, cert2=cert2)

    def test_image_hash_is_padded_to_16_bytes(self):
        # dsize 取 16 字节非倍数（527）：镜像哈希必须按补零后的数据算，main() 才会打印 "=="
        dsize = 527
        data = pattern(dsize)
        hdr_sha = hashlib.sha256(lk_header(dsize)).digest()
        img_sha = hashlib.sha256(data + b"\0" * ((-dsize) % 16)).digest()
        out = self._run_main(self._container(data, cert2_payload(hdr_sha, img_sha)))
        self.assertIn("== SHA-256(data)", out)
        self.assertIn("== SHA-256(hdr)", out)

    def test_flipped_data_byte_reports_mismatch(self):
        # cert2 里记录的是原数据的哈希；数据被改后 2.1 对不上、2.4（头哈希）仍一致
        dsize = 0x210
        data = bytearray(pattern(dsize))
        old_img_sha = hashlib.sha256(bytes(data)).digest()
        data[0] ^= 0xFF
        hdr_sha = hashlib.sha256(lk_header(dsize)).digest()
        out = self._run_main(self._container(bytes(data), cert2_payload(hdr_sha, old_img_sha)))
        self.assertIn("!= SHA-256(data)", out)
        self.assertIn("== SHA-256(hdr)", out)

    def test_extra_oid_field_listed(self):
        dsize = 0x100
        data = pattern(dsize)
        hdr_sha = hashlib.sha256(lk_header(dsize)).digest()
        img_sha = hashlib.sha256(data).digest()
        extra = oid_prefix(3, 5) + b"\x04\x02\xAB\xCD"            # 非 2.1/2.4 的字段 → 明细里列出
        out = self._run_main(self._container(data, cert2_payload(hdr_sha, img_sha, extra=extra)))
        self.assertIn("oid3.5", out)


class TestDerDump(unittest.TestCase):
    def test_read_len_short_and_long(self):
        self.assertEqual(dd.read_len(b"\x10", 0), (0x10, 1))               # 短形
        self.assertEqual(dd.read_len(b"\x81\xc8", 0), (200, 2))            # 长形 1 字节
        self.assertEqual(dd.read_len(b"\x82\x01\x2c", 0), (300, 3))        # 长形 2 字节

    def test_walk_tlv_tree(self):
        # SEQUENCE { INTEGER 5, OID 1.2, [0] { INTEGER 7 } }
        inner = b"\x02\x01\x05" + b"\x06\x01\x2a"
        nested = b"\xa0\x03\x02\x01\x07"
        blob = b"\x30" + der_len(len(inner) + len(nested)) + inner + nested
        out = []
        dd.walk(blob, 0, len(blob), 0, out)
        text = "\n".join(out)
        self.assertIn("SEQUENCE", text)
        self.assertIn("INT 05", text)
        self.assertIn("OID 1.2", text)                     # OID 解码：0x2A → 1.2
        self.assertIn("[0] C", text)                       # 上下文构造标签
        self.assertIn("INT 07", text)                      # 嵌套层也走得到

    def test_walk_long_form_content(self):
        val = bytes(range(200))
        blob = b"\x04" + der_len(200) + val                # OCTET STRING, 长形长度
        out = []
        dd.walk(blob, 0, len(blob), 0, out)
        self.assertEqual(len(out), 1)
        self.assertIn("len=200", out[0])
        self.assertIn(val[:48].hex(), out[0])              # 长内容只显示前 48 字节
        self.assertIn("...", out[0])

    def test_main_consumes_whole_blob(self):
        blob = b"\x02\x01\x01"
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "x.der")
            with open(path, "wb") as fh:
                fh.write(blob)
            argv = sys.argv
            sys.argv = ["der_dump.py", path]
            try:
                buf = _Out()
                with redirect_stdout(buf):
                    dd.main()
            finally:
                sys.argv = argv
            self.assertIn("total len 3", buf.getvalue())
            self.assertIn("INT 01", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
