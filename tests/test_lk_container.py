# -*- coding: utf-8 -*-
"""lk_container.parse / main 的解析与切分测试（纯文件处理，离线）。"""
import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "lk")):
    if p not in sys.path:
        sys.path.insert(0, p)

import lk_container                                     # noqa: E402
from lkdata import (BL2_DSIZE, C1LEN_BL2, C1LEN_LK, C2LEN_BL2, C2LEN_LK,  # noqa: E402
                    C2SIG, EXT_MAGIC32, LK_DSIZE, SEED_AUTH_OFF, SEED_AUTH_ORIG,
                    TAIL_PAD, align16, make_container, pattern)


class TestLkContainerParse(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.img = make_container()
        cls.parts = lk_container.parse(cls.img)

    def test_entry_names_and_order(self):
        names = [p["name"] for p in self.parts]
        # lk_container.parse 把 cert1 / cert2 也当作独立条目切出来（每个 magic 一条）
        self.assertEqual(names, ["lk", "cert1", "cert2", "bl2_ext", "cert1", "cert2"])

    def test_sub_image_fields(self):
        lk = self.parts[0]
        self.assertEqual(lk["off"], 0)
        self.assertEqual(lk["dsize"], LK_DSIZE)
        self.assertEqual(lk["maddr"], 0x00200000)
        self.assertEqual(lk["mode"], 2)
        self.assertEqual(lk["ext_magic"], EXT_MAGIC32)
        self.assertEqual((lk["hdr_version"], lk["img_type"], lk["img_list_end"], lk["align_size"]),
                         (1, 1, 0, 1))
        self.assertEqual(len(lk["payload"]), LK_DSIZE)
        # payload = 合成 pattern，且 seed_auth 补丁点上是 lk_patch_build.PATCHES 记录的原字节
        expect = bytearray(pattern(LK_DSIZE))
        expect[SEED_AUTH_OFF:SEED_AUTH_OFF + 8] = SEED_AUTH_ORIG
        self.assertEqual(lk["payload"], bytes(expect))

    def test_cert_bytes_layout(self):
        # 子镜像 payload 之后紧跟 cert1 头 → 间距 0
        self.assertEqual(self.parts[0]["cert_bytes"], 0)
        # cert1 payload 之后到 cert2 头之间的对齐填充
        c1 = self.parts[1]
        gap = c1["cert_bytes"]
        self.assertGreaterEqual(gap, 0)
        self.assertEqual(c1["off"] + lk_container.HDR + c1["dsize"] + gap, self.parts[2]["off"])
        # 最后一个 cert2 条目后面只剩尾部零填充
        last = self.parts[-1]
        self.assertEqual(last["off"] + lk_container.HDR + last["dsize"] + last["cert_bytes"],
                         len(self.img))

    def test_offsets_contiguous_and_total(self):
        # 各条目头位置与手工布局一致
        lk_off = 0
        c1_off = lk_off + lk_container.HDR + LK_DSIZE
        c2_off = c1_off + lk_container.HDR + C1LEN_LK          # 0x120 已 16 对齐，无填充
        bl2_off = c2_off + lk_container.HDR + align16(C2LEN_LK)
        offs = [p["off"] for p in self.parts]
        self.assertEqual(offs, [lk_off, c1_off, c2_off, bl2_off,
                                bl2_off + lk_container.HDR + BL2_DSIZE,
                                align16(bl2_off + lk_container.HDR + BL2_DSIZE + lk_container.HDR + C1LEN_BL2)])
        # parse 到末尾：总大小 = 最后条目 off + HDR + dsize + 尾填充
        self.assertEqual(self.parts[-1]["off"] + lk_container.HDR + C2LEN_BL2 + TAIL_PAD, len(self.img))

    def test_main_writes_payload_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            img_path = os.path.join(tmp, "lk.img")
            outdir = os.path.join(tmp, "split")
            with open(img_path, "wb") as f:
                f.write(self.img)
            buf = io.StringIO()
            argv = sys.argv
            sys.argv = ["lk_container.py", img_path, outdir]
            try:
                with redirect_stdout(buf):
                    lk_container.main()
            finally:
                sys.argv = argv
            lk_bin = os.path.join(outdir, "lk.bin")
            bl2_bin = os.path.join(outdir, "bl2_ext.bin")
            self.assertTrue(os.path.isfile(lk_bin))
            self.assertTrue(os.path.isfile(bl2_bin))
            self.assertTrue(os.path.isfile(os.path.join(outdir, "cert1.bin")))
            self.assertTrue(os.path.isfile(os.path.join(outdir, "cert2.bin")))
            with open(lk_bin, "rb") as f:
                self.assertEqual(len(f.read()), LK_DSIZE)
            with open(bl2_bin, "rb") as f:
                self.assertEqual(f.read(), pattern(BL2_DSIZE))
            # 控制台输出包含解析摘要
            self.assertIn("sub-image", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
