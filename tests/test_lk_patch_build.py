# -*- coding: utf-8 -*-
"""lk_patch_build.build 的构建测试：补丁点、cert2 hash-override、整体平移与 manifest。

lk_patch_build 在模块级 import pl_verify_emu（它 import unicorn），没有 unicorn 时 skip。
"""
import hashlib
import json
import os
import struct
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lk"))
sys.path.insert(0, ROOT)

try:
    import lk_patch_build as pb                     # noqa: E402  经 pl_verify_emu 需要 unicorn
    import pl_verify_emu as m                       # noqa: E402
    _HAS_UNICORN = True
    _IMPORT_REASON = ""
except ImportError as exc:                          # pragma: no cover
    _HAS_UNICORN = False
    _IMPORT_REASON = "未安装 unicorn（lk_patch_build.py 经 pl_verify_emu.py 依赖它）：%s" % exc

from lkdata import (C1LEN_LK, C2LEN_LK, SEED_AUTH_NEW, SEED_AUTH_OFF,  # noqa: E402
                    align16, make_container, patch_payload, pattern)


@unittest.skipUnless(_HAS_UNICORN, _IMPORT_REASON)
class TestPatchBuild(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.orig = make_container()
        cls.out, cls.manifest = pb.build(cls.orig, "lk", ["seed_auth_zero"])

    def _lk_info(self, blob):
        return m.parse_container(blob)["lk"]

    def test_patch_point_replaced(self):
        # 补丁点 8 字节被替换为 mov w0,#0; ret
        data_off = self._lk_info(self.out)["hdr"] + 0x200
        self.assertEqual(self.out[data_off + SEED_AUTH_OFF:data_off + SEED_AUTH_OFF + 8], SEED_AUTH_NEW)
        # 其余 payload 与原容器逐字节相同
        self.assertEqual(self.out[data_off:data_off + SEED_AUTH_OFF],
                         self.orig[data_off:data_off + SEED_AUTH_OFF])

    def test_patch_point_must_match(self):
        # 原字节不符时必须报错退出（SystemExit）
        bad = bytearray(self.orig)
        data_off = self._lk_info(bytes(bad))["hdr"] + 0x200
        bad[data_off + SEED_AUTH_OFF] ^= 0xFF
        with self.assertRaises(SystemExit) as cm:
            pb.build(bytes(bad), "lk", ["seed_auth_zero"])
        self.assertIn("original bytes mismatch", str(cm.exception.code))
        self.assertIn("+0x%x" % SEED_AUTH_OFF, str(cm.exception.code))

    def test_cert2_rewritten_and_grown(self):
        lk = self._lk_info(self.out)
        lk0 = self._lk_info(self.orig)
        # cert2 头长度字段 = override 块(90) + 原 cert2
        self.assertEqual(lk["c2len"], 90 + lk0["c2len"])
        self.assertEqual(struct.unpack_from("<I", self.out, lk["c2"] + 4)[0], lk["c2len"])
        # cert2 内容 = 新 override 块 + 原封不动的原 cert2（签名仍对着原件验）
        hh = hashlib.sha256(self.out[lk["hdr"]:lk["hdr"] + 0x200]).digest()
        dsize = struct.unpack_from("<I", self.out, lk["hdr"] + 4)[0]
        raw = self.out[lk["hdr"] + 0x200:lk["hdr"] + 0x200 + dsize]
        ih = hashlib.sha256(raw + b"\0" * ((-len(raw)) % 16)).digest()   # 补零到 16 字节倍数
        new_cert2 = self.out[lk["c2"] + 0x200:lk["c2"] + 0x200 + lk["c2len"]]
        self.assertEqual(new_cert2[:90], m.override_block(hh, ih))
        self.assertEqual(new_cert2[90:], self.orig[lk0["c2"] + 0x200:lk0["c2"] + 0x200 + lk0["c2len"]])
        # override 块里的哈希确实是补丁后头 / 镜像的哈希
        blk = m.override_block(hh, ih)
        self.assertEqual(m.field(blk, 2, 4)[1:], hh)
        self.assertEqual(m.field(blk, 2, 1)[1:], ih)
        # 增量 = align16(新 cert2) - align16(旧 cert2)
        growth = align16(lk["c2len"]) - align16(lk0["c2len"])
        self.assertEqual(self.manifest["growth"], growth)
        self.assertEqual(self.manifest["cert2_len_new"], lk["c2len"])
        self.assertEqual(self.manifest["cert2_len_old"], lk0["c2len"])
        self.assertEqual(self.manifest["cert2_offset"], lk0["c2"])

    def test_trailing_content_shifted_and_total_size_kept(self):
        lk0 = self._lk_info(self.orig)
        growth = self.manifest["growth"]
        self.assertGreater(growth, 0)
        self.assertEqual(len(self.out), len(self.orig))          # 总大小不变
        # cert2 区域之后的内容（bl2_ext 等）整体后移 growth 字节
        start_old = lk0["c2"] + 0x200 + align16(lk0["c2len"])
        start_new = start_old + growth
        self.assertEqual(self.out[start_new:], self.orig[start_old:len(self.orig) - growth])
        # 被顶掉的只是尾部零填充
        self.assertEqual(self.orig[len(self.orig) - growth:], bytes(growth))
        # bl2_ext 的全部字节原样保留，只是平移
        bl2_old = m.parse_container(self.orig)["bl2_ext"]
        bl2_new = m.parse_container(self.out)["bl2_ext"]
        self.assertEqual(bl2_new["hdr"], bl2_old["hdr"] + growth)
        self.assertEqual(bl2_new["dsize"], bl2_old["dsize"])
        self.assertEqual(self.out[bl2_new["hdr"]:bl2_new["hdr"] + 0x200 + bl2_new["dsize"]],
                         self.orig[bl2_old["hdr"]:bl2_old["hdr"] + 0x200 + bl2_old["dsize"]])
        self.assertEqual(self.manifest["sub_images"]["bl2_ext"]["hdr"], bl2_new["hdr"])

    def test_manifest_sha256_and_file_output(self):
        self.assertEqual(self.manifest["source_size"], len(self.orig))
        self.assertEqual(self.manifest["target"], "lk")
        self.assertEqual(self.manifest["patches"][0]["name"], "seed_auth_zero")
        self.assertEqual(self.manifest["sha256"], hashlib.sha256(self.out).hexdigest())
        # main() 把 manifest 写成 <out>.json sidecar，sha256 与输出文件一致
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "lk.img")
            dst = os.path.join(tmp, "out.img")
            with open(src, "wb") as f:
                f.write(self.orig)
            argv = sys.argv
            sys.argv = ["lk_patch_build.py", src, "lk", "seed_auth_zero", dst]
            try:
                pb.main()
            finally:
                sys.argv = argv
            with open(dst, "rb") as f:
                written = f.read()
            with open(dst + ".json", encoding="utf-8") as f:
                side = json.load(f)
            self.assertEqual(written, self.out)
            self.assertEqual(side["sha256"], hashlib.sha256(written).hexdigest())

    def test_unknown_target_key_error(self):
        with self.assertRaises(KeyError):
            pb.build(self.orig, "nope", ["seed_auth_zero"])


if __name__ == "__main__":
    unittest.main()
