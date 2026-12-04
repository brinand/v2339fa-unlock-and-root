# -*- coding: utf-8 -*-
"""misc_slot_build 的解析 / 构建测试：切槽元数据改写、CRC 重算、--fastboot 开关、非法输入退出。"""
import os
import sys
import unittest
import zlib

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lk"))
sys.path.insert(0, ROOT)

import misc_slot_build as msb                          # noqa: E402  纯标准库
from lkdata import make_misc                           # noqa: E402

BOOTCTRL = 0x800


class TestMiscParse(unittest.TestCase):
    def test_parse_valid(self):
        d = make_misc()
        p = msb.parse(d)
        self.assertEqual(p["suffix"], "_a")
        self.assertEqual(p["magic"], 0x42414342)
        self.assertEqual(p["version"], 1)
        self.assertEqual(p["nb_slot"], 2)
        # (priority, tries, successful, verity)
        # parse 固定返回 4 个槽；合成的镜像只有前两个槽有值
        self.assertEqual(p["slots"][:2], [(15, 0, 1, 1), (15, 0, 0, 0)])
        self.assertEqual(p["slots"][2:], [(0, 0, 0, 0), (0, 0, 0, 0)])
        self.assertEqual(p["crc_ok"], True)
        self.assertEqual(p["command"], b"")

    def test_parse_bad_crc(self):
        d = bytearray(make_misc())
        d[BOOTCTRL + 0x1C] ^= 0xFF                     # 只破坏 CRC 字段
        p = msb.parse(bytes(d))
        self.assertEqual(p["crc_ok"], False)
        self.assertNotEqual(p["crc"], zlib.crc32(bytes(d[BOOTCTRL:BOOTCTRL + 0x1C])) & 0xFFFFFFFF)

    def test_parse_command_field(self):
        d = make_misc(command=b"bootonce-bootloader")
        self.assertEqual(msb.parse(d)["command"], b"bootonce-bootloader")

    def test_describe_mentions_state(self):
        p = msb.parse(make_misc())
        text = msb.describe(p)
        self.assertIn("ok", text)
        bad = msb.parse(make_misc()[:BOOTCTRL + 0x10] + b"\xff" * 0x10)   # 破坏 CRC
        self.assertIn("BAD", msb.describe(bad))


class TestMiscBuild(unittest.TestCase):
    def test_build_target_b_keeps_other_slot_flags(self):
        d = make_misc()
        out = msb.build(d, "b", fastboot=False)
        p = msb.parse(out)
        # 目标槽 b：priority 15 / tries 7 / successful 0；另一槽 a：priority 14，successful 保持 1
        self.assertEqual(p["slots"][1], (15, 7, 0, 0))
        self.assertEqual(p["slots"][0], (14, 0, 1, 1))
        self.assertEqual(p["suffix"], "_a")            # 其余字段不动
        self.assertEqual(p["crc_ok"], True)            # CRC 重算后自洽
        self.assertEqual(p["command"], b"")            # fastboot=False：BCB command 不动

    def test_build_target_a(self):
        d = make_misc()
        out = msb.build(d, "a", fastboot=False)
        p = msb.parse(out)
        # 槽 a：priority 15 / tries 7 / successful 0（verity 位不动，仍是 1）
        self.assertEqual(p["slots"][0], (15, 7, 0, 1))
        # 槽 b：priority 14，tries/successful/verity 保持原值
        self.assertEqual(p["slots"][1], (14, 0, 0, 0))

    def test_whole_file_only_expected_bytes_differ(self):
        d = make_misc()
        out = msb.build(d, "b", fastboot=False)
        self.assertEqual(len(out), len(d))
        diff = [i for i in range(len(d)) if out[i] != d[i]]
        # 全文件只差 6 字节：槽 a 的 priority 字节(0x80C)、槽 b 的 priority/tries 字节(0x80E)、CRC 4 字节
        self.assertEqual(diff, [BOOTCTRL + 0x0C, BOOTCTRL + 0x0E,
                                BOOTCTRL + 0x1C, BOOTCTRL + 0x1D, BOOTCTRL + 0x1E, BOOTCTRL + 0x1F])
        # CRC 确实是按新的前 28 字节重算的（与旧值不同）
        self.assertEqual(int.from_bytes(out[BOOTCTRL + 0x1C:BOOTCTRL + 0x20], "little"),
                         zlib.crc32(out[BOOTCTRL:BOOTCTRL + 0x1C]) & 0xFFFFFFFF)
        self.assertNotEqual(out[BOOTCTRL + 0x1C:BOOTCTRL + 0x20], d[BOOTCTRL + 0x1C:BOOTCTRL + 0x20])

    def test_fastboot_switch_sets_bcb_command(self):
        d = make_misc()
        out = msb.build(d, "b", fastboot=True)
        p = msb.parse(out)
        self.assertEqual(p["command"], b"boot-fastboot")
        self.assertEqual(out[0:32], b"boot-fastboot".ljust(32, b"\0"))
        # 槽元数据与 --no-fastboot 变体一致，只是 command 区域多了 13 字节差异
        nofb = msb.build(d, "b", fastboot=False)
        diff = [i for i in range(len(out)) if out[i] != nofb[i]]
        self.assertEqual(diff, list(range(13)))

    def test_invalid_magic_exits(self):
        d = bytearray(make_misc())
        d[BOOTCTRL + 4] ^= 0xFF                        # magic 破坏
        with self.assertRaises(SystemExit) as cm:
            msb.build(bytes(d), "b", fastboot=False)
        self.assertIn("not a valid bootloader_control", str(cm.exception.code))

    def test_invalid_nb_slot_exits(self):
        d = make_misc(nb_slot=3)                       # nb_slot != 2（CRC 按 3 槽重算，仍然自洽）
        with self.assertRaises(SystemExit):
            msb.build(d, "b", fastboot=False)

    def test_invalid_crc_exits(self):
        d = bytearray(make_misc())
        d[BOOTCTRL + 0x1D] ^= 0x01                     # CRC 破坏
        with self.assertRaises(SystemExit):
            msb.build(bytes(d), "b", fastboot=False)


if __name__ == "__main__":
    unittest.main()
