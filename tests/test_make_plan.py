# -*- coding: utf-8 -*-
"""unlock/make_plan.py 端到端测试 + lk_write_prep.load_plan / lk_unlock_session.load_plan 断言。

全部离线、全部在 tempfile 里进行：
  - 备份目录：manifest.txt（backup/backup_partitions.sh 的 7 列格式）+ 合成的 lk_b / lk_a / misc 备份；
  - 输出目录：用被测函数（lk_patch_build.build / misc_slot_build.build）现场生成三份镜像；
  - 生成的 plan.json 只喂给两个纯读文件的 load_plan，绝不触碰任何设备脚本的可执行路径。

make_plan 的 LK 重建核对走 lk_patch_build（依赖 unicorn），所以没有 unicorn 时端到端用例 skip；
两条 load_plan 只读 JSON，不需要 unicorn。
"""
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "lk"), os.path.join(ROOT, "unlock")):
    if p not in sys.path:
        sys.path.insert(0, p)

import lk_common                                        # noqa: E402
import lkdata                                           # noqa: E402
import make_plan as mp                                  # noqa: E402  纯标准库
import misc_slot_build as msb                           # noqa: E402

try:
    import lk_patch_build as pb                         # noqa: E402  经 pl_verify_emu 需要 unicorn
    _HAS_UNICORN = True
    _IMPORT_REASON = ""
except ImportError as exc:
    _HAS_UNICORN = False
    _IMPORT_REASON = "未安装 unicorn（make_plan 的 LK 重建核对经 lk_patch_build 依赖它）：%s" % exc

MANIFEST_HEADER = "partition|bytes_expected|bytes_file|sha256_pc|sha256_phone|match|seconds"


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def write_plan_and_env():
    """构造一份完整可跑通的（备份目录, 输出目录）组合，返回两者路径与相关数据。"""
    lk_b_stock = lkdata.make_container(data=lkdata.pattern(lkdata.LK_DSIZE))
    lk_a_stock = lkdata.make_container(data=lkdata.pattern(lkdata.LK_DSIZE)[::-1])
    misc_stock = lkdata.make_misc()
    backups = {"lk_b": lk_b_stock, "lk_a": lk_a_stock, "misc": misc_stock}
    backup_dir = tempfile.mkdtemp(prefix="lk_backup_")
    with open(os.path.join(backup_dir, "manifest.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write(MANIFEST_HEADER + "\n")
        for name, data in backups.items():
            f.write("%s|%d|%s|%s|%s|OK|0.1\n" % (name, len(data), name + ".img", sha256(data), sha256(data)))
        f.flush()
    for name, data in backups.items():
        with open(os.path.join(backup_dir, name + ".img"), "wb") as f:
            f.write(data)
    out_dir = tempfile.mkdtemp(prefix="lk_out_")
    built = {}
    lk_b_out, side_b = pb.build(lk_b_stock, "lk", ["seed_auth_zero"])
    lk_a_out, side_a = pb.build(lk_a_stock, "lk", ["seed_auth_zero"])
    misc_out = msb.build(misc_stock, "b", fastboot=False)
    for name, blob, side in (("lk_b_unlock.img", lk_b_out, side_b),
                             ("lk_a_unlock.img", lk_a_out, side_a)):
        with open(os.path.join(out_dir, name), "wb") as f:
            f.write(blob)
        with open(os.path.join(out_dir, name + ".json"), "w", encoding="utf-8") as f:
            json.dump(side, f)
    with open(os.path.join(out_dir, "misc_switch_b.img"), "wb") as f:
        f.write(misc_out)
    built = dict(lk_b=lk_b_out, lk_a=lk_a_out, misc=misc_out,
                 lk_b_stock=lk_b_stock, lk_a_stock=lk_a_stock, misc_stock=misc_stock)
    return backup_dir, out_dir, built


class _TempDirsTestCase(unittest.TestCase):
    def _prepare(self):
        return write_plan_and_env()

    def _cleanup(self, backup_dir, out_dir):
        for d in (backup_dir, out_dir):
            for name in os.listdir(d):
                os.remove(os.path.join(d, name))
            os.rmdir(d)


def run_make_plan(backup_dir, out_dir, plan_path):
    """按 make_plan 的 CLI 形态调用它的 main()（stdout 喂给 sink，避免刷屏）。"""
    argv = sys.argv
    sys.argv = ["make_plan.py", backup_dir, out_dir, plan_path, "--active", "a", "--target", "b"]
    try:
        class Sink(io.StringIO):
            def reconfigure(self, **kw):        # make_plan.main 会 reconfigure stdout
                pass
        buf = Sink()
        with redirect_stdout(buf):
            rc = mp.main()
    finally:
        sys.argv = argv
    return rc, buf.getvalue()


@unittest.skipUnless(_HAS_UNICORN, _IMPORT_REASON or "需要 unicorn 生成端到端夹具")
class TestLoadPlan(unittest.TestCase):
    """lk_write_prep.load_plan / lk_unlock_session.load_plan：只读 JSON。
    夹具复用 make_plan 端到端流程（需要 unicorn），load_plan 本身不依赖 unicorn。"""

    def test_write_prep_and_session_load_plan(self):
        sys.path.insert(0, os.path.join(ROOT, "unlock"))
        import lk_write_prep as wp
        try:
            import lk_unlock_session as us      # import pc_usbdk / lk_fastboot_live（无设备副作用）
        except Exception as exc:                # pragma: no cover - Linux 上 wintypes 等不可用
            self.skipTest("lk_unlock_session 在此环境 import 不了（%s）；load_plan 本身只用 json" % exc)
        backup_dir, out_dir, built = write_plan_and_env()
        try:
            plan_path = os.path.join(out_dir, "plan.json")
            rc, output = run_make_plan(backup_dir, out_dir, plan_path)
            self.assertEqual(rc, 0, output)
            old_out = lk_common.OUT
            lk_common.OUT = out_dir             # 两个 load_plan 用 P.OUT 拼镜像路径
            try:
                images, order = wp.load_plan(plan_path)
                image, sha = us.load_plan(plan_path)
            finally:
                lk_common.OUT = old_out
            # write 一侧：顺序与每张镜像的 node / size / 文件 / 前后哈希
            self.assertEqual(order, ("lk_b", "misc"))
            lk_b = images["lk_b"]
            self.assertEqual(lk_b["node"], "/dev/block/by-name/lk_b")
            self.assertEqual(lk_b["size"], len(built["lk_b_stock"]))
            self.assertEqual(lk_b["file"], os.path.join(out_dir, "lk_b_unlock.img"))
            self.assertEqual(lk_b["before"], [sha256(built["lk_b_stock"])])
            self.assertEqual(lk_b["after"], sha256(built["lk_b"]))
            misc = images["misc"]
            self.assertEqual(misc["node"], "/dev/block/by-name/misc")
            self.assertEqual(misc["file"], os.path.join(out_dir, "misc_switch_b.img"))
            # BCB command 为空的备份接受两个 "before"：原样 + 带 bootonce-bootloader 标记的
            marked = bytearray(built["misc_stock"])
            marked[0:32] = mp.BCB_MARK.ljust(32, b"\0")
            self.assertEqual(misc["before"], [sha256(built["misc_stock"]), sha256(bytes(marked))])
            self.assertEqual(misc["after"], sha256(built["misc"]))
            # flash 一侧：lk_a_unlock 镜像与钉死的 sha256
            self.assertEqual(image, os.path.join(out_dir, "lk_a_unlock.img"))
            self.assertEqual(sha, sha256(built["lk_a"]))
            self.assertTrue(os.path.isfile(image))
        finally:
            for d in (backup_dir, out_dir):
                for name in os.listdir(d):
                    os.remove(os.path.join(d, name))
                os.rmdir(d)


@unittest.skipUnless(_HAS_UNICORN, _IMPORT_REASON)
class TestMakePlanEndToEnd(_TempDirsTestCase):
    def test_plan_written_with_expected_fields(self):
        backup_dir, out_dir, built = write_plan_and_env()
        try:
            plan_path = os.path.join(out_dir, "plan.json")
            rc, output = run_make_plan(backup_dir, out_dir, plan_path)
            self.assertEqual(rc, 0, output)
            with open(plan_path, encoding="utf-8") as f:
                plan = json.load(f)
            self.assertEqual(plan["slots"], {"active": "a", "target": "b"})
            self.assertEqual(plan["write"]["order"], ["lk_b", "misc"])
            self.assertEqual(plan["write"]["partitions"]["lk_b"]["file"], "lk_b_unlock.img")
            self.assertEqual(plan["write"]["partitions"]["misc"]["file"], "misc_switch_b.img")
            self.assertEqual(plan["flash"]["lk_a_unlock"]["sha256"], sha256(built["lk_a"]))
            self.assertEqual(plan["flash"]["lk_a_unlock"]["size"], len(built["lk_a_stock"]))
        finally:
            for d in (backup_dir, out_dir):
                for name in os.listdir(d):
                    os.remove(os.path.join(d, name))
                os.rmdir(d)

    def test_backup_hash_mismatch_fails(self):
        backup_dir, out_dir, built = self._prepare()
        try:
            # 破坏 misc 备份的一个字节（bootloader_control 之外的填充区）：与 manifest 的 sha256 不符
            path = os.path.join(backup_dir, "misc.img")
            data = bytearray(open(path, "rb").read())
            data[0x900] ^= 0xFF
            open(path, "wb").write(bytes(data))
            plan_path = os.path.join(out_dir, "plan.json")
            rc, output = run_make_plan(backup_dir, out_dir, plan_path)
            self.assertEqual(rc, 1, output)
            self.assertIn("backup sha256 differs from manifest.txt", output)
            self.assertFalse(os.path.exists(plan_path))
        finally:
            self._cleanup(backup_dir, out_dir)

    def test_missing_image_fails(self):
        backup_dir, out_dir, built = self._prepare()
        try:
            os.remove(os.path.join(out_dir, "lk_a_unlock.img"))
            plan_path = os.path.join(out_dir, "plan.json")
            rc, output = run_make_plan(backup_dir, out_dir, plan_path)
            self.assertEqual(rc, 1, output)
            self.assertIn("lk_a_unlock.img: missing in", output)
            self.assertFalse(os.path.exists(plan_path))
        finally:
            self._cleanup(backup_dir, out_dir)

    def test_manifest_not_ok_row_fails(self):
        backup_dir, out_dir, built = self._prepare()
        try:
            path = os.path.join(backup_dir, "manifest.txt")
            lines = open(path, encoding="utf-8").read().splitlines()
            fixed = []
            for ln in lines:
                if ln.startswith("lk_b|"):
                    ln = ln.replace("|OK|", "|MISMATCH|")
                fixed.append(ln)
            open(path, "w", encoding="utf-8", newline="\n").write("\n".join(fixed) + "\n")
            plan_path = os.path.join(out_dir, "plan.json")
            rc, output = run_make_plan(backup_dir, out_dir, plan_path)
            self.assertEqual(rc, 1, output)
            self.assertIn("PROBLEM: lk_b: manifest says MISMATCH", output)
            self.assertFalse(os.path.exists(plan_path))
        finally:
            self._cleanup(backup_dir, out_dir)


if __name__ == "__main__":
    unittest.main()
