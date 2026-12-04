#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""测试入口：python -I tests/run_tests.py

标准库 unittest，discover tests/test_*.py；不引入 pytest。依赖 unicorn 的用例在
没有安装 unicorn 的环境会自行 skip。`python -I` 不会把脚本目录放进 sys.path，
所以这里显式把仓库根加入 sys.path，供测试模块定位 lk/ 与 unlock/。
"""
import os
import sys
import unittest

sys.dont_write_bytecode = True          # 仓库里不能留下 __pycache__ / .pyc

# Windows runners default to cp1252 on stdout; the messages below are UTF-8.
try:
    sys.stdout.reconfigure(encoding="utf-8")
except (AttributeError, OSError):
    pass


HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
if REPO not in sys.path:
    sys.path.insert(0, REPO)


def main():
    suite = unittest.defaultTestLoader.discover(HERE, pattern="test_*.py")
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    skipped = len(result.skipped)
    print("\n%d test(s), skipped %d" % (result.testsRun, skipped))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
