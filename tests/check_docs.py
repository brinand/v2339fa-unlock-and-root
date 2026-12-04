#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""仓库卫生检查：CI 与本地都能跑，`python -I tests/check_docs.py`，发现问题退出码非 0。

检查项：
  1. 所有 .md 里的相对链接目标存在（跳过 http(s) / 锚点 / mailto；链接相对所在 .md 的目录解析）。
  2. 文本文件不出现 `<OWNER>` 占位符或 `C:\Users\<name>` / `C:/Users/<name>` 硬编码路径
     （`%USERPROFILE%` 允许）。设备序列号不在此检查范围内。
  3. 所有 .py 能 compile()（只在内存编译，不写 .pyc）。
  4. 所有 .sh 一律 LF 行尾。
"""
import os
import re
import sys

sys.dont_write_bytecode = True

# Windows runners default to cp1252 on stdout; the messages below are UTF-8.
try:
    sys.stdout.reconfigure(encoding="utf-8")
except (AttributeError, OSError):
    pass


HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)

SKIP_DIRS = {".git", "__pycache__", "node_modules", "out", "target"}

TEXT_EXTS = {".md", ".py", ".sh", ".txt", ".json", ".yml", ".yaml", ".c", ".h", ".cc", ".hpp",
             ".toml", ".cfg", ".ini", ".rs", ".lock", ".template", ".xml", ".html", ".css"}
TEXT_NAMES = {"LICENSE", "NOTICE", ".gitignore", ".gitattributes", "CODEOWNERS", "Cargo.toml"}

# [文本](目标) 或 [文本](<目标> "标题")；图片链接是同样的形态，一并检查
LINK_RE = re.compile(r"\[[^\]]*\]\(\s*(?:<([^<>]+)>|([^)\s]+))(?:\s+\"[^\"]*\")?\s*\)")
SKIP_SCHEMES = ("http://", "https://", "mailto:", "#")

OWNER_PLACEHOLDER = "<OWNER>"
USER_PATH_RE = re.compile(r"[cC]:[\\/][uU]sers[\\/][^\s\\/${}]+", re.ASCII)


def repo_files():
    for root, dirs, files in os.walk(REPO):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            if name.startswith(".git") and name not in TEXT_NAMES:
                continue
            yield os.path.join(root, name)


def is_text(path):
    base = os.path.basename(path)
    if base in TEXT_NAMES:
        return True
    return os.path.splitext(base)[1].lower() in TEXT_EXTS


def iter_texts():
    for path in repo_files():
        if is_text(path):
            yield path


def check_md_links(problems):
    n_links = 0
    for path in iter_texts():
        if os.path.splitext(path)[1].lower() != ".md":
            continue
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
        base = os.path.dirname(path)
        for m in LINK_RE.finditer(text):
            target = (m.group(1) or m.group(2)).strip()
            if not target or target.lower().startswith(SKIP_SCHEMES):
                continue
            path_part = target.split("#", 1)[0]
            if not path_part:
                continue                      # 纯锚点
            if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", path_part):
                continue                      # 其它 scheme（含 http 变体），不当作文件
            full = os.path.normpath(os.path.join(base, path_part))
            n_links += 1
            if not os.path.exists(full):
                problems.append("%s: 链接目标不存在: (%s)" % (os.path.relpath(path, REPO), target))
    return n_links


def check_owner_and_user_paths(problems):
    self_path = os.path.abspath(__file__)
    for path in iter_texts():
        if os.path.abspath(path) == self_path:
            continue                          # 本文件里写的就是这两个模式本身
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
        rel = os.path.relpath(path, REPO)
        if OWNER_PLACEHOLDER in text:
            problems.append("%s: 出现 %s 占位符" % (rel, OWNER_PLACEHOLDER))
        for m in USER_PATH_RE.finditer(text):
            problems.append("%s: 硬编码用户路径 %r（应使用相对路径或 %%USERPROFILE%%）" % (rel, m.group(0)))


def check_py_compile(problems):
    n = 0
    for path in iter_texts():
        if os.path.splitext(path)[1].lower() != ".py":
            continue
        n += 1
        with open(path, encoding="utf-8", errors="replace") as f:
            src = f.read()
        try:
            compile(src, path, "exec")        # 只在内存编译，不产生 .pyc
        except SyntaxError as exc:
            problems.append("%s: 语法错误: %s" % (os.path.relpath(path, REPO), exc))
    return n


def check_sh_lf(problems):
    n = 0
    for path in iter_texts():
        if os.path.splitext(path)[1].lower() != ".sh":
            continue
        n += 1
        with open(path, "rb") as f:
            data = f.read()
        if b"\r" in data:
            problems.append("%s: .sh 文件含 CR（必须 LF 行尾）" % os.path.relpath(path, REPO))
    return n


def main():
    problems = []
    n_links = check_md_links(problems)
    check_owner_and_user_paths(problems)
    n_py = check_py_compile(problems)
    n_sh = check_sh_lf(problems)
    if problems:
        print("check_docs: %d 个问题" % len(problems))
        for p in problems:
            print("PROBLEM: " + p)
        return 1
    print("check_docs: OK（.md 链接 %d 个、.py %d 个、.sh %d 个，无 <OWNER> / 硬编码用户路径）"
          % (n_links, n_py, n_sh))
    return 0


if __name__ == "__main__":
    sys.exit(main())
