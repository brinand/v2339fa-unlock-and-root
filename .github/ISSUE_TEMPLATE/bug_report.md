---
name: Bug 报告 / 脚本缺陷
about: 报告离线脚本、仿真工具、构建脚本或文档中的问题
title: "[Bug] "
labels:
  - bug
assignees: ""
---

> **脱敏与上传红线（提交前必查）**
> - **禁止贴设备序列号**：提交前将日志、`getvar:all`、命令输出中的序列号全部打码（如替换为 `REDACTED`）。
> - **禁止贴本机用户目录路径**：改用相对路径或脱敏路径。
> - **禁止上传任何分区镜像、厂商二进制、反编译代码或设备专属数据**（详见 [docs/05-safety-rules.md](../../docs/05-safety-rules.md)）。

## 1. 问题摘要（必填）

简要说明遇到的问题以及涉及的文件或模块（例如 `exploit/build.sh`、`lk/lk_patch_build.py`、`unlock/make_plan.py` 等）：

## 2. 复现步骤与精确命令（必填）

列出执行顺序与完整命令（请确认使用 `python -I`）：

```sh
# 在此粘贴脱敏后的复现命令
```

## 3. 预期行为与实际输出（必填）

- **预期行为**：
- **实际输出 / 完整报错**（已脱敏）：

```text
# 在此粘贴报错或日志片段
```

## 4. 环境信息（必填）

- 主机系统与终端（例如 Windows + Git Bash）：
- Python 版本（`python -I --version`）：
- 相关依赖版本（按涉及模块填写：`unicorn` / `capstone` / `pyelftools` / Android NDK / UsbDk / Ghidra）：

## 5. 设备与分区基线（涉及真机步骤时必填）

- 机型（型号 / 代号）：
- 固件版本：
- `uname -r`：
- `lk_a` / `lk_b` / `misc` 分区大小与 `sha256`（勿上传镜像）：
  - `lk_a`：大小 = ，sha256 =
  - `lk_b`：大小 = ，sha256 =
  - `misc`：大小 = ，sha256 =
- `getvar:all` 文本（已打码序列号）：

```text
# 如有请粘贴
```

## 6. 提交前核查（必填）

- [ ] 已阅读 [DISCLAIMER.md](../../DISCLAIMER.md) 与 [docs/05-safety-rules.md](../../docs/05-safety-rules.md)
- [ ] 已打码所有设备序列号与本机用户路径
- [ ] 未上传任何分区镜像、厂商二进制、反编译代码或设备专属数据
