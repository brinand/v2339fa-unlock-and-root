---
name: 适配反馈（其它固件 / 机型）
about: 反馈其它固件版本或机型的只读信息、偏移推导或离线仿真结果
title: "[Port] "
labels:
  - porting
assignees: ""
---

> **重要提醒**
> - 本仓库的实测样本仅有一台 vivo iQOO Neo9S Pro（V2339FA / PD2339，MT6989W，固件 `14.0.16.2`，内核 `6.1.57-android14-11-maybe-dirty`）。
> - `seed_auth` 偏移（`lk+0x62690`）、原字节及 exploit 常量均绑定具体构建，**切勿直接将它们用于其它固件或机型**。
> - **禁止上传任何分区镜像、厂商二进制、反编译代码或设备专属数据**；所有日志与文本须先打码设备序列号与本机用户路径。

## 1. 设备与固件基线（必填）

- 机型（型号 / 代号）：
- SoC：
- 固件版本：
- `uname -r` 完整输出：
- 当前活跃槽（`ro.boot.slot_suffix`）：

## 2. 关键分区元数据（必填，勿传镜像）

请填写通过只读命令或 `backup/backup_partitions.sh` 得到的分区大小（`blockdev --getsize64`）与整分区 `sha256`：

| 分区 | 分区大小（字节） | 整分区 `sha256` | 备注（如是否与固件包一致） |
|---|---|---|---|
| `lk_a` | | | |
| `lk_b` | | | |
| `misc` | | | |

## 3. `getvar:all` 输出文本（必填，已脱敏）

通过只读探针（如 `unlock/lk_fastboot_live.py` 或 `unlock/lk_unlock_session.py probe`）获取，**序列号须打码**：

```text
# 在此粘贴脱敏后的 getvar:all 输出
```

## 4. 适配进度与证据分级（必填）

请按本仓库证据分级标准标注每项结论（**【实测】【静态】【仿真】【推断】**）：

- **阶段 ①（临时 root / `exploit/`）**：内核常量推导、`verify_s5.py` 或 `tools/extract` 检查结果：
- **阶段 ②（备份与解包 / `backup/`、`lk/lk_container.py`）**：LK 容器结构、子镜像列表与尺寸：
- **阶段 ③（补丁与仿真 / `lk/`）**：`seed_auth` 定位情况（偏移与原字节，勿贴反编译源码）、`pl_verify_emu.py` / `b2_verify_emu.py` / `lk_handler_emu.py` 离线仿真结果：
- **阶段 ④（只读 fastboot 通道 / `unlock/`）**：UsbDk 直连、裸命令帧及只读 `probe` / `dltest` 结果：

## 5. 提交前核查（必填）

- [ ] 已阅读 [DISCLAIMER.md](../../DISCLAIMER.md)、[docs/05-safety-rules.md](../../docs/05-safety-rules.md)
- [ ] 已打码所有设备序列号与本机用户路径
- [ ] 未上传任何分区镜像、厂商二进制、反编译代码或设备专属数据
- [ ] 所有技术结论已标注证据等级（【实测】【静态】【仿真】【推断】）
