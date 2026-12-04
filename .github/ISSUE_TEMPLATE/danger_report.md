---
name: 设备异常 / 危险状态报告
about: 执行写入或解锁流程时出现异常、掉线、报错或状态不符（请先停手）
title: "[Danger] "
labels:
  - safety
  - incident
assignees: ""
---

> **先停手！立即执行以下止损动作：**
> 1. **不要盲目重试任何写操作**（不要重复 `dd`、不要重复 `flash:`、不要叠加第二次写入）。
> 2. 若在 `veify unlock` 之后、`flash:lk_a` 或 `set_active:a` 失败且设备仍在线，**禁止 `reboot`**，保持当前连接与状态。
> 3. **严禁执行任何回锁操作**（`flashing lock`、`flashing lock_critical`、`oem lock`、`veify lock` 等），**严禁刷回原厂 LK**。
> 4. 先完整阅读 [docs/05-safety-rules.md](../../docs/05-safety-rules.md)（特别是 §4、§5）与 [docs/04-write-and-unlock.md](../../docs/04-write-and-unlock.md) §6 失败分支，再填写本报告。

## 1. 执行到哪一步（必填）

- 最后执行的脚本与完整参数（例如 `lk_write_prep.py write --execute`、`lk_unlock_session.py unlock --execute`）：
- 发生异常的具体阶段（勾选或补充）：
  - [ ] `timer caps` / `timer caps ksu`（panic / 重启 / 失败）
  - [ ] `lk_write_prep.py push` 或 `check`
  - [ ] `lk_write_prep.py write`（`lk_b` 写入 / 回读）
  - [ ] `lk_write_prep.py write`（`misc` 写入 / 回读）
  - [ ] `adb reboot bootloader` 后等待 fastboot 到场 / UsbDk redirect
  - [ ] `veify unlock`
  - [ ] `flash:lk_a`
  - [ ] `set_active:a`
  - [ ] `reboot-bootloader` 二次进场复核
  - [ ] 永久 root：`ksu/initboot_stage.sh`（写 `init_boot_a` / 回读；见 [docs/06-permanent-root.md](../../docs/06-permanent-root.md) 第 5 节）
  - [ ] 其它：
- 异常发生时的现象与时间线（是否掉线、120 s 自动重启、超时、报错文本）：

## 2. 当前设备可达状态（必填）

- **是否还能进入 Android**：`能` / `不能` / `重启循环` / `黑屏无响应` / `未尝试重启（保持现场）`
- **是否还能进入 LK fastboot**（`USB\VID_0E8D&PID_201C`）：`能` / `不能` / `未确认`
- **USB 端口与连接情况**（是否 USB 2.0 固定物理口、期间是否松动或掉线）：

## 3. 当前 `getvar` 与系统状态（必填，已脱敏）

如当前在 fastboot 下，粘贴 `current-slot`、`unlocked` 及完整 `getvar:all`（**序列号打码**）：

```text
# getvar:all 输出（已脱敏）
```

如当前已回到 Android，粘贴只读状态（`ro.boot.slot_suffix`、`ro.boot.flash.locked`、`ro.boot.verifiedbootstate`、`vbmeta.device_state`、SELinux 模式、`boot_id`）：

```text
# Android 只读状态（已脱敏）
```

## 4. 设备与备份核对（必填）

- 机型与固件版本：
- `uname -r`：
- 写前是否已完成 [backup/backup_partitions.sh](../../backup/backup_partitions.sh) 双端校验备份：`是` / `否`
- `lk_a` / `lk_b` / `misc` 备份大小与 `sha256`（勿上传镜像）：
  - `lk_a`：
  - `lk_b`：
  - `misc`：

## 5. PC 侧运行日志（必填，已脱敏）

粘贴 `out/logs/` 中本次运行日志的关键部分（**打码序列号与本机路径**，勿上传设备端 logcat/bugreport 或分区镜像）：

```text
# PC 侧运行日志（已脱敏）
```

## 6. 提交前核查（必填）

- [ ] 我已停止所有进一步的写操作，未盲目重试
- [ ] 我未执行任何回锁命令，也未刷回原厂 LK
- [ ] 我已阅读 [docs/05-safety-rules.md](../../docs/05-safety-rules.md) 与 [DISCLAIMER.md](../../DISCLAIMER.md)
- [ ] 已打码所有设备序列号与本机用户路径，未上传任何分区镜像或设备专属数据
