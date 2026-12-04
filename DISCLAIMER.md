# 免责声明（Disclaimer）

> **English summary:** This repository documents a bootloader unlock procedure verified on **one device and one firmware build** (vivo iQOO Neo9S Pro / V2339FA / PD2339, MT6989W, firmware `14.0.16.2`, kernel `6.1.57-android14-11-maybe-dirty`). Use **only on your own device** and in compliance with local laws. Unlocking wipes `/data` (factory reset on first boot) and modifies `seccfg` / RPMB irreversibly; the patched LK must stay on the device (do **not** flash back stock LK or relock, and note that OTA / full flashes overwrite LK with stock); there is **no verified Android-independent unbrick path** for this device (the optional permanent-root step writes the active slot's `init_boot` and likewise has no tested recovery path); offsets and constants are build-specific; unlocking voids the warranty and may trigger integrity checks in banking or payment apps. The software and documentation are provided "AS IS" under the MIT License without warranty of any kind, and the authors assume no liability for any loss or damage.

动手执行本仓库中的任何脚本或步骤之前，请完整阅读本声明及 [防砖守则（docs/05-safety-rules.md）](docs/05-safety-rules.md)。继续使用即表示你已理解并自行承担以下全部风险：

1. **仅限本人设备与合法用途**
   - 本仓库的工具与文档仅用于**你自己所有**的设备，用于个人研究与学习。
   - 使用者必须遵守所在地适用的法律法规；不得用于未经授权的设备或任何违法用途。

2. **解锁会清空 `/data` 且不可回到出厂锁定状态**
   - 解锁过程中由设备 LK 自身改写 `seccfg`、`secure` 与 RPMB，并在首启时清空 `/data`（恢复出厂）。
   - 执行前请自行备份并确认会丢失的全部内容（账号、应用数据、`/data` 下厂商标识目录等）。
   - 解锁后的状态**回不到出厂的锁定状态**（两槽 LK 均为补丁版，`misc`、`secure`、`seccfg` 与 RPMB 均已被改写）。

3. **补丁 LK 必须保留、严禁回锁、注意 OTA / 线刷风险**
   - **补丁 LK 必须一直留在设备上。** 原厂 LK 在解锁态下的启动行为目前只有【仿真】结论（校验失败、重启循环），没有在真机上验证过。
   - **不要把原厂 LK 刷回去，也不要执行任何「回锁」操作**（包括但不限于 `fastboot flashing lock`、`flashing lock_critical`、`oem lock`、任何 `veify lock` 类变体或第三方工具里的回锁按钮）。锁定态下校验失败是致命的，两槽为补丁 LK 时回锁的行为未做过查验。
   - **OTA 升级与线刷包会往分区槽写回原厂 LK。** 任何系统更新或线刷操作前，必须先自行评估这一后果。解锁清空 `/data` 后系统更新的设置回到默认，请重新关闭自动下载。

4. **没有已验证的「不靠 Android 的救砖手段」**
   - 本机深刷通道（DA2）从未起活；已实测的下载模式入口全部依赖先执行 `adb reboot`；`oem reboot-edl` 只有静态分析、未在真机实测。
   - 启动链一旦写坏，**没有已验证的方法能恢复**。
   - 实测中写活跃槽只有两次，都在解锁成功之后：解锁那次经 LK 自己的 `flash:` 写 `lk_a`，永久 root 那次用 root dd 写 `init_boot_a`（[docs/06-permanent-root.md](docs/06-permanent-root.md)）。两次都没有已实测的恢复手段，这**不等于零风险**。两次都是在设备所有者知情并书面同意之后做的——防砖指南里「先有一条已实测的恢复通道」这一条并没有满足；你照做同样等于接受这个风险。

5. **永久 root 这一步写的是活跃槽的 `init_boot_a`**
   - 只验证过一个组合：官方 KernelSU v3.3.1 的 `boot-patch` LKM 产物 + 本机固件，在**已解锁**的机器上。锁定态下改 `init_boot` 的后果没有实测。
   - 回退方法（写回原厂 `init_boot_a`，或经 fastboot 通道 `flash:init_boot_a`）只是设计过，**没有执行过**；`init_boot_b` 没有动。
   - KernelSU 是 GPL-3.0 的第三方项目，本仓库不包含它的任何二进制；它由你从官方 release 获取并自行核对哈希。

6. **极小样本与构建强绑定**
   - 实测样本只有**一台设备、一个固件版本**（vivo iQOO Neo9S Pro / V2339FA / PD2339，MT6989W，固件 `14.0.16.2`，内核 `6.1.57-android14-11-maybe-dirty`）。
   - 补丁偏移（如 `seed_auth` 位于 `lk+0x62690`）、原字节及 exploit 常量均绑定在具体的 LK / 内核构建上；换固件或换机型必须重新推导与独立验证，切勿直接套用。
   - `timer caps` 临时提权存在内核 panic 风险（合计实测 14 次发射 12 次成功、2 次 panic，约 90 秒自动重启）；其余未验证事项见 [README.md](README.md) 第 5 节。

7. **保修与应用兼容性影响**
   - 解锁 Bootloader 会**失去官方保修**。
   - 解锁状态（`verifiedbootstate=orange`、`vbmeta.device_state=unlocked`）会触发支付、银行类等应用的完整性检测或风控限制。

8. **无担保与免责**
   - 本仓库代码与文档按 [MIT License](LICENSE)（`tools/extract/` 按 [Apache-2.0](tools/extract/LICENSE)）以「现状（AS IS）」提供，不附带任何明示或暗示的担保。
   - 因使用或无法使用本仓库内容导致的任何直接或间接损失（包括但不限于设备变砖、数据丢失、保修失效、功能异常或合规后果），均由使用者自行承担，作者与贡献者不承担任何责任。
