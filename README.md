# V2339FA（iQOO Neo9S Pro）Bootloader 解锁与 Root：工具与流程

![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg) ![Python](https://img.shields.io/badge/Python-3.11%2B-blue.svg) ![Platform](https://img.shields.io/badge/Platform-Windows-lightgrey.svg)

中文 | [English](README.en.md)

在**没有官方解锁通道**的 vivo iQOO Neo9S Pro（V2339FA / PD2339，MT6989W，固件 14.0.16.2）上，用一次**临时 root** 导出 LK，
给 LK 打补丁并让 preloader 的验签照样通过，写入**非活跃槽**，再用补丁 LK 自带的 fastboot 完成解锁，最后把活跃槽也换成
补丁 LK；随后把官方 KernelSU 的 LKM 装进 `init_boot`，得到重启后保留的 root。2026-12-03 在一台真机上全部走通，
本仓库是这条路线的代码、步骤和实测记录。适合想在同机型上复现这条路线、或研究 MediaTek LK 验签与 A/B 切槽的安全研究者；
动手前先读 [docs/05-safety-rules.md](docs/05-safety-rules.md)。

> [!WARNING]
>
> - **解锁会清空 /data**（LK 自己的行为，首启即恢复出厂）。这是 LK 在写 seccfg 与 RPMB，**回不到出厂的锁定状态**。
> - **补丁 LK 必须一直留着。** 原厂 LK 在解锁态下的启动行为只有【仿真】结论（校验失败、重启循环），所以**不要把原厂 LK 刷回去、
>   不要点任何“回锁”**；OTA / 线刷会往槽里写原厂 LK，升级前自己先想清楚这一点。解锁清数据后系统更新的设置回到默认，记得重新关掉自动下载。
> - **本机没有已验证的“不靠 Android 的救砖手段”**（深刷 DA2 从未起活，`oem reboot-edl` 未实测）。解锁用的工具因此只在解锁成功之后才碰活跃槽；
>   永久 root 那一步写的则是活跃槽的 `init_boot_a`，同样没有已实测的恢复手段。这不等于零风险。
> - 实测样本只有**一台设备、一个固件版本**。偏移量和常量都绑定在具体的 LK / 内核构建上，换固件必须重新推导。
> - 解锁丢保修、触发支付/银行类应用的完整性检测，后果自负。

## 目录

1. [结果【实测】](#1-结果实测)
2. [五步原理](#2-五步原理)
3. [仓库结构](#3-仓库结构)
4. [快速开始](#4-快速开始)
5. [已知限制与未验证事项](#5-已知限制与未验证事项)
6. [验证状态](#6-验证状态)
7. [证据](#7-证据)
8. [不包含的内容](#8-不包含的内容)
9. [免责声明](#9-免责声明)
10. [许可](#10-许可)

## 1. 结果【实测】

2026-12-03 22:40–22:49：

| 项 | 结果 |
|---|---|
| `ro.boot.flash.locked` | `1` → **`0`** |
| `ro.boot.verifiedbootstate` | `green` → **`orange`** |
| `vbmeta.device_state` | `locked` → **`unlocked`** |
| 活动槽 | 全程 `_a` |
| SELinux | Enforcing（未被改动） |
| fastboot 段耗时 | 约 74 s（含 `reboot-bootloader` 二次进场复核）；清数据后首启约 7 分钟 |
| 重启后 | 状态保持 |

2026-12-03 23:53，永久 root：

| 项 | 结果 |
|---|---|
| KernelSU | 官方 v3.3.1（32680），LKM 模式，装在 `init_boot_a`；ramdisk 里的 `ksuinit` 与 `kernelsu.ko` 和官方资产的 sha256 一致 |
| `adb shell su -c id` | **`uid=0(root)`**，`context=u:r:ksu:s0` |
| SELinux | Enforcing（未被改动） |
| 重启后 | 两次重启各约 33 s 开机，root 保留；`flash.locked=0`、`orange`、活动槽 `_a` 不变 |

**改不回去的**：两槽 LK 都是补丁版，misc 被 `set_active` 改写，secure / seccfg / RPMB 由 LK 自身改写，/data 已清。
（永久 root 可以回退：写回原厂 `init_boot_a` 即无 root，但这条退路没有执行过。）

## 2. 五步原理

```
Android（锁定，A 槽）                                    PC
────────────────────────────                            ────────────────────────────────────────────────
timer caps ksu      临时 root（进程内 uid 0 + KernelSU）
                    ↓ adb（root）
dd 读分区 ───────────────────────────────────────────▶  backup/        备份 + 双端 sha256
                                                       lk/            修补 lk_b / lk_a，生成 misc 切槽镜像
lk_write_prep.py    push → check → write ──────────────  （root dd：先 lk_b 后 misc，整分区回读校验）
adb reboot bootloader
    B 槽补丁 LK 的 fastboot   ◀────────────────────────  unlock/        UsbDk 直连 + 裸命令帧
        veify unlock → flash:lk_a → set_active:a → reboot-bootloader 复核 → reboot
Android（已解锁，A 槽，数据已清）
    ⑤ 可选：官方 ksud boot-patch 生成 init_boot 镜像 ──▶  ksu/          PC 侧逐项核对
            initboot_stage.sh（由 timer caps ksu 启动）四道闸 → dd 写 init_boot_a → 回读
    ▼
Android（已解锁 + 永久 root：KernelSU LKM）
```

**① 临时 root（CVE-2026-98260）** — [docs/01-root.md](docs/01-root.md)
POSIX CPU timer 的 UAF。借 tracefs 的页分配事件泄出 cred / task / k_itimer 的地址和线性映射基址，用留下的悬空 timerqueue 节点在
`rb_erase` 里做定向写。这台机器有两道守卫（`vr.ko`、`mkp.ko`），直接改 uid 会被杀或 panic；`caps` 配方改成**只写能力集**，再走内核自己的
`capset → setresgid → setresuid` 拿到两道守卫都放行的 uid 0，并把全局 SELinux 置为 permissive。`timer caps ksu` 在此之上用官方 ksud 的
`late-load` 临时拉起 KernelSU。**重启即失效**，不改任何分区。

**② 导出 LK** — [docs/02-backup-and-lk-extract.md](docs/02-backup-and-lk-extract.md)
root adb shell 下 `dd` 读分区到 PC，PC 与手机两端各算一次 sha256。本机备份了 53 块。LK 分区是个“容器”：`lk`、`bl2_ext`、`aee`、
`lk_main_dtb`、`lk_dtbo` 五个子镜像，各带 512 字节头与 cert1 / cert2。对账结论：`lk_a` 与固件包 `lk.img` 逐字节相同；`lk_b` 是另一套较旧的构建。

**③ 修补 LK** — [docs/03-lk-patch.md](docs/03-lk-patch.md)
- **解锁逻辑**：本机 LK 的 fastboot 解锁命令是 `veify unlock`（不是 AOSP 的 `flashing unlock`），落到 `seed_auth()`；开机还有一次
  `unlock2` 校验。把 `seed_auth` 入口改成 `mov w0, #0; ret`（lk 子镜像 `+0x62690`，8 字节），任何令牌都算通过。
- **验签**：S 芯片 preloader 对 LK 做全套校验（证书链 → ARB → 头 → 镜像），没有私钥不能重签。办法是 **cert2 hash-override**：在未改动的已签名
  cert2 前面插一个 DER `[0]` 块，写入新的头哈希与镜像哈希；验签器按 OID 取到的是这个块，而签名验证仍针对原 cert2。preloader 与 bl2_ext 的
  真实验证代码在 Unicorn 里接受这种镜像【仿真】，真机 preloader 也接受了【实测】。
- **切槽**：只改 misc 里的 `bootloader_control`（目标槽 priority 15 / tries 7 / successful 0，另一槽 priority 14），重算 CRC，全镜像只差 6 字节。

**④ 写入并解锁** — [docs/04-write-and-unlock.md](docs/04-write-and-unlock.md)
root 下 `dd` 写补丁 `lk_b` 与 misc（先 lk 后 misc，每次整分区回读比对 sha256）；`adb reboot bootloader` 后 preloader 加载 B 槽补丁 LK；
主机经 **UsbDk 直连**（不装驱动）用**裸命令帧**发 `veify unlock` → `flash:lk_a` → `set_active:a`，再 `reboot-bootloader` 回来确认
`current-slot=a`、`unlocked=yes`，最后放行回 Android。

**⑤ 永久 root（可选）** — [docs/06-permanent-root.md](docs/06-permanent-root.md)
官方 `ksud boot-patch` 把 init_boot 的 ramdisk 改成 `init` = ksuinit、`init.real` = 原厂 init、`kernelsu.ko`、`ksu_config`；开机时
ksuinit 在 first-stage init 就把 LKM 加载进内核。镜像在手机上以 shell 身份生成、PC 侧逐项核对后，再借 ① 的临时 root 用 `dd` 写进
活跃槽的 `init_boot_a`（四道闸 + 整分区回读）。镜像里的 vbmeta 是原样搬过来的、摘要不再匹配，解锁态下被设备容忍。

## 3. 仓库结构

| 目录 | 内容 | 阶段 |
|---|---|---|
| `exploit/` | CVE-2026-98260 移植（fork 自 [YuKongA/CVE-2026-98260](https://github.com/YuKongA/CVE-2026-98260)，MIT），本机 profile `kbuilds/6.1.57-android14-11-v2339fa.h`，`ksu_stage/`（KernelSU 临时激活），`build.sh`；`derive/`（从内核产物推导常量）、`verify/`（配方的离线模型）、`analysis/`（守卫模块分析）、`probes/` | ① |
| `backup/` | `backup_partitions.sh`（只读备份 + 双端 sha256）、`compare_backup.py`（与固件包对账） | ② |
| `lk/` | `lk_container.py`（解包）、`lk_patch_build.py`（打补丁 + cert2 override）、`misc_slot_build.py`（切槽镜像）、`pl_verify_emu.py` / `b2_verify_emu.py` / `lk_handler_emu.py`（用真实验证代码做 Unicorn 仿真）、证书与交叉引用工具、`ghidra/`（定位补丁点） | ②③ |
| `unlock/` | `pc_usbdk.py`（UsbDk 直连）、`lk_write_prep.py`（root 侧写入）、`lk_unlock_session.py`（fastboot 侧解锁）、`make_plan.py` + `plan.json`（尺寸与哈希） | ④ |
| `ksu/` | `initboot_stage.sh`（写入阶段）、`ksu_bootimg_inspect.py` / `ksu_ramdisk_list.py` / `ksu_ramdisk_extract.py`（PC 侧核对 init_boot 镜像） | ⑤ |
| `tools/` | 上游的内核镜像提取器 `extract/`（Rust，Apache-2.0）与移植诊断源码 | 移植到别的内核 |
| `docs/` | 分阶段说明（01–04、06）、防砖指南（05）、出处说明、一手记录与参考 | — |

怎么用：目录与阶段列一一对应，按第 2 节的五步顺序取用；每一步的完整命令在第 4 节快速开始里，各目录的细节见对应的阶段文档。

`out/`（不存在于仓库中）存放所有从设备导出或为设备生成的东西：备份、补丁镜像、计划文件、运行日志。

## 4. 快速开始

### 前置条件清单

- Windows 主机（fastboot 通道依赖 `UsbDkHelper.dll`；安装 UsbDk 运行库，本机为 1.0.22）。
- `adb`（platform-tools）。
- Python 3（实测 3.14）。
- `pip install unicorn capstone pyelftools lz4`（`lk/` 的仿真与交叉引用工具；`exploit/derive/` 用 pyelftools；`ksu/` 的 ramdisk 工具用 lz4）。
- Android NDK（编译 exploit，实测 r29）。
- 手机上已安装 KernelSU 管理器（`timer caps ksu` 用它自带的 ksud）。
- 可选：Ghidra 12.1.4 + pyghidra（`lk/ghidra/`）。

### 命令

```sh
# ① 提权 → 临时 root
exploit/build.sh "$ANDROID_NDK_HOME"                       # 产物 timer 与实测二进制逐字节相同
adb push exploit/timer exploit/ksu_stage/ffskick exploit/ksu_stage/ksu_stage.sh /sdcard/
adb push exploit/ksu_stage/ksu_bin /sdcard/                # Enforcing 下直推 /data/local/tmp 会 fchown EPERM，经 /sdcard 中转
adb shell "cp /sdcard/timer /sdcard/ffskick /sdcard/ksu_stage.sh /data/local/tmp/ && cp -r /sdcard/ksu_bin /data/local/tmp/ \
           && chmod 755 /data/local/tmp/timer /data/local/tmp/ffskick /data/local/tmp/ksu_stage.sh /data/local/tmp/ksu_bin/setprop && sync"
adb shell "cd /data/local/tmp && ./timer caps ksu"          # 约 5 秒；KernelSU Live
adb shell "/system/bin/su -c id"                            # uid=0(root)

# ② 备份（只读）
bash backup/backup_partitions.sh out/backup misc lk_a lk_b boot_a boot_b init_boot_a init_boot_b \
     vendor_boot_a vendor_boot_b vbmeta_a vbmeta_b preloader_raw_a preloader_raw_b seccfg secure
python -I lk/lk_container.py out/backup/lk_b.img out/lk_b_split

# ③ 构建补丁镜像（纯离线）
python -I lk/lk_patch_build.py out/backup/lk_b.img lk seed_auth_zero out/lk_b_unlock.img
python -I lk/lk_patch_build.py out/backup/lk_a.img lk seed_auth_zero out/lk_a_unlock.img
python -I lk/misc_slot_build.py out/backup/misc.img out/misc_switch_b.img --target b --no-fastboot
python -I unlock/make_plan.py out/backup out out/plan.json --active a --target b

# ④ 写入并解锁
python -I unlock/lk_write_prep.py --plan out/plan.json push      # 需要上一步的 permissive 窗口
python -I unlock/lk_write_prep.py --plan out/plan.json check
python -I unlock/lk_write_prep.py --plan out/plan.json write     # dry-run
python -I unlock/lk_write_prep.py --plan out/plan.json write --execute --approval "我已书面批准本次写入"
python -I unlock/lk_unlock_session.py --plan out/plan.json unlock  # dry-run：会重启进 fastboot 再回来
python -I unlock/lk_unlock_session.py --plan out/plan.json unlock --execute --approval "我已书面批准本次写入"

# ⑤ 永久 root（可选；写的是活跃槽的 init_boot_a，先读 docs/05 与 docs/06）
unzip -j -o KernelSU_v3.3.1_32680-release.apk 'lib/arm64-v8a/libksud.so' -d out/ksu     # 官方 APK 与 ksud 的 sha256 见 docs/06 第 2 节
#   手机上（shell 身份）：./ksud boot-patch -b init_boot_stock.img --partition init_boot -o ksu_out --out-name init_boot_ksu.img --allow-shell
adb pull /data/local/tmp/ksu_out/init_boot_ksu.img out/init_boot_ksu.img
python -I ksu/ksu_bootimg_inspect.py out/backup/init_boot_a.img out/init_boot_ksu.img    # PC 侧逐项核对
python -I ksu/ksu_ramdisk_list.py   out/backup/init_boot_a.img out/init_boot_ksu.img
#   把 ksu/initboot_stage.sh 里的 STOCK / NEW 改成你自己两个镜像的 sha256，按 docs/06 第 3 节推送后：
adb shell "cd /data/local/tmp && ./timer caps ksu"                                      # 此时 ksu_stage.sh 就是 initboot_stage.sh
```

每个阶段的细节、判据和失败分支见对应文档；动手之前请先读 [docs/05-safety-rules.md](docs/05-safety-rules.md)。
`unlock/plan.json` 里提交的是实测那台设备的值，作为参照；**换一台机器必须自己重新生成**（misc 的哈希是设备专属的）。
`ksu/initboot_stage.sh` 里的两个 sha256 同理。

## 5. 已知限制与未验证事项

### 换机器 / 换固件必须重做的

- **偏移量绑定构建**：补丁点 `lk+0x62690` 与原字节只在 14.0.16.2 的两个 LK 上核对过；exploit 常量只在内核 `6.1.57-android14-11-maybe-dirty` 上核对过。
  换固件要用 `lk/ghidra/` 重新定位 `seed_auth` 并重做 `exploit/kbuilds/` 的 profile（`tools/extract` 可辅助）。
- **主机通道只在 Windows 上做过**。本机 LK fastboot 不认标准 AOSP 帧（`"host"` + 长度），只认裸命令；UsbDk 的 redirect 必须在设备到场 ≥20 秒后发起。

### 本机实测的边界

- **`timer caps` 成功率**：合计 14 次发射 12 次成功；2 次 panic（一次在 plant1 命中后的 `wait4` 回收窗口，
  另一次进程日志停在第 3/3 段），都约 90 秒后自动重启，重启后干净。发射**必须带模式参数**。
- **SELinux**：`timer caps` 把 enforcing 置 0 是**全局**副作用，重启即恢复。KernelSU 的模块 init 会把 enforcing 拉回 1。

### 没验证过的

- **未验证**：`oem reboot-edl` 的真机行为；原厂 LK 在解锁态的真实启动表现（只有【仿真】）；其它固件 / 其它机器；B 槽 Android 能否启动。
- **永久 root 只验证过一个组合**：官方 KernelSU v3.3.1 的 `boot-patch` LKM 产物 + 本机固件，在**已解锁**的机器上。回退方法（写回原厂
  `init_boot_a`、`flash:init_boot_a`）没有执行过；`init_boot_b` 没有动；锁定态下改 `init_boot` 的后果没有实测。

## 6. 验证状态

以下各项在本仓库内可以独立复现，均已在文档中写明：

| 可复现项 | 判据 | 出处 |
|---|---|---|
| `exploit/build.sh` 的两个产物 | NDK r29（clang 21）下与实测二进制**逐字节相同**（sha256） | [docs/01 §3](docs/01-root.md)；哈希也写在脚本头注释 |
| `lk/` 的补丁与切槽镜像 | 从备份重建出的镜像与实测刷入的镜像 sha256 相同；`unlock/make_plan.py` 每次重算核对，任一不符不出计划文件 | [docs/03 §4、§7](docs/03-lk-patch.md) |
| Unicorn 仿真 | preloader 与 bl2_ext 的真实验证代码在 Unicorn 里接受补丁镜像【仿真】，破坏签名 / 写错哈希的对照组被拒 | [docs/03 §3、§6](docs/03-lk-patch.md) |
| `ksu/` 的镜像核对脚本 | `ksu_bootimg_inspect.py` / `ksu_ramdisk_list.py` 对原厂与补丁 init_boot 镜像的判据与结果见 [docs/06 §4](docs/06-permanent-root.md) | [docs/06 §4](docs/06-permanent-root.md) |

单元测试与 CI：`python -I tests/run_tests.py`、`python -I tests/check_docs.py`，workflow 见 `.github/workflows/ci.yml`。

## 7. 证据

- [docs/evidence/](docs/evidence/)：独立复验报告、补丁清单（只有哈希与偏移）、永久 root 的管理器
  [截图](docs/evidence/screenshots/manager_after_boot.png)。
  证据分级：【实测】判别性实验 + 日志实物；【静态】本机二进制核对；【仿真】Unicorn 模型内成立；【推断】有依据链。
- 可复现性：`exploit/build.sh` 的两个产物与实测二进制 sha256 相同（见脚本头注释）；`lk/lk_patch_build.py` 与 `lk/misc_slot_build.py` 从备份重建出的
  镜像与实测刷入的镜像 sha256 相同（`unlock/make_plan.py` 每次都会重算核对）。
- 各文件来自哪里、相对实测原件改了什么：[docs/provenance.md](docs/provenance.md)。

## 8. 不包含的内容

设备或固件的任何镜像（原厂分区、补丁后镜像）、编译产物、反编译出的厂商代码、Ghidra 工程、设备专属分区（nvdata、persist、seccfg 等）、
KernelSU 的 APK 或二进制。补丁镜像必须由你从**自己设备的备份**生成，KernelSU 从它的官方 release 获取。

## 9. 免责声明

- [DISCLAIMER.md](DISCLAIMER.md)：动手前必读的风险说明与免责条款。
- [docs/05-safety-rules.md](docs/05-safety-rules.md)：防砖指南（分区禁令、红线、写前清单、写后核对）。

## 10. 许可

MIT（见 [LICENSE](LICENSE)），沿用上游 YuKongA/CVE-2026-98260 的许可并保留其版权声明；`tools/extract/` 为 Apache-2.0。出处与第三方说明见
[NOTICE](NOTICE)。

