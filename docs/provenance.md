# 出处说明（provenance）

本仓库由 2026-12-03 的项目工作目录整理而成，2026-12-04 补入永久 root 阶段（`ksu/`、`docs/06`），随后又加入测试与 CI、英文文档与社区文件。
本页说明每个文件从哪里来、相对实测时的原件改了什么、哪些东西没有带进来以及为什么。装配是脚本化的（逐文件记录来源与 sha256），
第 6 节的表由记录直接生成，覆盖除本页与 `provenance-files.json` 之外的每一个文件。

## 1. 代码的上游

- `exploit/`（除 `build.sh`、`derive/ verify/ analysis/ probes/`）、`tools/`：来自 [YuKongA/CVE-2026-98260](https://github.com/YuKongA/CVE-2026-98260)
  的本地分支 `v2339fa-local`（上游提交 `ddea812` 之上 12 个提交，HEAD `1f88d4e`）。上游是 MIT（`tools/extract/` Apache-2.0），
  `timer.c` 又改编自 `woshigenm/CVE-2026-98260`。本地分支相对上游的改动：V2339FA 的 profile、`caps` / `ksu` 模式、无参数拒绝运行、
  `ksu_stage/`、`backup/`，以及当时放在 `timer/ghidra/` 的 LK 工具。`exploit/` 取自前一个提交 `e694e8b`；`1f88d4e` 只新增了四个文件，
  它们是 `ksu/` 的来源。
- 其余代码（`lk/` 中不在上游分支里的部分、`unlock/` 的重写部分、`exploit/build.sh`、`exploit/derive|verify|analysis|probes/`、`tests/`）是本项目自己写的。

## 2. 相对实测原件的改动

实测跑通解锁与永久 root 用的文件，要么原样进入仓库，要么只做了下面这些改动。**保留的函数体未动**（`unlock/` 四个文件里保留的 42 个函数 / 常量
与原件逐字相同，用 AST 逐个比对过；之后只改过其中几处注释 / docstring，去掉开发过程中的编号，逻辑未变）。

| 文件 | 改动 | 原因 |
|---|---|---|
| `unlock/lk_common.py`（新文件名） | 原项目 `ghidra_scripts/lk_fastboot_probe.py` 中与传输无关的辅助函数：`log` `adb` `android_state` `wait_android` `do_getvar` `do_reboot` `wait_android_and_report`、`GETVARS`、`MTK_FASTBOOT`，全部原样；去掉 libusb / WinUSB 传输部分与 `main`；`ROOT` 指向仓库根，新增 `OUT` / `LOG_DIR`（默认 `<仓库>/out`、`out/logs`，环境变量 `LK_UNLOCK_OUT`）；`T0` 给了模块级默认值 | 原文件在导入时就需要 pyusb、`xingc_unlock.py`（未收录）和两个 WinUSB 脚本；实测走通的 UsbDk 直连路径一个都不需要 |
| `unlock/lk_fastboot_live.py` | 保留 `UsbDkFastboot`、`usbdk_direct_session`、`log`、`main`，全部原样；删掉 libusb 段（`usbdk_open`、`probe_descriptors` 等）和 `main` 里 `return` 之后的不可达代码；日志目录改为 `P.LOG_DIR` | 同上；那些函数属于已弃用的 libusb 路线 |
| `unlock/lk_unlock_session.py` | 改 import（`lk_common`）；`lk_a_unlock.img` 的路径与 pinned sha256 改为从计划文件读取（`--plan`）；日志目录改为 `P.LOG_DIR`；**补上缺失的 `stage_probe`**（原文件调用了这个未定义的函数，probe 阶段会 NameError——早期一次就是这样）；`stage_*`、`attach`、`download` 等全部原样 | 去掉对项目目录结构的依赖；修一个已知缺陷 |
| `unlock/lk_write_prep.py` | `IMAGES` / `ORDER` 两张写死的表改为从计划文件读取（`load_plan`，`--plan`），镜像路径相对 `OUT`；其余函数全部原样 | 换机器不必改代码 |
| `unlock/make_plan.py`、`unlock/plan.json`（新） | 生成 / 提交计划文件。`plan.json` 里的值 = 原先写死在两个脚本里的六个哈希与两个尺寸，由 `make_plan.py` 对实测用的备份与镜像重新生成后逐项相同 | 同上，并去掉手抄哈希 |
| `backup/backup_partitions.sh` | `ADB` 不再写死为本机路径（`${ADB:-adb}`）；第 2 行注释指向 `docs/05-safety-rules.md` | 去掉本机路径 |
| `lk/ghidra/lk_decomp.py`、`lk_funcs.py`、`lk_refs.py` | Ghidra 工程目录：环境变量 `LK_GHIDRA_PROJECT` 或 `<仓库>/out/ghidra_proj`，原为写死的本机路径 | 去掉本机路径 |
| `unlock/pc_usbdk.py` | 只改 docstring：UsbDk 头文件的出处改为上游地址 | 原文指向一个临时目录 |
| `exploit/derive/*.py` | 内核产物（`kernel.elf` / `vmlinux_symbolized.elf` / `kallsyms.txt` / `vmlinux.btf`）改为环境变量 `KERNEL_ARTIFACTS` 或 `KERNEL_ELF` / `VMLINUX_ELF` / `KALLSYMS` / `BTF`，默认 `<仓库>/out/kernel/` | 原为写死的本机路径 |
| `exploit/verify/verify_s5.py` | 源码树与证据日志的路径可由 `LINUX_SRC` / `S5_KMSG` / `S6_LOGS` / `KALLSYMS` 给出；缺证据日志时相应检查照旧跳过 | 原为相对项目目录的路径 |
| `lk/cert_fields.py` | 镜像哈希按 16 字节补零后再算（与 bootloader、`lk_patch_build.py` 一致） | 原版对原厂容器 5 个子镜像里有 3 个误报 `!=` |
| `exploit/ksu_stage/ksu_stage.sh` | 用的是 `kr_98260/build/` 里的 v9（多 `--allow-shell`），不是分支里提交的 v8 | v9 是后来实测的版本 |
| `exploit/ksu_stage/ksu_stage.sh` | 未改。脚本里有一行作者手机上 KernelSU 管理器的安装路径（`/data/app/~~…/libksud.so`，系统生成的随机目录名，不是个人信息），紧接着是通用的 `pm path` 回退；别的机器上走回退 | 保持与实测版本逐字节相同 |
| `ksu/ksu_bootimg_inspect.py` | 按 libavb 的结构重新解析 vbmeta 头与 descriptor，并把 hash descriptor 的摘要对着本镜像重算；ramdisk 改为按压缩魔数与 lz4_legacy 块大小报告 | 原版把 descriptor / rollback / flags 的字段偏移读早了 16 字节，从未走到 hash descriptor；“12 字节分段”解析把 lz4 legacy 魔数读成了段长度。当时下结论用的是 `ksu_ramdisk_list.py` 的清单与哈希。修正后在原厂与补丁 init_boot 镜像上核对过（`docs/evidence/logs/ksu_lkm/bootimg_inspect.out`） |
| `ksu/initboot_stage.sh`、`ksu/ksu_ramdisk_list.py`、`ksu/ksu_ramdisk_extract.py` | 未改 | 实测时推送的版本 |

整理后在新目录里重新跑过的东西：

- `exploit/build.sh`：`timer` 与 `ksu_stage/ffskick` 的 sha256 与实测二进制相同（NDK r29）。
- `exploit/verify/verify_s5.py` 对新编译的 `timer`：`ALL CHECKS PASS`（`LINUX_SRC` 指向 v6.1.57 源码）。
- `lk/lk_patch_build.py`、`lk/misc_slot_build.py`、`unlock/make_plan.py`：从实测备份重建的三个镜像 sha256 与实测刷入的相同。
- `lk/pl_verify_emu.py`、`lk/b2_verify_emu.py`、`lk/lk_handler_emu.py`：对重建镜像的输出与 [独立复验报告](evidence/reverify_2026-12-03.md) 一致。
- `ksu/` 的三个脚本对原厂与补丁 init_boot 镜像的输出：导出的 `init` / `init.real` / `kernelsu.ko` / `ksu_config` 与写入时那一次提取的 sha256 相同。
- `unlock/lk_write_prep.py` / `lk_unlock_session.py` 的设备相关路径**没有再上机**：改动只在路径与计划文件读取，写入 / 解锁逻辑未动。
- `ksu/initboot_stage.sh` 收录的就是实测时推送的那份（逐字节相同），仓库里没有再跑过。

## 3. 文档

| 仓库路径 | 来源 | 处理 |
|---|---|---|
| `docs/evidence/reverify_2026-12-03.md` | `lk_b_unlock_2026-12-03/verify/` | 独立复验报告；原样；打码 |
| `docs/evidence/screenshots/manager_after_boot.png` | `ksu_lkm_install_2026-12-03/screens/` | KernelSU 管理器首页；原样（只有版本、机型、固件指纹、SELinux 状态） |
| `docs/evidence/patch-manifests/` | `lk_b_unlock_2026-12-03/*.json`、`verify/` | 原样（只有哈希与偏移） |
| `docs/references/` | `V2339FA_开源BL解锁项目调研_2026-12-03.md`、`3rdparty_lk/README.md` | 原样 |
| `README.md`、`README.en.md`、`docs/01`–`06`、本页 | 新写 | 依据上面的证据文档；事实逐条对应，证据等级沿用。`README.en.md` 与 `docs/en/` 是英文翻译，中文原文为准 |
| `docs/en/` | 新写 | `docs/01`–`06` 的英文翻译，中文原文为准 |
| `DISCLAIMER.md`、`.github/`、`tests/`、`requirements.txt`、`.editorconfig` | 新写 | 仓库的免责声明、模板、测试与 CI；事实取自 README 与 docs |

**打码**：设备序列号 → `<SERIAL>`（43 处），本机用户目录 → `%USERPROFILE%`（1 处）。代码文件里没有这两样（原先写死的路径见第 2 节）。
2026-12-04 补入的文件检查过，不需要打码。

## 4. 没有带进来的东西

| 内容 | 原因 |
|---|---|
| 任何分区镜像、补丁后的 LK / misc / init_boot 镜像（`partitions_backup_2026-12-03/`、`lk_b_unlock_2026-12-03/*.img`、`ksu_lkm_install_2026-12-03/init_boot_a_ksu_v3.3.1.img`） | 厂商固件与设备专属数据。补丁镜像由 `lk/`、`ksu/` 从**你自己设备的备份**生成，结果可逐字节复现 |
| 编译产物（`timer`、`timer_caps`、`ffskick`、`probe1–3`、分支里提交的 `timer/timer`） | `exploit/build.sh` 可复现 |
| 反编译 / 反汇编稿（各子镜像的 Ghidra 导出、若干内核函数与锁状态函数的反编译结果） | 厂商代码的派生物；结论写在文档里，可用 `lk/ghidra/` 自行复现 |
| 从设备提取的厂商二进制（`lk_a/`、`lk_b/` 下的 `lk.bin` 等、`bl2_ext.bin`、`preloader_a_used.bin`、`kernel.elf`、`vmlinux*`、`preloader*.elf`、`DA1.elf` 等） | 同上；输入由 `backup/` 与 `lk/lk_container.py` 从自己的备份得到 |
| Ghidra 工程（`ghidra_proj/`、`_ghidra_proj/`） | 内含厂商二进制；用 `lk/ghidra/lk_import.py` 重建 |
| KernelSU 的 APK、`ksud`、`ksuinit`、`kernelsu.ko`，以及从补丁镜像里导出的这几项（`ksu_lkm_install_2026-12-03/ramdisk_extract/`、`tools_dl/kernelsu_lkm_research_2026-12-04/release_*`） | 第三方二进制（GPL-3.0）。从官方 release 获取；哈希对账见 [06](06-permanent-root.md) 第 2 节 |
| `kr_98260/notes/调研_KernelSU官方LKM安装流程_2026-12-04.md`、`tools_dl/kernelsu_lkm_research_2026-12-04/` | 调研笔记与快照大段引用了 KernelSU 的官方文档与源码；结论与出处写在 [06](06-permanent-root.md) |
| `ksu_lkm_install_2026-12-03/dmesg_after_first_ksu_boot.txt`、其余三张截图 | 设备端日志；黑屏与桌面截图与结论无关 |
| `postroot_hardening_2026-12-04/` | 进行中的另一项工作，与本路线无关；其中的应用列表与通知内容是个人信息 |
| `xingc_unlock.py` + `xingc_material/` | 参照 AGPL-3.0 项目（nebumtk）写的令牌签名工具，带一把自签私钥；流程已被 `seed_auth` 补丁取代，不依赖它 |
| 旧 WinUSB / libusb 路线：`lk_fastboot_ops.py`、`pc_bind_winusb.py`、`pc_winusb_raw.py`、`pc_make_fastboot_driver.py`、`pc_dev_props.ps1`、`pc_enum_mtk.ps1`、`tools_dl/fastboot_driver_2026-12-03/` | 实测弃用（winusb 启动失败 `0xC0000182`；libusb 的 UsbDk 后端不可靠）；含设备 USB 实例 ID；依赖 `xingc_unlock.py`。经过写在 [04](04-write-and-unlock.md) 第 1 节 |
| 旧 Ghidra 工程（基址错误的 LKProj）的脚本：`lk_lockmap.py`、`lk_disasm.py`、`lk_sboot.py`、`lk_xref.py`、`lk_base_scan.py`、`lk_verify_base.py`、`VerifyLK.py`、`pl_certverify.py`、`pl_refscan.py`、`pl_lkverify.py`、`pl_lockfunc.py`、`pl_adrp_scan.py`、`pl_bitfield_scan.py` | 对应工程已被正确的基址取代；保留的 `lk/ghidra/` 五个脚本覆盖同样的用途 |
| `lk/cert_sig_check.py` | 假设证书自签名，在**原厂**镜像上就全部报 FAIL；由运行真实验证代码的 `pl_verify_emu.py` 取代 |
| 设备端日志与逐次上机的记录：`kr_98260/logs/` 的 logcat / dmesg / bugreport、`kr_98260/notes/` 的逐次上机笔记、`*/session_logs/` 的运行日志、书面同意记录 | 含设备标识或属于逐次上机的过程记录；仓库只保留结论与可独立复现的检查输出 |
| `手机信息.md`、设备专属分区 | 个人 / 设备信息 |
| 深刷 DA 路线、GhostLock 路线的工具与文档，第三方仓库副本（mtkclient、lkpatcher、fenrir…），固件包与内核源码树 | 与本路线无关或非本项目作品；出处见 [NOTICE](../NOTICE) 与 [references/](references/) |
| `V2339FA_LK静态分析与Patch方案.md`（10 月） | 其“preloader 验 lk → 只 patch LK 不够”的结论已被 12-03 的真机结果推翻 |

## 5. 证据文档里的原始路径 → 仓库路径

| 证据文档里 | 仓库里 |
|---|---|
| `kr_98260/build/timer.c`（= 分支 `timer/timer.c`） | `exploit/timer.c` |
| `kr_98260/build/*.py` | `exploit/derive/`、`exploit/verify/`、`exploit/analysis/` |
| `kr_98260/build/{probe1-3.c, root_forensics.sh}` | `exploit/probes/` |
| `kr_98260/build/ksu_stage.sh`、`ffskick.c`、`ksu_bin/setprop` | `exploit/ksu_stage/` |
| `kr_98260/build/initboot_stage.sh`（= 分支 `timer/ksu_stage/initboot_stage.sh`；设备上叫 `/data/local/tmp/ksu_stage.sh`） | `ksu/initboot_stage.sh` |
| `ghidra_scripts/ksu_bootimg_inspect.py`、`ksu_ramdisk_list.py`、`ksu_ramdisk_extract.py`（= 分支 `timer/ghidra/`） | `ksu/` 同名文件 |
| `kr_98260/build/{backup_partitions.sh, compare_backup.py}` | `backup/` |
| `ghidra_scripts/*.py`（= 分支 `timer/ghidra/*.py`） | `lk/`、`lk/ghidra/`、`unlock/` |
| `ghidra_scripts/lk_fastboot_probe.py` | `unlock/lk_common.py`（辅助函数部分） |
| `ghidra_scripts/lk_unlock_session.py`、`lk_write_prep.py`、`lk_fastboot_live.py`、`pc_usbdk.py` | `unlock/` 同名文件 |
| `partitions_backup_2026-12-03/` | `out/backup/`（自己生成） |
| `lk_b_unlock_2026-12-03/*.img` | `out/`（自己生成） |
| `ksu_lkm_install_2026-12-03/init_boot_a_ksu_v3.3.1.img` | `out/init_boot_ksu.img`（自己生成） |
| `lk_slotmeta_2026-12-03/fastboot_probe/` | `out/logs/` |
| `ghidra_proj\LKSlot.gpr` | `out/ghidra_proj/`（自己生成） |

## 6. 逐文件清单

来源路径均相对项目工作目录；“本仓库新写”的文件没有来源。每个文件的来源路径、来源与仓库内文件的 sha256、改动说明见同目录的
[`provenance-files.json`](provenance-files.json)；"原样"的文件可以直接用 sha256 核对。

### `/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `.editorconfig` | —（本仓库新写） | 本仓库新写 |
| `.gitattributes` | —（本仓库新写） | 本仓库新写 |
| `.gitignore` | —（本仓库新写） | 本仓库新写 |
| `DISCLAIMER.md` | —（本仓库新写） | 本仓库新写 |
| `LICENSE` | —（本仓库新写） | 本仓库新写 |
| `NOTICE` | —（本仓库新写） | 本仓库新写 |
| `README.en.md` | —（本仓库新写） | 本仓库新写 |
| `README.md` | —（本仓库新写） | 本仓库新写 |
| `requirements.txt` | —（本仓库新写） | 本仓库新写 |

### `.github/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `pull_request_template.md` | —（本仓库新写） | 本仓库新写 |

### `.github/ISSUE_TEMPLATE/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `bug_report.md` | —（本仓库新写） | 本仓库新写 |
| `config.yml` | —（本仓库新写） | 本仓库新写 |
| `danger_report.md` | —（本仓库新写） | 本仓库新写 |
| `port_report.md` | —（本仓库新写） | 本仓库新写 |

### `.github/workflows/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `ci.yml` | —（本仓库新写） | 本仓库新写 |

### `backup/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `backup_partitions.sh` | `research_fetch/src/yk_cve-2026-98260/timer/backup/backup_partitions.sh` | 改动 — adb path is no longer hard-coded to the author's machine; comment now points at the published rules file |
| `compare_backup.py` | `research_fetch/src/yk_cve-2026-98260/timer/backup/compare_backup.py` | 原样 |

### `docs/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `01-root.md` | —（本仓库新写） | 本仓库新写 |
| `02-backup-and-lk-extract.md` | —（本仓库新写） | 本仓库新写 |
| `03-lk-patch.md` | —（本仓库新写） | 本仓库新写 |
| `04-write-and-unlock.md` | —（本仓库新写） | 本仓库新写 |
| `05-safety-rules.md` | —（本仓库新写） | 本仓库新写 |
| `06-permanent-root.md` | —（本仓库新写） | 本仓库新写 — written from the session-R records listed in its header |

### `docs/en/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `01-root.md` | —（本仓库新写） | 本仓库新写 — English translations of docs/01-06; the Chinese originals are authoritative |
| `02-backup-and-lk-extract.md` | —（本仓库新写） | 本仓库新写 — English translations of docs/01-06; the Chinese originals are authoritative |
| `03-lk-patch.md` | —（本仓库新写） | 本仓库新写 — English translations of docs/01-06; the Chinese originals are authoritative |
| `04-write-and-unlock.md` | —（本仓库新写） | 本仓库新写 — English translations of docs/01-06; the Chinese originals are authoritative |
| `05-safety-rules.md` | —（本仓库新写） | 本仓库新写 — English translations of docs/01-06; the Chinese originals are authoritative |
| `06-permanent-root.md` | —（本仓库新写） | 本仓库新写 — English translations of docs/01-06; the Chinese originals are authoritative |

### `docs/evidence/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `reverify_2026-12-03.md` | `lk_b_unlock_2026-12-03/reverify_2026-12-03.md` | 打码 |

### `docs/evidence/patch-manifests/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `lk_a_unlock.img.json` | `lk_b_unlock_2026-12-03/lk_a_unlock.img.json` | 原样 |
| `lk_b_unlock.img.json` | `lk_b_unlock_2026-12-03/lk_b_unlock.img.json` | 原样 |
| `lk_b_unlock.img.verify.log` | `lk_b_unlock_2026-12-03/verify/lk_b_unlock.img.verify.log` | 打码 |

### `docs/evidence/screenshots/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `manager_after_boot.png` | `ksu_lkm_install_2026-12-03/screens/manager_after_boot.png` | 原样 — KernelSU manager home screen: version, kernel version, model, build fingerprint, SELinux state; no personal data |

### `docs/references/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `open-source-unlock-projects-survey.md` | `V2339FA_开源BL解锁项目调研_2026-12-03.md` | 打码 |
| `third-party-lk-tools.md` | `3rdparty_lk/README.md` | 打码 |

### `exploit/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `README.upstream.md` | `research_fetch/src/yk_cve-2026-98260/README.md` | 改动 — one archive note added on top; its two root-relative links (LICENSE, tools/extract/LICENSE) point at this repository's paths |
| `build.sh` | —（本仓库新写） | 本仓库新写 |
| `kbuilds.h` | `research_fetch/src/yk_cve-2026-98260/timer/kbuilds.h` | 原样 |
| `timer.c` | `research_fetch/src/yk_cve-2026-98260/timer/timer.c` | 改动 — comments only: development development step numbers reworded; the compiled timer still matches the reference hash in build.sh |

### `exploit/analysis/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `apk_audit.py` | `kr_98260/build/apk_audit.py` | 原样 |
| `brotli_find.py` | `kr_98260/build/brotli_find.py` | 原样 |
| `deflate_find.py` | `kr_98260/build/deflate_find.py` | 原样 |
| `ko_decomp.py` | `kr_98260/build/ko_decomp.py` | 原样 |
| `ko_disasm.py` | `kr_98260/build/ko_disasm.py` | 原样 |
| `ko_scan.py` | `kr_98260/build/ko_scan.py` | 原样 |
| `ko_survey.py` | `kr_98260/build/ko_survey.py` | 原样 |
| `ko_syms.py` | `kr_98260/build/ko_syms.py` | 原样 |
| `lkm_offset_audit.py` | `kr_98260/build/lkm_offset_audit.py` | 原样 |
| `lkm_offset_audit2.py` | `kr_98260/build/lkm_offset_audit2.py` | 原样 |
| `vb_extract.py` | `kr_98260/build/vb_extract.py` | 原样 |

### `exploit/derive/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `btf_query.py` | `kr_98260/build/btf_query.py` | 改动 — local kernel artifacts (kernel.elf / kallsyms / BTF) are no longer hard-coded to the author's directory: environment variables KERNEL_ARTIFACTS (directory) or KERNEL_ELF / KALLSYMS / BTF / VMLINUX_ELF, default <repo>/out/kernel |
| `btf_struct.py` | `kr_98260/build/btf_struct.py` | 改动 — local kernel artifacts (kernel.elf / kallsyms / BTF) are no longer hard-coded to the author's directory: environment variables KERNEL_ARTIFACTS (directory) or KERNEL_ELF / KALLSYMS / BTF / VMLINUX_ELF, default <repo>/out/kernel |
| `check_order.py` | `kr_98260/build/check_order.py` | 改动 — local kernel artifacts (kernel.elf / kallsyms / BTF) are no longer hard-coded to the author's directory: environment variables KERNEL_ARTIFACTS (directory) or KERNEL_ELF / KALLSYMS / BTF / VMLINUX_ELF, default <repo>/out/kernel; header comment/import lines restored after a bad replacement during assembly (checked: compiles, runs) |
| `disasm_sites.py` | `kr_98260/build/disasm_sites.py` | 原样 |
| `elf_xref.py` | `kr_98260/build/elf_xref.py` | 原样 |
| `extract_sites.py` | `kr_98260/build/extract_sites.py` | 改动 — local kernel artifacts (kernel.elf / kallsyms / BTF) are no longer hard-coded to the author's directory: environment variables KERNEL_ARTIFACTS (directory) or KERNEL_ELF / KALLSYMS / BTF / VMLINUX_ELF, default <repo>/out/kernel |
| `kfunc_disasm.py` | `kr_98260/build/kfunc_disasm.py` | 改动 — local kernel artifacts (kernel.elf / kallsyms / BTF) are no longer hard-coded to the author's directory: environment variables KERNEL_ARTIFACTS (directory) or KERNEL_ELF / KALLSYMS / BTF / VMLINUX_ELF, default <repo>/out/kernel |
| `u64_consts.py` | `kr_98260/build/u64_consts.py` | 原样 |

### `exploit/kbuilds/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `6.1.138-android14-11-g7b9e94e37cfa-mi.h` | `research_fetch/src/yk_cve-2026-98260/timer/kbuilds/6.1.138-android14-11-g7b9e94e37cfa-mi.h` | 原样 |
| `6.1.57-android14-11-v2339fa.h` | `research_fetch/src/yk_cve-2026-98260/timer/kbuilds/6.1.57-android14-11-v2339fa.h` | 原样 |
| `6.12.69-android16-6-g242e1a07f878-ab15865446-4k.h` | `research_fetch/src/yk_cve-2026-98260/timer/kbuilds/6.12.69-android16-6-g242e1a07f878-ab15865446-4k.h` | 原样 |
| `6.12.69-android16-6-g5fd39602326e-ab16372235-4k.h` | `research_fetch/src/yk_cve-2026-98260/timer/kbuilds/6.12.69-android16-6-g5fd39602326e-ab16372235-4k.h` | 原样 |
| `6.6.118-android15-8-gf72a02f47f4b-abogki551678766-4k.h` | `research_fetch/src/yk_cve-2026-98260/timer/kbuilds/6.6.118-android15-8-gf72a02f47f4b-abogki551678766-4k.h` | 原样 |

### `exploit/ksu_stage/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `ffskick.c` | `research_fetch/src/yk_cve-2026-98260/timer/ksu_stage/ffskick.c` | 改动 — comments only: session number reworded; the compiled ffskick still matches the reference hash |
| `ksu_stage.sh` | `kr_98260/build/ksu_stage.sh` | 改动 — v9 (v8 + --allow-shell) as used; comments only: development step numbers reworded - the file pushed to the device hashed 9aac86d2…, behaviour identical |

### `exploit/ksu_stage/ksu_bin/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `setprop` | `research_fetch/src/yk_cve-2026-98260/timer/ksu_stage/ksu_bin/setprop` | 原样 |

### `exploit/probes/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `probe1.c` | `kr_98260/build/probe1.c` | 改动 — header comment: development step number removed; code unchanged |
| `probe2.c` | `kr_98260/build/probe2.c` | 改动 — header comment: development step number removed; code unchanged |
| `probe3.c` | `kr_98260/build/probe3.c` | 改动 — header comment: development step number removed; code unchanged |
| `root_forensics.sh` | `kr_98260/build/root_forensics.sh` | 改动 — header comment: development step number removed; code unchanged |

### `exploit/verify/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `u64_consts.py` | `kr_98260/build/u64_consts.py` | 原样 |
| `verify_caps.out` | `kr_98260/build/verify_caps.out` | 改动 — a saved output; session numbers in its text reworded |
| `verify_s5.py` | `kr_98260/build/verify_s5.py` | 改动 — paths of the kernel source tree and of the session-5/6 evidence logs can be given with LINUX_SRC / S5_KMSG / S6_LOGS / KALLSYMS; the evidence checks stay skipped when the logs are absent, as before; comments only: development development step numbers reworded to neutral wording, code unchanged |

### `ksu/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `initboot_stage.sh` | `research_fetch/src/yk_cve-2026-98260/timer/ksu_stage/initboot_stage.sh` | 改动 — comments only: development label reworded - the file pushed to the device hashed 430590bf…, behaviour identical |
| `ksu_bootimg_inspect.py` | `research_fetch/src/yk_cve-2026-98260/timer/ghidra/ksu_bootimg_inspect.py` | 改动 — header, footer and vbmeta fields are now parsed with the libavb layout (the original read the descriptor / rollback / flags fields 16 bytes early and never reached the hash descriptor); the ramdisk is reported by compression magic and lz4_legacy block sizes instead of a 12-byte-per-segment parse that read the lz4 legacy magic as a segment size; the hash descriptor digest is recomputed over the image. Checked on the stock and the patched init_boot image (docs/evidence/logs/ksu_lkm/bootimg_inspect.out) |
| `ksu_ramdisk_extract.py` | `research_fetch/src/yk_cve-2026-98260/timer/ghidra/ksu_ramdisk_extract.py` | 原样 |
| `ksu_ramdisk_list.py` | `research_fetch/src/yk_cve-2026-98260/timer/ghidra/ksu_ramdisk_list.py` | 原样 |

### `lk/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `b2_trace.py` | `ghidra_scripts/b2_trace.py` | 原样 |
| `b2_verify_emu.py` | `research_fetch/src/yk_cve-2026-98260/timer/ghidra/b2_verify_emu.py` | 原样 |
| `bin_xref.py` | `research_fetch/src/yk_cve-2026-98260/timer/ghidra/bin_xref.py` | 原样 |
| `cert_fields.py` | `ghidra_scripts/cert_fields.py` | 改动 — image hash now taken over the data zero-padded to a multiple of 16 bytes, as the bootloader does (the original compared a plain SHA-256 and reported '!=' on three of five sub-images of the stock container); docstring says so |
| `der_dump.py` | `ghidra_scripts/der_dump.py` | 原样 |
| `lk_bxref.py` | `research_fetch/src/yk_cve-2026-98260/timer/ghidra/lk_bxref.py` | 原样 |
| `lk_container.py` | `research_fetch/src/yk_cve-2026-98260/timer/ghidra/lk_container.py` | 原样 |
| `lk_find_base.py` | `research_fetch/src/yk_cve-2026-98260/timer/ghidra/lk_find_base.py` | 原样 |
| `lk_handler_emu.py` | `research_fetch/src/yk_cve-2026-98260/timer/ghidra/lk_handler_emu.py` | 原样 |
| `lk_patch_build.py` | `research_fetch/src/yk_cve-2026-98260/timer/ghidra/lk_patch_build.py` | 原样 |
| `lk_strxref.py` | `research_fetch/src/yk_cve-2026-98260/timer/ghidra/lk_strxref.py` | 原样 |
| `misc_slot_build.py` | `research_fetch/src/yk_cve-2026-98260/timer/ghidra/misc_slot_build.py` | 原样 |
| `pl_emu_bt.py` | `ghidra_scripts/pl_emu_bt.py` | 原样 |
| `pl_emu_probe.py` | `ghidra_scripts/pl_emu_probe.py` | 原样 |
| `pl_emu_trace.py` | `ghidra_scripts/pl_emu_trace.py` | 原样 |
| `pl_verify_emu.py` | `research_fetch/src/yk_cve-2026-98260/timer/ghidra/pl_verify_emu.py` | 原样 |
| `seclib_diff.py` | `research_fetch/src/yk_cve-2026-98260/timer/ghidra/seclib_diff.py` | 原样 |

### `lk/ghidra/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `lk_decomp.py` | `ghidra_scripts/lk_decomp.py` | 改动 — Ghidra project directory: env LK_GHIDRA_PROJECT or <repo>/out/ghidra_proj instead of a hard-coded local path |
| `lk_funcs.py` | `ghidra_scripts/lk_funcs.py` | 改动 — Ghidra project directory: env LK_GHIDRA_PROJECT or <repo>/out/ghidra_proj instead of a hard-coded local path |
| `lk_import.py` | `ghidra_scripts/lk_import.py` | 原样 |
| `lk_refs.py` | `ghidra_scripts/lk_refs.py` | 改动 — Ghidra project directory: env LK_GHIDRA_PROJECT or <repo>/out/ghidra_proj instead of a hard-coded local path |
| `lk_slotmeta.py` | `ghidra_scripts/lk_slotmeta.py` | 原样 |

### `tests/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `check_docs.py` | —（本仓库新写） | 本仓库新写 |
| `lkdata.py` | —（本仓库新写） | 本仓库新写 |
| `run_tests.py` | —（本仓库新写） | 本仓库新写 |
| `test_cert_fields_der.py` | —（本仓库新写） | 本仓库新写 |
| `test_ksu_tools.py` | —（本仓库新写） | 本仓库新写 |
| `test_lk_container.py` | —（本仓库新写） | 本仓库新写 |
| `test_lk_patch_build.py` | —（本仓库新写） | 本仓库新写 |
| `test_make_plan.py` | —（本仓库新写） | 本仓库新写 |
| `test_misc_slot_build.py` | —（本仓库新写） | 本仓库新写 |
| `test_pl_verify_emu.py` | —（本仓库新写） | 本仓库新写 |

### `tools/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `fork_trace.c` | `research_fetch/src/yk_cve-2026-98260/tools/fork_trace.c` | 原样 |
| `leak_iso.c` | `research_fetch/src/yk_cve-2026-98260/tools/leak_iso.c` | 原样 |
| `stream_test.c` | `research_fetch/src/yk_cve-2026-98260/tools/stream_test.c` | 原样 |
| `timer_trace.c` | `research_fetch/src/yk_cve-2026-98260/tools/timer_trace.c` | 原样 |
| `trace_calls.c` | `research_fetch/src/yk_cve-2026-98260/tools/trace_calls.c` | 原样 |
| `trace_dump.c` | `research_fetch/src/yk_cve-2026-98260/tools/trace_dump.c` | 原样 |
| `trace_leak_test.c` | `research_fetch/src/yk_cve-2026-98260/tools/trace_leak_test.c` | 原样 |
| `trace_parse.c` | `research_fetch/src/yk_cve-2026-98260/tools/trace_parse.c` | 原样 |

### `tools/extract/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `Cargo.lock` | `research_fetch/src/yk_cve-2026-98260/tools/extract/Cargo.lock` | 原样 |
| `Cargo.toml` | `research_fetch/src/yk_cve-2026-98260/tools/extract/Cargo.toml` | 原样 |
| `LICENSE` | `research_fetch/src/yk_cve-2026-98260/tools/extract/LICENSE` | 原样 |
| `NOTICE` | `research_fetch/src/yk_cve-2026-98260/tools/extract/NOTICE` | 原样 |

### `tools/extract/src/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `boot.rs` | `research_fetch/src/yk_cve-2026-98260/tools/extract/src/boot.rs` | 原样 |
| `btf.rs` | `research_fetch/src/yk_cve-2026-98260/tools/extract/src/btf.rs` | 原样 |
| `derive.rs` | `research_fetch/src/yk_cve-2026-98260/tools/extract/src/derive.rs` | 原样 |
| `disasm.rs` | `research_fetch/src/yk_cve-2026-98260/tools/extract/src/disasm.rs` | 原样 |
| `error.rs` | `research_fetch/src/yk_cve-2026-98260/tools/extract/src/error.rs` | 原样 |
| `kallsyms.rs` | `research_fetch/src/yk_cve-2026-98260/tools/extract/src/kallsyms.rs` | 原样 |
| `kallsyms_finder.rs` | `research_fetch/src/yk_cve-2026-98260/tools/extract/src/kallsyms_finder.rs` | 原样 |
| `kbuilds.rs` | `research_fetch/src/yk_cve-2026-98260/tools/extract/src/kbuilds.rs` | 原样 |
| `lib.rs` | `research_fetch/src/yk_cve-2026-98260/tools/extract/src/lib.rs` | 原样 |
| `main.rs` | `research_fetch/src/yk_cve-2026-98260/tools/extract/src/main.rs` | 原样 |
| `report.rs` | `research_fetch/src/yk_cve-2026-98260/tools/extract/src/report.rs` | 原样 |

### `unlock/`

| 文件 | 来源（项目工作目录内） | 改动 |
|---|---|---|
| `lk_common.py` | `ghidra_scripts/lk_fastboot_probe.py` | 改动 — only the transport-independent helpers of the original (log, adb, android_state, wait_android, do_getvar, do_reboot, wait_android_and_report, GETVARS, MTK_FASTBOOT) are kept verbatim; the libusb / WinUSB parts and main() are dropped; ROOT points at the repository root and OUT / LOG_DIR are new (default <repo>/out, override LK_UNLOCK_OUT); T0 gets a module-level default |
| `lk_fastboot_live.py` | `ghidra_scripts/lk_fastboot_live.py` | 改动 — UsbDkFastboot, usbdk_direct_session, log and main() kept verbatim; the libusb branch and the dead code after main()'s return are dropped; the log directory comes from P.LOG_DIR |
| `lk_unlock_session.py` | `ghidra_scripts/lk_unlock_session.py` | 改动 — imports lk_common; the lk_a_unlock.img path and pinned sha256 come from the plan file (--plan); the log directory is P.LOG_DIR; stage_probe (called by main() but never defined in the original, hence the NameError in an early attempt) is added; every stage_* / attach / download function is verbatim |
| `lk_write_prep.py` | `ghidra_scripts/lk_write_prep.py` | 改动 — the hard-coded IMAGES / ORDER tables are read from the plan file (load_plan, --plan) with image paths relative to OUT; every other function is verbatim |
| `make_plan.py` | —（本仓库新写） | 本仓库新写 — written for the repository: rebuilds the plan (sizes, before/after hashes) from a backup and the built images and refuses to write it when anything does not check out; its output reproduces the values the unlock was run with |
| `pc_usb_desc.py` | `ghidra_scripts/pc_usb_desc.py` | 改动 — one comment: development step number removed; code unchanged |
| `pc_usbdk.py` | `ghidra_scripts/pc_usbdk.py` | 改动 — docstring: pointer to the upstream UsbDk headers instead of a local scratch directory |
| `plan.json` | —（本仓库新写） | 本仓库新写 — written for the repository: the values the unlock was run with (write/flash/slots are reproducible with make_plan.py); the descriptive about/device/usb/note fields were added by hand and are not read by the tools |
