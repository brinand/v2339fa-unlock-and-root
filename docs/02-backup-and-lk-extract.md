# ② 导出 LK：分区备份与容器解包

代码：`backup/backup_partitions.sh`、`backup/compare_backup.py`、`lk/lk_container.py`。

## 1. 前置：能读块设备的 adb shell

`backup_partitions.sh` 直接用 `$ADB shell` / `$ADB exec-out` 读块设备，所以**adb shell 本身必须是 root**：先 `./timer caps ksu`，再在 KernelSU 管理器里
打开「ADB root」（`adb shell id` → `uid=0(root)`、`u:r:ksu:s0`）。重启后两步都要重做。（后面的 `unlock/lk_write_prep.py` 不需要这个开关，它走
`/system/bin/su -c`。做过 ⑤ 的机器不需要跑 exploit，`/system/bin/su -c` 已经可用。）

## 2. 备份

```sh
bash backup/backup_partitions.sh out/backup misc lk_a lk_b \
     boot_a boot_b init_boot_a init_boot_b vendor_boot_a vendor_boot_b vbmeta_a vbmeta_b \
     preloader_raw_a preloader_raw_b seccfg secure
```

对每块分区依次：手机端 `blockdev --getsize64` 取容量 → `adb exec-out dd` 把分区流到 PC（`2>/dev/null`，避免 dd 的统计串进数据流）→ 核对字节数 →
PC 端 sha256 → 手机端再算一次 sha256 → 两者一致才写 `manifest.txt` 的一行；任何一块不一致立即停止。全程对手机只读。

`manifest.txt` 每行：`分区|应有字节数|文件字节数|PC sha256|手机 sha256|OK/MISMATCH|秒数`。本机这次共备份 53 块（含内容不明的小分区与原始引导区），
53/53 双端一致。

本机启动链相关分区的实测值（14.0.16.2）：

| 分区 | 大小 | 全分区 sha256（前 16 位） | 说明 |
|---|---|---|---|
| `lk_a` | 16 MiB | `d34540df7e7a400a` | 前 3630576 字节与固件包 `lk.img` 逐字节相同（`6e5da329…`），其后全 0 |
| `lk_b` | 16 MiB | `9a8fd41f4b27b2db` | **另一套较旧的构建**，固件包里没有 |
| `misc` | 512 KiB | `01f5e7fea7d267ec` | 属设备专属分区，不要假设别的机器哈希相同 |
| `boot_a` / `boot_b` | 96 MiB | `6154a42fb8ae49f1` / `e8bd73020a82723c` | |
| `init_boot_a` / `init_boot_b` | 8 MiB | `62e771e2e363a899` / `bfae57e6349e9cc6` | |
| `vendor_boot_a` / `vendor_boot_b` | 128 MiB | `1ebb8ee9b36ea8c2` / `94a8cd3db739f6b5` | |
| `vbmeta_a` / `vbmeta_b` | 8 MiB | `94d6d4445b42c935`（两者相同） | |
| `seccfg` / `secure` | 8 MiB / 10 MiB | `22bcc0d98d7185c0` / `e5b844cc57f57094` | 锁状态与解锁令牌存放处，**不写、不外传** |
| `preloader_raw_a` / `preloader_raw_b` | 4190208 B | `e83dea73fef3fb3a` / `c1ff2f0dbb4d0446` | 两者不同 |

> **设备专属、不要外传的分区**：nvdata、nvram、nvcfg、persist、proinfo、protect1/2、seccfg、frp、para、expdb、dram_para、efuse、flashinfo、
> sdd（出厂信息）、backup、reserved、misc。备份它们是为了留底，不是为了发布。

### 与固件包对账

```sh
python -I backup/compare_backup.py out/backup /path/to/PD2339_A_14.0.16.2.W10.V000L1_vivo_mtk_alps-release-u0.bsp
```

逐块给出与包内镜像的关系（相等 / 前缀相等且尾部全 0x00 或全 0xFF / 不同及首个差异偏移），并解码 AVB footer（每个槽的构建身份）、
misc 的槽元数据、seccfg 的锁位、preloader 在原始引导 LU 里的摆放。本机结论【实测 + 离线比对】：

- **A 槽 = 固件包**：boot / init_boot / vendor_boot 逐字节相等，lk / dtbo / vbmeta 系 / preloader 前缀相等。
- **B 槽 = 另一套较旧的构建**：AVB 指纹 A = `…/compiler10231828:user/release-keys`，B = `…/compiler07302245:user/release-keys`；lk、tee、preloader、
  vbmeta_system、vendor、vgc、oem 的 B 槽都不等于包内镜像，只有 `vbmeta_b` 相同。「OTA 成功后留下的旧槽」是推断。
- **misc 槽元数据**（AOSP `bootloader_control`，CRC 正确）：A = priority 15 / tries 1 / successful 1；**B = 14 / 0 / 0**。
- **preloader 布局**：`preloader_raw_a` = 磁盘 `sda[0x1000:0x400000]`；包内 `preloader.img` = `sda[0:936084]`（4 KiB `UFS_BOOT` 头 + 931988 字节本体）。
  本体与 BSP 的 `preloader_k6989v1_64.bin` 逐字节相同。

设备端节点（本机实测，换机器可能不同，一律用 `/dev/block/by-name/`）：`lk_a → sdc37`、`lk_b → sdc71`、`misc → sdc1`。

## 3. LK 容器解包

```sh
python -I lk/lk_container.py out/backup/lk_b.img out/lk_b_split     # 输出每个子镜像的 payload：<名字>.bin
```

LK 分区（16 MiB）是一串 MediaTek mkimg 条目，每条 = 512 字节头（magic `58881688`，名字在 +8）+ 数据；数据之后紧跟 `cert1`、`cert2` 两个条目。
本机两个槽的布局相同：

| 子镜像 | 头偏移 | payload | cert1 | cert2 | 作用 |
|---|---|---|---|---|---|
| `lk` | 0x0 | 1065744 B | 1735 B | 997 B | LK 本体，AArch64，链接地址 `0xffff000050700000` |
| `bl2_ext` | 0x1053d0 | 747640 B | 1735 B | 997 B | 第二级 bootloader，也验 lk |
| `aee` | 0x1bcd10 | 1088448 B | 1735 B | 997 B | MediaTek AEE 模块（本路线不涉及） |
| `lk_main_dtb` | 0x2c7990 | 446743 B | 1735 B | 997 B | 设备树 |
| `lk_dtbo` | 0x335b70 | 260543 B | 1735 B | 997 B | 设备树覆盖 |

已用到 3630576 字节，其余全 0。补丁只动 `lk` 子镜像（见 [03-lk-patch.md](03-lk-patch.md)）。

解出来的文件各有用途：

- `lk.bin` → Ghidra 导入（`lk/ghidra/lk_import.py`），定位补丁点；`lk/lk_handler_emu.py` 的输入（容器里的 lk 子镜像偏移）。
- `bl2_ext.bin` → `lk/b2_verify_emu.py` 的输入。
- 验签仿真 `lk/pl_verify_emu.py` 的第一个输入是 **preloader 本体**：`preloader_raw_a.img[0:0xE4000]`（933888 字节，其中 931988 字节有效）。

```sh
python -I -c "open('out/preloader_a.bin','wb').write(open('out/backup/preloader_raw_a.img','rb').read()[:0xE4000])"
```

## 4. Ghidra 工程怎么建（定位补丁点时用）

```sh
python lk/ghidra/lk_import.py out/lk_b_split/lk.bin          out/ghidra_proj LKSlot lk_a 0xffff000050700000
python lk/ghidra/lk_import.py out/preloader_a.bin            out/ghidra_proj LKSlot pl_a 0x02000f00
python lk/ghidra/lk_decomp.py  lk_a out/decomp.c 0x62690 --callers      # 反编译指定偏移的函数
python lk/ghidra/lk_funcs.py   lk_a 0x62600 0x62c00                     # 列出区间内的函数
python lk/ghidra/lk_refs.py    lk_a 0x62690 --span 0x600                # 谁引用了这段地址
python lk/ghidra/lk_slotmeta.py out/ghidra_proj LKSlot lk_a out/slotmeta.c     # 槽位处理相关：字符串 → 函数 → 伪码
```

需要 Ghidra 12.1.4 + pyghidra；工程目录默认 `<仓库>/out/ghidra_proj`（环境变量 `LK_GHIDRA_PROJECT` 可改）。`lk_find_base.py` 用来求 payload 的
真实加载地址（ADRP+ADD 只有放在正确基址上才能对上字符串）。链接地址基址：lk = `0xffff000050700000`，preloader 文件偏移 0 ↔ `0x2000f00`。

本机分析得到的反编译稿属于厂商代码，**不在仓库里**；结论写在 [03-lk-patch.md](03-lk-patch.md) 与证据文档中，可用上面的脚本自行复现。
