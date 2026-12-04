# ⑤ 永久 root：把官方 KernelSU 的 LKM 装进 init_boot

代码在 `ksu/`。解锁（①–④）之后，把**官方** KernelSU v3.3.1 的 LKM 模式装进活跃槽的 `init_boot_a`：
开机时 ksuinit 在 first-stage init 阶段把 `kernelsu.ko` 加载进内核，再交还给原厂 init。root 由此跨重启保留，
`adb shell su -c` 直接可用，不必再跑 exploit。2026-12-03 23:53 写入，之后两次重启验证【实测】。

写入与核对的关键输出（第 5 节的日志摘录、第 4 节的结构核对）在正文里；原始日志未随仓库发布。

> [!WARNING]
> - 这一步写的是**活跃槽**的 `init_boot_a`（[05](05-safety-rules.md) 的 P0b），而且没有已实测的恢复手段。与解锁那次一样，
>   它是在设备所有者知情并书面同意之后做的：05 里「先有一条已实测的恢复通道」和「要有已实测的恢复方式」这两条，本机都没有满足。回退方法（§7）设计过，**没有执行过**。
> - 只在**已解锁**的机器上做过。锁定态下改 `init_boot` 会怎样，没有实测。
> - KernelSU 是 GPL-3.0 的第三方项目，本仓库不包含它的任何二进制。它由你自己从官方 release 获取并核对哈希（§2）。

## 1. 原理

官方 `ksud boot-patch` 把镜像的 ramdisk 改成下面这样，其余内容不动【实测】：

| ramdisk 项 | 内容 | 字节 | sha256 |
|---|---|---|---|
| `init` | 官方 `ksuinit-aarch64`，取代原厂 init | 603008 | `365c66e5435a9ecdb3dbb23ceda2d9253568defeee3682af95220087094eff5d` |
| `init.real` | 原厂 init（原 `init`，逐字节不变） | 3201208 | `5e0e2612b32e87ee30b16ce7e553397b9d245b9bcda64e08986d59143f8440fe` |
| `kernelsu.ko` | 官方 `lkm-aarch64-android14-6.1_kernelsu.ko` | 413296 | `27d45be86a68e03aa9d8e103fe229c66245f5c3ddccd236e52272131ad156f0e` |
| `ksu_config` | `allow_shell=1 bundled=1` | 23 | `c83877005b5717603bf111e258c8175940dabca95e226c73417556db77c2de74` |

原厂 ramdisk 的其余 16 项（12 个目录、4 个文件、`TRAILER!!!`）sha256 不变。

- **开机顺序**：ksuinit 在 first-stage init 里加载 `/kernelsu.ko`，然后 exec `/init.real`；`vr.ko`、`mkp.ko` 等 vendor 模块照常在之后加载。
  证据是 `/proc/modules` 的末尾为 `bootprof kernelsu`——这个列表最新在前，末尾即最早加载【实测】。`vr.ko` 没有动，也没有做 rmvr。
- **`allow_shell=1`**：adb shell（uid 2000）直接在 su 白名单里，`adb shell su -c` 得到 `u:r:ksu:s0` 的 uid 0，不需要在管理器里开 ADB root。
  这也意味着任何能以 shell 身份在这台手机上执行命令的途径都等于 root：USB 调试只连受信任的主机，不用时关掉。
- **`bundled=1`**：LKM 取镜像里自带的 `/kernelsu.ko`。
- **加载失败时的行为**：ksuinit 只记一行日志（`Cannot load kernelsu.ko: `）然后 exec `/init.real`，即无 root 但能开机。
  这是官方代码里的字符串证据，本机没有触发过【静态】。

和 ① 的临时激活对比：

| | ① `timer caps ksu`（临时） | ⑤ 永久 |
|---|---|---|
| LKM 加载时机 | 开机后由 ksud `late-load` | first-stage init |
| 写分区 | 否 | 是（`init_boot_a`） |
| 重启后 | 消失 | 保留 |
| SELinux | exploit 把全局置 permissive，KernelSU 模块 init 再拉回 Enforcing | 不经过 exploit，全程 Enforcing |
| adb shell 拿 root | `/system/bin/su -c` | `/system/bin/su -c` |

## 2. 来源闭环

| 件 | sha256 | 对账【实测】 |
|---|---|---|
| `KernelSU_v3.3.1_32680-release.apk`（官方 release，2026-10-12） | `b4a059ace71de2fa65cc7f12b1c58d55fc23ab25e057ee4230ce779742abe450` | 本地文件 = GitHub release API 给出的 digest |
| APK 内 `lib/arm64-v8a/libksud.so`（即 ksud，4990848 字节） | `4f7d5fd65631915ea579ff406bd9cbe58217f2c91dac6527f5b2f28ad4508171` | 从 APK 解出实算 |
| release 资产 `ksuinit-aarch64` | `365c66e5…eff5d` | = 补丁 ramdisk 的 `init` |
| release 资产 `lkm-aarch64-android14-6.1_kernelsu.ko` | `27d45be8…56f0e` | = 补丁 ramdisk 的 `kernelsu.ko` |

## 3. 步骤

```
PC                                                       手机（已解锁；生成本身是 shell 身份，不需要 root）
下载官方 APK → 核对 sha256 → 解出 libksud.so ───────────▶ /data/local/tmp/ksud
② 的 out/backup/init_boot_a.img ─────────────────────────▶ /data/local/tmp/init_boot_stock.img
                                                         ksud boot-patch --partition init_boot --allow-shell
◀─────────────────────────────────────────────────────── init_boot_ksu.img
ksu_bootimg_inspect.py + ksu_ramdisk_list.py 逐项核对（第 4 节）
镜像 + initboot_stage.sh + timer ────────────────────────▶ /data/local/tmp/{init_boot_ksu.img, ksu_stage.sh, timer}
adb shell "./timer caps ksu" ────────────────────────────▶ uid 0 + permissive → exec ksu_stage.sh
                                                           四道闸 → dd 写 init_boot_a → 整分区回读 → SELinux 回 Enforcing
adb install 管理器 APK（亮屏并解锁之后）
adb reboot ──────────────────────────────────────────────▶ KernelSU LKM 最早加载；root 保留
```

下面是按记录复原的命令（手机端当时逐条敲的命令没有存档，存档的是输出与哈希）：

```sh
# PC：来源核对，解出 ksud
sha256sum KernelSU_v3.3.1_32680-release.apk                       # b4a059ac…
unzip -j -o KernelSU_v3.3.1_32680-release.apk 'lib/arm64-v8a/libksud.so' -d out/ksu   # 4f7d5fd6…

# 手机：以 shell 身份生成补丁镜像（不带 --flash，不写任何分区）
adb shell "cd /data/local/tmp && chmod 755 ksud && ./ksud boot-patch -b init_boot_stock.img \
           --partition init_boot -o ksu_out --out-name init_boot_ksu.img --allow-shell"
#   KMI: android14-6.1 / Adding KernelSU LKM / Adding allow shell config / Adding bundled LKM config / Repacking boot image
adb pull /data/local/tmp/ksu_out/init_boot_ksu.img out/init_boot_ksu.img

# PC：核对（第 4 节的判据）
python -I ksu/ksu_bootimg_inspect.py out/backup/init_boot_a.img out/init_boot_ksu.img
python -I ksu/ksu_ramdisk_list.py   out/backup/init_boot_a.img out/init_boot_ksu.img
python -I -B ksu/ksu_ramdisk_extract.py out/init_boot_ksu.img out/ksu_ramdisk init init.real kernelsu.ko ksu_config
sha256sum out/ksu_ramdisk/*

# 手机：推送并写入。timer 在解锁清数据后要重推；stage 脚本在设备上必须叫 ksu_stage.sh（timer.c 里写死的路径）。
#      Enforcing 下直推 /data/local/tmp 会 fchown EPERM，经 /sdcard 中转（见 01 第 4 节）。
adb push exploit/timer ksu/initboot_stage.sh out/init_boot_ksu.img out/backup/init_boot_a.img /sdcard/
adb shell "cd /data/local/tmp && cp /sdcard/timer /sdcard/init_boot_ksu.img . && cp /sdcard/initboot_stage.sh ksu_stage.sh \
           && cp /sdcard/init_boot_a.img init_boot_stock.img && chmod 755 timer ksu_stage.sh && sync"
adb shell "cd /data/local/tmp && ./timer caps ksu"                 # 一发成功；之后看 initboot_write.log 与 initboot_write_done
adb shell "cat /data/local/tmp/initboot_write_done"                # ok

# 管理器与重启
adb shell "input keyevent KEYCODE_WAKEUP; input keyevent 82"       # vivo 在灭屏 / 锁屏态拒绝 adb 安装
adb install KernelSU_v3.3.1_32680-release.apk
adb reboot
```

`initboot_stage.sh` 里的 `STOCK` / `NEW` 两个哈希、分区名和 8 MiB 是作者那台设备的值，换机器必须改：`STOCK` 是你自己 `init_boot_a` 的
sha256，`NEW` 是你自己刚生成的镜像的 sha256。

## 4. 写入前核对（PC 侧）

两个镜像的判据与结果：

| 检查 | 原厂 `init_boot_a` | 补丁镜像 | 结果 |
|---|---|---|---|
| 大小 | 8388608 | 8388608 | 不变 |
| 头（v4，`kernel_size=0`，`os_version=0x1c000189`，cmdline 空） | — | 只有 `ramdisk_size` 变：2448544 → 2945809 | 符合预期 |
| ramdisk | lz4_legacy 单块 2448536 字节 | lz4_legacy 单块 2945801 字节 | 同一格式 |
| ramdisk 各项 | 18 项 | 21 项：`init` 换成 ksuinit，新增 `init.real`、`kernelsu.ko`、`ksu_config` | 第 1 节的表，sha256 全部对上官方资产 |
| AVBf 尾 | `original_image_size=2453504`，vbmeta 在同一偏移 | `original_image_size=2953216`，vbmeta 同步后移，大小 1664 | 尾仍在镜像末尾 |
| vbmeta 块（1664 字节） | — | 与原厂**逐字节相同** | ksud 没有重签、没有重算 |
| hash descriptor（`init_boot`，sha256，`image_size=2453504`） | 重算 MATCH | 重算 MISMATCH | vbmeta 描述的仍是原厂内容 |

也就是说补丁镜像的 AVB 校验必然不过（摘要对不上），设备照样启动：解锁态下 `init_boot` 的 AVB 失败被容忍【实测，两次重启】。
最初的设想是“签名不可能有效”，实测更准确的说法是上面这样：整块 vbmeta 原样搬移。

镜像整体：原厂 `62e771e2e363a899f6c8e9a7f37d83d9932d04427a421fa1041cf40399794848`，
补丁后 `cfeb8cf6fc01825f4cbc6387b0a0289279e88b9c388dc17d9c3063ab737b3e53`。

## 5. 写入：`initboot_stage.sh`

`timer caps ksu` 的 uid 0 子进程在离开 adbd 的 cgroup 之后 exec `/data/local/tmp/ksu_stage.sh`（`exploit/timer.c` 里写死的路径），
所以这个脚本在设备上必须叫这个名字。脚本做的事：

1. **四道闸**，任何一条不过就 `abort`，什么都不写：`id -u` 为 0；分区实时容量为 8 MiB；镜像大小为 8 MiB 且 sha256 等于 `NEW`；
   **写前实时分区的 sha256 等于 `STOCK`**（不是原厂就不写）。
2. 先把实时分区另存一份，再 `dd … bs=1048576 conv=fsync`，`sync`，整分区回读算 sha256。
3. 回读等于 `NEW` → 写 `ok` 标记；不等 → 用 `init_boot_stock.img` 写回并再回读，标记 `restored` 或 `RESTORE_FAILED`。
4. 把 SELinux 拉回 Enforcing（exploit 把全局 enforcing 置 0 了）。每一行日志都 `sync`——panic 会回滚 f2fs 没落盘的写入。

实测日志（时间戳来自设备时钟，刚清过数据还没校时，PC 侧是 23:53）：

```
[rw 09:07:09] start pid=14515 uid=0 enforce=Permissive slot=_a locked=0
[rw 09:07:09] node: /dev/block/by-name/init_boot_a -> /dev/block/sdc40 size=8388608
[rw 09:07:09] modules: vr mkp
[rw 09:07:09] live init_boot_a sha256=62e771e2e363a899f6c8e9a7f37d83d9932d04427a421fa1041cf40399794848
[rw 09:07:09] live copy saved: 62e771e2e363a899
[rw 09:07:09] writing /data/local/tmp/init_boot_ksu.img -> /dev/block/by-name/init_boot_a
8388608 bytes (8.0 M) copied, 0.019 s, 421 M/s
[rw 09:07:09] readback sha256=cfeb8cf6fc01825f4cbc6387b0a0289279e88b9c388dc17d9c3063ab737b3e53
[rw 09:07:09] OK: init_boot_a == patched image
[rw 09:07:09] enforce=Enforcing
[rw 09:07:09] end
```

写入前这一发 exploit 的输出：三次 plant 各一次命中，`child exit status=0`。

## 6. 重启之后【实测】

| 项 | 结果 |
|---|---|
| 开机 | 两次普通重启，各约 33 秒 |
| `ro.boot.slot_suffix` / `ro.boot.flash.locked` / `verifiedbootstate` | `_a` / `0` / `orange`，与解锁后一致；系统指纹不变 |
| SELinux | Enforcing（这次没有经过 exploit，全程没有 permissive） |
| `/proc/modules` | 末尾 `bootprof kernelsu`：kernelsu 是最早加载的模块；vr `[permanent] Live`、mkp `Live`，与之前一样 |
| `adb shell su -c id` | `uid=0(root) context=u:r:ksu:s0` |
| `ksud debug version` | Kernel Version 32680 |
| 管理器 v3.3.1 首页 | 工作中 / 32680-5 / LKM；SELinux 状态“强制执行”（[截图](evidence/screenshots/manager_after_boot.png)） |
| dmesg | 自 6.44 s 起 KernelSU `hook_manager` 正常，没有 WARNING / BUG / Oops |
| `init_boot_b` | 没有动，仍是原厂（B 槽若被引导，就是一个无 root 的系统） |

## 7. 回退（没有实测过）

1. **有 root 时**：把 ② 备份的原厂 `init_boot_a.img` dd 回去，重启即无 root，BL 仍是解锁状态。
2. **没有 root 时**：走 ④ 的主机通道，`veify unlock` 之后发 `flash:init_boot_a`。本机 LK 的 `flash:lk_a` 实测过，`flash:init_boot_a` 没有发过【推断】。
3. **不要指望 B 槽**：A 槽 `successful=1`，不会自动回落；B 槽又是较旧的构建。

## 8. 坑

1. **`ksud boot-patch --no-install` 的意思是“不往镜像里装 KernelSU、只改配置”**，产物只比原厂多 13 字节的 `ksu_config`。第一次生成的 `ef51c578…` 因此作废，没有写。
2. **vivo 在灭屏 / 锁屏状态下拒绝 adb 安装**：`INSTALL_FAILED_ABORTED: User rejected permissions`。先 `input keyevent KEYCODE_WAKEUP` 和 `input keyevent 82` 解锁，再装就成功。
3. **`/proc/modules` 是最新在前**。列表末尾的 `… bootprof kernelsu` 才说明 kernelsu 最早加载。
4. **v3.x 的 LKM ramdisk 布局**：`/init`（ksuinit）、`/init.real`、`/kernelsu.ko`（在根目录，不在 `lib/modules`）、`/ksu_config`；ramdisk 是 lz4_legacy 单块，镜像保持 8 MiB，AVBf 尾在末尾。
5. Git Bash 里写 `/data/...` 路径要加 `MSYS_NO_PATHCONV=1`。
6. 设备刚清完数据时钟是不对的，设备端日志的时间戳不能当时间线用。

## 9. 工具

| 文件 | 跑在哪 | 做什么 |
|---|---|---|
| [`initboot_stage.sh`](../ksu/initboot_stage.sh) | 手机 | 第 5 节的写入阶段；实测原件，原样收录 |
| [`ksu_bootimg_inspect.py`](../ksu/ksu_bootimg_inspect.py) | PC | 读 init_boot 镜像：头、ramdisk 的压缩格式与块大小、AVBf 尾、vbmeta 头与 descriptor，并把 hash descriptor 的摘要对着本镜像重算一遍（原样搬过来的 vbmeta 会显示 MISMATCH） |
| [`ksu_ramdisk_list.py`](../ksu/ksu_ramdisk_list.py) | PC | 解开 ramdisk（lz4_legacy / gzip），列出 cpio 各项的大小与 sha256 |
| [`ksu_ramdisk_extract.py`](../ksu/ksu_ramdisk_extract.py) | PC | 把指定的 cpio 项导出到目录，便于和官方资产逐个比 sha256 |

后两个需要 `pip install lz4`。`ksu_ramdisk_extract.py` 会 import 同目录的 `ksu_ramdisk_list`，加 `-B` 免得在仓库里留下 `__pycache__`。
