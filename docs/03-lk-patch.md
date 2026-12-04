# ③ 修补 LK：`seed_auth` 补丁 + cert2 hash-override + misc 切槽镜像

代码：`lk/lk_patch_build.py`、`lk/misc_slot_build.py`，验证用 `lk/pl_verify_emu.py`、`lk/b2_verify_emu.py`、`lk/lk_handler_emu.py`。
离线复验报告：[evidence/reverify_2026-12-03.md](evidence/reverify_2026-12-03.md)。全部离线，不碰设备。

## 1. 本机 LK 的解锁逻辑【静态 + 仿真，真机结果见 ④】

| 事实 | 出处 |
|---|---|
| fastboot 解锁命令是 `veify unlock`（**不是** AOSP 的 `flashing unlock`，镜像里没有这个串）；处理函数 lk+0x9f18 → `seed_auth("unlock")` @ lk+0x62690 | 反编译 |
| S 芯片路径：download 大小须在 0x101..0x2ff → 向 `secure` 分区 offset = download 大小处写 0x400 字节 → `sec_set_device_lock(0)`（**seccfg 与 RPMB 由 LK 自己写**）→ OKAY | 反编译 + 仿真 |
| 开机时 `check_device_unlock_auth`（lk+0x566d0）再调一次 `seed_auth("unlock2")`，失败即走重启路径 | 反编译 + 仿真 |
| `flash:` 处理器在未解锁时回 `forbidding flash since device unlock` ——**flash 只在解锁后放行** | 反编译 |
| 锁定态命令门控：`getvar:` / `reboot` 系 / `veify` / `oem reboot-*` 放行；`set_active:` → FAIL `No support by lock control`；`flash:` / `erase:` 拒 | 反编译；getvar/reboot 系真机实测 |
| 进 LK fastboot 的入口是**重启标志 3**（`adb reboot bootloader` 写寄存器 0x1c00b024）；LK **不读** BCB 的 `boot-fastboot` | 反编译；入口真机实测 |
| 无主机连接 120 秒自动重启（usb_online=0 计时 >119999 ms） | 反编译；真机实测 123 s |
| `lk_a` 与 `lk_b` 的 boot-mode / fastboot / unlock / flash 代码等价，只差字符串偏移立即数 | `lk/seclib_diff.py` 比对 |

社区通用的 LK 补丁（`lkpatcher` 的 `patches.json`）对本机 **0 命中**：那些是 ARM32/Thumb-2 的 needle，本机 LK 是 AArch64。
对照结论见 [references/third-party-lk-tools.md](references/third-party-lk-tools.md)。

## 2. 补丁一：让 `seed_auth` 恒返回 0

`seed_auth` 的入口 8 字节 `fd7bbda9fc5701a9`（`stp x29, x30, [sp, #-0x30]!`）换成 `00008052c0035fd6`（`mov w0, #0; ret`）。
位置在 `lk` 子镜像数据的 `+0x62690`（容器偏移 `0x62890`，LK 虚拟地址 `0xffff000050762690`）。fastboot 的 `unlock` 与开机的 `unlock2`
都调它，所以任何令牌都算通过。`lk_patch_build.py` 在写入前会核对原字节，不符即退出。

补丁点**绑定构建**：只在 14.0.16.2 的两个 LK（`lk_a`、`lk_b`）上核对过（两槽 `seed_auth` 代码逐字节相同）。换固件用 `lk_strxref.py` 从
`"unlock"` 之类的字符串反查引用它的函数，再用 Ghidra 确认（见 [02](02-backup-and-lk-extract.md) 第 4 节），然后把新的
`(偏移, 原字节, 新字节)` 加进 `lk_patch_build.py` 的 `PATCHES` 表。

## 3. 补丁二：让验签照样通过（cert2 hash-override）

S 芯片上 preloader 对 LK 做全套校验：证书链验签 → ARB（防回滚）→ 头验 → 镜像验，失败即 ASSERT；没有 MTK 私钥就不能重签。
社区文档里“直接重签”的路线前提是 `sbc_en=0` 且持有测试密钥，本机不成立。

办法：**保留原签名，只诱导哈希读取**。每个子镜像后面的 `cert2` 里有两个按 OID 标记的 BIT STRING：
`2.16.886.2454.2.4` = 头哈希、`2.16.886.2454.2.1` = 镜像哈希。在未改动的已签名 cert2 **前面**插一个 90 字节的 DER `[0]` 块，
写入补丁后的新哈希：

```
[0] (0xA0) len=88
  OID 2.16.886.2454.2.4   BIT STRING  <SHA-256(512 字节头)>
  OID 2.16.886.2454.2.1   BIT STRING  <SHA-256(镜像数据, 补 0 到 16 字节对齐)>
```

验签器按 OID 找哈希时取到的是**第一个**匹配（即这个块），而签名验证仍针对后面那份原封不动的 cert2。cert2 头里的长度字段 997 → 1087，
其后的子镜像整体后移 80 字节（16 字节对齐），容器总大小不变（尾部本来就是 0 填充）。独立复验确认：补丁镜像与备份的全部差异 =
补丁点 8 字节 + cert2 长度字段 + cert2 块重写 + 其后内容整体 +80 平移，没有任何意外字节。

**证据**：preloader 的 `FUN_0208b458`（cert verify）与 `FUN_0208b8bc`（img auth）、bl2_ext 的证书链 / 头 / 镜像验证，都是把镜像里的
真实验证代码放进 Unicorn 执行，只替换分区读取、硬件哈希 / RSA 引擎、堆和日志。从本仓库目录对重建镜像重跑：

```
$ python -I lk/pl_verify_emu.py out/preloader_a.bin out/lk_b_unlock.img orig badsig override_wronghash
bl2_ext  orig               cert_verify=0x0          img_auth=0x0   ...  'img auth ok'
bl2_ext  badsig             cert_verify=0x102005     img_auth=n/a
bl2_ext  override_wronghash cert_verify=0x101003     img_auth=n/a
lk       orig               cert_verify=0x0          img_auth=0x0   ...  'img auth ok'
lk       badsig             cert_verify=0x102005     img_auth=n/a
lk       override_wronghash cert_verify=0x101003     img_auth=n/a

$ python -I lk/b2_verify_emu.py out/bl2_ext.bin out/lk_b_unlock.img lk orig badsig
lk       orig               chain=0x0   hdr=0x0   img=0x0   'cert chain vfy pass' 'header auth pass' 'auth pass'
lk       badsig             chain=0x701e
```

即：补丁镜像通过；破坏签名的对照被拒（0x102005 / 0x701e）；块里写错哈希的对照被拒（0x101003）。这是【仿真】；真机 preloader
接受补丁 LK 是 ④ 里 `getvar:current-slot` 返回 `b` 的那一刻证明的【实测】。

## 4. 构建命令

```sh
# 补丁 LK（目标槽用 B 槽自己的镜像；A 槽稍后经 fastboot 刷入，用 A 槽自己的镜像）
python -I lk/lk_patch_build.py out/backup/lk_b.img lk seed_auth_zero out/lk_b_unlock.img
python -I lk/lk_patch_build.py out/backup/lk_a.img lk seed_auth_zero out/lk_a_unlock.img
# 切槽镜像：目标槽 priority 15 / tries 7 / successful 0，另一槽 priority 14；不带 BCB 命令
python -I lk/misc_slot_build.py out/backup/misc.img out/misc_switch_b.img --target b --no-fastboot
```

本机结果（`unlock/plan.json` 里就是这些值）：

| 镜像 | 来源 | sha256 |
|---|---|---|
| `lk_b_unlock.img` | 备份 `lk_b`（`9a8fd41f…`） | `a2df1c8f043a3c26faf1bde1e096c2f2161a38cf8af548f6738c7f83fef1a514` |
| `lk_a_unlock.img` | 备份 `lk_a`（`d34540df…`） | `823281ac0d1c0e2a83c36b90b06552b7313c2a7c5a55b1fc320b045fb2857082` |
| `misc_switch_b.img` | 备份 `misc`（`01f5e7fe…`） | `8a4abd154d148fdf01316370dc3c68aa46a77e374d2e4fedcd6b73e72b2d30f7` |

`lk_patch_build.py` 同时写 `<out>.json` 侧车（补丁名、原/新字节、两个哈希、cert2 新旧长度、输出 sha256）。`lk_a` 的补丁镜像哈希由
**固件决定**（`lk_a` 与固件包相同），同固件的机器应当得到同一个值；`lk_b` 取决于那台机器 B 槽装的是什么；`misc` 是设备专属的。

## 5. misc 切槽镜像

`bootloader_control` 在 misc 的 `0x800`，32 字节，magic `BCAB`。`misc_slot_build.py` 原地改两处、重算 CRC，全镜像只差 6 字节
（`0x80C`、`0x80E` 各 1 字节，`0x81C–0x81F` 的 CRC）：

```
source : suffix='_a' ... crc=20c3dd67(ok) cmd=b'' slots(prio,tries,ok,verity)=[(15, 1, 1, 0), (14, 0, 0, 0), …]
output : suffix='_a' ... crc=f9cb1ec5(ok) cmd=b'' slots(prio,tries,ok,verity)=[(14, 1, 1, 0), (15, 7, 0, 0), …]
```

为什么要同时给 B 槽 **priority 更高且 tries ≥ 1**【静态】：LK 选槽只看 priority；tries 的递减与回落发生在 **preloader 的 `ab_bootcheck`**——
`successful = 1` 放行，`tries > 0` 减 1 后放行，两者都是 0 就把该槽标为不可启动并弹回另一槽。本机备份里 B 是 14 / 0 / 0，
只调高 priority 会被 preloader 当场弹回 A，B 根本不会被引导。给 7 次 tries 的意思是：若 preloader 拒绝加载补丁 LK，最多 7 次
未确认的启动后自动回落到 A（这一条是静态结论，真机上没有发生过回落）。

`--no-fastboot`：不带 BCB `boot-fastboot` 命令。本机 LK 不读它；进 fastboot 靠 `adb reboot bootloader`。实测刷入的就是这个变体。

写 misc 前用 `parse` 逐字段核对（magic、槽数、CRC、两槽字段）——`make_plan.py` 会做，并顺带核对构建结果与备份的关系。

## 6. 验证工具

| 工具 | 作用 |
|---|---|
| `lk/pl_verify_emu.py <preloader.bin> <lk.img> [case…]` | preloader 的 cert verify / img auth 在 Unicorn 下跑；case：`orig override wrap plain badsig badcert1 hdrflip_nooverride override_wronghash` |
| `lk/b2_verify_emu.py <bl2_ext.bin> <lk.img> [target] [case…]` | bl2_ext 的证书链 / 头 / 镜像验证 |
| `lk/lk_handler_emu.py <lk.img> handler|bootcheck [--stock]` | LK 的 fastboot 解锁处理器与开机解锁校验；`--stock` 强制按原厂入口执行 |
| `lk/cert_fields.py <lk.img> [--brief]` | 按 OID 列出 cert2 的字段并与实际哈希比对（补丁镜像上比对的是 override 块） |
| `lk/der_dump.py <file> [offset] [length]` | DER 的 TLV 树 |
| `lk/b2_trace.py`、`lk/pl_emu_trace.py`、`lk/pl_emu_bt.py`、`lk/pl_emu_probe.py` | 仿真的调试跟踪（函数进出、PSS / MGF1 返回值、未映射访问的回溯、RSA 引擎附近的缓冲） |
| `lk/lk_strxref.py`、`lk/lk_bxref.py`、`lk/bin_xref.py`、`lk/seclib_diff.py` | 交叉引用：谁引用了某字符串 / 某地址；两个镜像里是否有同一段代码 |

```
$ python -I lk/lk_handler_emu.py out/lk_b_unlock.img handler
seed_auth entry: 00008052c0035fd6 => PATCHED (returns 0)
  S-chip -> unlock auth required
  open partition b'secure'
  sec_set_device_lock(0) -> lock state 3
  FASTBOOT OKAY
$ python -I lk/lk_handler_emu.py out/lk_b_unlock.img handler --stock
seed_auth entry: fd7bbda9fc5701a9 => stock
  seed_auth -> 0x70 (stock: token rejected)
  FASTBOOT FAIL verify fail
$ python -I lk/lk_handler_emu.py out/lk_b_unlock.img bootcheck --stock      # 原厂 LK 在解锁态开机
  ...
  seed_auth -> 0x70 (stock: token rejected)
  set reboot flag 3
  REBOOT PATH (1, 7)
```

最后一条就是“**原厂 LK 不能留在解锁态的机器上**”的依据【仿真】：解锁后若哪个槽是原厂 LK 且被引导，开机的 `unlock2` 校验失败就走重启路径。
真机上没有验证过（也不建议验证），所以**两槽都要是补丁 LK，且不要刷回原厂**。

仿真器里 preloader 的函数偏移与钩子地址绑定 14.0.16.2 的 preloader；换固件要重新定位。

## 7. 生成计划文件

```sh
python -I unlock/make_plan.py out/backup out out/plan.json --active a --target b
```

把三个镜像的尺寸与哈希、两块目标分区的原厂哈希写进计划文件，后面的写入 / 解锁脚本只认这个文件。它自己会先核对：备份与 manifest 一致、
镜像与侧车一致、`misc_switch_b.img` 等于对备份重新构建的结果、（装了 unicorn 时）两个 LK 镜像等于对备份重新打补丁的结果；任一不符不出文件。
misc 的第二个“写前哈希”是“备份 + BCB 命令 `bootonce-bootloader`”（`adb reboot bootloader` 留下的标记），自动推导。

仓库里提交的 `unlock/plan.json` 除了工具写入的 `write` / `flash` / `slots`，还有几个整理时手写的描述性字段（`about`、`device`、`usb`、`note`），
脚本不读取它们；重新运行 `make_plan.py` 只会重建前者，用实测的备份与镜像跑出来的 `write` / `flash` / `slots` 与提交的逐项相同。
