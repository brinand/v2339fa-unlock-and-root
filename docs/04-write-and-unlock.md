# ④ 写入并解锁：root 侧 dd + 补丁 LK 的 fastboot

代码：`unlock/lk_write_prep.py`（Android/root 侧）、`unlock/lk_unlock_session.py`（fastboot 侧）、`unlock/pc_usbdk.py` + `unlock/lk_fastboot_live.py`
（主机通道）、`unlock/lk_common.py`、`unlock/make_plan.py` / `plan.json`。

> [!WARNING]
> 这一步**不可逆**：解锁由 LK 自己写 seccfg 与 RPMB，并清空 /data。先读 [05-safety-rules.md](05-safety-rules.md)。两个脚本默认都是 dry-run，
> 真正执行要 `--execute --approval "我已书面批准本次写入"`。

## 1. 主机怎么和 LK fastboot 说话（Windows，不装驱动）

本机 LK 的 fastboot 接口是 `USB\VID_0E8D&PID_201C`（class FF / 42 / 03，bulk OUT `0x01` / IN `0x81`，各 512 字节）。vivo 没有官方 fastboot 驱动，
Google 的驱动不含 `VID_0E8D`。试过的三条路：

| 路线 | 结果 | 级别 |
|---|---|---|
| 自签 WinUSB 驱动包（按 libwdi 配方用系统工具生成） | 节点到场即自动绑定（Service = WinUSB），但 **winusb.sys 启动失败**：问题码 31 / `0xC0000182` = `STATUS_DEVICE_CONFIGURATION_ERROR`；最简 INF（无 Wdf 段）同样失败 → 与 INF 写法无关，winusb 拒的是设备的配置描述符 | 实测 |
| libusb 的 UsbDk 后端（PyUSB + `LIBUSB_OPTION_USE_USBDK`） | 能列出设备并读到配置，但 redirect 阻塞 120 s 后报错；对正常的 adb 接口也取不到活动配置 → **该后端在本机不可靠** | 实测 |
| **ctypes 直调 `UsbDkHelper.dll`**（`pc_usbdk.py`） | UsbDk 经集线器层过滤驱动访问设备，设备上**不需要任何功能驱动**。`UsbDk_StartRedirect` 0.12–0.15 s | **实测，采用** |

两个必须遵守的细节【实测】：

- **redirect 要在设备到场 ≥20 秒后再发起。** 到场那一秒发起会等满 UsbDk 的 120 秒超时，而 LK 自己的 120 秒无主机计时也到了，设备自重启。
  （机理是推断：Windows 对启动失败的 PnP 节点还在处理。）
- **命令是裸字节，不带 AOSP 的 `"host"` + 4 字节长度帧头。** 本机 LK 的命令循环直接拿 bulk 读到的缓冲区去比较已注册的命令前缀；
  标准帧一律回 `FAIL 'unknown command'`。

另外：设备对不支持的描述符请求（限定符 / BOS / 字符串）不回 STALL 而是不应答，主机每个请求要等约 60 秒——抓描述符只取 DEVICE / CONFIGURATION。

主机需要安装 UsbDk 运行库（本机 `C:\Windows\System32\UsbDkHelper.dll` 1.0.22.0，服务 `UsbDk`）；它不在本仓库里。先在原厂 LK 上跑只读探针确认通道：

```sh
python -I unlock/lk_fastboot_live.py          # adb reboot bootloader → 等 20 s → redirect → 16 条 getvar → reboot → 等 Android
```

## 2. 本机 LK 的 fastboot 命令面

| 命令 | 锁定态 | 实测 |
|---|---|---|
| `getvar:<名字>`、`getvar:all` | 放行 | 原厂 LK 上 16 条 + all 全 OKAY |
| `reboot`、`reboot-bootloader` | 放行 | OKAY；`reboot` 后 28 s 回 Android，`reboot-bootloader` 后 10.5 s 再现 |
| `download:<8 位十六进制长度>` → `DATA<长度>` → 原始数据 → OKAY | 放行 | `0x280` 与 16 MiB（0.4 s）均 OKAY（原厂 LK） |
| `veify unlock` | 放行 | 补丁 LK 上 OKAY |
| `flash:lk_a` | **仅解锁后放行** | 解锁后 OKAY |
| `set_active:a` | **仅解锁后放行**（锁定态 FAIL `No support by lock control`） | 解锁后 OKAY |
| `erase:`、`oem memtest`、`oem ultraflash*` | 仅解锁后 | **未发过，不要发** |
| `oem reboot-edl` | 放行 | 静态推断为“重启进 preloader 下载模式”，**真机未实测** |

带冒号的是 `getvar:` / `set_active:` / `download:` / `flash:` / `erase:`，`veify` 不带。标准 fastboot 工具（`fastboot` 命令）对本机不可用：既没有驱动，也不认裸帧。

LK 在 fastboot 里**无主机连接 120 秒自动重启**；主机保持连接就不会掉。

## 3. 流程总览

```
Android（A 槽，锁定，临时 root）
  │ lk_write_prep.py push     两个镜像推到 /data/local/tmp，sync，设备端 sha256
  │ lk_write_prep.py check    只读：lk_b / misc 实时 sha256 == 计划里的原厂值，容量，电量
  │ lk_write_prep.py write    先 lk_b 后 misc：dd conv=fsync → 整分区回读 sha256 == 镜像
  ▼ （此时设备仍正常运行在 A 槽；新内容下次启动才生效）
adb reboot bootloader
  │ preloader 按 misc 选 B 槽 → 加载补丁 lk_b → LK fastboot
  │ lk_unlock_session.py unlock：
  │   门禁 current-slot == b 且 unlocked == no，否则直接 reboot 什么都不做
  │   ① download 0x280 零字节 + veify unlock            → OKAY
  │   ② getvar unlocked == yes，getvar:all 留档
  │   ③ download lk_a_unlock.img（先校验 sha256）+ flash:lk_a → OKAY
  │   ④ set_active:a                                     → OKAY
  │   ⑤ reboot-bootloader → 再进场：current-slot == a 且 unlocked == yes → reboot
  ▼
Android（A 槽，已解锁，首启清数据）
```

**为什么先写 B 槽、再用 B 槽的 LK 去 flash A 槽**：root 下只碰非活跃槽，活跃槽的原厂启动链一直留着；`flash:` 只有解锁后才放行，所以活跃槽
只能在补丁 LK 里、解锁成功之后写。**① 到 ④ 之间任何一步不是预期应答就停，设备还在线就故意不重启**——B 槽的 Android 是旧构建、
能否启动没有验证过，不能让它被引导。

## 4. root 侧写入：`unlock/lk_write_prep.py`

需要 `adb shell "/system/bin/su -c …"` 能拿到 uid 0（`timer caps ksu` 之后即可）。镜像、尺寸、哈希全部来自计划文件。

```sh
python -I unlock/lk_write_prep.py --plan out/plan.json push       # 直推需要 permissive：先 adb shell "/system/bin/su -c 'setenforce 0'"
python -I unlock/lk_write_prep.py --plan out/plan.json check
python -I unlock/lk_write_prep.py --plan out/plan.json write      # dry-run = check
python -I unlock/lk_write_prep.py --plan out/plan.json write --execute --approval "我已书面批准本次写入"
```

- `push`：本地镜像 sha256 / 大小 == 计划 → `adb push` 到 `/data/local/tmp/` → `sync` → 设备端再算 sha256。
- `check`：`blockdev --getsize64` + 整分区 `sha256sum`，与计划里的原厂值比对；任一不符即 UNEXPECTED（已是目标镜像时会提示）。
- `write`：每块分区写前**再核一次**实时哈希是原厂值、暂存文件哈希是目标值 → `dd if=… of=/dev/block/by-name/X bs=<分区大小> conv=fsync && sync`
  → 整分区回读 sha256 == 镜像，不符即停且不继续下一块。顺序 `lk_b` → `misc`。

本机实测：`lk_b` 16 MiB 0.039 s、`misc` 512 KiB 0.004 s，两块回读 sha256 均等于镜像；写入后设备仍正常在 A 槽 Android。

> misc 的“原厂值”有两个：备份值，以及“备份 + BCB 命令 `bootonce-bootloader`”。后者是 `adb reboot bootloader` 在 misc 头 32 字节留下的
> 一次性标记（LK 不读它），A/B 控制块逐字节不变，所以切槽镜像照样适用。`make_plan.py` 会自动算出这个值。

## 5. fastboot 侧：`unlock/lk_unlock_session.py`

```sh
python -I unlock/lk_unlock_session.py --plan out/plan.json probe     # 只读：getvar 列表 → reboot（可在原厂 LK 上跑）
python -I unlock/lk_unlock_session.py --plan out/plan.json dltest    # 只读数据通路：download 0x280 与整包 lk_a_unlock.img，不 flash
python -I unlock/lk_unlock_session.py --plan out/plan.json unlock    # dry-run：重启进 fastboot、核对门禁后 reboot，什么都不发
python -I unlock/lk_unlock_session.py --plan out/plan.json unlock --execute --approval "我已书面批准本次写入"
```

每个阶段都从 Android 前置检查开始（恰一台设备、`boot_completed=1`、型号 `V2339FA`、电量 ≥50%），以“等 Android 回来并记录 `ro.boot.*`”结束；
日志写到 `out/logs/<时间>_<阶段>.log`。新脚本先在原厂 LK 上跑只读阶段——早期一次教训。

### 实测时间线（2026-12-03 22:41–22:49）

| 时刻 | 动作 | 应答 |
|---|---|---|
| 0.0 s | 前置检查：`_a` / `flash.locked=1` / `green` / 电量 98 | — |
| 0.6 s | `adb reboot bootloader` | — |
| 20.6 s | fastboot 设备到场（命令后 13.8 s） | — |
| 40.7 s | 延迟 20 s 后 redirect（0.15 s）；`lk_a_unlock.img` sha256 校验通过 | — |
| 40.8 s | `getvar:current-slot` → **`b`**（**preloader 接受了 cert2 override 的补丁 LK**）；`getvar:unlocked` → `no` | OKAY |
| 40.8 s | `download:00000280` → DATA；640 字节 → OKAY；**`veify unlock` → OKAY**；`getvar:unlocked` → **`yes`**；`getvar:all` 留档 | OKAY |
| 40.9 s | `download:01000000` → 16 MiB 0.4 s 发完 → OKAY；**`flash:lk_a` → OKAY** | OKAY |
| 41.4 s | **`set_active:a` → OKAY**（当前 LK 仍报 `current-slot = b`，重启后才变） | OKAY |
| 41.4 s | `reboot-bootloader` → OKAY；43.4 s 设备离场；53.9 s 再到场 | — |
| 74.1 s | 第二次进场：`current-slot` → **`a`**，`unlocked` → **`yes`**（补丁 lk_a 被加载，解锁状态跨重启保持）→ `reboot` | OKAY |
| 503 s | Android 起来：`flash.locked=0`、`verifiedbootstate=orange`、`slot_suffix=_a`、Enforcing、`sys.boot.reason=reboot,factory_reset` | — |

解锁那一刻 LK 自己做的事（静态 + 仿真）：向 `secure` 分区写 0x400 字节、`sec_set_device_lock(0)` 写 seccfg 与 RPMB。

## 6. 失败分支

除注明外均为推断，真机上没有触发过：

| 触发 | 处置 |
|---|---|
| root 侧写前 / 写后任何哈希不符 | 停；misc 未写时设备无恙；不自动重试 |
| `adb reboot bootloader` 后 fastboot 不到场 | 只观测，不发任何命令。LK 120 s 自重启【实测】；若 preloader 拒载补丁 LK，每次尝试烧 1 次 tries，7 次后回落 A【静态】；挂死 >150 s 长按电源 |
| `veify unlock` 不是 OKAY，或之后 `unlocked` 不是 yes | **不发 flash**；设备还在线就保持在 fastboot 并报告；不要叠加操作（unlock 返回 FAIL 时 seccfg / RPMB 是否被部分改写未知） |
| `flash:lk_a` FAIL | **绝不 reboot**：此时是“解锁态 + A 槽原厂 LK”，重启有进重启循环的风险【仿真】。getvar 核实后最多重试 2 次；仍失败保持在场报告 |
| `set_active:a` FAIL | 同上保持在场；misc 仍指 B，重启必然进 B 槽尝试链 |
| USB 中途掉线 | 立即重插同一个口；设备因 120 s 自重启离场则只观测，等它回 Android 或回落 A 后先确认健康 |
| 意外 panic / 掉线 / 未知现象 | 先确认健康（是否回 Android、BL 状态、`boot_id`），不叠加第二次写，如实记录后停 |

## 7. 解锁之后

- **状态**：`ro.boot.flash.locked=0`、`verifiedbootstate=orange`、`vbmeta.device_state=unlocked`；普通 `adb reboot` 后不变。
- **两槽都是补丁 LK**（`lk_a = 823281ac…`、`lk_b = a2df1c8f…`）。原厂 LK 在解锁态开机会走重启路径【仿真】，所以：
  不要刷回原厂 LK，不要点回锁，**OTA / 线刷前先评估**——它们会把原厂 LK 写进槽里。
- **/data 已被清空**，临时 root 工具链与 KernelSU 管理器随之消失；此时临时 root 每次开机都要重跑 `timer caps ksu`。
- **永久 root 是另一步**（[06](06-permanent-root.md)）：解锁当晚做了，把官方 KernelSU v3.3.1 的 LKM 装进 `init_boot_a`，重启后 root 保留。
  公开的 vivo 流程在这之后还要执行一次 rmvr；本机没有做，`vr.ko` 照常加载，root 照样可用。
