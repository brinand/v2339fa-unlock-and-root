> **归档说明**：本文件是 2026-12-03 项目工作目录中 `V2339FA_开源BL解锁项目调研_2026-12-03.md` 的副本，由装配脚本原样复制；仅把设备序列号替换为 `<SERIAL>`、本机用户目录替换为 `%USERPROFILE%`。文中的证据分级标记（【实测】【静态】【仿真】【推断】）与原始路径引用均未改动，原始路径与仓库目录的对应关系见 [provenance.md](../provenance.md)。

# V2339FA 开源 BL 解锁项目调研（2026-12-03）

> 指令：联网搜索「有哪些开源项目可以给这部手机解锁 BL」
> 性质：**纯情报**。零上机、零写入、零下载执行；唯一网络动作是检索。
> 目标机：vivo V2339FA / iQOO Neo9S Pro / PD2339 / MT6989W（天玑 9300+）/ Android 14 / 14.0.16.2 / 6.1.57

---

## 0. 结论先行

1. **对本机真正可用、且真正开源的只有一条主干**：MTK V6 下载通道 → 取得 DA 侧代码执行/写原语 → 改 `seccfg`，或走 LK 授权解锁（本项目路径乙）。
2. **最直接的项目是 NEBUMTK Unlock Tools**（社区「nut 轮椅工具」的官方开源版）：`devices.yaml` 已内建本机档 `vivopd2339` + 专属 preload payload；本地 `research_fetch/src/n/` 已有全源码。
3. 「开源缺工具」是伪命题。**真缺口是 material 材料、写原语、G3 实测闸门**——三者都不在开源仓库里。

---

## 1. A 类：直接相关且真正开源

### 1.1 NEBUMTK Unlock Tools ★ 最直接

| 项 | 内容 |
|---|---|
| 性质 | MTK v6 bootloader 解锁 + 本地分区作业，Windows 单机 Python/PySide6 应用；全离线（无服务器/账号/网络/访问密码） |
| 许可 | AGPL-3.0-only（`Copyright (c) 2026 雾月星辰 & MLXC <github@XingChenRS>`） |
| 与闭源版差异 | 仅删两样：① 访问密码门禁（PBKDF2 派生 master key）② VMProtect 壳。**设备侧协议一字未改**（加密 wrapper、X25519 challenge、HKDF-SHA256 + AES-GCM grant、匿名 fd 执行） |
| 本地位置 | `research_fetch/src/n/`（含 `devices.yaml`、`model_catalog.yaml`、`nebumtk_unlock_tools/`、`native/preload_wrapper/`、`lk/`、`sakisu/`、`misc/`） |
| 上游地址 | README/NOTICE **未标注仓库 URL**；作者 GitHub 主页 `github.com/XingChenRS`（SakiSU 同作者）。检索未命中，勿臆造地址 |
| 本机档 | `devices.yaml:405-414`：`vivopd2339` / display `iQOO Neo9S Pro (PD2339)` / alias `v2339a`,`pd2339` / `preload: builtin:pd2339_mt6989_truephone` / `su_path: /apex/com.android.virt/bin/su` |
| 本机 preload_env | `STACK_STAMP=socket`、`PAGE_RECLAIM_VIA=filemap`、`PAGE_FILEMAP_PAGES=4096`、`PAGE_FILEMAP_ATTEMPTS=64`、`PAGE_WRITE_MISC_FOPS=1`、`PAGE_MISC_PREOPEN_REPAINT=1`、`PAGE_MISC_RESTORE_ON_OPEN_FAIL=1` |
| 门槛 | 受保护材料需操作者自备：`preloads/<id>/preload.so`、`material/`（preload store、解封私钥、Xingc 密钥与补丁目录、机型包密钥）、`xingc_sources/`、`lk_sources/`。缺文件报 `MaterialError` |
| 对本机意义 | **唯一内建本机机型档的开源解锁工具**；`lk/vendor/` = libLK（© Roger Ortiz / R0rt1z2），即 fenrir/penumbra 同源 |

> 判断：这是「工具壳」已就绪、缺「材料 + payload」的状态。与本项目 PLAN 头部「唯一硬缺口 = 内核 exploit payload（preload.so 等价物，需自研）」完全一致。

### 1.2 mtkclient（bkerler/mtkclient）

- 地址：`https://github.com/bkerler/mtkclient`（Python，GPL）
- 版本节点：**v2.1.3（2026-02-22）加入 heapbait(V6) exploit**；**v2.1.4（2026-03-18）加 64bit 支持 + 修 V6 Carbonara 检测**。
- 官方边界（README 原文）：
  - MT678x / MT689x / MT688x / **MT698x** 用 **V6 协议且 BROM 已修补** → 必须 `--loader` 指定**有效 DA**；
  - 仅支持 **UNFUSED** 设备；
  - **启用 DAA / SLA / Remote-Auth 的设备目前无公开解法** —— vivo 恰好全开。
- 与本机的接口：PLAN 头部 B 线 = **DA1 `CMD:DEBUG:DRAM-REPAIR` → `fp_read_host_file` @ `0x2091414` 溢出**（PR#414 完整链，**无需 DA2 活**）；载体是已实测可达的 param 下载路径。
- 关键公开案例：**issue #96**（`bkerler/mtkclient#96`，2026-02-28，vivo MT6989W）——
  - heapb8 确实存在于 DA2，但 2024.09 版 DA 的 `CMD:SECURITY-SET-ALLINONE-SIGNATURE` 被 **SLA 门控**（`requires_sla=true`），恒回 `ERR!UNSUPPORTED`，漏洞路径不可达；
  - 结论：「唯一方法是找一个没有该限制的 Download Agent」；随后报告者称在 vivo MT6989 上实现 mtkclient 自由读写。
- **本机相对优势**：本地 `手机信息.md` 记录本机 DA 为 **2023-11 版**，`fp_read_host_file` 溢出补丁 **2024-11 才引入**（早于补丁），且 **ALLINONE 预授权注册无门控（反汇编实锤）** —— 正好是 issue #96 所求的「无门控 DA」。
- 另：救砖兜底（BROM 通道）也靠它。

### 1.3 penumbra（shomykohai/penumbra）

- 地址：`https://github.com/shomykohai/penumbra`（Rust，AGPL-3.0，约 475★）
- 支持 V5(XFlash) / V6(XML)；内置 **heapbait（hakujoudai）**、**linecode**、**Carbonara**。
- **v2.0.0（2026-10-19）与 vivo 直接相关的条目**：
  - `core: Add SLA disable payload for XML da`
  - `core(xml): Handle DA SLA on stage 1 for newer DAs`
  - `core: Add BROM SLA challenge`
  - `core: Add RPMB lock state to DA protocol`
  - `core(xml): Try only SW or HWv4 SEJ`
- API 直给：`device.set_seccfg_lock_state(LockFlag::Unlock)`。
- 平台：**强烈建议 Linux**；Windows 半残（需 Zadig 换 WinUSB）。
- 对本机意义：**对「vivo SLA 全开」最有针对性的开源实现**，补齐 mtkclient「SLA 无公开解法」的短板；需自备 DA（本机 BSP 内有 `DA_BR.bin`）。

### 1.4 fenrir（R0rt1z2/fenrir）—— 不是解锁入口

- 地址：`https://github.com/R0rt1z2/fenrir`（AGPL-3.0；另有 fork `xen0bit/fenrir`、`gmh5225/fenrir-`）
- 原理：**当 `seccfg` 已为 unlocked 时**，Preloader 跳过 `bl2_ext` 验签；补丁 `sec_get_vfy_policy()` 恒返回 0 → EL3 代码执行 → 其后 TEE/GZ/LK/Kernel 全部免签。
- **重要边界**：它要求设备**已经解锁**，**不能用于首次解 BL**。定位是「解锁后彻底破链 / 刷第三方」的下一阶段。
- 对本机：对应本项目守则里的三个待验缺口——「preloader 认不认伪造 cert2」「本机 LK 认不认自签令牌」「B 槽旧镜像能否过 ARB」中的**后解锁阶段**验证工具，而非入口。

---

## 2. B 类：相关，但不是「解 BL」

| 项目 | 地址 | 是什么 | 与本机关系 |
|---|---|---|---|
| **SakiSU** | `github.com/XingChenRS/SakiSU` | LKM 形态 root（v4.3.0-sakisu.1） | 本项目永久 root 方案；不是解锁 |
| **GhostLock / CVE-2026-43499** | `github.com/NebuSec/CyberMeowfia`（IonStack/CVE-2026-43499） | futex PI requeue UAF → 临时 root | 本地 `ghostlock_refs/` 已全套；**payload 按内核版本匹配**，本机 6.1.57 需专门适配；一键套件（ghostlock-kit / RootMyVivo）标的是 A16/6.1.145，不能直接套 |
| **RootMyVivo** | `github.com/zenyxx-xd/RootMyVivo`（+ `-Payloads`、`-Exploit`） | 锁 BL 下免解锁临时 root 的 App 壳 | 同上，属 root 不属解锁 |
| **xiaomi-hyperos-bootloader-unlock** | 本地 `xiaomi-hyperos-bootloader-unlock/` | 研究仓库：HyperOS 在 **RPMB 写 magic** 覆盖 seccfg，导致 `da seccfg unlock` 打印成功但重启仍锁；解法=擦 RPMB magic | **警示价值**：证明「seccfg 写成功 ≠ 解锁成功」，必须有 `device_state` 判据；vivo 是否有同类第二道锁未验 |

---

## 3. C 类：名字像但本机不可用

| 项目/方法 | 为什么不可用 |
|---|---|
| `naveensingh/BLUnlocker` | **高通专用**（QDLoader 9008 + firehose + 改 `devinfo.img`）；MT6989 无关；仓库已 archive |
| `h4ckm310n/Unlock-Vivo` | pyusb 模拟 `fastboot vivo_bsp unlock_vivo`；2022 年、仅老固件 |
| `vivo_fastboot_for_windows`（GitCode open-source-toolkit/7ae06）、`fastboot bbk unlock_vivo` | 只是打包 vivo 版 fastboot；命令需 **vivo 私钥签名 + 云端白名单**，官方通道对 V2339FA 不存在。BBK fastboot 方法按 XDA 档案**仅限 2022-05 前固件** |
| 社区「泡菜天玑秒解 / 白茸 Toparo / AC极光 / GlassHeaven 教程」 | **闭源免费工具**，B站/酷安分发，无 GitHub 源码；原理属 heapb8/BROM 族。项目红线：闭源工具必须先逆向审计再上机 |
| nut「ov 解锁 BL 轮椅工具」 | **已开源**，即 NEBUMTK（见 §1.1）——不要再去下闭源包 |

---

## 4. 生态关系（关键）

```
Roger Ortiz (R0rt1z2)                 XingChenRS / MLXC (雾月星辰)
├─ libLK（LK 镜像/证书解析）  ────────► NEBUMTK 的 lk/vendor/
├─ fenrir（bl2_ext 破链）              ├─ NEBUMTK Unlock Tools（本机档 vivopd2339）
├─ penumbra 合作者（heapbait）         └─ SakiSU（root）
└─ blog: Exploiting MediaTek's DA2
        │
        └─ heapb8 / CVE-2025-20656 / CVE-2025-20658
                └─ mtkclient v2.1.3+ / penumbra v2.0.0
```

**结论：解锁侧（LK 解析/证书/DA exploit）与 root 侧（SakiSU）由同一批作者开源，本机档已内建。** 这不是「找不到工具」，而是「材料与 payload 要自己补」。

---

## 5. 对本机的排序与判据

| 顺位 | 路线 | 判据 | 现状 |
|---|---|---|---|
| 1 | NEBUMTK（本机档）+ 自研 `preload.so` | `vivopd2339` 命中、preload 能起、`xingc` 能出 grant | 工具齐、材料缺（PLAN 已知硬缺口） |
| 2 | mtkclient DA1 溢出（PR#414）+ 路径乙 LK 授权解锁 | `0x2091414` 溢出可控 → `0x20028ec` apply 桩 → DRAM-REPAIR free r/w → `xingc unlock` | 写原语未到手（当前主攻） |
| 3 | penumbra（SLA disable payload） | 能过 `requires_sla` 门控、`set_seccfg_lock_state` 生效 | 待评估（需 Linux + 自备 DA） |
| — | fenrir | 仅 `seccfg=unlocked` 后有效 | 后解锁阶段，非入口 |

**外部口径佐证**（`2026-All-Brands-Bootloader-Unlock-Status-main/README.md:302`）：
> 「**9300 机型**：未升级过橘子 5 的 9300 可解（升级过的熔断 fb 无解，部分橘子 5 早期版本还未熔断，疑似是 25 年 2 月熔断的）」

本机 14.0.16.2 = 橘子 4，**窗口仍在**；这与项目「不升级固件」红线完全一致。

**必须记住的两条判据**：
1. `seccfg` 写成功 ≠ 解锁成功（小米 RPMB 案例）；必须以 `fastboot getvar unlocked` / `device_state` 收口。
2. 任何 flash 写入仍受 **G3（冷启动入口实测）** 闸门约束；BROM/DA 通道优先，活跃槽与 preloader 不直刷。

---

## 6. 信源与可信度

| 级别 | 来源 |
|---|---|
| **一手** | GitHub 仓库 README/release/issue（mtkclient #96、penumbra v2.0.0 changelog、fenrir README）、作者博客 `blog.r0rt1z2.com`、本地归档 `research_fetch/src/n/` 的 README/NOTICE/devices.yaml |
| **二手可信** | XDA 档案（bootloader-unlock-wall-of-sham）、看雪/360 漏洞研究院对 heapb8 的技术复盘、`2026-All-Brands-Bootloader-Unlock-Status` 社区档案 |
| **仅旁证** | githubhelp.com、gitcode blog、hqwc.cn、mwwr.cn、downyu.com、CSDN 洗稿文——多处相互抄写、含事实错误（如把高通方案套 MTK），**不作为决策依据** |

---

*本文只做情报归集；未执行任何下载、安装、上机或写入动作。*
