> **归档说明**：本文件是 2026-12-03 项目工作目录中 `3rdparty_lk/README.md` 的副本，由装配脚本原样复制；仅把设备序列号替换为 `<SERIAL>`、本机用户目录替换为 `%USERPROFILE%`。文中的证据分级标记（【实测】【静态】【仿真】【推断】）与原始路径引用均未改动，原始路径与仓库目录的对应关系见 [provenance.md](../provenance.md)。

# 3rdparty_lk — LK 层解锁相关第三方项目归档

> 归档日期：2026-12-03 17:2x。目的：为「临时 root → dump lk → 补丁 lk → 刷 lk → 解锁」这条主线
> 收集可直接对照的开源实现，避免重复造轮子，也避免踩别人已经写明的坑。
> 证据分级：本文件内容均为【外部资料】，不代表本机行为。

## 一、本机已存在（无需再拉）

| 目录 | 是什么 | 完整性 |
|---|---|---|
| `lkpatcher-master/` | R0rt1z2 **lkpatcher**（LK 镜像解包/打补丁/重打包） | 只有源码 + `patches.json` + 几个测试样本，**无 .git**；`patches.json` 有语法错误（`dm_verity` 第一条后缺逗号），不可直接 json.load |
| `research_fetch/src/n/` | **NEBUMTK Unlock Tools** 开源版，含 `devices.yaml` 里本机档 `vivopd2339` | 完整；README 未标注上游 URL |
| `mtkclient-main/` `mtkclient-fresh/` `mtkclient-test-upstream/` `mtkclient-upstream_xmlflash/` | mtkclient 多份快照 | 完整 |
| `mtk-payloads-main/` `SharpMTKClient-main/` `MTK-v6/` | DA / payload / V6 授权相关 | 完整 |
| `vivo解锁文件/` | NEBUMTK 打包版 exe（PyInstaller） | 二进制 |
| `xingc_material/` | 签名材料：`patch-catalog.json`、`protocol-permit`、`verify-private.pem`、`verify-public.avbpub` | 关键材料 |

## 二、本次新拉（完整仓库）

| 目录 | 上游 | 说明 |
|---|---|---|
| `fenrir/` | github.com/R0rt1z2/fenrir（经 gitcode.com/gh_mirrors/fenrir1/fenrir） | 54MB。`injector/cert_bypass.py` 含 **override / wrap** 双模式证书绕过（与项目 `lk_patch_build.py` 同源思路）；`injector/devices.py` 是各机型 stage 地址表；`bin/` 内含 pacman/tetris/rodin 等十几款机型的 LK 样本。**不含本机** |

## 三、无法克隆、仅收录文本快照

本地 git / curl 直连 GitHub 被 TLS 中断（`schannel: failed to receive handshake`），
代理只放行白名单（GitHub 返回 502），GitCode 仅有 fenrir 镜像，Gitee 无对应镜像。
以下项目改用服务端抓取，快照存 `refs/`：

| 快照文件 | 上游 | 内容 |
|---|---|---|
| `refs/mtk-lk-tools__BOOTLOADER_UNLOCK.md` | TheGammaSqueeze/mtk-lk-tools | ★四类补丁的 needle 表、完整刷写流程、`sbc_en=0` 前提、签名缓存警告 |
| `refs/pwnage24mtk__sign_mtk_cert.md` | liudaoziwa/pwnage24mtk | ★hash-override 块的确切 DER 构造（`0xA0` TLV + OID 2.4/2.1 BITSTRING）与 `--legacy` 变体 |

## 四、两个直接改变判断的对照结论

### 1. 社区默认补丁对本机 0 命中 —— 必须自研 AArch64 needle

`lkpatcher` 默认 `patches.json` 全部是 **Thumb-2/ARM32**，替换字节统一为 `00 20 70 47`（MOVS r0,#0; BX LR）。
本机 LK 是 **AArch64**，替换应为 `00 00 80 52 c0 03 5f d6`（MOV W0,#0; RET）。

实测（2026-12-03，只读）：

```
lk_a.img / lk_b.img 各 16MB
  2de9f04fadf5ac5d (fastboot#1)   hits=0
  f0b5adf5925d     (fastboot#2)   hits=0
  30b583b002ab0022 (dm_verity)    hits=0
  08b50a4b7b441b681b68022b (orange) hits=0
  f0b5002489b0     (red_state)    hits=0
  fd7bbda9fc5701a9 (项目 seed_auth 序言) hits=8
```

→ 结论：**照抄社区补丁无效**；`hits=8` 只是函数序言 `STP x29,x30,[sp,#-0x30]!` 的通用模式，
不是说有 8 份 seed_auth；项目靠绝对偏移定位（`0x62690`），精确但版本绑定。

### 2. mtk-lk-tools 的"重签"路线对本机不成立，只能走 hash-override

该文档写明：557 能直接 `lk-resign` 重签并启动，前提是
`eFuse: sbc_en=0`（Secure Boot Controller 未启用，preloader 不用 eFuse 公钥验 LK），
且作者持有 **MTK 测试密钥私钥**。

本机 vivo/MT6989W 是 S 芯片全套验签含 ARB，`sbc_en` 必然为 1，且无私钥 →
**重签不可行**。这正好解释了项目为什么选 hash-override（保留原签名、只诱导哈希读取）。

### 3. 附带情报

- 文档提到「部分机型把 cert2 签名缓存在 seccfg/RPMB，重签后会被拒」——override 方案不动签名，天然规避。
- 「刷回原厂签名 LK 即回 green state，seccfg 的 lock 位在 LK 被 patch 后基本无关」——
  与 HackMD 对 Redmi 的实测（`cust_state=4` → 对外仍判 locked）方向一致：
  **解锁态依赖 patched LK，不是永久写死**。
