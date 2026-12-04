# ① 临时 root：CVE-2026-98260 在 V2339FA 上的配方

代码在 `exploit/`，fork 自 [YuKongA/CVE-2026-98260](https://github.com/YuKongA/CVE-2026-98260)（MIT；上游说明见
[exploit/README.upstream.md](../exploit/README.upstream.md)）。本文只讲这台机器上实测走通的部分。

## 1. 它做什么

- **漏洞**：6.1.y 内核 POSIX CPU timer 的 UAF（CVE-2026-98260）；上游说明见 [exploit/README.upstream.md](../exploit/README.upstream.md)。
- **泄漏**：本机 tracefs 的页分配事件（`page_alloc` / `page_free` / `kmem_cache_alloc`）本来就在流，shell 域能读 `trace_pipe_raw`。
  借 `kmem_cache_alloc` 的调用点记录拿到子进程的 `k_itimer`、cred、task 地址，对线性映射基址做投票得到 KASLR 偏移。
- **写原语**：触发后留下悬空的 timerqueue 节点，8 KiB 页被 AF_UNIX 缓冲回收。`timerqueue_del → rb_erase` 把节点的 parent 字段写到
  `node+0x10` 指向的地址：parent=0 是**零写**，parent=页内地址 X 是**指针写**（X 须 4 字节对齐）。写入宽度 8 字节，每个 8 KiB 块内约 992 个可用位置。
- **本机 profile**：[exploit/kbuilds/6.1.57-android14-11-v2339fa.h](../exploit/kbuilds/6.1.57-android14-11-v2339fa.h)，常量全部与本机
  kallsyms / BTF / kernel.elf 对账过（`cred.uid@4`、`task.cred@0x838`、`sizeof(k_itimer)=0x108`、cred 对象 0xb8/0xc0……）。

## 2. 为什么是 `caps` 配方

这台机器的 vendor_boot 里有两道守卫，直接把 cred 改成 uid 0 过不去：

| 守卫 | 判据 | 后果 | 级别 |
|---|---|---|---|
| `vr.ko` | uid / euid / fsuid 任一为 0 才检查；要求 `cred->user->uid == uid`、四个能力集 >>41 位为 0、thread_keyring 为空或属主一致 | 即时 SIGKILL | 静态 + 与击杀条件吻合 |
| `mkp.ko` | 把每个任务的 cred 字段登记进 EL2 影子，file_open / mmap / bpf 时比对；**不比较能力集** | 第 4 次失配即 panic | 静态 + 实测（一次 panic） |

就地把 uid 改成 0（不经过 `commit_creds`）两道都过不了。`caps` 配方绕开它们【实测】。离线闭环由 `exploit/verify/verify_s5.py` 完成
（见第 6 节）；caps 初稿里一个未对齐的槽位就是在离线模型里被抓出来的，没有上过机。步骤：

1. 三次 plant：指针写 `cred->cap_effective ← X1`、`cred->cap_permitted ← X2`（X 的低 13 位 = 0xc4 = `DAC_READ_SEARCH | SETGID | SETUID`；
  位 0/1 是颜色位用不了，所以没有 `DAC_OVERRIDE`），零写 `selinux_state.enforcing`。**id / security 字段一个都不碰**，两道守卫都看不上这个 cred。
2. 子进程先带着 uid 2000 + 原始能力集做心跳、打开 `lk_a`（此时已有 DAC 读能力）。
3. `capset(eff = prm = 0xc4, inh = 0)` → `setresgid(0)` → `setresuid(0)`。这一步走内核自己的 `commit_creds`：`vr.ko` 看到的是 uid 0、
   `user = root_user`、能力集没有高位位的合法 cred；`mkp.ko` 的钩子同步了影子。结果 **uid = euid = fsuid = 0，两道守卫都放行**。

## 3. 编译

```sh
exploit/build.sh "$ANDROID_NDK_HOME"        # 或给出 NDK 目录 / toolchains 的 bin 目录
```

NDK r29（clang 21）下两个产物与实测二进制**逐字节相同**：

| 产物 | sha256 |
|---|---|
| `timer` | `0e114b33a936b2748837cbe942c6f0d09ffc7a3548000f5fdc305b03e1438373` |
| `ksu_stage/ffskick` | `6075e11166e14e517c3f17883bc76cbba4dbc515810500a53e7dfcb5d66e9b30` |

## 4. 用法

四份文件放到 `/data/local/tmp/`：`timer`、`ffskick`、`ksu_stage.sh`、`ksu_bin/setprop`。

> SELinux Enforcing 下 `adb push` 直推 `/data/local/tmp` 会因 fchown 被 EPERM 拒绝（小文件也一样）【实测】；经 `/sdcard` 中转再 `cp`。
> Git Bash 里写 `/data/...` 路径要加 `MSYS_NO_PATHCONV=1`，否则会被转换成 Windows 路径。

```sh
adb push exploit/timer exploit/ksu_stage/ffskick exploit/ksu_stage/ksu_stage.sh /sdcard/
adb push exploit/ksu_stage/ksu_bin /sdcard/
adb shell "cp /sdcard/timer /sdcard/ffskick /sdcard/ksu_stage.sh /data/local/tmp/ && cp -r /sdcard/ksu_bin /data/local/tmp/ \
           && chmod 755 /data/local/tmp/timer /data/local/tmp/ffskick /data/local/tmp/ksu_stage.sh /data/local/tmp/ksu_bin/setprop \
           && sync && rm -r /sdcard/timer /sdcard/ffskick /sdcard/ksu_stage.sh /sdcard/ksu_bin"
```

**发射必须带模式参数**。不带参数直接运行会走上游默认路径（有一次就是这样误发的），现在的构建已改成无参数即退出。

```sh
adb shell "cd /data/local/tmp && ./timer caps"          # 只拿 root：子进程 uid 0，跑取证后 exec id 退出
adb shell "cd /data/local/tmp && ./timer caps ksu"      # 拿 root 并把 uid 0 子进程交给 ksu_stage.sh（KernelSU late-load）
adb shell "/system/bin/su -c id"                        # caps ksu 之后：uid=0(root) u:r:ksu:s0
```

`timer caps`（不带 `ksu`）：三次 plant → 子进程 uid 0 + 全局 permissive，读一遍 `lk_a` 等分区哈希，exec `id`，退出。root 只存在于那个子进程里。

`timer caps ksu`【实测】：拿到 uid 0 后 `exec /data/local/tmp/ksu_stage.sh`（v9；这个路径是 `timer.c` 里写死的——
⑤ 的永久 root 借同一个入口启动 `ksu/initboot_stage.sh`，见 [06](06-permanent-root.md)）。脚本的自检门禁全部通过后：
`ksud late-load --magica 5555 --package-name me.weishu.kernelsu --allow-shell` → KernelSU 模块 `Live`。之后：

- `adb shell "/system/bin/su -c '<命令>'"` 即 ksu 域的 uid 0（`--allow-shell` 把 adb shell 放进了 su 白名单，不需要在管理器里开 ADB root）。
- KernelSU 的模块 init 会把 SELinux 拉回 Enforcing【实测】。`lk_write_prep.py push` 的直推和 `ksu_stage.sh` 里的 `runcon` 都需要 permissive，
  所以按需 `/system/bin/su -c 'setenforce 0'` 拉回来。

**重启即全部消失**：KernelSU 不在 boot 镜像里， enforcing、allowlist 都回原样。每次开机重跑 `./timer caps ksu`。
做过 ⑤（[06-permanent-root.md](06-permanent-root.md)）之后就不再需要这一步：KernelSU 在 `init_boot` 里，`adb shell su -c` 直接可用。

### ksu_stage.sh 为什么这么长

三次实测教训都写在脚本头部：init 的属性服务不看内核 enforcing（用户态 AVC，本机策略没有 permissive 域），三个属性各由不同域才能设，
所以用同名 `setprop` 包装按属性转域；root adbd 在 `u:r:su:s0` 设不了 `sys.usb.ffs.ready`，USB 上的 adb 会消失，`ffskick` 跟着 `/dev/kmsg`
在 adbd 重开 functionfs 时补设这个属性；脚本有 240 s / 300 s 的死人开关，卡住时还原属性并把 adbd 重启回 shell 模式。

## 5. 实测数字与注意事项

| 项 | 值 | 级别 |
|---|---|---|
| `timer caps` 成功率 | 合计 14 次发射 12 次成功。2 次 panic：一次在 plant1 命中后的 `wait4` 回收里（`rb_next ← posix_cpu_timers_exit ← release_task`），另一次进程日志停在第 3/3 段；都约 90 秒自动重启，重启后干净 | 实测 |
| KASLR slide | 64 位量，范围 `[0x1000000000, 0x2fffffffff]`（64–192 GiB）；已知的实测样本都在窗内（如 `0x268a400000`、`0x1d2fa00000`） | 静态 + 实测 |
| X 对齐 | 必须 4 字节对齐：`__rb_parent()` 抹掉低 2 位，未对齐会让 `rb_next` 返回错位地址 | 静态 + 实测（#5 的 panic） |
| SELinux | permissive 是全局副作用；`mkp.ko` 不比较 enforcing 位 | 静态 |
| pid_max | 32768（`mkp.ko` 对 pid ≥ 0x8000 的任务在 `commit_creds` 钩子里直接判违规） | 实测 |
| root 的能力 | `CapEff = CapPrm = 0xc4`，`CapBnd = 0xc0`；exec 之后 `CapEff` 为 0（原因未查） | 实测 |

- **f2fs 回滚**：panic 会回滚当轮没有 fsync 的 `/data` 写入，`adb push` 的文件也会丢。推送后 `sync`；exploit 自己的日志每条 fsync，panic 后仍在。
- **日志通道**：主机 `adb logcat > file` 在设备掉线时得到 0 字节文件；panic 证据用 `adb bugreport` 里的 last kmsg。
- **管理器 app 的噪音**：KernelSU 管理器自带的越狱第 1 段在本机被 app seccomp 拦住，约每 12 分钟一个 SIGSYS tombstone，与本 exploit 无关。

## 6. 配方是怎么推导和验证的（`exploit/derive|verify|analysis|probes/`）

| 目录 | 内容 |
|---|---|
| `exploit/derive/` | 从本机内核产物离线推导 profile 常量：`extract_sites.py`（trace 调用点：`do_timer_create` 里的 `posix_timers_cache`、`dup_task_struct` 里的 `task_struct_cachep`）、`btf_query.py` / `btf_struct.py`（结构体大小与成员偏移）、`check_order.py`（`begin_new_exec` 调用顺序、`posix_cpu_timer_del` 的 NULL 分支）、`kfunc_disasm.py` / `elf_xref.py` / `disasm_sites.py` / `u64_consts.py`（反汇编与交叉引用） |
| `exploit/verify/` | `verify_s5.py`：`caps` 配方的离线闭环——6.1.57 的 rbtree / timerqueue / posix-cpu-timers 回收路径逐行移植到内存模型上跑（992 个节点位置全部单次擦除、零越界）、反向对照、`vr.ko` 判据、KASLR 阀与源码公式等价性、编译产物里的常量。`verify_caps.out` 是当时的输出 |
| `exploit/analysis/` | 守卫与 KernelSU 侧的静态分析：`vb_extract.py`（解 vendor_boot 取 .ko）、`ko_survey / ko_syms / ko_disasm / ko_decomp.py`（模块的反汇编与反编译）、`lkm_offset_audit*.py`（KernelSU LKM 用到的 task_struct 偏移对本机 BTF 的审计）、`apk_audit.py` / `ko_scan.py` / `brotli_find.py` / `deflate_find.py`（管理器 APK 与 libksud.so 内嵌模块的数据级检查） |
| `exploit/probes/` | 早期上机探针 `probe1–3.c`（tracefs 通道矩阵、运行时 `bytes_req/bytes_alloc` 等）与 `root_forensics.sh` |

`derive/` 的输入是本机内核产物：`kernel.elf`（原始 Image 按固定基址转成 ELF）、`vmlinux_symbolized.elf`、`kallsyms.txt`、`vmlinux.btf`。
默认从 `<仓库>/out/kernel/` 读取，也可用环境变量 `KERNEL_ARTIFACTS`（目录）或 `KERNEL_ELF` / `VMLINUX_ELF` / `KALLSYMS` / `BTF`（单个文件）指定。
`verify_s5.py` 需要一棵 v6.1.57 源码树（`LINUX_SRC`）：

```sh
KERNEL_ARTIFACTS=/path/to/kernel-artifacts python -I exploit/derive/btf_struct.py cred
KERNEL_ARTIFACTS=/path/to/kernel-artifacts python -I exploit/derive/extract_sites.py
LINUX_SRC=/path/to/linux-6.1.57 python -I exploit/verify/verify_s5.py exploit/timer.c exploit/timer
```

本次整理时从本仓库目录重新跑过：`extract_sites.py` 给出 `STATIC_TIMER_SITE = 0xffffffc00819f5b8` 与 `COPY_PROCESS_LOW21 = 0xafa60`，
`verify_s5.py` 对新编译出的 `timer` 输出 `RESULT: ALL CHECKS PASS`。

## 7. 其它模式

上游的 `shell` / `fake` / `leak` / `ids` 等模式见 [exploit/README.upstream.md](../exploit/README.upstream.md)。本机调试期间加的 `root5`、`probe4`、
`script` 是早期配方（早期版本），**已被 `caps` 取代**，留在源码里只是作为记录。移植到别的内核：`tools/extract`（上游的 Rust 提取器）或
`exploit/derive/` 得到常量后在 `exploit/kbuilds/` 新增 profile；`exploit/timer.c` 按 `uname -r` 整串匹配 profile，未命中会列出已知构建并退出。
