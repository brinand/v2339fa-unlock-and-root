# ① Temporary root: the CVE-2026-98260 recipe on the V2339FA

> English translation of [01-root.md](../01-root.md). The Chinese original is authoritative; the evidence files under docs/evidence/ are in Chinese.

The code lives in `exploit/`, forked from [YuKongA/CVE-2026-98260](https://github.com/YuKongA/CVE-2026-98260) (MIT; for the upstream description see
[exploit/README.upstream.md](../../exploit/README.upstream.md)). This page covers only what was measured working end-to-end on this device.

## 1. What it does

- **Vulnerability**: a UAF in the POSIX CPU timer code of 6.1.y kernels (CVE-2026-98260); upstream description in [exploit/README.upstream.md](../../exploit/README.upstream.md).
- **Leak**: on this device the tracefs page-allocation events (`page_alloc` / `page_free` / `kmem_cache_alloc`) are already in the stream, and the shell domain can read `trace_pipe_raw`.
  Call-site records from `kmem_cache_alloc` yield the child's `k_itimer`, cred, and task addresses; voting over the linear-map base yields the KASLR offset.
- **Write primitive**: triggering leaves a dangling timerqueue node, and the 8 KiB page is reclaimed into AF_UNIX buffers. `timerqueue_del → rb_erase` writes the node's parent field to
  the address that `node+0x10` points to: parent=0 is a **zero write**, parent=an in-page address X is a **pointer write** (X must be 4-byte aligned). Write width is 8 bytes; about 992 usable positions per 8 KiB block.
- **On-device profile**: [exploit/kbuilds/6.1.57-android14-11-v2339fa.h](../../exploit/kbuilds/6.1.57-android14-11-v2339fa.h); every constant was cross-checked against the on-device
  kallsyms / BTF / kernel.elf (`cred.uid@4`, `task.cred@0x838`, `sizeof(k_itimer)=0x108`, cred object 0xb8/0xc0, ...).

## 2. Why the `caps` recipe

This device's vendor_boot carries two guards; directly rewriting cred to uid 0 does not get past them:

| Guard | Check | Effect | Level |
|---|---|---|---|
| `vr.ko` | checks only when uid / euid / fsuid is 0; requires `cred->user->uid == uid`, the four capability sets' bits above 41 to be 0, and thread_keyring empty or owner-matching | immediate SIGKILL | static + matches the kill condition |
| `mkp.ko` | registers every task's cred fields into an EL2 shadow and compares on file_open / mmap / bpf; **does not compare capability sets** | panics on the 4th mismatch | static + measured (one panic) |

Rewriting uid to 0 in place (without `commit_creds`) fails both guards. The `caps` recipe sidesteps them [measured]. The offline closed loop is provided by `exploit/verify/verify_s5.py`
(see §6); an unaligned slot in the first draft of caps was caught in the offline model and never reached the device. Steps:

1. Three plants: pointer writes `cred->cap_effective ← X1` and `cred->cap_permitted ← X2` (the low 13 bits of X = 0xc4 = `DAC_READ_SEARCH | SETGID | SETUID`;
   bits 0/1 are color bits and unusable, hence no `DAC_OVERRIDE`), plus a zero write to `selinux_state.enforcing`. **Not a single id / security field is touched**, so neither guard objects to this cred.
2. The child first runs its heartbeat with uid 2000 + the original capability sets and opens `lk_a` (it already has DAC read by then).
3. `capset(eff = prm = 0xc4, inh = 0)` → `setresgid(0)` → `setresuid(0)`. This goes through the kernel's own `commit_creds`: `vr.ko` sees a legitimate cred with uid 0,
   `user = root_user`, and capability sets with no high bits; `mkp.ko`'s hooks synchronized the shadow. Result: **uid = euid = fsuid = 0, and both guards let it through**.

## 3. Build

```sh
exploit/build.sh "$ANDROID_NDK_HOME"        # or pass the NDK directory / the toolchains' bin directory
```

With NDK r29 (clang 21), both build outputs are **byte-identical** to the measured binaries:

| Artifact | sha256 |
|---|---|
| `timer` | `0e114b33a936b2748837cbe942c6f0d09ffc7a3548000f5fdc305b03e1438373` |
| `ksu_stage/ffskick` | `6075e11166e14e517c3f17883bc76cbba4dbc515810500a53e7dfcb5d66e9b30` |

## 4. Usage

Put four files into `/data/local/tmp/`: `timer`, `ffskick`, `ksu_stage.sh`, `ksu_bin/setprop`.

> Under SELinux Enforcing, `adb push` straight to `/data/local/tmp` fails with EPERM on fchown (small files too) [measured]; route via `/sdcard` and then `cp`.
> In Git Bash, write `/data/...` paths with `MSYS_NO_PATHCONV=1`, or they get rewritten into Windows paths.

```sh
adb push exploit/timer exploit/ksu_stage/ffskick exploit/ksu_stage/ksu_stage.sh /sdcard/
adb push exploit/ksu_stage/ksu_bin /sdcard/
adb shell "cp /sdcard/timer /sdcard/ffskick /sdcard/ksu_stage.sh /data/local/tmp/ && cp -r /sdcard/ksu_bin /data/local/tmp/ \
           && chmod 755 /data/local/tmp/timer /data/local/tmp/ffskick /data/local/tmp/ksu_stage.sh /data/local/tmp/ksu_bin/setprop \
           && sync && rm -r /sdcard/timer /sdcard/ffskick /sdcard/ksu_stage.sh /sdcard/ksu_bin"
```

**The launch must carry a mode argument.** Running it without arguments takes the upstream default path (one launch was fired that way by mistake); the current build exits when called without arguments.

```sh
adb shell "cd /data/local/tmp && ./timer caps"          # root only: the child runs uid 0, does forensics, then execs id and exits
adb shell "cd /data/local/tmp && ./timer caps ksu"      # root, and hand the uid 0 child to ksu_stage.sh (KernelSU late-load)
adb shell "/system/bin/su -c id"                        # after caps ksu: uid=0(root) u:r:ksu:s0
```

`timer caps` (without `ksu`): three plants → child uid 0 + global permissive, reads the hashes of `lk_a` and similar partitions once, execs `id`, exits. Root exists only inside that child.

`timer caps ksu` [measured]: after obtaining uid 0 it runs `exec /data/local/tmp/ksu_stage.sh` (v9; this path is hard-coded in `timer.c` —
⑤'s permanent root starts `ksu/initboot_stage.sh` through the same entry, see [06](06-permanent-root.md)). After all of the script's self-check gates pass:
`ksud late-load --magica 5555 --package-name me.weishu.kernelsu --allow-shell` → KernelSU module `Live`. Then:

- `adb shell "/system/bin/su -c '<command>'"` is uid 0 in the ksu domain (`--allow-shell` puts adb shell on the su allowlist; no need to enable ADB root in the manager).
- KernelSU's module init pulls SELinux back to Enforcing [measured]. The direct pushes of `lk_write_prep.py push` and the `runcon` inside `ksu_stage.sh` both need permissive,
  so pull it back on demand with `/system/bin/su -c 'setenforce 0'`.

**Everything is gone after a reboot**: KernelSU is not in any boot image, and enforcing and the allowlist return to their original state. Re-run `./timer caps ksu` at every boot.
Once ⑤ ([06-permanent-root.md](06-permanent-root.md)) has been done, this step is no longer needed: KernelSU is in `init_boot` and `adb shell su -c` works directly.

### Why ksu_stage.sh is so long

The lessons of three measured runs are written in the script header: init's property service ignores the kernel enforcing state (user-space AVCs; the local policy has no permissive domains),
and each of the three properties must be set from a different domain, so a same-named `setprop` wrapper switches domains per property; a root adbd cannot set `sys.usb.ffs.ready` from `u:r:su:s0`,
which makes adb over USB disappear, so `ffskick` re-sets that property while watching `/dev/kmsg` when adbd re-opens functionfs; the script has a 240 s / 300 s dead-man switch that
restores the properties and restarts adbd back into shell mode when stuck.

## 5. Measured numbers and cautions

| Item | Value | Level |
|---|---|---|
| `timer caps` success rate | 12 of 14 launches succeeded. 2 panics: one in the `wait4` reaping after a plant1 hit (`rb_next ← posix_cpu_timers_exit ← release_task`); one where the process log stops at segment 3/3; both auto-rebooted after about 90 s and were clean after the reboot. |
| KASLR slide | a 64-bit quantity, range `[0x1000000000, 0x2fffffffff]` (64–192 GiB); all known measured samples fell inside the window (e.g. `0x268a400000`, `0x1d2fa00000`) | static + measured |
| X alignment | must be 4-byte aligned: `__rb_parent()` masks off the low 2 bits, and misalignment makes `rb_next` return a shifted address | static + measured (the #5 panic) |
| SELinux | permissive is a global side effect; `mkp.ko` does not compare the enforcing bit | static |
| pid_max | 32768 (`mkp.ko` treats tasks with pid ≥ 0x8000 as a violation directly in its `commit_creds` hook) | measured |
| root's capabilities | `CapEff = CapPrm = 0xc4`, `CapBnd = 0xc0`; after exec, `CapEff` is 0 (cause not investigated) | measured |

- **f2fs rollback**: a panic rolls back that round's `/data` writes which never got fsynced, including files pushed with `adb push`. Run `sync` after pushing; the exploit's own log fsyncs every line and survives a panic.
- **Log channel**: the host's `adb logcat > file` yields a 0-byte file when the device drops; panic evidence comes from the last kmsg inside `adb bugreport`.
- **Manager app noise**: the first stage of the KernelSU manager's built-in root exploit is blocked by the app's seccomp on this device — about one SIGSYS tombstone every 12 minutes, unrelated to this exploit.

## 6. How the recipe was derived and verified (`exploit/derive|verify|analysis|probes/`)

| Directory | Contents |
|---|---|
| `exploit/derive/` | offline derivation of the profile constants from the on-device kernel artifacts: `extract_sites.py` (trace call sites: `posix_timers_cache` in `do_timer_create`, `task_struct_cachep` in `dup_task_struct`), `btf_query.py` / `btf_struct.py` (struct sizes and member offsets), `check_order.py` (the `begin_new_exec` call order, the NULL branch of `posix_cpu_timer_del`), `kfunc_disasm.py` / `elf_xref.py` / `disasm_sites.py` / `u64_consts.py` (disassembly and cross-references) |
| `exploit/verify/` | `verify_s5.py`: the offline closed loop for the `caps` recipe — the 6.1.57 rbtree / timerqueue / posix-cpu-timers reaping path ported line by line onto a memory model (all 992 node positions erased in a single pass, zero out-of-bounds), reverse comparison, the `vr.ko` criteria, the KASLR threshold's equivalence with the source formula, and the constants inside the build output. `verify_caps.out` is the output from that run |
| `exploit/analysis/` | static analysis of the guards and the KernelSU side: `vb_extract.py` (unpack vendor_boot to get the .ko files), `ko_survey / ko_syms / ko_disasm / ko_decomp.py` (module disassembly and decompilation), `lkm_offset_audit*.py` (audit of the task_struct offsets used by the KernelSU LKM against the on-device BTF), `apk_audit.py` / `ko_scan.py` / `brotli_find.py` / `deflate_find.py` (data-level checks inside the manager APK and libksud.so's embedded module) |
| `exploit/probes/` | early on-device probes `probe1–3.c` (tracefs channel matrix, runtime `bytes_req/bytes_alloc`, etc.) and `root_forensics.sh` |

The input of `derive/` is the on-device kernel artifacts: `kernel.elf` (the raw Image converted to ELF at a fixed base), `vmlinux_symbolized.elf`, `kallsyms.txt`, `vmlinux.btf`.
By default it reads from `<repo>/out/kernel/`; you can also point at them with the environment variables `KERNEL_ARTIFACTS` (a directory) or `KERNEL_ELF` / `VMLINUX_ELF` / `KALLSYMS` / `BTF` (single files).
`verify_s5.py` needs a v6.1.57 source tree (`LINUX_SRC`):

```sh
KERNEL_ARTIFACTS=/path/to/kernel-artifacts python -I exploit/derive/btf_struct.py cred
KERNEL_ARTIFACTS=/path/to/kernel-artifacts python -I exploit/derive/extract_sites.py
LINUX_SRC=/path/to/linux-6.1.57 python -I exploit/verify/verify_s5.py exploit/timer.c exploit/timer
```

Re-run from this repository's directory during the write-up: `extract_sites.py` gave `STATIC_TIMER_SITE = 0xffffffc00819f5b8` and `COPY_PROCESS_LOW21 = 0xafa60`,
and `verify_s5.py` printed `RESULT: ALL CHECKS PASS` for the freshly compiled `timer`.

## 7. Other modes

For the upstream `shell` / `fake` / `leak` / `ids` modes see [exploit/README.upstream.md](../../exploit/README.upstream.md). `root5`, `probe4`, and `script`, added during local debugging,
are early recipes (earlier attempts) that **have been superseded by `caps`**; they stay in the source only as a record. To port to another kernel: use `tools/extract` (the upstream Rust extractor)
or `exploit/derive/` to obtain the constants, then add a profile under `exploit/kbuilds/`; `exploit/timer.c` matches a profile by the full `uname -r` string and, on a miss, lists the known builds and exits.
