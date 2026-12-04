# V2339FA (iQOO Neo9S Pro) bootloader unlock and root: tools and procedure

![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg) ![Python](https://img.shields.io/badge/Python-3.11%2B-blue.svg) ![Platform](https://img.shields.io/badge/Platform-Windows-lightgrey.svg)

[中文](README.md) | English

On a vivo iQOO Neo9S Pro (V2339FA / PD2339, MT6989W, firmware 14.0.16.2) that has **no official unlock path**: use **temporary root** once to
dump the LK, patch it so that the preloader's signature check still passes, write it to the **inactive slot**, complete the unlock with the
patched LK's own fastboot, and then replace the active slot's LK as well; afterwards install the official KernelSU LKM into `init_boot` to get
root that survives reboots. All of it was verified on one device on 2026-12-03; this repository holds the code, the steps and the first-hand
records. It is meant for people who want to reproduce this on the same model, or who study MediaTek LK signature checks and A/B slot switching;
read [docs/05-safety-rules.md](docs/05-safety-rules.md) (zh) before you touch anything.

> [!WARNING]
> - **The unlock wipes /data** (the LK itself does it; the first boot comes up factory-reset). It is the LK writing seccfg and RPMB:
>   **there is no way back to the factory locked state.**
> - **The patched LK must stay on the device.** The stock LK's boot behaviour in the unlocked state is only [emulated] (verification fails,
>   reboot loop), so **do not flash the stock LK back and do not relock**; an OTA / full flash writes the stock LK into a slot, think it through
>   before upgrading. The unlock wipes /data, which also resets the system-update settings: turn automatic download off again afterwards.
> - **There is no verified Android-independent unbrick path on this device** (deep-flash DA2 never came alive, `oem reboot-edl` is untested).
>   The unlock tooling therefore only touches the active slot after the unlock has succeeded; the permanent-root step writes the active slot's
>   `init_boot_a` and has no measured recovery either. That is not the same as zero risk.
> - The sample is **one device, one firmware build**. Offsets and constants are tied to these LK / kernel builds; another firmware requires
>   re-deriving them.
> - For your own device only; unlocking voids the warranty and trips integrity checks in banking / payment apps.

## Contents

1. [Results [measured]](#1-results-measured)
2. [The five steps](#2-the-five-steps)
3. [Repository layout](#3-repository-layout)
4. [Quick start](#4-quick-start)
5. [Known limitations and unverified items](#5-known-limitations-and-unverified-items)
6. [Verification status](#6-verification-status)
7. [Evidence](#7-evidence)
8. [Not included](#8-not-included)
9. [Disclaimer](#9-disclaimer)
10. [Licence](#10-licence)

## 1. Results [measured]

2026-12-03 22:40–22:49:

| Item | Result |
|---|---|
| `ro.boot.flash.locked` | `1` → **`0`** |
| `ro.boot.verifiedbootstate` | `green` → **`orange`** |
| `vbmeta.device_state` | `locked` → **`unlocked`** |
| Active slot | `_a` throughout |
| SELinux | Enforcing (untouched) |
| fastboot phase | about 74 s (including the `reboot-bootloader` second visit); first boot after the wipe about 7 minutes |
| After a reboot | state unchanged |

2026-12-03 23:53, permanent root:

| Item | Result |
|---|---|
| KernelSU | official v3.3.1 (32680), LKM mode, in `init_boot_a`; the `ksuinit` and `kernelsu.ko` in the ramdisk match the sha256 of the official release assets |
| `adb shell su -c id` | **`uid=0(root)`**, `context=u:r:ksu:s0` |
| SELinux | Enforcing (untouched) |
| After a reboot | two reboots, about 33 s each, root retained; `flash.locked=0`, `orange`, active slot `_a` unchanged |

**What cannot be undone**: both slots' LK are patched, misc was rewritten by `set_active`, secure / seccfg / RPMB were rewritten by the LK
itself, /data is wiped. (The permanent root can be rolled back by writing the stock `init_boot_a` back — that path was never executed.)

## 2. The five steps

```
Android (locked, slot A)                                 PC
────────────────────────────                            ────────────────────────────────────────────────
timer caps ksu      temporary root (uid 0 in-process + KernelSU)
                    ↓ adb (root)
dd read partitions ────────────────────────────────────▶  backup/        backup + sha256 on both ends
                                                           lk/           patch lk_b / lk_a, build the misc slot-switch image
lk_write_prep.py    push → check → write ──────────────  (root dd: lk_b then misc, whole-partition read-back check)
adb reboot bootloader
    fastboot of the patched LK in slot B   ◀───────────  unlock/       UsbDk direct + bare command framing
        veify unlock → flash:lk_a → set_active:a → reboot-bootloader re-check → reboot
Android (unlocked, slot A, data wiped)
    ⑤ optional: official ksud boot-patch builds an init_boot image ──▶  ksu/   item-by-item check on the PC
            initboot_stage.sh (started by timer caps ksu) four gates → dd write init_boot_a → read back
    ▼
Android (unlocked + permanent root: KernelSU LKM)
```

**① Temporary root (CVE-2026-98260)** — [docs/en/01-root.md](docs/en/01-root.md)
A POSIX CPU timer UAF. The tracefs page-allocation events leak the addresses of cred / task / k_itimer and the linear-map base; the dangling
timerqueue node left behind gives a directed write inside `rb_erase`. The device has two guards (`vr.ko`, `mkp.ko`); rewriting uid directly
gets you killed or panics. The `caps` recipe writes only the capability sets and then goes through the kernel's own
`capset → setresgid → setresuid`, which yields a uid 0 that both guards accept, and flips global SELinux to permissive. On top of that,
`timer caps ksu` starts KernelSU through the official ksud `late-load`. **It is gone after a reboot** and writes no partition.

**② Dumping the LK** — [docs/en/02-backup-and-lk-extract.md](docs/en/02-backup-and-lk-extract.md)
Inside a root adb shell, `dd` the partitions to the PC and compute sha256 on both ends. This device had 53 partitions backed up. The LK
partition is a container: `lk`, `bl2_ext`, `aee`, `lk_main_dtb`, `lk_dtbo`, each with a 512-byte header plus cert1 / cert2. Checked against
the firmware package: `lk_a` is byte-identical to `lk.img`; `lk_b` is a different, older build.

**③ Patching the LK** — [docs/en/03-lk-patch.md](docs/en/03-lk-patch.md)
- **Unlock logic**: the fastboot unlock command on this LK is `veify unlock` (not AOSP's `flashing unlock`), landing in `seed_auth()`; there is
  also an `unlock2` check at boot. Turn the entry of `seed_auth` into `mov w0, #0; ret` (lk sub-image `+0x62690`, 8 bytes) and every token passes.
- **Signature check**: the S-chip preloader verifies the LK completely (chain → ARB → header → image); without the private key it cannot be
  re-signed. The way through is the **cert2 hash-override**: insert a DER `[0]` block carrying the new header and image hashes in front of the
  untouched, signed cert2; the verifier picks the block by OID, while the signature check still covers the original cert2. The real verification
  code of the preloader and bl2_ext accepts such images in Unicorn [emulated], and the real preloader accepted one [measured].
- **Slot switch**: only `bootloader_control` in misc changes (target slot priority 15 / tries 7 / successful 0, other slot priority 14), the CRC is
  recomputed, and the whole image differs in 6 bytes.

**④ Writing and unlocking** — [docs/en/04-write-and-unlock.md](docs/en/04-write-and-unlock.md)
Under root, `dd` the patched `lk_b` and misc (lk first, then misc, with a whole-partition read-back sha256 after each); `adb reboot bootloader`
and the preloader loads the patched LK from slot B. The host goes through **UsbDk direct** (no driver install) with **bare command framing**:
`veify unlock` → `flash:lk_a` → `set_active:a`, then `reboot-bootloader` to confirm `current-slot=a` and `unlocked=yes`, and finally let it boot
Android.

**⑤ Permanent root (optional)** — [docs/en/06-permanent-root.md](docs/en/06-permanent-root.md)
The official `ksud boot-patch` turns the init_boot ramdisk into `init` = ksuinit, `init.real` = stock init, `kernelsu.ko`, `ksu_config`; at
boot, ksuinit loads the LKM into the kernel during first-stage init. The image is built on the phone as the shell user, checked item by item on
the PC, and then written into the active slot's `init_boot_a` with `dd` through the temporary root of ① (four gates + whole-partition read-back).
The vbmeta block is carried over unchanged, so its digest no longer matches; the device tolerates that in the unlocked state.

## 3. Repository layout

| Directory | Contents | Step |
|---|---|---|
| `exploit/` | CVE-2026-98260 port (forked from [YuKongA/CVE-2026-98260](https://github.com/YuKongA/CVE-2026-98260), MIT), the device profile `kbuilds/6.1.57-android14-11-v2339fa.h`, `ksu_stage/` (temporary KernelSU activation), `build.sh`; `derive/` (profile constants from kernel artifacts), `verify/` (offline model of the recipe), `analysis/` (guard modules), `probes/` | ① |
| `backup/` | `backup_partitions.sh` (read-only backup + sha256 on both ends), `compare_backup.py` (compare with the firmware package) | ② |
| `lk/` | `lk_container.py` (unpack), `lk_patch_build.py` (patch + cert2 override), `misc_slot_build.py` (slot-switch image), `pl_verify_emu.py` / `b2_verify_emu.py` / `lk_handler_emu.py` (Unicorn runs of the real verification code), certificate and cross-reference tools, `ghidra/` (locating the patch point) | ②③ |
| `unlock/` | `pc_usbdk.py` (UsbDk direct), `lk_write_prep.py` (root-side write), `lk_unlock_session.py` (fastboot-side unlock), `make_plan.py` + `plan.json` (sizes and hashes) | ④ |
| `ksu/` | `initboot_stage.sh` (the write stage), `ksu_bootimg_inspect.py` / `ksu_ramdisk_list.py` / `ksu_ramdisk_extract.py` (PC-side checks of an init_boot image) | ⑤ |
| `tools/` | the upstream kernel-image extractor `extract/` (Rust, Apache-2.0) and porting diagnostics | porting to other kernels |
| `docs/` | stage guides (01–04, 06; English in `docs/en/`), the anti-brick guide (05), provenance, first-hand records and references | — |

How to use it: the directory and the step column line up; go through the five steps of §2 in order. The full commands per step are in §4,
and each directory is described in its stage guide; the English translations of the guides live next to them under `docs/en/`.

`out/` (not present in the repository) holds everything exported from or generated for the device: backups, patched images, the plan file,
run logs.

## 4. Quick start

### Prerequisites

- A Windows host (the fastboot channel needs `UsbDkHelper.dll`; install the UsbDk runtime, 1.0.22 here).
- `adb` (platform-tools).
- Python 3 (3.14 measured).
- `pip install unicorn capstone pyelftools lz4` (`lk/` emulation and cross-reference tools; `exploit/derive/` uses pyelftools; the `ksu/` ramdisk tools use lz4).
- Android NDK (to build the exploit, r29 measured).
- KernelSU manager installed on the phone (`timer caps ksu` uses its bundled ksud).
- Optional: Ghidra 12.1.4 + pyghidra (`lk/ghidra/`).

### Commands

```sh
# ① privilege escalation → temporary root
exploit/build.sh "$ANDROID_NDK_HOME"                       # byte-identical to the measured binaries
adb push exploit/timer exploit/ksu_stage/ffskick exploit/ksu_stage/ksu_stage.sh /sdcard/
adb push exploit/ksu_stage/ksu_bin /sdcard/                # pushing straight into /data/local/tmp fails with fchown EPERM under Enforcing; go through /sdcard
adb shell "cp /sdcard/timer /sdcard/ffskick /sdcard/ksu_stage.sh /data/local/tmp/ && cp -r /sdcard/ksu_bin /data/local/tmp/ \
           && chmod 755 /data/local/tmp/timer /data/local/tmp/ffskick /data/local/tmp/ksu_stage.sh /data/local/tmp/ksu_bin/setprop && sync"
adb shell "cd /data/local/tmp && ./timer caps ksu"          # about 5 s; KernelSU Live
adb shell "/system/bin/su -c id"                            # uid=0(root)

# ② backup (read-only)
bash backup/backup_partitions.sh out/backup misc lk_a lk_b boot_a boot_b init_boot_a init_boot_b \
     vendor_boot_a vendor_boot_b vbmeta_a vbmeta_b preloader_raw_a preloader_raw_b seccfg secure
python -I lk/lk_container.py out/backup/lk_b.img out/lk_b_split

# ③ build the patched images (purely offline)
python -I lk/lk_patch_build.py out/backup/lk_b.img lk seed_auth_zero out/lk_b_unlock.img
python -I lk/lk_patch_build.py out/backup/lk_a.img lk seed_auth_zero out/lk_a_unlock.img
python -I lk/misc_slot_build.py out/backup/misc.img out/misc_switch_b.img --target b --no-fastboot
python -I unlock/make_plan.py out/backup out out/plan.json --active a --target b

# ④ write and unlock
python -I unlock/lk_write_prep.py --plan out/plan.json push      # needs the permissive window from step ①
python -I unlock/lk_write_prep.py --plan out/plan.json check
python -I unlock/lk_write_prep.py --plan out/plan.json write     # dry-run
python -I unlock/lk_write_prep.py --plan out/plan.json write --execute --approval "I have approved this write in writing"
python -I unlock/lk_unlock_session.py --plan out/plan.json unlock  # dry-run: reboots into fastboot and back
python -I unlock/lk_unlock_session.py --plan out/plan.json unlock --execute --approval "I have approved this write in writing"

# ⑤ permanent root (optional; writes the active slot's init_boot_a — read docs/05 and docs/06 first)
unzip -j -o KernelSU_v3.3.1_32680-release.apk 'lib/arm64-v8a/libksud.so' -d out/ksu     # sha256 of the APK and ksud: docs/06 §2
#   on the phone (as shell): ./ksud boot-patch -b init_boot_stock.img --partition init_boot -o ksu_out --out-name init_boot_ksu.img --allow-shell
adb pull /data/local/tmp/ksu_out/init_boot_ksu.img out/init_boot_ksu.img
python -I ksu/ksu_bootimg_inspect.py out/backup/init_boot_a.img out/init_boot_ksu.img    # item-by-item check on the PC
python -I ksu/ksu_ramdisk_list.py   out/backup/init_boot_a.img out/init_boot_ksu.img
#   change STOCK / NEW in ksu/initboot_stage.sh to your own two image hashes, push as in docs/06 §3, then:
adb shell "cd /data/local/tmp && ./timer caps ksu"                                      # this time ksu_stage.sh is initboot_stage.sh
```

The details, criteria and failure branches of each step are in its guide; read [docs/05-safety-rules.md](docs/05-safety-rules.md) (zh) before
you start. `unlock/plan.json` holds the values of the device that was measured, as a reference; **another device must generate its own**
(the misc hash is device-specific). The same holds for the two sha256 values in `ksu/initboot_stage.sh`.

## 5. Known limitations and unverified items

### Must be redone for another device / firmware

- **Offsets are tied to the build**: the patch point `lk+0x62690` and its original bytes were only checked on the two LK builds of 14.0.16.2;
  the exploit constants only on kernel `6.1.57-android14-11-maybe-dirty`. Another firmware means relocating `seed_auth` with `lk/ghidra/`
  and redoing the `exploit/kbuilds/` profile (`tools/extract` can help).
- **The host channel was only done on Windows.** This LK's fastboot does not accept the standard AOSP frame (`"host"` + length), only bare
  commands; the UsbDk redirect must be started at least 20 s after the device appears.

### Boundaries of what was measured here

- **`timer caps` success rate**: 14 launches and 12 successes; 2 panics (one in the `wait4` reaping after a plant1 hit; one whose log stops
  in stage 3/3), both with an automatic reboot about 90 s later and a clean state afterwards. The launch **must carry a mode argument**.
- **SELinux**: `timer caps` turning enforcing off is a **global** side effect, restored by a reboot. KernelSU's module init pulls enforcing back to 1.

### Not verified

- **Unverified**: the real behaviour of `oem reboot-edl`; how the stock LK actually boots in the unlocked state (only [emulated]); other
  firmware / other devices; whether Android boots from slot B.
- **The permanent root was only verified in one combination**: the official KernelSU v3.3.1 `boot-patch` LKM output plus this firmware, on an
  **unlocked** device. The rollback paths (writing the stock `init_boot_a` back, `flash:init_boot_a`) were never executed; `init_boot_b` was not
  touched; changing `init_boot` in the locked state was not measured.

## 6. Verification status

The following can be reproduced independently inside this repository; each item is spelled out in the guides:

| Reproducible item | Criterion | Source |
|---|---|---|
| The two artifacts of `exploit/build.sh` | with NDK r29 (clang 21) **byte-identical** to the measured binaries (sha256) | [docs/en/01 §3](docs/en/01-root.md); the hashes are also in the script header |
| The patched and slot-switch images from `lk/` | images rebuilt from the backup have the same sha256 as the ones actually written; `unlock/make_plan.py` re-checks every time and writes no plan file if anything differs | [docs/en/03 §4, §7](docs/en/03-lk-patch.md) |
| Unicorn emulation | the real verification code of the preloader and bl2_ext accepts the patched image [emulated]; the control runs with a broken signature or a wrong hash are rejected | [docs/en/03 §3, §6](docs/en/03-lk-patch.md) |
| The `ksu/` image-check tools | `ksu_bootimg_inspect.py` / `ksu_ramdisk_list.py` on the stock and patched init_boot images — criteria and results in [docs/en/06 §4](docs/en/06-permanent-root.md) | [docs/en/06 §4](docs/en/06-permanent-root.md) |

Unit tests and CI: `python -I tests/run_tests.py`, `python -I tests/check_docs.py`, workflow in `.github/workflows/ci.yml`.

## 7. Evidence

- [docs/evidence/](docs/evidence/) (zh): the independent re-verification report, patch manifests (hashes and offsets only) and, for the
  permanent root, the [manager screenshot](docs/evidence/screenshots/manager_after_boot.png).
  Evidence levels: [measured] discriminative experiment plus preserved logs; [static] cross-checked against on-device binaries; [emulated] holds
  inside the Unicorn model; [inferred] has a supporting chain of reasoning.
- Reproducibility: the two artifacts of `exploit/build.sh` have the same sha256 as the measured binaries (see the script header);
  `lk/lk_patch_build.py` and `lk/misc_slot_build.py` rebuild images that match the ones actually written (`unlock/make_plan.py` re-checks each run).
- Where each file comes from and what changed relative to the measured originals: [docs/provenance.md](docs/provenance.md) (zh).

## 8. Not included

Any image of the device or the firmware (stock partitions, patched images), build artifacts, decompiled vendor code, Ghidra projects,
device-specific partitions (nvdata, persist, seccfg, …), the KernelSU APK or binaries. Patched images must be generated by you from **your own
device's backup**, KernelSU from its official release.

## 9. Disclaimer

- [DISCLAIMER.md](DISCLAIMER.md): the risks to read before doing anything, and the disclaimer.
- [docs/05-safety-rules.md](docs/05-safety-rules.md) (zh): the anti-brick guide (partition bans, hard rules, pre-write checklist, post-write checks).

## 10. Licence

MIT (see [LICENSE](LICENSE)), following the licence of the upstream YuKongA/CVE-2026-98260 and keeping its copyright notices; `tools/extract/`
is Apache-2.0. See [NOTICE](NOTICE) for provenance and third-party statements.
