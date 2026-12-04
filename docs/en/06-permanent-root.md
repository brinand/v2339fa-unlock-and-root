# ⑤ Permanent root: putting the official KernelSU LKM into init_boot

> English translation of [06-permanent-root.md](../06-permanent-root.md). The Chinese original is authoritative; the evidence files under docs/evidence/ are in Chinese.

The code is in `ksu/`. After the unlock (①–④), install the **official** KernelSU v3.3.1 in LKM mode into the active slot's `init_boot_a`:
at boot, ksuinit loads `kernelsu.ko` into the kernel during first-stage init and then hands back to the stock init. Root thereby survives reboots, and `adb shell su -c` works
directly, without running the exploit again. Written 2026-12-03 23:53 and verified across two reboots [measured].

The key outputs of the write and the checks are quoted in §§4-5; the raw logs are not published with the repository. For the result see the
[manager screenshot (zh)](../evidence/screenshots/manager_after_boot.png).

> [!WARNING]
> - This step writes the **active slot's** `init_boot_a` (P0b in [05](05-safety-rules.md)) and has no measured recovery. As with the unlock, the device owner waived in writing
>   05's "a measured recovery channel" and "a measured recovery path" rules were not met here. The roll-back method (§7) was designed but **never executed**.
> - It was done only on an **already unlocked** machine. What modifying `init_boot` does on a locked device was never measured.
> - KernelSU is a GPL-3.0 third-party project; this repository includes none of its binaries. You obtain it yourself from the official release and verify the hashes (§2).

## 1. How it works

The official `ksud boot-patch` turns the image's ramdisk into the following and leaves everything else untouched [measured]:

| ramdisk entry | Contents | Bytes | sha256 |
|---|---|---|---|
| `init` | the official `ksuinit-aarch64`, replacing the stock init | 603008 | `365c66e5435a9ecdb3dbb23ceda2d9253568defeee3682af95220087094eff5d` |
| `init.real` | the stock init (the original `init`, byte-for-byte unchanged) | 3201208 | `5e0e2612b32e87ee30b16ce7e553397b9d245b9bcda64e08986d59143f8440fe` |
| `kernelsu.ko` | the official `lkm-aarch64-android14-6.1_kernelsu.ko` | 413296 | `27d45be86a68e03aa9d8e103fe229c66245f5c3ddccd236e52272131ad156f0e` |
| `ksu_config` | `allow_shell=1 bundled=1` | 23 | `c83877005b5717603bf111e258c8175940dabca95e226c73417556db77c2de74` |

The remaining 16 entries of the stock ramdisk (12 directories, 4 files, `TRAILER!!!`) keep their sha256.

- **Boot order**: ksuinit loads `/kernelsu.ko` during first-stage init, then execs `/init.real`; vendor modules such as `vr.ko` and `mkp.ko` load as usual afterwards.
  The evidence is that `/proc/modules` ends with `bootprof kernelsu` — this list is newest-first, so the tail is what loaded earliest [measured]. `vr.ko` was not touched,
  and no rmvr was done.
- **`allow_shell=1`**: adb shell (uid 2000) is directly on the su allowlist; `adb shell su -c` yields uid 0 with `u:r:ksu:s0`, without enabling ADB root in the manager.
  This also means that any way of executing commands on this phone as shell equals root: connect USB debugging only from trusted hosts, and turn it off when not in use.
- **`bundled=1`**: the LKM is taken from the image's own `/kernelsu.ko`.
- **Behavior when loading fails**: ksuinit logs one line (`Cannot load kernelsu.ko: `) and then execs `/init.real` — no root, but the device boots.
  This is string evidence in the official code; it was never triggered on this device [static].

Compared with ①'s temporary activation:

| | ① `timer caps ksu` (temporary) | ⑤ permanent |
|---|---|---|
| LKM load timing | after boot, by ksud `late-load` | first-stage init |
| partition writes | no | yes (`init_boot_a`) |
| after a reboot | gone | kept |
| SELinux | the exploit sets it globally permissive, then KernelSU's module init pulls it back to Enforcing | no exploit involved; Enforcing throughout |
| adb shell gets root | `/system/bin/su -c` | `/system/bin/su -c` |

## 2. Provenance closed loop

| Item | sha256 | Cross-check [measured] |
|---|---|---|
| `KernelSU_v3.3.1_32680-release.apk` (official release, 2026-10-12) | `b4a059ace71de2fa65cc7f12b1c58d55fc23ab25e057ee4230ce779742abe450` | the local file = the digest given by the GitHub release API |
| `lib/arm64-v8a/libksud.so` inside the APK (that is, ksud, 4990848 bytes) | `4f7d5fd65631915ea579ff406bd9cbe58217f2c91dac6527f5b2f28ad4508171` | extracted from the APK and computed |
| release asset `ksuinit-aarch64` | `365c66e5…eff5d` | = the patched ramdisk's `init` |
| release asset `lkm-aarch64-android14-6.1_kernelsu.ko` | `27d45be8…56f0e` | = the patched ramdisk's `kernelsu.ko` |

## 3. Steps

```
PC                                                       phone (unlocked; generation runs as shell, no root needed)
download the official APK → verify sha256 → extract libksud.so ───────────▶ /data/local/tmp/ksud
out/backup/init_boot_a.img from ② ─────────────────────────▶ /data/local/tmp/init_boot_stock.img
                                                         ksud boot-patch --partition init_boot --allow-shell
◀─────────────────────────────────────────────────────── init_boot_ksu.img
ksu_bootimg_inspect.py + ksu_ramdisk_list.py, item-by-item check (§4)
image + initboot_stage.sh + timer ──────────────────────▶ /data/local/tmp/{init_boot_ksu.img, ksu_stage.sh, timer}
adb shell "./timer caps ksu" ────────────────────────────▶ uid 0 + permissive → exec ksu_stage.sh
                                                           four gates → dd writes init_boot_a → whole-partition read-back → SELinux back to Enforcing
adb install the manager APK (after waking and unlocking the screen)
adb reboot ──────────────────────────────────────────────▶ the KernelSU LKM loads earliest; root survives
```

Below are the commands reconstructed from the records (the commands typed on the phone at the time were not archived; what was archived are the outputs and the hashes):

```sh
# PC: verify provenance, extract ksud
sha256sum KernelSU_v3.3.1_32680-release.apk                       # b4a059ac…
unzip -j -o KernelSU_v3.3.1_32680-release.apk 'lib/arm64-v8a/libksud.so' -d out/ksu   # 4f7d5fd6…

# Phone: generate the patched image as shell (no --flash, no partition is written)
adb shell "cd /data/local/tmp && chmod 755 ksud && ./ksud boot-patch -b init_boot_stock.img \
           --partition init_boot -o ksu_out --out-name init_boot_ksu.img --allow-shell"
#   KMI: android14-6.1 / Adding KernelSU LKM / Adding allow shell config / Adding bundled LKM config / Repacking boot image
adb pull /data/local/tmp/ksu_out/init_boot_ksu.img out/init_boot_ksu.img

# PC: verify (the criteria of §4)
python -I ksu/ksu_bootimg_inspect.py out/backup/init_boot_a.img out/init_boot_ksu.img
python -I ksu/ksu_ramdisk_list.py   out/backup/init_boot_a.img out/init_boot_ksu.img
python -I -B ksu/ksu_ramdisk_extract.py out/init_boot_ksu.img out/ksu_ramdisk init init.real kernelsu.ko ksu_config
sha256sum out/ksu_ramdisk/*

# Phone: push and write. timer must be pushed again after the unlock wiped the data; on the device the stage script must be named ksu_stage.sh (a path hard-coded in timer.c).
#      Pushing straight to /data/local/tmp under Enforcing fails with fchown EPERM; route via /sdcard (see 01 §4).
adb push exploit/timer ksu/initboot_stage.sh out/init_boot_ksu.img out/backup/init_boot_a.img /sdcard/
adb shell "cd /data/local/tmp && cp /sdcard/timer /sdcard/init_boot_ksu.img . && cp /sdcard/initboot_stage.sh ksu_stage.sh \
           && cp /sdcard/init_boot_a.img init_boot_stock.img && chmod 755 timer ksu_stage.sh && sync"
adb shell "cd /data/local/tmp && ./timer caps ksu"                 # one shot, succeeded; then check initboot_write.log and initboot_write_done
adb shell "cat /data/local/tmp/initboot_write_done"                # ok

# Manager and reboot
adb shell "input keyevent KEYCODE_WAKEUP; input keyevent 82"       # vivo refuses adb installs while the screen is off / locked
adb install KernelSU_v3.3.1_32680-release.apk
adb reboot
```

The two hashes `STOCK` / `NEW` inside `initboot_stage.sh`, the partition name, and the 8 MiB are the author's device's values and must be changed on another machine:
`STOCK` is the sha256 of your own `init_boot_a`, and `NEW` is the sha256 of the image you just generated.

## 4. Pre-write verification (PC side)

Criteria and results for both images:

| Check | Stock `init_boot_a` | Patched image | Result |
|---|---|---|---|
| size | 8388608 | 8388608 | unchanged |
| header (v4, `kernel_size=0`, `os_version=0x1c000189`, empty cmdline) | — | only `ramdisk_size` changes: 2448544 → 2945809 | as expected |
| ramdisk | lz4_legacy, single block, 2448536 bytes | lz4_legacy, single block, 2945801 bytes | same format |
| ramdisk entries | 18 entries | 21 entries: `init` replaced by ksuinit, plus new `init.real`, `kernelsu.ko`, `ksu_config` | the table in §1; all sha256 match the official assets |
| AVBf footer | `original_image_size=2453504`, vbmeta at the same offset | `original_image_size=2953216`, vbmeta shifted along, size 1664 | the footer is still at the image end |
| vbmeta block (1664 bytes) | — | **byte-for-byte identical** to stock | ksud did not re-sign and did not recompute |
| hash descriptor (`init_boot`, sha256, `image_size=2453504`) | recomputed MATCH | recomputed MISMATCH | the vbmeta still describes the stock content |

In other words, the patched image necessarily fails AVB verification (the digests do not match), yet the device boots it anyway: in the unlocked state, an `init_boot` AVB failure
is tolerated [measured, two reboots]. The original assumption was that "the signature cannot be valid"; the more accurate measured statement is the above: the whole vbmeta block was
carried over verbatim.

The image as a whole: stock `62e771e2e363a899f6c8e9a7f37d83d9932d04427a421fa1041cf40399794848`,
patched `cfeb8cf6fc01825f4cbc6387b0a0289279e88b9c388dc17d9c3063ab737b3e53`.

## 5. The write: `initboot_stage.sh`

After leaving adbd's cgroup, the uid 0 child of `timer caps ksu` execs `/data/local/tmp/ksu_stage.sh` (a path hard-coded in `exploit/timer.c`), so on the device the script must
carry that name. What the script does:

1. **Four gates**; failing any one aborts and writes nothing: `id -u` is 0; the partition's live capacity is 8 MiB; the image is 8 MiB and its sha256 equals `NEW`;
   **the live partition's sha256 before writing equals `STOCK`** (if it is not the stock content, it does not write).
2. It first saves another copy of the live partition, then `dd … bs=1048576 conv=fsync`, `sync`, reads the whole partition back and computes the sha256.
3. Read-back equals `NEW` → writes the `ok` marker; if not → writes `init_boot_stock.img` back, reads back again, and marks `restored` or `RESTORE_FAILED`.
4. It pulls SELinux back to Enforcing (the exploit had set the global enforcing to 0). Every log line is `sync`ed — a panic rolls back f2fs writes that never reached the disk.

The measured log (the timestamps come from the device clock, which had just been wiped and not yet re-synced;
on the PC it was 23:53):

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

The output of the exploit shot fired just before the write: all three plants hit once each,
`child exit status=0`.

## 6. After the reboot [measured]

| Item | Result |
|---|---|
| boot | two normal reboots, about 33 s each |
| `ro.boot.slot_suffix` / `ro.boot.flash.locked` / `verifiedbootstate` | `_a` / `0` / `orange`, same as after the unlock; the system fingerprint unchanged |
| SELinux | Enforcing (no exploit involved this time; never permissive) |
| `/proc/modules` | tail `bootprof kernelsu`: kernelsu is the earliest-loaded module; vr `[permanent] Live`, mkp `Live`, as before |
| `adb shell su -c id` | `uid=0(root) context=u:r:ksu:s0` |
| `ksud debug version` | Kernel Version 32680 |
| the manager v3.3.1 home page | working / 32680-5 / LKM; SELinux status "enforcing" ([screenshot (zh)](../evidence/screenshots/manager_after_boot.png)) |
| dmesg | KernelSU `hook_manager` normal from 6.44 s on; no WARNING / BUG / Oops |
| `init_boot_b` | untouched, still stock (if slot B ever boots, it is a system without root) |

## 7. Roll-back (never measured)

1. **With root**: dd the stock `init_boot_a.img` from ② back and reboot — no root, and the BL is still unlocked.
2. **Without root**: use ④'s host channel and send `flash:init_boot_a` after `veify unlock`. `flash:lk_a` on this LK was measured; `flash:init_boot_a` was never sent [inferred].
3. **Do not count on slot B**: slot A has `successful=1` and will not fall back automatically; slot B is also the older build.

## 8. Pitfalls

1. **`ksud boot-patch --no-install` means "do not install KernelSU into the image, only change the config"**; the product is just the stock image plus 13 bytes of `ksu_config`.
   The first generated image, `ef51c578…`, was therefore discarded and never written.
2. **vivo refuses adb installs while the screen is off / locked**: `INSTALL_FAILED_ABORTED: User rejected permissions`. Wake it with `input keyevent KEYCODE_WAKEUP` and
   `input keyevent 82` first, and the install succeeds.
3. **`/proc/modules` is newest-first**. Only a list tail of `… bootprof kernelsu` shows that kernelsu loaded earliest.
4. **The v3.x LKM ramdisk layout**: `/init` (ksuinit), `/init.real`, `/kernelsu.ko` (in the root directory, not `lib/modules`), `/ksu_config`; the ramdisk is one lz4_legacy
   block, the image stays 8 MiB, and the AVBf footer sits at the end.
5. In Git Bash, write `/data/...` paths with `MSYS_NO_PATHCONV=1`.
6. The device clock is wrong right after a data wipe; do not use on-device log timestamps as a timeline.

## 9. Tools

| File | Runs on | What it does |
|---|---|---|
| [`initboot_stage.sh`](../../ksu/initboot_stage.sh) | phone | the write stage of §5; the measured original, included as is |
| [`ksu_bootimg_inspect.py`](../../ksu/ksu_bootimg_inspect.py) | PC | reads an init_boot image: the header, the ramdisk's compression format and block size, the AVBf footer, the vbmeta header and descriptor, and recomputes the hash descriptor's digest against the image itself (a verbatim-carried vbmeta shows MISMATCH) |
| [`ksu_ramdisk_list.py`](../../ksu/ksu_ramdisk_list.py) | PC | unpacks the ramdisk (lz4_legacy / gzip) and lists each cpio entry's size and sha256 |
| [`ksu_ramdisk_extract.py`](../../ksu/ksu_ramdisk_extract.py) | PC | exports selected cpio entries to a directory, for comparing sha256 against the official assets one by one |

The last two need `pip install lz4`. `ksu_ramdisk_extract.py` imports `ksu_ramdisk_list` from the same directory; add `-B` so that no `__pycache__` is left in the repository.
