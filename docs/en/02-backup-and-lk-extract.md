# ② Extracting the LK: partition backup and container unpacking

> English translation of [02-backup-and-lk-extract.md](../02-backup-and-lk-extract.md). The Chinese original is authoritative; the evidence files under docs/evidence/ are in Chinese.

Code: `backup/backup_partitions.sh`, `backup/compare_backup.py`, `lk/lk_container.py`.

## 1. Prerequisite: an adb shell that can read block devices

`backup_partitions.sh` reads the block devices directly with `$ADB shell` / `$ADB exec-out`, so **the adb shell itself must be root**: first run `./timer caps ksu`, then enable "ADB root"
in the KernelSU manager (`adb shell id` → `uid=0(root)`, `u:r:ksu:s0`). Both steps must be redone after a reboot. (The later `unlock/lk_write_prep.py` does not need this switch; it goes through
`/system/bin/su -c`. On a device that has done ⑤, the exploit is no longer needed because `/system/bin/su -c` already works.)

## 2. Backup

```sh
bash backup/backup_partitions.sh out/backup misc lk_a lk_b \
     boot_a boot_b init_boot_a init_boot_b vendor_boot_a vendor_boot_b vbmeta_a vbmeta_b \
     preloader_raw_a preloader_raw_b seccfg secure
```

For each partition in turn: on the phone, `blockdev --getsize64` reads the size → `adb exec-out dd` streams the partition to the PC (`2>/dev/null`, so dd's statistics do not pollute the data
stream) → verify the byte count → sha256 on the PC → compute the sha256 once more on the phone → only if the two match is one line appended to `manifest.txt`; any mismatch stops everything
immediately. The phone is only ever read.

Each line of `manifest.txt`: `partition|expected bytes|file bytes|PC sha256|phone sha256|OK/MISMATCH|seconds`. This run backed up 53 partitions in total (including small partitions of unknown
content and the raw boot area), 53/53 matching on both ends.

Measured values for the boot-chain partitions on this device (14.0.16.2):

| Partition | Size | Full-partition sha256 (first 16 hex chars) | Notes |
|---|---|---|---|
| `lk_a` | 16 MiB | `d34540df7e7a400a` | the first 3630576 bytes are byte-identical to the firmware package's `lk.img` (`6e5da329…`), all zeros after that |
| `lk_b` | 16 MiB | `9a8fd41f4b27b2db` | **a different, older build**, absent from the firmware package |
| `misc` | 512 KiB | `01f5e7fea7d267ec` | device-specific; do not assume another machine shares the hash |
| `boot_a` / `boot_b` | 96 MiB | `6154a42fb8ae49f1` / `e8bd73020a82723c` | |
| `init_boot_a` / `init_boot_b` | 8 MiB | `62e771e2e363a899` / `bfae57e6349e9cc6` | |
| `vendor_boot_a` / `vendor_boot_b` | 128 MiB | `1ebb8ee9b36ea8c2` / `94a8cd3db739f6b5` | |
| `vbmeta_a` / `vbmeta_b` | 8 MiB | `94d6d4445b42c935` (both identical) | |
| `seccfg` / `secure` | 8 MiB / 10 MiB | `22bcc0d98d7185c0` / `e5b844cc57f57094` | where the lock state and the unlock token live; **do not write, do not share** |
| `preloader_raw_a` / `preloader_raw_b` | 4190208 B | `e83dea73fef3fb3a` / `c1ff2f0dbb4d0446` | the two differ |

> **Device-specific partitions you must not publish**: nvdata, nvram, nvcfg, persist, proinfo, protect1/2, seccfg, frp, para, expdb, dram_para, efuse, flashinfo,
> sdd (factory info), backup, reserved, misc. Backing them up is for keeping a copy, not for publishing.

### Reconciling against the firmware package

```sh
python -I backup/compare_backup.py out/backup /path/to/PD2339_A_14.0.16.2.W10.V000L1_vivo_mtk_alps-release-u0.bsp
```

For each partition it reports the relationship to the image inside the package (equal / prefix-equal with an all-0x00 or all-0xFF tail / differing, with the first differing offset),
and decodes the AVB footer (each slot's build identity), misc's slot metadata, seccfg's lock bits, and the preloader layout in the raw boot LU. Conclusions on this device [measured + offline comparison]:

- **A slot = firmware package**: boot / init_boot / vendor_boot byte-identical; lk / dtbo / the vbmeta family / preloader prefix-equal.
- **B slot = a different, older build**: AVB fingerprint A = `…/compiler10231828:user/release-keys`, B = `…/compiler07302245:user/release-keys`; the B-slot lk, tee, preloader,
  vbmeta_system, vendor, vgc, and oem all differ from the package images; only `vbmeta_b` is identical. "The old slot left behind after a successful OTA" is an inference.
- **misc slot metadata** (AOSP `bootloader_control`, CRC correct): A = priority 15 / tries 1 / successful 1; **B = 14 / 0 / 0**.
- **preloader layout**: `preloader_raw_a` = disk `sda[0x1000:0x400000]`; the package's `preloader.img` = `sda[0:936084]` (a 4 KiB `UFS_BOOT` header + a 931988-byte body).
  The body is byte-identical to the BSP's `preloader_k6989v1_64.bin`.

Device-side nodes (measured on this device; they may differ on other machines; always use `/dev/block/by-name/`): `lk_a → sdc37`, `lk_b → sdc71`, `misc → sdc1`.

## 3. LK container unpacking

```sh
python -I lk/lk_container.py out/backup/lk_b.img out/lk_b_split     # outputs each sub-image's payload: <name>.bin
```

The LK partition (16 MiB) is a sequence of MediaTek mkimg entries; each entry = a 512-byte header (magic `58881688`, name at +8) + data; right after the data follow the two entries
`cert1` and `cert2`. Both slots on this device have the same layout:

| Sub-image | Header offset | payload | cert1 | cert2 | Role |
|---|---|---|---|---|---|
| `lk` | 0x0 | 1065744 B | 1735 B | 997 B | the LK body, AArch64, link address `0xffff000050700000` |
| `bl2_ext` | 0x1053d0 | 747640 B | 1735 B | 997 B | second-stage bootloader, also verifies lk |
| `aee` | 0x1bcd10 | 1088448 B | 1735 B | 997 B | MediaTek AEE module (not involved in this route) |
| `lk_main_dtb` | 0x2c7990 | 446743 B | 1735 B | 997 B | device tree |
| `lk_dtbo` | 0x335b70 | 260543 B | 1735 B | 997 B | device tree overlay |

The first 3630576 bytes are used; the rest is all zeros. The patch touches only the `lk` sub-image (see [03-lk-patch.md](03-lk-patch.md)).

Each unpacked file has a purpose:

- `lk.bin` → Ghidra import (`lk/ghidra/lk_import.py`) to locate the patch point; input of `lk/lk_handler_emu.py` (the lk sub-image's offset inside the container).
- `bl2_ext.bin` → input of `lk/b2_verify_emu.py`.
- The signature-verification emulation `lk/pl_verify_emu.py` takes the **preloader body** as its first input: `preloader_raw_a.img[0:0xE4000]` (933888 bytes, of which 931988 are the body).

```sh
python -I -c "open('out/preloader_a.bin','wb').write(open('out/backup/preloader_raw_a.img','rb').read()[:0xE4000])"
```

## 4. How to set up the Ghidra project (for locating the patch point)

```sh
python lk/ghidra/lk_import.py out/lk_b_split/lk.bin          out/ghidra_proj LKSlot lk_a 0xffff000050700000
python lk/ghidra/lk_import.py out/preloader_a.bin            out/ghidra_proj LKSlot pl_a 0x02000f00
python lk/ghidra/lk_decomp.py  lk_a out/decomp.c 0x62690 --callers      # decompile the function at the given offset
python lk/ghidra/lk_funcs.py   lk_a 0x62600 0x62c00                     # list the functions in this range
python lk/ghidra/lk_refs.py    lk_a 0x62690 --span 0x600                # who references this address range
python lk/ghidra/lk_slotmeta.py out/ghidra_proj LKSlot lk_a out/slotmeta.c     # slot handling: strings → functions → pseudocode
```

This needs Ghidra 12.1.4 + pyghidra; the project directory defaults to `<repo>/out/ghidra_proj` (environment variable `LK_GHIDRA_PROJECT` overrides it). `lk_find_base.py` derives the
payload's real load address (ADRP+ADD only lines up with strings at the correct base). Link-address bases: lk = `0xffff000050700000`; preloader file offset 0 ↔ `0x2000f00`.

The decompilation produced by the analysis of this device is vendor code and is **not in the repository**; the conclusions are written in [03-lk-patch.md](03-lk-patch.md) and in the
evidence documents, and you can reproduce them yourself with the scripts above.
