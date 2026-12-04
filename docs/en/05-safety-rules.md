# Anti-brick guide (read this before touching anything)

> English translation of [05-safety-rules.md](../05-safety-rules.md). The Chinese original is authoritative; the evidence files under docs/evidence/ are in Chinese.

Written for the person who is about to write a partition on this device. Three bottom lines: **do not touch what you do not have to,
change one thing at a time, and have a hash criterion for every step**.

## 0. The one-minute version

1. **This device has no verified way back that does not go through Android.** The deep-flash channel (DA2) never came alive; every measured
   download-mode entry point needs `adb reboot` first; `oem reboot-edl` is static analysis only. If the boot chain is written badly,
   **there is no verified path back.**
2. **So only write the inactive slot.** In the measured work the active slot was written exactly twice, both after the unlock had succeeded and
   with the device owner knowing the risk and agreeing in writing: once through the LK's own `flash:` to write `lk_a`, and once with root `dd`
   to write `init_boot_a` ([06](../06-permanent-root.md)). Every step has a hash criterion; stop when one does not hold, do not "flash it again" to fix it.
3. **Do not copy public one-click tools.** They rely on "after switching slots you can still reach fastbootd, and if it fails you can recover by
   hand"; on this device slot B is an older build and nobody has verified that it boots.

## 1. Partitions you must never write

| Partitions | Rule |
|---|---|
| `preloader_raw_a/b`, the bootloader areas, `nvdata`, `nvcfg`, `nvram`, `persist`, the `protect` family, `proinfo`, `seccfg`, `expdb`, `frp`, `oemkeystore`, `secure` | **Never write, never erase.** A broken preloader leaves only BROM; broken NV loses IMEI / baseband; writing seccfg alone does not solve anything and is written back as "locked" by the preloader |
| `boot`, `init_boot`, `vendor_boot`, `dtbo`, the `vbmeta` family, `lk` (active slot) | Do not write before the unlock; after it, only through a defined procedure, and only with a measured recovery path. Neither of the two measured writes had one; they were done knowing that |
| `lk` (inactive slot), `misc` | Only after every item in §3 holds and you have decided to take the risk |
| Temporary files under `/data/local/tmp` | Fine; `sync` after pushing |

## 2. Three hard rules

- **Never relock.** No `fastboot flashing lock`, `flashing lock_critical`, `oem lock` or any `veify lock` variant, and no "relock" button in any tool.
  A verification failure in the locked state is fatal; both slots on this device carry a patched LK and nobody has checked what relocking does afterwards.
- **Do not wipe userdata, do not factory reset** unless that is exactly what you want right now. (The wipe that comes with the unlock is the LK's
  own behaviour, not a choice you make.)
- **Do not upgrade, do not check for updates.** Think before an OTA on a modified device: the OTA writes the stock LK into a slot. And since the
  unlock wipes /data, the system-update settings go back to their defaults — remember to turn automatic download off again.

## 3. Before you start, check every item

- **A way back.** Ideally you first measure a path that does not depend on Android and can write the changed partition back. This device has none;
  the two measured writes were done knowing that. Ask yourself once before starting: if this goes wrong, can I live with it?
- **Backup.** `dd` every partition you are about to overwrite (including the counterpart slot and the same-class partitions of the active slot) to
  the PC, record sha256, and state how it relates to the firmware package / known values (`backup/`). If the backup export fails, stop.
- **Images.** The source must be your own backup or a reconciled original from the firmware package; patched artifacts must pass the verifier and be
  checked independently (`unlock/make_plan.py`'s rebuild comparison, the `lk/` emulation, a byte-for-byte diff), and must not exceed the target
  partition's measured capacity.
- **Re-check at the last moment before the command goes out.** Exactly one device connected, state `device`, active slot unchanged, sha256 of the file
  to write equal to the frozen value (locally and remotely), capacity re-read, battery sufficient, USB firmly seated.
- **Write the plan down.** Which partition, the image hash, what you expect to observe at each step, the worst case, whether the way back was measured,
  and what makes you stop. Written beats remembered.
- **Change one thing at a time.** When `lk` and `misc` go together, `lk` first; `misc` only after `lk`'s read-back passed.
- **Know what you will lose.** The unlock wipes `/data`: accounts, app data, the vendor identifier directories under `/data`.
- **Say whether the way back was measured.** "If it fails I can switch back" is an assumption, not a way back, until you have tried it.

## 4. Discipline during the write

- **How to `dd`**: `dd if=… of=/dev/block/by-name/X bs=<partition size> conv=fsync && sync` — one shot, no interruption, no second concurrent write,
  and do not touch power or USB while it runs. `bs` may be the partition size or any block size that divides it (measured: `lk` 16 MiB and `misc`
  512 KiB used the partition size, `init_boot` 8 MiB used 1 MiB blocks); the point is that the image fits and the write happens once.
- **After pushing, `sync` and compare sha256 before writing.** `/data` here is f2fs: a panic rolls back writes that never reached the disk, including
  files you just pushed.
- **Do not probe with zeroes or erases.** No `dd if=/dev/zero`, no image larger than the partition.
- **Parse `misc` field by field before writing it** (command, slot fields, CRC) and confirm it is exactly what you expect.
- **Only send fastboot commands whose meaning has been confirmed on this LK.** No `erase:`, no `oem *` (beyond the reboot variants already listed),
  no `ultraflash*`, no `getinfo`, no `dumpinfo`.
- **One operator at a time**: keep the whole thing under about 15 minutes, and leave the device in an explainable state when you stop.

## 5. Right after the write

- **Read back.** After a root-side write, `dd` the target partition back and compare sha256 immediately; fastboot cannot read, so verify `getvar`,
  and use `reboot-bootloader` to come back in and check a second time at the end of the fastboot phase.
- **Check every criterion.** If one does not hold, stop the remaining steps.
- **After a disconnect, reboot or panic, establish health first**: is Android back, what is `boot_id`, SELinux, the bootloader state. Never stack a
  second write on top.
- **If a dual-slot write fails halfway, do not reboot.** Leave the device as it is while it still answers, and record it.
- **Record every run**: commands, expectations versus what happened, hashes, timeline. `sync` the device-side log line by line, or keep it live on the PC;
  after a panic take last kmsg with `adb bugreport` (`adb logcat > file` on the PC yields a 0-byte file when the device drops).

## 6. Environment and records

- Use a USB 2.0 port and a fixed physical connector. Public write-ups mention "false success" on USB 3.0; nobody verified that here, so treat it strictly.
- Do not run programs you downloaded; run scripts over external material with `python -I`.
- State the evidence level with every conclusion ([measured] / [static] / [emulated] / [inferred]); when an earlier conclusion turns out to be wrong,
  correct the text and leave a trace instead of quietly deleting it.
