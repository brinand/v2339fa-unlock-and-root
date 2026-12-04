# ④ Write and unlock: root-side dd + the patched LK's fastboot

> English translation of [04-write-and-unlock.md](../04-write-and-unlock.md). The Chinese original is authoritative; the evidence files under docs/evidence/ are in Chinese.

Code: `unlock/lk_write_prep.py` (the Android/root side), `unlock/lk_unlock_session.py` (the fastboot side), `unlock/pc_usbdk.py` + `unlock/lk_fastboot_live.py`
(the host channel), `unlock/lk_common.py`, `unlock/make_plan.py` / `plan.json`.
> [!WARNING]
> This step is **irreversible**: the unlock makes the LK itself write seccfg and RPMB and wipe /data. Read [05-safety-rules.md](05-safety-rules.md) first. Both scripts default to
> dry-run; real execution requires `--execute --approval "我已书面批准本次写入"` (the approval text means "I have approved this write in writing").

## 1. How the host talks to the LK fastboot (Windows, no driver installed)

This device's LK fastboot interface is `USB\VID_0E8D&PID_201C` (class FF / 42 / 03, bulk OUT `0x01` / IN `0x81`, 512 bytes each). vivo ships no official fastboot driver, and
Google's driver does not cover `VID_0E8D`. Three routes were tried:

| Route | Result | Level |
|---|---|---|
| self-signed WinUSB driver package (generated with system tools per the libwdi recipe) | the node auto-binds on arrival (Service = WinUSB), but **winusb.sys fails to start**: problem code 31 / `0xC0000182` = `STATUS_DEVICE_CONFIGURATION_ERROR`; a minimal INF (no Wdf sections) fails the same way → unrelated to how the INF is written; winusb rejects the device's configuration descriptor | measured |
| libusb's UsbDk backend (PyUSB + `LIBUSB_OPTION_USE_USBDK`) | can list the device and read its configuration, but redirect blocks for 120 s and then errors; it also cannot fetch the active configuration of a normal adb interface → **this backend is unreliable on this machine** | measured |
| **direct ctypes calls to `UsbDkHelper.dll`** (`pc_usbdk.py`) | UsbDk reaches the device through a hub-layer filter driver; the device needs **no function driver at all**. `UsbDk_StartRedirect` takes 0.12–0.15 s | **measured, adopted** |

Two details that must be respected [measured]:

- **Start the redirect at least 20 seconds after the device arrives.** Issuing it in the arrival second waits out UsbDk's 120 s timeout, and the LK's own 120 s no-host timer
  also expires, so the device reboots itself. (The mechanism is inferred: Windows is still processing the PnP node whose start failed.)
- **Commands are bare bytes, without AOSP's `"host"` + 4-byte length framing.** This LK's command loop compares the bulk-read buffer directly against the registered command
  prefixes; standard frames always get `FAIL 'unknown command'`.

Also: the device does not answer (rather than STALL) unsupported descriptor requests (qualifier / BOS / string), so the host waits about 60 seconds per request —
fetch only the DEVICE / CONFIGURATION descriptors.

The host needs the UsbDk runtime (here `C:\Windows\System32\UsbDkHelper.dll` 1.0.22.0, service `UsbDk`); it is not part of this repository. First confirm the channel with a
read-only probe against the stock LK:

```sh
python -I unlock/lk_fastboot_live.py          # adb reboot bootloader → wait 20 s → redirect → 16 getvars → reboot → wait for Android
```

## 2. The fastboot command surface of this device's LK

| Command | Locked state | Measured |
|---|---|---|
| `getvar:<name>`, `getvar:all` | allowed | on the stock LK, 16 entries + all, all OKAY |
| `reboot`, `reboot-bootloader` | allowed | OKAY; after `reboot` Android is back in 28 s; after `reboot-bootloader` fastboot reappears in 10.5 s |
| `download:<8-digit hex length>` → `DATA<length>` → raw data → OKAY | allowed | `0x280` and 16 MiB (0.4 s) both OKAY (stock LK) |
| `veify unlock` | allowed | OKAY on the patched LK after the unlock |
| `flash:lk_a` | **allowed only after the unlock** | OKAY after the unlock after the unlock |
| `set_active:a` | **allowed only after the unlock** (locked state FAIL `No support by lock control`) | OKAY after the unlock after the unlock |
| `erase:`, `oem memtest`, `oem ultraflash*` | only after the unlock | **never sent; do not send** |
| `oem reboot-edl` | allowed | statically inferred to be "reboot into the preloader download mode"; **never tested on device** |

The colon-carrying commands are `getvar:` / `set_active:` / `download:` / `flash:` / `erase:`; `veify` carries none. The standard fastboot tool (the `fastboot` command) is
unusable against this device: there is no driver, and it does not speak bare frames.

The LK **auto-reboots after 120 s without a host connection** while in fastboot; keep the host connected and it will not drop.

## 3. Flow overview

```
Android (slot A, locked, temporary root)
  │ lk_write_prep.py push     pushes both images to /data/local/tmp, sync, on-device sha256
  │ lk_write_prep.py check    read-only: live sha256 of lk_b / misc == the stock values in the plan, capacity, battery
  │ lk_write_prep.py write    lk_b first, then misc: dd conv=fsync → whole-partition read-back sha256 == image
  ▼ (the device is still running normally on slot A; the new content takes effect only on the next boot)
adb reboot bootloader
  │ preloader picks slot B from misc → loads the patched lk_b → LK fastboot
  │ lk_unlock_session.py unlock:
  │   gate: current-slot == b and unlocked == no, otherwise reboot without doing anything
  │   ① download 0x280 zero bytes + veify unlock            → OKAY
  │   ② getvar unlocked == yes, getvar:all archived
  │   ③ download lk_a_unlock.img (sha256 verified first) + flash:lk_a → OKAY
  │   ④ set_active:a                                        → OKAY
  │   ⑤ reboot-bootloader → second entry: current-slot == a and unlocked == yes → reboot
  ▼
Android (slot A, unlocked, first boot wipes the data)
```

**Why write the B slot first and only then flash slot A with the B slot's LK**: under root, only the inactive slot is touched, and the active slot's stock boot chain stays in
place the whole time; `flash:` is only allowed after the unlock, so the active slot can only be written from inside the patched LK, after a successful unlock.
**Between ① and ④, if any step does not return the expected response, stop; if the device is still online, deliberately do not reboot** — slot B's Android is an older build,
and whether it can boot has never been verified, so it must not be allowed to boot.

## 4. The root-side write: `unlock/lk_write_prep.py`

Requires `adb shell "/system/bin/su -c …"` to yield uid 0 (available immediately after `timer caps ksu`). Images, sizes, and hashes all come from the plan file.

```sh
python -I unlock/lk_write_prep.py --plan out/plan.json push       # the direct push needs permissive: first adb shell "/system/bin/su -c 'setenforce 0'"
python -I unlock/lk_write_prep.py --plan out/plan.json check
python -I unlock/lk_write_prep.py --plan out/plan.json write      # dry-run == check
python -I unlock/lk_write_prep.py --plan out/plan.json write --execute --approval "我已书面批准本次写入"
```

- `push`: local image sha256 / size == plan → `adb push` to `/data/local/tmp/` → `sync` → compute the sha256 again on the device.
- `check`: `blockdev --getsize64` + a whole-partition `sha256sum`, compared against the stock values in the plan; any mismatch is UNEXPECTED (a hint appears when the partition
  already holds the target image).
- `write`: for each partition, before writing it **re-verifies** that the live hash is the stock value and the staged file's hash is the target value →
  `dd if=… of=/dev/block/by-name/X bs=<partition size> conv=fsync && sync` → whole-partition read-back sha256 == image; on a mismatch it stops and does not proceed to the next
  partition. Order: `lk_b` → `misc`.

Measured on this device: `lk_b`, 16 MiB, 0.039 s; `misc`, 512 KiB, 0.004 s; both read-back sha256 values equal the images; after the write the device still ran
Android normally on slot A.

> misc has two "stock values": the backup value, and "backup + the BCB command `bootonce-bootloader`". The latter is the one-shot marker that `adb reboot bootloader` leaves in
> the first 32 bytes of misc (the LK does not read it); the A/B control block stays byte-for-byte unchanged, so the slot-switch image still applies. `make_plan.py` computes
> this value automatically.

## 5. The fastboot side: `unlock/lk_unlock_session.py`

```sh
python -I unlock/lk_unlock_session.py --plan out/plan.json probe     # read-only: getvar list → reboot (can run on the stock LK)
python -I unlock/lk_unlock_session.py --plan out/plan.json dltest    # read-only data path: download 0x280 and the whole lk_a_unlock.img, no flash
python -I unlock/lk_unlock_session.py --plan out/plan.json unlock    # dry-run: reboot into fastboot, verify the gate, reboot; sends nothing
python -I unlock/lk_unlock_session.py --plan out/plan.json unlock --execute --approval "我已书面批准本次写入"
```

Every stage starts with pre-checks from Android (exactly one device, `boot_completed=1`, model `V2339FA`, battery ≥50%) and ends with "wait for Android to come back and record
`ro.boot.*`"; logs go to `out/logs/<timestamp>_<stage>.log`. Run a new script's read-only stages on the stock LK first — an early lesson.

### Measured timeline (2026-12-03 22:41–22:49)

| Time | Action | Response |
|---|---|---|
| 0.0 s | pre-checks: `_a` / `flash.locked=1` / `green` / battery 98 | — |
| 0.6 s | `adb reboot bootloader` | — |
| 20.6 s | the fastboot device arrives (13.8 s after the command) | — |
| 40.7 s | redirect after the 20 s delay (0.15 s); `lk_a_unlock.img` sha256 verified | — |
| 40.8 s | `getvar:current-slot` → **`b`** (**the preloader accepted the cert2-override patched LK**); `getvar:unlocked` → `no` | OKAY |
| 40.8 s | `download:00000280` → DATA; 640 bytes → OKAY; **`veify unlock` → OKAY**; `getvar:unlocked` → **`yes`**; `getvar:all` archived | OKAY |
| 40.9 s | `download:01000000` → 16 MiB sent in 0.4 s → OKAY; **`flash:lk_a` → OKAY** | OKAY |
| 41.4 s | **`set_active:a` → OKAY** (the current LK still reports `current-slot = b`; it changes only after the reboot) | OKAY |
| 41.4 s | `reboot-bootloader` → OKAY; 43.4 s the device leaves; 53.9 s it returns | — |
| 74.1 s | second entry: `current-slot` → **`a`**, `unlocked` → **`yes`** (the patched lk_a was loaded; the unlock state survived the reboot) → `reboot` | OKAY |
| 503 s | Android is up: `flash.locked=0`, `verifiedbootstate=orange`, `slot_suffix=_a`, Enforcing, `sys.boot.reason=reboot,factory_reset` | — |

At the unlock moment the LK itself does (static + emulated): writes 0x400 bytes to the `secure` partition, and `sec_set_device_lock(0)` writes seccfg and RPMB.

## 6. Failure branches

Except where noted, these are inferences; none was ever triggered on the device:

| Trigger | Response |
|---|---|
| any hash mismatch on the root side, before or after a write | stop; while misc is unwritten the device is unharmed; no automatic retry |
| fastboot does not appear after `adb reboot bootloader` | observe only, send nothing. The LK self-reboots after 120 s [measured]; if the preloader refuses to load the patched LK, each attempt burns one try, and it falls back to A after 7 [static]; if stuck >150 s, long-press power |
| `veify unlock` is not OKAY, or `unlocked` is not yes afterwards | **do not flash**; while the device is online, keep it in fastboot and report; do not stack operations (when unlock returns FAIL it is unknown whether seccfg / RPMB were partially rewritten) |
| `flash:lk_a` FAIL | **never reboot**: at that point the state is "unlocked + stock LK on slot A", and rebooting risks a reboot loop [emulated]. Verify with getvar and retry at most 2 times; if it still fails, stay on it and report |
| `set_active:a` FAIL | stay on it as above; misc still points to B, so a reboot will inevitably enter slot B's attempt chain |
| USB drops mid-way | replug the same port immediately; if the device leaves because of the 120 s self-reboot, observe only, and after it returns to Android or falls back to A, confirm health first |
| unexpected panic / disconnect / unknown behavior | confirm health first (did it return to Android, the BL state, `boot_id`), do not stack a second write, record faithfully, then stop |

## 7. After the unlock

- **State**: `ro.boot.flash.locked=0`, `verifiedbootstate=orange`, `vbmeta.device_state=unlocked`; unchanged across a normal `adb reboot`.
- **Both slots hold the patched LK** (`lk_a = 823281ac…`, `lk_b = a2df1c8f…`). A stock LK booting in the unlocked state takes the reboot path [emulated], so:
  do not flash the stock LK back, do not relock, and **evaluate before OTA / full-firmware flashing** — they write the stock LK into the slots.
- **/data has been wiped**; the temporary-root toolchain and the KernelSU manager are gone with it; from then on, temporary root requires re-running `timer caps ksu` at every boot.
- **Permanent root is a separate step** ([06](06-permanent-root.md)): done the same night as the unlock; it put the official KernelSU v3.3.1 LKM into `init_boot_a`, and root
  survives reboots. Public vivo procedures additionally run rmvr after this; it was not done on this device — `vr.ko` loads as usual and root still works.
