# ③ Patching the LK: the `seed_auth` patch + cert2 hash-override + misc slot-switch image

> English translation of [03-lk-patch.md](../03-lk-patch.md). The Chinese original is authoritative; the evidence files under docs/evidence/ are in Chinese.

Code: `lk/lk_patch_build.py`, `lk/misc_slot_build.py`; for verification, `lk/pl_verify_emu.py`, `lk/b2_verify_emu.py`, `lk/lk_handler_emu.py`.
Offline re-verification report: [evidence/reverify_2026-12-03.md (zh)](../evidence/reverify_2026-12-03.md).
Everything here is offline and never touches the device.

## 1. The unlock logic of this device's LK [static + emulated; the on-device results are in ④]

| Fact | Source |
|---|---|
| the fastboot unlock command is `veify unlock` (**not** AOSP's `flashing unlock`; that string is absent from the image); handler at lk+0x9f18 → `seed_auth("unlock")` @ lk+0x62690 | decompilation |
| the S-chip path: the download size must lie within 0x101..0x2ff → write 0x400 bytes at offset = download size in the `secure` partition → `sec_set_device_lock(0)` (**seccfg and RPMB are written by the LK itself**) → OKAY | decompilation + emulation |
| at boot, `check_device_unlock_auth` (lk+0x566d0) calls `seed_auth("unlock2")` once more; on failure it takes the reboot path | decompilation + emulation |
| the `flash:` handler replies `forbidding flash since device unlock` while unlocked=false — **flash is only allowed after the unlock** | decompilation |
| locked-state command gating: `getvar:` / the `reboot` family / `veify` / `oem reboot-*` allowed; `set_active:` → FAIL `No support by lock control`; `flash:` / `erase:` refused | decompilation; the getvar/reboot family measured on device |
| the entry into LK fastboot is **reboot flag 3** (`adb reboot bootloader` writes register 0x1c00b024); the LK **does not read** the BCB's `boot-fastboot` | decompilation; the entry measured on device |
| with no host connection it auto-reboots after 120 s (usb_online=0 timer >119999 ms) | decompilation; 123 s measured on device |
| the boot-mode / fastboot / unlock / flash code of `lk_a` and `lk_b` is equivalent, differing only in string-offset immediates | compared by `lk/seclib_diff.py` |

The community LK patches (`lkpatcher`'s `patches.json`) hit this device's LK **0 times**: those are ARM32/Thumb-2 needles, and this LK is AArch64.
The comparison is in [third-party LK tools (zh)](../references/third-party-lk-tools.md).

## 2. Patch 1: make `seed_auth` always return 0

The 8 bytes at `seed_auth`'s entry, `fd7bbda9fc5701a9` (`stp x29, x30, [sp, #-0x30]!`), are replaced with `00008052c0035fd6` (`mov w0, #0; ret`).
The location is `+0x62690` in the `lk` sub-image's data (container offset `0x62890`, LK virtual address `0xffff000050762690`). Both fastboot's `unlock` and the boot-time `unlock2`
call it, so any token passes. `lk_patch_build.py` verifies the original bytes before writing and exits on a mismatch.

The patch point is **build-bound**: it was checked only on the two 14.0.16.2 LKs (`lk_a`, `lk_b`; the two slots' `seed_auth` code is byte-identical). On another firmware, use `lk_strxref.py` to
back-trace from a string such as `"unlock"` to the function that references it, confirm with Ghidra (see [02](02-backup-and-lk-extract.md) §4), then add the new
`(offset, original bytes, new bytes)` to the `PATCHES` table of `lk_patch_build.py`.

## 3. Patch 2: keep the signature check passing (cert2 hash-override)

On S-chip devices the preloader fully verifies the LK: certificate-chain signature check → ARB (anti-rollback) → header check → image check, with an ASSERT on failure;
without the MTK private key you cannot re-sign. The "just re-sign" route in community documents assumes `sbc_en=0` and possession of test keys; neither holds on this device.

The approach: **keep the original signature and only steer the hash read**. The `cert2` after each sub-image contains two OID-tagged BIT STRINGs:
`2.16.886.2454.2.4` = header hash, `2.16.886.2454.2.1` = image hash. Insert a 90-byte DER `[0]` block **before** the untouched signed cert2, carrying the new hashes of the patched content:

```
[0] (0xA0) len=88
  OID 2.16.886.2454.2.4   BIT STRING  <SHA-256(512-byte header)>
  OID 2.16.886.2454.2.1   BIT STRING  <SHA-256(image data, zero-padded to 16-byte alignment)>
```

When the verifier looks up the hashes by OID, it takes the **first** match (that is, this block), while the signature verification still targets the untouched cert2 after it.
The length field in the cert2 header goes 997 → 1087, and the sub-image after it shifts back by 80 bytes (16-byte alignment); the container's total size is unchanged (the tail was
zero padding anyway). Independent re-verification confirmed: the entire diff between the patched image and the backup = the 8 patch bytes + the cert2 length field + the rewritten
cert2 block + everything after it shifted by +80, with no unexpected bytes.

**Evidence**: the preloader's `FUN_0208b458` (cert verify) and `FUN_0208b8bc` (img auth), and bl2_ext's certificate chain / header / image verification, were run by putting the
image's real verification code into Unicorn and replacing only partition reads, the hardware hash / RSA engines, the heap, and logging. Re-run from this repository's directory against
the rebuilt images:

```
$ python -I lk/pl_verify_emu.py out/preloader_a.bin out/lk_b_unlock.img orig badsig override_wronghash
bl2_ext  orig               cert_verify=0x0          img_auth=0x0   ...  'img auth ok'
bl2_ext  badsig             cert_verify=0x102005     img_auth=n/a
bl2_ext  override_wronghash cert_verify=0x101003     img_auth=n/a
lk       orig               cert_verify=0x0          img_auth=0x0   ...  'img auth ok'
lk       badsig             cert_verify=0x102005     img_auth=n/a
lk       override_wronghash cert_verify=0x101003     img_auth=n/a

$ python -I lk/b2_verify_emu.py out/bl2_ext.bin out/lk_b_unlock.img lk orig badsig
lk       orig               chain=0x0   hdr=0x0   img=0x0   'cert chain vfy pass' 'header auth pass' 'auth pass'
lk       badsig             chain=0x701e
```

That is: the patched image passes; the broken-signature control is rejected (0x102005 / 0x701e); the control with a wrong hash in the block is rejected (0x101003). This is [emulated];
that the on-device preloader accepts the patched LK was proven at the moment `getvar:current-slot` returned `b` in ④ [measured].

## 4. Build commands

```sh
# Patched LK (the target slot uses its own image; slot A is flashed later via fastboot, using slot A's own image)
python -I lk/lk_patch_build.py out/backup/lk_b.img lk seed_auth_zero out/lk_b_unlock.img
python -I lk/lk_patch_build.py out/backup/lk_a.img lk seed_auth_zero out/lk_a_unlock.img
# Slot-switch image: target slot priority 15 / tries 7 / successful 0, the other slot priority 14; no BCB command
python -I lk/misc_slot_build.py out/backup/misc.img out/misc_switch_b.img --target b --no-fastboot
```

Results on this device (these are the values in `unlock/plan.json`):

| Image | Source | sha256 |
|---|---|---|
| `lk_b_unlock.img` | backup `lk_b` (`9a8fd41f…`) | `a2df1c8f043a3c26faf1bde1e096c2f2161a38cf8af548f6738c7f83fef1a514` |
| `lk_a_unlock.img` | backup `lk_a` (`d34540df…`) | `823281ac0d1c0e2a83c36b90b06552b7313c2a7c5a55b1fc320b045fb2857082` |
| `misc_switch_b.img` | backup `misc` (`01f5e7fe…`) | `8a4abd154d148fdf01316370dc3c68aa46a77e374d2e4fedcd6b73e72b2d30f7` |

`lk_patch_build.py` also writes a `<out>.json` sidecar (patch name, original/new bytes, both hashes, cert2 old/new lengths, output sha256). The patched-`lk_a` hash is
**determined by the firmware** (`lk_a` equals the firmware package), so machines on the same firmware should get the same value; `lk_b` depends on what that machine's B slot
contains; `misc` is device-specific.

## 5. The misc slot-switch image

`bootloader_control` sits at `0x800` in misc, 32 bytes, magic `BCAB`. `misc_slot_build.py` edits two places in place and recomputes the CRC; the whole-image diff is 6 bytes
(`0x80C` and `0x80E`, one byte each, plus the CRC at `0x81C–0x81F`):

```
source : suffix='_a' ... crc=20c3dd67(ok) cmd=b'' slots(prio,tries,ok,verity)=[(15, 1, 1, 0), (14, 0, 0, 0), …]
output : suffix='_a' ... crc=f9cb1ec5(ok) cmd=b'' slots(prio,tries,ok,verity)=[(14, 1, 1, 0), (15, 7, 0, 0), …]
```

Why the B slot gets both **a higher priority and tries ≥ 1** [static]: LK's slot selection looks only at priority; the decrement and fall-back of tries happen in the
**preloader's `ab_bootcheck`** — `successful = 1` lets it through, `tries > 0` decrements and lets it through, and with both at 0 the slot is marked unbootable and the other
slot is bounced to. In this device's backup, B was 14 / 0 / 0, so raising only the priority would be bounced straight back to A by the preloader, and B would never boot.
The 7 tries mean: if the preloader refuses to load the patched LK, after at most 7 unconfirmed boots it falls back to A automatically (this is a static conclusion; the fall-back
never happened on the device).

`--no-fastboot`: no BCB `boot-fastboot` command. This device's LK does not read it; getting into fastboot relies on `adb reboot bootloader`. The variant actually flashed was this one.

Before writing misc, parse it field by field with `parse` (magic, slot count, CRC, both slots' fields) — `make_plan.py` does this, and also cross-checks the build result against the backup.

## 6. Verification tools

| Tool | What it does |
|---|---|
| `lk/pl_verify_emu.py <preloader.bin> <lk.img> [case…]` | the preloader's cert verify / img auth under Unicorn; cases: `orig override wrap plain badsig badcert1 hdrflip_nooverride override_wronghash` |
| `lk/b2_verify_emu.py <bl2_ext.bin> <lk.img> [target] [case…]` | bl2_ext's certificate-chain / header / image verification |
| `lk/lk_handler_emu.py <lk.img> handler|bootcheck [--stock]` | the LK's fastboot unlock handler and the boot-time unlock check; `--stock` forces execution as the stock entry |
| `lk/cert_fields.py <lk.img> [--brief]` | lists cert2's fields by OID and compares them against the actual hashes (on a patched image it compares the override block) |
| `lk/der_dump.py <file> [offset] [length]` | the DER TLV tree |
| `lk/b2_trace.py`, `lk/pl_emu_trace.py`, `lk/pl_emu_bt.py`, `lk/pl_emu_probe.py` | debug traces for the emulation (function entry/exit, PSS / MGF1 return values, backtraces of unmapped accesses, buffers near the RSA engine) |
| `lk/lk_strxref.py`, `lk/lk_bxref.py`, `lk/bin_xref.py`, `lk/seclib_diff.py` | cross-references: who references a given string / address; whether the same code section exists in both images |

```
$ python -I lk/lk_handler_emu.py out/lk_b_unlock.img handler
seed_auth entry: 00008052c0035fd6 => PATCHED (returns 0)
  S-chip -> unlock auth required
  open partition b'secure'
  sec_set_device_lock(0) -> lock state 3
  FASTBOOT OKAY
$ python -I lk/lk_handler_emu.py out/lk_b_unlock.img handler --stock
seed_auth entry: fd7bbda9fc5701a9 => stock
  seed_auth -> 0x70 (stock: token rejected)
  FASTBOOT FAIL verify fail
$ python -I lk/lk_handler_emu.py out/lk_b_unlock.img bootcheck --stock      # the stock LK booting in the unlocked state
  ...
  seed_auth -> 0x70 (stock: token rejected)
  set reboot flag 3
  REBOOT PATH (1, 7)
```

The last case is the basis for "**the stock LK must not stay on an unlocked machine**" [emulated]: after the unlock, if any slot holds a stock LK and gets booted, the boot-time
`unlock2` check fails and takes the reboot path. It has not been verified on the device (and verifying it is not recommended), so **both slots must hold the patched LK, and never
flash the stock one back**.

The preloader function offsets and hook addresses inside the emulator are bound to the 14.0.16.2 preloader; another firmware needs them re-located.

## 7. Generating the plan file

```sh
python -I unlock/make_plan.py out/backup out out/plan.json --active a --target b
```

This writes the sizes and hashes of the three images and the stock hashes of the two target partitions into the plan file; the write / unlock scripts afterwards accept only this file.
It cross-checks on its own: the backup matches the manifest, the images match their sidecars, `misc_switch_b.img` equals a rebuild from the backup, and (when unicorn is installed) both
LK images equal a fresh patch of the backup; if any check fails, no file is written. misc's second "pre-write hash" is "backup + the BCB command `bootonce-bootloader`" (the marker left
by `adb reboot bootloader`), derived automatically.

The `unlock/plan.json` committed here carries, besides the `write` / `flash` / `slots` the tool writes, a few descriptive fields added by hand
(`about`, `device`, `usb`, `note`) that the scripts do not read; re-running `make_plan.py` rebuilds only the former, and with the measured backup
and images its `write` / `flash` / `slots` come out identical to the committed ones.
