#!/usr/bin/env python3
"""lk_unlock_session.py — the fastboot half of the BL-unlock plan, over the measured UsbDk channel.

Every device session here starts the same way as lk_fastboot_live.py (adb reboot bootloader, wait for the fastboot
gadget, >= 20 s for PnP to settle, UsbDk_StartRedirect, bare command framing - see that file for why), and ends by
waiting for Android. Commands use this LK's exact registered spellings (lk+0x81a0..+0xa92c): `getvar:`, `download:`,
`veify`, `flash:`, `set_active:`, `reboot`.

stages (all dry-run unless --execute):
  probe    read-only: getvar list on whatever LK is running (stock or patched), then `reboot`
  dltest   read-only data path: download 0x280 zero bytes, then the whole 16 MiB lk_a_unlock.img (RAM only, no
           flash command follows), a few getvars, `reboot`. Safe on the stock LK.
  unlock   [needs --execute --approval TEXT] the unlock sequence, only on the patched LK of slot B:
             1. gates: current-slot == b, unlocked == no  (anything else -> reboot, do nothing)
             2. download 0x280 zero bytes, `veify unlock`            -> OKAY expected
             3. getvar unlocked == yes, `getvar:all` archived
             4. download lk_a_unlock.img (sha256 pinned in the plan file), `flash:lk_a`   -> OKAY expected
             5. `set_active:a`                                        -> OKAY expected
             6. `reboot-bootloader`, come back in, verify current-slot == a and unlocked == yes, then `reboot`;
                Android reports ro.boot.* afterwards
           Rule: between steps 2 and 5 any unexpected answer, timeout or USB loss -> STOP. While the device is
           still answering it is left in fastboot on purpose (no reboot): slot B must not be booted before
           lk_a is patched. If the device has gone away, that is reported loudly.
Nothing here writes a partition by itself except through the bootloader's own flash command in step 4.
The plan file (default plan.json next to this script, written by make_plan.py) names the lk_a unlock image and its
sha256; the image is looked up under OUT (see lk_common.py).
"""
import argparse
import hashlib
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lk_common as P                # noqa: E402
import lk_fastboot_live as L         # noqa: E402
import pc_usbdk as UD2               # noqa: E402

APPROVAL_TEXT = "我已书面批准本次写入"
DEFAULT_PLAN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "plan.json")
LK_A_UNLOCK = ""                     # image flashed to lk_a; set from the plan file in main()
LK_A_UNLOCK_SHA256 = ""              # its pinned sha256; set from the plan file in main()
TOKEN_SIZE = 0x280
WRITE_CHUNK = 0x10000
log = L.log


class Stop(Exception):
    pass


def load_plan(path):
    plan = json.load(open(path, encoding="utf-8"))
    image = plan["flash"]["lk_a_unlock"]
    return os.path.join(P.OUT, image["file"]), image["sha256"]


def read_exact(path, sha256):
    data = open(path, "rb").read()
    got = hashlib.sha256(data).hexdigest()
    if got != sha256:
        raise Stop("%s sha256 %s != pinned %s" % (path, got, sha256))
    return data


def download(fb, payload, what, timeout_s=120):
    """download:<hex> -> DATA<hex> (size must match) -> raw payload -> OKAY/FAIL"""
    status, msg, _ = fb.command(b"download:%08x" % len(payload))
    log("  download:%08x (%s) -> %s %r", len(payload), what, status, msg)
    if status != "DATA":
        raise Stop("device did not enter DATA phase for %s" % what)
    want = int(msg[:8], 16) if len(msg) >= 8 else -1
    if want != len(payload):
        raise Stop("device wants 0x%x bytes for %s, host has 0x%x" % (want, what, len(payload)))
    t0 = time.monotonic()
    sent = 0
    while sent < len(payload):
        chunk = payload[sent:sent + WRITE_CHUNK]
        sent += fb.red.write(fb.ep_out, chunk, timeout_s * 1000)
    status, msg, _ = fb.wait_status(timeout_s * 1000)
    log("  %s: %d bytes sent in %.1f s -> %s %r", what, sent, time.monotonic() - t0, status, msg)
    if status != "OKAY":
        raise Stop("%s failed: %s %r" % (what, status, msg))


def getvar(fb, name):
    status, msg, _ = fb.getvar(name)
    log("  getvar:%-20s -> %s %r", name, status, msg)
    return status, msg


def precheck():
    serials, props = P.android_state()
    if props is None or props.get("sys.boot_completed") != "1" or len(serials) != 1:
        raise Stop("not exactly one Android device with boot_completed=1")
    if props.get("ro.product.model") != "V2339FA":
        raise Stop("unexpected model")
    if not (props.get("battery", "").isdigit() and int(props["battery"]) >= 50):
        raise Stop("battery below 50%%: %r" % props.get("battery"))
    for k in ("ro.boot.slot_suffix", "ro.boot.flash.locked", "ro.boot.verifiedbootstate", "battery"):
        log("  pre: %s = %s", k, props.get(k))
    return serials[0]


def attach(dll, wait_s=150, redirect_delay=20.0, expect_vanish=False, what=""):
    """wait for the fastboot gadget (optionally first for it to go away), let PnP settle, redirect, open"""
    t0 = time.monotonic()
    if expect_vanish:
        while time.monotonic() - t0 < 60 and UD2.find(dll, 0x0E8D, 0x201C):
            time.sleep(0.3)
        log("  gadget gone after `reboot-bootloader` (%.1fs)", time.monotonic() - t0)
    t_seen = None
    while time.monotonic() - t0 < wait_s:
        cands = UD2.find(dll, 0x0E8D, 0x201C)
        if cands:
            t_seen = time.monotonic()
            break
        time.sleep(0.3)
    if not t_seen:
        raise Stop("UsbDk never saw 0E8D:201C again%s" % (" after " + what if what else ""))
    log("  fastboot gadget visible %.1fs%s", time.monotonic() - t0, " after " + what if what else "")
    time.sleep(redirect_delay)
    cands = UD2.find(dll, 0x0E8D, 0x201C)
    if not cands:
        raise Stop("device left before the redirect could start")
    blob = UD2.config_descriptor(dll, cands[0]["id"], 0)
    fb_if = [i for i in UD2.parse_config(blob) if i[2] == 0xFF and i[3] == 0x42 and i[4] == 0x03][0]
    ep_out = [e[0] for e in fb_if[5] if not e[0] & 0x80][0]
    ep_in = [e[0] for e in fb_if[5] if e[0] & 0x80][0]
    red = UD2.Redirector(dll, cands[0]["id"])
    t1 = time.monotonic()
    red.start()
    log("  UsbDk_StartRedirect ok (%.2f s); bulk OUT 0x%02x IN 0x%02x", time.monotonic() - t1, ep_out, ep_in)
    return L.UsbDkFastboot(red, ep_out, ep_in, timeout_ms=5000)


def connect(dll, wait_s=150, redirect_delay=20.0):
    """reboot to bootloader and return an open UsbDkFastboot (caller must fb.red.stop() + wait Android)"""
    serial = precheck()
    if UD2.find(dll, 0x0E8D, 0x201C):
        raise Stop("a fastboot device is already visible to UsbDk")
    log("ISSUING: adb -s %s reboot bootloader", serial)
    P.adb("-s", serial, "reboot", "bootloader", timeout=30)
    return attach(dll, wait_s, redirect_delay, what="`adb reboot bootloader`")


def stage_probe(fb, execute=False):
    """read-only: the getvar list, then `reboot` (the same two calls as lk_fastboot_live.usbdk_direct_session).
    The project's original file called this name without defining it - the probe stage died with a NameError
    after the device was already in fastboot (an earlier attempt)."""
    P.do_getvar(fb, P.GETVARS)
    P.do_reboot(fb)


def stage_dltest(fb, execute=False):
    """exercise download() at both sizes without issuing any command that writes (stock-safe)"""
    download(fb, b"\x00" * TOKEN_SIZE, "token", timeout_s=30)
    image = read_exact(LK_A_UNLOCK, LK_A_UNLOCK_SHA256)
    download(fb, image, "lk_a_unlock.img (not flashed)", timeout_s=300)
    st, msg = getvar(fb, "unlocked")
    getvar(fb, "current-slot")
    fb.reboot()


def stage_probe2(fb, execute=False, dll=None):
    """read-only: getvars, `reboot-bootloader`, come back in, getvars again, `reboot` (tests the reattach path)"""
    P.do_getvar(fb, ["current-slot", "unlocked", "version-bootloader"])
    status, msg, _ = fb.command(b"reboot-bootloader", timeout_ms=10000)
    log("  reboot-bootloader -> %s %r", status, msg)
    fb.red.stop()
    time.sleep(2)
    fb2 = attach(dll, expect_vanish=True, what="`reboot-bootloader`")
    P.do_getvar(fb2, ["current-slot", "unlocked", "version-bootloader"])
    fb2.reboot()
    return fb2


def stage_unlock(fb, execute, dll):
    image = read_exact(LK_A_UNLOCK, LK_A_UNLOCK_SHA256)
    log("  lk_a_unlock.img sha256 verified (%d bytes)", len(image))
    slot, slot_msg = getvar(fb, "current-slot")
    unl, unl_msg = getvar(fb, "unlocked")
    if slot != "OKAY" or slot_msg != "b" or unl != "OKAY" or unl_msg == "yes":
        # leave the device the way we found it before stopping
        log("  gates not met (current-slot=%r unlocked=%r): sending reboot, touching nothing", slot_msg, unl_msg)
        fb.reboot()
        raise Stop("gates not met: current-slot=%r unlocked=%r - device sent back to Android" % (slot_msg, unl_msg))
    if not execute:
        log("DRY RUN: would download 0x%x zero bytes, `veify unlock`, check unlocked=yes, download+flash:lk_a (%d bytes), "
            "set_active:a, reboot. Nothing sent.", TOKEN_SIZE, len(image))
        fb.reboot()
        return
    log("STEP 1/4 download token + veify unlock")
    download(fb, b"\0" * TOKEN_SIZE, "token", timeout_s=30)
    status, msg, _ = fb.command(b"veify unlock", timeout_ms=60000)
    log("  veify unlock -> %s %r", status, msg)
    if status != "OKAY":
        raise Stop("veify unlock answered %s %r - staying in fastboot, slot A untouched" % (status, msg))
    st, msg = getvar(fb, "unlocked")
    if st != "OKAY" or msg != "yes":
        raise Stop("unlocked is %r after veify unlock - staying in fastboot" % msg)
    P.do_getvar(fb, ["all"])
    log("STEP 2/4 download + flash:lk_a")
    download(fb, image, "lk_a_unlock.img", timeout_s=300)
    status, msg, _ = fb.command(b"flash:lk_a", timeout_ms=300000)
    log("  flash:lk_a -> %s %r", status, msg)
    if status != "OKAY":
        raise Stop("flash:lk_a answered %s %r - staying in fastboot, do NOT reboot" % (status, msg))
    log("STEP 3/4 set_active:a")
    status, msg, _ = fb.command(b"set_active:a", timeout_ms=30000)
    log("  set_active:a -> %s %r", status, msg)
    if status != "OKAY":
        raise Stop("set_active:a answered %s %r - staying in fastboot (slot B still active)" % (status, msg))
    getvar(fb, "current-slot")
    log("STEP 4/4 reboot-bootloader: verify the patched lk_a boots, the unlock persisted and slot A is active")
    status, msg, _ = fb.command(b"reboot-bootloader", timeout_ms=10000)
    log("  reboot-bootloader -> %s %r", status, msg)
    fb.red.stop()
    time.sleep(2)
    fb2 = attach(dll, expect_vanish=True, what="`reboot-bootloader` (slot A, patched lk_a)")
    st_slot, slot2 = getvar(fb2, "current-slot")
    st_unl, unl2 = getvar(fb2, "unlocked")
    getvar(fb2, "version-bootloader")
    if st_slot != "OKAY" or slot2 != "a" or st_unl != "OKAY" or unl2 != "yes":
        # do not boot Android from an unexpected state; the LK's own 120 s no-host timer will decide
        raise Stop("post-flash state unexpected: current-slot=%r unlocked=%r - not sending reboot" % (slot2, unl2))
    log("  VERIFIED on reboot: current-slot=a, unlocked=yes -> releasing to Android (first boot wipes data)")
    fb2.reboot()
    return fb2


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    global LK_A_UNLOCK, LK_A_UNLOCK_SHA256
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["probe", "probe2", "dltest", "unlock"])
    ap.add_argument("--execute", action="store_true")
    ap.add_argument("--approval", default="")
    ap.add_argument("--plan", default=DEFAULT_PLAN,
                    help="plan file naming the lk_a unlock image and its sha256 (default: plan.json here, see make_plan.py)")
    args = ap.parse_args()
    LK_A_UNLOCK, LK_A_UNLOCK_SHA256 = load_plan(args.plan)
    if args.stage != "probe" and args.execute and args.approval != APPROVAL_TEXT:
        print("REFUSED: --execute needs --approval \"%s\" (your written approval of this write, see docs/05-safety-rules.md)"
              % APPROVAL_TEXT)
        return 1
    os.makedirs(P.LOG_DIR, exist_ok=True)
    L.LOG = open(os.path.join(P.LOG_DIR, "%s_%s.log" % (time.strftime("%Y-%m-%d_%H%M%S"), args.stage)), "w",
                 encoding="utf-8")
    P.LOG, P.T0 = L.LOG, time.monotonic()
    log("=== lk_unlock_session %s (%s) ===", args.stage, "EXECUTE" if args.execute else "dry-run")
    dll = UD2.load()
    rc = 1
    fb = None
    try:
        fb = connect(dll)
        if args.stage == "probe2":
            fb = stage_probe2(fb, args.execute, dll) or fb
        elif args.stage == "probe":
            stage_probe(fb, args.execute)
        elif args.stage == "dltest":
            stage_dltest(fb, args.execute)
        else:
            fb = stage_unlock(fb, args.execute, dll) or fb
        rc = 0
    except Stop as exc:
        log("STOP: %s", exc)
        rc = 3
    except Exception as exc:
        log("ERROR: %s: %s", exc.__class__.__name__, exc)
        rc = 2
    finally:
        if fb is not None:
            try:
                log("  StopRedirect -> %s", fb.red.stop())
            except Exception as exc:
                log("  StopRedirect failed: %s", exc)
    return P.wait_android_and_report(900, rc)


if __name__ == "__main__":
    sys.exit(main())
