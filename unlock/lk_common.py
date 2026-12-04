#!/usr/bin/env python3
"""lk_common.py — the Android-side helpers shared by the LK-fastboot tools (lk_fastboot_live.py,
lk_unlock_session.py): adb queries, the state of the one connected device, logging, getvar / reboot wrappers and
the "always end by waiting for Android" tail.

Paths: ROOT is the repository root; images, plans and session logs live under OUT (default <ROOT>/out, override
with the environment variable LK_UNLOCK_OUT).

The functions are unchanged from the project's lk_fastboot_probe.py; the libusb / WinUSB transport code of that
file (earlier attempts, abandoned: winusb.sys refuses the gadget, libusb's UsbDk backend is unreliable on this
machine) is not part of this repository — the working channel is pc_usbdk.py + lk_fastboot_live.UsbDkFastboot.
"""
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.environ.get("LK_UNLOCK_OUT") or os.path.join(ROOT, "out")
LOG_DIR = os.path.join(OUT, "logs")

MTK_FASTBOOT = (0x0E8D, 0x201C)
GETVARS = ["is-userspace", "unlocked", "current-slot", "slot-count", "slot-successful:a", "slot-successful:b",
           "slot-unbootable:a", "slot-unbootable:b", "slot-retry-count:a", "slot-retry-count:b", "version-bootloader",
           "version-baseband", "product", "max-download-size", "serialno", "off-mode-charge", "all"]
LOG = None
T0 = time.monotonic()


def log(fmt, *args):
    line = "[%7.1fs] %s" % (time.monotonic() - T0, fmt % args if args else fmt)
    print(line, flush=True)
    if LOG is not None:
        LOG.write(line + "\n")
        LOG.flush()
        os.fsync(LOG.fileno())


def adb(*args, timeout=20):
    r = subprocess.run(["adb"] + list(args), capture_output=True, text=True, timeout=timeout)
    return (r.stdout + r.stderr).strip()


def android_state():
    out = adb("devices")
    serials = [l.split()[0] for l in out.splitlines()[1:] if l.strip().endswith("\tdevice") or " device" in l]
    if len(serials) != 1:
        return serials, None
    s = serials[0]
    props = {}
    for p in ("sys.boot_completed", "ro.product.model", "ro.boot.slot_suffix", "ro.boot.flash.locked",
              "ro.boot.verifiedbootstate", "ro.bootmode", "sys.boot.reason", "ro.boot.bootreason"):
        props[p] = adb("-s", s, "shell", "getprop", p)
    props["selinux"] = adb("-s", s, "shell", "getenforce")
    props["uid"] = adb("-s", s, "shell", "id", "-u")
    batt = adb("-s", s, "shell", "dumpsys", "battery")
    props["battery"] = next((l.split(":")[1].strip() for l in batt.splitlines() if " level:" in l), "?")
    return serials, props


def wait_android(seconds):
    end = time.monotonic() + seconds
    last = None
    while time.monotonic() < end:
        try:
            serials, props = android_state()
        except subprocess.TimeoutExpired:
            serials, props = ["<adb timeout>"], None
        cur = (tuple(serials), None if props is None else props.get("sys.boot_completed"))
        if cur != last:
            log("  adb: devices=%s boot_completed=%s", serials, None if props is None else props.get("sys.boot_completed"))
            last = cur
        if props is not None and props.get("sys.boot_completed") == "1":
            return props
        time.sleep(2)
    return None


def do_getvar(cli, names):
    for name in names:
        try:
            status, msg, infos = cli.getvar(name)
            log("  getvar:%-20s -> %s %r", name, status, msg)
            for line in infos:
                log("        INFO %s", line)
        except Exception as exc:
            log("  getvar:%-20s -> ERROR %s: %s", name, exc.__class__.__name__, exc)
            return False
    return True


def do_reboot(cli):
    try:
        log("  reboot -> %s %r", *cli.reboot())
    except Exception as exc:
        log("  reboot -> no response (%s: %s) — device may have reset right after OKAY", exc.__class__.__name__, exc)
    cli.close()


def wait_android_and_report(android_wait_s, rc):
    """always bring the run to a known end: wait for Android and log its state"""
    log("waiting for Android (up to %ss)", android_wait_s)
    props2 = wait_android(android_wait_s)
    if props2 is None:
        log("Android did not come back within %ss", android_wait_s)
        return 3
    for k, v in props2.items():
        log("  %-28s %s", k, v)
    log("post-check: flash.locked=%s verifiedbootstate=%s slot=%s selinux=%s", props2.get("ro.boot.flash.locked"),
        props2.get("ro.boot.verifiedbootstate"), props2.get("ro.boot.slot_suffix"), props2.get("selinux"))
    return rc
