#!/usr/bin/env python3
"""lk_write_prep.py — the Android/root half of the BL-unlock plan: stage and write the two non-active-slot images
with dd, verifying every byte before and after. Nothing is written unless --execute AND --approval are given.

  push                 adb push lk_b_unlock.img + misc_switch_b.img to /data/local/tmp/, sync, compare sha256
  check    (read-only) live sha256 of lk_b / misc against the expected "before" values, partition sizes, battery
  write               [--execute --approval] for each target: re-check the live hash equals the expected "before"
                      hash, dd with conv=fsync, re-read the whole partition and compare sha256 with the image.
                      Order: lk_b first, misc last (misc is what moves the next boot to slot B).

The images, partition sizes and hashes come from the plan file (default plan.json next to this script, written by
make_plan.py; image paths are relative to OUT, see lk_common.py). The committed plan.json holds the values the
unlock was run with on 2026-12-03/04:
  lk_b  before 9a8fd41f4b27b2db86f140a3ed7a952cd82fd9f1fe1e9903429559d10f39a0c7   (== backup, stock)
        after  a2df1c8f043a3c26faf1bde1e096c2f2161a38cf8af548f6738c7f83fef1a514   (lk_b_unlock.img)
  misc  before 01f5e7fea7d267ecbd51de2ff1532f00f062546475caabe8cde1ec35b9c977c1   (backup) or
               69477363ae300bb5cbc00c617c26aeeff937b57bd951c19317ede6f041265537   (backup + stale BCB "bootonce-bootloader")
        after  8a4abd154d148fdf01316370dc3c68aa46a77e374d2e4fedcd6b73e72b2d30f7   (misc_switch_b.img)
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lk_common as P                # noqa: E402  (OUT: where the images are looked up)

APPROVAL_TEXT = "我已书面批准本次写入"
DEFAULT_PLAN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "plan.json")
IMAGES = {}          # partition -> node / size / file / before[] / after; filled from the plan file in main()
ORDER = ()           # write order; filled from the plan file in main()


def load_plan(path):
    plan = json.load(open(path, encoding="utf-8"))
    images = {}
    for name, info in plan["write"]["partitions"].items():
        images[name] = dict(node=info["node"], size=info["size"], file=os.path.join(P.OUT, info["file"]),
                            after=info["after"], before=list(info["before"]))
    return images, tuple(plan["write"]["order"])


def sh(cmd, timeout=120):
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def su(script, timeout=180):
    """run a shell line as root through KernelSU's sucompat hook (needs the temporary root of the exploit run)"""
    return sh(["adb", "shell", "/system/bin/su -c '%s'" % script], timeout)


def log(fmt, *a):
    print(fmt % a if a else fmt, flush=True)


def sha256_file(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def props():
    _, out = sh(["adb", "shell", "getprop ro.boot.slot_suffix; getprop ro.boot.flash.locked; getenforce; "
                 "dumpsys battery | grep level; /system/bin/su -c id"])
    return out


def live_state(name):
    info = IMAGES[name]
    rc, out = su("blockdev --getsize64 %s; sha256sum %s" % (info["node"], info["node"]), timeout=300)
    lines = [l.strip() for l in out.splitlines() if l.strip()]
    size = int(lines[0]) if lines and lines[0].isdigit() else -1
    digest = lines[1].split()[0] if len(lines) > 1 and len(lines[1].split()) > 0 else ""
    return size, digest


def stage_push():
    ok = True
    for name in ORDER:
        info = IMAGES[name]
        want = sha256_file(info["file"])
        if want != info["after"] or os.path.getsize(info["file"]) != info["size"]:
            log("LOCAL MISMATCH %s: sha256 %s size %d" % (name, want, os.path.getsize(info["file"])))
            ok = False
            continue
        rc, out = sh(["adb", "push", info["file"], "/data/local/tmp/" + os.path.basename(info["file"])])
        if rc:
            log("push %s failed: %s" % (name, out.strip()))
            ok = False
    log("sync: %r", sh(["adb", "shell", "sync"], timeout=60)[1].strip())
    for name in ORDER:
        base = os.path.basename(IMAGES[name]["file"])
        rc, out = su("sha256sum /data/local/tmp/%s" % base)
        got = out.split()[0] if out.split() else ""
        good = got == IMAGES[name]["after"]
        log("  device-side %s sha256 %s %s" % (base, got, "OK" if good else "MISMATCH"))
        ok = ok and good
    return ok


def stage_check():
    ok = True
    log("props: %s" % " | ".join(p.strip() for p in props().splitlines() if p.strip()))
    for name in ORDER:
        info = IMAGES[name]
        size, digest = live_state(name)
        good = size == info["size"] and digest in info["before"]
        log("  %s: size %d (want %d) live sha256 %s -> %s" % (name, size, info["size"], digest,
                                                             "stock/expected" if good else "UNEXPECTED"))
        if size == info["size"] and digest == info["after"]:
            log("    (already written: equals the target image)")
        ok = ok and good
    return ok


def stage_write(execute, approval):
    if not execute or approval != APPROVAL_TEXT:
        log("DRY RUN (or missing approval): would write lk_b_unlock.img -> /dev/block/by-name/lk_b (16 MiB, conv=fsync), "
            "verify by re-read, then misc_switch_b.img -> /dev/block/by-name/misc (512 KiB, conv=fsync), verify.")
        return stage_check()
    for name in ORDER:
        info = IMAGES[name]
        base = os.path.basename(info["file"])
        size, digest = live_state(name)
        if size != info["size"] or digest not in info["before"]:
            log("STOP before %s: live state not the expected stock content (sha256 %s, size %d)" % (name, digest, size))
            return False
        rc, out = su("sha256sum /data/local/tmp/%s" % base)
        if not out.startswith(info["after"]):
            log("STOP before %s: staged file hash %r" % (name, out.split()[:1]))
            return False
        log("writing %s: dd if=/data/local/tmp/%s of=%s bs=%d conv=fsync", name, base, info["node"], info["size"])
        rc, out = su("dd if=/data/local/tmp/%s of=%s bs=%d conv=fsync && sync" % (base, info["node"], info["size"]), timeout=300)
        log("  dd rc=%d %s" % (rc, " ".join(out.split())[-160:]))
        if rc:
            log("STOP: dd failed on %s" % name)
            return False
        size2, digest2 = live_state(name)
        if size2 != info["size"] or digest2 != info["after"]:
            log("STOP: %s read-back sha256 %s != %s" % (name, digest2, info["after"]))
            return False
        log("  %s verified: whole-partition sha256 == image" % name)
    return True


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    global IMAGES, ORDER
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["push", "check", "write"])
    ap.add_argument("--execute", action="store_true")
    ap.add_argument("--approval", default="")
    ap.add_argument("--plan", default=DEFAULT_PLAN,
                    help="plan file with the images, sizes and before/after hashes (default: plan.json here, see make_plan.py)")
    args = ap.parse_args()
    IMAGES, ORDER = load_plan(args.plan)
    rc, out = sh(["adb", "shell", "/system/bin/su -c id"])
    if "uid=0" not in out:
        log("STOP: no root (su -> %r)" % out.strip()[:80])
        return 1
    if args.stage == "push":
        return 0 if stage_push() else 1
    if args.stage == "check":
        return 0 if stage_check() else 1
    return 0 if stage_write(args.execute, args.approval) else 1


if __name__ == "__main__":
    sys.exit(main())
