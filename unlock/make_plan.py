#!/usr/bin/env python3
"""make_plan.py — write the plan file read by lk_write_prep.py and lk_unlock_session.py from the artifacts of the
previous stages, so that no size or hash is typed by hand.

usage: python -I make_plan.py <backup-dir> <out-dir> <plan.json> [--active a] [--target b] [--note TEXT]

  <backup-dir>  written by backup/backup_partitions.sh: manifest.txt + <partition>.img
  <out-dir>     holds the built images: lk_<target>_unlock.img (+ .json), lk_<active>_unlock.img (+ .json) and
                misc_switch_<target>.img  (lk/lk_patch_build.py, lk/misc_slot_build.py)

The plan records, for each partition written through root (write.partitions, in write.order): block node, size,
the image file name (relative to OUT), the stock hash(es) accepted as the live "before" state and the "after" hash;
and for the fastboot stage the image flashed to the active slot with its sha256 (flash.lk_<active>_unlock).

Checks before anything is written (any failure -> exit 1, no plan file):
  - every partition used is listed OK in manifest.txt and the backup file still has the manifest's sha256
  - each built image's sha256 and source size equal the values in its .json sidecar (written by lk_patch_build.py)
  - misc_switch_<target>.img is exactly what misc_slot_build.build() produces from the backup (no BCB command)
  - if unicorn is installed: each lk_<slot>_unlock.img is exactly what lk_patch_build.build() produces from the
    backup with the patch names of its sidecar
The second accepted "before" hash of misc is the backup with the BCB command "bootonce-bootloader" in its first
32 bytes - the marker `adb reboot bootloader` leaves behind (measured); it is only added when the
backup's BCB command field is empty.
"""
import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "lk"))
import misc_slot_build               # noqa: E402

BCB_MARK = b"bootonce-bootloader"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_manifest(backup_dir):
    rows = {}
    with open(os.path.join(backup_dir, "manifest.txt"), encoding="utf-8") as f:
        for line in f.read().splitlines()[1:]:
            cols = line.strip().split("|")
            if len(cols) >= 7:      # partition|bytes_expected|bytes_file|sha256_pc|sha256_phone|match|seconds
                rows[cols[0]] = dict(size=int(cols[1]), sha256=cols[3], phone=cols[4], match=cols[5])
    return rows


def stock_image(backup_dir, name, manifest, problems):
    row = manifest.get(name)
    path = os.path.join(backup_dir, name + ".img")
    if row is None:
        problems.append("%s: not in manifest.txt" % name)
        return None, None
    if row["match"] != "OK" or row["sha256"] != row["phone"]:
        problems.append("%s: manifest says %s (pc %s.., phone %s..)" % (name, row["match"], row["sha256"][:12],
                                                                        row["phone"][:12]))
    data = open(path, "rb").read()
    if len(data) != row["size"]:
        problems.append("%s: backup is %d bytes, manifest says %d" % (name, len(data), row["size"]))
    if sha256(data) != row["sha256"]:
        problems.append("%s: backup sha256 differs from manifest.txt" % name)
    return data, row


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("backup_dir")
    ap.add_argument("out_dir")
    ap.add_argument("plan")
    ap.add_argument("--active", default="a", choices=["a", "b"], help="slot the device boots (never written through root)")
    ap.add_argument("--target", default="b", choices=["a", "b"], help="other slot: its LK gets patched and booted first")
    ap.add_argument("--note", default="", help="free text stored in the plan (device, firmware, date, ...)")
    args = ap.parse_args()
    if args.active == args.target:
        raise SystemExit("--active and --target must be different slots")
    problems = []
    manifest = read_manifest(args.backup_dir)
    plan = dict(slots=dict(active=args.active, target=args.target), note=args.note,
                write=dict(order=["lk_" + args.target, "misc"], partitions={}), flash={})
    try:
        import lk_patch_build
    except ImportError as exc:                       # unicorn is optional
        lk_patch_build = None
        print("note: lk_patch_build not importable (%s); rebuild check of the LK images skipped" % exc)

    for slot in (args.target, args.active):
        part, image = "lk_" + slot, "lk_%s_unlock.img" % slot
        stock, row = stock_image(args.backup_dir, part, manifest, problems)
        path = os.path.join(args.out_dir, image)
        if not os.path.exists(path):
            problems.append("%s: missing in %s" % (image, args.out_dir))
            continue
        built = open(path, "rb").read()
        digest = sha256(built)
        names = ["seed_auth_zero"]
        if os.path.exists(path + ".json"):
            side = json.load(open(path + ".json", encoding="utf-8"))
            names = [p["name"] for p in side["patches"]]
            if side["sha256"] != digest:
                problems.append("%s: sha256 differs from its .json sidecar" % image)
            if row is not None and (side["source_size"] != row["size"] or len(built) != row["size"]):
                problems.append("%s: size %d / sidecar source %d, partition %d" % (image, len(built), side["source_size"],
                                                                                  row["size"]))
        elif row is not None and len(built) != row["size"]:
            problems.append("%s: size %d, partition %d" % (image, len(built), row["size"]))
        if stock is not None and lk_patch_build is not None:
            rebuilt, _ = lk_patch_build.build(stock, "lk", names)
            if sha256(rebuilt) != digest:
                problems.append("%s: differs from a fresh lk_patch_build of the %s backup (%s)" % (image, part, names))
        print("%-18s %-64s %d bytes  patches %s" % (image, digest, len(built), names))
        if row is None:
            continue
        if slot == args.target:
            plan["write"]["partitions"][part] = dict(node="/dev/block/by-name/" + part, size=row["size"], file=image,
                                                     before=[row["sha256"]], after=digest)
        else:
            plan["flash"]["lk_%s_unlock" % slot] = dict(file=image, size=row["size"], sha256=digest)

    stock, row = stock_image(args.backup_dir, "misc", manifest, problems)
    image = "misc_switch_%s.img" % args.target
    path = os.path.join(args.out_dir, image)
    if stock is None or row is None:
        pass
    elif not os.path.exists(path):
        problems.append("%s: missing in %s" % (image, args.out_dir))
    else:
        before = [row["sha256"]]
        state = misc_slot_build.parse(stock)
        if not (state["magic"] == misc_slot_build.MAGIC and state["nb_slot"] == 2 and state["crc_ok"]):
            problems.append("misc backup: not a valid bootloader_control - " + misc_slot_build.describe(state))
        if stock[:32].strip(b"\0") == b"":
            marked = bytearray(stock)
            marked[0:32] = BCB_MARK.ljust(32, b"\0")
            before.append(sha256(bytes(marked)))          # what `adb reboot bootloader` leaves in misc
        print("misc backup: %s" % misc_slot_build.describe(state))
        expect = misc_slot_build.build(stock, args.target, fastboot=False)
        built = open(path, "rb").read()
        if built != expect:
            problems.append("%s differs from misc_slot_build.build(target=%s, fastboot=False) of the backup%s" % (
                image, args.target, " (it is the --fastboot variant)" if built == misc_slot_build.build(
                    stock, args.target, fastboot=True) else ""))
        after = sha256(built)
        print("%-18s %-64s %d bytes" % (image, after, len(built)))
        plan["write"]["partitions"]["misc"] = dict(node="/dev/block/by-name/misc", size=row["size"], file=image,
                                                   before=before, after=after)

    if problems:
        for p in problems:
            print("PROBLEM: " + p)
        return 1
    with open(args.plan, "w", encoding="utf-8") as f:
        json.dump(plan, f, indent=1)
        f.write("\n")
    print("written %s" % args.plan)
    return 0


if __name__ == "__main__":
    sys.exit(main())
