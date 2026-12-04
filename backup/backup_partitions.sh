#!/bin/bash
# V2339FA partition backup for the unlock route (2026-12-03), read-only on the phone.
# docs/05-safety-rules.md section 3, 'Backup': every partition the route may overwrite,
# both slots, dd'd to the PC with sha256 and its relation to the firmware package / known values.
# Nothing is written on the phone: each partition is read twice, first streamed straight to the
# PC (adb exec-out), then hashed a second time on the phone; the two hashes must agree.
#
# usage: backup_partitions.sh <out-dir> <partition> [<partition> ...]
# Needs an adb shell that can open block devices (here: KernelSU ADB root).
ADB=${ADB:-adb}   # platform-tools adb; override with ADB=/path/to/adb
OUT="$1"
shift
mkdir -p "$OUT"
MAN="$OUT/manifest.txt"
[ -e "$MAN" ] || echo "partition|bytes_expected|bytes_file|sha256_pc|sha256_phone|match|seconds" > "$MAN"

for p in "$@"; do
    t0=$(date +%s)
    exp=$($ADB shell "blockdev --getsize64 /dev/block/by-name/$p" 2>/dev/null | tr -d '\r')
    # dd's record counts go to stderr and adb exec-out would splice them into the stream: drop them
    $ADB exec-out "dd if=/dev/block/by-name/$p bs=4M 2>/dev/null" > "$OUT/$p.img"
    rc=$?
    size=$(wc -c < "$OUT/$p.img" | tr -d ' ')
    psha=$(sha256sum "$OUT/$p.img" | cut -d' ' -f1)
    dsha=$($ADB shell "sha256sum /dev/block/by-name/$p" 2>/dev/null | cut -d' ' -f1 | tr -d '\r')
    if [ "$rc" = 0 ] && [ "$exp" = "$size" ] && [ "$psha" = "$dsha" ] && [ -n "$psha" ]; then
        verdict=OK
    else
        verdict=MISMATCH
    fi
    echo "$p|$exp|$size|$psha|$dsha|$verdict|$(( $(date +%s) - t0 ))" >> "$MAN"
    echo "$(date +%H:%M:%S) $p size=$size expected=$exp rc=$rc sha=${psha:0:16} phone=${dsha:0:16} $verdict"
    if [ "$verdict" != OK ]; then
        echo "STOP: $p did not verify; not continuing with the rest"
        exit 1
    fi
done
echo "BACKUP-END"
