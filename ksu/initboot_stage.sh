#!/system/bin/sh
# V2339FA permanent-root run (2026-12-03 night): write the KernelSU-LKM patched init_boot_a.
# Started by `timer caps ksu`: the exploit child is uid 0 in a permissive kernel and execs
# /data/local/tmp/ksu_stage.sh (this file) outside adbd's cgroup.  Written after the user's
# written authorization (PLAN (37)): only init_boot_a, nothing else.  Every log line is
# synced: a panic rolls back whatever f2fs has not checkpointed.
umask 022
L=/data/local/tmp/initboot_write.log
DONE=/data/local/tmp/initboot_write_done
P=/dev/block/by-name/init_boot_a
IMG=/data/local/tmp/init_boot_ksu.img
STOCKIMG=/data/local/tmp/init_boot_stock.img
STOCK=62e771e2e363a899f6c8e9a7f37d83d9932d04427a421fa1041cf40399794848
NEW=cfeb8cf6fc01825f4cbc6387b0a0289279e88b9c388dc17d9c3063ab737b3e53

exec >>$L 2>&1
log(){ echo "[rw $(date +%H:%M:%S)] $*"; sync; }
abort(){ log "ABORT: $*"; echo "abort" > "$DONE"; sync; exit 1; }
part_sha(){ dd if="$P" bs=1048576 count=8 2>/dev/null | sha256sum | cut -d' ' -f1; }

rm -f "$DONE"
log "start pid=$$ uid=$(id -u) enforce=$(getenforce 2>&1) slot=$(getprop ro.boot.slot_suffix) locked=$(getprop ro.boot.flash.locked)"
log "node: $P -> $(readlink -f $P) size=$(blockdev --getsize64 $P 2>&1)"
log "modules: $(grep -E '^(vr|mkp|kernelsu)' /proc/modules 2>&1 | cut -d' ' -f1 | tr '\n' ' ')"

[ "$(id -u)" = 0 ] || abort "uid is not 0"
[ "$(blockdev --getsize64 $P 2>/dev/null)" = 8388608 ] || abort "partition size is not 8 MiB"
[ "$(stat -c %s $IMG)" = 8388608 ] || abort "image size is not 8 MiB"
[ "$(sha256sum $IMG | cut -d' ' -f1)" = "$NEW" ] || abort "image sha256 mismatch"
live=$(part_sha)
log "live init_boot_a sha256=$live"
[ "$live" = "$STOCK" ] || abort "live init_boot_a is not the stock image; not writing"
dd if="$P" of=/data/local/tmp/init_boot_a_live_before.img bs=1048576 count=8 2>/dev/null
log "live copy saved: $(sha256sum /data/local/tmp/init_boot_a_live_before.img | cut -c1-16)"

log "writing $IMG -> $P"
dd if="$IMG" of="$P" bs=1048576 conv=fsync 2>&1 | tail -1
sync
back=$(part_sha)
log "readback sha256=$back"
if [ "$back" = "$NEW" ]; then
    log "OK: init_boot_a == patched image"
    echo "ok" > "$DONE"
else
    log "MISMATCH: restoring stock from $STOCKIMG ($(sha256sum $STOCKIMG | cut -c1-16))"
    dd if="$STOCKIMG" of="$P" bs=1048576 conv=fsync 2>&1 | tail -1
    sync
    back2=$(part_sha)
    log "after restore sha256=$back2"
    if [ "$back2" = "$STOCK" ]; then echo "restored" > "$DONE"; else echo "RESTORE_FAILED" > "$DONE"; fi
fi
sync
echo 1 > /sys/fs/selinux/enforce 2>/dev/null
log "enforce=$(getenforce 2>&1)"
log "end"
sync
