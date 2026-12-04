#!/usr/bin/env python3
"""lk_fastboot_live.py — one read-only LK-fastboot session over the direct UsbDk channel (no flash write).

usage: python lk_fastboot_live.py [--wait S] [--android-wait S]

Pre-checks on Android -> `adb reboot bootloader` -> wait for the 0E8D:201C gadget -> let PnP settle for 20 s ->
`UsbDk_StartRedirect` (pc_usbdk.py; no function driver is needed on the device) -> bare-frame getvar queries ->
`reboot` -> always wait for Android afterwards. Nothing else is sent.

Why the 20 s delay: a redirect issued in the arrival second waited out UsbDk's 120 s timeout, by which time the
LK's own 120 s no-host timer had rebooted the device (earlier attempts); issued 20 s after arrival it completes
in 0.12-0.15 s (measured).
This file is the transport base of lk_unlock_session.py (UsbDkFastboot, log). It needs only the modules of this
directory plus the installed UsbDkHelper.dll, so `python -I` works.
"""
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import lk_common as P            # noqa: E402  (same directory)
import pc_usbdk as UD2           # noqa: E402  (same directory; direct UsbDkHelper.dll binding)

LOG = None


def log(fmt, *a):
    t = time.monotonic() - P.T0
    line = "[%7.1fs] %s" % (t, fmt % a if a else fmt)
    print(line, flush=True)
    if LOG:
        LOG.write(line + "\n")
        LOG.flush()


class UsbDkFastboot(object):
    """AOSP fastboot framing over a UsbDk redirector: EP 0x01 OUT / 0x81 IN (taken from the configuration descriptor)"""

    def __init__(self, red, ep_out, ep_in, timeout_ms=5000, frame="bare"):
        # frame="bare": this LK's command loop reads the bulk pipe raw and compares the buffer with the registered
        # prefixes directly (transport recv at lk+0xc108, loop at lk+0x7918) - no "host"+length header is stripped,
        # so the standard framing is answered with FAIL 'unknown command' (measured)
        self.red, self.ep_out, self.ep_in, self.timeout_ms, self.buf, self.frame = red, ep_out, ep_in, timeout_ms, b"", frame

    def command(self, payload, timeout_ms=None):
        tmo = timeout_ms or self.timeout_ms
        if self.frame == "host":
            payload = b"host" + struct.pack("<I", len(payload)) + payload
        self.red.write(self.ep_out, payload, tmo)
        self.buf = b""
        return self.wait_status(tmo)

    def wait_status(self, timeout_ms=None):
        tmo = timeout_ms or self.timeout_ms
        infos = []
        while True:
            while len(self.buf) < 4:
                self.buf += self.red.read(self.ep_in, 65536, tmo)
            status, self.buf = self.buf[:4], self.buf[4:]
            if status == b"INFO":
                infos.append(self.buf)
                self.buf = b""
                continue
            msg, self.buf = self.buf, b""
            return status.decode("ascii", "replace"), msg.decode("utf-8", "replace"), [i.decode("utf-8", "replace") for i in infos]

    # the Client interface used by lk_fastboot_probe.do_getvar / do_reboot
    def getvar(self, name):
        status, msg, infos = self.command(b"getvar:" + name.encode())
        return status, msg, infos

    def reboot(self):
        status, msg, _ = self.command(b"reboot")
        return status, msg

    def close(self):
        pass


def usbdk_direct_session(wait_s, android_wait_s, redirect_delay=20.0):
    dll = UD2.load()
    serials, props = P.android_state()
    if props is None or props.get("sys.boot_completed") != "1" or len(serials) != 1:
        raise SystemExit("STOP: not exactly one Android device with boot_completed=1")
    for k, v in props.items():
        log("  %-28s %s", k, v)
    if props.get("ro.product.model") != "V2339FA":
        raise SystemExit("STOP: unexpected model")
    if not (props.get("battery", "").isdigit() and int(props["battery"]) >= 30):
        raise SystemExit("STOP: battery too low")
    if UD2.find(dll, 0x0E8D, 0x201C):
        raise SystemExit("STOP: a fastboot device is already visible to UsbDk")
    log("ISSUING: adb -s %s reboot bootloader", serials[0])
    log("  adb: %r", P.adb("-s", serials[0], "reboot", "bootloader", timeout=30))
    t_issue = time.monotonic()
    rc = 1
    red = None
    end = t_issue + wait_s
    t_seen = None
    while time.monotonic() < end:
        cands = UD2.find(dll, 0x0E8D, 0x201C)
        if cands:
            if t_seen is None:
                t_seen = time.monotonic()
                log("  UsbDk sees 0E8D:201C %.1fs after the adb command: DeviceID=%s InstanceID=%s speed=%d port=%d",
                    t_seen - t_issue, cands[0]["device_id"], cands[0]["instance_id"], cands[0]["speed"], cands[0]["port"])
                # every redirect issued in the arrival second (#15-#18) waited out UsbDk's 120 s timeout: let PnP
                # settle on the new node first
                time.sleep(redirect_delay)
                log("  %.1fs after arrival -> starting redirect" % (time.monotonic() - t_seen))
            cands = UD2.find(dll, 0x0E8D, 0x201C)
            if not cands:
                log("  device left before the redirect could start")
                break
            try:
                blob = UD2.config_descriptor(dll, cands[0]["id"], 0)
                log("  config[0] %d bytes: %s", len(blob), blob.hex(" "))
                ifaces = UD2.parse_config(blob)
                fb_if = [i for i in ifaces if i[2] == 0xFF and i[3] == 0x42 and i[4] == 0x03][0]
                ep_out = [e[0] for e in fb_if[5] if not e[0] & 0x80][0]
                ep_in = [e[0] for e in fb_if[5] if e[0] & 0x80][0]
                log("  fastboot interface %d: bulk OUT 0x%02x IN 0x%02x", fb_if[0], ep_out, ep_in)
                red = UD2.Redirector(dll, cands[0]["id"])
                t0 = time.monotonic()
                red.start()
                log("  UsbDk_StartRedirect ok (%.2f s)", time.monotonic() - t0)
                fb = UsbDkFastboot(red, ep_out, ep_in)
                try:
                    ok = P.do_getvar(fb, P.GETVARS)
                    log("  after getvars: UsbDk still sees the device = %s", bool(UD2.find(dll, 0x0E8D, 0x201C)))
                    P.do_reboot(fb)
                    rc = 0 if ok else 4
                finally:
                    t0 = time.monotonic()
                    log("  StopRedirect -> %s (%.2f s)", red.stop(), time.monotonic() - t0)
                    red = None
            except Exception as exc:
                log("  usbdk direct failed: %s: %s", exc.__class__.__name__, exc)
                if red is not None:
                    try:
                        red.stop()
                    except Exception:
                        pass
                    red = None
            break
        time.sleep(0.3)
    else:
        log("  UsbDk never saw 0E8D:201C")
    return P.wait_android_and_report(android_wait_s, rc)


def main():
    global LOG
    sys.stdout.reconfigure(encoding="utf-8")
    args = sys.argv[1:]
    wait_s = int(args[args.index("--wait") + 1]) if "--wait" in args else 150
    android_wait_s = int(args[args.index("--android-wait") + 1]) if "--android-wait" in args else 300
    os.makedirs(P.LOG_DIR, exist_ok=True)
    LOG = open(os.path.join(P.LOG_DIR, "%s_live.log" % time.strftime("%Y-%m-%d_%H%M%S")), "w", encoding="utf-8")
    P.LOG = LOG
    P.T0 = time.monotonic()
    log("=== lk_fastboot_live (transport: direct UsbDk) ===")
    return usbdk_direct_session(wait_s, android_wait_s)


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        if LOG:
            LOG.close()
