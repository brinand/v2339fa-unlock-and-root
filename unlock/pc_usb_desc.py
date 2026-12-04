#!/usr/bin/env python3
"""pc_usb_desc.py — dump USB descriptors of connected devices straight through the hub driver (USBView's method).

No function driver is needed on the target device: the hub's IOCTLs are used to read the cached device descriptor
(IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX) and to issue GET_DESCRIPTOR requests for the other descriptors
(IOCTL_GET_DESCRIPTOR_FROM_NODE_CONNECTION). Read-only.

usage: python -I pc_usb_desc.py [--vid 0E8D --pid 201C] [--all] [--strings]
"""
import ctypes
import struct
import sys
import time
from ctypes import wintypes as wt

FILE_DEVICE_USB = 0x2B
METHOD_BUFFERED, FILE_ANY_ACCESS = 0, 0
GENERIC_WRITE, FILE_SHARE_WRITE, OPEN_EXISTING, FILE_FLAG_OVERLAPPED = 0x40000000, 2, 3, 0x40000000
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
IOCTL_GET_NODE_CONNECTION_INFORMATION_EX = 0x220448
IOCTL_GET_DESCRIPTOR_FROM_NODE_CONNECTION = 0x220410
IOCTL_GET_NODE_CONNECTION_NAME_EX = 0x220414
GUID_DEVINTERFACE_USB_HUB = "{f18a0e88-c30c-11d0-8815-00a0c906bed8}"
TYPES = {1: "DEVICE", 2: "CONFIGURATION", 3: "STRING", 4: "INTERFACE", 5: "ENDPOINT", 6: "DEV_QUALIFIER",
         7: "OTHER_SPEED", 8: "INTERFACE_POWER", 9: "OTG", 11: "IAD", 15: "BOS", 16: "DEV_CAPABILITY",
         30: "SUPERSPEED_USB_COMPANION"}
SPEEDS = {0: "Low", 1: "Full", 2: "High", 3: "Super"}

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
setupapi = ctypes.WinDLL("setupapi", use_last_error=True)
setupapi.SetupDiGetClassDevsW.restype = wt.HANDLE
setupapi.SetupDiGetClassDevsW.argtypes = [ctypes.c_void_p, wt.LPCWSTR, wt.HWND, wt.DWORD]
setupapi.SetupDiEnumDeviceInterfaces.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p]
setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, wt.DWORD,
                                                      ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
setupapi.SetupDiDestroyDeviceInfoList.argtypes = [wt.HANDLE]


class GUID(ctypes.Structure):
    _fields_ = [("Data1", wt.DWORD), ("Data2", wt.WORD), ("Data3", wt.WORD), ("Data4", ctypes.c_ubyte * 8)]

    @classmethod
    def parse(cls, s):
        g = cls()
        ctypes.windll.ole32.CLSIDFromString(s, ctypes.byref(g))
        return g


class OVERLAPPED(ctypes.Structure):
    class _U(ctypes.Union):
        class _S(ctypes.Structure):
            _fields_ = [("Offset", wt.DWORD), ("OffsetHigh", wt.DWORD)]
        _fields_ = [("_s", _S), ("Pointer", ctypes.c_void_p)]
    _anonymous_ = ("u",)
    _fields_ = [("Internal", ctypes.c_size_t), ("InternalHigh", ctypes.c_size_t), ("u", _U), ("hEvent", wt.HANDLE)]


class SP_DEVICE_INTERFACE_DATA(ctypes.Structure):
    _fields_ = [("cbSize", wt.DWORD), ("InterfaceClassGuid", GUID), ("Flags", wt.DWORD), ("Reserved", ctypes.c_size_t)]


class SP_DEVINFO_DATA(ctypes.Structure):
    _fields_ = [("cbSize", wt.DWORD), ("ClassGuid", GUID), ("DevInst", wt.DWORD), ("Reserved", ctypes.c_size_t)]


kernel32.CreateFileW.restype = wt.HANDLE
kernel32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE]
kernel32.CloseHandle.argtypes = [wt.HANDLE]
kernel32.DeviceIoControl.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.DWORD,
                                     ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
kernel32.CancelIoEx.argtypes = [wt.HANDLE, ctypes.c_void_p]
kernel32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
kernel32.CreateEventW.restype = wt.HANDLE
kernel32.CreateEventW.argtypes = [ctypes.c_void_p, wt.BOOL, wt.BOOL, wt.LPCWSTR]


def hub_paths():
    guid = GUID.parse(GUID_DEVINTERFACE_USB_HUB)
    h = setupapi.SetupDiGetClassDevsW(ctypes.byref(guid), None, None, 0x12)      # DIGCF_PRESENT|DIGCF_DEVICEINTERFACE
    if h == ctypes.c_void_p(-1).value:
        raise OSError("SetupDiGetClassDevs: " + ctypes.FormatError(ctypes.get_last_error()))
    out = []
    idx = 0
    try:
        while True:
            data = SP_DEVICE_INTERFACE_DATA(cbSize=ctypes.sizeof(SP_DEVICE_INTERFACE_DATA))
            if not setupapi.SetupDiEnumDeviceInterfaces(h, None, ctypes.byref(guid), idx, ctypes.byref(data)):
                break
            idx += 1
            buf = ctypes.create_string_buffer(2048)
            ctypes.cast(buf, ctypes.POINTER(wt.DWORD))[0] = 8                    # cbSize of SP_DEVICE_INTERFACE_DETAIL_DATA_W on x64
            if not setupapi.SetupDiGetDeviceInterfaceDetailW(h, ctypes.byref(data), buf, 2048, None, None):
                continue
            path = ctypes.wstring_at(ctypes.addressof(buf) + 4)
            out.append(path)
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(h)
    return out


class Hub:
    def __init__(self, path):
        self.path = path
        self.h = kernel32.CreateFileW(path, GENERIC_WRITE, FILE_SHARE_WRITE, None, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, None)
        if self.h == INVALID_HANDLE_VALUE:
            raise OSError("open hub %s: %s" % (path, ctypes.FormatError(ctypes.get_last_error())))

    def ioctl(self, code, inp, out_len, timeout_ms=3000):
        out = ctypes.create_string_buffer(out_len)
        ov = OVERLAPPED()
        ov.hEvent = kernel32.CreateEventW(None, True, False, None)
        got = wt.DWORD(0)
        ok = kernel32.DeviceIoControl(self.h, code, inp, len(inp) if inp is not None else 0, out, out_len,
                                      ctypes.byref(got), ctypes.byref(ov))
        err = ctypes.get_last_error()
        if not ok and err == 997:                                               # ERROR_IO_PENDING
            if kernel32.WaitForSingleObject(ov.hEvent, timeout_ms) != 0:
                kernel32.CancelIoEx(self.h, ctypes.byref(ov))
                kernel32.CloseHandle(ov.hEvent)
                raise OSError("timeout")
            ok = kernel32.GetOverlappedResult(self.h, ctypes.byref(ov), ctypes.byref(got), False)
            err = ctypes.get_last_error()
        kernel32.CloseHandle(ov.hEvent)
        if not ok:
            raise OSError("%s (winerr %d)" % (ctypes.FormatError(err).strip(), err))
        return out.raw[:got.value]

    def close(self):
        kernel32.CloseHandle(self.h)


def conn_info(hub, index):
    raw = hub.ioctl(IOCTL_GET_NODE_CONNECTION_INFORMATION_EX, struct.pack("<I", index), 35 + 30 * 12)
    dev = raw[4:22]
    cur_cfg, speed, is_hub = raw[22], raw[23], raw[24]
    addr, nopen, status = struct.unpack_from("<HII", raw, 25)        # struct is pack(1): 25/27/31
    return dict(index=index, device=dev, cfg=cur_cfg, speed=speed, is_hub=is_hub, address=addr, nopen=nopen, status=status)


def get_descriptor(hub, index, dtype, dindex, length, windex=0, timeout_ms=2000):
    """USB_DESCRIPTOR_REQUEST = ConnectionIndex + full setup packet (bmRequest, bRequest, wValue, wIndex, wLength) + data"""
    req = struct.pack("<IBBHHH", index, 0x80, 0x06, (dtype << 8) | dindex, windex, length)
    out = hub.ioctl(IOCTL_GET_DESCRIPTOR_FROM_NODE_CONNECTION, req, 12 + length, timeout_ms)
    return out[12:12 + length]


def format_chain(blob):
    """walk a descriptor blob (config descriptor followed by its interface/endpoint descriptors)"""
    lines, p = [], 0
    while p + 2 <= len(blob):
        bl, bt = blob[p], blob[p + 1]
        if bl < 2 or p + bl > len(blob):
            lines.append("    !! malformed descriptor at +%d (len=%d type=%d)" % (p, bl, bt))
            break
        raw = blob[p:p + bl]
        if bt == 2:
            total, nint, cfgval, iconf, attr, power = struct.unpack_from("<HBBBBB", raw, 2)
            lines.append("    CONFIGURATION len=%d total=%d nint=%d cfgval=%d iConf=%d attr=0x%02x power=%dmA"
                         % (bl, total, nint, cfgval, iconf, attr, (raw[8] << (1 if attr & 0x40 else 0))))
        elif bt == 4:
            lines.append("    INTERFACE num=%d alt=%d nEP=%d class=%02x/%02x/%02x iIf=%d"
                         % (raw[2], raw[3], raw[4], raw[5], raw[6], raw[7], raw[8]))
        elif bt == 5:
            mps = struct.unpack_from("<H", raw, 4)[0]
            lines.append("      ENDPOINT addr=0x%02x (%s) type=%s mps=%d interval=%d"
                         % (raw[2], "IN" if raw[2] & 0x80 else "OUT", ["control", "isoch", "bulk", "interrupt"][raw[3] & 3],
                            mps, raw[6]))
        else:
            lines.append("    %s len=%d %s" % (TYPES.get(bt, "type %d" % bt), bl, raw.hex(" ")))
        p += bl
    return lines


def dump_device(hub, info, strings=True, extras=True):
    dev = info["device"]
    vid, pid, bcddev = struct.unpack_from("<HHH", dev, 8)
    print("  port %d: VID=%04X PID=%04X bcdUSB=%04x class=%02x/%02x/%02x mps0=%d speed=%s addr=%d cfg=%d status=%d"
          % (info["index"], vid, pid, struct.unpack_from("<H", dev, 2)[0], dev[4], dev[5], dev[6], dev[7],
             SPEEDS.get(info["speed"], info["speed"]), info["address"], info["cfg"], info["status"]))
    def show(t, di, length):
        try:
            d = get_descriptor(hub, info["index"], t, di, length, 0x0409 if t == 3 else 0)
        except OSError as exc:
            print("    %s[%d]: request failed: %s" % (TYPES.get(t, t), di, exc))
            return None
        print("    %s[%d] %d bytes: %s" % (TYPES.get(t, t), di, len(d), d[:len(d) if len(d) < 80 else 80].hex(" ")))
        return d

    show(1, 0, 64)
    for di in range(dev[17]):                               # bNumConfigurations
        d = show(2, di, 1024)
        if d:
            for line in format_chain(d):
                print(line)
    if extras:                                              # the LK fastboot gadget leaves unsupported requests
        show(6, 0, 64)                                      # unanswered instead of stalling: each of these waits
        show(15, 0, 256)                                    # for the hub's ~60 s timeout (measured)
    if strings:
        idxs = sorted(set(x for x in (dev[14], dev[15], dev[16]) if x))
        for si in idxs:
            try:
                s = get_descriptor(hub, info["index"], 3, si, 255)
                if len(s) >= 2:
                    print("    STRING[%d] (lang 0x0409): %r" % (si, s[2:2 + min(s[0], len(s)) - 2].decode("utf-16-le", "replace")))
            except OSError as exc:
                print("    STRING[%d]: request failed: %s" % (si, exc))


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    args = sys.argv[1:]
    vid = int(args[args.index("--vid") + 1], 16) if "--vid" in args else None
    pid = int(args[args.index("--pid") + 1], 16) if "--pid" in args else None
    everything = "--all" in args
    for path in hub_paths():
        try:
            hub = Hub(path)
        except OSError as exc:
            print("hub %s: %s" % (path, exc))
            continue
        print("hub", path)
        try:
            for index in range(1, 64):
                try:
                    info = conn_info(hub, index)
                except OSError:
                    break
                if info["status"] == 0:            # NoDeviceConnected
                    continue
                dvid, dpid = struct.unpack_from("<HH", info["device"], 8)
                if not everything and vid is not None and (dvid, dpid) != (vid, pid):
                    continue
                dump_device(hub, info, strings="--strings" in args or not everything)
        finally:
            hub.close()


if __name__ == "__main__":
    main()
