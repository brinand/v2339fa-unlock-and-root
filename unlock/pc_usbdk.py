#!/usr/bin/env python3
"""pc_usbdk.py — minimal ctypes binding of the installed UsbDkHelper.dll (Red Hat / Daynix UsbDk 1.0.22).

UsbDk reaches a USB device through the hub-level filter driver (service UsbDk, an upper filter of the USB class),
so no function driver (WinUSB/libusbK) is needed on the device — which matters here because winusb.sys refuses the
LK fastboot gadget (problem 31 / STATUS_DEVICE_CONFIGURATION_ERROR). Struct layouts follow UsbDkData.h /
UsbDkHelper.h of https://github.com/daynix/UsbDk and are the same ones libusb's windows_usbdk backend
uses with this DLL.

CLI (read-only unless stated):
  python -I pc_usbdk.py list                        all devices UsbDk sees
  python -I pc_usbdk.py desc --vid 0E8D --pid 201C  configuration descriptor(s)
  python -I pc_usbdk.py redirect-test --vid .. --pid ..   StartRedirect + StopRedirect, timed (steals the device from
                                                    its normal driver for a moment)
"""
import ctypes
import struct
import sys
import time
from ctypes import wintypes as wt

MAX_DEVICE_ID_LEN = 200
DLL_PATH = r"C:\Windows\System32\UsbDkHelper.dll"
TRANSFER_FAILURE, TRANSFER_SUCCESS, TRANSFER_SUCCESS_ASYNC = 0, 1, 2
CONTROL, BULK, INTERRUPT, ISOCHRONOUS = 0, 1, 2, 3


class USB_DK_DEVICE_ID(ctypes.Structure):
    _fields_ = [("DeviceID", ctypes.c_wchar * MAX_DEVICE_ID_LEN), ("InstanceID", ctypes.c_wchar * MAX_DEVICE_ID_LEN)]


class USB_DEVICE_DESCRIPTOR(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("bLength", ctypes.c_ubyte), ("bDescriptorType", ctypes.c_ubyte), ("bcdUSB", ctypes.c_ushort),
                ("bDeviceClass", ctypes.c_ubyte), ("bDeviceSubClass", ctypes.c_ubyte), ("bDeviceProtocol", ctypes.c_ubyte),
                ("bMaxPacketSize0", ctypes.c_ubyte), ("idVendor", ctypes.c_ushort), ("idProduct", ctypes.c_ushort),
                ("bcdDevice", ctypes.c_ushort), ("iManufacturer", ctypes.c_ubyte), ("iProduct", ctypes.c_ubyte),
                ("iSerialNumber", ctypes.c_ubyte), ("bNumConfigurations", ctypes.c_ubyte)]


class USB_DK_DEVICE_INFO(ctypes.Structure):
    _fields_ = [("ID", USB_DK_DEVICE_ID), ("FilterID", ctypes.c_ulonglong), ("Port", ctypes.c_ulonglong),
                ("Speed", ctypes.c_ulonglong), ("DeviceDescriptor", USB_DEVICE_DESCRIPTOR)]


class USB_DK_CONFIG_DESCRIPTOR_REQUEST(ctypes.Structure):
    _fields_ = [("ID", USB_DK_DEVICE_ID), ("Index", ctypes.c_ulonglong)]


class USB_DK_GEN_TRANSFER_RESULT(ctypes.Structure):
    _fields_ = [("BytesTransferred", ctypes.c_ulonglong), ("UsbdStatus", ctypes.c_ulonglong)]


class USB_DK_TRANSFER_RESULT(ctypes.Structure):
    _fields_ = [("GenResult", USB_DK_GEN_TRANSFER_RESULT), ("IsochronousResultsArray", ctypes.c_void_p)]


class USB_DK_TRANSFER_REQUEST(ctypes.Structure):
    _fields_ = [("EndpointAddress", ctypes.c_ulonglong), ("Buffer", ctypes.c_void_p), ("BufferLength", ctypes.c_ulonglong),
                ("TransferType", ctypes.c_ulonglong), ("IsochronousPacketsArraySize", ctypes.c_ulonglong),
                ("IsochronousPacketsArray", ctypes.c_void_p), ("Result", USB_DK_TRANSFER_RESULT)]


class OVERLAPPED(ctypes.Structure):
    class _U(ctypes.Union):
        class _S(ctypes.Structure):
            _fields_ = [("Offset", wt.DWORD), ("OffsetHigh", wt.DWORD)]
        _fields_ = [("_s", _S), ("Pointer", ctypes.c_void_p)]
    _anonymous_ = ("u",)
    _fields_ = [("Internal", ctypes.c_size_t), ("InternalHigh", ctypes.c_size_t), ("u", _U), ("hEvent", wt.HANDLE)]


kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.CreateEventW.restype = wt.HANDLE
kernel32.CreateEventW.argtypes = [ctypes.c_void_p, wt.BOOL, wt.BOOL, wt.LPCWSTR]
kernel32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
kernel32.CloseHandle.argtypes = [wt.HANDLE]


def load():
    dll = ctypes.WinDLL(DLL_PATH)
    dll.UsbDk_GetDevicesList.argtypes = [ctypes.POINTER(ctypes.POINTER(USB_DK_DEVICE_INFO)), ctypes.POINTER(wt.ULONG)]
    dll.UsbDk_GetDevicesList.restype = wt.BOOL
    dll.UsbDk_ReleaseDevicesList.argtypes = [ctypes.POINTER(USB_DK_DEVICE_INFO)]
    dll.UsbDk_ReleaseDevicesList.restype = None
    dll.UsbDk_GetConfigurationDescriptor.argtypes = [ctypes.POINTER(USB_DK_CONFIG_DESCRIPTOR_REQUEST),
                                                     ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wt.ULONG)]
    dll.UsbDk_GetConfigurationDescriptor.restype = wt.BOOL
    dll.UsbDk_ReleaseConfigurationDescriptor.argtypes = [ctypes.c_void_p]
    dll.UsbDk_ReleaseConfigurationDescriptor.restype = None
    dll.UsbDk_StartRedirect.argtypes = [ctypes.POINTER(USB_DK_DEVICE_ID)]
    dll.UsbDk_StartRedirect.restype = wt.HANDLE
    dll.UsbDk_StopRedirect.argtypes = [wt.HANDLE]
    dll.UsbDk_StopRedirect.restype = wt.BOOL
    dll.UsbDk_ReadPipe.argtypes = [wt.HANDLE, ctypes.POINTER(USB_DK_TRANSFER_REQUEST), ctypes.POINTER(OVERLAPPED)]
    dll.UsbDk_ReadPipe.restype = ctypes.c_int
    dll.UsbDk_WritePipe.argtypes = [wt.HANDLE, ctypes.POINTER(USB_DK_TRANSFER_REQUEST), ctypes.POINTER(OVERLAPPED)]
    dll.UsbDk_WritePipe.restype = ctypes.c_int
    dll.UsbDk_AbortPipe.argtypes = [wt.HANDLE, ctypes.c_ulonglong]
    dll.UsbDk_AbortPipe.restype = wt.BOOL
    dll.UsbDk_ResetPipe.argtypes = [wt.HANDLE, ctypes.c_ulonglong]
    dll.UsbDk_ResetPipe.restype = wt.BOOL
    dll.UsbDk_ResetDevice.argtypes = [wt.HANDLE]
    dll.UsbDk_ResetDevice.restype = wt.BOOL
    return dll


def err():
    return "%s (winerr %d)" % (ctypes.FormatError(ctypes.get_last_error()).strip(), ctypes.get_last_error())


def devices(dll):
    arr = ctypes.POINTER(USB_DK_DEVICE_INFO)()
    n = wt.ULONG(0)
    if not dll.UsbDk_GetDevicesList(ctypes.byref(arr), ctypes.byref(n)):
        raise OSError("UsbDk_GetDevicesList: " + err())
    out = []
    for i in range(n.value):
        d = arr[i]
        out.append(dict(device_id=d.ID.DeviceID, instance_id=d.ID.InstanceID, filter=d.FilterID, port=d.Port,
                        speed=d.Speed, id=d.ID, vid=d.DeviceDescriptor.idVendor, pid=d.DeviceDescriptor.idProduct,
                        desc=bytes(bytearray(bytes(d.DeviceDescriptor)))))
    dll.UsbDk_ReleaseDevicesList(arr)
    return out


def config_descriptor(dll, dev_id, index=0):
    req = USB_DK_CONFIG_DESCRIPTOR_REQUEST(ID=dev_id, Index=index)
    p = ctypes.c_void_p()
    n = wt.ULONG(0)
    if not dll.UsbDk_GetConfigurationDescriptor(ctypes.byref(req), ctypes.byref(p), ctypes.byref(n)):
        raise OSError("UsbDk_GetConfigurationDescriptor(%d): %s" % (index, err()))
    raw = ctypes.string_at(p, n.value)
    dll.UsbDk_ReleaseConfigurationDescriptor(p)
    return raw


def parse_config(blob):
    """returns (interfaces): list of (num, alt, cls, sub, proto, [(addr, type, mps)])"""
    ifaces, p, cur = [], 0, None
    while p + 2 <= len(blob):
        bl, bt = blob[p], blob[p + 1]
        if bl < 2 or p + bl > len(blob):
            break
        raw = blob[p:p + bl]
        if bt == 4:
            cur = (raw[2], raw[3], raw[5], raw[6], raw[7], [])
            ifaces.append(cur)
        elif bt == 5 and cur is not None:
            cur[5].append((raw[2], raw[3] & 3, struct.unpack_from("<H", raw, 4)[0]))
        p += bl
    return ifaces


class Redirector:
    def __init__(self, dll, dev_id):
        self.dll, self.id = dll, dev_id
        self.h = None

    def start(self):
        ctypes.set_last_error(0)
        self.h = self.dll.UsbDk_StartRedirect(ctypes.byref(self.id))
        if not self.h:
            raise OSError("UsbDk_StartRedirect: " + err())
        return self.h

    def _xfer(self, fn, ep, buf, timeout_ms, xfer_type=BULK):
        req = USB_DK_TRANSFER_REQUEST(EndpointAddress=ep, Buffer=ctypes.cast(buf, ctypes.c_void_p),
                                      BufferLength=ctypes.sizeof(buf), TransferType=xfer_type)
        ov = OVERLAPPED()
        ov.hEvent = kernel32.CreateEventW(None, True, False, None)
        ctypes.set_last_error(0)
        try:
            r = fn(self.h, ctypes.byref(req), ctypes.byref(ov))
            if r == TRANSFER_FAILURE:
                raise OSError("transfer ep 0x%02x failed: %s" % (ep, err()))
            if r == TRANSFER_SUCCESS_ASYNC:
                if kernel32.WaitForSingleObject(ov.hEvent, timeout_ms) != 0:
                    self.abort(ep)
                    kernel32.WaitForSingleObject(ov.hEvent, 5000)
                    raise TimeoutError("transfer ep 0x%02x timed out after %d ms" % (ep, timeout_ms))
            if req.Result.GenResult.UsbdStatus:
                raise OSError("transfer ep 0x%02x USBD_STATUS 0x%x" % (ep, req.Result.GenResult.UsbdStatus))
            return bytes(bytearray(buf[:req.Result.GenResult.BytesTransferred]))
        finally:
            kernel32.CloseHandle(ov.hEvent)

    def write(self, ep, data, timeout_ms=5000):
        return len(self._xfer(self.dll.UsbDk_WritePipe, ep, ctypes.create_string_buffer(bytes(data), len(data)), timeout_ms))

    def read(self, ep, size=65536, timeout_ms=5000):
        return self._xfer(self.dll.UsbDk_ReadPipe, ep, ctypes.create_string_buffer(size), timeout_ms)

    def abort(self, ep):
        return bool(self.dll.UsbDk_AbortPipe(self.h, ep))

    def stop(self):
        if self.h:
            ok = bool(self.dll.UsbDk_StopRedirect(self.h))
            self.h = None
            return ok
        return True


def find(dll, vid, pid):
    return [d for d in devices(dll) if d["vid"] == vid and d["pid"] == pid]


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    args = sys.argv[1:]
    dll = load()
    cmd = args[0] if args else "list"
    if cmd == "list":
        for d in devices(dll):
            print("%04x:%04x speed=%d port=%d filter=%d\n    DeviceID=%s\n    InstanceID=%s"
                  % (d["vid"], d["pid"], d["speed"], d["port"], d["filter"], d["device_id"], d["instance_id"]))
        return 0
    vid = int(args[args.index("--vid") + 1], 16)
    pid = int(args[args.index("--pid") + 1], 16)
    cands = find(dll, vid, pid)
    print("matches:", len(cands))
    if not cands:
        return 1
    for d in cands:
        print("    DeviceID=%s InstanceID=%s speed=%d port=%d" % (d["device_id"], d["instance_id"], d["speed"], d["port"]))
    if cmd == "desc":
        for i in range(cands[0]["desc"][17] if len(cands[0]["desc"]) > 17 else 1):
            try:
                blob = config_descriptor(dll, cands[0]["id"], i)
            except OSError as exc:
                print("  config[%d]: %s" % (i, exc))
                continue
            print("  config[%d] %d bytes: %s" % (i, len(blob), blob.hex(" ")))
            for num, alt, cls, sub, proto, eps in parse_config(blob):
                print("    INT %d/%d class %02x/%02x/%02x eps=%s" % (num, alt, cls, sub, proto, ["0x%02x" % e[0] for e in eps]))
        return 0
    if cmd == "redirect-test":
        r = Redirector(dll, cands[0]["id"])
        t0 = time.monotonic()
        h = r.start()
        print("  StartRedirect -> handle %s after %.2f s" % (h, time.monotonic() - t0))
        time.sleep(0.5)
        t0 = time.monotonic()
        print("  StopRedirect -> %s after %.2f s" % (r.stop(), time.monotonic() - t0))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
