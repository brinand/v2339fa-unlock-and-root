#!/usr/bin/env python3
"""cert_fields.py — extract the MediaTek cert2 fields (by OID) from an LK-container partition and check them.

usage: python -I cert_fields.py <lk_partition.img> [--brief]
Walks every sub-image header (magic 58881688) and, for each image followed by cert1/cert2,
prints the OID-tagged values of cert2 and compares them with SHA-256 of the image data, of the
image header and of cert1. Read-only.
The image hash (OID ...2.1) is taken over the data zero-padded to a multiple of 16 bytes, as the
bootloader does (same rule as lk_patch_build.py); the first field with an OID wins, i.e. on a
patched image the hash-override block in front of the original cert2 is what gets compared.
"""
import hashlib
import struct
import sys

MAGIC = bytes([0x88, 0x16, 0x88, 0x58])
OID_PREFIX = bytes([0x06, 0x07, 0x60, 0x86, 0x76, 0x93, 0x16])  # 2.16.886.2454.<g>.<a>


def find_fields(der):
    """"2.16.886.2454.<g>.<a>" -> (tag, value bytes) of the first DER element that follows that OID."""
    out = {}
    i = 0
    while True:
        j = der.find(OID_PREFIX, i)
        if j < 0:
            return out
        k = j + 2 + 7
        key = "%d.%d" % (der[k - 2], der[k - 1])
        tag = der[k]
        ln = der[k + 1]
        hlen = 2
        if ln & 0x80:
            n = ln & 0x7F
            ln = int.from_bytes(der[k + 2:k + 2 + n], "big")
            hlen = 2 + n
        out.setdefault(key, (tag, der[k + hlen:k + hlen + ln]))
        i = k


def sha(b):
    return hashlib.sha256(b).hexdigest()


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    brief = "--brief" in sys.argv
    d = open(args[0], "rb").read()
    off = 0
    while True:
        off = d.find(MAGIC, off)
        if off < 0 or off + 0x200 > len(d):
            break
        dsize = struct.unpack_from("<I", d, off + 4)[0]
        name = d[off + 8:off + 0x28].split(b"\0")[0].decode("latin1")
        data_off = off + 0x200
        nxt = data_off + dsize
        c1 = d.find(MAGIC, nxt)
        c1_name = d[c1 + 8:c1 + 0x28].split(b"\0")[0] if c1 >= 0 else b""
        if c1_name == b"cert1":
            c1_len = struct.unpack_from("<I", d, c1 + 4)[0]
            cert1 = d[c1 + 0x200:c1 + 0x200 + c1_len]
            c2 = d.find(MAGIC, c1 + 0x200 + c1_len)
            c2_len = struct.unpack_from("<I", d, c2 + 4)[0]
            cert2 = d[c2 + 0x200:c2 + 0x200 + c2_len]
            f = find_fields(cert2)
            raw = d[data_off:data_off + dsize]
            img_sha = sha(raw + b"\0" * ((-dsize) % 16))
            hdr_sha = sha(d[off:off + 0x200])
            c1_sha = sha(cert1)

            def val(n):
                e = f.get("2." + str(n))
                if not e:
                    return "-"
                # BIT STRING values start with the unused-bits octet (0x00 here)
                return (e[1][1:] if e[0] == 3 else e[1]).hex()

            ok_img = val(1) == img_sha
            ok_hdr = val(4) == hdr_sha
            ok_c1 = val(4) == c1_sha
            print("%-13s data=0x%-7x cert1=%d B cert2=%d B | oid2.1 %s SHA-256(data) | oid2.4 %s SHA-256(hdr), %s SHA-256(cert1)" % (
                name, dsize, len(cert1), len(cert2), "==" if ok_img else "!=", "==" if ok_hdr else "!=", "==" if ok_c1 else "!="))
            if not brief:
                for n in sorted(f, key=lambda s: [int(x) for x in s.split(".")]):
                    if n not in ("2.1", "2.4"):
                        print("    oid%s tag=0x%02x value=%s" % (n, f[n][0], f[n][1][:40].hex()))
        off = nxt


if __name__ == "__main__":
    main()
