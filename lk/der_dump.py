#!/usr/bin/env python3
"""der_dump.py — print the TLV tree of a DER blob (no external libs).

usage: python -I der_dump.py <file> [offset] [length] [--brief]
"""
import sys

TAGS = {0x30: "SEQUENCE", 0x31: "SET", 0x02: "INTEGER", 0x03: "BIT STRING", 0x04: "OCTET STRING",
        0x05: "NULL", 0x06: "OID", 0x0c: "UTF8String", 0x13: "PrintableString", 0x16: "IA5String",
        0x17: "UTCTime", 0x18: "GeneralizedTime", 0x01: "BOOLEAN", 0x0a: "ENUMERATED", 0x05: "NULL"}


def read_len(d, i):
    n = d[i]
    i += 1
    if n < 0x80:
        return n, i
    raw = d[i:i + (n & 0x7f)]
    return int.from_bytes(raw, "big"), i + (n & 0x7f)


def walk(d, i, end, depth, out):
    while i < end:
        tag = d[i]
        i += 1
        if tag & 0x1f == 0x1f:
            while d[i] & 0x80:
                i += 1
            i += 1
        ln, j = read_len(d, i)
        body = d[j:j + ln]
        cls = {0: "UNI", 1: "APP", 2: "CTX"[(0)] if False else "CTX", 3: "PRV"}[(tag >> 6) & 3]
        const = tag & 0x20
        name = TAGS.get(tag, "")
        label = "%s%s 0x%02x%s" % (cls, "/C" if const else "", tag, " " + name if name else "")
        if cls == "CTX":
            label = "[%d]%s" % (tag & 0x1f, " C" if const else "")
        if cls == "UNI" and tag == 0x06:
            # decode OID
            try:
                vals = []
                v = 0
                for b in body:
                    v = (v << 7) | (b & 0x7f)
                    if not b & 0x80:
                        vals.append(v)
                        v = 0
                first = vals[0] // 40 if vals[0] < 80 else 2
                oid = "%d.%d" % (first, vals[0] - first * 40) + "".join(".%d" % x for x in vals[1:])
            except Exception:
                oid = "?"
            out.append("%s%s  len=%d  OID %s" % ("  " * depth, label, ln, oid))
        elif cls == "UNI" and tag == 0x02:
            out.append("%s%s  len=%d  INT %s" % ("  " * depth, label, ln, body.hex()))
        elif const and ln:
            out.append("%s%s  len=%d" % ("  " * depth, label, ln))
            walk(d, j, j + ln, depth + 1, out)
        else:
            show = body[:48].hex() if ln else ""
            out.append("%s%s  len=%d  %s%s" % ("  " * depth, label, ln, show, " ..." if ln > 48 else ""))
        i = j + ln


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    brief = "--brief" in sys.argv
    d = open(args[0], "rb").read()
    off = int(args[1], 0) if len(args) > 1 else 0
    ln = int(args[2], 0) if len(args) > 2 else len(d) - off
    blob = d[off:off + ln]
    out = []
    walk(blob, 0, len(blob), 0, out)
    if brief:
        out = [l for l in out if l.count("  ") <= 4] if False else out[:40]
    sys.stdout.reconfigure(encoding="utf-8")
    print("\n".join(out))
    print("consumed check: total len %d" % len(blob))


if __name__ == "__main__":
    main()
