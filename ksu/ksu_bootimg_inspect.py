#!/usr/bin/env python3
"""Inspect boot_img_hdr v3/v4 images (init_boot): header fields, the ramdisk
payload (compression magic; lz4_legacy block sizes) and the AVB hash footer at
the end of the image (footer, vbmeta header, descriptors).  The digest of every
hash descriptor is recomputed over the image, so a vbmeta block that was carried
over unchanged from another image shows up as MISMATCH.  Read-only, PC side."""
import hashlib
import struct
import sys

PAGE = 4096
MAGIC = [(b"\x02\x21\x4c\x18", "lz4_legacy"), (b"\x04\x22\x4d\x18", "lz4_frame"), (b"\x1f\x8b", "gzip"),
         (b"\x5d\x00\x00", "lzma"), (b"\x28\xb5/\xfd", "zstd")]
TAGS = {0: "property", 1: "hashtree", 2: "hash", 3: "kernel_cmdline", 4: "chain_partition"}


def magic_name(b):
    for magic, name in MAGIC:
        if b.startswith(magic):
            return name
    return "unknown:" + b[:8].hex()


def lz4_legacy_blocks(buf):
    """lz4 legacy: magic 02 21 4c 18, then u32 size + lz4 block data until the
    end of the buffer or a 0 size.  Returns the block sizes and the number of
    bytes after the last block."""
    off, blocks = 4, []
    while off + 4 <= len(buf):
        (bsz,) = struct.unpack_from("<I", buf, off)
        if bsz == 0 or bsz > 0x800000:
            break
        blocks.append(bsz)
        off += 4 + bsz
    return blocks, len(buf) - off


def parse_header(d):
    """Fixed header of a v3/v4 boot image (one page; the ramdisk follows at PAGE)."""
    if d[:8] != b"ANDROID!":
        raise ValueError("not a boot image")
    kernel_size, ramdisk_size, os_version, header_size = struct.unpack_from("<4I", d, 8)
    header_version, = struct.unpack_from("<I", d, 40)
    sig_size, = struct.unpack_from("<I", d, 1580)
    return dict(header_version=header_version, header_size=header_size, kernel_size=kernel_size,
                ramdisk_size=ramdisk_size, os_version=os_version, signature_size=sig_size,
                cmdline=d[44:44 + 1536].split(b"\0")[0])


def parse_footer(d):
    """AVBf footer = the last 64 bytes of the image; None when there is none."""
    foot = d[-64:]
    if foot[:4] != b"AVBf":
        return None
    version_major, version_minor = struct.unpack_from(">II", foot, 4)
    orig, voff, vsz = struct.unpack_from(">QQQ", foot, 12)
    return dict(version="%d.%d" % (version_major, version_minor), original_image_size=orig,
                vbmeta_offset=voff, vbmeta_size=vsz)


def parse_vbmeta(d, off):
    """AvbVBMetaImageHeader followed by the authentication and auxiliary data
    blocks, then the descriptors (avb_vbmeta_image.h, big-endian)."""
    h = d[off:off + 256]
    if h[:4] != b"AVB0":
        raise ValueError("no AVB0 magic at %#x" % off)
    auth, aux = struct.unpack_from(">QQ", h, 12)
    algorithm, = struct.unpack_from(">I", h, 28)
    hoff, hsz, soff, ssz, pkoff, pksz, pkmoff, pkmsz, doff, dsz = struct.unpack_from(">10Q", h, 32)
    rollback, = struct.unpack_from(">Q", h, 112)
    flags, = struct.unpack_from(">I", h, 120)
    descs = []
    p = off + 256 + auth + doff
    end = p + dsz
    while p + 16 <= end:
        tag, nb = struct.unpack_from(">QQ", d, p)
        body = d[p + 16:p + 16 + nb]
        desc = dict(tag=tag, kind=TAGS.get(tag, str(tag)), bytes=16 + nb)
        if tag == 0:  # AvbPropertyDescriptor: key_len, value_len, NUL-terminated key, value
            kl, vl = struct.unpack_from(">QQ", body, 0)
            desc["key"] = body[16:16 + kl].decode(errors="replace")
            desc["value"] = body[16 + kl:].lstrip(b"\0")[:vl].rstrip(b"\0").decode(errors="replace")
        elif tag == 2:  # AvbHashDescriptor: image_size, hash_algorithm[32], 4 lengths/flags, reserved[60]
            image_size, = struct.unpack_from(">Q", body, 0)
            nl, sl, dl, fl = struct.unpack_from(">4I", body, 40)
            q = 116
            desc.update(image_size=image_size, algorithm=body[8:40].split(b"\0")[0].decode(), flags=fl,
                        partition=body[q:q + nl].decode(errors="replace"), salt=body[q + nl:q + nl + sl],
                        digest=body[q + nl + sl:q + nl + sl + dl])
        descs.append(desc)
        p += 16 + nb
    return dict(algorithm=algorithm, auth_block=auth, aux_block=aux, hash=(hoff, hsz), signature=(soff, ssz),
                public_key=(pkoff, pksz), public_key_metadata=(pkmoff, pkmsz), rollback=rollback,
                flags=flags, descriptors=descs)


def digest_check(d, desc):
    """hash(salt + image[:image_size]) against the digest stored in the hash descriptor."""
    calc = hashlib.new(desc["algorithm"], desc["salt"] + d[:desc["image_size"]]).hexdigest()
    return calc, calc == desc["digest"].hex()


def inspect(path):
    """Print what the image contains; returns the header, footer and vbmeta dicts."""
    with open(path, "rb") as fh:
        d = fh.read()
    print("== %s size=%d sha256=%s" % (path, len(d), hashlib.sha256(d).hexdigest()))
    h = parse_header(d)
    print("header_version=%d header_size=%d kernel_size=%d ramdisk_size=%d os_version=%#x signature_size=%d"
          % (h["header_version"], h["header_size"], h["kernel_size"], h["ramdisk_size"], h["os_version"],
             h["signature_size"]))
    print("cmdline=%r" % h["cmdline"])
    ramdisk = d[PAGE:PAGE + h["ramdisk_size"]]
    kind = magic_name(ramdisk)
    line = "ramdisk @%#x: %s" % (PAGE, kind)
    if kind == "lz4_legacy":
        blocks, trailing = lz4_legacy_blocks(ramdisk)
        line += " blocks=%s trailing=%d" % (blocks, trailing)
    print(line)
    foot = parse_footer(d)
    if not foot:
        print("no AVBf footer at end of image")
        return h, None, None
    print("AVBf footer: version=%s original_image_size=%d vbmeta_offset=%d vbmeta_size=%d"
          % (foot["version"], foot["original_image_size"], foot["vbmeta_offset"], foot["vbmeta_size"]))
    v = parse_vbmeta(d, foot["vbmeta_offset"])
    print("vbmeta: alg=%d auth_block=%d aux_block=%d hash(off=%d size=%d) sig(off=%d size=%d) pk(off=%d size=%d) "
          "pkm(off=%d size=%d) rollback=%d flags=%#x"
          % ((v["algorithm"], v["auth_block"], v["aux_block"]) + v["hash"] + v["signature"] + v["public_key"]
             + v["public_key_metadata"] + (v["rollback"], v["flags"])))
    for desc in v["descriptors"]:
        if desc["kind"] == "property":
            print("   property %s=%s" % (desc["key"], desc["value"]))
        elif desc["kind"] == "hash":
            calc, ok = digest_check(d, desc)
            print("   hash partition=%s algorithm=%s image_size=%d flags=%d" % (
                desc["partition"], desc["algorithm"], desc["image_size"], desc["flags"]))
            print("      salt=%s" % desc["salt"].hex())
            print("      digest=%s" % desc["digest"].hex())
            print("      recomputed over this image: %s -> %s" % (calc, "MATCH" if ok else "MISMATCH"))
        else:
            print("   %s descriptor (%d bytes)" % (desc["kind"], desc["bytes"]))
    return h, foot, v


if __name__ == "__main__":
    for p in sys.argv[1:]:
        inspect(p)
