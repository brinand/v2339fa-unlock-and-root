# -*- coding: utf-8 -*-
"""lkdata.py — 现场合成测试用的最小 MTK LK 容器与 misc 镜像（不携带任何设备数据）。

布局严格按被测解析代码构造（字段偏移以 lk/lk_container.py、lk/pl_verify_emu.py 为准）：
  子镜像条目 = 512 字节头（magic/dsize@4/name@8/maddr@40/mode@44/ext_magic@48/
               hdr_version@52/img_type@60/img_list_end@68/align_size@76）
               + dsize 字节 payload
  cert1 条目 = 512 字节头（name="cert1"，dsize@4）+ c1len 字节 payload，头紧跟子镜像 payload
  cert2 条目 = 512 字节头（name="cert2"，dsize@4，c2sig@0x40）+ c2len 字节 payload，
               头在 cert1 payload 之后补齐到 16 字节对齐；其后再补齐到 16 字节对齐才是下一个子镜像头
               （lk_patch_build.build / pl_verify_emu.with_cert2 都按 start + align16(len) 划定 cert2 区域）
所有合成字节都不含容器 magic 序列 b"\\x88\\x16\\x88\\x58"（cert2 里的哈希除外——那是 sha256 的输出，
对固定输入是固定值，本模块在组装时会断言整份容器不含该序列）。
"""
import hashlib
import struct
import zlib

MAGIC32 = 0x58881688          # lk_container.MAGIC / pl_verify_emu.MAGIC 的小端 u32
EXT_MAGIC32 = 0x58891689      # lk_container.EXT_MAGIC
MAGIC_SEQ = b"\x88\x16\x88\x58"
HDR = 512
C2SIG = 0x01020304            # cert2 头 +0x40 处的 sig 字段（pl_verify_emu.parse_container 读它）

# lk_patch_build.PATCHES["seed_auth_zero"] 的原字节与替换字节（在 lk 子镜像 payload 内 0x62690）
SEED_AUTH_OFF = 0x62690
SEED_AUTH_ORIG = bytes.fromhex("fd7bbda9fc5701a9")
SEED_AUTH_NEW = bytes.fromhex("00008052c0035fd6")

LK_DSIZE = 0x626A0            # lk 子镜像 payload 大小（>0x62690+8，且 16 对齐）
BL2_DSIZE = 0x1000
C1LEN_LK = 0x120
C2LEN_LK = 0x30
C1LEN_BL2 = 0x118
C2LEN_BL2 = 0x40
TAIL_PAD = 0x100              # 容器尾部零填充（> cert2 override 块的 96 字节增量）


def align16(n):
    return (n + 15) // 16 * 16


def pattern(n):
    """n 字节确定性填充，取值 0x41..0x60，保证不含 magic 序列。"""
    return bytes(0x41 + (i % 0x20) for i in range(n))


def header(name, dsize, maddr=0x00200000, mode=2, ext_magic=EXT_MAGIC32,
           hdr_version=1, img_type=1, img_list_end=0, align_size=1):
    h = bytearray(HDR)
    struct.pack_into("<II32s", h, 0, MAGIC32, dsize, name.encode("ascii").ljust(32, b"\0"))
    struct.pack_into("<III", h, 40, maddr, mode, ext_magic)
    struct.pack_into("<QQQQ", h, 52, hdr_version, img_type, img_list_end, align_size)
    return bytes(h)


def cert2_header(dsize):
    h = bytearray(header("cert2", dsize))
    struct.pack_into("<I", h, 0x40, C2SIG)
    return bytes(h)


def oid_prefix(g, a):
    """DER OID 2.16.886.2454.<g>.<a> 的编码（cert_fields.OID_PREFIX + <g><a> 两字节）。"""
    return bytes([0x06, 0x07, 0x60, 0x86, 0x76, 0x93, 0x16]) + bytes([g, a])


def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def bits_value(data):
    """BIT STRING，前导 0x00 未用位字节（docs/03-lk-patch.md 记录的形态）。"""
    return b"\x03" + der_len(len(data) + 1) + b"\x00" + data


def cert2_payload(hh, ih, extra=b""):
    """按 cert_fields.find_fields 能识别的形态拼 cert2 内容：
    OID 2.16.886.2454.2.4 = 头哈希、2.16.886.2454.2.1 = 镜像哈希。"""
    return oid_prefix(2, 4) + bits_value(hh) + oid_prefix(2, 1) + bits_value(ih) + extra


def sub_image(name, dsize, c1len, c2len, data=None, cert1=None, cert2=None):
    """一个「子镜像 + cert1 + cert2」条目；cert2 区域按 align16 对齐到下一个头。"""
    buf = bytearray()
    buf += header(name, dsize)
    buf += data if data is not None else pattern(dsize)
    buf += header("cert1", c1len)
    buf += cert1 if cert1 is not None else pattern(c1len)
    buf += bytes(align16(len(buf)) - len(buf))     # cert2 头 16 对齐
    buf += cert2_header(c2len)
    buf += cert2 if cert2 is not None else pattern(c2len)
    buf += bytes(align16(len(buf)) - len(buf))     # 下一个子镜像头 16 对齐
    return bytes(buf)


def make_container(data=None, data_b=None, cert2=None, tail=TAIL_PAD):
    """两个子镜像的最小容器：lk（可打 seed_auth_zero 补丁）在前，bl2_ext 在后，尾部零填充。
    lk 在前是为了让 lk_patch_build 的 cert2 变长能使其后的 bl2_ext 整体平移。"""
    lk_data = data if data is not None else pattern(LK_DSIZE)
    lk_data = bytearray(lk_data)
    lk_data[SEED_AUTH_OFF:SEED_AUTH_OFF + 8] = SEED_AUTH_ORIG
    lk_data = bytes(lk_data)
    parts = [sub_image("lk", LK_DSIZE, C1LEN_LK, C2LEN_LK, data=lk_data, cert2=cert2),
             sub_image("bl2_ext", BL2_DSIZE, C1LEN_BL2, C2LEN_BL2, data=data_b)]
    blob = b"".join(parts) + bytes(tail)
    # 容器里恰好 6 个 magic：lk/cert1/cert2/bl2_ext/cert1/cert2 的头。
    # 多出来的话说明 payload / cert 内容里混进了 magic 序列，解析用例会失真。
    assert blob.count(MAGIC_SEQ) == 6, "合成容器里出现了多余的容器 magic 序列"
    return blob


def patch_payload(data):
    """返回把 seed_auth 补丁点替换后的 lk payload（lk_patch_build 补丁后的预期形态）。"""
    d = bytearray(data)
    d[SEED_AUTH_OFF:SEED_AUTH_OFF + 8] = SEED_AUTH_NEW
    return bytes(d)


def make_misc(total=4096, command=b"", suffix=b"_a", version=1, nb_slot=2,
              slots=((0x8F, 0x01), (0x0F, 0x00))):
    """合成 misc 镜像：BCB command 在 0x000（32 字节），bootloader_control 在 0x800（32 字节，
    magic BCAB @+4、CRC32 @+0x1C 覆盖前 28 字节；槽元数据 b0=priority|tries<<4|successful<<7，
    b1=verity）。0x820 以后放确定性填充，便于断言「全文件只差预期字节」。"""
    d = bytearray(total)
    d[0x000:0x020] = command.ljust(32, b"\0")[:32]
    bc = bytearray(32)
    bc[0:4] = suffix.ljust(4, b"\0")[:4]
    struct.pack_into("<I", bc, 4, 0x42414342)
    bc[8] = version
    bc[9] = nb_slot
    for i, (b0, b1) in enumerate(slots):
        bc[0x0C + 2 * i] = b0
        bc[0x0D + 2 * i] = b1
    struct.pack_into("<I", bc, 0x1C, zlib.crc32(bytes(bc[:0x1C])) & 0xFFFFFFFF)
    d[0x800:0x820] = bc
    d[0x820:total] = pattern(total - 0x820)
    return bytes(d)


def sha256(b):
    return hashlib.sha256(b).hexdigest()
