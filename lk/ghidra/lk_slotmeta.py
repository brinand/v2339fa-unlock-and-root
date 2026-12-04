#!/usr/bin/env python3
"""lk_slotmeta.py — A/B slot handling in an LK image: strings -> referencing functions -> decompiled C.

usage: python lk_slotmeta.py <project-dir> <project-name> <program> <out.c>
Read-only on the Ghidra project (opened without consume, nothing is saved).
"""
import os
import sys

os.environ.setdefault("GHIDRA_INSTALL_DIR",
                      r"C:\ProgramData\chocolatey\lib\ghidra\tools\ghidra_12.1.4_PUBLIC")
import pyghidra
pyghidra.start()

from ghidra.app.decompiler import DecompInterface, DecompileOptions
from ghidra.base.project import GhidraProject
from ghidra.util.task import TaskMonitor

# log format strings and fastboot variable names of the A/B code (LK, plus the preloader's boot check)
KEYS = [b"[LK_AB]", b"slot-unbootable", b"slot-successful", b"slot-retry-count", b"boot successfully",
        b"boot failure", b"ota-fail", b"ota-pass", b"check_ota_result", b"clear_ota_result",
        b"set_active", b"current-slot", b"has-slot:", b"slot-count", b"compare priority",
        b"BOOTCTRL", b"slot_suffix", b"use OTA AB", b"first boot after OTA", b"check_suffix_with_slot",
        b"no valid slot", b"Current boot: Preloader", b"rollback_slot", b"ab_ota_boot_check",
        b"OTA Boot", b"read misc error", b"misc cmd:", b"OTA Boot Success", b"slot_count",
        # anti-rollback: an older build in the other slot may be refused
        b"ARB Check Fail", b"Update version", b"Bypass version update", b"anti_rollback_error",
        b"arb ver", b"anti.sec_nonsec_reco", b"rollback index is less", b"Read otp version", b"show_anti_rollback"]

pdir, pname, progname, outpath = sys.argv[1:5]
proj = GhidraProject.openProject(pdir, pname, True)
prog = None
for name in (progname, "lk_based", "lk.img"):
    try:
        prog = proj.openProgram("/", name, False)
        print("program:", name)
        break
    except Exception as e:  # program not present
        print("no program", name, "->", type(e).__name__)
if prog is None:
    sys.exit("no program found")
mem, rm, fm = prog.getMemory(), prog.getReferenceManager(), prog.getFunctionManager()
monitor = TaskMonitor.DUMMY
print("IMAGE BASE: %s  min=%s max=%s  functions=%d" % (prog.getImageBase(), prog.getMinAddress(), prog.getMaxAddress(), fm.getFunctionCount()))



def callers_of(prog, f):
    """Functions that call f (direct references to its entry point)."""
    fm, ups = prog.getFunctionManager(), set()
    for r in prog.getReferenceManager().getReferencesTo(f.getEntryPoint()):
        u = fm.getFunctionContaining(r.getFromAddress())
        if u is not None and u.getEntryPoint() != f.getEntryPoint():
            ups.add(u)
    return ups


def find_all(t):
    out, a = [], mem.findBytes(prog.getMinAddress(), t, None, True, monitor)
    while a is not None and len(out) < 200:
        out.append(a)
        a = mem.findBytes(a.add(1), t, None, True, monitor)
    return out


def cstr(a, n=120):
    """The NUL-terminated string at a."""
    b = bytearray()
    for i in range(n):
        c = mem.getByte(a.add(i))
        if c == 0:
            break
        b.append(c & 0xFF)
    return b.decode("ascii", "replace")


funcs, strings = {}, {}
for t in KEYS:
    for a in find_all(t):
        s = cstr(a)
        refs = list(rm.getReferencesTo(a))
        strings[str(a)] = (s, [r.getFromAddress() for r in refs])
        for r in refs:
            f = fm.getFunctionContaining(r.getFromAddress())
            if f:
                funcs.setdefault(str(f.getEntryPoint()), set()).add(s[:70])
print("strings matched: %d, with references: %d, functions referencing them: %d" % (
    len(strings), sum(1 for s, r in strings.values() if r), len(funcs)))

ifc = DecompInterface()
ifc.setOptions(DecompileOptions())
ifc.openProgram(prog)
out = open(outpath, "w", encoding="utf-8")
out.write("/* %s / %s / %s, image base %s */\n\n" % (pname, progname, prog.getName(), prog.getImageBase()))
out.write("/* ---- strings and their referencing addresses ---- */\n")
for a, (s, refs) in sorted(strings.items()):
    out.write("/* %s  %-80r <- %s */\n" % (a, s, ", ".join(refs) if refs else "(no reference)"))
out.write("\n")
callers = {}
for i, (ep, tags) in enumerate(sorted(funcs.items(), key=lambda kv: int(kv[0], 16))):
    f = fm.getFunctionAt(prog.getAddressFactory().getAddress(ep))
    if f is None:
        continue
    ups = callers_of(prog, f)
    downs = [c.getEntryPoint() for c in f.getCalledFunctions(monitor)]
    out.write("\n/* ===== %s  size=%d  tags=%s */\n" % (ep, f.getBody().getNumAddresses(), sorted(tags)[:5]))
    out.write("/* called by: %s */\n" % (", ".join(sorted(str(u) for u in ups)) if ups else "(none)"))
    out.write("/* calls: %s */\n" % ", ".join(sorted(str(d) for d in downs)))
    res = ifc.decompileFunction(f, 120, monitor)
    out.write(res.getDecompiledFunction().getC() if res.getDecompiledFunction() else "// decompile failed: %s\n" % res.getErrorMessage())
    for u in ups or []:
        callers.setdefault(str(u), set()).add(ep)
    print("decompiled %s (%d tags)" % (ep, len(tags)))
out.write("\n\n/* ---- callers of the decompiled functions ---- */\n")
for u, eps in sorted(callers.items(), key=lambda kv: int(kv[0], 16)):
    fu = fm.getFunctionAt(prog.getAddressFactory().getAddress(u))
    out.write("/* %s %s -> %s */\n" % (u, fu.getName() if fu else "(no function)", ", ".join(sorted(eps))))
out.close()
ifc.dispose()
proj.close()
print("written", outpath)
