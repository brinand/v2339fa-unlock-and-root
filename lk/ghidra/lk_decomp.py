#!/usr/bin/env python3
"""lk_decomp.py — decompile chosen functions of a program in the LKSlot Ghidra project.

usage: python lk_decomp.py <program-name> <out.c> <image-offset>[,<image-offset>...] [--callers]
Image offsets are relative to the program's image base. Read-only on the project.
"""
import os
import sys

os.environ.setdefault("GHIDRA_INSTALL_DIR",
                      r"C:\ProgramData\chocolatey\lib\ghidra\tools\ghidra_12.1.4_PUBLIC")
import pyghidra
pyghidra.start()

from ghidra.app.decompiler import DecompInterface, DecompileOptions
from ghidra.base.project import GhidraProject
PROJ_DIR = os.environ.get("LK_GHIDRA_PROJECT") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "out", "ghidra_proj")  # holds "LKSlot.gpr"
from ghidra.util.task import TaskMonitor

progname, outpath, offs = sys.argv[1], sys.argv[2], sys.argv[3]
proj = GhidraProject.openProject(PROJ_DIR, "LKSlot", True)
prog = proj.openProgram("/", progname, False)
fm = prog.getFunctionManager()
af = prog.getAddressFactory()
base = prog.getImageBase().getOffset()
monitor = TaskMonitor.DUMMY
ifc = DecompInterface()
ifc.setOptions(DecompileOptions())
ifc.openProgram(prog)



def callers_of(prog, f):
    """Functions that call f (direct references to its entry point)."""
    fm, ups = prog.getFunctionManager(), set()
    for r in prog.getReferenceManager().getReferencesTo(f.getEntryPoint()):
        u = fm.getFunctionContaining(r.getFromAddress())
        if u is not None and u.getEntryPoint() != f.getEntryPoint():
            ups.add(u)
    return ups


def jaddr(v):
    return af.getDefaultAddressSpace().getAddress(v - (1 << 64) if v >= (1 << 63) else v)


out = open(outpath, "w", encoding="utf-8")
out.write("/* %s, image base %x */\n" % (progname, base))
created = False
for o in [int(x, 16) for x in offs.split(",")]:
    a = jaddr(base + o)
    f = fm.getFunctionAt(a)
    if f is None:
        f = fm.getFunctionContaining(a)
    if f is None:  # reached only through a pointer table: disassemble and create it
        from ghidra.app.cmd.disassemble import DisassembleCommand
        from ghidra.app.cmd.function import CreateFunctionCmd
        tx = prog.startTransaction("create function")
        try:
            DisassembleCommand(a, None, True).applyTo(prog, monitor)
            CreateFunctionCmd(a).applyTo(prog, monitor)
        finally:
            prog.endTransaction(tx, True)
        f = fm.getFunctionAt(a)
        created = True
        print("created function at +0x%x" % o)
    if f is None:
        out.write("\n/* ===== +0x%x: no function at this address ===== */\n" % o)
        print("no function at +0x%x" % o)
        continue
    ups = callers_of(prog, f)
    downs = sorted(str(c.getEntryPoint()) for c in f.getCalledFunctions(monitor))
    out.write("\n/* ===== +0x%x  %s  size=%d */\n" % (f.getEntryPoint().getOffset() - base, f.getName(), f.getBody().getNumAddresses()))
    out.write("/* called by (image offsets): %s */\n" % ", ".join("+0x%x" % (u.getEntryPoint().getOffset() - base) for u in ups))
    out.write("/* calls (image offsets): %s */\n" % ", ".join("+0x%x" % (int(d, 16) - base) for d in downs))
    res = ifc.decompileFunction(f, 120, monitor)
    out.write(res.getDecompiledFunction().getC() if res.getDecompiledFunction() else "// decompile failed: %s\n" % res.getErrorMessage())
    print("decompiled +0x%x %s" % (f.getEntryPoint().getOffset() - base, f.getName()))
out.close()
ifc.dispose()
proj.close()  # nothing is saved: functions created above are rebuilt on each run
print("written", outpath)
