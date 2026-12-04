#!/usr/bin/env python3
"""lk_refs.py — list the code references to given addresses in an LKSlot program.

usage: python lk_refs.py <program-name> <image-offset>[,<image-offset>...] [--span N]
For every reference to [address, address+span) prints the referencing instruction's address,
its function, and the instruction text. Read-only on the project.
"""
import os
import sys

os.environ.setdefault("GHIDRA_INSTALL_DIR",
                      r"C:\ProgramData\chocolatey\lib\ghidra\tools\ghidra_12.1.4_PUBLIC")
import pyghidra
pyghidra.start()

from ghidra.base.project import GhidraProject
PROJ_DIR = os.environ.get("LK_GHIDRA_PROJECT") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "out", "ghidra_proj")  # holds "LKSlot.gpr"

args = [a for a in sys.argv[1:] if not a.startswith("--")]
span = int(sys.argv[sys.argv.index("--span") + 1], 0) if "--span" in sys.argv else 0
proj = GhidraProject.openProject(PROJ_DIR, "LKSlot", True)
prog = proj.openProgram("/", args[0], False)
af, fm, rm, listing = prog.getAddressFactory(), prog.getFunctionManager(), prog.getReferenceManager(), prog.getListing()
base = prog.getImageBase().getOffset()


def jaddr(v):
    return af.getDefaultAddressSpace().getAddress(v - (1 << 64) if v >= (1 << 63) else v)


for o in [int(x, 16) for x in args[1].split(",")]:
    print("== +0x%x" % o)
    for a in range(o, o + span + 1, 4):
        refs = list(rm.getReferencesTo(jaddr(base + a)))
        for r in refs:
            f = fm.getFunctionContaining(r.getFromAddress())
            ins = listing.getInstructionAt(r.getFromAddress())
            print("  +0x%-7x %-34s in %s (+0x%x)  %s" % (
                a, r.getReferenceType().getName(), f.getName() if f else "(no function)",
                f.getEntryPoint().getOffset() - base if f else 0, ins if ins else r.getFromAddress()))
proj.close()
