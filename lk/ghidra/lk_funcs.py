#!/usr/bin/env python3
"""lk_funcs.py — list the functions of a program in the LKSlot Ghidra project within an offset range.

usage: python lk_funcs.py <program-name> <start-offset> <end-offset>
Offsets are relative to the program's image base. Read-only on the project.
"""
import os
import sys

os.environ.setdefault("GHIDRA_INSTALL_DIR",
                      r"C:\ProgramData\chocolatey\lib\ghidra_12.1.4_PUBLIC")
import pyghidra
pyghidra.start()

from ghidra.base.project import GhidraProject
PROJ_DIR = os.environ.get("LK_GHIDRA_PROJECT") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "out", "ghidra_proj")  # holds "LKSlot.gpr"

sys.stdout.reconfigure(encoding="utf-8")
proj = GhidraProject.openProject(PROJ_DIR, "LKSlot", True)
prog = proj.openProgram("/", sys.argv[1], False)
base = prog.getImageBase().getOffset()
lo, hi = int(sys.argv[2], 0), int(sys.argv[3], 0)
af = prog.getAddressFactory()
fm = prog.getFunctionManager()
for f in fm.getFunctions(True):
    o = f.getEntryPoint().getOffset() - base
    if lo <= o < hi:
        print("+0x%-6x %-16s size %5d" % (o, f.getName(), f.getBody().getNumAddresses()))
