#!/usr/bin/env python3
"""lk_import.py — import a raw AArch64 image (LK sub-image, preloader) into a Ghidra project at its link
address, seed functions at every plausible start, define strings, analyze, and save.

usage: python lk_import.py <image.bin> <project-dir> <project-name> <program-name> <base-hex>
A raw image carries no entry points, so the seeds come from the image itself: every direct-call target
and every common function prologue. Nothing from the image is executed.
"""
import os
import re
import struct
import sys

os.environ.setdefault("GHIDRA_INSTALL_DIR",
                      r"C:\ProgramData\chocolatey\lib\ghidra\tools\ghidra_12.1.4_PUBLIC")
import pyghidra
pyghidra.start()

import capstone
from java.io import File
from ghidra.app.cmd.disassemble import DisassembleCommand
from ghidra.app.cmd.function import CreateFunctionCmd
from ghidra.app.plugin.core.analysis import AutoAnalysisManager
from ghidra.base.project import GhidraProject
from ghidra.framework.model import ProjectLocator
from ghidra.program.model.data import DataUtilities, StringDataType
from ghidra.program.model.lang import LanguageID
from ghidra.program.util import DefaultLanguageService, GhidraProgramUtilities
from ghidra.util.task import ConsoleTaskMonitor


def seeds_and_strings(d):
    """Function starts (offsets) and ASCII strings (offset, text) found in the image."""
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    starts, pos = set(), 0
    while pos + 4 <= len(d):
        stopped = None
        for insn in md.disasm(d[pos:], pos):
            stopped = insn.address + 4
            if insn.mnemonic == "bl" and insn.operands[0].type == capstone.arm64.ARM64_OP_IMM:
                starts.add(insn.operands[0].imm)
        pos = stopped if stopped is not None else pos + 4
    for off in range(0, len(d) - 3, 4):
        w = struct.unpack_from("<I", d, off)[0]
        if w == 0xD503233F or (w & 0xFFC07FFF) in (0xA9807FFD, 0xA9007FFD):  # paciasp; stp x29,x30,[sp,#-N]!; stp x29,x30,[sp,#N]
            starts.add(off)
    strings = [(m.start(), m.group(0)) for m in re.finditer(rb"[\x20-\x7e]{4,}", d)]
    return sorted(s for s in starts if s < len(d)), strings


path, pdir, pname, progname, base = sys.argv[1:6]
base = int(base, 16)
monitor = ConsoleTaskMonitor()
lang = DefaultLanguageService.getLanguageService().getLanguage(LanguageID("AARCH64:LE:64:v8A"))
space = lang.getAddressFactory().getDefaultAddressSpace()


def jaddr(v):
    """Address of image offset v; Java longs are signed, the LK lives above 2**63."""
    return space.getAddress(v - (1 << 64) if v >= (1 << 63) else v)

proj = (GhidraProject.openProject(pdir, pname, True) if ProjectLocator(pdir, pname).exists()
        else GhidraProject.createProject(pdir, pname, False))
old = proj.getRootFolder().getFile(progname)
if old is not None:
    old.delete()
    print("replaced existing program:", progname)
prog = proj.importProgram(File(path), lang, lang.getDefaultCompilerSpec())
prog.setImageBase(jaddr(base), True)
print("imported at", prog.getImageBase(), "min", prog.getMinAddress(), "max", prog.getMaxAddress())

d = open(path, "rb").read()
starts, strings = seeds_and_strings(d)
print("seeds: %d function starts, %d strings" % (len(starts), len(strings)))
tx = prog.startTransaction("seed functions and strings")
try:
    made = 0
    for off in starts:
        a = jaddr(base + off)
        if prog.getFunctionManager().getFunctionAt(a) is not None:
            continue
        DisassembleCommand(a, None, True).applyTo(prog, monitor)
        if CreateFunctionCmd(a).applyTo(prog, monitor):
            made += 1
    defined = 0
    for off, _ in strings:
        try:  # printable bytes inside code cannot become data; skip those
            DataUtilities.createData(prog, jaddr(base + off), StringDataType(), -1, False,
                                     DataUtilities.ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA)
            defined += 1
        except Exception:
            pass
    print("strings defined:", defined)
finally:
    prog.endTransaction(tx, True)
print("functions created from seeds:", made)
AutoAnalysisManager.getAnalysisManager(prog).startAnalysis(monitor)
GhidraProgramUtilities.markProgramAnalyzed(prog)
prog.setName(progname)
proj.saveAs(prog, "/", progname, True)
print("functions after analysis: %d" % prog.getFunctionManager().getFunctionCount())
print("saved:", progname)
proj.close()
