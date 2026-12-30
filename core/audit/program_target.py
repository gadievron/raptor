"""Compiled programs and Ghidra projects as the target of an audit."""
from __future__ import annotations

from pathlib import Path
import shlex
import sys

from core.security.log_sanitisation import sanitise_for_terminal

#: A review accepts decompiled code only from an import made inside the audit,
#: and the ordinary audit does not make one yet.
AUDITS_AVAILABLE = False


def is_program(target: Path) -> bool:
    """Compiled artifact or Ghidra project — the binary audit mode."""
    if target.suffix == ".gpr":
        return True
    try:
        with open(target, "rb") as f:  # raw-open: four bytes of the target that the user named
            magic = f.read(4)
    except OSError:
        return False
    return magic in (
        b"\x7fELF",
        b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
    ) or magic[:2] == b"MZ"


def refuse_program(target: Path, *, resumed: bool = False) -> bool:
    """Say that a compiled program or Ghidra project cannot be audited."""
    if AUDITS_AVAILABLE or not (target.is_file() and is_program(target)):
        return False
    name = shlex.quote(sanitise_for_terminal(str(target), max_len=1000))
    start = "cannot continue the audit of" if resumed else "cannot audit"
    kept = "Finished reviews stay in the run folder" if resumed else "Nothing was changed"
    print(f"error: this version of RAPTOR {start} a compiled program or a Ghidra project: {name}. "
          f"No model was asked. {kept}.\n"
          "If you have the source code, audit its folder instead: libexec/raptor-audit run FOLDER",
          file=sys.stderr)
    if target.suffix != ".gpr":
        print("To read the decompiled code yourself (this needs Ghidra and asks no model):\n"
              f"  libexec/raptor-ghidra import {name} --decompile-all", file=sys.stderr)
    return True
