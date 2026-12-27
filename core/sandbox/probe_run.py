"""Fixed capability probes that also run beside a live credential.

A live signing key or an existing models config refuses every launch that
does not restrict reads, which `run_trusted` never does. Probes need no
access to configuration, so give them a restricted view instead.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

__all__ = ["run_probe"]


def run_probe(argv: list[str], *, timeout: float,
              input: str | None = None) -> subprocess.CompletedProcess:  # noqa: A002
    """Run a RAPTOR-owned tool probe (``ldd --version``) and capture text.

    The command line must be fixed by RAPTOR, never target-derived. On Linux
    the child gets no network, a private scratch directory as cwd, and reads
    limited to system directories and the tool's own runtime. Other platforms
    keep `run_trusted`. Raises FileNotFoundError for a missing tool, as
    ``subprocess.run`` does; a sandbox refusal propagates as SandboxSetupError.
    """
    from . import run, run_trusted

    if sys.platform != "linux":
        return run_trusted(argv, input=input, capture_output=True, text=True,
                           timeout=timeout, cwd=os.sep)
    tool = shutil.which(argv[0])
    if tool is None:
        raise FileNotFoundError(f"{argv[0]}: not found on PATH")
    from .python_paths import python_tool_paths

    with tempfile.TemporaryDirectory(prefix="raptor-probe-") as scratch:
        return run([tool, *argv[1:]], target=scratch, output=scratch, cwd=scratch,
                   block_network=True, restrict_reads=True, fake_home=True,
                   tool_paths=python_tool_paths(tool), input=input,
                   capture_output=True, text=True, timeout=timeout)
