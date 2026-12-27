"""Fixed capability probes that also run beside a live credential.

A live signing key or an existing models config refuses every launch that
does not restrict reads, which `run_trusted` never does. Probes need no
access to configuration, so give them a restricted view instead.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import sys
import tempfile

__all__ = ["run_probe"]


def run_probe(argv: list[str], *, timeout: float,
              input: str | None = None,  # noqa: A002
              workdir: str | None = None,
              needs_proc: bool = False) -> subprocess.CompletedProcess:
    """Run a RAPTOR-owned tool probe (``ldd --version``) and capture text.

    The command line must be fixed by RAPTOR, never target-derived. On Linux
    the child gets no network, a private scratch directory as cwd, and reads
    limited to system directories and the tool's own runtime. Other platforms
    keep `run_trusted`. ``workdir`` replaces the scratch directory for probes
    that compile and then run RAPTOR's own fixed source: pass a private
    directory holding nothing else, since the child can write there.
    ``needs_proc`` is for probes whose answer depends on ``/proc/self``: beside
    a live credential they get the sandbox's own minimal procfs, which is
    otherwise withheld. Raises FileNotFoundError for a missing tool, as
    ``subprocess.run`` does; a sandbox refusal propagates as SandboxSetupError.
    """
    from . import run, run_trusted

    if sys.platform != "linux":
        return run_trusted(argv, input=input, capture_output=True, text=True,
                           timeout=timeout, cwd=workdir or os.sep)
    tool = shutil.which(argv[0])
    if tool is None:
        raise FileNotFoundError(f"{argv[0]}: not found on PATH")
    from .python_paths import python_tool_paths

    options: dict = {"stdin": subprocess.DEVNULL} if input is None else {"input": input}
    if needs_proc:
        # A host that cannot mount one is refused beside a credential anyway;
        # without a credential its ordinary /proc is readable.
        from .probes import check_pidns_fresh_proc_available
        options["require_fresh_procfs"] = bool(check_pidns_fresh_proc_available())

    owned = (contextlib.nullcontext(workdir) if workdir is not None
             else tempfile.TemporaryDirectory(prefix="raptor-probe-"))
    with owned as scratch:
        return run([tool, *argv[1:]], target=scratch, output=scratch, cwd=scratch,
                   block_network=True, restrict_reads=True, fake_home=True,
                   tool_paths=python_tool_paths(tool),
                   capture_output=True, text=True, timeout=timeout, **options)
