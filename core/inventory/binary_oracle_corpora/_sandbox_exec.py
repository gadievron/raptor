"""Sandboxed execution helpers for corpus drivers.

The corpus drivers clone pinned upstream refs and then execute the
FETCHED build systems (autogen.sh / configure / make / cmake / ctest /
cargo) plus the binaries they produce. The refs are pinned, but a
supply-chain compromise of an upstream tag would otherwise run
attacker build scripts on the operator machine with the operator's
full environment — exactly the class ``core.sandbox`` exists for.

Two helpers, one policy each:

* :func:`run_build_step` — fetched build systems, built test binaries,
  and test runners (ctest). Full sandbox via ``core.sandbox.run``:
  Landlock read scope + write scope on the build tree, network blocked
  unless the step is a declared package-manager fetch (cargo),
  environment reduced to ``RaptorConfig.get_safe_env()`` plus the
  explicit flags the step needs (CFLAGS/RUSTFLAGS/...).
* :func:`run_tool` — RAPTOR-chosen host tools (gcov, nm,
  llvm-profdata, llvm-cov, c++filt) over artifacts of those builds.
  The command is trusted but its input is not: a parser bug reached
  from a crafted object file must not expose the operator's files. Each
  caller declares what the tool reads; it sees only that plus the
  system directories, has no network, and can write only to a declared
  output directory.

Both raise :class:`subprocess.CalledProcessError` on non-zero exit
when ``check=True`` (the sandbox layer itself never raises on exit
status), so driver control flow keeps its existing ``check=True``
semantics.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
import logging
import os
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

logger = logging.getLogger(__name__)

_LABEL = "binary-oracle-corpus"
_RESOLVER_CONFIG = Path("/etc/resolv.conf")


def _raise_if_failed(proc, cmd, check: bool):
    if check and proc.returncode != 0:
        tail = (proc.stderr or "")[-2000:] if isinstance(
            proc.stderr, str) else ""
        if tail:
            logger.error("%s: build step failed (rc=%s): %s",
                         _LABEL, proc.returncode, tail)
        raise subprocess.CalledProcessError(
            proc.returncode, cmd, output=proc.stdout, stderr=proc.stderr)
    return proc


def run_build_step(
    cmd: list,
    *,
    cwd: Path,
    timeout: int,
    extra_env: dict | None = None,
    network: bool = False,
    writable_paths: list | None = None,
    check: bool = True,
    scope: Path | None = None,
):
    """Run a fetched build-system step (or a binary it produced) sandboxed.

    ``cwd`` doubles as the Landlock read target and write scope unless
    ``scope`` names a wider root. ``scope`` exists for out-of-tree
    builds: under mount-namespace isolation only target/output survive
    into the child's view, so a cmake/configure step running in
    ``<scratch>/build`` cannot even SEE its sibling ``<scratch>/src``
    (reads elsewhere aren't merely denied — the paths don't exist).
    Drivers with a src/build split pass the per-corpus scratch dir
    (which contains both) as ``scope``; everything in it is
    RAPTOR-created corpus scratch, so the untrusted build system stays
    confined to its own working area either way.

    ``extra_env`` entries (CFLAGS, RUSTFLAGS, LLVM_PROFILE_FILE, ...)
    are layered on top of the sanitised base env. ``network=True`` is
    ONLY for declared package-manager fetch steps (cargo pulling
    crates); everything else builds with the network namespace removed.
    Fetch steps keep the operator's proxy vars (same opt-in contract
    as ``get_safe_git_env(preserve_proxy=True)``): they dial a remote
    outside the sandbox egress proxy, and on mandatory-egress-proxy
    hosts the fetch has no route without them.
    """
    from core.config import RaptorConfig
    from core.sandbox import run as sandbox_run
    from core.sandbox.settings import bind_settings

    env = RaptorConfig.get_safe_env(preserve_proxy=network)
    if extra_env:
        env.update({k: str(v) for k, v in extra_env.items()})

    scope_dir = str(scope) if scope is not None else str(cwd)
    kwargs: dict = {
        "block_network": not network,
        "restrict_reads": True,
        "target": scope_dir,
        "output": scope_dir,
        "cwd": str(cwd),
        "env": env,
        "env_caller_filtered": True,
        "caller_label": _LABEL,
        "capture_output": True,
        "text": True,
        "timeout": timeout,
    }
    if network and _RESOLVER_CONFIG.is_file():
        # This helper selects trusted host configuration, never a path
        # supplied by the fetched repository. /etc may contain a symlink
        # into /run, which is private after
        # pivot_root. Bind only the canonical file at its namespace path,
        # read-only, so the existing /etc symlink remains valid.
        resolver = str(_RESOLVER_CONFIG.resolve())
        kwargs["etc_overlay"] = {resolver: resolver}

    if writable_paths:
        kwargs["writable_paths"] = [str(p) for p in writable_paths]

    proc = sandbox_run(
        bind_settings([str(c) for c in cmd], env, extra_env or ()), **kwargs)
    return _raise_if_failed(proc, cmd, check)


def _declared_reads(reads: Sequence[Path]) -> list[str]:
    """Refuse declarations the sandbox would resolve to somewhere else.

    A grant follows symlinks, so a build that replaced its own artifact
    with a link to an operator file would otherwise have that file opened
    for the tool. Links inside a declared directory need no check: their
    targets are readable only if they are declared too.
    """
    declared = []
    for path in map(Path, reads):
        if path.resolve(strict=True) != path:
            msg = (f"{_LABEL}: declared tool input must be an absolute path "
                   f"without symlinks: {path}")
            raise ValueError(msg)
        declared.append(str(path))
    return declared


@contextmanager
def staged_output(final: Path) -> Iterator[Path]:
    """Yield a path in a private directory; move the file to *final* on success.

    A tool may write anywhere in its output directory, so handing it the
    directory of *final* would make neighbouring inputs writable.
    """
    with TemporaryDirectory(prefix=".tool-output-", dir=final.parent) as staging:
        staged = Path(staging) / final.name
        yield staged
        os.replace(staged, final)


def run_tool(
    cmd: list,
    *,
    reads: Sequence[Path],
    output: Path | None = None,
    tool_paths: Sequence[Path] = (),
    cwd: Path | None = None,
    timeout: int,
    check: bool = True,
    input_text: str | None = None,
):
    """Run a RAPTOR-chosen host tool (gcov/nm/llvm-*) over build artifacts.

    ``reads`` lists every file or directory the tool opens, as absolute
    symlink-free paths; pass ``()`` for a tool that only reads stdin. Many
    tools print nothing useful and still exit 0 when an input is hidden,
    so an incomplete list gives a wrong answer rather than an error.
    ``output`` is the only directory the tool may write to (see
    :func:`staged_output`). ``tool_paths`` names the toolchain when it
    lives outside the system directories. Without ``cwd`` the tool runs
    in ``/``. Output is always captured as text.
    """
    from core.sandbox import run as sandbox_run

    kwargs: dict = {
        "block_network": True,
        "restrict_reads": True,
        "readable_paths": _declared_reads(reads),
        "cwd": str(cwd) if cwd is not None else "/",
        "caller_label": _LABEL,
        "capture_output": True,
        "text": True,
        "timeout": timeout,
    }
    if output is not None:
        kwargs["output"] = str(output)
    if tool_paths:
        kwargs["tool_paths"] = [str(p) for p in tool_paths]
    if input_text is not None:
        kwargs["input"] = input_text
    # The sandbox needs a target to build its private filesystem view. An
    # empty one keeps ``reads`` the complete list of visible artifacts.
    with TemporaryDirectory(prefix="raptor-corpus-tool-") as empty:
        proc = sandbox_run([str(c) for c in cmd], target=empty, **kwargs)
    if not check and proc.returncode != 0:
        # These callers parse stdout and would report an empty result.
        logger.warning("%s: %s exited with rc=%s: %s", _LABEL, cmd[0],
                       proc.returncode, (proc.stderr or "")[-500:])
    return _raise_if_failed(proc, cmd, check)
