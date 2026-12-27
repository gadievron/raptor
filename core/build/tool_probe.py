"""Run a fixed build-tool probe (``mvn --version``) beside a live credential.

`run_trusted` never restricts reads, so an existing models config refuses it.
`core.sandbox.probe_run.run_probe` serves tools in system directories. Build
tools are often installed elsewhere (/opt, SDKMAN, nvm, pyenv), and a launcher
that cannot read its own installation fails, which would misreport an
installed tool as missing. Grant exactly those installations.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

__all__ = ["run_tool_probe", "tool_install_paths"]

# Interpreters the launcher scripts look up on PATH.
_COMPANIONS = {
    "mvn": ("java",), "gradle": ("java",), "ant": ("java",),
    "npm": ("node",), "yarn": ("node",), "pnpm": ("node",),
    "bundle": ("ruby",), "rake": ("ruby",),
}
# Shared per-user prefixes that also hold credentials or unrelated data.
_SHARED_HOME_PREFIXES = (".local", ".cargo")


def _install_root(directory: Path) -> Path | None:
    """The prefix owning a ``bin`` or ``shims`` directory, if safe to grant."""
    if directory.name not in ("bin", "shims"):
        return None
    from core.sandbox.python_paths import _home_roots, _under_system_prefix

    root = directory.parent
    if root == Path(os.sep) or _under_system_prefix(str(root)):
        return None
    for home in _home_roots():
        if (root == home or root in home.parents
                or any(root == home / name for name in _SHARED_HOME_PREFIXES)):
            return None
    return root


def tool_install_paths(tool: str, search_path: str | None = None) -> list:
    """Read-only grants *tool* and its interpreter need; never a whole HOME."""
    from core.sandbox.python_paths import python_tool_paths

    selected = [tool]
    for name in _COMPANIONS.get(os.path.basename(tool), ()):
        found = shutil.which(name, path=search_path)
        if found is not None and os.path.isabs(found):
            selected.append(found)
    paths: list = []
    for executable in selected:
        candidates = list(python_tool_paths(executable))
        launcher = Path(executable)
        resolved = launcher.resolve()
        # A pyenv-style shim runs its manager, found beside the shims.
        directories = [resolved.parent]
        if launcher.parent.name == "shims":
            directories.append(launcher.parent)
        candidates.extend(
            str(root) for directory in directories
            if (root := _install_root(directory)) is not None)
        paths.extend(path for path in candidates if path not in paths)
    return paths


def run_tool_probe(argv: list[str], *, tool: str, timeout: float,
                   cwd: str = os.sep, search_path: str | None = None,
                   home: str | None = None,
                   home_reads: tuple[str, ...] = (),
                   ) -> subprocess.CompletedProcess:
    """Run *argv* as the already resolved *tool* and capture bytes.

    The command line must be fixed by RAPTOR, never target-derived, and *cwd*
    must stay outside the scanned repository. On Linux the child gets no
    network, a throwaway HOME, and reads limited to system directories and the
    tool's installation. *home* keeps that HOME value instead, for tools that
    report paths under it, with only *home_reads* readable there. Other
    platforms keep `run_trusted`.
    """
    from core.sandbox import run, run_trusted

    if sys.platform != "linux":
        return run_trusted(argv, stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=timeout, cwd=cwd)
    if not os.path.isabs(tool):
        # A relative PATH entry could name a file in the scanned repository.
        raise FileNotFoundError(f"{tool}: not an absolute tool path")
    options: dict = {"fake_home": True}
    grants = tool_install_paths(tool, search_path)
    if home is not None:
        from core.config import RaptorConfig
        options = {"env": {**RaptorConfig.get_safe_env(), "HOME": home},
                   "env_caller_filtered": True}
        grants.extend(path for path in home_reads if path not in grants)
    with tempfile.TemporaryDirectory(prefix="raptor-probe-") as scratch:
        return run([tool, *argv[1:]], target=scratch, output=scratch, cwd=cwd,
                   block_network=True, restrict_reads=True,
                   tool_paths=grants or None, stdin=subprocess.DEVNULL,
                   capture_output=True, timeout=timeout,
                   caller_label="build-tool-probe", **options)
