"""Poetry resolver wrapper.

Runs ``poetry lock`` to re-resolve the existing ``pyproject.toml`` against
the current set of compatible versions, keeping what a present
``poetry.lock`` already has (``--no-update`` in Poetry 1, the default in
Poetry 2).

For a package that has no wheel Poetry builds its metadata, which runs the
package's build backend. No option turns that off. Poetry is therefore
started through its own Python with that one function replaced by a
refusal; a Poetry version without the function is not run.

Selection: matches any project whose ``pyproject.toml`` declares
``[tool.poetry]``. A pyproject.toml with only PEP 621 ``[project]``
metadata is left to ``PipResolver`` since it's not a Poetry project.
"""

from __future__ import annotations

import logging
import shlex
import shutil
import subprocess
from core.run.scratch import scratch_dir
from pathlib import Path

from . import ResolverResult, _check_tool, _run
from ._proxy_hosts import _POETRY_ENV_KEYS
from ._safe_io import copy_regular_file, read_regular_bytes, read_regular_text

logger = logging.getLogger(__name__)

_LOCK_PROGRAM = """
import sys
from poetry.__version__ import __version__
from poetry.inspection import info

if not callable(getattr(info, "get_pep517_metadata", None)):
    sys.exit("this Poetry version cannot be kept from running build backends")

# Poetry goes on without a word when the package's own metadata only lacks
# the list of requirements: write down each refusal.
def refuse(path, *args, **kwargs):
    with open("raptor-refused", "a") as fh:
        print(ascii(getattr(path, "name", path))[1:-1][:100], file=fh)
    raise info.PackageInfoError(
        path, "it has no wheel, and RAPTOR does not run build backends")

info.get_pep517_metadata = refuse
from poetry.console.application import main

keep = ["--no-update"] if int(__version__.split(".")[0]) < 2 else []
sys.argv = ["poetry", "lock", *keep, "--no-interaction", "--no-plugins"]
sys.exit(main())
"""


def _poetry_python() -> list[str] | None:
    """The interpreter Poetry's own launcher names, or None."""
    launcher = shutil.which("poetry")
    if launcher is None:
        return None
    try:
        with open(launcher, "rb") as fh:
            head = fh.read(4096).decode("utf-8", errors="replace").split("\n")  # line-model: shlex drops a trailing CR
    except OSError:
        return None
    if not head[0].startswith("#!"):
        return None
    try:
        words = shlex.split(head[0][2:])
        # pip's form for an interpreter path that is long or has a space:
        #   #!/bin/sh
        #   '''exec' "/path/python" "$0" "$@"
        if words == ["/bin/sh"] and len(head) > 1 and "exec" in head[1]:
            words = shlex.split(head[1].partition("exec'")[2])[:1]
    except ValueError:
        return None
    if words[:1] == ["/usr/bin/env"]:
        words = words[1:2]
    if not words or "python" not in Path(words[0]).name:
        return None
    return words[:1]


class PoetryResolver:
    """``poetry lock`` wrapper."""

    ecosystem = "PyPI"
    CACHE_ENV_KEYS = _POETRY_ENV_KEYS
    CACHE_TOOLS = ("poetry",)
    MANIFEST_FILES = ("pyproject.toml", "poetry.lock")
    @property
    def proxy_hosts(self) -> list:
        """Egress-proxy hostname allowlist for poetry.
        Override (`"poetry"` key) → calibrate (`poetry --version`,
        cache-keyed on `POETRY_REPOSITORIES_PRIMARY_URL` /
        `PIP_INDEX_URL`) → static default (`pypi.org` +
        `files.pythonhosted.org`)."""
        from ._proxy_hosts import proxy_hosts_for_poetry
        return proxy_hosts_for_poetry()

    def is_available(self) -> bool:
        return _check_tool(["poetry", "--version"])

    def matches(self, project_dir: Path) -> bool:
        # The path lives in the scanned (hostile) directory — an
        # lstat-gated, bounded read so a symlinked pyproject.toml
        # can't steer the probe at operator files and a FIFO can't
        # hang it.
        text = read_regular_text(project_dir / "pyproject.toml")
        if text is None:
            return False
        # Cheap text check — no need to TOML-parse just to detect a
        # Poetry project. ``[tool.poetry]`` is unambiguous and
        # case-sensitive in TOML.
        return "[tool.poetry]" in text

    def dry_run(
        self, project_dir: Path, *, timeout: int = 120,
    ) -> ResolverResult:
        if not self.is_available():
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=False, available=False,
                error="poetry not found in PATH",
            )
        if not (project_dir / "pyproject.toml").exists():
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=False, available=True,
                error="no pyproject.toml in project",
            )

        python = _poetry_python()
        if python is None:
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=False, available=True,
                error="cannot tell which Python runs the installed poetry",
            )

        # Copy manifest files into a writable tempdir — the sandbox
        # only allows writes to the output dir and /tmp, not cwd.
        # lstat-gated content copy: the sources sit in the scanned
        # (hostile) directory, so symlinks are not followed and
        # FIFOs are never opened (a follow-happy copy would leak
        # operator files into the resolve, or hang on a FIFO).
        with scratch_dir("raptor-sca-poetry-") as tmp:
            tmp_path = Path(tmp)
            for fname in ("pyproject.toml", "poetry.lock"):
                copy_regular_file(project_dir / fname, tmp_path / fname)

            try:
                proc = _run(
                    [*python, "-I", "-c", _LOCK_PROGRAM],
                    cwd=tmp_path, output=tmp_path,
                    timeout=timeout,
                    proxy_hosts=self.proxy_hosts,
                    # Locking needs no environment, and RAPTOR's Python
                    # need not be one the project accepts.
                    settings={"POETRY_VIRTUALENVS_CREATE": "false"},
                )
            except subprocess.TimeoutExpired:
                return ResolverResult(
                    ecosystem=self.ecosystem,
                    success=False, available=True,
                    error=f"poetry lock timed out after {timeout}s",
                )

            raw = (proc.stdout + "\n" + proc.stderr).strip()
            if proc.returncode != 0:
                return ResolverResult(
                    ecosystem=self.ecosystem,
                    success=False, available=True,
                    error=(proc.stderr.strip() or proc.stdout.strip()
                           or "poetry lock exited non-zero"),
                    raw_output=raw,
                )
            lockfile = _read_if_exists(tmp_path / "poetry.lock")
            refused = (_read_if_exists(tmp_path / "raptor-refused") or b"")
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=lockfile is not None, available=True,
                error=None if lockfile is not None else "resolver produced no readable regular lockfile within the byte budget",
                proposed_lockfile=lockfile,
                lockfile_name="poetry.lock",
                unresolved=tuple(
                    f"requirements of {name} (no wheel)" for name in dict.fromkeys(
                        refused.decode("ascii", "replace").splitlines())),
                raw_output=raw,
            )


def _read_if_exists(p: Path) -> bytes | None:
    return read_regular_bytes(p)


__all__ = ["PoetryResolver"]
