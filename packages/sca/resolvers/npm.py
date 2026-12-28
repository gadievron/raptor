"""npm resolver wrapper.

Runs ``npm install --package-lock-only --ignore-scripts`` on a scratch
copy of the project's manifest. ``--package-lock-only`` resolves from
registry metadata and writes ``package-lock.json`` without installing
anything; we read that file back as the result. ``--dry-run`` must not be
added: npm then writes no lockfile either.

``--ignore-scripts`` is **always** set, and the copy has no scripts to
begin with (see ``_package_json``). The project's ``.npmrc`` is not copied.
"""

from __future__ import annotations

import logging
import subprocess
from core.run.scratch import scratch_dir
from pathlib import Path

from . import ResolverResult, _check_tool, _run
from ._package_json import copy_package_json
from ._proxy_hosts import _NPM_ENV_KEYS
from ._safe_io import copy_regular_file, read_regular_bytes

logger = logging.getLogger(__name__)


class NpmResolver:
    """``npm install --package-lock-only`` wrapper."""

    ecosystem = "npm"
    # Files the resolver-cache wrapper hashes to key memoisation.
    # See ``_cache.py``. Order doesn't matter — hash sorts by path.
    CACHE_ENV_KEYS = _NPM_ENV_KEYS
    CACHE_TOOLS = ("npm",)
    MANIFEST_FILES = ("package.json", "package-lock.json")
    @property
    def proxy_hosts(self) -> list:
        """Egress-proxy hostname allowlist for the npm subprocess.

        Three-layer resolution: operator override
        (``~/.config/raptor/sca-proxy-hosts.json`` ``"npm"`` key) →
        calibrated profile (cache-keyed on ``NPM_CONFIG_REGISTRY``)
        → static default (``registry.npmjs.org``).

        Custom-registry projects should add their host via the
        override config; the cascade validation surfaces the gap as
        a proxy refusal otherwise."""
        from ._proxy_hosts import proxy_hosts_for_npm
        return proxy_hosts_for_npm()

    def is_available(self) -> bool:
        return _check_tool(["npm", "--version"])

    def matches(self, project_dir: Path) -> bool:
        # npm is the fallback resolver for the npm ecosystem — it
        # matches any project with a package.json. yarn/pnpm are
        # registered before npm in the resolver list, so when their
        # tool-specific lockfiles are present they win the selection.
        return (project_dir / "package.json").exists()

    def dry_run(
        self, project_dir: Path, *, timeout: int = 120,
    ) -> ResolverResult:
        if not self.is_available():
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=False, available=False,
                error="npm not found in PATH",
            )
        if not (project_dir / "package.json").exists():
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=False, available=True,
                error="no package.json in project",
            )

        # Copy manifest files into a writable tempdir — the sandbox
        # only allows writes to the output dir and /tmp, not cwd.
        with scratch_dir("raptor-sca-npm-") as tmp:
            tmp_path = Path(tmp)
            # lstat-gated, size-bounded copies — a symlinked or
            # special-file manifest in the scanned (hostile) tree is
            # refused instead of followed / opened.
            copy_package_json(project_dir / "package.json",
                              tmp_path / "package.json")
            copy_regular_file(project_dir / "package-lock.json",
                              tmp_path / "package-lock.json")

            try:
                proc = _run(
                    ["npm", "install", "--package-lock-only",
                      "--ignore-scripts", "--no-audit", "--no-fund",
                      # Cap per-origin sockets well under the sandbox
                      # egress proxy's tunnel limit.
                      "--maxsockets=8"],
                    cwd=tmp_path, output=tmp_path,
                    timeout=timeout,
                    proxy_hosts=self.proxy_hosts,
                )
            except subprocess.TimeoutExpired:
                return ResolverResult(
                    ecosystem=self.ecosystem,
                    success=False, available=True,
                    error=f"npm install timed out after {timeout}s",
                )

            raw = (proc.stdout + "\n" + proc.stderr).strip()
            if proc.returncode != 0:
                return ResolverResult(
                    ecosystem=self.ecosystem,
                    success=False, available=True,
                    error=(proc.stderr.strip()
                            or "npm install exited non-zero"),
                    raw_output=raw,
                )
            lockfile = _read_if_exists(tmp_path / "package-lock.json")
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=lockfile is not None, available=True,
                error=None if lockfile is not None else "resolver produced no readable regular lockfile within the byte budget",
                proposed_lockfile=lockfile,
                raw_output=raw,
            )


def _read_if_exists(p: Path) -> bytes | None:
    return read_regular_bytes(p)


__all__ = ["NpmResolver"]
