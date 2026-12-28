"""Yarn resolver wrapper.

Yarn ships in two incompatible flavours:

  - **Classic (1.x)** — invoked as ``yarn install --ignore-scripts
    --no-bin-links``. Reads ``package.json`` + writes ``yarn.lock``. It has
    no lockfile-only mode: packages are unpacked in the scratch folder.
  - **Berry (2.x+)** — invoked as ``yarn install --mode=update-lockfile``.
    Same artefacts but a different lockfile format (``YAML`` instead of
    the v1 custom dialect). It fetches packages for their checksums, so
    its cache must be writable, and it knows a proxy only from its own
    configuration file.

We detect the major version once via ``yarn --version`` and pick the
right flag set. Both paths run with scripts disabled (defence in depth
on top of the sandbox). The project's ``.yarnrc`` / ``.yarnrc.yml`` are
not copied: ``yarn-path`` and ``plugins`` there name code to run.

Selection: ``YarnResolver`` matches any project with ``yarn.lock`` —
even when ``package.json`` is also present, the lockfile is the
authoritative signal that yarn is the project's tool of choice.
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
from core.run.scratch import scratch_dir
from pathlib import Path

from . import ResolverResult, _check_tool, _run
from ._package_json import copy_package_json
from ._proxy_hosts import _YARN_ENV_KEYS
from ._safe_io import copy_regular_file, read_regular_bytes

logger = logging.getLogger(__name__)

# Classic measures its own memory at start, from /proc/self, which the
# sandbox denies beside a live key.
#
# Berry runs the script an ``exec:`` dependency names, whatever
# ``enableScripts`` says, and the copied yarn.lock can be one. Neither
# generation needs a child process to resolve registry packages.
_NODE_SHIM = """\
process.memoryUsage = () => ({rss: 0, heapTotal: 0, heapUsed: 0});
const children = require("child_process");
for (const name of ["spawn", "spawnSync", "exec", "execSync", "execFile",
                    "execFileSync", "fork"])
  children[name] = () => {
    throw new Error("RAPTOR does not let Yarn start other programs");
  };
"""
# Berry reads this; Classic does not. The sandbox sets the variables.
_BERRY_CONFIG = """\
httpProxy: "${HTTP_PROXY:-}"
httpsProxy: "${HTTPS_PROXY:-}"
enableScripts: false
enableTelemetry: false
"""


class YarnResolver:
    """``yarn install`` wrapper (classic + Berry)."""

    ecosystem = "npm"
    CACHE_ENV_KEYS = _YARN_ENV_KEYS
    CACHE_TOOLS = ("yarn",)
    MANIFEST_FILES = ("package.json", "yarn.lock")
    @property
    def proxy_hosts(self) -> list:
        """Egress-proxy hostname allowlist for yarn.
        Override (`"yarn"` key) → calibrate (`yarn --version`,
        cache-keyed on `YARN_REGISTRY` (yarn 1) +
        `YARN_NPM_REGISTRY_SERVER` (yarn 2+)) → static default
        (`registry.yarnpkg.com` + `registry.npmjs.org`).

        Berry projects switching the registry via `.yarnrc.yml`
        without an env override will hit a proxy refusal at
        cascade time — the right failure mode (reveals an
        unallowed source)."""
        from ._proxy_hosts import proxy_hosts_for_yarn
        return proxy_hosts_for_yarn()

    def is_available(self) -> bool:
        return _check_tool(["yarn", "--version"])

    def matches(self, project_dir: Path) -> bool:
        return (project_dir / "yarn.lock").exists()

    def dry_run(
        self, project_dir: Path, *, timeout: int = 120,
    ) -> ResolverResult:
        if not self.is_available():
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=False, available=False,
                error="yarn not found in PATH",
            )
        if not (project_dir / "package.json").exists():
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=False, available=True,
                error="no package.json in project",
            )

        major = _detect_major_version()
        if major is None or major <= 1:
            cmd = ["yarn", "install",
                   "--ignore-scripts", "--no-bin-links",
                   # RAPTOR's Node version and platform are not the project's.
                   "--ignore-engines", "--ignore-platform",
                   "--non-interactive"]
        else:
            cmd = ["yarn", "install", "--mode=update-lockfile"]

        # Berry (2.x+) removed --ignore-scripts; the equivalent is the
        # YARN_ENABLE_SCRIPTS env var.  Set it unconditionally — harmless
        # on classic (ignores unknown env), load-bearing on Berry.
        yarn_env: dict[str, str] = {}
        yarn_env["YARN_ENABLE_SCRIPTS"] = "false"
        yarn_env["YARN_IGNORE_PATH"] = "1"

        # Copy manifest files into a writable tempdir — the sandbox
        # only allows writes to the output dir and /tmp, not cwd.
        with scratch_dir("raptor-sca-yarn-") as tmp:
            tmp_path = Path(tmp)
            # lstat-gated, size-bounded copies — a symlinked or
            # special-file manifest in the scanned (hostile) tree is
            # refused instead of followed / opened.
            copy_package_json(project_dir / "package.json",
                              tmp_path / "package.json")
            if (not copy_regular_file(project_dir / "yarn.lock",
                                      tmp_path / "yarn.lock")
                    and major is not None and major > 1):
                # Berry takes a folder without one for a part of another
                # project.
                (tmp_path / "yarn.lock").touch()
            (tmp_path / "raptor-node.js").write_text(
                _NODE_SHIM, encoding="utf-8")
            yarn_env["NODE_OPTIONS"] = "--require=./raptor-node.js"
            (tmp_path / ".yarnrc.yml").write_text(
                _BERRY_CONFIG, encoding="utf-8")

            try:
                proc = _run(
                    cmd,
                    cwd=tmp_path, output=tmp_path,
                    timeout=timeout,
                    proxy_hosts=self.proxy_hosts,
                    settings=yarn_env,
                )
            except subprocess.TimeoutExpired:
                return ResolverResult(
                    ecosystem=self.ecosystem,
                    success=False, available=True,
                    error=f"yarn install timed out after {timeout}s",
                )

            raw = (proc.stdout + "\n" + proc.stderr).strip()
            if proc.returncode != 0:
                return ResolverResult(
                    ecosystem=self.ecosystem,
                    success=False, available=True,
                    # Berry reports on stdout.
                    error=(proc.stderr.strip() or proc.stdout.strip()
                           or "yarn install exited non-zero"),
                    raw_output=raw,
                )
            lockfile = _read_if_exists(tmp_path / "yarn.lock")
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=lockfile is not None, available=True,
                error=None if lockfile is not None else "resolver produced no readable regular lockfile within the byte budget",
                proposed_lockfile=lockfile,
                lockfile_name="yarn.lock",
                raw_output=raw,
            )


def _detect_major_version() -> int | None:
    """Return Yarn's major version, or None if it can't be parsed."""
    try:
        # Sanitised env (the codeql version-probe idiom): yarn is a
        # node launcher and honours NODE_OPTIONS from the shell.
        from core.security.env_sanitisation import safe_subprocess_env
        proc = subprocess.run(
            ["yarn", "--version"],
            capture_output=True, text=True, timeout=60, cwd=os.sep,
            # Yarn honours project yarn-path even for --version.
            env=safe_subprocess_env(strip_target_markers=True),
        )
    except (FileNotFoundError, subprocess.SubprocessError, OSError):
        return None
    m = re.match(r"\s*(\d+)\.", proc.stdout)
    if m is None:
        return None
    try:
        return int(m.group(1))
    except ValueError:
        return None


def _read_if_exists(p: Path) -> bytes | None:
    return read_regular_bytes(p)


__all__ = ["YarnResolver"]
