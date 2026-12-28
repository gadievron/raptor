"""Composer resolver wrapper.

Runs ``composer update --no-install --no-interaction`` against a copy of
the project's ``composer.json``. ``--no-install`` re-resolves and
writes ``composer.lock`` without populating ``vendor/``;
``--no-interaction`` keeps the subprocess non-blocking.

``--no-scripts`` and ``--no-plugins`` are **always** set — composer
runs the root package's script events (``pre-update-cmd``,
``post-update-cmd``, ...) and loads composer plugins on ``update``
even with ``--no-install``, so scripts/plugins are explicitly
disabled to keep resolution metadata-only. PHP extensions and an upper
limit on the PHP version are not checked: they describe the project's
machine, not RAPTOR's. Composer's own refusal of packages with advisories
is off: those are the packages /sca has to find. The sandbox remains
defence-in-depth: outbound TCP locked to Packagist + the public
composer mirror.
"""

from __future__ import annotations

import logging
import subprocess
from core.run.scratch import scratch_dir
from pathlib import Path

from . import ResolverResult, _check_tool, _run
from ._proxy_hosts import _COMPOSER_ENV_KEYS
from ._safe_io import copy_regular_file, read_regular_bytes

logger = logging.getLogger(__name__)


class ComposerResolver:
    """``composer update --no-install`` wrapper."""

    ecosystem = "Packagist"
    CACHE_ENV_KEYS = _COMPOSER_ENV_KEYS
    CACHE_TOOLS = ("composer",)
    MANIFEST_FILES = ("composer.json", "composer.lock")
    @property
    def proxy_hosts(self) -> list:
        """Egress-proxy hostname allowlist for composer.
        Override (`"composer"` key) → calibrate (`composer
        --version`, cache-keyed on `COMPOSER`/`COMPOSER_HOME`) →
        static default (`repo.packagist.org` + `packagist.org`)."""
        from ._proxy_hosts import proxy_hosts_for_composer
        return proxy_hosts_for_composer()

    def is_available(self) -> bool:
        return _check_tool(["composer", "--version"])

    def matches(self, project_dir: Path) -> bool:
        return (project_dir / "composer.json").exists()

    def dry_run(
        self, project_dir: Path, *, timeout: int = 120,
    ) -> ResolverResult:
        if not self.is_available():
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=False, available=False,
                error="composer not found in PATH",
            )
        if not (project_dir / "composer.json").exists():
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=False, available=True,
                error="no composer.json in project",
            )

        # ``composer update --lock`` writes composer.lock in-place;
        # use a temp copy so the operator's checkout is untouched.
        with scratch_dir("raptor-sca-composer-") as tmp:
            tmp_path = Path(tmp)
            # lstat-gated, size-bounded copies — a symlinked or
            # special-file manifest in the scanned (hostile) tree is
            # refused instead of followed / opened.
            for fname in ("composer.json", "composer.lock"):
                copy_regular_file(project_dir / fname, tmp_path / fname)

            try:
                proc = _run(
                    ["composer", "update",
                     "--no-install", "--no-interaction",
                     "--no-progress",
                     # Root-package script events + plugins still run
                     # on ``update`` regardless of ``--no-install`` —
                     # disable both so resolution stays metadata-only.
                     "--no-scripts", "--no-plugins",
                     "--ignore-platform-req=ext-*",
                     "--ignore-platform-req=lib-*",
                     "--ignore-platform-req=php+"],
                    cwd=tmp_path, output=tmp_path,
                    timeout=timeout,
                    proxy_hosts=self.proxy_hosts,
                    # Variables, not flags: older versions stop at unknown
                    # flags.
                    settings={"COMPOSER_NO_AUDIT": "1",
                              "COMPOSER_NO_BLOCKING": "1",
                              "COMPOSER_NO_SECURITY_BLOCKING": "1"},
                )
            except subprocess.TimeoutExpired:
                return ResolverResult(
                    ecosystem=self.ecosystem,
                    success=False, available=True,
                    error=f"composer update timed out after {timeout}s",
                )

            raw = (proc.stdout + "\n" + proc.stderr).strip()
            if proc.returncode != 0:
                return ResolverResult(
                    ecosystem=self.ecosystem,
                    success=False, available=True,
                    error=(proc.stderr.strip()
                           or "composer update exited non-zero"),
                    raw_output=raw,
                )
            lockfile = _read_if_exists(tmp_path / "composer.lock")
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=lockfile is not None, available=True,
                error=None if lockfile is not None else "resolver produced no readable regular lockfile within the byte budget",
                proposed_lockfile=lockfile,
                raw_output=raw,
            )


def _read_if_exists(p: Path) -> bytes | None:
    return read_regular_bytes(p)


__all__ = ["ComposerResolver"]
