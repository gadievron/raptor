"""Cargo resolver wrapper.

Runs ``cargo update`` against a temp copy of the project's ``Cargo.toml``
files, reduced to what the resolver needs (see ``_cargo_manifest``), and
``Cargo.lock``, so the user's checkout is untouched, then reads back
the resulting ``Cargo.lock`` as the proposed lockfile.

We intentionally don't pass ``--dry-run`` to the inner ``cargo
update``: Cargo's dry-run mode (added in 1.83) prints the would-be
changes but doesn't write the lockfile, leaving us with no
``proposed_lockfile`` to return. The temp-copy + non-dry-run pattern
mirrors what we do for Go and Bundler — same shape, same threat
model: the resolver runs sandboxed, the operator's tree is
untouched.

Sandbox is critical for Cargo: an attacker-controlled crate could
have a ``build.rs`` that runs at build time. ``cargo update`` itself
doesn't compile crates — it only resolves the dep graph and fetches
metadata — but the registry-loading code path could in principle hit
a Cargo CVE. The sandbox contains both: outbound TCP locked to the
crates.io hosts, FS confined to the temp dir, $HOME hidden.
"""

from __future__ import annotations

import logging
import subprocess
from core.run.scratch import scratch_dir
from pathlib import Path

from . import ResolverResult, _check_tool, _run
from ._cargo_manifest import copy_cargo_manifests
from ._proxy_hosts import _CARGO_ENV_KEYS
from ._safe_io import copy_regular_file, find_manifests, read_regular_bytes

logger = logging.getLogger(__name__)


class CargoResolver:
    """``cargo update`` (in a temp copy) wrapper."""

    # Internal canonical name is ``"Cargo"`` (matches Cargo.toml /
    # Cargo.lock filenames + the rest of SCA's naming pattern). OSV
    # uses ``"crates.io"`` and that translation lives in osv.py at
    # the query boundary; the resolver layer should NOT pre-emptively
    # use the OSV name — doing so causes get_resolver("Cargo") to
    # return None and silently skip Cargo cascade.
    ecosystem = "Cargo"
    CACHE_ENV_KEYS = _CARGO_ENV_KEYS
    CACHE_TOOLS = ("cargo",)
    MANIFEST_FILES = ("Cargo.toml", "Cargo.lock")

    def input_files(self, project_dir: Path) -> tuple[str, ...]:
        return (*self.MANIFEST_FILES, *find_manifests(project_dir, "Cargo.toml"))

    @property
    def proxy_hosts(self) -> list:
        """Egress-proxy hostname allowlist for the cargo subprocess.

        Three-layer resolution: operator override
        (``~/.config/raptor/sca-proxy-hosts.json`` ``"cargo"`` key)
        → calibrated profile → static default
        (``crates.io`` + ``index.crates.io`` + ``static.crates.io``).

        ``index.crates.io`` is the sparse-protocol endpoint used by
        Cargo 1.74+ (default since 1.74); operators on alternate
        registries via ``CARGO_REGISTRIES_*`` should populate the
        override."""
        from ._proxy_hosts import proxy_hosts_for_cargo
        return proxy_hosts_for_cargo()

    def is_available(self) -> bool:
        return _check_tool(["cargo", "--version"])

    def matches(self, project_dir: Path) -> bool:
        return (project_dir / "Cargo.toml").exists()

    def dry_run(
        self, project_dir: Path, *, timeout: int = 120,
    ) -> ResolverResult:
        if not self.is_available():
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=False, available=False,
                error="cargo not found in PATH",
            )
        if not (project_dir / "Cargo.toml").exists():
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=False, available=True,
                error="no Cargo.toml in project",
            )

        # Copy the manifests + lockfile to a temp dir; never mutate the
        # operator's checkout. ``.cargo/config.toml`` and
        # ``rust-toolchain.toml`` are left out: they name programs to run.
        # lstat-gated content copy: the sources sit in the scanned
        # (hostile) directory — symlinks are not followed (a
        # ``Cargo.lock -> ~/.ssh/id_ed25519`` link would otherwise
        # pull operator files into the resolve) and FIFOs are never
        # opened (a blocking open would hang the resolver worker).
        with scratch_dir("raptor-sca-cargo-") as tmp:
            tmp_path = Path(tmp)
            copy_cargo_manifests(project_dir, tmp_path)
            copy_regular_file(project_dir / "Cargo.lock",
                              tmp_path / "Cargo.lock")

            try:
                proc = _run(
                    ["cargo", "update", "--quiet"],
                    cwd=tmp_path, output=tmp_path,
                    timeout=timeout,
                    proxy_hosts=self.proxy_hosts,
                )
            except subprocess.TimeoutExpired:
                return ResolverResult(
                    ecosystem=self.ecosystem,
                    success=False, available=True,
                    error=f"cargo update timed out after {timeout}s",
                )

            raw = (proc.stdout + "\n" + proc.stderr).strip()
            if proc.returncode != 0:
                return ResolverResult(
                    ecosystem=self.ecosystem,
                    success=False, available=True,
                    error=(proc.stderr.strip()
                           or "cargo update exited non-zero"),
                    raw_output=raw,
                )
            lockfile = _read_if_exists(tmp_path / "Cargo.lock")
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=lockfile is not None, available=True,
                error=None if lockfile is not None else "resolver produced no readable regular lockfile within the byte budget",
                proposed_lockfile=lockfile,
                raw_output=raw,
            )


def _read_if_exists(p: Path) -> bytes | None:
    return read_regular_bytes(p)


__all__ = ["CargoResolver"]
