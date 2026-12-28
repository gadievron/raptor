"""Go module resolver wrapper.

Runs ``go list -m all`` against a temporary copy of the project's go.mod /
go.sum files and returns the build list: the one version of every module
that Go selects. It is written as a go.mod with one ``require`` per module,
replacements applied, so the ordinary go.mod parser reads it.

Not ``go mod tidy`` + go.sum: tidy drops every requirement it finds no
import for (all of them when there are no Go files), exits 0 for modules it
could not load when told to go on, and go.sum also lists the versions Go
looked at and did not select.

Go fetches metadata via the module proxy (``proxy.golang.org`` by default)
— no install hooks, no script execution. ``GOTOOLCHAIN=local`` keeps a
``toolchain`` line in the project from making Go download and start another
Go version.
"""

from __future__ import annotations

import logging
import subprocess
from core.run.scratch import scratch_dir
from pathlib import Path

from . import ResolverResult, _check_tool, _run
from ._proxy_hosts import _GOMOD_ENV_KEYS
from ._safe_io import copy_manifests, copy_regular_file, find_manifests

logger = logging.getLogger(__name__)

# Path, version and what replaces them, one module per line.
_LIST_FORMAT = (
    "{{if not .Main}}{{with .Replace}}{{if .Version}}{{.Path}} {{.Version}}{{end}}"
    "{{else}}{{.Path}} {{.Version}}{{end}}{{end}}"
)


def _build_list(output: str) -> bytes:
    """The ``go list`` output as a go.mod. A local replacement has no
    version and gives an empty line: the project's own code, not a package
    (its path is free text, so it must not get here)."""
    rows = [fields for fields in map(str.split, output.splitlines())
            if len(fields) == 2]
    return "".join(
        ["module raptor.invalid/build-list\n", "require (\n",
         *(f"\t{path} {version} // indirect\n" for path, version in rows),
         ")\n"]).encode()


class GoResolver:
    """``go list -m all`` (in a temp copy) wrapper."""

    ecosystem = "Go"
    CACHE_ENV_KEYS = _GOMOD_ENV_KEYS
    CACHE_TOOLS = ("go",)
    MANIFEST_FILES = ("go.mod", "go.sum")

    def input_files(self, project_dir: Path) -> tuple[str, ...]:
        return (*self.MANIFEST_FILES, *find_manifests(project_dir, "go.mod"))

    @property
    def proxy_hosts(self) -> list:
        """Egress-proxy hostname allowlist for the go subprocess.

        Three-layer resolution: operator override
        (``~/.config/raptor/sca-proxy-hosts.json`` ``"gomod"`` key)
        → calibrated profile (cache-keyed on ``GOPROXY`` /
        ``GOSUMDB`` / ``GOPRIVATE``) → static default
        (``proxy.golang.org`` + ``sum.golang.org``).

        A target with ``GOPROXY=direct`` or a private proxy surfaces
        as a proxy refusal until the host is added to the override
        — preferred over silently widening the default."""
        from ._proxy_hosts import proxy_hosts_for_gomod
        return proxy_hosts_for_gomod()

    def is_available(self) -> bool:
        return _check_tool(["go", "version"])

    def matches(self, project_dir: Path) -> bool:
        return (project_dir / "go.mod").exists()

    def dry_run(
        self, project_dir: Path, *, timeout: int = 120,
    ) -> ResolverResult:
        if not self.is_available():
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=False, available=False,
                error="go not found in PATH",
            )
        if not (project_dir / "go.mod").exists():
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=False, available=True,
                error="no go.mod in project",
            )

        # Local ``replace`` targets inside the project need their go.mod.
        with scratch_dir("raptor-sca-go-") as tmp:
            tmp_path = Path(tmp)
            # lstat-gated, size-bounded copies — a symlinked or
            # special-file manifest in the scanned (hostile) tree is
            # refused instead of followed / opened.
            copy_manifests(project_dir, tmp_path, "go.mod")
            copy_regular_file(project_dir / "go.sum", tmp_path / "go.sum")

            try:
                proc = _run(
                    ["go", "list", "-m", "-f", _LIST_FORMAT, "all"],
                    cwd=tmp_path, output=tmp_path,
                    timeout=timeout,
                    proxy_hosts=self.proxy_hosts,
                    settings={
                        "GOFLAGS": "-mod=mod", "GOTOOLCHAIN": "local",
                        "GOWORK": "off",
                        # Modules come from the module proxy, never through
                        # a VCS program.
                        "GOVCS": "*:off"},
                )
            except subprocess.TimeoutExpired:
                return ResolverResult(
                    ecosystem=self.ecosystem,
                    success=False, available=True,
                    error=f"go list timed out after {timeout}s",
                )

            raw = (proc.stdout + "\n" + proc.stderr).strip()
            if proc.returncode != 0:
                return ResolverResult(
                    ecosystem=self.ecosystem,
                    success=False, available=True,
                    error=(proc.stderr.strip()
                            or "go list exited non-zero"),
                    raw_output=raw,
                )
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=True, available=True,
                proposed_lockfile=_build_list(proc.stdout),
                raw_output=raw,
                lockfile_name="go.mod",
            )


__all__ = ["GoResolver"]
