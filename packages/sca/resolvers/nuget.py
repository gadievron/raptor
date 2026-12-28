"""NuGet resolver wrapper.

Runs ``dotnet restore --use-lock-file --force-evaluate --no-cache`` and
reads back ``packages.lock.json``, NuGet's optional lockfile.

An MSBuild project is a program: ``restore`` evaluates it and runs targets
hooked to it, and a project SDK, ``Directory.Build.props`` or
``NuGet.config`` can bring in more code. None of them is given to the
tool. We write a new project with the target frameworks and the literal
package references of the original, versions from
``Directory.Packages.props`` included. References that use MSBuild
expressions are reported as unresolved.

Sandbox: outbound TCP locked to api.nuget.org + nuget.org, $HOME hidden,
FS confined.
"""

from __future__ import annotations

import logging
import re
import subprocess
from core.run.scratch import scratch_dir
from pathlib import Path

from . import ResolverResult, _check_tool, _run
from ._proxy_hosts import _NUGET_ENV_KEYS
from ._safe_io import copy_regular_file, read_regular_bytes

logger = logging.getLogger(__name__)

# NuGet's one-time migration takes a named mutex, which .NET cannot create
# in the sandbox. A fresh home has nothing to migrate, so mark it as done.
_START = (
    'd="${XDG_DATA_HOME:-$HOME/.local/share}/NuGet/Migrations"; '
    'mkdir -p "$d" && : > "$d/1" && exec "$0" "$@"')
_PROJECT_PATTERNS = ("*.csproj", "*.fsproj", "*.vbproj")
# A target framework, package id, version or version range. In particular
# no ``$(...)``, ``@(...)`` or ``%(...)``: MSBuild would evaluate those.
_FRAMEWORK_RE = re.compile(r"[A-Za-z0-9.\-]{1,64}")
_ID_RE = re.compile(r"[A-Za-z0-9_.\-]{1,100}")
_VERSION_RE = re.compile(r"[A-Za-z0-9.\-+*,\[\]() ]{1,128}")


def _references(root, project_dir: Path) -> list[tuple[str, str]]:
    """``(package, version)`` as written, central versions filled in."""
    from ..parsers import nuget as parser
    central, everywhere = parser._resolve_cpm_chain(project_dir)
    found = []
    for el in parser._findall_pkgref(root):
        name = el.get("Include")
        if not name:
            continue
        child = parser._find_child(el, "Version")
        version = (el.get("Version")
                   or (child.text if child is not None else None)
                   or el.get("VersionOverride")
                   or central.get(name.lower(), ("",))[0] or "")
        if not version and parser._is_shared_framework_ref(name):
            continue
        found.append((name.strip(), version.strip()))
    return found + [(pkg.name, pkg.version) for pkg in everywhere]


def literal_project(text: str, project_dir: Path) -> tuple[str, tuple[str, ...]]:
    """A project with only the literal frameworks and package references of
    ``text``, and the names of the references left out. Raises
    ``ValueError`` when nothing can be taken from it."""
    from ..parsers import nuget as parser
    if not parser._AVAILABLE:
        raise ValueError("'defusedxml' is not installed")
    try:
        root = parser._safe_fromstring(text)
    except (parser._ET.ParseError, *parser.PARSE_ESCAPE_ERRORS) as e:  # type: ignore[misc]  # defused XML refusals are ValueError subclasses
        raise ValueError(f"project file is not readable XML: {e}") from e
    frameworks = parser._extract_target_frameworks(root)
    if not frameworks or not all(map(_FRAMEWORK_RE.fullmatch, frameworks)):
        raise ValueError("project file names no literal target framework")
    references: dict[str, str] = {}
    skipped: list[str] = []
    for name, version in _references(root, project_dir):
        if not (_ID_RE.fullmatch(name) and _VERSION_RE.fullmatch(version)):
            skipped.append(name[:100])
            continue
        line = f'<PackageReference Include="{name}" Version="{version}" />'
        if references.setdefault(name.lower(), line) != line:
            # Usually one version per target framework; only one fits here.
            skipped.append(f"{name} {version}")
    return (
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
        f"<TargetFrameworks>{';'.join(frameworks)}</TargetFrameworks>"
        "<EnableWindowsTargeting>true</EnableWindowsTargeting>"
        "<NuGetAudit>false</NuGetAudit>"
        "</PropertyGroup><ItemGroup>" + "".join(references.values())
        + "</ItemGroup></Project>\n"), tuple(skipped)


class NugetResolver:
    """``dotnet restore`` wrapper."""

    ecosystem = "NuGet"
    CACHE_ENV_KEYS = _NUGET_ENV_KEYS
    CACHE_TOOLS = ("dotnet",)
    MANIFEST_FILES = ("packages.lock.json",)

    def input_files(self, project_dir: Path) -> tuple[str, ...]:
        if any((folder / "Directory.Packages.props").exists()
               for folder in (project_dir, *project_dir.resolve().parents)):
            return ()     # versions from a chain of files: do not cache
        return (*self.MANIFEST_FILES, *(p.name for pattern in (*_PROJECT_PATTERNS, "*.sln")
                                       for p in sorted(project_dir.glob(pattern))))

    @property
    def proxy_hosts(self) -> list:
        """Egress-proxy hostname allowlist for nuget.
        Override (`"nuget"` key) → calibrate (`dotnet --version`,
        cache-keyed on `NUGET_PACKAGES`) → static default
        (`api.nuget.org` + `nuget.org`)."""
        from ._proxy_hosts import proxy_hosts_for_nuget
        return proxy_hosts_for_nuget()

    def is_available(self) -> bool:
        return _check_tool(["dotnet", "--version"])

    def matches(self, project_dir: Path) -> bool:
        # Detect any of the .NET project-file shapes. ``rglob`` is
        # bounded by ``project_dir`` so this stays cheap on
        # monorepos; we only check the top of the tree to avoid
        # cross-project surprises.
        for pattern in (*_PROJECT_PATTERNS, "*.sln"):
            if any(project_dir.glob(pattern)):
                return True
        return False

    def dry_run(
        self, project_dir: Path, *, timeout: int = 120,
    ) -> ResolverResult:
        if not self.is_available():
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=False, available=False,
                error="dotnet not found in PATH",
            )
        if not self.matches(project_dir):
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=False, available=True,
                error=("no .csproj / .fsproj / .sln in project"),
            )

        projects = [p for pattern in _PROJECT_PATTERNS
                    for p in sorted(project_dir.glob(pattern))]
        if len(projects) != 1:
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=False, available=True,
                error=f"{len(projects)} project files in one folder; "
                      "exactly one is supported",
            )
        with scratch_dir("raptor-sca-nuget-") as tmp:
            tmp_path = Path(tmp)
            # lstat-gated, size-bounded copy — a symlinked or special-file
            # project file in the scanned (hostile) tree is refused.
            original = tmp_path / "original.xml"
            try:
                if not copy_regular_file(projects[0], original):
                    raise ValueError("project file is not a readable regular file")
                project, skipped = literal_project(
                    original.read_text(encoding="utf-8-sig", errors="replace"),
                    project_dir)
            except ValueError as e:
                return ResolverResult(
                    ecosystem=self.ecosystem,
                    success=False, available=True, error=str(e),
                )
            original.unlink()
            (tmp_path / "raptor.csproj").write_text(project, encoding="utf-8")

            try:
                proc = _run(
                    ["sh", "-c", _START, "dotnet", "restore", "raptor.csproj",
                     "--use-lock-file", "--force-evaluate",
                     "--no-cache", "--nologo"],
                    cwd=tmp_path, output=tmp_path,
                    timeout=timeout,
                    proxy_hosts=self.proxy_hosts,
                    settings={"DOTNET_NOLOGO": "1",
                              "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
                              "DOTNET_GENERATE_ASPNET_CERTIFICATE": "false"},
                )
            except subprocess.TimeoutExpired:
                return ResolverResult(
                    ecosystem=self.ecosystem,
                    success=False, available=True,
                    error=f"dotnet restore timed out after {timeout}s",
                )

            raw = (proc.stdout + "\n" + proc.stderr).strip()
            if proc.returncode != 0:
                return ResolverResult(
                    ecosystem=self.ecosystem,
                    success=False, available=True,
                    # Restore errors go to stdout; stderr has hints.
                    error=(proc.stdout.strip() or proc.stderr.strip()
                           or "dotnet restore exited non-zero"),
                    raw_output=raw,
                )
            lockfile = _read_if_exists(tmp_path / "packages.lock.json")
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=lockfile is not None, available=True,
                error=None if lockfile is not None else "resolver produced no readable regular lockfile within the byte budget",
                proposed_lockfile=lockfile,
                unresolved=skipped,
                raw_output=raw,
            )


def _read_if_exists(p: Path) -> bytes | None:
    return read_regular_bytes(p)


__all__ = ["NugetResolver"]
