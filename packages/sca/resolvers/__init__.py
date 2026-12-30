"""Per-ecosystem native resolver wrappers.

Some upgrade plans only resolve cleanly when *additional* deps bump too —
"cascade resolution." The mechanical layer can't fully solve that; only
the language's own package manager can. This package wraps each
ecosystem's resolver in a uniform Protocol so ``raptor-sca fix`` can
validate proposed plans without re-implementing dep resolution.

Each resolver takes a project directory (containing the proposed
manifest), runs the language's dry-run resolver, and returns success +
the proposed lockfile content.

Sandbox model
-------------

Every resolver subprocess uses the untrusted-execution contract. Networked
resolution uses :func:`core.sandbox.run_untrusted_networked`; local-only
steps use :func:`core.sandbox.run_untrusted`. During networked resolution,
the resolver talks to the registry over HTTPS as normal; from the host's
point of view:

  - Outbound TCP is locked to the in-process proxy port (Landlock).
  - The proxy's hostname allowlist is set to the resolver's own
    ``proxy_hosts`` — npm can reach registry.npmjs.org and nothing
    else; pip can reach pypi.org + files.pythonhosted.org; etc.
  - UDP/DNS is blocked (seccomp), closing the DNS-exfil gap.
  - Reads are confined (``restrict_reads=True``) — $HOME is invisible
    so a tool vuln cannot read ~/.ssh, ~/.aws/credentials,
    ~/.config/raptor/, etc.
  - $HOME is faked (``fake_home=True``) — the tool's own caches
    (~/.cache/pip, ~/.npm, ~/go/pkg/mod) live in a per-run scratch
    directory, not the operator's account.

Tools we wrap today, grouped by ecosystem (metadata-only /
``--ignore-scripts`` flags are used where supported, but Gradle build
files, Maven plugins and Bundler Gemfiles can execute target code):

  - npm ecosystem: npm, yarn (classic + Berry), pnpm
  - PyPI ecosystem: pip / pip-compile, Poetry
  - Maven ecosystem: Maven, Gradle (system + ./gradlew)
  - crates.io: Cargo (temp-copy + ``cargo update``)
  - RubyGems: Bundler (temp-copy + ``bundle lock``)
  - NuGet: ``dotnet restore --use-lock-file``
  - Packagist: ``composer update --lock --no-install``
  - Go: ``go list -m all`` (temp-copy of the go.mod files)

Selection: when multiple resolvers register for one ecosystem (e.g.
yarn/pnpm/npm all map to the "npm" OSV ecosystem),
:func:`get_resolver` picks the right one for a given project
directory by checking each resolver's :meth:`Resolver.matches`
(typically a check for the tool's lockfile or config marker).
Single-tool ecosystems Just Work because the lone candidate is
always the fallback.

Scope of this layer: validate that a proposed manifest resolves
cleanly. We *do not* mutate the user's repo. Hook-suppression flags
complement containment; they do not replace it. ``proposed_lockfile`` is
returned as bytes so the caller can compare it to whatever lockfile shape
the operator expects.
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import NotRequired, Protocol, TypedDict
from collections.abc import Sequence

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Result + Protocol
# ---------------------------------------------------------------------------

@dataclass
class ResolverResult:
    """Return shape for a dry-run resolve."""

    ecosystem: str
    success: bool
    available: bool                  # was the toolchain present at all?
    proposed_lockfile: bytes | None = None
    error: str | None = None
    raw_output: str = ""
    # File name that says which format ``proposed_lockfile`` has, when the
    # tool writes another one than the ecosystem's usual lockfile (npm is
    # served by three tools, PyPI by two).
    lockfile_name: str | None = None
    # Declared entries the wrapper could not pass to the tool. The result
    # is good for the others but does not cover the whole manifest.
    unresolved: tuple[str, ...] = ()


class Resolver(Protocol):
    """Every resolver wrapper conforms to this Protocol.

    Multiple resolvers can register for the same OSV ecosystem when
    multiple toolchains exist for it (npm/yarn/pnpm all resolve the
    "npm" ecosystem; pip/poetry both resolve "PyPI"; Maven/Gradle
    both resolve "Maven"). :func:`get_resolver` picks the best one
    for a given project directory by calling :meth:`matches` —
    typically a check for the tool's lockfile or config file.
    """

    ecosystem: str
    # Hostnames the resolver legitimately needs to reach for its
    # registry / module-proxy queries. Threaded into
    # :func:`core.sandbox.run` as the egress proxy's allowlist.
    proxy_hosts: Sequence[str]

    def is_available(self) -> bool:
        """True if the toolchain is installed and invocable."""
        ...

    def matches(self, project_dir: Path) -> bool:
        """True if this resolver's toolchain owns the given project.

        Detection is file-based — e.g. ``YarnResolver`` returns True
        when ``yarn.lock`` is present, ``PoetryResolver`` when
        ``[tool.poetry]`` is in ``pyproject.toml``. When multiple
        candidates match, the registered order wins; when none match,
        the last registered resolver for the ecosystem is the
        fallback so single-tool ecosystems Just Work.
        """
        ...

    def dry_run(self, project_dir: Path,
                *, timeout: int = 120) -> ResolverResult:
        """Run a dry-run resolve. Never mutates the project."""
        ...


def dry_run_batch(
    resolver: Resolver,
    project_dirs: Sequence[Path],
    *,
    common_root: Path | None = None,
    timeout: int = 120,
) -> list[ResolverResult]:
    """Resolve N project_dirs and return one ``ResolverResult`` per
    input dir, in input order.

    Default behaviour is a sequential loop calling ``dry_run`` per
    project_dir — sandbox-correct but slow. Resolvers that can amortise
    cross-manifest setup (e.g. :class:`PipResolver` builds one shared
    venv and runs N pip-compile calls inside it) opt in by setting
    a class-level ``SUPPORTS_BATCH = True`` and providing a
    ``dry_run_batch(project_dirs, *, common_root, timeout)`` method.

    Opt-in marker rather than just ``hasattr(resolver, "dry_run_batch")``
    because attribute presence isn't safe to detect on duck-typed
    resolvers (``unittest.mock.MagicMock`` auto-creates the attribute,
    and ``list(MagicMock())`` returns ``[]`` rather than raising — a
    silent zero-result trap). The class-level flag is explicit and
    test-stub-safe.
    """
    if getattr(type(resolver), "SUPPORTS_BATCH", False):
        try:
            return list(resolver.dry_run_batch(    # type: ignore[attr-defined]
                list(project_dirs),
                common_root=common_root, timeout=timeout,
            ))
        except Exception as e:                          # noqa: BLE001
            # Defensive: a buggy batch impl falls back to sequential
            # rather than aborting the whole scan. Logged so the
            # operator can spot if the fast path ever stops working.
            logger.warning(
                "sca.resolvers: %s.dry_run_batch failed (%s); "
                "falling back to sequential dry_run",
                type(resolver).__name__, e,
            )
    return [_dry_run_or_failure(resolver, p, timeout) for p in project_dirs]


def _dry_run_or_failure(
    resolver: Resolver, project_dir: Path, timeout: int,
) -> ResolverResult:
    """One project that cannot be prepared must not cost the results of the
    others in its batch."""
    try:
        return resolver.dry_run(project_dir, timeout=timeout)
    except Exception as e:                              # noqa: BLE001
        logger.warning("sca.resolvers: %s failed for %s: %s",
                       type(resolver).__name__, project_dir, e)
        return ResolverResult(
            ecosystem=resolver.ecosystem, success=False, available=True,
            error=f"{type(e).__name__}: {e}")


# ---------------------------------------------------------------------------
# Shared subprocess helper
# ---------------------------------------------------------------------------

# Cache: tool availability is stable for the lifetime of the process.
# Resolvers and the cascade orchestrator each probe `is_available`
# (``<tool> --version``) independently — without caching, ``npm
# --version`` (which is genuinely ~1s on most systems) gets invoked
# 3-4× per scan and dominates short-scan wall-clock time.
_CHECK_TOOL_CACHE: dict[tuple, bool] = {}


def _check_tool(cmd: list, *, timeout: int = 60) -> bool:
    """Return True if running ``cmd`` exits 0 and writes something to
    stdout/stderr (used as ``<tool> --version`` availability probe).

    Runs unsandboxed: the probe is a RAPTOR-chosen command (``<tool>
    --version``) reading no attacker-controlled input. Going through
    :func:`core.sandbox.run` for every availability check would burn
    a namespace + Landlock setup on every cascade attempt, which is
    measurable (~50ms × 3 resolvers = visible startup latency).

    Probes run from the filesystem root, never the scanned project: Maven,
    Yarn and Bundler discover executable project configuration even for
    version queries. Root also stops upward config walks through /tmp.

    The limit only ends a tool that hangs. A slow first start is common
    (npm on a busy disk took 40 s) and would be reported as "not installed".

    Result is cached per-process. Tool installation/removal during a
    single scan is not a use case we support.
    """
    key = tuple(cmd)
    if key in _CHECK_TOOL_CACHE:
        return _CHECK_TOOL_CACHE[key]
    try:
        # Sanitised env for the availability probe (the codeql
        # version-probe idiom): trusted tool, no target input, but a
        # bare run inherits LD_PRELOAD / PYTHONPATH / JVM agent vars
        # from the operator shell.
        from core.security.env_sanitisation import safe_subprocess_env
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, cwd=os.sep,
            env=safe_subprocess_env(strip_target_markers=True),
        )
        result = proc.returncode == 0 and bool(
            proc.stdout.strip() or proc.stderr.strip())
    except (FileNotFoundError, subprocess.SubprocessError, OSError):
        result = False
    _CHECK_TOOL_CACHE[key] = result
    return result


class _ResolverRunOptions(TypedDict):
    cwd: str
    capture_output: bool
    text: bool
    timeout: int
    caller_label: str
    target: str
    output: str
    restrict_reads: bool
    fake_home: bool
    tool_paths: NotRequired[list]


def _below_a_home(path: str) -> bool:
    home = os.path.expanduser("~").rstrip("/")
    return path.startswith("/home/") or (
        bool(home) and path.startswith(home + os.sep))


def _holds_private_files(folder: Path) -> bool:
    """Whether *folder* is, holds or lies below a home, or holds RAPTOR's files.

    Both spellings count: ``/home`` or ``$HOME`` may be a link. Unsure is yes.
    """
    from core.sandbox._protected_paths import models_config_read_paths
    from core.sandbox.python_paths import _home_roots

    root = Path(os.sep)
    try:
        homes = {*_home_roots(), Path(os.path.abspath(os.path.expanduser("~")))}
        shared = {place for name in ("/home", "/Users")
                  for place in (Path(name), Path(os.path.realpath(name)))}
        data = os.environ.get("XDG_DATA_HOME")
        config = models_config_read_paths()
        if not config:
            return True
        kept = homes | {Path(place) for place in config}
        if data:
            kept |= {Path(os.path.abspath(data)), Path(os.path.realpath(data))}
        spellings = {folder, Path(os.path.realpath(folder))}
    except (OSError, RuntimeError, ValueError):
        return True
    return any(
        any(place.is_relative_to(spelling) for place in kept | shared)
        or any(spelling.is_relative_to(home) for home in homes | shared if home != root)
        for spelling in spellings)


def _install_folders(path: str) -> list[str]:
    """The folders a tool outside the system folders is installed in.

    ``/usr/bin/go`` may be a link to ``/opt/go/1.24/bin/go``: the sandbox shows
    the link and not what it names. A tool below a home folder stays hidden, the
    user names that one. A folder that is directly below the root, such as
    ``/opt``, holds more than one tool and is not opened for one of them.
    A folder that holds private files is never shown: the tool does not start.
    """
    folders: list[str] = []
    for place in (path, os.path.realpath(path)):
        if (not os.path.isabs(place) or not os.path.isfile(place) or _below_a_home(place)
                or place.startswith(("/usr/", "/lib/", "/lib64/", "/etc/", "/bin/", "/sbin/"))):
            continue
        folder = Path(place).parent
        folder = Path(os.path.realpath(folder.parent if folder.name == "bin" else folder))
        if len(folder.parts) > 2 and str(folder) not in folders and not _holds_private_files(folder):
            folders.append(str(folder))
    return folders


def _hidden_tool(path: str) -> str:
    """What to do about a tool the sandbox does not show."""
    if not _below_a_home(path):
        return f"{os.path.basename(path)} did not start in the sandbox. "
    return (f"{os.path.basename(path)} is below a home folder; name that "
            "folder with --sandbox-tool-path. ")


def _run(
    cmd: list,
    cwd: Path,
    timeout: int,
    proxy_hosts: Sequence[str],
    settings: dict[str, str] | None = None,
    block_network: bool = False,
    output: Path | None = None,
    tool_paths: list | None = None,
) -> subprocess.CompletedProcess:
    """Run a resolver subprocess sandboxed.

    Routes through the untrusted-execution helpers with:

      - ``target=cwd``: Landlock engages with the project dir as a
        readable surface so the resolver can read manifests +
        lockfiles.
      - ``output=<tempdir>``: the sandbox's writable surface is a
        per-call tempdir, NOT the project dir. A resolver that needs
        its result back passes its own scratch dir as *output*: the
        tool then writes there and the caller reads it afterwards.
        The resolver's venv
        lives under ``/tmp`` anyway (see ``pip.py:_venv_dir``); the
        project dir doesn't need to be writable. Routing ``output=``
        to a tempdir avoids two collateral effects of using ``cwd``:
          * The sandbox creates ``.home/`` inside ``output=`` for the
            fake-HOME (see ``core/sandbox/context.py:_fake_home``).
            With ``output=cwd``, that pollutes the operator's
            project dir — bug observed during compromise-detection
            harness work, May 2026.
          * Any resolver bug that tried to write to cwd (lockfile
            mutation, log file dump) would silently land there.
            Routing writes through a tempdir means such bugs surface
            as EACCES at write time instead of polluting the tree.
      - ``use_egress_proxy=True`` + ``proxy_hosts``: HTTPS_PROXY is
        injected into the child env and TCP is pinned (Landlock) to
        the in-process proxy's loopback port. Any attempt to reach a
        host outside ``proxy_hosts`` fails the proxy's allowlist
        check; UDP/DNS is blocked at seccomp.
      - ``restrict_reads=True`` + ``fake_home=True``: $HOME is hidden
        so a resolver vuln (or a missed ``--ignore-scripts``) cannot
        read ~/.ssh / ~/.aws / ~/.config/raptor; the tool's own
        caches are written to the tempdir-located fake $HOME.

    *settings* are fixed, public options for the tool. They stand in the
    command, through ``env(1)``: beside a live key the sandbox passes only
    the names on RAPTOR's list, and drops others from ``env=`` silently.

    *tool_paths* are folders of the tool itself that it may read, for a
    program that is installed outside the system folders.

    Never raises on non-zero exit — the caller decides what's a
    failure. Does propagate :class:`subprocess.TimeoutExpired` from
    the sandbox when ``timeout`` elapses; each per-resolver
    ``dry_run`` catches it and translates to a ``ResolverResult`` with
    a "timed out after Xs" error.
    """
    from contextlib import nullcontext

    tool = str(cmd[0])
    found = shutil.which(tool) or tool
    # A wrapper that the project brings itself, such as ./gradlew, or a tool in the
    # project must not choose which folders are shown. A relative PATH entry names
    # a folder of whatever project RAPTOR was started in.
    from_project = os.sep in tool or not os.path.isabs(found) or Path(os.path.abspath(found)).is_relative_to(
        os.path.abspath(cwd)) or Path(os.path.realpath(found)).is_relative_to(os.path.realpath(cwd))
    folders = [] if from_project else _install_folders(found)
    if settings:
        # The sandbox compares only the first word with the caller's PATH,
        # and that is ``env`` here. Name a tool outside the system folders in full,
        # or another program of the same name would run in its place.
        if folders or _below_a_home(found):
            cmd = [found, *cmd[1:]]
        cmd = ["env", *(f"{k}={v}" for k, v in settings.items()), *cmd]
    from core.run.scratch import scratch_dir
    from core.sandbox._capture import capture_truncated
    from core.sandbox.context import run_untrusted, run_untrusted_networked
    from core.sandbox.errors import PathDivergenceRefused, SandboxSetupError

    with (nullcontext(output) if output is not None
          else scratch_dir("raptor-sca-resolver-")) as out_path:
        out_dir = str(out_path)
        # When the call is local-only (e.g. ``python -m venv``,
        # ``ensurepip``), pass ``block_network=True`` and skip the proxy
        # entirely — the sandbox refuses ``use_egress_proxy=True`` with an
        # empty allowlist, and we don't want network anyway.
        sandbox_kwargs: _ResolverRunOptions = {
            "cwd": str(cwd),
            "capture_output": True,
            "text": True,
            "timeout": timeout,
            "target": str(cwd),
            "output": out_dir,
            "restrict_reads": True,
            "fake_home": True,
            "caller_label": "sca-resolver",
        }
        tool_paths = [*(tool_paths or ()), *folders]
        if tool_paths:
            sandbox_kwargs["tool_paths"] = tool_paths
        try:
            if block_network or not proxy_hosts:
                done = run_untrusted(cmd, **sandbox_kwargs)
            else:
                # Resolver manifests and wrapper scripts can execute target
                # code even during dependency resolution. Keep the floor,
                # fresh procfs, terminal detachment and trust-marker
                # stripping mandatory on both lanes.
                done = run_untrusted_networked(
                    cmd, proxy_hosts=list(proxy_hosts), **sandbox_kwargs)
        except SandboxSetupError as e:
            # Only "this program is not in the sandbox" is a failure of the
            # one resolver. Isolation that did not engage still ends the run.
            if not (isinstance(e, PathDivergenceRefused)
                    or e.setup_category == "X"):
                raise
            return subprocess.CompletedProcess(
                cmd, 127, "", _hidden_tool(found) + str(e))
        if done.returncode == 0 and capture_truncated(done)[0]:
            # Dependencies past the cut would be missing without a word.
            return subprocess.CompletedProcess(
                cmd, 1, "", "the list of dependencies is longer than RAPTOR can "
                "keep, so some would be missing; scan one project at a time, "
                "or check the dependencies of a single project by hand")
        if done.returncode == 127 and _below_a_home(found):
            done.stderr = _hidden_tool(found) + (done.stderr or "")
        return done


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

from . import bundler as _bundler     # noqa: E402
from . import cargo as _cargo         # noqa: E402
from . import composer as _composer   # noqa: E402
from . import gomod as _gomod         # noqa: E402
from . import gradle as _gradle       # noqa: E402
from . import maven as _maven         # noqa: E402
from . import npm as _npm             # noqa: E402
from . import nuget as _nuget         # noqa: E402
from . import pip as _pip             # noqa: E402
from . import pnpm as _pnpm           # noqa: E402
from . import poetry as _poetry       # noqa: E402
from . import yarn as _yarn           # noqa: E402


# Resolver registry. Order matters per ecosystem in two ways:
#   1. Selection: the FIRST resolver whose ``matches(project_dir)``
#      returns True wins. Specific tools (yarn/pnpm/poetry/Gradle)
#      must come BEFORE the generic fallback (npm/pip/Maven) or
#      they'd never be picked.
#   2. Fallback: when no candidate matches (rare — empty project, or
#      project missing every recognised manifest), :func:`get_resolver`
#      returns the LAST candidate. The last one is the most-generic
#      tool, which fails with the clearest "no <ecosystem-canonical
#      manifest> found" message rather than "no yarn.lock found".
_RESOLVERS = (
    _yarn.YarnResolver(),
    _pnpm.PnpmResolver(),
    _npm.NpmResolver(),
    _poetry.PoetryResolver(),
    _pip.PipResolver(),
    _gomod.GoResolver(),
    _cargo.CargoResolver(),
    _gradle.GradleResolver(),
    _maven.MavenResolver(),
    _bundler.BundlerResolver(),
    _nuget.NugetResolver(),
    _composer.ComposerResolver(),
)


def get_resolver(
    ecosystem: str, project_dir: Path | None = None,
) -> Resolver | None:
    """Return the best resolver for ``(ecosystem, project_dir)``.

    When ``project_dir`` is given, prefer a resolver whose
    :meth:`Resolver.matches` returns True for that directory (e.g.
    ``YarnResolver`` if ``yarn.lock`` is present). When no candidate
    matches — or when ``project_dir`` is omitted entirely — return
    the LAST resolver registered for the ecosystem. The registry is
    ordered so the last entry is the most-generic tool (npm / pip /
    maven), which produces clearer error messages on the rare
    "project has no recognised manifest at all" path than e.g. yarn
    refusing for lack of a package.json.

    Returns ``None`` if no resolver is registered for the ecosystem.
    """
    candidates = [r for r in _RESOLVERS if r.ecosystem == ecosystem]
    if not candidates:
        return None
    if project_dir is not None:
        for r in candidates:
            if r.matches(project_dir):
                return r  # type: ignore[return-value]
    return candidates[-1]  # type: ignore[return-value]


__all__ = [
    "Resolver",
    "ResolverResult",
    "get_resolver",
]
