#!/usr/bin/env python3
"""
CodeQL Database Manager

Manages CodeQL database lifecycle including creation, caching,
validation, and cleanup.
"""

import errno
import hashlib
import itertools
import math
import os
import re
import secrets
import stat
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import ModuleType

from typing import Any, TypedDict

# Path setup for direct CLI invocation. `os.environ["RAPTOR_DIR"]`
# (no fallback) is the canonical project root marker — see CLAUDE.md
# "Python path safety"; a KeyError surfaces the configuration problem
# at startup instead of a positional walk silently breaking.
if __name__ == "__main__":
    sys.path.insert(0, os.environ["RAPTOR_DIR"])
    from core.startup.config_folder import at_process_start
    at_process_start()

from core.atomic_fs import rmtree_hardened
from core.build.build_detector import BuildSystem
from core.config import RaptorConfig
from core.sandbox.preexec import cpu_limits_for_wall_time
from core.sandbox.settings import bind_settings
from core.run.safe_io import cannot_write
from core.run.scratch import write_temp_text
from core.run.waiting_notice import NOT_WRITABLE_NOTICE, rebuild_notice, without_build_notice
from packages.codeql.temp_env import temporary_command


#: What a toolchain consists of when it was unpacked into a folder that other
#: programs share, such as ~/.local. JAVA_HOME has no such list: its files lie
#: among those of other programs in lib.
_TOOLCHAIN_PARTS = {
    "GOROOT": ("bin", "pkg", "src", "lib/time", "VERSION", "go.env"),
    "DOTNET_ROOT": ("dotnet", "host", "shared", "sdk", "packs", "sdk-manifests",
                    "templates"),
}


def _toolchain_grants(name: str, root: Path) -> list[str]:
    """The toolchain in *root*, or only its own parts of a shared folder."""
    from core.sandbox.tool_folders import is_protected, is_shared_folder, say_left_out
    if not root.is_dir():
        return []
    if is_protected(root) and not is_shared_folder(root):
        say_left_out(name, root)
        return []
    if not is_shared_folder(root):
        return [str(root)]
    parts = _TOOLCHAIN_PARTS.get(name, ("bin",))
    if name == "GOROOT" and not (root / "src/runtime").is_dir():
        parts = ("bin",)  # only the program lies here, not the toolchain
    return [str(root / part) for part in parts
            if (root / part).exists() and not is_shared_folder(root / part)
            and not is_protected(root / part)]


def _toolchain_paths(names: list[str], env: dict[str, str]) -> list[str]:
    """What a build reads of the toolchains that *env* names."""
    from core.sandbox.python_paths import _home_roots
    found: list[str] = []
    for name in names:
        if not env.get(name):
            continue
        nominal = Path(env[name]).absolute()
        places = dict.fromkeys((nominal, nominal.resolve()))
        if any(home.is_relative_to(path) for path in places for home in _home_roots()):
            raise ValueError(f"{name} must name a dedicated toolchain directory")
        for path in places:
            found += _toolchain_grants(name, path)
    return list(dict.fromkeys(found))


class _BuildPolicy(TypedDict, total=False):
    require_fresh_procfs: bool
    omit_proc_reads: bool
    restrict_reads: bool
    fake_home: bool
    writable_paths: list[str]

from core.json import JsonBudgetExceededError, load_json, load_json_bounded, save_json
from core.logging import get_logger
from core.sandbox import SandboxSetupError
from core.security.log_sanitisation import escape_nonprintable, sanitise_for_terminal
from core.security.redaction import redact_secrets
from core.source import open_regular_gated
from core.security.mac_key import ExistingKeyRefused, ParentDataExclusionRefused
from core.security.credential_env import (
    CREDENTIAL_ENV_FAMILY,
    is_credential_redirect_shaped,
)
from packages.codeql import earlier_builds, run_copies
from packages.codeql.cache_integrity import EntryUnchecked
from packages.codeql.source_identity import (
    SourceManifest, changed_since, manifest_digest, source_manifest,
)
from packages.codeql.tunables import CodeQLTunables

logger = get_logger()


def _filter_build_env_vars(env_vars: dict) -> dict:
    """Admit build-system env vars past the hostile-input gate:
    DENY-UNKNOWN — exactly the (name, value) pairs RAPTOR itself
    declares in the static ``BUILD_SYSTEMS`` table pass; every other
    entry is refused, loudly.

    ``build_system.env_vars`` carries RAPTOR-CHOSEN CONSTANTS by
    contract (the static table is the only producer — this docstring
    previously claimed the dict was repo-authored, and the gate built
    on that premise refused RAPTOR's own JVM heap constants as
    hostile, so every traced maven/gradle/ant build ran on the
    default heap). The dict is layered on top of ``get_safe_env()``
    where an unblocked name OVERRIDES the baseline (including the
    ``GIT_ENV_VARS`` pins), so an admit-by-default tail meant any
    future producer routing repo metadata into the field inherited a
    per-name arms race against the blocklists; pair-exact
    deny-unknown ends it — only the literal benign pair RAPTOR would
    have set anyway can pass. Exotic build environments are not this
    field's job: operator-declared build configuration travels via
    the ``build-command`` project setting and the ``build`` trust
    marker, never through ``env_vars``.

    Declared pairs WIN over the blocklist tiers below by design —
    that IS the heap-constants fix (three of the five declared names,
    MAVEN_OPTS/GRADLE_OPTS/ANT_OPTS, sit in the credential-env
    ecosystem family today; refusing them re-runs every traced JVM
    build on the default heap). The tiers are retained purely as
    refusal CATEGORISATION for the warning below; they cannot widen
    admission. The guard against the table becoming a blocklist
    bypass is review-side plus the grandfathered-intersection pin in
    the gate's tests: a NEW declared name landing inside a blocklist
    fails there until deliberately grandfathered.

    * the DANGEROUS_ENV_VARS + PROXY_ENV_VARS blocklists (LD_PRELOAD /
      BASH_ENV re-injection, proxy redirect);
    * the full credential-env family plus credential-redirect SHAPED
      names (core/security/credential_env.py);
    * RAPTOR_*-prefixed names wholesale.

    Membership is CASE-FOLDED: several tools that read these names
    honour lowercase spellings (npm's canonical form is
    ``npm_config_userconfig``; the proxy family has lowercase-
    canonical variants).
    """
    blocked_upper = {
        name.upper()
        for name in (
            set(RaptorConfig.DANGEROUS_ENV_VARS)
            | set(RaptorConfig.PROXY_ENV_VARS)
            | CREDENTIAL_ENV_FAMILY
        )
    }
    from core.build.build_detector import declared_env_constants
    raptor_constants = declared_env_constants()
    admitted = {}
    refused_hostile = []
    refused_undeclared = []
    for k, v in env_vars.items():
        if (k, v) in raptor_constants:
            # RAPTOR's own declared constant — exact pair match, so a
            # producer smuggling a DIFFERENT value under a declared
            # name (MAVEN_OPTS=-javaagent:…) still hits the gate.
            admitted[k] = v
            continue
        k_upper = k.upper()
        if (k_upper in blocked_upper
                or k_upper.startswith(("RAPTOR_", "_RAPTOR"))
                or is_credential_redirect_shaped(k)):
            refused_hostile.append(k)
            continue
        refused_undeclared.append(k)
    if refused_hostile or refused_undeclared:
        logger.warning(
            "build env filter (deny-unknown): refused %d env var(s) — "
            "hostile-shaped: %s; not a RAPTOR-declared BUILD_SYSTEMS "
            "constant: %s. A legitimate build knob belongs in the "
            "BUILD_SYSTEMS table (RAPTOR-chosen constants) or in the "
            "operator's build-command setting, never in env_vars.",
            len(refused_hostile) + len(refused_undeclared),
            sorted(refused_hostile) or "-",
            sorted(refused_undeclared) or "-",
        )
    return admitted

# Languages whose databases are created with ``--build-mode=none``
# (buildless extraction) BY DEFAULT.  A traced build (and the
# autobuilder) runs the target repo's build system —
# attacker-controlled code — so untrusted repos must never trigger it
# implicitly.  Buildless extraction parses the source without
# executing anything from the repo, removing the repo-code-execution
# vector entirely.
# For Java there is a second forcing constraint: ``database create``
# runs with the sandbox network blocked, so an autobuild that needs to
# fetch dependencies fails by construction; buildless extraction is
# documented to proceed with unresolved dependencies (reduced type
# fidelity, verified offline in a no-network namespace).  Operators
# opt back into traced builds explicitly (``--traced-build`` on the
# CLI, an explicit ``--build-command``,
# ``create_database(traced_build=True)``, or the project's ``build``
# trust marker).
#
# Decision record: the buildless-by-default posture originally covered
# only cpp and java; csharp got NO gate — ``database create`` without
# ``--build-mode=none`` runs the CodeQL AUTOBUILDER for it, which
# executes repo-controlled build entry points (msbuild targets), i.e.
# the exact vector the cpp/java gate closes.  It now shares the gate.
# Languages CodeQL has no buildless mode for (go, swift, ...) keep
# their traced/autobuild behaviour but a loud banner discloses the
# execution and the run metadata records it (see
# ``CodeQLWorkflowResult.untrusted_build_languages``).
BUILDLESS_DEFAULT_LANGUAGES = frozenset({"cpp", "java", "csharp"})

# Minimum CLI version for ``--build-mode=none`` per language.  Older
# CLIs degrade loudly (cpp: clear skip; java/csharp: pre-existing
# traced behaviour + banner) — never a crash and never a SILENT
# fallback to a traced build.  Java's buildless extractor stabilised
# later than C/C++'s; csharp buildless is gated at 2.17.1 (earlier
# CLIs carried it only as beta).
BUILDLESS_MIN_VERSIONS = {
    "cpp": (2, 16),
    "java": (2, 16, 4),
    "csharp": (2, 17, 1),
}

# Back-compat alias — external callers referenced the cpp constant.
BUILDLESS_CPP_MIN_VERSION = BUILDLESS_MIN_VERSIONS["cpp"]

# Languages where ``codeql database create`` WITHOUT
# ``--build-mode=none`` executes repo build logic — either the
# explicit ``--command`` or CodeQL's autobuilder probing the repo's
# build entry points.  Used to decide when the untrusted-traced-build
# banner must fire.
AUTOBUILD_LANGUAGES = frozenset(
    {"cpp", "java", "csharp", "go", "swift", "kotlin"},
)

# Languages CodeQL extracts directly from source without requiring a
# build.  Generated sources are extracted only when the operator opts
# into a traced build.  Otherwise, build detection would execute
# repo-controlled install hooks or build scripts and can fail when they
# fetch dependencies under the network-blocked sandbox.
SOURCE_EXTRACTED_LANGUAGES = frozenset(
    {"javascript", "typescript", "python", "ruby"},
)

assert not (BUILDLESS_DEFAULT_LANGUAGES & SOURCE_EXTRACTED_LANGUAGES), (
    "language sets must be disjoint — a language in both would take the "
    "source-extracted path and never reach the buildless gate"
)

# Diagnostic messages the extractor emits when an #include could not
# be resolved.  Matched loosely across CLI versions.
_UNRESOLVED_INCLUDE_RE = re.compile(
    r"(could not find|cannot open|could not open|missing|not found)"
    r".{0,60}include"
    r"|include.{0,60}"
    r"(could not find|cannot open|could not open|missing|not found)",
    re.IGNORECASE,
)



_BUILDLESS_DIAGNOSTIC_CHUNK_CHARS = 64 * 1024


def _count_unresolved_include_lines(handle) -> int:
    """Count matching logical lines without retaining a whole diagnostic file."""
    hits = 0
    tail = ""
    matched = False
    while chunk := handle.read(_BUILDLESS_DIAGNOSTIC_CHUNK_CHARS):
        for part in chunk.splitlines(keepends=True):
            if not matched and _UNRESOLVED_INCLUDE_RE.search(tail + part):
                hits += 1
                matched = True
            if part.endswith(("\n", "\r", "\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029")):
                tail, matched = "", False
            else:
                # The current regex spans at most 81 characters. Keep its
                # possible cross-chunk prefix; review this bound if it changes.
                tail = (tail + part)[-128:] if not matched else ""
    return hits


def buildless_degradation_summary(db_path: Path) -> tuple:
    """(hit_count, one-line summary) for a buildless C/C++ database.

    Buildless extraction does not generate missing headers
    (config.h, yacc/protobuf output), so affected TUs can parse
    partially and lose dataflow through those regions —
    which reads as "covered" unless surfaced.  Count the extractor
    diagnostics in the created database that mention unresolved
    includes.  Fail-safe: any parse trouble degrades to the generic
    notice (count 0), never an exception.
    """
    hits = 0
    try:
        diag_root = db_path / "diagnostic"
        if diag_root.is_dir():
            for f in diag_root.rglob("*"):
                if not f.is_file() or f.suffix.lower() not in (".json", ".jsonl"):
                    continue
                try:
                    with f.open(encoding="utf-8", errors="replace") as handle:
                        file_hits = _count_unresolved_include_lines(handle)
                except OSError:
                    continue
                hits += file_hits
    except OSError:
        hits = 0
    if hits:
        return hits, (
            f"buildless mode: {hits} extractor diagnostic(s) mention "
            f"unresolved includes; types and dataflow may be missing. "
            f"Use --traced-build with the project build settings and inspect "
            f"extractor logs for remaining failures"
        )
    return 0, (
        "buildless mode: database created without executing the build; "
        "TUs needing build-generated headers may be partially analysed"
    )


def report_cpp_extraction(db_path: Path) -> dict[str, int | bool]:
    """Report invocation outcomes, without claiming complete source coverage.

    Read only the extractor's bounded summary, not arbitrary diagnostic text.
    CLI versions without this schema leave completeness explicitly unknown.
    """
    summary: dict[str, int | bool] = {"available": False}
    try:
        record = load_json_bounded(
            db_path / "diagnostic" / "extractors" / "cpp" / "summary.jsonl",
            max_bytes=1024 * 1024,
        )
        if isinstance(record, dict):
            source = record.get("source")
            attributes = record.get("attributes")
            if (isinstance(source, dict)
                    and source.get("id") == "cpp/extractor/summary"
                    and isinstance(attributes, dict)):
                failures = attributes.get("extractor-failures")
                successes = attributes.get("extractor-successes")
                if (type(failures) is int and type(successes) is int
                        and failures >= 0 and successes >= 0
                        and failures + successes > 0):
                    summary = {"available": True, "failures": failures,
                               "successes": successes}
    except (OSError, ValueError, JsonBudgetExceededError, RecursionError):
        pass
    if not summary["available"]:
        logger.info(
            "C/C++ extraction outcomes unavailable; database creation success "
            "does not establish complete extraction",
        )
    elif summary["failures"]:
        logger.warning(
            "C/C++ extraction: %d failed invocation(s), %d successful; "
            "coverage is incomplete even though database creation succeeded. "
            "Recovered findings remain usable; inspect database extractor logs",
            summary["failures"], summary["successes"],
        )
    else:
        logger.info(
            "C/C++ extraction: %d successful invocation(s), no failures "
            "reported; invocation success does not establish full source coverage",
            summary["successes"],
        )
    return summary


#: The exit code of ``codeql database create`` if it has seen no code.
_NOTHING_COMPILED = 32

_NOT_WRITTEN = ("Read-only file system", "Permission denied")
#: What can stand between a path and the reason.
_AROUND_PATH = " :('\"`\u2018\u2019"
#: "Permission denied" is also said of a file that may not be read or run.
_WRITING = re.compile(r"creat|writ|touch|output file|opening dependency file|remove|unlink|mkdir", re.IGNORECASE)
_MAX_OUTPUT_CHARS = 1_000_000


def _build_could_not_write(output: str, project: Path) -> bool:
    """Whether a build failed to write into *project*, and the user cannot either.

    The output names a path; whether that is the cause is then looked up,
    because builds also fail to write elsewhere.
    """
    roots = {os.path.abspath(project), os.path.realpath(project)}
    for line in output[-_MAX_OUTPUT_CHARS:].splitlines():
        why = next((why for why in _NOT_WRITTEN if why in line), None)
        if why is None:
            continue
        before = line[:line.index(why)][-2000:].rstrip(_AROUND_PATH)
        named = re.split(f"[{_AROUND_PATH}]", before)[-1]
        if not named or (why == "Permission denied" and not _WRITING.search(before)):
            continue
        for root in roots:
            # A path without a folder is one below the project, where the build runs.
            path = os.path.normpath(os.path.join(root, named))
            if path != root and not path.startswith(root + os.sep):
                continue
            while path != root and not os.path.exists(path):
                path = os.path.dirname(path)
            if not os.access(path, os.W_OK):
                return True
    return False


def _build_stderr_tail(stderr: str | None, *, max_lines: int = 10,
                       max_chars: int = 2048) -> str:
    """Bounded, terminal-safe tail of a failed build's stderr.

    Returns ``""`` when there is nothing to show. The bounds apply to
    the PRE-escape text: the last ``max_lines`` lines within the last
    ``max_chars`` characters of the raw stderr. Build stderr is
    target-controlled text (traced builds run the repo's build
    scripts), so that window is then escaped via the
    ``core.security.log_sanitisation`` contract before it reaches the
    operator's terminal — escaping expands each non-printable byte to
    a ``\\xHH``/``\\uHHHH`` literal, so the returned string can run a
    small constant factor past ``max_chars`` but stays bounded by it.
    A clipped tail carries an explicit elision marker.
    """
    if not stderr:
        return ""
    window = stderr[-max_chars:]
    lines = window.splitlines()
    clipped = len(window) < len(stderr) or len(lines) > max_lines
    tail = "\n".join(lines[-max_lines:])
    detail = escape_nonprintable(tail, preserve_newlines=True)
    if clipped:
        detail = "[... earlier build output elided ...]\n" + detail
    return detail


def _end_of_build_output(log: str, *, max_chars: int = 2000, max_line: int = 400) -> str:
    """The last lines that the build wrote, from the end of a CodeQL creation log.

    CodeQL marks them and writes its own lines, often many, around them. For a
    build that wrote nothing, or one line longer than *log*, CodeQL's own
    messages remain. The build may print secrets, so they are taken out before
    anything is cut. Control characters stay: escape them to show the text.
    """
    lines = redact_secrets(log).split("\n")  # line-model: display text; a carriage return does not end a marked line
    kept = ([line for line in lines if "] [build-stdout] " in line or "] [build-stderr] " in line]
            or [line for line in lines if line.startswith("[")] or lines)
    half = max_line // 2
    text = "\n".join(line if len(line) <= max_line else f"{line[:half]} [...] {line[-half:]}" for line in kept)
    return text[-max_chars:]


def _digest_included(rel_parts: tuple[str, ...]) -> bool:
    """Whether a database-relative path is in the immutable digest
    subset: the two top-level identity files plus the ``db-*`` dataset
    relations, EXCLUDING any directory named ``cache`` (the evaluator
    cache under ``db-<lang>/default/cache/`` is the one place
    ``database analyze`` legitimately writes inside ``db-*``).
    ``results/``, ``log/`` and ``diagnostic/`` are analyze-writable
    and sit outside the subset entirely."""
    if len(rel_parts) == 1:
        return rel_parts[0] in ("codeql-database.yml", "src.zip")
    return rel_parts[0].startswith("db-") and "cache" not in rel_parts


def _refuse_walk_error(error: OSError) -> None:
    """``os.walk`` onerror callback for trust-bearing sweeps: re-raise
    instead of silently skipping. The default (``onerror=None``)
    swallows unreadable directories, so a mode-0 subdirectory would
    HIDE its entries from the sweep — a symlink the hostile-shape
    check never sees, content the digest never covers, a ``cache``
    dir the serve purge never clears. Callers catch OSError and treat
    the raise as refuse/miss."""
    raise error


def database_content_digest(db_path: Path) -> str | None:
    """sha256 fingerprint of the database's immutable content subset,
    or None when the tree is hostile-shaped or unreadable.

    The sidecar MAC (``packages.codeql.cache_integrity``) binds the
    metadata's CLAIMS; this digest binds the claims to the database
    BYTES the next run will analyse. ``database analyze`` holds a
    writable bind on the served DB, so a full-tree digest would
    false-miss after the first analyze — the digest therefore covers
    only the subset analyze never writes (see ``_digest_included``):
    the yml, ``src.zip`` (the source every snippet/coverage reader
    trusts), and the ``db-*`` relation files the evaluator actually
    queries. Swapping any of those swaps analysis ground truth.

    The walk doubles as the hostile-shape sweep and covers the WHOLE
    tree, excluded regions included: a symlink or special file
    anywhere rides into analyze's writable sandbox bind aimed wherever
    it points, so its presence refuses the database outright (None)
    rather than merely dropping it from the digest. The verdict is
    only decision-grade where the tree sits outside the build grant —
    promote and serve call this on post-rename canonical/kept paths.

    The manifest hashes each included file's relative path alongside
    its streamed content hash, so adding, removing, renaming, or
    rewriting a subset file all change the digest. Reads are fd-gated
    (O_NOFOLLOW + fstat regularity). OSError anywhere → None: callers
    treat None as refuse/miss, never as "unknown but fine". That
    includes walk enumeration errors (``_refuse_walk_error``): an
    unreadable directory would otherwise be skipped silently, hiding
    whatever it holds from both the digest and the shape sweep.
    """
    entries: list = []
    try:
        for root, dirs, files in os.walk(
            db_path, followlinks=False, onerror=_refuse_walk_error,
        ):
            root_path = Path(root)
            for name in dirs + files:
                info = os.lstat(os.path.join(root, name))
                if stat.S_ISLNK(info.st_mode) or not (
                    stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)
                ):
                    logger.warning(
                        "CodeQL database %s contains a symlink or "
                        "special file (%s) — refusing the tree",
                        db_path,
                        (root_path / name).relative_to(db_path).as_posix(),
                    )
                    return None
                if stat.S_ISREG(info.st_mode) and info.st_nlink > 1:
                    # A hard link is the symlink's quieter sibling: a
                    # second directory entry to the same inode lets
                    # the bytes be rewritten from OUTSIDE the tree
                    # after this verdict, unbinding the digest from
                    # what analyze will actually read — and analyze's
                    # writable bind on the tree writes the shared
                    # inode wherever else it is linked. ``codeql
                    # database create`` never hard-links inside its
                    # output, so any multiply-linked file is hostile
                    # shape, digest subset or not.
                    logger.warning(
                        "CodeQL database %s contains a multiply-linked "
                        "file (%s, nlink=%d) — refusing the tree",
                        db_path,
                        (root_path / name).relative_to(db_path).as_posix(),
                        info.st_nlink,
                    )
                    return None
            for name in files:
                rel = (root_path / name).relative_to(db_path)
                if _digest_included(rel.parts):
                    entries.append((rel.as_posix(), root_path / name))
        manifest = hashlib.sha256()
        for rel_posix, path in sorted(entries):
            file_hash = hashlib.sha256()
            with open_regular_gated(path, follow_symlinks=False) as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    file_hash.update(chunk)
            manifest.update(rel_posix.encode("utf-8") + b"\x00")
            manifest.update(file_hash.digest())
        return manifest.hexdigest()
    except (OSError, ValueError):
        return None


@dataclass
class DatabaseMetadata:
    """Metadata for CodeQL database."""
    repo_hash: str
    repo_path: str
    language: str
    created_at: str
    codeql_version: str
    build_command: str
    build_system: str
    file_count: int
    success: bool
    duration_seconds: float
    errors: list[str]
    database_path: str
    # Immutable-subset content digest minted at promote (see
    # database_content_digest). None only in legacy entries, which
    # read as serve misses and rebuild once.
    content_digest: str | None = None
    # The project's own build leaves files in the project. The database also
    # fits the source with those files.
    source_after_build: str | None = None

    def to_dict(self):
        return asdict(self)

    @staticmethod
    def from_dict(data: dict):
        fields = {f.name for f in __import__('dataclasses').fields(DatabaseMetadata)}
        return DatabaseMetadata(**{k: v for k, v in data.items() if k in fields})


@dataclass
class DatabaseResult:
    """Result of database creation."""
    success: bool
    language: str
    database_path: Path | None
    metadata: DatabaseMetadata | None
    errors: list[str]
    duration_seconds: float
    cached: bool = False  # Was this from cache?
    # Invocation outcomes, not a function-coverage or bug-detection verdict.
    extraction_summary: dict[str, int | bool] | None = None
    # The saved database that database_path is this run's copy of.
    saved_path: Path | None = None
    # Files that the build passed over, so CodeQL has not read them.
    not_compiled: list[str] = field(default_factory=list)
    # Whether that could not be checked after the build.
    build_unchecked: bool = False
    # Why this database was made without the build that was asked for.
    without_build: str = ""


_COPIES_OF_REPORTS: dict[str, Path] = {}


def database_of_report(entry: dict[str, Any], language: str) -> Path | None:
    """The database that a CodeQL report names, for a later step or a later run.

    The scan that wrote the report analysed its own copy, which is removed when
    its command ends. A later command gets a new copy of the saved database. If
    there is none any more, one line says so.
    """
    named, saved = entry.get("database_path"), entry.get("saved_database_path")
    if not isinstance(named, str) or not named:
        return None
    path = Path(named)
    present = (path / "codeql-database.yml").is_file()
    record = run_copies.record_of(path)
    if present and (record is None or run_copies.belongs_to_this_run(record)):
        return path
    earlier = _COPIES_OF_REPORTS.get(named)
    if earlier is not None and earlier.is_dir():
        return earlier
    if isinstance(saved, str) and saved:
        try:
            manager = DatabaseManager()
            known = manager.get_database_dir(Path(saved).parent.name, language)
            copy = manager.copy_for_run(known, language) if known == Path(saved) else None
        except (OSError, RuntimeError, ValueError) as exc:
            logger.debug("no copy of the database of an earlier scan: %s", exc)
            copy = None
        if copy is not None:
            _COPIES_OF_REPORTS[named] = copy
            return copy
    logger.warning(
        "The %s CodeQL database of the earlier scan is no longer there, so checks that need it "
        "are left out. Run /codeql or /agentic again to make a new one", language)
    return None


def old_cli_runs_project_build(language: str) -> bool:
    """The one place that decides what a verified old CLI does.

    For a CLI without the build-free mode for *language*: ``True`` runs the
    project's own build (sandboxed and disclosed), ``False`` leaves the
    language out. Never asked because of a missing answer.
    """
    return language != "cpp"


class CodeQLNotInstalled(RuntimeError):
    """There is no CodeQL to run."""


class DatabaseManager:
    """
    Manages CodeQL database lifecycle.

    Features:
    - Database creation with build command support
    - SHA256-based caching (reuse databases for unchanged repos)
    - Parallel database creation for multi-language repos
    - Database validation and integrity checking
    - Automatic cleanup of old databases
    """

    # Auto-cleanup runs at most once per process (the tree walk is
    # pointless to repeat for every manager a run constructs).
    _auto_cleanup_done = False

    def __init__(self, db_root: Path | None = None, codeql_cli: str | None = None) -> None:
        """
        Initialize database manager.

        Args:
            db_root: Root directory for databases (defaults to RaptorConfig.CODEQL_DB_DIR)
            codeql_cli: Path to CodeQL CLI (auto-detected if None)
        """
        self.db_root = db_root or RaptorConfig.get_codeql_db_dir()

        # Detect CodeQL CLI
        _cli = codeql_cli or self._detect_codeql_cli()
        # Resolve symlinks (pip/user installs land a ~/.local/bin
        # symlink pointing at the real distribution). The sandbox
        # bind-mounts the RESOLVED parent dir (_sandbox_tool_paths),
        # so invoking via the symlink path would fail the mount-ns
        # visibility check and silently degrade the whole DB build
        # to the Landlock-only fallback.
        from packages.codeql._bootstrap import resolve_bootstrap
        _cli = resolve_bootstrap(_cli)
        self.codeql_cli = os.path.realpath(_cli) if _cli else _cli
        if not self.codeql_cli:
            msg = "CodeQL CLI not found. Set CODEQL_CLI environment variable or install CodeQL."
            raise CodeQLNotInstalled(msg)

        # Refused/unavailable tools must not create an otherwise unused cache.
        # Docker's default for --tmpfs is noexec, but a build script in there is run.
        advice = (f"In a container, add --tmpfs {self.db_root}:exec,mode=1777 to docker run; "
                  "otherwise make the folder writable for your user.")
        try:
            self.db_root.mkdir(parents=True, exist_ok=True)
        except OSError as error:
            if error.errno not in (errno.EACCES, errno.EPERM, errno.EROFS):
                raise
            raise PermissionError(cannot_write(
                self.db_root, "where the CodeQL databases go", error, advice)) from error
        if not os.access(self.db_root, os.W_OK | os.X_OK):
            # Databases that are already there may still be of use.
            logger.warning("%s", cannot_write(
                self.db_root, "where the CodeQL databases go", PermissionError(errno.EACCES, "Permission denied"), advice))

        logger.info("Database manager initialized: %s", self.db_root)
        logger.info("CodeQL CLI: %s", self.codeql_cli)

        # CODEQL_DB_AUTO_CLEANUP: the read side (get_cached_database)
        # already refuses databases older than CODEQL_DB_CACHE_DAYS, so
        # everything past the threshold is disk the cache will never
        # serve again — reclaim it here. Only for the DEFAULT root: a
        # caller-supplied db_root (tests, ad-hoc tooling) manages its
        # own lifecycle. Best-effort — a cleanup failure must never
        # block the run.
        if (db_root is None
                and getattr(RaptorConfig, "CODEQL_DB_AUTO_CLEANUP", False)
                and not DatabaseManager._auto_cleanup_done):
            DatabaseManager._auto_cleanup_done = True
            try:
                self.cleanup_old_databases(
                    days=getattr(RaptorConfig, "CODEQL_DB_CACHE_DAYS", 7),
                )
            except Exception as exc:  # noqa: BLE001 — reclaim is optional
                logger.debug("auto-cleanup of old databases failed: %s", exc)

    def _sandbox_tool_paths(self) -> list:
        """Mount-ns bind dirs needed for codeql to run. See QueryRunner
        equivalent — same rationale (codeql install root rarely lives
        in /usr/bin)."""
        from .tool_paths import codeql_tool_paths
        return codeql_tool_paths(self.codeql_cli)

    def _detect_codeql_cli(self) -> str | None:
        """Detect CodeQL CLI path.

        `os.path.isfile` + `os.access(path, X_OK)` — the same validation
        as the sibling `packages/codeql._resolve_cli`. Pre-fix the
        env-var path was accepted on `X_OK` alone: `CODEQL_CLI=/etc/passwd`
        would have us shell out to a non-executable file (OSError at
        subprocess.run with a confusing stderr), and `CODEQL_CLI=/usr/bin`
        — a directory, which carries the x bit — slipped straight through
        to the same fate. An invalid explicit setting warns loudly rather
        than being silently ignored: the operator set it on purpose, so a
        quiet fall-through to a different PATH binary masks the typo.
        """
        import os

        # Check environment variable
        env_cli = os.environ.get("CODEQL_CLI")
        if env_cli:
            if os.path.isfile(env_cli) and os.access(env_cli, os.X_OK):
                return os.path.realpath(env_cli)
            logger.warning(
                "CODEQL_CLI=%r is not an executable file; "
                "falling back to PATH lookup for 'codeql'",
                env_cli,
            )

        # Check PATH (shutil.which already requires X_OK)
        cli_path = shutil.which("codeql")
        if cli_path:
            return os.path.realpath(cli_path)

        return None

    def get_codeql_version(self) -> str | None:
        """Fresh CodeQL version, using the same parser as query compatibility."""
        from .version_probe import read_codeql_version
        return read_codeql_version(self.codeql_cli) if self.codeql_cli is not None else None

    def supports_buildless(self, language: str) -> tuple:
        """Probe whether the CLI supports ``--build-mode=none`` for *language*.

        Returns ``(supported, detail)`` — ``detail`` is the version on
        success, a human-readable reason on failure.  Version floors
        come from :data:`BUILDLESS_MIN_VERSIONS`; a language absent
        from that table has no buildless mode and reads as
        unsupported.  Never raises.

        An unknown version is not an old one. The CLI is then asked
        whether it knows the option, and only its own refusal reads as
        unsupported. Without any answer the result is ``(True,
        why_unknown(cli))``: extraction uses the build-free mode, which an old
        CLI refuses, and the project's build never runs because of a
        missing answer. Verified results are cached per manager instance
        and language.
        """
        cache: dict[str, tuple[bool, str]] = getattr(self, "_buildless_probes", None)  # type: ignore[assignment]
        if cache is None:
            self._buildless_probes: dict[str, tuple[bool, str]] = {}
            cache = self._buildless_probes
        if language in cache:
            return cache[language]
        min_version = BUILDLESS_MIN_VERSIONS.get(language)
        if min_version is None:
            result = (
                False,
                f"--build-mode=none has no supported version floor for "
                f"language {language!r}",
            )
            cache[language] = result
            return result
        version = self.get_codeql_version()
        parts = None
        if version:
            try:
                parts = tuple(int(p) for p in version.split(".")[:3])
            except ValueError:
                logger.warning("unparseable CodeQL version %r", version)
        if parts is None:
            from .version_probe import build_free_option_refused, why_unknown
            if not build_free_option_refused(self.codeql_cli):
                reason = why_unknown(self.codeql_cli)
                logger.warning("%s: %s if results are missing. Using the build-free mode.",
                               language, reason)
                return True, reason
            result = (False, "this CodeQL CLI does not know --build-mode=none")
        elif parts < min_version:
            result = (
                False,
                (
                    f"CodeQL {version} < "
                    f"{'.'.join(map(str, min_version))} "
                    f"— {language} --build-mode=none unsupported"
                ),
            )
        else:
            result = (True, str(version))
        cache[language] = result
        return result

    def supports_buildless_cpp(self) -> tuple:
        """Back-compat wrapper: :meth:`supports_buildless` for cpp."""
        return self.supports_buildless("cpp")

    def compute_repo_hash(self, repo_path: Path, source: SourceManifest | None = None,
                          out_dir: Path | None = None) -> str:
        """Cache key: the project's path and the content of all its files.

        See :mod:`packages.codeql.source_identity`. A tree that cannot be read
        completely gets a new key on every call, so nothing is reused for it.
        *source* is the manifest, if the caller has already read it.
        """
        if source is None:
            source = source_manifest(repo_path, self.db_root, out_dir)
        return manifest_digest(repo_path, source)

    def get_database_dir(self, repo_hash: str, language: str) -> Path:
        """Get database directory path."""
        return self.db_root / repo_hash / f"{language}-db"

    def get_metadata_path(self, repo_hash: str, language: str) -> Path:
        """Get metadata file path."""
        return self.db_root / repo_hash / f"{language}-metadata.json"

    def load_metadata(self, repo_hash: str, language: str) -> DatabaseMetadata | None:
        """Load database metadata from disk.

        Authentication: the sidecar steers the serve decision, the
        extraction-mode contract and both eviction legs, so it must
        verify against this install's MAC key before any field is
        trusted (``packages.codeql.cache_integrity``). The slot name
        is derived from THIS lookup's arguments — a validly-stamped
        sidecar copied over another slot's filename fails here.
        Verification failure is the miss path (None): consumers demote
        exactly as they do for missing metadata, and legacy unstamped
        sidecars rebuild once and re-stamp.

        An entry that could not be checked, because its key is busy,
        refused or switched off, is a miss too, but nothing is known
        about it: :meth:`_read_metadata` raises instead, for callers
        that would delete the database.
        """
        try:
            return self._read_metadata(repo_hash, language)
        except EntryUnchecked as unchecked:
            logger.warning(
                "Cached %s metadata for %s could not be checked (%s) — not "
                "using the cached database for this request; it is kept",
                language, repo_hash, unchecked)
            return None

    def _read_metadata(self, repo_hash: str, language: str) -> DatabaseMetadata | None:
        """:meth:`load_metadata`, raising ``EntryUnchecked`` when unchecked."""
        metadata_path = self.get_metadata_path(repo_hash, language)
        if not metadata_path.exists():
            return None

        data = load_json(metadata_path)
        if data is None:
            return None
        from packages.codeql import cache_integrity
        if not cache_integrity.verify_entry(f"{repo_hash}/{language}", data):
            logger.warning(
                "Cached %s metadata for %s failed integrity verification "
                "(unstamped, tampered, or copied from another slot) — "
                "treating as a cache miss; the database will be rebuilt "
                "and re-stamped", language, repo_hash,
            )
            return None
        data.pop(cache_integrity.TOKEN_KEY, None)
        try:
            if not isinstance(data, dict) or type(data.get("success")) is not bool:
                raise ValueError("database success metadata must be Boolean")
            return DatabaseMetadata.from_dict(data)
        except Exception as e:  # noqa: BLE001 — best-effort; never fail the run
            logger.warning("Failed to load metadata: %s", e)
            return None

    def save_metadata(self, metadata: DatabaseMetadata) -> None:
        """Save database metadata to disk, stamped with the cache
        integrity token (``packages.codeql.cache_integrity``) so
        readers can verify it before trusting it. With an unusable
        key the sidecar persists unstamped — readers then miss and
        rebuild, the honest degradation."""
        metadata_path = Path(metadata.database_path).parent / f"{metadata.language}-metadata.json"
        metadata_path.parent.mkdir(parents=True, exist_ok=True)

        from packages.codeql import cache_integrity
        entry = metadata.to_dict()
        try:
            entry = cache_integrity.stamp(f"{metadata.repo_hash}/{metadata.language}", entry)
        except (ExistingKeyRefused, ParentDataExclusionRefused) as refused:
            # The finished database must not be lost for want of a signature.
            entry.pop(cache_integrity.TOKEN_KEY, None)
            logger.warning(
                "%s database metadata saved unsigned (%s) — the database is "
                "usable now but will be rebuilt instead of reused",
                metadata.language, refused)
        try:
            save_json(metadata_path, entry)
        except Exception as e:  # noqa: BLE001 — best-effort; never fail the run
            logger.error("Failed to save metadata: %s", e)

    @staticmethod
    def _cache_ttl_days() -> int:
        """Operator TTL knob, one source of truth for every read /
        evict / cleanup path (RaptorConfig.CODEQL_DB_CACHE_DAYS)."""
        return getattr(RaptorConfig, "CODEQL_DB_CACHE_DAYS", 7)

    def get_cached_database(
        self,
        repo_path: Path,
        language: str,
        max_age_days: int | None = None,
        traced_build: bool | None = None,
        repo_hash: str | None = None,
        build_command: str | None = None,
        out_dir: Path | None = None,
        check_content: bool = True,
    ) -> Path | None:
        """
        Check if valid cached database exists.

        Args:
            repo_path: Repository path
            language: Programming language
            max_age_days: Maximum age of cached database in days
                (default: the operator TTL knob
                RaptorConfig.CODEQL_DB_CACHE_DAYS — the read path must
                honour the same TTL the auto-cleanup enforces, or a
                raised knob still serves nothing past the old
                hardcoded 7 days and a lowered one serves stale DBs)
            traced_build: The requested extraction mode — build mode
                is part of the cache contract, not just the build
                path. ``True`` (an explicit operator trust assertion)
                REFUSES a cached buildless or source-only DB with a
                visible rebuild note: those modes cannot see
                build-generated code, and silently serving them would
                misrepresent extraction fidelity for up to the whole
                cache TTL. A ``no-build`` entry (build detection ran
                and found nothing) is reused — the traced request
                would produce the same database.
                ``False`` serves a cached traced DB with a disclosure
                line (strictly higher fidelity; its build already ran
                when it was created — nothing untrusted executes by
                serving it). ``None`` (mode-agnostic callers, e.g.
                discovery probes) skips the check.
            repo_hash: Pre-computed repo hash to reuse — each compute
                reads the whole tree; create_database computes once and
                threads it through.
            build_command: The build command of a traced request. A
                traced database made with another command is a miss.
                ``None`` skips the check.
            out_dir: The folder for the results of this run. It does not
                count as source if it lies inside the project.
            check_content: Compare the bytes too. Left out by callers that
                check them on their own copy.

        Returns:
            Path of the saved database or None. It is never analysed: take a
            copy with :meth:`copy_for_run`.
        """
        if max_age_days is None:
            max_age_days = self._cache_ttl_days()
        if repo_hash is None:
            repo_hash = self.compute_repo_hash(repo_path, out_dir=out_dir)
        for slot in (repo_hash, *self._slots_after_build(repo_hash, language)):
            found = self._serve_slot(slot, repo_hash, language, max_age_days,
                                     traced_build, build_command, check_content)
            if found is not None:
                return found
        return None

    #: How many saved entries are looked at when they are searched.
    _MAX_SLOTS_SEARCHED = 1000

    def _slots_after_build(self, source_key: str, language: str) -> list[str]:
        """Entries whose build left the project as it is now, newest first.

        Only candidates: their signature is checked before one is used.
        """
        found: list[tuple[str, str]] = []
        try:
            for slot in itertools.islice(self.db_root.iterdir(), self._MAX_SLOTS_SEARCHED):
                if slot.name == source_key or not (slot / f"{language}-db").is_dir():
                    continue
                data = load_json(slot / f"{language}-metadata.json", max_bytes=1024 * 1024)
                if isinstance(data, dict) and data.get("source_after_build") == source_key:
                    found.append((str(data.get("created_at")), slot.name))
        except OSError as exc:
            logger.debug("saved databases not listed: %s", exc)
        return [name for _created, name in sorted(found, reverse=True)]

    def _serve_slot(
        self, repo_hash: str, source_key: str, language: str, max_age_days: int,
        traced_build: bool | None, build_command: str | None, check_content: bool,
    ) -> Path | None:
        """The database of one entry, if it passes every check for this request."""
        db_path = self.get_database_dir(repo_hash, language)
        metadata = self.load_metadata(repo_hash, language)

        if not db_path.exists() or not metadata:
            return None
        if source_key not in (repo_hash, metadata.source_after_build):
            return None

        # Check if database is valid
        if not metadata.success:
            logger.debug("Cached database marked as failed: %s", language)
            return None

        # Serve-time extraction-mode check (see the traced_build arg doc).
        if self._cached_mode_mismatch(metadata, language, traced_build):
            logger.warning(
                "Cached %s database was created in %s mode but this "
                "run requested a traced build — treating as a cache "
                "miss and rebuilding with the traced extractor (use "
                "the cached DB via a run without --traced-build if "
                "that was intended)",
                language,
                metadata.build_system,
            )
            return None
        other = self._cached_origin_mismatch(metadata, traced_build, build_command)
        if other:
            logger.info("Cached %s database was made with another %s — "
                        "treating as a cache miss and rebuilding", language, other)
            return None
        if (
            traced_build is False
            and language in BUILDLESS_DEFAULT_LANGUAGES
            and metadata.build_system != "buildless"
        ):
            logger.info(
                "Serving traced-build cached %s database to a "
                "buildless request (higher extraction fidelity; its "
                "build already ran when the cache entry was created)",
                language,
            )
        if (
            traced_build is False
            and language in SOURCE_EXTRACTED_LANGUAGES
            and metadata.build_system not in ("source-only", "no-build")
        ):
            logger.info(
                "Serving traced-build cached %s database to a "
                "source-only request (higher extraction fidelity; "
                "generated sources from the earlier build are included)",
                language,
            )

        # Check age
        try:
            created_at = datetime.fromisoformat(metadata.created_at)
            # Promote naive timestamps from pre-batch-396 metadata
            # to UTC so the comparison below doesn't TypeError.
            if created_at.tzinfo is None:
                created_at = created_at.replace(tzinfo=timezone.utc)
            age = datetime.now(timezone.utc) - created_at
            if age > timedelta(days=max_age_days):
                logger.info(rebuild_notice(language, "old"))
                return None
        except Exception as e:  # noqa: BLE001 — best-effort; never fail the run
            logger.debug("Failed to parse database age: %s", e)
            return None

        # Validate database integrity
        if not self.validate_database(db_path):
            logger.warning("Cached database failed validation: %s", language)
            return None

        # Content check, after the cheap gates: the DB bytes must
        # match the digest the promote stamped into the MAC'd sidecar
        # (database_content_digest — immutable subset only, so
        # analyze's own writes don't false-miss). A missing digest is
        # a legacy entry (the MAC stops anyone stripping the field
        # from a stamped sidecar): one-time rebuild, same posture as
        # the unstamped-sidecar upgrade path. A None recompute means
        # the tree is unreadable or hostile-shaped (internal symlink /
        # special file) — never served either way.
        digest = database_content_digest(db_path) if check_content else metadata.content_digest
        if digest is None or metadata.content_digest != digest:
            logger.warning(
                "Cached %s database content does not match its stamped "
                "sidecar digest (legacy entry, modified immutable "
                "files, or an internal symlink) — treating as a cache "
                "miss and rebuilding", language,
            )
            return None

        logger.info("✓ Saved database fits for %s: %s", language, db_path)
        return db_path

    def copy_for_run(self, saved: Path, language: str) -> Path | None:
        """This run's own copy of a saved database, with its content checked.

        Only the copy is analysed. If there is no room for one, the run takes
        the saved database itself. The rename lets only one run win it, and the
        next scan builds a new one. ``None`` if neither works or the content is
        not the one in the signed record: the caller then builds.
        """
        metadata = self.load_metadata(saved.parent.name, language)
        content_digest = metadata.content_digest if metadata else None
        if not content_digest:
            return None
        for last_attempt in (False, True):
            folder: Path | None = None
            kept = False
            try:
                if not self._is_real_directory(saved):
                    return None
                folder = run_copies.new_folder(self.db_root, saved)
                target = folder / f"{language}-db"
                try:
                    copied = run_copies.copy(saved, target)
                except OSError as exc:
                    # Another scan may just have replaced the saved one.
                    logger.info("The saved %s database could not be copied (%s)", language, exc)
                    no_space = any(os.strerror(full) in str(exc)
                                   for full in (errno.ENOSPC, errno.EDQUOT))
                    if not no_space:
                        continue
                    copied = False
                if not copied:
                    logger.warning(
                        "Not enough disk space for a copy: this scan takes the saved %s database "
                        "itself, and the next scan makes a new one%s", language,
                        run_copies.space_of_others(self.db_root))
                    os.rename(saved, target)
                    if not self._purge_unauthenticated_analysis_state(target, language):
                        return None
                if database_content_digest(target) == content_digest:
                    kept = True
                    return target
                logger.debug("the copy of the saved %s database has other content", language)
                if not copied:
                    break
                if last_attempt:
                    self._set_aside_damaged(saved, language, content_digest)
            except OSError as exc:
                logger.warning("The saved %s database could not be taken for this scan (%s)",
                               language, exc)
                return None
            finally:
                if folder is not None and not kept:
                    rmtree_hardened(folder)
        logger.info(rebuild_notice(language, "damaged"))
        return None

    def _set_aside_damaged(self, saved: Path, language: str, recorded: str) -> None:
        """Rename a saved database that does not fit its signed record.

        Otherwise it would block its place, and every scan would build again.
        One that was put in place just now may only wait for its record: that
        is so if the record is older than the database and little time passed.
        A wrong answer, for example after a jump of the clock, costs a build and
        nothing else: every scan checks its own copy.
        """
        try:
            placed = os.lstat(saved).st_ctime
            written = os.lstat(self.get_metadata_path(saved.parent.name, language)).st_ctime
            metadata = self.load_metadata(saved.parent.name, language)
            if metadata is None or metadata.content_digest != recorded:
                return  # Replaced by another scan in the meantime.
            if written < placed and (0 <= time.time() - placed
                                     < RaptorConfig.CODEQL_DB_MISSING_METADATA_GRACE):
                return
            aside = saved.with_name(self._stale_marker_name(saved))
            os.rename(saved, aside)
            os.utime(aside, None)
        except OSError as exc:
            logger.debug("damaged %s database not set aside: %s", language, exc)

    def _copy_of_new(self, built: Path, language: str, saved: Path) -> Path | None:
        """This run's copy of a database it has just built and not saved yet.

        Made first, so nothing another scan does to the saved one matters here.
        """
        folder: Path | None = None
        own: Path | None = None
        reason = "Not enough disk space for a copy"
        try:
            folder = run_copies.new_folder(self.db_root, saved)
            target = folder / f"{language}-db"
            if run_copies.copy(built, target):
                reason = "It has links or cannot be read completely"
                if database_content_digest(target) is not None:
                    own = target
        except OSError as exc:
            reason = f"No copy could be made: {str(exc)[:300]}"
        finally:
            if folder is not None and own is None:
                rmtree_hardened(folder)
        if own is None:
            logger.warning("The new %s database is used for this scan only, and the next scan "
                           "builds it again. %s%s", language, reason,
                           run_copies.space_of_others(self.db_root))
        return own

    def _move_to_run_folder(self, kept: Path, language: str, saved: Path) -> Path:
        """Put a database that is used once where it is removed with the run."""
        folder: Path | None = None
        try:
            folder = run_copies.new_folder(self.db_root, saved)
            target = folder / f"{language}-db"
            os.rename(kept, target)
        except OSError as exc:
            logger.debug("%s stays where it is: %s", kept, exc)
            if folder is not None:
                rmtree_hardened(folder)
            return kept
        self._remove_kept(kept)
        return target

    def reuse_for_run(self, repo_path: Path, language: str,
                      out_dir: Path | None = None) -> Path | None:
        """This run's copy of the saved database that fits the source as it is now."""
        saved = self.get_cached_database(repo_path, language, out_dir=out_dir,
                                         check_content=False)
        return self.copy_for_run(saved, language) if saved else None

    def _reuse(
        self, repo_path: Path, repo_hash: str, language: str, *, traced_build: bool | None,
        build_command: str | None, start_time: float,
    ) -> DatabaseResult | None:
        """The result for a saved database that fits, with a copy for this run."""
        saved = self.get_cached_database(
            repo_path, language, traced_build=traced_build, repo_hash=repo_hash,
            build_command=build_command, check_content=False,
        )
        if not saved:
            return None
        own = self.copy_for_run(saved, language)
        if own is None:
            return None
        return DatabaseResult(
            success=True, language=language, database_path=own, saved_path=saved,
            metadata=self.load_metadata(saved.parent.name, language),
            extraction_summary=report_cpp_extraction(own) if language == "cpp" else None,
            errors=[], duration_seconds=time.time() - start_time, cached=True,
        )

    def _purge_unauthenticated_analysis_state(
        self, db_path: Path, language: str,
    ) -> bool:
        """Strip analyze-writable state from a database served FROM
        CACHE (the serve path and the lost-race sibling adoption).

        The content digest deliberately excludes ``results/``,
        ``log/``, ``diagnostic/`` and any ``cache`` directory under
        ``db-*`` — ``database analyze`` legitimately writes there, so
        covering them would false-miss every serve after the first
        analyze. But ``--no-rerun`` (the default analyze mode when no
        model packs are staged — see QueryRunner) REUSES result and
        evaluator-cache state found inside the database: anyone who
        can write the cache tree could plant pre-baked query results
        under a digest-clean tree and have them emitted as this run's
        SARIF verdicts without any query ever running. A cache serve
        therefore clears those regions first; the honest cost is one
        query re-evaluation per serve. Fresh builds are never purged —
        their analyze state is this run's own output.

        Returns False when any removal failed: the unauthenticated
        bytes are still in the tree and the caller must treat the
        entry as unservable (cache miss / fall back to own staging).
        """
        doomed: list[Path] = []
        try:
            doomed.extend(child for child in db_path.iterdir()
                          if not run_copies.is_saved_state(child.name))
            for child in sorted(db_path.iterdir()):
                if (
                    not child.name.startswith("db-")
                    or child.is_symlink()
                    or not child.is_dir()
                ):
                    continue
                for root, dirs, _files in os.walk(
                    child, followlinks=False,
                    onerror=_refuse_walk_error,
                ):
                    doomed.extend(
                        Path(root) / name for name in dirs
                        if name == "cache"
                    )
        except OSError as e:
            logger.warning(
                "Could not sweep the cached %s database for "
                "analyze-written state (%s)", language, e,
            )
            return False
        for entry in doomed:
            try:
                info = os.lstat(entry)
            except FileNotFoundError:
                continue
            except OSError as e:
                logger.warning(
                    "Could not inspect analyze-written state in the "
                    "cached %s database (%s)", language, e,
                )
                return False
            if stat.S_ISDIR(info.st_mode):
                if not rmtree_hardened(entry):
                    logger.warning(
                        "Could not clear analyze-written directory "
                        "%s from the cached %s database",
                        entry.name, language,
                    )
                    return False
            else:
                try:
                    os.unlink(entry)
                except OSError as e:
                    logger.warning(
                        "Could not clear analyze-written entry %s "
                        "from the cached %s database (%s)",
                        entry.name, language, e,
                    )
                    return False
        return True

    @staticmethod
    def _cached_mode_mismatch(
        metadata: "DatabaseMetadata",
        language: str,
        traced_build: bool | None,
    ) -> bool:
        """True when a cached entry cannot satisfy an explicit traced
        request because it was created in buildless or source-only
        mode. ``no-build`` comes from a create that ran build detection
        and found no command, so a traced request would produce the
        same database and reuses it."""
        if traced_build is not True:
            return False
        return (
            language in BUILDLESS_DEFAULT_LANGUAGES
            and metadata.build_system == "buildless"
        ) or (
            language in SOURCE_EXTRACTED_LANGUAGES
            and metadata.build_system == "source-only"
        )

    def _cached_origin_mismatch(
        self, metadata: "DatabaseMetadata", traced_build: bool | None, build_command: str | None,
    ) -> str:
        """What else differs from this request; empty when nothing does.

        A CLI that does not tell its version now or did not tell it then
        counts as another one.
        """
        if traced_build and build_command is not None and metadata.build_command != build_command:
            return "build command"
        version = self.get_codeql_version()
        if version is None:
            return "CodeQL version, or this one did not tell its version"
        if metadata.codeql_version != version:
            return "CodeQL version"
        return ""

    def _say_why_not_reused(self, repo_path: Path, repo_hash: str, language: str) -> None:
        """One line if this project has a database, but of other source content.

        Only for the message: what is reused is decided by the key alone.
        """
        try:
            for slot in itertools.islice(self.db_root.iterdir(), self._MAX_SLOTS_SEARCHED):
                if slot.name == repo_hash or not (slot / f"{language}-db").is_dir():
                    continue
                data = load_json(slot / f"{language}-metadata.json", max_bytes=1024 * 1024)
                if isinstance(data, dict) and data.get("repo_path") == str(repo_path):
                    # Names of another length come from older versions.
                    logger.info(rebuild_notice(
                        language, "source" if len(slot.name) == len(repo_hash) else "version"))
                    return
        except OSError as exc:
            logger.debug("saved databases not listed: %s", exc)

    #: Lost-promote-race verdicts (``_sibling_adoption_verdict``).
    _SIBLING_ADOPT = "adopt"
    _SIBLING_EVICT = "evict"
    _SIBLING_STAGING = "staging"

    def _sibling_adoption_verdict(
        self,
        canonical_path: Path,
        repo_hash: str,
        language: str,
        traced_build: bool | None,
        build_command: str | None = None,
    ) -> str:
        """Lost-promote-race triage: what to do about the canonical
        that beat our own just-built staging DB into the slot.

        Returns ``"adopt"`` (analyse the sibling's canonical),
        ``"evict"`` (rename it out of the slot and retry-promote our
        staging) or ``"staging"`` (leave the slot alone and analyse
        from our own detached staging).

        The tree at canonical was installed by a process we cannot
        see — a genuine sibling's promote, or anything else able to
        create the dirent (the pre-flight raises on ANY existing
        canonical, including an empty placeholder). Shape checks alone
        authenticate nothing, so adoption demands the serve-time
        standard: a MAC-verified metadata sidecar whose stamped
        content digest matches a fresh recompute over the tree we are
        about to analyse. Without that proof the tree may equally be a
        winner whose ``save_metadata`` has not landed yet (the rename
        lands first) or a planted database — so we neither adopt it
        (queries would run over unauthenticated content) nor evict it
        (churning a genuine winner mid-race): we analyse from our own
        staging and let serve-time lookups judge the slot once its
        sidecar lands. Eviction stays reserved for trees that are
        broken outright (shape validation fails, or the digest refuses
        the tree over an internal symlink / special file) and for
        authenticated entries that cannot satisfy a traced request
        (lower-fidelity build mode) — the pre-existing legs.
        """
        if not self.validate_database(canonical_path):
            return self._SIBLING_EVICT
        digest = database_content_digest(canonical_path)
        if digest is None:
            return self._SIBLING_EVICT
        metadata = self.load_metadata(repo_hash, language)
        if (
            metadata is None
            or not metadata.content_digest
            or metadata.content_digest != digest
        ):
            return self._SIBLING_STAGING
        if (self._cached_mode_mismatch(metadata, language, traced_build)
                or self._cached_origin_mismatch(metadata, traced_build, build_command)):
            return self._SIBLING_EVICT
        return self._SIBLING_ADOPT

    def _evict_mode_mismatched_canonical(
        self,
        repo_hash: str,
        language: str,
        traced_build: bool | None,
        build_command: str | None = None,
    ) -> None:
        """Rename a mode-mismatched canonical out of the cache slot.

        A serve-time miss alone is not enough: the atomic-promote
        flow treats ANY valid canonical as a lost race and would hand
        the surviving lower-fidelity DB right back to the traced run
        that just rebuilt (outcome B in the promote comment). Evicting
        the mismatched entry up front lets the rebuild land."""
        canonical = self.get_database_dir(repo_hash, language)
        if not canonical.exists():
            return
        metadata = self.load_metadata(repo_hash, language)
        if metadata is None or not (
            self._cached_mode_mismatch(metadata, language, traced_build)
            or self._cached_origin_mismatch(metadata, traced_build, build_command)
        ):
            return
        logger.info(
            "Evicting cached %s database (%s entry, CodeQL %s): it does "
            "not fit this request",
            language, metadata.build_system, metadata.codeql_version,
        )
        try:
            marker = canonical.with_name(self._stale_marker_name(canonical))
            os.rename(canonical, marker)
            os.utime(marker, None)
        except OSError:
            pass  # raced with another evictor; harmless

    # Concurrent-write safety: build-in-staging + atomic-promote pattern.
    # Two parallel /codeql runs against the same target+language used to
    # race on direct in-place writes to <db_root>/<repo_hash>/<language>-db,
    # corrupting whichever finished second. Each writer now builds in its
    # own staging dir on the same filesystem as canonical, then attempts
    # atomic os.rename to canonical. First to finish wins the cache slot;
    # losers cleanup their staging and use the winner's canonical. No lock,
    # no warning, no corruption — readers never see a partial DB because
    # the canonical slot is only ever replaced atomically by a complete one.

    def _staging_path(self, repo_hash: str, language: str) -> Path:
        """Return the per-call staging WORKSPACE, a sibling of canonical.

        The workspace is the sandbox output= grant for the build: the
        DB target nests inside it (``<workspace>/<language>-db``)
        alongside the sandbox fake home / CodeQL caches (``.home/``),
        so a traced build's write authority ends at this call's own
        scratch and never reaches the shared cache slot.

        Same-parent-dir as canonical is required so the promote
        os.rename is atomic — cross-fs rename falls back to
        copy-then-delete which is non-atomic and would let readers see
        partial state.

        **Unique per call** — PID plus a 4-byte random suffix — so
        concurrent writers never share a staging dir whether they are
        separate processes OR threads in one process
        (create_databases_parallel runs create_database on a
        ThreadPoolExecutor; each submission gets its own path from
        its own call).

        Uniqueness suffix: PID alone is NOT sufficient when two writers
        live in DIFFERENT PID namespaces (containers) but share a
        bind-mounted db_root. Two containers can both report
        `os.getpid() == 1` (their per-ns init) and silently collide on
        `.staging-<language>-1`. Append a 4-byte random uniquifier so
        cross-namespace writers stay isolated even if their PID
        coincides. The `_gc_stale_markers` path globs `.staging-*` so
        the trailing uniquifier doesn't break orphan cleanup.
        """
        canonical = self.get_database_dir(repo_hash, language)
        return (
            canonical.parent
            / f".staging-{language}-{os.getpid()}-{secrets.token_hex(4)}"
        )

    def _stale_marker_name(self, canonical: Path) -> str:
        """Build a unique stale-marker name for an evicted canonical.

        Uses time.time_ns() (nanoseconds since epoch, UTC) so two
        evictions from the same process within the same wall-clock
        second get distinct names — int(time.time()) would collide and
        the second os.rename would fail with ENOTEMPTY, leaving the
        (now-twice-detected-as-stale) canonical in place.

        Note: timestamp here is UTC nanoseconds since epoch; unique_run_suffix
        in core/run/output.py uses local-time strftime. Inconsistent but
        intentional — both serve uniqueness, not timezone consistency.
        """
        return f"{canonical.name}.stale.{time.time_ns()}.{os.getpid()}"

    @staticmethod
    def _salvage_creation_log(staging_path: Path, tail_bytes: int = 65536) -> str:
        """Return the tail of the newest CodeQL creation log, or "".

        ``codeql database create`` writes ``log/database-create-*.log``
        inside the (staging) database dir; on failure that file holds
        the extractor's real error while the CLI stderr only names the
        failing build step.
        """
        if tail_bytes <= 0:
            return ""
        try:
            log_dir = staging_path / "log"
            if log_dir.is_symlink():
                # The staging tree is build output — the untrusted
                # build can plant log/ as a symlink, re-rooting the
                # glob into a directory it chooses. The matched file
                # itself is fd-gated below (O_NOFOLLOW + regularity),
                # but the directory hop is not; a linked log dir is
                # never legitimate ``codeql database create`` output.
                return ""
            newest = max(
                log_dir.glob("database-create-*.log"),
                default=None,
            )
            if newest is None:
                return ""
            with open_regular_gated(newest, follow_symlinks=False) as log:
                size = log.seek(0, os.SEEK_END)
                log.seek(max(0, size - tail_bytes))
                data = log.read(tail_bytes)
            return data.decode("utf-8", errors="replace")
        except (OSError, ValueError):
            return ""

    def _gc_stale_markers(
        self, repo_dir: Path, max_age_seconds: float = 3600, *,
        dry_run: bool = False,
    ) -> list[str]:
        """Reclaim abandoned staging, evicted, and fallback entries.

        Cache-miss callers retain the 1h scratch / 24h fallback grace.
        Full-cache maintenance can request a longer grace for BOTH pools.
        Symlinks are aged and unlinked themselves, never traversed.
        """
        if (isinstance(max_age_seconds, bool)
                or not isinstance(max_age_seconds, (int, float))
                or max_age_seconds < 0):
            return []
        try:
            if not math.isfinite(max_age_seconds):
                return []
            if not stat.S_ISDIR(repo_dir.lstat().st_mode):
                return []
            entries = list(repo_dir.iterdir())
        except (OSError, OverflowError):
            return []
        now = time.time()
        if not math.isfinite(now):
            return []
        cutoff = now - max_age_seconds
        kept_cutoff = now - max(24 * 3600, max_age_seconds)
        deleted = []
        for entry in entries:
            name = entry.name
            if name.startswith(".kept-"):
                entry_cutoff = kept_cutoff
            elif (name.startswith(".staging-")
                    or re.fullmatch(r".+-db\.stale\.[0-9]+\.[0-9]+", name)):
                entry_cutoff = cutoff
            else:
                continue
            try:
                info = entry.lstat()
                if not math.isfinite(info.st_mtime) or info.st_mtime >= entry_cutoff:
                    continue
                if name.startswith(".kept-") and run_copies.owner_is_alive(
                    load_json(entry.with_name(f"{name.removesuffix('.owner')}.owner"),
                              max_bytes=64 * 1024),
                    now - info.st_mtime,
                ):
                    continue
                if not dry_run:
                    if stat.S_ISDIR(info.st_mode):
                        if not rmtree_hardened(entry):
                            continue
                    else:
                        entry.unlink()
                logger.info("%s CodeQL cache scratch: %s",
                            "Would delete" if dry_run else "Deleted", entry)
                deleted.append(str(entry))
            except OSError:
                continue
        return deleted

    @staticmethod
    def _is_real_directory(path: Path) -> bool:
        """lstat-based dirent-type gate: True only for an actual
        directory. A symlink (even one resolving to a directory), a
        regular file or a FIFO refuses — the dirent is never
        followed. Missing/unstatable paths refuse too."""
        try:
            return stat.S_ISDIR(os.lstat(path).st_mode)
        except OSError:
            return False

    @staticmethod
    def _remove_planted_dirent(path: Path, language: str) -> None:
        """Remove a non-directory dirent a hostile build left where a
        database was expected. ``os.unlink`` never follows, so only
        the planted entry itself is removed; a still-real directory is
        never reachable here (callers gate on _is_real_directory)."""
        logger.error(
            "✗ %s database path is not a real directory — the traced "
            "build swapped a symlink or non-directory into place; "
            "removing the planted entry and refusing the build output",
            language,
        )
        try:
            os.unlink(path)
        except OSError as e:
            logger.error(
                "could not remove planted database entry %s: %s", path, e,
            )

    def _detach_staging_from_gc(
        self, staging_path: Path, language: str, *,
        slot_dir: Path | None = None,
    ) -> Path | None:
        """Move a kept-as-final staging DB out of the staging GC's scope.

        The promote-failure fallbacks hand the caller a DB living
        inside a `.staging-*` workspace, but _gc_stale_markers reaps
        any `.staging-*` entry older than 1h on every sibling run's
        cache miss — a long-running analysis (routinely >1h on large
        DBs) could have its database rmtree'd out from under it
        mid-query. A rename to a `.kept-*` name (24h GC TTL instead of
        1h) under ``slot_dir`` — the cache slot, same filesystem, so
        still atomic — keeps already-open FDs valid. ``slot_dir`` must
        lift the DB OUT of the per-call workspace: a `.kept-*` name
        nested inside a `.staging-*` workspace would still die with
        the workspace's own 1h GC (or the create_database finally).
        Defaults to the staging path's parent for flat layouts.

        Returns ``None`` — refusal — in two cases. (1) The detached
        entry is not a real directory: the returned path becomes the
        analysed database, and a symlink here would ride into
        ``database analyze``'s WRITABLE sandbox bind, so a swapped
        dirent (a build orphan holds write on the workspace hierarchy)
        is removed, never served. (2) The rename itself fails: the DB
        then stays INSIDE the workspace — inside the orphan's write
        grant — where any lstat verdict is a raceable snapshot (the
        orphan can even force this leg deterministically: Landlock
        does not mediate chmod, so a 0o500 workspace fails every
        rename out of it while passing every read-side check). A path
        the grant can still reach is never returned.
        """
        kept = (
            slot_dir if slot_dir is not None else staging_path.parent
        ) / f".kept-{language}-{os.getpid()}-{secrets.token_hex(4)}"
        try:
            save_json(kept.with_name(f"{kept.name}.owner"), run_copies.owner_record())
            os.rename(staging_path, kept)
        except OSError as e:
            logger.error(
                "✗ could not move the fallback %s DB out of the build "
                "grant's reach (%s) — refusing to serve a database the "
                "build's own processes can still rewrite", language, e,
            )
            self._remove_kept(kept)
            return None
        if not self._is_real_directory(kept):
            self._remove_planted_dirent(kept, language)
            self._remove_kept(kept)
            return None
        # Same hostile-shape sweep as the promote sites, on the same
        # decision-grade footing (kept now sits outside the build
        # grant): the returned path becomes the analysed database, so
        # an internal symlink or special file refuses the whole tree.
        if database_content_digest(kept) is None:
            logger.error(
                "✗ fallback %s DB tree was refused (internal "
                "symlink/special file or unreadable content) — "
                "refusing to serve it", language,
            )
            self._remove_kept(kept)
            return None
        return kept

    @staticmethod
    def _remove_kept(kept: Path) -> None:
        """Remove a database beside the saved one that this scan does not need."""
        if os.path.lexists(kept):
            rmtree_hardened(kept)
        try:
            kept.with_name(f"{kept.name}.owner").unlink(missing_ok=True)
        except OSError as exc:
            logger.debug("record of %s not removed: %s", kept, exc)

    def _evict_stale_canonical(
        self, repo_hash: str, language: str, max_age_days: int,
    ) -> None:
        """Atomically rename the canonical DB out of the way if it's
        stale (older than `max_age_days`), missing metadata for longer
        than the grace period, or has malformed metadata — so future
        cache lookups see a miss and trigger rebuild.

        Reader-safety caveat: files a reader had OPEN before the rename
        keep working — POSIX rename moves the directory entry, not the
        underlying inode, and existing FDs reference the inode. But
        readers doing NEW opens through the canonical path after the
        rename will fail (path no longer points to the dir). CodeQL
        queries open dataset chunks lazily during execution, so a query
        in flight when we evict can break mid-run. Eviction only fires
        on canonicals that are stale-by-age, missing metadata for >60s
        (a plausibly-orphaned writer), or malformed — so the impact is
        bounded to operators who chose to query already-broken data.

        In-flight writer protection: the missing-metadata case applies
        a grace period (`RaptorConfig.CODEQL_DB_MISSING_METADATA_GRACE`)
        so a sibling in the post-promote / pre-save-metadata window
        doesn't get its fresh canonical evicted.
        """
        canonical = self.get_database_dir(repo_hash, language)
        if not canonical.exists():
            return  # nothing to evict; short-circuit before load_metadata
        try:
            metadata = self._read_metadata(repo_hash, language)
        except EntryUnchecked:
            return  # Unchecked is not missing: never evict on it.
        # Evict if metadata is malformed, stale-by-age, or missing-for-long-
        # enough-to-rule-out-an-in-flight-writer. The grace period on the
        # missing-metadata case is the critical one — without it, this
        # function would race in-flight writers (see the config docstring
        # on CODEQL_DB_MISSING_METADATA_GRACE for the timing analysis).
        evict = False
        if metadata is None:
            try:
                age = time.time() - canonical.stat().st_mtime
            except OSError:
                return  # canonical disappeared mid-check; harmless
            if age >= RaptorConfig.CODEQL_DB_MISSING_METADATA_GRACE:
                evict = True
        else:
            try:
                created_at = datetime.fromisoformat(metadata.created_at)
                # Promote naive timestamps from pre-batch-396 metadata
                # to UTC so the comparison below doesn't TypeError.
                if created_at.tzinfo is None:
                    created_at = created_at.replace(tzinfo=timezone.utc)
                if datetime.now(timezone.utc) - created_at > timedelta(days=max_age_days):
                    evict = True
            except (ValueError, AttributeError, TypeError):
                # Malformed metadata can't come from an in-flight writer
                # because save_metadata uses atomic temp-rename — readers
                # see either the old or the new metadata, never partial.
                # So malformed = on-disk corruption / hand-edit / bug; no
                # grace period needed (no in-flight case to race).
                evict = True
        if not evict:
            return
        # Pre-check the canonical path right before rename so a race
        # with another evictor / cleanup process surfaces as a fast
        # short-circuit rather than as a silenced OSError. Without
        # this guard, the missing-canonical case fell through into
        # the `os.rename` at the bottom which raised ENOENT, which
        # the bare `except OSError` swallowed — so we couldn't
        # distinguish "harmless race" from "logic bug".
        try:
            real_canonical = canonical.resolve()
        except OSError:
            return  # canonical disappeared between metadata check and rename
        if not real_canonical.exists():
            return
        # Generate a unique marker — if a previous eviction crashed
        # mid-rename and left a marker behind, or two evictors raced
        # to the same `_stale_marker_name`, the second rename would
        # fail with ENOTEMPTY (POSIX rename refuses to clobber a
        # non-empty target directory). Append a short uniquifier so
        # the eviction always succeeds for the canonical-path case
        # we actually care about.
        marker = canonical.with_name(self._stale_marker_name(canonical))
        if marker.exists():
            marker = canonical.with_name(
                f"{self._stale_marker_name(canonical)}.{os.getpid()}.{int(time.monotonic_ns() % 1_000_000)}"
            )
        try:
            os.rename(canonical, marker)
            # Refresh the marker's mtime: rename preserves the
            # evicted DB's own (stale-by-definition) timestamp, so a
            # canonical evicted BECAUSE it aged out was GC-eligible
            # the moment it became a marker — the documented 1-hour
            # reader grace never held for exactly this marker class.
            os.utime(marker, None)
        except OSError:
            pass  # raced with another evictor; harmless

    def _goes_on_without_build(self, language: str, traced_build: bool) -> bool:
        """Whether a scan without a build follows if this attempt gives no database."""
        if not traced_build or language not in BUILDLESS_DEFAULT_LANGUAGES:
            return False
        supported, detail = self.supports_buildless(language)
        if not supported:
            logger.warning("The %s build gave no database, and a scan without a build is not "
                           "possible: %s", language, detail)
        return supported

    def _buildless_fallback(
        self,
        repo_path: Path,
        language: str,
        *,
        force: bool,
        audit_run_dir: Path | None,
        failed_errors: list[str],
        reason: str,
        log_file: str,
        could_not_write: bool = False,
    ) -> "DatabaseResult":
        """Retry a failed traced/autobuild create with ``--build-mode=none``.

        Only if :meth:`_goes_on_without_build` allowed it, so an attempt
        without a build never recurses.  *reason* says in words how the build
        ended, and *log_file* holds the details.  The user is told in one
        sentence, and in a second one if the build *could_not_write* into the
        project.  The result carries a provenance note in ``errors``, first
        if this attempt failed too, so that the reason of the failed build is
        the one that is reported.
        """
        logger.warning("%s", without_build_notice(language, reason, log_file))
        if could_not_write:
            logger.warning("%s", NOT_WRITABLE_NOTICE)
        # Said again at the end and in the report, without the log file.
        without_build = without_build_notice(language, reason)
        if could_not_write:
            without_build += f". {NOT_WRITABLE_NOTICE}"
        reason = "; ".join(failed_errors[:1]) or reason
        result = self.create_database(
            repo_path, language,
            build_system=None,
            force=force,
            audit_run_dir=audit_run_dir,
            traced_build=False,
        )
        if result.success:
            result.without_build = without_build
            result.errors.append(
                f"buildless fallback: the traced {language} build failed ({reason}) "
                "and extraction proceeded with --build-mode=none "
                "(reduced fidelity)"
            )
        else:
            result.errors.insert(0, (
                f"the traced {language} build failed ({reason}), "
                "and so did the repeat without a build"))
        return result

    def create_database(
        self,
        repo_path: Path,
        language: str,
        build_system: BuildSystem | None = None,
        force: bool = False,
        audit_run_dir: Path | None = None,
        traced_build: bool = False,
        concurrent_workers: int = 1,
    ) -> DatabaseResult:
        """
        Create CodeQL database.

        Args:
            repo_path: Path to source code
            language: Programming language
            build_system: Build system info (None for no-build mode)
            traced_build: Opt into traced-build extraction for
                languages in :data:`BUILDLESS_DEFAULT_LANGUAGES` or
                :data:`SOURCE_EXTRACTED_LANGUAGES`.
                Default False: C/C++/Java/C# databases are created
                with ``--build-mode=none`` and JS/TS/Python/Ruby
                extract from source only — an untrusted repo's build
                scripts NEVER execute (any ``build_system`` command is
                ignored with a log line).  Buildless needs the
                per-language CLI floor in
                :data:`BUILDLESS_MIN_VERSIONS` — older CLIs return a
                clear failed DatabaseResult (graceful skip, no crash,
                no silent traced fallback).  ``traced_build=True``
                restores the traced path, which runs the repo build
                under the sandbox — the operator asserts trust; when a
                traced attempt for a buildless-capable language fails,
                one buildless retry runs with a loud degradation
                warning and provenance note (see
                :meth:`_buildless_fallback`).
            audit_run_dir: When --audit is engaged, where the tracer
                should drop the audit JSONL. Independent of the source,
                database and sandbox HOME write grants.
            force: Force recreation even if cached DB exists. Skips both
                the initial cache check AND the race-absorbing re-check
                — a sibling who promoted between our entry and our force
                eviction will have their canonical evicted and rebuilt.
                That's the "user asked for fresh" semantics; if you want
                to coalesce concurrent force=True invocations, do it at
                the orchestrator layer.
            concurrent_workers: How many CodeQL invocations run at the
                same time as this one (parallel multi-language builds).
                Passed to :meth:`CodeQLTunables.from_tuning` so the
                auto (``-j 0``) thread count is divided between the
                concurrent processes; explicit thread settings are
                respected as-is (default: 1).

        Returns:
            DatabaseResult with creation status
        """
        start_time = time.time()
        repo_path = Path(repo_path).resolve()
        errors = []

        logger.info("%s", '=' * 70)
        logger.info("Creating CodeQL database for %s", language)
        logger.info("%s", '=' * 70)

        # Trust check: target-repo codeql-pack.yml / qlpack.yml /
        # codeql-config.yml can declare custom extractors, build hooks
        # and external pack dependencies that codeql exec's during
        # `database create`. Refuse on findings unless --trust-repo
        # has been parsed at the entry point. Distinct surface from
        # the cc_trust check (which guards .claude/settings.json).
        # The verdict comes back as a HELD handle (observation fd kept
        # open): every early return below closes it explicitly, and a
        # refuse-only `held.recheck()` runs immediately before the
        # sandboxed `codeql database create` so the hash/cache/staging
        # work in between can't be used as a swap window against the
        # verdict's spelling.
        from core.security.codeql_trust import open_codeql_trust_check
        held = open_codeql_trust_check(str(repo_path))
        if held.refused:
            held.close()
            return DatabaseResult(
                success=False,
                language=language,
                database_path=None,
                metadata=None,
                errors=[
                    ("target repo failed the CodeQL trust check (unsafe "
                     "pack config, or the repo could not be examined — "
                     "see the printed diagnostic) — refusing to invoke "
                     "`codeql database create`. Re-run with --trust-repo "
                     "to override after auditing the printed findings.")
                ],
                duration_seconds=time.time() - start_time,
                cached=False,
            )

        # The content is read once for the whole create, and compared
        # again before the finished database becomes reusable.
        source = source_manifest(repo_path, self.db_root, audit_run_dir)
        repo_hash = self.compute_repo_hash(repo_path, source)
        # An explicit build command is part of what a traced database is.
        build_command = (build_system.command if build_system else "") if traced_build else None

        # Check for cached database. The requested build mode joins
        # the lookup: an explicit traced request must not be served a
        # cached buildless DB (fidelity downgrade against an operator
        # trust assertion — see get_cached_database).
        if not force:
            reused = self._reuse(repo_path, repo_hash, language, traced_build=traced_build,
                                 build_command=build_command, start_time=start_time)
            if reused:
                held.close()
                return reused

            if source is not None:
                self._say_why_not_reused(repo_path, repo_hash, language)

        # Paths. canonical is the cache slot; the staging WORKSPACE is
        # per-call, on the same filesystem so atomic rename works (see
        # _staging_path for the same-fs requirement). The DB target
        # nests INSIDE the workspace so the sandbox output= grant below
        # (``staging_work``) covers only this call's scratch — never
        # the shared cache slot, whose canonical DBs, trust-bearing
        # <language>-metadata.json files and sibling writers' staging
        # dirs must stay out of a traced build's write authority.
        canonical_path = self.get_database_dir(repo_hash, language)
        staging_work = self._staging_path(repo_hash, language)
        staging_path = staging_work / f"{language}-db"

        # Ensure parent directory exists (db_root/<repo_hash>/)
        canonical_path.parent.mkdir(parents=True, exist_ok=True)

        # Self-healing GC of orphaned .staging-*/.stale.* markers from
        # crashed writers or evicted stale DBs. Cheap (one iterdir).
        self._gc_stale_markers(canonical_path.parent)

        # Force=True: evict canonical so the cache miss flow rebuilds.
        # Use rename-out-of-the-way rather than rmtree so any concurrent
        # reader keeps its inode references intact (see _evict_stale_canonical
        # docstring for the POSIX semantics).
        force_evict_failed = False
        if force and canonical_path.exists():
            logger.info("Force rebuild: evicting cached database for %s", language)
            try:
                marker = canonical_path.with_name(self._stale_marker_name(canonical_path))
                os.rename(canonical_path, marker)
                # Fresh marker mtime — the reader grace must start at
                # eviction, not at the evicted DB's own age (see
                # _evict_stale_canonical).
                os.utime(marker, None)
            except OSError as e:
                # "Someone else evicted in parallel" only covers the
                # canonical-gone case. If it still exists the rename
                # genuinely failed (perms, EIO) and the surviving old
                # canonical would win the promote race below — the
                # exact DB the operator forced away, served back as
                # cached=True. Remember the failure so the lost-race
                # branch prefers our fresh staging.
                if canonical_path.exists():
                    force_evict_failed = True
                    logger.warning(
                        "Force eviction of %s failed (%s); the stale "
                        "canonical will be evicted at promote time "
                        "instead", canonical_path, e,
                    )

        # Race-absorbing re-check: another concurrent writer may have
        # promoted their staging to canonical between our initial cache
        # miss (line 304) and now. If so, use theirs and skip the build.
        if not force:
            reused = self._reuse(repo_path, repo_hash, language, traced_build=traced_build,
                                 build_command=build_command, start_time=start_time)
            if reused:
                held.close()
                return reused

        # Stale eviction independent of force — handles the case where
        # canonical exists but is older than the TTL.
        self._evict_stale_canonical(
            repo_hash, language, max_age_days=self._cache_ttl_days(),
        )
        # Mode-mismatch eviction: a lower-fidelity canonical must not
        # win the promote race against the traced rebuild it just missed.
        self._evict_mode_mismatched_canonical(
            repo_hash, language, traced_build, build_command,
        )

        # Buildless default for C/C++: never execute an untrusted
        # repo's build system unless the operator explicitly opted in.
        # Gate AFTER the cache checks (a cached DB is safe to serve
        # regardless of how the CLI was probed) and BEFORE command
        # construction.
        buildless = (
            language in BUILDLESS_DEFAULT_LANGUAGES and not traced_build
        )
        if buildless:
            supported, detail = self.supports_buildless(language)
            if not supported and not old_cli_runs_project_build(language):
                # C/C++ has no safe alternative on an old CLI:
                # hard-skip rather than silently running the repo's
                # build.
                logger.error(
                    "✗ Buildless %s extraction unavailable: %s", language, detail,
                )
                _floor = BUILDLESS_MIN_VERSIONS.get(language)
                _floor_txt = (
                    '.'.join(map(str, _floor)) if _floor else "a newer release"
                )
                held.close()
                return DatabaseResult(
                    success=False,
                    language=language,
                    database_path=None,
                    metadata=None,
                    errors=[
                        (
                            f"buildless {language} extraction unavailable: "
                            f"{detail}. Upgrade the CodeQL CLI (>= "
                            f"{_floor_txt}) "
                            "or explicitly opt into traced-build mode "
                            "(--traced-build / --build-command) if the repo "
                            "is trusted — traced builds EXECUTE the repo's "
                            "build scripts."
                        )
                    ],
                    duration_seconds=time.time() - start_time,
                    cached=False,
                )
            if not supported:
                # java/csharp on a CLI without buildless: keep the
                # pre-existing traced/autobuild behaviour, disclosed
                # by the untrusted-traced-build banner below.
                logger.warning(
                    "%s: buildless extraction unavailable (%s) — "
                    "falling back to the traced/autobuild path",
                    language, detail,
                )
                buildless = False

        # Untrusted traced-build disclosure. When this create is about
        # to execute repo build logic (an explicit --command, or the
        # CodeQL autobuilder for a compiled language) WITHOUT the
        # operator's trust assertion (traced_build / --build-command /
        # the project's `build` trust marker), say so loudly — the
        # repo's build scripts are attacker-controlled code.
        executes_build = not buildless and bool(
            (build_system is not None and build_system.command)
            or language in AUTOBUILD_LANGUAGES
        )
        # Autobuild needs no in-tree Go outputs. Explicit commands may generate
        # source or place their build artifacts in the checkout.
        go_autobuild = (language == "go" and executes_build
                        and not (build_system is not None and build_system.command))
        # Traced builds may write their source tree. Keeping the managed DB
        # cache outside it also keeps the parent-created wrapper directory
        # outside the hostile build's write authority (including on the
        # explicitly consented mountless/Landlock and macOS paths).
        if executes_build and any(
            path.resolve().is_relative_to(repo_path)
            for path in (self.db_root, self.db_root / "tmp")
        ):
            held.close()
            return DatabaseResult(
                success=False, language=language, database_path=None, metadata=None,
                errors=["Traced CodeQL builds require a database cache outside the source tree; "
                        "select a separate database root or analyze a separate source checkout."],
                duration_seconds=time.time() - start_time, cached=False,
            )
        if executes_build and not traced_build:
            _vector = (
                f"build command {build_system.command!r}"
                if build_system is not None and build_system.command
                else "the CodeQL autobuilder"
            )
            logger.warning("%s", "=" * 70)
            logger.warning(
                "⚠️  %s: traced build without the build trust marker — "
                "`codeql database create` will execute the repository's "
                "build logic via %s (sandboxed, network blocked). If you "
                "trust this repo, acknowledge with --traced-build or "
                "`/project trust build`.",
                language, _vector,
            )
            logger.warning("%s", "=" * 70)

        # Cleanup any prior leftover workspace from this same process
        # (belt-and-braces — the random suffix makes a name collision
        # with a crashed predecessor vanishingly unlikely).
        rmtree_hardened(staging_work)

        # Build the codeql command — point at staging, not canonical, so
        # readers of canonical never see a partial DB.
        cmd = [
            self.codeql_cli,
            "database",
            "create",
            str(staging_path),
            f"--language={language}",
            f"--source-root={repo_path}",
        ]
        if buildless:
            # Buildless extraction: codeql parses the source without
            # invoking any build system, so no repo-controlled code
            # runs during `database create`.  (The sandbox below is
            # kept anyway — the extractor still parses hostile input.)
            cmd.append("--build-mode=none")
        # Central CodeQL resource tunables (-j / -M / --max-disk-cache,
        # tuning.json-backed).  ``include_disk_cache=True`` because
        # ``database create`` accepts the flag; ``database analyze``
        # would reject it.
        CodeQLTunables.from_tuning(
            concurrent_workers=concurrent_workers,
        ).append_to(cmd, include_disk_cache=True)

        # Set working directory and environment.
        #
        # `os.access(working_dir, os.X_OK)` check before passing to
        # subprocess. A directory must have execute permission for a
        # process to chdir into it; without it, subprocess.run with
        # `cwd=working_dir` fails with PermissionError that the caller
        # sees only as "build failed". The common cause is a noexec
        # mount: shared CI runners that mount the build area noexec for
        # security, or `/tmp` mounted noexec on hardened hosts. Surface
        # the issue with an actionable message instead of a generic
        # subprocess error. Skip on platforms without POSIX
        # permission semantics (Windows: os.access semantics differ
        # but the noexec hazard doesn't apply the same way).
        working_dir = build_system.working_dir if build_system else repo_path
        if (
            os.name == "posix"
            and not os.access(working_dir, os.X_OK)
        ):
            held.close()
            return DatabaseResult(
                success=False,
                language=language,
                database_path=None,
                metadata=None,
                errors=[
                    (f"working_dir {working_dir!r} lacks execute permission "
                     f"(POSIX dir-exec). Common cause: noexec mount on the "
                     f"build area. Re-mount with exec, or move the build "
                     f"into a directory that has it (e.g. $HOME).")
                ],
                duration_seconds=time.time() - start_time,
                cached=False,
            )
        env = RaptorConfig.get_safe_env()
        # The build subprocess executes TARGET-supplied build scripts,
        # and this call engages the anti-fingerprint persona below —
        # but an explicit env= bypasses run()'s identity scrub, so the
        # operator's login name and host layout would ride into the
        # very build the persona is disguising. Align the env with the
        # persona's neutral identity. For traced builds the sandbox
        # overrides HOME/XDG paths with its credential-free sandbox home.
        for _ident in ("USER", "LOGNAME", "HOSTNAME", "PWD", "OLDPWD"):
            env.pop(_ident, None)
        env["USER"] = env["LOGNAME"] = "sandbox"
        # Only these admitted names are bound to the command line below.
        build_settings: list[str] = []
        if build_system and build_system.env_vars:
            admitted = _filter_build_env_vars(build_system.env_vars)
            env.update(admitted)
            build_settings.extend(admitted)
        # Auto-detect toolchain-home env vars (JAVA_HOME, GOROOT, etc.)
        # per build system's env_detect list. Per-subprocess scope —
        # these land only in this build invocation, not in other sandbox
        # calls. See the design memo and core/build/toolchain.py.
        if build_system and build_system.env_detect:
            from core.build.toolchain import apply_toolchain_env
            apply_toolchain_env(env, build_system.env_detect)
            build_settings.extend(build_system.env_detect)

        # Add build command if provided.
        # CodeQL splits --command on whitespace without shell interpretation,
        # so shell operators (&&, ||, ;, |) break. Wrap in a script unless
        # the command is already a path to an executable (e.g. synthesised builds).
        build_script = None
        if buildless and build_system and build_system.command:
            logger.info(
                "Buildless mode (--build-mode=none): ignoring detected "
                "build command %r — pass traced_build=True to use it",
                build_system.command,
            )
        elif build_system and build_system.command:
            build_cmd = build_system.command
            if Path(build_cmd).is_file() or re.fullmatch(r'[a-zA-Z0-9._-]+', build_cmd):
                cmd.extend(["--command", build_cmd])
            else:
                # mkstemp creates the stub on disk BEFORE write_text/chmod run.
                # The existing finally at the bottom of this method only fires
                # if we reach the outer try — so guard create+write+chmod
                # atomically here: clean up our own mess if any of the three
                # raises, then re-raise so the caller still sees the error.
                #
                # `dir=` is `self.db_root / "tmp"`, NOT `working_dir` and
                # NOT anywhere the traced build can write. Three
                # properties pick this location:
                #  - non-polluting: pre-fix the build script was written
                #    into the operator's REPO directory
                #    (`dir=working_dir`). On cleanup-failure paths
                #    (sandbox crashes mid-build skip the unlink) the user
                #    found `.raptor_codeql_build_*.sh` files in their git
                #    checkout — `git status` noise, accidental
                #    `git add -A` commits, confused operators.
                #  - namespace-visible: the sandbox_run call below engages
                #    the mount namespace, where only the mounted host
                #    trees exist. db_root/tmp is outside target= and
                #    output=, so the wrapper dir is passed via tool_paths
                #    (see the sandbox call) — a READ-ONLY, exec-capable
                #    bind. Without that bind CodeQL's tracer fails to
                #    exec the wrapper ("Runner failed to start ... No
                #    such file or directory") and the traced build dies
                #    before running a single build command.
                #  - immutable to the target: the ro bind means the
                #    traced build (repo-controlled code) cannot rewrite
                #    the wrapper or plant symlinks in its directory. A
                #    scratch dir under the sandbox's rw output mount
                #    would hand the build a persistence surface AND a
                #    cross-run symlink-plant window against this parent-
                #    side mkdir/mkstemp/write (the parent runs
                #    unsandboxed and follows symlinks).
                tmp_dir = self.db_root / "tmp"
                tmp_dir.mkdir(parents=True, exist_ok=True)
                build_script = write_temp_text(
                    f"#!/bin/bash\n{build_cmd}\n",
                    prefix=".raptor_codeql_build_", suffix=".sh", dir=tmp_dir,
                )
                try:
                    # 0o500 (read+execute, no write) for parity with
                    # `build_detector.py:871`'s synthesised-script mode
                    # — TOCTOU mitigation: a separate process can't
                    # modify the script between our write and CodeQL's
                    # exec. Pre-fix the chmod was
                    # `st_mode | S_IEXEC` which kept the write bit
                    # from mkstemp's 0o600 default, leaving the script
                    # writable for the lifetime of the build invocation.
                    build_script.chmod(0o500)
                except BaseException:
                    build_script.unlink(missing_ok=True)
                    build_script = None
                    raise
                cmd.extend(["--command", str(build_script)])
            logger.info("Build command: %s", build_system.command)
            logger.info("Working directory: %s", working_dir)
        else:
            logger.info("No build command (interpreted language or no-build mode)")

        logger.info("Executing: %s", ' '.join(cmd))  # type: ignore[arg-type]
        logger.info("Timeout: %ss", RaptorConfig.CODEQL_TIMEOUT)

        # Toolchain binds for the mount namespace. The build wrapper's
        # directory rides along when a wrapper was written: it lives
        # outside both mount trees (target=, output=) by design — see
        # the placement rationale above — and tool_paths binds it
        # READ-ONLY and exec-capable into the namespace (tool_paths is
        # unioned into the mount-ns extra_ro_paths; Landlock directory
        # read grants carry EXECUTE), so the tracer can exec the
        # wrapper while the traced build cannot modify it.
        sandbox_tool_paths = self._sandbox_tool_paths()
        if build_script is not None:
            sandbox_tool_paths = list(sandbox_tool_paths) + [
                str(build_script.parent),
            ]

        # Execute database creation in sandbox (network blocked — packs pre-fetched)
        try:
            from core.sandbox import run as sandbox_run
            from core.sandbox.fingerprint import HOST_CPU_COUNT
            # Trust authorizes executing the build; it does not waive containment.
            # Buildless extraction never executes repository build logic and keeps
            # its existing parser policy. In particular, do not pass False there:
            # a present fresh-procfs argument itself marks an untrusted call.
            # Both read only the source (target=, or writable_paths= for a
            # build), the per-call workspace, the CodeQL distribution and the
            # Python runtime that the Python extractor may find on PATH.
            from core.sandbox.python_paths import python_runtime_tool_paths
            build_policy: _BuildPolicy = dict(restrict_reads=True)
            sandbox_tool_paths = list(sandbox_tool_paths) + python_runtime_tool_paths()
            if executes_build:
                from core.sandbox.context import untrusted_fresh_procfs_required
                fresh_procfs = untrusted_fresh_procfs_required()
                build_policy = dict(
                    require_fresh_procfs=fresh_procfs,
                    omit_proc_reads=not fresh_procfs,
                    restrict_reads=True,
                    fake_home=True,
                    # Limit source writes to extraction paths that require them.
                    writable_paths=[] if go_autobuild else [str(repo_path)],
                )
                # CodeQL uses its own common-cache setting rather than HOME
                # alone (the JVM can derive user.home from the account
                # database). The caches home rides inside the per-call
                # workspace — it dies with the workspace, so one traced
                # build can never poison a cache another run consumes.
                cmd.append(f"--common-caches={staging_work / '.home' / '.codeql'}")
                # Only homes selected by RAPTOR's toolchain detection are runtime
                # grants. Never grant the operator's HOME (or its ancestors), even
                # if an incorrectly configured JAVA_HOME/GOROOT points there.
                sandbox_tool_paths += [
                    path for path in _toolchain_paths(
                        (build_system.env_detect or []) if build_system else [], env)
                    if path not in sandbox_tool_paths]

            # The output= bind and its fake-home setup need the
            # workspace to exist before the sandbox call; created here
            # (inside the try) so the finally below reaps it on every
            # exit path.
            staging_work.mkdir(parents=True, exist_ok=True)

            # Refuse-only trust re-bracket, immediately before the
            # spawn: the trust verdict above was released against the
            # repo SPELLING, and the hash/cache/staging work since
            # then is a window in which that spelling could be swapped
            # at a fresh inode. recheck() compares the spelling's
            # CURRENT identity against the inode the verdict's
            # evidence came from (the held observation fd) and can
            # only refuse, never grant. The fd itself never crosses
            # into the sandbox — the mount namespace re-walks the
            # spelling to build its binds — so this is the narrowest
            # window this process can provide. (Exception paths
            # between here and the handle's open are covered by its
            # GC finalizer belt.)
            if held.recheck():
                held.close()
                return DatabaseResult(
                    success=False,
                    language=language,
                    database_path=None,
                    metadata=None,
                    errors=[
                        ("target repo changed during the CodeQL trust "
                         "check (swapped after the verdict, before "
                         "dispatch) — refusing to invoke `codeql "
                         "database create`.")
                    ],
                    duration_seconds=time.time() - start_time,
                    cached=False,
                )
            held.close()
            # Traced/autobuild creates run repo-controlled build
            # scripts with a write grant on the repo tree
            # (writable_paths above). A binary that build writes — or
            # overwrites in place — is git-untracked, so a LATER run's
            # binary-oracle auto-detect would grant it full
            # absent-suppression authority (the consent marker
            # authorizes executing the build, not evidence authority).
            # Snapshot the oracle's candidate universe around the
            # build and persist the content delta to the build ledger;
            # auto-detect consults it cross-run. Post-capture sits in
            # a finally: failed and timed-out builds may still have
            # written binaries before dying.
            _build_ledger: ModuleType | None = None
            _ledger_pre: dict[str, str] | None = None
            built_before: earlier_builds.BuildFiles | None = None
            if executes_build:
                if language == "cpp":
                    built_before = earlier_builds.build_files(repo_path)
                from core.analysis import binary_build_ledger
                _build_ledger = binary_build_ledger
                _ledger_pre = binary_build_ledger.snapshot_repo_binaries(
                    repo_path)
            try:
                extraction_limits = (cpu_limits_for_wall_time(RaptorConfig.CODEQL_TIMEOUT)
                                     if RaptorConfig.CODEQL_TIMEOUT else {})
                # The .NET startup probe raises SIGXFSZ under a finite file
                # limit. Preserve CPU limits and confinement for this exception.
                if language == "csharp":
                    extraction_limits["max_file_mb"] = 0
                result = sandbox_run(
                    bind_settings(temporary_command(cmd), env, build_settings, follow_links=True),  # type: ignore[arg-type]
                    block_network=True,
                    cwd=working_dir,
                    env=env,
                    env_caller_filtered=True,
                    # target/output engage the mount namespace: without
                    # them sanitise_host_fingerprint silently no-ops
                    # (identity surfaces stay host-real) and the seccomp
                    # filter keeps AF_UNIX blocked, which kills Python
                    # >= 3.14 extractors (multiprocessing forkserver
                    # needs a unix socket).
                    # Mount source read-only when extraction needs no in-tree
                    # writes. Other builds use writable_paths; output= keeps
                    # the DB, locks and HOME in this call's workspace, away
                    # from shared caches and other staging directories.
                    target=str(repo_path) if go_autobuild or not executes_build else None,
                    output=str(staging_work),
                    tool_paths=sandbox_tool_paths,
                    **build_policy,
                    # Audit JSONL home (only used when --audit is
                    # engaged). Traced builds use an isolated HOME and a
                    # DB-output CodeQL cache, without the operator's
                    # configuration.
                    audit_run_dir=str(audit_run_dir) if audit_run_dir else None,
                    capture_output=True,
                    text=True,
                    timeout=RaptorConfig.CODEQL_TIMEOUT,
                    # Without a time limit the CPU budget is the only bound,
                    # so it then stays as it is.
                    limits=extraction_limits or None,
                    # `codeql database create` invokes the target repo's
                    # autobuild / --command build, which is where
                    # target-supplied build scripts execute. Sanitise
                    # identity surfaces so anti-analysis-aware build
                    # tooling can't detect the analysis environment.
                    #
                    # cpu_count=HOST_CPU_COUNT preserves real
                    # parallelism for Make/Maven/Gradle — the default
                    # cpu_count=4 would serialise to 4 threads
                    # regardless of host count and cause ~8x build
                    # slowdown on 32-core CI hosts, pushing long builds
                    # past CODEQL_TIMEOUT.
                    sanitise_host_fingerprint=True,
                    cpu_count=HOST_CPU_COUNT,
                )
            finally:
                # Orphaned-build-child window: a build descendant that
                # outlived sandbox_run could write a binary AFTER the
                # post-build snapshot below, dodging the ledger. The
                # sandbox already closes that on both containment
                # tiers before run() returns — the mount-ns tier runs
                # the payload under unshare(CLONE_NEWPID) (namespace
                # cascade: no descendant survives the direct child),
                # and the Landlock-only tier's PR_SET_CHILD_SUBREAPER
                # sweeper SIGKILL-sweeps orphans at teardown
                # (core/sandbox/preexec.py), with run() waiting on the
                # sweeper. Residual: the bare-subprocess degrade tier,
                # and a straggler surviving the sweeper's grace
                # deadline. A binary written in that window is
                # untracked and PERSISTS past this capture: the next
                # run's pre-build snapshot then sees it as an
                # untracked pre-carrier and exempts it, so the miss is
                # durable, not self-healing. Accepted: those tiers
                # already concede process-tree containment itself, and
                # the ledger is a cross-run narrowing, not the trust
                # boundary.
                if _build_ledger is not None:
                    _build_ledger.record_build_delta(
                        repo_path, _ledger_pre,
                        _build_ledger.snapshot_repo_binaries(repo_path),
                    )

            success = result.returncode == 0
            goes_on: bool | None = None
            _diag = None

            # Dirent-type gate on the build output. A traced build runs
            # the untrusted repo's own scripts with a write grant on the
            # staging hierarchy, and Landlock grants follow inodes — an
            # orphaned build child keeps that grant after the CLI exits
            # and can swap the staging DB dirent for a symlink before
            # promote. Promoted to canonical, a symlink would ride into
            # `database analyze` as a WRITABLE sandbox bind aimed
            # wherever it points. lstat the dirent itself (never
            # followed); anything but a real directory refuses the
            # build output outright. The promote sites re-check AFTER
            # their rename — the grant cannot reach slot_dir, so the
            # post-rename lstat is decision-grade against a swap that
            # lands inside this gate-to-rename window.
            staging_is_real = self._is_real_directory(staging_path)
            # Minted at the promote sites (post-rename, out of the
            # build grant) and stamped into the MAC'd sidecar; stays
            # None on every non-promote outcome.
            content_digest: str | None = None
            source_after_build: str | None = None
            saved_path: Path | None = None
            own: Path | None = None
            if success and not staging_is_real:
                success = False
                errors.append(
                    f"{language} staging database is not a real "
                    "directory after the build — output refused"
                )

            if success and buildless:
                # Degradation visibility: silently reduced coverage
                # must not read as full coverage in the run log.
                if language == "cpp":
                    _hits, _summary = buildless_degradation_summary(staging_path)
                    (logger.warning if _hits else logger.info)("%s", _summary)
                else:
                    # The include-diagnostic census is cpp-specific;
                    # for other buildless languages state the generic
                    # fidelity caveat instead of a misleading
                    # "no degradation detected".
                    logger.info(
                        "Buildless %s extraction: build-generated code is "
                        "invisible and dependency types resolve best-effort "
                        "(no dependency fetch under the network-blocked "
                        "sandbox)", language,
                    )

            if not success:
                errors.append(f"Database creation failed with exit code {result.returncode}")
                if result.stderr:
                    errors.append(result.stderr[:1000])  # Truncate long errors
                goes_on = self._goes_on_without_build(language, traced_build)
                # If a scan without a build follows, the user gets one
                # sentence and these lines go to the log file only.
                tell: Callable[..., object] = logger.details if goes_on else logger.error  # type: ignore[attr-defined]
                tell("✗ Database creation failed for %s", language)
                # stderr is build/extractor output over the untrusted
                # repo (traced builds run its build scripts) — escape
                # control/bidi bytes before the operator's terminal;
                # newlines stay for readability.
                tell("%s", _build_stderr_tail(result.stderr) if goes_on else escape_nonprintable(
                    (result.stderr or "")[:500], preserve_newlines=True))
                # Surface the extractor's own log before cleanup: the
                # CLI's stderr carries only "autobuild failed" while the
                # actual traceback (missing interpreter, denied syscall,
                # build-tool error) lands in the staging DB's log dir.
                # Losing it turned every creation failure into a manual
                # re-run under a debugger.
                # Preserve the full staging dir for inspection under a
                # name the stale-marker GC already reaps (1h TTL), so
                # diagnostics survive without accumulating: keep only
                # the newest failed dir per cache slot.
                # Slot level, not inside the workspace — the workspace
                # is reaped in the finally below, which would destroy
                # the diagnostics it exists to preserve.
                # Rename BEFORE salvaging: the staging_is_real verdict
                # above is a snapshot inside the build grant (an
                # orphaned build child can swap the dirent after it),
                # so the tree is lifted to slot level first — out of
                # the grant, same argument as the promote sites — and
                # the post-rename lstat plus the log read both land on
                # a tree the orphan can no longer reach.
                if staging_is_real:
                    _failed = staging_work.parent / (
                        f".staging-failed-{language}"
                    )
                    rmtree_hardened(_failed)
                    try:
                        staging_path.rename(_failed)
                    except OSError:
                        # Couldn't lift the tree out of the grant;
                        # salvage best-effort in place (the read is
                        # fd-gated and the tail is escaped) and
                        # discard the raceable tree.
                        _diag = self._salvage_creation_log(staging_path)
                        rmtree_hardened(staging_path)
                    else:
                        if self._is_real_directory(_failed):
                            _diag = self._salvage_creation_log(_failed)
                            tell(
                                "failed staging preserved for inspection "
                                "at %s (auto-cleaned after 1h)", _failed,
                            )
                        else:
                            self._remove_planted_dirent(_failed, language)
                else:
                    # Nothing diagnostic to preserve — a planted
                    # symlink/non-directory must not be kept where an
                    # operator (or a later rmtree) would follow it.
                    self._remove_planted_dirent(staging_path, language)
                if _diag:
                    shown = _end_of_build_output(_diag)
                    errors.append(shown)
                    tell(
                        "extractor log tail:\n%s",
                        escape_nonprintable(
                            shown, preserve_newlines=True,
                        ),
                    )
                final_path = None
                did_promote = False
                used_cached = False
                missing: list[str] | None = []
            else:
                # Atomic-promote: try to install our staging as canonical.
                # Four post-build outcomes:
                #   A. Won the rename → did_promote=True, used_cached=False
                #   B. Lost rename, sibling's canonical valid → use theirs;
                #      did_promote=False, used_cached=True
                #   C. Lost rename, sibling's canonical invalid → evict it,
                #      retry-promote our staging:
                #      C1. Retry succeeds → did_promote=True (filled empty slot)
                #      C2. Retry fails (third writer) → use our staging;
                #          did_promote=False, used_cached=False
                #   D. Other I/O error (perms, disk full) → fall back to our
                #      staging; did_promote=False, used_cached=False
                # Note: did_promote=True is set in two places (A and C1) and
                # both gate save_metadata identically — kept inline rather
                # than refactored because the surrounding control flow makes
                # a unified flag harder to read.
                final_path = canonical_path
                did_promote = False
                used_cached = False
                own = self._copy_of_new(staging_path, language, canonical_path)
                after = source_manifest(repo_path, self.db_root, audit_run_dir)
                built = earlier_builds.build_files(repo_path) if executes_build and language == "cpp" else None
                missing = earlier_builds.missing_files(
                    self.db_root, repo_path, language,
                    build_system.command if build_system else "",
                    own or staging_path, built_before, built, new_list=force) if executes_build else []
                if missing:
                    logger.warning("%d source file(s) are not in the new %s database: the build did not "
                                   "compile them. It is used for this scan only",
                                   len(missing), language)
                elif missing is None:
                    logger.warning("Could not check whether the build compiled all source files of the new "
                                   "%s database. It is used for this scan only", language)
                elif built is not None and built.outside:
                    logger.info("The project has links to folders outside it, for example %s. RAPTOR does not "
                                "look for object files of an earlier build there. If there are any, clean the "
                                "project before a scan, so that all files are compiled",
                                sanitise_for_terminal(built.outside[0], max_len=200))
                try:
                    if own is None:
                        raise OSError(errno.ENOSPC, "this scan has no copy of its own")
                    if missing or missing is None:
                        raise OSError(errno.ENODATA, "files of the earlier build are or may be missing")
                    if changed_since(source, after, new_files_allowed=executes_build):
                        # Used for this run only: it may hold older or newer
                        # content than its key says.
                        raise OSError(errno.ECANCELED,
                                      "the source changed while the database was made")
                    if executes_build:
                        source_after_build = manifest_digest(repo_path, after)
                    # Pre-flight existence check. `os.rename` on Linux
                    # silently SUCCEEDS when the target is an empty
                    # directory — it replaces the empty dir without
                    # raising ENOTEMPTY. A sibling that created
                    # `canonical_path` as a placeholder (e.g. via
                    # `mkdir`-as-lock pattern in some other tool, or a
                    # half-initialised promote-in-progress state) would
                    # have its empty dir silently overwritten by our
                    # staging — the lost-race branch never fires and we
                    # don't validate the sibling's intent. Raise
                    # FileExistsError manually so the existing
                    # ENOTEMPTY/EEXIST handler treats this case the
                    # same as a populated-target collision.
                    if canonical_path.exists():
                        raise FileExistsError(
                            errno.EEXIST,
                            "canonical_path exists pre-rename "
                            "(possibly empty placeholder); routing "
                            "through lost-race handler",
                            str(canonical_path),
                        )
                    os.rename(staging_path, canonical_path)
                    # Post-rename re-check: the orphan's grant covers the
                    # staging hierarchy, not slot_dir, so whatever the
                    # rename installed at canonical is now beyond its
                    # reach — this lstat verdict cannot be raced. The
                    # content digest rides on the same argument: it is
                    # computed on the out-of-grant canonical tree, then
                    # stamped into the MAC'd sidecar for the serve-time
                    # check. None here means the tree holds a symlink /
                    # special file (a traced build runs the repo's own
                    # code) or is unreadable — either way build output
                    # that must not become the cache slot.
                    if self._is_real_directory(canonical_path):
                        content_digest = database_content_digest(
                            canonical_path)
                    if content_digest is not None:
                        logger.info(
                            "✓ Database promoted to canonical: %s",
                            canonical_path,
                        )
                        did_promote = True
                    elif self._is_real_directory(canonical_path):
                        rmtree_hardened(canonical_path)
                        final_path = None
                        success = False
                        errors.append(
                            f"{language} database tree was refused at "
                            "promote (internal symlink/special file or "
                            "unreadable content) — output refused"
                        )
                    else:
                        self._remove_planted_dirent(
                            canonical_path, language,
                        )
                        final_path = None
                        success = False
                        errors.append(
                            f"{language} staging database was swapped "
                            "for a non-directory before promote — "
                            "output refused"
                        )
                except OSError as e:
                    if e.errno in (errno.ENOTEMPTY, errno.EEXIST):
                        # Lost the promotion race. Triage the tree that
                        # beat us into the slot before touching it
                        # (doctrine: _sibling_adoption_verdict). Shape
                        # checks alone must never grant adoption — a
                        # planted database passes them and this run's
                        # queries would execute over unauthenticated
                        # content — so adoption requires the sibling's
                        # MAC-verified metadata to vouch for a fresh
                        # digest recompute of the canonical tree.
                        verdict = (
                            self._SIBLING_EVICT if force_evict_failed
                            else self._sibling_adoption_verdict(
                                canonical_path, repo_hash, language,
                                traced_build, build_command,
                            )
                        )
                        if verdict == self._SIBLING_ADOPT:
                            logger.info(
                                "✓ Database promoted by sibling; using cached %s", canonical_path
                            )
                            rmtree_hardened(staging_path)
                            used_cached = True
                        elif verdict == self._SIBLING_STAGING:
                            # Unproven: no verified sidecar vouches for
                            # the tree (a genuine winner's save may not
                            # have landed yet — or the tree was
                            # planted). Leave the slot alone for
                            # serve-time lookups to judge once its
                            # sidecar lands; analyse from our own
                            # staging, which we just built ourselves.
                            logger.info(
                                "Another scan is saving the %s database of the same source, or "
                                "the saved one has no valid record. This scan uses the one it "
                                "has just built", language,
                            )
                            final_path = self._detach_staging_from_gc(
                                staging_path, language,
                                slot_dir=canonical_path.parent,
                            )
                            if final_path is None:
                                success = False
                                errors.append(
                                    f"{language} staging database "
                                    "could not be safely detached "
                                    "from the build grant — output "
                                    "refused"
                                )
                        else:
                            # Sibling's canonical is broken. Best-effort:
                            # evict it and try to install our (valid)
                            # staging in its place — fills the cache slot
                            # so the next run hits cache instead of
                            # redundantly rebuilding. Both steps can fail
                            # benignly: if eviction fails, retry-promote
                            # falls into ENOTEMPTY again and we use staging.
                            # If eviction succeeds but retry-promote loses
                            # (third writer slipped in), we use staging.
                            # Either way the broken canonical eventually
                            # gets evicted (this run's lost-race branch on
                            # the next attempt, or _gc_stale_markers).
                            logger.warning(
                                "Canonical %s exists but failed validation "
                                "or cannot satisfy the requested build mode; "
                                "evicting and retrying promote",
                                canonical_path
                            )
                            try:
                                marker = canonical_path.with_name(
                                    self._stale_marker_name(canonical_path)
                                )
                                os.rename(canonical_path, marker)
                                # Fresh marker mtime — reader grace
                                # starts at eviction (see
                                # _evict_stale_canonical).
                                os.utime(marker, None)
                            except OSError:
                                pass  # eviction failed; retry-promote will see ENOTEMPTY
                            try:
                                os.rename(staging_path, canonical_path)
                                # Same post-rename re-check and
                                # content digest as the first promote
                                # site: canonical's dirent now sits
                                # outside the build grant, so both
                                # verdicts are final.
                                if self._is_real_directory(
                                    canonical_path,
                                ):
                                    content_digest = (
                                        database_content_digest(
                                            canonical_path))
                                if content_digest is not None:
                                    logger.info(
                                        "✓ Database promoted to canonical (after evicting broken sibling copy): %s",
                                        canonical_path
                                    )
                                    did_promote = True
                                elif self._is_real_directory(
                                    canonical_path,
                                ):
                                    rmtree_hardened(canonical_path)
                                    final_path = None
                                    success = False
                                    errors.append(
                                        f"{language} database tree "
                                        "was refused at promote "
                                        "(internal symlink/special "
                                        "file or unreadable content) "
                                        "— output refused"
                                    )
                                else:
                                    self._remove_planted_dirent(
                                        canonical_path, language,
                                    )
                                    final_path = None
                                    success = False
                                    errors.append(
                                        f"{language} staging database "
                                        "was swapped for a "
                                        "non-directory before promote "
                                        "— output refused"
                                    )
                            except OSError:
                                # Eviction may have failed, OR succeeded but
                                # a third writer slipped into the empty slot.
                                # Don't validate-and-cascade; keep staging
                                # (renamed out of the staging GC's scope).
                                final_path = self._detach_staging_from_gc(
                                    staging_path, language,
                                    slot_dir=canonical_path.parent,
                                )
                                if final_path is None:
                                    success = False
                                    errors.append(
                                        f"{language} staging database "
                                        "could not be safely detached "
                                        "from the build grant — "
                                        "output refused"
                                    )
                    else:
                        # Genuine I/O error (permissions, disk full); fall back
                        # to using staging directly so the caller's analysis
                        # can still proceed. Future runs will rebuild. Rename
                        # out of the staging GC's scope first so a sibling's
                        # cache-miss GC can't delete it mid-analysis.
                        if e.errno == errno.ECANCELED:
                            logger.warning("The build or another program changed files of the project "
                                           "while the CodeQL database was made; it is used for this "
                                           "scan only")
                        elif own is not None and missing == []:
                            logger.warning(
                                "Could not promote staging to canonical (%s); using staging path", e
                            )
                        final_path = self._detach_staging_from_gc(
                            staging_path, language,
                            slot_dir=canonical_path.parent,
                        )
                        if final_path is None:
                            success = False
                            errors.append(
                                f"{language} staging database could "
                                "not be safely detached from the "
                                "build grant — output refused"
                            )

            # Count files in database (use whatever path won out above).
            # Cosmetic-only: a force=True writer in another window could
            # evict canonical between our os.rename above and this call,
            # leaving file_count=0 in the metadata we eventually save.
            # Not a correctness issue — the DB content the caller uses
            # via FDs is unaffected (POSIX inode survives rename).
            file_count = self._count_database_files(final_path) if success and final_path else 0

            # Create metadata; database_path reflects where the DB actually
            # lives (canonical if promote succeeded, staging on fallback,
            # None on build failure)
            source_only = (
                language in SOURCE_EXTRACTED_LANGUAGES
                and not traced_build
                and (build_system is None or not build_system.command)
            )
            metadata = DatabaseMetadata(
                repo_hash=repo_hash,
                repo_path=str(repo_path),
                language=language,
                # Tz-aware UTC timestamp. Pre-fix `datetime.now()`
                # was tz-naive — when serialised to ISO and later
                # parsed by another runner in a different
                # timezone, the comparison against `datetime.now()`
                # (which would be a different tz-naive local time)
                # produced silently-wrong age calculations.
                created_at=datetime.now(timezone.utc).isoformat(),
                codeql_version=self.get_codeql_version() or "unknown",
                build_command=(
                    "" if buildless or source_only
                    else build_system.command if build_system else ""
                ),
                build_system=(
                    "buildless" if buildless
                    else "source-only" if source_only
                    else build_system.type if build_system else "no-build"
                ),
                file_count=file_count,
                success=success,
                duration_seconds=time.time() - start_time,
                errors=errors,
                database_path=str(final_path) if final_path else "",
                content_digest=content_digest,
                source_after_build=source_after_build,
            )

            # Save metadata only when WE promoted to canonical. If we used
            # the sibling's canonical (used_cached) the winner's metadata
            # is already there. If we used our own staging (validation
            # failure or I/O error fallback) the metadata file at canonical
            # path doesn't apply — saving it would mislead future cache
            # lookups about what's at canonical.
            if did_promote and own is not None and database_content_digest(own) != content_digest:
                logger.warning("The new %s database changed while it was saved, so it is not used "
                               "by later scans", language)
                did_promote = False
            if did_promote:
                self.save_metadata(metadata)
            extraction_summary = (report_cpp_extraction(final_path)
                                  if success and final_path is not None and language == "cpp"
                                  else None)
            if not success:
                if own is not None:
                    rmtree_hardened(own.parent)
            elif own is None:
                if final_path is not None:
                    final_path = self._move_to_run_folder(final_path, language, canonical_path)
            else:
                if final_path is not None and final_path != canonical_path:
                    self._remove_kept(final_path)
                saved_path = canonical_path if did_promote or used_cached else None
                final_path = own

            if not success and goes_on is None:  # refused after the build
                goes_on = self._goes_on_without_build(language, traced_build)
            if not success and goes_on:
                if result.returncode == 0:
                    ended = "gave no usable database"
                elif result.returncode == _NOTHING_COMPILED:
                    ended = "compiled nothing, perhaps because its output is already there"
                else:
                    ended = f"failed (exit code {result.returncode})"
                return self._buildless_fallback(
                    repo_path, language,
                    force=force, audit_run_dir=audit_run_dir, failed_errors=errors, reason=ended,
                    # The output of a failed build has been written above.
                    log_file=logger.details("The %s build %s%s", language, ended, (  # type: ignore[attr-defined]
                        ": " + escape_nonprintable(errors[-1][-2000:], preserve_newlines=True)
                        if result.returncode == 0 else "")),
                    could_not_write=any(_build_could_not_write(text, repo_path)
                                        for text in (result.stderr, result.stdout, _diag) if text))

            return DatabaseResult(
                success=success,
                language=language,
                database_path=final_path if success else None,
                metadata=metadata,
                errors=errors,
                duration_seconds=time.time() - start_time,
                cached=used_cached,
                saved_path=saved_path,
                extraction_summary=extraction_summary,
                not_compiled=(missing or []) if success else [],
                build_unchecked=success and missing is None,
            )

        except subprocess.TimeoutExpired:
            errors.append(f"Database creation timed out after {RaptorConfig.CODEQL_TIMEOUT}s")
            if self._goes_on_without_build(language, traced_build):
                return self._buildless_fallback(
                    repo_path, language,
                    force=force, audit_run_dir=audit_run_dir, failed_errors=errors,
                    reason=f"was stopped after {RaptorConfig.CODEQL_TIMEOUT} s",
                    log_file=logger.details("✗ Database creation timed out for %s", language))  # type: ignore[attr-defined]
            logger.error("✗ Database creation timed out for %s", language)

            return DatabaseResult(
                success=False,
                language=language,
                database_path=None,
                metadata=None,
                errors=errors,
                duration_seconds=time.time() - start_time,
                cached=False,
            )

        except SandboxSetupError:
            raise  # sandbox isolation could not engage — fail loud, never mask as a benign result

        except Exception as e:  # noqa: BLE001 — best-effort; never fail the run
            errors.append(f"Unexpected error: {e!s}")
            logger.error("✗ Database creation failed with exception: %s", e)

            return DatabaseResult(
                success=False,
                language=language,
                database_path=None,
                metadata=None,
                errors=errors,
                duration_seconds=time.time() - start_time,
                cached=False,
            )

        finally:
            # build_script unlink: missing_ok=True so a script that
            # was already cleaned up by an earlier branch (or that
            # never landed on disk because mkstemp succeeded but
            # write_text raised) doesn't crash the cleanup. Pre-fix
            # `build_script.unlink()` raised FileNotFoundError when
            # the success path had already deleted the script, AND
            # raised PermissionError if the script's parent dir got
            # mounted noexec/readonly mid-build (rare but observed
            # on some CI runners). Either case took the cleanup
            # exception out of `finally:` and skipped the staging
            # rmtree below.
            if build_script:
                try:
                    build_script.unlink(missing_ok=True)
                except OSError as _bs_err:
                    logger.debug("build_script unlink failed: %s", _bs_err)
            # Workspace cleanup on every exit (success leaves the
            # emptied-of-DB workspace with the sandbox home; timeout /
            # unhandled exception paths bypass the branch cleanups
            # above entirely). _detach_staging_from_gc never returns a
            # path inside the workspace any more (a DB the build grant
            # can still reach is refused, final_path=None), so the
            # containment guard below is defensive only — it keeps a
            # future fallback that DOES hand out a nested path from
            # having its DB deleted underneath the caller. Use
            # locals().get to handle the case where we never reached
            # the assignment (early exception before final_path set).
            _final = locals().get('final_path')
            if staging_work.exists() and (
                _final is None
                or not Path(_final).is_relative_to(staging_work)
            ):
                rmtree_hardened(staging_work)

    def create_databases_parallel(
        self,
        repo_path: Path,
        language_build_map: dict[str, BuildSystem | None],
        force: bool = False,
        max_workers: int | None = None,
        audit_run_dir: Path | None = None,
        traced_languages: "set | None" = None,
    ) -> dict[str, DatabaseResult]:
        """
        Create multiple databases in parallel.

        Args:
            repo_path: Repository path
            language_build_map: Dict mapping language -> BuildSystem
            force: Force recreation
            max_workers: Max parallel workers (default: RaptorConfig.MAX_CODEQL_WORKERS)
            audit_run_dir: Forwarded to per-language create_database for
                audit JSONL targeting (no Landlock impact).
            traced_languages: Languages the operator explicitly opted
                into traced-build extraction for (see
                ``create_database(traced_build=...)``).  Languages not
                in the set keep the buildless default for C/C++.

        Returns:
            Dict mapping language -> DatabaseResult
        """
        max_workers = max_workers or RaptorConfig.MAX_CODEQL_WORKERS
        results = {}

        logger.info(
            "Creating %d databases in parallel (max workers: %s)",
            len(language_build_map),
            max_workers
        )

        # Core-share per child build: N concurrent -j0 extractions
        # would each claim every core; divide instead (an explicit
        # numeric codeql_threads is respected inside from_tuning).
        _share = min(max_workers, len(language_build_map)) or 1
        source = (source_manifest(repo_path, self.db_root, audit_run_dir)
                  if len(language_build_map) > 1 else None)
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Submit all tasks
            future_to_lang = {
                executor.submit(
                    self.create_database,
                    repo_path,
                    lang,
                    build_system,
                    force,
                    audit_run_dir,
                    lang in (traced_languages or ()),
                    _share,
                ): lang
                for lang, build_system in language_build_map.items()
            }

            # Collect results as they complete
            for future in as_completed(future_to_lang):
                lang = future_to_lang[future]
                try:
                    result = future.result()
                    results[lang] = result
                    if result.success:
                        logger.info("✓ %s database completed", lang)
                    else:
                        logger.error("✗ %s database failed", lang)
                except Exception as e:  # noqa: BLE001 — best-effort; never fail the run
                    logger.error("✗ %s database raised exception: %s", lang, e)
                    results[lang] = DatabaseResult(
                        success=False,
                        language=lang,
                        database_path=None,
                        metadata=None,
                        errors=[str(e)],
                        duration_seconds=0.0,
                        cached=False,
                    )

        # Not in finishing order: the later steps follow this order.
        results = {lang: results[lang] for lang in language_build_map}
        if source is not None:
            self._record_source_after_all_builds(repo_path, source, results, audit_run_dir)
        return results

    def _record_source_after_all_builds(
        self, repo_path: Path, source: SourceManifest, results: dict[str, DatabaseResult],
        out_dir: Path | None,
    ) -> None:
        """Let a traced database also fit the source as the last build left it.

        The build of another language can add files after its own ended. A
        database made without running a build may miss those files, so for it
        nothing is recorded.
        """
        if all(result.cached or not result.success for result in results.values()):
            return
        after = source_manifest(repo_path, self.db_root, out_dir)
        if changed_since(source, after, new_files_allowed=True):
            return
        before_key = manifest_digest(repo_path, source)
        after_key = manifest_digest(repo_path, after)
        for language, result in results.items():
            saved = result.metadata
            if (result.success and saved is not None and saved.source_after_build is not None
                    and before_key in (saved.repo_hash, saved.source_after_build)
                    and saved.source_after_build != after_key
                    and result.saved_path == self.get_database_dir(saved.repo_hash, language)):
                saved.source_after_build = after_key
                self.save_metadata(saved)

    def validate_database(self, db_path: Path) -> bool:
        """
        Validate database integrity.

        Args:
            db_path: Path to database

        Returns:
            True if database is valid

        Symlink posture: everything here is lstat-based and never
        follows a link. A DB tree is build output (traced builds run
        the repository's own build logic), so a planted symlink must
        neither stand in for required content nor inflate the
        substance check with some unrelated host file's size — a
        hollow or hostile tree has to fail validation on its own
        regular-file contents.
        """
        try:
            if not stat.S_ISDIR(db_path.lstat().st_mode):
                logger.debug("Not a directory (lstat): %s", db_path)
                return False
        except OSError:
            return False

        # Check for essential database files (regular files only).
        essential_files = ["codeql-database.yml"]
        for file_name in essential_files:
            try:
                if not stat.S_ISREG((db_path / file_name).lstat().st_mode):
                    logger.debug(
                        "Essential file not a regular file: %s", file_name)
                    return False
            except OSError:
                logger.debug("Missing essential file: %s", file_name)
                return False

        # Pre-fix `codeql-database.yml` existence was the only
        # check — easy for a half-built / corrupted database to
        # pass (the yml is the FIRST thing CodeQL writes during
        # build, so an aborted build leaves the yml in place
        # but no actual DB content). Add a minimal-substance
        # check: the database must have a `db-*` subdirectory
        # (CodeQL writes per-language dbs as db-cpp, db-java,
        # etc.) AND that subdir must be non-empty / non-trivial
        # in size. Half-built databases typically have a few KB
        # of yml/header but the multi-MB db-*/default/* trie
        # files only land on successful build completion.
        try:
            db_subdirs = [d for d in db_path.iterdir()
                          if d.name.startswith("db-")
                          and stat.S_ISDIR(d.lstat().st_mode)]
            if not db_subdirs:
                logger.debug("No db-* subdir in %s", db_path)
                return False
            # At least one db-* subdir must hold > 10KB of data.
            # Threshold trade-off (both directions):
            #   - Too HIGH (the previous 100KB) rejects legitimately
            #     tiny DBs from one-file / fixture targets — a
            #     permanent cache miss, and the lost-race branch then
            #     evicts a sibling's VALID small canonical (rebuild /
            #     evict churn on every run).
            #   - Too LOW stops catching aborted builds: CodeQL writes
            #     codeql-database.yml first, so a build killed early
            #     leaves the yml plus an empty or byte-sized db-* dir.
            # 10KB keeps the aborted-build signature (empty / sub-KB
            # dataset dirs) while admitting small-but-complete DBs.
            # Size the subdir without following symlinks in either
            # role: a link to a big host file must not count as
            # substance (f.stat() through the link sized the TARGET),
            # and a linked directory must not be walked.
            for sub in db_subdirs:
                total_size = 0
                for root, _dirs, files in os.walk(sub, followlinks=False):
                    for name in files:
                        info = os.lstat(os.path.join(root, name))
                        if stat.S_ISREG(info.st_mode):
                            total_size += info.st_size
                if total_size > 10 * 1024:
                    return True
            logger.debug(
                "db-* subdirs present but trivially small in %s (likely aborted build)", db_path
            )
            return False
        except OSError as e:
            logger.debug("validate_database couldn't stat %s: %s", db_path, e)
            return False

    def _count_database_files(self, db_path: Path) -> int:
        """Count files in database (for statistics)."""
        try:
            # Count files in src.zip if it exists. Use the substrate's
            # EOCD pre-flight rather than opening the archive — for a
            # typical CodeQL DB the result is the same as
            # ``len(zf.namelist())`` but we avoid the central-directory
            # materialisation cost and the implicit bomb-shape risk.
            src_zip = db_path / "src.zip"
            if src_zip.exists():
                from core.zip import peek_total_entries
                count = peek_total_entries(src_zip)
                return count if count is not None else 0
            return 0
        except Exception:  # noqa: BLE001 — best-effort; never fail the run
            return 0

    def cleanup_old_databases(self, days: int | None = None, dry_run: bool = False) -> list[str]:
        """Reclaim expired databases, orphan metadata, and abandoned scratch.

        ``days`` defaults to CODEQL_DB_CACHE_DAYS and must be finite,
        nonnegative, and representable as a datetime interval. Global
        scratch reclamation uses at least 24h and never less than this
        cache TTL; cache-miss GC retains its existing shorter grace.
        Return database/scratch paths removed (or proposed for dry-run).
        """
        if days is None:
            days = self._cache_ttl_days()
        try:
            if (isinstance(days, bool) or not isinstance(days, (int, float))
                    or not math.isfinite(days) or days < 0):
                raise ValueError("cleanup days must be finite and nonnegative")
            cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        except (OverflowError, TypeError) as exc:
            raise ValueError("cleanup days exceed the supported interval") from exc
        logger.debug("Cleaning up databases older than %s days...", days)
        deleted: list[str] = []
        try:
            root = self.db_root.resolve()
            repos = list(self.db_root.iterdir())
        except (OSError, RuntimeError):
            return deleted

        for repo_dir in repos:
            try:
                if not stat.S_ISDIR(repo_dir.lstat().st_mode):
                    continue
                repo_root = repo_dir.resolve()
                if repo_root.parent != root:
                    continue
                metadata_files = list(repo_dir.glob("*-metadata.json"))
            except (OSError, RuntimeError):
                continue
            for metadata_file in metadata_files:
                try:
                    if not stat.S_ISREG(metadata_file.lstat().st_mode):
                        continue
                    data = load_json(metadata_file)
                    if not isinstance(data, dict):
                        continue
                    created_at = datetime.fromisoformat(data["created_at"])
                    if created_at.tzinfo is None:
                        created_at = created_at.replace(tzinfo=timezone.utc)
                    if created_at >= cutoff:
                        continue
                    raw_path = data["database_path"]
                    if not isinstance(raw_path, str) or not raw_path:
                        continue
                    db_path = Path(raw_path)
                    language = metadata_file.name.removesuffix("-metadata.json")
                    # Retain the pre-canonical <language> layout as well as
                    # today's <language>-db; a sidecar cannot select another
                    # language's database or unrelated files in this slot.
                    if not language or db_path.name not in {language, f"{language}-db"}:
                        continue
                    # A sidecar may only retire a direct child of its OWN
                    # repository slot, never a root, sibling repo, or subtree.
                    db_resolved = db_path.resolve(strict=False)
                    if db_path.parent.resolve() != repo_root or db_resolved.parent != repo_root:
                        logger.warning(
                            "cleanup_old_databases: refusing database outside "
                            "its repository slot: %r", db_path)
                        continue
                    try:
                        info = db_path.lstat()
                    except FileNotFoundError:
                        if not dry_run:
                            metadata_file.unlink(missing_ok=True)
                        logger.info("%s orphan metadata: %s",
                                    "Would delete" if dry_run else "Deleted", metadata_file)
                        continue
                    if not stat.S_ISDIR(info.st_mode):
                        continue
                    if dry_run:
                        logger.info("Would delete: %s", db_path)
                    else:
                        if not rmtree_hardened(db_path):
                            raise OSError(f"could not remove database {db_path}")
                        # Record the completed removal before metadata cleanup:
                        # an unlink failure must not erase this receipt.
                        deleted.append(str(db_path))
                        metadata_file.unlink(missing_ok=True)
                        logger.info("Deleted old database: %s", db_path)
                        continue
                    deleted.append(str(db_path))
                except Exception as exc:  # noqa: BLE001 — isolate damaged sidecars
                    logger.warning("Error processing %s: %s", metadata_file, exc)

            # Unlike cache-miss GC, this also reaches repositories which
            # will never be scanned again, including ones with no sidecars.
            deleted.extend(self._gc_stale_markers(
                repo_dir, max_age_seconds=max(24 * 3600, days * 86400),
                dry_run=dry_run,
            ))
        deleted.extend(run_copies.remove_leftovers(self.db_root, dry_run=dry_run))
        if not dry_run:
            earlier_builds.remove_old(self.db_root)
        if deleted:
            logger.info("%s %d database/cache entries",
                        "Would clean up" if dry_run else "Cleaned up", len(deleted))
        else:
            logger.debug("Cleaned up 0 databases")
        return list(dict.fromkeys(deleted))


def main() -> None:
    """CLI entry point for testing."""
    import argparse

    parser = argparse.ArgumentParser(description="CodeQL Database Manager")
    parser.add_argument("--repo", required=True, help="Repository path")
    parser.add_argument("--language", required=True, help="Programming language")
    parser.add_argument("--build-command", help="Build command")
    parser.add_argument(
        "--traced-build", action="store_true",
        help="Opt into traced-build extraction for C/C++ (default is "
             "--build-mode=none, which never executes the repo's build "
             "scripts). Traced builds run repo-controlled code — only "
             "use on trusted repos. Implied by --build-command.",
    )
    parser.add_argument("--force", action="store_true", help="Force recreation")
    parser.add_argument("--cleanup", type=int, help="Cleanup databases older than N days")
    args = parser.parse_args()

    manager = DatabaseManager()

    if args.cleanup:
        deleted = manager.cleanup_old_databases(days=args.cleanup, dry_run=False)
        print(f"Deleted {len(deleted)} databases")
        return

    # Create build system object if command provided
    build_system = None
    if args.build_command:
        from core.build.build_detector import BuildSystem
        build_system = BuildSystem(
            type="custom",
            command=args.build_command,
            working_dir=Path(args.repo),
            env_vars={},
            confidence=1.0,
            detected_files=[],
        )

    # Create database.  An explicit --build-command is an operator
    # assertion of trust — it implies traced-build mode.
    result = manager.create_database(
        Path(args.repo),
        args.language,
        build_system,
        force=args.force,
        traced_build=args.traced_build or bool(args.build_command),
    )

    if result.success:
        print(f"\n✓ Database created: {result.database_path}")
        print(f"Duration: {result.duration_seconds:.1f}s")
        if result.cached:
            print("(from cache)")
    else:
        print("\n✗ Database creation failed", file=sys.stderr)
        # `errors` carries raw `codeql database create` stderr slices —
        # on traced builds that is the scanned repo's own build-script
        # output (arbitrary attacker bytes); escape control/bidi bytes
        # like the logger lane does, keeping newlines for readability.
        for error in result.errors:
            print(f"  {escape_nonprintable(str(error), preserve_newlines=True)}",
                  file=sys.stderr)


if __name__ == "__main__":
    main()
