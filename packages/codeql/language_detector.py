#!/usr/bin/env python3
"""
Language Detection for CodeQL

Automatically detects programming languages in a repository
to determine which CodeQL databases need to be created.
"""

import os
import sys
import json
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar

# `os.environ["RAPTOR_DIR"]` (no fallback) is the canonical project
# root marker — see CLAUDE.md "Python path safety"; a KeyError surfaces
# the configuration problem at startup instead of a positional walk
# silently breaking under relocation.
if __name__ == "__main__":
    sys.path.insert(0, os.environ["RAPTOR_DIR"])
    from core.startup.config_folder import at_process_start
    at_process_start()

from core.logging import get_logger

logger = get_logger()


@dataclass
class LanguageInfo:
    """Information about detected language."""
    language: str
    confidence: float  # 0.0 - 1.0
    file_count: int
    extensions_found: set[str]
    build_files_found: list[str]
    indicators_found: list[str]
    total_lines: int = 0


class LanguageDetector:
    """
    Autonomous language detection for CodeQL database creation.

    Scans repository and identifies languages with confidence scores
    based on file extensions, build files, and structural indicators.
    """

    # Language patterns with extensions, build files (exact-name and
    # ``build_file_suffixes`` suffix-matched, e.g. ``*.csproj``), and
    # structural indicators.
    #
    # ``min_confidence`` is the gate that keeps stray build manifests
    # (e.g. a ``pom.xml`` in a docs example dir, a meta-repo
    # ``package.json`` with no JS/TS source) from forcing a detection.
    # With ``file_count=0`` the confidence math caps at ~0.2 (build-file
    # boost only, no base or ratio). Every value here is >=0.5 by
    # design — DO NOT lower any of these below 0.3 without re-deriving
    # the manifest-only ceiling in ``_analyze_language``. The
    # build-manifest-promotion path (gh #548) relies on this gap.
    LANGUAGE_PATTERNS: ClassVar[dict[str, dict]] = {
        "java": {
            "extensions": {".java"},
            "build_files": {"pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "gradlew"},
            "build_file_suffixes": (),
            "indicators": {"src/main/java/", "src/test/java/"},
            "min_confidence": 0.5,
        },
        "python": {
            "extensions": {".py"},
            "build_files": {"setup.py", "pyproject.toml", "requirements.txt", "Pipfile", "poetry.lock", "setup.cfg"},
            "build_file_suffixes": (),
            "indicators": {"__init__.py", "__main__.py"},
            "min_confidence": 0.5,
        },
        "javascript": {
            "extensions": {".js", ".jsx", ".mjs", ".cjs", ".vue"},
            "build_files": {"package.json", "package-lock.json", "yarn.lock", "webpack.config.js", ".npmrc"},
            "build_file_suffixes": (),
            "indicators": {"node_modules/", "src/", "dist/"},
            "min_confidence": 0.5,
        },
        "typescript": {
            "extensions": {".ts", ".tsx", ".mts", ".cts"},
            "build_files": {"tsconfig.json", "package.json"},
            "build_file_suffixes": (),
            "indicators": {"src/", "dist/"},
            "min_confidence": 0.5,
        },
        "go": {
            "extensions": {".go"},
            "build_files": {"go.mod", "go.sum", "go.work"},
            "build_file_suffixes": (),
            "indicators": {"main.go", "cmd/", "pkg/"},
            "min_confidence": 0.6,
        },
        "cpp": {
            "extensions": {".cpp", ".cc", ".cxx", ".c", ".h", ".hpp", ".hxx"},
            "build_files": {"CMakeLists.txt", "Makefile", "configure", "meson.build", "makefile"},
            "build_file_suffixes": (),
            "indicators": {"src/", "include/"},
            "min_confidence": 0.5,
        },
        "csharp": {
            "extensions": {".cs"},
            "build_files": {"packages.config", "nuget.config"},
            "build_file_suffixes": (".csproj", ".sln"),
            "indicators": {"Properties/", "bin/", "obj/"},
            "min_confidence": 0.6,
        },
        "ruby": {
            "extensions": {".rb"},
            "build_files": {"Gemfile", "Gemfile.lock", "Rakefile"},
            "build_file_suffixes": (".gemspec",),
            "indicators": {"lib/", "spec/", "test/"},
            "min_confidence": 0.6,
        },
        "swift": {
            "extensions": {".swift"},
            "build_files": {"Package.swift", "Podfile"},
            "build_file_suffixes": (),
            "indicators": {"Sources/", "Tests/"},
            "min_confidence": 0.7,
        },
        "kotlin": {
            "extensions": {".kt", ".kts"},
            "build_files": {"build.gradle.kts", "settings.gradle.kts"},
            "build_file_suffixes": (),
            "indicators": {"src/main/kotlin/", "src/test/kotlin/"},
            "min_confidence": 0.6,
        },
        "rust": {
            "extensions": {".rs"},
            "build_files": {"Cargo.toml", "Cargo.lock"},
            "build_file_suffixes": (),
            "indicators": {"src/main.rs", "src/lib.rs"},
            "min_confidence": 0.6,
        },
    }

    # CodeQL supported languages (as of 2024; rust extraction landed
    # later and is additionally extractor-probed — see
    # EXTRACTOR_PROBED)
    CODEQL_SUPPORTED: ClassVar[set[str]] = {
        "java", "python", "javascript", "typescript", "go",
        "cpp", "csharp", "ruby", "swift", "kotlin", "rust"
    }

    # Languages whose extractor is new enough that older installed
    # CLIs lack it entirely. filter_codeql_supported() confirms the
    # extractor via `codeql resolve languages` before routing the
    # language to database creation; a CLI without it gets a clear
    # skip instead of a doomed `database create` attempt. (Rust
    # extraction is buildless by design — the extractor never runs
    # the repo's build, verified on CLI 2.26.3.)
    EXTRACTOR_PROBED: ClassVar[set[str]] = {"rust"}

    # Source extensions with NO CodeQL extractor, mapped to the
    # language they indicate. Operator messaging only — when the
    # repo's dominant source language lives here, the CodeQL lane is
    # structurally absent and its silence must not read as coverage.
    # Membership criterion, declared: every UNAMBIGUOUS source
    # extension of a language people ship whole repos in — an
    # enumerated set, so a missing member silently reads
    # clean-by-silence; extend it when a no-extractor language is
    # encountered. Deliberately excluded as ambiguous: ``.m``
    # (Objective-C/MATLAB), ``.d`` (D/Makefile deps), ``.v``
    # (Verilog/Coq), ``.sc`` (Scala scripts/SuperCollider).
    NO_EXTRACTOR_EXTENSIONS: ClassVar[dict[str, str]] = {
        ".php": "php", ".phtml": "php",
        ".pl": "perl", ".pm": "perl",
        ".lua": "lua",
        ".ex": "elixir", ".exs": "elixir",
        ".erl": "erlang", ".hrl": "erlang",
        ".hs": "haskell",
        ".ml": "ocaml", ".mli": "ocaml",
        ".dart": "dart",
        ".r": "r",
        ".scala": "scala",
        ".groovy": "groovy",
        ".clj": "clojure", ".cljc": "clojure",
        ".zig": "zig",
        ".nim": "nim",
        ".jl": "julia",
        ".f90": "fortran", ".f95": "fortran",
    }

    # Directories to ignore during scanning
    IGNORE_DIRS: ClassVar[set[str]] = {
        ".git", ".svn", ".hg", ".bzr",
        "node_modules", "venv", "env", ".venv", ".env",
        "__pycache__", ".pytest_cache", ".mypy_cache",
        "target", "build", "dist", "out", "bin", "obj",
        ".gradle", ".mvn", ".idea", ".vscode", ".vs",
        "vendor", "bower_components",
        # NOTE: `packages` was previously listed here but removed
        # — many real user repos have a top-level `packages/`
        # directory containing actual source (npm workspaces,
        # Lerna monorepos, pnpm workspaces, custom Python
        # multi-package layouts including RAPTOR itself). Pre-fix
        # the language detector skipped them entirely, producing
        # zero-language detection for monorepos and forcing
        # operators to manually --language override. Remove
        # from ignore set; rely on the more specific
        # `node_modules` / `__pycache__` / `vendor` entries to
        # exclude vendored content.
    }

    # Files to ignore (exact name match)
    IGNORE_FILES: ClassVar[set[str]] = {
        ".DS_Store", "Thumbs.db", ".gitignore", ".dockerignore",
    }
    # File suffixes to ignore (endswith match)
    IGNORE_SUFFIXES = (".lock", ".min.js", ".bundle.js")

    # Scan-size limit. The walk is name/suffix STATISTICS only — no
    # file contents are read — measured at ~24 us/file (a 94k-file
    # kernel tree walks whole in ~2.3 s). Both directions: LOWER
    # samples the tree in walk order and the extension counts feeding
    # language confidence become order-dependent (a kernel-scale repo
    # under the old 10k cap scored rust from whichever slice the walk
    # met first); HIGHER only buys wall time on pathological trees or
    # network filesystems — at this ceiling the worst case is ~12 s,
    # and the cap stays the escape hatch for anything beyond it.
    _MAX_SCAN_FILES = 500_000

    # Wall-clock cap on the `git ls-files` tracked-baseline probe.
    # Both directions: LOWER falsely times out on cold-cache indexes
    # of large repos and silently degrades the census to the raw walk
    # (untracked scratch re-enters the counts); HIGHER only delays
    # the fallback when git hangs (network filesystem, index.lock
    # contention) — the walk still runs afterwards, so nothing is
    # lost beyond wall time.
    _GIT_LS_TIMEOUT_S = 30.0

    def __init__(self, repo_path: Path,
                 max_files: int | None = None) -> None:
        """
        Initialize language detector.

        Args:
            repo_path: Path to repository
            max_files: Maximum files to scan (performance limit;
                None derives the class default — see _MAX_SCAN_FILES)
        """
        self.repo_path = Path(repo_path)
        self.max_files = (
            max_files if max_files is not None else self._MAX_SCAN_FILES
        )

        if not self.repo_path.exists():
            msg = f"Repository path does not exist: {repo_path}"
            raise ValueError(msg)
        if not self.repo_path.is_dir():
            msg = f"Repository path is not a directory: {repo_path}"
            raise ValueError(msg)

    def scan_repository(self) -> dict:
        """One repository walk's raw statistics, for reuse across
        detection tiers within a single run.

        Fresh walk on every call — never memoised on the instance or
        module, because repo state can change between runs. Callers
        driving the tiered ``detect_languages`` retries pass the
        returned dict to each tier so the walk (and its once-per-scan
        banners) happens exactly once per run.
        """
        logger.info("Detecting languages in: %s", self.repo_path)
        return self._scan_repository()

    def detect_languages(self, min_files: int = 3,
                         scan: dict | None = None) -> dict[str, LanguageInfo]:
        """
        Detect all languages in repository with confidence scores.

        Args:
            min_files: Minimum source files required when no build
                manifest is present. Languages with a matching build
                manifest (``go.mod``, ``pom.xml``, ``package.json``,
                etc.) are detected regardless of source-file count,
                provided the per-language confidence threshold is met
                (gh #548).
            scan: Statistics from a prior :meth:`scan_repository` walk
                to reuse (retry tiers within one run — a re-walk would
                also re-emit the once-per-scan banners). None = walk
                now. The dict is annotated in place to record banners
                already emitted for this walk.

        Returns:
            Dict mapping language name -> LanguageInfo
        """
        stats = scan if scan is not None else self.scan_repository()

        # Calculate confidence scores for each language
        detected = {}
        for lang, patterns in self.LANGUAGE_PATTERNS.items():
            info = self._analyze_language(lang, patterns, stats)

            # `min_files` exists to filter out false positives from stray
            # source files. A matching build manifest defeats that risk
            # on its own — see gh #548, where a real Go API with 2 .go
            # files + go.mod was silently dropped under the old `>=3`
            # gate. `min_confidence` still protects against stray
            # manifests alone (e.g. a `pom.xml` in a docs example dir):
            # a manifest without matching source extensions yields
            # confidence ~0.2, below every language's per-pattern
            # threshold.
            has_build_signal = bool(info.build_files_found)
            meets_threshold = info.file_count >= min_files or has_build_signal
            meets_confidence = info.confidence >= patterns["min_confidence"]

            if meets_threshold and meets_confidence:
                detected[lang] = info
                logger.info(
                    "✓ Detected %s: %s files, confidence=%.2f",
                    lang,
                    info.file_count,
                    info.confidence
                )
            elif info.file_count > 0 or has_build_signal:
                # Language had *some* signal but didn't pass — flag
                # loudly so operators don't silently skip languages
                # they expect to be covered. Quiet path is reserved
                # for languages with zero presence in the repo.
                # (gh #548)
                logger.warning(
                    "⚠ Skipping %s: file_count=%s (min=%s), confidence=%.2f (min=%s), build_files=%s",
                    lang,
                    info.file_count,
                    min_files,
                    info.confidence,
                    patterns['min_confidence'],
                    sorted(info.build_files_found) or 'none'
                )

        if not detected:
            logger.warning("No languages detected that meet minimum criteria")
        else:
            logger.info("Total languages detected: %d", len(detected))

        # Unsupported-primary visibility: when more source files sit
        # in a language CodeQL cannot extract than in ANY detected
        # language, the CodeQL lane is structurally absent for the
        # code that matters and the operator must hear it here — the
        # per-language "Detected"/"Skipping" lines above only ever
        # mention extractor languages, so a PHP or Perl codebase read
        # as clean-by-silence otherwise.
        unsupported: dict[str, int] = defaultdict(int)
        for ext, count in stats["extensions"].items():
            no_extractor_lang = self.NO_EXTRACTOR_EXTENSIONS.get(ext.lower())
            if no_extractor_lang:
                unsupported[no_extractor_lang] += count
        # The marker rides on the stats dict, so a walk shared across
        # retry tiers announces once while independent walks (separate
        # runs) each announce — a module/instance flag would silence
        # later runs of a changed repo.
        if unsupported and not stats.get("unsupported_primary_announced"):
            top_lang, top_count = max(
                unsupported.items(), key=lambda kv: kv[1],
            )
            detected_max = max(
                (info.file_count for info in detected.values()), default=0,
            )
            if top_count > detected_max:
                stats["unsupported_primary_announced"] = True
                covered = ", ".join(
                    f"{lang} ({info.file_count} files)"
                    for lang, info in sorted(detected.items())
                ) or "no language"
                logger.warning(
                    "⚠ Primary language appears to be %s (%d files) — "
                    "CodeQL has no extractor for it; the CodeQL lane "
                    "covers %s. Other channels are unaffected.",
                    top_lang, top_count, covered,
                )

        return detected

    def detect_languages_floor(self, floor: int = 2,
                               scan: dict | None = None,
                               ) -> dict[str, LanguageInfo]:
        """
        Last-resort detection tier — include any language with at least
        ``floor`` source files, **ignoring the per-language confidence
        threshold**. Logs a loud WARNING per language so the operator
        knows the scan is running on low-confidence detection.

        Use only when ``detect_languages`` has already returned empty
        with min_files=1 — i.e. the target has source code present but
        no build manifests or structural indicators that would let
        confidence clear the gate. Fixture / vendored trees (multi-
        language, no build files by design) and minimal repros land
        here. Caller is responsible for ordering: floor detection is
        a fallback, not a default.

        Args:
            floor: Minimum source files required per language. Default 2
                — high enough to filter out a single stray file from
                another language, low enough to admit minimal repros.
            scan: Statistics from a prior :meth:`scan_repository` walk
                to reuse (this tier only ever runs after two
                detect_languages passes — a third walk of the same
                tree buys nothing and re-emits the walk banner).
                None = walk now.

        Returns:
            Dict mapping language name -> LanguageInfo for languages
            meeting only the file-count floor.
        """
        logger.info(
            "Floor-tier detection: floor=%s, ignoring confidence gate",
            floor
        )
        stats = scan if scan is not None else self.scan_repository()

        detected = {}
        for lang, patterns in self.LANGUAGE_PATTERNS.items():
            info = self._analyze_language(lang, patterns, stats)
            if info.file_count >= floor:
                detected[lang] = info
                logger.warning(
                    "⚠ Floor-tier include %s: file_count=%s (floor=%s), confidence=%.2f (would-be-min=%s), build_files=%s — low-confidence detection, verify scan results",
                    lang,
                    info.file_count,
                    floor,
                    info.confidence,
                    patterns['min_confidence'],
                    sorted(info.build_files_found) or 'none'
                )

        if not detected:
            logger.warning(
                "No languages detected even at floor=%s; target has no scannable source code",
                floor
            )
        else:
            logger.info("Floor-tier detected: %d language(s)", len(detected))

        return detected

    def detect_languages_tiered(
        self,
        min_files: int = 3,
        *,
        codeql_filter: bool = False,
    ) -> dict[str, LanguageInfo]:
        """Three-tier detection cascade for small and large targets.

        Tier 1: ``detect_languages(min_files=min_files)`` — the normal
        confidence + file-count gate.

        Tier 2: ``detect_languages(min_files=1)`` — drops the file-count
        floor so single-file targets pass (confidence gate still active).

        Tier 3: ``detect_languages_floor(floor=2)`` — ignores the
        confidence gate entirely; a last resort for fixture trees with
        no build manifests.

        Walks the repository once; the same scan statistics are reused
        across all tiers.

        Args:
            min_files: Starting file-count threshold (tier 1).
            codeql_filter: When True, each tier's result is narrowed to
                CodeQL-supported languages via
                :meth:`filter_codeql_supported` before the emptiness
                check that triggers the next tier.

        Returns:
            The detected-languages dict from whichever tier first
            produced a non-empty result (or empty if all three fail).
        """
        scan = self.scan_repository()

        def _maybe_filter(d: dict[str, LanguageInfo]) -> dict[str, LanguageInfo]:
            return self.filter_codeql_supported(d) if codeql_filter else d

        detected = _maybe_filter(self.detect_languages(
            min_files=min_files, scan=scan))

        if not detected and min_files > 1:
            logger.warning(
                "No languages met min_files=%s threshold; retrying "
                "with min_files=1 (small target — single-file fixtures "
                "and minimal repros land here)",
                min_files,
            )
            detected = _maybe_filter(self.detect_languages(
                min_files=1, scan=scan))

        if not detected:
            logger.warning(
                "No languages cleared the confidence gate after two "
                "retries; falling back to file-count floor "
                "(low-confidence detection — verify results)",
            )
            detected = _maybe_filter(self.detect_languages_floor(
                floor=2, scan=scan))

        return detected

    def _scan_repository(self) -> dict:
        """
        Scan repository and collect file statistics.

        Returns:
            Dictionary with extension counts, build files, and indicators
        """
        stats = {
            "extensions": defaultdict(int),
            "build_files": set(),
            "indicators": set(),
            "total_files": 0,
            "scanned_files": 0,
        }

        # Hoist the pattern aggregates out of the per-file loop — they
        # are class-constant derived and were previously rebuilt for
        # every scanned file.
        build_files = self._get_all_build_files()
        build_suffixes = self._get_all_build_suffixes()
        indicators = self._get_all_indicators()

        pruned_dirs: list[str] = []
        try:
            for file_path in self._walk_repository(pruned_dirs):
                stats["scanned_files"] += 1  # type: ignore[operator]

                # Check for build files (exact name or suffix)
                fname = file_path.name
                if fname in build_files or fname.endswith(build_suffixes):
                    stats["build_files"].add(fname)  # type: ignore[attr-defined]

                # Check for structural indicators
                relative = file_path.relative_to(self.repo_path).as_posix()
                for indicator in indicators:
                    if self._indicator_matches(indicator, relative):
                        stats["indicators"].add(indicator)  # type: ignore[attr-defined]

                # Count extensions, case-folded: LANGUAGE_PATTERNS /
                # NO_EXTRACTOR_EXTENSIONS keys are lowercase and the
                # membership tests downstream are case-sensitive, so
                # raw suffixes made uppercase spellings (.C/.CPP/.PY —
                # common in legacy C++ and Windows-authored trees)
                # invisible to detection: a pure-.C repo detected
                # zero languages through all three retry tiers, and a
                # mixed repo silently lost its C++ bulk with no
                # unsupported-primary warning.
                if file_path.suffix:
                    stats["extensions"][file_path.suffix.lower()] += 1  # type: ignore[index]

                stats["total_files"] += 1  # type: ignore[operator]

                # Performance limit
                if stats["scanned_files"] >= self.max_files:  # type: ignore[operator]
                    logger.warning(
                        "Reached max file scan limit (%s) — language "
                        "statistics computed from a walk-order sample; "
                        "confidence scores for long-tail languages may "
                        "be distorted",
                        self.max_files
                    )
                    break

        except Exception as e:  # noqa: BLE001 — detection is best-effort; a scan error degrades to partial stats, never a crash
            logger.error("Error scanning repository: %s", e)

        # Ignored directories are pruned from the descent, so files
        # under a real node_modules/, dist/, bin/ or obj/ never reach
        # the loop above — but the directory's *presence* is exactly
        # the structural evidence those indicators encode. Match
        # indicators against the pruned directory paths directly.
        for rel_dir in pruned_dirs:
            for indicator in indicators:
                if self._indicator_matches(indicator, rel_dir):
                    stats["indicators"].add(indicator)  # type: ignore[attr-defined]

        logger.debug("Scanned %s files", stats['scanned_files'])
        return stats

    @staticmethod
    def _indicator_matches(indicator: str, relative_path: str) -> bool:
        """Match a structural indicator on path-segment boundaries.

        A plain substring test lets lookalike names inflate confidence:
        ``redist/`` would match ``dist/``, ``sbin/`` would match
        ``bin/``, ``domain.go`` would match ``main.go``. Anchor the
        indicator so it only matches whole path segments.
        """
        if indicator.endswith("/"):
            # Directory indicator: must start a segment run at the
            # path root or immediately after a separator.
            return relative_path.startswith(indicator) or "/" + indicator in relative_path
        # File-name indicator: must be a complete final segment.
        return relative_path == indicator or relative_path.endswith("/" + indicator)

    def _walk_repository(
        self, pruned_dirs: list[str] | None = None,
    ) -> Iterator[Path]:
        """Enumerate census files, preferring the git tracked baseline.

        A raw directory walk also counts UNTRACKED content that
        commonly nests inside real targets — run-output directories,
        clone caches, scratch worktrees — and those files inflate
        every language's file count and distort the confidence ratios
        the detection gates reason over. Scratch directories carry
        arbitrary names, so no ignore-list can enumerate them; the
        git index can. When the target is a git work tree, the census
        therefore comes from ``git ls-files`` (with the same ignore
        policy applied on top); non-git targets keep the walk.

        Args:
            pruned_dirs: Optional accumulator. Receives the repo-
                relative path (with trailing ``/``) of every ignored
                directory excluded from the census, so the caller can
                still treat the directory's presence as structural
                evidence (e.g. ``node_modules/``) without scanning
                its contents.
        """
        tracked = self._git_tracked_files()
        if tracked is not None:
            # Materialised so the banner reports the POST-filter count
            # — what is actually counted, not the raw listing size
            # (which includes entries the ignore policy then drops).
            files = list(self._iter_tracked(tracked, pruned_dirs))
            logger.info(
                "File census from the git tracked baseline (%d files "
                "after ignore policy) — untracked content (run output, "
                "clone caches, scratch) is not counted",
                len(files),
            )
            self._warn_untracked_exclusions()
            yield from files
            return
        yield from self._walk_all_files(pruned_dirs)

    def _git_tracked_files(self) -> list[str] | None:
        """Repo-relative tracked paths from ``git ls-files``, or None
        when the baseline is unavailable (not a git work tree, git
        absent / failed / timed out, or an empty index — a fresh
        ``git init`` over a source dump must keep the walk census).
        A failure on a target that CARRIES a ``.git`` entry warns
        loudly: that downgrade re-admits untracked content to the
        census and a hostile repo can manufacture it, so it must be
        distinguishable from a legit non-git target (debug only).

        Security posture: the target repo is untrusted input. The
        argv is list-based via ``safe_git_readonly_command`` under
        the sanitised git env — the per-invocation ``-c`` pins are
        the control here (``core.fsmonitor=``, hooksPath, askpass,
        every transport refused): fsmonitor DOES fire on a plain
        ``ls-files`` on current git, and git propagates the pins to
        submodule children via GIT_CONFIG_PARAMETERS, so a hostile
        repo or submodule config cannot turn the listing into code
        execution. ``ls-files`` additionally never re-hashes worktree
        content, which keeps clean/smudge filter drivers (repo-chosen
        names no finite ``-c`` list can neutralise) out of reach.
        """
        try:
            import subprocess

            from core.git import get_safe_git_env, safe_git_readonly_command

            result = subprocess.run(
                safe_git_readonly_command(
                    "-C", str(self.repo_path),
                    # Submodule work trees are checked-out source;
                    # without recursion their files vanish from the
                    # census entirely (plain ls-files shows only the
                    # gitlink entry, which is_file() drops).
                    "ls-files", "-z", "--recurse-submodules",
                ),
                capture_output=True,
                timeout=self._GIT_LS_TIMEOUT_S,
                env=get_safe_git_env(),
                check=False,
            )
        except Exception as e:  # noqa: BLE001 — baseline is best-effort; any failure degrades to the walk census
            self._warn_baseline_degraded(str(e))
            return None
        if result.returncode != 0:
            self._warn_baseline_degraded(f"exit {result.returncode}")
            return None
        # -z output is NUL-separated raw bytes (tracked paths need not
        # be UTF-8); fsdecode spells them the way the walk's Path
        # objects would. De-dup preserving order: a conflicted path
        # holds one index entry PER STAGE mid-merge, and plain
        # ls-files prints the name once per stage — counting it three
        # times would inflate the census it exists to keep honest.
        entries = list(dict.fromkeys(
            os.fsdecode(part)
            for part in result.stdout.split(b"\0")
            if part
        ))
        if not entries:
            return None
        return entries

    def _warn_baseline_degraded(self, reason: str) -> None:
        """Loud on ``.git``-carrying targets, quiet otherwise (see
        :meth:`_git_tracked_files`)."""
        try:
            has_git_entry = (self.repo_path / ".git").exists()
        except OSError:
            has_git_entry = False
        if has_git_entry:
            logger.warning(
                "git tracked-file baseline probe failed on a target "
                "that has a .git entry (%s) — census degrades to the "
                "raw walk, so untracked content re-enters the counts",
                reason,
            )
        else:
            logger.debug("git tracked-file baseline unavailable: %s", reason)

    def _warn_untracked_exclusions(self) -> None:
        """Surface what the tracked baseline EXCLUDES. Census-only —
        nothing here enters any count. A dirty development tree can
        carry real not-yet-added source; dropping it from the
        statistics silently would be operator-hostile, so the
        exclusion is loud: one line with the excluded source-file
        count, plus a dedicated line when an untracked build manifest
        is dropped (a manifest steers the build-file gate, so its
        absence can flip a detection).
        """
        try:
            import subprocess

            from core.git import get_safe_git_env, safe_git_readonly_command

            result = subprocess.run(
                safe_git_readonly_command(
                    "-C", str(self.repo_path),
                    "ls-files", "-z", "--others", "--exclude-standard",
                ),
                capture_output=True,
                timeout=self._GIT_LS_TIMEOUT_S,
                env=get_safe_git_env(),
                check=False,
            )
        except Exception as e:  # noqa: BLE001 — visibility probe is best-effort; its loss never affects the census
            logger.debug("untracked-exclusion probe unavailable: %s", e)
            return
        if result.returncode != 0:
            return
        source_exts: set[str] = set()
        for patterns in self.LANGUAGE_PATTERNS.values():
            source_exts |= patterns["extensions"]
        build_files = self._get_all_build_files()
        build_suffixes = self._get_all_build_suffixes()
        n_source = 0
        manifests: set[str] = set()
        for part in result.stdout.split(b"\0"):
            if not part:
                continue
            name = os.fsdecode(part).rsplit("/", 1)[-1]
            if name in build_files or name.endswith(build_suffixes):
                manifests.add(name)
            if os.path.splitext(name)[1].lower() in source_exts:
                n_source += 1
        if n_source:
            logger.warning(
                "%d untracked source file(s) under the target are "
                "excluded from the language census (tracked-baseline "
                "policy) — commit them if they belong to the target",
                n_source,
            )
        if manifests:
            # Suffix-admitted manifest names (.csproj/.sln/.gemspec)
            # carry the full repo-chosen basename — render inert
            # before logging.
            from core.security.log_sanitisation import sanitise_for_terminal
            logger.warning(
                "untracked build manifest(s) excluded from the "
                "census: %s",
                sanitise_for_terminal(
                    ", ".join(sorted(manifests)), max_len=256,
                ),
            )

    # Bounds for the ignored-dir PRESENCE probe in the tracked lane.
    # Both directions: a SMALLER depth misses nested build outputs
    # (module-level bin//obj/ sit one or two levels down in real
    # trees) and their indicator evidence flips detections; a LARGER
    # depth (or no dir cap) walks arbitrarily deep untracked scratch
    # — the very cost the tracked baseline exists to avoid. Dir-only
    # scandir at these bounds is a few ms even on scratch-laden
    # targets.
    _IGNORE_PROBE_MAX_DEPTH = 3
    _IGNORE_PROBE_MAX_DIRS = 5_000

    def _probe_ignored_dir_presence(
        self,
        pruned_dirs: list[str] | None,
        seen_pruned: set[str],
    ) -> None:
        """Register IGNORE_DIRS presence as pruned-dir structural
        evidence in the tracked lane.

        Several IGNORE_DIRS members double as LANGUAGE_PATTERNS
        indicators (``bin/``/``obj/`` for csharp, ``node_modules/``/
        ``dist/`` for javascript), and in real repos they are
        gitignored build outputs — absent from ls-files entirely — so
        tracked entries alone cannot register the evidence the walk
        lane gets from pruning them. Directory-only ``os.scandir``,
        never descending INTO an ignored directory and never
        enumerating files, bounded by depth and total-dirs caps (see
        the constants above). Symlinked directories are not followed
        (hostile targets ship ``dir -> /``).
        """
        if pruned_dirs is None:
            return
        stack: list[tuple[Path, str, int]] = [(self.repo_path, "", 0)]
        scanned = 0
        while stack:
            cur, rel, depth = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        try:
                            if not entry.is_dir(follow_symlinks=False):
                                continue
                        except OSError:
                            continue
                        scanned += 1
                        if scanned > self._IGNORE_PROBE_MAX_DIRS:
                            return
                        child_rel = f"{rel}{entry.name}/"
                        if entry.name in self.IGNORE_DIRS:
                            if child_rel not in seen_pruned:
                                seen_pruned.add(child_rel)
                                pruned_dirs.append(child_rel)
                            continue
                        if depth + 1 < self._IGNORE_PROBE_MAX_DEPTH:
                            stack.append(
                                (Path(entry.path), child_rel, depth + 1),
                            )
            except OSError:
                continue

    def _iter_tracked(
        self,
        tracked: list[str],
        pruned_dirs: list[str] | None,
    ) -> Iterator[Path]:
        """Yield census files from the tracked baseline under the SAME
        ignore policy as the walk: files below an IGNORE_DIRS segment
        are excluded while the segment still registers as pruned-dir
        structural evidence (untracked ignore-dirs register via the
        presence probe), and IGNORE_FILES / IGNORE_SUFFIXES filtering
        keeps declared build files.
        """
        build_files = self._get_all_build_files()
        seen_pruned: set[str] = set()
        self._probe_ignored_dir_presence(pruned_dirs, seen_pruned)
        for rel in tracked:
            parts = rel.split("/")
            # Belt-and-braces: a git index cannot hold absolute or
            # ``..`` paths, but this listing feeds Path joins against
            # the target root — refuse escapes outright.
            if rel.startswith("/") or ".." in parts:
                continue
            ignored_prefix: str | None = None
            for i, segment in enumerate(parts[:-1]):
                if segment in self.IGNORE_DIRS:
                    ignored_prefix = "/".join(parts[: i + 1]) + "/"
                    break
            if ignored_prefix is not None:
                if pruned_dirs is not None and ignored_prefix not in seen_pruned:
                    seen_pruned.add(ignored_prefix)
                    pruned_dirs.append(ignored_prefix)
                continue
            name = parts[-1]
            if (
                name not in build_files
                and (name in self.IGNORE_FILES
                     or name.endswith(self.IGNORE_SUFFIXES))
            ):
                continue
            p = self.repo_path / rel
            # Drops gitlink entries (directories) and tracked paths
            # deleted from the work tree; follows file symlinks —
            # matching what the walk census yields.
            if p.is_file():
                yield p

    def _walk_all_files(
        self, pruned_dirs: list[str] | None = None,
    ) -> Iterator[Path]:
        """Walk repository while respecting ignore patterns.

        Fallback census for non-git targets (and git targets whose
        baseline probe failed). Uses `os.walk` with in-place
        `dirnames` pruning so we DON'T descend into ignored
        directories. Pre-fix `rglob` walked the entire tree first
        then post-filtered via `if any(ignored in path.parts)` — for
        repos with `node_modules` (millions of files), `__pycache__`,
        or large `target/` builds, that meant enumerating those
        files just to discard them, taking minutes on monorepos.
        os.walk + dirnames-prune skips the descent entirely.

        Args:
            pruned_dirs: Optional accumulator. Receives the repo-
                relative path (with trailing ``/``) of every ignored
                directory pruned from the descent, so the caller can
                still treat the directory's presence as structural
                evidence (e.g. ``node_modules/``) without scanning
                its contents.
        """
        # Declared build files (poetry.lock, yarn.lock, Gemfile.lock)
        # would otherwise be swallowed by the ".lock" ignore suffix —
        # detection evidence must win over noise filtering.
        build_files = self._get_all_build_files()

        def warn_walk_error(error: OSError) -> None:
            logger.warning(
                "Unable to enumerate repository directory %s: %s; "
                "language census is partial",
                error.filename, error,
            )

        try:
            for dirpath, dirnames, filenames in os.walk(
                self.repo_path, followlinks=False, onerror=warn_walk_error,
            ):
                # In-place prune ignored dirs from descent.
                kept = []
                for d in dirnames:
                    if d in self.IGNORE_DIRS:
                        if pruned_dirs is not None:
                            rel = (Path(dirpath) / d).relative_to(self.repo_path).as_posix()
                            pruned_dirs.append(rel + "/")
                    else:
                        kept.append(d)
                dirnames[:] = kept
                for name in filenames:
                    if (
                        name not in build_files
                        and (name in self.IGNORE_FILES or name.endswith(self.IGNORE_SUFFIXES))
                    ):
                        continue
                    p = Path(dirpath) / name
                    if p.is_file():
                        yield p
        except PermissionError as e:
            logger.warning("Permission denied accessing: %s", e)

    def _analyze_language(self, lang: str, patterns: dict, stats: dict) -> LanguageInfo:
        """
        Analyze confidence score for a language based on patterns.

        Confidence calculation:
        - Base: 0.3 if any files with language extension found
        - +0.2 per build file found (max +0.4)
        - +0.1 per indicator found (max +0.3)
        - +0.0 to +0.3 based on file count ratio
        - Manifest-only ceiling: with zero source files, only the
          build-file boost applies, capped at 0.2 — below every
          language's ``min_confidence`` (see LANGUAGE_PATTERNS)

        Args:
            lang: Language name
            patterns: Language patterns dict
            stats: Repository scan statistics

        Returns:
            LanguageInfo object
        """
        # Count files with language extensions
        file_count = sum(
            count for ext, count in stats["extensions"].items()
            if ext in patterns["extensions"]
        )

        # Find matching build files (exact name or suffix)
        suffixes = patterns.get("build_file_suffixes", ())
        build_files_found = [
            bf for bf in stats["build_files"]
            if bf in patterns["build_files"] or (suffixes and bf.endswith(suffixes))
        ]

        # Find matching indicators
        indicators_found = [
            ind for ind in stats["indicators"]
            if ind in patterns["indicators"]
        ]

        # Find extensions found
        extensions_found = {
            ext for ext in stats["extensions"]
            if ext in patterns["extensions"]
        }

        # Calculate confidence score
        if file_count == 0:
            # Manifest-only ceiling: with zero source files the
            # build-file boost is the ONLY signal admitted, capped at
            # 0.2 — below every language's ``min_confidence``. Boosts
            # from indicators must not stack here: a hostile repo can
            # plant manifests + indicator directories with no source
            # at all, and ungated boosts would clear the detection
            # gate (0.4 build + 0.3 indicators = 0.7).
            confidence = min(0.2 * len(build_files_found), 0.2)
        else:
            confidence = 0.3

            # Build files boost (max +0.4)
            confidence += min(0.2 * len(build_files_found), 0.4)

            # Indicators boost (max +0.3)
            confidence += min(0.1 * len(indicators_found), 0.3)

            # File count ratio boost (max +0.3)
            if stats["total_files"] > 0:
                ratio = file_count / stats["total_files"]
                confidence += min(ratio, 0.3)

            # Cap at 1.0
            confidence = min(confidence, 1.0)

        return LanguageInfo(
            language=lang,
            confidence=confidence,
            file_count=file_count,
            extensions_found=extensions_found,
            build_files_found=build_files_found,
            indicators_found=indicators_found,
        )

    def _get_all_build_files(self) -> set[str]:
        """Get set of all exact-match build files across all languages."""
        build_files = set()
        for patterns in self.LANGUAGE_PATTERNS.values():
            build_files.update(patterns["build_files"])
        return build_files

    def _get_all_build_suffixes(self) -> tuple[str, ...]:
        """Get tuple of all suffix-match build file patterns."""
        suffixes: list[str] = []
        for patterns in self.LANGUAGE_PATTERNS.values():
            suffixes.extend(patterns.get("build_file_suffixes", ()))
        return tuple(suffixes)

    def _get_all_indicators(self) -> set[str]:
        """Get set of all structural indicators across all languages."""
        indicators = set()
        for patterns in self.LANGUAGE_PATTERNS.values():
            indicators.update(patterns["indicators"])
        return indicators

    def filter_codeql_supported(self, detected: dict[str, LanguageInfo]) -> dict[str, LanguageInfo]:
        """
        Filter detected languages to only CodeQL-supported ones.

        Languages in :data:`EXTRACTOR_PROBED` are additionally checked
        against the installed CLI's extractor list — a detected
        language whose extractor the CLI lacks is dropped with a clear
        upgrade hint rather than routed into a doomed
        ``database create``.

        Args:
            detected: Dictionary of detected languages

        Returns:
            Filtered dictionary with only CodeQL-supported languages
        """
        supported = {
            lang: info for lang, info in detected.items()
            if lang in self.CODEQL_SUPPORTED
        }

        for lang in sorted(set(supported) & self.EXTRACTOR_PROBED):
            if not self._extractor_available(lang):
                del supported[lang]
                logger.warning(
                    "%s detected but the installed CodeQL CLI has no %s "
                    "extractor (`codeql resolve languages`) — skipping; "
                    "upgrade the CLI to scan %s",
                    lang, lang, lang,
                )

        # Log unsupported languages
        unsupported = set(detected.keys()) - set(supported.keys()) - self.EXTRACTOR_PROBED
        if unsupported:
            logger.warning(
                "Languages detected but not supported by CodeQL: %s", ', '.join(unsupported)
            )

        return supported

    # Class-level cache: the installed CLI's extractor set doesn't
    # change mid-process. None = not probed yet. Only SUCCESSFUL
    # probes are cached: a transient `codeql resolve languages`
    # failure used to lock in frozenset() for the process lifetime,
    # silently dropping every probed language (rust) for the whole
    # run — the current call still answers unavailable
    # (conservative), but the next call re-probes.
    _extractor_langs: "frozenset[str] | None" = None

    def _extractor_available(self, language: str) -> bool:
        """True when `codeql resolve languages` lists *language*.

        Never raises: an absent/failed CLI reads as unavailable so
        callers degrade with a clear skip instead of a crash. Same
        env-hygiene posture as DatabaseManager's version probe (the
        codeql launcher is a JVM that honours JAVA_TOOL_OPTIONS-class
        env vars).
        """
        cls = type(self)
        if cls._extractor_langs is None:
            langs: set[str] = set()
            probe_ok = False
            try:
                import re
                import subprocess

                from core.config import RaptorConfig

                # Resolve the SAME binary the run will spawn: the
                # documented CODEQL_CLI operator override first, then
                # PATH (packages.codeql._resolve_cli, the resolution
                # DatabaseManager mirrors). A bare shutil.which here
                # probed whichever codeql was first on PATH, so on a
                # multi-install host a CODEQL_CLI bundle with the rust
                # extractor was ignored and rust silently dropped.
                from packages.codeql import _resolve_cli

                cli = _resolve_cli()
                if cli:
                    result = subprocess.run(
                        [cli, "resolve", "languages"],
                        capture_output=True, text=True, timeout=60,
                        check=False, env=RaptorConfig.get_safe_env(),
                    )
                    if result.returncode == 0:
                        probe_ok = True
                        # Lines look like: "rust (/path/to/extractor)"
                        for line in result.stdout.splitlines():
                            m = re.match(r"^\s*([a-z][\w+-]*)\s*\(", line)
                            if m:
                                langs.add(m.group(1))
                    else:
                        logger.warning(
                            "codeql resolve languages exited %s — "
                            "probed languages read as unavailable for "
                            "this call; will re-probe",
                            result.returncode,
                        )
            except Exception as e:  # noqa: BLE001 — probe must never crash detection
                logger.debug("codeql extractor probe failed: %s", e)
                langs = set()
            if probe_ok:
                cls._extractor_langs = frozenset(langs)
            # Failed probes are NOT cached (see the class attribute
            # comment): answer conservatively now, re-probe next call.
            return language in langs
        return language in cls._extractor_langs


def main() -> None:
    """CLI entry point for testing."""
    import argparse

    parser = argparse.ArgumentParser(description="Detect languages in repository")
    parser.add_argument("--repo", required=True, help="Repository path")
    parser.add_argument("--min-files", type=int, default=3, help="Minimum files to detect language")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    args = parser.parse_args()

    detector = LanguageDetector(Path(args.repo))
    detected = detector.detect_languages(min_files=args.min_files)
    supported = detector.filter_codeql_supported(detected)

    if args.json:
        output = {
            lang: {
                "confidence": info.confidence,
                "file_count": info.file_count,
                "extensions": list(info.extensions_found),
                "build_files": info.build_files_found,
            }
            for lang, info in supported.items()
        }
        # ensure_ascii: extension/build-file names come from the
        # scanned repo; C1 controls pass raw without it.
        print(json.dumps(output, indent=2, ensure_ascii=True, default=str))
    else:
        print(f"\n{'=' * 70}")
        print("DETECTED LANGUAGES (CodeQL-supported only)")
        print(f"{'=' * 70}")
        from core.security.log_sanitisation import sanitise_for_terminal
        for lang, info in supported.items():
            print(f"\n{lang.upper()}:")
            print(f"  Confidence: {info.confidence:.2f}")
            print(f"  Files: {info.file_count}")
            # Extension strings are harvested from scanned-repo
            # filenames — same provenance (and same scrub) as the
            # build-files line below.
            print("  Extensions: "
                  f"{sanitise_for_terminal(', '.join(info.extensions_found), max_len=512)}")
            if info.build_files_found:
                # Build-file names come from the scanned repo (the
                # same field the --json lane gets ensure_ascii for);
                # suffix-match admission keeps the full hostile
                # basename on .csproj/.sln/.gemspec hits.
                print("  Build files: "
                      f"{sanitise_for_terminal(', '.join(info.build_files_found), max_len=512)}")


if __name__ == "__main__":
    main()
