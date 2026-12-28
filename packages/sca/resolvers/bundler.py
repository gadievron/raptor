"""Bundler resolver wrapper.

Runs ``bundle lock`` in a temp folder and reads back the resulting
``Gemfile.lock`` as the proposed lockfile. ``bundle lock`` only resolves;
``bundle update`` would also fetch gems and *could* trigger native gem
builds.

A ``Gemfile`` is a Ruby program that Bundler executes, and so is a
``.gemspec``. Neither is given to Bundler: we write a new ``Gemfile`` from
the ``source`` and ``gem`` lines that consist of literals only. ``gem``
lines that need Ruby to be understood, gems from git, a path or another
source (also in a block), ``gemspec`` and
``eval_gemfile`` are reported as unresolved. ``ruby`` and ``plugin`` lines
are dropped, as is the lockfile's ``BUNDLED WITH``, for which Bundler would
download and start the version it names.

The sandbox stays: outbound TCP locked to rubygems.org, $HOME hidden, FS
confined to the temp dir.
"""

from __future__ import annotations

import logging
import re
import subprocess
from core.run.scratch import scratch_dir
from pathlib import Path

from . import ResolverResult, _check_tool, _run
from ._proxy_hosts import _BUNDLER_ENV_KEYS
from ._safe_io import copy_regular_file, read_regular_bytes, read_regular_text

logger = logging.getLogger(__name__)

_LITERAL = r"""(?:'[^'"\\#\n]*'|"[^'"\\#\n]*")"""
_SOURCE_RE = re.compile(rf"source[ (]\s*({_LITERAL})\s*(?:\)\s*)?$")
# gem 'name', '~> 1.0', '< 2', require: false, group: [:a, :b]
_GEM_RE = re.compile(
    rf"gem[ (]\s*(?P<args>{_LITERAL}(?:\s*,\s*{_LITERAL})*)"
    rf"(?P<options>(?:\s*,\s*(?::?\w+\s*(?:=>|:)\s*)"
    rf"(?:{_LITERAL}|:?\w+|\[[^\]\n]*\]))*)"
    r"(?:\s*|(?:\s*\))?\s+(?:if|unless)\s.*|\s*\))$")
_ELSEWHERE_RE = re.compile(
    r"\b(?:git|github|gitlab|gist|bitbucket|path|source)\s*(?::|=>)")
_CODE_RE = re.compile(r"(?:gem|gemspec|eval_gemfile|instance_eval)\b")
# A block whose gems come from somewhere else than the public index.
_BLOCK_RE = re.compile(
    r"(?:git|github|gitlab|gist|bitbucket|path|source)\b.*(?:\bdo|\{)$")
_PUBLIC_BLOCK_RE = re.compile(
    r"""source[ (]\s*(['"])https?://(?:index\.)?rubygems\.org/?\1\s*(?:\)\s*)?do$""")
_OPENS_RE = re.compile(
    r"(?:if|unless|case|begin|while|until|for|def)\b|.*(?:\bdo(?:\s*\|[^|]*\|)?|\{)$")
_MAX_LINE = 1000


def literal_gemfile(text: str) -> tuple[str, tuple[str, ...]]:
    """The part of a Gemfile that can be read without running Ruby, as a
    new Gemfile, and the lines that cannot."""
    sources: list[str] = []
    gems: dict[str, None] = {}
    skipped: list[str] = []
    depth = 0         # inside a git, path or other-source block
    for raw in text.splitlines():
        line = re.sub(r"\s#.*$", "", raw).strip()
        if not line or line.startswith("#"):
            continue
        too_long = len(line) > _MAX_LINE
        if depth:
            # Asking rubygems.org for these would give another package.
            if _CODE_RE.search(line):
                skipped.append(line[:80])
            if too_long:
                continue
            if re.match(r"(?:end\b|\})", line):
                depth -= 1
            elif _OPENS_RE.match(line):
                depth += 1
            continue
        if not too_long and _PUBLIC_BLOCK_RE.match(line):
            continue
        if not too_long and _BLOCK_RE.match(line):
            skipped.append(line[:80])
            depth = 1
            continue
        if not too_long and (m := _SOURCE_RE.match(line)):
            sources.append(m[1][1:-1])
        elif (not too_long and (m := _GEM_RE.match(line))
                and not _ELSEWHERE_RE.search(m["options"])):
            args = [a[1:-1] for a in re.findall(_LITERAL, m["args"])]
            gems["gem " + ", ".join(f"'{a}'" for a in args)] = None
        elif _CODE_RE.search(line) or (
                line.startswith("source") and line[6:7] in " ("):
            skipped.append(line[:80])
    if not sources:
        sources = ["https://rubygems.org"]
    return "\n".join([*(f"source '{url}'" for url in sources), *gems, ""]), tuple(skipped)


class BundlerResolver:
    """``bundle lock`` (in a temp copy) wrapper."""

    ecosystem = "RubyGems"
    CACHE_ENV_KEYS = _BUNDLER_ENV_KEYS
    CACHE_TOOLS = ("bundle",)
    MANIFEST_FILES = ("Gemfile", "Gemfile.lock")

    @property
    def proxy_hosts(self) -> list:
        """Egress-proxy hostname allowlist for the bundler subprocess.
        Override (`~/.config/raptor/sca-proxy-hosts.json` `"bundler"`
        key) → calibrate (`bundle --version`, cache-keyed on
        `BUNDLE_MIRROR_OF`/`BUNDLE_GEMFILE`) → static default
        (`rubygems.org` + `index.rubygems.org`)."""
        from ._proxy_hosts import proxy_hosts_for_bundler
        return proxy_hosts_for_bundler()

    def is_available(self) -> bool:
        return _check_tool(["bundle", "--version"])

    def matches(self, project_dir: Path) -> bool:
        return (project_dir / "Gemfile").exists()

    def dry_run(
        self, project_dir: Path, *, timeout: int = 120,
    ) -> ResolverResult:
        if not self.is_available():
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=False, available=False,
                error="bundle not found in PATH",
            )
        if not (project_dir / "Gemfile").exists():
            return ResolverResult(
                ecosystem=self.ecosystem,
                success=False, available=True,
                error="no Gemfile in project",
            )

        with scratch_dir("raptor-sca-bundler-") as tmp:
            tmp_path = Path(tmp)
            # lstat-gated, size-bounded reads — these paths live in
            # the SCANNED (hostile) directory; a plain read follows
            # symlinks (``Gemfile.lock -> ~/.aws/credentials``
            # exfiltrates operator files into the resolve, and into
            # cached / reported tool output) and opens special files.
            gemfile, skipped = literal_gemfile(
                read_regular_text(project_dir / "Gemfile") or "")
            (tmp_path / "Gemfile").write_text(gemfile, encoding="utf-8")
            lock = tmp_path / "Gemfile.lock"
            if copy_regular_file(project_dir / "Gemfile.lock", lock):
                lock.write_bytes(re.sub(
                    rb"(?m)^BUNDLED WITH\r?\n.*\n?", b"", lock.read_bytes()))

            try:
                proc = _run(
                    ["bundle", "lock"],
                    cwd=tmp_path, output=tmp_path,
                    timeout=timeout,
                    proxy_hosts=self.proxy_hosts,
                )
            except subprocess.TimeoutExpired:
                return ResolverResult(
                    ecosystem=self.ecosystem,
                    success=False, available=True,
                    error=f"bundle lock timed out after {timeout}s",
                )

            raw = (proc.stdout + "\n" + proc.stderr).strip()
            if proc.returncode != 0:
                return ResolverResult(
                    ecosystem=self.ecosystem,
                    success=False, available=True,
                    error=(proc.stderr.strip()
                           or "bundle lock exited non-zero"),
                    raw_output=raw,
                )
            lockfile = _read_if_exists(tmp_path / "Gemfile.lock")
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


__all__ = ["BundlerResolver"]
