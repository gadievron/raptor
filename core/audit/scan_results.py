"""Which source the scan results of an audit were made from.

An audit keeps the results of its CodeQL and Semgrep passes in ``scan/`` and
reads them again when it is resumed. The source may have changed in between.
Each pass therefore saves the content digest of the files it reports on, as
they were scanned, beside its results. A result counts later only while its
file still has that content.
"""

from __future__ import annotations

import hashlib
import logging
import re
import zipfile
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from core.hash import sha256_file
from core.json import load_json, save_json

if TYPE_CHECKING:
    from .sweep import SarifCache

logger = logging.getLogger(__name__)

STATE_FILE = "source-state.json"
_CODEQL_RESULTS = re.compile(r"codeql_([a-z]+)\.sarif")
#: Limits for reading the source copy inside a database.
_MAX_FILE_BYTES = 64 * 1024 * 1024
_MAX_TOTAL_BYTES = 2 * 1024 ** 3


def _reported_files(sarif_path: Path, target_path: Path) -> set[str]:
    from core.sarif.parser import load_sarif

    from .sweep import _normalize_sarif_path
    data = load_sarif(sarif_path)
    places: list[Any] = []
    for run in data.get("runs") or [] if isinstance(data, dict) else []:
        places.extend(run.get("artifacts") or [])
        for result in run.get("results") or []:
            places.extend((place.get("physicalLocation") or {}) for place in result.get("locations") or [])
    found = set()
    for place in places:
        location = place.get("location") or place.get("artifactLocation") or {}
        if name := _normalize_sarif_path(str(location.get("uri") or ""), target_path):
            found.add(name)
    return found


def database_identity(database: Path) -> str | None:
    """Tells two databases apart, also two made one after the other in one folder."""
    try:
        return sha256_file(Path(database) / "codeql-database.yml")
    except OSError:
        return None


def _digests_in_database(database: Path, target_path: Path, names: Iterable[str]) -> dict[str, str]:
    """Digests from the copy of the source inside the database: what was scanned."""
    from .codeql_dbs import _src_zip_index
    if _src_zip_index(Path(database) / "src.zip") is None:
        return {}
    root = str(Path(target_path).resolve()).strip("/")
    found: dict[str, str] = {}
    total = 0
    with zipfile.ZipFile(Path(database) / "src.zip") as archive:
        for name in sorted(names):
            try:
                info = archive.getinfo(f"{root}/{name}")
            except KeyError:
                continue
            total += info.file_size
            if info.file_size > _MAX_FILE_BYTES or total > _MAX_TOTAL_BYTES:
                continue
            with archive.open(info) as content:  # raw-open: archive member, its size is checked above
                found[name] = hashlib.file_digest(content, "sha256").hexdigest()  # type: ignore[arg-type]
    return found


def _digests_on_disk(target_path: Path, names: Iterable[str], not_after_ns: int) -> dict[str, str]:
    """Digests of the files that nobody changed since *not_after_ns*."""
    root = Path(target_path).resolve()
    found: dict[str, str] = {}
    for name in names:
        try:
            path = (root / name).resolve()
            if (path.is_relative_to(root) and path.is_file()
                    and path.stat().st_ctime_ns < not_after_ns):
                digest = sha256_file(path)
                if path.stat().st_ctime_ns < not_after_ns:
                    found[name] = digest
        except (OSError, ValueError):
            continue
    return found


def save_source_state(sarif_path: Path, target_path: Path, *, database: Path | None = None,
                      started_ns: int = 0) -> None:
    """Save what *sarif_path* was made from. Without it, a resume scans again."""
    sarif_path = Path(sarif_path)
    try:
        names = _reported_files(sarif_path, target_path)
        files = (_digests_in_database(database, target_path, names) if database is not None
                 else _digests_on_disk(target_path, names, started_ns))
        state = _load(sarif_path.parent)
        state[sarif_path.name] = {
            "results": sha256_file(sarif_path),
            "database": database_identity(database) if database is not None else None,
            "files": files,
        }
        save_json(sarif_path.parent / STATE_FILE, state)
    except Exception:  # noqa: BLE001 — a resume then scans again
        logger.debug("source state of %s not saved", sarif_path.name, exc_info=True)


def _load(scan_dir: Path) -> dict[str, Any]:
    state = load_json(Path(scan_dir) / STATE_FILE, max_bytes=100 * 1024 * 1024)
    return state if isinstance(state, dict) else {}


def saved_source_state(sarif_path: Path) -> dict[str, Any] | None:
    """The saved state of exactly these results, or ``None``."""
    sarif_path = Path(sarif_path)
    entry = _load(sarif_path.parent).get(sarif_path.name)
    if not isinstance(entry, dict) or not isinstance(entry.get("files"), dict):
        return None
    try:
        if entry.get("results") != sha256_file(sarif_path):
            return None
    except OSError:
        return None
    return entry


def made_from(sarif_path: Path, database: Path) -> bool:
    """Whether these results come from exactly this database."""
    entry = saved_source_state(sarif_path)
    identity = database_identity(database)
    return entry is not None and identity is not None and entry.get("database") == identity


@dataclass
class EarlierResults:
    """What of the results in ``scan/`` still counts for the source as it is now."""

    out_dir: Path
    target_path: Path
    resumed: bool
    #: Files that changed since they were scanned.
    changed: set[str] = field(default_factory=set)
    #: Result files that do not say what they were made from.
    unknown: set[str] = field(default_factory=set)
    #: Languages that CodeQL scans again.
    repeated: set[str] = field(default_factory=set)
    #: The Semgrep baseline scan was made again for the same reason.
    baseline_repeated: bool = False

    def _files(self) -> list[Path]:
        return sorted((self.out_dir / "scan").glob("*.sarif"))

    def codeql_files(self) -> dict[str, Path]:
        return {found[1]: path for path in self._files()
                if (found := _CODEQL_RESULTS.fullmatch(path.name))}

    def read_other(self, cache: SarifCache) -> None:
        """Read everything but the results of the CodeQL pass."""
        codeql = set(self.codeql_files().values())
        for path in self._files():
            if path not in codeql:
                self._read(cache, path)

    def baseline_needed(self, cache: SarifCache) -> bool:
        """Whether there is nothing to compare with, or an earlier scan is out of date."""
        return bool(self.changed or self.unknown or not (cache or self.codeql_files()))

    def read_codeql(self, cache: SarifCache, databases: Iterable[str]) -> list[str]:
        """Read the results of the CodeQL pass; return the databases to scan now.

        Those are the databases that replaced the one an earlier result was
        made from, or all without current results if CodeQL gave no results yet.
        """
        from .codeql_dbs import database_language
        databases = list(databases)
        by_language = {database_language(Path(path)): path for path in databases}
        current: set[str] = set()
        for language, path in self.codeql_files().items():
            database = by_language.get(language)
            if database is not None and made_from(path, Path(database)):
                current.add(database)
            elif database is not None and self.resumed:
                self.repeated.add(language)
                continue
            self._read(cache, path)
        again = {by_language[language] for language in self.repeated}
        return [path for path in databases
                if path in again or (not cache.has_codeql and path not in current)]

    def _read(self, cache: SarifCache, path: Path) -> None:
        try:
            self._read_file(cache, path)
        except OSError:
            self.unknown.add(path.name)

    def _read_file(self, cache: SarifCache, path: Path) -> None:
        from .sweep import _ingest_sarif_file, _sibling_freshness_gate
        entry = saved_source_state(path)
        if entry is None and self.resumed:
            self.unknown.add(path.name)
            return
        if entry is None:
            # Made by the command that started this audit.
            save_source_state(path, self.target_path, started_ns=path.stat().st_mtime_ns)
            _ingest_sarif_file(cache, path, target_path=self.target_path)
            return
        same = _sibling_freshness_gate(self.target_path, entry["files"], 0.0, {}, require_hash=True)

        def unchanged(name: str) -> bool:
            if same(name):
                return True
            self.changed.add(name)
            return False

        _ingest_sarif_file(cache, path, freshness=unchanged, target_path=self.target_path)

    def message(self) -> str:
        """One line for the user, empty if every earlier result still counts."""
        parts = []
        if self.repeated:
            parts.append(f"CodeQL scans again ({', '.join(sorted(self.repeated))}), because its "
                         "earlier results come from another database")
        if self.baseline_repeated:
            parts.append("the baseline scan was made again, because the source changed")
        if self.changed:
            parts.append(f"the earlier results of {len(self.changed)} changed file(s) are not used")
        if self.unknown:
            parts.append("earlier results that cannot be compared with the source are not used")
        text = "; ".join(parts)
        return text[:1].upper() + text[1:]
