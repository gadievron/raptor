"""Is the source of a function still the source that the function list describes?

The list (``checklist.json``) names each function by file, name and lines. When
a file is edited afterwards, those lines can hold other code. A review of them
would record a verdict for a function that the model never saw.
"""
from __future__ import annotations

import logging
import os
from pathlib import Path
import re
from typing import Any

from core.inventory.binary_builder import BINARY_PATH_PREFIX
from core.json import load_json, save_json
from core.security.log_sanitisation import sanitise_for_terminal
from core.staleness import hash_spans_text

from .context import _read_source, fallback_span_end
from .refutation_source import capture_source_identity
from .source_anchor import hash_source_spans

logger = logging.getLogger(__name__)
SOURCE_CHANGED = "source_changed_since_listing"
#: The file was written during the review; it can hold the same text again.
SOURCE_WRITTEN = "source_written_during_review"
#: The lines of a function cannot be read for the hash that its review is recorded with.
SOURCE_UNREADABLE = "source_lines_unreadable"
#: ``terminated_by`` when source was edited after its review, while the audit ran.
CHANGED_DURING_AUDIT = "source_changed"
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_NUMBERED = re.compile(r"^ *[0-9]+  ")
#: In the run folder: files that left the list because they could not be read.
UNLISTED = "files-missing-from-list.json"
_MAX_UNLISTED_BYTES = 64 * 1024 * 1024
#: Run folder -> listed files with their hash and items.
_LISTINGS: dict[str, dict[str, tuple[str | None, list[dict[str, Any]]]]] = {}


def _digest(value: Any) -> str | None:
    return value if isinstance(value, str) and _DIGEST.match(value) else None


def _is_program(record: dict[str, Any]) -> bool:
    """A compiled program. A folder of the target can have the same prefix as its path."""
    return record.get("language") == "binary" and str(record.get("path")).startswith(BINARY_PATH_PREFIX)


def _hash_shown(shown: str) -> str:
    """The span hash of numbered lines as they stand in a review request."""
    lines = [_NUMBERED.sub("", line, count=1)
             for line in shown.split("\n")]  # line-model: hashed as shown, so a \r stays
    return hash_spans_text("\n".join(lines) + "\n", [(1, len(lines))])[0]


def listed_source_current(checklist: Any, target_path: Path, gap: dict[str, Any],
                          shown: str | None = None) -> bool:
    """Whether the lines of *gap* still hold the function it is named after.

    *shown* is the numbered source that goes into the request; then these very
    lines are compared. True for an unchanged file, and in a changed file for a
    function whose lines have the listed hash. A file that the list does not
    describe by hash cannot be checked and passes. Functions of a compiled
    program have their own check (:mod:`core.audit.review_availability`).
    """
    files = checklist.get("files") if isinstance(checklist, dict) else None
    record = next((row for row in files or () if isinstance(row, dict)
                   and row.get("path") == gap.get("file")), None)
    listed = _digest(record.get("sha256")) if record is not None else None
    if record is None or listed is None or _is_program(record):
        return True
    start = gap.get("line_start")
    if type(start) is not int or start < 1:
        start = 1
    spans = {item.get("span_hash") for item in record.get("items") or () if isinstance(item, dict)
             and item.get("name") == gap.get("name") and item.get("line_start") == start
             and item.get("line_end") == gap.get("line_end")} - {None, ""}
    if shown is not None and _hash_shown(shown) in spans:
        return True
    hashes, digest = hash_source_spans(
        target_path, gap["file"], [(start, fallback_span_end(start, gap.get("line_end")))])
    if not hashes[0]:
        return False
    if shown is None:
        return digest == listed or hashes[0] in spans
    # No listed hash for these lines, or a file with an unusual encoding: the
    # whole file must be the listed one, and hold what is shown.
    return digest == listed and shown == _read_source(
        target_path, gap["file"], gap.get("line_start", 0), gap.get("line_end"))


def remember_listing(out_dir: Any, checklist: Any) -> None:
    """Keep the list that this audit works with, for :func:`verdict_is_for_listed_source`."""
    if out_dir is not None:
        _LISTINGS[str(out_dir)] = {
            row["path"]: (None if _is_program(row) else _digest(row.get("sha256")), [
                item for item in row.get("items") or () if isinstance(item, dict)])
            for row in (checklist.get("files") if isinstance(checklist, dict) else None) or ()
            if isinstance(row, dict) and isinstance(row.get("path"), str)}


def forget_listing(out_dir: Any) -> None:
    _LISTINGS.pop(str(out_dir), None)


def verdict_is_for_listed_source(
        out_dir: Any, target_path: Path, gap: dict[str, Any], recorded: str) -> bool:
    """The last check before a verdict is recorded with the hash *recorded*.

    That hash was made from the present file. It has to be the listed one, or a
    resume would take a verdict about older lines for one about the present ones.
    """
    digest, items = _LISTINGS.get(str(out_dir), {}).get(str(gap.get("file")), (None, []))
    start = gap.get("line_start")
    if digest is None:
        return True
    if not recorded:  # A later edit could not be noticed.
        return False
    if not start:
        return True
    listed = [item for item in items
              if item.get("name") == gap.get("name") and item.get("line_start") == start]
    if not listed or recorded in {item.get("span_hash") for item in listed}:
        return True
    ends = [fallback_span_end(start, item.get("line_end")) for item in listed]
    hashes, now = hash_source_spans(target_path, gap["file"], [(start, end) for end in ends])
    return now == digest or any(
        found and found == item.get("span_hash") for found, item in zip(hashes, listed))


def name_changed_source(result: Any, checklist: Any, target_path: Path) -> None:
    """Give the failed reviews of functions whose source changed this reason.

    An edit during a review makes it fail in different places, each with its own
    technical reason.
    """
    with result._lock:
        failed = set(result.failed_reviews) | {
            (item.file, item.function, item.line or 0) for item in result.outcomes
            if item.status in ("error", "deferred") or item.source_changed}
    files = checklist.get("files") if isinstance(checklist, dict) else None
    for row in files or ():
        for item in row.get("items") or ():
            key = (row.get("path"), item.get("name"), item.get("line_start") or 0)
            if key not in failed:
                continue
            reason = None
            if not listed_source_current(checklist, target_path, {**item, "file": key[0]}):
                reason = _why_refused(row, target_path)
            elif result.files_before.get(key) not in (None, capture_source_identity(target_path, key[0])):
                reason = SOURCE_WRITTEN
            if reason is not None:
                with result._lock:
                    result.failed_reviews[key] = reason


def _why_refused(record: dict[str, Any], target_path: Path) -> str:
    identity = capture_source_identity(target_path, record["path"])
    unchanged = identity is not None and identity.sha256 == record.get("sha256")
    return SOURCE_UNREADABLE if unchanged else SOURCE_CHANGED


def note_reviewed_file(result: Any, target_path: Path, file: str) -> None:
    """Remember the content of *file* that a finished review relies on."""
    identity = capture_source_identity(target_path, file)
    if identity is not None:
        with result._lock:
            result.reviewed_files.setdefault(file, set()).add(identity)


def require_unwritten(target_path: Path, file: str, before: Any) -> None:
    """Refuse a verdict if *file* was written after its state *before* was taken.

    The text that the model was given may have differed for a moment, and the
    records of a review are bound to one state of the file.
    """
    if capture_source_identity(target_path, file) != before:
        from .knowledge_calls import KnowledgeCallRefused
        raise KnowledgeCallRefused(SOURCE_WRITTEN)


def files_changed_since_review(result: Any, target_path: Path) -> list[str]:
    """Files with finished reviews in this run that were written again since then.

    Also with the same content: the later passes take up the reviews of this run
    only for the very state of the file that they were made with. A resume starts
    from the content.
    """
    with result._lock:
        reviewed = {file: set(contents) for file, contents in result.reviewed_files.items()}
    changed = []
    for file, contents in sorted(reviewed.items()):
        identity = capture_source_identity(target_path, file)
        if identity is None or contents != {identity}:
            changed.append(file)
    return changed


def _files_by_hash(checklist: Any) -> dict[str, str]:
    """The listed files that can be compared with the target, and their hashes."""
    return {row["path"]: row["sha256"]
            for row in (checklist.get("files") if isinstance(checklist, dict) else None) or ()
            if isinstance(row, dict) and isinstance(row.get("path"), str) and not _is_program(row)
            and _digest(row.get("sha256"))}


def edited_files(checklist: Any, target_path: Path) -> dict[str, str | None]:
    """Listed files with other content now: the new SHA-256, None if unreadable or gone."""
    edited = {}
    for path, digest in _files_by_hash(checklist).items():
        identity = capture_source_identity(target_path, path)
        if identity is None or identity.sha256 != digest:
            edited[path] = identity.sha256 if identity is not None else None
    return edited


def missing_files(checklist: Any, edited: dict[str, str | None]) -> tuple[list[str], bool]:
    """Names of *edited* that cannot be read, and whether no listed file can be.

    Generated assembly does not count: it is made again together with the list.
    """
    from core.inventory.perlasm import is_generated

    missing = sorted(file for file, digest in edited.items() if digest is None and not is_generated(file))
    return missing, bool(missing) and len(missing) == sum(
        not is_generated(file) for file in _files_by_hash(checklist))


def returned_files(out_dir: Path, target_path: Path, checklist: Any = None) -> list[str]:
    """Files that were missing when *checklist* was made, and are there now."""
    files = checklist.get("files") if isinstance(checklist, dict) else None
    listed = {row.get("path") for row in files or () if isinstance(row, dict)}
    remembered = load_json(out_dir / UNLISTED, max_bytes=_MAX_UNLISTED_BYTES)
    return sorted(
        file for file in (remembered if isinstance(remembered, list) else [])
        if isinstance(file, str) and file not in listed and "\0" not in file and not Path(file).is_absolute()
        and ".." not in Path(file).parts
        and (target_path / file).is_file() and os.access(target_path / file, os.R_OK)
        and (target_path / file).stat().st_size)  # The list leaves out empty files.


def remember_missing_files(out_dir: Path, missing: list[str]) -> None:
    """Keep the names of files that leave the list because they cannot be read.

    Their folder can be away for a while, for example on another disk. Without
    the names, a later resume could not tell that they are due again.
    """
    remembered = load_json(out_dir / UNLISTED, max_bytes=_MAX_UNLISTED_BYTES)
    known = {file for file in remembered if isinstance(file, str)} if isinstance(remembered, list) else set()
    if not known.issuperset(missing):
        save_json(out_dir / UNLISTED, sorted(known | set(missing)))


def advise_on_refusals(checklist: Any, failures: dict[str, Any]) -> str:
    """What the names of the refused functions do not tell the user."""
    from core.inventory.perlasm import generator_of

    scripts = sorted({script for row in failures["failed"] if row["reason"] == SOURCE_CHANGED
                      and (script := generator_of(str(row["file"])))})
    text = ""
    if scripts:
        text = ("Assembly under .perlasm-generated/ is the output of scripts in the target. These, the "
                f"scripts they call or the stored output changed: {name_files(scripts)} .")
    return " ".join(filter(None, (text, _advise_on_unknown_ends(checklist, failures))))


def name_files(files: list[str], shown: int = 5) -> str:
    rest = len(files) - shown
    named = ", ".join(sanitise_for_terminal(file, max_len=200) for file in files[:shown])
    return named + (f" and {rest} more" if rest > 0 else "")


def _advise_on_unknown_ends(checklist: Any, failures: dict[str, Any]) -> str:
    """What avoids needless refusals of functions whose end is not in the list."""
    from core.inventory.extractors import (
        _TS_PROBE_LANGUAGES, GRAMMARS_INSTALL_COMMAND, _get_ts_languages)

    refused = {(row["file"], row["function"]) for row in failures["failed"] if row["reason"] == SOURCE_CHANGED}
    languages = {
        str(row.get("language")) for row in (checklist.get("files") if isinstance(checklist, dict) else None) or ()
        for item in row.get("items") or ()
        if (row.get("path"), item.get("name")) in refused and not item.get("line_end")}
    missing = sorted(languages & set(_TS_PROBE_LANGUAGES) - set(_get_ts_languages()))
    if not missing:
        return ""
    return (f"Without a language parser RAPTOR does not know where functions end ({', '.join(missing)}), so "
            "any edit of such a file affects all functions in it. Installing the parsers in the RAPTOR "
            f"folder avoids this: {GRAMMARS_INSTALL_COMMAND} .")


def require_listed_source(checklist: Any, target_path: Path, gap: dict[str, Any],
                          shown: str | None = None) -> None:
    """Refuse a review of lines that no longer hold the function in the list."""
    if not listed_source_current(checklist, target_path, gap, shown):
        from .knowledge_calls import KnowledgeCallRefused
        record = next(row for row in checklist["files"] if isinstance(row, dict)
                      and row.get("path") == gap["file"])
        raise KnowledgeCallRefused(SOURCE_CHANGED if shown is not None else _why_refused(record, target_path))


def conclude_after_an_edit(result: Any, config: Any) -> bool:
    """Whether source files changed since their reviews; then name what is missing."""
    from core.inventory import read_checklist

    changed = files_changed_since_review(result, config.target_path)
    if changed:
        name_changed_source(result, read_checklist(config.out_dir) if config.out_dir else None,
                            config.target_path)
        logger.warning("source files changed while the audit ran: %s", ", ".join(changed[:20]))
    return bool(changed)
