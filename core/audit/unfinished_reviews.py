"""Continue an audit that stopped while it was recording a review.

A review is recorded in two steps: its signed journal row, then a commit file
that confirms the row. The writer checks the review once more between the two.
A stop there leaves a row without its file. The row does not tell whether that
check had passed, so the file is never made up afterwards: the row is set
aside and its function is reviewed again. Every other state stays refused.
"""
from __future__ import annotations

import logging
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from core.atomic_fs.fs_lock import acquire_flock_bounded, artifact_lock
from core.coverage import journal as journal_store
from core.coverage import journal_compact as compact
from core.coverage import journal_mac, ordinary_commit
from core.source import open_regular

logger = logging.getLogger(__name__)

PENDING = "ordinary_commit_pending"
ARCHIVE_SUFFIX = ".pre-resume"
#: Cost sums are compared as floats that were added in a different order.
_COST_TOLERANCE_USD = 1e-9


class UnfinishedReviewRefused(RuntimeError):
    """The unconfirmed rows are not what an interruption leaves; nothing was changed."""


class UnfinishedReviewOutOfPlace(UnfinishedReviewRefused):
    """Only number or position are wrong: the explicit command accepts this state."""


@dataclass(frozen=True)
class SetAside:
    """The reviews that will be repeated, and the unchanged copies of the journal."""

    reviews: tuple[str, ...] = ()
    archives: tuple[str, ...] = ()


@dataclass(frozen=True)
class _Row:
    shard: int
    line: int
    entry: Any


def _open_journal(path: Path) -> BinaryIO:
    """The journal file itself: never a link, a pipe or a device."""
    stream = open_regular(path, "rb")
    if stream is None:
        raise UnfinishedReviewRefused(f"the review journal file {path.name} cannot be read as a regular file")
    return stream


def _read(shards: list[Path]) -> tuple[list[_Row], list[tuple[int, ...]]]:
    """Every review row that needs a commit file, in the order of writing."""
    rows, versions = [], []
    for number, path in enumerate(shards):
        with _open_journal(path) as stream:
            versions.append(compact._shard_version(os.fstat(stream.fileno())))
            for line, raw in enumerate(stream):
                entry, _ = compact._classify(raw.strip())
                if entry is not None and ordinary_commit.has_descriptor(entry):
                    rows.append(_Row(number, line, entry))
    return rows, versions


def _commit_file_is_missing(root: Path, commit_id: str) -> bool:
    """True only for "not found"; any other answer is not an interruption."""
    folder = root / "ordinary-commits"
    try:
        if not stat.S_ISDIR(folder.lstat().st_mode):
            return False
        (folder / f"{commit_id}.json").lstat()
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return False


def _finish_commit_file(root: Path, entry: Any) -> bool:
    """Remove the second name of a complete commit file; True if one was left.

    The file gets its final name first and loses its temporary name after
    that. A stop between the two leaves both, and a file with two names is
    not accepted. The signature in the file is checked again afterwards.
    """
    value = ordinary_commit.descriptor(entry)
    if value is None:
        return False
    folder, name = root / "ordinary-commits", f"{value['commit_id']}.json"
    try:
        if not stat.S_ISDIR(folder.lstat().st_mode):
            return False
        final = (folder / name).lstat()
        if not stat.S_ISREG(final.st_mode) or final.st_uid != os.geteuid() or final.st_nlink != 2:
            return False
        for other in os.listdir(folder):
            if other.startswith(f".atomic-{name}.") and os.path.samestat((folder / other).lstat(), final):
                (folder / other).unlink()
                ordinary_commit._strict_sync_directory(folder)
                return True
    except OSError:  # The review stays unconfirmed, with its reason.
        return False
    return False


def _unconfirmed(root: Path, rows: list[_Row]) -> list[_Row]:
    return [row for row in rows if not ordinary_commit.row_admitted(row.entry, out_dir=root)]


def _require_own_unconfirmed(root: Path, entry: Any) -> float:
    """Return the cost of a genuine row of this run that lacks only its file."""
    raw = ordinary_commit._raw_snapshot(entry)
    value = ordinary_commit.descriptor(raw)
    if value is None or not journal_mac.verify_row(raw, raw.get("integrity")):
        raise UnfinishedReviewRefused("a review row has no valid signature")
    run_path = raw.get("run_path")
    if (type(run_path) is not str or not Path(run_path).is_absolute() or Path(run_path).resolve() != root
            or value["run_binding"] != journal_mac.audit_log_run_binding(root)):
        raise UnfinishedReviewRefused("a review row belongs to another run")
    if not _commit_file_is_missing(root, value["commit_id"]):
        raise UnfinishedReviewRefused("a commit file is present but does not confirm its review, or cannot be read")
    if not ordinary_commit.predecessor_admitted(value["predecessor_commit"], root):
        raise UnfinishedReviewRefused("an earlier review that an unconfirmed one builds on is not confirmed")
    return float(value["new_spend_usd"])


def _require_cost_recorded(root: Path, pending_cost: float) -> None:
    """The signed records of the model calls must hold the cost of every review."""
    from core.audit.attempt_reservations import AttemptReservations
    from core.audit.resume import spend_value
    total = pending_cost
    for entry in journal_store.load_entries_checked(root, fresh=True).entries:
        if ordinary_commit.has_descriptor(entry):
            total += float(ordinary_commit.descriptor(entry)["new_spend_usd"])
        else:
            total += spend_value(entry.cost_usd) or 0.0
    store = AttemptReservations(root, resume=True)
    if store.gap is not None or store.known_spend_usd + _COST_TOLERANCE_USD < total:
        raise UnfinishedReviewRefused("the signed records of the model calls do not cover the cost of the reviews")


def _require_order_of_an_interruption(rows: list[_Row], pending: list[_Row], workers: int) -> None:
    """Each worker records one review at a time, so a stop leaves few rows, all at the end."""
    if len(pending) > workers:
        raise UnfinishedReviewOutOfPlace(
            f"{len(pending)} reviews are not confirmed, but only {workers} could be in progress at once")
    later = len(rows) - 1 - rows.index(pending[0])
    if later > workers - 1:
        raise UnfinishedReviewOutOfPlace(
            "an unconfirmed review is followed by later reviews, so it was not in progress when the audit stopped")


def _rewrite(root: Path, path: Path, version: tuple[int, ...], dropped: set[int]) -> str:
    """Drop the lines from one journal file; the unchanged file stays as an archive."""
    from core.atomic_fs import write_bytes_atomically
    with _open_journal(path) as stream:
        if not acquire_flock_bounded(stream.fileno(), path, subject="journal shard"):
            raise UnfinishedReviewRefused("the review journal is in use")
        compact._ensure_current_shard(stream, path, version)
        kept = b"".join(raw for line, raw in enumerate(stream) if line not in dropped)
        archive = compact._backup_path(path, ARCHIVE_SUFFIX)
        os.link(path, archive)
        compact._ensure_current_shard(stream, path, version, linked=True)
        write_bytes_atomically(path, kept, root=root, mode=stat.S_IMODE(version[2]))
        journal_store.invalidate_load_cache(root)
        ordinary_commit._strict_sync_directory(root)
    return archive.name


def set_aside_unfinished_reviews(out_dir: Path, *, workers: int | None) -> SetAside:
    """Set aside the reviews whose recording was interrupted; review them again.

    *workers* is how many reviews the audit ran at once. None is for the
    operator's explicit command: then neither number nor position is limited,
    all other conditions stay. Raises without a change in every other state.
    """
    root = Path(out_dir).resolve()
    loaded = journal_store.load_entries_checked(root, fresh=True)
    if loaded.complete or loaded.reason != PENDING:
        return SetAside()
    compact.refuse_live_run(root)
    with artifact_lock(root / ".journal-compact", create_parent=False, required=True,
                       subject="unfinished reviews"):
        shards = journal_store.journal_shard_paths(root)
        rows, versions = _read(shards)
        pending = _unconfirmed(root, rows)
        if [row for row in pending if _finish_commit_file(root, row.entry)]:
            pending = _unconfirmed(root, rows)
            journal_store.invalidate_load_cache(root)
        if not pending:
            return SetAside()
        cost = sum(_require_own_unconfirmed(root, row.entry) for row in pending)
        _require_cost_recorded(root, cost)
        if workers is not None:  # Last: this refusal names the command that helps.
            _require_order_of_an_interruption(rows, pending, workers)
        archives = [
            _rewrite(root, path, versions[number], lines)
            for number, path in enumerate(shards)
            if (lines := {row.line for row in pending if row.shard == number})]
    reviews = tuple(dict.fromkeys(f"{row.entry.file}:{row.entry.function}" for row in pending))
    from core.audit.record import append_audit_log
    try:
        append_audit_log(root, {"action": "unfinished_review_set_aside", "reviews": list(reviews),
                                "archives": archives})
    except (OSError, ValueError) as error:
        logger.warning("the audit history does not name the unfinished review: %s", error)
    return SetAside(reviews, tuple(archives))
