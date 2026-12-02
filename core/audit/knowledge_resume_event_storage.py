"""UNAPPLIED specialized storage proposal, not an original event issuer.

Existing run-MAC APIs authenticate bytes. Only reviewed original-runtime hooks
may supply consumption events; this storage seam grants no owner, proof, retry
or budget credit. Replay/controller/partition integration is not implemented.
"""
from __future__ import annotations

from dataclasses import dataclass
from contextlib import contextmanager
import hashlib
import json
import math
import os
from pathlib import Path
import re
import time

MAX_EVENT_BYTES = 512 * 1024
_KINDS = frozenset({"segment_started", "intent_registered", "intent_answered", "intent_unavailable",
    "intent_delivered", "intent_dispatch_intent", "consumption_reserved", "binary_round_reserved"})
_NAME = re.compile(r"\.knowledge-resume-([0-9a-f]{32})\.delta\.[0-9]{6}\.jsonl")


class ResumeStorageUncertain(RuntimeError):
    """No automatic append retry or resumability assertion after uncertain I/O."""


@dataclass(frozen=True)
class Cursor:
    sequence: int
    digest: str | None
    file_version: tuple[int, ...] | None


def _version(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _deadline(deadline):
    if type(deadline) not in (int, float) or not math.isfinite(deadline) or time.monotonic() >= deadline:
        raise ResumeStorageUncertain("resume_event_deadline")


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("resume_duplicate_json_key")
        result[key] = value
    return result


def _bounded_tree(value):
    pending = [(value, 0)]
    nodes, text = 0, 0
    while pending:
        current, depth = pending.pop()
        nodes += 1
        if nodes > 16384 or depth > 20:
            raise ValueError("resume_event_node_or_depth_budget")
        if type(current) is str:
            text += len(current)
            if text > MAX_EVENT_BYTES:
                raise ValueError("resume_event_text_budget")
        elif type(current) is dict:
            if len(current) > 1024 or any(type(key) is not str for key in current):
                raise ValueError("resume_event_mapping_budget")
            pending.extend((item, depth + 1) for pair in current.items() for item in pair)
        elif type(current) in (tuple, list):
            if len(current) > 1024:
                raise ValueError("resume_event_sequence_budget")
            pending.extend((item, depth + 1) for item in current)
        elif type(current) is int and current.bit_length() > 64:
            raise ValueError("resume_event_integer_budget")
        elif current is not None and type(current) not in (int, bool):
            raise ValueError("resume_event_nonfinite_or_unsupported_value")


def _failure_priority(primary, cleanup):
    if primary is None or isinstance(primary, Exception) and not isinstance(cleanup, Exception):
        selected, secondary = cleanup, primary
    else:
        selected, secondary = primary, cleanup
    if secondary is not None:
        try:
            BaseException.add_note(selected, "Additional resume I/O failure: " + type(secondary).__name__)
        except BaseException as diagnostic:
            if isinstance(selected, Exception) and not isinstance(diagnostic, Exception):
                selected = diagnostic
    return selected


@contextmanager
def _owned_close(value, closer):
    primary = None
    try:
        yield value
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            closer(value)
        except BaseException as cleanup:
            selected = _failure_priority(primary, cleanup)
            if selected is not primary:
                raise selected from primary


def append_authenticated_data_event(out_dir: Path, filename: str, *, cursor: Cursor,
                                    identity: dict, namespace: str, kind: str, body: dict,
                                    deadline_monotonic: float) -> Cursor:
    """One original-controller-serialized append, fsync and exact O(record) readback.

    Cursor must come from strict startup replay or this function's prior return,
    never a saved advisory flag. Caller must hold the genuine original run lock
    and its exclusive per-run event-writer lock, and bind writer PID across fork.
    The later original-runtime issuer must also enforce each kind's closed schema.
    """
    from core.atomic_fs import open_hardened_append
    from core.source import open_regular_beneath
    from core.audit import record
    from core.coverage import journal_mac
    from core.json import loads
    from core.run.report_identity import valid_identity
    from core.audit.run_lock import _held_by_this_process, run_lock_path

    out_dir = Path(out_dir).resolve()
    if not _held_by_this_process(run_lock_path(out_dir)):
        raise ResumeStorageUncertain("resume_original_run_lock_unavailable")
    if (type(filename) is not str or (filename_match := _NAME.fullmatch(filename)) is None
            or type(cursor) is not Cursor or type(cursor.sequence) is not int or cursor.sequence < 0
            or cursor.digest is not None and (type(cursor.digest) is not str
                or re.fullmatch(r"[0-9a-f]{64}", cursor.digest) is None)
            or (cursor.sequence == 0) != (cursor.digest is None)
            or not valid_identity(identity) or filename_match[1] != identity["attempt_id"]
            or type(namespace) is not str
            or re.fullmatch(r"[0-9a-f]{32}", namespace) is None or type(kind) is not str or kind not in _KINDS
            or type(body) is not dict):
        raise ValueError("resume_event_identity_or_shape")
    _bounded_tree(body)
    _deadline(deadline_monotonic)
    row = {"action": "knowledge_resume_event", "schema_version": 1,
        "identity": {key: identity[key] for key in ("run_id", "pass_id", "attempt_id")},
        "segment": identity["segment"], "namespace": namespace,
        "run_binding": journal_mac.audit_log_run_binding(out_dir),
        "sequence": cursor.sequence + 1, "parent_digest": cursor.digest,
        "kind": kind, "body": body, "execution_authority": False, "source_verified": False}
    stamped = record.stamp_audit_log_row(row, out_dir)
    if not journal_mac.verify_audit_log_row(stamped, stamped.get(journal_mac.TOKEN_KEY), row["run_binding"]):
        raise ResumeStorageUncertain("resume_existing_mac_unavailable")
    raw = json.dumps(stamped, ensure_ascii=True, sort_keys=True,
                     separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"
    if len(raw) > MAX_EVENT_BYTES:
        raise ValueError("resume_event_canonical_byte_budget")
    fd = open_hardened_append(out_dir / filename, mode=0o600)
    with _owned_close(fd, os.close):
        before = os.fstat(fd)
        if (cursor.file_version is None and before.st_size != 0
                or cursor.file_version is not None and _version(before) != cursor.file_version):
            raise ResumeStorageUncertain("resume_event_file_changed_since_replay")
        _deadline(deadline_monotonic)
        written = os.write(fd, raw)  # Single O_APPEND write, never a retry loop.
        if written != len(raw):
            raise ResumeStorageUncertain("resume_event_short_write")
        # This writer owns its descriptor; other descriptors' appends do not
        # update its current offset. Read exactly our own appended record.
        end = os.lseek(fd, 0, os.SEEK_CUR)
        os.fsync(fd)
        # A newly created/rolled shard name must survive a crash before the
        # original counter consumer can permit a native/provider continuation.
        directory_fd = os.open(out_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        with _owned_close(directory_fd, os.close):
            os.fsync(directory_fd)
        after = os.fstat(fd)
        if end != before.st_size + len(raw) or after.st_size != end:
            raise ResumeStorageUncertain("resume_event_concurrent_writer")
        stream = open_regular_beneath(out_dir, filename, "rb")
        if stream is None:
            raise ResumeStorageUncertain("resume_event_readback_unavailable")
        with _owned_close(stream, lambda value: value.close()):
            read_info = os.fstat(stream.fileno())
            if (read_info.st_dev, read_info.st_ino) != (after.st_dev, after.st_ino):
                raise ResumeStorageUncertain("resume_event_inode_changed")
            observed = os.pread(stream.fileno(), len(raw), end - len(raw))
            if observed != raw:
                raise ResumeStorageUncertain("resume_event_bytes_changed")
            decoded = loads(observed, max_bytes=MAX_EVENT_BYTES, object_pairs_hook=_unique)
            if not journal_mac.verify_audit_log_row(decoded, decoded.get(journal_mac.TOKEN_KEY), row["run_binding"]):
                raise ResumeStorageUncertain("resume_event_readback_mac_unavailable")
        if _version(os.fstat(fd)) != _version(after):
            raise ResumeStorageUncertain("resume_event_changed_during_readback")
        # Both old descriptors may remain valid after an attacker replaces the
        # named shard. Reopen the confined CURRENT name after readback.
        named = open_regular_beneath(out_dir, filename, "rb")
        if named is None:
            raise ResumeStorageUncertain("resume_event_named_shard_unavailable")
        with _owned_close(named, lambda value: value.close()):
            if _version(os.fstat(named.fileno())) != _version(after):
                raise ResumeStorageUncertain("resume_event_named_shard_replaced")
        _deadline(deadline_monotonic)
        return Cursor(row["sequence"], hashlib.sha256(raw).hexdigest(), _version(after))
