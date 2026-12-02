"""Bounded saved knowledge intent, requiring fresh admission before any use.

This is a data checkpoint, not an authenticated execution checkpoint. Digests
check internal consistency only. No reader result restores an owner, proof,
paid allowance or permission to dispatch. A future lifecycle consumer must
verify provenance/counter floors independently and rebind current inputs.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from core.atomic_fs import write_bytes_atomically
from core.json import loads
from core.source import open_regular_beneath

from .knowledge_requests import _identifier_subject, _PRIORITIES, _QUESTION_START

FILENAME = "knowledge-checkpoint.json"
MAX_BYTES = 2 * 1024 * 1024
MAX_REQUESTS = 256
MAX_HISTORY = 64
MAX_COUNTERS = 256
MAX_COUNT = (1 << 31) - 1
REBIND = "FRESH_REBIND_REQUIRED"
_DEPENDENCIES = frozenset({"source", "reference_pack", "resolver", "policy"})
_STATUSES = frozenset({
    "registered", "queued", "dispatch_intent", "inflight", "answer_saved",
    "delivered", "deferred_budget", "deferred_deadline", "cancelled",
    "unavailable_retryable", "unavailable_terminal", "outcome_unknown",
})
_ATTEMPT_STATES = frozenset({"dispatch_intent", "inflight", "completed", "failed", "outcome_unknown"})
_ACCOUNTING = frozenset({"unknown", "externally_settled", "not_dispatched"})
_UNRESOLVED_OUTCOMES = frozenset({"dispatch_intent", "inflight", "outcome_unknown"})
_REQUEST_FIELDS = frozenset({
    "intent_id", "historical_request_id", "historical_pass_id", "file", "function",
    "line_start", "line_end", "kind", "subject", "context", "priority", "resolution",
    "entry_id", "source_line", "dependencies", "status", "reason", "retry_policy",
    "attempt_count", "attempts", "answer", "delivered_answer_digests",
})
_CHECKPOINT_FIELDS = frozenset({
    "schema_version", "role", "authentication", "authority", "source_verified",
    "rebind", "run_id", "target_fingerprint", "generation", "previous_digest",
    "requests", "unit_counters", "accounting_unknown", "processing_limitations",
    "payload_digest",
})


@dataclass(frozen=True)
class CheckpointRead:
    """Immutable validated bytes plus visible loss; always unverified advisory data."""

    encoded: bytes | None
    issues: tuple[str, ...]
    authentication: str = field(default="unverified", init=False)
    authority: bool = field(default=False, init=False)
    source_verified: bool = field(default=False, init=False)
    rebind: str = field(default=REBIND, init=False)

    def advisory_data(self) -> dict[str, Any] | None:
        """Return a new data copy; never a live request/cycle/capability object."""
        if self.encoded is None or type(self.encoded) is not bytes or len(self.encoded) > MAX_BYTES:
            return None
        try:
            data = loads(self.encoded, max_bytes=MAX_BYTES, object_pairs_hook=_unique)
            return data if _payload_issue(data) is None else None
        except (ValueError, TypeError, UnicodeError, RecursionError):
            return None


@dataclass(frozen=True)
class ResumeDisposition:
    intent_id: str
    state: str
    changed_dependencies: tuple[str, ...]
    auto_retry: bool = field(default=False, init=False)
    rebind: str = field(default=REBIND, init=False)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate checkpoint key")
        result[key] = value
    return result


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _hex(value: object) -> bool:
    return (type(value) is str and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))


def _text(value: object, limit: int, *, empty: bool = False) -> bool:
    if type(value) is not str or len(value) > limit or (not value and not empty):
        return False
    try:
        return len(value.encode("utf-8")) <= limit and "\x00" not in value
    except UnicodeEncodeError:
        return False


def _count(value: object) -> bool:
    return type(value) is int and 0 <= value <= MAX_COUNT


def _shape(value: object, keys: frozenset[str]) -> bool:
    return type(value) is dict and value.keys() == keys


def _dependencies(value: Any) -> bool:
    return _shape(value, _DEPENDENCIES) and all(_hex(v) for v in value.values())


def _path(value: Any) -> bool:
    if not _text(value, 1024) or "\\" in value or ":" in value:
        return False
    path = PurePosixPath(value)
    return (not path.is_absolute() and ".." not in path.parts
            and path.as_posix() == value and value != ".")


def request_identity(row: dict[str, Any]) -> str:
    """Content identity, not provenance: call only with a validated intent shape."""
    return _digest(["knowledge-intent-v1", *[row[key] for key in (
        "file", "function", "line_start", "line_end", "kind", "subject", "context",
        "resolution", "entry_id", "source_line", "dependencies")]])


def _answer_identity(answer: dict[str, Any]) -> str:
    return _digest(["knowledge-answer-v1", answer["text"], answer["dependencies"]])


def _request(row: Any) -> bool:
    if not _shape(row, _REQUEST_FIELDS):
        return False
    if (not _path(row["file"]) or not _text(row["function"], 512)
            or not _text(row["historical_request_id"], 128)
            or not _text(row["historical_pass_id"], 128)
            or not _count(row["line_start"]) or not _count(row["line_end"])
            or not 1 <= row["line_start"] <= row["line_end"]
            or not _dependencies(row["dependencies"])):
        return False
    kind, subject, context = row["kind"], row["subject"], row["context"]
    if (type(kind) is not str or kind not in {"target_study", "language_reference"}
            or not _text(subject, 96 if kind == "target_study" else 512)
            or not _text(context, 1000, empty=True)
            or subject != subject.strip() or context != context.strip()
            or type(row["resolution"]) is not str
            or type(row["priority"]) is not str or row["priority"] not in _PRIORITIES):
        return False
    if kind == "target_study":
        if (type(row["resolution"]) is not str or row["resolution"] not in {"identifier", "concept"}
                or row["entry_id"] is not None or row["source_line"] is not None
                or any(c in subject for c in "?\n\r") or _QUESTION_START.match(subject)
                or row["resolution"] == "identifier" and not _identifier_subject(subject)):
            return False
    elif (row["resolution"] != "" or row["entry_id"] is not None
          and (not _text(row["entry_id"], 96) or row["entry_id"] != row["entry_id"].strip())
          or row["source_line"] is not None and (type(row["source_line"]) is not int
              or not row["line_start"] <= row["source_line"] <= row["line_end"])):
        return False
    if (type(row["status"]) is not str or row["status"] not in _STATUSES
            or not _text(row["reason"], 512, empty=True)
            or not _text(row["retry_policy"], 128)
            or not _count(row["attempt_count"])):
        return False
    attempts = row["attempts"]
    if type(attempts) is not list or len(attempts) > min(MAX_HISTORY, row["attempt_count"]):
        return False
    seen = set()
    for attempt in attempts:
        if (not _shape(attempt, frozenset({"attempt_id", "state", "accounting"}))
                or not _text(attempt["attempt_id"], 128)
                or attempt["attempt_id"] in seen
                or type(attempt["state"]) is not str or attempt["state"] not in _ATTEMPT_STATES
                or type(attempt["accounting"]) is not str or attempt["accounting"] not in _ACCOUNTING):
            return False
        seen.add(attempt["attempt_id"])
    answer = row["answer"]
    if answer is not None and (
        not _shape(answer, frozenset({"text", "dependencies", "digest"}))
        or not _text(answer["text"], 4096) or not _dependencies(answer["dependencies"])
        or answer["dependencies"] != row["dependencies"]
        or not _hex(answer["digest"]) or answer["digest"] != _answer_identity(answer)
    ):
        return False
    if row["status"] in {"answer_saved", "delivered"} and answer is None:
        return False
    delivered = row["delivered_answer_digests"]
    if (type(delivered) is not list or len(delivered) > MAX_HISTORY
            or any(not _hex(v) for v in delivered) or len(set(delivered)) != len(delivered)):
        return False
    return _hex(row["intent_id"]) and row["intent_id"] == request_identity(row)


def _payload_issue(payload: object, *, check_digest: bool = True) -> str | None:
    if type(payload) is not dict:
        return "checkpoint_not_object"
    if type(payload.get("schema_version")) is not int or payload["schema_version"] != 1:
        return "checkpoint_version_unavailable"
    if not _shape(payload, _CHECKPOINT_FIELDS):
        return "checkpoint_fields_invalid"
    if (type(payload["role"]) is not str or payload["role"] != "advisory_knowledge_intent"
            or type(payload["authentication"]) is not str or payload["authentication"] != "unverified"
            or payload["authority"] is not False or payload["source_verified"] is not False
            or type(payload["rebind"]) is not str or payload["rebind"] != REBIND):
        return "checkpoint_role_invalid"
    if (not _text(payload["run_id"], 128) or not _hex(payload["target_fingerprint"])
            or not _count(payload["generation"]) or payload["generation"] < 1
            or payload["previous_digest"] is not None and not _hex(payload["previous_digest"])):
        return "checkpoint_identity_invalid"
    requests = payload["requests"]
    if type(requests) is not list or len(requests) > MAX_REQUESTS or any(not _request(r) for r in requests):
        return "checkpoint_request_invalid"
    ids = [r["intent_id"] for r in requests]
    historical_ids = [r["historical_request_id"] for r in requests]
    if len(set(ids)) != len(ids) or len(set(historical_ids)) != len(historical_ids):
        return "checkpoint_duplicate_request"
    counters = payload["unit_counters"]
    if type(counters) is not list or len(counters) > MAX_COUNTERS:
        return "checkpoint_counters_invalid"
    seen = set()
    for counter in counters:
        if (not _shape(counter, frozenset({"unit_id", "source", "model_attempts", "continuations"}))
                or not _text(counter["unit_id"], 128) or not _hex(counter["source"])
                or not _count(counter["model_attempts"]) or not _count(counter["continuations"])):
            return "checkpoint_counters_invalid"
        key = (counter["unit_id"], counter["source"])
        if key in seen:
            return "checkpoint_duplicate_counter"
        seen.add(key)
    if type(payload["accounting_unknown"]) is not bool:
        return "checkpoint_accounting_invalid"
    if not payload["accounting_unknown"] and any(
        any(a["accounting"] == "unknown" for a in r["attempts"]) for r in requests
    ):
        return "checkpoint_accounting_unknown_hidden"
    limits = payload["processing_limitations"]
    if (type(limits) is not list or len(limits) > MAX_HISTORY
            or any(not _text(v, 512) for v in limits)):
        return "checkpoint_limitations_invalid"
    unsigned = {k: v for k, v in payload.items() if k != "payload_digest"}
    if not _hex(payload["payload_digest"]) or check_digest and payload["payload_digest"] != _digest(unsigned):
        return "checkpoint_digest_invalid"
    return None


def _encode_checkpoint(payload: dict[str, Any]) -> bytes:
    """Validate before encoding; refuse surplus fields instead of dropping them."""
    issue = _payload_issue(payload)
    if issue is not None:
        raise ValueError(issue)
    encoded = _canonical(payload)
    if len(encoded) > MAX_BYTES:
        raise ValueError("checkpoint_byte_budget")
    return encoded


def _prepare_advisory_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Fill a consistency digest, not a signature; all other fields must be explicit."""
    if type(payload) is not dict:
        raise ValueError("checkpoint_not_object")
    if not (_shape(payload, _CHECKPOINT_FIELDS)
            or _shape(payload, _CHECKPOINT_FIELDS - {"payload_digest"})):
        raise ValueError("checkpoint_fields_invalid")
    result = {**payload, "payload_digest": "0" * 64}
    issue = _payload_issue(result, check_digest=False)
    if issue is not None:
        raise ValueError(issue)
    result["payload_digest"] = _digest({k: v for k, v in result.items() if k != "payload_digest"})
    _encode_checkpoint(result)
    return result


def _decode_checkpoint(raw: bytes, *, run_id: str, target_fingerprint: str) -> CheckpointRead:
    if type(raw) is not bytes or len(raw) > MAX_BYTES:
        return CheckpointRead(None, ("checkpoint_byte_budget",))
    try:
        payload = loads(raw, max_bytes=MAX_BYTES, object_pairs_hook=_unique)
        issue = _payload_issue(payload)
        if issue:
            return CheckpointRead(None, (issue,))
        if payload["run_id"] != run_id or payload["target_fingerprint"] != target_fingerprint:
            return CheckpointRead(None, ("checkpoint_run_or_target_mismatch",))
        encoded = _canonical(payload)
        if len(encoded) > MAX_BYTES:
            return CheckpointRead(None, ("checkpoint_canonical_byte_budget",))
        return CheckpointRead(encoded, ("unverified_checkpoint_requires_fresh_rebind",))
    except (ValueError, TypeError, UnicodeError, RecursionError):
        return CheckpointRead(None, ("checkpoint_malformed",))


def _resume_dispositions(
    saved: CheckpointRead, current_dependencies: dict[str, dict[str, str]],
) -> tuple[ResumeDisposition, ...]:
    """Describe re-evaluation needs; never authorise a retry or change saved history."""
    if (type(current_dependencies) is not dict or len(current_dependencies) > MAX_REQUESTS
            or any(not _hex(key) or not _dependencies(value) for key, value in current_dependencies.items())):
        raise ValueError("current_dependencies_invalid")
    payload = saved.advisory_data()
    if payload is None:
        return ()
    result = []
    for row in payload["requests"]:
        current = current_dependencies.get(row["intent_id"])
        changed = (() if current is None else
                   tuple(sorted(k for k in _DEPENDENCIES if row["dependencies"][k] != current[k])))
        # A settled cost is not a completed response. Preserve these two
        # uncertainties independently, even when the saved row status lags.
        outcome_unknown = (row["status"] in _UNRESOLVED_OUTCOMES
                           or any(a["state"] in _UNRESOLVED_OUTCOMES for a in row["attempts"]))
        accounting_unknown = any(a["accounting"] == "unknown" for a in row["attempts"])
        if outcome_unknown:
            state = "outcome_unknown_requires_reconciliation"
        elif accounting_unknown:
            state = "accounting_unknown_requires_reconciliation"
        elif current is None:
            state = "current_dependencies_unavailable"
        elif changed:
            state = "dependency_change_requires_reevaluation"
        elif row["status"] == "unavailable_terminal":
            state = "unavailable_unchanged"
        elif row["status"] == "unavailable_retryable":
            state = "retry_policy_and_fresh_admission_required"
        else:
            state = REBIND
        result.append(ResumeDisposition(row["intent_id"], state, changed))
    return tuple(result)


def _load_checkpoint(out_dir: Path, *, run_id: str, target_fingerprint: str) -> CheckpointRead:
    """Read one bounded regular file beneath an operator-owned existing run root."""
    try:
        stream = open_regular_beneath(out_dir, FILENAME, "rb")
        if stream is None:
            return CheckpointRead(None, ("checkpoint_missing_or_unreadable",))
        with stream:
            raw = stream.read(MAX_BYTES + 1)
        return _decode_checkpoint(raw, run_id=run_id, target_fingerprint=target_fingerprint)
    except (OSError, ValueError):
        return CheckpointRead(None, ("checkpoint_read_failed",))


def _write_checkpoint(out_dir: Path, payload: dict[str, Any]) -> CheckpointRead:
    """Atomic bytes plus exact readback, NOT a commit with the audit log or scheduler.

    Operator-owned root and a sole lifecycle writer are preconditions. A
    readback/cancellation failure can occur after publication; callers must
    not infer rollback or dispatch permission from that failure.
    """
    encoded = _encode_checkpoint(payload)
    try:
        write_bytes_atomically(out_dir / FILENAME, encoded, root=out_dir, mode=0o600)
    except OSError:
        return CheckpointRead(None, ("checkpoint_write_failed",))
    observed = _load_checkpoint(out_dir, run_id=payload["run_id"], target_fingerprint=payload["target_fingerprint"])
    if observed.encoded != encoded:
        return CheckpointRead(None, ("checkpoint_readback_failed",))
    return observed


# Authenticated byte selection below is deliberately separate from Stage 1.
# A MAC matching saved bytes does not authenticate a counter's live origin,
# restore an owner, or replace current source/budget/deadline admission.
_COMMIT_ACTION = "knowledge_checkpoint_commit"
_COMMIT_PREFIX = "knowledge-checkpoint-"
_MAX_COMMITS = 64
_MAX_TRAIL_BYTES = 64 * 1024 * 1024
_MAX_TRAIL_ROWS = 500_000
_MAX_DIRECTORY_ENTRIES = 8192
_IDENTITY_KEYS = ("run_id", "pass_id", "attempt_id")
_COMMIT_FIELDS = frozenset({
    "action", "schema_version", "identity", "segment", "run_binding", "generation",
    "previous_commit", "filename", "byte_digest", "payload_digest",
    "target_fingerprint", "source_fingerprint", "configuration_fingerprint",
})


@dataclass(frozen=True)
class CheckpointCommitRead:
    """Run-journal provenance for advisory bytes; NOT a restored execution grant."""

    saved: CheckpointRead | None
    issues: tuple[str, ...]
    commit_digest: str | None = None
    authority: bool = field(default=False, init=False)
    source_verified: bool = field(default=False, init=False)
    rebind: str = field(default=REBIND, init=False)
    auto_retry: bool = field(default=False, init=False)
    accounting_revalidation_required: bool = field(default=True, init=False)
    counter_floor_revalidation_required: bool = field(default=True, init=False)


def _commit_filename(byte_digest: str) -> str:
    if not _hex(byte_digest):
        raise ValueError("checkpoint_byte_digest_invalid")
    return f"{_COMMIT_PREFIX}{byte_digest}.json"


def _directory_names(out_dir: Path) -> set[str]:
    import os

    names = set()  # type: set[str]
    with os.scandir(out_dir) as entries:
        for entry in entries:
            if len(names) >= _MAX_DIRECTORY_ENTRIES:
                raise ValueError("checkpoint_run_directory_budget")
            names.add(entry.name)
    return names


def _lifecycle_identity(out_dir: Path, expected: dict[str, Any], target_root: Path) -> dict[str, str]:
    from core.run.metadata import RESUMABLE_STATUSES, load_run_metadata
    from core.run.report_identity import valid_identity

    if not valid_identity(expected):
        raise ValueError("checkpoint_lifecycle_identity_invalid")
    metadata = load_run_metadata(out_dir)
    if type(metadata) is not dict:
        raise ValueError("checkpoint_lifecycle_or_target_mismatch")
    identity = metadata.get("reporting_identity")
    target = metadata.get("target_path")
    if (not valid_identity(identity) or metadata.get("command") != "audit"
            or metadata.get("status") not in RESUMABLE_STATUSES
            or any(identity[k] != expected[k] for k in (*_IDENTITY_KEYS, "segment"))
            or type(target) is not str or not Path(target).is_absolute()
            or Path(target).resolve() != Path(target_root).resolve()):
        raise ValueError("checkpoint_lifecycle_or_target_mismatch")
    return {key: identity[key] for key in _IDENTITY_KEYS}


def _checkpoint_commit_trail(out_dir: Path, identity: dict[str, str], deadline_monotonic: float):
    """Read every physical line strictly; verify with the existing run-MAC API.

    Other audit actions keep their existing meanings. In particular, this
    does not feed checkpoint rows into the attempt-accounting sequence.
    A genuine accounting-start row anchors the original lifecycle identity;
    it is NOT a replay or validation of the latest accounting state.
    """
    import os

    from core.audit import record
    from core.coverage import journal_mac

    paths = record.audit_log_paths(out_dir)
    names = _directory_names(out_dir)
    if any(record._AUDIT_LOG_SHARD_RE.fullmatch(name)
           and name not in {path.name for path in paths} for name in names):
        raise ValueError("checkpoint_noncontiguous_audit_trail")
    binding = journal_mac.audit_log_run_binding(out_dir)
    total, row_count, anchor = 0, 0, False
    commits = []  # type: list[tuple[dict[str, object], str]]
    by_generation = {}  # type: dict[int, dict[str, object]]
    previous = None
    for path in paths:
        stream = open_regular_beneath(out_dir, path.name, "rb")
        if stream is None:
            raise ValueError("checkpoint_audit_trail_unreadable")
        with stream:
            before = os.fstat(stream.fileno())
            if before.st_size > _MAX_TRAIL_BYTES - total:
                raise ValueError("checkpoint_audit_trail_byte_budget")
            remaining = before.st_size
            total += remaining
            while remaining:
                _check_commit_deadline(deadline_monotonic)
                line = stream.readline(min(remaining, record._AUDIT_LOG_MAX_LINE_BYTES + 1))
                if not line or len(line) > record._AUDIT_LOG_MAX_LINE_BYTES or not line.endswith(b"\n"):
                    raise ValueError("checkpoint_audit_trail_truncated_or_oversize")
                remaining -= len(line)
                if not line.strip():
                    continue
                row_count += 1
                if row_count > _MAX_TRAIL_ROWS:
                    raise ValueError("checkpoint_audit_trail_row_budget")
                row = loads(line, max_bytes=record._AUDIT_LOG_MAX_LINE_BYTES, object_pairs_hook=_unique)
                if type(row) is not dict:
                    raise ValueError("checkpoint_audit_row_invalid")
                if row.get("action") == "llm_attempt_accounting":
                    if not journal_mac.verify_audit_log_row(row, row.get(journal_mac.TOKEN_KEY), binding):
                        raise ValueError("checkpoint_accounting_row_unverified")
                    if (row.get("identity") == identity and row.get("run_binding") == binding
                            and type(row.get("schema_version")) is int and row["schema_version"] == 1
                            and type(row.get("sequence")) is int and row["sequence"] == 1
                            and row.get("stage") == "start"):
                        anchor = True
                    continue
                if row.get("action") != _COMMIT_ACTION:
                    continue
                if (not _shape(row, _COMMIT_FIELDS | {journal_mac.TOKEN_KEY})
                        or not journal_mac.verify_audit_log_row(row, row.get(journal_mac.TOKEN_KEY), binding)):
                    raise ValueError("checkpoint_commit_unverified_or_invalid")
                unsigned = {k: v for k, v in row.items() if k != journal_mac.TOKEN_KEY}
                generation = row["generation"]
                if (type(row["schema_version"]) is not int or row["schema_version"] != 1
                        or row["identity"] != identity or row["run_binding"] != binding
                        or not _count(generation) or generation < 1
                        or not _count(row["segment"]) or row["segment"] < 1
                        or any(not _hex(row[k]) for k in ("byte_digest", "payload_digest",
                            "target_fingerprint", "source_fingerprint", "configuration_fingerprint"))
                        or row["filename"] != _commit_filename(row["byte_digest"])):
                    raise ValueError("checkpoint_commit_identity_invalid")
                if generation in by_generation:
                    if by_generation[generation] != unsigned:
                        raise ValueError("checkpoint_commit_generation_conflict")
                    continue  # Exact replay is not another logical generation.
                if (generation != len(commits) + 1 or row["previous_commit"] != previous
                        or len(commits) >= _MAX_COMMITS):
                    raise ValueError("checkpoint_commit_chain_unavailable")
                previous = _digest(unsigned)
                by_generation[generation] = unsigned
                commits.append((unsigned, previous))
            after = os.fstat(stream.fileno())
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                    after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise ValueError("checkpoint_audit_trail_changed_during_read")
    if not anchor:
        raise ValueError("checkpoint_original_run_accounting_anchor_unavailable")
    return commits


def _uncommitted_checkpoint_files(out_dir: Path, commits, *, allowed: str | None = None) -> bool:
    named = {row["filename"] for row, _ in commits}
    if allowed is not None:
        named.add(allowed)
    return any(name.startswith(_COMMIT_PREFIX) and name.endswith(".json") and name not in named
               for name in _directory_names(out_dir))


def _read_immutable_checkpoint(out_dir: Path, row, identity) -> CheckpointRead:
    stream = open_regular_beneath(out_dir, row["filename"], "rb")
    if stream is None:
        raise ValueError("checkpoint_committed_bytes_unreadable")
    with stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES or hashlib.sha256(raw).hexdigest() != row["byte_digest"]:
        raise ValueError("checkpoint_committed_bytes_mismatch")
    saved = _decode_checkpoint(raw, run_id=identity["run_id"], target_fingerprint=row["target_fingerprint"])
    payload = saved.advisory_data()
    if (payload is None or payload["payload_digest"] != row["payload_digest"]
            or payload["generation"] != row["generation"]):
        raise ValueError("checkpoint_committed_payload_mismatch")
    return saved


def _load_committed_locked(out_dir, expected, target_root, target_fingerprint, source_fingerprint,
                           configuration_fingerprint, deadline_monotonic):
    _check_commit_deadline(deadline_monotonic)
    identity = _lifecycle_identity(out_dir, expected, target_root)
    commits = _checkpoint_commit_trail(out_dir, identity, deadline_monotonic)
    if not commits:
        raise ValueError("checkpoint_authenticated_commit_missing")
    if _uncommitted_checkpoint_files(out_dir, commits):
        raise ValueError("checkpoint_uncommitted_bytes_present")
    row, commit_digest = commits[-1]
    if (row["segment"] > expected["segment"] or row["target_fingerprint"] != target_fingerprint
            or row["source_fingerprint"] != source_fingerprint
            or row["configuration_fingerprint"] != configuration_fingerprint):
        raise ValueError("checkpoint_current_context_mismatch")
    saved = _read_immutable_checkpoint(out_dir, row, identity)
    data = saved.advisory_data()
    if data is None or data["previous_digest"] != (commits[-2][0]["payload_digest"] if len(commits) > 1 else None):
        raise ValueError("checkpoint_payload_parent_mismatch")
    _lifecycle_identity(out_dir, expected, target_root)
    _check_commit_deadline(deadline_monotonic)
    return CheckpointCommitRead(saved, (
        "authenticated_journal_matches_advisory_bytes_only", "fresh_source_owner_and_admission_required",
        "latest_accounting_and_private_runtime_counter_floors_required"), commit_digest)


def _load_committed_checkpoint(
    out_dir: Path, *, lifecycle_identity: dict[str, Any], target_root: Path,
    target_fingerprint: str, source_fingerprint: str, configuration_fingerprint: str,
    deadline_monotonic: float,
) -> CheckpointCommitRead:
    """Select bytes by genuine run-journal MAC, never by a saved auth flag.

    Caller supplies its LIVE lifecycle/source/config identities, not fields
    copied from this checkpoint. Same-run resume only. Even success requires
    the existing live accounting and runtime/cap admission paths again.
    """
    from core.atomic_fs.fs_lock import artifact_lock

    try:
        _check_commit_deadline(deadline_monotonic)
        if not all(_hex(v) for v in (target_fingerprint, source_fingerprint, configuration_fingerprint)):
            raise ValueError("checkpoint_expected_context_invalid")
        with artifact_lock(out_dir / FILENAME, subject="knowledge checkpoint commit",
                           create_parent=False, required=True, deadline_s=_commit_lock_budget(deadline_monotonic)):
            return _load_committed_locked(out_dir, lifecycle_identity, target_root,
                target_fingerprint, source_fingerprint, configuration_fingerprint, deadline_monotonic)
    except (OSError, ValueError, TypeError, RecursionError) as error:
        issue = str(error) if isinstance(error, ValueError) else "checkpoint_commit_read_failed"
        return CheckpointCommitRead(None, (issue[:512],))


def _commit_checkpoint(
    out_dir: Path, payload: dict[str, Any], *, lifecycle_identity: dict[str, Any], target_root: Path,
    target_fingerprint: str, source_fingerprint: str, configuration_fingerprint: str,
    deadline_monotonic: float,
) -> CheckpointCommitRead:
    """Publish immutable advisory bytes, then an exact verified audit-log row.

    Caller owns the existing run lifecycle; this does not mint a new run or
    invoke the scheduler. Failure may leave orphan bytes or an appended row,
    so it never implies rollback or permission to repeat a provider call.
    """
    from core.atomic_fs.fs_lock import artifact_lock
    from core.audit import record
    from core.coverage import journal_mac
    from core.json.jsonl import _append_jsonl_bytes

    try:
        _check_commit_deadline(deadline_monotonic)
        encoded = _encode_checkpoint(payload)
        if not all(_hex(v) for v in (target_fingerprint, source_fingerprint, configuration_fingerprint)):
            raise ValueError("checkpoint_expected_context_invalid")
        with artifact_lock(out_dir / FILENAME, subject="knowledge checkpoint commit",
                           create_parent=False, required=True, deadline_s=_commit_lock_budget(deadline_monotonic)):
            identity = _lifecycle_identity(out_dir, lifecycle_identity, target_root)
            if payload["run_id"] != identity["run_id"] or payload["target_fingerprint"] != target_fingerprint:
                raise ValueError("checkpoint_payload_context_mismatch")
            commits = _checkpoint_commit_trail(out_dir, identity, deadline_monotonic)
            byte_digest = hashlib.sha256(encoded).hexdigest()
            filename = _commit_filename(byte_digest)
            if _uncommitted_checkpoint_files(out_dir, commits, allowed=filename):
                raise ValueError("checkpoint_uncommitted_bytes_present")
            if commits and commits[-1][0]["byte_digest"] == byte_digest:
                return _load_committed_locked(out_dir, lifecycle_identity, target_root,
                    target_fingerprint, source_fingerprint, configuration_fingerprint, deadline_monotonic)
            if (payload["generation"] != len(commits) + 1 or len(commits) >= _MAX_COMMITS
                    or payload["previous_digest"] != (commits[-1][0]["payload_digest"] if commits else None)):
                raise ValueError("checkpoint_payload_generation_mismatch")
            row = {"action": _COMMIT_ACTION, "schema_version": 1, "identity": identity,
                "segment": lifecycle_identity["segment"], "run_binding": journal_mac.audit_log_run_binding(out_dir),
                "generation": payload["generation"], "previous_commit": commits[-1][1] if commits else None,
                "filename": filename, "byte_digest": byte_digest, "payload_digest": payload["payload_digest"],
                "target_fingerprint": target_fingerprint, "source_fingerprint": source_fingerprint,
                "configuration_fingerprint": configuration_fingerprint}
            # First verify that the real existing key can sign this exact row.
            # The original accounting anchor was verified above with that API.
            stamped = record.stamp_audit_log_row(row, out_dir)
            if not journal_mac.verify_audit_log_row(stamped, stamped.get(journal_mac.TOKEN_KEY), row["run_binding"]):
                raise ValueError("checkpoint_commit_signature_unavailable")
            raw_row = _canonical(stamped) + b"\n"
            if len(raw_row) > record._AUDIT_LOG_MAX_LINE_BYTES:
                raise ValueError("checkpoint_commit_row_byte_budget")
            try:
                write_bytes_atomically(out_dir / filename, encoded, root=out_dir, replace=False, mode=0o600)
            except FileExistsError:
                # Explicit same-payload persistence retry: reuse only exact
                # bytes, not an arbitrary existing artifact or a provider retry.
                pass
            observed = _read_immutable_checkpoint(out_dir, row, identity)
            if observed.encoded != encoded:
                raise ValueError("checkpoint_precommit_readback_failed")
            _lifecycle_identity(out_dir, lifecycle_identity, target_root)
            _check_commit_deadline(deadline_monotonic)
            append_path = record.audit_log_append_path(out_dir)
            _append_jsonl_bytes(append_path, raw_row, mode=0o600)
            _flush_checkpoint_commit(append_path)
            return _load_committed_locked(out_dir, lifecycle_identity, target_root,
                target_fingerprint, source_fingerprint, configuration_fingerprint, deadline_monotonic)
    except (OSError, ValueError, TypeError, RecursionError) as error:
        issue = str(error) if isinstance(error, ValueError) else "checkpoint_commit_write_failed"
        return CheckpointCommitRead(None, (issue[:512],))


def _flush_checkpoint_commit(path: Path) -> None:
    """Flush the exact append pathname before reporting a matching readback.

    This does not promise an atomic journal/file pair or protection against
    rollback/deletion of the entire run directory.
    """
    import os

    from core.atomic_fs import open_hardened_append
    from core.source.streams import owned_fd

    with owned_fd(open_hardened_append(path, mode=0o600)) as fd:
        os.fsync(fd)


def _check_commit_deadline(deadline_monotonic: float) -> None:
    """Cooperative checkpoints, not a hard wall around filesystem operations."""
    import math
    import time

    if (type(deadline_monotonic) not in (int, float) or not math.isfinite(deadline_monotonic)
            or time.monotonic() >= deadline_monotonic):
        raise ValueError("checkpoint_commit_deadline_unavailable_or_expired")


def _commit_lock_budget(deadline_monotonic: float) -> float:
    import time

    _check_commit_deadline(deadline_monotonic)
    return min(5.0, deadline_monotonic - time.monotonic())
