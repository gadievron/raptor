"""UNAPPLIED bounded knowledge-resume journal and partition snapshot proposal.

Authenticated data and conservative consumed-cap reservations only. No saved
review/study/native owner, fact, paid credit or automatic retry is restored.
Normal admission integration and snapshot archive retirement remain separate.
"""
from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
from threading import RLock, local
from weakref import WeakKeyDictionary, ref

from . import knowledge_checkpoint as bounded
from . import knowledge_resume_event_storage as storage

MAX_TRAIL_BYTES = 256 * 1024 * 1024
MAX_SHARDS = 128
ROLL_BYTES = 8 * 1024 * 1024
MAX_ROWS = 1_000_000
MAX_ITEMS = 196608
MAX_BUCKET_ITEMS = 4096
MAX_PAGE_BYTES = 1024 * 1024
MAX_ROOT_BYTES = 2 * 1024 * 1024
_ACTION = "knowledge_resume_event"
_ROOT_ACTION = "knowledge_resume_root"
_HEX = re.compile(r"[0-9a-f]{64}")
_UNIT_FIELDS = {"unit", "calls", "rounds", "unknown"}
_JOB_FIELDS = {"lineage", "generation", "spent", "unknown"}
_INTENT_FIELDS = {"intent_id", "file", "function", "line_start", "line_end", "kind",
    "subject", "context", "resolution", "entry_id", "source_line", "priority", "dependencies",
    "request_id", "pass_id", "registration_occurrence"}
_CONTROLLERS = WeakKeyDictionary()  # type: WeakKeyDictionary[object, OriginalJournal]
_REGISTRY_LOCK = RLock()
_SEAL = object()


def _canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _digest(value):
    return _sha(_canonical(value))


def _identity(value):
    return {key: value[key] for key in ("run_id", "pass_id", "attempt_id")}


def _binary_unit(value):
    """Closed binary occurrence DATA; zero is not a source-line identity.

    Same lexical module-label namespace as the original binary input reader.
    This restores consumed floors only, never a live origin, owner or packet.
    """
    return (type(value) in (list, tuple) and len(value) == 3
        and type(value[0]) is str
        and re.fullmatch(r"binary:[A-Za-z0-9_.@+\-]{1,512}", value[0]) is not None
        and bounded._text(value[1], 512) and type(value[2]) is int and value[2] == 0)


def _unit(value):
    if (type(value) not in (list, tuple) or len(value) != 3
            or not bounded._text(value[1], 512) or not bounded._count(value[2])
            or not (bounded._path(value[0]) or _binary_unit(value))):
        raise ValueError("resume_unit_identity_invalid")
    return tuple(value)



def _binary_round_body(body):
    """Closed historical DATA only; never reconstruct a live binary witness."""
    fields = {"schema_version", "role", "unit", "namespace", "configuration", "packet_id",
        "round", "calls", "required_calls", "binary_input", "contexts", "accounting_sequence"}
    if (type(body) is not dict or not (not [_k for _k in list(dict.keys(body)) if type(_k) is not str])
            or set(body) != fields or type(body["schema_version"]) is not int or body["schema_version"] != 1
            or type(body["role"]) is not str or body["role"] != "original_binary_callee_round_v1"
            or type(body["unit"]) is not list or not _binary_unit(body["unit"])
            or type(body["namespace"]) is not str or re.fullmatch(r"[0-9a-f]{32}", body["namespace"]) is None
            or not bounded._hex(body["configuration"])
            or type(body["packet_id"]) is not str or re.fullmatch(r"[0-9a-f]{32}", body["packet_id"]) is None
            or not bounded._count(body["round"]) or body["round"] < 1
            or not bounded._count(body["calls"]) or body["calls"] < 1
            or type(body["required_calls"]) is not int or body["required_calls"] != 1
            or not bounded._count(body["accounting_sequence"])):
        raise ValueError("resume_binary_round_closed_shape")
    identity = body["binary_input"]
    names = {"module_sha256", "module_version", "address", "size", "representation",
        "view_sha256", "analysis_sha256", "threat_model_sha256", "integer_abi_sha256"}
    if (type(identity) is not dict or not (not [_k for _k in list(dict.keys(identity)) if type(_k) is not str])
            or set(identity) != names or not bounded._hex(identity["module_sha256"])
            or not bounded._hex(identity["view_sha256"])
            or type(identity["module_version"]) is not list or len(identity["module_version"]) != 5
            or any(type(n) is not int for n in identity["module_version"])
            or type(identity["address"]) is not int or identity["address"] < 0
            or type(identity["size"]) is not int or identity["size"] < 1
            or type(identity["representation"]) is not str
            or identity["representation"] not in ("decompilation", "disassembly")
            or any(identity[name] is not None and not bounded._hex(identity[name])
                for name in ("analysis_sha256", "threat_model_sha256", "integer_abi_sha256"))):
        raise ValueError("resume_binary_round_identity_shape")
    contexts = body["contexts"]
    if type(contexts) is not list or len(contexts) != 1:
        raise ValueError("resume_binary_round_context_count")
    context = contexts[0]
    if (type(context) is not dict or not (not [_k for _k in list(dict.keys(context)) if type(_k) is not str])
            or set(context) != {"kind", "id", "version", "rendered_sha256"}
            or type(context["kind"]) is not str or context["kind"] != "binary_callee_assessments"
            or not bounded._hex(context["version"]) or not bounded._hex(context["rendered_sha256"])
            or type(context["id"]) is not str
            or context["id"] != "context:binary_callee_assessments:" + context["version"]
            or context["version"] != context["rendered_sha256"]):
        raise ValueError("resume_binary_round_context_shape")
    if len(_canonical(body)) > 16384:
        raise ValueError("resume_binary_round_body_budget")
    return body


def _key(kind, value):
    return kind + ":" + _digest(value)


def _prefix(key):
    return _sha(key.encode("ascii"))[:2]


def _read(out_dir, name, maximum):
    from core.source import open_regular_beneath
    stream = open_regular_beneath(out_dir, name, "rb")
    if stream is None:
        raise ValueError("resume_referenced_regular_file_unavailable")
    with storage._owned_close(stream, lambda value: value.close()):
        before = os.fstat(stream.fileno())
        if before.st_size > maximum:
            raise ValueError("resume_referenced_file_budget")
        raw = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
    if len(raw) != before.st_size or storage._version(before) != storage._version(after):
        raise ValueError("resume_referenced_file_changed")
    return raw


def _json(raw, maximum):
    from core.json import loads
    return loads(raw, max_bytes=maximum, object_pairs_hook=storage._unique)


def _immutable(out_dir, prefix, value, maximum):
    from core.atomic_fs import write_bytes_atomically
    raw = _canonical(value)
    if len(raw) > maximum:
        raise ValueError("resume_immutable_object_budget")
    digest = _sha(raw)
    name = prefix + digest + ".json"
    try:
        write_bytes_atomically(Path(out_dir) / name, raw, root=out_dir, replace=False, mode=0o600)
    except FileExistsError:
        pass
    if _read(out_dir, name, maximum) != raw:
        raise ValueError("resume_immutable_readback_mismatch")
    return {"name": name, "sha256": digest, "bytes": len(raw)}


@dataclass(frozen=True)
class Replay:
    state: object
    sequence: int
    digest: str | None
    shard: int
    cursor: storage.Cursor
    bytes_read: int
    issues: tuple[str, ...] = ()


class ResumeState:
    """Data fold. Direct construction/apply never issues a controller or admission."""
    def __init__(self):
        self.items = {}
        self.buckets = {}
        self.dirty = set()
        self.coverage_unknown = set()
        self.segment = 0
        self.namespace = None
        self.configuration = None
        self.accounting_sequence = 0

    def floor(self, unit):
        key = _key("u", list(_unit(unit)))
        if _prefix(key) in self.coverage_unknown:
            raise ValueError("resume_unit_partition_coverage_unknown")
        return self.items.get(key, {"unit": list(unit), "calls": 0, "rounds": 0, "unknown": False})

    def _validate_units(self, values):
        if type(values) is not list or len(values) > 256:
            raise ValueError("resume_unit_effect_budget")
        changes = []
        for value in values:
            if type(value) is not dict or set(value) != _UNIT_FIELDS:
                raise ValueError("resume_unit_effect_shape")
            unit = _unit(value["unit"])
            if (not bounded._count(value["calls"]) or not bounded._count(value["rounds"])
                    or type(value["unknown"]) is not bool):
                raise ValueError("resume_unit_effect_value")
            key = _key("u", list(unit))
            old = self.items.get(key)
            if old and (value["calls"] < old["calls"] or value["rounds"] < old["rounds"]
                        or old["unknown"] and not value["unknown"]):
                raise ValueError("resume_unit_effect_decreased")
            changes.append((key, deepcopy(value)))
        if len({key for key, _ in changes}) != len(changes):
            raise ValueError("resume_duplicate_unit_effect")
        return changes

    def stage(self, kind, body):
        """Validate only touched records; no copy/scan of the full accumulated map."""
        if type(body) is not dict:
            raise ValueError("resume_event_body_shape")
        if kind == "segment_started":
            if (set(body) != {"segment", "namespace", "configuration", "accounting_sequence"}
                    or not bounded._count(body["segment"]) or body["segment"] <= self.segment
                    or type(body["namespace"]) is not str
                    or re.fullmatch(r"[0-9a-f]{32}", body["namespace"]) is None
                    or not bounded._hex(body["configuration"])
                    or not bounded._count(body["accounting_sequence"])
                    or body["accounting_sequence"] < self.accounting_sequence):
                raise ValueError("resume_segment_start_invalid")
            return [("@segment", dict(body))]
        if kind == "binary_round_reserved":
            _binary_round_body(body)
            if body["namespace"] != self.namespace or body["configuration"] != self.configuration:
                raise ValueError("resume_binary_round_segment_mismatch")
            packet_key = "b:" + body["packet_id"]
            round_key = _key("q", [body["unit"], body["round"]])
            unit_key = _key("u", body["unit"])
            if any(_prefix(key) in self.coverage_unknown for key in (packet_key, round_key, unit_key)):
                raise ValueError("resume_binary_round_partition_unknown")
            old_packet = self.items.get(packet_key)
            old_round = self.items.get(round_key)
            if old_packet is not None or old_round is not None:
                # Both original indexes must agree exactly. This is consumed
                # historical DATA, never permission for another reservation.
                if old_packet != body or old_round != body:
                    raise ValueError("resume_binary_round_packet_or_round_conflict")
                return []
            floor = self.floor(body["unit"])
            if (floor["unknown"] or body["round"] <= floor["rounds"]
                    or body["calls"] < floor["calls"]
                    or body["accounting_sequence"] < self.accounting_sequence):
                raise ValueError("resume_binary_round_floor_not_advanced")
            changes = self._validate_units([{"unit": body["unit"], "calls": body["calls"],
                "rounds": body["round"], "unknown": False}])
            changes.extend(((packet_key, deepcopy(body)), (round_key, deepcopy(body)),
                ("@accounting", body["accounting_sequence"])))
            return changes
        if kind == "consumption_reserved":
            if set(body) != {"units", "jobs", "work_id", "accounting_sequence"}:
                raise ValueError("resume_consumption_body_shape")
            changes = self._validate_units(body["units"])
            jobs = body["jobs"]
            if (type(jobs) is not list or len(jobs) > 256
                    or body["work_id"] is not None and not bounded._text(body["work_id"], 512)
                    or not bounded._count(body["accounting_sequence"])
                    or body["accounting_sequence"] < self.accounting_sequence):
                raise ValueError("resume_consumption_metadata_invalid")
            for value in jobs:
                if (type(value) is not dict or set(value) != _JOB_FIELDS
                        or not bounded._text(value["lineage"], 512)
                        or not bounded._text(value["generation"], 512)
                        or not bounded._count(value["spent"]) or type(value["unknown"]) is not bool):
                    raise ValueError("resume_job_effect_shape")
                key = _key("j", value["lineage"])
                old = self.items.get(key)
                if old and (value["spent"] < old["spent"] or old["unknown"] and not value["unknown"]):
                    raise ValueError("resume_job_effect_decreased")
                changes.append((key, deepcopy(value)))
            if len({key for key, _ in changes}) != len(changes):
                raise ValueError("resume_duplicate_consumption_effect")
            changes.append(("@accounting", body["accounting_sequence"]))
            return changes
        if kind == "intent_registered":
            rows = body.get("requests")
            if set(body) != {"requests"} or type(rows) is not list or len(rows) > 32:
                raise ValueError("resume_intent_batch_shape")
            changes = []
            for value in rows:
                if type(value) is not dict or set(value) != _INTENT_FIELDS:
                    raise ValueError("resume_typed_intent_shape")
                row = {**value, "historical_request_id": value["request_id"],
                    "historical_pass_id": value["pass_id"], "status": "registered", "reason": "",
                    "retry_policy": "fresh_owner_and_reconciled_attempt_only", "attempt_count": 0,
                    "attempts": [], "answer": None, "delivered_answer_digests": []}
                del row["request_id"], row["pass_id"], row["registration_occurrence"]
                registration=value["registration_occurrence"]
                if (type(registration) is not list or len(registration)!=2
                        or type(registration[0]) is not str or re.fullmatch(r"[0-9a-f]{32}",registration[0]) is None
                        or type(registration[1]) is not int or registration[1]<1):
                    raise ValueError("resume_original_registration_occurrence_shape")
                if not bounded._request(row):
                    raise ValueError("resume_typed_intent_invalid")
                key = "i:" + value["intent_id"]
                old = self.items.get(key)
                issuer = [value["request_id"], value["pass_id"], registration]
                record = {"request": deepcopy(value), "status": "registered", "answer": None,
                    "outcome_unknown": False, "billing_unknown": False,
                    "issuer_count": 1, "issuer_history": _digest(issuer), "work_id": None, "dispatch_occurrence": None}
                if old:
                    # Full issuer events remain in the authenticated archive.
                    # Keep bounded exact head metadata, never fabricate a proof link.
                    same_issuer = (old["request"]["request_id"] == value["request_id"]
                                   and old["request"]["pass_id"] == value["pass_id"]
                                   and old["request"]["registration_occurrence"] == registration)
                    if same_issuer:
                        if old["request"] != value:
                            raise ValueError("resume_original_issuer_metadata_changed")
                        record = deepcopy(old)  # Idempotent exact original registration.
                    else:
                        record = {**old, "request": deepcopy(value), "status": "registered", "answer": None, "work_id": None, "dispatch_occurrence": None,
                            "issuer_count": old["issuer_count"] + 1,
                            "issuer_history": _digest([old["issuer_history"], issuer])}
                        # Historical unresolved result/billing stays unknown.
                        # A fresh issuer does not inherit an old delivered answer.
                changes.append((key, record))
            if len({key for key, _ in changes}) != len(changes):
                raise ValueError("resume_duplicate_intent_same_batch")
            return changes
        if kind in {"intent_answered", "intent_unavailable", "intent_delivered", "intent_dispatch_intent"}:
            if (set(body) != {"intent_id", "request_id", "pass_id", "registration_occurrence", "dispatch_occurrence", "work_id", "status", "answer", "outcome_unknown", "billing_unknown"}
                    or not bounded._hex(body["intent_id"]) or type(body["outcome_unknown"]) is not bool
                    or type(body["billing_unknown"]) is not bool
                    or not bounded._text(body["request_id"], 128) or not bounded._text(body["pass_id"], 128)
                    or body["work_id"] is not None and not bounded._text(body["work_id"], 512)
                    or body["status"] not in {"dispatch_intent", "answer_saved", "delivered", "unavailable_retryable", "unavailable_terminal"}):
                raise ValueError("resume_intent_transition_shape")
            key = "i:" + body["intent_id"]
            old = self.items.get(key)
            if old is None:
                raise ValueError("resume_intent_transition_without_registration")
            if (body["request_id"] != old["request"]["request_id"]
                    or body["pass_id"] != old["request"]["pass_id"]
                    or body["registration_occurrence"] != old["request"]["registration_occurrence"]):
                raise ValueError("resume_stale_original_intent_issuer")
            if kind == "intent_dispatch_intent":
                if (body["status"] != "dispatch_intent" or body["work_id"] is None
                        or type(body["dispatch_occurrence"]) is not str
                        or re.fullmatch(r"[0-9a-f]{32}",body["dispatch_occurrence"]) is None
                        or body["outcome_unknown"] is not True or body["billing_unknown"] is not True):
                    raise ValueError("resume_actual_dispatch_intent_shape")
            elif body["work_id"] != old["work_id"] or body["dispatch_occurrence"] != old["dispatch_occurrence"]:
                raise ValueError("resume_stale_original_intent_work")
            answer = body["answer"]
            if answer is not None and (type(answer) is not dict or set(answer) != {"name", "sha256", "bytes"}
                    or not bounded._hex(answer["sha256"])
                    or answer["name"] != "knowledge-resume-answer-" + answer["sha256"] + ".json"
                    or not bounded._count(answer["bytes"]) or answer["bytes"] > 65536):
                raise ValueError("resume_answer_reference_invalid")
            if body["status"] in {"answer_saved", "delivered"} and answer is None:
                raise ValueError("resume_answer_reference_missing")
            return [(key, {**old, **{k: deepcopy(v) for k, v in body.items() if k not in {"intent_id", "request_id", "pass_id", "registration_occurrence"}}})]
        raise ValueError("resume_event_kind_unsupported")

    def commit(self, changes):
        for key, value in changes:
            if key == "@segment":
                self.segment, self.namespace = value["segment"], value["namespace"]
                self.configuration = value["configuration"]
                self.accounting_sequence = value["accounting_sequence"]
            elif key == "@accounting":
                self.accounting_sequence = value
            else:
                prefix = _prefix(key)
                bucket = self.buckets.setdefault(prefix, set())
                if key not in self.items and (len(self.items) >= MAX_ITEMS or len(bucket) >= MAX_BUCKET_ITEMS):
                    self.coverage_unknown.add(prefix)
                    if key.startswith("i:"):
                        # A dropped intent may later acquire unresolved work.
                        # Its logical-key hash need not share the unit-key hash.
                        # Conservatively refuse that UNIT partition too, so a
                        # restart cannot automatically wire the same occurrence
                        # merely because the lost intent record is unavailable.
                        request=value["request"]
                        unit_key=_key("u",[request["file"],request["function"],request["line_start"]])
                        self.coverage_unknown.add(_prefix(unit_key))
                    if key.startswith(("b:", "q:")):
                        # A lost replay index can never restore a zero floor or
                        # permit reuse of this recorded unit/packet relation.
                        self.coverage_unknown.add(_prefix(_key("u", value["unit"])))
                        self.coverage_unknown.add(_prefix("b:" + value["packet_id"]))
                        self.coverage_unknown.add(_prefix(_key("q", [value["unit"], value["round"]])))
                    # Event stays durable. Explicit backlog coverage, not empty state.
                    continue
                self.items[key] = value
                bucket.add(key)
                self.dirty.add(prefix)


def _names(out_dir, attempt, custody=None):
    expression = re.compile(r"\.knowledge-resume-" + re.escape(attempt) + r"\.delta\.([0-9]{6})\.jsonl")
    indexed = {}
    scanned = 0
    for entry in os.scandir(out_dir):
        scanned += 1
        if scanned > 20000:
            raise ValueError("resume_directory_budget")
        match = expression.fullmatch(entry.name)
        if match:
            number = int(match[1])
            if number < 1 or number > MAX_SHARDS or number in indexed:
                raise ValueError("resume_shard_number_invalid")
            indexed[number] = entry.name
    for name, reference in (custody or {}).items():
        match = expression.fullmatch(name)
        if match is None:
            raise ValueError("resume_custody_source_identity")
        number = int(match[1])
        if number not in indexed:
            indexed[number] = name
    if indexed and sorted(indexed) != list(range(1, max(indexed) + 1)):
        raise ValueError("resume_shard_gap")
    return indexed


def replay(out_dir: Path, identity: dict, *, deadline_monotonic: float, required_tip=None) -> Replay:
    """Strict bounded streaming MAC/sequence/parent replay; never skips bad suffix.

    An event is written first and its central row second. A stop between the
    two leaves one complete, signed event more than the central rows know. No
    call was admitted for it yet, so its missing row is written here. Every
    other difference stays refused.
    """
    from core.coverage import journal_mac
    from core.source import open_regular_beneath

    out_dir = Path(out_dir)
    state, sequence, digest, total, rows = ResumeState(), 0, None, 0, 0
    before_last: tuple[int, str | None] = (0, None)
    binding = journal_mac.audit_log_run_binding(out_dir)
    _, custody = _root_anchors(out_dir, identity, deadline_monotonic)
    frontier = _latest_frontier(out_dir, identity, deadline_monotonic)
    names = _names(out_dir, identity["attempt_id"], custody)
    last_version = None
    active_bytes = 0
    required_seen = required_tip is None or required_tip == [0, None]
    fields = {"action", "schema_version", "identity", "segment", "namespace", "run_binding",
        "sequence", "parent_digest", "kind", "body", "execution_authority", "source_verified", journal_mac.TOKEN_KEY}
    for number, name in sorted(names.items()):
        storage._deadline(deadline_monotonic)
        stream = open_regular_beneath(out_dir, name, "rb")
        archived = stream is None
        reference = custody.get(name) if archived else None
        if archived:
            if reference is None:
                raise ValueError("resume_shard_unreadable")
            stream = _open_verified_archive(out_dir, reference, identity, deadline_monotonic)
        with storage._owned_close(stream, lambda value: value.close()):
            before = os.fstat(stream.fileno())  # type: ignore[union-attr]  # archived selects the non-None verified stream.
            source_size = reference["source_bytes"] if archived else before.st_size  # type: ignore[index]  # archived implies the checked reference.
            if not archived:
                active_bytes += source_size
                if active_bytes > MAX_TRAIL_BYTES:
                    raise ValueError("resume_active_trail_byte_budget")
            if source_size > ROLL_BYTES + storage.MAX_EVENT_BYTES:
                raise ValueError("resume_shard_byte_budget")
            total += source_size
            if total > 1024 * 1024 * 1024:
                raise ValueError("resume_recovery_total_byte_budget")
            remaining = source_size
            while remaining:
                storage._deadline(deadline_monotonic)
                raw = stream.readline(min(remaining, storage.MAX_EVENT_BYTES + 1))  # type: ignore[union-attr]  # archived selects the non-None verified stream.
                if not raw or len(raw) > storage.MAX_EVENT_BYTES or not raw.endswith(b"\n") or not raw.strip():
                    raise ValueError("resume_truncated_or_oversize_event")
                remaining -= len(raw)
                rows += 1
                if rows > MAX_ROWS:
                    raise ValueError("resume_event_count_budget")
                row = _json(raw, storage.MAX_EVENT_BYTES)
                if (type(row) is not dict or set(row) != fields or row["action"] != _ACTION
                        or type(row["schema_version"]) is not int or row["schema_version"] != 1
                        or row["identity"] != _identity(identity) or row["run_binding"] != binding
                        or row["execution_authority"] is not False or row["source_verified"] is not False
                        or type(row["sequence"]) is not int or row["sequence"] != sequence + 1
                        or row["parent_digest"] != digest
                        or not journal_mac.verify_audit_log_row(row, row[journal_mac.TOKEN_KEY], binding)):
                    raise ValueError("resume_event_mac_identity_or_chain_invalid")
                if row["kind"] == "segment_started":
                    if row["body"].get("segment") != row["segment"] or row["body"].get("namespace") != row["namespace"]:
                        raise ValueError("resume_segment_header_mismatch")
                elif row["segment"] != state.segment or row["namespace"] != state.namespace:
                    raise ValueError("resume_event_foreign_generation")
                if type(row["segment"]) is not int or row["segment"] > identity["segment"]:
                    raise ValueError("resume_future_lifecycle_segment")
                changes = state.stage(row["kind"], row["body"])
                if row["kind"] == "intent_registered" and any(value["registration_occurrence"] !=
                        [row["namespace"],row["sequence"]] for value in row["body"]["requests"]):
                    raise ValueError("resume_registration_occurrence_header_mismatch")
                state.commit(changes)
                before_last = (sequence, digest)
                sequence, digest = row["sequence"], _sha(raw)
                if required_tip is not None and sequence == required_tip[0]:
                    if digest != required_tip[1]:
                        raise ValueError("resume_root_event_tip_fork")
                    required_seen = True
            after = os.fstat(stream.fileno())  # type: ignore[union-attr]  # archived selects the non-None verified stream.
        named = open_regular_beneath(out_dir, reference["archive_name"] if archived else name, "rb")  # type: ignore[index]  # archived implies the checked reference.
        if named is None:
            raise ValueError("resume_shard_name_changed")
        with storage._owned_close(named, lambda value: value.close()):
            if storage._version(before) != storage._version(after) or storage._version(os.fstat(named.fileno())) != storage._version(after):
                raise ValueError("resume_shard_changed_during_replay")
        if archived:
            if sequence != reference["last_seq"] or digest != reference["last_digest"]:  # type: ignore[index]  # archived implies the checked reference.
                raise ValueError("resume_archive_replayed_tip_mismatch")
            last_version = None
        else:
            last_version = storage._version(after)
    known = frontier["tip"] if frontier is not None else [0, None]
    unfinished = sequence != 0 and known == list(before_last)
    if known != [sequence, digest] and not unfinished:
        raise ValueError("resume_frontier_wal_completeness_unknown")
    if names and archived:
        raise ValueError("resume_latest_active_shard_missing")
    if not required_seen:
        raise ValueError("resume_root_event_tip_missing")
    if unfinished:
        _commit_frontier(out_dir, {**identity, "segment": state.segment}, storage.Cursor(*before_last, None),
                         storage.Cursor(sequence, digest, None), state.namespace, deadline_monotonic)
    return Replay(state, sequence, digest, max(names) if names else 1,
                  storage.Cursor(sequence, digest, last_version), active_bytes,
                  tuple("resume_partition_coverage_unknown:" + p for p in sorted(state.coverage_unknown)))


class PartitionSnapshots:
    """Dirty-prefix snapshots; no change to Stage2's64commit or accounting schema."""
    def __init__(self, out_dir, identity):
        self.out_dir, self.identity = Path(out_dir), _identity(identity)
        self.pages = {}
        self.watermarks = {}
        self.previous_root = None
        self.generation = 0

    def prepare(self, state, tip):
        # Root index is bounded256prefixes; each dirty bucket bounded4096items.
        proposed = deepcopy(self.pages)
        watermarks = dict(self.watermarks)
        for prefix in sorted(state.dirty):
            if prefix in state.coverage_unknown:
                continue
            records = [[key, state.items[key]] for key in sorted(state.buckets.get(prefix, ()))]
            refs = []
            for offset in range(0, len(records), 64):
                page = {"schema_version": 1, "identity": self.identity, "prefix": prefix,
                    "records": records[offset:offset + 64]}
                ref = _immutable(self.out_dir, "knowledge-resume-page-", page, MAX_PAGE_BYTES)
                ref.update({"first": page["records"][0][0], "last": page["records"][-1][0],
                            "count": len(page["records"])})
                refs.append(ref)
            proposed[prefix] = refs
            watermarks[prefix] = tip[0]
        root = {"schema_version": 1, "identity": self.identity, "generation": self.generation + 1,
            "previous_root": self.previous_root, "event_tip": list(tip),
            "segment": state.segment, "namespace": state.namespace,
            "configuration": state.configuration, "accounting_sequence": state.accounting_sequence,
            "partitions": {prefix: {"pages": refs, "through": watermarks[prefix]}
                for prefix, refs in sorted(proposed.items())},
            "coverage_unknown": sorted(state.coverage_unknown)}
        return root, _immutable(self.out_dir, "knowledge-resume-root-", root, MAX_ROOT_BYTES)

    def activate_after_real_anchor(self, root, root_ref):
        # Caller must have appended+read back a real central root anchor first.
        # This method is not itself an authentication/admission boundary.
        self.pages = {p: value["pages"] for p, value in root["partitions"].items()}
        self.watermarks = {p: value["through"] for p, value in root["partitions"].items()}
        self.previous_root, self.generation = root_ref["sha256"], root["generation"]

    @staticmethod
    def load_pages(out_dir, root, identity):
        _validate_root_shape(root, identity)
        state = ResumeState()
        state.segment, state.namespace = root["segment"], root["namespace"]
        state.configuration, state.accounting_sequence = root["configuration"], root["accounting_sequence"]
        for prefix, metadata in sorted(root["partitions"].items()):
            try:
                if (type(metadata) is not dict or set(metadata) != {"pages", "through"}
                        or type(metadata["pages"]) is not list or len(metadata["pages"]) > 64
                        or type(metadata["through"]) is not int or not 0 <= metadata["through"] <= root["event_tip"][0]):
                    raise ValueError("resume_partition_shape")
                previous = None
                for page_ref in metadata["pages"]:
                    if (type(page_ref) is not dict or set(page_ref) != {"name", "sha256", "bytes", "first", "last", "count"}
                            or not bounded._hex(page_ref["sha256"])
                            or type(page_ref["bytes"]) is not int or not 0 < page_ref["bytes"] <= MAX_PAGE_BYTES
                            or type(page_ref["count"]) is not int or not 1 <= page_ref["count"] <= 64
                            or page_ref["name"] != "knowledge-resume-page-" + page_ref["sha256"] + ".json"):
                        raise ValueError("resume_page_name")
                    raw = _read(out_dir, page_ref["name"], MAX_PAGE_BYTES)
                    if len(raw) != page_ref["bytes"] or _sha(raw) != page_ref["sha256"]:
                        raise ValueError("resume_page_bytes")
                    page = _json(raw, MAX_PAGE_BYTES)
                    if page["identity"] != _identity(identity) or page["prefix"] != prefix or len(page["records"]) != page_ref["count"]:
                        raise ValueError("resume_page_scope")
                    if (set(page) != {"schema_version", "identity", "prefix", "records"}
                            or type(page["schema_version"]) is not int or page["schema_version"] != 1
                            or not page["records"] or page_ref["first"] != page["records"][0][0]
                            or page_ref["last"] != page["records"][-1][0]):
                        raise ValueError("resume_page_closed_shape")
                    for key, value in page["records"]:
                        _validate_stored_record(key, value)
                        if _prefix(key) != prefix or previous is not None and key <= previous or key in state.items:
                            raise ValueError("resume_page_order_or_coverage")
                        previous = key
                        state.items[key] = value
                        state.buckets.setdefault(prefix, set()).add(key)
            except (OSError, ValueError, KeyError, TypeError):
                # A partial page set is never a partial floor with a false zero.
                for key in state.buckets.pop(prefix, ()):
                    state.items.pop(key, None)
                state.coverage_unknown.add(prefix)
        state.coverage_unknown.update(root["coverage_unknown"])
        state.dirty.clear()
        return state


def _validate_root_shape(root, identity):
    fields = {"schema_version", "identity", "generation", "previous_root", "event_tip",
              "segment", "namespace", "configuration", "accounting_sequence", "partitions", "coverage_unknown"}
    if (type(root) is not dict or set(root) != fields or type(root["schema_version"]) is not int
            or root["schema_version"] != 1 or root["identity"] != _identity(identity)
            or type(root["generation"]) is not int or root["generation"] < 1
            or type(root["segment"]) is not int or not 1 <= root["segment"] <= identity["segment"]
            or not bounded._hex(root["configuration"])
            or type(root["namespace"]) is not str or re.fullmatch(r"[0-9a-f]{32}", root["namespace"]) is None
            or type(root["accounting_sequence"]) is not int or root["accounting_sequence"] < 0):
        raise ValueError("resume_root_closed_shape")
    if ((root["generation"] == 1 and root["previous_root"] is not None)
            or (root["generation"] > 1 and not bounded._hex(root["previous_root"]))):
        raise ValueError("resume_root_parent_shape")
    tip = root["event_tip"]
    if (type(tip) is not list or len(tip) != 2 or type(tip[0]) is not int or tip[0] < 1
            or not bounded._hex(tip[1])):
        raise ValueError("resume_root_tip_shape")
    if (type(root["partitions"]) is not dict or len(root["partitions"]) > 256
            or any(type(p) is not str or re.fullmatch(r"[0-9a-f]{2}", p) is None for p in root["partitions"])
            or type(root["coverage_unknown"]) is not list or len(root["coverage_unknown"]) > 256
            or any(type(p) is not str or re.fullmatch(r"[0-9a-f]{2}", p) is None for p in root["coverage_unknown"])
            or len(set(root["coverage_unknown"])) != len(root["coverage_unknown"])):
        raise ValueError("resume_root_partition_budget")


def _validate_stored_record(key, value):
    if type(key) is not str or type(value) is not dict:
        raise ValueError("resume_stored_record_shape")
    fresh = ResumeState()
    if key.startswith("u:"):
        fresh._validate_units([value])
        if key != _key("u", list(_unit(value["unit"]))):
            raise ValueError("resume_stored_unit_key_mismatch")
    elif key.startswith(("b:", "q:")):
        _binary_round_body(value)
        expected = ("b:" + value["packet_id"] if key.startswith("b:")
                    else _key("q", [value["unit"], value["round"]]))
        if key != expected:
            raise ValueError("resume_stored_binary_round_key_mismatch")

    elif key.startswith("j:"):
        fresh.stage("consumption_reserved", {"units": [], "jobs": [value],
                    "work_id": None, "accounting_sequence": 0})
        if key != _key("j", value["lineage"]):
            raise ValueError("resume_stored_job_key_mismatch")
    elif key.startswith("i:"):
        if (set(value) != {"request", "status", "answer", "outcome_unknown", "billing_unknown",
                           "issuer_count", "issuer_history", "work_id", "dispatch_occurrence"}
                or not bounded._count(value["issuer_count"]) or value["issuer_count"] < 1
                or not bounded._hex(value["issuer_history"])):
            raise ValueError("resume_stored_intent_shape")
        changes = fresh.stage("intent_registered", {"requests": [value["request"]]})
        fresh.commit(changes)
        if key != "i:" + value["request"]["intent_id"]:
            raise ValueError("resume_stored_intent_key_mismatch")
        if value["status"] != "registered":
            if value["work_id"] is not None:
                fresh.commit(fresh.stage("intent_dispatch_intent", {"intent_id": value["request"]["intent_id"],
                    "request_id": value["request"]["request_id"], "pass_id": value["request"]["pass_id"],
                    "registration_occurrence": value["request"]["registration_occurrence"],
                    "dispatch_occurrence": value["dispatch_occurrence"], "work_id": value["work_id"], "status": "dispatch_intent", "answer": None,
                    "outcome_unknown": True, "billing_unknown": True}))
            fresh.stage("intent_dispatch_intent" if value["status"] == "dispatch_intent" else "intent_answered", {"intent_id": value["request"]["intent_id"],
                "request_id": value["request"]["request_id"], "pass_id": value["request"]["pass_id"],
                "registration_occurrence": value["request"]["registration_occurrence"],
                "dispatch_occurrence": value["dispatch_occurrence"], "work_id": value["work_id"], "status": value["status"], "answer": value["answer"],
                "outcome_unknown": value["outcome_unknown"], "billing_unknown": value["billing_unknown"]})
        elif value["answer"] is not None or value["work_id"] is not None or value["dispatch_occurrence"] is not None or type(value["outcome_unknown"]) is not bool or type(value["billing_unknown"]) is not bool:
            raise ValueError("resume_stored_initial_intent_invalid")
    else:
        raise ValueError("resume_stored_record_kind")


def _real_owner(config):
    from .run_lock import original_process_run_lock, run_lock_path
    owner = original_process_run_lock(run_lock_path(Path(config.out_dir)))
    if owner is None:
        raise ValueError("resume_original_process_start_owner_unavailable")
    return owner


def _scope_stamp(scope):
    from .knowledge_calls import _Scope
    if (type(scope) is not _Scope
            or scope.work_id is not None and not bounded._text(scope.work_id,512)
            or type(scope.beneficiaries) is not tuple or len(scope.beneficiaries)>bounded.MAX_REQUESTS
            or any(not bounded._text(value,512) for value in scope.beneficiaries)
            or type(scope.invocation_id) is not str or len(scope.invocation_id)!=32
            or any(c not in "0123456789abcdef" for c in scope.invocation_id)):
        raise ValueError("resume_original_scope_data_invalid")
    if scope.preparation_validity is not None and not callable(scope.preparation_validity):
        raise ValueError("resume_original_scope_preparation_callback_invalid")
    return (scope.work_id,scope.beneficiaries,scope.admit,scope.validity,scope.invocation_id,
            scope.preparation_validity)


def _scope_unchanged(scope,stamp):
    if type(stamp) is not tuple or len(stamp) != 6:
        return False
    try:current=_scope_stamp(scope)
    except ValueError:return False
    return (current[0]==stamp[0] and current[1]==stamp[1]
        and current[2] is stamp[2] and current[3] is stamp[3] and current[4]==stamp[4]
        and current[5] is stamp[5])


@dataclass(frozen=True, eq=False, repr=False)
class _PendingUnitDebit:
    controller: object
    key: tuple
    issued: object
    scope: object
    scope_stamp: tuple
    before: int
    receipt: storage.Cursor
    purpose: str | None
    method: str | None
    policy: object
    policy_limit: int
    cycle: object
    cycle_limits: tuple | None


def _describe(error):
    """A short cause for the operator: no paths and no record contents."""
    if re.fullmatch(r"resume_[a-z0-9_]{1,100}", str(error)):
        unsigned = " (a record could not be signed or checked)" if "_mac_unavailable" in str(error) else ""
        return str(error) + unsigned
    if isinstance(error, OSError) and error.strerror:
        return str(error.strerror)
    return "" if error is None else type(error).__name__


class OriginalJournal:
    """One fresh original runtime's event writer, never deserialized from history."""
    def __init__(self, seal, runtime, config, identity, loaded, owner):
        if seal is not _SEAL:
            raise TypeError("original journal factory required")
        from .knowledge_resume_normal import _FULL_POLICY_DOMAIN, _CORE_POLICY_DOMAIN
        domain = getattr(config, "_knowledge_checkpoint_policy", _FULL_POLICY_DOMAIN)
        if type(domain) is not str or domain not in {_FULL_POLICY_DOMAIN, _CORE_POLICY_DOMAIN}:
            raise ValueError("resume_checkpoint_policy_domain_unavailable")
        self._policy_domain = domain  # Fresh policy selection only, never restored authority.
        self.runtime, self.config, self.identity = ref(runtime), config, identity
        self.owner, self.pid = owner, os.getpid()
        self.namespace = runtime._foundation_namespace
        self.state, self.cursor, self.shard = loaded.state, loaded.cursor, loaded.shard
        self.bytes = loaded.bytes_read
        self._lock = RLock()
        self._turns = local()
        self._unit_locks = {}
        self._pending_unit_debits = {}
        self._committed_unit_debits = {}
        self._stopped, self.stop_cause = False, ""
        self._events_since_root = 0
        self._bytes_at_root = loaded.bytes_read
        self.snapshots = PartitionSnapshots(config.out_dir, identity)

    @property
    def _poisoned(self):
        """No further model call is admitted, because a record could not be written."""
        return self._stopped

    @_poisoned.setter
    def _poisoned(self, value):
        if value and not self._stopped:  # Later failures only follow from the first.
            self.stop_cause = _describe(sys.exc_info()[1])
        self._stopped = value

    def _current(self):
        runtime = self.runtime()
        domain = getattr(self.config, "_knowledge_checkpoint_policy", "full-v1")
        if type(domain) is not str or domain != self._policy_domain:
            raise ValueError("resume_checkpoint_policy_domain_changed")
        if (runtime is None or self.pid != os.getpid() or _real_owner(self.config) is not self.owner
                or runtime._foundation_namespace != self.namespace or runtime._accounting_config is not self.config
                or _CONTROLLERS.get(runtime) is not self):
            raise ValueError("resume_original_writer_lifetime_changed")
        return runtime

    def _filename(self):
        return ".knowledge-resume-" + self.identity["attempt_id"] + ".delta.%06d.jsonl" % self.shard

    @contextmanager
    def write_turn(self, deadline):
        """Hold this journal, then the launch mutex, for one write; yields its deadline.

        Lock order: the launch mutex is always taken last. Every signature takes
        it, whatever its caller holds, so code that holds the mutex must not wait
        for a lock under which rows are signed. Use this for each write that signs
        a row, keep other work out of it, and never take the mutex first.

        Rows are signed beside running tools, but a launch that must run alone
        holds the mutex for minutes. The deadline bounds the write and not the
        wait before it. Otherwise a long wait would count as failed storage, after
        which this journal admits no further model call. One deadline may serve
        several writes of a thread, so the time waited so far is kept for it.
        """
        from core.security import mac_key
        turns = self._turns
        if getattr(turns, "active", False):  # Nested: both are held, *deadline* is adjusted.
            yield deadline
            return
        waited = turns.waited if getattr(turns, "deadline", None) == deadline else 0.0
        begun = time.monotonic()
        with self._lock, mac_key._NORMAL_DENIAL_LOCK:
            turns.deadline, turns.waited = deadline, waited + (time.monotonic() - begun)
            turns.active = True
            try:
                yield deadline + turns.waited
            finally:
                turns.active = False

    def _append(self, kind, body, deadline):
        with self.write_turn(deadline) as deadline:
            self._current()
            if self._poisoned:
                raise ValueError("resume_new_admission_storage_uncertain")
            changes = self.state.stage(kind, body)  # Pure validation before any mutation or I/O.
            if kind == "intent_registered" and any(value["registration_occurrence"] !=
                    [self.namespace,self.cursor.sequence+1] for value in body["requests"]):
                raise ValueError("resume_registration_occurrence_header_mismatch")
            if self.bytes > MAX_TRAIL_BYTES - storage.MAX_EVENT_BYTES:
                raise ValueError("resume_compaction_required_before_new_admission")
            if self.cursor.file_version is not None and self.cursor.file_version[2] >= ROLL_BYTES:
                self.shard += 1
                if self.shard > MAX_SHARDS:
                    raise ValueError("resume_shard_budget")
                self.cursor = storage.Cursor(self.cursor.sequence, self.cursor.digest, None)
            try:
                next_cursor = storage.append_authenticated_data_event(Path(self.config.out_dir), self._filename(),
                    cursor=self.cursor, identity=self.identity, namespace=self.namespace,
                    kind=kind, body=body, deadline_monotonic=deadline)
            except BaseException:
                self._poisoned = True  # Future metadata admissions only; existing A receipts untouched.
                raise
            try:
                # A separate durable central frontier detects valid newline WAL
                # suffix loss before any counter CAS or provider admission.
                _commit_frontier(Path(self.config.out_dir), self.identity, self.cursor,
                    next_cursor, self.namespace, deadline)
                before_size = self.cursor.file_version[2] if self.cursor.file_version else 0
                self.bytes += next_cursor.file_version[2] - before_size
                self.cursor = next_cursor
                self.state.commit(changes)
                self._events_since_root += 1
                self._current()
                return next_cursor
            except BaseException:
                # Durable bytes are NEVER rewound. New admission stops after
                # any frontier/fold/current-owner/cancellation failure.
                self._poisoned = True
                raise

    @classmethod
    def from_original_runtime(cls, runtime, config, *, configuration_fingerprint, deadline_monotonic):
        from .knowledge_runtime import AuditKnowledgeRuntime
        from .attempt_reservations import AttemptReservations
        from core.run.metadata import load_run_metadata
        from core.run.report_identity import valid_identity

        if type(runtime) is not AuditKnowledgeRuntime or runtime._accounting_config is not config:
            raise ValueError("resume_original_runtime_unavailable")
        owner = _real_owner(config)
        metadata = load_run_metadata(Path(config.out_dir))
        identity = metadata.get("reporting_identity") if type(metadata) is dict else None
        if not valid_identity(identity) or not bounded._hex(configuration_fingerprint):
            raise ValueError("resume_real_lifecycle_identity_unavailable")
        store = getattr(config.llm_budget_client, "_attempt_reservation_store", None)
        if type(store) is not AttemptReservations or store.gap or store.open_calls():
            raise ValueError("resume_latest_real_accounting_unavailable")
        anchor, custody = _root_anchors(Path(config.out_dir), identity, deadline_monotonic)
        root = _load_root(Path(config.out_dir), anchor, identity) if anchor is not None else None
        loaded = replay(Path(config.out_dir), identity, deadline_monotonic=deadline_monotonic,
            required_tip=anchor["event_tip"] if anchor is not None else None)
        if loaded.sequence and (loaded.state.configuration != configuration_fingerprint
                or loaded.state.segment >= identity["segment"] or loaded.state.accounting_sequence > store._sequence):
            raise ValueError("resume_current_config_segment_or_accounting_mismatch")
        # Validate every historical row and construct only fresh same-family
        # counter containers BEFORE mutating or registering this runtime.
        calls, rounds, unknown = {}, {}, set()
        capped_ledger = runtime._study_jobs
        ledger = capped_ledger if capped_ledger is not None else runtime._ordinary_dispatch_custody
        staged_ledger = None
        for key, value in loaded.state.items.items():
            _validate_stored_record(key, value)
            if key.startswith("u:"):
                unit = _unit(value["unit"])
                calls[unit], rounds[unit] = value["calls"], value["rounds"]
                if value["unknown"]:
                    unknown.add(unit)
            elif key.startswith("j:"):
                if ledger is None or ledger._closed or ledger._jobs or ledger._leases:
                    raise ValueError("resume_actual_pristine_study_ledger_missing")
                if staged_ledger is None:
                    staged_ledger = (type(ledger)(ledger.job_call_limit) if capped_ledger is not None
                                     else type(ledger)())
                staged_ledger.consume_historical_floor(lineage=value["lineage"],
                    generation=value["generation"], spent=value["spent"], accounting_unknown=value["unknown"])
        with runtime._lock, _REGISTRY_LOCK:
            if (not isinstance(getattr(runtime, "_resumed_round_floors", None), dict)
                    or runtime in _CONTROLLERS or runtime._calls or runtime._cycles or runtime._active or runtime._busy
                    or runtime._closed or runtime._study_jobs is not capped_ledger
                    or (capped_ledger is None and runtime._ordinary_dispatch_custody is not ledger)):
                raise ValueError("resume_original_runtime_already_started")
            controller = cls(_SEAL, runtime, config, identity, loaded, owner)
            if root is not None:
                controller.snapshots.activate_after_real_anchor(root, anchor["root"])
            try:
                runtime._calls, runtime._resumed_round_floors, runtime._unknown_calls = calls, rounds, unknown
                if staged_ledger is not None:
                    if capped_ledger is not None:
                        runtime._study_jobs = staged_ledger
                    else:
                        runtime._ordinary_dispatch_custody = staged_ledger
                _CONTROLLERS[runtime] = controller
            except BaseException:
                runtime._closed = True
                controller._poisoned = True
                _CONTROLLERS.pop(runtime, None)
                raise
        try:
            controller._append("segment_started", {"segment": identity["segment"], "namespace": controller.namespace,
                "configuration": configuration_fingerprint, "accounting_sequence": store._sequence}, deadline_monotonic)
            return controller
        except BaseException:
            # This fresh runtime never escaped. It must not become a fallback
            # zero-counter owner after a partially committed factory attempt.
            with runtime._lock, _REGISTRY_LOCK:
                runtime._closed = True
                controller._poisoned = True
                _CONTROLLERS.pop(runtime, None)
            raise

    def metadata_gate(self,key):
        """Bounded lookup only; never wait on a gate while controller is held."""
        with self._lock:
            value=self._unit_locks.get(key)
            if value is None:
                if len(self._unit_locks)>=MAX_ITEMS:
                    raise ValueError("resume_metadata_gate_budget")
                value=RLock();self._unit_locks[key]=value
            return value

    def prepare_unit_debit(self, key, *, deadline_monotonic, purpose=None, method=None):
        """Conservative WAL reservation only; original owner commits privately."""
        if ((purpose is not None and (type(purpose) is not str or len(purpose)>256))
                or (method is not None and (type(method) is not str or len(method)>64))):
            raise ValueError("resume_original_call_labels_invalid")
        runtime=self.runtime()
        if runtime is None:raise ValueError("resume_original_runtime_retired")
        from .knowledge_resume_runtime_hooks import checkpoint_preflight_unlocked
        checkpoint_preflight_unlocked(runtime)
        self._current();key=_unit(key)
        gate=self.metadata_gate(key)
        with gate:
            from .knowledge_calls import _current
            with runtime._lock:
                issued=runtime._unit_invocation.get();scope=_current.get()
                if (issued is None or runtime._issued_unit_leases.get(id(issued.lease)) is not issued
                        or issued.runtime is not runtime or issued.namespace!=self.namespace
                        or issued.registry is not runtime._assessment_owners
                        or runtime._unit_lease.get() is not issued.lease
                        or issued.lease.key!=key or issued.retired.is_set() or issued.lease.closed.is_set()
                        or scope is None or scope.closed.is_set() or runtime._closed or key in runtime._unknown_calls):
                    raise ValueError("resume_original_unit_invocation_unavailable")
                stamp=_scope_stamp(scope)
                before=runtime._calls.get(key,0);floor=self.state.floor(key)
                if type(before) is not int or before<0:
                    raise ValueError("resume_original_counter_invalid")
                if before<floor["calls"]:
                    raise ValueError("resume_original_counter_below_floor")
                if len(self._pending_unit_debits)+len(self._committed_unit_debits)>=MAX_ITEMS:
                    raise ValueError("resume_pending_debit_metadata_budget")
                cycle=runtime._cycles.get(key)
                policy=runtime._policy
                policy_limit=policy["max_model_calls"]
                cycle_limits=(cycle.max_model_calls,cycle.max_continuations,cycle.deadline) if cycle is not None else None
                limit=cycle.max_model_calls if cycle else policy_limit
                if before>=limit or time.monotonic()>=runtime.deadline:return None
                effect={"unit":list(key),"calls":before+1,"rounds":floor["rounds"],"unknown":False}
            store=self.config.llm_budget_client._attempt_reservation_store
            receipt=self._append("consumption_reserved",{"units":[effect],"jobs":[],
                "work_id":stamp[0],"accounting_sequence":store._sequence},deadline_monotonic)
            self._current()  # PID/run handle and accounting config after I/O; no semantic lock.
            with runtime._lock:
                if (type(runtime._calls.get(key,0)) is not int or runtime._calls.get(key,0)<0
                        or runtime._calls.get(key,0)!=before or runtime._unit_invocation.get() is not issued
                        or runtime._issued_unit_leases.get(id(issued.lease)) is not issued
                        or issued.retired.is_set() or issued.lease.closed.is_set() or _current.get() is not scope
                        or scope.closed.is_set() or not _scope_unchanged(scope,stamp)
                        or key in runtime._unknown_calls
                        or runtime._policy is not policy or runtime._policy["max_model_calls"]!=policy_limit
                        or runtime._cycles.get(key) is not cycle
                        or cycle is not None and (cycle.max_model_calls,cycle.max_continuations,cycle.deadline)!=cycle_limits
                        or before >= (cycle.max_model_calls if cycle is not None else runtime._policy["max_model_calls"])
                        or runtime._closed or time.monotonic()>=runtime.deadline):
                    runtime._unknown_calls.add(key)
                    return None
                pending=_PendingUnitDebit(self,key,issued,scope,stamp,before,receipt,purpose,method,
                    policy,policy_limit,cycle,cycle_limits)
                self._pending_unit_debits[id(pending)]=pending
                return pending

    def commit_unit_debit(self, pending):
        """Pure original private counter CAS; no filesystem/gate/controller wait.

        Caller retains its ORIGINAL run/registry/window/panel owner barriers.
        Constructor or serialized pending data never grants this registry slot.
        """
        runtime=self.runtime()
        if runtime is None:return None
        from .knowledge_calls import _current
        with runtime._lock:
            original=self._pending_unit_debits.get(id(pending))
            if original is not pending:return None
            del self._pending_unit_debits[id(pending)]  # Burn before any commit.
            key=pending.key;issued=pending.issued
            if (self.pid!=os.getpid() or not self.owner.held or self.owner._origin_pid!=os.getpid()
                    or _CONTROLLERS.get(runtime) is not self
                    or runtime._foundation_namespace!=self.namespace or runtime._accounting_config is not self.config
                    or runtime._unit_invocation.get() is not issued
                    or runtime._issued_unit_leases.get(id(issued.lease)) is not issued
                    or issued.runtime is not runtime or issued.namespace!=self.namespace
                    or issued.registry is not runtime._assessment_owners or not issued.registry.active
                    or runtime._unit_lease.get() is not issued.lease
                    or issued.retired.is_set() or issued.lease.closed.is_set()
                    or _current.get() is not pending.scope or pending.scope.closed.is_set()
                    or not _scope_unchanged(pending.scope,pending.scope_stamp)
                    or key in runtime._unknown_calls
                    or runtime._policy is not pending.policy
                    or runtime._policy["max_model_calls"]!=pending.policy_limit
                    or runtime._cycles.get(key) is not pending.cycle
                    or pending.cycle is not None and (
                        pending.cycle.max_model_calls,pending.cycle.max_continuations,pending.cycle.deadline)!=pending.cycle_limits
                    or pending.before >= (pending.cycle.max_model_calls if pending.cycle is not None
                                          else runtime._policy["max_model_calls"])
                    or type(runtime._calls.get(key,0)) is not int or runtime._calls.get(key,0)<0
                    or runtime._calls.get(key,0)!=pending.before or runtime._closed
                    or time.monotonic()>=runtime.deadline):
                runtime._unknown_calls.add(key)
                return None
            runtime._calls[key]=pending.before+1
            self._committed_unit_debits[id(pending)]=pending
            return pending.receipt  # Own accepted immutable Cursor, never later global tip.

    def consume_unit_receipt(self,pending,receipt):
        """Burn exact current original private-CAS receipt before DATA callbacks."""
        runtime=self.runtime()
        if runtime is None:return False
        from .knowledge_calls import _current
        with runtime._lock:
            if (self._committed_unit_debits.get(id(pending)) is not pending
                    or pending.receipt is not receipt):return False
            del self._committed_unit_debits[id(pending)]
            return (not runtime._closed and self.owner.held and self.pid==os.getpid()
                and runtime._unit_invocation.get() is pending.issued
                and runtime._issued_unit_leases.get(id(pending.issued.lease)) is pending.issued
                and not pending.issued.retired.is_set() and not pending.issued.lease.closed.is_set()
                and _current.get() is pending.scope and not pending.scope.closed.is_set()
                and _scope_unchanged(pending.scope,pending.scope_stamp))

    def abandon_unit_debit(self, pending):
        runtime=self.runtime()
        if runtime is None:return
        with runtime._lock:
            abandoned=False
            if self._pending_unit_debits.get(id(pending)) is pending:
                del self._pending_unit_debits[id(pending)];abandoned=True
            if self._committed_unit_debits.get(id(pending)) is pending:
                del self._committed_unit_debits[id(pending)];abandoned=True
            if abandoned:runtime._unknown_calls.add(pending.key)

    def reserve_unit_with_receipt(self, key, *, deadline_monotonic):
        pending=self.prepare_unit_debit(key,deadline_monotonic=deadline_monotonic)
        if pending is None:return None
        try:
            receipt=self.commit_unit_debit(pending)
            if receipt is not None and self.consume_unit_receipt(pending,receipt):return receipt
            return None
        finally:pending.issued.runtime._retire_client_debit(pending)

    def reserve_unit(self, key, *, deadline_monotonic):
        return self.reserve_unit_with_receipt(key,deadline_monotonic=deadline_monotonic) is not None



    def compact(self, *, deadline_monotonic, force=False):
        """Bounded dirty pages then a real root anchor; old events remain until custody."""
        from core.coverage import journal_mac
        _runtime = self._current()
        with self.write_turn(deadline_monotonic) as deadline_monotonic:
            if (not force and self._events_since_root < max(128, len(self.state.items))
                    and self.bytes - self._bytes_at_root < 16 * 1024 * 1024):
                return None
            if self._poisoned:
                raise ValueError("resume_compaction_storage_uncertain")
            root, reference = self.snapshots.prepare(self.state,
                (self.cursor.sequence, self.cursor.digest))
            # Independently re-open every referenced page before publishing the anchor.
            checked = PartitionSnapshots.load_pages(Path(self.config.out_dir), root, self.identity)
            if checked.coverage_unknown != self.state.coverage_unknown:
                raise ValueError("resume_compaction_page_coverage_unavailable")
            for key, value in self.state.items.items():
                if _prefix(key) not in checked.coverage_unknown and checked.items.get(key) != value:
                    raise ValueError("resume_compaction_crosspage_omission")
            store = self.config.llm_budget_client._attempt_reservation_store
            anchor = {"action": _ROOT_ACTION, "schema_version": 1, "identity": _identity(self.identity),
                "run_binding": journal_mac.audit_log_run_binding(Path(self.config.out_dir)),
                "generation": root["generation"], "previous_root": root["previous_root"],
                "root": reference, "event_tip": root["event_tip"], "accounting_sequence": store._sequence}
            _append_anchor(Path(self.config.out_dir), anchor, deadline_monotonic)
            self._current()  # Original process/source instance still owns this metadata.
            self.snapshots.activate_after_real_anchor(root, reference)
            self.state.dirty.clear()
            self._events_since_root = 0
            self._bytes_at_root = self.bytes
            return reference


def _append_anchor(out_dir, row, deadline):
    """Existing heterogeneous journal, constant own-record exact readback."""
    from core.audit import record
    from core.coverage import journal_mac
    from core.atomic_fs import open_hardened_append
    from core.source import open_regular_beneath
    binding = journal_mac.audit_log_run_binding(out_dir)
    stamped = record.stamp_audit_log_row(row, out_dir)
    if not journal_mac.verify_audit_log_row(stamped, stamped.get(journal_mac.TOKEN_KEY), binding):
        raise ValueError("resume_root_anchor_mac_unavailable")
    raw = _canonical(stamped) + b"\n"
    if len(raw) > 65536:
        raise ValueError("resume_root_anchor_budget")
    path = record.audit_log_append_path(out_dir)
    fd = open_hardened_append(path, mode=0o600)
    with storage._owned_close(fd, os.close):
        storage._deadline(deadline)
        if os.write(fd, raw) != len(raw):
            raise storage.ResumeStorageUncertain("resume_root_anchor_short_write")
        end = os.lseek(fd, 0, os.SEEK_CUR)
        os.fsync(fd)
        directory = os.open(out_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        with storage._owned_close(directory, os.close):
            os.fsync(directory)
        own = os.fstat(fd)
        stream = open_regular_beneath(out_dir, path.name, "rb")
        if stream is None:
            raise ValueError("resume_root_anchor_readback_unavailable")
        with storage._owned_close(stream, lambda value: value.close()):
            observed = os.fstat(stream.fileno())
            if (observed.st_dev, observed.st_ino) != (own.st_dev, own.st_ino) or os.pread(stream.fileno(), len(raw), end - len(raw)) != raw:
                raise ValueError("resume_root_anchor_readback_changed")
        named = open_regular_beneath(out_dir, path.name, "rb")
        if named is None:
            raise ValueError("resume_root_anchor_name_changed")
        with storage._owned_close(named, lambda value: value.close()):
            current = os.fstat(named.fileno())
            if (current.st_dev, current.st_ino) != (own.st_dev, own.st_ino) or current.st_size < end:
                raise ValueError("resume_root_anchor_named_inode_changed")
    storage._deadline(deadline)
    return _sha(raw)


def _root_anchors(out_dir, identity, deadline):
    """Strict physical central trail; unrelated actions retain their own contracts."""
    from core.audit import record
    from core.coverage import journal_mac
    from core.source import open_regular_beneath
    binding = journal_mac.audit_log_run_binding(out_dir)
    latest, custody, count, total = None, {}, 0, 0
    paths = record.audit_log_paths(out_dir)
    if record._audit_log_orphan_names(out_dir, len(paths)):
        raise ValueError("resume_central_trail_shard_gap")
    for path in paths:
        stream = open_regular_beneath(out_dir, path.name, "rb")
        if stream is None:
            raise ValueError("resume_central_trail_unreadable")
        with storage._owned_close(stream, lambda value: value.close()):
            before = os.fstat(stream.fileno())
            total += before.st_size
            if before.st_size > record._AUDIT_LOG_MAX_BYTES or total > 512 * 1024 * 1024:
                raise ValueError("resume_central_trail_byte_budget")
            remaining = before.st_size
            while remaining:
                storage._deadline(deadline)
                raw = stream.readline(min(remaining, record._AUDIT_LOG_MAX_LINE_BYTES + 1))
                if not raw or len(raw) > record._AUDIT_LOG_MAX_LINE_BYTES or not raw.endswith(b"\n"):
                    raise ValueError("resume_central_trail_truncated")
                remaining -= len(raw)
                if not raw.strip():
                    continue
                count += 1
                if count > MAX_ROWS:
                    raise ValueError("resume_central_trail_row_budget")
                row = _json(raw, record._AUDIT_LOG_MAX_LINE_BYTES)
                if type(row) is not dict:
                    raise ValueError("resume_central_row_not_mapping")
                if row.get("action") not in {_ROOT_ACTION, "knowledge_resume_custody", "llm_attempt_accounting"}:
                    continue
                if not journal_mac.verify_audit_log_row(row, row.get(journal_mac.TOKEN_KEY), binding):
                    raise ValueError("resume_central_relevant_row_unverified")
                if row.get("identity") != _identity(identity) or row.get("action") == "llm_attempt_accounting":
                    continue
                unsigned = {key: value for key, value in row.items() if key != journal_mac.TOKEN_KEY}
                if row["action"] == _ROOT_ACTION:
                    required = {"action", "schema_version", "identity", "run_binding", "generation",
                                "previous_root", "root", "event_tip", "accounting_sequence"}
                    expected = latest["generation"] + 1 if latest else 1
                    if (set(unsigned) != required or type(row["schema_version"]) is not int or row["schema_version"] != 1
                            or type(row["generation"]) is not int or row["generation"] != expected
                            or row["previous_root"] != (latest["root"]["sha256"] if latest else None)):
                        raise ValueError("resume_root_anchor_chain_invalid")
                    latest = unsigned
                else:
                    required = {"action", "schema_version", "identity", "run_binding", "root_sha256", "archive"}
                    if set(unsigned) != required or type(row["schema_version"]) is not int or row["schema_version"] != 1:
                        raise ValueError("resume_custody_anchor_shape")
                    archive = row["archive"]
                    _validate_archive_reference(archive, identity)
                    name = archive["source_name"]
                    if (latest is None or row["root_sha256"] != latest["root"]["sha256"]
                            or archive["last_seq"] > latest["event_tip"][0]
                            or name in custody and custody[name] != archive):
                        raise ValueError("resume_custody_identity_conflict")
                    custody[name] = archive
            after = os.fstat(stream.fileno())
        if storage._version(before) != storage._version(after):
            raise ValueError("resume_central_trail_changed")
    return latest, custody


def _load_root(out_dir, anchor, identity):
    reference = anchor["root"]
    if (type(reference) is not dict or set(reference) != {"name", "sha256", "bytes"}
            or not bounded._hex(reference["sha256"])
            or reference["name"] != "knowledge-resume-root-" + reference["sha256"] + ".json"):
        raise ValueError("resume_root_reference_invalid")
    raw = _read(out_dir, reference["name"], MAX_ROOT_BYTES)
    if _sha(raw) != reference["sha256"]:
        raise ValueError("resume_root_digest_mismatch")
    root = _json(raw, MAX_ROOT_BYTES)
    if (type(root) is not dict or root.get("identity") != _identity(identity)
            or root.get("generation") != anchor["generation"] or root.get("event_tip") != anchor["event_tip"]
            or root.get("previous_root") != anchor["previous_root"]):
        raise ValueError("resume_root_scope_mismatch")
    checked = PartitionSnapshots.load_pages(out_dir, root, identity)
    if checked.coverage_unknown != set(root["coverage_unknown"]):
        raise ValueError("resume_root_referenced_page_unavailable")
    return root





def _create_verified_archive(out_dir, identity, source_name, *, expected_version, expected_last_digest,
                            deadline_monotonic):
    """Own one sealed shard's archive bytes; never deletes or activates a root."""
    from uuid import uuid4
    from core.source import open_regular_beneath
    from core.coverage import journal_mac
    out_dir = Path(out_dir)
    expression = re.compile(r"\.knowledge-resume-" + re.escape(identity["attempt_id"]) + r"\.delta\.([0-9]{6})\.jsonl")
    match = expression.fullmatch(source_name)
    if match is None:
        raise ValueError("resume_archive_source_name")
    source = open_regular_beneath(out_dir, source_name, "rb")
    if source is None:
        raise ValueError("resume_archive_source_missing")
    pending_name = "knowledge-resume-archive-pending-" + uuid4().hex + ".gz"
    _first, _last, _first_parent, _last_digest, _raw_bytes = None, None, None, None, 0
    _raw_hash = hashlib.sha256()
    with storage._owned_close(source, lambda value: value.close()):
        binding = journal_mac.audit_log_run_binding(out_dir)
        fd = os.open(out_dir / pending_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        return _compress_owned_source(out_dir, identity, source_name, match[1], source, fd,
            pending_name, expected_version, expected_last_digest, deadline_monotonic, binding)


def _compress_owned_source(out_dir, identity, source_name, shard_number, source, fd, pending_name,
                           expected_version, expected_last_digest, deadline_monotonic, binding):
    import gzip
    from core.source import open_regular_beneath
    from core.coverage import journal_mac
    first, last, first_parent, last_digest, raw_bytes = None, None, None, None, 0
    raw_hash = hashlib.sha256()
    with storage._owned_close(fd, os.close):
        if storage._version(os.fstat(source.fileno())) != expected_version:
            raise ValueError("resume_archive_source_version_changed")
        writer = os.fdopen(fd, "wb", closefd=False)
        with storage._owned_close(writer, lambda value: value.close()):
            compressed = gzip.GzipFile(fileobj=writer, mode="wb", filename="", mtime=0)
            with storage._owned_close(compressed, lambda value: value.close()):
                while True:
                    storage._deadline(deadline_monotonic)
                    raw = source.readline(storage.MAX_EVENT_BYTES + 1)
                    if not raw:
                        break
                    raw_bytes += len(raw)
                    if (raw_bytes > ROLL_BYTES + storage.MAX_EVENT_BYTES
                            or len(raw) > storage.MAX_EVENT_BYTES or not raw.endswith(b"\n")):
                        raise ValueError("resume_archive_source_record_budget")
                    row = _json(raw, storage.MAX_EVENT_BYTES)
                    if (row.get("action") != _ACTION or row.get("identity") != _identity(identity)
                            or not journal_mac.verify_audit_log_row(row, row.get(journal_mac.TOKEN_KEY), binding)):
                        raise ValueError("resume_archive_source_unverified")
                    if first is None:
                        first, first_parent = row["sequence"], row["parent_digest"]
                    elif row["sequence"] != last + 1 or row["parent_digest"] != last_digest:
                        raise ValueError("resume_archive_source_chain")
                    last, last_digest = row["sequence"], _sha(raw)
                    raw_hash.update(raw)
                    compressed.write(raw)
            writer.flush()
            os.fsync(fd)
        if (storage._version(os.fstat(source.fileno())) != expected_version
                or first is None or last_digest != expected_last_digest):
            raise ValueError("resume_archive_source_tip_changed")
    compressed_raw = _read(out_dir, pending_name, ROLL_BYTES + storage.MAX_EVENT_BYTES)
    compressed_sha = _sha(compressed_raw)
    final_name = "knowledge-resume-archive-" + identity["attempt_id"] + "-" + shard_number + "-" + compressed_sha + ".gz"
    os.link(out_dir / pending_name, out_dir / final_name, follow_symlinks=False)
    directory = os.open(out_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    with storage._owned_close(directory, os.close):
        os.fsync(directory)
    # Independently decompress actual archive, bounded by expected source bytes.
    archive = open_regular_beneath(out_dir, final_name, "rb")
    if archive is None:
        raise ValueError("resume_archive_readback_missing")
    decoded_hash, decoded_bytes = hashlib.sha256(), 0
    with storage._owned_close(archive, lambda value: value.close()):
        decoder = gzip.GzipFile(fileobj=archive, mode="rb")
        with storage._owned_close(decoder, lambda value: value.close()):
            while True:
                storage._deadline(deadline_monotonic)
                chunk = decoder.read(min(65536, raw_bytes + 1 - decoded_bytes))
                if not chunk:
                    break
                decoded_bytes += len(chunk)
                if decoded_bytes > raw_bytes:
                    raise ValueError("resume_archive_expansion_budget")
                decoded_hash.update(chunk)
    if decoded_bytes != raw_bytes or decoded_hash.hexdigest() != raw_hash.hexdigest():
        raise ValueError("resume_archive_roundtrip_mismatch")
    return {"source_name": source_name, "source_sha256": raw_hash.hexdigest(), "source_bytes": raw_bytes,
        "archive_name": final_name, "archive_sha256": compressed_sha, "archive_bytes": len(compressed_raw),
        "first_seq": first, "last_seq": last, "first_parent": first_parent, "last_digest": last_digest,
        "pending_name": pending_name}


def _validate_archive_reference(archive, identity):
    """Closed data reference; actual archive authentication remains mandatory."""
    fields = {"source_name", "source_sha256", "source_bytes", "archive_name", "archive_sha256",
              "archive_bytes", "first_seq", "last_seq", "first_parent", "last_digest", "pending_name"}
    if type(archive) is not dict or set(archive) != fields:
        raise ValueError("resume_archive_reference_shape")
    for name in ("source_sha256", "archive_sha256", "last_digest"):
        if not bounded._hex(archive[name]):
            raise ValueError("resume_archive_reference_digest")
    for name in ("source_bytes", "archive_bytes", "first_seq", "last_seq"):
        if type(archive[name]) is not int or archive[name] <= 0:
            raise ValueError("resume_archive_reference_integer")
    if (archive["first_seq"] > archive["last_seq"]
            or archive["source_bytes"] > ROLL_BYTES + storage.MAX_EVENT_BYTES
            or archive["archive_bytes"] > ROLL_BYTES + storage.MAX_EVENT_BYTES):
        raise ValueError("resume_archive_reference_budget")
    if ((archive["first_seq"] == 1 and archive["first_parent"] is not None)
            or (archive["first_seq"] > 1 and not bounded._hex(archive["first_parent"]))):
        raise ValueError("resume_archive_reference_parent")
    prefix = re.escape(identity["attempt_id"])
    source = re.fullmatch(r"\.knowledge-resume-" + prefix + r"\.delta\.([0-9]{6})\.jsonl", archive["source_name"])
    if (source is None or int(source[1]) < 1
            or archive["archive_name"] != "knowledge-resume-archive-" + identity["attempt_id"] + "-" + source[1] + "-" + archive["archive_sha256"] + ".gz"
            or re.fullmatch(r"knowledge-resume-archive-pending-[0-9a-f]{32}\.gz", archive["pending_name"]) is None):
        raise ValueError("resume_archive_reference_name")


def _commit_archive_custody(config, identity, root_reference, archive, *, deadline_monotonic):
    """Genuine current root association before any raw-shard retirement is possible."""
    from core.coverage import journal_mac
    _real_owner(config)
    _validate_archive_reference(archive, identity)
    anchor, _ = _root_anchors(Path(config.out_dir), identity, deadline_monotonic)
    if (anchor is None or anchor["root"]["sha256"] != root_reference["sha256"]
            or archive["last_seq"] > anchor["event_tip"][0]):
        raise ValueError("resume_archive_not_covered_by_current_root")
    _load_root(Path(config.out_dir), anchor, identity)
    if _sha(_read(config.out_dir, archive["archive_name"], ROLL_BYTES + storage.MAX_EVENT_BYTES)) != archive["archive_sha256"]:
        raise ValueError("resume_archive_changed_before_custody")
    row = {"action": "knowledge_resume_custody", "schema_version": 1, "identity": _identity(identity),
        "run_binding": journal_mac.audit_log_run_binding(Path(config.out_dir)),
        "root_sha256": root_reference["sha256"], "archive": dict(archive)}
    receipt = _append_anchor(Path(config.out_dir), row, deadline_monotonic)
    current, actual = _root_anchors(Path(config.out_dir), identity, deadline_monotonic)
    if current["root"]["sha256"] != root_reference["sha256"] or actual.get(archive["source_name"]) != archive:
        raise ValueError("resume_archive_custody_readback_mismatch")
    return receipt


class _VerifiedArchiveStream:
    def __init__(self, raw, decoder):
        self.raw, self.decoder = raw, decoder
    def fileno(self):
        return self.raw.fileno()
    def readline(self, maximum):
        return self.decoder.readline(maximum)
    def close(self):
        primary = None
        try:
            self.decoder.close()
        except BaseException as error:
            primary = error
        try:
            self.raw.close()
        except BaseException as error:
            primary = storage._failure_priority(primary, error)
        if primary is not None:
            raise primary


def _open_verified_archive(out_dir, reference, identity, deadline):
    """Independent bounded compressed/raw readback before replay; no guessed gap."""
    import gzip
    from core.source import open_regular_beneath
    _validate_archive_reference(reference, identity)
    raw = _read(out_dir, reference["archive_name"], ROLL_BYTES + storage.MAX_EVENT_BYTES)
    if len(raw) != reference["archive_bytes"] or _sha(raw) != reference["archive_sha256"]:
        raise ValueError("resume_archive_custody_bytes_changed")
    stream = open_regular_beneath(out_dir, reference["archive_name"], "rb")
    if stream is None:
        raise ValueError("resume_archive_unreadable")
    try:
        before = os.fstat(stream.fileno())
        compressed_hash, compressed_count = hashlib.sha256(), 0
        while True:
            storage._deadline(deadline)
            chunk = stream.read(65536)
            if not chunk:
                break
            compressed_count += len(chunk)
            if compressed_count > reference["archive_bytes"]:
                raise ValueError("resume_archive_compressed_budget")
            compressed_hash.update(chunk)
        if (compressed_count != reference["archive_bytes"]
                or compressed_hash.hexdigest() != reference["archive_sha256"]
                or storage._version(before) != storage._version(os.fstat(stream.fileno()))):
            raise ValueError("resume_archive_reopened_bytes_changed")
        stream.seek(0)
        decoder = gzip.GzipFile(fileobj=stream, mode="rb")
    except BaseException as primary:
        try:
            stream.close()
        except BaseException as cleanup:
            selected = storage._failure_priority(primary, cleanup)
            if selected is not primary:
                raise selected from primary
        raise
    result = _VerifiedArchiveStream(stream, decoder)
    primary = None  # type: ignore[misc]  # Valid reused exception local; preserve original named frame.
    try:
        digest, count = hashlib.sha256(), 0
        while True:
            storage._deadline(deadline)
            chunk = decoder.read(min(65536, reference["source_bytes"] + 1 - count))
            if not chunk:
                break
            count += len(chunk)
            if count > reference["source_bytes"]:
                raise ValueError("resume_archive_expansion_budget")
            digest.update(chunk)
        if count != reference["source_bytes"] or digest.hexdigest() != reference["source_sha256"]:
            raise ValueError("resume_archive_source_digest_changed")
        decoder.seek(0)
        return result
    except BaseException as error:
        primary = error  # type: ignore[misc]  # Valid reused exception local; preserve original named frame.
    try:
        result.close()
    except BaseException as error:
        primary = storage._failure_priority(primary, error)  # type: ignore[misc]  # Valid reused exception local; preserve original named frame.
    raise primary


def _retire_custodied_shard(config, identity, source_name, *, expected_version, deadline_monotonic):
    """Original process writer only; custody precedes unlink, no deletion on doubt.

    Requires the same original exclusive RunLock across all writers. Named inode
    checks are cooperative race detection, not an OS compare-and-unlink primitive.
    A crash before unlink retains duplicate raw bytes; after unlink the already
    durable authenticated archive is mandatory recovery input.
    """
    from core.source import open_regular_beneath
    owner = _real_owner(config)
    out = Path(config.out_dir)
    root, custody = _root_anchors(out, identity, deadline_monotonic)
    reference = custody.get(source_name)
    if root is None or reference is None:
        raise ValueError("resume_retirement_custody_unavailable")
    _load_root(out, root, identity)
    checked = _open_verified_archive(out, reference, identity, deadline_monotonic)
    with storage._owned_close(checked, lambda value: value.close()):
        pass
    # Never retire the active shard, including a crash-created successor.
    names = _names(out, identity["attempt_id"], custody)
    source_number = int(source_name.rsplit(".", 2)[1])
    if source_number == max(names):
        raise ValueError("resume_retirement_active_shard")
    stream = open_regular_beneath(out, source_name, "rb")
    if stream is None:
        return False  # Already retired; authenticated custody was still verified.
    with storage._owned_close(stream, lambda value: value.close()):
        before = os.fstat(stream.fileno())
        if storage._version(before) != expected_version:
            raise ValueError("resume_retirement_source_version")
        digest, count = hashlib.sha256(), 0
        while True:
            storage._deadline(deadline_monotonic)
            chunk = stream.read(65536)
            if not chunk:
                break
            count += len(chunk)
            if count > reference["source_bytes"]:
                raise ValueError("resume_retirement_source_grew")
            digest.update(chunk)
        if (count != reference["source_bytes"] or digest.hexdigest() != reference["source_sha256"]
                or storage._version(os.fstat(stream.fileno())) != expected_version):
            raise ValueError("resume_retirement_source_changed")
        directory = os.open(out, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with storage._owned_close(directory, os.close):
            named = os.stat(source_name, dir_fd=directory, follow_symlinks=False)
            if storage._version(named) != expected_version or _real_owner(config) is not owner:
                raise ValueError("resume_retirement_current_owner_or_name_changed")
            storage._deadline(deadline_monotonic)
            os.unlink(source_name, dir_fd=directory)
            os.fsync(directory)
    return True


def _commit_frontier(out_dir, identity, previous, current, namespace, deadline):
    """Existing-family signed physical central commit before new wire authority.

    No coherent rollback resistance is claimed if BOTH central journal and WAL
    are restored to an older mutually consistent prefix. That requires external
    monotonic custody beyond these local authenticated bytes.
    """
    from core.coverage import journal_mac
    row = {"action": "knowledge_resume_frontier", "schema_version": 1,
        "identity": _identity(identity), "run_binding": journal_mac.audit_log_run_binding(out_dir),
        "previous_tip": [previous.sequence, previous.digest],
        "tip": [current.sequence, current.digest], "namespace": namespace,
        "segment": identity["segment"]}
    return _append_anchor(out_dir, row, deadline)


def _latest_frontier(out_dir, identity, deadline):
    """Strict physical central prefix, streaming once per restart, not each event."""
    from core.audit import record
    from core.coverage import journal_mac
    from core.source import open_regular_beneath
    binding = journal_mac.audit_log_run_binding(out_dir)
    paths = record.audit_log_paths(out_dir)
    if record._audit_log_orphan_names(out_dir, len(paths)):
        raise ValueError("resume_frontier_central_shard_gap")
    latest, total, count = None, 0, 0
    fields = {"action", "schema_version", "identity", "run_binding", "previous_tip", "tip", "namespace", "segment", journal_mac.TOKEN_KEY}
    for path in paths:
        stream = open_regular_beneath(out_dir, path.name, "rb")
        if stream is None:
            raise ValueError("resume_frontier_trail_unreadable")
        with storage._owned_close(stream, lambda value: value.close()):
            before = os.fstat(stream.fileno())
            total += before.st_size
            if total > 512*1024*1024 or before.st_size > record._AUDIT_LOG_MAX_BYTES:
                raise ValueError("resume_frontier_trail_budget")
            remaining = before.st_size
            while remaining:
                storage._deadline(deadline)
                raw = stream.readline(min(remaining, record._AUDIT_LOG_MAX_LINE_BYTES+1))
                if not raw or not raw.endswith(b"\n") or len(raw)>record._AUDIT_LOG_MAX_LINE_BYTES:
                    raise ValueError("resume_frontier_trail_truncated")
                remaining -= len(raw)
                if not raw.strip():
                    continue
                count += 1
                if count > MAX_ROWS:
                    raise ValueError("resume_frontier_row_budget")
                row = _json(raw, record._AUDIT_LOG_MAX_LINE_BYTES)
                if type(row) is not dict:
                    raise ValueError("resume_frontier_row_shape")
                if row.get("action") != "knowledge_resume_frontier":
                    continue
                if (set(row) != fields or type(row["schema_version"]) is not int or row["schema_version"] != 1
                        or row["run_binding"] != binding
                        or not journal_mac.verify_audit_log_row(row,row[journal_mac.TOKEN_KEY],binding)):
                    raise ValueError("resume_frontier_unverified")
                if row["identity"] != _identity(identity):
                    continue
                previous = latest["tip"] if latest else [0,None]
                tip = row["tip"]
                if (row["previous_tip"] != previous or type(tip) is not list or len(tip)!=2
                        or type(tip[0]) is not int or tip[0]!=previous[0]+1 or not bounded._hex(tip[1])
                        or type(row["segment"]) is not int or not 1<=row["segment"]<=identity["segment"]
                        or type(row["namespace"]) is not str or re.fullmatch(r"[0-9a-f]{32}",row["namespace"]) is None):
                    raise ValueError("resume_frontier_chain_invalid")
                latest=row
            after=os.fstat(stream.fileno())
        named=open_regular_beneath(out_dir,path.name,"rb")
        if named is None:
            raise ValueError("resume_frontier_named_trail_missing")
        with storage._owned_close(named,lambda value:value.close()):
            if storage._version(before)!=storage._version(after) or storage._version(os.fstat(named.fileno()))!=storage._version(after):
                raise ValueError("resume_frontier_trail_changed")
    return latest
