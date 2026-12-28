"""Proposed original batch SDK-attempt DATA, never owner/response authority.

One actual accounting attempt has one ordered whole-member acceptance and at
most one response observation. Historical data can remove only an exact
uncertainty barrier; it never reconstructs owners, leases or native grants.
"""

from .knowledge_resume_runtime_hooks import checkpoint_io_deadline
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
import os

from . import knowledge_resume_journal as journal
from . import knowledge_resume_event_storage as storage
from .knowledge_resume_auxiliary import _OriginalAuxiliaryObservation, _SEAL

_ACTION = "knowledge_resume_batch_attempt"
_LEGACY_ACTION = "knowledge_resume_auxiliary_attempt"
_MAX_MEMBERS = 256
_MAX_INDEX = 262144
_MEMBER_FIELDS = {"unit", "pass_id", "owner_generation", "producer_attempt_id",
                  "material_digest", "source_digest", "source_version"}
_SDK_FIELDS = {"call_id", "attempt_id", "work_id", "beneficiaries", "call_class", "provider", "model"}


def _hex32(value):
    return type(value) is str and len(value) == 32 and all(c in "0123456789abcdef" for c in value)


def _members(values):
    if type(values) is not list or not 1 <= len(values) <= _MAX_MEMBERS:
        raise ValueError("resume_batch_member_budget")
    copied = []
    seen = set()
    for value in values:
        if type(value) is not dict or set(value) != _MEMBER_FIELDS:
            raise ValueError("resume_batch_member_shape")
        unit = journal._unit(value["unit"])
        version = value["source_version"]
        if (unit in seen or not _hex32(value["pass_id"])
                or not _hex32(value["producer_attempt_id"])
                or type(value["owner_generation"]) is not int or value["owner_generation"] < 1
                or value["owner_generation"].bit_length() > 63
                or not journal.bounded._hex(value["material_digest"])
                or not journal.bounded._hex(value["source_digest"])
                or type(version) is not list or len(version) != 5
                or any(type(part) is not int or part.bit_length() > 127 for part in version)
                or version[0] < 0 or version[1] <= 0 or version[2] < 0):
            raise ValueError("resume_batch_member_binding")
        seen.add(unit)
        copied.append({**value, "unit": list(unit), "source_version": list(version)})
    return copied


def is_batch_work(value):
    """Refusal classification ONLY, never provenance or a dispatch grant."""
    return type(value) is str and value.startswith(("glance:", "flow:", "differential:"))


def _exact_original_work(value):
    # Closed DATA encoding only. Actual writer provenance comes exclusively
    # from the fixed private glance/flow registries below, never this prefix.
    return (type(value) is str and
            ((value.startswith("glance:") and _hex32(value[7:]))
             or (value.startswith("flow:") and _hex32(value[5:]))
             or (value.startswith("differential:") and _hex32(value[13:]))))


def _sdk_identity(value):
    if type(value) is not dict or set(value) != _SDK_FIELDS:
        raise ValueError("resume_batch_sdk_shape")
    beneficiaries = value["beneficiaries"]
    if (type(beneficiaries) is not list or not 1 <= len(beneficiaries) <= _MAX_MEMBERS
            or any(not _hex32(item) for item in beneficiaries)
            or len(set(beneficiaries)) != len(beneficiaries)
            or not _exact_original_work(value["work_id"])
            or any(not journal.bounded._text(value[name], 512) for name in _SDK_FIELDS - {"beneficiaries"})):
        raise ValueError("resume_batch_sdk_identity")
    return {**value, "beneficiaries": list(beneficiaries)}


def _receipt(value):
    if (type(value) is not list or len(value) != 3 or not _hex32(value[0])
            or type(value[1]) is not int or not 1 <= value[1] <= journal.MAX_ROWS
            or not journal.bounded._hex(value[2])):
        raise ValueError("resume_batch_receipt_shape")
    return list(value)


def _validated_row(row, identity, binding):
    from core.coverage import journal_mac
    fields = {"action", "schema_version", "identity", "run_binding", "configuration", "event",
              "members", "scope_occurrence", "original_sdk_attempt", "admission_receipt",
              "accepted_digest", "authority", "source_verified", journal_mac.TOKEN_KEY}
    if (type(row) is not dict or set(row) != fields or row["action"] != _ACTION
            or type(row["schema_version"]) is not int or row["schema_version"] != 1
            or row["identity"] != journal._identity(identity) or row["run_binding"] != binding
            or row["authority"] is not False or row["source_verified"] is not False
            or row["event"] not in {"accepted", "response"}
            or not _hex32(row["scope_occurrence"])
            or not journal.bounded._hex(row["configuration"])):
        raise ValueError("resume_batch_row_contract")
    members = _members(row["members"])
    attempt = _sdk_identity(row["original_sdk_attempt"])
    if attempt["beneficiaries"] != list(dict.fromkeys(member["pass_id"] for member in members)):
        raise ValueError("resume_batch_beneficiary_order")
    receipt = _receipt(row["admission_receipt"])
    if ((row["event"] == "accepted" and row["accepted_digest"] is not None)
            or row["event"] == "response" and not journal.bounded._hex(row["accepted_digest"])):
        raise ValueError("resume_batch_acceptance_digest")
    return members, attempt, receipt


@dataclass(frozen=True)
class BatchAttemptRecovery:
    covered: frozenset
    complete: frozenset
    configurations: object
    cohorts: object


class _BatchFold:
    """Validated DATA folding only. Callers must separately authenticate rows."""
    def __init__(self):
        self.accepted = {}
        self.receipts = {}
        self.returned = set()
        self.foreign = set()
        self.member_count = 0

    def legacy_attempt(self, attempt_id):
        if not journal.bounded._text(attempt_id, 512):
            raise ValueError("resume_batch_legacy_attempt_identity")
        if attempt_id in self.accepted:
            raise ValueError("resume_batch_attempt_reused_by_legacy_action")
        if attempt_id not in self.foreign and len(self.foreign) >= _MAX_INDEX:
            raise ValueError("resume_batch_foreign_attempt_budget")
        self.foreign.add(attempt_id)

    def observe(self, row, identity, binding):
        from core.coverage import journal_mac
        members, attempt, receipt = _validated_row(row, identity, binding)
        key = attempt["attempt_id"]
        group = (receipt[0], receipt[1], receipt[2])
        pin = (attempt, members, row["scope_occurrence"], receipt, row["configuration"])
        if row["event"] == "accepted":
            if (key in self.foreign or key in self.accepted or group in self.receipts
                    or len(self.accepted) >= _MAX_INDEX or self.member_count + len(members) > _MAX_INDEX):
                raise ValueError("resume_batch_duplicate_or_overbudget_acceptance")
            unsigned = {name: value for name, value in row.items() if name != journal_mac.TOKEN_KEY}
            self.accepted[key] = (*pin, journal._digest(unsigned))
            self.receipts[group] = key
            self.member_count += len(members)
        else:
            previous = self.accepted.get(key)
            if (previous is None or previous[:5] != pin or row["accepted_digest"] != previous[5]
                    or key in self.returned):
                raise ValueError("resume_batch_response_wrong_original_cohort")
            self.returned.add(key)

    def finish(self, actual):
        covered, complete, configurations, cohorts = set(), set(), {}, {}
        for receipt, key in self.receipts.items():
            attempt, members, _, _, configuration, _ = self.accepted[key]
            current = actual.get(key)
            known = (key in self.returned and current is not None
                     and current.get("billing_state") == "reported" and current.get("outcome_event") == "call"
                     and all(current.get(name) == attempt[name] for name in _SDK_FIELDS - {"beneficiaries"})
                     and tuple(current.get("beneficiaries", ())) == tuple(attempt["beneficiaries"]))
            configurations[receipt] = configuration
            cohorts[receipt] = (tuple(journal._unit(member["unit"]) for member in members),
                               attempt["work_id"], configuration)
            for member in members:
                pair = (journal._unit(member["unit"]), *receipt)
                covered.add(pair)
                if known:
                    complete.add(pair)
        return BatchAttemptRecovery(frozenset(covered), frozenset(complete),
                                    MappingProxyType(configurations), MappingProxyType(cohorts))


def completed_original_batch_receipts(out, identity, store, *, deadline_monotonic):
    """Complete bounded authenticated trail + actual accounting, DATA only."""
    from .attempt_reservations import AttemptReservations
    from . import record
    from core.coverage import journal_mac
    from core.source import open_regular_beneath
    out = Path(out).resolve()
    if (type(store) is not AttemptReservations or store.gap or store.identity != journal._identity(identity)
            or store.out_dir != out):
        raise ValueError("resume_batch_genuine_accounting_unavailable")
    with store._lock:
        if len(store._rows) > _MAX_INDEX:
            raise ValueError("resume_batch_accounting_budget")
        sequence = store._sequence
        actual = {}
        for key, row in store._rows.items():
            copied = {name: row.get(name) for name in _SDK_FIELDS | {"billing_state", "outcome_event"}}
            beneficiaries = row.get("beneficiaries")
            if type(beneficiaries) not in (list, tuple) or len(beneficiaries) > _MAX_MEMBERS:
                raise ValueError("resume_batch_actual_accounting_beneficiary_shape")
            copied["beneficiaries"] = tuple(beneficiaries)
            actual[key] = copied
    paths = tuple(record.audit_log_paths(out))
    if len(paths) > 256:
        raise ValueError("resume_batch_path_budget")
    binding = journal_mac.audit_log_run_binding(out)
    fold = _BatchFold()
    total = count = 0
    versions = {}
    for path in paths:
        stream = open_regular_beneath(out, path.name, "rb")
        if stream is None:
            raise ValueError("resume_batch_journal_unavailable")
        with storage._owned_close(stream, lambda value: value.close()):
            before = os.fstat(stream.fileno())
            remaining = before.st_size
            total += remaining
            if total > 512 * 1024 * 1024 or remaining > record._AUDIT_LOG_MAX_BYTES:
                raise ValueError("resume_batch_journal_byte_budget")
            while remaining:
                storage._deadline(deadline_monotonic)
                raw = stream.readline(min(remaining, record._AUDIT_LOG_MAX_LINE_BYTES + 1))
                if not raw or not raw.endswith(b"\n") or len(raw) > record._AUDIT_LOG_MAX_LINE_BYTES:
                    raise ValueError("resume_batch_journal_partial")
                remaining -= len(raw)
                count += 1
                if count > 1000000:
                    raise ValueError("resume_batch_journal_row_budget")
                row = journal._json(raw, record._AUDIT_LOG_MAX_LINE_BYTES)
                if type(row) is not dict:
                    raise ValueError("resume_batch_journal_row_shape")
                if row.get("action") not in {_ACTION, _LEGACY_ACTION}:
                    continue
                if (row.get("run_binding") != binding
                        or not journal_mac.verify_audit_log_row(row, row.get(journal_mac.TOKEN_KEY), binding)):
                    raise ValueError("resume_batch_journal_unverified")
                if row.get("identity") != journal._identity(identity):
                    continue
                if row["action"] == _LEGACY_ACTION:
                    attempt = row.get("original_sdk_attempt")
                    if type(attempt) is not dict:
                        raise ValueError("resume_batch_legacy_attempt_shape")
                    fold.legacy_attempt(attempt.get("attempt_id"))
                else:
                    fold.observe(row, identity, binding)
            after = os.fstat(stream.fileno())
        if storage._version(before) != storage._version(after):
            raise ValueError("resume_batch_journal_changed")
        versions[path.name] = storage._version(after)
    # Final ALL-file name/version recheck, not just the last open shard.
    if tuple(record.audit_log_paths(out)) != paths:
        raise ValueError("resume_batch_journal_membership_changed")
    for name, version in versions.items():
        storage._deadline(deadline_monotonic)
        stream = open_regular_beneath(out, name, "rb")
        if stream is None:
            raise ValueError("resume_batch_journal_name_changed")
        with storage._owned_close(stream, lambda value: value.close()):
            if storage._version(os.fstat(stream.fileno())) != version:
                raise ValueError("resume_batch_journal_name_changed")
    with store._lock:
        if store.gap or store._sequence != sequence:
            raise ValueError("resume_batch_accounting_changed")
    return fold.finish(actual)


def make_original_batch_observer(runtime, batch, client, scope):
    from core.llm.client import LLMClient
    from .knowledge_calls import _Scope, _current
    from .original_glance_members import _issued_batch_current
    from .knowledge_resume_runtime_hooks import original_controller
    controller = original_controller(runtime)
    if controller is None:
        raise ValueError("resume_batch_original_controller_required")
    if (type(client) is not LLMClient or type(scope) is not _Scope or _current.get() is not scope
            or scope.closed.is_set() or _issued_batch_current(runtime, batch) is not batch
            or batch.scope is not scope or batch.client is not client or batch.store is not client._attempt_reservation_store
            or client is not runtime._accounting_config.llm_budget_client):
        raise ValueError("resume_batch_original_factory_required")
    return _OriginalBatchObservation(_SEAL, runtime, batch, client, scope)


class _OriginalBatchObservation(_OriginalAuxiliaryObservation):
    """Same reviewed PRE collector, a different complete-member DATA action."""
    def __init__(self, seal, runtime, batch, client, scope):
        super().__init__(seal, runtime, None, None, client, scope)
        from .original_glance_members import _batch_journal_members
        self.batch = batch
        self.occurrence = scope.invocation_id
        if not _hex32(self.occurrence):
            raise ValueError("resume_batch_scope_occurrence_invalid")
        self.members = _members(list(_batch_journal_members(runtime, batch)))
        from .knowledge_resume_runtime_hooks import original_controller
        from core.coverage import journal_mac
        controller = original_controller(runtime)
        if controller is None:
            raise ValueError("resume_batch_original_controller_retired")
        self.configuration = controller.state.configuration
        self._controller_identity = dict(controller.identity)
        self._run_binding = journal_mac.audit_log_run_binding(controller.config.out_dir)
        self._current()
        if not journal.bounded._hex(self.configuration):
            raise ValueError("resume_batch_configuration_missing")
        # Existing anchor limit is64KiB. Check worst shaped accepted row BEFORE
        # initial native debit; no larger journal limit or partial cohort.
        dummy = {name: "x" * 512 for name in _SDK_FIELDS - {"beneficiaries"}}
        dummy["beneficiaries"] = list(dict.fromkeys(member["pass_id"] for member in self.members))
        row = self._row("accepted", dummy, ["a" * 32, journal.MAX_ROWS, "b" * 64], None)
        if len(journal._canonical(row)) + 1024 > 65536:
            raise ValueError("resume_batch_whole_cohort_anchor_budget")

    def _current(self):
        from .original_glance_members import _issued_batch_current, _batch_journal_members
        from .knowledge_calls import _current
        from .knowledge_resume_runtime_hooks import original_controller
        controller = original_controller(self.runtime)
        if (controller is None or controller.identity != self._controller_identity
                or controller.state.configuration != self.configuration
                or _current.get() is not self.scope or self.scope.closed.is_set()
                or _issued_batch_current(self.runtime, self.batch) is not self.batch
                or self.batch.scope is not self.scope or self.batch.client is not self.client
                or self.batch.store is not self.store or self.client._attempt_reservation_store is not self.store
                or self.client is not self.runtime._accounting_config.llm_budget_client
                or self.batch.config is not self.runtime._accounting_config
                or self.scope.invocation_id != self.occurrence
                or self.scope.work_id != self.work or tuple(self.scope.beneficiaries) != self.beneficiaries
                or self.scope.admit is not self.admission or self.scope.validity is not self.validity
                or self.scope.preparation_validity is not self.preparation
                or self.scope.preparation_current() is not True
                or _members(list(_batch_journal_members(self.runtime, self.batch))) != self.members):
            raise ValueError("resume_batch_original_lifetime_changed")
        controller._current()
        return controller

    def _row(self, event, identity, receipt, accepted_digest):
        return {"action": _ACTION, "schema_version": 1, "identity": journal._identity(self._controller_identity),
                "run_binding": self._run_binding, "configuration": self.configuration, "event": event,
                "members": self.members, "scope_occurrence": self.occurrence,
                "original_sdk_attempt": identity, "admission_receipt": list(receipt),
                "accepted_digest": accepted_digest, "authority": False, "source_verified": False}

    def original_response_attempt_data(self):
        """Exact observed SDK attempt DATA, NOT identity of native return value."""
        self._current()
        with self._lock:
            values = [value for value in self._accepted.values()
                      if value["returned"] and not value["pending"]]
            if len(values) != 1:
                raise ValueError("resume_batch_single_response_observation_unavailable")
            value = dict(values[0]["identity"])
            value["beneficiaries"] = tuple(value["beneficiaries"])
            return MappingProxyType(value)

    def __call__(self, event, client, identity, response):
        from core.llm.client import _AttemptResponseObservation
        from .attempt_reservations import AttemptReservations
        controller = self._current()  # Native owner checks outside metadata lock/I/O.
        attempt = _sdk_identity({**dict(identity), "beneficiaries": list(identity["beneficiaries"])})
        if (event not in {"accepted", "response"} or client is not self.client
                or attempt["work_id"] != self.work
                or attempt["beneficiaries"] != list(dict.fromkeys(member["pass_id"] for member in self.members))
                or type(self.store) is not AttemptReservations or self.store.gap
                or self.store.out_dir != Path(controller.config.out_dir).resolve()
                or self.store.identity != journal._identity(controller.identity)):
            raise ValueError("resume_batch_actual_sdk_mismatch")
        with self.store._lock:
            actual = self.store._rows.get(attempt["attempt_id"])
            if (actual is None or any(actual.get(name) != attempt[name] for name in _SDK_FIELDS - {"beneficiaries"})
                    or tuple(actual["beneficiaries"]) != tuple(attempt["beneficiaries"])):
                raise ValueError("resume_batch_actual_store_mismatch")
        io_deadline = checkpoint_io_deadline(self.runtime)
        with self._lock:
            if event == "accepted":
                prepared = self._prepared
                receipt = self._active_receipt
                if (response is not None or prepared is None or not prepared["consumed"]
                        or prepared["identity"] != dict(identity) or prepared["receipt"] != receipt
                        or receipt is None or attempt["attempt_id"] in self._accepted):
                    raise ValueError("resume_batch_original_preparation_missing")
                prior = {"identity": attempt, "receipt": receipt, "digest": None, "pending": True, "returned": False}
                self._accepted[attempt["attempt_id"]] = prior
                self._active_receipt = None
                self._prepared = None  # Burn before any append/callback, never restore.
            else:
                prior = self._accepted.get(attempt["attempt_id"])
                if (type(response) is not _AttemptResponseObservation or prior is None or prior["pending"]
                        or prior["identity"] != attempt or prior["returned"]):
                    raise ValueError("resume_batch_response_not_original_accepted_attempt")
                prior["returned"] = True
                receipt = prior["receipt"]
            row = self._row(event, attempt, receipt, None if event == "accepted" else prior["digest"])
            try:
                # No native locks/callbacks inside the journal metadata gate.
                with controller.write_turn(io_deadline) as io_deadline:
                    controller._current()
                    journal._append_anchor(controller.config.out_dir, row, io_deadline)
                self._current()
            except BaseException:
                controller._poisoned = True
                raise
            if event == "accepted":
                prior["digest"] = journal._digest(row)
                prior["pending"] = False


def capture_original_batch_admission(runtime, receipt):
    """Route the existing actual ContextVar observer; never adopt saved data."""
    from .knowledge_resume_auxiliary import _ACTIVE_OBSERVER
    value = _ACTIVE_OBSERVER.get()
    if type(value) in (_OriginalBatchObservation, _OriginalFlowObservation, _OriginalDifferentialObservation) and value.runtime is runtime:
        value.capture_original_receipt(receipt)
        return True
    return False


def _unit_effect(value, expected_unit=None):
    """Original journal effect schema; no arithmetic on malformed counters."""
    if type(value) is not dict or set(value) != journal._UNIT_FIELDS:
        raise ValueError("resume_batch_effect_shape")
    unit = journal._unit(value["unit"])
    if (expected_unit is not None and unit != expected_unit
            or not journal.bounded._count(value["calls"])
            or not journal.bounded._count(value["rounds"])
            or type(value["unknown"]) is not bool):
        raise ValueError("resume_batch_effect_types")
    return unit


def matching_batch_consumption(recovery, row, sequence, digest, configuration, previous_units):
    """Exact native single-call WAL effect join, DATA only, never a new owner."""
    receipt = (row["namespace"], sequence, digest)
    cohort = recovery.cohorts.get(receipt)
    if cohort is None:
        return None
    members, work, expected_configuration = cohort
    body = row["body"]
    if (body["work_id"] != work or configuration != expected_configuration
            or type(body["jobs"]) is not list or body["jobs"]
            or type(body["units"]) is not list or len(body["units"]) != len(members)):
        raise ValueError("resume_batch_consumption_cohort_mismatch")
    effects = body["units"]
    units = tuple(_unit_effect(effect) for effect in effects)
    if len(set(units)) != len(units) or set(units) != set(members):
        raise ValueError("resume_batch_consumption_members_mismatch")
    for unit, effect in zip(units, effects):
        previous = previous_units.get(unit, {"unit": list(unit), "calls": 0, "rounds": 0, "unknown": False})
        _unit_effect(previous, unit)
        # Actual selected native call writers are exactly +1, same round floor,
        # unknown=False, and refuse a prior unknown floor. Never accept a jump,
        # a hidden round reservation, or a clearing of older uncertainty.
        if (effect["calls"] != previous["calls"] + 1
                or effect["rounds"] != previous["rounds"]
                or previous["unknown"] is not False or effect["unknown"] is not False):
            raise ValueError("resume_batch_consumption_exact_native_effect_mismatch")
    return receipt


def apply_batch_attempt_data(recovery, pair, blocked, seen, *, work_known):
    """Actual reader fold: a later completion NEVER removes an older block."""
    if type(work_known) is not bool:
        raise ValueError("resume_batch_work_accounting_state_invalid")
    if pair not in recovery.covered:
        return False
    seen.add(pair)
    if pair not in recovery.complete or not work_known:
        blocked.add(pair[0])
    return True


def make_original_flow_observer(runtime, flow, client, scope):
    """Fixed ORIGINAL flow issuer only; no family-string/callback adapter."""
    from core.llm.client import LLMClient
    from .knowledge_calls import _Scope, _current
    from .original_flow_members import _issued_flow_current
    from .knowledge_resume_runtime_hooks import original_controller
    controller = original_controller(runtime)
    if controller is None:
        raise ValueError("resume_flow_original_controller_required")
    if (type(client) is not LLMClient or type(scope) is not _Scope or _current.get() is not scope
            or scope.closed.is_set() or _issued_flow_current(runtime, flow) is not flow
            or flow.scope is not scope or flow.client is not client
            or flow.store is not client._attempt_reservation_store
            or client is not runtime._accounting_config.llm_budget_client):
        raise ValueError("resume_flow_original_factory_required")
    return _OriginalFlowObservation(_SEAL, runtime, flow, client, scope)


class _OriginalFlowObservation(_OriginalBatchObservation):
    """Shared DATA mechanics; ORIGINAL flow registry remains distinct."""
    def __init__(self, seal, runtime, flow, client, scope):
        # Do NOT call the glance constructor or its issuer projection.
        _OriginalAuxiliaryObservation.__init__(self, seal, runtime, None, None, client, scope)
        from .original_flow_members import _flow_journal_members
        from .knowledge_resume_runtime_hooks import original_controller
        from core.coverage import journal_mac
        self.flow = flow
        self.occurrence = scope.invocation_id
        if not _hex32(self.occurrence):
            raise ValueError("resume_flow_scope_occurrence_invalid")
        # The fixed flow projection reads CURRENT retained scalar owner.pass_id,
        # owner.attempt_id/generation and measured flow source, never a freshly
        # randomized origin pass, serialized owner or caller-supplied mapping.
        self.members = _members(list(_flow_journal_members(runtime, flow)))
        controller = original_controller(runtime)
        if controller is None:
            raise ValueError("resume_flow_original_controller_retired")
        self.configuration = controller.state.configuration
        self._controller_identity = dict(controller.identity)
        self._run_binding = journal_mac.audit_log_run_binding(controller.config.out_dir)
        self._current()
        if not journal.bounded._hex(self.configuration):
            raise ValueError("resume_flow_configuration_missing")
        dummy = {name: "x" * 512 for name in _SDK_FIELDS - {"beneficiaries"}}
        dummy["beneficiaries"] = list(dict.fromkeys(member["pass_id"] for member in self.members))
        row = self._row("accepted", dummy, ["a" * 32, journal.MAX_ROWS, "b" * 64], None)
        if len(journal._canonical(row)) + 1024 > 65536:
            raise ValueError("resume_flow_whole_cohort_anchor_budget")

    def _current(self):
        from .original_flow_members import _issued_flow_current, _flow_journal_members
        from .knowledge_calls import _current
        from .knowledge_resume_runtime_hooks import original_controller
        controller = original_controller(self.runtime)
        if (controller is None or controller.identity != self._controller_identity
                or controller.state.configuration != self.configuration
                or _current.get() is not self.scope or self.scope.closed.is_set()
                or _issued_flow_current(self.runtime, self.flow) is not self.flow
                or self.flow.scope is not self.scope or self.flow.client is not self.client
                or self.flow.store is not self.store or self.client._attempt_reservation_store is not self.store
                or self.client is not self.runtime._accounting_config.llm_budget_client
                or self.flow.config is not self.runtime._accounting_config
                or self.scope.invocation_id != self.occurrence
                or self.scope.work_id != self.work or tuple(self.scope.beneficiaries) != self.beneficiaries
                or self.scope.admit is not self.admission or self.scope.validity is not self.validity
                or self.scope.preparation_validity is not self.preparation
                or self.scope.preparation_current() is not True
                or _members(list(_flow_journal_members(self.runtime, self.flow))) != self.members):
            raise ValueError("resume_flow_original_lifetime_changed")
        controller._current()
        return controller


def make_original_differential_observer(runtime, flow, client, scope):
    """Fixed ORIGINAL flow issuer only; no family-string/callback adapter."""
    from core.llm.client import LLMClient
    from .knowledge_calls import _Scope, _current
    from .original_differential_ownership import _issued_differential_current
    from .knowledge_resume_runtime_hooks import original_controller
    controller = original_controller(runtime)
    if controller is None:
        raise ValueError("resume_differential_original_controller_required")
    if (type(client) is not LLMClient or type(scope) is not _Scope or _current.get() is not scope
            or scope.closed.is_set() or _issued_differential_current(runtime, flow) is not flow
            or flow.scope is not scope or flow.client is not client
            or flow.store is not client._attempt_reservation_store
            or client is not runtime._accounting_config.llm_budget_client):
        raise ValueError("resume_differential_original_factory_required")
    return _OriginalDifferentialObservation(_SEAL, runtime, flow, client, scope)


class _OriginalDifferentialObservation(_OriginalBatchObservation):
    """Shared DATA mechanics; ORIGINAL flow registry remains distinct."""
    def __init__(self, seal, runtime, flow, client, scope):
        # Do NOT call the glance constructor or its issuer projection.
        _OriginalAuxiliaryObservation.__init__(self, seal, runtime, None, None, client, scope)
        from .original_differential_ownership import _differential_journal_members
        from .knowledge_resume_runtime_hooks import original_controller
        from core.coverage import journal_mac
        self.flow = flow
        self.occurrence = scope.invocation_id
        if not _hex32(self.occurrence):
            raise ValueError("resume_differential_scope_occurrence_invalid")
        # The fixed flow projection reads CURRENT retained scalar owner.pass_id,
        # owner.attempt_id/generation and measured flow source, never a freshly
        # randomized origin pass, serialized owner or caller-supplied mapping.
        self.members = _members(list(_differential_journal_members(runtime, flow)))
        controller = original_controller(runtime)
        if controller is None:
            raise ValueError("resume_differential_original_controller_retired")
        self.configuration = controller.state.configuration
        self._controller_identity = dict(controller.identity)
        self._run_binding = journal_mac.audit_log_run_binding(controller.config.out_dir)
        self._current()
        if not journal.bounded._hex(self.configuration):
            raise ValueError("resume_differential_configuration_missing")
        dummy = {name: "x" * 512 for name in _SDK_FIELDS - {"beneficiaries"}}
        dummy["beneficiaries"] = list(dict.fromkeys(member["pass_id"] for member in self.members))
        row = self._row("accepted", dummy, ["a" * 32, journal.MAX_ROWS, "b" * 64], None)
        if len(journal._canonical(row)) + 1024 > 65536:
            raise ValueError("resume_differential_whole_cohort_anchor_budget")

    def _current(self):
        from .original_differential_ownership import _issued_differential_current, _differential_journal_members
        from .knowledge_calls import _current
        from .knowledge_resume_runtime_hooks import original_controller
        controller = original_controller(self.runtime)
        if (controller is None or controller.identity != self._controller_identity
                or controller.state.configuration != self.configuration
                or _current.get() is not self.scope or self.scope.closed.is_set()
                or _issued_differential_current(self.runtime, self.flow) is not self.flow
                or self.flow.scope is not self.scope or self.flow.client is not self.client
                or self.flow.store is not self.store or self.client._attempt_reservation_store is not self.store
                or self.client is not self.runtime._accounting_config.llm_budget_client
                or self.flow.config is not self.runtime._accounting_config
                or self.scope.invocation_id != self.occurrence
                or self.scope.work_id != self.work or tuple(self.scope.beneficiaries) != self.beneficiaries
                or self.scope.admit is not self.admission or self.scope.validity is not self.validity
                or self.scope.preparation_validity is not self.preparation
                or self.scope.preparation_current() is not True
                or _members(list(_differential_journal_members(self.runtime, self.flow))) != self.members):
            raise ValueError("resume_differential_original_lifetime_changed")
        controller._current()
        return controller

