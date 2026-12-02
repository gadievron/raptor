"""Run-owned preparation availability and nonauthoritative existing-result inputs.

Preparation producers supply measured bindings and an independently current
accessor. Missing build/dependency facts are never reconstructed from a source
hash, ABI selection, cache key or checker response.
"""

from __future__ import annotations

from types import (FunctionType as _sc_FunctionType, GetSetDescriptorType as _sc_GetSetDescriptorType,
                   MemberDescriptorType as _sc_MemberDescriptorType)
import sys as _sc_sys

from copy import deepcopy
from dataclasses import asdict, dataclass
from pathlib import Path
from threading import RLock
from uuid import uuid4

from .claim_support_contracts import PreparedTargetBinding
from .prepared_claim_context import (
    CONTRACT_ID,
    OBLIGATION,
    CurrentPrepared,
    PreparationUnavailable,
    PreparedOverflowContext,
    prepare_overflow_claim_context,
)
from .refutation_source import capture_source_identity
from .smt_claim_contracts import (
    PreparedSMTAnchor,
    adapt_smt_claim_fact,
    smt_fact_from_result,
)


@dataclass(frozen=True)
class _Staged:
    target: PreparedTargetBinding
    anchor: PreparedSMTAnchor
    current: CurrentPrepared


class PreparedClaimPipeline:
    """One run's explicit preparation inputs; never a process-global registry.

    ``stage`` accepts only producer-owned inputs, not model/tool JSON. The
    accessor must re-read the complete preparation epoch (including build,
    dependencies and assumptions), rather than echo the staged pair. Source
    freshness is additionally checked here against the current confined file.
    """

    def __init__(self, target_path: Path, out_dir: Path | None):
        self.target_path = Path(target_path)
        self.out_dir = Path(out_dir) if out_dir is not None else None
        self._lock = RLock()
        self._staged: dict[tuple, _Staged] = {}
        self._observed: list[tuple] = []
        self._conditional_run = None
        self._source_claim_publications = []  # type: list[tuple]
        self._source_claim_transitions = []  # type: list[tuple]

    def _record_conditional_phase(self, outcome, phase, *, origin=None, enabled=None):
        """Sanitised phase metadata, outside owner locks; never checker input."""
        from .conditional_claim_pipeline import DELIVERY_FIELD, request_field_diagnostic
        from .member_copy_observation import eligible_member_copy_occurrence
        from .knowledge_requests import KnowledgeOrigin
        line = origin.line_start if type(origin) is KnowledgeOrigin and outcome.line == 0 else outcome.line
        if self.out_dir is None or not eligible_member_copy_occurrence(outcome.file, outcome.function, line):
            return
        review = outcome.review_result
        delivery = review.get(DELIVERY_FIELD) if type(review) is dict else None
        if (self._conditional_run is None and not (type(delivery) is dict
                and delivery.get("schema_offered") is True)
                and not (type(review) is dict and "conditional_verification_requests" in review)):
            return
        snapshot = self._conditional_run.phase_diagnostic(outcome) if self._conditional_run else {
            "grant_current": False, "active_count": 0, "pending_count": 0,
            "availability_reason": None, "entry_reasons": [], "pass_id": None}
        if type(origin) is KnowledgeOrigin:
            snapshot["pass_id"] = origin.pass_id
        from .record import append_audit_log
        import logging
        try:
            append_audit_log(self.out_dir, {"action": "conditional_phase_diagnostic",
                "role": "availability-only-not-authority", "phase": phase,
                "file": outcome.file, "function": outcome.function,
                "line": outcome.line if type(outcome.line) is int else None,
                "schema_offered": type(delivery) is dict and delivery.get("schema_offered") is True,
                "enabled": enabled if type(enabled) is bool else None,
                **request_field_diagnostic(review), **snapshot})
        except (OSError, ValueError):
            logging.getLogger(__name__).warning("conditional phase diagnostic unavailable")

    def bind_conditional_live_review(self, outcome, origin):
        """Bind only at the owned real review-return seam, before IHV issuance."""
        review = outcome.review_result
        requested = type(review) is dict and "conditional_verification_requests" in review
        if self._conditional_run is None and not requested:
            self._record_conditional_phase(outcome, "review-return", origin=origin)
            return
        if self._conditional_run is None:
            from .conditional_claim_pipeline import ConditionalClaimRun
            with self._lock:
                if self._conditional_run is None:
                    self._conditional_run = ConditionalClaimRun(self.target_path, self.out_dir)
        self._conditional_run.bind_live_review(outcome, origin)
        self._record_conditional_phase(outcome, "review-return", origin=origin)

    def intake_conditional_live(self, outcome, *, enabled):
        """Separate explicit live request schema; no legacy material adaptation."""
        review = outcome.review_result
        requested = type(review) is dict and "conditional_verification_requests" in review
        if self._conditional_run is None and (not requested or enabled is not True):
            self._record_conditional_phase(outcome, "intake", enabled=enabled)
            return
        if self._conditional_run is None:
            from .conditional_claim_pipeline import ConditionalClaimRun
            with self._lock:
                if self._conditional_run is None:
                    self._conditional_run = ConditionalClaimRun(self.target_path, self.out_dir)
        self._conditional_run.intake_live(outcome, enabled=enabled)
        self._record_conditional_phase(outcome, "intake", enabled=enabled)

    def conditional_review_contexts(self):
        run = self._conditional_run
        return run.review_contexts() if run is not None else ()

    def conditional_review_context_for_outcome(self, outcome):
        return (self._conditional_run.review_context_for_outcome(outcome)
                if self._conditional_run is not None else None)

    def discard_conditional_review_context(self, context):
        if self._conditional_run is not None:
            self._conditional_run.discard_review_context(context)

    def conditional_shadow_inputs(self, claim_index):
        """Only privately executed conditional run state, never supplied facts."""
        run = self._conditional_run
        return run.shadow_inputs(claim_index) if run is not None else ([], [], {}, [])

    @staticmethod
    def _key(record):
        revision = record.claim_revision
        return (
            revision.reference()["claim_id"],
            revision.reference()["revision_id"],
            record.binding,
        )

    def stage(
        self, record, *, target, anchor, current_prepared: CurrentPrepared
    ) -> None:
        """Stage an existing typed producer pair; this does not admit support."""
        if not callable(current_prepared):
            raise TypeError("preparation requires an independently current accessor")
        with self._lock:
            self._staged[self._key(record)] = _Staged(target, anchor, current_prepared)

    def stage_from_capture(self, record, capture_owner, reference):
        """Consume only privately admitted capture inputs, never CP metadata.

        The production capture source/admission remain unavailable by default.
        A refused replacement clears prior staging for this claim rather than
        silently reusing evidence from an earlier preparation attempt.
        """
        from .prepared_build_capture import BuildCaptureUnavailable, PreparedBuildCaptureOwner

        try:
            key = self._key(record)
        except Exception:
            return PreparationUnavailable("prepared-capture-claim-unavailable")
        with self._lock:
            self._staged.pop(key, None)
        if type(capture_owner) is not PreparedBuildCaptureOwner:
            return PreparationUnavailable("prepared-capture-owner-unavailable")
        admitted = capture_owner.for_pipeline(record, reference)
        if isinstance(admitted, BuildCaptureUnavailable):
            return PreparationUnavailable(admitted.reason)
        self.stage(record, target=admitted.target, anchor=admitted.anchor,
                   current_prepared=admitted.current)
        return None

    def prepare(self, record, *, integer_abi):
        if self.out_dir is None:
            return PreparationUnavailable("durable-output-unavailable")
        if record.claim_revision is None:
            return PreparationUnavailable("request-revision-unavailable")
        with self._lock:
            staged = self._staged.get(self._key(record))
        if staged is None:
            return PreparationUnavailable(
                "prepared-target-build-or-dependencies-unavailable"
            )

        def current():
            pair = staged.current()
            if (
                not isinstance(pair, tuple)
                or len(pair) != 2
                or capture_source_identity(self.target_path, record.binding.file)
                != record.binding.source_identity
            ):
                return None
            return pair

        try:
            return prepare_overflow_claim_context(
                revision=record.claim_revision,
                scope=record.binding,
                target=staged.target,
                anchor=staged.anchor,
                integer_abi=integer_abi,
                current_prepared=current,
            )
        except Exception:
            return PreparationUnavailable("prepared-context-unavailable")

    def observe(self, record, result, *, prepared, integer_abi) -> None:
        """Retain one existing result, without executing or altering a checker."""
        from .prepared_result_retention import retain_smt_result

        event = None
        out_dir = self.out_dir
        retention_failed = False

        def retain(snapshot):
            nonlocal retention_failed
            try:
                return retain_smt_result(out_dir, snapshot)
            except Exception:
                retention_failed = True
                raise

        try:
            snapshot = (
                deepcopy(result)
                if isinstance(prepared, PreparedOverflowContext)
                else None
            )
            if isinstance(prepared, PreparedOverflowContext) and out_dir is not None:
                event = smt_fact_from_result(
                    record,
                    result=result,
                    event_id=str(uuid4()),
                    obligation=OBLIGATION,
                    expected_context=prepared.context,
                    expected_scope=record.binding,
                    expected_revision=record.claim_revision,
                    contracts=prepared.contracts,
                    prepared_admission=prepared.admission,
                    expected_target=prepared.target,
                    expected_conclusion=prepared.conclusion,
                    retain_result=retain,
                )
        except Exception:
            snapshot = None
            prepared = PreparationUnavailable("result-retention-unavailable")
        if retention_failed:
            snapshot = None
            event = None
            prepared = PreparationUnavailable("result-retention-unavailable")
        with self._lock:
            self._observed.append((record, snapshot, prepared, event, integer_abi))

    def record_original_source_publication(self, source_input, _sc_binding):
        """Join per-outcome source reduction, then retain under original ACK custody."""
        if (_sc_binding is None or type(_sc_binding) is not tuple or len(_sc_binding) != 21
            or type(_sc_binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_binding[13]))
            or dict.get(_sc_binding[13], '_SOURCE_CLAIM_CUSTODY') is not _sc_binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in _sc_binding[18][1])
            or any(type(_sc_fn) is not _sc_FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in _sc_binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*_sc_binding[2], *_sc_binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        _sc_frame = _sc_sys._getframe(1)
        if (_sc_frame.f_code is not _sc_binding[0] or _sc_frame.f_globals is not _sc_binding[1]
                or _sc_frame.f_locals.get('_source_claim_binding') is not _sc_binding):
            raise ValueError('source_claim_pipeline_not_original_producer')
        if type(source_input) is not _sc_binding[7] or any(
                _sc_binding[7].__dict__.get(name) is not slot for name, slot in _sc_binding[8]):
            raise ValueError('source_claim_input_layout_changed')
        actual = {name: _sc_MemberDescriptorType.__get__(slot, source_input, _sc_binding[7])
                  for name, slot in _sc_binding[8]}

        def native_dictionary(child):
            row = next((row for row in _sc_binding[10] if type(child) is row[0]), None)
            if row is None or row[2] is None:
                raise ValueError('source_claim_consumed_layout_unavailable')
            values = _sc_GetSetDescriptorType.__get__(row[2], child, row[0])
            if type(values) is not dict or any(type(key) is not str for key in dict.copy(values)):
                raise ValueError('source_claim_consumed_dictionary_changed')
            return values

        origin = native_dictionary(actual['origin'])
        owner = native_dictionary(actual['owner'])
        outgoing = native_dictionary(actual['outcome'])
        review = dict.get(outgoing, 'review_result')
        if type(review) is not dict or any(type(key) is not str for key in dict.copy(review)):
            raise ValueError('source_claim_original_history_unavailable')
        history = dict.get(review, 'review_claims')
        metadata = ((dict.get(origin, 'file'), dict.get(origin, 'function'), dict.get(origin, 'line_start')),
                    dict.get(origin, 'source_identity'), dict.get(origin, 'pass_id'), dict.get(owner, 'pass_id'))
        if (_sc_binding is None or type(_sc_binding) is not tuple or len(_sc_binding) != 21
            or type(_sc_binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_binding[13]))
            or dict.get(_sc_binding[13], '_SOURCE_CLAIM_CUSTODY') is not _sc_binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in _sc_binding[18][1])
            or any(type(_sc_fn) is not _sc_FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in _sc_binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*_sc_binding[2], *_sc_binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        snapshot = _sc_binding[11][7][0](self)
        if (_sc_binding is None or type(_sc_binding) is not tuple or len(_sc_binding) != 21
            or type(_sc_binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_binding[13]))
            or dict.get(_sc_binding[13], '_SOURCE_CLAIM_CUSTODY') is not _sc_binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in _sc_binding[18][1])
            or any(type(_sc_fn) is not _sc_FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in _sc_binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*_sc_binding[2], *_sc_binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        before = _sc_binding[18][3]((metadata, snapshot, history), _sc_binding[18][0])
        if (_sc_binding is None or type(_sc_binding) is not tuple or len(_sc_binding) != 21
            or type(_sc_binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_binding[13]))
            or dict.get(_sc_binding[13], '_SOURCE_CLAIM_CUSTODY') is not _sc_binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in _sc_binding[18][1])
            or any(type(_sc_fn) is not _sc_FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in _sc_binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*_sc_binding[2], *_sc_binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        transition = _sc_binding[18][2](snapshot, history, occurrence=metadata[0], source=metadata[1],
            origin_pass_id=metadata[2], owner_pass_id=metadata[3])
        if (_sc_binding is None or type(_sc_binding) is not tuple or len(_sc_binding) != 21
            or type(_sc_binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_binding[13]))
            or dict.get(_sc_binding[13], '_SOURCE_CLAIM_CUSTODY') is not _sc_binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in _sc_binding[18][1])
            or any(type(_sc_fn) is not _sc_FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in _sc_binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*_sc_binding[2], *_sc_binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        after = _sc_binding[18][3]((metadata, snapshot, history), _sc_binding[18][0])
        if before != after:
            raise ValueError('source_claim_inputs_changed_at_consumer_return')
        if (_sc_binding is None or type(_sc_binding) is not tuple or len(_sc_binding) != 21
            or type(_sc_binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_binding[13]))
            or dict.get(_sc_binding[13], '_SOURCE_CLAIM_CUSTODY') is not _sc_binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in _sc_binding[18][1])
            or any(type(_sc_fn) is not _sc_FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in _sc_binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*_sc_binding[2], *_sc_binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        repeated = _sc_binding[18][2](snapshot, history, occurrence=metadata[0], source=metadata[1],
            origin_pass_id=metadata[2], owner_pass_id=metadata[3])
        if (_sc_binding is None or type(_sc_binding) is not tuple or len(_sc_binding) != 21
            or type(_sc_binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_binding[13]))
            or dict.get(_sc_binding[13], '_SOURCE_CLAIM_CUSTODY') is not _sc_binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in _sc_binding[18][1])
            or any(type(_sc_fn) is not _sc_FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in _sc_binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*_sc_binding[2], *_sc_binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        first_state = _sc_binding[18][3](transition, _sc_binding[18][0])
        if (_sc_binding is None or type(_sc_binding) is not tuple or len(_sc_binding) != 21
            or type(_sc_binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_binding[13]))
            or dict.get(_sc_binding[13], '_SOURCE_CLAIM_CUSTODY') is not _sc_binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in _sc_binding[18][1])
            or any(type(_sc_fn) is not _sc_FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in _sc_binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*_sc_binding[2], *_sc_binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        repeated_state = _sc_binding[18][3](repeated, _sc_binding[18][0])
        if first_state != repeated_state:
            raise ValueError('source_claim_transition_changed_during_reduction')
        if (_sc_binding is None or type(_sc_binding) is not tuple or len(_sc_binding) != 21
            or type(_sc_binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_binding[13]))
            or dict.get(_sc_binding[13], '_SOURCE_CLAIM_CUSTODY') is not _sc_binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in _sc_binding[18][1])
            or any(type(_sc_fn) is not _sc_FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in _sc_binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*_sc_binding[2], *_sc_binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        refreshed = _sc_binding[11][7][0](self)
        if (_sc_binding is None or type(_sc_binding) is not tuple or len(_sc_binding) != 21
            or type(_sc_binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_binding[13]))
            or dict.get(_sc_binding[13], '_SOURCE_CLAIM_CUSTODY') is not _sc_binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in _sc_binding[18][1])
            or any(type(_sc_fn) is not _sc_FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in _sc_binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*_sc_binding[2], *_sc_binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        refreshed_pin = _sc_binding[18][3]((metadata, refreshed, history), _sc_binding[18][0])
        if refreshed_pin != before:
            raise ValueError('source_claim_source_or_result_changed_after_consumer')
        if (_sc_binding is None or type(_sc_binding) is not tuple or len(_sc_binding) != 21
            or type(_sc_binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_binding[13]))
            or dict.get(_sc_binding[13], '_SOURCE_CLAIM_CUSTODY') is not _sc_binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in _sc_binding[18][1])
            or any(type(_sc_fn) is not _sc_FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in _sc_binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*_sc_binding[2], *_sc_binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        # Compose from the original immutable input/state pins. A later refresh
        # delegate cannot become a new baseline for changed transition data.
        checkpoint = (((), 'tuple', 4), *before[1:],
                      *((((3, *path), tag, data)) for path, tag, data in first_state))
        if (_sc_binding is None or type(_sc_binding) is not tuple or len(_sc_binding) != 21
            or type(_sc_binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_binding[13]))
            or dict.get(_sc_binding[13], '_SOURCE_CLAIM_CUSTODY') is not _sc_binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in _sc_binding[18][1])
            or any(type(_sc_fn) is not _sc_FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in _sc_binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*_sc_binding[2], *_sc_binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        _sc_binding[11][2][0](source_input, self, snapshot, transition, checkpoint, _sc_binding)
        return snapshot

    def source_claim_snapshot(self):
        """Expose current typed source reduction, without publication authority."""
        from .source_claim_reduction import capture_source_claims
        return capture_source_claims(self)

    def shadow_inputs(self):
        """Revalidate current inputs and durable bytes at the publication boundary."""
        from .prepared_result_retention import retained_smt_result_matches

        contexts, events, contracts, availability = [], [], {}, []
        with self._lock:
            rows = list(self._observed)
        for record, result, prior, event, abi in rows:
            projected_event = None
            current = self.prepare(record, integer_abi=abi)
            reason = "unknown-result"
            if isinstance(current, PreparationUnavailable):
                reason = current.reason
            elif isinstance(prior, PreparationUnavailable):
                reason = prior.reason
            if (
                isinstance(current, PreparedOverflowContext)
                and isinstance(prior, PreparedOverflowContext)
                and current.context == prior.context
                and current.target == prior.target
                and current.admission == prior.admission
                and current.conclusion == prior.conclusion
                and event is not None
                and self.out_dir is not None
                and retained_smt_result_matches(
                    self.out_dir, event.raw_reference, result
                )
            ):
                refreshed = adapt_smt_claim_fact(
                    record,
                    event=event,
                    expected_context=current.context,
                    expected_scope=record.binding,
                    expected_revision=record.claim_revision,
                    result=result,
                    contracts=current.contracts,
                    prepared_admission=current.admission,
                    expected_target=current.target,
                    expected_conclusion=current.conclusion,
                )
                if refreshed is not None:
                    projected_event = asdict(refreshed)
                    contexts.append(current.context)
                    events.append(refreshed)
                    contracts[CONTRACT_ID] = current.contracts[CONTRACT_ID].contract
                    reason = "retained-" + refreshed.semantic
            reference = (
                record.claim_revision.reference()
                if record.claim_revision is not None
                else None
            )
            availability.append(
                {
                    "claim_reference": reference,
                    "fact_event": projected_event,
                    "prepared_target": asdict(current.target)
                    if isinstance(current, PreparedOverflowContext)
                    else None,
                    "requested_conclusion": asdict(current.conclusion)
                    if isinstance(current, PreparedOverflowContext)
                    else None,
                    "reason": reason,
                    "assessment": "shadow-only",
                    "authoritative": False,
                    "representation": current.target.representation
                    if isinstance(current, PreparedOverflowContext)
                    else "unavailable",
                    "applicability_domain": current.target.applicability_domain
                    if isinstance(current, PreparedOverflowContext)
                    else "unavailable",
                    "effect_scope": current.conclusion.effect_scope
                    if isinstance(current, PreparedOverflowContext)
                    else "unavailable",
                }
            )
        return contexts, events, contracts, availability
