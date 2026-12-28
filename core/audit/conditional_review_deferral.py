"""Prefer an owned ready conditional review to an uncoordinated raw refinement."""
from __future__ import annotations
from .conditional_data import _conditional_field, _conditional_state, _conditional_mapping

from .conditional_review_context import ConditionalResultContext
from .prepared_claim_pipeline import PreparedClaimPipeline
from dataclasses import dataclass
from threading import RLock
from weakref import ref

_ACK_LOCK = RLock()
_ACK_ATTEMPTS = {}  # type: dict[int, ref[object]]
_ACK_PRODUCERS = {}  # type: dict[int, tuple[ref[object], ref[object]]]


@dataclass(frozen=True, eq=False)
class _OriginalConditionalAck:
    deferral: object
    config: object
    runtime: object
    outcome: object
    row: object
    gap: object
    scope: object
    _binding: object = None


class _AckBinding:
    # Strong original objects are held by the issued record, never globally.
    def __init__(self, values):
        self.values = values


def _scope_pin(scope):
    from .review_input_scope import ReviewInputScope, CapturedReviewInput
    from .knowledge_requests import KnowledgeOrigin
    from .conditional_member_copy import _conditional_builtin_pin
    if scope is None:
        return None
    if type(scope) is not ReviewInputScope or type(_conditional_field(scope, 'origin')) is not KnowledgeOrigin:
        raise ValueError("conditional ACK original scope type")
    origin, inputs = _conditional_field(scope, 'origin'), _conditional_field(scope, 'inputs')
    if type(inputs) is not tuple or len(inputs) > 512 or any(type(item) is not CapturedReviewInput for item in inputs):
        raise ValueError("conditional ACK original scope inputs")
    sources = tuple((item, _conditional_field(item, 'root'), _conditional_field(item, 'source_identity')) for item in inputs)
    primitive = _conditional_builtin_pin({"origin": {name: _conditional_field(origin, name)
        for name in ("pass_id", "file", "function", "line_start", "line_end", "source_identity")},
        "record_digest": _conditional_field(scope, 'record_digest'),
        "inputs": [{"root_label": _conditional_field(item, 'root_label'), "file": _conditional_field(item, 'file'),
                    "source_identity": _conditional_field(item, 'source_identity')} for item in inputs]})
    return origin, inputs, _conditional_field(scope, 'assessment'), sources, primitive


def _scope_pin_current(scope, original):
    if scope is None:
        return original is None
    try:
        current = _scope_pin(scope)
        return (current[0] is original[0] and current[1] is original[1]
            and current[2] is original[2] and len(current[3]) == len(original[3])
            and all(all(a is b for a, b in zip(now, before))
                    for now, before in zip(current[3], original[3]))
            and current[4] == original[4])
    except (ValueError, TypeError, AttributeError, RuntimeError):
        return False


def _row_pin(row):
    from core.coverage.journal import ReviewJournalEntry
    from .conditional_member_copy import _conditional_builtin_pin
    if type(row) is not ReviewJournalEntry:
        raise ValueError("conditional ACK original row type")
    return _conditional_builtin_pin({name: _conditional_field(row, name)
        for name in _ACK_ROW_FIELDS})


def _gap_pin(gap):
    from .conditional_member_copy import _conditional_builtin_pin
    if type(gap) is not dict:
        raise ValueError("conditional ACK original gap type")
    gap = _conditional_mapping(gap)
    return _conditional_builtin_pin({name: gap.get(name)
        for name in ("file", "name", "line_start", "line_end")})


def _ack_original(record):
    try:
        if type(record) is not _OriginalConditionalAck:
            return None
        registration = _ACK_PRODUCERS.get(id(record))
        if registration is None or registration[0]() is not record:
            return None
        binding = registration[1]()
        if type(binding) is not _AckBinding or _conditional_field(record, '_binding') is not binding:
            return None
        entry = _conditional_field(binding, 'values')
        objects = (_conditional_field(record, 'deferral'), _conditional_field(record, 'config'), _conditional_field(record, 'runtime'), _conditional_field(record, 'outcome'),
                   _conditional_field(record, 'row'), _conditional_field(record, 'gap'), _conditional_field(record, 'scope'))
        return entry if all(a is b for a, b in zip(objects, entry[1])) else None
    except (ValueError, TypeError, AttributeError):
        return None


def _ack_original_current(record, owner=None, context=None):
    """Pure bounded original data/identity check; caller holds ACK lock."""
    from .conditional_member_copy import ConditionalMemberValidatorOwner
    entry = _ack_original(record)
    if entry is None:
        return False
    try:
        state = _conditional_state(_conditional_field(record, 'config'))
        return (_conditional_field(_conditional_field(record, 'deferral'), 'config') is _conditional_field(record, 'config') and _conditional_field(_conditional_field(record, 'deferral'), 'runtime') is _conditional_field(record, 'runtime')
            and state.get("target_path") is entry[6][0] and state.get("out_dir") is entry[6][1]
            and _conditional_field(_conditional_field(record, 'outcome'), 'review_input_scope') is _conditional_field(record, 'scope')
            and _row_pin(_conditional_field(record, 'row')) == entry[2] and _gap_pin(_conditional_field(record, 'gap')) == entry[3]
            and _scope_pin_current(_conditional_field(record, 'scope'), entry[4])
            and ConditionalMemberValidatorOwner._review_ack_builtin(_conditional_field(record, 'outcome')) == entry[5][1]
            and (owner is None or entry[7] is owner and entry[8] is context))
    except (ValueError, TypeError, AttributeError, RuntimeError):
        return False


def _issue_original_ack(deferral, outcome, row, gap, scope):
    # Only this actual maintained acknowledge body creates a producer record.
    # No DTO, callback flag or equal signed row can construct its registry slot.
    import sys
    if sys._getframe(1).f_code is not _ACKNOWLEDGE_CODE:
        return None
    key = id(deferral)
    with _ACK_LOCK:
        prior = _ACK_ATTEMPTS.get(key)
        if prior is not None and prior() is deferral:
            return None
        def retired(original):
            with _ACK_LOCK:
                if _ACK_ATTEMPTS.get(key) is original:
                    _ACK_ATTEMPTS.pop(key, None)
        _ACK_ATTEMPTS[key] = ref(deferral, retired)
    from core.coverage import journal_mac
    from .conditional_member_copy import ConditionalMemberValidatorOwner, _conditional_builtin_pin
    from .orchestrator import _initial_publication_acknowledged
    # Capture BEFORE the original scope predicate, prepare(), or any physical
    # currentness callback. They may fail/mutate, never supply a new baseline.
    row_pin, gap_pin, scope_pin = _row_pin(row), _gap_pin(gap), _scope_pin(scope)
    material = ConditionalMemberValidatorOwner._review_ack_material(outcome)
    outcome_pin = ConditionalMemberValidatorOwner._review_ack_builtin(outcome)
    state = _conditional_state(_conditional_field(deferral, 'config'))
    target_value, out_value = state.get("target_path"), state.get("out_dir")
    # Compare the IMMUTABLE initially captured fields with the immutable row,
    # never re-read a later live body/list as the signed-row correspondence.
    outcome_fields = dict(outcome_pin[1])
    row_fields = dict(row_pin[1])
    hypotheses_pin = outcome_fields["hypotheses"]
    hypothesis_pin = outcome_fields["hypothesis"]
    if hypotheses_pin[0] is list and hypotheses_pin[1]:
        expected_hypotheses_pin = hypotheses_pin
    elif hypothesis_pin[0] is str and hypothesis_pin[1]:
        expected_hypotheses_pin = _conditional_builtin_pin([
            {"mechanism": hypothesis_pin[1], "confidence": "unknown"}])
    else:
        expected_hypotheses_pin = _conditional_builtin_pin([])
    if (material is None or journal_mac.entry_provenance(row) != journal_mac.ROW_VERIFIED
            or row_fields["body"] != outcome_fields["body"]
            or row_fields["file"] != outcome_fields["file"]
            or row_fields["function"] != outcome_fields["function"]
            or row_fields["verdict"] != outcome_fields["status"]
            or row_fields["hypotheses"] != expected_hypotheses_pin
            or not _initial_publication_acknowledged(row, outcome, gap,
                target_path=target_value, source_scope=scope)):
        return None
    record = _OriginalConditionalAck(deferral, _conditional_field(deferral, 'config'), _conditional_field(deferral, 'runtime'),
        outcome, row, gap, scope)
    token = id(record)
    def gone(original):
        with _ACK_LOCK:
            entry = _ACK_PRODUCERS.get(token)
            if entry is not None and entry[0] is original:
                _ACK_PRODUCERS.pop(token, None)
    entry = [ref(record, gone), (deferral, _conditional_field(deferral, 'config'), _conditional_field(deferral, 'runtime'), outcome, row, gap, scope),
             row_pin, gap_pin, scope_pin, (material, outcome_pin), (target_value, out_value), None, None, False]
    binding = _AckBinding(entry)
    object.__setattr__(record, "_binding", binding)
    with _ACK_LOCK:
        _ACK_PRODUCERS[token] = (ref(record, gone), ref(binding))
        if not _ack_original_current(record):
            entry[9] = True
            return None
    return record


def _claim_original_ack(record, owner, context, outcome):
    """One-use final pure claim, called after physical checks outside locks."""
    try:
        with _ACK_LOCK:
            entry = _ack_original(record)
            if entry is None or entry[9]:
                return None
            entry[9] = True  # Burn before every final refusal; no retry/new baseline.
            if _conditional_field(record, 'outcome') is not outcome or _conditional_field(_conditional_field(record, 'deferral'), 'context') is not context or not _ack_original_current(record):
                return None
            entry[7], entry[8] = owner, context
            return (outcome, entry[5][0], entry[5][1], record)
    except (ValueError, TypeError, AttributeError):
        return None


def _original_ack_identity_current(record, owner, context, outcome):
    try:
        with _ACK_LOCK:
            entry = _ack_original(record)
            return (entry is not None and entry[9] is True and _conditional_field(record, 'outcome') is outcome
                and _ack_original_current(record, owner, context))
    except (ValueError, TypeError, AttributeError):
        return False



class ConditionalReviewDeferral:
    """Initial journal ACK precedes the existing coordinator's next reservation.

    This owns only an unpublished preparation, not a new scheduler or grant.
    New/null reviews still withdraw their previous conditional declarations.
    """
    def __init__(self, config, runtime):
        pipeline = getattr(config, "prepared_claim_pipeline", None)
        self.pipeline = pipeline if type(pipeline) is PreparedClaimPipeline else None
        self.runtime = runtime
        self.config = config
        self.context: ConditionalResultContext | None = None
        self.acknowledged = False

    def prepare(self, ctx, outcome):
        # Normal source-context preparation can initialise the adapter lazily.
        if _conditional_field(self, 'pipeline') is None:
            pipeline = getattr(_conditional_field(self, 'config'), "prepared_claim_pipeline", None)
            if type(pipeline) is PreparedClaimPipeline:
                self.pipeline = pipeline
        if (_conditional_field(self, 'context') is not None or _conditional_field(self, 'pipeline') is None or _conditional_field(self, 'runtime') is None
                or not _conditional_field(self, 'runtime').client_lifetime_valid()):
            return False
        value = _conditional_field(self, 'pipeline').conditional_review_context_for_outcome(outcome)
        if (type(value) is not ConditionalResultContext or not value.current(ctx)
                or not value.current(_conditional_field(_conditional_field(self, 'config'), 'target_path'))):
            return False
        self.context = value
        return True

    def acknowledge(self, ctx, outcome, *, acknowledgement=None, gap=None, source_scope=None):
        from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
        try:
            producer = _issue_original_ack(self, outcome, acknowledgement, gap, source_scope)
        except (LLMBudgetExceededError, LLMCallAdmissionRefused):
            raise
        except Exception:
            return
        if producer is None:
            return
        self.acknowledged = True
        if _conditional_field(self, 'context') is None:
            self.prepare(ctx, outcome)
        value = _conditional_field(self, 'context')
        if value is None or _conditional_field(self, 'pipeline') is None or _conditional_field(self, 'runtime') is None:
            return
        offered = refused = False
        from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
        try:
            current = _conditional_field(self, 'pipeline').conditional_review_context_for_outcome(outcome)
            if (current is value and value.pending_current(ctx)
                    and value.pending_current(_conditional_field(_conditional_field(self, 'config'), 'target_path'))
                    and _conditional_field(value, '_owner')._acknowledge_review_context(value, outcome, producer)
                    and value.bind_runtime(_conditional_field(self, 'runtime'))):
                ready = dict(ctx)
                ready["conditional_result_context"] = value
                from .knowledge_resume_normal import original_normal_runtime
                # The original runtime would refuse the re-review that carries it,
                # and with it a study answer for the same function.
                refused = (original_normal_runtime(_conditional_field(self, 'config'))
                           is _conditional_field(self, 'runtime'))
                offered = not refused and _conditional_field(self, 'runtime').offer_context_delta(ready, kind="conditional_source_model", version=value.version)
        except (LLMBudgetExceededError, LLMCallAdmissionRefused):
            raise
        except Exception:
            offered = False
        from .record import append_audit_log
        try:
            append_audit_log(_conditional_field(_conditional_field(self, 'config'), 'out_dir'), {"action": "conditional_refinement_deferred",
                "file": _conditional_field(outcome, 'file'), "function": _conditional_field(outcome, 'function'), "line_start": _conditional_field(outcome, 'line'),
                "reason": "owned_conditional_context_offered" if offered
                          else "conditional_context_unsupported_by_runtime" if refused
                          else "conditional_context_offer_unavailable",
                "authoritative": False})
        except (OSError, ValueError, TypeError):
            pass

    def close(self):
        value, self.context = _conditional_field(self, 'context'), None
        if value is not None and not self.acknowledged and _conditional_field(self, 'pipeline') is not None:
            _conditional_field(self, 'pipeline').discard_conditional_review_context(value)


# Definition-epoch pins; no function-count or replaceable callback flag guards.
_ACKNOWLEDGE_CODE = ConditionalReviewDeferral.acknowledge.__code__
from core.coverage.journal import ReviewJournalEntry as _OriginalAckRow
_ACK_ROW_FIELDS = tuple(_OriginalAckRow.__dataclass_fields__)
