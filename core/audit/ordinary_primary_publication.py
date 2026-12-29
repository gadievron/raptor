"""Original ordinary publication joins processing to a durable signed commit.

Original normal runtimes select this path. Fresh SDK completion and
revalidated prior DATA use distinct provenance; cached DATA cannot become a
fresh native return. Other proof families retain their own admission guards.
"""
from __future__ import annotations

from types import FunctionType as _DifferentialFunctionType
from types import FunctionType as _BinaryFunctionType, ModuleType as _BinaryModuleType
from .binary_endpoint_registry import (SEALED_CHECKER as _BINARY_CHECKER_BINDING,
    SEALED_ACCESSOR as _BINARY_ACCESSOR_BINDING,
    PEERS as _BINARY_ENDPOINT_PEERS, seal_endpoints as _seal_binary_endpoint_catalog)

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, fields, MISSING
from functools import wraps
from hashlib import sha256
import sys
from pathlib import Path
from threading import RLock
from _thread import LockType as _OriginalLockType, RLock as _OriginalRLockType
from types import CodeType, FunctionType, GetSetDescriptorType, MemberDescriptorType, CellType
from uuid import uuid4
from typing import TYPE_CHECKING

if TYPE_CHECKING is True:
    from typing import TypeGuard

    _FunctionBinding = tuple[dict[object, object], str, FunctionType, CodeType, None, dict[object, object] | None]
from weakref import ref, ReferenceType
from core.coverage.ordinary_commit import (
    _capture_g_layout, _check_g_layout, _read_g_fields, _identity_get, _identity_set, _identity_pop,
    _SHARED_DICTIONARY_DESCRIPTOR,
    _g_builtin_pin, _g_clone_data, _raw_snapshot, _original_journal_layout, _construct_g_record,
)
from .ordinary_primary_native import (
    original_primary_outcome_identity_current as _native_identity_current,
    original_primary_outcome_physical_current as _native_source_current,
)
from .original_glance_members import _native_result_witness
from core.coverage.journal import ReviewJournalEntry as _OriginalJournalEntry

_SOURCE_CLAIM_CUSTODY = None
_SOURCE_CLAIM_ENROLL = None
_LOCK = RLock()
_SELECTIONS = {}  # type: dict[int, tuple[ref[object], ref[object]]]
_EPOCH = ContextVar("original_ordinary_g_processor", default=None)
_EPOCHS = {}  # type: dict[int, tuple[ref[object], tuple[object, ...]]]
_TICKETS = {}  # type: dict[int, tuple[ref[object], tuple[object, ...]]]
_PENDING = {}  # type: dict[int, tuple[ref[object], tuple[object, ...]]]
_COMMITS = {}  # type: dict[int, tuple[ref[object], tuple[object, ...]]]
_COLLECTOR_ENTRIES = {}  # type: dict[int, tuple[ref[object], tuple[object, ...]]]
_FLOW_ACKS = {}  # type: dict[int, tuple[ref[object], tuple[int, ...]]]
_DERIVED = {}  # type: dict[int, tuple[ref[object], ref[object]]]
_REQUIRED_SCOPES = {}  # type: dict[int, ref[object]]
_RUNTIME_REVIEW_CODE = None
_PROCESSOR_CODE = None
_COLLECTOR_CODE = None
_OUTCOME_TYPE = None
_RESULT_TYPE = None
_RESULT_LAYOUT = None
_REASONED_OWNER_LAYOUT = None
_REASONED_OWNER_NAMES = ()
_OUTCOME_NAMES = ()
_ENTRY_NAMES = _original_journal_layout()[1]
_LAYOUTS = {}  # type: dict[type[object], tuple[type[object], tuple[str, ...], tuple[type[object], ...], GetSetDescriptorType | None, tuple[MemberDescriptorType, ...] | None, tuple[tuple[type[object], str, object], ...]]]
_DEFAULTS = {}  # type: dict[type[object], tuple[object, ...]]
_FAILED_RECOVERY_LOCAL_POLICY = None
_FAILED_RECOVERY_PRODUCERS = None
_GENERATION_CODES = None
_GENERATION_RETURN_CODES = None
_CALLEE_PRODUCERS = None
_CALLEE_READER_BINDING = None
_CALLEE_LOCAL_POLICY = None
_CALLEE_HISTORICAL_CUSTODY = None
_CALLEE_LOOKUP_BINDING = None
_CALLEE_ORIGINAL_BINDING = None
_CALLEE_CLASS_CUSTODY = None
_CALLEE_CONTEXT_CUSTODY = None
_CALLEE_CLOSE_BINDING = None
_CALLEE_STATE_CUSTODY = None
_CALLEE_PACKET_CUSTODY = None
_SCALAR_PRODUCERS = None
_CALLER_PANEL_PRODUCERS = None
_CALLER_PANEL_READER_BINDING = None
_CALLER_PANEL_BINDINGS = None
_CALLER_PANEL_LOOKUP_BINDING = None
_PANEL_PUBLICATION_LOOKUP_BINDING = None
_PANEL_PUBLICATION_ORIGINAL_BINDING = None
_CALLER_PANEL_METADATA_CUSTODY = None
_CALLER_PANEL_AGGREGATE_PRODUCER = None
_CALLER_PANEL_HISTORY_PRODUCER = None
_CALLER_PANEL_CLASS_CUSTODY = None
_CALLER_PANEL_RETAINED_CUSTODY = None
_CALLER_PANEL_CLOSE_BINDING = None
_STUDY_FAILURE_CUSTODY = None
_PANEL_CLOSE_BINDING = None
_SCALAR_READER_BINDING = None
_SCALAR_REFUSAL_BINDING = None
_TICKET_CODES = ()  # type: tuple[CodeType, ...] | list[CodeType]
_PANEL_TICKET_CODE = None
_PANEL_READER_BINDINGS = None
_PANEL_LOOKUP_BINDING: _FunctionBinding | None = None
_PANEL_WORKER_CUSTODY = None
_PANEL_METADATA_CUSTODY = None
_PANEL_SC_CUSTODY = None
_PANEL_REPLACEMENT_CUSTODY = None
_PANEL_WEAK_GC_CUSTODY = None
_PANEL_LIFETIME_CUSTODY = None
_PANEL_LIFETIME_METADATA_CUSTODY = None
_PANEL_READER_SPECS = (('original_assessment_owner_current', ('owner',), (), None), ('original_assessment_owner_retired_current', ('owner',), (), None), ('original_panel_participant_current', ('owner',), (), None), ('begin_original_panel', ('runtime', 'config', 'ctx', 'handles'), ('family',), None), ('begin_original_member', ('session', 'effective_model', 'context', 'handle'), (), None), ('end_original_member', ('member', 'token'), (), None), ('original_panel_capture_required', ('runtime', 'config', 'ctx', 'origin'), (), None), ('original_panel_member_owner', ('runtime', 'config', 'ctx', 'origin', 'attempt_id'), (), None), ('remember_original_panel_observation', ('runtime', 'owner', 'receipt', 'outcome'), (), None), ('original_panel_observation', ('runtime', 'ctx', 'origin', 'attempt_id'), (), None), ('original_panel_observation_current', ('receipt', 'observation'), (), None), ('capture_original_member_return', ('runtime', 'config', 'ctx', 'outcome', 'receipt'), (), None), ('bind_original_member_dict', ('member', 'row'), (), None), ('bind_original_task_copy', ('session', 'handle', 'incoming', 'outgoing'), (), None), ('capture_original_panel_decision', ('session', 'per_model', 'failed', 'merged', 'correlation', 'result'), ('reviewers', 'aggregator'), None), ('original_panel_decision_current', ('decision', 'result'), ('physical',), (('physical', False),)), ('bind_original_panel_outcome', ('session', 'result', 'incoming'), (), None), ('original_panel_evidence_current', ('evidence', 'epoch', 'native'), ('physical',), (('physical', False),)), ('original_panel_ticket', ('ticket',), (), None), ('original_panel_material_witness', ('ticket',), (), None), ('original_panel_accounting_packet', ('ticket',), (), None), ('retire_original_panel_epoch', ('epoch',), (), None), ('retire_original_panel_runtime', ('runtime',), (), None), ('retire_original_panel', ('session',), (), None), ('_bound', ('name',), (), None), ('record_original_panel_factory', ('wrapper', 'original', 'passes'), (), None), ('record_original_panel_configuration', ('runtime', 'config', 'context'), (), None), ('original_self_consistency_selected', ('runtime', 'config', 'passes'), (), None), ('original_cross_model_selected', ('runtime', 'config', 'passes'), (), None), ('bind_original_panel_handles', ('session', 'handles'), (), None), ('original_panel_dispatch_keys', ('session', 'handles'), (), None), ('original_panel_handle_model', ('session', 'handle'), (), None), ('original_panel_adapter_current', ('session', 'adapter'), (), None), ('original_panel_replacement_current', ('session',), ('physical',), (('physical', False),)), ('original_panel_replacement_attempt', ('runtime', 'config', 'ctx', 'origin', 'attempt_id', 'owner', 'receipt'), (), None), ('original_panel_replacement_failure', ('runtime', 'config', 'ctx', 'origin', 'attempt_id', 'owner', 'receipt', 'error'), (), None), ('record_original_panel_processed_replacement', ('ticket', 'outcome', 'material'), (), None), ('publish_original_panel_replacement', ('outcome', 'acknowledgement', 'gap', 'result', 'reviewed_outcomes'), (), None), ('restore_original_panel_replacement', ('owner', 'result', 'reviewed_outcomes'), (), None), ('drain_original_panel_weak_metadata', ('runtime',), (), None), ('_original_submission_row', ('key',), (), None), ('_original_submission_transition', ('key', 'expected', 'state'), (), None), ('capture_original_panel_submission', ('session', 'task', 'handle', 'copied_context', 'runner'), (), None), ('bind_original_panel_future', ('key', 'future'), (), None), ('start_original_panel_task', ('session', 'handle'), (), None), ('_original_future_snapshot', ('future',), (), None), ('original_panel_task_quiescent', ('key',), (), None), ('original_panel_task_cleanup', ('session',), (), None), ('_original_dispatch_row', ('session',), (), None), ('bind_original_panel_dispatch_submission', ('session', 'submission'), (), None), ('original_panel_lifetime_quiescent', ('session',), (), None), ('before_original_panel_lifetime', ('runtime', 'config', 'ctx'), (), None), ('original_panel_task_current', ('session', 'handle'), (), None), ('original_panel_executor_current', (), (), None), ('original_panel_dispatch_cleanup', ('session',), (), None), ('original_panel_occurrence_quiescent', ('runtime', 'occurrence'), (), None), ('claim_original_panel_slot', ('result', 'reviewed_outcomes', 'occurrence'), (), None), ('original_panel_claim_map_storage', ('owner', 'result', 'reviewed_outcomes', 'occurrence'), (), None), ('original_panel_claim_current', ('owner', 'result', 'occurrence'), (), None), ('finish_original_panel_claim', ('owner', 'result', 'reviewed_outcomes'), (), None), ('original_panel_claim_cleanup', ('runtime', 'config'), (), None), ('record_original_panel_member_return', ('session', 'outcome', 'receipt', 'reported'), (), None), ('_original_panel_report_selection', ('session',), (), None), ('record_original_panel_adoption', ('outcome', 'acknowledgement', 'gap', 'result'), (), None), ('record_original_panel_restoration', ('result', 'replacement', 'generation', 'material'), (), None), ('capture_original_panel_report', ('result', 'config'), (), None), ('write_original_panel_report', ('carrier', 'result', 'config'), (), None), ('drain_original_panel_destroyed_workitems', ('runtime',), (), None))  # type: tuple[tuple[str, tuple[str, ...], tuple[str, ...], tuple[tuple[str, bool], ...] | None], ...]
_PENDING_CODES = ()  # type: tuple[CodeType, ...]
_MISSING = object()


def _g_read(value, name):
    layout = _LAYOUTS.get(type(value))
    if layout is None:
        raise ValueError("ordinary_G_unregistered_data_layout")
    return _read_g_fields(value, layout)[name]


def _g_write(value, name, data):
    layout = _LAYOUTS.get(type(value))
    if layout is None:
        raise ValueError("ordinary_G_unregistered_write_layout")
    _read_g_fields(value, layout)  # Refuse layout/key changes BEFORE any write.
    cls,names,_mro,dictionary,slots,_observed = layout
    if name not in names:
        raise ValueError("ordinary_G_non_original_field_write")
    if slots is not None:
        MemberDescriptorType.__set__(slots[names.index(name)], value, data)
    else:
        raw = GetSetDescriptorType.__get__(dictionary,value,cls)
        dict.__setitem__(raw,name,data)


def _new_private(cls,*args,**kwargs):
    layout = _LAYOUTS.get(cls)
    defaults = _DEFAULTS.get(cls)
    if layout is None or defaults is None or len(args) > len(layout[1]):
        raise ValueError("ordinary_G_original_private_constructor")
    names = layout[1]
    supplied = tuple(dict.items(kwargs))
    if any(type(key) is not str or key not in names for key,_ in supplied):
        raise ValueError("ordinary_G_private_keyword_shape")
    values = dict(zip(names,defaults))
    for name,value in zip(names,args):
        values[name] = value
    for name,value in supplied:
        if name in names[:len(args)]:
            raise ValueError("ordinary_G_duplicate_private_argument")
        values[name] = value
    if any(value is MISSING for value in values.values()):
        raise ValueError("ordinary_G_required_private_argument")
    return _construct_g_record(layout,values)


def _processing_fields(ticket):
    return _read_g_fields(ticket, _LAYOUTS[_Processing])


def _ticket_pin_fields(pin):
    return _read_g_fields(pin, _LAYOUTS[_TicketPin])



def _protected(error):
    from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
    return not isinstance(error, Exception) or isinstance(error, (LLMBudgetExceededError, LLMCallAdmissionRefused))


def _cleanup(operation, primary):
    try:
        operation()
    except BaseException as error:
        if primary is None or (_protected(error) and not _protected(primary)):
            raise
        try:
            BaseException.add_note(primary, "ordinary G owned cleanup failed")
        except BaseException:
            pass


def _caller(code):
    return code is not None and sys._getframe(2).f_code is code


@dataclass(eq=False, slots=True, weakref_slot=True)
class _Selection:
    runtime: object
    config: object
    namespace: object
    active: bool = True


@contextmanager
def _original_ordinary_g_candidate(config, runtime):
    """Explicit lexical selection for original-runtime controls.

    Original normal runtimes select this producer automatically. This scope
    itself grants no completion receipt, allowance or result capability.
    """
    from .knowledge_resume_normal import original_normal_runtime
    from .knowledge_resume_runtime_hooks import original_controller
    if (original_normal_runtime(config) is not runtime or runtime._accounting_config is not config
            or config._knowledge_checkpoint_requirement != "required"
            or original_controller(runtime) is None):
        raise ValueError("ordinary_G_candidate_requires_original_normal_factory")
    selected = _new_private(_Selection, runtime, config, runtime._foundation_namespace)
    with _LOCK:
        if _identity_get(_SELECTIONS, runtime, _MISSING) is not _MISSING:
            raise ValueError("ordinary_G_candidate_already_selected")
        _identity_set(_SELECTIONS, runtime, ref(selected))
    primary = None
    try:
        yield selected
    except BaseException as error:
        primary = error
        raise
    finally:
        def retire():
            with _LOCK:
                _g_write(selected, 'active', False)
                if _identity_get(_SELECTIONS, runtime, lambda: None)() is selected:
                    _identity_pop(_SELECTIONS, runtime, None)
        _cleanup(retire, primary)


def _selection(runtime,config):
    """Automatic original native COLD-profile selection; warm provenance separate."""
    from .knowledge_resume_normal import original_normal_runtime
    from .knowledge_resume_runtime_hooks import original_controller
    if (runtime._accounting_config is not config or original_normal_runtime(config) is not runtime
            or config._knowledge_checkpoint_requirement!='required' or original_controller(runtime) is None):
        return None
    with _LOCK:
        value=_identity_get(_SELECTIONS,runtime,lambda:None)()
        if value is None:
            value=_new_private(_Selection,runtime,config,runtime._foundation_namespace)
            _identity_set(_SELECTIONS,runtime,ref(value))
    return value if (type(value) is _Selection and _g_read(value,'active') is True
        and _g_read(value,'runtime') is runtime and _g_read(value,'config') is config
        and _g_read(value,'namespace') is runtime._foundation_namespace) else None


@dataclass(eq=False, slots=True, weakref_slot=True)
class _Processor:
    original: object
    gap: object
    config: object
    runtime: object
    result: object
    selection: object
    required: bool = False
    ticket: object = None
    active: bool = True
    next_generation: object = None
    generation_history: tuple = ()
    reasoned_storage: object = None


@dataclass(eq=False, slots=True, weakref_slot=True)
class _ReasonedStorage:
    values: object


def original_initial_processor(original, *, source_claim_bootstrap=False):
    global _REASONED_OWNER_LAYOUT, _REASONED_OWNER_NAMES
    global _PROCESSOR_CODE, _OUTCOME_TYPE, _OUTCOME_NAMES, _RESULT_TYPE, _RESULT_LAYOUT
    module = sys.modules.get("core.audit.orchestrator")
    if (type(original) is not FunctionType or module is None
            or vars(module).get("_review_one_function_impl") is not original
            or original.__globals__ is not vars(module) or _PROCESSOR_CODE is not None):
        raise ValueError("ordinary_G_not_original_initial_processor")
    _PROCESSOR_CODE = original.__code__
    _RESULT_TYPE = vars(module).get("OrchestratorResult")
    _RESULT_LAYOUT = _capture_g_layout(_RESULT_TYPE, ("_lock", "outcomes"))
    from .assessment_publication import AssessmentOwner
    _REASONED_OWNER_NAMES = tuple(field.name for field in fields(AssessmentOwner))
    _REASONED_OWNER_LAYOUT = _capture_g_layout(AssessmentOwner, _REASONED_OWNER_NAMES)
    _OUTCOME_TYPE = vars(module).get("ReviewOutcome")
    if type(_OUTCOME_TYPE) is not type:
        raise ValueError("ordinary_G_original_outcome_type_unavailable")
    _OUTCOME_NAMES = tuple(field.name for field in fields(_OUTCOME_TYPE))
    _LAYOUTS[_OUTCOME_TYPE] = _capture_g_layout(_OUTCOME_TYPE, _OUTCOME_NAMES)
    global _SOURCE_CLAIM_ENROLL
    global original_source_claim_parent, original_source_claim_reader, _SOURCE_CLAIM_READER_ENROLL
    source_binding = None
    reader_binding = None
    source_issued_row = None
    reader_issued_row = None

    def original_source_claim_parent():
        if (type(source_issued_row) is not tuple or len(source_issued_row) != 1
                or source_binding is not source_issued_row[0]):
            raise RuntimeError('source_claim_reader_definitions_changed')
        return source_issued_row[0]

    def original_source_claim_reader():
        if (type(source_issued_row) is not tuple or len(source_issued_row) != 1
                or type(reader_issued_row) is not tuple or len(reader_issued_row) != 2
                or source_binding is not source_issued_row[0]
                or reader_binding is not reader_issued_row[0]
                or reader_issued_row[1] is not source_issued_row[0]):
            raise RuntimeError('source_claim_reader_definitions_changed')
        return reader_issued_row[0]

    def _SOURCE_CLAIM_READER_ENROLL(binding):
        nonlocal reader_binding, reader_issued_row
        caller = sys._getframe(1)
        if (reader_binding is not None or reader_issued_row is not None
                or type(source_issued_row) is not tuple or len(source_issued_row) != 1
                or source_binding is not source_issued_row[0] or type(binding) is not tuple
                or len(binding) != 7 or binding[0] is not source_binding
                or caller.f_code is not source_binding[11][12][1]
                or caller.f_globals is not source_binding[11][12][2]):
            raise ValueError('source_claim_reader_G_enrollment_closed')
        reader_binding = binding
        reader_issued_row = (binding, source_issued_row[0])

    source_accessors = tuple((fn, fn.__code__, fn.__globals__, fn.__defaults__, fn.__kwdefaults__,
        fn.__closure__, tuple(fn.__closure__ or ()), alias) for fn, alias in (
            (original_source_claim_parent, 'original_source_claim_parent'),
            (original_source_claim_reader, 'original_source_claim_reader'),
            (_SOURCE_CLAIM_READER_ENROLL, '_SOURCE_CLAIM_READER_ENROLL')))

    def enroll_source(binding):
        nonlocal source_binding, source_issued_row
        if (source_binding is not None or source_issued_row is not None
                or type(binding) is not tuple or len(binding) != 21
                or binding[0] is not original.__code__):
            raise ValueError('source_claim_original_G_enrollment_closed')
        source_binding = binding
        source_issued_row = (binding,)

    _SOURCE_CLAIM_ENROLL = enroll_source

    @wraps(original)
    def run(gap, shared, config, review_fn, result, *args, **kwargs):
        if source_binding is not None or source_issued_row is not None:
            if (type(source_issued_row) is not tuple or len(source_issued_row) != 1
                    or source_binding is not source_issued_row[0]):
                raise RuntimeError('source_claim_reader_definitions_changed')
        runtime = kwargs.get("knowledge_runtime")
        selection = None if runtime is None else _selection(runtime, config)
        if selection is None:
            return original(gap, shared, config, review_fn, result, *args,
                            _source_claim_binding=source_binding, **kwargs)
        if original.__code__ is not _PROCESSOR_CODE:
            raise ValueError("ordinary_G_original_processor_code_changed")
        epoch = _new_private(_Processor, original, gap, config, runtime, result, selection,
            reasoned_storage=_capture_reasoned_storage(runtime))
        storage = _g_read(epoch, 'reasoned_storage')
        values = _g_read(storage, 'values')
        # Keep actual original tuple/epoch alive until genuine runtime close.
        # Explicit revocation releases these strong refs outside semantic locks.
        enrollment = (ref(selection), ref(runtime), ref(config), False,
                      ref(storage), values, epoch)
        with _LOCK:
            _identity_set(_EPOCHS, epoch, enrollment)
        token = _EPOCH.set(epoch)
        primary = None
        try:
            return original(gap, shared, config, review_fn, result, *args,
                            _source_claim_binding=source_binding, **kwargs)
        except BaseException as error:
            primary = error
            raise
        finally:
            def retire():
                try:
                    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
                        raise ValueError('original_panel_lookup_binding_changed')
                    _PANEL_LOOKUP_BINDING[2]('retire_original_panel_epoch')(epoch)
                finally:
                    try:
                        _g_write(epoch, 'active', False)
                    finally:
                        _EPOCH.reset(token)
            _cleanup(retire, primary)
    return (run, source_accessors) if source_claim_bootstrap else run


def seal_original_runtime_review(original):
    global _RUNTIME_REVIEW_CODE
    module = sys.modules.get("core.audit.knowledge_runtime")
    owner = None if module is None else vars(module).get("AuditKnowledgeRuntime")
    if (type(original) is not FunctionType or owner is None or owner.wrap_review is not original
            or original.__globals__ is not vars(module) or _RUNTIME_REVIEW_CODE is not None):
        raise ValueError("ordinary_G_not_original_runtime_review")
    matches = [value for value in original.__code__.co_consts
               if type(value) is CodeType and value.co_name == "review"]
    if len(matches) != 1:
        raise ValueError("ordinary_G_original_runtime_code_unavailable")
    _RUNTIME_REVIEW_CODE = matches[0]
    return original


def seal_original_collector(original):
    global _COLLECTOR_CODE
    module = sys.modules.get("core.audit.collector")
    if (type(original) is not FunctionType or module is None
            or vars(module).get("append_journal_for_outcome") is not original
            or original.__globals__ is not vars(module) or _COLLECTOR_CODE is not None):
        raise ValueError("ordinary_G_not_original_canonical_collector")
    _COLLECTOR_CODE = original.__code__
    return original


def _epoch():
    epoch = _EPOCH.get()
    with _LOCK:
        pins = _identity_get(_EPOCHS, epoch) if type(epoch) is _Processor else None
    if pins is None:
        return None
    from .knowledge_calls import KnowledgeCallRefused
    if not _reasoned_storage_current(epoch):
        raise KnowledgeCallRefused('ordinary_G_original_processor_storage_changed')
    if (type(_g_read(epoch, 'required')) is not bool or _g_read(epoch, 'required') is not pins[3]
            or _g_read(epoch, 'active') is not True or any(pointer() is not value for pointer, value in zip(pins[:3],
                (_g_read(epoch, 'selection'), _g_read(epoch, 'runtime'), _g_read(epoch, 'config'))))):
        raise KnowledgeCallRefused("ordinary_G_original_processor_identity_changed")
    if _selection(_g_read(epoch, 'runtime'), _g_read(epoch, 'config')) is not _g_read(epoch, 'selection'):
        if pins[3]:
            raise KnowledgeCallRefused("ordinary_G_required_selection_retired")
        return None
    return epoch


def require_original_worker(config, runtime, gap):
    if not _caller(_PROCESSOR_CODE):
        raise ValueError("ordinary_G_worker_not_actual_processor")
    epoch = _epoch()
    if epoch is None:
        return
    if _g_read(epoch, 'config') is not config or _g_read(epoch, 'runtime') is not runtime or _g_read(epoch, 'gap') is not gap:
        raise ValueError("ordinary_G_processor_namespace_changed")
    # Required BEFORE source/SDK capture and independently of consume success.
    with _LOCK:
        original = _identity_get(_EPOCHS, epoch)
        if original is None:
            raise ValueError('ordinary_G_required_epoch_retired')
        _identity_set(_EPOCHS, epoch, (*original[:3], True, *original[4:]))
        _g_write(epoch, 'required', True)


def original_capture_required(runtime, config, ctx, origin):
    if not _caller(_RUNTIME_REVIEW_CODE):
        raise ValueError("ordinary_G_capture_not_actual_runtime")
    epoch = _epoch()
    if epoch is None:
        return False
    if (not _g_read(epoch, 'required') or _g_read(epoch, 'runtime') is not runtime or _g_read(epoch, 'config') is not config
            or (origin.file, origin.function, origin.line_start) != runtime._gap_key(_g_read(epoch, 'gap'))):
        raise ValueError("ordinary_G_required_capture_namespace_changed")
    if _g_read(epoch,'ticket') is not None:
        from .ordinary_generation_transition import require_original_child
        require_original_child(runtime,config,ctx,origin)
    return True


def _copy_outcome(incoming, binary_receipt=None):
    _bc=_BINARY_CHECKER_BINDING
    _bf=_bc[0]
    if (type(_bf) is not _BinaryFunctionType or _bf.__code__ is not _bc[1]
            or _bf.__globals__ is not _bc[2] or _bf.__defaults__ is not None
            or _bf.__kwdefaults__ is not None or _bf.__closure__ is not _bc[9]
            or tuple(id(_bcell.cell_contents) for _bcell in _bc[9])!=_bc[10]
            or type(_bc[2]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[2])))).issubset((id(str),))
            or dict.get(_bc[2],'binding_current') is not _bf
            or type(_bc[5]) is not _BinaryModuleType
            or _BinaryModuleType.__getattribute__(_bc[5],'__dict__') is not _bc[2]
            or type(_bc[7]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[7])))).issubset((id(str),))
            or dict.get(_bc[7],'modules') is not _bc[8]
            or type(_bc[8]) is not dict or not frozenset(map(id,map(type,dict.keys(dict.copy(_bc[8]))))).issubset((id(str),))
            or dict.get(_bc[8],_bc[6]) is not _bc[5]
            or type(_BINARY_ENDPOINT_PEERS) is not dict
            or not frozenset(map(id,map(type,dict.keys(_BINARY_ENDPOINT_PEERS)))).issubset((id(str),))):
        raise ValueError('original_binary_endpoint_checker_changed')
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_native_current',)):
        raise ValueError('original_binary_endpoint_definition_changed')
    _bc=_BINARY_CHECKER_BINDING
    _bf=_bc[0]
    if (type(_bf) is not _BinaryFunctionType or _bf.__code__ is not _bc[1]
            or _bf.__globals__ is not _bc[2] or _bf.__defaults__ is not None
            or _bf.__kwdefaults__ is not None or _bf.__closure__ is not _bc[9]
            or tuple(id(_bcell.cell_contents) for _bcell in _bc[9])!=_bc[10]
            or type(_bc[2]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[2])))).issubset((id(str),))
            or dict.get(_bc[2],'binding_current') is not _bf
            or type(_bc[5]) is not _BinaryModuleType
            or _BinaryModuleType.__getattribute__(_bc[5],'__dict__') is not _bc[2]
            or type(_bc[7]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[7])))).issubset((id(str),))
            or dict.get(_bc[7],'modules') is not _bc[8]
            or type(_bc[8]) is not dict or not frozenset(map(id,map(type,dict.keys(dict.copy(_bc[8]))))).issubset((id(str),))
            or dict.get(_bc[8],_bc[6]) is not _bc[5]
            or type(_BINARY_ENDPOINT_PEERS) is not dict
            or not frozenset(map(id,map(type,dict.keys(_BINARY_ENDPOINT_PEERS)))).issubset((id(str),))):
        raise ValueError('original_binary_endpoint_checker_changed')
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_native_current',)):
        raise ValueError('original_binary_endpoint_definition_changed')
    _bc=_BINARY_CHECKER_BINDING
    _bf=_bc[0]
    if (type(_bf) is not _BinaryFunctionType or _bf.__code__ is not _bc[1]
            or _bf.__globals__ is not _bc[2] or _bf.__defaults__ is not None
            or _bf.__kwdefaults__ is not None or _bf.__closure__ is not _bc[9]
            or tuple(id(_bcell.cell_contents) for _bcell in _bc[9])!=_bc[10]
            or type(_bc[2]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[2])))).issubset((id(str),))
            or dict.get(_bc[2],'binding_current') is not _bf
            or type(_bc[5]) is not _BinaryModuleType
            or _BinaryModuleType.__getattribute__(_bc[5],'__dict__') is not _bc[2]
            or type(_bc[7]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[7])))).issubset((id(str),))
            or dict.get(_bc[7],'modules') is not _bc[8]
            or type(_bc[8]) is not dict or not frozenset(map(id,map(type,dict.keys(dict.copy(_bc[8]))))).issubset((id(str),))
            or dict.get(_bc[8],_bc[6]) is not _bc[5]
            or type(_BINARY_ENDPOINT_PEERS) is not dict
            or not frozenset(map(id,map(type,dict.keys(_BINARY_ENDPOINT_PEERS)))).issubset((id(str),))):
        raise ValueError('original_binary_endpoint_checker_changed')
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_native_current',)):
        raise ValueError('original_binary_endpoint_definition_changed')
    if (type(incoming) is not _OUTCOME_TYPE
            or _g_read(incoming,'binary_publication_scope') is not None
                and (binary_receipt is None or not ((_binary_call_args:=(binary_receipt,incoming)),(_binary_call_kwargs:={'physical':True}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','binary_native_current') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4])):
        raise ValueError("ordinary_G_unsupported_incoming_family")
    changes = {}
    for name in _OUTCOME_NAMES:
        value = _g_read(incoming, name)
        if name in ("review_input_scope", "binary_publication_scope", "claim_refutations"):
            continue  # Exact opaque source/refuter identities, never deepcopy.
        if type(value) is set or type(value) is frozenset:
            length = len(value)
            if length > 256:
                raise ValueError("ordinary_G_incoming_tool_set")
            captured = tuple(value)
            if len(captured) != length or any(type(item) is not str for item in captured):
                raise ValueError("ordinary_G_incoming_tool_set")
            changes[name] = type(value)(captured)
        else:
            _native_result_witness({name: value})
            if type(value) is dict or type(value) is list:
                # Bounded exact JSON validated above; no caller protocols.
                changes[name] = _g_clone_data(value)
    owned = {name:_g_read(incoming,name) for name in _OUTCOME_NAMES}
    owned.update(changes)
    return _construct_g_record(_LAYOUTS[_OUTCOME_TYPE],owned)


def _material_values(outcome):
    if type(outcome) is not _OUTCOME_TYPE:
        raise ValueError("ordinary_G_original_outcome_type")
    values = {}
    for name in _OUTCOME_NAMES:
        value = _g_read(outcome, name)
        if name in ("review_input_scope", "binary_publication_scope", "claim_refutations"):
            continue
        if type(value) is set or type(value) is frozenset:
            length = len(value)
            if length > 256:
                raise ValueError("ordinary_G_processed_tool_set")
            captured = tuple(value)
            if len(captured) != length or any(type(item) is not str for item in captured):
                raise ValueError("ordinary_G_processed_tool_set")
            value = sorted(captured)
        values[name] = value
    return _g_clone_data(values)  # One bounded snapshot, no later live encoding.


def _material(outcome):
    # Serialization/digests only outside the final semantic locks.
    values = _material_values(outcome)
    return (_native_result_witness(values), _g_read(outcome, 'review_input_scope'),
            _g_read(outcome, 'binary_publication_scope'), _g_read(outcome, 'claim_refutations'),
            tuple((name, _g_builtin_pin(value)) for name, value in sorted(values.items())))


def _same_material(outcome, expected):
    if type(expected) is not tuple or len(expected) != 5 or type(expected[4]) is not tuple:
        raise ValueError("ordinary_G_original_material_snapshot_unavailable")
    values = _material_values(outcome)
    return (_g_read(outcome, 'review_input_scope') is expected[1]
        and _g_read(outcome, 'binary_publication_scope') is expected[2]
        and _g_read(outcome, 'claim_refutations') is expected[3]
        and _pin_tree(tuple((name, _g_builtin_pin(value)) for name, value in sorted(values.items()))) == _pin_tree(expected[4]))


@dataclass(eq=False, slots=True, weakref_slot=True)
class _Processing:
    epoch: object
    receipt: object
    native: object
    evidence: object
    initial: object
    outcome: object
    material: object = None
    descriptor: object = None
    stage: str = "processing"
    failure: object = None
    generation_projection: object = None
    postprocessing: object = None
    past: object = None
    _pin: object = None


@dataclass(frozen=True, eq=False, slots=True, weakref_slot=True)
class _TicketPin:
    original: tuple
    state: tuple


def _pin_tree(value):
    """Closed immutable pin DATA only, never a source/receipt graph."""
    nodes = 32768
    text = 1024 * 1024
    types = (str,int,float,bool,tuple,list,dict,type(None))
    def freeze(item,depth):
        nonlocal nodes,text
        nodes -= 1
        if nodes < 0 or depth > 80:
            raise ValueError("ordinary_G_private_pin_bound")
        kind = type(item)
        if kind is type:
            for index,known in enumerate(types):
                if item is known:
                    return ("type",index)
            raise ValueError("ordinary_G_foreign_pin_type")
        if kind is tuple:
            if len(item) > 8192 or len(item) > nodes:
                raise ValueError("ordinary_G_private_pin_sequence")
            return ("tuple",tuple(freeze(child,depth+1) for child in item))
        if kind is str:
            text -= len(item)
            if text < 0:
                raise ValueError("ordinary_G_private_pin_text")
            return ("str",item)
        if kind is int and -2**256 < item < 2**256:
            return ("int",item)
        if kind is bool or item is None:
            return (kind,item)
        if kind is float and item == item and item not in (float("inf"),-float("inf")):
            return ("float",item)
        raise ValueError("ordinary_G_foreign_private_pin")
    return freeze(value,0)


def _state_proof(material,descriptor,stage):
    if type(stage) is not str or not 0 < len(stage) <= 128:
        raise ValueError("ordinary_G_private_stage_shape")
    if material is None:
        state = None
    else:
        if (type(material) is not tuple or len(material) != 5
                or type(material[0]) is not str or len(material[0]) != 64
                or type(material[4]) is not tuple):
            raise ValueError("ordinary_G_original_material_shape")
        state = (material[0],tuple(id(value) for value in material[1:4]),_pin_tree(material[4]))
    return state,(_g_builtin_pin(descriptor) if descriptor is not None else None),stage


def _set_ticket(ticket, *, outcome=None, material=None, descriptor=None, stage=None):
    caller = sys._getframe(1).f_code
    if caller not in (*_TICKET_CODES,*(_GENERATION_CODES or ())) and caller is not _PANEL_TICKET_CODE:
        raise ValueError("ordinary_G_ticket_transition_not_original_producer")
    if outcome is not None:
        _g_write(ticket,"outcome",outcome)
    if material is not None:
        _g_write(ticket,"material",material)
    if descriptor is not None:
        _g_write(ticket,"descriptor",descriptor)
    if stage is not None:
        _g_write(ticket,"stage",stage)
    data = _processing_fields(ticket)
    original = tuple(data[name] for name in ("epoch","receipt","native","evidence","initial",
        "failure","generation_projection","postprocessing","past"))
    state = tuple(data[name] for name in ("outcome","material","descriptor","stage"))
    proof = _state_proof(data["material"],data["descriptor"],data["stage"])
    pin = _new_private(_TicketPin, original, state)
    _g_write(ticket,"_pin",pin)
    _identity_set(_TICKETS,ticket,(ref(pin),tuple(id(value) for value in original),
        tuple(id(value) for value in state[:3]),proof))


def original_derived_outcome(runtime, config, ctx, incoming, receipt):
    if not _caller(_RUNTIME_REVIEW_CODE):
        raise ValueError("ordinary_G_copy_not_actual_runtime")
    epoch = _epoch()
    if epoch is None or not _g_read(epoch, 'required'):
        return incoming
    from .knowledge_calls import KnowledgeCallRefused
    if _g_read(epoch, 'runtime') is not runtime or _g_read(epoch, 'config') is not config or receipt is None:
        raise KnowledgeCallRefused("ordinary_G_required_original_source_unavailable")
    # Genuine fixed families retain their original issuer. They are checked
    # after their outer original selected-return producer has completed.
    from .ordinary_primary_native import _no_other_family
    if not _no_other_family():
        return incoming  # Required bit stays set; no legacy fallback is granted.
    generation=None
    if _g_read(epoch,'ticket') is not None:
        from .ordinary_generation_transition import _current_generation
        generation=_current_generation(epoch)
    from .ordinary_primary_native import consume_original_primary_outcome
    from .ordinary_warm_cache import consume_original_warm_outcome,original_warm_identity_current
    past = consume_original_warm_outcome(receipt,incoming)
    evidence = past if past is not None else consume_original_primary_outcome(receipt, incoming)
    if evidence is None:
        raise KnowledgeCallRefused("ordinary_G_required_native_completion_unavailable")
    original_material = _material(incoming)
    outgoing = _copy_outcome(incoming,receipt)
    if (not (original_warm_identity_current(past,receipt,incoming) if past is not None else
             _native_identity_current(evidence,receipt,incoming))
            or not _same_material(incoming,original_material)
            or not _same_material(outgoing,original_material)):
        raise KnowledgeCallRefused("ordinary_G_owned_copy_not_original_native_material")
    ticket = _new_private(_Processing, epoch, receipt, incoming, evidence, outgoing, outgoing,past=past)
    with _LOCK:
        _set_ticket(ticket)
        _bind_derived(outgoing, ticket)
        _g_write(epoch, 'ticket', ticket)
    try:
        _bc=_BINARY_CHECKER_BINDING
        _bf=_bc[0]
        if (type(_bf) is not _BinaryFunctionType or _bf.__code__ is not _bc[1]
                or _bf.__globals__ is not _bc[2] or _bf.__defaults__ is not None
                or _bf.__kwdefaults__ is not None or _bf.__closure__ is not _bc[9]
            or tuple(id(_bcell.cell_contents) for _bcell in _bc[9])!=_bc[10]
                or type(_bc[2]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[2])))).issubset((id(str),))
                or dict.get(_bc[2],'binding_current') is not _bf
                or type(_bc[5]) is not _BinaryModuleType
                or _BinaryModuleType.__getattribute__(_bc[5],'__dict__') is not _bc[2]
                or type(_bc[7]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[7])))).issubset((id(str),))
                or dict.get(_bc[7],'modules') is not _bc[8]
                or type(_bc[8]) is not dict or not frozenset(map(id,map(type,dict.keys(dict.copy(_bc[8]))))).issubset((id(str),))
                or dict.get(_bc[8],_bc[6]) is not _bc[5]
                or type(_BINARY_ENDPOINT_PEERS) is not dict
                or not frozenset(map(id,map(type,dict.keys(_BINARY_ENDPOINT_PEERS)))).issubset((id(str),))):
            raise ValueError('original_binary_endpoint_checker_changed')
        if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_archive'),
                ('record_original_binary_archive_copy','_bindings_current')):
            raise ValueError('binary_archive_endpoint_changed')
        ((_binary_call_args:=(incoming,outgoing,receipt,ticket)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_archive','record_original_binary_archive_copy') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
    except Exception as archive_error:
        if _protected(archive_error):raise
    if generation is not None:
        from .ordinary_generation_transition import bind_original_child
        bind_original_child(generation,ticket,receipt)
    return outgoing


def _bind_derived(outcome, ticket):
    key = id(outcome)
    def gone(original):
        with _LOCK:
            previous = _DERIVED.get(key)
            if previous is not None and previous[0] is original:
                _DERIVED.pop(key, None)
    _DERIVED[key] = (ref(outcome, gone), ref(ticket))
    scope = _g_read(outcome, 'review_input_scope')
    if scope is not None:
        scope_key = id(scope)
        def scope_gone(original):
            with _LOCK:
                previous = _REQUIRED_SCOPES.get(scope_key)
                if previous is not None and previous is original:
                    _REQUIRED_SCOPES.pop(scope_key, None)
        _REQUIRED_SCOPES[scope_key] = ref(scope, scope_gone)


def _scope_requires_g(outcome):
    scope = _g_read(outcome,"review_input_scope") if type(outcome) is _OUTCOME_TYPE else None
    with _LOCK:
        return scope is not None and _REQUIRED_SCOPES.get(id(scope), lambda: None)() is scope


# Outcomes the pipeline itself records without opening a review in this run.
# Model claims cannot spell these: they are namespaced under "llm-claimed:".
_WITHOUT_REVIEW_PRODUCERS = ("triage:classifier","prefilter:skip","mechanical:guard_sufficiency",
    "sage:recall","journal:recall")


def recorded_without_review(outcome, runtime):
    """Whether *outcome* never had a review in this run, so no record is owed.

    A record that is merely missing does not qualify. The run's own registry
    notes each review when it starts, so the outcome's word is not enough:
    any trace of a review keeps the publication check mandatory.
    """
    if type(outcome) is not _OUTCOME_TYPE or _ticket(outcome) is not None:
        return False
    evidence = _g_read(outcome, "evidence_tool")
    # An import's re-validation replaces its recall marker; the flag remains.
    if (_g_read(outcome, "review_input_scope") is not None
            or _g_read(outcome, "reused") is not True and (type(evidence) is not str
                or not any(evidence == name or evidence.startswith(name + ":")
                           for name in _WITHOUT_REVIEW_PRODUCERS))):
        return False
    key = _g_read(outcome, "file"),_g_read(outcome, "function"),_g_read(outcome, "line")
    owners = runtime._assessment_owners
    with owners.lock:
        return not any(key in records for records in (owners.current, owners.primary_completions,
            owners.primary_processing, owners.primary_publications, owners.published, owners.applied))


def superseded_by_an_unrecorded_review(outcome, runtime):
    """Whether a later review of *outcome* started and recorded nothing.

    The earlier record is then intact, but it is no longer the current one and
    supports no follow-up. A lost or altered record, or a result that is older
    than the newest record, does not qualify.
    """
    ticket = _ticket(outcome)
    if (ticket is None or _g_read(ticket, "stage") != "acknowledged"
            or not _same_material(outcome, _g_read(ticket, "material"))):
        return False
    receipt = _g_read(ticket, "receipt")
    owner, owners = receipt.owner, runtime._assessment_owners
    if receipt.runtime is not runtime or owner.registry is not owners:
        return False
    with owners.lock:
        current = owners.current.get(owner.occurrence)
        # Starting a review removes the earlier publication; recording adds one.
        return (current is not None and current is not owner and type(current) is type(owner)
            and current.generation > owner.generation
            and owner.occurrence not in owners.primary_publications)


def _ticket(outcome):
    with _LOCK:
        returned = _DERIVED.get(id(outcome))
        ticket = returned[1]() if returned is not None and returned[0]() is outcome else None
        registered = _identity_get(_TICKETS,ticket) if type(ticket) is _Processing else None
        if type(registered) is not tuple or len(registered) != 4 or type(registered[0]) is not ref:
            return None
        pin = registered[0]()
        if type(pin) is not _TicketPin or _g_read(ticket,"_pin") is not pin:
            return None
        data = _processing_fields(ticket)
        original = tuple(data[name] for name in ("epoch","receipt","native","evidence","initial",
            "failure","generation_projection","postprocessing","past"))
        state = tuple(data[name] for name in ("outcome","material","descriptor","stage"))
        pinned = _ticket_pin_fields(pin)
        if (type(pinned["original"]) is not tuple or type(pinned["state"]) is not tuple
                or len(pinned["original"]) != len(original) or len(pinned["state"]) != 4
                or tuple(id(value) for value in original) != registered[1]
                or tuple(id(value) for value in state[:3]) != registered[2]
                or _state_proof(data["material"],data["descriptor"],data["stage"]) != registered[3]
                or any(a is not b for a,b in zip(original,pinned["original"]))
                or any(a is not b for a,b in zip(state[:3],pinned["state"][:3]))
                or type(state[3]) is not str or type(pinned["state"][3]) is not str
                or state[3] != pinned["state"][3]):
            return None
        return ticket


def _native_pure(ticket):
    # Reject owner field properties/foreign occurrence keys before old G reads.
    if _reasoned_owner_data(_g_read(ticket, 'receipt').owner) is None:
        return False
    if _ticket(_g_read(ticket,'outcome')) is not ticket:
        return False
    try:
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        panel = _PANEL_LOOKUP_BINDING[2]('original_panel_evidence_current')(_g_read(ticket,'evidence'),
                _g_read(ticket,'epoch'), _g_read(ticket,'native'))
    except ValueError:
        return False
    if panel is not None:
        from .ordinary_generation_transition import postprocessing_current
        return panel and postprocessing_current(ticket,physical=False)
    from .ordinary_generation_transition import postprocessing_current,original_failure_current
    if not postprocessing_current(ticket,physical=False):
        return False
    receipt=_g_read(ticket,'receipt');epoch=_g_read(ticket,'epoch')
    past=_g_read(ticket,'past')
    if past is not None and _g_read(ticket,'failure') is None:
        from .ordinary_warm_cache import original_warm_identity_current
        return (receipt.runtime is _g_read(epoch,'runtime') and receipt.config is _g_read(epoch,'config')
            and original_warm_identity_current(past,receipt,_g_read(ticket,'native')))
    failure=_g_read(ticket,'failure')
    if failure is not None:
        return (original_failure_current(failure,physical=False)
            and receipt.owner.primary_input_required is True
            and receipt.runtime is _g_read(epoch,'runtime') and receipt.config is _g_read(epoch,'config'))
    return (receipt.owner.primary_input_required is True
        and receipt.runtime is _g_read(epoch,'runtime') and receipt.config is _g_read(epoch,'config')
        and _native_identity_current(_g_read(ticket,'evidence'),receipt,_g_read(ticket,'native')))


def _native_physical(ticket):
    try:
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        panel = _PANEL_LOOKUP_BINDING[2]('original_panel_evidence_current')(_g_read(ticket,'evidence'),
                _g_read(ticket,'epoch'), _g_read(ticket,'native'), physical=True)
    except ValueError:
        return False
    if panel is not None:
        from .ordinary_generation_transition import postprocessing_current
        return _native_pure(ticket) and panel and postprocessing_current(ticket,physical=True)
    from .ordinary_generation_transition import postprocessing_current,original_failure_current
    if not _native_pure(ticket) or not postprocessing_current(ticket,physical=True):
        return False
    past=_g_read(ticket,'past')
    if past is not None and _g_read(ticket,'failure') is None:
        from .ordinary_warm_cache import original_warm_physical_current
        return original_warm_physical_current(past,_g_read(ticket,'receipt'),_g_read(ticket,'native'))
    failure=_g_read(ticket,'failure')
    return (original_failure_current(failure,physical=True) if failure is not None else
        _native_source_current(_g_read(ticket,'evidence'),_g_read(ticket,'receipt'),_g_read(ticket,'native')))


def _processed_physical(ticket, outcome, *, pending=None):
    if not _native_physical(ticket):
        return False
    from .ordinary_generation_transition import projected_scope_current
    if not projected_scope_current(ticket,outcome,physical=True):
        return False
    history = (_g_read(outcome, 'review_result') or {}).get("review_claims")
    if type(history) is not dict:
        return False
    if "reference_inputs" in history:
        from .reference_inputs import reference_inputs_current
        if not reference_inputs_current(history["reference_inputs"]):
            return False
    return (_native_pure(ticket) and _same_material(outcome, _g_read(ticket, 'material'))
            and _original_scalar_writer_current(ticket,physical=True)
            and _original_caller_panel_writer_current(ticket,physical=True)
            and _original_failed_writer_current(ticket,physical=True,pending=pending)
            and _original_callee_writer_current(ticket,physical=True))


def original_processing_return(outcome):
    _bc=_BINARY_CHECKER_BINDING
    _bf=_bc[0]
    if (type(_bf) is not _BinaryFunctionType or _bf.__code__ is not _bc[1]
            or _bf.__globals__ is not _bc[2] or _bf.__defaults__ is not None
            or _bf.__kwdefaults__ is not None or _bf.__closure__ is not _bc[9]
            or tuple(id(_bcell.cell_contents) for _bcell in _bc[9])!=_bc[10]
            or type(_bc[2]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[2])))).issubset((id(str),))
            or dict.get(_bc[2],'binding_current') is not _bf
            or type(_bc[5]) is not _BinaryModuleType
            or _BinaryModuleType.__getattribute__(_bc[5],'__dict__') is not _bc[2]
            or type(_bc[7]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[7])))).issubset((id(str),))
            or dict.get(_bc[7],'modules') is not _bc[8]
            or type(_bc[8]) is not dict or not frozenset(map(id,map(type,dict.keys(dict.copy(_bc[8]))))).issubset((id(str),))
            or dict.get(_bc[8],_bc[6]) is not _bc[5]
            or type(_BINARY_ENDPOINT_PEERS) is not dict
            or not frozenset(map(id,map(type,dict.keys(_BINARY_ENDPOINT_PEERS)))).issubset((id(str),))):
        raise ValueError('original_binary_endpoint_checker_changed')
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_entry_anchor', 'is_binary_source')):
        raise ValueError('original_binary_endpoint_definition_changed')
    if (not _caller(_PROCESSOR_CODE)
            and sys._getframe(1).f_code not in (_GENERATION_RETURN_CODES or ())
            and sys._getframe(1).f_code is not ((_SCALAR_PRODUCERS or (None,None))[1])
            and sys._getframe(1).f_code is not ((_CALLER_PANEL_PRODUCERS or (None,None))[1])
            and not _original_failed_return_caller()
            and sys._getframe(1).f_code is not ((_CALLEE_PRODUCERS or (None,None))[1])):
        raise ValueError("ordinary_G_processing_return_not_original")
    epoch = _epoch()
    if epoch is None:
        from .ordinary_generation_transition import original_processing_epoch
        epoch=original_processing_epoch()
    if epoch is None or not _g_read(epoch, 'required'):
        return
    from .original_glance_members import _original_full_publication_candidate
    if _original_full_publication_candidate(outcome) is not None:
        return  # Existing actual genuine Full publication issuer is unchanged.
    if not _original_scalar_function_binding_current(_FAILED_RECOVERY_GETTER_BINDING,None):
        raise ValueError('failed_recovery_G_original_getter_replaced')
    if _FAILED_RECOVERY_GETTER_BINDING[2]('original_failed_processing_return')(outcome):
        return  # Genuine original failed DATA is never a model completion.
    ticket = _g_read(epoch, 'ticket')
    from .knowledge_calls import KnowledgeCallRefused
    if type(ticket) is not _Processing or _g_read(ticket, 'stage') != "processing":
        raise KnowledgeCallRefused("ordinary_G_required_processing_ticket_unavailable")
    source_frame = sys._getframe(1)
    _sc_binding = source_frame.f_locals.get('_source_claim_binding')
    if source_frame.f_code is _PROCESSOR_CODE and _sc_binding is not None:
        if (_sc_binding is None or type(_sc_binding) is not tuple or len(_sc_binding) != 21
            or type(_sc_binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_binding[13]))
            or dict.get(_sc_binding[13], '_SOURCE_CLAIM_CUSTODY') is not _sc_binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in _sc_binding[18][1])
            or any(type(_sc_fn) is not FunctionType or _sc_fn.__code__ is not _sc_code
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
        native_layout = next((row for row in _sc_binding[10] if row[0] is _OUTCOME_TYPE), None)
        if native_layout is None or native_layout[2] is None or type(outcome) is not native_layout[0]:
            raise KnowledgeCallRefused('source_claim_material_outcome_layout_unavailable')
        native_storage = GetSetDescriptorType.__get__(native_layout[2], outcome, _OUTCOME_TYPE)
        if type(native_storage) is not dict or any(type(key) is not str for key in dict.copy(native_storage)):
            raise KnowledgeCallRefused('source_claim_material_outcome_storage_unavailable')
        native_names = tuple(sorted(dict.keys(dict.copy(native_storage))))
        source_projection = None
        original_outcome_pin = None
        for source_pass in range(2):
            if source_pass == 1:
                if (_sc_binding is None or type(_sc_binding) is not tuple or len(_sc_binding) != 21
                    or type(_sc_binding[13]) is not dict
                    or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_binding[13]))
                    or dict.get(_sc_binding[13], '_SOURCE_CLAIM_CUSTODY') is not _sc_binding
                    or any(type(_sc_ns) is not dict
                        or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                        or dict.get(_sc_ns, _sc_name) is not _sc_original
                        for _sc_ns, _sc_name, _sc_original in _sc_binding[18][1])
                    or any(type(_sc_fn) is not FunctionType or _sc_fn.__code__ is not _sc_code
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
                _sc_original_material = _sc_binding[2][4][0](outcome)
                if (_sc_binding is None or type(_sc_binding) is not tuple or len(_sc_binding) != 21
                    or type(_sc_binding[13]) is not dict
                    or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_binding[13]))
                    or dict.get(_sc_binding[13], '_SOURCE_CLAIM_CUSTODY') is not _sc_binding
                    or any(type(_sc_ns) is not dict
                        or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                        or dict.get(_sc_ns, _sc_name) is not _sc_original
                        for _sc_ns, _sc_name, _sc_original in _sc_binding[18][1])
                    or any(type(_sc_fn) is not FunctionType or _sc_fn.__code__ is not _sc_code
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
                source_receipt = _sc_binding[2][1][0](ticket, 'receipt')
                if type(source_receipt) is _sc_binding[3]:
                    source_receipt_data = GetSetDescriptorType.__get__(_sc_binding[4], source_receipt, _sc_binding[3])
                    if type(source_receipt_data) is not dict or any(type(key) is not str for key in dict.copy(source_receipt_data)):
                        raise KnowledgeCallRefused('source_claim_material_receipt_storage_changed')
                    if type(dict.get(source_receipt_data, 'source')) is _sc_binding[18][6]:
                        if (_sc_binding is None or type(_sc_binding) is not tuple or len(_sc_binding) != 21
                            or type(_sc_binding[13]) is not dict
                            or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_binding[13]))
                            or dict.get(_sc_binding[13], '_SOURCE_CLAIM_CUSTODY') is not _sc_binding
                            or any(type(_sc_ns) is not dict
                                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                                or dict.get(_sc_ns, _sc_name) is not _sc_original
                                for _sc_ns, _sc_name, _sc_original in _sc_binding[18][1])
                            or any(type(_sc_fn) is not FunctionType or _sc_fn.__code__ is not _sc_code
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
                        source_projection = _sc_binding[11][11][0](outcome, ticket, _sc_binding, _sc_original_material)
                if (_sc_binding is None or type(_sc_binding) is not tuple or len(_sc_binding) != 21
                    or type(_sc_binding[13]) is not dict
                    or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_binding[13]))
                    or dict.get(_sc_binding[13], '_SOURCE_CLAIM_CUSTODY') is not _sc_binding
                    or any(type(_sc_ns) is not dict
                        or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                        or dict.get(_sc_ns, _sc_name) is not _sc_original
                        for _sc_ns, _sc_name, _sc_original in _sc_binding[18][1])
                    or any(type(_sc_fn) is not FunctionType or _sc_fn.__code__ is not _sc_code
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
                if not _sc_binding[2][5][0](outcome, _sc_original_material):
                    raise KnowledgeCallRefused('source_claim_preseal_original_material_changed')
                if (_sc_binding is None or type(_sc_binding) is not tuple or len(_sc_binding) != 21
                    or type(_sc_binding[13]) is not dict
                    or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_binding[13]))
                    or dict.get(_sc_binding[13], '_SOURCE_CLAIM_CUSTODY') is not _sc_binding
                    or any(type(_sc_ns) is not dict
                        or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                        or dict.get(_sc_ns, _sc_name) is not _sc_original
                        for _sc_ns, _sc_name, _sc_original in _sc_binding[18][1])
                    or any(type(_sc_fn) is not FunctionType or _sc_fn.__code__ is not _sc_code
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
            if (GetSetDescriptorType.__get__(native_layout[2], outcome, _OUTCOME_TYPE) is not native_storage
                    or type(native_storage) is not dict or len(native_storage) != len(native_names)
                    or any(type(key) is not str for key in dict.copy(native_storage))
                    or set(dict.keys(dict.copy(native_storage))) != set(native_names)):
                raise KnowledgeCallRefused('source_claim_preseal_original_storage_changed')
            source_values = []
            for field_name in native_names:
                field_value = dict.get(native_storage, field_name)
                if field_name in ('review_input_scope', 'binary_publication_scope', 'claim_refutations'):
                    field_value = ('original-opaque-field', id(field_value))
                source_values.append((field_name, field_value))
            source_pending = [(tuple(source_values), 0)]
            source_tokens = []
            source_nodes = source_chars = 0
            while source_pending:
                item, depth = source_pending.pop()
                source_nodes += 1
                if source_nodes > 32768 or depth > 64:
                    raise KnowledgeCallRefused('source_claim_preseal_original_material_bound')
                kind = type(item)
                if kind is str or kind is bytes:
                    source_chars += len(item)
                    if source_chars > 8 * 1024 * 1024:
                        raise KnowledgeCallRefused('source_claim_preseal_original_material_bound')
                    source_tokens.append((kind, item))
                elif item is None or kind is bool or kind is int:
                    source_tokens.append((kind, item))
                elif kind is float:
                    source_tokens.append((float, item.hex()))
                elif kind is tuple or kind is list:
                    children = tuple(item)
                    source_tokens.append((kind, id(item) if kind is list else 0, len(children)))
                    source_pending.extend((child, depth + 1) for child in reversed(children))
                elif kind is dict:
                    copied = dict.copy(item)
                    if len(copied) > 32768 or any(type(key) is not str for key in copied):
                        raise KnowledgeCallRefused('source_claim_preseal_original_material_shape')
                    keys = sorted(copied)
                    source_tokens.append((dict, id(item), tuple(keys)))
                    source_pending.extend((copied[key], depth + 1) for key in reversed(keys))
                elif kind is set or kind is frozenset:
                    if len(item) > 256 or any(type(child) is not str for child in item):
                        raise KnowledgeCallRefused('source_claim_preseal_original_material_shape')
                    source_tokens.append((kind, id(item), tuple(sorted(item))))
                else:
                    raise KnowledgeCallRefused('source_claim_preseal_original_material_shape')
            if source_pass == 0:
                original_outcome_pin = tuple(source_tokens)
            elif tuple(source_tokens) != original_outcome_pin:
                raise KnowledgeCallRefused('source_claim_preseal_original_material_changed')
        if source_projection is not None:
            if type(source_projection) is not tuple or len(source_projection) != 7:
                raise KnowledgeCallRefused('source_claim_material_projection_shape')
            original_review, projected, metadata, snapshot, transition, checkpoint, proposal_material = source_projection
            if (proposal_material is not _sc_original_material or type(original_review) is not dict
                    or type(projected) is not dict or dict.get(native_storage, 'review_result') is not original_review):
                raise KnowledgeCallRefused('source_claim_material_projection_storage_changed')
            data_value = (metadata, snapshot, original_review, transition, projected)
            layouts = _sc_binding[18][0]
            _primitives = _sc_binding[18][4]
            (CType, CTuple, CList, CDict, CSet, CFrozenSet, CStr, CInt, CBool, CFloat,
             CNoneType, CLen, CAny, CEnumerate, CZip, CSorted, CReversed, CNext, CId,
             CError, CGetSet, CMember, CPack, CHex) = _primitives

            if CType(layouts) is not CTuple or CLen(layouts) > 16:
                raise CError("source_claim_pin_layouts")
            for layout in layouts:
                if CType(layout) is not CTuple or CLen(layout) != 6:
                    raise CError("source_claim_pin_layout")
                cls, names, mro, dictionary, slots, observed = layout
                if (CType(cls) is not CType or CType(names) is not CTuple or CLen(names) > 256
                        or CAny(CType(name) is not CStr or not name or CLen(name) > 256 for name in names)
                        or CLen(CSet(names)) != CLen(names) or CType(mro) is not CTuple or CLen(mro) > 64
                        or CAny(CType(base) is not CType for base in mro)
                        or CType.__getattribute__(cls, "__mro__") is not mro
                        or CType(observed) is not CTuple):
                    raise CError("source_claim_pin_layout")
                if dictionary is None:
                    if CType(slots) is not CTuple or CLen(slots) != CLen(names):
                        raise CError("source_claim_pin_slots")
                    for name, slot in CZip(names, slots):
                        if (CType(slot) is not CMember or slot.__objclass__ is not cls
                                or slot.__name__ != name
                                or CType.__getattribute__(cls, "__dict__").get(name) is not slot):
                            raise CError("source_claim_pin_slot")
                elif (CType(dictionary) is not CGetSet
                        or dictionary.__name__ != "__dict__"
                        or not CAny(base is dictionary.__objclass__ for base in mro)
                        or (CType.__getattribute__(dictionary.__objclass__, "__dict__").get("__dict__") is not dictionary
                            and not (dictionary is _SHARED_DICTIONARY_DESCRIPTOR
                                     and dictionary.__objclass__ is object))
                        or slots is not None):
                    raise CError("source_claim_pin_dictionary")
            if CAny(left[0] is right[0] for index, left in CEnumerate(layouts)
                   for right in layouts[index + 1:]):
                raise CError("source_claim_pin_duplicate_layout")
            pending = [(False, (), data_value, 0)]
            active = CSet()
            tokens = []
            text_bytes = 0
            nodes = 0
            while pending:
                exiting, path, current, depth = pending.pop()
                if exiting:
                    active.remove(CId(current))
                    continue
                nodes += 1
                if nodes > 16384 or depth > 32:
                    raise CError("source_claim_pin_bound")
                kind = CType(current)
                if kind is CStr:
                    if CLen(current) > 65536:
                        raise CError("source_claim_pin_text_bound")
                    text_bytes += CLen(CStr.encode(current, "utf-8"))
                    if text_bytes > 8 * 1024 * 1024:
                        raise CError("source_claim_pin_text_bound")
                    tokens.append((path, "str", current))
                    continue
                if kind is CInt:
                    if CInt.bit_length(current) > 4096:
                        raise CError("source_claim_pin_integer_bound")
                    tokens.append((path, "int", current))
                    continue
                if kind is CBool:
                    tokens.append((path, "bool", current))
                    continue
                if kind is CNoneType:
                    tokens.append((path, "none", None))
                    continue
                if kind is CFloat:
                    tokens.append((path, "float64", CHex(CPack("!d", current))))
                    continue
                if CId(current) in active:
                    raise CError("source_claim_pin_cycle")
                active.add(CId(current))
                pending.append((True, path, current, depth))
                if kind is CDict:
                    if CLen(current) > 1024:
                        raise CError("source_claim_pin_container_bound")
                    pairs = CTuple(CDict.items(current))
                    if CAny(CType(key) is not CStr for key, _ in pairs):
                        raise CError("source_claim_pin_foreign_key")
                    for key, _ in pairs:
                        if CLen(key) > 65536:
                            raise CError("source_claim_pin_text_bound")
                        text_bytes += CLen(CStr.encode(key, "utf-8"))
                        if text_bytes > 8 * 1024 * 1024:
                            raise CError("source_claim_pin_text_bound")
                    closed = CDict(pairs)
                    rows = CTuple((key, closed[key]) for key in CSorted(closed))
                    tokens.append((path, "dict", CTuple(key for key, _ in rows)))
                elif kind is CList or kind is CTuple:
                    if CLen(current) > 1024:
                        raise CError("source_claim_pin_container_bound")
                    rows = CTuple(CEnumerate(current))
                    tokens.append((path, "list" if kind is CList else "tuple", CLen(rows)))
                elif kind is CFrozenSet:
                    if CLen(current) > 1024 or CAny(CType(item) is not CStr for item in current):
                        raise CError("source_claim_pin_set")
                    rows = CTuple(CEnumerate(CSorted(current)))
                    tokens.append((path, "frozenset-str", CLen(rows)))
                else:
                    selected = CNext(((index, layout) for index, layout in CEnumerate(layouts)
                                     if kind is layout[0]), None)
                    if selected is None:
                        raise CError("source_claim_pin_foreign_type")
                    index, (cls, names, _mro, dictionary, slots, _observed) = selected
                    if dictionary is None:
                        rows = CTuple((name, CMember.__get__(slot, current, cls))
                                     for name, slot in CZip(names, slots))
                    else:
                        raw = CGetSet.__get__(dictionary, current, cls)
                        if CType(raw) is not CDict or CLen(raw) != CLen(names):
                            raise CError("source_claim_pin_data_dictionary")
                        pairs = CTuple(CDict.items(raw))
                        if CAny(CType(key) is not CStr for key, _ in pairs):
                            raise CError("source_claim_pin_foreign_key")
                        if CSet(key for key, _ in pairs) != CSet(names):
                            raise CError("source_claim_pin_data_fields")
                        closed = CDict(pairs)
                        rows = CTuple((name, closed[name]) for name in names)
                    tokens.append((path, "dto", (index, names)))
                for name, child in CReversed(rows):
                    pending.append((False, (*path, name), child, depth + 1))
            if CTuple(tokens) != checkpoint:
                raise CError('source_claim_material_projection_changed_after_return')
            projected_review = dict.copy(original_review)
            dict.__setitem__(projected_review, 'review_claims', projected)
            dict.__setitem__(native_storage, 'review_result', projected_review)

    entry_material = _material(outcome)
    binding=_PANEL_PUBLICATION_LOOKUP_BINDING
    if (binding is not _PANEL_PUBLICATION_ORIGINAL_BINDING
            or not _original_scalar_function_binding_current(binding,None)):
        raise ValueError('original_panel_retry_entry_lookup_changed')
    binding[2]('verify_original_retry_entry')(ticket,outcome,entry_material)
    from .ordinary_generation_transition import projected_scope_current
    if (not projected_scope_current(ticket,outcome,physical=True)
            or not _native_physical(ticket)
            or not _same_material(outcome, entry_material)):
        raise KnowledgeCallRefused("ordinary_G_processed_source_or_native_lineage_changed")
    # This exact original processor end owns the derived output, not a caller's
    # snapshot at publication. Preserve original native outcome/dictionaries.
    from .review_claims import read_history
    from core.coverage.ordinary_commit import KEY, ROLE
    history = read_history(_g_read(outcome, 'review_result').get("review_claims"))
    if history is None or KEY in history:
        raise KnowledgeCallRefused("ordinary_G_history_transition_unavailable")
    material = _material(outcome)
    owner = _g_read(ticket, 'receipt').owner
    from core.coverage.journal_mac import audit_log_run_binding
    run_binding=audit_log_run_binding(owner.out_dir)
    from .ordinary_generation_transition import descriptor_accounting_packet,descriptor_accounting_fields
    from .ordinary_warm_cache import warm_descriptor_packet,original_ticket_material_witness
    warm_packet=warm_descriptor_packet(ticket)
    accounting=(warm_packet[0] if warm_packet is not None else
                descriptor_accounting_fields(descriptor_accounting_packet(ticket)))
    if not _same_material(outcome,entry_material):
        raise KnowledgeCallRefused('ordinary_G_processed_material_changed_during_binding')
    from .ordinary_generation_transition import disposition_role,disposition_predecessor
    if not _original_scalar_function_binding_current(_FAILED_RECOVERY_GETTER_BINDING,None):
        raise ValueError('failed_recovery_G_original_getter_replaced')
    failed_disposition = _FAILED_RECOVERY_GETTER_BINDING[2]('original_failed_disposition')(ticket)
    value = {"version": 2, "role": ROLE, "commit_id": uuid4().hex,
        **accounting,
        "disposition":(failed_disposition
            or (warm_packet[1] if warm_packet is not None else disposition_role(ticket))),
        "predecessor_commit":(warm_packet[2] if warm_packet is not None else disposition_predecessor(ticket)),
        "run_binding": run_binding,
        "occurrence": list(owner.occurrence), "owner_generation": owner.generation,
        "pass_id": owner.pass_id, "attempt_id": owner.attempt_id,
        "native_material": original_ticket_material_witness(ticket),
        "processed_material": material[0]}
    _bc=_BINARY_CHECKER_BINDING
    _bf=_bc[0]
    if (type(_bf) is not _BinaryFunctionType or _bf.__code__ is not _bc[1]
            or _bf.__globals__ is not _bc[2] or _bf.__defaults__ is not None
            or _bf.__kwdefaults__ is not None or _bf.__closure__ is not _bc[9]
            or tuple(id(_bcell.cell_contents) for _bcell in _bc[9])!=_bc[10]
            or type(_bc[2]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[2])))).issubset((id(str),))
            or dict.get(_bc[2],'binding_current') is not _bf
            or type(_bc[5]) is not _BinaryModuleType
            or _BinaryModuleType.__getattribute__(_bc[5],'__dict__') is not _bc[2]
            or type(_bc[7]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[7])))).issubset((id(str),))
            or dict.get(_bc[7],'modules') is not _bc[8]
            or type(_bc[8]) is not dict or not frozenset(map(id,map(type,dict.keys(dict.copy(_bc[8]))))).issubset((id(str),))
            or dict.get(_bc[8],_bc[6]) is not _bc[5]
            or type(_BINARY_ENDPOINT_PEERS) is not dict
            or not frozenset(map(id,map(type,dict.keys(_BINARY_ENDPOINT_PEERS)))).issubset((id(str),))):
        raise ValueError('original_binary_endpoint_checker_changed')
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_entry_anchor', 'is_binary_source')):
        raise ValueError('original_binary_endpoint_definition_changed')
    _bc=_BINARY_CHECKER_BINDING
    _bf=_bc[0]
    if (type(_bf) is not _BinaryFunctionType or _bf.__code__ is not _bc[1]
            or _bf.__globals__ is not _bc[2] or _bf.__defaults__ is not None
            or _bf.__kwdefaults__ is not None or _bf.__closure__ is not _bc[9]
            or tuple(id(_bcell.cell_contents) for _bcell in _bc[9])!=_bc[10]
            or type(_bc[2]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[2])))).issubset((id(str),))
            or dict.get(_bc[2],'binding_current') is not _bf
            or type(_bc[5]) is not _BinaryModuleType
            or _BinaryModuleType.__getattribute__(_bc[5],'__dict__') is not _bc[2]
            or type(_bc[7]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[7])))).issubset((id(str),))
            or dict.get(_bc[7],'modules') is not _bc[8]
            or type(_bc[8]) is not dict or not frozenset(map(id,map(type,dict.keys(dict.copy(_bc[8]))))).issubset((id(str),))
            or dict.get(_bc[8],_bc[6]) is not _bc[5]
            or type(_BINARY_ENDPOINT_PEERS) is not dict
            or not frozenset(map(id,map(type,dict.keys(_BINARY_ENDPOINT_PEERS)))).issubset((id(str),))):
        raise ValueError('original_binary_endpoint_checker_changed')
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('is_binary_source',)):
        raise ValueError('original_binary_endpoint_definition_changed')
    if ((_binary_call_args:=(_g_read(ticket, 'receipt').source,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','is_binary_source') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]:
        _bc=_BINARY_CHECKER_BINDING
        _bf=_bc[0]
        if (type(_bf) is not _BinaryFunctionType or _bf.__code__ is not _bc[1]
                or _bf.__globals__ is not _bc[2] or _bf.__defaults__ is not None
                or _bf.__kwdefaults__ is not None or _bf.__closure__ is not _bc[9]
            or tuple(id(_bcell.cell_contents) for _bcell in _bc[9])!=_bc[10]
                or type(_bc[2]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[2])))).issubset((id(str),))
                or dict.get(_bc[2],'binding_current') is not _bf
                or type(_bc[5]) is not _BinaryModuleType
                or _BinaryModuleType.__getattribute__(_bc[5],'__dict__') is not _bc[2]
                or type(_bc[7]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[7])))).issubset((id(str),))
                or dict.get(_bc[7],'modules') is not _bc[8]
                or type(_bc[8]) is not dict or not frozenset(map(id,map(type,dict.keys(dict.copy(_bc[8]))))).issubset((id(str),))
                or dict.get(_bc[8],_bc[6]) is not _bc[5]
                or type(_BINARY_ENDPOINT_PEERS) is not dict
                or not frozenset(map(id,map(type,dict.keys(_BINARY_ENDPOINT_PEERS)))).issubset((id(str),))):
            raise ValueError('original_binary_endpoint_checker_changed')
        if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_entry_anchor',)):
            raise ValueError('original_binary_endpoint_definition_changed')
        anchor=((_binary_call_args:=(_g_read(ticket, 'receipt'),)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','binary_entry_anchor') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        if anchor is None:
            raise KnowledgeCallRefused('ordinary_G_binary_anchor_unavailable')
        value={**value,"version":3,"binary_anchor":anchor}
    history[KEY] = value
    outgoing_review = dict(_g_read(outcome, 'review_result'))
    outgoing_review["review_claims"] = history
    _g_write(outcome, 'review_result', outgoing_review)
    complete = _material(outcome)
    binding=_PANEL_PUBLICATION_LOOKUP_BINDING
    if (binding is not _PANEL_PUBLICATION_ORIGINAL_BINDING
            or not _original_scalar_function_binding_current(binding,None)):
        raise ValueError('original_panel_retry_descriptor_lookup_changed')
    binding[2]('verify_original_retry_descriptor')(ticket,outcome,entry_material,value,complete)
    from .assessment_publication import _RUN_OWNER_LOCK
    runtime = _g_read(epoch, 'runtime')
    with _RUN_OWNER_LOCK, runtime._assessment_owners.lock, runtime._lock:
        if (not _native_pure(ticket) or _g_read(epoch, 'ticket') is not ticket or _g_read(ticket, 'stage') != "processing"
                or not _same_material(outcome, complete)):
            raise KnowledgeCallRefused("ordinary_G_processing_return_CAS_changed")
        with _LOCK:
            _set_ticket(ticket, outcome=outcome, material=complete, descriptor=value, stage="processed")
            _bind_derived(outcome, ticket)
            runtime._assessment_owners.primary_completions[owner.occurrence] = ticket
    # This definition-enrolled producer observes the authenticated processed
    # identity after legitimate original finding derivation, before collectors.
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    _PANEL_LOOKUP_BINDING[2]('record_original_panel_processed_replacement')(ticket,outcome,complete)


def _processed_pure(ticket, outcome):
    owner = _g_read(ticket, 'receipt').owner
    owner_data = _reasoned_owner_data(owner)
    if owner_data is None:
        return False
    return (_ticket(outcome) is ticket and _g_read(ticket, 'outcome') is outcome
        and _g_read(ticket, 'stage') in ("processed", "writing", "committed", "acknowledged")
        and owner_data['registry'].primary_completions.get(owner_data['occurrence']) is ticket
        and _native_pure(ticket) and _same_material(outcome, _g_read(ticket, 'material'))
        and _original_scalar_writer_current(ticket,physical=False)
        and _original_caller_panel_writer_current(ticket,physical=False)
        and _original_failed_writer_current(ticket,physical=False)
        and _original_callee_writer_current(ticket,physical=False))


@dataclass(eq=False, slots=True, weakref_slot=True)
class _Pending:
    ticket: object
    entry: object
    out_dir: object
    raw: object = None
    digest: str | None = None
    write_started: bool = False
    committed: bool = False
    _pin: object = None


@dataclass(eq=False, slots=True, weakref_slot=True)
class _Committed:
    pending: object
    raw: object
    digest: str
    descriptor: object
    root: object
    payload: object
    _pin: object = None


@dataclass(frozen=True, eq=False, slots=True, weakref_slot=True)
class _CustodyPin:
    values: tuple


def _entry_pin(entry):
    if type(entry) is not _OriginalJournalEntry:
        raise ValueError("ordinary_G_original_journal_entry_type")
    return _g_builtin_pin({name: _g_read(entry, name) for name in _ENTRY_NAMES})


def _pending_original(pending):
    with _LOCK:
        registered = _identity_get(_PENDING,pending) if type(pending) is _Pending else None
    if type(registered) is not tuple or len(registered) != 2 or type(registered[0]) is not ref:
        return False
    custody = registered[0]()
    if type(custody) is not _CustodyPin or _g_read(pending,"_pin") is not custody:
        return False
    pins = _g_read(custody,"values")
    current = _read_g_fields(pending,_LAYOUTS[_Pending])
    return (type(pins) is tuple and len(pins) == 7
        and tuple(id(value) for value in pins) == registered[1]
        and pins[0] is current["ticket"] and pins[1] is current["entry"]
        and pins[2] is current["out_dir"] and pins[3] is current["raw"]
        and (current["digest"] is None or type(current["digest"]) is str)
        and (pins[4] is None or type(pins[4]) is str) and pins[4] == current["digest"]
        and type(current["write_started"]) is bool and pins[5] is current["write_started"]
        and type(current["committed"]) is bool and pins[6] is current["committed"])


def _set_pending(pending, **changes):
    if sys._getframe(1).f_code not in _PENDING_CODES:
        raise ValueError("ordinary_G_pending_transition_not_original_producer")
    # Only original producer transitions update the private issuance snapshot.
    if not _pending_original(pending):
        raise ValueError("ordinary_G_pending_snapshot_changed")
    for name, value in changes.items():
        _g_write(pending,name,value)
    custody = _new_private(_CustodyPin, (_g_read(pending, 'ticket'), _g_read(pending, 'entry'), _g_read(pending, 'out_dir'), _g_read(pending, 'raw'), _g_read(pending, 'digest'), _g_read(pending, 'write_started'), _g_read(pending, 'committed')))
    _g_write(pending, '_pin', custody)
    _identity_set(_PENDING,pending,(ref(custody),tuple(id(value) for value in _g_read(custody,"values"))))


def _collector_entry_pin(entry):
    values = _read_g_fields(entry,_LAYOUTS[_OriginalJournalEntry])
    return _g_builtin_pin({name:value for name,value in values.items()
        if name not in ('integrity','run_path')})


def _original_collector_entry_current(outcome,entry,*,written=False):
    if type(entry) is not _OriginalJournalEntry:
        return False
    registered = _identity_get(_COLLECTOR_ENTRIES,entry)
    if (type(registered) is not tuple or len(registered)!=3
            or type(registered[0]) is not ref or type(registered[1]) is not ref
            or registered[0]() is not outcome or registered[1]() is not _ticket(outcome)
            or _collector_entry_pin(entry) != registered[2]):
        return False
    values = _read_g_fields(entry,_LAYOUTS[_OriginalJournalEntry])
    if not written:
        return values['integrity'] is None and values['run_path'] is None
    ticket=registered[1]()
    descriptor = _g_clone_data(_g_read(ticket,'descriptor'))
    return (type(values['run_path']) is str and values['run_path']==descriptor['run_binding']
        and type(values['integrity']) is str and 0<len(values['integrity'])<=512)


def original_collector_entry(outcome,gap,entry_values):
    """Only the actual original collector may construct and pin G row DATA.

    Build through the retained original C layout, before physical callbacks.
    Neither arbitrary Entry objects nor caller DTO/guard callbacks enrol here.
    """
    _bc=_BINARY_CHECKER_BINDING
    _bf=_bc[0]
    if (type(_bf) is not _BinaryFunctionType or _bf.__code__ is not _bc[1]
            or _bf.__globals__ is not _bc[2] or _bf.__defaults__ is not None
            or _bf.__kwdefaults__ is not None or _bf.__closure__ is not _bc[9]
            or tuple(id(_bcell.cell_contents) for _bcell in _bc[9])!=_bc[10]
            or type(_bc[2]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[2])))).issubset((id(str),))
            or dict.get(_bc[2],'binding_current') is not _bf
            or type(_bc[5]) is not _BinaryModuleType
            or _BinaryModuleType.__getattribute__(_bc[5],'__dict__') is not _bc[2]
            or type(_bc[7]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[7])))).issubset((id(str),))
            or dict.get(_bc[7],'modules') is not _bc[8]
            or type(_bc[8]) is not dict or not frozenset(map(id,map(type,dict.keys(dict.copy(_bc[8]))))).issubset((id(str),))
            or dict.get(_bc[8],_bc[6]) is not _bc[5]
            or type(_BINARY_ENDPOINT_PEERS) is not dict
            or not frozenset(map(id,map(type,dict.keys(_BINARY_ENDPOINT_PEERS)))).issubset((id(str),))):
        raise ValueError('original_binary_endpoint_checker_changed')
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_entry_anchor', 'is_binary_source')):
        raise ValueError('original_binary_endpoint_definition_changed')
    if not _caller(_COLLECTOR_CODE):
        raise ValueError('ordinary_G_entry_not_original_collector')
    frame=sys._getframe(1)
    if (frame.f_locals.get('outcome') is not outcome or frame.f_locals.get('gap') is not gap
            or frame.f_locals.get('entry_values') is not entry_values):
        raise ValueError('ordinary_G_entry_original_constructor_locals_changed')
    from .ordinary_verdict_reuse import original_import_collector_entry
    imported=original_import_collector_entry(outcome,gap,entry_values)
    if imported is not None:return imported
    if not _original_scalar_function_binding_current(_FAILED_RECOVERY_GETTER_BINDING,None):
        raise ValueError('failed_recovery_G_original_getter_replaced')
    failed = _FAILED_RECOVERY_GETTER_BINDING[2]('original_failed_collector_entry')(outcome,gap,entry_values)
    if failed is not None:
        return failed
    ticket=_ticket(outcome)
    if ticket is None:
        return None  # Existing legacy and genuine Full constructors unchanged.
    supplied=_g_clone_data(entry_values)
    if type(supplied) is not dict or frozenset(supplied)!=frozenset(_COLLECTOR_ENTRY_KEYS):
        raise ValueError('ordinary_G_entry_original_constructor_fields_changed')
    if _g_read(ticket,'stage')!='processed' or not _processed_physical(ticket,outcome):
        raise ValueError('ordinary_G_entry_native_or_processing_changed')
    expected={
        'file':_g_read(outcome,'file'),'function':_g_read(outcome,'function'),
        'verdict':_g_read(outcome,'status'),'body':_g_read(outcome,'body') or '',
        'function_qualified':_g_read(outcome,'function_qualified') or None,
        'model':_g_read(outcome,'model') or None,'cost_usd':_g_read(outcome,'cost_usd') or None,
        'duration_s':_g_read(outcome,'duration_s') or None,
        'review_claims':_g_read(outcome,'review_result')['review_claims'],
        'line_start':_g_read(ticket,'receipt').owner.occurrence[2],
    }
    _bc=_BINARY_CHECKER_BINDING
    _bf=_bc[0]
    if (type(_bf) is not _BinaryFunctionType or _bf.__code__ is not _bc[1]
            or _bf.__globals__ is not _bc[2] or _bf.__defaults__ is not None
            or _bf.__kwdefaults__ is not None or _bf.__closure__ is not _bc[9]
            or tuple(id(_bcell.cell_contents) for _bcell in _bc[9])!=_bc[10]
            or type(_bc[2]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[2])))).issubset((id(str),))
            or dict.get(_bc[2],'binding_current') is not _bf
            or type(_bc[5]) is not _BinaryModuleType
            or _BinaryModuleType.__getattribute__(_bc[5],'__dict__') is not _bc[2]
            or type(_bc[7]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[7])))).issubset((id(str),))
            or dict.get(_bc[7],'modules') is not _bc[8]
            or type(_bc[8]) is not dict or not frozenset(map(id,map(type,dict.keys(dict.copy(_bc[8]))))).issubset((id(str),))
            or dict.get(_bc[8],_bc[6]) is not _bc[5]
            or type(_BINARY_ENDPOINT_PEERS) is not dict
            or not frozenset(map(id,map(type,dict.keys(_BINARY_ENDPOINT_PEERS)))).issubset((id(str),))):
        raise ValueError('original_binary_endpoint_checker_changed')
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_entry_anchor', 'is_binary_source')):
        raise ValueError('original_binary_endpoint_definition_changed')
    _bc=_BINARY_CHECKER_BINDING
    _bf=_bc[0]
    if (type(_bf) is not _BinaryFunctionType or _bf.__code__ is not _bc[1]
            or _bf.__globals__ is not _bc[2] or _bf.__defaults__ is not None
            or _bf.__kwdefaults__ is not None or _bf.__closure__ is not _bc[9]
            or tuple(id(_bcell.cell_contents) for _bcell in _bc[9])!=_bc[10]
            or type(_bc[2]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[2])))).issubset((id(str),))
            or dict.get(_bc[2],'binding_current') is not _bf
            or type(_bc[5]) is not _BinaryModuleType
            or _BinaryModuleType.__getattribute__(_bc[5],'__dict__') is not _bc[2]
            or type(_bc[7]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[7])))).issubset((id(str),))
            or dict.get(_bc[7],'modules') is not _bc[8]
            or type(_bc[8]) is not dict or not frozenset(map(id,map(type,dict.keys(dict.copy(_bc[8]))))).issubset((id(str),))
            or dict.get(_bc[8],_bc[6]) is not _bc[5]
            or type(_BINARY_ENDPOINT_PEERS) is not dict
            or not frozenset(map(id,map(type,dict.keys(_BINARY_ENDPOINT_PEERS)))).issubset((id(str),))):
        raise ValueError('original_binary_endpoint_checker_changed')
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('is_binary_source',)):
        raise ValueError('original_binary_endpoint_definition_changed')
    if ((_binary_call_args:=(_g_read(ticket, 'receipt').source,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','is_binary_source') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]:
        _bc=_BINARY_CHECKER_BINDING
        _bf=_bc[0]
        if (type(_bf) is not _BinaryFunctionType or _bf.__code__ is not _bc[1]
                or _bf.__globals__ is not _bc[2] or _bf.__defaults__ is not None
                or _bf.__kwdefaults__ is not None or _bf.__closure__ is not _bc[9]
            or tuple(id(_bcell.cell_contents) for _bcell in _bc[9])!=_bc[10]
                or type(_bc[2]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[2])))).issubset((id(str),))
                or dict.get(_bc[2],'binding_current') is not _bf
                or type(_bc[5]) is not _BinaryModuleType
                or _BinaryModuleType.__getattribute__(_bc[5],'__dict__') is not _bc[2]
                or type(_bc[7]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[7])))).issubset((id(str),))
                or dict.get(_bc[7],'modules') is not _bc[8]
                or type(_bc[8]) is not dict or not frozenset(map(id,map(type,dict.keys(dict.copy(_bc[8]))))).issubset((id(str),))
                or dict.get(_bc[8],_bc[6]) is not _bc[5]
                or type(_BINARY_ENDPOINT_PEERS) is not dict
                or not frozenset(map(id,map(type,dict.keys(_BINARY_ENDPOINT_PEERS)))).issubset((id(str),))):
            raise ValueError('original_binary_endpoint_checker_changed')
        if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_entry_anchor',)):
            raise ValueError('original_binary_endpoint_definition_changed')
        expected['source_hash']=((_binary_call_args:=(_g_read(ticket, 'receipt'),)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','binary_entry_anchor') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        if expected['source_hash'] is None:
            raise ValueError('ordinary_G_binary_entry_anchor_unavailable')
    if any(_g_builtin_pin(supplied[name])!=_g_builtin_pin(value) for name,value in expected.items()):
        raise ValueError('ordinary_G_entry_does_not_match_original_outcome')
    values={}
    for name,default,factory in _ENTRY_CONSTRUCTOR_DEFAULTS:
        if name in supplied:
            values[name]=supplied[name]
        elif factory is list:
            values[name]=[]
        elif factory is dict:
            values[name]={}
        elif factory is not MISSING:
            raise ValueError('ordinary_G_entry_nonoriginal_default_factory')
        elif default is MISSING:
            raise ValueError('ordinary_G_entry_missing_original_argument')
        else:
            values[name]=_g_clone_data(default)
    entry=_construct_g_record(_LAYOUTS[_OriginalJournalEntry],values)
    pin=_collector_entry_pin(entry)
    with _LOCK:
        _identity_set(_COLLECTOR_ENTRIES,entry,(ref(outcome),ref(ticket),pin))
    from .assessment_publication import _RUN_OWNER_LOCK
    owner=_g_read(ticket,'receipt').owner
    runtime=_g_read(_g_read(ticket,'epoch'),'runtime')
    with _RUN_OWNER_LOCK,owner.registry.lock,runtime._lock:
        if not _processed_pure(ticket,outcome) or not _original_collector_entry_current(outcome,entry):
            raise ValueError('ordinary_G_entry_constructor_CAS_changed')
    return entry


def _original_entry_history_current(outcome,entry,*,written=False):
    """Pure whole-history correspondence, not merely a matching G descriptor.

    Both sides are original C-layout DATA captured into bounded primitive pins.
    No JSON/source/hash callbacks run under the semantic writer owners.
    """
    if not _original_collector_entry_current(outcome,entry,written=written):
        return False
    review = _g_read(outcome,'review_result')
    if type(review) is not dict:
        return False
    closed = _g_clone_data(review)
    history = closed.get('review_claims')
    entry_history = _g_read(entry,'review_claims')
    return (type(history) is dict and type(entry_history) is dict
        and _g_builtin_pin(entry_history) == _g_builtin_pin(history))


def original_pending_write_current(pending, out_dir, entry):
    from .ordinary_verdict_reuse import original_import_pending_write
    selected=original_import_pending_write(pending,out_dir,entry)
    if selected is not None:return selected
    if not _pending_original(pending) or _g_read(pending, 'out_dir') is not out_dir or _g_read(pending, 'entry') is not entry:
        return False
    if _g_read(pending, 'write_started'):
        return False
    if (not _processed_pure(_g_read(pending,'ticket'),_g_read(_g_read(pending,'ticket'),'outcome'))
            or not _original_entry_history_current(_g_read(_g_read(pending,'ticket'),'outcome'),entry)):
        return False
    with _LOCK:
        _set_pending(pending, write_started=True)  # Actual once-only original writer selection.
    return True


def original_pending_readback_binding(pending):
    from .ordinary_verdict_reuse import original_import_pending_binding
    selected=original_import_pending_binding(pending)
    if selected is not None:return selected
    if (not _pending_original(pending) or not _g_read(pending, 'write_started')
            or _g_read(pending, 'digest') is None or _g_read(pending, 'committed')
            or not _original_entry_history_current(_g_read(_g_read(pending,'ticket'),'outcome'),
                _g_read(pending,'entry'),written=True)):
        raise ValueError("ordinary_G_raw_readback_not_actual_writer")
    return _g_read(pending, 'out_dir'), _g_read(pending, 'digest')


def original_collector_fields(outcome, gap):
    if not _caller(_COLLECTOR_CODE):
        raise ValueError("ordinary_G_collector_fields_not_original")
    from .ordinary_verdict_reuse import original_import_collector_fields
    imported_history=original_import_collector_fields(outcome,gap,sys._getframe(1).f_locals)
    if imported_history is not False:
        if type(imported_history)is not dict:
            raise ValueError("ordinary_G_import_history_not_closed_original_data")
        return imported_history
    ticket = _ticket(outcome)
    if ticket is None:
        return
    frame = sys._getframe(1)
    original_fields = frame.f_locals
    if original_fields.get("outcome") is not outcome or original_fields.get("gap") is not gap:
        raise ValueError("ordinary_G_collector_original_locals_changed")
    expected_qualification = original_fields.get("qualified") or ""
    expected_weaknesses = original_fields.get("weaknesses")
    after = _material(outcome)
    if (_g_read(outcome, 'function_qualified') != expected_qualification
            or (expected_weaknesses is not None
                and _g_builtin_pin(_g_read(outcome, 'weaknesses')) != _g_builtin_pin(expected_weaknesses))):
        raise ValueError("ordinary_G_collector_not_actual_enrichment")
    if (_g_read(ticket, 'stage') != "processed" or not _native_physical(ticket)
            or not _same_material(outcome, after)):
        raise ValueError("ordinary_G_collector_transition_not_current")
    before = dict(_g_read(ticket, 'material')[4])
    current = dict(after[4])
    if expected_weaknesses is None and current["weaknesses"] != before["weaknesses"]:
        raise ValueError("ordinary_G_collector_unissued_weakness_enrichment")
    if (any(current[name] != witness for name, witness in before.items()
            if name not in ("function_qualified", "weaknesses"))
            or any(a is not b for a, b in zip(after[1:4], _g_read(ticket, 'material')[1:4]))):
        raise ValueError("ordinary_G_collector_changed_nonpresentation_material")
    if _g_read(outcome, 'function_qualified') != expected_qualification:
        raise ValueError("ordinary_G_collector_qualification_changed")
    # Exact original collector code alone issues this enrichment transition.
    # Recompute descriptor over original processed material without self-key.
    from core.coverage.ordinary_commit import KEY
    history = dict(_g_read(outcome, 'review_result')["review_claims"])
    if history.pop(KEY, None) is not _g_read(ticket, 'descriptor'):
        raise ValueError("ordinary_G_collector_descriptor_changed")
    review = dict(_g_read(outcome, 'review_result'))
    review["review_claims"] = history
    owned = {name:_g_read(outcome,name) for name in _OUTCOME_NAMES}
    owned["review_result"] = review
    without_descriptor = _construct_g_record(_LAYOUTS[_OUTCOME_TYPE],owned)
    value = {**_g_read(ticket, 'descriptor'), "processed_material": _material(without_descriptor)[0]}
    history = {**history, KEY: value}
    _g_write(outcome, 'review_result', {**review, 'review_claims': history})
    material = _material(outcome)
    from .assessment_publication import _RUN_OWNER_LOCK
    runtime = _g_read(ticket, 'receipt').runtime
    with _RUN_OWNER_LOCK, runtime._assessment_owners.lock, runtime._lock:
        if (not _native_pure(ticket) or _g_read(ticket, 'stage') != "processed"
                or not _same_material(outcome, material)):
            raise ValueError("ordinary_G_collector_transition_CAS_changed")
        with _LOCK:
            _set_ticket(ticket, material=material, descriptor=value)
    # The actual collector's earlier local review/history predates this exact
    # original enrichment. Return only a detached closed canonical history;
    # it grants no authority and is never a caller-supplied publication guard.
    fresh = _g_clone_data(_g_read(outcome,'review_result')['review_claims'])
    from .review_claims import read_history
    canonical = read_history(fresh)
    if (canonical is None or _g_builtin_pin(canonical) != _g_builtin_pin(fresh)
            or not _same_material(outcome,material)):
        raise ValueError('ordinary_G_collector_history_snapshot_changed_or_oversized')
    if canonical.get(KEY) != value:
        raise ValueError('ordinary_G_collector_history_descriptor_changed')
    return canonical


def append_original_ordinary_publication(out_dir, entry, outcome, gap, target_path):
    if not _caller(_COLLECTOR_CODE):
        raise ValueError("ordinary_G_not_original_collector_occurrence")
    from .ordinary_verdict_reuse import append_original_import_publication
    if append_original_import_publication(out_dir,entry,outcome,gap,target_path):return True
    if not _original_scalar_function_binding_current(_FAILED_RECOVERY_GETTER_BINDING,None):
        raise ValueError('failed_recovery_G_original_getter_replaced')
    if _FAILED_RECOVERY_GETTER_BINDING[2]('append_original_failed_DATA')(out_dir,entry,outcome,gap,target_path):
        return True
    ticket = _ticket(outcome)
    from core.coverage.ordinary_commit import has_descriptor, descriptor, signed_row_sha256, write_original_commit
    if ticket is None:
        if has_descriptor(entry) or _scope_requires_g(outcome):
            raise ValueError("ordinary_G_copied_or_reemitted_row_unsupported")
        epoch = _epoch()
        if epoch is not None and _g_read(epoch, 'required'):
            from .original_glance_members import _original_full_publication_candidate
            if _original_full_publication_candidate(outcome) is None:
                raise ValueError("ordinary_G_required_completion_missing")
        return False
    if _g_read(ticket, 'stage') != "processed":
        raise ValueError("ordinary_G_publication_repeated_or_unprocessed")
    owner, runtime = _g_read(ticket, 'receipt').owner, _g_read(_g_read(ticket, 'epoch'), 'runtime')
    if (Path(out_dir).resolve() != owner.out_dir or Path(target_path).resolve() != owner.target_root
            or type(gap) is not dict or (
                ((_g_read(outcome,'file'),_g_read(outcome,'function'),gap.get('line_start',0)) if _g_read(ticket,'postprocessing') is not None
                 else runtime._gap_key(gap)) != owner.occurrence)
            or descriptor(entry) != _g_read(ticket,'descriptor')
            or not _original_entry_history_current(outcome,entry)
            or not _processed_physical(ticket,outcome)):
        raise ValueError("ordinary_G_publication_namespace_or_source_changed")
    from .assessment_publication import _RUN_OWNER_LOCK
    with _RUN_OWNER_LOCK, owner.registry.lock, runtime._lock:
        if (not _processed_pure(ticket,outcome) or not _original_entry_history_current(outcome,entry)):
            raise ValueError("ordinary_G_publication_material_changed")
        with _LOCK:
            _set_ticket(ticket, stage="writing")  # Burn on every actual/uncertain write.
            pending = _new_private(_Pending, ticket, entry, out_dir)
            custody = _new_private(_CustodyPin, (ticket, entry, out_dir, None, None, False, False))
            _g_write(pending, '_pin', custody)
            _identity_set(_PENDING,pending,(ref(custody),tuple(id(value) for value in _g_read(custody,"values"))))
            owner.registry.primary_processing[owner.occurrence] = pending
    from core.coverage.journal import _original_ordinary_pending_write, _original_ordinary_pending_readback
    _original_ordinary_pending_write(pending, out_dir, entry)
    raw = _raw_snapshot(entry)
    raw_digest = signed_row_sha256(raw)
    with _LOCK:
        _set_pending(pending, raw=raw, digest=raw_digest)
    actual = _original_ordinary_pending_readback(pending)
    if signed_row_sha256(_raw_snapshot(actual)) != _g_read(pending, 'digest'):
        raise ValueError("ordinary_G_pending_readback_mismatch")
    from core.coverage import journal_mac
    if (not journal_mac.verify_row(raw, raw.get("integrity"))
            or not _processed_physical(ticket,outcome,pending=pending)
            or not _original_entry_history_current(outcome,entry,written=True)):
        raise ValueError("ordinary_G_postwrite_guard_refused")
    # Pin primitive data BEFORE source callbacks/final locks. Final CAS repeats
    # only bounded builtin comparisons, never dataclass/asdict/Path callbacks.
    value = _g_read(ticket, 'descriptor')
    descriptor_pin = _g_builtin_pin(value)
    entry_pin = _entry_pin(entry)
    from core.coverage.ordinary_commit import _canonical
    payload = {"version": 1, "role": value["role"], "commit_id": value["commit_id"],
        "run_binding": value["run_binding"], "signed_row_sha256": _g_read(pending, 'digest'),
        "descriptor_sha256": sha256(_canonical(value)).hexdigest(),
        "linearization": "original-ordinary-g-cas-v1"}
    payload_witness = sha256(_canonical(payload)).hexdigest()
    # Semantic COMMIT linearization. No later semantic rebaseline/postcheck can
    # reinterpret this genuinely committed historical fact as a refused write.
    with _RUN_OWNER_LOCK, owner.registry.lock, runtime._lock:
        if (not _processed_pure(ticket,outcome) or not _original_entry_history_current(outcome,entry,written=True)
                or owner.registry.primary_processing.get(owner.occurrence) is not pending
                or not _pending_original(pending)
                or _entry_pin(entry) != entry_pin
                or _g_builtin_pin(value) != descriptor_pin):
            raise ValueError("ordinary_G_postwrite_commit_CAS_refused")
        committed = _new_private(_Committed, pending, raw, _g_read(pending, 'digest'), value, owner.out_dir, payload)
        with _LOCK:
            _set_pending(pending, committed=True)
            _set_ticket(ticket, stage="committed")
            custody = _new_private(_CustodyPin, (pending, ticket, _g_read(pending, 'digest'), raw, value, owner.out_dir, payload_witness))
            _g_write(committed, '_pin', custody)
            _identity_set(_COMMITS,committed,(ref(custody),tuple(id(value) for value in _g_read(custody,"values"))))
    # Artifact failure/cancel leaves burned, semantically committed history;
    # caller gets no fake live ACK. No retry or refund is authorized.
    write_original_commit(committed)
    with _LOCK:
        _set_ticket(ticket, stage="acknowledged")
        owner.registry.primary_publications[owner.occurrence] = committed
    from core.llm.budget_errors import LLMBudgetExceededError,LLMCallAdmissionRefused
    try:
        from .ordinary_warm_cache import original_cache_commit_link,say_answer_not_kept
        original_cache_commit_link(ticket,committed)
    except (LLMBudgetExceededError,LLMCallAdmissionRefused):
        raise
    except Exception as error:
        # Link retention is optional DATA after genuine durable G ACK. A
        # failed link cannot trigger another paid review or invalidate ACK.
        say_answer_not_kept(_g_read(ticket,"receipt").client,error)
    return True


def original_commit_payload(committed):
    from .ordinary_verdict_reuse import original_import_commit_payload
    selected=original_import_commit_payload(committed)
    if selected is not None:return selected
    with _LOCK:
        registered = _identity_get(_COMMITS,committed) if type(committed) is _Committed else None
    if type(registered) is not tuple or len(registered) != 2 or type(registered[0]) is not ref:
        raise ValueError("ordinary_G_commit_snapshot_not_registered")
    custody = registered[0]()
    if type(custody) is not _CustodyPin or _g_read(committed,"_pin") is not custody:
        raise ValueError("ordinary_G_commit_custody_not_original")
    pins = _g_read(custody,"values")
    data = _read_g_fields(committed,_LAYOUTS[_Committed])
    if (type(pins) is not tuple or len(pins) != 7
            or tuple(id(value) for value in pins) != registered[1]
            or type(data["digest"]) is not str or type(pins[2]) is not str or type(pins[6]) is not str
            or pins[0] is not data["pending"] or pins[1] is not _g_read(data["pending"],"ticket")
            or pins[2] != data["digest"] or pins[3] is not data["raw"]
            or pins[4] is not data["descriptor"] or pins[5] is not data["root"]
            or not _pending_original(data["pending"]) or _g_read(data["pending"],"committed") is not True):
        raise ValueError("ordinary_G_commit_snapshot_not_original_CAS")
    from core.coverage.ordinary_commit import signed_row_sha256, _canonical
    if (sha256(_canonical(data["payload"])).hexdigest() != pins[6]
            or signed_row_sha256(data["raw"]) != data["digest"]
            or _g_read(data["pending"],"raw") is not data["raw"]
            or sha256(_canonical(data["descriptor"])).hexdigest() != data["payload"]["descriptor_sha256"]):
        raise ValueError("ordinary_G_committed_snapshot_changed")
    return data["root"],data["descriptor"],data["raw"],data["payload"]


def original_live_acknowledged(outcome, acknowledgement, gap):
    ticket = _ticket(outcome)
    if ticket is None:
        return not _scope_requires_g(outcome)  # Copied source scope cannot erase required bridge.
    owner = _g_read(ticket, 'receipt').owner
    with _LOCK:
        committed = owner.registry.primary_publications.get(owner.occurrence)
    if (type(committed) is not _Committed or _g_read(_g_read(committed, 'pending'), 'ticket') is not ticket
            or _g_read(ticket, 'stage') != "acknowledged" or _g_read(_g_read(committed, 'pending'), 'entry') is not acknowledgement):
        return False
    from core.coverage.ordinary_commit import row_admitted, signed_row_sha256
    if (not _processed_physical(ticket, outcome)
            or _g_read(_g_read(ticket, 'epoch'), 'runtime')._gap_key(gap) != owner.occurrence
            or signed_row_sha256(_raw_snapshot(acknowledgement)) != _g_read(committed, 'digest')
            or not row_admitted(acknowledgement, out_dir=owner.out_dir)):
        return False
    from .assessment_publication import _RUN_OWNER_LOCK
    with _RUN_OWNER_LOCK, owner.registry.lock, _g_read(ticket, 'receipt').runtime._lock:
        return (_processed_pure(ticket, outcome)
            and owner.registry.primary_publications.get(owner.occurrence) is committed)



def require_original_completion_or_publication(outcome):
    from .primary_review_input import SourceFoundationUnavailable
    ticket = _ticket(outcome)
    unavailable_reason = None
    if ticket is None:
        unavailable_reason = "ticket_unavailable"
    elif _g_read(ticket, 'stage') != "acknowledged":
        unavailable_reason = "ticket_not_acknowledged"
    elif not _native_pure(ticket):
        unavailable_reason = "native_not_current"
    elif not _same_material(outcome, _g_read(ticket, 'material')):
        unavailable_reason = "material_not_current"
    if unavailable_reason is not None:
        error = SourceFoundationUnavailable("original_ordinary_G_completion_or_publication_unavailable")
        error.add_note("ordinary_publication_gate_v1:" + unavailable_reason)
        raise error
    publication = _g_read(ticket, 'receipt').owner.registry.primary_publications.get(_g_read(ticket, 'receipt').owner.occurrence)
    if type(publication) is not _Committed or _g_read(_g_read(publication, 'pending'), 'ticket') is not ticket:
        raise SourceFoundationUnavailable("original_ordinary_G_publication_not_registered")
    from core.coverage.ordinary_commit import row_admitted
    if (not _processed_physical(ticket, outcome)
            or not row_admitted(_g_read(_g_read(publication, 'pending'), 'entry'), out_dir=_g_read(publication, 'root'))):
        raise SourceFoundationUnavailable("original_ordinary_G_durable_commit_unavailable")
    from .assessment_publication import _RUN_OWNER_LOCK
    owner = _g_read(ticket, 'receipt').owner
    with _RUN_OWNER_LOCK, owner.registry.lock, _g_read(ticket, 'receipt').runtime._lock:
        if (not _processed_pure(ticket, outcome)
                or owner.registry.primary_publications.get(owner.occurrence) is not publication):
            raise SourceFoundationUnavailable("original_ordinary_G_final_identity_changed")
    return publication



def original_late_advanced_current(outcome) -> bool:
    """A plain acknowledged original primary whose outcome advanced past its
    admitted material — the exact state a late dark fold leaves behind (the
    fold requires past/failure/generation_projection/postprocessing all None
    and the staged promotion then changes the live material). Post-loop
    dispositions that revise an outcome stamp one of those four fields, so
    they never match: their corrective journal rows keep flowing.
    """
    ticket = _ticket(outcome)
    if ticket is None:
        return False
    if (_g_read(ticket, 'stage') != 'acknowledged'
            or _g_read(ticket, 'past') is not None
            or _g_read(ticket, 'failure') is not None
            or _g_read(ticket, 'generation_projection') is not None
            or _g_read(ticket, 'postprocessing') is not None):
        return False
    try:
        return not _same_material(outcome, _g_read(ticket, 'material'))
    except ValueError:
        return False


def original_acknowledged_display(original):
    module = sys.modules.get(original.__module__)
    if type(original) is not FunctionType or module is None or original.__globals__ is not vars(module):
        raise ValueError("ordinary_G_display_not_original_module")
    method = original.__qualname__.startswith("Collector.")
    expected = (vars(module)["Collector"]._record_acknowledged_outcome if method else
                vars(module).get("_record_acknowledged_outcome"))
    if expected is not original:
        raise ValueError("ordinary_G_display_binding_changed")
    original_code = original.__code__
    @wraps(original)
    def display(*args, **kwargs):
        outcome = kwargs.get("outcome", args[1] if len(args) > 1 else None)
        ticket = _ticket(outcome)
        if ticket is None:
            return original(*args, **kwargs)
        if _g_read(ticket, 'stage') != "acknowledged" or not _same_material(outcome, _g_read(ticket, 'material')):
            raise ValueError("ordinary_G_post_ACK_display_input_changed")
        _before = _g_read(ticket, 'material')
        expected_view=_copy_outcome(outcome,binary_receipt=_g_read(ticket,'receipt'))
        gap=kwargs.get('gap',args[2] if len(args)>2 else {})
        if not method and type(gap) is dict and gap.get('from_composition'):
            review=dict(_g_read(expected_view,'review_result') or {})
            review['from_composition']=True
            _g_write(expected_view,'review_result',review)
        if original.__code__ is not original_code:
            raise ValueError("ordinary_G_original_display_code_changed")
        result = original(*args, **kwargs)
        after = _material(outcome)
        _g_write(expected_view,'verification_tier',_g_read(outcome,'verification_tier'))
        if not _same_material(outcome,_material(expected_view)):
            raise ValueError("ordinary_G_display_changed_semantic_material")
        with _LOCK:
            _set_ticket(ticket, material=after)
        return result
    if display.__code__ not in _TICKET_CODES:
        _TICKET_CODES.append(display.__code__)
    return display



@dataclass(frozen=True, eq=False, slots=True, weakref_slot=True)
class _OriginalFlowMemberAck:
    runtime: object
    config: object
    key: tuple
    owner: object
    generation: int
    outcome: object
    ticket: object
    committed: object
    entry: object
    entry_pin: object
    commit_pin: object
    _pin: object = None


def _flow_member_commit_pin(committed):
    values = _read_g_fields(committed,_LAYOUTS[_Committed])
    return (tuple(id(values[name]) for name in ('pending','raw','digest','descriptor','root','payload','_pin')),
            _g_builtin_pin(values['raw']),_g_builtin_pin(values['descriptor']),_g_builtin_pin(values['payload']))


def _original_flow_member_ack_pure(ack):
    """Private live ACK identity only; no artifact/source IO or JSON under owners."""
    if type(ack) is not _OriginalFlowMemberAck:
        return False
    values = _read_g_fields(ack, _LAYOUTS[_OriginalFlowMemberAck])
    registered = _identity_get(_FLOW_ACKS, ack)
    if registered is None:
        return False
    names = tuple(name for name in _LAYOUTS[_OriginalFlowMemberAck][1] if name != '_pin')
    if tuple(id(values[name]) for name in names) != registered:
        return False
    runtime, config, owner = values['runtime'], values['config'], values['owner']
    ticket, committed, outcome, entry = (values[name] for name in ('ticket','committed','outcome','entry'))
    pending = _g_read(committed, 'pending')
    return (not runtime._closed and runtime._accounting_config is config
        and runtime._assessment_owners is owner.registry and owner.config is config
        and owner.registry.active and owner.occurrence == values['key']
        and type(owner.generation) is int and owner.generation == values['generation']
        and owner.registry.current.get(values['key']) is owner
        and owner.registry.primary_publications.get(values['key']) is committed
        and _g_read(ticket,'receipt').owner is owner
        and _g_read(ticket,'failure') is None and _g_read(ticket,'past') is None
        and _g_read(ticket,'stage') == 'acknowledged'
        and _g_read(pending,'ticket') is ticket and _g_read(pending,'entry') is entry
        and _processed_pure(ticket,outcome) and _entry_pin(entry) == values['entry_pin']
        and _flow_member_commit_pin(committed) == values['commit_pin'])


def original_flow_member_ack_current(ack):
    """Sources and signed durable readback outside owners, followed by pure CAS."""
    if not _original_flow_member_ack_pure(ack):
        return False
    values = _read_g_fields(ack, _LAYOUTS[_OriginalFlowMemberAck])
    outcome,ticket,committed = (values[name] for name in ('outcome','ticket','committed'))
    original_commit_payload(committed)  # Authenticated original custody; hashing stays outside owners.
    from core.coverage.ordinary_commit import row_admitted
    if (not _processed_physical(ticket,outcome)
            or not row_admitted(values['entry'],out_dir=_g_read(committed,'root'))):
        return False
    from .assessment_publication import _RUN_OWNER_LOCK
    runtime,owner = values['runtime'],values['owner']
    with _RUN_OWNER_LOCK, owner.registry.lock, runtime._lock, _LOCK:
        return _original_flow_member_ack_pure(ack)


def _original_flow_occurrence_key(key):
    return (type(key) is tuple and len(key) == 3
        and type(key[0]) is str and 0 < len(key[0]) <= 4096
        and type(key[1]) is str and 0 < len(key[1]) <= 4096
        and type(key[2]) is int and 0 < key[2] < 2**63)


def original_flow_member_ack_matches(ack, runtime, config, key, owner, generation):
    """Same original ACK must belong to THIS participant, not another live ACK."""
    if (not _original_flow_occurrence_key(key) or type(generation) is not int
            or not _original_flow_member_ack_pure(ack)):
        return False
    values = _read_g_fields(ack,_LAYOUTS[_OriginalFlowMemberAck])
    return (values['runtime'] is runtime and values['config'] is config
        and values['owner'] is owner and values['key'] == key
        and values['generation'] == generation)


def capture_original_flow_member_ack(runtime, config, key):
    """Read an ACTUAL registered native G publication; never enrol decoded DATA."""
    from .assessment_publication import _RUN_OWNER_LOCK, AssessmentOwner
    if not _original_flow_occurrence_key(key):
        raise ValueError("flow_original_member_occurrence_key")
    registry = runtime._assessment_owners
    with _RUN_OWNER_LOCK, registry.lock, runtime._lock:
        owner = registry.current.get(key)
        committed = registry.primary_publications.get(key)
        if type(owner) is not AssessmentOwner or type(committed) is not _Committed:
            raise ValueError('flow_original_member_ack_unavailable')
        pending = _g_read(committed,'pending')
        ticket = _g_read(pending,'ticket')
        outcome = _g_read(ticket,'outcome')
        entry = _g_read(pending,'entry')
        generation = owner.generation
    # Existing G private registries/type/layout/source and signed ACK are checked
    # BEFORE creating a scoped Flow pin; a forged _Committed cannot pass this.
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    if (_PANEL_LOOKUP_BINDING[2]('original_panel_ticket')(ticket) or require_original_completion_or_publication(outcome) is not committed
            or (_g_read(ticket,'failure') is not None or _g_read(ticket,'past') is not None)):
        raise ValueError('flow_original_native_member_ack_unavailable')
    original_commit_payload(committed)
    entry_pin = _entry_pin(entry)
    commit_pin = _flow_member_commit_pin(committed)
    ack = _new_private(_OriginalFlowMemberAck,runtime,config,key,owner,generation,
                       outcome,ticket,committed,entry,entry_pin,commit_pin)
    names = tuple(name for name in _LAYOUTS[_OriginalFlowMemberAck][1] if name != '_pin')
    values = _read_g_fields(ack,_LAYOUTS[_OriginalFlowMemberAck])
    # Global custody retains only primitive identities and a weak reference.
    with _LOCK:
        _identity_set(_FLOW_ACKS,ack,tuple(id(values[name]) for name in names))
    if not original_flow_member_ack_current(ack):
        raise ValueError('flow_original_member_ack_changed')
    return ack


for _class in (_OriginalFlowMemberAck, _Selection, _Processor, _ReasonedStorage, _Processing, _TicketPin, _Pending, _Committed, _CustodyPin):
    _LAYOUTS[_class] = _capture_g_layout(_class, tuple(field.name for field in fields(_class)))
    _DEFAULTS[_class] = tuple(field.default for field in fields(_class))
_LAYOUTS[_OriginalJournalEntry] = _original_journal_layout()
_COLLECTOR_ENTRY_KEYS = ('ts', 'run_id', 'file', 'function', 'function_qualified', 'verdict', 'source_hash', 'edge_callee', 'edge_verdicts', 'line_start', 'line_end', 'cwe', 'strategies', 'domain_model_hash', 'domain_slice_hash', 'domain_concepts_available', 'invariants_available', 'hypotheses', 'body', 'reading_list_items', 'study_receipts', 'review_claims', 'model', 'evidence_tools', 'tools_dispatched', 'tools_skipped', 'cost_usd', 'duration_s', 'verdict_rationale', 'counter_hypothesis', 'context_reduced', 'reused', 'reused_from_run', 'seed_provenance', 'seed_rereview', 'provisional', 'producer', 'error_class', 'weaknesses', 'from_composition', 'cross_entry_rendered', 'cross_entry_receipt', 'clean_basis')
_ENTRY_CONSTRUCTOR_DEFAULTS = tuple((field.name,field.default,field.default_factory)
    for field in fields(_OriginalJournalEntry))
_TICKET_CODES = [function.__code__ for function in (
    original_derived_outcome, original_processing_return, original_collector_fields,
    append_original_ordinary_publication)]
_PENDING_CODES = (original_pending_write_current.__code__, append_original_ordinary_publication.__code__)


def register_original_generation_producers():
    """One closed definition-epoch extension for the original generation module."""
    from types import ModuleType
    global _GENERATION_CODES, _GENERATION_RETURN_CODES
    module = sys.modules.get("core.audit.ordinary_generation_transition")
    frame = sys._getframe(1)
    expected = Path(__file__).with_name("ordinary_generation_transition.py").resolve()
    if (type(module) is not ModuleType or frame.f_code.co_name != "<module>"
            or frame.f_globals is not vars(module) or _GENERATION_CODES is not None
            or Path(vars(module).get("__file__", "")).resolve() != expected):
        raise ValueError("ordinary_G_generation_producers_not_original_loader")
    functions = tuple(vars(module).get(name) for name in (
        "_install_projection", "retain_original_after_failed_generation",
        "_install_original_postprocessing", "restore_original_failed_replacement",
        "_install_original_panel_retry"))
    if any(type(function) is not FunctionType or function.__globals__ is not vars(module)
           for function in functions):
        raise ValueError("ordinary_G_generation_original_functions_unavailable")
    _GENERATION_CODES = tuple(function.__code__ for function in functions)
    _GENERATION_RETURN_CODES = _GENERATION_CODES[2:]


def _current_cold_reasoned(outcome, config=None):
    """Read physical/current evidence outside semantic locks; no new issuer."""
    ticket = _ticket(outcome)
    if ticket is None or _g_read(outcome, 'status') != 'suspicious':
        return None
    epoch = _g_read(ticket, 'epoch')
    storage = _reasoned_storage_record(epoch)
    if storage is None:
        return None
    if any(_g_read(ticket, name) is not None for name in
           ('past', 'failure', 'postprocessing')):
        return None
    receipt = _g_read(ticket, 'receipt')
    owner = receipt.owner
    owner_data = _reasoned_owner_data(owner)
    if owner_data is None:
        return None
    key, registry = owner_data['occurrence'], owner_data['registry']
    runtime = _g_read(epoch, 'runtime')
    if registry is not storage[3] or runtime is not storage[2]:
        return None
    owner_pin = tuple(owner_data[name] for name in _REASONED_OWNER_NAMES)
    if config is not None and receipt.config is not config:
        return None
    review = _g_read(outcome, 'review_result')
    if (type(review) is not dict or review.get('from_composition')
            or review.get('counter_escalated') or review.get('ihv_all_refuted')
            or _g_read(outcome, 'binary_publication_scope') is not None
            or _g_read(outcome, 'reused') or _g_read(outcome, 'provisional')):
        return None
    committed = require_original_completion_or_publication(outcome)
    from .ordinary_primary_native import original_affirmative_concern, _reasoned_mechanisms
    concern = original_affirmative_concern(_g_read(ticket, 'evidence'), receipt,
                                           _g_read(ticket, 'native'))
    mechanisms = _reasoned_mechanisms(_g_read(outcome, 'hypothesis'), _g_read(outcome, 'hypotheses'))
    if concern is None or mechanisms != concern[1]:
        return None
    from .ordinary_generation_transition import descriptor_accounting_packet
    accounting = descriptor_accounting_packet(ticket)
    if accounting[0] is not True:
        return None
    # This is the existing whole-entry durable publication, never a new row.
    commit_id = _g_read(ticket, 'descriptor')['commit_id']
    return ticket, committed, owner, commit_id, key, registry, runtime, owner_pin, storage[7], storage[8]


def _reasoned_result_snapshot(result):
    """Retained result C layout and real lock; snapshot outside owner locks."""
    if type(result) is not _RESULT_TYPE:
        return None
    fields = _read_g_fields(result, _RESULT_LAYOUT)
    lock, outcomes = fields['_lock'], fields['outcomes']
    if type(lock) is not _OriginalLockType or type(outcomes) is not list:
        return None
    if not _OriginalLockType.acquire(lock, blocking=False):
        return None
    try:
        if len(outcomes) > 65536:
            return None
        snapshot = []
        for outcome in tuple(outcomes):
            if type(outcome) is not _OUTCOME_TYPE:
                return None
            values = _read_g_fields(outcome, _LAYOUTS[_OUTCOME_TYPE])
            occurrence = values['file'], values['function'], values['line']
            if (type(occurrence[0]) is not str or type(occurrence[1]) is not str
                    or type(occurrence[2]) is not int):
                return None
            snapshot.append((id(outcome), occurrence))
        return lock, outcomes, tuple(snapshot)
    finally:
        _OriginalLockType.release(lock)


def _reasoned_result_current(result, snapshot):
    # Only C field reads, pointer IDs and validated exact primitive comparisons.
    fields = _read_g_fields(result, _RESULT_LAYOUT)
    lock, outcomes, before = snapshot
    if (fields['_lock'] is not lock or fields['outcomes'] is not outcomes
            or type(outcomes) is not list or len(outcomes) != len(before)):
        return False
    for index, (pointer, occurrence) in enumerate(before):
        outcome = list.__getitem__(outcomes, index)
        if id(outcome) != pointer or type(outcome) is not _OUTCOME_TYPE:
            return False
        values = _read_g_fields(outcome, _LAYOUTS[_OUTCOME_TYPE])
        current = values['file'], values['function'], values['line']
        if (type(current[0]) is not str or type(current[1]) is not str
                or type(current[2]) is not int or current != occurrence):
            return False
    return True


def retain_original_reasoned_concern(result, config, outcome):
    """Only the original resolver keeps the exact prior acknowledged concern."""
    from .ordinary_generation_transition import _REASONED_RESOLVER_CODE
    frame = sys._getframe(1)
    if (frame.f_code is not _REASONED_RESOLVER_CODE
            or frame.f_locals.get('result') is not result
            or frame.f_locals.get('config') is not config
            or frame.f_locals.get('outcome') is not outcome):
        return False
    held = []
    try:
        snapshot = _reasoned_result_snapshot(result)
        if snapshot is None:
            return False
        data = _current_cold_reasoned(outcome, config)
        if data is None:
            return False
        ticket, committed, owner, commit_id, key, registry, runtime, owner_pin, runtime_lock, registry_lock = data
        epoch = _g_read(ticket, 'epoch')
        storage = _reasoned_storage_record(epoch)
        if storage is None or _g_read(epoch, 'result') is not result:
            return False
        matches = [pointer for pointer, occurrence in snapshot[2] if occurrence == key]
        if matches != [id(outcome)]:
            return False
        result_ref = ref(result)
        from .assessment_publication import _RUN_OWNER_LOCK
        # No I/O, hashing or foreign list/attribute/equality callbacks here.
        for lock in (snapshot[0], _RUN_OWNER_LOCK, registry_lock, runtime_lock):
            if type(lock) not in (_OriginalLockType, _OriginalRLockType):
                return False
            if not lock.acquire(blocking=False):
                return False
            held.append(lock)
        if (not _reasoned_owner_current(owner, owner_pin)
                or not _reasoned_storage_current(epoch)
                or not _reasoned_result_current(result, snapshot)
                or key in storage[4]
                or not _processed_pure(ticket, outcome)
                or dict.get(storage[5], key) is not committed):
            return False
        storage = _reasoned_storage_record(epoch)
        dict.__setitem__(storage[6], key, (owner, outcome, commit_id, result_ref))
        return True
    except Exception as error:
        if _protected(error):
            raise
        return False
    finally:
        for lock in reversed(held):
            lock.release()


def current_reasoned_concern_view(outcome):
    """Advisory view of registered live retention; JSON cannot revive it."""
    held = []
    try:
        data = _current_cold_reasoned(outcome)
        if data is None:
            return None
        ticket, committed, owner, commit_id, key, registry, runtime, owner_pin, runtime_lock, registry_lock = data
        epoch = _g_read(ticket, 'epoch')
        storage = _reasoned_storage_record(epoch)
        if storage is None:
            return None
        selected = dict.get(storage[6], key)
        if (type(selected) is not tuple or len(selected) != 4
                or selected[0] is not owner or selected[1] is not outcome
                or type(selected[2]) is not str or selected[2] != commit_id
                or type(selected[3]) is not ref):
            return None
        result = selected[3]()
        snapshot = _reasoned_result_snapshot(result)
        if snapshot is None:
            return None
        matches = [pointer for pointer, occurrence in snapshot[2] if occurrence == key]
        if matches != [id(outcome)]:
            return None
        from .assessment_publication import _RUN_OWNER_LOCK
        for lock in (snapshot[0], _RUN_OWNER_LOCK, registry_lock, runtime_lock):
            if type(lock) not in (_OriginalLockType, _OriginalRLockType):
                return None
            if not lock.acquire(blocking=False):
                return None
            held.append(lock)
        if (not _reasoned_owner_current(owner, owner_pin)
                or not _reasoned_storage_current(epoch)
                or not _reasoned_result_current(result, snapshot)
                or dict.get(storage[6], key) is not selected
                or key in storage[4]
                or not _processed_pure(ticket, outcome)
                or dict.get(storage[5], key) is not committed):
            return None
        return {'policy_version': 'reasoned-concern-publication-v1',
                'status': 'suspicious', 'basis': 'model_judgment',
                'assurance': 'reasoned_review_only', 'mechanical_proof': False,
                'authoritative': False, 'scope': 'live_advisory_view',
                'limitation': 'Reasoned review only; no mechanical proof or whole-function safety.'}
    except Exception as error:
        if _protected(error):
            raise
        return None
    finally:
        for lock in reversed(held):
            lock.release()


def _capture_reasoned_storage(runtime):
    """Original processor captures C layouts/pointers before native dispatch."""
    runtime_layout = _capture_g_layout(type(runtime), ('_assessment_owners', '_unknown_calls', '_lock'))
    fields = _read_g_fields(runtime, runtime_layout)
    owners = fields['_assessment_owners']
    owner_layout = _capture_g_layout(type(owners), ('primary_publications', 'published', 'lock'))
    owned = _read_g_fields(owners, owner_layout)
    record = (runtime_layout, owner_layout, runtime, owners, fields['_unknown_calls'],
              owned['primary_publications'], owned['published'], fields['_lock'], owned['lock'])
    if not _plain_reasoned_storage_current(record):
        raise ValueError('ordinary G reasoned storage not original plain containers')
    return _new_private(_ReasonedStorage, record)


def _plain_reasoned_storage_current(record):
    """Retained-C pointer and builtin key checks; no membership on foreign data."""
    if type(record) is not tuple or len(record) != 9:
        return False
    runtime_layout, owner_layout, runtime, owners, unknown, publications, published, runtime_lock, registry_lock = record
    fields = _read_g_fields(runtime, runtime_layout)
    owned = _read_g_fields(owners, owner_layout)
    if (fields['_assessment_owners'] is not owners or fields['_unknown_calls'] is not unknown
            or owned['primary_publications'] is not publications or owned['published'] is not published
            or fields['_lock'] is not runtime_lock or owned['lock'] is not registry_lock
            or type(runtime_lock) not in (_OriginalLockType, _OriginalRLockType)
            or type(registry_lock) not in (_OriginalLockType, _OriginalRLockType)
            or type(unknown) is not set or type(publications) is not dict or type(published) is not dict):
        return False
    # Exact primitive tuple keys prevent adversarial hash/equality collisions.
    for container in (unknown, publications, published):
        if len(container) > 65536:
            return False
        keys = tuple(set.__iter__(container)) if type(container) is set else tuple(dict.keys(container))
        for key in keys:
            if (type(key) is not tuple or len(key) != 3 or type(key[0]) is not str
                    or type(key[1]) is not str or type(key[2]) is not int):
                return False
    return True


def _reasoned_storage_record(epoch):
    """Read only the exact carrier/tuple sealed by original epoch enrollment."""
    if type(epoch) is not _Processor:
        return None
    with _LOCK:
        pins = _identity_get(_EPOCHS, epoch)
    if (type(pins) is not tuple or len(pins) != 7
            or any(type(pointer) is not ref for pointer in (*pins[:3], pins[4]))
            or type(pins[3]) is not bool or type(pins[5]) is not tuple
            or len(pins[5]) != 9 or pins[6] is not epoch):
        return None
    carrier = _g_read(epoch, 'reasoned_storage')
    if type(carrier) is not _ReasonedStorage or pins[4]() is not carrier:
        return None
    record = _g_read(carrier, 'values')
    if (record is not pins[5]
            or pins[0]() is not _g_read(epoch, 'selection')
            or pins[1]() is not _g_read(epoch, 'runtime') or pins[1]() is not record[2]
            or pins[2]() is not _g_read(epoch, 'config')
            or _g_read(epoch, 'required') is not pins[3]):
        return None
    return record if _plain_reasoned_storage_current(record) else None


def _reasoned_storage_current(epoch):
    return _reasoned_storage_record(epoch) is not None


def _reasoned_owner_data(owner):
    """Original owner C layout and exact primitive key before any hash/read."""
    try:
        data = _read_g_fields(owner, _REASONED_OWNER_LAYOUT)
    except (TypeError, ValueError, KeyError):
        return None
    key = data['occurrence']
    if (type(key) is not tuple or len(key) != 3
            or type(key[0]) is not str or type(key[1]) is not str or type(key[2]) is not int
            or not 0 < len(key[0]) <= 4096 or not 0 < len(key[1]) <= 4096
            or not 0 <= key[2] < 2**63
            or type(data['generation']) is not int or data['generation'] < 1):
        return None
    return data


def _reasoned_owner_current(owner, original):
    current = _reasoned_owner_data(owner)
    return (current is not None and type(original) is tuple
            and len(original) == len(_REASONED_OWNER_NAMES)
            and all(current[name] is value for name, value in zip(_REASONED_OWNER_NAMES, original)))


def retire_original_G_epochs(runtime):
    """Revocation only: closed-runtime retirement grants no scope or allowance.

    The original normal retirement calls this outside runtime/owner locks.
    Strong proof/epoch references remain local until the G lock is released,
    so removed container/outcome finalizers cannot run under that lock.
    """
    retired = []
    with _LOCK:
        rows = tuple(dict.values(_EPOCHS))
        for row in rows:
            if type(row) is not tuple or len(row) != 2 or type(row[0]) is not ref:
                continue
            pins = row[1]
            if (type(pins) is not tuple or len(pins) != 7
                    or type(pins[1]) is not ref or pins[1]() is not runtime):
                continue
            epoch = row[0]()
            if type(epoch) is _Processor:
                retired.append(_identity_pop(_EPOCHS, epoch, None))
    # Both snapshots/removed proofs are released only after all G locks exit.
    rows = ()
    retired.clear()


def register_original_scalar_producers():
    """One closed definition-epoch family; original initial caller stays exact."""
    from types import ModuleType
    global _SCALAR_PRODUCERS, _SCALAR_READER_BINDING, _SCALAR_REFUSAL_BINDING
    module=sys.modules.get('core.audit.original_source_continuation')
    frame=sys._getframe(1)
    expected=Path(__file__).with_name('original_source_continuation.py').resolve()
    if (type(module) is not ModuleType or frame.f_code.co_name != '<module>'
            or frame.f_globals is not vars(module) or _SCALAR_PRODUCERS is not None
            or Path(vars(module).get('__file__','')).resolve() != expected):
        raise ValueError('ordinary_G_scalar_producers_not_original_loader')
    original=tuple(vars(module).get(name) for name in (
        'prepare_original_scalar','publish_original_scalar'))
    if any(type(function) is not FunctionType or function.__globals__ is not vars(module)
           for function in original):
        raise ValueError('ordinary_G_scalar_original_functions_unavailable')
    _SCALAR_PRODUCERS=tuple(function.__code__ for function in original)
    reader=vars(module).get('original_scalar_writer_current')
    binding=(vars(module),'original_scalar_writer_current',reader,
             reader.__code__ if type(reader) is FunctionType else None,
             reader.__defaults__ if type(reader) is FunctionType else None,
             reader.__kwdefaults__ if type(reader) is FunctionType else None)
    code=binding[3]
    if (not _original_scalar_function_binding_current(binding,None)
            or type(code) is not CodeType or code.co_argcount!=1
            or code.co_posonlyargcount!=0 or code.co_kwonlyargcount!=1
            or code.co_flags & 12 or code.co_varnames[:2]!=('ticket','physical')):
        raise ValueError('ordinary_G_scalar_reader_not_original_definition')
    _SCALAR_READER_BINDING=binding
    refusal=vars(module).get('retain_original_scalar_refusal')
    refusal_binding=(vars(module),'retain_original_scalar_refusal',refusal,
        refusal.__code__ if type(refusal) is FunctionType else None,
        refusal.__defaults__ if type(refusal) is FunctionType else None,
        refusal.__kwdefaults__ if type(refusal) is FunctionType else None)
    if not _original_scalar_function_binding_current(refusal_binding,None):
        raise ValueError('ordinary_G_scalar_refusal_not_original_definition')
    _SCALAR_REFUSAL_BINDING=refusal_binding
    global _SCALAR_REFERENCE_BINDINGS
    names=('read_original_scalar_source_change','original_reference_seal','lookup_original_scalar_reference','begin_original_scalar_reference_format',
           'begin_original_scalar_reference_call','original_scalar_reference_admission_current')
    _SCALAR_REFERENCE_BINDINGS=tuple((name,(vars(module),name,vars(module)[name],
        vars(module)[name].__code__,None,None)) for name in names)
    if any(not _original_scalar_function_binding_current(binding,None)
           for _,binding in _SCALAR_REFERENCE_BINDINGS):
        raise ValueError('ordinary_G_scalar_reference_endpoint_definition')



def _original_scalar_writer_current(ticket, *, physical):
    # Check even ordinary/non-scalar calls BEFORE invoking any reader. A
    # replaced live module binding cannot become a callback under owner locks.
    if type(physical) is not bool:
        return False
    binding=_SCALAR_READER_BINDING
    if not _original_scalar_function_binding_current(binding,None):
        return False
    return binding[2](ticket,physical=physical)


def begin_original_scalar_epoch(original, gap, config, runtime, result, selection):
    """Closed actual scalar issuer; preserves original strong storage custody.

    The initial processor's issuer/caller checks remain unchanged. This new
    family may enroll only at the actual original scalar preparation frame.
    Neither a supplied epoch nor a DTO/tuple/storage snapshot is accepted.
    """
    if _SCALAR_PRODUCERS is None or not _caller(_SCALAR_PRODUCERS[0]):
        raise ValueError('ordinary_G_scalar_epoch_not_actual_prepare')
    module=sys.modules.get('core.audit.orchestrator')
    controller=sys._getframe(2)
    if (module is None or type(original) is not FunctionType
            or not any(original is vars(module).get(name) for name in
                       ('_re_review_study_enriched', '_dispatch_original_deepen'))
            or original.__globals__ is not vars(module)
            or controller.f_code is not original.__code__ or controller.f_globals is not vars(module)
            or controller.f_locals.get('config') is not config
            or controller.f_locals.get('knowledge_runtime') is not runtime
            or controller.f_locals.get('result') is not result
            or controller.f_locals.get('gap') is not gap
            or type(result) is not _RESULT_TYPE or type(gap) is not dict
            or _selection(runtime,config) is not selection):
        raise ValueError('ordinary_G_scalar_epoch_original_namespace')
    epoch=_new_private(_Processor,original,gap,config,runtime,result,selection,
        required=True,reasoned_storage=_capture_reasoned_storage(runtime))
    storage=_g_read(epoch,'reasoned_storage')
    values=_g_read(storage,'values')
    enrollment=(ref(selection),ref(runtime),ref(config),True,ref(storage),values,epoch)
    with _LOCK:
        _identity_set(_EPOCHS,epoch,enrollment)
    if not _reasoned_storage_current(epoch):
        raise ValueError('ordinary_G_scalar_epoch_storage_unavailable')
    return epoch


def _original_scalar_function_binding_current(binding: object, keywords) -> TypeGuard[_FunctionBinding]:
    """Closed function metadata comparison only; never a callback/issuer API.

    All selected functions have no positional defaults and a fixed keyword
    signature whose defaults are booleans or None. Capture is performed
    solely by original module seals.
    """
    if type(binding) is not tuple or len(binding)!=6:
        return False
    namespace,name,function,code,defaults,keyword_defaults=binding
    if (type(namespace) is not dict or len(namespace)>16384
            or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
            or type(name) is not str or type(function) is not FunctionType
            or dict.get(namespace,name) is not function
            or function.__globals__ is not namespace or function.__code__ is not code  # type: ignore[union-attr]  # Exact FunctionType gate above; mypy loses Any | None refinement.
            or defaults is not None or function.__defaults__ is not defaults  # type: ignore[union-attr]  # Exact FunctionType gate above; mypy loses Any | None refinement.
            or function.__kwdefaults__ is not keyword_defaults):  # type: ignore[union-attr]  # Exact FunctionType gate above; mypy loses Any | None refinement.
        return False
    if keywords is None:
        return keyword_defaults is None
    if type(keyword_defaults) is not dict or len(keyword_defaults)!=len(keywords):
        return False
    actual=tuple(dict.items(keyword_defaults))
    if any(type(key) is not str or (value is not None and type(value) is not bool) for key,value in actual):
        return False
    # All equality operands are closed builtin strings/bools/None from these exact
    # captured dictionaries; no foreign default's truth/equality/hash runs.
    return tuple(sorted(actual))==tuple(sorted(keywords))


# Report-only issuance. Rows contain closed DATA and weak outcome references;
# they never keep a runtime, owner, source capability or live verdict alive.
@dataclass(eq=False, slots=True, weakref_slot=True)
class _RecordedReasonedExport:
    pass


_RECORDED_REASONED_EXPORTS = {}  # type: dict[int, tuple[object, ...]]
_RECORDED_EXPORT_PRODUCER = None


def seal_original_reasoned_export(original):
    global _RECORDED_EXPORT_PRODUCER
    frame = sys._getframe(1)
    if (_RECORDED_EXPORT_PRODUCER is not None or frame.f_code.co_name != '<module>'
            or type(original) is not FunctionType
            or original.__globals__ is not frame.f_globals
            or frame.f_globals.get('_run_audit_body') is not original):
        raise ValueError('reasoned_export_not_original_definition')
    _RECORDED_EXPORT_PRODUCER = (original, original.__code__, original.__globals__)


def _forget_recorded_reasoned_export(pointer):
    with _LOCK:
        for identity, row in tuple(dict.items(_RECORDED_REASONED_EXPORTS)):
            if row[0] is pointer:
                dict.pop(_RECORDED_REASONED_EXPORTS, identity, None)


def capture_original_reasoned_export(result, config):
    """Original finalizer records historical advisory DATA before freezing."""
    try:
        frame = sys._getframe(1)
        pin = _RECORDED_EXPORT_PRODUCER
        if (pin is None or frame.f_code is not pin[1] or frame.f_globals is not pin[2]
                or pin[0].__code__ is not pin[1]
                or pin[2].get('_run_audit_body') is not pin[0]
                or frame.f_locals.get('result') is not result
                or frame.f_locals.get('config') is not config):
            return None
        snapshot = _reasoned_result_snapshot(result)
        if snapshot is None:
            return None
        rows = []
        # The typed snapshot pins occurrence/pointers; actual values are read
        # using the retained result C storage, never a foreign list protocol.
        raw = _read_g_fields(result, _RESULT_LAYOUT)
        outcomes = raw['outcomes']
        if type(outcomes) is not list or not _reasoned_result_current(result, snapshot):
            return None
        for outcome in tuple(outcomes):
            if current_reasoned_concern_view(outcome) is None:
                continue
            data = _current_cold_reasoned(outcome, config)
            if data is None:
                continue
            material = _material_values(outcome)
            witness = _native_result_witness(material)
            history = material.get('review_result', {}).get('review_claims')
            if type(history) is not dict or type(history.get('review')) is not dict:
                continue
            origin = history['review'].get('origin')
            if type(origin) is not dict or type(origin.get('source_identity')) is not dict:
                continue
            # Immutable JSON bytes preserve report values, not nested-object
            # identity. Equal DATA inside the SAME original outcome is allowed.
            import json
            source = json.dumps(origin['source_identity'], sort_keys=True,
                                separators=(',', ':'), allow_nan=False)
            commit_id = data[3]
            if (current_reasoned_concern_view(outcome) is None
                    or _native_result_witness(_material_values(outcome)) != witness):
                continue
            rows.append((ref(outcome), witness, commit_id, source))
        if not rows or not _reasoned_result_current(result, snapshot):
            return None
        carrier = _RecordedReasonedExport()
        with _LOCK:
            if len(_RECORDED_REASONED_EXPORTS) >= 4096:
                return None
            dict.__setitem__(_RECORDED_REASONED_EXPORTS, id(carrier),
                (ref(carrier, _forget_recorded_reasoned_export), tuple(rows)))
        return carrier
    except Exception as error:
        if _protected(error):
            raise
        return None


def recorded_reasoned_concern_view(carrier, outcome):
    """Issued historical report DATA only; never a live/currentness predicate."""
    try:
        if type(carrier) is not _RecordedReasonedExport or type(outcome) is not _OUTCOME_TYPE:
            return None
        with _LOCK:
            issued = dict.get(_RECORDED_REASONED_EXPORTS, id(carrier))
        if issued is None or issued[0]() is not carrier:
            return None
        for pointer, witness, commit_id, source in issued[1]:
            if pointer() is not outcome:
                continue
            if _native_result_witness(_material_values(outcome)) != witness:
                return None
            import json
            return {'policy_version': 'reasoned-concern-publication-v1',
                'status': 'suspicious', 'basis': 'model_judgment',
                'assurance': 'reasoned_review_only', 'mechanical_proof': False,
                'authoritative': False, 'current': False,
                'scope': 'recorded_historical_advisory', 'commit_id': commit_id,
                'source_identity': json.loads(source),
                'limitation': 'Reasoned review only; recorded historical assessment, '
                    'not current proof; no mechanical proof or whole-function safety.'}
        return None
    except Exception as error:
        if _protected(error):
            raise
        return None


def seal_original_panel_ticket_producer(original):
    from types import ModuleType
    global _PANEL_TICKET_CODE
    module = sys.modules.get("core.audit.original_panel_handoff")
    frame, loader = sys._getframe(1), sys._getframe(2)
    orchestrator = sys.modules.get("core.audit.orchestrator")
    if type(module) is not ModuleType or type(orchestrator) is not ModuleType:
        raise ValueError("ordinary_G_panel_original_modules_unavailable")
    sealer = vars(module).get("seal_original_panel_producers")
    if (type(sealer) is not FunctionType or sealer.__globals__ is not vars(module)
            or frame.f_globals is not vars(module) or frame.f_code is not sealer.__code__
            or loader.f_globals is not vars(orchestrator) or loader.f_code.co_name != "<module>"
            or _PANEL_TICKET_CODE is not None or type(original) is not FunctionType
            or original.__globals__ is not vars(module)
            or vars(module).get("bind_original_panel_outcome") is not original):
        raise ValueError("ordinary_G_panel_not_original_definition_epoch")
    _PANEL_TICKET_CODE = original.__code__


from .binary_endpoint_registry import seal_endpoints as seal_endpoints
_ORIGINAL_BINARY_ENDPOINT_BINDINGS=_seal_binary_endpoint_catalog(('_copy_outcome', '_g_builtin_pin', '_g_read', '_material', '_material_values', '_native_pure', '_native_result_witness', '_reasoned_owner_data', '_same_material', '_ticket', 'require_original_completion_or_publication'))


_PANEL_READER_SPECS=(*_PANEL_READER_SPECS,('capture_original_caller_panel_predecessor_history',('result','prior'),(),None),('record_original_caller_panel_adoption',('outcome','acknowledgement','gap','result'),(),None))

def register_original_panel_readers():
    """One original module-definition enrollment, no supplied function table."""
    from types import ModuleType
    global _PANEL_READER_BINDINGS, _PANEL_WORKER_CUSTODY, _PANEL_LOOKUP_BINDING, _PANEL_METADATA_CUSTODY, _PANEL_SC_CUSTODY, _PANEL_REPLACEMENT_CUSTODY, _PANEL_WEAK_GC_CUSTODY, _PANEL_LIFETIME_CUSTODY, _PANEL_LIFETIME_METADATA_CUSTODY
    module = sys.modules.get('core.audit.original_panel_handoff')
    orchestrator = sys.modules.get('core.audit.orchestrator')
    frame, loader = sys._getframe(1),sys._getframe(2)
    if type(module) is not ModuleType or type(orchestrator) is not ModuleType:
        raise ValueError('original_panel_reader_modules_unavailable')
    namespace = vars(module)
    if (frame.f_globals is not namespace or loader.f_globals is not vars(orchestrator)
            or loader.f_code.co_name != '<module>' or _PANEL_READER_BINDINGS is not None
            or _PANEL_LOOKUP_BINDING is not None or _PANEL_METADATA_CUSTODY is not None
            or type(namespace) is not dict or len(namespace) > 16384
            or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))):
        raise ValueError('original_panel_reader_not_definition_epoch')
    sealer = dict.get(namespace,'seal_original_panel_producers')
    if (type(sealer) is not FunctionType or sealer.__globals__ is not namespace
            or frame.f_globals is not namespace or frame.f_code is not sealer.__code__
            or loader.f_globals is not vars(orchestrator) or loader.f_code.co_name != '<module>'
            or _PANEL_READER_BINDINGS is not None):
        raise ValueError('original_panel_reader_not_definition_epoch')
    global _PANEL_CLOSE_BINDING
    if type(_CALLER_PANEL_CLOSE_BINDING) is not tuple or len(_CALLER_PANEL_CLOSE_BINDING)!=12:
        raise ValueError('original_caller_close_method_not_sealed')
    _PANEL_CLOSE_BINDING=_CALLER_PANEL_CLOSE_BINDING
    bindings = []
    for name,positional,kwonly,keywords in _PANEL_READER_SPECS:
        function = dict.get(namespace,name)
        if type(function) is not FunctionType or function.__globals__ is not namespace:
            raise ValueError('original_panel_reader_definition_unavailable')
        code = function.__code__
        if (code.co_argcount != len(positional) or code.co_posonlyargcount != 0
                or code.co_kwonlyargcount != len(kwonly) or code.co_flags & 12
                or code.co_varnames[:len(positional)+len(kwonly)] != positional+kwonly):
            raise ValueError('original_panel_reader_signature_changed')
        binding = (namespace,name,function,code,function.__defaults__,function.__kwdefaults__)
        if not _original_scalar_function_binding_current(binding,keywords):
            raise ValueError('original_panel_reader_defaults_changed')
        bindings.append(binding)
    from contextvars import ContextVar
    context = dict.get(namespace,'_WORKER')
    codes = dict.get(namespace,'_CODES')
    if (type(context) is not ContextVar or type(codes) is not tuple or len(codes) != 7
            or type(codes[1]) is not tuple
            or any(type(code) is not CodeType for code in codes[1])):
        raise ValueError('original_panel_worker_definition_unavailable')
    sc_codes = dict.get(namespace,'_SC_CODES')
    if (type(sc_codes) is not tuple or len(sc_codes) != 4
            or any(type(code) is not CodeType for code in sc_codes) or _PANEL_SC_CUSTODY is not None):
        raise ValueError('original_panel_self_consistency_definition_unavailable')
    _PANEL_SC_CUSTODY = (sc_codes,dict.get(namespace,'_SC_CONFIG_LAYOUT'),dict.get(namespace,'_SC_ADAPTER_CUSTODY'))
    replacement=dict.get(namespace,'_REPLACEMENT_BINDINGS')
    if type(replacement) is not tuple or len(replacement)!=6:
        raise ValueError('original_panel_replacement_definition_unavailable')
    generation_namespace=replacement[0][0]
    _PANEL_REPLACEMENT_CUSTODY=(replacement,dict.get(generation_namespace,'_PANEL_REPLACEMENT_PRODUCERS'),
        dict.get(namespace,'_REPLACEMENT_RESULT_CUSTODY'))

    _PANEL_WORKER_CUSTODY = (context,codes[1],vars(orchestrator))
    # Cleanup retains original C containers independently of reader metadata.
    # No panel callback or guarded reader is invoked by real runtime close.
    from threading import RLock
    lock = dict.get(namespace,'_LOCK')
    maps = tuple(dict.get(namespace,name) for name in (
        '_SESSIONS','_SESSION_PINS','_MEMBERS','_MEMBER_PINS','_ROWS',
        '_PARTICIPANTS','_DECISIONS','_DECISION_PINS','_AGGREGATES','_AGGREGATE_PINS',
        '_SC_BOOTSTRAPS','_HANDLE_SETS','_HANDLE_PINS','_ADAPTER_PINS'))
    runtime_module = sys.modules.get('core.audit.knowledge_runtime')
    runtime_class = vars(runtime_module).get('AuditKnowledgeRuntime') if type(runtime_module) is ModuleType else None
    if (type(lock) is not type(RLock()) or any(type(mapping) is not dict for mapping in maps)
            or type(codes[6]) is not tuple or len(codes[6]) != 2
            or any(type(code) is not CodeType for code in codes[6])
            or type(runtime_class) is not type):
        raise ValueError('original_panel_metadata_definition_unavailable')
    _PANEL_METADATA_CUSTODY = (lock,maps,runtime_class,codes[6],vars(runtime_module))
    # Retain the actual original g lookup, not a live callback import.
    lookup = _original_panel_bound
    lookup_binding = (lookup.__globals__,'_original_panel_bound',lookup,
        lookup.__code__,lookup.__defaults__,lookup.__kwdefaults__)
    if (not _original_scalar_function_binding_current(lookup_binding,None)
            or lookup.__globals__ is not globals()
            or lookup.__code__.co_argcount != 1 or lookup.__code__.co_posonlyargcount != 0
            or lookup.__code__.co_kwonlyargcount != 0 or lookup.__code__.co_flags & 12
            or lookup.__code__.co_varnames[:1] != ('name',)):
        raise ValueError('original_panel_lookup_not_original_definition')
    _PANEL_LOOKUP_BINDING = lookup_binding
    _PANEL_READER_BINDINGS = tuple(bindings)


    from collections import deque
    from _thread import LockType
    from . import ordinary_generation_transition as generations,ordinary_primary_native as native,knowledge_resume_normal as normal
    from .assessment_publication import _RUN_OWNER_LOCK,AssessmentOwners
    factory_queue=dict.get(namespace,'_FACTORY_WEAK_PENDING')
    bootstrap_queue=dict.get(namespace,'_BOOTSTRAP_WEAK_PENDING')
    if (type(factory_queue) is not deque or type(bootstrap_queue) is not deque
            or factory_queue.maxlen!=8192 or bootstrap_queue.maxlen!=8192):
        raise ValueError('original_panel_weak_queue_definition')
    from threading import RLock
    rlock_type=type(RLock())
    critical=(_RUN_OWNER_LOCK,lock,_LOCK,native._LOCK,generations._LOCK,normal._LOCK)
    if any(type(item) is not rlock_type for item in critical):
        raise ValueError('original_panel_weak_original_lock_types')
    reader=_read_g_fields
    reader_binding=(reader.__globals__,reader.__name__,reader,reader.__code__,reader.__defaults__,reader.__kwdefaults__)
    _PANEL_WEAK_GC_CUSTODY=(factory_queue,bootstrap_queue,deque,rlock_type,
        deque.append,deque.popleft,dict.get(namespace,'_FACTORY_SELECTIONS'),dict.get(namespace,'_SC_BOOTSTRAPS'),
        critical,rlock_type._is_owned,_EPOCH,
        _capture_g_layout(_Processor,('runtime','result')),
        _capture_g_layout(runtime_class,('_lock','_assessment_owners')),
        _capture_g_layout(AssessmentOwners,('lock',)),
        _capture_g_layout(_RESULT_TYPE,('_lock',)),reader_binding,LockType,LockType.locked)

    _PANEL_LIFETIME_CUSTODY=dict.get(namespace,'_LIFETIME_CUSTODY')
    lifetime_close=tuple(code for code in runtime_class.close.__code__.co_consts
        if type(code) is CodeType and code.co_name=='retire_panel_lifetime_metadata')
    if len(lifetime_close)!=1:
        raise ValueError('original_panel_lifetime_close_definition')
    lifetime_maps=tuple(dict.get(namespace,name) for name in (
        '_SUBMISSIONS','_SUBMISSION_PINS','_DISPATCH_LIFETIMES','_DISPATCH_LIFETIME_PINS',
        '_QUIESCENT_SUBMISSIONS','_QUIESCENT_SESSIONS'))
    _PANEL_LIFETIME_METADATA_CUSTODY=(lock,lifetime_maps,dict.get(namespace,'_LIFETIME_BY_OCCURRENCE'),
        runtime_class,lifetime_close[0],vars(runtime_module),
        (namespace,'drain_original_panel_destroyed_workitems',dict.get(namespace,'drain_original_panel_destroyed_workitems'),
         dict.get(namespace,'drain_original_panel_destroyed_workitems').__code__,None,None))

def _original_panel_bound(name):
    """Closed definition metadata only; NEVER invoke a changed live helper.

    Check every enrolled entrypoint even for ordinary/non-panel traffic.
    Required keywords keep actual None kwdefaults; boolean defaults are checked
    against fixed declaration values before any truth/equality or invocation.
    """
    close_binding=_PANEL_CLOSE_BINDING
    if type(close_binding) is not tuple or len(close_binding)!=12:
        raise ValueError('original_caller_close_method_not_sealed')
    close_class,close_function,close_code,close_namespace,close_defaults,close_keywords,close_cells,close_values,close_descriptor,close_raw,close_custody,close_issued=close_binding
    if (type(close_class) is not type or type(close_function) is not FunctionType
            or type(close_cells) is not tuple or type(close_values) is not tuple
            or len(close_cells)!=len(close_values) or not close_cells
            or any(type(cell) is not CellType for cell in close_cells)
            or close_function.__code__ is not close_code or close_function.__globals__ is not close_namespace
            or close_function.__defaults__ is not close_defaults or close_function.__kwdefaults__ is not close_keywords
            or close_function.__closure__ is not close_cells
            or any(cell.cell_contents is not original for cell,original in zip(close_cells,close_values))
            or type(close_descriptor) is not GetSetDescriptorType
            or type(close_raw) is not dict or len(close_raw)>64
            or not frozenset(map(id,map(type,dict.keys(close_raw)))).issubset((id(str),))
            or GetSetDescriptorType.__get__(close_descriptor,close_function,FunctionType) is not close_raw
            or dict.get(close_raw,'original_caller_cleanup_custody') is not close_custody
            or type(close_issued) is not tuple or len(close_issued)!=1
            or close_issued[0] is not close_custody
            or dict.get(close_raw,'original_caller_cleanup_issued') is not close_issued):
        raise ValueError('original_caller_close_method_changed')
    class_namespace=type.__getattribute__(close_class,'__dict__')
    if (any(type(key) is not str for key in class_namespace)
            or class_namespace.get('close') is not close_function):
        raise ValueError('original_caller_close_method_alias_changed')
    bindings = _PANEL_READER_BINDINGS
    if (type(name) is not str or type(bindings) is not tuple
            or len(bindings) != len(_PANEL_READER_SPECS)):
        raise ValueError('original_panel_reader_not_enrolled')
    custody = _PANEL_WORKER_CUSTODY
    if (type(custody) is not tuple or len(custody) != 3
            or type(bindings[0]) is not tuple or len(bindings[0]) != 6
            or type(bindings[0][0]) is not dict or len(bindings[0][0]) > 16384
            or not frozenset(map(id,map(type,dict.keys(bindings[0][0])))).issubset((id(str),))
            or dict.get(bindings[0][0],'_WORKER') is not custody[0]
            or type(_PANEL_SC_CUSTODY) is not tuple or len(_PANEL_SC_CUSTODY) != 3
            or dict.get(bindings[0][0],'_SC_CODES') is not _PANEL_SC_CUSTODY[0]
            or dict.get(bindings[0][0],'_SC_CONFIG_LAYOUT') is not _PANEL_SC_CUSTODY[1]
            or dict.get(bindings[0][0],'_SC_ADAPTER_CUSTODY') is not _PANEL_SC_CUSTODY[2]):
        raise ValueError('original_panel_worker_context_changed')
    replacement=_PANEL_REPLACEMENT_CUSTODY
    if (type(replacement) is not tuple or len(replacement)!=3
            or type(replacement[0]) is not tuple or len(replacement[0])!=6
            or dict.get(bindings[0][0],'_REPLACEMENT_BINDINGS') is not replacement[0]
            or type(replacement[1]) is not tuple or len(replacement[1])!=4
            or any(type(code) is not CodeType for code in replacement[1])):
        raise ValueError('original_panel_replacement_custody_changed')
    if (type(replacement[2]) is not tuple or len(replacement[2])!=15
            or dict.get(bindings[0][0],'_REPLACEMENT_RESULT_CUSTODY') is not replacement[2]
            or dict.get(bindings[0][0],'_FORCED_RESTORATIONS') is not replacement[2][11]
            or dict.get(bindings[0][0],'_FORCED_RESTORATION_PINS') is not replacement[2][12]
            or not _original_scalar_function_binding_current(replacement[2][13],None)
            or not _original_scalar_function_binding_current(replacement[2][4],
                (('append',True),('reused',False),('book_cost',True)))
            or dict.get(replacement[2][4][0],'_initial_review_replacement') is not replacement[2][5]):
        raise ValueError('original_panel_replacement_result_custody_changed')
    map_definition=replacement[2][14]
    if (type(map_definition) is not tuple or len(map_definition)!=7
            or type(map_definition[3]) is not dict or len(map_definition[3])>16384
            or not frozenset(map(id,map(type,dict.keys(map_definition[3])))).issubset((id(str),))
            or dict.get(map_definition[3],'_LockedOutcomes') is not map_definition[0]
            or type(map_definition[4]) is not CodeType or type(map_definition[5]) is not CodeType
            or type(map_definition[6]) is not object):
        raise ValueError('original_panel_review_map_definition_changed')
    # Live map layout is checked only by new admission. A poisoned
    # descriptor must not prevent independent prior-DATA restoration.
    for index,original_binding in enumerate(replacement[0]):
        keywords=(('physical',False),) if index==1 else None
        if not _original_scalar_function_binding_current(original_binding,keywords):
            raise ValueError('original_panel_replacement_function_changed')
    if dict.get(replacement[0][0][0],'_PANEL_REPLACEMENT_PRODUCERS') is not replacement[1]:
        raise ValueError('original_panel_replacement_producers_changed')
    weak_gc=_PANEL_WEAK_GC_CUSTODY
    if (type(weak_gc) is not tuple or len(weak_gc)!=18
            or dict.get(bindings[0][0],'_FACTORY_WEAK_PENDING') is not weak_gc[0]
            or dict.get(bindings[0][0],'_BOOTSTRAP_WEAK_PENDING') is not weak_gc[1]
            or dict.get(bindings[0][0],'_FACTORY_SELECTIONS') is not weak_gc[6]
            or dict.get(bindings[0][0],'_SC_BOOTSTRAPS') is not weak_gc[7]
            or dict.get(bindings[0][0],'_LOCK') is not weak_gc[8][1]
            or _EPOCH is not weak_gc[10]
            or type(weak_gc[0]) is not weak_gc[2] or type(weak_gc[1]) is not weak_gc[2]
            or type.__getattribute__(weak_gc[2],'__dict__').get('append') is not weak_gc[4]
            or type.__getattribute__(weak_gc[2],'__dict__').get('popleft') is not weak_gc[5]
            or not _original_scalar_function_binding_current(weak_gc[15],None)):
        raise ValueError('original_panel_weak_gc_custody_changed')
    lifetime=_PANEL_LIFETIME_CUSTODY
    if (type(lifetime) is not tuple or len(lifetime)!=34
            or dict.get(bindings[0][0],'_LIFETIME_CUSTODY') is not lifetime):
        raise ValueError('original_panel_lifetime_definition_changed')
    mode=lifetime[33]
    if (type(mode) is not tuple or len(mode)!=2
            or type(mode[0]) is not tuple or len(mode[0])!=6
            or mode[0][0] is not lifetime[8][0]
            or type(mode[0][1]) is not tuple or len(mode[0][1])!=1
            or type(mode[0][1][0]) is not str or mode[0][1][0]!='_accounting_config'
            or type(mode[1]) is not tuple or len(mode[1])!=6
            or not _original_scalar_function_binding_current(mode[1],None)
            or mode[1][2] is not weak_gc[15][2]):
        raise ValueError('original_panel_cleanup_mode_definition_changed')
    _check_g_layout(mode[0])
    aliases,methods,class_layouts,worker_custody=lifetime[22]
    for layout in class_layouts:
        _check_g_layout(layout)
    for namespace,alias_name,original in aliases:
        if (type(namespace) is not dict or len(namespace)>16384
                or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                or dict.get(namespace,alias_name) is not original):
            raise ValueError('original_panel_lifetime_factory_alias_changed')
    for cls,method_name,fn,code,defaults,keywords,namespace,keyword_pin in methods:
        if (type(cls) is not type or type(fn) is not FunctionType
                or type.__getattribute__(cls,'__dict__').get(method_name) is not fn
                or fn.__code__ is not code or fn.__defaults__ is not defaults
                or fn.__kwdefaults__ is not keywords or fn.__globals__ is not namespace
                or (keywords is not None and _pin_tree(_g_builtin_pin(keywords))!=keyword_pin)):
            raise ValueError('original_panel_lifetime_factory_method_changed')
    if worker_custody is not None:
        if (type(worker_custody) is not tuple or len(worker_custody)!=10
                or type(worker_custody[0]) is not type
                or worker_custody[1][0] is not worker_custody[0]
                or type(worker_custody[4]) is not tuple or len(worker_custody[4])!=2):
            raise ValueError('original_panel_worker_context_definition_changed')
        _check_g_layout(worker_custody[1])
        _check_g_layout(worker_custody[7])
        for cls,prepare_name,descriptor,fn,code,defaults,keywords,namespace,keyword_pin in worker_custody[4]:
            if (type(cls) is not type or type(descriptor) is not classmethod
                    or type.__getattribute__(cls,'__dict__').get(prepare_name) is not descriptor
                    or descriptor.__func__ is not fn or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__defaults__ is not defaults
                    or fn.__kwdefaults__ is not keywords or fn.__globals__ is not namespace
                    or (keywords is not None and _pin_tree(_g_builtin_pin(keywords))!=keyword_pin)):
                raise ValueError('original_panel_worker_context_prepare_changed')
    adapter = _PANEL_SC_CUSTODY[2]
    if (type(adapter) is not tuple or len(adapter) != 6 or type(adapter[0]) is not tuple or len(adapter[0]) != 4
            or type(adapter[1]) is not tuple or len(adapter[1]) != 12
            or type(adapter[2]) is not dict or len(adapter[2]) > 16384
            or not frozenset(map(id,map(type,dict.keys(adapter[2])))).issubset((id(str),))
            or dict.get(adapter[2],'OriginalSelfConsistencyAdapter') is not adapter[0][0]
            or type(adapter[3]) is not tuple or len(adapter[3]) != 6
            or dict.get(adapter[2],'AuditModelHandle') is not adapter[3][0]):
        raise ValueError('original_panel_self_consistency_adapter_custody')
    if (type(adapter[5]) is not tuple or len(adapter[5]) != 3 or type(adapter[5][2]) is not type
            or type(adapter[5][0]) is not adapter[5][2]
            or type(adapter[5][1]) is not GetSetDescriptorType
            or (adapter[5][1].__objclass__ is not adapter[5][0]
                    and not (adapter[5][1] is _SHARED_DICTIONARY_DESCRIPTOR
                             and adapter[5][1].__objclass__ is object))
            or adapter[5][1].__name__ != '__dict__'
            or type.__getattribute__(adapter[5][0],'__dict__').get('__dict__') is not adapter[5][1]):
        raise ValueError('original_panel_adapter_dictionary_changed')
    lookups = adapter[4]
    if (type(lookups) is not tuple or len(lookups) != 3
            or type(lookups[0]) is not tuple or len(lookups[0]) != 5
            or type(lookups[1]) is not tuple or len(lookups[1]) != 5
            or type(lookups[2]) is not tuple or len(lookups[2]) != 2):
        raise ValueError('original_panel_adapter_lookup_custody')
    for alias in lookups[0]:
        if (type(alias) is not tuple or len(alias) != 4 or type(alias[0]) is not dict
                or len(alias[0]) > 16384 or not frozenset(map(id,map(type,dict.keys(alias[0])))).issubset((id(str),))
                or type(alias[1]) is not str or type(alias[3]) is not type or type(alias[2]) is not alias[3]
                or dict.get(alias[0],alias[1]) is not alias[2]):
            raise ValueError('original_panel_adapter_alias_changed')
    for lookup in lookups[1]:
        if (type(lookup) is not tuple or len(lookup) != 4 or type(lookup[3]) is not type
                or type(lookup[0]) is not lookup[3]
                or type(lookup[1]) is not tuple or type(lookup[2]) is not tuple or len(lookup[2]) != 19
                or type.__getattribute__(lookup[0],'__mro__') is not lookup[1]):
            raise ValueError('original_panel_adapter_mro_changed')
        namespace = type.__getattribute__(lookup[0],'__dict__')
        if len(namespace) > 1024 or any(type(key) is not str for key in namespace.keys()):
            raise ValueError('original_panel_adapter_class_namespace')
        for entry in lookup[2]:
            if (type(entry) is not tuple or len(entry) != 3 or type(entry[0]) is not str
                    or type(entry[1]) is not bool or (entry[0] in namespace) is not entry[1]
                    or (entry[1] is True and namespace.get(entry[0]) is not entry[2])):
                raise ValueError('original_panel_adapter_shadow_changed')
    for lookup in lookups[2]:
        if (type(lookup) is not tuple or len(lookup) != 3 or type(lookup[0]) is not type
                or type(lookup[1]) is not tuple or type(lookup[2]) is not tuple or len(lookup[2]) != 5
                or type.__getattribute__(lookup[0],'__mro__') is not lookup[1]):
            raise ValueError('original_panel_adapter_metaclass_changed')
        namespace = type.__getattribute__(lookup[0],'__dict__')
        if len(namespace) > 1024 or any(type(key) is not str for key in namespace.keys()):
            raise ValueError('original_panel_adapter_meta_namespace')
        for entry in lookup[2]:
            if (type(entry) is not tuple or len(entry) != 3 or type(entry[0]) is not str
                    or type(entry[1]) is not bool or (entry[0] in namespace) is not entry[1]
                    or (entry[1] is True and namespace.get(entry[0]) is not entry[2])):
                raise ValueError('original_panel_adapter_meta_shadow_changed')
    model = adapter[0]
    if (type(model[3]) is not type or type(model[0]) is not model[3]
            or type(model[1]) is not tuple or type.__getattribute__(model[0],'__mro__') is not model[1]
            or type(model[2]) is not MemberDescriptorType or model[2].__objclass__ is not model[0]
            or model[2].__name__ != '_source_model'
            or type.__getattribute__(model[0],'__dict__').get('_source_model') is not model[2]):
        raise ValueError('original_panel_adapter_model_slot_changed')
    _check_g_layout(adapter[3])
    for row in adapter[1]:
        if (type(row) is not tuple or len(row) != 9 or type(row[8]) is not type or type(row[0]) is not row[8]
                or type(row[1]) is not str or type(row[2]) is not FunctionType
                or type.__getattribute__(row[0],'__dict__').get(row[1]) is not row[2]
                or row[2].__code__ is not row[3] or row[2].__globals__ is not row[4]
                or row[2].__defaults__ is not row[5] or row[2].__kwdefaults__ is not row[6]):
            raise ValueError('original_panel_self_consistency_adapter_binding_changed')
        expected_keywords = row[7]
        if expected_keywords is None:
            if row[6] is not None:
                raise ValueError('original_panel_adapter_keyword_shape')
        else:
            if (type(expected_keywords) is not tuple or len(expected_keywords) > 8
                    or type(row[6]) is not dict or len(row[6]) != len(expected_keywords)):
                raise ValueError('original_panel_adapter_keyword_shape')
            actual_keywords = tuple(dict.items(row[6]))
            if any(type(key) is not str or (value is not None and type(value) is not bool)
                    for key,value in actual_keywords):
                raise ValueError('original_panel_adapter_keyword_value')
            if any(type(expected) is not tuple or len(expected) != 2 or type(expected[0]) is not str
                    or (expected[1] is not None and type(expected[1]) is not bool)
                    or key != expected[0] or value is not expected[1]
                    for (key,value),expected in zip(actual_keywords,expected_keywords)):
                raise ValueError('original_panel_adapter_keyword_changed')
    selected = None
    for binding,spec in zip(bindings,_PANEL_READER_SPECS):
        expected,positional,kwonly,keywords = spec
        if (not _original_scalar_function_binding_current(binding,keywords)
                or binding[1] != expected):
            raise ValueError('original_panel_reader_binding_changed')
        if name == expected:
            selected = binding[2]
    if selected is None:
        raise ValueError('original_panel_reader_name_not_enrolled')
    return selected


def _original_panel_worker_cleanup(member,token):
    """Retire only the actual C ContextVar token, even after reader rejection.

    This returns no receipt/owner/allowance. Definition-enrolled caller code,
    globals, original ContextVar and actual built-in Token are all required.
    No live panel function is invoked on this unconditional cleanup path.
    """
    from contextvars import ContextVar,Token
    custody = _PANEL_WORKER_CUSTODY
    frame = sys._getframe(1)
    if (type(custody) is not tuple or len(custody) != 3
            or type(custody[0]) is not ContextVar or type(custody[1]) is not tuple
            or any(type(code) is not CodeType for code in custody[1])
            or not any(frame.f_code is code for code in custody[1]) or frame.f_globals is not custody[2]
            or type(token) is not Token or token.var is not custody[0]
            or ContextVar.get(custody[0]) is not member):
        raise ValueError('original_panel_cleanup_not_original_worker_token')
    ContextVar.reset(custody[0],token)

# The original initial issuer remains unchanged. This separate producer can
# enroll only in the maintained original failed-review retry frame.
def register_original_failed_recovery(module):
    global _FAILED_RECOVERY_PRODUCERS, _FAILED_RECOVERY_LOCAL_POLICY
    if _FAILED_RECOVERY_PRODUCERS is not None or module is not sys.modules.get('core.audit.failed_review_recovery'):
        raise ValueError('failed_recovery_G_producer_already_bound')
    frame = sys._getframe(1)
    if (frame.f_code is not vars(module)['seal_original_failed_recovery'].__code__
            or frame.f_globals is not vars(module)):
        raise ValueError('failed_recovery_G_not_original_seal')
    names = ('original_failed_processing_return','original_failed_collector_entry',
        'append_original_failed_DATA','original_failed_writer_current','recover_original_failed_review',
        'original_failed_disposition','original_failed_reference_input','original_failed_prompt_advisory')
    values = tuple(vars(module)[name] for name in names)
    if any(type(fn) is not FunctionType or fn.__globals__ is not vars(module) for fn in values):
        raise ValueError('failed_recovery_G_original_functions_unavailable')
    _FAILED_RECOVERY_LOCAL_POLICY = tuple((name,fn,fn.__code__,fn.__defaults__,fn.__kwdefaults__,
        _g_builtin_pin(fn.__defaults__),_g_builtin_pin(fn.__kwdefaults__))
        for name,fn in tuple(vars(module).items())
        if type(fn) is FunctionType and fn.__globals__ is vars(module))
    _FAILED_RECOVERY_PRODUCERS = {name:(fn,fn.__code__,fn.__defaults__,fn.__kwdefaults__,
        _g_builtin_pin(fn.__defaults__),_g_builtin_pin(fn.__kwdefaults__))
        for name,fn in zip(names,values)}


def _failed_recovery_function(name):
    if _FAILED_RECOVERY_PRODUCERS is None:
        raise ValueError('failed_recovery_G_unsealed')
    for local_name,local_fn,local_code,local_defaults,local_kwdefaults,local_dp,local_kp in _FAILED_RECOVERY_LOCAL_POLICY:
        namespace = local_fn.__globals__
        if (type(namespace) is not dict or len(namespace) > 16384
                or any(type(key) is not str for key in tuple(dict.keys(namespace)))):
            raise ValueError('failed_recovery_G_local_namespace_changed')
        if (dict.get(namespace,local_name) is not local_fn or local_fn.__code__ is not local_code
                or local_fn.__defaults__ is not local_defaults or local_fn.__kwdefaults__ is not local_kwdefaults
                or _g_builtin_pin(local_defaults)!=local_dp or _g_builtin_pin(local_kwdefaults)!=local_kp):
            raise ValueError('failed_recovery_G_local_policy_replaced')
    fn,code,defaults,kwdefaults,dp,kp = _FAILED_RECOVERY_PRODUCERS[name]
    namespace = fn.__globals__
    if (type(namespace) is not dict or len(namespace) > 16384
            or any(type(key) is not str for key in tuple(dict.keys(namespace)))):
        raise ValueError('failed_recovery_G_producer_namespace_changed')
    if (dict.get(namespace,name) is not fn or fn.__code__ is not code
            or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not kwdefaults
            or _g_builtin_pin(defaults)!=dp or _g_builtin_pin(kwdefaults)!=kp):
        raise ValueError('failed_recovery_G_producer_replaced')
    return fn


# Original definition-epoch binding. No registration/rebaseline API.
_FAILED_RECOVERY_GETTER_BINDING = (globals(), '_failed_recovery_function',
    _failed_recovery_function, _failed_recovery_function.__code__,
    _failed_recovery_function.__defaults__, _failed_recovery_function.__kwdefaults__)


def _original_failed_return_caller():
    if not _original_scalar_function_binding_current(_FAILED_RECOVERY_GETTER_BINDING,None):
        raise ValueError('failed_recovery_G_original_getter_replaced')
    fn = _FAILED_RECOVERY_GETTER_BINDING[2]('recover_original_failed_review')
    return sys._getframe(2).f_code is fn.__code__


def _original_failed_writer_current(ticket, *, physical, pending=None):
    if type(physical) is not bool:
        return False
    if not _original_scalar_function_binding_current(_FAILED_RECOVERY_GETTER_BINDING,None):
        raise ValueError('failed_recovery_G_original_getter_replaced')
    if pending is not None:
        if (physical is not True or not _pending_original(pending)
                or _g_read(pending,'ticket') is not ticket
                or _g_read(ticket,'stage') != 'writing'
                or _g_read(pending,'write_started') is not True
                or _g_read(pending,'committed') is not False
                or type(_g_read(pending,'digest')) is not str):
            return False
    return _FAILED_RECOVERY_GETTER_BINDING[2]('original_failed_writer_current')(
        ticket,physical=physical,pending=pending)


def begin_original_failed_recovery_epoch(original,gap,config,runtime,result,selection):
    if not _original_scalar_function_binding_current(_FAILED_RECOVERY_GETTER_BINDING,None):
        raise ValueError('failed_recovery_G_original_getter_replaced')
    fn = _FAILED_RECOVERY_GETTER_BINDING[2]('recover_original_failed_review')
    frame = sys._getframe(1)
    if (original is not fn or frame.f_code is not fn.__code__
            or frame.f_globals is not fn.__globals__
            or any(frame.f_locals.get(name) is not value for name,value in (
                ('gap',gap),('config',config),('runtime',runtime),('result',result)))
            or _selection(runtime,config) is not selection):
        raise ValueError('failed_recovery_G_not_actual_original_retry')
    epoch=_new_private(_Processor,original,gap,config,runtime,result,selection,
        required=True,reasoned_storage=_capture_reasoned_storage(runtime))
    carrier=_g_read(epoch,'reasoned_storage')
    values=_g_read(carrier,'values')
    enrollment=(ref(selection),ref(runtime),ref(config),True,ref(carrier),values,epoch)
    with _LOCK:
        _identity_set(_EPOCHS,epoch,enrollment)
    if not _reasoned_storage_current(epoch):
        raise ValueError('failed_recovery_G_original_storage_changed')
    return epoch


def original_failed_reference_input(runtime,config,ctx,origin):
    if _FAILED_RECOVERY_PRODUCERS is None:
        return None
    if not _original_scalar_function_binding_current(_FAILED_RECOVERY_GETTER_BINDING,None):
        raise ValueError('failed_recovery_G_original_getter_replaced')
    return _FAILED_RECOVERY_GETTER_BINDING[2]('original_failed_reference_input')(runtime,config,ctx,origin)


def original_failed_prompt_advisory(ctx):
    if _FAILED_RECOVERY_PRODUCERS is None:
        return ''
    if not _original_scalar_function_binding_current(_FAILED_RECOVERY_GETTER_BINDING,None):
        raise ValueError('failed_recovery_G_original_getter_replaced')
    return _FAILED_RECOVERY_GETTER_BINDING[2]('original_failed_prompt_advisory')(ctx)


# Original definition-epoch bindings. Callers validate BEFORE retained calls,
# including ordinary traffic without an active failed-review transaction.
_FAILED_REFERENCE_INPUT_BINDING = (globals(),'original_failed_reference_input',
    original_failed_reference_input,original_failed_reference_input.__code__,
    original_failed_reference_input.__defaults__,original_failed_reference_input.__kwdefaults__)
_FAILED_PROMPT_ADVISORY_BINDING = (globals(),'original_failed_prompt_advisory',
    original_failed_prompt_advisory,original_failed_prompt_advisory.__code__,
    original_failed_prompt_advisory.__defaults__,original_failed_prompt_advisory.__kwdefaults__)


def register_original_study_failure_custody(seal,cleanup):
    global _STUDY_FAILURE_CUSTODY
    from types import ModuleType,FunctionType
    module=sys.modules.get('core.audit.original_study_failure_data')
    caller_module=sys.modules.get('core.audit.original_caller_panel_continuation')
    frame=sys._getframe(1);parent=frame.f_back;definition=parent.f_back if parent is not None else None
    if (type(module) is not ModuleType or type(caller_module) is not ModuleType
            or _STUDY_FAILURE_CUSTODY is not None
            or frame.f_globals is not vars(module)
            or type(vars(module).get('seal_original_study_failure_data')) is not FunctionType
            or frame.f_code is not vars(module)['seal_original_study_failure_data'].__code__
            or Path(module.__file__).resolve()!=Path(__file__).with_name('original_study_failure_data.py').resolve()
            or parent is None or parent.f_globals is not vars(caller_module)
            or parent.f_code is not vars(caller_module)['seal_original_caller_panel'].__code__
            or definition is None or definition.f_code.co_name!='<module>'
            or definition.f_globals.get('_re_review_study_enriched') is not parent.f_locals.get('original')
            or type(seal) is not tuple or len(seal)!=13 or seal[0] is not vars(caller_module)
            or seal[12] is not cleanup or type(cleanup) is not tuple or len(cleanup)!=8
            or cleanup[5] is not parent.f_locals.get('runtime_type')):
        raise ValueError('original_study_failure_custody_not_definition_epoch')
    if any(not _original_scalar_function_binding_current(binding,None) for _,binding in _CALLER_PANEL_BINDINGS):
        raise ValueError('original_study_failure_original_context_family_changed')
    _STUDY_FAILURE_CUSTODY=seal
    return None


def register_original_caller_panel_producers():
    """One closed definition-epoch family; original initial caller stays exact."""
    from types import ModuleType
    global _CALLER_PANEL_PRODUCERS, _CALLER_PANEL_READER_BINDING
    module=sys.modules.get('core.audit.original_caller_panel_continuation')
    frame=sys._getframe(1)
    expected=Path(__file__).with_name('original_caller_panel_continuation.py').resolve()
    if (type(module) is not ModuleType or frame.f_code.co_name != '<module>'
            or frame.f_globals is not vars(module) or _CALLER_PANEL_PRODUCERS is not None
            or Path(vars(module).get('__file__','')).resolve() != expected):
        raise ValueError('ordinary_G_caller_panel_producers_not_original_loader')
    original=tuple(vars(module).get(name) for name in (
        'prepare_original_caller_panel','publish_original_caller_panel'))
    if any(type(function) is not FunctionType or function.__globals__ is not vars(module)
           for function in original):
        raise ValueError('ordinary_G_caller_panel_original_functions_unavailable')
    _CALLER_PANEL_PRODUCERS=tuple(function.__code__ for function in original)
    reader=vars(module).get('original_caller_panel_writer_current')
    binding=(vars(module),'original_caller_panel_writer_current',reader,
             reader.__code__ if type(reader) is FunctionType else None,
             reader.__defaults__ if type(reader) is FunctionType else None,
             reader.__kwdefaults__ if type(reader) is FunctionType else None)
    code=binding[3]
    if (not _original_scalar_function_binding_current(binding,None)
            or type(code) is not CodeType or code.co_argcount!=1
            or code.co_posonlyargcount!=0 or code.co_kwonlyargcount!=1
            or code.co_flags & 12 or code.co_varnames[:2]!=('ticket','physical')):
        raise ValueError('ordinary_G_caller_panel_reader_not_original_definition')
    _CALLER_PANEL_READER_BINDING=binding
    global _CALLER_PANEL_BINDINGS, _CALLER_PANEL_LOOKUP_BINDING
    names=('capture_original_caller_reservation','retire_original_caller_reservation',
        'prepare_original_caller_panel','invoke_original_caller_panel',
        'original_caller_panel_processing','publish_original_caller_panel',
        'original_caller_panel_admission','record_original_caller_panel_session',
        'bind_original_caller_panel_return','original_caller_panel_fresh_accounting',
        'original_caller_panel_session_current','original_caller_panel_recorded_history')
    namespace=vars(module)
    if (type(namespace) is not dict or len(namespace)>4096
            or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))):
        raise ValueError('original_caller_panel_namespace_shape')
    # Capture private direct helpers too. An SDK callback cannot replace a
    # private data reader/counter while leaving public facade metadata intact.
    names=tuple(dict.fromkeys((*names,*(name for name,function in dict.items(namespace)
        if type(function) is FunctionType and function.__globals__ is namespace))))
    bindings=[]
    for name in names:
        function=vars(module).get(name)
        if type(function) is not FunctionType or function.__globals__ is not vars(module):
            raise ValueError('original_caller_panel_endpoint_not_original_definition')
        endpoint=(vars(module),name,function,function.__code__,function.__defaults__,function.__kwdefaults__)
        if not _original_scalar_function_binding_current(endpoint,None):
            raise ValueError('original_caller_panel_endpoint_definition_changed')
        bindings.append((name,endpoint))
    global _CALLER_PANEL_AGGREGATE_PRODUCER, _CALLER_PANEL_HISTORY_PRODUCER
    _CALLER_PANEL_AGGREGATE_PRODUCER=vars(module)['bind_original_caller_panel_return'].__code__
    _CALLER_PANEL_HISTORY_PRODUCER=vars(module)['_record_published_history'].__code__
    global _CALLER_PANEL_CLASS_CUSTODY
    cls=dict.get(namespace,'_MainProcessing')
    if type(cls) is not type:raise ValueError('original_caller_panel_processing_class')
    class_namespace=type.__getattribute__(cls,'__dict__')
    methods=tuple(class_namespace[name] for name in ('__init__','__enter__','__exit__'))
    if any(type(function) is not FunctionType or function.__globals__ is not namespace for function in methods):
        raise ValueError('original_caller_panel_processing_methods')
    _CALLER_PANEL_CLASS_CUSTODY=(cls,tuple((function,function.__code__,function.__globals__,
        function.__defaults__,function.__kwdefaults__) for function in methods))
    global _CALLER_PANEL_RETAINED_CUSTODY
    retained_class=dict.get(namespace,'_RetainedCallerData')
    retained_layout=dict.get(namespace,'_RETAINED_LAYOUT')
    if (type(retained_class) is not type or type(retained_layout) is not tuple
            or retained_layout[0] is not retained_class):
        raise ValueError('original_caller_retained_definition_not_original')
    from . import record as original_record
    event_writer=original_record.append_audit_log
    writer_binding=(vars(original_record),'append_audit_log',event_writer,event_writer.__code__,
        event_writer.__defaults__,event_writer.__kwdefaults__)
    retained_G=tuple((globals(),retained_name,globals()[retained_name],globals()[retained_name].__code__,
        globals()[retained_name].__defaults__,globals()[retained_name].__kwdefaults__) for retained_name in (
        'original_commit_payload','require_original_completion_or_publication','original_live_acknowledged'))
    event_reader=original_record.load_verified_audit_log
    reader_binding=(vars(original_record),'load_verified_audit_log',event_reader,event_reader.__code__,
        event_reader.__defaults__,event_reader.__kwdefaults__)
    publisher=dict.get(namespace,'publish_original_caller_panel')
    publisher_binding=(namespace,'publish_original_caller_panel',publisher,publisher.__code__,
        publisher.__defaults__,publisher.__kwdefaults__)
    receipt_access=dict.get(namespace,'_original_retained_receipt_access')
    receipt_binding=(namespace,'_original_retained_receipt_access',receipt_access,receipt_access.__code__,
        receipt_access.__defaults__,receipt_access.__kwdefaults__)
    receipt_cells=receipt_access.__closure__
    retained_issuer=dict.get(namespace,'_retain_original_caller_DATA')
    if type(retained_issuer) is not FunctionType:
        raise ValueError('original_caller_retained_issuer_not_original')
    issuer_binding=(namespace,'_retain_original_caller_DATA',retained_issuer,retained_issuer.__code__,
        retained_issuer.__defaults__,retained_issuer.__kwdefaults__)
    _CALLER_PANEL_RETAINED_CUSTODY=(namespace,retained_class,retained_layout,writer_binding,retained_G,
        reader_binding,publisher_binding,(receipt_binding,receipt_cells,
            tuple(cell.cell_contents for cell in receipt_cells),issuer_binding))
    _CALLER_PANEL_BINDINGS=tuple(bindings)
    function=_original_caller_panel_bound
    _CALLER_PANEL_LOOKUP_BINDING=(globals(),'_original_caller_panel_bound',function,
        function.__code__,function.__defaults__,function.__kwdefaults__)


def _original_caller_panel_writer_current(ticket, *, physical):
    # Check even ordinary/non-caller_panel calls BEFORE invoking any reader. A
    # replaced live module binding cannot become a callback under owner locks.
    if type(physical) is not bool:
        return False
    if type(_CALLER_PANEL_BINDINGS) is not tuple:return False
    for name,endpoint in _CALLER_PANEL_BINDINGS:
        if not _original_scalar_function_binding_current(endpoint,None):return False
    binding=_CALLER_PANEL_READER_BINDING
    if not _original_scalar_function_binding_current(binding,None):
        return False
    return binding[2](ticket,physical=physical)


def begin_original_caller_panel_epoch(original, gap, config, runtime, result, selection):
    """Closed actual caller_panel issuer; preserves original strong storage custody.

    The initial processor's issuer/caller checks remain unchanged. This new
    family may enroll only at the actual original caller_panel preparation frame.
    Neither a supplied epoch nor a DTO/tuple/storage snapshot is accepted.
    """
    if _CALLER_PANEL_PRODUCERS is None or not _caller(_CALLER_PANEL_PRODUCERS[0]):
        raise ValueError('ordinary_G_caller_panel_epoch_not_actual_prepare')
    module=sys.modules.get('core.audit.orchestrator')
    controller=sys._getframe(2)
    if (module is None or type(original) is not FunctionType
            or original is not vars(module).get('_re_review_study_enriched')
            or original.__globals__ is not vars(module)
            or controller.f_code is not original.__code__ or controller.f_globals is not vars(module)
            or controller.f_locals.get('config') is not config
            or controller.f_locals.get('knowledge_runtime') is not runtime
            or controller.f_locals.get('result') is not result
            or controller.f_locals.get('gap') is not gap
            or type(result) is not _RESULT_TYPE or type(gap) is not dict
            or _selection(runtime,config) is not selection):
        raise ValueError('ordinary_G_caller_panel_epoch_original_namespace')
    epoch=_new_private(_Processor,original,gap,config,runtime,result,selection,
        required=True,reasoned_storage=_capture_reasoned_storage(runtime))
    storage=_g_read(epoch,'reasoned_storage')
    values=_g_read(storage,'values')
    enrollment=(ref(selection),ref(runtime),ref(config),True,ref(storage),values,epoch)
    with _LOCK:
        _identity_set(_EPOCHS,epoch,enrollment)
    if not _reasoned_storage_current(epoch):
        raise ValueError('ordinary_G_caller_panel_epoch_storage_unavailable')
    return epoch


def _original_caller_panel_bound(name):
    retained=_CALLER_PANEL_RETAINED_CUSTODY
    if (type(retained) is not tuple or len(retained)!=9 or type(retained[0]) is not dict
            or len(retained[0])>4096 or not frozenset(map(id,map(type,dict.keys(retained[0])))).issubset((id(str),))
            or dict.get(retained[0],'_RetainedCallerData') is not retained[1]
            or dict.get(retained[0],'_RETAINED_LAYOUT') is not retained[2]
            or not (type(retained[3]) is tuple and len(retained[3])==6
                and type(retained[3][0]) is dict and len(retained[3][0])<=16384
                and frozenset(map(id,map(type,dict.keys(retained[3][0])))).issubset((id(str),))
                and type(retained[3][1]) is str and retained[3][1]=='append_audit_log'
                and type(retained[3][2]) is FunctionType
                and dict.get(retained[3][0],retained[3][1]) is retained[3][2]
                and retained[3][2].__globals__ is retained[3][0]
                and retained[3][2].__code__ is retained[3][3]
                and retained[3][4] is None and retained[3][2].__defaults__ is retained[3][4]
                and retained[3][2].__kwdefaults__ is retained[3][5]
                and type(retained[3][5]) is dict and len(retained[3][5])==1
                and all(type(key) is str for key in dict.keys(retained[3][5]))
                and dict.__contains__(retained[3][5],'expected_data_home')
                and dict.__getitem__(retained[3][5],'expected_data_home') is None
                and retained[3][2].__closure__ is None
                and retained[3][3].co_argcount==2 and retained[3][3].co_posonlyargcount==0
                and retained[3][3].co_kwonlyargcount==1 and not retained[3][3].co_flags&12
                and retained[3][3].co_varnames[:3]==('out_dir','entry','expected_data_home'))
            or not _original_scalar_function_binding_current(retained[5],None)):
        raise ValueError('original_caller_retained_definition_changed')
    if (type(retained[4]) is not tuple or len(retained[4])!=3
            or any(not _original_scalar_function_binding_current(original,None) for original in retained[4])):
        raise ValueError('original_caller_retained_G_definition_changed')
    if (not _original_scalar_function_binding_current(retained[6],None)
            or not _original_scalar_function_binding_current(retained[7][0],None)
            or retained[7][0][2].__closure__ is not retained[7][1]
            or any(cell.cell_contents is not original for cell,original in zip(retained[7][1],retained[7][2]))):
        raise ValueError('original_caller_retained_receipt_definition_changed')
    from core.coverage.ordinary_commit import _check_g_layout
    _check_g_layout(retained[2])
    close_binding=_CALLER_PANEL_CLOSE_BINDING
    if type(close_binding) is not tuple or len(close_binding)!=12:
        raise ValueError('original_caller_close_method_not_sealed')
    close_class,close_function,close_code,close_namespace,close_defaults,close_keywords,close_cells,close_values,close_descriptor,close_raw,close_custody,close_issued=close_binding
    if (type(close_class) is not type or type(close_function) is not FunctionType
            or type(close_cells) is not tuple or type(close_values) is not tuple
            or len(close_cells)!=len(close_values) or not close_cells
            or any(type(cell) is not CellType for cell in close_cells)
            or close_function.__code__ is not close_code or close_function.__globals__ is not close_namespace
            or close_function.__defaults__ is not close_defaults or close_function.__kwdefaults__ is not close_keywords
            or close_function.__closure__ is not close_cells
            or any(cell.cell_contents is not original for cell,original in zip(close_cells,close_values))
            or type(close_descriptor) is not GetSetDescriptorType
            or type(close_raw) is not dict or len(close_raw)>64
            or not frozenset(map(id,map(type,dict.keys(close_raw)))).issubset((id(str),))
            or GetSetDescriptorType.__get__(close_descriptor,close_function,FunctionType) is not close_raw
            or dict.get(close_raw,'original_caller_cleanup_custody') is not close_custody
            or type(close_issued) is not tuple or len(close_issued)!=1
            or close_issued[0] is not close_custody
            or dict.get(close_raw,'original_caller_cleanup_issued') is not close_issued):
        raise ValueError('original_caller_close_method_changed')
    class_namespace=type.__getattribute__(close_class,'__dict__')
    if (any(type(key) is not str for key in class_namespace)
            or class_namespace.get('close') is not close_function):
        raise ValueError('original_caller_close_method_alias_changed')
    if type(name) is not str or type(_CALLER_PANEL_BINDINGS) is not tuple:
        raise ValueError('original_caller_panel_endpoint_unavailable')
    for endpoint,binding in _CALLER_PANEL_BINDINGS:
        if not _original_scalar_function_binding_current(binding,None):
            raise ValueError('original_caller_panel_endpoint_changed')
        if endpoint == name:
            selected=binding
            break
    else:
        raise ValueError('original_caller_panel_endpoint_unknown')
    # All endpoint metadata must stay original even on unselected traffic.
    for endpoint,binding in _CALLER_PANEL_BINDINGS:
        if not _original_scalar_function_binding_current(binding,None):
            raise ValueError('original_caller_panel_endpoint_changed')
    return selected[2]


def register_original_panel_publication(getter, publisher_namespace):
    """Definition-issued live canonical publication/retry family only."""
    global _PANEL_PUBLICATION_LOOKUP_BINDING,_PANEL_PUBLICATION_ORIGINAL_BINDING
    frame=sys._getframe(1)
    module=sys.modules.get('core.audit.original_panel_publication')
    if (module is None or _PANEL_PUBLICATION_LOOKUP_BINDING is not None
            or frame.f_globals is not vars(module)
            or frame.f_code is not vars(module)['seal_original_panel_publication'].__code__
            or publisher_namespace is not vars(sys.modules['core.audit.orchestrator'])
            or dict.get(vars(module),'_original_bound') is not getter):
        raise ValueError('original_panel_publication_not_original_enrollment')
    binding=(vars(module),'_original_bound',getter,getter.__code__,getter.__defaults__,getter.__kwdefaults__)
    if not _original_scalar_function_binding_current(binding,None):
        raise ValueError('original_panel_publication_lookup_not_original')
    _PANEL_PUBLICATION_LOOKUP_BINDING=binding
    _PANEL_PUBLICATION_ORIGINAL_BINDING=binding


def register_original_callee_producers():
    """One closed definition-epoch family; original initial caller stays exact."""
    from types import ModuleType
    global _CALLEE_PRODUCERS, _CALLEE_READER_BINDING, _CALLEE_LOCAL_POLICY, _CALLEE_HISTORICAL_CUSTODY
    global _CALLEE_LOOKUP_BINDING,_CALLEE_ORIGINAL_BINDING,_CALLEE_CLASS_CUSTODY,_CALLEE_CONTEXT_CUSTODY,_CALLEE_STATE_CUSTODY
    module=sys.modules.get('core.audit.original_callee_continuation')
    frame=sys._getframe(1)
    expected=Path(__file__).with_name('original_callee_continuation.py').resolve()
    if (type(module) is not ModuleType or frame.f_code.co_name != '<module>'
            or frame.f_globals is not vars(module) or _CALLEE_PRODUCERS is not None
            or Path(vars(module).get('__file__','')).resolve() != expected):
        raise ValueError('ordinary_G_callee_producers_not_original_loader')
    original=tuple(vars(module).get(name) for name in (
        'prepare_original_callee','publish_original_callee'))
    if any(type(function) is not FunctionType or function.__globals__ is not vars(module)
           for function in original):
        raise ValueError('ordinary_G_callee_original_functions_unavailable')
    _CALLEE_PRODUCERS=tuple(function.__code__ for function in original)
    reader=vars(module).get('original_callee_writer_current')
    binding=(vars(module),'original_callee_writer_current',reader,
             reader.__code__ if type(reader) is FunctionType else None,
             reader.__defaults__ if type(reader) is FunctionType else None,
             reader.__kwdefaults__ if type(reader) is FunctionType else None)
    code=binding[3]
    if (not _original_scalar_function_binding_current(binding,None)
            or type(code) is not CodeType or code.co_argcount!=1
            or code.co_posonlyargcount!=0 or code.co_kwonlyargcount!=1
            or code.co_flags & 12 or code.co_varnames[:2]!=('ticket','physical')):
        raise ValueError('ordinary_G_callee_reader_not_original_definition')
    _CALLEE_READER_BINDING=binding
    _CALLEE_LOCAL_POLICY=tuple((vars(module),name,fn,fn.__code__,fn.__defaults__,fn.__kwdefaults__,
        _g_builtin_pin(fn.__defaults__),_g_builtin_pin(fn.__kwdefaults__))
        for name,fn in tuple(vars(module).items())
        if type(fn) is FunctionType and fn.__globals__ is vars(module))
    history=dict.get(vars(module),'_callee_historical_DATA_access')
    _CALLEE_HISTORICAL_CUSTODY=(history,history.__closure__,tuple(cell.cell_contents for cell in history.__closure__))
    vars(module)['_HISTORY_CUSTODY']=_CALLEE_HISTORICAL_CUSTODY
    namespace=vars(module)
    cls=dict.get(namespace,'_MainProcessing')
    if type(cls) is not type:raise ValueError('original_callee_processing_class_unavailable')
    class_namespace=type.__getattribute__(cls,'__dict__')
    if any(type(key) is not str for key in class_namespace) or '__new__' in class_namespace:
        raise ValueError('original_callee_processing_class_shape')
    methods=tuple(class_namespace[name] for name in ('__init__','__enter__','__exit__'))
    if any(type(fn) is not FunctionType or fn.__globals__ is not namespace for fn in methods):
        raise ValueError('original_callee_processing_methods_unavailable')
    _CALLEE_CLASS_CUSTODY=(cls,_capture_g_layout(cls,()),tuple((fn,fn.__code__,fn.__globals__,
        fn.__defaults__,fn.__kwdefaults__) for fn in methods),tuple(class_namespace.items()))
    from contextvars import ContextVar
    contexts=tuple(dict.get(namespace,name) for name in ('_ACTIVE','_ADMISSION'))
    if any(type(value) is not ContextVar for value in contexts):
        raise ValueError('original_callee_contexts_unavailable')
    _CALLEE_CONTEXT_CUSTODY=(ContextVar,*contexts)
    _CALLEE_STATE_CUSTODY=tuple((name,dict.get(namespace,name)) for name in (
        '_HISTORY_CUSTODY','_LOCK','_ISSUED','_INPUTS','_BUNDLES','_PUBLISHED','_PHASES','_PHASE_GAPS','_REQUEST_FRONTS','_LAYOUT','_PACKET_LAYOUTS'))
    getter=_original_callee_bound
    _CALLEE_LOOKUP_BINDING=(globals(),'_original_callee_bound',getter,getter.__code__,getter.__defaults__,getter.__kwdefaults__)
    _CALLEE_ORIGINAL_BINDING=_CALLEE_LOOKUP_BINDING


def _original_callee_bound(name):
    if type(name) is not str or type(_CALLEE_LOCAL_POLICY) is not tuple:
        raise ValueError('original_callee_endpoint_unavailable')
    history=_CALLEE_HISTORICAL_CUSTODY
    if not any(name=='_HISTORY_CUSTODY' and original is history for name,original in _CALLEE_STATE_CUSTODY):
        raise ValueError('original_callee_history_custody_changed')
    if (type(history) is not tuple or len(history)!=3
            or history[0].__closure__ is not history[1]
            or any(cell.cell_contents is not child for cell,child in zip(history[1],history[2]))):
        raise ValueError('original_callee_history_definition_changed')
    selected=None
    for original_binding in _CALLEE_LOCAL_POLICY:
        namespace,endpoint,fn,code,defaults,keywords,dp,kp=original_binding
        if (type(namespace) is not dict or len(namespace)>16384
                or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                or dict.get(namespace,endpoint) is not fn or fn.__globals__ is not namespace
                or fn.__code__ is not code or fn.__defaults__ is not defaults
                or fn.__kwdefaults__ is not keywords
                or _g_builtin_pin(defaults)!=dp or _g_builtin_pin(keywords)!=kp):
            raise ValueError('original_callee_endpoint_changed')
        if endpoint==name:selected=original_binding
    if selected is None:raise ValueError('original_callee_endpoint_unknown')
    for alias,original in _CALLEE_STATE_CUSTODY:
        if dict.get(namespace,alias) is not original:
            raise ValueError('original_callee_state_alias_changed')
        if alias in ('_ISSUED','_INPUTS','_BUNDLES','_PUBLISHED','_PHASES','_PHASE_GAPS','_REQUEST_FRONTS'):
            if (type(original) is not dict or len(original)>4096
                    or any(type(key) is not int for key in dict.keys(original))):
                raise ValueError('original_callee_state_key_changed')
    custody=_CALLEE_CLASS_CUSTODY
    if (type(custody) is not tuple or len(custody)!=4
            or dict.get(namespace,'_MainProcessing') is not custody[0]):
        raise ValueError('original_callee_processing_class_changed')
    _check_g_layout(custody[1])
    class_namespace=type.__getattribute__(custody[0],'__dict__')
    if (any(type(key) is not str for key in class_namespace)
            or len(class_namespace)!=len(custody[3])
            or any(class_namespace.get(name,_MISSING) is not original for name,original in custody[3])):
        raise ValueError('original_callee_processing_class_shape')
    packet_map=dict.get(namespace,'_PACKET_LAYOUTS')
    if (type(packet_map) is not dict or type(_CALLEE_PACKET_CUSTODY) is not tuple
            or len(packet_map)!=len(_CALLEE_PACKET_CUSTODY)
            or any(type(cls) is not type for cls in dict.keys(packet_map))
            or any(dict.get(packet_map,cls) is not layout for cls,layout in _CALLEE_PACKET_CUSTODY)):
        raise ValueError('original_callee_packet_layout_changed')
    for endpoint,original in zip(('__init__','__enter__','__exit__'),custody[2]):
        method=class_namespace.get(endpoint)
        if (type(method) is not FunctionType or method is not original[0]
                or method.__code__ is not original[1] or method.__globals__ is not original[2]
                or method.__defaults__ is not original[3] or method.__kwdefaults__ is not original[4]):
            raise ValueError('original_callee_processing_method_changed')
    contexts=_CALLEE_CONTEXT_CUSTODY
    if (type(contexts) is not tuple or len(contexts)!=3
            or dict.get(namespace,'_ACTIVE') is not contexts[1]
            or dict.get(namespace,'_ADMISSION') is not contexts[2]
            or type(contexts[1]) is not contexts[0] or type(contexts[2]) is not contexts[0]):
        raise ValueError('original_callee_context_changed')
    close=_CALLEE_CLOSE_BINDING
    if (type(close) is not tuple or len(close)!=9
            or type(close[0]) is not type or type(close[1]) is not FunctionType
            or type.__getattribute__(close[0],'__dict__').get('close') is not close[1]
            or close[1].__code__ is not close[2] or close[1].__globals__ is not close[3]
            or close[1].__defaults__ is not close[4] or close[1].__kwdefaults__ is not close[5]
            or close[1].__closure__ is not close[6]
            or any(cell.cell_contents is not original for cell,original in zip(close[6],close[7]))):
        raise ValueError('original_callee_close_definition_changed')
    return selected


def _original_callee_writer_current(ticket, *, physical):
    if type(physical) is not bool:return False
    binding=_CALLEE_LOOKUP_BINDING
    if (binding is not _CALLEE_ORIGINAL_BINDING
            or not _original_scalar_function_binding_current(binding,None)):
        raise ValueError('original_callee_lookup_changed')
    endpoint=binding[2]('original_callee_writer_current')
    # The getter returns immutable definition custody, never an unchecked live
    # function. Repeat C metadata AFTER its return and before actual invocation.
    if (type(endpoint) is not tuple or len(endpoint)!=8
            or type(endpoint[0]) is not dict
            or not frozenset(map(id,map(type,dict.keys(endpoint[0])))).issubset((id(str),))
            or type(endpoint[1]) is not str or endpoint[1]!='original_callee_writer_current'
            or type(endpoint[2]) is not FunctionType
            or dict.get(endpoint[0],endpoint[1]) is not endpoint[2]
            or endpoint[2].__code__ is not endpoint[3]
            or endpoint[2].__globals__ is not endpoint[0]
            or endpoint[2].__defaults__ is not endpoint[4] or endpoint[4] is not None
            or endpoint[2].__kwdefaults__ is not endpoint[5] or endpoint[5] is not None):
        raise ValueError('original_callee_endpoint_changed_after_lookup')
    return endpoint[2](ticket,physical=physical)


def begin_original_callee_epoch(original, gap, config, runtime, result, selection):
    """Closed actual callee issuer; preserves original strong storage custody.

    The initial processor's issuer/caller checks remain unchanged. This new
    family may enroll only at the actual original callee preparation frame.
    Neither a supplied epoch nor a DTO/tuple/storage snapshot is accepted.
    """
    if _CALLEE_PRODUCERS is None or not _caller(_CALLEE_PRODUCERS[0]):
        raise ValueError('ordinary_G_callee_epoch_not_actual_prepare')
    module=sys.modules.get('core.audit.orchestrator')
    controller=sys._getframe(2)
    if (module is None or type(original) is not FunctionType
            or original is not vars(module).get('_re_review_study_enriched')
            or original.__globals__ is not vars(module)
            or controller.f_code is not original.__code__ or controller.f_globals is not vars(module)
            or controller.f_locals.get('config') is not config
            or controller.f_locals.get('knowledge_runtime') is not runtime
            or controller.f_locals.get('result') is not result
            or controller.f_locals.get('gap') is not gap
            or type(result) is not _RESULT_TYPE or type(gap) is not dict
            or _selection(runtime,config) is not selection):
        raise ValueError('ordinary_G_callee_epoch_original_namespace')
    epoch=_new_private(_Processor,original,gap,config,runtime,result,selection,
        required=True,reasoned_storage=_capture_reasoned_storage(runtime))
    storage=_g_read(epoch,'reasoned_storage')
    values=_g_read(storage,'values')
    enrollment=(ref(selection),ref(runtime),ref(config),True,ref(storage),values,epoch)
    with _LOCK:
        _identity_set(_EPOCHS,epoch,enrollment)
    if not _reasoned_storage_current(epoch):
        raise ValueError('ordinary_G_callee_epoch_storage_unavailable')
    return epoch


# Definition-issued late-Dark auxiliary custody, never a saved DATA capability.
_DARK_LOOKUP_BINDING=None
_DARK_ORIGINAL_BINDING=None
_DARK_POLICY_CUSTODY=None
_DARK_STATE_CUSTODY=None
_DARK_LAYOUT_CUSTODY=None
_DARK_FRAMEWORK_BINDING=None
_DARK_AUX_BINDING=None
_DARK_RUNTIME_ADMIT_BINDING=None
_DARK_FRAMEWORK_ORIGINAL=None
_DARK_AUX_ORIGINAL=None
_DARK_RUNTIME_ADMIT_ORIGINAL=None
_DARK_POLICY_ORIGINAL=None
_DARK_STATE_ORIGINAL=None
_DARK_LAYOUT_ORIGINAL=None
_DARK_DEPENDENCY_BINDING=None
_DARK_DEPENDENCY_ORIGINAL=None
_DARK_DEPENDENCY_CALLERS=None
_DARK_SCOPE_RECORDS={}  # type: dict[int, tuple[object, ...]]
_DARK_SCOPE_RECORDS_ORIGINAL=_DARK_SCOPE_RECORDS
_DARK_ACTIVE_SCOPE=ContextVar("original_late_dark_scope_classification",default=None)
_DARK_ACTIVE_SCOPE_ORIGINAL=_DARK_ACTIVE_SCOPE


def register_original_late_dark():
    global _DARK_LOOKUP_BINDING,_DARK_ORIGINAL_BINDING,_DARK_POLICY_CUSTODY
    global _DARK_STATE_CUSTODY,_DARK_LAYOUT_CUSTODY,_DARK_FRAMEWORK_BINDING
    global _DARK_AUX_BINDING,_DARK_RUNTIME_ADMIT_BINDING
    global _DARK_FRAMEWORK_ORIGINAL,_DARK_AUX_ORIGINAL,_DARK_RUNTIME_ADMIT_ORIGINAL
    global _DARK_POLICY_ORIGINAL,_DARK_STATE_ORIGINAL,_DARK_LAYOUT_ORIGINAL
    global _DARK_DEPENDENCY_BINDING,_DARK_DEPENDENCY_ORIGINAL,_DARK_DEPENDENCY_CALLERS
    from types import ModuleType
    frame=sys._getframe(1);parent=frame.f_back
    module=sys.modules.get('core.audit.dark_review_ownership')
    orchestrator=sys.modules.get('core.audit.orchestrator')
    if (type(module) is not ModuleType or type(orchestrator) is not ModuleType
            or _DARK_ORIGINAL_BINDING is not None or frame.f_globals is not vars(module)
            or frame.f_code is not vars(module)['bind_original_late_runner'].__code__
            or parent is None or parent.f_code.co_name!='<module>'
            or parent.f_globals is not vars(orchestrator)
            or frame.f_locals.get('original') is not vars(orchestrator).get('_run_dark_verification')
            or Path(vars(module).get('__file__','')).resolve()!=Path(__file__).with_name('dark_review_ownership.py').resolve()):
        raise ValueError('original_dark_not_definition_enrollment')
    namespace=vars(module)
    storage=sys.modules.get('core.audit.late_observation')
    if (type(storage) is not ModuleType
            or namespace.get('_LATE_STORAGE_MODULE') is not storage
            or Path(vars(storage).get('__file__','')).resolve()!=Path(__file__).with_name('late_observation.py').resolve()):
        raise ValueError('original_late_storage_not_definition_enrollment')
    bindings=vars(storage).get('_STORAGE_DEFINITIONS')
    if (type(bindings) is not tuple or len(bindings)!=6
            or bindings[0] is not vars(storage)):
        raise ValueError('original_late_storage_definition_unavailable')
    namespace['_OBSERVATION_CUSTODY']=bindings
    _DARK_POLICY_CUSTODY=tuple((namespace,name,fn,fn.__code__,fn.__globals__,
        fn.__defaults__,fn.__kwdefaults__,_g_builtin_pin(fn.__defaults__),_g_builtin_pin(fn.__kwdefaults__))
        for name,fn in tuple(dict.items(namespace)) if type(fn) is FunctionType)
    _DARK_STATE_CUSTODY=tuple((name,dict.get(namespace,name)) for name in (
        '_LOCK','_REGISTERED','_ORIGINAL','_ORIGINAL_CODE','_PROBE_CODE','_RESULT_LAYOUT',
        '_CLOSED','_SCOPE_VAR','_Late','_NAMES','_LAYOUT','_TRANSITIONS','_WORKER_CODE','_CALLBACK_CODES',
        '_LATE_STORAGE_MODULE','_OBSERVATION_CUSTODY','_FOLD_CODE'))
    _DARK_LAYOUT_CUSTODY=tuple(dict.items(namespace['_CLOSED']))
    from . import knowledge_calls
    function=knowledge_calls._call_original_dark_scope
    _DARK_FRAMEWORK_BINDING=(vars(knowledge_calls),'_call_original_dark_scope',function,
        function.__code__,function.__globals__,function.__defaults__,function.__kwdefaults__)
    from . import knowledge_resume_auxiliary
    function=knowledge_resume_auxiliary.make_original_auxiliary_observer
    _DARK_AUX_BINDING=(vars(knowledge_resume_auxiliary),'make_original_auxiliary_observer',function,
        function.__code__,function.__globals__,function.__defaults__,function.__kwdefaults__)
    from .knowledge_runtime import AuditKnowledgeRuntime
    function=type.__getattribute__(AuditKnowledgeRuntime,'__dict__')['_admit_client_key']
    _DARK_RUNTIME_ADMIT_BINDING=(AuditKnowledgeRuntime,'_admit_client_key',function,
        function.__code__,function.__globals__,function.__defaults__,function.__kwdefaults__,
        _g_builtin_pin(function.__kwdefaults__))
    _DARK_POLICY_ORIGINAL=_DARK_POLICY_CUSTODY
    _DARK_STATE_ORIGINAL=_DARK_STATE_CUSTODY
    _DARK_LAYOUT_ORIGINAL=_DARK_LAYOUT_CUSTODY
    codes=[]
    for row in _DARK_POLICY_ORIGINAL:
        if row[4] is namespace:codes.append(row[3])
    all_codes=[]
    while codes:
        code=codes.pop();all_codes.append(code)
        for child in code.co_consts:
            if type(child) is CodeType:codes.append(child)
    _DARK_DEPENDENCY_CALLERS=tuple(all_codes)
    function=_invoke_original_dark_dependency
    _DARK_DEPENDENCY_BINDING=(globals(),'_invoke_original_dark_dependency',function,
        function.__code__,None,None)
    _DARK_DEPENDENCY_ORIGINAL=_DARK_DEPENDENCY_BINDING
    _DARK_FRAMEWORK_ORIGINAL=_DARK_FRAMEWORK_BINDING
    _DARK_AUX_ORIGINAL=_DARK_AUX_BINDING
    _DARK_RUNTIME_ADMIT_ORIGINAL=_DARK_RUNTIME_ADMIT_BINDING
    getter=_original_dark_bound
    _DARK_LOOKUP_BINDING=(globals(),'_original_dark_bound',getter,getter.__code__,getter.__defaults__,getter.__kwdefaults__)
    _DARK_ORIGINAL_BINDING=_DARK_LOOKUP_BINDING


def _original_dark_bound(name):
    if type(name) is not str or name not in ('original_late_probe','dark_dispatch_current',
            'bind_original_dark_scope','invoke_original_dark_scope_callback','original_late_fold'):
        raise ValueError('original_dark_unknown_endpoint')
    selected=None
    if (_DARK_POLICY_CUSTODY is not _DARK_POLICY_ORIGINAL
            or _DARK_STATE_CUSTODY is not _DARK_STATE_ORIGINAL
            or _DARK_LAYOUT_CUSTODY is not _DARK_LAYOUT_ORIGINAL):
        raise ValueError('original_dark_custody_changed')
    if type(_DARK_POLICY_CUSTODY) is not tuple or not _DARK_POLICY_CUSTODY:
        raise ValueError('original_dark_not_enrolled')
    for row in _DARK_POLICY_CUSTODY:
        namespace,alias,function,code,original_globals,defaults,keywords,dp,kp=row
        if (type(namespace) is not dict or len(namespace)>4096
                or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                or dict.get(namespace,alias) is not function or type(function) is not FunctionType
                or function.__code__ is not code or function.__globals__ is not original_globals
                or function.__defaults__ is not defaults or function.__kwdefaults__ is not keywords
                or _g_builtin_pin(defaults)!=dp or _g_builtin_pin(keywords)!=kp):
            raise ValueError('original_dark_definition_changed')
        if alias==name:selected=(namespace,alias,function,code,defaults,keywords)
    if selected is None:raise ValueError('original_dark_endpoint_missing')
    namespace=selected[0]
    if (dict.get(namespace,'_DEPENDENCY_BINDING') is not _DARK_DEPENDENCY_ORIGINAL
            or dict.get(namespace,'_DEPENDENCY_ORIGINAL') is not _DARK_DEPENDENCY_ORIGINAL):
        raise ValueError('original_dark_dependency_binding_changed')
    for alias,original in _DARK_STATE_CUSTODY:
        if dict.get(namespace,alias) is not original:raise ValueError('original_dark_state_changed')
    for alias in ('_REGISTERED',):
        mapping=dict.get(namespace,alias)
        if type(mapping) is not dict or any(type(key) is not int for key in dict.keys(mapping)):
            raise ValueError('original_dark_registry_keys_changed')
        pending=[]
        for identity,row in dict.items(mapping):
            if (type(row) is not tuple or len(row)!=2 or type(row[0]) is not ReferenceType):
                raise ValueError('original_dark_registry_row_changed')
            pending.append(row[1])
        remaining=65536
        while pending:
            remaining-=1
            if remaining<0:raise ValueError('original_dark_registry_proof_bound')
            item=pending.pop();kind=type(item)
            if kind is tuple:
                if len(item)>65536:raise ValueError('original_dark_registry_proof_bound')
                pending.extend(item)
            elif kind is str or kind is int or kind is float or kind is bool or kind is type(None):pass
            elif kind is type and any(item is cls for cls in (str,int,float,bool,tuple,list,dict,type(None))):pass
            else:raise ValueError('original_dark_registry_proof_not_primitive')
    layouts=dict.get(namespace,'_CLOSED')
    if (type(layouts) is not dict or not frozenset(map(id,map(type,dict.keys(layouts)))).issubset((id(str),))
            or len(layouts)!=len(_DARK_LAYOUT_CUSTODY)
            or any(dict.get(layouts,key) is not layout for key,layout in _DARK_LAYOUT_CUSTODY)):
        raise ValueError('original_dark_layout_changed')
    if (_DARK_ACTIVE_SCOPE is not _DARK_ACTIVE_SCOPE_ORIGINAL
            or type(_DARK_ACTIVE_SCOPE) is not ContextVar
            or _DARK_SCOPE_RECORDS is not _DARK_SCOPE_RECORDS_ORIGINAL
            or type(_DARK_SCOPE_RECORDS) is not dict
            or any(type(key) is not int for key in dict.keys(_DARK_SCOPE_RECORDS))):
        raise ValueError('original_dark_scope_registry_changed')
    auxiliary=_DARK_AUX_BINDING
    if (auxiliary is not _DARK_AUX_ORIGINAL or _DARK_FRAMEWORK_BINDING is not _DARK_FRAMEWORK_ORIGINAL
            or type(auxiliary) is not tuple or len(auxiliary)!=7
            or type(auxiliary[0]) is not dict or not frozenset(map(id,map(type,dict.keys(auxiliary[0])))).issubset((id(str),))
            or dict.get(auxiliary[0],auxiliary[1]) is not auxiliary[2]
            or type(auxiliary[2]) is not FunctionType or auxiliary[2].__code__ is not auxiliary[3]
            or auxiliary[2].__globals__ is not auxiliary[4] or auxiliary[4] is not auxiliary[0]
            or auxiliary[2].__defaults__ is not auxiliary[5] or auxiliary[2].__kwdefaults__ is not auxiliary[6]):
        raise ValueError('original_dark_auxiliary_factory_changed')
    admission=_DARK_RUNTIME_ADMIT_BINDING
    if (admission is not _DARK_RUNTIME_ADMIT_ORIGINAL or type(admission) is not tuple or len(admission)!=8 or type(admission[0]) is not type
            or type.__getattribute__(admission[0],'__dict__').get(admission[1]) is not admission[2]
            or type(admission[2]) is not FunctionType or admission[2].__code__ is not admission[3]
            or admission[2].__globals__ is not admission[4] or admission[2].__defaults__ is not admission[5]
            or admission[2].__kwdefaults__ is not admission[6] or _g_builtin_pin(admission[6])!=admission[7]):
        raise ValueError('original_dark_native_admission_changed')
    return selected


def _invoke_original_dark_dependency(name,arguments,keywords):
    """Original internal call, never a live-function getter or DATA authority.

    Arguments are evaluated by the original caller BEFORE its final inline
    invoker metadata barrier. This frame checks original dependency metadata
    immediately before execution, and again after any delegated return.
    """
    frame=sys._getframe(1)
    if (type(name) is not str or type(arguments) is not tuple or type(keywords) is not dict
            or _DARK_POLICY_CUSTODY is not _DARK_POLICY_ORIGINAL
            or _DARK_STATE_CUSTODY is not _DARK_STATE_ORIGINAL
            or _DARK_LAYOUT_CUSTODY is not _DARK_LAYOUT_ORIGINAL
            or type(_DARK_POLICY_ORIGINAL) is not tuple or not _DARK_POLICY_ORIGINAL):
        raise ValueError('original_dark_dependency_custody_changed')
    namespace=_DARK_POLICY_ORIGINAL[0][0]
    found=False
    for code in _DARK_DEPENDENCY_CALLERS:
        if frame.f_code is code:found=True;break
    if not found or frame.f_globals is not namespace:
        raise ValueError('original_dark_dependency_not_original_frame')
    for key in dict.keys(namespace):
        if type(key) is not str:raise ValueError('original_dark_dependency_namespace_changed')
    for key in dict.keys(keywords):
        if type(key) is not str:raise ValueError('original_dark_dependency_keyword_changed')
    selected=None
    for row in _DARK_POLICY_ORIGINAL:
        original_namespace,alias,function,code,function_globals,defaults,kwdefaults,dp,kp=row
        if (original_namespace is not namespace or dict.get(namespace,alias) is not function
                or type(function) is not FunctionType or function.__code__ is not code
                or function.__globals__ is not function_globals
                or function.__defaults__ is not defaults or function.__kwdefaults__ is not kwdefaults):
            raise ValueError('original_dark_dependency_definition_changed')
        if alias==name:selected=row
    if selected is None:raise ValueError('original_dark_dependency_unknown')
    for alias,original in _DARK_STATE_ORIGINAL:
        if dict.get(namespace,alias) is not original:
            raise ValueError('original_dark_dependency_state_changed')
    layouts=dict.get(namespace,'_CLOSED')
    if type(layouts) is not dict or len(layouts)!=len(_DARK_LAYOUT_ORIGINAL):
        raise ValueError('original_dark_dependency_layout_changed')
    for key in dict.keys(layouts):
        if type(key) is not str:raise ValueError('original_dark_dependency_layout_changed')
    for key,layout in _DARK_LAYOUT_ORIGINAL:
        if dict.get(layouts,key) is not layout:raise ValueError('original_dark_dependency_layout_changed')
    registry=dict.get(namespace,'_REGISTERED')
    if type(registry) is not dict:raise ValueError('original_dark_dependency_registry_changed')
    for key in dict.keys(registry):
        if type(key) is not int:raise ValueError('original_dark_dependency_registry_changed')
    # Existing identity helpers must never receive an unchecked inserted weakref
    # or proof that can execute __call__/__eq__ while a native owner lock is held.
    if name=='_identity_get' and len(arguments)>=2 and arguments[0] is registry:
        row=dict.get(registry,id(arguments[1]))
        if row is not None:
            if type(row) is not tuple or len(row)!=2 or type(row[0]) is not ReferenceType:
                raise ValueError('original_dark_dependency_registry_row_changed')
            pending=[row[1]];remaining=65536
            while pending:
                remaining-=1
                if remaining<0:raise ValueError('original_dark_dependency_proof_bound')
                item=pending.pop();kind=type(item)
                if kind is tuple:
                    if len(item)>65536:raise ValueError('original_dark_dependency_proof_bound')
                    pending.extend(item)
                elif kind is str or kind is int or kind is float or kind is bool or kind is type(None):pass
                elif kind is type:
                    known=False
                    for cls in (str,int,float,bool,tuple,list,dict,type(None)):
                        if item is cls:known=True;break
                    if not known:raise ValueError('original_dark_dependency_proof_changed')
                else:raise ValueError('original_dark_dependency_proof_changed')
    original_namespace,alias,function,code,function_globals,defaults,kwdefaults,dp,kp=selected
    checks=[(defaults,dp),(kwdefaults,kp)];remaining=4096
    while checks:
        remaining-=1
        if remaining<0:raise ValueError('original_dark_dependency_default_bound')
        actual,pin=checks.pop();kind,original=pin
        if type(actual) is not kind:raise ValueError('original_dark_dependency_defaults_changed')
        if kind in (str,int,float,bool,type(None)):
            if actual!=original:raise ValueError('original_dark_dependency_defaults_changed')
        elif kind in (tuple,list):
            if len(actual)!=len(original):raise ValueError('original_dark_dependency_defaults_changed')
            for child,child_pin in zip(actual,original):checks.append((child,child_pin))
        elif kind is dict:
            if len(actual)!=len(original):raise ValueError('original_dark_dependency_defaults_changed')
            for key in dict.keys(actual):
                if type(key) is not str:raise ValueError('original_dark_dependency_defaults_changed')
            for key,child_pin in original:checks.append((dict.get(actual,key,_MISSING),child_pin))
        else:raise ValueError('original_dark_dependency_defaults_changed')
    # No delegated Python checker returns between these final C pointer/code
    # comparisons and actual dependency execution, including on locked paths.
    for state_name,original in _DARK_STATE_ORIGINAL:
        if dict.get(namespace,state_name) is not original:
            raise ValueError('original_dark_dependency_state_changed')
    if (dict.get(namespace,alias) is not function or type(function) is not FunctionType
            or function.__code__ is not code or function.__globals__ is not function_globals
            or function.__defaults__ is not defaults or function.__kwdefaults__ is not kwdefaults):
        raise ValueError('original_dark_dependency_changed_before_call')
    answer=function(*arguments,**keywords)
    # A physical reader may have returned after a genuine WAL. Do not expose
    # its result after any local dependency was replaced during that return.
    for key in dict.keys(namespace):
        if type(key) is not str:raise ValueError('original_dark_dependency_namespace_changed')
    for row in _DARK_POLICY_ORIGINAL:
        original_namespace,alias,fn,original_code,fn_globals,original_defaults,original_keywords,_,_=row
        if (dict.get(namespace,alias) is not fn or type(fn) is not FunctionType
                or fn.__code__ is not original_code or fn.__globals__ is not fn_globals
                or fn.__defaults__ is not original_defaults or fn.__kwdefaults__ is not original_keywords):
            raise ValueError('original_dark_dependency_changed_after_call')
    for state_name,original in _DARK_STATE_ORIGINAL:
        if dict.get(namespace,state_name) is not original:
            raise ValueError('original_dark_dependency_state_changed')
    return answer


# Distinct original differential ACK reader; no Flow scope or decoded owner grant.
_DIFFERENTIAL_ACKS = {}  # type: dict[int, tuple[ref[object], tuple[int, ...]]]
@dataclass(frozen=True, eq=False, slots=True, weakref_slot=True)
class _OriginalDifferentialMemberAck:
    runtime: object
    config: object
    key: tuple
    owner: object
    generation: int
    outcome: object
    ticket: object
    committed: object
    entry: object
    entry_pin: object
    commit_pin: object
    _pin: object = None


def _differential_member_commit_pin(committed):
    values = _read_g_fields(committed,_LAYOUTS[_Committed])
    return (tuple(id(values[name]) for name in ('pending','raw','digest','descriptor','root','payload','_pin')),
            _g_builtin_pin(values['raw']),_g_builtin_pin(values['descriptor']),_g_builtin_pin(values['payload']))


def _original_differential_member_ack_pure(ack):
    """Private live ACK identity only; no artifact/source IO or JSON under owners."""
    if type(ack) is not _OriginalDifferentialMemberAck:
        return False
    values = _read_g_fields(ack, _LAYOUTS[_OriginalDifferentialMemberAck])
    registered = _identity_get(_DIFFERENTIAL_ACKS, ack)
    if registered is None:
        return False
    names = tuple(name for name in _LAYOUTS[_OriginalDifferentialMemberAck][1] if name != '_pin')
    if tuple(id(values[name]) for name in names) != registered:
        return False
    runtime, config, owner = values['runtime'], values['config'], values['owner']
    ticket, committed, outcome, entry = (values[name] for name in ('ticket','committed','outcome','entry'))
    pending = _g_read(committed, 'pending')
    return (not runtime._closed and runtime._accounting_config is config
        and runtime._assessment_owners is owner.registry and owner.config is config
        and owner.registry.active and owner.occurrence == values['key']
        and type(owner.generation) is int and owner.generation == values['generation']
        and owner.registry.current.get(values['key']) is owner
        and owner.registry.primary_publications.get(values['key']) is committed
        and _g_read(ticket,'receipt').owner is owner
        and _g_read(ticket,'failure') is None and _g_read(ticket,'past') is None
        and _g_read(ticket,'stage') == 'acknowledged'
        and _g_read(pending,'ticket') is ticket and _g_read(pending,'entry') is entry
        and _processed_pure(ticket,outcome) and _entry_pin(entry) == values['entry_pin']
        and ((_dg_arguments:=(committed,)),(_dg_keywords:={}),(_dg_namespace:=globals()),(_dg_custody:=(dict.get(_dg_namespace,'_DIFFERENTIAL_STATE_CUSTODY') if (type(_dg_namespace) is dict and frozenset(map(id,map(type,dict.keys(_dg_namespace)))).issubset((id(str),))) else (_ for _ in ()).throw(ValueError('differential_original_G_namespace_changed')))),(_dg_profiles:=_DIFFERENTIAL_READERS),(_dg_profiles[0][2](*_dg_arguments,**_dg_keywords) if (type(_dg_namespace) is dict and frozenset(map(id,map(type,dict.keys(_dg_namespace)))).issubset((id(str),)) and type(_dg_custody) is tuple and len(_dg_custody)==8 and type(_dg_profiles) is tuple and len(_dg_profiles)==7 and _dg_profiles is _dg_custody[7] and dict.get(_dg_namespace,'_DIFFERENTIAL_READERS') is _dg_profiles and all(type(_dg_row) is tuple and len(_dg_row)==8 and _dg_row[0] is _dg_namespace and type(_dg_row[1]) is str and type(_dg_row[2]) is _DifferentialFunctionType and dict.get(_dg_namespace,_dg_row[1]) is _dg_row[2] and _dg_row[2].__code__ is _dg_row[3] and _dg_row[2].__globals__ is _dg_namespace and _dg_row[2].__defaults__ is _dg_row[4] and _dg_row[2].__kwdefaults__ is _dg_row[5] and _dg_row[2].__closure__ is _dg_row[6] and (_dg_row[6] is None or (len(_dg_row[6])==len(_dg_row[7]) and all(_dg_cell.cell_contents is _dg_value for _dg_cell,_dg_value in zip(_dg_row[6],_dg_row[7])))) for _dg_row in _dg_profiles)) else (_ for _ in ()).throw(ValueError('differential_original_G_reader_changed'))))[5] == values['commit_pin'])


def _original_differential_member_ack_current(ack):
    """Sources and signed durable readback outside owners, followed by pure CAS."""
    if not ((_dg_arguments:=(ack,)),(_dg_keywords:={}),(_dg_namespace:=globals()),(_dg_custody:=(dict.get(_dg_namespace,'_DIFFERENTIAL_STATE_CUSTODY') if (type(_dg_namespace) is dict and frozenset(map(id,map(type,dict.keys(_dg_namespace)))).issubset((id(str),))) else (_ for _ in ()).throw(ValueError('differential_original_G_namespace_changed')))),(_dg_profiles:=_DIFFERENTIAL_READERS),(_dg_profiles[1][2](*_dg_arguments,**_dg_keywords) if (type(_dg_namespace) is dict and frozenset(map(id,map(type,dict.keys(_dg_namespace)))).issubset((id(str),)) and type(_dg_custody) is tuple and len(_dg_custody)==8 and type(_dg_profiles) is tuple and len(_dg_profiles)==7 and _dg_profiles is _dg_custody[7] and dict.get(_dg_namespace,'_DIFFERENTIAL_READERS') is _dg_profiles and all(type(_dg_row) is tuple and len(_dg_row)==8 and _dg_row[0] is _dg_namespace and type(_dg_row[1]) is str and type(_dg_row[2]) is _DifferentialFunctionType and dict.get(_dg_namespace,_dg_row[1]) is _dg_row[2] and _dg_row[2].__code__ is _dg_row[3] and _dg_row[2].__globals__ is _dg_namespace and _dg_row[2].__defaults__ is _dg_row[4] and _dg_row[2].__kwdefaults__ is _dg_row[5] and _dg_row[2].__closure__ is _dg_row[6] and (_dg_row[6] is None or (len(_dg_row[6])==len(_dg_row[7]) and all(_dg_cell.cell_contents is _dg_value for _dg_cell,_dg_value in zip(_dg_row[6],_dg_row[7])))) for _dg_row in _dg_profiles)) else (_ for _ in ()).throw(ValueError('differential_original_G_reader_changed'))))[5]:
        return False
    values = _read_g_fields(ack, _LAYOUTS[_OriginalDifferentialMemberAck])
    outcome,ticket,committed = (values[name] for name in ('outcome','ticket','committed'))
    original_commit_payload(committed)  # Authenticated original custody; hashing stays outside owners.
    from core.coverage.ordinary_commit import row_admitted
    if (not _processed_physical(ticket,outcome)
            or not row_admitted(values['entry'],out_dir=_g_read(committed,'root'))):
        return False
    from .assessment_publication import _RUN_OWNER_LOCK
    runtime,owner = values['runtime'],values['owner']
    with _RUN_OWNER_LOCK, owner.registry.lock, runtime._lock, _LOCK:
        return ((_dg_arguments:=(ack,)),(_dg_keywords:={}),(_dg_namespace:=globals()),(_dg_custody:=(dict.get(_dg_namespace,'_DIFFERENTIAL_STATE_CUSTODY') if (type(_dg_namespace) is dict and frozenset(map(id,map(type,dict.keys(_dg_namespace)))).issubset((id(str),))) else (_ for _ in ()).throw(ValueError('differential_original_G_namespace_changed')))),(_dg_profiles:=_DIFFERENTIAL_READERS),(_dg_profiles[1][2](*_dg_arguments,**_dg_keywords) if (type(_dg_namespace) is dict and frozenset(map(id,map(type,dict.keys(_dg_namespace)))).issubset((id(str),)) and type(_dg_custody) is tuple and len(_dg_custody)==8 and type(_dg_profiles) is tuple and len(_dg_profiles)==7 and _dg_profiles is _dg_custody[7] and dict.get(_dg_namespace,'_DIFFERENTIAL_READERS') is _dg_profiles and all(type(_dg_row) is tuple and len(_dg_row)==8 and _dg_row[0] is _dg_namespace and type(_dg_row[1]) is str and type(_dg_row[2]) is _DifferentialFunctionType and dict.get(_dg_namespace,_dg_row[1]) is _dg_row[2] and _dg_row[2].__code__ is _dg_row[3] and _dg_row[2].__globals__ is _dg_namespace and _dg_row[2].__defaults__ is _dg_row[4] and _dg_row[2].__kwdefaults__ is _dg_row[5] and _dg_row[2].__closure__ is _dg_row[6] and (_dg_row[6] is None or (len(_dg_row[6])==len(_dg_row[7]) and all(_dg_cell.cell_contents is _dg_value for _dg_cell,_dg_value in zip(_dg_row[6],_dg_row[7])))) for _dg_row in _dg_profiles)) else (_ for _ in ()).throw(ValueError('differential_original_G_reader_changed'))))[5]


def _original_differential_occurrence_key(key):
    return (type(key) is tuple and len(key) == 3
        and type(key[0]) is str and 0 < len(key[0]) <= 4096
        and type(key[1]) is str and 0 < len(key[1]) <= 4096
        and type(key[2]) is int and 0 < key[2] < 2**63)


def _original_differential_member_ack_matches(ack, runtime, config, key, owner, generation):
    """Same original ACK must belong to THIS participant, not another live ACK."""
    if (not ((_dg_arguments:=(key,)),(_dg_keywords:={}),(_dg_namespace:=globals()),(_dg_custody:=(dict.get(_dg_namespace,'_DIFFERENTIAL_STATE_CUSTODY') if (type(_dg_namespace) is dict and frozenset(map(id,map(type,dict.keys(_dg_namespace)))).issubset((id(str),))) else (_ for _ in ()).throw(ValueError('differential_original_G_namespace_changed')))),(_dg_profiles:=_DIFFERENTIAL_READERS),(_dg_profiles[3][2](*_dg_arguments,**_dg_keywords) if (type(_dg_namespace) is dict and frozenset(map(id,map(type,dict.keys(_dg_namespace)))).issubset((id(str),)) and type(_dg_custody) is tuple and len(_dg_custody)==8 and type(_dg_profiles) is tuple and len(_dg_profiles)==7 and _dg_profiles is _dg_custody[7] and dict.get(_dg_namespace,'_DIFFERENTIAL_READERS') is _dg_profiles and all(type(_dg_row) is tuple and len(_dg_row)==8 and _dg_row[0] is _dg_namespace and type(_dg_row[1]) is str and type(_dg_row[2]) is _DifferentialFunctionType and dict.get(_dg_namespace,_dg_row[1]) is _dg_row[2] and _dg_row[2].__code__ is _dg_row[3] and _dg_row[2].__globals__ is _dg_namespace and _dg_row[2].__defaults__ is _dg_row[4] and _dg_row[2].__kwdefaults__ is _dg_row[5] and _dg_row[2].__closure__ is _dg_row[6] and (_dg_row[6] is None or (len(_dg_row[6])==len(_dg_row[7]) and all(_dg_cell.cell_contents is _dg_value for _dg_cell,_dg_value in zip(_dg_row[6],_dg_row[7])))) for _dg_row in _dg_profiles)) else (_ for _ in ()).throw(ValueError('differential_original_G_reader_changed'))))[5] or type(generation) is not int
            or not ((_dg_arguments:=(ack,)),(_dg_keywords:={}),(_dg_namespace:=globals()),(_dg_custody:=(dict.get(_dg_namespace,'_DIFFERENTIAL_STATE_CUSTODY') if (type(_dg_namespace) is dict and frozenset(map(id,map(type,dict.keys(_dg_namespace)))).issubset((id(str),))) else (_ for _ in ()).throw(ValueError('differential_original_G_namespace_changed')))),(_dg_profiles:=_DIFFERENTIAL_READERS),(_dg_profiles[1][2](*_dg_arguments,**_dg_keywords) if (type(_dg_namespace) is dict and frozenset(map(id,map(type,dict.keys(_dg_namespace)))).issubset((id(str),)) and type(_dg_custody) is tuple and len(_dg_custody)==8 and type(_dg_profiles) is tuple and len(_dg_profiles)==7 and _dg_profiles is _dg_custody[7] and dict.get(_dg_namespace,'_DIFFERENTIAL_READERS') is _dg_profiles and all(type(_dg_row) is tuple and len(_dg_row)==8 and _dg_row[0] is _dg_namespace and type(_dg_row[1]) is str and type(_dg_row[2]) is _DifferentialFunctionType and dict.get(_dg_namespace,_dg_row[1]) is _dg_row[2] and _dg_row[2].__code__ is _dg_row[3] and _dg_row[2].__globals__ is _dg_namespace and _dg_row[2].__defaults__ is _dg_row[4] and _dg_row[2].__kwdefaults__ is _dg_row[5] and _dg_row[2].__closure__ is _dg_row[6] and (_dg_row[6] is None or (len(_dg_row[6])==len(_dg_row[7]) and all(_dg_cell.cell_contents is _dg_value for _dg_cell,_dg_value in zip(_dg_row[6],_dg_row[7])))) for _dg_row in _dg_profiles)) else (_ for _ in ()).throw(ValueError('differential_original_G_reader_changed'))))[5]):
        return False
    values = _read_g_fields(ack,_LAYOUTS[_OriginalDifferentialMemberAck])
    return (values['runtime'] is runtime and values['config'] is config
        and values['owner'] is owner and values['key'] == key
        and values['generation'] == generation)


def _capture_original_differential_member_ack(runtime, config, key):
    """Read an ACTUAL registered native G publication; never enrol decoded DATA."""
    from .assessment_publication import _RUN_OWNER_LOCK, AssessmentOwner
    if not ((_dg_arguments:=(key,)),(_dg_keywords:={}),(_dg_namespace:=globals()),(_dg_custody:=(dict.get(_dg_namespace,'_DIFFERENTIAL_STATE_CUSTODY') if (type(_dg_namespace) is dict and frozenset(map(id,map(type,dict.keys(_dg_namespace)))).issubset((id(str),))) else (_ for _ in ()).throw(ValueError('differential_original_G_namespace_changed')))),(_dg_profiles:=_DIFFERENTIAL_READERS),(_dg_profiles[3][2](*_dg_arguments,**_dg_keywords) if (type(_dg_namespace) is dict and frozenset(map(id,map(type,dict.keys(_dg_namespace)))).issubset((id(str),)) and type(_dg_custody) is tuple and len(_dg_custody)==8 and type(_dg_profiles) is tuple and len(_dg_profiles)==7 and _dg_profiles is _dg_custody[7] and dict.get(_dg_namespace,'_DIFFERENTIAL_READERS') is _dg_profiles and all(type(_dg_row) is tuple and len(_dg_row)==8 and _dg_row[0] is _dg_namespace and type(_dg_row[1]) is str and type(_dg_row[2]) is _DifferentialFunctionType and dict.get(_dg_namespace,_dg_row[1]) is _dg_row[2] and _dg_row[2].__code__ is _dg_row[3] and _dg_row[2].__globals__ is _dg_namespace and _dg_row[2].__defaults__ is _dg_row[4] and _dg_row[2].__kwdefaults__ is _dg_row[5] and _dg_row[2].__closure__ is _dg_row[6] and (_dg_row[6] is None or (len(_dg_row[6])==len(_dg_row[7]) and all(_dg_cell.cell_contents is _dg_value for _dg_cell,_dg_value in zip(_dg_row[6],_dg_row[7])))) for _dg_row in _dg_profiles)) else (_ for _ in ()).throw(ValueError('differential_original_G_reader_changed'))))[5]:
        raise ValueError("differential_original_member_occurrence_key")
    registry = runtime._assessment_owners
    with _RUN_OWNER_LOCK, registry.lock, runtime._lock:
        owner = registry.current.get(key)
        committed = registry.primary_publications.get(key)
        if type(owner) is not AssessmentOwner or type(committed) is not _Committed:
            raise ValueError('differential_original_member_ack_unavailable')
        pending = _g_read(committed,'pending')
        ticket = _g_read(pending,'ticket')
        outcome = _g_read(ticket,'outcome')
        entry = _g_read(pending,'entry')
        generation = owner.generation
    # Existing G private registries/type/layout/source and signed ACK are checked
    # BEFORE creating a scoped differential pin; a forged _Committed cannot pass this.
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    if (require_original_completion_or_publication(outcome) is not committed
            or (_g_read(ticket,'failure') is not None or _g_read(ticket,'past') is not None)):
        raise ValueError('differential_original_native_member_ack_unavailable')
    original_commit_payload(committed)
    entry_pin = _entry_pin(entry)
    commit_pin = ((_dg_arguments:=(committed,)),(_dg_keywords:={}),(_dg_namespace:=globals()),(_dg_custody:=(dict.get(_dg_namespace,'_DIFFERENTIAL_STATE_CUSTODY') if (type(_dg_namespace) is dict and frozenset(map(id,map(type,dict.keys(_dg_namespace)))).issubset((id(str),))) else (_ for _ in ()).throw(ValueError('differential_original_G_namespace_changed')))),(_dg_profiles:=_DIFFERENTIAL_READERS),(_dg_profiles[0][2](*_dg_arguments,**_dg_keywords) if (type(_dg_namespace) is dict and frozenset(map(id,map(type,dict.keys(_dg_namespace)))).issubset((id(str),)) and type(_dg_custody) is tuple and len(_dg_custody)==8 and type(_dg_profiles) is tuple and len(_dg_profiles)==7 and _dg_profiles is _dg_custody[7] and dict.get(_dg_namespace,'_DIFFERENTIAL_READERS') is _dg_profiles and all(type(_dg_row) is tuple and len(_dg_row)==8 and _dg_row[0] is _dg_namespace and type(_dg_row[1]) is str and type(_dg_row[2]) is _DifferentialFunctionType and dict.get(_dg_namespace,_dg_row[1]) is _dg_row[2] and _dg_row[2].__code__ is _dg_row[3] and _dg_row[2].__globals__ is _dg_namespace and _dg_row[2].__defaults__ is _dg_row[4] and _dg_row[2].__kwdefaults__ is _dg_row[5] and _dg_row[2].__closure__ is _dg_row[6] and (_dg_row[6] is None or (len(_dg_row[6])==len(_dg_row[7]) and all(_dg_cell.cell_contents is _dg_value for _dg_cell,_dg_value in zip(_dg_row[6],_dg_row[7])))) for _dg_row in _dg_profiles)) else (_ for _ in ()).throw(ValueError('differential_original_G_reader_changed'))))[5]
    ack = _new_private(_OriginalDifferentialMemberAck,runtime,config,key,owner,generation,
                       outcome,ticket,committed,entry,entry_pin,commit_pin)
    names = tuple(name for name in _LAYOUTS[_OriginalDifferentialMemberAck][1] if name != '_pin')
    values = _read_g_fields(ack,_LAYOUTS[_OriginalDifferentialMemberAck])
    # Global custody retains only primitive identities and a weak reference.
    with _LOCK:
        _identity_set(_DIFFERENTIAL_ACKS,ack,tuple(id(values[name]) for name in names))
    if not ((_dg_arguments:=(ack,)),(_dg_keywords:={}),(_dg_namespace:=globals()),(_dg_custody:=(dict.get(_dg_namespace,'_DIFFERENTIAL_STATE_CUSTODY') if (type(_dg_namespace) is dict and frozenset(map(id,map(type,dict.keys(_dg_namespace)))).issubset((id(str),))) else (_ for _ in ()).throw(ValueError('differential_original_G_namespace_changed')))),(_dg_profiles:=_DIFFERENTIAL_READERS),(_dg_profiles[2][2](*_dg_arguments,**_dg_keywords) if (type(_dg_namespace) is dict and frozenset(map(id,map(type,dict.keys(_dg_namespace)))).issubset((id(str),)) and type(_dg_custody) is tuple and len(_dg_custody)==8 and type(_dg_profiles) is tuple and len(_dg_profiles)==7 and _dg_profiles is _dg_custody[7] and dict.get(_dg_namespace,'_DIFFERENTIAL_READERS') is _dg_profiles and all(type(_dg_row) is tuple and len(_dg_row)==8 and _dg_row[0] is _dg_namespace and type(_dg_row[1]) is str and type(_dg_row[2]) is _DifferentialFunctionType and dict.get(_dg_namespace,_dg_row[1]) is _dg_row[2] and _dg_row[2].__code__ is _dg_row[3] and _dg_row[2].__globals__ is _dg_namespace and _dg_row[2].__defaults__ is _dg_row[4] and _dg_row[2].__kwdefaults__ is _dg_row[5] and _dg_row[2].__closure__ is _dg_row[6] and (_dg_row[6] is None or (len(_dg_row[6])==len(_dg_row[7]) and all(_dg_cell.cell_contents is _dg_value for _dg_cell,_dg_value in zip(_dg_row[6],_dg_row[7])))) for _dg_row in _dg_profiles)) else (_ for _ in ()).throw(ValueError('differential_original_G_reader_changed'))))[5]:
        raise ValueError('differential_original_member_ack_changed')
    return ack

_LAYOUTS[_OriginalDifferentialMemberAck] = _capture_g_layout(_OriginalDifferentialMemberAck, tuple(field.name for field in fields(_OriginalDifferentialMemberAck)))
_DEFAULTS[_OriginalDifferentialMemberAck] = tuple(field.default for field in fields(_OriginalDifferentialMemberAck))

# Definition-epoch custody for the distinct original differential family.
_DIFFERENTIAL_STATE_CUSTODY = None


def bind_original_differential_definition(module):
    global _DIFFERENTIAL_STATE_CUSTODY
    from types import ModuleType, FunctionType
    frame = sys._getframe(1)
    if (_DIFFERENTIAL_STATE_CUSTODY is not None or type(module) is not ModuleType
            or module.__name__ != 'core.audit.original_differential_ownership'
            or sys.modules.get(module.__name__) is not module
            or frame.f_code is not module.bind_original_differential.__code__
            or frame.f_globals is not vars(module)):
        raise ValueError('differential_original_definition_custody_epoch')
    namespace = vars(module)
    state = tuple((name, dict.get(namespace, name)) for name in
                  ('_ORIGINAL_RUN', '_ORIGINAL_CODES', '_FUNCTION_PINS', '_ISSUED', '_ACTIVE_DIFFERENTIAL',
                   '_SCOPES', '_OBSERVERS', '_PROMPTS', '_COUNTER_RECEIPTS',
                   '_PROPOSALS', '_WITNESSES', '_PROOFS', '_RESULT_PINS', '_DIFFERENTIAL_IMPLEMENTATION_CLASSES',
                   '_EXECUTIONS', '_EXECUTION_PINS', '_EXECUTOR_STATE', '_RELATION_PRIORS', '_POLICIES', '_BOOKED', '_WITNESS_TYPES', '_G_HELPERS', '_PRIMARY_INPUT_READER', '_MATERIAL_CUSTODY', '_COPY_CACHE_CUSTODY', '_LOCK', '_SEAL'))
    definitions = []
    seen = set()
    pending = [(name, value) for name, value in dict.items(namespace)
               if type(value) is FunctionType and value.__module__ == module.__name__]
    classes = tuple((name, value, tuple(type.__getattribute__(value, '__dict__').items()))
                    for name, value in dict.items(namespace)
                    if type(value) is type and value.__module__ == module.__name__)
    extra_classes = tuple((original_namespace, name, cls,
        tuple(type.__getattribute__(cls, '__dict__').items()))
        for original_namespace, name, cls in namespace['_DIFFERENTIAL_IMPLEMENTATION_CLASSES'])
    for _, _, cls, dictionary in extra_classes:
        pending.extend((None, value) for _, value in dictionary if type(value) is FunctionType)
    for _, cls, dictionary in classes:
        pending.extend((None, value) for _, value in dictionary if type(value) is FunctionType)
    while pending:
        name, function = pending.pop()
        if id(function) in seen:
            continue
        seen.add(id(function))
        closure = function.__closure__
        cells = tuple(cell.cell_contents for cell in closure) if closure is not None else ()
        definitions.append((name, function, function.__code__, function.__globals__,
                            function.__defaults__, function.__kwdefaults__, closure, cells))
        pending.extend((None, value) for value in cells if type(value) is FunctionType)
    definitions = tuple(definitions)
    codes = tuple(dict.items(namespace['_ORIGINAL_CODES']))
    _DIFFERENTIAL_STATE_CUSTODY = (module, namespace, state, definitions, codes, classes, extra_classes, _DIFFERENTIAL_READERS)


def _original_differential_definition_current():
    custody = _DIFFERENTIAL_STATE_CUSTODY
    if type(custody) is not tuple or len(custody) != 8:
        return False
    module, namespace, state, definitions, codes, classes, extra_classes, reader_profiles = custody
    from types import ModuleType, FunctionType
    if (type(module) is not ModuleType or type(namespace) is not dict
            or ModuleType.__getattribute__(module, '__dict__') is not namespace
            or sys.modules.get('core.audit.original_differential_ownership') is not module
            or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
            or any(dict.get(namespace, name) is not value for name, value in state)):
        return False
    if any(type(function) is not FunctionType or name is not None and dict.get(namespace, name) is not function
           or function.__code__ is not code or function.__globals__ is not original_globals
           or function.__defaults__ is not defaults or function.__kwdefaults__ is not keywords
           or function.__closure__ is not closure
           or closure is not None and (len(closure) != len(cells)
                or any(cell.cell_contents is not value for cell, value in zip(closure, cells)))
           for name, function, code, original_globals, defaults, keywords, closure, cells in definitions):
        return False
    for name, cls, original in classes:
        if type(cls) is not type or dict.get(namespace, name) is not cls:
            return False
        dictionary = type.__getattribute__(cls, '__dict__')
        if len(dictionary) != len(original) or any(dictionary.get(key) is not value for key, value in original):
            return False
    for original_namespace, name, cls, original in extra_classes:
        if (type(original_namespace) is not dict or type(cls) is not type
                or dict.get(original_namespace, name) is not cls):
            return False
        dictionary = type.__getattribute__(cls, '__dict__')
        if len(dictionary) != len(original) or any(dictionary.get(key) is not value for key, value in original):
            return False
    caches=dict.get(namespace,'_COPY_CACHE_CUSTODY')
    if type(caches) is not tuple or len(caches)>128:return False
    for row in caches:
        if type(row) is not tuple or len(row)!=4:return False
        cls,mro,cache,expected=row
        if (type(cls) is not type or type(mro) is not tuple
                or type.__getattribute__(cls,'__mro__') is not mro
                or type(cache) is not list or type(expected) is not tuple or len(cache)!=len(expected)
                or any(type(name) is not str for name in expected)
                or type.__getattribute__(cls,'__dict__').get('__slotnames__') is not cache):
            return False
        names=tuple(cache)
        if (len(names)!=len(expected) or any(type(name) is not str for name in names)
                or names!=expected):return False
    current_codes = dict.get(namespace, '_ORIGINAL_CODES')
    return (type(current_codes) is dict and len(current_codes) == len(codes)
            and frozenset(map(id,map(type,dict.keys(current_codes)))).issubset((id(str),))
            and all(dict.get(current_codes, name) is code for name, code in codes))


# Definition-issued original reader endpoints; custody never refreshes at runtime.
_DIFFERENTIAL_READERS = tuple((globals(),name,globals()[name],globals()[name].__code__,
    globals()[name].__defaults__,globals()[name].__kwdefaults__,globals()[name].__closure__,
    tuple(cell.cell_contents for cell in globals()[name].__closure__) if globals()[name].__closure__ is not None else ())
    for name in ('_differential_member_commit_pin', '_original_differential_member_ack_pure', '_original_differential_member_ack_current', '_original_differential_occurrence_key', '_original_differential_member_ack_matches', '_capture_original_differential_member_ack', '_original_differential_definition_current'))


_SCALAR_REFERENCE_BINDINGS = None
_SCALAR_REFERENCE_SEAL_CUSTODY = None


def _original_scalar_reference_endpoint(name):
    if (_ORIGINAL_SCALAR_REFERENCE_GETTER[0] is not _original_scalar_reference_endpoint
            or _original_scalar_reference_endpoint.__code__ is not _ORIGINAL_SCALAR_REFERENCE_GETTER[1]
            or _original_scalar_reference_endpoint.__globals__ is not _ORIGINAL_SCALAR_REFERENCE_GETTER[2]
            or type(name) is not str or _SCALAR_REFERENCE_BINDINGS is None):
        raise ValueError('ordinary_G_scalar_reference_getter_changed')
    original=_SCALAR_REFERENCE_SEAL_CUSTODY
    if type(original) is not tuple or len(original)!=2:
        raise ValueError('ordinary_G_scalar_reference_cold_seal_unavailable')
    namespace,custody=original
    if (type(namespace) is not dict or any(type(key) is not str for key in dict.keys(namespace))
            or type(custody) is not tuple or len(custody)!=3
            or dict.get(namespace,'_REFERENCE_SEAL_CUSTODY') is not custody):
        raise ValueError('ordinary_G_scalar_reference_cold_seal_changed')
    sealed,items,_=custody
    if (type(sealed) is not dict or type(items) is not tuple
            or dict.get(namespace,'_REFERENCE_SEAL') is not sealed
            or len(sealed)!=len(items)
            or any(type(key) is not str for key in dict.keys(sealed))
            or any(dict.get(sealed,key) is not value for key,value in items)):
        raise ValueError('ordinary_G_scalar_reference_operational_slot_changed')
    for original_name,binding in _SCALAR_REFERENCE_BINDINGS:
        if original_name==name:
            if not _original_scalar_function_binding_current(binding,None):
                raise ValueError('ordinary_G_scalar_reference_endpoint_changed')
            return binding[2]
    raise ValueError('ordinary_G_scalar_reference_endpoint_unknown')


_ORIGINAL_SCALAR_REFERENCE_GETTER=(_original_scalar_reference_endpoint,
    _original_scalar_reference_endpoint.__code__,_original_scalar_reference_endpoint.__globals__)
