"""Original source-panel custody and explicit aggregate G processing family.

Actual member evidence and the original decision enter aggregate processing;
the maintained signed whole-entry G writer remains the durable ACK issuer.
No dictionary field, exported receipt constructor or copied outcome admits a
member.  All admission endpoints bind maintained original caller code.
"""
from __future__ import annotations

from core.schema_constants import AuditStatus as _AuditStatus
_AUDIT_STATUS_CLEAN = _AuditStatus.CLEAN.value
_AUDIT_STATUS_DARK = _AuditStatus.DARK.value
_AUDIT_STATUS_DORMANT = _AuditStatus.DORMANT.value
_AUDIT_STATUS_ERROR = _AuditStatus.ERROR.value
_AUDIT_STATUS_FINDING = _AuditStatus.FINDING.value
_AUDIT_STATUS_SUSPICIOUS = _AuditStatus.SUSPICIOUS.value


import sys
from threading import RLock
from contextvars import ContextVar
from types import CodeType, FunctionType, GetSetDescriptorType, MemberDescriptorType
from weakref import ref
from collections import deque
from typing import TYPE_CHECKING

if TYPE_CHECKING is True:
    from collections.abc import Callable
    from threading import Condition
    from types import FrameType
    from typing import Protocol
    from weakref import ReferenceType
    from _thread import RLock as _RLockType

    class _FrameGetter(Protocol):
        def __call__(self, depth: int = 0) -> FrameType: ...

    _RawCleanupMap = dict[object, object]
    _ExceptionGetter = Callable[[], BaseException | None]
    _ProtectedTypes = tuple[type[BaseException], ...]
    _PhysicalCleanup = tuple[
        _RLockType, _RawCleanupMap, _RawCleanupMap, _RawCleanupMap,
        _RawCleanupMap, _RawCleanupMap, _RawCleanupMap, _RawCleanupMap,
        type[_RLockType], tuple[CodeType, CodeType],
    ]
    _WorkerContextCleanup = tuple[type, GetSetDescriptorType, CodeType, dict[str, object]]
    _FailedStartCleanup = tuple[
        Callable[[GetSetDescriptorType, object, type], object],
        type, GetSetDescriptorType, CodeType, type, GetSetDescriptorType,
        type[Condition], GetSetDescriptorType, type[_RLockType],
        Callable[[object], ReferenceType[object]], _WorkerContextCleanup | None,
    ]
    _PanelTaskCleanup = tuple[
        _RLockType, _RawCleanupMap, _RawCleanupMap, ContextVar[object | None],
        _FrameGetter, _ExceptionGetter, tuple[CodeType, ...], dict[object, object],
        type, _ProtectedTypes, _PhysicalCleanup, _FailedStartCleanup,
    ]
    _PanelDispatchCleanup = tuple[
        _RLockType, _RawCleanupMap, _RawCleanupMap, _ExceptionGetter,
        _ProtectedTypes, _PhysicalCleanup, type[BaseException],
    ]

_LOCK = RLock()
_SESSIONS = {}  # type: dict[int, tuple[object, ...]]
_MEMBERS = {}  # type: dict[int, tuple[object, ...]]
_ROWS = {}  # type: dict[int, tuple[object, ...]]
_DECISIONS = {}  # type: dict[int, tuple[object, ...]]
_AGGREGATES = {}  # type: dict[int, tuple[object, ...]]
_PARTICIPANTS = {}  # type: dict[int, tuple[object, ...]]
_SESSION_PINS = {}  # type: dict[int, tuple[object, ...]]
_MEMBER_PINS = {}  # type: dict[int, tuple[object, ...]]
_DECISION_PINS = {}  # type: dict[int, tuple[object, ...]]
_AGGREGATE_PINS = {}  # type: dict[int, tuple[object, ...]]
_FACTORY_SELECTIONS = {}  # type: dict[int, tuple[object, ...]]
_FACTORY_WEAK_PENDING = deque(maxlen=8192)  # type: deque[tuple[int, ref[object]]]
_BOOTSTRAP_WEAK_PENDING = deque(maxlen=8192)  # type: deque[tuple[int, ref[object]]]
_SC_BOOTSTRAPS = {}  # type: dict[int, tuple[object, ...]]
_HANDLE_SETS = {}  # type: dict[int, tuple[object, ...]]
_HANDLE_PINS = {}  # type: dict[int, tuple[object, ...]]
_ADAPTER_PINS = {}  # type: dict[int, tuple[object, ...]]
_SC_CODES = None
_SC_CONFIG_LAYOUT = None
_SC_ADAPTER_CUSTODY = None
_REPLACEMENT_BINDINGS = None
_REPLACEMENT_RESULT_CUSTODY = None
_FORCED_RESTORATIONS = {}  # type: dict[int, tuple[object, ...]]
_FORCED_RESTORATION_PINS = {}  # type: dict[int, tuple[object, ...]]
_STATE_WRITERS = ()
_CODES = None
_LAYOUTS = {}  # type: dict[type[object], tuple[object, ...]]
_WORKER = ContextVar("original_source_panel_worker", default=None)


def seal_original_panel_producers():
    global _CODES, _STATE_WRITERS, _SC_CODES, _SC_CONFIG_LAYOUT, _SC_ADAPTER_CUSTODY, _REPLACEMENT_BINDINGS, _REPLACEMENT_RESULT_CUSTODY, _LIFETIME_CUSTODY, _LIFETIME_WRITERS, _PANEL_REPORT_CUSTODY
    module = sys.modules.get('core.audit.orchestrator')
    caller = sys._getframe(1)
    if (module is None or caller.f_globals is not vars(module)
            or caller.f_code.co_name != '<module>' or _CODES is not None):
        raise ValueError('original_panel_registration_not_original_module')
    if _CODES is None:
        from . import orchestrator, multi_review, ordinary_primary_native as native, knowledge_resume_normal as normal
        from core.llm.multi_model import dispatch
        outer = orchestrator._multi_pass_review.__code__
        adapted = tuple(c for c in outer.co_consts
                        if type(c) is CodeType and c.co_name == 'adapted_review_fn')
        factory = multi_review.build_task_factory.__code__
        task = tuple(c for c in factory.co_consts
                     if type(c) is CodeType and c.co_name == 'task')
        from .knowledge_runtime import AuditKnowledgeRuntime
        runtime = tuple(c for c in AuditKnowledgeRuntime.wrap_review.__code__.co_consts
                        if type(c) is CodeType and c.co_name == 'review')
        from core.coverage.ordinary_commit import (
        _capture_g_layout, _SHARED_DICTIONARY_DESCRIPTOR, _ABSENT as original_map_absent)
        from .assessment_publication import AssessmentOwner, AssessmentOwners
        from .attempt_reservations import AttemptReservations
        from core.llm.client import LLMClient
        from core.llm.multi_model.types import MultiModelResult
        for cls, names in (
            (AssessmentOwner, ('registry','occurrence','generation','pass_id','attempt_id',
                'config','target_root','out_dir','primary_input_required')),
            (AssessmentOwners, ('current','active','primary_publications')),
            (orchestrator.OrchestratorConfig, ('_assessment_publication_owners',
                '_verdicts_finalized','llm_budget_client','review_passes','models','multi_model',
                'adversarial','profile','review_fns_by_model','unit_model_call_limit','study_job_call_limit')),
            (AuditKnowledgeRuntime, ('_assessment_owners','_closed','_accounting_config','_unknown_calls','_policy')),
            (AttemptReservations, ('_rows','_lock','gap')),
            (LLMClient, ('_attempt_reservation_store',)),
            (MultiModelResult, ('items','correlation')),
            (multi_review.AuditModelHandle, ('model_name','real_model','slot'))):
            _LAYOUTS[cls] = _capture_g_layout(cls, names)
        method_rows = []
        from core.llm.multi_model.adapters import BaseVerdictAdapter
        for cls,names in ((multi_review.OriginalSelfConsistencyAdapter,('__init__','__post_init__','correlate')),
                (multi_review.AuditVerdictAdapter,('__init__','item_id','normalize_verdict','select_primary','extract_analysis_record','merge')),
                (BaseVerdictAdapter,('merge','correlate')),
                (multi_review.AuditModelHandle,('__init__',))):
            namespace = type.__getattribute__(cls,'__dict__')
            for name in names:
                fn = namespace[name]
                if type(fn) is not FunctionType:
                    raise ValueError('original_panel_self_consistency_adapter_definition')
                keywords = fn.__kwdefaults__
                if keywords is not None and (type(keywords) is not dict or len(keywords) > 8
                        or any(type(key) is not str or (value is not None and type(value) is not bool)
                            for key,value in dict.items(keywords))):
                    raise ValueError('original_panel_self_consistency_constructor_keywords')
                keyword_pin = None if keywords is None else tuple(dict.items(keywords))
                if fn.__defaults__ is not None and (type(fn.__defaults__) is not tuple
                        or any(value is not None and type(value) not in (str,bool,int) for value in fn.__defaults__)):
                    raise ValueError('original_panel_self_consistency_adapter_definition')
                method_rows.append((cls,name,fn,fn.__code__,fn.__globals__,fn.__defaults__,keywords,keyword_pin,type(cls)))
        from core.llm.multi_model import adapters
        aliases = ((vars(multi_review),'OriginalSelfConsistencyAdapter',multi_review.OriginalSelfConsistencyAdapter),
            (vars(multi_review),'AuditVerdictAdapter',multi_review.AuditVerdictAdapter),
            (vars(multi_review),'AuditModelHandle',multi_review.AuditModelHandle),
            (vars(multi_review),'BaseVerdictAdapter',BaseVerdictAdapter),
            (vars(adapters),'BaseVerdictAdapter',BaseVerdictAdapter))
        aliases = tuple((*row,type(row[2])) for row in aliases)
        lookup_rows = []
        names = ('__init__','__post_init__','item_id','normalize_verdict','select_primary',
            'extract_analysis_record','merge','correlate','__eq__','__hash__','__getattribute__',
            '__getattr__','__del__','__new__','__setattr__','__delattr__',
            '_scorecard','_priors_by_class','_source_model')
        for cls in type.__getattribute__(multi_review.OriginalSelfConsistencyAdapter,'__mro__'):
            namespace = type.__getattribute__(cls,'__dict__')
            lookup_rows.append((cls,type.__getattribute__(cls,'__mro__'),
                tuple((name,name in namespace,namespace.get(name)) for name in names),type(cls)))
        dictionary_owner = None
        for base in type.__getattribute__(multi_review.OriginalSelfConsistencyAdapter,'__mro__'):
            dictionary = type.__getattribute__(base,'__dict__').get('__dict__')
            if (type(dictionary) is GetSetDescriptorType
                    and (dictionary.__objclass__ is base
                         or (dictionary is _SHARED_DICTIONARY_DESCRIPTOR
                             and dictionary.__objclass__ is object
                             and dictionary.__name__ == '__dict__'))):
                dictionary_owner = (base,dictionary)
                break
        if dictionary_owner is None:
            raise ValueError('original_panel_adapter_original_dictionary_unavailable')
        cls = multi_review.OriginalSelfConsistencyAdapter
        model_slot = type.__getattribute__(cls,'__dict__').get('_source_model')
        if type(model_slot) is not MemberDescriptorType or model_slot.__objclass__ is not cls:
            raise ValueError('original_panel_adapter_model_slot_unavailable')
        meta_names = ('__call__','__getattribute__','__getattr__','__new__','__init__')
        meta_rows = []
        for meta in (type(cls),type(multi_review.AuditModelHandle)):
            namespace = type.__getattribute__(meta,'__dict__')
            meta_rows.append((meta,type.__getattribute__(meta,'__mro__'),
                tuple((name,name in namespace,namespace.get(name)) for name in meta_names)))
        _SC_ADAPTER_CUSTODY = ((cls,type.__getattribute__(cls,'__mro__'),model_slot,type(cls)),
            tuple(method_rows),vars(multi_review),_LAYOUTS[multi_review.AuditModelHandle],
            (aliases,tuple(lookup_rows),tuple(meta_rows)),(*dictionary_owner,type(dictionary_owner[0])))
        _SC_CONFIG_LAYOUT = _capture_g_layout(orchestrator.OrchestratorConfig,
            ('review_passes','models','multi_model','adversarial','profile','review_fns_by_model','llm_budget_client'))
        _SC_CODES = (native.bind_original_review_producer.__code__,normal.initialize_original_normal_runtime.__code__,
            multi_review.run_audit_multi_review.__code__,multi_review.run_self_consistency.__code__)
        _CODES = (outer, adapted, task, dispatch.run_multi_model.__code__, runtime,
                  orchestrator._outcome_to_panel_result.__code__,
                  (AuditKnowledgeRuntime.close.__code__, *(c for c in AuditKnowledgeRuntime.close.__code__.co_consts
                    if type(c) is CodeType and c.co_name == 'retire_panel_metadata')))
    _bind_original_invoice_capture()
    _STATE_WRITERS = tuple(function.__code__ for function in (
        begin_original_member, original_panel_member_owner,
        remember_original_panel_observation, capture_original_member_return,
        bind_original_member_dict, bind_original_task_copy,
        capture_original_panel_decision, retire_original_panel_epoch,
        original_panel_replacement_attempt, original_panel_replacement_failure))
    from . import ordinary_primary_publication as g
    from . import ordinary_generation_transition as generations
    generations.seal_original_panel_replacement_producers((begin_original_panel,
        original_panel_replacement_current,bind_original_panel_outcome,original_panel_accounting_packet))
    _REPLACEMENT_BINDINGS=tuple((vars(generations),name,fn,fn.__code__,fn.__defaults__,fn.__kwdefaults__)
        for name in ('capture_original_panel_replacement','original_panel_replacement_generation_current',
                     'project_original_panel_replacement','original_panel_replacement_accounting','_source','original_panel_replacement_material')
        for fn in (vars(generations)[name],))
    from dataclasses import fields as original_fields
    force_class=orchestrator._InitialReviewReplacement
    result_class=orchestrator.OrchestratorResult
    tally=orchestrator._tally_outcome_unlocked
    _REPLACEMENT_RESULT_CUSTODY=(
        _capture_g_layout(force_class,tuple(field.name for field in original_fields(force_class))),
        type.__getattribute__(force_class,'__dict__')['__dict__'],
        _capture_g_layout(result_class,tuple(field.name for field in original_fields(result_class))),
        type.__getattribute__(result_class,'__dict__')['__dict__'],
        (vars(orchestrator),'_tally_outcome_unlocked',tally,tally.__code__,tally.__defaults__,tally.__kwdefaults__),
        orchestrator._initial_review_replacement,
        _capture_g_layout(orchestrator.OrchestratorConfig,('_verdicts_finalized',)),
        _capture_g_layout(generations._Generation,tuple(field.name for field in original_fields(generations._Generation))),
        _capture_g_layout(generations._Projection,tuple(field.name for field in original_fields(generations._Projection))),
        _capture_g_layout(generations._SealedData,tuple(field.name for field in original_fields(generations._SealedData))),
        orchestrator._restore_initial_review_replacement.__code__,_FORCED_RESTORATIONS,
        _FORCED_RESTORATION_PINS,(vars(g),"original_processing_return",g.original_processing_return,
            g.original_processing_return.__code__,g.original_processing_return.__defaults__,
            g.original_processing_return.__kwdefaults__),
        (orchestrator._LockedOutcomes,_capture_g_layout(orchestrator._LockedOutcomes,('_data','_lock')),
            __import__('_thread').LockType,vars(orchestrator),
            publish_original_panel_replacement.__code__,restore_original_panel_replacement.__code__,original_map_absent))
    from contextvars import Context
    from concurrent.futures._base import Future
    from concurrent.futures.thread import _WorkItem,ThreadPoolExecutor
    from threading import Condition,Event
    from types import BuiltinMethodType, CellType
    from .knowledge_runtime import _IssuedUnitLease,_OwnedUnitLease
    from core.coverage.ordinary_commit import _read_g_fields as original_runtime_fields
    from .knowledge_requests import KnowledgeOrigin
    from .refutation_source import SourceIdentity,capture_source_identity
    runtime_names=_LAYOUTS[AuditKnowledgeRuntime][1]
    _LAYOUTS[AuditKnowledgeRuntime]=_capture_g_layout(AuditKnowledgeRuntime,(*runtime_names,
        '_unit_invocation','_unit_lease','_issued_unit_leases','_issued_unit_pins','_foundation_namespace','deadline'))
    for cls,names in ((KnowledgeOrigin,('pass_id','file','function','line_start','line_end','source_identity')),
            (SourceIdentity,('sha256','version'))):
        _LAYOUTS[cls]=_capture_g_layout(cls,names)
    def source_binding(function):
        return (function.__globals__,function.__name__,function,function.__code__,
                function.__defaults__,function.__kwdefaults__)
    from .assessment_record import append_original_panel_history
    # Private original issuance, not another exported DATA consistency table.
    # No caller receives these dictionaries; reads cannot enroll a row.
    class ReportBindingState:
        __slots__=('__weakref__',)
    state=ReportBindingState()
    private_choices={};private_exports={}
    private_anchors=(private_choices,private_exports)
    state_pointer=ref(state)
    original_lock=_LOCK
    choice_issuers=tuple((function,function.__code__,function.__globals__,
        function.__defaults__,function.__kwdefaults__) for function in (
            record_original_panel_adoption,record_original_caller_panel_adoption,
            record_original_panel_restoration,capture_original_panel_report))
    export_issuer=(capture_original_panel_report,capture_original_panel_report.__code__,
        capture_original_panel_report.__globals__,capture_original_panel_report.__defaults__,
        capture_original_panel_report.__kwdefaults__)
    def binding_access(action,row,closed=None):
        if type(action) is not str or action not in ('issue-choice','read-choice','issue-export','read-export'):
            raise ValueError('original_panel_binding_operation')
        if (state_pointer() is not state or type(state) is not ReportBindingState
                or private_anchors[0] is not private_choices or private_anchors[1] is not private_exports
                or type(private_choices) is not dict or type(private_exports) is not dict
                or len(private_choices)>4096 or len(private_exports)>4096):
            raise ValueError('original_panel_binding_private_custody_changed')
        frame=sys._getframe(1)
        if action=='issue-choice':
            matched=next((binding for binding in choice_issuers if frame.f_code is binding[1]
                and frame.f_globals is binding[2]),None)
            if (matched is None or matched[0].__code__ is not matched[1]
                    or matched[0].__globals__ is not matched[2]
                    or matched[0].__defaults__ is not matched[3]
                    or matched[0].__kwdefaults__ is not matched[4]
                    or frame.f_locals.get('row') is not row
                    or frame.f_locals.get('publication_binding') is not closed):
                raise ValueError('original_panel_binding_not_actual_adoption_or_restoration')
            if (type(row) is not tuple or len(row)!=7
                    or type(row[0]) is not ref or type(row[1]) is not ref
                    or row[0]() is not frame.f_locals.get('result')
                    or row[1]() is not frame.f_locals.get('outcome',frame.f_locals.get('replacement'))
                    or type(row[2]) is not tuple or len(row[2])!=3
                    or type(row[2][0]) is not str or type(row[2][1]) is not str or type(row[2][2]) is not int
                    or (closed is not None and (type(closed) is not tuple or len(closed)!=2
                        or type(closed[0]) is not str or len(closed[0])!=32
                        or type(closed[1]) is not str or len(closed[1])!=64
                        or any(char not in '0123456789abcdef' for part in closed for char in part)))
                    or row[6] is not closed):
                raise ValueError('original_panel_binding_original_choice_shape')
            key=(id(row[0]()),*row[2])
            removed=[]
            with original_lock:
                for identity,receipt in tuple(dict.items(private_choices)):
                    if receipt[0][0]() is None or receipt[0][1]() is None:
                        removed.append(dict.pop(private_choices,identity))
                if len(private_choices)>=4096 and key not in private_choices:
                    raise ValueError('original_panel_binding_choice_bound')
                old=dict.get(private_choices,key)
                receipt=None if closed is None else (row,closed,object())
                if receipt is None:dict.pop(private_choices,key,None)
                else:dict.__setitem__(private_choices,key,receipt)
            removed.clear();del old
            return receipt
        if action=='read-choice':
            if (type(row) is not tuple or len(row)!=7 or type(row[0]) is not ref
                    or type(row[1]) is not ref or row[0]() is None or row[1]() is None
                    or type(row[2]) is not tuple or len(row[2])!=3
                    or type(row[2][0]) is not str or type(row[2][1]) is not str or type(row[2][2]) is not int):return None
            key=(id(row[0]()),*row[2])
            with original_lock:receipt=dict.get(private_choices,key)
            return receipt if receipt is not None and receipt[0] is row and receipt[1] is row[6] else None
        if action=='issue-export':
            if (frame.f_code is not export_issuer[1] or frame.f_globals is not export_issuer[2]
                    or export_issuer[0].__code__ is not export_issuer[1]
                    or export_issuer[0].__globals__ is not export_issuer[2]
                    or export_issuer[0].__defaults__ is not export_issuer[3]
                    or export_issuer[0].__kwdefaults__ is not export_issuer[4]
                    or frame.f_locals.get('export') is not row
                    or frame.f_locals.get('closed_rows') is not closed
                    or type(row) is not tuple or len(row)!=6 or type(row[0]) is not ref
                    or row[0]() is not frame.f_locals.get('carrier') or row[4] is not closed):
                raise ValueError('original_panel_binding_not_actual_capture')
            removed=[]
            with original_lock:
                for identity,receipt in tuple(dict.items(private_exports)):
                    if receipt[0][0]() is None:removed.append(dict.pop(private_exports,identity))
                if len(private_exports)>=4096:raise ValueError('original_panel_binding_export_bound')
                receipt=(row,closed,object())
                dict.__setitem__(private_exports,id(row[0]()),receipt)
            removed.clear()
            return receipt
        if (type(row) is not tuple or len(row)!=6 or type(row[0]) is not ref or row[0]() is None):return None
        with original_lock:receipt=dict.get(private_exports,id(row[0]()))
        # The real carrier identifies its original capture. A DATA cache copy
        # cannot replace that independently issued immutable export record.
        return receipt if receipt is not None and receipt[0][0]() is row[0]() else None
    access_cells=binding_access.__closure__
    # Weak identity anchors reject replaced cells without publishing a mutable
    # ledger alias in module state. The original closure keeps state alive.
    access_binding=(binding_access,binding_access.__code__,binding_access.__globals__,
        binding_access.__defaults__,binding_access.__kwdefaults__,access_cells,
        tuple(id(cell.cell_contents) for cell in access_cells),state_pointer)
    _PANEL_REPORT_CUSTODY=(capture_original_member_return.__code__,g._PROCESSOR_CODE,
        restore_original_panel_replacement.__code__,orchestrator._run_audit_body.__code__,
        None,vars(orchestrator),source_binding(append_original_panel_history),ref,_RecordedPanelExport,_PANEL_REPORT_PUBLICATION_PINS,access_binding)
    config_names=_LAYOUTS[orchestrator.OrchestratorConfig][1]
    _LAYOUTS[orchestrator.OrchestratorConfig]=_capture_g_layout(orchestrator.OrchestratorConfig,
        (*config_names,'out_dir'))
    unit_reader=AuditKnowledgeRuntime._resume_original_issued_unit
    unit_codes=tuple(code for code in AuditKnowledgeRuntime.wrap_unit.__code__.co_consts
        if type(code) is CodeType and code.co_name=='unit')
    cleanup=(_LOCK,_SUBMISSIONS,_SUBMISSION_PINS,_SUBMISSION_CONTEXT,
        sys._getframe,sys.exception,task,vars(multi_review),_OriginalPanelSubmission,
        (__import__('core.llm.budget_errors',fromlist=['LLMBudgetExceededError']).LLMBudgetExceededError,
         __import__('core.llm.budget_errors',fromlist=['LLMCallAdmissionRefused']).LLMCallAdmissionRefused))
    event_rows=tuple((Event,name,fn,fn.__code__,fn.__defaults__,fn.__kwdefaults__)
        for name in ('is_set',) for fn in (vars(Event)[name],))
    aliases=((vars(dispatch),'ThreadPoolExecutor',ThreadPoolExecutor),
        (vars(__import__('concurrent.futures.thread',fromlist=['_WorkItem'])),'_WorkItem',_WorkItem),
        (vars(__import__('concurrent.futures._base',fromlist=['Future'])),'Future',Future))
    # Python 3.14 inserts the original WorkerContext.run Python frame and
    # stores an immutable (fn,args,kwargs) task triple on each WorkItem.
    # Capture that ABI at definition time; never accept an arbitrary wrapper.
    thread_namespace=vars(__import__('concurrent.futures.thread',fromlist=['_WorkItem']))
    worker_class=dict.get(thread_namespace,'WorkerContext')
    worker_custody=None
    workitem_names=('future','fn','args','kwargs')
    worker_methods=()
    if worker_class is not None:
        if type(worker_class) is not type:
            raise ValueError('original_panel_worker_context_abi')
        worker_dictionary=type.__getattribute__(worker_class,'__dict__')
        prepare=worker_dictionary.get('prepare')
        executor_prepare=type.__getattribute__(ThreadPoolExecutor,'__dict__').get('prepare_context')
        if type(prepare) is not classmethod or type(executor_prepare) is not classmethod:
            raise ValueError('original_panel_worker_context_abi')
        prepare_rows=tuple((cls,name,descriptor,descriptor.__func__,descriptor.__func__.__code__,
                descriptor.__func__.__defaults__,descriptor.__func__.__kwdefaults__,
                descriptor.__func__.__globals__,
                _snapshot(descriptor.__func__.__kwdefaults__) if descriptor.__func__.__kwdefaults__ is not None else None)
            for cls,name,descriptor in ((worker_class,'prepare',prepare),
                (ThreadPoolExecutor,'prepare_context',executor_prepare)))
        creates=tuple(code for code in prepare.__func__.__code__.co_consts
            if type(code) is CodeType and code.co_name=='create_context')
        resolves=tuple(code for code in prepare.__func__.__code__.co_consts
            if type(code) is CodeType and code.co_name=='resolve_task')
        run=worker_dictionary.get('run')
        constructor=type.__getattribute__(_WorkItem,'__dict__').get('__init__')
        if (type(run) is not FunctionType or len(creates)!=1 or len(resolves)!=1
                or type(constructor) is not FunctionType
                or constructor.__code__.co_varnames[:3]!=('self','future','task')):
            raise ValueError('original_panel_worker_context_abi')
        worker_custody=(worker_class,_capture_g_layout(worker_class,('initializer','initargs')),
            run.__code__,run.__globals__,prepare_rows,creates[0],resolves[0],
            _capture_g_layout(ThreadPoolExecutor,('_create_worker_context','_resolve_work_item_task')),
            thread_namespace,CellType)
        workitem_names=('future','task')
        worker_methods=((worker_class,('__init__','initialize','finalize','run')),)
        aliases=(*aliases,(thread_namespace,'WorkerContext',worker_class))
    method_rows=tuple((cls,name,fn,fn.__code__,fn.__defaults__,fn.__kwdefaults__,fn.__globals__,
        _snapshot(fn.__kwdefaults__) if fn.__kwdefaults__ is not None else None)
        for cls,method_names in (((ThreadPoolExecutor,('__init__','submit','_adjust_thread_count','shutdown')),
            (_WorkItem,('__init__','run')),(Future,('__init__','set_running_or_notify_cancel','set_result','set_exception','cancel','done','add_done_callback','_invoke_callbacks')))+worker_methods)
        for name in method_names for fn in (vars(cls)[name],))
    class_layouts=tuple(_capture_g_layout(cls,()) for cls in
        ((ThreadPoolExecutor,_WorkItem,Future,_OriginalPanelSubmission,_OriginalPanelClaim,_RecordedPanelExport)
         +((worker_class,)if worker_custody is not None else ())))
    aliases=(*aliases,(globals(),'_OriginalPanelSubmission',_OriginalPanelSubmission),
        (globals(),'_OriginalPanelClaim',_OriginalPanelClaim),
        (globals(),'_RecordedPanelExport',_RecordedPanelExport),
        (globals(),'_PANEL_REPORT_CUSTODY',_PANEL_REPORT_CUSTODY))
    physical_cleanup=(_LOCK,_DISPATCH_LIFETIMES,_DISPATCH_LIFETIME_PINS,
        _SUBMISSIONS,_SUBMISSION_PINS,_QUIESCENT_SUBMISSIONS,_QUIESCENT_SESSIONS,
        _LIFETIME_BY_OCCURRENCE,type(_LOCK),(Future.set_result.__code__,Future.set_exception.__code__))
    failed_start_cleanup=(GetSetDescriptorType.__get__,_WorkItem,
        type.__getattribute__(_WorkItem,'__dict__')['__dict__'],_WorkItem.run.__code__,
        Future,type.__getattribute__(Future,'__dict__')['__dict__'],
        Condition,type.__getattribute__(Condition,'__dict__')['__dict__'],type(_LOCK),ref,
        (worker_custody[0],worker_custody[1][3],worker_custody[2],worker_custody[3])
        if worker_custody is not None else None)
    cleanup=(*cleanup,physical_cleanup,failed_start_cleanup)
    from .original_study_failure_data import _RequiredStudySourceFailure as dispatch_private_source
    dispatch_cleanup=(_LOCK,_DISPATCH_LIFETIMES,_DISPATCH_LIFETIME_PINS,sys.exception,
        (__import__('core.llm.budget_errors',fromlist=['LLMBudgetExceededError']).LLMBudgetExceededError,
         __import__('core.llm.budget_errors',fromlist=['LLMCallAdmissionRefused']).LLMCallAdmissionRefused),physical_cleanup,dispatch_private_source)
    _LIFETIME_CUSTODY=(dispatch._dispatch_parallel.__code__,Context,Context.get,Context.run,
        _capture_g_layout(_WorkItem,workitem_names),
        _capture_g_layout(Future,('_condition','_state')),
        _capture_g_layout(_IssuedUnitLease,('lease','runtime','namespace','registry','entry_owner','entry_generation','retired')),
        _capture_g_layout(_OwnedUnitLease,('key','closed')),
        (AuditKnowledgeRuntime,unit_reader,unit_reader.__code__,unit_reader.__defaults__,unit_reader.__kwdefaults__,unit_reader.__globals__),
        source_binding(orchestrator._raw_ihv_review_source),source_binding(capture_source_identity),
        vars(multi_review),BuiltinMethodType,_WorkItem.run.__code__,
        (Future,_capture_g_layout(Condition,('_lock',)),type(_LOCK),type.__getattribute__(Future,'__dict__')['__dict__']),
        unit_codes,_capture_g_layout(Event,('_flag',)),event_rows,
        multi_review.build_task_factory.__code__,cleanup,begin_original_panel.__code__,
        begin_original_member.__code__,(aliases,method_rows,class_layouts,worker_custody),dispatch_cleanup,
        orchestrator._supersede_prior_outcome.__code__,orchestrator.review_one_function.__code__,
        (Future._invoke_callbacks.__code__,(Future.set_result.__code__,Future.set_exception.__code__),
         _WorkItem.run.__code__,Future.add_done_callback,None,ref),physical_cleanup,
        before_original_panel_lifetime.__code__,claim_original_panel_slot.__code__,
        (__import__('_thread').LockType,__import__('_thread').allocate_lock,
         __import__('_thread').LockType.acquire,__import__('_thread').LockType.release),
        (_EARLY_PANEL_TERMINALS,type(_EARLY_PANEL_TERMINALS).append,type(_EARLY_PANEL_TERMINALS).popleft),
        (_WORKITEM_WEAK_RETIREMENTS,type(_WORKITEM_WEAK_RETIREMENTS).append,
         type(_WORKITEM_WEAK_RETIREMENTS).popleft,ref),
        (_capture_g_layout(AuditKnowledgeRuntime,('_accounting_config',)),
         source_binding(original_runtime_fields)))
    _LIFETIME_WRITERS=tuple(function.__code__ for function in
        (bind_original_panel_future,start_original_panel_task,original_panel_task_quiescent))
    g.seal_original_panel_ticket_producer(bind_original_panel_outcome)
    g.register_original_panel_readers()
    return _CODES


def _bound(name):
    # Function retrieval is not an issuer; enrolled producers retain their
    # actual caller-frame checks. No wrapper frame is inserted around them.
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    return _PANEL_LOOKUP_BINDING[2](name)


def _codes():
    if _CODES is None:
        raise ValueError('original_panel_producers_not_registered')
    return _CODES


def _caller(allowed):
    return sys._getframe(2).f_code in allowed


def _require(condition, reason):
    if not condition:
        from .knowledge_calls import KnowledgeCallRefused
        raise KnowledgeCallRefused('original_panel_' + reason)


def _idlookup(registry, identity):
    if type(registry) is not dict or len(registry) > 8192:
        raise ValueError('original_panel_identity_registry')
    if any(type(key) is not int for key in dict.keys(registry)):
        raise ValueError('original_panel_identity_registry_keys')
    row = dict.get(registry, identity)
    if row is not None and (type(row) is not tuple or not 2 <= len(row) <= 11):
        raise ValueError('original_panel_identity_registry_row')
    return row


def _owned_decision(key):
    row = _idlookup(_DECISIONS,id(key))
    pin = _idlookup(_DECISION_PINS,id(key))
    if row is None and pin is None:
        return None
    if (row is None or len(row) != 7 or row[0] is not key
            or type(row[6]) is not tuple or len(row[6])!=4 or row[6][0] is not row[1]
            or type(row[6][1]) is not tuple or not 2<=len(row[6][1])<=16
            or type(row[6][2]) is not int or row[6][3] is not True
            or pin is None or len(pin) != 2 or pin[0] is not key or pin[1] is not row):
        raise ValueError('original_panel_decision_custody_changed')
    return row


def _owned_aggregate(key):
    row = _idlookup(_AGGREGATES,id(key))
    pin = _idlookup(_AGGREGATE_PINS,id(key))
    if row is None and pin is None:
        return None
    if (row is None or len(row) != 5 or row[0] is not key
            or pin is None or len(pin) != 2 or pin[0] is not key or pin[1] is not row):
        raise ValueError('original_panel_aggregate_custody_changed')
    return row


_SESSION_NAMES = ('runtime','config','ctx','handles','owner','origin','epoch',
    'selected','client','store','store_lock','owner_pin','unit_policy')
_SESSION_KEYS = (*_SESSION_NAMES,'members','closed','sealed','decision')
_MEMBER_BASE = ('session','model','context','handle','dispatch_key','slot')
_MEMBER_ALLOWED = frozenset((*_MEMBER_BASE,'owner','outcome','receipt','evidence',
    'material','row','copied','observation','invoices','billing','row_pin','copy_pin',
    'replacement_declaration','replacement_error'))


def _plain_fields(value, allowed):
    if type(value) is not dict or len(value) > len(allowed):
        raise ValueError('original_panel_private_dictionary')
    pairs = tuple(dict.items(value))
    if any(type(key) is not str for key,_ in pairs):
        raise ValueError('original_panel_private_keys')
    if any(key not in allowed for key,_ in pairs):
        raise ValueError('original_panel_private_unknown_key')
    return dict(pairs)


def _session_pin(key):
    pin = _idlookup(_SESSION_PINS,id(key))
    if (type(pin) is not tuple or len(pin) != 11 or pin[0] is not key
            or type(pin[1]) is not dict or type(pin[2]) is not tuple
            or len(pin[2]) != len(_SESSION_NAMES) or type(pin[3]) is not list
            or type(pin[4]) is not tuple or len(pin[4]) > 16
            or any(type(pin[i]) is not bool for i in (6,7,8))
            or type(pin[9]) is not tuple or not 2 <= len(pin[9]) <= 16
            or type(pin[10]) is not tuple or len(pin[10]) != 4
            or type(pin[10][0]) is not str or pin[10][0] not in ('cross-model','same-model')
            or any(type(row) is not tuple or len(row) != 2 or type(row[0]) is not str
                or type(row[1]) is not tuple or len(row[1]) != 4
                or type(row[1][2]) is not str or type(row[1][3]) is not str for row in pin[9])):
        raise ValueError('original_panel_private_session_pin')
    return pin


def _poison_session(key):
    pin = _session_pin(key)
    _SESSION_PINS[id(key)] = (*pin[:8],True,*pin[9:])


def _member_lookup(key):
    pin = _idlookup(_MEMBER_PINS,id(key))
    if (type(pin) is not tuple or len(pin) != 3 or pin[0] is not key
            or type(pin[1]) is not dict or type(pin[2]) is not tuple):
        raise ValueError('original_panel_private_member_pin')
    expected = pin[2]
    if any(type(row) is not tuple or len(row) != 2 or type(row[0]) is not str for row in expected):
        raise ValueError('original_panel_private_member_pin_fields')
    namespace = dict(expected)
    session = dict.get(namespace,'session')
    try:
        row = _idlookup(_MEMBERS,id(key))
        if type(row) is not tuple or len(row) != 2 or row[0] is not key or row[1] is not pin[1]:
            raise ValueError('original_panel_private_member_identity')
        actual = _plain_fields(row[1],_MEMBER_ALLOWED)
        if (len(actual) != len(expected) or type(dict.get(actual,'model')) is not str
                or type(dict.get(actual,'context')) is not dict
                or any(dict.get(actual,name) is not value for name,value in expected)):
            raise ValueError('original_panel_private_member_rebaseline')
        handle = dict.get(actual,'handle')
        held = _idlookup(_HANDLE_PINS,id(handle))
        if (type(held) is not tuple or len(held) != 6 or held[0] is not handle
                or type(held[2]) is not int or not 0 <= held[2] < 16
                or type(held[3]) is not str
                or held[1] is not session or held[3] is not actual['dispatch_key']
                or held[2] is not actual['slot'] or type(held[4]) is not tuple or len(held[4]) != 3
                or type(held[4][0]) is not str or type(held[4][1]) is not str
                or (held[4][2] is not None and type(held[4][2]) is not int)
                or any(a is not b for a,b in zip(tuple(_fields(handle).values()),held[4]))
                or actual['model'] is not held[4][0]):
            raise ValueError('original_panel_original_handle_changed')
        return row
    except (ValueError,KeyError,TypeError):
        if session is not None:
            _poison_session(session)
        raise


def _session(key, *, published=False):
    if type(published) is not bool:
        raise ValueError('original_panel_phase_argument')
    pin = _session_pin(key)
    try:
        row = _idlookup(_SESSIONS,id(key))
        if type(row) is not tuple or len(row) != 2 or row[0] is not key or row[1] is not pin[1]:
            raise ValueError('original_panel_private_session_identity')
        state = _plain_fields(row[1],_SESSION_KEYS)
        if (len(state) != len(_SESSION_KEYS)
                or any(dict.get(state,name) is not value for name,value in zip(_SESSION_NAMES,pin[2]))
                or type(state['closed']) is not bool or state['closed'] is not pin[6]
                or type(state['sealed']) is not bool or state['sealed'] is not pin[7]
                or state['decision'] is not pin[5] or pin[8] is not False
                or state['members'] is not pin[3] or type(state['members']) is not list
                or len(state['members']) != len(pin[4])):
            raise ValueError('original_panel_private_session_rebaseline')
        if (type(state['handles']) is not tuple or not 2 <= len(state['handles']) <= 16
                or any(type(handle) is not str for handle in state['handles'])
                or type(state['owner_pin']) is not tuple or len(state['owner_pin']) != 9):
            raise ValueError('original_panel_private_namespace_container')
        selected = _plain_fields(state['selected'],state['handles'])
        if len(selected) != len(pin[9]):
            raise ValueError('original_panel_private_selected_models')
        for name, expected in pin[9]:
            current = dict.get(selected,name)
            if (type(current) is not tuple or len(current) != 4
                    or any(a is not b for a,b in zip(current,expected))):
                raise ValueError('original_panel_private_selected_model_changed')
        if pin[10][0] == 'cross-model':
            from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
            if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
                raise ValueError('original_panel_lookup_binding_changed')
            if (not _PANEL_LOOKUP_BINDING[2]('original_cross_model_selected')(
                    state['runtime'], state['config'], len(state['handles']))
                    or _idlookup(_SC_BOOTSTRAPS,id(state['runtime'])) is not pin[10][2]):
                raise ValueError('original_panel_cross_model_selection_changed')
        if pin[10][0] == 'same-model':
            from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
            if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
                raise ValueError('original_panel_lookup_binding_changed')
            if (not _PANEL_LOOKUP_BINDING[2]('original_self_consistency_selected')(state['runtime'],state['config'],len(state['handles']))
                    or _idlookup(_SC_BOOTSTRAPS,id(state['runtime'])) is not pin[10][2]
                    or _idlookup(_FACTORY_SELECTIONS,id(_plain_fields(
                        _fields(state['config'])['review_fns_by_model'],(state['selected']['slot:0'][3],))[
                        state['selected']['slot:0'][3]])) is not pin[10][1]):
                raise ValueError('original_panel_self_consistency_selection_changed')
        if pin[10][3] is not None:
            from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING,_original_scalar_function_binding_current
            if (not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None)
                    or not _PANEL_LOOKUP_BINDING[2]('original_panel_replacement_current')(key)):
                raise ValueError('original_panel_replacement_predecessor_changed')
        for row, expected_key in zip(state['members'],pin[4]):
            if type(row) is not tuple or len(row) != 2 or row[0] is not expected_key:
                raise ValueError('original_panel_private_member_order')
            original = _member_lookup(expected_key)
            if row[1] is not original[1]:
                raise ValueError('original_panel_private_member_substitution')
        _require(state['closed'] is False and (published or state['sealed'] is False), 'session_closed')
        return pin[1]
    except (ValueError,KeyError,TypeError):
        _poison_session(key)
        raise


def _change_member(key, updates):
    _require(_caller(_STATE_WRITERS),'member_state_writer')
    row = _member_lookup(key)
    member = row[1]
    _session(member['session'])
    changes = _plain_fields(updates,_MEMBER_ALLOWED)
    if any(name in _MEMBER_BASE or (name in member and dict.get(member,name) is not None)
           for name in changes):
        raise ValueError('original_panel_member_transition_replay')
    for name,value in dict.items(changes):
        dict.__setitem__(member,name,value)
    _MEMBER_PINS[id(key)] = (key,member,tuple(dict.items(member)))


def _change_session(key, *, decision=None, seal=False):
    _require(_caller(_STATE_WRITERS),'session_state_writer')
    state = _session(key,published=True)
    pin = _session_pin(key)
    if decision is not None:
        _require(pin[5] is None and pin[7] is False,'decision_replay')
        dict.__setitem__(state,'decision',decision)
        _SESSION_PINS[id(key)] = (*pin[:5],decision,*pin[6:])
    elif seal is True:
        _require(pin[7] is False,'seal_replay')
        dict.__setitem__(state,'sealed',True)
        _SESSION_PINS[id(key)] = (*pin[:7],True,*pin[8:])
    else:
        raise ValueError('original_panel_unknown_session_transition')


def _snapshot(row):
    # Original G's bounded DATA reader: no user encoder, repr or equality.
    from .ordinary_primary_publication import _g_builtin_pin, _pin_tree
    return _pin_tree(_g_builtin_pin(row))


def _fields(value):
    if (type(_SC_ADAPTER_CUSTODY) is tuple and len(_SC_ADAPTER_CUSTODY) == 6
            and type(_SC_ADAPTER_CUSTODY[0]) is tuple and len(_SC_ADAPTER_CUSTODY[0]) == 4
            and type(value) is _SC_ADAPTER_CUSTODY[0][0]):
        cls,_,slot,meta = _SC_ADAPTER_CUSTODY[0]
        if (type(meta) is not type or type(cls) is not meta or type(slot) is not MemberDescriptorType
                or slot.__objclass__ is not cls or slot.__name__ != '_source_model'):
            raise ValueError('original_panel_adapter_original_model_slot')
        return {'_source_model':MemberDescriptorType.__get__(slot,value,cls)}
    from core.coverage.ordinary_commit import _read_g_fields
    layout = next((layout for cls,layout in dict.items(_LAYOUTS) if type(value) is cls), None)
    if layout is None:
        raise ValueError('original_panel_foreign_layout')
    return _read_g_fields(value, layout)


def _key(value):
    return (type(value) is tuple and len(value) == 3
        and type(value[0]) is str and 0 < len(value[0]) <= 4096
        and type(value[1]) is str and 0 < len(value[1]) <= 4096
        and type(value[2]) is int and 0 <= value[2] < 2**63
        and (value[2] > 0 or value[0].startswith('binary:') and len(value[0]) > 7))


def _occurrences(mapping):
    if type(mapping) is not dict or len(mapping) > 4096:
        raise ValueError('original_panel_occurrence_map')
    pairs = tuple(dict.items(mapping))
    if len(pairs) != len(mapping) or any(not _key(key) for key,_ in pairs):
        raise ValueError('original_panel_occurrence_keys')
    return dict(pairs)


def _owner_metadata(owner):
    from .assessment_publication import AssessmentOwner
    if type(owner) is not AssessmentOwner:
        raise ValueError('original_panel_owner_type')
    value = _fields(owner)
    if (not _key(value['occurrence']) or type(value['generation']) is not int
            or value['generation'] < 1 or type(value['pass_id']) is not str
            or type(value['attempt_id']) is not str
            or type(value['primary_input_required']) is not bool):
        raise ValueError('original_panel_owner_metadata')
    return value


def _owner_current_metadata(owner):
    value = _owner_metadata(owner)
    registry = _fields(value['registry'])
    config = _fields(value['config'])
    key = value['occurrence']
    return (value, registry['active'] is True
        and dict.get(_occurrences(registry['current']), key) is owner
        and dict.get(_occurrences(config['_assessment_publication_owners']), key) is owner)


def original_assessment_owner_current(owner):
    """Retained C reads precede every map lookup; foreign metadata denies."""
    try:
        _, ordinary = _owner_current_metadata(owner)
        from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        return ordinary or _PANEL_LOOKUP_BINDING[2]('original_panel_participant_current')(owner)
    except (ValueError, KeyError, TypeError):
        return False


def original_assessment_owner_retired_current(owner):
    """Identity custody after normal registry close; foreign metadata denies."""
    try:
        value = _owner_metadata(owner)
        registry = _fields(value['registry'])
        config = _fields(value['config'])
        key = value['occurrence']
        return (dict.get(_occurrences(registry['current']), key) is owner
            and dict.get(_occurrences(config['_assessment_publication_owners']), key) is owner)
    except (ValueError, KeyError, TypeError):
        return False


def begin_original_panel(runtime, config, ctx, handles, *, family):
    """Called lexically by original _multi_pass_review before workers start."""
    _require(_caller((_codes()[0],)), 'begin_caller')
    _require(type(handles) is tuple and 2 <= len(handles) <= 16
             and all(type(h) is str and h for h in handles)
             and len(set(handles)) == len(handles), 'width_or_handles')
    _require(type(family) is str and family in ('cross-model','same-model'),'family')
    if family == 'same-model':
        from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        _require(handles == tuple('slot:'+str(index) for index in range(len(handles)))
            and _PANEL_LOOKUP_BINDING[2]('original_self_consistency_selected')(runtime,config,len(handles)),'self_consistency_selection')
    else:
        from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        _require(_PANEL_LOOKUP_BINDING[2]('original_cross_model_selected')(
            runtime, config, len(handles)), 'cross_model_selection')
    # Both variants remain initial deployed source only; other roles are held.
    _require(runtime is not None and runtime._accounting_config is config
             and (family == 'same-model' or (config.multi_model is True and tuple(config.models) == handles))
             and config.adversarial is False and config.profile == 'deployed' and type(ctx) is dict
             and type(ctx.get('file')) is str
             and not ctx['file'].startswith('binary:'), 'source_family_unavailable')
    from . import ordinary_primary_publication as g
    epoch = g._epoch()
    binding=g._CALLER_PANEL_LOOKUP_BINDING
    if not g._original_scalar_function_binding_current(binding,None):
        raise ValueError('original_caller_panel_lookup_changed')
    caller_panel=binding[2]('original_caller_panel_admission')(runtime,config,ctx,handles)
    _require(epoch is not None and g._g_read(epoch, 'required')
             and g._g_read(epoch, 'runtime') is runtime
             and g._g_read(epoch, 'config') is config
             and (family != 'same-model' or (type(g._g_read(epoch,'original')) is FunctionType
                and (g._g_read(epoch,'original').__code__ is g._PROCESSOR_CODE
                    or caller_panel is not None))), 'original_outer_processor')
    binding=_REPLACEMENT_BINDINGS[0]
    from .ordinary_primary_publication import _original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(binding,None):
        raise ValueError('original_panel_replacement_reader_changed')
    replacement=None if caller_panel is not None else binding[2](epoch,ctx)
    if replacement is not None and family!='same-model':
        raise ValueError('original_forced_panel_same_model_only')
    if replacement is not None:
        from .ordinary_generation_transition import _record_field
        # Capture canonical restoration custody BEFORE any new member callbacks.
        # The weak owner is only a lookup key; no mutable owner fields are used
        # to choose the restoration occurrence/prior after dispatch begins.
        from core.coverage.ordinary_commit import _read_g_fields
        owner_layout,owner_dictionary,result_layout,result_dictionary=_REPLACEMENT_RESULT_CUSTODY[:4]
        force=_REPLACEMENT_RESULT_CUSTODY[5].get()
        fields=_read_g_fields(force,owner_layout)
        occurrence=fields['occurrence']
        sealed=_record_field(replacement,'predecessor')
        old_ticket=_record_field(sealed,'ticket')
        prior=g._g_read(old_ticket,'outcome')
        kept=_record_field(sealed,'value')
        kept_material=_record_field(sealed,'material')
        result=g._g_read(epoch,'result')
        snapshot=g._reasoned_result_snapshot(result)
        _require(type(occurrence) is tuple and len(occurrence)==3
            and type(occurrence[0]) is str and type(occurrence[1]) is str
            and type(occurrence[2]) is int and fields['prior'] is prior
            and fields['untallied'] is True and snapshot is not None
            and fields['_ordinary_G_generation'] is replacement,
            'replacement_restoration_original_capture')
        status=g._g_read(kept,'status');error_class=g._g_read(kept,'error_class')
        _require(type(status) is str and status in (_AUDIT_STATUS_FINDING, _AUDIT_STATUS_SUSPICIOUS, _AUDIT_STATUS_CLEAN, _AUDIT_STATUS_DORMANT, _AUDIT_STATUS_DARK, _AUDIT_STATUS_ERROR,)
            and (error_class is None or type(error_class) is str)
            and type(fields['reused']) is bool and g._same_material(kept,kept_material),
            'replacement_restoration_closed_prior')
        registry=_FORCED_RESTORATIONS;pins=_FORCED_RESTORATION_PINS;identity=id(force)
        def gone(original):
            record=dict.get(pins,identity)
            if record is not None and record[0][0] is original:
                removed=(dict.pop(registry,identity,None),dict.pop(pins,identity,None))
                # No semantic owner lock is held by this weak callback.
                del removed
        owner_reference=ref(force,gone)
        row=(owner_reference,replacement,prior,kept,kept_material,occurrence,
             result,snapshot[1],tuple(snapshot[1]),status,error_class,fields['reused'],
             fields['entry_alias'],snapshot[0])
        _require(dict.get(registry,identity) is None and dict.get(pins,identity) is None,
            'replacement_restoration_already_captured')
        issued=(row,None,False,False)
        dict.__setitem__(registry,identity,issued)
        dict.__setitem__(pins,identity,issued)
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING,_original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    _PANEL_LOOKUP_BINDING[2]('before_original_panel_lifetime')(runtime,config,ctx)
    from . import ordinary_primary_native as native
    producer_codes = tuple(c for c in native.bind_original_review_producer.__code__.co_consts
                           if type(c) is CodeType and c.co_name == 'produced')
    selected = {}
    for handle in handles:
        selected_model = config.models[0] if family == 'same-model' else handle
        wrapper = (config.review_fns_by_model or {}).get(selected_model)
        _require(type(wrapper) is FunctionType and wrapper.__globals__ is vars(native)
                 and wrapper.__code__ in producer_codes, 'selected_original_factory')
        cells = dict(zip(wrapper.__code__.co_freevars,
                         (c.cell_contents for c in wrapper.__closure__ or ())))
        original = cells.get('original')
        single, client = native._original_review_closure(original)
        original_cells = dict(zip(original.__code__.co_freevars,
                         (c.cell_contents for c in original.__closure__ or ())))
        override = original_cells.get('model_config_override')
        expected = config.llm_budget_client.config.config_for_model(selected_model)
        from core.llm.config import ModelConfig
        _require(type(override) is ModelConfig and type(override.provider) is str
                 and type(override.model_name) is str, 'selected_model_layout')
        _require(client is config.llm_budget_client and override is not None
                 and override.provider == expected.provider
                 and override.model_name == expected.model_name, 'selected_actual_model')
        selected[handle] = (original, override, override.provider, override.model_name)
    from uuid import uuid4
    origin = runtime._origin(ctx)
    owner = runtime._assessment_owners.begin(origin, uuid4().hex, config,
                                             primary_input_required=True)
    _require(owner is not None, 'aggregate_owner_unavailable')
    key = object()
    with _LOCK:
        store = config.llm_budget_client._attempt_reservation_store
        store_fields = _fields(store)
        policy = _fields(runtime)['_policy']
        unit_cap = _fields(config)['unit_model_call_limit']
        study_cap = _fields(config)['study_job_call_limit']
        _require(type(policy) is dict and len(policy) <= 64
            and frozenset(map(id,map(type,dict.keys(policy)))).issubset((id(str),))
            and type(unit_cap) is int and unit_cap > 0
            and type(dict.get(policy,'max_model_calls')) is int
            and dict.get(policy,'max_model_calls') == unit_cap
            and (study_cap is None or type(study_cap) is int and study_cap > 0), 'unit_policy_changed')
        _SESSIONS[id(key)] = (key, dict(runtime=runtime, config=config, ctx=ctx,
            handles=handles, members=[], closed=False, sealed=False, decision=None,
            owner=owner, origin=origin, epoch=epoch, selected=selected,
            client=config.llm_budget_client, store=store, store_lock=store_fields['_lock'],
            owner_pin=tuple(_owner_metadata(owner).values()), unit_policy=(policy,unit_cap,study_cap)))
        state = _SESSIONS[id(key)][1]
        _SESSION_PINS[id(key)] = (key,state,tuple(state[name] for name in _SESSION_NAMES),
            state['members'],(),None,False,False,False,tuple(dict.items(selected)),
            (family,_idlookup(_FACTORY_SELECTIONS,id(config.review_fns_by_model[config.models[0]])),
                _idlookup(_SC_BOOTSTRAPS,id(runtime)),replacement) if family == 'same-model' else (family,None,_idlookup(_SC_BOOTSTRAPS,id(runtime)),None))
    binding=g._CALLER_PANEL_LOOKUP_BINDING
    if not g._original_scalar_function_binding_current(binding,None):
        raise ValueError('original_caller_panel_lookup_changed')
    binding[2]('record_original_caller_panel_session')(caller_panel,key)
    return key


def begin_original_member(session, effective_model, context, handle):
    """Actual adapted worker enrolls before original wrap_review begins."""
    _require(_caller(_codes()[1]), 'worker_caller')
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING,_original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    _require(_PANEL_LOOKUP_BINDING[2]('original_panel_task_current')(session,handle) is True,
             'worker_original_task_not_active')
    with _LOCK:
        state = _session(session)
        issued_handle = _idlookup(_HANDLE_PINS,id(handle))
        _require(type(issued_handle) is tuple and len(issued_handle) == 6 and issued_handle[0] is handle
            and issued_handle[1] is session and issued_handle[5] is state['runtime']
            and type(issued_handle[2]) is int and 0 <= issued_handle[2] < 16
            and type(issued_handle[3]) is str and type(issued_handle[4]) is tuple
            and len(issued_handle[4]) == 3 and type(issued_handle[4][0]) is str
            and type(issued_handle[4][1]) is str
            and (issued_handle[4][2] is None or type(issued_handle[4][2]) is int),
            'worker_original_handle')
        _require(_WORKER.get() is None and type(effective_model) is str and type(context) is dict
                 and context is not state['ctx'] and effective_model is issued_handle[4][0]
                 and issued_handle[3] in state['handles']
                 and all(m[1]['dispatch_key'] != issued_handle[3] for m in state['members']),
                 'worker_duplicate')
        key = object()
        member = dict(session=session,model=effective_model,context=context,handle=handle,
                      dispatch_key=issued_handle[3],slot=issued_handle[2],owner=None,outcome=None,
                      receipt=None, evidence=None, material=None, row=None, copied=None)
        _MEMBERS[id(key)] = (key, member)
        _MEMBER_PINS[id(key)] = (key,member,tuple(dict.items(member)))
        state['members'].append((key, member))
        pin = _session_pin(session)
        _SESSION_PINS[id(session)] = (*pin[:4],(*pin[4],key),*pin[5:])
    return key, _WORKER.set(key)


def end_original_member(member, token):
    _require(_caller(_codes()[1]) and _WORKER.get() is member, 'worker_exit')
    _WORKER.reset(token)


def original_panel_capture_required(runtime, config, ctx, origin):
    """Actual runtime owner enrollment; does not create a receipt or lease."""
    _require(_caller(_codes()[4]), 'capture_caller')
    key = _WORKER.get()
    if key is None:
        return False
    with _LOCK:
        held = _member_lookup(key)
        _require(held is not None and held[0] is key, 'worker_not_issued')
        state = _session(held[1]['session'])
        _require(runtime is state['runtime'] and config is state['config']
                 and ctx is held[1]['context'] and origin.source_identity is not None,
                 'worker_namespace')
        return True


def original_panel_member_owner(runtime, config, ctx, origin, attempt_id):
    """Actual runtime creates a participant beneath the actual aggregate owner.

    Same real occurrence, distinct actual attempt. Singleton current maps retain
    the aggregate owner; participant currentness is a separate explicit family.
    """
    _require(_caller(_codes()[4]), 'participant_caller')
    key = _WORKER.get()
    if key is None:
        return None
    from .assessment_publication import AssessmentOwner
    with _LOCK:
        held = _member_lookup(key)
        _require(held is not None and held[0] is key, 'participant_not_issued')
        member = held[1]
        state = _session(member['session'])
        aggregate = state['owner']
        _require(runtime is state['runtime'] and config is state['config']
                 and ctx is member['context'] and member['owner'] is None
                 and (origin.file, origin.function, origin.line_start) == aggregate.occurrence
                 and runtime._same_snapshot(origin, state['origin'])
                 and aggregate.registry.current.get(aggregate.occurrence) is aggregate
                 and config._assessment_publication_owners.get(aggregate.occurrence) is aggregate,
                 'participant_namespace')
        owner = AssessmentOwner(aggregate.registry, aggregate.occurrence, aggregate.generation,
            origin.pass_id, attempt_id, config, aggregate.target_root, aggregate.out_dir, True)
        _change_member(key,{'owner':owner})
        _PARTICIPANTS[id(owner)] = (owner, key, aggregate, tuple(_owner_metadata(owner).values()))
        return owner


def original_panel_participant_current(owner):
    """Pure exact C metadata; no dynamic getters, foreign key hashes or I/O."""
    try:
        values = _owner_metadata(owner)
        with _LOCK:
            held = _idlookup(_PARTICIPANTS, id(owner))
            if (held is None or len(held) != 4 or held[0] is not owner
                    or type(held[3]) is not tuple or len(held[3]) != 9
                    or any(a is not b for a,b in zip(tuple(values.values()), held[3]))):
                return False
            member_row = _member_lookup(held[1])
            if member_row is None or member_row[0] is not held[1]:
                return False
            member = member_row[1]
            session_row = _idlookup(_SESSIONS, id(member['session']))
            if session_row is None or session_row[0] is not member['session']:
                return False
            state = _session(member['session'],published=True)
            aggregate = held[2]
            aggregate_values, current = _owner_current_metadata(aggregate)
            runtime = _fields(state['runtime'])
            config = _fields(state['config'])
            return (current and state['closed'] is False and state['owner'] is aggregate
                and all(a is b for a,b in zip(tuple(aggregate_values.values()),state['owner_pin']))
                and member['owner'] is owner and values['registry'] is aggregate_values['registry']
                and values['config'] is state['config']
                and runtime['_assessment_owners'] is values['registry']
                and runtime['_accounting_config'] is state['config']
                and runtime['_closed'] is False and config['_verdicts_finalized'] is False
                and config['llm_budget_client'] is state['client'])
    except (ValueError, KeyError, TypeError):
        return False


def remember_original_panel_observation(runtime, owner, receipt, outcome):
    _require(_caller(_codes()[4]), 'observation_caller')
    key = _WORKER.get()
    if key is None:
        return False
    with _LOCK:
        held = _member_lookup(key)
        _require(held is not None and held[0] is key, 'observation_worker')
        member = held[1]
        state = _session(member['session'])
        from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        _require(state['runtime'] is runtime and member['owner'] is owner
                 and _PANEL_LOOKUP_BINDING[2]('original_panel_participant_current')(owner), 'observation_owner')
        _change_member(key,{'observation':(owner,receipt,outcome)})
        return True


def original_panel_observation(runtime, ctx, origin, attempt_id):
    # This is consumed only by maintained native annotation code; DATA lookup
    # is not a member issuer. A foreign/no-worker call cannot seed custody.
    key = _WORKER.get()
    if key is None:
        return None
    with _LOCK:
        held = _member_lookup(key)
        if held is None or held[0] is not key:
            return None
        member = held[1]
        state = _session(member['session'])
        owner = member['owner']
        values = _owner_metadata(owner)
        from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        if (state['runtime'] is not runtime or member['context'] is not ctx
                or type(attempt_id) is not str or values['attempt_id'] != attempt_id
                or not _PANEL_LOOKUP_BINDING[2]('original_panel_participant_current')(owner)):
            return None
        return dict.get(member, 'observation')


def original_panel_observation_current(receipt, observation):
    # Registry identity first; never inspect a foreign receipt's attributes.
    with _LOCK:
        if type(_MEMBER_PINS) is not dict or any(type(key) is not int for key in _MEMBER_PINS):
            raise ValueError('original_panel_observation_member_registry')
        for pin in tuple(dict.values(_MEMBER_PINS)):
            if type(pin) is not tuple or len(pin) != 3:
                raise ValueError('original_panel_observation_member_pin')
            member = _member_lookup(pin[0])[1]
            held = dict.get(member, 'observation')
            if held is observation and type(held) is tuple and len(held) == 3 and held[1] is receipt:
                from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
                if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
                    raise ValueError('original_panel_lookup_binding_changed')
                return _PANEL_LOOKUP_BINDING[2]('original_panel_participant_current')(held[0])
    return False


def _original_caller_invoice_capture_definition():
    # Fixed definition-only denial dependencies; no per-call issuer registry.
    from contextvars import ContextVar
    from core.llm.budget_errors import LLMBudgetExceededError as _InvoiceBudget, LLMCallAdmissionRefused as _InvoiceAdmission
    from .original_study_failure_data import (_SourceFoundationUnavailable as _InvoicePublic,
        _RequiredStudySourceFailure as _InvoicePrivate)
    from .knowledge_calls import KnowledgeCallRefused as _InvoiceRefusal
    _invoice_holder=[]
    _invoice_issued=[None]
    _invoice_core=None
    _invoice_getframe=sys._getframe
    _invoice_traceback=BaseException.__traceback__.__get__
    _invoice_new,_invoice_init=BaseException.__new__,BaseException.__init__
    _invoice_setcause=BaseException.__cause__.__set__
    _invoice_context_get=ContextVar.get
    _invoice_ref=ref
    def profile(fn):
        return (fn,fn.__code__,fn.__globals__,fn.__defaults__,fn.__kwdefaults__,fn.__closure__,
            tuple(cell.cell_contents for cell in fn.__closure__ or ()),fn.__builtins__)
    def current(pin):
        fn,code,namespace,defaults,keywords,cells,values,builtins=pin
        return (type(fn) is FunctionType and fn.__code__ is code and fn.__globals__ is namespace
            and fn.__defaults__ is defaults and fn.__kwdefaults__ is keywords and fn.__closure__ is cells
            and fn.__builtins__ is builtins
            and all(cell.cell_contents is value for cell,value in zip(cells or (),values)))
    _invoice_guard=profile(_require)
    _invoice_types=tuple((cls,type.__getattribute__(cls,'__mro__'),tuple(type.__getattribute__(cls,'__dict__').items()))
        for cls in (_InvoicePublic,_InvoicePrivate,_InvoiceRefusal,_InvoiceBudget,_InvoiceAdmission))
    def capture_original_member_return(runtime, config, ctx, outcome, receipt):
        """Actual runtime return consumes native A-F while its issued unit lives.

    This endpoint replaces ordinary derived-outcome handling for the enrolled
    member only. No member G ACK is needed or manufactured.
    """
        _require(_caller(_codes()[4]), 'native_return_caller')
        key = _WORKER.get()
        if key is None:
            return False
        from . import ordinary_primary_publication as g
        from .ordinary_primary_native import (consume_original_primary_outcome,
            original_primary_outcome_identity_current, original_primary_outcome_physical_current)
        with _LOCK:
            held = _member_lookup(key)
            _require(held is not None and held[0] is key, 'native_member_not_issued')
            member = held[1]
            state = _session(member['session'])
            _require(runtime is state['runtime'] and config is state['config']
                     and ctx is member['context'] and receipt is not None
                     and receipt.runtime is runtime and receipt.config is config
                     and receipt.context is ctx and member['outcome'] is None
                     and receipt.client is state['client']
                     and receipt.client._attempt_reservation_store is state['store']
                     and g._g_read(outcome, 'binary_publication_scope') is None,
                     'native_member_binding')
        replacement=_session_pin(member['session'])[10][3]
        if replacement is not None:
            declared=dict.get(member,'replacement_declaration')
            _require(type(declared) is tuple and len(declared)==5
                and declared[0] is receipt.owner and declared[1] is receipt
                and declared[2] is receipt.origin and declared[3] is member['owner'].attempt_id,
                'replacement_member_not_original_attempt')
        evidence = consume_original_primary_outcome(receipt, outcome)
        _require(evidence is not None
                 and original_primary_outcome_physical_current(evidence, receipt, outcome),
                 'native_member_completion')
        from . import ordinary_primary_native as native
        capture = native._evidence_fields(evidence)['capture']
        selected = state['selected'][member['dispatch_key']]
        _require(capture.state.producer.original is selected[0], 'selected_native_producer')
        invoices = []
        for row in native._joined(capture):
            for identity, accepted_receipt in row[5]:
                _require(identity['provider'] == selected[2] and identity['model'] == selected[3],
                         'selected_native_invoice_model')
                try:
                    with state['store_lock']:
                        store_fields = _fields(state['store'])
                        _require(store_fields['_lock'] is state['store_lock'], 'store_lock_changed')
                        rows = store_fields['_rows']
                        _require(type(rows) is dict and all(type(k) is str for k in rows), 'store_keys')
                        actual = dict.get(rows, identity['attempt_id'])
                        _require(store_fields['gap'] is None and actual is not None
                                 and actual['billing_state'] == 'reported' and actual['outcome_event'] == 'call'
                                 and all(actual.get(k) == v for k, v in identity.items() if k != 'beneficiaries')
                                 and tuple(actual['beneficiaries']) == tuple(identity['beneficiaries']),
                                 'native_invoice_unsettled')
                        invoices.append((identity['attempt_id'], _snapshot(actual)))
                except BaseException as _invoice_error:
                    if not isinstance(_invoice_error,Exception):raise
                    # Cold cell identities are checked before any newly introduced callable.
                    _invoice_roles=(_InvoiceRefusal,_InvoiceBudget,_InvoiceAdmission,_InvoicePublic,_InvoicePrivate,
                        _invoice_getframe,_invoice_traceback,_invoice_new,_invoice_init,_invoice_setcause,
                        _invoice_context_get,_invoice_ref,_invoice_guard,_invoice_types,current,_invoice_capture_code)
                    _invoice_self = capture_original_member_return
                    _invoice_original_core = _invoice_core
                    if (type(_invoice_self) is not FunctionType or type(_invoice_original_core) is not tuple
                            or len(_invoice_original_core)!=10 or _invoice_self is not _invoice_original_core[0]
                            or _invoice_self.__code__ is not _invoice_original_core[1]
                            or _invoice_self.__globals__ is not _invoice_original_core[2]
                            or _invoice_self.__closure__ is not _invoice_original_core[3]
                            or _invoice_self.__defaults__ is not None or _invoice_self.__kwdefaults__ is not None
                            or _invoice_self.__builtins__ is not _invoice_original_core[8]):
                        raise
                    _invoice_raw = _invoice_self.__dict__
                    if type(_invoice_raw) is not dict or _invoice_raw is not _invoice_original_core[9]:
                        raise
                    _invoice_items = tuple(dict.items(_invoice_raw))
                    for _invoice_key,_invoice_saved in _invoice_items:
                        if type(_invoice_key) is not str:raise
                    _invoice_saved_core = _invoice_saved_issued = None
                    for _invoice_key,_invoice_saved in _invoice_items:
                        if _invoice_key=='original_caller_invoice_core':_invoice_saved_core=_invoice_saved
                        elif _invoice_key=='original_caller_invoice_issued':_invoice_saved_issued=_invoice_saved
                    if _invoice_saved_core is not _invoice_original_core:
                        raise
                    _invoice_closed={}
                    for _invoice_name,_invoice_cell,_invoice_expected in zip(
                            _invoice_original_core[4],_invoice_original_core[3],_invoice_original_core[5]):
                        if _invoice_name=='_invoice_core':
                            if _invoice_cell.cell_contents is not _invoice_original_core:raise
                        elif _invoice_cell.cell_contents is not _invoice_expected:
                            raise
                        _invoice_closed[_invoice_name]=_invoice_expected
                    _invoice_issued_slot = _invoice_original_core[7]
                    if (type(_invoice_issued_slot) is not list or len(_invoice_issued_slot)!=1
                            or _invoice_saved_issued is not _invoice_issued_slot[0]
                            or type(_invoice_saved_issued) is not tuple or len(_invoice_saved_issued)!=1
                            or type(_invoice_holder) is not list or len(_invoice_holder)!=1
                            or _invoice_holder[0] is not _invoice_saved_issued[0]):
                        raise
                    # No runtime Python checker precedes its own authentication.
                    for _invoice_helper in _invoice_original_core[6]:
                        _fn,_code,_owner,_defaults,_keywords,_cells,_values,_builtins = _invoice_helper
                        if (_fn.__code__ is not _code or _fn.__globals__ is not _owner
                                or _fn.__defaults__ is not _defaults or _fn.__kwdefaults__ is not _keywords
                                or _fn.__closure__ is not _cells or _fn.__builtins__ is not _builtins):
                            raise
                        for _cell,_value in zip(_cells or (),_values):
                            if _cell.cell_contents is not _value:raise
                        if _fn.__code__ is not _code or _fn.__globals__ is not _owner:raise

                    for _invoice_pin in (_invoice_closed['_invoice_guard'],):
                        _fn,_code,_owner,_defaults,_keywords,_cells,_values,_builtins=_invoice_pin
                        if (_fn.__code__ is not _code or _fn.__globals__ is not _owner
                                or _fn.__defaults__ is not _defaults or _fn.__kwdefaults__ is not _keywords
                                or _fn.__closure__ is not _cells or _fn.__builtins__ is not _builtins):raise
                        for _cell,_value in zip(_cells or (),_values):
                            if _cell.cell_contents is not _value:raise
                        if any(type(_key) is not str for _key in _owner):raise
                    _invoice_frame = _invoice_closed['_invoice_getframe']()
                    _invoice_trace = _invoice_closed['_invoice_traceback'](_invoice_error)
                    _invoice_call_trace = _invoice_trace
                    while _invoice_trace is not None and _invoice_trace.tb_next is not None:
                        _invoice_trace = _invoice_trace.tb_next
                    if (type(_invoice_error) is not _invoice_closed['_InvoiceRefusal'] or _invoice_trace is None
                            or _invoice_trace.tb_frame.f_code is not _invoice_closed['_invoice_guard'][1]
                            or _invoice_trace.tb_frame.f_globals is not _invoice_closed['_invoice_guard'][2]
                            or _invoice_trace.tb_frame.f_builtins is not _invoice_closed['_invoice_guard'][7]
                            or _invoice_trace.tb_frame.f_back is not _invoice_frame
                            or _invoice_trace.tb_lineno != _invoice_closed['_invoice_guard'][1].co_firstlineno+3
                            or _invoice_call_trace.tb_frame is not _invoice_frame
                            or _invoice_call_trace.tb_lineno != _invoice_closed['_invoice_capture_code'].co_firstlineno+53
                            or _invoice_trace.tb_frame.f_locals.get('condition') is not False
                            or _invoice_trace.tb_frame.f_locals.get('reason') != 'native_invoice_unsettled'
                            or len(_invoice_holder)!=1):
                        raise
                    profiles,namespace,dispatch_variable,maps,layout,review_codes = _invoice_saved_issued[0]
                    for _invoice_pin in (pin for _,pin in profiles):
                        _fn,_code,_owner,_defaults,_keywords,_cells,_values,_builtins=_invoice_pin
                        if (_fn.__code__ is not _code or _fn.__globals__ is not _owner
                                or _fn.__defaults__ is not _defaults or _fn.__kwdefaults__ is not _keywords
                                or _fn.__closure__ is not _cells or _fn.__builtins__ is not _builtins):raise
                        for _cell,_value in zip(_cells or (),_values):
                            if _cell.cell_contents is not _value:raise
                        if any(type(_key) is not str for _key in _owner):raise
                    if any(dict.get(pin[2],name) is not pin[0] for name,pin in profiles):raise
                    session_fn,read_fn,family_fn,fields_fn = (pin[0] for _,pin in profiles)
                    try:
                        if not session_fn(member['session']):raise _invoice_error
                        _invoice_value = _invoice_closed['_invoice_context_get'](dispatch_variable)
                        for _invoice_pin in (profiles[1][1],):
                            _fn,_code,_owner,_defaults,_keywords,_cells,_values,_builtins=_invoice_pin
                            if (_fn.__code__ is not _code or _fn.__globals__ is not _owner
                                    or _fn.__defaults__ is not _defaults or _fn.__kwdefaults__ is not _keywords
                                    or _fn.__closure__ is not _cells or _fn.__builtins__ is not _builtins):raise
                            for _cell,_value in zip(_cells or (),_values):
                                if _cell.cell_contents is not _value:raise
                            if any(type(_key) is not str for _key in _owner):raise
                        _invoice_data = read_fn(_invoice_value)
                        for _invoice_pin in (profiles[3][1],):
                            _fn,_code,_owner,_defaults,_keywords,_cells,_values,_builtins=_invoice_pin
                            if (_fn.__code__ is not _code or _fn.__globals__ is not _owner
                                    or _fn.__defaults__ is not _defaults or _fn.__kwdefaults__ is not _keywords
                                    or _fn.__closure__ is not _cells or _fn.__builtins__ is not _builtins):raise
                            for _cell,_value in zip(_cells or (),_values):
                                if _cell.cell_contents is not _value:raise
                            if any(type(_key) is not str for _key in _owner):raise
                        packet = fields_fn(_invoice_data['reservation'],layout)['packet']
                        for _invoice_pin in (profiles[2][1],):
                            _fn,_code,_owner,_defaults,_keywords,_cells,_values,_builtins=_invoice_pin
                            if (_fn.__code__ is not _code or _fn.__globals__ is not _owner
                                    or _fn.__defaults__ is not _defaults or _fn.__kwdefaults__ is not _keywords
                                    or _fn.__closure__ is not _cells or _fn.__builtins__ is not _builtins):raise
                            for _cell,_value in zip(_cells or (),_values):
                                if _cell.cell_contents is not _value:raise
                            if any(type(_key) is not str for _key in _owner):raise
                        if family_fn(packet) != 'caller-panel-continuation':raise _invoice_error
                    except Exception as _invoice_proof_error:
                        if isinstance(_invoice_proof_error,(_invoice_closed['_InvoiceBudget'],_invoice_closed['_InvoiceAdmission'])):
                            raise
                        raise _invoice_error
                    if (_invoice_data['runtime'] is not runtime or _invoice_data['config'] is not config
                            or state['runtime'] is not runtime or state['config'] is not config
                            or member['context'] is not ctx
                            or _invoice_frame.f_back.f_code is not review_codes[0]
                            or _invoice_frame.f_back.f_locals.get('primary_receipt') is not receipt
                            or _invoice_frame.f_back.f_locals.get('ctx') is not ctx):
                        raise
                    with maps[0]:
                        rows,pins = maps[1:]
                        if (type(rows) is not dict or type(pins) is not dict
                                or any(type(key) is not int for key in rows)
                                or any(type(key) is not int for key in pins)):
                            raise
                        _invoice_session_row = dict.get(rows,id(member['session']))
                        if (type(_invoice_session_row) is not tuple or len(_invoice_session_row)!=5
                                or dict.get(pins,id(member['session'])) is not _invoice_session_row
                                or _invoice_session_row[1] is not member['session']
                                or type(_invoice_session_row[0]) is not _invoice_closed['_invoice_ref']
                                or _invoice_session_row[0]() is not _invoice_value):
                            raise
                    for _invoice_pin in (pin for _,pin in profiles):
                        _fn,_code,_owner,_defaults,_keywords,_cells,_values,_builtins=_invoice_pin
                        if (_fn.__code__ is not _code or _fn.__globals__ is not _owner
                                or _fn.__defaults__ is not _defaults or _fn.__kwdefaults__ is not _keywords
                                or _fn.__closure__ is not _cells or _fn.__builtins__ is not _builtins):raise
                        for _cell,_value in zip(_cells or (),_values):
                            if _cell.cell_contents is not _value:raise
                        if any(type(_key) is not str for _key in _owner):raise
                    if any(dict.get(pin[2],name) is not pin[0] for name,pin in profiles):raise
                    if (any(type.__getattribute__(cls,'__mro__') is not mro
                                   or len(type.__getattribute__(cls,'__dict__'))!=len(items)
                                   or any(type.__getattribute__(cls,'__dict__').get(name) is not value for name,value in items)
                                   for cls,mro,items in _invoice_closed['_invoice_types'])):
                        raise
                    _invoice_cause = _invoice_error
                    _invoice_session = member['session']
                    _invoice_root = _invoice_data['context']
                    _invoice_prior = _invoice_data['prior']
                    _invoice_public = _invoice_closed['_invoice_new'](_invoice_closed['_InvoicePublic'])
                    _invoice_closed['_invoice_init'](_invoice_public,'original_ordinary_G_completion_or_publication_unavailable')
                    _invoice_closed['_invoice_setcause'](_invoice_public,_invoice_cause)
                    _invoice_private = _invoice_closed['_invoice_new'](_invoice_closed['_InvoicePrivate'])
                    _invoice_closed['_invoice_init'](_invoice_private,'original_ordinary_G_completion_or_publication_unavailable')
                    raise _invoice_private from _invoice_public
        _require(invoices and len({i[0] for i in invoices}) == len(invoices), 'native_invoice_set')
        from .ordinary_generation_transition import _signed_pass_records, _freeze_billing
        reported, pending = _signed_pass_records(receipt.owner, config)
        # A real context-panel reservation shares one pass_id among its members.
        # Only exact consumed native invoice identities belong to this provisional
        # member; a genuine sibling may still have an open reservation. No whole
        # panel completion or publication is granted here. The aggregate below must
        # account for the ENTIRE signed pass as one disjoint accepted-member union.
        native_attempts={identity for identity,_ in invoices}
        reported=tuple(row for row in reported if row['attempt_id'] in native_attempts)
        own_pending=tuple(row for row in pending if row['attempt_id'] in native_attempts)
        # A sibling's unknown hold cannot erase this member's original returned
        # body and exact settled invoice. The aggregate still requires the entire
        # signed pass partition and refuses any pending/unknown sibling below.
        _require(reported and not own_pending,
                 'member_accounting_incomplete')
        _require(len(reported)==len(native_attempts)
                 and {r['attempt_id'] for r in reported} == native_attempts,
                 'member_signed_invoice_set')
        native_pins=dict(invoices)
        _require(all(_snapshot(row)==native_pins[row['attempt_id']] for row in reported),
                 'member_signed_invoice_fields')
        native_fields = native._evidence_fields(evidence)
        material_fields = native._closed_fields(native_fields['material'], native._MATERIAL_LAYOUT)
        contributor = {'kind':'actual-native-panel-member', 'pass_id':receipt.owner.pass_id,
            'attempt_id':receipt.owner.attempt_id, 'owner_generation':receipt.owner.generation,
            'occurrence':list(receipt.owner.occurrence), 'native_material':material_fields['witness'],
            'model':member['model'],'slot':member['slot'], 'unknown_holds':[],
            'reported_attempts':[{k:r[k] for k in ('attempt_id','call_id','provider','model',
                'cost_usd','tokens_in','tokens_out','tokens_total')} for r in reported]}
        billing = (True, sum(r['cost_usd'] for r in reported), _freeze_billing(contributor))
        material = g._material(outcome)
        # Native annotation holds these semantic locks before consulting panel
        # observation custody. Match that order for this final native/member CAS.
        from .assessment_publication import _RUN_OWNER_LOCK
        with _RUN_OWNER_LOCK, runtime._assessment_owners.lock, runtime._lock, native._LOCK, _LOCK:
            _session(member['session'])
            _require(member['outcome'] is None
                     and original_primary_outcome_identity_current(evidence, receipt, outcome)
                     and g._same_material(outcome, material), 'native_member_race')
            _change_member(key,dict(outcome=outcome,receipt=receipt,evidence=evidence,material=material,
                invoices=tuple(invoices),billing=billing))
        try:
            from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING,_original_scalar_function_binding_current
            if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
                raise ValueError('original_panel_lookup_binding_changed')
            _PANEL_LOOKUP_BINDING[2]('record_original_panel_member_return')(
                member['session'],outcome,receipt,reported)
        except Exception as history_error:
            if g._protected(history_error):raise
            # Missing optional history never substitutes for a native completion.
        return True

    def bind():
        frame=_invoice_getframe(1)
        sealer=globals()['seal_original_panel_producers']
        if (_invoice_holder or _invoice_issued[0] is not None
                or frame.f_code is not sealer.__code__ or frame.f_globals is not globals()
                or frame.f_back is None or frame.f_back.f_code.co_name!='<module>'
                or frame.f_back.f_globals.get('__name__')!='core.audit.orchestrator'):
            raise ValueError('original_caller_invoice_not_definition')
        from . import ordinary_primary_publication as g
        binding=g._CALLER_PANEL_LOOKUP_BINDING
        if not g._original_scalar_function_binding_current(binding,None):
            raise ValueError('original_caller_invoice_original_lookup_changed')
        names=('original_caller_panel_session_current','_read','_context_panel_family')
        functions=tuple(binding[2](name) for name in names)
        namespace=functions[0].__globals__
        if any(fn.__globals__ is not namespace for fn in functions):
            raise ValueError('original_caller_invoice_namespace_changed')
        profiles=tuple((name,profile(fn)) for name,fn in zip(names,functions))
        profiles=(*profiles,('_read_g_fields',profile(g._read_g_fields)))
        from .knowledge_runtime import KnowledgeReservation
        row=(profiles,namespace,namespace['_DISPATCH_ACTIVE'],
            (namespace['_LOCK'],namespace['_CALLER_SESSIONS'],namespace['_CALLER_SESSION_PINS']),
            namespace['_PACKET_LAYOUTS'][KnowledgeReservation],_CODES[4])
        issued=(row,)
        _invoice_issued[0]=issued
        capture_original_member_return.__dict__['original_caller_invoice_issued']=issued
        _invoice_holder.append(row)
    _invoice_capture_code=capture_original_member_return.__code__
    raw=capture_original_member_return.__dict__
    if type(raw) is not dict or raw:
        raise ValueError('original_caller_invoice_definition_metadata')
    names=capture_original_member_return.__code__.co_freevars
    cells=capture_original_member_return.__closure__
    values=tuple(None if name=='_invoice_core' else cell.cell_contents for name,cell in zip(names,cells))
    helpers=tuple(profile(value)for value in values if type(value) is FunctionType and value is not capture_original_member_return)
    _invoice_core=(capture_original_member_return,_invoice_capture_code,
        capture_original_member_return.__globals__,cells,names,values,helpers,
        _invoice_issued,capture_original_member_return.__builtins__,raw)
    raw['original_caller_invoice_core']=_invoice_core
    capture_original_member_return.__qualname__='capture_original_member_return'
    return capture_original_member_return,bind


capture_original_member_return,_bind_original_invoice_capture=_original_caller_invoice_capture_definition()
del _original_caller_invoice_capture_definition


def bind_original_member_dict(member, row):
    """Original adapted reviewer registers its own freshly serialized DATA."""
    _require(_caller((_codes()[5],)), 'serialized_caller')
    pin = _snapshot(row)
    with _LOCK:
        held = _member_lookup(member)
        _require(held is not None and held[0] is member, 'member_not_issued')
        data = held[1]
        _session(data['session'])
        _require(type(row) is dict and data['row'] is None
                 and data['evidence'] is not None
                 and sys._getframe(1).f_locals.get('outcome') is data['outcome']
                 and sys._getframe(1).f_locals.get('result') is row, 'serialized_replay')
        dict.__setitem__(row,'original_panel_slot',data['slot'])
        pin = _snapshot(row)
        _change_member(member,{'row':row,'row_pin':pin})
        _ROWS[id(row)] = (row, member)


def bind_original_task_copy(session, handle, incoming, outgoing):
    """Called by actual task closure immediately after its maintained copy."""
    _require(_caller(_codes()[2]), 'task_caller')
    incoming_pin, outgoing_pin = _snapshot(incoming), _snapshot(outgoing)
    with _LOCK:
        state = _session(session)
        held = _idlookup(_ROWS, id(incoming))
        _require(held is not None and len(held) == 2 and held[0] is incoming, 'task_unowned_row')
        member = _member_lookup(held[1])[1]
        _require(member['session'] is session and incoming is member['row']
                 and handle is member['handle']
                 and member['dispatch_key'] in state['handles'] and member['copied'] is None
                 and incoming_pin == member['row_pin']
                 and type(outgoing) is dict, 'task_copy_binding')
        _change_member(held[1],{'copied':outgoing,'copy_pin':outgoing_pin})


def capture_original_panel_decision(session, per_model, failed, merged, correlation,
                                    result, *, reviewers, aggregator):
    """Original dispatch return joins accepted rows to actual native members.

    Call after constructing result, before returning it. The first slice
    refuses partial panels and secondary reviewers rather than treating their
    unbound DTO output as a native decision.
    """
    _require(_caller((_codes()[3],)), 'decision_caller')
    _require(type(failed) is list and len(failed) == 0
             and type(reviewers) is list and len(reviewers) == 0 and aggregator is None,
             'decision_role_or_partial_unavailable')
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING,_original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    _require(_PANEL_LOOKUP_BINDING[2]('original_panel_lifetime_quiescent')(session) is True,
        'decision_original_tasks_not_quiescent')
    pin = _snapshot((merged, correlation))
    with _LOCK:
        state = _session(session)
        if _session_pin(session)[10][0] == 'same-model':
            from .multi_review import OriginalSelfConsistencyAdapter
            original_adapter = sys._getframe(1).f_locals.get('adapter')
            _require(type(original_adapter) is OriginalSelfConsistencyAdapter,'self_consistency_adapter_type')
            source_model = _fields(original_adapter)['_source_model']
            _require(type(source_model) is str and source_model == state['selected']['slot:0'][3],
                'self_consistency_original_adapter')
        closed_per_model = _plain_fields(per_model,state['handles'])
        _require(state['decision'] is None and len(closed_per_model) == len(state['handles'])
                 and len(state['members']) == len(state['handles']), 'decision_member_set')
        for _, member in state['members']:
            rows = per_model.get(member['dispatch_key'])
            _require(type(rows) is list and len(rows) == 1
                     and rows[0] is member['copied']
                     and _snapshot(rows[0]) == member['copy_pin'], 'decision_member_identity')
        lifetime_proof=dict.get(_QUIESCENT_SESSIONS,id(session))
        _require(type(lifetime_proof) is tuple and len(lifetime_proof)==4
            and lifetime_proof[0] is session and type(lifetime_proof[1]) is tuple
            and len(lifetime_proof[1])==len(state['handles'])
            and type(lifetime_proof[2]) is int and lifetime_proof[2]==id(state['runtime'])
            and lifetime_proof[3] is True,
            'decision_original_task_exit_proof')
        key = object()
        _DECISIONS[id(key)] = (key,session,result,merged,correlation,pin,lifetime_proof)
        _DECISION_PINS[id(key)] = (key,_DECISIONS[id(key)])
        _change_session(session,decision=key)
        # The independently issued decision now retains only this immutable
        # physical fact, not a live Future/task/runtime resource.
        dict.pop(_QUIESCENT_SESSIONS,id(session),None)
        for token in lifetime_proof[1]:
            dict.pop(_QUIESCENT_SUBMISSIONS,id(token),None)

        return key


def original_panel_decision_current(decision, result, *, physical=False):
    """Consumer validation; returning True does not issue completion/ACK."""
    if type(physical) is not bool:
        return False
    from . import ordinary_primary_publication as g
    with _LOCK:
        issued = _owned_decision(decision)
        if issued is None or len(issued) != 7 or issued[0] is not decision or issued[2] is not result:
            return False
        state = _session(issued[1], published=True)
        member_list = state['members']
        members = tuple(member_list)
        session_pin = _session_pin(issued[1])
        member_pins = tuple((key,_idlookup(_MEMBER_PINS,id(key))) for key,_ in members)
        if (_snapshot((issued[3], issued[4])) != issued[5]
                or _fields(result)['items'] is not issued[3] or _fields(result)['correlation'] is not issued[4]):
            return False
    # Keep the original cap and policy object, rather than recapturing a
    # changed configuration as a fresh authority baseline.
    runtime_type = type(state['runtime'])
    config_type = type(state['config'])
    _fields(state['runtime'])
    _fields(state['config'])
    runtime_descriptor = _LAYOUTS[runtime_type][3]
    config_descriptor = _LAYOUTS[config_type][3]
    runtime_raw = GetSetDescriptorType.__get__(runtime_descriptor,state['runtime'],runtime_type)
    config_raw = GetSetDescriptorType.__get__(config_descriptor,state['config'],config_type)
    unit_policy = state['unit_policy']
    if (type(unit_policy) is not tuple or len(unit_policy) != 3
            or type(unit_policy[0]) is not dict or type(unit_policy[1]) is not int
            or unit_policy[1] <= 0
            or (unit_policy[2] is not None and (type(unit_policy[2]) is not int or unit_policy[2] <= 0))):
        return False
    # Actual store settlement stays member-specific; unrelated calls may advance.
    with state['store_lock']:
        store_fields = _fields(state['store'])
        rows = store_fields['_rows']
        if (store_fields['gap'] is not None or store_fields['_lock'] is not state['store_lock']
                or _fields(state['client'])['_attempt_reservation_store'] is not state['store']
                or type(rows) is not dict or any(type(k) is not str for k in rows)):
            return False
        for _, member in members:
            for attempt, expected in member['invoices']:
                actual = dict.get(rows, attempt)
                if actual is None or _snapshot(actual) != expected:
                    return False
    # Physical input checks run outside custody locks; compare again afterward.
    for _, member in members:
        from .ordinary_primary_native import (original_primary_outcome_identity_current,
            original_primary_outcome_physical_current)
        outcome = member['outcome']
        checker = (original_primary_outcome_physical_current if physical
                   else original_primary_outcome_identity_current)
        if (not g._same_material(outcome, member['material'])
                or not checker(member['evidence'], member['receipt'], outcome)):
            return False
    with _LOCK:
        # No checker/callback is invoked after this final custody comparison.
        # The raw DATA objects may have changed during the last checker return.
        try:
            current = _session(issued[1],published=True)
            if (current is not state or _session_pin(issued[1]) is not session_pin
                    or current['members'] is not member_list
                    or len(current['members']) != len(members)
                    or any(a is not b for a,b in zip(current['members'],members))
                    or _owned_decision(decision) is not issued
                    or current['decision'] is not decision):
                return False
            for (key,expected_pin),(_,member) in zip(member_pins,members):
                if (_idlookup(_MEMBER_PINS,id(key)) is not expected_pin
                        or _member_lookup(key)[1] is not member
                        or not g._same_material(member['outcome'],member['material'])):
                    return False
            # Retained C reads and closed DATA comparisons only. Do not acquire
            # a new foreign lock or perform signed-file/source I/O in this CAS.
            fields = _fields(current['store'])
            rows = fields['_rows']
            if (fields['gap'] is not None or fields['_lock'] is not current['store_lock']
                    or _fields(current['client'])['_attempt_reservation_store'] is not current['store']
                    or type(rows) is not dict or any(type(key) is not str for key in rows)):
                return False
            for _,member in members:
                for attempt,expected in member['invoices']:
                    actual = dict.get(rows,attempt)
                    if actual is None or _snapshot(actual) != expected:
                        return False
            result_current = (_fields(result)['items'] is issued[3]
                and _fields(result)['correlation'] is issued[4]
                and _snapshot((issued[3],issued[4])) == issued[5])
            # Repeat live reads after all delegated checkers. The retained cap
            # also rejects a simultaneous change of config and runtime policy.
            policy = unit_policy[0]
            return (result_current
                and GetSetDescriptorType.__get__(runtime_descriptor,current['runtime'],runtime_type) is runtime_raw
                and GetSetDescriptorType.__get__(config_descriptor,current['config'],config_type) is config_raw
                and type(runtime_raw) is dict and type(config_raw) is dict
                and frozenset(map(id,map(type,dict.keys(runtime_raw)))).issubset((id(str),))
                and frozenset(map(id,map(type,dict.keys(config_raw)))).issubset((id(str),))
                and dict.get(runtime_raw,'_policy') is policy and len(policy) <= 64
                and frozenset(map(id,map(type,dict.keys(policy)))).issubset((id(str),))
                and type(dict.get(config_raw,'unit_model_call_limit')) is int
                and dict.get(config_raw,'unit_model_call_limit') == unit_policy[1]
                and type(dict.get(policy,'max_model_calls')) is int
                and dict.get(policy,'max_model_calls') == unit_policy[1]
                and (dict.get(config_raw,'study_job_call_limit') is None if unit_policy[2] is None
                    else type(dict.get(config_raw,'study_job_call_limit')) is int
                        and dict.get(config_raw,'study_job_call_limit') == unit_policy[2]))
        except (ValueError,KeyError,TypeError):
            return False


def bind_original_panel_outcome(session, result, incoming):
    """Actual aggregate return creates a distinct panel processing family.

    Its members carry consumed original A-F evidence, while only the aggregate
    enters existing whole-entry G processing and signed journal machinery.
    """
    _require(_caller((_codes()[0],)), 'aggregate_caller')
    from . import ordinary_primary_publication as g
    with _LOCK:
        state = _session(session)
        decision = state['decision']
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    _require(_PANEL_LOOKUP_BINDING[2]('original_panel_decision_current')(decision, result, physical=True),
             'aggregate_decision_stale')
    epoch = g._epoch()
    binding=g._CALLER_PANEL_LOOKUP_BINDING
    if not g._original_scalar_function_binding_current(binding,None):
        raise ValueError('original_caller_panel_lookup_changed')
    caller_panel=binding[2]('original_caller_panel_session_current')(session)
    _require(epoch is not None and g._g_read(epoch, 'required')
             and g._g_read(epoch, 'runtime') is state['runtime']
             and g._g_read(epoch, 'config') is state['config']
             and (g._g_read(epoch, 'ticket') is None or _session_pin(session)[10][3] is not None
                   or caller_panel is True), 'aggregate_processor_missing')
    material = g._material(incoming)
    outgoing = g._copy_outcome(incoming)
    first_receipt = state['members'][0][1]['receipt']
    # Explicit panel evidence identity; never a scalar receipt substitution.
    ticket = g._new_private(g._Processing, epoch, first_receipt, incoming,
                            decision, outgoing, outgoing)
    # decision_current rechecks original member native evidence. Its outer
    # final CAS must also obey annotation's native-before-panel lock order.
    from .assessment_publication import _RUN_OWNER_LOCK
    from . import ordinary_primary_native as native
    runtime = state['runtime']
    with _RUN_OWNER_LOCK, runtime._assessment_owners.lock, runtime._lock, native._LOCK, _LOCK:
        from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        _require(_PANEL_LOOKUP_BINDING[2]('original_panel_decision_current')(decision, result)
                 and g._same_material(incoming, material)
                 and g._same_material(outgoing, material), 'aggregate_changed')
        _AGGREGATES[id(decision)] = (decision,epoch,incoming,material,result)
        _AGGREGATE_PINS[id(decision)] = (decision,_AGGREGATES[id(decision)])
        _require(state['epoch'] is epoch,'aggregate_epoch_changed')
    with g._LOCK:
        g._set_ticket(ticket)
        g._bind_derived(outgoing,ticket)
    replacement=_session_pin(session)[10][3]
    if replacement is not None:
        binding=_REPLACEMENT_BINDINGS[2]
        if not _original_scalar_function_binding_current(binding,None):
            raise ValueError('original_panel_replacement_projector_changed')
        outgoing=binding[2](replacement,ticket,outgoing)
    if replacement is not None:
        force=_REPLACEMENT_RESULT_CUSTODY[5].get()
        record=dict.get(_FORCED_RESTORATIONS,id(force))
        _require(record is not None and record is dict.get(_FORCED_RESTORATION_PINS,id(force))
            and record[0][0]() is force
            and record[0][1] is replacement and record[1] is None
            and record[2] is False and record[3] is False,
            'replacement_restoration_binding_changed')
        material_reader=_REPLACEMENT_BINDINGS[5]
        if not _original_scalar_function_binding_current(material_reader,None):
            raise ValueError('original_panel_replacement_material_reader_changed')
        produced_material=material_reader[2](replacement,ticket,outgoing)
        fresh_cost=g._g_read(outgoing,'cost_usd')
        _require(type(fresh_cost) in (int,float) and 0<=fresh_cost<1000000000
            and g._same_material(outgoing,produced_material),
            'replacement_restoration_invoice_changed')
        if (dict.get(_FORCED_RESTORATIONS,id(force)) is not record
                or dict.get(_FORCED_RESTORATION_PINS,id(force)) is not record):
            raise ValueError('original_panel_restoration_bind_state_changed')
        issued=(record[0],(outgoing,fresh_cost),False,False)
        dict.__setitem__(_FORCED_RESTORATIONS,id(force),issued)
        dict.__setitem__(_FORCED_RESTORATION_PINS,id(force),issued)
    with g._LOCK:
        g._g_write(epoch,'ticket',ticket)
    if caller_panel:
        binding=g._CALLER_PANEL_LOOKUP_BINDING
        if not g._original_scalar_function_binding_current(binding,None):
            raise ValueError('original_caller_panel_lookup_changed')
        binding[2]('bind_original_caller_panel_return')(session,ticket,outgoing)
    return outgoing


def original_panel_evidence_current(evidence, epoch, native, *, physical=False):
    """Explicit G-family branch. None means this evidence is not panel-owned."""
    if type(physical) is not bool:
        return False
    from . import ordinary_primary_publication as g
    with _LOCK:
        held = _owned_aggregate(evidence)
        if held is None or len(held) != 5 or held[0] is not evidence:
            return None
        if held[1] is not epoch or held[2] is not native:
            return False
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    return (g._same_material(native, held[3])
            and _PANEL_LOOKUP_BINDING[2]('original_panel_decision_current')(evidence, held[4], physical=physical))


def original_panel_ticket(ticket):
    from . import ordinary_primary_publication as g
    evidence = g._g_read(ticket, 'evidence')
    with _LOCK:
        held = _owned_aggregate(evidence)
        return held is not None and len(held) == 5 and held[0] is evidence


def original_panel_material_witness(ticket):
    from . import ordinary_primary_publication as g
    evidence = g._g_read(ticket, 'evidence')
    with _LOCK:
        held = _owned_aggregate(evidence)
        if held is None or len(held) != 5 or held[0] is not evidence:
            return None
        return held[3][0]


def original_panel_accounting_packet(ticket):
    """Physical signed-invoice phase for ALL original accepted members."""
    from . import ordinary_primary_publication as g
    from .ordinary_generation_transition import _signed_pass_records, _freeze_billing, _thaw_billing
    evidence = g._g_read(ticket, 'evidence')
    with _LOCK:
        held = _owned_aggregate(evidence)
        if held is None or len(held) != 5 or held[0] is not evidence:
            return None
        decision = _owned_decision(evidence)
        state = _session(decision[1], published=True)
        members = tuple(state['members'])
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    _require(_PANEL_LOOKUP_BINDING[2]('original_panel_evidence_current')(evidence, held[1], held[2], physical=True),
             'accounting_original_source')
    contributors, total = [], 0.0
    attempts = set()
    signed_passes = {}
    accepted_passes = {}
    for _, member in members:
        receipt = member['receipt']
        reported, pending = _signed_pass_records(receipt.owner, state['config'])
        _require(not pending and receipt.owner.occurrence not in state['runtime']._unknown_calls,
                 'accounting_signed_pass_incomplete')
        pass_id=receipt.owner.pass_id
        pass_attempts={row['attempt_id'] for row in reported}
        _require(type(pass_id) is str and len(pass_attempts)==len(reported),
                 'accounting_signed_pass_shape')
        previous=signed_passes.get(pass_id)
        _require(previous is None or previous==pass_attempts,
                 'accounting_signed_pass_changed')
        signed_passes[pass_id]=pass_attempts
        accepted_passes.setdefault(pass_id,set())
        native_attempts={identity for identity,_ in member['invoices']}
        _require(len(native_attempts)==len(member['invoices'])
                 and not accepted_passes[pass_id].intersection(native_attempts),
                 'accounting_duplicate_invoice')
        accepted_passes[pass_id].update(native_attempts)
        reported=tuple(row for row in reported if row['attempt_id'] in native_attempts)
        _require(len(reported)==len(native_attempts)
                 and {row['attempt_id'] for row in reported}==native_attempts,
                 'accounting_member_invoice_missing')
        native_pins=dict(member['invoices'])
        _require(all(_snapshot(row)==native_pins[row['attempt_id']] for row in reported),
                 'accounting_member_invoice_fields')
        billing = member['billing']
        expected = _thaw_billing(billing[2])
        rows = [{k:r[k] for k in ('attempt_id','call_id','provider','model',
            'cost_usd','tokens_in','tokens_out','tokens_total')} for r in reported]
        _require(not pending and _freeze_billing(rows) == _freeze_billing(expected['reported_attempts']),
                 'accounting_signed_members_changed')
        for row in rows:
            _require(row['attempt_id'] not in attempts, 'accounting_duplicate_invoice')
            attempts.add(row['attempt_id'])
        total += billing[1]
        contributors.append(expected)
    # No arbitrary subset or sibling attribution becomes accounting authority:
    # every signed row of every actual member pass must be accepted EXACTLY once.
    _require(signed_passes and signed_passes==accepted_passes,
             'accounting_signed_pass_partition')
    fresh=(True,total,_freeze_billing(contributors))
    # held is original aggregate custody; its decision identifies the session.
    issued=_owned_decision(evidence)
    _require(issued is not None,'replacement_accounting_decision')
    replacement=_session_pin(issued[1])[10][3]
    if replacement is None:
        return fresh
    binding=_REPLACEMENT_BINDINGS[3]
    if not _original_scalar_function_binding_current(binding,None):
        raise ValueError('original_panel_replacement_accounting_changed')
    return binding[2](replacement,ticket,fresh)


def retire_original_panel_epoch(epoch):
    """Called only by original initial processor's final retirement endpoint."""
    from . import ordinary_primary_publication as g
    codes = tuple(c for c in g.original_initial_processor.__code__.co_consts
                  if type(c) is CodeType and c.co_name == 'run')
    # Retirement is nested inside run; bind that exact maintained code too.
    retirement = tuple(c for run in codes for c in run.co_consts
                       if type(c) is CodeType and c.co_name == 'retire')
    _require(_caller(retirement), 'epoch_retire_caller')
    with _LOCK:
        sessions = tuple(pin[0] for pin in _trusted_sessions()
                         if pin[2][_SESSION_NAMES.index('epoch')] is epoch)
        for session in sessions:
            try:
                state = _session(session,published=True)
            except (ValueError,KeyError,TypeError):
                _retire(session)
                continue
            ticket = g._g_read(epoch, 'ticket')
            owner_values, owner_current = _owner_current_metadata(state['owner'])
            registry_values = _fields(owner_values['registry'])
            publications = _occurrences(registry_values['primary_publications'])
            committed = dict.get(publications, owner_values['occurrence'])
            if (owner_current and ticket is not None and g._g_read(ticket, 'evidence') is state['decision']
                    and g._g_read(ticket, 'stage') == 'acknowledged'
                    and type(committed) is g._Committed
                    and g._g_read(g._g_read(committed, 'pending'), 'ticket') is ticket):
                # Preserve immutable original member custody for current ACK
                # readers; seal every producer endpoint against reentry.
                _change_session(session,seal=True)
                for _, member in state['members']:
                    if member['row'] is not None:
                        _ROWS.pop(id(member['row']), None)
            else:
                _retire(session)


def _trusted_sessions():
    if type(_SESSION_PINS) is not dict or any(type(key) is not int for key in _SESSION_PINS):
        raise ValueError('original_panel_cleanup_session_registry')
    pins = tuple(dict.values(_SESSION_PINS))
    for pin in pins:
        if type(pin) is not tuple or len(pin) != 11:
            raise ValueError('original_panel_cleanup_session_pin')
        if _session_pin(pin[0]) is not pin:
            raise ValueError('original_panel_cleanup_session_identity')
    return pins


def _retire(session):
    # Cleanup uses independent original custody, never malformed live state.
    pin = _session_pin(session)
    dict.__setitem__(pin[1],'closed',True)
    for key in pin[4]:
        member_pin = _idlookup(_MEMBER_PINS,id(key))
        if type(member_pin) is tuple and len(member_pin) == 3 and member_pin[0] is key:
            expected = member_pin[2]
            if (type(expected) is tuple and all(type(row) is tuple and len(row) == 2
                    and type(row[0]) is str for row in expected)):
                values = dict(expected)
                row, owner = dict.get(values,'row'),dict.get(values,'owner')
                if row is not None:
                    _ROWS.pop(id(row),None)
                if owner is not None:
                    _PARTICIPANTS.pop(id(owner),None)
        _MEMBERS.pop(id(key),None)
        _MEMBER_PINS.pop(id(key),None)
    if pin[5] is not None:
        _AGGREGATES.pop(id(pin[5]),None)
        _AGGREGATE_PINS.pop(id(pin[5]),None)
        _DECISIONS.pop(id(pin[5]),None)
        _DECISION_PINS.pop(id(pin[5]),None)
    _SESSIONS.pop(id(session),None)
    _SESSION_PINS.pop(id(session),None)


def retire_original_panel_runtime(runtime):
    _require(_caller(_codes()[6]), 'runtime_retire_caller')
    with _LOCK:
        for pin in _trusted_sessions():
            if pin[2][_SESSION_NAMES.index('runtime')] is runtime:
                _retire(pin[0])


def retire_original_panel(session):
    """Original orchestrator finally retires all late-worker authority."""
    _require(_caller((_codes()[0],)), 'retire_caller')
    with _LOCK:
        _retire(session)


# Original definition/factory witnesses. These hold weak references until an
# actual session owns source lifetimes; none is a generic native completion.
def record_original_panel_factory(wrapper, original, passes):
    if (type(_SC_CODES) is not tuple or len(_SC_CODES) != 4
            or any(type(code) is not CodeType for code in _SC_CODES)):
        raise ValueError('original_panel_self_consistency_definition_codes')
    from . import ordinary_primary_native as native
    from . import llm_review
    caller,parent = sys._getframe(1),sys._getframe(2)
    _require(_caller((_SC_CODES[0],)) and caller.f_globals is vars(native)
        and caller.f_locals.get('produced') is wrapper
        and caller.f_locals.get('original') is original
        and caller.f_locals.get('original_review_passes') is passes
        and parent.f_globals is vars(llm_review)
        and parent.f_code is llm_review.make_review_fn.__code__
        and parent.f_locals.get('original_review_passes') is passes
        and type(passes) is int and 2 <= passes <= 16,'factory_selection_caller')
    single,client = native._original_review_closure(original)
    functions = (wrapper,original,single)
    _require(all(type(fn) is FunctionType and fn.__defaults__ is None
        and fn.__kwdefaults__ is None for fn in functions),'factory_metadata')
    key = id(wrapper)
    from .ordinary_primary_publication import (_PANEL_WEAK_GC_CUSTODY,
        _PANEL_LOOKUP_BINDING,_original_scalar_function_binding_current)
    pending=_PANEL_WEAK_GC_CUSTODY[0]
    append_pending=_PANEL_WEAK_GC_CUSTODY[4]
    def gone(pointer):
        # GC may run under generation/native locks. This retained C operation
        # never waits for a semantic lock or deletes an id-reused newer row.
        append_pending(pending,(key,pointer))
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    _PANEL_LOOKUP_BINDING[2]('drain_original_panel_weak_metadata')(None)
    with _LOCK:
        _require(_idlookup(_FACTORY_SELECTIONS,key) is None,'factory_replay')
        _FACTORY_SELECTIONS[key] = (ref(wrapper,gone),ref(original),ref(single),ref(client),passes,
            tuple(fn.__code__ for fn in functions),tuple(fn.__globals__ for fn in functions))


def record_original_panel_configuration(runtime, config, context):
    if (type(_SC_CODES) is not tuple or len(_SC_CODES) != 4
            or any(type(code) is not CodeType for code in _SC_CODES)):
        raise ValueError('original_panel_self_consistency_definition_codes')
    from . import knowledge_resume_normal as normal
    frame = sys._getframe(1)
    _require(_caller((_SC_CODES[1],)) and frame.f_globals is vars(normal)
        and frame.f_locals.get('runtime') is runtime and frame.f_locals.get('config') is config
        and frame.f_locals.get('context') is context,'configuration_definition')
    from core.coverage.ordinary_commit import _read_g_fields
    fields = _read_g_fields(config,_SC_CONFIG_LAYOUT)
    models = fields['models']
    if type(models) not in (list, tuple):
        return False
    # Snapshot exact builtins before comparison; never retain the live model
    # list as issued policy or invoke foreign name equality/hash callbacks.
    models = tuple(models)
    cross_model = fields['multi_model'] is True
    if (type(fields['review_passes']) is not int
            or not (1 if cross_model else 2) <= fields['review_passes'] <= 16
            or type(fields['multi_model']) is not bool
            or fields['adversarial'] is not False
            or type(fields['profile']) is not str or fields['profile'] != 'deployed'
            or not (2 <= len(models) <= 16 if cross_model else len(models) == 1)
            or any(type(model) is not str or not model for model in models)
            or len(set(models)) != len(models)):
        return False
    data = _plain_fields(context,('target_fingerprint','configuration_fingerprint',
        'source_fingerprint','dependency_fingerprints'))
    fingerprint = data['configuration_fingerprint']
    _require(type(fingerprint) is str and len(fingerprint) == 64,'configuration_fingerprint')
    key = id(runtime)
    from .ordinary_primary_publication import (_PANEL_WEAK_GC_CUSTODY,
        _PANEL_LOOKUP_BINDING,_original_scalar_function_binding_current)
    pending=_PANEL_WEAK_GC_CUSTODY[1]
    append_pending=_PANEL_WEAK_GC_CUSTODY[4]
    def gone(pointer):
        # GC may run under generation/native locks. This retained C operation
        # never waits for a semantic lock or deletes an id-reused newer row.
        append_pending(pending,(key,pointer))
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    _PANEL_LOOKUP_BINDING[2]('drain_original_panel_weak_metadata')(runtime)
    with _LOCK:
        _require(_idlookup(_SC_BOOTSTRAPS,key) is None,'configuration_replay')
        _SC_BOOTSTRAPS[key] = (ref(runtime,gone),ref(config),ref(fields['llm_budget_client']),
            ref(fields['llm_budget_client']._attempt_reservation_store),(fields['review_passes'],models if cross_model else models[0],cross_model,False,'deployed'),fingerprint)
    return True


def original_cross_model_selected(runtime, config, passes):
    """The current cross-model width/names must match original configuration.

    This is selection custody, not a model/factory/evidence grant. Original
    per-model factory and model-override checks still precede every dispatch.
    """
    if type(passes) is not int or not 2 <= passes <= 16:
        return False
    try:
        with _LOCK:
            row = _idlookup(_SC_BOOTSTRAPS, id(runtime))
            if (type(row) is not tuple or len(row) != 6
                    or any(type(pointer) is not ref for pointer in row[:4])
                    or row[0]() is not runtime or row[1]() is not config
                    or type(row[4]) is not tuple or len(row[4]) != 5
                    or type(row[4][0]) is not int or not 1 <= row[4][0] <= 16
                    or type(row[4][1]) is not tuple or len(row[4][1]) != passes
                    or any(type(model) is not str or not model for model in row[4][1])
                    or row[4][2] is not True or row[4][3] is not False
                    or type(row[4][4]) is not str or row[4][4] != 'deployed'
                    or type(row[5]) is not str or len(row[5]) != 64):
                return False
            from core.coverage.ordinary_commit import _read_g_fields
            fields = _read_g_fields(config, _SC_CONFIG_LAYOUT)
            run = _fields(runtime)
            models = fields['models']
            if type(models) not in (list, tuple):
                return False
            models = tuple(models)
            if (len(models) != passes
                    or any(type(model) is not str or not model for model in models)
                    or models != row[4][1]
                    or type(fields['review_passes']) is not int
                    or fields['review_passes'] != row[4][0]
                    or fields['multi_model'] is not True or fields['adversarial'] is not False
                    or type(fields['profile']) is not str or fields['profile'] != 'deployed'
                    or run['_closed'] is not False or run['_accounting_config'] is not config
                    or fields['llm_budget_client'] is not row[2]()
                    or _fields(row[2]())['_attempt_reservation_store'] is not row[3]()):
                return False
            return True
    except (ValueError, KeyError, TypeError):
        return False


def original_self_consistency_selected(runtime, config, passes):
    if type(passes) is not int or not 2 <= passes <= 16:
        return False
    try:
        with _LOCK:
            row = _idlookup(_SC_BOOTSTRAPS,id(runtime))
            if (type(row) is not tuple or len(row) != 6
                    or any(type(pointer) is not ref for pointer in row[:4])
                    or row[0]() is not runtime or row[1]() is not config
                    or type(row[4]) is not tuple or len(row[4]) != 5
                    or type(row[4][0]) is not int or row[4][0] != passes
                    or type(row[4][1]) is not str or row[4][2] is not False or row[4][3] is not False
                    or type(row[4][4]) is not str or row[4][4] != 'deployed'
                    or type(row[5]) is not str or len(row[5]) != 64):
                return False
            from core.coverage.ordinary_commit import _read_g_fields
            fields = _read_g_fields(config,_SC_CONFIG_LAYOUT)
            run = _fields(runtime)
            models = fields['models']
            if (type(models) not in (list,tuple) or len(models) != 1
                    or type(models[0]) is not str or type(fields['review_passes']) is not int
                    or fields['review_passes'] != passes or models[0] != row[4][1]
                    or fields['multi_model'] is not False or fields['adversarial'] is not False
                    or type(fields['profile']) is not str or fields['profile'] != 'deployed'
                    or run['_closed'] is not False or run['_accounting_config'] is not config
                    or fields['llm_budget_client'] is not row[2]()
                    or _fields(row[2]())['_attempt_reservation_store'] is not row[3]()):
                return False
            mapping = _plain_fields(fields['review_fns_by_model'],(models[0],))
            wrapper = mapping[models[0]]
            factory = _idlookup(_FACTORY_SELECTIONS,id(wrapper))
            if (type(factory) is not tuple or len(factory) != 7
                    or any(type(pointer) is not ref for pointer in factory[:4])
                    or factory[0]() is not wrapper or factory[3]() is not row[2]()
                    or type(factory[4]) is not int or factory[4] != passes
                    or type(factory[5]) is not tuple or len(factory[5]) != 3
                    or type(factory[6]) is not tuple or len(factory[6]) != 3):
                return False
            functions = (wrapper,factory[1](),factory[2]())
            if any(type(fn) is not FunctionType or fn.__code__ is not code
                    or fn.__globals__ is not namespace or fn.__defaults__ is not None
                    or fn.__kwdefaults__ is not None for fn,code,namespace in zip(functions,factory[5],factory[6])):
                return False
            wrapper_cells = dict(zip(wrapper.__code__.co_freevars,
                (cell.cell_contents for cell in wrapper.__closure__ or ())))
            original_cells = dict(zip(functions[1].__code__.co_freevars,
                (cell.cell_contents for cell in functions[1].__closure__ or ())))
            single_cells = dict(zip(functions[2].__code__.co_freevars,
                (cell.cell_contents for cell in functions[2].__closure__ or ())))
            return (wrapper_cells.get('original') is functions[1]
                and wrapper_cells.get('single') is functions[2] and wrapper_cells.get('client') is row[2]()
                and original_cells.get('_single_pass') is functions[2]
                and single_cells.get('llm_client') is row[2]())
    except (ValueError,KeyError,TypeError):
        return False


def bind_original_panel_handles(session, handles):
    if (type(_SC_CODES) is not tuple or len(_SC_CODES) != 4
            or any(type(code) is not CodeType for code in _SC_CODES)):
        raise ValueError('original_panel_self_consistency_definition_codes')
    from . import multi_review
    frame = sys._getframe(1)
    _require(_caller(_SC_CODES[2:]) and frame.f_globals is vars(multi_review)
        and frame.f_locals.get('handles') is handles
        and frame.f_locals.get('original_panel_session') is session,'handle_definition')
    with _LOCK:
        state = _session(session)
        family = _session_pin(session)[10][0]
        _require(type(handles) is list and len(handles) == len(state['handles'])
            and _idlookup(_HANDLE_SETS,id(session)) is None,'handle_set_replay')
        held = []
        for index,handle in enumerate(handles):
            values = _fields(handle)
            model = state['selected'][state['handles'][index]][3]
            _require(type(values['model_name']) is str and values['model_name'] == model
                and type(values['real_model']) is str and values['real_model'] == ''
                and ((family == 'same-model' and type(values['slot']) is int and values['slot'] == index)
                    or (family == 'cross-model' and values['slot'] is None)), 'handle_slot_model')
            _require(_idlookup(_HANDLE_PINS,id(handle)) is None,'handle_replay')
            row = (handle,session,index,state['handles'][index],tuple(values.values()),state['runtime'])
            _HANDLE_PINS[id(handle)] = row
            held.append(row)
        _HANDLE_SETS[id(session)] = (session,tuple(handles),tuple(held),state['handles'],state['runtime'])


def original_panel_dispatch_keys(session, handles):
    from . import multi_review
    from core.llm.multi_model import dispatch
    frame = sys._getframe(1)
    _require(_caller((_codes()[3],)) and frame.f_globals is vars(dispatch)
        and frame.f_locals.get('models') is handles
        and frame.f_locals.get('original_panel_session') is session,'dispatch_original_handles')
    with _LOCK:
        state = _session(session)
        row = _idlookup(_HANDLE_SETS,id(session))
        _require(type(row) is tuple and len(row) == 5 and row[0] is session
            and type(row[1]) is tuple and 2 <= len(row[1]) <= 16
            and type(row[2]) is tuple and len(row[2]) == len(row[1])
            and row[4] is state['runtime']
            and type(handles) is list and len(handles) == len(row[1])
            and all(a is b for a,b in zip(handles,row[1]))
            and row[3] is state['handles'],'dispatch_handle_identity')
        for handle,pin in zip(handles,row[2]):
            _require(type(pin) is tuple and len(pin) == 6 and pin[0] is handle
                and pin[1] is session and type(pin[2]) is int and type(pin[3]) is str
                and type(pin[4]) is tuple and len(pin[4]) == 3
                and type(pin[4][0]) is str and type(pin[4][1]) is str
                and (pin[4][2] is None or type(pin[4][2]) is int)
                and _idlookup(_HANDLE_PINS,id(handle)) is pin
                and all(a is b for a,b in zip(tuple(_fields(handle).values()),pin[4])),
                'dispatch_handle_metadata')
        _require(frame.f_locals.get('original_dispatch_keys') is None
            and 'per_model_raw' not in frame.f_locals
            and _idlookup(_ADAPTER_PINS,id(session)) is None,'adapter_original_enrollment')
        adapter = frame.f_locals.get('adapter')
        family = _session_pin(session)[10][0]
        expected_class = (multi_review.OriginalSelfConsistencyAdapter
            if family == 'same-model' else multi_review.AuditVerdictAdapter)
        _require(type(adapter) is expected_class,'adapter_original_instance')
        owner,dictionary,_ = _SC_ADAPTER_CUSTODY[5]
        storage = GetSetDescriptorType.__get__(dictionary,adapter,owner)
        fields = _plain_fields(storage,('_scorecard','_priors_by_class'))
        reviewers = frame.f_locals.get('reviewers')
        _require(len(fields) == 2 and type(reviewers) is list and len(reviewers) == 0
            and frame.f_locals.get('aggregator') is None,'adapter_original_fields_or_role')
        source_model = None
        if family == 'same-model':
            source_model = _fields(adapter)['_source_model']
            _require(type(source_model) is str and source_model == state['selected']['slot:0'][3],
                'adapter_original_same_model')
        _ADAPTER_PINS[id(session)] = (session,adapter,storage,
            (fields['_scorecard'],fields['_priors_by_class']),source_model,state['runtime'],reviewers)
        return row[3]



def original_panel_handle_model(session, handle):
    from . import multi_review
    frame = sys._getframe(1)
    _require(_caller(_codes()[2]) and frame.f_globals is vars(multi_review)
        and frame.f_locals.get('model') is handle
        and frame.f_locals.get('original_panel_session') is session,'task_original_handle')
    with _LOCK:
        _session(session)
        pin = _idlookup(_HANDLE_PINS,id(handle))
        _require(type(pin) is tuple and len(pin) == 6 and pin[0] is handle and pin[1] is session
            and type(pin[4]) is tuple and len(pin[4]) == 3
            and type(pin[4][0]) is str and type(pin[4][1]) is str
            and (pin[4][2] is None or type(pin[4][2]) is int)
            and all(a is b for a,b in zip(tuple(_fields(handle).values()),pin[4])),
            'task_original_handle_metadata')
        return pin[4][0]



def original_panel_adapter_current(session, adapter):
    """Pure original instance/role currentness; NEVER enroll after dispatch."""
    from . import multi_review
    from core.llm.multi_model import dispatch
    caller = sys._getframe(1)
    original = caller if caller.f_code is _codes()[3] else caller.f_back
    if (original is None or original.f_code is not _codes()[3]
            or original.f_globals is not vars(dispatch)
            or original.f_locals.get('original_panel_session') is not session
            or original.f_locals.get('adapter') is not adapter):
        return False
    try:
        with _LOCK:
            state = _session(session)
            pin = _idlookup(_ADAPTER_PINS,id(session))
            family = _session_pin(session)[10][0]
            expected_class = (multi_review.OriginalSelfConsistencyAdapter
                if family == 'same-model' else multi_review.AuditVerdictAdapter)
            if (type(pin) is not tuple or len(pin) != 7 or pin[0] is not session or pin[1] is not adapter
                    or pin[5] is not state['runtime'] or type(adapter) is not expected_class
                    or type(pin[2]) is not dict or type(pin[3]) is not tuple or len(pin[3]) != 2
                    or type(pin[6]) is not list or len(pin[6]) != 0
                    or original.f_locals.get('reviewers') is not pin[6]
                    or original.f_locals.get('aggregator') is not None):
                return False
            failed = original.f_locals.get('failed_models')
            raw = _plain_fields(original.f_locals.get('per_model_raw'),state['handles'])
            if (type(failed) is not list or len(failed) != 0
                    or len(raw) != len(state['handles']) or len(state['members']) != len(state['handles'])):
                return False
            for _,member in state['members']:
                rows = dict.get(raw,member['dispatch_key'])
                if (type(rows) is not list or len(rows) != 1 or rows[0] is not member['copied']
                        or member['outcome'] is None or member['evidence'] is None
                        or member['row'] is None or member['copied'] is None
                        or _snapshot(member['row']) != member['row_pin']
                        or _snapshot(member['copied']) != member['copy_pin']):
                    return False
            owner,dictionary,_ = _SC_ADAPTER_CUSTODY[5]
            storage = GetSetDescriptorType.__get__(dictionary,adapter,owner)
            fields = _plain_fields(storage,('_scorecard','_priors_by_class'))
            if (storage is not pin[2] or len(fields) != 2
                    or fields['_scorecard'] is not pin[3][0] or fields['_priors_by_class'] is not pin[3][1]):
                return False
            if family == 'same-model':
                return type(pin[4]) is str and _fields(adapter)['_source_model'] is pin[4]
            return pin[4] is None
    except (ValueError,KeyError,TypeError):
        return False



def original_panel_replacement_current(session,*,physical=False):
    if type(physical) is not bool:
        return False
    pin=_session_pin(session)
    generation=pin[10][3]
    if generation is None:
        return True
    epoch=pin[2][_SESSION_NAMES.index('epoch')]
    binding=_REPLACEMENT_BINDINGS[1]
    from .ordinary_primary_publication import _original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(binding,(('physical',False),)):
        return False
    return binding[2](generation,epoch,physical=physical)


def original_panel_replacement_attempt(runtime,config,ctx,origin,attempt_id,owner,receipt):
    _require(_caller(_codes()[4]),'replacement_attempt_not_runtime')
    key=_WORKER.get()
    if key is None:
        return False
    with _LOCK:
        member=_member_lookup(key)[1]
        state=_session(member['session'])
        generation=_session_pin(member['session'])[10][3]
        if generation is None:
            return False
        _require(state['runtime'] is runtime and state['config'] is config
            and member['context'] is ctx and member['owner'] is owner
            and receipt.owner is owner and receipt.context is ctx and receipt.origin is origin
            and type(attempt_id) is str and owner.attempt_id is attempt_id
            and dict.get(member,'replacement_declaration') is None,'replacement_attempt_namespace')
    from .ordinary_primary_publication import _original_scalar_function_binding_current
    binding=_REPLACEMENT_BINDINGS[4]
    if not _original_scalar_function_binding_current(binding,None):
        raise ValueError('original_panel_replacement_source_reader_changed')
    source=binding[2](receipt)
    from .ordinary_generation_transition import _record_field
    predecessor=_record_field(generation,'predecessor')
    prior_source=_record_field(predecessor,'source')
    _require(receipt.current(ctx) and source==prior_source
        and original_panel_replacement_current(member['session'],physical=True),
        'replacement_attempt_source_changed')
    with _LOCK:
        _session(member['session'])
        _require(_member_lookup(key)[1] is member,'replacement_attempt_member_changed')
        _change_member(key,{'replacement_declaration':(owner,receipt,origin,attempt_id,source)})
    return True


def original_panel_replacement_failure(runtime,config,ctx,origin,attempt_id,owner,receipt,error):
    _require(_caller(_codes()[4]),'replacement_failure_not_runtime')
    key=_WORKER.get()
    if key is None:
        return False
    with _LOCK:
        member=_member_lookup(key)[1]
        state=_session(member['session'])
        if _session_pin(member['session'])[10][3] is None:
            return False
        declared=dict.get(member,'replacement_declaration')
        _require(type(declared) is tuple and len(declared)==5
            and all(a is b for a,b in zip(declared[:4],(owner,receipt,origin,attempt_id)))
            and state['runtime'] is runtime and state['config'] is config and member['context'] is ctx,
            'replacement_failure_namespace')
        _change_member(key,{'replacement_error':error})
    # This is a failed participant observation, never a single-native failure
    # disposition or a reason to revive the predecessor's old live owner.
    return True



def record_original_panel_processed_replacement(ticket,outcome,material):
    """Original G processing end links its actual derived FORCE candidate.

    Aggregate binding precedes legitimate finding/reachability derivation.
    Only the authenticated G processed boundary may advance that identity;
    signed publication and the final canonical receiver remain independent.
    """
    frame=sys._getframe(1)
    from . import ordinary_primary_publication as g
    binding=_REPLACEMENT_RESULT_CUSTODY[13]
    _require(g._original_scalar_function_binding_current(binding,None)
        and frame.f_code is binding[3] and frame.f_globals is binding[0]
        and frame.f_locals.get('ticket') is ticket and frame.f_locals.get('outcome') is outcome
        and frame.f_locals.get('complete') is material,'processed_replacement_not_original_G_end')
    from .ordinary_generation_transition import _record_field,_Projection
    projection=g._g_read(ticket,'generation_projection')
    if projection is None:return False
    if type(projection) is not _Projection:return False
    role=_record_field(projection,'role')
    _require(type(role) is str,'processed_replacement_role_shape')
    if role!='actual-original-forced-source-panel-replacement':return False
    generation=_record_field(projection,'generation')
    epoch=g._g_read(ticket,'epoch')
    force=_REPLACEMENT_RESULT_CUSTODY[5].get()
    record=dict.get(_FORCED_RESTORATION_PINS,id(force))
    _require(type(record) is tuple and len(record)==4
        and dict.get(_FORCED_RESTORATIONS,id(force)) is record
        and type(record[0]) is tuple and len(record[0])==14
        and type(record[0][0]) is ref and record[0][0]() is force and record[0][1] is generation
        and record[0][6] is g._g_read(epoch,'result')
        and type(record[1]) is tuple and len(record[1])==2
        and record[2] is False and record[3] is False,'processed_replacement_original_record')
    original,cost=record[1]
    _require(type(cost) in (int,float) and 0<=cost<1000000000
        and g._ticket(original) is ticket and g._ticket(outcome) is ticket
        and g._g_read(epoch,'ticket') is ticket and g._g_read(ticket,'outcome') is outcome
        and type(g._g_read(ticket,'stage')) is str and g._g_read(ticket,'stage')=='processed' and g._g_read(ticket,'material') is material
        and type(g._g_read(outcome,'cost_usd')) in (int,float)
        and g._g_read(outcome,'cost_usd')==cost,
        'processed_replacement_original_candidate')
    occurrence=tuple(g._g_read(outcome,name) for name in ('file','function','line'))
    prior_occurrence=tuple(g._g_read(original,name) for name in ('file','function','line'))
    _require(_key(occurrence) and _key(prior_occurrence) and occurrence==prior_occurrence,
        'processed_replacement_occurrence_changed')
    from .ordinary_generation_transition import projected_scope_current
    _require(projected_scope_current(ticket,outcome,physical=True)
        and g._native_physical(ticket) and g._same_material(outcome,material),
        'processed_replacement_source_or_material_changed')
    issued=(record[0],(outcome,cost,(generation,ticket,original,material)),False,False)
    from .assessment_publication import _RUN_OWNER_LOCK
    from . import ordinary_primary_native as native
    runtime=g._g_read(epoch,'runtime')
    with _RUN_OWNER_LOCK,runtime._assessment_owners.lock,runtime._lock,native._LOCK,_LOCK:
        native_current=g._native_pure(ticket)
        material_current=g._same_material(outcome,material)
        _require(native_current and material_current and dict.get(_FORCED_RESTORATIONS,id(force)) is record
            and dict.get(_FORCED_RESTORATION_PINS,id(force)) is record
            and _REPLACEMENT_RESULT_CUSTODY[5].get() is force
            and g._g_read(epoch,'ticket') is ticket and g._g_read(ticket,'outcome') is outcome
            and type(g._g_read(ticket,'stage')) is str and g._g_read(ticket,'stage')=='processed' and g._g_read(ticket,'material') is material
            and g._ticket(outcome) is ticket, 'processed_replacement_CAS_changed')
        try:
            dict.__setitem__(_FORCED_RESTORATIONS,id(force),issued)
            dict.__setitem__(_FORCED_RESTORATION_PINS,id(force),issued)
        except BaseException:
            dict.__setitem__(_FORCED_RESTORATIONS,id(force),record)
            dict.__setitem__(_FORCED_RESTORATION_PINS,id(force),record)
            raise
    return True


def publish_original_panel_replacement(outcome,acknowledgement,gap,result,reviewed_outcomes):
    """Original FORCE-only canonical receive after unchanged source side effects."""
    from . import ordinary_primary_publication as g
    _require(g._caller(g._PROCESSOR_CODE),'replacement_canonical_not_original_processor')
    frame=sys._getframe(1)
    ticket=g._ticket(outcome)
    if ticket is None:
        return False
    from .ordinary_generation_transition import _record_field,_Projection
    projection=g._g_read(ticket,'generation_projection')
    if projection is None:
        return False
    if (type(projection) is not _Projection
            or _record_field(projection,'role')!='actual-original-forced-source-panel-replacement'):
        return False
    epoch=g._g_read(ticket,'epoch')
    generation=_record_field(projection,'generation')
    issued=_owned_decision(g._g_read(ticket,'evidence'))
    _require(issued is not None,'replacement_canonical_decision_missing')
    session=issued[1]
    _require(_session_pin(session)[10][3] is generation
        and g._g_read(epoch,'result') is result and g._g_read(epoch,'gap') is gap
        and all(frame.f_locals.get(name) is child for name,child in (
            ('outcome',outcome),('acknowledgement',acknowledgement),('gap',gap),
            ('result',result),('reviewed_outcomes',reviewed_outcomes))),
        'replacement_canonical_original_arguments')
    owner_layout,owner_dictionary,result_layout,result_dictionary,tally_binding,variable,config_layout,generation_layout,projection_layout,sealed_layout=_REPLACEMENT_RESULT_CUSTODY[:10]
    from core.coverage.ordinary_commit import _check_g_layout,_read_g_fields
    _check_g_layout(owner_layout);_check_g_layout(result_layout)
    force=variable.get()
    fields=_read_g_fields(force,owner_layout)
    restoration=dict.get(_FORCED_RESTORATIONS,id(force))
    _require(restoration is not None and restoration is dict.get(_FORCED_RESTORATION_PINS,id(force))
        and restoration[0][0]() is force
        and restoration[0][1] is generation and restoration[0][6] is result
        and type(restoration[1]) is tuple and len(restoration[1])==3
        and restoration[1][0] is outcome
        and type(restoration[1][2]) is tuple and len(restoration[1][2])==4
        and restoration[1][2][0] is generation and restoration[1][2][1] is ticket
        and type(restoration[1][2][3]) is tuple and len(restoration[1][2][3])==5
        and restoration[2] is False and restoration[3] is False,
        'replacement_canonical_restoration_custody')
    predecessor=_record_field(generation,'predecessor')
    prior=_record_field(_record_field(predecessor,'ticket'),'outcome')
    _require(fields['_ordinary_G_generation'] is generation and fields['prior'] is prior
        and fields['untallied'] is True and fields['published'] is outcome
        and fields['acknowledgement'] is acknowledgement
        and fields['published_cost_booked'] is False,'replacement_canonical_original_owner')
    original_fields=tuple(fields.items())
    generation_fields=tuple(_read_g_fields(generation,generation_layout).items())
    projection_fields=tuple(_read_g_fields(projection,projection_layout).items())
    sealed_fields=tuple(_read_g_fields(predecessor,sealed_layout).items())
    config=g._g_read(epoch,'config')
    _require(_read_g_fields(config,config_layout)['_verdicts_finalized'] is False,
        'replacement_canonical_config_finalized')
    force_raw=GetSetDescriptorType.__get__(owner_dictionary,force,owner_layout[0])
    snapshot=g._reasoned_result_snapshot(result)
    _require(snapshot is not None,'replacement_canonical_result_unavailable')
    raw=GetSetDescriptorType.__get__(result_dictionary,result,result_layout[0])
    _require(type(raw) is dict and len(raw)<=4096 and frozenset(map(id,map(type,dict.keys(raw)))).issubset((id(str),)),
        'replacement_canonical_result_namespace')
    owner=g._g_read(ticket,'receipt').owner
    owner_data=g._reasoned_owner_data(owner)
    storage=g._reasoned_storage_record(epoch)
    _require(owner_data is not None and storage is not None,'replacement_canonical_owner_storage')
    key=owner_data['occurrence']
    _require(type(key) is tuple and len(key)==3 and type(key[0]) is str and type(key[1]) is str
        and type(key[2]) is int and type(fields['occurrence']) is tuple
        and len(fields['occurrence'])==3
        and type(fields['occurrence'][0]) is str and type(fields['occurrence'][1]) is str
        and type(fields['occurrence'][2]) is int and fields['occurrence']==key,
        'replacement_canonical_occurrence')
    owner_pin=tuple(owner_data[name] for name in g._REASONED_OWNER_NAMES)
    map_key=key[0]+':'+key[1]
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING,_original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    map_storage,map_token,map_claim=_PANEL_LOOKUP_BINDING[2]('original_panel_claim_map_storage')(
        force,result,reviewed_outcomes,key)
    map_class,map_layout,lock_type,_,_,_,_=_REPLACEMENT_RESULT_CUSTODY[14]
    map_data,map_lock=map_storage[1:]
    map_absent=_REPLACEMENT_RESULT_CUSTODY[14][6]
    if type(reviewed_outcomes) is map_class:
        map_fields=_read_g_fields(reviewed_outcomes,map_layout)
        _require(map_fields['_data'] is map_data and map_fields['_lock'] is map_lock
            and type(map_lock) is lock_type,'replacement_canonical_review_map_storage')
    else:
        _require((type(reviewed_outcomes) is dict and map_data is reviewed_outcomes and map_lock is None)
            or (reviewed_outcomes is None and map_data is None and map_lock is None),
            'replacement_canonical_review_map_type')
    if map_lock is not None and lock_type.acquire(map_lock,False) is not True:
        raise ValueError('replacement_canonical_review_map_busy')
    try:
        _require(map_data is None or (type(map_data) is dict and len(map_data)<=100000
            and frozenset(map(id,map(type,dict.keys(map_data)))).issubset((id(str),))
            and dict.get(map_data,map_key) is outcome),'replacement_canonical_review_map')
    finally:
        if map_lock is not None:lock_type.release(map_lock)
    material=g._g_read(ticket,'material')
    _require(type(material) is tuple and len(material)==5 and type(material[4]) is tuple
        and len(material[4])<=512 and all(type(row) is tuple and len(row)==2 and type(row[0]) is str
            for row in material[4]),'replacement_canonical_material_shape')
    pins=dict(material[4])
    _require(len(pins)==len(material[4]),'replacement_canonical_material_keys')
    status_pin,cost_pin,error_pin=(pins.get(name) for name in ('status','cost_usd','error_class'))
    # Exact maintained G schema: _g_builtin_pin uses type identities and
    # native primitive values, independently of the A-F string-tag schema.
    _require(type(status_pin) is tuple and len(status_pin)==2 and status_pin[0] is str
        and type(status_pin[1]) is str and type(cost_pin) is tuple and len(cost_pin)==2
        and (cost_pin[0] is int or cost_pin[0] is float) and type(cost_pin[1]) is cost_pin[0]
        and type(error_pin) is tuple and len(error_pin)==2
        and ((error_pin[0] is str and type(error_pin[1]) is str)
            or (error_pin[0] is type(None) and error_pin[1] is None)),
        'replacement_canonical_material_values')
    status,cost,error_class=status_pin[1],cost_pin[1],error_pin[1]
    # Physical source/artifact checks precede every semantic lock.
    committed=g.require_original_completion_or_publication(outcome)
    _require(original_panel_replacement_current(session,physical=True)
        and committed is not None,'replacement_canonical_ACK_not_current')
    from .assessment_publication import _RUN_OWNER_LOCK
    from .ordinary_primary_publication import _original_scalar_function_binding_current
    with snapshot[0]:
        if map_lock is not None and lock_type.acquire(map_lock,False) is not True:
            raise ValueError('replacement_canonical_final_map_busy')
        try:
            with _RUN_OWNER_LOCK,storage[8],storage[7]:
                if (not g._processed_pure(ticket,outcome)
                        or not g._reasoned_owner_current(owner,owner_pin)
                        or g._reasoned_storage_record(epoch) is not storage):
                    raise ValueError('replacement_canonical_guard_changed')
                # Retained C fields/pointers repeat after the final G delegate. No IO,
                # new native owner or historical mutable-prior remeasurement follows.
                _check_g_layout(owner_layout);_check_g_layout(result_layout)
                current=_read_g_fields(force,owner_layout)
                if type(reviewed_outcomes) is map_class:
                    current_map=_read_g_fields(reviewed_outcomes,map_layout)
                    _require(current_map['_data'] is map_data and current_map['_lock'] is map_lock,
                        'replacement_canonical_final_map_storage')
                _require(map_storage[0] is reviewed_outcomes
                    and dict.get(_PANEL_CLAIM_BY_OWNER,id(force)) is map_token
                    and dict.get(_PANEL_CLAIM_PINS,id(map_token)) is map_claim
                    and dict.get(_PANEL_CLAIMS,id(map_token)) is map_claim
                    and map_claim[1][16] is map_storage,'replacement_canonical_final_map_identity')
                final_generation=_read_g_fields(generation,generation_layout)
                final_projection=_read_g_fields(projection,projection_layout)
                final_sealed=_read_g_fields(predecessor,sealed_layout)
                _read_g_fields(result,result_layout)
                if (variable.get() is not force or any(current[name] is not value for name,value in original_fields)
                        or not g._reasoned_result_current(result,snapshot)
                        or any(final_generation[name] is not value for name,value in generation_fields)
                        or any(final_projection[name] is not value for name,value in projection_fields)
                        or any(final_sealed[name] is not value for name,value in sealed_fields)
                        or not g._same_material(dict(sealed_fields)['value'],dict(sealed_fields)['material'])
                        or _read_g_fields(config,config_layout)['_verdicts_finalized'] is not False
                        or (map_data is not None and (type(map_data) is not dict or len(map_data)>100000
                            or not frozenset(map(id,map(type,dict.keys(map_data)))).issubset((id(str),))))
                        or g._g_read(ticket,'material') is not material or not g._same_material(outcome,material)
                        or dict.get(storage[5],key) is not committed
                        or (map_data is not None and dict.get(map_data,map_key) is not outcome)
                        or dict.get(_FORCED_RESTORATIONS,id(force)) is not restoration
                        or dict.get(_FORCED_RESTORATION_PINS,id(force)) is not restoration
                        or not _original_scalar_function_binding_current(tally_binding,
                            (('append',True),('reused',False),('book_cost',True)))
                        or dict.get(tally_binding[0],'_initial_review_replacement') is not variable):
                    raise ValueError('replacement_canonical_CAS_changed')
                counters=('reviewed','reused_from_prior','findings','suspicious','clean','dormant','errors')
                errors=dict.get(raw,'error_counts')
                total=dict.get(raw,'total_cost_usd')
                if (any(type(dict.get(raw,name)) is not int for name in counters)
                        or type(total) not in (int,float) or type(errors) is not dict or len(errors)>256
                        or any(type(name) is not str or type(count) is not int for name,count in dict.items(errors))
                        or any(occurrence==key for _,occurrence in snapshot[2])):
                    raise ValueError('replacement_canonical_counter_or_slot_changed')
                saved={name:dict.get(raw,name) for name in (*counters,'total_cost_usd')}
                saved['error_counts']=dict(errors)
                previous_outcomes=tuple(snapshot[1])
                if (type(status) is not str or status not in (_AUDIT_STATUS_FINDING, _AUDIT_STATUS_SUSPICIOUS, _AUDIT_STATUS_CLEAN, _AUDIT_STATUS_DORMANT, _AUDIT_STATUS_DARK, _AUDIT_STATUS_ERROR,)
                        or type(cost) not in (int,float) or not 0<=cost<1000000000
                        or (error_class is not None and type(error_class) is not str)):
                    raise ValueError('replacement_canonical_tally_values_changed')
                updates={name:dict.get(raw,name) for name in counters}
                updates['reviewed']+=1
                selected={'finding':'findings','suspicious':'suspicious','clean':'clean',
                          'dormant':'dormant','dark':'dormant','error':'errors'}[status]
                updates[selected]+=1
                updates['total_cost_usd']=total+cost
                updates['error_counts']=dict(errors)
                if status=='error' and error_class:
                    updates['error_counts'][error_class]=updates['error_counts'].get(error_class,0)+1
                if (dict.get(_FORCED_RESTORATIONS,id(force)) is not restoration
                        or dict.get(_FORCED_RESTORATION_PINS,id(force)) is not restoration):
                    raise ValueError('original_panel_restoration_adoption_state_changed')
                # Inline final custody repeat AFTER the last original material /
                # metadata delegate. No Python checker or wrapper protocol may
                # reopen the validation window before canonical mutation.
                if type(reviewed_outcomes) is map_class:
                    if type.__getattribute__(map_class,'__mro__') is not map_layout[2]:
                        raise ValueError('replacement_canonical_last_map_layout')
                    for base,name,original_descriptor in map_layout[5]:
                        if type.__getattribute__(base,'__dict__').get(name,map_absent) is not original_descriptor:
                            raise ValueError('replacement_canonical_last_map_descriptor')
                    if (MemberDescriptorType.__get__(map_layout[4][0],reviewed_outcomes,map_class) is not map_data
                            or MemberDescriptorType.__get__(map_layout[4][1],reviewed_outcomes,map_class) is not map_lock):
                        raise ValueError('replacement_canonical_last_map_storage')
                if (type(_PANEL_CLAIMS) is not dict or type(_PANEL_CLAIM_PINS) is not dict
                        or type(_PANEL_CLAIM_BY_OWNER) is not dict or type(_PANEL_CLAIM_BY_SLOT) is not dict
                        or any(type(identity) is not int for identity in dict.keys(_PANEL_CLAIMS))
                        or any(type(identity) is not int for identity in dict.keys(_PANEL_CLAIM_PINS))
                        or any(type(identity) is not int for identity in dict.keys(_PANEL_CLAIM_BY_OWNER))
                        or any(type(site) is not tuple or len(site)!=4 or type(site[0]) is not int
                            or type(site[1]) is not str or type(site[2]) is not str or type(site[3]) is not int
                            for site in dict.keys(_PANEL_CLAIM_BY_SLOT))
                        or dict.get(_PANEL_CLAIM_BY_OWNER,id(force)) is not map_token
                        or dict.get(_PANEL_CLAIM_PINS,id(map_token)) is not map_claim
                        or dict.get(_PANEL_CLAIMS,id(map_token)) is not map_claim
                        or dict.get(_PANEL_CLAIM_BY_SLOT,(id(result),*key)) is not map_token
                        or map_claim[1][2] is not reviewed_outcomes or map_claim[1][16] is not map_storage
                        or map_storage[0] is not reviewed_outcomes
                        or (map_data is not None and (type(map_data) is not dict or len(map_data)>100000
                            or not frozenset(map(id,map(type,dict.keys(map_data)))).issubset((id(str),))
                            or dict.get(map_data,map_key) is not outcome))):
                    raise ValueError('replacement_canonical_last_map_claim')
                # Exact closed primitive form of the retained original tally policy.
                # No Python tally/helper or dynamic owner getter runs under these locks.
                try:
                    for name,value in updates.items():dict.__setitem__(raw,name,value)
                    dict.__setitem__(force_raw,'published_cost_booked',True)
                    adopted=(restoration[0],restoration[1],True,False)
                    dict.__setitem__(_FORCED_RESTORATIONS,id(force),adopted)
                    dict.__setitem__(_FORCED_RESTORATION_PINS,id(force),adopted)
                    list.append(snapshot[1],outcome)
                except BaseException:
                    # Exact primary survives; restoration itself never calls a live
                    # setter/helper and keeps removed original references alive.
                    list.__setitem__(snapshot[1],slice(None),previous_outcomes)
                    for name,value in saved.items():dict.__setitem__(raw,name,value)
                    dict.__setitem__(force_raw,'published_cost_booked',False)
                    dict.__setitem__(_FORCED_RESTORATIONS,id(force),restoration)
                    dict.__setitem__(_FORCED_RESTORATION_PINS,id(force),restoration)
                    raise
        finally:
            if map_lock is not None:lock_type.release(map_lock)
    return True


def restore_original_panel_replacement(owner,result,reviewed_outcomes):
    """Restore original canonical DATA after denied FORCE adoption.

    A durable new G row remains valid historical DATA. It cannot bypass the
    separately required original canonical receiver through legacy restoration.
    """
    import sys
    if sys._getframe(1).f_code is not _REPLACEMENT_RESULT_CUSTODY[10]:
        raise ValueError('original_panel_restoration_not_original_outer')
    # Independent issuance/transition pin is authoritative. Never bless a
    # changed live row as the next restoration baseline, even for denial.
    record=dict.get(_FORCED_RESTORATION_PINS,id(owner))
    live_record=dict.get(_FORCED_RESTORATIONS,id(owner))
    if record is None:
        return False
    from weakref import ReferenceType
    if (type(record) is not tuple or len(record)!=4 or type(record[0]) is not tuple
            or len(record[0])!=14 or type(record[0][0]) is not ReferenceType):
        raise ValueError('original_panel_restoration_original_pin_changed')
    row,candidate,adopted,restored=record
    if row[0]() is not owner:
        return False
    if (type(adopted) is not bool or type(restored) is not bool or type(row[11]) is not bool
            or type(row[5]) is not tuple or len(row[5])!=3
            or type(row[5][0]) is not str or type(row[5][1]) is not str or type(row[5][2]) is not int
            or type(row[9]) is not str or row[9] not in (_AUDIT_STATUS_FINDING, _AUDIT_STATUS_SUSPICIOUS, _AUDIT_STATUS_CLEAN, _AUDIT_STATUS_DORMANT, _AUDIT_STATUS_DARK, _AUDIT_STATUS_ERROR,)
            or (row[10] is not None and type(row[10]) is not str)
            or type(row[7]) is not list or type(row[8]) is not tuple
            or (candidate is not None and (type(candidate) is not tuple or len(candidate) not in (2,3)
                or type(candidate[1]) not in (int,float) or not 0<=candidate[1]<1000000000
                or (len(candidate)==3 and (type(candidate[2]) is not tuple or len(candidate[2])!=4
                    or candidate[2][0] is not row[1] or type(candidate[2][3]) is not tuple
                    or len(candidate[2][3])!=5))))):
        raise ValueError('original_panel_restoration_original_primitives_changed')
    if row[6] is not result:
        raise ValueError('original_panel_restoration_result_changed')
    if adopted is True or restored is True:
        return True
    from . import ordinary_primary_publication as g
    original,kept,material,occurrence=row[2:6]
    # Public retired prior DTO changes never become a restoration baseline.
    try:
        replacement=original if g._same_material(original,material) else kept
    except Exception as error:
        if g._protected(error):raise
        replacement=kept
    if not g._same_material(kept,material):
        raise ValueError('original_panel_restoration_private_prior_changed')
    from types import GetSetDescriptorType
    owner_layout,owner_dictionary,result_layout,result_dictionary=_REPLACEMENT_RESULT_CUSTODY[:4]
    if type(owner) is not owner_layout[0] or type(result) is not result_layout[0]:
        raise ValueError('original_panel_restoration_original_types_changed')
    raw=GetSetDescriptorType.__get__(result_dictionary,result,result_layout[0])
    if (type(raw) is not dict or len(raw)>4096 or not frozenset(map(id,map(type,dict.keys(raw)))).issubset((id(str),))
            or dict.get(raw,'outcomes') is not row[7] or dict.get(raw,'_lock') is not row[13]):
        raise ValueError('original_panel_restoration_result_storage_changed')
    map_key=occurrence[0]+':'+occurrence[1]
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING,_original_scalar_function_binding_current
    from core.coverage.ordinary_commit import _read_g_fields
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    original_map=_PANEL_LOOKUP_BINDING[2]('original_panel_claim_map_storage')(
        owner,result,reviewed_outcomes,occurrence)
    map_class,map_layout,lock_type,_,_,_,_=_REPLACEMENT_RESULT_CUSTODY[14]
    if original_map is None:
        map_storage=None;map_token=None;map_claim=None;map_data=None;map_lock=None
    else:
        map_storage,map_token,map_claim=original_map
        map_data,map_lock=map_storage[1:]
    live_claims_closed=(type(_PANEL_CLAIM_BY_OWNER) is dict and type(_PANEL_CLAIMS) is dict
        and len(_PANEL_CLAIM_BY_OWNER)<=4096 and len(_PANEL_CLAIMS)<=4096
        and all(type(identity) is int for identity in dict.keys(_PANEL_CLAIM_BY_OWNER))
        and all(type(identity) is int for identity in dict.keys(_PANEL_CLAIMS)))
    map_current=(original_map is not None and live_claims_closed
        and dict.get(_PANEL_CLAIM_BY_OWNER,id(owner)) is map_token
        and dict.get(_PANEL_CLAIM_PINS,id(map_token)) is map_claim
        and dict.get(_PANEL_CLAIMS,id(map_token)) is map_claim)
    if original_map is not None and type(reviewed_outcomes) is map_class:
        try:
            map_fields=_read_g_fields(reviewed_outcomes,map_layout)
            map_current=(map_current and map_fields['_data'] is map_data and map_fields['_lock'] is map_lock
                and type(map_lock) is lock_type)
        except (ValueError,TypeError):
            # Refused wrapper metadata cannot veto retained prior DATA.
            # It grants no new admission/alias to changed backing storage.
            map_current=False
    elif original_map is not None and reviewed_outcomes is not None and (type(reviewed_outcomes) is not dict
            or map_data is not reviewed_outcomes or map_lock is not None):
        raise ValueError('original_panel_restoration_map_type')
    with row[13]:
        map_acquired=False
        if map_lock is not None:
            map_acquired=lock_type.acquire(map_lock,False)
            if map_acquired is not True:
                # Map contention cannot veto the independently retained prior.
                # No alias/backing-dict inspection or write is allowed here.
                map_current=False
        try:
            if (dict.get(_FORCED_RESTORATIONS,id(owner)) is not live_record
                    or dict.get(_FORCED_RESTORATION_PINS,id(owner)) is not record):
                raise ValueError('original_panel_restoration_record_changed')
            if (type(_PANEL_CLAIM_BY_SLOT) is not dict or len(_PANEL_CLAIM_BY_SLOT)>4096
                    or type(_PANEL_CLAIMS) is not dict or len(_PANEL_CLAIMS)>4096
                    or type(_PANEL_CLAIM_PINS) is not dict or len(_PANEL_CLAIM_PINS)>4096
                    or any(type(identity) is not int for identity in dict.keys(_PANEL_CLAIMS))
                    or any(type(identity) is not int for identity in dict.keys(_PANEL_CLAIM_PINS))):
                raise ValueError('original_panel_restoration_newer_claim_registry')
            for site,new_token in tuple(dict.items(_PANEL_CLAIM_BY_SLOT)):
                if (type(site) is not tuple or len(site)!=4 or type(site[0]) is not int
                        or type(site[1]) is not str or type(site[2]) is not str or type(site[3]) is not int):
                    raise ValueError('original_panel_restoration_newer_claim_namespace')
                if site!=(id(result),*occurrence) or new_token is map_token:continue
                newer=dict.get(_PANEL_CLAIM_PINS,id(new_token))
                if (type(new_token) is _OriginalPanelClaim and type(newer) is tuple and len(newer)==3
                        and newer[0] is new_token and newer[2] is False
                        and newer is dict.get(_PANEL_CLAIMS,id(new_token))
                        and type(newer[1]) is tuple and len(newer[1])==17
                        and newer[1][1] is result and _key(newer[1][3]) and newer[1][3]==occurrence):
                    raise ValueError('original_panel_restoration_newer_claim_active')
            outcomes=row[7]
            present=False
            for current in tuple(outcomes):
                actual=(g._g_read(current,'file'),g._g_read(current,'function'),g._g_read(current,'line'))
                if (type(actual[0]) is not str or type(actual[1]) is not str
                        or (actual[2] is not None and type(actual[2]) is not int)):
                    raise ValueError('original_panel_restoration_foreign_occurrence')
                actual=(actual[0],actual[1],actual[2] or 0)
                if actual==occurrence:
                    if current is not replacement:
                        raise ValueError('original_panel_restoration_canonical_slot_changed')
                    present=True
            counters=('reviewed','reused_from_prior','findings','suspicious','clean','dormant','errors')
            errors=dict.get(raw,'error_counts');total=dict.get(raw,'total_cost_usd')
            if (any(type(dict.get(raw,name)) is not int for name in counters)
                    or type(total) not in (int,float) or type(errors) is not dict or len(errors)>256
                    or any(type(key) is not str or type(value) is not int for key,value in dict.items(errors))):
                raise ValueError('original_panel_restoration_counter_storage_changed')
            updates={name:dict.get(raw,name) for name in counters}
            updates['error_counts']=dict(errors)
            updates['total_cost_usd']=total+(candidate[1] if candidate is not None else 0.0)
            if not present:
                if row[11]:updates['reused_from_prior']+=1
                else:updates['reviewed']+=1
                selected={'finding':'findings','suspicious':'suspicious','clean':'clean',
                          'dormant':'dormant','dark':'dormant','error':'errors'}[row[9]]
                updates[selected]+=1
                if row[9]=='error' and row[10]:
                    updates['error_counts'][row[10]]=updates['error_counts'].get(row[10],0)+1
            if map_data is not None and (map_lock is None or map_acquired is True) and (type(map_data) is not dict
                    or len(map_data)>100000 or not frozenset(map(id,map(type,dict.keys(map_data)))).issubset((id(str),))):
                raise ValueError('original_panel_restoration_review_map_changed')
            map_current=(map_current and type(_PANEL_CLAIM_BY_OWNER) is dict
                and len(_PANEL_CLAIM_BY_OWNER)<=4096
                and all(type(identity) is int for identity in dict.keys(_PANEL_CLAIM_BY_OWNER))
                and dict.get(_PANEL_CLAIM_BY_OWNER,id(owner)) is map_token
                and dict.get(_PANEL_CLAIM_PINS,id(map_token)) is map_claim
                and dict.get(_PANEL_CLAIMS,id(map_token)) is map_claim)
            if map_current and type(reviewed_outcomes) is map_class:
                try:
                    final_map=_read_g_fields(reviewed_outcomes,map_layout)
                    map_current=(final_map['_data'] is map_data and final_map['_lock'] is map_lock)
                except (ValueError,TypeError):map_current=False
            saved={name:dict.get(raw,name) for name in updates}
            old_outcomes=tuple(outcomes)
            old_alias=dict.get(map_data,map_key) if map_data is not None and map_current else None
            if (dict.get(_FORCED_RESTORATIONS,id(owner)) is not live_record
                    or dict.get(_FORCED_RESTORATION_PINS,id(owner)) is not record):
                raise ValueError('original_panel_restoration_final_state_changed')
            try:
                for name,value in updates.items():dict.__setitem__(raw,name,value)
                if not present:list.append(outcomes,replacement)
                if map_data is not None and map_current and (old_alias is None or old_alias is row[2]
                        or old_alias is row[12] or (candidate is not None and old_alias is candidate[0])):
                    dict.__setitem__(map_data,map_key,replacement)
                restored_record=(row,candidate,False,True)
                dict.__setitem__(_FORCED_RESTORATIONS,id(owner),restored_record)
                dict.__setitem__(_FORCED_RESTORATION_PINS,id(owner),restored_record)
            except BaseException:
                list.__setitem__(outcomes,slice(None),old_outcomes)
                for name,value in saved.items():dict.__setitem__(raw,name,value)
                if map_data is not None and map_current:
                    if old_alias is None:dict.pop(map_data,map_key,None)
                    else:dict.__setitem__(map_data,map_key,old_alias)
                dict.__setitem__(_FORCED_RESTORATIONS,id(owner),live_record)
                dict.__setitem__(_FORCED_RESTORATION_PINS,id(owner),record)
                raise
        finally:
            if map_acquired is True:lock_type.release(map_lock)
    try:
        from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING,_original_scalar_function_binding_current
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        _PANEL_LOOKUP_BINDING[2]('record_original_panel_restoration')(result,replacement,row[1],material)
    except Exception as history_error:
        if g._protected(history_error):raise
    return True


def drain_original_panel_weak_metadata(runtime):
    """Bounded original construction-time cleanup, never a GC callback.

    Registering a factory/bootstrap is a control-plane action outside semantic
    owners. Refuse a misplaced cleanup rather than release objects under a
    generation/owner lock or introduce another lock-order edge.
    """
    caller=sys._getframe(1)
    if (caller.f_globals is not globals() or caller.f_code not in (
            record_original_panel_factory.__code__,record_original_panel_configuration.__code__)):
        raise ValueError('original_panel_weak_drain_not_original_construction')
    from .ordinary_primary_publication import _PANEL_WEAK_GC_CUSTODY,_original_scalar_function_binding_current
    custody=_PANEL_WEAK_GC_CUSTODY
    # C RLock ownership tests cannot invoke caller protocols. Check BEFORE
    # acquiring panel._LOCK; that is essential to the original GC ABBA fix.
    for lock in custody[8]:
        if custody[9](lock):
            raise ValueError('original_panel_weak_drain_semantic_lock_owned')
    read=custody[15]
    if not _original_scalar_function_binding_current(read,None):
        raise ValueError('original_panel_weak_drain_data_reader_changed')
    epoch=custody[10].get()
    result=None
    if epoch is not None:
        values=read[2](epoch,custody[11])
        if runtime is None:runtime=values['runtime']
        result=values['result']
    if runtime is not None:
        values=read[2](runtime,custody[12])
        owner=read[2](values['_assessment_owners'],custody[13])
        for lock in (values['_lock'],owner['lock']):
            if type(lock) is not custody[3] or custody[9](lock):
                raise ValueError('original_panel_weak_drain_runtime_lock_owned')
    if result is not None:
        lock=read[2](result,custody[14])['_lock']
        if type(lock) is not custody[16] or custody[17](lock):
            raise ValueError('original_panel_weak_drain_result_lock_busy')
    retired=[]
    with custody[8][1]:
        for pending,registry in ((custody[0],custody[6]),(custody[1],custody[7])):
            if (type(registry) is not dict or len(registry)>8192
                    or any(type(key) is not int for key in dict.keys(registry))):
                raise ValueError('original_panel_weak_drain_registry')
            # Atomic popleft rather than copy+clear: concurrent GC appends are
            # either handled now or remain queued for the next original drain.
            for _ in range(8192):
                try:marker=custody[5](pending)
                except IndexError:break
                retired.append(marker)
                if (type(marker) is not tuple or len(marker)!=2
                        or type(marker[0]) is not int or type(marker[1]) is not ref):
                    continue
                key,pointer=marker
                row=dict.get(registry,key)
                if (type(row) is tuple and len(row)>=2 and row[0] is pointer
                        and pointer() is None):
                    retired.append(dict.pop(registry,key,None))
            # Queue capacity can evict an old weak-only marker. Sweep the
            # bounded original registry too so dead id-reused entries never
            # fail the next original factory/bootstrap replay check.
            for key,row in tuple(dict.items(registry)):
                if (type(row) is tuple and len(row)>=2 and type(row[0]) is ref
                        and row[0]() is None and dict.get(registry,key) is row):
                    retired.append(dict.pop(registry,key,None))
    # Every popped row/marker survives the entire panel critical section.
    # The entry checks guarantee this call owns no outer semantic lock.
    retired.clear()


# Original source-panel task/Future lifetimes. These keys do not issue native
# outcomes; private issuance and actual START/FINALLY EXIT remain mandatory.
class _OriginalPanelSubmission:
    __slots__ = ('__weakref__',)


_SUBMISSION_CONTEXT = ContextVar('original_source_panel_submission', default=None)
_SUBMISSIONS = {}  # type: dict[int, tuple[object, ...]]
_SUBMISSION_PINS = {}  # type: dict[int, tuple[object, ...]]
_DISPATCH_LIFETIMES = {}  # type: dict[int, tuple[object, ...]]
_DISPATCH_LIFETIME_PINS = {}  # type: dict[int, tuple[object, ...]]
_LIFETIME_BY_OCCURRENCE = {}  # type: dict[tuple[int, str, str, int], object]
_QUIESCENT_SUBMISSIONS = {}  # type: dict[int, tuple[object, ...]]
_QUIESCENT_SESSIONS = {}  # type: dict[int, tuple[object, ...]]
_LIFETIME_CUSTODY = None
_LIFETIME_WRITERS = ()
_EARLY_PANEL_TERMINALS = __import__('collections').deque(maxlen=8192)


def _original_submission_row(key):
    if (type(_SUBMISSIONS) is not dict or type(_SUBMISSION_PINS) is not dict
            or len(_SUBMISSIONS)>4096 or len(_SUBMISSION_PINS)>4096
            or any(type(identity) is not int for identity in dict.keys(_SUBMISSIONS))
            or any(type(identity) is not int for identity in dict.keys(_SUBMISSION_PINS))):
        raise ValueError('original_panel_submission_registry')
    row=dict.get(_SUBMISSIONS,id(key))
    pin=dict.get(_SUBMISSION_PINS,id(key))
    if (row is None or row is not pin or type(row) is not tuple or len(row)!=3
            or row[0] is not key or type(key) is not _OriginalPanelSubmission
            or type(row[1]) is not tuple or len(row[1])!=17
            or type(row[2]) is not tuple or len(row[2])!=8
            or (row[2][1] is not None and type(row[2][1]) is not int)
            or type(row[2][3]) is not bool or type(row[2][5]) is not bool
            or type(row[2][6]) is not bool):
        raise ValueError('original_panel_submission_changed')
    return row


def _original_submission_transition(key, expected, state):
    if sys._getframe(1).f_code not in _LIFETIME_WRITERS:
        raise ValueError('original_panel_submission_transition_not_original')
    if (_original_submission_row(key) is not expected or type(state) is not tuple
            or len(state)!=8 or type(state[3]) is not bool
            or type(state[5]) is not bool or type(state[6]) is not bool
            or (state[1] is not None and type(state[1]) is not int)):
        raise ValueError('original_panel_submission_transition_changed')
    prior=expected[2]
    if ((prior[0] is not None and state[0] is not prior[0])
            or (prior[1] is not None and state[1] is not prior[1])
            or (prior[2] is not None and state[2] is not prior[2])
            or (prior[3] is True and state[3] is not True)
            or (prior[5] is True and state[5] is not True)
            or (prior[6] is True and state[6] is not True)
            or (prior[7] is not None and state[7] is not prior[7])):
        raise ValueError('original_panel_submission_nonmonotonic_transition')
    issued=(key,expected[1],state)
    dict.__setitem__(_SUBMISSIONS,id(key),issued)
    dict.__setitem__(_SUBMISSION_PINS,id(key),issued)
    return issued


def capture_original_panel_submission(session,task,handle,copied_context,runner):
    """Only the actual dispatcher may enroll its real pre-enqueue Context."""
    if sys._getframe(1).f_code is not _LIFETIME_CUSTODY[0]:
        raise ValueError('original_panel_submission_not_dispatcher')
    from . import ordinary_primary_publication as g
    from .ordinary_primary_publication import _original_scalar_function_binding_current
    with _LOCK:
        state=_session(session)
        original_state=_session_pin(session)
    runtime=state['runtime'];config=state['config'];epoch=state['epoch']
    worker_custody=_LIFETIME_CUSTODY[22][3]
    if worker_custody is not None:
        # The original dispatcher exposes its real constructed executor here,
        # before submit can invoke either per-instance Python resolver closure.
        from core.coverage.ordinary_commit import _read_g_fields
        executor=sys._getframe(1).f_locals.get('ex')
        executor_fields=_read_g_fields(executor,worker_custody[7])
        create=executor_fields['_create_worker_context']
        resolve=executor_fields['_resolve_work_item_task']
        if (type(create) is not FunctionType or type(resolve) is not FunctionType
                or create.__code__ is not worker_custody[5]
                or resolve.__code__ is not worker_custody[6]
                or create.__globals__ is not worker_custody[8]
                or resolve.__globals__ is not worker_custody[8]
                or create.__defaults__ is not None or create.__kwdefaults__ is not None
                or resolve.__defaults__ is not None or resolve.__kwdefaults__ is not None
                or resolve.__closure__ is not None
                or type(create.__closure__) is not tuple
                or len(create.__closure__)!=3
                or any(type(cell) is not worker_custody[9] for cell in create.__closure__)
                or create.__code__.co_freevars!=('cls','initargs','initializer')):
            raise ValueError('original_panel_executor_context_resolver_changed')
        cells=tuple(cell.cell_contents for cell in create.__closure__)
        if (cells[0] is not worker_custody[0] or type(cells[1]) is not tuple
                or len(cells[1])!=0 or cells[2] is not None):
            raise ValueError('original_panel_executor_context_resolver_changed')
    context_type,context_get,context_run,workitem_layout,future_layout,unit_layout,lease_layout,unit_reader,normalizer,source_reader=_LIFETIME_CUSTODY[1:11]
    if (type(copied_context) is not context_type or type(task) is not FunctionType
            or task.__code__ not in _codes()[2] or task.__globals__ is not _LIFETIME_CUSTODY[11]
            or type(runner) is not _LIFETIME_CUSTODY[12]
            or runner.__self__ is not copied_context or runner.__name__!='run'):
        raise ValueError('original_panel_submission_context_or_task')
    cells=dict(zip(task.__code__.co_freevars,(cell.cell_contents for cell in task.__closure__ or ())))
    if cells.get('original_panel_session') is not session or cells.get('context') is not state['ctx']:
        raise ValueError('original_panel_submission_task_session')
    # The task-only model reader is intentionally unavailable before enqueue.
    # Authenticate the same original selected handle directly in this original
    # dispatcher producer; the task later repeats its own caller-bound check.
    with _LOCK:
        handles_row=_idlookup(_HANDLE_SETS,id(session))
        handle_pin=_idlookup(_HANDLE_PINS,id(handle))
        _require(type(handles_row) is tuple and len(handles_row)==5
            and handles_row[0] is session and type(handles_row[1]) is tuple
            and type(handles_row[2]) is tuple
            and len(handles_row[1])==len(handles_row[2])
            and 2<=len(handles_row[1])<=16
            and handles_row[3] is state['handles'] and handles_row[4] is runtime
            and type(handle_pin) is tuple and len(handle_pin)==6
            and handle_pin[0] is handle and handle_pin[1] is session
            and type(handle_pin[2]) is int and type(handle_pin[3]) is str
            and 0<=handle_pin[2]<len(handles_row[1])
            and handles_row[1][handle_pin[2]] is handle
            and handles_row[2][handle_pin[2]] is handle_pin
            and type(handle_pin[4]) is tuple and len(handle_pin[4])==3
            and type(handle_pin[4][0]) is str and type(handle_pin[4][1]) is str
            and (handle_pin[4][2] is None or type(handle_pin[4][2]) is int)
            and all(a is b for a,b in zip(tuple(_fields(handle).values()),handle_pin[4])),
            'submission_handle_not_original')
    owner=_owner_metadata(state['owner']);occurrence=owner['occurrence']
    if not _key(occurrence):raise ValueError('original_panel_submission_occurrence')
    # Resume reader is retained from the original runtime class definition.
    cls,method,code,defaults,keywords,namespace=unit_reader
    if (type(runtime) is not cls or type(method) is not FunctionType
            or type.__getattribute__(cls,'__dict__').get('_resume_original_issued_unit') is not method
            or method.__code__ is not code or method.__defaults__ is not defaults
            or method.__kwdefaults__ is not keywords or method.__globals__ is not namespace):
        raise ValueError('original_panel_submission_unit_reader')
    from core.coverage.ordinary_commit import _read_g_fields
    runtime_fields=_fields(runtime)
    unit_variable=runtime_fields['_unit_invocation'];lease_variable=runtime_fields['_unit_lease']
    issued=context_get(copied_context,unit_variable)
    if issued is None:raise ValueError('original_panel_submission_original_unit_missing')
    unit_fields=_read_g_fields(issued,unit_layout)
    lease=unit_fields['lease'];lease_fields=_read_g_fields(lease,lease_layout)
    # Validate Event values before the existing original unit reader can call
    # is_set; no changed event object/class may execute a foreign protocol.
    for event in (unit_fields['retired'],lease_fields['closed']):
        flag=_read_g_fields(event,_LIFETIME_CUSTODY[16])['_flag']
        if type(flag) is not bool or flag is not False:
            raise ValueError('original_panel_submission_retired_unit_event')
    for event_class,name,fn,original_code,original_defaults,original_keywords in _LIFETIME_CUSTODY[17]:
        if (type.__getattribute__(event_class,'__dict__').get(name) is not fn
                or fn.__code__ is not original_code or fn.__defaults__ is not original_defaults
                or fn.__kwdefaults__ is not original_keywords):
            raise ValueError('original_panel_submission_event_method_changed')
    if method(runtime,occurrence) is not issued:
        raise ValueError('original_panel_submission_original_unit_reader_refused')
    # Proof of the real original unit invocation exists before enqueue. No
    # frame is retained strongly after this capture.
    current=sys._getframe(1);unit_frame_id=None
    for _ in range(256):
        if current is None:break
        if (current.f_code in _LIFETIME_CUSTODY[15]
                and current.f_locals.get('issued') is issued
                and current.f_locals.get('lease') is lease
                and current.f_locals.get('self') is runtime):
            unit_frame_id=id(current);break
        current=current.f_back
    del current
    if unit_frame_id is None:
        raise ValueError('original_panel_submission_no_original_unit_frame')
    if (unit_fields['runtime'] is not runtime or not _key(lease_fields['key'])
            or lease_fields['key']!=occurrence
            or context_get(copied_context,unit_variable) is not issued
            or context_get(copied_context,lease_variable) is not lease
            or context_get(copied_context,g._EPOCH) is not epoch):
        raise ValueError('original_panel_submission_copied_unit_context')
    ctx=state['ctx']
    if (type(ctx) is not dict or len(ctx)>256 or not frozenset(map(id,map(type,dict.keys(ctx)))).issubset((id(str),))
            or type(dict.get(ctx,'source')) is not str):
        raise ValueError('original_panel_submission_source_context')
    if not _original_scalar_function_binding_current(normalizer,None):
        raise ValueError('original_panel_submission_source_reader')
    # The scalar comparator intentionally admits only boolean keyword defaults.
    # This retained original source reader instead has the exact None/int
    # signature excerpt=None, line_start=0; validate that closed shape here.
    if type(source_reader) is not tuple or len(source_reader)!=6:
        raise ValueError('original_panel_submission_source_reader')
    source_namespace,source_name,source_function,source_code,source_defaults,source_keywords=source_reader
    if (type(source_namespace) is not dict or len(source_namespace)>16384
            or not frozenset(map(id,map(type,dict.keys(source_namespace)))).issubset((id(str),))
            or type(source_name) is not str or type(source_function) is not FunctionType
            or dict.get(source_namespace,source_name) is not source_function
            or source_function.__globals__ is not source_namespace
            or source_function.__code__ is not source_code
            or source_defaults is not None or source_function.__defaults__ is not None
            or source_function.__kwdefaults__ is not source_keywords
            or type(source_keywords) is not dict or len(source_keywords)!=2
            or not frozenset(map(id,map(type,dict.keys(source_keywords)))).issubset((id(str),))
            or 'excerpt' not in source_keywords or 'line_start' not in source_keywords
            or dict.get(source_keywords,'excerpt') is not None
            or type(dict.get(source_keywords,'line_start')) is not int
            or dict.get(source_keywords,'line_start')!=0):
        raise ValueError('original_panel_submission_source_reader')
    raw=normalizer[2](dict.get(ctx,'source'),occurrence[2])
    identity=source_reader[2](owner['target_root'],occurrence[0],excerpt=raw,line_start=occurrence[2])
    origin_fields=_fields(state['origin'])
    previous=origin_fields['source_identity']
    current_fields=_fields(identity) if identity is not None else None
    previous_fields=_fields(previous) if previous is not None else None
    for source in (current_fields,previous_fields):
        if (source is None or type(source['sha256']) is not str or len(source['sha256'])!=64
                or type(source['version']) is not tuple or len(source['version'])>16
                or any(type(value) is not int for value in source['version'])):
            raise ValueError('original_panel_submission_source_shape')
    if (current_fields['sha256']!=previous_fields['sha256']
            or current_fields['version']!=previous_fields['version']):
        raise ValueError('original_panel_submission_source_changed')
    # Public source fields are DATA, but this original identity is established
    # before the worker can dispatch and is repeated by native member capture.
    deadline=sys._getframe(1).f_locals.get('_original_panel_deadline')
    runtime_deadline=runtime_fields['deadline']
    from math import isfinite,isnan
    if (type(deadline) not in (int,float) or not isfinite(deadline)
            or type(runtime_deadline) not in (int,float) or isnan(runtime_deadline)):
        raise ValueError('original_panel_submission_original_deadline')
    deadline=min(deadline,runtime_deadline)
    lock_type,allocate,acquire,release=_LIFETIME_CUSTODY[30]
    terminal_signal=allocate()
    if type(terminal_signal) is not lock_type or acquire(terminal_signal,False) is not True:
        raise ValueError('original_panel_submission_original_signal')
    fixed=(session,runtime,config,occurrence,ctx,task,handle,copied_context,runner,
           issued,lease,epoch,state['origin'],identity,raw,
           (original_state[2],original_state[9],original_state[10],terminal_signal,deadline),unit_frame_id)
    key=object.__new__(_OriginalPanelSubmission)
    with _LOCK:
        current=_session(session);now=_session_pin(session)
        if (_idlookup(_HANDLE_SETS,id(session)) is not handles_row
                or _idlookup(_HANDLE_PINS,id(handle)) is not handle_pin
                or not all(a is b for a,b in zip(tuple(_fields(handle).values()),handle_pin[4]))
                or current is not state or len(now[2])!=len(original_state[2])
                or any(a is not b for a,b in zip(now[2],original_state[2]))
                or now[9] is not original_state[9] or now[10] is not original_state[10]
                or len(_SUBMISSIONS)>=4096):
            raise ValueError('original_panel_submission_capture_race')
        record=(key,fixed,(None,None,None,False,None,False,False,None))
        dict.__setitem__(_SUBMISSIONS,id(key),record)
        dict.__setitem__(_SUBMISSION_PINS,id(key),record)
    context_run(copied_context,_SUBMISSION_CONTEXT.set,key)
    return key


def bind_original_panel_future(key,future):
    if sys._getframe(1).f_code is not _LIFETIME_CUSTODY[0]:
        raise ValueError('original_panel_future_not_original_submit')
    from core.coverage.ordinary_commit import _read_g_fields
    _read_g_fields(future,_LIFETIME_CUSTODY[5])
    with _LOCK:
        row=_original_submission_row(key);state=row[2]
        if state[0] is not None and state[0] is not future:
            _original_submission_transition(key,row,(*state[:5],True,state[6],state[7]))
            raise ValueError('original_panel_future_return_disagrees_with_worker')
        # A real worker may have enrolled this same Future already. Keep its
        # immutable row stable during the original running-task identity check.
        if state[0] is future and state[7] is not None:
            return True
        metadata=state[7] if state[7] is not None else _original_future_snapshot(future)
        _original_submission_transition(key,row,(future,*state[1:7],metadata))
    return True


def start_original_panel_task(session,handle):
    """The original task, not Future.done(), records its actual running frame."""
    frame=sys._getframe(1)
    if frame.f_code not in _codes()[2]:
        raise ValueError('original_panel_task_start_not_original')
    key=_SUBMISSION_CONTEXT.get()
    from core.coverage.ordinary_commit import _read_g_fields
    worker_custody=_LIFETIME_CUSTODY[22][3]
    work_frame=frame.f_back
    worker_frame=None
    if worker_custody is not None:
        worker_frame=work_frame
        work_frame=worker_frame.f_back if worker_frame is not None else None
        if (worker_frame is None or worker_frame.f_code is not worker_custody[2]
                or worker_frame.f_globals is not worker_custody[3]
                or work_frame is None or work_frame.f_code is not _LIFETIME_CUSTODY[13]):
            raise ValueError('original_panel_task_start_context_or_frame')
        worker=worker_frame.f_locals.get('self')
        if type(worker) is not worker_custody[0] or work_frame.f_locals.get('ctx') is not worker:
            raise ValueError('original_panel_task_start_context_or_frame')
        worker_fields=_read_g_fields(worker,worker_custody[1])
        if (worker_fields['initializer'] is not None or type(worker_fields['initargs']) is not tuple
                or len(worker_fields['initargs'])!=0):
            raise ValueError('original_panel_task_start_context_or_frame')
    with _LOCK:
        row=_original_submission_row(key);fixed=row[1];state=row[2]
        if (fixed[0] is not session or fixed[6] is not handle or state[1] is not None
                or state[3] is True or state[5] is True or state[6] is True
                or work_frame is None or work_frame.f_code is not _LIFETIME_CUSTODY[13]):
            raise ValueError('original_panel_task_start_context_or_frame')
        # Both supported ABIs retain the actual WorkItem.run frame/future.
        workitem=work_frame.f_locals.get('self')
        values=_read_g_fields(workitem,_LIFETIME_CUSTODY[4])
        future=values['future']
        if worker_custody is None:
            function=values['fn'];arguments=values['args'];keywords=values['kwargs']
        else:
            task=values['task']
            if (type(task) is not tuple or len(task)!=3 or worker_frame.f_locals.get('task') is not task
                    or worker_frame.f_locals.get('fn') is not task[0]
                    or worker_frame.f_locals.get('args') is not task[1]
                    or worker_frame.f_locals.get('kwargs') is not task[2]):
                raise ValueError('original_panel_task_start_workitem')
            function,arguments,keywords=task
        if (function is not fixed[8] or type(arguments) is not tuple or len(arguments)!=2
                or arguments[0] is not fixed[5] or arguments[1] is not handle
                or type(keywords) is not dict or len(keywords)!=0
                or (state[0] is not None and state[0] is not future)):
            raise ValueError('original_panel_task_start_workitem')
        _read_g_fields(future,_LIFETIME_CUSTODY[5])
        metadata=_original_future_snapshot(future)
        if state[7] is not None:
            if any(a is not b for a,b in zip(metadata,state[7])):
                raise ValueError('original_panel_task_future_storage_changed')
            metadata=state[7]
        weak_queue,weak_append,weak_pop,weak_constructor=_LIFETIME_CUSTODY[32]
        weak_identity=id(key);weak_key=weak_constructor(key)
        def workitem_gone(pointer):
            # Enqueue-only even if GC runs while another semantic lock is held.
            # No closure cell retains WorkItem, Future, fixed tuple or runtime.
            weak_append(weak_queue,(weak_identity,weak_key,pointer))
        work_reference=weak_constructor(workitem,workitem_gone)
        started=_original_submission_transition(key,row,(future,id(frame),(work_reference,id(work_frame)),False,None,False,False,metadata))
# Embedded by the owned author script inside bind_original_panel_future.
# The retained callback is cleanup-only. An actual early set_result from
# another frame cannot claim original task exit or release its physical row.
    cleanup_lock=_LOCK
    cleanup_rows=_SUBMISSIONS
    cleanup_pins=_SUBMISSION_PINS
    cleanup_dispatch=_DISPATCH_LIFETIMES
    cleanup_dispatch_pins=_DISPATCH_LIFETIME_PINS
    quiet_children=_QUIESCENT_SUBMISSIONS
    quiet_sessions=_QUIESCENT_SESSIONS
    lifetime_index=_LIFETIME_BY_OCCURRENCE
    future_codes=_LIFETIME_CUSTODY[26]
    original_fixed=started[1]
    original_future=future
    original_metadata=metadata
    getframe=sys._getframe
    early_queue,early_append,early_pop=_LIFETIME_CUSTODY[31]
    weak_constructor=future_codes[5]
    key_reference=weak_constructor(key)
    future_reference=weak_constructor(future)
    signal=original_fixed[15][3]
    signal_type,allocate_signal,acquire_signal,release_signal=_LIFETIME_CUSTODY[30]
    def original_future_finished(actual):
        current=getframe(1)
        setter=current.f_back if current is not None else None
        work=setter.f_back if setter is not None else None
        # Future.add_done_callback may run synchronously in the dispatcher
        # after a racing completion. That path is reconciled by its finally;
        # only actual WorkItem terminal publication can release here.
        real_exit=(actual is original_future and current is not None
            and current.f_code is future_codes[0] and setter is not None
            and setter.f_code in future_codes[1] and work is not None
            and work.f_code is future_codes[2])
        work_identity=id(work) if work is not None else None
        setter_kind=setter.f_code if setter is not None else None
        del current,setter,work
        if not real_exit:
            if actual is original_future:
                early_append(early_queue,(id(key),key_reference,future_reference))
                if type(signal) is signal_type:
                    try:release_signal(signal)
                    except RuntimeError:pass
            return
        removed=[]
        with cleanup_lock:
            if (type(cleanup_rows) is not dict or type(cleanup_pins) is not dict
                    or type(cleanup_dispatch) is not dict or type(cleanup_dispatch_pins) is not dict
                    or any(type(k) is not int for k in dict.keys(cleanup_rows))
                    or any(type(k) is not int for k in dict.keys(cleanup_pins))
                    or any(type(k) is not int for k in dict.keys(cleanup_dispatch))
                    or any(type(k) is not int for k in dict.keys(cleanup_dispatch_pins))
                    or type(quiet_children) is not dict or type(quiet_sessions) is not dict
                    or any(type(k) is not int for k in dict.keys(quiet_children))
                    or any(type(k) is not int for k in dict.keys(quiet_sessions))):return
            for _ in range(8192):
                try:early_marker=early_pop(early_queue)
                except IndexError:break
                if (type(early_marker) is not tuple or len(early_marker)!=3
                        or type(early_marker[0]) is not int
                        or type(early_marker[1]) is not weak_constructor
                        or type(early_marker[2]) is not weak_constructor):continue
                early_key=early_marker[1]();early_future=early_marker[2]()
                if early_key is None or early_future is None:continue
                early_row=dict.get(cleanup_pins,early_marker[0])
                if (type(early_row) is tuple and len(early_row)==3 and early_row[0] is early_key
                        and type(early_row[2]) is tuple and len(early_row[2])==8
                        and early_row[2][0] is early_future):
                    early_state=early_row[2]
                    early_denied=(early_key,early_row[1],(*early_state[:5],True,early_state[6],early_state[7]))
                    dict.__setitem__(cleanup_rows,early_marker[0],early_denied)
                    dict.__setitem__(cleanup_pins,early_marker[0],early_denied)
            held=dict.get(cleanup_rows,id(key))
            if (type(held) is not tuple or len(held)!=3
                    or held is not dict.get(cleanup_pins,id(key))
                    or held[0] is not key or held[1] is not original_fixed
                    or type(held[2]) is not tuple or len(held[2])!=8):return
            state=held[2]
            worker=state[2]
            if (state[0] is not original_future or state[3] is not True
                    or state[7] is not original_metadata
                    or type(worker) is not tuple or len(worker)!=2
                    or type(worker[1]) is not int or worker[1]!=work_identity):return
            witness=(original_future,work_identity,future_codes[1][0]
                if setter_kind is future_codes[1][0] else future_codes[1][1])
            if state[4] is not None:
                return
            attested=(key,held[1],(*state[:4],witness,*state[5:]))
            dict.__setitem__(cleanup_rows,id(key),attested)
            dict.__setitem__(cleanup_pins,id(key),attested)
            state=attested[2]
        if type(signal) is signal_type:
            try:release_signal(signal)
            except RuntimeError:pass
        with cleanup_lock:
            parent=dict.get(cleanup_dispatch,id(original_fixed[0]))
            if (type(parent) is not tuple or len(parent)!=3
                    or parent is not dict.get(cleanup_dispatch_pins,id(original_fixed[0]))
                    or parent[0] is not original_fixed[0]
                    or type(parent[2]) is not tuple or len(parent[2])!=4
                    or type(parent[2][1]) is not bool):return
            if parent[2][1] is not True:return
            # Physical resources can be released only after the dispatcher
            # returned and the ORIGINAL task exited. Retain a closed tombstone
            # whose true facts cannot be promoted to native/G authority.
            closed=(key,(id(original_fixed[0]),id(original_fixed[1]),original_fixed[3]),
                    (True,True,state[5] is True,state[6] is True,True))
            removed.extend((dict.pop(cleanup_rows,id(key),None),dict.pop(cleanup_pins,id(key),None)))
            dict.__setitem__(quiet_children,id(key),closed)
            tokens=parent[2][0]
            all_exited=(type(tokens) is tuple and 0<len(tokens)<=16
                and type(quiet_children) is dict
                and all(type(k) is int for k in dict.keys(quiet_children)))
            if all_exited:
                for token in tokens:
                    tombstone=dict.get(quiet_children,id(token))
                    if (type(tombstone) is not tuple or len(tombstone)!=3
                            or tombstone[0] is not token or type(tombstone[2]) is not tuple
                            or len(tombstone[2])!=5 or tombstone[2][0] is not True
                            or tombstone[2][1] is not True or tombstone[2][4] is not True):
                        all_exited=False
                        break
            if all_exited:
                removed.extend((dict.pop(cleanup_dispatch,id(original_fixed[0]),None),
                    dict.pop(cleanup_dispatch_pins,id(original_fixed[0]),None)))
                dict.__setitem__(quiet_sessions,id(original_fixed[0]),(original_fixed[0],tokens,id(original_fixed[1]),
                    all(dict.get(quiet_children,id(token))[2][2] is False for token in tokens)))
                index=(id(original_fixed[1]),*original_fixed[3])
                index_shape=(type(lifetime_index) is dict
                    and all(type(k) is tuple and len(k)==4 and type(k[0]) is int
                        and type(k[1]) is str and type(k[2]) is str and type(k[3]) is int
                        for k in dict.keys(lifetime_index)))
                if index_shape and dict.get(lifetime_index,index) is original_fixed[0]:
                    removed.append(dict.pop(lifetime_index,index,None))
        removed.clear()
    # Actual method identity/code/defaults were checked by the original lookup
    # just before this endpoint; use the retained method, never a live method.
    future_codes[3](future,original_future_finished)
    return started


def _original_future_snapshot(future):
    from core.coverage.ordinary_commit import _read_g_fields
    values=_read_g_fields(future,_LIFETIME_CUSTODY[5])
    future_type,condition_layout,lock_type,dictionary=_LIFETIME_CUSTODY[14]
    condition=values['_condition']
    fields=_read_g_fields(condition,condition_layout)
    lock=fields['_lock']
    if type(future) is not future_type or type(lock) is not lock_type:
        raise ValueError('original_panel_future_original_condition')
    raw=GetSetDescriptorType.__get__(dictionary,future,future_type)
    return (future,condition,lock,raw)


def original_panel_task_quiescent(key):
    """Physical C-state probe outside semantic owners, final pure pin CAS.

    Future completion cannot stand in for the original task final exit.
    """
    with _LOCK:
        closed=dict.get(_QUIESCENT_SUBMISSIONS,id(key))
        if (type(closed) is tuple and len(closed)==3 and closed[0] is key
                and type(closed[2]) is tuple and len(closed[2])==5
                and closed[2][0] is True and closed[2][1] is True
                and closed[2][2] is False and closed[2][4] is True):return True
        queue=_LIFETIME_CUSTODY[31][0]
        pop=_LIFETIME_CUSTODY[31][2]
        weak_type=_LIFETIME_CUSTODY[26][5]
        for _ in range(8192):
            try:marker=pop(queue)
            except IndexError:break
            if (type(marker) is not tuple or len(marker)!=3 or type(marker[0]) is not int
                    or type(marker[1]) is not weak_type or type(marker[2]) is not weak_type):
                continue
            original_key=marker[1]();original_future=marker[2]()
            if original_key is None or original_future is None:continue
            candidate=dict.get(_SUBMISSION_PINS,marker[0])
            if (type(candidate) is tuple and len(candidate)==3 and candidate[0] is original_key
                    and type(candidate[2]) is tuple and len(candidate[2])==8
                    and candidate[2][0] is original_future):
                stale=candidate[2]
                denied=(original_key,candidate[1],(*stale[:5],True,stale[6],stale[7]))
                dict.__setitem__(_SUBMISSIONS,marker[0],denied)
                dict.__setitem__(_SUBMISSION_PINS,marker[0],denied)
        row=_original_submission_row(key);state=row[2]
    future,metadata=state[0],state[7]
    if future is None or state[5] is True or metadata is None:return False
    if state[4] is None and state[3] is True:
        signal=row[1][15][3];deadline=row[1][15][4]
        lock_type,allocate,acquire,release=_LIFETIME_CUSTODY[30]
        if type(signal) is not lock_type or type(deadline) not in (int,float):return False
        from time import monotonic
        remaining=max(0.0,deadline-monotonic())
        if remaining>0:
            woke=acquire(signal,True,remaining)
            # Nonconsuming latch: all concurrent physical probes must wake.
            # This signal has no completion/adoption authority of its own.
            if woke is True:release(signal)
        with _LOCK:
            for _ in range(8192):
                try:marker=pop(queue)
                except IndexError:break
                if (type(marker) is not tuple or len(marker)!=3 or type(marker[0]) is not int
                        or type(marker[1]) is not weak_type or type(marker[2]) is not weak_type):
                    continue
                original_key=marker[1]();original_future=marker[2]()
                if original_key is None or original_future is None:continue
                candidate=dict.get(_SUBMISSION_PINS,marker[0])
                if (type(candidate) is tuple and len(candidate)==3 and candidate[0] is original_key
                        and type(candidate[2]) is tuple and len(candidate[2])==8
                        and candidate[2][0] is original_future):
                    stale=candidate[2]
                    denied=(original_key,candidate[1],(*stale[:5],True,stale[6],stale[7]))
                    dict.__setitem__(_SUBMISSIONS,marker[0],denied)
                    dict.__setitem__(_SUBMISSION_PINS,marker[0],denied)
            closed=dict.get(_QUIESCENT_SUBMISSIONS,id(key))
            if (type(closed) is tuple and len(closed)==3 and closed[0] is key
                    and type(closed[2]) is tuple and len(closed[2])==5
                    and closed[2][0] is True and closed[2][1] is True
                    and closed[2][2] is False and closed[2][4] is True):return True
            refreshed=_original_submission_row(key)
            if refreshed[1] is not row[1]:return False
            row=refreshed;state=row[2]
        if state[5] is True:return False
    terminal_witness=state[4]
    witness_valid=(type(terminal_witness) is tuple and len(terminal_witness)==3
        and terminal_witness[0] is future and type(terminal_witness[1]) is int
        and (terminal_witness[2] is _LIFETIME_CUSTODY[26][1][0]
            or terminal_witness[2] is _LIFETIME_CUSTODY[26][1][1]))
    if (type(metadata) is not tuple or len(metadata)!=4 or metadata[0] is not future):
        return False
    # This is the retained actual built-in RLock, not a dynamic Future method.
    # No source/native/result semantic lock is held while inspecting it.
    future_type,condition_layout,lock_type,dictionary=_LIFETIME_CUSTODY[14]
    if type(metadata[2]) is not lock_type:return False
    with metadata[2]:
        current=_original_future_snapshot(future)
        if any(a is not b for a,b in zip(current,metadata)):return False
        raw=current[3]
        if (type(raw) is not dict or len(raw)>32
                or not frozenset(map(id,map(type,dict.keys(raw)))).issubset((id(str),))):return False
        terminal=dict.get(raw,'_state')
        if type(terminal) is not str:return False
        complete=terminal in ('FINISHED','CANCELLED','CANCELLED_AND_NOTIFIED')
    if complete and state[1] is not None and state[3] is False:
        with _LOCK:
            if _original_submission_row(key) is row:
                _original_submission_transition(key,row,(*state[:5],True,state[6],state[7]))
        return False
    if not complete:return False
    cancelled_before_start=(state[1] is None and terminal in ('CANCELLED','CANCELLED_AND_NOTIFIED'))
    if not ((state[3] is True and witness_valid) or cancelled_before_start):return False
    with _LOCK:
        return _original_submission_row(key) is row and row[2] is state and state[5] is False


def original_panel_task_cleanup(session):
    if sys._getframe(1).f_code is not _LIFETIME_CUSTODY[18]:
        raise ValueError('original_panel_task_cleanup_not_factory')
    with _LOCK:
        _session(session)
    return _LIFETIME_CUSTODY[19]


def _original_dispatch_row(session):
    if (type(_DISPATCH_LIFETIMES) is not dict or type(_DISPATCH_LIFETIME_PINS) is not dict
            or len(_DISPATCH_LIFETIMES)>4096 or len(_DISPATCH_LIFETIME_PINS)>4096
            or any(type(key) is not int for key in dict.keys(_DISPATCH_LIFETIMES))
            or any(type(key) is not int for key in dict.keys(_DISPATCH_LIFETIME_PINS))):
        raise ValueError('original_panel_dispatch_registry')
    row=dict.get(_DISPATCH_LIFETIMES,id(session))
    pin=dict.get(_DISPATCH_LIFETIME_PINS,id(session))
    if (row is None or row is not pin or type(row) is not tuple or len(row)!=3
            or row[0] is not session or type(row[1]) is not tuple or len(row[1])!=4
            or type(row[2]) is not tuple or len(row[2])!=4
            or type(row[2][0]) is not tuple or len(row[2][0])>16
            or any(type(value) is not bool for value in row[2][1:])):
        raise ValueError('original_panel_dispatch_changed')
    return row


def bind_original_panel_dispatch_submission(session,submission):
    if sys._getframe(1).f_code is not _LIFETIME_CUSTODY[0]:
        raise ValueError('original_panel_dispatch_submission_not_dispatcher')
    with _LOCK:
        child=_original_submission_row(submission)
        if child[1][0] is not session:
            raise ValueError('original_panel_dispatch_submission_session')
        row=dict.get(_DISPATCH_LIFETIMES,id(session))
        if row is None:
            fixed=(child[1][1],child[1][2],child[1][3],child[1][5])
            row=(session,fixed,((),False,False,False))
            dict.__setitem__(_DISPATCH_LIFETIMES,id(session),row)
            dict.__setitem__(_DISPATCH_LIFETIME_PINS,id(session),row)
            index=(id(fixed[0]),*fixed[2])
            old=dict.get(_LIFETIME_BY_OCCURRENCE,index)
            if old is not None and old is not session:
                raise ValueError('original_panel_lifetime_dispatch_overlap')
            dict.__setitem__(_LIFETIME_BY_OCCURRENCE,index,session)
        row=_original_dispatch_row(session)
        tokens,returned,revoked,poisoned=row[2]
        if returned is not False or revoked is not False or poisoned is not False or len(tokens)>=16:
            raise ValueError('original_panel_dispatch_already_returned')
        if any(token is submission for token in tokens):
            raise ValueError('original_panel_dispatch_duplicate_submission')
        if (row[1][0] is not child[1][1] or row[1][1] is not child[1][2]
                or row[1][2] is not child[1][3] or row[1][3] is not child[1][5]):
            raise ValueError('original_panel_dispatch_submission_origin')
        issued=(session,row[1],((*tokens,submission),False,False,False))
        dict.__setitem__(_DISPATCH_LIFETIMES,id(session),issued)
        dict.__setitem__(_DISPATCH_LIFETIME_PINS,id(session),issued)
    return True


def original_panel_lifetime_quiescent(session):
    with _LOCK:
        quiet=dict.get(_QUIESCENT_SESSIONS,id(session))
        if type(quiet) is tuple and len(quiet)==4 and quiet[0] is session:
            return quiet[3] is True
        row=_original_dispatch_row(session)
    tokens,returned,revoked,poisoned=row[2]
    if returned is not True or poisoned is not False or not tokens:return False
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING,_original_scalar_function_binding_current
    for token in tokens:
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            return False
        if _PANEL_LOOKUP_BINDING[2]('original_panel_task_quiescent')(token) is not True:
            return False
    with _LOCK:
        quiet=dict.get(_QUIESCENT_SESSIONS,id(session))
        if type(quiet) is tuple and len(quiet)==4 and quiet[0] is session:
            return quiet[3] is True
        if _original_dispatch_row(session) is not row:return False
        # Accepted physical fact publication is atomic with the final private
        # child proof checks. The original consumer cannot outrun callback
        # tombstone publication after being notified of the terminal witness.
        setters=_LIFETIME_CUSTODY[26][1]
        for token in tokens:
            closed=dict.get(_QUIESCENT_SUBMISSIONS,id(token))
            if (type(closed) is tuple and len(closed)==3 and closed[0] is token
                    and type(closed[2]) is tuple and len(closed[2])==5
                    and closed[2][0] is True and closed[2][1] is True
                    and closed[2][2] is False and closed[2][4] is True):continue
            child=_original_submission_row(token);state=child[2];witness=state[4]
            if (child[1][0] is not session or state[3] is not True or state[5] is not False
                    or type(witness) is not tuple or len(witness)!=3
                    or witness[0] is not state[0] or type(witness[1]) is not int
                    or (witness[2] is not setters[0] and witness[2] is not setters[1])):return False
        proof=(session,tokens,id(row[1][0]),True)
        dict.__setitem__(_QUIESCENT_SESSIONS,id(session),proof)
        return True


def original_panel_occurrence_quiescent(runtime,occurrence):
    """Additional physical exclusion only; never an owner/completion issuer."""
    frame=sys._getframe(1)
    if frame.f_code not in (_LIFETIME_CUSTODY[20],_LIFETIME_CUSTODY[24],_LIFETIME_CUSTODY[28],_LIFETIME_CUSTODY[29]):
        raise ValueError('original_panel_lifetime_not_original_planner')
    if not _key(occurrence):raise ValueError('original_panel_lifetime_occurrence')
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING,_original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    _PANEL_LOOKUP_BINDING[2]('drain_original_panel_destroyed_workitems')(runtime)
    index=(id(runtime),*occurrence)
    with _LOCK:
        if (type(_LIFETIME_BY_OCCURRENCE) is not dict or len(_LIFETIME_BY_OCCURRENCE)>4096
                or any(type(k) is not tuple or len(k)!=4 or type(k[0]) is not int
                    or not _key(k[1:]) for k in dict.keys(_LIFETIME_BY_OCCURRENCE))):
            raise ValueError('original_panel_lifetime_index')
        old=dict.get(_LIFETIME_BY_OCCURRENCE,index)
        if old is None:return None
        row=_original_dispatch_row(old)
        if row[1][0] is not runtime or not _key(row[1][2]) or row[1][2]!=occurrence:
            raise ValueError('original_panel_lifetime_original_index')
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING,_original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lifetime_lookup_changed')
    if _PANEL_LOOKUP_BINDING[2]('original_panel_lifetime_quiescent')(old) is not True:
        from .knowledge_calls import KnowledgeCallRefused
        raise KnowledgeCallRefused('original_panel_previous_tasks_not_quiescent')
    removed=[]
    with _LOCK:
        current=dict.get(_LIFETIME_BY_OCCURRENCE,index)
        if current is old:
            removed.append(dict.pop(_LIFETIME_BY_OCCURRENCE,index,None))
        elif current is not None:
            raise KnowledgeCallRefused('original_panel_previous_tasks_changed')
    removed.clear()
    return old


def before_original_panel_lifetime(runtime,config,ctx):
    if sys._getframe(1).f_code is not _LIFETIME_CUSTODY[20]:
        raise ValueError('original_panel_lifetime_not_original_begin')
    if (type(ctx) is not dict or len(ctx)>256 or not frozenset(map(id,map(type,dict.keys(ctx)))).issubset((id(str),))):
        raise ValueError('original_panel_lifetime_context')
    occurrence=(dict.get(ctx,'file'),dict.get(ctx,'function'),dict.get(ctx,'line_start'))
    # Invoke only the retained, definition-enrolled occurrence reader.
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING,_original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    return _PANEL_LOOKUP_BINDING[2]('original_panel_occurrence_quiescent')(runtime,occurrence)


def original_panel_task_current(session,handle):
    if sys._getframe(1).f_code is not _LIFETIME_CUSTODY[21]:
        raise ValueError('original_panel_task_current_not_member_begin')
    key=_SUBMISSION_CONTEXT.get()
    with _LOCK:
        row=_original_submission_row(key);fixed=row[1];state=row[2]
    if (fixed[0] is not session or fixed[6] is not handle or state[1] is None
            or state[3] is not False or state[5] is not False or state[6] is not False):
        return False
    frame=sys._getframe(1)
    found=False
    for _ in range(64):
        if frame is None:break
        if (frame.f_code in _codes()[2] and id(frame)==state[1]
                and frame.f_globals is _LIFETIME_CUSTODY[11]):
            found=True;break
        frame=frame.f_back
    del frame
    if not found:return False
    with _LOCK:
        return _original_submission_row(key) is row


def original_panel_executor_current():
    if sys._getframe(1).f_code is not _LIFETIME_CUSTODY[0]:
        raise ValueError('original_panel_executor_not_dispatch')
    # The definition-enrolled reader lookup has already checked each original
    # executor/Future method and class layout before this admission endpoint.
    return True


def original_panel_dispatch_cleanup(session):
    if sys._getframe(1).f_code is not _LIFETIME_CUSTODY[0]:
        raise ValueError('original_panel_dispatch_cleanup_not_dispatch')
    with _LOCK:
        _session(session)
    return _LIFETIME_CUSTODY[23]


class _OriginalPanelClaim:
    __slots__ = ('__weakref__',)


_PANEL_CLAIMS = {}  # type: dict[int, tuple[object, ...]]
_PANEL_CLAIM_PINS = {}  # type: dict[int, tuple[object, ...]]
_PANEL_CLAIM_BY_SLOT = {}  # type: dict[tuple[int, str, str, int], _OriginalPanelClaim]
_PANEL_CLAIM_BY_OWNER = {}  # type: dict[int, _OriginalPanelClaim]


def claim_original_panel_slot(result,reviewed_outcomes,occurrence):
    """Original pre-removal exclusion, not completion/publication authority."""
    if sys._getframe(1).f_code is not _LIFETIME_CUSTODY[24]:
        raise ValueError('original_panel_slot_not_original_supersede')
    if not _key(occurrence):raise ValueError('original_panel_slot_occurrence')
    slot=(id(result),*occurrence)
    with _LOCK:
        if (type(_PANEL_CLAIM_BY_SLOT) is not dict or len(_PANEL_CLAIM_BY_SLOT)>4096
                or any(type(key) is not tuple or len(key)!=4 or type(key[0]) is not int
                    or not _key(key[1:]) for key in dict.keys(_PANEL_CLAIM_BY_SLOT))):
            raise ValueError('original_panel_slot_registry')
        held=dict.get(_PANEL_CLAIM_BY_SLOT,slot)
    from .knowledge_calls import KnowledgeCallRefused
    if held is not None:
        raise KnowledgeCallRefused('original_panel_replacement_pending')
    from . import ordinary_primary_publication as g
    epoch=g._epoch()
    # This is pre-preparation: original require_original_worker has not yet
    # set epoch.required. Actual wrapper issuance/frame binds the planning
    # claim; it grants no native completion or G publication authority.
    if epoch is None:return (False,None)
    original=g._g_read(epoch,'original')
    if (sys._getframe(2).f_code is not g._PROCESSOR_CODE
            or type(original) is not FunctionType or original.__code__ is not g._PROCESSOR_CODE):
        raise ValueError('original_panel_slot_not_original_processor')
    runtime=g._g_read(epoch,'runtime');config=g._g_read(epoch,'config')
    if g._g_read(epoch,'result') is not result:
        raise ValueError('original_panel_slot_original_result')
    # No assessment owner has ever begun on this config: begin() creates
    # the owners map lazily, so a run's first forced review reaches this
    # claim with the field absent and the strict layout read below refuses.
    # There is no slot to claim yet — decline to the plain lock-based
    # supersede, the less-privileged path. Absence only ever declines.
    state=object.__getattribute__(config,'__dict__')
    if type(state) is not dict or '_assessment_publication_owners' not in state:
        return (False,None)
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING,_original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    from core.coverage.ordinary_commit import _read_g_fields
    fields=_read_g_fields(config,_SC_CONFIG_LAYOUT)
    same=_PANEL_LOOKUP_BINDING[2]('original_self_consistency_selected')(runtime,config,fields['review_passes'])
    cross=(fields['multi_model'] is True and type(fields['models']) in (list,tuple)
        and 2<=len(fields['models'])<=16 and all(type(name) is str for name in fields['models'])
        and fields['adversarial'] is False and type(fields['profile']) is str
        and fields['profile']=='deployed')
    if same is not True and not cross:return (False,None)
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    _PANEL_LOOKUP_BINDING[2]('original_panel_occurrence_quiescent')(runtime,occurrence)
    owner_layout,_,result_layout,result_dictionary,_,variable=_REPLACEMENT_RESULT_CUSTODY[:6]
    owner=variable.get()
    from core.coverage.ordinary_commit import _read_g_fields
    if owner is None:return (False,None)
    owner_fields=_read_g_fields(owner,owner_layout)
    site=owner_fields['occurrence']
    if not _key(site) or site!=occurrence:
        raise ValueError('original_panel_slot_original_owner')
    snapshot=g._reasoned_result_snapshot(result)
    if snapshot is None:raise KnowledgeCallRefused('original_panel_replacement_result_busy')
    with snapshot[0]:
        if not g._reasoned_result_current(result,snapshot):
            raise KnowledgeCallRefused('original_panel_replacement_result_changed')
        matches=[]
        for outcome in tuple(snapshot[1]):
            key=(g._g_read(outcome,'file'),g._g_read(outcome,'function'),g._g_read(outcome,'line'))
            if not _key(key):raise ValueError('original_panel_slot_foreign_outcome')
            if key==occurrence:matches.append(outcome)
        if len(matches)>1:
            raise KnowledgeCallRefused('original_panel_ambiguous_current_assessments')
        prior=matches[0] if matches else None
    material=g._material(prior) if prior is not None else None
    kept=g._copy_outcome(prior) if prior is not None else None
    status=g._g_read(prior,'status') if prior is not None else None
    reused=g._g_read(prior,'reused') if prior is not None else False
    error_class=g._g_read(prior,'error_class') if prior is not None else None
    if (prior is not None and (type(status) is not str
            or status not in (_AUDIT_STATUS_FINDING, _AUDIT_STATUS_SUSPICIOUS, _AUDIT_STATUS_CLEAN, _AUDIT_STATUS_DORMANT, _AUDIT_STATUS_DARK, _AUDIT_STATUS_ERROR,)
            or type(reused) is not bool or (error_class is not None and type(error_class) is not str)
            or not g._same_material(prior,material) or not g._same_material(kept,material))):
        raise ValueError('original_panel_slot_original_prior_material')
    # Capture actual prior DATA/slot; actual current G inheritance is separately
    # enforced later by before_original_replacement and original panel capture.
    map_class,map_layout,lock_type,_,_,_,_=_REPLACEMENT_RESULT_CUSTODY[14]
    if reviewed_outcomes is None:
        map_data=None;map_lock=None
    elif type(reviewed_outcomes) is dict:
        map_data=reviewed_outcomes;map_lock=None
    elif type(reviewed_outcomes) is map_class:
        map_fields=_read_g_fields(reviewed_outcomes,map_layout)
        map_data=map_fields['_data'];map_lock=map_fields['_lock']
        if type(map_lock) is not lock_type:
            raise ValueError('original_panel_claim_map_lock_changed')
    else:raise ValueError('original_panel_claim_map_type')
    if map_lock is not None and lock_type.acquire(map_lock,False) is not True:
        raise KnowledgeCallRefused('original_panel_replacement_map_busy')
    try:
        if map_data is not None and (type(map_data) is not dict or len(map_data)>100000
                or not frozenset(map(id,map(type,dict.keys(map_data)))).issubset((id(str),))):
            raise ValueError('original_panel_claim_map_storage')
    finally:
        if map_lock is not None:lock_type.release(map_lock)
    map_storage=(reviewed_outcomes,map_data,map_lock)
    token=object.__new__(_OriginalPanelClaim)
    fixed=(owner,result,reviewed_outcomes,occurrence,prior,material,runtime,config,epoch,
           snapshot[1],snapshot[0],owner_fields['entry_alias'],kept,status,reused,error_class,map_storage)
    with snapshot[0],_LOCK:
        if dict.get(_PANEL_CLAIM_BY_SLOT,slot) is not None:
            raise KnowledgeCallRefused('original_panel_replacement_pending')
        if not g._reasoned_result_current(result,snapshot):
            raise KnowledgeCallRefused('original_panel_replacement_result_changed')
        from types import GetSetDescriptorType
        raw=GetSetDescriptorType.__get__(result_dictionary,result,result_layout[0])
        owner_dictionary=_REPLACEMENT_RESULT_CUSTODY[1]
        owner_raw=GetSetDescriptorType.__get__(owner_dictionary,owner,owner_layout[0])
        counters=('reviewed','reused_from_prior','findings','suspicious','clean','dormant','errors')
        errors=dict.get(raw,'error_counts')
        if (any(type(dict.get(raw,name)) is not int for name in counters)
                or type(errors) is not dict or len(errors)>256
                or any(type(name) is not str or type(value) is not int for name,value in dict.items(errors))
                or type(owner_raw) is not dict or len(owner_raw)>64
                or not frozenset(map(id,map(type,dict.keys(owner_raw)))).issubset((id(str),))
                or dict.get(owner_raw,'prior') is not None or dict.get(owner_raw,'untallied') is not False):
            raise ValueError('original_panel_slot_counter_or_owner_storage')
        if prior is not None and not g._same_material(prior,material):
            raise KnowledgeCallRefused('original_panel_replacement_prior_changed')
        if type(reviewed_outcomes) is map_class:
            current_map=_read_g_fields(reviewed_outcomes,map_layout)
            if current_map['_data'] is not map_data or current_map['_lock'] is not map_lock:
                raise ValueError('original_panel_claim_final_map_storage')
        updates={name:dict.get(raw,name) for name in counters}
        updates['error_counts']=dict(errors)
        if prior is not None:
            counter={'finding':'findings','suspicious':'suspicious','clean':'clean',
                'dormant':'dormant','dark':'dormant','error':'errors'}[status]
            updates[counter]-=1
            updates['reused_from_prior' if reused else 'reviewed']-=1
            if status=='error' and error_class and error_class in errors:
                updates['error_counts'][error_class]-=1
        saved={name:dict.get(raw,name) for name in updates}
        original_outcomes=tuple(snapshot[1])
        original_owner=tuple((name,dict.get(owner_raw,name)) for name in ('prior','reused','untallied'))
        index=(next(index for index,current in enumerate(snapshot[1]) if current is prior)
            if prior is not None else None)
        record=(token,fixed,False)
        try:
            dict.__setitem__(_PANEL_CLAIMS,id(token),record)
            dict.__setitem__(_PANEL_CLAIM_PINS,id(token),record)
            dict.__setitem__(_PANEL_CLAIM_BY_SLOT,slot,token)
            dict.__setitem__(_PANEL_CLAIM_BY_OWNER,id(owner),token)
            if prior is not None:
                # Primitive policy equivalent of maintained _untally: no
                # mutable tally/helper invocation after the final slot checks.
                for name,value in updates.items():dict.__setitem__(raw,name,value)
                dict.__setitem__(owner_raw,'prior',prior)
                dict.__setitem__(owner_raw,'reused',reused)
                dict.__setitem__(owner_raw,'untallied',True)
                list.pop(snapshot[1],index)
        except BaseException:
            list.__setitem__(snapshot[1],slice(None),original_outcomes)
            for name,value in saved.items():dict.__setitem__(raw,name,value)
            for name,value in original_owner:dict.__setitem__(owner_raw,name,value)
            dict.pop(_PANEL_CLAIMS,id(token),None);dict.pop(_PANEL_CLAIM_PINS,id(token),None)
            if dict.get(_PANEL_CLAIM_BY_SLOT,slot) is token:dict.pop(_PANEL_CLAIM_BY_SLOT,slot,None)
            if dict.get(_PANEL_CLAIM_BY_OWNER,id(owner)) is token:dict.pop(_PANEL_CLAIM_BY_OWNER,id(owner),None)
            raise
    return (True,prior)


def original_panel_claim_map_storage(owner,result,reviewed_outcomes,occurrence):
    """Read the independently issued pre-removal map custody, never enrol here."""
    if sys._getframe(1).f_code not in _REPLACEMENT_RESULT_CUSTODY[14][4:6]:
        raise ValueError('original_panel_map_reader_not_original_receiver')
    if not _key(occurrence):raise ValueError('original_panel_map_reader_occurrence')
    if sys._getframe(1).f_code is _REPLACEMENT_RESULT_CUSTODY[14][5]:
        # Authority-free restoration may recover only the independently issued
        # original pin. Live-row/index drift never becomes its new baseline.
        with _LOCK:
            if (type(_PANEL_CLAIM_PINS) is not dict or len(_PANEL_CLAIM_PINS)>4096
                    or any(type(identity) is not int for identity in dict.keys(_PANEL_CLAIM_PINS))):
                raise ValueError('original_panel_restoration_claim_registry')
            found=[]
            for identity,original in tuple(dict.items(_PANEL_CLAIM_PINS)):
                if (type(original) is not tuple or len(original)!=3
                        or type(original[0]) is not _OriginalPanelClaim or id(original[0])!=identity
                        or original[2] is not False or type(original[1]) is not tuple
                        or len(original[1])!=17):continue
                fixed=original[1]
                if (fixed[0] is not owner or fixed[1] is not result or fixed[2] is not reviewed_outcomes
                        or not _key(fixed[3]) or fixed[3]!=occurrence):continue
                storage=fixed[16]
                if type(storage) is not tuple or len(storage)!=3 or storage[0] is not reviewed_outcomes:
                    raise ValueError('original_panel_restoration_original_map_pin')
                found.append((storage,original[0],original))
            if len(found)>1:raise ValueError('original_panel_restoration_ambiguous_claim')
            return found[0] if found else None
    with _LOCK:
        token=dict.get(_PANEL_CLAIM_BY_OWNER,id(owner))
        record=dict.get(_PANEL_CLAIM_PINS,id(token))
        _require(type(record) is tuple and len(record)==3 and record[0] is token
            and type(token) is _OriginalPanelClaim and record[2] is False
            and record is dict.get(_PANEL_CLAIMS,id(token))
            and type(record[1]) is tuple and len(record[1])==17
            and record[1][0] is owner and record[1][1] is result
            and record[1][2] is reviewed_outcomes and _key(record[1][3])
            and record[1][3]==occurrence
            and dict.get(_PANEL_CLAIM_BY_SLOT,(id(result),*occurrence)) is token,
            'original_panel_map_reader_claim_changed')
        storage=record[1][16]
        _require(type(storage) is tuple and len(storage)==3 and storage[0] is reviewed_outcomes,
            'original_panel_map_reader_storage_changed')
        return (storage,token,record)


def original_panel_claim_current(owner,result,occurrence):
    if not _key(occurrence):return False
    with _LOCK:
        token=dict.get(_PANEL_CLAIM_BY_OWNER,id(owner))
        record=dict.get(_PANEL_CLAIMS,id(token))
        original=dict.get(_PANEL_CLAIM_PINS,id(token))
        return (type(record) is tuple and len(record)==3 and record is original
            and record[0] is token and type(token) is _OriginalPanelClaim
            and record[2] is False and type(record[1]) is tuple and len(record[1])==17
            and record[1][0] is owner and record[1][1] is result
            and _key(record[1][3]) and record[1][3]==occurrence
            and dict.get(_PANEL_CLAIM_BY_SLOT,(id(result),*occurrence)) is token)


def finish_original_panel_claim(owner,result,reviewed_outcomes):
    """Actual outer finally releases only its own retained exclusion token."""
    if sys._getframe(1).f_code is not _LIFETIME_CUSTODY[25]:
        raise ValueError('original_panel_claim_finish_not_original_outer')
    removed=[]
    with _LOCK:
        token=dict.get(_PANEL_CLAIM_BY_OWNER,id(owner))
        original=dict.get(_PANEL_CLAIM_PINS,id(token))
        live=dict.get(_PANEL_CLAIMS,id(token));removed.append(live)
        if (type(original) is not tuple or len(original)!=3 or original[0] is not token
                or type(original[1]) is not tuple or len(original[1])!=17
                or original[1][0] is not owner or original[1][1] is not result):
            return False
        site=original[1][3]
        if not _key(site):raise ValueError('original_panel_claim_original_site')
        slot=(id(result),*site)
        if dict.get(_PANEL_CLAIM_BY_SLOT,slot) is token:
            removed.append(dict.pop(_PANEL_CLAIM_BY_SLOT,slot,None))
        if dict.get(_PANEL_CLAIM_BY_OWNER,id(owner)) is token:
            removed.append(dict.pop(_PANEL_CLAIM_BY_OWNER,id(owner),None))
        removed.append(dict.pop(_PANEL_CLAIMS,id(token),None))
        removed.append(dict.pop(_PANEL_CLAIM_PINS,id(token),None))
    removed.clear()
    return True


def original_panel_claim_cleanup(runtime,config):
    """Original outer finally retains cleanup storage before callbacks."""
    if sys._getframe(1).f_code is not _LIFETIME_CUSTODY[25]:
        raise ValueError('original_panel_claim_cleanup_not_original_outer')
    runtime_class=_LIFETIME_CUSTODY[8][0]
    if type(runtime) is not runtime_class:return None
    # The constructor permits legacy runtimes without native owner storage.
    # Read only the original mode field before requiring the full native layout.
    from .ordinary_primary_publication import _original_scalar_function_binding_current
    mode_layout,mode_reader=_LIFETIME_CUSTODY[33]
    if not _original_scalar_function_binding_current(mode_reader,None):
        raise ValueError('original_panel_claim_cleanup_mode_reader_changed')
    if mode_reader[2](runtime,mode_layout)['_accounting_config'] is None:return None
    if _fields(runtime)['_accounting_config'] is not config:return None
    return (_LOCK,_PANEL_CLAIMS,_PANEL_CLAIM_PINS,_PANEL_CLAIM_BY_SLOT,_PANEL_CLAIM_BY_OWNER)



class _RecordedPanelExport:
    __slots__ = ('__weakref__',)


_PANEL_REPORT_CHOICES = {}  # type: dict[tuple[int, str, str, int], tuple[object, ...]]
_PANEL_RECORDED_EXPORTS = {}  # type: dict[int, tuple[object, ...]]
# Closed DATA pins hold only existing weak report rows and primitive IDs.
_PANEL_REPORT_PUBLICATION_PINS = {}  # type: dict[int, tuple[object, ...]]
_PANEL_REPORT_CUSTODY = None


def record_original_panel_member_return(session,outcome,receipt,reported):
    """Historical DATA of an actual live native member return, not an issuer."""
    frame=sys._getframe(1)
    custody=_PANEL_REPORT_CUSTODY
    if (frame.f_code is not custody[0] or frame.f_globals is not globals()
            or frame.f_locals.get('outcome') is not outcome
            or frame.f_locals.get('receipt') is not receipt
            or frame.f_locals.get('reported') is not reported):
        raise ValueError('original_panel_history_not_original_return')
    from . import ordinary_primary_publication as g
    with _LOCK:
        state=_session(session)
        key=_WORKER.get()
        member=_member_lookup(key)[1]
        if (member['session'] is not session or member['outcome'] is not outcome
                or member['receipt'] is not receipt or not g._same_material(outcome,member['material'])):
            raise ValueError('original_panel_history_member_changed')
        aggregate=_owner_metadata(state['owner'])
        owner=_owner_metadata(member['owner'])
        source=_fields(_fields(state['origin'])['source_identity'])
        generation=aggregate['pass_id'];identity=owner['attempt_id']
        occurrence=aggregate['occurrence'];slot=member['slot'];model=member['model']
        material=member['material']
        out_dir=aggregate['out_dir'];configured_width=len(state['handles'])
    values=g._material_values(outcome)
    hypothesis=values['hypothesis']
    if hypothesis is None:hypothesis=''
    attempts=[{name:row[name] for name in ('attempt_id','call_id','provider','model',
        'cost_usd','tokens_in','tokens_out','tokens_total')} for row in reported]
    payload={'schema_version':1,'role':'original-returned-panel-history-not-authority',
        'flags':{'authoritative':False,'native_sdk_attested':False,
            'current_source_authority':False,'mechanical_proof':False},
        'record_id':identity,'generation':generation,'occurrence':list(occurrence),
        'configured_width':configured_width,
        'source_identity':{'sha256':source['sha256'],'version':list(source['version'])},
        'slot':slot,'model':model,'status':values['status'],'body':values['body'],
        'hypothesis':hypothesis,'reported_attempts':attempts,
        'cost_usd':sum(row['cost_usd'] for row in attempts)}
    review=values['review_result']
    history=review.get('review_claims') if type(review) is dict else None
    source_inputs=history.get('source_inputs') if type(history) is dict else None
    if source_inputs is not None:
        caller_binding=g._CALLER_PANEL_LOOKUP_BINDING
        if not g._original_scalar_function_binding_current(caller_binding,None):
            raise ValueError('original_caller_panel_history_reader_changed')
        if caller_binding[2]('original_caller_panel_session_current')(session):
            from .review_context_inputs import context_inputs_record_digest
            if context_inputs_record_digest(source_inputs) is None:
                raise ValueError('original_panel_history_source_manifest_changed')
            payload['source_inputs']=g._g_clone_data(source_inputs)
    if not g._same_material(outcome,material):
        raise ValueError('original_panel_history_return_material_changed')
    binding=custody[6]
    if not g._original_scalar_function_binding_current(binding,(('selection',False),)):
        raise ValueError('original_panel_history_original_writer_changed')
    binding[2](out_dir,payload)
    caller=g._CALLER_PANEL_LOOKUP_BINDING
    if not g._original_scalar_function_binding_current(caller,None):
        raise ValueError('original_study_partial_reader_changed')
    caller_namespace=caller[2]('original_caller_panel_session_current').__globals__
    row=dict.get(caller_namespace['_CALLER_SESSIONS'],id(session))
    if type(row) is tuple and len(row)==5 and row[1] is session:
        value=row[0]()
        if value is not None:
            endpoint=caller[2]('_original_study_failure_bound')('capture_original_study_partial_member')
            if not g._original_scalar_function_binding_current(endpoint,None):
                raise ValueError('original_study_partial_endpoint_changed')
            endpoint[2](value,session,outcome,receipt,payload)
    return None


def _original_panel_report_selection(session):
    """Read only original private session/member pins, including sealed history."""
    pin=_session_pin(session)
    values=dict(zip(_SESSION_NAMES,pin[2]))
    owner=_owner_metadata(values['owner'])
    records=[]
    for key in pin[4]:
        member=_member_lookup(key)[1]
        if member['session'] is not session or member['outcome'] is None:
            return None
        records.append(_owner_metadata(member['owner'])['attempt_id'])
    if len(records)!=len(values['handles']):return None
    return (owner['occurrence'],owner['pass_id'],tuple(records))


def record_original_panel_adoption(outcome,acknowledgement,gap,result):
    """Observe the actual canonical slot after the existing GACK and tally CAS."""
    custody=_PANEL_REPORT_CUSTODY
    frame=sys._getframe(1)
    if (frame.f_code is not custody[1] or frame.f_globals is not custody[5]
            or frame.f_locals.get('outcome') is not outcome
            or frame.f_locals.get('acknowledgement') is not acknowledgement
            or frame.f_locals.get('result') is not result):
        raise ValueError('original_panel_history_adoption_not_original')
    from . import ordinary_primary_publication as g
    ticket=g._ticket(outcome)
    if ticket is None:return None
    decision=g._g_read(ticket,'evidence')
    with _LOCK:
        issued=_owned_decision(decision)
        if issued is None:return None
        selected=_original_panel_report_selection(issued[1])
    if selected is None or not g._processed_physical(ticket,outcome):return None
    publication=g.require_original_completion_or_publication(outcome)
    if g._g_read(g._g_read(publication,'pending'),'entry') is not acknowledgement:return None
    descriptor=g._g_read(ticket,'descriptor')
    digest=g._g_read(publication,'digest')
    if (type(descriptor) is not dict or not frozenset(map(id,map(type,dict.keys(descriptor)))).issubset((id(str),))
            or type(descriptor.get('commit_id')) is not str or len(descriptor['commit_id'])!=32
            or any(char not in '0123456789abcdef' for char in descriptor['commit_id'])
            or type(digest) is not str or len(digest)!=64
            or any(char not in '0123456789abcdef' for char in digest)):return None
    publication_binding=(descriptor['commit_id'],digest)
    snapshot=g._reasoned_result_snapshot(result)
    if snapshot is None:return None
    occurrence=selected[0]
    if [pointer for pointer,site in snapshot[2] if site==occurrence]!=[id(outcome)]:return None
    witness=g._native_result_witness(g._material_values(outcome))
    # Reporting has no mutation/adoption authority. A later canonical change
    # causes the final weak/material barrier to omit this historical selection.
    result_reference=custody[7](result)
    outcome_reference=custody[7](outcome)
    old_publication_pin=None
    with snapshot[0],_LOCK:
        if (not g._reasoned_result_current(result,snapshot)
                or g._ticket(outcome) is not ticket
                or not g._same_material(outcome,g._g_read(ticket,'material'))
                or _owned_decision(decision) is not issued):
            return None
        key=(id(result),*occurrence)
        if (type(_PANEL_REPORT_CHOICES) is not dict or len(_PANEL_REPORT_CHOICES)>=4096
                or any(type(k) is not tuple or len(k)!=4 or type(k[0]) is not int
                    or not _key(k[1:]) for k in dict.keys(_PANEL_REPORT_CHOICES))):
            return None
        old_report_row=dict.get(_PANEL_REPORT_CHOICES,key)
        row=(result_reference,outcome_reference,occurrence,selected[1],selected[2],witness,publication_binding)
        pins=custody[9]
        if (_PANEL_REPORT_PUBLICATION_PINS is not pins or type(pins) is not dict
                or len(pins)>=8192 or any(type(key) is not int for key in dict.keys(pins))):return None
        dict.__setitem__(pins,id(row),(row,publication_binding))
        lifetime=g._PANEL_LIFETIME_CUSTODY
        if (type(lifetime) is not tuple or len(lifetime)!=34
                or type(lifetime[22]) is not tuple or len(lifetime[22])!=4
                or type(lifetime[22][0]) is not tuple or len(lifetime[22][0])>16):
            raise ValueError('original_panel_binding_original_custody_changed')
        original_report_custody=None
        for alias in lifetime[22][0]:
            if type(alias) is not tuple or len(alias)!=3 or type(alias[1]) is not str:
                raise ValueError('original_panel_binding_original_alias_shape')
            if alias[0] is globals() and alias[1]=='_PANEL_REPORT_CUSTODY':original_report_custody=alias[2]
        if original_report_custody is not custody:
            raise ValueError('original_panel_binding_original_custody_changed')
        access_binding=custody[10]
        if (type(access_binding) is not tuple or len(access_binding)!=8
                or type(access_binding[1]) is not CodeType or type(access_binding[2]) is not dict
                or len(access_binding[2])>4096
                or not frozenset(map(id,map(type,dict.keys(access_binding[2])))).issubset((id(str),))
                or type(access_binding[5]) is not tuple or type(access_binding[6]) is not tuple
                or len(access_binding[5])!=len(access_binding[6])
                or any(type(identity) is not int for identity in access_binding[6])
                or type(access_binding[7]) is not ref):
            raise ValueError('original_panel_binding_issuance_shape_changed')
        access=access_binding[0]
        if (type(access) is not FunctionType or access.__code__ is not access_binding[1]
                or access.__globals__ is not access_binding[2]
                or access.__defaults__ is not access_binding[3] or access.__kwdefaults__ is not access_binding[4]
                or access.__closure__ is not access_binding[5]
                or access_binding[7]() is None
                or any(id(cell.cell_contents)!=identity for cell,identity in zip(access_binding[5],access_binding[6]))):
            raise ValueError('original_panel_binding_issuance_definition_changed')
        access('issue-choice',row,publication_binding)
        dict.__setitem__(_PANEL_REPORT_CHOICES,key,row)
        if old_report_row is not None:old_publication_pin=dict.pop(pins,id(old_report_row),None)
    del old_report_row,old_publication_pin
    binding=g._PANEL_PUBLICATION_LOOKUP_BINDING
    if (binding is not g._PANEL_PUBLICATION_ORIGINAL_BINDING
            or not g._original_scalar_function_binding_current(binding,None)):
        raise ValueError('original_panel_publication_history_lookup_changed')
    binding[2]('record_original_adoption')(outcome,acknowledgement,gap,result)
    return None


def record_original_panel_restoration(result,replacement,generation,material):
    """Actual original restoration retains historical selection, never old ACK."""
    frame=sys._getframe(1)
    custody=_PANEL_REPORT_CUSTODY
    if (frame.f_code is not custody[2] or frame.f_globals is not globals()
            or frame.f_locals.get('replacement') is not replacement
            or frame.f_locals.get('result') is not result):
        raise ValueError('original_panel_history_restore_not_original')
    from .ordinary_generation_transition import _record_field
    from . import ordinary_primary_publication as g
    sealed=_record_field(generation,'predecessor')
    ticket=_record_field(sealed,'ticket')
    dependency=_record_field(sealed,'commit_dependency')
    publication_binding=None
    if (type(dependency) is dict and frozenset(map(id,map(type,dict.keys(dependency)))).issubset((id(str),))
            and type(dependency.get('descriptor')) is dict
            and all(type(key) is str for key in dict.keys(dependency['descriptor']))):
        commit_id=dependency['descriptor'].get('commit_id');digest=dependency.get('row_sha256')
        if (type(commit_id) is str and len(commit_id)==32
                and all(char in '0123456789abcdef' for char in commit_id)
                and type(digest) is str and len(digest)==64
                and all(char in '0123456789abcdef' for char in digest)):
            publication_binding=(commit_id,digest)
    with _LOCK:
        issued=_owned_decision(g._g_read(ticket,'evidence'))
        if issued is None:return None
        selected=_original_panel_report_selection(issued[1])
    if selected is None or not g._same_material(replacement,material):return None
    snapshot=g._reasoned_result_snapshot(result)
    if snapshot is None:return None
    occurrence=selected[0]
    if [pointer for pointer,site in snapshot[2] if site==occurrence]!=[id(replacement)]:return None
    witness=g._native_result_witness(g._material_values(replacement))
    result_reference=custody[7](result)
    outcome_reference=custody[7](replacement)
    old_publication_pin=None
    with snapshot[0],_LOCK:
        if (not g._reasoned_result_current(result,snapshot)
                or not g._same_material(replacement,material)):
            return None
        if (type(_PANEL_REPORT_CHOICES) is not dict or len(_PANEL_REPORT_CHOICES)>=4096
                or any(type(k) is not tuple or len(k)!=4 or type(k[0]) is not int
                    or not _key(k[1:]) for k in dict.keys(_PANEL_REPORT_CHOICES))):return None
        report_key=(id(result),*occurrence)
        old_report_row=dict.get(_PANEL_REPORT_CHOICES,report_key)
        row=(result_reference,outcome_reference,occurrence,selected[1],selected[2],witness,publication_binding)
        pins=custody[9]
        if (_PANEL_REPORT_PUBLICATION_PINS is not pins or type(pins) is not dict
                or len(pins)>=8192 or any(type(key) is not int for key in dict.keys(pins))):return None
        if publication_binding is not None:dict.__setitem__(pins,id(row),(row,publication_binding))
        lifetime=g._PANEL_LIFETIME_CUSTODY
        if (type(lifetime) is not tuple or len(lifetime)!=34
                or type(lifetime[22]) is not tuple or len(lifetime[22])!=4
                or type(lifetime[22][0]) is not tuple or len(lifetime[22][0])>16):
            raise ValueError('original_panel_binding_original_custody_changed')
        original_report_custody=None
        for alias in lifetime[22][0]:
            if type(alias) is not tuple or len(alias)!=3 or type(alias[1]) is not str:
                raise ValueError('original_panel_binding_original_alias_shape')
            if alias[0] is globals() and alias[1]=='_PANEL_REPORT_CUSTODY':original_report_custody=alias[2]
        if original_report_custody is not custody:
            raise ValueError('original_panel_binding_original_custody_changed')
        access_binding=custody[10]
        if (type(access_binding) is not tuple or len(access_binding)!=8
                or type(access_binding[1]) is not CodeType or type(access_binding[2]) is not dict
                or len(access_binding[2])>4096
                or not frozenset(map(id,map(type,dict.keys(access_binding[2])))).issubset((id(str),))
                or type(access_binding[5]) is not tuple or type(access_binding[6]) is not tuple
                or len(access_binding[5])!=len(access_binding[6])
                or any(type(identity) is not int for identity in access_binding[6])
                or type(access_binding[7]) is not ref):
            raise ValueError('original_panel_binding_issuance_shape_changed')
        access=access_binding[0]
        if (type(access) is not FunctionType or access.__code__ is not access_binding[1]
                or access.__globals__ is not access_binding[2]
                or access.__defaults__ is not access_binding[3] or access.__kwdefaults__ is not access_binding[4]
                or access.__closure__ is not access_binding[5]
                or access_binding[7]() is None
                or any(id(cell.cell_contents)!=identity for cell,identity in zip(access_binding[5],access_binding[6]))):
            raise ValueError('original_panel_binding_issuance_definition_changed')
        access('issue-choice',row,publication_binding)
        dict.__setitem__(_PANEL_REPORT_CHOICES,report_key,row)
        if old_report_row is not None:old_publication_pin=dict.pop(pins,id(old_report_row),None)
    del old_report_row,old_publication_pin
    return None


def _study_failure_export_frame_current(frame,result,config):
    if frame is not sys._getframe(1):return False
    from . import ordinary_primary_publication as g
    binding=g._CALLER_PANEL_LOOKUP_BINDING
    if not g._original_scalar_function_binding_current(binding,None):
        raise ValueError('original_study_failure_report_lookup_changed')
    endpoint=binding[2]('_original_study_failure_bound')('original_study_failure_report_current')
    if not g._original_scalar_function_binding_current(endpoint,None):
        raise ValueError('original_study_failure_report_endpoint_changed')
    return endpoint[2](frame,result,config)


def capture_original_panel_report(result,config):
    """Original pre-retirement finalizer captures weak/closed historical DATA."""
    frame=sys._getframe(1)
    custody=_PANEL_REPORT_CUSTODY
    if (frame.f_code is not custody[3] or frame.f_globals is not custody[5]
            or frame.f_locals.get('result') is not result or frame.f_locals.get('config') is not config):
        if not _study_failure_export_frame_current(sys._getframe(),result,config):
            raise ValueError('original_panel_export_not_original_finalizer')
    from . import ordinary_primary_publication as g
    snapshot=g._reasoned_result_snapshot(result)
    if snapshot is None:return None
    captured=[];omitted=0;binding_expectations=[]
    report_choices=_PANEL_REPORT_CHOICES
    for outcome in tuple(snapshot[1]):
        values=g._material_values(outcome)
        occurrence=(values['file'],values['function'],values['line'])
        if not _key(occurrence):continue
        with _LOCK:
            if (type(_PANEL_REPORT_CHOICES) is not dict or len(_PANEL_REPORT_CHOICES)>4096
                    or any(type(k) is not tuple or len(k)!=4 or type(k[0]) is not int
                        or not _key(k[1:]) for k in dict.keys(_PANEL_REPORT_CHOICES))):
                return None
            row=dict.get(_PANEL_REPORT_CHOICES,(id(result),*occurrence))
        witness=g._native_result_witness(values)
        publication_binding=None;binding_origin=None
        with _LOCK:
            pins=custody[9]
            if (_PANEL_REPORT_PUBLICATION_PINS is pins and type(pins) is dict
                    and len(pins)<=8192 and all(type(key) is int for key in dict.keys(pins))
                    and type(row) is tuple and len(row)==7):
                issued=dict.get(pins,id(row))
                lifetime=g._PANEL_LIFETIME_CUSTODY
                if (type(lifetime) is not tuple or len(lifetime)!=34
                        or type(lifetime[22]) is not tuple or len(lifetime[22])!=4
                        or type(lifetime[22][0]) is not tuple or len(lifetime[22][0])>16):
                    raise ValueError('original_panel_binding_original_custody_changed')
                original_report_custody=None
                for alias in lifetime[22][0]:
                    if type(alias) is not tuple or len(alias)!=3 or type(alias[1]) is not str:
                        raise ValueError('original_panel_binding_original_alias_shape')
                    if alias[0] is globals() and alias[1]=='_PANEL_REPORT_CUSTODY':original_report_custody=alias[2]
                if original_report_custody is not custody:
                    raise ValueError('original_panel_binding_original_custody_changed')
                access_binding=custody[10]
                if (type(access_binding) is not tuple or len(access_binding)!=8
                        or type(access_binding[1]) is not CodeType or type(access_binding[2]) is not dict
                        or len(access_binding[2])>4096
                        or not frozenset(map(id,map(type,dict.keys(access_binding[2])))).issubset((id(str),))
                        or type(access_binding[5]) is not tuple or type(access_binding[6]) is not tuple
                        or len(access_binding[5])!=len(access_binding[6])
                        or any(type(identity) is not int for identity in access_binding[6])
                        or type(access_binding[7]) is not ref):
                    raise ValueError('original_panel_binding_issuance_shape_changed')
                access=access_binding[0]
                if (type(access) is not FunctionType or access.__code__ is not access_binding[1]
                        or access.__globals__ is not access_binding[2]
                        or access.__defaults__ is not access_binding[3] or access.__kwdefaults__ is not access_binding[4]
                        or access.__closure__ is not access_binding[5]
                        or access_binding[7]() is None
                        or any(id(cell.cell_contents)!=identity for cell,identity in zip(access_binding[5],access_binding[6]))):
                    raise ValueError('original_panel_binding_issuance_definition_changed')
                original_receipt=access('read-choice',row)
                if (type(issued) is tuple and len(issued)==2
                        and issued[0] is row and issued[1] is row[6]
                        and original_receipt is not None):
                    publication_binding=row[6]
                    binding_origin=(row,issued,(id(result),*occurrence),original_receipt)
        caller_binding=g._CALLER_PANEL_LOOKUP_BINDING
        if not g._original_scalar_function_binding_current(caller_binding,None):
            raise ValueError('original_caller_panel_history_reader_changed')
        retained=caller_binding[2]('original_caller_retained_DATA_snapshot')(result,config,outcome)
        if retained is not None:
            # Exact issued historical DATA can preserve its original selection;
            # never fall back to a stale G ticket or refresh source authority.
            # Only an unchanged original prior choice supplies the retained
            # commit. A failed fresh candidate ACK can never replace this DATA.
            if (type(row) is not tuple or len(row) not in (6,7)
                    or type(row[0]) is not custody[7] or type(row[1]) is not custody[7]
                    or row[0]() is not result or row[1]() is not outcome
                    or type(row[5]) is not str or row[5]!=witness
                    or type(row[3]) is not str or type(row[4]) is not tuple
                    or any(type(identity) is not str for identity in row[4])
                    or row[3]!=retained['prior_generation']
                    or row[4]!=tuple(retained['prior_record_ids'])):
                publication_binding=None;binding_origin=None
            row=(custody[7](result),custody[7](outcome),occurrence,
                retained['prior_generation'],tuple(retained['prior_record_ids']),witness,publication_binding)
        if (type(row) is not tuple or len(row) not in (6,7) or type(row[0]) is not custody[7]
                or type(row[1]) is not custody[7] or type(row[5]) is not str
                or type(row[3]) is not str or type(row[4]) is not tuple
                or not 2<=len(row[4])<=16 or any(type(value) is not str for value in row[4])
                or row[0]() is not result or row[1]() is not outcome or row[5]!=witness):
            # A genuine postprocessing G family may have replaced the original
            # outcome. Refresh only from its actual current signed G ticket;
            # arbitrary changed DTOs cannot supply this historical link.
            ticket=g._ticket(outcome)
            if ticket is None:continue
            with _LOCK:
                issued=_owned_decision(g._g_read(ticket,'evidence'))
                selected=None if issued is None else _original_panel_report_selection(issued[1])
            if selected is None or not g._processed_physical(ticket,outcome):continue
            acknowledgement=g.require_original_completion_or_publication(outcome)
            if acknowledgement is None:continue
            descriptor=g._g_read(ticket,'descriptor');digest=g._g_read(acknowledgement,'digest')
            if (type(descriptor) is not dict or not frozenset(map(id,map(type,dict.keys(descriptor)))).issubset((id(str),))
                    or type(descriptor.get('commit_id')) is not str or len(descriptor['commit_id'])!=32
                    or any(char not in '0123456789abcdef' for char in descriptor['commit_id'])
                    or type(digest) is not str or len(digest)!=64
                    or any(char not in '0123456789abcdef' for char in digest)):continue
            publication_binding=(descriptor['commit_id'],digest)
            binding_origin=None
            if selected is None or selected[0]!=occurrence:continue
            old_choice=row
            row=(custody[7](result),custody[7](outcome),occurrence,selected[1],selected[2],witness,publication_binding)
            # This is the existing authentic current-G postprocessing fallback,
            # not a decoded/cached binding. Record its original issuance too.
            with _LOCK:
                lifetime=g._PANEL_LIFETIME_CUSTODY
                if (type(lifetime) is not tuple or len(lifetime)!=34
                        or type(lifetime[22]) is not tuple or len(lifetime[22])!=4
                        or type(lifetime[22][0]) is not tuple or len(lifetime[22][0])>16):
                    raise ValueError('original_panel_binding_original_custody_changed')
                original_report_custody=None
                for alias in lifetime[22][0]:
                    if type(alias) is not tuple or len(alias)!=3 or type(alias[1]) is not str:
                        raise ValueError('original_panel_binding_original_alias_shape')
                    if alias[0] is globals() and alias[1]=='_PANEL_REPORT_CUSTODY':original_report_custody=alias[2]
                if original_report_custody is not custody:
                    raise ValueError('original_panel_binding_original_custody_changed')
                access_binding=custody[10]
                if (type(access_binding) is not tuple or len(access_binding)!=8
                        or type(access_binding[1]) is not CodeType or type(access_binding[2]) is not dict
                        or len(access_binding[2])>4096
                        or not frozenset(map(id,map(type,dict.keys(access_binding[2])))).issubset((id(str),))
                        or type(access_binding[5]) is not tuple or type(access_binding[6]) is not tuple
                        or len(access_binding[5])!=len(access_binding[6])
                        or any(type(identity) is not int for identity in access_binding[6])
                        or type(access_binding[7]) is not ref):
                    raise ValueError('original_panel_binding_issuance_shape_changed')
                access=access_binding[0]
                if (type(access) is not FunctionType or access.__code__ is not access_binding[1]
                        or access.__globals__ is not access_binding[2]
                        or access.__defaults__ is not access_binding[3] or access.__kwdefaults__ is not access_binding[4]
                        or access.__closure__ is not access_binding[5]
                        or access_binding[7]() is None
                        or any(id(cell.cell_contents)!=identity for cell,identity in zip(access_binding[5],access_binding[6]))):
                    raise ValueError('original_panel_binding_issuance_definition_changed')
                original_receipt=access('issue-choice',row,publication_binding)
                pins=custody[9]
                if (_PANEL_REPORT_PUBLICATION_PINS is not pins or type(pins) is not dict
                        or len(pins)>=8192 or any(type(key) is not int for key in dict.keys(pins))):return None
                dict.__setitem__(pins,id(row),(row,publication_binding))
                dict.__setitem__(_PANEL_REPORT_CHOICES,(id(result),*occurrence),row)
                binding_origin=(row,dict.get(pins,id(row)),(id(result),*occurrence),original_receipt)
            del old_choice
        if len(captured)>=32:
            omitted+=1
            continue
        caller_binding=g._CALLER_PANEL_LOOKUP_BINDING
        if not g._original_scalar_function_binding_current(caller_binding,None):
            raise ValueError('original_caller_panel_history_reader_changed')
        generations=caller_binding[2]('original_caller_panel_recorded_history')(result,outcome)
        captured_row=(row[1],witness,occurrence,row[3],row[4])
        retained_data=None if retained is None else (retained['reason'],retained['prior_generation'],
            tuple(retained['prior_record_ids']),retained['fresh_known_spend_usd'],*
            ((retained['observed_bindings'],) if retained['role']=='original-study-retained-historical-DATA' else ()))
        if (publication_binding is not None and (type(publication_binding) is not tuple
                or len(publication_binding)!=2 or any(type(part) is not str for part in publication_binding)
                or len(publication_binding[0])!=32 or len(publication_binding[1])!=64
                or any(char not in '0123456789abcdef' for part in publication_binding for char in part))):
            publication_binding=None
        captured.append((*captured_row,generations,retained_data,publication_binding))
        if binding_origin is not None:binding_expectations.append((len(captured)-1,*binding_origin,publication_binding))
    if not g._reasoned_result_current(result,snapshot):return None
    carrier=object.__new__(custody[8])
    carrier_reference=custody[7](carrier)
    result_reference=custody[7](result)
    config_reference=custody[7](config)
    retired_exports=[]
    with _LOCK:
        # No weak callback takes a semantic lock. Bounded dead-record sweep is
        # safe here: registry rows contain only weakrefs and closed primitives.
        if (type(_PANEL_RECORDED_EXPORTS) is not dict or len(_PANEL_RECORDED_EXPORTS)>4096
                or any(type(key) is not int for key in dict.keys(_PANEL_RECORDED_EXPORTS))):return None
        pins=custody[9]
        if (_PANEL_REPORT_PUBLICATION_PINS is not pins or type(pins) is not dict
                or len(pins)>=8192 or any(type(key) is not int for key in dict.keys(pins))):return None
        for key,row in tuple(dict.items(_PANEL_RECORDED_EXPORTS)):
            if type(row) is tuple and len(row)==6 and type(row[0]) is custody[7] and row[0]() is None:
                retired_exports.append(dict.pop(_PANEL_RECORDED_EXPORTS,key,None))
                retired_exports.append(dict.pop(pins,id(row),None))
        if len(_PANEL_RECORDED_EXPORTS)>=4096:return None
        # Last delegated result/history checks cannot substitute a copied
        # original binding. Recheck exact issuance rows in C before export CAS.
        pins=custody[9]
        original_maps=(_PANEL_REPORT_PUBLICATION_PINS is pins and type(pins) is dict
            and len(pins)<=8192 and all(type(key) is int for key in dict.keys(pins))
            and _PANEL_REPORT_CHOICES is report_choices and type(report_choices) is dict
            and len(report_choices)<=4096
            and all(type(key) is tuple and len(key)==4 and type(key[0]) is int
                and type(key[1]) is str and 0<len(key[1])<=4096
                and type(key[2]) is str and 0<len(key[2])<=4096
                and type(key[3]) is int and 0<key[3]<2**63 for key in dict.keys(report_choices)))
        for index,original_row,issued,key,original_receipt,closed in binding_expectations:
            lifetime=g._PANEL_LIFETIME_CUSTODY
            if (type(lifetime) is not tuple or len(lifetime)!=34
                    or type(lifetime[22]) is not tuple or len(lifetime[22])!=4
                    or type(lifetime[22][0]) is not tuple or len(lifetime[22][0])>16):
                raise ValueError('original_panel_binding_original_custody_changed')
            original_report_custody=None
            for alias in lifetime[22][0]:
                if type(alias) is not tuple or len(alias)!=3 or type(alias[1]) is not str:
                    raise ValueError('original_panel_binding_original_alias_shape')
                if alias[0] is globals() and alias[1]=='_PANEL_REPORT_CUSTODY':original_report_custody=alias[2]
            if original_report_custody is not custody:
                raise ValueError('original_panel_binding_original_custody_changed')
            access_binding=custody[10]
            if (type(access_binding) is not tuple or len(access_binding)!=8
                    or type(access_binding[1]) is not CodeType or type(access_binding[2]) is not dict
                    or len(access_binding[2])>4096
                    or not frozenset(map(id,map(type,dict.keys(access_binding[2])))).issubset((id(str),))
                    or type(access_binding[5]) is not tuple or type(access_binding[6]) is not tuple
                    or len(access_binding[5])!=len(access_binding[6])
                    or any(type(identity) is not int for identity in access_binding[6])
                    or type(access_binding[7]) is not ref):
                raise ValueError('original_panel_binding_issuance_shape_changed')
            access=access_binding[0]
            if (type(access) is not FunctionType or access.__code__ is not access_binding[1]
                    or access.__globals__ is not access_binding[2]
                    or access.__defaults__ is not access_binding[3] or access.__kwdefaults__ is not access_binding[4]
                    or access.__closure__ is not access_binding[5]
                    or access_binding[7]() is None
                    or any(id(cell.cell_contents)!=identity for cell,identity in zip(access_binding[5],access_binding[6]))):
                raise ValueError('original_panel_binding_issuance_definition_changed')
            same_receipt=access('read-choice',original_row)
            if (same_receipt is not original_receipt
                    or not original_maps or dict.get(report_choices,key) is not original_row
                    or dict.get(pins,id(original_row)) is not issued
                    or issued[0] is not original_row or issued[1] is not closed
                    or original_row[6] is not closed):
                captured[index]=(*captured[index][:7],None)
        closed_rows=tuple(captured)
        export=(carrier_reference,result_reference,config_reference,snapshot[2],closed_rows,omitted)
        lifetime=g._PANEL_LIFETIME_CUSTODY
        if (type(lifetime) is not tuple or len(lifetime)!=34
                or type(lifetime[22]) is not tuple or len(lifetime[22])!=4
                or type(lifetime[22][0]) is not tuple or len(lifetime[22][0])>16):
            raise ValueError('original_panel_binding_original_custody_changed')
        original_report_custody=None
        for alias in lifetime[22][0]:
            if type(alias) is not tuple or len(alias)!=3 or type(alias[1]) is not str:
                raise ValueError('original_panel_binding_original_alias_shape')
            if alias[0] is globals() and alias[1]=='_PANEL_REPORT_CUSTODY':original_report_custody=alias[2]
        if original_report_custody is not custody:
            raise ValueError('original_panel_binding_original_custody_changed')
        access_binding=custody[10]
        if (type(access_binding) is not tuple or len(access_binding)!=8
                or type(access_binding[1]) is not CodeType or type(access_binding[2]) is not dict
                or len(access_binding[2])>4096
                or not frozenset(map(id,map(type,dict.keys(access_binding[2])))).issubset((id(str),))
                or type(access_binding[5]) is not tuple or type(access_binding[6]) is not tuple
                or len(access_binding[5])!=len(access_binding[6])
                or any(type(identity) is not int for identity in access_binding[6])
                or type(access_binding[7]) is not ref):
            raise ValueError('original_panel_binding_issuance_shape_changed')
        access=access_binding[0]
        if (type(access) is not FunctionType or access.__code__ is not access_binding[1]
                or access.__globals__ is not access_binding[2]
                or access.__defaults__ is not access_binding[3] or access.__kwdefaults__ is not access_binding[4]
                or access.__closure__ is not access_binding[5]
                or access_binding[7]() is None
                or any(id(cell.cell_contents)!=identity for cell,identity in zip(access_binding[5],access_binding[6]))):
            raise ValueError('original_panel_binding_issuance_definition_changed')
        access('issue-export',export,closed_rows)
        dict.__setitem__(pins,id(export),(export,closed_rows))
        dict.__setitem__(_PANEL_RECORDED_EXPORTS,id(carrier),export)
    retired_exports.clear()  # Drop removed objects only outside semantic locks.
    return carrier


def write_original_panel_report(carrier,result,config):
    """After retirement, unchanged original weak/material DATA may be saved."""
    custody=_PANEL_REPORT_CUSTODY
    frame=sys._getframe(1)
    if (frame.f_code is not custody[3] or frame.f_globals is not custody[5]
            or frame.f_locals.get('result') is not result or frame.f_locals.get('config') is not config):
        if not _study_failure_export_frame_current(sys._getframe(),result,config):
            raise ValueError('original_panel_export_write_not_original_finalizer')
    from . import ordinary_primary_publication as g
    rows=[];omitted=0;committed_generations=[];retained_dispositions=[];publication_bindings=[]
    with _LOCK:
        if (type(_PANEL_RECORDED_EXPORTS) is not dict or len(_PANEL_RECORDED_EXPORTS)>4096
                or any(type(key) is not int for key in dict.keys(_PANEL_RECORDED_EXPORTS))):return None
        record=dict.get(_PANEL_RECORDED_EXPORTS,id(carrier)) if type(carrier) is custody[8] else None
        pins=custody[9]
        if (_PANEL_REPORT_PUBLICATION_PINS is not pins or type(pins) is not dict
                or len(pins)>8192 or any(type(key) is not int for key in dict.keys(pins))):return None
        lifetime=g._PANEL_LIFETIME_CUSTODY
        if (type(lifetime) is not tuple or len(lifetime)!=34
                or type(lifetime[22]) is not tuple or len(lifetime[22])!=4
                or type(lifetime[22][0]) is not tuple or len(lifetime[22][0])>16):
            raise ValueError('original_panel_binding_original_custody_changed')
        original_report_custody=None
        for alias in lifetime[22][0]:
            if type(alias) is not tuple or len(alias)!=3 or type(alias[1]) is not str:
                raise ValueError('original_panel_binding_original_alias_shape')
            if alias[0] is globals() and alias[1]=='_PANEL_REPORT_CUSTODY':original_report_custody=alias[2]
        if original_report_custody is not custody:
            raise ValueError('original_panel_binding_original_custody_changed')
        access_binding=custody[10]
        if (type(access_binding) is not tuple or len(access_binding)!=8
                or type(access_binding[1]) is not CodeType or type(access_binding[2]) is not dict
                or len(access_binding[2])>4096
                or not frozenset(map(id,map(type,dict.keys(access_binding[2])))).issubset((id(str),))
                or type(access_binding[5]) is not tuple or type(access_binding[6]) is not tuple
                or len(access_binding[5])!=len(access_binding[6])
                or any(type(identity) is not int for identity in access_binding[6])
                or type(access_binding[7]) is not ref):
            raise ValueError('original_panel_binding_issuance_shape_changed')
        access=access_binding[0]
        if (type(access) is not FunctionType or access.__code__ is not access_binding[1]
                or access.__globals__ is not access_binding[2]
                or access.__defaults__ is not access_binding[3] or access.__kwdefaults__ is not access_binding[4]
                or access.__closure__ is not access_binding[5]
                or access_binding[7]() is None
                or any(id(cell.cell_contents)!=identity for cell,identity in zip(access_binding[5],access_binding[6]))):
            raise ValueError('original_panel_binding_issuance_definition_changed')
        original_receipt=access('read-export',record)
        if original_receipt is None:return None
        record=original_receipt[0]  # Actual original capture, never the cache replacement.
        if (type(record) is not tuple or len(record)!=6
                or original_receipt[1] is not record[4]):return None
    snapshot=g._reasoned_result_snapshot(result)
    if (type(record) is tuple and len(record)==6
            and all(type(record[index]) is custody[7] for index in (0,1,2))
            and record[0]() is carrier
            and record[1]() is result and record[2]() is config and snapshot is not None
            and type(record[3]) is tuple and len(record[3])<=65536
            and all(type(row) is tuple and len(row)==2 and type(row[0]) is int
                and type(row[1]) is tuple and len(row[1])==3
                and type(row[1][0]) is str and type(row[1][1]) is str and type(row[1][2]) is int
                for row in record[3])
            and type(record[4]) is tuple and len(record[4])<=32
            and type(record[5]) is int and record[5]>=0
            and snapshot[2]==record[3]):
        for selected_row in record[4]:
            if (type(selected_row) is not tuple or len(selected_row) not in (5,6,7,8)
                    or type(selected_row[0]) is not custody[7] or type(selected_row[1]) is not str
                    or not _key(selected_row[2]) or type(selected_row[3]) is not str
                    or type(selected_row[4]) is not tuple or not 2<=len(selected_row[4])<=16
                    or any(type(value) is not str for value in selected_row[4])):
                rows=[]
                break
            pointer,witness,occurrence,generation,identities=selected_row[:5]
            outcome=pointer()
            if outcome is None or g._native_result_witness(g._material_values(outcome))!=witness:
                rows=[]
                break
            rows.append({'occurrence':list(occurrence),'generation':generation,'record_ids':list(identities)})
            if len(selected_row)>=6:
                history=selected_row[5]
                if type(history) is not tuple or len(history)>3:
                    rows=[];committed_generations=[];break
                for item in history:
                    if (type(item) is not tuple or len(item)!=3 or not _key(item[0])
                            or item[0]!=occurrence or type(item[1]) is not str
                            or type(item[2]) is not tuple or not 2<=len(item[2])<=16
                            or any(type(identity) is not str for identity in item[2])):
                        rows=[];committed_generations=[];break
                    committed_generations.append({'occurrence':list(item[0]),'generation':item[1],
                        'record_ids':list(item[2])})
            if len(selected_row)>=7 and selected_row[6] is not None:
                from .assessment_record import _panel_retained_disposition
                closed=selected_row[6]
                if (type(closed) is not tuple or len(closed) not in (4,5) or type(closed[2]) is not tuple):
                    rows=[];retained_dispositions=[];break
                retained={'schema_version':1,'role':('original-study-retained-historical-DATA' if closed[0] in (
                    'original_study_known_work_failed_before_ACK','original_study_known_work_failed_after_ACK','original_study_partial_work_failed_before_ACK')
                    else 'original-caller-retained-historical-DATA'),
                    'flags':{'authoritative':False,'native_sdk_attested':False,
                        'current_source_authority':False,'mechanical_proof':False},
                    'occurrence':list(occurrence),'reason':closed[0],'prior_generation':closed[1],
                    'prior_record_ids':list(closed[2]),'fresh_known_spend_usd':closed[3],
                    'limitation':('Original prior and failed study work retained as historical DATA; no current source authority.'
                        if closed[0] in ('original_study_known_work_failed_before_ACK','original_study_known_work_failed_after_ACK','original_study_partial_work_failed_before_ACK')
                        else 'Prior model concern retained as historical DATA after caller context or owner changed; no current source authority.')}
                if len(closed)==5:retained['observed_bindings']=g._g_clone_data(closed[4])
                if (not _panel_retained_disposition(retained)
                        or retained['occurrence']!=list(occurrence)
                        or retained['prior_generation']!=generation
                        or retained['prior_record_ids']!=list(identities)):
                    rows=[];retained_dispositions=[];break
                retained_dispositions.append(retained)
            if len(selected_row)==8 and selected_row[7] is not None:
                closed=selected_row[7]
                if (type(closed) is not tuple or len(closed)!=2
                        or type(closed[0]) is not str or len(closed[0])!=32
                        or type(closed[1]) is not str or len(closed[1])!=64
                        or any(char not in '0123456789abcdef' for part in closed for char in part)):
                    rows=[];publication_bindings=[];break
                publication_bindings.append({'occurrence':list(occurrence),'generation':generation,
                    'record_ids':list(identities),'commit_id':closed[0],'row_sha256':closed[1]})

        omitted=record[5]
    if snapshot is not None and not g._reasoned_result_current(result,snapshot):rows=[]
    payload={'schema_version':1,'role':'original-returned-panel-history-not-authority',
        'flags':{'authoritative':False,'native_sdk_attested':False,
            'current_source_authority':False,'mechanical_proof':False},
        'selections':rows,'omitted_outcomes':omitted,'publication_bindings':publication_bindings if rows else []}
    if rows and committed_generations:payload['committed_generations']=committed_generations
    if rows and retained_dispositions:payload['retained_dispositions']=retained_dispositions
    binding=custody[6]
    if not g._original_scalar_function_binding_current(binding,(('selection',False),)):
        raise ValueError('original_panel_history_original_writer_changed')
    binding[2](_fields(config)['out_dir'],payload,selection=True)
    return None



_WORKITEM_WEAK_RETIREMENTS = __import__('collections').deque(maxlen=8192)


def drain_original_panel_destroyed_workitems(runtime):
    """Physical cleanup after actual WorkItem destruction; never eligibility.

    A live original WorkItem.run frame retains self. Its exact registered weak
    reference becoming dead is independent physical-exit evidence even when
    an early externally completed Future prevented the original setter.
    """
    from .ordinary_primary_publication import _PANEL_WEAK_GC_CUSTODY,_original_scalar_function_binding_current
    custody=_PANEL_WEAK_GC_CUSTODY
    # The same original safe-boundary preflight as qualified GC metadata drain.
    # No weak callback acquires these locks or drops retained physical rows.
    for lock in custody[8]:
        if custody[9](lock):return False
    reader=custody[15]
    if not _original_scalar_function_binding_current(reader,None):return False
    epoch=custody[10].get();result=None
    if epoch is not None:
        fields=reader[2](epoch,custody[11]);result=fields['result']
    if runtime is not None:
        try:
            fields=reader[2](runtime,custody[12])
            owners=reader[2](fields['_assessment_owners'],custody[13])
        except ValueError:
            # This optional physical GC boundary cannot establish safe locks.
            # Retain every physical row; ordinary close revocation is separate.
            return False
        if any(type(lock) is not custody[3] or custody[9](lock)
                for lock in (fields['_lock'],owners['lock'])):return False
    if result is not None:
        result_lock=reader[2](result,custody[14])['_lock']
        if type(result_lock) is not custody[16] or custody[17](result_lock):return False
    queue,append,pop,weak_constructor=_LIFETIME_CUSTODY[32]
    retired=[]
    with _LOCK:
        maps=(_SUBMISSIONS,_SUBMISSION_PINS,_DISPATCH_LIFETIMES,_DISPATCH_LIFETIME_PINS,
            _QUIESCENT_SUBMISSIONS,_QUIESCENT_SESSIONS,_SESSIONS)
        if any(type(mapping) is not dict or len(mapping)>8192
                or any(type(key) is not int for key in dict.keys(mapping)) for mapping in maps):
            return False
        if (type(_LIFETIME_BY_OCCURRENCE) is not dict
                or any(type(key) is not tuple or len(key)!=4 or type(key[0]) is not int
                    or not _key(key[1:]) for key in dict.keys(_LIFETIME_BY_OCCURRENCE))):return False
        # Queue markers are weak-only. The bounded original-pin sweep also
        # covers queue eviction and an already-destroyed registered worker.
        for _ in range(8192):
            try:retired.append(pop(queue))
            except IndexError:break
        affected=[]
        for identity,row in tuple(dict.items(_SUBMISSION_PINS)):
            if (type(row) is not tuple or len(row)!=3 or identity!=id(row[0])
                    or row is not dict.get(_SUBMISSIONS,identity)
                    or type(row[1]) is not tuple or len(row[1])!=17
                    or (runtime is not None and row[1][1] is not runtime)
                    or type(row[2]) is not tuple or len(row[2])!=8):continue
            state=row[2];worker=state[2]
            if (state[3] is not True or type(worker) is not tuple or len(worker)!=2
                    or type(worker[0]) is not weak_constructor or worker[0]() is not None):continue
            session=row[1][0]
            parent=dict.get(_DISPATCH_LIFETIME_PINS,id(session))
            if (type(parent) is not tuple or len(parent)!=3 or parent[0] is not session
                    or parent is not dict.get(_DISPATCH_LIFETIMES,id(session))
                    or type(parent[2]) is not tuple or len(parent[2])!=4
                    or parent[2][1] is not True):continue
            witness=state[4]
            setters=_LIFETIME_CUSTODY[26][1]
            original_terminal=(type(witness) is tuple and len(witness)==3
                and witness[0] is state[0] and type(witness[1]) is int
                and (witness[2] is setters[0] or witness[2] is setters[1]))
            # Destruction without original terminal witness can release only
            # physical references; it PERMANENTLY denies the old session.
            closed=(row[0],(id(session),id(row[1][1]),row[1][3]),
                (True,True,state[5] is not False or not original_terminal,
                    state[6] is not False,original_terminal))
            dict.__setitem__(_QUIESCENT_SUBMISSIONS,identity,closed)
            retired.extend((dict.pop(_SUBMISSIONS,identity,None),dict.pop(_SUBMISSION_PINS,identity,None)))
            if all(actual is not session for actual in affected):affected.append(session)
        for session in affected:
            parent=dict.get(_DISPATCH_LIFETIME_PINS,id(session))
            if (type(parent) is not tuple or len(parent)!=3 or parent[0] is not session
                    or parent is not dict.get(_DISPATCH_LIFETIMES,id(session))
                    or type(parent[1]) is not tuple or len(parent[1])!=4
                    or type(parent[2]) is not tuple or len(parent[2])!=4
                    or parent[2][1] is not True or type(parent[2][0]) is not tuple):continue
            tokens=parent[2][0];closed=[]
            if not 0<len(tokens)<=16:continue
            for token in tokens:
                marker=dict.get(_QUIESCENT_SUBMISSIONS,id(token))
                if (type(marker) is not tuple or len(marker)!=3 or marker[0] is not token
                        or type(marker[2]) is not tuple or len(marker[2])!=5
                        or marker[2][0] is not True or marker[2][1] is not True):break
                closed.append(marker)
            if len(closed)!=len(tokens):continue
            accepted=all(marker[2][2] is False and marker[2][4] is True for marker in closed)
            current=dict.get(_SESSIONS,id(session))
            if type(current) is tuple and len(current)==2 and current[0] is session:
                dict.__setitem__(_QUIESCENT_SESSIONS,id(session),(session,tokens,id(parent[1][0]),accepted))
            else:
                for token in tokens:retired.append(dict.pop(_QUIESCENT_SUBMISSIONS,id(token),None))
            index=(id(parent[1][0]),*parent[1][2])
            if dict.get(_LIFETIME_BY_OCCURRENCE,index) is session:
                retired.append(dict.pop(_LIFETIME_BY_OCCURRENCE,index,None))
            retired.extend((dict.pop(_DISPATCH_LIFETIMES,id(session),None),
                dict.pop(_DISPATCH_LIFETIME_PINS,id(session),None)))
    retired.clear()
    return True


def record_original_caller_panel_adoption(outcome,acknowledgement,gap,result):
    """Observe the actual canonical slot after the existing GACK and tally CAS."""
    custody=_PANEL_REPORT_CUSTODY
    frame=sys._getframe(1)
    from . import ordinary_primary_publication as g
    if (frame.f_code is not g._CALLER_PANEL_HISTORY_PRODUCER
            or frame.f_locals.get('candidate') is not outcome
            or frame.f_locals.get('acknowledgement') is not acknowledgement
            or frame.f_locals.get('gap') is not gap or frame.f_locals.get('result') is not result):
        raise ValueError('original_caller_panel_history_adoption_not_original')
    from . import ordinary_primary_publication as g
    ticket=g._ticket(outcome)
    if ticket is None:return None
    decision=g._g_read(ticket,'evidence')
    with _LOCK:
        issued=_owned_decision(decision)
        if issued is None:return None
        selected=_original_panel_report_selection(issued[1])
    if selected is None or not g._processed_physical(ticket,outcome):return None
    publication=g.require_original_completion_or_publication(outcome)
    if g._g_read(g._g_read(publication,'pending'),'entry') is not acknowledgement:return None
    descriptor=g._g_read(ticket,'descriptor')
    digest=g._g_read(publication,'digest')
    if (type(descriptor) is not dict or not frozenset(map(id,map(type,dict.keys(descriptor)))).issubset((id(str),))
            or type(descriptor.get('commit_id')) is not str or len(descriptor['commit_id'])!=32
            or any(char not in '0123456789abcdef' for char in descriptor['commit_id'])
            or type(digest) is not str or len(digest)!=64
            or any(char not in '0123456789abcdef' for char in digest)):return None
    publication_binding=(descriptor['commit_id'],digest)
    snapshot=g._reasoned_result_snapshot(result)
    if snapshot is None:return None
    occurrence=selected[0]
    if [pointer for pointer,site in snapshot[2] if site==occurrence]!=[id(outcome)]:return None
    witness=g._native_result_witness(g._material_values(outcome))
    # Reporting has no mutation/adoption authority. A later canonical change
    # causes the final weak/material barrier to omit this historical selection.
    result_reference=custody[7](result)
    outcome_reference=custody[7](outcome)
    old_publication_pin=None
    with snapshot[0],_LOCK:
        if (not g._reasoned_result_current(result,snapshot)
                or g._ticket(outcome) is not ticket
                or not g._same_material(outcome,g._g_read(ticket,'material'))
                or _owned_decision(decision) is not issued):
            return None
        key=(id(result),*occurrence)
        if (type(_PANEL_REPORT_CHOICES) is not dict or len(_PANEL_REPORT_CHOICES)>=4096
                or any(type(k) is not tuple or len(k)!=4 or type(k[0]) is not int
                    or not _key(k[1:]) for k in dict.keys(_PANEL_REPORT_CHOICES))):
            return None
        old_report_row=dict.get(_PANEL_REPORT_CHOICES,key)
        row=(result_reference,outcome_reference,occurrence,selected[1],selected[2],witness,publication_binding)
        pins=custody[9]
        if (_PANEL_REPORT_PUBLICATION_PINS is not pins or type(pins) is not dict
                or len(pins)>=8192 or any(type(key) is not int for key in dict.keys(pins))):return None
        dict.__setitem__(pins,id(row),(row,publication_binding))
        lifetime=g._PANEL_LIFETIME_CUSTODY
        if (type(lifetime) is not tuple or len(lifetime)!=34
                or type(lifetime[22]) is not tuple or len(lifetime[22])!=4
                or type(lifetime[22][0]) is not tuple or len(lifetime[22][0])>16):
            raise ValueError('original_panel_binding_original_custody_changed')
        original_report_custody=None
        for alias in lifetime[22][0]:
            if type(alias) is not tuple or len(alias)!=3 or type(alias[1]) is not str:
                raise ValueError('original_panel_binding_original_alias_shape')
            if alias[0] is globals() and alias[1]=='_PANEL_REPORT_CUSTODY':original_report_custody=alias[2]
        if original_report_custody is not custody:
            raise ValueError('original_panel_binding_original_custody_changed')
        access_binding=custody[10]
        if (type(access_binding) is not tuple or len(access_binding)!=8
                or type(access_binding[1]) is not CodeType or type(access_binding[2]) is not dict
                or len(access_binding[2])>4096
                or not frozenset(map(id,map(type,dict.keys(access_binding[2])))).issubset((id(str),))
                or type(access_binding[5]) is not tuple or type(access_binding[6]) is not tuple
                or len(access_binding[5])!=len(access_binding[6])
                or any(type(identity) is not int for identity in access_binding[6])
                or type(access_binding[7]) is not ref):
            raise ValueError('original_panel_binding_issuance_shape_changed')
        access=access_binding[0]
        if (type(access) is not FunctionType or access.__code__ is not access_binding[1]
                or access.__globals__ is not access_binding[2]
                or access.__defaults__ is not access_binding[3] or access.__kwdefaults__ is not access_binding[4]
                or access.__closure__ is not access_binding[5]
                or access_binding[7]() is None
                or any(id(cell.cell_contents)!=identity for cell,identity in zip(access_binding[5],access_binding[6]))):
            raise ValueError('original_panel_binding_issuance_definition_changed')
        access('issue-choice',row,publication_binding)
        dict.__setitem__(_PANEL_REPORT_CHOICES,key,row)
        if old_report_row is not None:old_publication_pin=dict.pop(pins,id(old_report_row),None)
    del old_report_row,old_publication_pin
    return selected


def capture_original_caller_panel_predecessor_history(result,prior):
    from . import ordinary_primary_publication as g
    frame=sys._getframe(1)
    if (g._CALLER_PANEL_PRODUCERS is None or frame.f_code is not g._CALLER_PANEL_PRODUCERS[0]
            or frame.f_locals.get('result') is not result or frame.f_locals.get('prior') is not prior):
        raise ValueError('original_caller_panel_predecessor_history_not_original')
    values=g._material_values(prior)
    occurrence=(values['file'],values['function'],values['line'])
    if not _key(occurrence):return None
    witness=g._native_result_witness(values)
    with _LOCK:
        if (type(_PANEL_REPORT_CHOICES) is not dict or len(_PANEL_REPORT_CHOICES)>4096
                or any(type(key) is not tuple or len(key)!=4 or type(key[0]) is not int
                    or not _key(key[1:]) for key in dict.keys(_PANEL_REPORT_CHOICES))):return None
        row=dict.get(_PANEL_REPORT_CHOICES,(id(result),*occurrence))
    if (type(row) is not tuple or len(row) not in (6,7) or type(row[0]) is not ref or type(row[1]) is not ref
            or row[0]() is not result or row[1]() is not prior or row[5]!=witness
            or type(row[3]) is not str or type(row[4]) is not tuple
            or not 2<=len(row[4])<=16 or any(type(identity) is not str for identity in row[4])):return None
    return occurrence,row[3],row[4]
