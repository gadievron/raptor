"""Optional-review scheduling only; never native admission/publication authority.

Only weak coordinator observations are retained. The existing normal ACK,
source worker, quota and continuation issuers still decide every actual action.
"""
from threading import RLock,Thread
from types import FunctionType,MappingProxyType
from weakref import WeakKeyDictionary,ref,ReferenceType

_LOCK=RLock()
_COORDINATORS=WeakKeyDictionary()  # type: WeakKeyDictionary[object, tuple[ReferenceType[object], ReferenceType[Thread], ReferenceType[FunctionType]]]


def record_source_coordinator(runtime,config,thread):
    """Observe the actual started source thread without extending its lifetime."""
    from .knowledge_runtime import AuditKnowledgeRuntime
    from .knowledge_resume_normal import original_normal_runtime
    from . import orchestrator
    if (type(runtime) is not AuditKnowledgeRuntime or type(config) is not orchestrator.OrchestratorConfig
            or type(thread) is not Thread or original_normal_runtime(config) is not runtime
            or not Thread.is_alive(thread)):
        return
    data=vars(thread);args=dict.get(data,'_args');kwargs=dict.get(data,'_kwargs');target=dict.get(data,'_target')
    if (type(target) is not FunctionType
            or dict.get(vars(target),'__wrapped__') is not orchestrator._study_consumer
            or type(args) is not tuple or len(args)!=6 or args[0] is not runtime.study_queue or args[1] is not config
            or type(kwargs) is not dict or dict.get(kwargs,'knowledge_runtime') is not runtime):
        return
    # Config points back to its runtime; the bound target captures JoernContext.
    # None may be strongly held by the weak-key map's value.
    try:observation=(ref(config),ref(thread),ref(target))
    except TypeError:return
    with _LOCK:_COORDINATORS[runtime]=observation


def should_defer_optional_refinement(runtime,config,ctx,outcome):
    """Read an original same-origin pending question; do not claim admission."""
    from .knowledge_runtime import AuditKnowledgeRuntime
    from .knowledge_requests import KnowledgeOrigin,KnowledgeRequest
    from .review_cycle import KnowledgeCycle
    if type(runtime) is not AuditKnowledgeRuntime:return False
    # Normal no-question units avoid coordinator lookup, source hashing and
    # owner locks entirely. Filter only this occurrence's bounded cycle below.
    with runtime._lock:
        if runtime._closed or runtime._sources_closed or not runtime._pending_sources:return False
    if (type(ctx) is not dict or any(type(k) is not str for k in dict.keys(ctx))
            or dict.get(ctx,'is_binary') is True):
        return False
    key=(dict.get(ctx,'file'),dict.get(ctx,'function'),dict.get(ctx,'line_start'))
    if type(key[0]) is not str or type(key[1]) is not str or type(key[2]) is not int or key[2]<=0:return False
    with runtime._lock:
        observation=runtime._primary_source_observations.get(key)
        cycle=runtime._cycles.get(key)
        if (type(observation) is not tuple or len(observation)!=3
                or type(cycle) is not KnowledgeCycle or type(cycle.requests) is not MappingProxyType):
            return False
        owner,receipt,_=observation
        from . import primary_review_input as primary
        if (type(receipt) is not primary.PrimaryReviewInput or receipt.runtime is not runtime
                or receipt.config is not config or receipt.owner is not owner
                or type(receipt.origin) is not KnowledgeOrigin or receipt.context is not ctx):
            return False
        # No global pending-set scan: cycle.requests is the immutable mapping
        # of requests already bounded/admitted to this one occurrence.
        candidates=tuple(request for request in cycle.requests.values()
            if type(request) is KnowledgeRequest and request.kind=='target_study'
            and request.resolution=='identifier' and request.origin is receipt.origin
            and request.request_id in runtime._pending_sources
            and runtime._requests.get(request.request_id) is request
            and request.request_id not in runtime._source_answers)
        if not candidates:return False
    from .knowledge_resume_normal import original_normal_runtime
    from . import orchestrator
    if (type(config) is not orchestrator.OrchestratorConfig or runtime._accounting_config is not config):return False
    with _LOCK:coordinator=_COORDINATORS.get(runtime)
    if (type(coordinator) is not tuple or len(coordinator)!=3
            or any(type(pointer) is not ReferenceType for pointer in coordinator)):return False
    observed_config,thread,target=(pointer() for pointer in coordinator)
    if (observed_config is not config or type(thread) is not Thread or type(target) is not FunctionType
            or original_normal_runtime(config) is not runtime or not Thread.is_alive(thread)):
        return False
    data=vars(thread);kwargs=dict.get(data,'_kwargs');args=dict.get(data,'_args')
    if (dict.get(data,'_target') is not target
            or dict.get(vars(target),'__wrapped__') is not orchestrator._study_consumer
            or type(args) is not tuple or len(args)!=6 or args[0] is not runtime.study_queue or args[1] is not config
            or type(kwargs) is not dict or dict.get(kwargs,'knowledge_runtime') is not runtime):
        return False
    # Configured scalar native review returns an original DERIVED copy.
    # The observation stores its original raw native return, not that copy.
    # Validate the existing private processing ticket; never reconstruct one.
    from . import ordinary_primary_publication as publication
    ticket=publication._ticket(outcome)
    if (ticket is None or publication._g_read(ticket,'native') is not observation[2]
            or publication._g_read(ticket,'receipt') is not receipt
            or publication._g_read(ticket,'outcome') is not outcome
            or not publication._native_physical(ticket)):
        return False
    if not receipt.current(ctx):return False
    # Physical source measurement above precedes pure locked identity checks.
    from .assessment_publication import _RUN_OWNER_LOCK
    with _RUN_OWNER_LOCK,runtime._assessment_owners.lock,runtime._lock:
        if (runtime._closed or runtime._sources_closed or key in runtime._unknown_calls
                or runtime._primary_source_observations.get(key) is not observation
                or runtime._cycles.get(key) is not cycle
                or publication._ticket(outcome) is not ticket
                or not publication._native_pure(ticket)
                or not primary.original_input_lifetime_current(receipt,ctx)
                or not primary._original_owner_current(owner)):
            return False
        calls=runtime._calls.get(key)
        if type(calls) is not int or type(cycle.max_model_calls) is not int or cycle.max_model_calls-calls<2:return False
        return any(runtime._requests.get(request.request_id) is request
            and request.request_id in runtime._pending_sources and request.request_id not in runtime._source_answers
            and request.origin.source_identity==receipt.source.source_identity for request in candidates)
