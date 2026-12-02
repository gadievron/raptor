"""Original width-one study/caller continuation; no decoded DATA issuer.

The original scalar worker consumes native completion inside its actual unit.
Its exact handoff is admitted only by the original scalar main-thread loop.
Panel, binary, callee and external callback producers are not enrolled here.
"""
from contextvars import ContextVar
from dataclasses import dataclass, fields
from threading import RLock, Lock
from types import CodeType, FunctionType, GetSetDescriptorType, MemberDescriptorType
from weakref import ref
import sys

from . import ordinary_primary_publication as g
from core.coverage.ordinary_commit import _check_g_layout
from .assessment_publication import _RUN_OWNER_LOCK, AssessmentOwners

_LOCK = RLock()
_RLOCK_TYPE = type(_LOCK)
_RESULT_LOCK_TYPE = type(Lock())
_ISSUED = {}  # type: dict[int, tuple[ref[object], tuple[int, ...]]]
_ACTIVE = ContextVar('original_scalar_continuation', default=None)
_CODES = None
_FUNCTIONS = None
_LAYOUT = None
_RUNTIME_STORAGE = None
_RUNTIME_TYPE = None
_RESULT_STORAGE = None
_RESULT_TYPE = None
_RESULT_LAYOUT = None
_RUNTIME_LAYOUT = None
_CONFIG_LAYOUT = None
_CONFIG_STORAGE = None
_CONFIG_TYPE = None
_COUNTER_BINDINGS = None
_REFUSAL_MAKER_BINDING = None
_PACKET_LAYOUTS = {}  # type: dict[type[object], tuple[object, ...]]


@dataclass(eq=False, slots=True, weakref_slot=True)
class _Handoff:
    epoch: object
    generation: object
    prior_commit: object
    refusal_maker_binding: tuple
    refusal_helper_binding: tuple
    runtime: object
    config: object
    result: object
    prior: object
    gap: object
    context: object
    reservation: object
    occurrence: tuple
    runtime_maps: tuple
    registry: object
    locks: tuple
    stage: str = 'prepared'
    outcome: object = None
    material: object = None
    billing: object = None
    unit: object = None
    failure: object = None


def _read(value):
    if type(value) is not _Handoff:
        raise ValueError('original_scalar_handoff_type')
    data = g._read_g_fields(value, _LAYOUT)
    with _LOCK:
        if len(_ISSUED)>4096 or any(type(key) is not int for key in tuple(dict.keys(_ISSUED))):
            raise ValueError('original_scalar_registry_key_shape')
        issued = _ISSUED.get(id(value))
    if (type(issued) is not tuple or len(issued)!=2 or type(issued[0]) is not ref
            or type(issued[1]) is not tuple or len(issued[1])!=len(_LAYOUT[1])
            or any(type(item) is not int for item in issued[1]) or issued[0]() is not value):
        raise ValueError('original_scalar_handoff_not_issued')
    pin = tuple(id(data[name]) for name in _LAYOUT[1])
    if pin != issued[1]:
        raise ValueError('original_scalar_handoff_changed')
    runtime_raw=_storage(data['runtime'],_RUNTIME_STORAGE,_RUNTIME_TYPE)
    result_raw=_storage(data['result'],_RESULT_STORAGE,_RESULT_TYPE)
    _check_g_layout(_REGISTRY_LAYOUT)
    registry_raw=_storage(data['registry'],_REGISTRY_STORAGE,AssessmentOwners)
    if (runtime_raw.get('_lock') is not data['locks'][0]
            or result_raw.get('_lock') is not data['locks'][1]
            or runtime_raw.get('_assessment_owners') is not data['registry']
            or registry_raw.get('lock') is not data['locks'][2]):
        raise ValueError('original_scalar_original_locks_changed')
    epoch = data['epoch']
    if type(epoch) is not g._Processor:
        raise ValueError('original_scalar_original_epoch_type')
    storage=g._reasoned_storage_record(epoch)
    if (storage is None or storage[2] is not data['runtime']
            or storage[3] is not data['registry'] or storage[7] is not data['locks'][0]
            or storage[8] is not data['locks'][2]):
        raise ValueError('original_scalar_original_enrollment_storage_changed')
    if (g._g_read(epoch, 'runtime') is not data['runtime']
            or g._g_read(epoch, 'config') is not data['config']
            or g._g_read(epoch, 'gap') is not data['gap']
            or g._g_read(epoch, 'result') is not data['result']
            or g._g_read(epoch, 'original') is not _FUNCTIONS[0]):
        raise ValueError('original_scalar_epoch_changed')
    from .ordinary_generation_transition import _record_field,_Generation,_SealedData
    if type(data['generation']) is not _Generation:
        raise ValueError('original_scalar_original_generation_type')
    sealed=_record_field(data['generation'],'predecessor')
    if type(sealed) is not _SealedData:
        raise ValueError('original_scalar_original_predecessor_type')
    if (data['stage'] not in ('acknowledged','retired')
            and not g._same_material(data['prior'],_record_field(sealed,'material'))):
        raise ValueError('original_scalar_prior_canonical_material_changed')
    return data


def _transition(value, **changes):
    if sys._getframe(1).f_code not in _TRANSITION_CODES:
        raise ValueError('original_scalar_transition_not_producer')
    data = _read(value)
    if any(name not in ('stage', 'outcome', 'material', 'billing', 'unit', 'failure') for name in changes):
        raise ValueError('original_scalar_transition_field')
    data.update(changes)
    for name, child in changes.items():
        MemberDescriptorType.__set__(_LAYOUT[4][_LAYOUT[1].index(name)], value, child)
    with _LOCK:
        _ISSUED[id(value)] = (ref(value, _gone), tuple(id(data[name]) for name in _LAYOUT[1]))


def _gone(pointer):
    with _LOCK:
        for identity, old in tuple(_ISSUED.items()):
            if old[0] is pointer:
                _ISSUED.pop(identity, None)


def _caller(index):
    frame = sys._getframe(2)
    if (_CODES is None or frame.f_code is not _CODES[index]
            or frame.f_globals is not _FUNCTIONS[0].__globals__):
        raise ValueError('original_scalar_not_original_callsite')
    for name, original, code in _FUNCTIONS[1]:
        if frame.f_globals.get(name) is not original or original.__code__ is not code:
            raise ValueError('original_scalar_producer_replaced')


def _storage(value, descriptor, expected_type):
    if type(value) is not expected_type or type(descriptor) is not GetSetDescriptorType:
        raise ValueError('original_scalar_storage_layout')
    result = GetSetDescriptorType.__get__(descriptor, value, expected_type)
    if (type(result) is not dict or len(result)>4096
            or any(type(key) is not str for key in tuple(dict.keys(result)))):
        raise ValueError('original_scalar_storage_unavailable')
    return result


def _packet_pin(value):
    """Bounded closed original DATA reader; never properties/asdict/JSON."""
    nodes=32768
    text=1024*1024
    def pin(item,depth):
        nonlocal nodes,text
        nodes-=1
        if nodes<0 or depth>40:
            raise ValueError('original_scalar_packet_bound')
        kind=type(item)
        if kind is str:
            text-=len(item)
            if text<0:raise ValueError('original_scalar_packet_text_bound')
            return ('str',item)
        if kind is bool or item is None:
            return (kind,item)
        if kind is int and -2**128<item<2**128:
            return ('int',item)
        if kind is tuple and len(item)<=8192:
            return ('tuple',tuple(pin(child,depth+1) for child in item))
        layout=next((layout for cls,layout in tuple(dict.items(_PACKET_LAYOUTS)) if kind is cls),None)
        if layout is None:
            raise ValueError('original_scalar_unsupported_packet_family')
        raw=g._read_g_fields(item,layout)
        return ('original-record',id(kind),id(item),
                tuple((name,pin(raw[name],depth+1)) for name in layout[1]))
    return pin(value,0)


def _reservation_pure(data):
    _check_g_layout(_RUNTIME_LAYOUT)
    raw = _storage(data['runtime'], _RUNTIME_STORAGE, _RUNTIME_TYPE)
    active, units, reservation, pass_id, packet_pin = data['runtime_maps']
    if (raw.get('_active') is not active or raw.get('_active_units') is not units
            or type(active) is not dict or type(units) is not dict
            or len(active)>256 or len(units)>256):
        return False
    calls=tuple(dict.items(active));owners=tuple(dict.items(units))
    if (any(type(key) is not str or len(key)>256 for key,_ in calls)
            or any(type(key) is not tuple or len(key)!=3 or type(key[0]) is not str
                   or type(key[1]) is not str or type(key[2]) is not int
                   or len(key[0])>4096 or len(key[1])>4096 for key,_ in owners)):
        return False
    return (any(key==pass_id and child is reservation for key,child in calls)
        and any(key==data['occurrence'] and child is reservation for key,child in owners)
        and raw.get('_closed') is False and _packet_pin(reservation) == packet_pin)


def prepare_original_scalar(runtime, config, result, prior, gap, ctx, reservation, refusal_maker_binding):
    """Original loop, before this successor changes the assessment owner."""
    if runtime is None or reservation is None:
        return None
    from .knowledge_resume_normal import original_normal_runtime
    if original_normal_runtime(config) is not runtime:
        return None  # Existing legacy paths retain their original contract.
    _caller(0)
    if refusal_maker_binding is not _REFUSAL_MAKER_BINDING:
        raise ValueError('original_scalar_refusal_issuer_definition_changed')
    # The ORIGINAL controller already holds this cold enrolled tuple.
    # Retain it in the issued handoff BEFORE any successor SDK callback.
    helper_binding = sys._getframe(1).f_locals.get('scalar_refusal_binding')
    if (g._SCALAR_REFUSAL_BINDING is not helper_binding
            or not g._original_scalar_function_binding_current(helper_binding,None)):
        raise ValueError('original_scalar_refusal_helper_definition_changed')
    _original_counter_functions()
    width = max(1, config.review_passes,
        len(config.models or ()) if config.multi_model else 1)
    if g._ticket(prior) is None:
        return None  # Source-only historical callbacks are not G predecessors.
    selection = g._selection(runtime, config)
    if (selection is None and width == 1) or type(gap) is not dict or type(ctx) is not dict:
        raise ValueError('original_scalar_native_selection_unavailable')
    prior_commit = g.require_original_completion_or_publication(prior)
    prior_ticket = g._ticket(prior)
    if (g._g_read(g._g_read(prior_commit, 'pending'), 'ticket') is not prior_ticket
            or g._g_read(prior_ticket, 'receipt').runtime is not runtime):
        raise ValueError('original_scalar_predecessor_namespace')
    if width != 1:
        raise ValueError('original_scalar_width_continuation_unavailable')
    # Source-only requires the actual origin family, not a class/DTO resemblance.
    from .knowledge_requests import KnowledgeOrigin
    if type(reservation.origin) is not KnowledgeOrigin or not runtime.can_publish(reservation):
        raise ValueError('original_scalar_reservation_not_current_source')
    from .review_cycle import KnowledgeContinuation
    packet=g._read_g_fields(reservation.packet,_PACKET_LAYOUTS[KnowledgeContinuation])
    if any(type(packet[name]) is not tuple for name in (
            'references','explanations','caller_contexts','external_context_ids')):
        raise ValueError('original_scalar_packet_family_shape')
    if packet['references']:
        # No original reference-family issuer exists here. Refuse BEFORE a
        # successor can replace the still-current predecessor assessment owner.
        raise ValueError('original_scalar_reference_continuation_unavailable')
    if packet['external_context_ids']:
        raise ValueError('original_scalar_external_continuation_unavailable')
    if not (packet['explanations'] or packet['caller_contexts']):
        raise ValueError('original_scalar_empty_continuation_unavailable')
    occurrence = runtime._gap_key(gap)
    if (type(occurrence) is not tuple or len(occurrence)!=3
            or any(type(item) is not str or not 0<len(item)<=4096 for item in occurrence[:2])
            or type(occurrence[2]) is not int or occurrence[2]<=0
            or type(reservation.packet.pass_id) is not str
            or not 0<len(reservation.packet.pass_id)<=256):
        raise ValueError('original_scalar_occurrence_shape')
    if occurrence != runtime._key(reservation.origin):
        raise ValueError('original_scalar_reservation_occurrence')
    epoch = g.begin_original_scalar_epoch(_FUNCTIONS[0],gap,config,runtime,result,selection)
    from .ordinary_generation_transition import enroll_original_scalar_predecessor
    generation = enroll_original_scalar_predecessor(epoch, prior, ctx)
    raw = _storage(runtime, _RUNTIME_STORAGE, _RUNTIME_TYPE)
    maps = (raw['_active'], raw['_active_units'], reservation, reservation.packet.pass_id, _packet_pin(reservation))
    data = dict(epoch=epoch, generation=generation, prior_commit=prior_commit,
                refusal_maker_binding=refusal_maker_binding, refusal_helper_binding=helper_binding,
                runtime=runtime, config=config,
                result=result, prior=prior, gap=gap, context=ctx, reservation=reservation,
                occurrence=occurrence, runtime_maps=maps,registry=runtime._assessment_owners,
                locks=(raw['_lock'],_storage(result,_RESULT_STORAGE,_RESULT_TYPE)['_lock'],runtime._assessment_owners.lock), stage='prepared', outcome=None,
                material=None,billing=None,unit=None,failure=None)
    if (type(data['locks'][0]) is not _RLOCK_TYPE
            or type(data['locks'][1]) is not _RESULT_LOCK_TYPE
            or type(data['locks'][2]) is not _RLOCK_TYPE):
        raise ValueError('original_scalar_lock_type')
    value = g._construct_g_record(_LAYOUT, data)
    with _LOCK:
        if len(_ISSUED)>=4096:
            raise ValueError('original_scalar_live_handoff_bound')
        _ISSUED[id(value)] = (ref(value, _gone), tuple(id(data[name]) for name in _LAYOUT[1]))
    from .ordinary_generation_transition import bind_original_scalar_handoff
    bind_original_scalar_handoff(generation,value)
    if not _reservation_pure(_read(value)):
        raise ValueError('original_scalar_reservation_retired')
    return value


def invoke_original_scalar(value, dispatch):
    """Exact original owned_dispatch, already inside the genuine issued unit."""
    if value is None:
        return dispatch()
    _caller(1)
    data = _read(value)
    runtime = data['runtime']
    issued=runtime._resume_original_issued_unit(data['occurrence'])
    if (data['stage'] != 'prepared' or not _reservation_pure(data)
            or issued is None
            or not runtime.can_publish(data['reservation'])):
        raise ValueError('original_scalar_actual_unit_or_reservation_unavailable')
    # The callback is the actual nested dispatch function, not a user delegate.
    if (type(dispatch) is not FunctionType or dispatch.__code__ is not _CODES[2]
            or dispatch.__globals__ is not _FUNCTIONS[0].__globals__):
        raise ValueError('original_scalar_foreign_dispatch')
    _transition(value, stage='dispatching')
    token = g._EPOCH.set(data['epoch'])
    try:
        outcome = dispatch()
        ticket = g._g_read(data['epoch'], 'ticket')
        if (ticket is None or g._ticket(outcome) is not ticket
                or g._g_read(ticket, 'initial') is not outcome
                or g._g_read(ticket, 'past') is not None
                or g._g_read(ticket, 'failure') is not None
                or not g._native_physical(ticket)
                or runtime._resume_original_issued_unit(data['occurrence']) is not issued
                or g._g_read(ticket,'receipt').unit_lease is not issued.lease
                or issued.retired.is_set() or issued.lease.closed.is_set()):
            raise ValueError('original_scalar_required_actual_native_return')
        billing=_fresh_accounting(ticket)
        if billing[0] is not True:
            raise ValueError('original_scalar_unknown_native_invoice_not_complete')
        _transition(value, stage='returned', outcome=outcome, material=g._material(outcome),billing=billing,unit=issued)
        return outcome
    except BaseException as primary:
        def retire_failed(failure=primary):
            try:
                # No successful outcome exists. Retain only the original
                # failed dispatch and its pre-SDK signed predecessor DATA.
                _transition(value, stage='failed', failure=failure, unit=issued)
                binding = data['refusal_helper_binding']
                if (g._SCALAR_REFUSAL_BINDING is not binding
                        or not g._original_scalar_function_binding_current(binding,None)):
                    raise ValueError('original_scalar_failed_dispatch_retainer_changed')
                binding[2](value, None, data['result'], data['config'], data['prior'])
            finally:
                _transition(value, stage='retired')
                g._g_write(data['epoch'], 'active', False)
        # The retainer authenticates the original invocation as its direct
        # caller. Preserve the same protected-error cleanup policy here rather
        # than insert the generic cleanup callback frame into that call chain.
        try:
            retire_failed()
        except BaseException as cleanup_error:
            if g._protected(cleanup_error) and not g._protected(primary):
                raise
            try:
                BaseException.add_note(primary, "ordinary G owned cleanup failed")
            except BaseException:
                pass
        raise
    finally:
        g._EPOCH.reset(token)


def _fresh_accounting(ticket):
    from .ordinary_generation_transition import _pass_contributor,_freeze_billing
    complete,cost,contributor=_pass_contributor(ticket)
    return (complete,cost,_freeze_billing([contributor]))


class _MainProcessing:
    def __init__(self, value, outcome):
        self.value = value
        self.outcome = outcome
        self.tokens = None
        self.epoch = None

    def __enter__(self):
        if self.value is None:
            return None
        _caller(0)
        data = _read(self.value)
        caller=sys._getframe(1).f_locals
        if any(caller.get(name) is not data[field] for name,field in (
                ('config','config'),('result','result'),('knowledge_runtime','runtime'),
                ('knowledge_reservation','reservation'),('prior_outcome','prior'),
                ('gap','gap'),('ctx','context'))):
            raise ValueError('original_scalar_main_namespace_changed')
        if (data['stage'] != 'returned' or data['outcome'] is not self.outcome
                or not g._same_material(self.outcome, data['material'])
                or not _reservation_pure(data)):
            raise ValueError('original_scalar_main_return_changed')
        ticket=g._g_read(data['epoch'],'ticket')
        if (not g._native_physical(ticket)
                or _fresh_accounting(ticket)!=data['billing']):
            raise ValueError('original_scalar_closed_unit_source_or_invoice_changed')
        _transition(self.value, stage='processing')
        self.epoch=data['epoch']
        self.tokens = (g._EPOCH.set(data['epoch']), _ACTIVE.set(self.value))
        return self.value

    def __exit__(self, kind, error, traceback):
        if self.value is None:
            return False
        # Reset the actual entered ContextVar tokens even when a denied
        # handoff mutation makes its registry comparison fail during cleanup.
        def retire():
            try:
                _caller_exit_original()
                _transition(self.value, stage='retired')
            finally:
                try:
                    g._g_write(self.epoch,'active',False)
                finally:
                    try:
                        _ACTIVE.reset(self.tokens[1])
                    finally:
                        g._EPOCH.reset(self.tokens[0])
        g._cleanup(retire, error)
        return False


def _caller_exit_original():
    frame=sys._getframe(1)
    while frame is not None and frame.f_code in (
            g._cleanup.__code__,_MainProcessing.__exit__.__code__,_RETIRE_CODE):
        frame=frame.f_back
    if (frame is None or frame.f_code is not _CODES[0]
            or frame.f_globals is not _FUNCTIONS[0].__globals__):
        raise ValueError('original_scalar_retirement_not_original')


def original_scalar_processing(value, outcome):
    if value is not None:
        _caller(0)
    return _MainProcessing(value, outcome)


def _original_counter_functions():
    bindings=_COUNTER_BINDINGS
    expected=(None,(('append',True),('reused',False),('book_cost',True)))
    if (type(bindings) is not tuple or len(bindings)!=2
            or any(not g._original_scalar_function_binding_current(binding,keywords)
                   for binding,keywords in zip(bindings,expected))):
        raise ValueError('original_scalar_counter_producer_changed')
    return bindings[0][2],bindings[1][2]


def publish_original_scalar(config, result, runtime, reservation, prior, candidate, gap):
    """Called solely by the two original scalar publication functions.

    Return None only for an unselected legacy path. An enrolled native family
    never falls through to a legacy writer, including after a failed write.
    """
    value = _ACTIVE.get()
    if value is None:
        return None
    frame = sys._getframe(1)
    controller=frame.f_back
    if (_CODES is None or frame.f_code not in _CODES[3:5]
            or frame.f_globals is not _FUNCTIONS[0].__globals__
            or controller is None or controller.f_code is not _CODES[0]
            or controller.f_globals is not frame.f_globals
            or controller.f_locals.get('scalar_handoff') is not value):
        raise ValueError('original_scalar_publication_not_original')
    selected_name='candidate' if frame.f_code is _CODES[3] else 'fresh'
    if controller.f_locals.get('outcome') is not frame.f_locals.get(selected_name):
        raise ValueError('original_scalar_publication_not_selected_return')
    data = _read(value)
    if any(data[name] is not expected for name, expected in (
            ('config', config), ('result', result), ('runtime', runtime),
            ('reservation', reservation), ('prior', prior), ('gap', gap))):
        raise ValueError('original_scalar_publication_namespace')
    _original_counter_functions()
    if data['stage'] != 'processing' or not _reservation_pure(data):
        raise ValueError('original_scalar_publication_retired')
    for name, original, code in _FUNCTIONS[1]:
        if frame.f_globals.get(name) is not original or original.__code__ is not code:
            raise ValueError('original_scalar_processing_producer_replaced')
    if frame.f_code is _CODES[4]:
        fresh=frame.f_locals['fresh']
        expected=g._material(fresh)
        left,right=g._copy_outcome(prior),g._copy_outcome(fresh)
        from .ordinary_generation_transition import _record_field
        sealed=_record_field(data['generation'],'predecessor')
        prior_material=_record_field(sealed,'material')
        if (not g._same_material(left,prior_material)
                or not g._same_material(right,expected) or not g._same_material(fresh,expected)):
            raise ValueError('original_scalar_original_merge_inputs_changed')
        candidate=_FUNCTIONS[2][0](left,right)
        if candidate is None:
            candidate=_FUNCTIONS[2][1](left,right)
        if (not g._same_material(prior,prior_material) or not g._same_material(fresh,expected)
                or not g._same_material(left,prior_material) or not g._same_material(right,expected)):
            raise ValueError('original_scalar_original_merge_inputs_changed')
        if candidate is None:
            # Even an unavailable contextual answer cannot revive the old
            # native owner. Retain its immutable verdict DATA under this real
            # successor and invoice; _join_source_scope authenticates both
            # contributors without pretending an absent caller was supplied.
            candidate=g._copy_outcome(left)
            for name in ('cost_usd','duration_s','tokens_in','tokens_out',
                         'cache_read_tokens','cache_write_tokens'):
                first=g._g_read(left,name);second=g._g_read(right,name)
                if (first is not None and type(first) not in (int,float)
                        or second is not None and type(second) not in (int,float)):
                    raise ValueError('original_scalar_retained_accounting_shape')
                g._g_write(candidate,name,(first or 0)+(second or 0))
    if candidate is None:
        raise ValueError('original_scalar_actual_projection_unavailable')
    if not runtime.can_publish(reservation):
        return 'source_changed'
    _check_g_layout(_RESULT_LAYOUT)
    _check_g_layout(_CONFIG_LAYOUT)
    from .ordinary_generation_transition import project_original_scalar
    candidate.verification_tier = candidate.compute_tier(target_path=config.target_path)
    candidate = project_original_scalar(data['generation'], candidate)
    g.original_processing_return(candidate)
    ticket=g._ticket(candidate)
    owner=g._g_read(ticket,'receipt').owner
    owner_values=g._reasoned_owner_data(owner)
    storage=g._reasoned_storage_record(data['epoch'])
    if (owner_values is None or storage is None
            or owner_values['registry'] is not data['registry']
            or storage[3] is not data['registry']
            or owner_values['occurrence'] != data['occurrence']):
        raise ValueError('original_scalar_original_owner_storage_unavailable')
    # Authentic C-field/key/container witnesses precede all collector/source
    # callbacks. Later comparisons use this original tuple, never a fresh DTO
    # baseline or a dynamic owner/result property under semantic locks.
    owner_pin=tuple(owner_values[name] for name in g._REASONED_OWNER_NAMES)
    key=owner_values['occurrence']
    publications=storage[5]
    from .collector import append_journal_for_outcome
    acknowledgement = append_journal_for_outcome(
        out_dir=config.out_dir, target_path=config.target_path,
        source_roots=runtime.source_roots(), outcome=candidate, gap=gap,
        run_id=_FUNCTIONS[0].__globals__['_resolved_run_id'](config.out_dir),
        review_input_scope=candidate.review_input_scope)
    if acknowledgement is None:
        return 'study_journal_write_failed'
    if not g.original_live_acknowledged(candidate, acknowledgement, gap):
        return 'committed_review_not_current'
    if not runtime.can_publish(reservation):
        return 'committed_review_not_current'
    if (g._ticket(candidate) is not ticket or not g._reasoned_owner_current(owner,owner_pin)
            or g._reasoned_storage_record(data['epoch']) is not storage):
        return 'committed_review_not_current'
    committed = g.require_original_completion_or_publication(candidate)
    if (not g._reasoned_owner_current(owner,owner_pin)
            or g._reasoned_storage_record(data['epoch']) is not storage):
        return 'committed_review_not_current'
    # All IO, digesting and source remeasurement above. These locks protect
    # only original identity/material/current owner and canonical slot CAS.
    _runtime_raw=_storage(runtime,_RUNTIME_STORAGE,_RUNTIME_TYPE)
    result_raw=_storage(result,_RESULT_STORAGE,_RESULT_TYPE)
    runtime_lock,result_lock,registry_lock=data['locks']
    config_raw=_storage(config,_CONFIG_STORAGE,_CONFIG_TYPE)
    with result_lock, _RUN_OWNER_LOCK, registry_lock, runtime_lock:
        _check_g_layout(_RESULT_LAYOUT)
        _check_g_layout(_CONFIG_LAYOUT)
        _read(value)
        if not _reservation_pure(data) or not g._processed_pure(ticket,candidate):
            return 'committed_review_not_selected'
        # Repeat retained C-layout witnesses after the last original G pure
        # delegate. This removes the subsequent dynamic owner/result lookup;
        # no claim is made that a preexisting property bypassed G's own guards.
        _check_g_layout(_RESULT_LAYOUT)
        _check_g_layout(_CONFIG_LAYOUT)
        final_data=_read(value)
        if (any(final_data[name] is not child for name,child in data.items())
                or not _reservation_pure(final_data)
                or not g._same_material(candidate,g._g_read(ticket,'material'))):
            return 'committed_review_not_selected'
        if (not g._reasoned_owner_current(owner,owner_pin)
                or g._reasoned_storage_record(data['epoch']) is not storage
                or dict.get(publications,key) is not committed
                or config_raw.get('_verdicts_finalized') is not False
                or type(result_raw.get('outcomes')) is not list):
            return 'committed_review_not_selected'
        outcomes=result_raw['outcomes']
        counters=('reviewed','reused_from_prior','findings','suspicious','clean','dormant','errors')
        errors=result_raw.get('error_counts')
        if (any(type(result_raw.get(name)) is not int for name in counters)
                or type(errors) is not dict or len(errors)>256
                or any(type(key) is not str or type(child) is not int
                       for key,child in dict.items(errors))):
            raise ValueError('original_scalar_counter_data_changed')
        index = next((index for index, current in enumerate(outcomes) if current is prior), None)
        if index is None:
            return 'committed_review_not_selected'
        candidate_status=g._g_read(candidate,'status')
        prior_status=g._g_read(prior,'status')
        if type(candidate_status) is not str or type(prior_status) is not str:
            raise ValueError('original_scalar_status_not_plain')
        status_changed=candidate_status!=prior_status
        untally,tally=_original_counter_functions()
        names=('reviewed','reused_from_prior','findings','suspicious','clean','dormant',
               'errors','error_counts','total_cost_usd')
        saved={name:dict.get(result_raw,name) for name in names}
        saved['error_counts']=dict(errors)
        # Prepare the exact closed transition BEFORE canonical mutation. No
        # fallible _read/_transition or external delegate follows the slot CAS.
        changes={'stage':'acknowledged','outcome':candidate,'material':g._g_read(ticket,'material')}
        acknowledged=dict(final_data);acknowledged.update(changes)
        fields=tuple((MemberDescriptorType.__get__(descriptor,value,_Handoff),descriptor)
                     for descriptor in _LAYOUT[4])
        with _LOCK:
            original_row=dict.get(_ISSUED,id(value))
            next_row=(ref(value,_gone),tuple(id(acknowledged[name]) for name in _LAYOUT[1]))
            try:
                if status_changed:
                    untally,tally=_original_counter_functions()
                    untally(result,prior)
                    _,tally=_original_counter_functions()
                    tally(result,candidate,append=False,book_cost=False)
                for name,child in changes.items():
                    MemberDescriptorType.__set__(_LAYOUT[4][_LAYOUT[1].index(name)],value,child)
                dict.__setitem__(_ISSUED,id(value),next_row)
                list.__setitem__(outcomes,index,candidate)
            except BaseException as primary:
                # Restore via captured builtin storage and original C slots;
                # preserve the exact primary exception even if cleanup fails.
                try:
                    list.__setitem__(outcomes,index,prior)
                    for name,child in saved.items():
                        dict.__setitem__(result_raw,name,child)
                    for child,descriptor in fields:
                        MemberDescriptorType.__set__(descriptor,value,child)
                    dict.__setitem__(_ISSUED,id(value),original_row)
                except BaseException as cleanup:
                    BaseException.add_note(primary,'Scalar CAS rollback failure: '+type(cleanup).__name__)
                raise
    return 'published'


def retain_original_scalar_refusal(value, outcome, result, config, prior):
    """Original main-thread refusal records historical DATA, never revives old G."""
    if value is None:
        return None
    if outcome is None:
        frame = sys._getframe(1)
        parent = frame.f_back
        if (frame.f_code is not _TRANSITION_CODES[1]
                or frame.f_globals is not globals()
                or parent is None or parent.f_code is not _TRANSITION_CODES[0]
                or parent.f_globals is not globals()
                or parent.f_locals.get('value') is not value):
            raise ValueError('original_scalar_refusal_not_actual_failed_dispatch')
    else:
        _caller(0)
    data = _read(value)
    if outcome is None:
        if (parent.f_locals.get('primary') is not data['failure']
                or parent.f_locals.get('issued') is not data['unit']
                or frame.f_locals.get('failure') is not data['failure']
                or data['stage'] != 'failed' or data['outcome'] is not None
                or data['failure'] is None or data['unit'] is None):
            raise ValueError('original_scalar_refusal_not_actual_failed_dispatch')
    else:
        if (_ACTIVE.get() is not value or data['stage'] != 'processing'
                or data['outcome'] is not outcome):
            raise ValueError('original_scalar_refusal_not_actual_processing')
    if (data['result'] is not result or data['config'] is not config or data['prior'] is not prior):
        raise ValueError('original_scalar_refusal_namespace_changed')
    binding = data['refusal_maker_binding']
    namespace, name, function, code, defaults, keywords = binding
    if (_REFUSAL_MAKER_BINDING is not binding
            or type(namespace) is not dict or any(type(key) is not str for key in dict.keys(namespace))
            or type(function) is not FunctionType or dict.get(namespace, name) is not function
            or function.__code__ is not code or function.__globals__ is not namespace
            or function.__defaults__ is not defaults or defaults is not None
            or function.__kwdefaults__ is not keywords or keywords is not None
            or function.__closure__ is not None):
        raise ValueError('original_scalar_refusal_issuer_definition_changed')
    return function(value, data, outcome)


def original_scalar_writer_current(ticket, *, physical):
    """Closed G currentness predicate, with no generic enrolment/callback API."""
    if type(physical) is not bool:
        return False
    frame=sys._getframe(1)
    if (frame.f_code is not g._original_scalar_writer_current.__code__
            or frame.f_globals is not vars(g)):
        raise ValueError('original_scalar_writer_check_not_original_G')
    if type(ticket) is not g._Processing:
        return False
    from .ordinary_generation_transition import _record_field,_Projection,_Generation,_state
    projection=g._g_read(ticket,'generation_projection')
    if projection is None:
        return True
    if type(projection) is not _Projection:
        return False
    generation=_record_field(projection,'generation')
    if type(generation) is not _Generation or _state(generation) is None:
        return False
    if _record_field(generation,'kind') != 'scalar-continuation':
        return True
    value=_record_field(generation,'continuation')
    if type(value) is not _Handoff:
        return False
    data=_read(value)
    if data['generation'] is not generation or g._g_read(ticket,'epoch') is not data['epoch']:
        return False
    raw=_storage(data['result'],_RESULT_STORAGE,_RESULT_TYPE)
    outcomes=raw.get('outcomes')
    if type(outcomes) is not list or len(outcomes)>100000:
        return False
    # Pending writes are visible only to this original main-thread publisher.
    # External consumers cannot race the durable ACK/canonical receiver CAS.
    if data['stage']=='processing':
        if (_ACTIVE.get() is not value or not _reservation_pure(data)
                or not any(item is data['prior'] for item in outcomes)):
            return False
        return (not physical or (data['runtime'].can_publish(data['reservation'])
            and _fresh_accounting(ticket)==data['billing']))
    # Successful cleanup retires the transient scheduling reservation, not the
    # independently committed review. No old prior DTO is re-measured/revived.
    return (data['stage'] in ('acknowledged','retired')
        and data['outcome'] is g._g_read(ticket,'outcome')
        and data['material'] is g._g_read(ticket,'material')
        and g._g_read(ticket,'stage')=='acknowledged'
        and any(item is data['outcome'] for item in outcomes))


def seal_original_scalar(original, changed, candidates, runtime_type, result_type):
    global _CODES, _FUNCTIONS, _RUNTIME_TYPE, _RUNTIME_STORAGE, _RESULT_TYPE, _RESULT_STORAGE
    global _RESULT_LAYOUT, _RUNTIME_LAYOUT, _CONFIG_LAYOUT, _CONFIG_STORAGE, _CONFIG_TYPE
    global _COUNTER_BINDINGS
    frame = sys._getframe(1)
    if (_CODES is not None or frame.f_code.co_name != '<module>'
            or frame.f_globals.get('_re_review_study_enriched') is not original
            or type(original) is not FunctionType or original.__globals__ is not frame.f_globals):
        raise ValueError('original_scalar_not_definition_epoch')
    def nested(code, name):
        matches = [child for child in code.co_consts if type(child) is CodeType and child.co_name == name]
        if len(matches) != 1:
            raise ValueError('original_scalar_nested_producer_unavailable')
        return matches[0]
    worker = nested(original.__code__, '_do_review')
    _CODES = (original.__code__, nested(nested(worker, 'owned_dispatch'), 'original_call'), nested(worker, 'dispatch'),
              changed.__code__, candidates.__code__)
    names = ('_re_review_study_enriched','_publish_study_outcome','_publish_study_candidates',
             '_merge_unverified_study_candidates','_retain_delivered_context_history',
             '_untally_outcome_unlocked','_tally_outcome_unlocked')
    transforms=tuple(frame.f_globals[name] for name in names[3:5])
    counters=tuple(frame.f_globals[name] for name in names[5:])
    originals = (original, changed, candidates, *transforms, *counters)
    if any(type(function) is not FunctionType or function.__globals__ is not frame.f_globals
           for function in originals):
        raise ValueError('original_scalar_original_processing_helpers_unavailable')
    _FUNCTIONS = (original, tuple((name, function, function.__code__)
        for name, function in zip(names, originals)),transforms)
    _COUNTER_BINDINGS=tuple((frame.f_globals,name,function,function.__code__,
        function.__defaults__,function.__kwdefaults__)
        for name,function in zip(names[5:],counters))
    _original_counter_functions()  # Validate actual declaration signatures now.

    _RESULT_LAYOUT=g._capture_g_layout(result_type,tuple(field.name for field in fields(result_type)))
    _RUNTIME_LAYOUT=g._capture_g_layout(runtime_type,('_active','_active_units','_closed','_lock'))
    config_type=frame.f_globals['OrchestratorConfig']
    _CONFIG_LAYOUT=g._capture_g_layout(config_type,('_verdicts_finalized',))
    _CONFIG_TYPE=config_type
    _CONFIG_STORAGE=type.__getattribute__(config_type,'__dict__').get('__dict__')
    from .knowledge_runtime import KnowledgeReservation
    from .review_cycle import KnowledgeContinuation
    from .knowledge_requests import KnowledgeOrigin
    from .refutation_source import SourceIdentity
    from .caller_review_context import CallerContextAnswer,CallerContextMaterial
    from core.concepts.subject_study import SubjectExplanation,SubjectMaterial
    for cls in (KnowledgeReservation,KnowledgeContinuation,KnowledgeOrigin,SourceIdentity,
                CallerContextAnswer,CallerContextMaterial,SubjectExplanation,SubjectMaterial):
        _PACKET_LAYOUTS[cls]=g._capture_g_layout(cls,tuple(field.name for field in fields(cls)))
    _RUNTIME_TYPE, _RESULT_TYPE = runtime_type, result_type
    _RUNTIME_STORAGE = type.__getattribute__(runtime_type, '__dict__').get('__dict__')
    _RESULT_STORAGE = type.__getattribute__(result_type, '__dict__').get('__dict__')
    if any(type(value) is not GetSetDescriptorType for value in (_RUNTIME_STORAGE, _RESULT_STORAGE)):
        raise ValueError('original_scalar_original_storage_unavailable')


_REGISTRY_LAYOUT=g._capture_g_layout(AssessmentOwners,('lock',))
_REGISTRY_STORAGE=type.__getattribute__(AssessmentOwners,'__dict__').get('__dict__')
_LAYOUT = g._capture_g_layout(_Handoff, tuple(field.name for field in fields(_Handoff)))
_RETIRE_CODE=next(code for code in _MainProcessing.__exit__.__code__.co_consts
    if type(code) is CodeType and code.co_name=='retire')
_TRANSITION_CODES = (invoke_original_scalar.__code__,
    next(code for code in invoke_original_scalar.__code__.co_consts
         if type(code) is CodeType and code.co_name == 'retire_failed'), _MainProcessing.__enter__.__code__,
    next(code for code in _MainProcessing.__exit__.__code__.co_consts
         if type(code) is CodeType and code.co_name == 'retire'), publish_original_scalar.__code__)

# A closed definition-epoch registration, not a caller-supplied code allowlist.
g.register_original_scalar_producers()


# Private definition-epoch witness. The controller captures these actual tuples
# in its original closure before ANY audit invocation; runtime tables cannot
# become a fresh baseline by changing before controller entry.
def _define_original_scalar_refusal_endpoints():
    global _REFUSAL_MAKER_BINDING
    from . import ordinary_generation_transition as scalar_generation
    helper_binding=g._SCALAR_REFUSAL_BINDING
    maker=scalar_generation.mark_original_scalar_refusal
    maker_binding=(vars(scalar_generation),'mark_original_scalar_refusal',maker,
        maker.__code__,maker.__defaults__,maker.__kwdefaults__)
    _REFUSAL_MAKER_BINDING=maker_binding
    original=(helper_binding,maker_binding)

    def original_endpoints():
        for binding in original:
            namespace,name,function,code,defaults,keywords=binding
            if (type(namespace) is not dict
                    or any(type(key) is not str for key in dict.keys(namespace))
                    or type(function) is not FunctionType or dict.get(namespace,name) is not function
                    or function.__code__ is not code or function.__globals__ is not namespace
                    or function.__defaults__ is not defaults or defaults is not None
                    or function.__kwdefaults__ is not keywords or keywords is not None
                    or function.__closure__ is not None):
                raise ValueError('original_scalar_refusal_definition_epoch_changed')
        return original
    return original_endpoints


_original_scalar_refusal_endpoints=_define_original_scalar_refusal_endpoints()
del _define_original_scalar_refusal_endpoints
