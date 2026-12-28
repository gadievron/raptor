"""Original width-one study/caller continuation; no decoded DATA issuer.

The original scalar worker consumes native completion inside its actual unit.
Its exact handoff is admitted only by the original scalar main-thread loop.
The deepen pass is the second enrolled controller: it dispatches the same
continuation from its own worker and publishes from its own main-thread loop.
Panel, binary, callee and external callback producers are not enrolled here.
"""
from contextvars import ContextVar
from dataclasses import dataclass, fields
from threading import RLock, Lock
from types import CodeType, FunctionType, GetSetDescriptorType, MemberDescriptorType, ModuleType, MappingProxyType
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
_DEEPEN = None  # (dispatcher, controller, their codes, call code, dispatch code)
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
            or not any(g._g_read(epoch, 'original') is item for item in (_FUNCTIONS[0], _DEEPEN[0]))):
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


def _caller(index, *, preparing=False):
    frame = sys._getframe(2)
    if _CODES is None or frame.f_globals is not _FUNCTIONS[0].__globals__:
        raise ValueError('original_scalar_not_original_callsite')
    dispatcher, controller, dispatcher_code, controller_code, call_code, _ = _DEEPEN
    deepen_code = call_code if index == 1 else dispatcher_code if preparing else controller_code
    if frame.f_code is deepen_code:
        if any(frame.f_globals.get(name) is not original or original.__code__ is not code
               for name, original, code in (
                   ('_dispatch_original_deepen', dispatcher, dispatcher_code),
                   ('_deepen_suspicious', controller, controller_code))):
            raise ValueError('original_scalar_producer_replaced')
    elif frame.f_code is not _CODES[index]:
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
        if (_REFERENCE_SEAL_CUSTODY is not None
                and kind is g._original_scalar_reference_endpoint('original_reference_seal')()['answer_type']):
            stored=_storage(item,layout[3],kind)
            if len(stored)!=8 or set(dict.keys(stored))!=set(layout[1]):
                raise ValueError('original_scalar_reference_answer_shadow')
        return ('original-record',id(kind),id(item),
                tuple((name,pin(raw[name],depth+1)) for name in layout[1]))
    return pin(value,0)


def _reservation_pure(data):
    _check_g_layout(_RUNTIME_LAYOUT)
    raw = _storage(data['runtime'], _RUNTIME_STORAGE, _RUNTIME_TYPE)
    active, units, reservation, pass_id, packet_pin = data['runtime_maps'][:5]
    if not _reference_capability_current(data):
        return False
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


def _deepen_selection_only(external, ctx):
    """The deepen pass's own selection is policy, not source evidence.

    It adds no dependency that this family would have to bind. Any other
    external section, also one beside the selection, stays unsupported.
    """
    from .continuation_context import context_version
    from .deepen_continuation import render_deepen_selection
    selection = render_deepen_selection(ctx.get('deepen_quality_selection'))
    return bool(selection) and external == ('context:deepen_quality:' + context_version(selection),)


def prepare_original_scalar(runtime, config, result, prior, gap, ctx, reservation, refusal_maker_binding):
    """Original loop, before this successor changes the assessment owner."""
    if runtime is None or reservation is None:
        return None
    from .knowledge_resume_normal import original_normal_runtime
    if original_normal_runtime(config) is not runtime:
        return None  # Existing legacy paths retain their original contract.
    _caller(0, preparing=True)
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
    if packet['references'] and (packet['explanations'] or packet['caller_contexts']
                                 or packet['external_context_ids']):
        # The refusal that the controller knows: the prior review stands.
        raise ValueError('original_scalar_reference_continuation_unavailable')
    reference_cap = (_reference_prepare(runtime,g._g_read(prior_ticket,'receipt'),reservation,packet)
                     if packet['references'] else None)
    if sys._getframe(1).f_code is _DEEPEN[2] and _deepen_selection_only(packet['external_context_ids'], ctx):
        packet = {**packet, 'external_context_ids': (), 'deepen_selection': True}
    if packet['external_context_ids']:
        raise ValueError('original_scalar_external_continuation_unavailable')
    if not (packet['references'] or packet['explanations'] or packet['caller_contexts']
            or packet.get('deepen_selection')):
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
    original = _DEEPEN[0] if sys._getframe(1).f_code is _DEEPEN[2] else _FUNCTIONS[0]
    epoch = g.begin_original_scalar_epoch(original,gap,config,runtime,result,selection)
    from .ordinary_generation_transition import enroll_original_scalar_predecessor
    generation = enroll_original_scalar_predecessor(epoch, prior, ctx)
    raw = _storage(runtime, _RUNTIME_STORAGE, _RUNTIME_TYPE)
    maps = (raw['_active'], raw['_active_units'], reservation, reservation.packet.pass_id, _packet_pin(reservation))
    if reference_cap is not None:
        maps = (*maps, reference_cap)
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
    if (type(dispatch) is not FunctionType
            or dispatch.__code__ is not (_DEEPEN[5] if sys._getframe(1).f_code is _DEEPEN[4] else _CODES[2])
            or dispatch.__globals__ is not _FUNCTIONS[0].__globals__):
        raise ValueError('original_scalar_foreign_dispatch')
    _transition(value, stage='dispatching')
    token = g._EPOCH.set(data['epoch'])
    reference_events=[]
    reference_context=g._original_scalar_reference_endpoint('original_reference_seal')()['active_context']
    reference_token=(reference_context.set((data,reference_events))
                     if len(data['runtime_maps'])==6 else None)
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
        if len(data['runtime_maps'])==6:
            receipt=g._g_read(ticket,'receipt')
            if (not reference_events or not _reference_capability_current(data)
                    or any(event['receipt'] is not receipt or event['calls']<1
                           or event['digest'] is None for event in reference_events)):
                raise ValueError('original_scalar_reference_native_delivery_unavailable')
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
        try:
            if reference_token is not None:
                reference_context.reset(reference_token)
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
    if (frame is None or frame.f_code not in (_CODES[0], _DEEPEN[3])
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
            or controller is None or controller.f_code not in (_CODES[0], _DEEPEN[3])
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
        return ('candidate_journal_write_failed' if len(data['runtime_maps'])==6
                else 'study_journal_write_failed')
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
                if not _reference_capability_current(final_data):
                    raise ValueError('original_scalar_reference_last_cas_changed')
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
    global _CODES, _DEEPEN, _FUNCTIONS, _RUNTIME_TYPE, _RUNTIME_STORAGE, _RESULT_TYPE, _RESULT_STORAGE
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
    dispatcher, controller = (frame.f_globals.get(name) for name in
                              ('_dispatch_original_deepen', '_deepen_suspicious'))
    if any(type(function) is not FunctionType or function.__globals__ is not frame.f_globals
           for function in (dispatcher, controller)):
        raise ValueError('original_scalar_deepen_controller_unavailable')
    _DEEPEN = (dispatcher, controller, dispatcher.__code__, controller.__code__,
               nested(dispatcher.__code__, 'original_call'), nested(dispatcher.__code__, 'dispatch'))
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
    _seal_original_scalar_references(runtime_type)


# Reference-only extension. These endpoints are captured by G at the original
# scalar module definition epoch; none accepts a caller-created capability.
_REFERENCE_SEAL = None
_REFERENCE_SEAL_CUSTODY = None
_REFERENCE_ACTIVE = ContextVar('original_scalar_reference_dispatch', default=None)
_REFERENCE_CALL = ContextVar('original_scalar_reference_call', default=None)
_REFERENCE_TAG = object()


def original_reference_seal():
    """Return independently retained immutable operational values.

    Callers obtain this function through G's cold endpoint accessor, which
    checks the actual seal dictionary, closed shape and every slot identity
    BEFORE returning any endpoint. No live dictionary is an operational
    pointer source, including for the legacy active-is-None branches.
    """
    namespace,custody=g._SCALAR_REFERENCE_SEAL_CUSTODY
    if (namespace is not globals() or _REFERENCE_SEAL_CUSTODY is not custody
            or type(custody) is not tuple or len(custody)!=3
            or type(custody[2]) is not MappingProxyType):
        raise ValueError('original_scalar_reference_cold_seal_changed')
    return custody[2]


def read_original_scalar_source_change(value, result, config, prior, error):
    """Only actual failed reference dispatch + physical drift yields DATA.

    This is no completion/ACK or clean-proof issuer. The existing original
    refusal marker must already retain the SAME prior/error/unit. Only real
    signed known fees may be booked by the existing main-thread consumer.
    """
    _caller(0)
    frame=sys._getframe(1)
    if (frame.f_locals.get('scalar_handoff') is not value
            or frame.f_locals.get('exc') is not error):
        raise ValueError('original_scalar_source_refusal_not_actual_main')
    data=_read(value)
    if (len(data['runtime_maps'])!=6 or data['stage']!='retired'
            or data['failure'] is not error or data['unit'] is None
            or data['result'] is not result or data['config'] is not config or data['prior'] is not prior):
        return None
    sealed=g._original_scalar_reference_endpoint('original_reference_seal')()
    if type(error) is not sealed['refusal_type'] or not _reference_definition_current():
        return None
    error_data=g._read_g_fields(error,sealed['refusal_layout'])
    if type(error_data['reason']) is not str or error_data['reason']!='ordinary_G_required_native_completion_unavailable':
        return None
    trace=BaseException.__dict__['__traceback__'].__get__(error,type(error))
    for _ in range(64):
        if trace is None:return None
        if trace.tb_next is None:break
        trace=trace.tb_next
    else:return None
    terminal=trace.tb_frame
    if (terminal.f_code is not sealed['derived_code'] or terminal.f_globals is not sealed['derived_namespace']
            or terminal.f_locals.get('runtime') is not data['runtime']
            or terminal.f_locals.get('config') is not config or terminal.f_locals.get('evidence') is not None):
        return None
    receipt=terminal.f_locals.get('receipt')
    if (type(receipt) is not sealed['input_type'] or receipt.runtime is not data['runtime']
            or receipt.config is not config or receipt.context is not terminal.f_locals.get('ctx')
            or receipt.unit_lease is not data['unit'].lease or sealed['input_issued'](receipt) is None):
        return None
    # The SAME existing opaque original failure marker is mandatory. A replay
    # of another unit's genuine traceback/receipt is not this failed dispatch.
    if sealed['generation_state'](data['generation']) is None:return None
    marker=sealed['generation_field'](data['generation'],'refusal')
    if type(marker) is not sealed['scoped_pin_type']:return None
    values=sealed['generation_field'](marker,'values')
    if (type(values) is not tuple or len(values)!=15
            or values[0]!='original-scalar-failed-dispatch-history-v1'
            or any(type(values[index]) is not ref for index in range(1,7))
            or any(values[index]() is not original for index,original in (
                (1,value),(2,result),(3,config),(4,prior),(5,value),(6,data['prior_commit'])))
            or type(values[-1]) is not tuple or len(values[-1])!=2
            or values[-1][0] is not error or values[-1][1] is not _LAYOUT):
        return None
    old=receipt.origin.source_identity
    raw=_storage(data['runtime'],_RUNTIME_STORAGE,_RUNTIME_TYPE)
    current=sealed['source_capture'](raw['target_root'],data['occurrence'][0])
    if not _reference_definition_current():return None
    if current is not None:
        layout=_PACKET_LAYOUTS[sealed['source_type']]
        left=g._read_g_fields(old,layout);right=g._read_g_fields(current,layout)
        if (_packet_pin(tuple(left[name] for name in layout[1]))
                ==_packet_pin(tuple(right[name] for name in layout[1]))):return None
    # Only signed, complete, same-owner actual paid records; no refund,
    # guessed cost, unknown-hold clearance or previous G resurrection.
    reported,pending=sealed['signed_records'](receipt.owner,config)
    if (pending or not reported or len(reported)>256
            or receipt.owner.occurrence in data['runtime']._unknown_calls):return None
    fees=[];identities=[]
    for row in reported:
        fee=row['cost_usd'];identity=(row['attempt_id'],row['call_id'])
        if (type(fee) not in (int,float) or fee<0 or fee-fee!=0
                or any(type(part) is not str or not 0<len(part)<=256 for part in identity)):
            raise ValueError('original_scalar_source_refusal_signed_fee_shape')
        fees.append(fee);identities.append(identity)
    cost=sum(fees)
    if cost-cost!=0 or len(set(identities))!=len(identities):
        raise ValueError('original_scalar_source_refusal_signed_fee_identity')
    final=_read(value)
    if (final['failure'] is not error or final['unit'] is not data['unit']
            or final['prior'] is not prior or not _reference_definition_current()):return None
    return cost,tuple(identities)


def _reference_definition_current():
    # Copies: another thread may import while a module dictionary is read.
    sealed = g._original_scalar_reference_endpoint('original_reference_seal')()
    if sealed is None:
        return False
    for namespace, name, function, code, original_globals, defaults, keywords, closure, cells, keyword_values in sealed['functions']:
        if (type(namespace) is not dict
                or any(type(key) is not str for key in dict.keys(dict.copy(namespace)))
                or dict.get(namespace, name) is not function
                or type(function) is not FunctionType
                or function.__globals__ is not original_globals or function.__code__ is not code
                or function.__defaults__ is not defaults or function.__kwdefaults__ is not keywords
                or function.__closure__ is not closure
                or closure is not None and (len(closure)!=len(cells)
                    or any(cell.cell_contents is not value for cell,value in zip(closure,cells)))
                or keywords is not None and (type(keywords) is not dict
                    or len(keywords)!=len(keyword_values)
                    or any(type(key) is not str for key in dict.keys(keywords))
                    or any(dict.get(keywords,key) is not value for key,value in keyword_values))):
            return False
    for namespace,name,original in sealed['aliases']:
        if dict.get(namespace,name) is not original:
            return False
    # reference_packs performs local imports. Old namespace/container pins
    # alone cannot attest the modules those imports will actually resolve.
    sys_module,sys_namespace,modules=sealed['import_registry']
    if (type(sys_module) is not ModuleType
            or ModuleType.__getattribute__(sys_module,'__dict__') is not sys_namespace
            or type(sys_namespace) is not dict
            or any(type(key) is not str for key in dict.keys(dict.copy(sys_namespace)))
            or dict.get(sys_namespace,'modules') is not modules
            or type(modules) is not dict
            or any(type(key) is not str for key in dict.keys(dict.copy(modules)))
            or dict.get(modules,'sys') is not sys_module):
        return False
    for qualified,module,namespace,parent,parent_name in sealed['import_owners']:
        if (type(module) is not ModuleType or dict.get(modules,qualified) is not module
                or ModuleType.__getattribute__(module,'__dict__') is not namespace
                or type(namespace) is not dict
                or any(type(key) is not str for key in dict.keys(dict.copy(namespace)))
                or parent is not None and dict.get(parent,parent_name) is not module):
            return False
    if _packet_pin(sealed['packs']) != sealed['packs_pin']:
        return False
    cached,wrapped,code,namespace=sealed['cached']
    if (dict.get(namespace,'_lookup_cached') is not cached
            or cached.__wrapped__ is not wrapped or wrapped.__code__ is not code
            or wrapped.__globals__ is not namespace):
        return False
    for cls, name, original, definition in sealed['class_members']:
        if type.__getattribute__(cls, '__dict__').get(name) is not original:
            return False
        if definition is not None:
            function,code,namespace,defaults,keywords,closure,cells=definition
            current=(original.__func__ if type(original) is staticmethod else original)
            if (current is not function or function.__code__ is not code or function.__globals__ is not namespace
                    or function.__defaults__ is not defaults or function.__kwdefaults__ is not keywords
                    or function.__closure__ is not closure
                    or closure is not None and (len(closure)!=len(cells)
                        or any(cell.cell_contents is not value for cell,value in zip(closure,cells)))):
                return False
    for namespace, name, container, pin in sealed['catalogues']:
        if dict.get(namespace, name) is not container or _packet_pin(container) != pin:
            return False
    return True



def _reference_answer_matches_catalogue(request, context, answer):
    """Compare actual lookup output to the cold original applicable reading.

    This independent template is DATA only. It never replaces the actual
    answer or enters the cycle/issuer registry. It runs outside owner locks.
    The captured original uncached resolver preserves ranking, ambiguity,
    prerequisite ordering and unavailable behavior on the cold catalogue.
    """
    sealed=g._original_scalar_reference_endpoint('original_reference_seal')()
    _packet_pin((request,context,answer))
    context_raw=g._read_g_fields(context,_PACKET_LAYOUTS[sealed['context_type']])
    answer_raw=g._read_g_fields(answer,_PACKET_LAYOUTS[sealed['answer_type']])
    language=context_raw['language']
    applicable=None
    for version,entries in sealed['packs']:
        if any(g._read_g_fields(entry,_PACKET_LAYOUTS[sealed['entry_type']])['language']==language
               for entry in entries):
            applicable=(version,entries)
            break
    # Source languages without an owned pack are legitimate unavailable
    # initial readings; no continuation capability is issued for them.
    if applicable is None or language=='inc':
        return (answer_raw['request_id']==request.request_id
                and answer_raw['status']=='unsupported' and answer_raw['entries']==())
    version,entries=applicable
    terms=sealed['tokens'](request.subject) if request.entry_id is None else frozenset()
    expected=sealed['cached'][1](terms,context,request.entry_id,entries,version)
    if type(expected) is not sealed['answer_type'] or not _reference_definition_current():
        return False
    _packet_pin(expected)
    original=g._read_g_fields(expected,_PACKET_LAYOUTS[sealed['answer_type']])
    if (answer_raw['request_id']!=request.request_id or answer_raw['pack_version']!=version
            or answer_raw['selection_kind']!=('entry_id' if request.entry_id is not None else 'topic')
            or any(answer_raw[name]!=original[name]
                   for name in ('status','reason','missing_facts','selection_origin'))):
        return False
    actual_entries=answer_raw['entries'];expected_entries=original['entries']
    if (type(actual_entries) is not tuple or type(expected_entries) is not tuple
            or len(actual_entries)!=len(expected_entries)
            or any(actual is not original for actual,original in zip(actual_entries,expected_entries,strict=True))):
        return False
    # Membership is explicit as well as equality to the original ordering.
    return all(any(entry is owned for owned in entries) for entry in actual_entries)


def _reference_row_current(runtime, row):
    if type(row) is not tuple or len(row) != 9 or row[0] is not _REFERENCE_TAG:
        return False
    _, request, cycle, origin, context, answer, specification, source, namespace = row
    if not _reference_definition_current():
        return False
    sealed = g._original_scalar_reference_endpoint('original_reference_seal')()
    if type(answer) is sealed['answer_type']:
        layout = _PACKET_LAYOUTS[sealed['answer_type']]
        stored = _storage(answer, layout[3], sealed['answer_type'])
        # A currentness predicate refuses this original-class shadow before
        # the strict packet reader raises. No shadow or new row becomes DATA
        # authority; the caller's original packet guard still rejects it.
        if len(stored) != 8 or set(dict.keys(stored)) != set(layout[1]):
            return False
    if _packet_pin((request, origin, context, answer, source)) != specification:
        return False
    raw = _storage(runtime, _RUNTIME_STORAGE, _RUNTIME_TYPE)
    if (type(namespace) is not dict or raw.get('_scalar_reference_resolutions') is not namespace
            or dict.get(namespace, id(answer)) is not row
            or type(raw.get('_requests')) is not dict
            or any(type(key) is not str for key in dict.keys(raw['_requests']))
            or dict.get(raw['_requests'],request.request_id) is not request
            or type(raw.get('_cycles')) is not dict
            or not any(child is cycle for child in dict.values(raw['_cycles']))
            or raw.get('_closed') is not False):
        return False
    # The original cycle must still contain the SAME resolver object. A DTO,
    # direct cycle.reference call or equal copy has no source-issued row.
    sealed=g._original_scalar_reference_endpoint('original_reference_seal')()
    cycle_raw = _storage(cycle, sealed['cycle_storage'], sealed['cycle_type'])
    if (cycle_raw.get('origin') is not origin
            or type(cycle_raw.get('_references')) is not dict
            or any(type(key) is not str for key in dict.keys(cycle_raw['_references']))
            or dict.get(cycle_raw['_references'], request.request_id) is not answer):
        return False
    return (_reference_definition_current()
        and _packet_pin((request, origin, context, answer, source)) == specification)


def lookup_original_scalar_reference(runtime, request, cycle, origin, context, ctx, current):
    """Only the actual source resolver branch may issue a reference row."""
    sealed = g._original_scalar_reference_endpoint('original_reference_seal')()
    frame = sys._getframe(1)
    if (sealed is None or frame.f_code is not sealed['register_code']
            or frame.f_globals is not sealed['runtime_namespace']
            or frame.f_locals.get('self') is not runtime
            or frame.f_locals.get('request') is not request
            or frame.f_locals.get('cycle') is not cycle
            or frame.f_locals.get('origin') is not origin
            or frame.f_locals.get('context') is not context
            or frame.f_locals.get('ctx') is not ctx):
        raise ValueError('original_scalar_reference_not_actual_source_lookup')
    from .knowledge_resume_normal import original_normal_runtime
    config = runtime._accounting_config
    if (config is None or original_normal_runtime(config) is not runtime
            or max(1, config.review_passes, len(config.models or ()) if config.multi_model else 1) != 1):
        return False, None  # Existing panel/legacy issuance remains unchanged.
    if (type(origin) is not sealed['origin_type'] or type(request) is not sealed['request_type']
            or type(context) is not sealed['context_type'] or type(ctx) is not dict
            or request.kind != 'language_reference' or request.origin is not origin
            or origin.source_identity is None or current != origin.source_identity
            or not _reference_definition_current()):
        raise ValueError('original_scalar_reference_source_lookup_changed')
    # Call the captured original, not the current runtime lookup alias. The
    # already-delivered lookup never enters this endpoint and cannot mint.
    answer = sealed['lookup'](request.request_id, request.subject, context, entry_id=request.entry_id)
    if (type(answer) is not sealed['answer_type']
            or not _reference_definition_current()
            or not _reference_answer_matches_catalogue(request,context,answer)):
        raise ValueError('original_scalar_reference_resolution_not_original_catalogue')
    # Genuine unavailable/no-match answers keep the original initial-review
    # behavior. Publish the actual answer/status, but no delta/capability row.
    if not answer.entries:
        sealed['cycle_reference'](cycle, answer, now=sealed['monotonic']())
        if not _reference_definition_current():
            raise ValueError('original_scalar_reference_resolution_changed')
        return True, answer
    specification = _packet_pin((request, origin, context, answer, current))
    raw = _storage(runtime, _RUNTIME_STORAGE, _RUNTIME_TYPE)
    namespace = raw.get('_scalar_reference_resolutions')
    if (type(namespace) is not dict or len(namespace) >= 4096
            or any(type(key) is not int for key in dict.keys(namespace))
            or id(answer) in namespace):
        raise ValueError('original_scalar_reference_resolution_registry')
    # Original cycle publication precedes issuance. Replacements or callbacks
    # during publication cannot leave a valid source-issued specification.
    sealed['cycle_reference'](cycle, answer, now=sealed['monotonic']())
    row = (_REFERENCE_TAG, request, cycle, origin, context, answer, specification, current, namespace)
    namespace[id(answer)] = row
    if not _reference_row_current(runtime, row):
        if dict.get(namespace, id(answer)) is row:
            del namespace[id(answer)]
        raise ValueError('original_scalar_reference_resolution_changed')
    return True, answer


def _reference_prepare(runtime, prior_receipt, reservation, packet):
    if (packet['explanations'] or packet['caller_contexts'] or packet['external_context_ids']
            or not packet['references'] or len(packet['references']) > 256):
        raise ValueError('original_scalar_reference_requires_reference_only_packet')
    namespace = _storage(runtime, _RUNTIME_STORAGE, _RUNTIME_TYPE).get('_scalar_reference_resolutions')
    if type(namespace) is not dict or not _reference_definition_current():
        raise ValueError('original_scalar_reference_source_issuer_unavailable')
    rows = tuple(dict.get(namespace, id(answer)) for answer in packet['references'])
    if (any(not _reference_row_current(runtime, row) for row in rows)
            or any(row[5] is not answer for row, answer in zip(rows, packet['references'], strict=True))
            or any((row[3].file, row[3].function, row[3].line_start)
                   != (reservation.origin.file, reservation.origin.function, reservation.origin.line_start)
                   for row in rows)
            or prior_receipt.runtime is not runtime):
        raise ValueError('original_scalar_reference_packet_not_source_issued')
    return (_REFERENCE_TAG, rows, prior_receipt)


def _reference_capability_current(data):
    maps = data['runtime_maps']
    if len(maps) == 5:
        return True
    if len(maps) != 6:
        return False
    cap = maps[5]
    return (type(cap) is tuple and len(cap) == 3 and cap[0] is _REFERENCE_TAG
        and _packet_pin(data['reservation']) == maps[4]
        and all(_reference_row_current(data['runtime'], row) for row in cap[1]))


def begin_original_scalar_reference_format(receipt, ctx):
    """Separate event under the SAME original source formatter transaction."""
    sealed = g._original_scalar_reference_endpoint('original_reference_seal')()
    active = sealed['active_context'].get()
    if active is None:
        return None
    data, events = active
    sealed = g._original_scalar_reference_endpoint('original_reference_seal')()
    frame = sys._getframe(1)
    from . import primary_review_input as primary
    transaction = sealed['formatter_context'].get()
    if (frame.f_code is not sealed['review_code'] or frame.f_globals is not sealed['review_namespace']
            or frame.f_locals.get('primary_receipt') is not receipt
            or frame.f_locals.get('ctx') is not ctx or receipt.runtime is not data['runtime']
            or receipt.context is not ctx or type(transaction) is not tuple
            or len(transaction) != 2 or transaction[0] is not receipt
            or not _reference_capability_current(data)):
        raise primary.SourceFoundationUnavailable('original_scalar_reference_formatter_custody')
    answers = tuple(row[5] for row in data['runtime_maps'][5][1])
    event = {'receipt': receipt, 'transaction': transaction, 'answers': answers,
             'sections': None, 'section_pins': None, 'labels': None, 'prompt': None,
             'digest': None, 'calls': 0, 'frame': []}
    events.append(event)
    def sink(phase, supplied, sections, prompt):
        current = sys._getframe(1)
        if (current.f_code is not sealed['format_code'] or current.f_globals is not sealed['format_namespace']
                or current.f_locals.get('reference_delivery_sink') is not sink
                or sealed['formatter_context'].get() is not transaction
                or not _reference_capability_current(data)):
            raise primary.SourceFoundationUnavailable('original_scalar_reference_foreign_format_event')
        if phase == 'sections':
            if event['sections'] is not None or type(supplied) is not tuple or len(supplied) > 256:
                raise primary.SourceFoundationUnavailable('original_scalar_reference_repeated_sections')
            if (len(supplied) < len(answers)
                    or any(child is not original for child, original in zip(supplied, answers))):
                raise primary.SourceFoundationUnavailable('original_scalar_reference_copied_answers')
            # Validate every input before the original renderer can read it.
            _packet_pin(supplied)
            labels = sealed['labels'](supplied)
            rendered = sealed['sections'](supplied)
            if not _reference_definition_current():
                raise primary.SourceFoundationUnavailable('original_scalar_reference_renderer_changed')
            event['sections'] = tuple(rendered)
            event['section_pins'] = tuple(_packet_pin(section) for section in rendered)
            event['labels'] = tuple(labels[:len(answers)])
            event['supplied'] = supplied
            event['frame'].append(current)
            return rendered
        if (phase != 'complete' or event['prompt'] is not None or not event['frame']
                or event['frame'][0] is not current or type(sections) is not list
                or len(sections) > 4096 or type(prompt) is not str or len(prompt) > 8*1024*1024
                or sections is not current.f_locals.get('kept', current.f_locals.get('sections'))):
            raise primary.SourceFoundationUnavailable('original_scalar_reference_postfit_shape')
        if any(type(section) is not sealed['section_type'] for section in sections):
            raise primary.SourceFoundationUnavailable('original_scalar_reference_foreign_section')
        if '\n'.join(g._read_g_fields(section, sealed['section_layout'])['text'] for section in sections) != prompt:
            raise primary.SourceFoundationUnavailable('original_scalar_reference_prompt_mismatch')
        surviving = []
        for original, pin in zip(event['sections'], event['section_pins'], strict=True):
            if _packet_pin(original) != pin:
                raise primary.SourceFoundationUnavailable('original_scalar_reference_section_changed')
            if any(section is original for section in sections):
                surviving.append(original)
        # Whole original bundles may share a surviving original superset.
        # A partial/new section, copied equal text or label alone never counts.
        supplied = event['supplied']
        for answer in answers:
            found = False
            for section in surviving:
                label = g._read_g_fields(section, sealed['section_layout'])['label']
                for candidate, candidate_label in zip(supplied, sealed['labels'](supplied), strict=True):
                    if (not any(candidate is required for required in answers)
                            or candidate_label != label
                            or sealed['reading'](candidate) != sealed['reading'](answer)):
                        continue
                    wanted = iter(answer.entries)
                    pending = next(wanted, None)
                    for entry in candidate.entries:
                        if entry is pending:
                            pending = next(wanted, None)
                    if pending is None:
                        found = True
            if not found:
                raise primary.SourceFoundationUnavailable('original_scalar_reference_full_bundle_not_delivered')
        if not _reference_capability_current(data):
            raise primary.SourceFoundationUnavailable('original_scalar_reference_postfit_changed')
        from hashlib import sha256
        event['prompt'] = prompt
        event['digest'] = sha256(prompt.encode('utf-8')).hexdigest()
        return None
    return sink, event['frame']


def begin_original_scalar_reference_call(receipt, prompt):
    sealed = g._original_scalar_reference_endpoint('original_reference_seal')()
    active = sealed['active_context'].get()
    if active is None:
        return None
    data, events = active
    sealed = g._original_scalar_reference_endpoint('original_reference_seal')()
    frame = sys._getframe(1)
    event = next((row for row in reversed(events) if row['receipt'] is receipt), None)
    if (frame.f_code is not sealed['single_code'] or frame.f_globals is not sealed['review_namespace']
            or frame.f_locals.get('prompt') is not prompt or event is None
            or event['prompt'] is not prompt or event['digest'] is None
            or not _reference_capability_current(data)):
        from .primary_review_input import SourceFoundationUnavailable
        raise SourceFoundationUnavailable('original_scalar_reference_call_delivery_unavailable')
    marker = (receipt, event, [frame])
    variable = sealed['call_context']
    token = variable.set(marker)
    return variable, token, marker[2]


def original_scalar_reference_admission_current(receipt, ctx, source_event, formatter_marker):
    sealed = g._original_scalar_reference_endpoint('original_reference_seal')()
    active = sealed['active_context'].get()
    if active is None:
        return True
    data, events = active
    call = sealed['call_context'].get()
    if type(call) is not tuple or len(call) != 3 or call[0] is not receipt or not call[2]:
        return False
    event = call[1]
    frame = call[2][0]
    if (not any(row is event for row in events) or event['receipt'] is not receipt
            or receipt.context is not ctx or event['transaction'][1] is not formatter_marker
            or type(source_event) is not tuple or len(source_event) != 4
            or source_event[2] != event['digest'] or source_event[3] is not True
            or frame.f_code is not sealed['single_code']
            or frame.f_globals is not sealed['review_namespace']
            or frame.f_locals.get('prompt') is not event['prompt']
            or not _reference_capability_current(data)):
        return False
    event['calls'] += 1
    return True


def _seal_original_scalar_references(runtime_type):
    global _REFERENCE_SEAL, _REFERENCE_SEAL_CUSTODY
    if _REFERENCE_SEAL is not None or sys._getframe(1).f_code is not seal_original_scalar.__code__:
        raise ValueError('original_scalar_reference_not_definition_epoch')
    from core.language_reference import resolver
    from core.language_reference import c_integer, python_library, security_notes
    from . import context, llm_review, knowledge_context, primary_review_input
    from . import ordinary_generation_transition as generation
    from .knowledge_calls import KnowledgeCallRefused
    from .knowledge_requests import KnowledgeOrigin, KnowledgeRequest
    from .refutation_source import SourceIdentity
    from .review_cycle import KnowledgeCycle
    from core.llm.prompt_budget import PromptSection
    classes = (resolver.ReferenceAnswer, resolver.ReferenceEntry, resolver.ReferenceContext, KnowledgeRequest, PromptSection)
    for cls in classes:
        layout = g._capture_g_layout(cls, tuple(field.name for field in fields(cls)))
        if cls is resolver.ReferenceAnswer:
            names = tuple(field.name for field in fields(cls) if field.init)
            if names != ('request_id','status','entries','reason','missing_facts','pack_version','selection_origin','selection_kind'):
                raise ValueError('original_scalar_reference_answer_layout')
            constants=type.__getattribute__(cls,'__dict__')
            if (constants['representation']!='language-reference'
                    or constants['applicability_domain']!='source-language'
                    or constants['correspondence_ids']!=()):
                raise ValueError('original_scalar_reference_answer_constants')
            layout = (layout[0], names, *layout[2:])
        _PACKET_LAYOUTS[cls] = layout
    def binding(namespace, name):
        function = namespace[name]
        if type(function) is not FunctionType:
            raise ValueError('original_scalar_reference_definition_shape')
        closure=function.__closure__; keywords=function.__kwdefaults__
        return (namespace,name,function,function.__code__,function.__globals__,function.__defaults__,keywords,closure,
                tuple(cell.cell_contents for cell in closure) if closure is not None else (),
                tuple(dict.items(keywords)) if keywords is not None else ())
    functions = [binding(vars(resolver), name) for name in ('lookup','reference_packs','_pack_for_language','_tokens','_missing_context_facts')]
    functions += [binding(vars(knowledge_context), name) for name in ('reference_sections','_labels','_reading_metadata','_material_frame')]
    functions += [binding(vars(context), 'format_context_for_prompt'), binding(vars(llm_review), 'make_review_fn')]
    functions += [binding(vars(knowledge_context),name) for name in ('dumps_display','dumps_canonical','wrap_untrusted')]
    functions += [binding(vars(resolver),'replace')]
    functions += [binding(vars(g),'original_derived_outcome'),binding(vars(primary_review_input),'_issued'),
        binding(runtime_type._register.__globals__,'capture_source_identity')]
    functions += [binding(vars(generation),name) for name in ('_state','_record_field','_signed_pass_records')]
    functions += [binding(globals(),name) for name in ('_packet_pin','_storage','_check_g_layout',
        'read_original_scalar_source_change','original_reference_seal','_reference_definition_current','_reference_answer_matches_catalogue','_reference_row_current','_reference_prepare',
        '_reference_capability_current','lookup_original_scalar_reference',
        'begin_original_scalar_reference_format','begin_original_scalar_reference_call',
        'original_scalar_reference_admission_current')]
    aliases=tuple((vars(resolver),name,vars(resolver)[name]) for name in
        ('ReferenceAnswer','ReferenceEntry','ReferenceContext','__package__','_TOKEN','_STOP_WORDS','_MAX_TOPIC_CHARS',
         '_MAX_ENTRY_ID_CHARS','_MAX_CANDIDATES','_MAX_PACK_ENTRIES'))
    aliases+=((runtime_type._register.__globals__,'lookup',resolver.lookup),)
    aliases+=tuple((globals(),name,globals()[name]) for name in
        ('_REFERENCE_ACTIVE','_REFERENCE_CALL','_REFERENCE_TAG'))
    aliases+=tuple((vars(knowledge_context),name,vars(knowledge_context)[name]) for name in
        ('ReferenceAnswer','ReferenceEntry','PromptSection'))
    members = [(resolver.ReferenceEntry, 'render_core', resolver.ReferenceEntry.render_core),
               (resolver.ReferenceAnswer, 'material_envelope', resolver.ReferenceAnswer.material_envelope)]
    members += [(resolver.ReferenceAnswer, name, type.__getattribute__(resolver.ReferenceAnswer,'__dict__')[name])
                for name in ('representation','applicability_domain','correspondence_ids')]
    members += [(runtime_type,name,type.__getattribute__(runtime_type,'__dict__')[name])
                for name in ('_register','_reference_context')]
    members += [(KnowledgeCycle,'reference',KnowledgeCycle.reference),
                (KnowledgeCallRefused,'__init__',KnowledgeCallRefused.__init__)]
    def member_definition(original):
        function=original.__func__ if type(original) is staticmethod else original
        if type(function) is not FunctionType:
            return None
        return (function,function.__code__,function.__globals__,function.__defaults__,function.__kwdefaults__,
                function.__closure__,tuple(cell.cell_contents for cell in function.__closure__)
                if function.__closure__ is not None else ())
    members=tuple((cls,name,original,member_definition(original)) for cls,name,original in members)
    catalogue = tuple((vars(module), name, vars(module)[name], _packet_pin(vars(module)[name]))
                      for module, name in ((c_integer,'ENTRIES'),(python_library,'ENTRIES'),(security_notes,'ENTRIES'),
                                          (python_library,'PACK_VERSION'),(security_notes,'PACK_VERSIONS')))
    # Capture actual import owners at the same original definition epoch.
    # Both sys.modules and parent-package attributes are independently held.
    import core as core_package
    import core.language_reference as reference_package
    sys_namespace=ModuleType.__getattribute__(sys,'__dict__')
    modules=dict.get(sys_namespace,'modules')
    import_owners=[]
    for qualified,module,parent,parent_name in (
        ('core',core_package,None,None),
        ('core.language_reference',reference_package,vars(core_package),'language_reference'),
        ('core.language_reference.resolver',resolver,vars(reference_package),'resolver'),
        ('core.language_reference.c_integer',c_integer,vars(reference_package),'c_integer'),
        ('core.language_reference.python_library',python_library,vars(reference_package),'python_library'),
        ('core.language_reference.security_notes',security_notes,vars(reference_package),'security_notes')):
        namespace=ModuleType.__getattribute__(module,'__dict__')
        if (type(module) is not ModuleType or type(modules) is not dict
                or dict.get(modules,qualified) is not module
                or parent is not None and dict.get(parent,parent_name) is not module):
            raise ValueError('original_scalar_reference_cold_import_owner')
        import_owners.append((qualified,module,namespace,parent,parent_name))
    packs=resolver.reference_packs()
    packs_pin=_packet_pin(packs)
    factory = llm_review.make_review_fn.__code__
    def nested(name):
        found = [code for code in factory.co_consts if type(code) is CodeType and code.co_name == name]
        if len(found) != 1:
            raise ValueError('original_scalar_reference_native_review_code')
        return found[0]
    _REFERENCE_SEAL = dict(functions=tuple(functions), class_members=tuple(members), catalogues=catalogue,
        refusal_type=KnowledgeCallRefused,refusal_layout=g._capture_g_layout(KnowledgeCallRefused,('reason',)),
        derived_code=g.original_derived_outcome.__code__,derived_namespace=vars(g),
        input_type=primary_review_input.PrimaryReviewInput,input_issued=primary_review_input._issued,
        generation_state=generation._state,generation_field=generation._record_field,
        scoped_pin_type=generation._ScopedPin,source_type=SourceIdentity,
        source_capture=runtime_type._register.__globals__['capture_source_identity'],
        signed_records=generation._signed_pass_records,
        import_registry=(sys,sys_namespace,modules),import_owners=tuple(import_owners),
        packs=packs,packs_pin=packs_pin,tokens=resolver._tokens,entry_type=resolver.ReferenceEntry,
        active_context=_REFERENCE_ACTIVE,call_context=_REFERENCE_CALL,
        aliases=aliases,cached=(resolver._lookup_cached,resolver._lookup_cached.__wrapped__,
            resolver._lookup_cached.__wrapped__.__code__,vars(resolver)),
        lookup=resolver.lookup, cycle_reference=KnowledgeCycle.reference,
        cycle_type=KnowledgeCycle, cycle_storage=type.__getattribute__(KnowledgeCycle,'__dict__')['__dict__'],
        register_code=runtime_type._register.__code__, runtime_namespace=runtime_type._register.__globals__,
        origin_type=KnowledgeOrigin, request_type=KnowledgeRequest, answer_type=resolver.ReferenceAnswer,
        context_type=resolver.ReferenceContext, section_type=PromptSection, section_layout=_PACKET_LAYOUTS[PromptSection],
        formatter_context=primary_review_input._active_formatter,
        review_code=nested('review_fn'), single_code=nested('_single_pass'), review_namespace=vars(llm_review),
        format_code=context.format_context_for_prompt.__code__, format_namespace=vars(context),
        sections=knowledge_context.reference_sections, labels=knowledge_context._labels,
        reading=knowledge_context._reading_metadata,
        monotonic=runtime_type._register.__globals__['monotonic'])
    # Definition-epoch independent immutable custody. The mutable diagnostic
    # dictionary remains observable for refusal tests, but operational reads
    # use a separate read-only snapshot after G authenticates every slot.
    items=tuple(dict.items(_REFERENCE_SEAL))
    custody=(_REFERENCE_SEAL,items,MappingProxyType(dict(items)))
    if (_REFERENCE_SEAL_CUSTODY is not None
            or g._SCALAR_REFERENCE_SEAL_CUSTODY is not None):
        raise ValueError('original_scalar_reference_cold_seal_rebinding')
    _REFERENCE_SEAL_CUSTODY=custody
    g._SCALAR_REFERENCE_SEAL_CUSTODY=(globals(),custody)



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
