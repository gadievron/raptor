"""Original caller width-two/source-study configured-panel continuation; no decoded authority issuer.

The original caller_panel worker consumes native completion inside its actual unit.
Its exact handoff is admitted only by the original caller_panel main-thread loop.
Only separately issued caller or pure sourced-study reservations admit these disjoint roles; scalar/FORCE/Full stay separate.
"""
from contextvars import ContextVar
from dataclasses import dataclass, fields
from threading import RLock, Lock
from types import CodeType, FunctionType, GetSetDescriptorType, MemberDescriptorType, ModuleType, BuiltinFunctionType, CellType
from weakref import ref, ReferenceType
import sys
from time import monotonic as _monotonic

from . import ordinary_primary_publication as g
from .original_study_failure_data import (
    _RequiredStudySourceFailure as _PolicyRequiredSourceFailure,
    _SourceFoundationUnavailable as _PolicyPublicSourceFailure,
)
from core.coverage.ordinary_commit import _check_g_layout
from .assessment_publication import _RUN_OWNER_LOCK, AssessmentOwners
from core.coverage.ordinary_commit import _ABSENT as _LAYOUT_ABSENT

_LOCK = RLock()
_RLOCK_TYPE = type(_LOCK)
_RESULT_LOCK_TYPE = type(Lock())
_ISSUED = {}  # type: dict[int, tuple[object, ...]]
_HANDOFF_PINS = {}  # type: dict[int, tuple[object, ...]]
_ACTIVE = ContextVar('original_caller_panel_continuation', default=None)
_DISPATCH_ACTIVE = ContextVar('original_caller_panel_dispatch',default=None)
_CALLER_SESSIONS = {}  # type: dict[int, tuple[object, ...]]
_CALLER_SESSION_PINS = {}  # type: dict[int, tuple[object, ...]]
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
_PACKET_LAYOUTS = {}  # type: dict[type[object], tuple[object, ...]]
_RETAINED_EVENT_WRITER=None
_STUDY_POLICY_BINDINGS=None
_STUDY_FAILURE_BINDINGS=None


@dataclass(eq=False, slots=True, weakref_slot=True)
class _Handoff:
    epoch: object
    generation: object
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
    prior_history: object = None
    historical_ack: object = None
    work_item: object = None
    dispatch: object = None
    terminal: object = None


class _RetainedCallerData:
    __slots__=('fixed','ready','__weakref__')


_RETAINED_LAYOUT=g._capture_g_layout(_RetainedCallerData,('fixed','ready'))


def _original_retained_receipt_definition():
    # Independent issuance, never inferred from the two mutable history rows.
    receipts={}
    def access(record,issued_receipt):
        custody=g._CALLER_PANEL_METADATA_CUSTODY
        if (type(custody) is not tuple or len(custody)!=7
                or type(custody[1]) is not tuple or len(custody[1])!=9
                or custody[1][8] is not receipts or _RETAINED_RECEIPTS is not receipts
                or custody[0] is not _LOCK or custody[1][6] is not _CALLER_HISTORY
                or custody[1][7] is not _CALLER_HISTORY_PINS
                or type(receipts) is not dict or len(receipts)>4096
                or any(type(key) is not int for key in dict.keys(receipts))):
            raise ValueError('original_caller_retained_receipt_custody_changed')
        if issued_receipt is None:
            return dict.get(receipts,id(record))
        frame=sys._getframe(1)
        # The original issuer binding was captured at the definition epoch.
        # Never iterate the live endpoint catalogue at this callback boundary.
        retained=g._CALLER_PANEL_RETAINED_CUSTODY
        if (type(retained) is not tuple or len(retained)!=9
                or type(retained[7]) is not tuple or len(retained[7])!=4):
            raise ValueError('original_caller_retained_issuer_binding_changed')
        binding=retained[7][3]
        if type(binding) is not tuple or len(binding)!=6:
            raise ValueError('original_caller_retained_issuer_binding_changed')
        namespace,name,function,code,defaults,keywords=binding
        if (type(namespace) is not dict or len(namespace)>4096
                or not (not [_k for _k in list(dict.keys(namespace)) if type(_k) is not str])
                or type(name) is not str or name!='_retain_original_caller_DATA'
                or type(function) is not FunctionType or type(code) is not CodeType
                or dict.get(namespace,name) is not function
                or function.__code__ is not code or function.__globals__ is not namespace
                or function.__defaults__ is not defaults or function.__kwdefaults__ is not keywords
                or defaults is not None or keywords is not None
                or frame.f_code is not code or frame.f_globals is not namespace):
            raise ValueError('original_caller_retained_issuer_binding_changed')
        for mapping in (_CALLER_HISTORY,_CALLER_HISTORY_PINS):
            if (type(mapping) is not dict or len(mapping)>4096
                    or any(type(key) is not tuple or len(key)!=4 or type(key[0]) is not int
                        or type(key[1]) is not str or type(key[2]) is not str or type(key[3]) is not int
                        for key in dict.keys(mapping))):
                raise ValueError('original_caller_retained_transition_history_changed')
        if (frame.f_locals.get('issued_receipt') is not issued_receipt
                or type(issued_receipt) is not tuple or len(issued_receipt)!=7
                or issued_receipt[0] is not record or issued_receipt[6] is not frame.f_locals.get('expected')
                or dict.get(_CALLER_HISTORY,issued_receipt[5]) is not issued_receipt[3]
                or dict.get(_CALLER_HISTORY_PINS,issued_receipt[5]) is not issued_receipt[3]
                or MemberDescriptorType.__get__(_RETAINED_LAYOUT[4][0],record,_RetainedCallerData) is not issued_receipt[1]
                or MemberDescriptorType.__get__(_RETAINED_LAYOUT[4][1],record,_RetainedCallerData) is not True
                or len(receipts)>=4096
                or dict.get(receipts,id(record)) is not None):
            raise ValueError('original_caller_retained_receipt_not_original_transition')
        dict.__setitem__(receipts,id(record),issued_receipt)
        return issued_receipt
    return receipts,access


_RETAINED_RECEIPTS,_original_retained_receipt_access=_original_retained_receipt_definition()
del _original_retained_receipt_definition


def _define_original_driver_read():
    original_namespace, original_g = globals(), g
    original_g_namespace = ModuleType.__getattribute__(g, '__dict__')
    original_fields = g._read_g_fields
    original_fields_profile = (original_fields, original_fields.__code__, original_fields.__globals__,
        original_fields.__defaults__, original_fields.__kwdefaults__, original_fields.__closure__,
        tuple(cell.cell_contents for cell in original_fields.__closure__ or ()))
    def _read(value):
        g = original_g
        if (any(type(key) is not str for key in original_namespace)
                or dict.get(original_namespace, 'g') is not original_g):
            raise ValueError('original_caller_driver_operational_alias_changed')
        function, code, owner, defaults, keywords, cells, values = original_fields_profile
        if (dict.get(original_g_namespace, '_read_g_fields') is not function
                or function.__code__ is not code or function.__globals__ is not owner
                or function.__defaults__ is not defaults or function.__kwdefaults__ is not keywords
                or function.__closure__ is not cells
                or any(cell.cell_contents is not value for cell, value in zip(cells or (), values))):
            raise ValueError('original_caller_driver_field_reader_changed')
        if type(value) is not _Handoff:
            raise ValueError('original_caller_panel_handoff_type')
        data = function(value, _LAYOUT)
        if type(g) is not ModuleType:raise ValueError('original_caller_panel_G_module_changed')
        custody=g._CALLER_PANEL_METADATA_CUSTODY
        actual_maps=(_SCHEDULED,_SCHEDULED_PINS,_CALLER_SESSIONS,_CALLER_SESSION_PINS,_ISSUED,_HANDOFF_PINS,_CALLER_HISTORY,_CALLER_HISTORY_PINS,_RETAINED_RECEIPTS)
        if (type(custody) is not tuple or len(custody)!=7 or custody[0] is not _LOCK
                or type(custody[1]) is not tuple or len(custody[1])!=9
                or any(current is not original for current,original in zip(actual_maps,custody[1]))
                or any(type(mapping) is not dict for mapping in actual_maps)):
            raise ValueError('original_caller_panel_registry_binding_changed')
        if type(_LOCK) is not _RLOCK_TYPE:raise ValueError('original_caller_panel_lock_changed')
        with _LOCK:
            if (type(_ISSUED) is not dict or type(_HANDOFF_PINS) is not dict or len(_ISSUED)>4096
                    or len(_HANDOFF_PINS)>4096 or any(type(key) is not int for key in dict.keys(_ISSUED))
                    or any(type(key) is not int for key in dict.keys(_HANDOFF_PINS))):
                raise ValueError('original_caller_panel_registry_key_shape')
            issued = _ISSUED.get(id(value))
        if (type(issued) is not tuple or len(issued)!=2 or type(issued[0]) is not ref
                or type(issued[1]) is not tuple or len(issued[1])!=len(_LAYOUT[1])
                or issued[0]() is not value or dict.get(_HANDOFF_PINS,id(value)) is not issued):
            raise ValueError('original_caller_panel_handoff_not_issued')
        pin = tuple(data[name] for name in _LAYOUT[1])
        if any(current is not original for current,original in zip(pin,issued[1])):
            raise ValueError('original_caller_panel_handoff_changed')
        runtime_raw=_storage(data['runtime'],_RUNTIME_STORAGE,_RUNTIME_TYPE)
        result_raw=_storage(data['result'],_RESULT_STORAGE,_RESULT_TYPE)
        _check_g_layout(_REGISTRY_LAYOUT)
        registry_raw=_storage(data['registry'],_REGISTRY_STORAGE,AssessmentOwners)
        if (runtime_raw.get('_lock') is not data['locks'][0]
                or result_raw.get('_lock') is not data['locks'][1]
                or runtime_raw.get('_assessment_owners') is not data['registry']
                or registry_raw.get('lock') is not data['locks'][2]):
            raise ValueError('original_caller_panel_original_locks_changed')
        epoch = data['epoch']
        if type(epoch) is not g._Processor:
            raise ValueError('original_caller_panel_original_epoch_type')
        storage=g._reasoned_storage_record(epoch)
        if (storage is None or storage[2] is not data['runtime']
                or storage[3] is not data['registry'] or storage[7] is not data['locks'][0]
                or storage[8] is not data['locks'][2]):
            raise ValueError('original_caller_panel_original_enrollment_storage_changed')
        if (g._g_read(epoch, 'runtime') is not data['runtime']
                or g._g_read(epoch, 'config') is not data['config']
                or g._g_read(epoch, 'gap') is not data['gap']
                or g._g_read(epoch, 'result') is not data['result']
                or g._g_read(epoch, 'original') is not _FUNCTIONS[0]):
            raise ValueError('original_caller_panel_epoch_changed')
        from .ordinary_generation_transition import _record_field,_Generation,_SealedData
        if type(data['generation']) is not _Generation:
            raise ValueError('original_caller_panel_original_generation_type')
        sealed=_record_field(data['generation'],'predecessor')
        if type(sealed) is not _SealedData:
            raise ValueError('original_caller_panel_original_predecessor_type')
        if (data['stage'] not in ('acknowledged','retired')
                and not g._same_material(data['prior'],_record_field(sealed,'material'))):
            raise ValueError('original_caller_panel_prior_canonical_material_changed')
        return data

    return _read


_read = _define_original_driver_read()
del _define_original_driver_read


def _transition(value, **changes):
    if sys._getframe(1).f_code not in _TRANSITION_CODES:
        raise ValueError('original_caller_panel_transition_not_producer')
    data = _read(value)
    if any(name not in ('stage', 'outcome', 'material', 'billing', 'unit', 'historical_ack', 'dispatch', 'terminal') for name in changes):
        raise ValueError('original_caller_panel_transition_field')
    data.update(changes)
    for name, child in changes.items():
        MemberDescriptorType.__set__(_LAYOUT[4][_LAYOUT[1].index(name)], value, child)
    if type(g) is not ModuleType:raise ValueError('original_caller_panel_G_module_changed')
    custody=g._CALLER_PANEL_METADATA_CUSTODY
    actual_maps=(_SCHEDULED,_SCHEDULED_PINS,_CALLER_SESSIONS,_CALLER_SESSION_PINS,_ISSUED,_HANDOFF_PINS,_CALLER_HISTORY,_CALLER_HISTORY_PINS,_RETAINED_RECEIPTS)
    if (type(custody) is not tuple or len(custody)!=7 or custody[0] is not _LOCK
            or type(custody[1]) is not tuple or len(custody[1])!=9
            or any(current is not original for current,original in zip(actual_maps,custody[1]))
            or any(type(mapping) is not dict for mapping in actual_maps)):
        raise ValueError('original_caller_panel_registry_binding_changed')
    if type(_LOCK) is not _RLOCK_TYPE:raise ValueError('original_caller_panel_lock_changed')
    with _LOCK:
        row=(ref(value),tuple(data[name] for name in _LAYOUT[1]))
        dict.__setitem__(_ISSUED,id(value),row)
        dict.__setitem__(_HANDOFF_PINS,id(value),row)




def _caller(index):
    frame = sys._getframe(2)
    if (_CODES is None or frame.f_code is not _CODES[index]
            or frame.f_globals is not _FUNCTIONS[0].__globals__):
        raise ValueError('original_caller_panel_not_original_callsite')
    for name, original, code in _FUNCTIONS[1]:
        if frame.f_globals.get(name) is not original or original.__code__ is not code:
            raise ValueError('original_caller_panel_producer_replaced')


def _storage(value, descriptor, expected_type):
    if type(value) is not expected_type or type(descriptor) is not GetSetDescriptorType:
        raise ValueError('original_caller_panel_storage_layout')
    result = GetSetDescriptorType.__get__(descriptor, value, expected_type)
    if (type(result) is not dict or len(result)>4096
            or any(type(key) is not str for key in tuple(dict.keys(result)))):
        raise ValueError('original_caller_panel_storage_unavailable')
    return result


def _packet_pin(value):
    return _packet_pin_with_objects(value,None)


def _packet_pin_with_objects(value,held):
    """Closed DATA witness; optional original liveness roots never enter equality."""
    if held is not None and type(held) is not list:
        raise ValueError('original_caller_packet_liveness_storage')
    nodes=32768
    text=1024*1024
    def pin(item,depth):
        nonlocal nodes,text
        nodes-=1
        if nodes<0 or depth>40:
            raise ValueError('original_caller_panel_packet_bound')
        kind=type(item)
        if kind is str:
            text-=len(item)
            if text<0:raise ValueError('original_caller_panel_packet_text_bound')
            return ('str',item)
        if kind is bool or item is None:
            return (kind,item)
        if kind is int and -2**128<item<2**128:
            return ('int',item)
        if kind is tuple and len(item)<=8192:
            if held is not None:list.append(held,(item,None,None))
            return ('tuple',tuple(pin(child,depth+1) for child in item))
        layout=next((layout for cls,layout in tuple(dict.items(_PACKET_LAYOUTS)) if kind is cls),None)
        if layout is None:
            raise ValueError('original_caller_panel_unsupported_packet_family')
        raw=g._read_g_fields(item,layout)
        if layout[1]==('request_id','status','entries','reason','missing_facts','pack_version','selection_origin','selection_kind'):
            reference_raw=GetSetDescriptorType.__get__(layout[3],item,kind)
            if (type(reference_raw) is not dict or len(reference_raw)!=8
                    or any(type(key) is not str for key in dict.keys(reference_raw))
                    or any(name not in reference_raw for name in layout[1])):
                raise ValueError('original_caller_panel_reference_instance_shape_changed')
        if held is not None:list.append(held,(item,layout,tuple((name,raw[name]) for name in layout[1])))
        return ('original-record',id(kind),id(item),
                tuple((name,pin(raw[name],depth+1)) for name in layout[1]))
    return pin(value,0)


def _original_study_failure_bound(name):
    bindings=_STUDY_FAILURE_BINDINGS
    if (type(bindings) is not tuple or len(bindings)!=12
            or any(not g._original_scalar_function_binding_current(binding,None) for binding in bindings)):
        raise ValueError('original_study_failure_endpoint_changed')
    matches=[binding for binding in bindings if binding[1]==name]
    if len(matches)!=1:raise ValueError('original_study_failure_endpoint_unknown')
    return matches[0]


def _define_original_driver_context_panel_family():
    original_namespace, original_g = globals(), g
    def _context_panel_family(packet):
        g = original_g
        if (any(type(key) is not str for key in original_namespace)
                or dict.get(original_namespace, 'g') is not original_g):
            raise ValueError('original_caller_driver_operational_alias_changed')
        bindings=_STUDY_POLICY_BINDINGS
        if (type(bindings) is not tuple or len(bindings)!=4
                or any(not g._original_scalar_function_binding_current(binding,None) for binding in bindings)):
            raise ValueError('original_study_panel_policy_binding_changed')
        return bindings[0][2](packet)

    return _context_panel_family


_context_panel_family = _define_original_driver_context_panel_family()
del _define_original_driver_context_panel_family


def _reservation_pure(data):
    _check_g_layout(_RUNTIME_LAYOUT)
    raw = _storage(data['runtime'], _RUNTIME_STORAGE, _RUNTIME_TYPE)
    active, units, reservation, pass_id, packet_pin, scheduled_row = data['runtime_maps']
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
        and raw.get('_closed') is False and _packet_pin(reservation) == packet_pin
        and dict.get(_SCHEDULED,id(reservation)) is scheduled_row
        and dict.get(_SCHEDULED_PINS,id(reservation)) is scheduled_row
        and _scheduled_current(data['runtime'],data['config'],reservation))


def prepare_original_caller_panel(runtime, config, result, prior, gap, ctx, reservation):
    """Original loop, before this successor changes the assessment owner."""
    if runtime is None or reservation is None:
        return None
    from .knowledge_resume_normal import original_normal_runtime
    if original_normal_runtime(config) is not runtime:
        return None  # Existing legacy paths retain their original contract.
    _caller(0)
    _original_counter_functions()
    width = max(1, config.review_passes,
        len(config.models or ()) if config.multi_model else 1)
    if not 2 <= width <= 16 or (width != 2 and _context_panel_family(reservation.packet) != 'study-panel-continuation'):
        return None  # No panel issuer is hidden in this caller_panel family.
    if g._ticket(prior) is None:
        return None  # Source-only historical callbacks are not G predecessors.
    selection = g._selection(runtime, config)
    if selection is None or type(gap) is not dict or type(ctx) is not dict:
        raise ValueError('original_caller_panel_native_selection_unavailable')
    prior_commit = g.require_original_completion_or_publication(prior)
    prior_ticket = g._ticket(prior)
    if (g._g_read(g._g_read(prior_commit, 'pending'), 'ticket') is not prior_ticket
            or g._g_read(prior_ticket, 'receipt').runtime is not runtime):
        raise ValueError('original_caller_panel_predecessor_namespace')
    # Source-only requires the actual origin family, not a class/DTO resemblance.
    from .knowledge_requests import KnowledgeOrigin
    if type(reservation.origin) is not KnowledgeOrigin or not runtime.can_publish(reservation):
        raise ValueError('original_caller_panel_reservation_not_current_source')
    from .review_cycle import KnowledgeContinuation
    packet=g._read_g_fields(reservation.packet,_PACKET_LAYOUTS[KnowledgeContinuation])
    if any(type(packet[name]) is not tuple for name in (
            'references','explanations','caller_contexts','external_context_ids')):
        raise ValueError('original_caller_panel_packet_family_shape')
    if (packet['references'] or packet['external_context_ids'] or packet['explanations']
            or not packet['caller_contexts']):
        if _context_panel_family(reservation.packet) != 'study-panel-continuation':
            return None  # Mixed/reference/external families remain separate.
    if not _scheduled_current(runtime,config,reservation):
        raise ValueError('original_caller_panel_reservation_not_issued')
    occurrence = runtime._gap_key(gap)
    if (type(occurrence) is not tuple or len(occurrence)!=3
            or any(type(item) is not str or not 0<len(item)<=4096 for item in occurrence[:2])
            or type(occurrence[2]) is not int or occurrence[2]<=0
            or type(reservation.packet.pass_id) is not str
            or not 0<len(reservation.packet.pass_id)<=256):
        raise ValueError('original_caller_panel_occurrence_shape')
    if occurrence != runtime._key(reservation.origin):
        raise ValueError('original_caller_panel_reservation_occurrence')
    epoch = g.begin_original_caller_panel_epoch(_FUNCTIONS[0],gap,config,runtime,result,selection)
    from .ordinary_generation_transition import enroll_original_caller_panel_predecessor
    generation = enroll_original_caller_panel_predecessor(epoch, prior, ctx)
    raw = _storage(runtime, _RUNTIME_STORAGE, _RUNTIME_TYPE)
    maps = (raw['_active'], raw['_active_units'], reservation, reservation.packet.pass_id, _packet_pin(reservation),dict.get(_SCHEDULED,id(reservation)))
    # The original history reader authenticates THIS registered prepare frame.
    # A wrapper frame cannot stand in for the real producer's result/prior.
    history_binding=g._PANEL_LOOKUP_BINDING
    if not g._original_scalar_function_binding_current(history_binding,None):
        raise ValueError('original_caller_panel_history_reader_changed')
    prior_history=history_binding[2]('capture_original_caller_panel_predecessor_history')(result,prior)
    data = dict(epoch=epoch, generation=generation, runtime=runtime, config=config,
                result=result, prior=prior, gap=gap, context=ctx, reservation=reservation,
                occurrence=occurrence, runtime_maps=maps,registry=runtime._assessment_owners,
                locks=(raw['_lock'],_storage(result,_RESULT_STORAGE,_RESULT_TYPE)['_lock'],runtime._assessment_owners.lock), stage='prepared', outcome=None,
                material=None,billing=None,unit=None,prior_history=prior_history,historical_ack=None,
                work_item=next((item for item in sys._getframe(1).f_locals['prepared']
                    if item[2] is prior and item[3] is ctx),None),dispatch=None,terminal=None)
    if (type(data['locks'][0]) is not _RLOCK_TYPE
            or type(data['locks'][1]) is not _RESULT_LOCK_TYPE
            or type(data['locks'][2]) is not _RLOCK_TYPE):
        raise ValueError('original_caller_panel_lock_type')
    value = g._construct_g_record(_LAYOUT, data)
    if type(g) is not ModuleType:raise ValueError('original_caller_panel_G_module_changed')
    custody=g._CALLER_PANEL_METADATA_CUSTODY
    actual_maps=(_SCHEDULED,_SCHEDULED_PINS,_CALLER_SESSIONS,_CALLER_SESSION_PINS,_ISSUED,_HANDOFF_PINS,_CALLER_HISTORY,_CALLER_HISTORY_PINS,_RETAINED_RECEIPTS)
    if (type(custody) is not tuple or len(custody)!=7 or custody[0] is not _LOCK
            or type(custody[1]) is not tuple or len(custody[1])!=9
            or any(current is not original for current,original in zip(actual_maps,custody[1]))
            or any(type(mapping) is not dict for mapping in actual_maps)):
        raise ValueError('original_caller_panel_registry_binding_changed')
    if type(_LOCK) is not _RLOCK_TYPE:raise ValueError('original_caller_panel_lock_changed')
    with _LOCK:
        if type(_ISSUED) is not dict or len(_ISSUED)>=4096:
            raise ValueError('original_caller_panel_live_handoff_bound')
        row=(ref(value),tuple(data[name] for name in _LAYOUT[1]))
        dict.__setitem__(_ISSUED,id(value),row)
        dict.__setitem__(_HANDOFF_PINS,id(value),row)
    from .ordinary_generation_transition import bind_original_caller_panel_handoff
    bind_original_caller_panel_handoff(generation,value)
    if not _reservation_pure(_read(value)):
        raise ValueError('original_caller_panel_reservation_retired')
    _original_study_failure_bound('capture_original_study_issuance')[2](value)
    return value


def record_original_context_panel_terminal(runtime,config,ctx,origin,attempt_id,owner,receipt,error):
    value=_DISPATCH_ACTIVE.get()
    if value is None:return None
    frame=sys._getframe(1)
    if (frame.f_code is not g._RUNTIME_REVIEW_CODE or frame.f_globals is not _RUNTIME_NAMESPACE
            or frame.f_locals.get('self') is not runtime
            or frame.f_locals.get('original_review_error') is not error):
        raise ValueError('original_study_panel_terminal_not_original_member')
    data=_read(value)
    if _context_panel_family(data['reservation'].packet)!='study-panel-continuation':return None
    binding=g._PANEL_LOOKUP_BINDING
    if not g._original_scalar_function_binding_current(binding,None):
        raise ValueError('original_study_panel_terminal_member_reader_changed')
    if (data['runtime'] is not runtime or data['config'] is not config
            or data['stage']!='dispatching' or receipt is None
            or receipt.runtime is not runtime or receipt.config is not config
            or receipt.context is not ctx or receipt.owner is not owner
            or owner.pass_id!=data['reservation'].packet.pass_id
            or owner.attempt_id!=attempt_id
            or not binding[2]('original_panel_participant_current')(owner)):
        raise ValueError('original_study_panel_terminal_member_changed')
    _original_study_failure_bound('capture_original_study_partial_terminal')[2](value,runtime,config,ctx,owner,receipt,error)
    bindings=_STUDY_POLICY_BINDINGS
    if (type(bindings) is not tuple or len(bindings)!=4
            or not g._original_scalar_function_binding_current(bindings[2],None)):
        raise ValueError('original_study_panel_terminal_policy_changed')
    try:
        bindings[2][2](error)
    except RuntimeError as terminal:
        # A task refusal/schema-shaped failure returned normally above. Keep
        # the first actual governed stop, not an earlier unrelated member error.
        with _LOCK:
            if _read(value)['terminal'] is None:
                _transition(value,terminal=terminal)
    return None


def raise_original_context_panel_terminal(value,error):
    if value is None:return None
    frame=sys._getframe(1)
    if frame.f_code not in (_CODES[0],_CODES[1],invoke_original_caller_panel.__code__):
        raise ValueError('original_study_panel_terminal_not_original_controller')
    data=_read(value)
    if _context_panel_family(data['reservation'].packet)!='study-panel-continuation':return None
    bindings=_STUDY_POLICY_BINDINGS
    if (type(bindings) is not tuple or len(bindings)!=4
            or not g._original_scalar_function_binding_current(bindings[2],None)):
        raise ValueError('original_study_panel_terminal_policy_changed')
    bindings[2][2](error)
    import json
    if type(error) is RuntimeError and isinstance(error.__cause__,json.JSONDecodeError):
        raise error  # Local schema failure is retained, never global budget.
    return None


def bind_original_context_panel_worker(value,item,dispatch):
    if value is None:return None
    frame=sys._getframe(1)
    if (frame.f_code is not _WORKER_CODE or frame.f_globals is not _FUNCTIONS[0].__globals__
            or frame.f_locals.get('item') is not item or frame.f_locals.get('dispatch') is not dispatch):
        raise ValueError('original_context_panel_worker_not_original')
    data=_read(value)
    if (data['stage']!='prepared' or data['work_item'] is not item
            or type(item) is not tuple or len(item)!=4 or item[2] is not data['prior']
            or item[3] is not data['context'] or frame.f_locals.get('ctx') is not data['context']
            or data['dispatch'] is not None
            or type(dispatch) is not FunctionType or dispatch.__code__ is not _CODES[2]
            or dispatch.__globals__ is not frame.f_globals):
        raise ValueError('original_context_panel_work_item_changed')
    _transition(value,dispatch=dispatch)
    return None


def invoke_original_caller_panel(value, dispatch):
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
        raise ValueError('original_caller_panel_actual_unit_or_reservation_unavailable')
    # The callback is the actual nested dispatch function, not a user delegate.
    if (dispatch is not data['dispatch'] or type(dispatch) is not FunctionType or dispatch.__code__ is not _CODES[2]
            or dispatch.__globals__ is not _FUNCTIONS[0].__globals__):
        raise ValueError('original_caller_panel_foreign_dispatch')
    _transition(value, stage='dispatching',unit=issued)
    token = g._EPOCH.set(data['epoch'])
    dispatch_token = _DISPATCH_ACTIVE.set(value)
    try:
        outcome = dispatch()
        terminal=_read(value)['terminal']
        if terminal is not None:raise_original_context_panel_terminal(value,terminal)
        ticket = g._g_read(data['epoch'], 'ticket')
        if (ticket is None or g._ticket(outcome) is not ticket
                or g._g_read(ticket, 'initial') is not outcome
                or g._g_read(ticket, 'past') is not None
                or g._g_read(ticket, 'failure') is not None
                or not g._native_physical(ticket)
                or runtime._resume_original_issued_unit(data['occurrence']) is not issued
                or g._g_read(ticket,'receipt').unit_lease is not issued.lease
                or issued.retired.is_set() or issued.lease.closed.is_set()):
            raise ValueError('original_caller_panel_required_actual_native_return')
        billing=_fresh_accounting(ticket)
        if billing[0] is not True:
            raise ValueError('original_caller_panel_unknown_native_invoice_not_complete')
        _transition(value, stage='returned', outcome=outcome, material=g._material(outcome),billing=billing,unit=issued)
        _original_study_failure_bound('capture_original_study_return')[2](value,outcome,billing)
        return outcome
    except BaseException as primary:
        original_primary=primary
        if not g._protected(primary):
            try:
                terminal=_read(value)['terminal']
                if terminal is not None:raise_original_context_panel_terminal(value,terminal)
            except RuntimeError as governed:
                if g._protected(governed):primary=governed
                else:BaseException.add_note(primary,'Original study terminal lookup refused: '+type(governed).__name__)
            except BaseException as secondary:
                BaseException.add_note(primary,'Original study terminal lookup failed: '+type(secondary).__name__)
        try:
            _original_study_failure_bound('capture_original_study_partial_failure')[2](value,primary)
        except BaseException as secondary:
            BaseException.add_note(primary,'Original partial study capture failed: '+type(secondary).__name__)
            from .original_study_failure_data import _RequiredStudySourceFailure
            from core.llm.budget_errors import LLMCallAdmissionRefused
            from .knowledge_calls import KnowledgeCallRefused
            if type(secondary) is _RequiredStudySourceFailure and (type(primary) is LLMCallAdmissionRefused or type(primary) is KnowledgeCallRefused):
                primary=secondary
        def retire_failed():
            _transition(value, stage='retired')
            g._g_write(data['epoch'], 'active', False)
        g._cleanup(retire_failed, primary)
        if primary is original_primary:raise
        raise primary
    finally:
        try:
            _DISPATCH_ACTIVE.reset(dispatch_token)
        finally:
            g._EPOCH.reset(token)


def _fresh_accounting(ticket):
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING
    if not g._original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_caller_panel_accounting_reader_changed')
    value=_PANEL_LOOKUP_BINDING[2]('original_panel_accounting_packet')(ticket)
    if value is None:
        raise ValueError('original_caller_panel_native_aggregate_required')
    return value


def read_original_caller_panel_billing(value,outcome,result):
    """Original returned native invoice DATA; never a publication grant."""
    _caller(0)
    data=_read(value)
    if (data['stage']!='returned' or data['outcome'] is not outcome
            or data['result'] is not result):
        raise ValueError('original_caller_panel_billing_not_actual_return')
    billing=data['billing']
    g._g_builtin_pin(billing)
    if (type(billing) is not tuple or len(billing)<2 or billing[0] is not True
            or type(billing[1]) not in (int,float) or not billing[1]>=0
            or billing[1]-billing[1]!=0):
        raise ValueError('original_caller_panel_billing_not_complete')
    ticket=g._g_read(data['epoch'],'ticket')
    if g._ticket(outcome) is not ticket or _fresh_accounting(ticket)!=billing:
        raise ValueError('original_caller_panel_billing_not_original_invoice')
    duration=None
    for name,pin in data['material'][4]:
        if name=='duration_s':
            if type(pin) is not tuple or len(pin)!=2 or pin[0] not in (int,float,type(None)):
                raise ValueError('original_caller_panel_billing_duration_shape')
            duration=0 if pin[0] is type(None) else pin[1]
            break
    if type(duration) not in (int,float) or not duration>=0 or duration-duration!=0:
        raise ValueError('original_caller_panel_billing_duration_shape')
    return billing[1],duration



def _define_original_driver_frame_custody():
    # Definition-only code carrier, not an audit entry/authority registry.
    import contextlib
    from types import FrameType
    driver = []
    main = []
    context_type = contextlib._GeneratorContextManager
    context_dictionary = next(type.__getattribute__(base, '__dict__').get('__dict__')
        for base in type.__getattribute__(context_type, '__mro__')
        if type(type.__getattribute__(base, '__dict__').get('__dict__')) is GetSetDescriptorType)
    get_dictionary = GetSetDescriptorType.__get__
    contexts = tuple((function, function.__code__, function.__globals__,
        function.__defaults__, function.__kwdefaults__)
        for function in (contextlib._GeneratorContextManager.__enter__,
                         contextlib._GeneratorContextManager.__exit__))
    def resolve(frame, processing, phase, state):
        current = sys._getframe(1)
        if (type(frame) is not FrameType or current.f_back is not frame
                or len(driver) != 1 or type(phase) is not str or phase not in ('enter', 'exit')):
            raise ValueError('original_caller_driver_frame_unavailable')
        function, code, namespace = driver[0]
        if (frame.f_code is not code or frame.f_globals is not namespace
                or frame.f_locals.get('driver_frame') is not frame
                or frame.f_locals.get('processing') is not processing
                or frame.f_locals.get('driver_state') is not state):
            raise ValueError('original_caller_driver_frame_changed')
        context = frame.f_back
        expected = contexts[phase == 'exit']
        if (context is None or context.f_code is not expected[1]
                or context.f_globals is not expected[2]
                or expected[0].__code__ is not expected[1]
                or expected[0].__globals__ is not expected[2]
                or expected[0].__defaults__ is not expected[3]
                or expected[0].__kwdefaults__ is not expected[4]
                or context.f_locals.get('self') is not frame.f_locals.get('manager')):
            raise ValueError('original_caller_driver_contextlib_changed')
        manager = frame.f_locals.get('manager')
        if type(manager) is not context_type:
            raise ValueError('original_caller_driver_generator_changed')
        raw = get_dictionary(context_dictionary, manager, context_type)
        if (type(raw) is not dict or any(type(key) is not str for key in raw)
                or dict.get(raw, 'gen') is not frame.f_locals.get('generator')):
            raise ValueError('original_caller_driver_generator_changed')
        fn, original_code, owner, defaults, keywords, cells, values = main_profile
        if (fn.__code__ is not original_code or fn.__globals__ is not owner
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not cells
                or any(cell.cell_contents is not value for cell, value in zip(cells or (), values))):
            raise ValueError('original_caller_driver_main_changed')
        original, _consumer = fn()
        main_frame = context.f_back
        if (main_frame is None or main_frame is not frame.f_locals.get('main_frame')
                or main_frame.f_code is not original[1]
                or main_frame.f_globals is not original[2]):
            raise ValueError('original_caller_driver_main_frame_changed')
        return main_frame
    def bind(function):
        frame = sys._getframe(1)
        if (driver or frame.f_code.co_name != '<module>'
                or frame.f_globals is not globals()
                or type(function) is not FunctionType
                or function.__globals__ is not globals()):
            raise ValueError('original_caller_driver_not_definition')
        driver.append((function, function.__code__, function.__globals__))
    def main_binding():
        if len(main) != 1:
            raise ValueError('original_caller_driver_main_unavailable')
        row, helpers, consumer = main[0]
        function, code, namespace, defaults, keywords, cells, values = row
        if (type(function) is not FunctionType or function.__code__ is not code
                or function.__globals__ is not namespace or function.__defaults__ is not defaults
                or function.__kwdefaults__ is not keywords or function.__closure__ is not cells
                or any(cell.cell_contents is not value for cell, value in zip(cells or (), values))
                or any(type(key) is not str for key in namespace)
                or dict.get(namespace, '_re_review_study_enriched') is not function):
            raise ValueError('original_caller_driver_main_changed')
        for name, binding in helpers:
            fn, original_code, owner, original_defaults, original_keywords = binding
            if (dict.get(namespace, name) is not fn or fn.__code__ is not original_code
                    or fn.__globals__ is not owner or fn.__defaults__ is not original_defaults
                    or fn.__kwdefaults__ is not original_keywords):
                raise ValueError('original_caller_driver_main_changed')
        return row, consumer
    def bind_main(original, originals, names):
        frame = sys._getframe(1)
        parent = frame.f_back
        sealer = dict.get(globals(), 'seal_original_caller_panel')
        if (main or type(sealer) is not FunctionType or frame.f_code is not sealer.__code__
                or frame.f_globals is not globals() or frame.f_locals.get('original') is not original
                or frame.f_locals.get('originals') is not originals or frame.f_locals.get('names') is not names
                or parent is None or parent.f_code.co_name != '<module>'
                or parent.f_globals is not original.__globals__
                or parent.f_globals.get('_re_review_study_enriched') is not original):
            raise ValueError('original_caller_driver_main_not_definition')
        row = (original, original.__code__, original.__globals__, original.__defaults__,
            original.__kwdefaults__, original.__closure__,
            tuple(cell.cell_contents for cell in original.__closure__ or ()))
        helpers = tuple((name, (function, function.__code__, function.__globals__,
            function.__defaults__, function.__kwdefaults__)) for name, function in zip(names, originals))
        body = dict.get(parent.f_globals, '_run_audit_body')
        if type(body) is not FunctionType or body.__globals__ is not parent.f_globals:
            raise ValueError('original_caller_driver_consumer_not_definition')
        consumer = (body, body.__code__, body.__globals__, body.__defaults__, body.__kwdefaults__,
            body.__closure__, tuple(cell.cell_contents for cell in body.__closure__ or ()))
        helpers = (*helpers, ('_run_audit_body', consumer[:5]))
        main.append((row, helpers, consumer))
        main_binding()
    main_profile = (main_binding, main_binding.__code__, main_binding.__globals__,
        main_binding.__defaults__, main_binding.__kwdefaults__, main_binding.__closure__,
        tuple(cell.cell_contents for cell in main_binding.__closure__ or ()))
    return resolve, bind, main_binding, bind_main


_original_driver_frame, _bind_original_driver_frame, _original_driver_main, _bind_original_driver_main = _define_original_driver_frame_custody()
del _define_original_driver_frame_custody
_ORIGINAL_DRIVER_FRAME_PROFILE = (_original_driver_frame, _original_driver_frame.__code__,
    _original_driver_frame.__globals__, _original_driver_frame.__defaults__,
    _original_driver_frame.__kwdefaults__, _original_driver_frame.__closure__,
    tuple(cell.cell_contents for cell in _original_driver_frame.__closure__))

class _MainProcessing:
    def __init__(self, value, outcome):
        self.value = value
        self.outcome = outcome
        self.tokens = None
        self.epoch = None

    def __enter__(self, _driver_frame=None, _driver_state=None, _frame_profile=_ORIGINAL_DRIVER_FRAME_PROFILE):
        if self.value is None:
            return None
        if _driver_frame is None:
            _caller(0)
            caller = sys._getframe(1).f_locals
        else:
            function, code, namespace, defaults, keywords, cells, values = _frame_profile
            if function.__code__ is not code or function.__globals__ is not namespace or function.__defaults__ is not defaults or (function.__kwdefaults__ is not keywords) or (function.__closure__ is not cells) or any((cell.cell_contents is not value for cell, value in zip(cells, values))):
                raise ValueError('original_caller_driver_resolver_changed')
            main = function(_driver_frame, self, 'enter', _driver_state)
            caller = main.f_locals
        _operation_g = g if _driver_frame is None else _driver_state[5]

        def _driver_enter_operation():
            if _driver_frame is None:
                return
            function, code, owner, defaults, keywords, cells, values = _driver_state[4]
            if function.__code__ is not code or function.__globals__ is not owner or function.__defaults__ is not defaults or (function.__kwdefaults__ is not keywords) or (function.__closure__ is not cells) or any((cell.cell_contents is not value for cell, value in zip(cells or (), values))) or (not function()):
                raise ValueError('original_caller_driver_operational_alias_changed')
        _driver_enter_operation()
        if _driver_frame is None:
            data = _read(self.value)
        else:
            reader, read_code, read_namespace, read_defaults, read_keywords, read_cells, read_values = _driver_state[3]
            if reader.__code__ is not read_code or reader.__globals__ is not read_namespace or reader.__defaults__ is not read_defaults or (reader.__kwdefaults__ is not read_keywords) or (reader.__closure__ is not read_cells) or any((cell.cell_contents is not original for cell, original in zip(read_cells or (), read_values))) or (dict.get(read_namespace, '_read') is not reader):
                raise ValueError('original_caller_driver_reader_changed')
            data = reader(self.value)
            _driver_state[1] = data
        _driver_enter_operation()
        if any((caller.get(name) is not data[field] for name, field in (('config', 'config'), ('result', 'result'), ('knowledge_runtime', 'runtime'), ('knowledge_reservation', 'reservation'), ('prior_outcome', 'prior'), ('gap', 'gap'), ('ctx', 'context')))):
            raise ValueError('original_caller_panel_main_namespace_changed')
        if data['stage'] != 'returned' or data['outcome'] is not self.outcome or (not _operation_g._same_material(self.outcome, data['material'])) or (not _reservation_pure(data)):
            raise ValueError('original_caller_panel_main_return_changed')
        ticket = _operation_g._g_read(data['epoch'], 'ticket')
        if not _operation_g._native_physical(ticket) or _fresh_accounting(ticket) != data['billing']:
            raise ValueError('original_caller_panel_closed_unit_source_or_invoice_changed')
        _transition(self.value, stage='processing')
        self.epoch = data['epoch']
        self.cleanup_custody = (_LOCK, _ISSUED, _HANDOFF_PINS, _LAYOUT[1].index('stage'))
        if _driver_frame is None:
            self.tokens = (_operation_g._EPOCH.set(data['epoch']), _ACTIVE.set(self.value))
        else:
            epoch_variable = _driver_frame.f_locals['epoch_variable']
            active_variable = _driver_frame.f_locals['active_variable']
            variable_set = _driver_state[2]
            _driver_state[0] = (data['epoch'], (None, None), self.cleanup_custody)
            epoch_token = variable_set(epoch_variable, data['epoch'])
            _driver_state[0] = (data['epoch'], (epoch_token, None), self.cleanup_custody)
            active_token = variable_set(active_variable, self.value)
            self.tokens = (epoch_token, active_token)
            _driver_state[0] = (data['epoch'], self.tokens, self.cleanup_custody)
        return self.value

    def __exit__(self, kind, error, traceback, _completion_binding=(g.require_original_completion_or_publication.__globals__, 'require_original_completion_or_publication', g.require_original_completion_or_publication, g.require_original_completion_or_publication.__code__, g.require_original_completion_or_publication.__defaults__, g.require_original_completion_or_publication.__kwdefaults__), _policy_public_type=_PolicyPublicSourceFailure, _policy_private_type=_PolicyRequiredSourceFailure, _policy_traceback=BaseException.__traceback__.__get__, _policy_frame=sys._getframe, _policy_type=type, _driver_frame=None, _driver_state=None, _frame_profile=_ORIGINAL_DRIVER_FRAME_PROFILE):
        if self.value is None:
            return False
        delegated = False
        if _driver_frame is not None:
            function, code, namespace, defaults, keywords, cells, values = _frame_profile
            if function.__code__ is not code or function.__globals__ is not namespace or function.__defaults__ is not defaults or (function.__kwdefaults__ is not keywords) or (function.__closure__ is not cells) or any((cell.cell_contents is not value for cell, value in zip(cells, values))):
                raise ValueError('original_caller_driver_resolver_changed')
            function(_driver_frame, self, 'exit', _driver_state)
            delegated = True
        _operation_g = g if _driver_frame is None else _driver_state[5]

        def _driver_checked(binding, alias_owner, alias_name, *arguments):
            function, code, owner, defaults, keywords, cells, values = binding
            if function.__code__ is not code or function.__globals__ is not owner or function.__defaults__ is not defaults or (function.__kwdefaults__ is not keywords) or (function.__closure__ is not cells) or any((cell.cell_contents is not value for cell, value in zip(cells or (), values))) or any((type(key) is not str for key in alias_owner)) or (dict.get(alias_owner, alias_name) is not function):
                raise ValueError('original_caller_driver_operational_alias_changed')
            return function(*arguments)

        def _driver_family(packet):
            if not delegated:
                return _context_panel_family(packet)
            operation = _driver_state[4]
            if not _driver_checked(operation, operation[2], 'original_caller_driver_operational_current'):
                raise ValueError('original_caller_driver_operational_alias_changed')
            return _driver_checked(_driver_state[6], globals(), '_context_panel_family', packet)

        def _driver_fields(obj, layout):
            if not delegated:
                return _operation_g._read_g_fields(obj, layout)
            return _driver_checked(_driver_state[7], ModuleType.__getattribute__(_operation_g, '__dict__'), '_read_g_fields', obj, layout)

        def _driver_binding(binding, keywords):
            if not delegated:
                return _operation_g._original_scalar_function_binding_current(binding, keywords)
            return _driver_checked(_driver_state[8], ModuleType.__getattribute__(_operation_g, '__dict__'), '_original_scalar_function_binding_current', binding, keywords)

        def retire():
            try:
                _caller_exit_original()
                lock, issued, pins, stage_index = self.cleanup_custody
                removed = []
                if type(lock) is not _RLOCK_TYPE or type(issued) is not dict or type(pins) is not dict:
                    raise ValueError('original_caller_panel_exit_original_storage')
                with lock:
                    if any((type(key) is not int for key in dict.keys(issued))) or any((type(key) is not int for key in dict.keys(pins))):
                        raise ValueError('original_caller_panel_exit_original_keys')
                    row = dict.get(pins, id(self.value))
                    acknowledged = type(row) is tuple and len(row) == 2 and (type(row[0]) is ReferenceType) and (row[0]() is self.value) and (type(row[1]) is tuple) and (type(stage_index) is int) and (0 <= stage_index < len(row[1])) and (type(row[1][stage_index]) is str) and (row[1][stage_index] == 'acknowledged') and (dict.get(issued, id(self.value)) is row)
                    if not acknowledged:
                        removed.append(dict.pop(issued, id(self.value), None))
                        removed.append(dict.pop(pins, id(self.value), None))
                removed.clear()
            finally:
                try:
                    _operation_g._g_write(self.epoch, 'active', False)
                finally:
                    try:
                        _ACTIVE.reset(self.tokens[1])
                    finally:
                        _operation_g._EPOCH.reset(self.tokens[0])
        primary = error
        try:
            if error is None:
                if not delegated:
                    _caller_exit_original()
                    data = _read(self.value)
                else:
                    reader, read_code, read_namespace, read_defaults, read_keywords, read_cells, read_values = _driver_state[3]
                    if reader.__code__ is not read_code or reader.__globals__ is not read_namespace or reader.__defaults__ is not read_defaults or (reader.__kwdefaults__ is not read_keywords) or (reader.__closure__ is not read_cells) or any((cell.cell_contents is not original for cell, original in zip(read_cells or (), read_values))) or (dict.get(read_namespace, '_read') is not reader):
                        raise ValueError('original_caller_driver_reader_changed')
                    data = reader(self.value)
                if data['stage'] != 'acknowledged' and _driver_family(data['reservation'].packet) == 'study-panel-continuation':
                    scheduled = data['runtime_maps'][-1]
                    original_policy = scheduled[8]
                    fields = _driver_fields(data['config'], _SCHEDULE_CONFIG_LAYOUT)
                    models = fields['models']
                    policy_changed = type(models) not in (list, tuple) or any((type(model) is not str for model in models)) or type(fields['review_passes']) is not int or (type(fields['multi_model']) is not bool) or (type(fields['adversarial']) is not bool) or (type(fields['profile']) is not str)
                    if not policy_changed:
                        policy_changed = (fields['review_passes'], tuple(models), fields['multi_model'], fields['adversarial'], fields['profile']) != original_policy
                    for obj, layout, expected in scheduled[9]:
                        if obj is data['config'] and layout[1] == ('study_job_call_limit', 'unit_model_call_limit'):
                            current = _driver_fields(obj, layout)
                            policy_changed = policy_changed or any((current[name] is not original for name, original in expected))
                    if policy_changed:
                        if not _driver_binding(_completion_binding, None):
                            raise ValueError('original_study_completion_gate_changed')
                        invocation = _policy_frame()
                        try:
                            _completion_binding[2](data['prior'])
                        except _policy_public_type as policy_refusal:
                            if _policy_type(policy_refusal) is not _policy_public_type:
                                raise
                            terminal = _policy_traceback(policy_refusal)
                            while terminal is not None and terminal.tb_next is not None:
                                terminal = terminal.tb_next
                            if terminal is None or terminal.tb_frame.f_code is not _completion_binding[3] or terminal.tb_frame.f_globals is not _completion_binding[0] or (terminal.tb_frame.f_back is not invocation) or (terminal.tb_frame.f_locals.get('outcome') is not data['prior']) or (terminal.tb_frame.f_locals.get('error') is not policy_refusal) or (terminal.tb_lineno != _completion_binding[3].co_firstlineno + 15) or (not _driver_binding(_completion_binding, None)):
                                raise
                            raise _policy_private_type('original_ordinary_G_completion_or_publication_unavailable') from policy_refusal
        except BaseException as finalization_error:
            primary = finalization_error
            raise
        finally:
            if not delegated:
                _operation_g._cleanup(retire, primary)
        return False


def _caller_exit_original():
    frame=sys._getframe(1)
    while frame is not None and frame.f_code in (
            g._cleanup.__code__,_MainProcessing.__exit__.__code__,_RETIRE_CODE):
        frame=frame.f_back
    if (frame is None or frame.f_code is not _CODES[0]
            or frame.f_globals is not _FUNCTIONS[0].__globals__):
        raise ValueError('original_caller_panel_retirement_not_original')


def original_caller_panel_processing(value, outcome):
    if value is not None:
        _caller(0)
    custody=g._CALLER_PANEL_CLASS_CUSTODY
    if type(custody) is not tuple or len(custody)!=2 or custody[0] is not _MainProcessing or type(_MainProcessing) is not type:
        raise ValueError('original_caller_panel_processing_class_changed')
    namespace=type.__getattribute__(_MainProcessing,'__dict__')
    if any(type(name) is not str for name in namespace) or '__new__' in namespace:
        raise ValueError('original_caller_panel_processing_namespace_changed')
    for name,binding in zip(('__init__','__enter__','__exit__'),custody[1]):
        function=namespace.get(name)
        if (type(binding) is not tuple or len(binding)!=5 or type(function) is not FunctionType
                or function is not binding[0] or function.__code__ is not binding[1]
                or function.__globals__ is not binding[2] or function.__defaults__ is not binding[3]
                or function.__kwdefaults__ is not binding[4]):
            raise ValueError('original_caller_panel_processing_method_changed')
    return _MainProcessing(value, outcome)


def _original_counter_functions():
    bindings=_COUNTER_BINDINGS
    expected=(None,(('append',True),('reused',False),('book_cost',True)))
    if (type(bindings) is not tuple or len(bindings)!=2
            or any(not g._original_scalar_function_binding_current(binding,keywords)
                   for binding,keywords in zip(bindings,expected))):
        raise ValueError('original_caller_panel_counter_producer_changed')
    return bindings[0][2],bindings[1][2]


def _capture_caller_cas_state(value,data,ticket,candidate,owner,owner_pin,storage,material):
    record_views=[]
    def capture(obj,layout,original):
        values=g._read_g_fields(obj,layout)
        if original is None:original=tuple((name,values[name]) for name in layout[1])
        record_views.append((obj,layout,original))
        return values
    capture(value,_LAYOUT,tuple(data.items()))
    capture(data['runtime'],_CAS_RUNTIME_POLICY_LAYOUT,None)
    capture(data['config'],_CAS_CONFIG_POLICY_LAYOUT,None)
    capture(data['epoch'],g._LAYOUTS[g._Processor],None)
    ticket_fields=g._read_g_fields(ticket,g._LAYOUTS[g._Processing])
    capture(ticket,g._LAYOUTS[g._Processing],tuple((name,child) for name,child in ticket_fields.items() if name not in ('stage','_pin','material','descriptor')))
    selection=g._g_read(data['epoch'],'selection')
    capture(selection,g._LAYOUTS[g._Selection],None)
    carrier=g._g_read(data['epoch'],'reasoned_storage')
    capture(carrier,g._LAYOUTS[g._ReasonedStorage],None)
    capture(owner,g._REASONED_OWNER_LAYOUT,tuple(zip(g._REASONED_OWNER_NAMES,owner_pin)))
    unit=capture(data['unit'],_CAS_UNIT_LAYOUT,None)
    lease=capture(unit['lease'],_CAS_LEASE_LAYOUT,None)
    capture(lease['closed'],_CAS_EVENT_LAYOUT,None)
    capture(unit['retired'],_CAS_EVENT_LAYOUT,None)
    scheduled=data['runtime_maps'][5]
    if (type(scheduled) is not tuple or len(scheduled)!=10
            or dict.get(_SCHEDULED,id(data['reservation'])) is not scheduled
            or dict.get(_SCHEDULED_PINS,id(data['reservation'])) is not scheduled):
        raise ValueError('original_caller_panel_original_schedule_lost')
    for obj,layout,original in scheduled[9]:
        if layout is not None:record_views.append((obj,layout,original))
    registry=capture(data['registry'],_CAS_REGISTRY_LAYOUT,None)
    runtime_raw=_storage(data['runtime'],_RUNTIME_STORAGE,_RUNTIME_TYPE)
    result_raw=_storage(data['result'],_RESULT_STORAGE,_RESULT_TYPE)
    config_raw=_storage(data['config'],_CONFIG_STORAGE,_CONFIG_TYPE)
    current=registry['current']
    if (type(current) is not dict or any(type(key) is not tuple or len(key)!=3
            or type(key[0]) is not str or type(key[1]) is not str or type(key[2]) is not int
            for key in dict.keys(current))):
        raise ValueError('original_caller_panel_original_owner_map_shape')
    current_owner=dict.get(current,data['occurrence'])
    # Retain original list/entry and record objects across all later delegates.
    outcomes=dict.get(result_raw,'outcomes')
    if type(outcomes) is not list or len(outcomes)>100000:
        raise ValueError('original_caller_panel_original_slot_unavailable')
    from .ordinary_generation_transition import _record_field
    prior_material=_record_field(_record_field(data['generation'],'predecessor'),'material')
    return (tuple(record_views),scheduled,runtime_raw,result_raw,config_raw,registry,
        current_owner,outcomes,material,g._LAYOUTS[g._OUTCOME_TYPE],prior_material)


def publish_original_caller_panel(config, result, runtime, reservation, prior, candidate, gap):
    """Called solely by the two original caller_panel publication functions.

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
            or controller.f_locals.get('caller_panel_handoff') is not value):
        raise ValueError('original_caller_panel_publication_not_original')
    selected_name='candidate' if frame.f_code is _CODES[3] else 'fresh'
    if controller.f_locals.get('outcome') is not frame.f_locals.get(selected_name):
        raise ValueError('original_caller_panel_publication_not_selected_return')
    data = _read(value)
    if any(data[name] is not expected for name, expected in (
            ('config', config), ('result', result), ('runtime', runtime),
            ('reservation', reservation), ('prior', prior), ('gap', gap))):
        raise ValueError('original_caller_panel_publication_namespace')
    _original_counter_functions()
    if data['stage'] != 'processing' or not _reservation_pure(data):
        raise ValueError('original_caller_panel_publication_retired')
    for name, original, code in _FUNCTIONS[1]:
        if frame.f_globals.get(name) is not original or original.__code__ is not code:
            raise ValueError('original_caller_panel_processing_producer_replaced')
    if frame.f_code is _CODES[4]:
        fresh=frame.f_locals['fresh']
        expected=g._material(fresh)
        left,right=g._copy_outcome(prior),g._copy_outcome(fresh)
        from .ordinary_generation_transition import _record_field
        sealed=_record_field(data['generation'],'predecessor')
        prior_material=_record_field(sealed,'material')
        if (not g._same_material(left,prior_material)
                or not g._same_material(right,expected) or not g._same_material(fresh,expected)):
            raise ValueError('original_caller_panel_original_merge_inputs_changed')
        candidate=_FUNCTIONS[2][0](left,right)
        if candidate is None:
            candidate=_FUNCTIONS[2][1](left,right)
        if (not g._same_material(prior,prior_material) or not g._same_material(fresh,expected)
                or not g._same_material(left,prior_material) or not g._same_material(right,expected)):
            raise ValueError('original_caller_panel_original_merge_inputs_changed')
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
                    raise ValueError('original_caller_panel_retained_accounting_shape')
                g._g_write(candidate,name,(first or 0)+(second or 0))
    if candidate is None:
        raise ValueError('original_caller_panel_actual_projection_unavailable')
    if not runtime.can_publish(reservation):
        return 'source_changed'
    _check_g_layout(_RESULT_LAYOUT)
    _check_g_layout(_CONFIG_LAYOUT)
    from .ordinary_generation_transition import project_original_caller_panel
    candidate.verification_tier = candidate.compute_tier(target_path=config.target_path)
    candidate = project_original_caller_panel(data['generation'], candidate)
    g.original_processing_return(candidate)
    ticket=g._ticket(candidate)
    produced_material=g._g_read(ticket,'material')
    owner=g._g_read(ticket,'receipt').owner
    owner_values=g._reasoned_owner_data(owner)
    storage=g._reasoned_storage_record(data['epoch'])
    if (owner_values is None or storage is None
            or owner_values['registry'] is not data['registry']
            or storage[3] is not data['registry']
            or owner_values['occurrence'] != data['occurrence']):
        raise ValueError('original_caller_panel_original_owner_storage_unavailable')
    # Authentic C-field/key/container witnesses precede all collector/source
    # callbacks. Later comparisons use this original tuple, never a fresh DTO
    # baseline or a dynamic owner/result property under semantic locks.
    owner_pin=tuple(owner_values[name] for name in g._REASONED_OWNER_NAMES)
    key=owner_values['occurrence']
    publications=storage[5]
    cas_state=_capture_caller_cas_state(value,data,ticket,candidate,owner,owner_pin,storage,produced_material)
    from .collector import append_journal_for_outcome
    acknowledgement = append_journal_for_outcome(
        out_dir=config.out_dir, target_path=config.target_path,
        source_roots=runtime.source_roots(), outcome=candidate, gap=gap,
        run_id=_FUNCTIONS[0].__globals__['_resolved_run_id'](config.out_dir),
        review_input_scope=candidate.review_input_scope)
    if acknowledgement is None:
        return 'study_journal_write_failed'
    retained_G=g._CALLER_PANEL_RETAINED_CUSTODY[4]
    if not g._original_scalar_function_binding_current(retained_G[1],None):
        raise ValueError('original_caller_retained_G_currentness_reader_changed')
    historical_commit=retained_G[1][2](candidate)
    historical_ticket_pin=g._g_read(ticket,'_pin')
    historical_pin=g._read_g_fields(historical_ticket_pin,g._LAYOUTS[g._TicketPin])
    historical_material=g._g_read(ticket,'material')
    historical_descriptor=g._g_read(ticket,'descriptor')
    if not g._original_scalar_function_binding_current(retained_G[0],None):
        raise ValueError('original_caller_retained_G_historical_reader_changed')
    historical_snapshot=retained_G[0][2](historical_commit)
    historical_ack=(candidate,ticket,historical_commit,acknowledgement,
        historical_ticket_pin,historical_pin['original'],historical_pin['state'],
        historical_material,historical_descriptor,historical_snapshot)
    _transition(value,historical_ack=historical_ack)
    _original_study_failure_bound('capture_original_study_ACK')[2](value,historical_ack)
    # Only this original producer advances the historical ACK witness. Keep
    # every other pre-collector field/slot/unit/owner pointer unchanged; never
    # recapture the mutable handoff as a new CAS baseline after the collector.
    data['historical_ack']=historical_ack
    cas_state=(tuple((obj,layout,tuple((name,historical_ack if obj is value
        and name=='historical_ack' else original) for name,original in fields))
        for obj,layout,fields in cas_state[0]),*cas_state[1:])
    if not g._original_scalar_function_binding_current(retained_G[2],None):
        raise ValueError('original_caller_retained_G_live_ACK_reader_changed')
    if not retained_G[2][2](candidate, acknowledgement, gap):
        return 'committed_review_not_current'
    if not runtime.can_publish(reservation):
        (g._CALLER_PANEL_LOOKUP_BINDING[2]('_retain_original_caller_DATA') if g._original_scalar_function_binding_current(g._CALLER_PANEL_LOOKUP_BINDING,None) else (_ for _ in ()).throw(ValueError('original_caller_retained_helper_changed')))(value,candidate,acknowledgement,'reservation_source_changed_after_live_ack')
        return 'committed_review_not_current'
    if (g._ticket(candidate) is not ticket or not g._reasoned_owner_current(owner,owner_pin)
            or g._reasoned_storage_record(data['epoch']) is not storage):
        return 'committed_review_not_current'
    from .primary_review_input import SourceFoundationUnavailable
    try:
        committed = g.require_original_completion_or_publication(candidate)
    except SourceFoundationUnavailable:
        # The strict G reader stays strict. Only a genuinely superseding
        # original owner can qualify this separately issued historical DATA.
        if (g._CALLER_PANEL_LOOKUP_BINDING[2]('_retain_original_caller_DATA') if g._original_scalar_function_binding_current(g._CALLER_PANEL_LOOKUP_BINDING,None) else (_ for _ in ()).throw(ValueError('original_caller_retained_helper_changed')))(value,candidate,acknowledgement,'owner_superseded_after_live_ack'):
            return 'committed_review_not_current'
        raise
    # The actual original collector has legitimately advanced material and
    # descriptor. Accept only its registered acknowledged G state, never a new
    # measurement of the mutable candidate or a refreshed custody baseline.
    ticket_pin=g._g_read(ticket,'_pin')
    pin_layout=g._LAYOUTS[g._TicketPin]
    pin_values=g._read_g_fields(ticket_pin,pin_layout)
    ack_original=pin_values['original'];ack_state=pin_values['state']
    original_names=('epoch','receipt','native','evidence','initial','failure',
        'generation_projection','postprocessing','past')
    original_ticket=dict(next(fields for obj,layout,fields in cas_state[0] if obj is ticket))
    if (type(ack_original) is not tuple or len(ack_original)!=len(original_names)
            or any(child is not original_ticket[name] for name,child in zip(original_names,ack_original))
            or type(ack_state) is not tuple or len(ack_state)!=4
            or ack_state[0] is not candidate or type(ack_state[1]) is not tuple or len(ack_state[1])!=5
            or type(ack_state[2]) is not dict or type(ack_state[3]) is not str
            or ack_state[3]!='acknowledged'):
        return 'committed_review_not_current'
    ack_namespace=ModuleType.__getattribute__(g,'__dict__')
    if type(ack_namespace) is not dict or not (not [_k for _k in list(dict.keys(ack_namespace)) if type(_k) is not str]):
        return 'committed_review_not_current'
    ack_tickets=dict.get(ack_namespace,'_TICKETS')
    if (type(ack_tickets) is not dict or any(type(identity) is not int for identity in dict.keys(ack_tickets))):
        return 'committed_review_not_current'
    ack_entry=dict.get(ack_tickets,id(ticket))
    if (type(ack_entry) is not tuple or len(ack_entry)!=2
            or type(ack_entry[0]) is not ReferenceType or ack_entry[0]() is not ticket):
        return 'committed_review_not_current'
    ack_registered=ack_entry[1]
    if (type(ack_registered) is not tuple or len(ack_registered)!=4
            or type(ack_registered[0]) is not ReferenceType or ack_registered[0]() is not ticket_pin
            or type(ack_registered[1]) is not tuple or len(ack_registered[1])!=9
            or any(type(identity) is not int for identity in ack_registered[1])
            or type(ack_registered[2]) is not tuple or len(ack_registered[2])!=3
            or any(type(identity) is not int for identity in ack_registered[2])
            or ack_registered[1]!=tuple(id(child) for child in ack_original)
            or ack_registered[2]!=tuple(id(child) for child in ack_state[:3])
            or type(ack_registered[3]) is not tuple or len(ack_registered[3])!=3
            or type(ack_registered[3][2]) is not str or ack_registered[3][2]!='acknowledged'
            or type(ack_registered[3][1]) is not tuple or len(ack_registered[3][1])!=2
            or ack_registered[3][1][0] is not dict):
        return 'committed_review_not_current'
    descriptor_pin=ack_registered[3][1]
    produced_material=ack_state[1]
    # Only this authenticated transition target advances; every pre-collector
    # owner, slot, packet, unit, reservation and epoch witness stays unchanged.
    cas_state=(*cas_state[:8],produced_material,*cas_state[9:])
    if (not g._reasoned_owner_current(owner,owner_pin)
            or g._reasoned_storage_record(data['epoch']) is not storage):
        return 'committed_review_not_current'
    # All IO, digesting and source remeasurement above. These locks protect
    # only original identity/material/current owner and canonical slot CAS.
    runtime_raw=_storage(runtime,_RUNTIME_STORAGE,_RUNTIME_TYPE)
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
            raise ValueError('original_caller_panel_counter_data_changed')
        index = next((index for index, current in enumerate(outcomes) if current is prior), None)
        if index is None:
            return 'committed_review_not_selected'
        candidate_status=g._g_read(candidate,'status')
        prior_status=g._g_read(prior,'status')
        if type(candidate_status) is not str or type(prior_status) is not str:
            raise ValueError('original_caller_panel_status_not_plain')
        status_changed=candidate_status!=prior_status
        names=('reviewed','reused_from_prior','findings','suspicious','clean','dormant',
               'errors','error_counts','total_cost_usd')
        saved={name:dict.get(result_raw,name) for name in names}
        saved['error_counts']=dict(errors)
        original_row=dict.get(_ISSUED,id(value))
        counter_bindings=_COUNTER_BINDINGS
        reference_type=ReferenceType
        material=produced_material
        clock=_monotonic
        close_binding=g._CALLER_PANEL_CLOSE_BINDING
        publication_lock=_LOCK
        handoff_layout=_LAYOUT
        g_namespace=ModuleType.__getattribute__(g,'__dict__')
        if type(g_namespace) is not dict or not (not [_k for _k in list(dict.keys(g_namespace)) if type(_k) is not str]):
            return 'committed_review_not_selected'
        g_maps=tuple(dict.get(g_namespace,name) for name in ('_EPOCHS','_TICKETS','_DERIVED'))
        if any(type(mapping) is not dict or any(type(key) is not int for key in dict.keys(mapping)) for mapping in g_maps):
            return 'committed_review_not_selected'
        g_entries=tuple(dict.get(mapping,key) for mapping,key in zip(g_maps,(id(data['epoch']),id(ticket),id(candidate))))
        if (g_namespace is not ack_namespace or g_maps[1] is not ack_tickets
                or g_entries[1] is not ack_entry):
            return 'committed_review_not_selected'
        ticket_layout=next(layout for obj,layout,fields in cas_state[0] if obj is ticket)
        record_views=(*cas_state[0],
            (ticket,ticket_layout,(('material',ack_state[1]),('descriptor',ack_state[2]))),
            (ticket_pin,pin_layout,tuple(pin_values.items())))
        # Last delegated policy lookup. NOTHING below calls _read, a packet/G
        # checker, a material reader, counter helper or filesystem operation.
        untally,tally=_original_counter_functions()
        if type(publication_lock) is not _RLOCK_TYPE:return 'committed_review_not_selected'
        with publication_lock:
            # Original configured native width/model policy is repeated AFTER
            # the last delegated counter lookup, without a new live baseline.
            policy=cas_state[1][8]
            if (type(config_raw) is not dict or not (not [_k for _k in list(dict.keys(config_raw)) if type(_k) is not str])
                    or type(policy) is not tuple or len(policy)!=5):
                return 'committed_review_not_selected'
            models=dict.get(config_raw,'models')
            if (type(models) not in (list,tuple) or not 1<=len(models)<=16
                    or any(type(model) is not str for model in models) or tuple(models)!=policy[1] or type(dict.get(config_raw,'review_passes')) is not int
                    or dict.get(config_raw,'review_passes')!=policy[0]
                    or dict.get(config_raw,'multi_model') is not policy[2]
                    or dict.get(config_raw,'adversarial') is not policy[3]
                    or type(dict.get(config_raw,'profile')) is not str
                    or dict.get(config_raw,'profile')!=policy[4]):
                return 'committed_review_not_selected'
            if (type(clock) is not BuiltinFunctionType or clock is not _monotonic
                    or clock.__name__!='monotonic' or clock.__module__!='time'):
                return 'committed_review_not_selected'
            now=clock()
            deadline=dict.get(runtime_raw,'deadline')
            configured_deadline=dict.get(config_raw,'run_deadline_monotonic')
            if (type(deadline) not in (int,float) or not now<deadline
                    or configured_deadline is not None and (type(configured_deadline) not in (int,float)
                        or not now<configured_deadline)):
                return 'committed_review_not_selected'
            ignored_views,scheduled,original_runtime_raw,original_result_raw,original_config_raw,registry_view,current_owner,original_outcomes,expected_material,outcome_layout,prior_material=cas_state
            if (runtime_raw is not original_runtime_raw or result_raw is not original_result_raw
                    or config_raw is not original_config_raw or outcomes is not original_outcomes
                    or material is not expected_material or _COUNTER_BINDINGS is not counter_bindings
                    or ReferenceType is not reference_type or type(original_row) is not tuple
                    or len(original_row)!=2 or type(original_row[0]) is not reference_type
                    or original_row[0]() is not value
                    or dict.get(_ISSUED,id(value)) is not original_row
                    or dict.get(_HANDOFF_PINS,id(value)) is not original_row
                    or dict.get(_SCHEDULED,id(reservation)) is not scheduled
                    or dict.get(_SCHEDULED_PINS,id(reservation)) is not scheduled):
                return 'committed_review_not_selected'
            if (ModuleType.__getattribute__(g,'__dict__') is not g_namespace
                    or not (not [_k for _k in list(dict.keys(g_namespace)) if type(_k) is not str])
                    or any(dict.get(g_namespace,name) is not original for name,original in zip(('_EPOCHS','_TICKETS','_DERIVED'),g_maps))):
                return 'committed_review_not_selected'
            for mapping,identity,original in zip(g_maps,(id(data['epoch']),id(ticket),id(candidate)),g_entries):
                if (type(mapping) is not dict or any(type(key) is not int for key in dict.keys(mapping))
                        or dict.get(mapping,identity) is not original):return 'committed_review_not_selected'
            if (dict.get(g_namespace,'_CALLER_PANEL_CLOSE_BINDING') is not close_binding
                    or dict.get(g_namespace,'_PANEL_CLOSE_BINDING') is not close_binding):
                return 'committed_review_not_selected'
            if type(close_binding) is not tuple or len(close_binding)!=12:
                return 'committed_review_not_selected'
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
                    or not (not [_k for _k in list(dict.keys(close_raw)) if type(_k) is not str])
                    or GetSetDescriptorType.__get__(close_descriptor,close_function,FunctionType) is not close_raw
                    or dict.get(close_raw,'original_caller_cleanup_custody') is not close_custody
                    or type(close_issued) is not tuple or len(close_issued)!=1
                    or close_issued[0] is not close_custody
                    or dict.get(close_raw,'original_caller_cleanup_issued') is not close_issued):
                return 'committed_review_not_selected'
            class_namespace=type.__getattribute__(close_class,'__dict__')
            if (any(type(key) is not str for key in class_namespace)
                    or class_namespace.get('close') is not close_function):
                return 'committed_review_not_selected'
            # Original C layouts and ORIGINAL field values, including every packet
            # record captured at allocation and the real issued unit/events.
            for obj,layout,original_fields in record_views:
                cls,field_names,mro,dictionary,slots,observed=layout
                if type(obj) is not cls or type.__getattribute__(cls,'__mro__') is not mro:
                    return 'committed_review_not_selected'
                for base,name,original in observed:
                    namespace=type.__getattribute__(base,'__dict__')
                    if any(type(key) is not str for key in namespace):return 'committed_review_not_selected'
                    if namespace.get(name,_LAYOUT_ABSENT) is not original:return 'committed_review_not_selected'
                if obj is ticket:
                    if dictionary is None:
                        current_pin=MemberDescriptorType.__get__(slots[field_names.index('_pin')],obj,cls)
                    else:
                        pin_raw=GetSetDescriptorType.__get__(dictionary,obj,cls)
                        if type(pin_raw) is not dict or not (not [_k for _k in list(dict.keys(pin_raw)) if type(_k) is not str]):
                            return 'committed_review_not_selected'
                        current_pin=dict.get(pin_raw,'_pin')
                    if current_pin is not ticket_pin:return 'committed_review_not_selected'
                    current_stage=(MemberDescriptorType.__get__(slots[field_names.index('stage')],obj,cls)
                        if dictionary is None else dict.get(pin_raw,'stage'))
                    if type(current_stage) is not str or current_stage!='acknowledged':return 'committed_review_not_selected'
                if dictionary is None:
                    for name,original in original_fields:
                        descriptor=slots[field_names.index(name)]
                        if MemberDescriptorType.__get__(descriptor,obj,cls) is not original:
                            return 'committed_review_not_selected'
                else:
                    raw=GetSetDescriptorType.__get__(dictionary,obj,cls)
                    if (type(raw) is not dict or len(raw)>4096
                            or not (not [_k for _k in list(dict.keys(raw)) if type(_k) is not str])):
                        return 'committed_review_not_selected'
                    if field_names==('request_id','status','entries','reason','missing_facts','pack_version','selection_origin','selection_kind') and (len(raw)!=8
                            or any(name not in raw for name in field_names)):
                        return 'committed_review_not_selected'
                    for name,original in original_fields:
                        if dict.get(raw,name,_LAYOUT_ABSENT) is not original:return 'committed_review_not_selected'
            for raw in (runtime_raw,result_raw,config_raw):
                if type(raw) is not dict or len(raw)>4096 or not (not [_k for _k in list(dict.keys(raw)) if type(_k) is not str]):
                    return 'committed_review_not_selected'
            if (dict.get(runtime_raw,'_closed') is not False
                    or dict.get(runtime_raw,'_active') is not scheduled[3]
                    or dict.get(runtime_raw,'_active_units') is not scheduled[4]
                    or dict.get(runtime_raw,'_assessment_owners') is not data['registry']
                    or dict.get(runtime_raw,'_unknown_calls') is not storage[4]
                    or dict.get(config_raw,'_verdicts_finalized') is not False
                    or dict.get(result_raw,'outcomes') is not outcomes):
                return 'committed_review_not_selected'
            active,units=scheduled[3],scheduled[4]
            if (type(active) is not dict or type(units) is not dict or len(active)>256 or len(units)>256
                    or not (not [_k for _k in list(dict.keys(active)) if type(_k) is not str])
                    or any(type(key) is not tuple or len(key)!=3 or type(key[0]) is not str
                        or type(key[1]) is not str or type(key[2]) is not int for key in dict.keys(units))
                    or dict.get(active,scheduled[6]) is not reservation
                    or dict.get(units,data['occurrence']) is not reservation):
                return 'committed_review_not_selected'
            registry_raw=GetSetDescriptorType.__get__(_REGISTRY_STORAGE,data['registry'],AssessmentOwners)
            if (type(registry_raw) is not dict or len(registry_raw)>4096
                    or not (not [_k for _k in list(dict.keys(registry_raw)) if type(_k) is not str])
                    or dict.get(registry_raw,'active') is not True):return 'committed_review_not_selected'
            for name,original in registry_view.items():
                if dict.get(registry_raw,name,_LAYOUT_ABSENT) is not original:return 'committed_review_not_selected'
            for container in (storage[4],storage[5],registry_view['current'],registry_view['primary_completions']):
                if type(container) not in (dict,set) or len(container)>65536:return 'committed_review_not_selected'
                keys=tuple(dict.keys(container)) if type(container) is dict else tuple(set.__iter__(container))
                if any(type(key) is not tuple or len(key)!=3 or type(key[0]) is not str
                        or type(key[1]) is not str or type(key[2]) is not int for key in keys):
                    return 'committed_review_not_selected'
            if (key in storage[4] or dict.get(publications,key) is not committed
                    or dict.get(registry_view['current'],key) is not current_owner
                    or dict.get(registry_view['primary_completions'],key) is not ticket):
                return 'committed_review_not_selected'
            # Compare candidate/prior to their already authenticated immutable G
            # material pins with a bounded builtin traversal, not a fresh baseline.
            material_values=[]
            cls,field_names,mro,dictionary,slots,observed=outcome_layout
            if type.__getattribute__(cls,'__mro__') is not mro:return 'committed_review_not_selected'
            for base,name,original in observed:
                namespace=type.__getattribute__(base,'__dict__')
                if any(type(key) is not str for key in namespace) or namespace.get(name,_LAYOUT_ABSENT) is not original:
                    return 'committed_review_not_selected'
            for outcome,expected in ((candidate,material),(prior,prior_material)):
                if type(outcome) is not cls:return 'committed_review_not_selected'
                raw=GetSetDescriptorType.__get__(dictionary,outcome,cls)
                if type(raw) is not dict or len(raw)>512 or not (not [_k for _k in list(dict.keys(raw)) if type(_k) is not str]):
                    return 'committed_review_not_selected'
                if (dict.get(raw,'review_input_scope') is not expected[1]
                        or dict.get(raw,'binary_publication_scope') is not expected[2]
                        or dict.get(raw,'claim_refutations') is not expected[3]):return 'committed_review_not_selected'
                checks=[]
                if outcome is candidate:
                    # Independent descriptor mutations must fail even if a
                    # detached equal presentation left candidate DATA unchanged.
                    checks.append((ack_state[2],descriptor_pin))
                for name,pin in expected[4]:
                    actual=dict.get(raw,name,_LAYOUT_ABSENT)
                    if type(actual) in (set,frozenset):
                        if len(actual)>256 or any(type(item) is not str for item in actual):return 'committed_review_not_selected'
                        actual=sorted(actual)
                    checks.append((actual,pin))
                remaining=32768
                while checks:
                    remaining-=1
                    if remaining<0:return 'committed_review_not_selected'
                    actual,pin=checks.pop();kind,original=pin
                    if type(actual) is not kind:return 'committed_review_not_selected'
                    if kind in (str,int,float,bool,type(None)):
                        if actual!=original:return 'committed_review_not_selected'
                    elif kind in (tuple,list):
                        if len(actual)!=len(original):return 'committed_review_not_selected'
                        checks.extend(zip(actual,original))
                    elif kind is dict:
                        if (len(actual)!=len(original) or not (not [_k for _k in list(dict.keys(actual)) if type(_k) is not str])):
                            return 'committed_review_not_selected'
                        checks.extend((dict.get(actual,name,_LAYOUT_ABSENT),child) for name,child in original)
                    else:return 'committed_review_not_selected'
                material_values.append(raw)
            candidate_raw,prior_raw=material_values
            # Exact original slot only; independent concurrent occurrences remain
            # allowed. No dynamic outcome getters or foreign equality are used.
            occurrence=data['occurrence'];index=None
            for offset,item in enumerate(outcomes):
                if type(item) is not cls:return 'committed_review_not_selected'
                raw=GetSetDescriptorType.__get__(dictionary,item,cls)
                if type(raw) is not dict or not (not [_k for _k in list(dict.keys(raw)) if type(_k) is not str]):
                    return 'committed_review_not_selected'
                line=dict.get(raw,'line')
                if line is None:line=0
                site=(dict.get(raw,'file'),dict.get(raw,'function'),line)
                if (type(site[0]) is not str or type(site[1]) is not str or type(site[2]) is not int):
                    return 'committed_review_not_selected'
                if site==occurrence:
                    if item is not prior or index is not None:return 'committed_review_not_selected'
                    index=offset
            if index is None:return 'committed_review_not_selected'
            if (dict.get(candidate_raw,'status') is not candidate_status or dict.get(prior_raw,'status') is not prior_status
                    or type(dict.get(prior_raw,'reused')) is not bool
                    or type(dict.get(candidate_raw,'error_class')) not in (str,type(None))
                    or type(dict.get(prior_raw,'error_class')) not in (str,type(None))):
                return 'committed_review_not_selected'
            for name,original in saved.items():
                current=dict.get(result_raw,name,_LAYOUT_ABSENT)
                if name=='error_counts':
                    if (type(current) is not dict or len(current)!=len(original)
                            or any(type(k) is not str or type(v) is not int for k,v in dict.items(current))
                            or tuple(sorted(dict.items(current)))!=tuple(sorted(dict.items(original)))):
                        return 'committed_review_not_selected'
                elif type(current) is not type(original) or current!=original:return 'committed_review_not_selected'
            for binding,keywords in zip(counter_bindings,(None,(('append',True),('reused',False),('book_cost',True)))):
                namespace,name,function,code,defaults,kwdefaults=binding
                if (type(namespace) is not dict or not (not [_k for _k in list(dict.keys(namespace)) if type(_k) is not str])
                        or dict.get(namespace,name) is not function or type(function) is not FunctionType
                        or function.__code__ is not code or function.__globals__ is not namespace
                        or function.__defaults__ is not defaults or function.__kwdefaults__ is not kwdefaults):
                    return 'committed_review_not_selected'
                if keywords is not None:
                    if (type(kwdefaults) is not dict or len(kwdefaults)!=len(keywords)
                            or any(type(k) is not str or type(v) is not bool for k,v in dict.items(kwdefaults))
                            or tuple(sorted(dict.items(kwdefaults)))!=tuple(sorted(keywords))):
                        return 'committed_review_not_selected'
            # Closed arithmetic is exactly the original untally + append=False,
            # reused=False, book_cost=False policy authenticated above. No delegate
            # remains between final custody checks and atomic counters/slot/proofs.
            projected=dict(saved);projected['error_counts']=dict(saved['error_counts'])
            if status_changed:
                counter={'finding':'findings','suspicious':'suspicious','clean':'clean','dormant':'dormant','dark':'dormant','error':'errors'}
                if prior_status in counter:projected[counter[prior_status]]-=1
                if prior_status=='error' and dict.get(prior_raw,'error_class'):
                    error_class=dict.get(prior_raw,'error_class')
                    if error_class in projected['error_counts']:projected['error_counts'][error_class]-=1
                projected['reused_from_prior' if dict.get(prior_raw,'reused') else 'reviewed']-=1
                projected['reviewed']+=1
                if candidate_status in counter:projected[counter[candidate_status]]+=1
                if candidate_status=='error' and dict.get(candidate_raw,'error_class'):
                    error_class=dict.get(candidate_raw,'error_class')
                    projected['error_counts'][error_class]=projected['error_counts'].get(error_class,0)+1
            changes={'stage':'acknowledged','outcome':candidate,'material':material}
            acknowledged=dict(data);acknowledged.update(changes)
            fields=tuple((original,descriptor) for original,descriptor in zip(original_row[1],handoff_layout[4]))
            next_row=(reference_type(value),tuple(acknowledged[name] for name in handoff_layout[1]))
            try:
                if status_changed:
                    for name,child in projected.items():dict.__setitem__(result_raw,name,child)
                for name,child in changes.items():
                    MemberDescriptorType.__set__(handoff_layout[4][handoff_layout[1].index(name)],value,child)
                dict.__setitem__(_ISSUED,id(value),next_row)
                dict.__setitem__(_HANDOFF_PINS,id(value),next_row)
                list.__setitem__(outcomes,index,candidate)
            except BaseException as primary:
                try:
                    list.__setitem__(outcomes,index,prior)
                    for name,child in saved.items():dict.__setitem__(result_raw,name,child)
                    for child,descriptor in fields:MemberDescriptorType.__set__(descriptor,value,child)
                    dict.__setitem__(_ISSUED,id(value),original_row)
                    dict.__setitem__(_HANDOFF_PINS,id(value),original_row)
                except BaseException as cleanup:
                    BaseException.add_note(primary,'Caller panel CAS rollback failure: '+type(cleanup).__name__)
                raise
    try:
        _record_published_history(value,candidate,acknowledgement,gap,result)
    except Exception as history_error:
        if g._protected(history_error):raise
    return 'published'


def original_caller_panel_writer_current(ticket, *, physical):
    """Closed G currentness predicate, with no generic enrolment/callback API."""
    if type(physical) is not bool:
        return False
    frame=sys._getframe(1)
    if (frame.f_code is not g._original_caller_panel_writer_current.__code__
            or frame.f_globals is not vars(g)):
        raise ValueError('original_caller_panel_writer_check_not_original_G')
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
    if _record_field(generation,'kind') not in ('caller-panel-continuation','study-panel-continuation'):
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


def seal_original_caller_panel(original, changed, candidates, runtime_type, result_type):
    global _CODES, _FUNCTIONS, _RUNTIME_TYPE, _RUNTIME_STORAGE, _RESULT_TYPE, _RESULT_STORAGE
    global _RESULT_LAYOUT, _RUNTIME_LAYOUT, _CONFIG_LAYOUT, _CONFIG_STORAGE, _CONFIG_TYPE
    global _COUNTER_BINDINGS, _SCHEDULER_CODES, _SCHEDULE_CONFIG_LAYOUT, _RUNTIME_NAMESPACE
    global _CAS_UNIT_LAYOUT, _CAS_LEASE_LAYOUT, _CAS_EVENT_LAYOUT, _CAS_REGISTRY_LAYOUT
    global _CAS_RUNTIME_POLICY_LAYOUT, _CAS_CONFIG_POLICY_LAYOUT,_RETAINED_EVENT_WRITER,_STUDY_POLICY_BINDINGS,_STUDY_FAILURE_BINDINGS
    frame = sys._getframe(1)
    if (_CODES is not None or frame.f_code.co_name != '<module>'
            or frame.f_globals.get('_re_review_study_enriched') is not original
            or type(original) is not FunctionType or original.__globals__ is not frame.f_globals):
        raise ValueError('original_caller_panel_not_definition_epoch')
    def nested(code, name):
        matches = [child for child in code.co_consts if type(child) is CodeType and child.co_name == name]
        if len(matches) != 1:
            raise ValueError('original_caller_panel_nested_producer_unavailable')
        return matches[0]
    worker = nested(original.__code__, '_do_review')
    global _WORKER_CODE
    _WORKER_CODE=worker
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
        raise ValueError('original_caller_panel_original_processing_helpers_unavailable')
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
    from .original_study_panel_continuation import seal_original_study_panel_policy
    _STUDY_POLICY_BINDINGS=seal_original_study_panel_policy(runtime_type,config_type)
    _CONFIG_STORAGE=type.__getattribute__(config_type,'__dict__').get('__dict__')
    from .knowledge_runtime import KnowledgeReservation
    from .review_cycle import KnowledgeContinuation
    from .knowledge_requests import KnowledgeOrigin
    from .refutation_source import SourceIdentity
    from .caller_review_context import CallerContextAnswer,CallerContextMaterial
    from core.concepts.subject_study import SubjectExplanation,SubjectMaterial
    from core.language_reference.resolver import ReferenceAnswer,ReferenceEntry
    for cls in (KnowledgeReservation,KnowledgeContinuation,KnowledgeOrigin,SourceIdentity,
                CallerContextAnswer,CallerContextMaterial,SubjectExplanation,SubjectMaterial,ReferenceAnswer,ReferenceEntry):
        _PACKET_LAYOUTS[cls]=g._capture_g_layout(cls,tuple(field.name for field in fields(cls)))
        if cls is ReferenceAnswer:
            layout=_PACKET_LAYOUTS[cls]
            instance_names=tuple(field.name for field in fields(cls) if field.init)
            if (instance_names!=('request_id','status','entries','reason','missing_facts','pack_version','selection_origin','selection_kind')
                    or layout[1]!=(*instance_names,'representation','applicability_domain','correspondence_ids')
                    or layout[3] is None):
                raise ValueError('original_caller_panel_reference_layout_changed')
            namespace=type.__getattribute__(cls,'__dict__')
            if (type(namespace['representation']) is not str or namespace['representation']!='language-reference'
                    or type(namespace['applicability_domain']) is not str or namespace['applicability_domain']!='source-language'
                    or type(namespace['correspondence_ids']) is not tuple or namespace['correspondence_ids']!=()):
                raise ValueError('original_caller_panel_reference_constants_changed')
            # Keep all eleven original class observations, while reading only
            # the eight fields actually initialized in the instance dictionary.
            _PACKET_LAYOUTS[cls]=(layout[0],instance_names,*layout[2:])
    _SCHEDULER_CODES=(runtime_type._reserve_cycle.__code__,runtime_type._release.__code__,
        runtime_type.close.__code__,runtime_type._close_original_runtime.__code__)
    _RUNTIME_NAMESPACE=runtime_type._reserve_cycle.__globals__
    _SCHEDULE_CONFIG_LAYOUT=g._capture_g_layout(config_type,('review_passes','models','multi_model','adversarial','profile'))
    g._CALLER_PANEL_METADATA_CUSTODY=(_LOCK,(_SCHEDULED,_SCHEDULED_PINS,_CALLER_SESSIONS,_CALLER_SESSION_PINS,_ISSUED,_HANDOFF_PINS,_CALLER_HISTORY,_CALLER_HISTORY_PINS,_RETAINED_RECEIPTS),
        runtime_type,runtime_type.close.__code__,runtime_type.close.__globals__,
        _LAYOUT[1].index('runtime'),len(_LAYOUT[1]))
    from .knowledge_runtime import _bind_original_caller_cleanup
    _bind_original_caller_cleanup(g._CALLER_PANEL_METADATA_CUSTODY)
    from .original_study_failure_data import seal_original_study_failure_data
    _STUDY_FAILURE_BINDINGS=seal_original_study_failure_data(runtime_type)
    close=runtime_type.close
    close_cells=close.__closure__
    from types import CellType
    if (type(close_cells) is not tuple or not close_cells
            or any(type(cell) is not CellType for cell in close_cells)):
        raise ValueError('original_caller_close_cells_not_original')
    descriptor=type.__getattribute__(FunctionType,'__dict__')['__dict__']
    raw=GetSetDescriptorType.__get__(descriptor,close,FunctionType)
    g._CALLER_PANEL_CLOSE_BINDING=(runtime_type,close,close.__code__,close.__globals__,
        close.__defaults__,close.__kwdefaults__,close_cells,
        tuple(cell.cell_contents for cell in close_cells),descriptor,raw,g._CALLER_PANEL_METADATA_CUSTODY,
        dict.get(raw,'original_caller_cleanup_issued'))
    from .knowledge_runtime import _IssuedUnitLease,_OwnedUnitLease
    from threading import Event
    _CAS_UNIT_LAYOUT=g._capture_g_layout(_IssuedUnitLease,tuple(field.name for field in fields(_IssuedUnitLease)))
    _CAS_LEASE_LAYOUT=g._capture_g_layout(_OwnedUnitLease,tuple(field.name for field in fields(_OwnedUnitLease)))
    _CAS_EVENT_LAYOUT=g._capture_g_layout(Event,('_flag','_cond'))
    _CAS_REGISTRY_LAYOUT=g._capture_g_layout(AssessmentOwners,('active','current','primary_completions',
        'primary_processing','primary_publications','published','lock'))
    _CAS_RUNTIME_POLICY_LAYOUT=g._capture_g_layout(runtime_type,('deadline','_accounting_config'))
    _CAS_CONFIG_POLICY_LAYOUT=g._capture_g_layout(config_type,('run_deadline_monotonic','_verdicts_finalized'))
    publish_method=type.__getattribute__(runtime_type,'__dict__').get('can_publish')
    if type(publish_method) is not FunctionType:
        raise ValueError('original_caller_retained_runtime_publisher_not_original')
    g._CALLER_PANEL_RETAINED_CUSTODY=(*g._CALLER_PANEL_RETAINED_CUSTODY,
        (runtime_type,publish_method,publish_method.__code__,publish_method.__globals__,
            publish_method.__defaults__,publish_method.__kwdefaults__))
    _RETAINED_EVENT_WRITER=g._CALLER_PANEL_RETAINED_CUSTODY[3]
    _RUNTIME_TYPE, _RESULT_TYPE = runtime_type, result_type
    _RUNTIME_STORAGE = type.__getattribute__(runtime_type, '__dict__').get('__dict__')
    _RESULT_STORAGE = type.__getattribute__(result_type, '__dict__').get('__dict__')
    if any(type(value) is not GetSetDescriptorType for value in (_RUNTIME_STORAGE, _RESULT_STORAGE)):
        raise ValueError('original_caller_panel_original_storage_unavailable')
    _bind_original_driver_main(original, originals, names)


_REGISTRY_LAYOUT=g._capture_g_layout(AssessmentOwners,('lock',))
_REGISTRY_STORAGE=type.__getattribute__(AssessmentOwners,'__dict__').get('__dict__')
_LAYOUT = g._capture_g_layout(_Handoff, tuple(field.name for field in fields(_Handoff)))
_RETIRE_CODE=next(code for code in _MainProcessing.__exit__.__code__.co_consts
    if type(code) is CodeType and code.co_name=='retire')
_TRANSITION_CODES = (record_original_context_panel_terminal.__code__,bind_original_context_panel_worker.__code__,invoke_original_caller_panel.__code__,
    next(code for code in invoke_original_caller_panel.__code__.co_consts
         if type(code) is CodeType and code.co_name == 'retire_failed'), _MainProcessing.__enter__.__code__,
    next(code for code in _MainProcessing.__exit__.__code__.co_consts
         if type(code) is CodeType and code.co_name == 'retire'), publish_original_caller_panel.__code__)

# Reservation issuance is separate from the later native review handoff.
# Neither events, mutable runtime width nor optional study metadata issue it.
_SCHEDULED = {}  # type: dict[int, tuple[object, ...]]
_SCHEDULED_PINS = {}  # type: dict[int, tuple[object, ...]]
_SCHEDULER_CODES = None
_SCHEDULE_CONFIG_LAYOUT = None


def capture_original_caller_reservation(runtime, reservation, required_calls):
    frame = sys._getframe(1)
    if (_SCHEDULER_CODES is None or frame.f_code is not _SCHEDULER_CODES[0]
            or frame.f_globals is not _RUNTIME_NAMESPACE
            or frame.f_locals.get('self') is not runtime
            or frame.f_locals.get('reservation') is not reservation
            or frame.f_locals.get('required_calls') is not required_calls):
        raise ValueError('original_caller_reservation_not_original_allocation')
    if type(required_calls) is not int or not 2 <= required_calls <= 16:
        return None
    raw = _storage(runtime, _RUNTIME_STORAGE, _RUNTIME_TYPE)
    config = dict.get(raw, '_accounting_config')
    if type(config) is not _CONFIG_TYPE:
        return None
    fields = g._read_g_fields(config, _SCHEDULE_CONFIG_LAYOUT)
    models = fields['models']
    if (type(fields['review_passes']) is not int or not 1 <= fields['review_passes'] <= 16
            or type(fields['multi_model']) is not bool or fields['adversarial'] is not False
            or type(fields['profile']) is not str or fields['profile'] != 'deployed'
            or type(models) not in (tuple, list) or not 1 <= len(models) <= 16
            or any(type(model) is not str or not model for model in models)
            or (fields['multi_model'] and (len(models) < 2 or fields['review_passes'] > len(models) or len(set(models)) != len(models)))
            or (not fields['multi_model'] and len(models) != 1)
            or max(fields['review_passes'],len(models) if fields['multi_model'] else 1) != required_calls):
        return None
    from .knowledge_runtime import KnowledgeReservation
    from .review_cycle import KnowledgeContinuation
    from .knowledge_requests import KnowledgeOrigin
    if type(reservation) is not KnowledgeReservation:
        raise ValueError('original_caller_reservation_type')
    record = g._read_g_fields(reservation, _PACKET_LAYOUTS[KnowledgeReservation])
    if (record['packet'] is not frame.f_locals.get('packet')
            or record['origin'] is not frame.f_locals.get('original_origin')):
        raise ValueError('original_caller_reservation_constructor_correspondence')
    if type(record['origin']) is not KnowledgeOrigin or type(record['packet']) is not KnowledgeContinuation:
        return None
    packet = g._read_g_fields(record['packet'], _PACKET_LAYOUTS[KnowledgeContinuation])
    if (any(type(packet[name]) is not tuple for name in
            ('references','explanations','external_context_ids','caller_contexts'))
            or packet['references'] or packet['explanations'] or packet['external_context_ids']
            or not packet['caller_contexts']):
        if _context_panel_family(record['packet']) != 'study-panel-continuation':
            return None
    if (_context_panel_family(record['packet']) != 'study-panel-continuation'
            and (required_calls != 2 or fields['multi_model'] is not False)):
        return None  # Original caller-only issuer remains width-two same-model.
    origin = g._read_g_fields(record['origin'], _PACKET_LAYOUTS[KnowledgeOrigin])
    occurrence = (origin['file'], origin['function'], origin['line_start'])
    pass_id = packet['pass_id']
    if (any(type(item) is not str or not 0 < len(item) <= 4096 for item in occurrence[:2])
            or type(occurrence[2]) is not int or occurrence[2] <= 0
            or type(pass_id) is not str or not 0 < len(pass_id) <= 256):
        raise ValueError('original_caller_reservation_occurrence')
    active, units = dict.get(raw, '_active'), dict.get(raw, '_active_units')
    if (type(active) is not dict or type(units) is not dict
            or len(active)>256 or len(units)>256
            or not (not [_k for _k in list(dict.keys(active)) if type(_k) is not str])
            or any(type(key) is not tuple or len(key)!=3 or type(key[0]) is not str
                or type(key[1]) is not str or type(key[2]) is not int for key in dict.keys(units))
            or dict.get(active, pass_id) is not None
            or dict.get(units, occurrence) is not None or dict.get(raw,'_closed') is not False):
        raise ValueError('original_caller_reservation_allocation_not_exclusive')
    # Original maps remain alive until explicit revocation; id reuse cannot
    # rebaseline map identity. Weak runtime/config/reservation avoid new owners.
    held=[]
    packet_witness=_packet_pin_with_objects(reservation,held)
    if _context_panel_family(record['packet']) == 'study-panel-continuation':
        bindings=_STUDY_POLICY_BINDINGS
        if any(not g._original_scalar_function_binding_current(binding,None) for binding in bindings):
            raise ValueError('original_study_panel_policy_binding_changed')
        held.extend(bindings[1][2](runtime,config,frame.f_locals['cycle']))
    row = (ref(runtime), ref(config), ref(reservation), active, units, occurrence,
           pass_id, packet_witness, (fields['review_passes'], tuple(models), fields['multi_model'], False, 'deployed'),tuple(held))
    if type(g) is not ModuleType:raise ValueError('original_caller_panel_G_module_changed')
    custody=g._CALLER_PANEL_METADATA_CUSTODY
    actual_maps=(_SCHEDULED,_SCHEDULED_PINS,_CALLER_SESSIONS,_CALLER_SESSION_PINS,_ISSUED,_HANDOFF_PINS,_CALLER_HISTORY,_CALLER_HISTORY_PINS,_RETAINED_RECEIPTS)
    if (type(custody) is not tuple or len(custody)!=7 or custody[0] is not _LOCK
            or type(custody[1]) is not tuple or len(custody[1])!=9
            or any(current is not original for current,original in zip(actual_maps,custody[1]))
            or any(type(mapping) is not dict for mapping in actual_maps)):
        raise ValueError('original_caller_panel_registry_binding_changed')
    if type(_LOCK) is not _RLOCK_TYPE:raise ValueError('original_caller_panel_lock_changed')
    with _LOCK:
        if (len(_SCHEDULED)>=4096 or any(type(key) is not int for key in dict.keys(_SCHEDULED))
                or any(type(key) is not int for key in dict.keys(_SCHEDULED_PINS))
                or dict.get(_SCHEDULED,id(reservation)) is not None):
            raise ValueError('original_caller_reservation_issuance_bound')
        if dict.get(raw,'_closed') is not False:
            raise ValueError('original_caller_reservation_closed_during_capture')
        dict.__setitem__(_SCHEDULED,id(reservation),row)
        dict.__setitem__(_SCHEDULED_PINS,id(reservation),row)
    return None


def _scheduled_current(runtime, config, reservation):
    if type(g) is not ModuleType:raise ValueError('original_caller_panel_G_module_changed')
    custody=g._CALLER_PANEL_METADATA_CUSTODY
    actual_maps=(_SCHEDULED,_SCHEDULED_PINS,_CALLER_SESSIONS,_CALLER_SESSION_PINS,_ISSUED,_HANDOFF_PINS,_CALLER_HISTORY,_CALLER_HISTORY_PINS,_RETAINED_RECEIPTS)
    if (type(custody) is not tuple or len(custody)!=7 or custody[0] is not _LOCK
            or type(custody[1]) is not tuple or len(custody[1])!=9
            or any(current is not original for current,original in zip(actual_maps,custody[1]))
            or any(type(mapping) is not dict for mapping in actual_maps)):
        raise ValueError('original_caller_panel_registry_binding_changed')
    if type(_LOCK) is not _RLOCK_TYPE:raise ValueError('original_caller_panel_lock_changed')
    with _LOCK:
        if (type(_SCHEDULED) is not dict or type(_SCHEDULED_PINS) is not dict
                or len(_SCHEDULED)>4096 or len(_SCHEDULED_PINS)>4096
                or any(type(key) is not int for key in dict.keys(_SCHEDULED))
                or any(type(key) is not int for key in dict.keys(_SCHEDULED_PINS))):
            return False
        row = dict.get(_SCHEDULED,id(reservation))
        if (type(row) is not tuple or len(row)!=10
                or dict.get(_SCHEDULED_PINS,id(reservation)) is not row
                or any(type(pointer) is not ref for pointer in row[:3])
                or row[0]() is not runtime or row[1]() is not config or row[2]() is not reservation):
            return False
    raw = _storage(runtime,_RUNTIME_STORAGE,_RUNTIME_TYPE)
    if (dict.get(raw,'_accounting_config') is not config or dict.get(raw,'_closed') is not False
            or dict.get(raw,'_active') is not row[3] or dict.get(raw,'_active_units') is not row[4]
            or type(row[3]) is not dict or type(row[4]) is not dict
            or len(row[3])>256 or len(row[4])>256
            or not (not [_k for _k in list(dict.keys(row[3])) if type(_k) is not str])
            or any(type(key) is not tuple or len(key)!=3 or type(key[0]) is not str
                or type(key[1]) is not str or type(key[2]) is not int for key in dict.keys(row[4]))):
        return False
    if dict.get(row[3],row[6]) is not reservation or dict.get(row[4],row[5]) is not reservation:
        return False
    fields = g._read_g_fields(config,_SCHEDULE_CONFIG_LAYOUT)
    models = fields['models']
    if (type(models) not in (tuple,list) or not 1<=len(models)<=16
            or any(type(model) is not str or not model for model in models)
            or type(fields['review_passes']) is not int or not 1<=fields['review_passes']<=16
            or type(fields['multi_model']) is not bool or fields['adversarial'] is not False
            or type(fields['profile']) is not str or fields['profile']!='deployed'
            or (fields['review_passes'],tuple(models),fields['multi_model'],False,'deployed')!=row[8]):
        return False
    for obj,layout,original in row[9]:
        if layout is not None:
            policy_bindings=_STUDY_POLICY_BINDINGS
            if (type(policy_bindings) is not tuple or len(policy_bindings)!=4
                    or not g._original_scalar_function_binding_current(policy_bindings[3],None)):
                raise ValueError('original_study_panel_policy_reader_changed')
            values=policy_bindings[3][2](obj,layout)
            if any(values[name] is not child for name,child in original):
                return False
    witness = _packet_pin(reservation)
    if type(g) is not ModuleType:raise ValueError('original_caller_panel_G_module_changed')
    custody=g._CALLER_PANEL_METADATA_CUSTODY
    actual_maps=(_SCHEDULED,_SCHEDULED_PINS,_CALLER_SESSIONS,_CALLER_SESSION_PINS,_ISSUED,_HANDOFF_PINS,_CALLER_HISTORY,_CALLER_HISTORY_PINS,_RETAINED_RECEIPTS)
    if (type(custody) is not tuple or len(custody)!=7 or custody[0] is not _LOCK
            or type(custody[1]) is not tuple or len(custody[1])!=9
            or any(current is not original for current,original in zip(actual_maps,custody[1]))
            or any(type(mapping) is not dict for mapping in actual_maps)):
        raise ValueError('original_caller_panel_registry_binding_changed')
    if type(_LOCK) is not _RLOCK_TYPE:raise ValueError('original_caller_panel_lock_changed')
    with _LOCK:
        return (dict.get(_SCHEDULED,id(reservation)) is row
                and dict.get(_SCHEDULED_PINS,id(reservation)) is row and witness==row[7])


def retire_original_caller_reservation(runtime, reservation):
    # Revocation reads only original weak issuance rows. Namespace poisoning,
    # changed runtime fields or failed authority checks cannot prevent removal.
    frame = sys._getframe(1)
    if (_SCHEDULER_CODES is None or frame.f_code not in _SCHEDULER_CODES[1:]
            or frame.f_globals is not _RUNTIME_NAMESPACE or frame.f_locals.get('self') is not runtime):
        raise ValueError('original_caller_reservation_retire_not_original')
    removed = []
    if type(g) is not ModuleType:raise ValueError('original_caller_panel_G_module_changed')
    custody=g._CALLER_PANEL_METADATA_CUSTODY
    actual_maps=(_SCHEDULED,_SCHEDULED_PINS,_CALLER_SESSIONS,_CALLER_SESSION_PINS,_ISSUED,_HANDOFF_PINS,_CALLER_HISTORY,_CALLER_HISTORY_PINS,_RETAINED_RECEIPTS)
    if (type(custody) is not tuple or len(custody)!=7 or custody[0] is not _LOCK
            or type(custody[1]) is not tuple or len(custody[1])!=9
            or any(current is not original for current,original in zip(actual_maps,custody[1]))
            or any(type(mapping) is not dict for mapping in actual_maps)):
        raise ValueError('original_caller_panel_registry_binding_changed')
    if type(_LOCK) is not _RLOCK_TYPE:raise ValueError('original_caller_panel_lock_changed')
    with _LOCK:
        if (any(type(key) is not int for key in dict.keys(_SCHEDULED))
                or any(type(key) is not int for key in dict.keys(_SCHEDULED_PINS))):
            raise ValueError('original_caller_reservation_cleanup_keys')
        for identity,row in tuple(dict.items(_SCHEDULED_PINS)):
            if (type(row) is tuple and len(row)==10 and type(row[0]) is ref
                    and row[0]() is runtime and type(row[2]) is ref
                    and (reservation is None or row[2]() is reservation)):
                removed.append(dict.pop(_SCHEDULED,identity,None))
                removed.append(dict.pop(_SCHEDULED_PINS,identity,None))
    removed.clear()


def original_caller_panel_admission(runtime,config,ctx,handles):
    value=_DISPATCH_ACTIVE.get()
    if value is None:return None
    from . import original_panel_handoff as panel
    frame=sys._getframe(1)
    if frame.f_code is not panel.begin_original_panel.__code__ or frame.f_globals is not vars(panel):
        raise ValueError('original_caller_panel_admission_not_original_begin')
    data=_read(value)
    if (data['runtime'] is not runtime or data['config'] is not config
            or data['context'] is not ctx or data['epoch'] is not g._epoch()
            or data['stage']!='dispatching' or type(handles) is not tuple
            or not 2<=len(handles)<=16 or any(type(handle) is not str for handle in handles)
            or handles != (data['runtime_maps'][5][8][1] if data['runtime_maps'][5][8][2]
                else tuple('slot:'+str(index) for index in range(data['runtime_maps'][5][8][0]))) or not _reservation_pure(data)):
        raise ValueError('original_caller_panel_dispatch_changed')
    return value


def record_original_caller_panel_session(value,session):
    if value is None:return None
    from . import original_panel_handoff as panel
    frame=sys._getframe(1)
    if (frame.f_code is not panel.begin_original_panel.__code__ or frame.f_globals is not vars(panel)
            or frame.f_locals.get('key') is not session or _DISPATCH_ACTIVE.get() is not value):
        raise ValueError('original_caller_panel_session_not_original_begin')
    data=_read(value)
    if data['stage']!='dispatching' or not _reservation_pure(data):
        raise ValueError('original_caller_panel_session_reservation_retired')
    row=(ref(value),session,ref(data['epoch']),ref(data['generation']),ref(data['runtime']))
    if type(g) is not ModuleType:raise ValueError('original_caller_panel_G_module_changed')
    custody=g._CALLER_PANEL_METADATA_CUSTODY
    actual_maps=(_SCHEDULED,_SCHEDULED_PINS,_CALLER_SESSIONS,_CALLER_SESSION_PINS,_ISSUED,_HANDOFF_PINS,_CALLER_HISTORY,_CALLER_HISTORY_PINS,_RETAINED_RECEIPTS)
    if (type(custody) is not tuple or len(custody)!=7 or custody[0] is not _LOCK
            or type(custody[1]) is not tuple or len(custody[1])!=9
            or any(current is not original for current,original in zip(actual_maps,custody[1]))
            or any(type(mapping) is not dict for mapping in actual_maps)):
        raise ValueError('original_caller_panel_registry_binding_changed')
    if type(_LOCK) is not _RLOCK_TYPE:raise ValueError('original_caller_panel_lock_changed')
    with _LOCK:
        if (type(_CALLER_SESSIONS) is not dict or type(_CALLER_SESSION_PINS) is not dict
                or len(_CALLER_SESSIONS)>=4096 or any(type(key) is not int for key in dict.keys(_CALLER_SESSIONS))
                or any(type(key) is not int for key in dict.keys(_CALLER_SESSION_PINS)) or dict.get(_CALLER_SESSIONS,id(session)) is not None):
            raise ValueError('original_caller_panel_session_bound')
        dict.__setitem__(_CALLER_SESSIONS,id(session),row)
        dict.__setitem__(_CALLER_SESSION_PINS,id(session),row)
    return None


def original_caller_panel_session_current(session):
    if type(g) is not ModuleType:raise ValueError('original_caller_panel_G_module_changed')
    custody=g._CALLER_PANEL_METADATA_CUSTODY
    actual_maps=(_SCHEDULED,_SCHEDULED_PINS,_CALLER_SESSIONS,_CALLER_SESSION_PINS,_ISSUED,_HANDOFF_PINS,_CALLER_HISTORY,_CALLER_HISTORY_PINS,_RETAINED_RECEIPTS)
    if (type(custody) is not tuple or len(custody)!=7 or custody[0] is not _LOCK
            or type(custody[1]) is not tuple or len(custody[1])!=9
            or any(current is not original for current,original in zip(actual_maps,custody[1]))
            or any(type(mapping) is not dict for mapping in actual_maps)):
        raise ValueError('original_caller_panel_registry_binding_changed')
    if type(_LOCK) is not _RLOCK_TYPE:raise ValueError('original_caller_panel_lock_changed')
    with _LOCK:
        if (type(_CALLER_SESSIONS) is not dict or type(_CALLER_SESSION_PINS) is not dict
                or len(_CALLER_SESSIONS)>4096 or len(_CALLER_SESSION_PINS)>4096
                or any(type(key) is not int for key in dict.keys(_CALLER_SESSIONS))
                or any(type(key) is not int for key in dict.keys(_CALLER_SESSION_PINS))):
            raise ValueError('original_caller_panel_session_key_shape')
        row=dict.get(_CALLER_SESSIONS,id(session))
        if row is None:return False
        if (type(row) is not tuple or len(row)!=5 or type(row[0]) is not ref or any(type(pointer) is not ref for pointer in row[2:])
                or dict.get(_CALLER_SESSION_PINS,id(session)) is not row or row[1] is not session):
            raise ValueError('original_caller_panel_session_changed')
        value=row[0]()
    data=_read(value)
    return (_DISPATCH_ACTIVE.get() is value and data['stage']=='dispatching'
        and data['epoch'] is row[2]() and data['generation'] is row[3]()
        and data['epoch'] is g._epoch() and _reservation_pure(data))


def bind_original_caller_panel_return(session,ticket,outgoing):
    from . import original_panel_handoff as panel
    frame=sys._getframe(1)
    if (frame.f_code is not panel.bind_original_panel_outcome.__code__ or frame.f_globals is not vars(panel)
            or frame.f_locals.get('session') is not session or frame.f_locals.get('ticket') is not ticket
            or frame.f_locals.get('outgoing') is not outgoing):
        raise ValueError('original_caller_panel_aggregate_not_original_return')
    if type(g) is not ModuleType:raise ValueError('original_caller_panel_G_module_changed')
    custody=g._CALLER_PANEL_METADATA_CUSTODY
    actual_maps=(_SCHEDULED,_SCHEDULED_PINS,_CALLER_SESSIONS,_CALLER_SESSION_PINS,_ISSUED,_HANDOFF_PINS,_CALLER_HISTORY,_CALLER_HISTORY_PINS,_RETAINED_RECEIPTS)
    if (type(custody) is not tuple or len(custody)!=7 or custody[0] is not _LOCK
            or type(custody[1]) is not tuple or len(custody[1])!=9
            or any(current is not original for current,original in zip(actual_maps,custody[1]))
            or any(type(mapping) is not dict for mapping in actual_maps)):
        raise ValueError('original_caller_panel_registry_binding_changed')
    if type(_LOCK) is not _RLOCK_TYPE:raise ValueError('original_caller_panel_lock_changed')
    session_lock=_LOCK;session_map=_CALLER_SESSIONS;session_pins=_CALLER_SESSION_PINS
    with session_lock:
        if (type(session_lock) is not _RLOCK_TYPE or _LOCK is not session_lock
                or _CALLER_SESSIONS is not session_map or _CALLER_SESSION_PINS is not session_pins
                or type(session_map) is not dict or type(session_pins) is not dict
                or len(session_map)>4096 or len(session_pins)>4096
                or any(type(key) is not int for key in dict.keys(session_map))
                or any(type(key) is not int for key in dict.keys(session_pins))):
            raise ValueError('original_caller_panel_session_storage_changed')
        if (type(_CALLER_SESSIONS) is not dict or type(_CALLER_SESSION_PINS) is not dict
                or len(_CALLER_SESSIONS)>4096 or len(_CALLER_SESSION_PINS)>4096
                or any(type(key) is not int for key in dict.keys(_CALLER_SESSIONS))
                or any(type(key) is not int for key in dict.keys(_CALLER_SESSION_PINS))):
            raise ValueError('original_caller_panel_session_key_shape')
        row=dict.get(_CALLER_SESSIONS,id(session))
        if row is None:return False
        if (dict.get(_CALLER_SESSION_PINS,id(session)) is not row or type(row) is not tuple
                or len(row)!=5 or type(row[0]) is not ref or any(type(pointer) is not ref for pointer in row[2:]) or row[1] is not session):
            raise ValueError('original_caller_panel_session_issuance_changed')
        # Exact ReferenceType only: no subclass __call__ or dead-reference
        # fallback can provide an epoch, generation or runtime.
        if any(type(pointer) is not ReferenceType for pointer in (row[0],*row[2:])):
            raise ValueError('original_caller_panel_session_reference_type')
        value,epoch,generation,runtime=row[0](),row[2](),row[3](),row[4]()
        if value is None or epoch is None or generation is None or runtime is None:
            raise ValueError('original_caller_panel_session_reference_retired')
    data=_read(value)
    if (_DISPATCH_ACTIVE.get() is not value or data['epoch'] is not epoch
            or data['generation'] is not generation or data['runtime'] is not runtime
            or data['stage']!='dispatching' or g._g_read(ticket,'epoch') is not epoch
            or not _reservation_pure(data)):
        raise ValueError('original_caller_panel_aggregate_namespace')
    with session_lock:
        if (type(session_lock) is not _RLOCK_TYPE or _LOCK is not session_lock
                or _CALLER_SESSIONS is not session_map or _CALLER_SESSION_PINS is not session_pins
                or type(session_map) is not dict or type(session_pins) is not dict
                or len(session_map)>4096 or len(session_pins)>4096
                or any(type(key) is not int for key in dict.keys(session_map))
                or any(type(key) is not int for key in dict.keys(session_pins))):
            raise ValueError('original_caller_panel_session_storage_changed')
        if (dict.get(_CALLER_SESSIONS,id(session)) is not row
                or dict.get(_CALLER_SESSION_PINS,id(session)) is not row
                or row[0]() is not value or row[2]() is not epoch
                or row[3]() is not generation or row[4]() is not runtime):
            raise ValueError('original_caller_panel_session_changed_before_binding')
    from .ordinary_generation_transition import bind_original_caller_panel_aggregate
    bind_original_caller_panel_aggregate(generation,ticket)
    current=_read(value)
    if (any(current[name] is not original for name,original in data.items())
            or not _reservation_pure(current)):
        raise ValueError('original_caller_panel_session_changed_during_binding')
    with session_lock:
        if (type(session_lock) is not _RLOCK_TYPE or _LOCK is not session_lock
                or _CALLER_SESSIONS is not session_map or _CALLER_SESSION_PINS is not session_pins
                or type(session_map) is not dict or type(session_pins) is not dict
                or len(session_map)>4096 or len(session_pins)>4096
                or any(type(key) is not int for key in dict.keys(session_map))
                or any(type(key) is not int for key in dict.keys(session_pins))):
            raise ValueError('original_caller_panel_session_storage_changed')
        if (dict.get(_CALLER_SESSIONS,id(session)) is not row
                or dict.get(_CALLER_SESSION_PINS,id(session)) is not row
                or row[0]() is not value or row[2]() is not epoch
                or row[3]() is not generation or row[4]() is not runtime):
            raise ValueError('original_caller_panel_session_changed_after_binding')
    return True


def original_caller_panel_fresh_accounting(ticket,fresh):
    from .ordinary_generation_transition import _record_field,_thaw_billing,_freeze_billing
    projection=g._g_read(ticket,'generation_projection')
    if projection is None:return fresh
    generation=_record_field(projection,'generation')
    if _record_field(generation,'kind') not in ('caller-panel-continuation','study-panel-continuation'):return fresh
    data=_read(_record_field(generation,'continuation'))
    if data['generation'] is not generation or g._g_read(ticket,'epoch') is not data['epoch']:
        raise ValueError('original_caller_panel_accounting_generation_changed')
    prior=_record_field(_record_field(generation,'predecessor'),'billing')
    contributors=[*_thaw_billing(prior[2]),*_thaw_billing(fresh[2])]
    identities=[]
    for contributor in contributors:
        for record in contributor['reported_attempts']:
            identity=record['attempt_id']
            if type(identity) is not str or identity in identities:
                raise ValueError('original_caller_panel_repeated_invoice')
            identities.append(identity)
    return prior[0] and fresh[0],fresh[1],_freeze_billing(contributors)


_CALLER_HISTORY = {}  # type: dict[tuple[int, str, str, int], tuple[object, ...]]
_CALLER_HISTORY_PINS = {}  # type: dict[tuple[int, str, str, int], tuple[object, ...]]




def _record_published_history(value,candidate,acknowledgement,gap,result):
    frame=sys._getframe(1)
    publisher=g._CALLER_PANEL_RETAINED_CUSTODY[6]
    if (not g._original_scalar_function_binding_current(publisher,None)
            or frame.f_code is not publisher[3] or frame.f_globals is not publisher[0]):
        raise ValueError('original_caller_panel_history_not_publisher')
    data=_read(value)
    if data['stage']!='acknowledged' or data['outcome'] is not candidate or data['result'] is not result:
        raise ValueError('original_caller_panel_history_not_adopted')
    binding=g._PANEL_LOOKUP_BINDING
    if not g._original_scalar_function_binding_current(binding,None):
        raise ValueError('original_caller_panel_history_writer_changed')
    selected=binding[2]('record_original_caller_panel_adoption')(candidate,acknowledgement,gap,result)
    if selected is None:return None
    generations=tuple(item for item in (data['prior_history'],selected) if item is not None)
    if _context_panel_family(data['reservation'].packet)=='study-panel-continuation':
        if not g._original_scalar_function_binding_current(g._CALLER_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_study_history_reader_changed')
        previous=g._CALLER_PANEL_LOOKUP_BINDING[2]('original_caller_panel_recorded_history')(result,data['prior'])
        scheduled=data['runtime_maps'][5]
        rounds=[original for obj,layout,original_fields in scheduled[9] if layout is not None
            for name,original in original_fields if name=='started']
        if (len(rounds)!=1 or type(rounds[0]) is not int or not 1<=rounds[0]<=2
                or rounds[0]>1 and not previous):
            raise ValueError('original_study_history_predecessor_unavailable')
        if previous:
            if (len(previous)>2 or previous[-1]!=data['prior_history']
                    or any(item[0]!=data['occurrence'] for item in previous)):
                raise ValueError('original_study_history_not_actual_predecessor')
            generations=(*previous,selected)
        if len(generations)>3 or len({item[1] for item in generations})!=len(generations):
            raise ValueError('original_study_history_generation_bound')
    # Historical closed DATA plus weak exact original outcome/result identities.
    # No runtime, owner, config, G epoch or source capability survives here.
    witness=g._native_result_witness(g._material_values(candidate))
    row=(ref(result),ref(candidate),data['occurrence'],witness,generations,ref(data['runtime']))
    if type(g) is not ModuleType:raise ValueError('original_caller_panel_G_module_changed')
    custody=g._CALLER_PANEL_METADATA_CUSTODY
    actual_maps=(_SCHEDULED,_SCHEDULED_PINS,_CALLER_SESSIONS,_CALLER_SESSION_PINS,_ISSUED,_HANDOFF_PINS,_CALLER_HISTORY,_CALLER_HISTORY_PINS,_RETAINED_RECEIPTS)
    if (type(custody) is not tuple or len(custody)!=7 or custody[0] is not _LOCK
            or type(custody[1]) is not tuple or len(custody[1])!=9
            or any(current is not original for current,original in zip(actual_maps,custody[1]))
            or any(type(mapping) is not dict for mapping in actual_maps)):
        raise ValueError('original_caller_panel_registry_binding_changed')
    if type(_LOCK) is not _RLOCK_TYPE:raise ValueError('original_caller_panel_lock_changed')
    with _LOCK:
        if len(_CALLER_HISTORY)>=4096:raise ValueError('original_caller_panel_history_bound')
        dict.__setitem__(_CALLER_HISTORY,(id(result),*data['occurrence']),row)
        dict.__setitem__(_CALLER_HISTORY_PINS,(id(result),*data['occurrence']),row)
    return None


def original_caller_panel_recorded_history(result,outcome):
    retained=(g._CALLER_PANEL_LOOKUP_BINDING[2]('original_caller_retained_DATA_snapshot') if g._original_scalar_function_binding_current(g._CALLER_PANEL_LOOKUP_BINDING,None) else (_ for _ in ()).throw(ValueError('original_caller_retained_helper_changed')))(result,None,outcome)
    if retained is not None:
        return ((tuple(retained['occurrence']),retained['prior_generation'],tuple(retained['prior_record_ids'])),)
    occurrence=tuple(g._g_read(outcome,name) for name in ('file','function','line'))
    if (type(occurrence[0]) is not str or type(occurrence[1]) is not str or type(occurrence[2]) is not int):
        return ()
    if type(g) is not ModuleType:raise ValueError('original_caller_panel_G_module_changed')
    custody=g._CALLER_PANEL_METADATA_CUSTODY
    actual_maps=(_SCHEDULED,_SCHEDULED_PINS,_CALLER_SESSIONS,_CALLER_SESSION_PINS,_ISSUED,_HANDOFF_PINS,_CALLER_HISTORY,_CALLER_HISTORY_PINS,_RETAINED_RECEIPTS)
    if (type(custody) is not tuple or len(custody)!=7 or custody[0] is not _LOCK
            or type(custody[1]) is not tuple or len(custody[1])!=9
            or any(current is not original for current,original in zip(actual_maps,custody[1]))
            or any(type(mapping) is not dict for mapping in actual_maps)):
        raise ValueError('original_caller_panel_registry_binding_changed')
    if type(_LOCK) is not _RLOCK_TYPE:raise ValueError('original_caller_panel_lock_changed')
    with _LOCK:
        if (type(_CALLER_HISTORY) is not dict or len(_CALLER_HISTORY)>4096
                or any(type(key) is not tuple or len(key)!=4 or type(key[0]) is not int
                    or type(key[1]) is not str or type(key[2]) is not str or type(key[3]) is not int
                    for key in dict.keys(_CALLER_HISTORY))):return ()
        row=dict.get(_CALLER_HISTORY,(id(result),*occurrence))
    if (type(row) is not tuple or len(row)!=6 or type(row[0]) is not ref or type(row[1]) is not ref
            or type(row[5]) is not ref or dict.get(_CALLER_HISTORY_PINS,(id(result),*occurrence)) is not row
            or row[0]() is not result or row[1]() is not outcome or type(row[3]) is not str
            or type(row[4]) is not tuple or len(row[4])>3):return ()
    if g._native_result_witness(g._material_values(outcome))!=row[3]:return ()
    return row[4]



def _retain_original_caller_DATA(value,candidate,acknowledgement,reason):
    """Original known post-ACK refusal retains DATA, never a live G result."""
    frame=sys._getframe(1)
    publisher=g._CALLER_PANEL_RETAINED_CUSTODY[6]
    if (not g._original_scalar_function_binding_current(publisher,None)
            or frame.f_code is not publisher[3] or frame.f_globals is not publisher[0]
            or frame.f_locals.get('value') is not value
            or frame.f_locals.get('candidate') is not candidate
            or frame.f_locals.get('acknowledgement') is not acknowledgement):
        raise ValueError('original_caller_retention_not_actual_publisher')
    if type(reason) is not str or reason not in (
            'reservation_source_changed_after_live_ack','owner_superseded_after_live_ack'):
        raise ValueError('original_caller_retention_unknown_refusal')
    data=_read(value)
    if (data['stage']!='processing' or _ACTIVE.get() is not value
            or not _reservation_pure(data)):return False
    ack=data['historical_ack']
    if (type(ack) is not tuple or len(ack)!=10 or ack[0] is not candidate
            or ack[3] is not acknowledgement or ack[1] is not g._ticket(candidate)
            or data['billing'][0] is not True):return False
    ticket,committed=ack[1:3]
    # Authenticate immutable historical commit custody/artifacts without
    # invoking a live completion reader or restoring any registry owner.
    historical_reader=g._CALLER_PANEL_RETAINED_CUSTODY[4][0]
    if not g._original_scalar_function_binding_current(historical_reader,None):
        raise ValueError('original_caller_retained_G_historical_reader_changed')
    current=historical_reader[2](committed)
    if (any(item is not original for item,original in zip(current,ack[9]))
            or g._g_read(g._g_read(committed,'pending'),'entry') is not acknowledgement
            or not g._same_material(candidate,ack[7])):return False
    from core.coverage.ordinary_commit import predecessor_admitted
    dependency={'descriptor':g._g_clone_data(ack[8]),'row_sha256':g._g_read(committed,'digest')}
    if not predecessor_admitted(dependency,current[0]):return False
    from .ordinary_generation_transition import _record_field
    sealed=_record_field(data['generation'],'predecessor')
    prior_material=_record_field(sealed,'material')
    prior=data['prior'];result=data['result'];occurrence=data['occurrence']
    if not g._same_material(prior,prior_material):return False
    # This bounded family retains the original unresolved model concern. It
    # never turns an old clean/tool claim into current source authority.
    prior_fields=g._material_values(prior)
    if prior_fields['status']!='suspicious':return False
    owner=g._g_read(ticket,'receipt').owner
    owner_data=g._reasoned_owner_data(owner)
    if owner_data is None:return False
    registry=data['registry'];registry_raw=_storage(registry,_REGISTRY_STORAGE,AssessmentOwners)
    if reason=='owner_superseded_after_live_ack':
        owners=dict.get(registry_raw,'current')
        if (type(owners) is not dict or len(owners)>65536
                or any(type(key) is not tuple or len(key)!=3 or type(key[0]) is not str
                    or type(key[1]) is not str or type(key[2]) is not int for key in dict.keys(owners))):return False
        newer=dict.get(owners,occurrence)
        newer_data=g._reasoned_owner_data(newer)
        if (newer is owner or newer_data is None or newer_data['registry'] is not registry
                or newer_data['config'] is not data['config'] or newer_data['occurrence']!=occurrence
                or newer_data['generation']<=owner_data['generation']):return False
    else:
        # Re-run the captured original refusal checker. A replaced live method
        # returning False, a retired reservation or a closed runtime is not a
        # known source-change grant.
        runtime_publish=g._CALLER_PANEL_RETAINED_CUSTODY[8]
        cls,function,code,namespace,defaults,keywords=runtime_publish
        class_namespace=type.__getattribute__(cls,'__dict__')
        if (any(type(name) is not str for name in class_namespace)
                or class_namespace.get('can_publish') is not function
                or type(function) is not FunctionType or function.__code__ is not code
                or function.__globals__ is not namespace or function.__defaults__ is not defaults
                or function.__kwdefaults__ is not keywords):
            raise ValueError('original_caller_retained_runtime_publisher_changed')
        if function(data['runtime'],data['reservation']):return False
        if not _reservation_pure(data):return False
    snapshot=g._reasoned_result_snapshot(result)
    if snapshot is None or [pointer for pointer,site in snapshot[2] if site==occurrence]!=[id(prior)]:return False
    history=data['prior_history']
    if type(history) is not tuple or len(history)!=3:return False
    # Fixed tuple includes original material and the original refused attempt;
    # all actual objects are revoked by existing runtime history/receipt cleanup.
    fixed=(ref(result),ref(prior),ref(data['config']),ref(data['runtime']),occurrence,
        prior_material,reason,history,data['billing'],ack,data['reservation'],
        data['runtime_maps'][4],snapshot[0],snapshot[1],_record_field(sealed,'ticket'),g._LAYOUTS[type(prior)])
    record=g._construct_g_record(_RETAINED_LAYOUT,{'fixed':fixed,'ready':False})
    witness=g._native_result_witness(prior_fields)
    row=(ref(result),ref(prior),occurrence,witness,
        ('original-caller-retained-DATA',record,fixed,False),ref(data['runtime']))
    with snapshot[0],_LOCK:
        if (not g._reasoned_result_current(result,snapshot)
                or not g._same_material(prior,prior_material) or _read(value)['historical_ack'] is not ack):return False
        key=(id(result),*occurrence)
        for mapping in (_CALLER_HISTORY,_CALLER_HISTORY_PINS):
            if (type(mapping) is not dict or len(mapping)>=4096 or any(type(k) is not tuple or len(k)!=4
                    or type(k[0]) is not int or type(k[1]) is not str or type(k[2]) is not str
                    or type(k[3]) is not int for k in dict.keys(mapping))):return False
        old=dict.get(_CALLER_HISTORY,key);old_pin=dict.get(_CALLER_HISTORY_PINS,key)
        dict.__setitem__(_CALLER_HISTORY,key,row)
        dict.__setitem__(_CALLER_HISTORY_PINS,key,row)
    payload={'schema_version':1,'role':'original-caller-retained-historical-DATA',
        'flags':{'authoritative':False,'native_sdk_attested':False,
            'current_source_authority':False,'mechanical_proof':False},
        'occurrence':list(occurrence),'reason':reason,
        'prior_generation':history[1],'prior_record_ids':list(history[2]),
        'fresh_known_spend_usd':data['billing'][1],
        'limitation':'Prior model concern retained as historical DATA after caller context or owner changed; no current source authority.'}
    writer=_RETAINED_EVENT_WRITER
    reader=g._CALLER_PANEL_RETAINED_CUSTODY[5]
    event={'action':'original_caller_retained_assessment','caller_retention':payload}
    expected=g._g_builtin_pin(event)
    from core.llm.budget_errors import LLMBudgetExceededError,LLMCallAdmissionRefused
    cleanup_protected_types=(LLMBudgetExceededError,LLMCallAdmissionRefused)
    cleanup_lock=_LOCK
    cleanup_histories=_CALLER_HISTORY
    cleanup_pins=_CALLER_HISTORY_PINS
    cleanup_receipts=_RETAINED_RECEIPTS
    cleanup_result_descriptor=_RESULT_STORAGE
    cleanup_result_type=_RESULT_TYPE
    cleanup_absent=_LAYOUT_ABSENT
    cleanup_get_storage=GetSetDescriptorType.__get__
    cleanup_get_class=type.__getattribute__
    # Exact original lock/map/type identities are authenticated before callbacks.
    cleanup_custody=g._CALLER_PANEL_METADATA_CUSTODY
    if (type(cleanup_custody) is not tuple or len(cleanup_custody)!=7
            or cleanup_custody[0] is not cleanup_lock
            or type(cleanup_custody[1]) is not tuple or len(cleanup_custody[1])!=9
            or cleanup_custody[1][6] is not cleanup_histories
            or cleanup_custody[1][7] is not cleanup_pins
            or cleanup_custody[1][8] is not cleanup_receipts):
        raise ValueError('original_caller_retained_cleanup_custody_changed')
    issued_row=None
    try:
        if (writer is not g._CALLER_PANEL_RETAINED_CUSTODY[3]
                or not g._original_scalar_function_binding_current(writer,(('expected_data_home',None),))
                or not g._original_scalar_function_binding_current(reader,None)):
            raise ValueError('original_caller_retention_event_definition_changed')
        writer[2](owner_data['out_dir'],event)
        if not g._original_scalar_function_binding_current(reader,None):
            raise ValueError('original_caller_retention_event_reader_changed')
        actual=reader[2](owner_data['out_dir'])
        if not any(type(entry) is dict and (not [_k for _k in list(dict.keys(entry)) if type(_k) is not str])
                and g._g_builtin_pin({name:item for name,item in dict.items(entry) if name!='integrity'})==expected
                for entry in actual):
            raise ValueError('original_caller_retention_event_not_durable')
        issued_row=(row[0],row[1],row[2],row[3],
            ('original-caller-retained-DATA',record,fixed,True),row[5])
        with snapshot[0],_LOCK:
            if (dict.get(_CALLER_HISTORY,key) is not row or dict.get(_CALLER_HISTORY_PINS,key) is not row
                    or not g._reasoned_result_current(result,snapshot)
                    or not g._same_material(prior,prior_material)
                    or not _reservation_pure(data) or _read(value)['historical_ack'] is not ack):
                raise ValueError('original_caller_retention_changed_before_issue')
            # A receipt is issued only by this original post-durable CAS.
            # Pending ready=True mutations cannot manufacture this transition.
            issued_receipt=(record,fixed,row,issued_row,ref(data['runtime']),key,expected)
            receipt_access=g._CALLER_PANEL_RETAINED_CUSTODY[7]
            if not g._original_scalar_function_binding_current(receipt_access[0],None):
                raise ValueError('original_caller_retained_receipt_definition_changed')
            function=receipt_access[0][2]
            if (function.__closure__ is not receipt_access[1]
                    or any(cell.cell_contents is not original for cell,original in zip(
                        receipt_access[1],receipt_access[2]))):
                raise ValueError('original_caller_retained_receipt_cells_changed')
            if (_RETAINED_RECEIPTS is not g._CALLER_PANEL_METADATA_CUSTODY[1][8]
                    or dict.get(_RETAINED_RECEIPTS,id(record)) is not None
                    or dict.get(_CALLER_HISTORY,key) is not row or dict.get(_CALLER_HISTORY_PINS,key) is not row):
                raise ValueError('original_caller_retention_changed_at_issue')
            result_raw=GetSetDescriptorType.__get__(_RESULT_STORAGE,result,_RESULT_TYPE)
            if (type(result_raw) is not dict or not (not [_k for _k in list(dict.keys(result_raw)) if type(_k) is not str])
                    or dict.get(result_raw,'_lock') is not fixed[12]
                    or dict.get(result_raw,'outcomes') is not fixed[13]):
                raise ValueError('original_caller_retention_slot_changed_at_issue')
            # Original C-layout/material comparison, without delegated readers.
            cls,field_names,mro,dictionary,slots,observed=fixed[15]
            if type.__getattribute__(cls,'__mro__') is not mro:raise ValueError('original_caller_retention_material_changed_at_issue')
            for base,name,original in observed:
                namespace=type.__getattribute__(base,'__dict__')
                if any(type(key) is not str for key in namespace) or namespace.get(name,_LAYOUT_ABSENT) is not original:raise ValueError('original_caller_retention_material_changed_at_issue')
            if type(prior) is not cls:raise ValueError('original_caller_retention_material_changed_at_issue')
            outcome_raw=GetSetDescriptorType.__get__(dictionary,prior,cls)
            if type(outcome_raw) is not dict or len(outcome_raw)>512 or not (not [_k for _k in list(dict.keys(outcome_raw)) if type(_k) is not str]):raise ValueError('original_caller_retention_material_changed_at_issue')
            if (dict.get(outcome_raw,'review_input_scope') is not fixed[5][1]
                    or dict.get(outcome_raw,'binary_publication_scope') is not fixed[5][2]
                    or dict.get(outcome_raw,'claim_refutations') is not fixed[5][3]):raise ValueError('original_caller_retention_material_changed_at_issue')
            checks=[]
            for name,pin in fixed[5][4]:
                actual=dict.get(outcome_raw,name,_LAYOUT_ABSENT)
                if type(actual) in (set,frozenset):
                    if len(actual)>256 or any(type(item) is not str for item in actual):raise ValueError('original_caller_retention_material_changed_at_issue')
                    actual=sorted(actual)
                checks.append((actual,pin))
            remaining=32768
            while checks:
                remaining-=1
                if remaining<0:raise ValueError('original_caller_retention_material_changed_at_issue')
                actual,pin=checks.pop();kind,original=pin
                if type(actual) is not kind:raise ValueError('original_caller_retention_material_changed_at_issue')
                if kind in (str,int,float,bool,type(None)):
                    if actual!=original:raise ValueError('original_caller_retention_material_changed_at_issue')
                elif kind in (tuple,list):
                    if len(actual)!=len(original):raise ValueError('original_caller_retention_material_changed_at_issue')
                    checks.extend(zip(actual,original))
                elif kind is dict:
                    if len(actual)!=len(original) or not (not [_k for _k in list(dict.keys(actual)) if type(_k) is not str]):raise ValueError('original_caller_retention_material_changed_at_issue')
                    checks.extend((dict.get(actual,name,_LAYOUT_ABSENT),child) for name,child in original)
                else:raise ValueError('original_caller_retention_material_changed_at_issue')
            # Exact prior remains the unique canonical object for its original occurrence.
            selected=0
            for item in fixed[13]:
                if type(item) is not cls:raise ValueError('original_caller_retention_material_changed_at_issue')
                item_raw=GetSetDescriptorType.__get__(dictionary,item,cls)
                if type(item_raw) is not dict or not (not [_k for _k in list(dict.keys(item_raw)) if type(_k) is not str]):raise ValueError('original_caller_retention_material_changed_at_issue')
                site=(dict.get(item_raw,'file'),dict.get(item_raw,'function'),dict.get(item_raw,'line'))
                if type(site[0]) is not str or type(site[1]) is not str or type(site[2]) is not int:raise ValueError('original_caller_retention_material_changed_at_issue')
                if site==fixed[4]:
                    if item is not prior:raise ValueError('original_caller_retention_material_changed_at_issue')
                    selected+=1
            if selected!=1:raise ValueError('original_caller_retention_material_changed_at_issue')
            MemberDescriptorType.__set__(_RETAINED_LAYOUT[4][1],record,True)
            dict.__setitem__(_CALLER_HISTORY,key,issued_row)
            dict.__setitem__(_CALLER_HISTORY_PINS,key,issued_row)
            # Publish the independent receipt only AFTER the original ready
            # transition and exact issued row are installed. Observing access's
            # return cannot turn an untransitioned pending row into issuance.
            function(record,issued_receipt)
            if (dict.get(_RETAINED_RECEIPTS,id(record)) is not issued_receipt
                    or dict.get(_CALLER_HISTORY,key) is not issued_row
                    or dict.get(_CALLER_HISTORY_PINS,key) is not issued_row):
                raise ValueError('original_caller_retention_changed_after_issue')
            if (GetSetDescriptorType.__get__(_RESULT_STORAGE,result,_RESULT_TYPE) is not result_raw
                    or dict.get(result_raw,'outcomes') is not fixed[13]
                    or MemberDescriptorType.__get__(_RETAINED_LAYOUT[4][0],record,_RetainedCallerData) is not fixed
                    or MemberDescriptorType.__get__(_RETAINED_LAYOUT[4][1],record,_RetainedCallerData) is not True):
                raise ValueError('original_caller_retention_changed_after_issue')
            # Original C-layout/material comparison, without delegated readers.
            cls,field_names,mro,dictionary,slots,observed=fixed[15]
            if type.__getattribute__(cls,'__mro__') is not mro:raise ValueError('original_caller_retention_material_changed_at_issue')
            for base,name,original in observed:
                namespace=type.__getattribute__(base,'__dict__')
                if any(type(key) is not str for key in namespace) or namespace.get(name,_LAYOUT_ABSENT) is not original:raise ValueError('original_caller_retention_material_changed_at_issue')
            if type(prior) is not cls:raise ValueError('original_caller_retention_material_changed_at_issue')
            outcome_raw=GetSetDescriptorType.__get__(dictionary,prior,cls)
            if type(outcome_raw) is not dict or len(outcome_raw)>512 or not (not [_k for _k in list(dict.keys(outcome_raw)) if type(_k) is not str]):raise ValueError('original_caller_retention_material_changed_at_issue')
            if (dict.get(outcome_raw,'review_input_scope') is not fixed[5][1]
                    or dict.get(outcome_raw,'binary_publication_scope') is not fixed[5][2]
                    or dict.get(outcome_raw,'claim_refutations') is not fixed[5][3]):raise ValueError('original_caller_retention_material_changed_at_issue')
            checks=[]
            for name,pin in fixed[5][4]:
                actual=dict.get(outcome_raw,name,_LAYOUT_ABSENT)
                if type(actual) in (set,frozenset):
                    if len(actual)>256 or any(type(item) is not str for item in actual):raise ValueError('original_caller_retention_material_changed_at_issue')
                    actual=sorted(actual)
                checks.append((actual,pin))
            remaining=32768
            while checks:
                remaining-=1
                if remaining<0:raise ValueError('original_caller_retention_material_changed_at_issue')
                actual,pin=checks.pop();kind,original=pin
                if type(actual) is not kind:raise ValueError('original_caller_retention_material_changed_at_issue')
                if kind in (str,int,float,bool,type(None)):
                    if actual!=original:raise ValueError('original_caller_retention_material_changed_at_issue')
                elif kind in (tuple,list):
                    if len(actual)!=len(original):raise ValueError('original_caller_retention_material_changed_at_issue')
                    checks.extend(zip(actual,original))
                elif kind is dict:
                    if len(actual)!=len(original) or not (not [_k for _k in list(dict.keys(actual)) if type(_k) is not str]):raise ValueError('original_caller_retention_material_changed_at_issue')
                    checks.extend((dict.get(actual,name,_LAYOUT_ABSENT),child) for name,child in original)
                else:raise ValueError('original_caller_retention_material_changed_at_issue')
            # Exact prior remains the unique canonical object for its original occurrence.
            selected=0
            for item in fixed[13]:
                if type(item) is not cls:raise ValueError('original_caller_retention_material_changed_at_issue')
                item_raw=GetSetDescriptorType.__get__(dictionary,item,cls)
                if type(item_raw) is not dict or not (not [_k for _k in list(dict.keys(item_raw)) if type(_k) is not str]):raise ValueError('original_caller_retention_material_changed_at_issue')
                site=(dict.get(item_raw,'file'),dict.get(item_raw,'function'),dict.get(item_raw,'line'))
                if type(site[0]) is not str or type(site[1]) is not str or type(site[2]) is not int:raise ValueError('original_caller_retention_material_changed_at_issue')
                if site==fixed[4]:
                    if item is not prior:raise ValueError('original_caller_retention_material_changed_at_issue')
                    selected+=1
            if selected!=1:raise ValueError('original_caller_retention_material_changed_at_issue')
    except BaseException as primary:
        removed=[]
        try:
            with snapshot[0],cleanup_lock:
                # Revoke from ORIGINAL receipt custody before considering live
                # aliases or history keys. Foreign colliding keys are never
                # passed to get/pop; C clear plus plain-key reinsertion is safe.
                receipt_rows=tuple(dict.items(cleanup_receipts))
                if any(type(identity) is not int for identity,_ in receipt_rows):
                    removed.extend(receipt_rows)
                    dict.clear(cleanup_receipts)
                    for identity,receipt in receipt_rows:
                        if (type(identity) is int and identity!=id(record)):
                            dict.__setitem__(cleanup_receipts,identity,receipt)
                else:
                    # This original producer owns the live record identity;
                    # even a replaced value at its exact key cannot strand it.
                    removed.append(dict.pop(cleanup_receipts,id(record),None))
                del receipt_rows
                malformed=False
                for mapping in (cleanup_histories,cleanup_pins):
                    if any(type(identity) is not tuple or len(identity)!=4
                            or type(identity[0]) is not int or type(identity[1]) is not str
                            or type(identity[2]) is not str or type(identity[3]) is not int
                            for identity in dict.keys(mapping)):
                        malformed=True
                        rows=tuple(dict.items(mapping))
                        removed.extend(rows)
                        dict.clear(mapping)
                        for identity,owned in rows:
                            if (type(identity) is tuple and len(identity)==4
                                    and type(identity[0]) is int and type(identity[1]) is str
                                    and type(identity[2]) is str and type(identity[3]) is int
                                    and owned is not row and owned is not issued_row):
                                dict.__setitem__(mapping,identity,owned)
                        del rows
                # Both original maps now have only primitive keys. Restore the
                # old history only if the exact owned row and original canonical
                # slot/material survived. A newer row/slot always wins.
                owned_row=dict.get(cleanup_histories,key)
                owned_pin=dict.get(cleanup_pins,key)
                restore=(not malformed and (owned_row is row or (issued_row is not None and owned_row is issued_row))
                    and owned_pin is owned_row)
                if restore:
                    try:
                        result_raw=cleanup_get_storage(cleanup_result_descriptor,result,cleanup_result_type)
                        if (type(result_raw) is not dict
                                or not (not [_k for _k in list(dict.keys(result_raw)) if type(_k) is not str])
                                or dict.get(result_raw,'_lock') is not fixed[12]
                                or dict.get(result_raw,'outcomes') is not fixed[13]):
                            raise ValueError('original_caller_retention_cleanup_slot_changed')
                        # Original C-layout/material comparison, without delegated readers.
                        cls,field_names,mro,dictionary,slots,observed=fixed[15]
                        if cleanup_get_class(cls,'__mro__') is not mro:raise ValueError('original_caller_retention_cleanup_material_changed')
                        for base,name,original in observed:
                            namespace=cleanup_get_class(base,'__dict__')
                            if any(type(key) is not str for key in namespace) or namespace.get(name,cleanup_absent) is not original:raise ValueError('original_caller_retention_cleanup_material_changed')
                        if type(prior) is not cls:raise ValueError('original_caller_retention_cleanup_material_changed')
                        outcome_raw=cleanup_get_storage(dictionary,prior,cls)
                        if type(outcome_raw) is not dict or len(outcome_raw)>512 or not (not [_k for _k in list(dict.keys(outcome_raw)) if type(_k) is not str]):raise ValueError('original_caller_retention_cleanup_material_changed')
                        if (dict.get(outcome_raw,'review_input_scope') is not fixed[5][1]
                                or dict.get(outcome_raw,'binary_publication_scope') is not fixed[5][2]
                                or dict.get(outcome_raw,'claim_refutations') is not fixed[5][3]):raise ValueError('original_caller_retention_cleanup_material_changed')
                        checks=[]
                        for name,pin in fixed[5][4]:
                            actual=dict.get(outcome_raw,name,cleanup_absent)
                            if type(actual) in (set,frozenset):
                                if len(actual)>256 or any(type(item) is not str for item in actual):raise ValueError('original_caller_retention_cleanup_material_changed')
                                actual=sorted(actual)
                            checks.append((actual,pin))
                        remaining=32768
                        while checks:
                            remaining-=1
                            if remaining<0:raise ValueError('original_caller_retention_cleanup_material_changed')
                            actual,pin=checks.pop();kind,original=pin
                            if type(actual) is not kind:raise ValueError('original_caller_retention_cleanup_material_changed')
                            if kind in (str,int,float,bool,type(None)):
                                if actual!=original:raise ValueError('original_caller_retention_cleanup_material_changed')
                            elif kind in (tuple,list):
                                if len(actual)!=len(original):raise ValueError('original_caller_retention_cleanup_material_changed')
                                checks.extend(zip(actual,original))
                            elif kind is dict:
                                if len(actual)!=len(original) or not (not [_k for _k in list(dict.keys(actual)) if type(_k) is not str]):raise ValueError('original_caller_retention_cleanup_material_changed')
                                checks.extend((dict.get(actual,name,cleanup_absent),child) for name,child in original)
                            else:raise ValueError('original_caller_retention_cleanup_material_changed')
                        # Exact prior remains the unique canonical object for its original occurrence.
                        selected=0
                        for item in fixed[13]:
                            if type(item) is not cls:raise ValueError('original_caller_retention_cleanup_material_changed')
                            item_raw=cleanup_get_storage(dictionary,item,cls)
                            if type(item_raw) is not dict or not (not [_k for _k in list(dict.keys(item_raw)) if type(_k) is not str]):raise ValueError('original_caller_retention_cleanup_material_changed')
                            site=(dict.get(item_raw,'file'),dict.get(item_raw,'function'),dict.get(item_raw,'line'))
                            if type(site[0]) is not str or type(site[1]) is not str or type(site[2]) is not int:raise ValueError('original_caller_retention_cleanup_material_changed')
                            if site==fixed[4]:
                                if item is not prior:raise ValueError('original_caller_retention_cleanup_material_changed')
                                selected+=1
                        if selected!=1:raise ValueError('original_caller_retention_cleanup_material_changed')
                    except ValueError:
                        restore=False
                if restore:
                    if old is None:removed.append(dict.pop(cleanup_histories,key,None))
                    else:dict.__setitem__(cleanup_histories,key,old)
                    if old_pin is None:removed.append(dict.pop(cleanup_pins,key,None))
                    else:dict.__setitem__(cleanup_pins,key,old_pin)
                else:
                    if owned_row is row or (issued_row is not None and owned_row is issued_row):
                        removed.append(dict.pop(cleanup_histories,key,None))
                    if owned_pin is row or (issued_row is not None and owned_pin is issued_row):
                        removed.append(dict.pop(cleanup_pins,key,None))
        except BaseException as cleanup:
            # Same ordinary/protected precedence as original g._cleanup, without
            # retrieving or invoking a possibly replaced cleanup helper.
            if ((not isinstance(cleanup,Exception) or isinstance(cleanup,cleanup_protected_types))
                    and isinstance(primary,Exception) and not isinstance(primary,cleanup_protected_types)):
                raise
            try:BaseException.add_note(primary,'Original retained DATA cleanup failure: '+type(cleanup).__name__)
            except BaseException:pass
        finally:
            # Strong removed objects are released only after semantic locks exit.
            removed.clear()
        raise
    finally:
        del old,old_pin

    return True


def original_caller_retained_DATA_snapshot(result,config,outcome):
    """Closed historical DATA from independently issued exact original families."""
    study=_original_study_failure_bound('original_study_failure_snapshot')[2](result,config,outcome)
    if study is not None:return study
    retained_custody=g._CALLER_PANEL_RETAINED_CUSTODY
    if (type(retained_custody) is not tuple or len(retained_custody)!=9
            or retained_custody[0] is not globals() or retained_custody[1] is not _RetainedCallerData
            or retained_custody[2] is not _RETAINED_LAYOUT):return None
    fields=g._material_values(outcome)
    occurrence=tuple(fields[name] for name in ('file','function','line'))
    if (type(occurrence[0]) is not str or type(occurrence[1]) is not str
            or type(occurrence[2]) is not int):return None
    custody=g._CALLER_PANEL_METADATA_CUSTODY
    if (type(custody) is not tuple or len(custody)!=7
            or _LOCK is not custody[0] or _CALLER_HISTORY is not custody[1][6]
            or _CALLER_HISTORY_PINS is not custody[1][7]
            or _RETAINED_RECEIPTS is not custody[1][8]):return None
    key=(id(result),*occurrence)
    with _LOCK:
        for mapping in (_CALLER_HISTORY,_CALLER_HISTORY_PINS):
            if (type(mapping) is not dict or len(mapping)>4096
                    or any(type(k) is not tuple or len(k)!=4 or type(k[0]) is not int
                        or type(k[1]) is not str or type(k[2]) is not str or type(k[3]) is not int
                        for k in dict.keys(mapping))):return None
        row=dict.get(_CALLER_HISTORY,key)
        if dict.get(_CALLER_HISTORY_PINS,key) is not row:return None
    if (type(row) is not tuple or len(row)!=6 or type(row[0]) is not ref
            or type(row[1]) is not ref or row[0]() is not result or row[1]() is not outcome
            or type(row[4]) is not tuple or len(row[4])!=4 or row[4][3] is not True
            or type(row[4][0]) is not str or row[4][0]!='original-caller-retained-DATA'
            or type(row[4][1]) is not _RetainedCallerData):return None
    receipt_access=retained_custody[7]
    if not g._original_scalar_function_binding_current(receipt_access[0],None):return None
    function=receipt_access[0][2]
    if (function.__closure__ is not receipt_access[1]
            or any(cell.cell_contents is not original for cell,original in zip(
                receipt_access[1],receipt_access[2]))):return None
    with _LOCK:
        receipt=function(row[4][1],None)
    if (type(receipt) is not tuple or len(receipt)!=7
            or receipt[0] is not row[4][1] or receipt[3] is not row
            or type(receipt[4]) is not ref or receipt[4]() is None
            or receipt[5]!=key):return None
    retained_fields=g._read_g_fields(row[4][1],_RETAINED_LAYOUT)
    if retained_fields['ready'] is not True:return None
    fixed=retained_fields['fixed']
    if (fixed is not receipt[1] or fixed is not row[4][2] or type(fixed) is not tuple or len(fixed)!=16
            or any(type(fixed[i]) is not ref for i in range(4))
            or fixed[0]() is not result or fixed[1]() is not outcome or fixed[3]() is not receipt[4]()
            or (config is not None and fixed[2]() is not config)
            or type(fixed[4]) is not tuple or len(fixed[4])!=3
            or type(fixed[4][0]) is not str or type(fixed[4][1]) is not str or type(fixed[4][2]) is not int
            or fixed[4]!=occurrence or g._ticket(outcome) is not fixed[14] or type(fixed[6]) is not str
            or fixed[6] not in ('reservation_source_changed_after_live_ack','owner_superseded_after_live_ack')
            or not g._same_material(outcome,fixed[5])):return None
    snapshot=g._reasoned_result_snapshot(result)
    if (snapshot is None or snapshot[0] is not fixed[12] or snapshot[1] is not fixed[13]
            or [pointer for pointer,site in snapshot[2] if site==occurrence]!=[id(outcome)]):return None
    history=fixed[7]
    billing=fixed[8]
    if (type(history) is not tuple or len(history)!=3 or type(billing) is not tuple
            or len(billing)!=3 or billing[0] is not True):return None
    payload={'schema_version':1,'role':'original-caller-retained-historical-DATA',
        'flags':{'authoritative':False,'native_sdk_attested':False,
            'current_source_authority':False,'mechanical_proof':False},
        'occurrence':list(occurrence),'reason':fixed[6],
        'prior_generation':history[1],'prior_record_ids':list(history[2]),
        'fresh_known_spend_usd':billing[1],
        'limitation':'Prior model concern retained as historical DATA after caller context or owner changed; no current source authority.'}
    g._g_builtin_pin(payload)
    with snapshot[0],_LOCK:
        if (_RETAINED_RECEIPTS is not custody[1][8]
                or _CALLER_HISTORY is not custody[1][6] or _CALLER_HISTORY_PINS is not custody[1][7]
                or dict.get(_RETAINED_RECEIPTS,id(row[4][1])) is not receipt
                or dict.get(_CALLER_HISTORY,key) is not row or dict.get(_CALLER_HISTORY_PINS,key) is not row
                or not g._reasoned_result_current(result,snapshot)
                or not g._same_material(outcome,fixed[5])
                or g._read_g_fields(row[4][1],_RETAINED_LAYOUT)['fixed'] is not fixed):return None
        # No delegated currentness checker follows this original C/pure DATA
        # repeat; a last-return observer cannot substitute another prior/row.
        for mapping in (_CALLER_HISTORY,_CALLER_HISTORY_PINS):
            if (type(mapping) is not dict or any(type(k) is not tuple or len(k)!=4
                    or type(k[0]) is not int or type(k[1]) is not str or type(k[2]) is not str
                    or type(k[3]) is not int for k in dict.keys(mapping))):return None
        if (_RETAINED_RECEIPTS is not custody[1][8]
                or _CALLER_HISTORY is not custody[1][6] or _CALLER_HISTORY_PINS is not custody[1][7]
                or dict.get(_RETAINED_RECEIPTS,id(row[4][1])) is not receipt
                or dict.get(_CALLER_HISTORY,key) is not row or dict.get(_CALLER_HISTORY_PINS,key) is not row
                or MemberDescriptorType.__get__(_RETAINED_LAYOUT[4][0],row[4][1],_RetainedCallerData) is not fixed
                or MemberDescriptorType.__get__(_RETAINED_LAYOUT[4][1],row[4][1],_RetainedCallerData) is not True):return None
        raw=GetSetDescriptorType.__get__(_RESULT_STORAGE,result,_RESULT_TYPE)
        if (type(raw) is not dict or not (not [_k for _k in list(dict.keys(raw)) if type(_k) is not str])
                or dict.get(raw,'_lock') is not fixed[12] or dict.get(raw,'outcomes') is not fixed[13]
                or tuple(id(item) for item in fixed[13])!=tuple(pointer for pointer,_ in snapshot[2])):return None
        # Original C-layout/material comparison, without delegated readers.
        cls,field_names,mro,dictionary,slots,observed=fixed[15]
        if type.__getattribute__(cls,'__mro__') is not mro:return None
        for base,name,original in observed:
            namespace=type.__getattribute__(base,'__dict__')
            if any(type(key) is not str for key in namespace) or namespace.get(name,_LAYOUT_ABSENT) is not original:return None
        if type(outcome) is not cls:return None
        outcome_raw=GetSetDescriptorType.__get__(dictionary,outcome,cls)
        if type(outcome_raw) is not dict or len(outcome_raw)>512 or not (not [_k for _k in list(dict.keys(outcome_raw)) if type(_k) is not str]):return None
        if (dict.get(outcome_raw,'review_input_scope') is not fixed[5][1]
                or dict.get(outcome_raw,'binary_publication_scope') is not fixed[5][2]
                or dict.get(outcome_raw,'claim_refutations') is not fixed[5][3]):return None
        checks=[]
        for name,pin in fixed[5][4]:
            actual=dict.get(outcome_raw,name,_LAYOUT_ABSENT)
            if type(actual) in (set,frozenset):
                if len(actual)>256 or any(type(item) is not str for item in actual):return None
                actual=sorted(actual)
            checks.append((actual,pin))
        remaining=32768
        while checks:
            remaining-=1
            if remaining<0:return None
            actual,pin=checks.pop();kind,original=pin
            if type(actual) is not kind:return None
            if kind in (str,int,float,bool,type(None)):
                if actual!=original:return None
            elif kind in (tuple,list):
                if len(actual)!=len(original):return None
                checks.extend(zip(actual,original))
            elif kind is dict:
                if len(actual)!=len(original) or not (not [_k for _k in list(dict.keys(actual)) if type(_k) is not str]):return None
                checks.extend((dict.get(actual,name,_LAYOUT_ABSENT),child) for name,child in original)
            else:return None
        # Exact prior remains the unique canonical object for its original occurrence.
        selected=0
        for item in fixed[13]:
            if type(item) is not cls:return None
            item_raw=GetSetDescriptorType.__get__(dictionary,item,cls)
            if type(item_raw) is not dict or not (not [_k for _k in list(dict.keys(item_raw)) if type(_k) is not str]):return None
            site=(dict.get(item_raw,'file'),dict.get(item_raw,'function'),dict.get(item_raw,'line'))
            if type(site[0]) is not str or type(site[1]) is not str or type(site[2]) is not int:return None
            if site==fixed[4]:
                if item is not outcome:return None
                selected+=1
        if selected!=1:return None
        if (_RETAINED_RECEIPTS is not custody[1][8]
                or _CALLER_HISTORY is not custody[1][6] or _CALLER_HISTORY_PINS is not custody[1][7]
                or dict.get(_RETAINED_RECEIPTS,id(row[4][1])) is not receipt
                or dict.get(_CALLER_HISTORY,key) is not row or dict.get(_CALLER_HISTORY_PINS,key) is not row
                or MemberDescriptorType.__get__(_RETAINED_LAYOUT[4][0],row[4][1],_RetainedCallerData) is not fixed
                or MemberDescriptorType.__get__(_RETAINED_LAYOUT[4][1],row[4][1],_RetainedCallerData) is not True
                or dict.get(raw,'outcomes') is not fixed[13]
                or tuple(id(item) for item in fixed[13])!=tuple(pointer for pointer,_ in snapshot[2])):return None
    return payload


def original_caller_retained_DATA_current(result,config,outcome):
    if config is None:return False
    return (g._CALLER_PANEL_LOOKUP_BINDING[2]('original_caller_retained_DATA_snapshot') if g._original_scalar_function_binding_current(g._CALLER_PANEL_LOOKUP_BINDING,None) else (_ for _ in ()).throw(ValueError('original_caller_retained_helper_changed')))(result,config,outcome) is not None



def _define_original_caller_processing_driver():
    import contextlib
    from contextvars import ContextVar
    from types import GeneratorType
    from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
    cls = _MainProcessing
    namespace = globals()
    original_g = g
    gate = g.require_original_completion_or_publication
    reader = _read
    snapshot_reader = original_caller_retained_DATA_snapshot
    receipt_reader = _original_retained_receipt_access
    family_reader = _context_panel_family
    main_reader = _original_driver_main
    from . import original_panel_handoff as invoice_panel
    invoice_capture = invoice_panel.capture_original_member_return
    g_namespace = ModuleType.__getattribute__(g, '__dict__')
    field_reader = g._read_g_fields
    binding_reader = g._original_scalar_function_binding_current
    history, history_pins, retained_receipts = _CALLER_HISTORY, _CALLER_HISTORY_PINS, _RETAINED_RECEIPTS
    retained_class, retained_layout = _RetainedCallerData, _RETAINED_LAYOUT
    active_variable, epoch_variable = _ACTIVE, g._EPOCH
    active_slot = type.__getattribute__(g._Processor, '__dict__')['active']
    processor_type = g._Processor
    getframe = sys._getframe
    traceback_get = BaseException.__traceback__.__get__
    cause_get = BaseException.__cause__.__get__
    add_note = BaseException.add_note
    set_slot = MemberDescriptorType.__set__
    get_slot = MemberDescriptorType.__get__
    get_dictionary = GetSetDescriptorType.__get__
    set_variable = ContextVar.set
    reset = ContextVar.reset
    original_lock, issued, pins = _LOCK, _ISSUED, _HANDOFF_PINS
    stage_index = _LAYOUT[1].index('stage')
    class_mro = type.__getattribute__(cls, '__mro__')
    class_items = tuple(type.__getattribute__(cls, '__dict__').items())
    methods = tuple(type.__getattribute__(cls, '__dict__')[name]
                    for name in ('__init__', '__enter__', '__exit__'))
    def profile(function):
        return (function, function.__code__, function.__globals__, function.__defaults__,
            function.__kwdefaults__, function.__closure__,
            tuple(cell.cell_contents for cell in function.__closure__ or ()))
    profiles = tuple(profile(function) for function in (*methods, reader, gate, snapshot_reader, receipt_reader, family_reader, main_reader, field_reader, binding_reader))
    invoice_capture_profile = profile(invoice_capture)
    context_class = contextlib._GeneratorContextManager
    context_metaclass = type(context_class)
    context_dictionary = next(type.__getattribute__(base, '__dict__').get('__dict__')
        for base in type.__getattribute__(context_class, '__mro__')
        if type(type.__getattribute__(base, '__dict__').get('__dict__')) is GetSetDescriptorType)
    context_mro = type.__getattribute__(context_class, '__mro__')
    context_slots = tuple((base, name, name in type.__getattribute__(base, '__dict__'),
        type.__getattribute__(base, '__dict__').get(name))
        for base in context_mro for name in ('__new__','__init__','__enter__','__exit__'))
    context_profiles = tuple(profile(getattr(context_class, name))
        for name in ('__init__', '__enter__', '__exit__'))
    public_type, private_type = _PolicyPublicSourceFailure, _PolicyRequiredSourceFailure
    original_modules = sys.modules
    sys_namespace = ModuleType.__getattribute__(sys, '__dict__')
    primary_module = dict.get(original_modules, 'core.audit.primary_review_input')
    primary_namespace = ModuleType.__getattribute__(primary_module, '__dict__')
    failure_module = dict.get(original_modules, 'core.audit.original_study_failure_data')
    failure_namespace = ModuleType.__getattribute__(failure_module, '__dict__')
    exception_new, exception_init = BaseException.__new__, BaseException.__init__
    def current(binding):
        function, code, owner, defaults, keywords, cells, values = binding
        return (type(function) is FunctionType and function.__code__ is code
            and function.__globals__ is owner and function.__defaults__ is defaults
            and function.__kwdefaults__ is keywords and function.__closure__ is cells
            and (cells is None or (len(cells) == len(values)
                and all(cell.cell_contents is value for cell, value in zip(cells, values)))))
    def operational():
        if (any(type(key) is not str for key in namespace)
                or any(type(key) is not str for key in g_namespace)
                or not current(profiles[8])):
            return False
        try:
            main_reader()
        except ValueError:
            return False
        return (dict.get(namespace, 'g') is original_g
            and dict.get(namespace, 'original_caller_driver_operational_current') is operational
            and dict.get(namespace, '_read') is reader
            and dict.get(namespace, '_context_panel_family') is family_reader
            and dict.get(namespace, '_original_driver_main') is main_reader
            and dict.get(g_namespace, '_read_g_fields') is field_reader
            and dict.get(g_namespace, '_original_scalar_function_binding_current') is binding_reader
            and all(current(profiles[index]) for index in (3,7,8,9,10)))
    operational_profile = profile(operational)
    def protected(error):
        return not isinstance(error, Exception) or isinstance(error, (LLMBudgetExceededError, LLMCallAdmissionRefused))
    def note(primary):
        try:
            add_note(primary, 'Original caller driver cleanup failed')
        except BaseException:
            pass
    def retained_data(data, prior, config, result, runtime):
        # Existing separately issued historical DATA is not a live-G grant.
        occurrence = data['occurrence']
        if (type(occurrence) is not tuple or len(occurrence) != 3
                or type(occurrence[0]) is not str or type(occurrence[1]) is not str
                or type(occurrence[2]) is not int):
            return False
        key = (id(result), *occurrence)
        with original_lock:
            for mapping in (history, history_pins):
                if (type(mapping) is not dict or len(mapping) > 4096 or any(type(item) is not tuple or len(item) != 4
                        or type(item[0]) is not int or type(item[1]) is not str
                        or type(item[2]) is not str or type(item[3]) is not int for item in mapping)):
                    return False
            if len(retained_receipts) > 4096 or any(type(item) is not int for item in retained_receipts):
                return False
            row = dict.get(history, key)
            if (dict.get(history_pins, key) is not row or type(row) is not tuple or len(row) != 6
                    or type(row[4]) is not tuple or len(row[4]) != 4
                    or type(row[4][0]) is not str or row[4][0] != 'original-caller-retained-DATA'
                    or row[4][3] is not True or type(row[4][1]) is not retained_class):
                return False
            record, fixed = row[4][1:3]
            if (type(fixed) is not tuple or len(fixed) != 16
                    or any(type(pointer) is not ReferenceType for pointer in fixed[:4])
                    or any(pointer() is not expected for pointer, expected in zip(
                        fixed[:4], (result, prior, config, runtime)))
                    or fixed[10] is not data['reservation']
                    or fixed[11] is not data['runtime_maps'][4]
                    or get_slot(retained_layout[4][0], record, retained_class) is not fixed):
                return False
        if not current(profiles[6]):
            raise ValueError('original_caller_driver_receipt_reader_changed')
        receipt = receipt_reader(record, None)
        if (type(receipt) is not tuple or len(receipt) != 7
                or receipt[0] is not record or receipt[1] is not fixed or receipt[3] is not row):
            return False
        if not current(profiles[5]):
            raise ValueError('original_caller_driver_snapshot_reader_changed')
        payload = snapshot_reader(result, config, prior)
        if (type(payload) is not dict or any(type(key) is not str for key in payload)
                or type(dict.get(payload, 'role')) is not str
                or dict.get(payload, 'role') != 'original-caller-retained-historical-DATA'
                or not current(profiles[5]) or not current(profiles[6])):
            return False
        with original_lock:
            for mapping in (history, history_pins):
                if len(mapping) > 4096 or any(type(item) is not tuple or len(item) != 4
                        or type(item[0]) is not int or type(item[1]) is not str
                        or type(item[2]) is not str or type(item[3]) is not int for item in mapping):
                    return False
            if len(retained_receipts) > 4096 or any(type(item) is not int for item in retained_receipts):
                return False
            return (dict.get(history, key) is row and dict.get(history_pins, key) is row
                and dict.get(retained_receipts, id(record)) is receipt
                and get_slot(retained_layout[4][0], record, retained_class) is fixed)
    def driver(value, outcome):
        # No global entry registry: this SAME actual generator frame owns its lifetime.
        driver_frame = getframe()
        context_frame = driver_frame.f_back
        main_frame = context_frame.f_back
        if not current(profiles[8]):
            raise ValueError('original_caller_driver_main_changed')
        main_original, _consumer_original = main_reader()
        main_code, main_globals = main_original[1:3]
        if (context_frame.f_code is not context_profiles[1][1]
                or context_frame.f_globals is not context_profiles[1][2]
                or main_frame is None or main_frame.f_code is not main_code
                or main_frame.f_globals is not main_globals):
            raise ValueError('original_caller_driver_not_original_main')
        manager = context_frame.f_locals.get('self')
        if type(manager) is not context_class:
            raise ValueError('original_caller_driver_not_actual_generator')
        manager_raw = get_dictionary(context_dictionary, manager, context_class)
        if type(manager_raw) is not dict or any(type(key) is not str for key in manager_raw):
            raise ValueError('original_caller_driver_not_actual_generator')
        generator = dict.get(manager_raw, 'gen')
        if type(generator) is not GeneratorType or generator.gi_frame is not driver_frame:
            raise ValueError('original_caller_driver_not_actual_generator')
        class_namespace = type.__getattribute__(cls, '__dict__')
        if (type(cls) is not type or type.__getattribute__(cls, '__mro__') is not class_mro
                or len(class_namespace) != len(class_items)
                or any(type(name) is not str for name in class_namespace)
                or any(class_namespace.get(name) is not value for name, value in class_items)
                or not current(profiles[0])):
            raise ValueError('original_caller_driver_constructor_changed')
        processing = cls(value, outcome)
        driver_state = [None, None, set_variable, profiles[3], operational_profile, original_g, profiles[7], profiles[9], profiles[10]]
        primary = None
        prior = config = result = runtime = data = None
        _caller_private_error = _caller_public_error = None
        refusal = None
        try:
            if value is None:
                yield None
                return
            if not operational():
                raise ValueError('original_caller_driver_reader_changed')
            try:
                if (not current(profiles[1]) or type.__getattribute__(cls, '__dict__').get('__enter__') is not methods[1]):
                    raise ValueError('original_caller_driver_enter_changed')
                methods[1](processing, driver_frame, driver_state)
            except ValueError as entry_error:
                terminal = traceback_get(entry_error)
                while terminal is not None and terminal.tb_next is not None:
                    terminal = terminal.tb_next
                if (type(entry_error) is not ValueError or terminal is None
                        or terminal.tb_frame.f_code is not profiles[1][1]
                        or terminal.tb_frame.f_globals is not profiles[1][2]
                        or terminal.tb_frame.f_locals.get('self') is not processing
                        or type(entry_error.args) is not tuple or len(entry_error.args) != 1
                        or type(entry_error.args[0]) is not str
                        or entry_error.args[0] != 'original_caller_panel_main_return_changed'):
                    raise
                refusal = entry_error
            data = driver_state[1]
            if (type(data) is not dict or any(type(key) is not str for key in data)):
                raise ValueError('original_caller_driver_entry_data_missing')
            prior, config, result, runtime = (data[name] for name in ('prior', 'config', 'result', 'runtime'))
            main = main_frame.f_locals
            if (main.get('caller_fees_booked') is not True
                    or any(main.get(name) is not data[field] for name, field in (
                        ('config','config'), ('result','result'), ('knowledge_runtime','runtime'),
                        ('knowledge_reservation','reservation'), ('prior_outcome','prior'),
                        ('gap','gap'), ('ctx','context')))):
                raise ValueError('original_caller_driver_main_changed')
            if not operational():
                raise ValueError('original_caller_driver_operational_alias_changed')
            # Freeze the already-authenticated family BEFORE yielding callbacks.
            family = family_reader(data['reservation'].packet)
            if refusal is None:
                try:
                    yield value
                except BaseException as body_error:
                    primary = body_error
                    try:
                        if (not operational() or not current(profiles[2]) or type.__getattribute__(cls, '__dict__').get('__exit__') is not methods[2]):
                            raise ValueError('original_caller_driver_exit_changed')
                        methods[2](processing, type(body_error), body_error, traceback_get(body_error),
                            _driver_frame=driver_frame, _driver_state=driver_state)
                    except BaseException as exit_error:
                        if protected(exit_error) and not protected(body_error):
                            primary = exit_error
                            raise
                        note(body_error)
                    raise
                else:
                    if (not operational() or not current(profiles[2]) or type.__getattribute__(cls, '__dict__').get('__exit__') is not methods[2]):
                        refusal = ValueError('original_caller_driver_exit_changed')
                    else:
                        try:
                            methods[2](processing, None, None, None,
                                _driver_frame=driver_frame, _driver_state=driver_state)
                        except ValueError as exit_error:
                            terminal = traceback_get(exit_error)
                            while terminal is not None and terminal.tb_next is not None:
                                terminal = terminal.tb_next
                            original_read_refusal = (terminal is not None
                                and terminal.tb_frame.f_code is profiles[3][1]
                                and terminal.tb_frame.f_globals is profiles[3][2]
                                and terminal.tb_frame.f_locals.get('value') is value)
                            if type(exit_error) is not ValueError or (not original_read_refusal and operational()):
                                raise
                            refusal = exit_error
            if type(family) is not str or family != 'caller-panel-continuation':
                # Existing study policy/failure transport remains its own family.
                if refusal is not None:
                    raise refusal
                return
            # An optional caller decline is not itself fatal: the ORIGINAL gate decides.
            with original_lock:
                keys_ok = (len(pins) <= 4096 and len(issued) <= 4096
                    and all(type(key) is int for key in dict.keys(pins))
                    and all(type(key) is int for key in dict.keys(issued)))
                row = dict.get(pins, id(value)) if keys_ok else None
                acknowledged = (type(row) is tuple and len(row) == 2
                    and type(row[0]) is ReferenceType and row[0]() is value
                    and type(row[1]) is tuple and stage_index < len(row[1])
                    and type(row[1][stage_index]) is str and row[1][stage_index] == 'acknowledged'
                    and dict.get(issued, id(value)) is row)
            if not keys_ok and refusal is None:
                refusal = ValueError('original_caller_driver_handoff_keys_changed')
            historical = (refusal is None and not acknowledged and operational()
                and retained_data(data, prior, config, result, runtime))
            if refusal is not None or (not acknowledged and not historical):
                if (not current(profiles[4])
                        or dict.get(profiles[4][2], 'require_original_completion_or_publication') is not gate
                        or any(type(key) is not str for key in sys_namespace)
                        or dict.get(sys_namespace, 'modules') is not original_modules
                        or any(type(key) is not str for key in original_modules)
                        or dict.get(original_modules, 'core.audit.primary_review_input') is not primary_module
                        or type(primary_module) is not ModuleType
                        or ModuleType.__getattribute__(primary_module, '__dict__') is not primary_namespace
                        or any(type(key) is not str for key in primary_namespace)
                        or dict.get(primary_namespace, 'SourceFoundationUnavailable') is not public_type
                        or dict.get(original_modules, 'core.audit.original_study_failure_data') is not failure_module
                        or type(failure_module) is not ModuleType
                        or ModuleType.__getattribute__(failure_module, '__dict__') is not failure_namespace
                        or any(type(key) is not str for key in failure_namespace)
                        or dict.get(failure_namespace, '_RequiredStudySourceFailure') is not private_type):
                    raise ValueError('original_caller_driver_completion_changed')
                try:
                    gate(prior)
                except public_type as public_error:
                    terminal = traceback_get(public_error)
                    while terminal is not None and terminal.tb_next is not None:
                        terminal = terminal.tb_next
                    if (type(public_error) is not public_type or terminal is None
                            or terminal.tb_frame.f_code is not profiles[4][1]
                            or terminal.tb_frame.f_globals is not profiles[4][2]
                            or terminal.tb_frame.f_back is not driver_frame
                            or terminal.tb_frame.f_locals.get('outcome') is not prior
                            or terminal.tb_lineno - profiles[4][1].co_firstlineno not in (15,18,22,28)
                            or not current(profiles[4])):
                        raise
                    _caller_public_error = public_error
                    _caller_private_error = exception_new(private_type)
                    exception_init(_caller_private_error,
                        'original_ordinary_G_completion_or_publication_unavailable')
                    raise _caller_private_error from _caller_public_error
                if refusal is not None:
                    raise refusal
        except BaseException as selected_error:
            primary = selected_error
            raise
        finally:
            if driver_state[0] is not None:
                epoch, tokens, cleanup = driver_state[0]
                removed = []
                try:
                    try:
                        cleanup_changed = (type(cleanup) is not tuple or len(cleanup) != 4
                            or cleanup[0] is not original_lock or cleanup[1] is not issued
                            or cleanup[2] is not pins or type(cleanup[3]) is not int
                            or cleanup[3] != stage_index)
                        with original_lock:
                            if (len(issued) > 4096 or len(pins) > 4096
                                    or any(type(key) is not int for key in dict.keys(issued))
                                    or any(type(key) is not int for key in dict.keys(pins))):
                                raise ValueError('original_caller_driver_cleanup_keys')
                            row = dict.get(pins, id(value))
                            acknowledged = (type(row) is tuple and len(row) == 2
                                and type(row[0]) is ReferenceType and row[0]() is value
                                and type(row[1]) is tuple and stage_index < len(row[1])
                                and type(row[1][stage_index]) is str and row[1][stage_index] == 'acknowledged'
                                and dict.get(issued, id(value)) is row)
                            if not acknowledged:
                                removed.append(dict.pop(issued, id(value), None))
                                removed.append(dict.pop(pins, id(value), None))
                        if cleanup_changed:
                            raise ValueError('original_caller_driver_cleanup_changed')
                    finally:
                        try:
                            if type(epoch) is not processor_type:
                                raise ValueError('original_caller_driver_epoch_changed')
                            set_slot(active_slot, epoch, False)
                        finally:
                            try:
                                if tokens[1] is not None:
                                    reset(active_variable, tokens[1])
                            finally:
                                if tokens[0] is not None:
                                    reset(epoch_variable, tokens[0])
                except BaseException as cleanup_error:
                    if primary is None or (protected(cleanup_error) and not protected(primary)):
                        raise
                    note(primary)
                finally:
                    removed.clear()
                    driver_state[0] = None
    driver_profile = profile(driver)
    def processing(value, outcome):
        if (not current(driver_profile) or type(context_class) is not context_metaclass
                or type.__getattribute__(context_class, '__mro__') is not context_mro
                or any((name in type.__getattribute__(base, '__dict__')) is not present
                    or type.__getattribute__(base, '__dict__').get(name) is not value
                    for base, name, present, value in context_slots)
                or any(not current(row) for row in context_profiles)):
            raise ValueError('original_caller_driver_definition_changed')
        return context_class(driver, (value, outcome), {})
    def transport(error, config, result, runtime):
        if type(error) is not private_type or not current(driver_profile):
            return None
        public = cause_get(error)
        if type(public) is not public_type:
            return None
        if not current(profiles[8]):
            return None
        try:
            main_original, consumer_original = main_reader()
        except ValueError:
            return None
        consumer_frame = getframe(1)
        if (consumer_frame.f_code is not consumer_original[1]
                or consumer_frame.f_globals is not consumer_original[2]
                or consumer_frame.f_locals.get('source_primary') is not error
                or consumer_frame.f_locals.get('config') is not config
                or consumer_frame.f_locals.get('result') is not result
                or consumer_frame.f_locals.get('knowledge_runtime') is not runtime):
            return None
        trace = traceback_get(error)
        main = None
        terminal = None
        for _ in range(256):
            if trace is None:
                break
            if trace.tb_frame.f_code is main_original[1] and trace.tb_frame.f_globals is main_original[2] and main is None:
                main = trace.tb_frame
            terminal = trace
            trace = trace.tb_next
        if trace is not None:
            return None
        if (terminal is not None and current(invoice_capture_profile)
                and terminal.tb_frame.f_code is invoice_capture_profile[1]
                and terminal.tb_frame.f_globals is invoice_capture_profile[2]
                and terminal.tb_frame.f_builtins is invoice_capture.__builtins__):
            witness=terminal.tb_frame.f_locals
            review=terminal.tb_frame.f_back
            first_review=None
            check=traceback_get(error)
            for _ in range(256):
                if check is None:break
                if (review is not None and check.tb_frame.f_code is review.f_code
                        and check.tb_frame.f_globals is review.f_globals):
                    first_review=check.tb_frame;break
                check=check.tb_next
            data=witness.get('_invoice_data')
            if (main is None or review is None or first_review is not review
                    or witness.get('_invoice_frame') is not terminal.tb_frame
                    or witness.get('_invoice_private') is not error or witness.get('_invoice_public') is not public
                    or witness.get('_invoice_cause') is not cause_get(public)
                    or type(data) is not dict or data.get('runtime') is not runtime or data.get('config') is not config
                    or data.get('result') is not result or witness.get('runtime') is not runtime
                    or witness.get('config') is not config
                    or main.f_locals.get('ctx') is not witness.get('_invoice_root')
                    or main.f_locals.get('prior_outcome') is not witness.get('_invoice_prior')
                    or main.f_locals.get('caller_panel_handoff') is not witness.get('_invoice_value')
                    or review.f_locals.get('self') is not runtime or review.f_locals.get('config') is not config
                    or review.f_locals.get('ctx') is not witness.get('ctx')
                    or review.f_locals.get('primary_receipt') is not witness.get('receipt')
                    or review.f_locals.get('outcome') is not witness.get('outcome')):
                return None
            return public
        if terminal is None or terminal.tb_frame.f_code is not driver_profile[1] or terminal.tb_frame.f_globals is not driver_profile[2]:
            return None
        locals_ = terminal.tb_frame.f_locals
        if (locals_.get('_caller_private_error') is not error
                or locals_.get('_caller_public_error') is not public
                or locals_.get('config') is not config or locals_.get('result') is not result
                or locals_.get('runtime') is not runtime or locals_.get('main_frame') is not main
                or locals_.get('driver_frame') is not terminal.tb_frame):
            return None
        return public
    return processing, transport, driver, operational


original_caller_processing_driver, original_caller_driver_transport, _original_caller_driver_body, original_caller_driver_operational_current = _define_original_caller_processing_driver()
del _define_original_caller_processing_driver
_bind_original_driver_frame(_original_caller_driver_body)
del _bind_original_driver_frame, _original_caller_driver_body

# A closed definition-epoch registration, not a caller-supplied code allowlist.
g.register_original_caller_panel_producers()
