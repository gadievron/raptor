"""Original width-one callee continuation with separately issued historical DATA.

The original callee worker consumes native completion inside its actual unit.
Its exact handoff is admitted only by the original callee main-thread loop.
Only actual source-width-one callee admission enrolls this family.
Failed model-only admissions may retain exact prior/contributor signed rows as
historical DATA; their native/G/source currentness is never recreated.
Panel, binary, reference and other external packets remain excluded.
"""

from core.schema_constants import AuditStatus as _AuditStatus
_AUDIT_STATUS_CLEAN = _AuditStatus.CLEAN.value
_AUDIT_STATUS_SUSPICIOUS = _AuditStatus.SUSPICIOUS.value


from core.audit.binary_endpoint_registry import SEALED_ACCESSOR as _BINARY_ACCESSOR_BINDING
from types import FunctionType as _BinaryFunctionType, ModuleType as _BinaryModuleType
from contextvars import ContextVar
from dataclasses import dataclass, fields
from threading import RLock, Lock
from types import CodeType, FunctionType, GetSetDescriptorType, MemberDescriptorType, ModuleType, BuiltinFunctionType, CellType
from weakref import ref, ReferenceType
from time import monotonic as _monotonic
import sys

from . import ordinary_primary_publication as g
from core.coverage.ordinary_commit import _check_g_layout, _ABSENT as _LAYOUT_ABSENT
from .assessment_publication import _RUN_OWNER_LOCK, AssessmentOwners

_LOCK = RLock()
_RLOCK_TYPE = type(_LOCK)
_RESULT_LOCK_TYPE = type(Lock())
_ISSUED = {}  # type: dict[int, tuple[ref[object], tuple[object, ...]]]
_ACTIVE = ContextVar('original_callee_continuation', default=None)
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
_RESOURCE_LAYOUT = None
_PACKET_LAYOUTS = {}  # type: dict[type[object], tuple[object, ...]]
_CAS_UNIT_LAYOUT = None
_CAS_LEASE_LAYOUT = None
_CAS_EVENT_LAYOUT = None
_CAS_REGISTRY_LAYOUT = None
_CAS_RUNTIME_POLICY_LAYOUT = None
_CAS_CONFIG_POLICY_LAYOUT = None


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
    admission: object
    authority_custody: object
    stage: str = 'prepared'
    outcome: object = None
    material: object = None
    billing: object = None
    unit: object = None


def _read(value):
    if type(value) is not _Handoff:
        raise ValueError('original_callee_handoff_type')
    data = g._read_g_fields(value, _LAYOUT)
    with _LOCK:
        if len(_ISSUED)>4096 or any(type(key) is not int for key in tuple(dict.keys(_ISSUED))):
            raise ValueError('original_callee_registry_key_shape')
        issued = _ISSUED.get(id(value))
    if (type(issued) is not tuple or len(issued)!=2 or type(issued[0]) is not ref
            or type(issued[1]) is not tuple or len(issued[1])!=len(_LAYOUT[1])
            or issued[0]() is not value):
        raise ValueError('original_callee_handoff_not_issued')
    if any(data[name] is not child for name,child in zip(_LAYOUT[1],issued[1])):
        raise ValueError('original_callee_handoff_changed')
    runtime_raw=_storage(data['runtime'],_RUNTIME_STORAGE,_RUNTIME_TYPE)
    result_raw=_storage(data['result'],_RESULT_STORAGE,_RESULT_TYPE)
    _check_g_layout(_REGISTRY_LAYOUT)
    registry_raw=_storage(data['registry'],_REGISTRY_STORAGE,AssessmentOwners)
    if (runtime_raw.get('_lock') is not data['locks'][0]
            or result_raw.get('_lock') is not data['locks'][1]
            or runtime_raw.get('_assessment_owners') is not data['registry']
            or registry_raw.get('lock') is not data['locks'][2]):
        raise ValueError('original_callee_original_locks_changed')
    epoch = data['epoch']
    if type(epoch) is not g._Processor:
        raise ValueError('original_callee_original_epoch_type')
    storage=g._reasoned_storage_record(epoch)
    if (storage is None or storage[2] is not data['runtime']
            or storage[3] is not data['registry'] or storage[7] is not data['locks'][0]
            or storage[8] is not data['locks'][2]):
        raise ValueError('original_callee_original_enrollment_storage_changed')
    if (g._g_read(epoch, 'runtime') is not data['runtime']
            or g._g_read(epoch, 'config') is not data['config']
            or g._g_read(epoch, 'gap') is not data['gap']
            or g._g_read(epoch, 'result') is not data['result']
            or g._g_read(epoch, 'original') is not _FUNCTIONS[0]):
        raise ValueError('original_callee_epoch_changed')
    from .ordinary_generation_transition import _record_field,_Generation,_SealedData
    if type(data['generation']) is not _Generation:
        raise ValueError('original_callee_original_generation_type')
    sealed=_record_field(data['generation'],'predecessor')
    if type(sealed) is not _SealedData:
        raise ValueError('original_callee_original_predecessor_type')
    if (data['stage'] not in ('acknowledged','retired')
            and not g._same_material(data['prior'],_record_field(sealed,'material'))):
        raise ValueError('original_callee_prior_canonical_material_changed')
    return data


def _transition(value, **changes):
    if sys._getframe(1).f_code not in _TRANSITION_CODES:
        raise ValueError('original_callee_transition_not_producer')
    data = _read(value)
    if any(name not in ('stage', 'outcome', 'material', 'billing', 'unit') for name in changes):
        raise ValueError('original_callee_transition_field')
    data.update(changes)
    for name, child in changes.items():
        MemberDescriptorType.__set__(_LAYOUT[4][_LAYOUT[1].index(name)], value, child)
    with _LOCK:
        _ISSUED[id(value)] = (ref(value, _gone), tuple(data[name] for name in _LAYOUT[1]))
    if changes.get('stage')=='returned' and type(data['admission']) is _BINARY_INPUT_TYPE:
        from .original_binary_callee_continuation import capture_incurred_callee_billing as capture_incurred_callee_billing
        return ((_binary_call_args:=(value,data)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','capture_incurred_callee_billing') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]


def _gone(pointer):
    with _LOCK:
        for identity, old in tuple(_ISSUED.items()):
            if old[0] is pointer:
                _ISSUED.pop(identity, None)


def _caller(index):
    frame = sys._getframe(2)
    if (_CODES is None or frame.f_code is not _CODES[index]
            or frame.f_globals is not _FUNCTIONS[0].__globals__):
        raise ValueError('original_callee_not_original_callsite')
    for name, original, code in _FUNCTIONS[1]:
        if frame.f_globals.get(name) is not original or original.__code__ is not code:
            raise ValueError('original_callee_producer_replaced')


def _storage(value, descriptor, expected_type):
    if type(value) is not expected_type or type(descriptor) is not GetSetDescriptorType:
        raise ValueError('original_callee_storage_layout')
    result = GetSetDescriptorType.__get__(descriptor, value, expected_type)
    if (type(result) is not dict or len(result)>4096
            or any(type(key) is not str for key in tuple(dict.keys(result)))):
        raise ValueError('original_callee_storage_unavailable')
    return result


def _packet_pin(value):
    """Bounded closed original DATA reader; never properties/asdict/JSON."""
    nodes=32768
    text=1024*1024
    def pin(item,depth):
        nonlocal nodes,text
        nodes-=1
        if nodes<0 or depth>40:
            raise ValueError('original_callee_packet_bound')
        kind=type(item)
        if kind is str:
            text-=len(item)
            if text<0:raise ValueError('original_callee_packet_text_bound')
            return ('str',item)
        if kind is bool or item is None:
            return (kind,item)
        if kind is int and -2**128<item<2**128:
            return ('int',item)
        if kind is tuple and len(item)<=8192:
            return ('tuple',tuple(pin(child,depth+1) for child in item))
        layout=next((layout for cls,layout in tuple(dict.items(_PACKET_LAYOUTS)) if kind is cls),None)
        if layout is None:
            raise ValueError('original_callee_unsupported_packet_family')
        raw=g._read_g_fields(item,layout)
        return ('original-record',id(kind),id(item),
                tuple((name,pin(raw[name],depth+1)) for name in layout[1]))
    return pin(value,0)


def _reservation_pure(data):
    if not _input_current(data['admission'],physical=False):
        return False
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


def prepare_original_callee(runtime, config, result, prior, gap, ctx, reservation):
    """Original loop, before this successor changes the assessment owner."""
    admission = _ADMISSION.get()
    if admission is None:
        return None
    if runtime is None or reservation is None:
        raise ValueError('original_callee_missing_reservation')
    from .knowledge_resume_normal import original_normal_runtime
    if original_normal_runtime(config) is not runtime:
        return None  # Existing legacy paths retain their original contract.
    _caller(0)
    if not _input_current(admission,physical=True):
        raise ValueError('original_callee_inputs_changed_before_dispatch')
    original_input = _input(admission)
    binary_input=type(admission) is _BINARY_INPUT_TYPE
    if binary_input:
        from .original_binary_callee_continuation import prepare_input as prepare_input
        original_input=((_binary_call_args:=(admission,runtime,config,result,prior,gap,ctx,reservation)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','prepare_input') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
    if (runtime is not original_input['runtime'] or config is not original_input['config']
            or result is not original_input['result'] or prior is not original_input['prior']
            or reservation is not original_input['reservation']
            or (not binary_input and g._g_builtin_pin(ctx.get('callee_contract_violation')) != original_input['payload'])
            or g._g_read(prior,'status') != 'clean'):
        raise ValueError('original_callee_foreign_preparation')
    _original_counter_functions()
    width = max(1, config.review_passes,
        len(config.models or ()) if config.multi_model else 1)
    if width != 1:
        return None  # No panel issuer is hidden in this callee family.
    if g._ticket(prior) is None:
        return None  # Source-only historical callbacks are not G predecessors.
    selection = g._selection(runtime, config)
    if selection is None or type(gap) is not dict or type(ctx) is not dict:
        raise ValueError('original_callee_native_selection_unavailable')
    prior_commit = g.require_original_completion_or_publication(prior)
    prior_ticket = g._ticket(prior)
    if (g._g_read(prior_ticket,'past') is not None or g._g_read(prior_ticket,'failure') is not None
            or g._g_read(g._g_read(prior_commit, 'pending'), 'ticket') is not prior_ticket
            or g._g_read(prior_ticket, 'receipt').runtime is not runtime):
        raise ValueError('original_callee_predecessor_namespace')
    # Source-only requires the actual origin family, not a class/DTO resemblance.
    from .knowledge_requests import KnowledgeOrigin
    from .binary_review_scope import BinaryKnowledgeOrigin
    if ((type(reservation.origin) is not BinaryKnowledgeOrigin if binary_input else type(reservation.origin) is not KnowledgeOrigin)
            or not runtime.can_publish(reservation)):
        raise ValueError('original_callee_reservation_not_current_source')
    from .review_cycle import KnowledgeContinuation
    packet=g._read_g_fields(reservation.packet,_PACKET_LAYOUTS[KnowledgeContinuation])
    if any(type(packet[name]) is not tuple for name in (
            'references','explanations','caller_contexts','external_context_ids')):
        raise ValueError('original_callee_packet_family_shape')
    if binary_input:
        if (packet['references'] or packet['explanations'] or packet['caller_contexts']
                or packet['external_context_ids']!=(original_input['context_id'],)):
            raise ValueError('original_binary_callee_mixed_context_packet')
    else:
        inherited_custody=_INPUT_SOURCE_CUSTODY
        if type(inherited_custody) is not tuple or len(inherited_custody)!=16:
            raise ValueError('original_callee_inherited_source_custody')
        inherited_binding=inherited_custody[15]
        if type(inherited_binding) is not tuple or len(inherited_binding)!=6:
            raise ValueError('original_callee_inherited_endpoint_shape')
        namespace,name,function,code,defaults,keywords=inherited_binding
        if (type(namespace) is not dict or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                or type(name) is not str or name!='_inherited_callee_packet'
                or dict.get(namespace,name) is not function or type(function) is not FunctionType
                or function.__code__ is not code or function.__globals__ is not namespace
                or function.__defaults__ is not None or defaults is not None
                or function.__kwdefaults__ is not None or keywords is not None
                or function.__closure__ is not None):
            raise ValueError('original_callee_inherited_endpoint_changed')
        inherited_proof=function(prior,packet,None)
        if (packet['references'] or packet['external_context_ids'] != (original_input['context_id'],)
                or (inherited_proof[0] is not original_input['inherited_packet'][0]
                or any(len(current)!=len(original) or any(item[0] is not old[0]
                    or item[1]!=old[1] for item,old in zip(current,original))
                    for current,original in zip(inherited_proof[1:],original_input['inherited_packet'][1:])))):
            raise ValueError('original_callee_mixed_context_packet')
    occurrence = runtime._gap_key(gap)
    if (type(occurrence) is not tuple or len(occurrence)!=3
            or any(type(item) is not str or not 0<len(item)<=4096 for item in occurrence[:2])
            or type(occurrence[2]) is not int or (occurrence[2]!=0 if binary_input else occurrence[2]<=0)
            or type(reservation.packet.pass_id) is not str
            or not 0<len(reservation.packet.pass_id)<=256):
        raise ValueError('original_callee_occurrence_shape')
    if occurrence != runtime._key(reservation.origin):
        raise ValueError('original_callee_reservation_occurrence')
    epoch = g.begin_original_callee_epoch(_FUNCTIONS[0],gap,config,runtime,result,selection)
    from .ordinary_generation_transition import enroll_original_callee_predecessor
    generation = enroll_original_callee_predecessor(epoch, prior, ctx)
    if binary_input:
        from .original_binary_callee_continuation import bind_input_generation as bind_input_generation
        ((_binary_call_args:=(admission,generation)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','bind_input_generation') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
    raw = _storage(runtime, _RUNTIME_STORAGE, _RUNTIME_TYPE)
    maps = (raw['_active'], raw['_active_units'], reservation, reservation.packet.pass_id, _packet_pin(reservation))
    data = dict(epoch=epoch, generation=generation, runtime=runtime, config=config,
                result=result, prior=prior, gap=gap, context=ctx, reservation=reservation,
                occurrence=occurrence, runtime_maps=maps,registry=runtime._assessment_owners,
                locks=(raw['_lock'],_storage(result,_RESULT_STORAGE,_RESULT_TYPE)['_lock'],runtime._assessment_owners.lock), admission=admission, stage='prepared', outcome=None,
                material=None,billing=None,unit=None)
    if (type(data['locks'][0]) is not _RLOCK_TYPE
            or type(data['locks'][1]) is not _RESULT_LOCK_TYPE
            or type(data['locks'][2]) is not _RLOCK_TYPE):
        raise ValueError('original_callee_lock_type')
    data['authority_custody']=(g._CALLEE_LOCAL_POLICY,g._CALLEE_STATE_CUSTODY,
        g._CALLEE_CLASS_CUSTODY,g._CALLEE_CONTEXT_CUSTODY,g._CALLEE_LOOKUP_BINDING,
        g._CALLEE_PACKET_CUSTODY,globals(),_COUNTER_BINDINGS,g._CALLEE_CLOSE_BINDING,
        g._CALLER_PANEL_CLOSE_BINDING)
    value = g._construct_g_record(_LAYOUT, data)
    with _LOCK:
        if len(_ISSUED)>=4096:
            raise ValueError('original_callee_live_handoff_bound')
        _ISSUED[id(value)] = (ref(value, _gone), tuple(data[name] for name in _LAYOUT[1]))
    from .ordinary_generation_transition import bind_original_callee_handoff
    bind_original_callee_handoff(generation,value)
    if not _reservation_pure(_read(value)):
        raise ValueError('original_callee_reservation_retired')
    return value


def invoke_original_callee(value, dispatch):
    """Exact original owned_dispatch, already inside the genuine issued unit."""
    if value is None:
        return dispatch()
    _caller(1)
    data = _read(value)
    binary_return = type(data['admission']) is _BINARY_INPUT_TYPE
    runtime = data['runtime']
    issued=runtime._resume_original_issued_unit(data['occurrence'])
    if (data['stage'] != 'prepared' or not _reservation_pure(data)
            or issued is None or not _input_current(data['admission'],physical=True)
            or not runtime.can_publish(data['reservation'])):
        raise ValueError('original_callee_actual_unit_or_reservation_unavailable')
    # The callback is the actual nested dispatch function, not a user delegate.
    if (type(dispatch) is not FunctionType or dispatch.__code__ is not _CODES[2]
            or dispatch.__globals__ is not _FUNCTIONS[0].__globals__):
        raise ValueError('original_callee_foreign_dispatch')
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
            raise ValueError('original_callee_required_actual_native_return')
        billing=_fresh_accounting(ticket)
        if billing[0] is not True:
            raise ValueError('original_callee_unknown_native_invoice_not_complete')
        original_native_return_pin = _transition(value, stage='returned', outcome=outcome, material=g._material(outcome),billing=billing,unit=issued)
        if binary_return:
            # Carry original issuance directly to the original worker. The
            # mutable receipt cell/lookup never selects this return identity.
            return (outcome, original_native_return_pin)
        return outcome
    except BaseException as primary:
        def retire_failed():
            _transition(value, stage='retired')
            g._g_write(data['epoch'], 'active', False)
        g._cleanup(retire_failed, primary)
        raise
    finally:
        g._EPOCH.reset(token)


def _fresh_accounting(ticket):
    from .ordinary_generation_transition import _pass_contributor,_freeze_billing
    complete,cost,contributor=_pass_contributor(ticket)
    return (complete,cost,_freeze_billing([contributor]))


def read_original_binary_callee_billing(value,outcome,result):
    """Already incurred original native fees; fresh authority stays at entry."""
    from .original_binary_callee_continuation import read_incurred_callee_billing as read_incurred_callee_billing
    return ((_binary_call_args:=(value,outcome,result)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','read_incurred_callee_billing') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]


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
            raise ValueError('original_callee_main_namespace_changed')
        if (data['stage'] != 'returned' or data['outcome'] is not self.outcome
                or not g._same_material(self.outcome, data['material'])
                or not _reservation_pure(data)):
            raise ValueError('original_callee_main_return_changed')
        ticket=g._g_read(data['epoch'],'ticket')
        if (not g._native_physical(ticket)
                or _fresh_accounting(ticket)!=data['billing']):
            raise ValueError('original_callee_closed_unit_source_or_invoice_changed')
        _transition(self.value, stage='processing')
        self.epoch=data['epoch']
        self.tokens = (g._EPOCH.set(data['epoch']), _ACTIVE.set(self.value))
        return (self.value,self.epoch,self.tokens)

    def __exit__(self, kind, error, traceback, entered):
        if entered is None:
            return False
        value,epoch,tokens=entered
        # Reset the actual entered ContextVar tokens even when a denied
        # handoff mutation makes its registry comparison fail during cleanup.
        def retire():
            try:
                _caller_exit_original()
                _transition(value, stage='retired')
            finally:
                try:
                    g._g_write(epoch,'active',False)
                finally:
                    try:
                        _ACTIVE.reset(tokens[1])
                    finally:
                        g._EPOCH.reset(tokens[0])
        g._cleanup(retire, error)
        return False


def _caller_exit_original():
    frame=sys._getframe(1)
    while frame is not None and frame.f_code in (
            g._cleanup.__code__,_MainProcessing.__exit__.__code__,_RETIRE_CODE):
        frame=frame.f_back
    if (frame is None or frame.f_code is not _CODES[0]
            or frame.f_globals is not _FUNCTIONS[0].__globals__):
        raise ValueError('original_callee_retirement_not_original')


def original_callee_processing(value, outcome):
    if value is not None:
        _caller(0)
    custody=g._CALLEE_CLASS_CUSTODY
    if (type(custody) is not tuple or len(custody)!=4 or custody[0] is not _MainProcessing):
        raise ValueError('original_callee_processing_class_changed')
    _check_g_layout(custody[1])
    namespace=type.__getattribute__(_MainProcessing,'__dict__')
    if (any(type(name) is not str for name in namespace) or len(namespace)!=len(custody[3])
            or any(namespace.get(name,_LAYOUT_ABSENT) is not original for name,original in custody[3])):
        raise ValueError('original_callee_processing_namespace_changed')
    for name,binding in zip(('__init__','__enter__','__exit__'),custody[2]):
        function=namespace.get(name)
        if (type(function) is not FunctionType or function is not binding[0]
                or function.__code__ is not binding[1] or function.__globals__ is not binding[2]
                or function.__defaults__ is not binding[3] or function.__kwdefaults__ is not binding[4]):
            raise ValueError('original_callee_processing_method_changed')
    return _MainProcessing(value, outcome)


def _original_counter_functions():
    bindings=_COUNTER_BINDINGS
    expected=(None,(('append',True),('reused',False),('book_cost',True)))
    if (type(bindings) is not tuple or len(bindings)!=2
            or any(not g._original_scalar_function_binding_current(binding,keywords)
                   for binding,keywords in zip(bindings,expected))):
        raise ValueError('original_callee_counter_producer_changed')
    return bindings[0][2],bindings[1][2]


def _capture_callee_cas_state(value,data,ticket,candidate,owner,owner_pin,storage,material):
    """Capture original C identities before collector/source/delegate callbacks."""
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
    capture(ticket,g._LAYOUTS[g._Processing],tuple((name,child) for name,child in ticket_fields.items()
        if name not in ('stage','_pin','material','descriptor')))
    capture(g._g_read(data['epoch'],'selection'),g._LAYOUTS[g._Selection],None)
    capture(g._g_read(data['epoch'],'reasoned_storage'),g._LAYOUTS[g._ReasonedStorage],None)
    capture(owner,g._REASONED_OWNER_LAYOUT,tuple(zip(g._REASONED_OWNER_NAMES,owner_pin)))
    unit=capture(data['unit'],_CAS_UNIT_LAYOUT,None)
    lease=capture(unit['lease'],_CAS_LEASE_LAYOUT,None)
    capture(lease['closed'],_CAS_EVENT_LAYOUT,None)
    capture(unit['retired'],_CAS_EVENT_LAYOUT,None)
    # Reservation packets contain only closed primitives, tuples and the
    # enrolled frozen record families. Capture every nested C record field.
    pending=[data['reservation']];seen=set();remaining=32768
    while pending:
        remaining-=1
        if remaining<0:raise ValueError('original_callee_CAS_packet_bound')
        item=pending.pop();kind=type(item)
        if kind is tuple:
            if len(item)>8192:raise ValueError('original_callee_CAS_packet_bound')
            pending.extend(item)
        elif kind in (str,int,bool,type(None)):pass
        else:
            layout=next((layout for cls,layout in dict.items(_PACKET_LAYOUTS) if kind is cls),None)
            if layout is None:raise ValueError('original_callee_CAS_packet_family')
            if id(item) in seen:continue
            seen.add(id(item));values=capture(item,layout,None);pending.extend(values.values())
    registry=capture(data['registry'],_CAS_REGISTRY_LAYOUT,None)
    runtime_raw=_storage(data['runtime'],_RUNTIME_STORAGE,_RUNTIME_TYPE)
    result_raw=_storage(data['result'],_RESULT_STORAGE,_RESULT_TYPE)
    config_raw=_storage(data['config'],_CONFIG_STORAGE,_CONFIG_TYPE)
    current=registry['current']
    if (type(current) is not dict or any(type(key) is not tuple or len(key)!=3
            or type(key[0]) is not str or type(key[1]) is not str or type(key[2]) is not int
            for key in dict.keys(current))):raise ValueError('original_callee_CAS_owner_map')
    current_owner=dict.get(current,data['occurrence'])
    outcomes=dict.get(result_raw,'outcomes')
    if type(outcomes) is not list or len(outcomes)>100000:
        raise ValueError('original_callee_CAS_original_slot')
    from .ordinary_generation_transition import _record_field
    prior_material=_record_field(_record_field(data['generation'],'predecessor'),'material')
    return (tuple(record_views),data['runtime_maps'],runtime_raw,result_raw,config_raw,
        registry,current_owner,outcomes,material,g._LAYOUTS[g._OUTCOME_TYPE],prior_material)


def publish_original_callee(config, result, runtime, reservation, prior, candidate, gap):
    """Called solely by the two original callee publication functions.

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
            or controller.f_locals.get('callee_handoff') is not value):
        raise ValueError('original_callee_publication_not_original')
    selected_name='candidate' if frame.f_code is _CODES[3] else 'fresh'
    if controller.f_locals.get('outcome') is not frame.f_locals.get(selected_name):
        raise ValueError('original_callee_publication_not_selected_return')
    data = _read(value)
    if any(data[name] is not expected for name, expected in (
            ('config', config), ('result', result), ('runtime', runtime),
            ('reservation', reservation), ('prior', prior), ('gap', gap))):
        raise ValueError('original_callee_publication_namespace')
    _original_counter_functions()
    if data['stage'] != 'processing' or not _reservation_pure(data):
        raise ValueError('original_callee_publication_retired')
    for name, original, code in _FUNCTIONS[1]:
        if frame.f_globals.get(name) is not original or original.__code__ is not code:
            raise ValueError('original_callee_processing_producer_replaced')
    if frame.f_code is _CODES[4]:
        candidate = frame.f_locals['fresh']
    if candidate is None:
        raise ValueError('original_callee_actual_projection_unavailable')
    if not _input_current(data['admission'],physical=True) or not runtime.can_publish(reservation):
        return 'source_changed'
    _check_g_layout(_RESULT_LAYOUT)
    _check_g_layout(_CONFIG_LAYOUT)
    from .ordinary_generation_transition import project_original_callee
    candidate.verification_tier = candidate.compute_tier(target_path=config.target_path)
    candidate = project_original_callee(data['generation'], candidate)
    g.original_processing_return(candidate)
    ticket=g._ticket(candidate)
    owner=g._g_read(ticket,'receipt').owner
    owner_values=g._reasoned_owner_data(owner)
    storage=g._reasoned_storage_record(data['epoch'])
    if (owner_values is None or storage is None
            or owner_values['registry'] is not data['registry']
            or storage[3] is not data['registry']
            or owner_values['occurrence'] != data['occurrence']):
        raise ValueError('original_callee_original_owner_storage_unavailable')
    # Authentic C-field/key/container witnesses precede all collector/source
    # callbacks. Later comparisons use this original tuple, never a fresh DTO
    # baseline or a dynamic owner/result property under semantic locks.
    owner_pin=tuple(owner_values[name] for name in g._REASONED_OWNER_NAMES)
    key=owner_values['occurrence']
    publications=storage[5]
    produced_material=g._g_read(ticket,'material')
    cas_state=_capture_callee_cas_state(value,data,ticket,candidate,owner,owner_pin,storage,produced_material)
    original_input_map=_INPUTS;original_input_row=dict.get(_INPUTS,id(data['admission']))
    original_input=_input(data['admission'])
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
    if type(ack_namespace) is not dict or not frozenset(map(id,map(type,dict.keys(ack_namespace)))).issubset((id(str),)):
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
    _remember_published(data,candidate,committed)
    if (not _input_current(data['admission'],physical=True)
            or g.require_original_completion_or_publication(candidate) is not committed):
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
            raise ValueError('original_callee_counter_data_changed')
        index = next((index for index, current in enumerate(outcomes) if current is prior), None)
        if index is None:
            return 'committed_review_not_selected'
        candidate_status=g._g_read(candidate,'status')
        prior_status=g._g_read(prior,'status')
        if type(candidate_status) is not str or type(prior_status) is not str:
            raise ValueError('original_callee_status_not_plain')
        status_changed=candidate_status!=prior_status
        names=('reviewed','reused_from_prior','findings','suspicious','clean','dormant',
               'errors','error_counts','total_cost_usd')
        saved={name:dict.get(result_raw,name) for name in names}
        saved['error_counts']=dict(errors)
        original_row=dict.get(_ISSUED,id(value))
        (callee_policy,callee_state_custody,callee_class,callee_contexts,callee_lookup,
            packet_layouts,callee_namespace,counter_bindings,callee_close,close_binding)=data['authority_custody']
        reference_type=ReferenceType
        material=produced_material
        issued_map=_ISSUED
        packet_map=_PACKET_LAYOUTS
        clock=_monotonic
        publication_lock=_LOCK
        handoff_layout=_LAYOUT
        g_namespace=ModuleType.__getattribute__(g,'__dict__')
        if type(g_namespace) is not dict or not frozenset(map(id,map(type,dict.keys(g_namespace)))).issubset((id(str),)):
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
        if original_input_row is None:
            # Binary-family admissions are issued in the binary module's sealed
            # registry, never in this module's _INPUTS: re-validate identity and
            # currency through its endpoints while delegation is still open.
            if (type(data['admission']) is not _BINARY_INPUT_TYPE
                    or _input(data['admission']) is not original_input
                    or not _input_current(data['admission'],physical=True)):
                return 'committed_review_not_selected'
        # Last delegated policy lookup. NOTHING below calls _read, a packet/G
        # checker, a material reader, counter helper or filesystem operation.
        untally,tally=_original_counter_functions()
        if type(publication_lock) is not _RLOCK_TYPE:return 'committed_review_not_selected'
        with publication_lock:
            # Audit key families BEFORE builtin point lookups: a hostile key
            # must not trigger equality during these final identity checks.
            if (_ISSUED is not issued_map or _INPUTS is not original_input_map
                    or type(g_namespace) is not dict
                    or not frozenset(map(id,map(type,dict.keys(g_namespace)))).issubset((id(str),))):
                return 'committed_review_not_selected'
            for mapping in (issued_map,original_input_map,*g_maps):
                if (type(mapping) is not dict or len(mapping)>65536
                        or any(type(identity) is not int for identity in dict.keys(mapping))):
                    return 'committed_review_not_selected'
            for raw in (runtime_raw,result_raw,config_raw):
                if type(raw) is not dict or len(raw)>4096 or not frozenset(map(id,map(type,dict.keys(raw)))).issubset((id(str),)):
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
                    or _ISSUED is not issued_map
                    or _INPUTS is not original_input_map
                    or dict.get(original_input_map,id(data['admission'])) is not original_input_row):
                return 'committed_review_not_selected'
            # The source family enrolls its admission in this module's _INPUTS;
            # a binary-family admission is issued in the binary module's sealed
            # registry (re-validated through its endpoints before the last
            # delegated lookup above), so its local row stays absent.
            if original_input_row is None:
                if type(data['admission']) is not _BINARY_INPUT_TYPE:
                    return 'committed_review_not_selected'
            elif original_input_row[1] is not original_input:
                return 'committed_review_not_selected'
            if (dict.get(g_namespace,'_CALLEE_LOCAL_POLICY') is not callee_policy
                    or dict.get(g_namespace,'_CALLEE_STATE_CUSTODY') is not callee_state_custody
                    or dict.get(g_namespace,'_CALLEE_PACKET_CUSTODY') is not packet_layouts
                    or dict.get(g_namespace,'_CALLEE_CLOSE_BINDING') is not callee_close
                    or dict.get(g_namespace,'_CALLEE_CLASS_CUSTODY') is not callee_class
                    or dict.get(g_namespace,'_CALLEE_CONTEXT_CUSTODY') is not callee_contexts
                    or dict.get(g_namespace,'_CALLEE_LOOKUP_BINDING') is not callee_lookup
                    or dict.get(g_namespace,'_CALLEE_ORIGINAL_BINDING') is not callee_lookup
                    or type(callee_namespace) is not dict or len(callee_namespace)>16384
                    or not frozenset(map(id,map(type,dict.keys(callee_namespace)))).issubset((id(str),))
                    or dict.get(callee_namespace,'_LOCK') is not publication_lock
                    or dict.get(callee_namespace,'_LAYOUT') is not handoff_layout
                    or dict.get(callee_namespace,'_ISSUED') is not issued_map
                    or dict.get(callee_namespace,'_INPUTS') is not original_input_map
                    or dict.get(callee_namespace,'_PACKET_LAYOUTS') is not packet_map
                    or type(original_input) is not dict
                    or not frozenset(map(id,map(type,dict.keys(original_input)))).issubset((id(str),))):
                return 'committed_review_not_selected'
            if original_input_row is not None and (
                    type(original_input_row) is not tuple or len(original_input_row)!=3
                    or original_input_row[0] is not data['admission']
                    or len(original_input)!=len(original_input_row[2])
                    or any(dict.get(original_input,name,_LAYOUT_ABSENT) is not child
                        for name,child in original_input_row[2])):
                return 'committed_review_not_selected'
            for alias,original in callee_state_custody:
                if dict.get(callee_namespace,alias) is not original:return 'committed_review_not_selected'
                if alias in ('_ISSUED','_INPUTS','_BUNDLES','_PUBLISHED','_PHASES','_PHASE_GAPS','_REQUEST_FRONTS'):
                    if (type(original) is not dict or len(original)>4096
                            or any(type(identity) is not int for identity in dict.keys(original))):
                        return 'committed_review_not_selected'
            if (type(packet_map) is not dict or len(packet_map)!=len(packet_layouts)
                    or any(type(cls) is not type for cls in dict.keys(packet_map))
                    or any(dict.get(packet_map,cls) is not layout for cls,layout in packet_layouts)):
                return 'committed_review_not_selected'
            if (dict.get(callee_namespace,'_MainProcessing') is not callee_class[0]
                    or dict.get(callee_namespace,'_ACTIVE') is not callee_contexts[1]
                    or dict.get(callee_namespace,'_ADMISSION') is not callee_contexts[2]):
                return 'committed_review_not_selected'
            cls=callee_class[0]
            if type.__getattribute__(cls,'__mro__') is not callee_class[1][2]:
                return 'committed_review_not_selected'
            processing_namespace=type.__getattribute__(cls,'__dict__')
            if (any(type(name) is not str for name in processing_namespace)
                    or len(processing_namespace)!=len(callee_class[3])
                    or any(processing_namespace.get(name,_LAYOUT_ABSENT) is not original for name,original in callee_class[3])):
                return 'committed_review_not_selected'
            for name,binding in zip(('__init__','__enter__','__exit__'),callee_class[2]):
                fn=processing_namespace.get(name)
                if (type(fn) is not FunctionType or fn is not binding[0] or fn.__code__ is not binding[1]
                        or fn.__globals__ is not binding[2] or fn.__defaults__ is not binding[3]
                        or fn.__kwdefaults__ is not binding[4]):return 'committed_review_not_selected'
            policy_checks=[]
            for namespace,name,fn,code,defaults,keywords,dp,kp in callee_policy:
                if (namespace is not callee_namespace or dict.get(namespace,name) is not fn
                        or type(fn) is not FunctionType or fn.__code__ is not code
                        or fn.__globals__ is not namespace or fn.__defaults__ is not defaults
                        or fn.__kwdefaults__ is not keywords):return 'committed_review_not_selected'
                policy_checks.extend(((defaults,dp),(keywords,kp)))
            remaining=32768
            while policy_checks:
                remaining-=1
                if remaining<0:return 'committed_review_not_selected'
                actual,pin=policy_checks.pop();kind,original=pin
                if type(actual) is not kind:return 'committed_review_not_selected'
                if kind in (str,int,float,bool,type(None)):
                    if actual!=original:return 'committed_review_not_selected'
                elif kind in (tuple,list):
                    if len(actual)!=len(original):return 'committed_review_not_selected'
                    policy_checks.extend(zip(actual,original))
                elif kind is dict:
                    if len(actual)!=len(original) or not frozenset(map(id,map(type,dict.keys(actual)))).issubset((id(str),)):
                        return 'committed_review_not_selected'
                    policy_checks.extend((dict.get(actual,name,_LAYOUT_ABSENT),child) for name,child in original)
                else:return 'committed_review_not_selected'
            if (ModuleType.__getattribute__(g,'__dict__') is not g_namespace
                    or not frozenset(map(id,map(type,dict.keys(g_namespace)))).issubset((id(str),))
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
                    or not frozenset(map(id,map(type,dict.keys(close_raw)))).issubset((id(str),))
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
                        if type(pin_raw) is not dict or not frozenset(map(id,map(type,dict.keys(pin_raw)))).issubset((id(str),)):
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
                            or not frozenset(map(id,map(type,dict.keys(raw)))).issubset((id(str),))):
                        return 'committed_review_not_selected'
                    for name,original in original_fields:
                        if dict.get(raw,name,_LAYOUT_ABSENT) is not original:return 'committed_review_not_selected'
            for raw in (runtime_raw,result_raw,config_raw):
                if type(raw) is not dict or len(raw)>4096 or not frozenset(map(id,map(type,dict.keys(raw)))).issubset((id(str),)):
                    return 'committed_review_not_selected'
            if (dict.get(runtime_raw,'_closed') is not False
                    or dict.get(runtime_raw,'_active') is not scheduled[0]
                    or dict.get(runtime_raw,'_active_units') is not scheduled[1]
                    or dict.get(runtime_raw,'_assessment_owners') is not data['registry']
                    or dict.get(runtime_raw,'_unknown_calls') is not storage[4]
                    or dict.get(config_raw,'_verdicts_finalized') is not False
                    or dict.get(result_raw,'outcomes') is not outcomes):
                return 'committed_review_not_selected'
            active,units=scheduled[0],scheduled[1]
            if (type(active) is not dict or type(units) is not dict or len(active)>256 or len(units)>256
                    or not frozenset(map(id,map(type,dict.keys(active)))).issubset((id(str),))
                    or any(type(key) is not tuple or len(key)!=3 or type(key[0]) is not str
                        or type(key[1]) is not str or type(key[2]) is not int for key in dict.keys(units))
                    or dict.get(active,scheduled[3]) is not reservation
                    or dict.get(units,data['occurrence']) is not reservation):
                return 'committed_review_not_selected'
            registry_raw=GetSetDescriptorType.__get__(_REGISTRY_STORAGE,data['registry'],AssessmentOwners)
            if (type(registry_raw) is not dict or len(registry_raw)>4096
                    or not frozenset(map(id,map(type,dict.keys(registry_raw)))).issubset((id(str),))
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
                if type(raw) is not dict or len(raw)>512 or not frozenset(map(id,map(type,dict.keys(raw)))).issubset((id(str),)):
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
                        if (len(actual)!=len(original) or not frozenset(map(id,map(type,dict.keys(actual)))).issubset((id(str),))):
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
                if type(raw) is not dict or not frozenset(map(id,map(type,dict.keys(raw)))).issubset((id(str),)):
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
                if (type(namespace) is not dict or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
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
                list.__setitem__(outcomes,index,candidate)
            except BaseException as primary:
                try:
                    list.__setitem__(outcomes,index,prior)
                    for name,child in saved.items():dict.__setitem__(result_raw,name,child)
                    for child,descriptor in fields:MemberDescriptorType.__set__(descriptor,value,child)
                    dict.__setitem__(_ISSUED,id(value),original_row)
                except BaseException as cleanup:
                    BaseException.add_note(primary,'Callee CAS rollback failure: '+type(cleanup).__name__)
                raise
    if type(data['admission']) is _BINARY_INPUT_TYPE:
        try:
            from .original_binary_archive import record_original_binary_archive_adoption as record_original_binary_archive_adoption
            ((_binary_call_args:=(candidate,acknowledgement,gap,result)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_archive','record_original_binary_archive_adoption') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        except Exception as archive_error:
            if g._protected(archive_error):raise
            # Actual G ACK/canonical CAS already succeeded; missing optional
            # DATA link stays unavailable and never becomes a native grant.
    return 'published'


def original_callee_writer_current(ticket, *, physical):
    """Closed G currentness predicate, with no generic enrolment/callback API."""
    if type(physical) is not bool:
        return False
    frame=sys._getframe(1)
    if (frame.f_code is not g._original_callee_writer_current.__code__
            or frame.f_globals is not vars(g)):
        raise ValueError('original_callee_writer_check_not_original_G')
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
    if _record_field(generation,'kind') not in ('callee-continuation','binary-callee-continuation'):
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
        return (not physical or (_input_current(data['admission'],physical=True) and data['runtime'].can_publish(data['reservation'])
            and _fresh_accounting(ticket)==data['billing']))
    # Successful cleanup retires the transient scheduling reservation, not the
    # independently committed review. No old prior DTO is re-measured/revived.
    return (data['stage'] in ('acknowledged','retired')
        and data['outcome'] is g._g_read(ticket,'outcome')
        and data['material'] is g._g_read(ticket,'material')
        and g._g_read(ticket,'stage')=='acknowledged'
        and any(item is data['outcome'] for item in outcomes))


def seal_original_callee(original, changed, candidates, runtime_type, result_type):
    global _CODES, _FUNCTIONS, _RUNTIME_TYPE, _RUNTIME_STORAGE, _RESULT_TYPE, _RESULT_STORAGE
    global _RESULT_LAYOUT, _RUNTIME_LAYOUT, _CONFIG_LAYOUT, _CONFIG_STORAGE, _CONFIG_TYPE
    global _COUNTER_BINDINGS, _CONTROLLER_BINDING, _BODY_BINDING, _CONTROLLER_KEYWORDS, _IDLE_CODE, _WORKER_CODE, _RESOURCE_LAYOUT, _REQUEST_REGISTER_BINDING, _REQUEST_PARSE_BINDING, _BUNDLE_LAYOUT, _BUILD_BINDING, _REQUEUE_BINDING
    global _CAS_UNIT_LAYOUT,_CAS_LEASE_LAYOUT,_CAS_EVENT_LAYOUT,_CAS_REGISTRY_LAYOUT
    global _CAS_RUNTIME_POLICY_LAYOUT,_CAS_CONFIG_POLICY_LAYOUT,_INPUT_CAPTURE_BINDING,_INPUT_SOURCE_CUSTODY
    frame = sys._getframe(1)
    if (_CODES is not None or frame.f_code.co_name != '<module>'
            or frame.f_globals.get('_re_review_study_enriched') is not original
            or type(original) is not FunctionType or original.__globals__ is not frame.f_globals):
        raise ValueError('original_callee_not_definition_epoch')
    def nested(code, name):
        matches = [child for child in code.co_consts if type(child) is CodeType and child.co_name == name]
        if len(matches) != 1:
            raise ValueError('original_callee_nested_producer_unavailable')
        return matches[0]
    controller=frame.f_globals['_run_callee_continuations']
    body=frame.f_globals['_run_audit_body']
    _CONTROLLER_BINDING=(frame.f_globals,'_run_callee_continuations',controller,controller.__code__,controller.__defaults__,controller.__kwdefaults__)
    _IDLE_CODE=nested(body.__code__,'_knowledge_idle')
    _WORKER_CODE=nested(body.__code__,'_knowledge_review_one')
    _CONTROLLER_KEYWORDS=g._g_builtin_pin(controller.__kwdefaults__)
    _BODY_BINDING=(frame.f_globals,'_run_audit_body',body,body.__code__,body.__defaults__,body.__kwdefaults__)
    from . import callee_assessment_context as bundles
    _BUNDLE_LAYOUT=g._capture_g_layout(bundles.CalleeAssessmentBundle,('payload','contributors'))
    bindings=[]
    for namespace,name in ((vars(bundles),'build_callee_assessment_bundle'),(frame.f_globals,'_requeue_ready_callee_assessments')):
        fn=namespace[name]
        bindings.append((namespace,name,fn,fn.__code__,fn.__defaults__,fn.__kwdefaults__,
            g._g_builtin_pin(fn.__defaults__),g._g_builtin_pin(fn.__kwdefaults__)))
    _BUILD_BINDING,_REQUEUE_BINDING=bindings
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
        raise ValueError('original_callee_original_processing_helpers_unavailable')
    _FUNCTIONS = (original, tuple((name, function, function.__code__)
        for name, function in zip(names, originals)),transforms)
    _COUNTER_BINDINGS=tuple((frame.f_globals,name,function,function.__code__,
        function.__defaults__,function.__kwdefaults__)
        for name,function in zip(names[5:],counters))
    _original_counter_functions()  # Validate actual declaration signatures now.
    from .review_resources import RunReviewResources
    _RESOURCE_LAYOUT=g._capture_g_layout(RunReviewResources,('_retired','_retiring'))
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
    from .binary_review_scope import BinaryKnowledgeOrigin,BinaryInputIdentity
    from .caller_review_context import CallerContextAnswer,CallerContextMaterial,CallerContextRequest,CallerContextBatch
    from core.concepts.subject_study import SubjectExplanation,SubjectMaterial
    for cls in (KnowledgeReservation,KnowledgeContinuation,KnowledgeOrigin,SourceIdentity,BinaryKnowledgeOrigin,BinaryInputIdentity,
                CallerContextAnswer,CallerContextMaterial,CallerContextRequest,CallerContextBatch,SubjectExplanation,SubjectMaterial):
        # Init fields only: BinaryInputIdentity.domain is an init=False plain
        # default — a class attribute that never enters an instance __dict__,
        # so the G-field dict read would refuse every identity. No other
        # listed class carries init=False fields.
        _PACKET_LAYOUTS[cls]=g._capture_g_layout(cls,tuple(field.name for field in fields(cls) if field.init))
    from . import caller_review_context as requests
    fn=runtime_type.__dict__['_register_caller_requests']
    _REQUEST_REGISTER_BINDING=(fn.__globals__,'_register_caller_requests',fn,fn.__code__,fn.__defaults__,fn.__kwdefaults__)
    capture=runtime_type.__dict__['_capture_delivered_inputs']
    wrapper=runtime_type.__dict__['wrap_review']
    _INPUT_CAPTURE_BINDING=(capture.__globals__,capture,capture.__code__,
        capture.__defaults__,capture.__kwdefaults__,wrapper,wrapper.__code__,
        tuple(code for code in wrapper.__code__.co_consts if type(code) is CodeType and code.co_name=='review'),
        wrapper.__defaults__,wrapper.__kwdefaults__,
        tuple(child for review_code in wrapper.__code__.co_consts
            if type(review_code) is CodeType and review_code.co_name=='review'
            for child in review_code.co_consts if type(child) is CodeType
                and child.co_name in ('review_validity','review_preparation_validity')),
        (runtime_type.__dict__['_admit_client_key'],runtime_type.__dict__['_admit_client_key'].__code__,
            runtime_type.__dict__['_admit_client_key'].__globals__,
            runtime_type.__dict__['_admit_client_key'].__defaults__,runtime_type.__dict__['_admit_client_key'].__kwdefaults__))
    from . import review_input_scope as source_inputs
    from .primary_review_input import PrimaryReviewInput
    from .knowledge_requests import KnowledgeOrigin
    from .refutation_source import SourceIdentity
    from .ordinary_generation_transition import _Generation,sealed_data_current
    source_class=source_inputs.CapturedReviewInput
    source_layout=g._capture_g_layout(source_class,('root_label','root','file','source_identity'))
    source_methods=tuple((name,method,method.__code__,method.__defaults__,method.__kwdefaults__,
        method.__closure__,tuple(id(cell.cell_contents) for cell in method.__closure__) if method.__closure__ else (),
        method.__globals__)
        for name,method in tuple(type.__getattribute__(source_class,'__dict__').items())
        if type(method) is FunctionType)
    def source_binding(function):
        return (function.__globals__,function.__name__,function,function.__code__,
            function.__defaults__,function.__kwdefaults__)
    _INPUT_SOURCE_CUSTODY=(vars(source_inputs),source_class,source_layout,source_methods,
        source_binding(g._construct_g_record),source_binding(_check_g_layout),
        tuple(type.__getattribute__(source_class,'__dict__').items()),
        dict.get(_check_g_layout.__globals__,'_ABSENT'),
        g._capture_g_layout(PrimaryReviewInput,('origin','source','context')),
        g._capture_g_layout(KnowledgeOrigin,('file','function','line_start','source_identity')),
        g._capture_g_layout(SourceIdentity,('sha256','version')),
        g._capture_g_layout(source_inputs.ReviewInputScope,('origin','record_digest','inputs','assessment')),
        g._capture_g_layout(_Generation,('predecessor',)),source_binding(sealed_data_current),
        (SubjectExplanation,CallerContextAnswer),source_binding(_inherited_callee_packet))
    fn=requests.register_caller_context_requests
    _REQUEST_PARSE_BINDING=(vars(requests),'register_caller_context_requests',fn,fn.__code__,fn.__defaults__,fn.__kwdefaults__)
    _RUNTIME_TYPE, _RESULT_TYPE = runtime_type, result_type
    _RUNTIME_STORAGE = type.__getattribute__(runtime_type, '__dict__').get('__dict__')
    _RESULT_STORAGE = type.__getattribute__(result_type, '__dict__').get('__dict__')
    if any(type(value) is not GetSetDescriptorType for value in (_RUNTIME_STORAGE, _RESULT_STORAGE)):
        raise ValueError('original_callee_original_storage_unavailable')
    from .knowledge_runtime import _IssuedUnitLease,_OwnedUnitLease
    from threading import Event
    _CAS_UNIT_LAYOUT=g._capture_g_layout(_IssuedUnitLease,tuple(field.name for field in fields(_IssuedUnitLease)))
    _CAS_LEASE_LAYOUT=g._capture_g_layout(_OwnedUnitLease,tuple(field.name for field in fields(_OwnedUnitLease)))
    _CAS_EVENT_LAYOUT=g._capture_g_layout(Event,('_flag','_cond'))
    _CAS_REGISTRY_LAYOUT=g._capture_g_layout(AssessmentOwners,('active','current','primary_completions',
        'primary_processing','primary_publications','published','lock'))
    _CAS_RUNTIME_POLICY_LAYOUT=g._capture_g_layout(runtime_type,('deadline','_accounting_config'))
    _CAS_CONFIG_POLICY_LAYOUT=g._capture_g_layout(config_type,('run_deadline_monotonic','_verdicts_finalized'))
    from .knowledge_runtime import _bind_original_callee_cleanup
    close=type.__getattribute__(runtime_type,'__dict__')['close']
    custody=(_LOCK,(_BUNDLES,_PHASES,_PHASE_GAPS,_REQUEST_FRONTS,_INPUTS,_PUBLISHED,_ISSUED),
        runtime_type,_RUNTIME_STORAGE,_LAYOUT[1].index('runtime'),close.__code__,close.__globals__)
    _bind_original_callee_cleanup(custody)
    g._CALLEE_CLOSE_BINDING=(runtime_type,close,close.__code__,close.__globals__,
        close.__defaults__,close.__kwdefaults__,close.__closure__,
        tuple(cell.cell_contents for cell in close.__closure__),custody)
    late_names=('_BINARY_INPUT_TYPE','_CODES','_FUNCTIONS','_RUNTIME_TYPE','_RUNTIME_STORAGE','_RESULT_TYPE',
        '_RESULT_STORAGE','_CONFIG_TYPE','_CONFIG_STORAGE','_COUNTER_BINDINGS',
        '_BODY_BINDING','_CONTROLLER_BINDING','_REQUEST_REGISTER_BINDING','_REQUEST_PARSE_BINDING',
        '_CAS_UNIT_LAYOUT','_CAS_LEASE_LAYOUT','_CAS_EVENT_LAYOUT','_CAS_REGISTRY_LAYOUT',
        '_CAS_RUNTIME_POLICY_LAYOUT','_CAS_CONFIG_POLICY_LAYOUT','_INPUT_CAPTURE_BINDING','_INPUT_SOURCE_CUSTODY')
    g._CALLEE_STATE_CUSTODY=(*g._CALLEE_STATE_CUSTODY,
        *((name,dict.get(globals(),name)) for name in late_names))
    g._CALLEE_PACKET_CUSTODY=tuple(dict.items(_PACKET_LAYOUTS))


_REGISTRY_LAYOUT=g._capture_g_layout(AssessmentOwners,('lock',))
_REGISTRY_STORAGE=type.__getattribute__(AssessmentOwners,'__dict__').get('__dict__')
_LAYOUT = g._capture_g_layout(_Handoff, tuple(field.name for field in fields(_Handoff)))
_RETIRE_CODE=next(code for code in _MainProcessing.__exit__.__code__.co_consts
    if type(code) is CodeType and code.co_name=='retire')
_TRANSITION_CODES = (invoke_original_callee.__code__,
    next(code for code in invoke_original_callee.__code__.co_consts
         if type(code) is CodeType and code.co_name == 'retire_failed'), _MainProcessing.__enter__.__code__,
    next(code for code in _MainProcessing.__exit__.__code__.co_consts
         if type(code) is CodeType and code.co_name == 'retire'), publish_original_callee.__code__)

# A closed definition-epoch registration, not a caller-supplied code allowlist.



# Original callee admission and publication frontier. These registries retain
# original objects until genuine runtime.close revokes them, outside CAS locks.
from .original_binary_callee_continuation import _BinaryCalleeInput as _BINARY_INPUT_TYPE
_ADMISSION = ContextVar('original_source_callee_admission', default=None)
_INPUTS = {}  # type: dict[int, tuple[object, ...]]
_PUBLISHED = {}  # type: dict[int, tuple[object, ...]]
_CONTROLLER_BINDING = None
_BODY_BINDING = None


class _CalleeInput:
    __slots__ = ()


def _input(value):
    if type(value) is _BINARY_INPUT_TYPE:
        from .original_binary_callee_continuation import input_data as input_data
        return ((_binary_call_args:=(value,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','input_data') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
    if type(value) is not _CalleeInput:
        raise ValueError('original_callee_input_type')
    with _LOCK:
        row = dict.get(_INPUTS,id(value))
    if (type(row) is not tuple or len(row)!=3 or row[0] is not value
            or type(row[1]) is not dict or type(row[2]) is not tuple
            or len(row[1])!=len(row[2])
            or any(type(key) is not str for key in tuple(dict.keys(row[1])))
            or any(dict.get(row[1],name) is not child for name,child in row[2])):
        raise ValueError('original_callee_input_not_original')
    return row[1]


def _input_current(value, *, physical):
    if type(value) is _BINARY_INPUT_TYPE:
        from .original_binary_callee_continuation import input_current as input_current
        return ((_binary_call_args:=(value,)),(_binary_call_kwargs:={'physical':physical}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','input_current') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
    data=_input(value)
    raw=_storage(data['runtime'],_RUNTIME_STORAGE,_RUNTIME_TYPE)
    config=_storage(data['config'],_CONFIG_STORAGE,_CONFIG_TYPE)
    if raw.get('_closed') is not False or config.get('_verdicts_finalized') is not False:
        return False
    from .review_cycle import KnowledgeContinuation
    packet=g._read_g_fields(data['reservation'].packet,_PACKET_LAYOUTS[KnowledgeContinuation])
    inherited_custody=_INPUT_SOURCE_CUSTODY
    if type(inherited_custody) is not tuple or len(inherited_custody)!=16:
        raise ValueError('original_callee_inherited_source_custody')
    inherited_binding=inherited_custody[15]
    if type(inherited_binding) is not tuple or len(inherited_binding)!=6:
        raise ValueError('original_callee_inherited_endpoint_shape')
    namespace,name,function,code,defaults,keywords=inherited_binding
    if (type(namespace) is not dict or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
            or type(name) is not str or name!='_inherited_callee_packet'
            or dict.get(namespace,name) is not function or type(function) is not FunctionType
            or function.__code__ is not code or function.__globals__ is not namespace
            or function.__defaults__ is not None or defaults is not None
            or function.__kwdefaults__ is not None or keywords is not None
            or function.__closure__ is not None):
        raise ValueError('original_callee_inherited_endpoint_changed')
    inherited_proof=function(data['prior'],packet,None)
    if (inherited_proof[0] is not data['inherited_packet'][0]
            or any(len(current)!=len(original) or any(item[0] is not old[0]
                or item[1]!=old[1] for item,old in zip(current,original))
                for current,original in zip(inherited_proof[1:],data['inherited_packet'][1:]))):
        return False
    for outcome,ticket,material,owner,owner_pin,storage in data['contributors']:
        if (g._ticket(outcome) is not ticket or not g._same_material(outcome,material)
                or not g._reasoned_owner_current(owner,owner_pin)
                or g._reasoned_storage_record(g._g_read(ticket,'epoch')) is not storage
                or not g._processed_pure(ticket,outcome)):
            return False
        if physical and g.require_original_completion_or_publication(outcome) is None:
            return False
    outcomes=_storage(data['result'],_RESULT_STORAGE,_RESULT_TYPE).get('outcomes')
    if type(outcomes) is not list or len(outcomes)>100000:
        return False
    if any(sum(item is row[0] for item in outcomes)!=1 for row in data['contributors']):
        return False
    expected=data['prior']
    with _LOCK:
        issued=tuple(dict.values(_ISSUED))
    for row in issued:
        if (type(row) is not tuple or len(row)!=2 or type(row[1]) is not tuple
                or len(row[1])!=len(_LAYOUT[1])):
            return False
        values=row[1]
        if values[_LAYOUT[1].index('admission')] is not value:
            continue
        stage=values[_LAYOUT[1].index('stage')]
        candidate=values[_LAYOUT[1].index('outcome')]
        if type(stage) is not str:
            return False
        if stage in ('acknowledged','retired') and candidate is not None:
            ticket=g._ticket(candidate)
            ticket_stage=None if ticket is None else g._g_read(ticket,'stage')
            if (ticket is not None and type(ticket_stage) is str and ticket_stage=='acknowledged'
                    and values[_LAYOUT[1].index('material')] is g._g_read(ticket,'material')):
                expected=candidate
    if physical:
        source_custody=_INPUT_SOURCE_CUSTODY
        retained=source_custody[13]
        namespace,name,function,code,defaults,keywords=retained
        if (type(namespace) is not dict or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                or dict.get(namespace,name) is not function or type(function) is not FunctionType
                or function.__code__ is not code or function.__globals__ is not namespace
                or function.__defaults__ is not defaults or function.__kwdefaults__ is not keywords
                or defaults is not None or keywords is not None):
            return False
        sealed=False
        for row in issued:
            values=row[1]
            if values[_LAYOUT[1].index('admission')] is value:
                generation=values[_LAYOUT[1].index('generation')]
                predecessor=g._read_g_fields(generation,source_custody[12])['predecessor']
                # Read the original predecessor first, then revalidate the
                # retained endpoint after that delegate and before invocation.
                if (type(namespace) is not dict or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                        or dict.get(namespace,name) is not function or type(function) is not FunctionType
                        or function.__code__ is not code or function.__globals__ is not namespace
                        or function.__defaults__ is not defaults or function.__kwdefaults__ is not keywords
                        or defaults is not None or keywords is not None):
                    return False
                # Historical source currentness never revives an old owner.
                if not function(predecessor,physical=True):return False
                sealed=True
        if not sealed and g.require_original_completion_or_publication(data['prior']) is None:
            return False
    key=(g._g_read(expected,'file'),g._g_read(expected,'function'),g._g_read(expected,'line'))
    if type(key[0]) is not str or type(key[1]) is not str or type(key[2]) is not int:
        return False
    occurrences=[]
    for item in outcomes:
        if type(item) is not g._OUTCOME_TYPE:
            return False
        occurrence=(g._g_read(item,'file'),g._g_read(item,'function'),g._g_read(item,'line'))
        if (type(occurrence[0]) is not str or type(occurrence[1]) is not str
                or type(occurrence[2]) is not int):
            return False
        if occurrence==key:
            occurrences.append(item)
    return len(occurrences)==1 and occurrences[0] is expected


def _contributor_generation_current(ticket):
    """A re-reviewed contributor counts like an initial one if it is selected.

    Its receipt, material and scope are those of the newest recorded review;
    the scope already joins what the earlier review depended on.
    """
    from .ordinary_generation_transition import _record_field,_Projection,_Generation,_state
    projection=g._g_read(ticket,'generation_projection')
    if projection is None:
        return True
    if type(projection) is not _Projection:
        return False
    generation=_record_field(projection,'generation')
    return (type(generation) is _Generation and _state(generation) is not None
        and _record_field(generation,'successor') is ticket
        and _record_field(generation,'selected') is True
        and _record_field(generation,'refusal') is None)


def run_original_callee(runtime,result,config,reservation,prior,gap,ctx,contributors,scopes,inputs,binding):
    """Only the maintained original callee controller may issue this input."""
    from .knowledge_resume_normal import original_normal_runtime
    if original_normal_runtime(config) is not runtime:
        return None  # Existing unselected legacy path keeps its contract.
    frame=sys._getframe(1)
    if (not _controller_current()
            or frame.f_code is not _CONTROLLER_BINDING[3]
            or frame.f_globals is not _CONTROLLER_BINDING[0]
            or any(frame.f_locals.get(name) is not child for name,child in (
                ('runtime',runtime),('result',result),('config',config),('reservation',reservation),
                ('prior',prior),('gap',gap),('ctx',ctx),('contributors',contributors),('scopes',scopes),('callee_binding',binding)))):
        raise ValueError('original_callee_input_not_actual_controller')
    width=max(1,config.review_passes,len(config.models or ()) if config.multi_model else 1)
    if type(contributors) is not tuple:
        raise ValueError('original_callee_contributors_not_closed')
    if width!=1:
        return ('original_source_callee_domain_unavailable',prior.status)
    if g._g_read(prior,'file').startswith('binary:'):
        from .original_binary_callee_continuation import run_binary_callee as run_binary_callee
        return ((_binary_call_args:=(runtime,result,config,reservation,prior,gap,ctx,contributors,scopes,inputs,binding)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','run_binary_callee') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
    if (type(inputs) is not dict or type(contributors) is not tuple
            or not 1<=len(contributors)<=32 or any(item is prior for item in contributors)
            or not runtime.can_publish(reservation)):
        raise ValueError('original_callee_input_shape_or_reservation')
    _original_bundle(binding,runtime,config,result,prior,contributors,ctx)
    from .continuation_context import context_spec,context_version
    from .callee_review_context import render_callee_context
    from .context import _defend_identifier
    payload=ctx.get('callee_contract_violation')
    rendered=render_callee_context(payload,defend_identifier=_defend_identifier)
    spec=context_spec(ctx,kind='callee_contract',version=context_version(rendered))
    if not rendered or spec is None:
        raise ValueError('original_callee_payload_unavailable')
    records=[]
    for outcome in contributors:
        committed=g.require_original_completion_or_publication(outcome)
        ticket=g._ticket(outcome)
        if (ticket is None or committed is None or g._g_read(ticket,'past') is not None
                or g._g_read(ticket,'failure') is not None):
            raise ValueError('original_callee_contributor_ACK_unavailable')
        if not _contributor_generation_current(ticket):
            raise ValueError('original_callee_contributor_generation_unavailable')
        owner=g._g_read(ticket,'receipt').owner
        values=g._reasoned_owner_data(owner)
        storage=g._reasoned_storage_record(g._g_read(ticket,'epoch'))
        if (values is None or storage is None or values['config'] is not config
                or values['registry'] is not _storage(runtime,_RUNTIME_STORAGE,_RUNTIME_TYPE).get('_assessment_owners')
                or g._g_read(ticket,'receipt').runtime is not runtime):
            raise ValueError('original_callee_contributor_storage_unavailable')
        records.append((outcome,ticket,g._g_read(ticket,'material'),owner,
            tuple(values[name] for name in g._REASONED_OWNER_NAMES),storage))
    value=_CalleeInput()
    from .review_cycle import KnowledgeContinuation
    packet=g._read_g_fields(reservation.packet,_PACKET_LAYOUTS[KnowledgeContinuation])
    inherited_custody=_INPUT_SOURCE_CUSTODY
    if type(inherited_custody) is not tuple or len(inherited_custody)!=16:
        raise ValueError('original_callee_inherited_source_custody')
    inherited_binding=inherited_custody[15]
    if type(inherited_binding) is not tuple or len(inherited_binding)!=6:
        raise ValueError('original_callee_inherited_endpoint_shape')
    namespace,name,function,code,defaults,keywords=inherited_binding
    if (type(namespace) is not dict or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
            or type(name) is not str or name!='_inherited_callee_packet'
            or dict.get(namespace,name) is not function or type(function) is not FunctionType
            or function.__code__ is not code or function.__globals__ is not namespace
            or function.__defaults__ is not None or defaults is not None
            or function.__kwdefaults__ is not None or keywords is not None
            or function.__closure__ is not None):
        raise ValueError('original_callee_inherited_endpoint_changed')
    inherited_proof=function(prior,packet,None)
    inherited_packet=inherited_proof
    data=dict(runtime=runtime,config=config,result=result,reservation=reservation,
        prior=prior,prior_material=g._material(prior),gap=gap,inherited_packet=inherited_packet,
        contributors=tuple(records),payload=g._g_builtin_pin(payload),context_id=spec['context_id'],
        previous_requests=tuple(runtime.caller_requests()))
    with _LOCK:
        if len(_INPUTS)>=4096:
            raise ValueError('original_callee_input_bound')
        dict.__setitem__(_INPUTS,id(value),(value,data,tuple(dict.items(data))))
    if not _input_current(value,physical=True):
        raise ValueError('original_callee_contributor_changed_before_dispatch')
    from .ready_review_context import ReadyReviewFrame
    ready=ReadyReviewFrame(ctx,prior,scopes)
    token=_ADMISSION.set(value)
    historical_failed_return=False
    history_state=g._CALLEE_STATE_CUSTODY
    history_functions=_FUNCTIONS
    try:
        history_getter=g._CALLEE_LOOKUP_BINDING
        if (history_getter is not g._CALLEE_ORIGINAL_BINDING
                or not g._original_scalar_function_binding_current(history_getter,None)):
            raise ValueError('original_callee_history_lookup_changed')
        history_custody=g._CALLEE_HISTORICAL_CUSTODY
        history_endpoint=history_getter[2]('_callee_historical_DATA_access')
        if (type(history_endpoint) is not tuple or len(history_endpoint)!=8
                or type(history_endpoint[0]) is not dict
                or not frozenset(map(id,map(type,dict.keys(history_endpoint[0])))).issubset((id(str),))
                or dict.get(history_endpoint[0],'_callee_historical_DATA_access') is not history_endpoint[2]
                or type(history_endpoint[2]) is not type(history_getter[2])
                or history_endpoint[2].__code__ is not history_endpoint[3]
                or history_endpoint[2].__globals__ is not history_endpoint[0]
                or history_endpoint[2].__defaults__ is not None
                or history_endpoint[2].__kwdefaults__ is not None
                or history_endpoint[2] is not history_custody[0]
                or history_endpoint[2].__closure__ is not history_custody[1]
                or any(cell.cell_contents is not child for cell,child in zip(history_custody[1],history_custody[2]))):
            raise ValueError('original_callee_history_endpoint_changed')
        history_endpoint[2]('capture',value,result,config,None)
        historical_terminal_error=None
        try:
            if (g._CALLEE_STATE_CUSTODY is not history_state or _FUNCTIONS is not history_functions
                    or type(history_state) is not tuple or len(history_state)>128
                    or any(type(item) is not tuple or len(item)!=2 or type(item[0]) is not str
                        for item in history_state)
                    or not any(alias=='_FUNCTIONS' and original is history_functions
                        for alias,original in history_state)
                    or type(history_functions) is not tuple or len(history_functions)!=3
                    or type(history_functions[0]) is not FunctionType
                    or type(history_functions[1]) is not tuple or not 1<=len(history_functions[1])<=16
                    or type(history_functions[2]) is not tuple
                    or type(history_functions[1][0]) is not tuple or len(history_functions[1][0])!=3
                    or type(history_functions[1][0][0]) is not str
                    or history_functions[1][0][0]!='_re_review_study_enriched'
                    or history_functions[1][0][1] is not history_functions[0]
                    or type(history_functions[1][0][2]) is not CodeType
                    or history_functions[0].__code__ is not history_functions[1][0][2]
                    or type(history_functions[0].__globals__) is not dict
                    or not frozenset(map(id,map(type,dict.keys(history_functions[0].__globals__)))).issubset((id(str),))
                    or dict.get(history_functions[0].__globals__,'_re_review_study_enriched') is not history_functions[0]):
                raise ValueError('original_callee_history_worker_definition_changed')
            history_functions[0](result,config,frame.f_locals['review_fn'],inputs['checklist'],
                inputs['context_map'],inputs['evidence_index'],inputs.get('sarif_cache'),
                inputs.get('entry_points') or set(),{(prior.file,prior.function,prior.line)},
                frame.f_locals['start_time'],inputs.get('on_progress'),max_workers=1,
                audit_log=inputs.get('audit_log'),discovered_evidence=inputs.get('discovered_evidence'),
                joern_server=inputs.get('joern_server'),mechanical_findings=inputs.get('mechanical_findings'),
                synthesis_counter=inputs.get('synthesis_counter'),knowledge_runtime=runtime,
                knowledge_reservation=reservation,ready_review_frame=ready)
        except BaseException as terminal:
            # Preserve the actual original dispatch exception. The sealed
            # issuer alone decides whether its exact failed work has DATA.
            historical_terminal_error=terminal
            raise
        finally:
            if historical_terminal_error is not None:
                try:
                    history_getter=g._CALLEE_LOOKUP_BINDING
                    if (history_getter is not g._CALLEE_ORIGINAL_BINDING
                            or not g._original_scalar_function_binding_current(history_getter,None)):
                        raise ValueError('original_callee_history_lookup_changed')
                    history_custody=g._CALLEE_HISTORICAL_CUSTODY
                    history_endpoint=history_getter[2]('_callee_historical_DATA_access')
                    if (type(history_endpoint) is not tuple or len(history_endpoint)!=8
                            or type(history_endpoint[0]) is not dict
                            or not frozenset(map(id,map(type,dict.keys(history_endpoint[0])))).issubset((id(str),))
                            or dict.get(history_endpoint[0],'_callee_historical_DATA_access') is not history_endpoint[2]
                            or type(history_endpoint[2]) is not type(history_getter[2])
                            or history_endpoint[2].__code__ is not history_endpoint[3]
                            or history_endpoint[2].__globals__ is not history_endpoint[0]
                            or history_endpoint[2].__defaults__ is not None
                            or history_endpoint[2].__kwdefaults__ is not None
                            or history_endpoint[2] is not history_custody[0]
                            or history_endpoint[2].__closure__ is not history_custody[1]
                            or any(cell.cell_contents is not child for cell,child in zip(history_custody[1],history_custody[2]))):
                        raise ValueError('original_callee_history_endpoint_changed')
                    history_endpoint[2]('finish',value,result,config,None)
                except BaseException as secondary:
                    # Same primary precedence as original cleanup. Never turn
                    # a failed historical projection into successful dispatch.
                    if g._protected(secondary) and not g._protected(historical_terminal_error):
                        raise
        historical_failed_return=not any(record[0] is value and _published_current(record)
            for record in tuple(dict.values(_PUBLISHED)))
        if type(historical_failed_return) is not bool:
            raise ValueError('original_callee_terminal_marker_shape')
        history_getter=g._CALLEE_LOOKUP_BINDING
        if (history_getter is not g._CALLEE_ORIGINAL_BINDING
                or not g._original_scalar_function_binding_current(history_getter,None)):
            raise ValueError('original_callee_history_lookup_changed')
        history_custody=g._CALLEE_HISTORICAL_CUSTODY
        history_endpoint=history_getter[2]('_callee_historical_DATA_access')
        if (type(history_endpoint) is not tuple or len(history_endpoint)!=8
                or type(history_endpoint[0]) is not dict
                or not frozenset(map(id,map(type,dict.keys(history_endpoint[0])))).issubset((id(str),))
                or dict.get(history_endpoint[0],'_callee_historical_DATA_access') is not history_endpoint[2]
                or type(history_endpoint[2]) is not type(history_getter[2])
                or history_endpoint[2].__code__ is not history_endpoint[3]
                or history_endpoint[2].__globals__ is not history_endpoint[0]
                or history_endpoint[2].__defaults__ is not None
                or history_endpoint[2].__kwdefaults__ is not None
                or history_endpoint[2] is not history_custody[0]
                or history_endpoint[2].__closure__ is not history_custody[1]
                or any(cell.cell_contents is not child for cell,child in zip(history_custody[1],history_custody[2]))):
            raise ValueError('original_callee_history_endpoint_changed')
        history_endpoint[2]('finish',value,result,config,None)
    finally:
        _ADMISSION.reset(token)
    for record in tuple(dict.values(_PUBLISHED)):
        if record[0] is value and _published_current(record):
            return ('published',g._g_read(record[2],'status'))
    return ('original_callee_publication_not_committed',prior.status)



def _define_callee_historical_DATA():
    issued = {}
    original_rlock_type=type(_LOCK)
    original_rows = []
    original_exports = []
    producer=run_original_callee
    producer_code=producer.__code__
    producer_globals=producer.__globals__
    from .primary_review_input import SourceFoundationUnavailable
    from core.llm.budget_errors import LLMCallAdmissionRefused
    from .knowledge_calls import KnowledgeCallRefused
    source_terminal_type=SourceFoundationUnavailable
    admission_terminal_type=LLMCallAdmissionRefused
    unit_terminal_type=KnowledgeCallRefused
    from core.llm.client import LLMClient
    from .attempt_reservations import AttemptReservations
    client_layout=g._capture_g_layout(LLMClient,('_attempt_reservation_store',))
    store_layout=g._capture_g_layout(AttemptReservations,('_rows','_lock','gap'))
    from . import journal as history_journal
    from . import record as history_record
    from core.coverage import ordinary_commit as history_commit
    dependencies=tuple((vars(module),name,fn,fn.__code__,fn.__globals__,fn.__defaults__,
        fn.__kwdefaults__,tuple(fn.__defaults__ or ()),
        tuple(dict.items(fn.__kwdefaults__)) if fn.__kwdefaults__ is not None else ())
        for module,name in ((history_journal,'load_entries'),(history_commit,'committed_snapshot'),
            (history_commit,'descriptor'),(history_commit,'_raw_snapshot'),
            (history_commit,'signed_row_sha256'),(history_commit,'predecessor_admitted'),
            (history_record,'append_audit_log'))
        for fn in (dict.__getitem__(vars(module),name),))
    def access(operation, value, result, config, outcome):
        # The definition-issued closure is pinned by the original G loader.
        # Rows retain only weak application objects plus bounded closed DATA.
        frame = sys._getframe(1)
        if operation == 'capture':
            if (producer.__code__ is not producer_code or producer.__globals__ is not producer_globals
                    or type(producer_globals) is not dict
                    or not frozenset(map(id,map(type,dict.keys(producer_globals)))).issubset((id(str),))
                    or dict.get(producer_globals,'run_original_callee') is not producer
                    or frame.f_code is not producer_code or frame.f_globals is not producer_globals
                    or frame.f_locals.get('value') is not value
                    or _ADMISSION.get() is not value):
                raise ValueError('original_callee_history_not_actual_admission')
            history_state=frame.f_locals.get('history_state')
            history_functions=frame.f_locals.get('history_functions')
            if (g._CALLEE_STATE_CUSTODY is not history_state or _FUNCTIONS is not history_functions
                    or type(history_state) is not tuple or len(history_state)>128
                    or any(type(item) is not tuple or len(item)!=2 or type(item[0]) is not str
                        for item in history_state)
                    or not any(alias=='_FUNCTIONS' and original is history_functions
                        for alias,original in history_state)
                    or type(history_functions) is not tuple or len(history_functions)!=3
                    or type(history_functions[0]) is not FunctionType
                    or type(history_functions[1]) is not tuple or not 1<=len(history_functions[1])<=16
                    or type(history_functions[2]) is not tuple
                    or type(history_functions[1][0]) is not tuple or len(history_functions[1][0])!=3
                    or type(history_functions[1][0][0]) is not str
                    or history_functions[1][0][0]!='_re_review_study_enriched'
                    or history_functions[1][0][1] is not history_functions[0]
                    or type(history_functions[1][0][2]) is not CodeType
                    or history_functions[0].__code__ is not history_functions[1][0][2]
                    or type(history_functions[0].__globals__) is not dict
                    or not frozenset(map(id,map(type,dict.keys(history_functions[0].__globals__)))).issubset((id(str),))
                    or dict.get(history_functions[0].__globals__,'_re_review_study_enriched') is not history_functions[0]):
                raise ValueError('original_callee_history_worker_definition_changed')
            data = _input(value)
            participants = (data['prior'],) + tuple(row[0] for row in data['contributors'])
            records = []
            for participant_index,participant in enumerate(participants):
                committed = g.require_original_completion_or_publication(participant)
                root, descriptor, _, _ = g.original_commit_payload(committed)
                fields = g._material_values(participant)
                refutations=g._g_read(participant,'claim_refutations')
                if (type(fields['status']) is not str or fields['status'] not in (_AUDIT_STATUS_CLEAN, _AUDIT_STATUS_SUSPICIOUS)
                        or type(fields['evidence_tool']) is not str or fields['evidence_tool']!=''
                        or type(refutations) is not tuple or len(refutations)!=0):
                    return None  # Current native/tool publication is unchanged; no historical DATA grant.
                site = fields['file'], fields['function'], fields['line']
                if tuple(descriptor['occurrence']) != site:
                    raise ValueError('original_callee_history_occurrence_changed')
                material=(data['prior_material'] if participant_index==0 else data['contributors'][participant_index-1][2])
                records.append((ref(participant), site, (dict,material[4]),
                    ref(material[1]) if material[1] is not None else None,
                    ref(material[2]) if material[2] is not None else None,
                    descriptor['commit_id'], g._g_read(committed,'digest'), str(root),
                    g._LAYOUTS[type(participant)]))
            if len(issued) >= 4096:
                raise ValueError('original_callee_history_bound')
            config_raw=_storage(config,_CONFIG_STORAGE,_CONFIG_TYPE)
            client=dict.get(config_raw,'llm_budget_client')
            if type(client) is not client_layout[0]:return None
            store=g._read_g_fields(client,client_layout)['_attempt_reservation_store']
            if type(store) is not store_layout[0]:return None
            store_fields=g._read_g_fields(store,store_layout)
            if type(store_fields['_lock']) is not original_rlock_type or store_fields['gap'] is not None:
                return None  # No historical DATA on unsupported/incomplete accounting.
            row=(value, ref(result), ref(config), ref(data['runtime']),
                data['reservation'].packet.pass_id, tuple(records), False,ref(store),store_fields['_lock'])
            original_rows.append(row)
            issued[id(value)]=row
            return None
        if operation == 'finish':
            row = dict.get(issued,id(value))
            if (row is None and producer.__code__ is producer_code
                    and producer.__globals__ is producer_globals
                    and frame.f_code is producer_code and frame.f_globals is producer_globals
                    and frame.f_locals.get('value') is value and _ADMISSION.get() is value):
                return None  # Admission deliberately did not enroll this DATA-only family.
            if (producer.__code__ is not producer_code or producer.__globals__ is not producer_globals
                    or type(producer_globals) is not dict
                    or not frozenset(map(id,map(type,dict.keys(producer_globals)))).issubset((id(str),))
                    or dict.get(producer_globals,'run_original_callee') is not producer
                    or frame.f_code is not producer_code or frame.f_globals is not producer_globals
                    or frame.f_locals.get('value') is not value
                    or _ADMISSION.get() is not value
                    or type(row) is not tuple or len(row)!=9 or row[0] is not value
                    or not any(original is row for original in original_rows)):
                raise ValueError('original_callee_history_not_actual_terminal')
            # Normal failed work or an exact original source/admission refusal
            # may preserve DATA. Budget, cancellation and unknown provider
            # failures remain ineligible; no exception is consumed here.
            terminal=frame.f_locals.get('historical_terminal_error')
            terminal_failed=False
            if (type(terminal) is source_terminal_type or type(terminal) is admission_terminal_type
                    or type(terminal) is unit_terminal_type):
                if sys.exception() is not terminal:
                    raise ValueError('original_callee_history_terminal_not_active')
                history_state=frame.f_locals.get('history_state')
                history_functions=frame.f_locals.get('history_functions')
                if (g._CALLEE_STATE_CUSTODY is not history_state or _FUNCTIONS is not history_functions
                        or type(history_state) is not tuple or len(history_state)>128
                        or any(type(item) is not tuple or len(item)!=2 or type(item[0]) is not str
                            for item in history_state)
                        or not any(alias=='_FUNCTIONS' and original is history_functions
                            for alias,original in history_state)
                        or type(history_functions) is not tuple or len(history_functions)!=3
                        or type(history_functions[0]) is not FunctionType
                        or type(history_functions[1]) is not tuple or not 1<=len(history_functions[1])<=16
                        or type(history_functions[2]) is not tuple
                        or type(history_functions[1][0]) is not tuple or len(history_functions[1][0])!=3
                        or type(history_functions[1][0][0]) is not str
                        or history_functions[1][0][0]!='_re_review_study_enriched'
                        or history_functions[1][0][1] is not history_functions[0]
                        or type(history_functions[1][0][2]) is not CodeType
                        or history_functions[0].__code__ is not history_functions[1][0][2]
                        or type(history_functions[0].__globals__) is not dict
                        or not frozenset(map(id,map(type,dict.keys(history_functions[0].__globals__)))).issubset((id(str),))
                        or dict.get(history_functions[0].__globals__,'_re_review_study_enriched') is not history_functions[0]):
                    raise ValueError('original_callee_history_worker_definition_changed')
                traceback=terminal.__traceback__
                while traceback is not None:
                    if traceback.tb_frame.f_code is history_functions[1][0][2]:
                        terminal_failed=True
                    traceback=traceback.tb_next
            if frame.f_locals.get('historical_failed_return') is True or terminal_failed:
                ready=(*row[:6],True,*row[7:])
                original_rows.append(ready)
                issued[id(value)]=ready
            return None
        if operation == 'export':
            # Only the original finalizer exporter may persist this DATA set.
            frame_binding=next((binding for binding in g._CALLEE_LOCAL_POLICY
                if binding[1]=='capture_original_callee_historical_DATA'),None)
            if (frame_binding is None or frame.f_code is not frame_binding[3]
                    or frame.f_globals is not frame_binding[0]):
                raise ValueError('original_callee_history_not_original_exporter')
            export=next((original for original in original_exports
                if original[0] is outcome and original[2]() is result and original[3]() is config),None)
            if export is None:
                raise ValueError('original_callee_history_export_not_issued')
            entry={'action':'original_callee_retained_selection_snapshot','callee_retention':outcome}
            export_checks=[]
            # Consume the original immutable output pin, not mutable live
            # snapshot containers that can carry foreign iteration protocols.
            selection_nodes=dict(export[1][1])['selections'][1]
            for selection_node in selection_nodes:
                selection=dict(selection_node[1])
                site=tuple(node[1] for node in selection['occurrence'][1])
                binding=dict(selection['prior_binding'][1])
                pair=binding['commit_id'][1],binding['row_sha256'][1]
                proof=None
                for original in original_rows:
                    if (dict.get(issued,id(original[0])) is not original or original[6] is not True
                            or original[1]() is not result or original[2]() is not config):continue
                    for participant_record in original[5]:
                        participant=participant_record[0]()
                        if (participant is not None and participant_record[1]==site
                                and participant_record[5:7]==pair):
                            proof_runtime=original[3]()
                            if proof_runtime is None:continue
                            proof_raw=_storage(proof_runtime,_RUNTIME_STORAGE,_RUNTIME_TYPE)
                            proof_active=dict.get(proof_raw,'_active')
                            if (type(proof_active) is not dict or len(proof_active)>4096
                                    or not frozenset(map(id,map(type,dict.keys(proof_active)))).issubset((id(str),))
                                    or original[4] in proof_active):continue
                            runtime_view=(proof_active,type(proof_runtime),_RUNTIME_STORAGE,
                                type.__getattribute__(type(proof_runtime),'__mro__'))
                            proof=(original,[(participant,participant_record)],
                                g._reasoned_result_snapshot(result),runtime_view)
                if proof is None or proof[2] is None:
                    raise ValueError('original_callee_history_export_participant_unavailable')
                export_checks.append(proof)
            dependency=dependencies[6]
            namespace,name,function,code,original_globals,defaults,keywords,default_values,keyword_values=dependency
            if (type(namespace) is not dict or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                    or dict.get(namespace,name) is not function or type(function) is not FunctionType
                    or function.__code__ is not code or function.__globals__ is not original_globals
                    or function.__defaults__ is not defaults or function.__kwdefaults__ is not keywords
                    or (defaults is not None and (type(defaults) is not tuple or len(defaults)!=len(default_values)
                        or any(child is not original for child,original in zip(defaults,default_values))))
                    or (keywords is not None and (type(keywords) is not dict or len(keywords)!=len(keyword_values)
                        or not frozenset(map(id,map(type,dict.keys(keywords)))).issubset((id(str),))
                        or any(dict.get(keywords,key,_LAYOUT_ABSENT) is not original for key,original in keyword_values)))):
                raise ValueError('original_callee_history_signed_endpoint_changed')
            stack=[(outcome,export[1],0)];remaining=4096;text=512*1024
            while stack:
                child,pin,depth=stack.pop();remaining-=1
                if remaining<0 or depth>32 or type(pin) is not tuple or len(pin)!=2:
                    raise ValueError('original_callee_history_export_shape')
                kind=type(child)
                if kind is not pin[0]:raise ValueError('original_callee_history_export_changed')
                if kind is dict:
                    if len(child)>1024 or len(child)!=len(pin[1]):raise ValueError('original_callee_history_export_changed')
                    pairs=tuple(dict.items(child))
                    if any(type(key) is not str or len(key)>4096 for key,_ in pairs):raise ValueError('original_callee_history_export_changed')
                    pairs=sorted(pairs)
                    for (key,item),(expected,subpin) in zip(pairs,pin[1]):
                        text-=len(key)
                        if key!=expected:raise ValueError('original_callee_history_export_changed')
                        stack.append((item,subpin,depth+1))
                elif kind is list or kind is tuple:
                    if len(child)>1024 or len(child)!=len(pin[1]):raise ValueError('original_callee_history_export_changed')
                    stack.extend((item,subpin,depth+1) for item,subpin in zip(child,pin[1]))
                elif kind in (str,int,float,bool,type(None)):
                    if child!=pin[1]:raise ValueError('original_callee_history_export_changed')
                    if kind is str:
                        text-=len(child)
                        if len(child)>65536:raise ValueError('original_callee_history_export_changed')
                else:raise ValueError('original_callee_history_export_changed')
                if text<0:raise ValueError('original_callee_history_export_changed')
            for row,checked,result_snapshot,runtime_view in export_checks:
                # Pure C/closed-builtin final barrier after the final filesystem,
                # admission and descriptor delegates. No current source grant.
                valid = dict.get(issued,id(row[0])) is row
                runtime=row[3]()
                if (runtime is None or type(runtime) is not runtime_view[1]
                        or type(runtime_view[2]) is not GetSetDescriptorType
                        or type.__getattribute__(runtime_view[1],'__mro__') is not runtime_view[3]
                        or type.__getattribute__(runtime_view[1],'__dict__').get('__dict__') is not runtime_view[2]):
                    valid=False
                else:
                    runtime_raw=GetSetDescriptorType.__get__(runtime_view[2],runtime,runtime_view[1])
                    if (type(runtime_raw) is not dict or len(runtime_raw)>4096
                            or not frozenset(map(id,map(type,dict.keys(runtime_raw)))).issubset((id(str),))
                            or dict.get(runtime_raw,'_active') is not runtime_view[0]
                            or type(runtime_view[0]) is not dict or len(runtime_view[0])>4096
                            or not frozenset(map(id,map(type,dict.keys(runtime_view[0])))).issubset((id(str),))
                            or row[4] in runtime_view[0]):
                        valid=False
                store=row[7]()
                store_raw=None
                if store is None or type(store) is not store_layout[0]:
                    valid=False
                else:
                    cls,names,mro,dictionary,slots,observed=store_layout
                    if (type.__getattribute__(cls,'__mro__') is not mro
                            or any(type.__getattribute__(base,'__dict__').get(name,_LAYOUT_ABSENT) is not original
                                for base,name,original in observed)
                            or type.__getattribute__(cls,'__dict__').get('__dict__') is not dictionary):
                        valid=False
                    else:
                        store_raw=GetSetDescriptorType.__get__(dictionary,store,cls)
                        if (type(store_raw) is not dict or len(store_raw)>512
                                or not frozenset(map(id,map(type,dict.keys(store_raw)))).issubset((id(str),))
                                or dict.get(store_raw,'_lock') is not row[8]
                                or dict.get(store_raw,'gap') is not None):
                            valid=False
                if valid:
                    if not original_rlock_type.acquire(row[8],blocking=False):
                        valid=False
                    else:
                        billing_rows=()
                        try:
                            rows=dict.get(store_raw,'_rows')
                            if type(rows) is not dict or len(rows)>100000 or not frozenset(map(id,map(type,dict.keys(rows)))).issubset((id(str),)):
                                valid=False
                            else:
                                billing_rows=tuple(dict.values(rows))
                                for billing in billing_rows:
                                    if (type(billing) is not dict or len(billing)>128
                                            or not frozenset(map(id,map(type,dict.keys(billing)))).issubset((id(str),))):
                                        valid=False;break
                                    work=dict.get(billing,'work_id');state=dict.get(billing,'billing_state')
                                    if type(work) is not str or type(state) is not str:
                                        valid=False;break
                                    if work=='review:'+row[4] and state!='reported':
                                        valid=False;break
                        finally:
                            original_rlock_type.release(row[8])
                result_raw = GetSetDescriptorType.__get__(_RESULT_STORAGE,result,_RESULT_TYPE)
                if (type(result_raw) is not dict or len(result_raw)>512
                        or not frozenset(map(id,map(type,dict.keys(result_raw)))).issubset((id(str),))
                        or dict.get(result_raw,'_lock') is not result_snapshot[0]
                        or dict.get(result_raw,'outcomes') is not result_snapshot[1]
                        or len(result_snapshot[1])!=len(result_snapshot[2])):
                    valid=False
                if valid:
                    for child,(identity,site) in zip(result_snapshot[1],result_snapshot[2]):
                        if id(child)!=identity:valid=False;break
                for participant,record in checked:
                    cls,names,mro,dictionary,slots,observed=record[8]
                    if (type(participant) is not cls or type.__getattribute__(cls,'__mro__') is not mro
                            or any(type.__getattribute__(base,'__dict__').get(name,_LAYOUT_ABSENT) is not original
                                for base,name,original in observed)
                            or type.__getattribute__(cls,'__dict__').get('__dict__') is not dictionary):
                        valid=False;break
                    raw=GetSetDescriptorType.__get__(dictionary,participant,cls)
                    if (type(raw) is not dict or len(raw)>512
                            or not frozenset(map(id,map(type,dict.keys(raw)))).issubset((id(str),))):
                        valid=False;break
                    if (dict.get(raw,'review_input_scope') is not (record[3]() if record[3] is not None else None)
                            or dict.get(raw,'binary_publication_scope') is not (record[4]() if record[4] is not None else None)
                            or type(dict.get(raw,'claim_refutations')) is not tuple
                            or len(dict.get(raw,'claim_refutations'))!=0):
                        valid=False;break
                    values={name:dict.__getitem__(raw,name) for name in names
                        if name not in ('review_input_scope','binary_publication_scope','claim_refutations')}
                    for name,child in tuple(dict.items(values)):
                        if type(child) is set or type(child) is frozenset:
                            if len(child)>256 or any(type(item) is not str for item in child):
                                valid=False;break
                            values[name]=sorted(child)
                    stack=[(values,record[2],0)];remaining=4096;text=512*1024
                    while stack and valid:
                        child,pin,depth=stack.pop();remaining-=1
                        if remaining<0 or depth>32 or type(pin) is not tuple or len(pin)!=2:
                            valid=False;break
                        kind=type(child)
                        if kind is not pin[0]:valid=False;break
                        if kind is dict:
                            if len(child)>1024 or len(child)!=len(pin[1]):valid=False;break
                            pairs=tuple(dict.items(child))
                            if any(type(key) is not str or len(key)>4096 for key,_ in pairs):valid=False;break
                            pairs=sorted(pairs)
                            for (key,item),(expected,subpin) in zip(pairs,pin[1]):
                                text-=len(key)
                                if key!=expected:valid=False;break
                                stack.append((item,subpin,depth+1))
                        elif kind is list or kind is tuple:
                            if len(child)>1024 or len(child)!=len(pin[1]):valid=False;break
                            stack.extend((item,subpin,depth+1) for item,subpin in zip(child,pin[1]))
                        elif kind in (str,int,float,bool,type(None)):
                            if child!=pin[1]:valid=False;break
                            if kind is str:
                                text-=len(child)
                                if len(child)>65536:valid=False;break
                        else:valid=False;break
                        if text<0:valid=False;break
                if not valid:raise ValueError('original_callee_history_export_participant_changed')
            function(config.out_dir,entry)
            return None
        if operation != 'snapshot':
            raise ValueError('original_callee_history_operation')
        selections = []
        all_checks = []
        for row in tuple(dict.values(issued)):
            if (not any(original is row for original in original_rows)
                    or row[1]() is not result or row[2]() is not config or row[6] is not True):
                continue
            runtime = row[3]()
            if runtime is None:
                continue
            raw_runtime = _storage(runtime,_RUNTIME_STORAGE,_RUNTIME_TYPE)
            active = dict.get(raw_runtime,'_active')
            if (type(active) is not dict or len(active)>4096
                    or not frozenset(map(id,map(type,dict.keys(active)))).issubset((id(str),))
                    or row[4] in active):
                continue  # No DATA success while the actual attempt is active.
            runtime_view=(active,type(runtime),_RUNTIME_STORAGE,
                type.__getattribute__(type(runtime),'__mro__'))
            store=row[7]()
            if store is None:continue
            store_fields=g._read_g_fields(store,store_layout)
            if store_fields['_lock'] is not row[8] or store_fields['gap'] is not None:continue
            if not original_rlock_type.acquire(row[8],blocking=False):continue
            billing_rows=()
            pending_own=False
            try:
                rows=store_fields['_rows']
                if type(rows) is not dict or len(rows)>100000 or not frozenset(map(id,map(type,dict.keys(rows)))).issubset((id(str),)):
                    pending_own=True
                else:
                    billing_rows=tuple(dict.values(rows))
                    for billing in billing_rows:
                        if type(billing) is not dict or len(billing)>128 or not frozenset(map(id,map(type,dict.keys(billing)))).issubset((id(str),)):
                            pending_own=True;break
                        work=dict.get(billing,'work_id')
                        state=dict.get(billing,'billing_state')
                        if type(work) is not str or type(state) is not str:
                            pending_own=True;break
                        if work=='review:'+row[4] and state!='reported':
                            pending_own=True;break
            finally:
                original_rlock_type.release(row[8])
            if pending_own:continue
            result_snapshot = g._reasoned_result_snapshot(result)
            if result_snapshot is None:
                continue
            outcomes = tuple(result_snapshot[1])
            pending = []
            checked = []
            for record in row[5]:
                participant = record[0]()
                if participant is None or (outcome is not None and participant is not outcome):
                    continue
                if (sum(item is participant for item in outcomes) != 1
                        or sum((g._g_read(item,'file'),g._g_read(item,'function'),g._g_read(item,'line')) == record[1]
                            for item in outcomes) != 1
                        or g._g_builtin_pin(g._material_values(participant)) != record[2]
                        or g._g_read(participant,'review_input_scope') is not (record[3]() if record[3] is not None else None)
                        or g._g_read(participant,'binary_publication_scope') is not (record[4]() if record[4] is not None else None)):
                    continue
                frontier = []
                selected = False
                dependency=dependencies[0]
                namespace,name,function,code,original_globals,defaults,keywords,default_values,keyword_values=dependency
                if (type(namespace) is not dict or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                        or dict.get(namespace,name) is not function or type(function) is not FunctionType
                        or function.__code__ is not code or function.__globals__ is not original_globals
                        or function.__defaults__ is not defaults or function.__kwdefaults__ is not keywords
                        or (defaults is not None and (type(defaults) is not tuple or len(defaults)!=len(default_values)
                            or any(child is not original for child,original in zip(defaults,default_values))))
                        or (keywords is not None and (type(keywords) is not dict or len(keywords)!=len(keyword_values)
                            or not frozenset(map(id,map(type,dict.keys(keywords)))).issubset((id(str),))
                            or any(dict.get(keywords,key,_LAYOUT_ABSENT) is not original for key,original in keyword_values)))):
                    raise ValueError('original_callee_history_signed_endpoint_changed')
                entries=function(record[7],fresh=True)
                for entry in entries:
                    dependency=dependencies[1]
                    namespace,name,function,code,original_globals,defaults,keywords,default_values,keyword_values=dependency
                    if (type(namespace) is not dict or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                            or dict.get(namespace,name) is not function or type(function) is not FunctionType
                            or function.__code__ is not code or function.__globals__ is not original_globals
                            or function.__defaults__ is not defaults or function.__kwdefaults__ is not keywords
                            or (defaults is not None and (type(defaults) is not tuple or len(defaults)!=len(default_values)
                                or any(child is not original for child,original in zip(defaults,default_values))))
                            or (keywords is not None and (type(keywords) is not dict or len(keywords)!=len(keyword_values)
                                or not frozenset(map(id,map(type,dict.keys(keywords)))).issubset((id(str),))
                                or any(dict.get(keywords,key,_LAYOUT_ABSENT) is not original for key,original in keyword_values)))):
                        raise ValueError('original_callee_history_signed_endpoint_changed')
                    owned=function(entry,out_dir=record[7])
                    if owned is None:
                        continue
                    dependency=dependencies[2]
                    namespace,name,function,code,original_globals,defaults,keywords,default_values,keyword_values=dependency
                    if (type(namespace) is not dict or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                            or dict.get(namespace,name) is not function or type(function) is not FunctionType
                            or function.__code__ is not code or function.__globals__ is not original_globals
                            or function.__defaults__ is not defaults or function.__kwdefaults__ is not keywords
                            or (defaults is not None and (type(defaults) is not tuple or len(defaults)!=len(default_values)
                                or any(child is not original for child,original in zip(defaults,default_values))))
                            or (keywords is not None and (type(keywords) is not dict or len(keywords)!=len(keyword_values)
                                or not frozenset(map(id,map(type,dict.keys(keywords)))).issubset((id(str),))
                                or any(dict.get(keywords,key,_LAYOUT_ABSENT) is not original for key,original in keyword_values)))):
                        raise ValueError('original_callee_history_signed_endpoint_changed')
                    claim=function(owned)
                    if claim is None:
                        # The optional descriptor reader returns None for rows
                        # it cannot authenticate (including non-claim journal
                        # rows served as-is). Such a row attests nothing for
                        # any occurrence; it must stay unusable, not fault the
                        # history snapshot.
                        continue
                    if tuple(claim['occurrence']) != record[1]:
                        continue
                    dependency=dependencies[3]
                    namespace,name,function,code,original_globals,defaults,keywords,default_values,keyword_values=dependency
                    if (type(namespace) is not dict or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                            or dict.get(namespace,name) is not function or type(function) is not FunctionType
                            or function.__code__ is not code or function.__globals__ is not original_globals
                            or function.__defaults__ is not defaults or function.__kwdefaults__ is not keywords
                            or (defaults is not None and (type(defaults) is not tuple or len(defaults)!=len(default_values)
                                or any(child is not original for child,original in zip(defaults,default_values))))
                            or (keywords is not None and (type(keywords) is not dict or len(keywords)!=len(keyword_values)
                                or not frozenset(map(id,map(type,dict.keys(keywords)))).issubset((id(str),))
                                or any(dict.get(keywords,key,_LAYOUT_ABSENT) is not original for key,original in keyword_values)))):
                        raise ValueError('original_callee_history_signed_endpoint_changed')
                    raw_entry=function(owned)
                    dependency=dependencies[4]
                    namespace,name,function,code,original_globals,defaults,keywords,default_values,keyword_values=dependency
                    if (type(namespace) is not dict or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                            or dict.get(namespace,name) is not function or type(function) is not FunctionType
                            or function.__code__ is not code or function.__globals__ is not original_globals
                            or function.__defaults__ is not defaults or function.__kwdefaults__ is not keywords
                            or (defaults is not None and (type(defaults) is not tuple or len(defaults)!=len(default_values)
                                or any(child is not original for child,original in zip(defaults,default_values))))
                            or (keywords is not None and (type(keywords) is not dict or len(keywords)!=len(keyword_values)
                                or not frozenset(map(id,map(type,dict.keys(keywords)))).issubset((id(str),))
                                or any(dict.get(keywords,key,_LAYOUT_ABSENT) is not original for key,original in keyword_values)))):
                        raise ValueError('original_callee_history_signed_endpoint_changed')
                    digest=function(raw_entry)
                    pair=(claim['commit_id'],digest)
                    if pair not in frontier:frontier.append(pair)
                    if pair == record[5:7]:
                        dependency=dependencies[5]
                        namespace,name,function,code,original_globals,defaults,keywords,default_values,keyword_values=dependency
                        if (type(namespace) is not dict or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                                or dict.get(namespace,name) is not function or type(function) is not FunctionType
                                or function.__code__ is not code or function.__globals__ is not original_globals
                                or function.__defaults__ is not defaults or function.__kwdefaults__ is not keywords
                                or (defaults is not None and (type(defaults) is not tuple or len(defaults)!=len(default_values)
                                    or any(child is not original for child,original in zip(defaults,default_values))))
                                or (keywords is not None and (type(keywords) is not dict or len(keywords)!=len(keyword_values)
                                    or not frozenset(map(id,map(type,dict.keys(keywords)))).issubset((id(str),))
                                    or any(dict.get(keywords,key,_LAYOUT_ABSENT) is not original for key,original in keyword_values)))):
                            raise ValueError('original_callee_history_signed_endpoint_changed')
                        selected=function({'descriptor':claim,'row_sha256':pair[1]},record[7])
                if not selected or not 1<=len(frontier)<=64:
                    continue
                checked.append((participant,record))
                pending.append({'occurrence':list(record[1]),
                    'prior_binding':{'commit_id':record[5],'row_sha256':record[6]},
                    'fresh_unadopted_bindings':[{'commit_id':pair[0],'row_sha256':pair[1]}
                        for pair in frontier if pair != record[5:7]],
                    'observed_bindings':[{'commit_id':pair[0],'row_sha256':pair[1]} for pair in frontier],
                    'reason':'original_callee_known_work_failed_before_ACK',
                    'flags':{'authoritative':False,'native_sdk_attested':False,
                        'current_source_authority':False,'mechanical_proof':False}})
            # Pure C/closed-builtin final barrier after the final filesystem,
            # admission and descriptor delegates. No current source grant.
            valid = dict.get(issued,id(row[0])) is row
            runtime=row[3]()
            if (runtime is None or type(runtime) is not runtime_view[1]
                    or type(runtime_view[2]) is not GetSetDescriptorType
                    or type.__getattribute__(runtime_view[1],'__mro__') is not runtime_view[3]
                    or type.__getattribute__(runtime_view[1],'__dict__').get('__dict__') is not runtime_view[2]):
                valid=False
            else:
                runtime_raw=GetSetDescriptorType.__get__(runtime_view[2],runtime,runtime_view[1])
                if (type(runtime_raw) is not dict or len(runtime_raw)>4096
                        or not frozenset(map(id,map(type,dict.keys(runtime_raw)))).issubset((id(str),))
                        or dict.get(runtime_raw,'_active') is not runtime_view[0]
                        or type(runtime_view[0]) is not dict or len(runtime_view[0])>4096
                        or not frozenset(map(id,map(type,dict.keys(runtime_view[0])))).issubset((id(str),))
                        or row[4] in runtime_view[0]):
                    valid=False
            store=row[7]()
            store_raw=None
            if store is None or type(store) is not store_layout[0]:
                valid=False
            else:
                cls,names,mro,dictionary,slots,observed=store_layout
                if (type.__getattribute__(cls,'__mro__') is not mro
                        or any(type.__getattribute__(base,'__dict__').get(name,_LAYOUT_ABSENT) is not original
                            for base,name,original in observed)
                        or type.__getattribute__(cls,'__dict__').get('__dict__') is not dictionary):
                    valid=False
                else:
                    store_raw=GetSetDescriptorType.__get__(dictionary,store,cls)
                    if (type(store_raw) is not dict or len(store_raw)>512
                            or not frozenset(map(id,map(type,dict.keys(store_raw)))).issubset((id(str),))
                            or dict.get(store_raw,'_lock') is not row[8]
                            or dict.get(store_raw,'gap') is not None):
                        valid=False
            if valid:
                if not original_rlock_type.acquire(row[8],blocking=False):
                    valid=False
                else:
                    billing_rows=()
                    try:
                        rows=dict.get(store_raw,'_rows')
                        if type(rows) is not dict or len(rows)>100000 or not frozenset(map(id,map(type,dict.keys(rows)))).issubset((id(str),)):
                            valid=False
                        else:
                            billing_rows=tuple(dict.values(rows))
                            for billing in billing_rows:
                                if (type(billing) is not dict or len(billing)>128
                                        or not frozenset(map(id,map(type,dict.keys(billing)))).issubset((id(str),))):
                                    valid=False;break
                                work=dict.get(billing,'work_id');state=dict.get(billing,'billing_state')
                                if type(work) is not str or type(state) is not str:
                                    valid=False;break
                                if work=='review:'+row[4] and state!='reported':
                                    valid=False;break
                    finally:
                        original_rlock_type.release(row[8])
            result_raw = GetSetDescriptorType.__get__(_RESULT_STORAGE,result,_RESULT_TYPE)
            if (type(result_raw) is not dict or len(result_raw)>512
                    or not frozenset(map(id,map(type,dict.keys(result_raw)))).issubset((id(str),))
                    or dict.get(result_raw,'_lock') is not result_snapshot[0]
                    or dict.get(result_raw,'outcomes') is not result_snapshot[1]
                    or len(result_snapshot[1])!=len(result_snapshot[2])):
                valid=False
            if valid:
                for child,(identity,site) in zip(result_snapshot[1],result_snapshot[2]):
                    if id(child)!=identity:valid=False;break
            for participant,record in checked:
                cls,names,mro,dictionary,slots,observed=record[8]
                if (type(participant) is not cls or type.__getattribute__(cls,'__mro__') is not mro
                        or any(type.__getattribute__(base,'__dict__').get(name,_LAYOUT_ABSENT) is not original
                            for base,name,original in observed)
                        or type.__getattribute__(cls,'__dict__').get('__dict__') is not dictionary):
                    valid=False;break
                raw=GetSetDescriptorType.__get__(dictionary,participant,cls)
                if (type(raw) is not dict or len(raw)>512
                        or not frozenset(map(id,map(type,dict.keys(raw)))).issubset((id(str),))):
                    valid=False;break
                if (dict.get(raw,'review_input_scope') is not (record[3]() if record[3] is not None else None)
                        or dict.get(raw,'binary_publication_scope') is not (record[4]() if record[4] is not None else None)
                        or type(dict.get(raw,'claim_refutations')) is not tuple
                        or len(dict.get(raw,'claim_refutations'))!=0):
                    valid=False;break
                values={name:dict.__getitem__(raw,name) for name in names
                    if name not in ('review_input_scope','binary_publication_scope','claim_refutations')}
                for name,child in tuple(dict.items(values)):
                    if type(child) is set or type(child) is frozenset:
                        if len(child)>256 or any(type(item) is not str for item in child):
                            valid=False;break
                        values[name]=sorted(child)
                stack=[(values,record[2],0)];remaining=4096;text=512*1024
                while stack and valid:
                    child,pin,depth=stack.pop();remaining-=1
                    if remaining<0 or depth>32 or type(pin) is not tuple or len(pin)!=2:
                        valid=False;break
                    kind=type(child)
                    if kind is not pin[0]:valid=False;break
                    if kind is dict:
                        if len(child)>1024 or len(child)!=len(pin[1]):valid=False;break
                        pairs=tuple(dict.items(child))
                        if any(type(key) is not str or len(key)>4096 for key,_ in pairs):valid=False;break
                        pairs=sorted(pairs)
                        for (key,item),(expected,subpin) in zip(pairs,pin[1]):
                            text-=len(key)
                            if key!=expected:valid=False;break
                            stack.append((item,subpin,depth+1))
                    elif kind is list or kind is tuple:
                        if len(child)>1024 or len(child)!=len(pin[1]):valid=False;break
                        stack.extend((item,subpin,depth+1) for item,subpin in zip(child,pin[1]))
                    elif kind in (str,int,float,bool,type(None)):
                        if child!=pin[1]:valid=False;break
                        if kind is str:
                            text-=len(child)
                            if len(child)>65536:valid=False;break
                    else:valid=False;break
                    if text<0:valid=False;break
            if not valid:continue
            all_checks.append((row,checked,result_snapshot,runtime_view))
            for selection in pending:
                if selection not in selections:selections.append(selection)
        snapshot={'schema_version':1,'role':'original-callee-retained-selection-DATA',
            'flags':{'authoritative':False,'native_sdk_attested':False,
                'current_source_authority':False,'mechanical_proof':False},
            'selections':selections}
        snapshot_pin=g._g_builtin_pin(snapshot)
        # Repeat ALL participant/slot witnesses after the final delegate across
        # every admitted failed attempt, not merely the most recently read row.
        for row,checked,result_snapshot,runtime_view in all_checks:
            # Pure C/closed-builtin final barrier after the final filesystem,
            # admission and descriptor delegates. No current source grant.
            valid = dict.get(issued,id(row[0])) is row
            runtime=row[3]()
            if (runtime is None or type(runtime) is not runtime_view[1]
                    or type(runtime_view[2]) is not GetSetDescriptorType
                    or type.__getattribute__(runtime_view[1],'__mro__') is not runtime_view[3]
                    or type.__getattribute__(runtime_view[1],'__dict__').get('__dict__') is not runtime_view[2]):
                valid=False
            else:
                runtime_raw=GetSetDescriptorType.__get__(runtime_view[2],runtime,runtime_view[1])
                if (type(runtime_raw) is not dict or len(runtime_raw)>4096
                        or not frozenset(map(id,map(type,dict.keys(runtime_raw)))).issubset((id(str),))
                        or dict.get(runtime_raw,'_active') is not runtime_view[0]
                        or type(runtime_view[0]) is not dict or len(runtime_view[0])>4096
                        or not frozenset(map(id,map(type,dict.keys(runtime_view[0])))).issubset((id(str),))
                        or row[4] in runtime_view[0]):
                    valid=False
            store=row[7]()
            store_raw=None
            if store is None or type(store) is not store_layout[0]:
                valid=False
            else:
                cls,names,mro,dictionary,slots,observed=store_layout
                if (type.__getattribute__(cls,'__mro__') is not mro
                        or any(type.__getattribute__(base,'__dict__').get(name,_LAYOUT_ABSENT) is not original
                            for base,name,original in observed)
                        or type.__getattribute__(cls,'__dict__').get('__dict__') is not dictionary):
                    valid=False
                else:
                    store_raw=GetSetDescriptorType.__get__(dictionary,store,cls)
                    if (type(store_raw) is not dict or len(store_raw)>512
                            or not frozenset(map(id,map(type,dict.keys(store_raw)))).issubset((id(str),))
                            or dict.get(store_raw,'_lock') is not row[8]
                            or dict.get(store_raw,'gap') is not None):
                        valid=False
            if valid:
                if not original_rlock_type.acquire(row[8],blocking=False):
                    valid=False
                else:
                    billing_rows=()
                    try:
                        rows=dict.get(store_raw,'_rows')
                        if type(rows) is not dict or len(rows)>100000 or not frozenset(map(id,map(type,dict.keys(rows)))).issubset((id(str),)):
                            valid=False
                        else:
                            billing_rows=tuple(dict.values(rows))
                            for billing in billing_rows:
                                if (type(billing) is not dict or len(billing)>128
                                        or not frozenset(map(id,map(type,dict.keys(billing)))).issubset((id(str),))):
                                    valid=False;break
                                work=dict.get(billing,'work_id');state=dict.get(billing,'billing_state')
                                if type(work) is not str or type(state) is not str:
                                    valid=False;break
                                if work=='review:'+row[4] and state!='reported':
                                    valid=False;break
                    finally:
                        original_rlock_type.release(row[8])
            result_raw = GetSetDescriptorType.__get__(_RESULT_STORAGE,result,_RESULT_TYPE)
            if (type(result_raw) is not dict or len(result_raw)>512
                    or not frozenset(map(id,map(type,dict.keys(result_raw)))).issubset((id(str),))
                    or dict.get(result_raw,'_lock') is not result_snapshot[0]
                    or dict.get(result_raw,'outcomes') is not result_snapshot[1]
                    or len(result_snapshot[1])!=len(result_snapshot[2])):
                valid=False
            if valid:
                for child,(identity,site) in zip(result_snapshot[1],result_snapshot[2]):
                    if id(child)!=identity:valid=False;break
            for participant,record in checked:
                cls,names,mro,dictionary,slots,observed=record[8]
                if (type(participant) is not cls or type.__getattribute__(cls,'__mro__') is not mro
                        or any(type.__getattribute__(base,'__dict__').get(name,_LAYOUT_ABSENT) is not original
                            for base,name,original in observed)
                        or type.__getattribute__(cls,'__dict__').get('__dict__') is not dictionary):
                    valid=False;break
                raw=GetSetDescriptorType.__get__(dictionary,participant,cls)
                if (type(raw) is not dict or len(raw)>512
                        or not frozenset(map(id,map(type,dict.keys(raw)))).issubset((id(str),))):
                    valid=False;break
                if (dict.get(raw,'review_input_scope') is not (record[3]() if record[3] is not None else None)
                        or dict.get(raw,'binary_publication_scope') is not (record[4]() if record[4] is not None else None)
                        or type(dict.get(raw,'claim_refutations')) is not tuple
                        or len(dict.get(raw,'claim_refutations'))!=0):
                    valid=False;break
                values={name:dict.__getitem__(raw,name) for name in names
                    if name not in ('review_input_scope','binary_publication_scope','claim_refutations')}
                for name,child in tuple(dict.items(values)):
                    if type(child) is set or type(child) is frozenset:
                        if len(child)>256 or any(type(item) is not str for item in child):
                            valid=False;break
                        values[name]=sorted(child)
                stack=[(values,record[2],0)];remaining=4096;text=512*1024
                while stack and valid:
                    child,pin,depth=stack.pop();remaining-=1
                    if remaining<0 or depth>32 or type(pin) is not tuple or len(pin)!=2:
                        valid=False;break
                    kind=type(child)
                    if kind is not pin[0]:valid=False;break
                    if kind is dict:
                        if len(child)>1024 or len(child)!=len(pin[1]):valid=False;break
                        pairs=tuple(dict.items(child))
                        if any(type(key) is not str or len(key)>4096 for key,_ in pairs):valid=False;break
                        pairs=sorted(pairs)
                        for (key,item),(expected,subpin) in zip(pairs,pin[1]):
                            text-=len(key)
                            if key!=expected:valid=False;break
                            stack.append((item,subpin,depth+1))
                    elif kind is list or kind is tuple:
                        if len(child)>1024 or len(child)!=len(pin[1]):valid=False;break
                        stack.extend((item,subpin,depth+1) for item,subpin in zip(child,pin[1]))
                    elif kind in (str,int,float,bool,type(None)):
                        if child!=pin[1]:valid=False;break
                        if kind is str:
                            text-=len(child)
                            if len(child)>65536:valid=False;break
                    else:valid=False;break
                    if text<0:valid=False;break
            if not valid:raise ValueError('original_callee_history_final_material_changed')
        if outcome is not None:
            return selections[0] if len(selections)==1 else None
        if len(original_exports)>=4096:raise ValueError('original_callee_history_export_bound')
        original_exports.append((snapshot,snapshot_pin,ref(result),ref(config)))
        return snapshot
    return access


_callee_historical_DATA_access = _define_callee_historical_DATA()
del _define_callee_historical_DATA


def original_callee_historical_DATA_snapshot(result, config, outcome):
    custody = g._CALLEE_HISTORICAL_CUSTODY
    getter=g._CALLEE_LOOKUP_BINDING
    if getter is not g._CALLEE_ORIGINAL_BINDING or not g._original_scalar_function_binding_current(getter,None):
        raise ValueError('original_callee_history_lookup_changed')
    binding=getter[2]('_callee_historical_DATA_access')
    function=binding[2]
    if (function is not custody[0] or type(binding[0]) is not dict
            or not frozenset(map(id,map(type,dict.keys(binding[0])))).issubset((id(str),))
            or dict.get(binding[0],'_callee_historical_DATA_access') is not function
            or function.__code__ is not binding[3]
            or function.__globals__ is not binding[0]
            or function.__defaults__ is not None or function.__kwdefaults__ is not None
            or function.__closure__ is not custody[1]
            or any(cell.cell_contents is not child for cell,child in zip(custody[1],custody[2]))):
        raise ValueError('original_callee_history_definition_changed')
    return function('snapshot',None,result,config,outcome)


def _remember_published(data,candidate,committed):
    """Prepare DATA before canonical CAS; currentness below still requires it."""
    original=_input(data['admission'])
    ticket=g._ticket(candidate)
    origin=g._g_read(ticket,'receipt').origin
    issued=dict.get(_REQUEST_FRONTS,id(data['admission']))
    current=tuple(data['runtime'].caller_requests())
    review=g._g_clone_data(g._g_read(candidate,'review_result'))
    rows=review.get('caller_context_requests',[])
    if rows is None:
        # The structured review's optional field legitimately defaults to
        # None. Only the original runtime's empty per-attempt registration
        # can interpret that as no requested continuation; a lost frontier,
        # accepted request, or another value cannot become an empty batch.
        if (type(issued) is not tuple or len(issued)!=2
                or issued[0] is not data['admission']
                or type(issued[1]) is not tuple or len(issued[1])!=0):
            raise ValueError('original_callee_published_requests_changed')
        for request in current:
            layout=next((layout for kind,layout in tuple(dict.items(_PACKET_LAYOUTS))
                if type(request) is kind),None)
            if layout is None:
                raise ValueError('original_callee_published_requests_changed')
            registered=g._read_g_fields(request,layout)
            if (registered.get('origin') is origin
                    and all(request is not prior for prior in original['previous_requests'])):
                raise ValueError('original_callee_published_requests_changed')
        rows=[]
    if type(rows) is not list:
        raise ValueError('original_callee_published_requests_changed')
    requests=(() if issued is None or issued[0] is not data['admission'] else
        tuple((request,pin) for request,pin in issued[1]
            if _packet_pin(request)==pin
            and all(request is not prior for prior in original['previous_requests'])
            and any(request is actual for actual in current)
            and request.origin is origin and _published_request_corresponds(request,rows)))
    record=(data['admission'],data['runtime'],candidate,committed,
        g._g_read(ticket,'material'),requests,data['result'])
    with _LOCK:
        dict.__setitem__(_PUBLISHED,id(candidate),record)


def _published_current(record):
    if type(record) is not tuple or len(record)!=7:
        return False
    admission,runtime,outcome,committed,material,requests,result=record
    if (any(_packet_pin(request)!=pin for request,pin in requests)
            or not _input_current(admission,physical=True) or not g._same_material(outcome,material)):
        return False
    ticket=g._ticket(outcome)
    if ticket is None or g.require_original_completion_or_publication(outcome) is not committed:
        return False
    raw=_storage(result,_RESULT_STORAGE,_RESULT_TYPE)
    outcomes=raw.get('outcomes')
    return type(outcomes) is list and sum(item is outcome for item in outcomes)==1


def _retire_original_callee(runtime):
    """Revocation only; removed proofs survive until semantic locks are gone."""
    # Cleanup is revocation, not an authority predicate. The original C
    # dictionary descriptor bypasses live readers/properties and namespace
    # policy. Foreign keys, an oversized namespace or a poisoned _storage
    # reader cannot retain global strong proofs after genuine close.
    if type(runtime) is not _RUNTIME_TYPE:
        raise ValueError('original_callee_cleanup_requires_original_runtime')
    raw=GetSetDescriptorType.__get__(_RUNTIME_STORAGE,runtime,_RUNTIME_TYPE)
    closed=False
    # Never dictionary.get/hash a name in a namespace containing foreign
    # keys. dict.items bypasses subclass iteration; only exact str keys are
    # compared. This reads the actual stored closed boolean, not a getter.
    for key,child in dict.items(raw):
        if type(key) is str and key=='_closed':
            closed=child is True
            break
    if not closed:
        raise ValueError('original_callee_cleanup_requires_closed_runtime')
    removed=[]
    with _LOCK:
        for key,row in tuple(dict.items(_BUNDLES)):
            if row[1] is runtime:
                removed.append(dict.pop(_BUNDLES,key))
        for key,row in tuple(dict.items(_PHASES)):
            if row[1] is runtime:
                removed.append(dict.pop(_PHASES,key))
        for key,row in tuple(dict.items(_PHASE_GAPS)):
            owned_phase=dict.get(_PHASES,id(row[0]))
            if owned_phase is None or owned_phase[1] is runtime:
                removed.append(dict.pop(_PHASE_GAPS,key))
        for key,row in tuple(dict.items(_REQUEST_FRONTS)):
            registered=dict.get(_INPUTS,key)
            if registered is None or dict.get(registered[1],'runtime') is runtime:
                removed.append(dict.pop(_REQUEST_FRONTS,key))
        for key,row in tuple(dict.items(_INPUTS)):
            if dict.get(row[1],'runtime') is runtime:
                removed.append(dict.pop(_INPUTS,key))
        for key,row in tuple(dict.items(_PUBLISHED)):
            if row[1] is runtime:
                removed.append(dict.pop(_PUBLISHED,key))
        for key,row in tuple(dict.items(_ISSUED)):
            values=row[1]
            if values[_LAYOUT[1].index('runtime')] is runtime:
                removed.append(dict.pop(_ISSUED,key))
    removed.clear()


def _controller_current():
    namespace,name,fn,code,defaults,keywords=_CONTROLLER_BINDING
    return (type(namespace) is dict and len(namespace)<=16384
        and all(type(key) is str for key in tuple(dict.keys(namespace)))
        and dict.get(namespace,name) is fn and type(fn) is FunctionType
        and fn.__globals__ is namespace and fn.__code__ is code
        and fn.__defaults__ is defaults and fn.__kwdefaults__ is keywords
        and g._g_builtin_pin(keywords)==_CONTROLLER_KEYWORDS)


_CONTROLLER_KEYWORDS = None


class OriginalCallerDrainRefused(BaseException):
    """A private caller continuation cannot fall back to initial work."""


_PHASES = {}  # type: dict[int, tuple[object, ...]]
_PHASE_GAPS = {}  # type: dict[int, tuple[object, ...]]


def begin_original_caller_drain(runtime,config,result,graph,gaps,resources):
    frame=sys._getframe(1)
    namespace,name,body,code,defaults,keywords=_BODY_BINDING
    if (frame.f_code is not code or frame.f_globals is not namespace
            or type(namespace) is not dict
            or any(type(key) is not str for key in tuple(dict.keys(namespace)))
            or dict.get(namespace,name) is not body or body.__code__ is not code
            or body.__defaults__ is not defaults or body.__kwdefaults__ is not keywords
            or any(frame.f_locals.get(name) is not value for name,value in (
                ('knowledge_runtime',runtime),('config',config),('result',result),
                ('graph',graph),('knowledge_gaps',gaps),('review_resources',resources)))):
        raise OriginalCallerDrainRefused('original outer caller drain unavailable')
    if (max(1,config.review_passes,len(config.models or ()) if config.multi_model else 1)!=1
            or not runtime.client_lifetime_valid() or config._verdicts_finalized):
        return None
    resource=g._read_g_fields(resources,_RESOURCE_LAYOUT)
    if resource['_retired'] is not False or resource['_retiring'] is not False:
        return None
    if graph.pending or gaps:
        return None  # Unrelated work keeps its own original executor phase.
    records=[]
    for record in tuple(dict.values(_PUBLISHED)):
        if record[1] is runtime and record[6] is result and record[5] and _published_current(record):
            records.append(record)
    if not records:
        return None
    from .caller_review_context import CallerContextRequest
    requests=tuple(runtime.caller_requests())
    heads=[]
    for record in records:
        outcome=record[2]
        key=(g._g_read(outcome,'file'),g._g_read(outcome,'function'),g._g_read(outcome,'line'))
        selected=tuple(request for request,pin in record[5]
            if _packet_pin(request)==pin and type(request) is CallerContextRequest and any(request is actual for actual in requests))
        if selected:
            heads.append((key,record,selected))
    if not heads or len(heads)>32 or len({head[0] for head in heads})!=len(heads):
        return None
    phase=object()
    data=(phase,runtime,config,result,graph,gaps,resources,tuple(heads),set())
    with _LOCK:
        if len(_PHASES)>=32:
            raise OriginalCallerDrainRefused('original caller drain bound')
        dict.__setitem__(_PHASES,id(phase),data)
    return phase


def _phase(phase):
    with _LOCK:
        data=dict.get(_PHASES,id(phase))
    if (type(data) is not tuple or len(data)!=9 or data[0] is not phase
            or type(data[8]) is not set or any(type(key) is not tuple or len(key)!=3
                or type(key[0]) is not str or type(key[1]) is not str or type(key[2]) is not int
                for key in tuple(data[8]))):
        raise OriginalCallerDrainRefused('original caller phase identity changed')
    resource=g._read_g_fields(data[6],_RESOURCE_LAYOUT)
    if (resource['_retired'] is not False or resource['_retiring'] is not False
            or _storage(data[1],_RUNTIME_STORAGE,_RUNTIME_TYPE).get('_closed') is not False
            or _storage(data[2],_CONFIG_STORAGE,_CONFIG_TYPE).get('_verdicts_finalized') is not False):
        raise OriginalCallerDrainRefused('original caller phase lifetime ended')
    return data


def original_caller_drain_keys(phase):
    data=_phase(phase)
    remaining=tuple(head for head in data[7] if head[0] not in data[8])
    for key,record,requests in remaining:
        if not _published_current(record):
            raise OriginalCallerDrainRefused('published caller frontier no longer current')
        actual=tuple(data[1].caller_requests())
        if any(not any(request is item for item in actual) for request in requests):
            raise OriginalCallerDrainRefused('original caller requests substituted')
    return frozenset(head[0] for head in remaining)


def remember_original_caller_gap(phase,gap,owned):
    data=_phase(phase)
    frame=sys._getframe(1)
    if (frame.f_code is not _IDLE_CODE or frame.f_globals is not _BODY_BINDING[0]
            or frame.f_locals.get('source_caller_phase') is not phase
            or type(owned) is not tuple or len(owned)!=3 or owned[0] is not gap
            or type(gap) is not dict):
        raise OriginalCallerDrainRefused('caller gap not original idle dispatch')
    reservation=owned[1]
    key=(gap.get('file'),gap.get('name'),gap.get('line_start'))
    heads=[head for head in data[7] if head[0]==key and head[0] not in data[8]]
    if len(heads)!=1:
        raise OriginalCallerDrainRefused('caller gap outside published frontier')
    packet=g._read_g_fields(reservation.packet,_PACKET_LAYOUTS[type(reservation.packet)])
    if (packet['references'] or packet['explanations'] or packet['external_context_ids']
            or not packet['caller_contexts']
            or any(not any(answer.request_id==request.request_id for request in heads[0][2])
                   for answer in packet['caller_contexts'])):
        raise OriginalCallerDrainRefused('mixed or unrelated caller packet')
    record=(phase,gap,owned,g._g_builtin_pin(gap),key)
    with _LOCK:
        dict.__setitem__(_PHASE_GAPS,id(gap),record)


def claim_original_caller_gap(phase,gap,owned):
    data=_phase(phase)
    frame=sys._getframe(1)
    if (frame.f_code is not _WORKER_CODE or frame.f_globals is not _BODY_BINDING[0]
            or frame.f_locals.get('active_source_caller_phase') is not phase):
        raise OriginalCallerDrainRefused('caller worker outside original phase')
    with _LOCK:
        record=dict.get(_PHASE_GAPS,id(gap))
    if (record is None or record[0] is not phase or record[1] is not gap or record[2] is not owned
            or record[3]!=g._g_builtin_pin(gap) or record[4] not in original_caller_drain_keys(phase)):
        raise OriginalCallerDrainRefused('private caller gap changed; no initial fallback')
    with _LOCK:
        set.add(data[8],record[4])
        dict.pop(_PHASE_GAPS,id(gap))


def retire_original_caller_drain(phase):
    data=_phase(phase)
    removed=[]
    with _LOCK:
        removed.append(dict.pop(_PHASES,id(phase)))
        for key,row in tuple(dict.items(_PHASE_GAPS)):
            if row[0] is phase:
                removed.append(dict.pop(_PHASE_GAPS,key))
    # Reservation settlement and last references are outside semantic locks.
    for row in removed[1:]:
        reservation=row[2][1]
        data[1].fail(reservation,'original_caller_phase_retired')
    removed.clear()


_IDLE_CODE = None
_WORKER_CODE = None


_REQUEST_FRONTS = {}  # type: dict[int, tuple[object, ...]]
_REQUEST_REGISTER_BINDING = None
_INPUT_CAPTURE_BINDING = None
_INPUT_SOURCE_CUSTODY = None
_REQUEST_PARSE_BINDING = None




def _inherited_callee_packet(prior,packet,review):
    """Only the SAME answers actually formatted for the genuine prior.

    These are inherited advisory dependencies, not another study/caller issuer
    or a borrowed native lease. Fresh annotation must record the same delivery;
    actual prior Scope stamps supply the source union and remain incomplete.
    """
    custody=_INPUT_SOURCE_CUSTODY
    if (type(custody) is not tuple or len(custody)!=16
            or type(custody[14]) is not tuple or len(custody[14])!=2
            or any(type(kind) is not type for kind in custody[14])):
        raise ValueError('original_callee_inherited_source_custody')
    if (type(packet) is not dict or not frozenset(map(id,map(type,dict.keys(packet)))).issubset((id(str),))
            or any(type(packet.get(name)) is not tuple for name in
                ('references','explanations','caller_contexts','external_context_ids'))
            or packet['references']):
        raise ValueError('original_callee_inherited_packet_family')
    ticket=g._ticket(prior)
    if ticket is None:raise ValueError('original_callee_inherited_original_prior')
    receipt=g._read_g_fields(g._g_read(ticket,'receipt'),custody[8])
    context=receipt['context']
    if (type(context) is not dict or len(context)>4096
            or not frozenset(map(id,map(type,dict.keys(context)))).issubset((id(str),))):
        raise ValueError('original_callee_inherited_original_context')
    # A legitimate unchanged-claim projection keeps prior top-level fields
    # while merging fresh history. Delivery belongs to the actual fresh native
    # return in this SAME ticket, paired with its original receipt context.
    native=g._g_read(ticket,'native')
    old_review=g._g_clone_data(g._g_read(native,'review_result'))
    records=[]
    for index,(name,context_key,delivery_key) in enumerate((
            ('explanations','study_explanations','source_study_delivery'),
            ('caller_contexts','caller_context_answers','caller_context_delivery'))):
        values=packet[name]
        previous=dict.get(context,context_key,())
        if len(values)>32 or (values and (type(previous) is not tuple or len(previous)>64)):
            raise ValueError('original_callee_inherited_answer_bound')
        pins=[]
        for answer in values:
            if (type(answer) is not custody[14][index]
                    or not any(answer is original for original in previous)):
                raise ValueError('original_callee_inherited_answer_not_original')
            fields=g._read_g_fields(answer,_PACKET_LAYOUTS[custody[14][index]])
            request_id=fields['request_id']
            if type(request_id) is not str or not 0<len(request_id)<=256:
                raise ValueError('original_callee_inherited_request_identity')
            rows=old_review.get(delivery_key)
            if (type(rows) is not list or len(rows)>64
                    or not any(type(row) is dict and type(row.get('request_id')) is str
                        and row['request_id']==request_id and row.get('delivered') is True for row in rows)):
                raise ValueError('original_callee_inherited_prior_delivery')
            # Freeze the actual native delivery too. Later checks cannot use
            # an altered raw-review dictionary as a fresh matching baseline.
            pins.append((answer,(_packet_pin(answer),g._g_builtin_pin(rows))))
        if review is not None:
            rows=review.get(delivery_key,[])
            if values:
                if g._g_builtin_pin(rows)!=g._g_builtin_pin(old_review.get(delivery_key)):
                    raise ValueError('original_callee_inherited_annotation_delivery')
            elif (rows is not None and (type(rows) is not list or len(rows)>64
                    or any(type(row) is not dict or row.get('delivered') is not False for row in rows))):
                raise ValueError('original_callee_unissued_annotation_delivery')
        records.append(tuple(pins))
    return (context,*records)


def original_callee_dispatch_current(runtime,reservation,ctx,*,physical):
    if type(physical) is not bool:return False
    admission=_ADMISSION.get()
    if admission is None:return None
    binding=_INPUT_CAPTURE_BINDING
    frame=sys._getframe(1)
    if frame.f_code is binding[11][1]:
        function,code,namespace,defaults,keywords=binding[11]
        if frame.f_locals.get('current_assessment') is None:
            return None  # Existing unrelated auxiliary scopes keep their guard.
        if (type(function) is not FunctionType or function.__code__ is not code
                or function.__globals__ is not namespace or function.__defaults__ is not defaults
                or function.__kwdefaults__ is not keywords
                or frame.f_globals is not namespace or frame.f_locals.get('self') is not runtime
                or frame.f_locals.get('conditional_reservation') is not reservation
                or frame.f_locals.get('current_context') is not ctx):
            raise ValueError('original_callee_dispatch_not_actual_debit')
    elif (frame.f_globals is not binding[0] or frame.f_code not in binding[10]
            or frame.f_locals.get('self') is not runtime
            or frame.f_locals.get('reservation') is not reservation
            or frame.f_locals.get('ctx') is not ctx):
        raise ValueError('original_callee_dispatch_not_actual_runtime_scope')
    data=_input(admission)
    if (data['runtime'] is not runtime or data['reservation'] is not reservation
            or _storage(runtime,_RUNTIME_STORAGE,_RUNTIME_TYPE).get('_closed') is not False):
        return False
    return _input_current(admission,physical=physical)


def capture_original_callee_inputs(runtime,origin,reservation,review):
    """Capture original delivered advisory context before native annotation.

    Physical stamps describe actual retained inputs; complete=False preserves
    that callee model assessments are not source-analysis or execution proof.
    """
    source_custody=_INPUT_SOURCE_CUSTODY
    admission=_ADMISSION.get()
    if admission is None:return None
    if type(admission) is _BINARY_INPUT_TYPE:
        from .original_binary_callee_continuation import capture_inputs as capture_inputs
        return ((_binary_call_args:=(runtime,origin,reservation,review)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','capture_inputs') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
    (namespace,fn,code,defaults,keywords,wrapper,wrapper_code,review_codes,
        wrapper_defaults,wrapper_keywords,_dispatch_codes,_debit_binding)=_INPUT_CAPTURE_BINDING
    frame=sys._getframe(1);parent=frame.f_back
    _check_g_layout(_RUNTIME_LAYOUT)
    if (frame.f_code is not code or frame.f_globals is not namespace
            or fn.__code__ is not code or fn.__globals__ is not namespace
            or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
            or wrapper.__code__ is not wrapper_code
            or wrapper.__globals__ is not namespace
            or wrapper.__defaults__ is not wrapper_defaults or wrapper.__kwdefaults__ is not wrapper_keywords
            or type.__getattribute__(_RUNTIME_TYPE,'__dict__').get('_capture_delivered_inputs') is not fn
            or type.__getattribute__(_RUNTIME_TYPE,'__dict__').get('wrap_review') is not wrapper
            or parent is None or parent.f_code not in review_codes or parent.f_globals is not namespace
            or parent.f_locals.get('self') is not runtime
            or parent.f_locals.get('source_selected') is not True
            or frame.f_locals.get('self') is not runtime
            or frame.f_locals.get('origin') is not origin
            or frame.f_locals.get('reservation') is not reservation
            or frame.f_locals.get('review') is not review
            or parent.f_locals.get('reservation') is not reservation
            or parent.f_locals.get('origin') is not origin
            or parent.f_locals.get('outcome') is None
            or g._g_read(parent.f_locals['outcome'],'review_result') is not review):
        raise ValueError('original_callee_input_capture_not_actual_annotation')
    data=_input(admission)
    if (data['runtime'] is not runtime or data['reservation'] is not reservation
            or not _input_current(admission,physical=True)):
        raise ValueError('original_callee_input_capture_retired')
    from .review_cycle import KnowledgeContinuation
    packet=g._read_g_fields(reservation.packet,_PACKET_LAYOUTS[KnowledgeContinuation])
    inherited_custody=_INPUT_SOURCE_CUSTODY
    if type(inherited_custody) is not tuple or len(inherited_custody)!=16:
        raise ValueError('original_callee_inherited_source_custody')
    inherited_binding=inherited_custody[15]
    if type(inherited_binding) is not tuple or len(inherited_binding)!=6:
        raise ValueError('original_callee_inherited_endpoint_shape')
    namespace,name,function,code,defaults,keywords=inherited_binding
    if (type(namespace) is not dict or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
            or type(name) is not str or name!='_inherited_callee_packet'
            or dict.get(namespace,name) is not function or type(function) is not FunctionType
            or function.__code__ is not code or function.__globals__ is not namespace
            or function.__defaults__ is not None or defaults is not None
            or function.__kwdefaults__ is not None or keywords is not None
            or function.__closure__ is not None):
        raise ValueError('original_callee_inherited_endpoint_changed')
    inherited_proof=function(data['prior'],packet,review)
    if (packet['external_context_ids']!=(data['context_id'],) or packet['references']
            or (inherited_proof[0] is not data['inherited_packet'][0]
            or any(len(current)!=len(original) or any(item[0] is not old[0]
                or item[1]!=old[1] for item,old in zip(current,original))
                for current,original in zip(inherited_proof[1:],data['inherited_packet'][1:])))):
        raise ValueError('original_callee_input_capture_mixed_packet')
    from .knowledge_requests import KnowledgeOrigin
    if (type(origin) is not KnowledgeOrigin
            or (origin.file,origin.function,origin.line_start)!=runtime._gap_key(data['gap'])
            or origin.source_identity is None):
        raise ValueError('original_callee_input_capture_origin')
    # The actual native renderer supplied these rows, in this exact annotation
    # frame; an offered context or a model-authored declaration is insufficient.
    g._g_builtin_pin(review)
    delivery=review.get('external_context_delivery')
    expected=dict(context_id=data['context_id'],kind='callee_contract',
        version=data['context_id'].rsplit(':',1)[1],context_key='callee_contract_violation',
        section='callee_contract',delivered=True,reason='complete_prompt_section')
    if type(delivery) is not list or len(delivery)!=1 or delivery[0]!=expected:
        raise ValueError('original_callee_input_capture_delivery_unavailable')
    # Collect only original receipt/scope objects from the acknowledged prior
    # and contributors. A rendered context/JSON identity cannot issue a stamp.
    origin_layout=source_custody[9];identity_layout=source_custody[10]
    scope_layout=source_custody[11];source_layout=source_custody[2]
    fresh=g._read_g_fields(origin,origin_layout)
    fresh_receipt=g._read_g_fields(parent.f_locals.get('primary_receipt'),source_custody[8])
    if fresh_receipt['origin'] is not origin:
        raise ValueError('original_callee_input_capture_primary_origin')
    original_sources=[fresh_receipt['source']]
    for retained_outcome in (data['prior'],*(row[0] for row in data['contributors'])):
        retained_ticket=g._ticket(retained_outcome)
        if retained_ticket is None:raise ValueError('original_callee_input_capture_original_ticket')
        receipt=g._g_read(retained_ticket,'receipt')
        retained_receipt=g._read_g_fields(receipt,source_custody[8])
        original=retained_receipt['origin']
        fields=g._read_g_fields(original,origin_layout)
        captured=g._read_g_fields(retained_receipt['source'],source_layout)
        if (captured['file']!=fields['file'] or captured['source_identity'] is not fields['source_identity']):
            raise ValueError('original_callee_input_capture_receipt_stamp')
        original_sources.append(retained_receipt['source'])
        scope=g._g_read(retained_outcome,'review_input_scope')
        if scope is not None:
            scoped=g._read_g_fields(scope,scope_layout)
            if type(scoped['inputs']) is not tuple or len(scoped['inputs'])>512:
                raise ValueError('original_callee_input_capture_scope_bound')
            for source in scoped['inputs']:
                item=g._read_g_fields(source,source_layout)
                if type(item['root_label']) is not str or item['root_label']!='target':
                    raise ValueError('original_callee_input_capture_source_root')
                original_sources.append(source)
    # Deduplicate exact full stamps, rejecting disagreements for the same
    # original file. Re-reading source never manufactures an input receipt.
    source_rows={}
    for source in original_sources:
        source_fields=g._read_g_fields(source,source_layout)
        if type(source_fields['root_label']) is not str or source_fields['root_label']!='target':
            raise ValueError('original_callee_input_capture_source_root')
        file,identity=source_fields['file'],source_fields['source_identity']
        fields=g._read_g_fields(identity,identity_layout)
        digest,version=fields['sha256'],fields['version']
        if (type(file) is not str or not 0<len(file)<=512 or file.startswith('/')
                or '\\' in file or ':' in file or any(ord(char)<32 or ord(char)==127 for char in file)
                or any(part in ('','.','..') for part in file.split('/'))
                or type(digest) is not str or len(digest)!=64
                or any(char not in '0123456789abcdef' for char in digest)
                or type(version) is not tuple or len(version)!=5
                or any(type(number) is not int for number in version)):
            raise ValueError('original_callee_input_capture_source_shape')
        previous=dict.get(source_rows,file)
        if previous is not None and (previous[2]!=digest or previous[3]!=version):
            raise ValueError('original_callee_input_capture_source_conflict')
        dict.__setitem__(source_rows,file,(source,identity,digest,version,tuple(dict.items(source_fields))))
    if not source_rows or len(source_rows)>512:
        raise ValueError('original_callee_input_capture_bound')
    fresh_source=g._read_g_fields(fresh_receipt['source'],source_layout)
    if (fresh_source['file']!=fresh['file'] or fresh_source['source_identity'] is not fresh['source_identity']):
        raise ValueError('original_callee_input_capture_fresh_stamp')
    (source_namespace,source_class,source_layout,source_methods,allocator,checker,
        original_source_namespace,source_missing,_receipt_layout,_origin_layout,
        _identity_layout,_scope_layout,_generation_layout,_seal_binding,_inherited_types,_inherited_binding)=source_custody
    if (type(source_namespace) is not dict or len(source_namespace)>4096
            or not frozenset(map(id,map(type,dict.keys(source_namespace)))).issubset((id(str),))
            or dict.get(source_namespace,'CapturedReviewInput') is not source_class):
        raise ValueError('original_callee_input_source_definition_changed')
    for binding in (allocator,checker):
        namespace,name,function,original_code,original_defaults,original_keywords=binding
        if (type(namespace) is not dict or len(namespace)>16384
                or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                or dict.get(namespace,name) is not function or type(function) is not FunctionType
                or function.__globals__ is not namespace or function.__code__ is not original_code
                or function.__defaults__ is not original_defaults or function.__kwdefaults__ is not original_keywords):
            raise ValueError('original_callee_input_source_allocator_changed')
    checker[2](source_layout)
    # The layout checker itself is a delegate: repeat closed metadata after
    # its actual return and before invoking the original C allocator.
    if (type(source_namespace) is not dict or len(source_namespace)>4096
            or not frozenset(map(id,map(type,dict.keys(source_namespace)))).issubset((id(str),))
            or dict.get(source_namespace,'CapturedReviewInput') is not source_class):
        raise ValueError('original_callee_input_source_definition_changed')
    for binding in (allocator,checker):
        namespace,name,function,original_code,original_defaults,original_keywords=binding
        if (type(namespace) is not dict or len(namespace)>16384
                or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                or dict.get(namespace,name) is not function or type(function) is not FunctionType
                or function.__globals__ is not namespace or function.__code__ is not original_code
                or function.__defaults__ is not original_defaults or function.__kwdefaults__ is not original_keywords):
            raise ValueError('original_callee_input_source_allocator_changed')
    # Pure C barrier AFTER the last checker/delegate: cover absent inherited
    # magic methods and the whole original namespace, not just present methods.
    layout_class,layout_names,layout_mro,layout_dictionary,layout_slots,layout_observed=source_layout
    if (source_class is not layout_class or type(source_class) is not type
            or type.__getattribute__(source_class,'__mro__') is not layout_mro
            or (layout_dictionary is not None
                and type.__getattribute__(source_class,'__dict__').get('__dict__',source_missing)
                    is not layout_dictionary)
            or any(type.__getattribute__(base,'__dict__').get(name,source_missing) is not original
                for base,name,original in layout_observed)):
        raise ValueError('original_callee_input_source_layout_changed')
    class_namespace=type.__getattribute__(source_class,'__dict__')
    if (len(class_namespace)!=len(original_source_namespace)
            or any(class_namespace.get(name,source_missing) is not original
                for name,original in original_source_namespace)):
        raise ValueError('original_callee_input_source_namespace_changed')
    for name,method,method_code,method_defaults,method_keywords,method_cells,cell_ids,method_namespace in source_methods:
        if (class_namespace.get(name) is not method or type(method) is not FunctionType
                or method.__globals__ is not method_namespace
                or method.__code__ is not method_code or method.__defaults__ is not method_defaults
                or method.__kwdefaults__ is not method_keywords or method.__closure__ is not method_cells
                or (method_cells is not None and any(id(cell.cell_contents)!=identity
                    for cell,identity in zip(method_cells,cell_ids)))):
            raise ValueError('original_callee_input_source_constructor_changed')
    # Reuse actual original primary/retained-scope stamp objects. No source
    # constructor, allocator, hash, fresh capture, or callback can manufacture
    # a supplemental dependency between these original per-attempt receipts.
    inputs=tuple(row[0] for _file,row in sorted(dict.items(source_rows)))
    # Same bounded v2 source schema, preserving advisory incompleteness for
    # the complete original root-qualified prior+callee dependency union.
    manifest={'version':2,'role':'review-context-inputs','complete':False,
        'sources':[{'root':'target','file':file,'sha256':row[2]}
            for file,row in sorted(dict.items(source_rows))]}
    if not _input_current(admission,physical=True):
        raise ValueError('original_callee_input_capture_changed')
    (source_namespace,source_class,source_layout,source_methods,allocator,checker,
        original_source_namespace,source_missing,_receipt_layout,_origin_layout,
        _identity_layout,_scope_layout,_generation_layout,_seal_binding,_inherited_types,_inherited_binding)=source_custody
    if (type(source_namespace) is not dict or len(source_namespace)>4096
            or not frozenset(map(id,map(type,dict.keys(source_namespace)))).issubset((id(str),))
            or dict.get(source_namespace,'CapturedReviewInput') is not source_class):
        raise ValueError('original_callee_input_source_definition_changed')
    for binding in (allocator,checker):
        namespace,name,function,original_code,original_defaults,original_keywords=binding
        if (type(namespace) is not dict or len(namespace)>16384
                or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                or dict.get(namespace,name) is not function or type(function) is not FunctionType
                or function.__globals__ is not namespace or function.__code__ is not original_code
                or function.__defaults__ is not original_defaults or function.__kwdefaults__ is not original_keywords):
            raise ValueError('original_callee_input_source_allocator_changed')
    checker[2](source_layout)
    # The layout checker itself is a delegate: repeat closed metadata after
    # its actual return and before invoking the original C allocator.
    if (type(source_namespace) is not dict or len(source_namespace)>4096
            or not frozenset(map(id,map(type,dict.keys(source_namespace)))).issubset((id(str),))
            or dict.get(source_namespace,'CapturedReviewInput') is not source_class):
        raise ValueError('original_callee_input_source_definition_changed')
    for binding in (allocator,checker):
        namespace,name,function,original_code,original_defaults,original_keywords=binding
        if (type(namespace) is not dict or len(namespace)>16384
                or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                or dict.get(namespace,name) is not function or type(function) is not FunctionType
                or function.__globals__ is not namespace or function.__code__ is not original_code
                or function.__defaults__ is not original_defaults or function.__kwdefaults__ is not original_keywords):
            raise ValueError('original_callee_input_source_allocator_changed')
    # Pure C barrier AFTER the last checker/delegate: cover absent inherited
    # magic methods and the whole original namespace, not just present methods.
    layout_class,layout_names,layout_mro,layout_dictionary,layout_slots,layout_observed=source_layout
    if (source_class is not layout_class or type(source_class) is not type
            or type.__getattribute__(source_class,'__mro__') is not layout_mro
            or (layout_dictionary is not None
                and type.__getattribute__(source_class,'__dict__').get('__dict__',source_missing)
                    is not layout_dictionary)
            or any(type.__getattribute__(base,'__dict__').get(name,source_missing) is not original
                for base,name,original in layout_observed)):
        raise ValueError('original_callee_input_source_layout_changed')
    class_namespace=type.__getattribute__(source_class,'__dict__')
    if (len(class_namespace)!=len(original_source_namespace)
            or any(class_namespace.get(name,source_missing) is not original
                for name,original in original_source_namespace)):
        raise ValueError('original_callee_input_source_namespace_changed')
    for name,method,method_code,method_defaults,method_keywords,method_cells,cell_ids,method_namespace in source_methods:
        if (class_namespace.get(name) is not method or type(method) is not FunctionType
                or method.__globals__ is not method_namespace
                or method.__code__ is not method_code or method.__defaults__ is not method_defaults
                or method.__kwdefaults__ is not method_keywords or method.__closure__ is not method_cells
                or (method_cells is not None and any(id(cell.cell_contents)!=identity
                    for cell,identity in zip(method_cells,cell_ids)))):
            raise ValueError('original_callee_input_source_constructor_changed')

    # Last primitive/C snapshot barrier: no helper or filesystem read after it.
    # These are the SAME original field pointers captured above, not a mutable
    # JSON/cache baseline. Supplemental stamp mutation cannot survive the last
    # physical contributor/prior check or its final checker-return boundary.
    for file,row in dict.items(source_rows):
        original_source,identity,digest,version,source_fields=row
        if type(original_source) is not source_class:
            raise ValueError('original_callee_input_capture_stamp_changed')
        dictionary=source_layout[3]
        if dictionary is None:raise ValueError('original_callee_input_capture_stamp_layout')
        raw=GetSetDescriptorType.__get__(dictionary,original_source,source_class)
        if (type(raw) is not dict or len(raw)>512 or not frozenset(map(id,map(type,dict.keys(raw)))).issubset((id(str),))
                or any(dict.get(raw,name,_LAYOUT_ABSENT) is not child for name,child in source_fields)):
            raise ValueError('original_callee_input_capture_stamp_changed')
        identity_class,_,identity_mro,identity_dictionary,_,identity_observed=identity_layout
        if (type(identity) is not identity_class
                or type.__getattribute__(identity_class,'__mro__') is not identity_mro
                or any(type.__getattribute__(base,'__dict__').get(name,_LAYOUT_ABSENT) is not child
                    for base,name,child in identity_observed)):
            raise ValueError('original_callee_input_capture_identity_changed')
        raw_identity=GetSetDescriptorType.__get__(identity_dictionary,identity,identity_class)
        if (type(raw_identity) is not dict or len(raw_identity)>512
                or not frozenset(map(id,map(type,dict.keys(raw_identity)))).issubset((id(str),))
                or dict.get(raw_identity,'sha256') is not digest
                or dict.get(raw_identity,'version') is not version):
            raise ValueError('original_callee_input_capture_identity_changed')
    return manifest,inputs

def original_callee_requests_registered(runtime,origin,batch):
    """Original runtime registration is necessary, never sufficient for ACK."""
    admission=_ADMISSION.get()
    if admission is None:
        return
    namespace,name,fn,code,defaults,keywords=_REQUEST_REGISTER_BINDING
    frame=sys._getframe(1)
    _check_g_layout(_RUNTIME_LAYOUT)
    if (frame.f_code is not code or frame.f_globals is not namespace
            or fn.__code__ is not code or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
            or frame.f_locals.get('self') is not runtime or frame.f_locals.get('origin') is not origin
            or frame.f_locals.get('batch') is not batch
            or not g._original_scalar_function_binding_current(_REQUEST_PARSE_BINDING,None)):
        raise ValueError('original_callee_request_registration_replaced')
    data=_input(admission)
    epoch=g._epoch()
    if (data['runtime'] is not runtime or epoch is None
            or g._g_read(epoch,'original') is not _FUNCTIONS[0]
            or g._g_read(epoch,'runtime') is not runtime):
        raise ValueError('original_callee_requests_outside_actual_unit')
    from .caller_review_context import CallerContextBatch,CallerContextRequest
    accepted=g._read_g_fields(batch,_PACKET_LAYOUTS[CallerContextBatch])['accepted']
    if type(accepted) is not tuple or len(accepted)>32:
        raise ValueError('original_callee_registered_request_shape')
    records=[]
    for request in accepted:
        if type(request) is not CallerContextRequest:
            raise ValueError('original_callee_registered_request_type')
        raw=g._read_g_fields(request,_PACKET_LAYOUTS[CallerContextRequest])
        if raw['origin'] is not origin:
            raise ValueError('original_callee_registered_request_origin')
        records.append((request,_packet_pin(request)))
    with _LOCK:
        if id(admission) in _REQUEST_FRONTS:
            raise ValueError('original_callee_registered_twice')
        dict.__setitem__(_REQUEST_FRONTS,id(admission),(admission,tuple(records)))


def _published_request_corresponds(request,rows):
    from .caller_review_context import CallerContextRequest
    raw=g._read_g_fields(request,_PACKET_LAYOUTS[CallerContextRequest])
    if (type(raw['caller_file']) is not str or type(raw['caller_function']) is not str
            or type(raw['caller_line']) is not int or raw['caller_line']<=0
            or type(raw['reason']) is not str or raw['caller_address'] is not None):
        return False
    return any(type(row) is dict and type(row.get('file')) is str
        and type(row.get('function')) is str and type(row.get('line_start')) is int
        and type(row.get('reason')) is str
        and row['file'].strip()==raw['caller_file']
        and row['function'].strip()==raw['caller_function']
        and row['line_start']==raw['caller_line'] and row['reason'].strip()==raw['reason']
        for row in rows)


_BUNDLES = {}  # type: dict[int, tuple[object, ...]]
_BUNDLE_LAYOUT = None
_BUILD_BINDING = None
_REQUEUE_BINDING = None


class _OriginalCalleeBundle:
    __slots__ = ()


def _original_definition_current(binding):
    namespace,name,fn,code,defaults,keywords,dp,kp=binding
    return (type(namespace) is dict and len(namespace)<=16384
        and all(type(key) is str for key in tuple(dict.keys(namespace)))
        and dict.get(namespace,name) is fn and type(fn) is FunctionType
        and fn.__globals__ is namespace and fn.__code__ is code
        and fn.__defaults__ is defaults and fn.__kwdefaults__ is keywords
        and g._g_builtin_pin(defaults)==dp and g._g_builtin_pin(keywords)==kp)


def capture_original_callee_bundle(bundle,prior,runtime,config,result):
    from .knowledge_resume_normal import original_normal_runtime
    if original_normal_runtime(config) is not runtime:
        return None
    frame=sys._getframe(1)
    if (not _original_definition_current(_REQUEUE_BINDING)
            or not _original_definition_current(_BUILD_BINDING)
            or frame.f_code is not _REQUEUE_BINDING[3] or frame.f_globals is not _REQUEUE_BINDING[0]
            or any(frame.f_locals.get(name) is not child for name,child in (
                ('bundle',bundle),('caller',prior),('runtime',runtime),('config',config),('result',result)))):
        raise ValueError('callee bundle not original ready builder')
    raw=g._read_g_fields(bundle,_BUNDLE_LAYOUT)
    contributors=raw['contributors']
    if type(contributors) is not tuple or not 1<=len(contributors)<=32:
        raise ValueError('original callee bundle contributors unavailable')
    payload=g._g_builtin_pin(g._g_clone_data(raw['payload']))
    materials=tuple((outcome,g._material(outcome)) for outcome in (prior,*contributors))
    for outcome,material in materials:
        if g.require_original_completion_or_publication(outcome) is None or not g._same_material(outcome,material):
            raise ValueError('original callee bundle material unavailable')
    # The original payload is frozen BEFORE context assembly/source callbacks.
    if g._g_builtin_pin(g._read_g_fields(bundle,_BUNDLE_LAYOUT)['payload'])!=payload:
        raise ValueError('original callee bundle mutated during capture')
    value=_OriginalCalleeBundle()
    record=(value,runtime,config,result,prior,contributors,payload,materials)
    with _LOCK:
        if len(_BUNDLES)>=4096:
            raise ValueError('original callee bundle bound')
        dict.__setitem__(_BUNDLES,id(value),record)
    return value


def _original_bundle(value,runtime,config,result,prior,contributors,ctx):
    if type(value) is not _OriginalCalleeBundle:
        raise ValueError('original callee bundle issuer absent')
    with _LOCK:
        record=dict.get(_BUNDLES,id(value))
    if (record is None or record[0] is not value or record[1] is not runtime
            or record[2] is not config or record[3] is not result or record[4] is not prior
            or record[5] is not contributors
            or g._g_builtin_pin(ctx.get('callee_contract_violation'))!=record[6]
            or any(not g._same_material(outcome,material) for outcome,material in record[7])):
        raise ValueError('original callee bundle correspondence changed')
    return record




def capture_original_callee_historical_DATA(result, config):
    frame=sys._getframe(1)
    if (frame.f_code is not _BODY_BINDING[3] or frame.f_globals is not _BODY_BINDING[0]
            or frame.f_locals.get('result') is not result
            or frame.f_locals.get('config') is not config):
        raise ValueError('original_callee_history_export_not_actual_finalizer')
    getter=g._CALLEE_LOOKUP_BINDING
    if getter is not g._CALLEE_ORIGINAL_BINDING or not g._original_scalar_function_binding_current(getter,None):
        raise ValueError('original_callee_history_lookup_changed')
    binding=getter[2]('original_callee_historical_DATA_snapshot')
    if (type(binding) is not tuple or len(binding)!=8
            or type(binding[0]) is not dict or not frozenset(map(id,map(type,dict.keys(binding[0])))).issubset((id(str),))
            or dict.get(binding[0],'original_callee_historical_DATA_snapshot') is not binding[2]
            or type(binding[2]) is not FunctionType or binding[2].__code__ is not binding[3]
            or binding[2].__globals__ is not binding[0] or binding[2].__defaults__ is not None
            or binding[2].__kwdefaults__ is not None):
        raise ValueError('original_callee_history_export_reader_changed')
    snapshot=binding[2](result,config,None)
    custody=g._CALLEE_HISTORICAL_CUSTODY
    binding=getter[2]('_callee_historical_DATA_access')
    function=binding[2]
    if (function is not custody[0] or function.__code__ is not binding[3]
            or function.__globals__ is not binding[0]
            or function.__defaults__ is not None or function.__kwdefaults__ is not None
            or function.__closure__ is not custody[1]
            or any(cell.cell_contents is not child for cell,child in zip(custody[1],custody[2]))):
        raise ValueError('original_callee_history_export_writer_changed')
    function('export',None,result,config,snapshot)
    return snapshot

g.register_original_callee_producers()
