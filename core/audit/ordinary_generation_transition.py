"""Original ordinary processor generation DATA; no decoded completion issuer.

An older native owner is never made current again. Its immutable, pre-retirement
processor data may contribute to a later original processing disposition, whose
current owner is independently authenticated by the actual successor producer.
"""

from core.schema_constants import AuditStatus as _AuditStatus
_AUDIT_STATUS_CLEAN = _AuditStatus.CLEAN.value
_AUDIT_STATUS_DARK = _AuditStatus.DARK.value
_AUDIT_STATUS_ERROR = _AuditStatus.ERROR.value
_AUDIT_STATUS_FINDING = _AuditStatus.FINDING.value
_AUDIT_STATUS_SUSPICIOUS = _AuditStatus.SUSPICIOUS.value

from types import FunctionType as _BinaryFunctionType, ModuleType as _BinaryModuleType
from .binary_endpoint_registry import (SEALED_CHECKER as _BINARY_CHECKER_BINDING,
    SEALED_ACCESSOR as _BINARY_ACCESSOR_BINDING,
    PEERS as _BINARY_ENDPOINT_PEERS, seal_endpoints as _seal_binary_endpoint_catalog)

from dataclasses import dataclass
from threading import RLock
from weakref import ref
_LOCK = RLock()
_STATES = {}  # type: dict[int, tuple[ref[object], ref[object], tuple[object, ...], tuple[object, ...] | None]]
_SEALS = {}  # type: dict[int, tuple[ref[object], ref[object], tuple[object, ...], tuple[object, ...] | None]]
_FAILURES = {}  # type: dict[int, tuple[ref[object], ref[object], tuple[object, ...], tuple[object, ...] | None]]
_LIMIT = 8

@dataclass(frozen=True, eq=False, slots=True, weakref_slot=True)
class _SealedData:
    epoch: object
    ticket: object
    value: object
    material: object
    source: object
    scope: object
    native_digest: str
    commit_dependency: object = None
    billing: tuple = ()
    _pin: object = None

@dataclass(eq=False, slots=True, weakref_slot=True)
class _Generation:
    epoch: object
    predecessor: object
    context: object
    kind: str
    active: bool = True
    receipt: object = None
    successor: object = None
    failure: object = None
    selected: bool = False
    declaration: object = None
    continuation: object = None
    refusal: object = None
    _pin: object = None

@dataclass(frozen=True, eq=False, slots=True, weakref_slot=True)
class _ScopedPin:
    values: tuple

@dataclass(frozen=True, eq=False, slots=True, weakref_slot=True)
class _GenerationPin:
    fixed: tuple
    state: tuple

@dataclass(frozen=True, eq=False, slots=True, weakref_slot=True)
class _Failure:
    generation: object
    runtime: object
    config: object
    owner: object
    receipt: object
    origin: object
    attempt_id: str
    error: object
    floors: object
    accounting_complete: bool
    accounting: tuple
    _pin: object = None

def _g():
    from . import ordinary_primary_publication
    return ordinary_primary_publication

def _state(generation):
    with _LOCK:
        pointer = _lookup(_STATES, generation) if type(generation) is _Generation else None
        pin = pointer() if pointer is not None else None
    if type(pin) is not _GenerationPin or _record_field(generation, '_pin') is not pin:
        return None
    fixed = (_record_field(generation, 'epoch'), _record_field(generation, 'predecessor'), _record_field(generation, 'context'), _record_field(generation, 'kind'))
    state = (_record_field(generation, 'active'), _record_field(generation, 'receipt'), _record_field(generation, 'successor'), _record_field(generation, 'failure'), _record_field(generation, 'selected'),_record_field(generation,'declaration'),_record_field(generation,'continuation'),_record_field(generation,'refusal'))
    if any((a is not b for a, b in zip(fixed[:3], _record_field(pin, 'fixed')[:3]))) or type(fixed[3]) is not str or fixed[3] != _record_field(pin, 'fixed')[3] or any((a is not b for a, b in zip(state, _record_field(pin, 'state')))):
        return None
    return pin

def _advance(generation,**changes):
    _require_private_producer(_ADVANCE_CODES)
    previous=_record_field(generation,'_pin')
    if previous is not None and _state(generation) is not previous:
        raise ValueError('ordinary generation original state changed before transition')
    fixed=((_record_field(generation,'epoch'),_record_field(generation,'predecessor'),
            _record_field(generation,'context'),_record_field(generation,'kind'))
           if previous is None else _record_field(previous,'fixed'))
    old=((_record_field(generation,'active'),_record_field(generation,'receipt'),
          _record_field(generation,'successor'),_record_field(generation,'failure'),
          _record_field(generation,'selected'),_record_field(generation,'declaration'),_record_field(generation,'continuation'),_record_field(generation,'refusal')) if previous is None else _record_field(previous,'state'))
    names=('active','receipt','successor','failure','selected','declaration','continuation','refusal')
    if any(name not in names for name in changes):
        raise ValueError('ordinary generation unknown original transition')
    fresh=tuple(changes.get(name,value) for name,value in zip(names,old))
    pin=_new_record(_GenerationPin,fixed,fresh)
    for name,value in zip(names,fresh):_private_write(generation,name,value)
    _private_write(generation,'_pin',pin)
    expected=dict(zip(('epoch','predecessor','context','kind'),fixed))
    expected.update(zip(names,fresh));expected['_pin']=pin
    _register(_STATES,generation,pin,expected_key=expected)
    if _state(generation) is not pin:
        raise ValueError('ordinary generation changed at transition CAS')

def _source(receipt):
    from .original_binary_callee_continuation import source_data as source_data
    measured=((_binary_call_args:=(receipt,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','source_data') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
    if measured is not None:return measured
    from .refutation_source import SourceIdentity
    value = _record_field(receipt, 'source').source_identity
    if type(value) is not SourceIdentity or type(value.sha256) is not str or type(value.version) is not tuple or any((type(v) is not int for v in value.version)):
        raise ValueError('ordinary generation original source identity')
    return (_record_field(receipt, 'source').root, _record_field(receipt, 'source').file, value.sha256, value.version, _record_field(receipt, 'owner').occurrence, _record_field(receipt, 'config'), _record_field(receipt, 'runtime'))

def _without_supplemental_scope(outcome):
    """None means no extra delivered manifest, never an unbound target source."""
    g = _g()
    if g._g_read(outcome,'review_input_scope') is not None:
        return False
    review = g._g_clone_data(g._g_read(outcome,'review_result'))
    history = review.get('review_claims') if type(review) is dict else None
    return (type(history) is dict and type(history.get('version')) is int
        and history.get('version') == 1 and history.get('role') == 'review-history-only'
        and type(history.get('intakes')) is list and len(history['intakes']) <= 8
        and not any(name in history for name in ('source_inputs','reference_inputs','binary_inputs')))


def _original_target_only_current(ticket,outcome,*,physical):
    g = _g()
    native = _record_field(ticket,'native')
    receipt = _record_field(ticket,'receipt')
    if (_record_field(ticket,'failure') is not None
            or not _without_supplemental_scope(outcome)
            or not _without_supplemental_scope(native)):
        return False
    # Actual original SDK/source receipt proof is mandatory, including for a
    # copied derived output. This is NOT a generic None-scope waiver.
    past=_record_field(ticket,'past')
    if past is not None:
        from .ordinary_warm_cache import original_warm_identity_current,original_warm_physical_current
        return (original_warm_identity_current(past,receipt,native)
            and (not physical or original_warm_physical_current(past,receipt,native)))
    # The explicit original panel family carries its aggregate decision,
    # while each original member owns its native evidence. Never pass that
    # decision to the ordinary single-completion evidence reader.
    try:
        if not g._original_scalar_function_binding_current(g._PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        panel = g._PANEL_LOOKUP_BINDING[2]('original_panel_evidence_current')(
            _record_field(ticket,'evidence'),_record_field(ticket,'epoch'),native,physical=physical)
    except ValueError:
        return False
    if panel is not None:
        return panel is True
    identity = g._native_identity_current(_record_field(ticket,'evidence'),receipt,native)
    return identity and (not physical or g._native_source_current(
        _record_field(ticket,'evidence'),receipt,native))


def _target_only_postprocessing_current(ticket,outcome,*,physical):
    failure = _record_field(ticket,'failure')
    if failure is None:
        return _original_target_only_current(ticket,outcome,physical=physical)
    # An actual private failed-disposition record remains DATA. It never
    # becomes a fresh native return merely because its optional scope is None.
    return (_without_supplemental_scope(outcome)
        and original_failure_current(failure,physical=physical))


def _optional_scope_pointer(scope):
    return None if scope is None else ref(scope)


def _optional_scope_current(pointer,scope):
    return pointer is None if scope is None else type(pointer) is ref and pointer() is scope


def _seal_current(epoch, ticket, outcome):
    g = _g()
    expected=g._material(outcome)
    if not g._native_physical(ticket) or not projected_scope_current(ticket, outcome, physical=True):
        raise ValueError('ordinary generation predecessor not current')
    scope = outcome.review_input_scope
    if not projected_scope_current(ticket,outcome,physical=True):
        raise ValueError('ordinary generation predecessor source scope')
    source = _source(_record_field(ticket,'receipt'))
    value = (g._copy_outcome(outcome,_record_field(ticket,'receipt'))
        if (type(source[0]) is str and source[0]=='original-binary-source-v1') else g._copy_outcome(outcome))
    if not g._same_material(outcome,expected) or not g._same_material(value,expected):
        raise ValueError('ordinary generation predecessor changed during copy')
    material = expected
    source = _source(_record_field(ticket, 'receipt'))
    billing=descriptor_accounting_packet(ticket)
    if (not g._native_physical(ticket) or not g._same_material(outcome,expected)
            or not g._same_material(value,expected)):
        raise ValueError('ordinary generation predecessor changed during seal')
    from .ordinary_warm_cache import original_ticket_material_witness
    sealed = _new_record(_SealedData, epoch, ticket, value, material, source, scope, original_ticket_material_witness(ticket), _prior_commit_dependency(ticket),billing)
    binding = _new_record(_ScopedPin, (ref(epoch), ref(ticket), ref(value), _optional_scope_pointer(scope), source, material, g._g_builtin_pin(_record_field(sealed, 'commit_dependency'))))
    _private_write(sealed, '_pin', binding)
    with _LOCK:
        _register(_SEALS, sealed, binding)
    return sealed

def sealed_data_current(value, *, physical):
    """Historical DATA currentness, explicitly no old native-owner check."""
    if type(value) is not _SealedData:
        return False
    with _LOCK:
        pointer = _lookup(_SEALS, value)
        binding = pointer() if pointer is not None else None
    pin = _record_field(binding, 'values') if type(binding) is _ScopedPin and _record_field(value, '_pin') is binding else None
    if pin is None or pin[0]() is not _record_field(value, 'epoch') or pin[1]() is not _record_field(value, 'ticket') or (pin[2]() is not _record_field(value, 'value')) or (not _optional_scope_current(pin[3],_record_field(value,'scope'))) or (pin[4] is not _record_field(value, 'source')) or (pin[5] is not _record_field(value, 'material')) or (not _g()._same_material(_record_field(value, 'value'), _record_field(value, 'material'))):
        return False
    if _g()._g_builtin_pin(_record_field(value, 'commit_dependency')) != pin[6]:
        return False
    original_source=_record_field(value,'source')
    if type(original_source[0]) is str and original_source[0]=='original-binary-source-v1':
        from .original_binary_callee_continuation import historical_current as historical_current
        original_ticket=_record_field(value,'ticket')
        if not ((_binary_call_args:=(_record_field(original_ticket, 'receipt'),_record_field(original_ticket, 'native'),original_source)),(_binary_call_kwargs:={'physical':False}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','historical_current') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]:
            return False
    if not physical:
        return True
    if not _commit_dependency_current(_record_field(value, 'commit_dependency'), _record_field(_record_field(_record_field(value, 'ticket'), 'receipt'), 'owner').out_dir):
        return False
    original_source=_record_field(value,'source')
    if type(original_source[0]) is str and original_source[0]=='original-binary-source-v1':
        from .original_binary_callee_continuation import historical_current as historical_current
        ticket=_record_field(value,'ticket')
        return ((_binary_call_args:=(_record_field(ticket, 'receipt'),_record_field(ticket, 'native'),original_source)),(_binary_call_kwargs:={'physical':True}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','historical_current') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
    from .refutation_source import capture_source_identity
    root, file, digest, version = _record_field(value, 'source')[:4]
    current = capture_source_identity(root, file)
    scope = _record_field(value,'scope')
    scope_current = (_without_supplemental_scope(_record_field(value,'value')) if scope is None
                     else scope.current(root))
    return (current is not None and current.sha256 == digest and current.version == version
        and scope_current and sealed_data_current(value,physical=False))

def before_original_generation(outcome, ctx, kind):
    """Actual processor call site, before original runtime changes owner."""
    g = _g()
    if not g._caller(g._PROCESSOR_CODE):
        raise ValueError('ordinary generation not actual processor')
    epoch = g._epoch()
    if epoch is None or not _record_field(epoch, 'required'):
        return None
    if kind not in ('clean_check', 'refinement', 'timeout_retry', 'replacement'):
        raise ValueError('ordinary generation unsupported original phase')
    if type(ctx) is not dict:
        raise ValueError('ordinary generation original context missing')
    ticket = _record_field(epoch, 'ticket')
    if ticket is None or _record_field(ticket, 'stage') != 'processing':
        raise ValueError('ordinary generation predecessor processing unavailable')
    previous = _record_field(epoch,'next_generation')
    if previous is not None and (_state(previous) is None or _record_field(previous, 'active')):
        raise ValueError('ordinary generation pending predecessor')
    history = _record_field(epoch,'generation_history')
    if type(history) is not tuple or len(history) >= _LIMIT:
        raise ValueError('ordinary generation count bound')
    sealed = _seal_current(epoch, ticket, outcome)
    generation = _new_record(_Generation, epoch, sealed, ctx, kind)
    with _LOCK:
        _advance(generation)
        _g()._g_write(epoch, 'next_generation', generation)
        _g()._g_write(epoch, 'generation_history', (*history, generation))
    return generation

def require_original_child(runtime, config, ctx, origin):
    """Only original wrap_review before AssessmentOwners.begin may select it."""
    g = _g()
    if not g._caller(g.original_capture_required.__code__):
        raise ValueError('ordinary generation not original capture dispatcher')
    epoch = g._epoch()
    value = None if epoch is None else _record_field(epoch,'next_generation')
    if _state(value) is None or not _record_field(value, 'active') or _record_field(value, 'receipt') is not None or (_record_field(value, 'context') is not ctx) or (_record_field(epoch, 'runtime') is not runtime) or (_record_field(epoch, 'config') is not config) or ((origin.file, origin.function, origin.line_start) != runtime._gap_key(epoch.gap)) or (not sealed_data_current(_record_field(value, 'predecessor'), physical=True)):
        raise ValueError('ordinary generation original selection unavailable')
    return value

def bind_original_child(generation, ticket, receipt):
    """Actual runtime-return producer calls only after latest strict A-F join."""
    g = _g()
    if not g._caller(g.original_derived_outcome.__code__):
        raise ValueError('ordinary generation not actual derived-return producer')
    if _state(generation) is None or not _record_field(generation, 'active') or _record_field(generation, 'successor') is not None or (_record_field(generation, 'failure') is not None) or (_record_field(generation, 'epoch') is not _record_field(ticket, 'epoch')) or (receipt is not _record_field(ticket, 'receipt')) or (not g._native_physical(ticket)) or (_source(receipt) != _record_field(_record_field(generation, 'predecessor'), 'source')) or (not sealed_data_current(_record_field(generation, 'predecessor'), physical=True)):
        raise ValueError('ordinary generation successor source or native join changed')
    declaration=_record_field(generation,'declaration')
    if (not _child_declaration_current(declaration)
            or _record_field(declaration,'receipt') is not receipt
            or _record_field(declaration,'owner') is not receipt.owner
            or receipt.context is not _record_field(generation,'context')):
        raise ValueError('ordinary generation original child declaration changed')
    with _LOCK:
        _advance(generation, receipt=receipt, successor=ticket, active=_record_field(generation, 'kind') != 'replacement', selected=_record_field(generation, 'kind') == 'replacement')

def record_original_child_failure(runtime, config, ctx, origin, attempt_id, owner, receipt, error):
    """Retain an actual failed attempt; this never claims a native response."""
    g = _g()
    if not g._caller(g._RUNTIME_REVIEW_CODE):
        raise ValueError('ordinary generation failure not original runtime')
    epoch = g._epoch()
    generation = None if epoch is None else _record_field(epoch,'next_generation')
    if _state(generation) is None or _record_field(generation, 'context') is not ctx or _record_field(epoch, 'runtime') is not runtime or (_record_field(epoch, 'config') is not config) or (_record_field(generation, 'successor') is not None) or (_record_field(generation, 'failure') is not None):
        return None
    from .assessment_publication import AssessmentOwner
    from .primary_review_input import PrimaryReviewInput
    from .knowledge_resume_runtime_hooks import original_controller
    if type(owner) is not AssessmentOwner or type(receipt) is not PrimaryReviewInput or _record_field(receipt, 'owner') is not owner or (_record_field(receipt, 'origin') is not origin) or (_record_field(owner, 'attempt_id') != attempt_id) or (owner.registry is not runtime._assessment_owners) or (owner.registry.current.get(owner.occurrence) is not owner) or (_source(receipt) != _record_field(_record_field(generation, 'predecessor'), 'source')) or (not receipt.current(ctx)) or (not sealed_data_current(_record_field(generation, 'predecessor'), physical=True)):
        return None
    declaration=_record_field(generation,'declaration')
    if not _child_declaration_current(declaration):
        return None
    controller = original_controller(runtime)
    if controller is None:
        return None
    raw_floor = _record_field(controller, 'state').floor(owner.occurrence)
    if type(raw_floor) is not dict or type(raw_floor.get('calls')) is not int or type(raw_floor.get('rounds')) is not int or (type(raw_floor.get('unknown')) is not bool):
        return None
    floor = (raw_floor['calls'], raw_floor['rounds'], raw_floor['unknown'])
    accounting, pending = _signed_failed_accounting(owner, config)
    complete = not pending and owner.occurrence not in runtime._unknown_calls
    failure = _new_record(_Failure, generation, runtime, config, owner, receipt, origin, attempt_id, error, floor, complete, accounting)
    binding = _new_record(_ScopedPin, (ref(generation), ref(owner), ref(receipt), ref(origin), attempt_id, floor, complete, accounting, error))
    _private_write(failure, '_pin', binding)
    with _LOCK:
        _register(_FAILURES, failure, binding)
        _advance(generation, receipt=receipt, failure=failure)
    return failure

def _failure_disposition_data(generation):
    """Actual processor caught-child-failure selects retained historical DATA.

    Returned value is DATA only. The G publisher must use its separately typed
    retained-prior disposition/current-owner and incomplete-accounting protocol;
    this function is not a latest native completion or writer ACK.
    """
    g = _g()
    if not g._caller(g._PROCESSOR_CODE):
        raise ValueError('ordinary generation failure disposition not processor')
    if _state(generation) is None or _record_field(generation, 'failure') is None or _record_field(generation, 'selected'):
        return None
    failure = _record_field(generation, 'failure')
    with _LOCK:
        pointer = _lookup(_FAILURES, failure)
        binding = pointer() if pointer is not None else None
    pin = _record_field(binding, 'values') if type(binding) is _ScopedPin and _record_field(failure, '_pin') is binding else None
    if pin is None or pin[0]() is not generation or pin[1]() is not _record_field(failure, 'owner') or (pin[2]() is not _record_field(failure, 'receipt')) or (pin[3]() is not _record_field(failure, 'origin')) or (_record_field(failure, 'owner').registry.current.get(_record_field(failure, 'owner').occurrence) is not _record_field(failure, 'owner')) or (not _record_field(failure, 'receipt').current(_record_field(generation, 'context'))) or (not sealed_data_current(_record_field(generation, 'predecessor'), physical=True)):
        return None
    with _LOCK:
        _advance(generation, active=False, selected=True)
    return (_record_field(generation, 'predecessor'), failure)

@dataclass(frozen=True, eq=False, slots=True, weakref_slot=True)
class _Projection:
    generation: object
    ticket: object
    scope: object
    inputs: tuple
    role: str
    _pin: object = None
_PROJECTIONS = {}  # type: dict[int, tuple[ref[object], ref[object], tuple[object, ...], tuple[object, ...] | None]]

def _current_generation(epoch):
    value = _record_field(epoch,'next_generation')
    if _state(value) is None or _record_field(value, 'epoch') is not epoch or (not _record_field(value, 'active')) or _record_field(value, 'selected'):
        raise ValueError('ordinary generation original phase unavailable')
    return value

def _join_source_scope(outcome, generation, successor, *, retain_material=False):
    if type(retain_material) is not bool:
        raise ValueError('ordinary generation material selection type')
    if _record_field(generation,'kind')=='binary-callee-continuation':
        from .original_binary_callee_continuation import join_scope as join_scope
        scope,inputs=((_binary_call_args:=(outcome,generation,successor)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','join_scope') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        return (scope,inputs,_g()._material(outcome)) if retain_material else (scope,inputs)
    from .review_claims import merge_history, read_history
    from .review_context_inputs import context_inputs_record_digest
    from .review_input_scope import ReviewInputScope, MAX_LIVE_INPUTS
    expected=_g()._material(outcome)
    prior, fresh = (_record_field(_record_field(generation, 'predecessor'), 'value'), _record_field(successor, 'initial'))
    original_scopes = (prior.review_input_scope, fresh.review_input_scope)
    for value,scope in zip((prior,fresh),original_scopes):
        if (scope is None and not _without_supplemental_scope(value)
                or scope is not None and type(scope) is not ReviewInputScope):
            raise ValueError('ordinary generation scope type or missing dependency scope')
    scopes = tuple(scope for scope in original_scopes if scope is not None)
    history = merge_history((prior.review_result or {}).get('review_claims'), (fresh.review_result or {}).get('review_claims'))
    if outcome is fresh:
        # Only this exact native successor selected by the original publisher
        # owns its adjudication/delivery history. Dependency union narrows its
        # scope; it must not erase that original selected assessment provenance.
        selected_history = read_history((fresh.review_result or {}).get('review_claims'))
        if selected_history is None or history is None:
            raise ValueError('ordinary generation selected history unavailable')
        for dependency in ('source_inputs','reference_inputs','binary_inputs'):
            if dependency in history:
                selected_history[dependency] = history[dependency]
        history = read_history(selected_history)
        if history is None:
            raise ValueError('ordinary generation selected history union bound')
    if not scopes:
        if history is None or any(name in history for name in ('source_inputs','reference_inputs','binary_inputs')):
            raise ValueError('ordinary generation unexpected target-only dependencies')
        if (not sealed_data_current(_record_field(generation,'predecessor'),physical=True)
                or not _original_target_only_current(successor,fresh,physical=True)
                or not _g()._same_material(outcome,expected)):
            raise ValueError('ordinary generation target-only source lineage changed')
        outcome.review_result = {**(outcome.review_result or {}),'review_claims':history}
        outcome.review_input_scope = None
        return (None, (), _g()._material(outcome)) if retain_material else (None, ())
    if history is None or 'source_inputs' not in history:
        raise ValueError('ordinary generation source manifest unavailable')
    digest = context_inputs_record_digest(history['source_inputs'])
    if digest is None:
        raise ValueError('ordinary generation source manifest malformed')
    inputs = tuple(dict.fromkeys((source for scope in scopes for source in _record_field(scope, 'inputs'))))
    if len(inputs) > MAX_LIVE_INPUTS:
        raise ValueError('ordinary generation source union bound')
    scope = ReviewInputScope(_record_field(_record_field(successor,'receipt'),'origin'), digest, inputs, None)
    if (not scope.current(_record_field(_record_field(successor, 'receipt'), 'source').root)
            or not _g()._same_material(outcome,expected)):
        raise ValueError('ordinary generation changed source union')
    outgoing = dict(outcome.review_result or {})
    outgoing['review_claims'] = history
    outcome.review_result = outgoing
    outcome.review_input_scope = scope
    return (scope, inputs, _g()._material(outcome)) if retain_material else (scope, inputs)

def _install_projection(generation, ticket, outcome, *, role, expected):
    import sys
    if sys._getframe(1).f_code not in _MERGE_OUTPUT_CODES:
        raise ValueError('ordinary generation projection not actual merge return')
    g = _g()
    if not g._same_material(outcome,expected):
        raise ValueError('ordinary generation actual merge output changed')
    forced_panel=(type(role) is str and role=='actual-original-forced-source-panel-replacement')
    if forced_panel:
        scope,inputs,produced_material=_join_source_scope(outcome,generation,ticket,retain_material=True)
        if not g._same_material(outcome,produced_material):
            raise ValueError('ordinary forced panel source projection changed on return')
    else:
        scope,inputs=_join_source_scope(outcome,generation,ticket)
    record = _new_record(_Projection, generation, ticket, scope, inputs, role)
    values=(ref(generation),ref(ticket),_optional_scope_pointer(scope),inputs,role)
    if forced_panel:values=(*values,produced_material)
    binding = _new_record(_ScopedPin,values)
    _private_write(record, '_pin', binding)
    with _LOCK:
        _register(_PROJECTIONS, ticket, record)
        _g()._g_write(ticket, 'generation_projection', record)
        g._set_ticket(ticket, outcome=outcome, stage='processing')
        g._bind_derived(outcome, ticket)
        _advance(generation, active=False, selected=True)
    return outcome

def merge_original_generation(merge, original, refined, *, source_scope=None):
    """Execute actual maintained merge on copies, preserving both native epochs."""
    g = _g()
    if not g._caller(g._PROCESSOR_CODE):
        raise ValueError('ordinary generation merge not actual processor')
    epoch = g._epoch()
    if epoch is None or not _record_field(epoch, 'required'):
        return merge(original, refined, source_scope=source_scope)
    generation = _current_generation(epoch)
    successor = _record_field(generation, 'successor')
    fresh_material = g._material(_record_field(successor,'native')) if successor is not None else None
    if successor is None or _record_field(generation, 'failure') is not None or successor is not _record_field(epoch, 'ticket') or (refined is not _record_field(successor, 'initial')) or (not g._same_material(original, _record_field(_record_field(generation, 'predecessor'), 'material'))) or (not sealed_data_current(_record_field(generation, 'predecessor'), physical=True)) or (not g._native_physical(successor)):
        raise ValueError('ordinary generation merge not original contributors')
    from .refinement import _original_merge_producer
    actual = _original_merge_producer()
    if merge is not actual:
        raise ValueError('ordinary generation replaced merge producer')
    if not g._same_material(refined,fresh_material):
        raise ValueError('ordinary generation latest derived input changed before merge')
    if source_scope is None:
        occurrence=_record_field(_record_field(successor,'receipt'),'owner').occurrence
        source_scope={'file':occurrence[0],'function':occurrence[1],'line':occurrence[2],
                      'function_qualified':original.function_qualified}
    left, right = (g._copy_outcome(original), g._copy_outcome(refined))
    result = actual(left, right, source_scope=source_scope)
    actual_material=g._material(result)
    _original_merge_producer()
    if result is not left and result is not right or not sealed_data_current(_record_field(generation, 'predecessor'), physical=True) or (not g._native_physical(successor) or not g._same_material(result,actual_material)):
        raise ValueError('ordinary generation merge source or returned object changed')
    return _install_projection(generation, successor, result, role='actual-original-refinement-merge',expected=actual_material)

def retain_original_after_clean_check(original, revised):
    """Original clean-check kept its prior semantics, while all call costs survive."""
    g = _g()
    if not g._caller(g._PROCESSOR_CODE):
        raise ValueError('ordinary generation retained-clean not actual processor')
    epoch = g._epoch()
    if epoch is None or not _record_field(epoch, 'required'):
        return original
    generation = _current_generation(epoch)
    successor = _record_field(generation, 'successor')
    fresh_material = g._material(_record_field(successor,'native')) if successor is not None else None
    if _record_field(generation, 'kind') != 'clean_check' or successor is None or revised is not _record_field(successor, 'initial') or (revised.status != 'clean') or (not g._same_material(original, _record_field(_record_field(generation, 'predecessor'), 'material'))) or (not g._native_physical(successor)) or (not sealed_data_current(_record_field(generation, 'predecessor'), physical=True)):
        raise ValueError('ordinary generation retained-clean not original branch')
    from .refinement import _original_merge_producer
    actual = _original_merge_producer()
    if not g._same_material(revised,fresh_material):
        raise ValueError('ordinary generation latest clean-check input changed before merge')
    original_copy, fresh_copy = (g._copy_outcome(original), g._copy_outcome(revised))
    summed = actual(g._copy_outcome(original), fresh_copy)
    _original_merge_producer()
    for name in ('cost_usd', 'duration_s', 'tokens_in', 'tokens_out', 'cache_read_tokens', 'cache_write_tokens', 'tools_dispatched', 'tools_errored', 'tools_skipped', 'tools_inconclusive', 'claim_refutations'):
        setattr(original_copy, name, getattr(summed, name))
    return _install_projection(generation, successor, original_copy, role='actual-original-clean-check-retained-prior',expected=g._material(original_copy))

def projected_scope_current(ticket, outcome, *, physical):
    if _record_field(ticket,'generation_projection') is None:
        from .original_binary_callee_continuation import source_data as source_data
        if ((_binary_call_args:=(_record_field(ticket, 'receipt'),)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','source_data') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4] is not None:
            from .original_binary_input import binary_native_current as binary_native_current
            return binary_native_current(_record_field(ticket,'receipt'),outcome,physical=physical)
    """A registered actual merge may own a source union, never a copied scope."""
    if _record_field(ticket, 'postprocessing') is not None:
        return postprocessing_current(ticket, physical=physical)
    failure = _record_field(ticket,'failure')
    if failure is not None:
        return outcome.review_input_scope is _record_field(_record_field(_record_field(failure, 'generation'), 'predecessor'), 'scope') and original_failure_current(failure, physical=physical)
    record = _record_field(ticket,'generation_projection')
    with _LOCK:
        pointer = _lookup(_PROJECTIONS, ticket)
        original = pointer() if pointer is not None else None
    if original is None:
        if record is not None:
            return False  # A lost/changed original projection cannot become target-only.
        scope = outcome.review_input_scope
        if scope is None:
            return _original_target_only_current(ticket,outcome,physical=physical)
        return (scope is _record_field(ticket,'native').review_input_scope
            and (not physical or scope.current(_record_field(_record_field(ticket,'receipt'),'source').root)))
    binding = _record_field(record, '_pin') if type(record) is _Projection and record is original else None
    pin = _record_field(binding, 'values') if type(binding) is _ScopedPin else None
    if pin is None or pin[0]() is not _record_field(record, 'generation') or pin[1]() is not ticket or (not _optional_scope_current(pin[2],_record_field(record,'scope'))) or (pin[3] is not _record_field(record, 'inputs')) or (type(_record_field(record, 'role')) is not str) or (_record_field(record, 'role') != pin[4]) or (outcome.review_input_scope is not _record_field(record, 'scope')) or ((_record_field(record,'scope') is None and _record_field(record,'inputs') != ()) or (_record_field(record,'scope') is not None and _record_field(_record_field(record,'scope'),'inputs') is not _record_field(record,'inputs'))) or (not sealed_data_current(_record_field(_record_field(record, 'generation'), 'predecessor'), physical=False)):
        return False
    if _record_field(record,'role')=='actual-original-binary-callee-continuation':
        from .original_binary_callee_continuation import projected_current as projected_current
        return ((_binary_call_args:=(ticket,outcome)),(_binary_call_kwargs:={'physical':physical}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','projected_current') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4] and (not physical or sealed_data_current(
            _record_field(_record_field(record,'generation'),'predecessor'),physical=True))
    scope = _record_field(record,'scope')
    scope_current = (_original_target_only_current(ticket,outcome,physical=physical) if scope is None
        else not physical or scope.current(_record_field(_record_field(ticket,'receipt'),'source').root))
    return scope_current and (not physical or sealed_data_current(
        _record_field(_record_field(record,'generation'),'predecessor'),physical=True))

def original_failure_current(failure, *, physical):
    """Exact failed-owner disposition provenance, NOT native return currentness.

    This reader cannot qualify a new model answer. Only a processor-owned
    retained-prior ticket can select it after its actual caught failed call.
    """
    if type(failure) is not _Failure:
        return False
    generation = _record_field(failure, 'generation')
    if _state(generation) is None or _record_field(generation, 'failure') is not failure:
        return False
    if not _child_declaration_current(_record_field(generation,'declaration')):
        return False
    with _LOCK:
        pointer = _lookup(_FAILURES, failure)
        binding = pointer() if pointer is not None else None
    pin = _record_field(binding, 'values') if type(binding) is _ScopedPin and _record_field(failure, '_pin') is binding else None
    if pin is None or pin[0]() is not generation or pin[1]() is not _record_field(failure, 'owner') or (pin[2]() is not _record_field(failure, 'receipt')) or (pin[3]() is not _record_field(failure, 'origin')) or (_record_field(failure, 'attempt_id') != pin[4]) or (_record_field(failure, 'floors') is not pin[5]) or (_record_field(failure, 'accounting_complete') is not pin[6]) or (_record_field(failure, 'accounting') is not pin[7]) or (_record_field(failure, 'error') is not pin[8]) or (_record_field(failure, 'owner').registry is not _record_field(failure, 'runtime')._assessment_owners) or (_record_field(_record_field(failure, 'receipt'), 'owner') is not _record_field(failure, 'owner')) or (_record_field(_record_field(failure, 'receipt'), 'runtime') is not _record_field(failure, 'runtime')) or (_record_field(_record_field(failure, 'receipt'), 'config') is not _record_field(failure, 'config')):
        return False
    from .primary_review_input import original_published_input_identity_current
    if not _child_declaration_current(_record_field(generation,'declaration')):
        return False
    if not original_published_input_identity_current(_record_field(failure, 'receipt'), _record_field(generation, 'context')) or not sealed_data_current(_record_field(generation, 'predecessor'), physical=False):
        return False
    if not physical:
        return True
    from .knowledge_resume_runtime_hooks import original_controller
    controller = original_controller(_record_field(failure, 'runtime'))
    if controller is None:
        return False
    accounting, pending = _signed_failed_accounting(_record_field(failure, 'owner'), _record_field(failure, 'config'))
    if accounting != _record_field(failure, 'accounting') or (_record_field(failure, 'accounting_complete') and pending):
        return False
    floor = _record_field(controller, 'state').floor(_record_field(failure, 'owner').occurrence)
    minimum = _record_field(failure, 'floors')
    if type(floor) is not dict or type(floor.get('calls')) is not int or type(floor.get('rounds')) is not int or (type(floor.get('unknown')) is not bool) or (floor['calls'] < minimum[0]) or (floor['rounds'] < minimum[1]) or (minimum[2] and (not floor['unknown'])):
        return False
    from pathlib import Path
    from .refutation_source import capture_source_identity
    receipt = _record_field(failure, 'receipt')
    if Path(receipt.config.target_path).resolve() != receipt.source.root or capture_source_identity(receipt.source.root, receipt.source.file) != receipt.source.source_identity or (receipt.constructor_context is not None and (not receipt.constructor_context.current(receipt.context, receipt.source.root))):
        return False
    return sealed_data_current(_record_field(generation, 'predecessor'), physical=True) and original_failure_current(failure, physical=False)

def mark_original_scalar_refusal(value, data, outcome):
    """Actual scalar main refusal seals its pre-SDK ACK as historical DATA."""
    import sys
    g = _g()
    binding = g._SCALAR_REFUSAL_BINDING
    frame = sys._getframe(1)
    if (type(binding) is not tuple or len(binding)!=6
            or frame.f_code is not binding[3] or frame.f_globals is not binding[0]
            or frame.f_locals.get('value') is not value
            or frame.f_locals.get('data') is not data
            or frame.f_locals.get('outcome') is not outcome):
        raise ValueError('ordinary_scalar_history_not_actual_refusal')
    generation=data['generation']
    failed = outcome is None
    if (_state(generation) is None or _record_field(generation,'kind')!='scalar-continuation'
            or _record_field(generation,'continuation') is not value
            or _record_field(generation,'refusal') is not None
            or data['stage'] != ('failed' if failed else 'processing')
            or data['outcome'] is not outcome
            or failed and (data['failure'] is None or data['unit'] is None)):
        raise ValueError('ordinary_scalar_history_generation_changed')
    if type(_record_field(generation,'declaration')) is not _ChildDeclaration:
        raise ValueError('ordinary_scalar_history_original_child_declaration_changed')
    sealed=_record_field(generation,'predecessor')
    if not sealed_data_current(sealed,physical=False):
        raise ValueError('ordinary_scalar_history_original_predecessor_changed')
    prior=data['prior']
    ticket=_record_field(sealed,'ticket')
    committed=data['prior_commit']
    if (g._ticket(prior) is not ticket or _record_field(ticket,'stage')!='acknowledged'
            or not g._same_material(prior,_record_field(sealed,'material'))
            or _record_field(_record_field(committed,'pending'),'ticket') is not ticket):
        raise ValueError('ordinary_scalar_history_prior_or_ACK_changed')
    root,descriptor,_,_=g.original_commit_payload(committed)
    dependency=_record_field(sealed,'commit_dependency')
    if (dependency is None
            or tuple(descriptor['occurrence'])!=data['occurrence']
            or dependency['descriptor']['commit_id']!=descriptor['commit_id']
            or dependency['row_sha256']!=_record_field(committed,'digest')):
        raise ValueError('ordinary_scalar_history_signed_prior_changed')
    expected=g._material(prior)
    values=('original-scalar-refusal-history-v1',ref(value),ref(data['result']),
        ref(data['config']),ref(prior),ref(value if failed else outcome),ref(committed),
        data['occurrence'],descriptor['commit_id'],_record_field(committed,'digest'),
        str(root),expected,_record_field(sealed,'source'),g._g_builtin_pin(dependency))
    if failed:
        # Distinct failed-dispatch DATA, never a fake successful outcome.
        # The original caller's already-authenticated native handoff layout
        # retains the SAME error and issued unit through final reader barriers.
        layout = frame.f_globals['_LAYOUT']
        values = ('original-scalar-failed-dispatch-history-v1', *values[1:5],
                  ref(value), *values[6:], (data['failure'], layout))
    marker=_new_record(_ScopedPin,values)
    # No current G, no new journal ACK and no refund/unknown-spend credit.
    if (not sealed_data_current(sealed,physical=False)
            or not g._same_material(prior,expected)
            or _record_field(generation,'continuation') is not value):
        raise ValueError('ordinary_scalar_history_changed_before_issue')
    with _LOCK:
        _advance(generation,active=False,refusal=marker)
    return marker


def _original_scalar_refusal_snapshot(result,config,outcome,readers):
    """Exact originally issued scalar prior DATA, without old-owner freshness."""
    from types import GetSetDescriptorType,MemberDescriptorType
    from core.coverage.ordinary_commit import _ABSENT as _LAYOUT_ABSENT
    g=_g()
    with _LOCK:
        if (type(_STATES) is not dict or len(_STATES)>65536
                or any(type(key) is not int for key in dict.keys(_STATES))):
            raise ValueError('ordinary_scalar_history_registry_shape')
        states=tuple(dict.items(_STATES))
    candidates=[]
    for identity,row in states:
        if (type(row) is not tuple or len(row)!=4 or type(row[0]) is not ref
                or type(row[1]) is not ref or type(row[2]) is not tuple
                or row[3] is not None and type(row[3]) is not tuple):
            raise ValueError('ordinary_scalar_history_registry_row')
        generation=ref.__call__(row[0])
        if generation is None:continue
        if type(generation) is not _Generation or id(generation)!=identity or _state(generation) is None:
            raise ValueError('ordinary_scalar_history_generation_not_original')
        if _record_field(generation,'kind')!='scalar-continuation':continue
        marker=_record_field(generation,'refusal')
        if marker is None:continue
        if type(marker) is not _ScopedPin:
            raise ValueError('ordinary_scalar_history_marker_shape')
        values=_record_field(marker,'values')
        if (type(values) is not tuple or not values or type(values[0]) is not str
                or not ((values[0]=='original-scalar-refusal-history-v1' and len(values)==14)
                    or (values[0]=='original-scalar-failed-dispatch-history-v1' and len(values)==15))
                or any(type(child) is not ref for child in values[1:7])):
            raise ValueError('ordinary_scalar_history_marker_changed')
        if (ref.__call__(values[2]) is result and ref.__call__(values[3]) is config
                and ref.__call__(values[4]) is outcome):
            candidates.append((generation,row,marker,values))
    if not candidates:return None
    if len(candidates)!=1:
        raise ValueError('ordinary_scalar_history_ambiguous_selection')
    generation,state_row,marker,values=candidates[0]
    handoff=ref.__call__(values[1]);committed=ref.__call__(values[6])
    if handoff is None or committed is None:return None
    failed_layout = None
    if values[0]=='original-scalar-failed-dispatch-history-v1':
        extra = values[14]
        if type(extra) is not tuple or len(extra)!=2 or ref.__call__(values[5]) is not handoff:
            raise ValueError('ordinary_scalar_history_failed_dispatch_shape')
        failure, failed_layout = extra
        native = g._read_g_fields(handoff, failed_layout)
        if (native['failure'] is not failure or failure is None
                or native['stage'] != 'retired' or native['outcome'] is not None
                or native['unit'] is None or native['generation'] is not generation
                or native['result'] is not result or native['config'] is not config
                or native['prior'] is not outcome or native['prior_commit'] is not committed):
            raise ValueError('ordinary_scalar_history_failed_dispatch_changed')
    sealed=_record_field(generation,'predecessor')
    ticket=_record_field(sealed,'ticket')
    epoch=_record_field(generation,'epoch')
    if (g._g_read(epoch,'result') is not result or g._g_read(epoch,'config') is not config
            or _record_field(generation,'continuation') is not handoff
            or _record_field(generation,'active') is not False
            or not sealed_data_current(sealed,physical=False)
            or g._ticket(outcome) is not ticket
            or not g._same_material(outcome,values[11])):
        raise ValueError('ordinary_scalar_history_original_selection_changed')
    result_snapshot=g._reasoned_result_snapshot(result)
    if result_snapshot is None or sum(child is outcome for child in result_snapshot[1])!=1:
        raise ValueError('ordinary_scalar_history_result_changed')
    root,descriptor,_,_=g.original_commit_payload(committed)
    dependency=_record_field(sealed,'commit_dependency')
    if (str(root)!=values[10] or descriptor['commit_id']!=values[8]
            or _record_field(committed,'digest')!=values[9]
            or tuple(descriptor['occurrence'])!=values[7]
            or g._g_builtin_pin(dependency)!=values[13]):
        raise ValueError('ordinary_scalar_history_signed_binding_changed')
    # Retain full C layouts and slot identities before the last physical delegate.
    state_registry=_STATES
    seal_registry=_SEALS
    state_pin=_state(generation)
    seal_pin=_record_field(sealed,'_pin')
    if (type(_SEALS) is not dict or len(_SEALS)>65536
            or any(type(key) is not int for key in dict.keys(_SEALS))):
        raise ValueError('ordinary_scalar_history_seal_registry_keys_changed')
    seal_row=dict.get(_SEALS,id(sealed))
    if state_pin is None or not g._reasoned_storage_current(epoch):
        raise ValueError('ordinary_scalar_history_original_lifetime_changed')
    layouts=tuple((child,_LAYOUTS[type(child)],tuple(_record_field(child,name)
        for name in _LAYOUTS[type(child)][1])) for child in (generation,marker,sealed,state_pin,seal_pin))
    if failed_layout is not None:
        layouts += ((handoff, failed_layout, tuple(native[name] for name in failed_layout[1])),)
    outcome_layout=g._LAYOUTS[type(outcome)]
    result_layout=g._RESULT_LAYOUT
    # Original closed reader definitions are captured by the gate sealer, not
    # selected from a mutable live import after its checker returns.
    selected=None
    for index,args,kwargs in ((5,(dependency,root),{}),(0,(root,),{'fresh':True})):
        namespace,name,function,code,defaults,keywords,default_items,keyword_items,function_globals,closure,closure_items=readers[index]
        if (type(namespace) is not dict or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                or type(function) is not _BinaryFunctionType or dict.get(namespace,name) is not function
                or function.__code__ is not code or function.__globals__ is not function_globals
                or function.__closure__ is not closure
                or closure is not None and any(cell.cell_contents is not item for cell,item in zip(closure,closure_items))
                or function.__defaults__ is not defaults
                or defaults is not None and (type(defaults) is not tuple or len(defaults)>16
                    or any((type(item) is not str and type(item) is not int and type(item) is not float and type(item) is not bool and type(item) is not type(None)) for item in defaults))
                or tuple(defaults or ())!=default_items
                or function.__kwdefaults__ is not keywords
                or keywords is not None and (type(keywords) is not dict or len(keywords)>16
                    or any(type(key) is not str or (type(item) is not str and type(item) is not int and type(item) is not float and type(item) is not bool and type(item) is not type(None))
                        for key,item in dict.items(keywords)))
                or (keywords is not None and tuple(dict.items(keywords))!=keyword_items)):
            raise ValueError('ordinary_scalar_history_physical_reader_changed')
        returned=function(*args,**kwargs)
        if index==5:
            if returned is not True:raise ValueError('ordinary_scalar_history_signature_not_admitted')
        else:selected=returned
    if type(selected) is not list or len(selected)>4096:
        raise ValueError('ordinary_scalar_history_journal_bound')
    matches=0
    for candidate in selected:
        served=None;row_descriptor=None;row_raw=None;row_digest=None
        for index,args,kwargs in ((1,(candidate,),{'out_dir':root}),):
            namespace,name,function,code,defaults,keywords,default_items,keyword_items,function_globals,closure,closure_items=readers[index]
            if (type(namespace) is not dict or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                    or type(function) is not _BinaryFunctionType or dict.get(namespace,name) is not function
                    or function.__code__ is not code or function.__globals__ is not function_globals
                    or function.__closure__ is not closure
                    or closure is not None and any(cell.cell_contents is not item for cell,item in zip(closure,closure_items))
                    or function.__defaults__ is not defaults
                or defaults is not None and (type(defaults) is not tuple or len(defaults)>16
                    or any((type(item) is not str and type(item) is not int and type(item) is not float and type(item) is not bool and type(item) is not type(None)) for item in defaults))
                or tuple(defaults or ())!=default_items
                    or function.__kwdefaults__ is not keywords
                or keywords is not None and (type(keywords) is not dict or len(keywords)>16
                    or any(type(key) is not str or (type(item) is not str and type(item) is not int and type(item) is not float and type(item) is not bool and type(item) is not type(None))
                        for key,item in dict.items(keywords)))
                    or (keywords is not None and tuple(dict.items(keywords))!=keyword_items)):
                raise ValueError('ordinary_scalar_history_journal_reader_changed')
            served=function(*args,**kwargs)
        if served is None:continue
        for index in (2,3,4):
            namespace,name,function,code,defaults,keywords,default_items,keyword_items,function_globals,closure,closure_items=readers[index]
            if (type(namespace) is not dict or not frozenset(map(id,map(type,dict.keys(namespace)))).issubset((id(str),))
                    or type(function) is not _BinaryFunctionType or dict.get(namespace,name) is not function
                    or function.__code__ is not code or function.__globals__ is not function_globals
                    or function.__closure__ is not closure
                    or closure is not None and any(cell.cell_contents is not item for cell,item in zip(closure,closure_items))
                    or function.__defaults__ is not defaults
                or defaults is not None and (type(defaults) is not tuple or len(defaults)>16
                    or any((type(item) is not str and type(item) is not int and type(item) is not float and type(item) is not bool and type(item) is not type(None)) for item in defaults))
                or tuple(defaults or ())!=default_items
                    or function.__kwdefaults__ is not keywords
                or keywords is not None and (type(keywords) is not dict or len(keywords)>16
                    or any(type(key) is not str or (type(item) is not str and type(item) is not int and type(item) is not float and type(item) is not bool and type(item) is not type(None))
                        for key,item in dict.items(keywords)))
                    or (keywords is not None and tuple(dict.items(keywords))!=keyword_items)):
                raise ValueError('ordinary_scalar_history_row_reader_changed')
            returned=function(row_raw if index==4 else served)
            if index==2:row_descriptor=returned
            elif index==3:row_raw=returned
            else:row_digest=returned
        # The original reader returns None for a plain non-G error row.
        # Such a row grants nothing and is not the committed predecessor.
        # A descriptor-bearing malformed row still takes the existing hard
        # refusal, and the exact signed predecessor must match ONCE below.
        if (row_descriptor is None and type(row_raw) is dict
                and all(type(key) is str for key in dict.keys(row_raw))
                and dict.get(row_raw,'review_claims') is None):
            continue
        if (type(row_descriptor) is not dict or len(row_descriptor)>128
                or not frozenset(map(id,map(type,dict.keys(row_descriptor)))).issubset((id(str),))):
            raise ValueError('ordinary_scalar_history_row_descriptor_keys_changed')
        if (type(row_descriptor.get('commit_id')) is str
                and type(row_digest) is str and row_descriptor['commit_id']==values[8]
                and row_digest==values[9]):matches+=1
    if matches!=1:
        raise ValueError('ordinary_scalar_history_original_signed_row_unavailable')
    # Pure C/closed-builtin final barrier; no Python guard/getter after this point.
    if (type(_STATES) is not dict or len(_STATES)>65536
            or any(type(key) is not int for key in dict.keys(_STATES))
            or type(_SEALS) is not dict or len(_SEALS)>65536
            or any(type(key) is not int for key in dict.keys(_SEALS))):
        raise ValueError('ordinary_scalar_history_final_registry_keys_changed')
    if (_STATES is not state_registry or _SEALS is not seal_registry
            or dict.get(_STATES,id(generation)) is not state_row
            or dict.get(_SEALS,id(sealed)) is not seal_row):
        raise ValueError('ordinary_scalar_history_state_changed_after_read')
    for child,layout,expected in layouts:
        cls,names,mro,dictionary,slots,observed=layout
        if (type(child) is not cls or type.__getattribute__(cls,'__mro__') is not mro
                or any(type.__getattribute__(base,'__dict__').get(name,_LAYOUT_ABSENT) is not original
                    for base,name,original in observed)
                or type.__getattribute__(cls,'__dict__').get('__dict__') is not dictionary
                or slots is None):
            raise ValueError('ordinary_scalar_history_layout_changed')
        actual=tuple(MemberDescriptorType.__get__(slot,child,cls) for slot in slots)
        if len(actual)!=len(expected) or any(a is not b for a,b in zip(actual,expected)):
            raise ValueError('ordinary_scalar_history_slots_changed')
    for child,layout in ((outcome,outcome_layout),(result,result_layout)):
        cls,names,mro,dictionary,slots,observed=layout
        if (type(child) is not cls or type.__getattribute__(cls,'__mro__') is not mro
                or any(type.__getattribute__(base,'__dict__').get(name,_LAYOUT_ABSENT) is not original
                    for base,name,original in observed)
                or type.__getattribute__(cls,'__dict__').get('__dict__') is not dictionary
                or dictionary is None):
            raise ValueError('ordinary_scalar_history_application_layout_changed')
        raw=GetSetDescriptorType.__get__(dictionary,child,cls)
        if type(raw) is not dict or len(raw)>512 or not frozenset(map(id,map(type,dict.keys(raw)))).issubset((id(str),)):
            raise ValueError('ordinary_scalar_history_application_storage_changed')
        if child is result:
            if (dict.get(raw,'_lock') is not result_snapshot[0]
                    or dict.get(raw,'outcomes') is not result_snapshot[1]
                    or len(result_snapshot[1])!=len(result_snapshot[2])
                    or any(id(item)!=pin[0] for item,pin in zip(result_snapshot[1],result_snapshot[2]))):
                raise ValueError('ordinary_scalar_history_selected_result_changed')
        else:
            if (dict.get(raw,'review_input_scope') is not values[11][1]
                    or dict.get(raw,'binary_publication_scope') is not values[11][2]
                    or dict.get(raw,'claim_refutations') is not values[11][3]):
                raise ValueError('ordinary_scalar_history_scope_pointer_changed')
            stack=[(dependency,values[13],0)]
            for name,pin in values[11][4]:
                child_value=dict.__getitem__(raw,name)
                if type(child_value) is set or type(child_value) is frozenset:
                    if len(child_value)>256 or any(type(item) is not str for item in child_value):
                        raise ValueError('ordinary_scalar_history_tool_shape')
                    child_value=sorted(child_value)
                stack.append((child_value,pin,0))
            remaining=4096;text=512*1024
            while stack:
                item,pin,depth=stack.pop();remaining-=1
                if (remaining<0 or depth>32 or type(pin) is not tuple or len(pin)!=2
                        or type(item) is not pin[0]):
                    raise ValueError('ordinary_scalar_history_material_type_changed')
                kind=type(item)
                if kind is dict:
                    if len(item)>1024 or len(item)!=len(pin[1]):
                        raise ValueError('ordinary_scalar_history_material_mapping_changed')
                    pairs=tuple(dict.items(item))
                    if any(type(key) is not str or len(key)>4096 for key,_ in pairs):
                        raise ValueError('ordinary_scalar_history_material_key_changed')
                    for (key,part),(expected,child_pin) in zip(sorted(pairs),pin[1]):
                        if key!=expected:raise ValueError('ordinary_scalar_history_material_key_changed')
                        text-=len(key);stack.append((part,child_pin,depth+1))
                elif kind is tuple or kind is list:
                    if len(item)>1024 or len(item)!=len(pin[1]):
                        raise ValueError('ordinary_scalar_history_material_sequence_changed')
                    stack.extend((part,child_pin,depth+1) for part,child_pin in zip(item,pin[1]))
                elif kind in (str,int,float,bool,type(None)):
                    if item!=pin[1]:raise ValueError('ordinary_scalar_history_material_changed')
                    if kind is str:text-=len(item)
                else:raise ValueError('ordinary_scalar_history_foreign_material')
                if text<0:raise ValueError('ordinary_scalar_history_material_text_bound')
    return ('original-scalar-refused-selection-DATA',values[7],values[8],values[9],False)


def retain_original_after_failed_generation(original):
    """Actual caught original child failure keeps prior DATA with failed provenance.

    Never fabricates a returned model completion or clears pending money. The
    latest original owner belongs to the failed invocation; the old native
    owner remains retired and its strict A-F identity reader remains false.
    """
    g = _g()
    if not g._caller(g._PROCESSOR_CODE) and (not _called_by_original_restoration()):
        raise ValueError('ordinary generation failed retention not original processor')
    epoch = g._epoch()
    if epoch is None:
        epoch = _restoration_epoch()
    if epoch is None or not _record_field(epoch, 'required'):
        return original
    generation = _current_generation(epoch)
    failure = _record_field(generation, 'failure')
    if failure is None or _record_field(generation, 'successor') is not None or (not g._same_material(original, _record_field(_record_field(generation, 'predecessor'), 'material'))) or (not original_failure_current(failure, physical=True)):
        raise ValueError('ordinary generation failed retention provenance unavailable')
    predecessor = _record_field(_record_field(generation, 'predecessor'), 'ticket')
    value = g._copy_outcome(_record_field(_record_field(generation, 'predecessor'), 'value'))
    known = _record_field(failure, 'accounting')
    if _record_field(generation, 'kind') == 'replacement':
        value.cost_usd, value.tokens_in, value.tokens_out = known
        from core.coverage.ordinary_commit import KEY
        history = dict(value.review_result.get('review_claims') or {})
        history.pop(KEY, None)
        value.review_result = {**value.review_result, 'review_claims': history}
    else:
        value.cost_usd += known[0]
        value.tokens_in += known[1]
        value.tokens_out += known[2]
    ticket = g._new_private(g._Processing, epoch, _record_field(failure, 'receipt'), _record_field(predecessor, 'native'), predecessor.evidence, value, value, failure=failure,past=_record_field(predecessor,'past'))
    with _LOCK:
        g._set_ticket(ticket)
        g._bind_derived(value, ticket)
        _g()._g_write(epoch, 'ticket', ticket)
        _advance(generation, active=False, selected=True)
    if not original_failure_current(failure, physical=True):
        raise ValueError('ordinary generation failed retention changed at handoff')
    return value


def disposition_role(ticket):
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    if _PANEL_LOOKUP_BINDING[2]('original_panel_ticket')(ticket):
        projection=_record_field(ticket,'generation_projection')
        if _record_field(ticket,'failure') is not None:
            raise ValueError('original_panel_generation_disposition_unsupported')
        if projection is not None:
            generation=_record_field(projection,'generation')
            if (_state(generation) is not None and _record_field(generation,'successor') is ticket
                    and _record_field(generation,'selected') is True
                    and ((_record_field(generation,'kind')=='caller-panel-continuation'
                          and _record_field(projection,'role')=='actual-original-caller-panel-continuation')
                         or (_record_field(generation,'kind')=='study-panel-continuation'
                          and _record_field(projection,'role')=='actual-original-study-panel-continuation'))):
                return _record_field(projection,'role')
            if (_state(generation) is None or _record_field(generation,'successor') is not ticket
                    or _record_field(generation,'selected') is not True
                    or _record_field(projection,'role')!='actual-original-forced-source-panel-replacement'):
                raise ValueError('original_panel_replacement_disposition_unsupported')
            return 'actual-original-forced-source-panel-replacement'
        binding=_g()._PANEL_PUBLICATION_LOOKUP_BINDING
        if not _g()._original_scalar_function_binding_current(binding,None):raise ValueError('original_panel_retry_lookup_changed')
        retry=binding[2]('original_retry_record_current')(_record_field(ticket,'postprocessing'))
        if retry is False:raise ValueError('original_panel_retry_projection_changed')
        if retry is True:return 'actual-original-panel-publication-retry'
        return ('actual-original-source-panel-postloop-processing'
            if _record_field(ticket,'postprocessing') is not None
            else 'actual-original-source-panel-completion')
    if _record_field(ticket, 'postprocessing') is not None:
        return 'actual-original-postloop-processing'
    if _record_field(ticket,'failure') is not None:
        return 'retained-prior-after-original-failed-generation'
    projection = _record_field(ticket,'generation_projection')
    return _record_field(projection, 'role') if projection is not None else 'original-single-native-completion'

def _signed_pass_records(owner,config):
    from .attempt_reservations import AttemptReservations
    selected=config.llm_budget_client._attempt_reservation_store
    if type(selected) is not AttemptReservations:
        raise ValueError('ordinary disposition original accounting store')
    fresh=AttemptReservations(owner.out_dir,resume=True)
    if fresh.gap or fresh.identity!=selected.identity:
        raise ValueError('ordinary disposition signed accounting unavailable')
    work='review:'+owner.pass_id
    reported=tuple(row for row in fresh.reported() if row['work_id']==work)
    pending=tuple(row for row in fresh.pending() if row['work_id']==work)
    if any(row['beneficiaries']!=[owner.pass_id] for row in (*reported,*pending)):
        raise ValueError('ordinary disposition beneficiary mismatch')
    return reported,pending


def _signed_failed_accounting(owner,config):
    reported,pending=_signed_pass_records(owner,config)
    return (sum(row['cost_usd'] for row in reported),sum(row['tokens_in'] for row in reported),
            sum(row['tokens_out'] for row in reported)),bool(pending)


def _freeze_billing(value):
    clone=_g()._g_clone_data(value)
    def freeze(item):
        if type(item) is dict:return ('map',tuple((key,freeze(child)) for key,child in sorted(item.items())))
        if type(item) is list:return ('list',tuple(freeze(child) for child in item))
        return ('value',item)
    return freeze(clone)


def _thaw_billing(value):
    kind,items=value
    if kind=='map':return {key:_thaw_billing(child) for key,child in items}
    if kind=='list':return [_thaw_billing(child) for child in items]
    if kind=='value':return items
    raise ValueError('ordinary disposition immutable billing data')


def _pass_contributor(ticket,*,failed=False):
    receipt=_record_field(ticket,'receipt')
    owner=receipt.owner
    if not failed and _record_field(ticket,'past') is not None:
        from .ordinary_warm_cache import warm_parent_packet
        parent,dependency=warm_parent_packet(ticket)
        contributor={'kind':'actual-authenticated-past-native-cache',
            'pass_id':owner.pass_id,'attempt_id':owner.attempt_id,
            'owner_generation':owner.generation,'occurrence':list(owner.occurrence),
            'reported_attempts':[],'unknown_holds':[],
            'parent_commit':dependency,'prior_contributors':parent['contributors']}
        return True,0.0,contributor
    reported,pending=_signed_pass_records(owner,receipt.config)
    if not failed and not reported:
        raise ValueError('ordinary native pass missing signed known receipt')
    rows=[{key:row[key] for key in ('attempt_id','call_id','provider','model','cost_usd',
           'tokens_in','tokens_out','tokens_total')} for row in reported]
    unknown=[{key:row[key] for key in ('attempt_id','call_id','provider','model',
             'reservation_usd','reservation_tokens')} for row in pending]
    value={'kind':'actual-failed-review-generation' if failed else 'actual-native-review-generation',
        'pass_id':owner.pass_id,'attempt_id':owner.attempt_id,'owner_generation':owner.generation,
        'occurrence':list(owner.occurrence),'reported_attempts':rows,'unknown_holds':unknown}
    if not failed:
        value['native_material']=_record_field(ticket,'evidence').material.witness
        value['model']=_record_field(ticket,'native').model
    complete=not pending and owner.occurrence not in receipt.runtime._unknown_calls
    return complete,sum(row['cost_usd'] for row in reported),value


def descriptor_accounting_packet(ticket):
    """Physical phase; immutable actual-pass invoices, NOT model/callback sums."""
    post=_record_field(ticket,'postprocessing')
    if post is not None:
        predecessor=_record_field(post,'predecessor')
        descriptor=_prior_commit_dependency(predecessor)['descriptor']
        return (descriptor['accounting_complete'],0.0,_freeze_billing(descriptor['contributors']))
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
        raise ValueError('original_panel_lookup_binding_changed')
    panel = _PANEL_LOOKUP_BINDING[2]('original_panel_accounting_packet')(ticket)
    if panel is not None:
        from .ordinary_primary_publication import _CALLER_PANEL_LOOKUP_BINDING
        if not _original_scalar_function_binding_current(_CALLER_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_caller_panel_lookup_changed')
        return _CALLER_PANEL_LOOKUP_BINDING[2]('original_caller_panel_fresh_accounting')(ticket,panel)
    failure=_record_field(ticket,'failure')
    if failure is not None:
        generation=_record_field(failure,'generation')
        prior=_record_field(_record_field(generation,'predecessor'),'billing')
        complete,cost,contributor=_pass_contributor(ticket,failed=True)
        # The failure's signed accounting snapshot is original/immutable. A
        # later unrelated call or reconciliation cannot be a fresh baseline.
        if cost!=_record_field(failure,'accounting')[0]:
            raise ValueError('ordinary failed billing changed after disposition')
        incremental=cost if _record_field(generation,'kind')=='replacement' else prior[1]+cost
        return (prior[0] and complete and _record_field(failure,'accounting_complete'),incremental,
                _freeze_billing([*_thaw_billing(prior[2]),contributor]))
    projection=_record_field(ticket,'generation_projection')
    complete,cost,contributor=_pass_contributor(ticket)
    if projection is None:
        return complete,cost,_freeze_billing([contributor])
    prior=_record_field(_record_field(_record_field(projection,'generation'),'predecessor'),'billing')
    incremental=(cost if _record_field(_record_field(projection,'generation'),'kind') in ('scalar-continuation','callee-continuation','binary-callee-continuation')
                 else prior[1]+cost)
    return (prior[0] and complete,incremental,
            _freeze_billing([*_thaw_billing(prior[2]),contributor]))


def descriptor_accounting_fields(packet):
    return {'accounting_complete':packet[0],'new_spend_usd':packet[1],
            'contributors':_thaw_billing(packet[2])}

@dataclass(frozen=True, eq=False, slots=True, weakref_slot=True)
class _Postprocessing:
    epoch: object
    predecessor: object
    commit: object
    outcome: object
    scope: object
    dependency: object
    dependency_pin: object
    binary: object = None
    differential: object = None
    _pin: object = None
_POSTPROCESSING = {}  # type: dict[int, tuple[ref[object], ref[object], tuple[object, ...], tuple[object, ...] | None]]
_POSTPROCESSING_ISSUANCE = {}  # type: dict[int, tuple[ref[object], ref[object], ref[object], str]]
_POST_ACTIVE = __import__('contextvars').ContextVar('original_G_postprocessing', default=None)

def _prior_commit_dependency(ticket):
    if _record_field(ticket,'past') is not None and _record_field(ticket,'stage')!='acknowledged':
        from .ordinary_warm_cache import warm_parent_packet
        return warm_parent_packet(ticket)[1]
    if _record_field(ticket, 'stage') != 'acknowledged':
        return None
    g = _g()
    committed = _record_field(_record_field(ticket, 'receipt'), 'owner').registry.primary_publications.get(_record_field(_record_field(ticket, 'receipt'), 'owner').occurrence)
    if type(committed) is not g._Committed or _record_field(committed.pending, 'ticket') is not ticket:
        raise ValueError('ordinary G original predecessor commit unavailable')
    root, descriptor, raw, payload = g.original_commit_payload(committed)
    from core.coverage.ordinary_commit import row_admitted, _canonical
    if not row_admitted(raw, out_dir=root):
        raise ValueError('ordinary G predecessor commit not currently admitted')
    import json
    return {'descriptor': json.loads(_canonical(descriptor)), 'row_sha256': committed.digest}

def _commit_dependency_current(dependency, root):
    if dependency is None:
        return True
    from core.coverage.ordinary_commit import predecessor_admitted
    return predecessor_admitted(dependency, root)

def _register_postprocessing_issuance(ticket, record, pin, kind):
    _require_private_producer((_install_original_postprocessing.__code__,
        _install_original_panel_retry.__code__))
    identity = id(ticket)
    registry = _POSTPROCESSING_ISSUANCE
    def gone(original):
        with _LOCK:
            if not (type(registry) is dict and len(registry) <= 65536 and all(type(key) is int for key in dict.keys(dict.copy(registry)))):return
            old = dict.get(registry, identity)
            if old is not None and old[0] is original:
                dict.pop(registry, identity, None)
    if not (type(registry) is dict and len(registry) <= 65536 and all(type(key) is int for key in dict.keys(dict.copy(registry)))):
        raise ValueError('original_postprocessing_issuance_keys')
    registry[identity] = (ref(ticket, gone), ref(record), ref(pin), kind)


def original_issued_nonretry_postprocessing(record, ticket=None):
    """Classify only an exact still-issued shared record; grant no G authority.

    This envelope check deliberately does not call postprocessing_current:
    that validator calls the retry reader for scalar records. The original
    family and physical validators remain mandatory at their existing gates.
    """
    if type(record) is not _Postprocessing:
        return False
    raw = _private_dict(record)
    pin = raw['_pin']
    if type(pin) is not _ScopedPin:
        return False
    held = _record_field(pin, 'values')
    if type(held) is not tuple or len(held) not in (6, 7, 8):
        return False
    if any(type(pointer) is not ref for pointer in held[:3]):
        return False
    original_ticket = held[0]()
    if original_ticket is None or (ticket is not None and ticket is not original_ticket):
        return False
    if (_record_field(original_ticket, 'postprocessing') is not record
            or _record_field(original_ticket, 'outcome') is not raw['outcome']
            or _record_field(original_ticket, 'epoch') is not raw['epoch']
            or held[1]() is not raw['predecessor'] or held[2]() is not raw['commit']
            or not _optional_scope_current(held[3], raw['scope'])
            or held[4] is not raw['dependency'] or held[5] is not raw['dependency_pin']
            or _record_field(raw['outcome'], 'review_input_scope') is not raw['scope']):
        return False
    with _LOCK:
        if not ((type(_POSTPROCESSING) is dict and len(_POSTPROCESSING) <= 65536 and all(type(key) is int for key in dict.keys(dict.copy(_POSTPROCESSING)))) and (type(_POSTPROCESSING_ISSUANCE) is dict and len(_POSTPROCESSING_ISSUANCE) <= 65536 and all(type(key) is int for key in dict.keys(dict.copy(_POSTPROCESSING_ISSUANCE))))):
            return False
        pointer = _lookup(_POSTPROCESSING, original_ticket)
        if type(pointer) is not ref or pointer() is not record:
            return False
        if not ((type(_POSTPROCESSING) is dict and len(_POSTPROCESSING) <= 65536 and all(type(key) is int for key in dict.keys(dict.copy(_POSTPROCESSING)))) and (type(_POSTPROCESSING_ISSUANCE) is dict and len(_POSTPROCESSING_ISSUANCE) <= 65536 and all(type(key) is int for key in dict.keys(dict.copy(_POSTPROCESSING_ISSUANCE))))):
            return False
        issuance = dict.get(_POSTPROCESSING_ISSUANCE, id(original_ticket))
        if (type(issuance) is not tuple or len(issuance) != 4
                or any(type(item) is not ref for item in issuance[:3])
                or issuance[0]() is not original_ticket or issuance[1]() is not record
                or issuance[2]() is not pin or type(issuance[3]) is not str):
            return False
        kind = issuance[3]
    # Historical six-field nonretry containers, if genuinely issued, require
    # the same independent original scalar issuance and original content proof.
    # No current installer produces this schema; truncating a retry cannot
    # acquire it because original kind and enrolled pin proof remain retry7.
    if len(held) == 6:
        return kind == 'scalar' and raw['binary'] is None and raw['differential'] is None
    # Actual retry records share the seven-field container, but their marker
    # is never a binary capability and must continue through the retry reader.
    if raw['differential'] is not None:
        return kind == 'differential' and len(held) == 8 and raw['binary'] is None and held[6] is None and held[7] is raw['differential']
    return (kind in ('scalar', 'binary') and len(held) == 7
        and held[6] is raw['binary']
        and (raw['binary'] is None if kind == 'scalar' else raw['binary'] is not None))


def postprocessing_current(ticket, *, physical):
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
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('original_binary_postloop_current',)):
        raise ValueError('original_binary_endpoint_definition_changed')
    record = _record_field(ticket, 'postprocessing')
    if record is None:
        return True
    if type(record) is not _Postprocessing:
        return False
    from types import MemberDescriptorType
    # Read original C storage before the delegated enrollment proof; never
    # recapture a changed pin or issuer as a new authorization baseline.
    _private_dict(record)
    record_layout = _LAYOUTS[_Postprocessing]
    record_fields = tuple(MemberDescriptorType.__get__(slot, record, _Postprocessing)
        for slot in record_layout[4])
    raw = dict(zip(record_layout[1], record_fields))
    pin_object = raw['_pin']
    if type(pin_object) is not _ScopedPin:return False
    _private_dict(pin_object)
    pin_layout = _LAYOUTS[_ScopedPin]
    pin = MemberDescriptorType.__get__(pin_layout[4][0], pin_object, _ScopedPin)
    original_g = _g()
    ticket_layout = original_g._LAYOUTS[original_g._Processing]
    ticket_fields = tuple(MemberDescriptorType.__get__(slot,ticket,ticket_layout[0])
        for slot in ticket_layout[4])
    ticket_pin = ticket_fields[ticket_layout[1].index('_pin')]
    ticket_pin_layout = original_g._LAYOUTS[original_g._TicketPin]
    if type(ticket_pin) is not ticket_pin_layout[0]:return False
    ticket_pin_fields = tuple(MemberDescriptorType.__get__(slot,ticket_pin,ticket_pin_layout[0])
        for slot in ticket_pin_layout[4])
    ticket_descriptor = ticket_fields[ticket_layout[1].index('descriptor')]
    descriptor_pin = original_g._g_builtin_pin(ticket_descriptor)
    registrations, issuances = _POSTPROCESSING, _POSTPROCESSING_ISSUANCE
    with _LOCK:
        if (type(registrations) is not dict or type(issuances) is not dict
                or len(registrations)>65536 or len(issuances)>65536
                or any(type(key) is not int for key in dict.keys(dict.copy(registrations)))
                or any(type(key) is not int for key in dict.keys(dict.copy(issuances)))):return False
        registration = dict.get(registrations,id(ticket))
        issuance = dict.get(issuances,id(ticket))
        if (type(issuance) is not tuple or len(issuance)!=4
                or any(type(item) is not ref for item in issuance[:3])
                or issuance[0]() is not ticket or issuance[1]() is not record
                or issuance[2]() is not pin_object or type(issuance[3]) is not str
                or issuance[3] not in ('scalar','binary','differential','retry')):return False
        pointer = _lookup(registrations, ticket)
        original = pointer() if type(pointer) is ref else None
    if original is not record:return False
    retry = issuance[3]=='retry'
    # Retry's seventh field is its original abort marker, not a binary cap.
    # Independent issuer/pin custody and the strict retry reader remain required.
    if retry and (raw['binary'] is not None or raw['differential'] is not None):return False
    def final_retry_envelope():
        if (_POSTPROCESSING is not registrations or _POSTPROCESSING_ISSUANCE is not issuances
                or type(registrations) is not dict or type(issuances) is not dict
                or len(registrations)>65536 or len(issuances)>65536
                or any(type(key) is not int for key in dict.keys(dict.copy(registrations)))
                or any(type(key) is not int for key in dict.keys(dict.copy(issuances)))
                or dict.get(registrations,id(ticket)) is not registration
                or dict.get(issuances,id(ticket)) is not issuance
                or _LAYOUTS[_Postprocessing] is not record_layout or _LAYOUTS[_ScopedPin] is not pin_layout
                or any(MemberDescriptorType.__get__(slot,record,_Postprocessing) is not item
                    for slot,item in zip(record_layout[4],record_fields))
                or MemberDescriptorType.__get__(pin_layout[4][0],pin_object,_ScopedPin) is not pin
                or original_g._LAYOUTS[ticket_layout[0]] is not ticket_layout
                or original_g._LAYOUTS[ticket_pin_layout[0]] is not ticket_pin_layout
                or any(MemberDescriptorType.__get__(slot,ticket,ticket_layout[0]) is not item
                    for slot,item in zip(ticket_layout[4],ticket_fields))
                or any(MemberDescriptorType.__get__(slot,ticket_pin,ticket_pin_layout[0]) is not item
                    for slot,item in zip(ticket_pin_layout[4],ticket_pin_fields))):return False
        for layout in (record_layout,pin_layout,ticket_layout,ticket_pin_layout):
            if (type.__getattribute__(layout[0],'__mro__') is not layout[2]
                    or any(type.__getattribute__(layout[0],'__dict__').get(name) is not slot
                        for name,slot in zip(layout[1],layout[4]))):return False
        budget=32768
        def same(value,held,depth=0):
            nonlocal budget
            budget-=1
            if budget<0 or depth>64 or type(held) is not tuple or len(held)!=2:return False
            kind,expected=held
            if type(value) is not kind:return False
            if kind is dict:
                if (type(expected) is not tuple or len(value)!=len(expected)
                        or not frozenset(map(id,map(type,dict.keys(dict.copy(value))))).issubset((id(str),))):return False
                return all(type(key) is str and dict.__contains__(value,key)
                    and same(dict.__getitem__(value,key),child,depth+1) for key,child in expected)
            if kind is tuple or kind is list:
                return type(expected) is tuple and len(value)==len(expected) and all(same(child,pin,depth+1) for child,pin in zip(value,expected))
            return (kind is str or kind is int or kind is float or kind is bool or kind is type(None)) and type(expected) is kind and value==expected
        return same(raw['dependency'],raw['dependency_pin']) and same(ticket_descriptor,descriptor_pin)
    if not final_retry_envelope():return False
    if (type(pin) is not tuple or len(pin)!=(8 if raw['differential'] is not None else 7) or (not retry and pin[6] is not raw['binary']) or (raw['differential'] is not None and pin[7] is not raw['differential'])
            or pin[0]() is not ticket or pin[1]() is not raw['predecessor'] or pin[2]() is not raw['commit'] or (not _optional_scope_current(pin[3],raw['scope'])) or (pin[4] is not raw['dependency']) or (pin[5] is not raw['dependency_pin']) or (_record_field(ticket, 'outcome').review_input_scope is not raw['scope']) or (_g()._g_builtin_pin(raw['dependency']) != raw['dependency_pin'])):
        return False
    if raw['differential'] is not None:
        from .original_differential_ownership import original_differential_promotion_current
        if (raw['binary'] is not None
                or not original_differential_promotion_current(raw['differential'], ticket, physical=physical)):
            return False
        scope = raw['scope']
        if scope is None:
            return False
        return (not physical or (scope.current(_record_field(_record_field(ticket, 'receipt'), 'source').root)
            and _commit_dependency_current(raw['dependency'],
                _record_field(_record_field(ticket, 'receipt'), 'owner').out_dir)
            and postprocessing_current(ticket, physical=False)))
    if raw['binary'] is not None:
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
        if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('original_binary_postloop_current',)):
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
        if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('original_binary_postloop_current',)):
            raise ValueError('original_binary_endpoint_definition_changed')
        return ((_binary_call_args:=(raw['binary'],ticket)),(_binary_call_kwargs:={'physical':physical}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','original_binary_postloop_current') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
    if raw['scope'] is None and not _without_supplemental_scope(_record_field(ticket,'outcome')):
        return False
    scope_current = (_target_only_postprocessing_current(ticket,_record_field(ticket,'outcome'),physical=physical)
        if raw['scope'] is None else not physical or raw['scope'].current(
            _record_field(_record_field(ticket,'receipt'),'source').root))
    binding=_g()._PANEL_PUBLICATION_LOOKUP_BINDING
    if not _g()._original_scalar_function_binding_current(binding,None):return False
    retry_current=binding[2]('original_retry_record_current')(record)
    if retry_current is False or (retry and retry_current is not True):return False
    current = scope_current and (not physical or (_commit_dependency_current(raw['dependency'],
        _record_field(_record_field(ticket,'receipt'),'owner').out_dir)
        and postprocessing_current(ticket,physical=False)))
    return current and (not retry or final_retry_envelope())

def _postprocessing_epoch():
    record = _POST_ACTIVE.get()
    return _record_field(record, 'epoch') if type(record) is _Postprocessing else None

def _install_original_postprocessing(before, after, predecessor, committed, dependency, *, binary=None, differential=None):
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
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('bind_original_binary_postloop', 'prepare_original_binary_postloop')):
        raise ValueError('original_binary_endpoint_definition_changed')
    import sys
    caller = sys._getframe(1).f_code
    if caller is not _POSTPROCESSOR_CODE and caller is not _DIFFERENTIAL_POSTPROCESSOR_CODE:
        raise ValueError('ordinary G correction not actual original postprocessor')
    if (caller is _DIFFERENTIAL_POSTPROCESSOR_CODE) != (differential is not None):
        raise ValueError('ordinary G differential issuer mismatch')
    if differential is not None:
        from .original_differential_ownership import original_differential_promotion_current
        if not original_differential_promotion_current(differential, None, physical=True):
            raise ValueError('ordinary G differential original proof unavailable')
    g = _g()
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
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('bind_original_binary_postloop', 'prepare_original_binary_postloop')):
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
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('prepare_original_binary_postloop',)):
        raise ValueError('original_binary_endpoint_definition_changed')
    binary_value=(((_binary_call_args:=(binary,before,after,predecessor,committed,dependency)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','prepare_original_binary_postloop') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        if binary is not None else None)
    if not g._native_physical(predecessor) or (after.review_input_scope is not before.review_input_scope and differential is None) or (binary is None and after.binary_publication_scope is not None) or ((after.file, after.function, after.line) != (before.file, before.function, before.line)) or (after.cost_usd != before.cost_usd) or (after.model != before.model) or (after.duration_s != before.duration_s) or (after.claim_refutations is not before.claim_refutations) or (not _commit_dependency_current(dependency, _record_field(_record_field(predecessor, 'receipt'), 'owner').out_dir)):
        raise ValueError('ordinary G postprocess changed source, money or original proof')
    value = binary_value if binary is not None else g._copy_outcome(after)
    for name in ('tokens_in', 'tokens_out', 'cache_read_tokens', 'cache_write_tokens', 'function_qualified'):
        setattr(value, name, getattr(before, name))
    from core.coverage.ordinary_commit import KEY
    history = dict(value.review_result.get('review_claims') or {})
    old = dict(before.review_result.get('review_claims') or {})
    if differential is None and g._g_builtin_pin(history.get('source_inputs')) != g._g_builtin_pin(old.get('source_inputs')):
        raise ValueError('ordinary G postprocess changed original source manifest')
    history.pop(KEY, None)
    value.review_result = {**value.review_result, 'review_claims': history}
    record = _new_record(_Postprocessing, _record_field(predecessor, 'epoch'), predecessor, committed, value, value.review_input_scope, dependency, g._g_builtin_pin(dependency),binary=binary,differential=differential)
    ticket = g._new_private(g._Processing, _record_field(predecessor, 'epoch'), _record_field(predecessor, 'receipt'), _record_field(predecessor, 'native'), predecessor.evidence, value, value, failure=_record_field(predecessor, 'failure'), postprocessing=record,past=_record_field(predecessor,'past'))
    if differential is not None:
        from .original_differential_ownership import bind_original_differential_transition
        bind_original_differential_transition(differential, ticket)
    if binary is not None:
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
        if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('bind_original_binary_postloop',)):
            raise ValueError('original_binary_endpoint_definition_changed')
        ((_binary_call_args:=(binary,ticket,value)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','bind_original_binary_postloop') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
    pin_values = (ref(ticket), ref(predecessor), ref(committed), _optional_scope_pointer(_record_field(record,'scope')), dependency, _record_field(record, 'dependency_pin'),binary)
    pin = _new_record(_ScopedPin, pin_values if differential is None else (*pin_values, differential))
    _private_write(record, '_pin', pin)
    with _LOCK:
        _register(_POSTPROCESSING, ticket, record)
        _register_postprocessing_issuance(ticket, record, pin,
            'differential' if differential is not None else 'binary' if binary is not None else 'scalar')
        g._set_ticket(ticket)
        g._bind_derived(value, ticket)
        _g()._g_write(_record_field(ticket, 'epoch'), 'ticket', ticket)
    token = _POST_ACTIVE.set(record)
    try:
        g.original_processing_return(value)
    finally:
        _POST_ACTIVE.reset(token)
    return value
_POSTPROCESSOR_CODE = None
_DIFFERENTIAL_POSTPROCESSOR_CODE = None

def seal_original_gate_resolution(original):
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
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('begin_original_binary_postloop', 'original_binary_postloop_snapshot', 'retire_original_binary_postloop')):
        raise ValueError('original_binary_endpoint_definition_changed')
    import sys
    from types import FunctionType
    from functools import wraps
    global _POSTPROCESSOR_CODE, _REASONED_RESOLVER_CODE
    module = sys.modules.get('core.audit.orchestrator')
    if type(original) is not FunctionType or module is None or vars(module).get('_resolve_gate_demoted') is not original or (original.__globals__ is not vars(module)) or (_POSTPROCESSOR_CODE is not None):
        raise ValueError('ordinary G gate resolution is not original')
    original_code = original.__code__
    _REASONED_RESOLVER_CODE = original_code
    # Passive failure-only DATA: retain original native storage readers cold.
    from os import write as diagnostic_write
    from types import GetSetDescriptorType, MemberDescriptorType, ModuleType
    diagnostic_modules = sys.modules
    diagnostic_g = _g()
    diagnostic_outcome_type = diagnostic_g._OUTCOME_TYPE
    diagnostic_dictionary = diagnostic_outcome_type.__dict__.get('__dict__')
    diagnostic_ticket_type = diagnostic_g._Processing
    diagnostic_ticket_slots = tuple((name, diagnostic_ticket_type.__dict__[name])
        for name in ('stage', 'material', 'outcome', 'native'))
    scalar_history=_original_scalar_refusal_snapshot
    scalar_history_code=scalar_history.__code__
    scalar_history_globals=scalar_history.__globals__
    from . import journal as scalar_history_journal
    from core.coverage import ordinary_commit as scalar_history_commit
    scalar_history_readers=tuple((vars(module),name,function,function.__code__,
        function.__defaults__,function.__kwdefaults__,tuple(function.__defaults__ or ()),
        tuple(dict.items(function.__kwdefaults__)) if function.__kwdefaults__ is not None else (),
        function.__globals__,function.__closure__,
        tuple(cell.cell_contents for cell in function.__closure__) if function.__closure__ is not None else ())
        for module,name in ((scalar_history_journal,'load_entries'),
            (scalar_history_commit,'committed_snapshot'),(scalar_history_commit,'descriptor'),
            (scalar_history_commit,'_raw_snapshot'),(scalar_history_commit,'signed_row_sha256'),
            (scalar_history_commit,'predecessor_admitted'))
        for function in (dict.__getitem__(vars(module),name),))


    @wraps(original)
    def run(result, config, *args, **kwargs):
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
        if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('begin_original_binary_postloop', 'original_binary_postloop_snapshot', 'retire_original_binary_postloop')):
            raise ValueError('original_binary_endpoint_definition_changed')
        g = _g()
        # Refuse foreign result storage before even the old outer iteration.
        if g._reasoned_result_snapshot(result) is None:
            raise ValueError("ordinary G original resolver result storage changed")
        originals = []
        retained = []
        for outcome in tuple(result.outcomes):
            ticket = g._ticket(outcome)
            if ticket is None or _record_field(_record_field(ticket, 'receipt'), 'config') is not config:
                continue
            binding=g._CALLER_PANEL_LOOKUP_BINDING
            if not g._original_scalar_function_binding_current(binding,None):
                raise ValueError('original_caller_retained_reader_changed')
            historical=binding[2]('original_caller_retained_DATA_snapshot')(result,config,outcome)
            if historical is None:
                history_getter=g._CALLEE_LOOKUP_BINDING
                if (history_getter is not g._CALLEE_ORIGINAL_BINDING
                        or not g._original_scalar_function_binding_current(history_getter,None)):
                    raise ValueError('original_callee_history_lookup_changed')
                history_endpoint=history_getter[2]('original_callee_historical_DATA_snapshot')
                if (type(history_endpoint) is not tuple or len(history_endpoint)!=8
                        or type(history_endpoint[0]) is not dict
                        or not frozenset(map(id,map(type,dict.keys(history_endpoint[0])))).issubset((id(str),))
                        or dict.get(history_endpoint[0],'original_callee_historical_DATA_snapshot') is not history_endpoint[2]
                        or type(history_endpoint[2]) is not type(history_getter[2])
                        or history_endpoint[2].__code__ is not history_endpoint[3]
                        or history_endpoint[2].__globals__ is not history_endpoint[0]
                        or history_endpoint[2].__defaults__ is not None
                        or history_endpoint[2].__kwdefaults__ is not None):
                    raise ValueError('original_callee_history_endpoint_changed')
                historical = history_endpoint[2](result,config,outcome)
            if historical is None:
                if (scalar_history.__code__ is not scalar_history_code
                        or scalar_history.__globals__ is not scalar_history_globals
                        or scalar_history.__defaults__ is not None
                        or scalar_history.__kwdefaults__ is not None
                        or scalar_history.__closure__ is not None
                        or dict.get(scalar_history_globals,'_original_scalar_refusal_snapshot') is not scalar_history):
                    raise ValueError('ordinary_scalar_history_reader_definition_changed')
                historical=scalar_history(result,config,outcome,scalar_history_readers)
            if historical is not None:
                retained.append((outcome,historical))
                continue  # Historical DATA only: never pretend it has current G.
            # A replacement attempt (an enriched re-review) begins its
            # successor owner before its own call is admitted, retiring this
            # outcome's G custody; if that attempt then aborts (budget
            # refusal, deadline) no successor outcome ever arrives and the
            # superseded claim is still in the result. It has no current G
            # authority — decline the revision so the demotion stands,
            # instead of failing the whole run's post-loop on the strict
            # read below. Non-current custody only ever declines.
            if not g._original_scalar_function_binding_current(g._PANEL_LOOKUP_BINDING,None):
                raise ValueError('original_panel_lookup_binding_changed')
            if not g._PANEL_LOOKUP_BINDING[2]('original_assessment_owner_current')(
                    _record_field(_record_field(ticket,'receipt'),'owner')):
                continue
            epoch = g._g_read(ticket, 'epoch')
            if not g._reasoned_storage_current(epoch):
                raise ValueError('ordinary G resolver storage lifetime changed')
            try:
                committed = g.require_original_completion_or_publication(outcome)
            except BaseException:
                # Never revalidate or change this refusal. Primitive DATA only;
                # diagnostic failure cannot replace the original exception.
                try:
                    occurrence_file = occurrence_function = ''
                    occurrence_line = 0
                    observed_status = 'unavailable'
                    observed_stage = 'unavailable'
                    material_witness = ''
                    material_present = native_same = ticket_outcome_same = False
                    failed_row_matches = 0
                    if (type(outcome) is diagnostic_outcome_type
                            and type(diagnostic_dictionary) is GetSetDescriptorType):
                        data = GetSetDescriptorType.__get__(diagnostic_dictionary, outcome, diagnostic_outcome_type)
                        if type(data) is dict and len(data) <= 256:
                            data = dict.copy(data)
                        if (type(data) is dict and len(data) <= 256
                                and all(type(key) is str for key in data)):
                            file_value = dict.get(data, 'file')
                            function_value = dict.get(data, 'function')
                            line_value = dict.get(data, 'line')
                            status_value = dict.get(data, 'status')
                            if type(file_value) is str and len(file_value) <= 512:
                                occurrence_file = file_value.encode('utf-8', 'backslashreplace').hex()
                            if type(function_value) is str and len(function_value) <= 512:
                                occurrence_function = function_value.encode('utf-8', 'backslashreplace').hex()
                            if type(line_value) is int and 0 <= line_value <= 2**31:
                                occurrence_line = line_value
                            if type(status_value) is str and status_value in (_AUDIT_STATUS_CLEAN, _AUDIT_STATUS_FINDING, _AUDIT_STATUS_SUSPICIOUS, _AUDIT_STATUS_DARK, _AUDIT_STATUS_ERROR,):
                                observed_status = status_value
                    if (type(ticket) is diagnostic_ticket_type
                            and all(type(slot) is MemberDescriptorType for _, slot in diagnostic_ticket_slots)):
                        ticket_data = {name: MemberDescriptorType.__get__(slot, ticket, diagnostic_ticket_type)
                                       for name, slot in diagnostic_ticket_slots}
                        stage_value = ticket_data['stage']
                        if type(stage_value) is str and stage_value in ('processing', 'processed', 'writing', 'committed', 'acknowledged'):
                            observed_stage = stage_value
                        held_material = ticket_data['material']
                        material_present = held_material is not None
                        ticket_outcome_same = ticket_data['outcome'] is outcome
                        native_same = ticket_data['native'] is outcome
                        if (type(held_material) is tuple and len(held_material) == 5
                                and type(held_material[0]) is str and len(held_material[0]) == 64
                                and all(char in '0123456789abcdef' for char in held_material[0])):
                            material_witness = held_material[0]
                    failed_module = None
                    if type(diagnostic_modules) is dict and len(diagnostic_modules) <= 32768:
                        modules = dict.copy(diagnostic_modules)
                        if all(type(key) is str for key in modules):
                            failed_module = dict.get(modules, 'core.audit.failed_review_recovery')
                    if type(failed_module) is ModuleType:
                        namespace = ModuleType.__getattribute__(failed_module, '__dict__')
                        if type(namespace) is dict and len(namespace) <= 16384:
                            namespace = dict.copy(namespace)
                            if all(type(key) is str for key in namespace):
                                failed_rows = dict.get(namespace, '_ROWS')
                                if type(failed_rows) is dict and len(failed_rows) <= 4096:
                                    for candidate in tuple(dict.values(dict.copy(failed_rows))):
                                        if type(candidate) is dict and len(candidate) <= 128:
                                            candidate = dict.copy(candidate)
                                            if (all(type(key) is str for key in candidate)
                                                    and dict.get(candidate, 'prior') is outcome
                                                    and dict.get(candidate, 'config') is config):
                                                failed_row_matches = min(2, failed_row_matches + 1)
                    # Hex occurrence leaves and closed enums avoid arbitrary
                    # serializers/str/repr/property getters or prompt leakage.
                    record = ('ordinary-resolver-refusal-v1 '
                        + '{"file_utf8_hex":"' + occurrence_file
                        + '","function_utf8_hex":"' + occurrence_function
                        + '","line":' + str(occurrence_line)
                        + ',"status":"' + observed_status + '","stage":"' + observed_stage
                        + '","material_present":' + ('true' if material_present else 'false')
                        + ',"ticket_outcome_same":' + ('true' if ticket_outcome_same else 'false')
                        + ',"native_same":' + ('true' if native_same else 'false')
                        + ',"material_witness":"' + material_witness
                        + '","failed_row_identity_matches_unvalidated":' + str(failed_row_matches)
                        + ',"material_current":null,"validators_reinvoked":false}\n').encode('ascii')
                    if len(record) <= 4096:
                        diagnostic_write(2, record)
                except BaseException:
                    pass  # Preserve original refusal and traceback on any diagnostic failure.
                raise
            dependency=_prior_commit_dependency(ticket)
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
            if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('begin_original_binary_postloop', 'original_binary_postloop_snapshot', 'retire_original_binary_postloop')):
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
            if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('begin_original_binary_postloop',)):
                raise ValueError('original_binary_endpoint_definition_changed')
            binary=((_binary_call_args:=(outcome,ticket,committed,dependency)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','begin_original_binary_postloop') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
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
            if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('original_binary_postloop_snapshot',)):
                raise ValueError('original_binary_endpoint_definition_changed')
            before=(((_binary_call_args:=(binary,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','original_binary_postloop_snapshot') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4] if binary is not None else g._copy_outcome(outcome))
            originals.append((outcome,before,g._material(outcome),ticket,committed,dependency,binary))
        if original.__code__ is not original_code:
            raise ValueError('ordinary G original gate processor changed')
        answer = original(result, config, *args, **kwargs)
        if original.__code__ is not original_code:
            raise ValueError('ordinary G gate processor changed during return')
        for retained_outcome,historical in retained:
            binding=g._CALLER_PANEL_LOOKUP_BINDING
            if not g._original_scalar_function_binding_current(binding,None):
                raise ValueError('original_caller_retained_reader_changed')
            current=binding[2]('original_caller_retained_DATA_snapshot')(result,config,retained_outcome)
            if current is None:
                history_getter=g._CALLEE_LOOKUP_BINDING
                if (history_getter is not g._CALLEE_ORIGINAL_BINDING
                        or not g._original_scalar_function_binding_current(history_getter,None)):
                    raise ValueError('original_callee_history_lookup_changed')
                history_endpoint=history_getter[2]('original_callee_historical_DATA_snapshot')
                if (type(history_endpoint) is not tuple or len(history_endpoint)!=8
                        or type(history_endpoint[0]) is not dict
                        or not frozenset(map(id,map(type,dict.keys(history_endpoint[0])))).issubset((id(str),))
                        or dict.get(history_endpoint[0],'original_callee_historical_DATA_snapshot') is not history_endpoint[2]
                        or type(history_endpoint[2]) is not type(history_getter[2])
                        or history_endpoint[2].__code__ is not history_endpoint[3]
                        or history_endpoint[2].__globals__ is not history_endpoint[0]
                        or history_endpoint[2].__defaults__ is not None
                        or history_endpoint[2].__kwdefaults__ is not None):
                    raise ValueError('original_callee_history_endpoint_changed')
                current = history_endpoint[2](result,config,retained_outcome)
            if current is None:
                if (scalar_history.__code__ is not scalar_history_code
                        or scalar_history.__globals__ is not scalar_history_globals
                        or scalar_history.__defaults__ is not None
                        or scalar_history.__kwdefaults__ is not None
                        or scalar_history.__closure__ is not None
                        or dict.get(scalar_history_globals,'_original_scalar_refusal_snapshot') is not scalar_history):
                    raise ValueError('ordinary_scalar_history_reader_definition_changed')
                current=scalar_history(result,config,retained_outcome,scalar_history_readers)
            if current is None or g._g_builtin_pin(current)!=g._g_builtin_pin(historical):
                raise ValueError('original_caller_retained_result_changed_during_finalization')
        for original_outcome, before, material, ticket, committed, dependency, binary in originals:
            occurrence = (before.file, before.function, before.line)
            matches = [(index, value) for index, value in enumerate(result.outcomes) if (value.file, value.function, value.line) == occurrence]
            if len(matches) != 1:
                raise ValueError('ordinary G ambiguous correction occurrence')
            index, after = matches[0]
            if after is original_outcome and g._same_material(after, material):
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
                if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('retire_original_binary_postloop',)):
                    raise ValueError('original_binary_endpoint_definition_changed')
                ((_binary_call_args:=(binary,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','retire_original_binary_postloop') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
                continue
            result.outcomes[index] = _install_original_postprocessing(before, after, ticket, committed, dependency,binary=binary)
        return answer
    _POSTPROCESSOR_CODE = run.__code__
    return run
@dataclass(frozen=True,eq=False,slots=True,weakref_slot=True)
class _ChildDeclaration:
    generation: object
    owner: object
    receipt: object
    origin: object
    metadata: tuple
    store: object
    client_layout: object
    _pin: object = None

_DECLARATIONS={}  # type: dict[int, tuple[ref[object], ref[object], tuple[object, ...], tuple[object, ...] | None]]


def _child_metadata(owner,origin):
    g=_g()
    left=g._read_g_fields(owner,_OWNER_METADATA_LAYOUT)
    # Exact-identity selection BEFORE any hash-based lookup: hashing an
    # unchecked class dispatches to its metaclass, so a foreign origin is
    # refused by identity alone, with no origin-controlled callbacks.
    kind=type(origin)
    if kind is _RootKnowledgeOrigin:
        origin_layout=_KNOWLEDGE_ORIGIN_METADATA_LAYOUT
    elif kind is _RootBinaryKnowledgeOrigin:
        origin_layout=_BINARY_ORIGIN_METADATA_LAYOUT
    else:
        raise ValueError('ordinary generation foreign origin record')
    right=g._read_g_fields(origin,origin_layout)
    occurrence=left['occurrence']
    if (type(occurrence) is not tuple or len(occurrence)!=3
            or any(type(part) is not str for part in occurrence[:2])
            or type(occurrence[2]) is not int or type(left['generation']) is not int
            or any(type(left[name]) is not str for name in ('pass_id','attempt_id'))
            or type(right['file']) is not str or type(right['function']) is not str
            or type(right['line_start']) is not int or type(right['pass_id']) is not str
            or left['pass_id']!=right['pass_id']
            or occurrence!=(right['file'],right['function'],right['line_start'])
            or left['primary_input_required'] is not True):
        raise ValueError('ordinary generation original child metadata shape')
    return (id(left['registry']),occurrence,left['generation'],left['pass_id'],left['attempt_id'],
            id(left['config']),id(left['target_root']),id(left['out_dir']),True,
            right['file'],right['function'],right['line_start'],right['pass_id'])


def begin_original_child_attempt(runtime,config,ctx,origin,attempt_id,owner,receipt):
    """Capture immutable real issuer metadata BEFORE physical SDK callbacks."""
    g=_g()
    if not g._caller(g._RUNTIME_REVIEW_CODE):
        raise ValueError('ordinary child declaration not original runtime')
    epoch=g._epoch()
    generation=None if epoch is None else g._g_read(epoch,'next_generation')
    if generation is None:
        return None
    if (_state(generation) is None or not _record_field(generation,'active')
            or _record_field(generation,'context') is not ctx
            or _record_field(generation,'declaration') is not None
            or owner is None or receipt is None):
        raise ValueError('ordinary child declaration phase unavailable')
    metadata=_child_metadata(owner,origin)
    from core.llm.client import LLMClient
    if type(receipt.client) is not LLMClient or receipt.client is not config.llm_budget_client:
        raise ValueError('ordinary child declaration requires original SDK')
    client_layout=g._capture_g_layout(LLMClient,('_attempt_reservation_store',))
    store=g._read_g_fields(receipt.client,client_layout)['_attempt_reservation_store']
    if not receipt.current(ctx) or _child_metadata(owner,origin)!=metadata:
        raise ValueError('ordinary child metadata changed before attempt')
    value=_new_record(_ChildDeclaration,generation,owner,receipt,origin,metadata,store,client_layout)
    binding=_new_record(_ScopedPin,(ref(generation),ref(owner),ref(receipt),ref(origin),metadata,ref(store),client_layout))
    _private_write(value,'_pin',binding)
    with _LOCK:
        _register(_DECLARATIONS,value,binding)
        _advance(generation,declaration=value)
    return value


def _child_declaration_current(value):
    if type(value) is not _ChildDeclaration:
        return False
    raw=_private_dict(value)
    with _LOCK:
        pointer=_lookup(_DECLARATIONS,value)
        binding=pointer() if pointer is not None else None
    if binding is not raw['_pin']:
        return False
    pin=_private_dict(binding)['values']
    g=_g()
    return (pin[0]() is raw['generation'] and pin[1]() is raw['owner']
        and pin[2]() is raw['receipt'] and pin[3]() is raw['origin']
        and pin[4] is raw['metadata'] and pin[5]() is raw['store']
        and pin[6] is raw['client_layout']
        and _child_metadata(raw['owner'],raw['origin'])==raw['metadata']
        and g._read_g_fields(raw['receipt'].client,raw['client_layout'])['_attempt_reservation_store'] is raw['store'])


_PRIVATE_TYPES = (_SealedData, _Generation, _ScopedPin, _GenerationPin, _Failure, _Projection, _Postprocessing,_ChildDeclaration)
_LAYOUTS = {kind: _g()._capture_g_layout(kind, tuple(kind.__dataclass_fields__)) for kind in _PRIVATE_TYPES}
from . import orchestrator as _root_orchestrator
from .assessment_publication import AssessmentOwner as _RootAssessmentOwner
from .knowledge_requests import KnowledgeOrigin as _RootKnowledgeOrigin
from .binary_review_scope import BinaryKnowledgeOrigin as _RootBinaryKnowledgeOrigin
_OWNER_METADATA_LAYOUT=_g()._capture_g_layout(_RootAssessmentOwner,tuple(_RootAssessmentOwner.__dataclass_fields__))
# The G-field read is exact-type; binary origins are a sibling dataclass, so
# each origin family keeps its own definition-epoch layout. _child_metadata
# selects between them by exact class identity (is-chain), never by hashing
# the unchecked class, so a foreign metaclass gets no callback.
_KNOWLEDGE_ORIGIN_METADATA_LAYOUT=_g()._capture_g_layout(
    _RootKnowledgeOrigin,tuple(_RootKnowledgeOrigin.__dataclass_fields__))
_BINARY_ORIGIN_METADATA_LAYOUT=_g()._capture_g_layout(
    _RootBinaryKnowledgeOrigin,tuple(_RootBinaryKnowledgeOrigin.__dataclass_fields__))
_root_replacement_type = vars(_root_orchestrator)['_InitialReviewReplacement']
_g()._LAYOUTS[_root_replacement_type] = _g()._capture_g_layout(_root_replacement_type, tuple(_root_replacement_type.__dataclass_fields__))
del _root_orchestrator, _root_replacement_type

def _private_dict(value):
    layout = _LAYOUTS.get(type(value))
    if layout is None:
        raise ValueError('ordinary generation foreign private record')
    return _g()._read_g_fields(value, layout)

def _record_field(value, name):
    if type(value) in _LAYOUTS:
        return dict.__getitem__(_private_dict(value), name)
    g = _g()
    if type(value) in g._LAYOUTS:
        return g._g_read(value, name)
    return object.__getattribute__(value, name)

def _private_write(value, name, item):
    _require_private_producer(_WRITE_CODES)
    from types import MemberDescriptorType
    layout = _LAYOUTS.get(type(value))
    if layout is None:
        raise ValueError('ordinary generation foreign write record')
    _g()._read_g_fields(value, layout)
    cls, names, mro, dictionary, slots, observed = layout
    if slots is None or name not in names:
        raise ValueError('ordinary generation unknown private slot write')
    MemberDescriptorType.__set__(slots[names.index(name)], value, item)
    _g()._read_g_fields(value, layout)

def _pin_proof(value):
    """Independent primitive issuance proof, never a strong object graph."""
    from weakref import ReferenceType
    nodes = 32768
    text = 1024 * 1024

    def walk(item, depth):
        nonlocal nodes, text
        nodes -= 1
        if nodes < 0 or depth > 80:
            raise ValueError('ordinary generation private pin bound')
        kind = type(item)
        if kind is _ScopedPin or kind is _GenerationPin:
            return ('private-pin', id(kind), tuple(((name, walk(child, depth + 1)) for name, child in _private_dict(item).items())))
        if kind is tuple:
            if len(item) > nodes:
                raise ValueError('ordinary generation private tuple bound')
            return ('tuple', tuple((walk(child, depth + 1) for child in item)))
        if kind is str:
            text -= len(item)
            if text < 0:
                raise ValueError('ordinary generation private text bound')
            return ('str', item)
        if kind is bool or item is None:
            return ('literal', item)
        if kind is int and item.bit_length() <= 256:
            return ('int', item)
        if kind is float and item == item and (item not in (float('inf'), -float('inf'))):
            return ('float', item)
        if kind is ReferenceType:
            return ('weak-identity', id(ReferenceType.__call__(item)))
        return ('opaque-identity', id(kind), id(item))
    return walk(value, 0)

def _register(registry, key, pin, *, expected_key=None):
    _require_private_producer(_REGISTER_CODES)
    identity = id(key)
    proof = _pin_proof(tuple(_private_dict(pin).items()))

    def gone(original):
        with _LOCK:
            old = registry.get(identity)
            if old is not None and old[0] is original:
                registry.pop(identity, None)
    keyproof = (_pin_proof(tuple(expected_key.items())) if expected_key is not None else
        _pin_proof(tuple(_private_dict(key).items())) if type(key) in _LAYOUTS else None)
    registry[identity] = (ref(key, gone), ref(pin), proof, keyproof)

def _lookup(registry, key):
    original = registry.get(id(key))
    if original is None or original[0]() is not key:
        return None
    if original[3] is not None and _pin_proof(tuple(_private_dict(key).items())) != original[3]:
        return None
    pin = original[1]()
    if pin is None or _pin_proof(tuple(_private_dict(pin).items())) != original[2]:
        return None
    return original[1]
_RESTORATIONS = {}  # type: dict[int, tuple[ref[object], ref[object], tuple[object, ...], tuple[object, ...] | None]]
_RESTORE_ACTIVE = __import__('contextvars').ContextVar('original_G_restoration', default=None)

def before_original_replacement(prior, ctx):
    """Seal an actually committed prior before this force-review replaces owner."""
    g = _g()
    if not g._caller(g._PROCESSOR_CODE):
        raise ValueError('ordinary replacement not original processor')
    epoch = g._epoch()
    if epoch is None or not _record_field(epoch, 'required') or prior is None:
        return None
    ticket = g._ticket(prior)
    if ticket is None:
        return None
    try:
        g.require_original_completion_or_publication(prior)
        sealed = _seal_current(epoch,ticket,prior)
    except Exception as old_current_error:
        if g._protected(old_current_error):
            raise
        # Stale historic DATA is not eligible for retention as a CURRENT
        # review. It also must not block a genuinely fresh source review.
        return None
    generation = _new_record(_Generation, epoch, sealed, ctx, 'replacement')
    from . import orchestrator
    owner = orchestrator._initial_review_replacement.get()
    if owner is None or owner.prior is not prior or owner.occurrence != _record_field(_record_field(ticket, 'receipt'), 'owner').occurrence:
        raise ValueError('ordinary replacement actual restoration owner unavailable')
    with _LOCK:
        _advance(generation)
        _g()._g_write(epoch, 'ticket', ticket)
        _g()._g_write(epoch, 'next_generation', generation)
        _g()._g_write(epoch, 'generation_history', (generation,))
        _g()._g_write(owner, '_ordinary_G_generation', generation)
        binding = _new_record(_ScopedPin, (ref(generation), ref(owner)))
        _g()._g_write(owner, '_ordinary_G_restoration_binding', binding)
        _register(_RESTORATIONS, owner, binding)
    return generation

def enroll_original_scalar_predecessor(epoch, prior, ctx):
    """Separately sealed scalar controller, before original owner replacement."""
    g = _g()
    if not g._caller(g._SCALAR_PRODUCERS[0]):
        raise ValueError('ordinary scalar predecessor not actual controller')
    ticket = g._ticket(prior)
    if (ticket is None or _record_field(ticket,'stage') != 'acknowledged'
            or g.require_original_completion_or_publication(prior) is None):
        raise ValueError('ordinary scalar predecessor actual ACK unavailable')
    sealed = _seal_current(epoch,ticket,prior)
    if _record_field(sealed,'commit_dependency') is None:
        raise ValueError('ordinary scalar predecessor durable dependency unavailable')
    generation = _new_record(_Generation, epoch, sealed, ctx, 'scalar-continuation')
    with _LOCK:
        _advance(generation)
        g._g_write(epoch,'ticket',ticket)
        g._g_write(epoch,'next_generation',generation)
        g._g_write(epoch,'generation_history',(generation,))
    return generation


def bind_original_scalar_handoff(generation, handoff):
    g=_g()
    if not g._caller(g._SCALAR_PRODUCERS[0]) or _state(generation) is None:
        raise ValueError('ordinary scalar handoff not original controller')
    if (_record_field(generation,'kind') != 'scalar-continuation'
            or _record_field(generation,'continuation') is not None):
        raise ValueError('ordinary scalar handoff already bound')
    with _LOCK:
        _advance(generation,continuation=handoff)


def project_original_scalar(generation, outcome):
    """Only original scalar publisher may seal its post-review projection."""
    g = _g()
    if not g._caller(g._SCALAR_PRODUCERS[1]):
        raise ValueError('ordinary scalar projection not actual publisher')
    epoch=g._epoch()
    if (_state(generation) is None or _record_field(generation,'epoch') is not epoch
            or _record_field(generation,'kind') != 'scalar-continuation'
            or _record_field(generation,'selected')
            or _record_field(generation,'failure') is not None):
        raise ValueError('ordinary scalar original generation changed')
    ticket=_record_field(generation,'successor')
    if (ticket is None or _record_field(epoch,'ticket') is not ticket
            or not g._native_physical(ticket)
            or not sealed_data_current(_record_field(generation,'predecessor'),physical=True)):
        raise ValueError('ordinary scalar current contributors unavailable')
    # The actual maintained merge/preserve policy has already produced outcome.
    # _join_source_scope replaces its review history with the actual contributor
    # union; the old signed descriptor stays only in predecessor_commit DATA.
    return _install_projection(generation,ticket,outcome,
        role='actual-original-scalar-continuation',expected=g._material(outcome))


_PANEL_REPLACEMENT_PRODUCERS = None


def seal_original_panel_replacement_producers(functions):
    global _PANEL_REPLACEMENT_PRODUCERS
    import sys
    from types import FunctionType
    module=sys.modules.get('core.audit.original_panel_handoff')
    frame=sys._getframe(1)
    if (_PANEL_REPLACEMENT_PRODUCERS is not None or module is None
            or frame.f_globals is not vars(module)
            or frame.f_code is not vars(module)['seal_original_panel_producers'].__code__
            or type(functions) is not tuple or len(functions)!=4
            or any(type(fn) is not FunctionType or fn.__globals__ is not vars(module) for fn in functions)):
        raise ValueError('ordinary forced panel producer enrollment unavailable')
    names=('begin_original_panel','original_panel_replacement_current',
           'bind_original_panel_outcome','original_panel_accounting_packet')
    if any(vars(module).get(name) is not fn for name,fn in zip(names,functions)):
        raise ValueError('ordinary forced panel original producers unavailable')
    _PANEL_REPLACEMENT_PRODUCERS=tuple(fn.__code__ for fn in functions)


def capture_original_panel_replacement(epoch,ctx):
    g=_g()
    if _PANEL_REPLACEMENT_PRODUCERS is None or not g._caller(_PANEL_REPLACEMENT_PRODUCERS[0]):
        raise ValueError('ordinary forced panel not original begin')
    prior=_record_field(epoch,'ticket')
    if prior is None:
        return None
    generation=_record_field(epoch,'next_generation')
    if (_state(generation) is None or _record_field(generation,'kind')!='replacement'
            or _record_field(generation,'epoch') is not epoch
            or _record_field(generation,'context') is not ctx
            or _record_field(generation,'active') is not True
            or _record_field(generation,'selected') is not False
            or _record_field(generation,'successor') is not None
            or _record_field(generation,'failure') is not None
            or _record_field(_record_field(generation,'predecessor'),'ticket') is not prior
            or _record_field(epoch,'gap').get('force_review') is not True
            or not sealed_data_current(_record_field(generation,'predecessor'),physical=True)):
        raise ValueError('ordinary forced panel predecessor unavailable')
    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING,_original_scalar_function_binding_current
    if (not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None)
            or not _PANEL_LOOKUP_BINDING[2]('original_panel_ticket')(prior)):
        raise ValueError('ordinary forced panel requires original panel predecessor')
    return generation


def original_panel_replacement_generation_current(generation,epoch,*,physical=False):
    g=_g()
    if (type(physical) is not bool or _PANEL_REPLACEMENT_PRODUCERS is None
            or not g._caller(_PANEL_REPLACEMENT_PRODUCERS[1])
            or _state(generation) is None or _record_field(generation,'epoch') is not epoch
            or _record_field(generation,'kind')!='replacement'
            or _record_field(epoch,'next_generation') is not generation
            or _record_field(generation,'failure') is not None):
        return False
    successor=_record_field(generation,'successor')
    if successor is None:
        if (_record_field(generation,'active') is not True
                or _record_field(generation,'selected') is not False
                or _record_field(epoch,'ticket') is not _record_field(_record_field(generation,'predecessor'),'ticket')):
            return False
    elif (_record_field(generation,'active') is not False
            or _record_field(generation,'selected') is not True
            or _record_field(successor,'generation_projection') is None
            or _record_field(_record_field(successor,'generation_projection'),'generation') is not generation):
        return False
    return sealed_data_current(_record_field(generation,'predecessor'),physical=physical)


def project_original_panel_replacement(generation,ticket,outcome):
    g=_g()
    if (_PANEL_REPLACEMENT_PRODUCERS is None or not g._caller(_PANEL_REPLACEMENT_PRODUCERS[2])
            or _state(generation) is None or _record_field(generation,'epoch') is not g._epoch()
            or _record_field(generation,'kind')!='replacement'
            or _record_field(generation,'successor') is not None
            or _record_field(generation,'selected') is not False
            or _record_field(generation,'failure') is not None
            or not sealed_data_current(_record_field(generation,'predecessor'),physical=True)
            or not g._native_physical(ticket)):
        raise ValueError('ordinary forced panel original aggregate unavailable')
    outgoing=_install_projection(generation,ticket,outcome,
        role='actual-original-forced-source-panel-replacement',expected=g._material(outcome))
    # Projection source reads finish while the original predispatch state is
    # still the predecessor. No IO/callback occurs between its selected state
    # and this original successor receipt publication.
    with _LOCK:
        _advance(generation,receipt=_record_field(ticket,'receipt'),successor=ticket)
    return outgoing



def original_panel_replacement_material(generation,ticket,outcome):
    """Original source-union output witness, before final processing material.

    The projection's issuance proof owns this immutable snapshot. Reading it
    never populates or relaxes the later `_Processing.material` contract.
    """
    g=_g()
    if (_PANEL_REPLACEMENT_PRODUCERS is None or not g._caller(_PANEL_REPLACEMENT_PRODUCERS[2])
            or _state(generation) is None or _record_field(generation,'successor') is not ticket
            or _record_field(generation,'selected') is not True
            or _record_field(generation,'failure') is not None):
        raise ValueError('ordinary forced panel material reader not original binder')
    with _LOCK:
        pointer=_lookup(_PROJECTIONS,ticket)
        record=pointer() if pointer is not None else None
    if (record is None or record is not _record_field(ticket,'generation_projection')
            or _record_field(record,'generation') is not generation):
        raise ValueError('ordinary forced panel original projection unavailable')
    generation_state=_state(generation)
    if generation_state is None:
        raise ValueError('ordinary forced panel material generation changed')
    record_fields=tuple(_private_dict(record).items())
    binding=_record_field(record,'_pin')
    values=_record_field(binding,'values') if type(binding) is _ScopedPin else None
    if (type(values) is not tuple or len(values)!=6
            or values[0]() is not generation or values[1]() is not ticket
            or type(values[4]) is not str or values[4]!='actual-original-forced-source-panel-replacement'
            or not projected_scope_current(ticket,outcome,physical=True)
            or not g._native_physical(ticket) or not g._same_material(outcome,values[5])):
        raise ValueError('ordinary forced panel projection material changed')
    # Recheck the original private pin after all physical/currentness delegates.
    with _LOCK:
        current=_lookup(_PROJECTIONS,ticket)
        if (current is None or current() is not record
                or _state(generation) is not generation_state
                or _record_field(generation,'successor') is not ticket
                or _record_field(generation,'selected') is not True
                or _record_field(generation,'failure') is not None
                or _record_field(ticket,'generation_projection') is not record
                or any(_record_field(record,name) is not original for name,original in record_fields)
                or _record_field(record,'_pin') is not binding
                or _record_field(binding,'values') is not values):
            raise ValueError('ordinary forced panel projection material custody changed')
    return values[5]


def original_panel_replacement_accounting(generation,ticket,fresh):
    g=_g()
    if (_PANEL_REPLACEMENT_PRODUCERS is None or not g._caller(_PANEL_REPLACEMENT_PRODUCERS[3])
            or _state(generation) is None or _record_field(generation,'successor') is not ticket
            or _record_field(generation,'selected') is not True
            or not sealed_data_current(_record_field(generation,'predecessor'),physical=True)):
        raise ValueError('ordinary forced panel invoice predecessor unavailable')
    prior=_record_field(_record_field(generation,'predecessor'),'billing')
    # The prior commit remains a dependency; only the two fresh invoices are
    # new spend. Do not replay its old invoice into the current wallet.
    contributors=[*_thaw_billing(prior[2]),*_thaw_billing(fresh[2])]
    ids=[]
    for contributor in contributors:
        for row in contributor['reported_attempts']:
            identity=row['attempt_id']
            if type(identity) is not str or identity in ids:
                raise ValueError('ordinary forced panel repeated invoice')
            ids.append(identity)
    return prior[0] and fresh[0],fresh[1],_freeze_billing(contributors)


def _called_by_original_restoration():
    import sys
    return sys._getframe(2).f_code is _RESTORE_PRODUCER_CODE

def _restoration_epoch():
    generation = _RESTORE_ACTIVE.get()
    return _record_field(generation, 'epoch') if _state(generation) is not None else None

def restore_original_failed_replacement(owner):
    """Actual outer restoration writes failed disposition, never fake old return."""
    g = _g()
    from . import orchestrator
    if not g._caller(orchestrator._original_G_restore_code()):
        raise ValueError('ordinary replacement restoration not original producer')
    with _LOCK:
        pointer = _lookup(_RESTORATIONS, owner)
        binding = pointer() if pointer is not None else None
        generation = _record_field(binding, 'values')[0]() if type(binding) is _ScopedPin else None
    if generation is None:
        return None
    if _state(generation) is None or _record_field(generation, 'failure') is None or owner.prior is not _record_field(_record_field(_record_field(generation, 'predecessor'), 'ticket'), 'outcome'):
        return None
    token = _RESTORE_ACTIVE.set(generation)
    try:
        outcome = retain_original_after_failed_generation(owner.prior)
        g.original_processing_return(outcome)
        gap = {'file': owner.occurrence[0], 'name': owner.occurrence[1], 'line_start': owner.occurrence[2], 'line_end': _record_field(_record_field(_record_field(generation, 'predecessor'), 'ticket'), 'epoch').gap.get('line_end')}
        acknowledgement = orchestrator._commit_outcome(_record_field(_record_field(generation, 'epoch'), 'config'), outcome, gap)
        if acknowledgement is None or not g.original_live_acknowledged(outcome, acknowledgement, gap):
            raise ValueError('ordinary replacement restoration durable ACK unavailable')
        return (outcome, acknowledgement, gap)
    finally:
        _RESTORE_ACTIVE.reset(token)


def _install_original_panel_retry(before, aborted):
    """A fresh zero-new-spend G dependency inside the original live publisher."""
    g=_g()
    binding=g._PANEL_PUBLICATION_LOOKUP_BINDING
    if not g._original_scalar_function_binding_current(binding,None):
        raise ValueError('original_panel_publication_lookup_changed')
    predecessor,committed,dependency,root=binding[2]('require_original_retry')(aborted,before)
    epoch=_record_field(predecessor,'epoch')
    if (g._epoch() is not epoch or _record_field(epoch,'active') is not True
            or not g._native_physical(predecessor)
            or not _commit_dependency_current(dependency,root)):
        raise ValueError('original_panel_retry_predecessor_unavailable')
    value=g._copy_outcome(before)
    from core.coverage.ordinary_commit import KEY
    history=dict(value.review_result.get('review_claims') or {})
    history.pop(KEY,None)
    value.review_result={**value.review_result,'review_claims':history}
    record=_new_record(_Postprocessing,epoch,predecessor,committed,value,
        value.review_input_scope,dependency,g._g_builtin_pin(dependency))
    ticket=g._new_private(g._Processing,epoch,_record_field(predecessor,'receipt'),
        _record_field(predecessor,'native'),_record_field(predecessor,'evidence'),value,value,
        postprocessing=record)
    pin=_new_record(_ScopedPin,(ref(ticket),ref(predecessor),ref(committed),
        _optional_scope_pointer(_record_field(record,'scope')),dependency,
        _record_field(record,'dependency_pin'),('original-panel-publication-retry',ref(aborted))))
    _private_write(record,'_pin',pin)
    with _LOCK:
        _register(_POSTPROCESSING,ticket,record)
        _register_postprocessing_issuance(ticket,record,pin,'retry')
        g._set_ticket(ticket)
        g._bind_derived(value,ticket)
        g._g_write(epoch,'ticket',ticket)
    g.original_processing_return(value)
    return value

def _require_private_producer(allowed):
    import sys
    if sys._getframe(2).f_code not in allowed:
        raise ValueError('ordinary generation private enrollment not original producer')
_RESTORE_PRODUCER_CODE=restore_original_failed_replacement.__code__
_MERGE_OUTPUT_CODES=(project_original_panel_replacement.__code__,merge_original_generation.__code__,retain_original_after_clean_check.__code__,project_original_scalar.__code__)  # type: tuple[object, ...]
_ADVANCE_CODES = (mark_original_scalar_refusal.__code__,project_original_panel_replacement.__code__,bind_original_scalar_handoff.__code__,enroll_original_scalar_predecessor.__code__,before_original_generation.__code__, bind_original_child.__code__, record_original_child_failure.__code__, _failure_disposition_data.__code__, _install_projection.__code__, retain_original_after_failed_generation.__code__, before_original_replacement.__code__,begin_original_child_attempt.__code__)  # type: tuple[object, ...]
_WRITE_CODES = (_advance.__code__, _seal_current.__code__, record_original_child_failure.__code__, _install_projection.__code__, before_original_replacement.__code__, _install_original_postprocessing.__code__,_install_original_panel_retry.__code__,begin_original_child_attempt.__code__)
_REGISTER_CODES = (_advance.__code__, _seal_current.__code__, record_original_child_failure.__code__, _install_projection.__code__, before_original_replacement.__code__, _install_original_postprocessing.__code__,_install_original_panel_retry.__code__,begin_original_child_attempt.__code__)

def _generation_producer_getter():
    original = (_install_projection, retain_original_after_failed_generation, restore_original_failed_replacement, _install_original_postprocessing,_install_original_panel_retry)
    codes = tuple((function.__code__ for function in original))
    namespace = globals()
    names = tuple((function.__name__ for function in original))

    def selected():
        if any((namespace.get(name) is not function or function.__code__ is not code for name, function, code in zip(names, original, codes))):
            raise ValueError('ordinary generation original producer binding changed')
        return original
    return selected
_original_generation_producers = _generation_producer_getter()
del _generation_producer_getter

def disposition_predecessor(ticket):
    record = _record_field(ticket, 'postprocessing')
    if record is not None:
        if not postprocessing_current(ticket, physical=False):
            raise ValueError('ordinary G correction predecessor changed')
        return _record_field(record, 'dependency')
    failure = _record_field(ticket, 'failure')
    if failure is not None:
        return _record_field(_record_field(_record_field(failure, 'generation'), 'predecessor'), 'commit_dependency')
    projection=_record_field(ticket,'generation_projection')
    if projection is not None:
        return _record_field(_record_field(_record_field(projection,'generation'),'predecessor'),'commit_dependency')
    return None
from dataclasses import MISSING as _REQUIRED
_RECORD_DEFAULTS={kind:tuple(field.default for field in kind.__dataclass_fields__.values())
                  for kind in _PRIVATE_TYPES}


def _new_record(kind,*args,**kwargs):
    layout=_LAYOUTS.get(kind)
    if layout is None:
        raise ValueError('ordinary generation foreign constructor')
    names=layout[1]
    defaults=_RECORD_DEFAULTS[kind]
    if len(args)>len(names) or any(type(name) is not str or name not in names for name in kwargs):
        raise ValueError('ordinary generation closed constructor arguments')
    values={}
    for index,name in enumerate(names):
        if index<len(args):
            if name in kwargs:raise ValueError('ordinary generation duplicate constructor argument')
            values[name]=args[index]
        elif name in kwargs:values[name]=kwargs[name]
        elif defaults[index] is not _REQUIRED:values[name]=defaults[index]
        else:raise ValueError('ordinary generation missing constructor argument')
    return _g()._construct_g_record(layout,values)


def original_processing_epoch():
    g=_g()
    if not g._caller(g.original_processing_return.__code__):
        raise ValueError('ordinary generation processing context not original return')
    value=_restoration_epoch()
    return value if value is not None else _postprocessing_epoch()


from .ordinary_primary_publication import register_original_generation_producers as _register_G_producers
_register_G_producers()
del _register_G_producers

_REASONED_RESOLVER_CODE = None


from .binary_endpoint_registry import seal_endpoints as seal_endpoints
_ORIGINAL_BINARY_ENDPOINT_BINDINGS=_seal_binary_endpoint_catalog(('_commit_dependency_current', '_record_field'))


def enroll_original_caller_panel_predecessor(epoch, prior, ctx):
    """Separately sealed caller_panel controller, before original owner replacement."""
    g = _g()
    if not g._caller(g._CALLER_PANEL_PRODUCERS[0]):
        raise ValueError('ordinary caller_panel predecessor not actual controller')
    ticket = g._ticket(prior)
    if (ticket is None or _record_field(ticket,'stage') != 'acknowledged'
            or g.require_original_completion_or_publication(prior) is None):
        raise ValueError('ordinary caller_panel predecessor actual ACK unavailable')
    sealed = _seal_current(epoch,ticket,prior)
    if _record_field(sealed,'commit_dependency') is None:
        raise ValueError('ordinary caller_panel predecessor durable dependency unavailable')
    binding=g._CALLER_PANEL_LOOKUP_BINDING
    if not g._original_scalar_function_binding_current(binding,None):
        raise ValueError('original_context_panel_lookup_changed')
    # This is the actual registered prepare frame, not caller-supplied role DATA.
    import sys
    frame=sys._getframe(1)
    reservation=frame.f_locals['reservation']
    from .original_study_panel_continuation import packet_family
    namespace=frame.f_globals
    reader=g._CALLER_PANEL_READER_BINDING
    if (type(reader) is not tuple or len(reader)!=6 or namespace is not reader[0]
            or not g._original_scalar_function_binding_current(reader,None)):
        raise ValueError('original_context_panel_producer_namespace_changed')
    policies=dict.get(namespace,'_STUDY_POLICY_BINDINGS')
    if (type(policies) is not tuple or len(policies)!=4
            or not g._original_scalar_function_binding_current(policies[0],None)
            or policies[0][2] is not packet_family):
        raise ValueError('original_study_panel_policy_binding_changed')
    kind=policies[0][2](reservation.packet)
    if kind not in ('caller-panel-continuation','study-panel-continuation'):
        raise ValueError('original_context_panel_packet_role_unavailable')
    generation = _new_record(_Generation, epoch, sealed, ctx, kind)
    with _LOCK:
        _advance(generation)
        g._g_write(epoch,'ticket',ticket)
        g._g_write(epoch,'next_generation',generation)
        g._g_write(epoch,'generation_history',(generation,))
    return generation


def bind_original_caller_panel_handoff(generation, handoff):
    g=_g()
    if not g._caller(g._CALLER_PANEL_PRODUCERS[0]) or _state(generation) is None:
        raise ValueError('ordinary caller_panel handoff not original controller')
    if (_record_field(generation,'kind') not in ('caller-panel-continuation','study-panel-continuation')
            or _record_field(generation,'continuation') is not None):
        raise ValueError('ordinary caller_panel handoff already bound')
    with _LOCK:
        _advance(generation,continuation=handoff)


def project_original_caller_panel(generation, outcome):
    """Only original caller_panel publisher may seal its post-review projection."""
    g = _g()
    if not g._caller(g._CALLER_PANEL_PRODUCERS[1]):
        raise ValueError('ordinary caller_panel projection not actual publisher')
    epoch=g._epoch()
    if (_state(generation) is None or _record_field(generation,'epoch') is not epoch
            or _record_field(generation,'kind') not in ('caller-panel-continuation','study-panel-continuation')
            or _record_field(generation,'selected')
            or _record_field(generation,'failure') is not None):
        raise ValueError('ordinary caller_panel original generation changed')
    ticket=_record_field(generation,'successor')
    if (ticket is None or _record_field(epoch,'ticket') is not ticket
            or not g._native_physical(ticket)
            or not sealed_data_current(_record_field(generation,'predecessor'),physical=True)):
        raise ValueError('ordinary caller_panel current contributors unavailable')
    # The actual maintained merge/preserve policy has already produced outcome.
    # _join_source_scope replaces its review history with the actual contributor
    # union; the old signed descriptor stays only in predecessor_commit DATA.
    return _install_projection(generation,ticket,outcome,
        role=('actual-original-study-panel-continuation' if _record_field(generation,'kind')=='study-panel-continuation'
              else 'actual-original-caller-panel-continuation'),expected=g._material(outcome))


def bind_original_caller_panel_aggregate(generation,ticket):
    g=_g()
    if (not g._caller(g._CALLER_PANEL_AGGREGATE_PRODUCER)
            or _state(generation) is None
            or _record_field(generation,'kind') not in ('caller-panel-continuation','study-panel-continuation')
            or _record_field(generation,'epoch') is not g._epoch()
            or _record_field(generation,'successor') is not None
            or not _record_field(generation,'active')
            or _record_field(generation,'failure') is not None
            or not g._native_physical(ticket)
            or not sealed_data_current(_record_field(generation,'predecessor'),physical=True)):
        raise ValueError('original_caller_panel_aggregate_source_changed')
    with _LOCK:
        _advance(generation,receipt=_record_field(ticket,'receipt'),successor=ticket)


_MERGE_OUTPUT_CODES = (*_MERGE_OUTPUT_CODES, project_original_caller_panel.__code__)

_ADVANCE_CODES=(*_ADVANCE_CODES,enroll_original_caller_panel_predecessor.__code__,bind_original_caller_panel_handoff.__code__,bind_original_caller_panel_aggregate.__code__)


def enroll_original_callee_predecessor(epoch, prior, ctx):
    """Separately sealed callee controller, before original owner replacement."""
    g = _g()
    if not g._caller(g._CALLEE_PRODUCERS[0]):
        raise ValueError('ordinary callee predecessor not actual controller')
    ticket = g._ticket(prior)
    if (ticket is None or _record_field(ticket,'stage') != 'acknowledged'
            or g.require_original_completion_or_publication(prior) is None):
        raise ValueError('ordinary callee predecessor actual ACK unavailable')
    sealed = _seal_current(epoch,ticket,prior)
    if _record_field(sealed,'commit_dependency') is None:
        raise ValueError('ordinary callee predecessor durable dependency unavailable')
    generation = _new_record(_Generation, epoch, sealed, ctx,
        'binary-callee-continuation' if (type(_record_field(sealed,'source')[0]) is str and _record_field(sealed,'source')[0]=='original-binary-source-v1') else 'callee-continuation')
    with _LOCK:
        _advance(generation)
        g._g_write(epoch,'ticket',ticket)
        g._g_write(epoch,'next_generation',generation)
        g._g_write(epoch,'generation_history',(generation,))
    return generation


def bind_original_callee_handoff(generation, handoff):
    g=_g()
    if not g._caller(g._CALLEE_PRODUCERS[0]) or _state(generation) is None:
        raise ValueError('ordinary callee handoff not original controller')
    if (_record_field(generation,'kind') not in ('callee-continuation','binary-callee-continuation')
            or _record_field(generation,'continuation') is not None):
        raise ValueError('ordinary callee handoff already bound')
    with _LOCK:
        _advance(generation,continuation=handoff)


def project_original_callee(generation, outcome):
    """Only original callee publisher may seal its post-review projection."""
    g = _g()
    if not g._caller(g._CALLEE_PRODUCERS[1]):
        raise ValueError('ordinary callee projection not actual publisher')
    epoch=g._epoch()
    if (_state(generation) is None or _record_field(generation,'epoch') is not epoch
            or _record_field(generation,'kind') not in ('callee-continuation','binary-callee-continuation')
            or _record_field(generation,'selected')
            or _record_field(generation,'failure') is not None):
        raise ValueError('ordinary callee original generation changed')
    ticket=_record_field(generation,'successor')
    if (ticket is None or _record_field(epoch,'ticket') is not ticket
            or not g._native_physical(ticket)
            or not sealed_data_current(_record_field(generation,'predecessor'),physical=True)):
        raise ValueError('ordinary callee current contributors unavailable')
    # The actual maintained merge/preserve policy has already produced outcome.
    # _join_source_scope replaces its review history with the actual contributor
    # union; the old signed descriptor stays only in predecessor_commit DATA.
    return _install_projection(generation,ticket,outcome,
        role=('actual-original-binary-callee-continuation' if _record_field(generation,'kind')=='binary-callee-continuation'
            else 'actual-original-callee-continuation'),expected=g._material(outcome))

_MERGE_OUTPUT_CODES=(*_MERGE_OUTPUT_CODES,project_original_callee.__code__)
_ADVANCE_CODES=(*_ADVANCE_CODES,enroll_original_callee_predecessor.__code__,bind_original_callee_handoff.__code__)


def install_original_differential_postprocessing(proof):
    """One distinct original synchronous differential successor, never late work."""
    from .original_differential_ownership import (
        require_original_differential_publisher, original_differential_promotion_current)
    require_original_differential_publisher(proof)
    if not original_differential_promotion_current(proof, None, physical=True):
        raise ValueError('differential_original_postprocessing_unavailable')
    g = _g()
    before, after = proof.before, proof.after
    predecessor = g._ticket(before)
    committed = g.require_original_completion_or_publication(before)
    dependency = _prior_commit_dependency(predecessor)
    if not original_differential_promotion_current(proof, None, physical=True):
        raise ValueError('differential_postprocessing_changed_after_dependency')
    value = _install_original_postprocessing(before, after, predecessor, committed, dependency,
                                            differential=proof)
    record = _record_field(g._ticket(value), 'postprocessing')
    token = _POST_ACTIVE.set(record)
    try:
        from .collector import append_journal_for_outcome
        family = proof.family
        entry = append_journal_for_outcome(out_dir=family.config.out_dir,
            target_path=family.config.target_path,
            run_id=g._g_read(g._g_read(proof.sources[0].acknowledgement,'entry'),'run_id'),
            outcome=value,
            source_roots=proof.scope.roots(),
            gap={'line_start': before.line, 'line_end': family.members[0].origin.line_end,
                 'strategies': ['differential-execution']},
            checked_by=['differential:metamorphic' if proof.stamp == 'differential:relation-violation'
                        else 'differential:family'])
        if entry is None:
            raise ValueError('differential_signed_successor_not_acknowledged')
        g.require_original_completion_or_publication(value)
        return value
    finally:
        _POST_ACTIVE.reset(token)


_DIFFERENTIAL_POSTPROCESSOR_CODE = install_original_differential_postprocessing.__code__
