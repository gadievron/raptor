"""Original live advisory ACK; retained JSON is DATA, never this capability.

The original Flow dispatcher supplies the sole capture boundary. The original
retention function supplies the sole write/readback/final-CAS boundary. Neither
an equal observation nor three signed files can enroll an ACK independently.
"""
from dataclasses import fields
from threading import Event, RLock
from weakref import ref, WeakKeyDictionary
from types import FunctionType, ModuleType, GetSetDescriptorType
from .assessment_publication import _RUN_OWNER_LOCK
import os
import stat
import sys
from math import isfinite as _FINITE

from core.coverage.ordinary_commit import (
    _capture_g_layout, _read_g_fields, _g_builtin_pin,
)

_LOCK = RLock()
_FLOW = None
_DISPATCH = None
_RETAIN = None
_LAYOUTS = {}  # type: dict[type[object], tuple[object, ...]]
_CAPTURED = {}  # type: dict[int, tuple[object, ...]]
_HANDLES = {}  # type: dict[int, tuple[object, ...]]
_ACKS = {}  # type: dict[int, tuple[object, ...]]
_COMMITTED = {}  # type: dict[int, tuple[ref[object], OriginalFlowAdvisoryAck]]
_REPORT = None
_SOURCE_MAPS = ()
_FLOW_TYPE = None
_EVENT_LAYOUT = _capture_g_layout(Event, ("_flag",))
_RLOCK_TYPE = type(RLock())
_WEAK_DICT = type.__getattribute__(WeakKeyDictionary, "__dict__").get("__dict__")
if type(_WEAK_DICT) is not GetSetDescriptorType:
    raise ValueError("original_flow_publication_weak_storage_layout")
_LIMIT = 512 * 1024


class _Publication:
    __slots__ = ('__weakref__',)


class OriginalFlowAdvisoryAck:
    """Private original capability, advisory only and live-selection scoped."""
    __slots__ = ('__weakref__',)


_HANDLE_LAYOUT = _capture_g_layout(_Publication, ())
_ACK_LAYOUT = _capture_g_layout(OriginalFlowAdvisoryAck, ())


def bind_original_flow_publication(module):
    """Definition-epoch binder invoked once by the original Flow module."""
    global _FLOW, _DISPATCH, _RETAIN, _REPORT, _SOURCE_MAPS, _FLOW_TYPE
    if (_FLOW is not None or type(module) is not ModuleType
            or module.__name__ != 'core.audit.original_flow_members'
            or sys.modules.get(module.__name__) is not module
            or any(type(function) is not FunctionType or function.__globals__ is not vars(module)
                   for function in (module.dispatch_original_flow, module.retain_original_flow_observation))):
        raise ValueError('original_flow_publication_definition_epoch')
    _FLOW = module
    _FLOW_TYPE = module._OriginalFlow
    _DISPATCH = module.dispatch_original_flow.__code__
    _RETAIN = module.retain_original_flow_observation.__code__
    _REPORT = module._original_flow_report_data
    _SOURCE_MAPS = (module._ISSUED,module._SCOPES,module._OBSERVERS,module._PROMPTS,
                    module._RETURNS,module._NATIVE_RETURNS,module._COUNTER_RECEIPTS)
    pairs = ((module._FlowScope, tuple(field.name for field in fields(module._FlowScope))),
        (module._OriginalFlow, ('runtime','config','client','store','checklist',
        'trace','members','steps','keys','work_id','closed','scope','observer','prompt','returned')),
        (module._FlowMember, tuple(field.name for field in fields(module._FlowMember))),
        (module._OriginalFlowNativeReturn, tuple(field.name for field in fields(module._OriginalFlowNativeReturn))),
        (module.OriginalFlowObservation, tuple(field.name for field in fields(module.OriginalFlowObservation))))
    from core.llm.providers import StructuredResponse
    from .knowledge_calls import _Scope
    pairs = (*pairs, (StructuredResponse, tuple(field.name for field in fields(StructuredResponse))),
        (_Scope, ("admit","closed","work_id","beneficiaries","validity",
            "on_unobserved_attempts","_invocation_id","attempt_observer_factory","preparation_validity")))
    from .knowledge_runtime import AuditKnowledgeRuntime
    from .orchestrator import OrchestratorConfig
    from .assessment_publication import AssessmentOwner, AssessmentOwners
    from .review_input_scope import CapturedReviewInput
    from .refutation_source import SourceIdentity
    from .knowledge_resume_event_storage import Cursor
    pairs = (*pairs,
        (Cursor, tuple(field.name for field in fields(Cursor))),
        (AuditKnowledgeRuntime, ('_closed','_accounting_config','_assessment_owners',
            '_foundation_namespace','_unknown_calls','_lock')),
        (OrchestratorConfig, ('target_path','out_dir','llm_budget_client','_assessment_publication_owners')),
        (AssessmentOwners, ('active','current','primary_publications','lock')),
        (AssessmentOwner, tuple(field.name for field in fields(AssessmentOwner))),
        (CapturedReviewInput, tuple(field.name for field in fields(CapturedReviewInput))),
        (SourceIdentity, tuple(field.name for field in fields(SourceIdentity))))
    for cls, names in pairs:
        _LAYOUTS[cls] = _capture_g_layout(cls, names)


def _read(value):
    layout = _LAYOUTS.get(type(value))
    if layout is None:
        raise ValueError('original_flow_publication_foreign_layout')
    return _read_g_fields(value, layout)


def _layout_read(value, layout):
    return _read_g_fields(value, layout)


def _primitive_pin(value):
    """Bounded original Flow-sized builtin DATA, no conversion callbacks."""
    remaining = [16384, 1024 * 1024]
    def visit(item, depth):
        remaining[0] -= 1
        if remaining[0] < 0 or depth > 16:
            raise ValueError('original_flow_publication_data_bound')
        kind = type(item)
        if item is None or kind is bool:
            return (kind, item)
        if kind is int:
            if not -2**256 < item < 2**256:
                raise ValueError('original_flow_publication_integer_bound')
            return (int, item)
        if kind is float:
            if not _FINITE(item):
                raise ValueError('original_flow_publication_nonfinite')
            return (float, item)
        if kind is str:
            remaining[1] -= len(item)
            if len(item) > 512 * 1024 or remaining[1] < 0:
                raise ValueError('original_flow_publication_text_bound')
            return (str, item)
        if kind in (tuple, list):
            length = len(item)
            if length > 4096:
                raise ValueError('original_flow_publication_sequence_bound')
            copied = tuple(item)
            if len(copied) != length:
                raise ValueError('original_flow_publication_sequence_changed')
            return (kind, tuple(visit(child, depth + 1) for child in copied))
        if kind is dict:
            length = len(item)
            if length > 4096:
                raise ValueError('original_flow_publication_mapping_bound')
            copied = tuple(dict.items(item))
            if len(copied) != length or any(type(key) is not str for key,_ in copied):
                raise ValueError('original_flow_publication_mapping_keys')
            return (dict, tuple((visit(key, depth + 1), visit(child, depth + 1))
                                for key,child in copied))
        raise ValueError('original_flow_publication_foreign_data')
    return visit(value, 0)


def _source_context(context):
    if type(context) is not dict or len(context) > 512 or not frozenset(map(id,map(type,dict.keys(context)))).issubset((id(str),)):
        raise ValueError('original_flow_publication_context_shape')
    names = ('file','function','line_start','source','language')
    return _primitive_pin(tuple(dict.get(context,name) for name in names))


def _header(raw, primitives=()):
    return tuple((name, _primitive_pin(value) if name in primitives else id(value))
                 for name, value in raw.items())


def _event_is_set(value):
    flag = _read_g_fields(value, _EVENT_LAYOUT)["_flag"]
    if type(flag) is not bool:
        raise ValueError("original_flow_publication_event_flag")
    return flag


def _state_pin(flow, observation, pin, native):
    """Closed primitive material; no IO/hash/serialization/property callbacks."""
    fr, nr, ob = _read(flow), _read(native), _read(observation)
    member_rows = []
    for member in fr['members']:
        mr = _read(member)
        member_rows.append((_header(mr, ('key','owner_generation','material')),
                            _source_context(mr['context'])))
    return (_header(fr, ('work_id','steps','keys')), _header(nr, ('snapshot','cost','model','provider')),
            _primitive_pin(nr['result']), _primitive_pin(_read(nr['native'])),
            _header(ob, tuple(ob)), tuple(member_rows),
            _primitive_pin(fr['checklist']), _primitive_pin(fr['trace']), _primitive_pin(fr['prompt']),
            _header(_read(fr['scope']), ('work_id','beneficiaries','_invocation_id')))


def _original_map_get(mapping, flow):
    # Read original WeakKeyDictionary storage through its retained C layout.
    # No caller-overridable get/hash/eq method can run in the owner CAS.
    if not any(mapping is original for original in _SOURCE_MAPS):
        raise ValueError('original_flow_publication_source_map_replaced')
    if (type(mapping) is not WeakKeyDictionary
            or type.__getattribute__(WeakKeyDictionary, '__dict__').get('__dict__') is not _WEAK_DICT):
        raise ValueError('original_flow_publication_weak_storage_changed')
    instance = GetSetDescriptorType.__get__(_WEAK_DICT, mapping, WeakKeyDictionary)
    if type(instance) is not dict or len(instance) > 64 or not frozenset(map(id,map(type,dict.keys(instance)))).issubset((id(str),)):
        raise ValueError('original_flow_publication_weak_storage_keys')
    raw = dict.get(instance, 'data')
    if type(raw) is not dict or len(raw) > 4096:
        raise ValueError('original_flow_publication_source_map_bound')
    keys = tuple(dict.keys(raw))
    if any(type(key) is not ref or (key() is not None and type(key()) is not _FLOW_TYPE)
           for key in keys):
        raise ValueError('original_flow_publication_source_map_keys')
    # _read(flow) has already validated original class eq/hash descriptors.
    return dict.get(raw, ref(flow))


def _capture_maps(flow):
    with _FLOW._LOCK:
        values = (_original_map_get(_FLOW._SCOPES, flow), _original_map_get(_FLOW._OBSERVERS, flow),
                  _original_map_get(_FLOW._PROMPTS, flow), _original_map_get(_FLOW._COUNTER_RECEIPTS, flow))
    bound, observer, prompt, receipts = values
    if bound is None or observer is None or prompt is None or type(receipts) is not tuple or not receipts:
        raise ValueError('original_flow_publication_missing_original_custody')
    br = _read(bound)
    callbacks = br['callbacks']
    if type(callbacks) is not tuple or len(callbacks) != 5:
        raise ValueError('original_flow_publication_callback_shape')
    return values, (_header(br, ('invocation_id','beneficiaries')),
                    tuple(id(callback) for callback in callbacks),
                    tuple(_primitive_pin(_read(receipt)) for receipt in receipts))


def _maps_current(flow, captured):
    values, material = _capture_maps(flow)
    return (all(current is original for current,original in zip(values,captured[0]))
            and material == captured[1])


def capture_original_flow_dispatch(flow, observation):
    """Sole original, pre-return capture; cannot enroll a detached DTO."""
    caller = sys._getframe(1)
    if (caller.f_code is not _DISPATCH or caller.f_globals is not vars(_FLOW)
            or caller.f_locals.get('flow') is not flow
            or caller.f_locals.get('result') is not observation):
        raise ValueError('original_flow_publication_not_original_dispatch')
    fr = _read(flow)
    with _FLOW._LOCK:
        pin = _original_map_get(_FLOW._ISSUED, flow)
        native = _original_map_get(_FLOW._NATIVE_RETURNS, flow)
        returned = _original_map_get(_FLOW._RETURNS, flow)
    if (pin is None or native is None or returned is not fr['returned']
            or returned[1] is not observation or returned[0] is not _read(native)['native']
            or _FLOW._issued_flow_current(fr['runtime'], flow) is not flow):
        raise ValueError('original_flow_publication_dispatch_not_current')
    from .assessment_publication import AssessmentOwner
    from .refutation_source import SourceIdentity
    runtime, config, client, store, namespace, registry = pin[:6]
    runtime_layout = _LAYOUTS[type(runtime)]
    config_layout = _LAYOUTS[type(config)]
    registry_layout = _LAYOUTS[type(registry)]
    owner_layout = _LAYOUTS[AssessmentOwner]
    from .review_input_scope import CapturedReviewInput
    source_layout = _LAYOUTS[CapturedReviewInput]
    identity_layout = _LAYOUTS[SourceIdentity]
    members = []
    for member in fr['members']:
        mr = _read(member)
        owner = _layout_read(mr['owner'], owner_layout)
        source = _layout_read(mr['source'], source_layout)
        identity = _layout_read(source['source_identity'], identity_layout)
        members.append((member, mr, owner, source,
                        _g_builtin_pin(identity)))
    from .knowledge_calls import _Scope
    scope_layout = _LAYOUTS[_Scope]
    runtime_header = _header(_layout_read(runtime, runtime_layout), ("_closed","_foundation_namespace"))
    config_header = _header(_layout_read(config, config_layout))
    registry_header = _header(_layout_read(registry, registry_layout), ("active",))
    _, original_raw = _REPORT(flow, observation)
    from .ordinary_primary_publication import original_flow_member_ack_matches
    registry_lock = _layout_read(registry, registry_layout)['lock']
    runtime_lock = _layout_read(runtime, runtime_layout)['_lock']
    if type(registry_lock) is not _RLOCK_TYPE or type(runtime_lock) is not _RLOCK_TYPE:
        raise ValueError('original_flow_publication_non_original_lock')
    material = _state_pin(flow, observation, pin, native)
    handle = object.__new__(_Publication)
    # The record holds the token while its original selection remains alive.
    # Its flow reference is weak, so the global registry cannot keep runs alive.
    original = (ref(flow), handle, observation, pin, native, material, tuple(members),
        runtime_layout, config_layout, registry_layout, owner_layout, source_layout, identity_layout,
        scope_layout, runtime_header, config_header, registry_header, original_raw,
        original_flow_member_ack_matches, registry_lock, runtime_lock, _capture_maps(flow))
    identity = id(flow)
    def gone(witness):
        with _LOCK:
            current = _CAPTURED.get(identity)
            if current is not None and current[0] is witness:
                _CAPTURED.pop(identity, None)
                _HANDLES.pop(id(current[1]), None)
    witness = ref(flow, gone)
    original = (witness, *original[1:])
    with _LOCK:
        current = _CAPTURED.get(identity)
        if current is not None:
            raise ValueError('original_flow_publication_dispatch_repeated')
        _CAPTURED[identity] = original
        _HANDLES[id(handle)] = (ref(handle), original, 'captured', None)


def _record(handle):
    if type(handle) is not _Publication:
        return None
    _read_g_fields(handle, _HANDLE_LAYOUT)
    value = _HANDLES.get(id(handle))
    return value if value is not None and value[0]() is handle else None


def _occurrence_keys(values):
    if type(values) not in (dict, set) or len(values) > 65536:
        return False
    keys = tuple(dict.keys(values)) if type(values) is dict else tuple(values)
    return all(type(key) is tuple and len(key) == 3
        and type(key[0]) is str and type(key[1]) is str and type(key[2]) is int
        and 0 < key[2] < 2**63 for key in keys)


def _pure(record):
    """Owner locks held; retained C layouts and exact builtin primitive pins."""
    flow = record[0]()
    if flow is None:
        return False
    _, handle, observation, pin, native, material, members, rl, cl, gl, ol, sl, il, scope_layout, rh, ch, gh, raw, member_matches, registry_lock, runtime_lock, maps = record
    fr, nr = _read(flow), _read(native)
    runtime, config, client, store, namespace, registry = pin[:6]
    rr, cr, gr = (_layout_read(runtime, rl), _layout_read(config, cl), _layout_read(registry, gl))
    with _FLOW._LOCK:
        if (_original_map_get(_FLOW._ISSUED, flow) is not pin or _original_map_get(_FLOW._RETURNS, flow) is not fr['returned']
                or _original_map_get(_FLOW._NATIVE_RETURNS, flow) is not native):
            return False
    if (rr['_closed'] is not False or rr['_accounting_config'] is not config
            or rr['_assessment_owners'] is not registry
            or _g_builtin_pin(rr['_foundation_namespace']) != _g_builtin_pin(namespace)
            or gr['active'] is not True
            or cr['target_path'] is not pin[16] or cr['out_dir'] is not pin[17]
            or cr['llm_budget_client'] is not client
            or type(rr['_unknown_calls']) is not set
            or type(gr['current']) is not dict or type(gr['primary_publications']) is not dict
            or type(cr['_assessment_publication_owners']) is not dict
            or not all(_occurrence_keys(mapping) for mapping in
                (rr['_unknown_calls'], gr['current'], gr['primary_publications'],
                 cr['_assessment_publication_owners']))
            or fr['closed'] is not pin[9] or _event_is_set(fr['closed'])
            or fr['members'] is not pin[6] or fr['keys'] is not pin[7]
            or fr['runtime'] is not runtime or fr['config'] is not config
            or fr['client'] is not client or fr['store'] is not store
            or not _event_is_set(nr['consumed'])
            or fr['scope'] is None or not _event_is_set(_layout_read(fr['scope'], scope_layout)['closed'])
            or _header(rr, ('_closed','_foundation_namespace')) != rh
            or _header(cr) != ch or _header(gr, ('active',)) != gh
            or not _maps_current(flow, maps)
            or _state_pin(flow, observation, pin, native) != material):
        return False
    for member, mr, owner, source, identity in members:
        current_member = _read(member)
        current_owner = _layout_read(mr['owner'], ol)
        current_source = _layout_read(mr['source'], sl)
        if (_header(current_member, ('key','owner_generation','material')) != _header(mr, ('key','owner_generation','material'))
                or _header(current_owner, ('occurrence','generation','pass_id','attempt_id','primary_input_required'))
                   != _header(owner, ('occurrence','generation','pass_id','attempt_id','primary_input_required'))
                or _header(current_source, ('root_label','file')) != _header(source, ('root_label','file'))
                or _g_builtin_pin(_layout_read(current_source['source_identity'], il)) != identity
                or mr['key'] in rr['_unknown_calls']
                or gr['current'].get(mr['key']) is not mr['owner']
                or cr['_assessment_publication_owners'].get(mr['key']) is not mr['owner']
                or not member_matches(mr['acknowledgement'], runtime, config,
                    mr['key'], mr['owner'], mr['owner_generation'])):
            return False
    return True


def _locked_pure(record):
    pin = record[3]
    _runtime, _registry = pin[0], pin[5]
    with _RUN_OWNER_LOCK, record[19], record[20], _LOCK:
        return _pure(record)


def _physical(record):
    if not _locked_pure(record):
        return False
    flow, pin = record[0](), record[3]
    if not _FLOW._remeasure_namespace(pin[0], flow, pin[-1]):
        return False
    from .ordinary_primary_publication import original_flow_member_ack_current
    from .refutation_source import capture_source_identity
    for member, mr, owner, source, identity in record[6]:
        if not original_flow_member_ack_current(mr['acknowledgement']):
            return False
        fresh = capture_source_identity(source['root'], source['file'])
        if fresh is None or _g_builtin_pin(_layout_read(fresh, record[12])) != identity:
            return False
    with pin[3]._lock:
        rows = [row for row in pin[3]._rows.values() if row.get('work_id') == pin[8]]
        if not rows or pin[3].gap or any(row.get('billing_state') != 'reported' for row in rows):
            return False
    return _locked_pure(record)


def begin_original_flow_publication(flow, observation):
    caller = sys._getframe(1)
    if caller.f_code is not _RETAIN or caller.f_globals is not vars(_FLOW):
        raise ValueError('original_flow_publication_not_original_retention')
    if caller.f_locals.get('flow') is not flow or caller.f_locals.get('observation') is not observation:
        raise ValueError('original_flow_publication_not_original_retention_arguments')
    with _LOCK:
        original = _CAPTURED.get(id(flow))
        if original is None or original[0]() is not flow or original[2] is not observation:
            raise ValueError('original_flow_publication_not_original_return')
        handle = original[1]
        value = _record(handle)
        if value is None or value[2] != 'captured':
            raise ValueError('original_flow_publication_repeated')
    if not _physical(original):
        raise ValueError('original_flow_publication_stale_before_write')
    with _LOCK:
        if _record(handle) is not value:
            raise ValueError('original_flow_publication_start_changed')
        _HANDLES[id(handle)] = (value[0], original, 'writing', None)
    return handle


def _read_files(record, files):
    """Exact original bytes/modes/root and bounded regular beneath readback."""
    from core.source import open_regular_beneath
    root = record[3][17]
    observed = []
    for relative, expected in files:
        if type(relative) is not str or type(expected) is not bytes or len(expected) > _LIMIT:
            raise ValueError('original_flow_publication_file_shape')
        stream = open_regular_beneath(root, relative, 'rb')
        if stream is None:
            raise ValueError('original_flow_publication_file_unavailable')
        with stream:
            before = os.fstat(stream.fileno())
            raw = stream.read(_LIMIT + 1)
            after = os.fstat(stream.fileno())
        shape = lambda info: (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
                                  info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        if (not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o600
                or before.st_uid != os.getuid() or before.st_nlink != 1
                or after.st_uid != os.getuid() or after.st_nlink != 1
                or shape(before) != shape(after) or raw != expected):
            raise ValueError('original_flow_publication_readback_changed')
        observed.append((relative, expected, shape(after)))
    return tuple(observed)


def finish_original_flow_publication(handle, files):
    caller = sys._getframe(1)
    if caller.f_code is not _RETAIN or caller.f_globals is not vars(_FLOW):
        raise ValueError('original_flow_publication_not_original_retention')
    with _LOCK:
        value = _record(handle)
        if value is None or value[2] != 'writing':
            raise ValueError('original_flow_publication_not_writing')
        if value[3] is not files:
            raise ValueError('original_flow_publication_files_not_original_preparation')
    if caller.f_locals.get('publication') is not handle or caller.f_locals.get('files') is not files:
        raise ValueError('original_flow_publication_finish_not_original_arguments')
    record = value[1]
    witnesses = _read_files(record, files)
    if not _physical(record):
        raise ValueError('original_flow_publication_stale_after_write')
    if _read_files(record, files) != witnesses:
        raise ValueError('original_flow_publication_files_changed_during_currentness')
    # Final pure CAS is after EVERY write, readback and physical callback.
    _runtime, _registry = record[3][0], record[3][5]
    ack = object.__new__(OriginalFlowAdvisoryAck)
    with _RUN_OWNER_LOCK, record[19], record[20], _LOCK:
        _read_g_fields(ack, _ACK_LAYOUT)
        if _record(handle) is not value or not _pure(record):
            raise ValueError('original_flow_publication_final_cas')
        _HANDLES[id(handle)] = (value[0], record, 'committed', witnesses)
        identity = id(ack)
        def gone(witness):
            with _LOCK:
                old = _ACKS.get(identity)
                if old is not None and old[0] is witness:
                    _ACKS.pop(identity, None)
        _ACKS[identity] = (ref(ack, gone), ref(handle), record, witnesses)
        _COMMITTED[id(record[0]())] = (record[0], ack)
    return ack


def _original_flow_advisory_ack_current(ack):
    if type(ack) is not OriginalFlowAdvisoryAck:
        return False
    _read_g_fields(ack, _ACK_LAYOUT)
    with _LOCK:
        value = _ACKS.get(id(ack))
        if value is None or value[0]() is not ack:
            return False
        handle, record, witnesses = value[1](), value[2], value[3]
        state = _record(handle)
        if state is None or state[2] != 'committed' or state[3] is not witnesses:
            return False
    # Only live original custody can be rechecked. JSON never enters registry.
    if not _physical(record):
        return False
    files = tuple((relative, data) for relative, data, _ in witnesses)
    return _read_files(record, files) == witnesses and _locked_pure(record)


def prepare_original_flow_publication(handle, files):
    """Freeze the exact signed DATA before any write callback; no rebaseline."""
    caller = sys._getframe(1)
    if caller.f_code is not _RETAIN or caller.f_globals is not vars(_FLOW):
        raise ValueError('original_flow_publication_not_original_retention')
    import json
    from hashlib import sha256
    from core.coverage import journal_mac
    with _LOCK:
        state = _record(handle)
        if state is None or state[2] != 'writing' or state[3] is not None:
            raise ValueError('original_flow_publication_prepare_repeated')
    record = state[1]
    raw = record[17]
    payload = json.loads(raw)
    work_id = _read(record[2])['work_id']
    identity = work_id.removeprefix('flow:')
    names = ('flow-observations/' + identity + '.json',
             'flow-relations/' + identity + '.json', 'flow-commits/' + identity + '.json')
    if (type(files) is not tuple or len(files) != 3
            or any(type(item) is not tuple or len(item) != 2 for item in files)
            or tuple(item[0] for item in files) != names
            or any(type(item[1]) is not bytes or len(item[1]) > _LIMIT for item in files)
            or files[0][1] != raw):
        raise ValueError('original_flow_publication_file_material')
    root = record[3][17]
    row = json.loads(files[1][1])
    receipt = json.loads(files[2][1])
    expected_row = {**payload, 'retained_observation':names[0],
                    'observation_sha256':sha256(raw).hexdigest()}
    expected_receipt = {'schema_version':1,'action':'original_flow_retention_complete',
        'role':'advisory_retention_integrity_only','authoritative':False,
        'work_id':work_id,'record_sha256':sha256(files[1][1]).hexdigest(),
        'observation_sha256':sha256(raw).hexdigest()}
    token = journal_mac.TOKEN_KEY
    binding = journal_mac.audit_log_run_binding(root)
    for document, expected in ((row,expected_row),(receipt,expected_receipt)):
        if (type(document) is not dict or set(document) != set(expected) | {token}
                or not journal_mac.verify_audit_log_row(document, document.get(token), binding)
                or _g_builtin_pin({key:value for key,value in document.items() if key != token}) != _g_builtin_pin(expected)):
            raise ValueError('original_flow_publication_signed_material')
    if not _physical(record):
        raise ValueError('original_flow_publication_prepare_stale')
    with _LOCK:
        if _record(handle) is not state:
            raise ValueError('original_flow_publication_prepare_changed')
        _HANDLES[id(handle)] = (state[0], record, 'writing', files)
    return files


def _require_original_flow_advisory_ack(flow, observation):
    with _LOCK:
        value = _COMMITTED.get(id(flow))
        if value is None or value[0]() is not flow:
            raise ValueError('original_flow_advisory_ack_unavailable')
        ack = value[1]
        state = _ACKS.get(id(ack))
        if state is None or state[2][2] is not observation:
            raise ValueError('original_flow_advisory_ack_wrong_observation')
    if not _original_flow_advisory_ack_is_current(ack):
        raise ValueError('original_flow_advisory_ack_not_current')
    return ack


def retire_original_flow_publication(flow):
    """Selection finally retires EVERY private live record independently."""
    retired = []
    with _LOCK:
        record = _CAPTURED.get(id(flow))
        if record is not None and record[0]() is flow:
            retired.append(_CAPTURED.pop(id(flow), None))
            retired.append(_HANDLES.pop(id(record[1]), None))
            retired.append(_COMMITTED.pop(id(flow), None))
            for identity, value in tuple(_ACKS.items()):
                if value[2] is record:
                    retired.append(_ACKS.pop(identity, None))
    retired.clear()  # Release retained objects after private ownership lock.


def _original_flow_advisory_ack_is_current(ack):
    from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
    try:
        return _original_flow_advisory_ack_current(ack)
    except (LLMBudgetExceededError, LLMCallAdmissionRefused):
        raise
    except Exception:
        return False
