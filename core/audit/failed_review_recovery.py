"""Original failed-attempt DATA and one fresh native recovery, never completion reuse."""
from contextvars import ContextVar
from dataclasses import dataclass, fields, MISSING
from threading import RLock
from types import CodeType, FunctionType, GetSetDescriptorType, MemberDescriptorType
from weakref import ref
import sys
import math
_FINITE = math.isfinite

from . import ordinary_primary_publication as g
from .assessment_publication import _RUN_OWNER_LOCK
from core.coverage.ordinary_commit import (
    _read_g_fields, _capture_g_layout, _check_g_layout, _raw_snapshot, signed_row_sha256)

_LOCK = RLock()
_ROWS = {}  # type: dict[int, dict[str, object]]  # Original strong enrollment; explicitly revoked by genuine close.
_ACTIVE = ContextVar('original_failed_recovery', default=None)
_FUNCTIONS = None
_RESULT_LAYOUT = None
_RESULT_STORAGE = None
_CONFIG_LAYOUT = None
_RUNTIME_CLOSE_LAYOUT = None
_RUNTIME_TYPE = None
_RECEIPT_LAYOUT = None
_ORIGIN_LAYOUT = None
_SOURCE_PRODUCED_CODE = None
_SOURCE_NAMESPACE = None
_SOURCE_CLOSURE_READER = None
_CONTEXT_REFERENCE_LAYOUTS = ()
_CONTEXT_REFERENCE_READ_LAYOUTS = ()
_CONTEXT_MODES = ()
_CONTEXT_PATH_LAYOUT = None
_CONTEXT_PATH_INFO = None
_ENROLLMENTS = {}  # type: dict[int, tuple[object, ...]]
_STATES = {}  # type: dict[int, tuple[object, ...]]
_FIXED = ('handle', 'epoch', 'initial_processor', 'runtime', 'config', 'context', 'original_ctx', 'origin',
    'owner', 'receipt', 'key', 'owner_pin', 'storage', 'owners', 'registry_layout',
    'initial_gap', 'qualification', 'root', 'out_dir', 'producer', 'producer_pin', 'normal_factory_pins', 'config_pin', 'source_layout', 'source_identity', 'source_pin', 'context_pin', 'source_excerpt')
_DYNAMIC = ('error', 'failure_class', 'accounting', 'accounting_pin', 'complete',
    'failed_delivery', 'prior', 'material', 'entry', 'entry_fields_pin', 'unsigned_entry', 'entry_digest', 'used', 'retired',
    'recovery_epoch', 'result', 'result_snapshot', 'published_outcome', 'replay_ctx', 'replay_context_pin')
_PRODUCER_CODES = ()  # type: tuple[CodeType, ...]
_CONTEXT_RENDER_CODE = None


@dataclass(eq=False, slots=True, weakref_slot=True)
class _FailedInput:
    pass


def recovery_allowance(config):
    value = config.failed_review_recovery_attempts
    if type(value) is not int or not 0 <= value <= 1:
        raise ValueError('failed_recovery_allowance_must_be_zero_or_one')
    return value



def effective_recovery_allowance(config):
    allowance = recovery_allowance(config)
    width = max(1, config.review_passes,
        len(config.models or ()) if config.multi_model else 1)
    return allowance if width == 1 else 0


_PATH_ABSENT = object()


def _capture_context_path_layout(cls):
    """Closed stdlib Path DATA; generic record layouts remain exact-owner."""
    mro=type.__getattribute__(cls,'__mro__')
    dictionaries=tuple(type.__getattribute__(base,'__dict__') for base in mro)
    names=('_raw_paths',) if any('_raw_paths' in raw for raw in dictionaries) else ('_drv','_root','_parts')
    slots=[]
    info=None
    for name in (*names,'_info'):
        found=next(((base,raw.get(name)) for base,raw in zip(mro,dictionaries)
            if name in raw),None)
        if found is None and name=='_info':
            continue
        if found is None:
            raise ValueError('failed_input_original_path_slot_unavailable')
        owner,descriptor=found
        if type(descriptor) is not MemberDescriptorType or descriptor.__objclass__ is not owner:
            raise ValueError('failed_input_original_path_descriptor')
        # Strict generic capture is applied ONLY to the actual declaring class.
        # Reading a PosixPath uses the retained inherited C descriptor below.
        owner_layout=_capture_g_layout(owner,(name,))
        record=(name,descriptor,owner_layout)
        if name=='_info':info=record
        else:slots.append(record)
    observed=[]
    special=('__eq__','__hash__','__getattribute__','__getattr__','__del__',
        '__new__','__init__','__setattr__','__delattr__','__dict__','__slots__')
    for base,raw in zip(mro,dictionaries):
        if raw.get('__del__',_PATH_ABSENT) is not _PATH_ABSENT:
            raise ValueError('failed_input_original_path_finalizer')
        for name in (*names,'_info',*special):
            observed.append((base,name,raw.get(name,_PATH_ABSENT)))
    return (cls,names,mro,tuple(slots),tuple(observed)),info


def _check_context_path_layout():
    cls,names,mro,slots,observed=_CONTEXT_PATH_LAYOUT
    if (type.__getattribute__(cls,'__mro__') is not mro
            or any(type.__getattribute__(base,'__dict__').get(name,_PATH_ABSENT) is not original
                   for base,name,original in observed)):
        raise ValueError('failed_input_original_path_layout_changed')
    for name,descriptor,owner_layout in slots:
        _check_g_layout(owner_layout)
    if _CONTEXT_PATH_INFO is not None:
        _check_g_layout(_CONTEXT_PATH_INFO[2])


def _read_context_path(value):
    _check_context_path_layout()
    cls,names,_mro,slots,_observed=_CONTEXT_PATH_LAYOUT
    if type(value) is not cls:
        raise ValueError('failed_input_original_path_type')
    raw={name:MemberDescriptorType.__get__(descriptor,value,cls)
         for name,descriptor,_layout in slots}
    for name,child in raw.items():
        if name in ('_raw_paths','_parts'):
            if (type(child) is not list or len(child)>8192
                    or any(type(part) is not str or len(part)>256*1024 for part in child)):
                raise ValueError('failed_input_original_path_parts')
        elif type(child) is not str or len(child)>256*1024:
            raise ValueError('failed_input_original_path_text')
    return raw


def _construct_context_path(values):
    _check_context_path_layout()
    cls,names,_mro,slots,_observed=_CONTEXT_PATH_LAYOUT
    if type(values) is not dict or tuple(values)!=names:
        raise ValueError('failed_input_original_path_fields')
    for name,child in values.items():
        if name in ('_raw_paths','_parts'):
            if (type(child) is not list or len(child)>8192
                    or any(type(part) is not str or len(part)>256*1024 for part in child)):
                raise ValueError('failed_input_original_path_parts')
        elif type(child) is not str or len(child)>256*1024:
            raise ValueError('failed_input_original_path_text')
    # No Path constructor, str/fspath or inherited property executes. Lazy
    # parser/stat caches stay unset, as on an original newly-created Path.
    value=object.__new__(cls)
    for name,descriptor,_layout in slots:
        MemberDescriptorType.__set__(descriptor,value,dict.__getitem__(values,name))
    return value



_DELIVERY_CUSTODY = None


def _failed_delivery_current(row, marker=None, *, retired=True):
    """Pure original formatter custody, never a model completion/dispatch grant."""
    if marker is None:
        marker=row['failed_delivery']
    if type(marker) is not tuple or len(marker)!=14:
        return False
    error,state,binding,snapshot,primitive,log,rows,flag_ref,flag,event_values,origin_pin,source_pin,event_ref,event=marker
    namespace,scope_code,registry,active,binding_layout,log_layout,event_layout,source_layout,formatter_layout=_DELIVERY_CUSTODY
    if (type(namespace) is not dict or len(namespace)>16384
            or any(type(key) is not str for key in tuple(dict.keys(namespace)))
            or dict.get(namespace,'_ISSUED_INPUTS') is not registry
            or dict.get(namespace,'_active_primary') is not active
            or type(registry) is not dict or len(registry)>65536
            or any(type(key) is not int for key in tuple(dict.keys(registry)))
            or dict.get(registry,id(row['receipt'])) is not state
            or type(state) is not dict or len(state)>64
            or any(type(key) is not str for key in tuple(dict.keys(state)))):
        return False
    original=dict.get(state,'original');binding_ref=dict.get(state,'binding')
    if (type(original) is not ref or original() is not row['receipt']
            or type(binding_ref) is not ref or binding_ref() is not binding
            or dict.get(state,'active') is not (not retired)
            or dict.get(state,'retired') is not retired
            or dict.get(state,'invalid') is not False
            or dict.get(state,'formatter_done') is not True
            or dict.get(state,'committed') is not True
            or dict.get(state,'event_values') is not event_values
            or dict.get(state,'event_flag') is not flag_ref
            or type(flag_ref) is not ref or flag_ref() is not flag):
        return False
    # Preserve the ORIGINAL formatter event, not a new baseline of mutable
    # log.rows. Validate every equality operand as closed builtin DATA first.
    if (dict.get(state,'event') is not event_ref or type(event_ref) is not ref
            or event_ref() is not event
            or _read_g_fields(event,formatter_layout)['values'] is not event_values
            or type(event_values) is not tuple or len(event_values)!=4
            or type(event_values[0]) is not int or event_values[0]!=1
            or type(event_values[1]) is not tuple or len(event_values[1])!=5
            or any(type(value) is not (int if index==2 else str)
                   for index,value in enumerate(event_values[1]))
            or type(event_values[2]) is not str or len(event_values[2])!=64
            or any(char not in '0123456789abcdef' for char in event_values[2])
            or event_values[3] is not True or type(rows) is not tuple or len(rows)!=1
            or type(rows[0]) is not tuple or len(rows[0])!=2
            or type(rows[0][0]) is not str or rows[0][1] is not True):
        return False
    if rows[0][0]!=event_values[2]:
        return False
    receipt=_read_g_fields(row['receipt'],_RECEIPT_LAYOUT)
    names=('runtime','config','context','material','origin','owner','source','client','unit_lease',
        'target_value','out_value','qualification','constructor_context','constructor_definition','deliveries')
    if (type(snapshot) is not tuple or len(snapshot)!=len(names)
            or any(receipt[name] is not original for name,original in zip(names,snapshot))
            or receipt['_binding'] is not binding):
        return False
    bound=_read_g_fields(binding,binding_layout)
    delivery=_read_g_fields(log,log_layout)
    if (bound['snapshot'] is not snapshot or bound['primitive'] is not primitive
            or bound['invalidation_flag'] is not flag
            or receipt['deliveries'] is not log or delivery['rows'] is not rows
            or delivery['sealed'] is not retired or delivery['invalidated'] is not flag
            or _read_g_fields(flag,event_layout)['_flag'] is not False):
        return False
    material=receipt['material'];ctx=row['original_ctx']
    if (type(ctx) is not dict or len(ctx)>8192
            or any(type(key) is not str for key in tuple(dict.keys(ctx)))
            or type(material) is not tuple or len(material)!=5
            or any(type(value) is not (int if index==2 else str) for index,value in enumerate(material))):
        return False
    current=tuple(dict.get(ctx,name) for name in ('file','function','line_start','source','language'))
    if (any(type(value) is not (int if index==2 else str) for index,value in enumerate(current))
            or current!=material or event_values[1]!=material):
        return False
    origin=_read_g_fields(row['origin'],_ORIGIN_LAYOUT)
    source=_read_g_fields(receipt['source'],source_layout)
    return (all(origin[name] is original for name,original in origin_pin)
        and all(source[name] is original for name,original in source_pin))


def record_original_failed_delivery(receipt,error):
    """Observe only the actual primary-scope exception before its retirement."""
    frame=sys._getframe(1)
    if (frame.f_code is not _DELIVERY_CUSTODY[1] or frame.f_globals is not _DELIVERY_CUSTODY[0]
            or frame.f_locals.get('receipt') is not receipt
            or frame.f_locals.get('original_failure') is not error or g._protected(error)):
        return
    from .knowledge_calls import KnowledgeCallRefused
    if isinstance(error,KnowledgeCallRefused):
        return
    with _LOCK:
        matches=tuple(row for row in dict.values(_ROWS)
            if row['receipt'] is receipt and _valid_row(row))
    if len(matches)!=1:
        return
    row,=matches
    if (g._epoch() is not row['epoch'] or row['failed_delivery'] is not None
            or not _failure_pure(row) or not _source_current(row)):
        return
    state=frame.f_locals.get('original_state')
    binding=frame.f_locals.get('original_binding')
    if type(state) is not dict:
        return
    bound=_read_g_fields(binding,_DELIVERY_CUSTODY[4])
    fields=_read_g_fields(receipt,_RECEIPT_LAYOUT)
    log=fields['deliveries'];delivery=_read_g_fields(log,_DELIVERY_CUSTODY[5])
    flag_ref=dict.get(state,'event_flag')
    flag=bound['invalidation_flag']
    marker=(error,state,binding,bound['snapshot'],bound['primitive'],log,delivery['rows'],flag_ref,
        flag,dict.get(state,'event_values'),tuple(_read_g_fields(row['origin'],_ORIGIN_LAYOUT).items()),
        tuple(_read_g_fields(fields['source'],_DELIVERY_CUSTODY[7]).items()),
        dict.get(state,'event'),None)
    event_ref=marker[12]
    if type(event_ref) is not ref or event_ref() is None:
        return
    marker=(*marker[:13],event_ref())
    if not _failed_delivery_current(row,marker,retired=False):
        return
    with _LOCK:
        _advance(row,failed_delivery=marker)


def seal_original_failed_recovery(original_error, original_retry, original_body, config_type, result_type):
    global _FUNCTIONS, _RESULT_LAYOUT, _RESULT_STORAGE, _CONFIG_LAYOUT, _RUNTIME_CLOSE_LAYOUT, _RUNTIME_TYPE
    global _CONTEXT_RENDER_CODE
    global _RECEIPT_LAYOUT, _ORIGIN_LAYOUT, _SOURCE_PRODUCED_CODE, _SOURCE_NAMESPACE, _SOURCE_CLOSURE_READER
    global _CONTEXT_REFERENCE_LAYOUTS, _CONTEXT_REFERENCE_READ_LAYOUTS, _CONTEXT_MODES, _CONTEXT_PATH_LAYOUT, _CONTEXT_PATH_INFO, _DELIVERY_CUSTODY
    frame = sys._getframe(1)
    if (_FUNCTIONS is not None or frame.f_code.co_name != '<module>'
            or any(type(fn) is not FunctionType or fn.__globals__ is not frame.f_globals
                   for fn in (original_error, original_retry, original_body))
            or frame.f_globals.get('_error_outcome') is not original_error
            or frame.f_globals.get('_retry_error_outcomes') is not original_retry
            or frame.f_globals.get('_run_audit_body') is not original_body):
        raise ValueError('failed_recovery_not_definition_epoch')
    names = ('_error_outcome', '_retry_error_outcomes', '_run_audit_body', '_classify_error',
             '_check_budget', '_make_dispatch_gate', '_raw_ihv_review_source')
    _FUNCTIONS = tuple((name, frame.f_globals[name], frame.f_globals[name].__code__,
        frame.f_globals[name].__defaults__, frame.f_globals[name].__kwdefaults__, frame.f_globals,
        g._g_builtin_pin(frame.f_globals[name].__defaults__),
        g._g_builtin_pin(frame.f_globals[name].__kwdefaults__))
        for name in names)
    _RESULT_LAYOUT = _capture_g_layout(result_type, tuple(field.name for field in fields(result_type)))
    _RESULT_STORAGE = type.__getattribute__(result_type, '__dict__').get('__dict__')
    _CONFIG_LAYOUT = _capture_g_layout(config_type, ('_verdicts_finalized',
        'failed_review_recovery_attempts', 'target_path', 'out_dir',
        'review_passes', 'multi_model', 'models', 'llm_budget_client'))
    if type(_RESULT_STORAGE) is not GetSetDescriptorType:
        raise ValueError('failed_recovery_result_storage_unavailable')
    g.register_original_failed_recovery(sys.modules[__name__])
    from .knowledge_runtime import AuditKnowledgeRuntime
    from .primary_review_input import PrimaryReviewInput
    from .knowledge_requests import KnowledgeOrigin
    _RECEIPT_LAYOUT = _capture_g_layout(PrimaryReviewInput, tuple(field.name for field in fields(PrimaryReviewInput)))
    _ORIGIN_LAYOUT = _capture_g_layout(KnowledgeOrigin, tuple(field.name for field in fields(KnowledgeOrigin)))
    from . import ordinary_primary_native as native
    _SOURCE_NAMESPACE = vars(native)
    codes = [code for code in native.bind_original_review_producer.__code__.co_consts
             if type(code) is CodeType and code.co_name == 'produced']
    if len(codes) != 1:
        raise ValueError('failed_recovery_original_normal_factory_unavailable')
    _SOURCE_PRODUCED_CODE = codes[0]
    _SOURCE_CLOSURE_READER = (native._original_review_closure, native._original_review_closure.__code__)
    from .context import format_context_for_prompt
    _CONTEXT_RENDER_CODE = format_context_for_prompt.__code__
    from .pipeline import ReviewMode
    from core.language_reference import ReferenceAnswer, ReferenceEntry
    from pathlib import PosixPath
    _CONTEXT_MODES = (ReviewMode.SECURITY, ReviewMode.QUALITY)
    _CONTEXT_REFERENCE_LAYOUTS = tuple((kind, _capture_g_layout(kind,
        tuple(field.name for field in fields(kind)))) for kind in (ReferenceAnswer, ReferenceEntry))
    reference_readers=[]
    for kind,full_layout in _CONTEXT_REFERENCE_LAYOUTS:
        class_namespace=type.__getattribute__(kind,'__dict__')
        defaults=[]
        for member in fields(kind):
            if member.init:
                continue
            expected={'representation':'language-reference','applicability_domain':'source-language',
                'correspondence_ids':()}
            if (kind is not ReferenceAnswer or member.name not in expected
                    or type(member.default) is not type(expected[member.name])
                    or member.default!=expected[member.name]
                    or class_namespace.get(member.name) is not member.default):
                raise ValueError('failed_input_reference_original_default_unavailable')
            defaults.append((member.name,member.default))
        read_layout=_capture_g_layout(kind,tuple(member.name for member in fields(kind) if member.init))
        reference_readers.append((kind,read_layout,tuple(defaults)))
    _CONTEXT_REFERENCE_READ_LAYOUTS=tuple(reference_readers)
    _CONTEXT_PATH_LAYOUT,_CONTEXT_PATH_INFO = _capture_context_path_layout(PosixPath)
    _RUNTIME_TYPE = AuditKnowledgeRuntime
    _RUNTIME_CLOSE_LAYOUT = _capture_g_layout(AuditKnowledgeRuntime, ('_closed',))
    from . import primary_review_input as primary
    from threading import Event
    from .review_input_scope import CapturedReviewInput
    scope=primary.primary_input_scope.__wrapped__
    if type(scope) is not FunctionType or scope.__globals__ is not vars(primary):
        raise ValueError('failed_delivery_original_scope_unavailable')
    _DELIVERY_CUSTODY=(vars(primary),scope.__code__,primary._ISSUED_INPUTS,primary._active_primary,
        _capture_g_layout(primary._InputBinding,('snapshot','primitive','invalidation_flag')),
        _capture_g_layout(primary._DeliveryLog,('rows','sealed','invalidated')),
        _capture_g_layout(Event,('_flag',)),
        _capture_g_layout(CapturedReviewInput,tuple(field.name for field in fields(CapturedReviewInput))),
        _capture_g_layout(primary._OriginalFormatterEvent,('values',)))


def _original_functions():
    if _FUNCTIONS is None:
        return False
    for name, fn, code, defaults, kwdefaults, namespace, defaults_pin, kwdefaults_pin in _FUNCTIONS:
        if (namespace.get(name) is not fn or fn.__code__ is not code
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not kwdefaults
                or g._g_builtin_pin(defaults) != defaults_pin
                or g._g_builtin_pin(kwdefaults) != kwdefaults_pin):
            return False
    return True




def _function_pin(function):
    if type(function) is not FunctionType:
        raise ValueError('failed_recovery_nonoriginal_factory_function')
    return (function, function.__code__, function.__globals__, function.__defaults__,
        function.__kwdefaults__, function.__closure__,
        tuple(cell.cell_contents for cell in function.__closure__ or ()))


def _function_current(pin):
    function, code, namespace, defaults, kwdefaults, closure, cells = pin
    return (type(function) is FunctionType and function.__code__ is code
        and function.__globals__ is namespace and function.__defaults__ is defaults
        and function.__kwdefaults__ is kwdefaults and function.__closure__ is closure
        and all(cell.cell_contents is original for cell, original in zip(closure or (), cells)))


def _normal_factory_pins(producer, receipt):
    if (type(producer) is not FunctionType or producer.__globals__ is not _SOURCE_NAMESPACE
            or producer.__code__ is not _SOURCE_PRODUCED_CODE):
        return None
    reader, code = _SOURCE_CLOSURE_READER
    if _SOURCE_NAMESPACE.get('_original_review_closure') is not reader or reader.__code__ is not code:
        return None
    cells = dict(zip(producer.__code__.co_freevars,
        (cell.cell_contents for cell in producer.__closure__ or ())))
    original = cells.get('original')
    single, client = reader(original)
    captured = _read_g_fields(receipt, _RECEIPT_LAYOUT)
    if single is not cells.get('single') or client is not cells.get('client') or client is not captured['client']:
        return None
    return tuple(_function_pin(function) for function in (producer, original, single))

def _supported_failed_context(snapshot):
    """Original bounded failed-input role set, not ownership of other sources."""
    supported = {'file', 'function', 'line_start', 'line_end', 'target_path', 'source', 'language',
        'mode', 'review_mode', 'metadata', 'language_reference_answers', 'trust_surface', 'role_context',
        'strategy_exemplars', 'strategy_primers', 'language_patterns', 'strategies', 'triage_bucket',
        'triage_token_budget', 'spec_infer_request', 'is_prior_audit_annotation', 'depth', 'review_depth',
        'model', 'timeout_s', 'prompt_budget_event', 'cross_entry_rendered', 'language_reference_delivery',
        'source_study_delivery', 'caller_context_delivery', 'type_constraints'}
    # assemble_context always supplies this record of what the call graph could
    # not resolve. Preserve it as closed replay DATA, never completeness/proof.
    if 'call_graph_quality' in snapshot:
        quality = dict.get(snapshot, 'call_graph_quality')
        flags = ('caller_query_failed', 'callee_query_failed', 'uncertain_callers', 'callee_method_dispatch')
        lists = ('caller_unresolved_files', 'callee_unresolved_files', 'uncertain_callee_mentions')
        if (type(quality) is not dict
                or any(type(key) is not str for key in dict.keys(quality))
                or set(quality) != {*flags, *lists, 'uncertain_callee_mentions_omitted'}
                or any(type(dict.get(quality, key)) is not bool for key in flags)):
            return False
        omitted = dict.get(quality, 'uncertain_callee_mentions_omitted')
        if type(omitted) is not int or omitted < 0:
            return False
        for key in lists:
            values = dict.get(quality, key)
            if type(values) is not list or any(type(value) is not str for value in values):
                return False
    # Current original enrichment stores this captured rendered advisory pair.
    # It is replay DATA, never a tool result, applicability, or dependency grant.
    if 'fused_evidence' in snapshot or 'fused_evidence_priority' in snapshot:
        text=dict.get(snapshot,'fused_evidence')
        priority=dict.get(snapshot,'fused_evidence_priority')
        if (type(text) is not str or not text or type(priority) is not int
                or priority not in (0,1,2)):
            return False
    # The closed snapshot can also preserve typed reference/Path/mode DATA.
    # Check exact builtin shapes before any empty-container equality.
    for name, value in dict.items(snapshot):
        empty = value is None or type(value) in (str, list, tuple, dict) and len(value) == 0
        if (name == 'prior_attempts' and type(value) is dict
                and value == {'exemplars': [], 'failure_summary': {}}):
            empty = True
        if name in ('fused_evidence','fused_evidence_priority','call_graph_quality'):
            continue  # Exact paired DATA shape checked above; no inferred claim.
        if name not in supported and not empty:
            return False
    return True


def _original_reference_fields(value,layout):
    """Read original reference DATA, including three init=False class labels.

    Generic record reads stay strict. Only these sealed primitive class
    defaults may be absent from the exact original instance dictionary.
    """
    _check_g_layout(layout)
    kind=layout[0]
    record=next((record for record in _CONTEXT_REFERENCE_READ_LAYOUTS if record[0] is kind),None)
    if record is None:
        raise ValueError('failed_input_reference_original_reader_unavailable')
    _,read_layout,defaults=record
    values=_read_g_fields(value,read_layout)
    # The reader above already checks exact dict/bounds/all-exact-str keys.
    dictionary=GetSetDescriptorType.__get__(layout[3],value,kind)
    for name,original in defaults:
        if dict.__contains__(dictionary,name):
            supplied=dict.__getitem__(dictionary,name)
            if type(supplied) is not type(original) or g._g_builtin_pin(supplied)!=g._g_builtin_pin(original):
                raise ValueError('failed_input_reference_original_label_changed')
        values[name]=original
    return values


def _context_snapshot(value):
    nodes, size, seen = 8192, 256 * 1024, set()
    def capture(item, depth):
        nonlocal nodes, size
        nodes -= 1
        if nodes < 0 or depth > 24:
            raise ValueError('failed_input_snapshot_bound')
        kind = type(item)
        if kind is str:
            size -= len(item.encode('utf-8'))
            if size < 0:
                raise ValueError('failed_input_snapshot_bytes')
            return item, (str, item)
        if item is None or (kind is bool or kind is int or kind is float):
            if kind is int and item.bit_length() > 127 or kind is float and not _FINITE(item):
                raise ValueError('failed_input_snapshot_number')
            return item, (kind, item)
        if any(item is mode for mode in _CONTEXT_MODES):
            return item, ('original-mode', str.__str__(item))
        if _CONTEXT_PATH_LAYOUT is not None and kind is _CONTEXT_PATH_LAYOUT[0]:
            raw = _read_context_path(item)
            copied, pins = {}, []
            for name in _CONTEXT_PATH_LAYOUT[1]:
                child, pin = capture(raw[name], depth + 1)
                copied[name] = child
                pins.append((name, pin))
            return item, ('original-path-data', tuple(pins))
        layout = next((layout for cls, layout in _CONTEXT_REFERENCE_LAYOUTS if kind is cls), None)
        if layout is not None:
            raw = _original_reference_fields(item, layout)
            copied, pins = {}, []
            for name in layout[1]:
                child, pin = capture(raw[name], depth + 1)
                copied[name] = child
                pins.append((name, pin))
            return item, ('original-reference-data', next(index for index, (_, selected) in enumerate(_CONTEXT_REFERENCE_LAYOUTS) if selected is layout), tuple(pins))
        if not (kind is dict or kind is list or kind is tuple):
            raise ValueError('failed_input_snapshot_foreign')
        if (kind is dict or kind is list):
            if id(item) in seen:
                raise ValueError('failed_input_snapshot_alias_or_cycle')
            seen.add(id(item))
        if len(item) > 8192:
            raise ValueError('failed_input_snapshot_width')
        if kind is dict:
            pairs = tuple(dict.items(item))
            if any(type(key) is not str for key, _ in pairs):
                raise ValueError('failed_input_snapshot_keys')
            result, pins = {}, []
            for key, child in pairs:
                capture(key, depth + 1)
                cloned, pin = capture(child, depth + 1)
                result[key] = cloned
                pins.append((key, pin))
            return result, (dict, tuple(sorted(pins)))
        values = [capture(child, depth + 1) for child in tuple(item)]
        cloned = [child for child, _ in values]
        return (tuple(cloned) if kind is tuple else cloned,
                (kind, tuple(pin for _, pin in values)))
    return capture(value, 0)


def _context_value(pin):
    kind = pin[0]
    if kind == 'original-mode':
        return next(mode for mode in _CONTEXT_MODES if str.__str__(mode) == pin[1])
    if kind == 'original-path-data':
        return _construct_context_path({name: _context_value(child) for name,child in pin[1]})
    if kind == 'original-reference-data':
        layout = _CONTEXT_REFERENCE_LAYOUTS[pin[1]][1]
        return g._construct_g_record(layout,
            {name: _context_value(child) for name, child in pin[2]})
    if kind is dict:
        return {name: _context_value(child) for name, child in pin[1]}
    if kind is list:
        return [_context_value(child) for child in pin[1]]
    if kind is tuple:
        return tuple(_context_value(child) for child in pin[1])
    return pin[1]

def _row(handle):
    if type(handle) is not _FailedInput:
        return None
    with _LOCK:
        row = dict.get(_ROWS, id(handle))
    if row is None or row['handle'] is not handle or not _valid_row(row):
        return None
    return row


def _valid_row(row):
    if type(row) is not dict or any(type(key) is not str for key in tuple(dict.keys(row))):
        return False
    fixed, state = _ENROLLMENTS.get(id(row['handle'])), _STATES.get(id(row['handle']))
    if (type(fixed) is not tuple or len(fixed) != len(_FIXED)
            or type(state) is not tuple or len(state) != len(_DYNAMIC)):
        return False
    if (any(dict.get(row, key) is not value for key, value in zip(_FIXED, fixed))
            or any(dict.get(row, key) is not value for key, value in zip(_DYNAMIC, state))):
        return False
    if row['context'] is not row['context_pin']:
        return False
    if row['accounting'] is not row['accounting_pin']:
        return False
    return True


def _advance(row, *, expected=None, **changes):
    if sys._getframe(1).f_code not in _PRODUCER_CODES or not _valid_row(row):
        raise ValueError('failed_recovery_private_transition_unavailable')
    if any(key not in _DYNAMIC for key in changes):
        raise ValueError('failed_recovery_private_transition_field')
    old = _STATES[id(row['handle'])]
    if expected is not None and old is not expected:
        raise ValueError('failed_recovery_private_state_changed_during_callback')
    state = tuple(changes.get(key, value) for key, value in zip(_DYNAMIC, old))
    row.update(changes)
    _STATES[id(row['handle'])] = state


def _source_current(row):
    from .refutation_source import capture_source_identity
    origin = row['origin']
    original = _read_g_fields(origin, _ORIGIN_LAYOUT)['source_identity']
    # Read the exact original confined physical span. Restored digest with a
    # changed inode/version still fails the original source identity.
    current = capture_source_identity(row['root'], row['key'][0],
        excerpt=row['source_excerpt'], line_start=row['key'][2])
    if current is None or original is not row['source_identity']:
        return False
    from .refutation_source import SourceIdentity
    layout = row['source_layout']
    old, new = _read_g_fields(original, layout), _read_g_fields(current, layout)
    for values in (old, new):
        if (type(values['sha256']) is not str or type(values['version']) is not tuple
                or any(type(value) is not int for value in values['version'])):
            return False
    return (type(current) is SourceIdentity
        and g._g_builtin_pin(old) == row['source_pin']
        and g._g_builtin_pin(new) == row['source_pin'])


def _failure_pure(row, *, original_owner=True):
    if not _valid_row(row):
        return False
    if row['failed_delivery'] is not None and not _failed_delivery_current(row):
        return False
    return _custody_pure(row, original_owner=original_owner)


def _custody_pure(row, *, original_owner=True):
    if (not _original_functions() or row['retired'] is not False
            or _read_g_fields(row['runtime'], _RUNTIME_CLOSE_LAYOUT)['_closed'] is not False):
        return False
    epoch = row['epoch']
    if g._g_read(epoch, 'original') is not row['initial_processor'] or row['initial_processor'].__code__ is not g._PROCESSOR_CODE:
        return False
    storage = g._reasoned_storage_record(epoch)
    if storage is not row['storage']:
        return False
    owner, key = row['owner'], row['key']
    if not g._reasoned_owner_current(owner, row['owner_pin']):
        return False
    owners = row['owners']
    registry = _read_g_fields(storage[3], row['registry_layout'])
    if registry['current'] is not owners or registry['lock'] is not storage[8]:
        return False
    if type(owners) is not dict or any(type(k) is not tuple or len(k) != 3
            or type(k[0]) is not str or type(k[1]) is not str or type(k[2]) is not int
            for k in tuple(dict.keys(owners))):
        return False
    if original_owner and dict.get(owners, key) is not owner:
        return False
    config = _read_g_fields(row['config'], _CONFIG_LAYOUT)
    names = ('target_path', 'out_dir', 'failed_review_recovery_attempts',
        'review_passes', 'multi_model', 'models', 'llm_budget_client')
    if (any(config[name] is not original for name, original in zip(names, row['config_pin'][:7]))
            or g._g_builtin_pin(config['models']) != row['config_pin'][7]):
        return False
    if not all(_function_current(pin) for pin in row['normal_factory_pins']):
        return False
    producer, pin = row['producer'], row['producer_pin']
    if (type(producer) is not FunctionType or producer.__code__ is not pin[0] or producer.__globals__ is not pin[1]
            or producer.__defaults__ is not pin[2] or producer.__kwdefaults__ is not pin[3]):
        return False
    return type(storage[4]) is set and key not in storage[4] and config['_verdicts_finalized'] is False


def before_original_failed_dispatch(runtime, config, ctx, origin, owner, receipt):
    """Capture only in the actual initial runtime before its original call."""
    if not g._caller(g._RUNTIME_REVIEW_CODE) or _ACTIVE.get() is not None:
        return None
    from .ordinary_primary_native import _no_other_family
    if not _no_other_family():
        return None
    configuration = _read_g_fields(config, _CONFIG_LAYOUT)
    if (type(configuration['review_passes']) is not int or not 0 <= configuration['review_passes'] <= 1
            or type(configuration['multi_model']) is not bool
            or configuration['multi_model'] and (type(configuration['models']) is not list or len(configuration['models']) > 1)):
        return None
    producer = sys._getframe(1).f_locals.get('review_fn')
    normal_pins = _normal_factory_pins(producer, receipt)
    if normal_pins is None:
        return None
    epoch = g._epoch()
    initial = None if epoch is None else g._g_read(epoch, 'original')
    if (epoch is None or type(initial) is not FunctionType
            or initial.__code__ is not g._PROCESSOR_CODE
            or initial.__globals__ is not _FUNCTIONS[0][5]
            or g._g_read(epoch, 'ticket') is not None
            or g._g_read(epoch, 'runtime') is not runtime
            or g._g_read(epoch, 'config') is not config or receipt is None
            or not receipt.current(ctx)):
        return None
    # Capture the actual initial processor's gap before dispatch; neither
    # later constructor values nor a replacement gap can issue qualification.
    frame = sys._getframe(1)
    initial_gap = None
    for _ in range(32):
        if frame is None:
            break
        if frame.f_code is g._PROCESSOR_CODE and frame.f_globals is initial.__globals__:
            initial_gap = frame.f_locals.get('gap')
            break
        frame = frame.f_back
    del frame
    if type(initial_gap) is not dict:
        return None
    qualification = initial_gap.get('qualified_name') or ''
    if (type(qualification) is not str or len(qualification) > 1024
            or any(ord(char) < 32 or ord(char) == 127 for char in qualification)):
        return None
    values = g._reasoned_owner_data(owner)
    storage = g._reasoned_storage_record(epoch)
    if values is None or storage is None:
        return None
    # Strict bounded builtins; never deepcopy/asdict/caller serialization.
    closed_context, context_pin = _context_snapshot(ctx)
    if not _supported_failed_context(closed_context):
        return None
    context = context_pin
    source_excerpt = ctx.get('source')
    if type(source_excerpt) is not str:
        return None
    # Keep context_pin as the original displayed DATA. Physical span checks
    # require the same exact unnumbering policy used by primary capture.
    if not _original_functions():
        return None
    origin_data=_read_g_fields(origin,_ORIGIN_LAYOUT)
    line_start=origin_data['line_start']
    occurrence=values['occurrence']
    if (type(line_start) is not int or line_start<1 or type(occurrence) is not tuple
            or len(occurrence)!=3 or type(occurrence[2]) is not int
            or line_start!=occurrence[2]):
        return None
    # Invoke the retained original reference only after its module/code/default
    # binding is checked. Invalid/unknown display forms remain unchanged and
    # are still rejected by the existing literal source/identity check.
    source_excerpt=_FUNCTIONS[6][1](source_excerpt,line_start)
    if type(source_excerpt) is not str:
        return None
    from .refutation_source import SourceIdentity
    source = origin_data['source_identity']
    if type(source) is not SourceIdentity:
        return None
    source_layout = _capture_g_layout(SourceIdentity, ('sha256', 'version'))
    registry_layout = _capture_g_layout(type(values['registry']), ('current', 'lock'))
    registry_raw = _read_g_fields(values['registry'], registry_layout)
    handle = _FailedInput()
    row = dict(handle=handle, epoch=epoch, initial_processor=initial, runtime=runtime, config=config,
        context=context, original_ctx=ctx, origin=origin, owner=owner, receipt=receipt,
        key=values['occurrence'], owner_pin=tuple(values[n] for n in g._REASONED_OWNER_NAMES),
        storage=storage, owners=registry_raw['current'], registry_layout=registry_layout,
        initial_gap=initial_gap, qualification=qualification,
        root=values['target_root'], out_dir=values['out_dir'], producer=producer,
        producer_pin=(producer.__code__, producer.__globals__, producer.__defaults__, producer.__kwdefaults__),
        normal_factory_pins=normal_pins,
        config_pin=tuple(configuration[name] for name in ('target_path', 'out_dir',
            'failed_review_recovery_attempts', 'review_passes', 'multi_model', 'models', 'llm_budget_client'))
            + (g._g_builtin_pin(configuration['models']),), source_layout=source_layout, source_identity=source,
        source_pin=g._g_builtin_pin(_read_g_fields(source, source_layout)),
        context_pin=context_pin, source_excerpt=source_excerpt,
        error=None, failure_class=None, accounting=None, accounting_pin=None, complete=False,
        failed_delivery=None, prior=None, material=None, entry=None, entry_fields_pin=None, unsigned_entry=None, entry_digest=None,
        used=False, retired=False, recovery_epoch=None, result=None,
        result_snapshot=None, published_outcome=None, replay_ctx=None, replay_context_pin=None)
    if not _source_current(row):
        return None
    removed = []
    storage = row['storage']
    generation_index = g._REASONED_OWNER_NAMES.index('generation')
    generation = row['owner_pin'][generation_index]
    # The current owner CAS decides replacement AND capacity atomically.
    # A stale older dispatch cannot retire a newer failed owner/capture.
    with _RUN_OWNER_LOCK, storage[8], storage[7]:
        if not _custody_pure(row):
            return None
        with _LOCK:
            for identity, fixed in tuple(dict.items(_ENROLLMENTS)):
                old_key = fixed[_FIXED.index('key')]
                old_pin = fixed[_FIXED.index('owner_pin')]
                if (fixed[_FIXED.index('runtime')] is runtime and old_key == row['key']
                        and old_pin[generation_index] < generation):
                    old, state = dict.pop(_ROWS, identity, None), dict.pop(_STATES, identity, None)
                    removed.extend((old, dict.pop(_ENROLLMENTS, identity), state))
                    if state is not None:
                        old_epoch = state[_DYNAMIC.index('recovery_epoch')]
                        if old_epoch is not None:
                            removed.append(dict.pop(_RECOVERIES, id(old_epoch), None))
            if sum(fixed[_FIXED.index('runtime')] is runtime for fixed in dict.values(_ENROLLMENTS)) < 32:
                _ENROLLMENTS[id(handle)] = tuple(row[name] for name in _FIXED)
                _STATES[id(handle)] = tuple(row[name] for name in _DYNAMIC)
                dict.__setitem__(_ROWS, id(handle), row)
                accepted = True
            else:
                accepted = False
    removed.clear()  # Original refs survive until every owner lock is gone.
    return handle if accepted else None


def discard_original_successful_capture(handle):
    if not g._caller(g._RUNTIME_REVIEW_CODE):
        raise ValueError('failed_capture_retirement_not_original_runtime')
    row = _row(handle)
    if row is None or row['error'] is not None:
        return
    removed = []
    with _LOCK:
        identity = id(handle)
        removed.extend((_ROWS.pop(identity, None), _ENROLLMENTS.pop(identity, None),
                        _STATES.pop(identity, None)))
    removed.clear()


def record_original_failed_terminal(handle, error):
    if not g._caller(g._RUNTIME_REVIEW_CODE):
        raise ValueError('failed_terminal_not_original_runtime')
    row = _row(handle)
    if row is None or g._protected(error):
        return
    from .knowledge_calls import KnowledgeCallRefused
    if isinstance(error, KnowledgeCallRefused):
        return
    marker=row['failed_delivery']
    if (type(marker) is not tuple or marker[0] is not error
            or not _failed_delivery_current(row)):
        return
    from .ordinary_generation_transition import _signed_pass_records
    reported, pending = _signed_pass_records(row['owner'], row['config'])
    if not (reported or pending):
        return  # No durable observed admission: never a retry issuer.
    if not _failure_pure(row) or not _source_current(row):
        return
    accounting = g._g_builtin_pin(list(reported))
    complete = not pending and row['key'] not in row['storage'][4]
    classification = _FUNCTIONS[3][1](error, row['config'])
    if classification == 'internal':
        from core.llm.client import _exception_chain
        for cause in _exception_chain(error):
            classified = _FUNCTIONS[3][1](cause, row['config'])
            if classified in ('json_parse', 'truncation'):
                classification = classified
                break
    with _LOCK:
        if row['error'] is None:
            _advance(row, error=error, failure_class=classification,
                accounting=accounting, accounting_pin=accounting, complete=complete)


def record_original_error_outcome(outcome, gap, error, config):
    frame = sys._getframe(1)
    parent = frame.f_back
    if (not _original_functions() or frame.f_code is not _FUNCTIONS[0][2]
            or parent is None or parent.f_code is not g._PROCESSOR_CODE
            or parent.f_locals.get('exc') is not error
            or parent.f_locals.get('gap') is not gap):
        return
    epoch = g._epoch()
    with _LOCK:
        candidates = tuple(row for row in dict.values(_ROWS)
            if row['epoch'] is epoch and row['error'] is error)
    if len(candidates) != 1:
        return
    row, = candidates
    if (row['config'] is not config or gap is not row['initial_gap']
            or g._g_builtin_pin(gap.get('qualified_name') or '') != g._g_builtin_pin(row['qualification'])
            or not _failure_pure(row) or not _source_current(row)):
        return
    file, function = g._g_read(outcome, 'file'), g._g_read(outcome, 'function')
    if (type(file) is not str or type(function) is not str
            or (file, function) != row['key'][:2]
            or g._g_read(outcome, 'status') != 'error'
            or g._g_read(outcome, 'error_class') != _FUNCTIONS[3][1](error, config)):
        return
    g._g_write(outcome, 'error_class', row['failure_class'])
    if row['complete']:
        g._g_write(outcome, 'cost_usd', sum(item['cost_usd'] for item in _context_value(row['accounting'])))
        g._g_write(outcome, 'tokens_in', sum(item['tokens_in'] for item in _context_value(row['accounting'])))
        g._g_write(outcome, 'tokens_out', sum(item['tokens_out'] for item in _context_value(row['accounting'])))
    g._g_write(outcome, 'line', row['key'][2])
    # Mirror the original collector's presentation stamp BEFORE material is
    # sealed, using only the original predispatch gap's primitive value.
    g._g_write(outcome, 'function_qualified', row['qualification'])
    with _LOCK:
        delivery=row['failed_delivery']
        _advance(row, prior=outcome, material=g._material(outcome), error=None,
            failed_delivery=(None,*delivery[1:]))


def _for_outcome(outcome):
    with _LOCK:
        rows = tuple(row for row in dict.values(_ROWS) if row['prior'] is outcome and _valid_row(row))
    return rows[0] if len(rows) == 1 else None


def original_failed_processing_return(outcome):
    # Called inside original G's exact original processor-end check.
    if sys._getframe(1).f_code is not g.original_processing_return.__code__:
        return False
    row = _for_outcome(outcome)
    return (row is not None and g._epoch() is row['epoch']
        and g._same_material(outcome, row['material'])
        and _failure_pure(row) and _source_current(row))


def _error_entry_fields(entry):
    # Retained original C layout: no Entry properties/to_dict/serialization.
    fields = _read_g_fields(entry, g._original_journal_layout())
    if fields is None:
        raise ValueError('failed_error_entry_layout_changed')
    integrity = fields.pop('integrity')
    return g._g_builtin_pin(fields), integrity


def _error_entry_current(row, entry, *, signed):
    pin, integrity = _error_entry_fields(entry)
    return (pin == row['entry_fields_pin']
        and (type(integrity) is str and bool(integrity) if signed else integrity is None))


def original_failed_collector_entry(outcome, gap, values):
    if sys._getframe(1).f_code is not g.original_collector_entry.__code__:
        return None
    row = _for_outcome(outcome)
    if row is None:
        return None
    if (row['entry'] is not None or g._epoch() is not row['epoch']
            or not _failure_pure(row) or not _source_current(row)
            or not g._same_material(outcome, row['material'])
            or values['verdict'] != 'error' or values['body'] != g._g_read(outcome, 'body')
            or values['error_class'] != row['failure_class']
            or (values['file'], values['function'], values['line_start']) != row['key']):
        raise ValueError('failed_error_original_material_changed')
    # The actual collector's values are mutable arguments, not a baseline.
    # Reconstruct every outcome-derived field from the retained original
    # outcome, and metadata from the original collector's separate locals.
    frame = sys._getframe(2)
    if (frame.f_code is not g._COLLECTOR_CODE or frame.f_locals.get('outcome') is not outcome
            or frame.f_locals.get('gap') is not gap or frame.f_locals.get('entry_values') is not values):
        raise ValueError('failed_error_nonoriginal_collector_frame')
    supplied = g._g_clone_data(values)
    if type(supplied) is not dict or frozenset(supplied) != frozenset(g._COLLECTOR_ENTRY_KEYS):
        raise ValueError('failed_error_constructor_fields_changed')
    actual = {name: g._g_read(outcome, name) for name in g._OUTCOME_NAMES}
    # This producer creates an error, not a model completion. Its original
    # constructor has no model result or mechanism/tool claims to project.
    if (actual['review_result'] is not None or actual['hypotheses'] or actual['hypothesis']
            or actual['evidence_tool'] or actual['tools_dispatched'] or actual['tools_skipped']):
        raise ValueError('failed_error_unexpected_completion_fields')
    qualified = frame.f_locals.get('qualified')
    if (type(qualified) is not str or qualified != row['qualification']
            or gap is not row['initial_gap']
            or g._g_builtin_pin(gap.get('qualified_name') or '') != g._g_builtin_pin(row['qualification'])):
        raise ValueError('failed_error_original_qualification_changed')
    expected = {
        'file': actual['file'], 'function': actual['function'], 'verdict': actual['status'],
        'function_qualified': qualified or None,
        'body': actual['body'] or '', 'error_class': actual['error_class'] or None,
        'model': actual['model'] or None, 'cost_usd': actual['cost_usd'] or None,
        'duration_s': actual['duration_s'] or None, 'review_claims': None,
        'hypotheses': [], 'evidence_tools': [], 'tools_dispatched': [], 'tools_skipped': None,
        'reading_list_items': [], 'study_receipts': [], 'cwe': None,
        'verdict_rationale': None, 'counter_hypothesis': None, 'weaknesses': None,
        'cross_entry_rendered': None, 'cross_entry_receipt': None, 'clean_basis': None,
        'context_reduced': actual['context_reduced'] or None,
        'reused': actual['reused'] or None,
        'reused_from_run': (actual['reused_from_run'] or None) if actual['reused'] else None,
        'provisional': actual['provisional'] or None,
        'line_start': row['key'][2], 'line_end': gap.get('line_end'),
        'seed_rereview': True if gap.get('seed_rereview') else None,
        'from_composition': True if gap.get('from_composition') else None,
    }
    for name in ('run_id', 'source_hash', 'edge_callee', 'edge_verdicts', 'strategies',
            'domain_model_hash', 'domain_slice_hash', 'invariants_available',
            'seed_provenance', 'producer'):
        expected[name] = frame.f_locals[name]
    expected['domain_concepts_available'] = frame.f_locals['domain_concepts']
    # ts is the collector's freshly generated clock DATA; it is pinned once,
    # along with every other original Entry field, before any append callback.
    if type(supplied['ts']) is not str or not supplied['ts']:
        raise ValueError('failed_error_constructor_timestamp_changed')
    if any(g._g_builtin_pin(supplied[name]) != g._g_builtin_pin(value)
            for name, value in expected.items()):
        raise ValueError('failed_error_constructor_outcome_projection_changed')
    if frozenset(expected) | {'ts'} != frozenset(supplied):
        raise ValueError('failed_error_constructor_projection_incomplete')
    expected_state = _STATES[id(row['handle'])]
    constructed = {}
    for name, default, factory in g._ENTRY_CONSTRUCTOR_DEFAULTS:
        if name in supplied:
            constructed[name] = supplied[name]
        elif factory is list:
            constructed[name] = []
        elif factory is dict:
            constructed[name] = {}
        elif factory is not MISSING or default is MISSING:
            raise ValueError('failed_error_nonoriginal_constructor_default')
        else:
            constructed[name] = g._g_clone_data(default)
    # append_entry writes this exact resolved path before signing. Set it
    # now so only the genuine integrity transition is permitted afterward.
    constructed['run_path'] = str(row['out_dir'])
    entry = g._construct_g_record(g._original_journal_layout(), constructed)
    fields_pin, integrity = _error_entry_fields(entry)
    if integrity is not None:
        raise ValueError('failed_error_constructor_preauthenticated')
    _advance(row, expected=expected_state, entry=entry, entry_fields_pin=fields_pin,
        unsigned_entry=signed_row_sha256(_raw_snapshot(entry)))
    return entry


def append_original_failed_DATA(out_dir, entry, outcome, gap, target_path):
    if sys._getframe(1).f_code is not g.append_original_ordinary_publication.__code__:
        return False
    row = _for_outcome(outcome)
    if row is None:
        return False
    from pathlib import Path
    if (Path(out_dir).resolve() != row['out_dir'] or Path(target_path).resolve() != row['root']
            or g._epoch() is not row['epoch']
            or row['entry'] is not entry or row['entry_digest'] is not None
            or not _failure_pure(row) or not _source_current(row)
            or not g._same_material(outcome, row['material'])
            or not _error_entry_current(row, entry, signed=False)
            or signed_row_sha256(_raw_snapshot(entry)) != row['unsigned_entry']):
        raise ValueError('failed_error_original_ACK_unavailable')
    from core.coverage import journal, journal_mac
    # Burn on actual write; uncertain writes never become retry authority.
    _advance(row, entry_digest=False)
    journal.append_entry(out_dir, entry)
    if not _error_entry_current(row, entry, signed=True):
        raise ValueError('failed_error_original_entry_changed_during_append')
    journal.flush_journal(out_dir, strict=True)
    raw = _raw_snapshot(entry)
    digest = signed_row_sha256(raw)
    actual = [item for item in journal.require_complete_entries(out_dir)
        if signed_row_sha256(_raw_snapshot(item)) == digest]
    if (len(actual) != 1 or journal_mac.entry_provenance(actual[0]) != journal_mac.ROW_VERIFIED
            or not _error_entry_current(row, entry, signed=True)
            or not _error_entry_current(row, actual[0], signed=True)
            or not _failure_pure(row) or not _source_current(row)
            or not g._same_material(outcome, row['material'])):
        raise ValueError('failed_error_durable_readback_unavailable')
    _advance(row, entry_digest=digest)
    return True


def retire_original_failed_recoveries(runtime):
    if type(runtime) is not _RUNTIME_TYPE:
        raise ValueError('failed_recovery_cleanup_requires_original_closed_runtime')
    # Revocation does not issue authority. An unrelated foreign dictionary key
    # must neither invoke its hash/equality nor prevent genuine CLOSED cleanup.
    # Keep the original class/layout and retained C dictionary descriptor checks;
    # admission paths continue using the stricter whole-record field reader.
    _check_g_layout(_RUNTIME_CLOSE_LAYOUT)
    cls, names, _mro, dictionary, _slots, _observed = _RUNTIME_CLOSE_LAYOUT
    if cls is not _RUNTIME_TYPE or names != ('_closed',) or type(dictionary) is not GetSetDescriptorType:
        raise ValueError('failed_recovery_cleanup_requires_original_closed_runtime')
    raw = GetSetDescriptorType.__get__(dictionary, runtime, cls)
    if type(raw) is not dict or len(raw) > 512:
        raise ValueError('failed_recovery_cleanup_requires_original_closed_runtime')
    length = len(raw)
    pairs = tuple(dict.items(raw))
    if len(pairs) != length or not any(
            type(key) is str and key == '_closed' and value is True
            for key, value in pairs):
        raise ValueError('failed_recovery_cleanup_requires_original_closed_runtime')
    removed = []
    with _LOCK:
        for identity, fixed in tuple(dict.items(_ENROLLMENTS)):
            if fixed[_FIXED.index('runtime')] is not runtime:
                continue
            row, state = dict.pop(_ROWS, identity, None), dict.pop(_STATES, identity, None)
            removed.extend((row, dict.pop(_ENROLLMENTS, identity), state))
            if state is not None:
                epoch = state[_DYNAMIC.index('recovery_epoch')]
                if epoch is not None:
                    removed.append(dict.pop(_RECOVERIES, id(epoch), None))
    removed.clear()  # Last original refs released outside every semantic lock.


_RECOVERIES = {}  # type: dict[int, dict[str, object]]


def _error_DATA_current(row, *, pending=None):
    if (not _valid_row(row) or type(row['entry_digest']) is not str or row['prior'] is None
            or not g._same_material(row['prior'], row['material'])
            or not _error_entry_current(row, row['entry'], signed=True)):
        return False
    from core.coverage import journal, journal_mac
    from .ordinary_generation_transition import _signed_pass_records
    reported, accounting_pending = _signed_pass_records(row['owner'], row['config'])
    if accounting_pending or g._g_builtin_pin(list(reported)) != row['accounting_pin']:
        return False
    entries = (journal.require_complete_entries(row['out_dir']) if pending is None else
        [journal._original_ordinary_pending_predecessor(pending, row['entry_digest'])])
    actual = [entry for entry in entries
        if signed_row_sha256(_raw_snapshot(entry)) == row['entry_digest']]
    return (len(actual) == 1 and journal_mac.entry_provenance(actual[0]) == journal_mac.ROW_VERIFIED
        and _error_entry_current(row, actual[0], signed=True)
        and _error_entry_current(row, row['entry'], signed=True)
        and signed_row_sha256(_raw_snapshot(row['entry'])) == row['entry_digest'])


def original_failed_writer_current(ticket, *, physical, pending=None):
    """Closed original G delegate: source IO only on physical=True paths."""
    if sys._getframe(1).f_code is not g._original_failed_writer_current.__code__:
        raise ValueError('failed_recovery_writer_not_original_G')
    epoch = g._g_read(ticket, 'epoch')
    with _LOCK:
        row = dict.get(_RECOVERIES, id(epoch))
    if row is None:
        return g._g_read(epoch, 'original') is not recover_original_failed_review
    if row['recovery_epoch'] is not epoch or not _failure_pure(row, original_owner=False):
        return False
    result = row['result']
    if row['published_outcome'] is None:
        if (_ACTIVE.get() is not row['handle'] or not _read_g_fields(result, _RESULT_LAYOUT)
                or not g._reasoned_result_current(result, row['result_snapshot'])
                or not g._same_material(row['prior'], row['material'])):
            return False
    else:
        values = _read_g_fields(result, _RESULT_LAYOUT)
        outcomes = values['outcomes']
        if type(outcomes) is not list or len(outcomes) > 65536:
            return False
        matches = []
        for outcome in tuple(outcomes):
            fields = g._read_g_fields(outcome, g._LAYOUTS[g._OUTCOME_TYPE])
            key = fields['file'], fields['function'], fields['line']
            if type(key[0]) is not str or type(key[1]) is not str or type(key[2]) is not int:
                return False
            if key == row['key']:
                matches.append(id(outcome))
        if matches != [id(row['published_outcome'])] or g._g_read(ticket, 'outcome') is not row['published_outcome']:
            return False
    return not physical or (_error_DATA_current(row, pending=pending) and _source_current(row))




def _original_replay_row(ctx):
    handle = _ACTIVE.get()
    if handle is None:
        return None
    row = _row(handle)
    if (row is None or row['replay_ctx'] is not ctx or row['used'] is not True
            or row['recovery_epoch'] is not g._epoch()
            or g._g_read(row['recovery_epoch'],'original') is not recover_original_failed_review
            or not _failure_pure(row,original_owner=False)
            or not _error_DATA_current(row) or not _source_current(row)):
        raise ValueError('failed_recovery_original_replay_unavailable')
    # Only formatter-generated delivery metadata may change during rendering.
    ignored={'prompt_budget_event','cross_entry_rendered','language_reference_delivery',
        'source_study_delivery','caller_context_delivery'}
    _,current=_context_snapshot(ctx)
    expected=row['replay_context_pin']
    if (current[0] is not dict or type(expected) is not tuple or expected[0] is not dict
            or tuple((key,pin) for key,pin in current[1] if key not in ignored)
                != tuple((key,pin) for key,pin in expected[1] if key not in ignored)):
        raise ValueError('failed_recovery_original_replay_changed')
    return row


def original_failed_reference_input(runtime,config,ctx,origin):
    """Original pre-owner replay selects captured reference DATA, never a fetch."""
    frame=sys._getframe(2)
    if (frame.f_code is not g._RUNTIME_REVIEW_CODE
            or any(frame.f_locals.get(name) is not value for name,value in
                (('self',runtime),('config',config),('ctx',ctx),('origin',origin)))):
        raise ValueError('failed_recovery_references_not_original_runtime')
    row=_original_replay_row(ctx)
    if row is None:
        return None
    if (row['runtime'] is not runtime or row['config'] is not config
            or not _failure_pure(row)
            or type(_read_g_fields(origin,_ORIGIN_LAYOUT)['source_identity']) is not type(row['source_identity'])
            or g._g_builtin_pin(_read_g_fields(
                _read_g_fields(origin,_ORIGIN_LAYOUT)['source_identity'],row['source_layout'])) != row['source_pin']):
        raise ValueError('failed_recovery_original_reference_source_changed')
    original=_context_value(row['context'])
    answers=original.get('language_reference_answers',())
    answer_type=_CONTEXT_REFERENCE_LAYOUTS[0][0]
    if type(answers) is not tuple or any(type(answer) is not answer_type for answer in answers):
        raise ValueError('failed_recovery_original_reference_DATA_unavailable')
    return answers


def original_failed_prompt_advisory(ctx):
    """Descriptive prompt text only, gated by the actual new primary receipt."""
    frame=sys._getframe(2)
    if frame.f_code is not _CONTEXT_RENDER_CODE or frame.f_locals.get('ctx') is not ctx:
        return ''
    row=_original_replay_row(ctx)
    if row is None:
        return ''
    from . import primary_review_input as primary
    receipt=primary.native_primary_input(ctx)
    if receipt is None or not receipt.current(ctx):
        return ''
    values=_read_g_fields(receipt,_RECEIPT_LAYOUT)
    owner=g._reasoned_owner_data(values['owner'])
    if (owner is None or values['runtime'] is not row['runtime'] or values['config'] is not row['config']
            or owner['registry'] is not row['storage'][3] or owner['occurrence']!=row['key']
            or owner['generation']<=g._reasoned_owner_data(row['owner'])['generation']
            or dict.get(row['owners'],row['key']) is not values['owner']):
        return ''
    return ('An earlier review of these original inputs failed. This is one bounded recovery, '
        'not new source evidence. Retain uncertainty; a clean response cannot discharge the prior error.')


def original_failed_disposition(ticket):
    if sys._getframe(1).f_code is not g.original_processing_return.__code__:
        raise ValueError('failed_disposition_not_original_processing_return')
    epoch = g._g_read(ticket, 'epoch')
    with _LOCK:
        row = dict.get(_RECOVERIES, id(epoch))
    if row is None:
        return None
    if row['recovery_epoch'] is not epoch or _ACTIVE.get() is not row['handle'] or not _valid_row(row):
        raise ValueError('failed_disposition_original_scope_changed')
    return 'actual-original-failed-review-recovery'

def recover_original_failed_review(row, result, config, review_fn, runtime):
    """Only maintained original retry selection enters this single-use issuer."""
    caller = sys._getframe(1)
    if (not _original_functions() or caller.f_code is not _FUNCTIONS[1][2]
            or caller.f_globals is not _FUNCTIONS[1][1].__globals__
            or any(caller.f_locals.get(name) is not value for name, value in (
                ('result', result), ('config', config), ('review_fn', review_fn),
                ('knowledge_runtime', runtime)))
            or _row(row['handle']) is not row or row['used'] is not False
            or row['runtime'] is not runtime or row['config'] is not config or row['producer'] is not review_fn
            or row['complete'] is not True or row['failure_class'] not in
                ('json_parse', 'truncation', 'api_error', 'timeout')
            or not recovery_allowance(config) or not _failure_pure(row)
            or not _error_DATA_current(row) or not _source_current(row)):
        return False
    snapshot = g._reasoned_result_snapshot(result)
    if snapshot is None:
        return False
    matches = [pointer for pointer, key in snapshot[2] if key == row['key']]
    if matches != [id(row['prior'])]:
        return False
    _advance(row, used=True)  # Single use even on an uncertain/denied recovery.
    selection = g._selection(runtime, config)
    if selection is None:
        return False
    gap = {'file': row['key'][0], 'name': row['key'][1],
        'qualified_name': row['qualification'],
        'line_start': row['key'][2], 'line_end': _read_g_fields(row['origin'], _ORIGIN_LAYOUT)['line_end']}
    ctx = _context_value(row['context'])
    if row['failure_class'] in ('truncation', 'timeout'):
        for key in _FUNCTIONS[0][5]['_TRUNCATION_STRIP_KEYS']:
            dict.pop(ctx, key, None)
    if row['failure_class'] == 'timeout':
        ctx['timeout_s'] = _FUNCTIONS[0][5]['_TIMEOUT_RETRY_TIMEOUT_S']
    epoch = g.begin_original_failed_recovery_epoch(recover_original_failed_review,
        gap, config, runtime, result, selection)
    _advance(row, recovery_epoch=epoch, result=result, result_snapshot=snapshot,
               published_outcome=None)
    with _LOCK:
        dict.__setitem__(_RECOVERIES, id(epoch), row)
    _advance(row,replay_ctx=ctx,replay_context_pin=_context_snapshot(ctx)[1])
    token, epoch_token = _ACTIVE.set(row['handle']), g._EPOCH.set(epoch)
    primary = None
    try:
        if not _failure_pure(row):
            return False
        selected = runtime.wrap_primary_source_review(review_fn)
        def actual_recovery_unit(actual_gap):
            if not _failure_pure(row) or not _error_DATA_current(row) or not _source_current(row) or not _failure_pure(row):
                raise ValueError('failed_recovery_predispatch_source_changed')
            candidate = selected(ctx, config)
            ticket = g._ticket(candidate)
            if (ticket is None or g._g_read(ticket, 'past') is not None
                    or g._g_read(ticket, 'failure') is not None
                    or g._g_read(ticket, 'generation_projection') is not None
                    or not g._native_physical(ticket)):
                raise ValueError('failed_recovery_actual_native_unavailable')
            from .ordinary_generation_transition import descriptor_accounting_packet
            if descriptor_accounting_packet(ticket)[0] is not True:
                raise ValueError('failed_recovery_unknown_fresh_accounting')
            return candidate
        candidate = runtime.wrap_unit(actual_recovery_unit)(gap)
        result.error_retries += 1
        cost = g._g_read(candidate, 'cost_usd')
        result.cost_tracker.record_call('error_retry', cost_usd=cost,
            wall_time_s=g._g_read(candidate, 'duration_s'))
        if (g._g_read(candidate, 'status') != 'suspicious'
                or not _error_DATA_current(row) or not _source_current(row)):
            return False  # Clean cannot discharge the failed original scope.
        g._g_write(candidate, 'line', row['key'][2])
        # Original predispatch qualification DATA, before processing/material seal.
        g._g_write(candidate, 'function_qualified', row['qualification'])
        g._g_write(candidate, 'context_reduced', True)
        review = g._g_clone_data(g._g_read(candidate, 'review_result'))
        review['context_reduced'] = True
        history = review.get('review_claims')
        if type(history) is not dict:
            return False
        history['failed_attempt_dependency'] = {
            'role': 'historical_failed_attempt_DATA_not_completion',
            'signed_error_row_sha256': row['entry_digest'],
            'occurrence': list(row['key']), 'error_class': row['failure_class'],
            'accounting_complete': True, 'reported_attempts': _context_value(row['accounting'])}
        g._g_write(candidate, 'review_result', review)
        g.original_processing_return(candidate)
        ticket = g._ticket(candidate)
        owner = _read_g_fields(g._g_read(ticket, 'receipt'), _RECEIPT_LAYOUT)['owner']
        owner_values = g._reasoned_owner_data(owner)
        storage = g._reasoned_storage_record(epoch)
        if owner_values is None or storage is None:
            return False
        owner_pin = tuple(owner_values[name] for name in g._REASONED_OWNER_NAMES)
        key = owner_values['occurrence']
        if key != row['key'] or owner_values['generation'] <= g._reasoned_owner_data(row['owner'])['generation']:
            return False
        from .collector import append_journal_for_outcome
        entry = append_journal_for_outcome(out_dir=config.out_dir, target_path=config.target_path,
            source_roots=runtime.source_roots(), outcome=candidate, gap=gap,
            run_id=_FUNCTIONS[0][1].__globals__['_resolved_run_id'](config.out_dir),
            review_input_scope=g._g_read(candidate, 'review_input_scope'))
        if entry is None or not g.original_live_acknowledged(candidate, entry, gap):
            return False
        committed = g.require_original_completion_or_publication(candidate)
        if not _error_DATA_current(row) or not _source_current(row):
            return False
        _check_g_layout(_RESULT_LAYOUT)
        raw = GetSetDescriptorType.__get__(_RESULT_STORAGE, result, type(result))
        counters = (raw.get('errors'), raw.get('suspicious'), raw.get('error_retry_recovered'))
        errors = raw.get('error_counts')
        if (type(raw) is not dict or any(type(k) is not str for k in tuple(dict.keys(raw)))
                or any(type(value) is not int for value in counters)
                or type(errors) is not dict or len(errors) > 256
                or any(type(k) is not str or type(v) is not int for k, v in dict.items(errors))
                or not (type(raw.get('total_cost_usd')) is int or type(raw.get('total_cost_usd')) is float)
                or not (type(cost) is int or type(cost) is float)):
            return False
        publications = storage[5]
        with snapshot[0], _RUN_OWNER_LOCK, storage[8], storage[7]:
            _check_g_layout(_RESULT_LAYOUT)
            if (not _failure_pure(row, original_owner=False)
                    or not g._reasoned_owner_current(owner, owner_pin)
                    or not g._reasoned_storage_current(epoch)
                    or not g._reasoned_result_current(result, snapshot)
                    or not g._processed_pure(ticket, candidate)):
                return False
            _check_g_layout(_RESULT_LAYOUT)
            _check_g_layout(_CONFIG_LAYOUT)
            if (not g._reasoned_owner_current(owner, owner_pin)
                    or not g._reasoned_storage_current(epoch)
                    or not _failure_pure(row, original_owner=False)
                    or not g._reasoned_result_current(result, snapshot)
                    or not g._same_material(candidate, g._g_read(ticket, 'material'))):
                return False
            current_counters = tuple(dict.get(raw, name) for name in
                ('errors', 'suspicious', 'error_retry_recovered'))
            if (any(type(child) is not int for child in current_counters)
                    or current_counters != counters or dict.get(raw, 'error_counts') is not errors
                    or type(errors) is not dict or len(errors) > 256
                    or any(type(name) is not str or type(child) is not int for name, child in dict.items(errors))
                    or not (type(dict.get(raw, 'total_cost_usd')) is int or type(dict.get(raw, 'total_cost_usd')) is float)
                    or not _FINITE(dict.get(raw, 'total_cost_usd'))
                    or dict.get(publications, key) is not committed):
                return False
            outcomes = snapshot[1]
            index = next(index for index, value in enumerate(outcomes) if value is row['prior'])
            # Prepare the closed state/counter transition before any canonical
            # mutation. No fallible _advance/check/delegate follows slot CAS.
            saved = {name: dict.get(raw, name) for name in (
                'errors', 'suspicious', 'error_retry_recovered', 'total_cost_usd', 'error_counts')}
            saved['error_counts'] = dict(errors)
            next_total = saved['total_cost_usd'] + cost
            if not _FINITE(next_total):
                return False
            old = dict.get(errors, row['failure_class'], 0)
            identity = id(row['handle'])
            original_state = dict.get(_STATES, identity)
            next_state = tuple(candidate if name == 'published_outcome' else child
                for name, child in zip(_DYNAMIC, original_state))
            with _LOCK:
                try:
                    dict.__setitem__(raw, 'errors', saved['errors'] - 1)
                    dict.__setitem__(raw, 'suspicious', saved['suspicious'] + 1)
                    dict.__setitem__(raw, 'error_retry_recovered', saved['error_retry_recovered'] + 1)
                    dict.__setitem__(raw, 'total_cost_usd', next_total)
                    if old > 1:
                        dict.__setitem__(errors, row['failure_class'], old - 1)
                    elif old == 1:
                        dict.pop(errors, row['failure_class'])
                    dict.__setitem__(row, 'published_outcome', candidate)
                    dict.__setitem__(_STATES, identity, next_state)
                    list.__setitem__(outcomes, index, candidate)
                except BaseException as primary_error:
                    try:
                        list.__setitem__(outcomes, index, row['prior'])
                        for name, child in saved.items():
                            dict.__setitem__(raw, name, child)
                        dict.__setitem__(row, 'published_outcome', original_state[_DYNAMIC.index('published_outcome')])
                        dict.__setitem__(_STATES, identity, original_state)
                    except BaseException as cleanup_error:
                        try:
                            BaseException.add_note(primary_error, 'Failed recovery slot rollback also failed: '
                                + type(cleanup_error).__name__)
                        except BaseException:
                            pass
                    raise
        return True
    except BaseException as error:
        primary = error
        if g._protected(error):
            raise
        return False
    finally:
        def cleanup():
            g._g_write(epoch, 'active', False)
            try:
                g._EPOCH.reset(epoch_token)
            finally:
                _ACTIVE.reset(token)
        g._cleanup(cleanup, primary)


def run_original_failed_recoveries(result, config, review_fn, runtime, start_time):
    caller = sys._getframe(1)
    body = caller.f_back
    if (not _original_functions() or caller.f_code is not _FUNCTIONS[1][2]
            or caller.f_locals.get('_owned_recovery_live_phase') is not True
            or body is None or body.f_code is not _FUNCTIONS[2][2]
            or body.f_globals is not _FUNCTIONS[2][1].__globals__
            or caller.f_locals.get('knowledge_runtime') is not runtime):
        raise ValueError('failed_recovery_scheduler_not_original_retry')
    with _LOCK:
        rows = tuple(row for row in dict.values(_ROWS) if row['runtime'] is runtime)
    selected = []
    for row in rows:
        if not _valid_row(row) or row['used'] or row['prior'] is None or not row['complete']:
            continue
        gate = _FUNCTIONS[5][1](config)
        if gate is not None:
            gate()
        if _FUNCTIONS[4][1](config, start_time, result):
            break
        selected.append(row)
    return tuple(selected)


_PRODUCER_CODES = tuple(function.__code__ for function in (
    record_original_failed_delivery, record_original_failed_terminal, record_original_error_outcome,
    original_failed_collector_entry, append_original_failed_DATA,
    recover_original_failed_review))
